//! Resilient Hot OTLP batch exporter (gRPC HTTP/2 and HTTP/protobuf) with
//! bounded retry queue, exponential backoff + jitter, and non-blocking circuit breaking.

use crate::config::{ExportProtocol, HotExportConfig, LogLevel, ResolvedSignalExport};
use crate::destinations::router::count_otlp_batch_events;
use crate::destinations::{DestSignal, DestinationRouter};
use crate::framer::encode_grpc_frame;
use crate::obslog::{RateLimitedLog, log_event};
use crate::tls::{HallowHttpClient, ReloadableHttpClient, TlsError, without_secrets};
use crate::wal::{DiskWal, WalMetrics};
use bytes::Bytes;
use http::header::{CONTENT_TYPE, HeaderName, HeaderValue};
use http::{Method, Request};
use http_body_util::{BodyExt, Full};
use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::timeout;

const MAX_IN_FLIGHT_EXPORTS: usize = 16;
const OUTBOUND_LOG_BYTE_BUDGET: usize = 32 * 1024 * 1024;

#[derive(Debug)]
struct QueuedExport {
    job: ExportJob,
    /// The part of the byte budget that the batch takes.
    permit: Option<OwnedSemaphorePermit>,
}

static EXPORT_FAIL_LOG: RateLimitedLog = RateLimitedLog::new();
static WAL_SPILL_LOG: RateLimitedLog = RateLimitedLog::new();

/// How often a batch is tried while nothing answers at the default endpoint.
const PROBE_INTERVAL: Duration = Duration::from_secs(1);

/// Whether something answers at the endpoint. This is for the default endpoint only, which is on even
/// if nothing runs there: what also goes to destinations does not wait for it until something has
/// answered once.
#[derive(Debug)]
struct Reach {
    signal: DestSignal,
    state: AtomicU8,
    destinations: OnceLock<watch::Receiver<Arc<DestinationRouter>>>,
}

impl Reach {
    const UNKNOWN: u8 = 0;
    const NOBODY: u8 = 1;
    const ANSWERED: u8 = 2;

    fn new(signal: DestSignal) -> Arc<Self> {
        Arc::new(Self {
            signal,
            state: AtomicU8::new(Self::UNKNOWN),
            destinations: OnceLock::new(),
        })
    }

    fn is_nobody(&self) -> bool {
        self.state.load(Ordering::Relaxed) == Self::NOBODY
    }

    /// Whether this signal should go on without the exporter.
    fn is_given_up(&self) -> bool {
        self.is_nobody() && self.has_others()
    }

    fn has_others(&self) -> bool {
        self.destinations.get().is_some_and(|rx| {
            let router = rx.borrow();
            let takes_it = |at| {
                let cfg = router.dest_config(at);
                cfg.is_some_and(|cfg| cfg.accepts_signal(self.signal))
            };
            router.is_enabled() && (0..router.dest_count()).any(takes_it)
        })
    }

    /// Remember how sending a batch ended.
    fn note(&self, outcome: SendOutcome, endpoint: &str) {
        if outcome != SendOutcome::NoAnswer {
            self.state.store(Self::ANSWERED, Ordering::Relaxed);
            return;
        }
        let relaxed = Ordering::Relaxed;
        let is_first = self
            .state
            .compare_exchange(Self::UNKNOWN, Self::NOBODY, relaxed, relaxed)
            .is_ok();
        if is_first && self.has_others() {
            log_event(
                LogLevel::Warn,
                "hot_export_no_answer",
                &[
                    ("signal", self.signal.as_str()),
                    ("endpoint", &without_secrets(endpoint)),
                    (
                        "message",
                        "nothing answers at the default [hot_export] endpoint, so it gets nothing of this signal until something does; the destinations get all of it. Set enabled = false under [hot_export] if you do not use it",
                    ),
                ],
            );
        }
    }
}

/// Errors returned when initializing hot OTLP exporters (TLS PEM load or disk WAL setup).
#[derive(Debug)]
pub enum ExporterInitError {
    Tls(TlsError),
    Wal(std::io::Error),
}

impl fmt::Display for ExporterInitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tls(e) => write!(f, "{e}"),
            Self::Wal(e) => write!(f, "failed to initialize disk WAL: {e}"),
        }
    }
}

impl std::error::Error for ExporterInitError {}

impl From<TlsError> for ExporterInitError {
    fn from(err: TlsError) -> Self {
        Self::Tls(err)
    }
}

/// Signal type carried in an outbound hot-export batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportKind {
    Traces,
    Metrics,
    Logs,
    /// Logs that are already encoded for one destination. Only its stored batches have this kind.
    EncodedLogs,
}

impl ExportKind {
    const fn signal(self) -> DestSignal {
        match self {
            Self::Traces => DestSignal::Traces,
            Self::Metrics => DestSignal::Metrics,
            Self::Logs | Self::EncodedLogs => DestSignal::Logs,
        }
    }
}

/// Outbound pre-framed OTLP protobuf payload.
#[derive(Debug, Clone)]
pub struct ExportJob {
    pub kind: ExportKind,
    pub payload: Bytes,
    pub item_count: usize,
}

/// Lock-free exporter metrics exposed via `/metrics`.
#[derive(Debug, Default)]
pub struct ExporterMetrics {
    pub trace_batches_sent: AtomicU64,
    pub trace_spans_sent: AtomicU64,
    pub metric_batches_sent: AtomicU64,
    pub log_batches_sent: AtomicU64,
    pub log_records_sent: AtomicU64,
    pub retries: AtomicU64,
    pub dropped_queue_full: AtomicU64,
    pub failed_batches: AtomicU64,
    /// Logs and spans that no destination takes, because of the routes.
    pub unrouted: AtomicU64,
    /// Logs that went to no destination, because all that they are for only get new ones.
    pub held_back: AtomicU64,
    pub wal: Arc<WalMetrics>,
}

/// Pre-validated replacement outbound clients for atomic live TLS rotation.
pub struct PreparedExporterTls {
    traces: HallowHttpClient,
    metrics: HallowHttpClient,
    logs: HallowHttpClient,
}

impl std::fmt::Debug for PreparedExporterTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedExporterTls")
            .finish_non_exhaustive()
    }
}

/// Non-blocking handle to enqueue batches into isolated per-signal hot OTLP exporter workers.
#[derive(Debug, Clone)]
pub struct HotExporterHandle {
    hot_enabled: bool,
    traces_tx: mpsc::Sender<QueuedExport>,
    metrics_tx: mpsc::Sender<QueuedExport>,
    logs_tx: mpsc::Sender<QueuedExport>,
    log_byte_budget: Arc<Semaphore>,
    traces_client: ReloadableHttpClient,
    metrics_client: ReloadableHttpClient,
    logs_client: ReloadableHttpClient,
    /// For traces, metrics and logs.
    reaches: Option<[Arc<Reach>; 3]>,
    metrics: Arc<ExporterMetrics>,
    destinations: Option<watch::Receiver<Arc<DestinationRouter>>>,
}

/// Hands logs to the exporter only, and does not keep it running.
#[derive(Debug, Clone)]
pub struct LogExporter {
    queue: mpsc::WeakSender<QueuedExport>,
    byte_budget: Arc<Semaphore>,
    reach: Option<Arc<Reach>>,
    metrics: Arc<ExporterMetrics>,
}

impl LogExporter {
    /// Whether nothing has ever answered at the default endpoint. Logs that also go elsewhere need
    /// not be made for it then.
    #[inline]
    pub fn has_no_answer(&self) -> bool {
        self.reach.as_ref().is_some_and(|reach| reach.is_nobody())
    }

    /// Queue an OTLP batch of `count` logs as soon as there is room. Returns `false` when the
    /// exporter has stopped.
    pub async fn send(&self, payload: Bytes, count: usize) -> bool {
        let job = ExportJob {
            kind: ExportKind::Logs,
            payload,
            item_count: count,
        };
        let queued = match self.queue.upgrade() {
            Some(queue) => queue_logs(&queue, &self.byte_budget, job).await,
            None => false,
        };
        if !queued {
            self.count_dropped();
        }
        queued
    }

    /// Count a batch that could not be handed over.
    pub fn count_dropped(&self) {
        let dropped = &self.metrics.dropped_queue_full;
        dropped.fetch_add(1, Ordering::Relaxed);
    }
}

async fn queue_logs(
    queue: &mpsc::Sender<QueuedExport>,
    byte_budget: &Arc<Semaphore>,
    job: ExportJob,
) -> bool {
    let cost = u32::try_from(job.payload.len().clamp(1, OUTBOUND_LOG_BYTE_BUDGET));
    let room = Arc::clone(byte_budget).acquire_many_owned(cost.unwrap_or(u32::MAX));
    let Ok(permit) = room.await else {
        return false;
    };
    let job = QueuedExport {
        job,
        permit: Some(permit),
    };
    queue.send(job).await.is_ok()
}

impl HotExporterHandle {
    /// The part of the exporter that takes logs, if it is on.
    pub fn logs(&self) -> Option<LogExporter> {
        self.hot_enabled.then(|| LogExporter {
            queue: self.logs_tx.downgrade(),
            byte_budget: Arc::clone(&self.log_byte_budget),
            reach: self.reach(DestSignal::Logs).cloned(),
            metrics: Arc::clone(&self.metrics),
        })
    }

    /// Attach a static multi-destination isolated fan-out router.
    #[must_use]
    pub fn with_destinations(mut self, router: Arc<DestinationRouter>) -> Self {
        if router.is_enabled() {
            let (_tx, rx) = watch::channel(router);
            return self.with_reloadable_destinations(rx);
        }
        self.destinations = None;
        self
    }

    /// Attach a zero-downtime hot-reloadable destination router watch channel.
    #[must_use]
    pub fn with_reloadable_destinations(
        mut self,
        rx: watch::Receiver<Arc<DestinationRouter>>,
    ) -> Self {
        for reach in self.reaches.iter().flatten() {
            let _ = reach.destinations.set(rx.clone());
        }
        self.destinations = Some(rx);
        self
    }

    pub fn destinations_rx(&self) -> Option<watch::Receiver<Arc<DestinationRouter>>> {
        self.destinations.clone()
    }

    /// Returns `true` when any matching `on_backpressure = "block"` destination has a full
    /// disk WAL and cannot accept `payload` without deleting already-accepted data.
    pub fn destinations_would_reject_wal_full(
        &self,
        kind: ExportKind,
        payload: &[u8],
        in_flight_ingress_bytes: usize,
    ) -> bool {
        let Some(ref rx) = self.destinations else {
            return false;
        };
        let router = rx.borrow();
        if !router.is_enabled() {
            return false;
        }
        router.would_reject_batch(kind.signal(), payload, in_flight_ingress_bytes)
    }

    /// Hand a batch to the destinations. Returns whether one of them wants a part of it, and whether
    /// one has a part of it now.
    fn dispatch_to_destinations(&self, job: &ExportJob) -> (bool, bool) {
        let (mut is_wanted, mut is_kept) = (false, false);
        if let Some(ref rx) = self.destinations {
            let router = rx.borrow();
            if router.is_enabled() {
                for (service, part) in router.parts(&job.payload) {
                    let done = router.dispatch_outputs(job.kind.signal(), service, &[], &part);
                    if !done.is_taken {
                        self.count_unrouted(job.kind.signal(), &part);
                    }
                    is_wanted |= done.is_taken;
                    is_kept |= done.is_kept;
                }
            }
        }
        (is_wanted, is_kept)
    }

    /// Hand over a batch of somebody who sends all of it again when it is not taken. So nobody gets
    /// it when `[hot_export]` or a full disk queue has no room for it: that counts in
    /// `dropped_queue_full` and returns `false`, without stalling ingress or other signals.
    pub fn try_enqueue(&self, job: ExportJob) -> bool {
        let place = if self.destinations_would_reject_wal_full(job.kind, &job.payload, 0) {
            None
        } else if self.hot_enabled {
            self.place_for(&job).map(Some)
        } else {
            Some(None)
        };
        let Some(place) = place else {
            self.count_queue_full();
            return false;
        };
        self.dispatch_to_destinations(&job);
        if let Some((place, permit)) = place {
            place.send(QueuedExport { job, permit });
        }
        true
    }

    /// Hand over a batch that nobody sends again, so everybody with room for it gets it. Returns
    /// `false` when somebody wants it and nobody has room.
    pub fn enqueue_once(&self, job: ExportJob) -> bool {
        let (is_wanted, is_kept) = self.dispatch_to_destinations(&job);
        if !self.hot_enabled {
            return is_kept || !is_wanted;
        }
        let Some((place, permit)) = self.place_for(&job) else {
            self.count_queue_full();
            return is_kept;
        };
        place.send(QueuedExport { job, permit });
        true
    }

    fn count_queue_full(&self) {
        let dropped = &self.metrics.dropped_queue_full;
        dropped.fetch_add(1, Ordering::Relaxed);
    }

    /// A place in the queue of `[hot_export]`, if there is one now.
    fn place_for(
        &self,
        job: &ExportJob,
    ) -> Option<(mpsc::Permit<'_, QueuedExport>, Option<OwnedSemaphorePermit>)> {
        let (tx, permit) = match job.kind {
            ExportKind::Traces => (&self.traces_tx, None),
            ExportKind::Metrics => (&self.metrics_tx, None),
            ExportKind::Logs | ExportKind::EncodedLogs => {
                let cost = job.payload.len().clamp(1, OUTBOUND_LOG_BYTE_BUDGET);
                let cost = u32::try_from(cost).unwrap_or(u32::MAX);
                let budget = Arc::clone(&self.log_byte_budget);
                (
                    &self.logs_tx,
                    Some(budget.try_acquire_many_owned(cost).ok()?),
                )
            }
        };
        Some((tx.try_reserve().ok()?, permit))
    }

    async fn dispatch_to_destinations_backpressured(&self, job: &ExportJob, outputs: &[Arc<str>]) {
        let router = self
            .destinations
            .as_ref()
            .map(|rx| Arc::clone(&*rx.borrow()));
        if let Some(router) = router
            && router.is_enabled()
        {
            let signal = job.kind.signal();
            for (service, part) in router.parts(&job.payload) {
                let done = router
                    .dispatch_outputs_backpressured(signal, service, outputs, &part)
                    .await;
                if !done.is_taken {
                    self.count_unrouted(signal, &part);
                }
                if done.held_back > 0 && !self.sends_all(signal) {
                    let count = done.held_back;
                    self.metrics.held_back.fetch_add(count, Ordering::Relaxed);
                }
            }
        }
    }

    /// Whether `[hot_export]` sends it too.
    fn sends_all(&self, signal: DestSignal) -> bool {
        let is_nobody = self.reach(signal).is_some_and(|reach| reach.is_nobody());
        self.hot_enabled && !is_nobody
    }

    fn reach(&self, signal: DestSignal) -> Option<&Arc<Reach>> {
        let mut all = self.reaches.iter().flatten();
        all.find(|reach| reach.signal == signal)
    }

    /// Count what no destination takes, unless `[hot_export]` sends it.
    fn count_unrouted(&self, signal: DestSignal, batch: &[u8]) {
        if signal != DestSignal::Metrics && !self.sends_all(signal) {
            let count = count_otlp_batch_events(signal, batch);
            self.metrics.unrouted.fetch_add(count, Ordering::Relaxed);
        }
    }

    /// Backpressured async enqueue bounding total queued + in-flight outbound log payload bytes
    /// to `OUTBOUND_LOG_BYTE_BUDGET` (`32 MiB`) so tight `MemoryMax` containers never OOM under
    /// sustained multi-million-log transform bursts.
    pub async fn enqueue_backpressured(&self, job: ExportJob) -> bool {
        self.enqueue_outputs_backpressured(job, &[]).await
    }

    /// [`Self::enqueue_backpressured`] for logs that rules sent to `outputs`.
    pub async fn enqueue_outputs_backpressured(
        &self,
        job: ExportJob,
        outputs: &[Arc<str>],
    ) -> bool {
        self.dispatch_to_destinations_backpressured(&job, outputs)
            .await;
        if !self.hot_enabled {
            return true;
        }
        let queued = match job.kind {
            ExportKind::Logs | ExportKind::EncodedLogs => {
                queue_logs(&self.logs_tx, &self.log_byte_budget, job).await
            }
            ExportKind::Traces | ExportKind::Metrics => {
                let tx = match job.kind {
                    ExportKind::Traces => &self.traces_tx,
                    _ => &self.metrics_tx,
                };
                let job = QueuedExport { job, permit: None };
                tx.send(job).await.is_ok()
            }
        };
        if !queued {
            self.metrics
                .dropped_queue_full
                .fetch_add(1, Ordering::Relaxed);
        }
        queued
    }

    /// Reference to shared atomic exporter metrics.
    pub fn metrics(&self) -> &Arc<ExporterMetrics> {
        &self.metrics
    }

    /// Pre-build and validate replacement outbound TLS clients for all 3 signals without swapping yet.
    ///
    /// # Errors
    /// Returns [`TlsError`] if any rotated CA or client cert/key PEM file fails to load.
    pub fn prepare_tls_reload(
        &self,
        cfg: &HotExportConfig,
    ) -> Result<PreparedExporterTls, TlsError> {
        let traces_cfg = cfg.resolve_signal(cfg.traces.as_ref());
        let metrics_cfg = cfg.resolve_signal(cfg.metrics.as_ref());
        let logs_cfg = cfg.resolve_signal(cfg.logs.as_ref());
        let traces = self.traces_client.prepare(&traces_cfg.tls)?;
        let metrics = self.metrics_client.prepare(&metrics_cfg.tls)?;
        let logs = self.logs_client.prepare(&logs_cfg.tls)?;
        Ok(PreparedExporterTls {
            traces,
            metrics,
            logs,
        })
    }

    /// Atomically commit pre-validated outbound TLS clients across all 3 signal workers.
    pub fn commit_tls_reload(&self, next: PreparedExporterTls) {
        self.traces_client.commit(next.traces);
        self.metrics_client.commit(next.metrics);
        self.logs_client.commit(next.logs);
    }
}

type SignalWals = (Option<DiskWal>, Option<DiskWal>, Option<DiskWal>);

fn open_signal_wals(
    cfg: &crate::config::WalConfig,
    metrics: &Arc<WalMetrics>,
) -> Result<SignalWals, ExporterInitError> {
    if !cfg.enabled {
        return Ok((None, None, None));
    }
    let root = PathBuf::from(cfg.dir.trim());
    let per_sig_cap = (cfg.max_disk_bytes.as_u64() / 3).max(256 * 1024);
    let seg_bytes = cfg.segment_bytes.as_u64();
    let tw = DiskWal::open(
        root.join("traces"),
        per_sig_cap,
        seg_bytes,
        Arc::clone(metrics),
    )
    .map_err(ExporterInitError::Wal)?;
    let mw = DiskWal::open(
        root.join("metrics"),
        per_sig_cap,
        seg_bytes,
        Arc::clone(metrics),
    )
    .map_err(ExporterInitError::Wal)?;
    let lw = DiskWal::open(
        root.join("logs"),
        per_sig_cap,
        seg_bytes,
        Arc::clone(metrics),
    )
    .map_err(ExporterInitError::Wal)?;
    Ok((Some(tw), Some(mw), Some(lw)))
}

/// Spawn isolated background resilient hot OTLP exporter workers for Traces, Metrics, and Logs
/// (supporting per-signal destination overrides, `http://` & `https://`, HTTP/2 gRPC, mTLS,
/// and optional bounded CRC-32 disk WAL spill/replay).
///
/// # Errors
/// Returns [`ExporterInitError`] if outbound TLS PEM files or disk WAL directories fail setup.
pub fn try_spawn_hot_exporter(
    cfg: &HotExportConfig,
) -> Result<(HotExporterHandle, tokio::task::JoinHandle<()>), ExporterInitError> {
    let traces_cfg = cfg.resolve_signal(cfg.traces.as_ref());
    let metrics_cfg = cfg.resolve_signal(cfg.metrics.as_ref());
    let logs_cfg = cfg.resolve_signal(cfg.logs.as_ref());

    let traces_client =
        ReloadableHttpClient::new(&traces_cfg.tls, traces_cfg.protocol == ExportProtocol::Grpc)?;
    let metrics_client = ReloadableHttpClient::new(
        &metrics_cfg.tls,
        metrics_cfg.protocol == ExportProtocol::Grpc,
    )?;
    let logs_client =
        ReloadableHttpClient::new(&logs_cfg.tls, logs_cfg.protocol == ExportProtocol::Grpc)?;

    let cap = cfg.queue_capacity.max(1);
    let (traces_tx, traces_rx) = mpsc::channel::<QueuedExport>(cap);
    let (metrics_tx, metrics_rx) = mpsc::channel::<QueuedExport>(cap);
    let (logs_tx, logs_rx) = mpsc::channel::<QueuedExport>(cap);
    let log_byte_budget = Arc::new(Semaphore::new(OUTBOUND_LOG_BYTE_BUDGET));
    let metrics = Arc::new(ExporterMetrics::default());

    let (traces_wal, metrics_wal, logs_wal) = open_signal_wals(&cfg.wal, &metrics.wal)?;
    let replay_interval = cfg.wal.replay_interval.as_duration();

    let signals = [DestSignal::Traces, DestSignal::Metrics, DestSignal::Logs];
    let reaches = (*cfg == HotExportConfig::default()).then(|| signals.map(Reach::new));
    let reach_of = |at: usize| reaches.as_ref().map(|all| Arc::clone(&all[at]));

    let t_task = spawn_signal_worker(
        traces_cfg,
        reach_of(0),
        traces_client.clone(),
        traces_rx,
        traces_wal,
        replay_interval,
        Arc::clone(&metrics),
        0x517C_C1B7_2722_0A95,
    );
    let m_task = spawn_signal_worker(
        metrics_cfg,
        reach_of(1),
        metrics_client.clone(),
        metrics_rx,
        metrics_wal,
        replay_interval,
        Arc::clone(&metrics),
        0x9E37_79B9_7F4A_7C15,
    );
    let l_task = spawn_signal_worker(
        logs_cfg,
        reach_of(2),
        logs_client.clone(),
        logs_rx,
        logs_wal,
        replay_interval,
        Arc::clone(&metrics),
        0xD1B5_4A32_D192_ED03,
    );

    let join_all = tokio::spawn(async move {
        let _ = tokio::join!(t_task, m_task, l_task);
    });

    Ok((
        HotExporterHandle {
            hot_enabled: cfg.enabled,
            traces_tx,
            metrics_tx,
            logs_tx,
            log_byte_budget,
            traces_client,
            metrics_client,
            logs_client,
            reaches,
            metrics,
            destinations: None,
        },
        join_all,
    ))
}

fn record_sent(metrics: &ExporterMetrics, job: &ExportJob) {
    match job.kind {
        ExportKind::Traces => {
            metrics.trace_batches_sent.fetch_add(1, Ordering::Relaxed);
            metrics
                .trace_spans_sent
                .fetch_add(job.item_count as u64, Ordering::Relaxed);
        }
        ExportKind::Metrics => {
            metrics.metric_batches_sent.fetch_add(1, Ordering::Relaxed);
        }
        ExportKind::Logs | ExportKind::EncodedLogs => {
            metrics.log_batches_sent.fetch_add(1, Ordering::Relaxed);
            metrics
                .log_records_sent
                .fetch_add(job.item_count as u64, Ordering::Relaxed);
        }
    }
}

/// The batches of the disk queue that are sent again, one after the other.
struct Replay {
    segment: u64,
    /// Those after the one that is on its way.
    left: std::vec::IntoIter<ExportJob>,
    /// How many of the segment have arrived.
    done: usize,
}

impl Replay {
    /// The next batch of the disk queue. What was sent to its end is deleted there.
    fn next(reading: &mut Option<Self>, wal: &mut DiskWal) -> Option<ExportJob> {
        loop {
            if let Some(mut now) = reading.take() {
                if let Some(job) = now.left.next() {
                    *reading = Some(now);
                    return Some(job);
                }
                if wal.ack_segment(now.segment).is_err() {
                    now.stop(wal);
                    return None;
                }
            }
            let (segment, mut jobs) = wal.read_oldest_segment().ok()??;
            let done = wal.progress_of(segment).min(jobs.len());
            jobs.drain(..done);
            *reading = Some(Self {
                segment,
                left: jobs.into_iter(),
                done,
            });
        }
    }

    /// Leave the rest for later.
    fn stop(self, wal: &mut DiskWal) {
        // (without it, some are sent twice after a restart)
        let _ = wal.checkpoint_segment_progress(self.segment, self.done);
    }
}

/// The endpoint does not want this batch, so sending it again does not help.
fn record_refused(metrics: &ExporterMetrics, job: &ExportJob, base_url: &str) {
    metrics.failed_batches.fetch_add(1, Ordering::Relaxed);
    EXPORT_FAIL_LOG.emit(
        LogLevel::Error,
        "hot_export_refused",
        &[
            ("signal", job.kind.signal().as_str()),
            ("items", &job.item_count.to_string()),
            ("endpoint", &without_secrets(base_url)),
        ],
    );
}

fn handle_export_outcome(
    job: &ExportJob,
    ok: bool,
    wal: &mut Option<DiskWal>,
    base_url: &str,
    task_metrics: &ExporterMetrics,
) {
    if ok {
        record_sent(task_metrics, job);
    } else if let Some(w) = wal.as_mut() {
        if w.append(job).is_ok() {
            WAL_SPILL_LOG.emit(
                LogLevel::Warn,
                "wal_spilled",
                &[("endpoint", &without_secrets(base_url))],
            );
        } else {
            task_metrics.failed_batches.fetch_add(1, Ordering::Relaxed);
        }
    } else {
        task_metrics.failed_batches.fetch_add(1, Ordering::Relaxed);
        let sig = match job.kind {
            ExportKind::Traces => "traces",
            ExportKind::Metrics => "metrics",
            ExportKind::Logs | ExportKind::EncodedLogs => "logs",
        };
        EXPORT_FAIL_LOG.emit(
            LogLevel::Warn,
            "hot_export_failed",
            &[("signal", sig), ("endpoint", &without_secrets(base_url))],
        );
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn spawn_signal_worker(
    target: ResolvedSignalExport,
    reach: Option<Arc<Reach>>,
    client_holder: ReloadableHttpClient,
    mut rx: mpsc::Receiver<QueuedExport>,
    mut wal: Option<DiskWal>,
    replay_interval: Duration,
    task_metrics: Arc<ExporterMetrics>,
    mut jitter_state: u64,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let parsed_headers: Arc<[(HeaderName, HeaderValue)]> = target
            .headers
            .iter()
            .filter_map(|(k, v)| {
                Some((
                    HeaderName::from_bytes(k.as_bytes()).ok()?,
                    HeaderValue::from_str(v).ok()?,
                ))
            })
            .collect::<Vec<_>>()
            .into();

        let base_url: Arc<str> = Arc::from(target.endpoint.trim_end_matches('/'));
        let req_timeout = target.timeout.as_duration();
        // What is on the disk goes next to the new batches, which may never pause.
        let mut replay: JoinSet<(QueuedExport, SendOutcome, u32)> = JoinSet::new();
        let mut reading: Option<Replay> = None;
        let mut replay_tick = tokio::time::interval(replay_interval);
        replay_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // With each batch, how often it was to be tried again.
        let mut in_flight: JoinSet<(QueuedExport, SendOutcome, u32)> = JoinSet::new();
        let mut rx_closed = false;
        let is_given_up = || reach.as_ref().is_some_and(|reach| reach.is_given_up());
        // The batch that is tried again and again while nothing answers.
        let mut probe: Option<QueuedExport> = None;
        let mut probe_tick = tokio::time::interval(PROBE_INTERVAL);
        probe_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut send = |queued: QueuedExport, max_retries: u32| {
            let client = client_holder.load();
            let url = Arc::clone(&base_url);
            let hdrs = Arc::clone(&parsed_headers);
            let m = Arc::clone(&task_metrics);
            let protocol = target.protocol;
            jitter_state ^= jitter_state >> 12;
            jitter_state ^= jitter_state << 25;
            jitter_state ^= jitter_state >> 27;
            let mut task_jitter = jitter_state.wrapping_mul(0x2545_F491_4F6C_DD1D);
            async move {
                let outcome = send_with_retries(
                    &client,
                    &url,
                    protocol,
                    &hdrs,
                    req_timeout,
                    max_retries,
                    &queued.job,
                    &m,
                    &mut task_jitter,
                )
                .await;
                (queued, outcome, max_retries)
            }
        };

        loop {
            if rx_closed && in_flight.is_empty() && replay.is_empty() {
                break;
            }
            tokio::select! {
                maybe_job = rx.recv(), if !rx_closed && in_flight.len() < MAX_IN_FLIGHT_EXPORTS => {
                    let Some(queued) = maybe_job else {
                        rx_closed = true;
                        continue;
                    };
                    if is_given_up() {
                        handle_export_outcome(&queued.job, false, &mut wal, &base_url, &task_metrics);
                        continue;
                    }
                    in_flight.spawn(send(queued, target.max_retries));
                }
                Some(joined) = in_flight.join_next(), if !in_flight.is_empty() => {
                    if let Ok((mut queued, outcome, max_retries)) = joined {
                        if let Some(reach) = &reach {
                            reach.note(outcome, &base_url);
                        }
                        if probe.is_none() && !rx_closed && is_given_up() {
                            // It may wait forever, and a large batch needs the whole budget.
                            queued.permit = None;
                            probe = Some(queued);
                            continue;
                        }
                        let ok = outcome == SendOutcome::Ok;
                        let is_final = ok || outcome == SendOutcome::PermanentFail;
                        if !is_final && max_retries < target.max_retries {
                            // The endpoint is there now, so this batch gets all its tries.
                            in_flight.spawn(send(queued, target.max_retries));
                            continue;
                        }
                        if outcome == SendOutcome::PermanentFail && wal.is_some() {
                            record_refused(&task_metrics, &queued.job, &base_url);
                            continue;
                        }
                        handle_export_outcome(&queued.job, ok, &mut wal, &base_url, &task_metrics);
                    }
                }
                _ = probe_tick.tick(), if probe.is_some() && !rx_closed => {
                    if let Some(queued) = probe.take() {
                        in_flight.spawn(send(queued, 0));
                    }
                }
                _ = replay_tick.tick(), if !rx_closed && replay.is_empty() && wal.as_ref().is_some_and(DiskWal::has_pending) => {
                    if let Some(job) = wal.as_mut().and_then(|wal| Replay::next(&mut reading, wal)) {
                        replay.spawn(send(QueuedExport { job, permit: None }, target.max_retries.min(1)));
                    }
                }
                Some(joined) = replay.join_next(), if !replay.is_empty() => {
                    let (Some(wal), Some(mut now)) = (wal.as_mut(), reading.take()) else {
                        continue;
                    };
                    match joined {
                        Ok((arrived, SendOutcome::Ok, _)) => record_sent(&task_metrics, &arrived.job),
                        // It would hold up all others for good.
                        Ok((refused, SendOutcome::PermanentFail, _)) => {
                            record_refused(&task_metrics, &refused.job, &base_url);
                        }
                        _ => {
                            now.stop(wal);
                            continue;
                        }
                    }
                    now.done += 1;
                    if rx_closed {
                        now.stop(wal);
                        continue;
                    }
                    reading = Some(now);
                    if let Some(job) = Replay::next(&mut reading, wal) {
                        replay.spawn(send(QueuedExport { job, permit: None }, target.max_retries.min(1)));
                    }
                }
            }
        }
        if let Some(queued) = probe {
            handle_export_outcome(&queued.job, false, &mut wal, &base_url, &task_metrics);
        }
    })
}

#[allow(clippy::too_many_arguments)]
async fn send_with_retries(
    client: &HallowHttpClient,
    base_url: &str,
    protocol: ExportProtocol,
    headers: &[(HeaderName, HeaderValue)],
    req_timeout: Duration,
    max_retries: u32,
    job: &ExportJob,
    metrics: &ExporterMetrics,
    jitter_state: &mut u64,
) -> SendOutcome {
    let uri = target_uri(base_url, protocol, job.kind);
    let body_bytes = match protocol {
        ExportProtocol::Grpc => encode_grpc_frame(&job.payload),
        ExportProtocol::Http => job.payload.clone(),
    };
    let content_type = match protocol {
        ExportProtocol::Grpc => "application/grpc",
        ExportProtocol::Http => "application/x-protobuf",
    };

    let mut attempt = 0;
    loop {
        let outcome = send_once(
            client,
            &uri,
            content_type,
            protocol,
            headers,
            body_bytes.clone(),
            req_timeout,
        )
        .await;

        let is_final = matches!(outcome, SendOutcome::Ok | SendOutcome::PermanentFail);
        if is_final || attempt == max_retries {
            return outcome;
        }
        metrics.retries.fetch_add(1, Ordering::Relaxed);
        let delay = backoff_delay(attempt, jitter_state);
        tokio::time::sleep(delay).await;
        attempt += 1;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SendOutcome {
    Ok,
    RetryableFail,
    PermanentFail,
    /// No connection, or no answer in time. This is tried again too.
    NoAnswer,
}

async fn send_once(
    client: &HallowHttpClient,
    uri: &str,
    content_type: &'static str,
    protocol: ExportProtocol,
    headers: &[(HeaderName, HeaderValue)],
    body_bytes: Bytes,
    req_timeout: Duration,
) -> SendOutcome {
    let mut req_builder = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(CONTENT_TYPE, content_type);

    if protocol == ExportProtocol::Grpc {
        req_builder = req_builder.header("te", "trailers");
    }
    for (k, v) in headers {
        req_builder = req_builder.header(k, v);
    }

    let Ok(req) = req_builder.body(Full::new(body_bytes)) else {
        return SendOutcome::PermanentFail;
    };

    let Ok(Ok(resp)) = timeout(req_timeout, client.request(req)).await else {
        return SendOutcome::NoAnswer;
    };

    let status = resp.status().as_u16();
    // (a token or an address that is wrong can be put right)
    if matches!(status, 401 | 403 | 404 | 408 | 429) || status >= 500 {
        return SendOutcome::RetryableFail;
    }
    if status >= 300 {
        return SendOutcome::PermanentFail;
    }

    if protocol == ExportProtocol::Grpc {
        // Check optional header grpc-status or HTTP/2 trailer grpc-status.
        if let Some(gs) = resp
            .headers()
            .get("grpc-status")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u32>().ok())
        {
            return classify_grpc_status(gs);
        }
        let Ok(Ok(collected)) = timeout(req_timeout, resp.into_body().collect()).await else {
            return SendOutcome::RetryableFail;
        };
        if let Some(trailers) = collected.trailers()
            && let Some(gs) = trailers
                .get("grpc-status")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u32>().ok())
        {
            return classify_grpc_status(gs);
        }
        // Every answer has a status. Without it the request was cut off on its way.
        return SendOutcome::RetryableFail;
    }

    SendOutcome::Ok
}

fn classify_grpc_status(code: u32) -> SendOutcome {
    match code {
        0 => SendOutcome::Ok,
        // UNAVAILABLE(14), RESOURCE_EXHAUSTED(8), DEADLINE_EXCEEDED(4), ABORTED(10), INTERNAL(13),
        // and what can be put right: PERMISSION_DENIED(7), UNIMPLEMENTED(12), UNAUTHENTICATED(16)
        4 | 7 | 8 | 10 | 12 | 13 | 14 | 16 => SendOutcome::RetryableFail,
        _ => SendOutcome::PermanentFail,
    }
}

fn target_uri(base_url: &str, protocol: ExportProtocol, kind: ExportKind) -> String {
    match (protocol, kind) {
        (ExportProtocol::Grpc, ExportKind::Traces) => {
            format!("{base_url}/opentelemetry.proto.collector.trace.v1.TraceService/Export")
        }
        (ExportProtocol::Grpc, ExportKind::Metrics) => {
            format!("{base_url}/opentelemetry.proto.collector.metrics.v1.MetricsService/Export")
        }
        (ExportProtocol::Grpc, ExportKind::Logs | ExportKind::EncodedLogs) => {
            format!("{base_url}/opentelemetry.proto.collector.logs.v1.LogsService/Export")
        }
        (ExportProtocol::Http, ExportKind::Traces) => {
            if base_url.ends_with("/v1/traces") {
                base_url.to_owned()
            } else {
                format!("{base_url}/v1/traces")
            }
        }
        (ExportProtocol::Http, ExportKind::Metrics) => {
            if base_url.ends_with("/v1/metrics") {
                base_url.to_owned()
            } else {
                format!("{base_url}/v1/metrics")
            }
        }
        (ExportProtocol::Http, ExportKind::Logs | ExportKind::EncodedLogs) => {
            if base_url.ends_with("/v1/logs") {
                base_url.to_owned()
            } else {
                format!("{base_url}/v1/logs")
            }
        }
    }
}

fn backoff_delay(attempt: u32, rng: &mut u64) -> Duration {
    // Simple xorshift64* full jitter between 5ms and min(1000ms, 20ms * 2^attempt)
    *rng ^= *rng >> 12;
    *rng ^= *rng << 25;
    *rng ^= *rng >> 27;
    let rand_val = rng.wrapping_mul(0x2545_F491_4F6C_DD1D);
    let cap_ms = (20u64.saturating_mul(1u64 << attempt.min(6))).min(1_000);
    let jitter_ms = 5 + (rand_val % cap_ms.max(1));
    Duration::from_millis(jitter_ms)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn a_refused_batch_does_not_hold_up_the_disk_queue() {
        let dir = std::env::temp_dir().join(format!("hallow-hot-wal-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let metrics = Arc::new(ExporterMetrics::default());
        let mib = 1024 * 1024;
        let mut wal = DiskWal::open(dir.clone(), mib, mib, Arc::clone(&metrics.wal)).unwrap();
        for text in ["refused", "sent", "later", "last"] {
            let payload = Bytes::from(text);
            let job = ExportJob {
                kind: ExportKind::Traces,
                payload,
                item_count: 1,
            };
            wal.append(&job).unwrap();
        }
        let tries = AtomicU64::new(0);
        let (url, requests) = crate::test_server::start_with(move |body| {
            let status = match body {
                // A batch that came just now is on its way all the time.
                "new" => 0,
                "refused" => 400,
                "later" if tries.fetch_add(1, Ordering::Relaxed) < 2 => 503,
                _ => 200,
            };
            (status, String::new())
        })
        .await;
        let cfg = HotExportConfig {
            endpoint: url,
            protocol: ExportProtocol::Http,
            timeout: crate::config::HumanDuration::from_duration(Duration::from_secs(3)),
            max_retries: 1,
            ..Default::default()
        };
        let (queue, jobs) = mpsc::channel(4);
        let new = ExportJob {
            kind: ExportKind::Traces,
            payload: Bytes::from_static(b"new"),
            item_count: 1,
        };
        let new = QueuedExport {
            job: new,
            permit: None,
        };
        assert!(queue.send(new).await.is_ok());
        let worker = spawn_signal_worker(
            cfg.resolve_signal(None),
            None,
            ReloadableHttpClient::new(&cfg.tls, false).unwrap(),
            jobs,
            Some(wal),
            Duration::from_millis(50),
            Arc::clone(&metrics),
            7,
        );
        let replayed = || metrics.wal.replayed_batches.load(Ordering::Relaxed);
        for _ in 0..500 {
            if replayed() == 4 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(replayed(), 4);
        drop(queue);
        worker.await.unwrap();
        let seen = requests.lock().unwrap();
        let seen = seen.iter().map(|(_, body)| body.as_str());
        // (the third is tried twice before it waits, and nothing is sent again after that)
        assert_eq!(
            seen.filter(|body| *body != "new").collect::<Vec<_>>(),
            ["refused", "sent", "later", "later", "later", "last"]
        );
        assert_eq!(metrics.failed_batches.load(Ordering::Relaxed), 1);
        assert_eq!(metrics.trace_batches_sent.load(Ordering::Relaxed), 3);
        // The new one had no answer, so it is on the disk now.
        let mut wal = DiskWal::open(dir.clone(), mib, mib, Arc::default()).unwrap();
        let (_, left) = wal.read_oldest_segment().unwrap().unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].payload, "new");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn uri_and_grpc_status_classification_are_accurate() {
        assert_eq!(
            target_uri(
                "http://127.0.0.1:4317",
                ExportProtocol::Grpc,
                ExportKind::Traces
            ),
            "http://127.0.0.1:4317/opentelemetry.proto.collector.trace.v1.TraceService/Export"
        );
        assert_eq!(
            target_uri(
                "http://127.0.0.1:4317",
                ExportProtocol::Grpc,
                ExportKind::Metrics
            ),
            "http://127.0.0.1:4317/opentelemetry.proto.collector.metrics.v1.MetricsService/Export"
        );
        assert_eq!(
            target_uri(
                "http://127.0.0.1:4317",
                ExportProtocol::Grpc,
                ExportKind::Logs
            ),
            "http://127.0.0.1:4317/opentelemetry.proto.collector.logs.v1.LogsService/Export"
        );
        assert_eq!(
            target_uri(
                "http://127.0.0.1:4318",
                ExportProtocol::Http,
                ExportKind::Logs
            ),
            "http://127.0.0.1:4318/v1/logs"
        );
        assert_eq!(
            target_uri(
                "http://127.0.0.1:4318",
                ExportProtocol::Http,
                ExportKind::Traces
            ),
            "http://127.0.0.1:4318/v1/traces"
        );
        assert_eq!(
            target_uri(
                "http://127.0.0.1:4318/v1/traces",
                ExportProtocol::Http,
                ExportKind::Traces
            ),
            "http://127.0.0.1:4318/v1/traces"
        );
        assert_eq!(
            target_uri(
                "http://127.0.0.1:4318",
                ExportProtocol::Http,
                ExportKind::Metrics
            ),
            "http://127.0.0.1:4318/v1/metrics"
        );
        assert_eq!(
            target_uri(
                "http://127.0.0.1:4318/v1/metrics",
                ExportProtocol::Http,
                ExportKind::Metrics
            ),
            "http://127.0.0.1:4318/v1/metrics"
        );

        assert_eq!(classify_grpc_status(0), SendOutcome::Ok);
        assert_eq!(classify_grpc_status(14), SendOutcome::RetryableFail);
        assert_eq!(classify_grpc_status(8), SendOutcome::RetryableFail);
        assert_eq!(classify_grpc_status(3), SendOutcome::PermanentFail);

        let mut rng = 12345u64;
        for attempt in 0..8 {
            let d = backoff_delay(attempt, &mut rng);
            assert!(d >= Duration::from_millis(5) && d <= Duration::from_millis(1_005));
        }

        let wal_err = ExporterInitError::Wal(std::io::Error::other("disk"));
        assert!(wal_err.to_string().contains("disk"));
        let tls_err = ExporterInitError::from(TlsError::BuildConfig("bad".to_owned()));
        assert!(!tls_err.to_string().is_empty());
    }

    /// The default endpoint is on also when nothing runs there. It made all logs wait.
    #[tokio::test]
    async fn logs_do_not_wait_for_a_default_endpoint_that_never_answered() {
        let reach = Reach::new(DestSignal::Logs);
        assert!(!reach.is_nobody());
        reach.note(SendOutcome::NoAnswer, "http://127.0.0.1:1");
        assert!(reach.is_nobody() && !reach.is_given_up());

        let destinations = |enabled| {
            let out = crate::destinations::DestinationConfig {
                name: "out".to_owned(),
                enabled: true,
                endpoint: "http://127.0.0.1:1".to_owned(),
                ..Default::default()
            };
            let cfg = crate::destinations::DestinationsConfig {
                enabled,
                destinations: vec![out],
                ..Default::default()
            };
            Arc::new(DestinationRouter::spawn(&cfg).unwrap())
        };
        // (destinations can come later, from the console)
        let (router, rx) = watch::channel(destinations(false));
        reach.destinations.set(rx).unwrap();
        assert!(!reach.is_given_up());
        router.send(destinations(true)).unwrap();
        assert!(reach.is_given_up());
        reach.note(SendOutcome::RetryableFail, "http://127.0.0.1:1");
        assert!(!reach.is_nobody());
        reach.note(SendOutcome::NoAnswer, "http://127.0.0.1:1");
        assert!(!reach.is_nobody(), "it has answered before");

        // Another endpoint, or any other setting, is one that somebody wants.
        for (retries, is_default) in [(5, true), (4, false)] {
            let cfg = HotExportConfig {
                max_retries: retries,
                ..Default::default()
            };
            let (handle, task) = try_spawn_hot_exporter(&cfg).unwrap();
            assert_eq!(handle.reaches.is_some(), is_default);
            // Each signal finds out for itself, so that one of them always tries.
            for signal in [DestSignal::Logs, DestSignal::Metrics, DestSignal::Traces] {
                assert_eq!(handle.reach(signal).is_some(), is_default);
            }
            drop(handle);
            task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn a_batch_waits_for_the_first_answer_and_the_others_do_not() {
        // (other tests take any port, and then get one above 32767)
        let port = (20_000..)
            .find_map(|port| std::net::TcpListener::bind(("127.0.0.1", port)).ok())
            .unwrap();
        let addr = port.local_addr().unwrap();
        drop(port);
        let cfg = HotExportConfig {
            endpoint: format!("http://{addr}"),
            protocol: ExportProtocol::Http,
            ..Default::default()
        };
        let out = crate::destinations::DestinationConfig {
            name: "out".to_owned(),
            enabled: true,
            endpoint: "http://127.0.0.1:1".to_owned(),
            ..Default::default()
        };
        let destinations = crate::destinations::DestinationsConfig {
            enabled: true,
            destinations: vec![out],
            ..Default::default()
        };
        let router = Arc::new(DestinationRouter::spawn(&destinations).unwrap());
        let reach = Reach::new(DestSignal::Logs);
        reach.destinations.set(watch::channel(router).1).unwrap();
        let metrics = Arc::new(ExporterMetrics::default());
        let (queue, jobs) = mpsc::channel(4);
        let worker = spawn_signal_worker(
            cfg.resolve_signal(None),
            Some(Arc::clone(&reach)),
            ReloadableHttpClient::new(&cfg.tls, false).unwrap(),
            jobs,
            None,
            Duration::from_secs(1),
            Arc::clone(&metrics),
            7,
        );
        let budget = Arc::new(Semaphore::new(4));
        let send = async |item_count| {
            let job = ExportJob {
                kind: ExportKind::Logs,
                payload: Bytes::from_static(b"logs"),
                item_count,
            };
            queue_logs(&queue, &budget, job).await
        };
        assert!(send(1).await);
        while !reach.is_nobody() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let started = tokio::time::Instant::now();
        for _ in 0..1000 {
            assert!(send(10).await, "each of them needs the whole budget");
        }
        assert!(started.elapsed() < Duration::from_millis(500));

        let server = tokio::net::TcpListener::bind(addr).await.unwrap();
        let answers = tokio::spawn(async move {
            // It is not ready at first.
            let answered = Arc::new(AtomicU64::new(0));
            loop {
                let (mut stream, _) = server.accept().await.unwrap();
                let answered = Arc::clone(&answered);
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut request = [0; 4096];
                    while stream.read(&mut request).await.is_ok_and(|len| len > 0) {
                        let status = match answered.fetch_add(1, Ordering::Relaxed) {
                            0 => "503 Service Unavailable",
                            _ => "200 OK",
                        };
                        let answer = format!("HTTP/1.1 {status}\r\ncontent-length: 0\r\n\r\n");
                        stream.write_all(answer.as_bytes()).await.unwrap();
                    }
                });
            }
        });
        while reach.is_nobody() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(send(100).await);
        drop(queue);
        worker.await.unwrap();
        answers.abort();
        let count = |n: &AtomicU64| n.load(Ordering::Relaxed);
        assert_eq!(count(&metrics.log_records_sent), 101);
        assert_eq!(count(&metrics.failed_batches), 1000);
    }

    #[tokio::test]
    async fn a_full_queue_of_hot_export_takes_nothing_from_the_destinations() {
        let (silent, _) = crate::test_server::start_with(|_| (0, String::new())).await;
        let (good, seen) = crate::test_server::start(vec![(200, String::new())]).await;
        let cfg = HotExportConfig {
            endpoint: silent,
            protocol: ExportProtocol::Http,
            queue_capacity: 1,
            ..Default::default()
        };
        let (handle, task) = try_spawn_hot_exporter(&cfg).unwrap();
        let out = crate::destinations::DestinationConfig {
            name: "out".to_owned(),
            kind: crate::destinations::DestinationKind::OtlpHttp,
            endpoint: good,
            compression: "none".to_owned(),
            ..Default::default()
        };
        let destinations = crate::destinations::DestinationsConfig {
            enabled: true,
            destinations: vec![out],
            routes: Vec::new(),
        };
        let router = Arc::new(DestinationRouter::spawn(&destinations).unwrap());
        let handle = handle.with_destinations(Arc::clone(&router));
        let mut metrics = crate::sources::OtlpMetricBatchEncoder::new("test", b"shop");
        metrics.push_gauge_or_sum(b"cpu", false, 1, 1.0, &[]);
        let (payload, _) = metrics.finish().unwrap();
        let job = || ExportJob {
            kind: ExportKind::Metrics,
            payload: payload.clone(),
            item_count: 1,
        };
        // (some go together)
        let arrived = || {
            let seen = seen.lock().unwrap();
            let bodies = seen.iter().map(|(_, body)| body.matches("cpu").count());
            bodies.sum::<usize>()
        };
        // Who hears that it is full sends it again, so the others get it only then.
        let mut taken = 0;
        while handle.try_enqueue(job()) {
            tokio::task::yield_now().await;
            taken += 1;
            assert!(taken < 10_000);
        }
        let wait_for = async |count| {
            for _ in 0..500 {
                if arrived() == count {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(arrived(), count);
        };
        wait_for(taken).await;
        assert!(!handle.try_enqueue(job()));
        // Nobody sends this one again.
        assert!(handle.enqueue_once(job()));
        wait_for(taken + 1).await;
        // And here nobody has room for it.
        let (alone, other) = try_spawn_hot_exporter(&cfg).unwrap();
        while alone.enqueue_once(job()) {
            tokio::task::yield_now().await;
            taken += 1;
            assert!(taken < 10_000);
        }
        other.abort();
        task.abort();
    }

    #[tokio::test]
    async fn disabled_hot_export_routes_all_three_signals_to_destinations() {
        let cfg = HotExportConfig {
            enabled: false,
            ..Default::default()
        };
        let (handle, task) = try_spawn_hot_exporter(&cfg).unwrap();
        let prep = handle.prepare_tls_reload(&cfg).unwrap();
        assert!(format!("{prep:?}").contains("PreparedExporterTls"));
        handle.commit_tls_reload(prep);

        let router = Arc::new(
            DestinationRouter::spawn(&crate::destinations::DestinationsConfig {
                enabled: true,
                destinations: vec![crate::destinations::DestinationConfig {
                    name: "sink1".to_owned(),
                    kind: crate::destinations::DestinationKind::OtlpHttp,
                    endpoint: "http://127.0.0.1:1".to_owned(),
                    max_retries: 0,
                    timeout_ms: 100,
                    ..Default::default()
                }],
                routes: Vec::new(),
            })
            .unwrap(),
        );
        let handle = handle.with_destinations(Arc::clone(&router));
        for kind in [ExportKind::Traces, ExportKind::Metrics, ExportKind::Logs] {
            assert!(handle.try_enqueue(ExportJob {
                kind,
                payload: Bytes::from_static(b"x"),
                item_count: 1,
            }));
            assert!(
                handle
                    .enqueue_backpressured(ExportJob {
                        kind,
                        payload: Bytes::from_static(b"x"),
                        item_count: 1,
                    })
                    .await
            );
        }
        drop(handle);
        let _ = task.await;
        router.shutdown().await;
    }
}
