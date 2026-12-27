//! Resilient Hot OTLP batch exporter (gRPC HTTP/2 and HTTP/protobuf) with
//! bounded retry queue, exponential backoff + jitter, and non-blocking circuit breaking.

use crate::config::{ExportProtocol, HotExportConfig, LogLevel, ResolvedSignalExport};
use crate::destinations::{DestSignal, DestinationRouter};
use crate::framer::encode_grpc_frame;
use crate::obslog::RateLimitedLog;
use crate::tls::{HallowHttpClient, ReloadableHttpClient, TlsError};
use crate::wal::{DiskWal, WalMetrics};
use crate::wire::peek_first_resource_service_name;
use bytes::Bytes;
use http::header::{CONTENT_TYPE, HeaderName, HeaderValue};
use http::{Method, Request};
use http_body_util::{BodyExt, Full};
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::timeout;

const MAX_IN_FLIGHT_EXPORTS: usize = 16;
const OUTBOUND_LOG_BYTE_BUDGET: usize = 32 * 1024 * 1024;

#[derive(Debug)]
struct QueuedExport {
    job: ExportJob,
    _permit: Option<OwnedSemaphorePermit>,
}

static EXPORT_FAIL_LOG: RateLimitedLog = RateLimitedLog::new();
static WAL_SPILL_LOG: RateLimitedLog = RateLimitedLog::new();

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
    metrics: Arc<ExporterMetrics>,
    destinations: Option<watch::Receiver<Arc<DestinationRouter>>>,
}

/// Hands logs to the exporter only, and does not keep it running.
#[derive(Debug, Clone)]
pub struct LogExporter {
    queue: mpsc::WeakSender<QueuedExport>,
    byte_budget: Arc<Semaphore>,
    metrics: Arc<ExporterMetrics>,
}

impl LogExporter {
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
        _permit: Some(permit),
    };
    queue.send(job).await.is_ok()
}

impl HotExporterHandle {
    /// The part of the exporter that takes logs, if it is on.
    pub fn logs(&self) -> Option<LogExporter> {
        self.hot_enabled.then(|| LogExporter {
            queue: self.logs_tx.downgrade(),
            byte_budget: Arc::clone(&self.log_byte_budget),
            metrics: Arc::clone(&self.metrics),
        })
    }

    /// Attach a static multi-destination isolated fan-out router.
    #[must_use]
    pub fn with_destinations(mut self, router: Arc<DestinationRouter>) -> Self {
        if router.is_enabled() {
            let (_tx, rx) = watch::channel(router);
            self.destinations = Some(rx);
        } else {
            self.destinations = None;
        }
        self
    }

    /// Attach a zero-downtime hot-reloadable destination router watch channel.
    #[must_use]
    pub fn with_reloadable_destinations(
        mut self,
        rx: watch::Receiver<Arc<DestinationRouter>>,
    ) -> Self {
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
        let sig = match kind {
            ExportKind::Traces => DestSignal::Traces,
            ExportKind::Metrics => DestSignal::Metrics,
            ExportKind::Logs | ExportKind::EncodedLogs => DestSignal::Logs,
        };
        let svc = std::str::from_utf8(peek_first_resource_service_name(payload)).unwrap_or("");
        router.would_reject_wal_full(sig, svc, payload.len(), in_flight_ingress_bytes)
    }

    fn dispatch_to_destinations(&self, job: &ExportJob) {
        if let Some(ref rx) = self.destinations {
            let router = rx.borrow();
            if router.is_enabled() {
                let sig = match job.kind {
                    ExportKind::Traces => DestSignal::Traces,
                    ExportKind::Metrics => DestSignal::Metrics,
                    ExportKind::Logs | ExportKind::EncodedLogs => DestSignal::Logs,
                };
                let svc = std::str::from_utf8(peek_first_resource_service_name(&job.payload))
                    .unwrap_or("");
                router.dispatch(sig, svc, &job.payload);
            }
        }
    }

    /// Non-blocking enqueue into the signal's isolated outbound channel; if downstream is stalled
    /// and that signal's queue is full, increments `dropped_queue_full` and returns `false`
    /// without stalling ingress or affecting the other two telemetry signals.
    pub fn try_enqueue(&self, job: ExportJob) -> bool {
        if self.destinations_would_reject_wal_full(job.kind, &job.payload, 0) {
            self.metrics
                .dropped_queue_full
                .fetch_add(1, Ordering::Relaxed);
            return false;
        }
        self.dispatch_to_destinations(&job);
        if !self.hot_enabled {
            return true;
        }
        let (tx, permit) = match job.kind {
            ExportKind::Traces => (&self.traces_tx, None),
            ExportKind::Metrics => (&self.metrics_tx, None),
            ExportKind::Logs | ExportKind::EncodedLogs => {
                let cost = u32::try_from(job.payload.len().clamp(1, OUTBOUND_LOG_BYTE_BUDGET))
                    .unwrap_or(u32::MAX);
                let Ok(p) = Arc::clone(&self.log_byte_budget).try_acquire_many_owned(cost) else {
                    self.metrics
                        .dropped_queue_full
                        .fetch_add(1, Ordering::Relaxed);
                    return false;
                };
                (&self.logs_tx, Some(p))
            }
        };
        if tx
            .try_send(QueuedExport {
                job,
                _permit: permit,
            })
            .is_ok()
        {
            true
        } else {
            self.metrics
                .dropped_queue_full
                .fetch_add(1, Ordering::Relaxed);
            false
        }
    }

    async fn dispatch_to_destinations_backpressured(&self, job: &ExportJob) {
        let router = self
            .destinations
            .as_ref()
            .map(|rx| Arc::clone(&*rx.borrow()));
        if let Some(router) = router
            && router.is_enabled()
        {
            let sig = match job.kind {
                ExportKind::Traces => DestSignal::Traces,
                ExportKind::Metrics => DestSignal::Metrics,
                ExportKind::Logs | ExportKind::EncodedLogs => DestSignal::Logs,
            };
            let svc =
                std::str::from_utf8(peek_first_resource_service_name(&job.payload)).unwrap_or("");
            router.dispatch_backpressured(sig, svc, &job.payload).await;
        }
    }

    /// Backpressured async enqueue bounding total queued + in-flight outbound log payload bytes
    /// to `OUTBOUND_LOG_BYTE_BUDGET` (`32 MiB`) so tight `MemoryMax` containers never OOM under
    /// sustained multi-million-log transform bursts.
    pub async fn enqueue_backpressured(&self, job: ExportJob) -> bool {
        self.dispatch_to_destinations_backpressured(&job).await;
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
                let job = QueuedExport { job, _permit: None };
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

    let t_task = spawn_signal_worker(
        traces_cfg,
        traces_client.clone(),
        traces_rx,
        traces_wal,
        replay_interval,
        Arc::clone(&metrics),
        0x517C_C1B7_2722_0A95,
    );
    let m_task = spawn_signal_worker(
        metrics_cfg,
        metrics_client.clone(),
        metrics_rx,
        metrics_wal,
        replay_interval,
        Arc::clone(&metrics),
        0x9E37_79B9_7F4A_7C15,
    );
    let l_task = spawn_signal_worker(
        logs_cfg,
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

#[allow(clippy::too_many_arguments)]
async fn replay_pending_wal(
    wal: &mut DiskWal,
    client: &HallowHttpClient,
    base_url: &str,
    protocol: ExportProtocol,
    headers: &[(HeaderName, HeaderValue)],
    req_timeout: Duration,
    max_retries: u32,
    metrics: &ExporterMetrics,
    jitter_state: &mut u64,
) {
    for _ in 0..8usize {
        let Ok(Some((seg_id, jobs))) = wal.read_oldest_segment() else {
            break;
        };
        if jobs.is_empty() {
            wal.commit_segment(seg_id);
            continue;
        }
        let mut failed_idx = None;
        for (idx, job) in jobs.iter().enumerate() {
            let ok = send_with_retries(
                client,
                base_url,
                protocol,
                headers,
                req_timeout,
                max_retries.min(1),
                job,
                metrics,
                jitter_state,
            )
            .await;
            if ok {
                record_sent(metrics, job);
                metrics.wal.replayed_batches.fetch_add(1, Ordering::Relaxed);
            } else {
                failed_idx = Some(idx);
                break;
            }
        }
        if let Some(idx) = failed_idx {
            if idx > 0 {
                for rem in &jobs[idx..] {
                    let _ = wal.append(rem);
                }
                wal.commit_segment(seg_id);
            }
            break;
        }
        wal.commit_segment(seg_id);
    }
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
            WAL_SPILL_LOG.emit(LogLevel::Warn, "wal_spilled", &[("endpoint", base_url)]);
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
            &[("signal", sig), ("endpoint", base_url)],
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_signal_worker(
    target: ResolvedSignalExport,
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
        let mut replay_tick = tokio::time::interval(replay_interval);
        replay_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut in_flight: JoinSet<(QueuedExport, bool)> = JoinSet::new();
        let mut rx_closed = false;

        loop {
            if rx_closed && in_flight.is_empty() {
                break;
            }
            tokio::select! {
                maybe_job = rx.recv(), if !rx_closed && in_flight.len() < MAX_IN_FLIGHT_EXPORTS => {
                    let Some(queued) = maybe_job else {
                        rx_closed = true;
                        continue;
                    };
                    let client = client_holder.load();
                    let url = Arc::clone(&base_url);
                    let hdrs = Arc::clone(&parsed_headers);
                    let m = Arc::clone(&task_metrics);
                    let protocol = target.protocol;
                    let max_retries = target.max_retries;
                    jitter_state ^= jitter_state >> 12;
                    jitter_state ^= jitter_state << 25;
                    jitter_state ^= jitter_state >> 27;
                    let mut task_jitter = jitter_state.wrapping_mul(0x2545_F491_4F6C_DD1D);
                    in_flight.spawn(async move {
                        let ok = send_with_retries(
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
                        (queued, ok)
                    });
                }
                Some(joined) = in_flight.join_next(), if !in_flight.is_empty() => {
                    if let Ok((queued, ok)) = joined {
                        handle_export_outcome(&queued.job, ok, &mut wal, &base_url, &task_metrics);
                    }
                }
                _ = replay_tick.tick(), if !rx_closed && in_flight.is_empty() && wal.as_ref().is_some_and(DiskWal::has_pending) => {
                    if let Some(ref mut w) = wal {
                        let client = client_holder.load();
                        replay_pending_wal(
                            w,
                            &client,
                            &base_url,
                            target.protocol,
                            &parsed_headers,
                            req_timeout,
                            target.max_retries,
                            &task_metrics,
                            &mut jitter_state,
                        )
                        .await;
                    }
                }
            }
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
) -> bool {
    let uri = target_uri(base_url, protocol, job.kind);
    let body_bytes = match protocol {
        ExportProtocol::Grpc => encode_grpc_frame(&job.payload),
        ExportProtocol::Http => job.payload.clone(),
    };
    let content_type = match protocol {
        ExportProtocol::Grpc => "application/grpc",
        ExportProtocol::Http => "application/x-protobuf",
    };

    for attempt in 0..=max_retries {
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

        match outcome {
            SendOutcome::Ok => return true,
            SendOutcome::PermanentFail => return false,
            SendOutcome::RetryableFail => {
                if attempt == max_retries {
                    return false;
                }
                metrics.retries.fetch_add(1, Ordering::Relaxed);
                let delay = backoff_delay(attempt, jitter_state);
                tokio::time::sleep(delay).await;
            }
        }
    }

    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SendOutcome {
    Ok,
    RetryableFail,
    PermanentFail,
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

    let Ok(resp_res) = timeout(req_timeout, client.request(req)).await else {
        return SendOutcome::RetryableFail;
    };
    let Ok(resp) = resp_res else {
        return SendOutcome::RetryableFail;
    };

    let status = resp.status().as_u16();
    if status == 429 || status >= 500 {
        return SendOutcome::RetryableFail;
    }
    if status >= 400 {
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
    }

    SendOutcome::Ok
}

fn classify_grpc_status(code: u32) -> SendOutcome {
    match code {
        0 => SendOutcome::Ok,
        // UNAVAILABLE(14), RESOURCE_EXHAUSTED(8), DEADLINE_EXCEEDED(4), ABORTED(10), INTERNAL(13)
        4 | 8 | 10 | 13 | 14 => SendOutcome::RetryableFail,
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
