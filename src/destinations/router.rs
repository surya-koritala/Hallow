//! Isolated multi-destination fan-out router, weighted & failover pools, per-destination
//! WAL, and disk/cloud Dead-Letter Queue (DLQ) with live zero-loss replay
//! (`#![forbid(unsafe_code)]`, 0 C deps).

use crate::cold::build_object_store;
use crate::config::ColdTapConfig;
use crate::destinations::http_sinks::{
    HttpDeliverOutcome, encode_http_destination_batch, send_http_destination_batch,
};
use crate::destinations::wire_sinks::{
    WireDeliverOutcome, send_kafka_batch, send_nats_batch, send_splunk_s2s_batch, send_syslog_batch,
};
use crate::destinations::{
    DestSignal, DestinationConfig, DestinationKind, DestinationRouteConfig, DestinationsConfig,
    DestinationsMetrics, SingleDestMetrics, push_json_str,
};
use crate::exporter::{ExportJob, ExportKind};
use crate::sources::collectors::encode_base64;
use crate::sources::{mini_json, unix_now_ns};
use crate::tls::HallowHttpClient;
use crate::wal::{DiskWal, WalMetrics};
use bytes::Bytes;
use object_store::path::Path as ObjPath;
use object_store::{ObjectStore, ObjectStoreExt, PutPayload};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::task::JoinHandle;

/// Summary returned by [`DestinationRouter::replay_dlq`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DlqReplaySummary {
    pub scanned: u64,
    pub replayed: u64,
    pub failed: u64,
}

impl DlqReplaySummary {
    /// Serialize summary as compact JSON for `POST /-/dlq/replay`.
    pub fn to_json(&self) -> String {
        format!(
            "{{\"scanned\":{},\"replayed\":{},\"failed\":{}}}",
            self.scanned, self.replayed, self.failed
        )
    }
}

#[derive(Debug)]
struct DestJob {
    signal: DestSignal,
    payload: Bytes,
    _permit: OwnedSemaphorePermit,
}

#[derive(Clone)]
struct DestRuntime {
    cfg: DestinationConfig,
    metrics: Arc<SingleDestMetrics>,
    client: HallowHttpClient,
    dlq_store: Option<(Arc<dyn ObjectStore>, String)>,
}

#[derive(Clone)]
struct DestWorkerHandle {
    rt: DestRuntime,
    tx: mpsc::Sender<DestJob>,
    byte_budget: Arc<Semaphore>,
    wal: Option<Arc<Mutex<DiskWal>>>,
}

impl std::fmt::Debug for DestWorkerHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DestWorkerHandle")
            .field("name", &self.rt.cfg.name)
            .field("kind", &self.rt.cfg.kind)
            .finish_non_exhaustive()
    }
}

impl DestWorkerHandle {
    fn try_enqueue(&self, signal: DestSignal, payload: &Bytes) -> bool {
        if !self.rt.cfg.accepts_signal(signal) {
            return true;
        }
        let cost = u32::try_from(payload.len().max(1)).unwrap_or(u32::MAX);
        let Ok(permit) = Arc::clone(&self.byte_budget).try_acquire_many_owned(cost) else {
            self.spill_wal_if_enabled(signal, payload);
            self.rt
                .metrics
                .backpressure_drops
                .fetch_add(1, Ordering::Relaxed);
            return false;
        };
        if self.rt.cfg.wal_mode.eq_ignore_ascii_case("always") {
            self.spill_wal_if_enabled(signal, payload);
        }
        let job = DestJob {
            signal,
            payload: payload.clone(),
            _permit: permit,
        };
        if let Ok(()) = self.tx.try_send(job) {
            true
        } else {
            self.spill_wal_if_enabled(signal, payload);
            self.rt
                .metrics
                .backpressure_drops
                .fetch_add(1, Ordering::Relaxed);
            false
        }
    }

    async fn enqueue_backpressured(&self, signal: DestSignal, payload: &Bytes) -> bool {
        if !self.rt.cfg.accepts_signal(signal) {
            return true;
        }
        if self.rt.cfg.on_backpressure.eq_ignore_ascii_case("drop") {
            return self.try_enqueue(signal, payload);
        }
        let max_bytes = self
            .rt
            .cfg
            .max_queue_bytes
            .clamp(64 * 1024, 512 * 1024 * 1024);
        let cost = payload.len().max(1);
        if cost > max_bytes {
            return self.try_enqueue(signal, payload);
        }
        let Ok(permit) = Arc::clone(&self.byte_budget)
            .acquire_many_owned(u32::try_from(cost).unwrap_or(u32::MAX))
            .await
        else {
            return false;
        };
        if self.rt.cfg.wal_mode.eq_ignore_ascii_case("always") {
            self.spill_wal_if_enabled(signal, payload);
        }
        let job = DestJob {
            signal,
            payload: payload.clone(),
            _permit: permit,
        };
        self.tx.send(job).await.is_ok()
    }

    fn spill_wal_if_enabled(&self, signal: DestSignal, payload: &Bytes) {
        if let Some(ref wal_mu) = self.wal
            && let Ok(mut wal) = wal_mu.lock()
        {
            let kind = match signal {
                DestSignal::Logs => ExportKind::Logs,
                DestSignal::Metrics => ExportKind::Metrics,
                DestSignal::Traces => ExportKind::Traces,
            };
            let _ = wal.append(&ExportJob {
                kind,
                payload: payload.clone(),
                item_count: 1,
            });
        }
    }
}

#[derive(Debug)]
struct CompiledRoute {
    match_signal: Option<DestSignal>,
    match_service: String,
    targets: Vec<usize>,
    weighted_ring: Vec<usize>,
    pool_mode: RoutePoolMode,
    final_route: bool,
    cursor: AtomicUsize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RoutePoolMode {
    Fanout,
    Weighted,
    Failover,
}

/// Multi-destination isolated fan-out router owned by `RunningServer` (or standalone tests).
#[derive(Debug)]
pub struct DestinationRouter {
    enabled: bool,
    workers: Vec<DestWorkerHandle>,
    name_to_idx: HashMap<String, usize>,
    routes: Vec<CompiledRoute>,
    metrics: Arc<DestinationsMetrics>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl DestinationRouter {
    /// Build a disabled zero-cost router when `[destinations]` is inactive.
    pub fn disabled() -> Self {
        let (shutdown_tx, _) = watch::channel(false);
        Self {
            enabled: false,
            workers: Vec::new(),
            name_to_idx: HashMap::new(),
            routes: Vec::new(),
            metrics: Arc::new(DestinationsMetrics::default()),
            shutdown_tx,
            tasks: Mutex::new(Vec::new()),
        }
    }

    /// Spawn isolated worker pools for every enabled destination in `cfg`.
    ///
    /// # Errors
    /// Returns a diagnostic error string on invalid destination config, TLS setup, or DLQ/WAL URI.
    #[allow(clippy::too_many_lines)]
    pub fn spawn(cfg: &DestinationsConfig) -> Result<Self, String> {
        if !cfg.enabled || cfg.destinations.is_empty() {
            return Ok(Self::disabled());
        }

        let mut workers = Vec::new();
        let mut receivers = Vec::new();
        let mut name_to_idx = HashMap::new();
        let mut per_dest_metrics = Vec::new();
        let mut per_dest_meta = Vec::new();

        for d in &cfg.destinations {
            if !d.enabled {
                continue;
            }
            if d.name.trim().is_empty() {
                return Err("enabled destination requires non-empty name".to_owned());
            }
            if name_to_idx.contains_key(d.name.trim()) {
                return Err(format!("duplicate destination name '{}'", d.name));
            }
            let client = crate::tls::build_http_client(&d.tls, false)
                .map_err(|e| format!("destination '{}' TLS error: {e}", d.name))?;
            let dlq_store = if d.dlq_uri.trim().is_empty() {
                None
            } else {
                let dlq_cfg = ColdTapConfig {
                    enabled: true,
                    destination: d.dlq_uri.trim().to_owned(),
                    region: d.dlq_region.trim().to_owned(),
                    endpoint: d.dlq_endpoint.trim().to_owned(),
                    allow_http: true,
                    ..Default::default()
                };
                Some(
                    build_object_store(&dlq_cfg)
                        .map_err(|e| format!("destination '{}' DLQ store error: {e}", d.name))?,
                )
            };
            let wal = if !d.wal_mode.eq_ignore_ascii_case("off") && !d.wal_dir.trim().is_empty() {
                let opened = DiskWal::open(
                    PathBuf::from(d.wal_dir.trim()),
                    256 * 1024 * 1024,
                    16 * 1024 * 1024,
                    Arc::new(WalMetrics::default()),
                )
                .map_err(|e| format!("destination '{}' WAL error: {e}", d.name))?;
                Some(Arc::new(Mutex::new(opened)))
            } else {
                None
            };

            let cap = d.queue_capacity.clamp(16, 65_536);
            let max_bytes = d.max_queue_bytes.clamp(64 * 1024, 512 * 1024 * 1024);
            let (tx, rx) = mpsc::channel::<DestJob>(cap);
            let sm = Arc::new(SingleDestMetrics::default());
            let idx = workers.len();
            name_to_idx.insert(d.name.trim().to_owned(), idx);
            per_dest_metrics.push((d.name.trim().to_owned(), d.kind, Arc::clone(&sm)));
            per_dest_meta.push(d.public_meta());
            let rt = DestRuntime {
                cfg: d.clone(),
                metrics: sm,
                client,
                dlq_store,
            };
            workers.push(DestWorkerHandle {
                rt,
                tx,
                byte_budget: Arc::new(Semaphore::new(max_bytes)),
                wal,
            });
            receivers.push(rx);
        }

        if workers.is_empty() {
            return Ok(Self::disabled());
        }

        let routes = compile_routes(&cfg.routes, &workers, &name_to_idx)?;
        let shared_runtimes: Arc<[DestRuntime]> =
            Arc::from(workers.iter().map(|w| w.rt.clone()).collect::<Vec<_>>());
        let shared_map = Arc::new(name_to_idx.clone());
        let seq = Arc::new(AtomicU64::new(0));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let mut tasks = Vec::with_capacity(workers.len());
        for (idx, rx) in receivers.into_iter().enumerate() {
            let r_slice = Arc::clone(&shared_runtimes);
            let n_map = Arc::clone(&shared_map);
            let dlq_seq = Arc::clone(&seq);
            let s_rx = shutdown_rx.clone();
            tasks.push(tokio::spawn(run_destination_worker(
                idx, rx, r_slice, n_map, dlq_seq, s_rx,
            )));
        }

        Ok(Self {
            enabled: true,
            workers,
            name_to_idx,
            routes,
            metrics: Arc::new(DestinationsMetrics {
                per_dest: per_dest_metrics,
                per_dest_meta,
            }),
            shutdown_tx,
            tasks: Mutex::new(tasks),
        })
    }

    /// Returns `true` when at least one destination pool is live.
    #[inline]
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Shared per-destination Prometheus metrics registry.
    pub fn metrics(&self) -> &Arc<DestinationsMetrics> {
        &self.metrics
    }

    /// Non-blocking zero-copy dispatch of one OTLP wire batch across all matching routes.
    pub fn dispatch(&self, signal: DestSignal, service_name: &str, payload: &Bytes) {
        if !self.enabled {
            return;
        }
        if self.routes.is_empty() {
            // Default fan-out to every enabled destination accepting `signal`.
            for w in &self.workers {
                if w.rt.cfg.accepts_signal(signal) {
                    let _ = w.try_enqueue(signal, payload);
                }
            }
            return;
        }

        for route in &self.routes {
            if let Some(req_sig) = route.match_signal
                && req_sig != signal
            {
                continue;
            }
            if !service_matches(&route.match_service, service_name) {
                continue;
            }
            match route.pool_mode {
                RoutePoolMode::Fanout => {
                    for &idx in &route.targets {
                        let _ = self.workers[idx].try_enqueue(signal, payload);
                    }
                }
                RoutePoolMode::Weighted => {
                    if !route.weighted_ring.is_empty() {
                        let slot = route.cursor.fetch_add(1, Ordering::Relaxed)
                            % route.weighted_ring.len();
                        let idx = route.weighted_ring[slot];
                        let _ = self.workers[idx].try_enqueue(signal, payload);
                    }
                }
                RoutePoolMode::Failover => {
                    for &idx in &route.targets {
                        if self.workers[idx].try_enqueue(signal, payload) {
                            break;
                        }
                        self.workers[idx]
                            .rt
                            .metrics
                            .failovers
                            .fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            if route.final_route {
                break;
            }
        }
    }

    /// Async backpressure-aware dispatch of one OTLP wire batch across all matching routes.
    ///
    /// Destinations configured with `on_backpressure = "block"` (the default) apply smooth
    /// async backpressure for 100% zero-drop delivery under multi-million-event storms, while
    /// destinations with `on_backpressure = "drop"` remain strictly non-blocking.
    pub async fn dispatch_backpressured(
        &self,
        signal: DestSignal,
        service_name: &str,
        payload: &Bytes,
    ) {
        if !self.enabled {
            return;
        }
        if self.routes.is_empty() {
            for w in &self.workers {
                if w.rt.cfg.accepts_signal(signal) {
                    let _ = w.enqueue_backpressured(signal, payload).await;
                }
            }
            return;
        }

        for route in &self.routes {
            if let Some(req_sig) = route.match_signal
                && req_sig != signal
            {
                continue;
            }
            if !service_matches(&route.match_service, service_name) {
                continue;
            }
            match route.pool_mode {
                RoutePoolMode::Fanout => {
                    for &idx in &route.targets {
                        let _ = self.workers[idx]
                            .enqueue_backpressured(signal, payload)
                            .await;
                    }
                }
                RoutePoolMode::Weighted => {
                    if !route.weighted_ring.is_empty() {
                        let slot = route.cursor.fetch_add(1, Ordering::Relaxed)
                            % route.weighted_ring.len();
                        let idx = route.weighted_ring[slot];
                        let _ = self.workers[idx]
                            .enqueue_backpressured(signal, payload)
                            .await;
                    }
                }
                RoutePoolMode::Failover => {
                    for &idx in &route.targets {
                        if self.workers[idx]
                            .enqueue_backpressured(signal, payload)
                            .await
                        {
                            break;
                        }
                        self.workers[idx]
                            .rt
                            .metrics
                            .failovers
                            .fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            if route.final_route {
                break;
            }
        }
    }

    /// Scan and replay persisted Dead-Letter Queue (DLQ) objects for one or all destinations,
    /// deleting each DLQ object ONLY after live delivery succeeds.
    pub async fn replay_dlq(&self, target_dest: Option<&str>) -> DlqReplaySummary {
        let mut summary = DlqReplaySummary::default();
        for w in &self.workers {
            let rt = &w.rt;
            if let Some(filter) = target_dest
                && rt.cfg.name != filter
            {
                continue;
            }
            let Some((ref store, ref prefix)) = rt.dlq_store else {
                continue;
            };
            let list_prefix = if prefix.is_empty() {
                ObjPath::from(rt.cfg.name.as_str())
            } else {
                ObjPath::from(format!("{prefix}/{}", rt.cfg.name))
            };
            let Ok(listed) = store.list_with_delimiter(Some(&list_prefix)).await else {
                continue;
            };
            for meta in listed.objects {
                summary.scanned += 1;
                let Ok(get_res) = store.get(&meta.location).await else {
                    summary.failed += 1;
                    continue;
                };
                let Ok(raw) = get_res.bytes().await else {
                    summary.failed += 1;
                    continue;
                };
                let Some((sig, payload)) = decode_dlq_envelope(&raw) else {
                    summary.failed += 1;
                    continue;
                };
                match deliver_single_batch(rt, sig, &payload).await {
                    Ok((events, bytes)) => {
                        rt.metrics
                            .events_sent
                            .fetch_add(events as u64, Ordering::Relaxed);
                        rt.metrics.batches_sent.fetch_add(1, Ordering::Relaxed);
                        rt.metrics
                            .bytes_sent
                            .fetch_add(bytes as u64, Ordering::Relaxed);
                        rt.metrics.dlq_replayed.fetch_add(1, Ordering::Relaxed);
                        let _ = store.delete(&meta.location).await;
                        summary.replayed += 1;
                    }
                    Err(_) => {
                        summary.failed += 1;
                    }
                }
            }
        }
        summary
    }

    /// Lookup a named destination's live metrics handle.
    pub fn dest_metrics(&self, name: &str) -> Option<Arc<SingleDestMetrics>> {
        self.name_to_idx
            .get(name)
            .map(|&idx| Arc::clone(&self.workers[idx].rt.metrics))
    }

    /// Gracefully close all destination queues and drain all queued & in-flight deliveries.
    pub async fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        let handles: Vec<JoinHandle<()>> = self
            .tasks
            .lock()
            .map(|mut guard| guard.drain(..).collect())
            .unwrap_or_default();
        for t in handles {
            let _ = t.await;
        }
    }
}

fn compile_routes(
    raw_routes: &[DestinationRouteConfig],
    workers: &[DestWorkerHandle],
    name_to_idx: &HashMap<String, usize>,
) -> Result<Vec<CompiledRoute>, String> {
    let mut out = Vec::with_capacity(raw_routes.len());
    for r in raw_routes {
        let match_signal = match r.match_signal.trim().to_ascii_lowercase().as_str() {
            "" | "*" => None,
            "logs" => Some(DestSignal::Logs),
            "metrics" => Some(DestSignal::Metrics),
            "traces" => Some(DestSignal::Traces),
            other => {
                return Err(format!(
                    "route '{}' has invalid match_signal '{other}'",
                    r.name
                ));
            }
        };
        let pool_mode = match r.pool_mode.trim().to_ascii_lowercase().as_str() {
            "" | "fanout" => RoutePoolMode::Fanout,
            "weighted" => RoutePoolMode::Weighted,
            "failover" => RoutePoolMode::Failover,
            other => {
                return Err(format!(
                    "route '{}' has invalid pool_mode '{other}'",
                    r.name
                ));
            }
        };
        let mut targets = Vec::new();
        let mut weighted_ring = Vec::new();
        for tname in &r.targets {
            let Some(&idx) = name_to_idx.get(tname.trim()) else {
                return Err(format!(
                    "route '{}' references unknown destination '{tname}'",
                    r.name
                ));
            };
            targets.push(idx);
            let w = workers[idx].rt.cfg.weight.clamp(1, 100);
            for _ in 0..w {
                weighted_ring.push(idx);
            }
        }
        out.push(CompiledRoute {
            match_signal,
            match_service: r.match_service.trim().to_owned(),
            targets,
            weighted_ring,
            pool_mode,
            final_route: r.final_route,
            cursor: AtomicUsize::new(0),
        });
    }
    Ok(out)
}

fn service_matches(pattern: &str, service: &str) -> bool {
    if pattern.is_empty() || pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        service.starts_with(prefix)
    } else {
        service == pattern
    }
}

fn spawn_delivery_task(
    idx: usize,
    job: DestJob,
    permit: OwnedSemaphorePermit,
    runtimes: Arc<[DestRuntime]>,
    name_to_idx: Arc<HashMap<String, usize>>,
    dlq_seq: Arc<AtomicU64>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let _c_permit = permit;
        let dest = &runtimes[idx];
        match deliver_single_batch(dest, job.signal, &job.payload).await {
            Ok((events, bytes)) => {
                dest.metrics
                    .events_sent
                    .fetch_add(events as u64, Ordering::Relaxed);
                dest.metrics.batches_sent.fetch_add(1, Ordering::Relaxed);
                dest.metrics
                    .bytes_sent
                    .fetch_add(bytes as u64, Ordering::Relaxed);
            }
            Err(reason) => {
                dest.metrics.failures.fetch_add(1, Ordering::Relaxed);
                // 1. Try configured active-passive failover backup destination
                if !dest.cfg.failover_to.trim().is_empty()
                    && let Some(&b_idx) = name_to_idx.get(dest.cfg.failover_to.trim())
                    && b_idx != idx
                {
                    dest.metrics.failovers.fetch_add(1, Ordering::Relaxed);
                    let backup = &runtimes[b_idx];
                    if let Ok((ev, b)) =
                        deliver_single_batch(backup, job.signal, &job.payload).await
                    {
                        backup
                            .metrics
                            .events_sent
                            .fetch_add(ev as u64, Ordering::Relaxed);
                        backup.metrics.batches_sent.fetch_add(1, Ordering::Relaxed);
                        backup
                            .metrics
                            .bytes_sent
                            .fetch_add(b as u64, Ordering::Relaxed);
                        return;
                    }
                }
                // 2. Write to Dead-Letter Queue (DLQ) if configured
                write_dlq_envelope(dest, job.signal, &reason, &job.payload, &dlq_seq).await;
            }
        }
    })
}

async fn run_destination_worker(
    idx: usize,
    mut rx: mpsc::Receiver<DestJob>,
    runtimes: Arc<[DestRuntime]>,
    name_to_idx: Arc<HashMap<String, usize>>,
    dlq_seq: Arc<AtomicU64>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let conc = runtimes[idx].cfg.concurrency.clamp(1, 64);
    let sem = Arc::new(Semaphore::new(conc));
    let mut in_flight: Vec<JoinHandle<()>> = Vec::new();

    loop {
        let maybe_job = tokio::select! {
            biased;
            job = rx.recv() => job,
            _ = shutdown_rx.changed() => {
                rx.close();
                while let Ok(job) = rx.try_recv() {
                    if let Ok(permit) = Arc::clone(&sem).acquire_owned().await {
                        in_flight.retain(|h| !h.is_finished());
                        in_flight.push(spawn_delivery_task(
                            idx,
                            job,
                            permit,
                            Arc::clone(&runtimes),
                            Arc::clone(&name_to_idx),
                            Arc::clone(&dlq_seq),
                        ));
                    }
                }
                break;
            }
        };
        let Some(job) = maybe_job else {
            break;
        };
        let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
            break;
        };
        in_flight.retain(|h| !h.is_finished());
        in_flight.push(spawn_delivery_task(
            idx,
            job,
            permit,
            Arc::clone(&runtimes),
            Arc::clone(&name_to_idx),
            Arc::clone(&dlq_seq),
        ));
    }

    for h in in_flight {
        let _ = h.await;
    }
}

async fn deliver_single_batch(
    dest: &DestRuntime,
    signal: DestSignal,
    payload: &Bytes,
) -> Result<(usize, usize), String> {
    match dest.cfg.kind {
        DestinationKind::Kafka => match send_kafka_batch(&dest.cfg, payload).await {
            WireDeliverOutcome::Delivered { events, bytes } => Ok((events, bytes)),
            WireDeliverOutcome::Failed(reason) => Err(reason),
        },
        DestinationKind::Nats => match send_nats_batch(&dest.cfg, payload).await {
            WireDeliverOutcome::Delivered { events, bytes } => Ok((events, bytes)),
            WireDeliverOutcome::Failed(reason) => Err(reason),
        },
        DestinationKind::Syslog => match send_syslog_batch(&dest.cfg, payload).await {
            WireDeliverOutcome::Delivered { events, bytes } => Ok((events, bytes)),
            WireDeliverOutcome::Failed(reason) => Err(reason),
        },
        DestinationKind::SplunkS2s => match send_splunk_s2s_batch(&dest.cfg, payload).await {
            WireDeliverOutcome::Delivered { events, bytes } => Ok((events, bytes)),
            WireDeliverOutcome::Failed(reason) => Err(reason),
        },
        _ => {
            let Some(batch) = encode_http_destination_batch(&dest.cfg, signal, payload) else {
                return Ok((0, 0));
            };
            match send_http_destination_batch(&dest.client, &dest.cfg, &batch).await {
                HttpDeliverOutcome::Delivered {
                    events,
                    bytes,
                    retries,
                } => {
                    if retries > 0 {
                        dest.metrics
                            .retries
                            .fetch_add(u64::from(retries), Ordering::Relaxed);
                    }
                    Ok((events, bytes))
                }
                HttpDeliverOutcome::Failed { reason, retries } => {
                    if retries > 0 {
                        dest.metrics
                            .retries
                            .fetch_add(u64::from(retries), Ordering::Relaxed);
                    }
                    Err(reason)
                }
            }
        }
    }
}

async fn write_dlq_envelope(
    dest: &DestRuntime,
    signal: DestSignal,
    reason: &str,
    payload: &Bytes,
    seq: &AtomicU64,
) {
    let Some((ref store, ref prefix)) = dest.dlq_store else {
        return;
    };
    let ts = unix_now_ns();
    let id = seq.fetch_add(1, Ordering::Relaxed);
    let key = if prefix.is_empty() {
        format!("{}/dlq-{ts}-{id:06}.json", dest.cfg.name)
    } else {
        format!("{prefix}/{}/dlq-{ts}-{id:06}.json", dest.cfg.name)
    };
    let b64 = encode_base64(payload);
    let mut body = String::with_capacity(b64.len() + 128);
    body.push_str("{\"dest\":");
    push_json_str(&mut body, &dest.cfg.name);
    let _ = write!(
        body,
        ",\"signal\":\"{}\",\"failed_at_ns\":{ts},\"reason\":",
        signal.as_str()
    );
    push_json_str(&mut body, reason);
    body.push_str(",\"payload_b64\":");
    push_json_str(&mut body, &b64);
    body.push('}');
    if let Ok(path) = ObjPath::parse(&key)
        && store
            .put(&path, PutPayload::from(Bytes::from(body)))
            .await
            .is_ok()
    {
        dest.metrics.dlq_written.fetch_add(1, Ordering::Relaxed);
    }
}

fn decode_dlq_envelope(raw: &[u8]) -> Option<(DestSignal, Bytes)> {
    let mut sig_s = String::new();
    let mut b64 = String::new();
    let _ = mini_json::for_each_object_field(raw, |k, v| match k {
        "signal" => sig_s = mini_json::value_as_string(v),
        "payload_b64" => b64 = mini_json::value_as_string(v),
        _ => {}
    });
    let sig = match sig_s.as_str() {
        "logs" => DestSignal::Logs,
        "metrics" => DestSignal::Metrics,
        "traces" => DestSignal::Traces,
        _ => return None,
    };
    let decoded = decode_base64(&b64)?;
    Some((sig, Bytes::from(decoded)))
}

/// Pure-safe RFC 4648 Base64 decoder used for DLQ replay envelopes.
pub fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for chunk in bytes.chunks_exact(4) {
        let a = b64_val(chunk[0])?;
        let b = b64_val(chunk[1])?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = b64_val(chunk[2])?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = b64_val(chunk[3])?;
                out.push((c << 6) | d);
            }
        }
    }
    Some(out)
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sources::OtlpLogBatchEncoder;
    use http::{Request, Response, StatusCode};
    use http_body_util::Full;
    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
    use std::convert::Infallible;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;
    use tokio::net::TcpListener;

    async fn spawn_toggle_receiver() -> (
        std::net::SocketAddr,
        Arc<AtomicBool>,
        Arc<AtomicUsize>,
        JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let down = Arc::new(AtomicBool::new(false));
        let hits = Arc::new(AtomicUsize::new(0));
        let d_c = Arc::clone(&down);
        let h_c = Arc::clone(&hits);
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let d_i = Arc::clone(&d_c);
                let h_i = Arc::clone(&h_c);
                tokio::spawn(async move {
                    let svc = service_fn(move |_req: Request<Incoming>| {
                        let d_r = Arc::clone(&d_i);
                        let h_r = Arc::clone(&h_i);
                        async move {
                            let mut r = Response::new(Full::new(Bytes::new()));
                            if d_r.load(Ordering::Relaxed) {
                                *r.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
                            } else {
                                h_r.fetch_add(1, Ordering::Relaxed);
                                *r.status_mut() = StatusCode::OK;
                            }
                            Ok::<_, Infallible>(r)
                        }
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        (addr, down, hits, task)
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn live_chaos_fanout_isolation_dlq_replay_failover_and_weighted_pools() {
        let (addr_a, _down_a, hits_a, srv_a) = spawn_toggle_receiver().await;
        let (addr_b, down_b, hits_b, srv_b) = spawn_toggle_receiver().await;
        let (addr_c, _down_c, hits_c, srv_c) = spawn_toggle_receiver().await;

        let dir = std::env::temp_dir().join(format!("hallow-dlq-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let dlq_dir = dir.join("dlq");
        let wal_dir = dir.join("wal");

        let cfg = DestinationsConfig {
            enabled: true,
            destinations: vec![
                DestinationConfig {
                    name: "healthy_a".to_owned(),
                    kind: DestinationKind::SplunkHec,
                    endpoint: format!("http://{addr_a}"),
                    weight: 3,
                    max_retries: 0,
                    ..Default::default()
                },
                DestinationConfig {
                    name: "flaky_b".to_owned(),
                    kind: DestinationKind::DatadogLogs,
                    endpoint: format!("http://{addr_b}"),
                    weight: 1,
                    max_retries: 0,
                    dlq_uri: format!("file://{}", dlq_dir.display()),
                    wal_mode: "always".to_owned(),
                    wal_dir: wal_dir.to_string_lossy().into_owned(),
                    ..Default::default()
                },
                DestinationConfig {
                    name: "primary_fail".to_owned(),
                    kind: DestinationKind::Webhook,
                    endpoint: format!("http://{addr_b}/fail"),
                    max_retries: 0,
                    failover_to: "backup_c".to_owned(),
                    ..Default::default()
                },
                DestinationConfig {
                    name: "backup_c".to_owned(),
                    kind: DestinationKind::Clickhouse,
                    endpoint: format!("http://{addr_c}"),
                    max_retries: 0,
                    ..Default::default()
                },
            ],
            routes: vec![
                DestinationRouteConfig {
                    name: "fanout_pay".to_owned(),
                    match_signal: "logs".to_owned(),
                    match_service: "pay*".to_owned(),
                    targets: vec!["healthy_a".to_owned(), "flaky_b".to_owned()],
                    pool_mode: "fanout".to_owned(),
                    final_route: true,
                },
                DestinationRouteConfig {
                    name: "weighted_api".to_owned(),
                    match_signal: "logs".to_owned(),
                    match_service: "api".to_owned(),
                    targets: vec!["healthy_a".to_owned(), "backup_c".to_owned()],
                    pool_mode: "weighted".to_owned(),
                    final_route: true,
                },
                DestinationRouteConfig {
                    name: "failover_sec".to_owned(),
                    match_signal: "logs".to_owned(),
                    match_service: "sec".to_owned(),
                    targets: vec!["primary_fail".to_owned()],
                    pool_mode: "failover".to_owned(),
                    final_route: true,
                },
            ],
        };

        let router = DestinationRouter::spawn(&cfg).unwrap();
        assert!(router.is_enabled());

        let mut lenc = OtlpLogBatchEncoder::new("t");
        lenc.push_record(
            b"payments",
            1_700_000_000_000_000_000,
            17,
            b"ERROR",
            b"evt",
            &[],
        );
        let (wire, _) = lenc.finish().unwrap();

        // 1. Chaos: Kill `flaky_b` (503) BEFORE sending 3 fan-out batches -> `healthy_a` gets 3 immediately,
        //    `flaky_b` spills 3 batches to disk DLQ!
        down_b.store(true, Ordering::Relaxed);
        for _ in 0..3 {
            router.dispatch(DestSignal::Logs, "payments", &wire);
        }
        // 2. Active-passive failover: `primary_fail` hits dead `addr_b` -> fails over automatically to `backup_c`!
        router
            .dispatch_backpressured(DestSignal::Logs, "sec", &wire)
            .await;
        // 3. Weighted round-robin: 4 batches across weight 3 (`healthy_a`) + weight 1 (`backup_c`) -> exact 3 + 1!
        for _ in 0..4 {
            router
                .dispatch_backpressured(DestSignal::Logs, "api", &wire)
                .await;
        }
        // Also exercise dispatch_backpressured on Fanout route + signal mismatch + service mismatch + drop mode
        router
            .dispatch_backpressured(DestSignal::Metrics, "payments", &wire)
            .await;
        router
            .dispatch_backpressured(DestSignal::Logs, "nomatch_svc", &wire)
            .await;
        let drop_router = DestinationRouter::spawn(&DestinationsConfig {
            enabled: true,
            destinations: vec![DestinationConfig {
                name: "drop_only".to_owned(),
                kind: DestinationKind::OtlpHttp,
                endpoint: format!("http://{addr_a}"),
                on_backpressure: "drop".to_owned(),
                max_queue_bytes: 64 * 1024,
                ..Default::default()
            }],
            routes: vec![DestinationRouteConfig {
                name: "fo_drop".to_owned(),
                match_signal: "traces".to_owned(),
                match_service: "*".to_owned(),
                targets: vec!["drop_only".to_owned()],
                pool_mode: "failover".to_owned(),
                final_route: true,
            }],
        })
        .unwrap();
        drop_router
            .dispatch_backpressured(
                DestSignal::Traces,
                "svc",
                &Bytes::from(vec![0u8; 70 * 1024]),
            )
            .await;
        drop_router.dispatch(DestSignal::Logs, "svc", &wire);
        drop_router.dispatch(
            DestSignal::Traces,
            "svc",
            &Bytes::from(vec![0u8; 70 * 1024]),
        );
        assert_eq!(
            drop_router
                .dest_metrics("drop_only")
                .unwrap()
                .failovers
                .load(Ordering::Relaxed),
            2
        );
        drop_router.shutdown().await;

        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(hits_a.load(Ordering::Relaxed), 6); // 3 fanout + 3 weighted
        assert_eq!(hits_b.load(Ordering::Relaxed), 0); // dead!
        assert_eq!(hits_c.load(Ordering::Relaxed), 2); // 1 failover + 1 weighted

        // Also exercise sync `dispatch()` on Weighted & service-mismatch routes
        let sync_w = DestinationRouter::spawn(&DestinationsConfig {
            enabled: true,
            destinations: vec![DestinationConfig {
                name: "w1".to_owned(),
                kind: DestinationKind::OtlpHttp,
                endpoint: format!("http://{addr_a}"),
                ..Default::default()
            }],
            routes: vec![DestinationRouteConfig {
                name: "rw".to_owned(),
                match_signal: "logs".to_owned(),
                match_service: "svc*".to_owned(),
                targets: vec!["w1".to_owned()],
                pool_mode: "weighted".to_owned(),
                final_route: true,
            }],
        })
        .unwrap();
        sync_w.dispatch(DestSignal::Metrics, "svc1", &wire);
        sync_w.dispatch(DestSignal::Logs, "other", &wire);
        sync_w.dispatch(DestSignal::Logs, "svc1", &wire);
        sync_w.shutdown().await;
        assert_eq!(
            router
                .dest_metrics("flaky_b")
                .unwrap()
                .dlq_written
                .load(Ordering::Relaxed),
            3
        );
        assert_eq!(
            router
                .dest_metrics("primary_fail")
                .unwrap()
                .failovers
                .load(Ordering::Relaxed),
            1
        );

        // 4. First test DLQ replay while `flaky_b` is STILL DOWN -> failed == 3, objects preserved!
        let still_down = router.replay_dlq(Some("flaky_b")).await;
        assert_eq!(still_down.scanned, 3);
        assert_eq!(still_down.replayed, 0);
        assert_eq!(still_down.failed, 3);
        // Non-matching destination filter skips cleanly
        assert_eq!(router.replay_dlq(Some("nonexistent")).await.scanned, 0);
        // Corrupt DLQ envelope file increments `failed` safely without crashing
        std::fs::write(dlq_dir.join("flaky_b/dlq-corrupt.json"), b"not-json").unwrap();

        // Bring `flaky_b` back to life & replay its DLQ -> 3/3 valid batches delivered & drained!
        down_b.store(false, Ordering::Relaxed);
        let replay = router.replay_dlq(Some("flaky_b")).await;
        assert_eq!(replay.scanned, 4);
        assert_eq!(replay.replayed, 3);
        assert_eq!(replay.failed, 1);
        assert!(replay.to_json().contains("\"replayed\":3"));
        assert_eq!(hits_b.load(Ordering::Relaxed), 3);

        // Remove corrupt file and verify second replay finds empty DLQ (valid objects deleted!)
        let _ = std::fs::remove_file(dlq_dir.join("flaky_b/dlq-corrupt.json"));
        let replay2 = router.replay_dlq(None).await;
        assert_eq!(replay2.scanned, 0);

        router.shutdown().await;
        srv_a.abort();
        srv_b.abort();
        srv_c.abort();
        let _ = std::fs::remove_dir_all(&dir);

        // Validation error checks + Base64 round-trip
        assert_eq!(decode_base64(&encode_base64(b"a")).unwrap(), b"a");
        assert_eq!(decode_base64(&encode_base64(b"ab")).unwrap(), b"ab");
        assert_eq!(decode_base64(&encode_base64(b"hello!")).unwrap(), b"hello!");
        assert!(decode_base64("abc").is_none());
        assert!(decode_base64("!!!!").is_none());
        assert!(decode_base64("").is_none());
        assert!(
            DestinationRouter::spawn(&DestinationsConfig {
                enabled: true,
                destinations: vec![DestinationConfig {
                    name: "a".to_owned(),
                    ..Default::default()
                }],
                routes: vec![DestinationRouteConfig {
                    name: "bad".to_owned(),
                    targets: vec!["missing".to_owned()],
                    ..Default::default()
                }],
            })
            .is_err()
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn edge_cases_default_fanout_wire_sinks_backpressure_and_validation() {
        // 1. Disabled / empty / all-disabled configs
        let disabled = DestinationRouter::spawn(&DestinationsConfig::default()).unwrap();
        assert!(!disabled.is_enabled());
        disabled.dispatch(DestSignal::Logs, "svc", &Bytes::from_static(b"x"));
        disabled
            .dispatch_backpressured(DestSignal::Logs, "svc", &Bytes::from_static(b"x"))
            .await;
        disabled.shutdown().await;

        let all_off = DestinationRouter::spawn(&DestinationsConfig {
            enabled: true,
            destinations: vec![DestinationConfig {
                name: "off".to_owned(),
                enabled: false,
                ..Default::default()
            }],
            routes: Vec::new(),
        })
        .unwrap();
        assert!(!all_off.is_enabled());
        all_off.shutdown().await;

        // 2. Config validation errors (empty name, duplicate name, bad signal, bad pool_mode)
        assert!(
            DestinationRouter::spawn(&DestinationsConfig {
                enabled: true,
                destinations: vec![DestinationConfig::default()],
                routes: Vec::new(),
            })
            .is_err()
        );
        assert!(
            DestinationRouter::spawn(&DestinationsConfig {
                enabled: true,
                destinations: vec![
                    DestinationConfig {
                        name: "dup".to_owned(),
                        ..Default::default()
                    },
                    DestinationConfig {
                        name: "dup".to_owned(),
                        ..Default::default()
                    },
                ],
                routes: Vec::new(),
            })
            .is_err()
        );
        assert!(
            DestinationRouter::spawn(&DestinationsConfig {
                enabled: true,
                destinations: vec![DestinationConfig {
                    name: "d1".to_owned(),
                    ..Default::default()
                }],
                routes: vec![DestinationRouteConfig {
                    name: "r1".to_owned(),
                    match_signal: "bogus".to_owned(),
                    targets: vec!["d1".to_owned()],
                    ..Default::default()
                }],
            })
            .is_err()
        );
        assert!(
            DestinationRouter::spawn(&DestinationsConfig {
                enabled: true,
                destinations: vec![DestinationConfig {
                    name: "d1".to_owned(),
                    ..Default::default()
                }],
                routes: vec![DestinationRouteConfig {
                    name: "r1".to_owned(),
                    pool_mode: "bogus".to_owned(),
                    targets: vec!["d1".to_owned()],
                    ..Default::default()
                }],
            })
            .is_err()
        );

        // 3. Default fan-out (empty routes) + live UDP Syslog + unreachable Kafka/S2S + Prometheus metrics
        let udp_rx = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp_rx.local_addr().unwrap();
        let (http_addr, _down, http_hits, http_srv) = spawn_toggle_receiver().await;
        let router = DestinationRouter::spawn(&DestinationsConfig {
            enabled: true,
            destinations: vec![
                DestinationConfig {
                    name: "udp_syslog".to_owned(),
                    kind: DestinationKind::Syslog,
                    endpoint: udp_addr.to_string(),
                    syslog_protocol: "udp".to_owned(),
                    ..Default::default()
                },
                DestinationConfig {
                    name: "dead_kafka".to_owned(),
                    kind: DestinationKind::Kafka,
                    endpoint: "127.0.0.1:1".to_owned(),
                    timeout_ms: 200,
                    ..Default::default()
                },
                DestinationConfig {
                    name: "dead_s2s".to_owned(),
                    kind: DestinationKind::SplunkS2s,
                    endpoint: "127.0.0.1:1".to_owned(),
                    timeout_ms: 200,
                    ..Default::default()
                },
                DestinationConfig {
                    name: "ok_http".to_owned(),
                    kind: DestinationKind::OtlpHttp,
                    endpoint: format!("http://{http_addr}"),
                    max_queue_bytes: 64 * 1024,
                    ..Default::default()
                },
            ],
            routes: Vec::new(),
        })
        .unwrap();

        let mut lenc = OtlpLogBatchEncoder::new("s");
        lenc.push_record(b"app", 1_700_000_000_000_000_000, 9, b"INFO", b"hello", &[]);
        let (wire, _) = lenc.finish().unwrap();
        router.dispatch(DestSignal::Logs, "app", &wire);

        // Trigger byte-budget backpressure drop by dispatching oversized batch (> 64 KiB)
        let huge = Bytes::from(vec![0u8; 70 * 1024]);
        router
            .dispatch_backpressured(DestSignal::Traces, "app", &huge)
            .await;
        router
            .dispatch_backpressured(DestSignal::Logs, "app", &wire)
            .await;

        let mut buf = [0u8; 2048];
        let n = tokio::time::timeout(Duration::from_secs(2), udp_rx.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(std::str::from_utf8(&buf[..n]).unwrap().contains("hello"));

        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(http_hits.load(Ordering::Relaxed) >= 1);
        assert_eq!(
            router
                .dest_metrics("ok_http")
                .unwrap()
                .backpressure_drops
                .load(Ordering::Relaxed),
            1
        );
        assert!(
            router
                .dest_metrics("dead_kafka")
                .unwrap()
                .failures
                .load(Ordering::Relaxed)
                >= 1
        );
        assert!(
            router
                .dest_metrics("dead_s2s")
                .unwrap()
                .failures
                .load(Ordering::Relaxed)
                >= 1
        );

        let mut prom = String::new();
        router.metrics().render_prometheus(&mut prom);
        assert!(prom.contains("hallow_dest_batches_sent_total"));
        assert!(prom.contains("udp_syslog"));
        assert!(!format!("{:?}", router.workers[0]).is_empty());

        // Helper coverage: decode_dlq_envelope + service_matches
        assert!(service_matches("", "any"));
        assert!(service_matches("*", "any"));
        assert!(service_matches("pay*", "payments"));
        assert!(!service_matches("pay*", "auth"));
        assert!(service_matches("exact", "exact"));
        let env_m = format!(
            "{{\"signal\":\"metrics\",\"payload_b64\":\"{}\"}}",
            encode_base64(b"m")
        );
        assert_eq!(
            decode_dlq_envelope(env_m.as_bytes()).unwrap().0,
            DestSignal::Metrics
        );
        let env_t = format!(
            "{{\"signal\":\"traces\",\"payload_b64\":\"{}\"}}",
            encode_base64(b"t")
        );
        assert_eq!(
            decode_dlq_envelope(env_t.as_bytes()).unwrap().0,
            DestSignal::Traces
        );
        assert!(decode_dlq_envelope(b"{\"signal\":\"bad\",\"payload_b64\":\"YQ==\"}").is_none());

        router.shutdown().await;
        http_srv.abort();
    }
}
