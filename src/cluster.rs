//! Built-in `trace_id` Maglev consistent-hash peer ring.
//!
//! Eliminates two-tier OpenTelemetry Collector topologies: any Hallow node can accept
//! OTLP trace traffic, keeps locally owned spans on the zero-hop fast path, and forwards
//! remote-owned raw span slices in batches over persistent HTTP keep-alive connections
//! tagged with `x-hallow-forwarded: 1` so routing loops are physically impossible.

use crate::config::{ClientTlsConfig, ClusterConfig, LogLevel, PeerConfig};
use crate::obslog::{self, RateLimitedLog};
use crate::tls::{HallowHttpClient, ReloadableHttpClient, TlsError, read_body};
use crate::wire::{append_len_field, scan_export_trace_request};
use bytes::Bytes;
use http::header::{CONTENT_TYPE, HeaderValue};
use http::{Method, Request};
use http_body_util::Full;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::{RwLock, mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::timeout;

const MAX_ANSWER_BYTES: usize = 1024 * 1024;

/// Prime Maglev lookup table size (`4,099 * 2B = ~8 KiB`, fits entirely in L1 cache).
pub const MAGLEV_TABLE_SIZE: usize = 4_099;

/// Single-hop loop-prevention HTTP/gRPC header carried on every peer-forwarded batch.
pub const FORWARDED_HEADER: &str = "x-hallow-forwarded";

static PEER_FALLBACK_LOG: RateLimitedLog = RateLimitedLog::new();

/// Deterministic Google Maglev consistent-hash ring over active healthy cluster peers.
#[derive(Debug, Clone)]
pub struct MaglevRing {
    peers: Vec<PeerConfig>,
    table: Vec<u16>,
}

impl MaglevRing {
    /// Build a deterministic Maglev lookup table from the given active peers.
    ///
    /// Peers are sorted by `id` internally so every node in the cluster computes the
    /// exact same lookup table regardless of input or DNS resolution order.
    pub fn build(mut peers: Vec<PeerConfig>) -> Self {
        peers.sort_by(|a, b| a.id.cmp(&b.id));
        peers.dedup_by(|a, b| a.id == b.id);

        if peers.is_empty() {
            return Self {
                peers,
                table: Vec::new(),
            };
        }

        let n = peers.len();
        let m = MAGLEV_TABLE_SIZE;

        // Precompute `(offset, skip)` permutation parameters per peer.
        let mut offsets = Vec::with_capacity(n);
        let mut skips = Vec::with_capacity(n);
        for p in &peers {
            let h1 = hash_str(p.id.as_bytes(), 0x9E37_79B9_7F4A_7C15);
            let h2 = hash_str(p.id.as_bytes(), 0xBF58_476D_1CE4_E5B9);
            #[allow(clippy::cast_possible_truncation)]
            {
                offsets.push((h1 as usize) % m);
                skips.push(((h2 as usize) % (m - 1)) + 1);
            }
        }

        let mut next = vec![0usize; n];
        let mut entry = vec![u16::MAX; m];
        let mut filled = 0usize;

        while filled < m {
            for i in 0..n {
                let mut c = (offsets[i] + next[i] * skips[i]) % m;
                while entry[c] != u16::MAX {
                    next[i] += 1;
                    c = (offsets[i] + next[i] * skips[i]) % m;
                }
                #[allow(clippy::cast_possible_truncation)]
                {
                    entry[c] = i as u16;
                }
                next[i] += 1;
                filled += 1;
                if filled == m {
                    break;
                }
            }
        }

        Self {
            peers,
            table: entry,
        }
    }

    /// Number of healthy active peers in the ring.
    #[inline]
    pub const fn peer_count(&self) -> usize {
        self.peers.len()
    }

    /// O(1) deterministic owner lookup for a 128-bit OTLP `trace_id`.
    #[inline]
    pub fn owner_for_trace(&self, trace_id: [u8; 16]) -> Option<&PeerConfig> {
        if self.table.is_empty() {
            return None;
        }
        let h = hash_trace_id(trace_id);
        #[allow(clippy::cast_possible_truncation)]
        let idx = self.table[(h as usize) % MAGLEV_TABLE_SIZE] as usize;
        self.peers.get(idx)
    }

    /// Borrow all active peers in deterministic ID order.
    pub fn peers(&self) -> &[PeerConfig] {
        &self.peers
    }
}

/// Fast `SplitMix64` hash over a 128-bit `trace_id`.
#[inline]
pub const fn hash_trace_id(trace_id: [u8; 16]) -> u64 {
    let lo = u64::from_le_bytes([
        trace_id[0],
        trace_id[1],
        trace_id[2],
        trace_id[3],
        trace_id[4],
        trace_id[5],
        trace_id[6],
        trace_id[7],
    ]);
    let hi = u64::from_le_bytes([
        trace_id[8],
        trace_id[9],
        trace_id[10],
        trace_id[11],
        trace_id[12],
        trace_id[13],
        trace_id[14],
        trace_id[15],
    ]);
    mix64(lo ^ mix64(hi))
}

#[inline]
fn hash_str(bytes: &[u8], seed: u64) -> u64 {
    let mut h = seed ^ 0xCBF2_9CE4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    mix64(h)
}

#[inline]
const fn mix64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^= x >> 31;
    x
}

/// Lock-free peer-mesh metrics rendered on Prometheus `/metrics`.
#[derive(Debug, Default)]
pub struct ClusterMetrics {
    pub healthy_peers: AtomicU64,
    pub spans_local: AtomicU64,
    pub spans_forwarded: AtomicU64,
    pub batches_forwarded: AtomicU64,
    pub spans_received_forwarded: AtomicU64,
    pub forward_failures: AtomicU64,
    pub forward_fallbacks: AtomicU64,
}

impl ClusterMetrics {
    /// Append cluster peer-ring metrics to the Prometheus text output.
    pub fn render_prometheus(&self, out: &mut String) {
        let items: [(&str, &AtomicU64); 7] = [
            ("hallow_cluster_healthy_peers", &self.healthy_peers),
            ("hallow_cluster_spans_local_total", &self.spans_local),
            (
                "hallow_cluster_spans_forwarded_total",
                &self.spans_forwarded,
            ),
            (
                "hallow_cluster_batches_forwarded_total",
                &self.batches_forwarded,
            ),
            (
                "hallow_cluster_spans_received_forwarded_total",
                &self.spans_received_forwarded,
            ),
            (
                "hallow_cluster_forward_failures_total",
                &self.forward_failures,
            ),
            (
                "hallow_cluster_forward_fallbacks_total",
                &self.forward_fallbacks,
            ),
        ];
        for (name, atom) in items {
            let _ = writeln!(out, "{name} {}", atom.load(Ordering::Relaxed));
        }
    }
}

#[derive(Debug)]
struct ForwardBatchJob {
    payload: Bytes,
    span_count: usize,
}

/// Result of routing an incoming OTLP trace batch through the consistent-hash peer ring.
#[derive(Debug)]
pub enum RouteDecision {
    /// All spans belong locally (zero-hop, zero-copy fast path!) or batch was already forwarded.
    AllLocal(Bytes),
    /// Batch was split across peers; contains any locally owned spans (plus local fallbacks).
    Split { local_payload: Option<Bytes> },
}

/// Callback invoked when a peer forwarder fails delivery so spans degrade gracefully into local ingest.
type LocalFallbackFn = Arc<dyn Fn(Bytes) + Send + Sync>;

/// Live consistent-hash peer router with active `/readyz` health probing and per-peer workers.
pub struct PeerMesh {
    enabled: bool,
    self_id: String,
    ring_rx: watch::Receiver<Arc<MaglevRing>>,
    forwarders: Arc<RwLock<HashMap<String, mpsc::Sender<ForwardBatchJob>>>>,
    metrics: Arc<ClusterMetrics>,
    http_client: Option<ReloadableHttpClient>,
    forward_timeout: Duration,
    forward_queue_capacity: usize,
    fallback_local: LocalFallbackFn,
}

impl std::fmt::Debug for PeerMesh {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerMesh")
            .field("enabled", &self.enabled)
            .field("self_id", &self.self_id)
            .finish_non_exhaustive()
    }
}

/// Background tasks owned by an active peer mesh (drained cleanly on shutdown).
#[derive(Debug)]
pub struct PeerMeshTasks {
    shutdown_tx: Option<watch::Sender<bool>>,
    health_task: Option<JoinHandle<()>>,
    forwarder_tasks: Arc<RwLock<Vec<JoinHandle<()>>>>,
}

impl PeerMeshTasks {
    /// Stop health checks, drop peer forwarder senders, and await in-flight peer batches!
    pub async fn shutdown(mut self, mesh: &PeerMesh) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(h) = self.health_task.take() {
            let _ = h.await;
        }
        // Clear sender map so every peer forwarder loop drains its queue and exits!
        mesh.forwarders.write().await.clear();
        let tasks = {
            let mut guard = self.forwarder_tasks.write().await;
            std::mem::take(&mut *guard)
        };
        for t in tasks {
            let _ = t.await;
        }
    }
}

impl PeerMesh {
    /// Construct a disabled no-op peer mesh (standalone single-node fast path).
    pub fn disabled() -> (Arc<Self>, Option<PeerMeshTasks>) {
        let (_tx, rx) = watch::channel(Arc::new(MaglevRing::build(Vec::new())));
        let mesh = Arc::new(Self {
            enabled: false,
            self_id: String::new(),
            ring_rx: rx,
            forwarders: Arc::new(RwLock::new(HashMap::new())),
            metrics: Arc::new(ClusterMetrics::default()),
            http_client: None,
            forward_timeout: Duration::from_secs(2),
            forward_queue_capacity: 64,
            fallback_local: Arc::new(|_| {}),
        });
        (mesh, None)
    }

    /// Initialize an active Maglev consistent-hash peer mesh, spawning per-peer forwarders
    /// and the active `/readyz` health-check + optional DNS discovery loop.
    ///
    /// # Errors
    /// Returns [`TlsError`] if outbound `[cluster.tls]` certificates or CA bundle fail to load.
    pub async fn start(
        cfg: &ClusterConfig,
        has_tls: bool,
        fallback_local: impl Fn(Bytes) + Send + Sync + 'static,
    ) -> Result<(Arc<Self>, PeerMeshTasks), TlsError> {
        let http_client = ReloadableHttpClient::new(&cfg.tls, false)?;
        let initial_peers = cfg.peers.clone();
        let initial_ring = Arc::new(MaglevRing::build(initial_peers.clone()));
        let metrics = Arc::new(ClusterMetrics::default());
        metrics
            .healthy_peers
            .store(initial_ring.peer_count() as u64, Ordering::Relaxed);

        let (ring_tx, ring_rx) = watch::channel(initial_ring);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let forwarders = Arc::new(RwLock::new(HashMap::new()));
        let forwarder_tasks = Arc::new(RwLock::new(Vec::new()));
        let fallback_arc: LocalFallbackFn = Arc::new(fallback_local);

        let mesh = Arc::new(Self {
            enabled: true,
            self_id: cfg.self_id.clone(),
            ring_rx,
            forwarders: Arc::clone(&forwarders),
            metrics: Arc::clone(&metrics),
            http_client: Some(http_client.clone()),
            forward_timeout: cfg.forward_timeout.as_duration(),
            forward_queue_capacity: cfg.forward_queue_capacity,
            fallback_local: Arc::clone(&fallback_arc),
        });

        // Pre-spawn persistent HTTP/HTTPS forwarder workers for every remote static peer!
        for peer in &initial_peers {
            if peer.id != cfg.self_id {
                mesh.ensure_forwarder(peer, &forwarder_tasks).await;
            }
        }

        let health_task = spawn_health_and_discovery_loop(
            cfg.clone(),
            has_tls,
            http_client,
            Arc::clone(&mesh),
            ring_tx,
            Arc::clone(&forwarder_tasks),
            shutdown_rx,
        );

        let tasks = PeerMeshTasks {
            shutdown_tx: Some(shutdown_tx),
            health_task: Some(health_task),
            forwarder_tasks,
        };
        Ok((mesh, tasks))
    }

    /// Returns `true` when cluster peer routing is active.
    #[inline]
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Reference to lock-free cluster metrics.
    pub fn metrics(&self) -> &Arc<ClusterMetrics> {
        &self.metrics
    }

    /// Pre-build and validate a replacement outbound peer TLS client without committing yet.
    ///
    /// # Errors
    /// Returns [`TlsError`] if rotated peer CA or mTLS client cert/key files fail to load.
    pub fn prepare_tls_reload(
        &self,
        tls: &ClientTlsConfig,
    ) -> Result<Option<HallowHttpClient>, TlsError> {
        match &self.http_client {
            Some(holder) => holder.prepare(tls).map(Some),
            None => Ok(None),
        }
    }

    /// Atomically commit a pre-validated outbound peer TLS client.
    pub fn commit_tls_reload(&self, next: Option<HallowHttpClient>) {
        if let (Some(holder), Some(client)) = (&self.http_client, next) {
            holder.commit(client);
        }
    }

    /// Current Maglev ring snapshot (wait-free clone of `Arc`).
    pub fn current_ring(&self) -> Arc<MaglevRing> {
        Arc::clone(&self.ring_rx.borrow())
    }

    /// Route an incoming OTLP `ExportTraceServiceRequest` wire buffer using single-hop Maglev hashing.
    ///
    /// - If cluster mode is disabled or `is_forwarded == true` (`x-hallow-forwarded: 1`), returns
    ///   `RouteDecision::AllLocal` immediately (physically preventing routing loops!).
    /// - If every span hashes to `self_id`, returns `RouteDecision::AllLocal` with zero memcpy!
    /// - Otherwise splits remote spans by owner peer and dispatches them asynchronously.
    pub async fn route_trace_batch(&self, payload: Bytes, is_forwarded: bool) -> RouteDecision {
        if !self.enabled {
            return RouteDecision::AllLocal(payload);
        }
        if is_forwarded {
            let mut count = 0u64;
            let _ = scan_export_trace_request(&payload, |_| count += 1);
            self.metrics
                .spans_received_forwarded
                .fetch_add(count, Ordering::Relaxed);
            return RouteDecision::AllLocal(payload);
        }

        let ring = self.current_ring();
        if ring.peer_count() <= 1 {
            return RouteDecision::AllLocal(payload);
        }

        // Pass 1 (zero-copy fast-path check): check if all spans belong locally!
        let mut any_remote = false;
        let mut total_spans = 0u64;
        let scan_res = scan_export_trace_request(&payload, |span| {
            total_spans += 1;
            if let Some(owner) = ring.owner_for_trace(span.trace_id)
                && owner.id != self.self_id
            {
                any_remote = true;
            }
        });
        if scan_res.is_err() || !any_remote {
            self.metrics
                .spans_local
                .fetch_add(total_spans, Ordering::Relaxed);
            return RouteDecision::AllLocal(payload);
        }

        // Pass 2: group raw span slices cleanly by owning peer ID without decoding fields!
        let mut local_buf = Vec::new();
        let mut local_spans = 0u64;
        let mut remote_bufs: BTreeMap<&str, (Vec<u8>, usize)> = BTreeMap::new();

        let _ = scan_export_trace_request(&payload, |span| {
            let owner_id = ring
                .owner_for_trace(span.trace_id)
                .map_or(self.self_id.as_str(), |p| p.id.as_str());
            if owner_id == self.self_id {
                append_single_span_envelope(
                    span.raw_resource,
                    span.raw_scope,
                    span.raw_span,
                    &mut local_buf,
                );
                local_spans += 1;
            } else {
                let entry = remote_bufs
                    .entry(owner_id)
                    .or_insert_with(|| (Vec::with_capacity(2048), 0));
                append_single_span_envelope(
                    span.raw_resource,
                    span.raw_scope,
                    span.raw_span,
                    &mut entry.0,
                );
                entry.1 += 1;
            }
        });

        let fwd_map = self.forwarders.read().await;
        for (peer_id, (wire, span_cnt)) in remote_bufs {
            let bytes = Bytes::from(wire);
            let enqueued = fwd_map.get(peer_id).is_some_and(|tx| {
                tx.try_send(ForwardBatchJob {
                    payload: bytes.clone(),
                    span_count: span_cnt,
                })
                .is_ok()
            });
            if !enqueued {
                // Graceful degradation: never lose error traces when a peer queue saturates!
                self.metrics
                    .forward_fallbacks
                    .fetch_add(span_cnt as u64, Ordering::Relaxed);
                local_buf.extend_from_slice(&bytes);
                local_spans += span_cnt as u64;
            }
        }
        drop(fwd_map);

        if local_spans > 0 {
            self.metrics
                .spans_local
                .fetch_add(local_spans, Ordering::Relaxed);
        }
        RouteDecision::Split {
            local_payload: (!local_buf.is_empty()).then(|| Bytes::from(local_buf)),
        }
    }

    async fn ensure_forwarder(
        &self,
        peer: &PeerConfig,
        forwarder_tasks: &Arc<RwLock<Vec<JoinHandle<()>>>>,
    ) {
        if self.forwarders.read().await.contains_key(&peer.id) {
            return;
        }
        let (tx, mut rx) = mpsc::channel::<ForwardBatchJob>(self.forward_queue_capacity);
        let endpoint = format!("{}/v1/traces", peer.otlp_endpoint.trim_end_matches('/'));
        let req_timeout = self.forward_timeout;
        let metrics = Arc::clone(&self.metrics);
        let fallback = Arc::clone(&self.fallback_local);
        let Some(client_holder) = self.http_client.clone() else {
            return;
        };

        let task = tokio::spawn(async move {
            while let Some(job) = rx.recv().await {
                let client = client_holder.load();
                let mut sent = false;
                for _attempt in 0..2u8 {
                    let Ok(req) = Request::builder()
                        .method(Method::POST)
                        .uri(&endpoint)
                        .header(CONTENT_TYPE, "application/x-protobuf")
                        .header(FORWARDED_HEADER, HeaderValue::from_static("1"))
                        .body(Full::new(job.payload.clone()))
                    else {
                        break;
                    };
                    if let Ok(Ok(resp)) = timeout(req_timeout, client.request(req)).await {
                        let status = resp.status();
                        let _ = read_body(resp, MAX_ANSWER_BYTES, req_timeout).await;
                        if status.is_success() {
                            sent = true;
                            break;
                        }
                    }
                }
                if sent {
                    metrics
                        .spans_forwarded
                        .fetch_add(job.span_count as u64, Ordering::Relaxed);
                    metrics.batches_forwarded.fetch_add(1, Ordering::Relaxed);
                } else {
                    metrics.forward_failures.fetch_add(1, Ordering::Relaxed);
                    metrics
                        .forward_fallbacks
                        .fetch_add(job.span_count as u64, Ordering::Relaxed);
                    PEER_FALLBACK_LOG.emit(
                        LogLevel::Warn,
                        "peer_forward_fallback",
                        &[("endpoint", &endpoint)],
                    );
                    (fallback)(job.payload);
                }
            }
        });

        self.forwarders.write().await.insert(peer.id.clone(), tx);
        forwarder_tasks.write().await.push(task);
    }
}

fn append_single_span_envelope(
    raw_resource: &[u8],
    raw_scope: &[u8],
    raw_span: &[u8],
    out: &mut Vec<u8>,
) {
    let mut ss = Vec::with_capacity(raw_scope.len() + raw_span.len() + 16);
    if !raw_scope.is_empty() {
        append_len_field(1, raw_scope, &mut ss);
    }
    append_len_field(2, raw_span, &mut ss);

    let mut rs = Vec::with_capacity(raw_resource.len() + ss.len() + 16);
    if !raw_resource.is_empty() {
        append_len_field(1, raw_resource, &mut rs);
    }
    append_len_field(2, &ss, &mut rs);

    append_len_field(1, &rs, out);
}

/// Resolve an optional Kubernetes headless Service DNS target into [`PeerConfig`] entries.
/// They have the settings of this one, so they take data with TLS when it does.
pub async fn discover_dns_peers(
    host: &str,
    otlp_port: u16,
    admin_port: u16,
    has_tls: bool,
) -> Vec<PeerConfig> {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let Ok(addrs) = tokio::net::lookup_host((trimmed, otlp_port)).await else {
        return Vec::new();
    };
    let scheme = if has_tls { "https" } else { "http" };
    let mut peers = Vec::new();
    for addr in addrs {
        let ip = addr.ip();
        let host_fmt = if ip.is_ipv6() {
            format!("[{ip}]")
        } else {
            ip.to_string()
        };
        peers.push(PeerConfig {
            id: ip.to_string(),
            otlp_endpoint: format!("{scheme}://{host_fmt}:{otlp_port}"),
            admin_endpoint: format!("http://{host_fmt}:{admin_port}"),
        });
    }
    peers.sort_by(|a, b| a.id.cmp(&b.id));
    peers.dedup_by(|a, b| a.id == b.id);
    peers
}

fn spawn_health_and_discovery_loop(
    cfg: ClusterConfig,
    has_tls: bool,
    client_holder: ReloadableHttpClient,
    mesh: Arc<PeerMesh>,
    ring_tx: watch::Sender<Arc<MaglevRing>>,
    forwarder_tasks: Arc<RwLock<Vec<JoinHandle<()>>>>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut fail_counts: HashMap<String, u32> = HashMap::new();
        let probe_timeout = cfg.health_check_timeout.as_duration();
        let mut interval = tokio::time::interval(cfg.health_check_interval.as_duration());
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Skip immediate first tick so freshly booted sibling nodes have time to bind listeners.
        interval.tick().await;

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                _ = interval.tick() => {
                    let mut known = cfg.peers.clone();
                    if !cfg.dns_discovery.trim().is_empty() {
                        let discovered = discover_dns_peers(
                            &cfg.dns_discovery,
                            cfg.dns_otlp_port,
                            cfg.dns_admin_port,
                            has_tls,
                        )
                        .await;
                        for p in discovered {
                            if !known.iter().any(|k| k.id == p.id) {
                                known.push(p);
                            }
                        }
                    }

                    let mut healthy = Vec::with_capacity(known.len());
                    for peer in &known {
                        if peer.id == cfg.self_id {
                            healthy.push(peer.clone());
                            continue;
                        }
                        mesh.ensure_forwarder(peer, &forwarder_tasks).await;
                        let url = format!("{}/readyz", peer.admin_endpoint.trim_end_matches('/'));
                        let client = client_holder.load();
                        let ok = probe_readyz(&client, &url, probe_timeout).await;
                        if ok {
                            let prev = fail_counts.insert(peer.id.clone(), 0).unwrap_or(0);
                            if prev >= cfg.unhealthy_threshold {
                                obslog::log_event(
                                    LogLevel::Info,
                                    "peer_recovered",
                                    &[("peer_id", &peer.id), ("admin_url", &url)],
                                );
                            }
                            healthy.push(peer.clone());
                        } else {
                            let cnt = fail_counts.entry(peer.id.clone()).or_insert(0);
                            *cnt = cnt.saturating_add(1);
                            if *cnt == cfg.unhealthy_threshold {
                                obslog::log_event(
                                    LogLevel::Warn,
                                    "peer_unhealthy",
                                    &[("peer_id", &peer.id), ("admin_url", &url)],
                                );
                            }
                            if *cnt < cfg.unhealthy_threshold {
                                healthy.push(peer.clone());
                            }
                        }
                    }

                    let new_ring = Arc::new(MaglevRing::build(healthy));
                    mesh.metrics
                        .healthy_peers
                        .store(new_ring.peer_count() as u64, Ordering::Relaxed);
                    let _ = ring_tx.send(new_ring);
                    // Pods that are gone have no address any more.
                    let is_known = |id: &String| known.iter().any(|peer| peer.id == *id);
                    fail_counts.retain(|id, _| is_known(id));
                    mesh.forwarders.write().await.retain(|id, _| is_known(id));
                    forwarder_tasks.write().await.retain(|task| !task.is_finished());
                }
            }
        }
    })
}

async fn probe_readyz(client: &HallowHttpClient, url: &str, probe_timeout: Duration) -> bool {
    let Ok(req) = Request::builder()
        .method(Method::GET)
        .uri(url)
        .body(Full::new(Bytes::new()))
    else {
        return false;
    };
    match timeout(probe_timeout, client.request(req)).await {
        Ok(Ok(resp)) => {
            let ok = resp.status().is_success();
            let _ = read_body(resp, MAX_ANSWER_BYTES, probe_timeout).await;
            ok
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_peers(n: usize) -> Vec<PeerConfig> {
        (0..n)
            .map(|i| PeerConfig {
                id: format!("hallow-{i}"),
                otlp_endpoint: format!("http://10.0.0.{}:4318", i + 1),
                admin_endpoint: format!("http://10.0.0.{}:9090", i + 1),
            })
            .collect()
    }

    #[test]
    fn maglev_ring_is_deterministic_balanced_and_minimizes_key_movement() {
        // Empty ring edge case
        let empty = MaglevRing::build(Vec::new());
        assert_eq!(empty.peer_count(), 0);
        assert!(empty.owner_for_trace([1u8; 16]).is_none());

        // Order independence across peers
        let p_fwd = mk_peers(5);
        let mut p_rev = p_fwd.clone();
        p_rev.reverse();
        let ring_a = MaglevRing::build(p_fwd.clone());
        let ring_b = MaglevRing::build(p_rev);
        assert_eq!(ring_a.peers(), ring_b.peers());

        // Balance across 10,000 trace IDs (expected ~2,000 each within +/- 8%)
        let mut counts: HashMap<String, usize> = HashMap::new();
        let mut initial_owners = Vec::with_capacity(10_000);
        for i in 1u64..=10_000 {
            let mut tid = [0u8; 16];
            tid[..8].copy_from_slice(&i.to_le_bytes());
            tid[8..].copy_from_slice(&(i.wrapping_mul(0x9E37_79B9_7F4A_7C15)).to_le_bytes());
            let oa = ring_a.owner_for_trace(tid).unwrap().id.clone();
            let ob = ring_b.owner_for_trace(tid).unwrap().id.clone();
            assert_eq!(oa, ob);
            *counts.entry(oa.clone()).or_insert(0) += 1;
            initial_owners.push((tid, oa));
        }
        for i in 0..5 {
            let c = *counts.get(&format!("hallow-{i}")).unwrap_or(&0);
            assert!(
                (1_800..=2_200).contains(&c),
                "peer hallow-{i} got imbalanced share {c}/10000"
            );
        }

        // Remove 1 of 5 peers -> ideal disruption is ~20%; Maglev keeps >75% of remaining keys stable!
        let mut shrunk = p_fwd;
        shrunk.remove(2);
        let ring_4 = MaglevRing::build(shrunk);
        let mut stayed_same = 0usize;
        let mut eligible = 0usize;
        for (tid, old_owner) in &initial_owners {
            if old_owner == "hallow-2" {
                continue;
            }
            eligible += 1;
            if ring_4.owner_for_trace(*tid).unwrap().id == *old_owner {
                stayed_same += 1;
            }
        }
        #[allow(clippy::cast_precision_loss)]
        let stability = (stayed_same as f64) / (eligible as f64);
        assert!(
            stability >= 0.90,
            "expected >=90% key stability on surviving peers after node removal, got {:.2}%",
            stability * 100.0
        );
    }

    #[tokio::test]
    async fn discover_dns_peers_resolves_localhost_and_handles_empty() {
        assert!(discover_dns_peers("", 4318, 9090, false).await.is_empty());
        let peers = discover_dns_peers("localhost", 4318, 9090, true).await;
        assert!(peers.iter().all(|p| {
            p.otlp_endpoint.starts_with("https://") && p.admin_endpoint.starts_with("http://")
        }));
        let peers = discover_dns_peers("localhost", 4318, 9090, false).await;
        assert!(!peers.is_empty() && peers[0].otlp_endpoint.starts_with("http://"));
        assert!(
            peers
                .iter()
                .all(|p| p.otlp_endpoint.ends_with(":4318") && p.admin_endpoint.ends_with(":9090"))
        );
    }

    #[test]
    fn cluster_metrics_render_prometheus_includes_all_series() {
        let m = ClusterMetrics::default();
        m.healthy_peers.store(3, Ordering::Relaxed);
        m.spans_forwarded.store(42, Ordering::Relaxed);
        let mut out = String::new();
        m.render_prometheus(&mut out);
        assert!(out.contains("hallow_cluster_healthy_peers 3"));
        assert!(out.contains("hallow_cluster_spans_forwarded_total 42"));
        assert!(out.contains("hallow_cluster_forward_fallbacks_total 0"));
    }

    #[tokio::test]
    async fn peer_mesh_covers_fast_path_fallback_dns_and_debug() {
        // 1) Disabled mesh fast path + Debug impl
        let (disabled, tasks) = PeerMesh::disabled();
        assert!(tasks.is_none());
        assert!(format!("{disabled:?}").contains("PeerMesh"));
        assert!(matches!(
            disabled
                .route_trace_batch(Bytes::from_static(b"abc"), false)
                .await,
            RouteDecision::AllLocal(_)
        ));

        // 2) Single-node ring + DNS discovery tick + unreachable peer fallback!
        let fb_count = Arc::new(AtomicU64::new(0));
        let fb_ref = Arc::clone(&fb_count);
        let cfg = ClusterConfig {
            enabled: true,
            self_id: "hallow-self".to_owned(),
            peers: vec![
                PeerConfig {
                    id: "hallow-self".to_owned(),
                    otlp_endpoint: "http://127.0.0.1:1".to_owned(),
                    admin_endpoint: "http://127.0.0.1:1".to_owned(),
                },
                PeerConfig {
                    id: "hallow-dead".to_owned(),
                    otlp_endpoint: "http://127.0.0.1:1".to_owned(),
                    admin_endpoint: "http://127.0.0.1:1".to_owned(),
                },
            ],
            dns_discovery: "localhost".to_owned(),
            dns_otlp_port: 4318,
            dns_admin_port: 9090,
            health_check_interval: crate::config::HumanDuration::from_duration(
                Duration::from_millis(60),
            ),
            health_check_timeout: crate::config::HumanDuration::from_duration(
                Duration::from_millis(60),
            ),
            unhealthy_threshold: 1,
            forward_batch_max_spans: 16,
            forward_queue_capacity: 1,
            forward_timeout: crate::config::HumanDuration::from_duration(Duration::from_millis(60)),
            tls: crate::config::ClientTlsConfig::default(),
        };

        let (mesh, tasks) = PeerMesh::start(&cfg, false, move |_| {
            fb_ref.fetch_add(1, Ordering::Relaxed);
        })
        .await
        .unwrap();

        // Build a synthetic batch and flood to exercise both queue saturation fallback & HTTP failure fallback.
        let prepared = crate::bench::build_deterministic_batches(&crate::bench::BenchParams {
            total_traces: 40,
            spans_per_trace: 1,
            spans_per_batch: 4,
            ..Default::default()
        });
        for (batch, _) in &prepared.batches {
            let _ = mesh.route_trace_batch(batch.clone(), false).await;
        }

        // Also exercise single-span all-local zero-hop fast path (find a trace owned by self).
        let ring = mesh.current_ring();
        if let Some((local_batch, _)) = prepared.batches.iter().find(|(b, _)| {
            let mut all_self = true;
            let _ = scan_export_trace_request(b, |s| {
                if ring
                    .owner_for_trace(s.trace_id)
                    .is_some_and(|o| o.id != "hallow-self")
                {
                    all_self = false;
                }
            });
            all_self
        }) {
            assert!(matches!(
                mesh.route_trace_batch(local_batch.clone(), false).await,
                RouteDecision::AllLocal(_)
            ));
        }

        // Wait for health/DNS discovery loop to fire at least once -> shrinks dead peer out of ring.
        tokio::time::sleep(Duration::from_millis(160)).await;
        // Now test single-peer ring fast path if all remote peers were excluded.
        let _ = mesh.route_trace_batch(Bytes::from_static(b""), false).await;

        tasks.shutdown(&mesh).await;
        assert!(
            mesh.metrics().forward_fallbacks.load(Ordering::Relaxed) > 0
                || fb_count.load(Ordering::Relaxed) > 0
        );
    }
}
