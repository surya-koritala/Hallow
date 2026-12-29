//! Live Hallow OTLP gRPC (`:4317`) + HTTP (`:4318`) ingress, single-owner
//! fixed-arena + RED worker engine, and `/healthz` + `/readyz` + `/metrics` admin server.

use crate::arena::{ArenaStats, KeptSpan, TraceArena, hash_trace_id};
use crate::cardinality::CardinalityFirewall;
use crate::cluster::{ClusterMetrics, FORWARDED_HEADER, PeerMesh, PeerMeshTasks, RouteDecision};
use crate::cold::{
    ColdTapHandle, ColdTapMetrics, ColdTapReservation, ColdWire, LogArchive,
    spawn_cold_tap_with_pii, spawn_cold_tap_with_store_and_pii,
};
use crate::config::{
    ArenaConfig, ByteSize, HallowConfig, LogLevel, LogsConfig, RedMetricsConfig, SamplingConfig,
};
use crate::control::api::{
    handle_capture_control, handle_capture_snapshot, handle_capture_sse, json_resp,
    static_asset_resp,
};
use crate::control::preview::{LiveCaptureHub, PreviewEngine, parse_preview_request_json};
use crate::control::worker::{
    VolumeCut, WorkerAgentState, WorkerDestSnapshot, WorkerHeartbeat, WorkerTelemetrySource,
    spawn_worker_agent,
};
use crate::control::{ControlBody, json_error, ui_assets};
use crate::destinations::fields::{for_each_resource_field, value_text};
use crate::destinations::{DestinationRouter, DestinationsMetrics, push_json_str};
use crate::direct_path::{
    DirectBufferPools, DirectLogContext, DirectLogState, LogTaps, dispatch_otlp_logs_direct,
};
use crate::exporter::{
    ExportJob, ExportKind, ExporterMetrics, HotExporterHandle, try_spawn_hot_exporter,
};
use crate::fold::{LogFolders, lock};
use crate::framer::TraceBatchFramer;
use crate::logs::{DrainLogFolder, LogBatchFramer, LogFolderStats};
use crate::lookup::LookupRegistry;
use crate::obslog::{self, RateLimitedLog};
use crate::pii::{PiiCache, PiiFirewall};
use crate::pipeline::{PipelineEngine, PipelineVmState};
use crate::red::{RedAggregator, RedStats};
use crate::sources::{SourceAddresses, SourceMetrics, SourceSink, SourceSupervisor};
use crate::tape::{EventKind, EventTape, FieldValue};
use crate::tls::ReloadableServerTls;
use crate::wire::{
    LogRecordView, SpanView, append_len_field, encode_varint, peek_first_resource_service_name,
    scan_export_logs_request, scan_export_trace_request,
};
use bytes::{BufMut, Bytes, BytesMut};
use flate2::read::MultiGzDecoder;
use http::header::{AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE, HeaderValue, WWW_AUTHENTICATE};
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::borrow::Cow;
use std::cell::RefCell;
use std::convert::Infallible;
use std::fmt::Write as _;
use std::io::Read;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::task::JoinHandle;
use zstd::stream::raw::{Decoder as RawZstdDecoder, InBuffer, Operation as _, OutBuffer};

const OTLP_GRPC_TRACE_PATH: &str = "/opentelemetry.proto.collector.trace.v1.TraceService/Export";
const OTLP_GRPC_METRICS_PATH: &str =
    "/opentelemetry.proto.collector.metrics.v1.MetricsService/Export";
const OTLP_GRPC_LOGS_PATH: &str = "/opentelemetry.proto.collector.logs.v1.LogsService/Export";

static TLS_HANDSHAKE_LOG: RateLimitedLog = RateLimitedLog::new();

#[derive(Debug, Clone)]
struct IngressContext {
    ingest_tx: TraceIngestRouter,
    log_ingest_tx: LogIngestRouter,
    exporter: HotExporterHandle,
    cold_tap: Option<ColdTapHandle>,
    cardinality: Arc<CardinalityFirewall>,
    transform_rx: watch::Receiver<Arc<LiveTransformSnapshot>>,
    peer_mesh: Arc<PeerMesh>,
    metrics: Arc<RuntimeMetrics>,
    capture: Arc<LiveCaptureHub>,
    direct: DirectLogContext,
    max_req: usize,
    max_decomp: usize,
}

#[derive(Debug, Clone, Copy)]
struct WireSlice {
    off: u32,
    len: u32,
}

impl WireSlice {
    #[inline]
    fn from_subslice(base: &[u8], sub: &[u8]) -> Self {
        if sub.is_empty() {
            return Self { off: 0, len: 0 };
        }
        let off = (sub.as_ptr() as usize).saturating_sub(base.as_ptr() as usize);
        #[allow(clippy::cast_possible_truncation)]
        Self {
            off: off as u32,
            len: sub.len() as u32,
        }
    }

    #[inline]
    fn slice(self, base: &[u8]) -> &[u8] {
        let start = self.off as usize;
        let end = start.saturating_add(self.len as usize).min(base.len());
        &base[start..end]
    }
}

#[derive(Debug, Clone, Copy)]
struct IndexedSpan {
    trace_id: [u8; 16],
    span_id: [u8; 8],
    parent_span_id: WireSlice,
    service_name: WireSlice,
    span_name: WireSlice,
    start_time_unix_nano: u64,
    end_time_unix_nano: u64,
    status_code: u8,
    kind: u8,
    http_status_code: Option<u16>,
    raw_resource: WireSlice,
    raw_scope: WireSlice,
    raw_span: WireSlice,
}

impl IndexedSpan {
    const EMPTY: Self = Self {
        trace_id: [0; 16],
        span_id: [0; 8],
        parent_span_id: WireSlice { off: 0, len: 0 },
        service_name: WireSlice { off: 0, len: 0 },
        span_name: WireSlice { off: 0, len: 0 },
        start_time_unix_nano: 0,
        end_time_unix_nano: 0,
        status_code: 0,
        kind: 0,
        http_status_code: None,
        raw_resource: WireSlice { off: 0, len: 0 },
        raw_scope: WireSlice { off: 0, len: 0 },
        raw_span: WireSlice { off: 0, len: 0 },
    };

    #[inline]
    fn from_view(base: &[u8], v: &SpanView<'_>) -> Self {
        Self {
            trace_id: v.trace_id,
            span_id: v.span_id,
            parent_span_id: WireSlice::from_subslice(base, v.parent_span_id),
            service_name: WireSlice::from_subslice(base, v.service_name),
            span_name: WireSlice::from_subslice(base, v.span_name),
            start_time_unix_nano: v.start_time_unix_nano,
            end_time_unix_nano: v.end_time_unix_nano,
            status_code: v.status_code,
            kind: v.kind,
            http_status_code: v.http_status_code,
            raw_resource: WireSlice::from_subslice(base, v.raw_resource),
            raw_scope: WireSlice::from_subslice(base, v.raw_scope),
            raw_span: WireSlice::from_subslice(base, v.raw_span),
        }
    }

    #[inline]
    fn as_view<'a>(&self, base: &'a [u8]) -> SpanView<'a> {
        SpanView {
            trace_id: self.trace_id,
            span_id: self.span_id,
            parent_span_id: self.parent_span_id.slice(base),
            service_name: self.service_name.slice(base),
            span_name: self.span_name.slice(base),
            start_time_unix_nano: self.start_time_unix_nano,
            end_time_unix_nano: self.end_time_unix_nano,
            status_code: self.status_code,
            kind: self.kind,
            http_status_code: self.http_status_code,
            raw_resource: self.raw_resource.slice(base),
            raw_scope: self.raw_scope.slice(base),
            raw_span: self.raw_span.slice(base),
        }
    }
}

#[derive(Debug)]
enum TraceShardBatch {
    Raw {
        payload: Bytes,
        _permit: OwnedSemaphorePermit,
    },
    Indexed {
        payload: Bytes,
        spans: Arc<[IndexedSpan]>,
        start: usize,
        end: usize,
        _permit: Arc<OwnedSemaphorePermit>,
    },
}

#[derive(Debug)]
struct LogShardBatch {
    payload: Bytes,
    _permit: OwnedSemaphorePermit,
}

thread_local! {
    static TRACE_SHARD_SCRATCH: RefCell<Vec<(u8, IndexedSpan)>> =
        RefCell::new(Vec::with_capacity(512));
    static OTLP_PII_CACHE: RefCell<Option<(Arc<PiiFirewall>, PiiCache)>> =
        const { RefCell::new(None) };
}

/// OTLP traces or metrics with everything personal masked, if `[pii]` is on.
fn mask_otlp(pii: &Arc<PiiFirewall>, kind: ExportKind, payload: Bytes) -> Bytes {
    if !pii.is_enabled() {
        return payload;
    }
    let masked = OTLP_PII_CACHE.with_borrow_mut(|held| {
        let (_, cache) = match held {
            Some(held) if Arc::ptr_eq(&held.0, pii) => held,
            _ => held.insert((Arc::clone(pii), pii.new_cache())),
        };
        let masked = match kind {
            ExportKind::Traces => pii.redact_otlp_traces_cached(&payload, cache),
            ExportKind::Metrics => pii.redact_otlp_metrics_cached(&payload, cache),
            // (logs are masked after the last step of their pipelines)
            ExportKind::Logs | ExportKind::EncodedLogs => return None,
        };
        match masked {
            Cow::Owned(masked) => Some(Bytes::from(masked)),
            Cow::Borrowed(_) => None,
        }
    });
    masked.unwrap_or(payload)
}

#[inline]
fn hash_service_name(svc: &[u8]) -> u64 {
    let mut h: u64 = 0xCBF2_9CE4_8422_2325;
    for &b in svc {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    h ^= h >> 30;
    h = h.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    h ^ (h >> 31)
}

fn counting_sort_spans(
    scratch: &[(u8, IndexedSpan)],
    counts: &[u32; 64],
    n: usize,
) -> (Arc<[IndexedSpan]>, [usize; 64], [usize; 64]) {
    let mut starts = [0usize; 64];
    let mut cursors = [0usize; 64];
    let mut running = 0usize;
    for idx in 0..n {
        starts[idx] = running;
        cursors[idx] = running;
        running += counts[idx] as usize;
    }
    let mut flat = vec![IndexedSpan::EMPTY; scratch.len()];
    for &(shard_u8, span) in scratch {
        let idx = shard_u8 as usize;
        let pos = cursors[idx];
        flat[pos] = span;
        cursors[idx] = pos + 1;
    }
    (flat.into(), starts, cursors)
}

/// Shared-nothing trace shard router dispatching spans by `hash_trace_id(trace_id) % N`
/// using a thread-local scratch buffer + single-allocation counting-sort flat `Arc<[IndexedSpan]>`
/// with atomic `try_reserve()` backpressure and zero-copy refcounted `Bytes`.
#[derive(Debug, Clone)]
struct TraceIngestRouter {
    shards: Arc<[mpsc::Sender<TraceShardBatch>]>,
    byte_budget: Arc<Semaphore>,
    max_ingest_bytes: usize,
    exporter: HotExporterHandle,
    cold_tap: Option<ColdTapHandle>,
    transform_rx: watch::Receiver<Arc<LiveTransformSnapshot>>,
    metrics: Arc<RuntimeMetrics>,
}

impl TraceIngestRouter {
    /// The traces for everything but the archive, and those for the archive. They are masked once,
    /// here, so no destination, sampling rule or span metric gets them as they came.
    fn mask(&self, payload: Bytes) -> (Bytes, Option<ColdWire>) {
        let pii = Arc::clone(&self.transform_rx.borrow().pii);
        let masked = mask_otlp(&pii, ExportKind::Traces, payload.clone());
        let archived = self.cold_tap.as_ref().map(|cold| {
            if cold.is_raw() {
                payload.into()
            } else {
                ColdWire {
                    bytes: masked.clone(),
                    is_masked: pii.is_enabled(),
                }
            }
        });
        (masked, archived)
    }

    fn try_send(&self, payload: Bytes) -> bool {
        // (nothing is masked in vain while there is no room, because senders try again)
        let has_room = self.shards.is_empty()
            || (self.byte_budget.available_permits() >= payload.len()
                && self.shards.iter().any(|shard| shard.capacity() > 0));
        if !has_room {
            return false;
        }
        let (payload, archived) = self.mask(payload);
        self.send(payload, archived)
    }

    #[allow(clippy::too_many_lines)]
    fn send(&self, payload: Bytes, archived: Option<ColdWire>) -> bool {
        let archived_len = archived.as_ref().map_or(0, |wire| wire.bytes.len());
        let n = self.shards.len();
        if n == 0 {
            // Edge / arena-disabled pass-through mode: reserve cold before hot commit in block mode
            // so a hot-rejected batch is never archived twice.
            let cold_res = if let Some(ref cold) = self.cold_tap
                && cold.is_blocking()
            {
                let Some(res) = cold.try_reserve_traces(archived_len) else {
                    return false;
                };
                Some(res)
            } else {
                None
            };
            if !self.exporter.try_enqueue(ExportJob {
                kind: ExportKind::Traces,
                payload,
                item_count: 1,
            }) {
                drop(cold_res);
                return false;
            }
            self.archive(cold_res, archived);
            return true;
        }
        let cost = payload.len().clamp(1, self.max_ingest_bytes);
        let cost = u32::try_from(cost).unwrap_or(u32::MAX);
        let Ok(permit) = Arc::clone(&self.byte_budget).try_acquire_many_owned(cost) else {
            return false;
        };
        if n == 1 {
            let Ok(slot) = self.shards[0].try_reserve() else {
                return false;
            };
            let cold_res = if let Some(ref cold) = self.cold_tap
                && cold.is_blocking()
            {
                let Some(res) = cold.try_reserve_traces(archived_len) else {
                    return false;
                };
                Some(res)
            } else {
                None
            };
            self.archive(cold_res, archived);
            slot.send(TraceShardBatch::Raw {
                payload,
                _permit: permit,
            });
            return true;
        }

        TRACE_SHARD_SCRATCH.with(|cell| {
            let mut scratch = cell.borrow_mut();
            scratch.clear();
            let mut counts = [0u32; 64];
            let mut first_shard = 0usize;
            let mut active_shards = 0usize;

            let scan_res = scan_export_trace_request(&payload, |span| {
                #[allow(clippy::cast_possible_truncation)]
                let idx = (hash_trace_id(span.trace_id) as usize) % n;
                if counts[idx] == 0 {
                    first_shard = idx;
                    active_shards += 1;
                }
                counts[idx] += 1;
                #[allow(clippy::cast_possible_truncation)]
                scratch.push((idx as u8, IndexedSpan::from_view(&payload, &span)));
            });
            if scan_res.is_err() {
                self.metrics
                    .wire_scan_errors
                    .fetch_add(1, Ordering::Relaxed);
            }

            if active_shards == 0 {
                scratch.clear();
                if scan_res.is_ok()
                    && let Some(ref cold) = self.cold_tap
                {
                    let cold_res = if cold.is_blocking() {
                        let Some(res) = cold.try_reserve_traces(archived_len) else {
                            return false;
                        };
                        Some(res)
                    } else {
                        None
                    };
                    self.archive(cold_res, archived);
                }
                return true;
            }

            // Single-shard fast path: 0 heap allocations!
            if active_shards == 1 {
                scratch.clear();
                let Ok(slot) = self.shards[first_shard].try_reserve() else {
                    return false;
                };
                let cold_res = if let Some(ref cold) = self.cold_tap
                    && cold.is_blocking()
                {
                    let Some(res) = cold.try_reserve_traces(archived_len) else {
                        return false;
                    };
                    Some(res)
                } else {
                    None
                };
                self.archive(cold_res, archived);
                slot.send(TraceShardBatch::Raw {
                    payload,
                    _permit: permit,
                });
                return true;
            }

            // Reserve slots atomically across all target shards before committing any send.
            let mut reserved = Vec::with_capacity(active_shards);
            for (idx, &cnt) in counts.iter().enumerate().take(n) {
                if cnt == 0 {
                    continue;
                }
                let Ok(slot) = self.shards[idx].try_reserve() else {
                    scratch.clear();
                    return false;
                };
                reserved.push((idx, slot));
            }
            let cold_res = if let Some(ref cold) = self.cold_tap
                && cold.is_blocking()
            {
                let Some(res) = cold.try_reserve_traces(archived_len) else {
                    scratch.clear();
                    return false;
                };
                Some(res)
            } else {
                None
            };

            // Counting-sort into ONE single exact-size flat Arc<[IndexedSpan]> allocation!
            let (flat_arc, starts, cursors) = counting_sort_spans(&scratch, &counts, n);
            scratch.clear();

            self.archive(cold_res, archived);
            let shared_permit = Arc::new(permit);
            for (idx, slot) in reserved {
                slot.send(TraceShardBatch::Indexed {
                    payload: payload.clone(),
                    spans: Arc::clone(&flat_arc),
                    start: starts[idx],
                    end: cursors[idx],
                    _permit: Arc::clone(&shared_permit),
                });
            }
            true
        })
    }

    /// Hand `archived` to the archive, in the room that was reserved for it if there is any.
    fn archive(&self, reserved: Option<ColdTapReservation>, archived: Option<ColdWire>) {
        match (reserved, &self.cold_tap, archived) {
            (Some(room), _, Some(wire)) => room.commit_wire(wire),
            (None, Some(cold), Some(wire)) => {
                let _ = cold.try_enqueue_wire(wire);
            }
            _ => {}
        }
    }
}

/// Shared-nothing log shard router dispatching batches by `service.name` peek (~15 ns, 0 allocs)
/// with automatic load-aware spillover when a single hot service saturates its preferred shard,
/// preserving Drain dedup under normal load while scaling across all cores under single-service floods.
#[derive(Debug, Clone)]
struct LogIngestRouter {
    shards: Arc<[mpsc::Sender<LogShardBatch>]>,
    per_shard_cap: usize,
    folding_enabled: Arc<AtomicBool>,
    spill_cursor: Arc<AtomicU64>,
    byte_budget: Arc<Semaphore>,
    max_ingest_bytes: usize,
    destinations: Option<watch::Receiver<Arc<DestinationRouter>>>,
    cold_tap: Option<ColdTapHandle>,
}

impl LogIngestRouter {
    fn try_send(&self, payload: Bytes) -> bool {
        if let Some(ref dest_rx) = self.destinations {
            let router = dest_rx.borrow();
            if router.is_enabled() {
                let svc =
                    std::str::from_utf8(peek_first_resource_service_name(&payload)).unwrap_or("");
                let in_flight = self
                    .max_ingest_bytes
                    .saturating_sub(self.byte_budget.available_permits());
                if router.would_reject_wal_full(
                    crate::destinations::DestSignal::Logs,
                    svc,
                    payload.len(),
                    in_flight,
                ) {
                    return false;
                }
            }
        }
        // A payload that is larger than the whole queue may pass when the queue is empty.
        let cost = payload.len().clamp(1, self.max_ingest_bytes);
        let cost = u32::try_from(cost).unwrap_or(u32::MAX);
        let Ok(permit) = Arc::clone(&self.byte_budget).try_acquire_many_owned(cost) else {
            return false;
        };
        let n = self.shards.len();
        let idx = if n <= 1 {
            0
        } else if !self.folding_enabled.load(Ordering::Relaxed) {
            // Passthrough / transform-only mode: uniform round-robin across all N shards!
            #[allow(clippy::cast_possible_truncation)]
            {
                (self.spill_cursor.fetch_add(1, Ordering::Relaxed) as usize) % n
            }
        } else {
            let svc = peek_first_resource_service_name(&payload);
            #[allow(clippy::cast_possible_truncation)]
            let preferred = (hash_service_name(svc) as usize) % n;
            // Stick to preferred shard while < 50% full (100% optimal Drain template dedup);
            // spill to least-loaded shard once saturated so single-service storms scale to N cores!
            if self.shards[preferred].capacity().saturating_mul(2) >= self.per_shard_cap {
                preferred
            } else {
                #[allow(clippy::cast_possible_truncation)]
                let start = (self.spill_cursor.fetch_add(1, Ordering::Relaxed) as usize) % n;
                let mut best = preferred;
                let mut best_cap = self.shards[preferred].capacity();
                for off in 0..n {
                    let cand = (start + off) % n;
                    let cap = self.shards[cand].capacity();
                    if cap > best_cap {
                        best_cap = cap;
                        best = cand;
                    }
                }
                best
            }
        };
        let Ok(slot) = self.shards[idx].try_reserve() else {
            return false;
        };
        let cold_res = if let Some(ref cold) = self.cold_tap
            && cold.is_blocking()
        {
            let Some(res) = cold.try_reserve_logs(payload.len()) else {
                return false;
            };
            Some(res)
        } else {
            None
        };
        if let Some(res) = cold_res {
            res.commit(payload.clone());
        } else if let Some(ref cold) = self.cold_tap {
            let _ = cold.try_enqueue_logs(payload.clone());
        }
        slot.send(LogShardBatch {
            payload,
            _permit: permit,
        });
        true
    }
}

#[repr(align(64))]
#[derive(Debug, Default)]
struct ShardGaugeSlot {
    active_traces: AtomicU64,
    healthy_occ_bps: AtomicU64,
    priority_occ_bps: AtomicU64,
    red_active_series: AtomicU64,
    logs_templates_active: AtomicU64,
}

/// Lock-free runtime counters published by `/metrics`.
#[derive(Debug, Default)]
pub struct RuntimeMetrics {
    pub requests_accepted: AtomicU64,
    pub requests_rejected_backpressure: AtomicU64,
    pub requests_rejected_invalid: AtomicU64,
    pub requests_rejected_too_large: AtomicU64,
    pub wire_scan_errors: AtomicU64,
    pub spans_ingested: AtomicU64,
    pub traces_kept_error: AtomicU64,
    pub traces_kept_slow: AtomicU64,
    pub traces_kept_probabilistic: AtomicU64,
    pub traces_dropped_healthy: AtomicU64,
    pub traces_early_evicted_healthy: AtomicU64,
    pub traces_early_flushed_priority: AtomicU64,
    pub spans_emitted: AtomicU64,
    pub red_spans_recorded: AtomicU64,
    pub red_total_errors: AtomicU64,
    pub red_active_series: AtomicU64,
    pub red_overflow_spans: AtomicU64,
    pub active_traces: AtomicU64,
    pub healthy_occupancy_bps: AtomicU64,
    pub priority_occupancy_bps: AtomicU64,
    pub logs_ingested: AtomicU64,
    pub logs_emitted_immediate: AtomicU64,
    pub logs_folded_suppressed: AtomicU64,
    pub logs_summaries_emitted: AtomicU64,
    pub logs_templates_active: AtomicU64,
    pub logs_templates_evicted: AtomicU64,
    pub direct_path_active: AtomicU64,
    pub config_reloads: AtomicU64,
    pub config_reload_failures: AtomicU64,
    pub engine_shards: AtomicU64,
    pub ready: AtomicBool,
    shard_gauges: Vec<ShardGaugeSlot>,
}

impl RuntimeMetrics {
    fn with_shards(shard_count: usize) -> Self {
        let n = shard_count.max(1);
        let mut m = Self::default();
        m.engine_shards.store(n as u64, Ordering::Relaxed);
        m.shard_gauges = (0..n).map(|_| ShardGaugeSlot::default()).collect();
        m
    }

    /// Count logs that took the direct path. Like on the standard path, those that a pipeline
    /// dropped only count in its own metrics.
    pub(crate) fn count_direct_logs(&self, logs: crate::direct_path::LogCounts) {
        if logs.sent > 0 {
            for total in [&self.logs_ingested, &self.logs_emitted_immediate] {
                total.fetch_add(logs.sent, Ordering::Relaxed);
            }
        }
    }

    fn sync_log_shard(&self, shard_idx: usize, prev: &mut LogFolderStats, cur: &LogFolderStats) {
        let add = |atom: &AtomicU64, c: u64, p: u64| {
            let d = c.saturating_sub(p);
            if d > 0 {
                atom.fetch_add(d, Ordering::Relaxed);
            }
        };
        add(&self.logs_ingested, cur.logs_ingested, prev.logs_ingested);
        add(
            &self.logs_emitted_immediate,
            cur.logs_emitted_immediate,
            prev.logs_emitted_immediate,
        );
        add(
            &self.logs_folded_suppressed,
            cur.logs_folded_suppressed,
            prev.logs_folded_suppressed,
        );
        add(
            &self.logs_summaries_emitted,
            cur.logs_summaries_emitted,
            prev.logs_summaries_emitted,
        );
        add(
            &self.logs_templates_evicted,
            cur.templates_evicted,
            prev.templates_evicted,
        );
        *prev = *cur;

        if let Some(slot) = self.shard_gauges.get(shard_idx) {
            slot.logs_templates_active
                .store(cur.templates_active as u64, Ordering::Relaxed);
            let total_tpl: u64 = self
                .shard_gauges
                .iter()
                .map(|s| s.logs_templates_active.load(Ordering::Relaxed))
                .sum();
            self.logs_templates_active
                .store(total_tpl, Ordering::Relaxed);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn sync_engine_shard(
        &self,
        shard_idx: usize,
        prev_arena: &mut ArenaStats,
        cur_arena: &ArenaStats,
        prev_red: &mut RedStats,
        cur_red: &RedStats,
        active_traces: usize,
        healthy_occ: f64,
        priority_occ: f64,
    ) {
        let add = |atom: &AtomicU64, c: u64, p: u64| {
            let d = c.saturating_sub(p);
            if d > 0 {
                atom.fetch_add(d, Ordering::Relaxed);
            }
        };
        add(
            &self.spans_ingested,
            cur_arena.spans_ingested,
            prev_arena.spans_ingested,
        );
        add(
            &self.traces_kept_error,
            cur_arena.traces_kept_error,
            prev_arena.traces_kept_error,
        );
        add(
            &self.traces_kept_slow,
            cur_arena.traces_kept_slow,
            prev_arena.traces_kept_slow,
        );
        add(
            &self.traces_kept_probabilistic,
            cur_arena.traces_kept_probabilistic,
            prev_arena.traces_kept_probabilistic,
        );
        add(
            &self.traces_dropped_healthy,
            cur_arena.traces_dropped_healthy,
            prev_arena.traces_dropped_healthy,
        );
        add(
            &self.traces_early_evicted_healthy,
            cur_arena.traces_early_evicted_healthy,
            prev_arena.traces_early_evicted_healthy,
        );
        add(
            &self.traces_early_flushed_priority,
            cur_arena.traces_early_flushed_priority,
            prev_arena.traces_early_flushed_priority,
        );
        add(
            &self.spans_emitted,
            cur_arena.spans_emitted,
            prev_arena.spans_emitted,
        );
        add(
            &self.red_spans_recorded,
            cur_red.spans_recorded,
            prev_red.spans_recorded,
        );
        add(
            &self.red_total_errors,
            cur_red.total_errors,
            prev_red.total_errors,
        );
        add(
            &self.red_overflow_spans,
            cur_red.overflow_spans,
            prev_red.overflow_spans,
        );
        *prev_arena = *cur_arena;
        *prev_red = *cur_red;

        if let Some(slot) = self.shard_gauges.get(shard_idx) {
            slot.active_traces
                .store(active_traces as u64, Ordering::Relaxed);
            slot.red_active_series
                .store(cur_red.active_series as u64, Ordering::Relaxed);
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            {
                slot.healthy_occ_bps
                    .store((healthy_occ * 10_000.0) as u64, Ordering::Relaxed);
                slot.priority_occ_bps
                    .store((priority_occ * 10_000.0) as u64, Ordering::Relaxed);
            }
            let (mut sum_active, mut sum_red, mut max_h, mut max_p) = (0u64, 0u64, 0u64, 0u64);
            for s in &self.shard_gauges {
                sum_active += s.active_traces.load(Ordering::Relaxed);
                sum_red += s.red_active_series.load(Ordering::Relaxed);
                max_h = max_h.max(s.healthy_occ_bps.load(Ordering::Relaxed));
                max_p = max_p.max(s.priority_occ_bps.load(Ordering::Relaxed));
            }
            self.active_traces.store(sum_active, Ordering::Relaxed);
            self.red_active_series.store(sum_red, Ordering::Relaxed);
            self.healthy_occupancy_bps.store(max_h, Ordering::Relaxed);
            self.priority_occupancy_bps.store(max_p, Ordering::Relaxed);
        }
    }

    /// Render current metrics in Prometheus text exposition format.
    pub fn render_prometheus(
        &self,
        exporter: &ExporterMetrics,
        cold: &ColdTapMetrics,
        cardinality: &CardinalityFirewall,
        cluster: &ClusterMetrics,
    ) -> String {
        let mut out = String::with_capacity(2048);
        let items: [(&str, &AtomicU64); 33] = [
            ("hallow_requests_accepted_total", &self.requests_accepted),
            (
                "hallow_requests_rejected_total{reason=\"backpressure\"}",
                &self.requests_rejected_backpressure,
            ),
            (
                "hallow_requests_rejected_total{reason=\"invalid\"}",
                &self.requests_rejected_invalid,
            ),
            (
                "hallow_requests_rejected_total{reason=\"too_large\"}",
                &self.requests_rejected_too_large,
            ),
            ("hallow_wire_scan_errors_total", &self.wire_scan_errors),
            ("hallow_spans_ingested_total", &self.spans_ingested),
            ("hallow_spans_emitted_total", &self.spans_emitted),
            (
                "hallow_traces_decided_total{reason=\"error\"}",
                &self.traces_kept_error,
            ),
            (
                "hallow_traces_decided_total{reason=\"slow\"}",
                &self.traces_kept_slow,
            ),
            (
                "hallow_traces_decided_total{reason=\"probabilistic\"}",
                &self.traces_kept_probabilistic,
            ),
            (
                "hallow_traces_decided_total{reason=\"dropped_healthy\"}",
                &self.traces_dropped_healthy,
            ),
            (
                "hallow_traces_decided_total{reason=\"early_evicted_healthy\"}",
                &self.traces_early_evicted_healthy,
            ),
            (
                "hallow_traces_decided_total{reason=\"early_flushed_priority\"}",
                &self.traces_early_flushed_priority,
            ),
            ("hallow_arena_active_traces", &self.active_traces),
            (
                "hallow_arena_healthy_occupancy_bps",
                &self.healthy_occupancy_bps,
            ),
            (
                "hallow_arena_priority_occupancy_bps",
                &self.priority_occupancy_bps,
            ),
            ("hallow_red_spans_recorded_total", &self.red_spans_recorded),
            ("hallow_red_errors_total", &self.red_total_errors),
            ("hallow_red_active_series", &self.red_active_series),
            ("hallow_red_overflow_spans_total", &self.red_overflow_spans),
            (
                "hallow_hot_export_trace_batches_total",
                &exporter.trace_batches_sent,
            ),
            (
                "hallow_hot_export_trace_spans_total",
                &exporter.trace_spans_sent,
            ),
            (
                "hallow_hot_export_metric_batches_total",
                &exporter.metric_batches_sent,
            ),
            ("hallow_hot_export_retries_total", &exporter.retries),
            (
                "hallow_hot_export_dropped_total",
                &exporter.dropped_queue_full,
            ),
            ("hallow_hot_export_failed_total", &exporter.failed_batches),
            ("hallow_cold_tap_spans_written_total", &cold.spans_written),
            ("hallow_cold_tap_files_written_total", &cold.files_written),
            ("hallow_cold_tap_raw_bytes_total", &cold.raw_bytes),
            ("hallow_cold_tap_parquet_bytes_total", &cold.parquet_bytes),
            (
                "hallow_cold_tap_dropped_batches_total",
                &cold.dropped_batches,
            ),
            ("hallow_cold_tap_failed_flushes_total", &cold.failed_flushes),
            ("hallow_cold_tap_retries_total", &cold.retries),
        ];
        for (name, atom) in items {
            let _ = writeln!(out, "{name} {}", atom.load(Ordering::Relaxed));
        }
        self.render_log_prometheus(exporter, cold, &mut out);
        exporter.wal.render_prometheus(&mut out);
        cardinality.render_prometheus(&mut out);
        cluster.render_prometheus(&mut out);
        out
    }

    fn render_log_prometheus(
        &self,
        exporter: &ExporterMetrics,
        cold: &ColdTapMetrics,
        out: &mut String,
    ) {
        let log_items: [(&str, &AtomicU64); 21] = [
            (
                "hallow_hot_export_log_batches_total",
                &exporter.log_batches_sent,
            ),
            (
                "hallow_hot_export_log_records_total",
                &exporter.log_records_sent,
            ),
            ("hallow_cold_tap_logs_written_total", &cold.logs_written),
            (
                "hallow_cold_tap_log_files_written_total",
                &cold.log_files_written,
            ),
            (
                "hallow_cold_tap_metrics_written_total",
                &cold.metrics_written,
            ),
            (
                "hallow_cold_tap_metric_files_written_total",
                &cold.metric_files_written,
            ),
            ("hallow_cold_tap_dropped_events_total", &cold.dropped_events),
            ("hallow_cold_tap_spooled_files_total", &cold.spooled_files),
            ("hallow_cold_tap_spooled_bytes", &cold.spooled_bytes),
            (
                "hallow_cold_tap_spool_replayed_files_total",
                &cold.spool_replayed_files,
            ),
            (
                "hallow_cold_tap_spool_read_errors_total",
                &cold.spool_read_errors,
            ),
            ("hallow_logs_ingested_total", &self.logs_ingested),
            (
                "hallow_logs_emitted_immediate_total",
                &self.logs_emitted_immediate,
            ),
            (
                "hallow_logs_folded_suppressed_total",
                &self.logs_folded_suppressed,
            ),
            (
                "hallow_logs_summaries_emitted_total",
                &self.logs_summaries_emitted,
            ),
            ("hallow_logs_templates_active", &self.logs_templates_active),
            (
                "hallow_logs_templates_evicted_total",
                &self.logs_templates_evicted,
            ),
            ("hallow_logs_direct_path_active", &self.direct_path_active),
            ("hallow_config_reloads_total", &self.config_reloads),
            (
                "hallow_config_reload_failures_total",
                &self.config_reload_failures,
            ),
            ("hallow_engine_shards", &self.engine_shards),
        ];
        for (name, atom) in log_items {
            let _ = writeln!(out, "{name} {}", atom.load(Ordering::Relaxed));
        }
    }
}

#[derive(Debug, Clone)]
struct LiveEnginePolicy {
    arena: ArenaConfig,
    sampling: SamplingConfig,
    red_enabled: bool,
}

#[derive(Debug)]
struct LiveTransformSnapshot {
    pii: Arc<PiiFirewall>,
    lookups: Arc<LookupRegistry>,
    pipelines: Arc<PipelineEngine>,
    metric_transforms: Arc<crate::metric_transforms::MetricTransformEngine>,
}

impl LiveTransformSnapshot {
    fn build(cfg: &HallowConfig) -> Result<Arc<Self>, String> {
        let pii = PiiFirewall::compile(&cfg.pii).map_err(|e| format!("pii compile failed: {e}"))?;
        let lookups =
            LookupRegistry::load(&cfg.lookups).map_err(|e| format!("lookups load failed: {e}"))?;
        let pipelines = PipelineEngine::compile(&cfg.pipelines)
            .map_err(|e| format!("pipelines compile failed: {e}"))?;
        let metric_transforms =
            crate::metric_transforms::MetricTransformEngine::compile(&cfg.metric_transforms)
                .map_err(|e| format!("metric_transforms compile failed: {e}"))?;
        Ok(Arc::new(Self {
            pii: Arc::new(pii),
            lookups: Arc::new(lookups),
            pipelines: Arc::new(pipelines),
            metric_transforms: Arc::new(metric_transforms),
        }))
    }
}

/// Zero-downtime live policy reloader shared across `POST /-/reload`, Unix `SIGHUP`,
/// and programmatic callers.
#[derive(Debug)]
pub struct ConfigReloader {
    startup_cfg: HallowConfig,
    current_cfg: Mutex<HallowConfig>,
    config_path: Option<PathBuf>,
    engine_tx: watch::Sender<LiveEnginePolicy>,
    logs_tx: watch::Sender<LogsConfig>,
    logs_folding_enabled: Arc<AtomicBool>,
    log_folders: Arc<LogFolders>,
    transform_tx: watch::Sender<Arc<LiveTransformSnapshot>>,
    cold_pii_tx: watch::Sender<Arc<PiiFirewall>>,
    destinations_tx: watch::Sender<Arc<DestinationRouter>>,
    direct_tx: watch::Sender<Arc<DirectLogState>>,
    /// Destinations that a reload replaced and that still have logs to send.
    replaced_routers: Mutex<Vec<JoinHandle<()>>>,
    sources: Arc<SourceSupervisor>,
    cardinality: Arc<CardinalityFirewall>,
    grpc_tls: ReloadableServerTls,
    http_tls: ReloadableServerTls,
    exporter: HotExporterHandle,
    archive: Option<LogArchive>,
    peer_mesh: Arc<PeerMesh>,
    metrics: Arc<RuntimeMetrics>,
}

/// How long shutdown and reload wait for logs that a destination has no room for, before the
/// destination stops taking new ones and the rest goes to its WAL or dead letter store.
const MAX_HANDOVER: Duration = Duration::from_secs(5);

impl ConfigReloader {
    /// Parse, validate, and atomically apply a TOML configuration string live.
    ///
    /// # Errors
    /// Returns a human-readable diagnostic string on syntax, validation, or immutability errors
    /// while leaving the running policy untouched.
    pub fn reload_from_toml(&self, raw_toml: &str) -> Result<(), String> {
        let next = match HallowConfig::from_toml_str(raw_toml) {
            Ok(cfg) => cfg,
            Err(err) => {
                self.metrics
                    .config_reload_failures
                    .fetch_add(1, Ordering::Relaxed);
                let msg = err.to_string();
                obslog::log_event(
                    LogLevel::Warn,
                    "config_reload_failed",
                    &[("source", "toml_body"), ("error", &msg)],
                );
                return Err(msg);
            }
        };
        self.apply_validated(next)
    }

    /// Parse, validate, and atomically apply a Fleet Policy Bundle TOML string live,
    /// preserving this node's startup-bound sockets, arena sizes, and control-plane attachment.
    /// When the bundle explicitly defines `[destinations]`, destination pools are hot-swapped
    /// with zero downtime; policy-only bundles preserve the node's startup destinations.
    ///
    /// # Errors
    /// Returns a diagnostic error string while leaving the active policy untouched.
    pub fn reload_policy_bundle(&self, raw_toml: &str) -> Result<(), String> {
        let parsed = match HallowConfig::from_toml_str(raw_toml) {
            Ok(cfg) => cfg,
            Err(err) => {
                self.metrics
                    .config_reload_failures
                    .fetch_add(1, Ordering::Relaxed);
                return Err(err.to_string());
            }
        };
        let has_destinations =
            toml::from_str::<toml::Table>(raw_toml).is_ok_and(|t| t.contains_key("destinations"));
        let has_sources =
            toml::from_str::<toml::Table>(raw_toml).is_ok_and(|t| t.contains_key("sources"));
        let mut merged = self.startup_cfg.clone();
        merged.logging = parsed.logging;
        merged.sampling = parsed.sampling;
        merged.red_metrics.enabled = parsed.red_metrics.enabled;
        merged.arena.decision_wait = parsed.arena.decision_wait;
        merged.arena.evict_watermark = parsed.arena.evict_watermark;
        merged.arena.target_watermark = parsed.arena.target_watermark;
        merged.cardinality.enabled = parsed.cardinality.enabled;
        merged.cardinality.default_max_label_cardinality =
            parsed.cardinality.default_max_label_cardinality;
        merged.cardinality.window_interval = parsed.cardinality.window_interval;
        merged.cardinality.action = parsed.cardinality.action;
        merged.cardinality.allowlist_keys = parsed.cardinality.allowlist_keys;
        merged.cardinality.metric_overrides = parsed.cardinality.metric_overrides;
        merged.logs.enabled = parsed.logs.enabled;
        merged.logs.fold_window = parsed.logs.fold_window;
        merged.logs.similarity_threshold = parsed.logs.similarity_threshold;
        merged.logs.max_children_per_node = parsed.logs.max_children_per_node;
        merged.logs.passthrough_severity_min = parsed.logs.passthrough_severity_min;
        merged.logs.direct_path = parsed.logs.direct_path;
        merged.pii = parsed.pii;
        merged.lookups = parsed.lookups;
        merged.pipelines = parsed.pipelines;
        merged.metric_transforms = parsed.metric_transforms;
        if has_destinations {
            merged.destinations = parsed.destinations;
        }
        if has_sources {
            merged.sources = parsed.sources;
        }
        self.apply_validated(merged)
    }

    /// Overlay a partial policy or connector TOML snippet onto the currently active configuration
    /// and apply it live with zero downtime (used by `POST /api/v1/config/apply` and Packs install).
    ///
    /// When `merge_destinations` is `true`, incoming destinations are upserted by `name` onto
    /// existing active destinations instead of replacing them.
    ///
    /// # Errors
    /// Returns a diagnostic error string while leaving the active configuration untouched.
    pub fn apply_live_snippet(
        &self,
        raw_toml: &str,
        merge_destinations: bool,
    ) -> Result<(), String> {
        let table = toml::from_str::<toml::Table>(raw_toml).map_err(|e| {
            self.metrics
                .config_reload_failures
                .fetch_add(1, Ordering::Relaxed);
            format!("invalid config TOML: {e}")
        })?;
        let parsed = match HallowConfig::from_toml_str(raw_toml) {
            Ok(cfg) => cfg,
            Err(err) => {
                self.metrics
                    .config_reload_failures
                    .fetch_add(1, Ordering::Relaxed);
                return Err(err.to_string());
            }
        };
        let mut merged = self
            .current_cfg
            .lock()
            .map_or_else(|e| e.into_inner().clone(), |g| g.clone());
        if table.contains_key("logging") {
            merged.logging = parsed.logging;
        }
        if table.contains_key("sampling") {
            merged.sampling = parsed.sampling;
        }
        if table.contains_key("red_metrics") {
            merged.red_metrics.enabled = parsed.red_metrics.enabled;
        }
        if table.contains_key("cardinality") {
            merged.cardinality.enabled = parsed.cardinality.enabled;
            merged.cardinality.default_max_label_cardinality =
                parsed.cardinality.default_max_label_cardinality;
            merged.cardinality.window_interval = parsed.cardinality.window_interval;
            merged.cardinality.action = parsed.cardinality.action;
            merged.cardinality.allowlist_keys = parsed.cardinality.allowlist_keys;
            merged.cardinality.metric_overrides = parsed.cardinality.metric_overrides;
        }
        if table.contains_key("logs") {
            merged.logs.enabled = parsed.logs.enabled;
            merged.logs.fold_window = parsed.logs.fold_window;
            merged.logs.similarity_threshold = parsed.logs.similarity_threshold;
            merged.logs.max_children_per_node = parsed.logs.max_children_per_node;
            merged.logs.passthrough_severity_min = parsed.logs.passthrough_severity_min;
            merged.logs.direct_path = parsed.logs.direct_path;
        }
        if table.contains_key("pii") {
            merged.pii = parsed.pii;
        }
        if table.contains_key("lookups") {
            merged.lookups = parsed.lookups;
        }
        if table.contains_key("pipelines") {
            merged.pipelines = parsed.pipelines;
        }
        if table.contains_key("metric_transforms") {
            merged.metric_transforms = parsed.metric_transforms;
        }
        if let Some(src_val) = table.get("sources").and_then(toml::Value::as_table) {
            merge_sources_partial(&mut merged.sources, &parsed.sources, src_val);
        }
        if table.contains_key("destinations") {
            if merge_destinations {
                for incoming in parsed.destinations.destinations {
                    if let Some(slot) = merged
                        .destinations
                        .destinations
                        .iter_mut()
                        .find(|d| d.name == incoming.name)
                    {
                        *slot = incoming;
                    } else {
                        merged.destinations.destinations.push(incoming);
                    }
                }
                for route in parsed.destinations.routes {
                    if let Some(slot) = merged
                        .destinations
                        .routes
                        .iter_mut()
                        .find(|r| r.name == route.name)
                    {
                        *slot = route;
                    } else {
                        merged.destinations.routes.push(route);
                    }
                }
                merged.destinations.enabled = parsed.destinations.enabled
                    || merged.destinations.destinations.iter().any(|d| d.enabled);
            } else {
                merged.destinations = parsed.destinations;
            }
        }
        if let Err(err) = merged.validate() {
            self.metrics
                .config_reload_failures
                .fetch_add(1, Ordering::Relaxed);
            return Err(err.to_string());
        }
        self.apply_validated(merged)
    }

    /// Clone and return the currently active validated [`HallowConfig`].
    pub fn current_config(&self) -> HallowConfig {
        self.current_cfg
            .lock()
            .map_or_else(|e| e.into_inner().clone(), |g| g.clone())
    }

    /// Return a safe non-secret JSON summary of the currently active live configuration.
    pub fn active_config_json(&self) -> String {
        let cfg = self
            .current_cfg
            .lock()
            .map_or_else(|e| e.into_inner().clone(), |g| g.clone());
        format!(
            "{{\"mode\":\"standalone\",\"pii_enabled\":{},\"logs_folding_enabled\":{},\"pipelines_enabled\":{},\"routes_count\":{},\"pipelines_count\":{},\"destinations_enabled\":{},\"destinations_count\":{},\"config_reloads\":{}}}",
            cfg.pii.enabled,
            cfg.logs.enabled,
            cfg.pipelines.enabled,
            cfg.pipelines.routes.len(),
            cfg.pipelines.pipelines.len(),
            cfg.destinations.enabled,
            cfg.destinations.destinations.len(),
            self.metrics.config_reloads.load(Ordering::Relaxed)
        )
    }

    /// Re-read and atomically apply the `--config <path>` file from disk.
    ///
    /// # Errors
    /// Returns an error string if no config file path was provided, file read/validation fails,
    /// or restart-required fields were modified.
    pub fn reload_from_file(&self) -> Result<(), String> {
        let Some(ref path) = self.config_path else {
            self.metrics
                .config_reload_failures
                .fetch_add(1, Ordering::Relaxed);
            return Err(
                "no config file configured; start with --config <path> or POST TOML to /-/reload"
                    .to_owned(),
            );
        };
        let next = match HallowConfig::from_file(path) {
            Ok(cfg) => cfg,
            Err(err) => {
                self.metrics
                    .config_reload_failures
                    .fetch_add(1, Ordering::Relaxed);
                let msg = err.to_string();
                obslog::log_event(
                    LogLevel::Warn,
                    "config_reload_failed",
                    &[("source", "file"), ("error", &msg)],
                );
                return Err(msg);
            }
        };
        self.apply_validated(next)
    }

    fn reload_tls(&self, next: &HallowConfig) -> Result<(), String> {
        let next_grpc = self
            .grpc_tls
            .prepare(&next.ingress.tls)
            .map_err(|e| format!("TLS reload failed (ingress gRPC): {e}"))?;
        let next_http = self
            .http_tls
            .prepare(&next.ingress.tls)
            .map_err(|e| format!("TLS reload failed (ingress HTTP): {e}"))?;
        let next_exp = self
            .exporter
            .prepare_tls_reload(&next.hot_export)
            .map_err(|e| format!("TLS reload failed (hot_export): {e}"))?;
        let next_peer = self
            .peer_mesh
            .prepare_tls_reload(&next.cluster.tls)
            .map_err(|e| format!("TLS reload failed (cluster): {e}"))?;

        self.grpc_tls.commit(next_grpc);
        self.http_tls.commit(next_http);
        self.exporter.commit_tls_reload(next_exp);
        self.peer_mesh.commit_tls_reload(next_peer);
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn apply_validated(&self, next: HallowConfig) -> Result<(), String> {
        if let Err(diffs) = self.startup_cfg.check_reload_compatibility(&next) {
            self.metrics
                .config_reload_failures
                .fetch_add(1, Ordering::Relaxed);
            let msg = format!("reload rejected (restart required): {}", diffs.join("; "));
            obslog::log_event(
                LogLevel::Warn,
                "config_reload_failed",
                &[("reason", "immutable_fields"), ("error", &msg)],
            );
            return Err(msg);
        }

        let next_transform = match LiveTransformSnapshot::build(&next) {
            Ok(snap) => snap,
            Err(msg) => {
                self.metrics
                    .config_reload_failures
                    .fetch_add(1, Ordering::Relaxed);
                obslog::log_event(
                    LogLevel::Warn,
                    "config_reload_failed",
                    &[("reason", "transforms_reload"), ("error", &msg)],
                );
                return Err(msg);
            }
        };

        if let Err(msg) = self.reload_tls(&next) {
            self.metrics
                .config_reload_failures
                .fetch_add(1, Ordering::Relaxed);
            obslog::log_event(
                LogLevel::Warn,
                "config_reload_failed",
                &[("reason", "tls_reload"), ("error", &msg)],
            );
            return Err(msg);
        }

        let prev_sources = self
            .current_cfg
            .lock()
            .map_or_else(|e| e.into_inner().sources.clone(), |g| g.sources.clone());
        if next.sources != prev_sources
            && let Err(msg) = self.sources.reload(&next.sources)
        {
            self.metrics
                .config_reload_failures
                .fetch_add(1, Ordering::Relaxed);
            obslog::log_event(
                LogLevel::Warn,
                "config_reload_failed",
                &[("reason", "sources_reload"), ("error", &msg)],
            );
            return Err(msg);
        }

        let prev_destinations = self.current_cfg.lock().map_or_else(
            |e| e.into_inner().destinations.clone(),
            |g| g.destinations.clone(),
        );
        let next_destinations_router = if next.destinations == prev_destinations {
            None
        } else {
            match DestinationRouter::spawn(&next.destinations) {
                Ok(r) => Some(Arc::new(r)),
                Err(msg) => {
                    self.metrics
                        .config_reload_failures
                        .fetch_add(1, Ordering::Relaxed);
                    obslog::log_event(
                        LogLevel::Warn,
                        "config_reload_failed",
                        &[("reason", "destinations_reload"), ("error", &msg)],
                    );
                    return Err(msg);
                }
            }
        };

        apply_logging_config(&next.logging);
        let _ = self.engine_tx.send(LiveEnginePolicy {
            arena: next.arena.clone(),
            sampling: next.sampling.clone(),
            red_enabled: next.red_metrics.enabled,
        });
        self.logs_folding_enabled
            .store(next.logs.enabled, Ordering::Relaxed);
        let _ = self.logs_tx.send(next.logs.clone());
        let _ = self.cold_pii_tx.send(Arc::clone(&next_transform.pii));
        let _ = self.transform_tx.send(Arc::clone(&next_transform));
        self.cardinality.reload(&next.cardinality);
        let replaced_router = next_destinations_router
            .map(|new_router| self.destinations_tx.send_replace(new_router));
        let active_router = Arc::clone(&*self.destinations_tx.borrow());
        let next_direct = Arc::new(DirectLogState::build(
            &next,
            Arc::clone(&next_transform.pii),
            Arc::clone(&next_transform.pipelines),
            Arc::clone(&next_transform.lookups),
            active_router,
            LogTaps {
                exporter: self.exporter.logs(),
                archive: self.archive.clone(),
            },
            &self.log_folders,
        ));
        self.metrics
            .direct_path_active
            .store(u64::from(next_direct.is_active()), Ordering::Relaxed);
        obslog::log_event(
            LogLevel::Info,
            "log_path_selected",
            &[
                ("path", next_direct.path_name()),
                ("reason", next_direct.decision.reason()),
            ],
        );
        let replaced_direct = self.direct_tx.send_replace(next_direct);
        if let Some(router) = replaced_router {
            let task = tokio::spawn(async move {
                // Connections first hand over the logs they have read for these destinations.
                let handed_over = async {
                    while Arc::strong_count(&replaced_direct) > 1 {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                };
                let _ = tokio::time::timeout(MAX_HANDOVER, handed_over).await;
                router.shutdown().await;
            });
            if let Ok(mut tasks) = self.replaced_routers.lock() {
                tasks.retain(|task| !task.is_finished());
                tasks.push(task);
            }
        }
        let log_level = next.logging.level.as_str();
        let tls_enabled = if next.ingress.tls.enabled {
            "true"
        } else {
            "false"
        };
        if let Ok(mut guard) = self.current_cfg.lock() {
            *guard = next;
        }
        self.metrics.config_reloads.fetch_add(1, Ordering::Relaxed);
        obslog::log_event(
            LogLevel::Info,
            "config_reloaded",
            &[("log_level", log_level), ("tls_enabled", tls_enabled)],
        );
        Ok(())
    }
}

fn merge_sources_partial(
    dst: &mut crate::sources::SourcesConfig,
    src: &crate::sources::SourcesConfig,
    src_table: &toml::Table,
) {
    if src_table.contains_key("syslog") {
        dst.syslog = src.syslog.clone();
    }
    if src_table.contains_key("http") {
        dst.http = src.http.clone();
    }
    if src_table.contains_key("statsd") {
        dst.statsd = src.statsd.clone();
    }
    if src_table.contains_key("fluent") {
        dst.fluent = src.fluent.clone();
    }
    if src_table.contains_key("splunk_s2s") {
        dst.splunk_s2s = src.splunk_s2s.clone();
    }
    if src_table.contains_key("netflow") {
        dst.netflow = src.netflow.clone();
    }
    if src_table.contains_key("beats") {
        dst.beats = src.beats.clone();
    }
    if src_table.contains_key("kafka") {
        dst.kafka = src.kafka.clone();
    }
    if src_table.contains_key("kinesis") {
        dst.kinesis = src.kinesis.clone();
    }
    if src_table.contains_key("pubsub") {
        dst.pubsub = src.pubsub.clone();
    }
    if src_table.contains_key("event_hubs") {
        dst.event_hubs = src.event_hubs.clone();
    }
    if src_table.contains_key("nats") {
        dst.nats = src.nats.clone();
    }
    if src_table.contains_key("metrics_line") {
        dst.metrics_line = src.metrics_line.clone();
    }
    if src_table.contains_key("gelf") {
        dst.gelf = src.gelf.clone();
    }
    if src_table.contains_key("snmp") {
        dst.snmp = src.snmp.clone();
    }
    if src_table.contains_key("s3_sqs") {
        dst.s3_sqs = src.s3_sqs.clone();
    }
    if src_table.contains_key("files") {
        dst.files = src.files.clone();
    }
    if src_table.contains_key("evtx") {
        dst.evtx = src.evtx.clone();
    }
    if src_table.contains_key("prometheus_scrape") {
        dst.prometheus_scrape = src.prometheus_scrape.clone();
    }
    if src_table.contains_key("host_metrics") {
        dst.host_metrics = src.host_metrics.clone();
    }
    if src_table.contains_key("journald") {
        dst.journald = src.journald.clone();
    }
    if src_table.contains_key("k8s_events") {
        dst.k8s_events = src.k8s_events.clone();
    }
    if src_table.contains_key("cloudwatch_logs") {
        dst.cloudwatch_logs = src.cloudwatch_logs.clone();
    }
    if src_table.contains_key("unix_socket") {
        dst.unix_socket = src.unix_socket.clone();
    }
    if src_table.contains_key("collectors") {
        dst.collectors.clone_from(&src.collectors);
    }
}

#[derive(Debug)]
struct ServerSourceSink {
    log_ingest_tx: LogIngestRouter,
    exporter: HotExporterHandle,
    cold_tap: Option<ColdTapHandle>,
    cardinality: Arc<CardinalityFirewall>,
    transform_rx: watch::Receiver<Arc<LiveTransformSnapshot>>,
    metrics: Arc<RuntimeMetrics>,
    capture: Arc<LiveCaptureHub>,
}

impl SourceSink for ServerSourceSink {
    fn send_logs(&self, otlp_payload: Bytes) -> bool {
        if self.capture.is_active() {
            self.capture.tap_otlp_logs(&otlp_payload);
        }
        if self.log_ingest_tx.try_send(otlp_payload) {
            self.metrics
                .requests_accepted
                .fetch_add(1, Ordering::Relaxed);
            true
        } else {
            self.metrics
                .requests_rejected_backpressure
                .fetch_add(1, Ordering::Relaxed);
            false
        }
    }

    fn send_metrics(&self, otlp_payload: Bytes) -> bool {
        match dispatch_metrics_with_cold(
            otlp_payload,
            self.cold_tap.as_ref(),
            &self.transform_rx,
            &self.cardinality,
            &self.exporter,
            &self.metrics,
        ) {
            DispatchOutcome::Accepted => true,
            DispatchOutcome::InvalidMetrics | DispatchOutcome::Backpressure(_) => false,
        }
    }
}

fn dispatch_metrics_with_cold(
    payload: Bytes,
    cold_tap: Option<&ColdTapHandle>,
    transform_rx: &watch::Receiver<Arc<LiveTransformSnapshot>>,
    cardinality: &CardinalityFirewall,
    exporter: &HotExporterHandle,
    metrics: &RuntimeMetrics,
) -> DispatchOutcome {
    let cold_orig = if cold_tap.is_some() {
        Some(payload.clone())
    } else {
        None
    };
    let epoch_ns = unix_now_ns();
    let now_ms = epoch_ns / 1_000_000;
    let now_secs = epoch_ns / 1_000_000_000;
    let snap = Arc::clone(&transform_rx.borrow());
    let transformed = {
        match snap
            .metric_transforms
            .process_otlp_metrics(&payload, now_ms)
        {
            Ok(Some(Cow::Borrowed(_))) => payload,
            Ok(Some(Cow::Owned(rewritten))) => Bytes::from(rewritten),
            Ok(None) => {
                // Intentionally dropped from hot path by metric_transforms; still archive once.
                if let (Some(cold), Some(raw)) = (cold_tap, cold_orig) {
                    if cold.is_blocking() {
                        let Some(res) = cold.try_reserve_metrics(raw.len()) else {
                            metrics
                                .requests_rejected_backpressure
                                .fetch_add(1, Ordering::Relaxed);
                            return DispatchOutcome::Backpressure("cold_tap_saturated");
                        };
                        res.commit(raw);
                    } else {
                        let _ = cold.try_enqueue_metrics(raw);
                    }
                }
                metrics.requests_accepted.fetch_add(1, Ordering::Relaxed);
                return DispatchOutcome::Accepted;
            }
            Err(_) => {
                metrics
                    .requests_rejected_invalid
                    .fetch_add(1, Ordering::Relaxed);
                return DispatchOutcome::InvalidMetrics;
            }
        }
    };
    // (the archive masks what came in by itself)
    let transformed = mask_otlp(&snap.pii, ExportKind::Metrics, transformed);
    let forwarded = match cardinality.process_otlp_metrics(&transformed, now_secs) {
        Ok(Cow::Borrowed(_)) => transformed,
        Ok(Cow::Owned(rewritten)) => Bytes::from(rewritten),
        Err(_) => {
            metrics
                .requests_rejected_invalid
                .fetch_add(1, Ordering::Relaxed);
            return DispatchOutcome::InvalidMetrics;
        }
    };
    // Reserve cold tap BEFORE hot enqueue in block mode; if hot enqueue rejects, the unused
    // reservation drops cleanly so a retried request is NEVER archived twice!
    let cold_res = if let (Some(cold), Some(raw)) = (cold_tap, cold_orig.as_ref())
        && cold.is_blocking()
    {
        let Some(res) = cold.try_reserve_metrics(raw.len()) else {
            metrics
                .requests_rejected_backpressure
                .fetch_add(1, Ordering::Relaxed);
            return DispatchOutcome::Backpressure("cold_tap_saturated");
        };
        Some(res)
    } else {
        None
    };
    if exporter.try_enqueue(ExportJob {
        kind: ExportKind::Metrics,
        payload: forwarded,
        item_count: 1,
    }) {
        if let Some(res) = cold_res {
            if let Some(raw) = cold_orig {
                res.commit(raw);
            }
        } else if let (Some(cold), Some(raw)) = (cold_tap, cold_orig) {
            let _ = cold.try_enqueue_metrics(raw);
        }
        metrics.requests_accepted.fetch_add(1, Ordering::Relaxed);
        DispatchOutcome::Accepted
    } else {
        drop(cold_res);
        metrics
            .requests_rejected_backpressure
            .fetch_add(1, Ordering::Relaxed);
        DispatchOutcome::Backpressure("metrics_export_queue_saturated")
    }
}

/// Handle to a live running Hallow instance (supports clean programmatic shutdown).
#[derive(Debug)]
pub struct RunningServer {
    pub grpc_addr: SocketAddr,
    pub http_addr: SocketAddr,
    pub admin_addr: SocketAddr,
    pub source_addrs: SourceAddresses,
    pub metrics: Arc<RuntimeMetrics>,
    pub exporter_metrics: Arc<ExporterMetrics>,
    pub cold_metrics: Arc<ColdTapMetrics>,
    pub cardinality: Arc<CardinalityFirewall>,
    pub cluster_metrics: Arc<ClusterMetrics>,
    pub source_metrics: Arc<SourceMetrics>,
    pub destination_metrics: Arc<DestinationsMetrics>,
    pub direct_pools: Arc<DirectBufferPools>,
    direct: DirectLogContext,
    pub capture: Arc<LiveCaptureHub>,
    pub worker_agent: Option<Arc<WorkerAgentState>>,
    destinations_rx: watch::Receiver<Arc<DestinationRouter>>,
    reloader: Option<Arc<ConfigReloader>>,
    shutdown_tx: Option<watch::Sender<bool>>,
    tasks: Vec<JoinHandle<()>>,
    worker_agent_task: Option<JoinHandle<()>>,
    sources: Option<Arc<SourceSupervisor>>,
    peer_mesh: Option<Arc<PeerMesh>>,
    peer_mesh_tasks: Option<PeerMeshTasks>,
    engine_threads: Vec<std::thread::JoinHandle<()>>,
    log_tasks: Vec<JoinHandle<()>>,
    exporter_task: Option<JoinHandle<()>>,
    /// Keeps the archive open until all logs are in it.
    cold_tap: Option<ColdTapHandle>,
    cold_task: Option<JoinHandle<()>>,
}

impl RunningServer {
    /// Atomically hot-reload live policy fields from a TOML string.
    ///
    /// # Errors
    /// Returns a diagnostic error string while keeping the previous live policy active.
    pub fn reload_from_toml(&self, raw_toml: &str) -> Result<(), String> {
        self.reloader
            .as_ref()
            .ok_or_else(|| "server is shutting down".to_owned())?
            .reload_from_toml(raw_toml)
    }

    /// Atomically hot-reload live policy fields from the configured `--config` file.
    ///
    /// # Errors
    /// Returns a diagnostic error string while keeping the previous live policy active.
    pub fn reload_from_file(&self) -> Result<(), String> {
        self.reloader
            .as_ref()
            .ok_or_else(|| "server is shutting down".to_owned())?
            .reload_from_file()
    }
    /// Return the currently active per-destination metrics snapshot (updates on hot-reload).
    pub fn current_destination_metrics(&self) -> Arc<DestinationsMetrics> {
        Arc::clone(self.destinations_rx.borrow().metrics())
    }

    /// Return the live bound addresses of all active telemetry sources (updates on hot-reload).
    pub fn current_source_addrs(&self) -> SourceAddresses {
        self.sources
            .as_ref()
            .map_or_else(|| self.source_addrs.clone(), |s| s.addrs())
    }

    /// Gracefully stop accepting requests, drain in-flight peer forwards, arena traces, RED metrics,
    /// Drain log summaries, hot exporter batches, and cold Parquet files before returning.
    pub async fn shutdown(mut self) {
        obslog::log_event(LogLevel::Info, "server_stopping", &[]);
        self.metrics.ready.store(false, Ordering::Release);
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        for task in self.tasks.drain(..) {
            let _ = task.await;
        }
        if let Some(agent_task) = self.worker_agent_task.take() {
            let _ = agent_task.await;
        }
        if let Some(sources) = self.sources.take() {
            sources.shutdown().await;
        }
        let replaced_routers = self.reloader.as_ref().and_then(|reloader| {
            let mut tasks = reloader.replaced_routers.lock().ok()?;
            Some(std::mem::take(&mut *tasks))
        });
        for task in replaced_routers.unwrap_or_default() {
            let _ = task.await;
        }
        // Release exporter & peer_mesh handles held by ConfigReloader so worker tasks drain cleanly.
        self.reloader = None;
        if let (Some(mesh), Some(mesh_tasks)) = (self.peer_mesh.take(), self.peer_mesh_tasks.take())
        {
            mesh_tasks.shutdown(&mesh).await;
            drop(mesh);
        } else {
            self.peer_mesh = None;
        }
        // Ingress and sources are now stopped: allow any in-flight batches blocked on a full
        // destination WAL to flush via bounded shutdown overflow rather than stalling drain.
        self.destinations_rx.borrow().begin_ingress_drain();
        for handle in self.engine_threads.drain(..) {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = handle.join();
            })
            .await;
        }
        // Accepted requests on the direct path: first normally, and what is stuck after the
        // destinations have stopped goes to their WAL or dead letter store. The log workers come
        // later, because they send what these requests folded.
        let _ = tokio::time::timeout(MAX_HANDOVER, self.direct.all_delivered()).await;
        for logs in self.log_tasks.drain(..) {
            let _ = logs.await;
        }
        if let Some(exporter) = self.exporter_task.take() {
            let _ = exporter.await;
        }
        let final_dests = Arc::clone(&*self.destinations_rx.borrow());
        final_dests.shutdown().await;
        let _ = tokio::time::timeout(MAX_HANDOVER, self.direct.all_delivered()).await;
        self.cold_tap = None;
        if let Some(cold) = self.cold_task.take() {
            let _ = cold.await;
        }
        obslog::log_event(LogLevel::Info, "server_stopped", &[]);
    }
}

type ColdTapParts = (
    Option<ColdTapHandle>,
    Arc<ColdTapMetrics>,
    Option<JoinHandle<()>>,
);

fn init_cold_tap(
    cfg: &HallowConfig,
    pii_rx: Option<watch::Receiver<Arc<PiiFirewall>>>,
    injected_store: Option<(Arc<dyn object_store::ObjectStore>, String)>,
) -> std::io::Result<ColdTapParts> {
    if cfg.cold_tap.enabled {
        if cfg.cold_tap.archive_raw {
            obslog::log_event(
                LogLevel::Warn,
                "cold_tap_archive_raw_enabled",
                &[
                    ("destination", cfg.cold_tap.destination.trim()),
                    (
                        "message",
                        "cold_tap.archive_raw=true stores unmasked PII/raw telemetry in Parquet before [pii] redaction",
                    ),
                ],
            );
        }
        if cfg
            .cold_tap
            .on_backpressure
            .trim()
            .eq_ignore_ascii_case("drop")
        {
            obslog::log_event(
                LogLevel::Warn,
                "cold_tap_drop_mode_enabled",
                &[
                    ("destination", cfg.cold_tap.destination.trim()),
                    (
                        "message",
                        "cold_tap.on_backpressure=drop drops archive batches when saturated (counted in hallow_cold_tap_dropped_events_total)",
                    ),
                ],
            );
        }
        let dest = cfg.cold_tap.destination.trim();
        let is_remote =
            dest.starts_with("s3://") || dest.starts_with("gs://") || dest.starts_with("az://");
        if is_remote && cfg.cold_tap.spool_dir.trim().is_empty() {
            let warn_msg = if cfg
                .cold_tap
                .on_backpressure
                .trim()
                .eq_ignore_ascii_case("drop")
            {
                "remote cold_tap has no spool_dir configured; failed S3/GCS/Azure uploads will be dropped after retries and counted in hallow_cold_tap_dropped_events_total"
            } else {
                "remote cold_tap has on_backpressure='block' with no spool_dir configured; an S3/GCS/Azure outage will fill the in-memory queue and push back on ALL ingestion across every signal until object storage recovers"
            };
            obslog::log_event(
                LogLevel::Warn,
                "cold_tap_no_disk_spool",
                &[
                    ("destination", dest),
                    ("on_backpressure", cfg.cold_tap.on_backpressure.trim()),
                    ("message", warn_msg),
                ],
            );
        }
        let (handle, task) = if let Some((store, prefix)) = injected_store {
            spawn_cold_tap_with_store_and_pii(cfg.cold_tap.clone(), store, prefix, pii_rx)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?
        } else {
            spawn_cold_tap_with_pii(cfg.cold_tap.clone(), pii_rx)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?
        };
        let cm = Arc::clone(handle.metrics());
        Ok((Some(handle), cm, Some(task)))
    } else {
        Ok((None, Arc::new(ColdTapMetrics::default()), None))
    }
}

async fn init_peer_mesh(
    cfg: &HallowConfig,
    ingest_tx: &TraceIngestRouter,
) -> std::io::Result<(Arc<PeerMesh>, Option<PeerMeshTasks>)> {
    if cfg.cluster.enabled {
        let fb_tx = ingest_tx.clone();
        let (mesh, tasks) = PeerMesh::start(&cfg.cluster, move |bytes| {
            let _ = fb_tx.try_send(bytes);
        })
        .await
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
        Ok((mesh, Some(tasks)))
    } else {
        Ok(PeerMesh::disabled())
    }
}

fn apply_logging_config(logging: &crate::config::LoggingConfig) {
    obslog::set_level(logging.level);
    obslog::set_rate_limit_ms(
        u64::try_from(logging.rate_limit_interval.as_duration().as_millis()).unwrap_or(1_000),
    );
}

fn log_server_started(grpc_addr: SocketAddr, http_addr: SocketAddr, admin_addr: SocketAddr) {
    obslog::log_event(
        LogLevel::Info,
        "server_started",
        &[
            ("version", crate::VERSION),
            ("grpc_addr", &grpc_addr.to_string()),
            ("http_addr", &http_addr.to_string()),
            ("admin_addr", &admin_addr.to_string()),
        ],
    );
}

fn init_tls_acceptors(
    cfg: &HallowConfig,
) -> std::io::Result<(ReloadableServerTls, ReloadableServerTls)> {
    let grpc = ReloadableServerTls::new(&cfg.ingress.tls, &[b"h2"])
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
    let http = ReloadableServerTls::new(&cfg.ingress.tls, &[b"h2", b"http/1.1"])
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
    Ok((grpc, http))
}

fn init_ingest_routers(
    cfg: &HallowConfig,
    shard_count: usize,
    exporter: &HotExporterHandle,
    cold_tap: Option<ColdTapHandle>,
    transform_rx: &watch::Receiver<Arc<LiveTransformSnapshot>>,
    metrics: &Arc<RuntimeMetrics>,
) -> (
    TraceIngestRouter,
    Vec<mpsc::Receiver<TraceShardBatch>>,
    LogIngestRouter,
    Vec<mpsc::Receiver<LogShardBatch>>,
) {
    let per_shard_cap = (cfg.ingress.ingest_queue_capacity / shard_count).max(64);
    let trace_shards = if cfg.arena.enabled { shard_count } else { 0 };
    let mut trace_senders = Vec::with_capacity(trace_shards);
    let mut trace_receivers = Vec::with_capacity(trace_shards);
    for _ in 0..trace_shards {
        let (ttx, trx) = mpsc::channel::<TraceShardBatch>(per_shard_cap);
        trace_senders.push(ttx);
        trace_receivers.push(trx);
    }
    let mut log_senders = Vec::with_capacity(shard_count);
    let mut log_receivers = Vec::with_capacity(shard_count);
    for _ in 0..shard_count {
        let (ltx, lrx) = mpsc::channel::<LogShardBatch>(per_shard_cap);
        log_senders.push(ltx);
        log_receivers.push(lrx);
    }
    let max_ingest_bytes = usize::try_from(cfg.ingress.max_ingest_queue_bytes.as_u64().max(1))
        .unwrap_or(32 * 1024 * 1024);
    let trace_budget = Arc::new(Semaphore::new(max_ingest_bytes));
    let log_budget = Arc::new(Semaphore::new(max_ingest_bytes));
    let ingest_tx = TraceIngestRouter {
        shards: trace_senders.into(),
        byte_budget: trace_budget,
        max_ingest_bytes,
        exporter: exporter.clone(),
        cold_tap: cold_tap.clone(),
        transform_rx: transform_rx.clone(),
        metrics: Arc::clone(metrics),
    };
    let log_ingest_tx = LogIngestRouter {
        shards: log_senders.into(),
        per_shard_cap,
        folding_enabled: Arc::new(AtomicBool::new(cfg.logs.enabled)),
        spill_cursor: Arc::new(AtomicU64::new(0)),
        byte_budget: log_budget,
        max_ingest_bytes,
        destinations: exporter.destinations_rx(),
        cold_tap,
    };
    (ingest_tx, trace_receivers, log_ingest_tx, log_receivers)
}

fn shard_arena_cfg(cfg: &ArenaConfig, shard_count: usize) -> ArenaConfig {
    let mut out = cfg.clone();
    let per_shard = (cfg.max_trace_mem.as_u64() / (shard_count as u64)).max(2 * 1024 * 1024);
    out.max_trace_mem = ByteSize::bytes(per_shard);
    out
}

fn shard_sampling_cfg(cfg: &SamplingConfig, shard_count: usize) -> SamplingConfig {
    let mut out = cfg.clone();
    if out.target_traces_per_sec > 0 {
        let n = u32::try_from(shard_count).unwrap_or(1).max(1);
        out.target_traces_per_sec = out.target_traces_per_sec.div_ceil(n);
    }
    out
}

fn shard_red_cfg(cfg: &RedMetricsConfig, shard_count: usize) -> RedMetricsConfig {
    let mut out = cfg.clone();
    out.max_series = (cfg.max_series / shard_count).max(64);
    out
}

fn shard_logs_cfg(cfg: &LogsConfig, shard_count: usize) -> LogsConfig {
    let mut out = cfg.clone();
    out.max_templates = (cfg.max_templates / shard_count).max(64);
    out
}

fn build_policy_channels(
    cfg: &HallowConfig,
) -> (
    watch::Sender<LiveEnginePolicy>,
    watch::Receiver<LiveEnginePolicy>,
    watch::Sender<LogsConfig>,
    watch::Receiver<LogsConfig>,
) {
    let (engine_tx, engine_rx) = watch::channel(LiveEnginePolicy {
        arena: cfg.arena.clone(),
        sampling: cfg.sampling.clone(),
        red_enabled: cfg.red_metrics.enabled,
    });
    let (logs_tx, logs_rx) = watch::channel(cfg.logs.clone());
    (engine_tx, engine_rx, logs_tx, logs_rx)
}

const LISTEN_BACKLOG: i32 = 4096;

struct BoundListeners {
    grpc: Vec<TcpListener>,
    http: Vec<TcpListener>,
    admin: TcpListener,
    grpc_addr: SocketAddr,
    http_addr: SocketAddr,
    admin_addr: SocketAddr,
}

fn bind_single_socket(
    addr: SocketAddr,
    reuse_port: bool,
) -> std::io::Result<std::net::TcpListener> {
    let sock = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    #[cfg(all(
        unix,
        not(any(
            target_os = "solaris",
            target_os = "illumos",
            target_os = "cygwin",
            target_os = "nuttx",
            target_os = "wasi"
        ))
    ))]
    if reuse_port {
        sock.set_reuse_port(true)?;
    }
    #[cfg(not(all(
        unix,
        not(any(
            target_os = "solaris",
            target_os = "illumos",
            target_os = "cygwin",
            target_os = "nuttx",
            target_os = "wasi"
        ))
    )))]
    let _ = reuse_port;
    crate::sources::limit_network_buffers(&sock);
    sock.set_nonblocking(true)?;
    sock.bind(&SockAddr::from(addr))?;
    sock.listen(LISTEN_BACKLOG)?;
    Ok(sock.into())
}

fn bind_multi_listeners(
    addr: SocketAddr,
    count: usize,
    reuse_port: bool,
) -> std::io::Result<(SocketAddr, Vec<TcpListener>)> {
    let effective = if cfg!(all(
        unix,
        not(any(
            target_os = "solaris",
            target_os = "illumos",
            target_os = "cygwin",
            target_os = "nuttx",
            target_os = "wasi"
        ))
    )) && reuse_port
    {
        count.max(1)
    } else {
        1
    };
    let first_std = bind_single_socket(addr, reuse_port)?;
    let bound_addr = first_std.local_addr()?;
    let mut listeners = Vec::with_capacity(effective);
    listeners.push(TcpListener::from_std(first_std)?);
    for _ in 1..effective {
        let std_l = bind_single_socket(bound_addr, true)?;
        listeners.push(TcpListener::from_std(std_l)?);
    }
    Ok((bound_addr, listeners))
}

fn bind_listeners(cfg: &HallowConfig, shard_count: usize) -> std::io::Result<BoundListeners> {
    let listener_count = if cfg.ingress.reuse_port {
        shard_count
    } else {
        1
    };
    let (grpc_addr, grpc) = bind_multi_listeners(
        cfg.ingress.grpc_addr,
        listener_count,
        cfg.ingress.reuse_port,
    )?;
    let (http_addr, http) = bind_multi_listeners(
        cfg.ingress.http_addr,
        listener_count,
        cfg.ingress.reuse_port,
    )?;
    let admin_std = bind_single_socket(cfg.ingress.admin_addr, false)?;
    let admin_addr = admin_std.local_addr()?;
    let admin = TcpListener::from_std(admin_std)?;
    Ok(BoundListeners {
        grpc,
        http,
        admin,
        grpc_addr,
        http_addr,
        admin_addr,
    })
}

fn spawn_listeners(
    listeners: BoundListeners,
    tls: &(ReloadableServerTls, ReloadableServerTls),
    ingress_ctx: &IngressContext,
    admin_state: AdminState,
    grace_period: Duration,
    shutdown_rx: &watch::Receiver<bool>,
) -> Vec<JoinHandle<()>> {
    let mut handles = Vec::with_capacity(listeners.grpc.len() + listeners.http.len() + 1);
    for grpc_listener in listeners.grpc {
        handles.push(spawn_grpc_server(
            grpc_listener,
            tls.0.clone(),
            ingress_ctx.clone(),
            grace_period,
            shutdown_rx.clone(),
        ));
    }
    for http_listener in listeners.http {
        handles.push(spawn_http_server(
            http_listener,
            tls.1.clone(),
            ingress_ctx.clone(),
            grace_period,
            shutdown_rx.clone(),
        ));
    }
    handles.push(spawn_admin_server(
        listeners.admin,
        admin_state,
        grace_period,
        shutdown_rx.clone(),
    ));
    handles
}

#[allow(clippy::too_many_arguments)]
fn build_ingress_context(
    cfg: &HallowConfig,
    ingest_tx: TraceIngestRouter,
    log_ingest_tx: LogIngestRouter,
    exporter: HotExporterHandle,
    cold_tap: Option<ColdTapHandle>,
    cardinality: Arc<CardinalityFirewall>,
    transform_rx: watch::Receiver<Arc<LiveTransformSnapshot>>,
    peer_mesh: Arc<PeerMesh>,
    metrics: Arc<RuntimeMetrics>,
    capture: Arc<LiveCaptureHub>,
    direct: DirectLogContext,
) -> IngressContext {
    IngressContext {
        ingest_tx,
        log_ingest_tx,
        exporter,
        cold_tap,
        cardinality,
        transform_rx,
        peer_mesh,
        metrics,
        capture,
        direct,
        max_req: usize::try_from(cfg.ingress.max_request_bytes.as_u64())
            .unwrap_or(16 * 1024 * 1024),
        max_decomp: usize::try_from(cfg.ingress.max_decompressed_bytes.as_u64())
            .unwrap_or(64 * 1024 * 1024),
    }
}

fn spawn_metric_downsample_flusher(
    transform_rx: watch::Receiver<Arc<LiveTransformSnapshot>>,
    cardinality: Arc<CardinalityFirewall>,
    exporter: HotExporterHandle,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(250));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let flush_once = |force: bool| {
            let epoch_ns = unix_now_ns();
            let now_ms = epoch_ns / 1_000_000;
            let now_secs = epoch_ns / 1_000_000_000;
            let engine = Arc::clone(&transform_rx.borrow().metric_transforms);
            for batch in engine.flush_downsample(now_ms, force) {
                let forwarded = match cardinality.process_otlp_metrics(&batch, now_secs) {
                    Ok(Cow::Borrowed(_)) => batch,
                    Ok(Cow::Owned(rewritten)) => Bytes::from(rewritten),
                    Err(_) => continue,
                };
                let _ = exporter.try_enqueue(ExportJob {
                    kind: ExportKind::Metrics,
                    payload: forwarded,
                    item_count: 1,
                });
            }
        };
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = tick.tick() => flush_once(false),
            }
        }
        flush_once(true);
    })
}

struct ServerWorkerTelemetry {
    worker_id: String,
    group: String,
    admin_url: String,
    metrics: Arc<RuntimeMetrics>,
    destinations_rx: watch::Receiver<Arc<DestinationRouter>>,
    transform_rx: watch::Receiver<Arc<LiveTransformSnapshot>>,
    reloader: Arc<ConfigReloader>,
}

impl WorkerTelemetrySource for ServerWorkerTelemetry {
    fn snapshot(&self, applied_version: u64, applied_sha: &str, last_err: &str) -> WorkerHeartbeat {
        let snap = Arc::clone(&self.transform_rx.borrow());
        let pii_redactions = snap.pii.metrics().redactions_total.load(Ordering::Relaxed);
        let dest_router = Arc::clone(&*self.destinations_rx.borrow());
        let dest_metrics = dest_router.metrics();
        let mut dests = Vec::with_capacity(dest_metrics.per_dest.len());
        let (mut total_sent, mut total_fail, mut total_dlq) = (0u64, 0u64, 0u64);
        for (idx, (name, kind, m)) in dest_metrics.per_dest.iter().enumerate() {
            let meta = dest_metrics.meta_for(idx);
            let ev_sent = m.events_sent.load(Ordering::Relaxed);
            let fail = m.failures.load(Ordering::Relaxed);
            let dlq = m.dlq_written.load(Ordering::Relaxed);
            total_sent = total_sent.saturating_add(ev_sent);
            total_fail = total_fail.saturating_add(fail);
            total_dlq = total_dlq.saturating_add(dlq);
            dests.push(WorkerDestSnapshot {
                name: name.clone(),
                kind: kind.as_str().to_owned(),
                endpoint: meta.endpoint,
                resource: meta.resource,
                compression: meta.compression,
                dlq_uri: meta.dlq_uri,
                events_sent: ev_sent,
                batches_sent: m.batches_sent.load(Ordering::Relaxed),
                bytes_sent: m.bytes_sent.load(Ordering::Relaxed),
                failures: fail,
                dlq_written: dlq,
                dlq_replayed: m.dlq_replayed.load(Ordering::Relaxed),
                failovers: m.failovers.load(Ordering::Relaxed),
            });
        }
        WorkerHeartbeat {
            worker_id: self.worker_id.clone(),
            group: self.group.clone(),
            hallow_version: crate::VERSION.to_owned(),
            admin_url: self.admin_url.clone(),
            applied_version,
            applied_sha256: applied_sha.to_owned(),
            last_reload_error: last_err.to_owned(),
            logs_ingested: self.metrics.logs_ingested.load(Ordering::Relaxed),
            spans_ingested: self.metrics.spans_ingested.load(Ordering::Relaxed),
            logs_folded: self.metrics.logs_folded_suppressed.load(Ordering::Relaxed),
            logs_summaries: self.metrics.logs_summaries_emitted.load(Ordering::Relaxed),
            rules_dropped: snap
                .pipelines
                .metrics()
                .events_dropped
                .load(Ordering::Relaxed),
            traces_dropped: self.metrics.traces_dropped_healthy.load(Ordering::Relaxed),
            pii_redactions,
            dest_events_sent: total_sent,
            dest_failures: total_fail,
            dest_dlq_written: total_dlq,
            cpu_shards: self.metrics.engine_shards.load(Ordering::Relaxed),
            destinations: dests,
        }
    }

    fn apply_policy_bundle(&self, raw_toml: &str) -> Result<(), String> {
        self.reloader.reload_policy_bundle(raw_toml)
    }
}

type ShardHandles = (Vec<std::thread::JoinHandle<()>>, Vec<JoinHandle<()>>);

#[allow(clippy::too_many_arguments)]
fn spawn_all_shards(
    cfg: &HallowConfig,
    shard_count: usize,
    trace_rxs: Vec<mpsc::Receiver<TraceShardBatch>>,
    log_rxs: Vec<mpsc::Receiver<LogShardBatch>>,
    engine_policy_rx: &watch::Receiver<LiveEnginePolicy>,
    logs_cfg_rx: &watch::Receiver<LogsConfig>,
    transform_rx: &watch::Receiver<Arc<LiveTransformSnapshot>>,
    log_folders: &Arc<LogFolders>,
    exporter_handle: &HotExporterHandle,
    metrics: &Arc<RuntimeMetrics>,
) -> std::io::Result<ShardHandles> {
    let sharded_arena_cfg = shard_arena_cfg(&cfg.arena, shard_count);
    let sharded_sampling_cfg = shard_sampling_cfg(&cfg.sampling, shard_count);
    let sharded_red_cfg = shard_red_cfg(&cfg.red_metrics, shard_count);
    let core_ids = if cfg.ingress.pin_shard_cores {
        core_affinity::get_core_ids().unwrap_or_default()
    } else {
        Vec::new()
    };

    let mut engine_threads = Vec::with_capacity(shard_count);
    let mut ready_rxs = Vec::with_capacity(shard_count);
    for (shard_idx, ingest_rx) in trace_rxs.into_iter().enumerate() {
        let pin_core = if core_ids.is_empty() {
            None
        } else {
            Some(core_ids[shard_idx % core_ids.len()])
        };
        let (handle, ready_rx) = spawn_engine_worker(
            shard_idx,
            shard_count,
            pin_core,
            sharded_arena_cfg.clone(),
            sharded_sampling_cfg.clone(),
            sharded_red_cfg.clone(),
            cfg,
            ingest_rx,
            engine_policy_rx.clone(),
            exporter_handle.clone(),
            Arc::clone(metrics),
        )?;
        engine_threads.push(handle);
        ready_rxs.push(ready_rx);
    }

    // Wait for every pinned OS shard thread to finish NUMA-local TraceArena allocation before /readyz!
    for ready_rx in ready_rxs {
        ready_rx.recv().map_err(|_| {
            std::io::Error::other("shard worker exited before completing arena allocation")
        })??;
    }

    let log_tasks = log_rxs
        .into_iter()
        .enumerate()
        .map(|(shard_idx, log_rx)| {
            spawn_log_worker(
                shard_idx,
                shard_count,
                Arc::clone(log_folders),
                cfg,
                log_rx,
                logs_cfg_rx.clone(),
                transform_rx.clone(),
                exporter_handle.clone(),
                Arc::clone(metrics),
            )
        })
        .collect();

    Ok((engine_threads, log_tasks))
}

/// Bind listeners, pre-allocate the fixed arena, and launch all Hallow server tasks.
///
/// # Errors
/// Returns an `std::io::Error` if any TCP listener fails to bind or TLS certs fail to load.
pub async fn start(cfg: HallowConfig) -> std::io::Result<RunningServer> {
    Box::pin(start_with_config_path_inner(Box::new(cfg), None, None)).await
}

/// Bind listeners and launch a live server using an injected `ObjectStore` for `cold_tap`
/// (useful for deterministic slow-target and outage testing).
///
/// # Errors
/// Returns an `std::io::Error` if any listener fails to bind or configuration fails to initialize.
pub async fn start_with_cold_store(
    cfg: HallowConfig,
    store: Arc<dyn object_store::ObjectStore>,
    prefix: String,
) -> std::io::Result<RunningServer> {
    Box::pin(start_with_config_path_inner(
        Box::new(cfg),
        None,
        Some((store, prefix)),
    ))
    .await
}

/// Bind listeners, pre-allocate the fixed arena, and launch all Hallow server tasks,
/// retaining `config_path` for zero-downtime `SIGHUP` and `POST /-/reload` reloads.
///
/// # Errors
/// Returns an `std::io::Error` if any TCP listener fails to bind or TLS certs fail to load.
pub async fn start_with_config_path(
    cfg: HallowConfig,
    config_path: Option<PathBuf>,
) -> std::io::Result<RunningServer> {
    Box::pin(start_with_config_path_inner(
        Box::new(cfg),
        config_path,
        None,
    ))
    .await
}

#[allow(clippy::too_many_lines)]
async fn start_with_config_path_inner(
    cfg: Box<HallowConfig>,
    config_path: Option<PathBuf>,
    injected_cold_store: Option<(Arc<dyn object_store::ObjectStore>, String)>,
) -> std::io::Result<RunningServer> {
    let cfg = *cfg;
    apply_logging_config(&cfg.logging);
    let (grpc_tls, http_tls) = init_tls_acceptors(&cfg)?;
    let (exporter_handle, exporter_task) = try_spawn_hot_exporter(&cfg.hot_export)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
    let destinations = Arc::new(
        DestinationRouter::spawn(&cfg.destinations)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?,
    );
    let destination_metrics = Arc::clone(destinations.metrics());
    let (destinations_tx, destinations_rx) = watch::channel(Arc::clone(&destinations));
    let exporter_handle = exporter_handle.with_reloadable_destinations(destinations_rx.clone());
    let exporter_metrics = Arc::clone(exporter_handle.metrics());
    let initial_transform = LiveTransformSnapshot::build(&cfg)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let (cold_pii_tx, cold_pii_rx) = watch::channel(Arc::clone(&initial_transform.pii));
    let (transform_tx, transform_rx) = watch::channel(initial_transform);
    let (cold_handle, cold_metrics, cold_task) =
        init_cold_tap(&cfg, Some(cold_pii_rx), injected_cold_store)?;
    let shard_count = cfg.resolved_shards();
    let listeners = bind_listeners(&cfg, shard_count)?;
    let (grpc_addr, http_addr, admin_addr) = (
        listeners.grpc_addr,
        listeners.http_addr,
        listeners.admin_addr,
    );

    let metrics = Arc::new(RuntimeMetrics::with_shards(shard_count));
    let (ingest_tx, trace_rxs, log_ingest_tx, log_rxs) = init_ingest_routers(
        &cfg,
        shard_count,
        &exporter_handle,
        cold_handle.clone(),
        &transform_rx,
        &metrics,
    );
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (engine_tx, engine_policy_rx, logs_tx, logs_cfg_rx) = build_policy_channels(&cfg);

    // Pre-allocate all N shared-nothing arenas, Drain log folders, & cardinality firewall BEFORE /readyz!
    let cardinality = Arc::new(CardinalityFirewall::new(&cfg.cardinality));
    let shard_cfg = shard_logs_cfg(&cfg.logs, shard_count);
    let log_folders = Arc::new(LogFolders::new(&shard_cfg, shard_count));
    let (engine_threads, log_tasks) = spawn_all_shards(
        &cfg,
        shard_count,
        trace_rxs,
        log_rxs,
        &engine_policy_rx,
        &logs_cfg_rx,
        &transform_rx,
        &log_folders,
        &exporter_handle,
        &metrics,
    )?;

    let (peer_mesh, peer_mesh_tasks) = init_peer_mesh(&cfg, &ingest_tx).await?;
    let cluster_metrics = Arc::clone(peer_mesh.metrics());

    let capture = Arc::new(LiveCaptureHub::new(cfg.control_plane.capture_capacity));
    let source_metrics = Arc::new(SourceMetrics::default());
    let source_sink: Arc<dyn SourceSink> = Arc::new(ServerSourceSink {
        log_ingest_tx: log_ingest_tx.clone(),
        exporter: exporter_handle.clone(),
        cold_tap: cold_handle.clone(),
        cardinality: Arc::clone(&cardinality),
        transform_rx: transform_rx.clone(),
        metrics: Arc::clone(&metrics),
        capture: Arc::clone(&capture),
    });
    let io_uring_metrics = Arc::new(crate::io_uring_transport::IoUringMetrics::default());
    let io_uring_backend = cfg.io_uring.effective_backend();
    let k8s_sd_rx = transform_rx.clone();
    let k8s_pods_cb: crate::sources::K8sPodSnapshotFn =
        Arc::new(move || k8s_sd_rx.borrow().lookups.k8s_pod_records());
    let transform = Arc::clone(&transform_rx.borrow());
    let initial_direct = Arc::new(DirectLogState::build(
        &cfg,
        Arc::clone(&transform.pii),
        Arc::clone(&transform.pipelines),
        Arc::clone(&transform.lookups),
        Arc::clone(&destinations),
        LogTaps {
            exporter: exporter_handle.logs(),
            archive: cold_handle.as_ref().map(ColdTapHandle::logs),
        },
        &log_folders,
    ));
    metrics
        .direct_path_active
        .store(u64::from(initial_direct.is_active()), Ordering::Relaxed);
    obslog::log_event(
        LogLevel::Info,
        "log_path_selected",
        &[
            ("path", initial_direct.path_name()),
            ("reason", initial_direct.decision.reason()),
        ],
    );
    let (direct_tx, direct_rx) = watch::channel(initial_direct);
    let direct_pools = Arc::new(DirectBufferPools::default());
    let direct_ctx = DirectLogContext {
        state_rx: direct_rx,
        runtime_metrics: Arc::clone(&metrics),
        capture: Arc::clone(&capture),
        pools: Arc::clone(&direct_pools),
        ingest_budget: Arc::clone(&log_ingest_tx.byte_budget),
        max_ingest_bytes: log_ingest_tx.max_ingest_bytes,
    };
    let sources = Arc::new(SourceSupervisor::spawn_with_direct(
        &cfg.sources,
        source_sink,
        Arc::clone(&source_metrics),
        Some(&cfg.io_uring),
        Some(Arc::clone(&io_uring_metrics)),
        Some(k8s_pods_cb),
        Some(direct_ctx.clone()),
    )?);
    let source_addrs = sources.addrs();

    let reloader = Arc::new(ConfigReloader {
        startup_cfg: cfg.clone(),
        current_cfg: Mutex::new(cfg.clone()),
        config_path,
        engine_tx,
        logs_tx,
        logs_folding_enabled: Arc::clone(&log_ingest_tx.folding_enabled),
        log_folders,
        transform_tx,
        cold_pii_tx,
        destinations_tx,
        direct_tx,
        replaced_routers: Mutex::default(),
        sources: Arc::clone(&sources),
        cardinality: Arc::clone(&cardinality),
        grpc_tls: grpc_tls.clone(),
        http_tls: http_tls.clone(),
        exporter: exporter_handle.clone(),
        archive: cold_handle.as_ref().map(ColdTapHandle::logs),
        peer_mesh: Arc::clone(&peer_mesh),
        metrics: Arc::clone(&metrics),
    });

    let ingress_ctx = build_ingress_context(
        &cfg,
        ingest_tx,
        log_ingest_tx,
        exporter_handle.clone(),
        cold_handle.clone(),
        Arc::clone(&cardinality),
        transform_rx.clone(),
        Arc::clone(&peer_mesh),
        Arc::clone(&metrics),
        Arc::clone(&capture),
        direct_ctx.clone(),
    );

    let (worker_agent, worker_agent_task) = if cfg.control_plane.enabled {
        let admin_host = if admin_addr.ip().is_unspecified() {
            format!("http://127.0.0.1:{}", admin_addr.port())
        } else {
            format!("http://{admin_addr}")
        };
        let telemetry: Arc<dyn WorkerTelemetrySource> = Arc::new(ServerWorkerTelemetry {
            worker_id: cfg.control_plane.worker_id.clone(),
            group: cfg.control_plane.worker_group.clone(),
            admin_url: admin_host,
            metrics: Arc::clone(&metrics),
            destinations_rx: destinations_rx.clone(),
            transform_rx: transform_rx.clone(),
            reloader: Arc::clone(&reloader),
        });
        let (st, task) = spawn_worker_agent(&cfg.control_plane, telemetry, shutdown_rx.clone())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        (Some(st), Some(task))
    } else {
        (None, None)
    };

    let search_metrics = Arc::new(crate::search::SearchMetrics::default());
    let search_cache = if cfg.search.cache_dir.trim().is_empty() {
        None
    } else {
        Some(Arc::new(
            crate::search_cache::DiskRangeCache::open(
                cfg.search.cache_dir.trim(),
                cfg.search.cache_max_bytes.as_u64(),
            )
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?,
        ))
    };
    let mut tasks = spawn_listeners(
        listeners,
        &(grpc_tls, http_tls),
        &ingress_ctx,
        AdminState {
            metrics: Arc::clone(&metrics),
            exporter_metrics: Arc::clone(&exporter_metrics),
            cold_metrics: Arc::clone(&cold_metrics),
            cardinality: Arc::clone(&cardinality),
            cluster_metrics: Arc::clone(&cluster_metrics),
            source_metrics: Arc::clone(&source_metrics),
            search_metrics,
            search_config: cfg.search.clone(),
            search_cache,
            io_uring_metrics: Arc::clone(&io_uring_metrics),
            io_uring_backend,
            destinations_rx: destinations_rx.clone(),
            transform_rx: transform_rx.clone(),
            reloader: Arc::clone(&reloader),
            capture: Arc::clone(&capture),
            saved_queries: Arc::new(crate::control::api::SavedQueryStore::default()),
            cold_alerts: Arc::new(crate::control::cold_alerts::ColdAlertStore::default()),
            ui_enabled: cfg.control_plane.ui_enabled,
            admin_token: cfg.ingress.resolve_admin_token().map(Arc::<str>::from),
        },
        cfg.ingress.shutdown_grace_period.as_duration(),
        &shutdown_rx,
    );
    tasks.push(spawn_metric_downsample_flusher(
        transform_rx,
        Arc::clone(&cardinality),
        exporter_handle,
        shutdown_rx.clone(),
    ));

    metrics.ready.store(true, Ordering::Release);
    log_server_started(grpc_addr, http_addr, admin_addr);

    Ok(RunningServer {
        grpc_addr,
        http_addr,
        admin_addr,
        source_addrs,
        metrics,
        exporter_metrics,
        cold_metrics,
        cardinality,
        cluster_metrics,
        source_metrics,
        destination_metrics,
        direct_pools,
        direct: direct_ctx,
        capture,
        worker_agent,
        destinations_rx,
        reloader: Some(reloader),
        shutdown_tx: Some(shutdown_tx),
        tasks,
        worker_agent_task,
        sources: Some(sources),
        peer_mesh: Some(peer_mesh),
        peer_mesh_tasks,
        engine_threads,
        log_tasks,
        exporter_task: Some(exporter_task),
        cold_tap: cold_handle,
        cold_task,
    })
}

/// Run Hallow until `SIGINT` / `SIGTERM`, then gracefully drain and exit.
///
/// # Errors
/// Returns an `std::io::Error` if listener bind fails.
pub async fn run_until_signal<W: std::io::Write>(
    cfg: HallowConfig,
    stdout: &mut W,
) -> std::io::Result<()> {
    Box::pin(run_until_signal_with_path(cfg, None, stdout)).await
}

/// Run Hallow until `SIGINT` / `SIGTERM`, reloading `config_path` live on Unix `SIGHUP`,
/// then gracefully drain and exit.
///
/// Registers Unix signal handlers *before* starting listeners so early signals are never missed.
///
/// # Errors
/// Returns an `std::io::Error` if listener bind fails.
pub async fn run_until_signal_with_path<W: std::io::Write>(
    cfg: HallowConfig,
    config_path: Option<PathBuf>,
    stdout: &mut W,
) -> std::io::Result<()> {
    #[cfg(unix)]
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    #[cfg(unix)]
    let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();

    let server = start_with_config_path(cfg, config_path).await?;
    let _ = writeln!(
        stdout,
        "hallow {} listening (grpc={}, http={}, admin={})",
        crate::VERSION,
        server.grpc_addr,
        server.http_addr,
        server.admin_addr
    );
    let _ = stdout.flush();

    #[cfg(unix)]
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            () = async {
                if let Some(ref mut s) = sigterm {
                    let _ = s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => break,
            () = async {
                if let Some(ref mut s) = sighup {
                    let _ = s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                match server.reload_from_file() {
                    Ok(()) => {
                        let _ = writeln!(stdout, "hallow config reloaded via SIGHUP");
                    }
                    Err(err) => {
                        let _ = writeln!(stdout, "hallow SIGHUP reload failed: {err}");
                    }
                }
                let _ = stdout.flush();
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }

    server.shutdown().await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn spawn_engine_worker(
    shard_idx: usize,
    shard_count: usize,
    pin_core: Option<core_affinity::CoreId>,
    arena_cfg: ArenaConfig,
    sampling_cfg: SamplingConfig,
    red_cfg: RedMetricsConfig,
    cfg: &HallowConfig,
    ingest_rx: mpsc::Receiver<TraceShardBatch>,
    policy_rx: watch::Receiver<LiveEnginePolicy>,
    exporter: HotExporterHandle,
    metrics: Arc<RuntimeMetrics>,
) -> std::io::Result<(
    std::thread::JoinHandle<()>,
    std::sync::mpsc::Receiver<std::io::Result<()>>,
)> {
    let batch_max_spans = cfg.hot_export.batch_max_spans;
    let export_flush_dur = cfg.hot_export.flush_interval.as_duration();
    let red_flush_dur = cfg.red_metrics.flush_interval.as_duration();
    let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
    let handle = std::thread::Builder::new()
        .name(format!("hallow-shard-{shard_idx}"))
        .spawn(move || {
            if let Some(cid) = pin_core {
                let _ = core_affinity::set_for_current(cid);
            }
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
            {
                Ok(rt) => rt,
                Err(err) => {
                    let _ = ready_tx.send(Err(err));
                    return;
                }
            };
            // Allocate arena & RED table on the pinned OS core for NUMA first-touch locality.
            let arena = TraceArena::new(&arena_cfg, &sampling_cfg);
            let red = RedAggregator::new(
                &red_cfg,
                sampling_cfg.keep_errors,
                sampling_cfg.keep_http_5xx,
                unix_now_ns(),
            );
            let _ = ready_tx.send(Ok(()));
            rt.block_on(run_engine_worker(
                shard_idx,
                shard_count,
                arena,
                red,
                batch_max_spans,
                export_flush_dur,
                red_flush_dur,
                ingest_rx,
                policy_rx,
                exporter,
                metrics,
            ));
        })?;
    Ok((handle, ready_rx))
}

#[allow(clippy::too_many_arguments)]
async fn run_engine_worker(
    shard_idx: usize,
    shard_count: usize,
    mut arena: TraceArena,
    mut red: RedAggregator,
    batch_max_spans: usize,
    export_flush_dur: Duration,
    red_flush_dur: Duration,
    mut ingest_rx: mpsc::Receiver<TraceShardBatch>,
    mut policy_rx: watch::Receiver<LiveEnginePolicy>,
    exporter: HotExporterHandle,
    metrics: Arc<RuntimeMetrics>,
) {
    let origin = Instant::now();
    let mut framer = TraceBatchFramer::new(batch_max_spans);
    let mut prev_arena = ArenaStats::default();
    let mut prev_red = RedStats::default();
    let mut batches_since_sync = 0u32;

    let mut tick_interval = tokio::time::interval(Duration::from_millis(50));
    tick_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let now_tokio = tokio::time::Instant::now();
    let mut export_flush = tokio::time::interval_at(now_tokio + export_flush_dur, export_flush_dur);
    export_flush.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut red_flush = tokio::time::interval_at(now_tokio + red_flush_dur, red_flush_dur);
    red_flush.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            Ok(()) = policy_rx.changed() => {
                let pol = policy_rx.borrow_and_update().clone();
                let sharded_sampling = shard_sampling_cfg(&pol.sampling, shard_count);
                arena.update_policy(&pol.arena, &sharded_sampling);
                red.update_policy(
                    pol.red_enabled,
                    sharded_sampling.keep_errors,
                    sharded_sampling.keep_http_5xx,
                );
            }
            maybe_batch = ingest_rx.recv() => {
                let Some(batch) = maybe_batch else {
                    break; // All ingress senders dropped -> graceful drain!
                };
                let now_ns = monotonic_ns(origin);
                process_trace_shard_batch(
                    &batch,
                    now_ns,
                    &mut arena,
                    &mut red,
                    &mut framer,
                    &exporter,
                    &metrics,
                );
                batches_since_sync += 1;
                // Amortize tokio::select! and clock reads across up to 32 queued batches per wakeup.
                for _ in 0..31 {
                    let Ok(next) = ingest_rx.try_recv() else {
                        break;
                    };
                    process_trace_shard_batch(
                        &next,
                        now_ns,
                        &mut arena,
                        &mut red,
                        &mut framer,
                        &exporter,
                        &metrics,
                    );
                    batches_since_sync += 1;
                }
                if batches_since_sync >= 64 {
                    batches_since_sync = 0;
                    sync_shard_metrics(shard_idx, &metrics, &arena, &red, &mut prev_arena, &mut prev_red);
                }
            }
            _ = tick_interval.tick() => {
                let now_ns = monotonic_ns(origin);
                arena.tick(now_ns, &mut |kept| emit_kept_span(&mut framer, &exporter, &kept));
                batches_since_sync = 0;
                sync_shard_metrics(shard_idx, &metrics, &arena, &red, &mut prev_arena, &mut prev_red);
            }
            _ = export_flush.tick() => {
                if let Some((payload, count)) = framer.take_batch() {
                    let _ = exporter.try_enqueue(ExportJob {
                        kind: ExportKind::Traces,
                        payload,
                        item_count: count,
                    });
                }
                sync_shard_metrics(shard_idx, &metrics, &arena, &red, &mut prev_arena, &mut prev_red);
            }
            _ = red_flush.tick() => {
                if let Some(payload) = red.flush_otlp(unix_now_ns()) {
                    let _ = exporter.try_enqueue(ExportJob {
                        kind: ExportKind::Metrics,
                        payload: Bytes::from(payload),
                        item_count: 1,
                    });
                }
                sync_shard_metrics(shard_idx, &metrics, &arena, &red, &mut prev_arena, &mut prev_red);
            }
        }
    }

    // Graceful shutdown drain: flush all remaining buffered traces & RED metrics!
    drain_trace_shard(
        shard_idx,
        monotonic_ns(origin),
        &mut arena,
        &mut red,
        &mut framer,
        &exporter,
        &metrics,
        &mut prev_arena,
        &mut prev_red,
    );
}

#[allow(clippy::too_many_arguments)]
fn drain_trace_shard(
    shard_idx: usize,
    now_ns: u64,
    arena: &mut TraceArena,
    red: &mut RedAggregator,
    framer: &mut TraceBatchFramer,
    exporter: &HotExporterHandle,
    metrics: &RuntimeMetrics,
    prev_arena: &mut ArenaStats,
    prev_red: &mut RedStats,
) {
    arena.drain_all(now_ns, &mut |kept| {
        emit_kept_span(framer, exporter, &kept);
    });
    if let Some((payload, count)) = framer.take_batch() {
        let _ = exporter.try_enqueue(ExportJob {
            kind: ExportKind::Traces,
            payload,
            item_count: count,
        });
    }
    if let Some(payload) = red.flush_otlp(unix_now_ns()) {
        let _ = exporter.try_enqueue(ExportJob {
            kind: ExportKind::Metrics,
            payload: Bytes::from(payload),
            item_count: 1,
        });
    }
    sync_shard_metrics(shard_idx, metrics, arena, red, prev_arena, prev_red);
}

#[inline]
fn emit_kept_span(
    framer: &mut TraceBatchFramer,
    exporter: &HotExporterHandle,
    kept: &KeptSpan<'_>,
) {
    framer.push(kept);
    if framer.should_flush()
        && let Some((payload, count)) = framer.take_batch()
    {
        let _ = exporter.try_enqueue(ExportJob {
            kind: ExportKind::Traces,
            payload,
            item_count: count,
        });
    }
}

fn process_trace_shard_batch(
    batch: &TraceShardBatch,
    now_ns: u64,
    arena: &mut TraceArena,
    red: &mut RedAggregator,
    framer: &mut TraceBatchFramer,
    exporter: &HotExporterHandle,
    metrics: &RuntimeMetrics,
) {
    arena.begin_wire_batch();
    match batch {
        TraceShardBatch::Raw { payload, .. } => {
            let res = scan_export_trace_request(payload, |span| {
                red.record_span(&span);
                arena.ingest_span(&span, now_ns, &mut |kept| {
                    emit_kept_span(framer, exporter, &kept);
                });
            });
            if res.is_err() {
                metrics.wire_scan_errors.fetch_add(1, Ordering::Relaxed);
            }
        }
        TraceShardBatch::Indexed {
            payload,
            spans,
            start,
            end,
            ..
        } => {
            for idx_span in &spans[*start..*end] {
                let span = idx_span.as_view(payload);
                red.record_span(&span);
                arena.ingest_span(&span, now_ns, &mut |kept| {
                    emit_kept_span(framer, exporter, &kept);
                });
            }
        }
    }
    arena.end_wire_batch();
}

fn sync_shard_metrics(
    shard_idx: usize,
    metrics: &RuntimeMetrics,
    arena: &TraceArena,
    red: &RedAggregator,
    prev_arena: &mut ArenaStats,
    prev_red: &mut RedStats,
) {
    metrics.sync_engine_shard(
        shard_idx,
        prev_arena,
        &arena.stats(),
        prev_red,
        &red.stats(),
        arena.active_traces(),
        arena.healthy_occupancy(),
        arena.priority_occupancy(),
    );
}

/// The resource or the scope of the last log, masked. Logs that come together mostly have the same.
#[derive(Default)]
struct MaskedPart {
    raw: Vec<u8>,
    masked: Vec<u8>,
}

impl MaskedPart {
    fn of(&mut self, raw: &[u8], mask: impl FnOnce(&[u8]) -> Vec<u8>) -> &[u8] {
        if self.raw != raw {
            self.raw.clear();
            self.raw.extend_from_slice(raw);
            self.masked = mask(raw);
        }
        &self.masked
    }
}

struct LogShardTransformCtx {
    snap: Arc<LiveTransformSnapshot>,
    tape: EventTape,
    vm: PipelineVmState,
    pii_cache: PiiCache,
    resource: MaskedPart,
    scope: MaskedPart,
    record_buf: Vec<u8>,
    resource_buf: Vec<u8>,
    tmp_any: Vec<u8>,
    tmp_kv: Vec<u8>,
}

impl LogShardTransformCtx {
    fn new(snap: Arc<LiveTransformSnapshot>) -> Self {
        let vm = PipelineVmState::new(&snap.pipelines, Some(&snap.pii));
        let pii_cache = snap.pii.new_cache();
        Self {
            snap,
            tape: EventTape::with_capacity(64 * 1024, 512, 16),
            vm,
            pii_cache,
            resource: MaskedPart::default(),
            scope: MaskedPart::default(),
            record_buf: Vec::with_capacity(2048),
            resource_buf: Vec::with_capacity(256),
            tmp_any: Vec::with_capacity(256),
            tmp_kv: Vec::with_capacity(256),
        }
    }

    fn reload(&mut self, next: Arc<LiveTransformSnapshot>, exporter: &HotExporterHandle) {
        if let Some(metrics_payload) = self.vm.flush_metrics_otlp(unix_now_ns()) {
            let _ = exporter.try_enqueue(ExportJob {
                kind: ExportKind::Metrics,
                payload: Bytes::from(metrics_payload),
                item_count: 1,
            });
        }
        self.vm = PipelineVmState::new(&next.pipelines, Some(&next.pii));
        self.pii_cache = next.pii.new_cache();
        self.resource = MaskedPart::default();
        self.scope = MaskedPart::default();
        self.snap = next;
    }

    #[inline]
    fn is_active(&self) -> bool {
        self.snap.pipelines.is_enabled() || self.snap.pii.is_enabled()
    }
}

pub(crate) fn append_otlp_attr_kv(
    field_num: u32,
    key: &[u8],
    val: FieldValue,
    tape: &EventTape,
    tmp_any: &mut Vec<u8>,
    tmp_kv: &mut Vec<u8>,
    out: &mut Vec<u8>,
) {
    tmp_any.clear();
    match val {
        FieldValue::Str(r) => append_len_field(1, tape.slice(r), tmp_any),
        FieldValue::Bool(b) => {
            encode_varint(2u64 << 3, tmp_any);
            encode_varint(u64::from(b), tmp_any);
        }
        FieldValue::Int(i) => {
            encode_varint(3u64 << 3, tmp_any);
            encode_varint(i.cast_unsigned(), tmp_any);
        }
        FieldValue::Float(f) => {
            encode_varint((4u64 << 3) | 1, tmp_any);
            tmp_any.extend_from_slice(&f.to_le_bytes());
        }
        FieldValue::Null => return,
    }
    tmp_kv.clear();
    append_len_field(1, key, tmp_kv);
    append_len_field(2, tmp_any, tmp_kv);
    append_len_field(field_num, tmp_kv, out);
}

#[allow(clippy::too_many_arguments)]
fn encode_transformed_log_record(
    tape: &EventTape,
    ev_idx: usize,
    orig: &LogRecordView<'_>,
    record_buf: &mut Vec<u8>,
    resource_buf: &mut Vec<u8>,
    tmp_any: &mut Vec<u8>,
    tmp_kv: &mut Vec<u8>,
) -> bool {
    let Some(ev) = tape.event(ev_idx) else {
        return false;
    };
    record_buf.clear();
    // field 1: time_unix_nano (fixed64)
    encode_varint((1u64 << 3) | 1, record_buf);
    record_buf.extend_from_slice(&ev.timestamp_ns.to_le_bytes());
    // field 2: severity_number (varint)
    encode_varint(2u64 << 3, record_buf);
    encode_varint(u64::from(ev.severity), record_buf);
    // field 3: severity_text
    if !orig.severity_text.is_empty() {
        append_len_field(3, orig.severity_text, record_buf);
    }
    // field 5: body AnyValue { string_value (1) }
    tmp_any.clear();
    append_len_field(1, tape.slice(ev.body), tmp_any);
    append_len_field(5, tmp_any, record_buf);
    // field 6: repeated KeyValue attributes from transformed EventTape
    for (k, v) in tape.iter_fields(ev_idx) {
        append_otlp_attr_kv(6, k, v, tape, tmp_any, tmp_kv, record_buf);
    }
    if !orig.trace_id.is_empty() {
        append_len_field(9, orig.trace_id, record_buf);
    }
    if !orig.span_id.is_empty() {
        append_len_field(10, orig.span_id, record_buf);
    }
    if orig.observed_time_unix_nano > 0 {
        encode_varint((11u64 << 3) | 1, record_buf);
        record_buf.extend_from_slice(&orig.observed_time_unix_nano.to_le_bytes());
    }

    let new_svc = tape.slice(ev.service);
    if new_svc != orig.service_name {
        resource_buf.clear();
        append_otlp_attr_kv(
            1,
            b"service.name",
            FieldValue::Str(ev.service),
            tape,
            tmp_any,
            tmp_kv,
            resource_buf,
        );
        return true;
    }
    false
}

/// With `masking`, what is inside a list, map or bytes is masked before it becomes one text.
pub(crate) fn load_otlp_log_attrs_into_tape(
    raw_log_record: &[u8],
    tape: &mut EventTape,
    ev_idx: usize,
    mut masking: Option<(&PiiFirewall, &mut PiiCache)>,
) {
    let mut pos = 0usize;
    while pos < raw_log_record.len() {
        let Ok((field_num, wire_type)) = crate::wire::read_tag(raw_log_record, &mut pos) else {
            break;
        };
        if field_num == 6 && wire_type == 2 {
            let Ok(kv_bytes) = crate::wire::read_len_delimited(raw_log_record, &mut pos) else {
                break;
            };
            let mut k_pos = 0usize;
            let mut key: &[u8] = &[];
            let mut any_bytes: &[u8] = &[];
            while k_pos < kv_bytes.len() {
                let Ok((kf, kw)) = crate::wire::read_tag(kv_bytes, &mut k_pos) else {
                    break;
                };
                match (kf, kw) {
                    (1, 2) => {
                        let Ok(k) = crate::wire::read_len_delimited(kv_bytes, &mut k_pos) else {
                            break;
                        };
                        key = k;
                    }
                    (2, 2) => {
                        let Ok(v) = crate::wire::read_len_delimited(kv_bytes, &mut k_pos) else {
                            break;
                        };
                        any_bytes = v;
                    }
                    _ => {
                        if crate::wire::skip_field(kv_bytes, &mut k_pos, kw).is_err() {
                            break;
                        }
                    }
                }
            }
            if key.is_empty() || any_bytes.is_empty() {
                continue;
            }
            let mut a_pos = 0usize;
            while a_pos < any_bytes.len() {
                let Ok((af, aw)) = crate::wire::read_tag(any_bytes, &mut a_pos) else {
                    break;
                };
                match (af, aw) {
                    (1, 2) => {
                        if let Ok(s) = crate::wire::read_len_delimited(any_bytes, &mut a_pos) {
                            let _ = tape.set_str(ev_idx, key, s);
                        }
                        break;
                    }
                    // (lists, maps and bytes)
                    (5..=7, 2) => {
                        let value = match &mut masking {
                            Some((pii, cache)) => pii.mask_inside(key, any_bytes, cache),
                            None => Some(Cow::Borrowed(any_bytes)),
                        };
                        if let Some(value) = value {
                            let _ = tape.set_str(ev_idx, key, &value_text(&value));
                        }
                        break;
                    }
                    (2, 0) => {
                        if let Ok(b) = crate::wire::read_varint(any_bytes, &mut a_pos) {
                            let _ = tape.set_field(ev_idx, key, FieldValue::Bool(b != 0));
                        }
                        break;
                    }
                    (3, 0) => {
                        if let Ok(i) = crate::wire::read_varint(any_bytes, &mut a_pos) {
                            let _ = tape.set_field(ev_idx, key, FieldValue::Int(i.cast_signed()));
                        }
                        break;
                    }
                    (4, 1) => {
                        if let Ok(bits) = crate::wire::read_fixed64(any_bytes, &mut a_pos) {
                            let _ = tape.set_field(
                                ev_idx,
                                key,
                                FieldValue::Float(f64::from_bits(bits)),
                            );
                        }
                        break;
                    }
                    _ => {
                        if crate::wire::skip_field(any_bytes, &mut a_pos, aw).is_err() {
                            break;
                        }
                    }
                }
            }
        } else if crate::wire::skip_field(raw_log_record, &mut pos, wire_type).is_err() {
            break;
        }
    }
}

/// Finished logs that a worker may hold before it has to send them.
const MAX_PENDING_LOG_BYTES: usize = 64 * 1024 * 1024;

/// Transform and fold the logs of `batch` after the first `skip`. Stops when `unwind` made so much
/// of them that it has to be sent first, and returns the number of logs that are done.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn process_log_shard_batch(
    batch: &LogShardBatch,
    skip: usize,
    now_ns: u64,
    folder: &Mutex<DrainLogFolder>,
    framer: &mut LogBatchFramer,
    tx_ctx: &mut LogShardTransformCtx,
    pending_out: &mut Vec<(Bytes, usize)>,
    metrics: &RuntimeMetrics,
) -> Option<usize> {
    let active = tx_ctx.is_active();
    let clock_ms = crate::sources::unix_now_ns() / 1_000_000;
    let (mut seen, mut stopped_at) = (0, None);
    let res = scan_export_logs_request(&batch.payload, |log| {
        seen += 1;
        if seen <= skip || stopped_at.is_some() {
            return;
        }
        if !active {
            lock(folder).ingest_log(&log, now_ns, &mut |ev| {
                framer.push(&ev);
                if framer.should_flush()
                    && let Some(item) = framer.take_batch()
                {
                    pending_out.push(item);
                }
            });
            return;
        }

        tx_ctx.tape.clear();
        let ev_idx = tx_ctx.tape.push_event(
            EventKind::Log,
            log.time_unix_nano,
            log.severity_number,
            log.service_name,
            log.body,
        );
        load_otlp_log_attrs_into_tape(
            log.raw_log_record,
            &mut tx_ctx.tape,
            ev_idx,
            Some((&tx_ctx.snap.pii, &mut tx_ctx.pii_cache)),
        );
        tx_ctx.tape.set_off_tape(
            log.severity_text.len()
                + log.trace_id.len()
                + log.span_id.len()
                + log.raw_resource.len()
                + log.raw_scope.len(),
        );
        if tx_ctx.snap.pipelines.is_enabled() {
            let outcome = tx_ctx.snap.pipelines.execute_event_tallied(
                &mut tx_ctx.tape,
                ev_idx,
                &mut tx_ctx.vm,
                Some(&tx_ctx.snap.pii),
                Some(&tx_ctx.snap.lookups),
                clock_ms,
            );
            if outcome.dropped {
                return;
            }
            if !outcome.matched_any_route && tx_ctx.snap.pii.is_enabled() {
                let _ = tx_ctx.snap.pii.redact_event_tallied(
                    &mut tx_ctx.tape,
                    ev_idx,
                    &mut tx_ctx.pii_cache,
                );
            }
        } else if tx_ctx.snap.pii.is_enabled() {
            let _ = tx_ctx.snap.pii.redact_event_tallied(
                &mut tx_ctx.tape,
                ev_idx,
                &mut tx_ctx.pii_cache,
            );
        }

        let (pii, cache) = (&tx_ctx.snap.pii, &mut tx_ctx.pii_cache);
        let severity_text = pii.mask_severity(log.severity_text, cache);
        let log = LogRecordView {
            severity_text: &severity_text,
            ..log
        };
        let (resource, scope) = if pii.is_enabled() {
            let resource = |raw: &[u8]| pii.redact_resource(raw, cache);
            let resource = tx_ctx.resource.of(log.raw_resource, resource);
            let scope = |raw: &[u8]| pii.redact_scope(raw, cache);
            (resource, tx_ctx.scope.of(log.raw_scope, scope))
        } else {
            (log.raw_resource, log.raw_scope)
        };
        let out_len = tx_ctx.tape.len();
        for out_idx in 0..out_len {
            let Some(ev_meta) = tx_ctx.tape.event(out_idx).copied() else {
                continue;
            };
            if ev_meta.dropped {
                continue;
            }
            let svc_changed = encode_transformed_log_record(
                &tx_ctx.tape,
                out_idx,
                &log,
                &mut tx_ctx.record_buf,
                &mut tx_ctx.resource_buf,
                &mut tx_ctx.tmp_any,
                &mut tx_ctx.tmp_kv,
            );
            let transformed = LogRecordView {
                time_unix_nano: ev_meta.timestamp_ns,
                observed_time_unix_nano: log.observed_time_unix_nano,
                severity_number: ev_meta.severity,
                severity_text: log.severity_text,
                service_name: tx_ctx.tape.slice(ev_meta.service),
                body: tx_ctx.tape.slice(ev_meta.body),
                trace_id: log.trace_id,
                span_id: log.span_id,
                raw_resource: if svc_changed {
                    for_each_resource_field(resource, |field, is_service| {
                        if !is_service {
                            tx_ctx.resource_buf.extend_from_slice(field);
                        }
                    });
                    &tx_ctx.resource_buf
                } else {
                    resource
                },
                raw_scope: scope,
                raw_log_record: &tx_ctx.record_buf,
                raw_attributes: &tx_ctx.record_buf,
            };
            lock(folder).ingest_log(&transformed, now_ns, &mut |ev| {
                framer.push(&ev);
                if framer.should_flush()
                    && let Some(item) = framer.take_batch()
                {
                    pending_out.push(item);
                }
            });
        }
        if out_len > 1 {
            let finished = pending_out
                .iter()
                .map(|(logs, _)| logs.len())
                .sum::<usize>();
            if finished + framer.pending_bytes() > MAX_PENDING_LOG_BYTES {
                stopped_at = Some(seen);
            }
        }
    });
    if active {
        let snap = &tx_ctx.snap;
        snap.pii.flush_tally(&mut tx_ctx.pii_cache);
        snap.pipelines.flush_tally(&mut tx_ctx.vm, Some(&snap.pii));
    }
    if res.is_err() && stopped_at.is_none() {
        metrics.wire_scan_errors.fetch_add(1, Ordering::Relaxed);
    }
    stopped_at
}

async fn send_logs(exporter: &HotExporterHandle, pending: &mut Vec<(Bytes, usize)>) {
    for (payload, item_count) in pending.drain(..) {
        let _ = exporter
            .enqueue_backpressured(ExportJob {
                kind: ExportKind::Logs,
                payload,
                item_count,
            })
            .await;
    }
}

/// What a log worker makes of `payload` with nothing on but masking, pipelines and what `folder` does.
#[cfg(test)]
pub(crate) fn run_log_worker(
    payload: Bytes,
    pii: &Arc<PiiFirewall>,
    pipelines: crate::pipeline::PipelinesConfig,
    folder: &Mutex<DrainLogFolder>,
) -> Bytes {
    let cfg = HallowConfig {
        pipelines,
        ..Default::default()
    };
    let mut snap = LiveTransformSnapshot::build(&cfg).unwrap();
    Arc::get_mut(&mut snap).unwrap().pii = Arc::clone(pii);
    let mut framer = LogBatchFramer::new(usize::MAX);
    let mut out = Vec::new();
    let batch = LogShardBatch {
        payload,
        _permit: Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
    };
    let stopped_at = process_log_shard_batch(
        &batch,
        0,
        unix_now_ns(),
        folder,
        &mut framer,
        &mut LogShardTransformCtx::new(snap),
        &mut out,
        &RuntimeMetrics::with_shards(1),
    );
    assert_eq!(stopped_at, None);
    out.extend(framer.take_batch());
    assert!(out.len() < 2);
    out.pop().map_or_else(Bytes::new, |(logs, _)| logs)
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn spawn_log_worker(
    shard_idx: usize,
    shard_count: usize,
    folders: Arc<LogFolders>,
    cfg: &HallowConfig,
    mut log_rx: mpsc::Receiver<LogShardBatch>,
    mut logs_cfg_rx: watch::Receiver<LogsConfig>,
    mut transform_rx: watch::Receiver<Arc<LiveTransformSnapshot>>,
    exporter: HotExporterHandle,
    metrics: Arc<RuntimeMetrics>,
) -> JoinHandle<()> {
    let batch_max = cfg.logs.batch_max_records;
    let tick_dur = (cfg.logs.fold_window.as_duration() / 4)
        .clamp(Duration::from_millis(25), Duration::from_millis(50));
    tokio::spawn(async move {
        let folder = folders.shard(shard_idx);
        let mut framer = LogBatchFramer::new(batch_max);
        let mut tx_ctx = LogShardTransformCtx::new(Arc::clone(&transform_rx.borrow_and_update()));
        let mut pending_out: Vec<(Bytes, usize)> = Vec::with_capacity(16);
        let mut prev_logs = LogFolderStats::default();
        let mut batches_since_sync = 0u32;
        let mut tick_interval = tokio::time::interval(tick_dur);
        tick_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                Ok(()) = logs_cfg_rx.changed() => {
                    let next_cfg = shard_logs_cfg(&logs_cfg_rx.borrow_and_update(), shard_count);
                    lock(folder).update_config(&next_cfg);
                }
                Ok(()) = transform_rx.changed() => {
                    let next_snap = Arc::clone(&transform_rx.borrow_and_update());
                    tx_ctx.reload(next_snap, &exporter);
                }
                maybe_batch = log_rx.recv() => {
                    let Some(first) = maybe_batch else {
                        break;
                    };
                    let now_ns = folders.now_ns();
                    let mut next = Some(first);
                    for _ in 0..8 {
                        let Some(batch) = next.take().or_else(|| log_rx.try_recv().ok()) else {
                            break;
                        };
                        let mut done = 0;
                        while let Some(stopped_at) = process_log_shard_batch(
                            &batch,
                            done,
                            now_ns,
                            folder,
                            &mut framer,
                            &mut tx_ctx,
                            &mut pending_out,
                            &metrics,
                        ) {
                            done = stopped_at;
                            pending_out.extend(framer.take_batch());
                            send_logs(&exporter, &mut pending_out).await;
                        }
                        batches_since_sync += 1;
                        if pending_out.len() >= 4 {
                            break;
                        }
                    }
                    // Flush immediate first-occurrence alerts without waiting on a timer (< 1ms alert latency)!
                    pending_out.extend(framer.take_batch());
                    send_logs(&exporter, &mut pending_out).await;
                    if batches_since_sync >= 64 {
                        batches_since_sync = 0;
                        let stats = lock(folder).stats();
                        metrics.sync_log_shard(shard_idx, &mut prev_logs, &stats);
                    }
                }
                _ = tick_interval.tick() => {
                    let now_ns = folders.now_ns();
                    lock(folder).tick(now_ns, &mut |ev| {
                        framer.push(&ev);
                        if framer.should_flush()
                            && let Some(item) = framer.take_batch()
                        {
                            pending_out.push(item);
                        }
                    });
                    pending_out.extend(framer.take_batch());
                    send_logs(&exporter, &mut pending_out).await;
                    if let Some(metrics_payload) = tx_ctx.vm.flush_metrics_otlp(unix_now_ns()) {
                        let _ = exporter.try_enqueue(ExportJob {
                            kind: ExportKind::Metrics,
                            payload: Bytes::from(metrics_payload),
                            item_count: 1,
                        });
                    }
                    batches_since_sync = 0;
                    let stats = lock(folder).stats();
                    metrics.sync_log_shard(shard_idx, &mut prev_logs, &stats);
                }
            }
        }

        // Graceful shutdown drain: flush all pending folded summaries & log-derived metrics!
        if let Some(metrics_payload) = tx_ctx.vm.flush_metrics_otlp(unix_now_ns()) {
            let _ = exporter.try_enqueue(ExportJob {
                kind: ExportKind::Metrics,
                payload: Bytes::from(metrics_payload),
                item_count: 1,
            });
        }
        drain_log_shard(
            shard_idx,
            folder,
            &mut framer,
            &exporter,
            &metrics,
            &mut prev_logs,
        )
        .await;
    })
}

async fn drain_log_shard(
    shard_idx: usize,
    folder: &Mutex<DrainLogFolder>,
    framer: &mut LogBatchFramer,
    exporter: &HotExporterHandle,
    metrics: &RuntimeMetrics,
    prev_logs: &mut LogFolderStats,
) {
    let mut pending = Vec::new();
    lock(folder).stop(&mut |ev| {
        framer.push(&ev);
        if framer.should_flush()
            && let Some(item) = framer.take_batch()
        {
            pending.push(item);
        }
    });
    pending.extend(framer.take_batch());
    send_logs(exporter, &mut pending).await;
    let stats = lock(folder).stats();
    metrics.sync_log_shard(shard_idx, prev_logs, &stats);
}

async fn serve_auto_graceful<I, S, B>(
    io: TokioIo<I>,
    svc: S,
    mut shutdown_rx: watch::Receiver<bool>,
    grace_period: Duration,
) where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    S: hyper::service::Service<Request<Incoming>, Response = Response<B>, Error = Infallible>
        + 'static,
    S::Future: Send + 'static,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let builder = AutoServerBuilder::new(TokioExecutor::new());
    let mut conn = std::pin::pin!(builder.serve_connection(io, svc));
    if *shutdown_rx.borrow() {
        conn.as_mut().graceful_shutdown();
        let _ = tokio::time::timeout(grace_period, conn.as_mut()).await;
        return;
    }
    tokio::select! {
        res = conn.as_mut() => { let _ = res; }
        _ = shutdown_rx.changed() => {
            conn.as_mut().graceful_shutdown();
            let _ = tokio::time::timeout(grace_period, conn.as_mut()).await;
        }
    }
}

async fn serve_h2_graceful<I, S, B>(
    io: TokioIo<I>,
    svc: S,
    mut shutdown_rx: watch::Receiver<bool>,
    grace_period: Duration,
) where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    S: hyper::service::Service<Request<Incoming>, Response = Response<B>, Error = Infallible>
        + 'static,
    S::Future: Send + 'static,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
    let mut conn = std::pin::pin!(builder.serve_connection(io, svc));
    if *shutdown_rx.borrow() {
        conn.as_mut().graceful_shutdown();
        let _ = tokio::time::timeout(grace_period, conn.as_mut()).await;
        return;
    }
    tokio::select! {
        res = conn.as_mut() => { let _ = res; }
        _ = shutdown_rx.changed() => {
            conn.as_mut().graceful_shutdown();
            let _ = tokio::time::timeout(grace_period, conn.as_mut()).await;
        }
    }
}

async fn drain_conn_tasks(conn_tasks: Vec<JoinHandle<()>>, grace_period: Duration) {
    let deadline = Instant::now() + grace_period;
    for mut task in conn_tasks {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            task.abort();
            continue;
        }
        if tokio::time::timeout(rem, &mut task).await.is_err() {
            task.abort();
        }
    }
}

fn spawn_http_server(
    listener: TcpListener,
    tls: ReloadableServerTls,
    ctx: IngressContext,
    grace_period: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut conn_tasks: Vec<JoinHandle<()>> = Vec::new();
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { continue };
                    let _ = stream.set_nodelay(true);
                    let conn_ctx = ctx.clone();
                    let acceptor = tls.load();
                    let conn_shutdown = shutdown_rx.clone();
                    let handle = tokio::spawn(async move {
                        let svc = service_fn(move |req| {
                            handle_http_otlp(req, conn_ctx.clone())
                        });
                        if let Some(acc) = acceptor {
                            match tokio::time::timeout(Duration::from_secs(5), acc.accept(stream))
                                .await
                            {
                                Ok(Ok(tls_stream)) => {
                                    serve_auto_graceful(
                                        TokioIo::new(tls_stream),
                                        svc,
                                        conn_shutdown,
                                        grace_period,
                                    )
                                    .await;
                                }
                                Ok(Err(err)) => {
                                    TLS_HANDSHAKE_LOG.emit(
                                        LogLevel::Warn,
                                        "tls_handshake_failed",
                                        &[("listener", "http"), ("error", &err.to_string())],
                                    );
                                }
                                Err(_) => {
                                    TLS_HANDSHAKE_LOG.emit(
                                        LogLevel::Warn,
                                        "tls_handshake_failed",
                                        &[("listener", "http"), ("error", "timeout")],
                                    );
                                }
                            }
                        } else {
                            serve_auto_graceful(
                                TokioIo::new(stream),
                                svc,
                                conn_shutdown,
                                grace_period,
                            )
                            .await;
                        }
                    });
                    conn_tasks.retain(|h| !h.is_finished());
                    conn_tasks.push(handle);
                }
            }
        }
        drain_conn_tasks(conn_tasks, grace_period).await;
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DispatchOutcome {
    Accepted,
    InvalidMetrics,
    Backpressure(&'static str),
}

#[allow(clippy::too_many_lines)]
async fn dispatch_otlp_payload(
    kind: ExportKind,
    payload: Bytes,
    is_forwarded: bool,
    ctx: &IngressContext,
) -> DispatchOutcome {
    match kind {
        ExportKind::Traces => {
            let local_bytes = if ctx.peer_mesh.is_enabled() {
                match ctx.peer_mesh.route_trace_batch(payload, is_forwarded).await {
                    RouteDecision::AllLocal(b) => Some(b),
                    RouteDecision::Split { local_payload } => local_payload,
                }
            } else {
                Some(payload)
            };

            let Some(bytes) = local_bytes else {
                ctx.metrics
                    .requests_accepted
                    .fetch_add(1, Ordering::Relaxed);
                return DispatchOutcome::Accepted;
            };

            if ctx.capture.is_active() {
                ctx.capture.tap_otlp_traces(&bytes);
            }
            if ctx.ingest_tx.try_send(bytes) {
                ctx.metrics
                    .requests_accepted
                    .fetch_add(1, Ordering::Relaxed);
                DispatchOutcome::Accepted
            } else {
                ctx.metrics
                    .requests_rejected_backpressure
                    .fetch_add(1, Ordering::Relaxed);
                DispatchOutcome::Backpressure("ingest_queue_saturated")
            }
        }
        ExportKind::Metrics => dispatch_metrics_with_cold(
            payload,
            ctx.cold_tap.as_ref(),
            &ctx.transform_rx,
            &ctx.cardinality,
            &ctx.exporter,
            &ctx.metrics,
        ),
        ExportKind::Logs | ExportKind::EncodedLogs => {
            if !ctx.capture.is_active() {
                let dstate = Arc::clone(&*ctx.direct.state_rx.borrow());
                if dstate.is_active() {
                    return if dispatch_otlp_logs_direct(&payload, &dstate, &ctx.direct).await {
                        DispatchOutcome::Accepted
                    } else {
                        DispatchOutcome::Backpressure("log_ingest_queue_saturated")
                    };
                }
            }
            if ctx.capture.is_active() {
                ctx.capture.tap_otlp_logs(&payload);
            }
            if ctx.log_ingest_tx.try_send(payload) {
                ctx.metrics
                    .requests_accepted
                    .fetch_add(1, Ordering::Relaxed);
                DispatchOutcome::Accepted
            } else {
                ctx.metrics
                    .requests_rejected_backpressure
                    .fetch_add(1, Ordering::Relaxed);
                DispatchOutcome::Backpressure("log_ingest_queue_saturated")
            }
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn handle_http_otlp(
    req: Request<Incoming>,
    ctx: IngressContext,
) -> Result<Response<Full<Bytes>>, Infallible> {
    if req.method() != Method::POST {
        return Ok(http_text_response(StatusCode::NOT_FOUND, "not found"));
    }
    let kind = match req.uri().path() {
        "/v1/traces" => ExportKind::Traces,
        "/v1/metrics" => ExportKind::Metrics,
        "/v1/logs" => ExportKind::Logs,
        _ => return Ok(http_text_response(StatusCode::NOT_FOUND, "not found")),
    };

    let content_type = req
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let ct_media = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let is_json = ct_media == "application/json";
    if !is_json && ct_media != "application/x-protobuf" {
        ctx.metrics
            .requests_rejected_invalid
            .fetch_add(1, Ordering::Relaxed);
        return Ok(http_text_response(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "expected application/x-protobuf or application/json",
        ));
    }

    let is_forwarded = req.headers().get(FORWARDED_HEADER).is_some();

    let encoding = req
        .headers()
        .get(CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("identity")
        .to_ascii_lowercase();

    let raw_body = match read_bounded_body(req.into_body(), ctx.max_req).await {
        Ok(b) => b,
        Err(BodyReadError::TooLarge) => {
            ctx.metrics
                .requests_rejected_too_large
                .fetch_add(1, Ordering::Relaxed);
            return Ok(http_text_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "request payload exceeds max_request_bytes",
            ));
        }
        Err(BodyReadError::ReadFailed) => {
            ctx.metrics
                .requests_rejected_invalid
                .fetch_add(1, Ordering::Relaxed);
            return Ok(http_text_response(
                StatusCode::BAD_REQUEST,
                "failed to read request body",
            ));
        }
    };

    let decoded = match decode_content(raw_body, &encoding, ctx.max_decomp) {
        Ok(bytes) => bytes,
        Err(DecodeError::BombExceeded) => {
            ctx.metrics
                .requests_rejected_too_large
                .fetch_add(1, Ordering::Relaxed);
            return Ok(http_text_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "decompressed payload exceeds max_decompressed_bytes",
            ));
        }
        Err(DecodeError::UnsupportedEncoding | DecodeError::CorruptCompressedData) => {
            ctx.metrics
                .requests_rejected_invalid
                .fetch_add(1, Ordering::Relaxed);
            return Ok(http_text_response(
                StatusCode::BAD_REQUEST,
                "invalid or unsupported content-encoding",
            ));
        }
    };

    let wire_payload = if is_json {
        let transcoded = match kind {
            ExportKind::Traces => crate::otlp_json::transcode_otlp_json_traces(&decoded),
            ExportKind::Logs | ExportKind::EncodedLogs => {
                crate::otlp_json::transcode_otlp_json_logs(&decoded)
            }
            ExportKind::Metrics => crate::otlp_json::transcode_otlp_json_metrics(&decoded),
        };
        match transcoded {
            Ok(bytes) => bytes,
            Err(msg) => {
                ctx.metrics
                    .requests_rejected_invalid
                    .fetch_add(1, Ordering::Relaxed);
                let mut resp = Response::new(Full::new(Bytes::from(msg)));
                *resp.status_mut() = StatusCode::BAD_REQUEST;
                resp.headers_mut()
                    .insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
                return Ok(resp);
            }
        }
    } else {
        decoded
    };

    match dispatch_otlp_payload(kind, wire_payload, is_forwarded, &ctx).await {
        DispatchOutcome::Accepted => Ok(if is_json {
            http_otlp_json_ok()
        } else {
            http_proto_ok()
        }),
        DispatchOutcome::InvalidMetrics => Ok(http_text_response(
            StatusCode::BAD_REQUEST,
            "invalid OTLP metrics protobuf",
        )),
        DispatchOutcome::Backpressure(msg) => {
            Ok(http_text_response(StatusCode::TOO_MANY_REQUESTS, msg))
        }
    }
}

fn http_otlp_json_ok() -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(Bytes::from_static(b"{\"partialSuccess\":{}}")));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    resp
}

fn http_proto_ok() -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(Bytes::new()));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-protobuf"),
    );
    resp
}

/// Minimal HTTP/2 gRPC response body carrying 5-byte payload frame + `grpc-status` trailer.
#[derive(Debug)]
struct GrpcResponseBody {
    data: Option<Bytes>,
    trailers: Option<HeaderMap>,
}

impl GrpcResponseBody {
    fn ok_empty() -> Self {
        let mut trailers = HeaderMap::new();
        trailers.insert("grpc-status", HeaderValue::from_static("0"));
        Self {
            data: Some(Bytes::from_static(&[0, 0, 0, 0, 0])),
            trailers: Some(trailers),
        }
    }

    fn error(code: &'static str, msg: &'static str) -> Self {
        let mut trailers = HeaderMap::new();
        trailers.insert("grpc-status", HeaderValue::from_static(code));
        trailers.insert("grpc-message", HeaderValue::from_static(msg));
        Self {
            data: None,
            trailers: Some(trailers),
        }
    }
}

impl Body for GrpcResponseBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if let Some(data) = self.data.take() {
            return Poll::Ready(Some(Ok(Frame::data(data))));
        }
        if let Some(trailers) = self.trailers.take() {
            return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
        }
        Poll::Ready(None)
    }
}

fn grpc_response(body: GrpcResponseBody) -> Response<GrpcResponseBody> {
    let mut resp = Response::new(body);
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/grpc"));
    resp
}

fn spawn_grpc_server(
    listener: TcpListener,
    tls: ReloadableServerTls,
    ctx: IngressContext,
    grace_period: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut conn_tasks: Vec<JoinHandle<()>> = Vec::new();
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { continue };
                    let _ = stream.set_nodelay(true);
                    let conn_ctx = ctx.clone();
                    let acceptor = tls.load();
                    let conn_shutdown = shutdown_rx.clone();
                    let handle = tokio::spawn(async move {
                        let svc = service_fn(move |req| {
                            handle_grpc_otlp(req, conn_ctx.clone())
                        });
                        if let Some(acc) = acceptor {
                            match tokio::time::timeout(Duration::from_secs(5), acc.accept(stream))
                                .await
                            {
                                Ok(Ok(tls_stream)) => {
                                    serve_h2_graceful(
                                        TokioIo::new(tls_stream),
                                        svc,
                                        conn_shutdown,
                                        grace_period,
                                    )
                                    .await;
                                }
                                Ok(Err(err)) => {
                                    TLS_HANDSHAKE_LOG.emit(
                                        LogLevel::Warn,
                                        "tls_handshake_failed",
                                        &[("listener", "grpc"), ("error", &err.to_string())],
                                    );
                                }
                                Err(_) => {
                                    TLS_HANDSHAKE_LOG.emit(
                                        LogLevel::Warn,
                                        "tls_handshake_failed",
                                        &[("listener", "grpc"), ("error", "timeout")],
                                    );
                                }
                            }
                        } else {
                            serve_h2_graceful(
                                TokioIo::new(stream),
                                svc,
                                conn_shutdown,
                                grace_period,
                            )
                            .await;
                        }
                    });
                    conn_tasks.retain(|h| !h.is_finished());
                    conn_tasks.push(handle);
                }
            }
        }
        drain_conn_tasks(conn_tasks, grace_period).await;
    })
}

fn decode_grpc_frame(
    raw: &Bytes,
    grpc_encoding: &str,
    ctx: &IngressContext,
) -> Result<Bytes, (&'static str, &'static str)> {
    if raw.len() < 5 {
        ctx.metrics
            .requests_rejected_invalid
            .fetch_add(1, Ordering::Relaxed);
        return Err(("3", "truncated_grpc_frame"));
    }

    let compressed_flag = raw[0];
    let frame_len = u32::from_be_bytes([raw[1], raw[2], raw[3], raw[4]]) as usize;
    if frame_len > ctx.max_req || 5 + frame_len != raw.len() {
        ctx.metrics
            .requests_rejected_invalid
            .fetch_add(1, Ordering::Relaxed);
        return Err(("3", "invalid_grpc_frame_length"));
    }

    match compressed_flag {
        0 => Ok(raw.slice(5..5 + frame_len)),
        1 => match decode_content(raw.slice(5..5 + frame_len), grpc_encoding, ctx.max_decomp) {
            Ok(bytes) => Ok(bytes),
            Err(DecodeError::BombExceeded) => {
                ctx.metrics
                    .requests_rejected_too_large
                    .fetch_add(1, Ordering::Relaxed);
                Err(("8", "decompression_limit_exceeded"))
            }
            Err(_) => {
                ctx.metrics
                    .requests_rejected_invalid
                    .fetch_add(1, Ordering::Relaxed);
                Err(("3", "invalid_grpc_encoding"))
            }
        },
        _ => {
            ctx.metrics
                .requests_rejected_invalid
                .fetch_add(1, Ordering::Relaxed);
            Err(("3", "invalid_grpc_flag"))
        }
    }
}

async fn handle_grpc_otlp(
    req: Request<Incoming>,
    ctx: IngressContext,
) -> Result<Response<GrpcResponseBody>, Infallible> {
    if req.method() != Method::POST {
        return Ok(grpc_response(GrpcResponseBody::error(
            "12",
            "unimplemented",
        )));
    }
    let kind = match req.uri().path() {
        OTLP_GRPC_TRACE_PATH => ExportKind::Traces,
        OTLP_GRPC_METRICS_PATH => ExportKind::Metrics,
        OTLP_GRPC_LOGS_PATH => ExportKind::Logs,
        _ => {
            return Ok(grpc_response(GrpcResponseBody::error(
                "12",
                "unimplemented",
            )));
        }
    };

    let is_forwarded = req.headers().get(FORWARDED_HEADER).is_some();

    let grpc_encoding = req
        .headers()
        .get("grpc-encoding")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("identity")
        .to_ascii_lowercase();

    let raw = match read_bounded_body(req.into_body(), ctx.max_req.saturating_add(5)).await {
        Ok(b) => b,
        Err(BodyReadError::TooLarge) => {
            ctx.metrics
                .requests_rejected_too_large
                .fetch_add(1, Ordering::Relaxed);
            return Ok(grpc_response(GrpcResponseBody::error(
                "8",
                "payload_too_large",
            )));
        }
        Err(BodyReadError::ReadFailed) => {
            ctx.metrics
                .requests_rejected_invalid
                .fetch_add(1, Ordering::Relaxed);
            return Ok(grpc_response(GrpcResponseBody::error("3", "read_error")));
        }
    };

    let payload = match decode_grpc_frame(&raw, &grpc_encoding, &ctx) {
        Ok(p) => p,
        Err((code, msg)) => return Ok(grpc_response(GrpcResponseBody::error(code, msg))),
    };

    match dispatch_otlp_payload(kind, payload, is_forwarded, &ctx).await {
        DispatchOutcome::Accepted => Ok(grpc_response(GrpcResponseBody::ok_empty())),
        DispatchOutcome::InvalidMetrics => Ok(grpc_response(GrpcResponseBody::error(
            "3",
            "invalid_otlp_metrics_protobuf",
        ))),
        DispatchOutcome::Backpressure(msg) => Ok(grpc_response(GrpcResponseBody::error("8", msg))),
    }
}

#[derive(Clone)]
struct AdminState {
    metrics: Arc<RuntimeMetrics>,
    exporter_metrics: Arc<ExporterMetrics>,
    cold_metrics: Arc<ColdTapMetrics>,
    cardinality: Arc<CardinalityFirewall>,
    cluster_metrics: Arc<ClusterMetrics>,
    source_metrics: Arc<SourceMetrics>,
    search_metrics: Arc<crate::search::SearchMetrics>,
    search_config: crate::config::SearchConfig,
    search_cache: Option<Arc<crate::search_cache::DiskRangeCache>>,
    io_uring_metrics: Arc<crate::io_uring_transport::IoUringMetrics>,
    io_uring_backend: crate::io_uring_transport::TransportBackend,
    destinations_rx: watch::Receiver<Arc<DestinationRouter>>,
    transform_rx: watch::Receiver<Arc<LiveTransformSnapshot>>,
    reloader: Arc<ConfigReloader>,
    capture: Arc<LiveCaptureHub>,
    saved_queries: Arc<crate::control::api::SavedQueryStore>,
    cold_alerts: Arc<crate::control::cold_alerts::ColdAlertStore>,
    ui_enabled: bool,
    admin_token: Option<Arc<str>>,
}

fn spawn_admin_server(
    listener: TcpListener,
    state: AdminState,
    grace_period: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut conn_tasks: Vec<JoinHandle<()>> = Vec::new();
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { continue };
                    let st = state.clone();
                    let conn_shutdown = shutdown_rx.clone();
                    let handle = tokio::spawn(async move {
                        let svc = service_fn(move |req| {
                            let st = st.clone();
                            async move {
                                Ok::<_, Infallible>(Box::pin(handle_admin(req, &st)).await)
                            }
                        });
                        serve_auto_graceful(
                            TokioIo::new(stream),
                            svc,
                            conn_shutdown,
                            grace_period,
                        )
                        .await;
                    });
                    conn_tasks.retain(|h| !h.is_finished());
                    conn_tasks.push(handle);
                }
            }
        }
        drain_conn_tasks(conn_tasks, grace_period).await;
    })
}

const MAX_RELOAD_BODY_BYTES: usize = 1024 * 1024;

#[inline]
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn is_bearer_authorized(headers: &HeaderMap, expected_token: &str) -> bool {
    let Some(raw) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Some(provided) = raw.strip_prefix("Bearer ") else {
        return false;
    };
    constant_time_eq(provided.as_bytes(), expected_token.as_bytes())
}

fn admin_text(status: StatusCode, body: &'static str) -> Response<ControlBody> {
    let mut resp = Response::new(ControlBody::static_bytes(body.as_bytes()));
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    resp
}

fn admin_owned_text(status: StatusCode, body: String) -> Response<ControlBody> {
    let mut resp = Response::new(ControlBody::full(Bytes::from(body)));
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    resp
}

fn check_admin_auth(req: &Request<Incoming>, state: &AdminState) -> Option<Response<ControlBody>> {
    if let Some(ref expected) = state.admin_token
        && !is_bearer_authorized(req.headers(), expected)
    {
        let mut resp = admin_text(StatusCode::UNAUTHORIZED, "unauthorized\n");
        resp.headers_mut()
            .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        return Some(resp);
    }
    None
}

fn render_standalone_overview_json(state: &AdminState) -> String {
    let snap = Arc::clone(&state.transform_rx.borrow());
    let logs_in = state.metrics.logs_ingested.load(Ordering::Relaxed);
    let spans_in = state.metrics.spans_ingested.load(Ordering::Relaxed);
    let logs_folded = state.metrics.logs_folded_suppressed.load(Ordering::Relaxed);
    let traces_dropped = state.metrics.traces_dropped_healthy.load(Ordering::Relaxed);
    let pii_redactions = snap.pii.metrics().redactions_total.load(Ordering::Relaxed);
    let (mut dest_sent, mut dest_fail, mut dest_dlq) = (0u64, 0u64, 0u64);
    let dest_router = Arc::clone(&*state.destinations_rx.borrow());
    for (_, _, m) in &dest_router.metrics().per_dest {
        dest_sent = dest_sent.saturating_add(m.events_sent.load(Ordering::Relaxed));
        dest_fail = dest_fail.saturating_add(m.failures.load(Ordering::Relaxed));
        dest_dlq = dest_dlq.saturating_add(m.dlq_written.load(Ordering::Relaxed));
    }
    let cut = VolumeCut::of(&WorkerHeartbeat {
        logs_ingested: logs_in,
        spans_ingested: spans_in,
        logs_folded,
        logs_summaries: state.metrics.logs_summaries_emitted.load(Ordering::Relaxed),
        rules_dropped: snap
            .pipelines
            .metrics()
            .events_dropped
            .load(Ordering::Relaxed),
        traces_dropped,
        ..Default::default()
    });
    format!(
        "{{\"mode\":\"standalone\",\"version\":\"{}\",\"workers_total\":1,\"workers_healthy\":1,\"workers_stale\":0,\"groups_total\":0,\"active_alerts\":0,\"logs_ingested\":{},\"spans_ingested\":{},\"logs_folded\":{},\"traces_dropped\":{},\"pii_redactions\":{},\"dest_events_sent\":{},\"dest_failures\":{},\"dest_dlq_written\":{},\"events_received\":{},\"events_removed\":{},\"hot_reduction_pct\":{:.2}}}",
        crate::VERSION,
        logs_in,
        spans_in,
        logs_folded,
        traces_dropped,
        pii_redactions,
        dest_sent,
        dest_fail,
        dest_dlq,
        cut.received,
        cut.removed,
        cut.percent()
    )
}

fn render_standalone_destinations_json(state: &AdminState) -> String {
    let mut out = String::from("{\"destinations\":[");
    let dest_router = Arc::clone(&*state.destinations_rx.borrow());
    let metrics = dest_router.metrics();
    for (i, (name, kind, m)) in metrics.per_dest.iter().enumerate() {
        let meta = metrics.meta_for(i);
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"worker_id\":\"local\",\"admin_url\":\"\",\"name\":");
        push_json_str(&mut out, name);
        out.push_str(",\"kind\":");
        push_json_str(&mut out, kind.as_str());
        out.push_str(",\"endpoint\":");
        push_json_str(&mut out, &meta.endpoint);
        out.push_str(",\"resource\":");
        push_json_str(&mut out, &meta.resource);
        out.push_str(",\"compression\":");
        push_json_str(&mut out, &meta.compression);
        out.push_str(",\"dlq_uri\":");
        push_json_str(&mut out, &meta.dlq_uri);
        let _ = write!(
            out,
            ",\"events_sent\":{},\"batches_sent\":{},\"bytes_sent\":{},\"failures\":{},\"dlq_written\":{},\"dlq_replayed\":{},\"failovers\":{}}}",
            m.events_sent.load(Ordering::Relaxed),
            m.batches_sent.load(Ordering::Relaxed),
            m.bytes_sent.load(Ordering::Relaxed),
            m.failures.load(Ordering::Relaxed),
            m.dlq_written.load(Ordering::Relaxed),
            m.dlq_replayed.load(Ordering::Relaxed),
            m.failovers.load(Ordering::Relaxed)
        );
    }
    out.push_str("]}");
    out
}

#[allow(clippy::too_many_lines)]
async fn handle_admin(req: Request<Incoming>, state: &AdminState) -> Response<ControlBody> {
    let path = req.uri().path().to_owned();
    let query = req.uri().query().map(str::to_owned);
    if path == "/-/reload" {
        if req.method() != Method::POST {
            return admin_text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        }
        if let Some(unauth) = check_admin_auth(&req, state) {
            return unauth;
        }
        let body = match read_bounded_body(req.into_body(), MAX_RELOAD_BODY_BYTES).await {
            Ok(b) => b,
            Err(BodyReadError::TooLarge) => {
                return admin_text(StatusCode::PAYLOAD_TOO_LARGE, "reload body too large");
            }
            Err(BodyReadError::ReadFailed) => {
                return admin_text(StatusCode::BAD_REQUEST, "failed to read reload body");
            }
        };
        let res = if body.iter().all(u8::is_ascii_whitespace) {
            state.reloader.reload_from_file()
        } else if let Ok(raw) = std::str::from_utf8(&body) {
            state.reloader.reload_from_toml(raw)
        } else {
            state
                .metrics
                .config_reload_failures
                .fetch_add(1, Ordering::Relaxed);
            Err("reload body must be valid UTF-8 TOML".to_owned())
        };
        return match res {
            Ok(()) => admin_text(StatusCode::OK, "reloaded\n"),
            Err(msg) => admin_owned_text(StatusCode::BAD_REQUEST, format!("{msg}\n")),
        };
    }

    if path == "/-/dlq/replay" || path == "/api/v1/dlq/replay" {
        return handle_admin_dlq_replay(req, state).await;
    }
    if path == "/-/replay" || path == "/api/v1/replay" {
        return Box::pin(handle_admin_cold_replay(req, state)).await;
    }
    if path == "/-/search" || path == "/api/v1/search" {
        if req.method() != Method::POST {
            return admin_text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        }
        if let Some(unauth) = check_admin_auth(&req, state) {
            return unauth;
        }
        let Ok(body) = read_bounded_body(req.into_body(), MAX_RELOAD_BODY_BYTES).await else {
            return json_resp(
                StatusCode::BAD_REQUEST,
                json_error("search body invalid or too large"),
            );
        };
        let Ok(raw) = std::str::from_utf8(&body) else {
            return json_resp(
                StatusCode::BAD_REQUEST,
                json_error("search body must be UTF-8"),
            );
        };
        let parsed = match crate::search::parse_search_request(raw) {
            Ok(r) => r,
            Err(msg) => {
                state.search_metrics.record_error();
                return json_resp(StatusCode::BAD_REQUEST, json_error(&msg));
            }
        };
        return match crate::search::execute_search_with_config_and_cache(
            &parsed,
            &state.search_config,
            state.search_cache.clone(),
            Some(&state.search_metrics),
        )
        .await
        {
            Ok(rep) => json_resp(StatusCode::OK, rep.to_json()),
            Err(msg) => json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
        };
    }
    if path == "/api/v1/search/saved" {
        if let Some(unauth) = check_admin_auth(&req, state) {
            return unauth;
        }
        return match *req.method() {
            Method::GET => json_resp(StatusCode::OK, state.saved_queries.list_json()),
            Method::POST => {
                let Ok(body) = read_bounded_body(req.into_body(), MAX_RELOAD_BODY_BYTES).await
                else {
                    return json_resp(
                        StatusCode::BAD_REQUEST,
                        json_error("saved query body invalid or too large"),
                    );
                };
                let Ok(raw) = std::str::from_utf8(&body) else {
                    return json_resp(
                        StatusCode::BAD_REQUEST,
                        json_error("saved query body must be UTF-8"),
                    );
                };
                match state.saved_queries.upsert_from_json(raw) {
                    Ok((_saved, json)) => json_resp(StatusCode::CREATED, json),
                    Err(msg) => json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
                }
            }
            Method::DELETE => {
                let id = crate::control::api::extract_query_param(query.as_deref(), "id")
                    .unwrap_or_default();
                match state.saved_queries.delete_by_id(&id) {
                    Ok(json) => json_resp(StatusCode::OK, json),
                    Err(msg) if msg.contains("not found") => {
                        json_resp(StatusCode::NOT_FOUND, json_error(&msg))
                    }
                    Err(msg) => json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
                }
            }
            _ => admin_text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed"),
        };
    }
    if path == "/api/v1/search/alerts" {
        if let Some(unauth) = check_admin_auth(&req, state) {
            return unauth;
        }
        return match *req.method() {
            Method::GET => json_resp(StatusCode::OK, state.cold_alerts.list_json()),
            Method::POST => {
                let Ok(body) = read_bounded_body(req.into_body(), MAX_RELOAD_BODY_BYTES).await
                else {
                    return json_resp(
                        StatusCode::BAD_REQUEST,
                        json_error("cold alert body invalid or too large"),
                    );
                };
                let Ok(raw) = std::str::from_utf8(&body) else {
                    return json_resp(
                        StatusCode::BAD_REQUEST,
                        json_error("cold alert body must be UTF-8"),
                    );
                };
                match state.cold_alerts.upsert_from_json(raw) {
                    Ok((_rule, json)) => json_resp(StatusCode::CREATED, json),
                    Err(msg) => json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
                }
            }
            Method::DELETE => {
                let id = crate::control::api::extract_query_param(query.as_deref(), "id")
                    .unwrap_or_default();
                match state.cold_alerts.delete_by_id(&id) {
                    Ok(json) => json_resp(StatusCode::OK, json),
                    Err(msg) if msg.contains("not found") => {
                        json_resp(StatusCode::NOT_FOUND, json_error(&msg))
                    }
                    Err(msg) => json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
                }
            }
            _ => admin_text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed"),
        };
    }
    if path == "/api/v1/search/alerts/evaluate" {
        if req.method() != Method::POST {
            return admin_text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        }
        if let Some(unauth) = check_admin_auth(&req, state) {
            return unauth;
        }
        let id =
            crate::control::api::extract_query_param(query.as_deref(), "id").unwrap_or_default();
        let Some(rule) = state.cold_alerts.get_rule(&id) else {
            return json_resp(
                StatusCode::NOT_FOUND,
                json_error(&format!("cold alert rule '{id}' not found")),
            );
        };
        let eval_ns = crate::sources::unix_now_ns();
        let now_ms = eval_ns / 1_000_000;
        let search_req =
            crate::control::cold_alerts::ColdAlertStore::build_search_request(&rule, eval_ns);
        let report_res = crate::search::execute_search_with_config_and_cache(
            &search_req,
            &state.search_config,
            state.search_cache.clone(),
            Some(&state.search_metrics),
        )
        .await;
        let Ok(client) =
            crate::tls::build_http_client(&crate::config::ClientTlsConfig::default(), false)
        else {
            return json_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                json_error("failed building notification HTTP client"),
            );
        };
        return match state
            .cold_alerts
            .evaluate_rule_with_report(&id, report_res, &client, now_ms, true)
            .await
        {
            Ok(eval) => {
                let alerts_json = state.cold_alerts.list_json();
                let alerts_arr = alerts_json
                    .strip_prefix("{\"alerts\":")
                    .and_then(|s| s.strip_suffix('}'))
                    .unwrap_or("[]");
                json_resp(
                    StatusCode::OK,
                    format!(
                        "{{\"evaluation\":{},\"alerts\":{alerts_arr}}}",
                        eval.to_json()
                    ),
                )
            }
            Err(msg) => json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
        };
    }
    if path == "/api/v1/preview" {
        if req.method() != Method::POST {
            return admin_text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        }
        if let Some(unauth) = check_admin_auth(&req, state) {
            return unauth;
        }
        let Ok(body) = read_bounded_body(req.into_body(), MAX_RELOAD_BODY_BYTES).await else {
            return json_resp(
                StatusCode::BAD_REQUEST,
                json_error("preview body invalid or too large"),
            );
        };
        let Ok(raw) = std::str::from_utf8(&body) else {
            return json_resp(
                StatusCode::BAD_REQUEST,
                json_error("preview body must be UTF-8"),
            );
        };
        let parsed = match parse_preview_request_json(raw) {
            Ok(r) => r,
            Err(msg) => return json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
        };
        return match PreviewEngine::run(&parsed, Some(&state.capture)) {
            Ok(rep) => json_resp(StatusCode::OK, rep.to_json()),
            Err(msg) => json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
        };
    }
    if path == "/-/test" || path == "/api/v1/test" {
        if req.method() != Method::POST {
            return admin_text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        }
        if let Some(unauth) = check_admin_auth(&req, state) {
            return unauth;
        }
        let Ok(body) = read_bounded_body(req.into_body(), MAX_RELOAD_BODY_BYTES).await else {
            return json_resp(
                StatusCode::BAD_REQUEST,
                json_error("test body invalid or too large"),
            );
        };
        let Ok(raw) = std::str::from_utf8(&body) else {
            return json_resp(
                StatusCode::BAD_REQUEST,
                json_error("test body must be UTF-8"),
            );
        };
        let parsed = match crate::pipeline_test::parse_pipeline_test_request_json(raw) {
            Ok(r) => r,
            Err(msg) => return json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
        };
        let active_cfg = state.reloader.current_config();
        return match crate::pipeline_test::run_pipeline_tests_api(&parsed, Some(&active_cfg)) {
            Ok(rep) => json_resp(StatusCode::OK, rep.to_json()),
            Err(msg) => json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
        };
    }
    if path == "/api/v1/connections/test" {
        if req.method() != Method::POST {
            return admin_text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        }
        if let Some(unauth) = check_admin_auth(&req, state) {
            return unauth;
        }
        let Ok(body) = read_bounded_body(req.into_body(), MAX_RELOAD_BODY_BYTES).await else {
            return json_resp(
                StatusCode::BAD_REQUEST,
                json_error("connection test body invalid or too large"),
            );
        };
        return crate::control::api::handle_connection_test_body(&body)
            .await
            .0;
    }
    if path == "/api/v1/collectors/test" {
        if req.method() != Method::POST {
            return admin_text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        }
        if let Some(unauth) = check_admin_auth(&req, state) {
            return unauth;
        }
        let Ok(body) = read_bounded_body(req.into_body(), MAX_RELOAD_BODY_BYTES).await else {
            return json_resp(
                StatusCode::BAD_REQUEST,
                json_error("collector test body invalid or too large"),
            );
        };
        return crate::control::api::handle_collector_test_body(&body)
            .await
            .0;
    }
    if path == "/api/v1/packs/preview" {
        if req.method() != Method::POST {
            return admin_text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        }
        if let Some(unauth) = check_admin_auth(&req, state) {
            return unauth;
        }
        let Ok(body) = read_bounded_body(req.into_body(), MAX_RELOAD_BODY_BYTES).await else {
            return json_resp(
                StatusCode::BAD_REQUEST,
                json_error("pack preview body invalid or too large"),
            );
        };
        return crate::control::api::handle_pack_preview_body(&body);
    }
    if path == "/api/v1/packs/install" {
        if req.method() != Method::POST {
            return admin_text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        }
        if let Some(unauth) = check_admin_auth(&req, state) {
            return unauth;
        }
        let Ok(body) = read_bounded_body(req.into_body(), MAX_RELOAD_BODY_BYTES).await else {
            return json_resp(
                StatusCode::BAD_REQUEST,
                json_error("pack install body invalid or too large"),
            );
        };
        let (pack_id, _, _) = crate::control::api::parse_pack_install_body(&body);
        let Some(pack) = crate::control::packs::find_pack(&pack_id) else {
            return json_resp(
                StatusCode::NOT_FOUND,
                json_error(&format!("unknown pack '{pack_id}'")),
            );
        };
        return match state.reloader.apply_live_snippet(pack.config_toml, true) {
            Ok(()) => {
                let mut out =
                    String::from("{\"installed\":true,\"mode\":\"standalone\",\"pack_id\":");
                push_json_str(&mut out, pack.id);
                let _ = write!(out, ",\"config\":{}}}", state.reloader.active_config_json());
                json_resp(StatusCode::OK, out)
            }
            Err(msg) => json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
        };
    }
    if path == "/api/v1/config/apply" {
        if req.method() != Method::POST {
            return admin_text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        }
        if let Some(unauth) = check_admin_auth(&req, state) {
            return unauth;
        }
        let Ok(body) = read_bounded_body(req.into_body(), MAX_RELOAD_BODY_BYTES).await else {
            return json_resp(
                StatusCode::BAD_REQUEST,
                json_error("config apply body invalid or too large"),
            );
        };
        let mut config_toml = String::new();
        let mut merge_destinations = true;
        if body.first().copied() == Some(b'{') {
            let _ = crate::sources::mini_json::for_each_object_field(&body, |k, v| match k {
                "config_toml" => config_toml = crate::sources::mini_json::value_as_string(v),
                "merge_destinations" => merge_destinations = v != b"false",
                _ => {}
            });
        } else if let Ok(raw) = std::str::from_utf8(&body) {
            raw.clone_into(&mut config_toml);
        }
        return match state
            .reloader
            .apply_live_snippet(&config_toml, merge_destinations)
        {
            Ok(()) => json_resp(
                StatusCode::OK,
                format!(
                    "{{\"applied\":true,\"config\":{}}}",
                    state.reloader.active_config_json()
                ),
            ),
            Err(msg) => json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
        };
    }
    if path == "/api/v1/capture" && req.method() == Method::POST {
        if let Some(unauth) = check_admin_auth(&req, state) {
            return unauth;
        }
        return handle_capture_control(&state.capture, req.into_body()).await;
    }

    let is_head = req.method() == Method::HEAD;
    if req.method() != Method::GET && !is_head {
        return admin_text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }
    if path.starts_with("/api/")
        && let Some(unauth) = check_admin_auth(&req, state)
    {
        return unauth;
    }
    match path.as_str() {
        "/healthz" => admin_text(StatusCode::OK, if is_head { "" } else { "ok\n" }),
        "/readyz" => {
            if state.metrics.ready.load(Ordering::Acquire) {
                admin_text(StatusCode::OK, if is_head { "" } else { "ready\n" })
            } else {
                admin_text(
                    StatusCode::SERVICE_UNAVAILABLE,
                    if is_head { "" } else { "not ready\n" },
                )
            }
        }
        "/metrics" => {
            let mut body = state.metrics.render_prometheus(
                &state.exporter_metrics,
                &state.cold_metrics,
                &state.cardinality,
                &state.cluster_metrics,
            );
            let snap = Arc::clone(&state.transform_rx.borrow());
            snap.pii.metrics().render_prometheus(&mut body);
            snap.lookups.render_prometheus(&mut body);
            snap.pipelines.metrics().render_prometheus(&mut body);
            snap.metric_transforms
                .metrics()
                .render_prometheus(&mut body);
            state.source_metrics.render_prometheus(&mut body);
            state.search_metrics.render_prometheus(&mut body);
            state
                .io_uring_metrics
                .render_prometheus(state.io_uring_backend, &mut body);
            let dest_router = Arc::clone(&*state.destinations_rx.borrow());
            dest_router.metrics().render_prometheus(&mut body);
            let mut resp = Response::new(ControlBody::full(Bytes::from(body)));
            *resp.status_mut() = StatusCode::OK;
            resp.headers_mut().insert(
                CONTENT_TYPE,
                HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
            );
            resp
        }
        "/api/v1/whoami" => json_resp(
            StatusCode::OK,
            format!(
                "{{\"subject\":\"local-admin\",\"role\":\"admin\",\"auth_method\":\"standalone\",\"groups\":[\"*\"],\"mode\":\"standalone\",\"saml_enabled\":false,\"mtls_enabled\":false,\"jwt_enabled\":false,\"crypto_provider\":\"{}\"}}",
                crate::tls::crypto_provider_name()
            ),
        ),
        "/api/v1/config" => json_resp(StatusCode::OK, state.reloader.active_config_json()),
        "/api/v1/packs" => json_resp(StatusCode::OK, crate::control::packs::packs_catalog_json()),
        "/api/v1/overview" => json_resp(StatusCode::OK, render_standalone_overview_json(state)),
        "/api/v1/destinations" => {
            json_resp(StatusCode::OK, render_standalone_destinations_json(state))
        }
        "/api/v1/capture" => handle_capture_snapshot(&state.capture, query.as_deref()),
        "/api/v1/capture/stream" => {
            handle_capture_sse(Arc::clone(&state.capture), query.as_deref())
        }
        _ => {
            if state.ui_enabled
                && !path.starts_with("/api/")
                && let Some((ct, bytes)) = ui_assets::serve_ui_asset(&path)
            {
                return static_asset_resp(
                    ct,
                    if is_head { &[] } else { bytes },
                    path.starts_with("/assets/"),
                );
            }
            admin_text(StatusCode::NOT_FOUND, "not found\n")
        }
    }
}

async fn handle_admin_dlq_replay(
    req: Request<Incoming>,
    state: &AdminState,
) -> Response<ControlBody> {
    if req.method() != Method::POST {
        return admin_text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }
    if let Some(unauth) = check_admin_auth(&req, state) {
        return unauth;
    }
    let dest_filter = req.uri().query().and_then(|q| {
        q.split('&')
            .find_map(|pair| pair.strip_prefix("dest="))
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
    });
    let dest_router = Arc::clone(&*state.destinations_rx.borrow());
    let summary = dest_router.replay_dlq(dest_filter.as_deref()).await;
    json_resp(StatusCode::OK, format!("{}\n", summary.to_json()))
}

async fn handle_admin_cold_replay(
    req: Request<Incoming>,
    state: &AdminState,
) -> Response<ControlBody> {
    if req.method() != Method::POST {
        return admin_text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }
    if let Some(unauth) = check_admin_auth(&req, state) {
        return unauth;
    }
    let body = match read_bounded_body(req.into_body(), MAX_RELOAD_BODY_BYTES).await {
        Ok(b) => b,
        Err(BodyReadError::TooLarge) => {
            return admin_text(StatusCode::PAYLOAD_TOO_LARGE, "replay body too large");
        }
        Err(BodyReadError::ReadFailed) => {
            return admin_text(StatusCode::BAD_REQUEST, "failed to read replay body");
        }
    };
    let Ok(raw) = std::str::from_utf8(&body) else {
        return admin_text(StatusCode::BAD_REQUEST, "replay body must be UTF-8");
    };
    let parsed = match crate::replay::parse_replay_request(raw) {
        Ok(r) => r,
        Err(msg) => return admin_owned_text(StatusCode::BAD_REQUEST, format!("{msg}\n")),
    };
    match crate::replay::execute_replay(&parsed).await {
        Ok(report) => json_resp(StatusCode::OK, format!("{}\n", report.to_json())),
        Err(msg) => admin_owned_text(StatusCode::BAD_REQUEST, format!("{msg}\n")),
    }
}

fn http_text_response(status: StatusCode, body: &'static str) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(Bytes::from_static(body.as_bytes())));
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    resp
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyReadError {
    TooLarge,
    ReadFailed,
}

async fn read_bounded_body(mut body: Incoming, max_bytes: usize) -> Result<Bytes, BodyReadError> {
    let mut buf = BytesMut::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|_| BodyReadError::ReadFailed)?;
        if let Some(chunk) = frame.data_ref() {
            if buf.len().saturating_add(chunk.len()) > max_bytes {
                return Err(BodyReadError::TooLarge);
            }
            buf.put_slice(chunk);
        }
    }
    Ok(buf.freeze())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DecodeError {
    BombExceeded,
    UnsupportedEncoding,
    CorruptCompressedData,
}

thread_local! {
    static ZSTD_DECODER: RefCell<Option<RawZstdDecoder<'static>>> = const { RefCell::new(None) };
}

fn decode_content(
    raw: Bytes,
    encoding: &str,
    max_decompressed: usize,
) -> Result<Bytes, DecodeError> {
    match encoding {
        "" | "identity" => {
            if raw.len() > max_decompressed {
                return Err(DecodeError::BombExceeded);
            }
            Ok(raw)
        }
        "gzip" => decode_gzip_bounded(raw.as_ref(), max_decompressed),
        "zstd" => decode_zstd_bounded(raw.as_ref(), max_decompressed),
        _ => Err(DecodeError::UnsupportedEncoding),
    }
}

fn decode_gzip_bounded(raw: &[u8], max_decompressed: usize) -> Result<Bytes, DecodeError> {
    // Pre-size from the RFC 1952 ISIZE trailer, clamped against forged untrusted headers.
    let cap_ceiling = max_decompressed.min(raw.len().saturating_mul(32).max(65_536));
    let hint = if raw.len() >= 18 {
        let n = raw.len();
        let isize_val =
            u32::from_le_bytes([raw[n - 4], raw[n - 3], raw[n - 2], raw[n - 1]]) as usize;
        isize_val.clamp(raw.len().min(cap_ceiling), cap_ceiling)
    } else {
        raw.len().min(cap_ceiling)
    };
    let limit = (max_decompressed as u64).saturating_add(1);
    let mut out = Vec::with_capacity(hint);
    let mut limited = MultiGzDecoder::new(raw).take(limit);
    limited
        .read_to_end(&mut out)
        .map_err(|_| DecodeError::CorruptCompressedData)?;
    if out.len() > max_decompressed {
        return Err(DecodeError::BombExceeded);
    }
    Ok(Bytes::from(out))
}

fn decode_zstd_bounded(raw: &[u8], max_decompressed: usize) -> Result<Bytes, DecodeError> {
    if raw.is_empty() {
        return Ok(Bytes::new());
    }
    let known_bound = zstd::bulk::Decompressor::upper_bound(raw);
    if let Some(exact) = known_bound
        && exact > max_decompressed
    {
        return Err(DecodeError::BombExceeded);
    }
    let cap_ceiling = max_decompressed.min(raw.len().saturating_mul(32).max(65_536));
    let initial_cap = known_bound.map_or_else(
        || {
            raw.len()
                .saturating_mul(4)
                .min(cap_ceiling)
                .max(4096.min(cap_ceiling))
        },
        |b| b.min(cap_ceiling),
    );
    let hard_limit = max_decompressed.saturating_add(1);

    ZSTD_DECODER.with(|cell| {
        let mut guard = cell.borrow_mut();
        let dec = if let Some(existing) = guard.as_mut() {
            existing
                .reinit()
                .map_err(|_| DecodeError::CorruptCompressedData)?;
            existing
        } else {
            let fresh = RawZstdDecoder::new().map_err(|_| DecodeError::CorruptCompressedData)?;
            guard.insert(fresh)
        };

        let mut out = Vec::with_capacity(initial_cap);
        let mut in_buf = InBuffer::around(raw);
        let mut remaining = 1usize;

        while in_buf.pos() < raw.len() || remaining > 0 {
            if out.len() == out.capacity() {
                if out.len() >= hard_limit {
                    return Err(DecodeError::BombExceeded);
                }
                let grow = out.capacity().max(4096).min(hard_limit - out.len());
                out.reserve_exact(grow);
            }
            let prev_in = in_buf.pos();
            let prev_out = out.len();
            let mut out_buf = OutBuffer::around_pos(&mut out, prev_out);
            remaining = dec
                .run(&mut in_buf, &mut out_buf)
                .map_err(|_| DecodeError::CorruptCompressedData)?;
            if out.len() > max_decompressed {
                return Err(DecodeError::BombExceeded);
            }
            if in_buf.pos() == prev_in && out.len() == prev_out {
                if remaining == 0 && in_buf.pos() == raw.len() {
                    break;
                }
                return Err(DecodeError::CorruptCompressedData);
            }
        }
        Ok(Bytes::from(out))
    })
}

#[inline]
fn monotonic_ns(origin: Instant) -> u64 {
    u64::try_from(origin.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

#[inline]
fn unix_now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;

    #[test]
    fn decode_content_handles_identity_gzip_zstd_and_blocks_decompression_bombs() {
        let payload = vec![b'A'; 4096];

        // Identity
        assert_eq!(
            decode_content(Bytes::from(payload.clone()), "identity", 8192)
                .unwrap()
                .as_ref(),
            payload.as_slice()
        );
        assert_eq!(
            decode_content(Bytes::from(payload.clone()), "identity", 100),
            Err(DecodeError::BombExceeded)
        );

        // Gzip valid & bomb limit
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        gz.write_all(&payload).unwrap();
        let gz_bytes = Bytes::from(gz.finish().unwrap());
        assert_eq!(
            decode_content(gz_bytes.clone(), "gzip", 8192)
                .unwrap()
                .as_ref(),
            payload.as_slice()
        );
        assert_eq!(
            decode_content(gz_bytes, "gzip", 512),
            Err(DecodeError::BombExceeded)
        );
        assert_eq!(
            decode_content(Bytes::from_static(b"not-gzip"), "gzip", 8192),
            Err(DecodeError::CorruptCompressedData)
        );

        // Zstd valid, empty, exact-boundary, multi-frame, unknown-size streaming, bomb & truncated
        assert_eq!(
            decode_content(Bytes::new(), "zstd", 8192).unwrap().as_ref(),
            b""
        );
        let zstd_bytes = Bytes::from(zstd::stream::encode_all(payload.as_slice(), 1).unwrap());
        assert_eq!(
            decode_content(zstd_bytes.clone(), "zstd", 8192)
                .unwrap()
                .as_ref(),
            payload.as_slice()
        );
        assert_eq!(
            decode_content(zstd_bytes.clone(), "zstd", payload.len())
                .unwrap()
                .as_ref(),
            payload.as_slice()
        );
        assert_eq!(
            decode_content(zstd_bytes.clone(), "zstd", 512),
            Err(DecodeError::BombExceeded)
        );
        // Streaming zstd frame without content-size header (unknown_bound -> tests streaming bomb cap)
        let mut streamed_enc = zstd::stream::write::Encoder::new(Vec::new(), 1).unwrap();
        streamed_enc.write_all(&payload).unwrap();
        let streamed_zstd = Bytes::from(streamed_enc.finish().unwrap());
        assert_eq!(
            decode_content(streamed_zstd.clone(), "zstd", 8192)
                .unwrap()
                .as_ref(),
            payload.as_slice()
        );
        assert_eq!(
            decode_content(streamed_zstd.clone(), "zstd", 512),
            Err(DecodeError::BombExceeded)
        );
        // Concatenated multi-frame zstd
        let mut multi = Vec::from(streamed_zstd.as_ref());
        multi.extend_from_slice(&streamed_zstd);
        assert_eq!(
            decode_content(Bytes::from(multi), "zstd", 16_384)
                .unwrap()
                .len(),
            payload.len() * 2
        );
        // Truncated zstd frame must fail cleanly without poisoning thread-local DCtx
        let truncated = zstd_bytes.slice(..zstd_bytes.len() / 2);
        assert_eq!(
            decode_content(truncated, "zstd", 8192),
            Err(DecodeError::CorruptCompressedData)
        );
        // Subsequent valid decode after error must succeed via reinit()
        assert_eq!(
            decode_content(zstd_bytes, "zstd", 8192).unwrap().as_ref(),
            payload.as_slice()
        );
        assert_eq!(
            decode_content(Bytes::from_static(b"not-zstd"), "zstd", 8192),
            Err(DecodeError::CorruptCompressedData)
        );

        // Unsupported encoding
        assert_eq!(
            decode_content(Bytes::from_static(b"x"), "br", 8192),
            Err(DecodeError::UnsupportedEncoding)
        );
    }

    #[test]
    fn prometheus_metrics_render_contains_all_core_families() {
        let rm = RuntimeMetrics::default();
        let em = ExporterMetrics::default();
        let cm = ColdTapMetrics::default();
        let cf = CardinalityFirewall::new(&crate::config::CardinalityConfig::default());
        let cl = ClusterMetrics::default();
        rm.requests_accepted.store(42, Ordering::Relaxed);
        em.trace_batches_sent.store(7, Ordering::Relaxed);
        cm.spans_written.store(99, Ordering::Relaxed);
        let text = rm.render_prometheus(&em, &cm, &cf, &cl);
        assert!(text.contains("hallow_requests_accepted_total 42"));
        assert!(text.contains("hallow_hot_export_trace_batches_total 7"));
        assert!(text.contains("hallow_cold_tap_spans_written_total 99"));
        assert!(text.contains("hallow_arena_active_traces"));
        assert!(text.contains("hallow_red_spans_recorded_total"));
        assert!(text.contains("hallow_metrics_requests_accepted_total 0"));
        assert!(text.contains("hallow_cardinality_active_breaches 0"));
        assert!(text.contains("hallow_cluster_healthy_peers 0"));
    }

    #[test]
    fn ingest_router_enforces_byte_budget_and_releases_on_drop() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let _guard = rt.enter();
        let (exp_handle, _exp_task) =
            try_spawn_hot_exporter(&crate::config::HotExportConfig::default()).unwrap();
        let (tx, mut rx) = mpsc::channel::<TraceShardBatch>(64);
        let router = TraceIngestRouter {
            shards: vec![tx].into(),
            byte_budget: Arc::new(Semaphore::new(1024)),
            max_ingest_bytes: 1024,
            exporter: exp_handle,
            cold_tap: None,
            transform_rx: watch::channel(
                LiveTransformSnapshot::build(&HallowConfig::default()).unwrap(),
            )
            .1,
            metrics: Arc::new(RuntimeMetrics::with_shards(1)),
        };

        assert!(router.try_send(Bytes::from(vec![1u8; 600])));
        // Second 600-byte batch exceeds 1024B budget -> immediate non-blocking backpressure!
        assert!(!router.try_send(Bytes::from(vec![2u8; 600])));
        // Smaller 400-byte batch still fits within remaining 424B.
        assert!(router.try_send(Bytes::from(vec![3u8; 400])));

        // Dropping received batch immediately returns its 600B permit.
        let first = rx.try_recv().unwrap();
        match &first {
            TraceShardBatch::Raw { payload, .. } => assert_eq!(payload.len(), 600),
            TraceShardBatch::Indexed { .. } => panic!("single shard must use Raw fast path"),
        }
        drop(first);

        assert!(router.try_send(Bytes::from(vec![4u8; 600])));
    }

    #[tokio::test]
    async fn bind_multi_listeners_supports_reuse_port_fallback_and_conflict() {
        let (addr, multi) =
            bind_multi_listeners(SocketAddr::from(([127, 0, 0, 1], 0)), 4, true).unwrap();
        #[cfg(unix)]
        assert_eq!(multi.len(), 4);
        for l in &multi {
            assert_eq!(l.local_addr().unwrap(), addr);
        }
        drop(multi);

        let (single_addr, single) =
            bind_multi_listeners(SocketAddr::from(([127, 0, 0, 1], 0)), 4, false).unwrap();
        assert_eq!(single.len(), 1);
        assert_eq!(single[0].local_addr().unwrap(), single_addr);
        // Non-reuseport socket must block reuseport bind on the same port (EADDRINUSE).
        let conflict = bind_multi_listeners(single_addr, 2, true);
        assert!(conflict.is_err());
    }

    #[test]
    fn merge_sources_partial_overlays_all_eighteen_sections() {
        let raw = r#"
[sources.syslog]
default_service = "s1"
[sources.http]
default_service = "s2"
[sources.statsd]
default_service = "s3"
[sources.fluent]
default_service = "s4"
[sources.splunk_s2s]
default_service = "s5"
[sources.netflow]
default_service = "s6"
[sources.beats]
default_service = "s7"
[sources.kafka]
default_service = "s8"
[sources.kinesis]
default_service = "s9"
[sources.pubsub]
default_service = "s10"
[sources.event_hubs]
default_service = "s11"
[sources.nats]
default_service = "s12"
[sources.metrics_line]
default_service = "s13"
[sources.gelf]
default_service = "s14"
[sources.snmp]
default_service = "s15"
[sources.s3_sqs]
default_service = "s16"
[sources.files]
default_service = "s17"
[[sources.collectors]]
name = "c1"
"#;
        let tbl: toml::Table = toml::from_str(raw).unwrap();
        let parsed = HallowConfig::from_toml_str(raw).unwrap();
        let mut dst = crate::sources::SourcesConfig::default();
        merge_sources_partial(
            &mut dst,
            &parsed.sources,
            tbl["sources"].as_table().unwrap(),
        );
        assert_eq!(dst.syslog.default_service, "s1");
        assert_eq!(dst.nats.default_service, "s12");
        assert_eq!(dst.files.default_service, "s17");
        assert_eq!(dst.collectors.len(), 1);

        // LogIngestRouter: sticky routing, spillover when preferred shard >=50% full, passthrough RR, & backpressure
        let (tx0, mut rx0) = mpsc::channel(2);
        let (tx1, mut rx1) = mpsc::channel(2);
        let router = LogIngestRouter {
            shards: Arc::from([tx0, tx1]),
            per_shard_cap: 2,
            folding_enabled: Arc::new(AtomicBool::new(true)),
            spill_cursor: Arc::new(AtomicU64::new(0)),
            byte_budget: Arc::new(Semaphore::new(1024)),
            max_ingest_bytes: 1024,
            destinations: None,
            cold_tap: None,
        };
        assert!(router.try_send(Bytes::from_static(b"msg1")));
        assert!(router.try_send(Bytes::from_static(b"msg2"))); // triggers spillover!
        assert!(router.try_send(Bytes::from_static(b"msg3")));
        assert!(router.try_send(Bytes::from_static(b"msg4")));
        assert!(!router.try_send(Bytes::from_static(b"msg5"))); // full -> backpressure!
        let _ = rx0.try_recv();
        let _ = rx1.try_recv();
        router.folding_enabled.store(false, Ordering::Relaxed);
        assert!(router.try_send(Bytes::from_static(b"rr1")));
        assert!(router.try_send(Bytes::from_static(b"rr2")));
    }

    #[tokio::test]
    async fn edge_profile_skips_trace_arena_and_passes_traces_through() {
        let received = Arc::new(AtomicU64::new(0));
        let received_srv = Arc::clone(&received);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let collector_addr = listener.local_addr().unwrap();
        let collector_task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let cnt = Arc::clone(&received_srv);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let cnt = Arc::clone(&cnt);
                        async move {
                            let _ = req.into_body().collect().await;
                            cnt.fetch_add(1, Ordering::Relaxed);
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let mut cfg = HallowConfig::default();
        cfg.apply_edge_profile();
        cfg.ingress.grpc_addr = SocketAddr::from(([127, 0, 0, 1], 0));
        cfg.ingress.http_addr = SocketAddr::from(([127, 0, 0, 1], 0));
        cfg.ingress.admin_addr = SocketAddr::from(([127, 0, 0, 1], 0));
        cfg.hot_export.endpoint = format!("http://{collector_addr}/v1/traces");
        cfg.hot_export.protocol = crate::config::ExportProtocol::Http;
        cfg.hot_export.flush_interval =
            crate::config::HumanDuration::from_duration(Duration::from_millis(50));

        let srv = start(cfg).await.unwrap();
        assert!(srv.engine_threads.is_empty());

        // Send a trace over HTTP while arena.enabled == false -> forwarded directly to hot_export!
        let mut span_bytes = Vec::new();
        append_len_field(1, b"", &mut span_bytes);
        let client =
            crate::tls::build_http_client(&crate::config::ClientTlsConfig::default(), false)
                .unwrap();
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{}/v1/traces", srv.http_addr))
            .header(CONTENT_TYPE, "application/x-protobuf")
            .body(Full::new(Bytes::from(span_bytes)))
            .unwrap();
        let resp = client.request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let deadline = Instant::now() + Duration::from_secs(3);
        while received.load(Ordering::Relaxed) == 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(received.load(Ordering::Relaxed) >= 1);
        srv.shutdown().await;
        collector_task.abort();
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn admin_pipeline_test_endpoint_runs_against_live_and_inline_configs() {
        let mut cfg = HallowConfig::default();
        cfg.apply_edge_profile();
        cfg.pii.enabled = true;
        cfg.ingress.grpc_addr = SocketAddr::from(([127, 0, 0, 1], 0));
        cfg.ingress.http_addr = SocketAddr::from(([127, 0, 0, 1], 0));
        cfg.ingress.admin_addr = SocketAddr::from(([127, 0, 0, 1], 0));

        let srv = start(cfg).await.unwrap();
        let client =
            crate::tls::build_http_client(&crate::config::ClientTlsConfig::default(), false)
                .unwrap();

        // GET is rejected with 405 Method Not Allowed
        let get_resp = client
            .request(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("http://{}/api/v1/test", srv.admin_addr))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(get_resp.status(), StatusCode::METHOD_NOT_ALLOWED);

        // POST /api/v1/test without config_toml runs against live running config (pii.enabled = true)
        let suite_body = r#"{"suite_toml":"[[tests]]\nname = \"live_pii\"\n[tests.input]\nservice = \"checkout\"\nbody = \"user=alice@example.com\"\n[tests.expect]\nbody_not_contains = [\"alice@example.com\"]\npii_redactions_min = 1\n"}"#;
        let ok_resp = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://{}/api/v1/test", srv.admin_addr))
                    .body(Full::new(Bytes::from(suite_body)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_resp.status(), StatusCode::OK);
        let ok_text = String::from_utf8(
            ok_resp
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(ok_text.contains("\"all_passed\":true"), "{ok_text}");

        // POST /-/test alias also works and returns 400 on invalid JSON
        let bad_resp = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://{}/-/test", srv.admin_addr))
                    .body(Full::new(Bytes::from("{}")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);

        // Standalone /api/v1/search/saved CRUD smoke check
        let save_resp = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://{}/api/v1/search/saved", srv.admin_addr))
                    .body(Full::new(Bytes::from(
                        r#"{"id":"q1","name":"Top Errors","query":"| stats count() by service","source":"file:///tmp","signal":"logs","distributed":false}"#,
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(save_resp.status(), StatusCode::CREATED);
        let list_resp = client
            .request(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("http://{}/api/v1/search/saved", srv.admin_addr))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(list_resp.status(), StatusCode::OK);
        let del_resp = client
            .request(
                Request::builder()
                    .method(Method::DELETE)
                    .uri(format!(
                        "http://{}/api/v1/search/saved?id=q1",
                        srv.admin_addr
                    ))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del_resp.status(), StatusCode::OK);

        // Standalone /api/v1/search/alerts CRUD + evaluate smoke check
        let empty_alert_dir = std::env::temp_dir().join(format!(
            "hallow-srv-alert-{}-{}",
            std::process::id(),
            crate::sources::unix_now_ns()
        ));
        std::fs::create_dir_all(&empty_alert_dir).unwrap();
        let alert_create_body = format!(
            "{{\"id\":\"a1\",\"name\":\"Standalone Error Alert\",\"source\":\"file://{}\",\"signal\":\"logs\",\"query\":\"| stats count() by service\",\"lookback_secs\":300,\"interval_secs\":60,\"condition_op\":\"gt\",\"threshold\":1000,\"notify_kind\":\"webhook\",\"notify_url\":\"http://127.0.0.1:9/noop\",\"enabled\":true}}",
            empty_alert_dir.display()
        );
        let alert_create = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://{}/api/v1/search/alerts", srv.admin_addr))
                    .body(Full::new(Bytes::from(alert_create_body)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(alert_create.status(), StatusCode::CREATED);
        let alert_list = client
            .request(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("http://{}/api/v1/search/alerts", srv.admin_addr))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(alert_list.status(), StatusCode::OK);
        let alert_eval = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "http://{}/api/v1/search/alerts/evaluate?id=a1",
                        srv.admin_addr
                    ))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(alert_eval.status(), StatusCode::OK);
        let alert_eval_miss = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "http://{}/api/v1/search/alerts/evaluate?id=nope",
                        srv.admin_addr
                    ))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(alert_eval_miss.status(), StatusCode::NOT_FOUND);
        let alert_del = client
            .request(
                Request::builder()
                    .method(Method::DELETE)
                    .uri(format!(
                        "http://{}/api/v1/search/alerts?id=a1",
                        srv.admin_addr
                    ))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(alert_del.status(), StatusCode::OK);
        let _ = std::fs::remove_dir_all(&empty_alert_dir);

        srv.shutdown().await;
    }

    #[test]
    fn a_log_worker_sends_split_logs_in_parts() {
        let mut cfg = HallowConfig::default();
        cfg.logs.enabled = false;
        cfg.pipelines = toml::from_str(
            r#"enabled = true
            routes = [{ name = "r", filter = "true", pipeline = "p" }]
            pipelines = [{ name = "p", steps = [{ type = "unwind", field = "body", target = "n" }] }]"#,
        )
        .unwrap();
        let mut enc = crate::sources::OtlpLogBatchEncoder::new("test");
        let body = format!(r#"[{}"{}"]"#, "1,".repeat(39), "x".repeat(1024 * 1024));
        for _ in 0..4 {
            enc.push_record(b"s", 1, 9, b"INFO", body.as_bytes(), &[]);
        }
        let batch = LogShardBatch {
            payload: enc.finish().unwrap().0,
            _permit: Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
        };
        let mut tx_ctx = LogShardTransformCtx::new(LiveTransformSnapshot::build(&cfg).unwrap());
        let folder = Mutex::new(DrainLogFolder::new(&cfg.logs));
        let mut framer = LogBatchFramer::new(512);
        let metrics = RuntimeMetrics::with_shards(1);
        let (mut next, mut parts) = (Some(0), Vec::new());
        while let Some(done) = next {
            let mut out = Vec::new();
            next = process_log_shard_batch(
                &batch,
                done,
                1,
                &folder,
                &mut framer,
                &mut tx_ctx,
                &mut out,
                &metrics,
            );
            out.extend(framer.take_batch());
            parts.push(out.iter().map(|(_, logs)| logs).sum::<usize>());
        }
        assert_eq!(parts, [80, 80, 0]);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn process_log_shard_batch_preserves_and_redacts_incoming_otlp_attributes() {
        let mut enc = crate::sources::OtlpLogBatchEncoder::new("k8s-cri");
        enc.push_record(
            b"checkout-api",
            1_700_000_000_000_000_000,
            17,
            b"ERROR",
            b"order failed for alice@example.com",
            &[
                (b"k8s.pod.name", b"checkout-pod-0"),
                (b"k8s.namespace.name", b"prod"),
                (b"customer.email", b"bob@example.com"),
            ],
        );
        let (payload, _) = enc.finish().unwrap();

        // Also exercise scalar Bool/Int/Float OTLP attributes directly in load_otlp_log_attrs_into_tape
        let mut scalar_rec = Vec::new();
        let mut tmp_any = Vec::new();
        let mut tmp_kv = Vec::new();
        let empty_tape = EventTape::default();
        append_otlp_attr_kv(
            6,
            b"flag",
            FieldValue::Bool(true),
            &empty_tape,
            &mut tmp_any,
            &mut tmp_kv,
            &mut scalar_rec,
        );
        append_otlp_attr_kv(
            6,
            b"code",
            FieldValue::Int(503),
            &empty_tape,
            &mut tmp_any,
            &mut tmp_kv,
            &mut scalar_rec,
        );
        append_otlp_attr_kv(
            6,
            b"ratio",
            FieldValue::Float(0.75),
            &empty_tape,
            &mut tmp_any,
            &mut tmp_kv,
            &mut scalar_rec,
        );
        let mut scalar_tape = EventTape::default();
        let s_idx = scalar_tape.push_event(EventKind::Log, 1, 9, b"svc", b"hi");
        load_otlp_log_attrs_into_tape(&scalar_rec, &mut scalar_tape, s_idx, None);
        assert_eq!(
            scalar_tape.get_field(s_idx, b"flag"),
            Some(FieldValue::Bool(true))
        );
        assert_eq!(
            scalar_tape.get_field(s_idx, b"code"),
            Some(FieldValue::Int(503))
        );
        assert_eq!(
            scalar_tape.get_field(s_idx, b"ratio"),
            Some(FieldValue::Float(0.75))
        );

        let mut cfg = HallowConfig::default();
        cfg.pii.enabled = true;
        cfg.logs.enabled = false;
        let pii = Arc::new(crate::pii::PiiFirewall::compile(&cfg.pii).unwrap());
        let lookups = Arc::new(crate::lookup::LookupRegistry::default());
        let pipelines = Arc::new(crate::pipeline::PipelineEngine::compile(&cfg.pipelines).unwrap());
        let metric_transforms = Arc::new(
            crate::metric_transforms::MetricTransformEngine::compile(&cfg.metric_transforms)
                .unwrap(),
        );
        let snap = Arc::new(LiveTransformSnapshot {
            pii,
            lookups,
            pipelines,
            metric_transforms,
        });
        let mut tx_ctx = LogShardTransformCtx::new(snap);
        let folder = Mutex::new(DrainLogFolder::new(&cfg.logs));
        let mut framer = LogBatchFramer::new(1024);
        let mut out = Vec::new();
        let metrics = RuntimeMetrics::with_shards(1);
        let sem = Arc::new(Semaphore::new(1024));
        let permit = sem.try_acquire_owned().unwrap();

        process_log_shard_batch(
            &LogShardBatch {
                payload,
                _permit: permit,
            },
            0,
            1_700_000_000_000_000_000,
            &folder,
            &mut framer,
            &mut tx_ctx,
            &mut out,
            &metrics,
        );
        if let Some(rem) = framer.take_batch() {
            out.push(rem);
        }
        assert_eq!(out.len(), 1);
        let wire_out = &out[0].0;
        let mut found_pod = false;
        let mut found_ns = false;
        let mut saw_raw_email = false;
        let mut saw_redacted = false;
        scan_export_logs_request(wire_out, |log| {
            let mut verify_tape = EventTape::default();
            let vi = verify_tape.push_event(EventKind::Log, 0, 0, b"", log.body);
            load_otlp_log_attrs_into_tape(log.raw_log_record, &mut verify_tape, vi, None);
            for (k, v) in verify_tape.iter_fields(vi) {
                if let FieldValue::Str(r) = v {
                    let s = verify_tape.slice(r);
                    if k == b"k8s.pod.name" && s == b"checkout-pod-0" {
                        found_pod = true;
                    }
                    if k == b"k8s.namespace.name" && s == b"prod" {
                        found_ns = true;
                    }
                    if s.windows(15).any(|w| w == b"bob@example.com") {
                        saw_raw_email = true;
                    }
                    if k == b"customer.email" && !s.is_empty() && s != b"bob@example.com" {
                        saw_redacted = true;
                    }
                }
            }
            if log.body.windows(17).any(|w| w == b"alice@example.com") {
                saw_raw_email = true;
            }
        })
        .unwrap();
        assert!(found_pod, "k8s.pod.name attribute must be preserved");
        assert!(found_ns, "k8s.namespace.name attribute must be preserved");
        assert!(
            saw_redacted,
            "customer.email attribute must be PII-redacted"
        );
        assert!(!saw_raw_email, "no raw PII may leak in body or attributes");
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn http_splunk_hec_and_otlp_return_503_429_when_block_wal_full_with_zero_accepted_loss() {
        use crate::destinations::{DestinationConfig, DestinationKind};
        use crate::sources::OtlpLogBatchEncoder;
        use http_body_util::BodyExt;

        // Mock downstream HEC sink (starts DOWN returning 503, then flips UP).
        let sink_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sink_addr = sink_listener.local_addr().unwrap();
        let sink_up = Arc::new(AtomicBool::new(false));
        let received_seqs = Arc::new(Mutex::new(std::collections::BTreeSet::<usize>::new()));
        let up_c = Arc::clone(&sink_up);
        let rec_c = Arc::clone(&received_seqs);
        let sink_task = tokio::spawn(async move {
            while let Ok((stream, _)) = sink_listener.accept().await {
                let up_i = Arc::clone(&up_c);
                let rec_i = Arc::clone(&rec_c);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let up_r = Arc::clone(&up_i);
                        let rec_r = Arc::clone(&rec_i);
                        async move {
                            let body = req
                                .into_body()
                                .collect()
                                .await
                                .map(http_body_util::Collected::to_bytes)
                                .unwrap_or_default();
                            if !up_r.load(Ordering::Relaxed) {
                                return Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::SERVICE_UNAVAILABLE)
                                        .body(Full::new(Bytes::from_static(b"busy")))
                                        .unwrap(),
                                );
                            }
                            let text = String::from_utf8_lossy(&body);
                            let mut g = rec_r.lock().unwrap();
                            for line in text.lines() {
                                if let Some(p) = line.find("seq_id=") {
                                    let num: String = line[p + 7..]
                                        .chars()
                                        .take_while(char::is_ascii_digit)
                                        .collect();
                                    if let Ok(n) = num.parse::<usize>() {
                                        g.insert(n);
                                    }
                                }
                            }
                            Ok(Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from_static(
                                    b"{\"text\":\"Success\",\"code\":0}",
                                )))
                                .unwrap())
                        }
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        // Reserve a free ephemeral port for Hallow's Splunk HEC HTTP source.
        let hec_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hec_port = hec_probe.local_addr().unwrap().port();
        drop(hec_probe);

        let dir = std::env::temp_dir().join(format!(
            "hallow-srv-wal-block-{}",
            crate::sources::unix_now_ns()
        ));
        let _ = std::fs::remove_dir_all(&dir);

        let mut cfg = HallowConfig::default();
        cfg.ingress.grpc_addr = "127.0.0.1:0".parse().unwrap();
        cfg.ingress.http_addr = "127.0.0.1:0".parse().unwrap();
        cfg.ingress.admin_addr = "127.0.0.1:0".parse().unwrap();
        cfg.logs.enabled = false;
        cfg.hot_export.enabled = false;
        cfg.sources.http.enabled = true;
        cfg.sources.http.addr = format!("127.0.0.1:{hec_port}");
        cfg.sources.http.splunk_hec_token = "tok".to_owned();
        cfg.destinations.enabled = true;
        cfg.destinations.destinations.push(DestinationConfig {
            name: "hec_block".to_owned(),
            kind: DestinationKind::SplunkHec,
            endpoint: format!("http://{sink_addr}"),
            token: "tok".to_owned(),
            wal_mode: "always".to_owned(),
            wal_dir: dir.join("wal").display().to_string(),
            wal_max_bytes: ByteSize::bytes(64 * 1024),
            wal_segment_bytes: ByteSize::bytes(16 * 1024),
            wal_sync_mode: "fsync".to_owned(),
            on_backpressure: "block".to_owned(),
            batch_max_rows: 1,
            max_retries: 0,
            circuit_breaker_failures: 1,
            circuit_breaker_cooldown_ms: 100,
            concurrency: 1,
            ..Default::default()
        });

        let server = start(cfg).await.unwrap();
        let http_addr = server.http_addr;
        let client =
            crate::tls::build_http_client(&crate::config::ClientTlsConfig::default(), false)
                .unwrap();

        let mut accepted_seqs = std::collections::BTreeSet::new();
        let mut got_503 = 0usize;
        let pad = "Z".repeat(7_500);
        for seq in 1..=20usize {
            let body = format!("{{\"event\":\"seq_id={seq} {pad}\",\"sourcetype\":\"test\"}}");
            let req = Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "http://127.0.0.1:{hec_port}/services/collector/event"
                ))
                .header(AUTHORIZATION, "Splunk tok")
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(body)))
                .unwrap();
            let resp = client.request(req).await.unwrap();
            let st = resp.status();
            let _ = resp.into_body().collect().await;
            if st == StatusCode::OK {
                accepted_seqs.insert(seq);
                // Let the shard flush this accepted batch into DiskWal before next send.
                tokio::time::sleep(Duration::from_millis(25)).await;
            } else {
                assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
                got_503 += 1;
            }
        }
        assert!(!accepted_seqs.is_empty(), "must accept until WAL fills");
        assert!(
            got_503 >= 1,
            "Splunk HEC must return HTTP 503 when block WAL is full"
        );

        // Also verify OTLP HTTP /v1/logs returns HTTP 429 when block WAL is full!
        let mut enc = OtlpLogBatchEncoder::new("otlp-429");
        let otlp_msg = format!("seq_id=99999 {pad}");
        enc.push_record(
            b"svc",
            1_700_000_000_000_000_000,
            9,
            b"INFO",
            otlp_msg.as_bytes(),
            &[],
        );
        let (otlp_wire, _) = enc.finish().unwrap();
        let otlp_req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{http_addr}/v1/logs"))
            .header(CONTENT_TYPE, "application/x-protobuf")
            .body(Full::new(otlp_wire))
            .unwrap();
        let otlp_resp = client.request(otlp_req).await.unwrap();
        assert_eq!(
            otlp_resp.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "OTLP /v1/logs must return HTTP 429 when block WAL is full"
        );

        // Bring sink back online -> every single HTTP-200-accepted event arrives with ZERO loss!
        sink_up.store(true, Ordering::Relaxed);
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if received_seqs.lock().unwrap().len() >= accepted_seqs.len() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        let delivered = received_seqs.lock().unwrap().clone();
        assert_eq!(
            delivered, accepted_seqs,
            "ZERO accepted events may be lost in block mode after WAL fills and sink recovers"
        );

        server.shutdown().await;
        sink_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn http_graceful_restart_with_full_block_wal_preserves_every_accepted_event() {
        use crate::destinations::{DestinationConfig, DestinationKind};

        let sink_up = Arc::new(AtomicBool::new(false));
        let received_seqs: Arc<Mutex<std::collections::BTreeSet<usize>>> =
            Arc::new(Mutex::new(std::collections::BTreeSet::new()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sink_addr = listener.local_addr().unwrap();
        let up_s = Arc::clone(&sink_up);
        let rec_s = Arc::clone(&received_seqs);
        let sink_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let up_c = Arc::clone(&up_s);
                let rec_c = Arc::clone(&rec_s);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let up_r = Arc::clone(&up_c);
                        let rec_r = Arc::clone(&rec_c);
                        async move {
                            let body = req
                                .into_body()
                                .collect()
                                .await
                                .map(http_body_util::Collected::to_bytes)
                                .unwrap_or_default();
                            if !up_r.load(Ordering::Relaxed) {
                                return Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::SERVICE_UNAVAILABLE)
                                        .body(Full::new(Bytes::from_static(b"busy")))
                                        .unwrap(),
                                );
                            }
                            let text = String::from_utf8_lossy(&body);
                            let mut g = rec_r.lock().unwrap();
                            for line in text.lines() {
                                if let Some(p) = line.find("seq_id=") {
                                    let num: String = line[p + 7..]
                                        .chars()
                                        .take_while(char::is_ascii_digit)
                                        .collect();
                                    if let Ok(n) = num.parse::<usize>() {
                                        g.insert(n);
                                    }
                                }
                            }
                            Ok(Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from_static(
                                    b"{\"text\":\"Success\",\"code\":0}",
                                )))
                                .unwrap())
                        }
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let dir = std::env::temp_dir().join(format!(
            "hallow-srv-wal-restart-{}",
            crate::sources::unix_now_ns()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let wal_dir = dir.join("wal").display().to_string();

        let make_cfg = |hec_port: u16| {
            let mut cfg = HallowConfig::default();
            cfg.ingress.grpc_addr = "127.0.0.1:0".parse().unwrap();
            cfg.ingress.http_addr = "127.0.0.1:0".parse().unwrap();
            cfg.ingress.admin_addr = "127.0.0.1:0".parse().unwrap();
            cfg.logs.enabled = false;
            cfg.hot_export.enabled = false;
            cfg.sources.http.enabled = true;
            cfg.sources.http.addr = format!("127.0.0.1:{hec_port}");
            cfg.sources.http.splunk_hec_token = "tok".to_owned();
            cfg.destinations.enabled = true;
            cfg.destinations.destinations.push(DestinationConfig {
                name: "hec_block_restart".to_owned(),
                kind: DestinationKind::SplunkHec,
                endpoint: format!("http://{sink_addr}"),
                token: "tok".to_owned(),
                wal_mode: "on_backpressure".to_owned(),
                wal_dir: wal_dir.clone(),
                wal_max_bytes: ByteSize::bytes(64 * 1024),
                wal_segment_bytes: ByteSize::bytes(16 * 1024),
                wal_sync_mode: "fsync".to_owned(),
                on_backpressure: "block".to_owned(),
                batch_max_rows: 1,
                max_retries: 0,
                circuit_breaker_failures: 1,
                circuit_breaker_cooldown_ms: 100,
                concurrency: 1,
                ..Default::default()
            });
            cfg
        };

        let hec_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hec_port = hec_probe.local_addr().unwrap().port();
        drop(hec_probe);

        let server1 = start(make_cfg(hec_port)).await.unwrap();
        let client =
            crate::tls::build_http_client(&crate::config::ClientTlsConfig::default(), false)
                .unwrap();

        // Blast Splunk HEC events while sink is DOWN until WAL fills and 503s occur.
        // Deliberately send without sleeping between requests so accepted batches are
        // still in flight in log_tasks / rx / pending_wal_spill when WAL hits 64 KiB!
        let mut accepted_seqs = std::collections::BTreeSet::new();
        let mut got_503 = 0usize;
        let pad = "R".repeat(7_500);
        for seq in 1..=25usize {
            let body = format!("{{\"event\":\"seq_id={seq} {pad}\",\"sourcetype\":\"test\"}}");
            let req = Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "http://127.0.0.1:{hec_port}/services/collector/event"
                ))
                .header(AUTHORIZATION, "Splunk tok")
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(body)))
                .unwrap();
            let resp = client.request(req).await.unwrap();
            let st = resp.status();
            let _ = resp.into_body().collect().await;
            if st == StatusCode::OK {
                accepted_seqs.insert(seq);
                if seq % 4 == 0 {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            } else {
                assert_eq!(st, StatusCode::SERVICE_UNAVAILABLE);
                got_503 += 1;
            }
        }
        assert!(!accepted_seqs.is_empty());
        assert!(got_503 >= 1, "WAL must fill and reject with 503");

        // Graceful shutdown while sink is STILL DOWN: must not deadlock and must persist
        // every accepted batch (including in-flight / pending_wal_spill overflow)!
        tokio::time::timeout(Duration::from_secs(5), server1.shutdown())
            .await
            .expect("graceful shutdown with full WAL must not deadlock");

        // Restart a brand-new RunningServer on the same wal_dir, then bring sink back UP!
        let hec_probe2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hec_port2 = hec_probe2.local_addr().unwrap().port();
        drop(hec_probe2);
        let server2 = start(make_cfg(hec_port2)).await.unwrap();

        sink_up.store(true, Ordering::Relaxed);
        let deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < deadline {
            if received_seqs.lock().unwrap().len() >= accepted_seqs.len() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        let delivered = received_seqs.lock().unwrap().clone();
        assert_eq!(
            delivered, accepted_seqs,
            "ZERO accepted events may be lost across full-WAL graceful server restart"
        );

        server2.shutdown().await;
        sink_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
