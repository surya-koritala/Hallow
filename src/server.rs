//! Live Hallow OTLP gRPC (`:4317`) + HTTP (`:4318`) ingress, single-owner
//! fixed-arena + RED worker engine, and `/healthz` + `/readyz` + `/metrics` admin server.

use crate::accept;
use crate::agents::{
    AgentMetrics, AgentReducer, AgentsReport, Signal, has_agent_logs, is_agent_log,
};
use crate::arena::{ArenaStats, KeptSpan, TraceArena, hash_trace_id};
use crate::cardinality::CardinalityFirewall;
use crate::cluster::{ClusterMetrics, FORWARDED_HEADER, PeerMesh, PeerMeshTasks, RouteDecision};
use crate::cold::{
    ColdTapHandle, ColdTapMetrics, ColdTapReservation, ColdWire, LogArchive,
    spawn_cold_tap_with_pii, spawn_cold_tap_with_store_and_pii,
};
use crate::config::{
    ArenaConfig, ByteSize, CardinalityConfig, HallowConfig, LogLevel, LogsConfig, RedMetricsConfig,
    SamplingConfig,
};
use crate::control::api::{
    handle_capture_snapshot, handle_capture_sse, json_resp, static_asset_resp,
};
use crate::control::change::{ChangeError, ChangeRequest, Mode, Plan, change_resp, hide_secrets};
use crate::control::channel::spawn_channel;
use crate::control::handover::{self, Ports};
use crate::control::live::LiveCaptureHub;
use crate::control::preview::{PreviewEngine, parse_preview_request_json};
use crate::control::savings::{self, GroupSavings, Savings, SavingsReport, savings_json};
use crate::control::secrets::SecretsConfig;
use crate::control::upgrade::{self, Upgrader};
use crate::control::worker::{
    ArchivePlace, KeptSettings, VolumeCut, WorkerAgentState, WorkerDestSnapshot, WorkerHeartbeat,
    WorkerTelemetrySource, spawn_worker_agent,
};
use crate::control::{ControlBody, json_error, mcp, parse_query_params, ui_assets};
use crate::destinations::fields::LogFields;
use crate::destinations::fields::{for_each_resource_field, next_field, value_text};
use crate::destinations::{DestinationRouter, DestinationsMetrics, REPEATS, push_json_str};
use crate::direct_path::{
    DirectBufferPools, DirectLogContext, DirectLogState, LogTaps, dispatch_otlp_logs_direct,
};
use crate::exporter::{
    ExportJob, ExportKind, ExporterMetrics, HotExporterHandle, try_spawn_hot_exporter,
};
use crate::framer::TraceBatchFramer;
use crate::log_types::{LogTypeRegistry, LogTypesReport, log_types_json};
use crate::logs::{EmittedLog, LogBatchFramer};
use crate::lookup::LookupRegistry;
use crate::obslog;
use crate::patterns::{LogOf, Patterns, PatternsReport, Seen, Session, patterns_json};
use crate::pii::{PiiCache, PiiFirewall};
use crate::pipeline::{MAX_OUTPUTS, PipelineEngine, PipelineVmState};
use crate::red::{RedAggregator, RedStats};
use crate::replay::{RuledLogs, SendStored, StoredSender};
use crate::sources::records::append_json_as_any;
use crate::sources::{
    SourceAddresses, SourceMetrics, SourceSink, SourceSupervisor, full_source_of,
};
use crate::stateful::Ending;
use crate::tape::{EventKind, EventTape, FieldValue};
use crate::tls::ReloadableServerTls;
use crate::wire::{
    LogRecordView, SpanView, append_len_field, encode_varint, scan_export_logs_request,
    scan_export_trace_request,
};
use bytes::{BufMut, Bytes, BytesMut};
use flate2::read::MultiGzDecoder;
use http::header::{AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE, HeaderValue, WWW_AUTHENTICATE};
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::borrow::Cow;
use std::cell::RefCell;
use std::convert::Infallible;
use std::fmt::Write as _;
use std::io::Read;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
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
        self.take(payload, Comes::Again)
    }

    fn take(&self, payload: Bytes, comes: Comes) -> bool {
        // (nothing is masked in vain while there is no room, because senders try again)
        let has_room = self.shards.is_empty()
            || (self.byte_budget.available_permits() >= self.cost(&payload)
                && self.shards.iter().any(|shard| shard.capacity() > 0));
        if !has_room {
            return false;
        }
        let (payload, archived) = self.mask(payload);
        let agents = self.transform_rx.borrow().agents.clone();
        let Some(agents) = agents else {
            return self.send(payload, archived, comes);
        };
        let reduced = agents.reduce(Signal::Traces, &[], payload);
        let is_sent = self.send(reduced.payload, archived, comes);
        if is_sent {
            agents.commit(reduced.rest, &self.metrics.agents);
        }
        is_sent
    }

    /// How much of the queue it takes. One that is larger than the queue needs all of it.
    fn cost(&self, payload: &Bytes) -> usize {
        payload.len().clamp(1, self.max_ingest_bytes)
    }

    #[allow(clippy::too_many_lines)]
    fn send(&self, payload: Bytes, archived: Option<ColdWire>, comes: Comes) -> bool {
        let archived_len = archived.as_ref().map_or(0, |wire| wire.bytes.len());
        let n = self.shards.len();
        if n == 0 {
            // Edge / arena-disabled pass-through mode: reserve cold before hot commit in block mode
            // so a hot-rejected batch is never archived twice.
            let cold_res = if let Some(ref cold) = self.cold_tap
                && cold.is_blocking()
            {
                let res = cold.try_reserve_traces(archived_len);
                if res.is_none() && comes == Comes::Again {
                    return false;
                }
                res
            } else {
                None
            };
            let job = ExportJob {
                kind: ExportKind::Traces,
                payload,
                item_count: 1,
            };
            if comes == Comes::Once {
                self.exporter.enqueue_once(job);
            } else if !self.exporter.try_enqueue(job) {
                drop(cold_res);
                return false;
            }
            self.archive(cold_res, archived);
            return true;
        }
        let cost = u32::try_from(self.cost(&payload)).unwrap_or(u32::MAX);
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

/// Hands the batches of logs to the shards in turn.
#[derive(Debug, Clone)]
struct LogIngestRouter {
    shards: Arc<[mpsc::Sender<LogShardBatch>]>,
    next_shard: Arc<AtomicU64>,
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
                let in_flight = self
                    .max_ingest_bytes
                    .saturating_sub(self.byte_budget.available_permits());
                let logs = crate::destinations::DestSignal::Logs;
                if router.would_reject_batch(logs, &payload, in_flight) {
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
        #[allow(clippy::cast_possible_truncation)]
        let turn = self.next_shard.fetch_add(1, Ordering::Relaxed) as usize;
        let (before, after) = self.shards.split_at(turn % self.shards.len().max(1));
        let mut shards = after.iter().chain(before);
        let Some(slot) = shards.find_map(|shard| shard.try_reserve().ok()) else {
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
    pub traces_kept_agent: AtomicU64,
    pub agents: AgentMetrics,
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
    /// Logs of the direct path that some destination did not get, because it only gets new ones.
    pub logs_held_back: AtomicU64,
    /// The patterns of logs that are known now, and those that had to make room for others.
    pub log_patterns: AtomicU64,
    pub log_patterns_evicted: AtomicU64,
    /// Logs of the direct path that no destination takes, because of the routes.
    pub logs_unrouted: AtomicU64,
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
        for (total, count) in [
            (&self.logs_ingested, logs.sent),
            (&self.logs_held_back, logs.held_back),
            (&self.logs_unrouted, logs.unrouted),
        ] {
            if count > 0 {
                total.fetch_add(count, Ordering::Relaxed);
            }
        }
    }

    /// Logs that went to no destination, because all that they are for only get new ones. The archive
    /// has them.
    pub fn held_back(&self, exporter: &ExporterMetrics) -> u64 {
        let logs = self.logs_held_back.load(Ordering::Relaxed);
        logs.saturating_add(exporter.held_back.load(Ordering::Relaxed))
    }

    /// Logs and spans that no destination takes, because of the routes.
    fn unrouted(&self, exporter: &ExporterMetrics) -> u64 {
        let logs = self.logs_unrouted.load(Ordering::Relaxed);
        logs.saturating_add(exporter.unrouted.load(Ordering::Relaxed))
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
            &self.traces_kept_agent,
            cur_arena.traces_kept_agent,
            prev_arena.traces_kept_agent,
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
        let items: [(&str, &AtomicU64); 34] = [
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
                "hallow_traces_decided_total{reason=\"agent\"}",
                &self.traces_kept_agent,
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
        self.agents.render_prometheus(&mut out);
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
        let log_items: [(&str, &AtomicU64); 20] = [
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
            ("hallow_log_patterns", &self.log_patterns),
            (
                "hallow_log_patterns_evicted_total",
                &self.log_patterns_evicted,
            ),
            // (the names before 0.29, until 0.31)
            ("hallow_logs_templates_active", &self.log_patterns),
            (
                "hallow_logs_templates_evicted_total",
                &self.log_patterns_evicted,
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
        let _ = writeln!(out, "hallow_unrouted_total {}", self.unrouted(exporter));
        let held_back = self.held_back(exporter);
        let sent = self.logs_ingested.load(Ordering::Relaxed);
        for (name, value) in [
            ("hallow_logs_held_back_total", held_back),
            // (the names before 0.29, until 0.31)
            ("hallow_logs_folded_suppressed_total", held_back),
            ("hallow_logs_summaries_emitted_total", 0),
            (
                "hallow_logs_emitted_immediate_total",
                sent.saturating_sub(held_back),
            ),
        ] {
            let _ = writeln!(out, "{name} {value}");
        }
    }
}

impl RuntimeMetrics {
    fn agents_report(&self, now: &LiveTransformSnapshot) -> AgentsReport {
        let sends_once = now.agents.as_ref().map(|agents| agents.sends_once());
        self.agents
            .report(sends_once.is_some(), sends_once.unwrap_or_default())
    }
}

#[derive(Debug, Clone)]
struct LiveEnginePolicy {
    arena: ArenaConfig,
    sampling: SamplingConfig,
    red_enabled: bool,
    keep_agents: bool,
}

#[derive(Debug)]
struct LiveTransformSnapshot {
    pii: Arc<PiiFirewall>,
    lookups: Arc<LookupRegistry>,
    pipelines: Arc<PipelineEngine>,
    metric_transforms: Arc<crate::metric_transforms::MetricTransformEngine>,
    /// The names of the pipeline outputs, and those that some destination asks for as bits.
    outputs: Vec<Arc<str>>,
    asked_outputs: u64,
    /// Some destination only gets new logs. Those with at least this severity always are, if it is
    /// not 0.
    only_new_from: Option<u8>,
    agents: Option<Arc<AgentReducer>>,
}

impl LiveTransformSnapshot {
    /// The log types of `before` stay when their settings are the same.
    fn build(cfg: &HallowConfig, before: Option<&PipelineEngine>) -> Result<Arc<Self>, String> {
        let pii = PiiFirewall::compile(&cfg.pii).map_err(|e| format!("pii compile failed: {e}"))?;
        let lookups =
            LookupRegistry::load(&cfg.lookups).map_err(|e| format!("lookups load failed: {e}"))?;
        let pipelines = PipelineEngine::for_config(cfg, before)?;
        let metric_transforms =
            crate::metric_transforms::MetricTransformEngine::compile(&cfg.metric_transforms)
                .map_err(|e| format!("metric_transforms compile failed: {e}"))?;
        let names = (0..).map_while(|idx| pipelines.output_name(idx));
        let outputs = names.map(Into::into).collect();
        let asked = cfg.destinations.asked_outputs();
        let asked_outputs = asked.fold(0, |all, of| all | pipelines.outputs_like(of));
        Ok(Arc::new(Self {
            outputs,
            asked_outputs,
            only_new_from: cfg.only_new_from(),
            pii: Arc::new(pii),
            lookups: Arc::new(lookups),
            pipelines: Arc::new(pipelines),
            metric_transforms: Arc::new(metric_transforms),
            // (after a reload everything is sent in full again)
            agents: (cfg.agents.enabled).then(|| Arc::new(AgentReducer::new(&cfg.agents))),
        }))
    }

    /// The metrics of `downsample` rules that are due, or all. They were kept as they came in, so
    /// they are masked here.
    fn thinned_metrics(&self, now_ms: u64, all: bool) -> impl Iterator<Item = Bytes> {
        let due = self.metric_transforms.flush_downsample(now_ms, all);
        due.into_iter()
            .map(|batch| mask_otlp(&self.pii, ExportKind::Metrics, batch))
    }

    fn log_types_report(&self) -> LogTypesReport {
        let types = self.pipelines.log_types();
        let mut report = types.map(LogTypeRegistry::report).unwrap_or_default();
        for asked in &mut report.asked {
            asked.sample = self.pii.hide(&asked.sample);
            for value in asked.fields.values_mut() {
                *value = self.pii.hide(value);
            }
        }
        for sample in report.new.iter_mut().flat_map(|new| &mut new.samples) {
            *sample = self.pii.hide(sample);
        }
        report
    }
}

/// Zero-downtime live policy reloader shared across `POST /-/reload`, Unix `SIGHUP`,
/// and programmatic callers.
#[derive(Debug)]
pub struct ConfigReloader {
    startup_cfg: HallowConfig,
    current_cfg: Mutex<HallowConfig>,
    config_path: Option<PathBuf>,
    settings: Mutex<Settings>,
    engine_tx: watch::Sender<LiveEnginePolicy>,
    patterns: Arc<Patterns>,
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
    capture: Arc<LiveCaptureHub>,
}

/// The settings as text, for looking at them and changing them in the console.
#[derive(Debug, Default)]
struct Settings {
    text: String,
    /// Counts the changes since the start.
    version: u64,
    /// The file as Hallow last read or wrote it.
    file: String,
}

impl Settings {
    fn set(&mut self, text: &str) {
        text.clone_into(&mut self.text);
        self.version += 1;
    }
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
        let next = self.parse(raw_toml, &self.startup_cfg.secrets, "toml_body")?;
        self.apply_validated(next)?;
        self.settings().set(raw_toml);
        Ok(())
    }

    /// The parts of the settings that this machine's own file has.
    fn own_parts(&self) -> Vec<String> {
        let file = toml::from_str::<toml::Table>(&self.settings().file).unwrap_or_default();
        file.into_iter().map(|(part, _)| part).collect()
    }

    fn settings(&self) -> MutexGuard<'_, Settings> {
        self.settings.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Parse settings and read the secrets they refer to. A failure is counted and logged.
    fn parse(
        &self,
        raw_toml: &str,
        secrets: &SecretsConfig,
        source: &str,
    ) -> Result<HallowConfig, String> {
        HallowConfig::with_secrets(raw_toml, secrets)
            .and_then(|cfg| cfg.validate().map(|()| cfg))
            .map_err(|err| self.reload_failed(source, err.to_string()))
    }

    fn reload_failed(&self, source: &str, msg: String) -> String {
        self.metrics
            .config_reload_failures
            .fetch_add(1, Ordering::Relaxed);
        obslog::log_event(
            LogLevel::Warn,
            "config_reload_failed",
            &[("source", source), ("error", &msg)],
        );
        msg
    }

    /// Use the settings that a leader sends. Parts that they do not mention stay as in the file of
    /// this machine, and so do its own destinations.
    ///
    /// # Errors
    /// Returns a diagnostic error string while leaving the active policy untouched.
    pub fn reload_policy_bundle(&self, raw_toml: &str) -> Result<(), String> {
        let parsed = self.parse(raw_toml, &self.startup_cfg.secrets, "leader")?;
        self.apply_validated(with_leader(&self.startup_cfg, parsed, raw_toml))
    }

    /// The settings of this machine, without tokens and passwords.
    pub fn settings_json(&self) -> String {
        let mut out = String::from("{\"mode\":\"standalone\",\"machines\":1");
        let now = self.settings();
        let _ = write!(out, ",\"version\":{},\"config_toml\":", now.version);
        push_json_str(&mut out, &hide_secrets(&now.text));
        drop(now);
        if let Some(ref path) = self.config_path {
            out.push_str(",\"path\":");
            push_json_str(&mut out, &path.display().to_string());
            let can_save = match std::fs::OpenOptions::new().write(true).open(path) {
                Ok(_) => true,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    path.parent().is_some_and(crate::config::can_write_to)
                }
                Err(_) => false,
            };
            let _ = write!(out, ",\"can_save\":{can_save}");
        }
        let cp = &self.startup_cfg.control_plane;
        if cp.enabled {
            out.push_str(",\"leader_url\":");
            push_json_str(&mut out, cp.leader_url.trim());
        }
        out.push('}');
        out
    }

    /// What a change would do, without doing it.
    ///
    /// # Errors
    /// Returns a [`ChangeError`] if the settings would not work or are not the ones looked at.
    pub fn plan_json(&self, req: &ChangeRequest) -> Result<String, ChangeError> {
        let now = self.settings();
        let plan = self.plan_change(req, &now)?;
        let version = now.version;
        drop(now);
        let mut out = format!("{{\"mode\":\"standalone\",\"machines\":1,\"based_on\":{version},");
        plan.write_json(&mut out);
        out.push('}');
        Ok(out)
    }

    fn plan_change(&self, req: &ChangeRequest, now: &Settings) -> Result<Plan, ChangeError> {
        if req.based_on.is_some_and(|seen| seen != now.version) {
            return Err(ChangeError::Conflict(
                "the settings changed in the meantime. Look at them, then make your change again."
                    .to_owned(),
            ));
        }
        if req.version.is_some() {
            return Err(ChangeError::Wrong(
                "only a leader keeps versions".to_owned(),
            ));
        }
        let mut plan = req.plan(&now.text, Mode::Add)?;
        let read = |text: &str| HallowConfig::from_toml_str(text).map_err(|e| e.to_string());
        if let Err(later) = read(&now.text)?.check_reload_compatibility(&read(&plan.after)?) {
            plan.warnings.push(format!(
                "Some of this only works after saving it and restarting Hallow: {}.",
                later.join("; ")
            ));
        }
        if self.startup_cfg.control_plane.enabled {
            plan.warnings.push(
                "This machine gets its settings from a leader. Its next change takes the place of \
                 this one, so change it there."
                    .to_owned(),
            );
        }
        Ok(plan)
    }

    /// Make a change on this machine without a restart, and save it if asked.
    ///
    /// # Errors
    /// Returns a [`ChangeError`] while leaving the active configuration untouched.
    pub fn apply_change(&self, req: &ChangeRequest) -> Result<String, ChangeError> {
        req.check_can_send()?;
        let mut now = self.settings();
        let plan = self.plan_change(req, &now)?;
        let table = |text: &str| toml::from_str::<toml::Table>(text).unwrap_or_default();
        let mut next = self.current_config();
        let parsed = self.parse(&plan.after, &next.secrets, "console")?;
        let keep = req.merge_destinations != Some(false);
        let (old, new) = (table(&plan.before), table(&plan.after));
        take_live(&mut next, parsed, &old, &new, keep);
        next.validate().map_err(|e| e.to_string())?;
        self.apply_validated(next)?;
        now.set(&plan.after);

        let mut out = String::from("{\"applied\":true,\"mode\":\"standalone\"");
        if !req.pack.is_empty() {
            out.push_str(",\"installed\":true,\"pack_id\":");
            push_json_str(&mut out, &req.pack);
        }
        if req.save {
            let saved = self.config_path.as_deref().map_or_else(
                || Err("Hallow runs without a settings file".to_owned()),
                |path| save_settings(path, &now.file, &plan.after),
            );
            let _ = write!(out, ",\"saved\":{}", saved.is_ok());
            match saved {
                Ok(()) => now.file.clone_from(&plan.after),
                Err(why) => {
                    out.push_str(",\"save_error\":");
                    push_json_str(&mut out, &why);
                }
            }
        }
        let version = now.version;
        drop(now);
        let _ = write!(
            out,
            ",\"settings_version\":{version},\"config\":{}}}",
            self.active_config_json()
        );
        Ok(out)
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
            "{{\"mode\":\"standalone\",\"pii_enabled\":{},\"logs_folding_enabled\":false,\"only_new_logs\":{},\"pipelines_enabled\":{},\"routes_count\":{},\"pipelines_count\":{},\"destinations_enabled\":{},\"destinations_count\":{},\"config_reloads\":{}}}",
            cfg.pii.enabled,
            cfg.destinations.sends_only_new(),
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
        let raw = std::fs::read_to_string(path).map_err(|e| {
            let msg = format!("failed to read config '{}': {e}", path.display());
            self.reload_failed("file", msg)
        })?;
        let next = self.parse(&raw, &SecretsConfig::default(), "file")?;
        self.apply_validated(next)?;
        let mut now = self.settings();
        now.set(&raw);
        now.file = raw;
        Ok(())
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

    /// Something in the new settings cannot be used, and a part of Hallow runs with them already.
    fn go_back_to(&self, before: &HallowConfig) {
        let tls = self.reload_tls(before);
        let sources = self.sources.reload(&before.sources).map(|_| ());
        for error in [tls, sources].into_iter().filter_map(Result::err) {
            obslog::log_event(
                LogLevel::Error,
                "config_reload_not_undone",
                &[("error", &error)],
            );
        }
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

        let before = Arc::clone(&self.transform_tx.borrow());
        let next_transform = match LiveTransformSnapshot::build(&next, Some(&before.pipelines)) {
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

        let prev = self.current_config();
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

        if next.sources != prev.sources
            && let Err(msg) = self.sources.reload(&next.sources)
        {
            self.go_back_to(&prev);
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

        let next_destinations_router = if next.destinations == prev.destinations
            && next.secrets == prev.secrets
        {
            None
        } else {
            let before = Arc::clone(self.destinations_tx.borrow().metrics());
            match DestinationRouter::with_secrets(&next.destinations, &next.secrets, Some(&before))
            {
                Ok(r) => Some(Arc::new(r)),
                Err(msg) => {
                    self.go_back_to(&prev);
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
            keep_agents: next.agents.enabled,
        });
        log_warnings(&next, &prev.warnings());
        self.patterns
            .configure(&next.logs, next.only_new_from().is_some());
        if let Some(archive) = &self.archive {
            archive.proof().logs_go_to(next.destinations.log_arrivals());
        }
        let _ = self.cold_pii_tx.send(Arc::clone(&next_transform.pii));
        let _ = self.transform_tx.send(Arc::clone(&next_transform));
        // (after the requests that still use the old rules)
        let (cardinality, exporter) = (Arc::clone(&self.cardinality), self.exporter.clone());
        tokio::spawn(async move {
            let since = Instant::now();
            while Arc::strong_count(&before) > 1 && since.elapsed() < MAX_HANDOVER {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            send_thinned_metrics(&before, true, &cardinality, &exporter);
        });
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
                live: Some(Arc::clone(&self.capture)),
            },
            &self.patterns,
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

/// The settings of a machine with those of its leader, whose text is `raw_toml`.
fn with_leader(own: &HallowConfig, leader: HallowConfig, raw_toml: &str) -> HallowConfig {
    let mut next = own.clone();
    let table = toml::from_str(raw_toml).unwrap_or_default();
    take_live(&mut next, leader, &toml::Table::new(), &table, true);
    next
}

/// Take the settings from `new` that can change without a restart, for the parts that are in one of
/// the texts. A part that is only in the old text goes back to its defaults. With `keep`,
/// destinations that are in neither text stay.
fn take_live(
    into: &mut HallowConfig,
    new: HallowConfig,
    old_text: &toml::Table,
    new_text: &toml::Table,
    keep: bool,
) {
    let has = |part: &str| old_text.contains_key(part) || new_text.contains_key(part);
    into.secrets = new.secrets;
    if has("agents") {
        into.agents = new.agents;
    }
    if has("logging") {
        into.logging = new.logging;
    }
    if has("log_types") {
        into.log_types = new.log_types;
    }
    if has("sampling") {
        into.sampling = new.sampling;
    }
    if has("red_metrics") {
        into.red_metrics.enabled = new.red_metrics.enabled;
    }
    if has("arena") {
        into.arena.decision_wait = new.arena.decision_wait;
        into.arena.evict_watermark = new.arena.evict_watermark;
        into.arena.target_watermark = new.arena.target_watermark;
    }
    if has("cardinality") {
        into.cardinality = CardinalityConfig {
            max_cardinality_mem: into.cardinality.max_cardinality_mem,
            ..new.cardinality
        };
    }
    if has("logs") {
        into.logs = LogsConfig {
            max_templates: into.logs.max_templates,
            batch_max_records: into.logs.batch_max_records,
            ..new.logs
        };
    }
    if has("pii") {
        into.pii = new.pii;
    }
    if has("lookups") {
        into.lookups = new.lookups;
    }
    if has("pipelines") {
        into.pipelines = new.pipelines;
    }
    if has("metric_transforms") {
        into.metric_transforms = new.metric_transforms;
    }
    let mut sources = toml::Table::new();
    let mut more = toml::Table::new();
    for text in [old_text, new_text] {
        let table = text.get("sources").and_then(toml::Value::as_table);
        let named = table.and_then(|table| table.get("more")?.as_table());
        more.extend(named.cloned().into_iter().flatten());
        sources.extend(table.cloned().into_iter().flatten());
    }
    if !more.is_empty() {
        sources.insert("more".to_owned(), toml::Value::Table(more));
    }
    merge_sources_partial(&mut into.sources, &new.sources, &sources);
    if has("destinations") {
        let before = std::mem::replace(&mut into.destinations, new.destinations);
        if keep {
            let named = |list: &str| -> Vec<String> {
                let list = old_text.get("destinations").and_then(|d| d.get(list));
                let list = list.and_then(toml::Value::as_array).into_iter().flatten();
                let name = |d: &toml::Value| d.get("name")?.as_str().map(str::to_owned);
                list.map(|d| name(d).unwrap_or_default()).collect()
            };
            let mut own = before;
            let known = named("destinations");
            own.destinations.retain(|d| !known.contains(&d.name));
            let known = named("routes");
            own.routes.retain(|r| !known.contains(&r.name));
            into.destinations.keep_next_to(own);
        }
    }
}

/// Write the settings file. The one before is kept next to it, with `.previous` at the end.
fn save_settings(path: &Path, known: &str, text: &str) -> Result<(), String> {
    let on_disk = match std::fs::read_to_string(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && known.is_empty() => {
            return first_settings(path, text).map_err(|e| e.to_string());
        }
        text => text.map_err(|e| e.to_string())?,
    };
    if on_disk != known {
        return Err(format!(
            "{} was changed after Hallow read it. Reload it first.",
            path.display()
        ));
    }
    let beside = |end: &str| {
        let mut name = path.as_os_str().to_owned();
        name.push(end);
        PathBuf::from(name)
    };
    let _ = std::fs::copy(path, beside(".previous"));
    let fresh = beside(".new");
    let swapped = write_like(path, &fresh, text).and_then(|()| std::fs::rename(&fresh, path));
    if swapped.is_err() {
        // No new files in this folder, or the file is mounted on its own.
        let _ = std::fs::remove_file(&fresh);
        std::fs::write(path, text).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// A settings file that only its owner can read, because it may have tokens in it.
fn first_settings(path: &Path, text: &str) -> std::io::Result<()> {
    if let Some(folder) = path.parent() {
        std::fs::create_dir_all(folder)?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path)?;
    std::io::Write::write_all(&mut file, text.as_bytes())?;
    file.sync_all()
}

/// Write a file with the owner and rights of another one.
fn write_like(model: &Path, path: &Path, text: &str) -> std::io::Result<()> {
    let like = std::fs::metadata(model)?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path)?;
    std::io::Write::write_all(&mut file, text.as_bytes())?;
    file.sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        std::os::unix::fs::fchown(&file, Some(like.uid()), Some(like.gid()))?;
    }
    file.set_permissions(like.permissions())
}

fn merge_sources_partial(
    dst: &mut crate::sources::SourcesConfig,
    src: &crate::sources::SourcesConfig,
    src_table: &toml::Table,
) {
    // (each name for itself, so those of the machine stay)
    let named = src_table.get("more").and_then(toml::Value::as_table);
    for name in named.into_iter().flat_map(toml::Table::keys) {
        if let Some(more) = src.more.get(name) {
            dst.more.insert(name.clone(), more.clone());
        } else {
            dst.more.remove(name);
        }
    }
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
    if src_table.contains_key("windows_events") {
        dst.windows_events = src.windows_events.clone();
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

impl ServerSourceSink {
    fn dispatch_metrics(&self, payload: Bytes, comes: Comes) -> bool {
        let outcome = dispatch_metrics_with_cold(
            payload,
            comes,
            self.cold_tap.as_ref(),
            &self.transform_rx,
            &self.cardinality,
            &self.exporter,
            &self.metrics,
        );
        matches!(outcome, DispatchOutcome::Accepted)
    }
}

impl SourceSink for ServerSourceSink {
    fn send_logs(&self, otlp_payload: Bytes) -> bool {
        if self.capture.is_active() {
            let pii = Arc::clone(&self.transform_rx.borrow().pii);
            self.capture.tap_otlp_logs(&otlp_payload, &pii);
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
        self.dispatch_metrics(otlp_payload, Comes::Again)
    }

    fn send_metrics_once(&self, otlp_payload: Bytes) -> bool {
        self.dispatch_metrics(otlp_payload, Comes::Once)
    }
}

/// Whether somebody sends a batch again that was not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Comes {
    Again,
    Once,
}

fn dispatch_metrics_with_cold(
    payload: Bytes,
    comes: Comes,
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
        let res = cold.try_reserve_metrics(raw.len());
        if res.is_none() && comes == Comes::Again {
            metrics
                .requests_rejected_backpressure
                .fetch_add(1, Ordering::Relaxed);
            return DispatchOutcome::Backpressure("cold_tap_saturated");
        }
        res
    } else {
        None
    };
    let job = ExportJob {
        kind: ExportKind::Metrics,
        payload: forwarded,
        item_count: 1,
    };
    let is_taken = match comes {
        Comes::Again => exporter.try_enqueue(job),
        Comes::Once => exporter.enqueue_once(job),
    };
    // (what nobody sends again goes to the archive in any case)
    let is_archived = (is_taken || comes == Comes::Once)
        && match (cold_res, cold_tap, cold_orig) {
            (Some(res), _, Some(raw)) => {
                res.commit(raw);
                true
            }
            (None, Some(cold), Some(raw)) => cold.try_enqueue_metrics(raw),
            _ => false,
        };
    if is_taken || is_archived {
        metrics.requests_accepted.fetch_add(1, Ordering::Relaxed);
        DispatchOutcome::Accepted
    } else {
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
    upgrader: Arc<Upgrader>,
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
        if let Some(reloader) = &self.reloader {
            let snap = Arc::clone(&reloader.transform_tx.borrow());
            send_thinned_metrics(&snap, true, &self.cardinality, &reloader.exporter);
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

/// The saved searches and alerts of a machine without a leader, in its state folder if it has one.
fn kept_by_this_machine(
    has_settings: bool,
) -> (
    crate::control::api::SavedQueryStore,
    crate::control::cold_alerts::ColdAlertStore,
) {
    let dir = crate::config::state_dir();
    let dir = (has_settings && crate::config::can_write_to(&dir)).then_some(dir);
    let file = |name: &str| dir.as_ref().map(|dir| dir.join(name));
    let failed = |error: String| {
        let fields = [("error", error.as_str())];
        obslog::log_event(LogLevel::Error, "saved_searches_not_read", &fields);
    };
    let queries = crate::control::api::SavedQueryStore::open(file("saved_queries.json"));
    let alerts = crate::control::cold_alerts::ColdAlertStore::open(file("cold_alerts.json"));
    (
        queries.map_err(failed).unwrap_or_default(),
        alerts.map_err(failed).unwrap_or_default(),
    )
}

/// Say which settings do less than they seem to, but not what is `known` already.
fn log_warnings(cfg: &HallowConfig, known: &[String]) {
    for warning in cfg.warnings() {
        if !known.contains(&warning) {
            obslog::log_event(LogLevel::Warn, "config_warning", &[("message", &warning)]);
        }
    }
}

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
            spawn_cold_tap_with_store_and_pii(cfg.archive(), store, prefix, pii_rx)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?
        } else {
            spawn_cold_tap_with_pii(cfg.archive(), pii_rx)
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
        let (mesh, tasks) = PeerMesh::start(&cfg.cluster, cfg.ingress.tls.enabled, move |bytes| {
            let _ = fb_tx.take(bytes, Comes::Once);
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
        next_shard: Arc::default(),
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

fn build_policy_channels(
    cfg: &HallowConfig,
) -> (
    watch::Sender<LiveEnginePolicy>,
    watch::Receiver<LiveEnginePolicy>,
) {
    watch::channel(LiveEnginePolicy {
        arena: cfg.arena.clone(),
        sampling: cfg.sampling.clone(),
        red_enabled: cfg.red_metrics.enabled,
        keep_agents: cfg.agents.enabled,
    })
}

struct BoundListeners {
    grpc: Vec<TcpListener>,
    http: Vec<TcpListener>,
    admin: TcpListener,
    grpc_addr: SocketAddr,
    http_addr: SocketAddr,
    admin_addr: SocketAddr,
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
    let first_std = crate::sources::open_tcp_port(addr, reuse_port)?;
    let bound_addr = first_std.local_addr()?;
    let mut listeners = Vec::with_capacity(effective);
    listeners.push(TcpListener::from_std(first_std)?);
    for _ in 1..effective {
        let std_l = crate::sources::open_tcp_port(bound_addr, true)?;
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
    let admin_std = crate::sources::open_tcp_port(cfg.ingress.admin_addr, false)?;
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
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = tick.tick() => {
                    let snap = Arc::clone(&transform_rx.borrow());
                    send_thinned_metrics(&snap, false, &cardinality, &exporter);
                }
            }
        }
    })
}

/// Send what the rules of `type = "downsample"` have for the time that is over, or `all` they have.
fn send_thinned_metrics(
    snap: &LiveTransformSnapshot,
    all: bool,
    cardinality: &CardinalityFirewall,
    exporter: &HotExporterHandle,
) {
    let epoch_ns = unix_now_ns();
    for batch in snap.thinned_metrics(epoch_ns / 1_000_000, all) {
        let forwarded = match cardinality.process_otlp_metrics(&batch, epoch_ns / 1_000_000_000) {
            Ok(Cow::Borrowed(_)) => batch,
            Ok(Cow::Owned(rewritten)) => Bytes::from(rewritten),
            Err(_) => continue,
        };
        exporter.enqueue_once(ExportJob {
            kind: ExportKind::Metrics,
            payload: forwarded,
            item_count: 1,
        });
    }
}

/// Take some logs every few seconds, and find out what the destinations get of them.
fn spawn_savings(
    savings: Arc<Savings>,
    capture: Arc<LiveCaptureHub>,
    reloader: Arc<ConfigReloader>,
    cold_metrics: Arc<ColdTapMetrics>,
    transform_rx: watch::Receiver<Arc<LiveTransformSnapshot>>,
    destinations_rx: watch::Receiver<Arc<DestinationRouter>>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let metrics = Arc::clone(&reloader.metrics);
        let mut tick = tokio::time::interval(savings::EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                _ = tick.tick() => {}
            }
            // (nothing is taken before the first look at the counts, nor while nothing comes in)
            let came_in = || {
                let snap = Arc::clone(&transform_rx.borrow());
                let dropped = snap
                    .pipelines
                    .metrics()
                    .events_dropped
                    .load(Ordering::Relaxed);
                metrics
                    .logs_ingested
                    .load(Ordering::Relaxed)
                    .saturating_add(dropped)
            };
            let logs = if came_in() == 0 {
                Vec::new()
            } else {
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    logs = Savings::take(&capture) => logs,
                }
            };
            let router = Arc::clone(&*destinations_rx.borrow());
            let to = router.metrics().per_dest.iter().map(|(name, _, m)| {
                let sent = m.events_sent.load(Ordering::Relaxed);
                let held_back = m.held_back_events.load(Ordering::Relaxed);
                (name.trim().to_owned(), sent, held_back)
            });
            let counts = savings::Counts {
                logs: came_in(),
                spans: metrics.spans_ingested.load(Ordering::Relaxed),
                archive_bytes: cold_metrics.parquet_bytes.load(Ordering::Relaxed),
                to: to.collect(),
            };
            let version = metrics.config_reloads.load(Ordering::Relaxed);
            savings.learn(&logs, counts, unix_now_ns() / 1_000_000, version, || {
                let lookups = Arc::clone(&transform_rx.borrow().lookups);
                (reloader.current_config(), lookups)
            });
        }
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
    archive: Option<ArchivePlace>,
    own_parts: Vec<String>,
    exporter_metrics: Arc<ExporterMetrics>,
    patterns: Arc<Patterns>,
    savings: Arc<Savings>,
    upgrader: Arc<Upgrader>,
    kept: Option<(u64, String)>,
}

impl WorkerTelemetrySource for ServerWorkerTelemetry {
    fn snapshot(&self, applied_version: u64, applied_sha: &str, last_err: &str) -> WorkerHeartbeat {
        let snap = Arc::clone(&self.transform_rx.borrow());
        let pii_metrics = snap.pii.metrics();
        let pii_redactions = pii_metrics.redactions_total.load(Ordering::Relaxed);
        let pii_by_kind = pii_metrics.by_kind();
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
                failing_ms: m.failing_ms(),
                problem: m.last_problem(),
                refused: m.refused_events.load(Ordering::Relaxed),
                dropped: m.dropped_events.load(Ordering::Relaxed),
                held_back: m.held_back_events.load(Ordering::Relaxed),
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
            logs_folded: self.metrics.held_back(&self.exporter_metrics),
            logs_summaries: 0,
            rules_dropped: snap
                .pipelines
                .metrics()
                .events_dropped
                .load(Ordering::Relaxed),
            unrouted: self.metrics.unrouted(&self.exporter_metrics),
            traces_dropped: self.metrics.traces_dropped_healthy.load(Ordering::Relaxed),
            pii_redactions,
            pii_by_kind,
            dest_events_sent: total_sent,
            dest_failures: total_fail,
            dest_dlq_written: total_dlq,
            cpu_shards: self.metrics.engine_shards.load(Ordering::Relaxed),
            destinations: dests,
            archive: self.archive.clone(),
            own_parts: self.own_parts.clone(),
            stopping: false,
            is_old: false,
            in_kubernetes: std::env::var_os("KUBERNETES_SERVICE_HOST").is_some(),
            upgrade: self.upgrader.report(),
            agents: None,
            patterns: None,
            log_types: None,
            savings: None,
        }
    }

    fn agents(&self) -> Option<AgentsReport> {
        Some(self.metrics.agents_report(&self.transform_rx.borrow()))
    }

    fn patterns(&self) -> Option<PatternsReport> {
        let on = self.transform_rx.borrow().only_new_from.is_some();
        Some(self.patterns.report(on))
    }

    fn log_types(&self) -> Option<LogTypesReport> {
        Some(self.transform_rx.borrow().log_types_report())
    }

    fn savings(&self) -> Option<SavingsReport> {
        Some(self.savings.report())
    }

    fn upgrader(&self) -> Option<&Arc<Upgrader>> {
        Some(&self.upgrader)
    }

    fn apply_policy_bundle(&self, raw_toml: &str) -> Result<(), String> {
        self.reloader.reload_policy_bundle(raw_toml)
    }

    fn keep(&self, settings: KeptSettings) {
        if self.reloader.config_path.is_some() {
            settings.write();
        }
    }

    fn kept(&self) -> Option<(u64, String)> {
        self.kept.clone()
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
    transform_rx: &watch::Receiver<Arc<LiveTransformSnapshot>>,
    patterns: &Arc<Patterns>,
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
                Arc::clone(patterns),
                cfg,
                log_rx,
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

type ColdStore = Option<(Arc<dyn object_store::ObjectStore>, String)>;

/// The leader may be away, and this machine has to go on with what it got from there. Without those
/// settings its logs could go nowhere.
async fn start_with_config_path_inner(
    own: Box<HallowConfig>,
    config_path: Option<PathBuf>,
    cold_store: ColdStore,
) -> std::io::Result<RunningServer> {
    let has_file = config_path.is_some();
    let kept = has_file.then(|| KeptSettings::read(&own.control_plane));
    if let Some(kept) = kept.flatten() {
        let text = &kept.config_toml;
        let cfg = HallowConfig::with_secrets(text, &own.secrets)
            .map(|leader| with_leader(&own, leader, text))
            .and_then(|cfg| cfg.validate().map(|()| cfg));
        let known = (kept.version, kept.sha256.clone());
        let (path, store) = (config_path.clone(), cold_store.clone());
        let started = match cfg {
            Ok(cfg) => Box::pin(start_parts(&own, Box::new(cfg), Some(known), path, store))
                .await
                .map_err(|e| e.to_string()),
            Err(e) => Err(e.to_string()),
        };
        match started {
            Ok(server) => {
                let version = kept.version.to_string();
                obslog::log_event(
                    LogLevel::Info,
                    "started_with_leader_settings",
                    &[("group", &kept.group), ("version", &version)],
                );
                return Ok(server);
            }
            Err(error) => {
                // (they stay for the next start, because a busy port can be free by then)
                let fields = [("source", "state folder"), ("error", error.as_str())];
                obslog::log_event(LogLevel::Error, "leader_settings_failed", &fields);
            }
        }
    }
    Box::pin(start_parts(
        &own,
        own.clone(),
        None,
        config_path,
        cold_store,
    ))
    .await
}

/// `own` are the settings of the file of this machine, and `kept` says which ones of its leader
/// `cfg` has.
#[allow(clippy::too_many_lines)]
async fn start_parts(
    own: &HallowConfig,
    cfg: Box<HallowConfig>,
    kept: Option<(u64, String)>,
    config_path: Option<PathBuf>,
    injected_cold_store: ColdStore,
) -> std::io::Result<RunningServer> {
    let cfg = *cfg;
    apply_logging_config(&cfg.logging);
    let (grpc_tls, http_tls) = init_tls_acceptors(&cfg)?;
    let (exporter_handle, exporter_task) = try_spawn_hot_exporter(&cfg.hot_export)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
    let destinations = Arc::new(
        DestinationRouter::with_secrets(&cfg.destinations, &cfg.secrets, None)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?,
    );
    let destination_metrics = Arc::clone(destinations.metrics());
    let (destinations_tx, destinations_rx) = watch::channel(Arc::clone(&destinations));
    let exporter_handle = exporter_handle.with_reloadable_destinations(destinations_rx.clone());
    let exporter_metrics = Arc::clone(exporter_handle.metrics());
    let initial_transform = LiveTransformSnapshot::build(&cfg, None)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let (cold_pii_tx, cold_pii_rx) = watch::channel(Arc::clone(&initial_transform.pii));
    let (transform_tx, transform_rx) = watch::channel(initial_transform);
    log_warnings(&cfg, &[]);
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
    let (engine_tx, engine_policy_rx) = build_policy_channels(&cfg);

    // Pre-allocate all N shared-nothing arenas & cardinality firewall BEFORE /readyz!
    let cardinality = Arc::new(CardinalityFirewall::new(&cfg.cardinality));
    let proof = cold_handle.as_ref().map(ColdTapHandle::proof);
    if let Some(proof) = proof {
        proof.logs_go_to(cfg.destinations.log_arrivals());
    }
    let proof = proof.filter(|_| cfg.cold_tap.keeps_all()).cloned();
    let patterns = Arc::new(Patterns::new(&cfg.logs, shard_count, proof));
    let (engine_threads, log_tasks) = spawn_all_shards(
        &cfg,
        shard_count,
        trace_rxs,
        log_rxs,
        &engine_policy_rx,
        &transform_rx,
        &patterns,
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
            live: Some(Arc::clone(&capture)),
        },
        &patterns,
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
        pools: Arc::clone(&direct_pools),
        ingest_budget: Arc::clone(&log_ingest_tx.byte_budget),
        max_ingest_bytes: log_ingest_tx.max_ingest_bytes,
        scopes: None,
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
        startup_cfg: own.clone(),
        current_cfg: Mutex::new(cfg.clone()),
        settings: Mutex::new({
            let file = config_path
                .as_deref()
                .and_then(|path| std::fs::read_to_string(path).ok())
                .unwrap_or_default();
            Settings {
                text: file.clone(),
                version: 1,
                file,
            }
        }),
        config_path,
        engine_tx,
        patterns: Arc::clone(&patterns),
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
        capture: Arc::clone(&capture),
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

    let savings = Arc::new(Savings::default());
    let upgrader = Arc::new(Upgrader::new(reloader.config_path.clone()));
    let (worker_agent, worker_agent_task) = if cfg.control_plane.enabled {
        // (an address that means another machine elsewhere is of no use to the leader)
        let ip = admin_addr.ip();
        let admin_host = if ip.is_unspecified() || ip.is_loopback() {
            String::new()
        } else {
            format!("http://{admin_addr}")
        };
        let telemetry: Arc<dyn WorkerTelemetrySource> = Arc::new(ServerWorkerTelemetry {
            worker_id: cfg.control_plane.worker_name(),
            group: cfg.control_plane.worker_group.clone(),
            admin_url: admin_host,
            metrics: Arc::clone(&metrics),
            destinations_rx: destinations_rx.clone(),
            transform_rx: transform_rx.clone(),
            reloader: Arc::clone(&reloader),
            archive: ArchivePlace::of(&cfg.cold_tap),
            own_parts: reloader.own_parts(),
            exporter_metrics: Arc::clone(&exporter_metrics),
            patterns: Arc::clone(&patterns),
            savings: Arc::clone(&savings),
            upgrader: Arc::clone(&upgrader),
            kept,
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
    let (saved_queries, cold_alerts) = kept_by_this_machine(reloader.config_path.is_some());
    let admin = AdminState {
        metrics: Arc::clone(&metrics),
        patterns,
        savings: Arc::clone(&savings),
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
        saved_queries: Arc::new(saved_queries),
        cold_alerts: Arc::new(cold_alerts),
        ui_enabled: cfg.control_plane.ui_enabled,
        stored: Arc::default(),
        access: AdminAccess::of(&cfg),
    };
    let line_task = worker_agent
        .as_ref()
        .map(|agent| {
            // The leader proved who it is, so it needs no admin token.
            let state = AdminState {
                access: AdminAccess::Anyone,
                ..admin.clone()
            };
            let answer = move |req| {
                let state = state.clone();
                async move { Box::pin(handle_admin(req, &state)).await }
            };
            spawn_channel(
                &cfg.control_plane,
                Arc::clone(agent),
                answer,
                shutdown_rx.clone(),
            )
        })
        .transpose()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let mut tasks = spawn_listeners(
        listeners,
        &(grpc_tls, http_tls),
        &ingress_ctx,
        admin,
        cfg.ingress.shutdown_grace_period.as_duration(),
        &shutdown_rx,
    );
    tasks.extend(line_task);
    if cfg.control_plane.enabled || cfg.control_plane.ui_enabled {
        tasks.push(spawn_savings(
            savings,
            Arc::clone(&capture),
            Arc::clone(&reloader),
            Arc::clone(&cold_metrics),
            transform_rx.clone(),
            destinations_rx.clone(),
            shutdown_rx.clone(),
        ));
    }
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
        upgrader,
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

/// The address of the console, and the file that it saves settings in.
fn where_to_go(server: &RunningServer, settings: Option<&Path>) -> String {
    let at = server.admin_addr;
    let host = match at.ip() {
        ip if ip.is_unspecified() => "127.0.0.1".to_owned(),
        std::net::IpAddr::V6(ip) => format!("[{ip}]"),
        std::net::IpAddr::V4(ip) => ip.to_string(),
    };
    let settings = settings.map_or_else(String::new, |file| {
        format!("\nIt saves settings in {}", file.display())
    });
    format!("Console: http://{host}:{}{settings}", at.port())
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

    let server = start_with_config_path(cfg, config_path.clone()).await?;
    handover::close_the_rest();
    let mut ports = None;
    let _ = writeln!(
        stdout,
        "hallow {} listening (grpc={}, http={}, admin={})",
        crate::VERSION,
        server.grpc_addr,
        server.http_addr,
        server.admin_addr
    );
    let _ = writeln!(stdout, "{}", where_to_go(&server, config_path.as_deref()));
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
            () = server.upgrader.ready() => {
                ports = Some(Ports::hold());
                break;
            }
        }
    }
    #[cfg(not(unix))]
    crate::stop::told_to_stop().await;

    server.shutdown().await;
    ports.map_or(Ok(()), |ports: Ports| Err(upgrade::switch(&ports)))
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

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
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

    arena.keep_agents(policy_rx.borrow().keep_agents);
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
                arena.keep_agents(pol.keep_agents);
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
                    exporter.enqueue_once(ExportJob {
                        kind: ExportKind::Traces,
                        payload,
                        item_count: count,
                    });
                }
                sync_shard_metrics(shard_idx, &metrics, &arena, &red, &mut prev_arena, &mut prev_red);
            }
            _ = red_flush.tick() => {
                if let Some(payload) = red.flush_otlp(unix_now_ns()) {
                    exporter.enqueue_once(ExportJob {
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
        exporter.enqueue_once(ExportJob {
            kind: ExportKind::Traces,
            payload,
            item_count: count,
        });
    }
    if let Some(payload) = red.flush_otlp(unix_now_ns()) {
        exporter.enqueue_once(ExportJob {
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
        exporter.enqueue_once(ExportJob {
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

fn send_step_metrics(metrics: Option<Vec<u8>>, exporter: &HotExporterHandle) {
    if let Some(payload) = metrics {
        exporter.enqueue_once(ExportJob {
            kind: ExportKind::Metrics,
            payload: Bytes::from(payload),
            item_count: 1,
        });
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

    /// Takes the next rules. What the steps of the old ones remember is sent first, unless the new ones
    /// go on with it.
    fn reload(
        &mut self,
        next: Arc<LiveTransformSnapshot>,
        batches: &mut LogBatches,
        exporter: &HotExporterHandle,
    ) {
        let vm = PipelineVmState::new(&next.pipelines, Some(&next.pii));
        if !self.vm.has_memory_of(&vm) {
            self.send_memory(batches, exporter);
        }
        self.vm = vm;
        self.pii_cache = next.pii.new_cache();
        self.resource = MaskedPart::default();
        self.scope = MaskedPart::default();
        self.snap = next;
    }

    #[inline]
    fn is_active(&self) -> bool {
        self.snap.pipelines.is_enabled() || self.snap.pii.is_enabled()
    }

    /// Send what the steps remember: metrics, windows that are not over and open sessions.
    fn send_memory(&mut self, batches: &mut LogBatches, exporter: &HotExporterHandle) {
        self.end_sessions(batches, Ending::All);
        send_step_metrics(self.vm.flush_metrics_otlp(unix_now_ns()), exporter);
        send_step_metrics(self.vm.flush_all_windows_otlp(), exporter);
    }

    /// The sessions of `correlate` that ended without a last log, as logs.
    fn end_sessions(&mut self, batches: &mut LogBatches, ending: Ending) {
        let (snap, tape) = (&self.snap, &mut self.tape);
        tape.clear();
        snap.pipelines.end_sessions(
            tape,
            &mut self.vm,
            Some(&snap.pii),
            Some(&snap.lookups),
            unix_now_ns() / 1_000_000,
            ending,
        );
        if tape.is_empty() {
            return;
        }
        for at in 0..tape.len() {
            let Some(event) = tape.event(at).copied().filter(|event| !event.dropped) else {
                continue;
            };
            self.resource_buf.clear();
            encode_transformed_log_record(
                tape,
                at,
                &LogRecordView::default(),
                &LogExtras::default(),
                &mut self.record_buf,
                &mut self.resource_buf,
                &mut self.tmp_any,
                &mut self.tmp_kv,
            );
            let log = EmittedLog {
                raw_resource: &self.resource_buf,
                raw_scope: &[],
                raw_log_record: &self.record_buf,
                again: None,
            };
            let outputs = event.outputs & snap.asked_outputs;
            batches.push(outputs, &snap.outputs, false, &log);
        }
        snap.pipelines.flush_tally(&mut self.vm, Some(&snap.pii));
    }

    fn agents(&self) -> Option<&AgentReducer> {
        self.snap.agents.as_deref()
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
        FieldValue::Json(r) => append_json_as_any(tape.slice(r), tmp_any),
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

/// What an event on the tape has no place for.
#[derive(Default)]
struct LogExtras<'a> {
    /// The `AnyValue` of a body that is not text.
    body: Option<&'a [u8]>,
    event_name: &'a [u8],
    /// The number of dropped attributes and the flags, as they came.
    counts: [&'a [u8]; 2],
}

impl<'a> LogExtras<'a> {
    fn of(record: &'a [u8]) -> Self {
        let mut extras = Self::default();
        let mut end = 0;
        loop {
            let start = end;
            let Some(kind) = next_field(record, &mut end) else {
                return extras;
            };
            let field = &record[start..end];
            let inside = || {
                let mut at = 0;
                let _ = crate::wire::read_tag(field, &mut at);
                crate::wire::read_len_delimited(field, &mut at).unwrap_or_default()
            };
            match kind {
                (5, 2) => {
                    let body = inside();
                    let is_text = matches!(crate::wire::read_tag(body, &mut 0), Ok((1, 2)));
                    extras.body = (!is_text).then_some(body);
                }
                (7, 0) => extras.counts[0] = field,
                (8, 5) => extras.counts[1] = field,
                (12, 2) => extras.event_name = inside(),
                _ => {}
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn encode_transformed_log_record(
    tape: &EventTape,
    ev_idx: usize,
    orig: &LogRecordView<'_>,
    extras: &LogExtras<'_>,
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
    let severity_text = tape.severity_text(ev, orig.severity_number, orig.severity_text);
    if !severity_text.is_empty() {
        append_len_field(3, severity_text, record_buf);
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
    record_buf.extend_from_slice(&extras.counts.concat());
    if !extras.event_name.is_empty() {
        append_len_field(12, extras.event_name, record_buf);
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

/// Put a list, map or bytes on the tape.
fn set_whole(tape: &mut EventTape, event: usize, name: &[u8], value: &[u8]) {
    let text = tape.push_bytes(&value_text(value));
    let is_json = matches!(crate::wire::read_tag(value, &mut 0), Ok((5 | 6, 2)));
    let value = if is_json {
        FieldValue::Json(text)
    } else {
        FieldValue::Str(text)
    };
    let _ = tape.set_field(event, name, value);
}

/// With `masking`, what is inside a list, map or bytes is masked before it is written as one text.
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
                            set_whole(tape, ev_idx, key, &value);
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

/// Packs the logs of a worker into batches. Destinations can ask for logs of some outputs of the
/// pipelines, or for new ones, so other logs are in other batches.
struct LogBatches {
    max_records: usize,
    open: Vec<OpenBatch>,
    ready: Vec<ReadyLogs>,
}

struct OpenBatch {
    /// The outputs, as bits and by name.
    of: u64,
    /// The logs are like others before them. That is an output too, with the name [`REPEATS`].
    is_repeat: bool,
    outputs: Arc<[Arc<str>]>,
    framer: LogBatchFramer,
}

struct ReadyLogs {
    logs: Bytes,
    count: usize,
    outputs: Arc<[Arc<str>]>,
}

impl OpenBatch {
    fn finish(&mut self, ready: &mut Vec<ReadyLogs>) {
        if let Some((logs, count)) = self.framer.take_batch() {
            let outputs = Arc::clone(&self.outputs);
            ready.push(ReadyLogs {
                logs,
                count,
                outputs,
            });
        }
    }
}

impl LogBatches {
    fn new(max_records: usize) -> Self {
        Self {
            max_records,
            open: vec![OpenBatch {
                of: 0,
                is_repeat: false,
                outputs: Arc::new([]),
                framer: LogBatchFramer::new(max_records),
            }],
            ready: Vec::with_capacity(16),
        }
    }

    /// Add a log with the outputs `of`, whose names are in `names`.
    fn push(&mut self, of: u64, names: &[Arc<str>], is_repeat: bool, log: &EmittedLog<'_>) {
        let is_same = |batch: &OpenBatch| batch.of == of && batch.is_repeat == is_repeat;
        let open = self.open.iter().position(is_same);
        let at = open.unwrap_or_else(|| {
            let names = names.iter().enumerate().take(MAX_OUTPUTS);
            let outputs = names.filter(|(idx, _)| of >> idx & 1 == 1);
            let outputs = outputs.map(|(_, name)| Arc::clone(name));
            self.open.push(OpenBatch {
                of,
                is_repeat,
                outputs: outputs.chain(is_repeat.then(|| REPEATS.into())).collect(),
                framer: LogBatchFramer::new(self.max_records),
            });
            self.open.len() - 1
        });
        let batch = &mut self.open[at];
        batch.framer.push(log);
        if batch.framer.should_flush() {
            batch.finish(&mut self.ready);
        }
    }

    /// All logs so far are ready to be sent.
    fn finish(&mut self) {
        for batch in &mut self.open {
            batch.finish(&mut self.ready);
        }
    }

    /// Finish, before the outputs get other names.
    fn forget_outputs(&mut self) {
        self.finish();
        self.open.truncate(1);
    }

    fn bytes(&self) -> usize {
        let ready: usize = self.ready.iter().map(|batch| batch.logs.len()).sum();
        let open = self.open.iter().map(|batch| batch.framer.pending_bytes());
        ready + open.sum::<usize>()
    }
}

/// Finished logs that a worker may hold before it has to send them.
const MAX_PENDING_LOG_BYTES: usize = 64 * 1024 * 1024;

/// Transform the `logs` after the first `skip`, and look for those that are new if there is
/// `news`. Stops when `unwind` made so much of them that it has to be sent first, and returns the number
/// of logs that are done.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn process_log_shard_batch(
    logs: &[u8],
    skip: usize,
    news: &mut Option<Session>,
    batches: &mut LogBatches,
    tx_ctx: &mut LogShardTransformCtx,
    metrics: &RuntimeMetrics,
) -> Option<usize> {
    let active = tx_ctx.is_active();
    let keeps_agents = tx_ctx.snap.agents.is_some();
    let reads_source = tx_ctx.snap.pipelines.reads_source()
        || news.as_ref().is_some_and(Session::always_send_reads_source);
    let clock_ms = crate::sources::unix_now_ns() / 1_000_000;
    let (mut seen, mut stopped_at, mut count) = (0, None, 0);
    let mut send = |log: &LogRecordView<'_>,
                    tape: Option<(&EventTape, usize)>,
                    batches: &mut LogBatches,
                    of: u64,
                    names: &[_]| {
        count += 1;
        let is_new = match news {
            Some(news) if !(keeps_agents && is_agent_log(log.raw_log_record)) => news
                .see_with_tape(
                    &LogOf {
                        service: log.service_name,
                        severity: log.severity_number,
                        timestamp_ns: log.time_unix_nano,
                        text: log.body,
                        fields: &LogFields::of(log),
                        outputs: of,
                    },
                    tape,
                ),
            _ => Seen::New,
        };
        let log = EmittedLog {
            raw_resource: log.raw_resource,
            raw_scope: log.raw_scope,
            raw_log_record: log.raw_log_record,
            again: match is_new {
                Seen::Again(again) => Some(again),
                Seen::New | Seen::Repeat => None,
            },
        };
        batches.push(of, names, is_new == Seen::Repeat, &log);
    };
    let res = scan_export_logs_request(logs, |log| {
        seen += 1;
        if seen <= skip || stopped_at.is_some() {
            return;
        }
        if !active {
            send(&log, None, batches, 0, &[]);
            return;
        }

        let (pii, cache) = (&tx_ctx.snap.pii, &mut tx_ctx.pii_cache);
        let mut extras = LogExtras::of(log.raw_log_record);
        let body = extras.body.map_or(Cow::Borrowed(log.body), |body| {
            let body = pii.mask_inside(b"body", body, cache).unwrap_or_default();
            Cow::Owned(value_text(&body).into_owned())
        });
        tx_ctx.tape.clear();
        let ev_idx = tx_ctx.tape.push_event(
            EventKind::Log,
            log.time_unix_nano,
            log.severity_number,
            log.service_name,
            &body,
        );
        if reads_source {
            tx_ctx
                .tape
                .set_source(ev_idx, full_source_of(log.raw_scope));
        }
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
            if !outcome.changed && tx_ctx.snap.pii.is_enabled() {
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
        let event_name = pii.mask_field(b"event_name", extras.event_name, cache);
        let event_name = event_name.unwrap_or_default();
        extras.event_name = &event_name;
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
                &extras,
                &mut tx_ctx.record_buf,
                &mut tx_ctx.resource_buf,
                &mut tx_ctx.tmp_any,
                &mut tx_ctx.tmp_kv,
            );
            let transformed = LogRecordView {
                time_unix_nano: ev_meta.timestamp_ns,
                observed_time_unix_nano: log.observed_time_unix_nano,
                severity_number: ev_meta.severity,
                severity_text: tx_ctx.tape.severity_text(
                    &ev_meta,
                    log.severity_number,
                    log.severity_text,
                ),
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
            let outputs = ev_meta.outputs & tx_ctx.snap.asked_outputs;
            send(
                &transformed,
                Some((&tx_ctx.tape, out_idx)),
                batches,
                outputs,
                &tx_ctx.snap.outputs,
            );
        }
        if out_len > 1 && batches.bytes() > MAX_PENDING_LOG_BYTES {
            stopped_at = Some(seen);
        }
    });
    metrics.logs_ingested.fetch_add(count, Ordering::Relaxed);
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

async fn send_logs(
    exporter: &HotExporterHandle,
    agents: Option<&AgentReducer>,
    metrics: &RuntimeMetrics,
    batches: &mut LogBatches,
) {
    batches.finish();
    for batch in batches.ready.drain(..) {
        let mut payload = batch.logs;
        let mut rest = None;
        if let Some(agents) = agents {
            let reduced = agents.reduce(Signal::Logs, &batch.outputs, payload);
            payload = reduced.payload;
            rest = Some((agents, reduced.rest));
        }
        let job = ExportJob {
            kind: ExportKind::Logs,
            payload,
            item_count: batch.count,
        };
        let is_sent = exporter
            .enqueue_outputs_backpressured(job, &batch.outputs)
            .await;
        if let Some((agents, rest)) = rest
            && is_sent
        {
            agents.commit(rest, &metrics.agents);
        }
    }
}

/// What a log worker makes of `payload` with nothing on but masking, pipelines and `news`: the logs, and
/// those that are like others before them.
#[cfg(test)]
pub(crate) fn run_log_worker(
    payload: &[u8],
    pii: &Arc<PiiFirewall>,
    rules: &HallowConfig,
    before: Option<&PipelineEngine>,
    news: &mut Option<Session>,
) -> [Bytes; 2] {
    let mut snap = LiveTransformSnapshot::build(rules, before).unwrap();
    Arc::get_mut(&mut snap).unwrap().pii = Arc::clone(pii);
    let mut batches = LogBatches::new(usize::MAX);
    let stopped_at = process_log_shard_batch(
        payload,
        0,
        news,
        &mut batches,
        &mut LogShardTransformCtx::new(snap),
        &RuntimeMetrics::with_shards(1),
    );
    assert_eq!(stopped_at, None);
    batches.finish();
    let mut made = [Bytes::new(), Bytes::new()];
    for batch in batches.ready {
        let to = &mut made[usize::from(!batch.outputs.is_empty())];
        assert!(to.is_empty());
        *to = batch.logs;
    }
    made
}

/// Makes of logs from the archive what the rules make of logs that come in now.
struct StoredRules {
    ctx: LogShardTransformCtx,
    batches: LogBatches,
    metrics: RuntimeMetrics,
}

impl StoredRules {
    /// The rules of `cfg`, with counts of their own: these logs are counted already.
    fn new(cfg: &HallowConfig) -> Result<Self, String> {
        Ok(Self {
            ctx: LogShardTransformCtx::new(LiveTransformSnapshot::build(cfg, None)?),
            batches: LogBatches::new(cfg.logs.batch_max_records),
            metrics: RuntimeMetrics::with_shards(1),
        })
    }

    fn apply(&mut self, logs: &[u8]) -> Vec<RuledLogs> {
        let mut next = Some(0);
        while let Some(done) = next {
            next = process_log_shard_batch(
                logs,
                done,
                &mut None,
                &mut self.batches,
                &mut self.ctx,
                &self.metrics,
            );
        }
        self.batches.finish();
        let made = self.batches.ready.drain(..);
        made.map(|ReadyLogs { logs, outputs, .. }| RuledLogs { logs, outputs })
            .collect()
    }
}

fn spawn_log_worker(
    shard_idx: usize,
    patterns: Arc<Patterns>,
    cfg: &HallowConfig,
    mut log_rx: mpsc::Receiver<LogShardBatch>,
    mut transform_rx: watch::Receiver<Arc<LiveTransformSnapshot>>,
    exporter: HotExporterHandle,
    metrics: Arc<RuntimeMetrics>,
) -> JoinHandle<()> {
    let batch_max = cfg.logs.batch_max_records;
    tokio::spawn(async move {
        let mut batches = LogBatches::new(batch_max);
        let mut tx_ctx = LogShardTransformCtx::new(Arc::clone(&transform_rx.borrow_and_update()));
        let mut tick_interval = tokio::time::interval(Duration::from_millis(50));
        tick_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                Ok(()) = transform_rx.changed() => {
                    let next_snap = Arc::clone(&transform_rx.borrow_and_update());
                    tx_ctx.reload(next_snap, &mut batches, &exporter);
                    batches.forget_outputs();
                }
                maybe_batch = log_rx.recv() => {
                    let Some(first) = maybe_batch else {
                        break;
                    };
                    let always_from = tx_ctx.snap.only_new_from;
                    let mut news = always_from.map(|from| Session::new(&patterns, from, false));
                    let mut next = Some(first);
                    for _ in 0..8 {
                        let Some(batch) = next.take().or_else(|| log_rx.try_recv().ok()) else {
                            break;
                        };
                        let mut done = 0;
                        while let Some(stopped_at) = process_log_shard_batch(
                            &batch.payload,
                            done,
                            &mut news,
                            &mut batches,
                            &mut tx_ctx,
                            &metrics,
                        ) {
                            done = stopped_at;
                            send_logs(&exporter, tx_ctx.agents(), &metrics, &mut batches).await;
                        }
                        if batches.ready.len() >= 4 {
                            break;
                        }
                    }
                    drop(news);
                    tx_ctx.end_sessions(&mut batches, Ending::Evicted);
                    send_logs(&exporter, tx_ctx.agents(), &metrics, &mut batches).await;
                }
                _ = tick_interval.tick() => {
                    tx_ctx.end_sessions(&mut batches, Ending::Expired);
                    send_logs(&exporter, tx_ctx.agents(), &metrics, &mut batches).await;
                    if shard_idx == 0 {
                        let now = unix_now_ns();
                        send_step_metrics(tx_ctx.vm.flush_metrics_otlp(now), &exporter);
                        let (known, evicted) = patterns.counts();
                        metrics.log_patterns.store(known as u64, Ordering::Relaxed);
                        metrics.log_patterns_evicted.store(evicted, Ordering::Relaxed);
                    }
                }
            }
        }
        tx_ctx.send_memory(&mut batches, &exporter);
        send_logs(&exporter, tx_ctx.agents(), &metrics, &mut batches).await;
    })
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
    let builder = accept::http_server();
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
                (stream, _, place) = accept::client(&listener) => {
                    let conn_ctx = ctx.clone();
                    let acceptor = tls.load();
                    let conn_shutdown = shutdown_rx.clone();
                    let handle = tokio::spawn(async move {
                        let svc = service_fn(move |req| {
                            handle_http_otlp(req, conn_ctx.clone())
                        });
                        let _place = place;
                        if let Some(acc) = acceptor {
                            if let Some(stream) = accept::tls(&acc, stream, "http").await {
                                serve_auto_graceful(
                                    TokioIo::new(stream),
                                    svc,
                                    conn_shutdown,
                                    grace_period,
                                )
                                .await;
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
                let pii = Arc::clone(&ctx.transform_rx.borrow().pii);
                ctx.capture.tap_otlp_traces(&bytes, &pii);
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
            Comes::Again,
            ctx.cold_tap.as_ref(),
            &ctx.transform_rx,
            &ctx.cardinality,
            &ctx.exporter,
            &ctx.metrics,
        ),
        ExportKind::Logs | ExportKind::EncodedLogs => {
            let dstate = Arc::clone(&*ctx.direct.state_rx.borrow());
            let is_of_agent =
                ctx.transform_rx.borrow().agents.is_some() && has_agent_logs(&payload);
            if dstate.is_active() && !is_of_agent {
                return if dispatch_otlp_logs_direct(&payload, &dstate, &ctx.direct).await {
                    DispatchOutcome::Accepted
                } else {
                    DispatchOutcome::Backpressure("log_ingest_queue_saturated")
                };
            }
            if ctx.capture.is_active() {
                ctx.capture.tap_otlp_logs(&payload, &dstate.pii);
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
                (stream, _, place) = accept::client(&listener) => {
                    let conn_ctx = ctx.clone();
                    let acceptor = tls.load();
                    let conn_shutdown = shutdown_rx.clone();
                    let handle = tokio::spawn(async move {
                        let svc = service_fn(move |req| {
                            handle_grpc_otlp(req, conn_ctx.clone())
                        });
                        let _place = place;
                        if let Some(acc) = acceptor {
                            if let Some(stream) = accept::tls(&acc, stream, "grpc").await {
                                serve_h2_graceful(
                                    TokioIo::new(stream),
                                    svc,
                                    conn_shutdown,
                                    grace_period,
                                )
                                .await;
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
    patterns: Arc<Patterns>,
    savings: Arc<Savings>,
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
    stored: Arc<StoredSender>,
    ui_enabled: bool,
    access: AdminAccess,
}

/// Who may read the logs and change the settings here over the network.
#[derive(Clone)]
enum AdminAccess {
    /// Whoever gets here.
    Anyone,
    Token(Arc<str>),
    /// Only programs on this computer, and why.
    OnlyHere(&'static str),
    /// Somebody else, where only programs on this computer may.
    Refused(&'static str),
}

impl AdminAccess {
    fn of(cfg: &HallowConfig) -> Self {
        let ingress = &cfg.ingress;
        if let Some(token) = ingress.resolve_admin_token() {
            Self::Token(token.into())
        } else if !ingress.admin_auth_token_env.trim().is_empty() {
            Self::OnlyHere("the variable that ingress.admin_auth_token_env names is not set here\n")
        } else if cfg.control_plane.enabled {
            Self::OnlyHere(
                "this machine has a leader, so use the console there. To use the one here, set \
                 ingress.admin_auth_token_env\n",
            )
        } else {
            Self::Anyone
        }
    }

    fn for_peer(self, peer: std::net::IpAddr) -> Self {
        match self {
            Self::OnlyHere(why) if !peer.to_canonical().is_loopback() => Self::Refused(why),
            access => access,
        }
    }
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
                (stream, peer) = accept::any(&listener) => {
                    let mut st = state.clone();
                    st.access = st.access.for_peer(peer.ip());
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
    match &state.access {
        AdminAccess::Token(expected) if !is_bearer_authorized(req.headers(), expected) => {
            let mut resp = admin_text(StatusCode::UNAUTHORIZED, "unauthorized\n");
            resp.headers_mut()
                .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
            Some(resp)
        }
        AdminAccess::Refused(why) => Some(admin_text(StatusCode::FORBIDDEN, why)),
        _ => None,
    }
}

fn render_standalone_overview_json(state: &AdminState) -> String {
    let snap = Arc::clone(&state.transform_rx.borrow());
    let logs_in = state.metrics.logs_ingested.load(Ordering::Relaxed);
    let spans_in = state.metrics.spans_ingested.load(Ordering::Relaxed);
    let logs_held_back = state.metrics.held_back(&state.exporter_metrics);
    let traces_dropped = state.metrics.traces_dropped_healthy.load(Ordering::Relaxed);
    let pii_metrics = snap.pii.metrics();
    let pii_redactions = pii_metrics.redactions_total.load(Ordering::Relaxed);
    let pii_by_kind = pii_metrics.by_kind().to_json();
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
        logs_folded: logs_held_back,
        logs_summaries: 0,
        rules_dropped: snap
            .pipelines
            .metrics()
            .events_dropped
            .load(Ordering::Relaxed),
        unrouted: state.metrics.unrouted(&state.exporter_metrics),
        traces_dropped,
        ..Default::default()
    });
    format!(
        "{{\"mode\":\"standalone\",\"version\":\"{}\",\"workers_total\":1,\"workers_healthy\":1,\"workers_stale\":0,\"groups_total\":0,\"active_alerts\":0,\"logs_ingested\":{},\"spans_ingested\":{},\"logs_held_back\":{logs_held_back},\"logs_folded\":{logs_held_back},\"traces_dropped\":{},\"pii_redactions\":{},\"pii_by_kind\":{pii_by_kind},\"dest_events_sent\":{},\"dest_failures\":{},\"dest_dlq_written\":{},\"events_received\":{},\"events_removed\":{},\"hot_reduction_pct\":{:.2}}}",
        crate::VERSION,
        logs_in,
        spans_in,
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

/// The folder this machine stores logs in, for the console's search.
fn archives_json(cfg: &HallowConfig) -> String {
    let Some(place) = ArchivePlace::of(&cfg.cold_tap) else {
        return "{\"archives\":[]}".to_owned();
    };
    let mut out = String::from("{\"archives\":[{\"group\":");
    push_json_str(&mut out, &cfg.control_plane.worker_group);
    out.push(',');
    place.write_json_fields(&mut out);
    out.push_str("}]}");
    out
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
            ",\"events_sent\":{},\"batches_sent\":{},\"bytes_sent\":{},\"failures\":{},\"dlq_written\":{},\"dlq_replayed\":{},\"failovers\":{},\"failing_ms\":{},\"refused\":{},\"lost\":{},\"held_back\":{},\"problem\":",
            m.events_sent.load(Ordering::Relaxed),
            m.batches_sent.load(Ordering::Relaxed),
            m.bytes_sent.load(Ordering::Relaxed),
            m.failures.load(Ordering::Relaxed),
            m.dlq_written.load(Ordering::Relaxed),
            m.dlq_replayed.load(Ordering::Relaxed),
            m.failovers.load(Ordering::Relaxed),
            m.failing_ms(),
            m.refused_events.load(Ordering::Relaxed),
            m.dropped_events.load(Ordering::Relaxed),
            m.held_back_events.load(Ordering::Relaxed)
        );
        push_json_str(&mut out, &m.last_problem());
        out.push('}');
    }
    out.push_str("],\"stopped\":[");
    let cfg = state.reloader.current_config();
    crate::destinations::push_stopped(&mut out, "", &cfg.destinations.destinations);
    let keep_all = u8::from(cfg.cold_tap.keeps_all());
    let _ = write!(
        out,
        "],\"groups\":[{{\"name\":\"\",\"machines\":1,\"keep_all\":{keep_all}}}]}}"
    );
    out
}

/// The HTTP API, with the access of whoever asked.
fn api_for_assistant(state: &AdminState) -> mcp::Api {
    let state = state.clone();
    Arc::new(move |req| {
        let state = state.clone();
        Box::pin(async move { handle_admin(req, &state).await })
    })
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

    if path == mcp::PATH {
        if let Some(unauth) = check_admin_auth(&req, state) {
            return unauth;
        }
        return mcp::answer(req, false, api_for_assistant(state)).await;
    }
    if path == "/-/dlq/replay" || path == "/api/v1/dlq/replay" {
        return handle_admin_dlq_replay(req, state).await;
    }
    if path == "/api/v1/stored/send" {
        return handle_send_stored(&req, state).await;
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
        let mut parsed = match parse_preview_request_json(raw) {
            Ok(r) => r,
            Err(msg) => return json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
        };
        parsed.add_live_logs(&state.capture).await;
        return match PreviewEngine::run(&parsed) {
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
        let running = state.reloader.current_config();
        return crate::control::api::handle_connection_test_body(&body, Some(&running))
            .await
            .0;
    }
    if path == "/api/v1/found" {
        if req.method() != Method::POST {
            return admin_text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        }
        if let Some(unauth) = check_admin_auth(&req, state) {
            return unauth;
        }
        let running = state.reloader.current_config();
        let found = crate::control::found::found_json(&running).await;
        return json_resp(StatusCode::OK, found);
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
    if path == "/api/v1/config/settings" {
        return match (req.method(), check_admin_auth(&req, state)) {
            (_, Some(unauth)) => unauth,
            (&Method::GET, None) => json_resp(StatusCode::OK, state.reloader.settings_json()),
            _ => admin_text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed"),
        };
    }
    if [
        "/api/v1/config/plan",
        "/api/v1/config/apply",
        "/api/v1/packs/install",
    ]
    .contains(&path.as_str())
    {
        if req.method() != Method::POST {
            return admin_text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
        }
        if let Some(unauth) = check_admin_auth(&req, state) {
            return unauth;
        }
        let Ok(body) = read_bounded_body(req.into_body(), MAX_RELOAD_BODY_BYTES).await else {
            return json_resp(
                StatusCode::BAD_REQUEST,
                json_error("the settings are too large"),
            );
        };
        let change = ChangeRequest::parse(&body).map_err(ChangeError::from);
        return change_resp(change.and_then(|change| {
            if path.ends_with("/plan") {
                state.reloader.plan_json(&change)
            } else {
                state.reloader.apply_change(&change)
            }
        }));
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
            if let Some(types) = snap.pipelines.log_types() {
                types.render_prometheus(&mut body);
            }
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
        "/api/v1/archives" => json_resp(
            StatusCode::OK,
            archives_json(&state.reloader.current_config()),
        ),
        "/api/v1/config" => json_resp(StatusCode::OK, state.reloader.active_config_json()),
        "/api/v1/packs" => json_resp(StatusCode::OK, crate::control::packs::packs_catalog_json()),
        "/api/v1/overview" => json_resp(StatusCode::OK, render_standalone_overview_json(state)),
        "/api/v1/destinations" => {
            json_resp(StatusCode::OK, render_standalone_destinations_json(state))
        }
        "/api/v1/agents" => {
            let report = state.metrics.agents_report(&state.transform_rx.borrow());
            json_resp(StatusCode::OK, report.json().to_string())
        }
        "/api/v1/patterns" => {
            let on = state.transform_rx.borrow().only_new_from.is_some();
            json_resp(StatusCode::OK, patterns_json(&[state.patterns.report(on)]))
        }
        "/api/v1/savings" => {
            let group = GroupSavings::of("", &[state.savings.report()]);
            json_resp(StatusCode::OK, savings_json(&[group]))
        }
        "/api/v1/log-types" => {
            let report = state.transform_rx.borrow().log_types_report();
            json_resp(StatusCode::OK, log_types_json(&[report]))
        }
        "/api/v1/capture" => handle_capture_snapshot(&state.capture, query.as_deref()).await,
        "/api/v1/capture/stream" => handle_capture_sse(&state.capture, query.as_deref()),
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

/// How long an answer waits for the end. Tools with alerts do not wait much longer.
const STORED_ANSWER: Duration = Duration::from_secs(8);

/// Send logs of the archive to a destination, like an alert may ask for. That goes on after the answer
/// if it takes longer.
async fn handle_send_stored(req: &Request<Incoming>, state: &AdminState) -> Response<ControlBody> {
    if req.method() != Method::POST {
        return admin_text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }
    if let Some(unauth) = check_admin_auth(req, state) {
        return unauth;
    }
    let bad = |msg: &str| json_resp(StatusCode::BAD_REQUEST, json_error(msg));
    let ask = match SendStored::parse(parse_query_params(req.uri().query())) {
        Ok(ask) => ask,
        Err(msg) => return bad(&msg),
    };
    let Some(archive) = state.reloader.archive.clone() else {
        return bad("this machine does not store its logs: [cold_tap] is off");
    };
    let cfg = state.reloader.current_config();
    let mut rules = match StoredRules::new(&cfg) {
        Ok(rules) => rules,
        Err(msg) => return bad(&msg),
    };
    let tap = state.reloader.startup_cfg.archive();
    let router = Arc::clone(&*state.destinations_rx.borrow());
    let sender = Arc::clone(&state.stored);
    // (reading files is work for a thread of its own)
    let job = tokio::task::spawn_blocking(move || {
        tokio::runtime::Handle::current().block_on(async move {
            archive.store_now(STORED_ANSWER / 2).await;
            let apply = |logs: &Bytes| rules.apply(logs);
            let done = sender.send(&ask, &tap, &router, &cfg.logs, apply).await;
            let (level, result) = match &done {
                Ok(report) if report.failed + report.unreadable == 0 => {
                    (LogLevel::Info, report.to_json())
                }
                Ok(report) => (LogLevel::Warn, report.to_json()),
                Err(msg) => (LogLevel::Warn, msg.clone()),
            };
            let about = [("dest", ask.destination.as_str()), ("result", &result)];
            obslog::log_event(level, "stored_logs_sent", &about);
            done
        })
    });
    match tokio::time::timeout(STORED_ANSWER, job).await {
        Ok(Ok(Ok(report))) => json_resp(StatusCode::OK, report.to_json()),
        Ok(Ok(Err(msg))) => bad(&msg),
        Ok(Err(_)) => json_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            json_error("sending stopped because of an error"),
        ),
        Err(_) => json_resp(StatusCode::ACCEPTED, "{\"running\":true}".to_owned()),
    }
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
    fn metrics_that_are_thinned_out_are_masked() {
        let cfg: HallowConfig = toml::from_str(
            "[pii]\nenabled = true\n[metric_transforms]\nenabled = true\n\
             [[metric_transforms.rules]]\ntype = 'downsample'\nmatch_name = '^cpu'\n\
             aggregation = 'max'\n",
        )
        .unwrap();
        let snap = LiveTransformSnapshot::build(&cfg, None).unwrap();
        let mut metrics = crate::sources::OtlpMetricBatchEncoder::new("test", b"svc");
        let labels: [(&[u8], &[u8]); 1] = [(b"user", b"alice@example.com")];
        metrics.push_gauge_or_sum(b"cpu", false, 1_000_000_000, 1.0, &labels);
        let (payload, _) = metrics.finish().unwrap();
        let now = snap
            .metric_transforms
            .process_otlp_metrics(&payload, 1_000)
            .unwrap();
        assert!(now.is_none_or(|now| !String::from_utf8_lossy(&now).contains("alice")));
        let later: Vec<Bytes> = snap.thinned_metrics(1_000, true).collect();
        let later = String::from_utf8_lossy(&later.concat()).into_owned();
        assert!(later.contains("cpu") && later.contains("user"), "{later}");
        assert!(!later.contains("alice"), "{later}");
    }

    #[tokio::test]
    async fn what_nobody_sends_again_goes_to_everybody_with_room() {
        let cfg = HallowConfig::default();
        let (_settings, rx) = watch::channel(LiveTransformSnapshot::build(&cfg, None).unwrap());
        let cardinality = CardinalityFirewall::new(&cfg.cardinality);
        let metrics = RuntimeMetrics::default();
        let (silent, _) = crate::test_server::start_with(|_| (0, String::new())).await;
        let export = |queue_capacity| {
            let cfg = crate::config::HotExportConfig {
                endpoint: silent.clone(),
                queue_capacity,
                ..Default::default()
            };
            try_spawn_hot_exporter(&cfg).unwrap()
        };
        let ((full, one), (free, two)) = (export(1), export(100));
        let dir = std::env::temp_dir().join(format!("hallow-once-{}", unix_now_ns()));
        let archive = |name: &str| {
            let cfg = crate::config::ColdTapConfig {
                enabled: true,
                destination: format!("file://{}", dir.join(name).display()),
                on_backpressure: name.to_owned(),
                ..Default::default()
            };
            crate::cold::spawn_cold_tap(cfg).unwrap()
        };
        let ((drops, writer), (blocks, _other)) = (archive("drop"), archive("block"));
        let mut batch = crate::sources::OtlpMetricBatchEncoder::new("test", b"svc");
        batch.push_gauge_or_sum(b"cpu", false, 1_000_000_000, 1.0, &[]);
        let (payload, _) = batch.finish().unwrap();
        let send = |comes, cold: Option<&ColdTapHandle>, exporter: &HotExporterHandle| {
            let batch = payload.clone();
            let done = dispatch_metrics_with_cold(
                batch,
                comes,
                cold,
                &rx,
                &cardinality,
                exporter,
                &metrics,
            );
            matches!(done, DispatchOutcome::Accepted)
        };
        while send(Comes::Again, None, &full) {
            tokio::task::yield_now().await;
        }
        assert!(!send(Comes::Once, None, &full));
        // The archive has room, and who sends it again must not put it there twice.
        assert!(!send(Comes::Again, Some(&drops), &full));
        assert!(send(Comes::Once, Some(&drops), &full));
        // Or only the archive is full.
        let all = blocks.try_reserve_metrics(usize::MAX).unwrap();
        assert!(!send(Comes::Again, Some(&blocks), &free));
        assert!(send(Comes::Once, Some(&blocks), &free));
        assert!(!send(Comes::Once, Some(&blocks), &full));
        drop(all);
        let written = Arc::clone(drops.metrics());
        drop(drops);
        writer.await.unwrap();
        assert_eq!(written.metrics_written.load(Ordering::Relaxed), 1);
        one.abort();
        two.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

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
                LiveTransformSnapshot::build(&HallowConfig::default(), None).unwrap(),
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

        // One that is larger than the whole queue goes through when nothing else is in it.
        assert!(!router.try_send(Bytes::from(vec![5u8; 5000])));
        while rx.try_recv().is_ok() {}
        assert!(router.try_send(Bytes::from(vec![5u8; 5000])));
        assert!(!router.try_send(Bytes::from(vec![6u8; 1])));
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

    /// The console offers these parts, so a machine must not leave one of them out.
    #[test]
    fn every_part_that_a_leader_sends_is_taken() {
        let parts = [
            ("agents", "enabled = true"),
            ("arena", "decision_wait = \"7s\""),
            ("cardinality", "enabled = false"),
            ("destinations", "enabled = true"),
            ("log_types", "enabled = true"),
            ("logging", "level = \"error\""),
            ("logs", "enabled = true"),
            ("lookups", "geoip_city_mmdb = \"/city.mmdb\""),
            ("metric_transforms", "enabled = true"),
            ("pii", "enabled = true"),
            ("pipelines", "enabled = true"),
            ("red_metrics", "enabled = false"),
            ("sampling", "keep_errors = false"),
            ("secrets", "vault_addr = \"http://vault\""),
            ("sources", "syslog = { enabled = true }"),
        ];
        assert_eq!(
            parts.map(|(part, _)| part),
            crate::control::change::FROM_LEADER
        );
        for (part, setting) in parts {
            let text = format!("[{part}]\n{setting}\n");
            let sent: HallowConfig = toml::from_str(&text).unwrap();
            let mut now = HallowConfig::default();
            assert!(sent != now, "{part}: the setting is the default");
            let table: toml::Table = toml::from_str(&text).unwrap();
            take_live(&mut now, sent.clone(), &toml::Table::new(), &table, false);
            assert!(now == sent, "{part} is left out");
        }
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
[sources.windows_events]
service_name = "s18"
[[sources.collectors]]
name = "c1"
[sources.more.dmz.syslog]
default_service = "s19"
"#;
        let mut tbl: toml::Table = toml::from_str(raw).unwrap();
        let more = tbl["sources"]["more"].as_table_mut().unwrap();
        more.insert("gone".to_owned(), toml::Value::Table(toml::Table::new()));
        let parsed = HallowConfig::from_toml_str(raw).unwrap();
        let mut dst = crate::sources::SourcesConfig::default();
        for name in ["gone", "own"] {
            dst.more
                .insert(name.to_owned(), parsed.sources.more["dmz"].clone());
        }
        merge_sources_partial(
            &mut dst,
            &parsed.sources,
            tbl["sources"].as_table().unwrap(),
        );
        assert_eq!(dst.syslog.default_service, "s1");
        assert_eq!(dst.nats.default_service, "s12");
        assert_eq!(dst.files.default_service, "s17");
        assert_eq!(dst.windows_events.service_name, "s18");
        assert_eq!(dst.collectors.len(), 1);
        assert_eq!(dst.more["dmz"].syslog.default_service, "s19");
        assert_eq!(dst.more.keys().collect::<Vec<_>>(), ["dmz", "own"]);
    }

    #[test]
    fn logs_go_to_the_next_worker_that_has_room() {
        let (tx0, mut rx0) = mpsc::channel(2);
        let (tx1, mut rx1) = mpsc::channel(2);
        let router = LogIngestRouter {
            shards: Arc::from([tx0, tx1]),
            next_shard: Arc::default(),
            byte_budget: Arc::new(Semaphore::new(1024)),
            max_ingest_bytes: 1024,
            destinations: None,
            cold_tap: None,
        };
        let send = |log: &'static [u8]| router.try_send(Bytes::from_static(log));
        assert!([b"1", b"2", b"3", b"4"].into_iter().all(|log| send(log)));
        assert!(!send(b"5"));
        for (rx, expected) in [(&mut rx0, [b"1", b"3"]), (&mut rx1, [b"2", b"4"])] {
            for log in expected {
                assert_eq!(rx.try_recv().unwrap().payload.as_ref(), log);
            }
        }
        // One that is stuck does not stop the others.
        assert!(send(b"6") && send(b"7"));
        while rx1.try_recv().is_ok() {}
        assert!(send(b"8") && send(b"9") && send(b"a") && !send(b"b"));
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
                    let _ = accept::http_server()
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

    #[tokio::test]
    async fn standalone_overview_reports_pii_by_kind() {
        let mut cfg = HallowConfig::default();
        cfg.apply_edge_profile();
        cfg.hot_export.enabled = false;
        cfg.pii.enabled = true;
        cfg.pii.detect_ipv4 = true;
        cfg.pii.detect_phone = true;
        cfg.pii.custom_rules.push(crate::pii::CustomPiiRule {
            name: "cust".to_owned(),
            pattern: r"\bCUST-\d{4}\b".to_owned(),
            ..Default::default()
        });
        cfg.ingress.grpc_addr = SocketAddr::from(([127, 0, 0, 1], 0));
        cfg.ingress.http_addr = SocketAddr::from(([127, 0, 0, 1], 0));
        cfg.ingress.admin_addr = SocketAddr::from(([127, 0, 0, 1], 0));

        let srv = start(cfg).await.unwrap();
        let client =
            crate::tls::build_http_client(&crate::config::ClientTlsConfig::default(), false)
                .unwrap();

        let mut enc = crate::sources::OtlpLogBatchEncoder::new("test");
        enc.push_record(
            b"checkout",
            1_700_000_000_000_000_000,
            9,
            b"INFO",
            b"user=alice@example.com ssn=123-45-6789 ip=10.0.0.1 phone=555-123-4567 id=CUST-9999",
            &[],
        );
        let (wire, _) = enc.finish().unwrap();
        let post = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{}/v1/logs", srv.http_addr))
            .header(CONTENT_TYPE, "application/x-protobuf")
            .body(Full::new(wire))
            .unwrap();
        assert_eq!(client.request(post).await.unwrap().status(), StatusCode::OK);

        let deadline = Instant::now() + Duration::from_secs(3);
        let mut body = serde_json::Value::Null;
        while Instant::now() < deadline {
            let resp = client
                .request(
                    Request::builder()
                        .method(Method::GET)
                        .uri(format!("http://{}/api/v1/overview", srv.admin_addr))
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            body = serde_json::from_slice(&bytes).unwrap();
            if body["pii_by_kind"]["custom"] == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(body["pii_redactions"], 5);
        assert_eq!(
            body["pii_by_kind"],
            serde_json::json!({
                "email": 1,
                "credit_card": 0,
                "ssn": 1,
                "jwt": 0,
                "aws_key": 0,
                "gcp_key": 0,
                "github_token": 0,
                "ipv4": 1,
                "phone": 1,
                "custom": 1
            })
        );

        srv.shutdown().await;
    }

    #[test]
    fn a_log_worker_sends_split_logs_in_parts() {
        let cfg = HallowConfig::from_toml_str(
            r#"[pipelines]
            enabled = true
            routes = [{ name = "r", filter = "true", pipeline = "p" }]
            pipelines = [{ name = "p", steps = [{ type = "unwind", field = "body", target = "n" }] }]"#,
        )
        .unwrap();
        let mut enc = crate::sources::OtlpLogBatchEncoder::new("test");
        let body = format!(r#"[{}"{}"]"#, "1,".repeat(39), "x".repeat(1024 * 1024));
        for _ in 0..4 {
            enc.push_record(b"s", 1, 9, b"INFO", body.as_bytes(), &[]);
        }
        let logs = enc.finish().unwrap().0;
        let mut tx_ctx =
            LogShardTransformCtx::new(LiveTransformSnapshot::build(&cfg, None).unwrap());
        let mut batches = LogBatches::new(512);
        let metrics = RuntimeMetrics::with_shards(1);
        let (mut next, mut parts) = (Some(0), Vec::new());
        while let Some(done) = next {
            next = process_log_shard_batch(
                &logs,
                done,
                &mut None,
                &mut batches,
                &mut tx_ctx,
                &metrics,
            );
            batches.finish();
            parts.push(batches.ready.drain(..).map(|b| b.count).sum::<usize>());
        }
        assert_eq!(parts, [80, 80, 0]);
    }

    #[test]
    fn only_new_always_send_works_on_normal_path() {
        let mut enc = crate::sources::OtlpLogBatchEncoder::new("hallow.source.syslog");
        for i in 0..5u64 {
            enc.push_record(b"payments", 1 + i, 9, b"INFO", b"charged order 1", &[]);
            enc.push_record(b"other", 10 + i, 9, b"INFO", b"charged order 1", &[]);
        }
        let payload = enc.finish().unwrap().0;
        let count_otlp = |bytes: &Bytes| {
            let mut n = 0usize;
            scan_export_logs_request(bytes, |_| n += 1).unwrap();
            n
        };

        for pii_on in [false, true] {
            let mut rules = HallowConfig::default();
            rules.pii.enabled = pii_on;
            let pii = Arc::new(PiiFirewall::compile(&rules.pii).unwrap());
            let proof = crate::cold::ArchiveProof::new(Duration::from_mins(1));
            proof.renew();

            // Without always_send: 1 per service sent, 4 per service held back.
            let pat_off = Arc::new(Patterns::new(&rules.logs, 1, Some(proof.clone())));
            let mut news_off = Some(Session::new(&pat_off, 13, false));
            let [sent_off, rep_off] = run_log_worker(&payload, &pii, &rules, None, &mut news_off);
            assert_eq!(
                (count_otlp(&sent_off), count_otlp(&rep_off)),
                (2, 8),
                "pii_on={pii_on}"
            );

            // With both direct-eligible and computed always_send filters.
            for filter in [
                r#"service == "payments""#,
                r#"lower(service) == "payments""#,
                r#"hallow.source == "syslog" && service == "payments""#,
            ] {
                let logs_cfg = LogsConfig {
                    always_send: vec![filter.to_owned()],
                    ..Default::default()
                };
                let pat_on = Arc::new(Patterns::new(&logs_cfg, 1, Some(proof.clone())));
                let mut news_on = Some(Session::new(&pat_on, 13, false));
                let [sent_on, rep_on] = run_log_worker(&payload, &pii, &rules, None, &mut news_on);
                assert_eq!(
                    (count_otlp(&sent_on), count_otlp(&rep_on)),
                    (6, 4),
                    "pii_on={pii_on} filter={filter}"
                );
            }
        }
    }

    #[test]
    fn rules_look_into_an_object_and_leave_it_as_it_is() {
        let cfg = HallowConfig::from_toml_str(
            r#"[pii]
            enabled = true
            [pipelines]
            enabled = true
            routes = [
                { name = "ann", filter = 'user.name == "ann" && user.ids.first >= 7', pipeline = "p" },
            ]
            pipelines = [{ name = "p", steps = [{ type = "set", field = "seen", value = "yes" }] }]"#,
        )
        .unwrap();
        let sent = |user: &str| {
            let mut record = Vec::new();
            let (mut pair, mut any) = (Vec::new(), Vec::new());
            append_len_field(1, b"user", &mut pair);
            append_json_as_any(user.as_bytes(), &mut any);
            append_len_field(2, &any, &mut pair);
            append_len_field(6, &pair, &mut record);
            record
        };
        let users = [
            r#"{"name":"ann","ids":{"first":7},"tags":["a","b"],"ratio":0.5,"new":false}"#,
            r#"{"name":"bob","ids":{"first":7}}"#,
            r#"{"name":"ann","mail":"ann@example.com","ids":{"first":8}}"#,
        ];
        let mut enc = crate::sources::OtlpLogBatchEncoder::new("test");
        for user in users {
            enc.push_direct(
                &crate::direct_path::DirectLogRecord {
                    timestamp_ns: 1,
                    severity_number: 9,
                    severity_text: b"INFO",
                    service_name: b"shop",
                    body: b"paid",
                },
                &LogFields {
                    record: &sent(user),
                    ..LogFields::default()
                },
            );
        }
        let logs = enc.finish().unwrap().0;
        let mut tx_ctx =
            LogShardTransformCtx::new(LiveTransformSnapshot::build(&cfg, None).unwrap());
        let mut batches = LogBatches::new(512);
        let metrics = RuntimeMetrics::with_shards(1);
        process_log_shard_batch(&logs, 0, &mut None, &mut batches, &mut tx_ctx, &metrics);
        batches.finish();
        let mut got = Vec::new();
        scan_export_logs_request(&batches.ready[0].logs, |log| {
            let mut fields = String::new();
            LogFields::of(&log).for_each_of_source(|name, value| {
                let mut json = Vec::new();
                value.push_json(&mut json);
                let (name, json) = (
                    String::from_utf8_lossy(name),
                    String::from_utf8_lossy(&json),
                );
                let _ = write!(fields, "{name}={json} ");
            });
            got.push(fields);
        })
        .unwrap();
        assert_eq!(
            got,
            [
                format!("user={} seen=\"yes\" ", users[0]),
                format!("user={} ", users[1]),
                format!(
                    "user={} seen=\"yes\" ",
                    users[2].replace("ann@example.com", "[REDACTED:EMAIL]")
                ),
            ]
        );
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
        let snap = LiveTransformSnapshot::build(&cfg, None).unwrap();
        let mut tx_ctx = LogShardTransformCtx::new(snap);
        let mut batches = LogBatches::new(1024);
        let metrics = RuntimeMetrics::with_shards(1);
        process_log_shard_batch(&payload, 0, &mut None, &mut batches, &mut tx_ctx, &metrics);
        batches.finish();
        assert_eq!(batches.ready.len(), 1);
        let wire_out = &batches.ready[0].logs;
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
                    let _ = accept::http_server()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let dir = std::env::temp_dir().join(format!(
            "hallow-srv-wal-block-{}",
            crate::sources::unix_now_ns()
        ));
        let _ = std::fs::remove_dir_all(&dir);

        let mut cfg = HallowConfig::default();
        cfg.ingress.grpc_addr = "127.0.0.1:0".parse().unwrap();
        cfg.ingress.http_addr = "127.0.0.1:0".parse().unwrap();
        cfg.ingress.admin_addr = "127.0.0.1:0".parse().unwrap();
        cfg.hot_export.enabled = false;
        cfg.sources.http.enabled = true;
        cfg.sources.http.addr = "127.0.0.1:0".to_owned();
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
        let hec_port = server.source_addrs.http_intake.unwrap().port();
        let client =
            crate::tls::build_http_client(&crate::config::ClientTlsConfig::default(), false)
                .unwrap();

        let mut accepted_seqs = std::collections::BTreeSet::new();
        let mut got_503 = 0usize;
        let pad = crate::destinations::noise(0, 7_500);
        for seq in 1..=20usize {
            let pad = crate::destinations::noise(seq, 7_500);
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
                    let _ = accept::http_server()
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

        let make_cfg = || {
            let mut cfg = HallowConfig::default();
            cfg.ingress.grpc_addr = "127.0.0.1:0".parse().unwrap();
            cfg.ingress.http_addr = "127.0.0.1:0".parse().unwrap();
            cfg.ingress.admin_addr = "127.0.0.1:0".parse().unwrap();
            cfg.hot_export.enabled = false;
            cfg.sources.http.enabled = true;
            cfg.sources.http.addr = "127.0.0.1:0".to_owned();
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

        let server1 = start(make_cfg()).await.unwrap();
        let hec_port = server1.source_addrs.http_intake.unwrap().port();
        let client =
            crate::tls::build_http_client(&crate::config::ClientTlsConfig::default(), false)
                .unwrap();

        // Blast Splunk HEC events while sink is DOWN until WAL fills and 503s occur.
        // Deliberately send without sleeping between requests so accepted batches are
        // still in flight in log_tasks / rx / pending_wal_spill when WAL hits 64 KiB!
        let mut accepted_seqs = std::collections::BTreeSet::new();
        let mut got_503 = 0usize;
        for seq in 1..=25usize {
            let pad = crate::destinations::noise(seq, 7_500);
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
        let server2 = start(make_cfg()).await.unwrap();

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
