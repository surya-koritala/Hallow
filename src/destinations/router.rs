//! Isolated multi-destination fan-out router, weighted & failover pools, per-destination
//! WAL, and disk/cloud Dead-Letter Queue (DLQ) with live replay.

use crate::cold::build_object_store;
use crate::config::{ColdTapConfig, LogLevel};
use crate::control::secrets::{SecretsConfig, SecretsResolver, is_destination_reference};
use crate::destinations::answers::{self, NotTaken};
use crate::destinations::buffer::{self, DiskBuffer, Stored, Taken};
use crate::destinations::http_sinks::{
    EncodedHttpBatch, HttpDeliverOutcome, HttpFailureClass, cloudwatch_order,
    encode_http_batches_within_vendor_cap, generate_splunk_hec_channel, logs_by_name,
    part_otlp_logs, send_http_destination_parts, split_otlp_payload_in_half,
};
use crate::destinations::requests::Requests;
use crate::destinations::wire_sinks::Wires;
use crate::destinations::{
    BatchLimits, DestSignal, DestinationConfig, DestinationKind, DestinationRouteConfig,
    DestinationsConfig, DestinationsMetrics, REPEATS, RouteLists, SingleDestMetrics,
    combine_otlp_items, compress_outbound, extract_otlp_logs, name_matches, push_json_str,
    takes_all,
};
use crate::direct_path::{
    is_json_list, merge_encoded_batches, partition_encoded_bulk_rows, split_encoded_batch,
};
use crate::exporter::{ExportJob, ExportKind};
use crate::obslog::{RateLimitedLog, log_event};
use crate::sources::collectors::encode_base64;
use crate::sources::{mini_json, unix_now_ns};
use crate::tls::HallowHttpClient;
use crate::wal::{WalAppendError, WalFrame, WalFullPolicy};
use crate::wire::{
    WIRE_LEN, entry_service_name, peek_first_resource_service_name, read_len_delimited, read_tag,
    scan_export_logs_request, scan_export_metrics_request, scan_export_trace_request, skip_field,
};
use bytes::Bytes;
use futures_util::stream::{FuturesUnordered, StreamExt};
use object_store::path::Path as ObjPath;
use object_store::{ObjectStore, ObjectStoreExt, PutPayload};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::iter::Peekable;
use std::ops::Range;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::task::JoinHandle;

const MIN_WAL_MAX_BYTES: u64 = 64 * 1024;
const MAX_WAL_MAX_BYTES: u64 = 64 * 1024 * 1024 * 1024;
const MIN_QUARANTINE_MAX_BYTES: u64 = 64 * 1024;
const MAX_QUARANTINE_MAX_BYTES: u64 = 16 * 1024 * 1024 * 1024;
const WAL_DRAIN_INTERVAL_MS: u64 = 150;
/// A batch that finds no room in the queue for so long goes to the disk buffer.
const SPILL_AFTER: Duration = Duration::from_millis(250);
/// A destination is slow when no request could go out for this long. With a fast one, many small
/// requests cost less than putting their bodies together.
pub(super) const BUSY_AFTER: Duration = Duration::from_millis(5);
/// It counts as slow for this long. Its answers come in bursts, with no waiting in between.
const BUSY_FOR: Duration = Duration::from_secs(1);

const CB_CLOSED: u8 = 0;
const CB_OPEN: u8 = 1;
const CB_HALF_OPEN: u8 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CircuitState {
    Closed,
    Open,
    HalfOpen,
}

/// Lock-free per-destination circuit breaker preventing dead upstreams from being
/// hammered with retries while allowing half-open probes after cooldown.
#[derive(Debug)]
struct DestCircuitBreaker {
    failure_threshold: u32,
    cooldown_ms: u64,
    epoch: Instant,
    state: AtomicU8,
    consecutive_failures: AtomicU32,
    opened_at_ms: AtomicU64,
}

impl DestCircuitBreaker {
    fn new(failure_threshold: u32, cooldown_ms: u64) -> Self {
        Self {
            failure_threshold,
            cooldown_ms: cooldown_ms.clamp(100, 300_000),
            epoch: Instant::now(),
            state: AtomicU8::new(CB_CLOSED),
            consecutive_failures: AtomicU32::new(0),
            opened_at_ms: AtomicU64::new(0),
        }
    }

    #[inline]
    const fn is_enabled(&self) -> bool {
        self.failure_threshold > 0
    }

    #[inline]
    fn now_ms(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    #[inline]
    fn state(&self) -> CircuitState {
        match self.state.load(Ordering::Acquire) {
            CB_OPEN => CircuitState::Open,
            CB_HALF_OPEN => CircuitState::HalfOpen,
            _ => CircuitState::Closed,
        }
    }

    #[inline]
    fn is_closed(&self) -> bool {
        !self.is_enabled() || self.state() == CircuitState::Closed
    }

    /// Read-only check whether a request or probe is currently eligible without claiming `HalfOpen`.
    fn can_attempt(&self) -> bool {
        if !self.is_enabled() {
            return true;
        }
        match self.state() {
            CircuitState::Closed => true,
            CircuitState::Open => {
                let opened = self.opened_at_ms.load(Ordering::Acquire);
                self.now_ms().saturating_sub(opened) >= self.cooldown_ms
            }
            CircuitState::HalfOpen => false,
        }
    }

    /// Attempt to acquire permission for an upstream delivery or `HalfOpen` probe.
    fn allow_request(&self) -> bool {
        if !self.is_enabled() {
            return true;
        }
        match self.state() {
            CircuitState::Closed => true,
            CircuitState::Open => {
                let opened = self.opened_at_ms.load(Ordering::Acquire);
                if self.now_ms().saturating_sub(opened) < self.cooldown_ms {
                    return false;
                }
                matches!(
                    self.state.compare_exchange(
                        CB_OPEN,
                        CB_HALF_OPEN,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    ),
                    Ok(_) | Err(CB_CLOSED)
                )
            }
            CircuitState::HalfOpen => false,
        }
    }

    /// The try that [`Self::allow_request`] allowed did not happen, so another may.
    fn give_up_probe(&self) {
        let (from, to) = (CB_HALF_OPEN, CB_OPEN);
        let _ = self
            .state
            .compare_exchange(from, to, Ordering::AcqRel, Ordering::Acquire);
    }

    fn record_success(&self, metrics: &SingleDestMetrics) {
        self.consecutive_failures.store(0, Ordering::Relaxed);
        self.state.store(CB_CLOSED, Ordering::Release);
        metrics.circuit_open.store(0, Ordering::Relaxed);
        metrics.note_success();
    }

    fn record_failure(&self, metrics: &SingleDestMetrics) {
        if !self.is_enabled() {
            return;
        }
        if self.state() == CircuitState::HalfOpen {
            self.opened_at_ms.store(self.now_ms(), Ordering::Release);
            self.state.store(CB_OPEN, Ordering::Release);
            metrics.circuit_open.store(1, Ordering::Relaxed);
            return;
        }
        let fails = self
            .consecutive_failures
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1);
        if fails >= self.failure_threshold {
            self.opened_at_ms.store(self.now_ms(), Ordering::Release);
            self.state.store(CB_OPEN, Ordering::Release);
            metrics.circuit_open.store(1, Ordering::Relaxed);
        }
    }
}

/// Elapsed-time token-bucket pacer for WAL backlog replay (`wal_drain_max_bps`).
#[derive(Debug, Clone, Copy)]
struct DrainPacer {
    max_bps: u64,
    next_allowed: Instant,
}

impl DrainPacer {
    fn new(max_bps: u64) -> Self {
        Self {
            max_bps,
            next_allowed: Instant::now(),
        }
    }

    async fn wait_before_send(&self, shutdown_rx: &mut watch::Receiver<bool>) -> bool {
        if self.max_bps == 0 {
            return !is_shutdown(shutdown_rx);
        }
        let now = Instant::now();
        let sleep_for = self.next_allowed.saturating_duration_since(now);
        if sleep_for.is_zero() {
            return !is_shutdown(shutdown_rx);
        }
        tokio::select! {
            () = tokio::time::sleep(sleep_for) => !is_shutdown(shutdown_rx),
            _ = shutdown_rx.changed() => false,
        }
    }

    fn record_sent(&mut self, send_started: Instant, bytes: usize) {
        if self.max_bps == 0 || bytes == 0 {
            return;
        }
        let base = self.next_allowed.max(send_started);
        let bytes_u128 = u128::try_from(bytes).unwrap_or(u128::MAX);
        let wait_ns = bytes_u128.saturating_mul(1_000_000_000) / u128::from(self.max_bps);
        let wait = Duration::from_nanos(u64::try_from(wait_ns).unwrap_or(u64::MAX));
        self.next_allowed = base.checked_add(wait).unwrap_or(base);
    }
}

#[inline]
fn is_shutdown(shutdown_rx: &watch::Receiver<bool>) -> bool {
    *shutdown_rx.borrow() || shutdown_rx.has_changed().is_err()
}

const fn signal_to_export_kind(signal: DestSignal) -> ExportKind {
    match signal {
        DestSignal::Logs => ExportKind::Logs,
        DestSignal::Metrics => ExportKind::Metrics,
        DestSignal::Traces => ExportKind::Traces,
    }
}

const fn export_kind_to_signal(kind: ExportKind) -> DestSignal {
    match kind {
        ExportKind::Logs | ExportKind::EncodedLogs => DestSignal::Logs,
        ExportKind::Metrics => DestSignal::Metrics,
        ExportKind::Traces => DestSignal::Traces,
    }
}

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

const PREENCODED_WIRE_MAGIC: &[u8; 4] = b"HPE1";
const PREENCODED_WIRE_HEADER_LEN: usize = 26;

/// Payload carried by a destination [`BatchItem`]: either raw OTLP protobuf bytes (standard path)
/// or a ready-to-send [`EncodedHttpBatch`] produced by the single-pass direct log path.
#[derive(Debug, Clone)]
enum BatchPayload {
    Otlp(Bytes),
    PreEncoded(EncodedHttpBatch),
}

impl BatchPayload {
    #[inline]
    fn byte_len(&self) -> usize {
        match self {
            Self::Otlp(b) => b.len(),
            Self::PreEncoded(enc) => enc.body.len(),
        }
    }

    #[inline]
    fn is_preencoded(&self) -> bool {
        matches!(self, Self::PreEncoded(_))
    }

    /// Whether it is worth waiting for more rows. `ClickHouse` wants few large inserts; the others
    /// also take a batch of this size as it is.
    fn waits_for_more(&self, kind: DestinationKind) -> bool {
        match self {
            Self::Otlp(_) => true,
            Self::PreEncoded(batch) => {
                kind != DestinationKind::Loki
                    && (kind == DestinationKind::Clickhouse || batch.body.len() < SMALL_BATCH_BYTES)
            }
        }
    }

    /// Whether both can be sent in one request.
    fn goes_with(&self, other: &Self, kind: DestinationKind) -> bool {
        match (self, other) {
            (Self::Otlp(_), Self::Otlp(_)) => true,
            (Self::PreEncoded(a), Self::PreEncoded(b)) => {
                kind != DestinationKind::Loki
                    && a.uri == b.uri
                    && a.content_type == b.content_type
                    && a.content_encoding == b.content_encoding
                    && a.extra_header == b.extra_header
                    && is_json_list(a) == is_json_list(b)
                    // (`ClickHouse` reads compressed parts that follow each other)
                    && (a.content_encoding.is_none() || kind == DestinationKind::Clickhouse)
            }
            _ => false,
        }
    }

    /// How many bytes of this form one request may have.
    fn byte_limit(&self, limits: BatchLimits, kind: DestinationKind) -> usize {
        let cap = kind.vendor_payload_cap().filter(|_| self.is_preencoded());
        cap.map_or(limits.max_bytes, |cap| {
            limits
                .max_bytes
                .min(cap.max_uncompressed_bytes)
                .min(cap.max_wire_bytes)
        })
    }

    /// How many rows of this form one request may have.
    fn row_limit(&self, limits: BatchLimits, kind: DestinationKind) -> usize {
        let cap = kind
            .vendor_payload_cap()
            .filter(|_| self.is_preencoded())
            .and_then(|cap| cap.max_records);
        cap.map_or(limits.max_rows, |cap| limits.max_rows.min(cap))
    }

    fn event_count(&self, signal: DestSignal) -> u64 {
        match self {
            Self::Otlp(b) => count_otlp_batch_events(signal, b),
            Self::PreEncoded(enc) => u64::try_from(enc.event_count).unwrap_or(u64::MAX).max(1),
        }
    }

    /// The form kept on disk or in the dead letter store. `endpoint` is the configured address.
    fn to_stored(&self, signal: DestSignal, endpoint: &str) -> ExportJob {
        let (kind, payload) = match self {
            Self::Otlp(b) => (signal_to_export_kind(signal), b.clone()),
            Self::PreEncoded(enc) => (
                ExportKind::EncodedLogs,
                encode_preencoded_wire(enc, endpoint),
            ),
        };
        ExportJob {
            kind,
            payload,
            item_count: usize::try_from(self.event_count(signal))
                .unwrap_or(usize::MAX)
                .max(1),
        }
    }

    /// `None` if this version cannot read it. The kind decides how to read `raw`, never `raw`
    /// itself, because clients choose what is in there.
    fn from_stored(kind: ExportKind, raw: Bytes, endpoint: &str) -> Option<Self> {
        match kind {
            ExportKind::EncodedLogs => decode_preencoded_wire(&raw, endpoint).map(Self::PreEncoded),
            ExportKind::Logs | ExportKind::Metrics | ExportKind::Traces => Some(Self::Otlp(raw)),
        }
    }
}

/// Only what follows `endpoint` in the address is stored: the endpoint may hold a token, and it may
/// be another one by the time the batch is sent.
fn encode_preencoded_wire(enc: &EncodedHttpBatch, endpoint: &str) -> Bytes {
    let media_tag: u8 = match enc.content_type {
        "application/x-ndjson" => 1,
        "application/x-protobuf" => 2,
        "application/octet-stream" => 3,
        _ => 0,
    };
    let enc_tag: u8 = match enc.content_encoding {
        Some("gzip") => 1,
        Some("zstd") => 2,
        Some("snappy") => 3,
        None | Some(_) => 0,
    };
    let uri_bytes = enc
        .uri
        .strip_prefix(endpoint.trim_end_matches('/'))
        .unwrap_or_default()
        .as_bytes();
    let uri_len = u32::try_from(uri_bytes.len()).unwrap_or(u32::MAX);
    let mut buf = Vec::with_capacity(
        PREENCODED_WIRE_HEADER_LEN
            .saturating_add(uri_bytes.len())
            .saturating_add(enc.body.len()),
    );
    buf.extend_from_slice(PREENCODED_WIRE_MAGIC);
    buf.push(media_tag);
    buf.push(enc_tag);
    buf.extend_from_slice(
        &u64::try_from(enc.event_count)
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    );
    buf.extend_from_slice(
        &u64::try_from(enc.raw_encoded_bytes)
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    );
    buf.extend_from_slice(&uri_len.to_le_bytes());
    buf.extend_from_slice(&uri_bytes[..uri_len as usize]);
    buf.extend_from_slice(&enc.body);
    Bytes::from(buf)
}

fn decode_preencoded_wire(raw: &Bytes, endpoint: &str) -> Option<EncodedHttpBatch> {
    if raw.len() < PREENCODED_WIRE_HEADER_LEN || &raw[..4] != PREENCODED_WIRE_MAGIC {
        return None;
    }
    let content_type = match raw[4] {
        0 => "application/json",
        1 => "application/x-ndjson",
        2 => "application/x-protobuf",
        3 => "application/octet-stream",
        _ => return None,
    };
    let content_encoding = match raw[5] {
        0 => None,
        1 => Some("gzip"),
        2 => Some("zstd"),
        3 => Some("snappy"),
        _ => return None,
    };
    let event_count = usize::try_from(u64::from_le_bytes(raw[6..14].try_into().ok()?)).ok()?;
    let raw_encoded_bytes =
        usize::try_from(u64::from_le_bytes(raw[14..22].try_into().ok()?)).ok()?;
    let uri_len = usize::try_from(u32::from_le_bytes(raw[22..26].try_into().ok()?)).ok()?;
    let body_start = PREENCODED_WIRE_HEADER_LEN.checked_add(uri_len)?;
    if body_start > raw.len() {
        return None;
    }
    let path = std::str::from_utf8(&raw[PREENCODED_WIRE_HEADER_LEN..body_start]).ok()?;
    // Anything else could turn the endpoint into another host.
    if !path.is_empty() && !path.starts_with('/') {
        return None;
    }
    let uri = format!("{}{path}", endpoint.trim_end_matches('/'));
    let body = raw.slice(body_start..);
    Some(EncodedHttpBatch {
        uri,
        content_type,
        content_encoding,
        extra_header: None,
        body,
        raw_encoded_bytes,
        event_count,
    })
}

/// Single original batch with its stable `batch_uid` preserved across combining & splitting.
#[derive(Debug, Clone)]
struct BatchItem {
    payload: BatchPayload,
    batch_uid: u64,
}

/// Encoded batches below this size are sent together with others.
pub(crate) const SMALL_BATCH_BYTES: usize = 64 * 1024;

/// Below this size, a destination that refuses a batch is asked about smaller parts of it only
/// [`SMALL_SPLITS`] times, unless the batch is too large for it.
const MIN_REFUSED_ROWS: usize = 256;
const MIN_REFUSED_BYTES: usize = 64 * 1024;
/// Enough to find 8 bad logs in a batch.
const SMALL_SPLITS: u32 = 64;

/// After HTTP 400 or 413, take the second half out of `chunk`, so that one bad event cannot keep
/// the others from being delivered. Batches stay whole as long as there are several; a single one
/// is then split between two rows. `None` when there is nothing left to split, or no small splits
/// are `left`.
fn split_refused<T: Clone>(
    signal: DestSignal,
    chunk: &mut Vec<T>,
    status_code: Option<u16>,
    left: &mut u32,
    item: impl Fn(&mut T) -> &mut BatchItem,
) -> Option<Vec<T>> {
    let Some(400 | 413) = status_code else {
        return None;
    };
    if chunk.len() > 1 {
        return Some(chunk.split_off(chunk.len() / 2));
    }
    let only = chunk.first_mut()?;
    let BatchItem { payload, batch_uid } = item(only);
    let rows = usize::try_from(payload.event_count(signal)).unwrap_or(usize::MAX);
    let bytes = match payload {
        BatchPayload::Otlp(logs) => logs.len(),
        BatchPayload::PreEncoded(batch) => batch.raw_encoded_bytes,
    };
    let too_large = status_code == Some(413) && bytes > MIN_REFUSED_BYTES;
    if rows <= MIN_REFUSED_ROWS && !too_large {
        *left = left.checked_sub(1)?;
    }
    let (left, right) = match payload {
        BatchPayload::Otlp(logs) => {
            let (left, right) = split_otlp_payload_in_half(signal, logs, *batch_uid)?;
            (BatchPayload::Otlp(left), BatchPayload::Otlp(right))
        }
        BatchPayload::PreEncoded(batch) => {
            let (left, right) = split_encoded_batch(batch)?;
            (
                BatchPayload::PreEncoded(left),
                BatchPayload::PreEncoded(right),
            )
        }
    };
    let mut rest = only.clone();
    item(&mut rest).payload = right;
    item(only).payload = left;
    Some(vec![rest])
}

/// `chunk` in one part for each topic, stream, group or table its logs go to.
fn split_by_name<T: Clone>(
    cfg: &DestinationConfig,
    signal: DestSignal,
    chunk: Vec<T>,
    item: impl Fn(&mut T) -> &mut BatchItem,
) -> Vec<Vec<T>> {
    let mut parts: Vec<(String, Vec<T>)> = Vec::new();
    for mut whole in chunk {
        let named = match &item(&mut whole).payload {
            BatchPayload::Otlp(logs) if signal == DestSignal::Logs => logs_by_name(cfg, logs),
            _ => None,
        };
        let named: Vec<(String, T)> = match named {
            Some(named) => named
                .into_iter()
                .map(|(name, logs)| {
                    let mut part = whole.clone();
                    item(&mut part).payload = BatchPayload::Otlp(logs);
                    (name, part)
                })
                .collect(),
            None => vec![(String::new(), whole)],
        };
        for (name, part) in named {
            match parts.iter_mut().find(|(other, _)| *other == name) {
                Some((_, parts)) => parts.push(part),
                None => parts.push((name, vec![part])),
            }
        }
    }
    parts.into_iter().map(|(_, part)| part).collect()
}

#[derive(Debug)]
struct DestJob {
    signal: DestSignal,
    items: Vec<BatchItem>,
    permits: Vec<OwnedSemaphorePermit>,
    /// Its place among [`DestWorkerHandle::encoded_slots`].
    slot: Option<OwnedSemaphorePermit>,
    refused: Refused,
}

/// How often a batch failed, see [`Waiting`].
#[derive(Debug, Default, Clone, Copy)]
struct Refused {
    tries: u32,
    /// Failures after which the destination took another batch, so the cause is the batch.
    alone: u32,
    /// [`Waiting::delivered`] at the last failure.
    delivered: u64,
    /// Not sent again before this.
    until: Option<Instant>,
}

impl DestJob {
    fn single(
        signal: DestSignal,
        payload: BatchPayload,
        batch_uid: u64,
        permit: OwnedSemaphorePermit,
    ) -> Self {
        Self {
            signal,
            items: vec![BatchItem { payload, batch_uid }],
            permits: vec![permit],
            slot: None,
            refused: Refused::default(),
        }
    }

    fn total_bytes(&self) -> usize {
        self.items.iter().map(|i| i.payload.byte_len()).sum()
    }

    fn rows(&self) -> usize {
        self.items
            .iter()
            .map(|it| usize::try_from(it.payload.event_count(self.signal)).unwrap_or(usize::MAX))
            .fold(0, usize::saturating_add)
    }

    /// Add the batches that wait behind this one and can go in the same request. The first that
    /// cannot is returned.
    fn take_along(
        &mut self,
        queue: &mut mpsc::Receiver<Self>,
        cfg: &DestinationConfig,
    ) -> Option<Self> {
        let (limits, kind) = (cfg.effective_batch_limits(), cfg.kind);
        let first = self.items.first()?;
        let max_bytes = first.payload.byte_limit(limits, kind);
        // (the direct path has no limit of its own for rows beyond vendor caps)
        let max_rows = if cfg.batch_max_rows == 0 && first.payload.is_preencoded() {
            kind.vendor_payload_cap()
                .and_then(|cap| cap.max_records)
                .unwrap_or(usize::MAX)
        } else {
            first.payload.row_limit(limits, kind)
        };
        let (mut rows, mut bytes) = (self.rows(), self.total_bytes());
        while let Ok(mut next) = queue.try_recv() {
            rows = rows.saturating_add(next.rows());
            bytes = bytes.saturating_add(next.total_bytes());
            let fits = rows <= max_rows && bytes <= max_bytes;
            let mut both = self.items.first().into_iter().zip(&next.items);
            let same = next.signal == self.signal
                && both.all(|(first, next)| first.payload.goes_with(&next.payload, kind));
            if !(fits && same) {
                return Some(next);
            }
            self.items.append(&mut next.items);
            // Its slot is free for another one: they are one request now.
            self.permits.append(&mut next.permits);
        }
        None
    }
}

/// Post-routing per-destination batch accumulator that combines incoming OTLP payloads
/// until any of `(batch_max_rows, batch_max_bytes, batch_max_wait_ms)` is reached while
/// preserving original batch boundaries and `batch_uid`s for 400/413 binary splitting.
///
/// Holds all constituent `OwnedSemaphorePermit`s so memory buffered in an open batch
/// counts strictly against `max_queue_bytes`.
#[derive(Debug)]
struct OpenBatch {
    signal: DestSignal,
    items: Vec<BatchItem>,
    permits: Vec<OwnedSemaphorePermit>,
    rows: usize,
    bytes: usize,
    opened_at: Instant,
}

impl OpenBatch {
    fn new(job: DestJob, job_rows: usize) -> Self {
        let bytes = job.total_bytes();
        Self {
            signal: job.signal,
            items: job.items,
            permits: job.permits,
            rows: job_rows,
            bytes,
            opened_at: Instant::now(),
        }
    }

    fn push(&mut self, mut job: DestJob, job_rows: usize) {
        self.bytes = self.bytes.saturating_add(job.total_bytes());
        self.rows = self.rows.saturating_add(job_rows);
        self.items.append(&mut job.items);
        self.permits.append(&mut job.permits);
    }

    fn into_job(self) -> DestJob {
        DestJob {
            signal: self.signal,
            items: self.items,
            permits: self.permits,
            slot: None,
            refused: Refused::default(),
        }
    }
}

pub(crate) fn next_batch_uid() -> u64 {
    static FALLBACK: AtomicU64 = AtomicU64::new(0);
    let mut id = [0u8; 8];
    let random = ring::rand::SystemRandom::new();
    if ring::rand::SecureRandom::fill(&random, &mut id).is_err() {
        id = unix_now_ns()
            .wrapping_add(FALLBACK.fetch_add(1, Ordering::Relaxed))
            .to_le_bytes();
    }
    u64::from_le_bytes(id).max(1)
}

/// Bounded on-disk quarantine folder for permanent client rejections (`400`/`413`/`422`)
/// when no external `dlq_uri` is configured, preventing silent data loss without blocking
/// the WAL or unboundedly filling disk.
#[derive(Debug)]
struct BoundedQuarantine {
    dir: PathBuf,
    max_bytes: u64,
    initialized: bool,
    total_bytes: u64,
    files: BTreeMap<String, u64>,
}

impl BoundedQuarantine {
    fn new(dir: PathBuf, max_bytes: u64) -> Self {
        Self {
            dir,
            max_bytes: max_bytes.clamp(MIN_QUARANTINE_MAX_BYTES, MAX_QUARANTINE_MAX_BYTES),
            initialized: false,
            total_bytes: 0,
            files: BTreeMap::new(),
        }
    }

    fn ensure_loaded(&mut self) -> std::io::Result<()> {
        if self.initialized {
            return Ok(());
        }
        std::fs::create_dir_all(&self.dir)?;
        let mut files = BTreeMap::new();
        let mut total = 0u64;
        for entry in std::fs::read_dir(&self.dir)? {
            let entry = entry?;
            let path = entry.path();
            if let Some(name) = path.file_name().and_then(|s| s.to_str())
                && name.starts_with("q-")
                && std::path::Path::new(name)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
            {
                let len = entry.metadata().map_or(0, |m| m.len());
                files.insert(name.to_owned(), len);
                total = total.saturating_add(len);
            }
        }
        self.files = files;
        self.total_bytes = total;
        self.initialized = true;
        Ok(())
    }

    fn write_envelope(
        &mut self,
        file_name: &str,
        body: &[u8],
    ) -> std::io::Result<(PathBuf, u64, u64)> {
        self.ensure_loaded()?;
        let incoming = u64::try_from(body.len()).unwrap_or(u64::MAX);
        if incoming > self.max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "quarantine envelope exceeds quarantine_max_bytes",
            ));
        }
        let mut evicted = 0u64;
        while self.total_bytes.saturating_add(incoming) > self.max_bytes {
            let Some(oldest) = self.files.keys().next().cloned() else {
                break;
            };
            if let Some(sz) = self.files.remove(&oldest) {
                let _ = std::fs::remove_file(self.dir.join(&oldest));
                self.total_bytes = self.total_bytes.saturating_sub(sz);
                evicted = evicted.saturating_add(1);
            }
        }
        let path = self.dir.join(file_name);
        std::fs::write(&path, body)?;
        self.files.insert(file_name.to_owned(), incoming);
        self.total_bytes = self.total_bytes.saturating_add(incoming);
        Ok((path, self.total_bytes, evicted))
    }
}

fn sanitize_dest_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "dest".to_owned()
    } else {
        cleaned
    }
}

#[derive(Debug)]
enum SpillOutcome {
    Spilled(Stored),
    DiskFull,
    Unavailable,
}

#[derive(Clone)]
struct DestRuntime {
    cfg: Arc<DestinationConfig>,
    secrets: Option<Arc<DestSecrets>>,
    metrics: Arc<SingleDestMetrics>,
    client: HallowHttpClient,
    wires: Arc<Wires>,
    dlq_store: Option<(Arc<dyn ObjectStore>, String)>,
    quarantine: Arc<Mutex<BoundedQuarantine>>,
    /// Also there if it is turned off and something is left in it.
    wal: Option<Arc<DiskBuffer>>,
    wal_policy: WalFullPolicy,
    /// Batches may go to the disk buffer.
    keeps_on_disk: bool,
    pacer: Arc<Mutex<DrainPacer>>,
    circuit_breaker: Arc<DestCircuitBreaker>,
    drop_log: Arc<RateLimitedLog>,
    disk_log: Arc<RateLimitedLog>,
    auth_log: Arc<RateLimitedLog>,
    not_found_log: Arc<RateLimitedLog>,
    perm_log: Arc<RateLimitedLog>,
    ack_cfg_log: Arc<RateLimitedLog>,
    wait_log: Arc<RateLimitedLog>,
    /// It refused all of the last batch, so its settings are wrong rather than one log.
    refuses_all: Arc<AtomicBool>,
    /// It answers so slowly that batches have to wait. Those that wait are sent together.
    is_busy: Arc<AtomicBool>,
    requests: Arc<Requests>,
    shutdown_rx: watch::Receiver<bool>,
}

/// Returns `true` when an enabled destination has no disk buffer (`wal_mode`), no Dead-Letter Queue
/// (`dlq_uri`), and no backup destination (`failover_to`). Failed batches then wait in memory
/// (`on_backpressure = "block"`), where a crash loses them, or are dropped after the last retry
/// (`"drop"`).
pub fn destination_lacks_durability_fallback(d: &DestinationConfig) -> bool {
    !d.keeps_on_disk() && d.dlq_uri.trim().is_empty() && d.failover_to.trim().is_empty()
}

/// Count the individual telemetry records encoded in an OTLP wire batch (`>= 1` for any
/// non-empty payload so unparseable/opaque batches still register a non-zero drop).
pub fn count_otlp_batch_events(signal: DestSignal, payload: &[u8]) -> u64 {
    if payload.is_empty() {
        return 0;
    }
    let count = match signal {
        DestSignal::Logs => {
            let mut n = 0u64;
            let _ = scan_export_logs_request(payload, |_| {
                n = n.saturating_add(1);
            });
            n
        }
        DestSignal::Traces => {
            let mut n = 0u64;
            match scan_export_trace_request(payload, |_| {
                n = n.saturating_add(1);
            }) {
                Ok(stats) => stats.spans_scanned.saturating_add(stats.spans_invalid_ids),
                Err(_) => n,
            }
        }
        DestSignal::Metrics => match scan_export_metrics_request(payload, |_| {}) {
            Ok(stats) => stats.datapoints_scanned,
            Err(_) => 0,
        },
    };
    count.max(1)
}

fn record_dropped_batch(
    dest: &DestRuntime,
    signal: DestSignal,
    payload: &BatchPayload,
    reason: &str,
) {
    record_dropped_events(dest, signal, payload.event_count(signal), reason);
}

fn record_dropped_events(dest: &DestRuntime, signal: DestSignal, events: u64, reason: &str) {
    if events == 0 {
        return;
    }
    let prev = dest
        .metrics
        .dropped_events
        .fetch_add(events, Ordering::Relaxed);
    dest.metrics.note_problem(reason);
    let total = prev.saturating_add(events);
    let dropped_str = events.to_string();
    let total_str = total.to_string();
    dest.drop_log.emit(
        LogLevel::Error,
        "dest_events_dropped",
        &[
            ("dest", dest.cfg.name.trim()),
            ("kind", dest.cfg.kind.as_str()),
            ("signal", signal.as_str()),
            ("dropped_events", &dropped_str),
            ("total_dropped_events", &total_str),
            ("reason", reason),
        ],
    );
}

/// How long a secret is used before it is read again, so a new password works without a restart.
const READ_SECRETS_EVERY: Duration = Duration::from_mins(5);
/// The shortest time between two reads, however often the destination refuses the secret.
const READ_SECRETS_AFTER: Duration = Duration::from_secs(10);

/// The token and password of a destination that keeps them somewhere else, such as in Vault.
struct DestSecrets {
    resolver: Arc<SecretsResolver>,
    /// The settings with what was read, and when that was tried last.
    known: Mutex<Option<(Arc<DestinationConfig>, Instant)>>,
    reading: Arc<tokio::sync::Mutex<()>>,
}

impl DestSecrets {
    fn known(&self) -> Option<(Arc<DestinationConfig>, Instant)> {
        self.known.lock().ok()?.clone()
    }

    async fn read(&self, cfg: &DestinationConfig) -> Result<Arc<DestinationConfig>, String> {
        let mut cfg = cfg.clone();
        for value in [&mut cfg.token, &mut cfg.password] {
            if is_destination_reference(value) {
                *value = self.resolver.resolve(value).await?;
            }
        }
        let cfg = Arc::new(cfg);
        if let Ok(mut known) = self.known.lock() {
            *known = Some((Arc::clone(&cfg), Instant::now()));
        }
        Ok(cfg)
    }

    /// Read the secrets again while sending goes on with the known ones, unless they were read
    /// less than `wait` ago.
    fn read_again(self: &Arc<Self>, cfg: &Arc<DestinationConfig>, wait: Duration) {
        let Ok(turn) = Arc::clone(&self.reading).try_lock_owned() else {
            return;
        };
        if let Ok(mut known) = self.known.lock()
            && let Some((_, tried)) = known.as_mut()
            && tried.elapsed() >= wait
        {
            *tried = Instant::now();
        } else {
            return;
        }
        let (secrets, cfg) = (Arc::clone(self), Arc::clone(cfg));
        tokio::spawn(async move {
            let _turn = turn;
            if let Err(e) = secrets.read(&cfg).await {
                log_event(
                    LogLevel::Warn,
                    "dest_secret_not_read",
                    &[("dest", cfg.name.trim()), ("error", &e)],
                );
            }
        });
    }
}

impl DestRuntime {
    /// How many times a small part of a refused batch may be split to find the bad logs.
    fn small_splits(&self) -> u32 {
        if self.refuses_all.load(Ordering::Relaxed) {
            0
        } else {
            SMALL_SPLITS
        }
    }

    /// The settings to send with, including the token and password.
    async fn effective_cfg(&self) -> Result<Arc<DestinationConfig>, String> {
        let Some(secrets) = &self.secrets else {
            return Ok(Arc::clone(&self.cfg));
        };
        if secrets.known().is_none() {
            let _turn = secrets.reading.lock().await;
            if secrets.known().is_none() {
                return secrets.read(&self.cfg).await;
            }
        }
        secrets.read_again(&self.cfg, READ_SECRETS_EVERY);
        let (cfg, _) = secrets.known().ok_or("the secrets were not read")?;
        Ok(cfg)
    }

    /// Store a batch in the WAL. The thread waits until it is safely on the disk.
    fn spill_to_wal(
        &self,
        signal: DestSignal,
        payload: &BatchPayload,
        batch_uid: u64,
    ) -> SpillOutcome {
        match self.append_to_wal(signal, payload, batch_uid) {
            SpillOutcome::Spilled(stored) if !stored.flush() => SpillOutcome::Unavailable,
            outcome => outcome,
        }
    }

    /// `None` if batches do not go to the disk.
    fn store(
        &self,
        signal: DestSignal,
        payload: &BatchPayload,
        batch_uid: u64,
        policy: WalFullPolicy,
    ) -> Option<Result<Stored, WalAppendError>> {
        let buffer = self.wal.as_ref().filter(|_| self.keeps_on_disk)?;
        let is_compressed = match payload {
            BatchPayload::Otlp(_) => false,
            BatchPayload::PreEncoded(batch) => batch.content_encoding.is_some(),
        };
        let job = payload.to_stored(signal, &self.cfg.endpoint);
        let frame = buffer::frame_of(&job, batch_uid, is_compressed);
        let stored = buffer.store(&frame, policy);
        if stored.is_ok() {
            self.metrics
                .disk_buffer_spilled
                .fetch_add(1, Ordering::Relaxed);
        }
        self.note_disk_bytes();
        Some(stored)
    }

    fn note_disk_bytes(&self) {
        let Some(buffer) = &self.wal else { return };
        let (bytes, damaged) = (buffer.bytes(), buffer.damaged());
        let metrics = &self.metrics;
        metrics.disk_buffer_bytes.store(bytes, Ordering::Relaxed);
        metrics
            .disk_buffer_damaged
            .store(damaged, Ordering::Relaxed);
    }

    fn append_to_wal(
        &self,
        signal: DestSignal,
        payload: &BatchPayload,
        batch_uid: u64,
    ) -> SpillOutcome {
        let stored = match self.store(signal, payload, batch_uid, self.wal_policy) {
            Some(Ok(stored)) => stored,
            Some(Err(WalAppendError::DiskFull)) => {
                let limit = self.cfg.wal_max_bytes.as_u64().to_string();
                self.disk_log.emit(
                    LogLevel::Warn,
                    "dest_disk_buffer_full",
                    &[("dest", self.cfg.name.trim()), ("wal_max_bytes", &limit)],
                );
                return SpillOutcome::DiskFull;
            }
            Some(Err(WalAppendError::Io(error))) => {
                // (it waits in memory now)
                self.metrics.note_problem("disk_buffer_not_written");
                self.disk_log.emit(
                    LogLevel::Error,
                    "dest_disk_buffer_not_written",
                    &[
                        ("dest", self.cfg.name.trim()),
                        ("error", &error.to_string()),
                    ],
                );
                return SpillOutcome::Unavailable;
            }
            None => return SpillOutcome::Unavailable,
        };
        let (segments, events) = (stored.evicted_segments, stored.evicted_events);
        if segments > 0 || events > 0 {
            self.metrics
                .wal_evicted_segments
                .fetch_add(segments, Ordering::Relaxed);
            let before = &self.metrics.dropped_events;
            let total = before.fetch_add(events, Ordering::Relaxed) + events;
            self.drop_log.emit(
                LogLevel::Error,
                "dest_events_dropped",
                &[
                    ("dest", self.cfg.name.trim()),
                    ("kind", self.cfg.kind.as_str()),
                    ("signal", signal.as_str()),
                    ("dropped_events", &events.to_string()),
                    ("total_dropped_events", &total.to_string()),
                    ("evicted_segments", &segments.to_string()),
                    ("reason", "wal_disk_full_evicted"),
                ],
            );
        }
        SpillOutcome::Spilled(stored)
    }

    /// Whether a batch that cannot be sent waits here until the destination is back. Senders are
    /// slowed down meanwhile. A dead letter store or `on_backpressure = "drop"` turns this off.
    fn waits_in_memory(&self) -> bool {
        self.dlq_store.is_none() && !self.cfg.on_backpressure.trim().eq_ignore_ascii_case("drop")
    }

    /// Spill `items` into WAL, returning any tail items that could not fit under
    /// `WalFullPolicy::RejectWhenFull` (or `Err(())` if WAL is disabled/unavailable).
    fn spill_items_to_wal_checked(
        &self,
        signal: DestSignal,
        items: &[BatchItem],
    ) -> Result<Vec<BatchItem>, ()> {
        let mut left = Ok(Vec::new());
        let mut first: Option<Stored> = None;
        for (i, item) in items.iter().enumerate() {
            match self.append_to_wal(signal, &item.payload, item.batch_uid) {
                SpillOutcome::Spilled(stored) => {
                    first.get_or_insert(stored);
                    continue;
                }
                SpillOutcome::DiskFull => left = Ok(items[i..].to_vec()),
                SpillOutcome::Unavailable => left = Err(()),
            }
            break;
        }
        if first.is_some_and(|stored| !stored.flush()) {
            return Err(());
        }
        left
    }

    fn would_reject_wal_full(
        &self,
        signal: DestSignal,
        incoming_bytes: usize,
        in_flight_ingress_bytes: usize,
    ) -> bool {
        if !self.cfg.accepts_signal(signal) || self.wal_policy != WalFullPolicy::RejectWhenFull {
            return false;
        }
        let Some(buffer) = self.wal.as_ref().filter(|_| self.keeps_on_disk) else {
            return false;
        };
        let size = |bytes: usize| u64::try_from(bytes).unwrap_or(u64::MAX);
        let need = size(incoming_bytes).saturating_add(32);
        buffer.is_full() || buffer.is_full_for(need, size(in_flight_ingress_bytes))
    }

    /// Nothing is accepted until there is room on the disk again.
    fn wal_is_full(&self) -> bool {
        self.wal.as_ref().is_some_and(|buffer| buffer.is_full())
    }

    fn wal_has_pending(&self) -> bool {
        self.wal.as_ref().is_some_and(|buffer| !buffer.is_empty())
    }

    /// Whether something is on the disk that is not on its way yet.
    fn wal_has_waiting(&self) -> bool {
        self.wal.as_ref().is_some_and(|buffer| buffer.has_waiting())
    }

    /// Waits until something is put into the disk buffer.
    async fn wal_filled(&self) {
        match &self.wal {
            Some(buffer) => buffer.filled.notified().await,
            None => std::future::pending().await,
        }
    }

    /// Waits until the disk buffer has room again.
    async fn wal_room(&self) {
        match &self.wal {
            Some(buffer) => buffer.room.notified().await,
            None => std::future::pending().await,
        }
    }

    /// With one request at a time, what came first also has to go out first.
    fn keeps_order(&self) -> bool {
        self.cfg.concurrency == 1
    }

    /// Whether what comes in goes to the disk, so that senders need not wait for the destination.
    fn overflows_to_disk(&self) -> bool {
        self.keeps_on_disk && !self.keeps_order()
    }

    /// Whether new batches have to go to the end of the disk buffer.
    fn is_behind(&self) -> bool {
        self.keeps_on_disk
            && if self.keeps_order() {
                self.wal_has_pending()
            } else {
                self.wal_has_waiting()
            }
    }

    /// With `wal_mode = "always"` every batch goes through the WAL, so small ones are collected there.
    fn collects_in_wal(&self) -> bool {
        self.cfg.wal_mode.trim().eq_ignore_ascii_case("always")
            && self.cfg.effective_batch_limits().max_rows > 1
    }

    fn wal_has_full_batch(&self) -> bool {
        let limits = self.cfg.effective_batch_limits();
        let (bytes, rows) = (limits.max_bytes as u64, limits.max_rows as u64);
        let buffer = self.wal.as_ref();
        buffer.is_some_and(|buffer| buffer.has_batch(bytes, rows))
    }

    fn spill_to_wal_shutdown_overflow(
        &self,
        signal: DestSignal,
        payload: &BatchPayload,
        batch_uid: u64,
    ) -> bool {
        self.store(signal, payload, batch_uid, WalFullPolicy::AllowOverflow)
            .is_some_and(|stored| stored.is_ok_and(|stored| stored.flush()))
    }
}

/// Requests that go out at once although all places are taken, see [`DestinationRouter::send_at_once`].
#[cfg(all(feature = "own-net", target_os = "linux"))]
const MOST_WITHOUT_PLACE: usize = 48;

/// Counts up as long as it is there.
#[cfg(all(feature = "own-net", target_os = "linux"))]
struct CountedUp(Arc<AtomicUsize>);

#[cfg(all(feature = "own-net", target_os = "linux"))]
impl CountedUp {
    fn new(count: &Arc<AtomicUsize>) -> Self {
        count.fetch_add(1, Ordering::Relaxed);
        Self(Arc::clone(count))
    }
}

#[cfg(all(feature = "own-net", target_os = "linux"))]
impl Drop for CountedUp {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Clone)]
struct DestWorkerHandle {
    /// Requests that went out without the queue and have no answer yet.
    #[cfg(all(feature = "own-net", target_os = "linux"))]
    at_once: Arc<AtomicUsize>,
    rt: DestRuntime,
    tx: mpsc::Sender<DestJob>,
    byte_budget: Arc<Semaphore>,
    /// Encoded batches that may wait or be on their way at once. A deeper queue does not send
    /// faster, it only costs memory and pushes the data out of the CPU caches.
    encoded_slots: Arc<Semaphore>,
    draining: Arc<AtomicBool>,
    draining_notify: Arc<Notify>,
    dlq_seq: Arc<AtomicU64>,
    shutdown_rx: watch::Receiver<bool>,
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
    /// What `payload` takes of the queue. One that is larger than the whole queue takes all of it,
    /// so that it can still pass when the queue is empty.
    fn cost(&self, payload: &BatchPayload) -> u32 {
        let cost = payload.byte_len().clamp(1, self.rt.cfg.queue_byte_cap());
        u32::try_from(cost).unwrap_or(u32::MAX)
    }

    fn try_enqueue(&self, signal: DestSignal, payload: &Bytes) -> bool {
        let batch_uid = next_batch_uid();
        self.try_enqueue_payload(signal, BatchPayload::Otlp(payload.clone()), batch_uid)
    }

    fn try_enqueue_payload(
        &self,
        signal: DestSignal,
        payload: BatchPayload,
        batch_uid: u64,
    ) -> bool {
        let refused = self.offer(signal, payload, batch_uid);
        if let Some((payload, reason)) = &refused {
            self.count_refused(signal, payload, reason);
        }
        refused.is_none()
    }

    fn count_refused(&self, signal: DestSignal, payload: &BatchPayload, reason: &str) {
        let drops = &self.rt.metrics.backpressure_drops;
        drops.fetch_add(1, Ordering::Relaxed);
        record_dropped_batch(&self.rt, signal, payload, reason);
    }

    /// Take a batch if there is room for it in the queue or on the disk. Otherwise it comes back with
    /// the reason, and is not counted.
    fn offer(
        &self,
        signal: DestSignal,
        payload: BatchPayload,
        batch_uid: u64,
    ) -> Option<(BatchPayload, &'static str)> {
        const DISK_FULL: &str = "disk_queue_full";
        if !self.rt.cfg.accepts_signal(signal) {
            return None;
        }
        if self.rt.cfg.wal_mode.trim().eq_ignore_ascii_case("always") {
            match self.rt.spill_to_wal(signal, &payload, batch_uid) {
                SpillOutcome::Spilled(_) => return None,
                SpillOutcome::DiskFull => return Some((payload, DISK_FULL)),
                SpillOutcome::Unavailable => {}
            }
        }
        let cost = self.cost(&payload);
        let (payload, reason) = match Arc::clone(&self.byte_budget).try_acquire_many_owned(cost) {
            Ok(permit) => {
                let job = DestJob::single(signal, payload, batch_uid, permit);
                // (a job of `single` always has one item)
                let back = self.tx.try_send(job).err()?.into_inner();
                let item = back.items.into_iter().next()?;
                (item.payload, "queue_capacity_exhausted")
            }
            Err(_) => (payload, "queue_byte_budget_exhausted"),
        };
        match self.rt.spill_to_wal(signal, &payload, batch_uid) {
            SpillOutcome::Spilled(_) => None,
            SpillOutcome::DiskFull => Some((payload, DISK_FULL)),
            SpillOutcome::Unavailable => Some((payload, reason)),
        }
    }

    async fn enqueue_backpressured(&self, signal: DestSignal, payload: &Bytes) -> bool {
        let batch_uid = next_batch_uid();
        self.enqueue_payload_backpressured(signal, BatchPayload::Otlp(payload.clone()), batch_uid)
            .await
    }

    /// Put a batch into the queue as soon as there is room. `false` if the worker stopped.
    async fn enqueue_when_room(
        &self,
        signal: DestSignal,
        payload: &BatchPayload,
        uid: u64,
    ) -> bool {
        // Only where the sender waits anyway: with "drop", a full queue means something. Batches for
        // a slow destination wait for each other, so that its requests are full.
        let slot = if payload.waits_for_more(self.rt.cfg.kind)
            || !payload.is_preencoded()
            || self.rt.is_busy.load(Ordering::Relaxed)
        {
            None
        } else {
            Arc::clone(&self.encoded_slots).acquire_owned().await.ok()
        };
        let budget = Arc::clone(&self.byte_budget);
        let Ok(permit) = budget.acquire_many_owned(self.cost(payload)).await else {
            return false;
        };
        let Ok(place) = self.tx.reserve().await else {
            return false;
        };
        let mut job = DestJob::single(signal, payload.clone(), uid, permit);
        job.slot = slot;
        place.send(job);
        true
    }

    /// The end of [`Self::enqueue_payload_backpressured`] when Hallow stops.
    async fn persist(&self, signal: DestSignal, payload: &BatchPayload, batch_uid: u64) -> bool {
        persist_overflow_on_shutdown(&self.rt, signal, batch_uid, payload, &self.dlq_seq).await
    }

    async fn enqueue_payload_backpressured(
        &self,
        signal: DestSignal,
        payload: BatchPayload,
        batch_uid: u64,
    ) -> bool {
        if !self.rt.cfg.accepts_signal(signal) {
            return true;
        }
        let mut s_rx = self.shutdown_rx.clone();
        let is_stopping = |s_rx: &watch::Receiver<bool>| {
            self.draining.load(Ordering::Acquire) || is_shutdown(s_rx)
        };
        if let Some(buffer) = &self.rt.wal
            && self.rt.cfg.wal_mode.trim().eq_ignore_ascii_case("always")
        {
            loop {
                let room = buffer.room.notified();
                let drain_notified = self.draining_notify.notified();
                match self.rt.append_to_wal(signal, &payload, batch_uid) {
                    // Not safe if the flush failed: the sender has to send it again.
                    SpillOutcome::Spilled(stored) => return stored.flushed().await,
                    _ if is_stopping(&s_rx) => {
                        return self.persist(signal, &payload, batch_uid).await;
                    }
                    SpillOutcome::DiskFull => tokio::select! {
                        () = room => {}
                        () = drain_notified => {}
                        _ = s_rx.changed() => {}
                    },
                    SpillOutcome::Unavailable => break,
                }
            }
        }
        if self.rt.cfg.on_backpressure.eq_ignore_ascii_case("drop") {
            return self.try_enqueue_payload(signal, payload, batch_uid);
        }
        let mut may_spill = self.rt.overflows_to_disk();
        if may_spill && self.rt.is_behind() {
            match self.rt.append_to_wal(signal, &payload, batch_uid) {
                SpillOutcome::Spilled(stored) => return stored.flushed().await,
                SpillOutcome::DiskFull | SpillOutcome::Unavailable => may_spill = false,
            }
        }
        if is_stopping(&s_rx) && self.rt.wal_is_full() {
            return self.persist(signal, &payload, batch_uid).await;
        }
        let mut queued = std::pin::pin!(self.enqueue_when_room(signal, &payload, batch_uid));
        loop {
            let drain_notified = self.draining_notify.notified();
            tokio::select! {
                biased;
                is_queued = &mut queued => {
                    return is_queued || self.persist(signal, &payload, batch_uid).await;
                }
                () = tokio::time::sleep(SPILL_AFTER), if may_spill => {
                    match self.rt.append_to_wal(signal, &payload, batch_uid) {
                        SpillOutcome::Spilled(stored) => return stored.flushed().await,
                        SpillOutcome::DiskFull | SpillOutcome::Unavailable => may_spill = false,
                    }
                }
                () = drain_notified, if self.rt.wal_is_full() => {
                    return self.persist(signal, &payload, batch_uid).await;
                }
                _ = s_rx.changed() => {
                    if is_shutdown(&s_rx) {
                        return self.persist(signal, &payload, batch_uid).await;
                    }
                }
            }
        }
    }
}

#[derive(Debug)]
struct CompiledRoute {
    match_signal: Option<DestSignal>,
    match_service: String,
    match_output: String,
    targets: Vec<usize>,
    weighted_ring: Vec<usize>,
    pool_mode: RoutePoolMode,
    only_new: bool,
    final_route: bool,
    own: bool,
    cursor: AtomicUsize,
}

/// What a destination gets of some logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Gets {
    All,
    /// Those that are new.
    New,
    Nothing,
}

/// What became of a batch.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Dispatched {
    /// Some destination takes it.
    pub is_taken: bool,
    /// Some destination has it, in its queue or on its disk.
    pub is_kept: bool,
    /// So many of its logs are for destinations that only get new ones, and went to none.
    pub held_back: u64,
}

/// A service of a part of a batch, and where that part is.
type BatchPart<'p> = (&'p str, Vec<Range<usize>>);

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
    /// Every `match_service` that does not take all.
    services: Vec<String>,
    metrics: Arc<DestinationsMetrics>,
    draining: Arc<AtomicBool>,
    draining_notify: Arc<Notify>,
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
            services: Vec::new(),
            metrics: Arc::new(DestinationsMetrics::default()),
            draining: Arc::new(AtomicBool::new(false)),
            draining_notify: Arc::new(Notify::new()),
            shutdown_tx,
            tasks: Mutex::new(Vec::new()),
        }
    }

    /// Spawn isolated worker pools for every enabled destination in `cfg`.
    ///
    /// # Errors
    /// Returns a diagnostic error string on invalid destination config, TLS setup, or DLQ/WAL URI.
    pub fn spawn(cfg: &DestinationsConfig) -> Result<Self, String> {
        Self::with_secrets(cfg, &SecretsConfig::default(), None)
    }

    /// Like [`Self::spawn`], and `secrets` says where tokens and passwords are read. After a change
    /// of the settings, the destinations go on with the counters they had `before`.
    ///
    /// # Errors
    /// The same as [`Self::spawn`].
    #[allow(clippy::too_many_lines)]
    pub fn with_secrets(
        cfg: &DestinationsConfig,
        secrets: &SecretsConfig,
        before: Option<&DestinationsMetrics>,
    ) -> Result<Self, String> {
        if !cfg.enabled || cfg.destinations.is_empty() {
            return Ok(Self::disabled());
        }
        let resolver = Arc::new(SecretsResolver::new(secrets.clone())?);

        let mut workers = Vec::new();
        let mut receivers = Vec::new();
        let mut name_to_idx = HashMap::new();
        let mut per_dest_metrics = Vec::new();
        let mut per_dest_meta = Vec::new();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let draining = Arc::new(AtomicBool::new(false));
        let draining_notify = Arc::new(Notify::new());
        let seq = Arc::new(AtomicU64::new(0));

        let enabled = cfg.destinations.iter().filter(|d| d.enabled).count();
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
            let http2_only = d.kind == DestinationKind::OtlpGrpc;
            let client = crate::tls::build_paced_http_client(&d.tls, http2_only, &d.tcp_congestion)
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
            let fsync_on_write = match d.wal_sync_mode.trim().to_ascii_lowercase().as_str() {
                "" | "relaxed" => false,
                "fsync" => true,
                other => {
                    return Err(format!(
                        "destination '{}' has invalid wal_sync_mode '{other}' (expected relaxed or fsync)",
                        d.name
                    ));
                }
            };
            let wal_policy = if d.on_backpressure.trim().eq_ignore_ascii_case("drop") {
                WalFullPolicy::EvictOldest
            } else {
                WalFullPolicy::RejectWhenFull
            };
            let max_bytes = d
                .wal_max_bytes
                .as_u64()
                .clamp(MIN_WAL_MAX_BYTES, MAX_WAL_MAX_BYTES);
            let limits = buffer::Limits {
                max_bytes,
                segment_bytes: d.wal_segment_bytes.as_u64().clamp(4 * 1024, max_bytes),
                flushes: fsync_on_write,
                policy: wal_policy,
            };
            let buffer_dir = cfg.buffer_dir(d);
            let opened = if d.keeps_on_disk() {
                DiskBuffer::open(&buffer_dir, limits).map(Some)
            } else {
                DiskBuffer::left_over(&buffer_dir, limits)
            };
            let wal = match opened {
                Ok(wal) => wal,
                Err(e) => {
                    let error = format!(
                        "destination '{}' has no disk buffer, `wal_dir` {}: {e}",
                        d.name,
                        buffer_dir.display()
                    );
                    // Nobody chose this folder, and before 0.29 there was no buffer without one.
                    if before.is_some() || !d.wal_dir.trim().is_empty() {
                        return Err(error);
                    }
                    log_event(
                        LogLevel::Error,
                        "dest_buffer_not_opened",
                        &[("dest", d.name.trim()), ("error", &error)],
                    );
                    None
                }
            };

            let cap = d.queue_capacity.clamp(16, 65_536);
            let (tx, rx) = mpsc::channel::<DestJob>(cap);
            let sm = before
                .and_then(|before| before.of(d.name.trim(), d.kind))
                .unwrap_or_default();
            sm.circuit_open.store(0, Ordering::Relaxed);
            let circuit_breaker = Arc::new(DestCircuitBreaker::new(
                d.circuit_breaker_failures,
                d.circuit_breaker_cooldown_ms,
            ));
            let idx = workers.len();
            name_to_idx.insert(d.name.trim().to_owned(), idx);
            per_dest_metrics.push((d.name.trim().to_owned(), d.kind, Arc::clone(&sm)));
            per_dest_meta.push(d.public_meta());
            if destination_lacks_durability_fallback(d) {
                log_event(
                    LogLevel::Warn,
                    "dest_no_durability_fallback",
                    &[
                        ("dest", d.name.trim()),
                        ("kind", d.kind.as_str()),
                        ("wal_mode", d.wal_mode.trim()),
                        (
                            "message",
                            if d.on_backpressure.trim().eq_ignore_ascii_case("drop") {
                                "destination has no WAL, DLQ, or failover configured; failed batches will be dropped after retries"
                            } else {
                                "destination has no WAL, DLQ, or failover configured; during an outage batches wait in memory and are lost if Hallow stops before it ends"
                            },
                        ),
                    ],
                );
            }
            let needs_a_place = match d.kind {
                DestinationKind::Clickhouse => {
                    Some("add a Map(String, String) column and set attributes_field to its name")
                }
                DestinationKind::Bigquery
                | DestinationKind::Snowflake
                | DestinationKind::AzureMonitor
                | DestinationKind::Sentinel => {
                    Some("add a column for JSON and set attributes_field to its name")
                }
                DestinationKind::Loki => Some(
                    "set attributes_field = \"structured_metadata\" (Loki 3), or format = \"json\"",
                ),
                _ => None,
            };
            if let Some(how) = needs_a_place
                && d.accepts_signal(DestSignal::Logs)
                && d.fields_name().is_empty()
            {
                let message = format!(
                    "only time, severity, service and text of each log are sent; {how} to keep the host, trace ids and other fields"
                );
                log_event(
                    LogLevel::Warn,
                    "dest_fields_not_sent",
                    &[
                        ("dest", d.name.trim()),
                        ("kind", d.kind.as_str()),
                        ("message", &message),
                    ],
                );
            }

            let mut rt_cfg = d.clone();
            if rt_cfg.is_fifo_queue() {
                // One request after the other, or the logs would not stay in their order.
                rt_cfg.concurrency = 1;
            }
            if rt_cfg.kind == DestinationKind::SplunkHec
                && rt_cfg.splunk_hec_ack_enabled
                && rt_cfg.splunk_hec_channel.trim().is_empty()
            {
                rt_cfg.splunk_hec_channel = generate_splunk_hec_channel();
            }
            let quarantine_path = if !d.quarantine_dir.trim().is_empty() {
                PathBuf::from(d.quarantine_dir.trim())
            } else if d.keeps_on_disk() || !d.wal_dir.trim().is_empty() {
                buffer_dir.join("quarantine")
            } else {
                std::env::temp_dir()
                    .join("hallow-quarantine")
                    .join(sanitize_dest_name(d.name.trim()))
            };
            let quarantine = Arc::new(Mutex::new(BoundedQuarantine::new(
                quarantine_path,
                d.quarantine_max_bytes.as_u64(),
            )));
            let requests = Arc::new(Requests::new(&rt_cfg, d.sent_byte_cap(enabled)));
            sm.note_requests(requests.at_once());
            let rt = DestRuntime {
                secrets: [&d.token, &d.password]
                    .into_iter()
                    .any(|value| is_destination_reference(value))
                    .then(|| {
                        Arc::new(DestSecrets {
                            resolver: Arc::clone(&resolver),
                            known: Mutex::default(),
                            reading: Arc::default(),
                        })
                    }),
                cfg: Arc::new(rt_cfg),
                metrics: sm,
                client,
                wires: Arc::default(),
                dlq_store,
                quarantine,
                keeps_on_disk: d.keeps_on_disk() && wal.is_some(),
                wal,
                wal_policy,
                pacer: Arc::new(Mutex::new(DrainPacer::new(d.wal_drain_max_bps))),
                circuit_breaker,
                drop_log: Arc::new(RateLimitedLog::new()),
                disk_log: Arc::new(RateLimitedLog::new()),
                auth_log: Arc::new(RateLimitedLog::new()),
                not_found_log: Arc::new(RateLimitedLog::new()),
                perm_log: Arc::new(RateLimitedLog::new()),
                ack_cfg_log: Arc::new(RateLimitedLog::new()),
                wait_log: Arc::new(RateLimitedLog::new()),
                refuses_all: Arc::default(),
                is_busy: Arc::default(),
                requests,
                shutdown_rx: shutdown_rx.clone(),
            };
            rt.note_disk_bytes();
            workers.push(DestWorkerHandle {
                #[cfg(all(feature = "own-net", target_os = "linux"))]
                at_once: Arc::default(),
                byte_budget: Arc::clone(&rt.requests.bytes),
                encoded_slots: Arc::clone(&rt.requests.slots),
                rt,
                tx,
                draining: Arc::clone(&draining),
                draining_notify: Arc::clone(&draining_notify),
                dlq_seq: Arc::clone(&seq),
                shutdown_rx: shutdown_rx.clone(),
            });
            receivers.push(rx);
        }

        if workers.is_empty() {
            return Ok(Self::disabled());
        }

        let off = cfg.destinations.iter().filter(|d| !d.enabled);
        let off = off.map(|d| d.name.trim()).collect();
        let routes = compile_routes(&cfg.routes, &workers, &name_to_idx, &off)?;
        let mut services: Vec<String> = routes.iter().map(|r| r.match_service.clone()).collect();
        services.retain(|service| !takes_all(service));
        services.sort_unstable();
        services.dedup();
        let shared_runtimes: Arc<[DestRuntime]> =
            Arc::from(workers.iter().map(|w| w.rt.clone()).collect::<Vec<_>>());
        let shared_map = Arc::new(name_to_idx.clone());

        let mut tasks = Vec::with_capacity(workers.len());
        for (idx, rx) in receivers.into_iter().enumerate() {
            let r_slice = Arc::clone(&shared_runtimes);
            let n_map = Arc::clone(&shared_map);
            let dlq_seq = Arc::clone(&seq);
            let s_rx = shutdown_rx.clone();
            // What an earlier run left is sent at once.
            let send_wal_at = r_slice[idx].wal_has_pending().then(Instant::now);
            tasks.push(tokio::spawn(run_destination_worker(
                idx,
                rx,
                r_slice,
                n_map,
                dlq_seq,
                s_rx,
                send_wal_at,
            )));
        }

        Ok(Self {
            enabled: true,
            workers,
            name_to_idx,
            routes,
            services,
            metrics: Arc::new(DestinationsMetrics {
                per_dest: per_dest_metrics,
                per_dest_meta,
            }),
            draining,
            draining_notify,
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

    /// Returns `true` when any matching `on_backpressure = "block"` destination has a full
    /// disk WAL and cannot accept `payload_bytes` without deleting already-accepted segments.
    /// Used by HTTP/gRPC ingress to immediately return HTTP `503`/`429` to senders.
    pub fn would_reject_wal_full(
        &self,
        signal: DestSignal,
        service_name: &str,
        payload_bytes: usize,
        in_flight_ingress_bytes: usize,
    ) -> bool {
        if !self.enabled {
            return false;
        }
        if self.routes.is_empty() {
            return self.workers.iter().any(|w| {
                w.rt.would_reject_wal_full(signal, payload_bytes, in_flight_ingress_bytes)
            });
        }
        for route in self.matching(signal, service_name, None) {
            let blocked = match route.pool_mode {
                RoutePoolMode::Fanout | RoutePoolMode::Weighted => route.targets.iter().any(|&i| {
                    self.workers[i].rt.would_reject_wal_full(
                        signal,
                        payload_bytes,
                        in_flight_ingress_bytes,
                    )
                }),
                RoutePoolMode::Failover => {
                    let mut targets = self.accepting(&route.targets, signal).peekable();
                    targets.peek().is_some()
                        && targets.all(|i| {
                            self.workers[i].rt.would_reject_wal_full(
                                signal,
                                payload_bytes,
                                in_flight_ingress_bytes,
                            )
                        })
                }
            };
            if blocked {
                return true;
            }
        }
        false
    }

    /// The routes for a batch, up to a final one in each list. When the `outputs` are not known yet,
    /// all that may take a part of it.
    fn matching<'a>(
        &'a self,
        signal: DestSignal,
        service: &'a str,
        outputs: Option<&'a [Arc<str>]>,
    ) -> impl Iterator<Item = &'a CompiledRoute> + 'a {
        let mut lists = RouteLists::default();
        self.routes.iter().filter(move |route| {
            let all_outputs = takes_all(&route.match_output);
            let of_output = |outputs: &[Arc<str>]| {
                let mut outputs = outputs.iter().filter(|name| &***name != REPEATS);
                outputs.any(|name| name_matches(&route.match_output, name))
            };
            let matches = route.match_signal.is_none_or(|only| only == signal)
                && name_matches(&route.match_service, service)
                && (all_outputs || outputs.is_none_or(of_output));
            let all_of_it = all_outputs || outputs.is_some();
            lists.takes(route.own, matches, route.final_route && all_of_it)
        })
    }

    /// Where the services of an OTLP batch are, those with the same routes together. `None` when
    /// all of it takes the same routes.
    fn split<'p>(&self, batch: &'p [u8]) -> Option<Vec<BatchPart<'p>>> {
        if self.services.is_empty() {
            return None;
        }
        let mut parts: Vec<BatchPart<'p>> = Vec::new();
        let (mut pos, mut last) = (0, 0);
        while pos < batch.len() {
            let start = pos;
            let (field, wire_type) = read_tag(batch, &mut pos).ok()?;
            if (field, wire_type) != (1, WIRE_LEN) {
                skip_field(batch, &mut pos, wire_type).ok()?;
                continue;
            }
            let entry = read_len_delimited(batch, &mut pos).ok()?;
            let service = service_or_unknown(entry_service_name(entry));
            if parts.get(last).is_none_or(|(of, _)| *of != service) {
                let same_routes = |of: &str| {
                    let mut all = self.services.iter();
                    all.all(|some| name_matches(some, of) == name_matches(some, service))
                };
                let known = parts.iter().position(|(of, _)| same_routes(of));
                last = known.unwrap_or_else(|| {
                    parts.push((service, Vec::new()));
                    parts.len() - 1
                });
            }
            match parts[last].1.last_mut() {
                Some(range) if range.end == start => range.end = pos,
                _ => parts[last].1.push(start..pos),
            }
        }
        (parts.len() > 1).then_some(parts)
    }

    /// Cut an OTLP batch into parts that each go one way, with a service of each.
    pub fn parts<'p>(&self, batch: &'p Bytes) -> Vec<(&'p str, Bytes)> {
        let Some(parts) = self.split(batch) else {
            return vec![(first_service(batch), batch.clone())];
        };
        let cut = |ranges: Vec<Range<usize>>| match &ranges[..] {
            [only] => batch.slice(only.clone()),
            _ => Bytes::from(ranges.into_iter().fold(Vec::new(), |mut part, range| {
                part.extend_from_slice(&batch[range]);
                part
            })),
        };
        let parts = parts.into_iter();
        parts.map(|(of, ranges)| (of, cut(ranges))).collect()
    }

    /// [`Self::would_reject_wal_full`] for an OTLP batch, which may hold logs of many services.
    pub fn would_reject_batch(&self, signal: DestSignal, batch: &[u8], in_flight: usize) -> bool {
        let Some(parts) = self.split(batch) else {
            let service = first_service(batch);
            return self.would_reject_wal_full(signal, service, batch.len(), in_flight);
        };
        parts.iter().any(|(service, ranges)| {
            let bytes = ranges.iter().map(ExactSizeIterator::len).sum();
            self.would_reject_wal_full(signal, service, bytes, in_flight)
        })
    }

    /// Those of `targets` that take `signal`.
    fn accepting<'a>(
        &'a self,
        targets: &'a [usize],
        signal: DestSignal,
    ) -> impl Iterator<Item = usize> + 'a {
        targets
            .iter()
            .copied()
            .filter(move |&idx| self.workers[idx].rt.cfg.accepts_signal(signal))
    }

    /// The next target of a weighted route. Targets that do not take `signal` get no turn.
    fn weighted_target(&self, route: &CompiledRoute, signal: DestSignal) -> Option<usize> {
        let turns = self.accepting(&route.weighted_ring, signal).count();
        let turn = route
            .cursor
            .fetch_add(1, Ordering::Relaxed)
            .checked_rem(turns)?;
        self.accepting(&route.weighted_ring, signal).nth(turn)
    }

    /// The targets of a failover route that take `signal`, in their order, without those that are
    /// down now. All of them when every one is down.
    fn failover_order<'a>(
        &'a self,
        route: &'a CompiledRoute,
        signal: DestSignal,
    ) -> impl Iterator<Item = usize> + 'a {
        let is_up = |idx: usize| self.workers[idx].rt.circuit_breaker.can_attempt();
        let any_up = self.accepting(&route.targets, signal).any(is_up);
        self.accepting(&route.targets, signal).filter(move |&idx| {
            let up = !any_up || is_up(idx);
            if !up {
                self.workers[idx]
                    .rt
                    .metrics
                    .failovers
                    .fetch_add(1, Ordering::Relaxed);
            }
            up
        })
    }

    /// Non-blocking zero-copy dispatch of one OTLP wire batch across all matching routes. Returns
    /// `false` when no destination takes it.
    pub fn dispatch(&self, signal: DestSignal, service_name: &str, payload: &Bytes) -> bool {
        self.dispatch_outputs(signal, service_name, &[], payload)
            .is_taken
    }

    /// [`Self::dispatch`] for logs that rules sent to `outputs`.
    pub fn dispatch_outputs(
        &self,
        signal: DestSignal,
        service_name: &str,
        outputs: &[Arc<str>],
        payload: &Bytes,
    ) -> Dispatched {
        let mut done = Dispatched::default();
        if !self.enabled {
            return done;
        }
        if self.routes.is_empty() {
            // Default fan-out to every enabled destination accepting `signal`.
            for w in &self.workers {
                if w.rt.cfg.accepts_signal(signal) {
                    done.is_kept |= w.try_enqueue(signal, payload);
                    done.is_taken = true;
                }
            }
            return done;
        }

        // (a destination gets it once, however many routes lead there)
        let mut sent = HashSet::new();
        let mut held_back = Vec::new();
        let are_repeats = outputs.iter().any(|name| &**name == REPEATS);
        for route in self.matching(signal, service_name, Some(outputs)) {
            done.is_taken |= self.accepting(&route.targets, signal).next().is_some();
            if route.only_new && are_repeats {
                let most = match route.pool_mode {
                    RoutePoolMode::Fanout => usize::MAX,
                    RoutePoolMode::Weighted | RoutePoolMode::Failover => 1,
                };
                held_back.extend(self.accepting(&route.targets, signal).take(most));
                continue;
            }
            match route.pool_mode {
                RoutePoolMode::Fanout => {
                    for &idx in &route.targets {
                        if sent.insert(idx) {
                            done.is_kept |= self.workers[idx].try_enqueue(signal, payload);
                        }
                    }
                }
                RoutePoolMode::Weighted => {
                    if let Some(idx) = self.weighted_target(route, signal)
                        && sent.insert(idx)
                    {
                        done.is_kept |= self.workers[idx].try_enqueue(signal, payload);
                    }
                }
                RoutePoolMode::Failover => {
                    // (it is only lost when none of them has room)
                    let mut refused = None;
                    for idx in self.failover_order(route, signal) {
                        let worker = &self.workers[idx];
                        let is_known = sent.contains(&idx);
                        refused = if is_known {
                            None
                        } else {
                            let batch = BatchPayload::Otlp(payload.clone());
                            let back = worker.offer(signal, batch, next_batch_uid());
                            back.map(|back| (worker, back))
                        };
                        if refused.is_none() {
                            done.is_kept |= !is_known;
                            sent.insert(idx);
                            break;
                        }
                        let failovers = &worker.rt.metrics.failovers;
                        failovers.fetch_add(1, Ordering::Relaxed);
                    }
                    if let Some((worker, (batch, reason))) = refused {
                        worker.count_refused(signal, &batch, reason);
                    }
                }
            }
        }
        held_back.retain(|idx| !sent.contains(idx));
        let count = self.count_held_back(signal, &mut held_back, payload);
        done.held_back = if sent.is_empty() { count } else { 0 };
        done
    }

    /// Count the logs of `payload` that these destinations did not get. Returns how many they are.
    fn count_held_back(&self, signal: DestSignal, from: &mut Vec<usize>, payload: &[u8]) -> u64 {
        if from.is_empty() {
            return 0;
        }
        from.sort_unstable();
        from.dedup();
        let count = count_otlp_batch_events(signal, payload);
        for &idx in &*from {
            self.add_held_back(idx, count);
        }
        count
    }

    /// The destination `idx` did not get `count` logs, because it only gets new ones.
    pub(crate) fn add_held_back(&self, idx: usize, count: u64) {
        let metrics = &self.workers[idx].rt.metrics;
        metrics.held_back_events.fetch_add(count, Ordering::Relaxed);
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
    ) -> bool {
        self.dispatch_outputs_backpressured(signal, service_name, &[], payload)
            .await
            .is_taken
    }

    /// [`Self::dispatch_backpressured`] for logs that rules sent to `outputs`.
    pub async fn dispatch_outputs_backpressured(
        &self,
        signal: DestSignal,
        service_name: &str,
        outputs: &[Arc<str>],
        payload: &Bytes,
    ) -> Dispatched {
        let mut done = Dispatched::default();
        if !self.enabled {
            return done;
        }
        if self.routes.is_empty() {
            for w in &self.workers {
                if w.rt.cfg.accepts_signal(signal) {
                    let _ = w.enqueue_backpressured(signal, payload).await;
                    done.is_taken = true;
                }
            }
            return done;
        }

        // (a destination gets it once, however many routes lead there)
        let mut sent = HashSet::new();
        let mut held_back = Vec::new();
        let are_repeats = outputs.iter().any(|name| &**name == REPEATS);
        for route in self.matching(signal, service_name, Some(outputs)) {
            done.is_taken |= self.accepting(&route.targets, signal).next().is_some();
            if route.only_new && are_repeats {
                let most = match route.pool_mode {
                    RoutePoolMode::Fanout => usize::MAX,
                    RoutePoolMode::Weighted | RoutePoolMode::Failover => 1,
                };
                held_back.extend(self.accepting(&route.targets, signal).take(most));
                continue;
            }
            match route.pool_mode {
                RoutePoolMode::Fanout => {
                    for &idx in &route.targets {
                        if sent.insert(idx) {
                            let _ = self.workers[idx]
                                .enqueue_backpressured(signal, payload)
                                .await;
                        }
                    }
                }
                RoutePoolMode::Weighted => {
                    if let Some(idx) = self.weighted_target(route, signal)
                        && sent.insert(idx)
                    {
                        let _ = self.workers[idx]
                            .enqueue_backpressured(signal, payload)
                            .await;
                    }
                }
                RoutePoolMode::Failover => {
                    for idx in self.failover_order(route, signal) {
                        if sent.contains(&idx)
                            || self.workers[idx]
                                .enqueue_backpressured(signal, payload)
                                .await
                        {
                            sent.insert(idx);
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
        }
        held_back.retain(|idx| !sent.contains(idx));
        let count = self.count_held_back(signal, &mut held_back, payload);
        done.held_back = if sent.is_empty() { count } else { 0 };
        done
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
                let Some((kind, batch_uid, payload)) = decode_dlq_envelope(&raw) else {
                    summary.failed += 1;
                    continue;
                };
                let Some(payload) = BatchPayload::from_stored(kind, payload, &rt.cfg.endpoint)
                else {
                    summary.failed += 1;
                    continue;
                };
                let signal = export_kind_to_signal(kind);
                let item = BatchItem { payload, batch_uid };
                let (mut left, mut reason, mut taken) = (Vec::new(), String::new(), 0);
                for part in split_by_name(&rt.cfg, signal, vec![item], |item| item) {
                    let (sent, result) = deliver_batch_items(rt, signal, &part).await;
                    sent.count(&rt.metrics);
                    taken += sent.events;
                    if !sent.refused.is_empty() {
                        reason = sent.reason;
                    }
                    left.extend(sent.refused);
                    if let Err(err) = result {
                        left.extend(err.rest.unwrap_or(part));
                        reason = err.reason;
                    }
                }
                // (nothing was taken, so what is stored may still be of use)
                if taken == 0 {
                    summary.failed += 1;
                    continue;
                }
                // Only what is left stays there.
                let mut kept = true;
                for BatchItem { payload, batch_uid } in &left {
                    let seq = &w.dlq_seq;
                    kept &= write_dlq_envelope(rt, signal, *batch_uid, &reason, payload, seq).await;
                }
                if kept {
                    let _ = store.delete(&meta.location).await;
                }
                if left.is_empty() {
                    rt.metrics.dlq_replayed.fetch_add(1, Ordering::Relaxed);
                    summary.replayed += 1;
                } else {
                    summary.failed += 1;
                }
            }
        }
        summary
    }

    /// What the destination `idx` gets of the logs of a service that rules sent to `outputs`.
    pub(crate) fn gets(&self, idx: usize, service: &str, outputs: &[Arc<str>]) -> Gets {
        if self.routes.is_empty() {
            return Gets::All;
        }
        let mut gets = Gets::Nothing;
        for route in self.matching(DestSignal::Logs, service, Some(outputs)) {
            let is_spare =
                route.pool_mode == RoutePoolMode::Failover && route.targets.first() != Some(&idx);
            if is_spare || !route.targets.contains(&idx) {
                continue;
            }
            if !route.only_new {
                return Gets::All;
            }
            gets = Gets::New;
        }
        gets
    }

    /// Does a route send only new logs there?
    pub(crate) fn has_only_new(&self, idx: usize) -> bool {
        let mut routes = self.routes.iter();
        routes.any(|route| route.only_new && route.targets.contains(&idx))
    }

    pub(crate) fn takes_logs(&self, idx: usize) -> bool {
        self.workers[idx].rt.cfg.accepts_signal(DestSignal::Logs)
    }

    /// Give logs to the destination `idx`, whatever the routes say. Waits until it has room, and
    /// returns whether it took them.
    pub(crate) async fn send_logs_to(&self, idx: usize, logs: &Bytes) -> bool {
        let to = &self.workers[idx];
        to.enqueue_backpressured(DestSignal::Logs, logs).await
    }

    /// Whether destination `idx` is set to drop what it has no room for.
    pub(crate) fn may_drop(&self, idx: usize) -> bool {
        let mode = self
            .workers
            .get(idx)
            .map(|w| w.rt.cfg.on_backpressure.trim());
        mode.is_none_or(|mode| mode.eq_ignore_ascii_case("drop"))
    }

    /// Lookup a named destination's live metrics handle.
    pub fn dest_metrics(&self, name: &str) -> Option<Arc<SingleDestMetrics>> {
        self.name_to_idx
            .get(name)
            .map(|&idx| Arc::clone(&self.workers[idx].rt.metrics))
    }

    /// Lookup a named destination's worker index.
    pub fn dest_index(&self, name: &str) -> Option<usize> {
        self.name_to_idx.get(name.trim()).copied()
    }

    /// Number of active destination workers in this router.
    #[inline]
    pub const fn dest_count(&self) -> usize {
        self.workers.len()
    }

    /// Access the configuration for destination worker `idx`.
    pub fn dest_config(&self, idx: usize) -> Option<&DestinationConfig> {
        self.workers.get(idx).map(|w| w.rt.cfg.as_ref())
    }

    /// Whether batches wait because destination `idx` answers slowly.
    pub(crate) fn busy_flag(&self, idx: usize) -> Arc<AtomicBool> {
        let worker = self.workers.get(idx);
        worker.map_or_else(Arc::default, |w| Arc::clone(&w.rt.is_busy))
    }

    /// Returns `true` when destination `idx` has a full blocking WAL and cannot accept
    /// `incoming_bytes` without deleting already-accepted segments.
    pub fn is_wal_full_for_dest(&self, idx: usize, incoming_bytes: usize) -> bool {
        self.workers.get(idx).is_some_and(|w| {
            w.rt.would_reject_wal_full(DestSignal::Logs, incoming_bytes, 0)
        })
    }

    /// Non-blocking enqueue of a finished, pre-encoded HTTP log batch to destination `idx`.
    pub fn try_enqueue_preencoded(
        &self,
        idx: usize,
        batch: EncodedHttpBatch,
        batch_uid: u64,
    ) -> bool {
        let Some(w) = self.workers.get(idx) else {
            return false;
        };
        w.try_enqueue_payload(DestSignal::Logs, BatchPayload::PreEncoded(batch), batch_uid)
    }

    /// Send an encoded batch at once, without the queue, if nothing waits there and nothing is wrong.
    /// The caller polls the future to its end: what fails goes to the queue, which tries again.
    /// Gives the batch back if it has to go through the queue.
    #[cfg(all(feature = "own-net", target_os = "linux"))]
    pub(crate) fn send_at_once(
        &self,
        idx: usize,
        batch: EncodedHttpBatch,
        batch_uid: u64,
    ) -> Result<impl Future<Output = ()> + Send + 'static, Box<EncodedHttpBatch>> {
        let Some(handle) = self.workers.get(idx) else {
            return Err(Box::new(batch));
        };
        let rt = &handle.rt;
        let is_quiet = rt.cfg.concurrency != 1
            && rt.cfg.on_backpressure.eq_ignore_ascii_case("block")
            && !rt.cfg.wal_mode.trim().eq_ignore_ascii_case("always")
            && rt.circuit_breaker.is_closed()
            && !rt.is_behind()
            && !rt.wal_has_waiting()
            && !is_shutdown(&handle.shutdown_rx)
            && batch
                .uri
                .parse()
                .is_ok_and(|uri| crate::own_net::takes(&uri).is_some());
        let payload = BatchPayload::PreEncoded(batch.clone());
        if !is_quiet || payload.waits_for_more(rt.cfg.kind) {
            return Err(Box::new(batch));
        }
        // (without a place it counts as waiting, so that a slow destination gets more requests)
        let place = Arc::clone(&rt.requests.places).try_acquire_owned().ok();
        if place.is_none() && handle.at_once.load(Ordering::Relaxed) >= MOST_WITHOUT_PLACE {
            return Err(Box::new(batch));
        }
        let bytes = Arc::clone(&handle.byte_budget).try_acquire_many_owned(handle.cost(&payload));
        let Ok(permit) = bytes else {
            return Err(Box::new(batch));
        };
        let handle = handle.clone();
        Ok(async move {
            let signal = DestSignal::Logs;
            let _place = place;
            let _counted = CountedUp::new(&handle.at_once);
            let mut job = DestJob::single(signal, payload, batch_uid, permit);
            let (sent, result) = deliver_batch_items(&handle.rt, signal, &job.items).await;
            sent.settle(&handle.rt, signal, &handle.dlq_seq).await;
            let Err(error) = result else {
                handle.rt.circuit_breaker.record_success(&handle.rt.metrics);
                return;
            };
            // (without what the destination took already)
            if let Some(rest) = error.rest {
                job.items = rest;
            }
            if let Err(mpsc::error::SendError(job)) = handle.tx.send(job).await {
                for item in &job.items {
                    handle.persist(signal, &item.payload, item.batch_uid).await;
                }
            }
        })
    }

    /// Backpressure-aware async enqueue of a finished, pre-encoded HTTP log batch to
    /// destination `idx`, reusing the exact queue, WAL, DLQ, retry, and shutdown machinery.
    pub async fn enqueue_preencoded_backpressured(
        &self,
        idx: usize,
        batch: EncodedHttpBatch,
        batch_uid: u64,
    ) -> bool {
        let Some(w) = self.workers.get(idx) else {
            return false;
        };
        w.enqueue_payload_backpressured(
            DestSignal::Logs,
            BatchPayload::PreEncoded(batch),
            batch_uid,
        )
        .await
    }

    /// Keep a batch that destination `idx` has no room for at shutdown: in its WAL or dead letter
    /// store if it has one, and otherwise count the events as dropped.
    pub async fn persist_preencoded(&self, idx: usize, batch: EncodedHttpBatch, batch_uid: u64) {
        if let Some(w) = self.workers.get(idx) {
            let payload = BatchPayload::PreEncoded(batch);
            persist_overflow_on_shutdown(&w.rt, DestSignal::Logs, batch_uid, &payload, &w.dlq_seq)
                .await;
        }
    }

    /// Keep an OTLP log batch that destination `idx` has no room for at shutdown.
    pub(crate) async fn persist_logs(&self, idx: usize, logs: Bytes, batch_uid: u64) {
        if let Some(w) = self.workers.get(idx) {
            let payload = BatchPayload::Otlp(logs);
            persist_overflow_on_shutdown(&w.rt, DestSignal::Logs, batch_uid, &payload, &w.dlq_seq)
                .await;
        }
    }

    /// Notify backpressured callers that external ingress has stopped and shutdown is draining,
    /// so batches waiting on a full WAL persist via shutdown overflow rather than blocking drain.
    pub fn begin_ingress_drain(&self) {
        self.draining.store(true, Ordering::Release);
        self.draining_notify.notify_waiters();
    }

    /// Gracefully close all destination queues and drain all queued & in-flight deliveries.
    pub async fn shutdown(&self) {
        self.begin_ingress_drain();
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

/// A `service.name` as the routes see it.
fn service_or_unknown(name: &[u8]) -> &str {
    match std::str::from_utf8(name) {
        Ok("") | Err(_) => "unknown",
        Ok(name) => name,
    }
}

fn first_service(batch: &[u8]) -> &str {
    service_or_unknown(peek_first_resource_service_name(batch))
}

fn compile_routes(
    raw_routes: &[DestinationRouteConfig],
    workers: &[DestWorkerHandle],
    name_to_idx: &HashMap<String, usize>,
    off: &HashSet<&str>,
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
                if off.contains(tname.trim()) {
                    continue;
                }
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
            match_output: r.match_output.trim().to_owned(),
            targets,
            weighted_ring,
            pool_mode,
            only_new: r.only_new,
            final_route: r.final_route,
            own: r.own,
            cursor: AtomicUsize::new(0),
        });
    }
    Ok(out)
}

#[derive(Debug, Clone)]
struct DeliverError {
    reason: String,
    class: HttpFailureClass,
    status_code: Option<u16>,
    /// What is left to send, if that is less than what was given.
    rest: Option<Vec<BatchItem>>,
}

impl DeliverError {
    fn retryable(reason: String) -> Self {
        Self {
            reason,
            class: HttpFailureClass::Retryable,
            status_code: None,
            rest: None,
        }
    }
}

/// What became of a chunk, also when an error followed.
#[derive(Debug, Default)]
struct Sent {
    events: usize,
    bytes: usize,
    batches: usize,
    /// It did not work at once.
    was_retried: bool,
    /// Rows the destination answered it will never take, and what it said.
    refused: Vec<BatchItem>,
    reason: String,
}

impl Sent {
    fn is_none(&self) -> bool {
        self.events == 0 && self.refused.is_empty()
    }

    fn count(&self, metrics: &SingleDestMetrics) {
        for (counter, n) in [
            (&metrics.events_sent, self.events),
            (&metrics.batches_sent, self.batches),
            (&metrics.bytes_sent, self.bytes),
        ] {
            counter.fetch_add(n as u64, Ordering::Relaxed);
        }
    }

    /// Count what was delivered and set aside what was refused.
    async fn settle(&self, dest: &DestRuntime, signal: DestSignal, dlq_seq: &AtomicU64) {
        self.count(&dest.metrics);
        if !self.refused.is_empty() {
            dest.metrics.note_refusal(&self.reason);
        }
        for item in &self.refused {
            let (uid, payload) = (item.batch_uid, &item.payload);
            route_permanent_rejection(dest, signal, uid, &self.reason, payload, dlq_seq).await;
        }
    }
}

enum DeliveryOutcome {
    Delivered,
    FailedOver,
    Failed {
        job: DestJob,
        reason: String,
        class: HttpFailureClass,
    },
}

/// What a destination worker holds while its destination cannot take it.
#[derive(Default)]
struct Waiting {
    /// Batches for which the disk queue has no room yet.
    spill: VecDeque<(DestSignal, BatchItem)>,
    /// Failed batches that are sent again when the destination is back, see
    /// [`DestRuntime::waits_in_memory`]. They keep their share of `max_queue_bytes`.
    again: VecDeque<DestJob>,
    /// Batches that the destination took.
    delivered: u64,
    /// A shutdown has begun: nothing is kept for later.
    stopping: bool,
}

impl Waiting {
    /// Keep a batch that could not be sent, or give it back if it cannot wait here.
    fn keep(&mut self, dest: &DestRuntime, job: DestJob, reason: &str) -> Result<(), DestJob> {
        if self.stopping || !dest.waits_in_memory() {
            return Err(job);
        }
        dest.wait_log.emit(
            LogLevel::Warn,
            "dest_waiting",
            &[
                ("dest", dest.cfg.name.trim()),
                ("kind", dest.cfg.kind.as_str()),
                ("reason", reason),
                (
                    "message",
                    "the destination cannot take data; batches wait in memory and senders are slowed down until it is back",
                ),
            ],
        );
        self.again.push_back(job);
        Ok(())
    }

    /// Count a failed try of `job`. If the destination took others since the last one, the next try
    /// is 2 to 64 seconds later.
    fn count_failure(&self, job: &mut DestJob) {
        let refused = &mut job.refused;
        if refused.tries > 0 && self.delivered != refused.delivered {
            refused.alone += 1;
            refused.until = Some(Instant::now() + Duration::from_secs(1 << refused.alone.min(6)));
        }
        refused.tries += 1;
        refused.delivered = self.delivered;
    }

    /// Whether new batches are taken. When all that wait here failed twice, one new batch shows
    /// whether the destination or a batch is the cause.
    fn lets_more_in(&self, concurrency: usize) -> bool {
        self.again.len() <= concurrency && self.again.iter().all(|job| job.refused.tries > 1)
    }

    /// The batch to send again now, the one with the fewest tries first. While others are on their
    /// way (`busy`), only one that failed alone.
    fn next_again(&self, busy: bool) -> Option<usize> {
        let now = Instant::now();
        let due = |r: &Refused| r.until.is_none_or(|t| t <= now) && (!busy || r.alone > 0);
        (0..self.again.len())
            .filter(|&i| self.stopping || due(&self.again[i].refused))
            .min_by_key(|&i| self.again[i].refused.tries)
    }
}

/// Send `items` to the backup of destination `idx`, if it has one. Returns what is still to be sent.
async fn try_failover_delivery(
    idx: usize,
    signal: DestSignal,
    items: Vec<BatchItem>,
    runtimes: &[DestRuntime],
    name_to_idx: &HashMap<String, usize>,
) -> Vec<BatchItem> {
    let dest = &runtimes[idx];
    let backup = match name_to_idx.get(dest.cfg.failover_to.trim()) {
        Some(&b_idx) if b_idx != idx && runtimes[b_idx].cfg.accepts_signal(signal) => {
            &runtimes[b_idx]
        }
        _ => return items,
    };
    // (an encoded batch has the address and the form of its own destination)
    if items.iter().any(|item| item.payload.is_preencoded()) {
        return items;
    }
    dest.metrics.failovers.fetch_add(1, Ordering::Relaxed);
    let mut left = Vec::new();
    let mut chunks = split_by_name(&backup.cfg, signal, items, |item| item).into_iter();
    while let Some(chunk) = chunks.next() {
        let (sent, result) = deliver_batch_items(backup, signal, &chunk).await;
        sent.count(&backup.metrics);
        left.extend(sent.refused);
        if let Err(err) = result {
            left.extend(err.rest.unwrap_or(chunk));
            left.extend(chunks.flatten());
            break;
        }
    }
    left
}

fn spawn_delivery_task(
    idx: usize,
    job: DestJob,
    permit: OwnedSemaphorePermit,
    runtimes: Arc<[DestRuntime]>,
    name_to_idx: Arc<HashMap<String, usize>>,
    dlq_seq: Arc<AtomicU64>,
) -> JoinHandle<DeliveryOutcome> {
    tokio::spawn(async move {
        let _c_permit = permit;
        let dest = &runtimes[idx];
        let signal = job.signal;
        let (permits, slot, refused) = (job.permits, job.slot, job.refused);
        let mut stack = split_by_name(&dest.cfg, signal, job.items, |item| item);
        stack.reverse();
        let mut took_some = false;
        let mut splits = dest.small_splits();

        while let Some(mut chunk) = stack.pop() {
            let (sent, result) = deliver_batch_items(dest, signal, &chunk).await;
            sent.settle(dest, signal, &dlq_seq).await;
            took_some |= !sent.is_none();
            let Err(mut err) = result else {
                continue;
            };
            if let Some(rest) = err.rest.take() {
                chunk = rest;
            }
            let status = err.status_code;
            if let Some(right) = split_refused(signal, &mut chunk, status, &mut splits, |item| item)
            {
                stack.push(right);
                stack.push(chunk);
                continue;
            }
            if err.class == HttpFailureClass::Permanent {
                dest.metrics.note_refusal(&err.reason);
                for item in &chunk {
                    route_permanent_rejection(
                        dest,
                        signal,
                        item.batch_uid,
                        &err.reason,
                        &item.payload,
                        &dlq_seq,
                    )
                    .await;
                }
                continue;
            }
            dest.metrics.note_failure(&err.reason);
            // The next try starts with those that were not tried yet.
            let mut remaining: Vec<BatchItem> = stack.into_iter().rev().flatten().collect();
            remaining.append(&mut chunk);
            if err.class == HttpFailureClass::Retryable {
                remaining =
                    try_failover_delivery(idx, signal, remaining, &runtimes, &name_to_idx).await;
                if remaining.is_empty() {
                    return DeliveryOutcome::FailedOver;
                }
            }
            if took_some {
                dest.circuit_breaker.record_success(&dest.metrics);
            }
            return DeliveryOutcome::Failed {
                job: DestJob {
                    signal,
                    items: remaining,
                    permits,
                    slot,
                    refused,
                },
                reason: err.reason,
                class: err.class,
            };
        }
        dest.refuses_all.store(!took_some, Ordering::Relaxed);
        dest.requests.give_back(permits);
        DeliveryOutcome::Delivered
    })
}

fn emit_auth_error_alert(dest: &DestRuntime, signal: DestSignal, reason: &str, wal_retained: bool) {
    let total = dest
        .metrics
        .auth_errors
        .fetch_add(1, Ordering::Relaxed)
        .saturating_add(1);
    let total_str = total.to_string();
    dest.auth_log.emit(
        LogLevel::Error,
        "dest_auth_error",
        &[
            ("dest", dest.cfg.name.trim()),
            ("kind", dest.cfg.kind.as_str()),
            ("signal", signal.as_str()),
            ("reason", reason),
            ("wal_retained", if wal_retained { "true" } else { "false" }),
            ("total_auth_errors", &total_str),
        ],
    );
}

fn emit_not_found_error_alert(
    dest: &DestRuntime,
    signal: DestSignal,
    reason: &str,
    wal_retained: bool,
) {
    let total = dest
        .metrics
        .not_found_errors
        .fetch_add(1, Ordering::Relaxed)
        .saturating_add(1);
    let total_str = total.to_string();
    dest.not_found_log.emit(
        LogLevel::Error,
        "dest_not_found_error",
        &[
            ("dest", dest.cfg.name.trim()),
            ("kind", dest.cfg.kind.as_str()),
            ("signal", signal.as_str()),
            ("reason", reason),
            ("wal_retained", if wal_retained { "true" } else { "false" }),
            ("total_not_found_errors", &total_str),
        ],
    );
}

fn emit_permanent_error_log(dest: &DestRuntime, signal: DestSignal, reason: &str, action: &str) {
    let total = dest
        .metrics
        .permanent_errors
        .fetch_add(1, Ordering::Relaxed)
        .saturating_add(1);
    let total_str = total.to_string();
    dest.perm_log.emit(
        LogLevel::Error,
        "dest_permanent_error",
        &[
            ("dest", dest.cfg.name.trim()),
            ("kind", dest.cfg.kind.as_str()),
            ("signal", signal.as_str()),
            ("reason", reason),
            ("action", action),
            ("total_permanent_errors", &total_str),
        ],
    );
}

async fn route_permanent_rejection(
    dest: &DestRuntime,
    signal: DestSignal,
    batch_uid: u64,
    reason: &str,
    payload: &BatchPayload,
    dlq_seq: &AtomicU64,
) {
    let events = payload.event_count(signal);
    dest.metrics
        .refused_events
        .fetch_add(events, Ordering::Relaxed);
    if dest.dlq_store.is_some() {
        emit_permanent_error_log(dest, signal, reason, "dlq");
        write_dlq_envelope(dest, signal, batch_uid, reason, payload, dlq_seq).await;
    } else {
        emit_permanent_error_log(dest, signal, reason, "quarantine");
        write_quarantine_envelope(dest, signal, batch_uid, reason, payload, dlq_seq);
    }
}

async fn persist_overflow_on_shutdown(
    dest: &DestRuntime,
    signal: DestSignal,
    batch_uid: u64,
    payload: &BatchPayload,
    dlq_seq: &AtomicU64,
) -> bool {
    if dest.spill_to_wal_shutdown_overflow(signal, payload, batch_uid) {
        return true;
    }
    // WAL disabled or disk write failed: try DLQ, otherwise write_dlq_envelope calls
    // record_dropped_batch (counts hallow_dest_dropped_events_total + rate-limited error log).
    write_dlq_envelope(
        dest,
        signal,
        batch_uid,
        "wal_shutdown_overflow_write_failed",
        payload,
        dlq_seq,
    )
    .await;
    false
}

fn flush_pending_wal_spill(dest: &DestRuntime, waiting: &mut Waiting) {
    while let Some((sig, item)) = waiting.spill.front() {
        match dest.spill_to_wal(*sig, &item.payload, item.batch_uid) {
            SpillOutcome::Spilled(_) => {
                waiting.spill.pop_front();
            }
            SpillOutcome::DiskFull | SpillOutcome::Unavailable => break,
        }
    }
}

fn spill_items_or_defer(
    dest: &DestRuntime,
    signal: DestSignal,
    items: &[BatchItem],
    waiting: &mut Waiting,
) -> bool {
    if let Ok(overflow) = dest.spill_items_to_wal_checked(signal, items) {
        for item in overflow {
            waiting.spill.push_back((signal, item));
        }
        true
    } else {
        false
    }
}

async fn handle_delivery_outcome(
    dest: &DestRuntime,
    mut outcome: DeliveryOutcome,
    waiting: &mut Waiting,
    dlq_seq: &AtomicU64,
) {
    if let DeliveryOutcome::Failed { job, .. } = &mut outcome {
        waiting.count_failure(job);
    }
    match outcome {
        DeliveryOutcome::Delivered => {
            dest.circuit_breaker.record_success(&dest.metrics);
            waiting.delivered += 1;
        }
        DeliveryOutcome::FailedOver => {
            dest.circuit_breaker.record_failure(&dest.metrics);
        }
        DeliveryOutcome::Failed {
            mut job,
            reason,
            class,
        } => match class {
            HttpFailureClass::Permanent => {
                // Permanent client rejections (400/413/422) go straight to DLQ or bounded
                // on-disk quarantine without tripping the circuit breaker or blocking the WAL.
                dest.circuit_breaker.record_success(&dest.metrics);
                for item in &job.items {
                    route_permanent_rejection(
                        dest,
                        job.signal,
                        item.batch_uid,
                        &reason,
                        &item.payload,
                        dlq_seq,
                    )
                    .await;
                }
            }
            HttpFailureClass::Auth => {
                // Auth errors (401/403) stay in the WAL when configured and raise an error alert.
                dest.circuit_breaker.record_failure(&dest.metrics);
                let retained = spill_items_or_defer(dest, job.signal, &job.items, waiting);
                emit_auth_error_alert(dest, job.signal, &reason, retained);
                if !retained {
                    job = match waiting.keep(dest, job, &reason) {
                        Ok(()) => return,
                        Err(job) => job,
                    };
                    for item in &job.items {
                        write_dlq_envelope(
                            dest,
                            job.signal,
                            item.batch_uid,
                            &reason,
                            &item.payload,
                            dlq_seq,
                        )
                        .await;
                    }
                }
            }
            HttpFailureClass::NotFound => {
                // HTTP 404 (e.g. ClickHouse missing table/database): keep in WAL, retry on
                // circuit-breaker cooldown, and raise an error alert — just like 401/403.
                dest.circuit_breaker.record_failure(&dest.metrics);
                let retained = spill_items_or_defer(dest, job.signal, &job.items, waiting);
                emit_not_found_error_alert(dest, job.signal, &reason, retained);
                if !retained {
                    job = match waiting.keep(dest, job, &reason) {
                        Ok(()) => return,
                        Err(job) => job,
                    };
                    for item in &job.items {
                        write_dlq_envelope(
                            dest,
                            job.signal,
                            item.batch_uid,
                            &reason,
                            &item.payload,
                            dlq_seq,
                        )
                        .await;
                    }
                }
            }
            HttpFailureClass::Retryable => {
                dest.circuit_breaker.record_failure(&dest.metrics);
                // Spill failed batch into persistent DiskWal when configured; in "block" mode
                // keep any overflow in `waiting` until WAL frees space (never evicting).
                if spill_items_or_defer(dest, job.signal, &job.items, waiting) {
                    return;
                }
                job = match waiting.keep(dest, job, &reason) {
                    Ok(()) => return,
                    Err(job) => job,
                };
                for item in &job.items {
                    write_dlq_envelope(
                        dest,
                        job.signal,
                        item.batch_uid,
                        &reason,
                        &item.payload,
                        dlq_seq,
                    )
                    .await;
                }
            }
        },
    }
}

/// Put `items` at the end of the disk queue, unless that could push out others.
fn store_again(dest: &DestRuntime, signal: DestSignal, items: &[BatchItem]) -> bool {
    let bytes: usize = items.iter().map(|item| item.payload.byte_len() + 256).sum();
    let buffer = dest.wal.as_ref();
    buffer.is_some_and(|buffer| !buffer.is_full_for(bytes as u64, 0))
        && dest
            .spill_items_to_wal_checked(signal, items)
            .is_ok_and(|left| left.is_empty())
}

/// Frames of the disk buffer that go out together.
struct Part {
    signal: DestSignal,
    /// With the place of the frame in its segment.
    items: Vec<(usize, BatchItem)>,
    frames: Vec<usize>,
    /// The logs in a frame that this version cannot read.
    unreadable: u64,
}

/// Puts as many frames together as one request may have.
struct Parts<'a> {
    dest: &'a DestRuntime,
    frames: Peekable<std::vec::IntoIter<(usize, WalFrame)>>,
}

impl Iterator for Parts<'_> {
    type Item = Part;

    fn next(&mut self) -> Option<Part> {
        let cfg = &self.dest.cfg;
        let read = |frame: &WalFrame| {
            BatchPayload::from_stored(frame.job.kind, frame.job.payload.clone(), &cfg.endpoint)
        };
        let (place, first) = self.frames.next()?;
        let signal = export_kind_to_signal(first.job.kind);
        let mut part = Part {
            signal,
            items: Vec::new(),
            frames: vec![place],
            unreadable: 0,
        };
        let Some(payload) = read(&first) else {
            part.unreadable = first.job.item_count as u64;
            return Some(part);
        };
        let limits = cfg.effective_batch_limits();
        let max_bytes = payload.byte_limit(limits, cfg.kind);
        let max_rows = payload.row_limit(limits, cfg.kind);
        let (mut rows, mut bytes) = (payload.event_count(signal), payload.byte_len());
        let batch_uid = first.batch_uid;
        part.items.push((place, BatchItem { payload, batch_uid }));
        while max_rows > 1
            && let Some((place, next)) = self.frames.peek()
            && next.job.kind == first.job.kind
            && let Some(payload) = read(next)
            && part.items[0].1.payload.goes_with(&payload, cfg.kind)
        {
            rows = rows.saturating_add(payload.event_count(signal));
            bytes = bytes.saturating_add(payload.byte_len());
            if rows > max_rows as u64 || bytes > max_bytes {
                break;
            }
            let batch_uid = next.batch_uid;
            part.frames.push(*place);
            part.items.push((*place, BatchItem { payload, batch_uid }));
            self.frames.next();
        }
        Some(part)
    }
}

/// Sends what is in the disk buffer of a destination, while new batches go on coming in.
struct Drain {
    runtimes: Arc<[DestRuntime]>,
    idx: usize,
    /// Shared with the batches that do not go through the disk.
    requests: Arc<Semaphore>,
    dlq_seq: Arc<AtomicU64>,
    shutdown_rx: watch::Receiver<bool>,
    /// The destination did not take something.
    is_blocked: AtomicBool,
}

impl Drain {
    fn dest(&self) -> &DestRuntime {
        &self.runtimes[self.idx]
    }

    /// Send all there is, the oldest first. Returns `false` if the destination does not take it now.
    async fn run(self: &Arc<Self>) -> bool {
        let dest = self.dest();
        let Some(buffer) = &dest.wal else {
            return true;
        };
        // What comes in from now on waits for more, unless it is enough already.
        let newest = if dest.collects_in_wal() {
            buffer.close_newest()
        } else {
            None
        };
        let mut parts: Option<(u64, Parts)> = None;
        // Segments of which something is still on its way.
        let mut open: BTreeMap<u64, Taken> = BTreeMap::new();
        let mut sending = FuturesUnordered::new();
        let mut taking = None;
        let mut has_more = true;
        loop {
            // One alone shows whether the destination is back.
            let at_once = if dest.circuit_breaker.is_closed() {
                self.requests_at_once()
            } else {
                1
            };
            if sending.len() < at_once && self.goes_on() && taking.is_none() {
                if let Some((id, parts)) = &mut parts
                    && let Some(part) = parts.next()
                {
                    sending.push(self.start_part(*id, part));
                    continue;
                }
                // A little waits for more while others are on their way.
                let is_due = sending.is_empty()
                    && newest.is_none_or(|newest| {
                        buffer
                            .oldest_waiting()
                            .is_some_and(|oldest| oldest <= newest)
                    });
                if has_more && (is_due || dest.wal_has_full_batch()) {
                    taking = Some(Box::pin(self.take_next(buffer)));
                }
            }
            tokio::select! {
                taken = finished(&mut taking), if taking.is_some() => {
                    taking = None;
                    has_more = taken.is_some();
                    if let Some(mut taken) = taken {
                        let frames = std::mem::take(&mut taken.frames).into_iter().peekable();
                        parts = Some((taken.id(), Parts { dest, frames }));
                        open.insert(taken.id(), taken);
                    }
                }
                Some((id, arrived)) = sending.next(), if !sending.is_empty() => {
                    if let Some(taken) = open.get_mut(&id) {
                        taken.note_arrived(arrived);
                        if taken.is_done() {
                            open.remove(&id);
                            dest.note_disk_bytes();
                        }
                    }
                    has_more = true;
                }
                else => break,
            }
        }
        dest.circuit_breaker.give_up_probe();
        self.goes_on()
    }

    fn requests_at_once(&self) -> usize {
        if self.dest().cfg.wal_drain_max_bps > 0 {
            1
        } else {
            self.dest().requests.at_once()
        }
    }

    fn goes_on(&self) -> bool {
        !self.is_blocked.load(Ordering::Relaxed) && !is_shutdown(&self.shutdown_rx)
    }

    fn block(&self) {
        self.is_blocked.store(true, Ordering::Relaxed);
    }

    async fn take_next(&self, buffer: &Arc<DiskBuffer>) -> Option<Taken> {
        let dest = self.dest();
        match buffer.take().await {
            Ok(taken) => {
                let taken = taken?;
                if dest.circuit_breaker.allow_request() {
                    return Some(taken);
                }
            }
            Err(e) => {
                let error = e.to_string();
                let name = dest.cfg.name.trim();
                dest.wait_log.emit(
                    LogLevel::Error,
                    "dest_buffer_not_read",
                    &[("dest", name), ("error", &error)],
                );
            }
        }
        self.block();
        None
    }

    /// Whether the next request may go out, as soon as the pace allows it.
    async fn may_send(&self) -> bool {
        let pacer = self
            .dest()
            .pacer
            .lock()
            .map_or_else(|e| *e.into_inner(), |p| *p);
        let mut shutdown_rx = self.shutdown_rx.clone();
        self.goes_on() && pacer.wait_before_send(&mut shutdown_rx).await
    }

    fn note_failure(&self, signal: DestSignal, err: &DeliverError, took_some: bool) {
        let dest = self.dest();
        dest.metrics.note_failure(&err.reason);
        match err.class {
            HttpFailureClass::Auth => emit_auth_error_alert(dest, signal, &err.reason, true),
            HttpFailureClass::NotFound => {
                emit_not_found_error_alert(dest, signal, &err.reason, true);
            }
            HttpFailureClass::Permanent | HttpFailureClass::Retryable => {}
        }
        if took_some {
            dest.circuit_breaker.record_success(&dest.metrics);
        } else {
            dest.circuit_breaker.record_failure(&dest.metrics);
        }
    }

    /// Send `part` in a task of its own, so that more than one core can pack what goes out. Returns
    /// the frames of segment `id` that need not be sent again.
    fn start_part(
        self: &Arc<Self>,
        id: u64,
        part: Part,
    ) -> impl Future<Output = (u64, Vec<usize>)> + use<> {
        let drain = Arc::clone(self);
        let task = tokio::spawn({
            let drain = Arc::clone(self);
            async move {
                let Ok(_permit) = drain.requests.acquire().await else {
                    return Vec::new();
                };
                drain.deliver(part).await
            }
        });
        async move {
            let arrived = task.await.unwrap_or_else(|_| {
                drain.block();
                Vec::new()
            });
            (id, arrived)
        }
    }

    async fn deliver(&self, part: Part) -> Vec<usize> {
        let dest = self.dest();
        let Part {
            signal,
            items,
            mut frames,
            unreadable,
        } = part;
        if items.is_empty() {
            record_dropped_events(dest, signal, unreadable, "stored_batch_unreadable");
            return frames;
        }
        let mut stack = split_by_name(&dest.cfg, signal, items, |(_, item)| item);
        stack.reverse();
        let (mut took_some, mut taken) = (false, false);
        let (mut has_failed, mut is_mixed) = (false, false);
        let mut splits = dest.small_splits();
        while let Some(mut chunk) = stack.pop() {
            if !self.may_send().await {
                stack.push(chunk);
                has_failed = true;
                break;
            }
            let batch_items: Vec<BatchItem> = chunk.iter().map(|(_, b)| b.clone()).collect();
            let last = chunk.last().map_or(0, |(place, _)| *place);
            let raw_bytes: usize = batch_items.iter().map(|b| b.payload.byte_len()).sum();
            let send_started = Instant::now();
            let (sent, mut result) = deliver_batch_items(dest, signal, &batch_items).await;
            sent.settle(dest, signal, &self.dlq_seq).await;
            took_some |= !sent.is_none();
            taken |= !sent.is_none();
            if let Err(err) = &mut result {
                if let Some(rest) = err.rest.take() {
                    // These may come from any frame of the chunk.
                    is_mixed = true;
                    chunk = rest.into_iter().map(|item| (last, item)).collect();
                }
                let status = err.status_code;
                if let Some(right) =
                    split_refused(signal, &mut chunk, status, &mut splits, |(_, item)| item)
                {
                    stack.push(right);
                    stack.push(chunk);
                    continue;
                }
            }
            match result {
                Ok(()) => {
                    dest.circuit_breaker.record_success(&dest.metrics);
                    // Not when other parts of these frames are still to come.
                    if stack.iter().flatten().all(|(next, _)| *next > last) {
                        dest.metrics
                            .disk_buffer_replayed
                            .fetch_add(chunk.len() as u64, Ordering::Relaxed);
                    }
                    let bytes = if sent.bytes > 0 {
                        sent.bytes
                    } else {
                        raw_bytes
                    };
                    if let Ok(mut pacer) = dest.pacer.lock() {
                        pacer.record_sent(send_started, bytes);
                    }
                }
                Err(err) if err.class == HttpFailureClass::Permanent => {
                    // Permanent error (400/413/422): divert to DLQ or bounded on-disk quarantine
                    // so one malformed batch never blocks the WAL.
                    dest.metrics.note_refusal(&err.reason);
                    dest.circuit_breaker.record_success(&dest.metrics);
                    took_some = true;
                    for (_, item) in &chunk {
                        let (uid, payload) = (item.batch_uid, &item.payload);
                        let (reason, seq) = (&err.reason, &*self.dlq_seq);
                        route_permanent_rejection(dest, signal, uid, reason, payload, seq).await;
                    }
                }
                Err(err) => {
                    self.note_failure(signal, &err, took_some);
                    self.block();
                    stack.push(chunk);
                    has_failed = true;
                    break;
                }
            }
        }
        if taken || !has_failed {
            dest.refuses_all.store(!taken, Ordering::Relaxed);
        }
        if !has_failed {
            return frames;
        }
        // What was delivered of these frames is not sent again, if the rest can be stored again.
        let (places, rest): (Vec<usize>, Vec<BatchItem>) =
            stack.into_iter().rev().flatten().unzip();
        if took_some && store_again(dest, signal, &rest) {
            return frames;
        }
        frames.retain(|place| !is_mixed && !places.contains(place));
        frames
    }
}

/// Send what is in the disk buffer of destination `idx`, see [`Drain::run`].
fn spawn_drain(
    idx: usize,
    requests: &Arc<Semaphore>,
    runtimes: &Arc<[DestRuntime]>,
    dlq_seq: &Arc<AtomicU64>,
    shutdown_rx: &watch::Receiver<bool>,
) -> JoinHandle<bool> {
    let drain = Arc::new(Drain {
        runtimes: Arc::clone(runtimes),
        idx,
        requests: Arc::clone(requests),
        dlq_seq: Arc::clone(dlq_seq),
        shutdown_rx: shutdown_rx.clone(),
        is_blocked: AtomicBool::new(false),
    });
    tokio::spawn(async move { drain.run().await })
}

/// Waits forever if there is none.
async fn finished<F: Future + Unpin>(running: &mut Option<F>) -> F::Output {
    match running {
        Some(running) => running.await,
        None => std::future::pending().await,
    }
}

/// The requests of a destination that wait for an answer.
type InFlight = FuturesUnordered<JoinHandle<DeliveryOutcome>>;

#[allow(clippy::too_many_arguments)]
async fn dispatch_ready_job(
    idx: usize,
    mut job: DestJob,
    sem: &Arc<Semaphore>,
    in_flight: &mut InFlight,
    waiting: &mut Waiting,
    runtimes: &Arc<[DestRuntime]>,
    name_to_idx: &Arc<HashMap<String, usize>>,
    dlq_seq: &Arc<AtomicU64>,
) -> bool {
    let dest = &runtimes[idx];
    if dest.is_behind()
        && let Ok(overflow) = dest.spill_items_to_wal_checked(job.signal, &job.items)
    {
        for item in overflow {
            waiting.spill.push_back((job.signal, item));
        }
        return true;
    }
    if !dest.circuit_breaker.allow_request() {
        // Circuit is open (cooldown active) or half-open probe already in flight:
        // fast-path spill directly into DiskWal without hammering dead upstream!
        if let Ok(overflow) = dest.spill_items_to_wal_checked(job.signal, &job.items) {
            for item in overflow {
                waiting.spill.push_back((job.signal, item));
            }
            return true;
        }
        dest.metrics.failures.fetch_add(1, Ordering::Relaxed);
        let items = std::mem::take(&mut job.items);
        job.items = try_failover_delivery(idx, job.signal, items, runtimes, name_to_idx).await;
        if job.items.is_empty() {
            return true;
        }
        let Err(job) = waiting.keep(dest, job, "circuit_breaker_open") else {
            return true;
        };
        for item in &job.items {
            write_dlq_envelope(
                dest,
                job.signal,
                item.batch_uid,
                "circuit_breaker_open",
                &item.payload,
                dlq_seq,
            )
            .await;
        }
        return true;
    }
    let Ok(permit) = Arc::clone(sem).acquire_owned().await else {
        return false;
    };
    in_flight.push(spawn_delivery_task(
        idx,
        job,
        permit,
        Arc::clone(runtimes),
        Arc::clone(name_to_idx),
        Arc::clone(dlq_seq),
    ));
    true
}

/// Send the batches that wait in memory. One tries first while the circuit is open, the others
/// follow when it got through. At a shutdown each gets one more try.
async fn send_again(
    idx: usize,
    waiting: &mut Waiting,
    sem: &Arc<Semaphore>,
    in_flight: &mut InFlight,
    runtimes: &Arc<[DestRuntime]>,
    name_to_idx: &Arc<HashMap<String, usize>>,
    dlq_seq: &Arc<AtomicU64>,
) {
    let circuit = &runtimes[idx].circuit_breaker;
    let conc = runtimes[idx].requests.at_once();
    let busy = !in_flight.is_empty();
    while let Some(next) = waiting.next_again(busy)
        && (waiting.stopping || (in_flight.len() < conc && circuit.allow_request()))
    {
        let Ok(permit) = Arc::clone(sem).acquire_owned().await else {
            return;
        };
        let Some(job) = waiting.again.remove(next) else {
            return;
        };
        in_flight.push(spawn_delivery_task(
            idx,
            job,
            permit,
            Arc::clone(runtimes),
            Arc::clone(name_to_idx),
            Arc::clone(dlq_seq),
        ));
    }
}

#[allow(clippy::too_many_arguments)]
async fn flush_open_batch(
    idx: usize,
    open_batch: &mut Option<OpenBatch>,
    sem: &Arc<Semaphore>,
    in_flight: &mut InFlight,
    waiting: &mut Waiting,
    runtimes: &Arc<[DestRuntime]>,
    name_to_idx: &Arc<HashMap<String, usize>>,
    dlq_seq: &Arc<AtomicU64>,
) -> bool {
    let Some(batch) = open_batch.take() else {
        return true;
    };
    runtimes[idx]
        .metrics
        .open_batch_bytes
        .store(0, Ordering::Relaxed);
    let combined = batch.into_job();
    dispatch_ready_job(
        idx,
        combined,
        sem,
        in_flight,
        waiting,
        runtimes,
        name_to_idx,
        dlq_seq,
    )
    .await
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn ingest_into_batcher(
    idx: usize,
    job: DestJob,
    limits: crate::destinations::BatchLimits,
    open_batch: &mut Option<OpenBatch>,
    sem: &Arc<Semaphore>,
    in_flight: &mut InFlight,
    waiting: &mut Waiting,
    runtimes: &Arc<[DestRuntime]>,
    name_to_idx: &Arc<HashMap<String, usize>>,
    dlq_seq: &Arc<AtomicU64>,
) -> bool {
    let dest = &runtimes[idx];
    let kind = dest.cfg.kind;
    let alone = limits.max_rows <= 1 || job.items.iter().any(|it| !it.payload.waits_for_more(kind));
    // If WAL already has pending segments or circuit breaker is open, flush any buffered
    // open batch first and preserve strict FIFO spill ordering immediately.
    if alone || dest.is_behind() || !dest.circuit_breaker.is_closed() {
        if !flush_open_batch(
            idx,
            open_batch,
            sem,
            in_flight,
            waiting,
            runtimes,
            name_to_idx,
            dlq_seq,
        )
        .await
        {
            return false;
        }
        return dispatch_ready_job(
            idx,
            job,
            sem,
            in_flight,
            waiting,
            runtimes,
            name_to_idx,
            dlq_seq,
        )
        .await;
    }

    let job_rows = job.rows();
    let job_bytes = job.total_bytes();
    let first = job.items.first().map(|item| &item.payload);
    let max_bytes = first.map_or(limits.max_bytes, |first| first.byte_limit(limits, kind));
    let max_rows = first.map_or(limits.max_rows, |first| first.row_limit(limits, kind));

    let would_overflow = open_batch.as_ref().is_some_and(|b| {
        let together = b.items.first().zip(first);
        b.signal != job.signal
            || together.is_some_and(|(open, new)| !open.payload.goes_with(new, kind))
            || (b.rows > 0 && b.rows.saturating_add(job_rows) > max_rows)
            || (b.bytes > 0 && b.bytes.saturating_add(job_bytes) > max_bytes)
    });
    if would_overflow
        && !flush_open_batch(
            idx,
            open_batch,
            sem,
            in_flight,
            waiting,
            runtimes,
            name_to_idx,
            dlq_seq,
        )
        .await
    {
        return false;
    }

    match open_batch {
        Some(b) => b.push(job, job_rows),
        None => *open_batch = Some(OpenBatch::new(job, job_rows)),
    }

    let should_flush_now = open_batch.as_ref().is_some_and(|b| {
        dest.metrics.open_batch_bytes.store(
            u64::try_from(b.bytes).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
        b.rows >= max_rows || b.bytes >= max_bytes
    });
    if should_flush_now {
        return flush_open_batch(
            idx,
            open_batch,
            sem,
            in_flight,
            waiting,
            runtimes,
            name_to_idx,
            dlq_seq,
        )
        .await;
    }
    true
}

async fn next_in_queue(
    next_job: &mut Option<DestJob>,
    rx: &mut mpsc::Receiver<DestJob>,
) -> Option<DestJob> {
    match next_job.take() {
        Some(job) => Some(job),
        None => rx.recv().await,
    }
}

#[allow(clippy::too_many_arguments)]
async fn flush_remaining_rx_on_shutdown(
    idx: usize,
    mut next_job: Option<DestJob>,
    rx: &mut mpsc::Receiver<DestJob>,
    limits: crate::destinations::BatchLimits,
    open_batch: &mut Option<OpenBatch>,
    sem: &Arc<Semaphore>,
    in_flight: &mut InFlight,
    waiting: &mut Waiting,
    runtimes: &Arc<[DestRuntime]>,
    name_to_idx: &Arc<HashMap<String, usize>>,
    dlq_seq: &Arc<AtomicU64>,
) {
    let dest = &runtimes[idx];
    rx.close();
    // (this also waits for who has a place already)
    while let Some(mut job) = next_in_queue(&mut next_job, rx).await {
        if dest.is_busy.load(Ordering::Relaxed) {
            next_job = job.take_along(rx, &dest.cfg);
        }
        if dest.keeps_on_disk && (dest.wal_has_pending() || !dest.circuit_breaker.is_closed()) {
            let _ = flush_open_batch(
                idx,
                open_batch,
                sem,
                in_flight,
                waiting,
                runtimes,
                name_to_idx,
                dlq_seq,
            )
            .await;
            while let Some(joined) = in_flight.next().await {
                if let Ok(outcome) = joined {
                    handle_delivery_outcome(dest, outcome, waiting, dlq_seq).await;
                }
            }
            match dest.spill_items_to_wal_checked(job.signal, &job.items) {
                Ok(overflow) => {
                    for item in overflow {
                        waiting.spill.push_back((job.signal, item));
                    }
                }
                Err(()) => {
                    for item in &job.items {
                        write_dlq_envelope(
                            dest,
                            job.signal,
                            item.batch_uid,
                            "wal_spill_failed_on_shutdown",
                            &item.payload,
                            dlq_seq,
                        )
                        .await;
                    }
                }
            }
            continue;
        }
        let _ = ingest_into_batcher(
            idx,
            job,
            limits,
            open_batch,
            sem,
            in_flight,
            waiting,
            runtimes,
            name_to_idx,
            dlq_seq,
        )
        .await;
    }
    // Always flush any remaining partial open batch on graceful shutdown!
    let _ = flush_open_batch(
        idx,
        open_batch,
        sem,
        in_flight,
        waiting,
        runtimes,
        name_to_idx,
        dlq_seq,
    )
    .await;
}

#[allow(clippy::too_many_lines)]
async fn run_destination_worker(
    idx: usize,
    mut rx: mpsc::Receiver<DestJob>,
    runtimes: Arc<[DestRuntime]>,
    name_to_idx: Arc<HashMap<String, usize>>,
    dlq_seq: Arc<AtomicU64>,
    mut shutdown_rx: watch::Receiver<bool>,
    mut send_wal_at: Option<Instant>,
) {
    let dest = &runtimes[idx];
    let limits = dest.cfg.effective_batch_limits();
    let sem = Arc::clone(&dest.requests.places);
    let mut in_flight = InFlight::new();
    let mut waiting = Waiting::default();
    let mut open_batch: Option<OpenBatch> = None;
    // Taken from the queue before its turn.
    let mut next_job: Option<DestJob> = None;
    // Since when no more requests can go out.
    let mut full_since: Option<Instant> = None;
    let mut busy_until: Option<Instant> = None;
    let mut drain_tick = tokio::time::interval(Duration::from_millis(WAL_DRAIN_INTERVAL_MS));
    drain_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let in_order = dest.keeps_order();
    let mut drain: Option<JoinHandle<bool>> = None;
    // The disk buffer waits until then after a failure.
    let mut drain_at = Instant::now();
    let mut rx_closed = false;
    let mut shutting_down = false;
    if is_shutdown(&shutdown_rx) {
        // (what is in the queue already is still sent, as for a later stop)
        shutdown_rx.mark_changed();
    }

    loop {
        if (rx_closed || shutting_down) && in_flight.is_empty() && open_batch.is_none() {
            break;
        }

        let conc = dest.requests.at_once();
        let has_stored = dest.wal_has_waiting();
        if has_stored
            && !shutting_down
            && drain.is_none()
            && Instant::now() >= drain_at
            && dest.circuit_breaker.can_attempt()
            // (what is on its way was there before what is on the disk)
            && (!in_order || in_flight.is_empty() && open_batch.is_none())
        {
            let max_wait = Duration::from_millis(limits.max_wait_ms);
            let send_at = *send_wal_at.get_or_insert_with(|| Instant::now() + max_wait);
            if !dest.collects_in_wal() || Instant::now() >= send_at || dest.wal_has_full_batch() {
                drain = Some(spawn_drain(idx, &sem, &runtimes, &dlq_seq, &shutdown_rx));
            }
        }
        let is_closed = dest.circuit_breaker.is_closed();
        let goes_to_disk = dest.overflows_to_disk() && (has_stored || !is_closed);
        // Those on their way may fail and have to go to the disk first.
        let waits_for_others = !in_flight.is_empty()
            && (!is_closed || in_order && dest.wal_has_pending())
            || in_order && drain.is_some() && !(has_stored && dest.keeps_on_disk);
        let accept_rx = !rx_closed
            && !shutting_down
            && waiting.spill.is_empty()
            && !dest.wal_is_full()
            && (goes_to_disk
                || in_flight.len() < conc && !waits_for_others && waiting.lets_more_in(conc));
        if in_flight.len() >= conc {
            full_since.get_or_insert_with(Instant::now);
        }
        let can_send_again = !shutting_down && in_flight.len() < conc && !waiting.again.is_empty();
        if can_send_again && waiting.next_again(true).is_some() {
            // Under full load the timer below would never get to it.
            send_again(
                idx,
                &mut waiting,
                &sem,
                &mut in_flight,
                &runtimes,
                &name_to_idx,
                &dlq_seq,
            )
            .await;
        }
        let needs_tick =
            can_send_again || has_stored && drain.is_none() || !waiting.spill.is_empty();
        let has_open_batch = open_batch.is_some();
        let flush_at = open_batch.as_ref().map_or_else(
            || tokio::time::Instant::now() + Duration::from_hours(1),
            |b| {
                tokio::time::Instant::from_std(
                    b.opened_at + Duration::from_millis(limits.max_wait_ms),
                )
            },
        );

        tokio::select! {
            biased;
            Some(joined) = in_flight.next(), if !in_flight.is_empty() => {
                if let Ok(outcome) = joined {
                    handle_delivery_outcome(dest, outcome, &mut waiting, &dlq_seq).await;
                }
            }
            _ = shutdown_rx.changed(), if !shutting_down => {
                shutting_down = true;
                waiting.stopping = true;
                send_again(idx, &mut waiting, &sem, &mut in_flight, &runtimes, &name_to_idx, &dlq_seq).await;
                flush_remaining_rx_on_shutdown(
                    idx,
                    next_job.take(),
                    &mut rx,
                    limits,
                    &mut open_batch,
                    &sem,
                    &mut in_flight,
                    &mut waiting,
                    &runtimes,
                    &name_to_idx,
                    &dlq_seq,
                )
                .await;
                rx_closed = true;
            }
            is_empty = finished(&mut drain), if drain.is_some() => {
                let is_empty = is_empty.unwrap_or(false);
                drain = None;
                flush_pending_wal_spill(dest, &mut waiting);
                if is_empty {
                    send_wal_at = None;
                } else {
                    drain_at = Instant::now() + Duration::from_millis(WAL_DRAIN_INTERVAL_MS);
                }
            }
            maybe_job = next_in_queue(&mut next_job, &mut rx), if accept_rx => {
                let Some(mut job) = maybe_job else {
                    let _ = flush_open_batch(
                        idx,
                        &mut open_batch,
                        &sem,
                        &mut in_flight,
                        &mut waiting,
                        &runtimes,
                        &name_to_idx,
                        &dlq_seq,
                    )
                    .await;
                    waiting.stopping = true;
                    send_again(idx, &mut waiting, &sem, &mut in_flight, &runtimes, &name_to_idx, &dlq_seq).await;
                    rx_closed = true;
                    continue;
                };
                // (with many requests on their way there is soon a place, but not without a wait)
                if full_since.take().is_some_and(|since| {
                    since.elapsed() >= BUSY_AFTER || dest.requests.is_slow()
                }) {
                    busy_until = Some(Instant::now() + BUSY_FOR);
                }
                let is_busy = busy_until.is_some_and(|until| Instant::now() < until);
                dest.is_busy.store(is_busy, Ordering::Relaxed);
                if is_busy && !goes_to_disk {
                    next_job = job.take_along(&mut rx, &dest.cfg);
                }
                if !ingest_into_batcher(
                    idx,
                    job,
                    limits,
                    &mut open_batch,
                    &sem,
                    &mut in_flight,
                    &mut waiting,
                    &runtimes,
                    &name_to_idx,
                    &dlq_seq,
                )
                .await
                {
                    break;
                }
            }
            () = tokio::time::sleep_until(flush_at), if has_open_batch => {
                let _ = flush_open_batch(
                    idx,
                    &mut open_batch,
                    &sem,
                    &mut in_flight,
                    &mut waiting,
                    &runtimes,
                    &name_to_idx,
                    &dlq_seq,
                )
                .await;
            }
            () = dest.wal_filled(), if !shutting_down && !has_stored => {}
            () = dest.wal_room(), if !waiting.spill.is_empty() => {
                flush_pending_wal_spill(dest, &mut waiting);
            }
            _ = drain_tick.tick(), if needs_tick => {
                flush_pending_wal_spill(dest, &mut waiting);
                if can_send_again {
                    send_again(idx, &mut waiting, &sem, &mut in_flight, &runtimes, &name_to_idx, &dlq_seq).await;
                }
            }
        }
    }

    let _ = flush_open_batch(
        idx,
        &mut open_batch,
        &sem,
        &mut in_flight,
        &mut waiting,
        &runtimes,
        &name_to_idx,
        &dlq_seq,
    )
    .await;

    while let Some(joined) = in_flight.next().await {
        if let Ok(outcome) = joined {
            handle_delivery_outcome(dest, outcome, &mut waiting, &dlq_seq).await;
        }
    }
    if let Some(drain) = drain {
        // It only waits for the requests that are on their way.
        let _ = drain.await;
    }
    flush_pending_wal_spill(dest, &mut waiting);
    while let Some((sig, item)) = waiting.spill.pop_front() {
        let _ =
            persist_overflow_on_shutdown(dest, sig, item.batch_uid, &item.payload, &dlq_seq).await;
    }
}

/// Send `items`, whose logs all go to the same topic, stream, group and table.
async fn deliver_batch_items(
    dest: &DestRuntime,
    signal: DestSignal,
    items: &[BatchItem],
) -> (Sent, Result<(), DeliverError>) {
    let mut sent = Sent::default();
    if !dest.circuit_breaker.is_closed() {
        dest.requests.start_again();
    }
    dest.requests.started();
    let started = Instant::now();
    let result = send_items(dest, signal, items, &mut sent).await;
    // (other errors are about the logs or the settings, not about too many requests)
    let is_refused =
        sent.was_retried || matches!(&result, Err(e) if e.class == HttpFailureClass::Retryable);
    dest.requests.answered(started.elapsed(), is_refused);
    dest.metrics.note_requests(dest.requests.at_once());
    // (a broker does not say clearly that it refused the password)
    if let (Err(err), Some(secrets)) = (&result, &dest.secrets)
        && (err.class == HttpFailureClass::Auth || dest.cfg.kind.is_wire())
    {
        secrets.read_again(&dest.cfg, READ_SECRETS_AFTER);
    }
    (sent, result)
}

async fn send_items(
    dest: &DestRuntime,
    signal: DestSignal,
    items: &[BatchItem],
    sent: &mut Sent,
) -> Result<(), DeliverError> {
    if items.is_empty() {
        return Ok(());
    }
    let cfg = dest
        .effective_cfg()
        .await
        .map_err(DeliverError::retryable)?;
    let cfg = cfg.as_ref();
    if items.iter().any(|item| item.payload.is_preencoded()) {
        return send_encoded_items(dest, cfg, signal, items, sent).await;
    }
    if cfg.kind.is_wire() {
        return send_over_wire(dest, cfg, items, sent).await;
    }
    send_requests(dest, cfg, signal, items, sent).await
}

async fn send_encoded_items(
    dest: &DestRuntime,
    cfg: &DestinationConfig,
    signal: DestSignal,
    items: &[BatchItem],
    sent: &mut Sent,
) -> Result<(), DeliverError> {
    let batch_uid = items.first().map_or(0, |item| item.batch_uid);
    let mut left: Option<Vec<BatchItem>> = None;
    let mut tries = 0u32;
    loop {
        let current = left.as_deref().unwrap_or(items);
        let encoded: Vec<&EncodedHttpBatch> = current
            .iter()
            .filter_map(|item| match &item.payload {
                BatchPayload::PreEncoded(batch) => Some(batch),
                BatchPayload::Otlp(_) => None,
            })
            .collect();
        let Some((mut batch, mut parts)) = merge_encoded_batches(&encoded) else {
            return Ok(());
        };
        let mode = cfg.effective_compression();
        let mut uncompressed = None;
        if batch.content_encoding.is_none() && !matches!(mode, "" | "none") {
            if answers::names_rows(cfg.kind) {
                uncompressed = Some((batch.clone(), parts.clone()));
            }
            let body;
            (body, batch.content_encoding) = compress_outbound(mode, parts.concat().into());
            parts = vec![body];
        }
        if cfg.kind == DestinationKind::Opensearch {
            // AWS SigV4 hashes `batch.body`, which `merge_encoded_batches` empties into `parts`.
            let body = if parts.len() == 1 {
                parts[0].clone()
            } else {
                Bytes::from(parts.concat())
            };
            batch.body = body.clone();
            parts = vec![body];
        }
        let outcome =
            send_http_destination_parts(&dest.client, cfg, &batch, &parts, Some(&dest.shutdown_rx))
                .await;
        let not_taken = match record_http_deliver_outcome(dest, signal, outcome, sent) {
            Ok(not_taken) => not_taken,
            Err(err) => return Err(DeliverError { rest: left, ..err }),
        };
        if not_taken.count() == 0 {
            return Ok(());
        }
        if !answers::names_rows(cfg.kind) {
            if !not_taken.again.is_empty() {
                return Err(DeliverError {
                    rest: left,
                    ..DeliverError::retryable(not_taken.reason)
                });
            }
            return Ok(());
        }
        let (part_batch, part_slices) = uncompressed
            .as_ref()
            .map_or((&batch, parts.as_slice()), |(b, p)| (b, p.as_slice()));
        let [again_batch, refused_batch] = partition_encoded_bulk_rows(
            part_batch,
            part_slices,
            &not_taken.again,
            &not_taken.refused,
            not_taken.is_data_stream,
        );
        if let Some(refused) = refused_batch {
            sent.refused.push(BatchItem {
                payload: BatchPayload::PreEncoded(refused),
                batch_uid,
            });
        }
        let Some(again) = again_batch else {
            if !not_taken.again.is_empty() {
                return Err(DeliverError {
                    rest: left,
                    ..DeliverError::retryable(not_taken.reason)
                });
            }
            return Ok(());
        };
        sent.was_retried = true;
        let next_items = vec![BatchItem {
            payload: BatchPayload::PreEncoded(again),
            batch_uid,
        }];
        if tries < cfg.max_retries.min(10) {
            tries += 1;
            dest.metrics.retries.fetch_add(1, Ordering::Relaxed);
            tokio::time::sleep(Duration::from_millis(25 << tries.min(5))).await;
            left = Some(next_items);
            continue;
        }
        return Err(DeliverError {
            rest: Some(next_items),
            ..DeliverError::retryable(not_taken.reason)
        });
    }
}

async fn send_over_wire(
    dest: &DestRuntime,
    cfg: &DestinationConfig,
    items: &[BatchItem],
    sent: &mut Sent,
) -> Result<(), DeliverError> {
    let pairs = otlp_pairs(items);
    let payload = combine_otlp_items(&pairs);
    let batch = items.first().map_or(0, |item| item.batch_uid);
    let took = dest.wires.send(cfg, batch, &payload).await;
    let not_taken = took.not_taken;
    sent.events += took.events;
    sent.bytes += took.bytes;
    sent.batches += usize::from(took.events > 0);
    if not_taken.count() == 0 {
        return Ok(());
    }
    let error = DeliverError::retryable(not_taken.reason.clone());
    if not_taken.again.len() == took.events + not_taken.count() {
        return Err(error);
    }
    let mut rows = vec![Row::Taken; took.events + not_taken.count()];
    mark_rows(cfg, &pairs, &mut rows, 0, &not_taken);
    let [again, refused] = logs_to_keep(cfg, items, &rows);
    if !refused.is_empty() {
        sent.refused.extend(refused);
        sent.reason = not_taken.reason;
    }
    if again.is_empty() {
        return Ok(());
    }
    Err(DeliverError {
        rest: Some(again),
        ..error
    })
}

fn otlp_pairs(items: &[BatchItem]) -> Vec<(u64, Bytes)> {
    items
        .iter()
        .filter_map(|item| match &item.payload {
            BatchPayload::Otlp(b) => Some((item.batch_uid, b.clone())),
            BatchPayload::PreEncoded(_) => None,
        })
        .collect()
}

/// What became of a log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Row {
    Taken,
    Again,
    Refused,
}

/// Send `items` in as many requests as `cfg` needs. The logs that the destination has no room for
/// are sent again without the others.
async fn send_requests(
    dest: &DestRuntime,
    cfg: &DestinationConfig,
    signal: DestSignal,
    items: &[BatchItem],
    sent: &mut Sent,
) -> Result<(), DeliverError> {
    let mut left: Option<Vec<BatchItem>> = None;
    let mut tries = 0;
    loop {
        let items = left.as_deref().unwrap_or(items);
        let pairs = otlp_pairs(items);
        let mut rows: Vec<Row> = Vec::new();
        let mut failed = None;
        let mut no_room = String::new();
        for batch in encode_http_batches_within_vendor_cap(cfg, signal, &pairs) {
            let first = rows.len();
            rows.resize(first + batch.event_count, Row::Again);
            if failed.is_some() {
                continue;
            }
            let parts = std::slice::from_ref(&batch.body);
            let outcome = send_http_destination_parts(
                &dest.client,
                cfg,
                &batch,
                parts,
                Some(&dest.shutdown_rx),
            )
            .await;
            match record_http_deliver_outcome(dest, signal, outcome, sent) {
                Ok(not_taken) => {
                    mark_rows(cfg, &pairs, &mut rows, first, &not_taken);
                    if !not_taken.again.is_empty() {
                        sent.was_retried = true;
                        no_room = not_taken.reason;
                    }
                }
                Err(err) => failed = Some(err),
            }
        }
        if rows.iter().all(|row| *row == Row::Taken) {
            return Ok(());
        }
        // (metrics and traces are sent again as a whole)
        if signal == DestSignal::Logs && rows.iter().any(|row| *row != Row::Again) {
            let [again, refused] = logs_to_keep(cfg, items, &rows);
            sent.refused.extend(refused);
            if again.is_empty() {
                return Ok(());
            }
            left = Some(again);
        }
        if failed.is_none() && tries < cfg.max_retries.min(10) {
            tries += 1;
            dest.metrics.retries.fetch_add(1, Ordering::Relaxed);
            tokio::time::sleep(Duration::from_millis(25 << tries.min(5))).await;
            continue;
        }
        let err = failed.unwrap_or_else(|| DeliverError::retryable(no_room));
        return Err(DeliverError { rest: left, ..err });
    }
}

/// Note in `rows` what became of the request whose first log is `first`.
fn mark_rows(
    cfg: &DestinationConfig,
    pairs: &[(u64, Bytes)],
    rows: &mut [Row],
    first: usize,
    not_taken: &NotTaken,
) {
    let rows = &mut rows[first..];
    rows.fill(Row::Taken);
    let order = if cfg.kind == DestinationKind::CloudwatchLogs && not_taken.count() > 0 {
        let logs = pairs.iter().flat_map(|(_, logs)| extract_otlp_logs(logs));
        let logs: Vec<_> = logs.skip(first).take(rows.len()).collect();
        cloudwatch_order(&logs)
    } else {
        Vec::new()
    };
    for (places, became) in [
        (&not_taken.again, Row::Again),
        (&not_taken.refused, Row::Refused),
    ] {
        for &place in places {
            let place = order.get(place).map_or(place, |&(_, log)| log);
            rows[place] = became;
        }
    }
}

/// The logs of `items` to send again, and those that were refused.
fn logs_to_keep(cfg: &DestinationConfig, items: &[BatchItem], rows: &[Row]) -> [Vec<BatchItem>; 2] {
    let mut kept = [Vec::new(), Vec::new()];
    let mut rows = rows.iter();
    for item in items {
        let BatchPayload::Otlp(logs) = &item.payload else {
            continue;
        };
        let batch_uid = item.batch_uid;
        let has_ids = cfg.kind == DestinationKind::SplunkHec;
        let parts: [_; 2] = part_otlp_logs(logs, has_ids.then_some(batch_uid), |_| {
            match rows.next()? {
                Row::Again => Some(0),
                Row::Refused => Some(1),
                Row::Taken => None,
            }
        });
        for (kept, logs) in kept.iter_mut().zip(parts) {
            kept.extend(logs.map(|logs| BatchItem {
                payload: BatchPayload::Otlp(logs),
                batch_uid,
            }));
        }
    }
    kept
}

/// Count the answer to a request. Returns the rows that were not taken.
fn record_http_deliver_outcome(
    dest: &DestRuntime,
    signal: DestSignal,
    outcome: HttpDeliverOutcome,
    sent: &mut Sent,
) -> Result<NotTaken, DeliverError> {
    match outcome {
        HttpDeliverOutcome::Delivered {
            events,
            bytes,
            retries,
            ack_timeouts,
            ack_config_error,
            not_taken,
        } => {
            if retries > 0 {
                sent.was_retried = true;
                dest.metrics
                    .retries
                    .fetch_add(u64::from(retries), Ordering::Relaxed);
            }
            if ack_timeouts > 0 {
                dest.metrics
                    .splunk_ack_timeouts
                    .fetch_add(u64::from(ack_timeouts), Ordering::Relaxed);
            }
            if ack_config_error {
                let total = dest
                    .metrics
                    .splunk_ack_config_errors
                    .fetch_add(1, Ordering::Relaxed)
                    .saturating_add(1);
                let total_str = total.to_string();
                dest.ack_cfg_log.emit(
                    LogLevel::Error,
                    "splunk_hec_ack_config_error",
                    &[
                        ("dest", dest.cfg.name.trim()),
                        ("kind", dest.cfg.kind.as_str()),
                        ("total_ack_config_errors", &total_str),
                        (
                            "message",
                            "Splunk HEC returned HTTP 200 without ackId while splunk_hec_ack_enabled=true; data was accepted and will not be resent — enable useACK on the HEC token or disable splunk_hec_ack_enabled",
                        ),
                    ],
                );
            }
            sent.events += events.saturating_sub(not_taken.count());
            sent.bytes += bytes;
            sent.batches += 1;
            if not_taken.unnamed > 0 {
                let reason = format!("refused by the destination: {}", not_taken.reason);
                record_dropped_events(dest, signal, not_taken.unnamed as u64, &reason);
            }
            if !not_taken.refused.is_empty() {
                sent.reason.clone_from(&not_taken.reason);
            }
            Ok(not_taken)
        }
        HttpDeliverOutcome::Failed {
            reason,
            retries,
            class,
            ack_timeouts,
            status_code,
        } => {
            if retries > 0 {
                dest.metrics
                    .retries
                    .fetch_add(u64::from(retries), Ordering::Relaxed);
            }
            if ack_timeouts > 0 {
                dest.metrics
                    .splunk_ack_timeouts
                    .fetch_add(u64::from(ack_timeouts), Ordering::Relaxed);
            }
            Err(DeliverError {
                reason,
                class,
                status_code,
                rest: None,
            })
        }
    }
}

const ENCODED_LOGS_SIGNAL: &str = "encoded_logs";

fn build_rejection_envelope_json(
    dest_name: &str,
    signal: DestSignal,
    batch_uid: u64,
    ts: u64,
    reason: &str,
    stored: &ExportJob,
) -> String {
    let b64 = encode_base64(&stored.payload);
    let mut body = String::with_capacity(b64.len() + 160);
    body.push_str("{\"dest\":");
    push_json_str(&mut body, dest_name);
    let _ = write!(
        body,
        ",\"signal\":\"{}\",\"batch_uid\":{batch_uid},\"failed_at_ns\":{ts},\"reason\":",
        if stored.kind == ExportKind::EncodedLogs {
            // (versions that cannot read such a batch refuse this name and keep the envelope)
            ENCODED_LOGS_SIGNAL
        } else {
            signal.as_str()
        }
    );
    push_json_str(&mut body, reason);
    body.push_str(",\"payload_b64\":");
    push_json_str(&mut body, &b64);
    body.push('}');
    body
}

fn write_quarantine_envelope(
    dest: &DestRuntime,
    signal: DestSignal,
    batch_uid: u64,
    reason: &str,
    payload: &BatchPayload,
    seq: &AtomicU64,
) {
    let ts = unix_now_ns();
    let id = seq.fetch_add(1, Ordering::Relaxed);
    let file_name = format!("q-{ts:020}-{id:06}.json");
    let stored = payload.to_stored(signal, &dest.cfg.endpoint);
    let body =
        build_rejection_envelope_json(&dest.cfg.name, signal, batch_uid, ts, reason, &stored);
    let events = payload.event_count(signal);
    let write_res = dest
        .quarantine
        .lock()
        .map_err(|_| std::io::Error::other("quarantine lock poisoned"))
        .and_then(|mut q| q.write_envelope(&file_name, body.as_bytes()));
    match write_res {
        Ok((path, total_bytes, evicted)) => {
            dest.metrics
                .quarantined_batches
                .fetch_add(1, Ordering::Relaxed);
            dest.metrics
                .quarantined_events
                .fetch_add(events, Ordering::Relaxed);
            dest.metrics
                .quarantine_bytes
                .store(total_bytes, Ordering::Relaxed);
            if evicted > 0 {
                dest.metrics
                    .quarantine_evicted
                    .fetch_add(evicted, Ordering::Relaxed);
            }
            let ev_str = events.to_string();
            let bytes_str = total_bytes.to_string();
            let path_str = path.display().to_string();
            dest.perm_log.emit(
                LogLevel::Error,
                "dest_batch_quarantined",
                &[
                    ("dest", dest.cfg.name.trim()),
                    ("kind", dest.cfg.kind.as_str()),
                    ("signal", signal.as_str()),
                    ("reason", reason),
                    ("events", &ev_str),
                    ("quarantine_file", &path_str),
                    ("quarantine_bytes", &bytes_str),
                ],
            );
        }
        Err(err) => {
            let drop_reason = format!("quarantine_write_failed({err}):{reason}");
            record_dropped_batch(dest, signal, payload, &drop_reason);
        }
    }
}

/// Returns whether it is stored. If not, it is counted as dropped.
async fn write_dlq_envelope(
    dest: &DestRuntime,
    signal: DestSignal,
    batch_uid: u64,
    reason: &str,
    payload: &BatchPayload,
    seq: &AtomicU64,
) -> bool {
    let Some((ref store, ref prefix)) = dest.dlq_store else {
        record_dropped_batch(dest, signal, payload, reason);
        return false;
    };
    let ts = unix_now_ns();
    let id = seq.fetch_add(1, Ordering::Relaxed);
    let key = if prefix.is_empty() {
        format!("{}/dlq-{ts}-{id:06}.json", dest.cfg.name)
    } else {
        format!("{prefix}/{}/dlq-{ts}-{id:06}.json", dest.cfg.name)
    };
    let stored = payload.to_stored(signal, &dest.cfg.endpoint);
    let body =
        build_rejection_envelope_json(&dest.cfg.name, signal, batch_uid, ts, reason, &stored);
    match ObjPath::parse(&key) {
        Ok(path) => match store.put(&path, PutPayload::from(Bytes::from(body))).await {
            Ok(_) => {
                dest.metrics.dlq_written.fetch_add(1, Ordering::Relaxed);
                return true;
            }
            Err(err) => {
                let drop_reason = format!("dlq_write_failed({err}):{reason}");
                record_dropped_batch(dest, signal, payload, &drop_reason);
            }
        },
        Err(err) => {
            let drop_reason = format!("dlq_path_invalid({err}):{reason}");
            record_dropped_batch(dest, signal, payload, &drop_reason);
        }
    }
    false
}

fn decode_dlq_envelope(raw: &[u8]) -> Option<(ExportKind, u64, Bytes)> {
    let mut sig_s = String::new();
    let mut b64 = String::new();
    let mut batch_uid = 0u64;
    let _ = mini_json::for_each_object_field(raw, |k, v| match k {
        "signal" => sig_s = mini_json::value_as_string(v),
        "payload_b64" => b64 = mini_json::value_as_string(v),
        "batch_uid" => {
            if let Ok(n) = mini_json::value_as_string(v).trim().parse::<u64>() {
                batch_uid = n;
            }
        }
        _ => {}
    });
    let kind = match sig_s.as_str() {
        ENCODED_LOGS_SIGNAL => ExportKind::EncodedLogs,
        "logs" => ExportKind::Logs,
        "metrics" => ExportKind::Metrics,
        "traces" => ExportKind::Traces,
        _ => return None,
    };
    let decoded = decode_base64(&b64)?;
    Some((kind, batch_uid, Bytes::from(decoded)))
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
    use crate::destinations::noise;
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

    #[test]
    fn stored_encoded_batches_leave_out_the_endpoint() {
        let old = "https://old.example/hook?token=secret-1/";
        let new = "https://new.example/hook?token=secret-2/";
        for path in ["", "/services/collector/event", "/?database=d&query=q"] {
            let address = |endpoint: &str| format!("{}{path}", endpoint.trim_end_matches('/'));
            let sent = EncodedHttpBatch {
                uri: address(old),
                content_type: "application/x-ndjson",
                content_encoding: Some("zstd"),
                extra_header: None,
                body: Bytes::from_static(b"rows"),
                raw_encoded_bytes: 9,
                event_count: 2,
            };
            let logs = DestSignal::Logs;
            let stored = BatchPayload::PreEncoded(sent.clone()).to_stored(logs, old);
            for hidden in ["old.example", "secret"] {
                assert!(memchr::memmem::find(&stored.payload, hidden.as_bytes()).is_none());
            }
            let envelope = build_rejection_envelope_json("d", logs, 7, 1, "r", &stored);
            let (kind, uid, payload) = decode_dlq_envelope(envelope.as_bytes()).unwrap();
            assert_eq!((kind, uid), (ExportKind::EncodedLogs, 7));
            assert_eq!(payload, stored.payload);
            let Some(BatchPayload::PreEncoded(read)) =
                BatchPayload::from_stored(kind, payload.clone(), new)
            else {
                panic!("not read back");
            };
            // The same bytes sent by a client as logs stay what they are.
            let plain = BatchPayload::Otlp(payload).to_stored(logs, old);
            assert_eq!(plain.kind, ExportKind::Logs);
            let plain = BatchPayload::from_stored(plain.kind, plain.payload, new);
            assert!(plain.is_some_and(|p| !p.is_preencoded()));
            assert_eq!(read.uri, address(new));
            assert_eq!(read.body, sent.body);
            assert_eq!(
                (read.content_type, read.content_encoding),
                (sent.content_type, sent.content_encoding)
            );
            assert_eq!(
                (read.raw_encoded_bytes, read.event_count),
                (sent.raw_encoded_bytes, sent.event_count)
            );
            // Stored bytes must not be able to choose another host.
            let forged = EncodedHttpBatch {
                uri: format!("{}.evil.example", old.trim_end_matches('/')),
                ..sent
            };
            let stored = encode_preencoded_wire(&forged, old);
            assert!(decode_preencoded_wire(&stored, new).is_none());
        }
    }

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

        let cfg = DestinationsConfig {
            enabled: true,
            destinations: vec![
                DestinationConfig {
                    name: "healthy_a".to_owned(),
                    kind: DestinationKind::SplunkHec,
                    endpoint: format!("http://{addr_a}"),
                    weight: 3,
                    max_retries: 0,
                    batch_max_rows: 1,
                    ..Default::default()
                },
                DestinationConfig {
                    name: "flaky_b".to_owned(),
                    kind: DestinationKind::DatadogLogs,
                    endpoint: format!("http://{addr_b}"),
                    weight: 1,
                    max_retries: 0,
                    batch_max_rows: 1,
                    dlq_uri: format!("file://{}", dlq_dir.display()),
                    ..Default::default()
                },
                DestinationConfig {
                    name: "primary_fail".to_owned(),
                    kind: DestinationKind::Webhook,
                    endpoint: format!("http://{addr_b}/fail"),
                    max_retries: 0,
                    batch_max_rows: 1,
                    failover_to: "backup_c".to_owned(),
                    ..Default::default()
                },
                DestinationConfig {
                    name: "backup_c".to_owned(),
                    kind: DestinationKind::Clickhouse,
                    endpoint: format!("http://{addr_c}"),
                    max_retries: 0,
                    batch_max_rows: 1,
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
                    ..Default::default()
                },
                DestinationRouteConfig {
                    name: "weighted_api".to_owned(),
                    match_signal: "logs".to_owned(),
                    match_service: "api".to_owned(),
                    targets: vec!["healthy_a".to_owned(), "backup_c".to_owned()],
                    pool_mode: "weighted".to_owned(),
                    final_route: true,
                    ..Default::default()
                },
                DestinationRouteConfig {
                    name: "failover_sec".to_owned(),
                    match_signal: "logs".to_owned(),
                    match_service: "sec".to_owned(),
                    targets: vec!["primary_fail".to_owned()],
                    pool_mode: "failover".to_owned(),
                    final_route: true,
                    ..Default::default()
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
        let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let drop_router = DestinationRouter::spawn(&DestinationsConfig {
            enabled: true,
            destinations: vec![DestinationConfig {
                name: "drop_only".to_owned(),
                kind: DestinationKind::OtlpHttp,
                endpoint: format!("http://{}", silent.local_addr().unwrap()),
                timeout_ms: 500,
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
                ..Default::default()
            }],
        })
        .unwrap();
        // The first is larger than the queue and takes all of it, so the others have no room.
        for _ in 0..2 {
            drop_router
                .dispatch_backpressured(
                    DestSignal::Traces,
                    "svc",
                    &Bytes::from(vec![0u8; 70 * 1024]),
                )
                .await;
        }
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
                ..Default::default()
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

        // A batch that is larger than the whole queue (64 KiB) passes when the queue is empty.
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

        let hit_deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < hit_deadline && http_hits.load(Ordering::Relaxed) == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(http_hits.load(Ordering::Relaxed) >= 1);
        assert_eq!(
            router
                .dest_metrics("ok_http")
                .unwrap()
                .backpressure_drops
                .load(Ordering::Relaxed),
            0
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

        // Helper coverage: decode_dlq_envelope
        let env_m = format!(
            "{{\"signal\":\"metrics\",\"payload_b64\":\"{}\"}}",
            encode_base64(b"m")
        );
        assert_eq!(
            decode_dlq_envelope(env_m.as_bytes()).unwrap().0,
            ExportKind::Metrics
        );
        let env_t = format!(
            "{{\"signal\":\"traces\",\"payload_b64\":\"{}\"}}",
            encode_base64(b"t")
        );
        assert_eq!(
            decode_dlq_envelope(env_t.as_bytes()).unwrap().0,
            ExportKind::Traces
        );
        assert!(decode_dlq_envelope(b"{\"signal\":\"bad\",\"payload_b64\":\"YQ==\"}").is_none());

        router.shutdown().await;
        http_srv.abort();
    }

    type SeenRequests = Arc<Mutex<Vec<(String, String, Bytes)>>>;

    /// Keeps the path, encoding and body of each request it takes. Answers 503 while `down`.
    async fn spawn_request_recorder() -> (
        std::net::SocketAddr,
        Arc<AtomicBool>,
        SeenRequests,
        JoinHandle<()>,
    ) {
        use http_body_util::BodyExt as _;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let down = Arc::new(AtomicBool::new(false));
        let seen = SeenRequests::default();
        let state = (Arc::clone(&down), Arc::clone(&seen));
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let state = state.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let (down, seen) = state.clone();
                        async move {
                            let path = req.uri().path().to_owned();
                            let encoding = req.headers().get("content-encoding");
                            let encoding = encoding.map_or("", |v| v.to_str().unwrap()).to_owned();
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            let mut answer = Response::new(Full::new(Bytes::new()));
                            if path == "/slow" {
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                            if down.load(Ordering::Relaxed) {
                                *answer.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
                            } else {
                                seen.lock().unwrap().push((path, encoding, body));
                            }
                            Ok::<_, Infallible>(answer)
                        }
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        (addr, down, seen, task)
    }

    fn one_row_batch(uri: String, content_type: &'static str, row: &str) -> EncodedHttpBatch {
        EncodedHttpBatch {
            uri,
            content_type,
            content_encoding: None,
            extra_header: None,
            body: Bytes::copy_from_slice(row.as_bytes()),
            raw_encoded_bytes: row.len(),
            event_count: 1,
        }
    }

    #[tokio::test]
    async fn small_encoded_batches_are_sent_together() {
        const ROWS: usize = 40;
        let (addr, _, seen, srv) = spawn_request_recorder().await;
        let dest = |name: &str, kind, compression: &str| DestinationConfig {
            name: name.to_owned(),
            kind,
            endpoint: format!("http://{addr}/{name}"),
            compression: compression.to_owned(),
            batch_max_rows: 15,
            batch_max_wait_ms: 60_000,
            concurrency: 1,
            ..Default::default()
        };
        let lines = "application/x-ndjson";
        let json = "application/json";
        let kinds = [
            ("ch", DestinationKind::Clickhouse, "none", lines),
            ("hec", DestinationKind::SplunkHec, "zstd", json),
            ("list", DestinationKind::Webhook, "gzip", json),
        ];
        let cfg = DestinationsConfig {
            enabled: true,
            destinations: kinds
                .map(|(name, kind, comp, _)| dest(name, kind, comp))
                .into(),
            routes: Vec::new(),
        };
        let router = DestinationRouter::spawn(&cfg).unwrap();
        for (idx, (name, .., content_type)) in kinds.into_iter().enumerate() {
            for i in 0..ROWS {
                let row = if name == "list" {
                    format!("[{{\"n\":{i}}}]")
                } else {
                    format!("{{\"n\":{i}}}\n")
                };
                let batch = one_row_batch(format!("http://{addr}/{name}"), content_type, &row);
                assert!(router.enqueue_preencoded_backpressured(idx, batch, 1).await);
            }
        }
        // One for another address and a large one do not wait for others.
        let other = one_row_batch(format!("http://{addr}/list/other"), json, "[1]");
        assert!(router.enqueue_preencoded_backpressured(2, other, 1).await);
        let large = format!("[\"{}\"]", "x".repeat(SMALL_BATCH_BYTES));
        let large = one_row_batch(format!("http://{addr}/list/large"), json, &large);
        assert!(router.enqueue_preencoded_backpressured(2, large, 1).await);
        router.shutdown().await;
        srv.abort();

        let seen = seen.lock().unwrap();
        for (name, _, compression, _) in kinds {
            let path = format!("/{name}");
            let sent: Vec<String> = seen
                .iter()
                .filter(|(p, ..)| *p == path)
                .map(|(_, encoding, body)| {
                    assert_eq!(encoding, compression.trim_start_matches("none"));
                    let raw = crate::sources::decompress_http_body(encoding, body, 1 << 20);
                    String::from_utf8(raw.unwrap()).unwrap()
                })
                .collect();
            let row = |i: usize| format!("{{\"n\":{i}}}");
            let expected: Vec<String> = [0..15, 15..30, 30..ROWS]
                .map(|rows| {
                    let rows: Vec<String> = rows.map(row).collect();
                    if name == "list" {
                        format!("[{}]", rows.join(","))
                    } else {
                        rows.join("\n") + "\n"
                    }
                })
                .into();
            assert_eq!(sent, expected, "{name}");
        }
        let paths: Vec<&str> = seen.iter().map(|(p, ..)| p.as_str()).collect();
        assert_eq!(paths.iter().filter(|p| **p == "/list/other").count(), 1);
        assert_eq!(paths.iter().filter(|p| **p == "/list/large").count(), 1);
        assert_eq!(seen.len(), 11);
    }

    #[tokio::test]
    async fn batches_that_wait_for_a_slow_destination_are_sent_together() {
        const BATCHES: usize = 100;
        let (addr, _, seen, srv) = spawn_request_recorder().await;
        let cfg = DestinationsConfig {
            enabled: true,
            destinations: vec![DestinationConfig {
                name: "slow".to_owned(),
                kind: DestinationKind::Webhook,
                endpoint: format!("http://{addr}/slow"),
                compression: "none".to_owned(),
                batch_max_bytes: 2 * 1024 * 1024,
                ..Default::default()
            }],
            routes: Vec::new(),
        };
        let router = DestinationRouter::spawn(&cfg).unwrap();
        let text = "x".repeat(SMALL_BATCH_BYTES);
        for i in 0..BATCHES {
            let row = format!("[{{\"n\":{i},\"text\":\"{text}\"}}]");
            let batch = one_row_batch(format!("http://{addr}/slow"), "application/json", &row);
            assert!(router.enqueue_preencoded_backpressured(0, batch, 1).await);
        }
        assert!(router.busy_flag(0).load(Ordering::Relaxed));
        router.shutdown().await;
        srv.abort();

        let seen = seen.lock().unwrap();
        let mut numbers: Vec<u64> = seen
            .iter()
            .flat_map(|(.., body)| serde_json::from_slice::<Vec<serde_json::Value>>(body).unwrap())
            .map(|row| row["n"].as_u64().unwrap())
            .collect();
        numbers.sort_unstable();
        assert_eq!(numbers, (0..BATCHES as u64).collect::<Vec<_>>());
        assert!(seen.len() < BATCHES / 3, "{} requests", seen.len());
    }

    #[tokio::test]
    async fn encoded_batches_on_disk_are_sent_together() {
        const ROWS: usize = 60;
        let (addr, down, seen, srv) = spawn_request_recorder().await;
        let dir = std::env::temp_dir().join(format!("hallow-wal-merge-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cfg = DestinationsConfig {
            enabled: true,
            destinations: vec![DestinationConfig {
                name: "ch".to_owned(),
                kind: DestinationKind::Clickhouse,
                endpoint: format!("http://{addr}"),
                max_retries: 0,
                batch_max_rows: 20,
                wal_mode: "always".to_owned(),
                wal_dir: dir.to_string_lossy().into_owned(),
                circuit_breaker_failures: 1,
                circuit_breaker_cooldown_ms: 100,
                ..Default::default()
            }],
            routes: Vec::new(),
        };
        let router = DestinationRouter::spawn(&cfg).unwrap();
        down.store(true, Ordering::Relaxed);
        for i in 0..ROWS {
            let row = format!("{{\"n\":{i}}}\n");
            let batch = one_row_batch(format!("http://{addr}/in"), "application/x-ndjson", &row);
            assert!(router.enqueue_preencoded_backpressured(0, batch, 1).await);
        }
        let metrics = router.dest_metrics("ch").unwrap();
        let spilled = || metrics.disk_buffer_spilled.load(Ordering::Relaxed);
        let wait = Instant::now() + Duration::from_secs(5);
        while spilled() < 1 && Instant::now() < wait {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        down.store(false, Ordering::Relaxed);
        let rows = || {
            let seen = seen.lock().unwrap();
            let bodies: Vec<u8> = seen.iter().flat_map(|(.., body)| body.to_vec()).collect();
            String::from_utf8(bodies).unwrap()
        };
        let wait = Instant::now() + Duration::from_secs(10);
        while rows().lines().count() < ROWS && Instant::now() < wait {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        router.shutdown().await;
        srv.abort();
        let expected: Vec<String> = (0..ROWS).map(|i| format!("{{\"n\":{i}}}\n")).collect();
        assert_eq!(rows(), expected.concat());
        let requests = seen.lock().unwrap().len();
        assert!(requests <= 12, "{requests} requests");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn batches_that_always_go_to_disk_wait_for_more() {
        const ROWS: usize = 12;
        let (addr, _down, seen, srv) = spawn_request_recorder().await;
        let dir = std::env::temp_dir().join(format!("hallow-wal-collect-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cfg = DestinationsConfig {
            enabled: true,
            destinations: vec![DestinationConfig {
                name: "ch".to_owned(),
                kind: DestinationKind::Clickhouse,
                endpoint: format!("http://{addr}"),
                batch_max_wait_ms: 1_500,
                wal_mode: "always".to_owned(),
                wal_dir: dir.to_string_lossy().into_owned(),
                ..Default::default()
            }],
            routes: Vec::new(),
        };
        let router = DestinationRouter::spawn(&cfg).unwrap();
        for i in 0..ROWS {
            let row = format!("{{\"n\":{i}}}\n");
            let batch = one_row_batch(format!("http://{addr}/in"), "application/x-ndjson", &row);
            assert!(router.enqueue_preencoded_backpressured(0, batch, 1).await);
            tokio::time::sleep(Duration::from_millis(60)).await;
        }
        let rows = || {
            let seen = seen.lock().unwrap();
            let bodies: Vec<u8> = seen.iter().flat_map(|(.., body)| body.to_vec()).collect();
            String::from_utf8(bodies).unwrap().lines().count()
        };
        let wait = Instant::now() + Duration::from_secs(10);
        while rows() < ROWS && Instant::now() < wait {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        router.shutdown().await;
        srv.abort();
        assert_eq!(rows(), ROWS);
        let requests = seen.lock().unwrap().len();
        assert!(requests <= 2, "{requests} requests");
        let _ = std::fs::remove_dir_all(&dir);
    }

    async fn spawn_recording_http_server(
        addr: std::net::SocketAddr,
    ) -> (Arc<Mutex<Vec<String>>>, JoinHandle<()>) {
        use http_body_util::BodyExt as _;

        let listener = TcpListener::bind(addr).await.unwrap();
        let received = Arc::new(Mutex::new(Vec::new()));
        let rec_outer = Arc::clone(&received);
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let rec_conn = Arc::clone(&rec_outer);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let rec_req = Arc::clone(&rec_conn);
                        async move {
                            let body = req
                                .into_body()
                                .collect()
                                .await
                                .map(http_body_util::Collected::to_bytes)
                                .unwrap_or_default();
                            let logs = crate::destinations::extract_otlp_logs(&body);
                            if let Ok(mut guard) = rec_req.lock() {
                                for log in logs {
                                    guard.push(log.body);
                                }
                            }
                            let mut r = Response::new(Full::new(Bytes::new()));
                            *r.status_mut() = StatusCode::OK;
                            Ok::<_, Infallible>(r)
                        }
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        (received, task)
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn outage_circuit_breaker_sigkill_crash_recovery_and_fifo_auto_drain() {
        use crate::config::ByteSize;

        // Reserve a free ephemeral local port and immediately close the listener so the
        // target address refuses TCP connections (outage).
        let probe_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = probe_listener.local_addr().unwrap();
        drop(probe_listener);

        let wal_dir =
            std::env::temp_dir().join(format!("hallow-dest-wal-sigkill-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&wal_dir);

        let dest_cfg = DestinationConfig {
            name: "durable_otlp".to_owned(),
            kind: DestinationKind::OtlpHttp,
            endpoint: format!("http://{target_addr}"),
            max_retries: 0,
            batch_max_rows: 1,
            timeout_ms: 500,
            wal_mode: "on_backpressure".to_owned(),
            wal_dir: wal_dir.to_string_lossy().into_owned(),
            wal_max_bytes: ByteSize::bytes(4 * 1024 * 1024),
            wal_segment_bytes: ByteSize::bytes(4 * 1024),
            wal_sync_mode: "fsync".to_owned(),
            circuit_breaker_failures: 5,
            circuit_breaker_cooldown_ms: 5_000,
            // (with several requests at a time, they arrive in any order)
            concurrency: 1,
            ..Default::default()
        };
        let cfg = DestinationsConfig {
            enabled: true,
            destinations: vec![dest_cfg],
            routes: Vec::new(),
        };

        let router1 = DestinationRouter::spawn(&cfg).unwrap();
        let mut expected = Vec::with_capacity(50);
        for i in 0..50usize {
            let label = format!("batch-{i:02}");
            expected.push(label.clone());
            let mut enc = OtlpLogBatchEncoder::new("sigkill-test");
            enc.push_record(
                b"checkout",
                1_700_000_000_000_000_000 + i as u64,
                17,
                b"ERROR",
                label.as_bytes(),
                &[],
            );
            let (wire, _) = enc.finish().unwrap();
            router1
                .dispatch_backpressured(DestSignal::Logs, "checkout", &wire)
                .await;
        }

        // Wait until circuit breaker opens and all 50 batches have spilled cleanly to wal_dir.
        let m1 = router1.dest_metrics("durable_otlp").unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if m1.disk_buffer_spilled.load(Ordering::Relaxed) >= 50
                && m1.circuit_open.load(Ordering::Relaxed) == 1
                && m1.disk_buffer_bytes.load(Ordering::Relaxed) > 0
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(m1.disk_buffer_spilled.load(Ordering::Relaxed), 50);
        assert_eq!(m1.circuit_open.load(Ordering::Relaxed), 1);
        assert!(m1.disk_buffer_bytes.load(Ordering::Relaxed) > 0);
        // Circuit breaker fast-path prevented hammering the dead endpoint on all 50 batches!
        assert!(m1.failures.load(Ordering::Relaxed) < 50);

        // Verify Prometheus rendering exposes all 4 new disk buffer & circuit breaker metrics.
        let mut prom = String::new();
        router1.metrics().render_prometheus(&mut prom);
        assert!(
            prom.contains(
                "hallow_dest_disk_buffer_bytes{dest=\"durable_otlp\",kind=\"otlp_http\"}"
            )
        );
        assert!(prom.contains(
            "hallow_dest_disk_buffer_spilled_total{dest=\"durable_otlp\",kind=\"otlp_http\"} 50"
        ));
        assert!(prom.contains(
            "hallow_dest_disk_buffer_replayed_total{dest=\"durable_otlp\",kind=\"otlp_http\"} 0"
        ));
        assert!(
            prom.contains("hallow_dest_circuit_open{dest=\"durable_otlp\",kind=\"otlp_http\"} 1")
        );

        // Simulate abrupt SIGKILL crash: abort worker tasks immediately and drop router1
        // without calling shutdown()!
        let aborted: Vec<JoinHandle<()>> = router1.tasks.lock().unwrap().drain(..).collect();
        for h in aborted {
            h.abort();
            let _ = h.await;
        }
        drop(router1);

        // Upstream recovers on the exact same TCP address!
        let (received, srv_task) = spawn_recording_http_server(target_addr).await;

        // Fresh pod starts with a brand-new DestinationRouter pointed at the same wal_dir.
        let router2 = DestinationRouter::spawn(&cfg).unwrap();
        let m2 = router2.dest_metrics("durable_otlp").unwrap();
        // Restarted pod immediately reports recovered disk_buffer_bytes > 0 on spawn!
        assert!(m2.disk_buffer_bytes.load(Ordering::Relaxed) > 0);

        // Wait for automatic FIFO WAL drain to deliver all 50/50 batches and zero disk_buffer_bytes.
        let drain_deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < drain_deadline {
            let count = received.lock().unwrap().len();
            if count == 50 && m2.disk_buffer_bytes.load(Ordering::Relaxed) == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let got = received.lock().unwrap().clone();
        assert_eq!(got.len(), 50);
        assert_eq!(got, expected);
        assert_eq!(m2.disk_buffer_bytes.load(Ordering::Relaxed), 0);
        assert_eq!(m2.disk_buffer_replayed.load(Ordering::Relaxed), 50);
        assert_eq!(m2.circuit_open.load(Ordering::Relaxed), 0);

        let mut prom2 = String::new();
        router2.metrics().render_prometheus(&mut prom2);
        assert!(
            prom2.contains(
                "hallow_dest_disk_buffer_bytes{dest=\"durable_otlp\",kind=\"otlp_http\"} 0"
            )
        );
        assert!(prom2.contains(
            "hallow_dest_disk_buffer_replayed_total{dest=\"durable_otlp\",kind=\"otlp_http\"} 50"
        ));
        assert!(
            prom2.contains("hallow_dest_circuit_open{dest=\"durable_otlp\",kind=\"otlp_http\"} 0")
        );

        router2.shutdown().await;
        srv_task.abort();
        let _ = std::fs::remove_dir_all(&wal_dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn wal_drain_max_bps_pacing_circuit_half_open_and_dlq_fallback() {
        use crate::config::ByteSize;

        // 1. Direct DestCircuitBreaker unit transition checks (Closed -> Open -> HalfOpen -> Open -> Closed).
        let sm = SingleDestMetrics::default();
        let disabled_cb = DestCircuitBreaker::new(0, 100);
        assert!(disabled_cb.allow_request());
        disabled_cb.record_failure(&sm);
        assert!(disabled_cb.is_closed());
        assert_eq!(sm.circuit_open.load(Ordering::Relaxed), 0);

        let cb = DestCircuitBreaker::new(2, 100);
        assert!(cb.allow_request());
        cb.record_failure(&sm);
        assert_eq!(cb.state(), CircuitState::Closed);
        cb.record_failure(&sm);
        assert_eq!(cb.state(), CircuitState::Open);
        assert_eq!(sm.circuit_open.load(Ordering::Relaxed), 1);
        assert!(!cb.allow_request());
        tokio::time::sleep(Duration::from_millis(120)).await;
        // Cooldown elapsed -> first caller transitions Open -> HalfOpen, concurrent caller blocked.
        assert!(cb.allow_request());
        assert_eq!(cb.state(), CircuitState::HalfOpen);
        assert!(!cb.allow_request());
        // Failed probe re-opens immediately.
        cb.record_failure(&sm);
        assert_eq!(cb.state(), CircuitState::Open);
        assert_eq!(sm.circuit_open.load(Ordering::Relaxed), 1);
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(cb.allow_request());
        cb.record_success(&sm);
        assert_eq!(cb.state(), CircuitState::Closed);
        assert_eq!(sm.circuit_open.load(Ordering::Relaxed), 0);

        // 2. Invalid wal_sync_mode rejected cleanly.
        assert!(
            DestinationRouter::spawn(&DestinationsConfig {
                enabled: true,
                destinations: vec![DestinationConfig {
                    name: "bad_sync".to_owned(),
                    wal_sync_mode: "bogus".to_owned(),
                    ..Default::default()
                }],
                routes: Vec::new(),
            })
            .is_err()
        );

        // 3. Live wal_drain_max_bps token-bucket pacing & automatic half-open recovery.
        let (addr, down, hits, srv) = spawn_toggle_receiver().await;
        let dir = std::env::temp_dir().join(format!("hallow-dest-wal-pace-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let wal_dir = dir.join("wal");
        let dlq_dir = dir.join("dlq");

        down.store(true, Ordering::Relaxed);
        let router = DestinationRouter::spawn(&DestinationsConfig {
            enabled: true,
            destinations: vec![DestinationConfig {
                name: "paced".to_owned(),
                kind: DestinationKind::OtlpHttp,
                endpoint: format!("http://{addr}"),
                max_retries: 0,
                concurrency: 1,
                wal_mode: "backpressure".to_owned(),
                wal_dir: wal_dir.to_string_lossy().into_owned(),
                wal_max_bytes: ByteSize::bytes(64 * 1024),
                wal_segment_bytes: ByteSize::bytes(16 * 1024),
                wal_sync_mode: "relaxed".to_owned(),
                wal_drain_max_bps: 10_000,
                batch_max_rows: 1,
                circuit_breaker_failures: 2,
                circuit_breaker_cooldown_ms: 120,
                dlq_uri: format!("file://{}", dlq_dir.display()),
                ..Default::default()
            }],
            routes: Vec::new(),
        })
        .unwrap();

        // Build ~1,000-byte OTLP batch so 6 batches (~6,000 bytes) at 10,000 B/s take >= 450 ms.
        let body_pad = vec![b'P'; 960];
        let mut enc = OtlpLogBatchEncoder::new("pace");
        enc.push_record(
            b"svc",
            1_700_000_000_000_000_000,
            9,
            b"INFO",
            &body_pad,
            &[],
        );
        let (batch, _) = enc.finish().unwrap();
        assert!(batch.len() >= 960);

        for _ in 0..6 {
            router
                .dispatch_backpressured(DestSignal::Logs, "svc", &batch)
                .await;
        }

        let m = router.dest_metrics("paced").unwrap();
        let spill_deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < spill_deadline {
            if m.disk_buffer_spilled.load(Ordering::Relaxed) >= 6
                && m.circuit_open.load(Ordering::Relaxed) == 1
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(m.disk_buffer_spilled.load(Ordering::Relaxed), 6);
        assert_eq!(m.circuit_open.load(Ordering::Relaxed), 1);

        // Also verify oversized batch exceeding wal_max_bytes (64 KiB) falls back cleanly to DLQ!
        let oversized = Bytes::from(noise(0, 70 * 1024));
        router
            .dispatch_backpressured(DestSignal::Traces, "svc", &oversized)
            .await;
        let dlq_deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < dlq_deadline {
            if m.dlq_written.load(Ordering::Relaxed) >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(m.dlq_written.load(Ordering::Relaxed), 1);

        // Bring upstream back up and measure paced drain elapsed duration!
        let drain_start = Instant::now();
        down.store(false, Ordering::Relaxed);
        let pace_deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < pace_deadline {
            if hits.load(Ordering::Relaxed) >= 6 && m.disk_buffer_bytes.load(Ordering::Relaxed) == 0
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let elapsed = drain_start.elapsed();
        assert_eq!(hits.load(Ordering::Relaxed), 6);
        assert_eq!(m.disk_buffer_bytes.load(Ordering::Relaxed), 0);
        assert_eq!(m.disk_buffer_replayed.load(Ordering::Relaxed), 6);
        assert_eq!(m.circuit_open.load(Ordering::Relaxed), 0);
        // 5 inter-batch intervals of ~100ms at 10,000 B/s => paced >= 400ms.
        assert!(
            elapsed >= Duration::from_millis(400),
            "expected paced drain >= 400ms, got {elapsed:?}"
        );

        router.shutdown().await;
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn failed_logs_go_to_the_table_of_their_service_when_they_are_sent_again() {
        let dir = std::env::temp_dir().join(format!("hallow-dlq-tables-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ok = || (200, String::new());
        let (endpoint, requests) = crate::test_server::start(vec![ok()]).await;
        let router = DestinationRouter::spawn(&DestinationsConfig {
            enabled: true,
            destinations: vec![DestinationConfig {
                name: "ch".to_owned(),
                kind: DestinationKind::Clickhouse,
                endpoint,
                table: "logs_${service}".to_owned(),
                compression: "none".to_owned(),
                dlq_uri: format!("file://{}", dir.display()),
                ..Default::default()
            }],
            ..Default::default()
        })
        .unwrap();
        let mut logs = crate::sources::OtlpLogBatchEncoder::new("test");
        for (service, text) in [("shop", "one"), ("auth", "two"), ("shop", "three")] {
            logs.push_record(service.as_bytes(), 1, 9, b"INFO", text.as_bytes(), &[]);
        }
        let logs = BatchPayload::Otlp(logs.finish().unwrap().0);
        let (rt, seq) = (&router.workers[0].rt, &router.workers[0].dlq_seq);
        assert!(write_dlq_envelope(rt, DestSignal::Logs, 7, "down", &logs, seq).await);

        let done = router.replay_dlq(None).await;
        assert_eq!((done.scanned, done.replayed, done.failed), (1, 1, 0));
        let sent: BTreeMap<&str, usize> = (requests.lock().unwrap().iter())
            .map(|(head, body)| {
                let is_shop = head.contains("logs_shop");
                assert!(is_shop != head.contains("logs_auth"), "{head}");
                assert!(is_shop != body.contains("two"), "{head} {body}");
                (if is_shop { "shop" } else { "auth" }, body.lines().count())
            })
            .collect();
        assert_eq!(sent, BTreeMap::from([("auth", 1), ("shop", 2)]));
        router.shutdown().await;
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn wal_mode_always_delivers_once_and_graceful_shutdown_preserves_unacked_wal() {
        let (addr, down, hits, srv) = spawn_toggle_receiver().await;
        let dir =
            std::env::temp_dir().join(format!("hallow-dest-wal-always-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let wal_dir = dir.join("wal");

        let cfg = DestinationsConfig {
            enabled: true,
            destinations: vec![DestinationConfig {
                name: "always_wal".to_owned(),
                kind: DestinationKind::OtlpHttp,
                endpoint: format!("http://{addr}"),
                max_retries: 0,
                batch_max_rows: 1,
                wal_mode: "always".to_owned(),
                wal_dir: wal_dir.to_string_lossy().into_owned(),
                circuit_breaker_failures: 2,
                circuit_breaker_cooldown_ms: 100,
                ..Default::default()
            }],
            routes: Vec::new(),
        };

        let mut enc = OtlpLogBatchEncoder::new("always");
        enc.push_record(b"svc", 1_700_000_000_000_000_000, 9, b"INFO", b"msg", &[]);
        let (batch, _) = enc.finish().unwrap();

        // 1. Healthy upstream with wal_mode = "always": delivered exactly once (no duplication).
        let router = DestinationRouter::spawn(&cfg).unwrap();
        for _ in 0..5 {
            router.dispatch(DestSignal::Logs, "svc", &batch);
        }
        let m = router.dest_metrics("always_wal").unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if hits.load(Ordering::Relaxed) >= 5 && m.disk_buffer_bytes.load(Ordering::Relaxed) == 0
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // Wait an extra drain tick to confirm zero duplicate deliveries.
        tokio::time::sleep(Duration::from_millis(220)).await;
        assert_eq!(hits.load(Ordering::Relaxed), 5);
        assert_eq!(m.disk_buffer_bytes.load(Ordering::Relaxed), 0);
        assert_eq!(m.disk_buffer_spilled.load(Ordering::Relaxed), 5);
        assert_eq!(m.disk_buffer_replayed.load(Ordering::Relaxed), 5);

        // 2. Upstream fails -> enqueue 4 more batches -> graceful shutdown MUST seal & preserve WAL!
        down.store(true, Ordering::Relaxed);
        for _ in 0..4 {
            router
                .dispatch_backpressured(DestSignal::Logs, "svc", &batch)
                .await;
        }
        assert!(m.disk_buffer_bytes.load(Ordering::Relaxed) > 0);
        router.shutdown().await;

        // 3. Bring upstream up & restart fresh router on same wal_dir -> all 4 preserved batches drain!
        down.store(false, Ordering::Relaxed);
        let router2 = DestinationRouter::spawn(&cfg).unwrap();
        let m2 = router2.dest_metrics("always_wal").unwrap();
        assert!(m2.disk_buffer_bytes.load(Ordering::Relaxed) > 0);
        let deadline2 = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline2 {
            if hits.load(Ordering::Relaxed) >= 9
                && m2.disk_buffer_bytes.load(Ordering::Relaxed) == 0
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(hits.load(Ordering::Relaxed), 9);
        assert_eq!(m2.disk_buffer_bytes.load(Ordering::Relaxed), 0);
        assert_eq!(m2.disk_buffer_replayed.load(Ordering::Relaxed), 4);

        router2.shutdown().await;
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn circuit_open_without_wal_triggers_failover_and_dlq_and_shutdown_drains_queued() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dir = std::env::temp_dir().join(format!(
            "hallow-cb-dlq-failover-{}",
            crate::sources::unix_now_ns()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let dlq_dir = dir.join("dlq");
        std::fs::create_dir_all(&dlq_dir).unwrap();

        // Bind dead address (immediately drop) so primary fails fast and trips circuit breaker.
        let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);

        // Live backup server that receives failover batches once primary circuit opens.
        let backup_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backup_addr = backup_listener.local_addr().unwrap();
        let backup_hits = Arc::new(AtomicU64::new(0));
        let bh = Arc::clone(&backup_hits);
        let backup_down = Arc::new(AtomicBool::new(false));
        let bd = Arc::clone(&backup_down);
        let backup_srv = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = backup_listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 64 * 1024];
                let _ = stream.read(&mut buf).await;
                let resp: &[u8] = if bd.load(Ordering::Relaxed) {
                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    bh.fetch_add(1, Ordering::Relaxed);
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                };
                let _ = stream.write_all(resp).await;
            }
        });

        let cfg = DestinationsConfig {
            enabled: true,
            destinations: vec![
                DestinationConfig {
                    name: "primary".to_owned(),
                    kind: DestinationKind::Webhook,
                    enabled: true,
                    endpoint: format!("http://{dead_addr}/ingest"),
                    signals: vec!["logs".to_owned()],
                    concurrency: 1,
                    max_retries: 0,
                    timeout_ms: 300,
                    circuit_breaker_failures: 1,
                    circuit_breaker_cooldown_ms: 60_000,
                    failover_to: "backup".to_owned(),
                    dlq_uri: format!("file://{}", dlq_dir.display()),
                    ..Default::default()
                },
                DestinationConfig {
                    name: "backup".to_owned(),
                    kind: DestinationKind::Webhook,
                    enabled: true,
                    endpoint: format!("http://{backup_addr}/backup"),
                    signals: vec!["logs".to_owned()],
                    concurrency: 1,
                    max_retries: 0,
                    timeout_ms: 300,
                    ..Default::default()
                },
            ],
            routes: vec![DestinationRouteConfig {
                name: "to_primary".to_owned(),
                match_signal: "logs".to_owned(),
                targets: vec!["primary".to_owned()],
                ..Default::default()
            }],
        };

        let mut enc = OtlpLogBatchEncoder::new("cb");
        enc.push_record(b"svc", 1_700_000_000_000_000_000, 9, b"INFO", b"msg", &[]);
        let (batch, _) = enc.finish().unwrap();

        let router = DestinationRouter::spawn(&cfg).unwrap();
        let pm = router.dest_metrics("primary").unwrap();

        // Batch 1 fails on dead primary, opens circuit breaker (threshold=1), fails over to backup.
        router.dispatch(DestSignal::Logs, "svc", &batch);
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && pm.circuit_open.load(Ordering::Relaxed) == 0 {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(pm.circuit_open.load(Ordering::Relaxed), 1);

        // Batch 2 hits circuit-open fast path without WAL -> fails over directly to backup.
        router.dispatch(DestSignal::Logs, "svc", &batch);
        let deadline2 = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline2 && backup_hits.load(Ordering::Relaxed) < 2 {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(backup_hits.load(Ordering::Relaxed) >= 2);

        // Now mark backup down -> batch 3 hits circuit-open fast path, failover fails, writes to DLQ!
        backup_down.store(true, Ordering::Relaxed);
        router.dispatch(DestSignal::Logs, "svc", &batch);
        let deadline3 = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline3 && pm.dlq_written.load(Ordering::Relaxed) == 0 {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(pm.dlq_written.load(Ordering::Relaxed) >= 1);

        // Queue extra batches right before shutdown to exercise shutdown flush loop.
        for _ in 0..3 {
            router.dispatch(DestSignal::Logs, "svc", &batch);
        }
        router.shutdown().await;
        backup_srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn destination_resolves_file_secret_uri_live_and_caches_plaintext() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dir = std::env::temp_dir().join(format!(
            "hallow-dest-secret-uri-{}",
            crate::sources::unix_now_ns()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let secret_file = dir.join("bearer.tok");
        std::fs::write(&secret_file, "resolved-secret-value-42\n").unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen_auth = Arc::new(Mutex::new(String::new()));
        let seen_clone = Arc::clone(&seen_auth);
        let srv = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = vec![0u8; 16 * 1024];
                if let Ok(n) = stream.read(&mut buf).await {
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    if let Ok(mut g) = seen_clone.lock() {
                        *g = req;
                    }
                }
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            }
        });

        let cfg = DestinationsConfig {
            enabled: true,
            destinations: vec![DestinationConfig {
                name: "sec_webhook".to_owned(),
                kind: DestinationKind::Webhook,
                enabled: true,
                endpoint: format!("http://{addr}/hook"),
                signals: vec!["logs".to_owned()],
                auth_mode: "bearer".to_owned(),
                token: format!("file://{}", secret_file.display()),
                ..Default::default()
            }],
            routes: Vec::new(),
        };
        let router = DestinationRouter::spawn(&cfg).unwrap();
        let mut enc = OtlpLogBatchEncoder::new("sec");
        enc.push_record(b"svc", 1_700_000_000_000_000_000, 9, b"INFO", b"hi", &[]);
        let (batch, _) = enc.finish().unwrap();
        router
            .dispatch_backpressured(DestSignal::Logs, "svc", &batch)
            .await;

        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if !seen_auth.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        let captured = seen_auth.lock().unwrap().clone();
        assert!(
            captured
                .to_ascii_lowercase()
                .contains("authorization: bearer resolved-secret-value-42"),
            "unexpected captured headers: {captured}"
        );

        router.shutdown().await;
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn router_delivers_otlp_grpc_all_three_signals_opensearch_and_clickhouse_arrow_stream() {
        use http_body_util::BodyExt;

        // Strict HTTP/2-only gRPC loopback receiver (proves router uses http2_only=true for OtlpGrpc)
        let grpc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let grpc_addr = grpc_listener.local_addr().unwrap();
        let grpc_paths = Arc::new(Mutex::new(Vec::<String>::new()));
        let gp_c = Arc::clone(&grpc_paths);
        let grpc_srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = grpc_listener.accept().await else {
                    break;
                };
                let gp_i = Arc::clone(&gp_c);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let gp_r = Arc::clone(&gp_i);
                        async move {
                            assert_eq!(req.version(), http::Version::HTTP_2);
                            gp_r.lock().unwrap().push(req.uri().path().to_owned());
                            let _ = req.into_body().collect().await;
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "application/grpc")
                                    .header("grpc-status", "0")
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        // HTTP loopback receiver for OpenSearch + ClickHouse ArrowStream
        let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_addr = http_listener.local_addr().unwrap();
        let http_uris = Arc::new(Mutex::new(Vec::<String>::new()));
        let hu_c = Arc::clone(&http_uris);
        let http_srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = http_listener.accept().await else {
                    break;
                };
                let hu_i = Arc::clone(&hu_c);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let hu_r = Arc::clone(&hu_i);
                        async move {
                            hu_r.lock().unwrap().push(req.uri().to_string());
                            let _ = req.into_body().collect().await;
                            Ok::<_, Infallible>(Response::new(Full::new(Bytes::new())))
                        }
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let cfg = DestinationsConfig {
            enabled: true,
            destinations: vec![
                DestinationConfig {
                    name: "jaeger_h2".to_owned(),
                    kind: DestinationKind::OtlpGrpc,
                    endpoint: format!("http://{grpc_addr}"),
                    compression: "gzip".to_owned(),
                    max_retries: 0,
                    ..Default::default()
                },
                DestinationConfig {
                    name: "os_logs".to_owned(),
                    kind: DestinationKind::Opensearch,
                    endpoint: format!("http://{http_addr}"),
                    index: "hallow-${service}".to_owned(),
                    max_retries: 0,
                    ..Default::default()
                },
                DestinationConfig {
                    name: "ch_arrow".to_owned(),
                    kind: DestinationKind::Clickhouse,
                    endpoint: format!("http://{http_addr}"),
                    format: "arrow_stream".to_owned(),
                    max_retries: 0,
                    ..Default::default()
                },
            ],
            routes: Vec::new(),
        };

        let router = DestinationRouter::spawn(&cfg).unwrap();
        let mut lenc = OtlpLogBatchEncoder::new("r");
        lenc.push_record(
            b"orders",
            1_700_000_000_000_000_000,
            17,
            b"ERROR",
            b"order timeout",
            &[],
        );
        let (log_wire, _) = lenc.finish().unwrap();

        router
            .dispatch_backpressured(
                DestSignal::Traces,
                "orders",
                &Bytes::from_static(b"\x0a\x02t1"),
            )
            .await;
        router
            .dispatch_backpressured(
                DestSignal::Metrics,
                "orders",
                &Bytes::from_static(b"\x0a\x02m1"),
            )
            .await;
        router
            .dispatch_backpressured(DestSignal::Logs, "orders", &log_wire)
            .await;

        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if grpc_paths.lock().unwrap().len() >= 3 && http_uris.lock().unwrap().len() >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }

        router.shutdown().await;
        grpc_srv.abort();
        http_srv.abort();

        let paths = grpc_paths.lock().unwrap().clone();
        assert_eq!(paths.len(), 3);
        assert!(
            paths
                .iter()
                .any(|p| p == "/opentelemetry.proto.collector.trace.v1.TraceService/Export")
        );
        assert!(
            paths
                .iter()
                .any(|p| p == "/opentelemetry.proto.collector.metrics.v1.MetricsService/Export")
        );
        assert!(
            paths
                .iter()
                .any(|p| p == "/opentelemetry.proto.collector.logs.v1.LogsService/Export")
        );

        let uris = http_uris.lock().unwrap().clone();
        assert_eq!(uris.len(), 2);
        assert!(uris.iter().any(|u| u == "/_bulk"));
        assert!(
            uris.iter()
                .any(|u| u == "/?database=default&query=INSERT+INTO+hallow_logs+FORMAT+ArrowStream")
        );
    }

    #[tokio::test]
    async fn a_destination_that_was_down_gets_every_batch_when_it_is_back() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let down = Arc::new(AtomicBool::new(true));
        let got = Arc::new(Mutex::new(Vec::<u64>::new()));
        let (d, g) = (Arc::clone(&down), Arc::clone(&got));
        let server = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let (d, g) = (Arc::clone(&d), Arc::clone(&g));
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 256 * 1024];
                    while let Ok(n) = stream.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        let resp: &[u8] = if d.load(Ordering::Relaxed) {
                            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n"
                        } else {
                            let text = String::from_utf8_lossy(&buf[..n]).into_owned();
                            g.lock().unwrap().extend(
                                text.split("log-")
                                    .skip(1)
                                    .filter_map(|rest| rest.split('.').next()?.parse::<u64>().ok()),
                            );
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
                        };
                        if stream.write_all(resp).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        let router = DestinationRouter::spawn(&DestinationsConfig {
            enabled: true,
            destinations: vec![DestinationConfig {
                name: "sink".to_owned(),
                kind: DestinationKind::Webhook,
                endpoint: format!("http://{addr}/logs"),
                max_retries: 0,
                concurrency: 2,
                queue_capacity: 4,
                batch_max_rows: 1,
                circuit_breaker_failures: 2,
                circuit_breaker_cooldown_ms: 100,
                ..Default::default()
            }],
            routes: Vec::new(),
        })
        .unwrap();
        let router = Arc::new(router);
        let metrics = router.dest_metrics("sink").unwrap();
        let sender = {
            let router = Arc::clone(&router);
            tokio::spawn(async move {
                for i in 0..40u64 {
                    let mut enc = OtlpLogBatchEncoder::new("svc");
                    enc.push_record(b"svc", 1, 9, b"INFO", format!("log-{i}.").as_bytes(), &[]);
                    let (batch, _) = enc.finish().unwrap();
                    router
                        .dispatch_backpressured(DestSignal::Logs, "svc", &batch)
                        .await;
                }
            })
        };
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert!(
            !sender.is_finished(),
            "the sender waits while the queue is full"
        );
        assert_eq!(metrics.circuit_open.load(Ordering::Relaxed), 1);
        assert_eq!(metrics.dropped_events.load(Ordering::Relaxed), 0);

        down.store(false, Ordering::Relaxed);
        tokio::time::timeout(Duration::from_secs(10), sender)
            .await
            .expect("the sender goes on")
            .unwrap();
        router.shutdown().await;
        server.abort();
        let mut got = got.lock().unwrap().clone();
        got.sort_unstable();
        assert_eq!(got, (0..40).collect::<Vec<_>>());
        assert_eq!(metrics.dropped_events.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn a_leader_and_a_machine_keep_their_own_routes() {
        for (cfg, expected) in crate::destinations::next_to_each_other() {
            let router = DestinationRouter::spawn(&cfg).unwrap();
            for (service, expected) in ["payments", "web"].into_iter().zip(expected) {
                let mut names: Vec<&str> = if router.routes.is_empty() {
                    router.name_to_idx.keys().map(String::as_str).collect()
                } else {
                    let matching = router.matching(DestSignal::Logs, service, Some(&[]));
                    let targets = matching.flat_map(|r| r.targets.iter());
                    targets
                        .map(|&i| router.workers[i].rt.cfg.name.as_str())
                        .collect()
                };
                names.sort_unstable();
                assert_eq!(names, expected, "{service}: {:?}", cfg.routes);
            }
            router.shutdown().await;
        }
    }

    #[tokio::test]
    async fn a_batch_is_cut_where_the_routes_change() {
        let to = |service: &str| DestinationRouteConfig {
            match_service: service.to_owned(),
            targets: vec!["out".to_owned()],
            ..Default::default()
        };
        let router = |routes| {
            let destinations = vec![DestinationConfig {
                name: "out".to_owned(),
                kind: DestinationKind::Webhook,
                endpoint: "http://127.0.0.1:1/".to_owned(),
                ..Default::default()
            }];
            let enabled = true;
            DestinationRouter::spawn(&DestinationsConfig {
                enabled,
                destinations,
                routes,
            })
            .unwrap()
        };
        let one = |service: &str| {
            let mut enc = OtlpLogBatchEncoder::new("test");
            enc.push_record(service.as_bytes(), 1, 9, b"INFO", b"text", &[]);
            enc.finish().unwrap().0
        };
        let batch_of = |services: &[&str]| {
            let logs: Vec<Bytes> = services.iter().map(|of| one(of)).collect();
            Bytes::from(logs.concat())
        };
        let all = batch_of(&["web", "pay-1", "shop", "pay-2", ""]);

        let some = router(vec![to("pay*"), to("unknown"), to("*")]);
        let parts = some.parts(&all);
        let expected = [
            ("web", batch_of(&["web", "shop"])),
            ("pay-1", batch_of(&["pay-1", "pay-2"])),
            ("unknown", batch_of(&[""])),
        ];
        assert_eq!(parts, expected);
        // Nothing is copied when it all goes one way.
        for (router, batch) in [
            (&some, batch_of(&["pay-1", "pay-2"])),
            (&router(vec![to("*")]), all.clone()),
        ] {
            let parts = router.parts(&batch);
            assert_eq!(parts.len(), 1);
            assert_eq!(parts[0].1.as_ptr(), batch.as_ptr());
        }
        // Something that is not a batch stays as it is.
        let broken = all.slice(..all.len() - 1);
        assert_eq!(some.parts(&broken), [("web", broken.clone())]);
    }

    #[tokio::test]
    async fn a_failover_route_leaves_out_a_target_that_is_down() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicU64::new(0));
        let h = Arc::clone(&hits);
        let server = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = vec![0u8; 64 * 1024];
                let _ = stream.read(&mut buf).await;
                h.fetch_add(1, Ordering::Relaxed);
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            }
        });
        let dest = |name: &str, endpoint: String| DestinationConfig {
            name: name.to_owned(),
            kind: DestinationKind::Webhook,
            endpoint,
            max_retries: 0,
            batch_max_rows: 1,
            circuit_breaker_failures: 1,
            circuit_breaker_cooldown_ms: 60_000,
            ..Default::default()
        };
        let router = DestinationRouter::spawn(&DestinationsConfig {
            enabled: true,
            destinations: vec![
                dest("first", "http://127.0.0.1:1/down".to_owned()),
                dest("second", format!("http://{addr}/logs")),
            ],
            routes: vec![DestinationRouteConfig {
                name: "pool".to_owned(),
                match_signal: "logs".to_owned(),
                targets: vec!["first".to_owned(), "second".to_owned()],
                pool_mode: "failover".to_owned(),
                ..Default::default()
            }],
        })
        .unwrap();
        let first = router.dest_metrics("first").unwrap();
        let mut enc = OtlpLogBatchEncoder::new("svc");
        enc.push_record(b"svc", 1, 9, b"INFO", b"text", &[]);
        let (batch, _) = enc.finish().unwrap();
        router.dispatch(DestSignal::Logs, "svc", &batch);
        for _ in 0..200 {
            if first.circuit_open.load(Ordering::Relaxed) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        for _ in 0..5 {
            router
                .dispatch_backpressured(DestSignal::Logs, "svc", &batch)
                .await;
        }
        for _ in 0..200 {
            if hits.load(Ordering::Relaxed) == 5 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(hits.load(Ordering::Relaxed), 5);
        router.shutdown().await;
        server.abort();
        // The first batch had one more try at the shutdown.
        assert_eq!(first.dropped_events.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn what_finds_all_disk_queues_full_is_counted_once() {
        let now = crate::sources::unix_now_ns();
        let dir = std::env::temp_dir().join(format!("hallow-all-full-{now}"));
        let dest = |name: &str| DestinationConfig {
            name: name.to_owned(),
            kind: DestinationKind::Webhook,
            endpoint: "http://127.0.0.1:1/down".to_owned(),
            wal_mode: "always".to_owned(),
            wal_dir: dir.join(name).display().to_string(),
            wal_max_bytes: crate::destinations::ByteSize::bytes(64 * 1024),
            wal_segment_bytes: crate::destinations::ByteSize::bytes(16 * 1024),
            on_backpressure: "block".to_owned(),
            circuit_breaker_failures: 1_000_000,
            ..Default::default()
        };
        let mut enc = OtlpLogBatchEncoder::new("svc");
        // (the same letters again and again would take no room on the disk)
        let mut seed = 7u64;
        let mut letter = || {
            seed = seed.wrapping_mul(0x5851_F42D_4C95_7F2D).wrapping_add(1);
            b'!' + u8::try_from((seed >> 33) % 90).unwrap()
        };
        for _ in 0..5 {
            let text: Vec<u8> = (0..2_800).map(|_| letter()).collect();
            enc.push_record(b"svc", 1, 9, b"INFO", &text, &[]);
        }
        let (batch, _) = enc.finish().unwrap();
        for pool_mode in ["failover", "fanout"] {
            let names = ["first", "second"].map(|name| format!("{name}-{pool_mode}"));
            let router = DestinationRouter::spawn(&DestinationsConfig {
                enabled: true,
                destinations: names.iter().map(|name| dest(name)).collect(),
                routes: vec![DestinationRouteConfig {
                    name: "pool".to_owned(),
                    match_signal: "logs".to_owned(),
                    targets: names.to_vec(),
                    pool_mode: pool_mode.to_owned(),
                    ..Default::default()
                }],
            })
            .unwrap();
            let mut lost = 0;
            for _ in 0..20 {
                let done = router.dispatch_outputs(DestSignal::Logs, "svc", &[], &batch);
                assert!(done.is_taken);
                lost += if done.is_kept { 0 } else { 5 };
            }
            let dropped = names.each_ref().map(|name| {
                let metrics = router.dest_metrics(name).unwrap();
                metrics.dropped_events.load(Ordering::Relaxed)
            });
            assert!(lost > 0);
            let first = if pool_mode == "failover" { 0 } else { lost };
            assert_eq!(dropped, [first, lost], "{pool_mode}");
            drop(router);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_batch_never_goes_to_a_target_that_does_not_take_its_kind() {
        // Traces: only the collector takes them.
        for (pool_mode, targets, failover_to) in [
            ("failover", &["collector", "logs_only"][..], ""),
            ("failover", &["logs_only", "collector"], ""),
            ("weighted", &["logs_only", "collector"], ""),
            ("fanout", &["collector"], "logs_only"),
        ] {
            let case = format!("{pool_mode} {targets:?} failover_to={failover_to}");
            let (addr, down, hits, server) = spawn_toggle_receiver().await;
            let (logs_addr, _, logs_hits, logs_server) = spawn_toggle_receiver().await;
            down.store(true, Ordering::Relaxed);
            let dest = |name: &str, kind, addr: std::net::SocketAddr, failover_to: &str| {
                DestinationConfig {
                    name: name.to_owned(),
                    kind,
                    endpoint: format!("http://{addr}"),
                    failover_to: failover_to.to_owned(),
                    max_retries: 0,
                    batch_max_rows: 1,
                    circuit_breaker_failures: 1,
                    circuit_breaker_cooldown_ms: 100,
                    ..Default::default()
                }
            };
            let router = DestinationRouter::spawn(&DestinationsConfig {
                enabled: true,
                destinations: vec![
                    dest("collector", DestinationKind::OtlpHttp, addr, failover_to),
                    dest("logs_only", DestinationKind::Webhook, logs_addr, ""),
                ],
                routes: vec![DestinationRouteConfig {
                    name: "pool".to_owned(),
                    targets: targets.iter().map(|t| (*t).to_owned()).collect(),
                    pool_mode: pool_mode.to_owned(),
                    ..Default::default()
                }],
            })
            .unwrap();
            let trace = Bytes::from_static(b"\x0a\x02t1");
            for _ in 0..4 {
                router
                    .dispatch_backpressured(DestSignal::Traces, "svc", &trace)
                    .await;
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
            assert_eq!(hits.load(Ordering::Relaxed), 0, "{case}");
            down.store(false, Ordering::Relaxed);
            for _ in 0..500 {
                if hits.load(Ordering::Relaxed) == 4 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(hits.load(Ordering::Relaxed), 4, "{case}");
            assert_eq!(logs_hits.load(Ordering::Relaxed), 0, "{case}");
            router.shutdown().await;
            server.abort();
            logs_server.abort();
        }
    }

    /// Answers 500 to every request with `bad` in it while `refuses` is set, and keeps the numbers
    /// of the logs that it took.
    async fn spawn_picky_receiver() -> (
        std::net::SocketAddr,
        Arc<AtomicBool>,
        Arc<Mutex<Vec<u64>>>,
        JoinHandle<()>,
    ) {
        use http_body_util::BodyExt;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let refuses = Arc::new(AtomicBool::new(true));
        let got = Arc::new(Mutex::new(Vec::new()));
        let (r, g) = (Arc::clone(&refuses), Arc::clone(&got));
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (r, g) = (Arc::clone(&r), Arc::clone(&g));
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let (r, g) = (Arc::clone(&r), Arc::clone(&g));
                        async move {
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            let text = String::from_utf8_lossy(&body).into_owned();
                            let mut resp = Response::new(Full::new(Bytes::new()));
                            if r.load(Ordering::Relaxed) && text.contains("bad") {
                                *resp.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
                            } else {
                                g.lock()
                                    .unwrap()
                                    .extend(text.split("log-").skip(1).filter_map(|rest| {
                                        rest.split('.').next()?.parse::<u64>().ok()
                                    }));
                            }
                            Ok::<_, Infallible>(resp)
                        }
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        (addr, refuses, got, task)
    }

    #[tokio::test]
    async fn one_batch_that_is_always_refused_does_not_hold_up_the_others() {
        for (concurrency, circuit_breaker_failures) in [(1, 1), (2, 5), (4, 0)] {
            let case = format!("{concurrency} at once, {circuit_breaker_failures} failures");
            let (addr, refuses, got, server) = spawn_picky_receiver().await;
            let router = DestinationRouter::spawn(&DestinationsConfig {
                enabled: true,
                destinations: vec![DestinationConfig {
                    name: "sink".to_owned(),
                    kind: DestinationKind::Webhook,
                    endpoint: format!("http://{addr}/logs"),
                    max_retries: 0,
                    concurrency,
                    queue_capacity: 4,
                    batch_max_rows: 1,
                    circuit_breaker_failures,
                    circuit_breaker_cooldown_ms: 100,
                    ..Default::default()
                }],
                routes: Vec::new(),
            })
            .unwrap();
            let metrics = router.dest_metrics("sink").unwrap();
            let send_all = async {
                for i in 0..60u64 {
                    let text = if i == 0 {
                        "bad log-0.".to_owned()
                    } else {
                        format!("log-{i}.")
                    };
                    let mut enc = OtlpLogBatchEncoder::new("svc");
                    enc.push_record(b"svc", 1, 9, b"INFO", text.as_bytes(), &[]);
                    let (batch, _) = enc.finish().unwrap();
                    router
                        .dispatch_backpressured(DestSignal::Logs, "svc", &batch)
                        .await;
                }
            };
            tokio::time::timeout(Duration::from_secs(20), send_all)
                .await
                .unwrap_or_else(|_| panic!("{case}: the sender is held up"));
            let arrived = || got.lock().unwrap().len();
            for _ in 0..500 {
                if arrived() == 59 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(arrived(), 59, "{case}");
            assert_eq!(metrics.dropped_events.load(Ordering::Relaxed), 0, "{case}");

            // It was kept, and arrives once the destination takes it.
            refuses.store(false, Ordering::Relaxed);
            for _ in 0..4000 {
                if arrived() == 60 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            router.shutdown().await;
            server.abort();
            let mut got = got.lock().unwrap().clone();
            got.sort_unstable();
            assert_eq!(got, (0..60).collect::<Vec<_>>(), "{case}");
            assert_eq!(metrics.dropped_events.load(Ordering::Relaxed), 0, "{case}");
        }
    }

    #[tokio::test]
    async fn failing_destination_without_wal_dlq_or_failover_counts_exact_dropped_events() {
        // No wal_mode, no dlq_uri, no failover_to, and it may drop -> must flag durability warning
        // helper and increment hallow_dest_dropped_events_total by exact record count (3 logs).
        let dest_cfg = DestinationConfig {
            name: "down_sink".to_owned(),
            kind: DestinationKind::Webhook,
            endpoint: "http://127.0.0.1:1/unreachable".to_owned(),
            max_retries: 0,
            timeout_ms: 250,
            on_backpressure: "drop".to_owned(),
            ..Default::default()
        };
        assert!(destination_lacks_durability_fallback(&dest_cfg));

        // Verify fallback detection across WAL / DLQ / failover combinations
        let mut with_wal = dest_cfg.clone();
        with_wal.wal_mode = "on_backpressure".to_owned();
        assert!(!destination_lacks_durability_fallback(&with_wal));

        let mut with_dlq = dest_cfg.clone();
        with_dlq.dlq_uri = "file:///var/lib/hallow/dlq".to_owned();
        assert!(!destination_lacks_durability_fallback(&with_dlq));

        let mut with_failover = dest_cfg.clone();
        with_failover.failover_to = "backup_sink".to_owned();
        assert!(!destination_lacks_durability_fallback(&with_failover));

        let cfg = DestinationsConfig {
            enabled: true,
            destinations: vec![dest_cfg],
            routes: Vec::new(),
        };
        let router = DestinationRouter::spawn(&cfg).unwrap();

        let mut enc = OtlpLogBatchEncoder::new("drop-test");
        for i in 0..3u64 {
            enc.push_record(
                b"checkout",
                1_700_000_000_000_000_000 + i,
                17,
                b"ERROR",
                b"upstream outage log",
                &[],
            );
        }
        let (batch_wire, count) = enc.finish().unwrap();
        assert_eq!(count, 3);
        assert_eq!(count_otlp_batch_events(DestSignal::Logs, &batch_wire), 3);
        assert_eq!(count_otlp_batch_events(DestSignal::Logs, &[]), 0);
        assert_eq!(
            count_otlp_batch_events(DestSignal::Traces, b"\x0a\x02t1"),
            1
        );
        assert_eq!(
            count_otlp_batch_events(DestSignal::Metrics, b"\x0a\x02m1"),
            1
        );

        router
            .dispatch_backpressured(DestSignal::Logs, "checkout", &batch_wire)
            .await;

        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if router.metrics().per_dest[0]
                .2
                .dropped_events
                .load(Ordering::Relaxed)
                >= 3
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        router.shutdown().await;

        let dropped = router.metrics().per_dest[0]
            .2
            .dropped_events
            .load(Ordering::Relaxed);
        assert_eq!(dropped, 3, "expected exact 3 dropped log events");
        let mut prom = String::new();
        router.metrics().render_prometheus(&mut prom);
        assert!(
            prom.contains(
                "hallow_dest_dropped_events_total{dest=\"down_sink\",kind=\"webhook\"} 3"
            ),
            "missing dropped_events Prometheus metric:\n{prom}"
        );
    }

    #[test]
    fn count_otlp_batch_events_counts_traces_and_metrics_precisely() {
        // Minimal valid ExportTraceServiceRequest with 2 spans
        let mut span = Vec::new();
        crate::wire::append_len_field(1, &[1u8; 16], &mut span);
        crate::wire::append_len_field(2, &[2u8; 8], &mut span);
        crate::wire::append_len_field(5, b"GET /pay", &mut span);
        let mut bad_span = Vec::new();
        crate::wire::append_len_field(5, b"no-ids", &mut bad_span);
        let mut scope_spans = Vec::new();
        crate::wire::append_len_field(2, &span, &mut scope_spans);
        crate::wire::append_len_field(2, &span, &mut scope_spans);
        crate::wire::append_len_field(2, &bad_span, &mut scope_spans);
        let mut res_spans = Vec::new();
        crate::wire::append_len_field(2, &scope_spans, &mut res_spans);
        let mut trace_req = Vec::new();
        crate::wire::append_len_field(1, &res_spans, &mut trace_req);
        assert_eq!(count_otlp_batch_events(DestSignal::Traces, &trace_req), 3);

        // ExportMetricsServiceRequest with one data point in each of the 5 OTLP metric types.
        let mut scope_metrics = Vec::new();
        for (name, field) in [
            (b"g".as_slice(), 5u32),
            (b"s".as_slice(), 7),
            (b"h".as_slice(), 9),
            (b"e".as_slice(), 10),
            (b"u".as_slice(), 11),
        ] {
            let mut container = Vec::new();
            crate::wire::append_len_field(1, b"", &mut container);
            let mut metric = Vec::new();
            crate::wire::append_len_field(1, name, &mut metric);
            crate::wire::append_len_field(field, &container, &mut metric);
            crate::wire::append_len_field(2, &metric, &mut scope_metrics);
        }
        let mut res_metrics = Vec::new();
        crate::wire::append_len_field(2, &scope_metrics, &mut res_metrics);
        let mut metrics_req = Vec::new();
        crate::wire::append_len_field(1, &res_metrics, &mut metrics_req);
        assert_eq!(
            count_otlp_batch_events(DestSignal::Metrics, &metrics_req),
            5
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn permanent_http_400_goes_to_dlq_without_blocking_wal_and_auth_401_403_stays_in_wal() {
        use http_body_util::BodyExt;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ok_hits = Arc::new(AtomicUsize::new(0));
        let bad_hits = Arc::new(AtomicUsize::new(0));
        let auth_mode = Arc::new(AtomicU8::new(0)); // 0=ok, 1=401, 2=403
        let ok_c = Arc::clone(&ok_hits);
        let bad_c = Arc::clone(&bad_hits);
        let auth_c = Arc::clone(&auth_mode);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let ok_i = Arc::clone(&ok_c);
                let bad_i = Arc::clone(&bad_c);
                let auth_i = Arc::clone(&auth_c);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let ok_r = Arc::clone(&ok_i);
                        let bad_r = Arc::clone(&bad_i);
                        let auth_r = Arc::clone(&auth_i);
                        async move {
                            let body = req
                                .into_body()
                                .collect()
                                .await
                                .map(http_body_util::Collected::to_bytes)
                                .unwrap_or_default();
                            match auth_r.load(Ordering::Relaxed) {
                                1 => {
                                    return Ok::<_, Infallible>(
                                        Response::builder()
                                            .status(StatusCode::UNAUTHORIZED)
                                            .body(Full::new(Bytes::from_static(
                                                b"{\"text\":\"Invalid token\",\"code\":4}",
                                            )))
                                            .unwrap(),
                                    );
                                }
                                2 => {
                                    return Ok(Response::builder()
                                        .status(StatusCode::FORBIDDEN)
                                        .body(Full::new(Bytes::from_static(
                                            b"{\"text\":\"Token disabled\",\"code\":4}",
                                        )))
                                        .unwrap());
                                }
                                _ => {}
                            }
                            if body.windows(10).any(|w| w == b"POISON_400") {
                                bad_r.fetch_add(1, Ordering::Relaxed);
                                Ok(Response::builder()
                                    .status(StatusCode::BAD_REQUEST)
                                    .body(Full::new(Bytes::from_static(
                                        b"{\"text\":\"Invalid data format\",\"code\":6}",
                                    )))
                                    .unwrap())
                            } else {
                                ok_r.fetch_add(1, Ordering::Relaxed);
                                Ok(Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from_static(
                                        b"{\"text\":\"Success\",\"code\":0}",
                                    )))
                                    .unwrap())
                            }
                        }
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let dir = std::env::temp_dir().join(format!(
            "hallow-task7e-400-401-{}",
            crate::sources::unix_now_ns()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let wal_dir = dir.join("wal");
        let dlq_dir = dir.join("dlq");
        std::fs::create_dir_all(&dlq_dir).unwrap();

        let cfg = DestinationsConfig {
            enabled: true,
            destinations: vec![DestinationConfig {
                name: "splunk_err_class".to_owned(),
                kind: DestinationKind::SplunkHec,
                endpoint: format!("http://{addr}"),
                token: "test-tok".to_owned(),
                wal_mode: "always".to_owned(),
                wal_dir: wal_dir.display().to_string(),
                dlq_uri: format!("file://{}", dlq_dir.display()),
                max_retries: 0,
                batch_max_rows: 1,
                circuit_breaker_failures: 2,
                circuit_breaker_cooldown_ms: 150,
                concurrency: 1,
                ..Default::default()
            }],
            routes: Vec::new(),
        };
        let router = DestinationRouter::spawn(&cfg).unwrap();

        let make_batch = |msg: &[u8]| {
            let mut enc = OtlpLogBatchEncoder::new("t7e");
            enc.push_record(b"svc", 1_700_000_000_000_000_000, 9, b"INFO", msg, &[]);
            enc.finish().unwrap().0
        };

        // Part 1: Poison HTTP 400 followed by 3 healthy batches must NOT block the WAL.
        router
            .dispatch_backpressured(DestSignal::Logs, "svc", &make_batch(b"POISON_400 bad json"))
            .await;
        for i in 1..=3 {
            let msg = format!("HEALTHY_EVENT_{i}");
            router
                .dispatch_backpressured(DestSignal::Logs, "svc", &make_batch(msg.as_bytes()))
                .await;
        }

        let m = router.dest_metrics("splunk_err_class").unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if ok_hits.load(Ordering::Relaxed) == 3
                && m.dlq_written.load(Ordering::Relaxed) == 1
                && m.disk_buffer_bytes.load(Ordering::Relaxed) == 0
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            bad_hits.load(Ordering::Relaxed),
            1,
            "400 must not be retried"
        );
        assert_eq!(
            ok_hits.load(Ordering::Relaxed),
            3,
            "all 3 healthy batches must drain past 400"
        );
        assert_eq!(
            m.dlq_written.load(Ordering::Relaxed),
            1,
            "400 batch must go to DLQ"
        );
        assert_eq!(m.permanent_errors.load(Ordering::Relaxed), 1);
        assert_eq!(
            m.disk_buffer_bytes.load(Ordering::Relaxed),
            0,
            "WAL must empty cleanly"
        );

        // Part 2: HTTP 401 and 403 must stay in WAL (NOT DLQ'd or dropped) and increment auth_errors.
        auth_mode.store(1, Ordering::Relaxed);
        router
            .dispatch_backpressured(DestSignal::Logs, "svc", &make_batch(b"AUTH_401_EVENT"))
            .await;
        let deadline2 = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline2 {
            if m.auth_errors.load(Ordering::Relaxed) >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(m.auth_errors.load(Ordering::Relaxed) >= 1);
        assert_eq!(
            m.dlq_written.load(Ordering::Relaxed),
            1,
            "401 must NOT be sent to DLQ"
        );
        assert_eq!(
            m.dropped_events.load(Ordering::Relaxed),
            0,
            "401 must NOT be dropped"
        );
        assert!(
            m.disk_buffer_bytes.load(Ordering::Relaxed) > 0,
            "401 must stay in WAL"
        );

        // Switch to 403 Forbidden and verify it also stays in WAL and increments auth_errors.
        let prev_auth = m.auth_errors.load(Ordering::Relaxed);
        auth_mode.store(2, Ordering::Relaxed);
        let deadline3 = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline3 {
            if m.auth_errors.load(Ordering::Relaxed) > prev_auth {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(m.auth_errors.load(Ordering::Relaxed) > prev_auth);
        assert_eq!(m.dlq_written.load(Ordering::Relaxed), 1);
        assert!(m.disk_buffer_bytes.load(Ordering::Relaxed) > 0);

        // Restore valid auth (200 OK): previously 401/403 batch MUST deliver from WAL!
        auth_mode.store(0, Ordering::Relaxed);
        let deadline4 = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline4 {
            if ok_hits.load(Ordering::Relaxed) == 4
                && m.disk_buffer_bytes.load(Ordering::Relaxed) == 0
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(ok_hits.load(Ordering::Relaxed), 4);
        assert_eq!(m.disk_buffer_bytes.load(Ordering::Relaxed), 0);

        let mut prom = String::new();
        router.metrics().render_prometheus(&mut prom);
        assert!(prom.contains(
            "hallow_dest_permanent_errors_total{dest=\"splunk_err_class\",kind=\"splunk_hec\"} 1"
        ));
        assert!(prom.contains(
            "hallow_dest_auth_errors_total{dest=\"splunk_err_class\",kind=\"splunk_hec\"} "
        ));

        router.shutdown().await;
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn splunk_wal_unacked_batch_survives_restart_and_resumes_at_checkpoint_without_resending_acked_frames()
     {
        use http_body_util::BodyExt;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let fail_b2_ack = Arc::new(AtomicBool::new(true));
        let received_events = Arc::new(Mutex::new(Vec::<String>::new()));
        let next_ack_id = Arc::new(AtomicU64::new(1));
        let ack_map = Arc::new(Mutex::new(HashMap::<u64, bool>::new()));

        let fb_c = Arc::clone(&fail_b2_ack);
        let re_c = Arc::clone(&received_events);
        let na_c = Arc::clone(&next_ack_id);
        let am_c = Arc::clone(&ack_map);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let fb_i = Arc::clone(&fb_c);
                let re_i = Arc::clone(&re_c);
                let na_i = Arc::clone(&na_c);
                let am_i = Arc::clone(&am_c);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let fb_r = Arc::clone(&fb_i);
                        let re_r = Arc::clone(&re_i);
                        let na_r = Arc::clone(&na_i);
                        let am_r = Arc::clone(&am_i);
                        async move {
                            let path = req.uri().path().to_owned();
                            let body = req
                                .into_body()
                                .collect()
                                .await
                                .map(http_body_util::Collected::to_bytes)
                                .unwrap_or_default();
                            let body_s = String::from_utf8_lossy(&body).into_owned();
                            if path == "/services/collector/event" {
                                re_r.lock().unwrap().push(body_s.clone());
                                let aid = na_r.fetch_add(1, Ordering::Relaxed);
                                let should_ack =
                                    !(body_s.contains("BATCH_2") && fb_r.load(Ordering::Relaxed));
                                am_r.lock().unwrap().insert(aid, should_ack);
                                let resp =
                                    format!("{{\"text\":\"Success\",\"code\":0,\"ackId\":{aid}}}");
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .body(Full::new(Bytes::from(resp)))
                                        .unwrap(),
                                )
                            } else if path == "/services/collector/ack" {
                                // Parse single ack id inside {"acks":[N]}
                                let digits: String =
                                    body_s.chars().filter(char::is_ascii_digit).collect();
                                let aid = digits.parse::<u64>().unwrap_or(0);
                                let acked =
                                    am_r.lock().unwrap().get(&aid).copied().unwrap_or(false);
                                let resp = format!("{{\"acks\":{{\"{aid}\":{acked}}}}}");
                                Ok(Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from(resp)))
                                    .unwrap())
                            } else {
                                Ok(Response::builder()
                                    .status(StatusCode::NOT_FOUND)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap())
                            }
                        }
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let dir = std::env::temp_dir().join(format!(
            "hallow-task7-wal-ack-ckpt-{}",
            crate::sources::unix_now_ns()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let wal_dir = dir.join("wal");

        let dest_cfg = DestinationConfig {
            name: "splunk_durable".to_owned(),
            kind: DestinationKind::SplunkHec,
            endpoint: format!("http://{addr}"),
            token: "tok".to_owned(),
            wal_mode: "always".to_owned(),
            wal_dir: wal_dir.display().to_string(),
            wal_sync_mode: "fsync".to_owned(),
            splunk_hec_ack_enabled: true,
            splunk_hec_ack_timeout_ms: 80,
            splunk_hec_ack_poll_interval_ms: 20,
            max_retries: 0,
            batch_max_rows: 1,
            circuit_breaker_failures: 1,
            circuit_breaker_cooldown_ms: 10_000,
            concurrency: 1,
            ..Default::default()
        };

        // Run 1: enqueue 4 batches [BATCH_0, BATCH_1, BATCH_2, BATCH_3] into one WAL segment.
        // BATCH_0 and BATCH_1 get acked; BATCH_2 times out on ack -> circuit opens, router stops.
        {
            let cfg = DestinationsConfig {
                enabled: true,
                destinations: vec![dest_cfg.clone()],
                routes: Vec::new(),
            };
            let router = DestinationRouter::spawn(&cfg).unwrap();
            for i in 0..4 {
                let mut enc = OtlpLogBatchEncoder::new("ckpt");
                let msg = format!("BATCH_{i}");
                enc.push_record(
                    b"payments",
                    1_700_000_000_000_000_000,
                    9,
                    b"INFO",
                    msg.as_bytes(),
                    &[],
                );
                let (wire, _) = enc.finish().unwrap();
                router
                    .dispatch_backpressured(DestSignal::Logs, "payments", &wire)
                    .await;
            }
            let m = router.dest_metrics("splunk_durable").unwrap();
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                if m.splunk_ack_timeouts.load(Ordering::Relaxed) >= 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert_eq!(m.splunk_ack_timeouts.load(Ordering::Relaxed), 1);
            assert!(m.disk_buffer_bytes.load(Ordering::Relaxed) > 0);
            router.shutdown().await;
        }

        // Run 2 (simulated restart after crash): Splunk now acks everything true.
        // Must resume directly at BATCH_2 (NEVER resending BATCH_0 or BATCH_1) with identical hallow_event_id!
        fail_b2_ack.store(false, Ordering::Relaxed);
        {
            let mut cfg2_dest = dest_cfg;
            cfg2_dest.circuit_breaker_cooldown_ms = 100;
            let cfg2 = DestinationsConfig {
                enabled: true,
                destinations: vec![cfg2_dest],
                routes: Vec::new(),
            };
            let router2 = DestinationRouter::spawn(&cfg2).unwrap();
            let m2 = router2.dest_metrics("splunk_durable").unwrap();
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline {
                if m2.disk_buffer_bytes.load(Ordering::Relaxed) == 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert_eq!(m2.disk_buffer_bytes.load(Ordering::Relaxed), 0);
            router2.shutdown().await;
        }

        let got = received_events.lock().unwrap().clone();
        let b0: Vec<&String> = got.iter().filter(|s| s.contains("BATCH_0")).collect();
        let b1: Vec<&String> = got.iter().filter(|s| s.contains("BATCH_1")).collect();
        let b2: Vec<&String> = got.iter().filter(|s| s.contains("BATCH_2")).collect();
        let b3: Vec<&String> = got.iter().filter(|s| s.contains("BATCH_3")).collect();
        assert_eq!(
            b0.len(),
            1,
            "BATCH_0 must NOT be resent after segment progress checkpoint"
        );
        assert_eq!(
            b1.len(),
            1,
            "BATCH_1 must NOT be resent after segment progress checkpoint"
        );
        assert_eq!(b2.len(), 2, "unacked BATCH_2 must be resent after restart");
        assert_eq!(
            b2[0], b2[1],
            "replayed BATCH_2 must preserve the exact same hallow_event_id across restart"
        );
        assert_eq!(
            b3.len(),
            1,
            "BATCH_3 must be delivered once after BATCH_2 recovers"
        );

        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn wal_on_no_dlq_handles_404_in_wal_and_quarantines_400_and_413_on_live_and_wal_replay() {
        use crate::config::ByteSize;
        use http_body_util::BodyExt;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let table_missing = Arc::new(AtomicBool::new(false));
        let ok_bodies = Arc::new(Mutex::new(Vec::<String>::new()));
        let tm_c = Arc::clone(&table_missing);
        let ok_c = Arc::clone(&ok_bodies);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let tm_i = Arc::clone(&tm_c);
                let ok_i = Arc::clone(&ok_c);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let tm_r = Arc::clone(&tm_i);
                        let ok_r = Arc::clone(&ok_i);
                        async move {
                            let body = req
                                .into_body()
                                .collect()
                                .await
                                .map(http_body_util::Collected::to_bytes)
                                .unwrap_or_default();
                            let s = String::from_utf8_lossy(&body).into_owned();
                            if s.contains("FORCE_400") {
                                return Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::BAD_REQUEST)
                                        .body(Full::new(Bytes::from_static(b"bad request")))
                                        .unwrap(),
                                );
                            }
                            if s.contains("FORCE_413") {
                                return Ok(Response::builder()
                                    .status(StatusCode::PAYLOAD_TOO_LARGE)
                                    .body(Full::new(Bytes::from_static(b"payload too large")))
                                    .unwrap());
                            }
                            if tm_r.load(Ordering::Relaxed) {
                                return Ok(Response::builder()
                                    .status(StatusCode::NOT_FOUND)
                                    .body(Full::new(Bytes::from_static(b"table not found")))
                                    .unwrap());
                            }
                            ok_r.lock().unwrap().push(s);
                            Ok(Response::new(Full::new(Bytes::new())))
                        }
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let make_batch = |msg: &[u8]| {
            let mut enc = OtlpLogBatchEncoder::new("item1");
            enc.push_record(b"svc", 1_700_000_000_000_000_000, 9, b"INFO", msg, &[]);
            enc.finish().unwrap().0
        };

        // Run BOTH modes with WAL ON and NO DLQ:
        //   - "on_backpressure" exercises the LIVE path first (400/413/404 directly on live send)
        //   - "always" exercises the WAL REPLAY path (all batches spill to WAL first, then replay)
        for (tag, wal_mode) in [("live", "on_backpressure"), ("wal_replay", "always")] {
            ok_bodies.lock().unwrap().clear();
            table_missing.store(false, Ordering::Relaxed);

            let dir = std::env::temp_dir().join(format!(
                "hallow-item1-{tag}-{}",
                crate::sources::unix_now_ns()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            let wal_dir = dir.join("wal");

            let cfg = DestinationsConfig {
                enabled: true,
                destinations: vec![DestinationConfig {
                    name: format!("ch_{tag}"),
                    kind: DestinationKind::Clickhouse,
                    endpoint: format!("http://{addr}"),
                    wal_mode: wal_mode.to_owned(),
                    wal_dir: wal_dir.display().to_string(),
                    dlq_uri: String::new(), // explicitly NO DLQ!
                    quarantine_max_bytes: ByteSize::bytes(64 * 1024),
                    max_retries: 0,
                    circuit_breaker_failures: 1,
                    circuit_breaker_cooldown_ms: 100,
                    concurrency: 1,
                    ..Default::default()
                }],
                routes: Vec::new(),
            };
            let router = DestinationRouter::spawn(&cfg).unwrap();
            let m = router.dest_metrics(&format!("ch_{tag}")).unwrap();

            // 1) 400 and 413 with NO DLQ -> quarantined on disk (NOT dropped!), queue unblocked!
            router
                .dispatch_backpressured(DestSignal::Logs, "svc", &make_batch(b"FORCE_400 bad"))
                .await;
            router
                .dispatch_backpressured(DestSignal::Logs, "svc", &make_batch(b"FORCE_413 huge"))
                .await;
            router
                .dispatch_backpressured(DestSignal::Logs, "svc", &make_batch(b"HEALTHY_AFTER_4XX"))
                .await;

            let d1 = Instant::now() + Duration::from_secs(3);
            while Instant::now() < d1 {
                if m.quarantined_batches.load(Ordering::Relaxed) == 2
                    && ok_bodies
                        .lock()
                        .unwrap()
                        .iter()
                        .any(|b| b.contains("HEALTHY_AFTER_4XX"))
                    && m.disk_buffer_bytes.load(Ordering::Relaxed) == 0
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert_eq!(
                m.quarantined_batches.load(Ordering::Relaxed),
                2,
                "{tag}: 400+413 quarantined"
            );
            assert_eq!(
                m.quarantined_events.load(Ordering::Relaxed),
                2,
                "{tag}: 2 events quarantined"
            );
            assert_eq!(
                m.dropped_events.load(Ordering::Relaxed),
                0,
                "{tag}: 0 events silently dropped"
            );
            assert!(
                m.quarantine_bytes.load(Ordering::Relaxed) > 0,
                "{tag}: quarantine_bytes > 0"
            );
            let q_dir = wal_dir.join("quarantine");
            let q_files: Vec<_> = std::fs::read_dir(&q_dir)
                .unwrap()
                .filter_map(Result::ok)
                .collect();
            assert_eq!(
                q_files.len(),
                2,
                "{tag}: expected 2 quarantine files on disk"
            );
            assert!(
                ok_bodies
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|b| b.contains("HEALTHY_AFTER_4XX")),
                "{tag}: healthy batch behind 400/413 must not be blocked"
            );

            // 2) HTTP 404 (missing table/database) -> kept in WAL, retried, alerted, NOT dropped/quarantined!
            table_missing.store(true, Ordering::Relaxed);
            router
                .dispatch_backpressured(DestSignal::Logs, "svc", &make_batch(b"EVENT_DURING_404"))
                .await;
            let d2 = Instant::now() + Duration::from_secs(3);
            while Instant::now() < d2 {
                if m.not_found_errors.load(Ordering::Relaxed) >= 1
                    && m.disk_buffer_bytes.load(Ordering::Relaxed) > 0
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(
                m.not_found_errors.load(Ordering::Relaxed) >= 1,
                "{tag}: 404 metric incremented"
            );
            assert!(
                m.disk_buffer_bytes.load(Ordering::Relaxed) > 0,
                "{tag}: 404 batch retained in WAL"
            );
            assert_eq!(
                m.quarantined_batches.load(Ordering::Relaxed),
                2,
                "{tag}: 404 must NOT quarantine"
            );
            assert_eq!(
                m.dropped_events.load(Ordering::Relaxed),
                0,
                "{tag}: 404 must NOT drop"
            );

            // Table created -> 404 clears -> WAL replays EVENT_DURING_404 cleanly!
            table_missing.store(false, Ordering::Relaxed);
            let d3 = Instant::now() + Duration::from_secs(3);
            while Instant::now() < d3 {
                if m.disk_buffer_bytes.load(Ordering::Relaxed) == 0
                    && ok_bodies
                        .lock()
                        .unwrap()
                        .iter()
                        .any(|b| b.contains("EVENT_DURING_404"))
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert_eq!(
                m.disk_buffer_bytes.load(Ordering::Relaxed),
                0,
                "{tag}: WAL drained after 404 fixed"
            );
            assert!(
                ok_bodies
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|b| b.contains("EVENT_DURING_404")),
                "{tag}: 404 event delivered once table exists"
            );

            // 3) Bounded quarantine enforces max_bytes ceiling via oldest-file eviction.
            let big_413 = {
                let mut enc = OtlpLogBatchEncoder::new("evict");
                let mut payload = b"FORCE_413 ".to_vec();
                payload.extend(std::iter::repeat_n(b'Q', 20 * 1024));
                enc.push_record(b"svc", 1_700_000_000_000_000_000, 9, b"INFO", &payload, &[]);
                enc.finish().unwrap().0
            };
            for _ in 0..4 {
                router
                    .dispatch_backpressured(DestSignal::Logs, "svc", &big_413)
                    .await;
            }
            let d4 = Instant::now() + Duration::from_secs(3);
            while Instant::now() < d4 {
                if m.quarantined_batches.load(Ordering::Relaxed) >= 6 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert_eq!(m.quarantined_batches.load(Ordering::Relaxed), 6);
            assert!(m.quarantine_bytes.load(Ordering::Relaxed) <= 64 * 1024);
            assert!(m.quarantine_evicted.load(Ordering::Relaxed) >= 1);

            let mut prom = String::new();
            router.metrics().render_prometheus(&mut prom);
            assert!(prom.contains("hallow_dest_not_found_errors_total"));
            assert!(prom.contains("hallow_dest_quarantined_batches_total"));
            assert!(prom.contains("hallow_dest_quarantined_events_total"));
            assert!(prom.contains("hallow_dest_quarantine_bytes"));

            router.shutdown().await;
            let _ = std::fs::remove_dir_all(&dir);
        }

        srv.abort();
    }

    #[tokio::test]
    async fn splunk_hec_200_without_ack_id_is_not_resent_or_replayed_and_logs_config_error() {
        use http_body_util::BodyExt;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let post_count = Arc::new(AtomicUsize::new(0));
        let pc_c = Arc::clone(&post_count);

        // Mock HEC server returning HTTP 200 {"text":"Success","code":0} WITHOUT ackId.
        let srv = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let pc_i = Arc::clone(&pc_c);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let pc_r = Arc::clone(&pc_i);
                        async move {
                            let _ = req.into_body().collect().await;
                            pc_r.fetch_add(1, Ordering::Relaxed);
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from_static(
                                        b"{\"text\":\"Success\",\"code\":0}",
                                    )))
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

        let dir = std::env::temp_dir().join(format!(
            "hallow-item2-no-ackid-{}",
            crate::sources::unix_now_ns()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let cfg = DestinationsConfig {
            enabled: true,
            destinations: vec![DestinationConfig {
                name: "splunk_no_ackid".to_owned(),
                kind: DestinationKind::SplunkHec,
                endpoint: format!("http://{addr}"),
                token: "tok".to_owned(),
                wal_mode: "always".to_owned(),
                wal_dir: dir.join("wal").display().to_string(),
                splunk_hec_ack_enabled: true,
                splunk_hec_ack_timeout_ms: 100,
                max_retries: 3,
                concurrency: 1,
                ..Default::default()
            }],
            routes: Vec::new(),
        };
        let router = DestinationRouter::spawn(&cfg).unwrap();
        let m = router.dest_metrics("splunk_no_ackid").unwrap();

        let mut enc = OtlpLogBatchEncoder::new("item2");
        enc.push_record(
            b"payments",
            1_700_000_000_000_000_000,
            9,
            b"INFO",
            b"accepted without ackId",
            &[],
        );
        let (wire, _) = enc.finish().unwrap();
        router
            .dispatch_backpressured(DestSignal::Logs, "payments", &wire)
            .await;

        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if m.splunk_ack_config_errors.load(Ordering::Relaxed) >= 1
                && m.disk_buffer_bytes.load(Ordering::Relaxed) == 0
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // Confirm WAL never replays or creates duplicates.
        tokio::time::sleep(Duration::from_millis(400)).await;

        assert_eq!(post_count.load(Ordering::Relaxed), 1);
        assert_eq!(m.splunk_ack_config_errors.load(Ordering::Relaxed), 1);
        assert_eq!(m.disk_buffer_bytes.load(Ordering::Relaxed), 0);
        assert_eq!(m.events_sent.load(Ordering::Relaxed), 1);
        assert_eq!(m.retries.load(Ordering::Relaxed), 0);

        let mut prom = String::new();
        router.metrics().render_prometheus(&mut prom);
        assert!(prom.contains(
            "hallow_dest_splunk_ack_config_errors_total{dest=\"splunk_no_ackid\",kind=\"splunk_hec\"} 1"
        ));

        router.shutdown().await;
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn batching_row_byte_time_triggers_and_post_routing_slow_dest_isolation() {
        use http_body_util::BodyExt;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen_reqs = Arc::new(Mutex::new(Vec::<(String, usize, usize)>::new()));
        let sr_c = Arc::clone(&seen_reqs);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let sr_i = Arc::clone(&sr_c);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let sr_r = Arc::clone(&sr_i);
                        async move {
                            let path = req.uri().path().to_owned();
                            let body = req
                                .into_body()
                                .collect()
                                .await
                                .map(http_body_util::Collected::to_bytes)
                                .unwrap_or_default();
                            if path.starts_with("/slow") {
                                tokio::time::sleep(Duration::from_millis(350)).await;
                            }
                            let lines = body
                                .split(|&b| b == b'\n')
                                .filter(|s| !s.is_empty())
                                .count();
                            sr_r.lock().unwrap().push((path, lines, body.len()));
                            Ok::<_, Infallible>(Response::new(Full::new(Bytes::new())))
                        }
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let make_log = |msg: &[u8]| {
            let mut enc = OtlpLogBatchEncoder::new("batch-trig");
            enc.push_record(b"svc", 1_700_000_000_000_000_000, 9, b"INFO", msg, &[]);
            enc.finish().unwrap().0
        };

        let cfg = DestinationsConfig {
            enabled: true,
            destinations: vec![
                DestinationConfig {
                    name: "fast_rows".to_owned(),
                    kind: DestinationKind::Clickhouse,
                    endpoint: format!("http://{addr}/fast?query=INSERT+INTO+t+FORMAT+JSONEachRow"),
                    batch_max_rows: 5,
                    batch_max_bytes: 10 * 1024 * 1024,
                    batch_max_wait_ms: 60_000,
                    concurrency: 1,
                    ..Default::default()
                },
                DestinationConfig {
                    name: "slow_sibling".to_owned(),
                    kind: DestinationKind::Clickhouse,
                    endpoint: format!("http://{addr}/slow?query=INSERT+INTO+t+FORMAT+JSONEachRow"),
                    batch_max_rows: 5,
                    batch_max_bytes: 10 * 1024 * 1024,
                    batch_max_wait_ms: 60_000,
                    concurrency: 1,
                    ..Default::default()
                },
                DestinationConfig {
                    name: "byte_trig".to_owned(),
                    kind: DestinationKind::Clickhouse,
                    endpoint: format!("http://{addr}/bytes?query=INSERT+INTO+t+FORMAT+JSONEachRow"),
                    batch_max_rows: 10_000,
                    batch_max_bytes: 1_500,
                    batch_max_wait_ms: 60_000,
                    concurrency: 1,
                    ..Default::default()
                },
                DestinationConfig {
                    name: "time_trig".to_owned(),
                    kind: DestinationKind::Clickhouse,
                    endpoint: format!("http://{addr}/time?query=INSERT+INTO+t+FORMAT+JSONEachRow"),
                    batch_max_rows: 10_000,
                    batch_max_bytes: 10 * 1024 * 1024,
                    batch_max_wait_ms: 80,
                    concurrency: 1,
                    ..Default::default()
                },
            ],
            routes: vec![
                DestinationRouteConfig {
                    name: "r_row".to_owned(),
                    match_signal: "logs".to_owned(),
                    match_service: "row_svc".to_owned(),
                    targets: vec!["fast_rows".to_owned(), "slow_sibling".to_owned()],
                    pool_mode: "fanout".to_owned(),
                    final_route: true,
                    ..Default::default()
                },
                DestinationRouteConfig {
                    name: "r_byte".to_owned(),
                    match_signal: "logs".to_owned(),
                    match_service: "byte_svc".to_owned(),
                    targets: vec!["byte_trig".to_owned()],
                    pool_mode: "fanout".to_owned(),
                    final_route: true,
                    ..Default::default()
                },
                DestinationRouteConfig {
                    name: "r_time".to_owned(),
                    match_signal: "logs".to_owned(),
                    match_service: "time_svc".to_owned(),
                    targets: vec!["time_trig".to_owned()],
                    pool_mode: "fanout".to_owned(),
                    final_route: true,
                    ..Default::default()
                },
            ],
        };
        let router = DestinationRouter::spawn(&cfg).unwrap();

        let t_row = Instant::now();
        for i in 0..10 {
            let msg = format!("row-{i}");
            router
                .dispatch_backpressured(DestSignal::Logs, "row_svc", &make_log(msg.as_bytes()))
                .await;
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            let fast_cnt = seen_reqs
                .lock()
                .unwrap()
                .iter()
                .filter(|(p, _, _)| p == "/fast")
                .count();
            if fast_cnt == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            t_row.elapsed() < Duration::from_millis(300),
            "fast_rows must not be stalled by slow_sibling (took {:?})",
            t_row.elapsed()
        );
        {
            let fast: Vec<usize> = seen_reqs
                .lock()
                .unwrap()
                .iter()
                .filter(|(p, _, _)| p == "/fast")
                .map(|(_, rows, _)| *rows)
                .collect();
            assert_eq!(fast, vec![5, 5]);
        }

        let big_msg = vec![b'B'; 600];
        let big_batch = make_log(&big_msg);
        for _ in 0..3 {
            router
                .dispatch_backpressured(DestSignal::Logs, "byte_svc", &big_batch)
                .await;
        }
        let deadline_b = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline_b {
            let cnt = seen_reqs
                .lock()
                .unwrap()
                .iter()
                .filter(|(p, _, _)| p == "/bytes")
                .count();
            if cnt >= 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let byte_rows: Vec<usize> = seen_reqs
            .lock()
            .unwrap()
            .iter()
            .filter(|(p, _, _)| p == "/bytes")
            .map(|(_, rows, _)| *rows)
            .collect();
        assert_eq!(byte_rows, vec![2]);

        let t_wait = Instant::now();
        router
            .dispatch_backpressured(DestSignal::Logs, "time_svc", &make_log(b"t1"))
            .await;
        router
            .dispatch_backpressured(DestSignal::Logs, "time_svc", &make_log(b"t2"))
            .await;
        let deadline_t = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline_t {
            let cnt = seen_reqs
                .lock()
                .unwrap()
                .iter()
                .filter(|(p, _, _)| p == "/time")
                .count();
            if cnt == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(t_wait.elapsed() >= Duration::from_millis(60));
        let time_rows: Vec<usize> = seen_reqs
            .lock()
            .unwrap()
            .iter()
            .filter(|(p, _, _)| p == "/time")
            .map(|(_, rows, _)| *rows)
            .collect();
        assert_eq!(time_rows, vec![2]);

        router.shutdown().await;
        srv.abort();
    }

    #[tokio::test]
    async fn batching_open_batch_counts_against_max_queue_bytes_and_flushes_on_shutdown() {
        use http_body_util::BodyExt;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let delivered_bytes = Arc::new(AtomicUsize::new(0));
        let delivered_reqs = Arc::new(AtomicUsize::new(0));
        let db_c = Arc::clone(&delivered_bytes);
        let req_cnt_c = Arc::clone(&delivered_reqs);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let db_i = Arc::clone(&db_c);
                let req_cnt_i = Arc::clone(&req_cnt_c);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let db_r = Arc::clone(&db_i);
                        let req_cnt_r = Arc::clone(&req_cnt_i);
                        async move {
                            let body = req
                                .into_body()
                                .collect()
                                .await
                                .map(http_body_util::Collected::to_bytes)
                                .unwrap_or_default();
                            db_r.fetch_add(body.len(), Ordering::Relaxed);
                            req_cnt_r.fetch_add(1, Ordering::Relaxed);
                            Ok::<_, Infallible>(Response::new(Full::new(Bytes::new())))
                        }
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let cfg = DestinationsConfig {
            enabled: true,
            destinations: vec![DestinationConfig {
                name: "mem_cap_dest".to_owned(),
                kind: DestinationKind::Clickhouse,
                endpoint: format!("http://{addr}"),
                max_queue_bytes: 64 * 1024,
                batch_max_rows: 10_000,
                batch_max_bytes: 64 * 1024,
                batch_max_wait_ms: 60_000,
                on_backpressure: "drop".to_owned(),
                concurrency: 1,
                ..Default::default()
            }],
            routes: Vec::new(),
        };
        let router = DestinationRouter::spawn(&cfg).unwrap();
        let m = router.dest_metrics("mem_cap_dest").unwrap();

        let make_sized = |sz: usize| {
            let mut enc = OtlpLogBatchEncoder::new("memcap");
            let msg = vec![b'M'; sz];
            enc.push_record(b"svc", 1_700_000_000_000_000_000, 9, b"INFO", &msg, &[]);
            enc.finish().unwrap().0
        };

        // (an open batch takes at most half of the queue)
        let first = make_sized(20 * 1024);
        let second = make_sized(50 * 1024);
        router.dispatch(DestSignal::Logs, "svc", &first);

        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if m.open_batch_bytes.load(Ordering::Relaxed) >= 20 * 1024 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(m.open_batch_bytes.load(Ordering::Relaxed) >= 20 * 1024);
        assert_eq!(delivered_reqs.load(Ordering::Relaxed), 0);

        router.dispatch(DestSignal::Logs, "svc", &second);
        assert_eq!(
            m.backpressure_drops.load(Ordering::Relaxed),
            1,
            "open batch memory must count strictly against max_queue_bytes"
        );

        let shutdown_t0 = Instant::now();
        router.shutdown().await;
        assert!(shutdown_t0.elapsed() < Duration::from_secs(2));
        assert_eq!(delivered_reqs.load(Ordering::Relaxed), 1);
        assert!(delivered_bytes.load(Ordering::Relaxed) >= 20 * 1024);
        assert_eq!(m.open_batch_bytes.load(Ordering::Relaxed), 0);

        srv.abort();
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn batching_failed_combined_request_retries_identical_bytes_and_wal_crash_recovers_combined_batch()
     {
        use http_body_util::BodyExt;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let fail_count = Arc::new(AtomicUsize::new(1));
        let bodies = Arc::new(Mutex::new(Vec::<Bytes>::new()));
        let fc_c = Arc::clone(&fail_count);
        let bd_c = Arc::clone(&bodies);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let fc_i = Arc::clone(&fc_c);
                let bd_i = Arc::clone(&bd_c);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let fc_r = Arc::clone(&fc_i);
                        let bd_r = Arc::clone(&bd_i);
                        async move {
                            let body = req
                                .into_body()
                                .collect()
                                .await
                                .map(http_body_util::Collected::to_bytes)
                                .unwrap_or_default();
                            bd_r.lock().unwrap().push(body);
                            let rem = fc_r.load(Ordering::Relaxed);
                            if rem > 0
                                && fc_r
                                    .compare_exchange(
                                        rem,
                                        rem - 1,
                                        Ordering::AcqRel,
                                        Ordering::Relaxed,
                                    )
                                    .is_ok()
                            {
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::SERVICE_UNAVAILABLE)
                                        .body(Full::new(Bytes::new()))
                                        .unwrap(),
                                )
                            } else {
                                Ok(Response::new(Full::new(Bytes::new())))
                            }
                        }
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let make_log = |msg: &[u8]| {
            let mut enc = OtlpLogBatchEncoder::new("ch-dedup");
            enc.push_record(b"orders", 1_700_000_000_000_000_000, 9, b"INFO", msg, &[]);
            enc.finish().unwrap().0
        };

        let cfg = DestinationsConfig {
            enabled: true,
            destinations: vec![DestinationConfig {
                name: "ch_dedup".to_owned(),
                kind: DestinationKind::Clickhouse,
                endpoint: format!("http://{addr}"),
                format: "row_binary".to_owned(),
                batch_max_rows: 4,
                batch_max_wait_ms: 5_000,
                max_retries: 2,
                concurrency: 1,
                ..Default::default()
            }],
            routes: Vec::new(),
        };
        let router = DestinationRouter::spawn(&cfg).unwrap();
        for i in 0..4 {
            router
                .dispatch_backpressured(
                    DestSignal::Logs,
                    "orders",
                    &make_log(format!("order-{i}").as_bytes()),
                )
                .await;
        }
        let m = router.dest_metrics("ch_dedup").unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if m.batches_sent.load(Ordering::Relaxed) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(m.batches_sent.load(Ordering::Relaxed), 1);
        assert_eq!(m.events_sent.load(Ordering::Relaxed), 4);
        assert_eq!(m.retries.load(Ordering::Relaxed), 1);
        {
            let captured = bodies.lock().unwrap();
            assert_eq!(captured.len(), 2);
            assert_eq!(
                captured[0], captured[1],
                "retry must resend byte-for-byte identical combined RowBinary payload"
            );
            let decoded = crate::stateful::decode_clickhouse_row_binary(&captured[1]).unwrap();
            assert_eq!(decoded.len(), 4);
        }
        router.shutdown().await;

        bodies.lock().unwrap().clear();
        fail_count.store(10, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hallow-task6-wal-batch-crash-{}",
            crate::sources::unix_now_ns()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let wal_dir = dir.join("wal");

        let wal_dest = DestinationConfig {
            name: "ch_wal_batch".to_owned(),
            kind: DestinationKind::Clickhouse,
            endpoint: format!("http://{addr}"),
            format: "row_binary".to_owned(),
            wal_mode: "always".to_owned(),
            wal_dir: wal_dir.display().to_string(),
            wal_sync_mode: "fsync".to_owned(),
            batch_max_rows: 4,
            batch_max_wait_ms: 5_000,
            max_retries: 0,
            circuit_breaker_failures: 1,
            circuit_breaker_cooldown_ms: 10_000,
            concurrency: 1,
            ..Default::default()
        };
        {
            let r1 = DestinationRouter::spawn(&DestinationsConfig {
                enabled: true,
                destinations: vec![wal_dest.clone()],
                routes: Vec::new(),
            })
            .unwrap();
            for i in 0..4 {
                r1.dispatch_backpressured(
                    DestSignal::Logs,
                    "orders",
                    &make_log(format!("wal-order-{i}").as_bytes()),
                )
                .await;
            }
            let m1 = r1.dest_metrics("ch_wal_batch").unwrap();
            let d1 = Instant::now() + Duration::from_secs(3);
            while Instant::now() < d1 {
                if m1.circuit_open.load(Ordering::Relaxed) == 1 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            assert_eq!(m1.batches_sent.load(Ordering::Relaxed), 0);
            assert!(m1.disk_buffer_bytes.load(Ordering::Relaxed) > 0);
            r1.shutdown().await;
        }

        bodies.lock().unwrap().clear();
        fail_count.store(0, Ordering::Relaxed);
        {
            let mut dest2 = wal_dest;
            dest2.circuit_breaker_cooldown_ms = 100;
            let r2 = DestinationRouter::spawn(&DestinationsConfig {
                enabled: true,
                destinations: vec![dest2],
                routes: Vec::new(),
            })
            .unwrap();
            let m2 = r2.dest_metrics("ch_wal_batch").unwrap();
            let d2 = Instant::now() + Duration::from_secs(3);
            while Instant::now() < d2 {
                if m2.disk_buffer_bytes.load(Ordering::Relaxed) == 0
                    && m2.events_sent.load(Ordering::Relaxed) == 4
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            assert_eq!(m2.disk_buffer_bytes.load(Ordering::Relaxed), 0);
            assert_eq!(m2.events_sent.load(Ordering::Relaxed), 4);
            assert_eq!(m2.batches_sent.load(Ordering::Relaxed), 1);
            r2.shutdown().await;
        }
        {
            let replayed = bodies.lock().unwrap();
            assert_eq!(replayed.len(), 1);
            let decoded = crate::stateful::decode_clickhouse_row_binary(&replayed[0]).unwrap();
            assert_eq!(decoded.len(), 4);
        }

        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn combined_batch_splits_in_half_on_400_and_413_isolating_bad_batch_and_keeping_splunk_event_ids_stable()
     {
        use http_body_util::BodyExt;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        // Records (status_returned, line_count, raw_body) for every HTTP POST.
        let attempts = Arc::new(Mutex::new(Vec::<(u16, usize, String)>::new()));
        let at_c = Arc::clone(&attempts);
        let srv = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let at_i = Arc::clone(&at_c);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let at_r = Arc::clone(&at_i);
                        async move {
                            let path = req.uri().path().to_owned();
                            let body = req
                                .into_body()
                                .collect()
                                .await
                                .map(http_body_util::Collected::to_bytes)
                                .unwrap_or_default();
                            let s = String::from_utf8_lossy(&body).into_owned();
                            let lines = s.lines().filter(|l| !l.trim().is_empty()).count();
                            // /test400 rejects any batch containing POISON_EVENT with HTTP 400.
                            if path.starts_with("/test400") && s.contains("POISON_EVENT") {
                                at_r.lock().unwrap().push((400, lines, s));
                                return Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::BAD_REQUEST)
                                        .body(Full::new(Bytes::from_static(b"bad event")))
                                        .unwrap(),
                                );
                            }
                            // /test413 rejects any combined HEC batch with > 2 events with HTTP 413.
                            if path.starts_with("/test413") && lines > 2 {
                                at_r.lock().unwrap().push((413, lines, s));
                                return Ok(Response::builder()
                                    .status(StatusCode::PAYLOAD_TOO_LARGE)
                                    .body(Full::new(Bytes::from_static(b"too large")))
                                    .unwrap());
                            }
                            at_r.lock().unwrap().push((200, lines, s));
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

        let make_log = |msg: &str| {
            let mut enc = OtlpLogBatchEncoder::new("item3");
            enc.push_record(
                b"svc",
                1_700_000_000_000_000_000,
                9,
                b"INFO",
                msg.as_bytes(),
                &[],
            );
            enc.finish().unwrap().0
        };
        let extract_event_ids = |body: &str| -> BTreeMap<String, String> {
            let mut map = BTreeMap::new();
            for line in body.lines() {
                let Some(id_pos) = line.find("\"hallow_event_id\":\"") else {
                    continue;
                };
                let rest = &line[id_pos + "\"hallow_event_id\":\"".len()..];
                let Some(id_end) = rest.find('"') else {
                    continue;
                };
                let eid = rest[..id_end].to_owned();
                let Some(ev_pos) = line.find("\"event\":\"") else {
                    continue;
                };
                let ev_rest = &line[ev_pos + "\"event\":\"".len()..];
                let Some(ev_end) = ev_rest.find('"') else {
                    continue;
                };
                map.insert(ev_rest[..ev_end].to_owned(), eid);
            }
            map
        };

        // Test BOTH live delivery ("on_backpressure") AND WAL replay ("always")!
        for (tag, wal_mode) in [("live", "on_backpressure"), ("wal_replay", "always")] {
            let dir = std::env::temp_dir().join(format!(
                "hallow-item3-{tag}-{}",
                crate::sources::unix_now_ns()
            ));
            let _ = std::fs::remove_dir_all(&dir);

            // 1) HTTP 400 on combined 8-batch request containing 1 poison batch (#5):
            //    binary halving must deliver all 7 healthy batches and quarantine ONLY #5!
            attempts.lock().unwrap().clear();
            let cfg400 = DestinationsConfig {
                enabled: true,
                destinations: vec![DestinationConfig {
                    name: format!("splunk_400_{tag}"),
                    kind: DestinationKind::SplunkHec,
                    endpoint: format!("http://{addr}/test400/services/collector/event"),
                    token: "tok".to_owned(),
                    wal_mode: wal_mode.to_owned(),
                    wal_dir: dir.join("wal400").display().to_string(),
                    batch_max_rows: 8,
                    batch_max_wait_ms: 5_000,
                    max_retries: 0,
                    concurrency: 1,
                    ..Default::default()
                }],
                routes: Vec::new(),
            };
            let r400 = DestinationRouter::spawn(&cfg400).unwrap();
            let m400 = r400.dest_metrics(&format!("splunk_400_{tag}")).unwrap();
            for i in 0..8 {
                let msg = if i == 5 {
                    "POISON_EVENT_5".to_owned()
                } else {
                    format!("healthy_ev_{i}")
                };
                r400.dispatch_backpressured(DestSignal::Logs, "svc", &make_log(&msg))
                    .await;
            }
            let d1 = Instant::now() + Duration::from_secs(4);
            while Instant::now() < d1 {
                if m400.events_sent.load(Ordering::Relaxed) == 7
                    && m400.quarantined_batches.load(Ordering::Relaxed) == 1
                    && m400.disk_buffer_bytes.load(Ordering::Relaxed) == 0
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert_eq!(
                m400.events_sent.load(Ordering::Relaxed),
                7,
                "{tag}: 7 healthy delivered"
            );
            assert_eq!(
                m400.quarantined_batches.load(Ordering::Relaxed),
                1,
                "{tag}: only 1 bad batch quarantined"
            );
            assert_eq!(m400.dropped_events.load(Ordering::Relaxed), 0);
            {
                let att = attempts.lock().unwrap();
                // Verify binary halving happened (an attempt of >1 failed 400 and split into halves,
                // never rejecting healthy siblings).
                let ok_ids: BTreeMap<String, String> = att
                    .iter()
                    .filter(|(st, _, _)| *st == 200)
                    .flat_map(|(_, _, b)| extract_event_ids(b))
                    .collect();
                assert_eq!(ok_ids.len(), 7, "{tag}: all 7 healthy events delivered");
                assert!(!ok_ids.contains_key("POISON_EVENT_5"));
                // Verify event IDs in any rejected combined attempt match the delivered split halves!
                for (st, _, b) in att.iter().filter(|(st, _, _)| *st == 400) {
                    assert_eq!(*st, 400);
                    for (ev, eid) in extract_event_ids(b) {
                        if let Some(delivered_eid) = ok_ids.get(&ev) {
                            assert_eq!(
                                &eid, delivered_eid,
                                "{tag}: hallow_event_id for {ev} changed across 400 binary split!"
                            );
                        }
                    }
                }
            }
            r400.shutdown().await;

            // 2) HTTP 413 on combined 4-batch Splunk HEC request (server caps at 2 lines):
            //    splits 4 -> 2 + 2, delivers all 4 with bit-for-bit identical hallow_event_ids!
            attempts.lock().unwrap().clear();
            let cfg413 = DestinationsConfig {
                enabled: true,
                destinations: vec![DestinationConfig {
                    name: format!("splunk_413_{tag}"),
                    kind: DestinationKind::SplunkHec,
                    endpoint: format!("http://{addr}/test413/services/collector/event"),
                    token: "tok".to_owned(),
                    wal_mode: wal_mode.to_owned(),
                    wal_dir: dir.join("wal413").display().to_string(),
                    batch_max_rows: 4,
                    batch_max_wait_ms: 5_000,
                    max_retries: 0,
                    concurrency: 1,
                    ..Default::default()
                }],
                routes: Vec::new(),
            };
            let r413 = DestinationRouter::spawn(&cfg413).unwrap();
            let m413 = r413.dest_metrics(&format!("splunk_413_{tag}")).unwrap();
            for i in 0..4 {
                r413.dispatch_backpressured(
                    DestSignal::Logs,
                    "svc",
                    &make_log(&format!("split413_ev_{i}")),
                )
                .await;
            }
            let d2 = Instant::now() + Duration::from_secs(4);
            while Instant::now() < d2 {
                if m413.events_sent.load(Ordering::Relaxed) == 4
                    && m413.disk_buffer_bytes.load(Ordering::Relaxed) == 0
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert_eq!(
                m413.events_sent.load(Ordering::Relaxed),
                4,
                "{tag}: all 4 delivered"
            );
            assert_eq!(m413.quarantined_batches.load(Ordering::Relaxed), 0);
            {
                let att = attempts.lock().unwrap();
                let rejected_413: Vec<_> = att.iter().filter(|(st, _, _)| *st == 413).collect();
                let delivered_200: Vec<_> = att.iter().filter(|(st, _, _)| *st == 200).collect();
                assert!(
                    !rejected_413.is_empty(),
                    "{tag}: expected initial 413 before split"
                );
                assert!(
                    delivered_200.len() >= 2,
                    "{tag}: expected >=2 split 200 requests"
                );
                let before_ids = extract_event_ids(&rejected_413[0].2);
                let after_ids: BTreeMap<String, String> = delivered_200
                    .iter()
                    .flat_map(|(_, _, b)| extract_event_ids(b))
                    .collect();
                assert_eq!(after_ids.len(), 4);
                for (ev, eid_before) in &before_ids {
                    assert_eq!(
                        after_ids.get(ev),
                        Some(eid_before),
                        "{tag}: hallow_event_id for {ev} must stay identical across 413 split!"
                    );
                }
            }
            r413.shutdown().await;
            let _ = std::fs::remove_dir_all(&dir);
        }

        srv.abort();
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn wal_full_block_mode_stops_accepting_without_eviction_and_drop_mode_counts_evicted_events()
     {
        use crate::config::ByteSize;
        use http_body_util::BodyExt;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let sink_up = Arc::new(AtomicBool::new(false));
        let received_seqs = Arc::new(Mutex::new(Vec::<usize>::new()));
        let up_c = Arc::clone(&sink_up);
        let rec_c = Arc::clone(&received_seqs);

        let srv = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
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
                                        .body(Full::new(Bytes::from_static(b"down")))
                                        .unwrap(),
                                );
                            }
                            let text = String::from_utf8_lossy(&body);
                            let mut guard = rec_r.lock().unwrap();
                            for line in text.lines() {
                                if let Some(pos) = line.find("seq=") {
                                    let rest = &line[pos + 4..];
                                    let num: String =
                                        rest.chars().take_while(char::is_ascii_digit).collect();
                                    if let Ok(n) = num.parse::<usize>() {
                                        guard.push(n);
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

        let make_batch = |batch_idx: usize, n_events: usize, pad_len: usize| {
            let mut enc = OtlpLogBatchEncoder::new("wal-full");
            for j in 0..n_events {
                let seq = batch_idx * 100 + j;
                let pad = noise(seq, pad_len);
                let body = format!("seq={seq} {pad}");
                enc.push_record(
                    b"svc",
                    1_700_000_000_000_000_000 + (seq as u64),
                    9,
                    b"INFO",
                    body.as_bytes(),
                    &[],
                );
            }
            enc.finish().unwrap().0
        };

        // 1) on_backpressure = "block": fills 64 KiB WAL, stops accepting, evicts 0 segments,
        //    loses ZERO accepted events once sink recovers!
        let dir_block = std::env::temp_dir().join(format!(
            "hallow-wal-full-block-{}",
            crate::sources::unix_now_ns()
        ));
        let _ = std::fs::remove_dir_all(&dir_block);
        let cfg_block = DestinationsConfig {
            enabled: true,
            destinations: vec![DestinationConfig {
                name: "hec_block".to_owned(),
                kind: DestinationKind::SplunkHec,
                endpoint: format!("http://{addr}"),
                token: "tok".to_owned(),
                wal_mode: "always".to_owned(),
                wal_dir: dir_block.join("wal").display().to_string(),
                wal_max_bytes: ByteSize::bytes(64 * 1024),
                wal_segment_bytes: ByteSize::bytes(16 * 1024),
                on_backpressure: "block".to_owned(),
                batch_max_rows: 1,
                max_retries: 0,
                circuit_breaker_failures: 1,
                circuit_breaker_cooldown_ms: 100,
                concurrency: 1,
                ..Default::default()
            }],
            routes: Vec::new(),
        };
        let r_block = DestinationRouter::spawn(&cfg_block).unwrap();
        let m_block = r_block.dest_metrics("hec_block").unwrap();

        let mut accepted_seqs = Vec::new();
        let mut rejected_batches = 0usize;
        for b in 0..10 {
            let wire = make_batch(b, 5, 2_800);
            if r_block.would_reject_wal_full(DestSignal::Logs, "svc", wire.len(), 0) {
                rejected_batches += 1;
                continue;
            }
            r_block
                .dispatch_backpressured(DestSignal::Logs, "svc", &wire)
                .await;
            for j in 0..5 {
                accepted_seqs.push(b * 100 + j);
            }
        }
        assert!(!accepted_seqs.is_empty());
        assert!(
            rejected_batches >= 1,
            "block mode must reject once WAL is full"
        );
        assert_eq!(m_block.wal_evicted_segments.load(Ordering::Relaxed), 0);
        assert_eq!(m_block.dropped_events.load(Ordering::Relaxed), 0);

        // Bring sink up -> EVERY accepted event delivers with ZERO loss!
        sink_up.store(true, Ordering::Relaxed);
        let d1 = Instant::now() + Duration::from_secs(4);
        while Instant::now() < d1 {
            if m_block.disk_buffer_bytes.load(Ordering::Relaxed) == 0
                && received_seqs.lock().unwrap().len() >= accepted_seqs.len()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        {
            let got: std::collections::BTreeSet<usize> =
                received_seqs.lock().unwrap().iter().copied().collect();
            let exp: std::collections::BTreeSet<usize> = accepted_seqs.iter().copied().collect();
            assert_eq!(got, exp, "block mode must lose ZERO accepted events");
        }
        assert_eq!(m_block.wal_evicted_segments.load(Ordering::Relaxed), 0);
        assert_eq!(m_block.dropped_events.load(Ordering::Relaxed), 0);
        r_block.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir_block);

        // 2) on_backpressure = "drop": evicts oldest WAL segments and counts exact evicted events
        //    in hallow_dest_dropped_events_total + hallow_dest_wal_evicted_segments_total!
        sink_up.store(false, Ordering::Relaxed);
        received_seqs.lock().unwrap().clear();
        let dir_drop = std::env::temp_dir().join(format!(
            "hallow-wal-full-drop-{}",
            crate::sources::unix_now_ns()
        ));
        let _ = std::fs::remove_dir_all(&dir_drop);
        let cfg_drop = DestinationsConfig {
            enabled: true,
            destinations: vec![DestinationConfig {
                name: "hec_drop".to_owned(),
                kind: DestinationKind::SplunkHec,
                endpoint: format!("http://{addr}"),
                token: "tok".to_owned(),
                wal_mode: "always".to_owned(),
                wal_dir: dir_drop.join("wal").display().to_string(),
                wal_max_bytes: ByteSize::bytes(64 * 1024),
                wal_segment_bytes: ByteSize::bytes(16 * 1024),
                on_backpressure: "drop".to_owned(),
                batch_max_rows: 1,
                max_retries: 0,
                circuit_breaker_failures: 1,
                circuit_breaker_cooldown_ms: 100,
                concurrency: 1,
                ..Default::default()
            }],
            routes: Vec::new(),
        };
        let r_drop = DestinationRouter::spawn(&cfg_drop).unwrap();
        let m_drop = r_drop.dest_metrics("hec_drop").unwrap();

        let total_sent_events = 10 * 5u64;
        for b in 0..10 {
            let wire = make_batch(b, 5, 2_800);
            assert!(!r_drop.would_reject_wal_full(DestSignal::Logs, "svc", wire.len(), 0));
            r_drop
                .dispatch_backpressured(DestSignal::Logs, "svc", &wire)
                .await;
        }
        let evicted_segs = m_drop.wal_evicted_segments.load(Ordering::Relaxed);
        let dropped_evs = m_drop.dropped_events.load(Ordering::Relaxed);
        assert!(
            evicted_segs >= 1,
            "drop mode should evict oldest WAL segments"
        );
        assert!(
            dropped_evs >= 5,
            "drop mode must count evicted events in hallow_dest_dropped_events_total"
        );

        let mut prom = String::new();
        r_drop.metrics().render_prometheus(&mut prom);
        assert!(prom.contains(&format!(
            "hallow_dest_dropped_events_total{{dest=\"hec_drop\",kind=\"splunk_hec\"}} {dropped_evs}"
        )));
        assert!(prom.contains(&format!(
            "hallow_dest_wal_evicted_segments_total{{dest=\"hec_drop\",kind=\"splunk_hec\"}} {evicted_segs}"
        )));

        sink_up.store(true, Ordering::Relaxed);
        let d2 = Instant::now() + Duration::from_secs(4);
        while Instant::now() < d2 {
            if m_drop.disk_buffer_bytes.load(Ordering::Relaxed) == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let got_drop: std::collections::BTreeSet<usize> =
            received_seqs.lock().unwrap().iter().copied().collect();
        assert_eq!(
            got_drop.len() as u64 + dropped_evs,
            total_sent_events,
            "delivered + dropped_events must equal total sent events"
        );

        r_drop.shutdown().await;
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir_drop);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn wal_full_block_mode_graceful_restart_persists_overflow_and_delivers_zero_loss() {
        use crate::config::ByteSize;
        use crate::sources::OtlpLogBatchEncoder;
        use http_body_util::BodyExt;

        let sink_up = Arc::new(AtomicBool::new(false));
        let received_seqs: Arc<Mutex<Vec<usize>>> = Arc::new(Mutex::new(Vec::new()));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let up_s = Arc::clone(&sink_up);
        let rec_s = Arc::clone(&received_seqs);
        let srv = tokio::spawn(async move {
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
                                        .body(Full::new(Bytes::from_static(b"down")))
                                        .unwrap(),
                                );
                            }
                            let text = String::from_utf8_lossy(&body);
                            let mut g = rec_r.lock().unwrap();
                            for line in text.lines() {
                                if let Some(p) = line.find("seq=") {
                                    let num: String = line[p + 4..]
                                        .chars()
                                        .take_while(char::is_ascii_digit)
                                        .collect();
                                    if let Ok(n) = num.parse::<usize>() {
                                        g.push(n);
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

        let make_batch = |base: usize, count: usize, pad_len: usize| -> Bytes {
            let mut enc = OtlpLogBatchEncoder::new("overflow-test");
            for i in 0..count {
                let seq = base * 100 + i;
                let msg = format!("seq={seq} {}", noise(seq, pad_len));
                enc.push_record(
                    b"svc",
                    1_700_000_000_000_000_000,
                    9,
                    b"INFO",
                    msg.as_bytes(),
                    &[],
                );
            }
            enc.finish().unwrap().0
        };

        // Part A: wal_mode = "on_backpressure" + on_backpressure = "block":
        // Fill WAL past 64 KiB cap so extra accepted batches sit in pending_wal_spill,
        // then shut down gracefully while sink is STILL DOWN -> restart -> bring sink up -> 0 lost!
        let dir_a = std::env::temp_dir().join(format!(
            "hallow-wal-shutdown-overflow-a-{}",
            crate::sources::unix_now_ns()
        ));
        let _ = std::fs::remove_dir_all(&dir_a);
        let cfg_a = DestinationsConfig {
            enabled: true,
            destinations: vec![DestinationConfig {
                name: "hec_obp".to_owned(),
                kind: DestinationKind::SplunkHec,
                endpoint: format!("http://{addr}"),
                token: "tok".to_owned(),
                wal_mode: "on_backpressure".to_owned(),
                wal_dir: dir_a.join("wal").display().to_string(),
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
            }],
            routes: Vec::new(),
        };
        let r1 = DestinationRouter::spawn(&cfg_a).unwrap();
        let m1 = r1.dest_metrics("hec_obp").unwrap();

        // Dispatch 6 batches x ~14 KiB = ~84 KiB (> 64 KiB wal_max_bytes) while sink is DOWN!
        let mut expected_a = std::collections::BTreeSet::new();
        for b in 0..6usize {
            let wire = make_batch(b, 5, 2_800);
            r1.dispatch_backpressured(DestSignal::Logs, "svc", &wire)
                .await;
            for j in 0..5 {
                expected_a.insert(b * 100 + j);
            }
        }
        // Let worker fill the 64 KiB WAL and hold remaining batch(es) in pending_wal_spill / rx.
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert_eq!(m1.wal_evicted_segments.load(Ordering::Relaxed), 0);

        // Graceful shutdown while sink is STILL DOWN must persist all leftover overflow slightly over 64 KiB!
        r1.shutdown().await;
        assert_eq!(m1.wal_evicted_segments.load(Ordering::Relaxed), 0);
        assert_eq!(m1.dropped_events.load(Ordering::Relaxed), 0);
        assert!(
            m1.disk_buffer_bytes.load(Ordering::Relaxed) > 64 * 1024,
            "graceful shutdown must persist overflow beyond wal_max_bytes instead of dropping"
        );

        // Restart fresh router on the exact same WAL dir while sink is STILL DOWN:
        let r2 = DestinationRouter::spawn(&cfg_a).unwrap();
        let m2 = r2.dest_metrics("hec_obp").unwrap();
        assert!(
            r2.would_reject_wal_full(DestSignal::Logs, "svc", 1024, 0),
            "restarted router with full/overflow WAL must reject new ingress until space frees"
        );
        // Bring sink back -> EVERY SINGLE accepted event (all 30) replays with ZERO loss!
        sink_up.store(true, Ordering::Relaxed);
        let dl_a = Instant::now() + Duration::from_secs(5);
        while Instant::now() < dl_a {
            if m2.disk_buffer_bytes.load(Ordering::Relaxed) == 0
                && received_seqs.lock().unwrap().len() >= expected_a.len()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let got_a: std::collections::BTreeSet<usize> =
            received_seqs.lock().unwrap().iter().copied().collect();
        assert_eq!(
            got_a, expected_a,
            "ZERO accepted events may be lost across full-WAL graceful restart (on_backpressure)"
        );
        r2.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir_a);

        // Part B: wal_mode = "always" + on_backpressure = "block":
        // Fill WAL to cap, spawn a concurrent dispatch_backpressured blocked on full WAL,
        // then call graceful shutdown -> blocked caller persists overflow & returns cleanly ->
        // restart -> sink up -> ZERO accepted events lost!
        sink_up.store(false, Ordering::Relaxed);
        received_seqs.lock().unwrap().clear();
        let dir_b = std::env::temp_dir().join(format!(
            "hallow-wal-shutdown-overflow-b-{}",
            crate::sources::unix_now_ns()
        ));
        let _ = std::fs::remove_dir_all(&dir_b);
        let cfg_b = DestinationsConfig {
            enabled: true,
            destinations: vec![DestinationConfig {
                name: "hec_always".to_owned(),
                kind: DestinationKind::SplunkHec,
                endpoint: format!("http://{addr}"),
                token: "tok".to_owned(),
                wal_mode: "always".to_owned(),
                wal_dir: dir_b.join("wal").display().to_string(),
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
            }],
            routes: Vec::new(),
        };
        let rb1 = Arc::new(DestinationRouter::spawn(&cfg_b).unwrap());
        let mb1 = rb1.dest_metrics("hec_always").unwrap();
        let mut expected_b = std::collections::BTreeSet::new();
        let mut next_b = 0usize;
        while !rb1.would_reject_wal_full(DestSignal::Logs, "svc", 15_000, 0) {
            let wire = make_batch(next_b, 5, 2_800);
            rb1.dispatch_backpressured(DestSignal::Logs, "svc", &wire)
                .await;
            for j in 0..5 {
                expected_b.insert(next_b * 100 + j);
            }
            next_b += 1;
        }
        // Now spawn one more dispatch_backpressured that blocks because WAL is full:
        let blocked_wire = make_batch(next_b, 5, 2_800);
        for j in 0..5 {
            expected_b.insert(next_b * 100 + j);
        }
        let rb1_bg = Arc::clone(&rb1);
        let blocked_task = tokio::spawn(async move {
            rb1_bg
                .dispatch_backpressured(DestSignal::Logs, "svc", &blocked_wire)
                .await;
        });
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(
            !blocked_task.is_finished(),
            "dispatch_backpressured should block on full WAL before shutdown"
        );
        // Trigger graceful shutdown -> unblocks dispatch_backpressured & persists overflow!
        rb1.shutdown().await;
        tokio::time::timeout(Duration::from_secs(3), blocked_task)
            .await
            .expect("blocked dispatch_backpressured must unblock on shutdown")
            .unwrap();
        assert_eq!(mb1.dropped_events.load(Ordering::Relaxed), 0);
        assert_eq!(mb1.wal_evicted_segments.load(Ordering::Relaxed), 0);

        // Restart fresh router & bring sink up -> EVERY accepted event including blocked batch arrives!
        let rb2 = DestinationRouter::spawn(&cfg_b).unwrap();
        let mb2 = rb2.dest_metrics("hec_always").unwrap();
        sink_up.store(true, Ordering::Relaxed);
        let dl_b = Instant::now() + Duration::from_secs(5);
        while Instant::now() < dl_b {
            if mb2.disk_buffer_bytes.load(Ordering::Relaxed) == 0
                && received_seqs.lock().unwrap().len() >= expected_b.len()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let got_b: std::collections::BTreeSet<usize> =
            received_seqs.lock().unwrap().iter().copied().collect();
        assert_eq!(
            got_b, expected_b,
            "ZERO accepted events may be lost across full-WAL graceful restart (wal_mode=always)"
        );
        rb2.shutdown().await;
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir_b);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn wal_shutdown_overflow_write_failure_falls_back_to_dlq_or_counts_dropped_events() {
        use crate::config::ByteSize;
        use crate::sources::OtlpLogBatchEncoder;

        let make_batch = |base: usize, count: usize, pad_len: usize| -> Bytes {
            let pad = "F".repeat(pad_len);
            let mut enc = OtlpLogBatchEncoder::new("overflow-fail");
            for i in 0..count {
                let msg = format!("seq={} {pad}", base * 100 + i);
                enc.push_record(
                    b"svc",
                    1_700_000_000_000_000_000,
                    9,
                    b"INFO",
                    msg.as_bytes(),
                    &[],
                );
            }
            enc.finish().unwrap().0
        };

        // Case 1: WAL overflow write fails during shutdown WITH dlq_uri -> routed to DLQ, 0 dropped!
        let dir_dlq = std::env::temp_dir().join(format!(
            "hallow-wal-overflow-fail-dlq-{}",
            crate::sources::unix_now_ns()
        ));
        let _ = std::fs::remove_dir_all(&dir_dlq);
        let wal_dir_1 = dir_dlq.join("wal");
        let dlq_dir_1 = dir_dlq.join("dlq");
        std::fs::create_dir_all(&dlq_dir_1).unwrap();
        let cfg_1 = DestinationsConfig {
            enabled: true,
            destinations: vec![DestinationConfig {
                name: "fail_dlq".to_owned(),
                kind: DestinationKind::SplunkHec,
                endpoint: "http://127.0.0.1:9".to_owned(),
                token: "tok".to_owned(),
                wal_mode: "always".to_owned(),
                wal_dir: wal_dir_1.display().to_string(),
                wal_max_bytes: ByteSize::bytes(64 * 1024),
                wal_segment_bytes: ByteSize::bytes(16 * 1024),
                dlq_uri: format!("file://{}", dlq_dir_1.display()),
                on_backpressure: "block".to_owned(),
                batch_max_rows: 1,
                max_retries: 0,
                concurrency: 1,
                ..Default::default()
            }],
            routes: Vec::new(),
        };
        let r1 = Arc::new(DestinationRouter::spawn(&cfg_1).unwrap());
        let m1 = r1.dest_metrics("fail_dlq").unwrap();
        for b in 0..4usize {
            let wire = make_batch(b, 5, 2_800);
            if r1.would_reject_wal_full(DestSignal::Logs, "svc", wire.len(), 0) {
                break;
            }
            r1.dispatch_backpressured(DestSignal::Logs, "svc", &wire)
                .await;
        }
        // Remove WAL directory so creating the overflow segment during shutdown fails with I/O error.
        let _ = std::fs::remove_dir_all(&wal_dir_1);
        let overflow_wire = make_batch(99, 7, 2_800);
        let r1_bg = Arc::clone(&r1);
        let t1 = tokio::spawn(async move {
            r1_bg
                .dispatch_backpressured(DestSignal::Logs, "svc", &overflow_wire)
                .await;
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        r1.shutdown().await;
        tokio::time::timeout(Duration::from_secs(3), t1)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            m1.dlq_written.load(Ordering::Relaxed),
            1,
            "failed WAL shutdown overflow must fall back to DLQ when configured"
        );
        assert_eq!(m1.dropped_events.load(Ordering::Relaxed), 0);
        let _ = std::fs::remove_dir_all(&dir_dlq);

        // Case 2: WAL overflow write fails during shutdown WITHOUT dlq_uri -> counted in
        // hallow_dest_dropped_events_total with rate-limited error log!
        let dir_nodlq = std::env::temp_dir().join(format!(
            "hallow-wal-overflow-fail-nodlq-{}",
            crate::sources::unix_now_ns()
        ));
        let _ = std::fs::remove_dir_all(&dir_nodlq);
        let wal_dir_2 = dir_nodlq.join("wal");
        let cfg_2 = DestinationsConfig {
            enabled: true,
            destinations: vec![DestinationConfig {
                name: "fail_nodlq".to_owned(),
                kind: DestinationKind::SplunkHec,
                endpoint: "http://127.0.0.1:9".to_owned(),
                token: "tok".to_owned(),
                wal_mode: "always".to_owned(),
                wal_dir: wal_dir_2.display().to_string(),
                wal_max_bytes: ByteSize::bytes(64 * 1024),
                wal_segment_bytes: ByteSize::bytes(16 * 1024),
                on_backpressure: "block".to_owned(),
                batch_max_rows: 1,
                max_retries: 0,
                concurrency: 1,
                ..Default::default()
            }],
            routes: Vec::new(),
        };
        let r2 = Arc::new(DestinationRouter::spawn(&cfg_2).unwrap());
        let m2 = r2.dest_metrics("fail_nodlq").unwrap();
        for b in 0..4usize {
            let wire = make_batch(b, 5, 2_800);
            if r2.would_reject_wal_full(DestSignal::Logs, "svc", wire.len(), 0) {
                break;
            }
            r2.dispatch_backpressured(DestSignal::Logs, "svc", &wire)
                .await;
        }
        let _ = std::fs::remove_dir_all(&wal_dir_2);
        let overflow_wire_2 = make_batch(100, 7, 2_800);
        let r2_bg = Arc::clone(&r2);
        let t2 = tokio::spawn(async move {
            r2_bg
                .dispatch_backpressured(DestSignal::Logs, "svc", &overflow_wire_2)
                .await;
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        r2.shutdown().await;
        tokio::time::timeout(Duration::from_secs(3), t2)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            m2.dropped_events.load(Ordering::Relaxed),
            7,
            "failed WAL shutdown overflow without DLQ must count exact dropped events"
        );
        let mut prom = String::new();
        r2.metrics().render_prometheus(&mut prom);
        assert!(prom.contains(
            "hallow_dest_dropped_events_total{dest=\"fail_nodlq\",kind=\"splunk_hec\"} 7"
        ));
        let _ = std::fs::remove_dir_all(&dir_nodlq);
    }

    /// A server that gives each request to `answer` and sends back the status and body it returns.
    async fn spawn_answering(
        answer: impl Fn(&http::request::Parts, &[u8]) -> (u16, String) + Send + Sync + 'static,
    ) -> (std::net::SocketAddr, JoinHandle<()>) {
        spawn_answering_after(Duration::ZERO, answer).await
    }

    async fn spawn_answering_after(
        delay: Duration,
        answer: impl Fn(&http::request::Parts, &[u8]) -> (u16, String) + Send + Sync + 'static,
    ) -> (std::net::SocketAddr, JoinHandle<()>) {
        use http_body_util::BodyExt;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let answer = Arc::new(answer);
        let server = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let answer = Arc::clone(&answer);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let answer = Arc::clone(&answer);
                        async move {
                            let (head, body) = req.into_parts();
                            let body = body.collect().await.unwrap().to_bytes();
                            tokio::time::sleep(delay).await;
                            let (status, body) = answer(&head, &body);
                            let mut resp = Response::new(Full::new(Bytes::from(body)));
                            *resp.status_mut() = StatusCode::from_u16(status).unwrap();
                            Ok::<_, Infallible>(resp)
                        }
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        (addr, server)
    }

    /// Every word that starts with `log-` in the rows of a request, in their order.
    fn logs_in(kind: DestinationKind, body: &[u8]) -> Vec<String> {
        let mut text = String::from_utf8_lossy(body).into_owned();
        if kind == DestinationKind::Kinesis {
            let data = text.split("\"Data\":\"").skip(1);
            text = data
                .map(|rest| decode_base64(rest.split('"').next().unwrap()).unwrap())
                .map(|row| String::from_utf8(row).unwrap())
                .collect();
        }
        let words = text.split(|c: char| !c.is_ascii_alphanumeric() && c != '-');
        words
            .filter(|word| word.starts_with("log-"))
            .map(str::to_owned)
            .collect()
    }

    fn log_batch(texts: &[String]) -> Bytes {
        let mut enc = OtlpLogBatchEncoder::new("test");
        for text in texts {
            // (`CloudWatch` gets the logs in the order of their time)
            let time = if text.ends_with("bad") { 1 } else { 2 };
            let service = if text.contains("-b-") {
                "svc-b"
            } else {
                "svc-a"
            };
            enc.push_record(
                service.as_bytes(),
                time * 1_000_000_000,
                9,
                b"INFO",
                text.as_bytes(),
                &[],
            );
        }
        enc.finish().unwrap().0
    }

    /// The logs that were set aside in `dir`.
    fn quarantined_logs(dir: &std::path::Path) -> Vec<String> {
        let mut found = Vec::new();
        for entry in std::fs::read_dir(dir).into_iter().flatten() {
            let raw = std::fs::read(entry.unwrap().path()).unwrap();
            if let Some((_, _, payload)) = decode_dlq_envelope(&raw) {
                found.extend(extract_otlp_logs(&payload).into_iter().map(|log| log.body));
            }
        }
        found.sort();
        found
    }

    /// Wait until `done`, for up to 20 seconds.
    async fn wait_for(mut done: impl FnMut() -> bool) {
        for _ in 0..2000 {
            if done() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Answers like a server of this `kind` that takes no log with `bad` in it, and one with `busy`
    /// only the third time.
    fn answer_by_row(
        kind: DestinationKind,
        rows: &[String],
        asked: &mut HashMap<String, usize>,
        taken: &mut Vec<String>,
    ) -> String {
        let is_bad = |row: &String| row.ends_with("bad");
        let any_bad = rows.iter().any(is_bad);
        let mut parts = Vec::new();
        for (i, row) in rows.iter().enumerate() {
            let asked = asked.entry(row.clone()).or_default();
            *asked += 1;
            let busy = row.ends_with("busy") && *asked < 3;
            let (took, part) = match kind {
                DestinationKind::Kinesis if busy => (
                    false,
                    "{\"ErrorCode\":\"Throttled\",\"ErrorMessage\":\"m\"}".to_owned(),
                ),
                DestinationKind::Kinesis => (true, "{\"SequenceNumber\":\"1\"}".to_owned()),
                DestinationKind::CloudwatchLogs => (!is_bad(row), String::new()),
                DestinationKind::Bigquery if any_bad => {
                    let reason = if is_bad(row) { "invalid" } else { "stopped" };
                    let error =
                        format!("{{\"index\":{i},\"errors\":[{{\"reason\":\"{reason}\"}}]}}");
                    (false, error)
                }
                DestinationKind::Bigquery => (true, String::new()),
                _ => {
                    let status = match (is_bad(row), busy) {
                        (true, _) => 400,
                        (_, true) => 429,
                        _ => 201,
                    };
                    (
                        status == 201,
                        format!("{{\"index\":{{\"status\":{status}}}}}"),
                    )
                }
            };
            if took {
                taken.push(row.clone());
            }
            parts.push(part);
        }
        let old = rows.iter().filter(|row| is_bad(row)).count();
        let parts = parts.join(",");
        match kind {
            DestinationKind::Kinesis => format!("{{\"Records\":[{parts}]}}"),
            DestinationKind::CloudwatchLogs => {
                format!("{{\"rejectedLogEventsInfo\":{{\"tooOldLogEventEndIndex\":{old}}}}}")
            }
            DestinationKind::Bigquery if any_bad => format!("{{\"insertErrors\":[{parts}]}}"),
            DestinationKind::Bigquery => "{}".to_owned(),
            _ => format!("{{\"errors\":true,\"items\":[{parts}]}}"),
        }
    }

    #[tokio::test]
    async fn logs_that_an_answer_names_are_sent_again_or_set_aside_and_the_others_only_once() {
        for kind in [
            DestinationKind::ElasticBulk,
            DestinationKind::Opensearch,
            DestinationKind::Kinesis,
            DestinationKind::CloudwatchLogs,
            DestinationKind::Bigquery,
        ] {
            for wal_mode in ["", "on_backpressure", "always"] {
                let case = format!("{} wal_mode={wal_mode}", kind.as_str());
                let taken = Arc::new(Mutex::new(Vec::new()));
                let taken_there = Arc::clone(&taken);
                let asked = Mutex::new(HashMap::new());
                let (addr, server) = spawn_answering(move |_, body| {
                    let mut taken = taken_there.lock().unwrap();
                    let rows = logs_in(kind, body);
                    let answer = answer_by_row(kind, &rows, &mut asked.lock().unwrap(), &mut taken);
                    (200, answer)
                })
                .await;
                let dir = std::env::temp_dir().join(format!("hallow-rows-{}", unix_now_ns()));
                let router = DestinationRouter::spawn(&DestinationsConfig {
                    enabled: true,
                    destinations: vec![DestinationConfig {
                        name: "sink".to_owned(),
                        kind,
                        endpoint: format!("http://{addr}"),
                        max_retries: 1,
                        batch_max_rows: 100,
                        batch_max_wait_ms: 20,
                        wal_mode: wal_mode.to_owned(),
                        wal_dir: dir.join("wal").display().to_string(),
                        quarantine_dir: dir.join("bad").display().to_string(),
                        ..Default::default()
                    }],
                    routes: Vec::new(),
                })
                .unwrap();
                let metrics = router.dest_metrics("sink").unwrap();
                let texts: Vec<String> = (0..40)
                    .map(|i| match i % 8 {
                        3 if kind != DestinationKind::Kinesis => format!("log-{i:02}-bad"),
                        5 => format!("log-{i:02}-busy"),
                        _ => format!("log-{i:02}-ok"),
                    })
                    .collect();
                for part in texts.chunks(10) {
                    router
                        .dispatch_backpressured(DestSignal::Logs, "svc", &log_batch(part))
                        .await;
                }
                let (bad, good): (Vec<_>, Vec<_>) =
                    texts.into_iter().partition(|text| text.ends_with("bad"));
                wait_for(|| {
                    taken.lock().unwrap().len() >= good.len()
                        && quarantined_logs(&dir.join("bad")).len() >= bad.len()
                })
                .await;
                router.shutdown().await;
                server.abort();
                let mut got = taken.lock().unwrap().clone();
                got.sort();
                assert_eq!(got, good, "{case}");
                assert_eq!(quarantined_logs(&dir.join("bad")), bad, "{case}");
                let count = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
                assert_eq!(count(&metrics.events_sent), good.len() as u64, "{case}");
                assert_eq!(count(&metrics.dropped_events), 0, "{case}");
                let _ = std::fs::remove_dir_all(&dir);
            }
        }
    }

    #[tokio::test]
    async fn each_log_goes_to_the_stream_group_or_table_of_its_own_service() {
        for kind in [
            DestinationKind::Kinesis,
            DestinationKind::CloudwatchLogs,
            DestinationKind::Clickhouse,
        ] {
            for wal_mode in ["", "always"] {
                let case = format!("{} wal_mode={wal_mode}", kind.as_str());
                let got = Arc::new(Mutex::new([Vec::new(), Vec::new()]));
                let got_there = Arc::clone(&got);
                let (addr, server) = spawn_answering(move |head, body| {
                    let place = format!("{} {}", head.uri, String::from_utf8_lossy(body));
                    let is_b = place.contains("to-svc-b");
                    assert_ne!(is_b, place.contains("to-svc-a"));
                    got_there.lock().unwrap()[usize::from(is_b)].extend(logs_in(kind, body));
                    (200, "{}".to_owned())
                })
                .await;
                let name = "to-${service}".to_owned();
                let dir = std::env::temp_dir().join(format!("hallow-names-{}", unix_now_ns()));
                let router = DestinationRouter::spawn(&DestinationsConfig {
                    enabled: true,
                    destinations: vec![DestinationConfig {
                        name: "sink".to_owned(),
                        kind,
                        endpoint: format!("http://{addr}"),
                        topic: name.clone(),
                        table: name,
                        batch_max_rows: 100,
                        batch_max_wait_ms: 20,
                        wal_mode: wal_mode.to_owned(),
                        wal_dir: dir.display().to_string(),
                        ..Default::default()
                    }],
                    routes: Vec::new(),
                })
                .unwrap();
                let texts =
                    |service: &'static str| (0..9).map(move |i| format!("log-{service}-{i}"));
                let of = |service| texts(service).collect::<Vec<_>>();
                let mixed: Vec<String> = texts("a")
                    .zip(texts("b"))
                    .flat_map(|(a, b)| [a, b])
                    .collect();
                for part in mixed.chunks(6) {
                    router
                        .dispatch_backpressured(DestSignal::Logs, "svc", &log_batch(part))
                        .await;
                }
                wait_for(|| got.lock().unwrap().iter().map(Vec::len).sum::<usize>() == 18).await;
                router.shutdown().await;
                server.abort();
                assert_eq!(*got.lock().unwrap(), [of("a"), of("b")], "{case}");
                let _ = std::fs::remove_dir_all(&dir);
            }
        }
    }

    #[tokio::test]
    async fn one_bad_log_in_a_large_batch_does_not_take_the_others_with_it() {
        let taken = Arc::new(Mutex::new(Vec::new()));
        let taken_there = Arc::clone(&taken);
        let kind = DestinationKind::GcpLogging;
        let (addr, server) = spawn_answering(move |_, body| {
            let rows = logs_in(kind, body);
            if rows.iter().any(|row| row.ends_with("bad")) {
                return (400, String::new());
            }
            taken_there.lock().unwrap().extend(rows);
            (200, String::new())
        })
        .await;
        let router = DestinationRouter::spawn(&DestinationsConfig {
            enabled: true,
            destinations: vec![DestinationConfig {
                name: "sink".to_owned(),
                kind,
                endpoint: format!("http://{addr}"),
                ..Default::default()
            }],
            routes: Vec::new(),
        })
        .unwrap();
        let text = |i| match i {
            700 => "log-700-bad".to_owned(),
            i => format!("log-{i}-ok"),
        };
        let texts: Vec<String> = (0..4000).map(text).collect();
        router
            .dispatch_backpressured(DestSignal::Logs, "svc", &log_batch(&texts))
            .await;
        wait_for(|| taken.lock().unwrap().len() >= 3999).await;
        router.shutdown().await;
        server.abort();
        let mut got = taken.lock().unwrap().clone();
        got.sort();
        got.dedup();
        assert_eq!(got.len(), taken.lock().unwrap().len());
        assert_eq!(got.len(), 3999);
    }

    #[tokio::test]
    async fn a_destination_that_refuses_everything_is_not_asked_about_each_log() {
        for wal_mode in ["off", "always"] {
            let asked = Arc::new(AtomicU64::new(0));
            let asked_there = Arc::clone(&asked);
            let (addr, server) = spawn_answering(move |_, _| {
                asked_there.fetch_add(1, Ordering::Relaxed);
                (400, String::new())
            })
            .await;
            let dir = std::env::temp_dir().join(format!("hallow-refuses-{}", unix_now_ns()));
            let router = DestinationRouter::spawn(&DestinationsConfig {
                enabled: true,
                destinations: vec![DestinationConfig {
                    name: "sink".to_owned(),
                    kind: DestinationKind::Webhook,
                    endpoint: format!("http://{addr}"),
                    batch_max_wait_ms: 20,
                    wal_mode: wal_mode.to_owned(),
                    wal_dir: dir.join("wal").display().to_string(),
                    quarantine_dir: dir.join("refused").display().to_string(),
                    ..Default::default()
                }],
                routes: Vec::new(),
            })
            .unwrap();
            let texts: Vec<String> = (0..200).map(|i| format!("log-{i}")).collect();
            let sink = router.dest_metrics("sink").unwrap();
            let refused = || sink.quarantined_events.load(Ordering::Relaxed);
            let mut before = 0;
            for (times, most) in [(1, 1 + 2 * u64::from(SMALL_SPLITS)), (2, 1)] {
                router
                    .dispatch_backpressured(DestSignal::Logs, "svc", &log_batch(&texts))
                    .await;
                wait_for(|| refused() == times * 200).await;
                let now = asked.load(Ordering::Relaxed);
                assert!(now - before <= most, "{wal_mode}: {}", now - before);
                before = now;
            }
            router.shutdown().await;
            server.abort();
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// A destination with a disk buffer in `dir` that sends each log alone.
    fn with_buffer(addr: std::net::SocketAddr, dir: &std::path::Path) -> DestinationsConfig {
        DestinationsConfig {
            enabled: true,
            destinations: vec![DestinationConfig {
                name: "sink".to_owned(),
                kind: DestinationKind::Webhook,
                endpoint: format!("http://{addr}"),
                max_retries: 0,
                batch_max_rows: 1,
                wal_mode: "on_backpressure".to_owned(),
                wal_dir: dir.display().to_string(),
                circuit_breaker_cooldown_ms: 100,
                ..Default::default()
            }],
            routes: Vec::new(),
        }
    }

    async fn send_logs(router: &DestinationRouter, ids: Range<usize>) {
        for i in ids {
            let batch = log_batch(&[format!("log-{i:04}")]);
            let sent = router.dispatch_backpressured(DestSignal::Logs, "svc", &batch);
            assert!(sent.await);
        }
    }

    fn segments_in(dir: &std::path::Path) -> usize {
        let files = std::fs::read_dir(dir).unwrap().map(|f| f.unwrap().path());
        files
            .filter(|f| f.extension().is_some_and(|ext| ext == "wal"))
            .count()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_disk_buffer_empties_quickly_and_only_once_while_the_settings_change() {
        let dir = std::env::temp_dir().join(format!("hallow-buffer-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let taken = Arc::new(Mutex::new(Vec::new()));
        let is_down = Arc::new(AtomicBool::new(true));
        let (taken_there, down_there) = (Arc::clone(&taken), Arc::clone(&is_down));
        let delay = Duration::from_millis(25);
        let (addr, server) = spawn_answering_after(delay, move |_, body| {
            if down_there.load(Ordering::Relaxed) {
                return (503, String::new());
            }
            let rows = logs_in(DestinationKind::Webhook, body);
            taken_there.lock().unwrap().extend(rows);
            (200, String::new())
        })
        .await;
        let mut cfg = with_buffer(addr, &dir);
        let old = DestinationRouter::spawn(&cfg).unwrap();
        send_logs(&old, 0..300).await;
        let metrics = old.dest_metrics("sink").unwrap();
        wait_for(|| metrics.disk_buffer_bytes.load(Ordering::Relaxed) > 0).await;

        // Both are there for a while, as after a change of the settings.
        cfg.destinations[0].timeout_ms = 3_000;
        let secrets = SecretsConfig::default();
        let new = DestinationRouter::with_secrets(&cfg, &secrets, Some(old.metrics())).unwrap();
        send_logs(&new, 300..450).await;
        is_down.store(false, Ordering::Relaxed);
        let is_up = Instant::now();
        send_logs(&old, 450..500).await;
        send_logs(&new, 500..600).await;
        old.shutdown().await;
        wait_for(|| taken.lock().unwrap().len() >= 600).await;
        // One after the other would take 15 seconds.
        assert!(is_up.elapsed() < Duration::from_secs(8));
        new.shutdown().await;
        let mut taken = taken.lock().unwrap().clone();
        taken.sort();
        let all: Vec<String> = (0..600).map(|i| format!("log-{i:04}")).collect();
        assert_eq!(taken, all);
        assert_eq!(segments_in(&dir), 0);
        // The counters went on.
        assert!(Arc::ptr_eq(&metrics, &new.dest_metrics("sink").unwrap()));
        assert_eq!(metrics.events_sent.load(Ordering::Relaxed), 600);
        assert_eq!(metrics.disk_buffer_bytes.load(Ordering::Relaxed), 0);
        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn senders_do_not_wait_for_a_slow_destination_with_a_disk_buffer() {
        let dir = std::env::temp_dir().join(format!("hallow-slow-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let taken = Arc::new(Mutex::new(Vec::new()));
        let taken_there = Arc::clone(&taken);
        let (addr, server) = spawn_answering_after(Duration::from_secs(1), move |_, body| {
            let rows = logs_in(DestinationKind::Webhook, body);
            taken_there.lock().unwrap().extend(rows);
            (200, String::new())
        })
        .await;
        let mut cfg = with_buffer(addr, &dir);
        cfg.destinations[0].concurrency = 2;
        cfg.destinations[0].queue_capacity = 16;
        let router = DestinationRouter::spawn(&cfg).unwrap();
        let started = Instant::now();
        send_logs(&router, 0..200).await;
        // It takes 2 logs a second.
        assert!(started.elapsed() < Duration::from_secs(3));
        router.shutdown().await;

        // Without the buffer, what was left there is still sent, and new logs do not go there.
        assert!(segments_in(&dir) > 0);
        server.abort();
        let taken_there = Arc::clone(&taken);
        let (addr, server) = spawn_answering(move |_, body| {
            let rows = logs_in(DestinationKind::Webhook, body);
            taken_there.lock().unwrap().extend(rows);
            (200, String::new())
        })
        .await;
        cfg.destinations[0].endpoint = format!("http://{addr}");
        cfg.destinations[0].wal_mode = "off".to_owned();
        let router = DestinationRouter::spawn(&cfg).unwrap();
        send_logs(&router, 200..220).await;
        wait_for(|| taken.lock().unwrap().len() >= 220).await;
        wait_for(|| segments_in(&dir) == 0).await;
        let spilled = &router.dest_metrics("sink").unwrap().disk_buffer_spilled;
        assert_eq!(spilled.load(Ordering::Relaxed), 0);
        router.shutdown().await;
        let mut taken = taken.lock().unwrap().clone();
        taken.sort();
        taken.dedup();
        assert_eq!(taken.len(), 220);
        assert_eq!(segments_in(&dir), 0);
        server.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn every_destination_has_a_disk_buffer_of_its_own() {
        let dest = |name: &str, wal_dir: &str| DestinationConfig {
            name: name.to_owned(),
            wal_mode: "always".to_owned(),
            wal_dir: wal_dir.to_owned(),
            ..Default::default()
        };
        let cfg = DestinationsConfig {
            enabled: true,
            destinations: vec![
                dest("a", "/data/wal"),
                dest("b/../c", "/data/wal/"),
                dest("d", "/data/d"),
                dest("Our Splunk", ""),
            ],
            routes: Vec::new(),
        };
        let dirs = cfg.destinations.iter().map(|d| cfg.buffer_dir(d));
        let dirs: Vec<String> = dirs.map(|dir| dir.display().to_string()).collect();
        assert_eq!(dirs[0], "/data/wal/a");
        assert_eq!(dirs[1], "/data/wal/b%2F%2E%2E%2Fc");
        assert_eq!(dirs[2], "/data/d");
        assert!(dirs[3].ends_with("/buffer/Our%20Splunk"));
    }

    #[tokio::test]
    async fn an_answer_that_never_ends_does_not_hold_up_the_next_batches() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut request = [0; 4096];
                    let _ = stream.read(&mut request).await;
                    let _ = stream
                        .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\nabc")
                        .await;
                    let _ = stream.read(&mut request).await;
                });
            }
        });
        let router = DestinationRouter::spawn(&DestinationsConfig {
            enabled: true,
            destinations: vec![DestinationConfig {
                name: "sink".to_owned(),
                kind: DestinationKind::Webhook,
                endpoint: format!("http://{addr}"),
                timeout_ms: 200,
                concurrency: 1,
                batch_max_rows: 1,
                ..Default::default()
            }],
            routes: Vec::new(),
        })
        .unwrap();
        let metrics = router.dest_metrics("sink").unwrap();
        for i in 0..3 {
            let batch = log_batch(&[format!("log-{i}")]);
            router
                .dispatch_backpressured(DestSignal::Logs, "svc", &batch)
                .await;
        }
        let sent = || metrics.events_sent.load(Ordering::Relaxed);
        for _ in 0..500 {
            if sent() == 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(sent(), 3);
        router.shutdown().await;
        server.abort();
    }

    #[tokio::test]
    async fn a_backup_that_takes_a_part_leaves_only_the_rest() {
        let kind = DestinationKind::ElasticBulk;
        let taken = Arc::new(Mutex::new(Vec::new()));
        let down = Arc::new(AtomicBool::new(true));
        let (taken_there, down_there) = (Arc::clone(&taken), Arc::clone(&down));
        let (addr, server) = spawn_answering(move |head, body| {
            let rows = logs_in(kind, body);
            let is_primary = head.uri.path().starts_with("/primary");
            if is_primary && down_there.load(Ordering::Relaxed) {
                return (503, String::new());
            }
            let mut items = Vec::new();
            for row in rows {
                let took = is_primary || !row.ends_with("busy");
                items.push(format!(
                    "{{\"index\":{{\"status\":{}}}}}",
                    if took { 201 } else { 429 }
                ));
                if took {
                    taken_there.lock().unwrap().push(row);
                }
            }
            (
                200,
                format!("{{\"errors\":true,\"items\":[{}]}}", items.join(",")),
            )
        })
        .await;
        let dest = |name: &str, failover_to: &str| DestinationConfig {
            name: name.to_owned(),
            kind,
            endpoint: format!("http://{addr}/{name}/_bulk"),
            failover_to: failover_to.to_owned(),
            max_retries: 0,
            batch_max_rows: 1,
            circuit_breaker_failures: 0,
            ..Default::default()
        };
        let router = DestinationRouter::spawn(&DestinationsConfig {
            enabled: true,
            destinations: vec![dest("primary", "backup"), dest("backup", "")],
            routes: vec![DestinationRouteConfig {
                name: "all".to_owned(),
                targets: vec!["primary".to_owned()],
                ..Default::default()
            }],
        })
        .unwrap();
        let texts = ["log-0-ok", "log-1-busy", "log-2-ok"].map(str::to_owned);
        router
            .dispatch_backpressured(DestSignal::Logs, "svc", &log_batch(&texts))
            .await;
        wait_for(|| taken.lock().unwrap().len() == 2).await;
        assert_eq!(*taken.lock().unwrap(), ["log-0-ok", "log-2-ok"]);
        down.store(false, Ordering::Relaxed);
        wait_for(|| taken.lock().unwrap().len() == 3).await;
        router.shutdown().await;
        server.abort();
        assert_eq!(
            *taken.lock().unwrap(),
            ["log-0-ok", "log-2-ok", "log-1-busy"]
        );
    }

    #[tokio::test]
    async fn databricks_oversized_split_retries_only_failed_half_without_loss_or_duplicates() {
        let env_var = ["CARGO_PKG_NAME", "PATH", "HOME", "USER"]
            .into_iter()
            .find(|k| std::env::var(k).is_ok_and(|v| !v.trim().is_empty()))
            .unwrap();
        let delivered = Arc::new(Mutex::new(Vec::<String>::new()));
        let ingest_hits = Arc::new(AtomicUsize::new(0));
        let (del_srv, hits_srv) = (Arc::clone(&delivered), Arc::clone(&ingest_hits));
        let (addr, server) = spawn_answering(move |head, body| {
            if head.uri.path() == "/oidc/v1/token" {
                return (
                    200,
                    r#"{"access_token":"dbx-tok-1","expires_in":3600}"#.to_owned(),
                );
            }
            let hit = hits_srv.fetch_add(1, Ordering::SeqCst);
            if hit == 1 {
                return (503, "busy".to_owned());
            }
            let labels: Vec<String> = extract_otlp_logs(body)
                .into_iter()
                .map(|log| log.body.split(' ').next().unwrap_or_default().to_owned())
                .collect();
            del_srv.lock().unwrap().extend(labels);
            (200, String::new())
        })
        .await;

        let router = DestinationRouter::spawn(&DestinationsConfig {
            enabled: true,
            destinations: vec![DestinationConfig {
                name: "dbx".to_owned(),
                kind: DestinationKind::Databricks,
                endpoint: format!("http://{addr}"),
                table: "main.telemetry.hallow".to_owned(),
                oauth_token_url: format!("http://{addr}"),
                oauth_client_id: "sp-id".to_owned(),
                oauth_client_secret_env: env_var.to_owned(),
                compression: "none".to_owned(),
                max_retries: 0,
                batch_max_rows: 1,
                concurrency: 1,
                circuit_breaker_failures: 0,
                max_queue_bytes: 32 * 1024 * 1024,
                ..Default::default()
            }],
            routes: Vec::new(),
        })
        .unwrap();

        // 200 records x 60 KB (~12 MB) exceeds Databricks's 10 MB uncompressed cap and splits.
        let pad = "x".repeat(60_000);
        let texts: Vec<String> = (0..200).map(|i| format!("dbx-{i:03} {pad}")).collect();
        let batch = log_batch(&texts);
        assert!(batch.len() > 10_000_000);

        router
            .dispatch_backpressured(DestSignal::Logs, "svc-a", &batch)
            .await;
        wait_for(|| {
            ingest_hits.load(Ordering::SeqCst) >= 3 && delivered.lock().unwrap().len() > 100
        })
        .await;
        router.shutdown().await;
        server.abort();

        let metrics = router.dest_metrics("dbx").unwrap();
        let mut got = delivered.lock().unwrap().clone();
        assert_eq!(
            got.len(),
            200,
            "every record delivered once without duplicates or drops"
        );
        got.sort();
        let expected: Vec<String> = (0..200).map(|i| format!("dbx-{i:03}")).collect();
        assert_eq!(got, expected);
        assert_eq!(metrics.events_sent.load(Ordering::Relaxed), 200);
        assert_eq!(metrics.dropped_events.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn otlp_partial_success_counts_sent_and_dropped_for_all_signals() {
        let (addr, server) = spawn_answering(move |head, _| match head.uri.path() {
            "/v1/logs" => (
                200,
                r#"{"partialSuccess":{"rejectedLogRecords":2,"errorMessage":"bad logs"}}"#
                    .to_owned(),
            ),
            "/v1/traces" => (
                200,
                r#"{"partialSuccess":{"rejectedSpans":"2","errorMessage":"bad spans"}}"#.to_owned(),
            ),
            "/v1/metrics" => (200, "\x0a\x0a\x08\x03\x12\x06bad pt".to_owned()),
            _ => (404, String::new()),
        })
        .await;

        let router = DestinationRouter::spawn(&DestinationsConfig {
            enabled: true,
            destinations: vec![DestinationConfig {
                name: "otlp".to_owned(),
                kind: DestinationKind::OtlpHttp,
                endpoint: format!("http://{addr}"),
                max_retries: 0,
                batch_max_rows: 1,
                concurrency: 1,
                ..Default::default()
            }],
            routes: Vec::new(),
        })
        .unwrap();

        let logs = log_batch(&(0..5).map(|i| format!("log-{i}")).collect::<Vec<_>>());

        let mut span = Vec::new();
        crate::wire::append_len_field(1, &[1u8; 16], &mut span);
        crate::wire::append_len_field(2, &[2u8; 8], &mut span);
        crate::wire::append_len_field(5, b"op", &mut span);
        let mut scope_spans = Vec::new();
        for _ in 0..4 {
            crate::wire::append_len_field(2, &span, &mut scope_spans);
        }
        let mut res_spans = Vec::new();
        crate::wire::append_len_field(2, &scope_spans, &mut res_spans);
        let mut traces = Vec::new();
        crate::wire::append_len_field(1, &res_spans, &mut traces);

        let mut scope_metrics = Vec::new();
        for field in [5u32, 7, 9, 10, 11] {
            let mut container = Vec::new();
            crate::wire::append_len_field(1, b"", &mut container);
            let mut metric = Vec::new();
            crate::wire::append_len_field(1, b"m", &mut metric);
            crate::wire::append_len_field(field, &container, &mut metric);
            crate::wire::append_len_field(2, &metric, &mut scope_metrics);
        }
        let mut res_metrics = Vec::new();
        crate::wire::append_len_field(2, &scope_metrics, &mut res_metrics);
        let mut metrics_wire = Vec::new();
        crate::wire::append_len_field(1, &res_metrics, &mut metrics_wire);

        router
            .dispatch_backpressured(DestSignal::Logs, "svc-a", &logs)
            .await;
        router
            .dispatch_backpressured(DestSignal::Traces, "svc-a", &Bytes::from(traces))
            .await;
        router
            .dispatch_backpressured(DestSignal::Metrics, "svc-a", &Bytes::from(metrics_wire))
            .await;
        router.shutdown().await;
        server.abort();

        let m = router.dest_metrics("otlp").unwrap();
        // (5 - 2) logs + (4 - 2) spans + (5 - 3) metric data points = 7 sent, 7 dropped.
        assert_eq!(m.events_sent.load(Ordering::Relaxed), 7);
        assert_eq!(m.dropped_events.load(Ordering::Relaxed), 7);
    }
}
