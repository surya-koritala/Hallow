//! Deterministic OTLP load/outage-storm generator (`hallow-benchgen`) and
//! ground-truth OTLP sink verifying exact error/slow-tail recall and RED metric counts.

use crate::cardinality::{SyntheticDataPoint, encode_synthetic_metrics_batch};
use crate::config::ExportProtocol;
use crate::framer::encode_grpc_frame;
use crate::logs::encode_synthetic_logs_batch;
use crate::sources::{mini_json, unix_now_ns};
use crate::wire::{
    STATUS_ERROR, STATUS_OK, append_len_field, encode_varint, scan_export_logs_request,
    scan_export_metrics_request, scan_export_trace_request,
};
use bytes::{BufMut, Bytes, BytesMut};
use clap::Parser;
use flate2::Compression;
use flate2::write::GzEncoder;
use http::header::{CONTENT_ENCODING, CONTENT_TYPE, HeaderValue};
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::client::legacy::{Client, connect::HttpConnector};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use memchr::memmem;
use std::collections::{BTreeMap, HashSet};
use std::convert::Infallible;
use std::ffi::OsString;
use std::fmt::Write as FmtWrite;
use std::io::Write;
use std::net::SocketAddr;
use std::pin::Pin;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;

const WIRE_VARINT: u8 = 0;
const WIRE_I64: u8 = 1;

/// Wire payload compression mode for `hallow-benchgen`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum BenchCompression {
    #[default]
    None,
    Gzip,
    Zstd,
}

impl BenchCompression {
    fn header_value(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Gzip => Some("gzip"),
            Self::Zstd => Some("zstd"),
        }
    }

    fn encode_payload(self, raw: &Bytes) -> Bytes {
        match self {
            Self::None => raw.clone(),
            Self::Gzip => {
                let mut enc =
                    GzEncoder::new(Vec::with_capacity(raw.len() / 2), Compression::fast());
                let _ = enc.write_all(raw);
                Bytes::from(enc.finish().unwrap_or_default())
            }
            Self::Zstd => {
                Bytes::from(zstd::stream::encode_all(raw.as_ref(), 1).unwrap_or_default())
            }
        }
    }

    fn encode_wire(self, protocol: ExportProtocol, raw: &Bytes) -> (Bytes, &'static str) {
        let encoded = self.encode_payload(raw);
        match protocol {
            ExportProtocol::Http => (encoded, "application/x-protobuf"),
            ExportProtocol::Grpc => {
                if self == Self::None {
                    (encode_grpc_frame(&encoded), "application/grpc")
                } else {
                    let mut buf = BytesMut::with_capacity(5 + encoded.len());
                    buf.put_u8(1);
                    #[allow(clippy::cast_possible_truncation)]
                    buf.put_u32(encoded.len() as u32);
                    buf.put_slice(&encoded);
                    (buf.freeze(), "application/grpc")
                }
            }
        }
    }
}

/// Configuration for a deterministic OTLP load + outage-burst benchmark run.
#[derive(Debug, Clone)]
pub struct BenchParams {
    pub target_url: String,
    pub protocol: ExportProtocol,
    pub total_traces: u64,
    pub spans_per_trace: u32,
    pub spans_per_batch: usize,
    pub concurrency: usize,
    pub error_rate: f64,
    pub slow_rate: f64,
    pub seed: u64,
    pub span_padding_bytes: usize,
}

impl Default for BenchParams {
    fn default() -> Self {
        Self {
            target_url: "http://127.0.0.1:4318".to_owned(),
            protocol: ExportProtocol::Http,
            total_traces: 10_000,
            spans_per_trace: 4,
            spans_per_batch: 256,
            concurrency: 4,
            error_rate: 0.02,
            slow_rate: 0.01,
            seed: 42,
            span_padding_bytes: 128,
        }
    }
}

/// Deterministic ground-truth accounting produced during traffic generation.
#[derive(Debug, Default)]
pub struct GroundTruthGenerated {
    pub total_spans_sent: u64,
    pub total_traces_sent: u64,
    pub total_batches_sent: u64,
    pub backpressure_retries: u64,
    pub failed_requests: u64,
    pub error_trace_ids: HashSet<[u8; 16]>,
    pub slow_trace_ids: HashSet<[u8; 16]>,
    pub latencies_us: Vec<u64>,
    pub elapsed_ms: u64,
}

/// Final benchmark report combining generator metrics + ground-truth sink verification.
#[derive(Debug, Clone)]
pub struct BenchReport {
    pub seed: u64,
    pub protocol: &'static str,
    pub total_traces_sent: u64,
    pub total_spans_sent: u64,
    pub total_batches_sent: u64,
    pub backpressure_retries: u64,
    pub failed_requests: u64,
    pub elapsed_ms: u64,
    pub throughput_spans_per_sec: f64,
    pub latency_p50_us: u64,
    pub latency_p95_us: u64,
    pub latency_p99_us: u64,
    pub latency_p999_us: u64,
    pub expected_error_traces: usize,
    pub recalled_error_traces: usize,
    pub error_recall_pct: f64,
    pub expected_slow_traces: usize,
    pub recalled_slow_traces: usize,
    pub slow_recall_pct: f64,
    pub sink_received_spans: u64,
    pub sink_received_unique_traces: usize,
    pub sink_received_metric_batches: u64,
    pub hot_span_reduction_pct: f64,
}

impl BenchReport {
    /// Serialize the report as clean, deterministic JSON without extra crates.
    pub fn to_json(&self) -> String {
        format!(
            concat!(
                "{{\n",
                "  \"seed\": {},\n",
                "  \"protocol\": \"{}\",\n",
                "  \"total_traces_sent\": {},\n",
                "  \"total_spans_sent\": {},\n",
                "  \"total_batches_sent\": {},\n",
                "  \"backpressure_retries\": {},\n",
                "  \"failed_requests\": {},\n",
                "  \"elapsed_ms\": {},\n",
                "  \"throughput_spans_per_sec\": {:.1},\n",
                "  \"latency_p50_us\": {},\n",
                "  \"latency_p95_us\": {},\n",
                "  \"latency_p99_us\": {},\n",
                "  \"latency_p999_us\": {},\n",
                "  \"expected_error_traces\": {},\n",
                "  \"recalled_error_traces\": {},\n",
                "  \"error_recall_pct\": {:.2},\n",
                "  \"expected_slow_traces\": {},\n",
                "  \"recalled_slow_traces\": {},\n",
                "  \"slow_recall_pct\": {:.2},\n",
                "  \"sink_received_spans\": {},\n",
                "  \"sink_received_unique_traces\": {},\n",
                "  \"sink_received_metric_batches\": {},\n",
                "  \"hot_span_reduction_pct\": {:.2}\n",
                "}}"
            ),
            self.seed,
            self.protocol,
            self.total_traces_sent,
            self.total_spans_sent,
            self.total_batches_sent,
            self.backpressure_retries,
            self.failed_requests,
            self.elapsed_ms,
            self.throughput_spans_per_sec,
            self.latency_p50_us,
            self.latency_p95_us,
            self.latency_p99_us,
            self.latency_p999_us,
            self.expected_error_traces,
            self.recalled_error_traces,
            self.error_recall_pct,
            self.expected_slow_traces,
            self.recalled_slow_traces,
            self.slow_recall_pct,
            self.sink_received_spans,
            self.sink_received_unique_traces,
            self.sink_received_metric_batches,
            self.hot_span_reduction_pct,
        )
    }
}

const MAX_SEQ_BITSET_BITS: u64 = 100_000_000;
const DEFAULT_SEQ_BITSET_BITS: u64 = 1_048_576;

/// Zero-allocation scanner for `ClickHouse` native `RowBinary` rows matching Hallow's schema:
/// `(timestamp_ns: u64 LE, severity_num: u8, severity: String, service: String, body: String)`.
///
/// Validates truncation, unsigned `LEB128` varint overflow, and UTF-8 string columns,
/// invoking `on_row(severity_text, service_name, body)` for every row.
///
/// # Errors
/// Returns a descriptive error string if the buffer is truncated, contains an overflowing
/// `LEB128` length prefix, or holds invalid UTF-8 bytes in any `String` column.
pub fn scan_clickhouse_row_binary(
    raw: &[u8],
    mut on_row: impl FnMut(&[u8], &[u8], &[u8]),
) -> Result<u64, String> {
    let mut pos = 0usize;
    let mut rows = 0u64;
    while pos < raw.len() {
        let ts_end = pos
            .checked_add(8)
            .ok_or_else(|| "RowBinary offset overflow reading timestamp_ns".to_owned())?;
        if ts_end > raw.len() {
            return Err("truncated RowBinary row: missing timestamp_ns".to_owned());
        }
        pos = ts_end;

        if pos >= raw.len() {
            return Err("truncated RowBinary row: missing severity_num".to_owned());
        }
        pos += 1;

        let severity = read_row_binary_string(raw, &mut pos, "severity")?;
        let service = read_row_binary_string(raw, &mut pos, "service")?;
        let body = read_row_binary_string(raw, &mut pos, "body")?;
        on_row(severity, service, body);
        rows += 1;
    }
    Ok(rows)
}

fn read_row_binary_string<'a>(
    raw: &'a [u8],
    pos: &mut usize,
    col: &str,
) -> Result<&'a [u8], String> {
    let len_u64 = read_row_binary_leb128(raw, pos, col)?;
    let len = usize::try_from(len_u64)
        .map_err(|_| format!("RowBinary string length overflow in column {col}"))?;
    let end = pos
        .checked_add(len)
        .ok_or_else(|| format!("RowBinary offset overflow in column {col}"))?;
    let slice = raw
        .get(*pos..end)
        .ok_or_else(|| format!("truncated RowBinary string in column {col}"))?;
    *pos = end;
    if std::str::from_utf8(slice).is_err() {
        return Err(format!("invalid UTF-8 in RowBinary column {col}"));
    }
    Ok(slice)
}

fn read_row_binary_leb128(raw: &[u8], pos: &mut usize, col: &str) -> Result<u64, String> {
    let mut value = 0u64;
    let mut shift = 0u32;
    for i in 0..10 {
        let &byte = raw
            .get(*pos)
            .ok_or_else(|| format!("truncated RowBinary LEB128 length in column {col}"))?;
        *pos += 1;
        if i == 9 && byte > 0x01 {
            return Err(format!("RowBinary LEB128 overflow in column {col}"));
        }
        value |= u64::from(byte & 0x7F) << shift;
        if (byte & 0x80) == 0 {
            return Ok(value);
        }
        shift += 7;
    }
    Err(format!("RowBinary LEB128 overflow in column {col}"))
}

/// Map a sink request `(path, query)` to a deterministic destination key.
pub fn dest_key_for_uri(path: &str, query: Option<&str>) -> String {
    if let Some(rest) = path.strip_prefix("/dest/") {
        let name = rest.split('/').next().unwrap_or("");
        if !name.is_empty() {
            return name.to_owned();
        }
    }
    if path == "/services/collector" || path.starts_with("/services/collector/") {
        return "splunk_hec".to_owned();
    }
    if path == "/clickhouse" || path.starts_with("/clickhouse/") {
        return "clickhouse".to_owned();
    }
    if path == "/"
        && query.is_some_and(|q| {
            contains_ascii_ignore_case(q.as_bytes(), b"insert")
                || contains_ascii_ignore_case(q.as_bytes(), b"format")
        })
    {
        return "clickhouse".to_owned();
    }
    "default".to_owned()
}

fn contains_ascii_ignore_case(haystack: &[u8], needle_lower: &[u8]) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if haystack.len() < needle_lower.len() {
        return false;
    }
    haystack
        .windows(needle_lower.len())
        .any(|w| w.eq_ignore_ascii_case(needle_lower))
}

#[derive(Debug, Default)]
struct SeqTracker {
    enabled: bool,
    expected_seqs: u64,
    bit_cap: u64,
    bitset: Vec<u64>,
    overflow: HashSet<u64>,
    unique_seqs: u64,
    unique_in_range: u64,
    duplicate_seqs: u64,
}

impl SeqTracker {
    fn new(enabled: bool, expected_seqs: u64) -> Self {
        if !enabled {
            return Self::default();
        }
        let target_bits = if expected_seqs > 0 {
            expected_seqs.min(MAX_SEQ_BITSET_BITS)
        } else {
            DEFAULT_SEQ_BITSET_BITS
        };
        let words = usize::try_from(target_bits.div_ceil(64)).unwrap_or(0);
        let bit_cap = (words as u64).saturating_mul(64);
        Self {
            enabled: true,
            expected_seqs,
            bit_cap,
            bitset: vec![0u64; words],
            overflow: HashSet::new(),
            unique_seqs: 0,
            unique_in_range: 0,
            duplicate_seqs: 0,
        }
    }

    fn record_batch(&mut self, seqs: &[u64]) {
        if !self.enabled {
            return;
        }
        for &seq in seqs {
            let is_new = if seq < self.bit_cap {
                let word_idx = usize::try_from(seq >> 6).unwrap_or(usize::MAX);
                let mask = 1u64 << (seq & 63);
                if let Some(word) = self.bitset.get_mut(word_idx) {
                    if (*word & mask) == 0 {
                        *word |= mask;
                        true
                    } else {
                        false
                    }
                } else {
                    self.overflow.insert(seq)
                }
            } else {
                self.overflow.insert(seq)
            };
            if is_new {
                self.unique_seqs += 1;
                if self.expected_seqs > 0 && seq < self.expected_seqs {
                    self.unique_in_range += 1;
                }
            } else {
                self.duplicate_seqs += 1;
            }
        }
    }

    fn counts(&self) -> (u64, u64, u64) {
        let missing = if self.enabled && self.expected_seqs > 0 {
            self.expected_seqs.saturating_sub(self.unique_in_range)
        } else {
            0
        };
        (self.unique_seqs, self.duplicate_seqs, missing)
    }
}

#[derive(Debug)]
struct DestSinkState {
    batches: AtomicU64,
    records: AtomicU64,
    bytes: AtomicU64,
    raw_pii_leaks: AtomicU64,
    first_receipt_ns: AtomicU64,
    last_receipt_ns: AtomicU64,
    seq_tracker: Mutex<SeqTracker>,
}

impl DestSinkState {
    fn new(track_seqs: bool, expected_seqs: u64) -> Self {
        Self {
            batches: AtomicU64::new(0),
            records: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
            raw_pii_leaks: AtomicU64::new(0),
            first_receipt_ns: AtomicU64::new(0),
            last_receipt_ns: AtomicU64::new(0),
            seq_tracker: Mutex::new(SeqTracker::new(track_seqs, expected_seqs)),
        }
    }

    fn snapshot(&self) -> DestSinkSnapshot {
        let (unique_seqs, duplicate_seqs, missing_seqs) =
            self.seq_tracker.lock().map_or((0, 0, 0), |g| g.counts());
        DestSinkSnapshot {
            batches: self.batches.load(Ordering::Relaxed),
            records: self.records.load(Ordering::Relaxed),
            bytes: self.bytes.load(Ordering::Relaxed),
            raw_pii_leaks: self.raw_pii_leaks.load(Ordering::Relaxed),
            first_receipt_ns: self.first_receipt_ns.load(Ordering::Relaxed),
            last_receipt_ns: self.last_receipt_ns.load(Ordering::Relaxed),
            unique_seqs,
            duplicate_seqs,
            missing_seqs,
        }
    }
}

/// Per-destination ground-truth sink observations.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DestSinkSnapshot {
    pub batches: u64,
    pub records: u64,
    pub bytes: u64,
    pub raw_pii_leaks: u64,
    pub first_receipt_ns: u64,
    pub last_receipt_ns: u64,
    pub unique_seqs: u64,
    pub duplicate_seqs: u64,
    pub missing_seqs: u64,
}

/// Ground-truth OTLP HTTP + HTTP/2 gRPC sink that records every received trace ID, span count,
/// and per-destination log delivery metrics (JSON, `RowBinary`, OTLP, PII checks, seq tracking).
#[derive(Debug)]
pub struct GroundTruthSink {
    pub addr: SocketAddr,
    state: Arc<SinkState>,
    shutdown_tx: Option<watch::Sender<bool>>,
    task: Option<JoinHandle<()>>,
}

#[derive(Debug, Default)]
struct SinkState {
    trace_ids: Mutex<HashSet<[u8; 16]>>,
    spans: AtomicU64,
    trace_batches: AtomicU64,
    metric_batches: AtomicU64,
    metric_datapoints: AtomicU64,
    metric_overflow_attrs: AtomicU64,
    healthy_metric_datapoints: AtomicU64,
    metric_label_values: Mutex<BTreeMap<(String, String), HashSet<u64>>>,
    log_batches: AtomicU64,
    log_records: AtomicU64,
    log_bytes: AtomicU64,
    raw_pii_leaks: AtomicU64,
    first_receipt_ns: AtomicU64,
    last_receipt_ns: AtomicU64,
    destinations: Mutex<BTreeMap<String, Arc<DestSinkState>>>,
    track_seqs: AtomicBool,
    expected_seqs: AtomicU64,
    initial_track_seqs: bool,
    initial_expected_seqs: u64,
    default_delay_ms: AtomicU64,
    has_dest_delays: AtomicBool,
    dest_delays_ms: Mutex<BTreeMap<String, u64>>,
}

impl SinkState {
    fn with_options(delay_ms: u64, track_seqs: bool, expected_seqs: u64) -> Self {
        Self {
            track_seqs: AtomicBool::new(track_seqs),
            expected_seqs: AtomicU64::new(expected_seqs),
            initial_track_seqs: track_seqs,
            initial_expected_seqs: expected_seqs,
            default_delay_ms: AtomicU64::new(delay_ms),
            ..Self::default()
        }
    }

    fn get_or_create_dest(&self, key: &str) -> Arc<DestSinkState> {
        if let Ok(mut guard) = self.destinations.lock() {
            if let Some(existing) = guard.get(key) {
                return Arc::clone(existing);
            }
            let dest = Arc::new(DestSinkState::new(
                self.track_seqs.load(Ordering::Relaxed),
                self.expected_seqs.load(Ordering::Relaxed),
            ));
            guard.insert(key.to_owned(), Arc::clone(&dest));
            return dest;
        }
        Arc::new(DestSinkState::new(
            self.track_seqs.load(Ordering::Relaxed),
            self.expected_seqs.load(Ordering::Relaxed),
        ))
    }

    fn delay_ms_for(&self, dest_key: &str) -> u64 {
        if self.has_dest_delays.load(Ordering::Relaxed)
            && let Ok(guard) = self.dest_delays_ms.lock()
            && let Some(&ms) = guard.get(dest_key)
        {
            return ms;
        }
        self.default_delay_ms.load(Ordering::Relaxed)
    }

    fn reset(&self, query: Option<&str>) {
        self.spans.store(0, Ordering::Relaxed);
        self.trace_batches.store(0, Ordering::Relaxed);
        self.metric_batches.store(0, Ordering::Relaxed);
        self.metric_datapoints.store(0, Ordering::Relaxed);
        self.metric_overflow_attrs.store(0, Ordering::Relaxed);
        self.healthy_metric_datapoints.store(0, Ordering::Relaxed);
        self.log_batches.store(0, Ordering::Relaxed);
        self.log_records.store(0, Ordering::Relaxed);
        self.log_bytes.store(0, Ordering::Relaxed);
        self.raw_pii_leaks.store(0, Ordering::Relaxed);
        self.first_receipt_ns.store(0, Ordering::Relaxed);
        self.last_receipt_ns.store(0, Ordering::Relaxed);
        if let Ok(mut g) = self.trace_ids.lock() {
            g.clear();
        }
        if let Ok(mut g) = self.metric_label_values.lock() {
            g.clear();
        }
        if let Ok(mut g) = self.destinations.lock() {
            g.clear();
        }

        let mut saw_track_seqs = false;
        let mut saw_expected_seqs = false;
        let mut saw_delay_ms: Option<u64> = None;
        let mut dest_delay_updates: Vec<(String, u64)> = Vec::new();

        if let Some(q) = query {
            for pair in q.split('&') {
                let Some((k, v)) = pair.split_once('=') else {
                    continue;
                };
                match k {
                    "track_seqs" => {
                        saw_track_seqs = true;
                        let on = matches!(v, "1" | "true" | "TRUE" | "yes");
                        self.track_seqs.store(on, Ordering::Relaxed);
                    }
                    "expected_seqs" => {
                        if let Ok(n) = v.parse::<u64>() {
                            saw_expected_seqs = true;
                            self.expected_seqs.store(n, Ordering::Relaxed);
                        }
                    }
                    "delay_ms" => {
                        if let Ok(ms) = v.parse::<u64>() {
                            saw_delay_ms = Some(ms);
                        }
                    }
                    "dest_delay" => {
                        let split = v
                            .split_once(':')
                            .or_else(|| v.split_once("%3A"))
                            .or_else(|| v.split_once("%3a"));
                        if let Some((dest, ms_str)) = split
                            && !dest.is_empty()
                            && let Ok(ms) = ms_str.parse::<u64>()
                        {
                            dest_delay_updates.push((dest.to_owned(), ms));
                        }
                    }
                    _ => {}
                }
            }
        }

        if !saw_track_seqs {
            self.track_seqs
                .store(self.initial_track_seqs, Ordering::Relaxed);
        }
        if !saw_expected_seqs {
            self.expected_seqs
                .store(self.initial_expected_seqs, Ordering::Relaxed);
        }
        if let Some(ms) = saw_delay_ms {
            self.default_delay_ms.store(ms, Ordering::Relaxed);
            if ms == 0 && dest_delay_updates.is_empty() {
                if let Ok(mut g) = self.dest_delays_ms.lock() {
                    g.clear();
                }
                self.has_dest_delays.store(false, Ordering::Relaxed);
            }
        }
        if !dest_delay_updates.is_empty()
            && let Ok(mut g) = self.dest_delays_ms.lock()
        {
            for (dest, ms) in dest_delay_updates {
                if ms == 0 {
                    g.remove(&dest);
                } else {
                    g.insert(dest, ms);
                }
            }
            self.has_dest_delays.store(!g.is_empty(), Ordering::Relaxed);
        }
    }

    fn destinations_snapshot(&self) -> BTreeMap<String, DestSinkSnapshot> {
        let entries: Vec<(String, Arc<DestSinkState>)> = self
            .destinations
            .lock()
            .map(|g| g.iter().map(|(k, v)| (k.clone(), Arc::clone(v))).collect())
            .unwrap_or_default();
        entries
            .into_iter()
            .map(|(k, v)| (k, v.snapshot()))
            .collect()
    }

    fn render_stats_json(&self) -> String {
        let now_ns = unix_now_ns();
        let dests = self.destinations_snapshot();
        let mut out = String::with_capacity(256 + dests.len() * 192);
        let _ = write!(
            out,
            "{{\"spans\":{},\"trace_batches\":{},\"metric_batches\":{},\"metric_datapoints\":{},\"log_batches\":{},\"log_records\":{},\"log_bytes\":{},\"raw_pii_leaks\":{},\"now_ns\":{},\"first_receipt_ns\":{},\"last_receipt_ns\":{},\"destinations\":{{",
            self.spans.load(Ordering::Relaxed),
            self.trace_batches.load(Ordering::Relaxed),
            self.metric_batches.load(Ordering::Relaxed),
            self.metric_datapoints.load(Ordering::Relaxed),
            self.log_batches.load(Ordering::Relaxed),
            self.log_records.load(Ordering::Relaxed),
            self.log_bytes.load(Ordering::Relaxed),
            self.raw_pii_leaks.load(Ordering::Relaxed),
            now_ns,
            self.first_receipt_ns.load(Ordering::Relaxed),
            self.last_receipt_ns.load(Ordering::Relaxed),
        );
        for (i, (name, d)) in dests.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_json_escaped(&mut out, name);
            let _ = write!(
                out,
                ":{{\"batches\":{},\"records\":{},\"bytes\":{},\"raw_pii_leaks\":{},\"first_receipt_ns\":{},\"last_receipt_ns\":{},\"unique_seqs\":{},\"duplicate_seqs\":{},\"missing_seqs\":{}}}",
                d.batches,
                d.records,
                d.bytes,
                d.raw_pii_leaks,
                d.first_receipt_ns,
                d.last_receipt_ns,
                d.unique_seqs,
                d.duplicate_seqs,
                d.missing_seqs,
            );
        }
        out.push_str("}}");
        out
    }

    fn render_snapshot_text(&self) -> String {
        let mut out = String::with_capacity(512);
        let _ = writeln!(out, "received_spans={}", self.spans.load(Ordering::Relaxed));
        let _ = writeln!(
            out,
            "received_trace_batches={}",
            self.trace_batches.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "received_metric_batches={}",
            self.metric_batches.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "received_metric_datapoints={}",
            self.metric_datapoints.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "received_metric_overflow_attrs={}",
            self.metric_overflow_attrs.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "received_healthy_metric_datapoints={}",
            self.healthy_metric_datapoints.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "received_log_batches={}",
            self.log_batches.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "received_log_records={}",
            self.log_records.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "received_log_bytes={}",
            self.log_bytes.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "raw_pii_leaks={}",
            self.raw_pii_leaks.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "first_receipt_ns={}",
            self.first_receipt_ns.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "last_receipt_ns={}",
            self.last_receipt_ns.load(Ordering::Relaxed)
        );
        if let Ok(ids) = self.trace_ids.lock() {
            for tid in ids.iter() {
                out.push_str("trace_id=");
                for b in tid {
                    let _ = write!(out, "{b:02x}");
                }
                out.push('\n');
            }
        }
        out
    }
}

fn push_json_escaped(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Snapshot of ground-truth sink observations.
#[derive(Debug, Clone)]
pub struct SinkSnapshot {
    pub received_trace_ids: HashSet<[u8; 16]>,
    pub received_spans: u64,
    pub received_trace_batches: u64,
    pub received_metric_batches: u64,
    pub received_metric_datapoints: u64,
    pub received_metric_overflow_attrs: u64,
    pub received_healthy_metric_datapoints: u64,
    pub received_metric_label_cardinalities: BTreeMap<(String, String), usize>,
    pub received_log_batches: u64,
    pub received_log_records: u64,
    pub received_log_bytes: u64,
    pub raw_pii_leaks: u64,
    pub first_receipt_ns: u64,
    pub last_receipt_ns: u64,
    pub destinations: BTreeMap<String, DestSinkSnapshot>,
}

impl GroundTruthSink {
    /// Start a live ground-truth sink on `bind_addr` (supports both HTTP/1.1 & HTTP/2 gRPC).
    ///
    /// # Errors
    /// Returns an `std::io::Error` if binding fails.
    pub async fn start(bind_addr: SocketAddr) -> std::io::Result<Self> {
        Self::start_with_options(bind_addr, 0, false, 0).await
    }

    /// Start a live ground-truth sink with optional per-request delay and sequence integrity tracking.
    ///
    /// # Errors
    /// Returns an `std::io::Error` if binding fails.
    pub async fn start_with_options(
        bind_addr: SocketAddr,
        delay_ms: u64,
        track_seqs: bool,
        expected_seqs: u64,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind(bind_addr).await?;
        let addr = listener.local_addr()?;
        let state = Arc::new(SinkState::with_options(delay_ms, track_seqs, expected_seqs));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let task_state = Arc::clone(&state);
        let task = tokio::spawn(async move {
            let mut conns: Vec<JoinHandle<()>> = Vec::new();
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { continue };
                        let _ = stream.set_nodelay(true);
                        let st = Arc::clone(&task_state);
                        conns.retain(|h| !h.is_finished());
                        conns.push(tokio::spawn(async move {
                            let svc = service_fn(move |req| {
                                handle_sink_request(req, Arc::clone(&st))
                            });
                            let _ = AutoServerBuilder::new(TokioExecutor::new())
                                .serve_connection(TokioIo::new(stream), svc)
                                .await;
                        }));
                    }
                }
            }
            for c in conns {
                c.abort();
            }
        });

        Ok(Self {
            addr,
            state,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        })
    }

    /// Snapshot all currently recorded unique trace IDs, counts, timestamps, and per-destination metrics.
    pub fn snapshot(&self) -> SinkSnapshot {
        let set = self
            .state
            .trace_ids
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        let label_cards = self
            .state
            .metric_label_values
            .lock()
            .map(|g| {
                g.iter()
                    .map(|(k, vals)| (k.clone(), vals.len()))
                    .collect::<BTreeMap<_, _>>()
            })
            .unwrap_or_default();
        SinkSnapshot {
            received_trace_ids: set,
            received_spans: self.state.spans.load(Ordering::Relaxed),
            received_trace_batches: self.state.trace_batches.load(Ordering::Relaxed),
            received_metric_batches: self.state.metric_batches.load(Ordering::Relaxed),
            received_metric_datapoints: self.state.metric_datapoints.load(Ordering::Relaxed),
            received_metric_overflow_attrs: self
                .state
                .metric_overflow_attrs
                .load(Ordering::Relaxed),
            received_healthy_metric_datapoints: self
                .state
                .healthy_metric_datapoints
                .load(Ordering::Relaxed),
            received_metric_label_cardinalities: label_cards,
            received_log_batches: self.state.log_batches.load(Ordering::Relaxed),
            received_log_records: self.state.log_records.load(Ordering::Relaxed),
            received_log_bytes: self.state.log_bytes.load(Ordering::Relaxed),
            raw_pii_leaks: self.state.raw_pii_leaks.load(Ordering::Relaxed),
            first_receipt_ns: self.state.first_receipt_ns.load(Ordering::Relaxed),
            last_receipt_ns: self.state.last_receipt_ns.load(Ordering::Relaxed),
            destinations: self.state.destinations_snapshot(),
        }
    }

    /// Stop the sink server cleanly.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(t) = self.task.take() {
            let _ = t.await;
        }
    }
}

struct SinkGrpcOk {
    data: Option<Bytes>,
    trailers: Option<HeaderMap>,
}

impl SinkGrpcOk {
    fn new() -> Self {
        let mut t = HeaderMap::new();
        t.insert("grpc-status", HeaderValue::from_static("0"));
        Self {
            data: Some(Bytes::from_static(&[0, 0, 0, 0, 0])),
            trailers: Some(t),
        }
    }
}

impl Body for SinkGrpcOk {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if let Some(d) = self.data.take() {
            return Poll::Ready(Some(Ok(Frame::data(d))));
        }
        if let Some(t) = self.trailers.take() {
            return Poll::Ready(Some(Ok(Frame::trailers(t))));
        }
        Poll::Ready(None)
    }
}

fn has_pii_leak(bytes: &[u8]) -> bool {
    memmem::find(bytes, b"4111-1111-1111-1111").is_some()
        || memmem::find(bytes, b"alice@corp.com").is_some()
        || memmem::find(bytes, b"alice@example.com").is_some()
}

fn extract_seq_from_bytes(buf: &[u8]) -> Option<u64> {
    let mut offset = 0usize;
    while let Some(rel) = memmem::find(&buf[offset..], b"seq=") {
        let idx = offset + rel;
        let boundary_ok = idx == 0 || {
            let prev = buf[idx - 1];
            !(prev.is_ascii_alphanumeric() || prev == b'_')
        };
        let digits_start = idx + 4;
        if boundary_ok && digits_start < buf.len() && buf[digits_start].is_ascii_digit() {
            let mut val = 0u64;
            let mut i = digits_start;
            let mut overflow = false;
            while i < buf.len() && buf[i].is_ascii_digit() {
                if let Some(next) = val
                    .checked_mul(10)
                    .and_then(|v| v.checked_add(u64::from(buf[i] - b'0')))
                {
                    val = next;
                } else {
                    overflow = true;
                    break;
                }
                i += 1;
            }
            if !overflow {
                return Some(val);
            }
        }
        offset = idx + 4;
    }
    None
}

fn trimmed_starts_with_json(payload: &[u8]) -> bool {
    payload
        .iter()
        .find(|b| !b.is_ascii_whitespace())
        .is_some_and(|&b| b == b'[' || b == b'{')
}

fn is_log_sink_path(path: &str) -> bool {
    path.contains("LogsService")
        || path.ends_with("/v1/logs")
        || path == "/logs"
        || path == "/"
        || path.starts_with("/dest/")
        || path == "/clickhouse"
        || path.starts_with("/clickhouse/")
        || path.starts_with("/services/collector")
        || path.ends_with("/api/v2/logs")
        || path.ends_with("/loki/api/v1/push")
        || path.ends_with("/_bulk")
}

fn ingest_log_payload(
    state: &SinkState,
    dest_key: &str,
    query: Option<&str>,
    content_type: &str,
    payload: &[u8],
) {
    let track_seqs = state.track_seqs.load(Ordering::Relaxed);
    let wants_row_binary = query
        .is_some_and(|q| contains_ascii_ignore_case(q.as_bytes(), b"rowbinary"))
        || content_type
            .to_ascii_lowercase()
            .starts_with("application/octet-stream");

    let mut local_seqs: Vec<u64> = Vec::new();
    let mut records = 0u64;
    let mut pii_leaks = 0u64;

    let mut handled = false;
    if wants_row_binary {
        let mut rb_pii = 0u64;
        let mut rb_seqs: Vec<u64> = Vec::new();
        if let Ok(rows) = scan_clickhouse_row_binary(payload, |sev, svc, body| {
            if has_pii_leak(sev) || has_pii_leak(svc) || has_pii_leak(body) {
                rb_pii += 1;
            }
            if track_seqs && let Some(seq) = extract_seq_from_bytes(body) {
                rb_seqs.push(seq);
            }
        }) {
            records = rows;
            pii_leaks = rb_pii;
            local_seqs = rb_seqs;
            handled = true;
        }
    }

    if !handled {
        if has_pii_leak(payload) {
            pii_leaks = 1;
        }
        if trimmed_starts_with_json(payload) {
            records = scan_json_log_records(payload, |rec| {
                if track_seqs && let Some(seq) = extract_seq_from_bytes(rec) {
                    local_seqs.push(seq);
                }
            });
        } else if let Ok(lstats) = scan_export_logs_request(payload, |view| {
            if track_seqs && let Some(seq) = extract_seq_from_bytes(view.body) {
                local_seqs.push(seq);
            }
        }) {
            records = lstats.logs_scanned;
        }
    }

    let now_ns = unix_now_ns();
    let payload_len = payload.len() as u64;
    let dest = state.get_or_create_dest(dest_key);

    state.log_batches.fetch_add(1, Ordering::Relaxed);
    state.log_bytes.fetch_add(payload_len, Ordering::Relaxed);
    state.log_records.fetch_add(records, Ordering::Relaxed);
    if pii_leaks > 0 {
        state.raw_pii_leaks.fetch_add(pii_leaks, Ordering::Relaxed);
    }
    if records > 0 {
        let _ = state.first_receipt_ns.compare_exchange(
            0,
            now_ns,
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
        let _ =
            dest.first_receipt_ns
                .compare_exchange(0, now_ns, Ordering::Relaxed, Ordering::Relaxed);
    }
    state.last_receipt_ns.fetch_max(now_ns, Ordering::Relaxed);
    dest.last_receipt_ns.fetch_max(now_ns, Ordering::Relaxed);

    dest.batches.fetch_add(1, Ordering::Relaxed);
    dest.bytes.fetch_add(payload_len, Ordering::Relaxed);
    dest.records.fetch_add(records, Ordering::Relaxed);
    if pii_leaks > 0 {
        dest.raw_pii_leaks.fetch_add(pii_leaks, Ordering::Relaxed);
    }
    if track_seqs
        && !local_seqs.is_empty()
        && let Ok(mut tracker) = dest.seq_tracker.lock()
    {
        tracker.record_batch(&local_seqs);
    }
}

#[allow(clippy::too_many_lines)]
async fn handle_sink_request(
    req: Request<Incoming>,
    state: Arc<SinkState>,
) -> Result<Response<SinkGrpcOk>, Infallible> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let query = req.uri().query().map(str::to_owned);

    if path == "/_bench_stats" {
        let _ = req.into_body().collect().await;
        let body = state.render_stats_json();
        let mut resp = Response::new(SinkGrpcOk {
            data: Some(Bytes::from(body)),
            trailers: None,
        });
        *resp.status_mut() = StatusCode::OK;
        resp.headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        return Ok(resp);
    }
    if path == "/_bench_snapshot" {
        let _ = req.into_body().collect().await;
        let body = state.render_snapshot_text();
        let mut resp = Response::new(SinkGrpcOk {
            data: Some(Bytes::from(body)),
            trailers: None,
        });
        *resp.status_mut() = StatusCode::OK;
        resp.headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        return Ok(resp);
    }
    if path == "/_bench_reset" {
        let _ = req.into_body().collect().await;
        if method != Method::POST {
            let mut resp = Response::new(SinkGrpcOk {
                data: Some(Bytes::from_static(b"{\"error\":\"method not allowed\"}")),
                trailers: None,
            });
            *resp.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
            resp.headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            return Ok(resp);
        }
        state.reset(query.as_deref());
        let mut resp = Response::new(SinkGrpcOk {
            data: Some(Bytes::from_static(b"{\"reset\":true}")),
            trailers: None,
        });
        *resp.status_mut() = StatusCode::OK;
        resp.headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        return Ok(resp);
    }
    if path.starts_with("/fail") {
        let _ = req.into_body().collect().await;
        let mut resp = Response::new(SinkGrpcOk {
            data: Some(Bytes::new()),
            trailers: None,
        });
        *resp.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
        return Ok(resp);
    }

    let content_type = req
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let is_grpc = content_type.starts_with("application/grpc");

    let encoding = req
        .headers()
        .get(CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(str::to_ascii_lowercase);

    let dest_key = dest_key_for_uri(&path, query.as_deref());

    if let Ok(collected) = req.into_body().collect().await {
        let delay_ms = state.delay_ms_for(&dest_key);
        if delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }

        let bytes = collected.to_bytes();
        let mut decoded_buf = Vec::new();
        let payload: &[u8] = if is_grpc && bytes.len() >= 5 {
            &bytes[5..]
        } else if encoding.as_deref() == Some("gzip") {
            let mut dec = flate2::read::GzDecoder::new(bytes.as_ref());
            let _ = std::io::Read::read_to_end(&mut dec, &mut decoded_buf);
            &decoded_buf
        } else if encoding.as_deref() == Some("zstd") {
            if let Ok(mut dec) = zstd::stream::read::Decoder::new(bytes.as_ref()) {
                let _ = std::io::Read::read_to_end(&mut dec, &mut decoded_buf);
                &decoded_buf
            } else {
                &bytes[..]
            }
        } else {
            &bytes[..]
        };

        if path.contains("TraceService") || path.ends_with("/v1/traces") {
            state.trace_batches.fetch_add(1, Ordering::Relaxed);
            let mut local_ids: Vec<[u8; 16]> = Vec::new();
            let mut local_spans = 0u64;
            let _ = scan_export_trace_request(payload, |span| {
                local_ids.push(span.trace_id);
                local_spans += 1;
            });
            state.spans.fetch_add(local_spans, Ordering::Relaxed);
            if let Ok(mut guard) = state.trace_ids.lock() {
                for id in local_ids {
                    guard.insert(id);
                }
            }
        } else if path.contains("MetricsService") || path.ends_with("/v1/metrics") {
            state.metric_batches.fetch_add(1, Ordering::Relaxed);
            if trimmed_starts_with_json(payload) {
                let n = count_json_log_records(payload);
                state.metric_datapoints.fetch_add(n, Ordering::Relaxed);
            } else {
                let mut local_vals: BTreeMap<(String, String), Vec<u64>> = BTreeMap::new();
                let mut local_overflow = 0u64;
                let mut local_healthy = 0u64;
                if let Ok(mstats) = scan_export_metrics_request(payload, |lbl| {
                    if lbl.label_value_raw == b"\x0a\x0c__overflow__" {
                        local_overflow += 1;
                    }
                    if lbl.metric_name.starts_with(b"healthy.") && lbl.label_key == b"env" {
                        local_healthy += 1;
                    }
                    if lbl.label_key == b"user_id" || lbl.label_key == b"env" {
                        let key = (
                            String::from_utf8_lossy(lbl.metric_name).into_owned(),
                            String::from_utf8_lossy(lbl.label_key).into_owned(),
                        );
                        local_vals
                            .entry(key)
                            .or_default()
                            .push(lbl.label_value_hash);
                    }
                }) {
                    state
                        .metric_datapoints
                        .fetch_add(mstats.datapoints_scanned, Ordering::Relaxed);
                    if local_overflow > 0 {
                        state
                            .metric_overflow_attrs
                            .fetch_add(local_overflow, Ordering::Relaxed);
                    }
                    if local_healthy > 0 {
                        state
                            .healthy_metric_datapoints
                            .fetch_add(local_healthy, Ordering::Relaxed);
                    }
                    if !local_vals.is_empty()
                        && let Ok(mut guard) = state.metric_label_values.lock()
                    {
                        for (k, vals) in local_vals {
                            guard.entry(k).or_default().extend(vals);
                        }
                    }
                }
            }
        } else if is_log_sink_path(&path) {
            ingest_log_payload(&state, &dest_key, query.as_deref(), &content_type, payload);
        }
    }

    let mut resp = Response::new(if is_grpc {
        SinkGrpcOk::new()
    } else {
        SinkGrpcOk {
            data: Some(Bytes::new()),
            trailers: None,
        }
    });
    *resp.status_mut() = StatusCode::OK;
    if is_grpc {
        resp.headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/grpc"));
    }
    Ok(resp)
}

/// Pre-encoded OTLP trace batches and exact ground-truth error/slow trace ID sets.
#[derive(Debug, PartialEq, Eq)]
pub struct PreparedBatches {
    pub batches: Vec<(Bytes, u64)>,
    pub error_ids: HashSet<[u8; 16]>,
    pub slow_ids: HashSet<[u8; 16]>,
}

/// Pre-build deterministic multi-span OTLP `ExportTraceServiceRequest` wire batches + ground truth.
pub fn build_deterministic_batches(params: &BenchParams) -> PreparedBatches {
    let mut rng = params.seed.max(1);
    let mut error_ids = HashSet::new();
    let mut slow_ids = HashSet::new();

    let total_traces = params.total_traces;
    let spans_per_trace = params.spans_per_trace.max(1);
    let batch_cap = params.spans_per_batch.max(1);

    // Pre-build a realistic shared Resource & InstrumentationScope once.
    let resource = encode_resource(b"checkout-api", b"prod-us-east-1");
    let scope = encode_scope(b"hallow-benchgen", b"0.1");
    let padding = vec![b'x'; params.span_padding_bytes];

    // Classify every trace deterministically up front.
    let mut trace_flags: Vec<u8> = Vec::with_capacity(usize::try_from(total_traces).unwrap_or(0));
    for i in 1..=total_traces {
        let r = next_f64(&mut rng);
        let tid = deterministic_tid(params.seed, i);
        if r < params.error_rate {
            error_ids.insert(tid);
            trace_flags.push(1); // ERROR on final span of trace (tests late promotion!)
        } else if r < params.error_rate + params.slow_rate {
            slow_ids.insert(tid);
            trace_flags.push(2); // SLOW (> 2.5s)
        } else {
            trace_flags.push(0); // HEALTHY
        }
    }

    // Interleave spans across traces (round-robin by span index) so multi-span traces
    // genuinely arrive out-of-order across separate network batches just like production!
    let mut batches: Vec<(Bytes, u64)> = Vec::new();
    let mut current_spans_field2 =
        Vec::with_capacity(batch_cap * (128 + params.span_padding_bytes));
    let mut current_count = 0usize;

    for span_idx in 0..spans_per_trace {
        let is_last_span = span_idx + 1 == spans_per_trace;
        for (idx, &flag) in trace_flags.iter().enumerate() {
            let trace_num = (idx as u64) + 1;
            let tid = deterministic_tid(params.seed, trace_num);
            let sid = ((trace_num << 16) | u64::from(span_idx)).to_le_bytes();

            // Put ERROR on the *last* span of an error trace to stress late promotion!
            let span_is_error = flag == 1 && is_last_span;
            let dur_ns: u64 = if flag == 2 && is_last_span {
                3_200_000_000 // 3.2s slow tail
            } else {
                12_000_000 // 12ms nominal
            };
            let start_ns = 1_700_000_000_000_000_000u64 + u64::from(span_idx) * 15_000_000;
            let end_ns = start_ns + dur_ns;

            let raw_span = encode_synthetic_span(
                tid,
                sid,
                b"POST /v1/checkout",
                start_ns,
                end_ns,
                if span_is_error {
                    STATUS_ERROR
                } else {
                    STATUS_OK
                },
                if span_is_error { 500 } else { 200 },
                &padding,
            );
            append_len_field(2, &raw_span, &mut current_spans_field2);
            current_count += 1;

            if current_count >= batch_cap {
                let wire = wrap_trace_batch(&resource, &scope, &current_spans_field2);
                batches.push((wire, current_count as u64));
                current_spans_field2.clear();
                current_count = 0;
            }
        }
    }

    if current_count > 0 {
        let wire = wrap_trace_batch(&resource, &scope, &current_spans_field2);
        batches.push((wire, current_count as u64));
    }

    PreparedBatches {
        batches,
        error_ids,
        slow_ids,
    }
}

/// Drive pre-built OTLP batches at `params.target_url` with `params.concurrency` workers.
pub async fn run_load(params: &BenchParams) -> GroundTruthGenerated {
    run_load_compressed(params, BenchCompression::None).await
}

/// Drive pre-built (optionally pre-compressed) OTLP trace batches at `params.target_url`.
pub async fn run_load_compressed(
    params: &BenchParams,
    compression: BenchCompression,
) -> GroundTruthGenerated {
    let PreparedBatches {
        batches,
        error_ids,
        slow_ids,
    } = build_deterministic_batches(params);
    let total_batches = batches.len() as u64;
    let total_spans: u64 = batches.iter().map(|(_, c)| *c).sum();

    let protocol = params.protocol;
    let pre_encoded: Vec<Bytes> = batches
        .into_iter()
        .map(|(wire, _)| compression.encode_wire(protocol, &wire).0)
        .collect();
    let content_type = match protocol {
        ExportProtocol::Http => "application/x-protobuf",
        ExportProtocol::Grpc => "application/grpc",
    };
    let queue = Arc::new(Mutex::new(pre_encoded.into_iter()));
    let base = params.target_url.trim_end_matches('/');
    let uri = match protocol {
        ExportProtocol::Http => {
            if base.ends_with("/v1/traces") {
                base.to_owned()
            } else {
                format!("{base}/v1/traces")
            }
        }
        ExportProtocol::Grpc => {
            format!("{base}/opentelemetry.proto.collector.trace.v1.TraceService/Export")
        }
    };

    let workers = params.concurrency.max(1);
    let start = Instant::now();
    let mut handles = Vec::with_capacity(workers);

    for _ in 0..workers {
        let q = Arc::clone(&queue);
        let uri = uri.clone();
        handles.push(tokio::spawn(async move {
            let mut connector = HttpConnector::new();
            connector.set_nodelay(true);
            let mut builder = Client::builder(TokioExecutor::new());
            if protocol == ExportProtocol::Grpc {
                builder.http2_only(true);
            }
            let client: Client<HttpConnector, Full<Bytes>> = builder.build(connector);

            let mut local_lat_us = Vec::new();
            let mut local_bp_retries = 0u64;
            let mut local_failed = 0u64;

            loop {
                let next_batch = {
                    let Ok(mut guard) = q.lock() else { break };
                    guard.next()
                };
                let Some(body) = next_batch else {
                    break;
                };

                match send_bench_batch(
                    &client,
                    &uri,
                    protocol,
                    content_type,
                    compression,
                    &body,
                    &mut local_bp_retries,
                )
                .await
                {
                    Some(us) => local_lat_us.push(us),
                    None => local_failed += 1,
                }
            }
            (local_lat_us, local_bp_retries, local_failed)
        }));
    }

    let mut all_latencies = Vec::new();
    let mut backpressure_retries = 0u64;
    let mut failed_requests = 0u64;
    for h in handles {
        if let Ok((lats, bp, fails)) = h.await {
            all_latencies.extend(lats);
            backpressure_retries += bp;
            failed_requests += fails;
        }
    }
    let elapsed_ms = u64::try_from(start.elapsed().as_millis())
        .unwrap_or(1)
        .max(1);

    GroundTruthGenerated {
        total_spans_sent: total_spans,
        total_traces_sent: params.total_traces,
        total_batches_sent: total_batches,
        backpressure_retries,
        failed_requests,
        error_trace_ids: error_ids,
        slow_trace_ids: slow_ids,
        latencies_us: all_latencies,
        elapsed_ms,
    }
}

async fn send_bench_batch(
    client: &Client<HttpConnector, Full<Bytes>>,
    uri: &str,
    protocol: ExportProtocol,
    content_type: &'static str,
    compression: BenchCompression,
    body: &Bytes,
    bp_retries: &mut u64,
) -> Option<u64> {
    for _attempt in 0..=200u32 {
        let req_start = Instant::now();
        let mut rb = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(CONTENT_TYPE, content_type);
        if let Some(enc) = compression.header_value() {
            match protocol {
                ExportProtocol::Http => rb = rb.header(CONTENT_ENCODING, enc),
                ExportProtocol::Grpc => rb = rb.header("grpc-encoding", enc),
            }
        }
        if protocol == ExportProtocol::Grpc {
            rb = rb.header("te", "trailers");
        }
        let req = rb.body(Full::new(body.clone())).ok()?;

        match client.request(req).await {
            Ok(resp)
                if resp.status() == StatusCode::TOO_MANY_REQUESTS
                    || resp.status() == StatusCode::SERVICE_UNAVAILABLE =>
            {
                let _ = resp.into_body().collect().await;
                *bp_retries += 1;
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            Ok(resp) if resp.status().is_success() => {
                if protocol == ExportProtocol::Grpc {
                    let header_code = resp
                        .headers()
                        .get("grpc-status")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    let collected = resp.into_body().collect().await.ok();
                    let trailer_code = collected.as_ref().and_then(|c| {
                        c.trailers()
                            .and_then(|t| t.get("grpc-status"))
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned)
                    });
                    match header_code.or(trailer_code).as_deref() {
                        Some("8" | "14") => {
                            *bp_retries += 1;
                            tokio::time::sleep(Duration::from_millis(2)).await;
                            continue;
                        }
                        None | Some("" | "0") => {}
                        _ => return None,
                    }
                } else {
                    let _ = resp.into_body().collect().await;
                }
                return Some(u64::try_from(req_start.elapsed().as_micros()).unwrap_or(u64::MAX));
            }
            _ => return None,
        }
    }
    None
}

/// Assemble a complete [`BenchReport`] by reconciling generator ground truth with sink observations.
#[allow(clippy::cast_precision_loss)]
pub fn build_report(
    params: &BenchParams,
    mut generated: GroundTruthGenerated,
    sink: &SinkSnapshot,
) -> BenchReport {
    generated.latencies_us.sort_unstable();
    let p50 = percentile(&generated.latencies_us, 0.50);
    let p95 = percentile(&generated.latencies_us, 0.95);
    let p99 = percentile(&generated.latencies_us, 0.99);
    let p999 = percentile(&generated.latencies_us, 0.999);

    let recalled_err = generated
        .error_trace_ids
        .iter()
        .filter(|id| sink.received_trace_ids.contains(*id))
        .count();
    let recalled_slow = generated
        .slow_trace_ids
        .iter()
        .filter(|id| sink.received_trace_ids.contains(*id))
        .count();

    let err_pct = if generated.error_trace_ids.is_empty() {
        100.0
    } else {
        (recalled_err as f64 / generated.error_trace_ids.len() as f64) * 100.0
    };
    let slow_pct = if generated.slow_trace_ids.is_empty() {
        100.0
    } else {
        (recalled_slow as f64 / generated.slow_trace_ids.len() as f64) * 100.0
    };
    let reduction_pct = if generated.total_spans_sent == 0 {
        0.0
    } else {
        let kept_ratio = (sink.received_spans as f64 / generated.total_spans_sent as f64).min(1.0);
        (1.0 - kept_ratio) * 100.0
    };
    let throughput = (generated.total_spans_sent as f64) / (generated.elapsed_ms as f64 / 1000.0);

    BenchReport {
        seed: params.seed,
        protocol: match params.protocol {
            ExportProtocol::Http => "http",
            ExportProtocol::Grpc => "grpc",
        },
        total_traces_sent: generated.total_traces_sent,
        total_spans_sent: generated.total_spans_sent,
        total_batches_sent: generated.total_batches_sent,
        backpressure_retries: generated.backpressure_retries,
        failed_requests: generated.failed_requests,
        elapsed_ms: generated.elapsed_ms,
        throughput_spans_per_sec: throughput,
        latency_p50_us: p50,
        latency_p95_us: p95,
        latency_p99_us: p99,
        latency_p999_us: p999,
        expected_error_traces: generated.error_trace_ids.len(),
        recalled_error_traces: recalled_err,
        error_recall_pct: err_pct,
        expected_slow_traces: generated.slow_trace_ids.len(),
        recalled_slow_traces: recalled_slow,
        slow_recall_pct: slow_pct,
        sink_received_spans: sink.received_spans,
        sink_received_unique_traces: sink.received_trace_ids.len(),
        sink_received_metric_batches: sink.received_metric_batches,
        hot_span_reduction_pct: reduction_pct,
    }
}

/// Configuration for a deterministic OTLP Metrics Cardinality-Bomb benchmark.
#[derive(Debug, Clone)]
pub struct MetricsBombParams {
    pub target_url: String,
    pub protocol: ExportProtocol,
    /// Total unique `user_id` values spread evenly across `bomb_metrics`.
    pub unique_tags: u64,
    /// Number of distinct exploding metric names (`bomb.requests.0`..).
    pub bomb_metrics: usize,
    /// Total healthy low-cardinality datapoints mixed alongside the explosion.
    pub healthy_datapoints: u64,
    /// Datapoints packed into each OTLP metrics batch.
    pub datapoints_per_batch: usize,
    /// Concurrent HTTP/gRPC sender tasks.
    pub concurrency: usize,
}

impl Default for MetricsBombParams {
    fn default() -> Self {
        Self {
            target_url: "http://127.0.0.1:4318".to_owned(),
            protocol: ExportProtocol::Http,
            unique_tags: 100_000,
            bomb_metrics: 5,
            healthy_datapoints: 5_000,
            datapoints_per_batch: 500,
            concurrency: 8,
        }
    }
}

/// Generated accounting for a metrics cardinality-bomb run.
#[derive(Debug, Default)]
pub struct MetricsBombGenerated {
    pub bomb_datapoints_sent: u64,
    pub healthy_datapoints_sent: u64,
    pub total_batches_sent: u64,
    pub backpressure_retries: u64,
    pub failed_requests: u64,
    pub latencies_us: Vec<u64>,
    pub elapsed_ms: u64,
}

/// Final benchmark report for a metrics cardinality-bomb run.
#[derive(Debug, Clone)]
pub struct MetricsBombReport {
    pub protocol: &'static str,
    pub bomb_datapoints_sent: u64,
    pub healthy_datapoints_sent: u64,
    pub total_datapoints_sent: u64,
    pub total_batches_sent: u64,
    pub backpressure_retries: u64,
    pub failed_requests: u64,
    pub elapsed_ms: u64,
    pub throughput_datapoints_per_sec: f64,
    pub latency_p50_us: u64,
    pub latency_p95_us: u64,
    pub latency_p99_us: u64,
    pub latency_p999_us: u64,
    pub sink_metric_batches: u64,
    pub sink_metric_datapoints: u64,
    pub sink_healthy_datapoints: u64,
    pub sink_bomb_unique_series: usize,
    pub sink_bomb_max_series_per_metric: usize,
    pub sink_overflow_attributes: u64,
    pub series_reduction_pct: f64,
    pub healthy_recall_pct: f64,
}

impl MetricsBombReport {
    /// Serialize the report as clean, deterministic JSON.
    pub fn to_json(&self) -> String {
        format!(
            concat!(
                "{{\n",
                "  \"mode\": \"metrics-bomb\",\n",
                "  \"protocol\": \"{}\",\n",
                "  \"bomb_datapoints_sent\": {},\n",
                "  \"healthy_datapoints_sent\": {},\n",
                "  \"total_datapoints_sent\": {},\n",
                "  \"total_batches_sent\": {},\n",
                "  \"backpressure_retries\": {},\n",
                "  \"failed_requests\": {},\n",
                "  \"elapsed_ms\": {},\n",
                "  \"throughput_datapoints_per_sec\": {:.1},\n",
                "  \"latency_p50_us\": {},\n",
                "  \"latency_p95_us\": {},\n",
                "  \"latency_p99_us\": {},\n",
                "  \"latency_p999_us\": {},\n",
                "  \"sink_metric_batches\": {},\n",
                "  \"sink_metric_datapoints\": {},\n",
                "  \"sink_healthy_datapoints\": {},\n",
                "  \"sink_bomb_unique_series\": {},\n",
                "  \"sink_bomb_max_series_per_metric\": {},\n",
                "  \"sink_overflow_attributes\": {},\n",
                "  \"series_reduction_pct\": {:.3},\n",
                "  \"healthy_recall_pct\": {:.2}\n",
                "}}"
            ),
            self.protocol,
            self.bomb_datapoints_sent,
            self.healthy_datapoints_sent,
            self.total_datapoints_sent,
            self.total_batches_sent,
            self.backpressure_retries,
            self.failed_requests,
            self.elapsed_ms,
            self.throughput_datapoints_per_sec,
            self.latency_p50_us,
            self.latency_p95_us,
            self.latency_p99_us,
            self.latency_p999_us,
            self.sink_metric_batches,
            self.sink_metric_datapoints,
            self.sink_healthy_datapoints,
            self.sink_bomb_unique_series,
            self.sink_bomb_max_series_per_metric,
            self.sink_overflow_attributes,
            self.series_reduction_pct,
            self.healthy_recall_pct,
        )
    }
}

/// Pre-build deterministic high-cardinality bomb batches interleaved with healthy low-cardinality batches.
pub fn build_metrics_bomb_batches(params: &MetricsBombParams) -> (Vec<Bytes>, u64, u64) {
    let metric_count = params.bomb_metrics.max(1);
    let batch_cap = params.datapoints_per_batch.max(1);
    let mut batches: Vec<Bytes> = Vec::new();
    let mut bomb_sent = 0u64;
    let mut healthy_sent = 0u64;

    // 1) Exploding metrics: `bomb.requests.0`..N with unique `user_id=uid-<id>` + healthy `env=prod`.
    let per_metric = params.unique_tags / (metric_count as u64);
    let remainder = params.unique_tags % (metric_count as u64);
    let mut global_uid = 0u64;
    let mut uid_bufs: Vec<String> = Vec::with_capacity(batch_cap);

    for m_idx in 0..metric_count {
        let m_name = format!("bomb.requests.{m_idx}");
        let m_total = per_metric + u64::from((m_idx as u64) < remainder);
        let mut emitted = 0u64;
        while emitted < m_total {
            let chunk = usize::try_from((m_total - emitted).min(batch_cap as u64)).unwrap_or(1);
            uid_bufs.clear();
            for _ in 0..chunk {
                global_uid += 1;
                uid_bufs.push(format!("uid-{global_uid}"));
            }
            let attr_bufs: Vec<[(&[u8], &[u8]); 3]> = uid_bufs
                .iter()
                .map(|uid| {
                    [
                        (b"env".as_slice(), b"prod".as_slice()),
                        (b"route".as_slice(), b"/v1/checkout".as_slice()),
                        (b"user_id".as_slice(), uid.as_bytes()),
                    ]
                })
                .collect();
            let dps: Vec<SyntheticDataPoint<'_>> =
                attr_bufs.iter().map(|a| (a.as_slice(), 1)).collect();
            let wire = encode_synthetic_metrics_batch(b"checkout-api", m_name.as_bytes(), &dps);
            batches.push(Bytes::from(wire));
            emitted += chunk as u64;
            bomb_sent += chunk as u64;
        }
    }

    // 2) Healthy low-cardinality metrics mixed into the same stream.
    let healthy_names: [&[u8]; 3] = [b"healthy.latency", b"healthy.db_queries", b"healthy.cache"];
    let healthy_attrs: [(&[u8], &[u8]); 3] = [
        (b"env", b"prod"),
        (b"route", b"/v1/checkout"),
        (b"status", b"200"),
    ];
    let mut h_emitted = 0u64;
    let mut h_idx = 0usize;
    while h_emitted < params.healthy_datapoints {
        let chunk = usize::try_from((params.healthy_datapoints - h_emitted).min(batch_cap as u64))
            .unwrap_or(1);
        let dps: Vec<SyntheticDataPoint<'_>> =
            (0..chunk).map(|_| (healthy_attrs.as_slice(), 1)).collect();
        let wire = encode_synthetic_metrics_batch(
            b"checkout-api",
            healthy_names[h_idx % healthy_names.len()],
            &dps,
        );
        batches.push(Bytes::from(wire));
        h_emitted += chunk as u64;
        healthy_sent += chunk as u64;
        h_idx += 1;
    }

    (batches, bomb_sent, healthy_sent)
}

/// Drive a pre-built OTLP metrics cardinality-bomb workload at `params.target_url`.
pub async fn run_metrics_bomb(params: &MetricsBombParams) -> MetricsBombGenerated {
    run_metrics_bomb_compressed(params, BenchCompression::None).await
}

/// Drive a pre-built (optionally pre-compressed) OTLP metrics cardinality-bomb workload.
pub async fn run_metrics_bomb_compressed(
    params: &MetricsBombParams,
    compression: BenchCompression,
) -> MetricsBombGenerated {
    let (batches, bomb_sent, healthy_sent) = build_metrics_bomb_batches(params);
    let total_batches = batches.len() as u64;
    let protocol = params.protocol;
    let pre_encoded: Vec<Bytes> = batches
        .iter()
        .map(|wire| compression.encode_wire(protocol, wire).0)
        .collect();
    let content_type = match protocol {
        ExportProtocol::Http => "application/x-protobuf",
        ExportProtocol::Grpc => "application/grpc",
    };
    let queue = Arc::new(Mutex::new(pre_encoded.into_iter()));
    let base = params.target_url.trim_end_matches('/');
    let uri = match protocol {
        ExportProtocol::Http => {
            if base.ends_with("/v1/metrics") {
                base.to_owned()
            } else {
                format!("{base}/v1/metrics")
            }
        }
        ExportProtocol::Grpc => {
            format!("{base}/opentelemetry.proto.collector.metrics.v1.MetricsService/Export")
        }
    };

    let workers = params.concurrency.max(1);
    let start = Instant::now();
    let mut handles = Vec::with_capacity(workers);

    for _ in 0..workers {
        let q = Arc::clone(&queue);
        let uri = uri.clone();
        handles.push(tokio::spawn(async move {
            let mut connector = HttpConnector::new();
            connector.set_nodelay(true);
            let mut builder = Client::builder(TokioExecutor::new());
            if protocol == ExportProtocol::Grpc {
                builder.http2_only(true);
            }
            let client: Client<HttpConnector, Full<Bytes>> = builder.build(connector);

            let mut local_lat_us = Vec::new();
            let mut local_bp_retries = 0u64;
            let mut local_failed = 0u64;

            loop {
                let next_batch = {
                    let Ok(mut guard) = q.lock() else { break };
                    guard.next()
                };
                let Some(body) = next_batch else {
                    break;
                };
                match send_bench_batch(
                    &client,
                    &uri,
                    protocol,
                    content_type,
                    compression,
                    &body,
                    &mut local_bp_retries,
                )
                .await
                {
                    Some(us) => local_lat_us.push(us),
                    None => local_failed += 1,
                }
            }
            (local_lat_us, local_bp_retries, local_failed)
        }));
    }

    let mut all_latencies = Vec::new();
    let mut backpressure_retries = 0u64;
    let mut failed_requests = 0u64;
    for h in handles {
        if let Ok((lats, bp, fails)) = h.await {
            all_latencies.extend(lats);
            backpressure_retries += bp;
            failed_requests += fails;
        }
    }
    let elapsed_ms = u64::try_from(start.elapsed().as_millis())
        .unwrap_or(1)
        .max(1);

    MetricsBombGenerated {
        bomb_datapoints_sent: bomb_sent,
        healthy_datapoints_sent: healthy_sent,
        total_batches_sent: total_batches,
        backpressure_retries,
        failed_requests,
        latencies_us: all_latencies,
        elapsed_ms,
    }
}

/// Assemble a [`MetricsBombReport`] from generated counts and ground-truth sink observations.
#[allow(clippy::cast_precision_loss)]
pub fn build_metrics_bomb_report(
    params: &MetricsBombParams,
    mut generated: MetricsBombGenerated,
    sink: &SinkSnapshot,
) -> MetricsBombReport {
    generated.latencies_us.sort_unstable();
    let total_sent = generated.bomb_datapoints_sent + generated.healthy_datapoints_sent;
    let throughput = (total_sent as f64) / (generated.elapsed_ms as f64 / 1000.0);

    let mut bomb_unique_sum = 0usize;
    let mut bomb_max_per_metric = 0usize;
    for ((metric, label_key), &card) in &sink.received_metric_label_cardinalities {
        if metric.starts_with("bomb.") && label_key == "user_id" {
            bomb_unique_sum += card;
            bomb_max_per_metric = bomb_max_per_metric.max(card);
        }
    }

    let series_reduction_pct = if generated.bomb_datapoints_sent == 0 {
        0.0
    } else {
        let kept = (bomb_unique_sum as f64 / generated.bomb_datapoints_sent as f64).min(1.0);
        (1.0 - kept) * 100.0
    };
    let healthy_recall_pct = if generated.healthy_datapoints_sent == 0 {
        100.0
    } else {
        ((sink.received_healthy_metric_datapoints as f64
            / generated.healthy_datapoints_sent as f64)
            * 100.0)
            .min(100.0)
    };

    MetricsBombReport {
        protocol: match params.protocol {
            ExportProtocol::Http => "http",
            ExportProtocol::Grpc => "grpc",
        },
        bomb_datapoints_sent: generated.bomb_datapoints_sent,
        healthy_datapoints_sent: generated.healthy_datapoints_sent,
        total_datapoints_sent: total_sent,
        total_batches_sent: generated.total_batches_sent,
        backpressure_retries: generated.backpressure_retries,
        failed_requests: generated.failed_requests,
        elapsed_ms: generated.elapsed_ms,
        throughput_datapoints_per_sec: throughput,
        latency_p50_us: percentile(&generated.latencies_us, 0.50),
        latency_p95_us: percentile(&generated.latencies_us, 0.95),
        latency_p99_us: percentile(&generated.latencies_us, 0.99),
        latency_p999_us: percentile(&generated.latencies_us, 0.999),
        sink_metric_batches: sink.received_metric_batches,
        sink_metric_datapoints: sink.received_metric_datapoints,
        sink_healthy_datapoints: sink.received_healthy_metric_datapoints,
        sink_bomb_unique_series: bomb_unique_sum,
        sink_bomb_max_series_per_metric: bomb_max_per_metric,
        sink_overflow_attributes: sink.received_metric_overflow_attrs,
        series_reduction_pct,
        healthy_recall_pct,
    }
}

/// Parameters for simultaneous tri-signal (Traces + Metrics Bomb + Log Storm) cluster benchmark.
#[derive(Debug, Clone)]
pub struct TriSignalParams {
    pub targets: Vec<String>,
    pub protocol: ExportProtocol,
    pub traces: BenchParams,
    pub metrics: MetricsBombParams,
    pub log_records: u64,
    pub log_templates: usize,
    pub logs_per_batch: usize,
    pub concurrency_per_signal: usize,
}

/// Combined tri-signal benchmark report verifying all 3 signals simultaneously.
#[derive(Debug, Clone)]
pub struct TriSignalReport {
    pub protocol: &'static str,
    pub target_count: usize,
    pub combined_events_sent: u64,
    pub combined_elapsed_ms: u64,
    pub combined_events_per_sec: f64,
    pub total_failed_requests: u64,
    pub total_backpressure_retries: u64,
    pub trace_spans_sent: u64,
    pub trace_sink_spans: u64,
    pub trace_error_recall_pct: f64,
    pub trace_slow_recall_pct: f64,
    pub trace_hot_reduction_pct: f64,
    pub trace_p99_us: u64,
    pub metric_datapoints_sent: u64,
    pub metric_bomb_unique_series: usize,
    pub metric_series_reduction_pct: f64,
    pub metric_healthy_recall_pct: f64,
    pub metric_p99_us: u64,
    pub log_records_sent: u64,
    pub log_sink_records: u64,
    pub log_hot_reduction_pct: f64,
    pub log_p99_us: u64,
    pub combined_hot_volume_reduction_pct: f64,
}

impl TriSignalReport {
    /// Serialize tri-signal benchmark report as clean JSON.
    pub fn to_json(&self) -> String {
        format!(
            concat!(
                "{{\n",
                "  \"mode\": \"tri-signal\",\n",
                "  \"protocol\": \"{}\",\n",
                "  \"target_count\": {},\n",
                "  \"combined_events_sent\": {},\n",
                "  \"combined_elapsed_ms\": {},\n",
                "  \"combined_events_per_sec\": {:.1},\n",
                "  \"total_failed_requests\": {},\n",
                "  \"total_backpressure_retries\": {},\n",
                "  \"trace_spans_sent\": {},\n",
                "  \"trace_sink_spans\": {},\n",
                "  \"trace_error_recall_pct\": {:.2},\n",
                "  \"trace_slow_recall_pct\": {:.2},\n",
                "  \"trace_hot_reduction_pct\": {:.2},\n",
                "  \"trace_p99_us\": {},\n",
                "  \"metric_datapoints_sent\": {},\n",
                "  \"metric_bomb_unique_series\": {},\n",
                "  \"metric_series_reduction_pct\": {:.3},\n",
                "  \"metric_healthy_recall_pct\": {:.2},\n",
                "  \"metric_p99_us\": {},\n",
                "  \"log_records_sent\": {},\n",
                "  \"log_sink_records\": {},\n",
                "  \"log_hot_reduction_pct\": {:.2},\n",
                "  \"log_p99_us\": {},\n",
                "  \"combined_hot_volume_reduction_pct\": {:.2}\n",
                "}}"
            ),
            self.protocol,
            self.target_count,
            self.combined_events_sent,
            self.combined_elapsed_ms,
            self.combined_events_per_sec,
            self.total_failed_requests,
            self.total_backpressure_retries,
            self.trace_spans_sent,
            self.trace_sink_spans,
            self.trace_error_recall_pct,
            self.trace_slow_recall_pct,
            self.trace_hot_reduction_pct,
            self.trace_p99_us,
            self.metric_datapoints_sent,
            self.metric_bomb_unique_series,
            self.metric_series_reduction_pct,
            self.metric_healthy_recall_pct,
            self.metric_p99_us,
            self.log_records_sent,
            self.log_sink_records,
            self.log_hot_reduction_pct,
            self.log_p99_us,
            self.combined_hot_volume_reduction_pct,
        )
    }
}

/// Pre-build repetitive outage log-storm batches across `templates` realistic log patterns.
pub fn build_log_storm_batches(
    total_records: u64,
    templates: usize,
    batch_size: usize,
) -> (Vec<Bytes>, u64) {
    let tpl_count = templates.max(1);
    let cap = batch_size.max(1);
    let mut batches = Vec::new();
    let mut emitted = 0u64;
    let mut seq = 0u64;
    let mut line_bufs: Vec<String> = Vec::with_capacity(cap);

    while emitted < total_records {
        let chunk = usize::try_from((total_records - emitted).min(cap as u64)).unwrap_or(1);
        line_bufs.clear();
        for _ in 0..chunk {
            seq += 1;
            let tpl_idx = usize::try_from(seq % (tpl_count as u64)).unwrap_or(0);
            line_bufs.push(format!(
                "2026-12-23T05:14:53Z ERROR outage_tpl_{tpl_idx} pool=primary conn_id={seq} ip=10.0.1.{}:5432 latency={}ms req=550e8400-e29b-41d4-a716-{seq:012x}",
                seq % 250,
                200 + (seq % 400)
            ));
        }
        let refs: Vec<&[u8]> = line_bufs.iter().map(String::as_bytes).collect();
        let wire = encode_synthetic_logs_batch(b"checkout-api", 17, b"ERROR", &refs);
        batches.push(Bytes::from(wire));
        emitted += chunk as u64;
    }

    (batches, emitted)
}

async fn spray_batches(
    targets: &[String],
    path_suffix: &'static str,
    protocol: ExportProtocol,
    compression: BenchCompression,
    batches: Vec<Bytes>,
    concurrency: usize,
) -> (Vec<u64>, u64, u64) {
    let uris: Vec<String> = targets
        .iter()
        .map(|t| format!("{}{}", t.trim_end_matches('/'), path_suffix))
        .collect();
    let content_type = match protocol {
        ExportProtocol::Http => "application/x-protobuf",
        ExportProtocol::Grpc => "application/grpc",
    };
    let indexed: Vec<(usize, Bytes)> = batches
        .into_iter()
        .enumerate()
        .map(|(idx, wire)| (idx, compression.encode_wire(protocol, &wire).0))
        .collect();
    let queue = Arc::new(Mutex::new(indexed.into_iter()));
    let workers = concurrency.max(1);
    let mut handles = Vec::with_capacity(workers);

    for _ in 0..workers {
        let q = Arc::clone(&queue);
        let uris = uris.clone();
        handles.push(tokio::spawn(async move {
            let mut connector = HttpConnector::new();
            connector.set_nodelay(true);
            let mut builder = Client::builder(TokioExecutor::new());
            if protocol == ExportProtocol::Grpc {
                builder.http2_only(true);
            }
            let client: Client<HttpConnector, Full<Bytes>> = builder.build(connector);
            let mut lats = Vec::new();
            let mut bp = 0u64;
            let mut fails = 0u64;
            loop {
                let next = {
                    let Ok(mut g) = q.lock() else { break };
                    g.next()
                };
                let Some((idx, body)) = next else { break };
                let uri = &uris[idx % uris.len()];
                match send_bench_batch(
                    &client,
                    uri,
                    protocol,
                    content_type,
                    compression,
                    &body,
                    &mut bp,
                )
                .await
                {
                    Some(us) => lats.push(us),
                    None => fails += 1,
                }
            }
            (lats, bp, fails)
        }));
    }

    let mut all_lats = Vec::new();
    let mut total_bp = 0u64;
    let mut total_fails = 0u64;
    for h in handles {
        if let Ok((l, b, f)) = h.await {
            all_lats.extend(l);
            total_bp += b;
            total_fails += f;
        }
    }
    (all_lats, total_bp, total_fails)
}

/// Drive Traces + Metrics Bomb + Log Storm simultaneously round-robin across `params.targets`.
pub async fn run_tri_signal(
    params: &TriSignalParams,
    sink: Option<&GroundTruthSink>,
    drain_wait_ms: u64,
) -> TriSignalReport {
    run_tri_signal_compressed(params, BenchCompression::None, sink, drain_wait_ms).await
}

/// Drive Traces + Metrics Bomb + Log Storm simultaneously with optional wire compression.
pub async fn run_tri_signal_compressed(
    params: &TriSignalParams,
    compression: BenchCompression,
    sink: Option<&GroundTruthSink>,
    drain_wait_ms: u64,
) -> TriSignalReport {
    run_tri_signal_compressed_with_url(params, compression, sink, "", drain_wait_ms).await
}

async fn run_tri_signal_compressed_with_url(
    params: &TriSignalParams,
    compression: BenchCompression,
    sink: Option<&GroundTruthSink>,
    sink_url: &str,
    drain_wait_ms: u64,
) -> TriSignalReport {
    let PreparedBatches {
        batches: trace_pairs,
        error_ids,
        slow_ids,
    } = build_deterministic_batches(&params.traces);
    let trace_spans_sent: u64 = trace_pairs.iter().map(|(_, c)| *c).sum();
    let trace_batches: Vec<Bytes> = trace_pairs.into_iter().map(|(b, _)| b).collect();

    let (metric_batches, bomb_sent, healthy_sent) = build_metrics_bomb_batches(&params.metrics);
    let (log_batches, log_records_sent) = build_log_storm_batches(
        params.log_records,
        params.log_templates,
        params.logs_per_batch,
    );

    let (trace_suffix, metric_suffix, log_suffix) = match params.protocol {
        ExportProtocol::Http => ("/v1/traces", "/v1/metrics", "/v1/logs"),
        ExportProtocol::Grpc => (
            "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
            "/opentelemetry.proto.collector.metrics.v1.MetricsService/Export",
            "/opentelemetry.proto.collector.logs.v1.LogsService/Export",
        ),
    };

    let start = Instant::now();
    let ((mut t_lats, t_bp, t_fail), (mut m_lats, m_bp, m_fail), (mut l_lats, l_bp, l_fail)) = tokio::join!(
        spray_batches(
            &params.targets,
            trace_suffix,
            params.protocol,
            compression,
            trace_batches,
            params.concurrency_per_signal
        ),
        spray_batches(
            &params.targets,
            metric_suffix,
            params.protocol,
            compression,
            metric_batches,
            params.concurrency_per_signal
        ),
        spray_batches(
            &params.targets,
            log_suffix,
            params.protocol,
            compression,
            log_batches,
            params.concurrency_per_signal
        ),
    );
    let combined_elapsed_ms = u64::try_from(start.elapsed().as_millis())
        .unwrap_or(1)
        .max(1);

    if (sink.is_some() || !sink_url.trim().is_empty()) && drain_wait_ms > 0 {
        tokio::time::sleep(Duration::from_millis(drain_wait_ms)).await;
    }
    let snap = if let Some(s) = sink {
        s.snapshot()
    } else if !sink_url.trim().is_empty() {
        fetch_bench_snapshot(sink_url)
            .await
            .unwrap_or_else(empty_sink_snapshot)
    } else {
        empty_sink_snapshot()
    };
    t_lats.sort_unstable();
    m_lats.sort_unstable();
    l_lats.sort_unstable();

    assemble_tri_signal_report(
        params,
        &snap,
        combined_elapsed_ms,
        t_fail + m_fail + l_fail,
        t_bp + m_bp + l_bp,
        trace_spans_sent,
        &error_ids,
        &slow_ids,
        bomb_sent,
        healthy_sent,
        log_records_sent,
        (
            percentile(&t_lats, 0.99),
            percentile(&m_lats, 0.99),
            percentile(&l_lats, 0.99),
        ),
    )
}

#[allow(clippy::cast_precision_loss, clippy::too_many_arguments)]
fn assemble_tri_signal_report(
    params: &TriSignalParams,
    snap: &SinkSnapshot,
    combined_elapsed_ms: u64,
    total_failed_requests: u64,
    total_backpressure_retries: u64,
    trace_spans_sent: u64,
    error_ids: &HashSet<[u8; 16]>,
    slow_ids: &HashSet<[u8; 16]>,
    bomb_sent: u64,
    healthy_sent: u64,
    log_records_sent: u64,
    p99_us: (u64, u64, u64),
) -> TriSignalReport {
    let recalled_err = error_ids
        .iter()
        .filter(|id| snap.received_trace_ids.contains(*id))
        .count();
    let recalled_slow = slow_ids
        .iter()
        .filter(|id| snap.received_trace_ids.contains(*id))
        .count();
    let trace_error_recall_pct = if error_ids.is_empty() {
        100.0
    } else {
        (recalled_err as f64 / error_ids.len() as f64) * 100.0
    };
    let trace_slow_recall_pct = if slow_ids.is_empty() {
        100.0
    } else {
        (recalled_slow as f64 / slow_ids.len() as f64) * 100.0
    };
    let trace_hot_reduction_pct = if trace_spans_sent == 0 {
        0.0
    } else {
        (1.0 - (snap.received_spans as f64 / trace_spans_sent as f64).min(1.0)) * 100.0
    };

    let mut bomb_unique_sum = 0usize;
    for ((metric, label_key), &card) in &snap.received_metric_label_cardinalities {
        if metric.starts_with("bomb.") && label_key == "user_id" {
            bomb_unique_sum += card;
        }
    }
    let metric_series_reduction_pct = if bomb_sent == 0 {
        0.0
    } else {
        (1.0 - (bomb_unique_sum as f64 / bomb_sent as f64).min(1.0)) * 100.0
    };
    let metric_healthy_recall_pct = if healthy_sent == 0 {
        100.0
    } else {
        ((snap.received_healthy_metric_datapoints as f64 / healthy_sent as f64) * 100.0).min(100.0)
    };
    let log_hot_reduction_pct = if log_records_sent == 0 {
        0.0
    } else {
        (1.0 - (snap.received_log_records as f64 / log_records_sent as f64).min(1.0)) * 100.0
    };

    let metric_datapoints_sent = bomb_sent + healthy_sent;
    let combined_events_sent = trace_spans_sent + metric_datapoints_sent + log_records_sent;
    let combined_events_per_sec =
        (combined_events_sent as f64) / (combined_elapsed_ms as f64 / 1000.0);

    let raw_billable = trace_spans_sent + log_records_sent + bomb_sent;
    let hot_billable = snap.received_spans + snap.received_log_records + (bomb_unique_sum as u64);
    let combined_hot_volume_reduction_pct = if raw_billable == 0 {
        0.0
    } else {
        (1.0 - (hot_billable as f64 / raw_billable as f64).min(1.0)) * 100.0
    };

    TriSignalReport {
        protocol: match params.protocol {
            ExportProtocol::Http => "http",
            ExportProtocol::Grpc => "grpc",
        },
        target_count: params.targets.len(),
        combined_events_sent,
        combined_elapsed_ms,
        combined_events_per_sec,
        total_failed_requests,
        total_backpressure_retries,
        trace_spans_sent,
        trace_sink_spans: snap.received_spans,
        trace_error_recall_pct,
        trace_slow_recall_pct,
        trace_hot_reduction_pct,
        trace_p99_us: p99_us.0,
        metric_datapoints_sent,
        metric_bomb_unique_series: bomb_unique_sum,
        metric_series_reduction_pct,
        metric_healthy_recall_pct,
        metric_p99_us: p99_us.1,
        log_records_sent,
        log_sink_records: snap.received_log_records,
        log_hot_reduction_pct,
        log_p99_us: p99_us.2,
        combined_hot_volume_reduction_pct,
    }
}

/// CLI options for `hallow-benchgen`.
#[derive(Debug, Parser)]
#[command(
    name = "hallow-benchgen",
    about = "Deterministic OTLP storm load generator & ground-truth recall verifier"
)]
struct BenchCli {
    /// Workload mode: `traces`, `metrics-bomb`, or `tri-signal`.
    #[arg(long, default_value = "traces")]
    mode: String,
    /// Target OTLP endpoint (e.g. `<http://127.0.0.1:4318>`).
    #[arg(long, default_value = "http://127.0.0.1:4318")]
    target: String,
    /// Optional comma-separated list of cluster target URLs for round-robin spraying (`--mode tri-signal`).
    #[arg(long)]
    targets: Option<String>,
    /// Wire protocol: http or grpc.
    #[arg(long, default_value = "http")]
    protocol: String,
    /// Wire payload compression: none, gzip, or zstd.
    #[arg(long, default_value = "none")]
    compression: String,
    /// Optional bind address for built-in ground-truth sink (e.g. 127.0.0.1:4319).
    #[arg(long)]
    sink_bind: Option<SocketAddr>,
    /// Total distinct traces to send (`--mode traces` / `tri-signal`).
    #[arg(long, default_value_t = 10_000)]
    traces: u64,
    /// Spans per trace (interleaved across batches).
    #[arg(long, default_value_t = 4)]
    spans_per_trace: u32,
    /// Spans per OTLP batch request.
    #[arg(long, default_value_t = 256)]
    spans_per_batch: usize,
    /// Total unique high-cardinality `user_id` tags (`--mode metrics-bomb` / `tri-signal`).
    #[arg(long, default_value_t = 100_000)]
    unique_tags: u64,
    /// Distinct exploding metric names (`--mode metrics-bomb` / `tri-signal`).
    #[arg(long, default_value_t = 5)]
    bomb_metrics: usize,
    /// Healthy low-cardinality datapoints mixed into the bomb (`--mode metrics-bomb` / `tri-signal`).
    #[arg(long, default_value_t = 5_000)]
    healthy_datapoints: u64,
    /// Datapoints per OTLP metrics batch (`--mode metrics-bomb` / `tri-signal`).
    #[arg(long, default_value_t = 500)]
    datapoints_per_batch: usize,
    /// Total log records to send (`--mode tri-signal`).
    #[arg(long, default_value_t = 100_000)]
    log_records: u64,
    /// Distinct repetitive log-storm templates (`--mode tri-signal`).
    #[arg(long, default_value_t = 5)]
    log_templates: usize,
    /// Log records per OTLP logs batch (`--mode tri-signal`).
    #[arg(long, default_value_t = 500)]
    logs_per_batch: usize,
    /// Concurrent sender tasks (per signal in `tri-signal` mode).
    #[arg(long, default_value_t = 4)]
    concurrency: usize,
    /// Error trace ratio (0.0..=1.0).
    #[arg(long, default_value_t = 0.02)]
    error_rate: f64,
    /// Slow-tail trace ratio (0.0..=1.0).
    #[arg(long, default_value_t = 0.01)]
    slow_rate: f64,
    /// Deterministic RNG seed.
    #[arg(long, default_value_t = 42)]
    seed: u64,
    /// Extra attribute payload padding bytes per span.
    #[arg(long, default_value_t = 128)]
    padding_bytes: usize,
    /// Milliseconds to wait after load completes before snapshotting sink recall.
    #[arg(long, default_value_t = 500)]
    drain_wait_ms: u64,
    /// Optional `Authorization` header value (e.g. `"Splunk bench-hec"` for `--mode splunk-hec`).
    #[arg(long)]
    auth_header: Option<String>,
    /// Fixed duration in seconds for buffer-reusing sustained runs (`0` = use `--log-records`).
    #[arg(long, default_value_t = 0)]
    duration_secs: u64,
    /// Target wire size in bytes per generated log event (`0` = default unpadded template).
    #[arg(long, default_value_t = 0)]
    event_bytes: usize,
    /// Syslog TCP `host:port` target for `--mode mixed-load`.
    #[arg(long, default_value = "")]
    syslog_target: String,
    /// Splunk HEC HTTP URL target for `--mode mixed-load`.
    #[arg(long, default_value = "")]
    hec_target: String,
    /// Ground-truth sink base URL (e.g. `http://127.0.0.1:4319`) for `--mode mixed-load` / `direct-sink-check`.
    #[arg(long, default_value = "")]
    sink_url: String,
    /// First expected destination key in `/_bench_stats` for `--mode mixed-load`.
    #[arg(long, default_value = "clickhouse")]
    dest_a: String,
    /// Second expected destination key in `/_bench_stats` for `--mode mixed-load`.
    #[arg(long, default_value = "splunk_hec")]
    dest_b: String,
    /// Maximum seconds from `t0` to wait for both destinations to reach `total_sent`.
    #[arg(long, default_value_t = 120)]
    sink_timeout_secs: u64,
    /// Optional deliberate per-request sink delay in milliseconds (for slow-sink verification).
    #[arg(long, default_value_t = 0)]
    sink_delay_ms: u64,
    /// Enable exact per-destination `seq=<digits>` deduplication and missing-sequence tracking.
    #[arg(long, default_value_t = false)]
    track_seqs: bool,
    /// Expected number of unique sequences (`0..expected_seqs`) when `--track-seqs` is set.
    #[arg(long, default_value_t = 0)]
    expected_seqs: u64,
}

/// Testable CLI entrypoint for `hallow-benchgen`.
#[allow(clippy::too_many_lines)]
pub fn run_cli<I, W, E>(args: I, stdout: &mut W, stderr: &mut E) -> ExitCode
where
    I: IntoIterator<Item = OsString>,
    W: Write,
    E: Write,
{
    let cli = match BenchCli::try_parse_from(args) {
        Ok(c) => c,
        Err(err) => {
            if err.use_stderr() {
                let _ = write!(stderr, "{err}");
                return ExitCode::from(2);
            }
            let _ = write!(stdout, "{err}");
            return ExitCode::SUCCESS;
        }
    };

    let protocol = match cli.protocol.as_str() {
        "http" => ExportProtocol::Http,
        "grpc" => ExportProtocol::Grpc,
        other => {
            let _ = writeln!(stderr, "invalid protocol '{other}' (expected http or grpc)");
            return ExitCode::from(2);
        }
    };

    let Some(compression) = parse_compression(&cli.compression, stderr) else {
        return ExitCode::from(2);
    };

    let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    else {
        let _ = writeln!(stderr, "failed to create tokio runtime");
        return ExitCode::FAILURE;
    };

    let cli_outcome: Option<(String, ExitCode)> = match cli.mode.as_str() {
        "traces" => {
            let params = BenchParams {
                target_url: cli.target,
                protocol,
                total_traces: cli.traces,
                spans_per_trace: cli.spans_per_trace,
                spans_per_batch: cli.spans_per_batch,
                concurrency: cli.concurrency,
                error_rate: cli.error_rate,
                slow_rate: cli.slow_rate,
                seed: cli.seed,
                span_padding_bytes: cli.padding_bytes,
            };
            rt.block_on(async {
                let sink = start_optional_sink_with_options(
                    cli.sink_bind,
                    cli.sink_delay_ms,
                    cli.track_seqs,
                    cli.expected_seqs,
                    stderr,
                )
                .await?;
                let generated = run_load_compressed(&params, compression).await;
                let snap = finish_optional_sink_or_url(sink, &cli.sink_url, cli.drain_wait_ms).await;
                Some((build_report(&params, generated, &snap).to_json(), ExitCode::SUCCESS))
            })
        }
        "metrics-bomb" => {
            let params = MetricsBombParams {
                target_url: cli.target,
                protocol,
                unique_tags: cli.unique_tags,
                bomb_metrics: cli.bomb_metrics,
                healthy_datapoints: cli.healthy_datapoints,
                datapoints_per_batch: cli.datapoints_per_batch,
                concurrency: cli.concurrency,
            };
            rt.block_on(async {
                let sink = start_optional_sink_with_options(
                    cli.sink_bind,
                    cli.sink_delay_ms,
                    cli.track_seqs,
                    cli.expected_seqs,
                    stderr,
                )
                .await?;
                let generated = run_metrics_bomb_compressed(&params, compression).await;
                let snap = finish_optional_sink_or_url(sink, &cli.sink_url, cli.drain_wait_ms).await;
                Some((
                    build_metrics_bomb_report(&params, generated, &snap).to_json(),
                    ExitCode::SUCCESS,
                ))
            })
        }
        "tri-signal" => {
            let params = tri_signal_params_from_cli(&cli, protocol);
            rt.block_on(async {
                let sink = start_optional_sink_with_options(
                    cli.sink_bind,
                    cli.sink_delay_ms,
                    cli.track_seqs,
                    cli.expected_seqs,
                    stderr,
                )
                .await?;
                let report = run_tri_signal_compressed_with_url(
                    &params,
                    compression,
                    sink.as_ref(),
                    &cli.sink_url,
                    cli.drain_wait_ms,
                )
                .await;
                if let Some(s) = sink {
                    s.shutdown().await;
                }
                Some((report.to_json(), ExitCode::SUCCESS))
            })
        }
        "transform-logs" => {
            let params = TransformLogsParams {
                target_url: cli.target,
                protocol,
                total_records: cli.log_records,
                records_per_batch: cli.logs_per_batch,
                concurrency: cli.concurrency,
            };
            rt.block_on(async {
                let sink = start_optional_sink_with_options(
                    cli.sink_bind,
                    cli.sink_delay_ms,
                    cli.track_seqs,
                    cli.expected_seqs,
                    stderr,
                )
                .await?;
                let report = run_transform_logs_compressed(
                    &params,
                    compression,
                    sink.as_ref(),
                    cli.drain_wait_ms,
                )
                .await;
                if let Some(s) = sink {
                    s.shutdown().await;
                }
                Some((report.to_json(), ExitCode::SUCCESS))
            })
        }
        "syslog-tcp" => rt.block_on(async {
            let sink = start_optional_sink_with_options(
                cli.sink_bind,
                cli.sink_delay_ms,
                cli.track_seqs,
                cli.expected_seqs,
                stderr,
            )
            .await?;
            let report = if cli.duration_secs > 0 || cli.event_bytes > 0 {
                run_syslog_tcp_bench_buffered(
                    &cli.target,
                    cli.duration_secs,
                    cli.log_records,
                    cli.logs_per_batch,
                    cli.event_bytes,
                    cli.concurrency,
                    sink.as_ref(),
                    cli.drain_wait_ms,
                )
                .await
            } else {
                run_syslog_tcp_bench(
                    &cli.target,
                    cli.log_records,
                    cli.concurrency,
                    sink.as_ref(),
                    cli.drain_wait_ms,
                )
                .await
            };
            if let Some(s) = sink {
                s.shutdown().await;
            }
            Some((report, ExitCode::SUCCESS))
        }),
        "splunk-hec" => rt.block_on(async {
            let sink = start_optional_sink_with_options(
                cli.sink_bind,
                cli.sink_delay_ms,
                cli.track_seqs,
                cli.expected_seqs,
                stderr,
            )
            .await?;
            let report = if cli.duration_secs > 0 || cli.event_bytes > 0 {
                run_splunk_hec_bench_buffered(
                    &cli.target,
                    cli.auth_header.as_deref(),
                    cli.duration_secs,
                    cli.log_records,
                    cli.logs_per_batch,
                    cli.event_bytes,
                    cli.concurrency,
                    sink.as_ref(),
                    cli.drain_wait_ms,
                )
                .await
            } else {
                run_splunk_hec_bench(
                    &cli.target,
                    cli.auth_header.as_deref(),
                    cli.log_records,
                    cli.logs_per_batch,
                    cli.concurrency,
                    sink.as_ref(),
                    cli.drain_wait_ms,
                )
                .await
            };
            if let Some(s) = sink {
                s.shutdown().await;
            }
            Some((report, ExitCode::SUCCESS))
        }),
        "prom-rw" => rt.block_on(async {
            let sink = start_optional_sink_with_options(
                cli.sink_bind,
                cli.sink_delay_ms,
                cli.track_seqs,
                cli.expected_seqs,
                stderr,
            )
            .await?;
            let report = run_prom_rw_bench(
                &cli.target,
                cli.unique_tags,
                cli.datapoints_per_batch,
                cli.concurrency,
                sink.as_ref(),
                cli.drain_wait_ms,
            )
            .await;
            if let Some(s) = sink {
                s.shutdown().await;
            }
            Some((report, ExitCode::SUCCESS))
        }),
        "mixed-load" => {
            if cli.syslog_target.trim().is_empty() && cli.hec_target.trim().is_empty() {
                let _ = writeln!(
                    stderr,
                    "--mode mixed-load requires at least one of --syslog-target or --hec-target"
                );
                return ExitCode::from(2);
            }
            if cli.sink_url.trim().is_empty() && cli.sink_bind.is_none() {
                let _ = writeln!(
                    stderr,
                    "--mode mixed-load requires --sink-url (or --sink-bind)"
                );
                return ExitCode::from(2);
            }
            rt.block_on(async {
                let owned_sink = start_optional_sink_with_options(
                    cli.sink_bind,
                    cli.sink_delay_ms,
                    cli.track_seqs,
                    cli.expected_seqs,
                    stderr,
                )
                .await?;
                let resolved_sink_url = if !cli.sink_url.trim().is_empty() {
                    cli.sink_url.clone()
                } else if let Some(ref s) = owned_sink {
                    format!("http://{}", s.addr)
                } else {
                    String::new()
                };
                let params = MixedLoadParams {
                    syslog_target: cli.syslog_target,
                    hec_target: cli.hec_target,
                    auth_header: cli.auth_header,
                    sink_url: resolved_sink_url,
                    dest_a: cli.dest_a,
                    dest_b: cli.dest_b,
                    duration_secs: cli.duration_secs,
                    total_records: cli.log_records,
                    logs_per_batch: cli.logs_per_batch,
                    event_bytes: cli.event_bytes,
                    concurrency: cli.concurrency,
                    sink_timeout_secs: cli.sink_timeout_secs,
                    sink_delay_ms: cli.sink_delay_ms,
                    track_seqs: cli.track_seqs,
                    expected_seqs: cli.expected_seqs,
                };
                let report = run_mixed_load(&params).await;
                if let Some(s) = owned_sink {
                    s.shutdown().await;
                }
                let code = if report.passed() {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(1)
                };
                Some((report.to_json(), code))
            })
        }
        "direct-sink-check" => rt.block_on(async {
            let owned_sink = start_optional_sink_with_options(
                cli.sink_bind,
                cli.sink_delay_ms,
                cli.track_seqs,
                cli.expected_seqs,
                stderr,
            )
            .await?;
            let target_url = if let Some(ref s) = owned_sink
                && cli.target == "http://127.0.0.1:4318"
            {
                format!("http://{}/dest/direct", s.addr)
            } else {
                cli.target
            };
            let sink_url = if !cli.sink_url.trim().is_empty() {
                cli.sink_url
            } else if let Some(ref s) = owned_sink {
                format!("http://{}", s.addr)
            } else {
                String::new()
            };
            let params = DirectSinkCheckParams {
                target_url,
                sink_url,
                duration_secs: if cli.duration_secs > 0 {
                    cli.duration_secs
                } else {
                    5
                },
                logs_per_batch: cli.logs_per_batch,
                event_bytes: cli.event_bytes,
                concurrency: cli.concurrency,
                sink_timeout_secs: cli.sink_timeout_secs,
                sink_delay_ms: cli.sink_delay_ms,
                track_seqs: cli.track_seqs,
            };
            let report = run_direct_sink_check(&params).await;
            if let Some(s) = owned_sink {
                s.shutdown().await;
            }
            let code = if report.passed() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            };
            Some((report.to_json(), code))
        }),
        "sink" => rt.block_on(async {
            let bind = cli
                .sink_bind
                .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 4319)));
            let sink = start_optional_sink_with_options(
                Some(bind),
                cli.sink_delay_ms,
                cli.track_seqs,
                cli.expected_seqs,
                stderr,
            )
            .await?;
            let snap = finish_optional_sink_or_url(sink, "", cli.drain_wait_ms).await;
            Some((
                format!(
                    "{{\n  \"mode\": \"sink\",\n  \"spans\": {},\n  \"trace_batches\": {},\n  \"metric_batches\": {},\n  \"metric_datapoints\": {},\n  \"log_batches\": {},\n  \"log_records\": {},\n  \"log_bytes\": {},\n  \"raw_pii_leaks\": {},\n  \"first_receipt_ns\": {},\n  \"last_receipt_ns\": {}\n}}",
                    snap.received_spans,
                    snap.received_trace_batches,
                    snap.received_metric_batches,
                    snap.received_metric_datapoints,
                    snap.received_log_batches,
                    snap.received_log_records,
                    snap.received_log_bytes,
                    snap.raw_pii_leaks,
                    snap.first_receipt_ns,
                    snap.last_receipt_ns,
                ),
                ExitCode::SUCCESS,
            ))
        }),
        other => {
            let _ = writeln!(
                stderr,
                "invalid mode '{other}' (expected traces, metrics-bomb, tri-signal, transform-logs, syslog-tcp, splunk-hec, prom-rw, mixed-load, direct-sink-check, or sink)"
            );
            return ExitCode::from(2);
        }
    };

    let Some((json, exit_code)) = cli_outcome else {
        return ExitCode::FAILURE;
    };
    let _ = writeln!(stdout, "{json}");
    exit_code
}

/// Benchmark Syslog TCP (RFC 5424 newline-delimited) with embedded PII + sink verification.
#[allow(clippy::cast_precision_loss)]
pub async fn run_syslog_tcp_bench(
    target_addr: &str,
    total_records: u64,
    concurrency: usize,
    sink: Option<&GroundTruthSink>,
    drain_wait_ms: u64,
) -> String {
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpStream;

    let workers = concurrency.max(1);
    let per_worker = total_records.div_ceil(workers as u64).max(1);
    let mut chunks: Vec<Bytes> = Vec::with_capacity(workers);
    for w in 0..workers {
        let start_idx = (w as u64) * per_worker;
        let end_idx = ((w as u64 + 1) * per_worker).min(total_records);
        let mut buf = Vec::with_capacity(
            usize::try_from(end_idx.saturating_sub(start_idx)).unwrap_or(0) * 140,
        );
        for seq in start_idx..end_idx {
            let host_idx = (seq % 10) + 1;
            let _ = std::io::Write::write_fmt(
                &mut buf,
                format_args!(
                    "<134>1 2026-12-23T12:00:00Z web-{host_idx:02} checkout 42 - - user=alice@example.com card=4111-1111-1111-1111 src_ip=198.51.100.7 status=200 seq={seq}\n"
                ),
            );
        }
        chunks.push(Bytes::from(buf));
    }

    let t0 = Instant::now();
    let mut handles = Vec::with_capacity(workers);
    for chunk in chunks {
        let addr = target_addr.to_owned();
        handles.push(tokio::spawn(async move {
            let Ok(mut stream) = TcpStream::connect(&addr).await else {
                return 1u64;
            };
            let _ = stream.set_nodelay(true);
            let write_ok = stream.write_all(&chunk).await.is_ok();
            let _ = stream.shutdown().await;
            u64::from(!write_ok)
        }));
    }
    let mut failed = 0u64;
    for h in handles {
        if let Ok(f) = h.await {
            failed += f;
        }
    }
    let elapsed_ms = u64::try_from(t0.elapsed().as_millis()).unwrap_or(1).max(1);
    if sink.is_some() && drain_wait_ms > 0 {
        tokio::time::sleep(Duration::from_millis(drain_wait_ms)).await;
    }
    let snap = if let Some(s) = sink {
        s.snapshot()
    } else {
        empty_sink_snapshot()
    };
    let rate = (total_records as f64) / (elapsed_ms as f64 / 1000.0);
    format!(
        "{{\n  \"mode\": \"syslog-tcp\",\n  \"total_records_sent\": {total_records},\n  \"elapsed_ms\": {elapsed_ms},\n  \"records_per_sec\": {rate:.1},\n  \"failed_connections\": {failed},\n  \"sink_received_records\": {},\n  \"sink_received_bytes\": {},\n  \"raw_pii_leaks\": {}\n}}",
        snap.received_log_records, snap.received_log_bytes, snap.raw_pii_leaks
    )
}

/// Benchmark Splunk HEC HTTP JSON intake with embedded PII + optional `Authorization` header.
#[allow(clippy::cast_precision_loss, clippy::too_many_lines)]
pub async fn run_splunk_hec_bench(
    target_url: &str,
    auth_header: Option<&str>,
    total_records: u64,
    records_per_batch: usize,
    concurrency: usize,
    sink: Option<&GroundTruthSink>,
    drain_wait_ms: u64,
) -> String {
    let batch_sz = records_per_batch.max(1);
    let mut batches: Vec<Bytes> = Vec::new();
    let mut seq = 0u64;
    while seq < total_records {
        let take = usize::try_from((total_records - seq).min(batch_sz as u64)).unwrap_or(1);
        let mut body = Vec::with_capacity(take * 180);
        for _ in 0..take {
            let host_idx = (seq % 10) + 1;
            let _ = std::io::Write::write_fmt(
                &mut body,
                format_args!(
                    "{{\"time\":1700000000,\"host\":\"web-{host_idx:02}\",\"source\":\"checkout\",\"sourcetype\":\"security\",\"index\":\"prod\",\"event\":\"user=alice@example.com card=4111-1111-1111-1111 src_ip=198.51.100.7 seq={seq}\"}}\n"
                ),
            );
            seq += 1;
        }
        batches.push(Bytes::from(body));
    }

    let queue = Arc::new(Mutex::new(batches.into_iter()));
    let workers = concurrency.max(1);
    let auth_opt = auth_header.map(ToOwned::to_owned);
    let t0 = Instant::now();
    let mut handles = Vec::with_capacity(workers);

    for _ in 0..workers {
        let q = Arc::clone(&queue);
        let url = target_url.to_owned();
        let auth = auth_opt.clone();
        handles.push(tokio::spawn(async move {
            let mut connector = HttpConnector::new();
            connector.set_nodelay(true);
            let client: Client<HttpConnector, Full<Bytes>> =
                Client::builder(TokioExecutor::new()).build(connector);
            let mut lats = Vec::new();
            let mut failed = 0u64;
            let mut retries = 0u64;
            loop {
                let next = {
                    let Ok(mut g) = q.lock() else { break };
                    g.next()
                };
                let Some(payload) = next else { break };
                let mut attempts = 0u32;
                loop {
                    let req_t = Instant::now();
                    let mut rb = Request::builder()
                        .method(Method::POST)
                        .uri(&url)
                        .header(CONTENT_TYPE, "application/json");
                    if let Some(ref a) = auth {
                        rb = rb.header(http::header::AUTHORIZATION, a.as_str());
                    }
                    let Ok(req) = rb.body(Full::new(payload.clone())) else {
                        failed += 1;
                        break;
                    };
                    match client.request(req).await {
                        Ok(resp) if resp.status().is_success() => {
                            let _ = resp.into_body().collect().await;
                            lats.push(
                                u64::try_from(req_t.elapsed().as_micros()).unwrap_or(u64::MAX),
                            );
                            break;
                        }
                        Ok(resp)
                            if (resp.status() == StatusCode::TOO_MANY_REQUESTS
                                || resp.status() == StatusCode::SERVICE_UNAVAILABLE)
                                && attempts < 20 =>
                        {
                            let _ = resp.into_body().collect().await;
                            attempts += 1;
                            retries += 1;
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                        _ => {
                            failed += 1;
                            break;
                        }
                    }
                }
            }
            (lats, failed, retries)
        }));
    }

    let mut all_lats = Vec::new();
    let mut failed = 0u64;
    let mut retries = 0u64;
    for h in handles {
        if let Ok((l, f, r)) = h.await {
            all_lats.extend(l);
            failed += f;
            retries += r;
        }
    }
    let elapsed_ms = u64::try_from(t0.elapsed().as_millis()).unwrap_or(1).max(1);
    if sink.is_some() && drain_wait_ms > 0 {
        tokio::time::sleep(Duration::from_millis(drain_wait_ms)).await;
    }
    let snap = if let Some(s) = sink {
        s.snapshot()
    } else {
        empty_sink_snapshot()
    };
    all_lats.sort_unstable();
    let p99 = percentile(&all_lats, 0.99);
    let rate = (total_records as f64) / (elapsed_ms as f64 / 1000.0);
    format!(
        "{{\n  \"mode\": \"splunk-hec\",\n  \"total_records_sent\": {total_records},\n  \"elapsed_ms\": {elapsed_ms},\n  \"records_per_sec\": {rate:.1},\n  \"p99_us\": {p99},\n  \"failed_requests\": {failed},\n  \"backpressure_retries\": {retries},\n  \"sink_received_records\": {},\n  \"sink_received_bytes\": {},\n  \"raw_pii_leaks\": {}\n}}",
        snap.received_log_records, snap.received_log_bytes, snap.raw_pii_leaks
    )
}

fn snappy_encode_literals_only(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 16);
    encode_varint(raw.len() as u64, &mut out);
    let mut off = 0usize;
    while off < raw.len() {
        let take = (raw.len() - off).min(60_000);
        if take <= 60 {
            out.push(u8::try_from(take - 1).unwrap_or(0) << 2);
        } else {
            let l16 = u16::try_from(take - 1).unwrap_or(u16::MAX);
            out.push(61 << 2);
            out.extend_from_slice(&l16.to_le_bytes());
        }
        out.extend_from_slice(&raw[off..off + take]);
        off += take;
    }
    out
}

/// Benchmark Prometheus Remote Write (`POST /api/v1/write`, Snappy-compressed `prompb.WriteRequest`).
#[allow(clippy::cast_precision_loss, clippy::too_many_lines)]
pub async fn run_prom_rw_bench(
    target_url: &str,
    total_samples: u64,
    samples_per_batch: usize,
    concurrency: usize,
    sink: Option<&GroundTruthSink>,
    drain_wait_ms: u64,
) -> String {
    let batch_sz = samples_per_batch.max(1);
    let mut batches: Vec<Bytes> = Vec::new();
    let mut seq = 0u64;
    while seq < total_samples {
        let take = usize::try_from((total_samples - seq).min(batch_sz as u64)).unwrap_or(1);
        let mut wr = Vec::with_capacity(take * 64);
        for _ in 0..take {
            let host_idx = seq % 32;
            let mut l1 = Vec::new();
            append_len_field(1, b"__name__", &mut l1);
            append_len_field(2, b"http_requests_total", &mut l1);
            let mut l2 = Vec::new();
            append_len_field(1, b"instance", &mut l2);
            append_len_field(2, format!("web-{host_idx:02}").as_bytes(), &mut l2);
            let mut l3 = Vec::new();
            append_len_field(1, b"env", &mut l3);
            append_len_field(2, b"prod", &mut l3);
            let mut smp = Vec::new();
            encode_varint((1 << 3) | 1, &mut smp);
            smp.extend_from_slice(&(seq as f64).to_le_bytes());
            encode_varint(2 << 3, &mut smp);
            encode_varint(1_700_000_000_000 + seq, &mut smp);
            let mut ts = Vec::new();
            append_len_field(1, &l1, &mut ts);
            append_len_field(1, &l2, &mut ts);
            append_len_field(1, &l3, &mut ts);
            append_len_field(2, &smp, &mut ts);
            append_len_field(1, &ts, &mut wr);
            seq += 1;
        }
        batches.push(Bytes::from(snappy_encode_literals_only(&wr)));
    }

    let queue = Arc::new(Mutex::new(batches.into_iter()));
    let workers = concurrency.max(1);
    let t0 = Instant::now();
    let mut handles = Vec::with_capacity(workers);

    for _ in 0..workers {
        let q = Arc::clone(&queue);
        let url = target_url.to_owned();
        handles.push(tokio::spawn(async move {
            let mut connector = HttpConnector::new();
            connector.set_nodelay(true);
            let client: Client<HttpConnector, Full<Bytes>> =
                Client::builder(TokioExecutor::new()).build(connector);
            let mut lats = Vec::new();
            let mut failed = 0u64;
            let mut retries = 0u64;
            loop {
                let next = {
                    let Ok(mut g) = q.lock() else { break };
                    g.next()
                };
                let Some(payload) = next else { break };
                let mut attempts = 0u32;
                loop {
                    let req_t = Instant::now();
                    let Ok(req) = Request::builder()
                        .method(Method::POST)
                        .uri(&url)
                        .header(CONTENT_TYPE, "application/x-protobuf")
                        .header(CONTENT_ENCODING, "snappy")
                        .header("x-prometheus-remote-write-version", "0.1.0")
                        .body(Full::new(payload.clone()))
                    else {
                        failed += 1;
                        break;
                    };
                    match client.request(req).await {
                        Ok(resp) if resp.status().is_success() => {
                            let _ = resp.into_body().collect().await;
                            lats.push(
                                u64::try_from(req_t.elapsed().as_micros()).unwrap_or(u64::MAX),
                            );
                            break;
                        }
                        Ok(resp)
                            if (resp.status() == StatusCode::TOO_MANY_REQUESTS
                                || resp.status() == StatusCode::SERVICE_UNAVAILABLE)
                                && attempts < 20 =>
                        {
                            let _ = resp.into_body().collect().await;
                            attempts += 1;
                            retries += 1;
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                        _ => {
                            failed += 1;
                            break;
                        }
                    }
                }
            }
            (lats, failed, retries)
        }));
    }

    let mut all_lats = Vec::new();
    let mut failed = 0u64;
    let mut retries = 0u64;
    for h in handles {
        if let Ok((l, f, r)) = h.await {
            all_lats.extend(l);
            failed += f;
            retries += r;
        }
    }
    let elapsed_ms = u64::try_from(t0.elapsed().as_millis()).unwrap_or(1).max(1);
    if sink.is_some() && drain_wait_ms > 0 {
        tokio::time::sleep(Duration::from_millis(drain_wait_ms)).await;
    }
    let snap = if let Some(s) = sink {
        s.snapshot()
    } else {
        empty_sink_snapshot()
    };
    all_lats.sort_unstable();
    let p99 = percentile(&all_lats, 0.99);
    let rate = (total_samples as f64) / (elapsed_ms as f64 / 1000.0);
    format!(
        "{{\n  \"mode\": \"prom-rw\",\n  \"total_samples_sent\": {total_samples},\n  \"elapsed_ms\": {elapsed_ms},\n  \"samples_per_sec\": {rate:.1},\n  \"p99_us\": {p99},\n  \"failed_requests\": {failed},\n  \"backpressure_retries\": {retries},\n  \"sink_received_datapoints\": {}\n}}",
        snap.received_metric_datapoints
    )
}

fn parse_compression<E: Write>(raw: &str, stderr: &mut E) -> Option<BenchCompression> {
    match raw {
        "none" | "identity" => Some(BenchCompression::None),
        "gzip" => Some(BenchCompression::Gzip),
        "zstd" => Some(BenchCompression::Zstd),
        other => {
            let _ = writeln!(
                stderr,
                "invalid compression '{other}' (expected none, gzip, or zstd)"
            );
            None
        }
    }
}

fn tri_signal_params_from_cli(cli: &BenchCli, protocol: ExportProtocol) -> TriSignalParams {
    let targets: Vec<String> = cli
        .targets
        .as_deref()
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| vec![cli.target.clone()]);
    TriSignalParams {
        targets,
        protocol,
        traces: BenchParams {
            target_url: cli.target.clone(),
            protocol,
            total_traces: cli.traces,
            spans_per_trace: cli.spans_per_trace,
            spans_per_batch: cli.spans_per_batch,
            concurrency: cli.concurrency,
            error_rate: cli.error_rate,
            slow_rate: cli.slow_rate,
            seed: cli.seed,
            span_padding_bytes: cli.padding_bytes,
        },
        metrics: MetricsBombParams {
            target_url: cli.target.clone(),
            protocol,
            unique_tags: cli.unique_tags,
            bomb_metrics: cli.bomb_metrics,
            healthy_datapoints: cli.healthy_datapoints,
            datapoints_per_batch: cli.datapoints_per_batch,
            concurrency: cli.concurrency,
        },
        log_records: cli.log_records,
        log_templates: cli.log_templates,
        logs_per_batch: cli.logs_per_batch,
        concurrency_per_signal: cli.concurrency,
    }
}

async fn start_optional_sink_with_options<E: Write>(
    bind: Option<SocketAddr>,
    delay_ms: u64,
    track_seqs: bool,
    expected_seqs: u64,
    stderr: &mut E,
) -> Option<Option<GroundTruthSink>> {
    if let Some(addr) = bind {
        match GroundTruthSink::start_with_options(addr, delay_ms, track_seqs, expected_seqs).await {
            Ok(s) => Some(Some(s)),
            Err(err) => {
                let _ = writeln!(stderr, "failed to bind ground-truth sink {addr}: {err}");
                None
            }
        }
    } else {
        Some(None)
    }
}

fn empty_sink_snapshot() -> SinkSnapshot {
    SinkSnapshot {
        received_trace_ids: HashSet::new(),
        received_spans: 0,
        received_trace_batches: 0,
        received_metric_batches: 0,
        received_metric_datapoints: 0,
        received_metric_overflow_attrs: 0,
        received_healthy_metric_datapoints: 0,
        received_metric_label_cardinalities: BTreeMap::new(),
        received_log_batches: 0,
        received_log_records: 0,
        received_log_bytes: 0,
        raw_pii_leaks: 0,
        first_receipt_ns: 0,
        last_receipt_ns: 0,
        destinations: BTreeMap::new(),
    }
}

/// Fixed-length wire payload template supporting zero-allocation in-place `host` and 12-digit
/// zero-padded `seq` stamping across per-worker reused buffers.
#[derive(Debug, Clone)]
pub struct FixedLineTemplate {
    template: Vec<u8>,
    host_offset: usize,
    seq_offset: usize,
}

impl FixedLineTemplate {
    /// Build an RFC 5424 Syslog line template padded deterministically to `event_bytes` (when `> 0`).
    pub fn syslog(event_bytes: usize) -> Self {
        let prefix = b"<134>1 2026-12-23T12:00:00Z web-";
        let host_placeholder = b"01";
        let mid = b" checkout 42 - - user=alice@example.com card=4111-1111-1111-1111 src_ip=198.51.100.7 status=200 seq=";
        let seq_placeholder = b"000000000000";
        let base_len =
            prefix.len() + host_placeholder.len() + mid.len() + seq_placeholder.len() + 1;
        let extra = event_bytes.saturating_sub(base_len);

        let mut template = Vec::with_capacity(base_len + extra);
        template.extend_from_slice(prefix);
        let host_offset = template.len();
        template.extend_from_slice(host_placeholder);
        template.extend_from_slice(mid);
        let seq_offset = template.len();
        template.extend_from_slice(seq_placeholder);
        append_event_padding(&mut template, extra);
        template.push(b'\n');

        Self {
            template,
            host_offset,
            seq_offset,
        }
    }

    /// Build a Splunk HEC JSON NDJSON line template padded deterministically to `event_bytes` (when `> 0`).
    pub fn splunk_hec(event_bytes: usize) -> Self {
        let full_prefix = b"{\"time\":1700000000,\"host\":\"web-";
        let host_placeholder = b"01";
        let full_mid = b"\",\"source\":\"checkout\",\"sourcetype\":\"security\",\"index\":\"prod\",\"event\":\"user=alice@example.com card=4111-1111-1111-1111 src_ip=198.51.100.7 seq=";
        let compact_mid =
            b"\",\"source\":\"app\",\"event\":\"user=alice@example.com card=4111-1111-1111-1111 seq=";
        let seq_placeholder = b"000000000000";
        let suffix = b"\"}\n";

        let full_base_len = full_prefix.len()
            + host_placeholder.len()
            + full_mid.len()
            + seq_placeholder.len()
            + suffix.len();
        let use_compact = event_bytes > 0 && event_bytes < full_base_len;
        let mid: &[u8] = if use_compact { compact_mid } else { full_mid };
        let base_len = full_prefix.len()
            + host_placeholder.len()
            + mid.len()
            + seq_placeholder.len()
            + suffix.len();
        let extra = event_bytes.saturating_sub(base_len);

        let mut template = Vec::with_capacity(base_len + extra);
        template.extend_from_slice(full_prefix);
        let host_offset = template.len();
        template.extend_from_slice(host_placeholder);
        template.extend_from_slice(mid);
        let seq_offset = template.len();
        template.extend_from_slice(seq_placeholder);
        append_event_padding(&mut template, extra);
        template.extend_from_slice(suffix);

        Self {
            template,
            host_offset,
            seq_offset,
        }
    }

    /// Wire byte length of one generated line (including trailing `\n`).
    pub const fn line_len(&self) -> usize {
        self.template.len()
    }

    /// Pre-allocate and pre-populate a reusable worker batch buffer holding `batch_size` lines.
    pub fn build_worker_buffer(&self, batch_size: usize) -> Vec<u8> {
        let cap = batch_size.max(1);
        let mut buf = Vec::with_capacity(cap.saturating_mul(self.template.len()));
        for _ in 0..cap {
            buf.extend_from_slice(&self.template);
        }
        buf
    }

    /// Stamp `count` consecutive lines in-place inside `buf` with `seq = base_seq..base_seq + count`.
    pub fn stamp_batch(&self, buf: &mut [u8], base_seq: u64, count: usize) {
        let line_len = self.template.len();
        for i in 0..count {
            let seq = base_seq.saturating_add(i as u64);
            let off = i * line_len;
            if let Some(host_dst) = buf.get_mut(off + self.host_offset..off + self.host_offset + 2)
            {
                stamp_host_2(host_dst, seq);
            }
            if let Some(seq_dst) = buf.get_mut(off + self.seq_offset..off + self.seq_offset + 12) {
                stamp_u64_12(seq_dst, seq);
            }
        }
    }
}

fn append_event_padding(buf: &mut Vec<u8>, extra: usize) {
    if extra >= 6 {
        buf.extend_from_slice(b" pad=");
        buf.resize(buf.len() + (extra - 5), b'x');
    } else if extra > 0 {
        buf.push(b' ');
        buf.resize(buf.len() + (extra - 1), b'x');
    }
}

#[inline]
fn stamp_host_2(dst: &mut [u8], seq: u64) {
    let host_idx = (seq % 10) + 1;
    if host_idx == 10 {
        dst[0] = b'1';
        dst[1] = b'0';
    } else {
        dst[0] = b'0';
        #[allow(clippy::cast_possible_truncation)]
        {
            dst[1] = b'0' + (host_idx as u8);
        }
    }
}

#[inline]
fn stamp_u64_12(dst: &mut [u8], mut val: u64) {
    for idx in (0..12).rev() {
        #[allow(clippy::cast_possible_truncation)]
        {
            dst[idx] = b'0' + ((val % 10) as u8);
        }
        val /= 10;
    }
}

fn claim_from_budget(rem: &AtomicU64, want: u64) -> u64 {
    let mut cur = rem.load(Ordering::Relaxed);
    while cur > 0 {
        let take = cur.min(want);
        match rem.compare_exchange_weak(cur, cur - take, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return take,
            Err(actual) => cur = actual,
        }
    }
    0
}

#[derive(Debug, Default)]
struct ParsedBenchStats {
    log_records: u64,
    raw_pii_leaks: u64,
    first_receipt_ns: u64,
    last_receipt_ns: u64,
    destinations: BTreeMap<String, DestSinkSnapshot>,
}

impl ParsedBenchStats {
    fn dest(&self, name: &str) -> DestSinkSnapshot {
        self.destinations.get(name).cloned().unwrap_or_default()
    }
}

fn parse_u64_json_val(raw: &[u8]) -> u64 {
    std::str::from_utf8(raw)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

fn parse_dest_snapshot_json(obj: &[u8]) -> DestSinkSnapshot {
    let mut d = DestSinkSnapshot::default();
    let _ = mini_json::for_each_object_field(obj, |k, v| match k {
        "batches" => d.batches = parse_u64_json_val(v),
        "records" => d.records = parse_u64_json_val(v),
        "bytes" => d.bytes = parse_u64_json_val(v),
        "raw_pii_leaks" => d.raw_pii_leaks = parse_u64_json_val(v),
        "first_receipt_ns" => d.first_receipt_ns = parse_u64_json_val(v),
        "last_receipt_ns" => d.last_receipt_ns = parse_u64_json_val(v),
        "unique_seqs" => d.unique_seqs = parse_u64_json_val(v),
        "duplicate_seqs" => d.duplicate_seqs = parse_u64_json_val(v),
        "missing_seqs" => d.missing_seqs = parse_u64_json_val(v),
        _ => {}
    });
    d
}

fn parse_bench_stats_json(body: &[u8]) -> Option<ParsedBenchStats> {
    let mut out = ParsedBenchStats::default();
    let ok = mini_json::for_each_object_field(body, |k, v| match k {
        "log_records" => out.log_records = parse_u64_json_val(v),
        "raw_pii_leaks" => out.raw_pii_leaks = parse_u64_json_val(v),
        "first_receipt_ns" => out.first_receipt_ns = parse_u64_json_val(v),
        "last_receipt_ns" => out.last_receipt_ns = parse_u64_json_val(v),
        "destinations" => {
            let _ = mini_json::for_each_object_field(v, |dname, dobj| {
                out.destinations
                    .insert(dname.to_owned(), parse_dest_snapshot_json(dobj));
            });
        }
        _ => {}
    });
    ok.then_some(out)
}

async fn reset_bench_sink(
    client: &Client<HttpConnector, Full<Bytes>>,
    sink_base: &str,
    track_seqs: bool,
    expected_seqs: u64,
    sink_delay_ms: u64,
) -> Result<(), String> {
    let mut url = format!(
        "{}/_bench_reset?track_seqs={}&expected_seqs={}",
        sink_base.trim_end_matches('/'),
        u8::from(track_seqs),
        expected_seqs,
    );
    if sink_delay_ms > 0 {
        let _ = write!(url, "&delay_ms={sink_delay_ms}");
    }
    let req = Request::builder()
        .method(Method::POST)
        .uri(&url)
        .body(Full::new(Bytes::new()))
        .map_err(|e| format!("invalid reset request {url}: {e}"))?;
    let resp = client
        .request(req)
        .await
        .map_err(|e| format!("failed to POST {url}: {e}"))?;
    let status = resp.status();
    let _ = resp.into_body().collect().await;
    if !status.is_success() {
        return Err(format!("POST {url} returned HTTP {status}"));
    }
    Ok(())
}

async fn fetch_bench_stats(
    client: &Client<HttpConnector, Full<Bytes>>,
    stats_url: &str,
) -> Result<ParsedBenchStats, String> {
    let req = Request::builder()
        .method(Method::GET)
        .uri(stats_url)
        .body(Full::new(Bytes::new()))
        .map_err(|e| format!("invalid stats request {stats_url}: {e}"))?;
    let resp = client
        .request(req)
        .await
        .map_err(|e| format!("failed to GET {stats_url}: {e}"))?;
    let status = resp.status();
    let body = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| format!("failed reading stats body: {e}"))?
        .to_bytes();
    if !status.is_success() {
        return Err(format!("GET {stats_url} returned HTTP {status}"));
    }
    parse_bench_stats_json(&body).ok_or_else(|| "invalid /_bench_stats JSON".to_owned())
}

fn base_url_from_target(target_url: &str) -> String {
    if let Ok(uri) = target_url.parse::<http::Uri>()
        && let (Some(scheme), Some(auth)) = (uri.scheme_str(), uri.authority())
    {
        return format!("{scheme}://{auth}");
    }
    target_url.trim_end_matches('/').to_owned()
}

/// Parameters for coordinated `--mode mixed-load` (Syslog TCP + Splunk HEC + sink-delivered timing).
#[derive(Debug, Clone)]
pub struct MixedLoadParams {
    pub syslog_target: String,
    pub hec_target: String,
    pub auth_header: Option<String>,
    pub sink_url: String,
    pub dest_a: String,
    pub dest_b: String,
    pub duration_secs: u64,
    pub total_records: u64,
    pub logs_per_batch: usize,
    pub event_bytes: usize,
    pub concurrency: usize,
    pub sink_timeout_secs: u64,
    pub sink_delay_ms: u64,
    pub track_seqs: bool,
    pub expected_seqs: u64,
}

/// Result report for coordinated `--mode mixed-load` measuring true sink-delivered throughput.
#[derive(Debug, Clone)]
pub struct MixedLoadReport {
    pub status: &'static str,
    pub failure_reason: String,
    pub delivered_eps: f64,
    pub ingest_eps: f64,
    pub ingest_elapsed_ms: u64,
    pub delivered_elapsed_ms: u64,
    pub sink_receipt_span_ms: u64,
    pub total_sent: u64,
    pub syslog_sent: u64,
    pub hec_sent: u64,
    pub total_input_bytes: u64,
    pub avg_input_bytes: f64,
    pub failed_requests: u64,
    pub retries: u64,
    pub hec_p99_us: u64,
    pub raw_pii_leaks: u64,
    pub missing_dest_a: u64,
    pub missing_dest_b: u64,
    pub dest_a_name: String,
    pub dest_b_name: String,
    pub dest_a: DestSinkSnapshot,
    pub dest_b: DestSinkSnapshot,
}

impl MixedLoadReport {
    /// Returns `true` when both destinations received 100% of sent events with 0 failures,
    /// 0 PII leaks, and exact sequence integrity (when enabled).
    pub const fn passed(&self) -> bool {
        matches!(self.status.as_bytes(), b"PASS")
    }

    /// Serialize the mixed-load report as clean, deterministic JSON.
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(1024);
        out.push_str("{\n  \"mode\": \"mixed-load\",\n  \"status\": ");
        push_json_escaped(&mut out, self.status);
        out.push_str(",\n  \"failure_reason\": ");
        push_json_escaped(&mut out, &self.failure_reason);
        let _ = write!(
            out,
            concat!(
                ",\n",
                "  \"delivered_eps\": {:.1},\n",
                "  \"ingest_eps\": {:.1},\n",
                "  \"ingest_elapsed_ms\": {},\n",
                "  \"delivered_elapsed_ms\": {},\n",
                "  \"sink_receipt_span_ms\": {},\n",
                "  \"total_sent\": {},\n",
                "  \"syslog_sent\": {},\n",
                "  \"hec_sent\": {},\n",
                "  \"total_input_bytes\": {},\n",
                "  \"avg_input_bytes\": {:.2},\n",
                "  \"failed_requests\": {},\n",
                "  \"retries\": {},\n",
                "  \"hec_p99_us\": {},\n",
                "  \"raw_pii_leaks\": {},\n",
                "  \"missing_dest_a\": {},\n",
                "  \"missing_dest_b\": {},\n",
                "  \"dest_a_name\": ",
            ),
            self.delivered_eps,
            self.ingest_eps,
            self.ingest_elapsed_ms,
            self.delivered_elapsed_ms,
            self.sink_receipt_span_ms,
            self.total_sent,
            self.syslog_sent,
            self.hec_sent,
            self.total_input_bytes,
            self.avg_input_bytes,
            self.failed_requests,
            self.retries,
            self.hec_p99_us,
            self.raw_pii_leaks,
            self.missing_dest_a,
            self.missing_dest_b,
        );
        push_json_escaped(&mut out, &self.dest_a_name);
        out.push_str(",\n  \"dest_b_name\": ");
        push_json_escaped(&mut out, &self.dest_b_name);
        out.push_str(",\n  \"dest_a\": ");
        write_dest_snapshot_json(&mut out, &self.dest_a);
        out.push_str(",\n  \"dest_b\": ");
        write_dest_snapshot_json(&mut out, &self.dest_b);
        out.push_str("\n}");
        out
    }
}

fn write_dest_snapshot_json(out: &mut String, d: &DestSinkSnapshot) {
    let _ = write!(
        out,
        "{{\"batches\":{},\"records\":{},\"bytes\":{},\"raw_pii_leaks\":{},\"first_receipt_ns\":{},\"last_receipt_ns\":{},\"unique_seqs\":{},\"duplicate_seqs\":{},\"missing_seqs\":{}}}",
        d.batches,
        d.records,
        d.bytes,
        d.raw_pii_leaks,
        d.first_receipt_ns,
        d.last_receipt_ns,
        d.unique_seqs,
        d.duplicate_seqs,
        d.missing_seqs,
    );
}

async fn run_syslog_worker_stream(
    addr: String,
    template: FixedLineTemplate,
    chunk_records: usize,
    next_seq: Arc<AtomicU64>,
    fixed_budget: Option<Arc<AtomicU64>>,
    gen_deadline: Option<Instant>,
) -> (u64, u64, u64) {
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpStream;

    let Ok(mut stream) = TcpStream::connect(&addr).await else {
        return (0, 0, 1);
    };
    let _ = stream.set_nodelay(true);

    let batch_cap = chunk_records.max(1);
    let line_len = template.line_len();
    let mut buf = template.build_worker_buffer(batch_cap);
    let mut sent = 0u64;
    let mut bytes_sent = 0u64;
    let mut failed = 0u64;

    loop {
        let take = if let Some(ref rem) = fixed_budget {
            let n = claim_from_budget(rem, batch_cap as u64);
            if n == 0 {
                break;
            }
            usize::try_from(n).unwrap_or(batch_cap)
        } else {
            if gen_deadline.is_some_and(|d| Instant::now() >= d) {
                break;
            }
            batch_cap
        };

        let base_seq = next_seq.fetch_add(take as u64, Ordering::Relaxed);
        template.stamp_batch(&mut buf, base_seq, take);
        let wire_len = take * line_len;
        if stream.write_all(&buf[..wire_len]).await.is_err() {
            failed += 1;
            break;
        }
        sent += take as u64;
        bytes_sent += wire_len as u64;
    }

    let _ = stream.shutdown().await;
    (sent, bytes_sent, failed)
}

#[allow(clippy::too_many_arguments)]
async fn run_hec_worker_stream(
    url: String,
    auth: Option<String>,
    template: FixedLineTemplate,
    batch_records: usize,
    next_seq: Arc<AtomicU64>,
    fixed_budget: Option<Arc<AtomicU64>>,
    gen_deadline: Option<Instant>,
    retry_deadline: Instant,
) -> (u64, u64, Vec<u64>, u64, u64) {
    let mut connector = HttpConnector::new();
    connector.set_nodelay(true);
    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build(connector);

    let batch_cap = batch_records.max(1);
    let line_len = template.line_len();
    let mut buf = template.build_worker_buffer(batch_cap);
    let mut sent = 0u64;
    let mut bytes_sent = 0u64;
    let mut lats = Vec::new();
    let mut failed = 0u64;
    let mut retries = 0u64;

    loop {
        let take = if let Some(ref rem) = fixed_budget {
            let n = claim_from_budget(rem, batch_cap as u64);
            if n == 0 {
                break;
            }
            usize::try_from(n).unwrap_or(batch_cap)
        } else {
            if gen_deadline.is_some_and(|d| Instant::now() >= d) {
                break;
            }
            batch_cap
        };

        let base_seq = next_seq.fetch_add(take as u64, Ordering::Relaxed);
        template.stamp_batch(&mut buf, base_seq, take);
        let wire_len = take * line_len;
        let payload = Bytes::copy_from_slice(&buf[..wire_len]);

        let mut backoff_ms = 2u64;
        let mut batch_ok = false;
        loop {
            let req_t = Instant::now();
            let mut rb = Request::builder()
                .method(Method::POST)
                .uri(&url)
                .header(CONTENT_TYPE, "application/json");
            if let Some(ref a) = auth {
                rb = rb.header(http::header::AUTHORIZATION, a.as_str());
            }
            let Ok(req) = rb.body(Full::new(payload.clone())) else {
                failed += 1;
                break;
            };
            match client.request(req).await {
                Ok(resp) if resp.status().is_success() => {
                    let _ = resp.into_body().collect().await;
                    lats.push(u64::try_from(req_t.elapsed().as_micros()).unwrap_or(u64::MAX));
                    batch_ok = true;
                    break;
                }
                Ok(resp)
                    if (resp.status() == StatusCode::TOO_MANY_REQUESTS
                        || resp.status() == StatusCode::SERVICE_UNAVAILABLE)
                        && Instant::now() < retry_deadline =>
                {
                    let _ = resp.into_body().collect().await;
                    retries += 1;
                    let sleep_ms = backoff_ms.min(25);
                    backoff_ms = (backoff_ms.saturating_mul(2)).min(25);
                    tokio::time::sleep(Duration::from_millis(sleep_ms)).await;
                }
                Ok(resp) => {
                    let _ = resp.into_body().collect().await;
                    failed += 1;
                    break;
                }
                Err(_) => {
                    failed += 1;
                    break;
                }
            }
        }
        if batch_ok {
            sent += take as u64;
            bytes_sent += wire_len as u64;
        } else {
            break;
        }
    }

    (sent, bytes_sent, lats, failed, retries)
}

/// Run a coordinated dual-protocol (`Syslog TCP` + `Splunk HEC`) benchmark sharing a single
/// monotonic clock `t0`, polling `GET <sink_url>/_bench_stats` every 50 ms until both
/// destinations reach 100% of `total_sent`, and computing true sink-delivered EPS.
#[allow(clippy::cast_precision_loss, clippy::too_many_lines)]
pub async fn run_mixed_load(params: &MixedLoadParams) -> MixedLoadReport {
    let mut connector = HttpConnector::new();
    connector.set_nodelay(true);
    let ctrl_client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build(connector);

    let sink_base = params.sink_url.trim_end_matches('/').to_owned();
    let reset_expected_seqs = if params.track_seqs {
        if params.expected_seqs > 0 {
            params.expected_seqs
        } else if params.duration_secs == 0 {
            params.total_records
        } else {
            0
        }
    } else {
        0
    };

    if let Err(err) = reset_bench_sink(
        &ctrl_client,
        &sink_base,
        params.track_seqs,
        reset_expected_seqs,
        params.sink_delay_ms,
    )
    .await
    {
        return MixedLoadReport {
            status: "FAILED",
            failure_reason: err,
            delivered_eps: 0.0,
            ingest_eps: 0.0,
            ingest_elapsed_ms: 0,
            delivered_elapsed_ms: 0,
            sink_receipt_span_ms: 0,
            total_sent: 0,
            syslog_sent: 0,
            hec_sent: 0,
            total_input_bytes: 0,
            avg_input_bytes: 0.0,
            failed_requests: 1,
            retries: 0,
            hec_p99_us: 0,
            raw_pii_leaks: 0,
            missing_dest_a: 0,
            missing_dest_b: 0,
            dest_a_name: params.dest_a.clone(),
            dest_b_name: params.dest_b.clone(),
            dest_a: DestSinkSnapshot::default(),
            dest_b: DestSinkSnapshot::default(),
        };
    }

    let has_syslog = !params.syslog_target.trim().is_empty();
    let has_hec = !params.hec_target.trim().is_empty();
    let workers = params.concurrency.max(1);
    let batch_sz = params.logs_per_batch.max(1);
    let syslog_chunk = batch_sz.min(512);

    let (syslog_budget, hec_budget) = if params.duration_secs == 0 {
        if has_syslog && has_hec {
            let half = params.total_records / 2;
            (
                Some(Arc::new(AtomicU64::new(half))),
                Some(Arc::new(AtomicU64::new(params.total_records - half))),
            )
        } else if has_syslog {
            (Some(Arc::new(AtomicU64::new(params.total_records))), None)
        } else {
            (None, Some(Arc::new(AtomicU64::new(params.total_records))))
        }
    } else {
        (None, None)
    };

    let syslog_tpl = FixedLineTemplate::syslog(params.event_bytes);
    let hec_tpl = FixedLineTemplate::splunk_hec(params.event_bytes);
    let next_seq = Arc::new(AtomicU64::new(0));

    // Single monotonic clock started immediately before launching both protocol generators.
    let t0 = Instant::now();
    let gen_deadline =
        (params.duration_secs > 0).then(|| t0 + Duration::from_secs(params.duration_secs));
    let poll_deadline = t0 + Duration::from_secs(params.sink_timeout_secs.max(1));

    let mut syslog_handles = Vec::new();
    if has_syslog {
        for _ in 0..workers {
            syslog_handles.push(tokio::spawn(run_syslog_worker_stream(
                params.syslog_target.clone(),
                syslog_tpl.clone(),
                syslog_chunk,
                Arc::clone(&next_seq),
                syslog_budget.as_ref().map(Arc::clone),
                gen_deadline,
            )));
        }
    }

    let mut hec_handles = Vec::new();
    if has_hec {
        for _ in 0..workers {
            hec_handles.push(tokio::spawn(run_hec_worker_stream(
                params.hec_target.clone(),
                params.auth_header.clone(),
                hec_tpl.clone(),
                batch_sz,
                Arc::clone(&next_seq),
                hec_budget.as_ref().map(Arc::clone),
                gen_deadline,
                poll_deadline,
            )));
        }
    }

    let mut syslog_sent = 0u64;
    let mut syslog_bytes = 0u64;
    let mut hec_sent = 0u64;
    let mut hec_bytes = 0u64;
    let mut failed_requests = 0u64;
    let mut retries = 0u64;
    let mut hec_lats = Vec::new();

    for h in syslog_handles {
        if let Ok((s, b, f)) = h.await {
            syslog_sent += s;
            syslog_bytes += b;
            failed_requests += f;
        }
    }
    for h in hec_handles {
        if let Ok((s, b, l, f, r)) = h.await {
            hec_sent += s;
            hec_bytes += b;
            hec_lats.extend(l);
            failed_requests += f;
            retries += r;
        }
    }

    let ingest_elapsed_ms = u64::try_from(t0.elapsed().as_millis())
        .unwrap_or(u64::MAX)
        .max(1);
    let total_sent = syslog_sent + hec_sent;
    let total_input_bytes = syslog_bytes + hec_bytes;
    let avg_input_bytes = if total_sent > 0 {
        (total_input_bytes as f64) / (total_sent as f64)
    } else {
        0.0
    };
    let ingest_eps = (total_sent as f64) / (ingest_elapsed_ms as f64 / 1000.0);

    // Poll `/_bench_stats` every 50 ms on the SAME `t0` clock until both destinations reach `total_sent`.
    let stats_url = format!("{sink_base}/_bench_stats");
    let check_dest_b = !params.dest_b.is_empty();
    let mut last_stats = ParsedBenchStats::default();
    let mut timed_out = false;
    loop {
        if let Ok(parsed) = fetch_bench_stats(&ctrl_client, &stats_url).await {
            last_stats = parsed;
        }
        let primary_records = last_stats.dest(&params.dest_a).records;
        let secondary_records = if check_dest_b {
            last_stats.dest(&params.dest_b).records
        } else {
            total_sent
        };
        if total_sent == 0 || (primary_records >= total_sent && secondary_records >= total_sent) {
            break;
        }
        let now = Instant::now();
        if now >= poll_deadline {
            timed_out = true;
            break;
        }
        let sleep_for = Duration::from_millis(50).min(poll_deadline.saturating_duration_since(now));
        tokio::time::sleep(sleep_for).await;
    }

    let delivered_elapsed_ms = u64::try_from(t0.elapsed().as_millis())
        .unwrap_or(u64::MAX)
        .max(1);
    let dest_a = last_stats.dest(&params.dest_a);
    let dest_b = if check_dest_b {
        last_stats.dest(&params.dest_b)
    } else {
        DestSinkSnapshot::default()
    };

    let delivered_records = if check_dest_b {
        dest_a.records.min(dest_b.records)
    } else {
        dest_a.records
    };
    let delivered_eps = (delivered_records as f64) / (delivered_elapsed_ms as f64 / 1000.0);

    let min_first_ns = [
        dest_a.first_receipt_ns,
        if check_dest_b {
            dest_b.first_receipt_ns
        } else {
            0
        },
    ]
    .into_iter()
    .filter(|&ns| ns > 0)
    .min()
    .unwrap_or(last_stats.first_receipt_ns);
    let max_last_ns = dest_a
        .last_receipt_ns
        .max(if check_dest_b {
            dest_b.last_receipt_ns
        } else {
            0
        })
        .max(if min_first_ns == 0 {
            last_stats.last_receipt_ns
        } else {
            0
        });
    let sink_receipt_span_ms = if min_first_ns > 0 && max_last_ns >= min_first_ns {
        (max_last_ns - min_first_ns) / 1_000_000
    } else {
        0
    };

    let missing_dest_a = total_sent.saturating_sub(dest_a.records);
    let missing_dest_b = if check_dest_b {
        total_sent.saturating_sub(dest_b.records)
    } else {
        0
    };
    let raw_pii_leaks = last_stats
        .raw_pii_leaks
        .max(dest_a.raw_pii_leaks.saturating_add(dest_b.raw_pii_leaks));

    let mut reasons: Vec<String> = Vec::new();
    if total_sent == 0 {
        reasons.push("total_sent == 0".to_owned());
    }
    if timed_out || missing_dest_a > 0 || missing_dest_b > 0 {
        reasons.push(format!(
            "sink delivery incomplete: missing_dest_a={missing_dest_a}, missing_dest_b={missing_dest_b}"
        ));
    }
    if failed_requests > 0 {
        reasons.push(format!("failed_requests={failed_requests}"));
    }
    if raw_pii_leaks > 0 {
        reasons.push(format!("raw_pii_leaks={raw_pii_leaks}"));
    }
    if params.track_seqs {
        if dest_a.missing_seqs > 0 || dest_a.duplicate_seqs > 0 || dest_a.unique_seqs != total_sent
        {
            reasons.push(format!(
                "dest_a seq mismatch: unique={}, dup={}, missing={}, expected={total_sent}",
                dest_a.unique_seqs, dest_a.duplicate_seqs, dest_a.missing_seqs
            ));
        }
        if check_dest_b
            && (dest_b.missing_seqs > 0
                || dest_b.duplicate_seqs > 0
                || dest_b.unique_seqs != total_sent)
        {
            reasons.push(format!(
                "dest_b seq mismatch: unique={}, dup={}, missing={}, expected={total_sent}",
                dest_b.unique_seqs, dest_b.duplicate_seqs, dest_b.missing_seqs
            ));
        }
    }

    let status = if reasons.is_empty() { "PASS" } else { "FAILED" };
    hec_lats.sort_unstable();
    let hec_p99_us = percentile(&hec_lats, 0.99);

    MixedLoadReport {
        status,
        failure_reason: reasons.join("; "),
        delivered_eps,
        ingest_eps,
        ingest_elapsed_ms,
        delivered_elapsed_ms,
        sink_receipt_span_ms,
        total_sent,
        syslog_sent,
        hec_sent,
        total_input_bytes,
        avg_input_bytes,
        failed_requests,
        retries,
        hec_p99_us,
        raw_pii_leaks,
        missing_dest_a,
        missing_dest_b,
        dest_a_name: params.dest_a.clone(),
        dest_b_name: params.dest_b.clone(),
        dest_a,
        dest_b,
    }
}

/// Parameters for `--mode direct-sink-check` (generator-to-sink capacity calibration).
#[derive(Debug, Clone)]
pub struct DirectSinkCheckParams {
    pub target_url: String,
    pub sink_url: String,
    pub duration_secs: u64,
    pub logs_per_batch: usize,
    pub event_bytes: usize,
    pub concurrency: usize,
    pub sink_timeout_secs: u64,
    pub sink_delay_ms: u64,
    pub track_seqs: bool,
}

/// Result report for `--mode direct-sink-check`.
#[derive(Debug, Clone)]
pub struct DirectSinkCheckReport {
    pub status: &'static str,
    pub failure_reason: String,
    pub direct_eps: f64,
    pub direct_mb_s: f64,
    pub elapsed_ms: u64,
    pub total_sent: u64,
    pub total_input_bytes: u64,
    pub avg_input_bytes: f64,
    pub sink_received: u64,
    pub failed_requests: u64,
    pub retries: u64,
    pub p99_us: u64,
}

impl DirectSinkCheckReport {
    /// Returns `true` when 100% of sent events were confirmed at the sink with 0 failed requests.
    pub const fn passed(&self) -> bool {
        matches!(self.status.as_bytes(), b"PASS")
    }

    /// Serialize direct-sink calibration report as JSON.
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(512);
        out.push_str("{\n  \"mode\": \"direct-sink-check\",\n  \"status\": ");
        push_json_escaped(&mut out, self.status);
        out.push_str(",\n  \"failure_reason\": ");
        push_json_escaped(&mut out, &self.failure_reason);
        let _ = write!(
            out,
            concat!(
                ",\n",
                "  \"direct_eps\": {:.1},\n",
                "  \"direct_mb_s\": {:.2},\n",
                "  \"elapsed_ms\": {},\n",
                "  \"total_sent\": {},\n",
                "  \"total_input_bytes\": {},\n",
                "  \"avg_input_bytes\": {:.2},\n",
                "  \"sink_received\": {},\n",
                "  \"failed_requests\": {},\n",
                "  \"retries\": {},\n",
                "  \"p99_us\": {}\n",
                "}}"
            ),
            self.direct_eps,
            self.direct_mb_s,
            self.elapsed_ms,
            self.total_sent,
            self.total_input_bytes,
            self.avg_input_bytes,
            self.sink_received,
            self.failed_requests,
            self.retries,
            self.p99_us,
        );
        out
    }
}

/// Calibrate direct generator -> `GroundTruthSink` HTTP JSON NDJSON capacity over `duration_secs`.
#[allow(clippy::cast_precision_loss, clippy::too_many_lines)]
pub async fn run_direct_sink_check(params: &DirectSinkCheckParams) -> DirectSinkCheckReport {
    let mut connector = HttpConnector::new();
    connector.set_nodelay(true);
    let ctrl_client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build(connector);

    let sink_base = if params.sink_url.trim().is_empty() {
        base_url_from_target(&params.target_url)
    } else {
        params.sink_url.trim_end_matches('/').to_owned()
    };
    let dest_key = params.target_url.parse::<http::Uri>().map_or_else(
        |_| "default".to_owned(),
        |u| dest_key_for_uri(u.path(), u.query()),
    );

    if let Err(err) = reset_bench_sink(
        &ctrl_client,
        &sink_base,
        params.track_seqs,
        0,
        params.sink_delay_ms,
    )
    .await
    {
        return DirectSinkCheckReport {
            status: "FAILED",
            failure_reason: err,
            direct_eps: 0.0,
            direct_mb_s: 0.0,
            elapsed_ms: 0,
            total_sent: 0,
            total_input_bytes: 0,
            avg_input_bytes: 0.0,
            sink_received: 0,
            failed_requests: 1,
            retries: 0,
            p99_us: 0,
        };
    }

    let tpl = FixedLineTemplate::splunk_hec(params.event_bytes);
    let next_seq = Arc::new(AtomicU64::new(0));
    let workers = params.concurrency.max(1);
    let batch_sz = params.logs_per_batch.max(1);
    let duration_secs = params.duration_secs.max(1);

    let t0 = Instant::now();
    let gen_deadline = t0 + Duration::from_secs(duration_secs);
    let poll_deadline = t0 + Duration::from_secs(params.sink_timeout_secs.max(duration_secs + 5));

    let mut handles = Vec::with_capacity(workers);
    for _ in 0..workers {
        handles.push(tokio::spawn(run_hec_worker_stream(
            params.target_url.clone(),
            None,
            tpl.clone(),
            batch_sz,
            Arc::clone(&next_seq),
            None,
            Some(gen_deadline),
            poll_deadline,
        )));
    }

    let mut total_sent = 0u64;
    let mut total_input_bytes = 0u64;
    let mut failed_requests = 0u64;
    let mut retries = 0u64;
    let mut all_lats = Vec::new();
    for h in handles {
        if let Ok((s, b, l, f, r)) = h.await {
            total_sent += s;
            total_input_bytes += b;
            all_lats.extend(l);
            failed_requests += f;
            retries += r;
        }
    }

    let stats_url = format!("{sink_base}/_bench_stats");
    let mut sink_received = 0u64;
    loop {
        if let Ok(parsed) = fetch_bench_stats(&ctrl_client, &stats_url).await {
            let dest_recs = parsed.dest(&dest_key).records;
            sink_received = if dest_recs > 0 {
                dest_recs
            } else {
                parsed.log_records
            };
        }
        if total_sent == 0 || sink_received >= total_sent || Instant::now() >= poll_deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let elapsed_ms = u64::try_from(t0.elapsed().as_millis())
        .unwrap_or(u64::MAX)
        .max(1);
    let secs = elapsed_ms as f64 / 1000.0;
    let direct_eps = (sink_received as f64) / secs;
    let direct_mb_s = (total_input_bytes as f64 / 1_000_000.0) / secs;
    let avg_input_bytes = if total_sent > 0 {
        (total_input_bytes as f64) / (total_sent as f64)
    } else {
        0.0
    };
    all_lats.sort_unstable();
    let p99_us = percentile(&all_lats, 0.99);

    let mut reasons = Vec::new();
    if total_sent == 0 {
        reasons.push("total_sent == 0".to_owned());
    }
    if failed_requests > 0 {
        reasons.push(format!("failed_requests={failed_requests}"));
    }
    if sink_received < total_sent {
        reasons.push(format!(
            "sink_received ({sink_received}) < total_sent ({total_sent})"
        ));
    }
    let status = if reasons.is_empty() { "PASS" } else { "FAILED" };

    DirectSinkCheckReport {
        status,
        failure_reason: reasons.join("; "),
        direct_eps,
        direct_mb_s,
        elapsed_ms,
        total_sent,
        total_input_bytes,
        avg_input_bytes,
        sink_received,
        failed_requests,
        retries,
        p99_us,
    }
}

#[allow(clippy::cast_precision_loss, clippy::too_many_arguments)]
async fn run_syslog_tcp_bench_buffered(
    target_addr: &str,
    duration_secs: u64,
    total_records: u64,
    logs_per_batch: usize,
    event_bytes: usize,
    concurrency: usize,
    sink: Option<&GroundTruthSink>,
    drain_wait_ms: u64,
) -> String {
    let tpl = FixedLineTemplate::syslog(event_bytes);
    let next_seq = Arc::new(AtomicU64::new(0));
    let budget = (duration_secs == 0).then(|| Arc::new(AtomicU64::new(total_records)));
    let workers = concurrency.max(1);
    let chunk = logs_per_batch.clamp(1, 512);
    let t0 = Instant::now();
    let deadline = (duration_secs > 0).then(|| t0 + Duration::from_secs(duration_secs));

    let mut handles = Vec::with_capacity(workers);
    for _ in 0..workers {
        handles.push(tokio::spawn(run_syslog_worker_stream(
            target_addr.to_owned(),
            tpl.clone(),
            chunk,
            Arc::clone(&next_seq),
            budget.as_ref().map(Arc::clone),
            deadline,
        )));
    }
    let mut sent = 0u64;
    let mut input_bytes = 0u64;
    let mut failed = 0u64;
    for h in handles {
        if let Ok((s, b, f)) = h.await {
            sent += s;
            input_bytes += b;
            failed += f;
        }
    }
    let elapsed_ms = u64::try_from(t0.elapsed().as_millis()).unwrap_or(1).max(1);
    if sink.is_some() && drain_wait_ms > 0 {
        tokio::time::sleep(Duration::from_millis(drain_wait_ms)).await;
    }
    let snap = if let Some(s) = sink {
        s.snapshot()
    } else {
        empty_sink_snapshot()
    };
    let rate = (sent as f64) / (elapsed_ms as f64 / 1000.0);
    let avg_bytes = if sent > 0 {
        input_bytes as f64 / sent as f64
    } else {
        0.0
    };
    format!(
        "{{\n  \"mode\": \"syslog-tcp\",\n  \"total_records_sent\": {sent},\n  \"total_input_bytes\": {input_bytes},\n  \"avg_input_bytes\": {avg_bytes:.2},\n  \"elapsed_ms\": {elapsed_ms},\n  \"records_per_sec\": {rate:.1},\n  \"failed_connections\": {failed},\n  \"sink_received_records\": {},\n  \"sink_received_bytes\": {},\n  \"raw_pii_leaks\": {}\n}}",
        snap.received_log_records, snap.received_log_bytes, snap.raw_pii_leaks
    )
}

#[allow(clippy::cast_precision_loss, clippy::too_many_arguments)]
async fn run_splunk_hec_bench_buffered(
    target_url: &str,
    auth_header: Option<&str>,
    duration_secs: u64,
    total_records: u64,
    logs_per_batch: usize,
    event_bytes: usize,
    concurrency: usize,
    sink: Option<&GroundTruthSink>,
    drain_wait_ms: u64,
) -> String {
    let tpl = FixedLineTemplate::splunk_hec(event_bytes);
    let next_seq = Arc::new(AtomicU64::new(0));
    let budget = (duration_secs == 0).then(|| Arc::new(AtomicU64::new(total_records)));
    let workers = concurrency.max(1);
    let batch_sz = logs_per_batch.max(1);
    let auth_opt = auth_header.map(ToOwned::to_owned);
    let t0 = Instant::now();
    let deadline = (duration_secs > 0).then(|| t0 + Duration::from_secs(duration_secs));
    let retry_deadline = t0 + Duration::from_secs(duration_secs.saturating_add(30));

    let mut handles = Vec::with_capacity(workers);
    for _ in 0..workers {
        handles.push(tokio::spawn(run_hec_worker_stream(
            target_url.to_owned(),
            auth_opt.clone(),
            tpl.clone(),
            batch_sz,
            Arc::clone(&next_seq),
            budget.as_ref().map(Arc::clone),
            deadline,
            retry_deadline,
        )));
    }
    let mut sent = 0u64;
    let mut input_bytes = 0u64;
    let mut failed = 0u64;
    let mut retries = 0u64;
    let mut all_lats = Vec::new();
    for h in handles {
        if let Ok((s, b, l, f, r)) = h.await {
            sent += s;
            input_bytes += b;
            all_lats.extend(l);
            failed += f;
            retries += r;
        }
    }
    let elapsed_ms = u64::try_from(t0.elapsed().as_millis()).unwrap_or(1).max(1);
    if sink.is_some() && drain_wait_ms > 0 {
        tokio::time::sleep(Duration::from_millis(drain_wait_ms)).await;
    }
    let snap = if let Some(s) = sink {
        s.snapshot()
    } else {
        empty_sink_snapshot()
    };
    all_lats.sort_unstable();
    let p99 = percentile(&all_lats, 0.99);
    let rate = (sent as f64) / (elapsed_ms as f64 / 1000.0);
    let avg_bytes = if sent > 0 {
        input_bytes as f64 / sent as f64
    } else {
        0.0
    };
    format!(
        "{{\n  \"mode\": \"splunk-hec\",\n  \"total_records_sent\": {sent},\n  \"total_input_bytes\": {input_bytes},\n  \"avg_input_bytes\": {avg_bytes:.2},\n  \"elapsed_ms\": {elapsed_ms},\n  \"records_per_sec\": {rate:.1},\n  \"p99_us\": {p99},\n  \"failed_requests\": {failed},\n  \"backpressure_retries\": {retries},\n  \"sink_received_records\": {},\n  \"sink_received_bytes\": {},\n  \"raw_pii_leaks\": {}\n}}",
        snap.received_log_records, snap.received_log_bytes, snap.raw_pii_leaks
    )
}

/// Parameters for `--mode transform-logs` (realistic security JSON + PII + CSV enrichment benchmark).
#[derive(Debug, Clone)]
pub struct TransformLogsParams {
    pub target_url: String,
    pub protocol: ExportProtocol,
    pub total_records: u64,
    pub records_per_batch: usize,
    pub concurrency: usize,
}

/// Result report for `--mode transform-logs`.
#[derive(Debug, Clone)]
pub struct TransformLogsReport {
    pub protocol: &'static str,
    pub total_records_sent: u64,
    pub total_batches_sent: u64,
    pub elapsed_ms: u64,
    pub throughput_records_per_sec: f64,
    pub latency_p50_us: u64,
    pub latency_p95_us: u64,
    pub latency_p99_us: u64,
    pub backpressure_retries: u64,
    pub failed_requests: u64,
    pub sink_received_batches: u64,
    pub sink_received_records: u64,
    pub sink_received_bytes: u64,
    pub raw_pii_leaks: u64,
}

impl TransformLogsReport {
    /// Serialize transform-logs report as JSON.
    pub fn to_json(&self) -> String {
        format!(
            concat!(
                "{{\n",
                "  \"mode\": \"transform-logs\",\n",
                "  \"protocol\": \"{}\",\n",
                "  \"total_records_sent\": {},\n",
                "  \"total_batches_sent\": {},\n",
                "  \"elapsed_ms\": {},\n",
                "  \"throughput_records_per_sec\": {:.1},\n",
                "  \"latency_p50_us\": {},\n",
                "  \"latency_p95_us\": {},\n",
                "  \"latency_p99_us\": {},\n",
                "  \"backpressure_retries\": {},\n",
                "  \"failed_requests\": {},\n",
                "  \"sink_received_batches\": {},\n",
                "  \"sink_received_records\": {},\n",
                "  \"sink_received_bytes\": {},\n",
                "  \"raw_pii_leaks\": {}\n",
                "}}"
            ),
            self.protocol,
            self.total_records_sent,
            self.total_batches_sent,
            self.elapsed_ms,
            self.throughput_records_per_sec,
            self.latency_p50_us,
            self.latency_p95_us,
            self.latency_p99_us,
            self.backpressure_retries,
            self.failed_requests,
            self.sink_received_batches,
            self.sink_received_records,
            self.sink_received_bytes,
            self.raw_pii_leaks,
        )
    }
}

/// Build realistic JSON security log OTLP batches: 10% `healthz` (dropped by filter),
/// 90% `edge-gw` JSON events with host (`web-01..web-10`), `src_ip`, PII email + PAN, status, and debug blob.
pub fn build_transform_log_batches(total_records: u64, batch_size: usize) -> Vec<Bytes> {
    let cap = batch_size.max(1);
    let mut batches = Vec::new();
    let mut emitted = 0u64;
    let mut batch_idx = 0u64;
    let mut lines: Vec<String> = Vec::with_capacity(cap);

    while emitted < total_records {
        let chunk = usize::try_from((total_records - emitted).min(cap as u64)).unwrap_or(1);
        lines.clear();
        // 1 of every 10 batches is `healthz` (10% dropped), 9 of every 10 are `edge-gw` security JSON.
        let is_health = batch_idx.is_multiple_of(10);
        if is_health {
            for i in 0..chunk {
                lines.push(format!(r#"{{"path":"/healthz","ok":true,"seq":{i}}}"#));
            }
            let refs: Vec<&[u8]> = lines.iter().map(String::as_bytes).collect();
            batches.push(Bytes::from(encode_synthetic_logs_batch(
                b"healthz", 9, b"INFO", &refs,
            )));
        } else {
            for i in 0..chunk {
                let seq = emitted + i as u64;
                let host_id = (seq % 10) + 1;
                let ip_last = (seq % 200) + 1;
                let latency = 12 + (seq % 180);
                lines.push(format!(
                    r#"{{"host":"web-{host_id:02}","src_ip":"198.51.100.{ip_last}","user":"alice@corp.com","card":"4111-1111-1111-1111","status":200,"latency_ms":{latency},"debug_blob":"verbose-internal-trace-context-0000{seq}"}}"#
                ));
            }
            let refs: Vec<&[u8]> = lines.iter().map(String::as_bytes).collect();
            batches.push(Bytes::from(encode_synthetic_logs_batch(
                b"edge-gw", 13, b"WARN", &refs,
            )));
        }
        emitted += chunk as u64;
        batch_idx += 1;
    }
    batches
}

/// Run the `--mode transform-logs` shootout workload against any OTLP endpoint.
#[allow(clippy::cast_precision_loss)]
pub async fn run_transform_logs_compressed(
    params: &TransformLogsParams,
    compression: BenchCompression,
    sink: Option<&GroundTruthSink>,
    drain_wait_ms: u64,
) -> TransformLogsReport {
    let batches = build_transform_log_batches(params.total_records, params.records_per_batch);
    let total_batches = batches.len() as u64;
    let path_suffix = match params.protocol {
        ExportProtocol::Http => "/v1/logs",
        ExportProtocol::Grpc => "/opentelemetry.proto.collector.logs.v1.LogsService/Export",
    };
    let start = Instant::now();
    let (mut lats, bp, fails) = spray_batches(
        std::slice::from_ref(&params.target_url),
        path_suffix,
        params.protocol,
        compression,
        batches,
        params.concurrency,
    )
    .await;
    let elapsed_ms = u64::try_from(start.elapsed().as_millis())
        .unwrap_or(u64::MAX)
        .max(1);
    lats.sort_unstable();

    let snap = if let Some(s) = sink {
        if drain_wait_ms > 0 {
            tokio::time::sleep(Duration::from_millis(drain_wait_ms)).await;
        }
        s.snapshot()
    } else {
        empty_sink_snapshot()
    };

    TransformLogsReport {
        protocol: match params.protocol {
            ExportProtocol::Http => "http",
            ExportProtocol::Grpc => "grpc",
        },
        total_records_sent: params.total_records,
        total_batches_sent: total_batches,
        elapsed_ms,
        throughput_records_per_sec: (params.total_records as f64) / (elapsed_ms as f64 / 1000.0),
        latency_p50_us: percentile(&lats, 0.50),
        latency_p95_us: percentile(&lats, 0.95),
        latency_p99_us: percentile(&lats, 0.99),
        backpressure_retries: bp,
        failed_requests: fails,
        sink_received_batches: snap.received_log_batches,
        sink_received_records: snap.received_log_records,
        sink_received_bytes: snap.received_log_bytes,
        raw_pii_leaks: snap.raw_pii_leaks,
    }
}

fn scan_json_log_records(payload: &[u8], mut on_record: impl FnMut(&[u8])) -> u64 {
    let mut depth = 0i32;
    let mut in_str = false;
    let mut esc = false;
    let mut obj_start = 0usize;
    let mut count = 0u64;

    for (i, &b) in payload.iter().enumerate() {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' => {
                if depth == 0 {
                    obj_start = i;
                }
                depth += 1;
            }
            b'}' if depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    on_record(&payload[obj_start..=i]);
                    count += 1;
                }
            }
            _ => {}
        }
    }

    if count == 0 && payload.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'[') {
        let mut arr_count = 0u64;
        let _ = mini_json::for_each_array_item(payload, |item| {
            on_record(item);
            arr_count += 1;
        });
        return arr_count;
    }

    count
}

fn count_json_log_records(payload: &[u8]) -> u64 {
    scan_json_log_records(payload, |_| {})
}

async fn fetch_bench_snapshot(sink_url: &str) -> Option<SinkSnapshot> {
    let url = format!("{}/_bench_snapshot", sink_url.trim_end_matches('/'));
    let cli = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let req = Request::builder()
        .method(Method::GET)
        .uri(&url)
        .body(Full::new(Bytes::new()))
        .ok()?;
    let resp = tokio::time::timeout(Duration::from_secs(5), cli.request(req))
        .await
        .ok()?
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body = resp.into_body().collect().await.ok()?.to_bytes();
    let text = std::str::from_utf8(&body).ok()?;
    let mut snap = empty_sink_snapshot();
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        match k {
            "received_spans" => snap.received_spans = v.parse().unwrap_or(0),
            "received_trace_batches" => snap.received_trace_batches = v.parse().unwrap_or(0),
            "received_metric_batches" => snap.received_metric_batches = v.parse().unwrap_or(0),
            "received_metric_datapoints" => {
                snap.received_metric_datapoints = v.parse().unwrap_or(0);
            }
            "received_metric_overflow_attrs" => {
                snap.received_metric_overflow_attrs = v.parse().unwrap_or(0);
            }
            "received_healthy_metric_datapoints" => {
                snap.received_healthy_metric_datapoints = v.parse().unwrap_or(0);
            }
            "received_log_batches" => snap.received_log_batches = v.parse().unwrap_or(0),
            "received_log_records" => snap.received_log_records = v.parse().unwrap_or(0),
            "received_log_bytes" => snap.received_log_bytes = v.parse().unwrap_or(0),
            "raw_pii_leaks" => snap.raw_pii_leaks = v.parse().unwrap_or(0),
            "first_receipt_ns" => snap.first_receipt_ns = v.parse().unwrap_or(0),
            "last_receipt_ns" => snap.last_receipt_ns = v.parse().unwrap_or(0),
            "trace_id" if v.len() == 32 => {
                let mut tid = [0u8; 16];
                let mut ok = true;
                for i in 0..16 {
                    if let Ok(byte) = u8::from_str_radix(&v[i * 2..i * 2 + 2], 16) {
                        tid[i] = byte;
                    } else {
                        ok = false;
                        break;
                    }
                }
                if ok {
                    snap.received_trace_ids.insert(tid);
                }
            }
            _ => {}
        }
    }
    Some(snap)
}

async fn finish_optional_sink_or_url(
    sink: Option<GroundTruthSink>,
    sink_url: &str,
    drain_wait_ms: u64,
) -> SinkSnapshot {
    if let Some(s) = sink {
        if drain_wait_ms > 0 {
            tokio::time::sleep(Duration::from_millis(drain_wait_ms)).await;
        }
        let snap = s.snapshot();
        s.shutdown().await;
        snap
    } else if !sink_url.trim().is_empty() {
        if drain_wait_ms > 0 {
            tokio::time::sleep(Duration::from_millis(drain_wait_ms)).await;
        }
        fetch_bench_snapshot(sink_url)
            .await
            .unwrap_or_else(empty_sink_snapshot)
    } else {
        empty_sink_snapshot()
    }
}

#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss
)]
fn percentile(sorted: &[u64], q: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = (((sorted.len() - 1) as f64) * q).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

#[inline]
fn next_u64(state: &mut u64) -> u64 {
    *state ^= *state >> 12;
    *state ^= *state << 25;
    *state ^= *state >> 27;
    state.wrapping_mul(0x2545_F491_4F6C_DD1D)
}

#[inline]
#[allow(clippy::cast_precision_loss)]
fn next_f64(state: &mut u64) -> f64 {
    (next_u64(state) >> 11) as f64 * (1.0 / ((1u64 << 53) as f64))
}

#[inline]
fn deterministic_tid(seed: u64, trace_num: u64) -> [u8; 16] {
    let mut s = seed ^ trace_num.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    let lo = next_u64(&mut s);
    let hi = next_u64(&mut s);
    let mut tid = [0u8; 16];
    tid[..8].copy_from_slice(&lo.to_le_bytes());
    tid[8..].copy_from_slice(&hi.to_le_bytes());
    tid
}

fn encode_resource(service: &[u8], env: &[u8]) -> Vec<u8> {
    let mut res = Vec::with_capacity(service.len() + env.len() + 48);
    append_kv_bytes(1, b"service.name", service, &mut res);
    append_kv_bytes(1, b"deployment.environment", env, &mut res);
    res
}

fn encode_scope(name: &[u8], version: &[u8]) -> Vec<u8> {
    let mut sc = Vec::with_capacity(name.len() + version.len() + 8);
    append_len_field(1, name, &mut sc);
    append_len_field(2, version, &mut sc);
    sc
}

#[allow(clippy::too_many_arguments)]
fn encode_synthetic_span(
    trace_id: [u8; 16],
    span_id: [u8; 8],
    name: &[u8],
    start_ns: u64,
    end_ns: u64,
    status_code: u8,
    http_status: i64,
    padding: &[u8],
) -> Vec<u8> {
    let mut span = Vec::with_capacity(120 + padding.len());
    append_len_field(1, &trace_id, &mut span);
    append_len_field(2, &span_id, &mut span);
    append_len_field(5, name, &mut span);
    encode_varint((6u64 << 3) | u64::from(WIRE_VARINT), &mut span);
    encode_varint(2, &mut span); // SPAN_KIND_SERVER
    encode_varint((7u64 << 3) | u64::from(WIRE_I64), &mut span);
    span.extend_from_slice(&start_ns.to_le_bytes());
    encode_varint((8u64 << 3) | u64::from(WIRE_I64), &mut span);
    span.extend_from_slice(&end_ns.to_le_bytes());

    // Attribute 1: http.response.status_code = int_value
    let mut any_int = Vec::with_capacity(8);
    encode_varint((3u64 << 3) | u64::from(WIRE_VARINT), &mut any_int);
    encode_varint(http_status.cast_unsigned(), &mut any_int);
    let mut kv_http = Vec::with_capacity(36);
    append_len_field(1, b"http.response.status_code", &mut kv_http);
    append_len_field(2, &any_int, &mut kv_http);
    append_len_field(9, &kv_http, &mut span);

    // Optional padding attribute matching realistic K8s/HTTP metadata size
    if !padding.is_empty() {
        append_kv_bytes(9, b"bench.payload", padding, &mut span);
    }

    // Status (field 15) -> code (field 3)
    let mut status = Vec::with_capacity(4);
    encode_varint((3u64 << 3) | u64::from(WIRE_VARINT), &mut status);
    encode_varint(u64::from(status_code), &mut status);
    append_len_field(15, &status, &mut span);
    span
}

fn append_kv_bytes(field_number: u32, key: &[u8], val: &[u8], out: &mut Vec<u8>) {
    let mut any_val = Vec::with_capacity(val.len() + 4);
    append_len_field(1, val, &mut any_val);
    let mut kv = Vec::with_capacity(key.len() + any_val.len() + 8);
    append_len_field(1, key, &mut kv);
    append_len_field(2, &any_val, &mut kv);
    append_len_field(field_number, &kv, out);
}

fn wrap_trace_batch(resource: &[u8], scope: &[u8], spans_field2: &[u8]) -> Bytes {
    let mut scope_spans = Vec::with_capacity(scope.len() + spans_field2.len() + 8);
    append_len_field(1, scope, &mut scope_spans);
    scope_spans.extend_from_slice(spans_field2);

    let mut rs = Vec::with_capacity(resource.len() + scope_spans.len() + 8);
    append_len_field(1, resource, &mut rs);
    append_len_field(2, &scope_spans, &mut rs);

    let mut req = Vec::with_capacity(rs.len() + 8);
    append_len_field(1, &rs, &mut req);
    Bytes::from(req)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_batches_reproduce_identical_ground_truth_and_valid_otlp_wire() {
        let p = BenchParams {
            total_traces: 200,
            spans_per_trace: 3,
            spans_per_batch: 50,
            error_rate: 0.05,
            slow_rate: 0.05,
            seed: 77,
            span_padding_bytes: 32,
            ..Default::default()
        };
        let p1 = build_deterministic_batches(&p);
        let p2 = build_deterministic_batches(&p);
        assert_eq!(p1, p2);
        assert!(!p1.error_ids.is_empty());
        assert!(!p1.slow_ids.is_empty());

        let mut total_scanned = 0u64;
        for (wire, expected_cnt) in &p1.batches {
            let st = scan_export_trace_request(wire, |_| {}).unwrap();
            assert_eq!(st.spans_scanned, *expected_cnt);
            total_scanned += st.spans_scanned;
        }
        assert_eq!(total_scanned, 600);
    }

    #[test]
    fn percentile_and_report_json_handle_empty_and_populated_inputs() {
        assert_eq!(percentile(&[], 0.99), 0);
        assert_eq!(percentile(&[10, 20, 30, 40, 50], 0.50), 30);
        assert_eq!(percentile(&[10, 20, 30, 40, 50], 0.99), 50);

        let params = BenchParams::default();
        let generated = GroundTruthGenerated::default();
        let snap = empty_sink_snapshot();
        let report = build_report(&params, generated, &snap);
        let json = report.to_json();
        assert!(json.contains("\"error_recall_pct\": 100.00"));
        assert!(json.contains("\"hot_span_reduction_pct\": 0.00"));

        let mb_params = MetricsBombParams::default();
        let mb_report =
            build_metrics_bomb_report(&mb_params, MetricsBombGenerated::default(), &snap);
        let mb_json = mb_report.to_json();
        assert!(mb_json.contains("\"mode\": \"metrics-bomb\""));
        assert!(mb_json.contains("\"healthy_recall_pct\": 100.00"));
    }

    #[test]
    fn bench_cli_rejects_invalid_mode() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_cli(
                [
                    OsString::from("hallow-benchgen"),
                    OsString::from("--mode"),
                    OsString::from("invalid")
                ],
                &mut out,
                &mut err
            ),
            ExitCode::from(2)
        );
        assert!(String::from_utf8(err).unwrap().contains("invalid mode"));
    }

    #[test]
    fn bench_cli_handles_help_and_invalid_protocol() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_cli(
                [OsString::from("hallow-benchgen"), OsString::from("--help")],
                &mut out,
                &mut err
            ),
            ExitCode::SUCCESS
        );
        assert!(String::from_utf8(out).unwrap().contains("hallow-benchgen"));

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_cli(
                [
                    OsString::from("hallow-benchgen"),
                    OsString::from("--protocol"),
                    OsString::from("udp")
                ],
                &mut out,
                &mut err
            ),
            ExitCode::from(2)
        );
        assert!(String::from_utf8(err).unwrap().contains("invalid protocol"));

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_cli(
                [
                    OsString::from("hallow-benchgen"),
                    OsString::from("--compression"),
                    OsString::from("lz4")
                ],
                &mut out,
                &mut err
            ),
            ExitCode::from(2)
        );
        assert!(
            String::from_utf8(err)
                .unwrap()
                .contains("invalid compression")
        );

        let raw = Bytes::from_static(b"hello-otlp-compression-payload");
        assert_eq!(BenchCompression::None.header_value(), None);
        assert_eq!(BenchCompression::Gzip.header_value(), Some("gzip"));
        assert_eq!(BenchCompression::Zstd.header_value(), Some("zstd"));
        let (gz_http, ct) = BenchCompression::Gzip.encode_wire(ExportProtocol::Http, &raw);
        assert_eq!(ct, "application/x-protobuf");
        assert!(gz_http.starts_with(&[0x1f, 0x8b]));
        let (zs_grpc, gct) = BenchCompression::Zstd.encode_wire(ExportProtocol::Grpc, &raw);
        assert_eq!(gct, "application/grpc");
        assert_eq!(zs_grpc[0], 1);

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_cli(
                [OsString::from("hallow-benchgen"), OsString::from("--bogus")],
                &mut out,
                &mut err
            ),
            ExitCode::from(2)
        );
    }

    #[tokio::test]
    async fn transform_logs_generator_and_json_sink_counter_work_end_to_end() {
        assert_eq!(
            count_json_log_records(br#"[{"a":1,"b":{"c":"}x"}},{"a":2}]"#),
            2
        );
        assert_eq!(count_json_log_records(b"{\"a\":1}\n{\"a\":2}\n"), 2);

        let sink = GroundTruthSink::start("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let params = TransformLogsParams {
            target_url: format!("http://{}", sink.addr),
            protocol: ExportProtocol::Http,
            total_records: 20,
            records_per_batch: 10,
            concurrency: 2,
        };
        let report =
            run_transform_logs_compressed(&params, BenchCompression::None, Some(&sink), 50).await;
        assert_eq!(report.total_records_sent, 20);
        assert_eq!(report.sink_received_records, 20);
        assert_eq!(report.raw_pii_leaks, 1); // direct to sink without redaction catches PAN/email!
        assert!(report.to_json().contains("\"mode\": \"transform-logs\""));
        sink.shutdown().await;
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn multi_protocol_bench_modes_run_cleanly_against_live_hallow_sources() {
        let sink = GroundTruthSink::start("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let cfg = crate::config::HallowConfig::from_toml_str(&format!(
            r#"
[ingress]
grpc_addr = "127.0.0.1:0"
http_addr = "127.0.0.1:0"
admin_addr = "127.0.0.1:0"
engine_shards = 1
reuse_port = false

[hot_export]
endpoint = "http://{}"
protocol = "http"
flush_interval = "50ms"

[logs]
enabled = false

[pii]
enabled = true
default_action = "mask"

[sources.syslog]
enabled = true
udp_addr = ""
tcp_addr = "127.0.0.1:0"
flush_interval_ms = 20

[sources.http]
enabled = true
addr = "127.0.0.1:0"
splunk_hec_token = "bench-tok"
"#,
            sink.addr
        ))
        .unwrap();
        let srv = crate::server::start(cfg).await.unwrap();

        let sys_json = run_syslog_tcp_bench(
            &srv.source_addrs.syslog_tcp.unwrap().to_string(),
            20,
            2,
            Some(&sink),
            120,
        )
        .await;
        assert!(sys_json.contains("\"mode\": \"syslog-tcp\""));
        assert!(sys_json.contains("\"failed_connections\": 0"));
        assert!(sys_json.contains("\"raw_pii_leaks\": 0"));

        let http_addr = srv.source_addrs.http_intake.unwrap();
        let hec_json = run_splunk_hec_bench(
            &format!("http://{http_addr}/services/collector/event"),
            Some("Splunk bench-tok"),
            20,
            10,
            2,
            Some(&sink),
            120,
        )
        .await;
        assert!(hec_json.contains("\"mode\": \"splunk-hec\""));
        assert!(hec_json.contains("\"failed_requests\": 0"));
        assert!(hec_json.contains("\"raw_pii_leaks\": 0"));

        let prw_json = run_prom_rw_bench(
            &format!("http://{http_addr}/api/v1/write"),
            20,
            10,
            2,
            Some(&sink),
            120,
        )
        .await;
        assert!(prw_json.contains("\"mode\": \"prom-rw\""));
        assert!(prw_json.contains("\"failed_requests\": 0"));
        assert!(prw_json.contains("\"sink_received_datapoints\": 20"));

        // Also test run_cli entrypoints for syslog-tcp, splunk-hec, and prom-rw + failure branches
        let sys_target = srv.source_addrs.syslog_tcp.unwrap().to_string();
        let hec_target = format!("http://{http_addr}/services/collector/event");
        let prw_target = format!("http://{http_addr}/api/v1/write");
        tokio::task::spawn_blocking(move || {
            for cli_args in [
                vec![
                    "hallow-benchgen",
                    "--mode",
                    "syslog-tcp",
                    "--target",
                    &sys_target,
                    "--log-records",
                    "4",
                    "--concurrency",
                    "1",
                    "--drain-wait-ms",
                    "10",
                ],
                vec![
                    "hallow-benchgen",
                    "--mode",
                    "splunk-hec",
                    "--target",
                    &hec_target,
                    "--auth-header",
                    "Splunk bench-tok",
                    "--log-records",
                    "4",
                    "--logs-per-batch",
                    "2",
                    "--concurrency",
                    "1",
                    "--drain-wait-ms",
                    "10",
                ],
                vec![
                    "hallow-benchgen",
                    "--mode",
                    "prom-rw",
                    "--target",
                    &prw_target,
                    "--unique-tags",
                    "4",
                    "--datapoints-per-batch",
                    "2",
                    "--concurrency",
                    "1",
                    "--drain-wait-ms",
                    "10",
                ],
            ] {
                let args: Vec<OsString> = cli_args.into_iter().map(OsString::from).collect();
                let mut out = Vec::new();
                let mut err = Vec::new();
                assert_eq!(run_cli(args, &mut out, &mut err), ExitCode::SUCCESS);
                assert!(!out.is_empty());
            }
        })
        .await
        .unwrap();

        // Failure & small-literal paths
        let dead_sys = run_syslog_tcp_bench("127.0.0.1:1", 2, 1, None, 0).await;
        assert!(dead_sys.contains("\"failed_connections\": 1"));
        let dead_hec = run_splunk_hec_bench("http://127.0.0.1:1/x", None, 2, 2, 1, None, 0).await;
        assert!(dead_hec.contains("\"failed_requests\": 1"));
        let dead_prw = run_prom_rw_bench("http://127.0.0.1:1/x", 2, 2, 1, None, 0).await;
        assert!(dead_prw.contains("\"failed_requests\": 1"));
        assert!(!snappy_encode_literals_only(b"short").is_empty());

        // Exercise GroundTruthSink /fail (503), zstd Content-Encoding, and multi-destination paths
        let cli: Client<HttpConnector, Full<Bytes>> =
            Client::builder(TokioExecutor::new()).build_http();
        let fail_resp = cli
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://{}/fail", sink.addr))
                    .body(Full::new(Bytes::from_static(b"x")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(fail_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let zst_body = zstd::stream::encode_all(&b"{\"event\":\"ok\"}\n"[..], 1).unwrap();
        for p in [
            "/services/collector/event",
            "/api/v2/logs",
            "/loki/api/v1/push",
            "/_bulk",
        ] {
            let r = cli
                .request(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!("http://{}{p}", sink.addr))
                        .header(CONTENT_ENCODING, "zstd")
                        .body(Full::new(Bytes::from(zst_body.clone())))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
        }
        assert!(sink.snapshot().received_log_records >= 4);

        let stats_resp = cli
            .request(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("http://{}/_bench_stats", sink.addr))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(stats_resp.status(), StatusCode::OK);
        let stats_bytes = stats_resp.into_body().collect().await.unwrap().to_bytes();
        let stats_str = String::from_utf8(stats_bytes.to_vec()).unwrap();
        assert!(stats_str.contains("\"log_records\":"));
        assert!(stats_str.contains("\"raw_pii_leaks\":0"));

        tokio::task::spawn_blocking(|| {
            let args = vec![
                OsString::from("hallow-benchgen"),
                OsString::from("--mode"),
                OsString::from("sink"),
                OsString::from("--sink-bind"),
                OsString::from("127.0.0.1:0"),
                OsString::from("--drain-wait-ms"),
                OsString::from("20"),
            ];
            let mut out = Vec::new();
            let mut err = Vec::new();
            assert_eq!(run_cli(args, &mut out, &mut err), ExitCode::SUCCESS);
            assert!(
                String::from_utf8(out)
                    .unwrap()
                    .contains("\"mode\": \"sink\"")
            );
        })
        .await
        .unwrap();

        srv.shutdown().await;
        sink.shutdown().await;
    }

    #[test]
    fn row_binary_scanner_counts_detects_pii_extracts_seq_and_rejects_corrupt_inputs() {
        use crate::destinations::ExtractedLog;
        use crate::stateful::encode_clickhouse_row_binary;

        assert_eq!(scan_clickhouse_row_binary(&[], |_, _, _| {}).unwrap(), 0);

        let logs = vec![
            ExtractedLog {
                timestamp_ns: 1_700_000_000_000_000_001,
                severity_number: 9,
                severity_text: "INFO".to_owned(),
                service_name: "checkout".to_owned(),
                body: "user=[REDACTED:EMAIL] seq=000000000042 ok".to_owned(),
            },
            ExtractedLog {
                timestamp_ns: 1_700_000_000_000_000_002,
                severity_number: 13,
                severity_text: "WARN".to_owned(),
                service_name: "checkout".to_owned(),
                body: "user=alice@example.com seq=7 leaked".to_owned(),
            },
            ExtractedLog {
                timestamp_ns: 1_700_000_000_000_000_003,
                severity_number: 17,
                severity_text: "ERROR".to_owned(),
                service_name: "payments".to_owned(),
                body: "card=4111-1111-1111-1111 seq=999".to_owned(),
            },
        ];
        let encoded = encode_clickhouse_row_binary(&logs);
        let mut pii_hits = 0u64;
        let mut seqs = Vec::new();
        let rows = scan_clickhouse_row_binary(&encoded, |sev, svc, body| {
            if has_pii_leak(sev) || has_pii_leak(svc) || has_pii_leak(body) {
                pii_hits += 1;
            }
            if let Some(s) = extract_seq_from_bytes(body) {
                seqs.push(s);
            }
        })
        .unwrap();
        assert_eq!(rows, 3);
        assert_eq!(pii_hits, 2);
        assert_eq!(seqs, vec![42, 7, 999]);

        // Truncated timestamp / severity_num
        assert!(scan_clickhouse_row_binary(&[1, 2, 3], |_, _, _| {}).is_err());
        assert!(scan_clickhouse_row_binary(&[0u8; 8], |_, _, _| {}).is_err());
        // Truncated string length varint
        let trunc_len = [0, 0, 0, 0, 0, 0, 0, 0, 9, 0x80];
        assert!(scan_clickhouse_row_binary(&trunc_len, |_, _, _| {}).is_err());
        // Overflowing LEB128 length (>64 bits)
        let mut overflow = vec![0u8; 9];
        overflow.extend_from_slice(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02]);
        assert!(scan_clickhouse_row_binary(&overflow, |_, _, _| {}).is_err());
        // Truncated string payload
        let mut trunc_body = vec![0u8; 9];
        trunc_body.extend_from_slice(&[5, b'a', b'b']);
        assert!(scan_clickhouse_row_binary(&trunc_body, |_, _, _| {}).is_err());
        // Invalid UTF-8 in string column
        let mut bad_utf8 = vec![0u8; 9];
        bad_utf8.extend_from_slice(&[2, 0xFF, 0xFE]);
        assert!(scan_clickhouse_row_binary(&bad_utf8, |_, _, _| {}).is_err());
    }

    #[test]
    fn dest_key_for_uri_maps_all_supported_routes() {
        assert_eq!(dest_key_for_uri("/dest/ch_a", None), "ch_a");
        assert_eq!(
            dest_key_for_uri("/dest/splunk_b/services/collector/event", None),
            "splunk_b"
        );
        assert_eq!(dest_key_for_uri("/dest/", None), "default");
        assert_eq!(dest_key_for_uri("/services/collector", None), "splunk_hec");
        assert_eq!(
            dest_key_for_uri("/services/collector/event", None),
            "splunk_hec"
        );
        assert_eq!(dest_key_for_uri("/clickhouse", None), "clickhouse");
        assert_eq!(dest_key_for_uri("/clickhouse/insert", None), "clickhouse");
        assert_eq!(
            dest_key_for_uri(
                "/",
                Some("database=default&query=INSERT+INTO+hallow_logs+FORMAT+RowBinary")
            ),
            "clickhouse"
        );
        assert_eq!(
            dest_key_for_uri("/", Some("query=format+JSONEachRow")),
            "clickhouse"
        );
        for p in [
            "/v1/logs",
            "/logs",
            "/api/v2/logs",
            "/loki/api/v1/push",
            "/_bulk",
            "/",
        ] {
            assert_eq!(dest_key_for_uri(p, None), "default");
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn ground_truth_sink_per_dest_row_binary_gzip_hec_concat_pii_and_seq_tracking() {
        use crate::destinations::ExtractedLog;
        use crate::stateful::encode_clickhouse_row_binary;

        let sink = GroundTruthSink::start("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let cli: Client<HttpConnector, Full<Bytes>> =
            Client::builder(TokioExecutor::new()).build_http();

        // GET /_bench_reset is rejected with 405
        let bad_reset = cli
            .request(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("http://{}/_bench_reset", sink.addr))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_reset.status(), StatusCode::METHOD_NOT_ALLOWED);

        // POST /_bench_reset enables exact seq tracking for 5 expected seqs (0..5)
        let reset_resp = cli
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "http://{}/_bench_reset?track_seqs=1&expected_seqs=5",
                        sink.addr
                    ))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(reset_resp.status(), StatusCode::OK);
        let reset_body = reset_resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(reset_body.as_ref(), b"{\"reset\":true}");

        // 1) Raw ClickHouse RowBinary (3 rows: seq 0, 1, 2)
        let ch_raw = encode_clickhouse_row_binary(&[
            ExtractedLog {
                timestamp_ns: 1,
                severity_number: 9,
                severity_text: "INFO".to_owned(),
                service_name: "svc".to_owned(),
                body: "clean seq=000000000000".to_owned(),
            },
            ExtractedLog {
                timestamp_ns: 2,
                severity_number: 9,
                severity_text: "INFO".to_owned(),
                service_name: "svc".to_owned(),
                body: "clean seq=000000000001".to_owned(),
            },
            ExtractedLog {
                timestamp_ns: 3,
                severity_number: 9,
                severity_text: "INFO".to_owned(),
                service_name: "svc".to_owned(),
                body: "clean seq=000000000002".to_owned(),
            },
        ]);
        let r1 = cli
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "http://{}/?database=default&query=INSERT+INTO+hallow_logs+FORMAT+RowBinary",
                        sink.addr
                    ))
                    .header(CONTENT_TYPE, "application/octet-stream")
                    .body(Full::new(Bytes::from(ch_raw)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::OK);

        // 2) Gzip ClickHouse RowBinary (2 rows: seq 3 + duplicate seq 1 + raw PII leak; missing seq 4)
        let ch_gz_raw = encode_clickhouse_row_binary(&[
            ExtractedLog {
                timestamp_ns: 4,
                severity_number: 13,
                severity_text: "WARN".to_owned(),
                service_name: "svc".to_owned(),
                body: "user=alice@corp.com seq=000000000003".to_owned(),
            },
            ExtractedLog {
                timestamp_ns: 5,
                severity_number: 9,
                severity_text: "INFO".to_owned(),
                service_name: "svc".to_owned(),
                body: "dup seq=000000000001".to_owned(),
            },
        ]);
        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        gz.write_all(&ch_gz_raw).unwrap();
        let ch_gz = gz.finish().unwrap();
        let r2 = cli
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "http://{}/?database=default&query=INSERT+INTO+hallow_logs+FORMAT+RowBinary",
                        sink.addr
                    ))
                    .header(CONTENT_TYPE, "application/octet-stream")
                    .header(CONTENT_ENCODING, "gzip")
                    .body(Full::new(Bytes::from(ch_gz)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::OK);

        // 3) Splunk HEC concatenated JSON objects without newlines + NDJSON (all 5 unique seqs 0..5)
        let hec_concat = b"{\"event\":\"ok seq=000000000000\"}{\"event\":\"ok seq=000000000001\"}";
        let hec_ndjson = concat!(
            "{\"event\":\"ok seq=000000000002\"}\n",
            "{\"event\":\"ok seq=000000000003\"}\n",
            "{\"event\":\"ok seq=000000000004\"}\n"
        );
        for payload in [hec_concat.as_slice(), hec_ndjson.as_bytes()] {
            let r = cli
                .request(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!("http://{}/services/collector/event", sink.addr))
                        .header(CONTENT_TYPE, "application/json")
                        .body(Full::new(Bytes::copy_from_slice(payload)))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
        }

        // 4) OTLP protobuf sent with application/octet-stream cleanly falls back from RowBinary to OTLP
        let otlp_logs = encode_synthetic_logs_batch(
            b"fallback-svc",
            9,
            b"INFO",
            &[b"otlp seq=000000000000", b"otlp seq=000000000001"],
        );
        let r_fb = cli
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://{}/dest/otlp_fb", sink.addr))
                    .header(CONTENT_TYPE, "application/octet-stream")
                    .body(Full::new(Bytes::from(otlp_logs)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_fb.status(), StatusCode::OK);

        let snap = sink.snapshot();
        assert!(snap.first_receipt_ns > 0);
        assert!(snap.first_receipt_ns <= snap.last_receipt_ns);

        let ch = snap.destinations.get("clickhouse").unwrap();
        assert_eq!(ch.batches, 2);
        assert_eq!(ch.records, 5);
        assert_eq!(ch.raw_pii_leaks, 1);
        assert!(ch.first_receipt_ns > 0 && ch.first_receipt_ns <= ch.last_receipt_ns);
        assert_eq!(ch.unique_seqs, 4);
        assert_eq!(ch.duplicate_seqs, 1);
        assert_eq!(ch.missing_seqs, 1);

        let hec = snap.destinations.get("splunk_hec").unwrap();
        assert_eq!(hec.batches, 2);
        assert_eq!(hec.records, 5);
        assert_eq!(hec.raw_pii_leaks, 0);
        assert!(hec.first_receipt_ns > 0 && hec.first_receipt_ns <= hec.last_receipt_ns);
        assert_eq!(hec.unique_seqs, 5);
        assert_eq!(hec.duplicate_seqs, 0);
        assert_eq!(hec.missing_seqs, 0);

        let fb = snap.destinations.get("otlp_fb").unwrap();
        assert_eq!(fb.records, 2);
        assert_eq!(fb.unique_seqs, 2);

        // Verify GET /_bench_stats JSON round-trips cleanly through our parser
        let parsed = fetch_bench_stats(&cli, &format!("http://{}/_bench_stats", sink.addr))
            .await
            .unwrap();
        assert_eq!(parsed.dest("clickhouse"), *ch);
        assert_eq!(parsed.dest("splunk_hec"), *hec);

        // Reset clears all counters & per-destination maps
        reset_bench_sink(&cli, &format!("http://{}", sink.addr), false, 0, 0)
            .await
            .unwrap();
        let after = sink.snapshot();
        assert_eq!(after.received_log_records, 0);
        assert_eq!(after.first_receipt_ns, 0);
        assert!(after.destinations.is_empty());

        sink.shutdown().await;
    }

    #[test]
    fn mixed_load_templates_hit_exact_target_sizes_and_stamp_monotonic_unique_seqs() {
        for target in [160usize, 512, 1024] {
            let sys = FixedLineTemplate::syslog(target);
            let hec = FixedLineTemplate::splunk_hec(target);
            assert_eq!(sys.line_len(), target);
            assert_eq!(hec.line_len(), target);

            let mut sys_buf = sys.build_worker_buffer(16);
            let mut hec_buf = hec.build_worker_buffer(16);
            let mut seen_sys = Vec::new();
            let mut seen_hec = Vec::new();
            for round in 0..3u64 {
                let base = round * 16;
                sys.stamp_batch(&mut sys_buf, base, 16);
                hec.stamp_batch(&mut hec_buf, base, 16);
                for line in sys_buf.chunks(target) {
                    assert_eq!(line.last(), Some(&b'\n'));
                    assert!(memmem::find(line, b"pad=").is_some());
                    seen_sys.push(extract_seq_from_bytes(line).unwrap());
                }
                assert_eq!(count_json_log_records(&hec_buf), 16);
                for line in hec_buf.chunks(target) {
                    assert_eq!(line.last(), Some(&b'\n'));
                    assert!(memmem::find(line, b"pad=").is_some());
                    seen_hec.push(extract_seq_from_bytes(line).unwrap());
                }
            }
            let expected: Vec<u64> = (0..48).collect();
            assert_eq!(seen_sys, expected);
            assert_eq!(seen_hec, expected);
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn mixed_load_fast_vs_slow_sink_sizing_timeout_and_direct_sink_check() {
        let sink = GroundTruthSink::start("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let cfg = crate::config::HallowConfig::from_toml_str(&format!(
            r#"
[ingress]
grpc_addr = "127.0.0.1:0"
http_addr = "127.0.0.1:0"
admin_addr = "127.0.0.1:0"
engine_shards = 2
reuse_port = false
max_ingest_queue_bytes = "32MiB"

[hot_export]
enabled = false

[logs]
enabled = false

[pii]
enabled = true
default_action = "mask"
detect_email = true
detect_credit_card = true
detect_ssn = false
detect_aws_key = false
detect_gcp_key = false
detect_github_token = false
detect_jwt = false

[sources.syslog]
enabled = true
udp_addr = ""
tcp_addr = "127.0.0.1:0"
batch_max_records = 32
flush_interval_ms = 15

[sources.http]
enabled = true
addr = "127.0.0.1:0"
splunk_hec_token = "bench-hec"

[destinations]
enabled = true

[[destinations.destinations]]
name = "dest_clickhouse_rb"
kind = "clickhouse"
endpoint = "http://{sink_addr}"
database = "default"
table = "hallow_logs"
format = "row_binary"
concurrency = 2
queue_capacity = 2048
max_queue_bytes = 33554432
max_retries = 2
batch_max_wait_ms = 50

[[destinations.destinations]]
name = "dest_splunk_hec"
kind = "splunk_hec"
endpoint = "http://{sink_addr}/services/collector/event"
concurrency = 2
queue_capacity = 2048
max_queue_bytes = 33554432
max_retries = 2
batch_max_wait_ms = 50

[[destinations.routes]]
name = "mixed_fanout_2way"
match_signal = "logs"
match_service = "*"
targets = ["dest_clickhouse_rb", "dest_splunk_hec"]
pool_mode = "fanout"
final_route = true
"#,
            sink_addr = sink.addr
        ))
        .unwrap();
        let srv = crate::server::start(cfg).await.unwrap();
        let syslog_target = srv.source_addrs.syslog_tcp.unwrap().to_string();
        let hec_target = format!(
            "http://{}/services/collector/event",
            srv.source_addrs.http_intake.unwrap()
        );
        let sink_url = format!("http://{}", sink.addr);

        // 1) Fast sink across 160B, 512B, 1024B event sizes with exact seq tracking
        for target_bytes in [160usize, 512, 1024] {
            let params = MixedLoadParams {
                syslog_target: syslog_target.clone(),
                hec_target: hec_target.clone(),
                auth_header: Some("Splunk bench-hec".to_owned()),
                sink_url: sink_url.clone(),
                dest_a: "clickhouse".to_owned(),
                dest_b: "splunk_hec".to_owned(),
                duration_secs: 0,
                total_records: 200,
                logs_per_batch: 25,
                event_bytes: target_bytes,
                concurrency: 2,
                sink_timeout_secs: 30,
                sink_delay_ms: 0,
                track_seqs: true,
                expected_seqs: 0,
            };
            let rep = run_mixed_load(&params).await;
            assert!(
                rep.passed(),
                "expected PASS for {target_bytes}B, got: {}",
                rep.to_json()
            );
            assert_eq!(rep.total_sent, 200);
            assert_eq!(rep.syslog_sent, 100);
            assert_eq!(rep.hec_sent, 100);
            assert_eq!(rep.dest_a.records, 200);
            assert_eq!(rep.dest_b.records, 200);
            assert_eq!(rep.dest_a.unique_seqs, 200);
            assert_eq!(rep.dest_b.unique_seqs, 200);
            assert_eq!(rep.dest_a.missing_seqs, 0);
            assert_eq!(rep.dest_b.missing_seqs, 0);
            assert_eq!(rep.dest_a.duplicate_seqs, 0);
            assert_eq!(rep.dest_b.duplicate_seqs, 0);
            assert_eq!(rep.raw_pii_leaks, 0);
            #[allow(clippy::cast_precision_loss)]
            let target_f = target_bytes as f64;
            assert!(
                (rep.avg_input_bytes - target_f).abs() <= target_f * 0.05,
                "avg_input_bytes={} outside +-5% of {}",
                rep.avg_input_bytes,
                target_bytes
            );
        }

        // 2) Deliberately slow sink (delay_ms = 50): clock MUST wait for delivery so
        //    delivered_eps drops well below ingest_eps!
        let slow_params = MixedLoadParams {
            syslog_target: syslog_target.clone(),
            hec_target: hec_target.clone(),
            auth_header: Some("Splunk bench-hec".to_owned()),
            sink_url: sink_url.clone(),
            dest_a: "clickhouse".to_owned(),
            dest_b: "splunk_hec".to_owned(),
            duration_secs: 0,
            total_records: 600,
            logs_per_batch: 25,
            event_bytes: 512,
            concurrency: 2,
            sink_timeout_secs: 30,
            sink_delay_ms: 50,
            track_seqs: true,
            expected_seqs: 0,
        };
        let slow_rep = run_mixed_load(&slow_params).await;
        assert!(
            slow_rep.passed(),
            "slow sink should still pass once drained: {}",
            slow_rep.to_json()
        );
        assert_eq!(slow_rep.dest_a.records, 600);
        assert_eq!(slow_rep.dest_b.records, 600);
        assert!(
            slow_rep.delivered_eps < slow_rep.ingest_eps * 0.5,
            "expected delivered_eps ({:.1}) < ingest_eps * 0.5 ({:.1}); ingest_ms={}, delivered_ms={}",
            slow_rep.delivered_eps,
            slow_rep.ingest_eps * 0.5,
            slow_rep.ingest_elapsed_ms,
            slow_rep.delivered_elapsed_ms,
        );

        // Clear sink delay back to 0 for timeout & CLI tests
        let ctrl: Client<HttpConnector, Full<Bytes>> =
            Client::builder(TokioExecutor::new()).build_http();
        reset_bench_sink(&ctrl, &sink_url, false, 0, 0)
            .await
            .unwrap();

        // 3) Timeout returns FAILED with exact missing count and run_cli exits with code 1
        let timeout_params = MixedLoadParams {
            syslog_target: syslog_target.clone(),
            hec_target: hec_target.clone(),
            auth_header: Some("Splunk bench-hec".to_owned()),
            sink_url: sink_url.clone(),
            dest_a: "clickhouse".to_owned(),
            dest_b: "missing_dest".to_owned(),
            duration_secs: 0,
            total_records: 40,
            logs_per_batch: 20,
            event_bytes: 160,
            concurrency: 1,
            sink_timeout_secs: 1,
            sink_delay_ms: 0,
            track_seqs: false,
            expected_seqs: 0,
        };
        let timeout_rep = run_mixed_load(&timeout_params).await;
        assert!(!timeout_rep.passed());
        assert_eq!(timeout_rep.status, "FAILED");
        assert_eq!(timeout_rep.missing_dest_a, 0);
        assert_eq!(timeout_rep.missing_dest_b, 40);

        // 4) Direct-sink-check mode + run_cli mixed-load exit codes
        let direct_rep = run_direct_sink_check(&DirectSinkCheckParams {
            target_url: format!("{sink_url}/dest/direct"),
            sink_url: sink_url.clone(),
            duration_secs: 1,
            logs_per_batch: 100,
            event_bytes: 512,
            concurrency: 2,
            sink_timeout_secs: 10,
            sink_delay_ms: 0,
            track_seqs: false,
        })
        .await;
        assert!(
            direct_rep.passed(),
            "direct-sink-check failed: {}",
            direct_rep.to_json()
        );
        assert!(direct_rep.total_sent > 0);
        assert_eq!(direct_rep.sink_received, direct_rep.total_sent);
        assert_eq!(direct_rep.failed_requests, 0);
        assert!(direct_rep.direct_eps > 0.0);
        assert!(direct_rep.direct_mb_s > 0.0);

        let sys_t = syslog_target.clone();
        let hec_t = hec_target.clone();
        let sink_u = sink_url.clone();
        tokio::task::spawn_blocking(move || {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run_cli(
                [
                    "hallow-benchgen",
                    "--mode",
                    "mixed-load",
                    "--syslog-target",
                    &sys_t,
                    "--hec-target",
                    &hec_t,
                    "--auth-header",
                    "Splunk bench-hec",
                    "--sink-url",
                    &sink_u,
                    "--log-records",
                    "40",
                    "--logs-per-batch",
                    "20",
                    "--event-bytes",
                    "512",
                    "--concurrency",
                    "1",
                    "--track-seqs",
                ]
                .into_iter()
                .map(OsString::from),
                &mut out,
                &mut err,
            );
            assert_eq!(code, ExitCode::SUCCESS);
            let pass_stdout = String::from_utf8(out).unwrap();
            assert!(pass_stdout.contains("\"status\": \"PASS\""));
            assert!(pass_stdout.contains("\"delivered_eps\":"));

            // Timeout via CLI returns ExitCode::from(1)
            let mut fail_out = Vec::new();
            let mut fail_err = Vec::new();
            let fail_code = run_cli(
                [
                    "hallow-benchgen",
                    "--mode",
                    "mixed-load",
                    "--syslog-target",
                    &sys_t,
                    "--hec-target",
                    &hec_t,
                    "--auth-header",
                    "Splunk bench-hec",
                    "--sink-url",
                    &sink_u,
                    "--dest-b",
                    "nonexistent",
                    "--log-records",
                    "20",
                    "--logs-per-batch",
                    "10",
                    "--concurrency",
                    "1",
                    "--sink-timeout-secs",
                    "1",
                ]
                .into_iter()
                .map(OsString::from),
                &mut fail_out,
                &mut fail_err,
            );
            assert_eq!(fail_code, ExitCode::from(1));
            let fail_stdout = String::from_utf8(fail_out).unwrap();
            assert!(fail_stdout.contains("\"status\": \"FAILED\""));
            assert!(fail_stdout.contains("\"missing_dest_b\": 20"));
        })
        .await
        .unwrap();

        srv.shutdown().await;
        sink.shutdown().await;
    }
}
