//! Deterministic OTLP load/outage-storm generator (`hallow-benchgen`) and
//! ground-truth OTLP sink verifying exact error/slow-tail recall and RED metric counts.

use crate::cardinality::{SyntheticDataPoint, encode_synthetic_metrics_batch};
use crate::config::ExportProtocol;
use crate::framer::encode_grpc_frame;
use crate::logs::encode_synthetic_logs_batch;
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
use std::collections::{BTreeMap, HashSet};
use std::convert::Infallible;
use std::ffi::OsString;
use std::io::Write;
use std::net::SocketAddr;
use std::pin::Pin;
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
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

/// Ground-truth OTLP HTTP + HTTP/2 gRPC sink that records every received trace ID & span count.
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
}

impl GroundTruthSink {
    /// Start a live ground-truth sink on `bind_addr` (supports both HTTP/1.1 & HTTP/2 gRPC).
    ///
    /// # Errors
    /// Returns an `std::io::Error` if binding fails.
    pub async fn start(bind_addr: SocketAddr) -> std::io::Result<Self> {
        let listener = TcpListener::bind(bind_addr).await?;
        let addr = listener.local_addr()?;
        let state = Arc::new(SinkState::default());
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

    /// Snapshot all currently recorded unique trace IDs and counts.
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

#[allow(clippy::too_many_lines)]
async fn handle_sink_request(
    req: Request<Incoming>,
    state: Arc<SinkState>,
) -> Result<Response<SinkGrpcOk>, Infallible> {
    let path = req.uri().path().to_owned();
    if path == "/_bench_stats" {
        let _ = req.into_body().collect().await;
        let body = format!(
            "{{\"spans\":{},\"trace_batches\":{},\"metric_batches\":{},\"metric_datapoints\":{},\"log_batches\":{},\"log_records\":{},\"log_bytes\":{},\"raw_pii_leaks\":{}}}",
            state.spans.load(Ordering::Relaxed),
            state.trace_batches.load(Ordering::Relaxed),
            state.metric_batches.load(Ordering::Relaxed),
            state.metric_datapoints.load(Ordering::Relaxed),
            state.log_batches.load(Ordering::Relaxed),
            state.log_records.load(Ordering::Relaxed),
            state.log_bytes.load(Ordering::Relaxed),
            state.raw_pii_leaks.load(Ordering::Relaxed),
        );
        let mut resp = Response::new(SinkGrpcOk {
            data: Some(Bytes::from(body)),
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
    let is_grpc = req
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.starts_with("application/grpc"));

    let encoding = req
        .headers()
        .get(CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(str::to_ascii_lowercase);

    if let Ok(collected) = req.into_body().collect().await {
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
            if payload.starts_with(b"[") || payload.starts_with(b"{") {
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
        } else if path.contains("LogsService")
            || path.ends_with("/v1/logs")
            || path == "/logs"
            || path == "/"
            || path.starts_with("/services/collector")
            || path.ends_with("/api/v2/logs")
            || path.ends_with("/loki/api/v1/push")
            || path.ends_with("/_bulk")
        {
            state.log_batches.fetch_add(1, Ordering::Relaxed);
            state
                .log_bytes
                .fetch_add(payload.len() as u64, Ordering::Relaxed);
            if payload.windows(19).any(|w| w == b"4111-1111-1111-1111")
                || payload.windows(14).any(|w| w == b"alice@corp.com")
                || payload.windows(17).any(|w| w == b"alice@example.com")
            {
                state.raw_pii_leaks.fetch_add(1, Ordering::Relaxed);
            }
            if payload.starts_with(b"[") || payload.starts_with(b"{") {
                let n = count_json_log_records(payload);
                state.log_records.fetch_add(n, Ordering::Relaxed);
            } else if let Ok(lstats) = scan_export_logs_request(payload, |_| {}) {
                state
                    .log_records
                    .fetch_add(lstats.logs_scanned, Ordering::Relaxed);
            }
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

    if sink.is_some() && drain_wait_ms > 0 {
        tokio::time::sleep(Duration::from_millis(drain_wait_ms)).await;
    }
    let snap = sink.map_or_else(empty_sink_snapshot, GroundTruthSink::snapshot);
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

    let json_output = match cli.mode.as_str() {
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
                let sink = start_optional_sink(cli.sink_bind, stderr).await?;
                let generated = run_load_compressed(&params, compression).await;
                let snap = finish_optional_sink(sink, cli.drain_wait_ms).await;
                Some(build_report(&params, generated, &snap).to_json())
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
                let sink = start_optional_sink(cli.sink_bind, stderr).await?;
                let generated = run_metrics_bomb_compressed(&params, compression).await;
                let snap = finish_optional_sink(sink, cli.drain_wait_ms).await;
                Some(build_metrics_bomb_report(&params, generated, &snap).to_json())
            })
        }
        "tri-signal" => {
            let params = tri_signal_params_from_cli(&cli, protocol);
            rt.block_on(async {
                let sink = start_optional_sink(cli.sink_bind, stderr).await?;
                let report = run_tri_signal_compressed(
                    &params,
                    compression,
                    sink.as_ref(),
                    cli.drain_wait_ms,
                )
                .await;
                if let Some(s) = sink {
                    s.shutdown().await;
                }
                Some(report.to_json())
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
                let sink = start_optional_sink(cli.sink_bind, stderr).await?;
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
                Some(report.to_json())
            })
        }
        "syslog-tcp" => rt.block_on(async {
            let sink = start_optional_sink(cli.sink_bind, stderr).await?;
            let report = run_syslog_tcp_bench(
                &cli.target,
                cli.log_records,
                cli.concurrency,
                sink.as_ref(),
                cli.drain_wait_ms,
            )
            .await;
            if let Some(s) = sink {
                s.shutdown().await;
            }
            Some(report)
        }),
        "splunk-hec" => rt.block_on(async {
            let sink = start_optional_sink(cli.sink_bind, stderr).await?;
            let report = run_splunk_hec_bench(
                &cli.target,
                cli.auth_header.as_deref(),
                cli.log_records,
                cli.logs_per_batch,
                cli.concurrency,
                sink.as_ref(),
                cli.drain_wait_ms,
            )
            .await;
            if let Some(s) = sink {
                s.shutdown().await;
            }
            Some(report)
        }),
        "prom-rw" => rt.block_on(async {
            let sink = start_optional_sink(cli.sink_bind, stderr).await?;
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
            Some(report)
        }),
        "sink" => rt.block_on(async {
            let bind = cli
                .sink_bind
                .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 4319)));
            let sink = start_optional_sink(Some(bind), stderr).await?;
            let snap = finish_optional_sink(sink, cli.drain_wait_ms).await;
            Some(format!(
                "{{\n  \"mode\": \"sink\",\n  \"spans\": {},\n  \"trace_batches\": {},\n  \"metric_batches\": {},\n  \"metric_datapoints\": {},\n  \"log_batches\": {},\n  \"log_records\": {},\n  \"log_bytes\": {},\n  \"raw_pii_leaks\": {}\n}}",
                snap.received_spans,
                snap.received_trace_batches,
                snap.received_metric_batches,
                snap.received_metric_datapoints,
                snap.received_log_batches,
                snap.received_log_records,
                snap.received_log_bytes,
                snap.raw_pii_leaks,
            ))
        }),
        other => {
            let _ = writeln!(
                stderr,
                "invalid mode '{other}' (expected traces, metrics-bomb, tri-signal, transform-logs, syslog-tcp, splunk-hec, prom-rw, or sink)"
            );
            return ExitCode::from(2);
        }
    };

    let Some(json) = json_output else {
        return ExitCode::FAILURE;
    };
    let _ = writeln!(stdout, "{json}");
    ExitCode::SUCCESS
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
    let snap = sink.map_or_else(empty_sink_snapshot, GroundTruthSink::snapshot);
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
    let snap = sink.map_or_else(empty_sink_snapshot, GroundTruthSink::snapshot);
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
    let snap = sink.map_or_else(empty_sink_snapshot, GroundTruthSink::snapshot);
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

async fn start_optional_sink<E: Write>(
    bind: Option<SocketAddr>,
    stderr: &mut E,
) -> Option<Option<GroundTruthSink>> {
    if let Some(addr) = bind {
        match GroundTruthSink::start(addr).await {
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
    }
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

fn count_json_log_records(payload: &[u8]) -> u64 {
    if payload.starts_with(b"[") {
        // Count top-level JSON array elements (objects at brace depth 1).
        let mut depth = 0i32;
        let mut in_str = false;
        let mut esc = false;
        let mut count = 0u64;
        for &b in payload {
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
                        count += 1;
                    }
                    depth += 1;
                }
                b'}' => depth -= 1,
                _ => {}
            }
        }
        count
    } else {
        // NDJSON: count non-empty lines.
        payload
            .split(|&b| b == b'\n')
            .filter(|l| l.iter().any(|b| !b.is_ascii_whitespace()))
            .count() as u64
    }
}

async fn finish_optional_sink(sink: Option<GroundTruthSink>, drain_wait_ms: u64) -> SinkSnapshot {
    if let Some(s) = sink {
        if drain_wait_ms > 0 {
            tokio::time::sleep(Duration::from_millis(drain_wait_ms)).await;
        }
        let snap = s.snapshot();
        s.shutdown().await;
        snap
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
}
