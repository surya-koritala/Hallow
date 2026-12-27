//! Unified high-throughput Enterprise HTTP Intake Source (`#![forbid(unsafe_code)]`, 0 extra crates):
//!
//! Serves drop-in HTTP/1.1 + HTTP/2 (optional TLS/mTLS + Gzip/Zstd) endpoints for:
//! - **Splunk HEC:** `POST /services/collector/event`, `/services/collector`, `/services/collector/raw`, `GET /services/collector/health`
//! - **Datadog Agent:** `POST /api/v2/logs`, `/v1/input`, `POST /api/v2/series` (metrics -> Cardinality Firewall!)
//! - **Elasticsearch / `OpenSearch` Bulk:** `POST /_bulk`, `POST /{index}/_bulk`
//! - **Grafana Loki:** `POST /loki/api/v1/push`
//! - **Generic HTTP Webhook:** `POST /webhook`, `POST /ingest`, `POST /ingest/{service}`

use crate::config::ServerTlsConfig;
use crate::direct_path::{
    DirectLogContext, DirectLogState, HecDirectOutcome, dispatch_splunk_hec_direct,
};
use crate::sources::mini_json;
use crate::sources::{
    OtlpLogBatchEncoder, OtlpMetricBatchEncoder, SourceMetrics, SourceSink, bind_source_tcp,
    constant_time_eq, decompress_http_body, resolve_secret, severity_text_to_otlp,
};
use crate::tls::ReloadableServerTls;
use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE, HeaderValue};
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use serde::Deserialize;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// Declarative `[sources.http]` configuration for Splunk HEC, Datadog, Elastic `_bulk`, Loki, and Webhooks.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HttpIntakeConfig {
    pub enabled: bool,
    pub addr: String,
    pub max_request_bytes: usize,
    pub max_decompressed_bytes: usize,
    pub splunk_hec_token: String,
    pub splunk_hec_token_env: String,
    pub datadog_api_key: String,
    pub datadog_api_key_env: String,
    pub bearer_token: String,
    pub bearer_token_env: String,
    pub default_service: String,
    pub reuse_port: bool,
    pub tls: ServerTlsConfig,
}

impl Default for HttpIntakeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            addr: "0.0.0.0:8088".to_owned(),
            max_request_bytes: 16 * 1024 * 1024,
            max_decompressed_bytes: 64 * 1024 * 1024,
            splunk_hec_token: String::new(),
            splunk_hec_token_env: String::new(),
            datadog_api_key: String::new(),
            datadog_api_key_env: String::new(),
            bearer_token: String::new(),
            bearer_token_env: String::new(),
            default_service: "http-intake".to_owned(),
            reuse_port: true,
            tls: ServerTlsConfig::default(),
        }
    }
}

/// Handle to a running Enterprise HTTP Intake listener.
#[derive(Debug)]
pub struct HttpIntakeHandle {
    pub addr: Option<SocketAddr>,
    task: Option<JoinHandle<()>>,
}

impl HttpIntakeHandle {
    /// Wait for the HTTP intake server to shut down cleanly.
    pub async fn join(mut self) {
        if let Some(t) = self.task.take() {
            let _ = t.await;
        }
    }
}

#[derive(Clone)]
struct IntakeState {
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    direct_ctx: Option<DirectLogContext>,
    max_req: usize,
    max_decomp: usize,
    splunk_token: Option<Arc<str>>,
    datadog_key: Option<Arc<str>>,
    bearer_token: Option<Arc<str>>,
    default_service: Arc<str>,
}

/// Bind and spawn the Enterprise HTTP Intake listener (`Splunk HEC`, `Datadog`, `Elastic _bulk`,
/// `Loki`, `Webhook`).
///
/// # Errors
/// Returns `std::io::Error` on invalid bind address or TLS cert failure.
pub fn spawn_http_intake_source(
    cfg: &HttpIntakeConfig,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<HttpIntakeHandle> {
    spawn_http_intake_source_with_direct(cfg, sink, metrics, shutdown_rx, None)
}

/// Bind and spawn the Enterprise HTTP Intake listener with optional single-pass direct log path
/// support for Splunk HEC endpoints (`/services/collector`, `/services/collector/event`,
/// `/services/collector/raw`).
///
/// # Errors
/// Returns `std::io::Error` on invalid bind address or TLS cert failure.
pub fn spawn_http_intake_source_with_direct(
    cfg: &HttpIntakeConfig,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    mut shutdown_rx: watch::Receiver<bool>,
    direct_ctx: Option<DirectLogContext>,
) -> std::io::Result<HttpIntakeHandle> {
    if !cfg.enabled {
        return Ok(HttpIntakeHandle {
            addr: None,
            task: None,
        });
    }
    let addr: SocketAddr = cfg.addr.trim().parse().map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid sources.http.addr: {e}"),
        )
    })?;
    let tls = ReloadableServerTls::new(&cfg.tls, &[b"h2", b"http/1.1"])
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
    let listener = bind_source_tcp(addr, cfg.reuse_port)?;
    let bound = listener.local_addr()?;

    let state = IntakeState {
        sink,
        metrics,
        direct_ctx,
        max_req: cfg.max_request_bytes.max(1024),
        max_decomp: cfg
            .max_decompressed_bytes
            .max(cfg.max_request_bytes.max(1024)),
        splunk_token: resolve_secret(&cfg.splunk_hec_token_env, &cfg.splunk_hec_token)
            .map(Arc::<str>::from),
        datadog_key: resolve_secret(&cfg.datadog_api_key_env, &cfg.datadog_api_key)
            .map(Arc::<str>::from),
        bearer_token: resolve_secret(&cfg.bearer_token_env, &cfg.bearer_token)
            .map(Arc::<str>::from),
        default_service: Arc::from(cfg.default_service.as_str()),
    };

    let task = tokio::spawn(async move {
        let mut conns: Vec<JoinHandle<()>> = Vec::new();
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { continue };
                    let _ = stream.set_nodelay(true);
                    let acceptor = tls.load();
                    let st = state.clone();
                    let mut conn_shutdown = shutdown_rx.clone();
                    conns.retain(|h| !h.is_finished());
                    conns.push(tokio::spawn(async move {
                        let svc = service_fn(move |req| {
                            let st = st.clone();
                            async move { Ok::<_, Infallible>(handle_intake_request(req, &st).await) }
                        });
                        if let Some(acc) = acceptor {
                            if let Ok(tls_s) = acc.accept(stream).await {
                                let builder = AutoServerBuilder::new(TokioExecutor::new());
                                let conn = builder.serve_connection(TokioIo::new(tls_s), svc);
                                tokio::pin!(conn);
                                tokio::select! {
                                    _ = conn.as_mut() => {}
                                    _ = conn_shutdown.changed() => {
                                        conn.as_mut().graceful_shutdown();
                                        let _ = tokio::time::timeout(Duration::from_millis(250), conn).await;
                                    }
                                }
                            }
                        } else {
                            let builder = AutoServerBuilder::new(TokioExecutor::new());
                            let conn = builder.serve_connection(TokioIo::new(stream), svc);
                            tokio::pin!(conn);
                            tokio::select! {
                                _ = conn.as_mut() => {}
                                _ = conn_shutdown.changed() => {
                                    conn.as_mut().graceful_shutdown();
                                    let _ = tokio::time::timeout(Duration::from_millis(250), conn).await;
                                }
                            }
                        }
                    }));
                }
            }
        }
        for mut c in conns {
            if tokio::time::timeout(Duration::from_millis(300), &mut c)
                .await
                .is_err()
            {
                c.abort();
            }
        }
    });

    Ok(HttpIntakeHandle {
        addr: Some(bound),
        task: Some(task),
    })
}

#[allow(clippy::too_many_lines)]
async fn handle_intake_request(
    req: Request<Incoming>,
    state: &IntakeState,
) -> Response<Full<Bytes>> {
    let path = req.uri().path().to_owned();
    let query = req.uri().query().unwrap_or("").to_owned();
    let method = req.method().clone();

    if method == Method::GET && path == "/services/collector/health" {
        return json_resp(StatusCode::OK, r#"{"text":"HEC is healthy","code":17}"#);
    }
    if method != Method::POST {
        return json_resp(
            StatusCode::METHOD_NOT_ALLOWED,
            r#"{"error":"method not allowed"}"#,
        );
    }

    // Route-specific authentication enforcement before reading request body.
    if is_splunk_path(&path) {
        if let Some(ref expected) = state.splunk_token
            && !check_splunk_auth(req.headers(), expected)
        {
            state.metrics.rejected_auth.fetch_add(1, Ordering::Relaxed);
            return json_resp(
                StatusCode::FORBIDDEN,
                r#"{"text":"Invalid token","code":4}"#,
            );
        }
    } else if is_datadog_path(&path) {
        if let Some(ref expected) = state.datadog_key
            && !check_datadog_auth(req.headers(), expected)
        {
            state.metrics.rejected_auth.fetch_add(1, Ordering::Relaxed);
            return json_resp(StatusCode::FORBIDDEN, r#"{"errors":["Forbidden"]}"#);
        }
    } else if let Some(ref expected) = state.bearer_token
        && !check_bearer_auth(req.headers(), expected)
    {
        state.metrics.rejected_auth.fetch_add(1, Ordering::Relaxed);
        return json_resp(StatusCode::UNAUTHORIZED, r#"{"error":"unauthorized"}"#);
    }

    let encoding = req
        .headers()
        .get(CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();

    let Ok(raw_body) = read_bounded_body(req.into_body(), state.max_req).await else {
        state
            .metrics
            .rejected_bad_payload
            .fetch_add(1, Ordering::Relaxed);
        return json_resp(
            StatusCode::PAYLOAD_TOO_LARGE,
            r#"{"error":"payload too large"}"#,
        );
    };

    // Prometheus Remote Write uses Snappy framing (`Content-Encoding: snappy`) directly.
    if path == "/api/v1/write" {
        let is_snappy = encoding.is_empty() || encoding.eq_ignore_ascii_case("snappy");
        return handle_prom_rw_route(&raw_body, is_snappy, state);
    }

    let body = match decompress_http_body(&encoding, &raw_body, state.max_decomp) {
        Ok(b) => b,
        Err(msg) => {
            state
                .metrics
                .rejected_bad_payload
                .fetch_add(1, Ordering::Relaxed);
            return json_resp_owned(StatusCode::BAD_REQUEST, format!(r#"{{"error":"{msg}"}}"#));
        }
    };

    let is_hec_event = path == "/services/collector" || path == "/services/collector/event";
    let is_hec_raw = path == "/services/collector/raw";
    if (is_hec_event || is_hec_raw)
        && let Some(ref dctx) = state.direct_ctx
        && !dctx.capture.is_active()
    {
        let dstate = Arc::clone(&*dctx.state_rx.borrow());
        if DirectLogState::is_active(&dstate) {
            return match dispatch_splunk_hec_direct(
                &body,
                &query,
                is_hec_raw,
                &state.default_service,
                &dstate,
                &dctx.pools,
                &dctx.runtime_metrics,
            )
            .await
            {
                HecDirectOutcome::Accepted(n) => {
                    state
                        .metrics
                        .splunk_hec_events
                        .fetch_add(n as u64, Ordering::Relaxed);
                    json_resp(StatusCode::OK, r#"{"text":"Success","code":0}"#)
                }
                HecDirectOutcome::Invalid => {
                    state
                        .metrics
                        .rejected_bad_payload
                        .fetch_add(1, Ordering::Relaxed);
                    let bad_body = if is_hec_raw {
                        r#"{"text":"No data","code":5}"#
                    } else {
                        r#"{"text":"Invalid data format","code":6}"#
                    };
                    json_resp(StatusCode::BAD_REQUEST, bad_body)
                }
                HecDirectOutcome::Backpressure => {
                    state
                        .metrics
                        .backpressure_drops
                        .fetch_add(1, Ordering::Relaxed);
                    json_resp(
                        StatusCode::SERVICE_UNAVAILABLE,
                        r#"{"text":"Server is busy","code":9}"#,
                    )
                }
            };
        }
    }

    dispatch_intake_route(&path, &query, &body, state)
}

#[allow(clippy::too_many_arguments)]
fn send_decoded_logs(
    decoded: Option<(Bytes, usize)>,
    counter: &std::sync::atomic::AtomicU64,
    ok_status: StatusCode,
    ok_body: &'static str,
    bad_body: &'static str,
    bp_status: StatusCode,
    bp_body: &'static str,
    state: &IntakeState,
) -> Response<Full<Bytes>> {
    let Some((otlp, n)) = decoded else {
        state
            .metrics
            .rejected_bad_payload
            .fetch_add(1, Ordering::Relaxed);
        return json_resp(StatusCode::BAD_REQUEST, bad_body);
    };
    if !state.sink.send_logs(otlp) {
        state
            .metrics
            .backpressure_drops
            .fetch_add(1, Ordering::Relaxed);
        return json_resp(bp_status, bp_body);
    }
    counter.fetch_add(n as u64, Ordering::Relaxed);
    if ok_status == StatusCode::NO_CONTENT {
        let mut resp = Response::new(Full::new(Bytes::new()));
        *resp.status_mut() = StatusCode::NO_CONTENT;
        resp
    } else if ok_body.is_empty() {
        json_resp_owned(ok_status, format!(r#"{{"accepted":{n}}}"#))
    } else {
        json_resp(ok_status, ok_body)
    }
}

fn handle_prom_rw_route(
    raw: &[u8],
    snappy_encoded: bool,
    state: &IntakeState,
) -> Response<Full<Bytes>> {
    let Some((otlp, n)) =
        crate::sources::decode_prom_remote_write(raw, snappy_encoded, state.max_decomp)
    else {
        state
            .metrics
            .rejected_bad_payload
            .fetch_add(1, Ordering::Relaxed);
        return json_resp(
            StatusCode::BAD_REQUEST,
            r#"{"error":"invalid prometheus remote write"}"#,
        );
    };
    if !state.sink.send_metrics(otlp) {
        state
            .metrics
            .backpressure_drops
            .fetch_add(1, Ordering::Relaxed);
        return json_resp(StatusCode::TOO_MANY_REQUESTS, r#"{"error":"backpressure"}"#);
    }
    state
        .metrics
        .prom_rw_samples
        .fetch_add(n as u64, Ordering::Relaxed);
    let mut resp = Response::new(Full::new(Bytes::new()));
    *resp.status_mut() = StatusCode::NO_CONTENT;
    resp
}

fn handle_datadog_series_route(body: &[u8], state: &IntakeState) -> Response<Full<Bytes>> {
    let Some((otlp, n)) = decode_datadog_series(body) else {
        state
            .metrics
            .rejected_bad_payload
            .fetch_add(1, Ordering::Relaxed);
        return json_resp(StatusCode::BAD_REQUEST, r#"{"errors":["invalid series"]}"#);
    };
    if !state.sink.send_metrics(otlp) {
        state
            .metrics
            .backpressure_drops
            .fetch_add(1, Ordering::Relaxed);
        return json_resp(
            StatusCode::TOO_MANY_REQUESTS,
            r#"{"errors":["backpressure"]}"#,
        );
    }
    state
        .metrics
        .datadog_series
        .fetch_add(n as u64, Ordering::Relaxed);
    json_resp(StatusCode::ACCEPTED, r#"{"errors":[]}"#)
}

#[allow(clippy::too_many_lines)]
fn dispatch_intake_route(
    path: &str,
    query: &str,
    body: &[u8],
    state: &IntakeState,
) -> Response<Full<Bytes>> {
    if path == "/services/collector" || path == "/services/collector/event" {
        return send_decoded_logs(
            decode_splunk_hec_events(body, &state.default_service),
            &state.metrics.splunk_hec_events,
            StatusCode::OK,
            r#"{"text":"Success","code":0}"#,
            r#"{"text":"Invalid data format","code":6}"#,
            StatusCode::SERVICE_UNAVAILABLE,
            r#"{"text":"Server is busy","code":9}"#,
            state,
        );
    }
    if path == "/services/collector/raw" {
        return send_decoded_logs(
            decode_splunk_hec_raw(body, query, &state.default_service),
            &state.metrics.splunk_hec_events,
            StatusCode::OK,
            r#"{"text":"Success","code":0}"#,
            r#"{"text":"No data","code":5}"#,
            StatusCode::SERVICE_UNAVAILABLE,
            r#"{"text":"Server is busy","code":9}"#,
            state,
        );
    }
    if path == "/api/v2/logs" || path == "/v1/input" || path.starts_with("/v1/input/") {
        return send_decoded_logs(
            decode_datadog_logs(body, &state.default_service),
            &state.metrics.datadog_logs,
            StatusCode::ACCEPTED,
            "{}",
            r#"{"errors":["invalid json"]}"#,
            StatusCode::TOO_MANY_REQUESTS,
            r#"{"errors":["backpressure"]}"#,
            state,
        );
    }
    if path == "/api/v2/series" {
        return handle_datadog_series_route(body, state);
    }
    if path == "/_bulk" || path.ends_with("/_bulk") {
        let default_index = path
            .trim_start_matches('/')
            .strip_suffix("/_bulk")
            .unwrap_or("");
        return send_decoded_logs(
            decode_elastic_bulk(body, default_index, &state.default_service),
            &state.metrics.elastic_bulk_events,
            StatusCode::OK,
            r#"{"took":1,"errors":false,"items":[]}"#,
            r#"{"error":"invalid bulk ndjson"}"#,
            StatusCode::TOO_MANY_REQUESTS,
            r#"{"error":"backpressure"}"#,
            state,
        );
    }
    if path == "/loki/api/v1/push" {
        return send_decoded_logs(
            decode_loki_push(body, &state.default_service),
            &state.metrics.loki_events,
            StatusCode::NO_CONTENT,
            "",
            r#"{"error":"invalid loki push"}"#,
            StatusCode::TOO_MANY_REQUESTS,
            r#"{"error":"backpressure"}"#,
            state,
        );
    }
    if path == "/wef" || path == "/wsman" {
        return send_decoded_logs(
            crate::sources::extra_protocols::decode_wef_xml_events(body, &state.default_service),
            &state.metrics.wef_events,
            StatusCode::OK,
            r#"{"accepted":true}"#,
            r#"{"error":"invalid wef xml"}"#,
            StatusCode::TOO_MANY_REQUESTS,
            r#"{"error":"backpressure"}"#,
            state,
        );
    }
    if path == "/write" || path == "/api/v2/write" {
        let (batch, bad) = crate::sources::extra_protocols::decode_influx_line_protocol(
            body,
            &state.default_service,
        );
        if bad > 0 {
            state
                .metrics
                .rejected_bad_payload
                .fetch_add(bad as u64, Ordering::Relaxed);
        }
        let Some((otlp, n)) = batch else {
            return json_resp(
                StatusCode::BAD_REQUEST,
                r#"{"error":"invalid influx line protocol"}"#,
            );
        };
        if !state.sink.send_metrics(otlp) {
            state
                .metrics
                .backpressure_drops
                .fetch_add(1, Ordering::Relaxed);
            return json_resp(StatusCode::TOO_MANY_REQUESTS, r#"{"error":"backpressure"}"#);
        }
        state
            .metrics
            .influx_graphite_samples
            .fetch_add(n as u64, Ordering::Relaxed);
        let mut resp = Response::new(Full::new(Bytes::new()));
        *resp.status_mut() = StatusCode::NO_CONTENT;
        return resp;
    }
    if path == "/gelf" {
        let decoded = crate::sources::extra_protocols::decode_gelf_payload(
            body,
            state.max_decomp,
            &state.default_service,
        )
        .ok();
        return send_decoded_logs(
            decoded,
            &state.metrics.gelf_events,
            StatusCode::ACCEPTED,
            r#"{"accepted":true}"#,
            r#"{"error":"invalid gelf payload"}"#,
            StatusCode::TOO_MANY_REQUESTS,
            r#"{"error":"backpressure"}"#,
            state,
        );
    }
    if path == "/webhook" || path == "/ingest" || path.starts_with("/ingest/") {
        let svc = path
            .strip_prefix("/ingest/")
            .filter(|s| !s.is_empty())
            .unwrap_or(&state.default_service);
        return send_decoded_logs(
            decode_webhook_payload(body, svc),
            &state.metrics.webhook_events,
            StatusCode::OK,
            "",
            r#"{"error":"empty payload"}"#,
            StatusCode::TOO_MANY_REQUESTS,
            r#"{"error":"backpressure"}"#,
            state,
        );
    }
    json_resp(StatusCode::NOT_FOUND, r#"{"error":"not found"}"#)
}

// ============================================================================
// Pure-Safe Protocol Decoders (Splunk HEC, Datadog, Elastic _bulk, Loki, Webhook)
// ============================================================================

/// Decode Splunk HEC `/services/collector/event` JSON objects (single, concatenated, or NDJSON).
pub fn decode_splunk_hec_events(body: &[u8], default_service: &str) -> Option<(Bytes, usize)> {
    let mut enc = OtlpLogBatchEncoder::new("hallow.source.splunk_hec");
    let mut pos = 0usize;
    loop {
        mini_json::skip_ws(body, &mut pos);
        if pos >= body.len() {
            break;
        }
        let (start, end) = mini_json::skip_value(body, &mut pos, 0)?;
        let obj = &body[start..end];
        if !obj.starts_with(b"{") {
            return None;
        }
        let mut event_body: Option<String> = None;
        let mut host = String::new();
        let mut source = String::new();
        let mut sourcetype = String::new();
        let mut index = String::new();
        let mut ts_ns = 0u64;

        if !mini_json::for_each_object_field(obj, |k, v| match k {
            "event" => event_body = Some(mini_json::value_as_string(v)),
            "host" => host = mini_json::value_as_string(v),
            "source" => source = mini_json::value_as_string(v),
            "sourcetype" => sourcetype = mini_json::value_as_string(v),
            "index" => index = mini_json::value_as_string(v),
            "time" => ts_ns = parse_splunk_epoch_ns(v),
            _ => {}
        }) {
            return None;
        }
        let ev_text = event_body.unwrap_or_else(|| String::from_utf8_lossy(obj).into_owned());
        let svc = if !sourcetype.is_empty() {
            sourcetype.as_bytes()
        } else if !source.is_empty() {
            source.as_bytes()
        } else {
            default_service.as_bytes()
        };
        let mut attrs: Vec<(&[u8], &[u8])> = Vec::with_capacity(4);
        if !host.is_empty() {
            attrs.push((b"host", host.as_bytes()));
        }
        if !source.is_empty() {
            attrs.push((b"splunk.source", source.as_bytes()));
        }
        if !sourcetype.is_empty() {
            attrs.push((b"splunk.sourcetype", sourcetype.as_bytes()));
        }
        if !index.is_empty() {
            attrs.push((b"splunk.index", index.as_bytes()));
        }
        enc.push_record(svc, ts_ns, 9, b"INFO", ev_text.as_bytes(), &attrs);
    }
    enc.finish()
}

/// Decode Splunk HEC `/services/collector/raw` newline-delimited raw lines with query metadata.
pub fn decode_splunk_hec_raw(
    body: &[u8],
    query: &str,
    default_service: &str,
) -> Option<(Bytes, usize)> {
    let mut host = "";
    let mut source = "";
    let mut sourcetype = "";
    let mut index = "";
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            match k {
                "host" => host = v,
                "source" => source = v,
                "sourcetype" => sourcetype = v,
                "index" => index = v,
                _ => {}
            }
        }
    }
    let svc = if sourcetype.is_empty() {
        default_service.as_bytes()
    } else {
        sourcetype.as_bytes()
    };
    let mut attrs: Vec<(&[u8], &[u8])> = Vec::with_capacity(4);
    if !host.is_empty() {
        attrs.push((b"host", host.as_bytes()));
    }
    if !source.is_empty() {
        attrs.push((b"splunk.source", source.as_bytes()));
    }
    if !sourcetype.is_empty() {
        attrs.push((b"splunk.sourcetype", sourcetype.as_bytes()));
    }
    if !index.is_empty() {
        attrs.push((b"splunk.index", index.as_bytes()));
    }
    let mut enc = OtlpLogBatchEncoder::new("hallow.source.splunk_hec");
    for line in body.split(|&b| b == b'\n') {
        let trimmed = line.strip_suffix(b"\r").unwrap_or(line);
        if trimmed.is_empty() {
            continue;
        }
        enc.push_record(svc, 0, 9, b"INFO", trimmed, &attrs);
    }
    enc.finish()
}

/// Decode Datadog Agent `/api/v2/logs` JSON array (or single JSON object).
pub fn decode_datadog_logs(body: &[u8], default_service: &str) -> Option<(Bytes, usize)> {
    let mut enc = OtlpLogBatchEncoder::new("hallow.source.datadog_logs");
    let mut pos = 0;
    mini_json::skip_ws(body, &mut pos);
    let trimmed = &body[pos..];

    let mut handle_obj = |obj: &[u8]| -> bool {
        let mut service = String::new();
        let mut message = String::new();
        let mut hostname = String::new();
        let mut ddsource = String::new();
        let mut ddtags = String::new();
        let mut status = String::new();
        if !mini_json::for_each_object_field(obj, |k, v| match k {
            "service" => service = mini_json::value_as_string(v),
            "message" => message = mini_json::value_as_string(v),
            "hostname" => hostname = mini_json::value_as_string(v),
            "ddsource" => ddsource = mini_json::value_as_string(v),
            "ddtags" => ddtags = mini_json::value_as_string(v),
            "status" => status = mini_json::value_as_string(v),
            _ => {}
        }) {
            return false;
        }
        let svc = if service.is_empty() {
            default_service.as_bytes()
        } else {
            service.as_bytes()
        };
        let body_bytes = if message.is_empty() {
            obj
        } else {
            message.as_bytes()
        };
        let sev = severity_text_to_otlp(&status);
        let mut attrs: Vec<(&[u8], &[u8])> = Vec::with_capacity(3);
        if !hostname.is_empty() {
            attrs.push((b"host", hostname.as_bytes()));
        }
        if !ddsource.is_empty() {
            attrs.push((b"dd.source", ddsource.as_bytes()));
        }
        if !ddtags.is_empty() {
            attrs.push((b"dd.tags", ddtags.as_bytes()));
        }
        enc.push_record(svc, 0, sev, status.as_bytes(), body_bytes, &attrs);
        true
    };

    if trimmed.starts_with(b"[") {
        let mut ok = true;
        if !mini_json::for_each_array_item(trimmed, |el| {
            if !handle_obj(el) {
                ok = false;
            }
        }) || !ok
        {
            return None;
        }
    } else if trimmed.starts_with(b"{") {
        if !handle_obj(trimmed) {
            return None;
        }
    } else {
        return None;
    }
    enc.finish()
}

/// Decode Datadog Agent `/api/v2/series` JSON payload into OTLP `ExportMetricsServiceRequest`.
pub fn decode_datadog_series(body: &[u8]) -> Option<(Bytes, usize)> {
    let mut enc = OtlpMetricBatchEncoder::new("hallow.source.datadog_series", b"datadog-agent");
    let mut ok = true;
    if !mini_json::for_each_object_field(body, |k, v| {
        if k != "series" {
            return;
        }
        if !mini_json::for_each_array_item(v, |item| {
            let mut metric = String::new();
            let mut is_sum = false;
            let mut tags: Vec<(String, String)> = Vec::new();
            let mut points: Vec<(u64, f64)> = Vec::new();
            let parsed = mini_json::for_each_object_field(item, |sk, sv| match sk {
                "metric" => metric = mini_json::value_as_string(sv),
                "type" => {
                    let s = mini_json::value_as_string(sv);
                    is_sum = s == "1" || s.eq_ignore_ascii_case("count");
                }
                "tags" => {
                    let _ = mini_json::for_each_array_item(sv, |t| {
                        let ts = mini_json::value_as_string(t);
                        if let Some((tk, tv)) = ts.split_once(':') {
                            tags.push((tk.to_owned(), tv.to_owned()));
                        } else if !ts.is_empty() {
                            tags.push(("tag".to_owned(), ts));
                        }
                    });
                }
                "points" => {
                    let _ = mini_json::for_each_array_item(sv, |pt| {
                        let mut ts_s = 0u64;
                        let mut val = 0.0f64;
                        let _ = mini_json::for_each_object_field(pt, |pk, pv| match pk {
                            "timestamp" => {
                                ts_s = mini_json::value_as_string(pv).parse::<u64>().unwrap_or(0);
                            }
                            "value" => {
                                val = mini_json::value_as_string(pv).parse::<f64>().unwrap_or(0.0);
                            }
                            _ => {}
                        });
                        points.push((ts_s.saturating_mul(1_000_000_000), val));
                    });
                }
                _ => {}
            });
            if !parsed || metric.is_empty() {
                ok = false;
                return;
            }
            let lbl_refs: Vec<(&[u8], &[u8])> = tags
                .iter()
                .map(|(tk, tv)| (tk.as_bytes(), tv.as_bytes()))
                .collect();
            for (ts_ns, val) in points {
                enc.push_gauge_or_sum(metric.as_bytes(), is_sum, ts_ns, val, &lbl_refs);
            }
        }) {
            ok = false;
        }
    }) || !ok
    {
        return None;
    }
    enc.finish()
}

/// Decode Elasticsearch / `OpenSearch` `/_bulk` NDJSON action+document pairs into OTLP logs.
pub fn decode_elastic_bulk(
    body: &[u8],
    default_index: &str,
    default_service: &str,
) -> Option<(Bytes, usize)> {
    let mut enc = OtlpLogBatchEncoder::new("hallow.source.elastic_bulk");
    let mut lines = body
        .split(|&b| b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
        .filter(|l| !l.is_empty());

    while let Some(action_line) = lines.next() {
        let mut idx_name = default_index.to_owned();
        let mut is_delete = false;
        let parsed = mini_json::for_each_object_field(action_line, |act, meta| {
            if act == "delete" {
                is_delete = true;
            }
            let _ = mini_json::for_each_object_field(meta, |mk, mv| {
                if mk == "_index" {
                    idx_name = mini_json::value_as_string(mv);
                }
            });
        });
        if !parsed {
            return None;
        }
        if is_delete {
            continue;
        }
        let doc = lines.next()?;
        let svc = if idx_name.is_empty() {
            default_service.as_bytes()
        } else {
            idx_name.as_bytes()
        };
        let mut attrs: Vec<(&[u8], &[u8])> = Vec::with_capacity(1);
        if !idx_name.is_empty() {
            attrs.push((b"es.index", idx_name.as_bytes()));
        }
        enc.push_record(svc, 0, 9, b"INFO", doc, &attrs);
    }
    enc.finish()
}

/// Decode Grafana Loki `/loki/api/v1/push` JSON stream payloads into OTLP logs.
pub fn decode_loki_push(body: &[u8], default_service: &str) -> Option<(Bytes, usize)> {
    let mut enc = OtlpLogBatchEncoder::new("hallow.source.loki");
    let mut ok = true;
    if !mini_json::for_each_object_field(body, |k, v| {
        if k != "streams" {
            return;
        }
        if !mini_json::for_each_array_item(v, |stream_obj| {
            let mut labels: Vec<(String, String)> = Vec::new();
            let mut entries: Vec<(u64, String)> = Vec::new();
            let parsed = mini_json::for_each_object_field(stream_obj, |sk, sv| match sk {
                "stream" => {
                    let _ = mini_json::for_each_object_field(sv, |lk, lv| {
                        labels.push((lk.to_owned(), mini_json::value_as_string(lv)));
                    });
                }
                "values" => {
                    let _ = mini_json::for_each_array_item(sv, |pair| {
                        let mut idx = 0;
                        let mut ts_ns = 0u64;
                        let mut line = String::new();
                        let _ = mini_json::for_each_array_item(pair, |cell| {
                            if idx == 0 {
                                ts_ns =
                                    mini_json::value_as_string(cell).parse::<u64>().unwrap_or(0);
                            } else if idx == 1 {
                                line = mini_json::value_as_string(cell);
                            }
                            idx += 1;
                        });
                        if idx >= 2 {
                            entries.push((ts_ns, line));
                        }
                    });
                }
                _ => {}
            });
            if !parsed {
                ok = false;
                return;
            }
            let svc_name = labels
                .iter()
                .find(|(lk, _)| {
                    lk == "service_name" || lk == "service" || lk == "app" || lk == "job"
                })
                .map_or(default_service, |(_, lv)| lv.as_str());
            let lbl_refs: Vec<(&[u8], &[u8])> = labels
                .iter()
                .map(|(lk, lv)| (lk.as_bytes(), lv.as_bytes()))
                .collect();
            for (ts_ns, line) in entries {
                enc.push_record(
                    svc_name.as_bytes(),
                    ts_ns,
                    9,
                    b"INFO",
                    line.as_bytes(),
                    &lbl_refs,
                );
            }
        }) {
            ok = false;
        }
    }) || !ok
    {
        return None;
    }
    enc.finish()
}

/// Decode generic HTTP/Webhook payload (JSON array, single JSON object, NDJSON, or raw lines).
pub fn decode_webhook_payload(body: &[u8], service: &str) -> Option<(Bytes, usize)> {
    let mut enc = OtlpLogBatchEncoder::new("hallow.source.webhook");
    let mut pos = 0;
    mini_json::skip_ws(body, &mut pos);
    let trimmed = &body[pos..];
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with(b"[") {
        if !mini_json::for_each_array_item(trimmed, |el| {
            enc.push_record(service.as_bytes(), 0, 9, b"INFO", el, &[]);
        }) {
            return None;
        }
    } else {
        for line in trimmed.split(|&b| b == b'\n') {
            let l = line.strip_suffix(b"\r").unwrap_or(line);
            if !l.is_empty() {
                enc.push_record(service.as_bytes(), 0, 9, b"INFO", l, &[]);
            }
        }
    }
    enc.finish()
}

fn parse_splunk_epoch_ns(raw: &[u8]) -> u64 {
    let s = mini_json::value_as_string(raw);
    let Ok(secs) = s.trim().parse::<f64>() else {
        return 0;
    };
    if !secs.is_finite() || secs <= 0.0 {
        return 0;
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    {
        (secs * 1_000_000_000.0) as u64
    }
}

fn is_splunk_path(path: &str) -> bool {
    path.starts_with("/services/collector")
}

fn is_datadog_path(path: &str) -> bool {
    path.starts_with("/api/v2/logs")
        || path.starts_with("/api/v2/series")
        || path.starts_with("/v1/input")
}

fn check_splunk_auth(headers: &HeaderMap, expected: &str) -> bool {
    let Some(raw) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let provided = raw
        .strip_prefix("Splunk ")
        .or_else(|| raw.strip_prefix("Bearer "))
        .unwrap_or("");
    constant_time_eq(provided.as_bytes(), expected.as_bytes())
}

fn check_datadog_auth(headers: &HeaderMap, expected: &str) -> bool {
    let Some(raw) = headers.get("dd-api-key").and_then(|v| v.to_str().ok()) else {
        return false;
    };
    constant_time_eq(raw.as_bytes(), expected.as_bytes())
}

fn check_bearer_auth(headers: &HeaderMap, expected: &str) -> bool {
    let Some(raw) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Some(provided) = raw.strip_prefix("Bearer ") else {
        return false;
    };
    constant_time_eq(provided.as_bytes(), expected.as_bytes())
}

async fn read_bounded_body(mut body: Incoming, max_bytes: usize) -> Result<Vec<u8>, ()> {
    let mut out = Vec::with_capacity(4096);
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|_| ())?;
        if let Ok(data) = frame.into_data() {
            if out.len().saturating_add(data.len()) > max_bytes {
                return Err(());
            }
            out.extend_from_slice(&data);
        }
    }
    Ok(out)
}

fn json_resp(status: StatusCode, body: &'static str) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(Bytes::from_static(body.as_bytes())));
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    resp
}

fn json_resp_owned(status: StatusCode, body: String) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(Bytes::from(body)));
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{scan_export_logs_request, scan_export_metrics_request};
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use hyper_util::client::legacy::Client;
    use std::io::Write;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicBool;

    #[derive(Default)]
    struct TestSink {
        logs: Mutex<Vec<Bytes>>,
        metrics: Mutex<Vec<Bytes>>,
        reject: AtomicBool,
    }

    impl SourceSink for TestSink {
        fn send_logs(&self, otlp_payload: Bytes) -> bool {
            if self.reject.load(Ordering::Relaxed) {
                return false;
            }
            self.logs.lock().unwrap().push(otlp_payload);
            true
        }
        fn send_metrics(&self, otlp_payload: Bytes) -> bool {
            if self.reject.load(Ordering::Relaxed) {
                return false;
            }
            self.metrics.lock().unwrap().push(otlp_payload);
            true
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn live_http_intake_serves_splunk_hec_datadog_elastic_loki_webhook_with_auth_and_gzip() {
        let sink = Arc::new(TestSink::default());
        let metrics = Arc::new(SourceMetrics::default());
        let (tx, rx) = watch::channel(false);

        // Disabled no-op check
        let off = spawn_http_intake_source(
            &HttpIntakeConfig::default(),
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx.clone(),
        )
        .unwrap();
        assert!(off.addr.is_none());

        let cfg = HttpIntakeConfig {
            enabled: true,
            addr: "127.0.0.1:0".to_owned(),
            splunk_hec_token: "hec-secret".to_owned(),
            datadog_api_key: "dd-secret".to_owned(),
            bearer_token: "bearer-secret".to_owned(),
            ..HttpIntakeConfig::default()
        };
        let handle = spawn_http_intake_source(
            &cfg,
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx,
        )
        .unwrap();
        let addr = handle.addr.unwrap();
        let client = Client::builder(TokioExecutor::new()).build_http();

        // 1. Splunk HEC health + auth failure + valid JSON + valid /raw (gzip!)
        let h_resp = client
            .request(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("http://{addr}/services/collector/health"))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(h_resp.status(), StatusCode::OK);

        let bad_hec = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://{addr}/services/collector/event"))
                    .header(AUTHORIZATION, "Splunk wrong")
                    .body(Full::new(Bytes::from_static(b"{}")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_hec.status(), StatusCode::FORBIDDEN);

        let hec_body = br#"{"time":1700000000.5,"host":"web-01","source":"app","sourcetype":"json","index":"prod","event":"hello hec"}
{"host":"web-02","event":{"k":"v"}}"#;
        let ok_hec = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://{addr}/services/collector/event"))
                    .header(AUTHORIZATION, "Splunk hec-secret")
                    .body(Full::new(Bytes::from_static(hec_body)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_hec.status(), StatusCode::OK);

        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        gz.write_all(b"raw line 1\r\nraw line 2\n").unwrap();
        let gz_raw = gz.finish().unwrap();
        let raw_hec = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "http://{addr}/services/collector/raw?host=h1&source=s1&sourcetype=st1&index=idx1"
                    ))
                    .header(AUTHORIZATION, "Splunk hec-secret")
                    .header(CONTENT_ENCODING, "gzip")
                    .body(Full::new(Bytes::from(gz_raw)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(raw_hec.status(), StatusCode::OK);

        // 2. Datadog Logs + Series (auth failure + valid)
        let bad_dd = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://{addr}/api/v2/logs"))
                    .body(Full::new(Bytes::from_static(b"[]")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_dd.status(), StatusCode::FORBIDDEN);

        let dd_logs = br#"[{"service":"checkout","hostname":"n1","ddsource":"nginx","ddtags":"env:prod","status":"error","message":"boom"}]"#;
        let ok_dd_logs = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://{addr}/api/v2/logs"))
                    .header("dd-api-key", "dd-secret")
                    .body(Full::new(Bytes::from_static(dd_logs)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_dd_logs.status(), StatusCode::ACCEPTED);

        let dd_series = br#"{"series":[{"metric":"sys.cpu","type":3,"tags":["env:prod","singleton"],"points":[{"timestamp":1700000000,"value":42.5}]}]}"#;
        let ok_dd_series = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://{addr}/api/v2/series"))
                    .header("dd-api-key", "dd-secret")
                    .body(Full::new(Bytes::from_static(dd_series)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_dd_series.status(), StatusCode::ACCEPTED);

        // 3. Elasticsearch _bulk (with bearer auth)
        let es_bulk = b"{\"index\":{\"_index\":\"logs-app\"}}\n{\"msg\":\"es doc 1\"}\n{\"delete\":{\"_index\":\"logs-app\",\"_id\":\"9\"}}\n";
        let ok_es = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://{addr}/_bulk"))
                    .header(AUTHORIZATION, "Bearer bearer-secret")
                    .body(Full::new(Bytes::from_static(es_bulk)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_es.status(), StatusCode::OK);

        // 4. Grafana Loki push
        let loki_body = br#"{"streams":[{"stream":{"app":"payments","env":"prod"},"values":[["1700000000000000000","loki log 1"],["1700000000000000001","loki log 2"]]}]}"#;
        let ok_loki = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://{addr}/loki/api/v1/push"))
                    .header(AUTHORIZATION, "Bearer bearer-secret")
                    .body(Full::new(Bytes::from_static(loki_body)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_loki.status(), StatusCode::NO_CONTENT);

        // 5. Generic Webhook (array + NDJSON + 404 + 405 + 401 + backpressure)
        let ok_wh = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://{addr}/ingest/custom-svc"))
                    .header(AUTHORIZATION, "Bearer bearer-secret")
                    .body(Full::new(Bytes::from_static(br#"[{"ev":1},{"ev":2}]"#)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_wh.status(), StatusCode::OK);

        let bad_auth = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://{addr}/webhook"))
                    .body(Full::new(Bytes::from_static(b"hi")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_auth.status(), StatusCode::UNAUTHORIZED);

        let not_found = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://{addr}/nope"))
                    .header(AUTHORIZATION, "Bearer bearer-secret")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(not_found.status(), StatusCode::NOT_FOUND);

        let wrong_method = client
            .request(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("http://{addr}/webhook"))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(wrong_method.status(), StatusCode::METHOD_NOT_ALLOWED);

        // 6. Prometheus Remote Write (`/api/v1/write`)
        let mut prw_lbl = Vec::new();
        crate::wire::append_len_field(1, b"__name__", &mut prw_lbl);
        crate::wire::append_len_field(2, b"node_cpu_seconds_total", &mut prw_lbl);
        let mut prw_smp = Vec::new();
        crate::wire::encode_varint((1 << 3) | 1, &mut prw_smp);
        prw_smp.extend_from_slice(&9.5f64.to_le_bytes());
        crate::wire::encode_varint(2 << 3, &mut prw_smp);
        crate::wire::encode_varint(1_700_000_000_000, &mut prw_smp);
        let mut prw_ts = Vec::new();
        crate::wire::append_len_field(1, &prw_lbl, &mut prw_ts);
        crate::wire::append_len_field(2, &prw_smp, &mut prw_ts);
        let mut prw_wr = Vec::new();
        crate::wire::append_len_field(1, &prw_ts, &mut prw_wr);
        let mut prw_snappy = Vec::new();
        crate::wire::encode_varint(prw_wr.len() as u64, &mut prw_snappy);
        prw_snappy.push(u8::try_from((prw_wr.len() - 1) << 2).unwrap());
        prw_snappy.extend_from_slice(&prw_wr);

        let ok_prw = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://{addr}/api/v1/write"))
                    .header(AUTHORIZATION, "Bearer bearer-secret")
                    .header(CONTENT_ENCODING, "snappy")
                    .body(Full::new(Bytes::from(prw_snappy.clone())))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_prw.status(), StatusCode::NO_CONTENT);
        assert_eq!(metrics.prom_rw_samples.load(Ordering::Relaxed), 1);

        let bad_prw = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://{addr}/api/v1/write"))
                    .header(AUTHORIZATION, "Bearer bearer-secret")
                    .header(CONTENT_ENCODING, "snappy")
                    .body(Full::new(Bytes::from_static(b"\xff\xff")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_prw.status(), StatusCode::BAD_REQUEST);

        // Backpressure check across log & metric endpoints + invalid payloads + size/compression errors
        let too_big = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://{addr}/webhook"))
                    .header(AUTHORIZATION, "Bearer bearer-secret")
                    .body(Full::new(Bytes::from(vec![b'a'; 1024 * 1024 + 512])))
                    .unwrap(),
            )
            .await
            .unwrap();
        // Wait: default max_request_bytes is 16 MiB so check bad gzip & bad JSON directly
        let _ = too_big;

        let bad_gz = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://{addr}/webhook"))
                    .header(AUTHORIZATION, "Bearer bearer-secret")
                    .header(CONTENT_ENCODING, "gzip")
                    .body(Full::new(Bytes::from_static(b"corrupt-gz")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_gz.status(), StatusCode::BAD_REQUEST);

        let bad_series = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://{addr}/api/v2/series"))
                    .header("dd-api-key", "dd-secret")
                    .body(Full::new(Bytes::from_static(b"bad")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_series.status(), StatusCode::BAD_REQUEST);

        let bad_hec_payload = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://{addr}/services/collector/event"))
                    .header(AUTHORIZATION, "Splunk hec-secret")
                    .body(Full::new(Bytes::from_static(b"not-json")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_hec_payload.status(), StatusCode::BAD_REQUEST);

        sink.reject.store(true, Ordering::Relaxed);
        let bp_hec = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://{addr}/services/collector/event"))
                    .header(AUTHORIZATION, "Splunk hec-secret")
                    .body(Full::new(Bytes::from_static(br#"{"event":"x"}"#)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bp_hec.status(), StatusCode::SERVICE_UNAVAILABLE);

        let bp_series = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://{addr}/api/v2/series"))
                    .header("dd-api-key", "dd-secret")
                    .body(Full::new(Bytes::from_static(dd_series)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bp_series.status(), StatusCode::TOO_MANY_REQUESTS);

        let bp_prw = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://{addr}/api/v1/write"))
                    .header(AUTHORIZATION, "Bearer bearer-secret")
                    .header(CONTENT_ENCODING, "snappy")
                    .body(Full::new(Bytes::from(prw_snappy)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bp_prw.status(), StatusCode::TOO_MANY_REQUESTS);

        let _ = tx.send(true);
        handle.join().await;

        // Invalid bind address & max_request_bytes=1024 (413 Payload Too Large) + TLS test
        let (_tx2, rx2) = watch::channel(false);
        assert!(
            spawn_http_intake_source(
                &HttpIntakeConfig {
                    enabled: true,
                    addr: "not-a-sockaddr".to_owned(),
                    ..HttpIntakeConfig::default()
                },
                Arc::clone(&sink) as Arc<dyn SourceSink>,
                Arc::clone(&metrics),
                rx2,
            )
            .is_err()
        );

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let dir = std::env::temp_dir().join(format!("hallow-http-tls-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::write(&cert_path, cert.cert.pem()).unwrap();
        std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();

        let (tx_tls, rx_tls) = watch::channel(false);
        sink.reject.store(false, Ordering::Relaxed);
        let tls_h = spawn_http_intake_source(
            &HttpIntakeConfig {
                enabled: true,
                addr: "127.0.0.1:0".to_owned(),
                max_request_bytes: 1024,
                tls: ServerTlsConfig {
                    enabled: true,
                    cert_path: cert_path.to_string_lossy().into_owned(),
                    key_path: key_path.to_string_lossy().into_owned(),
                    client_ca_path: String::new(),
                },
                ..HttpIntakeConfig::default()
            },
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx_tls,
        )
        .unwrap();
        let tls_cli = crate::tls::build_http_client(
            &crate::config::ClientTlsConfig {
                ca_path: cert_path.to_string_lossy().into_owned(),
                ..Default::default()
            },
            false,
        )
        .unwrap();
        let tls_port = tls_h.addr.unwrap().port();
        let resp_413 = tls_cli
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("https://localhost:{tls_port}/webhook"))
                    .body(Full::new(Bytes::from(vec![b'x'; 2048])))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp_413.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let _ = tx_tls.send(true);
        tls_h.join().await;
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(metrics.splunk_hec_events.load(Ordering::Relaxed), 4);
        assert_eq!(metrics.datadog_logs.load(Ordering::Relaxed), 1);
        assert_eq!(metrics.datadog_series.load(Ordering::Relaxed), 1);
        assert_eq!(metrics.elastic_bulk_events.load(Ordering::Relaxed), 1);
        assert_eq!(metrics.loki_events.load(Ordering::Relaxed), 2);
        assert!(metrics.webhook_events.load(Ordering::Relaxed) >= 2);
        assert_eq!(metrics.rejected_auth.load(Ordering::Relaxed), 3);
        assert!(metrics.backpressure_drops.load(Ordering::Relaxed) >= 2);

        let total_logs: u64 = sink
            .logs
            .lock()
            .unwrap()
            .iter()
            .map(|b| scan_export_logs_request(b, |_| {}).unwrap().logs_scanned)
            .sum();
        assert!(total_logs >= 10);
        let total_metrics: u64 = sink
            .metrics
            .lock()
            .unwrap()
            .iter()
            .map(|b| {
                scan_export_metrics_request(b, |_| {})
                    .unwrap()
                    .datapoints_scanned
            })
            .sum();
        assert_eq!(total_metrics, 2);

        // Edge-case & malformed decoder paths
        assert!(decode_splunk_hec_events(b"not-json", "d").is_none());
        assert!(decode_splunk_hec_events(br#"{"event":"a"}{"event":"b"}"#, "d").is_some());
        assert!(decode_splunk_hec_raw(b"\n\r\n", "", "d").is_none());
        assert!(decode_datadog_logs(b"bad", "d").is_none());
        assert!(decode_datadog_logs(br#"{"message":"single-obj","service":"s1"}"#, "d").is_some());
        assert!(decode_datadog_series(b"bad").is_none());
        assert!(
            decode_datadog_series(
                br#"{"series":[{"metric":"m1","type":"count","points":[[1700000000,7.5]]}]}"#
            )
            .is_some()
        );
        assert!(decode_elastic_bulk(b"bad", "", "d").is_none());
        assert!(
            decode_elastic_bulk(
                b"{\"create\":{}}\n{\"msg\":\"c\"}\n{\"update\":{\"_index\":\"u\"}}\n{\"doc\":{\"x\":1}}\n",
                "def-idx",
                "d",
            )
            .is_some()
        );
        assert!(decode_loki_push(b"bad", "d").is_none());
        assert!(decode_webhook_payload(b"   ", "d").is_none());
        assert!(decode_webhook_payload(br#"{"single":"obj"}"#, "d").is_some());
        assert!(decode_webhook_payload(b"line1\nline2\n", "d").is_some());
    }

    #[tokio::test]
    async fn http_intake_routes_wef_influx_and_gelf_live() {
        let sink = Arc::new(TestSink::default());
        let metrics = Arc::new(SourceMetrics::default());
        let (tx, rx) = watch::channel(false);
        let cfg = HttpIntakeConfig {
            enabled: true,
            addr: "127.0.0.1:0".to_owned(),
            default_service: "intake".to_owned(),
            ..Default::default()
        };
        let handle = spawn_http_intake_source(
            &cfg,
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx,
        )
        .unwrap();
        let addr = handle.addr.unwrap();
        let cli = crate::tls::build_http_client(&crate::config::ClientTlsConfig::default(), false)
            .unwrap();

        // 1. WEF XML on /wef
        let wef_xml = br#"<Event><System><Provider Name="Sysmon"/><EventID>1</EventID><Level>2</Level><TimeCreated SystemTime="2026-01-01T00:00:00Z"/><Channel>Security</Channel><Computer>win01</Computer></System><EventData><Data Name="Image">cmd.exe</Data></EventData></Event>"#;
        let r_wef = cli
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://{addr}/wef"))
                    .body(Full::new(Bytes::from_static(wef_xml)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_wef.status(), StatusCode::OK);

        // 2. InfluxDB Line Protocol on /api/v2/write (1 good + 1 bad line)
        let influx_body = b"cpu,host=n1 usage=42.5 1700000000000000000\nmalformed_line_no_val\n";
        let r_inf = cli
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://{addr}/api/v2/write"))
                    .body(Full::new(Bytes::from_static(influx_body)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_inf.status(), StatusCode::NO_CONTENT);

        // 3. Invalid Influx payload returns 400
        let r_inf_bad = cli
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://{addr}/write"))
                    .body(Full::new(Bytes::from_static(b"bad")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_inf_bad.status(), StatusCode::BAD_REQUEST);

        // 4. GELF JSON on /gelf
        let gelf = br#"{"version":"1.1","host":"app1","short_message":"gelf ok","level":3}"#;
        let r_gelf = cli
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://{addr}/gelf"))
                    .body(Full::new(Bytes::from_static(gelf)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_gelf.status(), StatusCode::ACCEPTED);

        assert_eq!(metrics.wef_events.load(Ordering::Relaxed), 1);
        assert_eq!(metrics.influx_graphite_samples.load(Ordering::Relaxed), 1);
        assert_eq!(metrics.gelf_events.load(Ordering::Relaxed), 1);
        assert!(metrics.rejected_bad_payload.load(Ordering::Relaxed) >= 2);

        let _ = tx.send(true);
        handle.join().await;
    }
}
