//! Unified high-throughput Enterprise HTTP Intake Source (`#![forbid(unsafe_code)]`, 0 extra crates):
//!
//! Serves drop-in HTTP/1.1 + HTTP/2 (optional TLS/mTLS + Gzip/Zstd) endpoints for:
//! - **Splunk HEC:** `POST /services/collector/event`, `/services/collector`, `/services/collector/raw`, `GET /services/collector/health`
//! - **Datadog Agent:** `POST /api/v2/logs`, `/v1/input`, `POST /api/v2/series` (metrics -> Cardinality Firewall!)
//! - **Elasticsearch / `OpenSearch` Bulk:** `POST /_bulk`, `POST /{index}/_bulk`, and what clients ask about the server
//! - **Grafana Loki:** `POST /loki/api/v1/push` (JSON, or Protobuf with Snappy)
//! - **Generic HTTP Webhook:** `POST /webhook`, `POST /ingest`, `POST /ingest/{service}`

use crate::accept;
use crate::config::ServerTlsConfig;
use crate::direct_path::{
    DirectLogContext, DirectLogState, HecDirectOutcome, HecEvent, HecRawFields,
    dispatch_splunk_hec_direct, next_hec_event,
};
use crate::sources::elastic::{self, decode_elastic_bulk};
use crate::sources::loki::{decode_loki_protobuf, decode_loki_push};
use crate::sources::mini_json;
use crate::sources::records::{Around, Records, Sender};
use crate::sources::{
    OtlpLogBatchEncoder, OtlpMetricBatchEncoder, SourceMetrics, SourceSink, bind_source_tcp,
    constant_time_eq, decompress_http_body, resolve_secret,
};
use crate::tls::ReloadableServerTls;
use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE, HeaderValue, USER_AGENT};
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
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
                biased;
                _ = shutdown_rx.changed() => break,
                (stream, _, place) = accept::client(&listener) => {
                    let acceptor = tls.load();
                    let st = state.clone();
                    let mut conn_shutdown = shutdown_rx.clone();
                    conns.retain(|h| !h.is_finished());
                    conns.push(tokio::spawn(async move {
                        let _place = place;
                        let svc = service_fn(move |req| {
                            let st = st.clone();
                            async move { Ok::<_, Infallible>(handle_intake_request(req, &st).await) }
                        });
                        if let Some(acc) = acceptor {
                            if let Some(tls_s) = accept::tls(&acc, stream, "sources.http").await {
                                let builder = accept::http_server();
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
                            let builder = accept::http_server();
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
    let (parts, incoming) = req.into_parts();
    let raw_path = parts.uri.path();
    // (Splunk can have the version of its API at the end)
    let path = match raw_path.strip_suffix("/1.0") {
        Some(start) if is_splunk_path(raw_path) => start,
        _ => raw_path,
    };
    let query = parts.uri.query().unwrap_or("");
    let method = &parts.method;
    let is_question = *method == Method::GET || *method == Method::HEAD;

    if is_question && path == "/services/collector/health" {
        return json_resp(StatusCode::OK, r#"{"text":"HEC is healthy","code":17}"#);
    }
    // (as Loki says it)
    if is_question && path == "/ready" {
        return json_resp(StatusCode::OK, r#""ready""#);
    }
    let about_server = {
        let user_agent = parts.headers.get(USER_AGENT);
        let user_agent = user_agent.and_then(|name| name.to_str().ok()).unwrap_or("");
        elastic::answer(path, user_agent, is_question)
    };
    let is_known = about_server.is_some() || (is_question && path == DATADOG_KEY_CHECK);
    if *method != Method::POST && !is_known && !(*method == Method::PUT && is_bulk_path(path)) {
        return json_resp(
            StatusCode::METHOD_NOT_ALLOWED,
            r#"{"error":"method not allowed"}"#,
        );
    }

    // Route-specific authentication enforcement before reading request body.
    // (without a token of their own, these take the one for all)
    if is_splunk_path(path) {
        if let Some(expected) = state.splunk_token.as_ref().or(state.bearer_token.as_ref())
            && !check_splunk_auth(&parts.headers, expected)
        {
            state.metrics.rejected_auth.fetch_add(1, Ordering::Relaxed);
            return json_resp(
                StatusCode::FORBIDDEN,
                r#"{"text":"Invalid token","code":4}"#,
            );
        }
    } else if is_datadog_path(path) {
        if let Some(expected) = state.datadog_key.as_ref().or(state.bearer_token.as_ref())
            && !check_datadog_auth(&parts.headers, expected)
            && (state.datadog_key.is_some() || !has_token(&parts.headers, expected))
        {
            state.metrics.rejected_auth.fetch_add(1, Ordering::Relaxed);
            return json_resp(StatusCode::FORBIDDEN, r#"{"errors":["Forbidden"]}"#);
        }
    } else if let Some(ref expected) = state.bearer_token
        && !has_token(&parts.headers, expected)
    {
        state.metrics.rejected_auth.fetch_add(1, Ordering::Relaxed);
        return json_resp(StatusCode::UNAUTHORIZED, r#"{"error":"unauthorized"}"#);
    }

    let encoding = parts
        .headers
        .get(CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    let is_protobuf = parts
        .headers
        .get(CONTENT_TYPE)
        .is_some_and(|kind| kind.as_bytes().starts_with(b"application/x-protobuf"));

    let Ok(raw_body) = read_bounded_body(incoming, state.max_req).await else {
        state
            .metrics
            .rejected_bad_payload
            .fetch_add(1, Ordering::Relaxed);
        return json_resp(
            StatusCode::PAYLOAD_TOO_LARGE,
            r#"{"error":"payload too large"}"#,
        );
    };

    if let Some(answer) = about_server {
        return elastic_resp(answer);
    }
    if path == DATADOG_KEY_CHECK {
        return json_resp(StatusCode::OK, r#"{"valid":true}"#);
    }
    // (its Snappy is part of the format and not always in the header)
    if path == LOKI_PUSH && is_protobuf {
        let decoded = decode_loki_protobuf(&raw_body, state.max_decomp, &state.default_service);
        return send_loki_logs(decoded, state);
    }

    // Prometheus Remote Write uses Snappy framing (`Content-Encoding: snappy`) directly.
    if path == "/api/v1/write" {
        let is_snappy = encoding.is_empty() || encoding.eq_ignore_ascii_case("snappy");
        return handle_prom_rw_route(&raw_body, is_snappy, state);
    }

    let is_plain = (encoding.is_empty() || encoding.eq_ignore_ascii_case("identity"))
        && raw_body.len() <= state.max_decomp;
    let body = if is_plain {
        raw_body
    } else {
        match decompress_http_body(encoding, &raw_body, state.max_decomp) {
            Ok(b) => Bytes::from(b),
            Err(msg) => {
                state
                    .metrics
                    .rejected_bad_payload
                    .fetch_add(1, Ordering::Relaxed);
                return json_resp_owned(StatusCode::BAD_REQUEST, format!(r#"{{"error":"{msg}"}}"#));
            }
        }
    };

    let is_hec_event = path == "/services/collector" || path == "/services/collector/event";
    let is_hec_raw = path == "/services/collector/raw";
    if (is_hec_event || is_hec_raw)
        && let Some(ref dctx) = state.direct_ctx
    {
        let dstate = Arc::clone(&*dctx.state_rx.borrow());
        if DirectLogState::is_active(&dstate) {
            return match dispatch_splunk_hec_direct(
                &body,
                query,
                is_hec_raw,
                &state.default_service,
                &dstate,
                dctx,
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

    dispatch_intake_route(path, query, &body, state)
}

/// Where Datadog's clients ask whether their key is good.
const DATADOG_KEY_CHECK: &str = "/api/v1/validate";
const LOKI_PUSH: &str = "/loki/api/v1/push";

fn is_bulk_path(path: &str) -> bool {
    path.ends_with("/_bulk")
}

fn send_loki_logs(decoded: Option<(Bytes, usize)>, state: &IntakeState) -> Response<Full<Bytes>> {
    send_decoded_logs(
        decoded,
        &state.metrics.loki_events,
        StatusCode::NO_CONTENT,
        "",
        r#"{"error":"invalid loki push"}"#,
        StatusCode::TOO_MANY_REQUESTS,
        r#"{"error":"backpressure"}"#,
        state,
    )
}

fn handle_bulk_route(path: &str, body: &[u8], state: &IntakeState) -> Response<Full<Bytes>> {
    let index = path.trim_start_matches('/').strip_suffix("_bulk");
    let index = index.unwrap_or("").trim_end_matches('/');
    let Some(bulk) = decode_elastic_bulk(body, index, &state.default_service) else {
        let bad = &state.metrics.rejected_bad_payload;
        bad.fetch_add(1, Ordering::Relaxed);
        return json_resp(
            StatusCode::BAD_REQUEST,
            r#"{"error":"invalid bulk ndjson","status":400}"#,
        );
    };
    if let Some((otlp, count)) = bulk.logs {
        if !state.sink.send_logs(otlp) {
            let refused = &state.metrics.backpressure_drops;
            refused.fetch_add(1, Ordering::Relaxed);
            return json_resp(
                StatusCode::TOO_MANY_REQUESTS,
                r#"{"error":"backpressure","status":429}"#,
            );
        }
        let taken = &state.metrics.elastic_bulk_events;
        taken.fetch_add(count as u64, Ordering::Relaxed);
    }
    elastic_resp(bulk.answer)
}

/// An answer that clients take as one of Elasticsearch.
fn elastic_resp(body: String) -> Response<Full<Bytes>> {
    let mut resp = json_resp_owned(StatusCode::OK, body);
    resp.headers_mut().insert(
        "x-elastic-product",
        HeaderValue::from_static("Elasticsearch"),
    );
    resp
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
        // (the agent asks with nothing in it whether it can send)
        if matches!(body.trim_ascii(), b"{}" | b"[]" | b"[{}]") {
            return json_resp(StatusCode::ACCEPTED, "{}");
        }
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
    if is_bulk_path(path) {
        return handle_bulk_route(path, body, state);
    }
    if path == LOKI_PUSH {
        return send_loki_logs(decode_loki_push(body, &state.default_service), state);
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
        let (batch, bad) = crate::sources::extra_protocols::decode_influx_write(
            body,
            query,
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
        let mut event = HecEvent::default();
        mini_json::skip_ws(body, &mut pos);
        let start = pos;
        if !next_hec_event(body, &mut pos, |name, value| event.set(name, value))? {
            return enc.finish();
        }
        event.push(&body[start..pos], default_service, |rec, fields| {
            enc.push_direct(&rec, fields);
        });
    }
}

/// Decode Splunk HEC `/services/collector/raw` newline-delimited raw lines with query metadata.
pub fn decode_splunk_hec_raw(
    body: &[u8],
    query: &str,
    default_service: &str,
) -> Option<(Bytes, usize)> {
    let common = HecRawFields::new(query, default_service);
    let (list, len) = common.list();
    let mut enc = OtlpLogBatchEncoder::new("hallow.source.splunk_hec");
    for line in body.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if !line.is_empty() {
            let service = common.service.as_bytes();
            enc.push_record(service, 0, 9, b"INFO", line, &list[..len]);
        }
    }
    enc.finish()
}

/// Decode Datadog Agent `/api/v2/logs` JSON array (or single JSON object).
pub fn decode_datadog_logs(body: &[u8], default_service: &str) -> Option<(Bytes, usize)> {
    let mut enc = OtlpLogBatchEncoder::new("hallow.source.datadog_logs");
    let mut records = Records::default();
    let trimmed = body.trim_ascii();
    let around = Around {
        sender: Sender::Datadog,
        service: default_service,
        ..Around::default()
    };
    let mut handle_obj = |obj: &[u8]| -> bool {
        let is_object = mini_json::for_each_object_field(obj, |_, _| {});
        if is_object {
            records.push_json(&mut enc, obj, &around);
        }
        is_object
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
                        let number = |raw| mini_json::value_as_string(raw).parse::<f64>().ok();
                        let (mut time, mut value) = (None, None);
                        // (version 1 has `[time, value]`)
                        if pt.starts_with(b"[") {
                            let mut both = Vec::new();
                            let _ =
                                mini_json::for_each_array_item(pt, |part| both.push(number(part)));
                            if let [first, second] = both[..] {
                                (time, value) = (first, second);
                            }
                        } else {
                            let _ = mini_json::for_each_object_field(pt, |pk, pv| match pk {
                                "timestamp" => time = number(pv),
                                "value" => value = number(pv),
                                _ => {}
                            });
                        }
                        if let (Some(time), Some(value)) = (time, value) {
                            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                            points.push(((time.max(0.0) * 1e9) as u64, value));
                        }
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
        let objects = json_objects(trimmed);
        let lines = || trimmed.split(|&b| b == b'\n').map(<[u8]>::trim_ascii_end);
        for log in objects.unwrap_or_else(|| lines().collect()) {
            if !log.is_empty() {
                enc.push_record(service.as_bytes(), 0, 9, b"INFO", log, &[]);
            }
        }
    }
    enc.finish()
}

/// The objects in `text`, each of them on any number of lines, if there is nothing else in it.
fn json_objects(text: &[u8]) -> Option<Vec<&[u8]>> {
    let (mut objects, mut pos) = (Vec::new(), 0);
    while pos < text.len() {
        if text[pos] != b'{' {
            return None;
        }
        let (start, end) = mini_json::skip_value(text, &mut pos, 0)?;
        objects.push(&text[start..end]);
        mini_json::skip_ws(text, &mut pos);
    }
    Some(objects)
}

fn is_splunk_path(path: &str) -> bool {
    path.starts_with("/services/collector")
}

fn is_datadog_path(path: &str) -> bool {
    path.starts_with("/api/v2/logs")
        || path.starts_with("/api/v2/series")
        || path.starts_with("/v1/input")
        || path == DATADOG_KEY_CHECK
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

/// Whether the token is there: as such, as the password of any user, or as an API key of
/// Elasticsearch, of which it may be the part after the colon.
fn has_token(headers: &HeaderMap, expected: &str) -> bool {
    let given = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok());
    let Some((kind, given)) = given.and_then(|given| given.split_once(' ')) else {
        return false;
    };
    let is_it = |given: &[u8]| constant_time_eq(given, expected.as_bytes());
    if kind.eq_ignore_ascii_case("bearer") {
        return is_it(given.as_bytes());
    }
    let is_key = kind.eq_ignore_ascii_case("apikey");
    if !is_key && !kind.eq_ignore_ascii_case("basic") {
        return false;
    }
    let pair = crate::kafka_auth::base64_decode(given.trim()).unwrap_or_default();
    let secret = pair.splitn(2, |b| *b == b':').nth(1);
    secret.is_some_and(is_it) || (is_key && (is_it(given.as_bytes()) || is_it(&pair)))
}

const MAX_FIRST_BODY_BYTES: usize = 1024 * 1024;

/// Read a bounded HTTP body, passing a single data frame through zero-copy.
async fn read_bounded_body<B>(mut body: B, max_bytes: usize) -> Result<Bytes, ()>
where
    B: hyper::body::Body<Data = Bytes> + Unpin,
{
    let mut first: Option<Bytes> = None;
    let mut out: Vec<u8> = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|_| ())?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        if data.is_empty() {
            continue;
        }
        if out.is_empty() {
            let Some(prev) = first.take() else {
                if data.len() > max_bytes {
                    return Err(());
                }
                first = Some(data);
                continue;
            };
            let total = prev.len().saturating_add(data.len());
            if total > max_bytes {
                return Err(());
            }
            // (the length is what the sender says: not more than this is set aside for it at once)
            let hint = usize::try_from(body.size_hint().lower()).unwrap_or(0);
            let cap = total
                .saturating_add(hint)
                .clamp(4096, MAX_FIRST_BODY_BYTES)
                .min(max_bytes)
                .max(total);
            out = Vec::with_capacity(cap);
            out.extend_from_slice(&prev);
            out.extend_from_slice(&data);
        } else if out.len().saturating_add(data.len()) > max_bytes {
            return Err(());
        } else {
            out.extend_from_slice(&data);
        }
    }
    if out.is_empty() {
        Ok(first.unwrap_or_default())
    } else {
        // (the logs keep it as long as they wait)
        if out.capacity() > 2 * out.len() {
            out.shrink_to_fit();
        }
        Ok(Bytes::from(out))
    }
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
    use hyper_util::rt::TokioExecutor;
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
        // Its own fields come along.
        let (sent, _) = decode_datadog_logs(
            br#"[{"message":"paid","service":"shop","order":{"id":7},"buyer":"amy"}]"#,
            "d",
        )
        .unwrap();
        let sent = String::from_utf8_lossy(&sent).into_owned();
        assert!(sent.contains("order.id") && sent.contains("buyer") && sent.contains("amy"));
        assert!(decode_datadog_series(b"bad").is_none());
        for points in [
            "[[1700000000,7.5]]",
            r#"[{"timestamp":1700000000,"value":7.5},{"timestamp":1700000000}]"#,
        ] {
            let series =
                format!(r#"{{"series":[{{"metric":"m1","type":"count","points":{points}}}]}}"#);
            let (otlp, count) = decode_datadog_series(series.as_bytes()).unwrap();
            let point = crate::destinations::extract_otlp_metrics(&otlp).remove(0);
            assert_eq!((count, point.value), (1, 7.5), "{points}");
            assert_eq!(point.timestamp_ns, 1_700_000_000_000_000_000);
        }
        assert!(decode_webhook_payload(b"   ", "d").is_none());
        assert!(decode_webhook_payload(br#"{"single":"obj"}"#, "d").is_some());
        assert!(decode_webhook_payload(b"line1\nline2\n", "d").is_some());
    }

    #[test]
    fn a_webhook_can_send_json_over_several_lines() {
        let logs = |body: &str| -> Vec<String> {
            let (otlp, count) = decode_webhook_payload(body.as_bytes(), "hook").unwrap();
            let logs = crate::destinations::extract_otlp_logs(&otlp);
            assert_eq!(logs.len(), count);
            logs.into_iter().map(|log| log.body).collect()
        };
        let pretty = "{\n  \"action\": \"opened\",\n  \"text\": \"a\\nb }\"\n}";
        assert_eq!(logs(&format!("\n{pretty}\r\n")), [pretty]);
        assert_eq!(
            logs(&format!("{pretty}\n{{\"n\":2}}")),
            [pretty, "{\"n\":2}"]
        );
        assert_eq!(logs("{\"n\":1}\r\n{\"n\":2}\n"), ["{\"n\":1}", "{\"n\":2}"]);
        // Anything else is taken line by line.
        assert_eq!(logs("{\"n\":1}\n\nplain {\n"), ["{\"n\":1}", "plain {"]);
        assert_eq!(logs("{not json\n} at all"), ["{not json", "} at all"]);
    }

    #[tokio::test]
    async fn one_token_is_asked_for_on_every_path() {
        let (tx, rx) = watch::channel(false);
        let cfg = HttpIntakeConfig {
            enabled: true,
            addr: "127.0.0.1:0".to_owned(),
            bearer_token: "secret".to_owned(),
            ..Default::default()
        };
        let sink = Arc::new(TestSink::default()) as Arc<dyn SourceSink>;
        let handle = spawn_http_intake_source(&cfg, sink, Arc::default(), rx).unwrap();
        let addr = handle.addr.unwrap();
        let client = Client::builder(TokioExecutor::new()).build_http();
        for (path, body, good) in [
            (
                "/services/collector/event",
                r#"{"event":"a"}"#,
                ("authorization", "Splunk secret"),
            ),
            (
                "/services/collector/event",
                r#"{"event":"a"}"#,
                ("authorization", "Bearer secret"),
            ),
            (
                "/api/v2/logs",
                r#"[{"message":"a"}]"#,
                ("dd-api-key", "secret"),
            ),
            (
                "/api/v2/logs",
                r#"[{"message":"a"}]"#,
                ("authorization", "Bearer secret"),
            ),
            (
                "/webhook",
                r#"{"message":"a"}"#,
                ("authorization", "Bearer secret"),
            ),
        ] {
            for (name, value) in [good, (good.0, "Bearer wrong"), ("x-none", "secret")] {
                let request = Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://{addr}{path}"))
                    .header(name, value)
                    .body(Full::new(Bytes::from(body)))
                    .unwrap();
                let status = client.request(request).await.unwrap().status();
                let is_good = (name, value) == good;
                assert_eq!(
                    status.is_success(),
                    is_good,
                    "{path} {name} {value}: {status}"
                );
            }
        }
        let _ = tx.send(true);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn agents_find_the_server_that_they_know() {
        use crate::destinations::snappy_compress;
        use crate::kafka_auth::base64_encode;

        let sink = Arc::new(TestSink::default());
        let metrics = Arc::new(SourceMetrics::default());
        let (tx, rx) = watch::channel(false);
        let cfg = HttpIntakeConfig {
            enabled: true,
            addr: "127.0.0.1:0".to_owned(),
            bearer_token: "secret".to_owned(),
            datadog_api_key: "dd".to_owned(),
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
        let client = Client::builder(TokioExecutor::new()).build_http();
        let ask = async |method: Method, path: &str, headers: &[(&str, &str)], body: Vec<u8>| {
            let mut request = Request::builder()
                .method(method)
                .uri(format!("http://{addr}{path}"));
            for (name, value) in headers {
                request = request.header(*name, *value);
            }
            let request = request.body(Full::new(Bytes::from(body))).unwrap();
            let answer = client.request(request).await.unwrap();
            let is_elastic = answer.headers().contains_key("x-elastic-product");
            let status = answer.status().as_u16();
            let body = answer.into_body().collect().await.unwrap().to_bytes();
            let body = String::from_utf8(body.to_vec()).unwrap();
            (status, is_elastic, body)
        };
        let get = async |path: &str, headers: &[(&str, &str)]| {
            ask(Method::GET, path, headers, Vec::new()).await
        };

        // The token may come in any of the ways that the clients of Elasticsearch have.
        let basic = format!("Basic {}", base64_encode(b"any:secret"));
        let key = format!("ApiKey {}", base64_encode(b"id:secret"));
        for good in [
            &*basic,
            &*key,
            "ApiKey secret",
            "Bearer secret",
            "bearer secret",
        ] {
            let headers = [
                ("authorization", good),
                ("user-agent", "Elastic-filebeat/9.2.1 (x)"),
            ];
            let (status, is_elastic, body) = get("/", &headers).await;
            assert_eq!((status, is_elastic), (200, true), "{good}");
            assert!(body.contains(r#""number":"9.2.1""#), "{body}");
        }
        let wrong = format!("Basic {}", base64_encode(b"secret:other"));
        for bad in [
            &*wrong,
            "Basic secret",
            "Basic %",
            "Digest secret",
            "secret",
        ] {
            assert_eq!(get("/", &[("authorization", bad)]).await.0, 401, "{bad}");
        }
        assert_eq!(get("/", &[]).await.0, 401);

        let token = ("authorization", "Bearer secret");
        let bulk = b"{\"create\":{}}\n{\"message\":\"a\"}\n".to_vec();
        for method in [Method::POST, Method::PUT] {
            let sent = ask(method, "/shop-2026.12.29/_bulk", &[token], bulk.clone()).await;
            let items = r#""items":[{"create":{"_index":"shop-2026.12.29","status":201}}]}"#;
            assert_eq!((sent.0, sent.1), (200, true));
            assert!(sent.2.ends_with(items), "{}", sent.2);
        }
        let template = ask(Method::PUT, "/_index_template/x", &[token], b"{}".to_vec()).await;
        assert_eq!(template.2, r#"{"acknowledged":true}"#);
        let only_delete = b"{\"delete\":{\"_index\":\"a\"}}\n".to_vec();
        assert_eq!(
            ask(Method::POST, "/_bulk", &[token], only_delete).await.0,
            200
        );
        assert_eq!(
            ask(Method::POST, "/_bulk", &[token], b"x".to_vec()).await.0,
            400
        );

        // Loki's agents send Protobuf.
        assert_eq!(get("/ready", &[]).await.0, 200);
        let stream =
            b"\x0a\x1c\x0a\x0c{app=\"shop\"}\x12\x0c\x0a\x06\x08\x80\xe2\xcf\xaa\x06\x12\x02hi";
        let headers = [token, ("content-type", "application/x-protobuf")];
        let push = ask(
            Method::POST,
            "/loki/api/v1/push",
            &headers,
            snappy_compress(stream),
        )
        .await;
        assert_eq!(push.0, 204);

        // Splunk's have a version in the path, and Datadog's ask with an empty log.
        assert_eq!(get("/services/collector/health/1.0", &[]).await.0, 200);
        let event = br#"{"event":"x"}"#.to_vec();
        for (headers, status) in [(&[token][..], 200), (&[][..], 403)] {
            let path = "/services/collector/event/1.0";
            let sent = ask(Method::POST, path, headers, event.clone()).await;
            assert_eq!(sent.0, status);
        }
        let key = ("dd-api-key", "dd");
        assert_eq!(get("/api/v1/validate", &[key]).await.0, 200);
        assert_eq!(get("/api/v1/validate", &[]).await.0, 403);
        for empty in ["{}", "[]", " [{}] "] {
            let sent = ask(Method::POST, "/api/v2/logs", &[key], empty.into()).await;
            assert_eq!(sent.0, 202, "{empty}");
        }

        let logs: Vec<String> = {
            let batches = sink.logs.lock().unwrap();
            batches
                .iter()
                .flat_map(|otlp| crate::sources::records::seen(otlp))
                .collect()
        };
        assert_eq!(
            logs,
            [
                r#"shop INFO a | es.index="shop-2026.12.29""#,
                r#"shop INFO a | es.index="shop-2026.12.29""#,
                r#"shop INFO hi @1700000000000000000 | app="shop""#,
                "http-intake INFO x |",
            ]
        );
        let _ = tx.send(true);
        handle.join().await;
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

    #[tokio::test]
    async fn read_bounded_body_zero_copies_single_frame_and_enforces_limit() {
        use hyper::body::{Body, Frame};
        use std::collections::VecDeque;
        use std::pin::Pin;
        use std::task::{Context, Poll};

        struct ChunkBody(VecDeque<Bytes>);
        impl Body for ChunkBody {
            type Data = Bytes;
            type Error = Infallible;
            fn poll_frame(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
                Poll::Ready(self.0.pop_front().map(|b| Ok(Frame::data(b))))
            }
        }

        // Empty body
        let empty = read_bounded_body(ChunkBody(VecDeque::new()), 16)
            .await
            .unwrap();
        assert!(empty.is_empty());

        // Single non-empty frame (even after an empty frame) stays zero-copy
        let single = Bytes::from(vec![b'a'; 1024]);
        let ptr = single.as_ptr();
        let got = read_bounded_body(
            ChunkBody(VecDeque::from([Bytes::new(), single.clone()])),
            1024,
        )
        .await
        .unwrap();
        assert_eq!(got.as_ptr(), ptr);
        assert_eq!(got.len(), 1024);

        // Single frame over limit fails
        assert!(
            read_bounded_body(ChunkBody(VecDeque::from([single])), 1023)
                .await
                .is_err()
        );

        // Multi-frame joins accurately up to limit and rejects over limit
        let parts = VecDeque::from([
            Bytes::from_static(b"hello "),
            Bytes::new(),
            Bytes::from_static(b"world"),
            Bytes::from_static(b"!"),
        ]);
        assert_eq!(
            read_bounded_body(ChunkBody(parts.clone()), 12)
                .await
                .unwrap(),
            Bytes::from_static(b"hello world!")
        );
        assert!(read_bounded_body(ChunkBody(parts), 11).await.is_err());
    }
}
