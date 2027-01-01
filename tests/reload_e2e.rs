#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bytes::Bytes;
use hallow::config::HallowConfig;
use hallow::server;
use http::header::CONTENT_TYPE;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::tonic::common::v1::{AnyValue, KeyValue, any_value};
use opentelemetry_proto::tonic::logs::v1::{LogRecord, ResourceLogs, ScopeLogs};
use opentelemetry_proto::tonic::metrics::v1::{
    Gauge, Metric, NumberDataPoint, ResourceMetrics, ScopeMetrics, metric, number_data_point,
};
use opentelemetry_proto::tonic::resource::v1::Resource;
use opentelemetry_proto::tonic::trace::v1::{ResourceSpans, ScopeSpans, Span, Status};
use prost::Message;
use std::convert::Infallible;
use std::fs;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::watch;

struct MockHotSink {
    addr: SocketAddr,
    trace_spans: Arc<AtomicU64>,
    metric_batches: Arc<Mutex<Vec<ExportMetricsServiceRequest>>>,
    log_records: Arc<AtomicU64>,
    shutdown_tx: watch::Sender<bool>,
}

impl MockHotSink {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let trace_spans = Arc::new(AtomicU64::new(0));
        let metric_batches = Arc::new(Mutex::new(Vec::new()));
        let log_records = Arc::new(AtomicU64::new(0));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let ts = Arc::clone(&trace_spans);
        let mb = Arc::clone(&metric_batches);
        let lr = Arc::clone(&log_records);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { continue };
                        let ts = Arc::clone(&ts);
                        let mb = Arc::clone(&mb);
                        let lr = Arc::clone(&lr);
                        tokio::spawn(async move {
                            let svc = service_fn(move |req: Request<Incoming>| {
                                let ts = Arc::clone(&ts);
                                let mb = Arc::clone(&mb);
                                let lr = Arc::clone(&lr);
                                async move {
                                    let path = req.uri().path().to_owned();
                                    let body = req.into_body().collect().await.unwrap().to_bytes();
                                    match path.as_str() {
                                        "/v1/traces" => {
                                            if let Ok(d) = ExportTraceServiceRequest::decode(body.as_ref()) {
                                                let cnt: usize = d.resource_spans.iter()
                                                    .flat_map(|r| &r.scope_spans)
                                                    .map(|s| s.spans.len())
                                                    .sum();
                                                ts.fetch_add(cnt as u64, Ordering::Relaxed);
                                            }
                                        }
                                        "/v1/metrics" => {
                                            if let Ok(d) = ExportMetricsServiceRequest::decode(body.as_ref()) {
                                                mb.lock().unwrap().push(d);
                                            }
                                        }
                                        "/v1/logs" => {
                                            if let Ok(d) = ExportLogsServiceRequest::decode(body.as_ref()) {
                                                let cnt: usize = d.resource_logs.iter()
                                                    .flat_map(|r| &r.scope_logs)
                                                    .map(|s| s.log_records.len())
                                                    .sum();
                                                lr.fetch_add(cnt as u64, Ordering::Relaxed);
                                            }
                                        }
                                        _ => {}
                                    }
                                    Ok::<_, Infallible>(Response::new(Full::new(Bytes::new())))
                                }
                            });
                            let _ = AutoServerBuilder::new(TokioExecutor::new())
                                .serve_connection(TokioIo::new(stream), svc)
                                .await;
                        });
                    }
                }
            }
        });

        Self {
            addr,
            trace_spans,
            metric_batches,
            log_records,
            shutdown_tx,
        }
    }

    fn stop(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

fn kv(key: &str, val: &str) -> KeyValue {
    KeyValue {
        key: key.to_owned(),
        value: Some(AnyValue {
            value: Some(any_value::Value::StringValue(val.to_owned())),
        }),
        ..Default::default()
    }
}

fn healthy_trace_batch(start_id: u64, count: u64) -> Bytes {
    let spans: Vec<Span> = (start_id..start_id + count)
        .map(|id| {
            let mut tid = [0u8; 16];
            tid[8..16].copy_from_slice(&id.to_be_bytes());
            let mut sid = [0u8; 8];
            sid.copy_from_slice(&id.to_be_bytes());
            Span {
                trace_id: tid.to_vec(),
                span_id: sid.to_vec(),
                name: "GET /health".to_owned(),
                start_time_unix_nano: 1_000_000_000,
                end_time_unix_nano: 1_005_000_000,
                status: Some(Status {
                    code: 1,
                    ..Default::default()
                }),
                ..Default::default()
            }
        })
        .collect();
    let req = ExportTraceServiceRequest {
        resource_spans: vec![ResourceSpans {
            resource: Some(Resource {
                attributes: vec![kv("service.name", "checkout")],
                ..Default::default()
            }),
            scope_spans: vec![ScopeSpans {
                spans,
                ..Default::default()
            }],
            ..Default::default()
        }],
    };
    Bytes::from(req.encode_to_vec())
}

fn metrics_bomb_batch(start_id: u64, count: u64) -> Bytes {
    let dps: Vec<NumberDataPoint> = (start_id..start_id + count)
        .map(|i| NumberDataPoint {
            attributes: vec![kv("user_id", &format!("usr-{i}"))],
            value: Some(number_data_point::Value::AsInt(1)),
            ..Default::default()
        })
        .collect();
    let req = ExportMetricsServiceRequest {
        resource_metrics: vec![ResourceMetrics {
            resource: Some(Resource {
                attributes: vec![kv("service.name", "payments")],
                ..Default::default()
            }),
            scope_metrics: vec![ScopeMetrics {
                metrics: vec![Metric {
                    name: "payments_requests".to_owned(),
                    data: Some(metric::Data::Gauge(Gauge { data_points: dps })),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        }],
    };
    Bytes::from(req.encode_to_vec())
}

fn storm_logs_batch(count: usize) -> Bytes {
    let records: Vec<LogRecord> = (0..count)
        .map(|i| LogRecord {
            severity_number: 9,
            body: Some(AnyValue {
                value: Some(any_value::Value::StringValue(format!(
                    "db timeout on shard {i} after 150ms"
                ))),
            }),
            ..Default::default()
        })
        .collect();
    let req = ExportLogsServiceRequest {
        resource_logs: vec![ResourceLogs {
            resource: Some(Resource {
                attributes: vec![kv("service.name", "orders")],
                ..Default::default()
            }),
            scope_logs: vec![ScopeLogs {
                log_records: records,
                ..Default::default()
            }],
            ..Default::default()
        }],
    };
    Bytes::from(req.encode_to_vec())
}

#[allow(clippy::too_many_arguments)]
fn render_config_toml(
    sink_addr: SocketAddr,
    prob_rate: f64,
    target_tps: u32,
    card_enabled: bool,
    card_cap: u32,
    allow_user_id: bool,
    drops_logs: bool,
    max_trace_mem: &str,
) -> String {
    let allowlist = if allow_user_id {
        r#"["service.name", "user_id"]"#
    } else {
        r#"["service.name"]"#
    };
    format!(
        r#"[ingress]
grpc_addr = "127.0.0.1:0"
http_addr = "127.0.0.1:0"
admin_addr = "127.0.0.1:0"

[arena]
max_trace_mem = "{max_trace_mem}"
decision_wait = "150ms"
late_span_window = "500ms"

[sampling]
keep_errors = true
keep_http_5xx = true
latency_threshold = "5s"
probabilistic_rate = {prob_rate}
target_traces_per_sec = {target_tps}

[red_metrics]
enabled = false

[hot_export]
endpoint = "http://{sink_addr}"
protocol = "http"
batch_max_spans = 64
flush_interval = "50ms"
timeout = "2s"

[cardinality]
enabled = {card_enabled}
max_cardinality_mem = "2MiB"
default_max_label_cardinality = {card_cap}
window_interval = "5m"
action = "rewrite_overflow"
allowlist_keys = {allowlist}

[pipelines]
enabled = {drops_logs}
routes = [{{ name = "all", filter = "true", pipeline = "drop" }}]
pipelines = [{{ name = "drop", steps = [{{ type = "drop_event" }}] }}]
"#
    )
}

async fn http_req(
    client: &Client<HttpConnector, Full<Bytes>>,
    method: Method,
    uri: String,
    content_type: Option<&str>,
    body: Bytes,
) -> (StatusCode, String) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(ct) = content_type {
        builder = builder.header(CONTENT_TYPE, ct);
    }
    let req = builder.body(Full::new(body)).unwrap();
    let resp = client.request(req).await.unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn post_reload_updates_sampling_cardinality_and_pipelines_live() {
    let sink = MockHotSink::start().await;
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();

    let cfg_path =
        std::env::temp_dir().join(format!("hallow-reload-e2e-{}.toml", std::process::id()));
    let initial_toml = render_config_toml(sink.addr, 0.0, 0, true, 50, false, true, "16MiB");
    fs::write(&cfg_path, &initial_toml).unwrap();
    let initial_cfg = HallowConfig::from_file(&cfg_path).unwrap();

    let srv = server::start_with_config_path(initial_cfg, Some(cfg_path.clone()))
        .await
        .unwrap();

    // --- Phase 1: Pre-reload policies (0% healthy traces, strict cap=50, logs dropped) ---
    let (st, _) = http_req(
        &client,
        Method::POST,
        format!("http://{}/v1/traces", srv.http_addr),
        Some("application/x-protobuf"),
        healthy_trace_batch(1, 10),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = http_req(
        &client,
        Method::POST,
        format!("http://{}/v1/metrics", srv.http_addr),
        Some("application/x-protobuf"),
        metrics_bomb_batch(1, 200),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    let (st, _) = http_req(
        &client,
        Method::POST,
        format!("http://{}/v1/logs", srv.http_addr),
        Some("application/x-protobuf"),
        storm_logs_batch(20),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    tokio::time::sleep(Duration::from_millis(350)).await;
    assert_eq!(
        sink.trace_spans.load(Ordering::Relaxed),
        0,
        "probabilistic_rate=0.0 must drop all 10 healthy traces"
    );
    assert!(
        srv.cardinality
            .metrics()
            .attributes_quarantined
            .load(Ordering::Relaxed)
            > 0,
        "cardinality firewall must quarantine 200-tag bomb at cap=50"
    );
    assert_eq!(sink.log_records.load(Ordering::Relaxed), 0);

    // --- Phase 2: Invalid & immutable reload requests are rejected cleanly without disruption ---
    let (st, _) = http_req(
        &client,
        Method::GET,
        format!("http://{}/-/reload", srv.admin_addr),
        None,
        Bytes::new(),
    )
    .await;
    assert_eq!(st, StatusCode::METHOD_NOT_ALLOWED);

    let (st, _) = http_req(
        &client,
        Method::POST,
        format!("http://{}/-/reload", srv.admin_addr),
        None,
        Bytes::from_static(b"[sampling]\nprobabilistic_rate = ???"),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let (st, _) = http_req(
        &client,
        Method::POST,
        format!("http://{}/-/reload", srv.admin_addr),
        None,
        Bytes::from_static(&[0xFF, 0xFE, 0xFD]),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    let immutable_toml = render_config_toml(sink.addr, 1.0, 0, true, 5000, true, false, "32MiB");
    let (st, body) = http_req(
        &client,
        Method::POST,
        format!("http://{}/-/reload", srv.admin_addr),
        None,
        Bytes::from(immutable_toml),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(body.contains("restart required"), "body: {body}");
    assert_eq!(
        srv.metrics.config_reload_failures.load(Ordering::Relaxed),
        3
    );
    assert_eq!(srv.metrics.config_reloads.load(Ordering::Relaxed), 0);

    // --- Phase 3: Live POST /-/reload with TOML body updates ALL 3 engines simultaneously ---
    let reloaded_toml = render_config_toml(sink.addr, 1.0, 0, true, 5000, true, false, "16MiB");
    let (st, body) = http_req(
        &client,
        Method::POST,
        format!("http://{}/-/reload", srv.admin_addr),
        None,
        Bytes::from(reloaded_toml),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "reload failed: {body}");
    assert_eq!(body, "reloaded\n");
    assert_eq!(srv.metrics.config_reloads.load(Ordering::Relaxed), 1);

    let q_before = srv
        .cardinality
        .metrics()
        .attributes_quarantined
        .load(Ordering::Relaxed);
    let logs_before = sink.log_records.load(Ordering::Relaxed);

    // Give worker tasks a brief tick to pick up watch updates, then send fresh tri-signal traffic.
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(
        http_req(
            &client,
            Method::POST,
            format!("http://{}/v1/traces", srv.http_addr),
            Some("application/x-protobuf"),
            healthy_trace_batch(100, 10),
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        http_req(
            &client,
            Method::POST,
            format!("http://{}/v1/metrics", srv.http_addr),
            Some("application/x-protobuf"),
            metrics_bomb_batch(1000, 50),
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        http_req(
            &client,
            Method::POST,
            format!("http://{}/v1/logs", srv.http_addr),
            Some("application/x-protobuf"),
            storm_logs_batch(10),
        )
        .await
        .0,
        StatusCode::OK
    );

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if sink.trace_spans.load(Ordering::Relaxed) >= 10
            && sink.log_records.load(Ordering::Relaxed) >= logs_before + 10
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(
        sink.trace_spans.load(Ordering::Relaxed),
        10,
        "probabilistic_rate=1.0 live reload must keep all 10 new healthy traces"
    );
    assert_eq!(
        srv.cardinality
            .metrics()
            .attributes_quarantined
            .load(Ordering::Relaxed),
        q_before,
        "allowlisting user_id + raising cap live must immediately stop quarantining"
    );
    assert_eq!(
        sink.log_records.load(Ordering::Relaxed),
        logs_before + 10,
        "without the pipeline all 10 logs must arrive"
    );
    assert!(
        sink.metric_batches.lock().unwrap().len() >= 2,
        "hot sink must receive both pre-reload and post-reload metric batches"
    );

    // --- Phase 4: Empty-body POST /-/reload re-reads updated config file from disk ---
    let file_toml = render_config_toml(sink.addr, 0.0, 250, false, 1000, false, true, "16MiB");
    fs::write(&cfg_path, &file_toml).unwrap();
    let (st, body) = http_req(
        &client,
        Method::POST,
        format!("http://{}/-/reload", srv.admin_addr),
        None,
        Bytes::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "file reload failed: {body}");
    assert_eq!(srv.metrics.config_reloads.load(Ordering::Relaxed), 2);

    // Verify /metrics renders reload counters accurately.
    let (st, prom) = http_req(
        &client,
        Method::GET,
        format!("http://{}/metrics", srv.admin_addr),
        None,
        Bytes::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(prom.contains("hallow_config_reloads_total 2"));
    assert!(prom.contains("hallow_config_reload_failures_total 3"));

    // Programmatic helper coverage + missing-file error branch.
    assert!(srv.reload_from_file().is_ok());
    assert!(srv.reload_from_toml("not valid toml [[[").is_err());

    srv.shutdown().await;

    // Server started without config_path cleanly rejects empty-body /-/reload.
    let no_path_cfg = HallowConfig::from_toml_str(&initial_toml).unwrap();
    let srv2 = server::start(no_path_cfg).await.unwrap();
    let (st, body) = http_req(
        &client,
        Method::POST,
        format!("http://{}/-/reload", srv2.admin_addr),
        None,
        Bytes::new(),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);
    assert!(body.contains("no config file configured"));
    srv2.shutdown().await;
    let _ = fs::remove_file(&cfg_path);
    sink.stop();
}

#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn admin_bearer_auth_and_graceful_goaway_drain_work_end_to_end() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let sink = MockHotSink::start().await;
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();

    let cfg_path =
        std::env::temp_dir().join(format!("hallow-auth-drain-{}.toml", std::process::id()));
    let toml = format!(
        r#"[ingress]
grpc_addr = "127.0.0.1:0"
http_addr = "127.0.0.1:0"
admin_addr = "127.0.0.1:0"
shutdown_grace_period = "2s"
admin_auth_token = "super-secret-prod-token"

[arena]
max_trace_mem = "16MiB"
decision_wait = "150ms"

[red_metrics]
enabled = false

[hot_export]
endpoint = "http://{}"
protocol = "http"
flush_interval = "50ms"
"#,
        sink.addr
    );
    fs::write(&cfg_path, &toml).unwrap();
    let cfg = HallowConfig::from_file(&cfg_path).unwrap();
    let srv = server::start_with_config_path(cfg, Some(cfg_path.clone()))
        .await
        .unwrap();

    // 1) Health probes stay open for K8s kubelet without auth!
    let (st, _) = http_req(
        &client,
        Method::GET,
        format!("http://{}/healthz", srv.admin_addr),
        None,
        Bytes::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, _) = http_req(
        &client,
        Method::GET,
        format!("http://{}/readyz", srv.admin_addr),
        None,
        Bytes::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // 2) POST /-/reload without token -> 401 Unauthorized + WWW-Authenticate: Bearer
    let resp_unauth = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{}/-/reload", srv.admin_addr))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_unauth.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        resp_unauth
            .headers()
            .get(http::header::WWW_AUTHENTICATE)
            .unwrap(),
        "Bearer"
    );

    // 3) POST /-/reload with wrong token -> 401 Unauthorized
    let resp_wrong = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{}/-/reload", srv.admin_addr))
                .header(http::header::AUTHORIZATION, "Bearer wrong-token")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_wrong.status(), StatusCode::UNAUTHORIZED);

    // 4) POST /-/reload with exact Bearer token -> 200 OK
    let resp_ok = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{}/-/reload", srv.admin_addr))
                .header(
                    http::header::AUTHORIZATION,
                    "Bearer super-secret-prod-token",
                )
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_ok.status(), StatusCode::OK);

    // 5) Graceful connection draining proof: start an HTTP/1.1 POST request, send headers ONLY,
    //    trigger srv.shutdown() in parallel, then finish streaming the body 80ms later ->
    //    Hallow MUST wait cleanly inside shutdown_grace_period and return 200 OK (not reset!).
    let payload = storm_logs_batch(1);
    let mut raw_stream = tokio::net::TcpStream::connect(srv.http_addr).await.unwrap();
    let header_block = format!(
        "POST /v1/logs HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-protobuf\r\nContent-Length: {}\r\n\r\n",
        payload.len()
    );
    raw_stream.write_all(header_block.as_bytes()).await.unwrap();
    raw_stream.flush().await.unwrap();

    // Give Hallow a moment to accept & start reading the in-flight request, then trigger shutdown!
    tokio::time::sleep(Duration::from_millis(30)).await;
    let shutdown_task = tokio::spawn(async move {
        srv.shutdown().await;
    });

    // Finish sending body AFTER shutdown began — must complete cleanly with 200 OK!
    tokio::time::sleep(Duration::from_millis(80)).await;
    raw_stream.write_all(&payload).await.unwrap();
    raw_stream.flush().await.unwrap();

    let mut resp_buf = Vec::new();
    raw_stream.read_to_end(&mut resp_buf).await.unwrap();
    let resp_text = String::from_utf8_lossy(&resp_buf);
    assert!(
        resp_text.starts_with("HTTP/1.1 200 OK"),
        "in-flight request across shutdown must drain with 200 OK, got: {resp_text}"
    );

    shutdown_task.await.unwrap();
    let _ = fs::remove_file(&cfg_path);
    sink.stop();
}

#[cfg(unix)]
#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn sighup_reloads_live_hallow_binary_process_zero_downtime() {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};

    let sink = MockHotSink::start().await;
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();

    let cfg_path =
        std::env::temp_dir().join(format!("hallow-sighup-e2e-{}.toml", std::process::id()));
    let initial_toml = render_config_toml(sink.addr, 0.0, 0, true, 50, false, true, "16MiB");
    fs::write(&cfg_path, &initial_toml).unwrap();

    let bin = env!("CARGO_BIN_EXE_hallow");
    let mut child = Command::new(bin)
        .args(["run", "-c", cfg_path.to_str().unwrap()])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let pid = child.id();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut banner = String::new();
    reader.read_line(&mut banner).unwrap();
    assert!(banner.contains("listening"), "unexpected banner: {banner}");

    // Parse bound admin address from banner: `... admin=127.0.0.1:PORT)`
    let admin_str = banner
        .split("admin=")
        .nth(1)
        .unwrap()
        .trim()
        .trim_end_matches(')');
    let admin_addr: SocketAddr = admin_str.parse().unwrap();

    let (st, _) = http_req(
        &client,
        Method::GET,
        format!("http://{admin_addr}/readyz"),
        None,
        Bytes::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Update config file on disk and send real Unix SIGHUP!
    let updated_toml = render_config_toml(sink.addr, 1.0, 0, true, 5000, true, false, "16MiB");
    fs::write(&cfg_path, &updated_toml).unwrap();
    let status = Command::new("kill")
        .args(["-HUP", &pid.to_string()])
        .status()
        .unwrap();
    assert!(status.success());

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut reloaded = false;
    while Instant::now() < deadline {
        let (_, prom) = http_req(
            &client,
            Method::GET,
            format!("http://{admin_addr}/metrics"),
            None,
            Bytes::new(),
        )
        .await;
        if prom.contains("hallow_config_reloads_total 1") {
            reloaded = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(
        reloaded,
        "SIGHUP must increment hallow_config_reloads_total"
    );

    // Corrupt config file and send SIGHUP -> process MUST survive and count 1 failure!
    fs::write(&cfg_path, "invalid = [[[").unwrap();
    let _ = Command::new("kill")
        .args(["-HUP", &pid.to_string()])
        .status()
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut failed_logged = false;
    while Instant::now() < deadline {
        let (_, prom) = http_req(
            &client,
            Method::GET,
            format!("http://{admin_addr}/metrics"),
            None,
            Bytes::new(),
        )
        .await;
        if prom.contains("hallow_config_reload_failures_total 1") {
            failed_logged = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(
        failed_logged,
        "invalid SIGHUP reload must fail cleanly without crashing Hallow"
    );

    // Clean graceful shutdown via SIGTERM.
    let _ = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .unwrap();
    let mut stderr_pipe = child.stderr.take().unwrap();
    let exit = child.wait().unwrap();
    assert!(exit.success(), "Hallow must exit 0 on SIGTERM: {exit:?}");

    let mut stderr_buf = String::new();
    std::io::Read::read_to_string(&mut stderr_pipe, &mut stderr_buf).unwrap();
    assert!(
        stderr_buf.contains("\"event\":\"server_started\""),
        "missing server_started JSON log: {stderr_buf}"
    );
    assert!(
        stderr_buf.contains("\"event\":\"config_reloaded\""),
        "missing config_reloaded JSON log: {stderr_buf}"
    );
    assert!(
        stderr_buf.contains("\"event\":\"config_reload_failed\""),
        "missing config_reload_failed JSON log: {stderr_buf}"
    );
    assert!(
        stderr_buf.contains("\"event\":\"server_stopped\""),
        "missing server_stopped JSON log: {stderr_buf}"
    );

    let _ = fs::remove_file(&cfg_path);
    sink.stop();
}

#[cfg(unix)]
#[allow(clippy::too_many_lines)]
#[tokio::test]
async fn http_reload_on_live_binary_never_deadlocks_stderr_logging() {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};

    let sink = MockHotSink::start().await;
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();

    let cfg_path = std::env::temp_dir().join(format!(
        "hallow-http-reload-e2e-{}.toml",
        std::process::id()
    ));
    let initial_toml = render_config_toml(sink.addr, 0.0, 0, true, 50, false, true, "16MiB");
    fs::write(&cfg_path, &initial_toml).unwrap();

    let bin = env!("CARGO_BIN_EXE_hallow");
    let mut child = Command::new(bin)
        .args(["run", "-c", cfg_path.to_str().unwrap()])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let pid = child.id();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut banner = String::new();
    reader.read_line(&mut banner).unwrap();
    assert!(banner.contains("listening"), "unexpected banner: {banner}");

    let admin_str = banner
        .split("admin=")
        .nth(1)
        .unwrap()
        .trim()
        .trim_end_matches(')');
    let admin_addr: SocketAddr = admin_str.parse().unwrap();

    let (st, _) = http_req(
        &client,
        Method::GET,
        format!("http://{admin_addr}/readyz"),
        None,
        Bytes::new(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    for attempt in 1..=3 {
        let res = tokio::time::timeout(
            Duration::from_secs(5),
            http_req(
                &client,
                Method::POST,
                format!("http://{admin_addr}/-/reload"),
                None,
                Bytes::new(),
            ),
        )
        .await;
        let Ok((status, body)) = res else {
            let _ = child.kill();
            let _ = child.wait();
            let _ = fs::remove_file(&cfg_path);
            sink.stop();
            panic!(
                "POST /-/reload attempt {attempt} deadlocked — stderr lock held by main thread?"
            );
        };
        assert_eq!(status, StatusCode::OK, "reload {attempt} failed: {body}");
        assert_eq!(body.trim(), "reloaded");
    }

    let health = tokio::time::timeout(
        Duration::from_secs(2),
        http_req(
            &client,
            Method::GET,
            format!("http://{admin_addr}/healthz"),
            None,
            Bytes::new(),
        ),
    )
    .await;
    let Ok((status, _)) = health else {
        let _ = child.kill();
        let _ = child.wait();
        let _ = fs::remove_file(&cfg_path);
        sink.stop();
        panic!("GET /healthz timed out after POST /-/reload");
    };
    assert_eq!(status, StatusCode::OK);

    let _ = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()
        .unwrap();
    let mut stderr_pipe = child.stderr.take().unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let exit = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let _ = fs::remove_file(&cfg_path);
            sink.stop();
            panic!("Hallow did not exit within 10s after SIGTERM");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(exit.success(), "Hallow must exit 0 on SIGTERM: {exit:?}");

    let mut stderr_buf = String::new();
    std::io::Read::read_to_string(&mut stderr_pipe, &mut stderr_buf).unwrap();
    let reload_events = stderr_buf.matches("\"event\":\"config_reloaded\"").count();
    assert!(
        reload_events >= 3,
        "expected >= 3 config_reloaded JSON logs, got {reload_events}: {stderr_buf}"
    );
    assert!(
        stderr_buf.contains("\"event\":\"server_stopped\""),
        "missing server_stopped JSON log: {stderr_buf}"
    );

    let _ = fs::remove_file(&cfg_path);
    sink.stop();
}

const NO_PORTS: &str =
    "[ingress]\ngrpc_addr = '127.0.0.1:0'\nhttp_addr = '127.0.0.1:0'\nadmin_addr = '127.0.0.1:0'\n";

#[tokio::test]
async fn settings_that_cannot_be_used_leave_everything_as_it_was() {
    let free_port = || {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap()
    };
    let (old, new) = (free_port(), free_port());
    let source = |addr| format!("{NO_PORTS}[sources.http]\nenabled = true\naddr = '{addr}'\n");
    let cfg = HallowConfig::from_toml_str(&source(old)).unwrap();
    let srv = server::start(cfg).await.unwrap();

    // A file is where the folder should be.
    let file = std::env::temp_dir().join(format!("hallow-no-folder-{}", std::process::id()));
    fs::write(&file, "x").unwrap();
    let destination = format!(
        "[destinations]\nenabled = true\n[[destinations.destinations]]\nname = 'hook'\n\
         kind = 'webhook'\nendpoint = 'http://127.0.0.1:9/'\nwal_mode = 'always'\nwal_dir = '{}'\n",
        file.join("buffer").display()
    );
    let error = srv
        .reload_from_toml(&(source(new) + &destination))
        .unwrap_err();
    assert!(error.contains("disk buffer"), "{error}");

    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let url = format!("http://{old}/ingest/shop");
    let (status, _) = http_req(&client, Method::POST, url, None, Bytes::from("one")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(std::net::TcpStream::connect(new).is_err());

    srv.reload_from_toml(&source(new)).unwrap();
    assert!(std::net::TcpStream::connect(new).is_ok());
    srv.shutdown().await;
    let _ = fs::remove_file(&file);
}

#[tokio::test]
async fn metrics_that_are_being_thinned_out_are_sent_at_a_reload_and_at_the_end() {
    let sink = MockHotSink::start().await;
    let settings = |level: &str| {
        format!(
            "{NO_PORTS}[logging]\nlevel = '{level}'\n\
             [hot_export]\nendpoint = 'http://{}'\nprotocol = 'http'\n\
             [metric_transforms]\nenabled = true\n[[metric_transforms.rules]]\n\
             type = 'downsample'\nmatch_name = '.'\nwindow_ms = 3600000\n",
            sink.addr
        )
    };
    let cfg = HallowConfig::from_toml_str(&settings("info")).unwrap();
    let srv = server::start(cfg).await.unwrap();
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let url = format!("http://{}/v1/metrics", srv.http_addr);
    let send = || {
        let kind = Some("application/x-protobuf");
        http_req(
            &client,
            Method::POST,
            url.clone(),
            kind,
            metrics_bomb_batch(1, 2),
        )
    };
    let batches = || sink.metric_batches.lock().unwrap().len();

    assert_eq!(send().await.0, StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(batches(), 0);
    srv.reload_from_toml(&settings("warn")).unwrap();
    let since = Instant::now();
    while batches() == 0 && since.elapsed() < Duration::from_secs(10) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(batches(), 1);
    assert_eq!(send().await.0, StatusCode::OK);
    srv.shutdown().await;
    assert_eq!(batches(), 2);
    sink.stop();
}

/// Changing a source again and again on the same port.
#[tokio::test]
async fn nobody_finds_the_port_of_a_source_closed_while_it_changes() {
    for reuse_port in [true, false] {
        let addr = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap()
        };
        let settings = |service: usize| {
            format!(
                "{NO_PORTS}[sources.http]\nenabled = true\naddr = '{addr}'\n\
                 reuse_port = {reuse_port}\ndefault_service = 's{service}'\n"
            )
        };
        let cfg = HallowConfig::from_toml_str(&settings(0)).unwrap();
        let srv = server::start(cfg).await.unwrap();
        let (stop, stopped) = watch::channel(false);
        let sender = tokio::task::spawn_blocking(move || {
            let mut connections = 0;
            while !*stopped.borrow() {
                // (a connection that is refused or reset is an error here)
                let stream = std::net::TcpStream::connect(addr).unwrap();
                stream.peer_addr().unwrap();
                connections += 1;
            }
            connections
        });
        for service in 1..100 {
            srv.reload_from_toml(&settings(service)).unwrap();
            tokio::time::sleep(Duration::from_millis(3)).await;
        }
        stop.send(true).unwrap();
        assert!(sender.await.unwrap() > 100);

        // Without the source, the port is closed.
        srv.reload_from_toml(NO_PORTS).unwrap();
        let since = Instant::now();
        while std::net::TcpStream::connect(addr).is_ok() {
            assert!(
                since.elapsed() < Duration::from_secs(5),
                "{addr} stays open"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        srv.shutdown().await;
    }
}
