//! End-to-end live server integration tests for Hallow's compiled transform pipelines,
//! single-pass PII firewall (Mask + NIST FF1), zero-copy CSV/IOC lookups, OCSF/ECS
//! normalization, metrics-from-logs OTLP export, Prometheus metrics, and zero-downtime live reload.

#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use bytes::Bytes;
use hallow::config::HallowConfig;
use hallow::logs::encode_synthetic_logs_batch;
use hallow::server;
use http::header::CONTENT_TYPE;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::client::legacy::{Client, connect::HttpConnector};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::tonic::common::v1::any_value::Value;
use opentelemetry_proto::tonic::common::v1::{AnyValue, ArrayValue, KeyValue, KeyValueList};
use opentelemetry_proto::tonic::logs::v1::{LogRecord, ResourceLogs, ScopeLogs};
use opentelemetry_proto::tonic::metrics::v1::{
    Gauge, Metric, NumberDataPoint, ResourceMetrics, ScopeMetrics, metric, number_data_point,
};
use opentelemetry_proto::tonic::trace::v1::{ResourceSpans, ScopeSpans, Span, Status};
use prost::Message;
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::fs;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;

#[derive(Default)]
#[allow(clippy::struct_field_names)]
struct OtlpSink {
    log_batches: Mutex<Vec<ExportLogsServiceRequest>>,
    metric_batches: Mutex<Vec<ExportMetricsServiceRequest>>,
    trace_batches: Mutex<Vec<ExportTraceServiceRequest>>,
}

impl OtlpSink {
    fn decoded_logs(&self) -> Vec<(String, String, BTreeMap<String, String>)> {
        let mut out = Vec::new();
        for req in self.log_batches.lock().unwrap().iter() {
            for rl in &req.resource_logs {
                let svc = rl
                    .resource
                    .as_ref()
                    .and_then(|r| {
                        r.attributes.iter().find_map(|kv| {
                            if kv.key == "service.name"
                                && let Some(Value::StringValue(s)) =
                                    kv.value.as_ref().and_then(|v| v.value.as_ref())
                            {
                                Some(s.clone())
                            } else {
                                None
                            }
                        })
                    })
                    .unwrap_or_default();
                for sl in &rl.scope_logs {
                    for lr in &sl.log_records {
                        let body = match lr.body.as_ref().and_then(|b| b.value.as_ref()) {
                            Some(Value::StringValue(s)) => s.clone(),
                            _ => String::new(),
                        };
                        let mut attrs = BTreeMap::new();
                        for kv in &lr.attributes {
                            let v = match kv.value.as_ref().and_then(|av| av.value.as_ref()) {
                                Some(Value::StringValue(s)) => s.clone(),
                                Some(Value::IntValue(i)) => i.to_string(),
                                Some(Value::DoubleValue(f)) => f.to_string(),
                                Some(Value::BoolValue(b)) => b.to_string(),
                                _ => String::new(),
                            };
                            attrs.insert(kv.key.clone(), v);
                        }
                        out.push((svc.clone(), body, attrs));
                    }
                }
            }
        }
        out
    }

    fn metric_names(&self) -> Vec<String> {
        let mut names = Vec::new();
        for req in self.metric_batches.lock().unwrap().iter() {
            for rm in &req.resource_metrics {
                for sm in &rm.scope_metrics {
                    for m in &sm.metrics {
                        names.push(m.name.clone());
                    }
                }
            }
        }
        names
    }
}

async fn spawn_mock_sink() -> (SocketAddr, Arc<OtlpSink>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let sink = Arc::new(OtlpSink::default());
    let sink_bg = Arc::clone(&sink);
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&sink_bg);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let st = Arc::clone(&st);
                    async move {
                        let path = req.uri().path().to_owned();
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        if path == "/v1/logs"
                            && let Ok(decoded) = ExportLogsServiceRequest::decode(body.as_ref())
                        {
                            st.log_batches.lock().unwrap().push(decoded);
                        } else if path == "/v1/metrics"
                            && let Ok(decoded) = ExportMetricsServiceRequest::decode(body.as_ref())
                        {
                            st.metric_batches.lock().unwrap().push(decoded);
                        } else if path == "/v1/traces"
                            && let Ok(decoded) = ExportTraceServiceRequest::decode(body.as_ref())
                        {
                            st.trace_batches.lock().unwrap().push(decoded);
                        }
                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::new())))
                    }
                });
                let _ = AutoServerBuilder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    (addr, sink, task)
}

async fn post_otlp_logs(
    client: &Client<HttpConnector, Full<Bytes>>,
    addr: SocketAddr,
    payload: Vec<u8>,
) -> StatusCode {
    post_otlp(client, addr, "logs", payload).await
}

async fn post_otlp(
    client: &Client<HttpConnector, Full<Bytes>>,
    addr: SocketAddr,
    signal: &str,
    payload: Vec<u8>,
) -> StatusCode {
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{addr}/v1/{signal}"))
        .header(CONTENT_TYPE, "application/x-protobuf")
        .body(Full::new(Bytes::from(payload)))
        .unwrap();
    client.request(req).await.unwrap().status()
}

#[tokio::test]
async fn live_pipeline_pii_lookups_ocsf_metrics_from_logs_and_hot_reload() {
    let (sink_addr, sink, sink_task) = spawn_mock_sink().await;
    let dir = std::env::temp_dir().join(format!("hallow-pipe-e2e-{}", std::process::id()));
    let _ = fs::create_dir_all(&dir);
    let csv_path = dir.join("assets.csv");
    let ioc_path = dir.join("ioc.csv");
    fs::write(&csv_path, b"host,team\nweb-01,payments\n").unwrap();
    fs::write(&ioc_path, b"198.51.100.0/24,critical,c2\n").unwrap();

    let toml_v1 = format!(
        r#"
[ingress]
grpc_addr = "127.0.0.1:0"
http_addr = "127.0.0.1:0"
admin_addr = "127.0.0.1:0"
engine_shards = 2

[arena]
max_trace_mem = "16MiB"
decision_wait = "200ms"

[red_metrics]
enabled = false

[hot_export]
endpoint = "http://{sink_addr}"
protocol = "http"
batch_max_spans = 64
flush_interval = "50ms"

[logs]
batch_max_records = 16

[pii]
enabled = true
default_action = "ff1_encrypt"
ff1_key_hex = "2B7E151628AED2A6ABF7158809CF4F3C"

[lookups]
[[lookups.csv]]
name = "assets"
path = "{csv}"
key_column = "host"
[[lookups.ioc]]
name = "threat"
path = "{ioc}"

[pipelines]
enabled = true

[[pipelines.routes]]
name = "drop-healthcheck"
filter = 'service == "healthz"'
pipeline = "dropper"

[[pipelines.routes]]
name = "security-pipeline"
filter = 'service == "edge-gw"'
pipeline = "sec-ocsf"

[[pipelines.pipelines]]
name = "dropper"
steps = [{{ type = "drop_event" }}]

[[pipelines.pipelines]]
name = "sec-ocsf"
steps = [
  {{ type = "parse_json" }},
  {{ type = "redact_pii" }},
  {{ type = "enrich_csv", table = "assets", match_field = "host", prefix = "asset." }},
  {{ type = "enrich_ioc", table = "threat", field = "src_ip" }},
  {{ type = "aggregate_metric", metric_name = "hallow_edge_requests_total", kind = "counter", group_by = ["asset.team"] }},
  {{ type = "normalize_schema", schema = "ocsf" }},
  {{ type = "set", field = "service", value = "edge-normalized" }}
]
"#,
        csv = csv_path.display(),
        ioc = ioc_path.display()
    );

    let cfg = HallowConfig::from_toml_str(&toml_v1).unwrap();
    let srv = server::start(cfg).await.unwrap();
    let client = Client::builder(TokioExecutor::new()).build_http();

    // 1. Send a dropped healthz log + an edge-gw JSON security log containing a live credit card PAN!
    let dropped_wire = encode_synthetic_logs_batch(b"healthz", 9, b"INFO", &[b"ok"]);
    assert_eq!(
        post_otlp_logs(&client, srv.http_addr, dropped_wire).await,
        StatusCode::OK
    );

    let sec_body =
        br#"{"host":"web-01","src_ip":"198.51.100.7","card":"4111-1111-1111-1111","status":200}"#;
    let sec_wire = encode_synthetic_logs_batch(b"edge-gw", 13, b"WARN", &[sec_body]);
    assert_eq!(
        post_otlp_logs(&client, srv.http_addr, sec_wire).await,
        StatusCode::OK
    );

    // Also send an unrouted service log with an email -> global PII firewall still redacts it!
    let unrouted_wire =
        encode_synthetic_logs_batch(b"billing", 9, b"INFO", &[b"contact=alice@corp.com"]);
    assert_eq!(
        post_otlp_logs(&client, srv.http_addr, unrouted_wire).await,
        StatusCode::OK
    );

    tokio::time::sleep(Duration::from_millis(250)).await;

    // Verify transformed OTLP logs received by downstream collector!
    let logs = sink.decoded_logs();
    assert_eq!(logs.len(), 2, "expected 2 surviving logs (healthz dropped)");
    let edge = logs
        .iter()
        .find(|(svc, _, _)| svc == "edge-normalized")
        .unwrap();
    assert!(
        !edge.1.contains("4111-1111-1111-1111"),
        "raw PAN leaked in body!"
    );
    assert_eq!(
        edge.2.get("asset.team").map(String::as_str),
        Some("payments")
    );
    assert_eq!(
        edge.2.get("src_endpoint.ip").map(String::as_str),
        Some("198.51.100.7")
    );
    assert_eq!(
        edge.2.get("finding_info.severity").map(String::as_str),
        Some("critical")
    );
    assert_eq!(
        edge.2.get("metadata.product.name").map(String::as_str),
        Some("hallow")
    );
    let card_attr = edge.2.get("card").unwrap();
    assert_ne!(card_attr, "4111-1111-1111-1111");
    assert_eq!(
        card_attr.len(),
        19,
        "FF1 must preserve exact PAN length + hyphens"
    );

    let billing = logs.iter().find(|(svc, _, _)| svc == "billing").unwrap();
    assert!(!billing.1.contains("alice@corp.com"));

    // Verify metrics-from-logs exported as standard OTLP ExportMetricsServiceRequest!
    let metric_names = sink.metric_names();
    assert!(
        metric_names
            .iter()
            .any(|n| n == "hallow_edge_requests_total"),
        "expected log-derived metric in sink, got {metric_names:?}"
    );

    // Verify /metrics renders PII, Lookup, and Pipeline Prometheus metrics!
    let metrics_resp = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{}/metrics", srv.admin_addr))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(metrics_resp.status(), StatusCode::OK);
    let prom = String::from_utf8(
        metrics_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(prom.contains("hallow_pii_events_scanned_total "));
    assert!(prom.contains("hallow_lookup_csv_hits_total 1"));
    assert!(prom.contains("hallow_lookup_ioc_hits_total 1"));
    assert!(prom.contains("hallow_pipeline_events_in_total 3"));
    assert!(prom.contains("hallow_pipeline_events_dropped_total 1"));

    // 2. Reject invalid live reload (missing CSV file) without disrupting live pipelines!
    let bad_reload = toml_v1.replace(&csv_path.display().to_string(), "/nonexistent/nope.csv");
    assert!(srv.reload_from_toml(&bad_reload).is_err());

    // 3. Hot-reload live to ECS normalization + Mask PII via POST /-/reload!
    let toml_v2 = toml_v1
        .replace(
            "default_action = \"ff1_encrypt\"",
            "default_action = \"mask\"",
        )
        .replace("schema = \"ocsf\"", "schema = \"ecs\"")
        .replace("edge-normalized", "edge-ecs");
    let reload_req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{}/-/reload", srv.admin_addr))
        .body(Full::new(Bytes::from(toml_v2)))
        .unwrap();
    assert_eq!(
        client.request(reload_req).await.unwrap().status(),
        StatusCode::OK
    );

    // Give shard watchers a moment to swap LiveTransformSnapshot, then ingest another log!
    tokio::time::sleep(Duration::from_millis(50)).await;
    let sec_wire_2 = encode_synthetic_logs_batch(b"edge-gw", 13, b"WARN", &[sec_body]);
    assert_eq!(
        post_otlp_logs(&client, srv.http_addr, sec_wire_2).await,
        StatusCode::OK
    );
    tokio::time::sleep(Duration::from_millis(200)).await;

    let logs_after = sink.decoded_logs();
    let ecs = logs_after
        .iter()
        .find(|(svc, _, _)| svc == "edge-ecs")
        .unwrap();
    assert_eq!(ecs.2.get("ecs.version").map(String::as_str), Some("8.11.0"));
    assert_eq!(
        ecs.2.get("source.ip").map(String::as_str),
        Some("198.51.100.7")
    );
    assert!(ecs.2.get("card").unwrap().contains("REDACTED"));

    srv.shutdown().await;
    sink_task.abort();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn standalone_pii_mode_and_single_service_log_spillover_across_shards() {
    let (sink_addr, sink, sink_task) = spawn_mock_sink().await;
    let toml_cfg = format!(
        r#"
[ingress]
grpc_addr = "127.0.0.1:0"
http_addr = "127.0.0.1:0"
admin_addr = "127.0.0.1:0"
engine_shards = 4
ingest_queue_capacity = 512

[arena]
max_trace_mem = "16MiB"
decision_wait = "200ms"

[red_metrics]
enabled = false

[hot_export]
endpoint = "http://{sink_addr}"
protocol = "http"
flush_interval = "50ms"

[pii]
enabled = true
default_action = "mask"
"#
    );
    let cfg = HallowConfig::from_toml_str(&toml_cfg).unwrap();
    let srv = server::start(cfg).await.unwrap();
    let client = Client::builder(TokioExecutor::new()).build_http();

    // Blast 32 concurrent single-service batches containing an SSN: all 4 shards take some.
    let mut handles = Vec::new();
    for i in 0..32u32 {
        let c = client.clone();
        let addr = srv.http_addr;
        handles.push(tokio::spawn(async move {
            let line = format!("user login ssn=123-45-6789 req_id={i}");
            let bodies = vec![line.as_bytes(); 10];
            let wire = encode_synthetic_logs_batch(b"auth-storm", 9, b"INFO", &bodies);
            post_otlp_logs(&c, addr, wire).await
        }));
    }
    for h in handles {
        assert_eq!(h.await.unwrap(), StatusCode::OK);
    }

    tokio::time::sleep(Duration::from_millis(350)).await;
    let ingested = srv
        .metrics
        .logs_ingested
        .load(std::sync::atomic::Ordering::Relaxed);
    srv.shutdown().await;
    sink_task.abort();

    assert_eq!(ingested, 320);
    let logs = sink.decoded_logs();
    assert_eq!(logs.len(), 320);
    for (_, body, _) in &logs {
        assert!(
            !body.contains("123-45-6789"),
            "raw SSN leaked into exported log body: {body}"
        );
    }
}

/// Traces, metrics, and the metrics that pipelines make of logs.
#[tokio::test]
async fn personal_data_in_traces_and_metrics_is_masked_before_it_is_sent() {
    const EMAIL: &str = "jane.doe@example.com";
    let kv = |key: &str, value: &str| KeyValue {
        key: key.to_owned(),
        value: Some(AnyValue {
            value: Some(Value::StringValue(value.to_owned())),
        }),
        ..Default::default()
    };
    let traces = ExportTraceServiceRequest {
        resource_spans: vec![ResourceSpans {
            scope_spans: vec![ScopeSpans {
                spans: (1..=8u8)
                    .map(|id| Span {
                        trace_id: vec![id; 16],
                        span_id: vec![id; 8],
                        name: format!("GET /users/{EMAIL}"),
                        start_time_unix_nano: 1_736_935_200_000_000_000,
                        end_time_unix_nano: 1_736_935_200_005_000_000,
                        attributes: vec![kv("user", EMAIL)],
                        status: Some(Status {
                            code: 2,
                            message: format!("no user {EMAIL}"),
                        }),
                        ..Default::default()
                    })
                    .collect(),
                ..Default::default()
            }],
            ..Default::default()
        }],
    };
    let metrics = ExportMetricsServiceRequest {
        resource_metrics: vec![ResourceMetrics {
            scope_metrics: vec![ScopeMetrics {
                metrics: vec![Metric {
                    name: "logins".to_owned(),
                    data: Some(metric::Data::Gauge(Gauge {
                        data_points: vec![NumberDataPoint {
                            attributes: vec![kv("user", EMAIL)],
                            value: Some(number_data_point::Value::AsInt(1)),
                            ..Default::default()
                        }],
                    })),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        }],
    };
    let log = format!(r#"{{"user":"{EMAIL}","ms":7}}"#);
    let logs = encode_synthetic_logs_batch(b"shop", 9, b"INFO", &[log.as_bytes()]);

    for (shards, samples_traces) in [(1, true), (4, true), (1, false)] {
        let (sink_addr, sink, sink_task) = spawn_mock_sink().await;
        let cfg = HallowConfig::from_toml_str(&format!(
            r#"
[ingress]
grpc_addr = "127.0.0.1:0"
http_addr = "127.0.0.1:0"
admin_addr = "127.0.0.1:0"
engine_shards = {shards}

[arena]
enabled = {samples_traces}
max_trace_mem = "16MiB"
decision_wait = "100ms"

[red_metrics]
flush_interval = "1s"

[hot_export]
endpoint = "http://{sink_addr}"
protocol = "http"
flush_interval = "50ms"

[pii]
enabled = true

[pipelines]
enabled = true
[[pipelines.routes]]
name = "all"
filter = "true"
pipeline = "count"
[[pipelines.pipelines]]
name = "count"
steps = [
  {{ type = "parse_json" }},
  {{ type = "aggregate_metric", metric_name = "log_count", kind = "counter", group_by = ["user"] }},
  {{ type = "window_aggregate", name = "log_ms", window_ms = 50, value_field = "ms", group_by = ["user"] }},
]
"#
        ))
        .unwrap();
        let srv = server::start(cfg).await.unwrap();
        let client = Client::builder(TokioExecutor::new()).build_http();
        for (signal, payload) in [
            ("traces", traces.encode_to_vec()),
            ("metrics", metrics.encode_to_vec()),
            ("logs", logs.clone()),
        ] {
            let status = post_otlp(&client, srv.http_addr, signal, payload).await;
            assert_eq!(status, StatusCode::OK, "{signal}");
        }

        let wanted = ["logins", "log_count", "log_ms"];
        for _ in 0..200 {
            let names = sink.metric_names();
            let has = |wanted: &str| names.iter().any(|name| name.starts_with(wanted));
            if wanted.into_iter().all(has) && !sink.trace_batches.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        srv.shutdown().await;
        sink_task.abort();

        let what = format!("{shards} shards, sampling {samples_traces}");
        let sent_traces = format!("{:?}", sink.trace_batches.lock().unwrap());
        let sent_metrics = format!("{:?}", sink.metric_batches.lock().unwrap());
        for sent in [&sent_traces, &sent_metrics] {
            assert!(sent.contains("[REDACTED:EMAIL]"), "{what}: {sent}");
            assert!(!sent.contains(EMAIL), "{what}: {sent}");
        }
        assert!(sent_traces.contains("GET /users/[REDACTED:EMAIL]"));
        assert!(sent_traces.contains("no user [REDACTED:EMAIL]"));
        for name in wanted {
            assert!(sent_metrics.contains(name), "{what}: no {name}");
        }
    }
}

/// An agent that calls a model ten times, each time with the whole conversation so far.
#[tokio::test]
async fn what_an_agent_has_sent_before_is_sent_once_and_archived_in_full() {
    const EMAIL: &str = "jane.doe@example.com";
    let archive = std::env::temp_dir().join(format!("hallow-agents-{}", std::process::id()));
    let _ = fs::remove_dir_all(&archive);
    let (sink_addr, sink, sink_task) = spawn_mock_sink().await;
    let cfg = HallowConfig::from_toml_str(&format!(
        r#"
[ingress]
grpc_addr = "127.0.0.1:0"
http_addr = "127.0.0.1:0"
admin_addr = "127.0.0.1:0"
engine_shards = 4

[arena]
max_trace_mem = "16MiB"
decision_wait = "200ms"

[sampling]
probabilistic_rate = 0.0

[hot_export]
endpoint = "http://{sink_addr}"
protocol = "http"
flush_interval = "50ms"

[cold_tap]
enabled = true
destination = "file://{}"
flush_interval = "100ms"

[pii]
enabled = true

[agents]
enabled = true
"#,
        archive.display()
    ))
    .unwrap();
    let srv = server::start(cfg).await.unwrap();
    let client = Client::builder(TokioExecutor::new()).build_http();
    let kv = |key: &str, value: Value| KeyValue {
        key: key.to_owned(),
        value: Some(AnyValue { value: Some(value) }),
        ..Default::default()
    };
    let request = |trace: u8, id: u8, name: &str, attributes: Vec<KeyValue>| {
        let span = Span {
            trace_id: vec![trace; 16],
            span_id: vec![id; 8],
            name: name.to_owned(),
            start_time_unix_nano: 1_736_935_200_000_000_000,
            end_time_unix_nano: 1_736_935_200_005_000_000,
            attributes,
            ..Default::default()
        };
        ExportTraceServiceRequest {
            resource_spans: vec![ResourceSpans {
                scope_spans: vec![ScopeSpans {
                    spans: vec![span],
                    ..Default::default()
                }],
                ..Default::default()
            }],
        }
        .encode_to_vec()
    };
    let post = |payload: Vec<u8>| post_otlp(&client, srv.http_addr, "traces", payload);

    // A request that has nothing to do with the agent, and one that the agent belongs to.
    assert_eq!(post(request(9, 1, "other", vec![])).await, StatusCode::OK);
    assert_eq!(post(request(1, 99, "tool", vec![])).await, StatusCode::OK);
    let mut messages = vec![format!(
        r#"{{"role":"system","content":"{}"}}"#,
        "You help customers. ".repeat(100)
    )];
    let mut received = 0;
    for call in 1..=10u8 {
        messages.push(format!(
            r#"{{"role":"user","content":"{EMAIL} asks {call}: {}"}}"#,
            "where is it? ".repeat(30)
        ));
        let payload = request(
            1,
            call,
            "chat",
            vec![
                kv(
                    "gen_ai.request.model",
                    Value::StringValue("small".to_owned()),
                ),
                kv("gen_ai.usage.input_tokens", Value::IntValue(100)),
                kv(
                    "gen_ai.input.messages",
                    Value::StringValue(format!("[{}]", messages.join(","))),
                ),
            ],
        );
        received += payload.len();
        assert_eq!(post(payload).await, StatusCode::OK);
    }

    let spans = || -> Vec<Span> {
        let batches = sink.trace_batches.lock().unwrap();
        let resources = batches.iter().flat_map(|batch| &batch.resource_spans);
        let scopes = resources.flat_map(|resource| &resource.scope_spans);
        scopes.flat_map(|scope| scope.spans.clone()).collect()
    };
    for _ in 0..200 {
        if spans().len() >= 11 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let get = async |path: &str| {
        let req = Request::builder()
            .uri(format!("http://{}{path}", srv.admin_addr))
            .body(Full::new(Bytes::new()))
            .unwrap();
        let body = client.request(req).await.unwrap().into_body();
        let body = body.collect().await.unwrap().to_bytes();
        String::from_utf8_lossy(&body).into_owned()
    };
    let metrics = get("/metrics").await;
    let agents = get("/api/v1/agents").await;
    let cold_metrics = Arc::clone(&srv.cold_metrics);
    srv.shutdown().await;
    sink_task.abort();

    let spans = spans();
    let mut names: Vec<&str> = spans.iter().map(|span| span.name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(names, [&["chat"; 10][..], &["tool"]].concat());
    let sent: usize = spans.iter().map(Message::encoded_len).sum();
    assert!(sent * 3 < received, "{sent} of {received} bytes");
    let text = format!("{spans:?}");
    assert!(!text.contains(EMAIL), "{text}");
    for call in 1..=10 {
        let asks = format!("[REDACTED:EMAIL] asks {call}:");
        assert_eq!(text.matches(&asks).count(), 1, "{asks}");
    }
    for line in [
        "hallow_agent_spans_total 10",
        r#"hallow_agent_calls_total{service="",model="small"} 10"#,
        r#"hallow_agent_tokens_total{service="",model="small",kind="input"} 1000"#,
        r#"hallow_traces_decided_total{reason="agent"} 1"#,
    ] {
        assert!(metrics.lines().any(|found| found == line), "no {line}");
    }

    let agents: serde_json::Value = serde_json::from_str(&agents).unwrap();
    assert_eq!(
        (&agents["machines_on"], &agents["send_once"]),
        (&1.into(), &true.into())
    );
    let small = &agents["uses"][0];
    assert_eq!(
        (&small["name"], &small["calls"]),
        (&"small".into(), &10.into())
    );

    let archived = |name: &std::sync::atomic::AtomicU64| {
        usize::try_from(name.load(std::sync::atomic::Ordering::Relaxed)).unwrap()
    };
    assert_eq!(archived(&cold_metrics.spans_written), 12);
    assert!(archived(&cold_metrics.raw_bytes) > sent * 3);
    let _ = fs::remove_dir_all(&archive);
}

/// The same for the logs of an agent, which may have its messages as lists. Other logs stay as they
/// are, and none of an agent is held back.
#[tokio::test]
async fn what_an_agent_has_logged_before_is_sent_once() {
    const EMAIL: &str = "jane.doe@example.com";
    let any = |value: Value| AnyValue { value: Some(value) };
    let text = |text: &str| any(Value::StringValue(text.to_owned()));
    let kv = |key: &str, value: AnyValue| KeyValue {
        key: key.to_owned(),
        value: Some(value),
        ..Default::default()
    };
    let map = |values: Vec<KeyValue>| any(Value::KvlistValue(KeyValueList { values }));
    let list = |values: Vec<AnyValue>| any(Value::ArrayValue(ArrayValue { values }));
    let request = |log: LogRecord| ExportLogsServiceRequest {
        resource_logs: vec![ResourceLogs {
            scope_logs: vec![ScopeLogs {
                log_records: vec![log],
                ..Default::default()
            }],
            ..Default::default()
        }],
    };
    for masks in [false, true] {
        let (sink_addr, sink, sink_task) = spawn_mock_sink().await;
        let cfg = HallowConfig::from_toml_str(&format!(
            r#"
[ingress]
grpc_addr = "127.0.0.1:0"
http_addr = "127.0.0.1:0"
admin_addr = "127.0.0.1:0"

[hot_export]
endpoint = "http://{sink_addr}"
protocol = "http"
flush_interval = "50ms"

[logs]
enabled = true

[pii]
enabled = {masks}

[agents]
enabled = true
"#
        ))
        .unwrap();
        let srv = server::start(cfg).await.unwrap();
        let client = Client::builder(TokioExecutor::new()).build_http();
        let post = |log: LogRecord| {
            let payload = request(log).encode_to_vec();
            post_otlp(&client, srv.http_addr, "logs", payload)
        };
        let page = LogRecord {
            time_unix_nano: 99,
            severity_number: 9,
            body: Some(text(&"a page ".repeat(100))),
            ..Default::default()
        };
        assert_eq!(post(page.clone()).await, StatusCode::OK);

        let say =
            |role: &str, what: &str| map(vec![kv("role", text(role)), kv("content", text(what))]);
        let mut messages = vec![say("system", &"You help customers. ".repeat(100))];
        let mut received = 0;
        for call in 1..=10u8 {
            messages.push(say("user", &format!("{EMAIL} asks {call}: where is it?")));
            let messages = list(messages.clone());
            let log = LogRecord {
                time_unix_nano: call.into(),
                severity_number: 9,
                event_name: "gen_ai.client.inference.operation.details".to_owned(),
                body: Some(map(vec![
                    kv("user", text(EMAIL)),
                    kv("ok", any(Value::BoolValue(true))),
                ])),
                attributes: vec![kv("gen_ai.input.messages", messages)],
                flags: 1,
                trace_id: vec![1; 16],
                span_id: vec![call; 8],
                ..Default::default()
            };
            received += log.encoded_len();
            assert_eq!(post(log).await, StatusCode::OK);
            // (one after the other, as a model is called)
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let logs = || -> Vec<LogRecord> {
            let batches = sink.log_batches.lock().unwrap();
            let resources = batches.iter().flat_map(|batch| &batch.resource_logs);
            let scopes = resources.flat_map(|resource| &resource.scope_logs);
            scopes.flat_map(|scope| scope.log_records.clone()).collect()
        };
        for _ in 0..200 {
            if logs().len() >= 11 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        srv.shutdown().await;
        sink_task.abort();

        let mut logs = logs();
        logs.sort_by_key(|log| log.time_unix_nano);
        assert_eq!(logs.len(), 11, "{logs:?}");
        let other = logs.pop().unwrap();
        assert_eq!(other.body, page.body);
        let sent: usize = logs.iter().map(Message::encoded_len).sum();
        assert!(sent * 2 < received, "{sent} of {received} bytes");
        let all = format!("{logs:?}");
        assert_eq!(all.contains(EMAIL), !masks, "{all}");
        for call in 1..=10 {
            assert_eq!(
                all.matches(&format!("asks {call}:")).count(),
                1,
                "{call}: {all}"
            );
        }
        for log in &logs {
            assert_eq!(log.event_name, "gen_ai.client.inference.operation.details");
            assert_eq!((log.flags, log.trace_id.len()), (1, 16));
        }
        let body = logs[0].body.clone().unwrap();
        if masks {
            assert_eq!(body, text(r#"{"user":"[REDACTED:EMAIL]","ok":true}"#));
        }
        assert!(format!("{:?}", logs[1]).contains("The first 2 messages are in the log at 1."));
    }
}

/// With the direct path and without, with rules and without.
#[tokio::test]
async fn logs_of_known_types_get_fields_from_their_text() {
    const ACCESS: &str = r#"10.0.0.1 - - [13/Jul/2026:10:55:36 +0000] "GET /pay?mail=bob%40example.com&n=4111111111111111 HTTP/1.1" 404 512 "-" "curl/8.5.0" "-""#;
    const HEALTH: &str = r#"10.0.0.1 - - [13/Jul/2026:10:55:37 +0000] "GET /healthz HTTP/1.1" 200 2 "-" "kube-probe/1.31""#;
    const DATABASE: &str =
        "2026-07-13 10:55:38.120 UTC [123] ERROR:  relation \"duration\" does not exist";
    const RULES: &str = r#"
[pipelines]
enabled = true

[[pipelines.pipelines]]
name = "less"
steps = [
    { type = "filter", expr = "http.status_code != 200", drop_on_false = true },
    { type = "set", field = "by_rule", value = "yes" },
]

[[pipelines.routes]]
name = "web"
filter = "http.status_code > 0"
pipeline = "less"
output = "web"
"#;
    for (direct_path, rules) in [(true, ""), (false, ""), (true, RULES), (false, RULES)] {
        let (sink_addr, sink, sink_task) = spawn_mock_sink().await;
        let settings = |rules: &str| {
            format!(
                r#"
[ingress]
grpc_addr = "127.0.0.1:0"
http_addr = "127.0.0.1:0"
admin_addr = "127.0.0.1:0"

[hot_export]
endpoint = "http://{sink_addr}"
protocol = "http"
flush_interval = "50ms"

[logs]
direct_path = {direct_path}

[pii]
enabled = true

[log_types]
enabled = true
{rules}"#
            )
        };
        let cfg = HallowConfig::from_toml_str(&settings(rules)).unwrap();
        let srv = server::start(cfg).await.unwrap();
        let client = Client::builder(TokioExecutor::new()).build_http();
        for (service, body) in [
            ("shop", ACCESS),
            ("shop", HEALTH),
            ("postgres", DATABASE),
            ("shop", "nothing that is known"),
        ] {
            let wire =
                encode_synthetic_logs_batch(service.as_bytes(), 9, b"INFO", &[body.as_bytes()]);
            let status = post_otlp_logs(&client, srv.http_addr, wire).await;
            assert_eq!(status, StatusCode::OK);
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
        // The counts stay when only other settings change.
        let other_rules = if rules.is_empty() { RULES } else { "" };
        let reload = Request::post(format!("http://{}/-/reload", srv.admin_addr))
            .body(Full::new(Bytes::from(settings(other_rules))))
            .unwrap();
        let reloaded = client.request(reload).await.unwrap();
        assert_eq!(reloaded.status(), StatusCode::OK);
        let get = async |path: &str| {
            let req = Request::get(format!("http://{}{path}", srv.admin_addr));
            let resp = client.request(req.body(Full::default()).unwrap()).await;
            let body = resp.unwrap().into_body().collect().await.unwrap();
            String::from_utf8(body.to_bytes().to_vec()).unwrap()
        };
        let metrics = get("/metrics").await;
        let seen: serde_json::Value =
            serde_json::from_str(&get("/api/v1/log-types").await).unwrap();
        srv.shutdown().await;
        sink_task.abort();

        let case = format!("direct {direct_path}, rules {}", !rules.is_empty());
        let logs = sink.decoded_logs();
        let has = |text: &str| logs.iter().find(|(_, body, _)| body.contains(text));
        assert_eq!(logs.len(), if rules.is_empty() { 4 } else { 3 }, "{case}");
        assert_eq!(has("/healthz").is_some(), rules.is_empty(), "{case}");

        let (_, body, fields) = has("/pay").unwrap();
        assert!(body.starts_with("10.0.0.1 - - ["), "{case}: {body}");
        for (name, value) in [
            ("hallow.log_type", "web-access"),
            ("http.method", "GET"),
            ("http.status_code", "404"),
            ("http.url_details.path", "/pay"),
            ("network.client.ip", "10.0.0.1"),
            ("status", "warn"),
        ] {
            assert_eq!(fields.get(name).unwrap(), value, "{case}: {fields:?}");
        }
        assert_eq!(
            fields.contains_key("by_rule"),
            !rules.is_empty(),
            "{case}: {fields:?}"
        );
        let all = format!("{logs:?}");
        for hidden in ["bob", "4111111111111111"] {
            assert!(!all.contains(hidden), "{case}: {all}");
        }

        let (_, _, fields) = has("duration").unwrap();
        assert_eq!(fields["hallow.log_type"], "postgresql", "{case}");
        assert_eq!(fields["postgres.pid"], "123", "{case}: {fields:?}");
        assert_eq!(fields["status"], "error", "{case}: {fields:?}");
        let (_, _, fields) = has("nothing").unwrap();
        assert!(!fields.contains_key("hallow.log_type"), "{case}");

        for line in [
            "hallow_log_types_logs_total{type=\"web-access\"} 2\n",
            "hallow_log_types_logs_total{type=\"postgresql\"} 1\n",
            "hallow_log_types_unknown_total 1\n",
        ] {
            assert!(metrics.contains(line), "{case}: no {line}");
        }
        let types = serde_json::json!([
            { "name": "web-access", "logs": 2, "machines": 1 },
            { "name": "postgresql", "logs": 1, "machines": 1 },
        ]);
        assert_eq!(seen["types"], types, "{case}");
        assert_eq!(
            (&seen["unknown"], &seen["machines_on"]),
            (&1.into(), &1.into())
        );
    }
}

fn log_with(body: &str, fields: &[(&str, &str)]) -> Vec<u8> {
    let text = |text: &str| AnyValue {
        value: Some(Value::StringValue(text.to_owned())),
    };
    let attributes = fields.iter().map(|(key, value)| KeyValue {
        key: (*key).to_owned(),
        value: Some(text(value)),
        ..Default::default()
    });
    let log = LogRecord {
        time_unix_nano: 1_700_000_000_000_000_000,
        severity_number: 9,
        body: Some(text(body)),
        attributes: attributes.collect(),
        ..Default::default()
    };
    let scope_logs = vec![ScopeLogs {
        log_records: vec![log],
        ..Default::default()
    }];
    let logs = ExportLogsServiceRequest {
        resource_logs: vec![ResourceLogs {
            scope_logs,
            ..Default::default()
        }],
    };
    logs.encode_to_vec()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn all_cores_share_what_steps_remember_and_nothing_of_it_is_lost() {
    let (to, sink, sink_task) = spawn_mock_sink().await;
    let settings = format!(
        r#"
[ingress]
grpc_addr = "127.0.0.1:0"
http_addr = "127.0.0.1:0"
admin_addr = "127.0.0.1:0"
engine_shards = 4
[arena]
max_trace_mem = "16MiB"
[hot_export]
endpoint = "http://{to}"
protocol = "http"
flush_interval = "50ms"
[pipelines]
enabled = true
routes = [{{ name = "all", filter = "true", pipeline = "remembers" }}]
[[pipelines.pipelines]]
name = "remembers"
steps = [
  {{ type = "suppress", key_field = "once", window_ms = 600000 }},
  {{ type = "window_aggregate", name = "took", window_ms = 3600000, value_field = "ms" }},
  {{ type = "correlate", key_field = "sid", window_ms = 400, end_field = "state", end_value = "done" }},
]
"#
    );
    let cfg = HallowConfig::from_toml_str(&settings).unwrap();
    let machine = server::start(cfg).await.unwrap();
    let client = Client::builder(TokioExecutor::new()).build_http();
    let send = async |body: &str, fields: &[(&str, &str)]| {
        let status = post_otlp_logs(&client, machine.http_addr, log_with(body, fields)).await;
        assert_eq!(status, StatusCode::OK);
    };
    let count = |what: &dyn Fn(&str, &BTreeMap<String, String>) -> bool| {
        let logs = sink.decoded_logs();
        logs.iter()
            .filter(|(_, body, fields)| what(body, fields))
            .count()
    };
    let until = async |wanted: usize, what: &dyn Fn(&str, &BTreeMap<String, String>) -> bool| {
        for _ in 0..200 {
            if count(what) >= wanted {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert_eq!(count(what), wanted, "{:?}", sink.decoded_logs());
    };

    for _ in 0..40 {
        send("again", &[("once", "a")]).await;
    }
    // A session without a last log ends by itself, and is a log of its own then.
    for _ in 0..12 {
        send("step", &[("sid", "s-1"), ("once", "")]).await;
    }
    until(12, &|body, _| body == "step").await;
    until(1, &|_, fields| {
        fields
            .get("correlation.key")
            .is_some_and(|key| key == "s-1")
            && fields["correlation.event_count"] == "12"
            && fields["correlation.completed"] == "false"
    })
    .await;
    // One with a last log has it there.
    for _ in 0..5 {
        send("part", &[("sid", "s-2")]).await;
    }
    until(5, &|body, _| body == "part").await;
    send("end", &[("sid", "s-2"), ("state", "done")]).await;
    until(1, &|body, fields| {
        body == "end"
            && fields["correlation.event_count"] == "6"
            && fields["correlation.completed"] == "true"
    })
    .await;
    assert_eq!(count(&|body, _| body == "again"), 1);

    // What is still open at a stop is sent.
    for ms in ["5", "7", "9"] {
        send("open", &[("sid", "s-3"), ("ms", ms)]).await;
    }
    until(3, &|body, _| body == "open").await;
    machine.shutdown().await;
    until(1, &|_, fields| {
        fields
            .get("correlation.key")
            .is_some_and(|key| key == "s-3")
    })
    .await;
    let requests = sink.metric_batches.lock().unwrap().clone();
    let scopes = requests
        .iter()
        .flat_map(|request| &request.resource_metrics);
    let metrics = scopes
        .flat_map(|of| &of.scope_metrics)
        .flat_map(|of| &of.metrics);
    let sums = metrics.filter(|metric| metric.name == "took_sum");
    let points = sums.flat_map(|metric| match &metric.data {
        Some(metric::Data::Gauge(gauge)) => gauge.data_points.clone(),
        _ => Vec::new(),
    });
    let values = points.filter_map(|point| point.value).collect::<Vec<_>>();
    assert_eq!(values, [number_data_point::Value::AsDouble(21.0)]);
    sink_task.abort();
}
