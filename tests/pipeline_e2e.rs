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
use opentelemetry_proto::tonic::common::v1::{AnyValue, KeyValue};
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
enabled = false
batch_max_records = 16
fold_window = "100ms"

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

[logs]
enabled = true
max_templates = 1024
fold_window = "150ms"

[pii]
enabled = true
default_action = "mask"
"#
    );
    let cfg = HallowConfig::from_toml_str(&toml_cfg).unwrap();
    let srv = server::start(cfg).await.unwrap();
    let client = Client::builder(TokioExecutor::new()).build_http();

    // Blast 32 concurrent single-service batches containing an SSN -> triggers spillover across 4 shards
    // AND redacts SSN before Drain folding!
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
    let folded = srv
        .metrics
        .logs_folded_suppressed
        .load(std::sync::atomic::Ordering::Relaxed);
    srv.shutdown().await;
    sink_task.abort();

    assert_eq!(ingested, 320);
    assert!(
        folded >= 300,
        "expected >= 300 folded storm logs, got {folded}"
    );
    let logs = sink.decoded_logs();
    assert!(!logs.is_empty());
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
