#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bytes::Bytes;
use hallow::config::HallowConfig;
use hallow::server;
use http::header::CONTENT_TYPE;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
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
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::watch;

struct GrpcOkBody {
    data: Option<Bytes>,
    trailers: Option<HeaderMap>,
}

impl GrpcOkBody {
    fn new() -> Self {
        let mut trailers = HeaderMap::new();
        trailers.insert("grpc-status", HeaderValue::from_static("0"));
        Self {
            data: Some(Bytes::from_static(&[0, 0, 0, 0, 0])),
            trailers: Some(trailers),
        }
    }
}

impl Body for GrpcOkBody {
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

struct BackendRecorder {
    addr: SocketAddr,
    requests: Arc<AtomicU64>,
    seen_paths: Arc<Mutex<Vec<String>>>,
    seen_auth_headers: Arc<Mutex<Vec<String>>>,
    shutdown_tx: watch::Sender<bool>,
}

impl BackendRecorder {
    async fn start(grpc_mode: bool, expected_header: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(AtomicU64::new(0));
        let seen_paths = Arc::new(Mutex::new(Vec::new()));
        let seen_auth_headers = Arc::new(Mutex::new(Vec::new()));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let r = Arc::clone(&requests);
        let p = Arc::clone(&seen_paths);
        let a = Arc::clone(&seen_auth_headers);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { continue };
                        let r = Arc::clone(&r);
                        let p = Arc::clone(&p);
                        let a = Arc::clone(&a);
                        tokio::spawn(async move {
                            if grpc_mode {
                                let svc = service_fn(move |req: Request<Incoming>| {
                                    let r = Arc::clone(&r);
                                    let p = Arc::clone(&p);
                                    let a = Arc::clone(&a);
                                    async move {
                                        p.lock().unwrap().push(req.uri().path().to_owned());
                                        if let Some(v) = req.headers().get(expected_header).and_then(|h| h.to_str().ok()) {
                                            a.lock().unwrap().push(v.to_owned());
                                        }
                                        let _ = req.into_body().collect().await;
                                        r.fetch_add(1, Ordering::Relaxed);
                                        let mut resp = Response::new(GrpcOkBody::new());
                                        resp.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("application/grpc"));
                                        Ok::<_, Infallible>(resp)
                                    }
                                });
                                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                                    .serve_connection(TokioIo::new(stream), svc)
                                    .await;
                            } else {
                                let svc = service_fn(move |req: Request<Incoming>| {
                                    let r = Arc::clone(&r);
                                    let p = Arc::clone(&p);
                                    let a = Arc::clone(&a);
                                    async move {
                                        p.lock().unwrap().push(req.uri().path().to_owned());
                                        if let Some(v) = req.headers().get(expected_header).and_then(|h| h.to_str().ok()) {
                                            a.lock().unwrap().push(v.to_owned());
                                        }
                                        let _ = req.into_body().collect().await;
                                        r.fetch_add(1, Ordering::Relaxed);
                                        Ok::<_, Infallible>(Response::new(Full::new(Bytes::new())))
                                    }
                                });
                                let _ = AutoServerBuilder::new(TokioExecutor::new())
                                    .serve_connection(TokioIo::new(stream), svc)
                                    .await;
                            }
                        });
                    }
                }
            }
        });

        Self {
            addr,
            requests,
            seen_paths,
            seen_auth_headers,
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

fn error_trace_batch(id: u64) -> Bytes {
    let mut tid = [0u8; 16];
    tid[8..16].copy_from_slice(&id.to_be_bytes());
    let req = ExportTraceServiceRequest {
        resource_spans: vec![ResourceSpans {
            resource: Some(Resource {
                attributes: vec![kv("service.name", "checkout")],
                ..Default::default()
            }),
            scope_spans: vec![ScopeSpans {
                spans: vec![Span {
                    trace_id: tid.to_vec(),
                    span_id: id.to_be_bytes().to_vec(),
                    name: "POST /pay".to_owned(),
                    start_time_unix_nano: 1_000_000_000,
                    end_time_unix_nano: 1_020_000_000,
                    status: Some(Status {
                        code: 2,
                        ..Default::default()
                    }),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        }],
    };
    Bytes::from(req.encode_to_vec())
}

fn metric_batch() -> Bytes {
    let req = ExportMetricsServiceRequest {
        resource_metrics: vec![ResourceMetrics {
            resource: Some(Resource {
                attributes: vec![kv("service.name", "checkout")],
                ..Default::default()
            }),
            scope_metrics: vec![ScopeMetrics {
                metrics: vec![Metric {
                    name: "checkout_total".to_owned(),
                    data: Some(metric::Data::Gauge(Gauge {
                        data_points: vec![NumberDataPoint {
                            attributes: vec![kv("env", "prod")],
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
    Bytes::from(req.encode_to_vec())
}

fn log_batch() -> Bytes {
    let req = ExportLogsServiceRequest {
        resource_logs: vec![ResourceLogs {
            resource: Some(Resource {
                attributes: vec![kv("service.name", "checkout")],
                ..Default::default()
            }),
            scope_logs: vec![ScopeLogs {
                log_records: vec![LogRecord {
                    severity_number: 17,
                    body: Some(AnyValue {
                        value: Some(any_value::Value::StringValue(
                            "payment gateway failed".to_owned(),
                        )),
                    }),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        }],
    };
    Bytes::from(req.encode_to_vec())
}

#[tokio::test]
async fn per_signal_routing_splits_traces_metrics_logs_with_distinct_protocols_and_auth() {
    let tempo = BackendRecorder::start(true, "x-tempo-key").await;
    let mimir = BackendRecorder::start(false, "x-mimir-org").await;
    let loki = BackendRecorder::start(false, "x-loki-token").await;

    let toml = format!(
        r#"[ingress]
grpc_addr = "127.0.0.1:0"
http_addr = "127.0.0.1:0"
admin_addr = "127.0.0.1:0"

[arena]
max_trace_mem = "16MiB"
decision_wait = "150ms"

[red_metrics]
enabled = false

[hot_export]
endpoint = "http://127.0.0.1:1"
protocol = "http"
batch_max_spans = 16
flush_interval = "50ms"
timeout = "1s"
max_retries = 1

[hot_export.traces]
endpoint = "http://{}"
protocol = "grpc"
headers = {{ "x-tempo-key" = "tempo-secret" }}

[hot_export.metrics]
endpoint = "http://{}"
protocol = "http"
headers = {{ "x-mimir-org" = "tenant-prod" }}

[hot_export.logs]
endpoint = "http://{}"
protocol = "http"
headers = {{ "x-loki-token" = "loki-secret" }}
"#,
        tempo.addr, mimir.addr, loki.addr
    );

    let cfg = HallowConfig::from_toml_str(&toml).unwrap();
    let srv = server::start(cfg).await.unwrap();
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();

    for (path, body) in [
        ("/v1/traces", error_trace_batch(1)),
        ("/v1/metrics", metric_batch()),
        ("/v1/logs", log_batch()),
    ] {
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{}{path}", srv.http_addr))
            .header(CONTENT_TYPE, "application/x-protobuf")
            .body(Full::new(body))
            .unwrap();
        let resp = client.request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if tempo.requests.load(Ordering::Relaxed) >= 1
            && mimir.requests.load(Ordering::Relaxed) >= 1
            && loki.requests.load(Ordering::Relaxed) >= 1
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    assert_eq!(tempo.requests.load(Ordering::Relaxed), 1);
    assert_eq!(mimir.requests.load(Ordering::Relaxed), 1);
    assert_eq!(loki.requests.load(Ordering::Relaxed), 1);
    assert_eq!(
        tempo.seen_paths.lock().unwrap().as_slice(),
        &["/opentelemetry.proto.collector.trace.v1.TraceService/Export"]
    );
    assert_eq!(
        tempo.seen_auth_headers.lock().unwrap().as_slice(),
        &["tempo-secret"]
    );
    assert_eq!(
        mimir.seen_paths.lock().unwrap().as_slice(),
        &["/v1/metrics"]
    );
    assert_eq!(
        mimir.seen_auth_headers.lock().unwrap().as_slice(),
        &["tenant-prod"]
    );
    assert_eq!(loki.seen_paths.lock().unwrap().as_slice(), &["/v1/logs"]);
    assert_eq!(
        loki.seen_auth_headers.lock().unwrap().as_slice(),
        &["loki-secret"]
    );

    srv.shutdown().await;
    tempo.stop();
    mimir.stop();
    loki.stop();
}

#[tokio::test]
async fn dead_logs_backend_never_stalls_or_drops_hot_error_traces() {
    let tempo = BackendRecorder::start(false, "x-tempo-key").await;
    // Closed ephemeral port simulating a completely dead Logs backend.
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_logs_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);

    let toml = format!(
        r#"[ingress]
grpc_addr = "127.0.0.1:0"
http_addr = "127.0.0.1:0"
admin_addr = "127.0.0.1:0"

[arena]
max_trace_mem = "16MiB"
decision_wait = "150ms"

[red_metrics]
enabled = false

[hot_export]
endpoint = "http://{}"
protocol = "http"
batch_max_spans = 16
flush_interval = "50ms"
timeout = "150ms"
queue_capacity = 16
max_retries = 2

[hot_export.logs]
endpoint = "http://{dead_logs_addr}"
protocol = "http"
timeout = "150ms"
max_retries = 3
"#,
        tempo.addr
    );

    let cfg = HallowConfig::from_toml_str(&toml).unwrap();
    let srv = server::start(cfg).await.unwrap();
    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();

    // Flood logs into the dead Logs backend, then immediately send 5 error traces.
    for _ in 0..8 {
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{}/v1/logs", srv.http_addr))
            .header(CONTENT_TYPE, "application/x-protobuf")
            .body(Full::new(log_batch()))
            .unwrap();
        let _ = client.request(req).await.unwrap();
    }

    for id in 10..15u64 {
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{}/v1/traces", srv.http_addr))
            .header(CONTENT_TYPE, "application/x-protobuf")
            .body(Full::new(error_trace_batch(id)))
            .unwrap();
        assert_eq!(client.request(req).await.unwrap().status(), StatusCode::OK);
    }

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if srv
            .exporter_metrics
            .trace_spans_sent
            .load(Ordering::Relaxed)
            >= 5
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    assert_eq!(
        srv.exporter_metrics
            .trace_spans_sent
            .load(Ordering::Relaxed),
        5,
        "isolated trace exporter must deliver 100% of error traces even while logs backend is dead"
    );

    srv.shutdown().await;
    tempo.stop();
}
