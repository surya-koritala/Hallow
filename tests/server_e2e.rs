//! End-to-end live TCP integration and chaos tests for Hallow's OTLP gRPC (`:4317`),
//! OTLP HTTP (`:4318`), Hot OTLP Exporter, Wire Re-Framer, and Admin (`/healthz`,
//! `/readyz`, `/metrics`) servers.

#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use hallow::config::{
    ArenaConfig, ByteSize, ExportProtocol, HallowConfig, HotExportConfig, HumanDuration,
    IngressConfig, RedMetricsConfig, SamplingConfig,
};
use hallow::framer::encode_grpc_frame;
use hallow::server;
use http::header::{CONTENT_ENCODING, CONTENT_TYPE, HeaderValue};
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::client::legacy::{Client, connect::HttpConnector};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::tonic::common::v1::{
    AnyValue, InstrumentationScope, KeyValue, any_value::Value,
};
use opentelemetry_proto::tonic::resource::v1::Resource;
use opentelemetry_proto::tonic::trace::v1::{ResourceSpans, ScopeSpans, Span, Status};
use prost::Message;
use std::collections::HashSet;
use std::convert::Infallible;
use std::io::Write;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::net::TcpListener;

#[derive(Default)]
struct MockSinkState {
    trace_ids: Mutex<HashSet<[u8; 16]>>,
    trace_spans: AtomicUsize,
    metric_batches: AtomicUsize,
    fail_first_n: AtomicUsize,
    permanent_400: AtomicUsize,
    seen_custom_header: AtomicUsize,
}

struct MockGrpcOk {
    sent_data: bool,
    sent_trailers: bool,
}
impl Body for MockGrpcOk {
    type Data = Bytes;
    type Error = Infallible;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if !self.sent_data {
            self.sent_data = true;
            return Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(&[0, 0, 0, 0, 0])))));
        }
        if !self.sent_trailers {
            self.sent_trailers = true;
            let mut t = HeaderMap::new();
            t.insert("grpc-status", HeaderValue::from_static("0"));
            return Poll::Ready(Some(Ok(Frame::trailers(t))));
        }
        Poll::Ready(None)
    }
}

async fn start_mock_http_sink(state: Arc<MockSinkState>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let st = Arc::clone(&st);
                    async move {
                        if req.headers().get("x-api-key").and_then(|v| v.to_str().ok())
                            == Some("secret-token")
                        {
                            st.seen_custom_header.fetch_add(1, Ordering::Relaxed);
                        }
                        if st.permanent_400.load(Ordering::Relaxed) > 0 {
                            let mut r = Response::new(Full::new(Bytes::new()));
                            *r.status_mut() = StatusCode::BAD_REQUEST;
                            return Ok::<_, Infallible>(r);
                        }
                        if st.fail_first_n.load(Ordering::Relaxed) > 0 {
                            st.fail_first_n.fetch_sub(1, Ordering::Relaxed);
                            let mut r = Response::new(Full::new(Bytes::new()));
                            *r.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
                            return Ok::<_, Infallible>(r);
                        }
                        let path = req.uri().path().to_owned();
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        if path.ends_with("/v1/traces") {
                            let decoded = ExportTraceServiceRequest::decode(body.as_ref()).unwrap();
                            let mut set = st.trace_ids.lock().unwrap();
                            for rs in decoded.resource_spans {
                                for ss in rs.scope_spans {
                                    for sp in ss.spans {
                                        let mut tid = [0u8; 16];
                                        tid.copy_from_slice(&sp.trace_id);
                                        set.insert(tid);
                                        st.trace_spans.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                            }
                        } else if path.ends_with("/v1/metrics") {
                            let decoded =
                                ExportMetricsServiceRequest::decode(body.as_ref()).unwrap();
                            assert!(!decoded.resource_metrics.is_empty());
                            st.metric_batches.fetch_add(1, Ordering::Relaxed);
                        }
                        Ok(Response::new(Full::new(Bytes::new())))
                    }
                });
                let _ = AutoServerBuilder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    addr
}

async fn start_mock_grpc_sink(state: Arc<MockSinkState>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let st = Arc::clone(&st);
                    async move {
                        let path = req.uri().path().to_owned();
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        assert!(body.len() >= 5 && body[0] == 0);
                        let payload = &body[5..];
                        if path.contains("TraceService") {
                            let decoded = ExportTraceServiceRequest::decode(payload).unwrap();
                            let mut set = st.trace_ids.lock().unwrap();
                            for rs in decoded.resource_spans {
                                for ss in rs.scope_spans {
                                    for sp in ss.spans {
                                        let mut tid = [0u8; 16];
                                        tid.copy_from_slice(&sp.trace_id);
                                        set.insert(tid);
                                        st.trace_spans.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                            }
                        } else if path.contains("MetricsService") {
                            let decoded = ExportMetricsServiceRequest::decode(payload).unwrap();
                            assert!(!decoded.resource_metrics.is_empty());
                            st.metric_batches.fetch_add(1, Ordering::Relaxed);
                        }
                        let mut resp = Response::new(MockGrpcOk {
                            sent_data: false,
                            sent_trailers: false,
                        });
                        resp.headers_mut()
                            .insert(CONTENT_TYPE, HeaderValue::from_static("application/grpc"));
                        Ok::<_, Infallible>(resp)
                    }
                });
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    addr
}

fn encode_test_batch(start_id: u64, count: u64, err_every: u64) -> (Vec<u8>, HashSet<[u8; 16]>) {
    let mut expected_errors = HashSet::new();
    let mut spans = Vec::new();
    for offset in 0..count {
        let id = start_id + offset;
        let mut tid = [0u8; 16];
        tid[..8].copy_from_slice(&id.to_le_bytes());
        let is_err = err_every > 0 && id.is_multiple_of(err_every);
        if is_err {
            expected_errors.insert(tid);
        }
        spans.push(Span {
            trace_id: tid.to_vec(),
            span_id: id.to_le_bytes().to_vec(),
            trace_state: String::new(),
            parent_span_id: vec![],
            flags: 1,
            name: "GET /checkout".to_owned(),
            kind: 2,
            start_time_unix_nano: 1_000_000_000,
            end_time_unix_nano: 1_015_000_000,
            attributes: vec![KeyValue {
                key: "http.response.status_code".to_owned(),
                value: Some(AnyValue {
                    value: Some(Value::IntValue(if is_err { 500 } else { 200 })),
                }),
                ..Default::default()
            }],
            dropped_attributes_count: 0,
            events: vec![],
            dropped_events_count: 0,
            links: vec![],
            dropped_links_count: 0,
            status: Some(Status {
                message: String::new(),
                code: if is_err { 2 } else { 1 },
            }),
        });
    }
    let req = ExportTraceServiceRequest {
        resource_spans: vec![ResourceSpans {
            resource: Some(Resource {
                attributes: vec![KeyValue {
                    key: "service.name".to_owned(),
                    value: Some(AnyValue {
                        value: Some(Value::StringValue("checkout".to_owned())),
                    }),
                    ..Default::default()
                }],
                dropped_attributes_count: 0,
                entity_refs: vec![],
            }),
            scope_spans: vec![ScopeSpans {
                scope: Some(InstrumentationScope {
                    name: "hallow-e2e".to_owned(),
                    version: "1.0".to_owned(),
                    attributes: vec![],
                    dropped_attributes_count: 0,
                }),
                spans,
                schema_url: String::new(),
            }],
            schema_url: String::new(),
        }],
    };
    (req.encode_to_vec(), expected_errors)
}

fn test_config(sink_addr: SocketAddr, protocol: ExportProtocol) -> HallowConfig {
    let mut hot = HotExportConfig {
        endpoint: format!("http://{sink_addr}"),
        protocol,
        batch_max_spans: 64,
        flush_interval: HumanDuration::from_duration(Duration::from_millis(50)),
        timeout: HumanDuration::from_duration(Duration::from_secs(2)),
        queue_capacity: 128,
        max_retries: 4,
        ..Default::default()
    };
    hot.headers
        .insert("x-api-key".to_owned(), "secret-token".to_owned());

    HallowConfig {
        ingress: IngressConfig {
            grpc_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            http_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            admin_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            max_request_bytes: ByteSize::bytes(64 * 1024),
            max_decompressed_bytes: ByteSize::bytes(128 * 1024),
            ingest_queue_capacity: 128,
            ..Default::default()
        },
        arena: ArenaConfig {
            max_trace_mem: ByteSize::bytes(16 * 1024 * 1024),
            decision_wait: HumanDuration::from_duration(Duration::from_millis(120)),
            late_span_window: HumanDuration::from_duration(Duration::from_secs(2)),
            ..Default::default()
        },
        sampling: SamplingConfig {
            probabilistic_rate: 0.0,
            ..Default::default()
        },
        red_metrics: RedMetricsConfig {
            enabled: true,
            flush_interval: HumanDuration::from_duration(Duration::from_secs(1)),
            max_series: 1024,
        },
        hot_export: hot,
        ..Default::default()
    }
}

#[allow(clippy::too_many_lines)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_otlp_e2e_gzip_zstd_retries_admin_and_security_guards() {
    let sink_state = Arc::new(MockSinkState::default());
    // Force first 2 hot export attempts to return 503 -> proves retry + backoff recovery!
    sink_state.fail_first_n.store(2, Ordering::Relaxed);
    let sink_addr = start_mock_http_sink(Arc::clone(&sink_state)).await;

    let running = server::start(test_config(sink_addr, ExportProtocol::Http))
        .await
        .unwrap();
    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build(HttpConnector::new());

    // 1. Check /healthz, /readyz, /metrics, 404, and 405
    let r = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{}/healthz", running.admin_addr))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    let r = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{}/readyz", running.admin_addr))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    let r = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{}/healthz", running.admin_addr))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::METHOD_NOT_ALLOWED);

    let r = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{}/nope", running.admin_addr))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);

    // 2. Test HTTP security guards (404, 415, 413 oversized, 413 decompression bomb, 400 bad enc)
    let r = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{}/v1/unknown", running.http_addr))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);

    let r = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{}/v1/traces", running.http_addr))
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(b"{}")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    let r = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{}/v1/traces", running.http_addr))
                .header(CONTENT_TYPE, "text/plain")
                .body(Full::new(Bytes::from_static(b"{}")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let oversized = vec![0u8; 70 * 1024];
    let r = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{}/v1/traces", running.http_addr))
                .header(CONTENT_TYPE, "application/x-protobuf")
                .body(Full::new(Bytes::from(oversized)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // Gzip bomb: 200KiB of zeroes compresses to <500 bytes -> must return 413!
    let mut gz_bomb = GzEncoder::new(Vec::new(), Compression::best());
    gz_bomb.write_all(&vec![0u8; 200 * 1024]).unwrap();
    let bomb_bytes = gz_bomb.finish().unwrap();
    let r = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{}/v1/traces", running.http_addr))
                .header(CONTENT_TYPE, "application/x-protobuf")
                .header(CONTENT_ENCODING, "gzip")
                .body(Full::new(Bytes::from(bomb_bytes)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let r = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{}/v1/traces", running.http_addr))
                .header(CONTENT_TYPE, "application/x-protobuf")
                .header(CONTENT_ENCODING, "br")
                .body(Full::new(Bytes::from_static(b"abc")))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);

    // 3. Send malformed protobuf garbage (accepted on wire, safely counted in wire_scan_errors)
    let r = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{}/v1/traces", running.http_addr))
                .header(CONTENT_TYPE, "application/x-protobuf")
                .body(Full::new(Bytes::from_static(&[0xFF, 0xFF, 0xFF, 0xFF])))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    // 4. Send 3 valid OTLP batches: plain, gzip, and zstd (300 spans total, 30 errors)
    let (b1, mut expected_err) = encode_test_batch(1, 100, 10);
    let (b2, e2) = encode_test_batch(101, 100, 10);
    let (b3, e3) = encode_test_batch(201, 100, 10);
    expected_err.extend(e2);
    expected_err.extend(e3);

    // Plain
    let r = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{}/v1/traces", running.http_addr))
                .header(CONTENT_TYPE, "application/x-protobuf")
                .body(Full::new(Bytes::from(b1)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    // Gzip
    let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
    gz.write_all(&b2).unwrap();
    let r = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{}/v1/traces", running.http_addr))
                .header(CONTENT_TYPE, "application/x-protobuf")
                .header(CONTENT_ENCODING, "gzip")
                .body(Full::new(Bytes::from(gz.finish().unwrap())))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    // Zstd
    let zstd_b3 = zstd::stream::encode_all(b3.as_slice(), 1).unwrap();
    let r = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{}/v1/traces", running.http_addr))
                .header(CONTENT_TYPE, "application/x-protobuf")
                .header(CONTENT_ENCODING, "zstd")
                .body(Full::new(Bytes::from(zstd_b3)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    // Wait for decision_wait + retry recovery, then verify Prometheus /metrics!
    tokio::time::sleep(Duration::from_millis(450)).await;
    let metrics_resp = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{}/metrics", running.admin_addr))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(metrics_resp.status(), StatusCode::OK);
    let metrics_text = String::from_utf8(
        metrics_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(metrics_text.contains("hallow_spans_ingested_total 300"));
    assert!(metrics_text.contains("hallow_wire_scan_errors_total 1"));

    // Graceful shutdown drains RED metrics and any remaining spans cleanly.
    let exp_metrics = Arc::clone(&running.exporter_metrics);
    running.shutdown().await;

    // Verify 100.0% of 30 error traces survived, 270 healthy dropped, retries recovered, RED flushed!
    assert_eq!(
        sink_state.trace_ids.lock().unwrap().len(),
        expected_err.len()
    );
    for tid in &expected_err {
        assert!(sink_state.trace_ids.lock().unwrap().contains(tid));
    }
    assert!(sink_state.metric_batches.load(Ordering::Relaxed) >= 1);
    assert!(sink_state.seen_custom_header.load(Ordering::Relaxed) >= 1);
    assert!(exp_metrics.retries.load(Ordering::Relaxed) >= 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_otlp_http2_e2e_and_error_trailers() {
    let sink_state = Arc::new(MockSinkState::default());
    let sink_addr = start_mock_grpc_sink(Arc::clone(&sink_state)).await;

    let running = server::start(test_config(sink_addr, ExportProtocol::Grpc))
        .await
        .unwrap();

    let h2_client: Client<HttpConnector, Full<Bytes>> = Client::builder(TokioExecutor::new())
        .http2_only(true)
        .build(HttpConnector::new());

    let grpc_uri = format!(
        "http://{}/opentelemetry.proto.collector.trace.v1.TraceService/Export",
        running.grpc_addr
    );

    // 1. Unknown gRPC method -> grpc-status: 12
    let r = h2_client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{}/unknown.Service/Call", running.grpc_addr))
                .header(CONTENT_TYPE, "application/grpc")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    let collected = r.into_body().collect().await.unwrap();
    assert_eq!(
        collected.trailers().unwrap().get("grpc-status").unwrap(),
        "12"
    );

    // 2. Truncated gRPC frame -> grpc-status: 3
    let r = h2_client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(&grpc_uri)
                .header(CONTENT_TYPE, "application/grpc")
                .body(Full::new(Bytes::from_static(&[0, 1])))
                .unwrap(),
        )
        .await
        .unwrap();
    let collected = r.into_body().collect().await.unwrap();
    assert_eq!(
        collected.trailers().unwrap().get("grpc-status").unwrap(),
        "3"
    );

    // 3. Invalid compression flag (2) -> grpc-status: 3
    let r = h2_client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(&grpc_uri)
                .header(CONTENT_TYPE, "application/grpc")
                .body(Full::new(Bytes::from_static(&[2, 0, 0, 0, 1, 0xAA])))
                .unwrap(),
        )
        .await
        .unwrap();
    let collected = r.into_body().collect().await.unwrap();
    assert_eq!(
        collected.trailers().unwrap().get("grpc-status").unwrap(),
        "3"
    );

    // 4. Valid uncompressed gRPC batch + valid gzip-compressed gRPC batch
    let (b1, mut expected_err) = encode_test_batch(1, 50, 5);
    let (b2, e2) = encode_test_batch(51, 50, 5);
    expected_err.extend(e2);

    let r = h2_client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(&grpc_uri)
                .header(CONTENT_TYPE, "application/grpc")
                .body(Full::new(encode_grpc_frame(&b1)))
                .unwrap(),
        )
        .await
        .unwrap();
    let collected = r.into_body().collect().await.unwrap();
    assert_eq!(
        collected.trailers().unwrap().get("grpc-status").unwrap(),
        "0"
    );

    let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
    gz.write_all(&b2).unwrap();
    let gz_body = gz.finish().unwrap();
    let mut framed_gz = Vec::with_capacity(5 + gz_body.len());
    framed_gz.push(1u8); // compressed flag = 1
    framed_gz.extend_from_slice(&u32::try_from(gz_body.len()).unwrap().to_be_bytes());
    framed_gz.extend_from_slice(&gz_body);

    let r = h2_client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(&grpc_uri)
                .header(CONTENT_TYPE, "application/grpc")
                .header("grpc-encoding", "gzip")
                .body(Full::new(Bytes::from(framed_gz)))
                .unwrap(),
        )
        .await
        .unwrap();
    let collected = r.into_body().collect().await.unwrap();
    assert_eq!(
        collected.trailers().unwrap().get("grpc-status").unwrap(),
        "0"
    );

    tokio::time::sleep(Duration::from_millis(250)).await;
    running.shutdown().await;

    assert_eq!(
        sink_state.trace_ids.lock().unwrap().len(),
        expected_err.len()
    );
    assert!(sink_state.metric_batches.load(Ordering::Relaxed) >= 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exporter_permanent_400_exhausted_retries_and_grpc_security_guards() {
    let sink_400 = Arc::new(MockSinkState::default());
    sink_400.permanent_400.store(1, Ordering::Relaxed);
    let addr_400 = start_mock_http_sink(Arc::clone(&sink_400)).await;

    let mut cfg = test_config(addr_400, ExportProtocol::Http);
    cfg.hot_export.batch_max_spans = 5;
    cfg.hot_export.max_retries = 2;
    let running = server::start(cfg).await.unwrap();

    // /readyz -> 503 when not ready
    running.metrics.ready.store(false, Ordering::Release);
    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let r = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{}/readyz", running.admin_addr))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
    running.metrics.ready.store(true, Ordering::Release);

    // Send 20 error spans so batch_max_spans=5 flushes multiple batches to the 400 sink.
    let (batch, _) = encode_test_batch(1, 20, 1);
    let r = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{}/v1/traces", running.http_addr))
                .header(CONTENT_TYPE, "application/x-protobuf")
                .body(Full::new(Bytes::from(batch)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    // gRPC security guards: oversized, bad frame length, gzip decompression bomb, unsupported encoding
    let h2_client: Client<HttpConnector, Full<Bytes>> = Client::builder(TokioExecutor::new())
        .http2_only(true)
        .build(HttpConnector::new());
    let grpc_uri = format!(
        "http://{}/opentelemetry.proto.collector.trace.v1.TraceService/Export",
        running.grpc_addr
    );

    let r = h2_client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(&grpc_uri)
                .header(CONTENT_TYPE, "application/grpc")
                .body(Full::new(Bytes::from(vec![0u8; 70 * 1024])))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        r.into_body()
            .collect()
            .await
            .unwrap()
            .trailers()
            .unwrap()
            .get("grpc-status")
            .unwrap(),
        "8"
    );

    let r = h2_client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(&grpc_uri)
                .header(CONTENT_TYPE, "application/grpc")
                .body(Full::new(Bytes::from_static(&[0, 0, 0, 0, 99, 1, 2])))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        r.into_body()
            .collect()
            .await
            .unwrap()
            .trailers()
            .unwrap()
            .get("grpc-status")
            .unwrap(),
        "3"
    );

    let mut gz_bomb = GzEncoder::new(Vec::new(), Compression::best());
    gz_bomb.write_all(&vec![0u8; 200 * 1024]).unwrap();
    let bomb = gz_bomb.finish().unwrap();
    let mut framed = Vec::with_capacity(5 + bomb.len());
    framed.push(1u8);
    framed.extend_from_slice(&u32::try_from(bomb.len()).unwrap().to_be_bytes());
    framed.extend_from_slice(&bomb);
    let r = h2_client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(&grpc_uri)
                .header(CONTENT_TYPE, "application/grpc")
                .header("grpc-encoding", "gzip")
                .body(Full::new(Bytes::from(framed)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        r.into_body()
            .collect()
            .await
            .unwrap()
            .trailers()
            .unwrap()
            .get("grpc-status")
            .unwrap(),
        "8"
    );

    let r = h2_client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(&grpc_uri)
                .header(CONTENT_TYPE, "application/grpc")
                .header("grpc-encoding", "br")
                .body(Full::new(Bytes::from_static(&[1, 0, 0, 0, 2, 1, 2])))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        r.into_body()
            .collect()
            .await
            .unwrap()
            .trailers()
            .unwrap()
            .get("grpc-status")
            .unwrap(),
        "3"
    );

    tokio::time::sleep(Duration::from_millis(250)).await;
    let exp_metrics = Arc::clone(&running.exporter_metrics);
    running.shutdown().await;
    assert!(exp_metrics.failed_batches.load(Ordering::Relaxed) >= 1);
    assert_eq!(exp_metrics.retries.load(Ordering::Relaxed), 0);

    // Exhausted retries + queue-full drop on unreachable port (circuit breaker).
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);
    let dead_cfg = HotExportConfig {
        endpoint: format!("http://{dead_addr}"),
        protocol: ExportProtocol::Http,
        timeout: HumanDuration::from_duration(Duration::from_millis(100)),
        queue_capacity: 1,
        max_retries: 1,
        ..Default::default()
    };
    let (handle, task) = hallow::exporter::try_spawn_hot_exporter(&dead_cfg).unwrap();
    let mut dropped = 0u32;
    for _ in 0..8 {
        if !handle.try_enqueue(hallow::exporter::ExportJob {
            kind: hallow::exporter::ExportKind::Traces,
            payload: Bytes::from_static(b"x"),
            item_count: 1,
        }) {
            dropped += 1;
        }
    }
    assert!(dropped >= 1);
    assert!(handle.metrics().dropped_queue_full.load(Ordering::Relaxed) >= 1);
    let m = Arc::clone(handle.metrics());
    drop(handle);
    task.await.unwrap();
    assert!(m.retries.load(Ordering::Relaxed) >= 1);
    assert!(m.failed_batches.load(Ordering::Relaxed) >= 1);
}
