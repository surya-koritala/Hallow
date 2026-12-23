//! Chaos Matrix:
//!   (a) Sustained downstream 503 outage -> retries + recovery + 100% error recall & RED accuracy.
//!   (b) Slow downstream exceeding export timeout -> ingress never stalls + circuit breaker sheds.
//!   (c) Mixed valid + corrupted protobuf garbage over HTTP & gRPC -> 100% recall + 100% RED counts.
//!   (d) Live 5x outage burst at >2x fixed arena size (16MiB) -> 100% error/slow recall + healthy eviction.
//!   (e) Mid-flight SIGTERM on live `hallow` binary -> graceful drain of buffered traces & RED metrics.

#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use bytes::Bytes;
use hallow::bench::{
    BenchParams, GroundTruthSink, build_deterministic_batches, build_report, run_load,
};
use hallow::config::{
    ArenaConfig, ByteSize, ExportProtocol, HallowConfig, HotExportConfig, HumanDuration,
    IngressConfig, RedMetricsConfig, SamplingConfig,
};
use hallow::framer::encode_grpc_frame;
use hallow::server;
use http::header::CONTENT_TYPE;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::client::legacy::{Client, connect::HttpConnector};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::tonic::metrics::v1::{metric::Data, number_data_point::Value as NumVal};
use prost::Message;
use std::collections::HashSet;
use std::convert::Infallible;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;

#[derive(Default)]
struct ChaosSinkState {
    trace_ids: Mutex<HashSet<[u8; 16]>>,
    trace_spans: AtomicU64,
    red_calls: AtomicU64,
    red_errors: AtomicU64,
    metric_batches: AtomicU64,
    fail_503_remaining: AtomicUsize,
    artificial_delay_ms: AtomicU64,
}

async fn start_chaos_http_sink(state: Arc<ChaosSinkState>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let st = Arc::clone(&st);
                    async move {
                        let path = req.uri().path().to_owned();
                        let body = req.into_body().collect().await.unwrap().to_bytes();

                        let delay_ms = st.artificial_delay_ms.load(Ordering::Relaxed);
                        if delay_ms > 0 {
                            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                        }

                        if st
                            .fail_503_remaining
                            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
                                if v > 0 { Some(v - 1) } else { None }
                            })
                            .is_ok()
                        {
                            let mut r = Response::new(Full::new(Bytes::from_static(b"outage")));
                            *r.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
                            return Ok::<_, Infallible>(r);
                        }

                        if path == "/v1/traces" {
                            let decoded = ExportTraceServiceRequest::decode(body.as_ref()).unwrap();
                            let mut ids = st.trace_ids.lock().unwrap();
                            for rs in decoded.resource_spans {
                                for ss in rs.scope_spans {
                                    for span in ss.spans {
                                        let tid: [u8; 16] = span.trace_id.try_into().unwrap();
                                        ids.insert(tid);
                                        st.trace_spans.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                            }
                        } else if path == "/v1/metrics" {
                            let decoded =
                                ExportMetricsServiceRequest::decode(body.as_ref()).unwrap();
                            st.metric_batches.fetch_add(1, Ordering::Relaxed);
                            for rm in decoded.resource_metrics {
                                for sm in rm.scope_metrics {
                                    for metric in sm.metrics {
                                        if let Some(Data::Sum(sum)) = metric.data {
                                            for dp in sum.data_points {
                                                let v = match dp.value {
                                                    Some(NumVal::AsInt(i)) => {
                                                        u64::try_from(i).unwrap_or(0)
                                                    }
                                                    _ => 0,
                                                };
                                                if metric.name == "hallow_span_calls_total" {
                                                    st.red_calls.fetch_add(v, Ordering::Relaxed);
                                                } else if metric.name == "hallow_span_errors_total"
                                                {
                                                    st.red_errors.fetch_add(v, Ordering::Relaxed);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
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
    addr
}

fn chaos_config(sink_addr: SocketAddr) -> HallowConfig {
    HallowConfig {
        ingress: IngressConfig {
            grpc_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            http_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            admin_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            ..Default::default()
        },
        arena: ArenaConfig {
            max_trace_mem: ByteSize::bytes(16 * 1024 * 1024),
            decision_wait: HumanDuration::from_duration(Duration::from_millis(120)),
            late_span_window: HumanDuration::from_duration(Duration::from_millis(200)),
            ..Default::default()
        },
        sampling: SamplingConfig {
            keep_errors: true,
            keep_http_5xx: true,
            latency_threshold: HumanDuration::from_duration(Duration::from_secs(2)),
            probabilistic_rate: 0.0,
            ..Default::default()
        },
        red_metrics: RedMetricsConfig {
            enabled: true,
            flush_interval: HumanDuration::from_secs_for_test(1),
            max_series: 10_000,
        },
        hot_export: HotExportConfig {
            endpoint: format!("http://{sink_addr}"),
            protocol: ExportProtocol::Http,
            batch_max_spans: 256,
            flush_interval: HumanDuration::from_duration(Duration::from_millis(100)),
            timeout: HumanDuration::from_duration(Duration::from_secs(2)),
            queue_capacity: 512,
            max_retries: 5,
            ..Default::default()
        },
        ..Default::default()
    }
}

trait DurationTestExt {
    fn from_secs_for_test(s: u64) -> Self;
}
impl DurationTestExt for HumanDuration {
    fn from_secs_for_test(s: u64) -> Self {
        Self::from_duration(Duration::from_secs(s))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chaos_a_sustained_503_outage_recovers_with_100pct_error_recall_and_red() {
    let sink_state = Arc::new(ChaosSinkState::default());
    // Fail the first 3 export requests with HTTP 503, then recover.
    sink_state.fail_503_remaining.store(3, Ordering::SeqCst);
    let sink_addr = start_chaos_http_sink(Arc::clone(&sink_state)).await;

    let running = server::start(chaos_config(sink_addr)).await.unwrap();
    let params = BenchParams {
        target_url: format!("http://{}", running.http_addr),
        protocol: ExportProtocol::Http,
        total_traces: 300,
        spans_per_trace: 2,
        spans_per_batch: 64,
        concurrency: 2,
        error_rate: 0.05,
        slow_rate: 0.02,
        seed: 101,
        span_padding_bytes: 32,
    };
    let generated = run_load(&params).await;
    assert_eq!(generated.failed_requests, 0);

    tokio::time::sleep(Duration::from_millis(350)).await;
    let exp_metrics = Arc::clone(&running.exporter_metrics);
    running.shutdown().await;

    assert!(exp_metrics.retries.load(Ordering::Relaxed) >= 3);
    let received = sink_state.trace_ids.lock().unwrap();
    for tid in &generated.error_trace_ids {
        assert!(
            received.contains(tid),
            "missing error trace after 503 recovery"
        );
    }
    for tid in &generated.slow_trace_ids {
        assert!(
            received.contains(tid),
            "missing slow trace after 503 recovery"
        );
    }
    // 100.0% pre-sampling RED metric count accuracy decoded via official opentelemetry-proto!
    assert_eq!(
        sink_state.red_calls.load(Ordering::Relaxed),
        generated.total_spans_sent
    );
    assert_eq!(
        sink_state.red_errors.load(Ordering::Relaxed),
        generated.error_trace_ids.len() as u64
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chaos_b_slow_downstream_never_stalls_ingress_and_circuit_breaks() {
    let sink_state = Arc::new(ChaosSinkState::default());
    // Downstream stalls 450ms per request while exporter timeout is 60ms!
    sink_state.artificial_delay_ms.store(450, Ordering::Relaxed);
    let sink_addr = start_chaos_http_sink(Arc::clone(&sink_state)).await;

    let mut cfg = chaos_config(sink_addr);
    cfg.hot_export.batch_max_spans = 4;
    cfg.hot_export.queue_capacity = 2;
    cfg.hot_export.timeout = HumanDuration::from_duration(Duration::from_millis(60));
    cfg.hot_export.max_retries = 0;

    let running = server::start(cfg).await.unwrap();

    // Send 40 batches of 100% error spans; ingress must return 200 OK rapidly without stalling.
    let params = BenchParams {
        target_url: format!("http://{}", running.http_addr),
        protocol: ExportProtocol::Http,
        total_traces: 200,
        spans_per_trace: 1,
        spans_per_batch: 5,
        concurrency: 2,
        error_rate: 1.0,
        slow_rate: 0.0,
        seed: 202,
        span_padding_bytes: 16,
    };

    let t0 = Instant::now();
    let generated = run_load(&params).await;
    let ingress_elapsed = t0.elapsed();

    assert_eq!(generated.failed_requests, 0);
    // 40 batches at 450ms each would take 18,000ms if coupled; decoupled ingress completes fast!
    assert!(
        ingress_elapsed < Duration::from_millis(1500),
        "ingress stalled on slow downstream: {ingress_elapsed:?}"
    );

    tokio::time::sleep(Duration::from_millis(250)).await;
    let exp_metrics = Arc::clone(&running.exporter_metrics);
    running.shutdown().await;

    assert!(
        exp_metrics.dropped_queue_full.load(Ordering::Relaxed) >= 1,
        "expected non-blocking circuit breaker queue-full drops"
    );
    assert!(
        exp_metrics.failed_batches.load(Ordering::Relaxed) >= 1,
        "expected timed-out batches to be accounted as failed"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chaos_c_mixed_valid_and_corrupted_protobuf_preserves_100pct_recall_and_red() {
    let sink_state = Arc::new(ChaosSinkState::default());
    let sink_addr = start_chaos_http_sink(Arc::clone(&sink_state)).await;
    let running = server::start(chaos_config(sink_addr)).await.unwrap();

    let params = BenchParams {
        total_traces: 500,
        spans_per_trace: 4,
        spans_per_batch: 100,
        error_rate: 0.05,
        slow_rate: 0.03,
        seed: 303,
        span_padding_bytes: 32,
        ..Default::default()
    };
    let prepared = build_deterministic_batches(&params);
    assert!(!prepared.error_ids.is_empty());
    assert!(!prepared.slow_ids.is_empty());

    let http_client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let h2_client: Client<HttpConnector, Full<Bytes>> = Client::builder(TokioExecutor::new())
        .http2_only(true)
        .build(HttpConnector::new());

    let http_uri = format!("http://{}/v1/traces", running.http_addr);
    let grpc_uri = format!(
        "http://{}/opentelemetry.proto.collector.trace.v1.TraceService/Export",
        running.grpc_addr
    );

    let corrupt_payloads: [&[u8]; 4] = [
        &[
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        ],
        &[0x0A, 0x80, 0x80, 0x01, 0xAA], // truncated LEN slice
        &[0x0E, 0x01, 0x02],             // illegal wire type 6
        &[0x00, 0x01, 0x02],             // illegal field number 0
    ];

    let mut corrupt_sent = 0u64;
    for (idx, (wire, _cnt)) in prepared.batches.iter().enumerate() {
        // Interleave garbage on BOTH HTTP and gRPC!
        let bad = Bytes::copy_from_slice(corrupt_payloads[idx % corrupt_payloads.len()]);
        if idx % 2 == 0 {
            let r = http_client
                .request(
                    Request::builder()
                        .method(Method::POST)
                        .uri(&http_uri)
                        .header(CONTENT_TYPE, "application/x-protobuf")
                        .body(Full::new(bad))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            corrupt_sent += 1;

            let r = http_client
                .request(
                    Request::builder()
                        .method(Method::POST)
                        .uri(&http_uri)
                        .header(CONTENT_TYPE, "application/x-protobuf")
                        .body(Full::new(wire.clone()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::OK);
        } else {
            let r = h2_client
                .request(
                    Request::builder()
                        .method(Method::POST)
                        .uri(&grpc_uri)
                        .header(CONTENT_TYPE, "application/grpc")
                        .header("te", "trailers")
                        .body(Full::new(encode_grpc_frame(&bad)))
                        .unwrap(),
                )
                .await
                .unwrap();
            let _ = r.into_body().collect().await.unwrap();
            corrupt_sent += 1;

            let r = h2_client
                .request(
                    Request::builder()
                        .method(Method::POST)
                        .uri(&grpc_uri)
                        .header(CONTENT_TYPE, "application/grpc")
                        .header("te", "trailers")
                        .body(Full::new(encode_grpc_frame(wire)))
                        .unwrap(),
                )
                .await
                .unwrap();
            let _ = r.into_body().collect().await.unwrap();
        }
    }

    tokio::time::sleep(Duration::from_millis(300)).await;
    let runtime_metrics = Arc::clone(&running.metrics);
    running.shutdown().await;

    assert_eq!(
        runtime_metrics.wire_scan_errors.load(Ordering::Relaxed),
        corrupt_sent
    );

    let received = sink_state.trace_ids.lock().unwrap();
    for tid in &prepared.error_ids {
        assert!(
            received.contains(tid),
            "error trace lost during corrupt traffic"
        );
    }
    for tid in &prepared.slow_ids {
        assert!(
            received.contains(tid),
            "slow trace lost during corrupt traffic"
        );
    }
    let expected_kept = prepared.error_ids.len() + prepared.slow_ids.len();
    assert_eq!(received.len(), expected_kept);

    // 100.0% exact RED counts across all 2,000 valid spans despite ~92% trace reduction!
    assert_eq!(sink_state.red_calls.load(Ordering::Relaxed), 2_000);
    assert_eq!(
        sink_state.red_errors.load(Ordering::Relaxed),
        prepared.error_ids.len() as u64
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chaos_d_5x_outage_burst_at_2x_arena_size_over_live_tcp() {
    let sink = GroundTruthSink::start(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let mut cfg = chaos_config(sink.addr);
    cfg.arena.max_trace_mem = ByteSize::bytes(16 * 1024 * 1024);
    cfg.arena.decision_wait = HumanDuration::from_duration(Duration::from_millis(400));
    cfg.hot_export.batch_max_spans = 512;
    cfg.hot_export.queue_capacity = 2048;

    let running = server::start(cfg).await.unwrap();

    // 35,000 traces * 4 spans = 140,000 spans * ~270B = ~37.8 MiB (>2.3x the 16MiB arena!)
    let params = BenchParams {
        target_url: format!("http://{}", running.http_addr),
        protocol: ExportProtocol::Http,
        total_traces: 35_000,
        spans_per_trace: 4,
        spans_per_batch: 256,
        concurrency: 4,
        error_rate: 0.02,
        slow_rate: 0.01,
        seed: 404,
        span_padding_bytes: 160,
    };
    let generated = run_load(&params).await;
    assert_eq!(generated.failed_requests, 0);

    tokio::time::sleep(Duration::from_millis(550)).await;
    let rm = Arc::clone(&running.metrics);
    running.shutdown().await;

    let snap = sink.snapshot();
    sink.shutdown().await;

    let report = build_report(&params, generated, &snap);
    assert!(
        rm.traces_early_evicted_healthy.load(Ordering::Relaxed) > 0,
        "arena must physically saturate and early-evict healthy traces at >2x capacity"
    );
    assert!((report.error_recall_pct - 100.0).abs() < f64::EPSILON);
    assert!((report.slow_recall_pct - 100.0).abs() < f64::EPSILON);
    assert!(report.hot_span_reduction_pct >= 94.0);
    assert_eq!(rm.red_spans_recorded.load(Ordering::Relaxed), 140_000);
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn chaos_e_sigterm_midflight_gracefully_drains_buffered_traces_and_red() {
    let sink = GroundTruthSink::start(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();

    let cfg_path =
        std::env::temp_dir().join(format!("hallow-chaos-sigterm-{}.toml", std::process::id()));
    let toml = format!(
        r#"[ingress]
grpc_addr = "127.0.0.1:0"
http_addr = "127.0.0.1:0"
admin_addr = "127.0.0.1:0"

[arena]
max_trace_mem = "16MiB"
decision_wait = "30s"
late_span_window = "5s"

[sampling]
keep_errors = true
keep_http_5xx = true
probabilistic_rate = 0.0

[red_metrics]
enabled = true
flush_interval = "30s"

[hot_export]
endpoint = "http://{}"
protocol = "http"
batch_max_spans = 512
flush_interval = "30s"
"#,
        sink.addr
    );
    std::fs::write(&cfg_path, toml).unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_hallow"))
        .args(["run", "-c", cfg_path.to_str().unwrap()])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut ready_line = String::new();
    reader.read_line(&mut ready_line).unwrap();
    // Parse http=<addr> from: "hallow 0.1.0-dev listening (grpc=..., http=127.0.0.1:XXXXX, admin=...)"
    let http_addr = ready_line
        .split("http=")
        .nth(1)
        .unwrap()
        .split(',')
        .next()
        .unwrap()
        .trim()
        .to_owned();

    let params = BenchParams {
        target_url: format!("http://{http_addr}"),
        protocol: ExportProtocol::Http,
        total_traces: 200,
        spans_per_trace: 2,
        spans_per_batch: 100,
        concurrency: 2,
        error_rate: 0.10,
        slow_rate: 0.0,
        seed: 505,
        span_padding_bytes: 32,
    };
    let generated = run_load(&params).await;
    assert_eq!(generated.failed_requests, 0);
    assert!(!generated.error_trace_ids.is_empty());

    // Give engine worker a brief moment to ingest all queued batches into the 30s arena.
    tokio::time::sleep(Duration::from_millis(100)).await;
    // Before SIGTERM, 30s RED flush has NOT fired yet!
    assert_eq!(sink.snapshot().received_metric_batches, 0);

    // Send real Unix SIGTERM mid-flight while traces are still buffered in the 30s window.
    let pid = child.id().to_string();
    assert!(
        Command::new("kill")
            .args(["-TERM", &pid])
            .status()
            .unwrap()
            .success()
    );
    let status = child.wait().unwrap();
    let _ = std::fs::remove_file(&cfg_path);
    assert!(
        status.success(),
        "expected clean exit 0 on SIGTERM, got {status:?}"
    );

    let snap = sink.snapshot();
    sink.shutdown().await;

    // Every buffered error trace + RED metrics batch MUST have drained cleanly on SIGTERM!
    for tid in &generated.error_trace_ids {
        assert!(
            snap.received_trace_ids.contains(tid),
            "buffered error trace lost during mid-flight SIGTERM drain!"
        );
    }
    assert!(
        snap.received_metric_batches >= 1,
        "RED metrics batch was not drained during SIGTERM!"
    );
}
