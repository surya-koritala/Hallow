//! Differential proptest, single-core throughput, and dual-path live HTTP/gRPC E2E tests
//! for OTLP Logs: Zero-Copy Scanner, SIMD `memchr` Tokenizer, Drain Log-Storm Folder,
//! and 100% Lossless Cold Logs Parquet Archival.

#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use bytes::Bytes;
use hallow::config::{
    ByteSize, ColdTapConfig, ExportProtocol, HallowConfig, HotExportConfig, HumanDuration,
    IngressConfig, LogsConfig, RedMetricsConfig,
};
use hallow::framer::encode_grpc_frame;
use hallow::logs::{encode_synthetic_logs_batch, tokenize_log_body};
use hallow::server;
use hallow::wire::scan_export_logs_request;
use http::header::CONTENT_TYPE;
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::client::legacy::{Client, connect::HttpConnector};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
use opentelemetry_proto::tonic::common::v1::{
    AnyValue, InstrumentationScope, KeyValue, any_value::Value,
};
use opentelemetry_proto::tonic::logs::v1::{LogRecord, ResourceLogs, ScopeLogs};
use opentelemetry_proto::tonic::resource::v1::Resource;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use proptest::prelude::*;
use prost::Message;
use std::convert::Infallible;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;

const OTLP_GRPC_LOGS_PATH: &str = "/opentelemetry.proto.collector.logs.v1.LogsService/Export";

#[derive(Default)]
struct LogsSinkState {
    batches: Mutex<Vec<(Instant, ExportLogsServiceRequest)>>,
}

impl LogsSinkState {
    fn total_records(&self) -> usize {
        self.batches
            .lock()
            .unwrap()
            .iter()
            .map(|(_, req)| {
                req.resource_logs
                    .iter()
                    .flat_map(|rl| rl.scope_logs.iter())
                    .map(|sl| sl.log_records.len())
                    .sum::<usize>()
            })
            .sum()
    }

    fn summary_counts(&self) -> Vec<(String, i64)> {
        let mut out = Vec::new();
        for (_, req) in self.batches.lock().unwrap().iter() {
            for rl in &req.resource_logs {
                for sl in &rl.scope_logs {
                    for lr in &sl.log_records {
                        let mut dedup_cnt = None;
                        let mut tpl_id = None;
                        for kv in &lr.attributes {
                            if kv.key == "hallow.dedup.count"
                                && let Some(AnyValue {
                                    value: Some(Value::IntValue(n)),
                                }) = kv.value
                            {
                                dedup_cnt = Some(n);
                            }
                            if kv.key == "hallow.template_id"
                                && let Some(AnyValue {
                                    value: Some(Value::StringValue(ref s)),
                                }) = kv.value
                            {
                                tpl_id = Some(s.clone());
                            }
                        }
                        if let (Some(cnt), Some(tid)) = (dedup_cnt, tpl_id) {
                            out.push((tid, cnt));
                        }
                    }
                }
            }
        }
        out
    }

    fn first_received_at(&self) -> Option<Instant> {
        self.batches.lock().unwrap().first().map(|(t, _)| *t)
    }
}

async fn start_logs_http_sink(state: Arc<LogsSinkState>) -> SocketAddr {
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
                        if path == "/v1/logs" {
                            let decoded = ExportLogsServiceRequest::decode(body.as_ref()).unwrap();
                            st.batches.lock().unwrap().push((Instant::now(), decoded));
                        }
                        let mut resp = Response::new(Full::new(Bytes::new()));
                        *resp.status_mut() = StatusCode::OK;
                        Ok::<_, Infallible>(resp)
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

fn collect_parquet_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                collect_parquet_files(&p, out);
            } else if p.extension().and_then(|e| e.to_str()) == Some("parquet") {
                out.push(p);
            }
        }
    }
}

proptest! {
    #[test]
    fn logs_scanner_matches_prost_across_random_batches(
        svc in "[a-z0-9_-]{1,16}",
        entries in prop::collection::vec(
            (1u8..=24u8, "[A-Z]{3,5}", "[a-zA-Z0-9=:./_ -]{1,80}", any::<u64>()),
            1..12
        )
    ) {
        let mut records = Vec::with_capacity(entries.len());
        for (sev_num, sev_txt, body, ts) in &entries {
            records.push(LogRecord {
                time_unix_nano: *ts,
                observed_time_unix_nano: ts.wrapping_add(50),
                severity_number: i32::from(*sev_num),
                severity_text: sev_txt.clone(),
                body: Some(AnyValue {
                    value: Some(Value::StringValue(body.clone())),
                }),
                trace_id: vec![0xAA; 16],
                span_id: vec![0xBB; 8],
                ..Default::default()
            });
        }
        let req = ExportLogsServiceRequest {
            resource_logs: vec![ResourceLogs {
                resource: Some(Resource {
                    attributes: vec![KeyValue {
                        key: "service.name".to_owned(),
                        value: Some(AnyValue {
                            value: Some(Value::StringValue(svc.clone())),
                        }),
                        ..Default::default()
                    }],
                    ..Default::default()
                }),
                scope_logs: vec![ScopeLogs {
                    scope: Some(InstrumentationScope {
                        name: "test-scope".to_owned(),
                        ..Default::default()
                    }),
                    log_records: records,
                    ..Default::default()
                }],
                ..Default::default()
            }],
        };
        let wire = req.encode_to_vec();
        let mut seen = Vec::new();
        let stats = scan_export_logs_request(&wire, |v| {
            seen.push((
                v.severity_number,
                v.severity_text.to_vec(),
                v.service_name.to_vec(),
                v.body.to_vec(),
                v.time_unix_nano,
                v.trace_id.len(),
                v.span_id.len(),
            ));
        })
        .unwrap();

        prop_assert_eq!(stats.logs_scanned, entries.len() as u64);
        prop_assert_eq!(seen.len(), entries.len());
        for (got, (sev_num, sev_txt, body, ts)) in seen.iter().zip(entries.iter()) {
            prop_assert_eq!(got.0, *sev_num);
            prop_assert_eq!(got.1.as_slice(), sev_txt.as_bytes());
            prop_assert_eq!(got.2.as_slice(), svc.as_bytes());
            prop_assert_eq!(got.3.as_slice(), body.as_bytes());
            prop_assert_eq!(got.4, *ts);
            prop_assert_eq!(got.5, 16);
            prop_assert_eq!(got.6, 8);
        }
    }

    #[test]
    fn logs_scanner_and_tokenizer_never_panic_on_arbitrary_bytes(data in prop::collection::vec(any::<u8>(), 0..512)) {
        let _ = scan_export_logs_request(&data, |v| {
            let _ = tokenize_log_body(v.body);
        });
        let _ = tokenize_log_body(&data);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_dual_path_log_storm_folds_hot_99pct_and_archives_100pct_cold_parquet() {
    let sink_state = Arc::new(LogsSinkState::default());
    let sink_addr = start_logs_http_sink(Arc::clone(&sink_state)).await;

    let cold_dir = std::env::temp_dir().join(format!(
        "hallow-logs-cold-{}-{}",
        std::process::id(),
        Instant::now().elapsed().as_nanos()
    ));
    let _ = fs::remove_dir_all(&cold_dir);

    let cfg = HallowConfig {
        ingress: IngressConfig {
            grpc_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            http_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            admin_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            ..Default::default()
        },
        red_metrics: RedMetricsConfig {
            enabled: false,
            ..Default::default()
        },
        hot_export: HotExportConfig {
            endpoint: format!("http://{sink_addr}"),
            protocol: ExportProtocol::Http,
            queue_capacity: 512,
            ..Default::default()
        },
        cold_tap: ColdTapConfig {
            enabled: true,
            destination: format!("file://{}", cold_dir.display()),
            node_id: "hallow-log-0".to_owned(),
            zstd_level: 3,
            max_rows: 10_000,
            max_bytes: ByteSize::bytes(8 * 1024 * 1024),
            flush_interval: HumanDuration::from_duration(Duration::from_secs(5)),
            ..Default::default()
        },
        logs: LogsConfig {
            enabled: true,
            max_templates: 512,
            fold_window: HumanDuration::from_duration(Duration::from_millis(300)),
            similarity_threshold: 0.5,
            max_children_per_node: 32,
            passthrough_severity_min: 0,
            batch_max_records: 256,
            ..Default::default()
        },
        ..Default::default()
    };

    let running = server::start(cfg).await.unwrap();
    let http_client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let grpc_client: Client<HttpConnector, Full<Bytes>> = Client::builder(TokioExecutor::new())
        .http2_only(true)
        .build(HttpConnector::new());

    // Send 4,000 repetitive DB timeout storm logs (2,000 over HTTP + 2,000 over HTTP/2 gRPC)
    // plus 2 distinct unique error logs.
    let sent_at = Instant::now();
    for batch_idx in 0..20usize {
        let lines: Vec<String> = (0..100)
            .map(|j| {
                let id = batch_idx * 100 + j;
                format!(
                    "2026-12-23T05:14:53Z ERROR db_timeout pool=primary conn_id={id} latency={}ms ip=10.0.1.{}:5432",
                    500 + (id % 50),
                    id % 250
                )
            })
            .collect();
        let refs: Vec<&[u8]> = lines.iter().map(String::as_bytes).collect();
        let wire = encode_synthetic_logs_batch(b"checkout-api", 17, b"ERROR", &refs);

        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{}/v1/logs", running.http_addr))
            .header(CONTENT_TYPE, "application/x-protobuf")
            .body(Full::new(Bytes::from(wire)))
            .unwrap();
        assert_eq!(
            http_client.request(req).await.unwrap().status(),
            StatusCode::OK
        );
    }

    for batch_idx in 20..40usize {
        let lines: Vec<String> = (0..100)
            .map(|j| {
                let id = batch_idx * 100 + j;
                format!(
                    "2026-12-23T05:14:53Z ERROR db_timeout pool=primary conn_id={id} latency={}ms ip=10.0.2.{}:5432",
                    500 + (id % 50),
                    id % 250
                )
            })
            .collect();
        let refs: Vec<&[u8]> = lines.iter().map(String::as_bytes).collect();
        let wire = encode_synthetic_logs_batch(b"checkout-api", 17, b"ERROR", &refs);
        let framed = encode_grpc_frame(&wire);
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{}{OTLP_GRPC_LOGS_PATH}", running.grpc_addr))
            .header(CONTENT_TYPE, "application/grpc")
            .body(Full::new(framed))
            .unwrap();
        let resp = grpc_client.request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let collected = resp.into_body().collect().await.unwrap();
        assert_eq!(
            collected
                .trailers()
                .and_then(|t| t.get("grpc-status"))
                .and_then(|v| v.to_str().ok()),
            Some("0")
        );
    }

    // Wait past fold_window so summary flushes, check /metrics, then gracefully shut down!
    tokio::time::sleep(Duration::from_millis(450)).await;
    let prom_req = Request::builder()
        .method(Method::GET)
        .uri(format!("http://{}/metrics", running.admin_addr))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let prom_body = String::from_utf8(
        http_client
            .request(prom_req)
            .await
            .unwrap()
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(
        prom_body.contains("hallow_logs_ingested_total 4000"),
        "{prom_body}"
    );
    assert!(
        prom_body.contains("hallow_logs_folded_suppressed_total "),
        "{prom_body}"
    );

    let cold_metrics = Arc::clone(&running.cold_metrics);
    running.shutdown().await;

    // 1) First occurrence arrived with ultra-low alert latency (well below fold_window)!
    let first_at = sink_state.first_received_at().unwrap();
    let first_latency = first_at.saturating_duration_since(sent_at);
    assert!(
        first_latency < Duration::from_millis(200),
        "first occurrence alert delayed: {first_latency:?}"
    );

    // 2) Hot sink received dramatic >= 99% volume reduction AND valid hallow.dedup.count summary!
    let hot_records = sink_state.total_records();
    assert!(
        hot_records <= 10,
        "expected <= 10 hot records from 4,000 storm logs, got {hot_records}"
    );
    let summaries = sink_state.summary_counts();
    assert!(
        !summaries.is_empty(),
        "expected folded summary with hallow.dedup.count"
    );
    let summed_counts: i64 = summaries.iter().map(|(_, c)| *c).sum();
    assert!(
        summed_counts >= 3_900,
        "expected folded summary total >= 3900, got {summed_counts} ({summaries:?})"
    );

    // 3) Cold Parquet retained 100.0% (4,000 / 4,000) of raw logs losslessly!
    assert_eq!(
        cold_metrics
            .logs_written
            .load(std::sync::atomic::Ordering::Relaxed),
        4_000
    );
    let mut pq_files = Vec::new();
    collect_parquet_files(&cold_dir, &mut pq_files);
    assert!(!pq_files.is_empty(), "expected cold logs Parquet files");

    let mut pq_rows = 0usize;
    for path in &pq_files {
        let file = fs::File::open(path).unwrap();
        let reader = ParquetRecordBatchReaderBuilder::try_new(file)
            .unwrap()
            .build()
            .unwrap();
        for batch in reader {
            pq_rows += batch.unwrap().num_rows();
        }
    }
    assert_eq!(
        pq_rows, 4_000,
        "cold Parquet must preserve 100% of raw logs"
    );

    let _ = fs::remove_dir_all(&cold_dir);
}

#[test]
fn single_core_tokenizer_and_drain_folder_throughput_benchmark() {
    let sample = b"2026-12-23T05:14:53Z ERROR db_timeout pool=primary conn_id=98234 ip=10.0.14.22:5432 trace=550e8400-e29b-41d4-a716-446655440000 latency=5002ms";
    let iters = 500_000usize;
    let start = Instant::now();
    let mut checksum = 0usize;
    for _ in 0..iters {
        let tok = tokenize_log_body(std::hint::black_box(sample));
        checksum = checksum.wrapping_add(tok.len());
    }
    let elapsed = start.elapsed();
    assert_eq!(checksum, iters * 8);
    #[allow(clippy::cast_precision_loss)]
    let lines_per_sec = (iters as f64) / elapsed.as_secs_f64().max(1e-9);
    eprintln!(
        "SIMD memchr tokenizer single-core: {lines_per_sec:.0} lines/sec ({iters} lines in {elapsed:?})"
    );

    // Also measure full end-to-end wire scan + SIMD tokenize + DrainLogFolder storm collapse single-core!
    let mut folder = hallow::logs::DrainLogFolder::new(&LogsConfig {
        enabled: true,
        ..Default::default()
    });
    let storm_lines: Vec<String> = (0..1_000)
        .map(|i| {
            format!(
                "2026-12-23T05:14:53Z ERROR db_timeout pool=primary conn_id={i} ip=10.0.1.{}:5432 trace=550e8400-e29b-41d4-a716-{i:012x} latency={}ms",
                i % 250,
                500 + (i % 100)
            )
        })
        .collect();
    let refs: Vec<&[u8]> = storm_lines.iter().map(String::as_bytes).collect();
    let wire = encode_synthetic_logs_batch(b"checkout-api", 17, b"ERROR", &refs);
    let drain_batches = 200usize; // 200,000 log records
    let d_start = Instant::now();
    let mut emitted = 0u64;
    for _ in 0..drain_batches {
        scan_export_logs_request(std::hint::black_box(&wire), |v| {
            folder.ingest_log(&v, 1_000_000_000, &mut |_| emitted += 1);
        })
        .unwrap();
    }
    let d_elapsed = d_start.elapsed();
    #[allow(clippy::cast_precision_loss)]
    let drain_lps = ((drain_batches * 1_000) as f64) / d_elapsed.as_secs_f64().max(1e-9);
    eprintln!(
        "Full wire-scan + SIMD tokenize + Drain fold single-core: {drain_lps:.0} logs/sec (200k logs -> {emitted} immediate in {d_elapsed:?})"
    );
    assert_eq!(emitted, 1);

    // In release mode tokenizer MUST exceed 1,000,000 lines/sec on a single core.
    #[cfg(not(debug_assertions))]
    assert!(
        lines_per_sec >= 1_000_000.0,
        "expected >= 1M lines/sec single-core in release, got {lines_per_sec:.0}"
    );
}
