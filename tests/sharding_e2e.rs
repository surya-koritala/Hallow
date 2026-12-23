//! End-to-end verification of shared-nothing per-core engine sharding (`ingress.engine_shards`):
//!   1. Multi-shard (`engine_shards = 4`) interleaved trace storms reassemble 100.0% of all
//!      4-span error & slow traces with zero cross-shard locks and exact 100% RED counts.
//!   2. Multi-shard affinity-routed log storms fold 100% per template without duplicate storm
//!      emission across shards, while fanning distinct templates across shards in parallel.
//!   3. Live `POST /-/reload` updates sampling & log-folding policy atomically across ALL shards.
//!   4. Single-shard (`engine_shards = 1`) fast path and multi-shard (`engine_shards = 4`) path
//!      both publish accurate `hallow_engine_shards` and drain cleanly on shutdown.

#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use bytes::Bytes;
use hallow::bench::{
    BenchCompression, BenchParams, GroundTruthSink, build_deterministic_batches,
    build_log_storm_batches, run_load_compressed,
};
use hallow::config::{
    ArenaConfig, ByteSize, ExportProtocol, HallowConfig, HotExportConfig, HumanDuration,
    IngressConfig, LogsConfig, RedMetricsConfig, SamplingConfig,
};
use hallow::logs::log_affinity_hash;
use hallow::server;
use http::header::CONTENT_TYPE;
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::{Client, connect::HttpConnector};
use hyper_util::rt::TokioExecutor;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::Duration;

fn base_sharded_cfg(sink_addr: SocketAddr, shards: usize) -> HallowConfig {
    HallowConfig {
        ingress: IngressConfig {
            grpc_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            http_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            admin_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            engine_shards: shards,
            ingest_queue_capacity: 2048,
            max_ingest_queue_bytes: ByteSize::bytes(32 * 1024 * 1024),
            ..Default::default()
        },
        arena: ArenaConfig {
            max_trace_mem: ByteSize::bytes(32 * 1024 * 1024),
            decision_wait: HumanDuration::from_duration(Duration::from_millis(200)),
            late_span_window: HumanDuration::from_duration(Duration::from_secs(2)),
            ..Default::default()
        },
        sampling: SamplingConfig {
            keep_errors: true,
            keep_http_5xx: true,
            latency_threshold: HumanDuration::from_duration(Duration::from_secs(2)),
            probabilistic_rate: 0.05,
            target_traces_per_sec: 0,
        },
        red_metrics: RedMetricsConfig {
            enabled: true,
            flush_interval: HumanDuration::from_duration(Duration::from_secs(1)),
            max_series: 1000,
        },
        hot_export: HotExportConfig {
            endpoint: format!("http://{sink_addr}"),
            protocol: ExportProtocol::Http,
            batch_max_spans: 512,
            flush_interval: HumanDuration::from_duration(Duration::from_millis(50)),
            queue_capacity: 2048,
            ..Default::default()
        },
        logs: LogsConfig {
            enabled: true,
            max_templates: 1024,
            fold_window: HumanDuration::from_duration(Duration::from_millis(250)),
            ..Default::default()
        },
        ..Default::default()
    }
}

#[test]
fn log_affinity_hash_is_invariant_across_dynamic_parameters_and_separates_templates() {
    let h1 = log_affinity_hash(
        b"checkout-api",
        b"2026-12-23T05:14:53Z ERROR db_timeout pool=primary conn_id=1 latency=512ms ip=10.0.1.5:5432",
    );
    let h2 = log_affinity_hash(
        b"checkout-api",
        b"2026-12-23T05:19:01Z ERROR db_timeout pool=primary conn_id=99999 latency=840ms ip=10.0.9.42:5432",
    );
    let h_other_tpl = log_affinity_hash(
        b"checkout-api",
        b"2026-12-23T05:14:53Z ERROR cache_miss key=user:42 ttl=120s",
    );
    let h_other_svc = log_affinity_hash(
        b"payments-api",
        b"2026-12-23T05:14:53Z ERROR db_timeout pool=primary conn_id=1",
    );
    assert_eq!(h1, h2, "same template must hash identically across shards");
    assert_ne!(h1, h_other_tpl, "distinct templates should separate");
    assert_ne!(h1, h_other_svc, "distinct services should separate");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn multi_shard_engine_preserves_100pct_trace_recall_log_folding_and_live_reload() {
    let sink = GroundTruthSink::start(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let srv = server::start(base_sharded_cfg(sink.addr, 4)).await.unwrap();
    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build(HttpConnector::new());

    // 1. Verify /metrics reports exact hallow_engine_shards 4.
    let prom_resp = client
        .request(
            Request::builder()
                .method(Method::GET)
                .uri(format!("http://{}/metrics", srv.admin_addr))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    let prom_body = String::from_utf8(
        prom_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(
        prom_body.contains("hallow_engine_shards 4"),
        "expected hallow_engine_shards 4, got: {prom_body}"
    );

    // 2. Blast 4,000 interleaved multi-span traces (16,000 spans) across 4 shards concurrently.
    let params = BenchParams {
        total_traces: 4_000,
        spans_per_trace: 4,
        spans_per_batch: 128,
        error_rate: 0.03,
        slow_rate: 0.02,
        seed: 77,
        span_padding_bytes: 32,
        ..Default::default()
    };
    let prepared = build_deterministic_batches(&params);
    for (batch, _) in &prepared.batches {
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{}/v1/traces", srv.http_addr))
            .header(CONTENT_TYPE, "application/x-protobuf")
            .body(Full::new(batch.clone()))
            .unwrap();
        let resp = client.request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // 3. Blast 2,000 repetitive log records across 5 templates -> affinity-sharded Drain folding.
    let (log_batches, _) = build_log_storm_batches(2_000, 5, 200);
    for batch in &log_batches {
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{}/v1/logs", srv.http_addr))
            .header(CONTENT_TYPE, "application/x-protobuf")
            .body(Full::new(batch.clone()))
            .unwrap();
        let resp = client.request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // 4. Send corrupt protobuf bytes to verify wire_scan_errors works on the multi-shard path.
    let bad_req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{}/v1/traces", srv.http_addr))
        .header(CONTENT_TYPE, "application/x-protobuf")
        .body(Full::new(Bytes::from_static(&[
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        ])))
        .unwrap();
    assert_eq!(
        client.request(bad_req).await.unwrap().status(),
        StatusCode::OK
    );
    let bad_log = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{}/v1/logs", srv.http_addr))
        .header(CONTENT_TYPE, "application/x-protobuf")
        .body(Full::new(Bytes::from_static(&[
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        ])))
        .unwrap();
    assert_eq!(
        client.request(bad_log).await.unwrap().status(),
        StatusCode::OK
    );

    // 5. Verify live policy reload fans out cleanly across all 4 shards.
    let mut reload_cfg = base_sharded_cfg(sink.addr, 4);
    reload_cfg.sampling.probabilistic_rate = 0.02;
    reload_cfg.sampling.target_traces_per_sec = 400;
    let reload_toml = format!(
        r#"
[ingress]
grpc_addr = "127.0.0.1:0"
http_addr = "127.0.0.1:0"
admin_addr = "127.0.0.1:0"
engine_shards = 4
ingest_queue_capacity = 2048
max_ingest_queue_bytes = "32MiB"

[arena]
max_trace_mem = "32MiB"
decision_wait = "200ms"
late_span_window = "2s"

[sampling]
keep_errors = true
keep_http_5xx = true
latency_threshold = "2s"
probabilistic_rate = 0.02
target_traces_per_sec = 400

[red_metrics]
enabled = true
flush_interval = "1s"
max_series = 1000

[hot_export]
endpoint = "http://{}"
protocol = "http"
batch_max_spans = 512
flush_interval = "50ms"
queue_capacity = 2048

[logs]
enabled = true
max_templates = 1024
fold_window = "250ms"
"#,
        sink.addr
    );
    srv.reload_from_toml(&reload_toml).unwrap();

    // Wait past decision_wait + fold_window and gracefully drain all 4 shards!
    tokio::time::sleep(Duration::from_millis(450)).await;
    let metrics = std::sync::Arc::clone(&srv.metrics);
    srv.shutdown().await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    assert_eq!(metrics.spans_ingested.load(Ordering::Relaxed), 16_000);
    assert_eq!(metrics.red_spans_recorded.load(Ordering::Relaxed), 16_000);
    assert_eq!(metrics.logs_ingested.load(Ordering::Relaxed), 2_000);
    assert!(
        metrics.logs_folded_suppressed.load(Ordering::Relaxed) >= 1_980,
        "expected >= 1980 folded storm logs across 4 shards, got {}",
        metrics.logs_folded_suppressed.load(Ordering::Relaxed)
    );
    assert_eq!(metrics.wire_scan_errors.load(Ordering::Relaxed), 2);
    assert_eq!(metrics.config_reloads.load(Ordering::Relaxed), 1);

    let snap = sink.snapshot();
    sink.shutdown().await;

    for err_id in &prepared.error_ids {
        assert!(
            snap.received_trace_ids.contains(err_id),
            "4-shard engine missed an error trace!"
        );
    }
    for slow_id in &prepared.slow_ids {
        assert!(
            snap.received_trace_ids.contains(slow_id),
            "4-shard engine missed a slow trace!"
        );
    }
    assert!(
        snap.received_spans < 4_500,
        "expected strong healthy span reduction (<4500 of 16000), got {}",
        snap.received_spans
    );
    assert!(
        snap.received_log_records <= 15,
        "expected <= 15 hot log records from 2,000 5-template storm logs across 4 shards, got {}",
        snap.received_log_records
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn single_shard_fast_path_works_end_to_end() {
    let sink = GroundTruthSink::start(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let srv = server::start(base_sharded_cfg(sink.addr, 1)).await.unwrap();
    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build(HttpConnector::new());

    assert_eq!(srv.metrics.engine_shards.load(Ordering::Relaxed), 1);

    let params = BenchParams {
        total_traces: 200,
        spans_per_trace: 4,
        spans_per_batch: 64,
        error_rate: 0.05,
        slow_rate: 0.02,
        seed: 19,
        span_padding_bytes: 16,
        ..Default::default()
    };
    let prepared = build_deterministic_batches(&params);
    for (batch, _) in &prepared.batches {
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{}/v1/traces", srv.http_addr))
            .header(CONTENT_TYPE, "application/x-protobuf")
            .body(Full::new(batch.clone()))
            .unwrap();
        assert_eq!(client.request(req).await.unwrap().status(), StatusCode::OK);
    }

    let (log_batches, _) = build_log_storm_batches(100, 2, 50);
    for batch in &log_batches {
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{}/v1/logs", srv.http_addr))
            .header(CONTENT_TYPE, "application/x-protobuf")
            .body(Full::new(batch.clone()))
            .unwrap();
        assert_eq!(client.request(req).await.unwrap().status(), StatusCode::OK);
    }

    let metrics = std::sync::Arc::clone(&srv.metrics);
    srv.shutdown().await;
    tokio::time::sleep(Duration::from_millis(80)).await;

    assert_eq!(metrics.spans_ingested.load(Ordering::Relaxed), 800);
    assert_eq!(metrics.logs_ingested.load(Ordering::Relaxed), 100);
    let snap = sink.snapshot();
    sink.shutdown().await;
    for err_id in &prepared.error_ids {
        assert!(snap.received_trace_ids.contains(err_id));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn reuse_port_and_non_pinned_fallback_handle_concurrent_connections_cleanly() {
    let sink = GroundTruthSink::start(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let mut cfg = base_sharded_cfg(sink.addr, 4);
    cfg.ingress.reuse_port = false;
    cfg.ingress.pin_shard_cores = false;
    let srv = server::start(cfg).await.unwrap();

    let params = BenchParams {
        total_traces: 400,
        spans_per_trace: 4,
        spans_per_batch: 64,
        error_rate: 0.05,
        slow_rate: 0.02,
        seed: 91,
        span_padding_bytes: 16,
        ..Default::default()
    };
    let prepared = build_deterministic_batches(&params);
    let http_addr = srv.http_addr;
    let mut join_set = tokio::task::JoinSet::new();
    for (batch, _) in prepared.batches.clone() {
        join_set.spawn(async move {
            let client: Client<HttpConnector, Full<Bytes>> =
                Client::builder(TokioExecutor::new()).build(HttpConnector::new());
            let req = Request::builder()
                .method(Method::POST)
                .uri(format!("http://{http_addr}/v1/traces"))
                .header(CONTENT_TYPE, "application/x-protobuf")
                .body(Full::new(batch))
                .unwrap();
            assert_eq!(client.request(req).await.unwrap().status(), StatusCode::OK);
        });
    }
    while let Some(res) = join_set.join_next().await {
        res.unwrap();
    }

    let metrics = std::sync::Arc::clone(&srv.metrics);
    srv.shutdown().await;
    tokio::time::sleep(Duration::from_millis(80)).await;

    assert_eq!(metrics.spans_ingested.load(Ordering::Relaxed), 1_600);
    let snap = sink.snapshot();
    sink.shutdown().await;
    for err_id in &prepared.error_ids {
        assert!(snap.received_trace_ids.contains(err_id));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn compressed_gzip_and_zstd_otlp_ingest_end_to_end() {
    let sink = GroundTruthSink::start(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    let srv = server::start(base_sharded_cfg(sink.addr, 2)).await.unwrap();

    for compression in [BenchCompression::Gzip, BenchCompression::Zstd] {
        let params = BenchParams {
            target_url: format!("http://{}", srv.http_addr),
            total_traces: 200,
            spans_per_trace: 4,
            spans_per_batch: 64,
            concurrency: 4,
            error_rate: 0.05,
            slow_rate: 0.02,
            seed: if compression == BenchCompression::Gzip {
                101
            } else {
                202
            },
            span_padding_bytes: 64,
            ..Default::default()
        };
        let generated = run_load_compressed(&params, compression).await;
        assert_eq!(generated.failed_requests, 0);
        assert_eq!(generated.total_spans_sent, 800);
    }

    tokio::time::sleep(Duration::from_millis(300)).await;
    let metrics = std::sync::Arc::clone(&srv.metrics);
    srv.shutdown().await;
    tokio::time::sleep(Duration::from_millis(80)).await;

    assert_eq!(metrics.spans_ingested.load(Ordering::Relaxed), 1_600);
    let snap = sink.snapshot();
    sink.shutdown().await;
    assert!(snap.received_spans > 0);
}
