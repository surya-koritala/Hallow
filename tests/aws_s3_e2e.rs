//! Real AWS S3 end-to-end integration & failure-mode test.
//!
//! Gated behind `#[ignore]` so offline/CI test runs stay 100% deterministic.
//! Run against a real AWS S3 bucket:
//!
//! ```bash
//! HALLOW_TEST_S3_URI=s3://your-bucket/hallow-e2e cargo test --release --test aws_s3_e2e -- --ignored --nocapture
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

use arrow_array::{FixedSizeBinaryArray, Int8Array};
use futures_util::TryStreamExt;
use hallow::bench::{BenchParams, GroundTruthSink, build_report, run_load};
use hallow::cold::{build_object_store, spawn_cold_tap};
use hallow::config::{
    ArenaConfig, ByteSize, ColdTapConfig, ExportProtocol, HallowConfig, HotExportConfig,
    HumanDuration, IngressConfig, RedMetricsConfig, SamplingConfig,
};
use hallow::server;
use object_store::ObjectStoreExt;
use object_store::path::Path as ObjPath;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires real AWS S3: set HALLOW_TEST_S3_URI=s3://bucket/prefix"]
async fn real_aws_s3_dual_path_e2e_verifies_parquet_and_cleans_up() {
    let base_uri =
        std::env::var("HALLOW_TEST_S3_URI").expect("set HALLOW_TEST_S3_URI=s3://<bucket>/<prefix>");
    let run_id = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let dest_uri = format!("{}/run-{run_id}", base_uri.trim_end_matches('/'));

    let sink = GroundTruthSink::start(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();

    let cold_cfg = ColdTapConfig {
        enabled: true,
        destination: dest_uri.clone(),
        node_id: format!("e2e-{run_id}"),
        region: std::env::var("AWS_REGION").unwrap_or_else(|_| "us-east-1".to_owned()),
        zstd_level: 3,
        max_rows: 50_000,
        max_bytes: ByteSize::bytes(16 * 1024 * 1024),
        flush_interval: HumanDuration::from_duration(Duration::from_secs(5)),
        queue_capacity: 512,
        max_queue_bytes: ByteSize::bytes(48 * 1024 * 1024),
        max_retries: 5,
        ..Default::default()
    };
    let (store, prefix) = build_object_store(&cold_cfg).unwrap();

    let cfg = HallowConfig {
        ingress: IngressConfig {
            grpc_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            http_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            admin_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            ..Default::default()
        },
        arena: ArenaConfig {
            max_trace_mem: ByteSize::bytes(64 * 1024 * 1024),
            decision_wait: HumanDuration::from_duration(Duration::from_millis(200)),
            ..Default::default()
        },
        sampling: SamplingConfig {
            probabilistic_rate: 0.05,
            ..Default::default()
        },
        red_metrics: RedMetricsConfig::default(),
        hot_export: HotExportConfig {
            endpoint: format!("http://{}", sink.addr),
            protocol: ExportProtocol::Http,
            ..Default::default()
        },
        cold_tap: cold_cfg,
        ..Default::default()
    };

    let running = server::start(cfg).await.unwrap();

    let params = BenchParams {
        target_url: format!("http://{}", running.http_addr),
        protocol: ExportProtocol::Http,
        total_traces: 62_500, // 62,500 * 4 = 250,000 spans
        spans_per_trace: 4,
        spans_per_batch: 512,
        concurrency: 8,
        error_rate: 0.02,
        slow_rate: 0.01,
        seed: 2026,
        span_padding_bytes: 128,
    };
    let generated = run_load(&params).await;
    assert_eq!(generated.failed_requests, 0);
    let expected_error_ids = generated.error_trace_ids.clone();

    tokio::time::sleep(Duration::from_millis(500)).await;
    let cold_metrics = Arc::clone(&running.cold_metrics);
    running.shutdown().await;

    let snap = sink.snapshot();
    sink.shutdown().await;

    let report = build_report(&params, generated, &snap);
    assert!((report.error_recall_pct - 100.0).abs() < f64::EPSILON);
    assert!((report.slow_recall_pct - 100.0).abs() < f64::EPSILON);
    assert_eq!(cold_metrics.spans_written.load(Ordering::Relaxed), 250_000);
    assert_eq!(cold_metrics.dropped_batches.load(Ordering::Relaxed), 0);
    assert_eq!(cold_metrics.failed_flushes.load(Ordering::Relaxed), 0);

    let raw_bytes = cold_metrics.raw_bytes.load(Ordering::Relaxed);
    let pq_bytes = cold_metrics.parquet_bytes.load(Ordering::Relaxed);
    #[allow(clippy::cast_precision_loss)]
    let ratio = (raw_bytes as f64) / (pq_bytes.max(1) as f64);
    assert!(
        ratio >= 8.0,
        "expected >= 8.0x S3 Zstd Parquet compression, got {ratio:.2}x"
    );

    // List, download, and verify EVERY Parquet object directly from AWS S3, then clean up!
    let list_prefix = ObjPath::from(prefix);
    let objects: Vec<_> = store.list(Some(&list_prefix)).try_collect().await.unwrap();
    assert!(!objects.is_empty());

    let mut s3_total_rows = 0usize;
    let mut s3_total_bytes = 0u64;
    let mut s3_error_tids: HashSet<[u8; 16]> = HashSet::new();
    for meta in &objects {
        s3_total_bytes += meta.size;
        println!(
            "S3 object verified: {} ({} bytes)",
            meta.location, meta.size
        );
        let bytes = store
            .get(&meta.location)
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        let reader = ParquetRecordBatchReaderBuilder::try_new(bytes)
            .unwrap()
            .build()
            .unwrap();
        for b in reader {
            let batch = b.unwrap();
            s3_total_rows += batch.num_rows();
            let tids = batch
                .column(0)
                .as_any()
                .downcast_ref::<FixedSizeBinaryArray>()
                .unwrap();
            let statuses = batch
                .column(7)
                .as_any()
                .downcast_ref::<Int8Array>()
                .unwrap();
            for r in 0..batch.num_rows() {
                if statuses.value(r) == 2 {
                    let tid: [u8; 16] = tids.value(r).try_into().unwrap();
                    s3_error_tids.insert(tid);
                }
            }
        }
        store.delete(&meta.location).await.unwrap();
    }
    assert_eq!(s3_total_rows, 250_000);
    assert_eq!(s3_error_tids.len(), expected_error_ids.len());
    for tid in &expected_error_ids {
        assert!(
            s3_error_tids.contains(tid),
            "error trace missing in S3 Parquet!"
        );
    }

    // Verify 0 orphaned objects remain in S3!
    let remaining: Vec<_> = store.list(Some(&list_prefix)).try_collect().await.unwrap();
    assert!(remaining.is_empty(), "orphaned S3 objects: {remaining:?}");

    // Failure-mode check: nonexistent S3 bucket fails cleanly without panic.
    let bad_cfg = ColdTapConfig {
        enabled: true,
        destination: format!("s3://hallow-nonexistent-bucket-{run_id}-99999/test"),
        region: "us-east-1".to_owned(),
        max_rows: 1,
        flush_interval: HumanDuration::from_duration(Duration::from_millis(100)),
        max_retries: 0,
        ..Default::default()
    };
    let (bad_handle, bad_task) = spawn_cold_tap(bad_cfg).unwrap();
    let sample = hallow::bench::build_deterministic_batches(&BenchParams {
        total_traces: 1,
        spans_per_trace: 1,
        ..Default::default()
    })
    .batches[0]
        .0
        .clone();
    assert!(bad_handle.try_enqueue(sample));
    let bad_metrics = Arc::clone(bad_handle.metrics());
    drop(bad_handle);
    bad_task.await.unwrap();
    assert!(bad_metrics.failed_flushes.load(Ordering::Relaxed) >= 1);

    println!(
        "AWS S3 E2E SUMMARY: dest={dest_uri} files={} rows={s3_total_rows} raw_bytes={raw_bytes} s3_parquet_bytes={s3_total_bytes} compression={ratio:.2}x hot_reduction={:.2}% hot_error_recall={:.2}% s3_error_traces={}/{} orphaned_objects=0 bad_bucket_failed_flushes={}",
        objects.len(),
        report.hot_span_reduction_pct,
        report.error_recall_pct,
        s3_error_tids.len(),
        expected_error_ids.len(),
        bad_metrics.failed_flushes.load(Ordering::Relaxed)
    );
}
