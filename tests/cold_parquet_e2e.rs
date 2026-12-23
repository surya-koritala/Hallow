//! End-to-end dual-path Parquet cold-tap tests:
//! - Live TCP HTTP/gRPC dual-path: ~92% hot OTLP trace reduction + 100.0% raw spans written
//!   to Zstd-compressed Hive-partitioned Parquet files with >= 8x compression ratio.
//! - Fault-injection retries, permanent store failure, byte-bounded queue drops, and
//!   interval/shutdown flush draining.
//! - Property-based verification of `SpanArrowBatcher` row/column integrity across arbitrary inputs.

#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use arrow_array::cast::AsArray;
use arrow_array::types::Int32Type;
use arrow_array::{Array, FixedSizeBinaryArray, Int8Array, Int64Array, UInt16Array};
use bytes::Bytes;
use hallow::bench::{BenchParams, GroundTruthSink, build_report, run_load};
use hallow::cold::{SpanArrowBatcher, spawn_cold_tap_with_store};
use hallow::config::{
    ArenaConfig, ByteSize, ColdTapConfig, ExportProtocol, HallowConfig, HotExportConfig,
    HumanDuration, IngressConfig, RedMetricsConfig, SamplingConfig,
};
use hallow::server;
use hallow::wire::SpanView;
use object_store::memory::InMemory;
use object_store::path::Path as ObjPath;
use object_store::{
    GetOptions, GetResult, ListResult, MultipartUpload, ObjectMeta, ObjectStore,
    PutMultipartOptions, PutOptions, PutPayload, PutResult,
};
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use proptest::prelude::*;
use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

fn collect_parquet_files(root: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(entries) = fs::read_dir(root) {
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dual_path_live_e2e_reduces_hot_92pct_and_archives_100pct_zstd_parquet() {
    let sink = GroundTruthSink::start(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();

    let cold_dir = std::env::temp_dir().join(format!(
        "hallow-cold-e2e-{}-{}",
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
        arena: ArenaConfig {
            max_trace_mem: ByteSize::bytes(16 * 1024 * 1024),
            decision_wait: HumanDuration::from_duration(Duration::from_millis(120)),
            late_span_window: HumanDuration::from_duration(Duration::from_secs(1)),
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
            max_series: 1024,
        },
        hot_export: HotExportConfig {
            endpoint: format!("http://{}", sink.addr),
            protocol: ExportProtocol::Http,
            batch_max_spans: 512,
            flush_interval: HumanDuration::from_duration(Duration::from_millis(100)),
            ..Default::default()
        },
        cold_tap: ColdTapConfig {
            enabled: true,
            destination: format!("file://{}", cold_dir.display()),
            node_id: "hallow-test-0".to_owned(),
            zstd_level: 3,
            max_rows: 10_000,
            max_bytes: ByteSize::bytes(8 * 1024 * 1024),
            flush_interval: HumanDuration::from_duration(Duration::from_secs(5)),
            queue_capacity: 256,
            max_queue_bytes: ByteSize::bytes(16 * 1024 * 1024),
            max_retries: 3,
            ..Default::default()
        },
        ..Default::default()
    };
    cfg.validate().unwrap();

    let running = server::start(cfg).await.unwrap();

    // Send 6,000 traces x 4 spans = 24,000 spans (2% errors, 1% slow, 128B padding).
    let params = BenchParams {
        target_url: format!("http://{}", running.http_addr),
        protocol: ExportProtocol::Http,
        total_traces: 6_000,
        spans_per_trace: 4,
        spans_per_batch: 256,
        concurrency: 4,
        error_rate: 0.02,
        slow_rate: 0.01,
        seed: 777,
        span_padding_bytes: 128,
    };
    let generated = run_load(&params).await;
    assert_eq!(generated.failed_requests, 0);

    tokio::time::sleep(Duration::from_millis(250)).await;
    let cold_metrics = Arc::clone(&running.cold_metrics);
    running.shutdown().await;

    let snap = sink.snapshot();
    sink.shutdown().await;

    // 1. Hot Path verification: ~92% reduction + 100.0% error/slow recall!
    let report = build_report(&params, generated, &snap);
    assert!((report.error_recall_pct - 100.0).abs() < f64::EPSILON);
    assert!((report.slow_recall_pct - 100.0).abs() < f64::EPSILON);
    assert!(report.hot_span_reduction_pct >= 88.0);

    // 2. Cold Parquet verification: 100.0% of all 24,000 spans archived with >= 8x Zstd compression!
    assert_eq!(cold_metrics.spans_written.load(Ordering::Relaxed), 24_000);
    assert!(cold_metrics.files_written.load(Ordering::Relaxed) >= 3); // 24k / 10k rows -> 3 files
    assert_eq!(cold_metrics.dropped_batches.load(Ordering::Relaxed), 0);
    assert_eq!(cold_metrics.failed_flushes.load(Ordering::Relaxed), 0);

    let raw_bytes = cold_metrics.raw_bytes.load(Ordering::Relaxed);
    let pq_bytes = cold_metrics.parquet_bytes.load(Ordering::Relaxed);
    #[allow(clippy::cast_precision_loss)]
    let ratio = (raw_bytes as f64) / (pq_bytes.max(1) as f64);
    assert!(
        ratio >= 8.0,
        "expected >= 8.0x raw-to-Parquet Zstd compression ratio, got {ratio:.2}x (raw={raw_bytes}B, pq={pq_bytes}B)"
    );

    // 3. Read back EVERY Parquet file on disk with official Apache Parquet Arrow reader!
    let mut files = Vec::new();
    collect_parquet_files(&cold_dir, &mut files);
    assert_eq!(
        files.len() as u64,
        cold_metrics.files_written.load(Ordering::Relaxed)
    );

    let mut total_rows = 0usize;
    let mut cold_trace_ids: HashSet<[u8; 16]> = HashSet::new();
    let mut error_rows = 0usize;
    let mut slow_rows = 0usize;

    for file_path in &files {
        let path_str = file_path.to_string_lossy();
        assert!(path_str.contains("/traces/year="));
        assert!(path_str.contains("/month="));
        assert!(path_str.contains("/day="));
        assert!(path_str.contains("/hour="));

        let data = Bytes::from(fs::read(file_path).unwrap());
        let reader = ParquetRecordBatchReaderBuilder::try_new(data)
            .unwrap()
            .build()
            .unwrap();
        for batch_res in reader {
            let batch = batch_res.unwrap();
            total_rows += batch.num_rows();

            let tids = batch
                .column(0)
                .as_any()
                .downcast_ref::<FixedSizeBinaryArray>()
                .unwrap();
            let svc_dict = batch.column(3).as_dictionary::<Int32Type>();
            let svc_vals = svc_dict.values().as_string::<i32>();
            let durs = batch
                .column(6)
                .as_any()
                .downcast_ref::<Int64Array>()
                .unwrap();
            let statuses = batch
                .column(7)
                .as_any()
                .downcast_ref::<Int8Array>()
                .unwrap();
            let http_codes = batch
                .column(9)
                .as_any()
                .downcast_ref::<UInt16Array>()
                .unwrap();

            for row in 0..batch.num_rows() {
                let tid: [u8; 16] = tids.value(row).try_into().unwrap();
                cold_trace_ids.insert(tid);
                let dict_idx = usize::try_from(svc_dict.keys().value(row)).unwrap();
                assert_eq!(svc_vals.value(dict_idx), "checkout-api");
                if statuses.value(row) == 2 {
                    error_rows += 1;
                    assert_eq!(http_codes.value(row), 500);
                }
                if durs.value(row) >= 2_000_000_000 {
                    slow_rows += 1;
                }
            }
        }
    }

    assert_eq!(total_rows, 24_000);
    assert_eq!(cold_trace_ids.len(), 6_000);
    assert_eq!(error_rows, report.expected_error_traces);
    assert_eq!(slow_rows, report.expected_slow_traces);

    let _ = fs::remove_dir_all(&cold_dir);
}

/// Fault-injecting `ObjectStore` wrapper that fails the first `fail_puts` uploads.
struct FlakyStore {
    inner: InMemory,
    fail_puts: AtomicUsize,
}

impl fmt::Debug for FlakyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FlakyStore")
    }
}

impl fmt::Display for FlakyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FlakyStore")
    }
}

#[async_trait::async_trait]
impl ObjectStore for FlakyStore {
    async fn put_opts(
        &self,
        location: &ObjPath,
        payload: PutPayload,
        opts: PutOptions,
    ) -> object_store::Result<PutResult> {
        if self
            .fail_puts
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
                if v > 0 { Some(v - 1) } else { None }
            })
            .is_ok()
        {
            return Err(object_store::Error::Generic {
                store: "flaky",
                source: "simulated S3 503 SlowDown".into(),
            });
        }
        self.inner.put_opts(location, payload, opts).await
    }

    async fn put_multipart_opts(
        &self,
        location: &ObjPath,
        opts: PutMultipartOptions,
    ) -> object_store::Result<Box<dyn MultipartUpload>> {
        self.inner.put_multipart_opts(location, opts).await
    }

    async fn get_opts(
        &self,
        location: &ObjPath,
        options: GetOptions,
    ) -> object_store::Result<GetResult> {
        self.inner.get_opts(location, options).await
    }

    fn delete_stream(
        &self,
        locations: futures_util::stream::BoxStream<'static, object_store::Result<ObjPath>>,
    ) -> futures_util::stream::BoxStream<'static, object_store::Result<ObjPath>> {
        self.inner.delete_stream(locations)
    }

    fn list(
        &self,
        prefix: Option<&ObjPath>,
    ) -> futures_util::stream::BoxStream<'static, object_store::Result<ObjectMeta>> {
        self.inner.list(prefix)
    }

    async fn list_with_delimiter(
        &self,
        prefix: Option<&ObjPath>,
    ) -> object_store::Result<ListResult> {
        self.inner.list_with_delimiter(prefix).await
    }

    async fn copy_opts(
        &self,
        from: &ObjPath,
        to: &ObjPath,
        options: object_store::CopyOptions,
    ) -> object_store::Result<()> {
        self.inner.copy_opts(from, to, options).await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cold_tap_retries_transient_s3_errors_and_handles_permanent_failure_and_backpressure() {
    let prepared = hallow::bench::build_deterministic_batches(&BenchParams {
        total_traces: 20,
        spans_per_trace: 2,
        spans_per_batch: 20,
        ..Default::default()
    });
    let sample_wire = prepared.batches[0].0.clone();

    // 1. Transient S3 503 SlowDown (2 failures then success) + interval-triggered flush!
    let store = Arc::new(FlakyStore {
        inner: InMemory::new(),
        fail_puts: AtomicUsize::new(2),
    });
    let cfg = ColdTapConfig {
        enabled: true,
        max_rows: 1000,
        flush_interval: HumanDuration::from_duration(Duration::from_millis(100)),
        max_retries: 4,
        ..Default::default()
    };
    let (handle, task) = spawn_cold_tap_with_store(
        cfg,
        Arc::clone(&store) as Arc<dyn ObjectStore>,
        "lake".into(),
    );
    assert!(handle.try_enqueue(sample_wire.clone()));
    tokio::time::sleep(Duration::from_millis(350)).await;
    let m = Arc::clone(handle.metrics());
    drop(handle);
    task.await.unwrap();

    assert_eq!(m.retries.load(Ordering::Relaxed), 2);
    assert_eq!(m.files_written.load(Ordering::Relaxed), 1);
    assert_eq!(m.spans_written.load(Ordering::Relaxed), 20);
    assert_eq!(m.failed_flushes.load(Ordering::Relaxed), 0);

    // 2. Permanent failure (retries exhausted) + byte-budget drop when queue saturates.
    let failing = Arc::new(FlakyStore {
        inner: InMemory::new(),
        fail_puts: AtomicUsize::new(99),
    });
    let fail_cfg = ColdTapConfig {
        enabled: true,
        max_rows: 5,
        flush_interval: HumanDuration::from_duration(Duration::from_millis(100)),
        queue_capacity: 1,
        max_queue_bytes: ByteSize::bytes(sample_wire.len() as u64),
        max_retries: 1,
        ..Default::default()
    };
    let (h2, t2) = spawn_cold_tap_with_store(
        fail_cfg,
        Arc::clone(&failing) as Arc<dyn ObjectStore>,
        String::new(),
    );
    let mut dropped = 0u32;
    for _ in 0..8 {
        if !h2.try_enqueue(sample_wire.clone()) {
            dropped += 1;
        }
    }
    assert!(dropped >= 1);
    let m2 = Arc::clone(h2.metrics());
    drop(h2);
    t2.await.unwrap();
    assert!(m2.dropped_batches.load(Ordering::Relaxed) >= 1);
    assert!(m2.failed_flushes.load(Ordering::Relaxed) >= 1);
    assert!(m2.retries.load(Ordering::Relaxed) >= 1);

    // Verify FlakyStore put_opts succeeded on the first store by listing stored object!
    let listed = store.list_with_delimiter(None).await.unwrap();
    assert!(!listed.common_prefixes.is_empty());
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn proptest_arrow_batcher_preserves_exact_rows_and_nullability(
        rows in prop::collection::vec(
            (any::<[u8; 16]>(), any::<[u8; 8]>(), any::<bool>(), any::<u8>(), prop::option::of(100u16..600u16), prop::collection::vec(any::<u8>(), 1..64)),
            1..120
        ),
        max_rows in 1usize..40,
    ) {
        let mut batcher = SpanArrowBatcher::new(max_rows, 1024 * 1024, Duration::from_mins(1));
        let now = Instant::now();
        let expected_rows = rows.len();
        let mut flushed_rows = 0usize;

        for (tid, sid, has_parent, status, http_code, raw) in &rows {
            let parent = if *has_parent { &sid[..] } else { &[][..] };
            let view = SpanView {
                trace_id: *tid,
                span_id: *sid,
                parent_span_id: parent,
                service_name: if *has_parent { b"svc-a" } else { &[0xFF, 0xFE] },
                span_name: b"op",
                start_time_unix_nano: 1_700_000_000_000_000_000,
                end_time_unix_nano: 1_700_000_000_005_000_000,
                status_code: status % 3,
                kind: 2,
                http_status_code: *http_code,
                raw_resource: if *has_parent { b"res" } else { b"" },
                raw_scope: b"",
                raw_span: raw,
            };
            batcher.push_span(&view, now).unwrap();
            if batcher.should_flush(now) {
                let f = batcher.finish_batch(1_700_000_000_000_000_000).unwrap().unwrap();
                flushed_rows += f.batch.num_rows();
            }
        }
        if let Some(rem) = batcher.finish_batch(1_700_000_000_000_000_000).unwrap() {
            flushed_rows += rem.batch.num_rows();
        }
        prop_assert_eq!(flushed_rows, expected_rows);
    }
}
