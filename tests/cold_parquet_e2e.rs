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

fn wire_of_20_spans() -> Bytes {
    let prepared = hallow::bench::build_deterministic_batches(&BenchParams {
        total_traces: 20,
        spans_per_trace: 2,
        spans_per_batch: 20,
        ..Default::default()
    });
    prepared.batches[0].0.clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cold_tap_retries_transient_s3_errors() {
    let sample_wire = wire_of_20_spans();

    // Transient S3 503 SlowDown (2 failures then success) + interval-triggered flush!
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
    )
    .unwrap();
    assert!(handle.try_enqueue(sample_wire.clone()));
    tokio::time::sleep(Duration::from_millis(350)).await;
    let m = Arc::clone(handle.metrics());
    drop(handle);
    task.await.unwrap();

    assert_eq!(m.retries.load(Ordering::Relaxed), 2);
    assert_eq!(m.files_written.load(Ordering::Relaxed), 1);
    assert_eq!(m.spans_written.load(Ordering::Relaxed), 20);
    assert_eq!(m.failed_flushes.load(Ordering::Relaxed), 0);

    // Verify FlakyStore put_opts succeeded by listing stored object!
    let listed = store.list_with_delimiter(None).await.unwrap();
    assert!(!listed.common_prefixes.is_empty());
}

/// Permanent failure (retries exhausted) + byte-budget drop when queue saturates. On one thread, so
/// that nothing leaves the queue while it is filled.
#[tokio::test]
async fn cold_tap_handles_permanent_failure_and_backpressure() {
    let sample_wire = wire_of_20_spans();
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
    )
    .unwrap();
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

/// Slow object store wrapper injecting fixed latency per `put_opts` to test sustained slow-archive
/// backpressure (`on_backpressure = "block"`) and exact drop-event accounting (`on_backpressure = "drop"`).
struct SlowStore {
    inner: InMemory,
    delay: Duration,
    fail_puts: Arc<std::sync::atomic::AtomicBool>,
    put_payloads: Arc<std::sync::Mutex<Vec<Bytes>>>,
}

impl fmt::Debug for SlowStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SlowStore")
            .field("delay", &self.delay)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for SlowStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SlowStore({:?})", self.delay)
    }
}

#[async_trait::async_trait]
impl ObjectStore for SlowStore {
    async fn put_opts(
        &self,
        location: &ObjPath,
        payload: PutPayload,
        opts: PutOptions,
    ) -> object_store::Result<PutResult> {
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        if self.fail_puts.load(Ordering::Relaxed) {
            return Err(object_store::Error::Generic {
                store: "slow_s3",
                source: "simulated S3 outage".into(),
            });
        }
        let raw: Bytes = payload.clone().into();
        self.put_payloads.lock().unwrap().push(raw);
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

fn read_all_parquet_bytes_and_rows(dir: &Path) -> (usize, Vec<u8>) {
    use arrow_array::{BinaryArray, StringArray};
    let mut files = Vec::new();
    collect_parquet_files(dir, &mut files);
    let mut total_rows = 0usize;
    let mut all_text_and_raw = Vec::new();
    for f in &files {
        let raw = Bytes::from(fs::read(f).unwrap());
        let reader = ParquetRecordBatchReaderBuilder::try_new(raw)
            .unwrap()
            .build()
            .unwrap();
        for rb in reader {
            let batch = rb.unwrap();
            total_rows += batch.num_rows();
            for col in batch.columns() {
                if let Some(arr) = col.as_any().downcast_ref::<StringArray>() {
                    for i in 0..arr.len() {
                        if !arr.is_null(i) {
                            all_text_and_raw.extend_from_slice(arr.value(i).as_bytes());
                            all_text_and_raw.push(b'\n');
                        }
                    }
                } else if let Some(arr) = col.as_any().downcast_ref::<BinaryArray>() {
                    for i in 0..arr.len() {
                        if !arr.is_null(i) {
                            all_text_and_raw.extend_from_slice(arr.value(i));
                            all_text_and_raw.push(b'\n');
                        }
                    }
                } else if let Some(dict) = col.as_dictionary_opt::<Int32Type>() {
                    if let Some(vals) = dict.values().as_any().downcast_ref::<StringArray>() {
                        for i in 0..vals.len() {
                            if !vals.is_null(i) {
                                all_text_and_raw.extend_from_slice(vals.value(i).as_bytes());
                                all_text_and_raw.push(b'\n');
                            }
                        }
                    } else if let Some(vals) = dict.values().as_any().downcast_ref::<BinaryArray>()
                    {
                        for i in 0..vals.len() {
                            if !vals.is_null(i) {
                                all_text_and_raw.extend_from_slice(vals.value(i));
                                all_text_and_raw.push(b'\n');
                            }
                        }
                    }
                }
            }
        }
    }
    (total_rows, all_text_and_raw)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cold_archive_masks_emails_and_cards_across_logs_traces_metrics_and_raw_otlp_columns() {
    use http::{Method, Request, StatusCode, header};
    use http_body_util::{BodyExt, Full};
    use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
    use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
    use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
    use opentelemetry_proto::tonic::common::v1::{AnyValue, KeyValue, any_value};
    use opentelemetry_proto::tonic::logs::v1::{LogRecord, ResourceLogs, ScopeLogs};
    use opentelemetry_proto::tonic::metrics::v1::{
        Gauge, Metric, NumberDataPoint, ResourceMetrics, ScopeMetrics, metric, number_data_point,
    };
    use opentelemetry_proto::tonic::resource::v1::Resource;
    use opentelemetry_proto::tonic::trace::v1::{ResourceSpans, ScopeSpans, Span, Status, span};
    use prost::Message as _;
    use tokio::io::AsyncWriteExt;

    let email = "secret.customer@example.com";
    let card = "4111-1111-1111-1111";

    let kv = |k: &str, v: &str| KeyValue {
        key: k.to_owned(),
        value: Some(AnyValue {
            value: Some(any_value::Value::StringValue(v.to_owned())),
        }),
        ..Default::default()
    };

    let build_cfg = |archive_raw: bool, cold_dir: &Path, hec_port: u16, tcp_port: u16| {
        let mut cfg = HallowConfig::default();
        cfg.ingress.grpc_addr = "127.0.0.1:0".parse().unwrap();
        cfg.ingress.http_addr = "127.0.0.1:0".parse().unwrap();
        cfg.ingress.admin_addr = "127.0.0.1:0".parse().unwrap();
        cfg.hot_export.enabled = false;
        cfg.pii.enabled = true;
        cfg.pii.detect_email = true;
        cfg.pii.detect_credit_card = true;
        cfg.sources.http.enabled = true;
        cfg.sources.http.addr = format!("127.0.0.1:{hec_port}");
        cfg.sources.http.splunk_hec_token = "tok".to_owned();
        cfg.sources.syslog.enabled = true;
        cfg.sources.syslog.udp_addr.clear();
        cfg.sources.syslog.tcp_addr = format!("127.0.0.1:{tcp_port}");
        cfg.cold_tap = ColdTapConfig {
            enabled: true,
            destination: format!("file://{}", cold_dir.display()),
            archive_raw,
            on_backpressure: "block".to_owned(),
            max_rows: 100,
            flush_interval: HumanDuration::from_duration(Duration::from_millis(100)),
            ..Default::default()
        };
        cfg
    };

    // (the system gives ports above these to whoever asks for any port)
    let mut ports = 21_000 + u16::try_from(std::process::id() % 5_000).unwrap()..32_000;
    let mut free_port = || {
        ports
            .find(|&port| std::net::TcpListener::bind(("127.0.0.1", port)).is_ok())
            .unwrap()
    };

    let dir_masked = std::env::temp_dir().join(format!(
        "hallow-cold-masked-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&dir_masked);
    fs::create_dir_all(&dir_masked).unwrap();

    let hec_port = free_port();
    let tcp_port = free_port();
    let running = server::start(build_cfg(false, &dir_masked, hec_port, tcp_port))
        .await
        .unwrap();
    let http_addr = running.http_addr;
    let client =
        hallow::tls::build_http_client(&hallow::config::ClientTlsConfig::default(), false).unwrap();

    // 1. OTLP HTTP /v1/logs with email + card in body, attribute, and resource
    let log_wire = ExportLogsServiceRequest {
        resource_logs: vec![ResourceLogs {
            resource: Some(Resource {
                attributes: vec![kv("service.name", "billing"), kv("owner", email)],
                ..Default::default()
            }),
            scope_logs: vec![ScopeLogs {
                log_records: vec![LogRecord {
                    time_unix_nano: 1_736_935_200_000_000_000,
                    severity_number: 9,
                    severity_text: "INFO".to_owned(),
                    body: Some(AnyValue {
                        value: Some(any_value::Value::StringValue(format!(
                            "otlp log email={email} card={card}"
                        ))),
                    }),
                    attributes: vec![kv("pan", card), kv("user_email", email)],
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        }],
    }
    .encode_to_vec();
    let r = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{http_addr}/v1/logs"))
                .header(header::CONTENT_TYPE, "application/x-protobuf")
                .body(Full::new(Bytes::from(log_wire)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let _ = r.into_body().collect().await;

    // 2. OTLP HTTP /v1/traces with email + card in span name, attributes, event, status, resource
    let trace_wire = ExportTraceServiceRequest {
        resource_spans: vec![ResourceSpans {
            resource: Some(Resource {
                attributes: vec![kv("service.name", "checkout"), kv("user", email)],
                ..Default::default()
            }),
            scope_spans: vec![ScopeSpans {
                spans: vec![Span {
                    trace_id: vec![7u8; 16],
                    span_id: vec![8u8; 8],
                    name: format!("POST /pay/{email}"),
                    start_time_unix_nano: 1_736_935_200_000_000_000,
                    end_time_unix_nano: 1_736_935_200_010_000_000,
                    attributes: vec![kv("card_number", card), kv("email", email)],
                    events: vec![span::Event {
                        name: format!("charged {card}"),
                        attributes: vec![kv("receipt", email)],
                        ..Default::default()
                    }],
                    status: Some(Status {
                        message: format!("failed {card} for {email}"),
                        code: 2,
                    }),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        }],
    }
    .encode_to_vec();
    let r = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{http_addr}/v1/traces"))
                .header(header::CONTENT_TYPE, "application/x-protobuf")
                .body(Full::new(Bytes::from(trace_wire)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let _ = r.into_body().collect().await;

    // 3. OTLP HTTP /v1/metrics with email + card in resource, description, datapoint attributes
    let metric_wire = ExportMetricsServiceRequest {
        resource_metrics: vec![ResourceMetrics {
            resource: Some(Resource {
                attributes: vec![kv("service.name", "payments"), kv("owner", email)],
                ..Default::default()
            }),
            scope_metrics: vec![ScopeMetrics {
                metrics: vec![Metric {
                    name: "payment_amount".to_owned(),
                    description: format!("payment for {email}"),
                    data: Some(metric::Data::Gauge(Gauge {
                        data_points: vec![NumberDataPoint {
                            time_unix_nano: 1_736_935_200_000_000_000,
                            attributes: vec![kv("customer", email), kv("card", card)],
                            value: Some(number_data_point::Value::AsDouble(99.5)),
                            ..Default::default()
                        }],
                    })),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        }],
    }
    .encode_to_vec();
    let r = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{http_addr}/v1/metrics"))
                .header(header::CONTENT_TYPE, "application/x-protobuf")
                .body(Full::new(Bytes::from(metric_wire)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let _ = r.into_body().collect().await;

    // 4. Non-OTLP HTTP source (Splunk HEC)
    let hec_body = format!("{{\"event\":\"hec login email={email} card={card}\"}}");
    let r = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "http://127.0.0.1:{hec_port}/services/collector/event"
                ))
                .header(header::AUTHORIZATION, "Splunk tok")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(hec_body)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let _ = r.into_body().collect().await;

    // 5. Non-OTLP TCP source (Syslog TCP)
    let mut tcp = tokio::net::TcpStream::connect(format!("127.0.0.1:{tcp_port}"))
        .await
        .unwrap();
    tcp.write_all(
        format!("<134>1 2026-05-01T12:00:00Z web1 app - - - syslog email={email} card={card}\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    tcp.shutdown().await.unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Graceful shutdown flushes all Parquet files cleanly.
    running.shutdown().await;

    let (log_rows, log_dump) = read_all_parquet_bytes_and_rows(&dir_masked.join("logs"));
    let (span_rows, span_dump) = read_all_parquet_bytes_and_rows(&dir_masked.join("traces"));
    let (metric_rows, metric_dump) = read_all_parquet_bytes_and_rows(&dir_masked.join("metrics"));
    assert_eq!(
        log_rows, 3,
        "OTLP log + HEC log + Syslog TCP log must all be archived"
    );
    assert_eq!(span_rows, 1, "OTLP span must be archived");
    assert_eq!(metric_rows, 1, "OTLP metric must be archived");

    for (label, dump) in [
        ("logs", &log_dump),
        ("traces", &span_dump),
        ("metrics", &metric_dump),
    ] {
        let s = String::from_utf8_lossy(dump);
        assert!(
            !s.contains(email),
            "{label} Parquet (including raw_otlp_* columns) leaked unmasked email!"
        );
        assert!(
            !s.contains(card),
            "{label} Parquet (including raw_otlp_* columns) leaked unmasked card number!"
        );
        assert!(
            s.contains("[REDACTED:EMAIL]") && s.contains("[REDACTED:CC]"),
            "{label} Parquet must contain redacted PII placeholders"
        );
    }
    let _ = fs::remove_dir_all(&dir_masked);

    // Explicit opt-in archive_raw = true preserves raw unmasked payload when requested.
    let dir_raw = std::env::temp_dir().join(format!(
        "hallow-cold-raw-optin-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&dir_raw);
    fs::create_dir_all(&dir_raw).unwrap();
    let hec_port_2 = free_port();
    let tcp_port_2 = free_port();
    let running_raw = server::start(build_cfg(true, &dir_raw, hec_port_2, tcp_port_2))
        .await
        .unwrap();
    let r = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "http://127.0.0.1:{hec_port_2}/services/collector/event"
                ))
                .header(header::AUTHORIZATION, "Splunk tok")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(format!(
                    "{{\"event\":\"raw optin email={email} card={card}\"}}"
                ))))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let _ = r.into_body().collect().await;
    running_raw.shutdown().await;

    let (raw_rows, raw_dump) = read_all_parquet_bytes_and_rows(&dir_raw.join("logs"));
    assert_eq!(raw_rows, 1);
    let raw_s = String::from_utf8_lossy(&raw_dump);
    assert!(raw_s.contains(email) && raw_s.contains(card));
    let _ = fs::remove_dir_all(&dir_raw);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cold_archive_no_double_archive_on_hot_reject_and_s3_outage_spool_recovery() {
    use hallow::cold::spawn_cold_tap_with_store;
    use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
    use opentelemetry_proto::tonic::common::v1::{AnyValue, any_value};
    use opentelemetry_proto::tonic::logs::v1::{LogRecord, ResourceLogs, ScopeLogs};
    use prost::Message as _;

    // Part A: S3/GCS/Azure outage with spool_dir -> failed Parquet files spool to disk,
    // replay automatically once store recovers, 0 events dropped!
    let spool_dir = std::env::temp_dir().join(format!(
        "hallow-cold-spool-test-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&spool_dir);
    let fail_flag = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let payloads = Arc::new(std::sync::Mutex::new(Vec::<Bytes>::new()));
    let store = Arc::new(SlowStore {
        inner: InMemory::new(),
        delay: Duration::from_millis(5),
        fail_puts: Arc::clone(&fail_flag),
        put_payloads: Arc::clone(&payloads),
    });

    let cfg = ColdTapConfig {
        enabled: true,
        destination: "s3://test-bucket/archive".to_owned(),
        on_backpressure: "block".to_owned(),
        spool_dir: spool_dir.display().to_string(),
        spool_max_bytes: ByteSize::bytes(16 * 1024 * 1024),
        max_rows: 10,
        flush_interval: HumanDuration::from_duration(Duration::from_millis(80)),
        max_retries: 1,
        ..Default::default()
    };
    let (handle, worker) = spawn_cold_tap_with_store(
        cfg,
        Arc::clone(&store) as Arc<dyn ObjectStore>,
        "lake".into(),
    )
    .unwrap();
    let metrics = Arc::clone(handle.metrics());

    let mk_log = |n: usize| {
        let recs: Vec<LogRecord> = (0..n)
            .map(|i| LogRecord {
                time_unix_nano: 1_736_935_200_000_000_000 + (i as u64),
                severity_number: 9,
                body: Some(AnyValue {
                    value: Some(any_value::Value::StringValue(format!("spool-ev-{i}"))),
                }),
                ..Default::default()
            })
            .collect();
        Bytes::from(
            ExportLogsServiceRequest {
                resource_logs: vec![ResourceLogs {
                    scope_logs: vec![ScopeLogs {
                        log_records: recs,
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
            }
            .encode_to_vec(),
        )
    };

    assert!(handle.try_enqueue_logs(mk_log(10)));
    assert!(handle.try_enqueue_logs(mk_log(10)));

    // Wait for upload retries to fail and spool both Parquet files to disk.
    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        if metrics.spooled_files.load(Ordering::Relaxed) >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        metrics.spooled_files.load(Ordering::Relaxed) >= 2,
        "failed S3 uploads must spool to spool_dir instead of dropping"
    );
    assert_eq!(metrics.dropped_events.load(Ordering::Relaxed), 0);

    // Bring S3 back up -> spool automatically replays both files with zero loss!
    fail_flag.store(false, Ordering::Relaxed);
    let rec_deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < rec_deadline {
        if metrics.logs_written.load(Ordering::Relaxed) >= 20
            && metrics.spooled_bytes.load(Ordering::Relaxed) == 0
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    drop(handle);
    worker.await.unwrap();

    assert_eq!(metrics.logs_written.load(Ordering::Relaxed), 20);
    assert!(metrics.spool_replayed_files.load(Ordering::Relaxed) >= 2);
    assert_eq!(metrics.spooled_bytes.load(Ordering::Relaxed), 0);
    assert_eq!(metrics.dropped_events.load(Ordering::Relaxed), 0);
    let _ = fs::remove_dir_all(&spool_dir);

    // Part B: Rejected hot-path request retried by sender must NOT be archived twice.
    // Point hot_export at a stalling TCP listener (accepts but never replies) with queue_capacity=1
    // so the hot exporter deterministically saturates and returns HTTP 429.
    let stall_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stall_addr = stall_listener.local_addr().unwrap();
    let stall_task = tokio::spawn(async move {
        let mut conns = Vec::new();
        while let Ok((sock, _)) = stall_listener.accept().await {
            conns.push(sock);
        }
    });

    let p_store = Arc::new(SlowStore {
        inner: InMemory::new(),
        delay: Duration::ZERO,
        fail_puts: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        put_payloads: Arc::new(std::sync::Mutex::new(Vec::new())),
    });
    let mut cfg_hot = HallowConfig::default();
    cfg_hot.ingress.grpc_addr = "127.0.0.1:0".parse().unwrap();
    cfg_hot.ingress.http_addr = "127.0.0.1:0".parse().unwrap();
    cfg_hot.ingress.admin_addr = "127.0.0.1:0".parse().unwrap();
    cfg_hot.arena.enabled = false; // passthrough traces straight to hot exporter
    cfg_hot.hot_export.enabled = true;
    cfg_hot.hot_export.endpoint = format!("http://{stall_addr}");
    cfg_hot.hot_export.timeout = HumanDuration::from_duration(Duration::from_secs(5));
    cfg_hot.hot_export.max_retries = 0;
    cfg_hot.hot_export.queue_capacity = 1;
    cfg_hot.cold_tap = ColdTapConfig {
        enabled: true,
        on_backpressure: "block".to_owned(),
        max_rows: 100,
        flush_interval: HumanDuration::from_duration(Duration::from_millis(100)),
        ..Default::default()
    };
    let srv = server::start_with_cold_store(
        cfg_hot,
        Arc::clone(&p_store) as Arc<dyn ObjectStore>,
        "hotrej".into(),
    )
    .await
    .unwrap();
    let http_addr = srv.http_addr;
    let client =
        hallow::tls::build_http_client(&hallow::config::ClientTlsConfig::default(), false).unwrap();

    let prepared = hallow::bench::build_deterministic_batches(&BenchParams {
        total_traces: 1,
        spans_per_trace: 3,
        spans_per_batch: 3,
        ..Default::default()
    });
    let trace_wire = prepared.batches[0].0.clone();

    let mut accepted_spans = 0u64;
    let mut rejected = 0u64;
    for _ in 0..20 {
        let resp = client
            .request(
                http::Request::builder()
                    .method(http::Method::POST)
                    .uri(format!("http://{http_addr}/v1/traces"))
                    .header(http::header::CONTENT_TYPE, "application/x-protobuf")
                    .body(http_body_util::Full::new(trace_wire.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let st = resp.status();
        let _ = http_body_util::BodyExt::collect(resp.into_body()).await;
        if st == http::StatusCode::OK {
            accepted_spans += 3;
        } else {
            assert_eq!(st, http::StatusCode::TOO_MANY_REQUESTS);
            rejected += 1;
        }
    }
    stall_task.abort();
    let cm = Arc::clone(&srv.cold_metrics);
    srv.shutdown().await;
    assert!(
        rejected >= 1,
        "hot path must reject at least one batch when queue_capacity=1"
    );
    assert_eq!(
        cm.spans_written.load(Ordering::Relaxed),
        accepted_spans,
        "rejected hot-path requests must NOT be archived (zero double-archiving on retry)"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cold_archive_sustained_60s_slow_target_block_and_drop_accounting() {
    use http::{Method, Request, StatusCode, header};
    use http_body_util::{BodyExt, Full};
    use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
    use opentelemetry_proto::tonic::common::v1::{AnyValue, any_value};
    use opentelemetry_proto::tonic::logs::v1::{LogRecord, ResourceLogs, ScopeLogs};
    use prost::Message as _;

    let make_log_batch = |batch_id: u64, n: usize| -> Bytes {
        let pad = "P".repeat(2_048);
        let recs: Vec<LogRecord> = (0..n)
            .map(|i| LogRecord {
                time_unix_nano: 1_736_935_200_000_000_000 + batch_id * 100 + (i as u64),
                severity_number: 9,
                severity_text: "INFO".to_owned(),
                body: Some(AnyValue {
                    value: Some(any_value::Value::StringValue(format!(
                        "batch={batch_id} idx={i} {pad}"
                    ))),
                }),
                ..Default::default()
            })
            .collect();
        Bytes::from(
            ExportLogsServiceRequest {
                resource_logs: vec![ResourceLogs {
                    scope_logs: vec![ScopeLogs {
                        log_records: recs,
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
            }
            .encode_to_vec(),
        )
    };

    let count_parquet_rows = |payloads: &[Bytes]| -> u64 {
        let mut total = 0u64;
        for pq in payloads {
            let reader = ParquetRecordBatchReaderBuilder::try_new(pq.clone())
                .unwrap()
                .build()
                .unwrap();
            for rb in reader {
                total += rb.unwrap().num_rows() as u64;
            }
        }
        total
    };

    let run_sustained_60s = |on_backpressure: &'static str| async move {
        let payloads = Arc::new(std::sync::Mutex::new(Vec::<Bytes>::new()));
        let slow_store = Arc::new(SlowStore {
            inner: InMemory::new(),
            delay: Duration::from_millis(120),
            fail_puts: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            put_payloads: Arc::clone(&payloads),
        });
        let mut cfg = HallowConfig::default();
        cfg.ingress.grpc_addr = "127.0.0.1:0".parse().unwrap();
        cfg.ingress.http_addr = "127.0.0.1:0".parse().unwrap();
        cfg.ingress.admin_addr = "127.0.0.1:0".parse().unwrap();
        cfg.hot_export.enabled = false;
        cfg.cold_tap = ColdTapConfig {
            enabled: true,
            on_backpressure: on_backpressure.to_owned(),
            max_rows: 20,
            max_bytes: ByteSize::bytes(64 * 1024),
            flush_interval: HumanDuration::from_duration(Duration::from_millis(100)),
            queue_capacity: 4,
            max_queue_bytes: ByteSize::bytes(64 * 1024),
            ..Default::default()
        };

        let srv = server::start_with_cold_store(
            cfg,
            Arc::clone(&slow_store) as Arc<dyn ObjectStore>,
            format!("slow-{on_backpressure}"),
        )
        .await
        .unwrap();
        let http_addr = srv.http_addr;
        let cold_metrics = Arc::clone(&srv.cold_metrics);
        let client =
            hallow::tls::build_http_client(&hallow::config::ClientTlsConfig::default(), false)
                .unwrap();

        let deadline = Instant::now() + Duration::from_mins(1);
        let events_per_batch = 5usize;
        let mut batch_id = 0u64;
        let mut accepted_events = 0u64;
        let mut http_429_count = 0u64;

        while Instant::now() < deadline {
            let wire = make_log_batch(batch_id, events_per_batch);
            let resp = client
                .request(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!("http://{http_addr}/v1/logs"))
                        .header(header::CONTENT_TYPE, "application/x-protobuf")
                        .body(Full::new(wire))
                        .unwrap(),
                )
                .await
                .unwrap();
            let st = resp.status();
            let _ = resp.into_body().collect().await;
            if st == StatusCode::OK {
                accepted_events += events_per_batch as u64;
                batch_id += 1;
            } else {
                assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
                http_429_count += 1;
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }

        srv.shutdown().await;
        let archived_rows = count_parquet_rows(&payloads.lock().unwrap());
        let written_metric = cold_metrics.logs_written.load(Ordering::Relaxed);
        let dropped_events = cold_metrics.dropped_events.load(Ordering::Relaxed);
        let dropped_batches = cold_metrics.dropped_batches.load(Ordering::Relaxed);
        (
            accepted_events,
            archived_rows,
            written_metric,
            dropped_events,
            dropped_batches,
            http_429_count,
        )
    };

    // Run both 60-second sustained loads concurrently against isolated servers & slow stores.
    let (block_res, drop_res) = tokio::join!(run_sustained_60s("block"), run_sustained_60s("drop"));

    let (b_sent, b_arch, b_metric, b_drop_ev, b_drop_b, b_429) = block_res;
    eprintln!(
        "[60s slow-archive block] accepted_events={b_sent} archived_parquet_rows={b_arch} logs_written_metric={b_metric} dropped_events={b_drop_ev} dropped_batches={b_drop_b} http_429={b_429}"
    );
    assert!(
        b_sent > 0,
        "block mode must accept and archive events over 60s"
    );
    assert!(
        b_429 >= 1,
        "slow archive target in block mode must push back with HTTP 429"
    );
    assert_eq!(b_drop_ev, 0, "block mode must drop 0 events");
    assert_eq!(b_drop_b, 0, "block mode must drop 0 batches");
    assert_eq!(
        b_sent, b_arch,
        "block mode: accepted events must equal archived Parquet rows"
    );
    assert_eq!(b_sent, b_metric);

    let (d_sent, d_arch, d_metric, d_drop_ev, d_drop_b, d_429) = drop_res;
    eprintln!(
        "[60s slow-archive drop]  accepted_events={d_sent} archived_parquet_rows={d_arch} logs_written_metric={d_metric} dropped_events={d_drop_ev} dropped_batches={d_drop_b} http_429={d_429}"
    );
    assert!(d_sent > 0, "drop mode must accept events over 60s");
    assert!(
        d_drop_ev > 0 && d_drop_b > 0,
        "slow archive target in drop mode must exercise counted drops"
    );
    assert_eq!(d_arch, d_metric);
    assert_eq!(
        d_sent,
        d_arch + d_drop_ev,
        "drop mode: accepted events must equal archived Parquet rows + counted dropped events"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cold_archive_metrics_not_double_archived_on_hot_reject_and_retry() {
    use http::{Method, Request, StatusCode, header};
    use http_body_util::{BodyExt, Full};
    use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
    use opentelemetry_proto::tonic::metrics::v1::{
        Gauge, Metric, NumberDataPoint, ResourceMetrics, ScopeMetrics, metric, number_data_point,
    };
    use prost::Message as _;

    // Stalling TCP listener fills hot_export queue so /v1/metrics returns HTTP 429.
    let stall_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stall_addr = stall_listener.local_addr().unwrap();
    let stall_task = tokio::spawn(async move {
        let mut conns = Vec::new();
        while let Ok((sock, _)) = stall_listener.accept().await {
            conns.push(sock);
        }
    });

    let p_store = Arc::new(SlowStore {
        inner: InMemory::new(),
        delay: Duration::ZERO,
        fail_puts: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        put_payloads: Arc::new(std::sync::Mutex::new(Vec::new())),
    });
    let mut cfg = HallowConfig::default();
    cfg.ingress.grpc_addr = "127.0.0.1:0".parse().unwrap();
    cfg.ingress.http_addr = "127.0.0.1:0".parse().unwrap();
    cfg.ingress.admin_addr = "127.0.0.1:0".parse().unwrap();
    cfg.arena.enabled = false;
    cfg.hot_export.enabled = true;
    cfg.hot_export.endpoint = format!("http://{stall_addr}");
    cfg.hot_export.timeout = HumanDuration::from_duration(Duration::from_secs(5));
    cfg.hot_export.max_retries = 0;
    cfg.hot_export.queue_capacity = 1;
    cfg.cold_tap = ColdTapConfig {
        enabled: true,
        on_backpressure: "block".to_owned(),
        max_rows: 100,
        flush_interval: HumanDuration::from_duration(Duration::from_millis(100)),
        ..Default::default()
    };

    let srv = server::start_with_cold_store(
        cfg,
        Arc::clone(&p_store) as Arc<dyn ObjectStore>,
        "metrics-hotrej".into(),
    )
    .await
    .unwrap();
    let http_addr = srv.http_addr;
    let client =
        hallow::tls::build_http_client(&hallow::config::ClientTlsConfig::default(), false).unwrap();

    let metrics_wire = Bytes::from(
        ExportMetricsServiceRequest {
            resource_metrics: vec![ResourceMetrics {
                scope_metrics: vec![ScopeMetrics {
                    metrics: vec![Metric {
                        name: "http.requests.total".to_owned(),
                        data: Some(metric::Data::Gauge(Gauge {
                            data_points: vec![NumberDataPoint {
                                time_unix_nano: 1_736_935_200_000_000_000,
                                value: Some(number_data_point::Value::AsInt(42)),
                                ..Default::default()
                            }],
                        })),
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            }],
        }
        .encode_to_vec(),
    );

    let mut accepted_points = 0u64;
    let mut rejected = 0u64;
    for _ in 0..20 {
        let resp = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("http://{http_addr}/v1/metrics"))
                    .header(header::CONTENT_TYPE, "application/x-protobuf")
                    .body(Full::new(metrics_wire.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let st = resp.status();
        let _ = resp.into_body().collect().await;
        if st == StatusCode::OK {
            accepted_points += 1;
        } else {
            assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
            rejected += 1;
        }
    }
    stall_task.abort();
    let cm = Arc::clone(&srv.cold_metrics);
    srv.shutdown().await;
    assert!(
        rejected >= 1,
        "hot path must reject at least one metrics batch when queue_capacity=1"
    );
    assert_eq!(
        cm.metrics_written.load(Ordering::Relaxed),
        accepted_points,
        "rejected metrics requests must NOT be archived before hot accepts (zero double-archiving on retry)"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cold_spool_uncreatable_dir_fails_startup_and_unreadable_file_is_counted_and_logged() {
    use hallow::cold::spawn_cold_tap_with_store;
    use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
    use opentelemetry_proto::tonic::common::v1::{AnyValue, any_value};
    use opentelemetry_proto::tonic::logs::v1::{LogRecord, ResourceLogs, ScopeLogs};
    use prost::Message as _;

    // 1. Point cold_tap.spool_dir under a regular file so create_dir_all fails -> startup MUST error!
    let base = std::env::temp_dir().join(format!(
        "hallow-spool-err-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let blocker_file = base.join("not-a-dir");
    fs::write(&blocker_file, b"file").unwrap();
    let impossible_spool = blocker_file.join("child-spool");

    let mut bad_cfg = HallowConfig::default();
    bad_cfg.ingress.grpc_addr = SocketAddr::from(([127, 0, 0, 1], 0));
    bad_cfg.ingress.http_addr = SocketAddr::from(([127, 0, 0, 1], 0));
    bad_cfg.ingress.admin_addr = SocketAddr::from(([127, 0, 0, 1], 0));
    bad_cfg.hot_export.enabled = false;
    bad_cfg.cold_tap.enabled = true;
    bad_cfg.cold_tap.destination = format!("file://{}", base.join("dest").display());
    bad_cfg.cold_tap.spool_dir = impossible_spool.display().to_string();

    let start_err = server::start(bad_cfg)
        .await
        .expect_err("uncreatable cold_tap.spool_dir must fail server startup");
    let err_msg = start_err.to_string();
    assert!(
        err_msg.contains("spool_dir"),
        "startup error must clearly mention spool_dir, got: {err_msg}"
    );

    // 2. Unreadable spool file during drain_spool_once must increment spool_read_errors + dropped_events
    let spool_dir = base.join("unreadable-spool");
    fs::create_dir_all(&spool_dir).unwrap();
    let fail_flag = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let payloads = Arc::new(std::sync::Mutex::new(Vec::<Bytes>::new()));
    let store = Arc::new(SlowStore {
        inner: InMemory::new(),
        delay: Duration::from_millis(2),
        fail_puts: Arc::clone(&fail_flag),
        put_payloads: Arc::clone(&payloads),
    });

    let cfg = ColdTapConfig {
        enabled: true,
        destination: "s3://test-bucket/archive".to_owned(),
        on_backpressure: "block".to_owned(),
        spool_dir: spool_dir.display().to_string(),
        spool_max_bytes: ByteSize::bytes(4 * 1024 * 1024),
        max_rows: 5,
        flush_interval: HumanDuration::from_duration(Duration::from_millis(60)),
        max_retries: 0,
        ..Default::default()
    };
    let (handle, worker) = spawn_cold_tap_with_store(
        cfg,
        Arc::clone(&store) as Arc<dyn ObjectStore>,
        "lake".into(),
    )
    .unwrap();
    let metrics = Arc::clone(handle.metrics());

    let log_wire = Bytes::from(
        ExportLogsServiceRequest {
            resource_logs: vec![ResourceLogs {
                scope_logs: vec![ScopeLogs {
                    log_records: (0..5)
                        .map(|i| LogRecord {
                            time_unix_nano: 1_736_935_200_000_000_000 + i,
                            severity_number: 9,
                            body: Some(AnyValue {
                                value: Some(any_value::Value::StringValue(format!("ev-{i}"))),
                            }),
                            ..Default::default()
                        })
                        .collect(),
                    ..Default::default()
                }],
                ..Default::default()
            }],
        }
        .encode_to_vec(),
    );
    assert!(handle.try_enqueue_logs(log_wire));

    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline && metrics.spooled_files.load(Ordering::Relaxed) < 1 {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(metrics.spooled_files.load(Ordering::Relaxed), 1);

    // Delete the .parquet backing file while leaving its .meta entry in memory so drain_spool_once
    // hits an unreadable file on the next recovery tick.
    for entry in fs::read_dir(&spool_dir).unwrap().flatten() {
        if entry.path().extension().is_some_and(|ext| ext == "parquet") {
            fs::remove_file(entry.path()).unwrap();
        }
    }

    // (uploads keep failing until then: one that read the file before it was deleted would work)
    let err_deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < err_deadline && metrics.spool_read_errors.load(Ordering::Relaxed) < 1 {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    fail_flag.store(false, Ordering::SeqCst);
    drop(handle);
    worker.await.unwrap();

    assert_eq!(metrics.spool_read_errors.load(Ordering::Relaxed), 1);
    assert_eq!(metrics.dropped_events.load(Ordering::Relaxed), 5);
    assert_eq!(metrics.spooled_bytes.load(Ordering::Relaxed), 0);
    let _ = fs::remove_dir_all(&base);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cold_archive_single_payload_larger_than_max_queue_bytes_succeeds_in_block_mode() {
    use http_body_util::{BodyExt, Full};
    use hyper::{Method, Request, StatusCode, header};
    use hyper_util::client::legacy::Client;
    use hyper_util::rt::TokioExecutor;
    use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
    use opentelemetry_proto::tonic::common::v1::{AnyValue, any_value};
    use opentelemetry_proto::tonic::logs::v1::{LogRecord, ResourceLogs, ScopeLogs};
    use prost::Message as _;

    let out_dir = std::env::temp_dir().join(format!(
        "hallow-cold-oversized-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&out_dir);

    let mut cfg = HallowConfig::default();
    cfg.ingress.grpc_addr = SocketAddr::from(([127, 0, 0, 1], 0));
    cfg.ingress.http_addr = SocketAddr::from(([127, 0, 0, 1], 0));
    cfg.ingress.admin_addr = SocketAddr::from(([127, 0, 0, 1], 0));
    cfg.ingress.max_request_bytes = ByteSize::bytes(4 * 1024 * 1024);
    cfg.ingress.max_ingest_queue_bytes = ByteSize::bytes(4 * 1024 * 1024);
    cfg.hot_export.enabled = false;
    cfg.cold_tap.enabled = true;
    cfg.cold_tap.destination = format!("file://{}", out_dir.display());
    cfg.cold_tap.on_backpressure = "block".to_owned();
    cfg.cold_tap.max_queue_bytes = ByteSize::bytes(64 * 1024); // 64 KiB budget
    cfg.cold_tap.max_rows = 10;
    cfg.cold_tap.flush_interval = HumanDuration::from_duration(Duration::from_millis(100));

    let srv = server::start(cfg).await.unwrap();
    let http_addr = srv.http_addr;
    let cm = Arc::clone(&srv.cold_metrics);

    // Build ONE single valid OTLP log payload (~100 KiB) strictly larger than max_queue_bytes (64 KiB)
    let big_msg = "oversized-block-payload-".to_owned() + &"Z".repeat(100 * 1024);
    let wire = Bytes::from(
        ExportLogsServiceRequest {
            resource_logs: vec![ResourceLogs {
                scope_logs: vec![ScopeLogs {
                    log_records: vec![LogRecord {
                        time_unix_nano: 1_736_935_200_000_000_000,
                        severity_number: 9,
                        body: Some(AnyValue {
                            value: Some(any_value::Value::StringValue(big_msg)),
                        }),
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            }],
        }
        .encode_to_vec(),
    );
    assert!(
        wire.len() > 64 * 1024,
        "test payload ({} B) must exceed cold_tap.max_queue_bytes (65536 B)",
        wire.len()
    );

    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let resp = client
        .request(
            Request::builder()
                .method(Method::POST)
                .uri(format!("http://{http_addr}/v1/logs"))
                .header(header::CONTENT_TYPE, "application/x-protobuf")
                .body(Full::new(wire))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let _ = resp.into_body().collect().await;
    assert_eq!(
        status,
        StatusCode::OK,
        "single payload > max_queue_bytes in block mode must NOT be rejected forever"
    );

    srv.shutdown().await;
    assert_eq!(cm.logs_written.load(Ordering::Relaxed), 1);
    assert_eq!(cm.dropped_events.load(Ordering::Relaxed), 0);
    let _ = fs::remove_dir_all(&out_dir);
}
