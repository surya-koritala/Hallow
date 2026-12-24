//! Streaming Apache Arrow `RecordBatch` span builder and Zstd-compressed
//! Parquet cold archival sink supporting local disk (`file://`) and AWS S3 /
//! Cloudflare R2 / `MinIO` (`s3://`) via `object_store`.
//!
//! Strictly decoupled from the hot OTLP ingest & tail-sampling path: raw wire `Bytes` are
//! handed off via zero-copy refcount clone under a hard byte-budget semaphore so slow disk
//! or S3 flushes NEVER stall hot OTLP ingestion or cause OOM.

use crate::config::{ColdTapConfig, LogLevel};
use crate::obslog::RateLimitedLog;
use crate::wire::{LogRecordView, SpanView, scan_export_logs_request, scan_export_trace_request};
use arrow_array::RecordBatch;
use arrow_array::builder::{
    BinaryBuilder, BinaryDictionaryBuilder, FixedSizeBinaryBuilder, Int8Builder, Int64Builder,
    StringBuilder, StringDictionaryBuilder, TimestampNanosecondBuilder, UInt8Builder,
    UInt16Builder,
};
use arrow_array::types::Int32Type;
use arrow_schema::{DataType, Field, Schema, SchemaRef, TimeUnit};
use bytes::Bytes;
use object_store::aws::AmazonS3Builder;
use object_store::azure::MicrosoftAzureBuilder;
use object_store::gcp::GoogleCloudStorageBuilder;
use object_store::local::LocalFileSystem;
use object_store::path::Path as ObjPath;
use object_store::{ObjectStore, ObjectStoreExt, PutPayload};
use parquet::arrow::ArrowWriter;
use parquet::basic::{Compression, ZstdLevel};
use parquet::file::properties::{EnabledStatistics, WriterProperties};
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::JoinHandle;

static COLD_FLUSH_FAIL_LOG: RateLimitedLog = RateLimitedLog::new();

/// Errors returned when building Arrow batches, encoding Parquet, or initializing/writing cold storage.
#[derive(Debug)]
pub enum ColdTapError {
    InvalidDestination(String),
    Arrow(String),
    Parquet(String),
    Store(String),
}

impl fmt::Display for ColdTapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDestination(msg) => write!(f, "invalid cold_tap destination: {msg}"),
            Self::Arrow(msg) => write!(f, "arrow batch error: {msg}"),
            Self::Parquet(msg) => write!(f, "parquet encoding error: {msg}"),
            Self::Store(msg) => write!(f, "object_store error: {msg}"),
        }
    }
}

impl std::error::Error for ColdTapError {}

/// Lock-free cold-tap metrics published via `/metrics`.
#[derive(Debug, Default)]
pub struct ColdTapMetrics {
    pub spans_written: AtomicU64,
    pub files_written: AtomicU64,
    pub logs_written: AtomicU64,
    pub log_files_written: AtomicU64,
    pub raw_bytes: AtomicU64,
    pub parquet_bytes: AtomicU64,
    pub dropped_batches: AtomicU64,
    pub failed_flushes: AtomicU64,
    pub retries: AtomicU64,
}

/// Canonical `DuckDB` / AWS Athena-friendly Arrow schema for 100% lossless raw OTLP logs.
pub fn log_arrow_schema() -> SchemaRef {
    Arc::new(Schema::new(vec![
        Field::new(
            "time_unix_nano",
            DataType::Timestamp(TimeUnit::Nanosecond, Some("UTC".into())),
            false,
        ),
        Field::new(
            "observed_time_unix_nano",
            DataType::Timestamp(TimeUnit::Nanosecond, Some("UTC".into())),
            false,
        ),
        Field::new("severity_number", DataType::UInt8, false),
        Field::new(
            "severity_text",
            DataType::Dictionary(Box::new(DataType::Int32), Box::new(DataType::Utf8)),
            false,
        ),
        Field::new(
            "service_name",
            DataType::Dictionary(Box::new(DataType::Int32), Box::new(DataType::Utf8)),
            false,
        ),
        Field::new("trace_id", DataType::Binary, true),
        Field::new("span_id", DataType::Binary, true),
        Field::new("body", DataType::Utf8, false),
        Field::new("raw_otlp_log", DataType::Binary, false),
    ]))
}

/// Streaming, bounded-memory Arrow `RecordBatch` builder for 100% of raw ingested OTLP logs.
pub struct LogArrowBatcher {
    schema: SchemaRef,
    max_rows: usize,
    max_bytes: usize,
    flush_interval: Duration,
    row_count: usize,
    approx_bytes: usize,
    first_log_at: Option<Instant>,
    min_ts_unix_ns: u64,
    time_unix_nano: TimestampNanosecondBuilder,
    observed_time_unix_nano: TimestampNanosecondBuilder,
    severity_number: UInt8Builder,
    severity_text: StringDictionaryBuilder<Int32Type>,
    service_name: StringDictionaryBuilder<Int32Type>,
    trace_id: BinaryBuilder,
    span_id: BinaryBuilder,
    body: StringBuilder,
    raw_otlp_log: BinaryBuilder,
}

impl fmt::Debug for LogArrowBatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LogArrowBatcher")
            .field("max_rows", &self.max_rows)
            .field("max_bytes", &self.max_bytes)
            .field("row_count", &self.row_count)
            .finish_non_exhaustive()
    }
}

impl LogArrowBatcher {
    /// Construct a new bounded Arrow log batcher sized cleanly to `max_rows` / `max_bytes`.
    pub fn new(max_rows: usize, max_bytes: usize, flush_interval: Duration) -> Self {
        let max_rows = max_rows.max(1);
        let max_bytes = max_bytes.max(1024);
        let cap = max_rows.clamp(1, 32_768);
        let data_cap = (max_bytes / 2).clamp(4096, 16 * 1024 * 1024);
        Self {
            schema: log_arrow_schema(),
            max_rows,
            max_bytes,
            flush_interval,
            row_count: 0,
            approx_bytes: 0,
            first_log_at: None,
            min_ts_unix_ns: 0,
            time_unix_nano: TimestampNanosecondBuilder::with_capacity(cap).with_timezone("UTC"),
            observed_time_unix_nano: TimestampNanosecondBuilder::with_capacity(cap)
                .with_timezone("UTC"),
            severity_number: UInt8Builder::with_capacity(cap),
            severity_text: StringDictionaryBuilder::with_capacity(cap, 32, 256),
            service_name: StringDictionaryBuilder::with_capacity(cap, 64, 1024),
            trace_id: BinaryBuilder::with_capacity(cap, cap * 4),
            span_id: BinaryBuilder::with_capacity(cap, cap * 2),
            body: StringBuilder::with_capacity(cap, data_cap),
            raw_otlp_log: BinaryBuilder::with_capacity(cap, data_cap),
        }
    }

    /// Re-initialize builders with exact steady-state capacities so subsequent batches avoid
    /// power-of-2 reallocation staircases (`128K -> 256K -> ... -> 16M`) that fragment allocators.
    fn reset_builders(&mut self) {
        let cap = self.max_rows.clamp(1, 32_768);
        let data_cap = (self.max_bytes / 2).clamp(4096, 16 * 1024 * 1024);
        self.time_unix_nano = TimestampNanosecondBuilder::with_capacity(cap).with_timezone("UTC");
        self.observed_time_unix_nano =
            TimestampNanosecondBuilder::with_capacity(cap).with_timezone("UTC");
        self.severity_number = UInt8Builder::with_capacity(cap);
        self.severity_text = StringDictionaryBuilder::with_capacity(cap, 32, 256);
        self.service_name = StringDictionaryBuilder::with_capacity(cap, 64, 1024);
        self.trace_id = BinaryBuilder::with_capacity(cap, cap * 4);
        self.span_id = BinaryBuilder::with_capacity(cap, cap * 2);
        self.body = StringBuilder::with_capacity(cap, data_cap);
        self.raw_otlp_log = BinaryBuilder::with_capacity(cap, data_cap);
    }

    /// Number of logs currently accumulated in this batch.
    #[inline]
    pub const fn row_count(&self) -> usize {
        self.row_count
    }

    /// Append one scanned OTLP `LogRecordView` into the columnar Arrow builders.
    pub fn push_log(&mut self, log: &LogRecordView<'_>, now: Instant) {
        let ts = if log.time_unix_nano > 0 {
            log.time_unix_nano
        } else {
            log.observed_time_unix_nano
        };
        if self.first_log_at.is_none() {
            self.first_log_at = Some(now);
            self.min_ts_unix_ns = ts;
        } else if ts > 0 && (self.min_ts_unix_ns == 0 || ts < self.min_ts_unix_ns) {
            self.min_ts_unix_ns = ts;
        }

        let ts_i64 = i64::try_from(log.time_unix_nano).unwrap_or(i64::MAX);
        let obs_i64 = i64::try_from(log.observed_time_unix_nano).unwrap_or(i64::MAX);
        self.time_unix_nano.append_value(ts_i64);
        self.observed_time_unix_nano.append_value(obs_i64);
        self.severity_number.append_value(log.severity_number);
        let sev_text = std::str::from_utf8(log.severity_text).unwrap_or("");
        self.severity_text.append_value(sev_text);
        let svc = std::str::from_utf8(log.service_name)
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown");
        self.service_name.append_value(svc);
        if log.trace_id.is_empty() {
            self.trace_id.append_null();
        } else {
            self.trace_id.append_value(log.trace_id);
        }
        if log.span_id.is_empty() {
            self.span_id.append_null();
        } else {
            self.span_id.append_value(log.span_id);
        }
        let body_lossy = String::from_utf8_lossy(log.body);
        self.body.append_value(body_lossy.as_ref());
        self.raw_otlp_log.append_value(log.raw_log_record);

        self.row_count += 1;
        self.approx_bytes += 48 + log.body.len() + log.raw_log_record.len();
    }

    /// Returns `true` when any flush trigger (`max_rows`, `max_bytes`, or `flush_interval`) fires.
    #[inline]
    pub fn should_flush(&self, now: Instant) -> bool {
        if self.row_count == 0 {
            return false;
        }
        if self.row_count >= self.max_rows || self.approx_bytes >= self.max_bytes {
            return true;
        }
        self.first_log_at
            .is_some_and(|first| now.saturating_duration_since(first) >= self.flush_interval)
    }

    /// Finish the current columnar log batch into an Apache Arrow `RecordBatch` and reset.
    ///
    /// # Errors
    /// Returns [`ColdTapError::Arrow`] if Arrow construction fails.
    pub fn finish_batch(
        &mut self,
        fallback_unix_ns: u64,
    ) -> Result<Option<FlushedSpanBatch>, ColdTapError> {
        if self.row_count == 0 {
            return Ok(None);
        }
        let rows = self.row_count;
        let raw_bytes = self.approx_bytes as u64;
        let partition_ns = if self.min_ts_unix_ns > 0 {
            self.min_ts_unix_ns
        } else {
            fallback_unix_ns
        };

        let columns: Vec<arrow_array::ArrayRef> = vec![
            Arc::new(self.time_unix_nano.finish()),
            Arc::new(self.observed_time_unix_nano.finish()),
            Arc::new(self.severity_number.finish()),
            Arc::new(self.severity_text.finish()),
            Arc::new(self.service_name.finish()),
            Arc::new(self.trace_id.finish()),
            Arc::new(self.span_id.finish()),
            Arc::new(self.body.finish()),
            Arc::new(self.raw_otlp_log.finish()),
        ];

        self.row_count = 0;
        self.approx_bytes = 0;
        self.first_log_at = None;
        self.min_ts_unix_ns = 0;
        self.reset_builders();

        let batch = RecordBatch::try_new(Arc::clone(&self.schema), columns)
            .map_err(|e| ColdTapError::Arrow(e.to_string()))?;
        Ok(Some(FlushedSpanBatch {
            batch,
            row_count: rows,
            raw_wire_bytes: raw_bytes,
            partition_unix_ns: partition_ns,
        }))
    }
}

/// Canonical `DuckDB` / AWS Athena-friendly Arrow schema for 100% lossless raw OTLP spans.
pub fn span_arrow_schema() -> SchemaRef {
    Arc::new(Schema::new(vec![
        Field::new("trace_id", DataType::FixedSizeBinary(16), false),
        Field::new("span_id", DataType::FixedSizeBinary(8), false),
        Field::new("parent_span_id", DataType::Binary, true),
        Field::new(
            "service_name",
            DataType::Dictionary(Box::new(DataType::Int32), Box::new(DataType::Utf8)),
            false,
        ),
        Field::new(
            "span_name",
            DataType::Dictionary(Box::new(DataType::Int32), Box::new(DataType::Utf8)),
            false,
        ),
        Field::new(
            "start_time_unix_nano",
            DataType::Timestamp(TimeUnit::Nanosecond, Some("UTC".into())),
            false,
        ),
        Field::new("duration_ns", DataType::Int64, false),
        Field::new("status_code", DataType::Int8, false),
        Field::new("span_kind", DataType::Int8, false),
        Field::new("http_status_code", DataType::UInt16, true),
        Field::new(
            "raw_resource",
            DataType::Dictionary(Box::new(DataType::Int32), Box::new(DataType::Binary)),
            true,
        ),
        Field::new("raw_otlp_span", DataType::Binary, false),
    ]))
}

/// Completed columnar Arrow batch ready for Zstd Parquet encoding.
#[derive(Debug)]
pub struct FlushedSpanBatch {
    pub batch: RecordBatch,
    pub row_count: usize,
    pub raw_wire_bytes: u64,
    pub partition_unix_ns: u64,
}

/// Streaming, bounded-memory Arrow `RecordBatch` builder for 100% of raw ingested OTLP spans.
pub struct SpanArrowBatcher {
    schema: SchemaRef,
    max_rows: usize,
    max_bytes: usize,
    flush_interval: Duration,
    row_count: usize,
    approx_bytes: usize,
    first_span_at: Option<Instant>,
    min_start_unix_ns: u64,
    trace_id: FixedSizeBinaryBuilder,
    span_id: FixedSizeBinaryBuilder,
    parent_span_id: BinaryBuilder,
    service_name: StringDictionaryBuilder<Int32Type>,
    span_name: StringDictionaryBuilder<Int32Type>,
    start_time_unix_nano: TimestampNanosecondBuilder,
    duration_ns: Int64Builder,
    status_code: Int8Builder,
    span_kind: Int8Builder,
    http_status_code: UInt16Builder,
    raw_resource: BinaryDictionaryBuilder<Int32Type>,
    raw_otlp_span: BinaryBuilder,
}

impl fmt::Debug for SpanArrowBatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpanArrowBatcher")
            .field("max_rows", &self.max_rows)
            .field("max_bytes", &self.max_bytes)
            .field("row_count", &self.row_count)
            .field("approx_bytes", &self.approx_bytes)
            .finish_non_exhaustive()
    }
}

impl SpanArrowBatcher {
    /// Construct a new bounded Arrow batcher sized cleanly to `max_rows` / `max_bytes`.
    pub fn new(max_rows: usize, max_bytes: usize, flush_interval: Duration) -> Self {
        let max_rows = max_rows.max(1);
        let max_bytes = max_bytes.max(1024);
        let cap = max_rows.clamp(1, 32_768);
        let span_data_cap = max_bytes.clamp(4096, 32 * 1024 * 1024);
        let schema = span_arrow_schema();
        Self {
            schema,
            max_rows,
            max_bytes,
            flush_interval,
            row_count: 0,
            approx_bytes: 0,
            first_span_at: None,
            min_start_unix_ns: 0,
            trace_id: FixedSizeBinaryBuilder::with_capacity(cap, 16),
            span_id: FixedSizeBinaryBuilder::with_capacity(cap, 8),
            parent_span_id: BinaryBuilder::with_capacity(cap, cap * 4),
            service_name: StringDictionaryBuilder::with_capacity(cap, 64, 1024),
            span_name: StringDictionaryBuilder::with_capacity(cap, 256, 4096),
            start_time_unix_nano: TimestampNanosecondBuilder::with_capacity(cap)
                .with_timezone("UTC"),
            duration_ns: Int64Builder::with_capacity(cap),
            status_code: Int8Builder::with_capacity(cap),
            span_kind: Int8Builder::with_capacity(cap),
            http_status_code: UInt16Builder::with_capacity(cap),
            raw_resource: BinaryDictionaryBuilder::with_capacity(cap, 64, 4096),
            raw_otlp_span: BinaryBuilder::with_capacity(cap, span_data_cap),
        }
    }

    /// Re-initialize builders at exact steady-state capacity so every flush reuses fixed block sizes.
    fn reset_builders(&mut self) {
        let cap = self.max_rows.clamp(1, 32_768);
        let span_data_cap = self.max_bytes.clamp(4096, 32 * 1024 * 1024);
        self.trace_id = FixedSizeBinaryBuilder::with_capacity(cap, 16);
        self.span_id = FixedSizeBinaryBuilder::with_capacity(cap, 8);
        self.parent_span_id = BinaryBuilder::with_capacity(cap, cap * 4);
        self.service_name = StringDictionaryBuilder::with_capacity(cap, 64, 1024);
        self.span_name = StringDictionaryBuilder::with_capacity(cap, 256, 4096);
        self.start_time_unix_nano =
            TimestampNanosecondBuilder::with_capacity(cap).with_timezone("UTC");
        self.duration_ns = Int64Builder::with_capacity(cap);
        self.status_code = Int8Builder::with_capacity(cap);
        self.span_kind = Int8Builder::with_capacity(cap);
        self.http_status_code = UInt16Builder::with_capacity(cap);
        self.raw_resource = BinaryDictionaryBuilder::with_capacity(cap, 64, 4096);
        self.raw_otlp_span = BinaryBuilder::with_capacity(cap, span_data_cap);
    }

    /// Number of spans currently accumulated in this batch.
    #[inline]
    pub const fn row_count(&self) -> usize {
        self.row_count
    }

    /// Approximate raw byte volume currently accumulated in this batch.
    #[inline]
    pub const fn approx_bytes(&self) -> usize {
        self.approx_bytes
    }

    /// Append a zero-copy [`SpanView`] into the columnar Arrow builders.
    ///
    /// # Errors
    /// Returns [`ColdTapError::Arrow`] only if a fixed-size binary invariant fails (unreachable for valid `SpanView`).
    pub fn push_span(&mut self, span: &SpanView<'_>, now: Instant) -> Result<(), ColdTapError> {
        if self.first_span_at.is_none() {
            self.first_span_at = Some(now);
        }
        if span.start_time_unix_nano > 0
            && (self.min_start_unix_ns == 0 || span.start_time_unix_nano < self.min_start_unix_ns)
        {
            self.min_start_unix_ns = span.start_time_unix_nano;
        }

        self.trace_id
            .append_value(span.trace_id)
            .map_err(|e| ColdTapError::Arrow(e.to_string()))?;
        self.span_id
            .append_value(span.span_id)
            .map_err(|e| ColdTapError::Arrow(e.to_string()))?;

        if span.parent_span_id.is_empty() {
            self.parent_span_id.append_null();
        } else {
            self.parent_span_id.append_value(span.parent_span_id);
        }

        let svc = std::str::from_utf8(span.service_name)
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown");
        self.service_name.append_value(svc);

        let op = std::str::from_utf8(span.span_name)
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown");
        self.span_name.append_value(op);

        let start_i64 = i64::try_from(span.start_time_unix_nano).unwrap_or(i64::MAX);
        self.start_time_unix_nano.append_value(start_i64);

        let elapsed_ns = span
            .end_time_unix_nano
            .saturating_sub(span.start_time_unix_nano);
        let duration_signed = i64::try_from(elapsed_ns).unwrap_or(i64::MAX);
        self.duration_ns.append_value(duration_signed);

        #[allow(clippy::cast_possible_wrap)]
        {
            self.status_code.append_value(span.status_code as i8);
            self.span_kind.append_value(span.kind as i8);
        }

        match span.http_status_code {
            Some(code) => self.http_status_code.append_value(code),
            None => self.http_status_code.append_null(),
        }

        if span.raw_resource.is_empty() {
            self.raw_resource.append_null();
        } else {
            self.raw_resource.append_value(span.raw_resource);
        }
        self.raw_otlp_span.append_value(span.raw_span);

        self.row_count += 1;
        // Count the actual raw OTLP span + resource wire footprint for accurate byte-threshold flushing
        // and honest raw-to-Parquet compression accounting.
        self.approx_bytes = self
            .approx_bytes
            .saturating_add(span.raw_span.len() + span.raw_resource.len());
        Ok(())
    }

    /// Returns `true` when any flush trigger (`max_rows`, `max_bytes`, or `flush_interval`) has fired.
    pub fn should_flush(&self, now: Instant) -> bool {
        if self.row_count == 0 {
            return false;
        }
        if self.row_count >= self.max_rows || self.approx_bytes >= self.max_bytes {
            return true;
        }
        self.first_span_at
            .is_some_and(|t0| now.saturating_duration_since(t0) >= self.flush_interval)
    }

    /// Finalize accumulated rows into a typed Arrow [`RecordBatch`] and reset the batcher cleanly.
    ///
    /// # Errors
    /// Returns [`ColdTapError::Arrow`] if Arrow `RecordBatch` assembly fails.
    pub fn finish_batch(
        &mut self,
        fallback_unix_ns: u64,
    ) -> Result<Option<FlushedSpanBatch>, ColdTapError> {
        if self.row_count == 0 {
            return Ok(None);
        }
        let rows = self.row_count;
        let raw_bytes = self.approx_bytes as u64;
        let part_ns = if self.min_start_unix_ns > 0 {
            self.min_start_unix_ns
        } else {
            fallback_unix_ns
        };

        let batch = RecordBatch::try_new(
            Arc::clone(&self.schema),
            vec![
                Arc::new(self.trace_id.finish()),
                Arc::new(self.span_id.finish()),
                Arc::new(self.parent_span_id.finish()),
                Arc::new(self.service_name.finish()),
                Arc::new(self.span_name.finish()),
                Arc::new(self.start_time_unix_nano.finish()),
                Arc::new(self.duration_ns.finish()),
                Arc::new(self.status_code.finish()),
                Arc::new(self.span_kind.finish()),
                Arc::new(self.http_status_code.finish()),
                Arc::new(self.raw_resource.finish()),
                Arc::new(self.raw_otlp_span.finish()),
            ],
        )
        .map_err(|e| ColdTapError::Arrow(e.to_string()))?;

        self.row_count = 0;
        self.approx_bytes = 0;
        self.first_span_at = None;
        self.min_start_unix_ns = 0;
        self.reset_builders();

        Ok(Some(FlushedSpanBatch {
            batch,
            row_count: rows,
            raw_wire_bytes: raw_bytes,
            partition_unix_ns: part_ns,
        }))
    }
}

/// Encode an Arrow [`RecordBatch`] into a Zstd-compressed Parquet byte buffer with dictionary
/// encoding and page-level min/max statistics for `DuckDB` / AWS Athena predicate pushdown.
///
/// # Errors
/// Returns [`ColdTapError::Parquet`] if the Zstd level is invalid or Parquet serialization fails.
pub fn encode_parquet_zstd(batch: &RecordBatch, zstd_level: i32) -> Result<Bytes, ColdTapError> {
    let mut out = Vec::with_capacity((batch.get_array_memory_size() / 4).max(4096));
    encode_parquet_zstd_into(batch, zstd_level, &mut out)?;
    Ok(Bytes::from(out))
}

fn encode_parquet_zstd_into(
    batch: &RecordBatch,
    zstd_level: i32,
    out: &mut Vec<u8>,
) -> Result<(), ColdTapError> {
    let level = ZstdLevel::try_new(zstd_level).map_err(|e| ColdTapError::Parquet(e.to_string()))?;
    let props = WriterProperties::builder()
        .set_compression(Compression::ZSTD(level))
        .set_dictionary_enabled(true)
        .set_statistics_enabled(EnabledStatistics::Page)
        .set_max_row_group_row_count(Some(batch.num_rows().max(1)))
        .build();

    out.clear();
    let mut writer = ArrowWriter::try_new(&mut *out, batch.schema(), Some(props))
        .map_err(|e| ColdTapError::Parquet(e.to_string()))?;
    writer
        .write(batch)
        .map_err(|e| ColdTapError::Parquet(e.to_string()))?;
    writer
        .close()
        .map_err(|e| ColdTapError::Parquet(e.to_string()))?;
    Ok(())
}

/// Format Hive/Athena UTC time-partitioned Parquet object key for traces:
/// `[<prefix>/]traces/year=YYYY/month=MM/day=DD/hour=HH/<node_id>-<unix_ms>-<seq:06>.parquet`.
pub fn format_partition_key(
    prefix: &str,
    node_id: &str,
    partition_unix_ns: u64,
    write_unix_ms: u64,
    seq: u64,
) -> String {
    format_signal_partition_key(
        prefix,
        "traces",
        node_id,
        partition_unix_ns,
        write_unix_ms,
        seq,
    )
}

/// Format Hive/Athena UTC time-partitioned Parquet object key for any signal directory (`traces` | `logs`):
/// `[<prefix>/]<signal_dir>/year=YYYY/month=MM/day=DD/hour=HH/<node_id>-<unix_ms>-<seq:06>.parquet`.
pub fn format_signal_partition_key(
    prefix: &str,
    signal_dir: &str,
    node_id: &str,
    partition_unix_ns: u64,
    write_unix_ms: u64,
    seq: u64,
) -> String {
    let unix_secs = partition_unix_ns / 1_000_000_000;
    let (year, month, day, hour) = unix_secs_to_utc_ymdh(unix_secs);
    let clean_prefix = prefix.trim_matches('/');
    if clean_prefix.is_empty() {
        format!(
            "{signal_dir}/year={year:04}/month={month:02}/day={day:02}/hour={hour:02}/{node_id}-{write_unix_ms}-{seq:06}.parquet"
        )
    } else {
        format!(
            "{clean_prefix}/{signal_dir}/year={year:04}/month={month:02}/day={day:02}/hour={hour:02}/{node_id}-{write_unix_ms}-{seq:06}.parquet"
        )
    }
}

/// Howard Hinnant's exact civil-from-days algorithm converting Unix seconds to UTC `(Y, M, D, H)`.
#[allow(
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::cast_possible_truncation
)]
fn unix_secs_to_utc_ymdh(unix_secs: u64) -> (i64, u32, u32, u32) {
    let days = (unix_secs / 86_400) as i64;
    let hour = ((unix_secs % 86_400) / 3_600) as u32;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32, hour)
}

/// Build a uniform `object_store` backend and relative key prefix from [`ColdTapConfig`].
///
/// Supports:
/// - `file:///abs/path` -> `LocalFileSystem` (automatically creates root directory)
/// - `s3://bucket[/prefix]` -> `AmazonS3Builder::from_env()` (supports IAM roles, AWS creds, R2/MinIO endpoint)
///
/// # Errors
/// Returns [`ColdTapError`] if the URI is invalid or the underlying store fails initialization.
pub fn build_object_store(
    cfg: &ColdTapConfig,
) -> Result<(Arc<dyn ObjectStore>, String), ColdTapError> {
    let dest = cfg.destination.trim();
    if let Some(raw_path) = dest.strip_prefix("file://") {
        let dir = PathBuf::from(raw_path);
        std::fs::create_dir_all(&dir)
            .map_err(|e| ColdTapError::Store(format!("create_dir_all({}): {e}", dir.display())))?;
        let fs = LocalFileSystem::new_with_prefix(&dir)
            .map_err(|e| ColdTapError::Store(e.to_string()))?;
        return Ok((Arc::new(fs), String::new()));
    }

    if let Some(rest) = dest.strip_prefix("s3://") {
        let mut parts = rest.splitn(2, '/');
        let bucket = parts.next().unwrap_or("");
        let prefix = parts.next().unwrap_or("").trim_matches('/').to_owned();
        if bucket.len() < 3 {
            return Err(ColdTapError::InvalidDestination(format!(
                "missing valid S3 bucket name in '{dest}'"
            )));
        }

        let mut builder = AmazonS3Builder::from_env().with_bucket_name(bucket);
        if !cfg.region.trim().is_empty() {
            builder = builder.with_region(cfg.region.trim());
        }
        if !cfg.endpoint.trim().is_empty() {
            builder = builder.with_endpoint(cfg.endpoint.trim());
        }
        if cfg.allow_http {
            builder = builder.with_allow_http(true);
        }
        let s3 = builder
            .build()
            .map_err(|e| ColdTapError::Store(e.to_string()))?;
        return Ok((Arc::new(s3), prefix));
    }

    if let Some(rest) = dest.strip_prefix("gs://") {
        let mut parts = rest.splitn(2, '/');
        let bucket = parts.next().unwrap_or("");
        let prefix = parts.next().unwrap_or("").trim_matches('/').to_owned();
        if bucket.len() < 3 {
            return Err(ColdTapError::InvalidDestination(format!(
                "missing valid GCS bucket name in '{dest}'"
            )));
        }
        let mut builder = GoogleCloudStorageBuilder::from_env().with_bucket_name(bucket);
        if !cfg.endpoint.trim().is_empty() {
            builder = builder.with_url(cfg.endpoint.trim());
        }
        let gcs = builder
            .build()
            .map_err(|e| ColdTapError::Store(e.to_string()))?;
        return Ok((Arc::new(gcs), prefix));
    }

    if let Some(rest) = dest.strip_prefix("az://") {
        let mut parts = rest.splitn(2, '/');
        let container = parts.next().unwrap_or("");
        let prefix = parts.next().unwrap_or("").trim_matches('/').to_owned();
        if container.len() < 3 {
            return Err(ColdTapError::InvalidDestination(format!(
                "missing valid Azure container name in '{dest}'"
            )));
        }
        let mut builder = MicrosoftAzureBuilder::from_env().with_container_name(container);
        if !cfg.endpoint.trim().is_empty() {
            builder = builder.with_endpoint(cfg.endpoint.trim().to_owned());
        }
        if cfg.allow_http {
            builder = builder.with_allow_http(true);
        }
        let az = builder
            .build()
            .map_err(|e| ColdTapError::Store(e.to_string()))?;
        return Ok((Arc::new(az), prefix));
    }

    Err(ColdTapError::InvalidDestination(format!(
        "unsupported scheme in '{dest}' (expected file://, s3://, gs://, or az://)"
    )))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ColdSignalKind {
    Traces,
    Logs,
}

#[derive(Debug)]
struct ColdBatchJob {
    kind: ColdSignalKind,
    wire_bytes: Bytes,
    _permit: OwnedSemaphorePermit,
}

/// Non-blocking handle for handing raw OTLP wire `Bytes` to the decoupled cold Parquet worker.
#[derive(Debug, Clone)]
pub struct ColdTapHandle {
    tx: mpsc::Sender<ColdBatchJob>,
    byte_budget: Arc<Semaphore>,
    metrics: Arc<ColdTapMetrics>,
}

impl ColdTapHandle {
    /// Non-blocking zero-copy enqueue for raw OTLP traces; if saturated, increments
    /// `dropped_batches` and returns `false` rather than stalling hot OTLP ingestion.
    pub fn try_enqueue(&self, wire_bytes: Bytes) -> bool {
        self.try_enqueue_kind(ColdSignalKind::Traces, wire_bytes)
    }

    /// Non-blocking zero-copy enqueue for 100% lossless raw OTLP logs archival.
    pub fn try_enqueue_logs(&self, wire_bytes: Bytes) -> bool {
        self.try_enqueue_kind(ColdSignalKind::Logs, wire_bytes)
    }

    fn try_enqueue_kind(&self, kind: ColdSignalKind, wire_bytes: Bytes) -> bool {
        let cost = u32::try_from(wire_bytes.len().max(1)).unwrap_or(u32::MAX);
        let Ok(permit) = Arc::clone(&self.byte_budget).try_acquire_many_owned(cost) else {
            self.metrics.dropped_batches.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        if self
            .tx
            .try_send(ColdBatchJob {
                kind,
                wire_bytes,
                _permit: permit,
            })
            .is_ok()
        {
            true
        } else {
            self.metrics.dropped_batches.fetch_add(1, Ordering::Relaxed);
            false
        }
    }

    /// Reference to shared atomic cold-tap metrics.
    pub fn metrics(&self) -> &Arc<ColdTapMetrics> {
        &self.metrics
    }
}

/// Spawn the decoupled cold Arrow/Parquet archival worker backed by `object_store`.
///
/// # Errors
/// Returns [`ColdTapError`] if `destination` or object-store setup fails.
pub fn spawn_cold_tap(cfg: ColdTapConfig) -> Result<(ColdTapHandle, JoinHandle<()>), ColdTapError> {
    let (store, prefix) = build_object_store(&cfg)?;
    Ok(spawn_cold_tap_with_store(cfg, store, prefix))
}

fn spawn_parquet_encoder_thread(
    zstd_level: i32,
) -> (
    Option<mpsc::Sender<EncodeRequest>>,
    Option<std::thread::JoinHandle<()>>,
) {
    let (enc_tx, mut enc_rx) = mpsc::channel::<EncodeRequest>(2);
    let handle = std::thread::Builder::new()
        .name("hallow-parquet-enc".to_owned())
        .spawn(move || {
            // Single dedicated encoder thread reuses one output buffer & allocator magazine,
            // preventing multi-thread malloc arena fragmentation under sustained 24/7 flushes.
            let mut scratch = Vec::with_capacity(4 * 1024 * 1024);
            while let Some(req) = enc_rx.blocking_recv() {
                let res = encode_parquet_zstd_into(&req.batch, zstd_level, &mut scratch)
                    .map(|()| Bytes::copy_from_slice(&scratch));
                drop(req.batch);
                if scratch.capacity() > 16 * 1024 * 1024 {
                    scratch.shrink_to(4 * 1024 * 1024);
                }
                let _ = req.reply.send(res);
            }
        })
        .ok();
    (handle.as_ref().map(|_| enc_tx), handle)
}

/// Spawn the cold archival worker with an injected `ObjectStore` (ideal for chaos/failure testing).
pub fn spawn_cold_tap_with_store(
    cfg: ColdTapConfig,
    store: Arc<dyn ObjectStore>,
    prefix: String,
) -> (ColdTapHandle, JoinHandle<()>) {
    let (tx, mut rx) = mpsc::channel::<ColdBatchJob>(cfg.queue_capacity);
    let max_queue_bytes = usize::try_from(cfg.max_queue_bytes.as_u64()).unwrap_or(32 * 1024 * 1024);
    let byte_budget = Arc::new(Semaphore::new(max_queue_bytes));
    let metrics = Arc::new(ColdTapMetrics::default());
    let task_metrics = Arc::clone(&metrics);

    let handle = tokio::spawn(async move {
        let max_bytes = usize::try_from(cfg.max_bytes.as_u64()).unwrap_or(32 * 1024 * 1024);
        let flush_dur = cfg.flush_interval.as_duration();
        let mut span_batcher = SpanArrowBatcher::new(cfg.max_rows, max_bytes, flush_dur);
        let mut log_batcher = LogArrowBatcher::new(cfg.max_rows, max_bytes, flush_dur);
        let mut tick = tokio::time::interval(
            (flush_dur / 4).clamp(Duration::from_millis(50), Duration::from_secs(1)),
        );
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let (enc_tx, enc_thread) = spawn_parquet_encoder_thread(cfg.zstd_level);

        let mut ctx = ColdFlushCtx {
            store,
            node_id: cfg.node_id,
            zstd_level: cfg.zstd_level,
            max_retries: cfg.max_retries,
            seq: 0,
            in_flight_sem: Arc::new(Semaphore::new(2)),
            in_flight_tasks: Vec::new(),
            enc_tx,
            metrics: task_metrics,
        };

        loop {
            tokio::select! {
                maybe_job = rx.recv() => {
                    let Some(job) = maybe_job else { break };
                    let now = Instant::now();
                    match job.kind {
                        ColdSignalKind::Traces => {
                            let _ = scan_export_trace_request(&job.wire_bytes, |span| {
                                let _ = span_batcher.push_span(&span, now);
                            });
                            drop(job);
                            if span_batcher.should_flush(now)
                                && let Ok(Some(flushed)) = span_batcher.finish_batch(unix_now_ns())
                            {
                                ctx.spawn_flush(flushed, ColdSignalKind::Traces, &prefix).await;
                            }
                        }
                        ColdSignalKind::Logs => {
                            let _ = scan_export_logs_request(&job.wire_bytes, |log| {
                                log_batcher.push_log(&log, now);
                            });
                            drop(job);
                            if log_batcher.should_flush(now)
                                && let Ok(Some(flushed)) = log_batcher.finish_batch(unix_now_ns())
                            {
                                ctx.spawn_flush(flushed, ColdSignalKind::Logs, &prefix).await;
                            }
                        }
                    }
                }
                _ = tick.tick() => {
                    let now = Instant::now();
                    if span_batcher.should_flush(now)
                        && let Ok(Some(flushed)) = span_batcher.finish_batch(unix_now_ns())
                    {
                        ctx.spawn_flush(flushed, ColdSignalKind::Traces, &prefix).await;
                    }
                    if log_batcher.should_flush(now)
                        && let Ok(Some(flushed)) = log_batcher.finish_batch(unix_now_ns())
                    {
                        ctx.spawn_flush(flushed, ColdSignalKind::Logs, &prefix).await;
                    }
                }
            }
        }

        if span_batcher.row_count() > 0
            && let Ok(Some(flushed)) = span_batcher.finish_batch(unix_now_ns())
        {
            ctx.spawn_flush(flushed, ColdSignalKind::Traces, &prefix)
                .await;
        }
        if log_batcher.row_count() > 0
            && let Ok(Some(flushed)) = log_batcher.finish_batch(unix_now_ns())
        {
            ctx.spawn_flush(flushed, ColdSignalKind::Logs, &prefix)
                .await;
        }
        for t in ctx.in_flight_tasks {
            let _ = t.await;
        }
        drop(ctx.enc_tx.take());
        if let Some(th) = enc_thread {
            let _ = th.join();
        }
    });

    (
        ColdTapHandle {
            tx,
            byte_budget,
            metrics,
        },
        handle,
    )
}

struct EncodeRequest {
    batch: RecordBatch,
    reply: tokio::sync::oneshot::Sender<Result<Bytes, ColdTapError>>,
}

struct ColdFlushCtx {
    store: Arc<dyn ObjectStore>,
    node_id: String,
    zstd_level: i32,
    max_retries: u32,
    seq: u64,
    in_flight_sem: Arc<Semaphore>,
    in_flight_tasks: Vec<JoinHandle<()>>,
    enc_tx: Option<mpsc::Sender<EncodeRequest>>,
    metrics: Arc<ColdTapMetrics>,
}

impl ColdFlushCtx {
    async fn spawn_flush(&mut self, flushed: FlushedSpanBatch, kind: ColdSignalKind, prefix: &str) {
        let now_unix_ns = unix_now_ns();
        self.in_flight_tasks.retain(|h| !h.is_finished());
        let Ok(permit) = Arc::clone(&self.in_flight_sem).acquire_owned().await else {
            return;
        };

        self.seq = self.seq.saturating_add(1);
        let my_seq = self.seq;
        let signal_dir = match kind {
            ColdSignalKind::Traces => "traces",
            ColdSignalKind::Logs => "logs",
        };
        let key = format_signal_partition_key(
            prefix,
            signal_dir,
            &self.node_id,
            flushed.partition_unix_ns,
            now_unix_ns / 1_000_000,
            my_seq,
        );
        let store = Arc::clone(&self.store);
        let metrics = Arc::clone(&self.metrics);
        let zstd_level = self.zstd_level;
        let max_retries = self.max_retries;
        let enc_tx = self.enc_tx.clone();

        self.in_flight_tasks.push(tokio::spawn(async move {
            let _permit = permit;
            let batch = flushed.batch;
            let encoded_res = if let Some(tx) = enc_tx {
                let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
                if tx
                    .send(EncodeRequest {
                        batch,
                        reply: reply_tx,
                    })
                    .await
                    .is_ok()
                {
                    reply_rx.await.ok()
                } else {
                    None
                }
            } else {
                encode_parquet_zstd(&batch, zstd_level).ok().map(Ok)
            };
            let Some(Ok(parquet_bytes)) = encoded_res else {
                metrics.failed_flushes.fetch_add(1, Ordering::Relaxed);
                COLD_FLUSH_FAIL_LOG.emit(
                    LogLevel::Error,
                    "cold_flush_failed",
                    &[("signal", signal_dir), ("reason", "parquet_encode")],
                );
                return;
            };

            let obj_path = ObjPath::from(key);
            let pq_len = parquet_bytes.len() as u64;
            let mut rng_state =
                0x9E37_79B9_7F4A_7C15u64 ^ my_seq.wrapping_mul(0x517C_C1B7_2722_0A95);

            if put_with_retries(
                &store,
                &obj_path,
                parquet_bytes,
                max_retries,
                &mut rng_state,
                &metrics,
            )
            .await
            {
                match kind {
                    ColdSignalKind::Traces => {
                        metrics
                            .spans_written
                            .fetch_add(flushed.row_count as u64, Ordering::Relaxed);
                        metrics.files_written.fetch_add(1, Ordering::Relaxed);
                    }
                    ColdSignalKind::Logs => {
                        metrics
                            .logs_written
                            .fetch_add(flushed.row_count as u64, Ordering::Relaxed);
                        metrics.log_files_written.fetch_add(1, Ordering::Relaxed);
                    }
                }
                metrics
                    .raw_bytes
                    .fetch_add(flushed.raw_wire_bytes, Ordering::Relaxed);
                metrics.parquet_bytes.fetch_add(pq_len, Ordering::Relaxed);
            } else {
                metrics.failed_flushes.fetch_add(1, Ordering::Relaxed);
                COLD_FLUSH_FAIL_LOG.emit(
                    LogLevel::Error,
                    "cold_flush_failed",
                    &[
                        ("signal", signal_dir),
                        ("key", obj_path.as_ref()),
                        ("reason", "object_store_put"),
                    ],
                );
            }
        }));
    }
}

async fn put_with_retries(
    store: &Arc<dyn ObjectStore>,
    path: &ObjPath,
    payload: Bytes,
    max_retries: u32,
    rng_state: &mut u64,
    metrics: &ColdTapMetrics,
) -> bool {
    for attempt in 0..=max_retries {
        if store
            .put(path, PutPayload::from_bytes(payload.clone()))
            .await
            .is_ok()
        {
            return true;
        }
        if attempt == max_retries {
            return false;
        }
        metrics.retries.fetch_add(1, Ordering::Relaxed);
        let delay = backoff_delay(attempt, rng_state);
        tokio::time::sleep(delay).await;
    }
    false
}

fn backoff_delay(attempt: u32, rng: &mut u64) -> Duration {
    *rng ^= *rng >> 12;
    *rng ^= *rng << 25;
    *rng ^= *rng >> 27;
    let rand_val = rng.wrapping_mul(0x2545_F491_4F6C_DD1D);
    let cap_ms = (20u64.saturating_mul(1u64 << attempt.min(6))).min(1_000);
    Duration::from_millis(5 + (rand_val % cap_ms.max(1)))
}

#[inline]
fn unix_now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::STATUS_ERROR;
    use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;

    fn sample_span(idx: u64, is_err: bool) -> SpanView<'static> {
        SpanView {
            trace_id: {
                let mut t = [0u8; 16];
                t[..8].copy_from_slice(&idx.to_le_bytes());
                t
            },
            span_id: idx.to_le_bytes(),
            parent_span_id: if idx.is_multiple_of(2) {
                &[]
            } else {
                &[1, 2, 3, 4, 5, 6, 7, 8]
            },
            service_name: if idx.is_multiple_of(3) {
                b"checkout-api"
            } else {
                b""
            },
            span_name: if idx.is_multiple_of(3) {
                b"POST /v1/checkout"
            } else {
                b""
            },
            start_time_unix_nano: 1_700_000_000_000_000_000 + idx * 1_000_000,
            end_time_unix_nano: 1_700_000_000_012_000_000 + idx * 1_000_000,
            status_code: if is_err { STATUS_ERROR } else { 1 },
            kind: 2,
            http_status_code: if is_err { Some(500) } else { None },
            raw_resource: if idx.is_multiple_of(2) {
                b"res-bytes"
            } else {
                b""
            },
            raw_scope: b"scope",
            raw_span: b"raw-otlp-span-payload-0123456789abcdef0123456789abcdef",
        }
    }

    #[test]
    fn utc_partition_key_handles_epoch_leap_year_and_prefixes() {
        // 1970-01-01 00:00:00 UTC
        assert_eq!(
            format_partition_key("", "node-1", 0, 1000, 1),
            "traces/year=1970/month=01/day=01/hour=00/node-1-1000-000001.parquet"
        );
        // 2024-02-29 23:00:00 UTC (leap day!) = 1709247600s
        assert_eq!(
            format_partition_key(
                "/lake/prod/",
                "hallow-a",
                1_709_247_600_000_000_000,
                9999,
                42
            ),
            "lake/prod/traces/year=2024/month=02/day=29/hour=23/hallow-a-9999-000042.parquet"
        );
    }

    #[test]
    fn arrow_batcher_respects_all_triggers_and_roundtrips_zstd_parquet() {
        let mut batcher = SpanArrowBatcher::new(10, 4096, Duration::from_secs(5));
        let t0 = Instant::now();
        assert_eq!(batcher.row_count(), 0);
        assert_eq!(batcher.approx_bytes(), 0);
        assert!(!batcher.should_flush(t0));
        assert!(batcher.finish_batch(1000).unwrap().is_none());

        for i in 1u64..=10 {
            batcher.push_span(&sample_span(i, i == 5), t0).unwrap();
        }
        assert_eq!(batcher.row_count(), 10);
        assert!(batcher.approx_bytes() > 0);
        assert!(batcher.should_flush(t0));
        assert!(format!("{batcher:?}").contains("SpanArrowBatcher"));

        let flushed = batcher.finish_batch(1000).unwrap().unwrap();
        assert_eq!(flushed.row_count, 10);
        assert_eq!(batcher.row_count(), 0);

        let pq_bytes = encode_parquet_zstd(&flushed.batch, 3).unwrap();
        assert!(encode_parquet_zstd(&flushed.batch, 999).is_err());

        // Read back with official Parquet Arrow reader and verify schema & row count!
        let reader = ParquetRecordBatchReaderBuilder::try_new(pq_bytes)
            .unwrap()
            .build()
            .unwrap();
        let decoded_batches: Vec<RecordBatch> = reader.map(|r| r.unwrap()).collect();
        let total_rows: usize = decoded_batches.iter().map(RecordBatch::num_rows).sum();
        assert_eq!(total_rows, 10);
        assert_eq!(decoded_batches[0].num_columns(), 12);

        // Verify interval-based flush trigger on a single span.
        batcher.push_span(&sample_span(11, false), t0).unwrap();
        assert!(!batcher.should_flush(t0));
        assert!(batcher.should_flush(t0 + Duration::from_secs(6)));
    }

    #[test]
    fn object_store_builder_and_error_display_validate_schemes() {
        let mut cfg = ColdTapConfig {
            destination: "ftp://bad".to_owned(),
            ..Default::default()
        };
        let err = build_object_store(&cfg).unwrap_err();
        assert!(err.to_string().contains("unsupported scheme"));

        cfg.destination = "s3://ab/prefix".to_owned();
        let err = build_object_store(&cfg).unwrap_err();
        assert!(err.to_string().contains("bucket"));

        // S3, GCS, and Azure multi-cloud builder validation without network I/O.
        cfg.destination = "s3://hallow-test-bucket/custom/prefix".to_owned();
        cfg.region = "us-east-1".to_owned();
        cfg.endpoint = "http://127.0.0.1:9000".to_owned();
        cfg.allow_http = true;
        let (_store, prefix) = build_object_store(&cfg).unwrap();
        assert_eq!(prefix, "custom/prefix");

        cfg.destination = "gs://ab/p".to_owned();
        assert!(build_object_store(&cfg).is_err());
        cfg.destination = "gs://hallow-gcs-bucket/logs".to_owned();
        let _ = build_object_store(&cfg);

        cfg.destination = "az://ab/p".to_owned();
        assert!(build_object_store(&cfg).is_err());
        cfg.destination = "az://hallow-az-container/logs".to_owned();
        let _ = build_object_store(&cfg);

        // Error display formatting checks.
        assert!(
            ColdTapError::Arrow("a".into())
                .to_string()
                .contains("arrow")
        );
        assert!(
            ColdTapError::Parquet("p".into())
                .to_string()
                .contains("parquet")
        );
        assert!(
            ColdTapError::Store("s".into())
                .to_string()
                .contains("object_store")
        );
    }
}
