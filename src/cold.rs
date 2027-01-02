//! Streaming Apache Arrow `RecordBatch` span, log, and metric builder and Zstd-compressed
//! Parquet cold archival sink supporting local disk (`file://`) and AWS S3 /
//! Cloudflare R2 / `MinIO` (`s3://`), GCS (`gs://`), and Azure Blob (`az://`) via `object_store`.
//!
//! By default (`archive_raw = false`), telemetry is masked through `[pii]` before Parquet
//! encoding so neither structured columns nor `raw_otlp_*` columns store unmasked PII.
//! When `on_backpressure = "block"` (default), ingress pushes back on senders rather than silently
//! dropping cold archive batches.

mod arrived;
mod journal;

use self::journal::{Journal, KeptIn, Synced};
use crate::config::{ColdTapConfig, LogLevel};
use crate::control::secrets::save_private;
use crate::destinations::fields::{for_each_attribute, next_field, value_text};
use crate::destinations::push_json_str;
use crate::exporter::ExportKind;
use crate::obslog::{RateLimitedLog, log_event};
use crate::pii::{PiiCache, PiiFirewall};
use crate::search_index::{BODY_TOKEN_FILTER_META_KEY, BodyTokenFilter, TrigramSet};
use crate::sources::severity_named;
use crate::wal::sync_folder;
use crate::wire::{
    LogRecordView, MAX_WIRE_DEPTH, SpanView, WireError, append_len_field, encode_varint,
    extract_resource_service_name, read_fixed64, read_len_delimited, read_tag, read_varint,
    scan_export_logs_request, scan_export_trace_request, skip_field,
};
use crate::word_index::{
    CHUNK_ROWS, WORD_INDEX_ATTRS_META_KEY, WordIndexBuilder, WordIndexVersion, for_each_word,
    for_each_word_v2, service_key, trace_id_key,
};
use arrow_array::builder::{
    BinaryBuilder, BinaryDictionaryBuilder, FixedSizeBinaryBuilder, Float64Builder, Int8Builder,
    Int32Builder, Int64Builder, StringBuilder, StringDictionaryBuilder, TimestampNanosecondBuilder,
    UInt8Builder, UInt16Builder,
};
use arrow_array::cast::AsArray;
use arrow_array::types::{Int32Type, TimestampNanosecondType};
use arrow_array::{
    Array, ArrayRef, BinaryArray, BooleanArray, DictionaryArray, Int32Array, RecordBatch,
    StringArray,
};
use arrow_schema::{DataType, Field, Schema, SchemaRef, TimeUnit};
use arrow_select::filter::filter_record_batch;
use bytes::Bytes;
use object_store::aws::{AmazonS3Builder, AwsCredentialProvider};
use object_store::azure::MicrosoftAzureBuilder;
use object_store::gcp::GoogleCloudStorageBuilder;
use object_store::local::LocalFileSystem;
use object_store::path::Path as ObjPath;
use object_store::{ClientOptions, ObjectStore, ObjectStoreExt, PutPayload};
use parquet::arrow::ArrowWriter;
use parquet::arrow::arrow_writer::{ArrowColumnWriter, compute_leaves};
use parquet::basic::{
    BoundaryOrder, Compression, Encoding, EncodingMask, PageType, Type as PhysicalType, ZstdLevel,
};
use parquet::column::page::{CompressedPage, Page, PageWriter};
use parquet::column::writer::ColumnCloseResult;
use parquet::data_type::{
    ByteArray, ByteArrayType as ParquetByteArrayType, Int32Type as ParquetInt32Type,
    Int64Type as ParquetInt64Type,
};
use parquet::file::metadata::{
    ColumnChunkMetaData, ColumnIndexBuilder, KeyValue, OffsetIndexBuilder, PageEncodingStats,
};
use parquet::file::properties::{EnabledStatistics, WriterProperties};
use parquet::file::reader::{ChunkReader, Length};
use parquet::file::statistics::{Statistics, ValueStatistics};
use parquet::file::writer::{SerializedPageWriter, SerializedRowGroupWriter, TrackedWrite};
use parquet::schema::types::{ColumnDescPtr, ColumnPath};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::fs;
use std::hash::{BuildHasher as _, RandomState};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinHandle;

pub(crate) use self::arrived::Arrived;
pub use self::journal::ArchiveProof;

static COLD_FLUSH_FAIL_LOG: RateLimitedLog = RateLimitedLog::new();
static COLD_SPOOL_LOG: RateLimitedLog = RateLimitedLog::new();
static COLD_DROP_LOG: RateLimitedLog = RateLimitedLog::new();

const WIRE_VARINT: u8 = 0;
const WIRE_I64: u8 = 1;
const WIRE_LEN: u8 = 2;

/// Parquet key/value metadata flag indicating that canonical UTF-8 `string_value` log bodies
/// (field 5) were replaced in `raw_otlp_log` with an empty `AnyValue` marker (`0x2a 0x00`) and
/// must be restored from the `body` column on replay.
pub const LOG_BODY_ELIDED_META_KEY: &str = "hallow.raw_log_body_elided.v1";

/// Valid empty protobuf `AnyValue` for `LogRecord.body` (field 5, length 0).
const ELIDED_BODY_FIELD: [u8; 2] = [0x2a, 0x00];

#[inline]
const fn varint_len(mut v: usize) -> usize {
    let mut n = 1;
    while v >= 0x80 {
        v >>= 7;
        n += 1;
    }
    n
}

fn extract_any_value_string(buf: &[u8], depth: usize) -> Result<(Option<&[u8]>, bool), WireError> {
    if depth >= MAX_WIRE_DEPTH {
        return Err(WireError::MaxDepthExceeded);
    }
    let mut out = None;
    let mut fields = 0usize;
    let mut pos = 0usize;
    while pos < buf.len() {
        let (fnum, wt) = read_tag(buf, &mut pos)?;
        fields += 1;
        if fnum == 1 && wt == WIRE_LEN {
            out = Some(read_len_delimited(buf, &mut pos)?);
        } else {
            skip_field(buf, &mut pos, wt)?;
        }
    }
    let canonical =
        fields == 1 && out.is_some_and(|s| buf.len() == 1 + varint_len(s.len()) + s.len());
    Ok((out, canonical))
}

/// Locate a single canonical non-empty `string_value` body field (field 5) in `raw` so it can be
/// replaced in place with [`ELIDED_BODY_FIELD`] and reconstructed bit-for-bit on replay.
fn elide_log_body_range(raw: &[u8], body: &[u8]) -> Option<(usize, usize)> {
    if body.is_empty() || raw.len() < 4 {
        return None;
    }
    let expected_any_len = 1 + varint_len(body.len()) + body.len();
    let expected_field_len = 1 + varint_len(expected_any_len) + expected_any_len;
    let mut found: Option<(usize, usize)> = None;
    let mut pos = 0usize;
    while pos < raw.len() {
        let start = pos;
        let (fnum, wt) = read_tag(raw, &mut pos).ok()?;
        if fnum == 5 {
            if wt != WIRE_LEN || found.is_some() {
                return None;
            }
            let any_bytes = read_len_delimited(raw, &mut pos).ok()?;
            if pos - start != expected_field_len || any_bytes.len() != expected_any_len {
                return None;
            }
            let (extracted, canonical) = extract_any_value_string(any_bytes, 1).ok()?;
            if !canonical || extracted != Some(body) {
                return None;
            }
            found = Some((start, pos));
        } else {
            skip_field(raw, &mut pos, wt).ok()?;
        }
    }
    found
}

/// Restore an elided `string_value` body into `raw` in place of its `[0x2a, 0x00]` marker.
/// Returns `raw` untouched if `body` is empty or `raw` does not contain a single empty field 5.
pub(crate) fn restore_log_body<'a>(
    raw: &'a [u8],
    body: &[u8],
    scratch: &'a mut Vec<u8>,
) -> &'a [u8] {
    if body.is_empty() || raw.len() < ELIDED_BODY_FIELD.len() {
        return raw;
    }
    let mut marker: Option<std::ops::Range<usize>> = None;
    let mut pos = 0usize;
    while pos < raw.len() {
        let start = pos;
        let Ok((fnum, wt)) = read_tag(raw, &mut pos) else {
            return raw;
        };
        if fnum == 5 {
            if wt != WIRE_LEN || marker.is_some() {
                return raw;
            }
            let Ok(any_bytes) = read_len_delimited(raw, &mut pos) else {
                return raw;
            };
            if !any_bytes.is_empty() || pos - start != ELIDED_BODY_FIELD.len() {
                return raw;
            }
            marker = Some(start..pos);
        } else if skip_field(raw, &mut pos, wt).is_err() {
            return raw;
        }
    }
    let Some(range) = marker else {
        return raw;
    };
    let any_len = 1 + varint_len(body.len()) + body.len();
    let field_len = 1 + varint_len(any_len) + any_len;
    scratch.clear();
    scratch.reserve(raw.len() - range.len() + field_len);
    scratch.extend_from_slice(&raw[..range.start]);
    scratch.push(0x2a);
    encode_varint(any_len as u64, scratch);
    scratch.push(0x0a);
    encode_varint(body.len() as u64, scratch);
    scratch.extend_from_slice(body);
    scratch.extend_from_slice(&raw[range.end..]);
    scratch.as_slice()
}

/// Non-null `Dictionary<Int32, Utf8>` builder with last-value caching and bulk key runs.
struct FastStringDictBuilder {
    keys: Vec<i32>,
    values: StringBuilder,
    values_bytes: usize,
    map: HashMap<Box<str>, i32>,
    last_key: Option<i32>,
    last_value: String,
}

impl FastStringDictBuilder {
    fn with_capacity(key_cap: usize, dict_items: usize, dict_bytes: usize) -> Self {
        Self {
            keys: Vec::with_capacity(key_cap),
            values: StringBuilder::with_capacity(dict_items, dict_bytes),
            values_bytes: 0,
            map: HashMap::with_capacity(dict_items),
            last_key: None,
            last_value: String::new(),
        }
    }

    #[inline]
    fn intern(&mut self, value: &str) -> i32 {
        if let Some(key) = self.last_key
            && self.last_value == value
        {
            return key;
        }
        let key = if let Some(&key) = self.map.get(value) {
            key
        } else {
            let next = i32::try_from(self.map.len()).unwrap_or(i32::MAX);
            self.values.append_value(value);
            self.values_bytes += value.len();
            self.map.insert(Box::<str>::from(value), next);
            next
        };
        self.last_value.clear();
        self.last_value.push_str(value);
        self.last_key = Some(key);
        key
    }

    #[inline]
    fn append_value(&mut self, value: &str) {
        let key = self.intern(value);
        self.keys.push(key);
    }

    #[inline]
    fn append_key_n(&mut self, key: i32, count: usize) {
        self.keys.resize(self.keys.len() + count, key);
    }

    #[inline]
    fn is_small(&self) -> bool {
        self.map.len() <= 64 && self.values_bytes <= 4096
    }

    fn clear(&mut self) {
        self.keys.clear();
        if self.keys.capacity() > MAX_KEPT_ROW_CAP {
            self.keys.shrink_to(65_536);
        }
        let _ = self.values.finish();
        self.values_bytes = 0;
        self.map.clear();
        if self.map.capacity() > 1024 {
            self.map.shrink_to(64);
        }
        self.last_key = None;
        self.last_value.clear();
        if self.last_value.capacity() > 4096 {
            self.last_value.shrink_to(256);
        }
    }

    fn finish(&mut self) -> Result<DictionaryArray<Int32Type>, ColdTapError> {
        let keys = Int32Array::from(std::mem::take(&mut self.keys));
        let values = Arc::new(self.values.finish());
        self.values_bytes = 0;
        self.map.clear();
        self.last_key = None;
        self.last_value.clear();
        DictionaryArray::<Int32Type>::try_new(keys, values)
            .map_err(|e| ColdTapError::Arrow(e.to_string()))
    }
}

/// Nullable `Dictionary<Int32, Binary>` builder with all-null and all-non-null fast paths.
struct FastBinaryDictBuilder {
    all_null_len: usize,
    keys: Vec<i32>,
    nullable: Option<Int32Builder>,
    values: BinaryBuilder,
    values_bytes: usize,
    map: HashMap<Box<[u8]>, i32>,
    last_key: Option<i32>,
    last_value: Vec<u8>,
}

impl FastBinaryDictBuilder {
    fn with_capacity(dict_items: usize, dict_bytes: usize) -> Self {
        Self {
            all_null_len: 0,
            keys: Vec::new(),
            nullable: None,
            values: BinaryBuilder::with_capacity(dict_items, dict_bytes),
            values_bytes: 0,
            map: HashMap::with_capacity(dict_items),
            last_key: None,
            last_value: Vec::new(),
        }
    }

    #[inline]
    fn intern_option(&mut self, value: Option<&[u8]>) -> Option<i32> {
        let bytes = value.filter(|b| !b.is_empty())?;
        if let Some(key) = self.last_key
            && self.last_value.as_slice() == bytes
        {
            return Some(key);
        }
        let key = if let Some(&key) = self.map.get(bytes) {
            key
        } else {
            let next = i32::try_from(self.map.len()).unwrap_or(i32::MAX);
            self.values.append_value(bytes);
            self.values_bytes += bytes.len();
            self.map.insert(Box::<[u8]>::from(bytes), next);
            next
        };
        self.last_value.clear();
        self.last_value.extend_from_slice(bytes);
        self.last_key = Some(key);
        Some(key)
    }

    #[inline]
    fn append_option(&mut self, value: Option<&[u8]>) {
        let key = self.intern_option(value);
        self.append_key_option_n(key, 1);
    }

    fn spill_to_nullable(&mut self, extra: usize) -> &mut Int32Builder {
        self.nullable.get_or_insert_with(|| {
            let mut b = Int32Builder::with_capacity(self.all_null_len + self.keys.len() + extra);
            for _ in 0..self.all_null_len {
                b.append_null();
            }
            self.all_null_len = 0;
            for &k in &self.keys {
                b.append_value(k);
            }
            self.keys.clear();
            b
        })
    }

    #[inline]
    fn append_key_option_n(&mut self, key: Option<i32>, count: usize) {
        if count == 0 {
            return;
        }
        if let Some(b) = &mut self.nullable {
            match key {
                Some(k) => {
                    for _ in 0..count {
                        b.append_value(k);
                    }
                }
                None => {
                    for _ in 0..count {
                        b.append_null();
                    }
                }
            }
            return;
        }
        match key {
            Some(k) if self.all_null_len == 0 => {
                self.keys.resize(self.keys.len() + count, k);
            }
            None if self.keys.is_empty() => {
                self.all_null_len += count;
            }
            Some(k) => {
                let b = self.spill_to_nullable(count);
                for _ in 0..count {
                    b.append_value(k);
                }
            }
            None => {
                let b = self.spill_to_nullable(count);
                for _ in 0..count {
                    b.append_null();
                }
            }
        }
    }

    #[inline]
    fn is_small(&self) -> bool {
        self.map.len() <= 64 && self.values_bytes <= 4096
    }

    fn clear(&mut self) {
        self.all_null_len = 0;
        self.keys.clear();
        if self.keys.capacity() > MAX_KEPT_ROW_CAP {
            self.keys.shrink_to(65_536);
        }
        self.nullable = None;
        let _ = self.values.finish();
        self.values_bytes = 0;
        self.map.clear();
        if self.map.capacity() > 1024 {
            self.map.shrink_to(64);
        }
        self.last_key = None;
        self.last_value.clear();
        if self.last_value.capacity() > 4096 {
            self.last_value.shrink_to(256);
        }
    }

    fn finish(&mut self) -> Result<DictionaryArray<Int32Type>, ColdTapError> {
        let keys = if let Some(mut b) = self.nullable.take() {
            b.finish()
        } else if self.all_null_len > 0 {
            let mut b = Int32Builder::with_capacity(self.all_null_len);
            for _ in 0..self.all_null_len {
                b.append_null();
            }
            self.all_null_len = 0;
            b.finish()
        } else {
            Int32Array::from(std::mem::take(&mut self.keys))
        };
        let values = Arc::new(self.values.finish());
        self.values_bytes = 0;
        self.map.clear();
        self.last_key = None;
        self.last_value.clear();
        DictionaryArray::<Int32Type>::try_new(keys, values)
            .map_err(|e| ColdTapError::Arrow(e.to_string()))
    }
}

/// Nullable `Binary` builder that avoids allocating data buffers when all rows are null.
struct LazyBinaryBuilder {
    null_prefix: usize,
    inner: Option<BinaryBuilder>,
    row_cap: usize,
    data_cap: usize,
}

impl LazyBinaryBuilder {
    const fn with_capacity(row_cap: usize, data_cap: usize) -> Self {
        Self {
            null_prefix: 0,
            inner: None,
            row_cap,
            data_cap,
        }
    }

    #[inline]
    fn append_bytes(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            if let Some(b) = &mut self.inner {
                b.append_null();
            } else {
                self.null_prefix += 1;
            }
            return;
        }
        let b = self.inner.get_or_insert_with(|| {
            let mut b =
                BinaryBuilder::with_capacity(self.row_cap.max(self.null_prefix + 1), self.data_cap);
            for _ in 0..self.null_prefix {
                b.append_null();
            }
            self.null_prefix = 0;
            b
        });
        b.append_value(bytes);
    }

    fn finish(&mut self) -> BinaryArray {
        if let Some(mut b) = self.inner.take() {
            b.finish()
        } else {
            let mut b = BinaryBuilder::with_capacity(self.null_prefix, 0);
            for _ in 0..self.null_prefix {
                b.append_null();
            }
            self.null_prefix = 0;
            b.finish()
        }
    }
}

/// Validate the entire accumulated body byte buffer as UTF-8 in one pass. If any row holds invalid
/// UTF-8, lossily convert only those rows and restore their exact original bytes into
/// `raw_otlp_log` so replay remains lossless.
fn finish_body_and_raw(
    raw_body: &BinaryArray,
    raw_otlp: BinaryArray,
) -> (StringArray, BinaryArray) {
    let (offsets, values, nulls) = raw_body.clone().into_parts();
    if let Ok(utf8) = StringArray::try_new(offsets, values, nulls) {
        return (utf8, raw_otlp);
    }
    let rows = raw_body.len();
    let mut body_out = StringBuilder::with_capacity(rows, raw_body.value_data().len());
    let mut raw_out = BinaryBuilder::with_capacity(rows, raw_otlp.value_data().len());
    let mut scratch = Vec::new();
    for r in 0..rows {
        let b = raw_body.value(r);
        let raw = raw_otlp.value(r);
        if let Ok(s) = std::str::from_utf8(b) {
            body_out.append_value(s);
            raw_out.append_value(raw);
        } else {
            let lossy = String::from_utf8_lossy(b);
            body_out.append_value(lossy.as_ref());
            let restored = restore_log_body(raw, b, &mut scratch);
            raw_out.append_value(restored);
        }
    }
    (body_out.finish(), raw_out.finish())
}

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
    pub metrics_written: AtomicU64,
    pub metric_files_written: AtomicU64,
    pub raw_bytes: AtomicU64,
    pub parquet_bytes: AtomicU64,
    pub dropped_batches: AtomicU64,
    pub dropped_events: AtomicU64,
    pub failed_flushes: AtomicU64,
    pub retries: AtomicU64,
    pub spooled_files: AtomicU64,
    pub spooled_bytes: AtomicU64,
    pub spool_replayed_files: AtomicU64,
    pub spool_read_errors: AtomicU64,
}

/// Canonical `DuckDB` / AWS Athena-friendly Arrow schema for archived OTLP logs.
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
        Field::new(
            "raw_resource",
            DataType::Dictionary(Box::new(DataType::Int32), Box::new(DataType::Binary)),
            true,
        ),
        Field::new(
            "raw_scope",
            DataType::Dictionary(Box::new(DataType::Int32), Box::new(DataType::Binary)),
            true,
        ),
    ]))
}

/// Streaming, bounded-memory Arrow `RecordBatch` builder for archived OTLP logs.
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
    severity_text: FastStringDictBuilder,
    service_name: FastStringDictBuilder,
    trace_id: LazyBinaryBuilder,
    span_id: LazyBinaryBuilder,
    body: BinaryBuilder,
    raw_otlp_log: BinaryBuilder,
    raw_resource: FastBinaryDictBuilder,
    raw_scope: FastBinaryDictBuilder,
    raw_scratch: Vec<u8>,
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
        let body_cap = (max_bytes / 2).clamp(4096, 16 * 1024 * 1024);
        let raw_cap = (max_bytes / 4).clamp(4096, 8 * 1024 * 1024);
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
            severity_text: FastStringDictBuilder::with_capacity(cap, 32, 256),
            service_name: FastStringDictBuilder::with_capacity(cap, 64, 1024),
            trace_id: LazyBinaryBuilder::with_capacity(cap, cap * 4),
            span_id: LazyBinaryBuilder::with_capacity(cap, cap * 2),
            body: BinaryBuilder::with_capacity(cap, body_cap),
            raw_otlp_log: BinaryBuilder::with_capacity(cap, raw_cap),
            raw_resource: FastBinaryDictBuilder::with_capacity(64, 4096),
            raw_scope: FastBinaryDictBuilder::with_capacity(16, 256),
            raw_scratch: Vec::new(),
        }
    }

    /// Re-initialize builders with exact steady-state capacities so subsequent batches avoid
    /// power-of-2 reallocation staircases (`128K -> 256K -> ... -> 16M`) that fragment allocators.
    fn reset_builders(&mut self) {
        let cap = self.max_rows.clamp(1, 32_768);
        let body_cap = (self.max_bytes / 2).clamp(4096, 16 * 1024 * 1024);
        let raw_cap = (self.max_bytes / 4).clamp(4096, 8 * 1024 * 1024);
        self.time_unix_nano = TimestampNanosecondBuilder::with_capacity(cap).with_timezone("UTC");
        self.observed_time_unix_nano =
            TimestampNanosecondBuilder::with_capacity(cap).with_timezone("UTC");
        self.severity_number = UInt8Builder::with_capacity(cap);
        self.severity_text = FastStringDictBuilder::with_capacity(cap, 32, 256);
        self.service_name = FastStringDictBuilder::with_capacity(cap, 64, 1024);
        self.trace_id = LazyBinaryBuilder::with_capacity(cap, cap * 4);
        self.span_id = LazyBinaryBuilder::with_capacity(cap, cap * 2);
        self.body = BinaryBuilder::with_capacity(cap, body_cap);
        self.raw_otlp_log = BinaryBuilder::with_capacity(cap, raw_cap);
        self.raw_resource = FastBinaryDictBuilder::with_capacity(64, 4096);
        self.raw_scope = FastBinaryDictBuilder::with_capacity(16, 256);
        self.raw_scratch.clear();
        self.raw_scratch.shrink_to(4096);
    }

    /// Number of logs currently accumulated in this batch.
    #[inline]
    pub const fn row_count(&self) -> usize {
        self.row_count
    }

    #[inline]
    fn append_raw_log_elided(&mut self, raw: &[u8], elide_range: Option<(usize, usize)>) {
        if let Some((start, end)) = elide_range {
            self.raw_scratch.clear();
            self.raw_scratch
                .reserve(raw.len() - (end - start) + ELIDED_BODY_FIELD.len());
            self.raw_scratch.extend_from_slice(&raw[..start]);
            self.raw_scratch.extend_from_slice(&ELIDED_BODY_FIELD);
            self.raw_scratch.extend_from_slice(&raw[end..]);
            self.raw_otlp_log.append_value(&self.raw_scratch);
        } else {
            self.raw_otlp_log.append_value(raw);
        }
    }

    #[inline]
    fn record_log_timing(
        &mut self,
        time_unix_nano: u64,
        observed_time_unix_nano: u64,
        now: Instant,
    ) {
        let ts = if time_unix_nano > 0 {
            time_unix_nano
        } else {
            observed_time_unix_nano
        };
        if self.first_log_at.is_none() {
            self.first_log_at = Some(now);
            self.min_ts_unix_ns = ts;
        } else if ts > 0 && (self.min_ts_unix_ns == 0 || ts < self.min_ts_unix_ns) {
            self.min_ts_unix_ns = ts;
        }
    }

    /// Append one scanned OTLP `LogRecordView` into the columnar Arrow builders.
    pub fn push_log(&mut self, log: &LogRecordView<'_>, now: Instant) {
        self.record_log_timing(log.time_unix_nano, log.observed_time_unix_nano, now);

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
        self.trace_id.append_bytes(log.trace_id);
        self.span_id.append_bytes(log.span_id);
        self.body.append_value(log.body);
        let elide = elide_log_body_range(log.raw_log_record, log.body);
        self.append_raw_log_elided(log.raw_log_record, elide);
        self.raw_resource
            .append_option(Some(log.raw_resource).filter(|bytes| !bytes.is_empty()));
        self.raw_scope
            .append_option(Some(log.raw_scope).filter(|bytes| !bytes.is_empty()));

        self.row_count += 1;
        self.approx_bytes += 48 + log.body.len() + log.raw_log_record.len();
    }

    /// Parse raw OTLP `ExportLogsServiceRequest` wire bytes directly into the columnar builders in
    /// one pass: resource/scope dictionaries are interned once per envelope and canonical log
    /// bodies are elided without rescanning each `LogRecord`.
    fn push_otlp_logs_wire(&mut self, buf: &[u8], now: Instant) -> Result<(), WireError> {
        let mut pos = 0usize;
        while pos < buf.len() {
            let (fnum, wt) = read_tag(buf, &mut pos)?;
            if fnum == 1 && wt == WIRE_LEN {
                let rl = read_len_delimited(buf, &mut pos)?;
                self.push_resource_logs_wire(rl, now)?;
            } else {
                skip_field(buf, &mut pos, wt)?;
            }
        }
        Ok(())
    }

    fn push_resource_logs_wire(&mut self, rl: &[u8], now: Instant) -> Result<(), WireError> {
        let mut raw_resource: &[u8] = &[];
        let mut service_name: &[u8] = &[];
        let mut pos = 0usize;
        while pos < rl.len() {
            let (fnum, wt) = read_tag(rl, &mut pos)?;
            if fnum == 1 && wt == WIRE_LEN {
                let res = read_len_delimited(rl, &mut pos)?;
                raw_resource = res;
                let svc = extract_resource_service_name(res)?;
                if !svc.is_empty() {
                    service_name = svc;
                }
            } else {
                skip_field(rl, &mut pos, wt)?;
            }
        }
        let svc = std::str::from_utf8(service_name)
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown");
        let svc_key = self.service_name.intern(svc);
        let res_key = self
            .raw_resource
            .intern_option(Some(raw_resource).filter(|b| !b.is_empty()));

        pos = 0;
        while pos < rl.len() {
            let (fnum, wt) = read_tag(rl, &mut pos)?;
            if fnum == 2 && wt == WIRE_LEN {
                let sl = read_len_delimited(rl, &mut pos)?;
                self.push_scope_logs_wire(sl, svc_key, res_key, now)?;
            } else {
                skip_field(rl, &mut pos, wt)?;
            }
        }
        Ok(())
    }

    fn push_scope_logs_wire(
        &mut self,
        sl: &[u8],
        svc_key: i32,
        res_key: Option<i32>,
        now: Instant,
    ) -> Result<(), WireError> {
        let mut raw_scope: &[u8] = &[];
        let mut pos = 0usize;
        while pos < sl.len() {
            let (fnum, wt) = read_tag(sl, &mut pos)?;
            if fnum == 1 && wt == WIRE_LEN {
                raw_scope = read_len_delimited(sl, &mut pos)?;
            } else {
                skip_field(sl, &mut pos, wt)?;
            }
        }
        let scope_key = self
            .raw_scope
            .intern_option(Some(raw_scope).filter(|b| !b.is_empty()));

        let mut pushed = 0usize;
        let mut err = Ok(());
        pos = 0;
        while pos < sl.len() {
            match read_tag(sl, &mut pos) {
                Ok((2, WIRE_LEN)) => match read_len_delimited(sl, &mut pos) {
                    Ok(raw_lr) => {
                        if let Err(e) = self.push_log_record_wire(raw_lr, now) {
                            err = Err(e);
                            break;
                        }
                        pushed += 1;
                    }
                    Err(e) => {
                        err = Err(e);
                        break;
                    }
                },
                Ok((_, wt)) => {
                    if let Err(e) = skip_field(sl, &mut pos, wt) {
                        err = Err(e);
                        break;
                    }
                }
                Err(e) => {
                    err = Err(e);
                    break;
                }
            }
        }
        // Keep all column lengths synchronized even if a later record in the scope was truncated.
        if pushed > 0 {
            self.service_name.append_key_n(svc_key, pushed);
            self.raw_resource.append_key_option_n(res_key, pushed);
            self.raw_scope.append_key_option_n(scope_key, pushed);
        }
        err
    }

    fn push_log_record_wire(&mut self, raw: &[u8], now: Instant) -> Result<(), WireError> {
        let mut time_unix_nano = 0u64;
        let mut observed_time_unix_nano = 0u64;
        let mut severity_number = 0u8;
        let mut severity_text: &[u8] = &[];
        let mut body: &[u8] = &[];
        let mut trace_id: &[u8] = &[];
        let mut span_id: &[u8] = &[];
        let mut field5_count = 0usize;
        let mut elide_range: Option<(usize, usize)> = None;

        let mut pos = 0usize;
        while pos < raw.len() {
            let start = pos;
            let (fnum, wt) = read_tag(raw, &mut pos)?;
            match (fnum, wt) {
                (1, WIRE_I64) => time_unix_nano = read_fixed64(raw, &mut pos)?,
                (2, WIRE_VARINT) => {
                    let v = read_varint(raw, &mut pos)?;
                    #[allow(clippy::cast_possible_truncation)]
                    {
                        severity_number = (v & 0xFF) as u8;
                    }
                }
                (3, WIRE_LEN) => severity_text = read_len_delimited(raw, &mut pos)?,
                (5, WIRE_LEN) => {
                    field5_count += 1;
                    let any_bytes = read_len_delimited(raw, &mut pos)?;
                    let (extracted, canonical_str) = extract_any_value_string(any_bytes, 4)?;
                    body = extracted.unwrap_or(any_bytes);
                    if field5_count == 1
                        && canonical_str
                        && !body.is_empty()
                        && pos - start == 1 + varint_len(any_bytes.len()) + any_bytes.len()
                    {
                        elide_range = Some((start, pos));
                    } else {
                        elide_range = None;
                    }
                }
                (5, other) => {
                    field5_count += 1;
                    elide_range = None;
                    skip_field(raw, &mut pos, other)?;
                }
                (9, WIRE_LEN) => trace_id = read_len_delimited(raw, &mut pos)?,
                (10, WIRE_LEN) => span_id = read_len_delimited(raw, &mut pos)?,
                (11, WIRE_I64) => observed_time_unix_nano = read_fixed64(raw, &mut pos)?,
                _ => skip_field(raw, &mut pos, wt)?,
            }
        }
        let sev_text = std::str::from_utf8(severity_text).unwrap_or("");
        if severity_number == 0 && !sev_text.is_empty() {
            severity_number = severity_named(sev_text).unwrap_or(0);
        }

        self.record_log_timing(time_unix_nano, observed_time_unix_nano, now);
        self.time_unix_nano
            .append_value(i64::try_from(time_unix_nano).unwrap_or(i64::MAX));
        self.observed_time_unix_nano
            .append_value(i64::try_from(observed_time_unix_nano).unwrap_or(i64::MAX));
        self.severity_number.append_value(severity_number);
        self.severity_text.append_value(sev_text);
        self.trace_id.append_bytes(trace_id);
        self.span_id.append_bytes(span_id);
        self.body.append_value(body);
        self.append_raw_log_elided(raw, elide_range);

        self.row_count += 1;
        self.approx_bytes += 48 + body.len() + raw.len();
        Ok(())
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

    fn finish_columns(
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

        let raw_body = self.body.finish();
        let raw_otlp = self.raw_otlp_log.finish();
        let (body_col, raw_otlp_col) = finish_body_and_raw(&raw_body, raw_otlp);
        let severity_text = self.severity_text.finish()?;
        let service_name = self.service_name.finish()?;
        let raw_resource = self.raw_resource.finish()?;
        let raw_scope = self.raw_scope.finish()?;

        let columns: Vec<arrow_array::ArrayRef> = vec![
            Arc::new(self.time_unix_nano.finish()),
            Arc::new(self.observed_time_unix_nano.finish()),
            Arc::new(self.severity_number.finish()),
            Arc::new(severity_text),
            Arc::new(service_name),
            Arc::new(self.trace_id.finish()),
            Arc::new(self.span_id.finish()),
            Arc::new(body_col),
            Arc::new(raw_otlp_col),
            Arc::new(raw_resource),
            Arc::new(raw_scope),
        ];

        self.row_count = 0;
        self.approx_bytes = 0;
        self.first_log_at = None;
        self.min_ts_unix_ns = 0;

        let batch = RecordBatch::try_new(Arc::clone(&self.schema), columns)
            .map_err(|e| ColdTapError::Arrow(e.to_string()))?;
        Ok(Some(FlushedSpanBatch {
            batch,
            row_count: rows,
            raw_wire_bytes: raw_bytes,
            partition_unix_ns: partition_ns,
        }))
    }

    /// Finish the current columnar log batch into an Apache Arrow `RecordBatch` and reset.
    ///
    /// # Errors
    /// Returns [`ColdTapError::Arrow`] if Arrow construction fails.
    pub fn finish_batch(
        &mut self,
        fallback_unix_ns: u64,
    ) -> Result<Option<FlushedSpanBatch>, ColdTapError> {
        let out = self.finish_columns(fallback_unix_ns)?;
        if out.is_some() {
            self.reset_builders();
        }
        Ok(out)
    }
}

/// Canonical `DuckDB` / AWS Athena-friendly Arrow schema for archived OTLP metrics.
pub fn metric_arrow_schema() -> SchemaRef {
    Arc::new(Schema::new(vec![
        Field::new(
            "time_unix_nano",
            DataType::Timestamp(TimeUnit::Nanosecond, Some("UTC".into())),
            false,
        ),
        Field::new(
            "service_name",
            DataType::Dictionary(Box::new(DataType::Int32), Box::new(DataType::Utf8)),
            false,
        ),
        Field::new(
            "metric_name",
            DataType::Dictionary(Box::new(DataType::Int32), Box::new(DataType::Utf8)),
            false,
        ),
        Field::new(
            "metric_type",
            DataType::Dictionary(Box::new(DataType::Int32), Box::new(DataType::Utf8)),
            false,
        ),
        Field::new("value", DataType::Float64, false),
        Field::new("labels_json", DataType::Utf8, false),
        Field::new("raw_otlp_metric", DataType::Binary, false),
    ]))
}

#[derive(Clone, Copy)]
enum MetricDataKind {
    Gauge,
    Sum,
    Histogram,
    ExpHistogram,
    Summary,
}

/// A longer name, unit and description of a metric is archived with its first point only.
const MAX_REPEATED_METRIC_HEAD: usize = 512;

impl MetricDataKind {
    /// What a field of an OTLP `Metric` has, if it is one with points.
    const fn of(field: u32, wire: u8) -> Option<Self> {
        match (field, wire) {
            (5, WIRE_LEN) => Some(Self::Gauge),
            (7, WIRE_LEN) => Some(Self::Sum),
            (9, WIRE_LEN) => Some(Self::Histogram),
            (10, WIRE_LEN) => Some(Self::ExpHistogram),
            (11, WIRE_LEN) => Some(Self::Summary),
            _ => None,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Gauge => "gauge",
            Self::Sum => "sum",
            Self::Histogram => "histogram",
            Self::ExpHistogram => "exp_histogram",
            Self::Summary => "summary",
        }
    }

    const fn attr_field_num(self) -> u32 {
        match self {
            Self::Gauge | Self::Sum | Self::Summary => 7,
            Self::Histogram => 9,
            Self::ExpHistogram => 1,
        }
    }
}

struct DecodedMetricPoint {
    time_unix_nano: u64,
    value: f64,
    labels_json: String,
}

fn decode_metric_datapoint(dp: &[u8], kind: MetricDataKind) -> Option<DecodedMetricPoint> {
    let attr_field = kind.attr_field_num();
    let mut start_ts = 0u64;
    let mut ts = 0u64;
    let mut num_val = 0.0f64;
    let mut count = 0u64;
    let mut sum: Option<f64> = None;
    let mut labels = String::from("{");
    let mut label_count = 0usize;

    let mut pos = 0usize;
    while pos < dp.len() {
        let (fnum, wt) = read_tag(dp, &mut pos).ok()?;
        match (kind, fnum, wt) {
            (_, 2, WIRE_I64) => start_ts = read_fixed64(dp, &mut pos).ok()?,
            (_, 3, WIRE_I64) => ts = read_fixed64(dp, &mut pos).ok()?,
            (MetricDataKind::Gauge | MetricDataKind::Sum, 4, WIRE_I64) => {
                num_val = f64::from_bits(read_fixed64(dp, &mut pos).ok()?);
            }
            (MetricDataKind::Gauge | MetricDataKind::Sum, 6, WIRE_I64) => {
                let bits = read_fixed64(dp, &mut pos).ok()?;
                #[allow(clippy::cast_precision_loss)]
                {
                    num_val = i64::from_ne_bytes(bits.to_ne_bytes()) as f64;
                }
            }
            (
                MetricDataKind::Histogram | MetricDataKind::ExpHistogram | MetricDataKind::Summary,
                4,
                WIRE_I64,
            ) => {
                count = read_fixed64(dp, &mut pos).ok()?;
            }
            (
                MetricDataKind::Histogram | MetricDataKind::ExpHistogram | MetricDataKind::Summary,
                5,
                WIRE_I64,
            ) => {
                sum = Some(f64::from_bits(read_fixed64(dp, &mut pos).ok()?));
            }
            (_, f, WIRE_LEN) if f == attr_field => {
                let kv = read_len_delimited(dp, &mut pos).ok()?;
                append_otlp_kv_json(kv, &mut labels, &mut label_count);
            }
            _ => skip_field(dp, &mut pos, wt).ok()?,
        }
    }
    labels.push('}');

    let time_unix_nano = if ts > 0 { ts } else { start_ts };
    #[allow(clippy::cast_precision_loss)]
    let value = match kind {
        MetricDataKind::Gauge | MetricDataKind::Sum => num_val,
        MetricDataKind::Histogram | MetricDataKind::ExpHistogram | MetricDataKind::Summary => {
            sum.unwrap_or(count as f64)
        }
    };

    Some(DecodedMetricPoint {
        time_unix_nano,
        value,
        labels_json: labels,
    })
}

fn append_otlp_kv_json(kv: &[u8], out: &mut String, count: &mut usize) {
    let mut key: &[u8] = &[];
    let mut val_raw: Option<&[u8]> = None;
    let mut pos = 0usize;
    while pos < kv.len() {
        let Ok((fnum, wt)) = read_tag(kv, &mut pos) else {
            return;
        };
        match (fnum, wt) {
            (1, WIRE_LEN) => {
                let Ok(k) = read_len_delimited(kv, &mut pos) else {
                    return;
                };
                key = k;
            }
            (2, WIRE_LEN) => {
                let Ok(v) = read_len_delimited(kv, &mut pos) else {
                    return;
                };
                val_raw = Some(v);
            }
            _ => {
                if skip_field(kv, &mut pos, wt).is_err() {
                    return;
                }
            }
        }
    }
    if key.is_empty() {
        return;
    }
    if *count > 0 {
        out.push(',');
    }
    let key_str = String::from_utf8_lossy(key);
    push_json_str(out, key_str.as_ref());
    out.push(':');
    match val_raw {
        Some(av) => push_otlp_any_value_json(av, out),
        None => out.push_str("null"),
    }
    *count += 1;
}

fn push_otlp_any_value_json(av: &[u8], out: &mut String) {
    use std::fmt::Write as _;

    let mut pos = 0usize;
    while pos < av.len() {
        let Ok((fnum, wt)) = read_tag(av, &mut pos) else {
            break;
        };
        match (fnum, wt) {
            (1, WIRE_LEN) => {
                if let Ok(s) = read_len_delimited(av, &mut pos) {
                    push_json_str(out, &String::from_utf8_lossy(s));
                    return;
                }
                break;
            }
            (2, WIRE_VARINT) => {
                if let Ok(v) = read_varint(av, &mut pos) {
                    out.push_str(if v == 0 { "false" } else { "true" });
                    return;
                }
                break;
            }
            (3, WIRE_VARINT) => {
                if let Ok(v) = read_varint(av, &mut pos) {
                    let _ = write!(out, "{}", i64::from_ne_bytes(v.to_ne_bytes()));
                    return;
                }
                break;
            }
            (4, WIRE_I64) => {
                if let Ok(bits) = read_fixed64(av, &mut pos) {
                    let f = f64::from_bits(bits);
                    if f.is_finite() {
                        let _ = write!(out, "{f}");
                    } else {
                        out.push_str("null");
                    }
                    return;
                }
                break;
            }
            (7, WIRE_LEN) => {
                if let Ok(b) = read_len_delimited(av, &mut pos) {
                    const HEX: &[u8; 16] = b"0123456789abcdef";
                    out.push('"');
                    for &byte in b {
                        out.push(HEX[(byte >> 4) as usize] as char);
                        out.push(HEX[(byte & 0x0F) as usize] as char);
                    }
                    out.push('"');
                    return;
                }
                break;
            }
            _ => {
                if skip_field(av, &mut pos, wt).is_err() {
                    break;
                }
            }
        }
    }
    out.push_str("null");
}

/// Streaming, bounded-memory Arrow `RecordBatch` builder for archived OTLP metrics.
pub struct MetricArrowBatcher {
    schema: SchemaRef,
    max_rows: usize,
    max_bytes: usize,
    flush_interval: Duration,
    row_count: usize,
    approx_bytes: usize,
    first_metric_at: Option<Instant>,
    min_ts_unix_ns: u64,
    time_unix_nano: TimestampNanosecondBuilder,
    service_name: StringDictionaryBuilder<Int32Type>,
    metric_name: StringDictionaryBuilder<Int32Type>,
    metric_type: StringDictionaryBuilder<Int32Type>,
    value: Float64Builder,
    labels_json: StringBuilder,
    raw_otlp_metric: BinaryBuilder,
}

impl fmt::Debug for MetricArrowBatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MetricArrowBatcher")
            .field("max_rows", &self.max_rows)
            .field("max_bytes", &self.max_bytes)
            .field("row_count", &self.row_count)
            .finish_non_exhaustive()
    }
}

impl MetricArrowBatcher {
    /// Construct a new bounded Arrow metrics batcher sized cleanly to `max_rows` / `max_bytes`.
    pub fn new(max_rows: usize, max_bytes: usize, flush_interval: Duration) -> Self {
        let max_rows = max_rows.max(1);
        let max_bytes = max_bytes.max(1024);
        let cap = max_rows.clamp(1, 32_768);
        let data_cap = (max_bytes / 2).clamp(4096, 16 * 1024 * 1024);
        Self {
            schema: metric_arrow_schema(),
            max_rows,
            max_bytes,
            flush_interval,
            row_count: 0,
            approx_bytes: 0,
            first_metric_at: None,
            min_ts_unix_ns: 0,
            time_unix_nano: TimestampNanosecondBuilder::with_capacity(cap).with_timezone("UTC"),
            service_name: StringDictionaryBuilder::with_capacity(cap, 64, 1024),
            metric_name: StringDictionaryBuilder::with_capacity(cap, 256, 4096),
            metric_type: StringDictionaryBuilder::with_capacity(cap, 8, 64),
            value: Float64Builder::with_capacity(cap),
            labels_json: StringBuilder::with_capacity(cap, data_cap),
            raw_otlp_metric: BinaryBuilder::with_capacity(cap, data_cap),
        }
    }

    fn reset_builders(&mut self) {
        let cap = self.max_rows.clamp(1, 32_768);
        let data_cap = (self.max_bytes / 2).clamp(4096, 16 * 1024 * 1024);
        self.time_unix_nano = TimestampNanosecondBuilder::with_capacity(cap).with_timezone("UTC");
        self.service_name = StringDictionaryBuilder::with_capacity(cap, 64, 1024);
        self.metric_name = StringDictionaryBuilder::with_capacity(cap, 256, 4096);
        self.metric_type = StringDictionaryBuilder::with_capacity(cap, 8, 64);
        self.value = Float64Builder::with_capacity(cap);
        self.labels_json = StringBuilder::with_capacity(cap, data_cap);
        self.raw_otlp_metric = BinaryBuilder::with_capacity(cap, data_cap);
    }

    /// Number of metric datapoints currently accumulated in this batch.
    #[inline]
    pub const fn row_count(&self) -> usize {
        self.row_count
    }

    /// Returns `true` when no metric datapoints are currently accumulated.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.row_count == 0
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
        self.first_metric_at
            .is_some_and(|first| now.saturating_duration_since(first) >= self.flush_interval)
    }

    /// Parse raw OTLP `ExportMetricsServiceRequest` wire bytes and append every datapoint into
    /// the columnar Arrow builders. Returns the number of datapoints appended.
    pub fn push_otlp_metrics_wire(&mut self, payload: &[u8]) -> usize {
        self.push_otlp_metrics_wire_at(payload, Instant::now())
    }

    fn push_otlp_metrics_wire_at(&mut self, payload: &[u8], now: Instant) -> usize {
        let mut pushed = 0usize;
        let mut pos = 0usize;
        while pos < payload.len() {
            let Ok((fnum, wt)) = read_tag(payload, &mut pos) else {
                break;
            };
            if fnum == 1 && wt == WIRE_LEN {
                let Ok(rm_bytes) = read_len_delimited(payload, &mut pos) else {
                    break;
                };
                pushed += self.push_resource_metrics(rm_bytes, now);
            } else if skip_field(payload, &mut pos, wt).is_err() {
                break;
            }
        }
        pushed
    }

    fn push_resource_metrics(&mut self, rm_bytes: &[u8], now: Instant) -> usize {
        let mut service_name: &[u8] = &[];
        let mut pos = 0usize;
        while pos < rm_bytes.len() {
            let Ok((fnum, wt)) = read_tag(rm_bytes, &mut pos) else {
                return 0;
            };
            if fnum == 1 && wt == WIRE_LEN {
                let Ok(res_bytes) = read_len_delimited(rm_bytes, &mut pos) else {
                    return 0;
                };
                if let Ok(svc) = extract_resource_service_name(res_bytes)
                    && !svc.is_empty()
                {
                    service_name = svc;
                }
            } else if skip_field(rm_bytes, &mut pos, wt).is_err() {
                return 0;
            }
        }

        let svc_str = std::str::from_utf8(service_name)
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown");

        let mut pushed = 0usize;
        pos = 0;
        while pos < rm_bytes.len() {
            let Ok((fnum, wt)) = read_tag(rm_bytes, &mut pos) else {
                break;
            };
            if fnum == 2 && wt == WIRE_LEN {
                let Ok(sm_bytes) = read_len_delimited(rm_bytes, &mut pos) else {
                    break;
                };
                pushed += self.push_scope_metrics(sm_bytes, svc_str, now);
            } else if skip_field(rm_bytes, &mut pos, wt).is_err() {
                break;
            }
        }
        pushed
    }

    fn push_scope_metrics(&mut self, sm_bytes: &[u8], service_name: &str, now: Instant) -> usize {
        let mut pushed = 0usize;
        let mut pos = 0usize;
        while pos < sm_bytes.len() {
            let Ok((fnum, wt)) = read_tag(sm_bytes, &mut pos) else {
                break;
            };
            if fnum == 2 && wt == WIRE_LEN {
                let Ok(raw_metric) = read_len_delimited(sm_bytes, &mut pos) else {
                    break;
                };
                pushed += self.push_metric_wire(raw_metric, service_name, now);
            } else if skip_field(sm_bytes, &mut pos, wt).is_err() {
                break;
            }
        }
        pushed
    }

    fn push_metric_wire(&mut self, raw_metric: &[u8], service_name: &str, now: Instant) -> usize {
        let mut raw_name: &[u8] = &[];
        // What the metric has besides its points.
        let mut head = Vec::new();
        let mut pos = 0usize;
        while pos < raw_metric.len() {
            let start = pos;
            let Ok((fnum, wt)) = read_tag(raw_metric, &mut pos) else {
                return 0;
            };
            if fnum == 1 && wt == WIRE_LEN {
                let Ok(name_bytes) = read_len_delimited(raw_metric, &mut pos) else {
                    return 0;
                };
                raw_name = name_bytes;
            } else if skip_field(raw_metric, &mut pos, wt).is_err() {
                return 0;
            }
            if MetricDataKind::of(fnum, wt).is_none() {
                head.extend_from_slice(&raw_metric[start..pos]);
            }
        }
        let metric_name = std::str::from_utf8(raw_name)
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown");

        let mut pushed = 0usize;
        pos = 0;
        while pos < raw_metric.len() {
            let Ok((fnum, wt)) = read_tag(raw_metric, &mut pos) else {
                break;
            };
            if let Some(data_kind) = MetricDataKind::of(fnum, wt) {
                let Ok(container) = read_len_delimited(raw_metric, &mut pos) else {
                    break;
                };
                pushed += self.push_metric_container(
                    container,
                    (fnum, data_kind),
                    service_name,
                    metric_name,
                    &mut head,
                    now,
                );
            } else if skip_field(raw_metric, &mut pos, wt).is_err() {
                break;
            }
        }
        pushed
    }

    /// Append the points of a metric. The raw metric in each row has only the point of that row, since
    /// a metric with many points would fill the memory with all of them in each. A long `head` is
    /// only in the first row.
    fn push_metric_container(
        &mut self,
        container: &[u8],
        (field, kind): (u32, MetricDataKind),
        service_name: &str,
        metric_name: &str,
        head: &mut Vec<u8>,
        now: Instant,
    ) -> usize {
        // What there is besides the points, such as whether a sum only grows.
        let (mut about, mut raw, mut data) = (Vec::new(), Vec::new(), Vec::new());
        let mut pos = 0usize;
        loop {
            let start = pos;
            let Some((number, _)) = next_field(container, &mut pos) else {
                break;
            };
            if number != 1 {
                about.extend_from_slice(&container[start..pos]);
            }
        }
        let mut pushed = 0usize;
        let mut pos = 0usize;
        while pos < container.len() {
            let Ok((fnum, wt)) = read_tag(container, &mut pos) else {
                break;
            };
            if fnum == 1 && wt == WIRE_LEN {
                let Ok(dp_bytes) = read_len_delimited(container, &mut pos) else {
                    break;
                };
                if let Some(pt) = decode_metric_datapoint(dp_bytes, kind) {
                    raw.clear();
                    raw.extend_from_slice(head);
                    data.clear();
                    data.extend_from_slice(&about);
                    append_len_field(1, dp_bytes, &mut data);
                    append_len_field(field, &data, &mut raw);
                    self.append_metric_point(service_name, metric_name, kind, &pt, &raw, now);
                    pushed += 1;
                    if head.len() + about.len() > MAX_REPEATED_METRIC_HEAD {
                        head.clear();
                    }
                    if about.len() > MAX_REPEATED_METRIC_HEAD {
                        about.clear();
                    }
                }
            } else if skip_field(container, &mut pos, wt).is_err() {
                break;
            }
        }
        pushed
    }

    fn append_metric_point(
        &mut self,
        service_name: &str,
        metric_name: &str,
        kind: MetricDataKind,
        pt: &DecodedMetricPoint,
        raw_metric: &[u8],
        now: Instant,
    ) {
        if self.first_metric_at.is_none() {
            self.first_metric_at = Some(now);
            self.min_ts_unix_ns = pt.time_unix_nano;
        } else if pt.time_unix_nano > 0
            && (self.min_ts_unix_ns == 0 || pt.time_unix_nano < self.min_ts_unix_ns)
        {
            self.min_ts_unix_ns = pt.time_unix_nano;
        }

        let ts_i64 = i64::try_from(pt.time_unix_nano).unwrap_or(i64::MAX);
        self.time_unix_nano.append_value(ts_i64);
        self.service_name.append_value(service_name);
        self.metric_name.append_value(metric_name);
        self.metric_type.append_value(kind.as_str());
        self.value.append_value(pt.value);
        self.labels_json.append_value(&pt.labels_json);
        self.raw_otlp_metric.append_value(raw_metric);

        self.row_count += 1;
        self.approx_bytes = self.approx_bytes.saturating_add(
            48 + service_name.len() + metric_name.len() + pt.labels_json.len() + raw_metric.len(),
        );
    }

    fn finish_columns(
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
            Arc::new(self.service_name.finish()),
            Arc::new(self.metric_name.finish()),
            Arc::new(self.metric_type.finish()),
            Arc::new(self.value.finish()),
            Arc::new(self.labels_json.finish()),
            Arc::new(self.raw_otlp_metric.finish()),
        ];

        self.row_count = 0;
        self.approx_bytes = 0;
        self.first_metric_at = None;
        self.min_ts_unix_ns = 0;

        let batch = RecordBatch::try_new(Arc::clone(&self.schema), columns)
            .map_err(|e| ColdTapError::Arrow(e.to_string()))?;
        Ok(Some(FlushedSpanBatch {
            batch,
            row_count: rows,
            raw_wire_bytes: raw_bytes,
            partition_unix_ns: partition_ns,
        }))
    }

    /// Finish the current columnar metrics batch into an Apache Arrow `RecordBatch` and reset.
    ///
    /// # Errors
    /// Returns [`ColdTapError::Arrow`] if Arrow construction fails.
    pub fn finish_batch(
        &mut self,
        fallback_unix_ns: u64,
    ) -> Result<Option<FlushedSpanBatch>, ColdTapError> {
        let out = self.finish_columns(fallback_unix_ns)?;
        if out.is_some() {
            self.reset_builders();
        }
        Ok(out)
    }

    /// Finish the current columnar metrics batch into `(RecordBatch, partition_unix_ns)` and reset.
    ///
    /// # Errors
    /// Returns [`ColdTapError::Arrow`] if Arrow construction fails.
    pub fn finish(&mut self) -> Result<Option<(RecordBatch, u64)>, ColdTapError> {
        Ok(self
            .finish_batch(unix_now_ns())?
            .map(|flushed| (flushed.batch, flushed.partition_unix_ns)))
    }
}

/// Canonical `DuckDB` / AWS Athena-friendly Arrow schema for archived OTLP spans.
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

const HOUR_NS: i64 = 3_600_000_000_000;
/// Events with times that are all over the place do not become more files than this.
const MAX_HOURS: usize = 24;

impl FlushedSpanBatch {
    /// Cut it by the hour of the events. The folder of a file says which hour is in it, so readers do
    /// not find events of another one there. The first of the columns `times` that has one counts.
    fn by_hour(self, times: &[&str], now_ns: u64) -> Result<Vec<Self>, ColdTapError> {
        let columns: Vec<_> = times
            .iter()
            .filter_map(|name| {
                let column = self.batch.column_by_name(name)?;
                column.as_primitive_opt::<TimestampNanosecondType>()
            })
            .collect();
        let rows = self.batch.num_rows();
        if rows < 2 {
            return Ok(vec![self]);
        }
        let now_ns = i64::try_from(now_ns).unwrap_or(i64::MAX);
        let hour_of = |row: usize| {
            columns
                .iter()
                .map(|column| column.value(row))
                .find(|&ns| ns > 0)
                .unwrap_or(now_ns)
                / HOUR_NS
        };
        let first_hour = hour_of(0);
        if (1..rows).all(|r| hour_of(r) == first_hour) {
            return Ok(vec![self]);
        }
        let hours: Vec<i64> = (0..rows).map(hour_of).collect();
        let mut counts = BTreeMap::new();
        for hour in &hours {
            *counts.entry(*hour).or_insert(0_usize) += 1;
        }
        if counts.len() < 2 {
            return Ok(vec![self]);
        }
        let mut largest: Vec<(i64, usize)> = counts.into_iter().collect();
        largest.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
        let others: BTreeSet<i64> = largest.iter().skip(MAX_HOURS).map(|of| of.0).collect();
        let parts = largest.iter().take(MAX_HOURS).enumerate();
        let parts = parts.map(|(at, (hour, _))| {
            let is_in = |of: &i64| of == hour || (at == 0 && others.contains(of));
            let rows: BooleanArray = hours.iter().map(|of| Some(is_in(of))).collect();
            let batch = filter_record_batch(&self.batch, &rows)
                .map_err(|e| ColdTapError::Arrow(e.to_string()))?;
            let row_count = batch.num_rows();
            Ok(Self {
                raw_wire_bytes: self.raw_wire_bytes * row_count as u64 / hours.len() as u64,
                partition_unix_ns: u64::try_from(hour * HOUR_NS).unwrap_or(0),
                batch,
                row_count,
            })
        });
        parts.collect()
    }
}

/// Streaming, bounded-memory Arrow `RecordBatch` builder for archived OTLP spans.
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

    fn finish_columns(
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

        Ok(Some(FlushedSpanBatch {
            batch,
            row_count: rows,
            raw_wire_bytes: raw_bytes,
            partition_unix_ns: part_ns,
        }))
    }

    /// Finalize accumulated rows into a typed Arrow [`RecordBatch`] and reset the batcher cleanly.
    ///
    /// # Errors
    /// Returns [`ColdTapError::Arrow`] if Arrow `RecordBatch` assembly fails.
    pub fn finish_batch(
        &mut self,
        fallback_unix_ns: u64,
    ) -> Result<Option<FlushedSpanBatch>, ColdTapError> {
        let out = self.finish_columns(fallback_unix_ns)?;
        if out.is_some() {
            self.reset_builders();
        }
        Ok(out)
    }
}

/// Reusable index-building buffers kept per [`Encoder`] to avoid per-file allocations.
struct IndexScratch {
    words: WordIndexBuilder,
    trigrams: TrigramSet,
    index_bytes: Vec<u8>,
}

impl IndexScratch {
    fn new_v2() -> Self {
        Self {
            words: WordIndexBuilder::v2(),
            trigrams: TrigramSet::default(),
            index_bytes: Vec::new(),
        }
    }
}

/// Encode an Arrow [`RecordBatch`] into a Zstd-compressed Parquet byte buffer with dictionary
/// encoding and page-level min/max statistics for `DuckDB` / AWS Athena predicate pushdown.
///
/// # Errors
/// Returns [`ColdTapError::Parquet`] if the Zstd level is invalid or Parquet serialization fails.
pub fn encode_parquet_zstd(batch: &RecordBatch, zstd_level: i32) -> Result<Bytes, ColdTapError> {
    let mut out = Vec::with_capacity((batch.get_array_memory_size() / 4).max(4096));
    let mut scratch = IndexScratch::new_v2();
    encode_parquet_zstd_into(batch, zstd_level, None, &mut scratch, &mut out)?;
    Ok(Bytes::from(out))
}

#[cfg(test)]
fn build_search_index(batch: &RecordBatch) -> (WordIndexBuilder, Option<BodyTokenFilter>) {
    let mut words = WordIndexBuilder::default();
    let mut trigrams = TrigramSet::default();
    let filter = build_search_index_into(batch, &mut words, &mut trigrams);
    (words, filter)
}

/// Pre-extracted word hashes per dictionary value of `raw_resource`, or raw per-row binary.
enum ResourceWords<'a> {
    Dict(&'a DictionaryArray<Int32Type>, Vec<Vec<u64>>),
    Plain(&'a BinaryArray),
}

impl<'a> ResourceWords<'a> {
    fn of(batch: &'a RecordBatch, version: WordIndexVersion) -> Option<Self> {
        let col = batch.column_by_name("raw_resource")?;
        if let Some(dict) = col.as_dictionary_opt::<Int32Type>() {
            let values = dict.values().as_binary_opt::<i32>()?;
            let per_entry = (0..values.len())
                .map(|i| {
                    let mut keys = Vec::new();
                    if !values.is_null(i) {
                        extract_resource_word_keys(values.value(i), version, &mut keys);
                    }
                    keys
                })
                .collect();
            return Some(Self::Dict(dict, per_entry));
        }
        col.as_binary_opt::<i32>().map(Self::Plain)
    }

    fn add_row(&self, row: usize, words: &mut WordIndexBuilder) {
        match self {
            Self::Dict(dict, per_entry) => {
                if !dict.is_null(row)
                    && let Ok(key) = usize::try_from(dict.keys().value(row))
                    && let Some(hashes) = per_entry.get(key)
                {
                    for &h in hashes {
                        words.add_key(h);
                    }
                }
            }
            Self::Plain(arr) => {
                if !arr.is_null(row) {
                    for_each_attribute(arr.value(row), 1, |_name, val| {
                        for_each_any_value_index_text(val, |text| words.add_text(text));
                    });
                }
            }
        }
    }
}

/// Depth limit matching search-side OTLP `KeyValueList` traversal.
const MAX_INDEX_ATTR_DEPTH: usize = 32;

/// Emit all text slices to word-index for an OTLP `AnyValue`, including raw string leaves inside
/// nested `KeyValueList` / `ArrayValue` containers so words after JSON-escaped control characters
/// are indexed individually.
fn for_each_any_value_index_text(val: &[u8], mut f: impl FnMut(&[u8])) {
    let text = value_text(val);
    f(&text);
    if text.starts_with(b"{") || text.starts_with(b"[") {
        for_each_nested_any_value_leaf(val, 0, &mut f);
    }
}

fn for_each_nested_any_value_leaf(av: &[u8], depth: usize, f: &mut dyn FnMut(&[u8])) {
    if depth >= MAX_INDEX_ATTR_DEPTH {
        return;
    }
    let mut pos = 0usize;
    while let Ok((fnum, wt)) = read_tag(av, &mut pos) {
        match (fnum, wt) {
            (1, WIRE_LEN) if depth > 0 => {
                if let Ok(bytes) = read_len_delimited(av, &mut pos) {
                    f(bytes);
                }
                return;
            }
            (5, WIRE_LEN) => {
                if depth >= 16 {
                    f(&value_text(av));
                }
                if let Ok(inner) = read_len_delimited(av, &mut pos) {
                    let mut ap = 0usize;
                    while let Ok((af, awt)) = read_tag(inner, &mut ap) {
                        if af == 1 && awt == WIRE_LEN {
                            let Ok(elem) = read_len_delimited(inner, &mut ap) else {
                                return;
                            };
                            for_each_nested_any_value_leaf(elem, depth + 1, f);
                        } else if skip_field(inner, &mut ap, awt).is_err() {
                            return;
                        }
                    }
                }
                return;
            }
            (6, WIRE_LEN) => {
                if depth >= 16 {
                    f(&value_text(av));
                }
                if let Ok(inner) = read_len_delimited(av, &mut pos) {
                    for_each_attribute(inner, 1, |_name, child| {
                        for_each_nested_any_value_leaf(child, depth + 1, f);
                    });
                }
                return;
            }
            (2 | 3, WIRE_VARINT) | (4, WIRE_I64) | (7, WIRE_LEN) if depth >= 16 => {
                f(&value_text(av));
                return;
            }
            _ if skip_field(av, &mut pos, wt).is_ok() => {}
            _ => return,
        }
    }
}

fn extract_resource_word_keys(raw_resource: &[u8], version: WordIndexVersion, out: &mut Vec<u64>) {
    out.clear();
    for_each_attribute(raw_resource, 1, |_name, val| {
        for_each_any_value_index_text(val, |text| match version {
            WordIndexVersion::V1 => for_each_word(text, |k| out.push(k)),
            WordIndexVersion::V2 => for_each_word_v2(text, |k| out.push(k)),
        });
    });
    out.sort_unstable();
    out.dedup();
}

/// Also index unescaped words inside JSON string literals when escapes are present.
#[inline]
fn add_json_escaped_words(raw: &[u8], words: &mut WordIndexBuilder) {
    if !raw.trim_ascii_start().starts_with(b"{") || memchr::memchr(b'\\', raw).is_none() {
        return;
    }
    let mut i = 0usize;
    while let Some(rel) = memchr::memchr(b'"', &raw[i..]) {
        let start = i + rel;
        i = start + 1;
        let mut has_escape = false;
        let mut closed = false;
        while let Some(step) = memchr::memchr2(b'"', b'\\', &raw[i..]) {
            i += step;
            if raw[i] == b'\\' {
                has_escape = true;
                i = (i + 2).min(raw.len());
            } else {
                i += 1;
                closed = true;
                if has_escape {
                    let unescaped = crate::sources::mini_json::value_as_string(&raw[start..i]);
                    words.add_text(unescaped.as_bytes());
                }
                break;
            }
        }
        if !closed {
            break;
        }
    }
}

/// Build the word index and, for logs, the trigram filter directly from Arrow columns.
#[allow(clippy::too_many_lines)]
fn build_search_index_into(
    batch: &RecordBatch,
    words: &mut WordIndexBuilder,
    trigrams: &mut TrigramSet,
) -> Option<BodyTokenFilter> {
    words.reset();
    let rows = batch.num_rows();
    let body_col = batch
        .column_by_name("body")
        .and_then(|c| c.as_string_opt::<i32>());
    let is_log = body_col.is_some();
    if is_log {
        trigrams.clear();
    }
    let span_name_col = if is_log {
        None
    } else {
        batch.column_by_name("span_name")
    };
    let span_name_plain = span_name_col.and_then(|c| c.as_string_opt::<i32>());
    let span_name_dict = span_name_col
        .and_then(|c| c.as_dictionary_opt::<Int32Type>())
        .and_then(|d| Some((d, d.values().as_string_opt::<i32>()?)));

    let raw_log_col = batch
        .column_by_name("raw_otlp_log")
        .and_then(|c| c.as_binary_opt::<i32>());
    let raw_span_col = batch
        .column_by_name("raw_otlp_span")
        .and_then(|c| c.as_binary_opt::<i32>());
    let labels_col = batch
        .column_by_name("labels_json")
        .and_then(|c| c.as_string_opt::<i32>());
    let resources = ResourceWords::of(batch, words.version());

    let trace_col = batch
        .column_by_name("trace_id")
        .filter(|c| c.null_count() < rows);
    let trace_bin = trace_col.and_then(|c| c.as_binary_opt::<i32>());
    let trace_fixed = trace_col.and_then(|c| c.as_fixed_size_binary_opt());

    let svc_col = batch.column_by_name("service_name");
    let svc_plain = svc_col.and_then(|c| c.as_string_opt::<i32>());
    let svc_dict = svc_col
        .and_then(|c| c.as_dictionary_opt::<Int32Type>())
        .and_then(|d| {
            let vals = d.values().as_string_opt::<i32>()?;
            let keys: Vec<u64> = (0..vals.len())
                .map(|i| service_key(vals.value(i).as_bytes()))
                .collect();
            Some((d, keys))
        });
    let empty_svc_key = service_key(b"");

    let mut total_body_bytes = 0usize;
    for row in 0..rows {
        words.next_row();
        if let Some(col) = trace_bin {
            if !col.is_null(row)
                && let Some(key) = trace_id_key(col.value(row))
            {
                words.add_key(key);
            }
        } else if let Some(col) = trace_fixed
            && !col.is_null(row)
            && let Some(key) = trace_id_key(col.value(row))
        {
            words.add_key(key);
        }

        if let Some((dict, ref keys)) = svc_dict {
            let key = if dict.is_null(row) {
                empty_svc_key
            } else {
                usize::try_from(dict.keys().value(row))
                    .ok()
                    .and_then(|idx| keys.get(idx).copied())
                    .unwrap_or(empty_svc_key)
            };
            words.add_key(key);
        } else if let Some(col) = svc_plain {
            let bytes = if col.is_null(row) {
                b""
            } else {
                col.value(row).as_bytes()
            };
            words.add_key(service_key(bytes));
        }

        if let Some(col) = body_col {
            if !col.is_null(row) {
                let bytes = col.value(row).as_bytes();
                total_body_bytes += bytes.len();
                words.add_text_with_trigrams(bytes, Some(&mut *trigrams));
                add_json_escaped_words(bytes, words);
            }
        } else if let Some(col) = span_name_plain {
            if !col.is_null(row) {
                words.add_text(col.value(row).as_bytes());
            }
        } else if let Some((dict, vals)) = span_name_dict
            && !dict.is_null(row)
            && let Ok(idx) = usize::try_from(dict.keys().value(row))
        {
            words.add_text(vals.value(idx).as_bytes());
        }

        if let Some(col) = raw_log_col
            && !col.is_null(row)
        {
            for_each_attribute(col.value(row), 6, |_name, val| {
                for_each_any_value_index_text(val, |text| words.add_text(text));
            });
        }
        if let Some(col) = raw_span_col
            && !col.is_null(row)
        {
            for_each_attribute(col.value(row), 9, |_name, val| {
                for_each_any_value_index_text(val, |text| words.add_text(text));
            });
        }
        if let Some(col) = labels_col
            && !col.is_null(row)
        {
            let bytes = col.value(row).as_bytes();
            words.add_text(bytes);
            add_json_escaped_words(bytes, words);
        }
        if let Some(ref res) = resources {
            res.add_row(row, words);
        }
    }

    is_log.then(|| {
        let mut filter = BodyTokenFilter::with_body_bytes_hint(total_body_bytes);
        filter.insert_trigrams(trigrams);
        filter
    })
}

fn is_small_dict_col(batch: &RecordBatch, name: &str) -> bool {
    let Some(col) = batch.column_by_name(name) else {
        return false;
    };
    let Some(dict) = col.as_dictionary_opt::<Int32Type>() else {
        return false;
    };
    let vals = dict.values();
    if vals.len() > 64 {
        return false;
    }
    if let Some(s) = vals.as_string_opt::<i32>() {
        s.value_data().len() <= 4096
    } else if let Some(b) = vals.as_binary_opt::<i32>() {
        b.value_data().len() <= 4096
    } else {
        false
    }
}

fn is_all_null_col(batch: &RecordBatch, name: &str) -> bool {
    let rows = batch.num_rows();
    rows > 0
        && batch
            .column_by_name(name)
            .is_some_and(|c| c.null_count() == rows)
}

fn build_parquet_writer_props(
    batch: &RecordBatch,
    zstd_level: i32,
) -> Result<WriterProperties, ColdTapError> {
    let level = ZstdLevel::try_new(zstd_level).map_err(|e| ColdTapError::Parquet(e.to_string()))?;
    let mut props_builder = WriterProperties::builder()
        .set_compression(Compression::ZSTD(level))
        .set_dictionary_enabled(true)
        .set_statistics_enabled(EnabledStatistics::Page)
        .set_write_batch_size(CHUNK_ROWS)
        .set_data_page_row_count_limit(CHUNK_ROWS)
        .set_data_page_size_limit(4 * 1024 * 1024)
        .set_max_row_group_row_count(Some(batch.num_rows().max(1)));

    // Almost every row has its own value here. A dictionary would only be one more large page that
    // every reader has to decode first.
    for name in [
        "time_unix_nano",
        "observed_time_unix_nano",
        "start_time_unix_nano",
        "duration_ns",
        "trace_id",
        "span_id",
        "parent_span_id",
        "body",
        "raw_otlp_log",
        "raw_otlp_span",
        "raw_otlp_metric",
    ] {
        props_builder = props_builder.set_column_dictionary_enabled(ColumnPath::from(name), false);
    }

    // Timestamps and durations delta-pack tightly without paying Zstd compression cost.
    let schema = batch.schema();
    for name in [
        "time_unix_nano",
        "observed_time_unix_nano",
        "start_time_unix_nano",
        "duration_ns",
    ] {
        if let Ok(field) = schema.field_with_name(name)
            && matches!(
                field.data_type(),
                DataType::Int64 | DataType::Timestamp(TimeUnit::Nanosecond, _)
            )
        {
            props_builder = props_builder
                .set_column_encoding(ColumnPath::from(name), Encoding::DELTA_BINARY_PACKED)
                .set_column_compression(ColumnPath::from(name), Compression::UNCOMPRESSED);
        }
    }

    // Tiny dictionary/RLE and all-null pages are smaller without a Zstd frame header and avoid
    // per-page Zstd compressor setup.
    for name in [
        "severity_number",
        "status_code",
        "span_kind",
        "http_status_code",
    ] {
        if batch.column_by_name(name).is_some() {
            props_builder = props_builder
                .set_column_compression(ColumnPath::from(name), Compression::UNCOMPRESSED);
        }
    }
    for name in ["severity_text", "service_name", "raw_resource", "raw_scope"] {
        if is_small_dict_col(batch, name) {
            props_builder = props_builder
                .set_column_compression(ColumnPath::from(name), Compression::UNCOMPRESSED);
        }
    }
    for name in ["trace_id", "span_id", "parent_span_id"] {
        if is_all_null_col(batch, name) {
            props_builder = props_builder
                .set_column_compression(ColumnPath::from(name), Compression::UNCOMPRESSED);
        }
    }

    Ok(props_builder.build())
}

fn encode_parquet_zstd_into(
    batch: &RecordBatch,
    zstd_level: i32,
    meta: Option<KeyValue>,
    scratch: &mut IndexScratch,
    out: &mut Vec<u8>,
) -> Result<(), ColdTapError> {
    let props = build_parquet_writer_props(batch, zstd_level)?;
    let filter = build_search_index_into(batch, &mut scratch.words, &mut scratch.trigrams);
    let elided_log_body =
        batch.column_by_name("body").is_some() && batch.column_by_name("raw_otlp_log").is_some();

    out.clear();
    let mut writer = ArrowWriter::try_new(&mut *out, batch.schema(), Some(props))
        .map_err(|e| ColdTapError::Parquet(e.to_string()))?;
    writer
        .write(batch)
        .map_err(|e| ColdTapError::Parquet(e.to_string()))?;
    if elided_log_body {
        writer.append_key_value_metadata(KeyValue::new(
            LOG_BODY_ELIDED_META_KEY.to_owned(),
            "1".to_owned(),
        ));
    }
    if let Some(meta) = meta {
        writer.append_key_value_metadata(meta);
    }
    if let Some(filter) = filter {
        writer.append_key_value_metadata(KeyValue::new(
            BODY_TOKEN_FILTER_META_KEY.to_owned(),
            filter.encode_metadata_value(),
        ));
    }
    if let Some(mut layout) = scratch.words.finish_into(&mut scratch.index_bytes) {
        writer
            .flush()
            .map_err(|e| ColdTapError::Parquet(e.to_string()))?;
        layout.offset = writer.bytes_written() as u64;
        writer
            .write_all(&scratch.index_bytes)
            .map_err(|e| ColdTapError::Parquet(e.to_string()))?;
        writer.append_key_value_metadata(KeyValue::new(
            scratch.words.version().meta_key().to_owned(),
            layout.to_meta(),
        ));
        writer.append_key_value_metadata(KeyValue::new(
            WORD_INDEX_ATTRS_META_KEY.to_owned(),
            "1".to_owned(),
        ));
    }
    writer
        .close()
        .map_err(|e| ColdTapError::Parquet(e.to_string()))?;
    Ok(())
}

// ============================================================================
// Direct Log Parquet Encoder (OTLP wire -> Parquet pages -> reused Zstd CCtx)
// ============================================================================

const LOG_PAGE_MAX_BYTES: usize = 4 * 1024 * 1024;
const STAT_TRUNCATE_LEN: usize = 64;
const MAX_KEPT_ROW_CAP: usize = 131_072;
const MAX_KEPT_PAGE_BUF: usize = 5 * 1024 * 1024;
const MAX_KEPT_ZSTD_SCRATCH: usize = 6 * 1024 * 1024;
const MAX_KEPT_BODY_COL: usize = 8 * 1024 * 1024;
const MAX_KEPT_RAW_COL: usize = 4 * 1024 * 1024;
const MAX_PREV_ATTR_BYTES: usize = 4096;

/// Zero-copy [`ChunkReader`] over a reusable `&[u8]` column chunk buffer.
struct SliceChunkReader<'a>(&'a [u8]);

impl Length for SliceChunkReader<'_> {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }
}

impl<'a> ChunkReader for SliceChunkReader<'a> {
    type T = std::io::Cursor<&'a [u8]>;

    fn get_read(&self, start: u64) -> parquet::errors::Result<Self::T> {
        let start = usize::try_from(start).map_err(|_| {
            parquet::errors::ParquetError::EOF(format!("offset overflow at {start}"))
        })?;
        let slice = self.0.get(start..).ok_or_else(|| {
            parquet::errors::ParquetError::EOF(format!(
                "offset {start} exceeds length {}",
                self.0.len()
            ))
        })?;
        Ok(std::io::Cursor::new(slice))
    }

    fn get_bytes(&self, start: u64, length: usize) -> parquet::errors::Result<Bytes> {
        let start = usize::try_from(start).map_err(|_| {
            parquet::errors::ParquetError::EOF(format!("offset overflow at {start}"))
        })?;
        let end = start.checked_add(length).ok_or_else(|| {
            parquet::errors::ParquetError::EOF(format!("length overflow at {start}+{length}"))
        })?;
        let slice = self.0.get(start..end).ok_or_else(|| {
            parquet::errors::ParquetError::EOF(format!(
                "range {start}..{end} exceeds length {}",
                self.0.len()
            ))
        })?;
        Ok(Bytes::copy_from_slice(slice))
    }
}

fn truncate_min_bytes(data: &[u8], is_utf8: bool, limit: usize) -> (Vec<u8>, bool) {
    if data.len() <= limit {
        return (data.to_vec(), false);
    }
    if is_utf8 && let Ok(s) = std::str::from_utf8(data) {
        if let Some(split) = (1..=limit).rfind(|&x| s.is_char_boundary(x)) {
            return (data[..split].to_vec(), true);
        }
        return (data.to_vec(), false);
    }
    (data[..limit].to_vec(), true)
}

fn truncate_max_bytes(data: &[u8], is_utf8: bool, limit: usize) -> (Vec<u8>, bool) {
    if data.len() <= limit {
        return (data.to_vec(), false);
    }
    if is_utf8 && let Ok(s) = std::str::from_utf8(data) {
        let lo = limit.saturating_sub(3);
        if let Some(split) = (lo..=limit).rfind(|&x| s.is_char_boundary(x))
            && let Some(prefix) = s.get(..split)
            && let Some(inc) = increment_utf8_bytes(prefix)
        {
            return (inc, true);
        }
        return (data.to_vec(), false);
    }
    match increment_bytes(data[..limit].to_vec()) {
        Some(inc) => (inc, true),
        None => (data.to_vec(), false),
    }
}

fn increment_utf8_bytes(data: &str) -> Option<Vec<u8>> {
    for (idx, ch) in data.char_indices().rev() {
        let orig_len = ch.len_utf8();
        if let Some(next_ch) = char::from_u32(ch as u32 + 1)
            && next_ch.len_utf8() == orig_len
        {
            let mut out = data.as_bytes()[..idx + orig_len].to_vec();
            next_ch.encode_utf8(&mut out[idx..]);
            return Some(out);
        }
    }
    None
}

fn increment_bytes(mut data: Vec<u8>) -> Option<Vec<u8>> {
    for b in data.iter_mut().rev() {
        let (inc, overflow) = b.overflowing_add(1);
        *b = inc;
        if !overflow {
            return Some(data);
        }
    }
    None
}

/// Reusable direct writer for a required `PLAIN` + `ZSTD` `BYTE_ARRAY` Parquet column (`body` or
/// `raw_otlp_log`), bypassing Arrow builders and compressing pages straight with one kept context.
#[allow(clippy::struct_excessive_bools)]
struct DirectByteArrayColumn {
    is_utf8: bool,
    max_kept_col: usize,
    page_buf: Vec<u8>,
    page_rows: u32,
    page_unencoded_bytes: i64,
    page_min_range: (usize, usize),
    page_max_range: (usize, usize),
    page_has_stats: bool,

    col_buf: Vec<u8>,
    page_offsets: Vec<i64>,
    page_compressed_sizes: Vec<i32>,
    page_row_counts: Vec<i64>,
    page_unencoded_sizes: Vec<i64>,
    page_min_trunc: Vec<Vec<u8>>,
    page_max_trunc: Vec<Vec<u8>>,

    col_min: Vec<u8>,
    col_max: Vec<u8>,
    col_has_stats: bool,
    boundary_asc: bool,
    boundary_desc: bool,
    total_rows: u64,
    total_uncompressed: u64,
    total_compressed: u64,
    total_bytes_written: u64,
    total_unencoded_bytes: i64,
    first_data_page_offset: Option<u64>,
}

impl DirectByteArrayColumn {
    const fn new(is_utf8: bool, max_kept_col: usize) -> Self {
        Self {
            is_utf8,
            max_kept_col,
            page_buf: Vec::new(),
            page_rows: 0,
            page_unencoded_bytes: 0,
            page_min_range: (0, 0),
            page_max_range: (0, 0),
            page_has_stats: false,
            col_buf: Vec::new(),
            page_offsets: Vec::new(),
            page_compressed_sizes: Vec::new(),
            page_row_counts: Vec::new(),
            page_unencoded_sizes: Vec::new(),
            page_min_trunc: Vec::new(),
            page_max_trunc: Vec::new(),
            col_min: Vec::new(),
            col_max: Vec::new(),
            col_has_stats: false,
            boundary_asc: true,
            boundary_desc: true,
            total_rows: 0,
            total_uncompressed: 0,
            total_compressed: 0,
            total_bytes_written: 0,
            total_unencoded_bytes: 0,
            first_data_page_offset: None,
        }
    }

    fn reset(&mut self) {
        self.page_buf.clear();
        if self.page_buf.capacity() > MAX_KEPT_PAGE_BUF {
            self.page_buf.shrink_to(LOG_PAGE_MAX_BYTES);
        }
        self.page_rows = 0;
        self.page_unencoded_bytes = 0;
        self.page_min_range = (0, 0);
        self.page_max_range = (0, 0);
        self.page_has_stats = false;

        self.col_buf.clear();
        if self.col_buf.capacity() > self.max_kept_col {
            self.col_buf.shrink_to(self.max_kept_col / 2);
        }
        self.page_offsets.clear();
        self.page_compressed_sizes.clear();
        self.page_row_counts.clear();
        self.page_unencoded_sizes.clear();
        self.page_min_trunc.clear();
        self.page_max_trunc.clear();

        for b in [&mut self.col_min, &mut self.col_max] {
            b.clear();
            if b.capacity() > 4096 {
                b.shrink_to(1024);
            }
        }
        self.col_has_stats = false;
        self.boundary_asc = true;
        self.boundary_desc = true;
        self.total_rows = 0;
        self.total_uncompressed = 0;
        self.total_compressed = 0;
        self.total_bytes_written = 0;
        self.total_unencoded_bytes = 0;
        self.first_data_page_offset = None;
    }

    #[inline]
    fn update_page_min_max_range(&mut self, start: usize, end: usize) {
        if self.page_has_stats {
            let val = &self.page_buf[start..end];
            if val < &self.page_buf[self.page_min_range.0..self.page_min_range.1] {
                self.page_min_range = (start, end);
            } else if val > &self.page_buf[self.page_max_range.0..self.page_max_range.1] {
                self.page_max_range = (start, end);
            }
        } else {
            self.page_min_range = (start, end);
            self.page_max_range = (start, end);
            self.page_has_stats = true;
        }
    }

    #[inline]
    fn push(&mut self, bytes: &[u8]) {
        let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        self.page_buf.reserve(4 + bytes.len());
        self.page_buf.extend_from_slice(&len.to_le_bytes());
        let val_start = self.page_buf.len();
        self.page_buf.extend_from_slice(bytes);
        let val_end = self.page_buf.len();
        self.page_rows += 1;
        self.page_unencoded_bytes += i64::try_from(bytes.len()).unwrap_or(i64::MAX);
        self.update_page_min_max_range(val_start, val_end);
    }

    #[inline]
    fn push_elided(&mut self, raw: &[u8], elide_range: Option<(usize, usize)>) {
        let Some((start, end)) = elide_range else {
            self.push(raw);
            return;
        };
        let elided_len = raw.len() - (end - start) + ELIDED_BODY_FIELD.len();
        let len_u32 = u32::try_from(elided_len).unwrap_or(u32::MAX);
        self.page_buf.reserve(4 + elided_len);
        self.page_buf.extend_from_slice(&len_u32.to_le_bytes());
        let val_start = self.page_buf.len();
        self.page_buf.extend_from_slice(&raw[..start]);
        self.page_buf.extend_from_slice(&ELIDED_BODY_FIELD);
        self.page_buf.extend_from_slice(&raw[end..]);
        let val_end = self.page_buf.len();
        self.page_rows += 1;
        self.page_unencoded_bytes += i64::try_from(elided_len).unwrap_or(i64::MAX);
        self.update_page_min_max_range(val_start, val_end);
    }

    #[inline]
    const fn should_flush(&self) -> bool {
        (self.page_rows as usize) >= CHUNK_ROWS || self.page_buf.len() >= LOG_PAGE_MAX_BYTES
    }

    fn record_page_stats(&mut self) {
        let page_min = &self.page_buf[self.page_min_range.0..self.page_min_range.1];
        let page_max = &self.page_buf[self.page_max_range.0..self.page_max_range.1];

        if !self.col_has_stats || page_min < self.col_min.as_slice() {
            self.col_min.clear();
            self.col_min.extend_from_slice(page_min);
        }
        if !self.col_has_stats || page_max > self.col_max.as_slice() {
            self.col_max.clear();
            self.col_max.extend_from_slice(page_max);
        }
        self.col_has_stats = true;

        let (min_t, _) = truncate_min_bytes(page_min, self.is_utf8, STAT_TRUNCATE_LEN);
        let (max_t, _) = truncate_max_bytes(page_max, self.is_utf8, STAT_TRUNCATE_LEN);
        // Track order against the truncated bounds actually written to ColumnIndex.
        if let (Some(prev_min), Some(prev_max)) =
            (self.page_min_trunc.last(), self.page_max_trunc.last())
        {
            if self.boundary_asc
                && (prev_min.as_slice() > min_t.as_slice()
                    || prev_max.as_slice() > max_t.as_slice())
            {
                self.boundary_asc = false;
            }
            if self.boundary_desc
                && (prev_min.as_slice() < min_t.as_slice()
                    || prev_max.as_slice() < max_t.as_slice())
            {
                self.boundary_desc = false;
            }
        }
        self.page_min_trunc.push(min_t);
        self.page_max_trunc.push(max_t);
    }

    fn flush_page(
        &mut self,
        compressor: &mut zstd::bulk::Compressor<'static>,
        zstd_scratch: &mut Vec<u8>,
    ) -> Result<(), ColdTapError> {
        if self.page_rows == 0 {
            return Ok(());
        }
        self.record_page_stats();

        let uncompressed_size = self.page_buf.len();
        zstd_scratch.clear();
        let bound = zstd::zstd_safe::compress_bound(uncompressed_size);
        if zstd_scratch.capacity() < bound {
            zstd_scratch.reserve(bound);
        }
        let written = {
            let mut cursor = std::io::Cursor::new(&mut *zstd_scratch);
            compressor
                .compress_to_buffer(&self.page_buf, &mut cursor)
                .map_err(|e| ColdTapError::Parquet(e.to_string()))?
        };

        let page_offset = self.col_buf.len() as u64;
        let data_page = Page::DataPage {
            buf: Bytes::copy_from_slice(&zstd_scratch[..written]),
            num_values: self.page_rows,
            encoding: Encoding::PLAIN,
            def_level_encoding: Encoding::RLE,
            rep_level_encoding: Encoding::RLE,
            statistics: None,
        };
        let compressed_page = CompressedPage::new(data_page, uncompressed_size);
        let page_spec = {
            let mut tracked = TrackedWrite::new(&mut self.col_buf);
            let mut pw = SerializedPageWriter::new(&mut tracked);
            let spec = pw
                .write_page(compressed_page)
                .map_err(|e| ColdTapError::Parquet(e.to_string()))?;
            pw.close()
                .map_err(|e| ColdTapError::Parquet(e.to_string()))?;
            spec
        };

        if self.first_data_page_offset.is_none() {
            self.first_data_page_offset = Some(page_offset);
        }
        self.total_rows += u64::from(self.page_rows);
        self.total_uncompressed += page_spec.uncompressed_size as u64;
        self.total_compressed += page_spec.compressed_size as u64;
        self.total_bytes_written += page_spec.bytes_written;
        self.total_unencoded_bytes += self.page_unencoded_bytes;
        self.page_offsets
            .push(i64::try_from(page_offset).unwrap_or(i64::MAX));
        self.page_compressed_sizes
            .push(i32::try_from(page_spec.compressed_size).unwrap_or(i32::MAX));
        self.page_row_counts.push(i64::from(self.page_rows));
        self.page_unencoded_sizes.push(self.page_unencoded_bytes);

        self.page_buf.clear();
        self.page_rows = 0;
        self.page_unencoded_bytes = 0;
        self.page_has_stats = false;
        Ok(())
    }

    fn build_close_result(
        &mut self,
        descr: ColumnDescPtr,
        compression: Compression,
    ) -> Result<ColumnCloseResult, ColdTapError> {
        let page_count = i32::try_from(self.page_offsets.len()).unwrap_or(i32::MAX);
        let mut meta_builder = ColumnChunkMetaData::builder(descr)
            .set_compression(compression)
            .set_encodings_mask(EncodingMask::new_from_encodings([Encoding::PLAIN].iter()))
            .set_page_encoding_stats(vec![PageEncodingStats {
                page_type: PageType::DATA_PAGE,
                encoding: Encoding::PLAIN,
                count: page_count,
            }])
            .set_total_compressed_size(i64::try_from(self.total_compressed).unwrap_or(i64::MAX))
            .set_total_uncompressed_size(i64::try_from(self.total_uncompressed).unwrap_or(i64::MAX))
            .set_num_values(i64::try_from(self.total_rows).unwrap_or(i64::MAX))
            .set_data_page_offset(
                i64::try_from(self.first_data_page_offset.unwrap_or(0)).unwrap_or(0),
            );

        if self.col_has_stats {
            let (min_bytes, did_trunc_min) =
                truncate_min_bytes(&self.col_min, self.is_utf8, STAT_TRUNCATE_LEN);
            let (max_bytes, did_trunc_max) =
                truncate_max_bytes(&self.col_max, self.is_utf8, STAT_TRUNCATE_LEN);
            let stats = Statistics::ByteArray(
                ValueStatistics::new(
                    Some(ByteArray::from(min_bytes)),
                    Some(ByteArray::from(max_bytes)),
                    None,
                    Some(0),
                    false,
                )
                .with_min_is_exact(!did_trunc_min)
                .with_max_is_exact(!did_trunc_max),
            );
            meta_builder = meta_builder
                .set_statistics(stats)
                .set_unencoded_byte_array_data_bytes(Some(self.total_unencoded_bytes));
        }
        let metadata = meta_builder
            .build()
            .map_err(|e| ColdTapError::Parquet(e.to_string()))?;

        let mut col_idx = ColumnIndexBuilder::new(PhysicalType::BYTE_ARRAY);
        for (min_v, max_v) in self
            .page_min_trunc
            .drain(..)
            .zip(self.page_max_trunc.drain(..))
        {
            col_idx.append(false, min_v, max_v, 0, None);
        }
        let boundary_order = match (self.boundary_asc, self.boundary_desc) {
            (true, _) => BoundaryOrder::ASCENDING,
            (false, true) => BoundaryOrder::DESCENDING,
            (false, false) => BoundaryOrder::UNORDERED,
        };
        col_idx.set_boundary_order(boundary_order);
        let column_index = if col_idx.valid() {
            Some(
                col_idx
                    .build()
                    .map_err(|e| ColdTapError::Parquet(e.to_string()))?,
            )
        } else {
            None
        };

        let mut off_idx = OffsetIndexBuilder::new();
        for ((&row_count, (&offset, &size)), &unenc) in self
            .page_row_counts
            .iter()
            .zip(self.page_offsets.iter().zip(&self.page_compressed_sizes))
            .zip(&self.page_unencoded_sizes)
        {
            off_idx.append_row_count(row_count);
            off_idx.append_offset_and_size(offset, size);
            off_idx.append_unencoded_byte_array_data_bytes(Some(unenc));
        }

        Ok(ColumnCloseResult {
            bytes_written: self.total_bytes_written,
            rows_written: self.total_rows,
            metadata,
            bloom_filter: None,
            column_index,
            offset_index: Some(off_idx.build()),
        })
    }
}

/// Reusable nullable binary column collector (`trace_id`, `span_id`) with zero-alloc all-null fast path.
struct ReusableNullableBinary {
    null_prefix: usize,
    defs: Vec<i16>,
    data: Vec<u8>,
    lens: Vec<u32>,
    non_null: usize,
}

impl ReusableNullableBinary {
    const fn new() -> Self {
        Self {
            null_prefix: 0,
            defs: Vec::new(),
            data: Vec::new(),
            lens: Vec::new(),
            non_null: 0,
        }
    }

    #[inline]
    fn push(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            if self.non_null == 0 && self.defs.is_empty() {
                self.null_prefix += 1;
            } else {
                self.defs.push(0);
            }
            return;
        }
        if self.null_prefix > 0 {
            self.defs.resize(self.null_prefix, 0);
            self.null_prefix = 0;
        }
        self.defs.push(1);
        self.data.extend_from_slice(bytes);
        self.lens
            .push(u32::try_from(bytes.len()).unwrap_or(u32::MAX));
        self.non_null += 1;
    }

    #[inline]
    const fn is_all_null(&self) -> bool {
        self.non_null == 0
    }

    fn reset(&mut self) {
        self.null_prefix = 0;
        self.defs.clear();
        self.data.clear();
        self.lens.clear();
        self.non_null = 0;
        if self.defs.capacity() > MAX_KEPT_ROW_CAP {
            self.defs.shrink_to(65_536);
        }
        if self.lens.capacity() > MAX_KEPT_ROW_CAP {
            self.lens.shrink_to(65_536);
        }
        if self.data.capacity() > 2 * 1024 * 1024 {
            self.data.shrink_to(512 * 1024);
        }
    }

    fn write_to_column<W: std::io::Write + Send>(
        &self,
        rows: usize,
        rg_writer: &mut SerializedRowGroupWriter<'_, W>,
        zero_defs: &mut Vec<i16>,
        ba_scratch: &mut Vec<ByteArray>,
    ) -> Result<(), ColdTapError> {
        let mut col = rg_writer
            .next_column()
            .map_err(|e| ColdTapError::Parquet(e.to_string()))?
            .ok_or_else(|| ColdTapError::Parquet("missing nullable binary column".to_owned()))?;
        if self.non_null == 0 {
            if zero_defs.len() < rows {
                zero_defs.resize(rows, 0);
            }
            col.typed::<ParquetByteArrayType>()
                .write_batch(&[], Some(&zero_defs[..rows]), None)
                .map_err(|e| ColdTapError::Parquet(e.to_string()))?;
        } else {
            let shared = Bytes::copy_from_slice(&self.data);
            ba_scratch.clear();
            ba_scratch.reserve(self.lens.len());
            let mut off = 0usize;
            for &len in &self.lens {
                let len = len as usize;
                ba_scratch.push(ByteArray::from(shared.slice(off..off + len)));
                off += len;
            }
            col.typed::<ParquetByteArrayType>()
                .write_batch(ba_scratch, Some(&self.defs), None)
                .map_err(|e| ColdTapError::Parquet(e.to_string()))?;
        }
        col.close()
            .map_err(|e| ColdTapError::Parquet(e.to_string()))
    }
}

#[inline]
fn fast_read_varint(buf: &[u8], pos: &mut usize) -> Result<u64, WireError> {
    let b0 = *buf.get(*pos).ok_or(WireError::UnexpectedEof)?;
    if b0 < 0x80 {
        *pos += 1;
        return Ok(u64::from(b0));
    }
    let b1 = *buf.get(*pos + 1).ok_or(WireError::UnexpectedEof)?;
    if b1 < 0x80 {
        *pos += 2;
        return Ok(u64::from(b0 & 0x7F) | (u64::from(b1) << 7));
    }
    read_varint(buf, pos)
}

#[inline]
fn fast_read_tag(buf: &[u8], pos: &mut usize) -> Result<(u32, u8), WireError> {
    let b0 = *buf.get(*pos).ok_or(WireError::UnexpectedEof)?;
    if b0 < 0x80 {
        *pos += 1;
        let fnum = u32::from(b0 >> 3);
        if fnum == 0 {
            return Err(WireError::InvalidFieldNumber);
        }
        return Ok((fnum, b0 & 0x07));
    }
    read_tag(buf, pos)
}

#[inline]
fn fast_read_len<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8], WireError> {
    let len =
        usize::try_from(fast_read_varint(buf, pos)?).map_err(|_| WireError::LengthOverflow)?;
    let end = pos.checked_add(len).ok_or(WireError::LengthOverflow)?;
    let slice = buf.get(*pos..end).ok_or(WireError::UnexpectedEof)?;
    *pos = end;
    Ok(slice)
}

struct ParsedLogRecord<'a> {
    time_unix_nano: u64,
    observed_time_unix_nano: u64,
    severity_number: u8,
    severity_text: &'a [u8],
    body: &'a [u8],
    trace_id: &'a [u8],
    span_id: &'a [u8],
    elide_range: Option<(usize, usize)>,
    attr_slice: &'a [u8],
}

#[inline]
fn parse_log_record_wire(raw: &[u8]) -> Result<ParsedLogRecord<'_>, WireError> {
    let mut time_unix_nano = 0u64;
    let mut observed_time_unix_nano = 0u64;
    let mut severity_number = 0u8;
    let mut severity_text: &[u8] = &[];
    let mut body: &[u8] = &[];
    let mut trace_id: &[u8] = &[];
    let mut span_id: &[u8] = &[];
    let mut field5_count = 0usize;
    let mut elide_range: Option<(usize, usize)> = None;
    let mut attr_start = usize::MAX;
    let mut attr_end = 0usize;

    let mut pos = 0usize;
    while pos < raw.len() {
        let start = pos;
        let (fnum, wt) = fast_read_tag(raw, &mut pos)?;
        match (fnum, wt) {
            (1, WIRE_I64) => time_unix_nano = read_fixed64(raw, &mut pos)?,
            (2, WIRE_VARINT) => {
                let v = fast_read_varint(raw, &mut pos)?;
                #[allow(clippy::cast_possible_truncation)]
                {
                    severity_number = (v & 0xFF) as u8;
                }
            }
            (3, WIRE_LEN) => severity_text = fast_read_len(raw, &mut pos)?,
            (5, WIRE_LEN) => {
                field5_count += 1;
                let any_bytes = fast_read_len(raw, &mut pos)?;
                let (extracted, canonical_str) = if any_bytes.first() == Some(&0x0a) {
                    let mut apos = 1usize;
                    if let Ok(len_u64) = fast_read_varint(any_bytes, &mut apos)
                        && let Ok(len) = usize::try_from(len_u64)
                        && apos.checked_add(len) == Some(any_bytes.len())
                    {
                        (Some(&any_bytes[apos..]), apos == 1 + varint_len(len))
                    } else {
                        extract_any_value_string(any_bytes, 4)?
                    }
                } else {
                    extract_any_value_string(any_bytes, 4)?
                };
                body = extracted.unwrap_or(any_bytes);
                if field5_count == 1
                    && canonical_str
                    && !body.is_empty()
                    && pos - start == 1 + varint_len(any_bytes.len()) + any_bytes.len()
                {
                    elide_range = Some((start, pos));
                } else {
                    elide_range = None;
                }
            }
            (5, other) => {
                field5_count += 1;
                elide_range = None;
                skip_field(raw, &mut pos, other)?;
            }
            (6, WIRE_LEN) => {
                let _ = fast_read_len(raw, &mut pos)?;
                if attr_start == usize::MAX {
                    attr_start = start;
                }
                attr_end = pos;
            }
            (9, WIRE_LEN) => trace_id = fast_read_len(raw, &mut pos)?,
            (10, WIRE_LEN) => span_id = fast_read_len(raw, &mut pos)?,
            (11, WIRE_I64) => observed_time_unix_nano = read_fixed64(raw, &mut pos)?,
            _ => skip_field(raw, &mut pos, wt)?,
        }
    }
    let attr_slice = if attr_start < attr_end {
        &raw[attr_start..attr_end]
    } else {
        &[]
    };
    Ok(ParsedLogRecord {
        time_unix_nano,
        observed_time_unix_nano,
        severity_number,
        severity_text,
        body,
        trace_id,
        span_id,
        elide_range,
        attr_slice,
    })
}

fn index_log_attributes_slice(attr_slice: &[u8], words: &mut WordIndexBuilder) {
    let mut pos = 0usize;
    while pos < attr_slice.len() {
        let Ok((fnum, wt)) = fast_read_tag(attr_slice, &mut pos) else {
            return;
        };
        if fnum != 6 || wt != WIRE_LEN {
            if skip_field(attr_slice, &mut pos, wt).is_err() {
                return;
            }
            continue;
        }
        let Ok(pair) = fast_read_len(attr_slice, &mut pos) else {
            return;
        };
        let (mut name, mut val) = (&[][..], &[][..]);
        let mut p = 0usize;
        while p < pair.len() {
            let Ok((pf, pwt)) = fast_read_tag(pair, &mut p) else {
                break;
            };
            match (pf, pwt) {
                (1, WIRE_LEN) => match fast_read_len(pair, &mut p) {
                    Ok(bytes) => name = bytes,
                    Err(_) => break,
                },
                (2, WIRE_LEN) => match fast_read_len(pair, &mut p) {
                    Ok(bytes) => val = bytes,
                    Err(_) => break,
                },
                _ => {
                    if skip_field(pair, &mut p, pwt).is_err() {
                        break;
                    }
                }
            }
        }
        if !name.is_empty() && !val.is_empty() {
            if val.first() == Some(&0x0a) {
                let mut vp = 1usize;
                if let Ok(text) = fast_read_len(val, &mut vp)
                    && vp == val.len()
                {
                    words.add_text(text);
                    continue;
                }
            }
            for_each_any_value_index_text(val, |text| words.add_text(text));
        }
    }
}

fn write_arrow_leaf_col<W: std::io::Write + Send>(
    mut writer: ArrowColumnWriter,
    field: &Field,
    array: &ArrayRef,
    rg_writer: &mut SerializedRowGroupWriter<'_, W>,
) -> Result<(), ColdTapError> {
    let leaves = compute_leaves(field, array).map_err(|e| ColdTapError::Parquet(e.to_string()))?;
    for leaf in leaves {
        writer
            .write(&leaf)
            .map_err(|e| ColdTapError::Parquet(e.to_string()))?;
    }
    let chunk = writer
        .close()
        .map_err(|e| ColdTapError::Parquet(e.to_string()))?;
    chunk
        .append_to_row_group(rg_writer)
        .map_err(|e| ColdTapError::Parquet(e.to_string()))
}

enum LogWireOutcome {
    Ok,
    WireErr,
    MultiHour,
    ParquetErr(ColdTapError),
}

enum SingleHourOutcome {
    Empty,
    MultiHour,
    Encoded(EncodedFile),
}

/// Persistent single-pass OTLP-to-Parquet encoder for logs, reusing all column/page buffers and
/// one Zstd compression context across files.
struct LogParquetEncoder {
    schema: SchemaRef,
    compressor: Option<(i32, zstd::bulk::Compressor<'static>)>,
    zstd_scratch: Vec<u8>,
    time_unix_nano: Vec<i64>,
    observed_time_unix_nano: Vec<i64>,
    severity_number: Vec<i32>,
    severity_text: FastStringDictBuilder,
    service_name: FastStringDictBuilder,
    trace_id: ReusableNullableBinary,
    span_id: ReusableNullableBinary,
    body_col: DirectByteArrayColumn,
    raw_col: DirectByteArrayColumn,
    raw_resource: FastBinaryDictBuilder,
    raw_scope: FastBinaryDictBuilder,
    resource_words: Vec<Vec<u64>>,
    zero_defs: Vec<i16>,
    ba_scratch: Vec<ByteArray>,
    prev_attr_bytes: Vec<u8>,
    prev_attr_chunk: usize,
    sev_last_raw: Vec<u8>,
    sev_last_key: Option<i32>,
    sev_last_fallback_num: u8,
    row_count: usize,
    raw_wire_bytes: u64,
    min_ts_unix_ns: u64,
    first_hour: i64,
    total_body_bytes: usize,
}

impl LogParquetEncoder {
    fn new() -> Self {
        Self {
            schema: log_arrow_schema(),
            compressor: None,
            zstd_scratch: Vec::new(),
            time_unix_nano: Vec::new(),
            observed_time_unix_nano: Vec::new(),
            severity_number: Vec::new(),
            severity_text: FastStringDictBuilder::with_capacity(0, 32, 256),
            service_name: FastStringDictBuilder::with_capacity(0, 64, 1024),
            trace_id: ReusableNullableBinary::new(),
            span_id: ReusableNullableBinary::new(),
            body_col: DirectByteArrayColumn::new(true, MAX_KEPT_BODY_COL),
            raw_col: DirectByteArrayColumn::new(false, MAX_KEPT_RAW_COL),
            raw_resource: FastBinaryDictBuilder::with_capacity(64, 4096),
            raw_scope: FastBinaryDictBuilder::with_capacity(16, 256),
            resource_words: Vec::new(),
            zero_defs: Vec::new(),
            ba_scratch: Vec::new(),
            prev_attr_bytes: Vec::new(),
            prev_attr_chunk: usize::MAX,
            sev_last_raw: Vec::new(),
            sev_last_key: None,
            sev_last_fallback_num: 0,
            row_count: 0,
            raw_wire_bytes: 0,
            min_ts_unix_ns: 0,
            first_hour: 0,
            total_body_bytes: 0,
        }
    }

    fn reset(&mut self) {
        self.time_unix_nano.clear();
        self.observed_time_unix_nano.clear();
        self.severity_number.clear();
        if self.time_unix_nano.capacity() > MAX_KEPT_ROW_CAP {
            self.time_unix_nano.shrink_to(65_536);
        }
        if self.observed_time_unix_nano.capacity() > MAX_KEPT_ROW_CAP {
            self.observed_time_unix_nano.shrink_to(65_536);
        }
        if self.severity_number.capacity() > MAX_KEPT_ROW_CAP {
            self.severity_number.shrink_to(65_536);
        }
        self.severity_text.clear();
        self.service_name.clear();
        self.trace_id.reset();
        self.span_id.reset();
        self.body_col.reset();
        self.raw_col.reset();
        self.raw_resource.clear();
        self.raw_scope.clear();
        self.resource_words.clear();
        if self.zero_defs.capacity() > MAX_KEPT_ROW_CAP {
            self.zero_defs.clear();
            self.zero_defs.shrink_to(65_536);
        }
        self.ba_scratch.clear();
        if self.ba_scratch.capacity() > MAX_KEPT_ROW_CAP {
            self.ba_scratch.shrink_to(65_536);
        }
        self.prev_attr_bytes.clear();
        self.prev_attr_chunk = usize::MAX;
        self.sev_last_raw.clear();
        self.sev_last_key = None;
        self.sev_last_fallback_num = 0;
        self.row_count = 0;
        self.raw_wire_bytes = 0;
        self.min_ts_unix_ns = 0;
        self.first_hour = 0;
        self.total_body_bytes = 0;
        if self.zstd_scratch.capacity() > MAX_KEPT_ZSTD_SCRATCH {
            self.zstd_scratch.clear();
            self.zstd_scratch.shrink_to(4 * 1024 * 1024 + 256 * 1024);
        }
    }

    fn ensure_compressor(
        &mut self,
        zstd_level: i32,
    ) -> Result<(ZstdLevel, zstd::bulk::Compressor<'static>), ColdTapError> {
        let level =
            ZstdLevel::try_new(zstd_level).map_err(|e| ColdTapError::Parquet(e.to_string()))?;
        if let Some((cur, comp)) = self.compressor.take()
            && cur == zstd_level
        {
            return Ok((level, comp));
        }
        let comp = zstd::bulk::Compressor::new(zstd_level)
            .map_err(|e| ColdTapError::Parquet(e.to_string()))?;
        Ok((level, comp))
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn encode_single_hour(
        &mut self,
        parts: &mut [(Bytes, bool)],
        expected_rows: usize,
        pii: &mut ColdPiiState,
        zstd_level: i32,
        meta: Option<KeyValue>,
        index: &mut IndexScratch,
        now_ns: u64,
        last_parquet_len: usize,
    ) -> Result<SingleHourOutcome, ColdTapError> {
        self.reset();
        let (level, mut comp) = self.ensure_compressor(zstd_level)?;
        index.words.reset();
        index.trigrams.clear();

        let cap = expected_rows.clamp(1, 65_536);
        self.time_unix_nano.reserve(cap);
        self.observed_time_unix_nano.reserve(cap);
        self.severity_number.reserve(cap);
        self.severity_text.keys.reserve(cap);
        self.service_name.keys.reserve(cap);
        let page_rows_est = expected_rows.min(CHUNK_ROWS);
        if self.body_col.page_buf.capacity() == 0 {
            self.body_col.page_buf.reserve(
                page_rows_est
                    .saturating_mul(768)
                    .clamp(4096, LOG_PAGE_MAX_BYTES),
            );
        }
        if self.raw_col.page_buf.capacity() == 0 {
            self.raw_col.page_buf.reserve(
                page_rows_est
                    .saturating_mul(160)
                    .clamp(4096, LOG_PAGE_MAX_BYTES),
            );
        }
        if self.body_col.col_buf.capacity() == 0 && expected_rows >= 256 {
            self.body_col.col_buf.reserve(
                expected_rows
                    .saturating_mul(64)
                    .clamp(65_536, 4 * 1024 * 1024),
            );
        }
        if self.raw_col.col_buf.capacity() == 0 && expected_rows >= 256 {
            self.raw_col.col_buf.reserve(
                expected_rows
                    .saturating_mul(32)
                    .clamp(32_768, 2 * 1024 * 1024),
            );
        }

        let now_ns_i64 = i64::try_from(now_ns).unwrap_or(i64::MAX);
        let mut multi_hour = false;
        let mut parquet_err: Option<ColdTapError> = None;

        for (wire, is_masked) in parts {
            if !*is_masked {
                let masked = match pii.mask_wire(ColdSignalKind::Logs, wire) {
                    std::borrow::Cow::Owned(buf) => Some(Bytes::from(buf)),
                    std::borrow::Cow::Borrowed(_) => None,
                };
                if let Some(buf) = masked {
                    *wire = buf;
                }
                *is_masked = true;
            }
            let outcome = self.push_otlp_logs_wire(wire, now_ns_i64, index, &mut comp);
            match outcome {
                LogWireOutcome::Ok | LogWireOutcome::WireErr => {}
                LogWireOutcome::MultiHour => {
                    multi_hour = true;
                    break;
                }
                LogWireOutcome::ParquetErr(e) => {
                    parquet_err = Some(e);
                    break;
                }
            }
        }

        if let Some(e) = parquet_err {
            self.compressor = Some((zstd_level, comp));
            self.reset();
            return Err(e);
        }
        if multi_hour {
            self.compressor = Some((zstd_level, comp));
            self.reset();
            return Ok(SingleHourOutcome::MultiHour);
        }
        if self.row_count == 0 {
            self.compressor = Some((zstd_level, comp));
            self.reset();
            return Ok(SingleHourOutcome::Empty);
        }

        // Flush final partial pages for `body` and `raw_otlp_log`.
        let flush_res = self
            .body_col
            .flush_page(&mut comp, &mut self.zstd_scratch)
            .and_then(|()| self.raw_col.flush_page(&mut comp, &mut self.zstd_scratch));
        self.compressor = Some((zstd_level, comp));
        if let Err(e) = flush_res {
            self.reset();
            return Err(e);
        }

        let rows = self.row_count;
        let raw_bytes = self.raw_wire_bytes;
        let partition_unix_ns = if self.min_ts_unix_ns > 0 {
            self.min_ts_unix_ns
        } else {
            now_ns
        };
        let props = self.build_props(level, rows);

        let sev_arr: ArrayRef = Arc::new(self.severity_text.finish()?);
        let svc_arr: ArrayRef = Arc::new(self.service_name.finish()?);
        let res_arr: ArrayRef = Arc::new(self.raw_resource.finish()?);
        let scope_arr: ArrayRef = Arc::new(self.raw_scope.finish()?);

        let est_out = last_parquet_len
            .max(self.body_col.col_buf.len() + self.raw_col.col_buf.len() + rows * 8 + 8192)
            .clamp(4096, 32 * 1024 * 1024);
        let mut out = Vec::with_capacity(est_out);

        let zstd_comp = Compression::ZSTD(level);
        let arrow_writer = ArrowWriter::try_new(&mut out, Arc::clone(&self.schema), Some(props))
            .map_err(|e| ColdTapError::Parquet(e.to_string()))?;
        let (mut file_writer, rg_factory) = arrow_writer
            .into_serialized_writer()
            .map_err(|e| ColdTapError::Parquet(e.to_string()))?;
        let body_descr = file_writer
            .schema_descr()
            .columns()
            .get(7)
            .cloned()
            .ok_or_else(|| ColdTapError::Parquet("missing body column descriptor".to_owned()))?;
        let raw_descr = file_writer
            .schema_descr()
            .columns()
            .get(8)
            .cloned()
            .ok_or_else(|| {
                ColdTapError::Parquet("missing raw_otlp_log column descriptor".to_owned())
            })?;
        let mut col_writers = rg_factory
            .create_column_writers(0)
            .map_err(|e| ColdTapError::Parquet(e.to_string()))?
            .into_iter();
        let next_cw = |iter: &mut std::vec::IntoIter<ArrowColumnWriter>| {
            iter.next()
                .ok_or_else(|| ColdTapError::Parquet("missing arrow column writer".to_owned()))
        };

        {
            let mut rg_writer = file_writer
                .next_row_group()
                .map_err(|e| ColdTapError::Parquet(e.to_string()))?;

            // 0: time_unix_nano
            let _ = next_cw(&mut col_writers)?;
            {
                let mut col = rg_writer
                    .next_column()
                    .map_err(|e| ColdTapError::Parquet(e.to_string()))?
                    .ok_or_else(|| ColdTapError::Parquet("missing time_unix_nano".to_owned()))?;
                col.typed::<ParquetInt64Type>()
                    .write_batch(&self.time_unix_nano, None, None)
                    .map_err(|e| ColdTapError::Parquet(e.to_string()))?;
                col.close()
                    .map_err(|e| ColdTapError::Parquet(e.to_string()))?;
            }

            // 1: observed_time_unix_nano
            let _ = next_cw(&mut col_writers)?;
            {
                let mut col = rg_writer
                    .next_column()
                    .map_err(|e| ColdTapError::Parquet(e.to_string()))?
                    .ok_or_else(|| {
                        ColdTapError::Parquet("missing observed_time_unix_nano".to_owned())
                    })?;
                col.typed::<ParquetInt64Type>()
                    .write_batch(&self.observed_time_unix_nano, None, None)
                    .map_err(|e| ColdTapError::Parquet(e.to_string()))?;
                col.close()
                    .map_err(|e| ColdTapError::Parquet(e.to_string()))?;
            }

            // 2: severity_number
            let _ = next_cw(&mut col_writers)?;
            {
                let mut col = rg_writer
                    .next_column()
                    .map_err(|e| ColdTapError::Parquet(e.to_string()))?
                    .ok_or_else(|| ColdTapError::Parquet("missing severity_number".to_owned()))?;
                col.typed::<ParquetInt32Type>()
                    .write_batch(&self.severity_number, None, None)
                    .map_err(|e| ColdTapError::Parquet(e.to_string()))?;
                col.close()
                    .map_err(|e| ColdTapError::Parquet(e.to_string()))?;
            }

            // 3: severity_text
            write_arrow_leaf_col(
                next_cw(&mut col_writers)?,
                self.schema.field(3),
                &sev_arr,
                &mut rg_writer,
            )?;

            // 4: service_name
            write_arrow_leaf_col(
                next_cw(&mut col_writers)?,
                self.schema.field(4),
                &svc_arr,
                &mut rg_writer,
            )?;

            // 5: trace_id
            let _ = next_cw(&mut col_writers)?;
            self.trace_id.write_to_column(
                rows,
                &mut rg_writer,
                &mut self.zero_defs,
                &mut self.ba_scratch,
            )?;

            // 6: span_id
            let _ = next_cw(&mut col_writers)?;
            self.span_id.write_to_column(
                rows,
                &mut rg_writer,
                &mut self.zero_defs,
                &mut self.ba_scratch,
            )?;

            // 7: body (direct compressed pages)
            let _ = next_cw(&mut col_writers)?;
            let body_close = self.body_col.build_close_result(body_descr, zstd_comp)?;
            rg_writer
                .append_column(&SliceChunkReader(&self.body_col.col_buf), body_close)
                .map_err(|e| ColdTapError::Parquet(e.to_string()))?;

            // 8: raw_otlp_log (direct compressed pages)
            let _ = next_cw(&mut col_writers)?;
            let raw_close = self.raw_col.build_close_result(raw_descr, zstd_comp)?;
            rg_writer
                .append_column(&SliceChunkReader(&self.raw_col.col_buf), raw_close)
                .map_err(|e| ColdTapError::Parquet(e.to_string()))?;

            // 9: raw_resource
            write_arrow_leaf_col(
                next_cw(&mut col_writers)?,
                self.schema.field(9),
                &res_arr,
                &mut rg_writer,
            )?;

            // 10: raw_scope
            write_arrow_leaf_col(
                next_cw(&mut col_writers)?,
                self.schema.field(10),
                &scope_arr,
                &mut rg_writer,
            )?;

            rg_writer
                .close()
                .map_err(|e| ColdTapError::Parquet(e.to_string()))?;
        }

        file_writer.append_key_value_metadata(KeyValue::new(
            LOG_BODY_ELIDED_META_KEY.to_owned(),
            "1".to_owned(),
        ));
        if let Some(meta) = meta {
            file_writer.append_key_value_metadata(meta);
        }
        let mut filter = BodyTokenFilter::with_body_bytes_hint(self.total_body_bytes);
        filter.insert_trigrams(&index.trigrams);
        file_writer.append_key_value_metadata(KeyValue::new(
            BODY_TOKEN_FILTER_META_KEY.to_owned(),
            filter.encode_metadata_value(),
        ));
        if let Some(mut layout) = index.words.finish_into(&mut index.index_bytes) {
            layout.offset = file_writer.bytes_written() as u64;
            file_writer
                .write_all(&index.index_bytes)
                .map_err(|e| ColdTapError::Parquet(e.to_string()))?;
            file_writer.append_key_value_metadata(KeyValue::new(
                index.words.version().meta_key().to_owned(),
                layout.to_meta(),
            ));
            file_writer.append_key_value_metadata(KeyValue::new(
                WORD_INDEX_ATTRS_META_KEY.to_owned(),
                "1".to_owned(),
            ));
        }
        file_writer
            .close()
            .map_err(|e| ColdTapError::Parquet(e.to_string()))?;

        self.reset();
        Ok(SingleHourOutcome::Encoded(EncodedFile {
            parquet: Bytes::from(out),
            rows,
            raw_bytes,
            partition_unix_ns,
        }))
    }

    fn build_props(&self, level: ZstdLevel, rows: usize) -> WriterProperties {
        let mut b = WriterProperties::builder()
            .set_compression(Compression::ZSTD(level))
            .set_dictionary_enabled(true)
            .set_statistics_enabled(EnabledStatistics::Page)
            .set_write_batch_size(CHUNK_ROWS)
            .set_data_page_row_count_limit(CHUNK_ROWS)
            .set_data_page_size_limit(LOG_PAGE_MAX_BYTES)
            .set_max_row_group_row_count(Some(rows.max(1)));

        for name in [
            "time_unix_nano",
            "observed_time_unix_nano",
            "trace_id",
            "span_id",
            "body",
            "raw_otlp_log",
        ] {
            b = b.set_column_dictionary_enabled(ColumnPath::from(name), false);
        }
        for name in ["time_unix_nano", "observed_time_unix_nano"] {
            b = b
                .set_column_encoding(ColumnPath::from(name), Encoding::DELTA_BINARY_PACKED)
                .set_column_compression(ColumnPath::from(name), Compression::UNCOMPRESSED);
        }
        b = b.set_column_compression(
            ColumnPath::from("severity_number"),
            Compression::UNCOMPRESSED,
        );
        if self.severity_text.is_small() {
            b = b.set_column_compression(
                ColumnPath::from("severity_text"),
                Compression::UNCOMPRESSED,
            );
        }
        if self.service_name.is_small() {
            b = b.set_column_compression(
                ColumnPath::from("service_name"),
                Compression::UNCOMPRESSED,
            );
        }
        if self.raw_resource.is_small() {
            b = b.set_column_compression(
                ColumnPath::from("raw_resource"),
                Compression::UNCOMPRESSED,
            );
        }
        if self.raw_scope.is_small() {
            b = b.set_column_compression(ColumnPath::from("raw_scope"), Compression::UNCOMPRESSED);
        }
        if self.trace_id.is_all_null() {
            b = b.set_column_compression(ColumnPath::from("trace_id"), Compression::UNCOMPRESSED);
        }
        if self.span_id.is_all_null() {
            b = b.set_column_compression(ColumnPath::from("span_id"), Compression::UNCOMPRESSED);
        }
        b.build()
    }

    fn push_otlp_logs_wire(
        &mut self,
        buf: &[u8],
        now_ns_i64: i64,
        index: &mut IndexScratch,
        compressor: &mut zstd::bulk::Compressor<'static>,
    ) -> LogWireOutcome {
        let mut pos = 0usize;
        while pos < buf.len() {
            let Ok((fnum, wt)) = fast_read_tag(buf, &mut pos) else {
                return LogWireOutcome::WireErr;
            };
            if fnum == 1 && wt == WIRE_LEN {
                let Ok(rl) = fast_read_len(buf, &mut pos) else {
                    return LogWireOutcome::WireErr;
                };
                let outcome = self.push_resource_logs_wire(rl, now_ns_i64, index, compressor);
                if !matches!(outcome, LogWireOutcome::Ok) {
                    return outcome;
                }
            } else if skip_field(buf, &mut pos, wt).is_err() {
                return LogWireOutcome::WireErr;
            }
        }
        LogWireOutcome::Ok
    }

    fn push_resource_logs_wire(
        &mut self,
        rl: &[u8],
        now_ns_i64: i64,
        index: &mut IndexScratch,
        compressor: &mut zstd::bulk::Compressor<'static>,
    ) -> LogWireOutcome {
        let mut raw_resource: &[u8] = &[];
        let mut service_name: &[u8] = &[];
        let mut pos = 0usize;
        while pos < rl.len() {
            let Ok((fnum, wt)) = fast_read_tag(rl, &mut pos) else {
                return LogWireOutcome::WireErr;
            };
            if fnum == 1 && wt == WIRE_LEN {
                let Ok(res) = fast_read_len(rl, &mut pos) else {
                    return LogWireOutcome::WireErr;
                };
                raw_resource = res;
                let Ok(svc) = extract_resource_service_name(res) else {
                    return LogWireOutcome::WireErr;
                };
                if !svc.is_empty() {
                    service_name = svc;
                }
            } else if skip_field(rl, &mut pos, wt).is_err() {
                return LogWireOutcome::WireErr;
            }
        }
        let svc = std::str::from_utf8(service_name)
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown");
        let svc_key = self.service_name.intern(svc);
        let svc_word_key = service_key(svc.as_bytes());
        let res_key = self
            .raw_resource
            .intern_option(Some(raw_resource).filter(|b| !b.is_empty()));
        let res_word_idx = res_key.and_then(|k| usize::try_from(k).ok());
        if let Some(idx) = res_word_idx
            && idx >= self.resource_words.len()
        {
            self.resource_words.resize_with(idx + 1, Vec::new);
            extract_resource_word_keys(
                raw_resource,
                index.words.version(),
                &mut self.resource_words[idx],
            );
        }

        let mut last_env_chunk = usize::MAX;
        pos = 0;
        while pos < rl.len() {
            let Ok((fnum, wt)) = fast_read_tag(rl, &mut pos) else {
                return LogWireOutcome::WireErr;
            };
            if fnum == 2 && wt == WIRE_LEN {
                let Ok(sl) = fast_read_len(rl, &mut pos) else {
                    return LogWireOutcome::WireErr;
                };
                let outcome = self.push_scope_logs_wire(
                    sl,
                    svc_key,
                    svc_word_key,
                    res_key,
                    res_word_idx,
                    &mut last_env_chunk,
                    now_ns_i64,
                    index,
                    compressor,
                );
                if !matches!(outcome, LogWireOutcome::Ok) {
                    return outcome;
                }
            } else if skip_field(rl, &mut pos, wt).is_err() {
                return LogWireOutcome::WireErr;
            }
        }
        LogWireOutcome::Ok
    }

    #[allow(clippy::too_many_arguments)]
    fn push_scope_logs_wire(
        &mut self,
        sl: &[u8],
        svc_key: i32,
        svc_word_key: u64,
        res_key: Option<i32>,
        res_word_idx: Option<usize>,
        last_env_chunk: &mut usize,
        now_ns_i64: i64,
        index: &mut IndexScratch,
        compressor: &mut zstd::bulk::Compressor<'static>,
    ) -> LogWireOutcome {
        let mut raw_scope: &[u8] = &[];
        let mut pos = 0usize;
        while pos < sl.len() {
            let Ok((fnum, wt)) = fast_read_tag(sl, &mut pos) else {
                return LogWireOutcome::WireErr;
            };
            if fnum == 1 && wt == WIRE_LEN {
                let Ok(scope) = fast_read_len(sl, &mut pos) else {
                    return LogWireOutcome::WireErr;
                };
                raw_scope = scope;
            } else if skip_field(sl, &mut pos, wt).is_err() {
                return LogWireOutcome::WireErr;
            }
        }
        let scope_key = self
            .raw_scope
            .intern_option(Some(raw_scope).filter(|b| !b.is_empty()));

        let mut pushed = 0usize;
        let mut outcome = LogWireOutcome::Ok;
        pos = 0;
        while pos < sl.len() {
            match fast_read_tag(sl, &mut pos) {
                Ok((2, WIRE_LEN)) => {
                    let Ok(raw_lr) = fast_read_len(sl, &mut pos) else {
                        outcome = LogWireOutcome::WireErr;
                        break;
                    };
                    outcome = self.push_log_record_wire(
                        raw_lr,
                        svc_word_key,
                        res_word_idx,
                        last_env_chunk,
                        now_ns_i64,
                        index,
                        compressor,
                    );
                    if matches!(outcome, LogWireOutcome::Ok) {
                        pushed += 1;
                    } else {
                        break;
                    }
                }
                Ok((_, wt)) => {
                    if skip_field(sl, &mut pos, wt).is_err() {
                        outcome = LogWireOutcome::WireErr;
                        break;
                    }
                }
                Err(_) => {
                    outcome = LogWireOutcome::WireErr;
                    break;
                }
            }
        }
        // Keep all column lengths synchronized even if a later record in the scope was truncated.
        if pushed > 0 {
            self.service_name.append_key_n(svc_key, pushed);
            self.raw_resource.append_key_option_n(res_key, pushed);
            self.raw_scope.append_key_option_n(scope_key, pushed);
        }
        outcome
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn push_log_record_wire(
        &mut self,
        raw: &[u8],
        svc_word_key: u64,
        res_word_idx: Option<usize>,
        last_env_chunk: &mut usize,
        now_ns_i64: i64,
        index: &mut IndexScratch,
        compressor: &mut zstd::bulk::Compressor<'static>,
    ) -> LogWireOutcome {
        let Ok(rec) = parse_log_record_wire(raw) else {
            return LogWireOutcome::WireErr;
        };

        let ts_i64 = i64::try_from(rec.time_unix_nano).unwrap_or(i64::MAX);
        let obs_i64 = i64::try_from(rec.observed_time_unix_nano).unwrap_or(i64::MAX);
        let row_hour = if ts_i64 > 0 {
            ts_i64
        } else if obs_i64 > 0 {
            obs_i64
        } else {
            now_ns_i64
        } / HOUR_NS;
        if self.row_count == 0 {
            self.first_hour = row_hour;
        } else if row_hour != self.first_hour {
            return LogWireOutcome::MultiHour;
        }

        let ts = if rec.time_unix_nano > 0 {
            rec.time_unix_nano
        } else {
            rec.observed_time_unix_nano
        };
        let is_first = self.row_count == 0 || self.min_ts_unix_ns == 0;
        if is_first || (ts > 0 && ts < self.min_ts_unix_ns) {
            self.min_ts_unix_ns = ts;
        }

        // Cache severity_text raw bytes -> dict key + fallback severity number to avoid per-log UTF-8 checks.
        let mut severity_number = rec.severity_number;
        let sev_key = if let Some(key) = self.sev_last_key
            && self.sev_last_raw.as_slice() == rec.severity_text
        {
            if severity_number == 0 {
                severity_number = self.sev_last_fallback_num;
            }
            key
        } else {
            let sev_str = std::str::from_utf8(rec.severity_text).unwrap_or("");
            let fallback_num = if sev_str.is_empty() {
                0
            } else {
                severity_named(sev_str).unwrap_or(0)
            };
            let key = self.severity_text.intern(sev_str);
            self.sev_last_raw.clear();
            self.sev_last_raw.extend_from_slice(rec.severity_text);
            self.sev_last_key = Some(key);
            self.sev_last_fallback_num = fallback_num;
            if severity_number == 0 {
                severity_number = fallback_num;
            }
            key
        };

        // Word index + trigrams + ASCII check in one pass.
        index.words.next_row();
        let chunk = self.row_count / CHUNK_ROWS;
        if *last_env_chunk != chunk {
            *last_env_chunk = chunk;
            index.words.add_key(svc_word_key);
            if let Some(idx) = res_word_idx
                && let Some(keys) = self.resource_words.get(idx)
            {
                for &k in keys {
                    index.words.add_key(k);
                }
            }
        }
        if !rec.trace_id.is_empty()
            && let Some(key) = trace_id_key(rec.trace_id)
        {
            index.words.add_key(key);
        }

        let body_is_ascii = index
            .words
            .add_body_with_trigrams(rec.body, &mut index.trigrams);
        self.total_body_bytes += rec.body.len();
        add_json_escaped_words(rec.body, &mut index.words);

        if !rec.attr_slice.is_empty()
            && (self.prev_attr_chunk != chunk || self.prev_attr_bytes.as_slice() != rec.attr_slice)
        {
            index_log_attributes_slice(rec.attr_slice, &mut index.words);
            if rec.attr_slice.len() <= MAX_PREV_ATTR_BYTES {
                self.prev_attr_bytes.clear();
                self.prev_attr_bytes.extend_from_slice(rec.attr_slice);
                self.prev_attr_chunk = chunk;
            } else {
                self.prev_attr_chunk = usize::MAX;
            }
        }

        // Write `body` and `raw_otlp_log` straight into uncompressed PLAIN page buffers.
        if body_is_ascii || std::str::from_utf8(rec.body).is_ok() {
            self.body_col.push(rec.body);
            self.raw_col.push_elided(raw, rec.elide_range);
        } else {
            // Invalid UTF-8: store lossy UTF-8 in `body` and keep exact unelided bytes in `raw_otlp_log`.
            let lossy = String::from_utf8_lossy(rec.body);
            self.body_col.push(lossy.as_bytes());
            self.raw_col.push(raw);
        }

        if self.body_col.should_flush()
            && let Err(e) = self.body_col.flush_page(compressor, &mut self.zstd_scratch)
        {
            return LogWireOutcome::ParquetErr(e);
        }
        if self.raw_col.should_flush()
            && let Err(e) = self.raw_col.flush_page(compressor, &mut self.zstd_scratch)
        {
            return LogWireOutcome::ParquetErr(e);
        }

        self.time_unix_nano.push(ts_i64);
        self.observed_time_unix_nano.push(obs_i64);
        self.severity_number.push(i32::from(severity_number));
        self.severity_text.keys.push(sev_key);
        self.trace_id.push(rec.trace_id);
        self.span_id.push(rec.span_id);

        self.row_count += 1;
        self.raw_wire_bytes = self
            .raw_wire_bytes
            .saturating_add((48 + rec.body.len() + raw.len()) as u64);
        LogWireOutcome::Ok
    }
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

/// Format Hive/Athena UTC time-partitioned Parquet object key for any signal directory
/// (`traces` | `logs` | `metrics`):
/// `[<prefix>/]<signal_dir>/year=YYYY/month=MM/day=DD/hour=HH/<node_id>-<unix_ms>-<seq:06>.parquet`.
/// A run of Hallow adds a part of its own to its `node_id`.
pub fn format_signal_partition_key(
    prefix: &str,
    signal_dir: &str,
    node_id: &str,
    partition_unix_ns: u64,
    write_unix_ms: u64,
    seq: u64,
) -> String {
    let folder = hour_folder(partition_unix_ns);
    let file = format!("{signal_dir}/{folder}/{node_id}-{write_unix_ms}-{seq:06}.parquet");
    match prefix.trim_matches('/') {
        "" => file,
        prefix => format!("{prefix}/{file}"),
    }
}

/// `year=2026/month=12/day=29/hour=05`, which query tools read as columns.
pub(crate) fn hour_folder(unix_ns: u64) -> String {
    let (year, month, day, hour) = unix_secs_to_utc_ymdh(unix_ns / 1_000_000_000);
    format!("year={year:04}/month={month:02}/day={day:02}/hour={hour:02}")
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
    open_object_store(cfg, StoreAccess::default())
}

/// Who opens a store, and how it is reached.
#[derive(Default)]
pub(crate) struct StoreAccess<'a> {
    /// The access key and secret of S3, or the name and key of an Azure account. Without them, the
    /// ones of this machine count.
    pub(crate) account: Option<(&'a str, &'a str)>,
    /// Gives the keys of a role, which then count for S3.
    pub(crate) role: Option<AwsCredentialProvider>,
    /// How to connect, when it is not the usual way.
    pub(crate) client: Option<ClientOptions>,
}

/// [`build_object_store`] for someone else than this machine.
pub(crate) fn open_object_store(
    cfg: &ColdTapConfig,
    access: StoreAccess<'_>,
) -> Result<(Arc<dyn ObjectStore>, String), ColdTapError> {
    let StoreAccess {
        account,
        role,
        client,
    } = access;
    let dest = cfg.destination.trim();
    if let Some(raw_path) = crate::config::local_path(dest) {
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
        if let Some(client) = client {
            builder = builder.with_client_options(client);
        }
        if !cfg.region.trim().is_empty() {
            builder = builder.with_region(cfg.region.trim());
        }
        if !cfg.endpoint.trim().is_empty() {
            builder = builder.with_endpoint(cfg.endpoint.trim());
        }
        if cfg.allow_http {
            builder = builder.with_allow_http(true);
        }
        if let Some((key, secret)) = account {
            builder = builder
                .with_access_key_id(key)
                .with_secret_access_key(secret);
        }
        if let Some(role) = role {
            builder = builder.with_credentials(role);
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
        if let Some(client) = client {
            builder = builder.with_client_options(client);
        }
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
        if let Some(client) = client {
            builder = builder.with_client_options(client);
        }
        if !cfg.endpoint.trim().is_empty() {
            builder = builder.with_endpoint(cfg.endpoint.trim().to_owned());
        }
        if cfg.allow_http {
            builder = builder.with_allow_http(true);
        }
        if let Some((name, key)) = account {
            builder = builder.with_account(name).with_access_key(key);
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
    Metrics,
}

impl ColdSignalKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Traces => "traces",
            Self::Logs => "logs",
            Self::Metrics => "metrics",
        }
    }

    fn from_str(s: &str) -> Option<Self> {
        match s.trim() {
            "traces" => Some(Self::Traces),
            "logs" => Some(Self::Logs),
            "metrics" => Some(Self::Metrics),
            _ => None,
        }
    }
}

/// Behavior when the cold archive queue or spool reaches capacity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColdFullPolicy {
    /// Reject/push back on senders before committing hot or cold work (default).
    Block,
    /// Drop cold batches when saturated while counting exact dropped events and logging errors.
    Drop,
}

impl ColdFullPolicy {
    fn from_str(s: &str) -> Self {
        if s.trim().eq_ignore_ascii_case("drop") {
            Self::Drop
        } else {
            Self::Block
        }
    }
}

fn count_cold_wire_events(kind: ColdSignalKind, wire: &[u8]) -> u64 {
    if wire.is_empty() {
        return 0;
    }
    let mut n = 0u64;
    match kind {
        ColdSignalKind::Traces => {
            let _ = scan_export_trace_request(wire, |_| {
                n = n.saturating_add(1);
            });
        }
        ColdSignalKind::Logs => {
            let _ = scan_export_logs_request(wire, |_| {
                n = n.saturating_add(1);
            });
        }
        ColdSignalKind::Metrics => {
            n = count_otlp_metric_datapoints(wire);
        }
    }
    n.max(1)
}

fn count_otlp_metric_datapoints(wire: &[u8]) -> u64 {
    let mut total = 0u64;
    let mut pos = 0usize;
    while pos < wire.len() {
        let Ok((fnum, wt)) = read_tag(wire, &mut pos) else {
            break;
        };
        if fnum == 1 && wt == WIRE_LEN {
            let Ok(rm) = read_len_delimited(wire, &mut pos) else {
                break;
            };
            let mut rm_pos = 0usize;
            while rm_pos < rm.len() {
                let Ok((rf, rwt)) = read_tag(rm, &mut rm_pos) else {
                    break;
                };
                if rf == 2 && rwt == WIRE_LEN {
                    let Ok(sm) = read_len_delimited(rm, &mut rm_pos) else {
                        break;
                    };
                    let mut sm_pos = 0usize;
                    while sm_pos < sm.len() {
                        let Ok((sf, swt)) = read_tag(sm, &mut sm_pos) else {
                            break;
                        };
                        if sf == 2 && swt == WIRE_LEN {
                            let Ok(metric) = read_len_delimited(sm, &mut sm_pos) else {
                                break;
                            };
                            total = total.saturating_add(count_metric_msg_points(metric));
                        } else if skip_field(sm, &mut sm_pos, swt).is_err() {
                            break;
                        }
                    }
                } else if skip_field(rm, &mut rm_pos, rwt).is_err() {
                    break;
                }
            }
        } else if skip_field(wire, &mut pos, wt).is_err() {
            break;
        }
    }
    total
}

fn count_metric_msg_points(metric: &[u8]) -> u64 {
    let mut count = 0u64;
    let mut pos = 0usize;
    while pos < metric.len() {
        let Ok((fnum, wt)) = read_tag(metric, &mut pos) else {
            break;
        };
        if matches!(fnum, 5 | 7 | 9 | 10 | 11) && wt == WIRE_LEN {
            let Ok(container) = read_len_delimited(metric, &mut pos) else {
                break;
            };
            let mut c_pos = 0usize;
            while c_pos < container.len() {
                let Ok((cf, cwt)) = read_tag(container, &mut c_pos) else {
                    break;
                };
                if cf == 1 && cwt == WIRE_LEN {
                    if read_len_delimited(container, &mut c_pos).is_err() {
                        break;
                    }
                    count = count.saturating_add(1);
                } else if skip_field(container, &mut c_pos, cwt).is_err() {
                    break;
                }
            }
        } else if skip_field(metric, &mut pos, wt).is_err() {
            break;
        }
    }
    count
}

fn record_cold_drop(
    metrics: &ColdTapMetrics,
    kind: ColdSignalKind,
    events: u64,
    count_batch: bool,
    reason: &str,
) {
    if count_batch {
        metrics.dropped_batches.fetch_add(1, Ordering::Relaxed);
    }
    let ev = events.max(1);
    let prev = metrics.dropped_events.fetch_add(ev, Ordering::Relaxed);
    let total = prev.saturating_add(ev);
    let ev_s = ev.to_string();
    let total_s = total.to_string();
    COLD_DROP_LOG.emit(
        LogLevel::Error,
        "cold_tap_events_dropped",
        &[
            ("signal", kind.as_str()),
            ("dropped_events", &ev_s),
            ("total_dropped_events", &total_s),
            ("reason", reason),
        ],
    );
}

#[derive(Debug)]
struct ColdBatchJob {
    kind: ColdSignalKind,
    wire_bytes: Bytes,
    /// How many events it has, if that is known already.
    count: Option<usize>,
    is_masked: bool,
    /// Where it is on disk until it is stored.
    kept: Option<KeptIn>,
    /// The last run left it behind.
    is_left: bool,
    _permit: Option<OwnedSemaphorePermit>,
}

/// An OTLP message for the archive, and whether it is masked already.
#[derive(Debug, Clone)]
pub(crate) struct ColdWire {
    pub(crate) bytes: Bytes,
    pub(crate) is_masked: bool,
}

impl From<Bytes> for ColdWire {
    fn from(bytes: Bytes) -> Self {
        Self {
            bytes,
            is_masked: false,
        }
    }
}

/// Writes batches down before they wait for the archive.
#[derive(Debug)]
struct Intake {
    journal: Journal,
    /// What is on disk is masked, unless the archive is not either.
    pii: Mutex<ColdPiiState>,
}

impl Intake {
    /// Returns the batch as it is on disk, and where. It is not there if that did not work.
    fn keep(
        &self,
        kind: ColdSignalKind,
        mut wire: ColdWire,
        count: usize,
    ) -> (ColdWire, Option<(KeptIn, Option<Synced>)>) {
        if !wire.is_masked
            && let Ok(mut pii) = self.pii.lock()
            && !pii.archive_raw
        {
            if let std::borrow::Cow::Owned(masked) = pii.mask_wire(kind, &wire.bytes) {
                wire.bytes = masked.into();
            }
            wire.is_masked = true;
        }
        let kind = match kind {
            ColdSignalKind::Traces => ExportKind::Traces,
            ColdSignalKind::Logs => ExportKind::Logs,
            ColdSignalKind::Metrics => ExportKind::Metrics,
        };
        let kept = self.journal.keep(kind, &wire.bytes, count, wire.is_masked);
        (wire, kept)
    }
}

/// Cancel-safe two-phase reservation for atomic hot+cold admission.
///
/// Dropping a reservation without calling [`Self::commit`] releases both queue slot and byte
/// budget permits immediately, guaranteeing a hot-rejected batch is never archived twice.
pub struct ColdTapReservation {
    kind: ColdSignalKind,
    slot: mpsc::OwnedPermit<ColdBatchJob>,
    byte_permit: OwnedSemaphorePermit,
    intake: Option<Arc<Intake>>,
}

impl fmt::Debug for ColdTapReservation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ColdTapReservation")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl ColdTapReservation {
    /// Commit `wire_bytes` into the reserved cold-tap queue slot (infallible).
    pub fn commit(self, wire_bytes: Bytes) {
        self.commit_wire(wire_bytes.into());
    }

    /// [`Self::commit`] for a message that may be masked already.
    pub(crate) fn commit_wire(self, mut wire: ColdWire) {
        let mut kept = None;
        if let Some(intake) = &self.intake {
            let (masked, place) = intake.keep(self.kind, wire, 1);
            wire = masked;
            kept = place.map(|(place, synced)| {
                if let Some(synced) = synced {
                    synced.wait_here();
                }
                place
            });
        }
        self.slot.send(ColdBatchJob {
            kind: self.kind,
            wire_bytes: wire.bytes,
            count: None,
            is_masked: wire.is_masked,
            kept,
            is_left: false,
            _permit: Some(self.byte_permit),
        });
    }
}

/// Handle for handing OTLP wire `Bytes` to the cold Parquet archival worker.
#[derive(Debug, Clone)]
pub struct ColdTapHandle {
    tx: mpsc::Sender<ColdBatchJob>,
    byte_budget: Arc<Semaphore>,
    max_queue_bytes: usize,
    full_policy: ColdFullPolicy,
    spool_full: Arc<AtomicBool>,
    archive_raw: bool,
    metrics: Arc<ColdTapMetrics>,
    intake: Option<Arc<Intake>>,
    proof: ArchiveProof,
    store_now: mpsc::Sender<oneshot::Sender<()>>,
}

/// Where the direct path hands over logs for the archive. It does not keep the archive open.
#[derive(Debug, Clone)]
pub struct LogArchive {
    tx: mpsc::WeakSender<ColdBatchJob>,
    byte_budget: Arc<Semaphore>,
    max_queue_bytes: usize,
    full_policy: ColdFullPolicy,
    spool_full: Arc<AtomicBool>,
    archive_raw: bool,
    metrics: Arc<ColdTapMetrics>,
    intake: Option<Arc<Intake>>,
    store_now: mpsc::Sender<oneshot::Sender<()>>,
    proof: ArchiveProof,
}

impl LogArchive {
    /// Whether the archive works, now and later.
    pub(crate) const fn proof(&self) -> &ArchiveProof {
        &self.proof
    }

    /// Store everything that came until now, without waiting until there is enough for a file.
    /// Returns whether that worked within `limit`.
    pub(crate) async fn store_now(&self, limit: Duration) -> bool {
        let (done, is_done) = oneshot::channel();
        let stored = async {
            self.store_now.send(done).await.ok()?;
            is_done.await.ok()
        };
        matches!(tokio::time::timeout(limit, stored).await, Ok(Some(())))
    }

    /// How often something that waits for room looks whether the archive has stopped.
    const LOOK: Duration = Duration::from_millis(20);

    /// Whether the archive wants logs that are not masked.
    pub(crate) const fn is_raw(&self) -> bool {
        self.archive_raw
    }

    fn cost(&self, bytes: usize) -> u32 {
        u32::try_from(bytes.clamp(1, self.max_queue_bytes)).unwrap_or(u32::MAX)
    }

    /// Whether a request with `bytes` for the archive has to be refused.
    pub(crate) fn would_refuse(&self, bytes: usize) -> bool {
        self.full_policy == ColdFullPolicy::Block
            && (self.spool_full.load(Ordering::Acquire)
                || self.byte_budget.available_permits() < self.cost(bytes) as usize
                || self.tx.upgrade().is_none_or(|tx| tx.capacity() == 0))
    }

    /// Hand over an OTLP batch of `count` logs. This waits for room, or counts them as dropped if
    /// that is what `on_backpressure` says.
    pub(crate) async fn send(&self, batch: Bytes, count: usize) {
        let waits = self.full_policy == ColdFullPolicy::Block;
        while self.spool_full.load(Ordering::Acquire) {
            if !waits || self.tx.strong_count() == 0 {
                return self.drop_logs(count, "spool_full");
            }
            tokio::time::sleep(Self::LOOK).await;
        }
        let budget = Arc::clone(&self.byte_budget);
        let cost = self.cost(batch.len());
        let permit = if waits {
            let mut room = std::pin::pin!(budget.acquire_many_owned(cost));
            loop {
                match tokio::time::timeout(Self::LOOK, &mut room).await {
                    Ok(permit) => break permit.ok(),
                    Err(_) if self.tx.strong_count() == 0 => break None,
                    Err(_) => {}
                }
            }
        } else {
            budget.try_acquire_many_owned(cost).ok()
        };
        if permit.is_none() {
            return self.drop_logs(count, "queue_saturated");
        }
        // (what is written down has to get to the archive, or its file stays for ever)
        let mut place = None;
        if !waits {
            let queue = self.tx.upgrade();
            place = queue.and_then(|queue| queue.try_reserve_owned().ok());
            if place.is_none() {
                return self.drop_logs(count, "queue_saturated");
            }
        }
        let (job, synced) = self.job(batch, count, permit);
        if let Some(synced) = synced {
            synced.wait().await;
        }
        if let Some(place) = place {
            place.send(job);
            return;
        }
        // (what is on disk is stored after the next start)
        let is_kept = job.kept.is_some();
        if !hand_over(self.tx.clone(), job).await && !is_kept {
            self.drop_logs(count, "queue_saturated");
        }
    }

    /// Hand over a batch at the end of its path, or count its logs as dropped.
    pub(crate) async fn send_last(&self, batch: Bytes, count: usize) {
        // (first to the disk: the path may not have the time to wait)
        let (job, synced) = self.job(batch, count, None);
        if let Some(synced) = synced {
            synced.wait().await;
        }
        let queue = self.tx.clone();
        if job.kept.is_some() {
            // (otherwise it would only be stored after the next start)
            tokio::spawn(hand_over(queue, job));
            return;
        }
        let sent = tokio::time::timeout(Duration::from_secs(1), hand_over(queue, job)).await;
        if sent != Ok(true) {
            self.drop_logs(count, "shutdown");
        }
    }

    fn job(
        &self,
        batch: Bytes,
        count: usize,
        permit: Option<OwnedSemaphorePermit>,
    ) -> (ColdBatchJob, Option<Synced>) {
        let mut wire = ColdWire {
            bytes: batch,
            is_masked: !self.archive_raw,
        };
        let mut kept = None;
        if let Some(intake) = &self.intake {
            (wire, kept) = intake.keep(ColdSignalKind::Logs, wire, count);
        }
        let (kept, synced) = kept.map_or((None, None), |(place, synced)| (Some(place), synced));
        let job = ColdBatchJob {
            kind: ColdSignalKind::Logs,
            wire_bytes: wire.bytes,
            count: Some(count),
            is_masked: wire.is_masked,
            kept,
            is_left: false,
            _permit: permit,
        };
        (job, synced)
    }

    fn drop_logs(&self, count: usize, reason: &str) {
        record_cold_drop(
            &self.metrics,
            ColdSignalKind::Logs,
            count as u64,
            true,
            reason,
        );
    }
}

impl ColdTapHandle {
    /// Returns `true` when `cold_tap.on_backpressure == "block"` (default).
    #[inline]
    pub const fn is_blocking(&self) -> bool {
        matches!(self.full_policy, ColdFullPolicy::Block)
    }

    /// Configured queue/spool saturation policy.
    #[inline]
    pub const fn full_policy(&self) -> ColdFullPolicy {
        self.full_policy
    }

    /// Whether the archive wants telemetry that is not masked.
    pub(crate) const fn is_raw(&self) -> bool {
        self.archive_raw
    }

    /// Reserve both channel slot and byte budget for an OTLP traces batch without counting a drop
    /// on saturation (used by ingress in `on_backpressure = "block"` mode to push back cleanly).
    pub fn try_reserve_traces(&self, payload_len: usize) -> Option<ColdTapReservation> {
        self.try_reserve_kind(ColdSignalKind::Traces, payload_len)
    }

    /// Reserve both channel slot and byte budget for an OTLP logs batch.
    pub fn try_reserve_logs(&self, payload_len: usize) -> Option<ColdTapReservation> {
        self.try_reserve_kind(ColdSignalKind::Logs, payload_len)
    }

    /// Reserve both channel slot and byte budget for an OTLP metrics batch.
    pub fn try_reserve_metrics(&self, payload_len: usize) -> Option<ColdTapReservation> {
        self.try_reserve_kind(ColdSignalKind::Metrics, payload_len)
    }

    fn try_reserve_kind(
        &self,
        kind: ColdSignalKind,
        payload_len: usize,
    ) -> Option<ColdTapReservation> {
        if self.spool_full.load(Ordering::Acquire) {
            return None;
        }
        // Clamp cost to max_queue_bytes so a single valid payload larger than max_queue_bytes
        // waits for the queue to drain empty and then proceeds instead of rejecting forever.
        let cost = u32::try_from(payload_len.max(1).min(self.max_queue_bytes)).unwrap_or(u32::MAX);
        let byte_permit = Arc::clone(&self.byte_budget)
            .try_acquire_many_owned(cost)
            .ok()?;
        let slot = self.tx.clone().try_reserve_owned().ok()?;
        Some(ColdTapReservation {
            kind,
            slot,
            byte_permit,
            intake: self.intake.clone(),
        })
    }

    /// Non-blocking enqueue for OTLP traces archival; if saturated, counts both the dropped batch
    /// and exact dropped events and emits a rate-limited error log.
    pub fn try_enqueue(&self, wire_bytes: Bytes) -> bool {
        self.try_enqueue_kind(ColdSignalKind::Traces, wire_bytes.into())
    }

    /// [`Self::try_enqueue`] for traces that may be masked already.
    pub(crate) fn try_enqueue_wire(&self, wire: ColdWire) -> bool {
        self.try_enqueue_kind(ColdSignalKind::Traces, wire)
    }

    /// Non-blocking enqueue for OTLP logs archival; if saturated, counts both the dropped batch
    /// and exact dropped events and emits a rate-limited error log.
    pub fn try_enqueue_logs(&self, wire_bytes: Bytes) -> bool {
        self.try_enqueue_kind(ColdSignalKind::Logs, wire_bytes.into())
    }

    /// Non-blocking enqueue for OTLP metrics archival; if saturated, counts both the dropped batch
    /// and exact dropped events and emits a rate-limited error log.
    pub fn try_enqueue_metrics(&self, payload: Bytes) -> bool {
        self.try_enqueue_kind(ColdSignalKind::Metrics, payload.into())
    }

    fn try_enqueue_kind(&self, kind: ColdSignalKind, wire: ColdWire) -> bool {
        if let Some(res) = self.try_reserve_kind(kind, wire.bytes.len()) {
            res.commit_wire(wire);
            true
        } else {
            let reason = if self.spool_full.load(Ordering::Acquire) {
                "spool_full"
            } else {
                "queue_saturated"
            };
            let ev = count_cold_wire_events(kind, &wire.bytes);
            record_cold_drop(&self.metrics, kind, ev, true, reason);
            false
        }
    }

    /// Reference to shared atomic cold-tap metrics.
    pub fn metrics(&self) -> &Arc<ColdTapMetrics> {
        &self.metrics
    }

    /// The part of the archive that takes logs from the direct path.
    pub fn logs(&self) -> LogArchive {
        LogArchive {
            tx: self.tx.downgrade(),
            byte_budget: Arc::clone(&self.byte_budget),
            max_queue_bytes: self.max_queue_bytes,
            full_policy: self.full_policy,
            spool_full: Arc::clone(&self.spool_full),
            archive_raw: self.archive_raw,
            metrics: Arc::clone(&self.metrics),
            intake: self.intake.clone(),
            store_now: self.store_now.clone(),
            proof: self.proof.clone(),
        }
    }

    /// Whether the archive works, now and later.
    pub const fn proof(&self) -> &ArchiveProof {
        &self.proof
    }
}

/// Spawn the cold Arrow/Parquet archival worker backed by `object_store` (without PII watcher).
///
/// # Errors
/// Returns [`ColdTapError`] if `destination` or object-store setup fails.
pub fn spawn_cold_tap(cfg: ColdTapConfig) -> Result<(ColdTapHandle, JoinHandle<()>), ColdTapError> {
    spawn_cold_tap_with_pii(cfg, None)
}

/// Spawn the cold Arrow/Parquet archival worker with a live-reloadable [`PiiFirewall`] watcher.
/// When `cfg.archive_raw == false` (default), all traces, logs, and metrics are masked before
/// Arrow/Parquet encoding.
///
/// # Errors
/// Returns [`ColdTapError`] if `destination` or object-store setup fails.
pub fn spawn_cold_tap_with_pii(
    cfg: ColdTapConfig,
    pii_rx: Option<watch::Receiver<Arc<PiiFirewall>>>,
) -> Result<(ColdTapHandle, JoinHandle<()>), ColdTapError> {
    let (store, prefix) = build_object_store(&cfg)?;
    spawn_cold_tap_with_store_and_pii(cfg, store, prefix, pii_rx)
}

#[derive(Debug)]
struct ColdPiiState {
    archive_raw: bool,
    rx: Option<watch::Receiver<Arc<PiiFirewall>>>,
    pii: Option<Arc<PiiFirewall>>,
    cache: Option<PiiCache>,
}

impl ColdPiiState {
    fn new(archive_raw: bool, mut rx: Option<watch::Receiver<Arc<PiiFirewall>>>) -> Self {
        let (pii, cache) = if archive_raw {
            (None, None)
        } else if let Some(ref mut r) = rx {
            let fw = Arc::clone(&*r.borrow_and_update());
            let c = fw.new_cache();
            (Some(fw), Some(c))
        } else {
            (None, None)
        };
        Self {
            archive_raw,
            rx,
            pii,
            cache,
        }
    }

    fn refresh(&mut self) {
        if self.archive_raw {
            return;
        }
        if let Some(ref mut r) = self.rx
            && r.has_changed().unwrap_or(false)
        {
            let fw = Arc::clone(&*r.borrow_and_update());
            let c = fw.new_cache();
            self.pii = Some(fw);
            self.cache = Some(c);
        }
    }

    fn mask_wire<'a>(
        &mut self,
        kind: ColdSignalKind,
        wire: &'a [u8],
    ) -> std::borrow::Cow<'a, [u8]> {
        if self.archive_raw {
            return std::borrow::Cow::Borrowed(wire);
        }
        self.refresh();
        let (Some(fw), Some(cache)) = (&self.pii, &mut self.cache) else {
            return std::borrow::Cow::Borrowed(wire);
        };
        if !fw.is_enabled() {
            return std::borrow::Cow::Borrowed(wire);
        }
        match kind {
            ColdSignalKind::Traces => fw.redact_otlp_traces_cached(wire, cache),
            ColdSignalKind::Logs => fw.redact_otlp_logs_cached(wire, cache),
            ColdSignalKind::Metrics => fw.redact_otlp_metrics_cached(wire, cache),
        }
    }
}

/// What makes Parquet files. Each one works on one file at a time.
struct Encoder {
    pii: ColdPiiState,
    zstd_level: i32,
    index: IndexScratch,
    log_files: LogParquetEncoder,
    last_parquet_len: usize,
}

/// The events for one file.
#[derive(Default)]
struct Collected {
    /// OTLP messages, and whether they are masked already.
    parts: Vec<(Bytes, bool)>,
    /// Where they are on disk.
    kept: Vec<KeptIn>,
    /// Some are from the last run.
    has_left: bool,
    /// Where the logs went, if that is known.
    arrived: Option<Arrived>,
    rows: usize,
    /// About how large they are in memory as columns.
    bytes: usize,
    first_at: Option<Instant>,
}

struct EncodedFile {
    parquet: Bytes,
    rows: usize,
    raw_bytes: u64,
    partition_unix_ns: u64,
}

impl Encoder {
    /// Make a file of the `collected` events for each hour. Those that cannot be read are in none.
    fn encode(
        &mut self,
        kind: ColdSignalKind,
        mut collected: Collected,
    ) -> Result<Vec<EncodedFile>, ColdTapError> {
        let arrived = collected.arrived.take();
        let meta = arrived.and_then(|arrived| arrived.to_meta());
        if kind == ColdSignalKind::Logs {
            match self.log_files.encode_single_hour(
                &mut collected.parts,
                collected.rows,
                &mut self.pii,
                self.zstd_level,
                meta.clone(),
                &mut self.index,
                unix_now_ns(),
                self.last_parquet_len,
            )? {
                SingleHourOutcome::Empty => return Ok(Vec::new()),
                SingleHourOutcome::Encoded(file) => {
                    self.last_parquet_len =
                        file.parquet.len().saturating_add(file.parquet.len() / 8);
                    if self.index.index_bytes.capacity() > 8 * 1024 * 1024 {
                        self.index.index_bytes.shrink_to(2 * 1024 * 1024);
                    }
                    return Ok(vec![file]);
                }
                SingleHourOutcome::MultiHour => {}
            }
        }
        let Some(flushed) = self.build(kind, collected)? else {
            return Ok(Vec::new());
        };
        let times: &[&str] = match kind {
            ColdSignalKind::Traces => &["start_time_unix_nano"],
            ColdSignalKind::Logs => &["time_unix_nano", "observed_time_unix_nano"],
            ColdSignalKind::Metrics => &["time_unix_nano"],
        };
        let hours = flushed.by_hour(times, unix_now_ns())?.into_iter();
        let mut files = Vec::new();
        for hour in hours {
            let cap = self
                .last_parquet_len
                .max(hour.batch.get_array_memory_size() / 4)
                .clamp(4096, 32 * 1024 * 1024);
            let mut out = Vec::with_capacity(cap);
            encode_parquet_zstd_into(
                &hour.batch,
                self.zstd_level,
                meta.clone(),
                &mut self.index,
                &mut out,
            )?;
            self.last_parquet_len = out.len().saturating_add(out.len() / 8);
            files.push(EncodedFile {
                parquet: Bytes::from(out),
                rows: hour.row_count,
                raw_bytes: hour.raw_wire_bytes,
                partition_unix_ns: hour.partition_unix_ns,
            });
        }
        if self.index.index_bytes.capacity() > 8 * 1024 * 1024 {
            self.index.index_bytes.shrink_to(2 * 1024 * 1024);
        }
        Ok(files)
    }

    fn build(
        &mut self,
        kind: ColdSignalKind,
        collected: Collected,
    ) -> Result<Option<FlushedSpanBatch>, ColdTapError> {
        let (rows, bytes, now) = (collected.rows, collected.bytes, Instant::now());
        // (each message is gone as soon as it is in the columns)
        let each_part = |push: &mut dyn FnMut(&[u8])| {
            for (wire, is_masked) in collected.parts {
                if is_masked {
                    push(&wire);
                } else {
                    push(&self.pii.mask_wire(kind, &wire));
                }
            }
        };
        match kind {
            ColdSignalKind::Traces => {
                let mut columns = SpanArrowBatcher::new(rows, bytes, Duration::ZERO);
                each_part(&mut |wire| {
                    let _ = scan_export_trace_request(wire, |span| {
                        let _ = columns.push_span(&span, now);
                    });
                });
                columns.finish_columns(unix_now_ns())
            }
            ColdSignalKind::Logs => {
                let mut columns = LogArrowBatcher::new(rows, bytes, Duration::ZERO);
                each_part(&mut |wire| {
                    let _ = columns.push_otlp_logs_wire(wire, now);
                });
                columns.finish_columns(unix_now_ns())
            }
            ColdSignalKind::Metrics => {
                let mut columns = MetricArrowBatcher::new(rows, bytes, Duration::ZERO);
                each_part(&mut |wire| {
                    columns.push_otlp_metrics_wire_at(wire, now);
                });
                columns.finish_columns(unix_now_ns())
            }
        }
    }
}

/// Collects events until there are enough for a file.
struct ColdBatchers {
    signals: [(ColdSignalKind, Collected); 3],
    max_rows: usize,
    max_bytes: usize,
    flush_interval: Duration,
}

impl ColdBatchers {
    fn new(cfg: &ColdTapConfig) -> Self {
        let kinds = [
            ColdSignalKind::Traces,
            ColdSignalKind::Logs,
            ColdSignalKind::Metrics,
        ];
        Self {
            signals: kinds.map(|kind| (kind, Collected::default())),
            max_rows: cfg.max_rows.max(1),
            max_bytes: usize::try_from(cfg.max_bytes.as_u64()).unwrap_or(32 * 1024 * 1024),
            flush_interval: cfg.flush_interval.as_duration(),
        }
    }

    /// Take the events of a job. When there are enough for a file, they come back.
    fn collect(&mut self, job: ColdBatchJob) -> Option<(ColdSignalKind, Collected)> {
        let (_, collected) = self
            .signals
            .iter_mut()
            .find(|(kind, _)| *kind == job.kind)?;
        let count = || count_cold_wire_events(job.kind, &job.wire_bytes);
        let rows = job
            .count
            .unwrap_or_else(|| usize::try_from(count()).unwrap_or(usize::MAX));
        // (log bodies are elided from `raw_otlp_log`, so they are stored once; metric points
        // repeat their shared head in each row)
        let (row, copies) = match job.kind {
            ColdSignalKind::Traces | ColdSignalKind::Logs => (48, 1),
            ColdSignalKind::Metrics => (48 + MAX_REPEATED_METRIC_HEAD / 2, 2),
        };
        collected.rows += rows;
        collected.bytes += row * rows + copies * job.wire_bytes.len();
        collected.first_at.get_or_insert_with(Instant::now);
        collected.parts.push((job.wire_bytes, job.is_masked));
        collected.kept.extend(job.kept);
        collected.has_left |= job.is_left;
        let is_full = collected.rows >= self.max_rows || collected.bytes >= self.max_bytes;
        is_full.then(|| (job.kind, std::mem::take(collected)))
    }

    /// The events that have waited long enough, or `all` of them.
    fn take_due(&mut self, all: bool) -> impl Iterator<Item = (ColdSignalKind, Collected)> {
        let interval = self.flush_interval;
        self.signals
            .iter_mut()
            .filter_map(move |(kind, collected)| {
                let first_at = collected.first_at?;
                (all || first_at.elapsed() >= interval).then(|| (*kind, std::mem::take(collected)))
            })
    }
}

#[derive(Debug, Clone)]
struct SpooledUploadMeta {
    id: u64,
    key: String,
    kind: ColdSignalKind,
    row_count: usize,
    raw_wire_bytes: u64,
    parquet_bytes: u64,
}

struct ColdUploadSpool {
    dir: PathBuf,
    max_bytes: u64,
    next_id: u64,
    entries: BTreeMap<u64, SpooledUploadMeta>,
    total_bytes: u64,
    /// Those before this one could not be read just now. They get their turn again after the others.
    look_from: u64,
}

impl ColdUploadSpool {
    fn open(dir: PathBuf, max_bytes: u64) -> Result<Self, ColdTapError> {
        fs::create_dir_all(&dir).map_err(|e| {
            ColdTapError::Store(format!(
                "failed to create cold_tap.spool_dir '{}': {e}",
                dir.display()
            ))
        })?;
        let probe = dir.join(format!(".hallow-spool-probe-{}", std::process::id()));
        fs::write(&probe, b"").map_err(|e| {
            ColdTapError::Store(format!(
                "cold_tap.spool_dir '{}' is not writable: {e}",
                dir.display()
            ))
        })?;
        let _ = fs::remove_file(&probe);
        let mut entries = BTreeMap::new();
        let mut total_bytes = 0u64;
        let mut max_id = 0u64;
        let rd = fs::read_dir(&dir).map_err(|e| {
            ColdTapError::Store(format!(
                "failed to read cold_tap.spool_dir '{}': {e}",
                dir.display()
            ))
        })?;
        for ent in rd.flatten() {
            let path = ent.path();
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let Some(stem) = name
                .strip_prefix("cold-")
                .and_then(|s| s.strip_suffix(".meta"))
            else {
                continue;
            };
            let Ok(id) = stem.parse::<u64>() else {
                continue;
            };
            let pq_path = dir.join(format!("cold-{id:016}.parquet"));
            let Ok(pq_meta) = fs::metadata(&pq_path) else {
                let _ = fs::remove_file(&path);
                continue;
            };
            let raw_meta = fs::read_to_string(&path).unwrap_or_default();
            let mut lines = raw_meta.lines();
            let key = lines.next().map(str::to_owned);
            let kind = lines.next().and_then(ColdSignalKind::from_str);
            let (Some(key), Some(kind)) = (key, kind) else {
                // The logs in it are still there, but nobody knows where they belong.
                let file = pq_path.display().to_string();
                log_event(
                    LogLevel::Error,
                    "cold_spool_file_without_place",
                    &[("file", &file)],
                );
                max_id = max_id.max(id);
                continue;
            };
            let row_count = lines
                .next()
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(1);
            let raw_wire_bytes = lines
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let pq_len = pq_meta.len();
            entries.insert(
                id,
                SpooledUploadMeta {
                    id,
                    key,
                    kind,
                    row_count,
                    raw_wire_bytes,
                    parquet_bytes: pq_len,
                },
            );
            total_bytes = total_bytes.saturating_add(pq_len);
            if id > max_id {
                max_id = id;
            }
        }
        Ok(Self {
            dir,
            max_bytes: max_bytes.max(64 * 1024),
            next_id: max_id.saturating_add(1),
            entries,
            total_bytes,
            look_from: 0,
        })
    }

    fn can_fit(&self, len: u64) -> bool {
        self.total_bytes.saturating_add(len) <= self.max_bytes
    }

    fn save(
        &mut self,
        key: &str,
        kind: ColdSignalKind,
        row_count: usize,
        raw_wire_bytes: u64,
        parquet_bytes: &[u8],
        allow_overflow: bool,
    ) -> Result<u64, ()> {
        let len = parquet_bytes.len() as u64;
        if !allow_overflow && !self.can_fit(len) {
            return Err(());
        }
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let pq_path = self.dir.join(format!("cold-{id:016}.parquet"));
        let meta_path = self.dir.join(format!("cold-{id:016}.meta"));
        let meta_body = format!("{key}\n{}\n{row_count}\n{raw_wire_bytes}\n", kind.as_str());
        // Both have to be safe, because the logs are deleted from the journal after this. (The next
        // start removes a place without logs, but nobody would know what logs without a place are)
        let saved = save_private(&meta_path, meta_body.as_bytes())
            .and_then(|()| save_private(&pq_path, parquet_bytes))
            .and_then(|()| sync_folder(&self.dir).map_err(|e| e.to_string()));
        if let Err(error) = saved {
            COLD_SPOOL_LOG.emit(
                LogLevel::Error,
                "cold_spool_not_written",
                &[("error", &error)],
            );
            let _ = fs::remove_file(&meta_path);
            let _ = fs::remove_file(&pq_path);
            return Err(());
        }
        self.entries.insert(
            id,
            SpooledUploadMeta {
                id,
                key: key.to_owned(),
                kind,
                row_count,
                raw_wire_bytes,
                parquet_bytes: len,
            },
        );
        self.total_bytes = self.total_bytes.saturating_add(len);
        Ok(self.total_bytes)
    }

    /// The oldest file that was not looked at in this round.
    fn oldest(&self) -> Option<(SpooledUploadMeta, PathBuf)> {
        let (_, meta) = self.entries.range(self.look_from..).next()?;
        let pq_path = self.dir.join(format!("cold-{:016}.parquet", meta.id));
        Some((meta.clone(), pq_path))
    }

    fn remove(&mut self, id: u64) -> u64 {
        let pq_path = self.dir.join(format!("cold-{id:016}.parquet"));
        let meta_path = self.dir.join(format!("cold-{id:016}.meta"));
        let _ = fs::remove_file(pq_path);
        let _ = fs::remove_file(meta_path);
        if let Some(m) = self.entries.remove(&id) {
            self.total_bytes = self.total_bytes.saturating_sub(m.parquet_bytes);
        }
        self.total_bytes
    }

    fn is_full(&self) -> bool {
        self.total_bytes >= self.max_bytes
    }
}

async fn drain_spool_once(
    spool_mu: &Arc<Mutex<ColdUploadSpool>>,
    store: &Arc<dyn ObjectStore>,
    metrics: &Arc<ColdTapMetrics>,
    spool_full: &Arc<AtomicBool>,
    proof: &ArchiveProof,
) {
    for _ in 0..8 {
        let next = {
            let Ok(mut sp) = spool_mu.lock() else { return };
            let next = sp.oldest();
            if next.is_none() {
                sp.look_from = 0;
            }
            next
        };
        let Some((meta, pq_path)) = next else {
            return;
        };
        let raw = match tokio::fs::read(&pq_path).await {
            Ok(raw) => raw,
            Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
                // (it may be readable the next time, for example when there were too many open files)
                metrics.spool_read_errors.fetch_add(1, Ordering::Relaxed);
                let (path, error) = (pq_path.display().to_string(), err.to_string());
                COLD_SPOOL_LOG.emit(
                    LogLevel::Error,
                    "cold_spool_not_read",
                    &[("path", &path), ("error", &error)],
                );
                // (it does not hold up the others)
                if let Ok(mut sp) = spool_mu.lock() {
                    sp.look_from = meta.id.checked_add(1).unwrap_or(0);
                }
                continue;
            }
            Err(err) => {
                metrics.spool_read_errors.fetch_add(1, Ordering::Relaxed);
                let path_s = pq_path.display().to_string();
                let err_s = err.to_string();
                let rows_s = meta.row_count.to_string();
                crate::obslog::log_event(
                    LogLevel::Error,
                    "cold_tap_spool_read_error",
                    &[
                        ("signal", meta.kind.as_str()),
                        ("path", &path_s),
                        ("rows", &rows_s),
                        ("error", &err_s),
                    ],
                );
                record_cold_drop(
                    metrics,
                    meta.kind,
                    meta.row_count as u64,
                    true,
                    "spool_file_unreadable",
                );
                if let Ok(mut sp) = spool_mu.lock() {
                    let bytes = sp.remove(meta.id);
                    metrics.spooled_bytes.store(bytes, Ordering::Relaxed);
                    spool_full.store(sp.is_full(), Ordering::Release);
                }
                continue;
            }
        };
        let obj_path = ObjPath::from(meta.key.clone());
        if store
            .put(&obj_path, PutPayload::from_bytes(Bytes::from(raw)))
            .await
            .is_ok()
        {
            record_flush_success(
                metrics,
                meta.kind,
                meta.row_count,
                meta.raw_wire_bytes,
                meta.parquet_bytes,
            );
            proof.renew();
            metrics.spool_replayed_files.fetch_add(1, Ordering::Relaxed);
            if let Ok(mut sp) = spool_mu.lock() {
                let bytes = sp.remove(meta.id);
                metrics.spooled_bytes.store(bytes, Ordering::Relaxed);
                spool_full.store(sp.is_full(), Ordering::Release);
            }
        } else {
            proof.end();
            break;
        }
    }
}

/// Wait for a place in the queue, and return whether there was one before the archive stopped. It
/// stops when nobody has the queue any more, so this does not keep it while it waits.
async fn hand_over(queue: mpsc::WeakSender<ColdBatchJob>, mut job: ColdBatchJob) -> bool {
    while let Some(tx) = queue.upgrade() {
        match tx.try_send(job) {
            Ok(()) => return true,
            Err(mpsc::error::TrySendError::Full(back)) => job = back,
            Err(mpsc::error::TrySendError::Closed(_)) => return false,
        }
        drop(tx);
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    false
}

/// Hand over what the last run left on disk, a little at a time.
async fn take_up(
    left: Vec<KeptIn>,
    intake: Arc<Intake>,
    tx: mpsc::WeakSender<ColdBatchJob>,
    byte_budget: Arc<Semaphore>,
    max_queue_bytes: usize,
) {
    for file in left {
        let reader = Arc::clone(&intake);
        let batches = tokio::task::spawn_blocking(move || reader.journal.read(file));
        for (batch, is_masked) in batches.await.unwrap_or_default() {
            let cost = batch.payload.len().clamp(1, max_queue_bytes);
            let cost = u32::try_from(cost).unwrap_or(u32::MAX);
            let room = Arc::clone(&byte_budget).acquire_many_owned(cost).await;
            let job = ColdBatchJob {
                kind: match batch.kind {
                    ExportKind::Traces => ColdSignalKind::Traces,
                    ExportKind::Metrics => ColdSignalKind::Metrics,
                    ExportKind::Logs | ExportKind::EncodedLogs => ColdSignalKind::Logs,
                },
                wire_bytes: batch.payload,
                count: None,
                is_masked,
                kept: Some(file),
                is_left: true,
                _permit: room.ok(),
            };
            if !hand_over(tx.clone(), job).await {
                return;
            }
        }
    }
}

/// Spawn the cold archival worker with an injected `ObjectStore` (without PII watcher).
///
/// # Errors
/// Returns [`ColdTapError`] if `cold_tap.spool_dir` is set and cannot be created or opened.
pub fn spawn_cold_tap_with_store(
    cfg: ColdTapConfig,
    store: Arc<dyn ObjectStore>,
    prefix: String,
) -> Result<(ColdTapHandle, JoinHandle<()>), ColdTapError> {
    spawn_cold_tap_with_store_and_pii(cfg, store, prefix, None)
}

/// Spawn the cold archival worker with an injected `ObjectStore` and optional live [`PiiFirewall`] watcher.
///
/// # Errors
/// Returns [`ColdTapError`] if `cold_tap.spool_dir` is set and cannot be created or opened.
#[allow(clippy::too_many_lines)]
pub fn spawn_cold_tap_with_store_and_pii(
    cfg: ColdTapConfig,
    store: Arc<dyn ObjectStore>,
    prefix: String,
    pii_rx: Option<watch::Receiver<Arc<PiiFirewall>>>,
) -> Result<(ColdTapHandle, JoinHandle<()>), ColdTapError> {
    let full_policy = ColdFullPolicy::from_str(&cfg.on_backpressure);
    let archive_raw = cfg.archive_raw;
    let (tx, mut rx) = mpsc::channel::<ColdBatchJob>(cfg.queue_capacity.max(1));
    let (store_now_tx, mut store_now_rx) = mpsc::channel::<oneshot::Sender<()>>(4);
    let max_queue_bytes = usize::try_from(cfg.max_queue_bytes.as_u64())
        .unwrap_or(32 * 1024 * 1024)
        .max(1);
    let byte_budget = Arc::new(Semaphore::new(max_queue_bytes));
    let metrics = Arc::new(ColdTapMetrics::default());
    let task_metrics = Arc::clone(&metrics);
    let spool_full = Arc::new(AtomicBool::new(false));
    let task_spool_full = Arc::clone(&spool_full);

    let spool = if cfg.spool_dir.trim().is_empty() {
        None
    } else {
        let sp = ColdUploadSpool::open(
            PathBuf::from(cfg.spool_dir.trim()),
            cfg.spool_max_bytes.as_u64(),
        )?;
        task_metrics
            .spooled_bytes
            .store(sp.total_bytes, Ordering::Relaxed);
        if full_policy == ColdFullPolicy::Block && sp.is_full() {
            task_spool_full.store(true, Ordering::Release);
        }
        Some(Arc::new(Mutex::new(sp)))
    };
    let proof = ArchiveProof::new(cfg.flush_interval.as_duration());
    let mut intake = None;
    if spool.is_some() {
        let dir = PathBuf::from(cfg.spool_dir.trim()).join("waiting");
        let sync = cfg.spool_sync_mode.trim().eq_ignore_ascii_case("fsync");
        let max_bytes = cfg.spool_max_bytes.as_u64();
        let (journal, left) = Journal::open(dir, max_bytes, sync, proof.clone()).map_err(|e| {
            ColdTapError::Store(format!(
                "failed to open cold_tap.spool_dir '{}': {e}",
                cfg.spool_dir.trim()
            ))
        })?;
        let taken = Arc::new(Intake {
            journal,
            pii: Mutex::new(ColdPiiState::new(archive_raw, pii_rx.clone())),
        });
        if !left.is_empty() {
            let (intake, tx) = (Arc::clone(&taken), tx.downgrade());
            let budget = Arc::clone(&byte_budget);
            tokio::spawn(take_up(left, intake, tx, budget, max_queue_bytes));
        }
        intake = Some(taken);
    }
    let (task_intake, task_proof) = (intake.clone(), proof.clone());

    let handle = tokio::spawn(async move {
        let mut batchers = ColdBatchers::new(&cfg);
        let flush_dur = cfg.flush_interval.as_duration();
        let mut tick = tokio::time::interval(
            (flush_dur / 4).clamp(Duration::from_millis(50), Duration::from_secs(1)),
        );
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let encoders = (0..std::thread::available_parallelism().map_or(1, usize::from))
            .take(MAX_ENCODERS)
            .map(|_| Encoder {
                pii: ColdPiiState::new(cfg.archive_raw, pii_rx.clone()),
                zstd_level: cfg.zstd_level,
                index: IndexScratch::new_v2(),
                log_files: LogParquetEncoder::new(),
                last_parquet_len: 0,
            });
        let encoders: Vec<_> = encoders.collect();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let mut ctx = ColdFlushCtx {
            store: Arc::clone(&store),
            // (machines with the same name do not write over each other's files)
            node_id: format!(
                "{}.{:06x}",
                cfg.node_id.trim(),
                RandomState::new().hash_one(0) >> 40
            ),
            prefix,
            max_retries: cfg.max_retries,
            full_policy,
            seq: 0,
            free_encoders: Arc::new(Semaphore::new(encoders.len())),
            encoders: Arc::new(Mutex::new(encoders)),
            uploads: Arc::new(Semaphore::new(MAX_UPLOADS)),
            in_flight_tasks: Vec::new(),
            spool: spool.clone(),
            spool_full: Arc::clone(&task_spool_full),
            shutdown_tx,
            shutdown_rx,
            metrics: task_metrics,
            intake: task_intake,
            proof: task_proof,
        };

        if let Some(ref sp) = spool {
            drain_spool_once(sp, &store, &ctx.metrics, &task_spool_full, &ctx.proof).await;
        }

        loop {
            tokio::select! {
                maybe_job = rx.recv() => {
                    let Some(job) = maybe_job else { break };
                    if let Some((kind, collected)) = batchers.collect(job) {
                        ctx.spawn_flush(kind, collected, &rx).await;
                    }
                }
                Some(done) = store_now_rx.recv() => {
                    for _ in 0..rx.len() {
                        let Ok(job) = rx.try_recv() else { break };
                        if let Some((kind, collected)) = batchers.collect(job) {
                            ctx.spawn_flush(kind, collected, &rx).await;
                        }
                    }
                    for (kind, collected) in batchers.take_due(true) {
                        ctx.spawn_flush(kind, collected, &rx).await;
                    }
                    let running = std::mem::take(&mut ctx.in_flight_tasks);
                    ctx.in_flight_tasks.push(tokio::spawn(async move {
                        for task in running {
                            let _ = task.await;
                        }
                        let _ = done.send(());
                    }));
                }
                _ = tick.tick() => {
                    for (kind, collected) in batchers.take_due(false) {
                        ctx.spawn_flush(kind, collected, &rx).await;
                    }
                    if let Some(ref sp) = spool {
                        drain_spool_once(sp, &store, &ctx.metrics, &task_spool_full, &ctx.proof).await;
                    }
                }
            }
        }

        // Ingress channel closed: notify persistent upload retries so graceful shutdown completes
        // cleanly after final retries / spooling rather than blocking forever.
        let _ = ctx.shutdown_tx.send(true);
        for (kind, collected) in batchers.take_due(true) {
            ctx.spawn_flush(kind, collected, &rx).await;
        }
        for t in ctx.in_flight_tasks {
            let _ = t.await;
        }
        if let Some(ref sp) = spool {
            drain_spool_once(sp, &store, &ctx.metrics, &task_spool_full, &ctx.proof).await;
        }
    });

    Ok((
        ColdTapHandle {
            tx,
            byte_budget,
            max_queue_bytes,
            full_policy,
            spool_full,
            archive_raw,
            metrics,
            intake,
            proof,
            store_now: store_now_tx,
        },
        handle,
    ))
}

/// At most this many files are made at the same time, and one for each core.
const MAX_ENCODERS: usize = 8;
/// At most this many files are uploaded at the same time.
const MAX_UPLOADS: usize = 8;

struct ColdFlushCtx {
    store: Arc<dyn ObjectStore>,
    node_id: String,
    prefix: String,
    max_retries: u32,
    full_policy: ColdFullPolicy,
    seq: u64,
    free_encoders: Arc<Semaphore>,
    encoders: Arc<Mutex<Vec<Encoder>>>,
    uploads: Arc<Semaphore>,
    in_flight_tasks: Vec<JoinHandle<()>>,
    spool: Option<Arc<Mutex<ColdUploadSpool>>>,
    spool_full: Arc<AtomicBool>,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
    metrics: Arc<ColdTapMetrics>,
    intake: Option<Arc<Intake>>,
    proof: ArchiveProof,
}

impl ColdFlushCtx {
    /// Wait until an encoder is free. They may all wait for uploads that fail until the archive
    /// stops, so this also looks whether there can be more `jobs`.
    async fn free_encoder(
        &self,
        jobs: &mpsc::Receiver<ColdBatchJob>,
    ) -> Option<OwnedSemaphorePermit> {
        let mut permit = std::pin::pin!(Arc::clone(&self.free_encoders).acquire_owned());
        loop {
            match tokio::time::timeout(Duration::from_millis(100), &mut permit).await {
                Ok(permit) => return permit.ok(),
                Err(_) if jobs.is_closed() => {
                    let _ = self.shutdown_tx.send(true);
                }
                Err(_) => {}
            }
        }
    }

    /// Make files of the `collected` events and store them, in a task of its own.
    async fn spawn_flush(
        &mut self,
        kind: ColdSignalKind,
        mut collected: Collected,
        jobs: &mpsc::Receiver<ColdBatchJob>,
    ) {
        self.in_flight_tasks.retain(|h| !h.is_finished());
        let Some(permit) = self.free_encoder(jobs).await else {
            return;
        };

        self.seq = self.seq.saturating_add(1);
        let my_seq = self.seq;
        let mut storing = Storing {
            kind,
            seed: 0x9E37_79B9_7F4A_7C15 ^ my_seq.wrapping_mul(0x517C_C1B7_2722_0A95),
            store: Arc::clone(&self.store),
            metrics: Arc::clone(&self.metrics),
            max_retries: self.max_retries,
            full_policy: self.full_policy,
            spool: self.spool.clone(),
            spool_full: Arc::clone(&self.spool_full),
            shutdown_rx: self.shutdown_rx.clone(),
            proof: self.proof.clone(),
        };
        let (prefix, node_id) = (self.prefix.clone(), self.node_id.clone());
        let (encoders, uploads) = (Arc::clone(&self.encoders), Arc::clone(&self.uploads));
        let intake = self.intake.clone();
        let kept = std::mem::take(&mut collected.kept);
        if kind == ColdSignalKind::Logs {
            let arrived = self.proof.next_file();
            collected.arrived = arrived.filter(|_| !collected.has_left);
        }

        self.in_flight_tasks.push(tokio::spawn(async move {
            let rows = collected.rows;
            let encoded = tokio::task::spawn_blocking(move || {
                let mut encoder = encoders.lock().ok()?.pop()?;
                let made = encoder.encode(kind, collected);
                encoders.lock().ok()?.push(encoder);
                Some(made)
            });
            let Ok(Some(Ok(files))) = encoded.await else {
                let metrics = &storing.metrics;
                metrics.failed_flushes.fetch_add(1, Ordering::Relaxed);
                record_cold_drop(metrics, kind, rows as u64, false, "parquet_encode");
                return;
            };
            let _upload = uploads.acquire_owned().await;
            drop(permit);
            let mut all_safe = true;
            for file in files {
                let key = format_signal_partition_key(
                    &prefix,
                    kind.as_str(),
                    &node_id,
                    file.partition_unix_ns,
                    unix_now_ns() / 1_000_000,
                    my_seq,
                );
                all_safe &= storing.store(&key, file).await;
            }
            if all_safe && let Some(intake) = &intake {
                intake.journal.stored(&kept);
            }
        }));
    }
}

/// Stores the files of one signal.
struct Storing {
    kind: ColdSignalKind,
    /// For the time between two tries.
    seed: u64,
    store: Arc<dyn ObjectStore>,
    metrics: Arc<ColdTapMetrics>,
    max_retries: u32,
    full_policy: ColdFullPolicy,
    spool: Option<Arc<Mutex<ColdUploadSpool>>>,
    spool_full: Arc<AtomicBool>,
    shutdown_rx: watch::Receiver<bool>,
    proof: ArchiveProof,
}

impl Storing {
    /// Store a file. Returns whether it is stored now, or in the spool.
    async fn store(&mut self, key: &str, file: EncodedFile) -> bool {
        let path = ObjPath::from(key);
        // First try bounded retries against object storage.
        if put_with_retries(
            &self.store,
            &path,
            file.parquet.clone(),
            self.max_retries,
            &mut self.seed,
            &self.metrics,
            &self.proof,
        )
        .await
        {
            self.count(&file);
            return true;
        }

        // Upload failed after max_retries:
        // 1) If local spool_dir is configured, persist the Parquet file to disk for automatic
        //    replay on recovery or restart (allowing slight overflow on shutdown in block mode).
        let blocks = self.full_policy == ColdFullPolicy::Block;
        let allow_overflow = blocks && *self.shutdown_rx.borrow();
        if let Some(is_full) = self.spool(key, &file, allow_overflow) {
            if blocks && is_full {
                self.spool_full.store(true, Ordering::Release);
            }
            COLD_FLUSH_FAIL_LOG.emit(
                LogLevel::Warn,
                "cold_flush_spooled",
                &[
                    ("signal", self.kind.as_str()),
                    ("key", path.as_ref()),
                    ("reason", "object_store_put_spooled_to_disk"),
                ],
            );
            return true;
        }

        // 2) In on_backpressure="block" mode without available disk spool, hold this in-flight upload
        //    permit and keep retrying with capped backoff while live so ingress pushes back
        //    (429/503/TCP) instead of silently dropping Parquet files.
        if blocks && self.wait_for_room(key, &path, &file).await {
            return true;
        }

        // 3) Unrecoverable upload failure (drop mode, or shutdown while remote store is still down):
        //    NEVER fail silently — count both failed_flushes and exact dropped_events + log error.
        self.metrics.failed_flushes.fetch_add(1, Ordering::Relaxed);
        record_cold_drop(
            &self.metrics,
            self.kind,
            file.rows as u64,
            false,
            "object_store_put_failed",
        );
        COLD_FLUSH_FAIL_LOG.emit(
            LogLevel::Error,
            "cold_flush_failed",
            &[
                ("signal", self.kind.as_str()),
                ("key", path.as_ref()),
                ("reason", "object_store_put"),
            ],
        );
        false
    }

    /// Try to store a file until that works or Hallow stops.
    async fn wait_for_room(&mut self, key: &str, path: &ObjPath, file: &EncodedFile) -> bool {
        let mut attempt = self.max_retries;
        while !*self.shutdown_rx.borrow() {
            let delay = backoff_delay(attempt, &mut self.seed);
            attempt = attempt.saturating_add(1);
            tokio::select! {
                () = tokio::time::sleep(delay) => {}
                _ = self.shutdown_rx.changed() => {
                    if *self.shutdown_rx.borrow() {
                        break;
                    }
                }
            }
            self.metrics.retries.fetch_add(1, Ordering::Relaxed);
            let payload = PutPayload::from_bytes(file.parquet.clone());
            if self.store.put(path, payload).await.is_ok() {
                self.proof.renew();
                self.count(file);
                return true;
            }
            // If a spool_dir exists and drained while we waited, try saving there too.
            if let Some(is_full) = self.spool(key, file, false) {
                self.spool_full.store(is_full, Ordering::Release);
                return true;
            }
        }
        // On shutdown with spool_dir, make one final overflow write so data survives restart.
        self.spool(key, file, true).is_some()
    }

    /// Write a file to the spool, if there is one with room. Returns whether it is full then.
    fn spool(&self, key: &str, file: &EncodedFile, allow_overflow: bool) -> Option<bool> {
        let mut spool = self.spool.as_ref()?.lock().ok()?;
        let saved = spool.save(
            key,
            self.kind,
            file.rows,
            file.raw_bytes,
            &file.parquet,
            allow_overflow,
        );
        let bytes = saved.ok()?;
        self.metrics.spooled_files.fetch_add(1, Ordering::Relaxed);
        self.metrics.spooled_bytes.store(bytes, Ordering::Relaxed);
        Some(spool.is_full())
    }

    fn count(&self, file: &EncodedFile) {
        let bytes = file.parquet.len() as u64;
        record_flush_success(&self.metrics, self.kind, file.rows, file.raw_bytes, bytes);
    }
}

fn record_flush_success(
    metrics: &ColdTapMetrics,
    kind: ColdSignalKind,
    row_count: usize,
    raw_wire_bytes: u64,
    parquet_bytes: u64,
) {
    match kind {
        ColdSignalKind::Traces => {
            metrics
                .spans_written
                .fetch_add(row_count as u64, Ordering::Relaxed);
            metrics.files_written.fetch_add(1, Ordering::Relaxed);
        }
        ColdSignalKind::Logs => {
            metrics
                .logs_written
                .fetch_add(row_count as u64, Ordering::Relaxed);
            metrics.log_files_written.fetch_add(1, Ordering::Relaxed);
        }
        ColdSignalKind::Metrics => {
            metrics
                .metrics_written
                .fetch_add(row_count as u64, Ordering::Relaxed);
            metrics.metric_files_written.fetch_add(1, Ordering::Relaxed);
        }
    }
    metrics
        .raw_bytes
        .fetch_add(raw_wire_bytes, Ordering::Relaxed);
    metrics
        .parquet_bytes
        .fetch_add(parquet_bytes, Ordering::Relaxed);
}

async fn put_with_retries(
    store: &Arc<dyn ObjectStore>,
    path: &ObjPath,
    payload: Bytes,
    max_retries: u32,
    rng_state: &mut u64,
    metrics: &ColdTapMetrics,
    proof: &ArchiveProof,
) -> bool {
    for attempt in 0..=max_retries {
        if store
            .put(path, PutPayload::from_bytes(payload.clone()))
            .await
            .is_ok()
        {
            proof.renew();
            return true;
        }
        proof.end();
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
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::config::{ByteSize, HumanDuration};
    use crate::wire::STATUS_ERROR;
    use arrow_array::Float64Array;
    use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
    use opentelemetry_proto::tonic::common::v1::{AnyValue, KeyValue, any_value};
    use opentelemetry_proto::tonic::metrics::v1::{
        ExponentialHistogram, ExponentialHistogramDataPoint, Gauge, Histogram, HistogramDataPoint,
        Metric, NumberDataPoint, ResourceMetrics, ScopeMetrics, Sum, Summary, SummaryDataPoint,
        metric, number_data_point,
    };
    use opentelemetry_proto::tonic::resource::v1::Resource;
    use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
    use prost::Message as _;
    use std::sync::atomic::AtomicUsize;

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
    fn a_trace_id_made_to_look_like_a_word_does_not_hide_it_from_a_regex() {
        let word = b"kestrel_breaker";
        // The trace id whose key is the key of the word.
        let forged = word.iter().fold(0xcbf2_9ce4_8422_2325, |h: u64, &b| {
            (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
        });
        let id = (u128::from(forged)).to_le_bytes();
        let mut key = None;
        crate::word_index::for_each_word(word, |k| key = Some(k));
        assert_eq!(trace_id_key(&id), key);

        let ids: arrow_array::ArrayRef = Arc::new(BinaryArray::from_vec(vec![&id[..]]));
        let bodies: arrow_array::ArrayRef =
            Arc::new(StringArray::from(vec!["the kestrel_breaker tripped"]));
        let batch = RecordBatch::try_from_iter([("trace_id", ids), ("body", bodies)]).unwrap();
        let filter = build_search_index(&batch).1.unwrap();
        assert!(filter.might_contain_literal("kestrel_breaker"));
        assert!(!filter.might_contain_literal("somewhere_else"));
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
    fn a_file_has_the_events_of_one_hour() {
        const HOUR: u64 = HOUR_NS.unsigned_abs();
        let now_ns = 100 * HOUR + 5;
        // The time of each log and when it was seen, and the hours with how many are in them.
        let cut = |times: &[(u64, u64)]| {
            let mut columns = LogArrowBatcher::new(100, 1024 * 1024, Duration::ZERO);
            for &(time_unix_nano, observed_time_unix_nano) in times {
                let log = LogRecordView {
                    time_unix_nano,
                    observed_time_unix_nano,
                    ..LogRecordView::default()
                };
                columns.push_log(&log, Instant::now());
            }
            let all = columns.finish_batch(now_ns).unwrap().unwrap();
            let parts = all.by_hour(&["time_unix_nano", "observed_time_unix_nano"], now_ns);
            let parts = parts.unwrap().into_iter();
            parts
                .map(|part| {
                    assert_eq!(part.batch.num_rows(), part.row_count);
                    (part.partition_unix_ns / HOUR, part.row_count)
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(cut(&[(7 * HOUR, 0), (8 * HOUR - 1, 9 * HOUR)]), [(7, 2)]);
        let mixed = [
            (8 * HOUR - 1, 0),
            (8 * HOUR, 0),
            (0, 8 * HOUR + 7),
            (0, 0),
            (0, 8 * HOUR),
            (3, 0),
            (4, 0),
        ];
        assert_eq!(cut(&mixed), [(8, 3), (0, 2), (7, 1), (100, 1)]);
        // Times that are all over the place do not make a file each.
        let many: Vec<_> = (0..90).map(|hour| (hour * HOUR + 1, 0)).collect();
        let parts = cut(&many);
        assert_eq!((parts.len(), parts[0]), (MAX_HOURS, (0, 90 - 23)));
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

    static COLD_TMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn fresh_cold_temp_dir(tag: &str) -> PathBuf {
        let id = COLD_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("hallow-cold-{tag}-{}-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn kv_str(k: &str, v: &str) -> KeyValue {
        KeyValue {
            key: k.to_owned(),
            value: Some(AnyValue {
                value: Some(any_value::Value::StringValue(v.to_owned())),
            }),
            ..Default::default()
        }
    }

    fn kv_bool(k: &str, v: bool) -> KeyValue {
        KeyValue {
            key: k.to_owned(),
            value: Some(AnyValue {
                value: Some(any_value::Value::BoolValue(v)),
            }),
            ..Default::default()
        }
    }

    fn kv_int(k: &str, v: i64) -> KeyValue {
        KeyValue {
            key: k.to_owned(),
            value: Some(AnyValue {
                value: Some(any_value::Value::IntValue(v)),
            }),
            ..Default::default()
        }
    }

    fn kv_double(k: &str, v: f64) -> KeyValue {
        KeyValue {
            key: k.to_owned(),
            value: Some(AnyValue {
                value: Some(any_value::Value::DoubleValue(v)),
            }),
            ..Default::default()
        }
    }

    fn kv_bytes(k: &str, v: Vec<u8>) -> KeyValue {
        KeyValue {
            key: k.to_owned(),
            value: Some(AnyValue {
                value: Some(any_value::Value::BytesValue(v)),
            }),
            ..Default::default()
        }
    }

    #[allow(clippy::too_many_lines)]
    fn build_full_metrics_request(service: &str, base_ts_ns: u64) -> Vec<u8> {
        let req = ExportMetricsServiceRequest {
            resource_metrics: vec![ResourceMetrics {
                resource: Some(Resource {
                    attributes: vec![kv_str("service.name", service)],
                    dropped_attributes_count: 0,
                    entity_refs: vec![],
                }),
                scope_metrics: vec![ScopeMetrics {
                    scope: None,
                    metrics: vec![
                        // 1. Gauge with as_double + rich attribute types & JSON escaping
                        Metric {
                            name: "cpu_utilization".to_owned(),
                            description: "CPU usage".to_owned(),
                            unit: "%".to_owned(),
                            metadata: vec![],
                            data: Some(metric::Data::Gauge(Gauge {
                                data_points: vec![
                                    NumberDataPoint {
                                        attributes: vec![
                                            kv_str("env", "prod\"1\\a\n\t"),
                                            kv_bool("active", true),
                                            kv_bool("canary", false),
                                            kv_int("delta", -42),
                                            kv_double("ratio", 3.5),
                                            kv_double("nan_val", f64::NAN),
                                            kv_bytes("bin", vec![0xDE, 0xAD]),
                                            KeyValue {
                                                key: "missing_val".to_owned(),
                                                value: None,
                                                ..Default::default()
                                            },
                                            KeyValue {
                                                key: String::new(),
                                                value: Some(AnyValue { value: None }),
                                                ..Default::default()
                                            },
                                        ],
                                        start_time_unix_nano: base_ts_ns - 1_000,
                                        time_unix_nano: base_ts_ns + 100,
                                        exemplars: vec![],
                                        flags: 0,
                                        value: Some(number_data_point::Value::AsDouble(72.5)),
                                    },
                                    // Gauge with as_int and empty attributes
                                    NumberDataPoint {
                                        attributes: vec![],
                                        start_time_unix_nano: base_ts_ns + 150,
                                        time_unix_nano: 0, // falls back to start_time_unix_nano
                                        exemplars: vec![],
                                        flags: 0,
                                        value: Some(number_data_point::Value::AsInt(-128)),
                                    },
                                ],
                            })),
                        },
                        // 2. Sum with as_int and as_double
                        Metric {
                            name: "http_requests_total".to_owned(),
                            description: String::new(),
                            unit: "1".to_owned(),
                            metadata: vec![],
                            data: Some(metric::Data::Sum(Sum {
                                data_points: vec![
                                    NumberDataPoint {
                                        attributes: vec![
                                            kv_str("env", "prod"),
                                            kv_str("method", "POST"),
                                        ],
                                        start_time_unix_nano: base_ts_ns,
                                        time_unix_nano: base_ts_ns + 200,
                                        exemplars: vec![],
                                        flags: 0,
                                        value: Some(number_data_point::Value::AsInt(42)),
                                    },
                                    NumberDataPoint {
                                        attributes: vec![kv_str("method", "GET")],
                                        start_time_unix_nano: base_ts_ns,
                                        time_unix_nano: base_ts_ns + 250,
                                        exemplars: vec![],
                                        flags: 0,
                                        value: Some(number_data_point::Value::AsDouble(19.25)),
                                    },
                                ],
                                aggregation_temporality: 2,
                                is_monotonic: true,
                            })),
                        },
                        // 3. Histogram (with sum AND without sum -> falls back to count)
                        Metric {
                            name: "http_duration_ms".to_owned(),
                            description: String::new(),
                            unit: "ms".to_owned(),
                            metadata: vec![],
                            data: Some(metric::Data::Histogram(Histogram {
                                data_points: vec![
                                    HistogramDataPoint {
                                        attributes: vec![kv_str("route", "/checkout")],
                                        start_time_unix_nano: base_ts_ns,
                                        time_unix_nano: base_ts_ns + 300,
                                        count: 10,
                                        sum: Some(125.5),
                                        bucket_counts: vec![2, 5, 3],
                                        explicit_bounds: vec![10.0, 50.0],
                                        exemplars: vec![],
                                        flags: 0,
                                        min: Some(1.0),
                                        max: Some(80.0),
                                    },
                                    HistogramDataPoint {
                                        attributes: vec![kv_str("route", "/health")],
                                        start_time_unix_nano: base_ts_ns,
                                        time_unix_nano: base_ts_ns + 350,
                                        count: 7,
                                        sum: None,
                                        bucket_counts: vec![7],
                                        explicit_bounds: vec![],
                                        exemplars: vec![],
                                        flags: 0,
                                        min: None,
                                        max: None,
                                    },
                                ],
                                aggregation_temporality: 2,
                            })),
                        },
                        // 4. ExponentialHistogram (with sum AND without sum)
                        Metric {
                            name: "db_latency_exp".to_owned(),
                            description: String::new(),
                            unit: "ms".to_owned(),
                            metadata: vec![],
                            data: Some(metric::Data::ExponentialHistogram(ExponentialHistogram {
                                data_points: vec![
                                    ExponentialHistogramDataPoint {
                                        attributes: vec![kv_str("db", "postgres")],
                                        start_time_unix_nano: base_ts_ns,
                                        time_unix_nano: base_ts_ns + 400,
                                        count: 4,
                                        sum: Some(88.25),
                                        scale: 2,
                                        zero_count: 1,
                                        positive: None,
                                        negative: None,
                                        flags: 0,
                                        exemplars: vec![],
                                        min: None,
                                        max: None,
                                        zero_threshold: 0.0,
                                    },
                                    ExponentialHistogramDataPoint {
                                        attributes: vec![kv_str("db", "redis")],
                                        start_time_unix_nano: base_ts_ns,
                                        time_unix_nano: base_ts_ns + 450,
                                        count: 12,
                                        sum: None,
                                        scale: 1,
                                        zero_count: 0,
                                        positive: None,
                                        negative: None,
                                        flags: 0,
                                        exemplars: vec![],
                                        min: None,
                                        max: None,
                                        zero_threshold: 0.0,
                                    },
                                ],
                                aggregation_temporality: 2,
                            })),
                        },
                        // 5. Summary (with sum AND with sum=0.0 omitted in proto3 -> falls back to count)
                        Metric {
                            name: "rpc_summary".to_owned(),
                            description: String::new(),
                            unit: "s".to_owned(),
                            metadata: vec![],
                            data: Some(metric::Data::Summary(Summary {
                                data_points: vec![
                                    SummaryDataPoint {
                                        attributes: vec![kv_str("rpc", "Charge")],
                                        start_time_unix_nano: base_ts_ns,
                                        time_unix_nano: base_ts_ns + 500,
                                        count: 5,
                                        sum: 33.75,
                                        quantile_values: vec![],
                                        flags: 0,
                                    },
                                    SummaryDataPoint {
                                        attributes: vec![kv_str("rpc", "Ping")],
                                        start_time_unix_nano: base_ts_ns,
                                        time_unix_nano: base_ts_ns + 550,
                                        count: 9,
                                        sum: 0.0,
                                        quantile_values: vec![],
                                        flags: 0,
                                    },
                                ],
                            })),
                        },
                    ],
                    schema_url: String::new(),
                }],
                schema_url: String::new(),
            }],
        };
        req.encode_to_vec()
    }

    fn dict_str_at(batch: &RecordBatch, col_name: &str, row: usize) -> String {
        let dict = batch
            .column_by_name(col_name)
            .unwrap()
            .as_dictionary::<Int32Type>();
        let key = usize::try_from(dict.keys().value(row)).unwrap();
        let vals = dict
            .values()
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        vals.value(key).to_owned()
    }

    fn times<P>(points: &[P], time: impl Fn(&P) -> u64) -> Vec<u64> {
        points.iter().map(time).collect()
    }

    /// Each row had the whole metric, so that a message of 1 MB took many GB.
    #[test]
    fn a_metric_with_many_points_stays_about_as_large_as_it_is() {
        const POINTS: usize = 40_000;
        for (description, max) in [(10, 100), (100_000, 60)] {
            let mut points = Vec::new();
            for time in 1..=POINTS as u64 {
                let point = [&[3 << 3 | 1], &time.to_le_bytes()[..]].concat();
                append_len_field(1, &point, &mut points);
            }
            points.extend_from_slice(&[2 << 3, 2, 3 << 3, 1]); // a sum that only grows
            let mut metric = Vec::new();
            append_len_field(1, b"cpu", &mut metric);
            append_len_field(2, "d".repeat(description).as_bytes(), &mut metric);
            append_len_field(7, &points, &mut metric);
            let mut request = metric;
            for field in [2, 2, 1] {
                let mut outer = Vec::new();
                append_len_field(field, &request, &mut outer);
                request = outer;
            }
            let mut batcher = MetricArrowBatcher::new(POINTS, 1024, Duration::from_secs(5));
            assert_eq!(batcher.push_otlp_metrics_wire(&request), POINTS);
            let (batch, _) = batcher.finish().unwrap().unwrap();
            let raw = batch.column_by_name("raw_otlp_metric").unwrap();
            let raw = raw.as_binary::<i32>();
            let first = Metric::decode(raw.value(0)).unwrap();
            assert_eq!(
                (first.name.as_str(), first.description.len()),
                ("cpu", description)
            );
            let last = Metric::decode(raw.value(POINTS - 1)).unwrap();
            let Some(metric::Data::Sum(sum)) = last.data else {
                panic!("not a sum");
            };
            assert!(sum.is_monotonic && sum.aggregation_temporality == 2);
            assert!(raw.value_data().len() < description + POINTS * max);
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn metric_arrow_batcher_all_types_labels_and_zstd_parquet_roundtrip() {
        let base_ts: u64 = 1_736_935_200_000_000_000;
        let payload = build_full_metrics_request("payments-api", base_ts);

        let mut batcher = MetricArrowBatcher::new(10, 65_536, Duration::from_secs(5));
        assert!(batcher.is_empty());
        assert_eq!(batcher.row_count(), 0);
        assert!(!batcher.should_flush(Instant::now()));
        assert!(batcher.finish().unwrap().is_none());
        assert!(format!("{batcher:?}").contains("MetricArrowBatcher"));

        let pushed = batcher.push_otlp_metrics_wire(&payload);
        assert_eq!(pushed, 10);
        assert!(!batcher.is_empty());
        assert_eq!(batcher.row_count(), 10);
        assert!(batcher.should_flush(Instant::now()));

        let (batch, partition_ns) = batcher.finish().unwrap().unwrap();
        assert!(batcher.is_empty());
        assert_eq!(batcher.row_count(), 0);
        assert_eq!(partition_ns, base_ts + 100);
        assert_eq!(batch.num_rows(), 10);
        assert_eq!(batch.num_columns(), 7);
        assert_eq!(batch.schema(), metric_arrow_schema());

        // Encode as Zstd Parquet and read back via official Arrow Parquet reader!
        let pq_bytes = encode_parquet_zstd(&batch, 3).unwrap();
        let reader = ParquetRecordBatchReaderBuilder::try_new(pq_bytes)
            .unwrap()
            .build()
            .unwrap();
        let decoded: Vec<RecordBatch> = reader.map(|r| r.unwrap()).collect();
        assert_eq!(decoded.len(), 1);
        let rb = &decoded[0];
        assert_eq!(rb.num_rows(), 10);

        let ts_col = rb
            .column_by_name("time_unix_nano")
            .unwrap()
            .as_primitive::<arrow_array::types::TimestampNanosecondType>();
        let val_col = rb
            .column_by_name("value")
            .unwrap()
            .as_any()
            .downcast_ref::<Float64Array>()
            .unwrap();
        let labels_col = rb
            .column_by_name("labels_json")
            .unwrap()
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        let raw_col = rb
            .column_by_name("raw_otlp_metric")
            .unwrap()
            .as_any()
            .downcast_ref::<BinaryArray>()
            .unwrap();

        let expected: [(&str, &str, f64, u64); 10] = [
            ("cpu_utilization", "gauge", 72.5, base_ts + 100),
            ("cpu_utilization", "gauge", -128.0, base_ts + 150),
            ("http_requests_total", "sum", 42.0, base_ts + 200),
            ("http_requests_total", "sum", 19.25, base_ts + 250),
            ("http_duration_ms", "histogram", 125.5, base_ts + 300),
            ("http_duration_ms", "histogram", 7.0, base_ts + 350),
            ("db_latency_exp", "exp_histogram", 88.25, base_ts + 400),
            ("db_latency_exp", "exp_histogram", 12.0, base_ts + 450),
            ("rpc_summary", "summary", 33.75, base_ts + 500),
            ("rpc_summary", "summary", 9.0, base_ts + 550),
        ];

        for (i, (mname, mtype, exp_val, exp_ts)) in expected.iter().enumerate() {
            assert_eq!(dict_str_at(rb, "service_name", i), "payments-api");
            assert_eq!(dict_str_at(rb, "metric_name", i), *mname);
            assert_eq!(dict_str_at(rb, "metric_type", i), *mtype);
            assert!((val_col.value(i) - exp_val).abs() < 1e-9, "row {i}");
            assert_eq!(u64::try_from(ts_col.value(i)).unwrap(), *exp_ts);
            // Encoded OTLP Metric protobuf bytes must decode cleanly back to original Metric!
            let decoded_metric = Metric::decode(raw_col.value(i)).unwrap();
            assert_eq!(decoded_metric.name, *mname);
            // (with the point of this row only)
            let points: Vec<u64> = match decoded_metric.data.unwrap() {
                metric::Data::Gauge(data) => times(&data.data_points, |p| p.time_unix_nano),
                metric::Data::Sum(data) => {
                    assert_eq!(data.aggregation_temporality, 2);
                    times(&data.data_points, |p| p.time_unix_nano)
                }
                metric::Data::Histogram(data) => times(&data.data_points, |p| p.time_unix_nano),
                metric::Data::ExponentialHistogram(data) => {
                    times(&data.data_points, |p| p.time_unix_nano)
                }
                metric::Data::Summary(data) => times(&data.data_points, |p| p.time_unix_nano),
            };
            // (a point may only have the time when it started)
            assert!(points == [*exp_ts] || points == [0], "{points:?}");
        }

        // Verify JSON escaping & scalar AnyValue encoding in labels_json
        let l0 = labels_col.value(0);
        assert!(l0.contains(r#""env":"prod\"1\\a\n\t""#));
        assert!(l0.contains(r#""active":true"#));
        assert!(l0.contains(r#""canary":false"#));
        assert!(l0.contains(r#""delta":-42"#));
        assert!(l0.contains(r#""ratio":3.5"#));
        assert!(l0.contains(r#""nan_val":null"#));
        assert!(l0.contains(r#""bin":"dead""#));
        assert!(l0.contains(r#""missing_val":null"#));
        assert!(crate::sources::mini_json::for_each_object_field(
            l0.as_bytes(),
            |_, _| {}
        ));
        assert_eq!(labels_col.value(1), "{}");
        assert_eq!(labels_col.value(2), r#"{"env":"prod","method":"POST"}"#);
        assert_eq!(labels_col.value(4), r#"{"route":"/checkout"}"#);
        assert_eq!(labels_col.value(6), r#"{"db":"postgres"}"#);
        assert_eq!(labels_col.value(8), r#"{"rpc":"Charge"}"#);
    }

    #[test]
    fn metric_arrow_batcher_handles_out_of_order_fields_triggers_and_malformed_wire() {
        let mut batcher = MetricArrowBatcher::new(100, 1024, Duration::from_secs(5));
        let t0 = Instant::now();

        // Build out-of-order protobuf: Gauge BEFORE name, ScopeMetrics BEFORE Resource,
        // unknown fields at every level, unknown AnyValue field -> null, and zero timestamp.
        let mut unknown_varint = Vec::new();
        encode_varint(99u64 << 3, &mut unknown_varint);
        encode_varint(1, &mut unknown_varint);

        let mut kv_unknown_any = Vec::new();
        append_len_field(1, b"u", &mut kv_unknown_any);
        append_len_field(2, &unknown_varint, &mut kv_unknown_any);
        kv_unknown_any.extend_from_slice(&unknown_varint);

        let mut dp = unknown_varint.clone();
        encode_varint((4u64 << 3) | 1, &mut dp);
        dp.extend_from_slice(&1.5f64.to_le_bytes());
        append_len_field(7, &kv_unknown_any, &mut dp);

        let mut gauge = unknown_varint.clone();
        append_len_field(1, &dp, &mut gauge);

        let mut metric = unknown_varint.clone();
        append_len_field(5, &gauge, &mut metric); // Gauge BEFORE name (field 1 omitted -> "unknown")

        let mut sm = unknown_varint.clone();
        append_len_field(2, &metric, &mut sm);

        let mut rm = unknown_varint.clone();
        append_len_field(2, &sm, &mut rm); // ScopeMetrics BEFORE Resource (and no Resource -> "unknown")

        let mut req = unknown_varint;
        append_len_field(1, &rm, &mut req);

        assert_eq!(batcher.push_otlp_metrics_wire_at(&req, t0), 1);
        assert!(!batcher.should_flush(t0));
        assert!(batcher.should_flush(t0 + Duration::from_secs(6)));

        // Malformed / truncated inputs never panic and push 0 rows
        assert_eq!(batcher.push_otlp_metrics_wire(b"\xFF\xFF"), 0);
        assert_eq!(batcher.push_otlp_metrics_wire(&[0x0A, 0x7F]), 0);
        assert_eq!(batcher.push_otlp_metrics_wire(&[0x0A, 0x02, 0xFF, 0xFF]), 0);
        assert_eq!(batcher.row_count(), 1);

        let flushed = batcher.finish_batch(999_000).unwrap().unwrap();
        assert_eq!(flushed.partition_unix_ns, 999_000); // fallback_unix_ns used when ts == 0
        assert_eq!(dict_str_at(&flushed.batch, "service_name", 0), "unknown");
        assert_eq!(dict_str_at(&flushed.batch, "metric_name", 0), "unknown");
        let labels_col = flushed
            .batch
            .column_by_name("labels_json")
            .unwrap()
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        assert_eq!(labels_col.value(0), r#"{"u":null}"#);

        // Verify byte-threshold trigger fires when payload exceeds max_bytes (1024),
        // and earlier timestamp updates min_ts_unix_ns cleanly.
        let big = build_full_metrics_request("big-svc", 1_736_935_200_000_000_000);
        assert_eq!(batcher.push_otlp_metrics_wire_at(&big, t0), 10);
        let earlier = build_full_metrics_request("big-svc", 1_736_930_000_000_000_000);
        assert_eq!(batcher.push_otlp_metrics_wire_at(&earlier, t0), 10);
        assert!(batcher.should_flush(t0));
        let (_, min_ns) = batcher.finish().unwrap().unwrap();
        assert_eq!(min_ns, 1_736_930_000_000_000_100);
    }

    fn collect_parquet_files(root: &std::path::Path, out: &mut Vec<PathBuf>) {
        if let Ok(rd) = std::fs::read_dir(root) {
            for entry in rd.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    collect_parquet_files(&p, out);
                } else if p.extension().and_then(|e| e.to_str()) == Some("parquet") {
                    out.push(p);
                }
            }
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn live_cold_tap_enqueues_and_flushes_zstd_metric_parquet_and_enforces_backpressure() {
        let dir = fresh_cold_temp_dir("metrics-live");
        let ts_day1: u64 = 1_736_935_200_000_000_000; // 2025-01-15T10:00:00Z
        let ts_day2: u64 = 1_737_036_000_000_000_000; // 2025-01-16T14:00:00Z

        let cfg = ColdTapConfig {
            enabled: true,
            destination: format!("file://{}", dir.display()),
            max_rows: 10,
            flush_interval: HumanDuration::from_duration(Duration::from_millis(60)),
            node_id: "metrics-node".to_owned(),
            ..Default::default()
        };
        let (handle, worker) = spawn_cold_tap(cfg).unwrap();
        let metrics = Arc::clone(handle.metrics());

        // Batch 1 (10 datapoints -> immediate max_rows flush)
        let p1 = Bytes::from(build_full_metrics_request("svc-a", ts_day1));
        assert!(handle.try_enqueue_metrics(p1));

        // Batch 2 (1 datapoint -> flushed via timer tick or shutdown drain)
        let single_req = ExportMetricsServiceRequest {
            resource_metrics: vec![ResourceMetrics {
                resource: Some(Resource {
                    attributes: vec![kv_str("service.name", "svc-b")],
                    dropped_attributes_count: 0,
                    entity_refs: vec![],
                }),
                scope_metrics: vec![ScopeMetrics {
                    scope: None,
                    metrics: vec![Metric {
                        name: "queue_depth".to_owned(),
                        description: String::new(),
                        unit: "1".to_owned(),
                        metadata: vec![],
                        data: Some(metric::Data::Gauge(Gauge {
                            data_points: vec![NumberDataPoint {
                                attributes: vec![kv_str("tier", "hot")],
                                start_time_unix_nano: ts_day2,
                                time_unix_nano: ts_day2 + 50,
                                exemplars: vec![],
                                flags: 0,
                                value: Some(number_data_point::Value::AsDouble(17.0)),
                            }],
                        })),
                    }],
                    schema_url: String::new(),
                }],
                schema_url: String::new(),
            }],
        };
        assert!(handle.try_enqueue_metrics(Bytes::from(single_req.encode_to_vec())));

        // Let timer tick fire once to cover tick-based metric flushing, then enqueue one more
        // for shutdown-drain coverage.
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(handle.try_enqueue_metrics(Bytes::from(single_req.encode_to_vec())));

        drop(handle);
        worker.await.unwrap();

        assert_eq!(metrics.metrics_written.load(Ordering::Relaxed), 12);
        assert!(metrics.metric_files_written.load(Ordering::Relaxed) >= 2);
        assert!(metrics.raw_bytes.load(Ordering::Relaxed) > 0);
        assert!(metrics.parquet_bytes.load(Ordering::Relaxed) > 0);
        assert_eq!(metrics.failed_flushes.load(Ordering::Relaxed), 0);

        let mut files = Vec::new();
        collect_parquet_files(&dir.join("metrics"), &mut files);
        assert_eq!(
            files.len() as u64,
            metrics.metric_files_written.load(Ordering::Relaxed)
        );
        assert!(files.iter().any(|p| {
            p.to_string_lossy()
                .contains("metrics/year=2025/month=01/day=15/hour=10/metrics-node.")
        }));
        assert!(files.iter().any(|p| {
            p.to_string_lossy()
                .contains("metrics/year=2025/month=01/day=16/hour=14/metrics-node.")
        }));

        let mut total_rows = 0usize;
        for f in &files {
            let raw = Bytes::from(std::fs::read(f).unwrap());
            let reader = ParquetRecordBatchReaderBuilder::try_new(raw)
                .unwrap()
                .build()
                .unwrap();
            for rb in reader {
                let batch = rb.unwrap();
                assert_eq!(batch.schema(), metric_arrow_schema());
                total_rows += batch.num_rows();
            }
        }
        assert_eq!(total_rows, 12);

        // Verify one oversized payload (> max_queue_bytes) succeeds when queue is empty (never
        // rejected forever), while subsequent payloads drop once the byte budget is held.
        let tiny_cfg = ColdTapConfig {
            enabled: true,
            destination: format!("file://{}", dir.display()),
            max_queue_bytes: ByteSize::bytes(8),
            ..Default::default()
        };
        let (tiny_handle, tiny_worker) = spawn_cold_tap(tiny_cfg).unwrap();
        let held = tiny_handle
            .try_reserve_metrics(64)
            .expect("single payload > max_queue_bytes must succeed when queue is empty");
        assert!(!tiny_handle.try_enqueue_metrics(Bytes::from_static(&[1u8; 64])));
        assert_eq!(
            tiny_handle
                .metrics()
                .dropped_batches
                .load(Ordering::Relaxed),
            1
        );
        assert!(tiny_handle.metrics().dropped_events.load(Ordering::Relaxed) >= 1);
        drop(held);
        drop(tiny_handle);
        tiny_worker.await.unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn cold_upload_spool_event_counter_and_pii_state_cover_edge_cases() {
        // 1. Signal kind parsing & full policy parsing
        assert_eq!(
            ColdSignalKind::from_str("traces"),
            Some(ColdSignalKind::Traces)
        );
        assert_eq!(ColdSignalKind::from_str("logs"), Some(ColdSignalKind::Logs));
        assert_eq!(
            ColdSignalKind::from_str("metrics"),
            Some(ColdSignalKind::Metrics)
        );
        assert_eq!(ColdSignalKind::from_str("unknown"), None);
        assert_eq!(ColdFullPolicy::from_str("drop"), ColdFullPolicy::Drop);
        assert_eq!(ColdFullPolicy::from_str("block"), ColdFullPolicy::Block);

        // 2. Wire event counter across empty, valid traces/logs/metrics, and malformed inputs
        assert_eq!(count_cold_wire_events(ColdSignalKind::Traces, b""), 0);
        assert_eq!(
            count_cold_wire_events(ColdSignalKind::Traces, b"\xff\xff"),
            1
        );
        assert_eq!(count_cold_wire_events(ColdSignalKind::Logs, b"\xff\xff"), 1);
        let metrics_wire = build_full_metrics_request("svc-m", 1_736_935_200_000_000_000);
        assert_eq!(
            count_cold_wire_events(ColdSignalKind::Metrics, &metrics_wire),
            10
        );
        assert_eq!(count_otlp_metric_datapoints(b"\x08\x01\x12\x01\xff"), 0);
        assert_eq!(count_metric_msg_points(b"\x08\x01\x2a\x02\x08\x01"), 0);

        // 3. ColdUploadSpool lifecycle: save, budget enforcement, overflow, reopen, bad/orphan meta
        let dir = fresh_cold_temp_dir("spool-unit");
        let mut sp = ColdUploadSpool::open(dir.clone(), 64 * 1024).unwrap();
        assert!(!sp.is_full());
        assert!(sp.oldest().is_none());
        let data = vec![b'P'; 40 * 1024];
        let b1 = sp
            .save(
                "traces/a.parquet",
                ColdSignalKind::Traces,
                5,
                100,
                &data,
                false,
            )
            .unwrap();
        assert_eq!(b1, 40 * 1024);
        // Second 40 KiB exceeds 64 KiB budget when allow_overflow=false, succeeds when true.
        assert!(
            sp.save("logs/b.parquet", ColdSignalKind::Logs, 3, 80, &data, false)
                .is_err()
        );
        let b2 = sp
            .save("logs/b.parquet", ColdSignalKind::Logs, 3, 80, &data, true)
            .unwrap();
        assert_eq!(b2, 80 * 1024);
        assert!(sp.is_full());

        // Plant non-meta, invalid-id, orphan meta (missing .parquet), and corrupt meta files
        fs::write(dir.join("ignore.txt"), b"x").unwrap();
        fs::write(dir.join("cold-notanid.meta"), b"k\ntraces\n1\n1\n").unwrap();
        fs::write(dir.join("cold-0000000000000099.meta"), b"k\ntraces\n1\n1\n").unwrap();
        fs::write(dir.join("cold-0000000000000088.parquet"), b"pq").unwrap();
        fs::write(
            dir.join("cold-0000000000000088.meta"),
            b"k\nbadkind\n1\n1\n",
        )
        .unwrap();

        let mut reopened = ColdUploadSpool::open(dir.clone(), 64 * 1024).unwrap();
        assert!(reopened.is_full());
        assert!(!dir.join("cold-0000000000000099.meta").exists());
        let (first_meta, first_pq) = reopened.oldest().unwrap();
        assert_eq!(first_meta.key, "traces/a.parquet");
        assert!(first_pq.is_file());
        let rem = reopened.remove(first_meta.id);
        assert_eq!(rem, 40 * 1024);
        assert!(!reopened.is_full());

        // 4. ColdPiiState raw vs disabled vs enabled + live watch refresh
        let fw_off = Arc::new(PiiFirewall::compile(&crate::pii::PiiConfig::default()).unwrap());
        let (pii_tx, pii_rx) = watch::channel(Arc::clone(&fw_off));
        let mut raw_state = ColdPiiState::new(true, Some(pii_rx.clone()));
        assert_eq!(
            raw_state
                .mask_wire(ColdSignalKind::Logs, b"a@b.com")
                .as_ref(),
            b"a@b.com"
        );
        let mut pii_state = ColdPiiState::new(false, Some(pii_rx));
        assert_eq!(
            pii_state
                .mask_wire(ColdSignalKind::Logs, b"alice@example.com")
                .as_ref(),
            b"alice@example.com"
        );
        let pii_cfg = crate::pii::PiiConfig {
            enabled: true,
            ..Default::default()
        };
        let fw_on = Arc::new(PiiFirewall::compile(&pii_cfg).unwrap());
        let _ = pii_tx.send(fw_on);
        let _ = pii_state.mask_wire(ColdSignalKind::Traces, &[]);
        let _ = pii_state.mask_wire(ColdSignalKind::Metrics, &metrics_wire);

        // 5. ColdTapHandle policy/reserve helpers & ColdTapReservation Debug impl
        let spool_dir = fresh_cold_temp_dir("spool-full-handle");
        let mut pre = ColdUploadSpool::open(spool_dir.clone(), 64 * 1024).unwrap();
        pre.save(
            "traces/full.parquet",
            ColdSignalKind::Traces,
            2,
            10,
            &vec![1u8; 70 * 1024],
            true,
        )
        .unwrap();
        let cfg = ColdTapConfig {
            enabled: true,
            destination: format!("file://{}", dir.display()),
            spool_dir: spool_dir.to_string_lossy().into_owned(),
            spool_max_bytes: ByteSize::bytes(64 * 1024),
            on_backpressure: "block".to_owned(),
            ..Default::default()
        };
        let (h, w) = spawn_cold_tap(cfg).unwrap();
        assert!(h.is_blocking());
        assert_eq!(h.full_policy(), ColdFullPolicy::Block);
        // Spool starts full in block mode -> enqueue returns false with spool_full reason
        assert!(!h.try_enqueue(Bytes::from_static(b"x")));
        assert!(h.try_reserve_traces(8).is_none());
        assert!(h.try_reserve_logs(8).is_none());
        drop(h);
        w.await.unwrap();

        let ok_cfg = ColdTapConfig {
            enabled: true,
            destination: format!("file://{}", dir.display()),
            on_backpressure: "drop".to_owned(),
            ..Default::default()
        };
        let (h2, w2) = spawn_cold_tap(ok_cfg).unwrap();
        assert!(!h2.is_blocking());
        assert_eq!(h2.full_policy(), ColdFullPolicy::Drop);
        let res = h2.try_reserve_logs(8).unwrap();
        assert!(format!("{res:?}").contains("ColdTapReservation"));
        drop(res);
        drop(h2);
        w2.await.unwrap();

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&spool_dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn log_body_elision_restores_exact_bytes_including_odd_and_invalid_utf8() {
        let make_log_record = |prefix: &[u8], body: &[u8], suffix: &[u8]| {
            let mut lr = Vec::new();
            lr.extend_from_slice(prefix);
            let mut any = Vec::new();
            append_len_field(1, body, &mut any);
            append_len_field(5, &any, &mut lr);
            lr.extend_from_slice(suffix);
            lr
        };
        let mut ts_field = vec![(1u8 << 3) | WIRE_I64];
        ts_field.extend_from_slice(&1_736_935_200_000_000_000u64.to_le_bytes());
        let mut attr_kv = Vec::new();
        append_len_field(1, b"env", &mut attr_kv);
        let mut attr_val = Vec::new();
        append_len_field(1, b"prod", &mut attr_val);
        append_len_field(2, &attr_val, &mut attr_kv);
        let mut attr_field = Vec::new();
        append_len_field(6, &attr_kv, &mut attr_field);

        // 1. Canonical UTF-8 body between timestamp and attributes (elided to 2 bytes, restored exact).
        let normal = make_log_record(&ts_field, b"firewall allow src=10.0.0.1", &attr_field);
        // 2. Attributes before body, timestamp after, multibyte UTF-8 (>128 bytes triggers 2-byte varint).
        let multibyte_body = format!("caf\u{00e9} \u{20ac} \u{1f600} {}", "x".repeat(200));
        let reordered = make_log_record(&attr_field, multibyte_body.as_bytes(), &ts_field);
        // 3. Invalid UTF-8 bytes inside string_value: body becomes lossy, raw_otlp_log keeps exact raw bytes.
        let invalid_utf8 = make_log_record(&ts_field, b"bad \xff\xfe\xc3\x28 utf8", &attr_field);
        // 4. Non-string AnyValue (int_value = 42): must NOT be elided.
        let mut int_lr = ts_field.clone();
        let int_any = [3u8 << 3, 42];
        append_len_field(5, &int_any, &mut int_lr);
        int_lr.extend_from_slice(&attr_field);
        // 5. Duplicate field 5: must NOT be elided.
        let mut dup_lr = make_log_record(&ts_field, b"first", &[]);
        let mut second_any = Vec::new();
        append_len_field(1, b"second", &mut second_any);
        append_len_field(5, &second_any, &mut dup_lr);
        // 6. Empty string_value body: must NOT be elided.
        let empty_lr = make_log_record(&ts_field, b"", &attr_field);

        let originals = [normal, reordered, invalid_utf8, int_lr, dup_lr, empty_lr];

        // Wrap all 6 into one ExportLogsServiceRequest and test BOTH push_otlp_logs_wire and push_log.
        let mut sl = Vec::new();
        for lr in &originals {
            append_len_field(2, lr, &mut sl);
        }
        let mut rl = Vec::new();
        append_len_field(2, &sl, &mut rl);
        let mut req = Vec::new();
        append_len_field(1, &rl, &mut req);

        for use_wire in [true, false] {
            let mut batcher = LogArrowBatcher::new(64, 1024 * 1024, Duration::ZERO);
            let now = Instant::now();
            if use_wire {
                batcher.push_otlp_logs_wire(&req, now).unwrap();
            } else {
                scan_export_logs_request(&req, |log| batcher.push_log(&log, now)).unwrap();
            }
            let batch = batcher.finish_batch(1).unwrap().unwrap().batch;
            let bodies = batch.column_by_name("body").unwrap().as_string::<i32>();
            let raws = batch
                .column_by_name("raw_otlp_log")
                .unwrap()
                .as_binary::<i32>();

            // Valid UTF-8 rows 0 and 1 were elided (much shorter than original wire record).
            assert!(raws.value(0).len() < originals[0].len() - 10);
            assert!(raws.value(1).len() < originals[1].len() - 100);
            // Invalid UTF-8 row 2 has lossy body and unelided raw_otlp_log preserving invalid bytes.
            assert!(bodies.value(2).contains('\u{FFFD}'));
            assert_eq!(raws.value(2), originals[2].as_slice());

            let mut scratch = Vec::new();
            for (i, orig) in originals.iter().enumerate() {
                let restored =
                    restore_log_body(raws.value(i), bodies.value(i).as_bytes(), &mut scratch);
                assert_eq!(restored, orig.as_slice(), "use_wire={use_wire} row {i}");
            }
        }
    }

    #[test]
    fn v2_forged_key_collision_does_not_hide_words_from_trigram_filter() {
        for word in [&b"abc"[..], &b"kestrel_breaker"[..]] {
            let mut words = WordIndexBuilder::v2();
            let mut trigrams = TrigramSet::default();
            words.next_row();
            let mut forged = None;
            crate::word_index::for_each_word_v2(word, |k| forged = Some(k));
            words.add_key(forged.unwrap());
            words.add_text_with_trigrams(word, Some(&mut trigrams));
            let mut filter = BodyTokenFilter::with_body_bytes_hint(4096);
            filter.insert_trigrams(&trigrams);
            assert!(filter.might_contain_literal(std::str::from_utf8(word).unwrap()));
        }
    }

    fn test_log_files(zstd_level: i32) -> Encoder {
        Encoder {
            pii: ColdPiiState::new(true, None),
            zstd_level,
            index: IndexScratch::new_v2(),
            log_files: LogParquetEncoder::new(),
            last_parquet_len: 0,
        }
    }

    fn make_kv_str_wire(k: &[u8], v: &[u8]) -> Vec<u8> {
        let mut any = Vec::new();
        append_len_field(1, v, &mut any);
        let mut kv = Vec::new();
        append_len_field(1, k, &mut kv);
        append_len_field(2, &any, &mut kv);
        kv
    }

    #[allow(clippy::too_many_arguments)]
    fn make_log_record_wire(
        ts_ns: u64,
        obs_ns: u64,
        sev_num: u8,
        sev_text: &[u8],
        body: &[u8],
        trace_id: &[u8],
        span_id: &[u8],
        attrs: &[(&[u8], &[u8])],
    ) -> Vec<u8> {
        let mut lr = Vec::new();
        if ts_ns != 0 {
            lr.push((1 << 3) | WIRE_I64);
            lr.extend_from_slice(&ts_ns.to_le_bytes());
        }
        if obs_ns != 0 {
            lr.push((11 << 3) | WIRE_I64);
            lr.extend_from_slice(&obs_ns.to_le_bytes());
        }
        if sev_num != 0 {
            lr.push(2 << 3);
            encode_varint(u64::from(sev_num), &mut lr);
        }
        if !sev_text.is_empty() {
            append_len_field(3, sev_text, &mut lr);
        }
        let mut any = Vec::new();
        append_len_field(1, body, &mut any);
        append_len_field(5, &any, &mut lr);
        for &(k, v) in attrs {
            append_len_field(6, &make_kv_str_wire(k, v), &mut lr);
        }
        if !trace_id.is_empty() {
            append_len_field(9, trace_id, &mut lr);
        }
        if !span_id.is_empty() {
            append_len_field(10, span_id, &mut lr);
        }
        lr
    }

    fn wrap_resource_logs_wire(
        service: &[u8],
        res_attrs: &[(&[u8], &[u8])],
        scope: &[u8],
        records: &[Vec<u8>],
    ) -> Vec<u8> {
        let mut res = Vec::new();
        if !service.is_empty() {
            append_len_field(1, &make_kv_str_wire(b"service.name", service), &mut res);
        }
        for &(k, v) in res_attrs {
            append_len_field(1, &make_kv_str_wire(k, v), &mut res);
        }
        let mut sl = Vec::new();
        if !scope.is_empty() {
            append_len_field(1, scope, &mut sl);
        }
        for lr in records {
            append_len_field(2, lr, &mut sl);
        }
        let mut rl = Vec::new();
        if !res.is_empty() {
            append_len_field(1, &res, &mut rl);
        }
        append_len_field(2, &sl, &mut rl);
        let mut req = Vec::new();
        append_len_field(1, &rl, &mut req);
        req
    }

    fn read_all_parquet_batches(pq: Bytes, batch_size: usize) -> RecordBatch {
        let reader = ParquetRecordBatchReaderBuilder::try_new(pq)
            .unwrap()
            .with_batch_size(batch_size.max(1))
            .build()
            .unwrap();
        let batches: Vec<RecordBatch> = reader.map(|r| r.unwrap()).collect();
        assert_eq!(batches.len(), 1);
        batches.into_iter().next().unwrap()
    }

    fn kv_meta_map(
        meta: &parquet::file::metadata::ParquetMetaData,
    ) -> HashMap<String, Option<String>> {
        meta.file_metadata()
            .key_value_metadata()
            .map(|kvs| {
                kvs.iter()
                    .map(|kv| (kv.key.clone(), kv.value.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }

    #[test]
    fn word_index_includes_attribute_and_escaped_json_words() {
        let ts = 1_736_935_200_000_000_000u64;
        let body = br#"{"country":"\u0044\u0045","msg":"hello\nphoenix_token"}"#;
        let lr = make_log_record_wire(
            ts,
            ts,
            9,
            b"INFO",
            body,
            b"",
            b"",
            &[(b"region", b"canary_region_west")],
        );
        let wire =
            wrap_resource_logs_wire(b"api", &[(b"k8s.cluster", b"cluster_aurora")], b"", &[lr]);

        let mut batcher = LogArrowBatcher::new(8, 65_536, Duration::ZERO);
        batcher.push_otlp_logs_wire(&wire, Instant::now()).unwrap();
        let flushed = batcher.finish_batch(ts).unwrap().unwrap();
        let old_pq = encode_parquet_zstd(&flushed.batch, 1).unwrap();

        let mut enc = test_log_files(1);
        let files = enc
            .encode(
                ColdSignalKind::Logs,
                Collected {
                    parts: vec![(Bytes::from(wire), true)],
                    rows: 1,
                    ..Collected::default()
                },
            )
            .unwrap();
        assert_eq!(files.len(), 1);
        let new_pq = files[0].parquet.clone();

        for (label, pq) in [("arrow_writer", old_pq), ("direct_encoder", new_pq)] {
            let reader = ParquetRecordBatchReaderBuilder::try_new(pq.clone()).unwrap();
            let kvs = kv_meta_map(reader.metadata());
            assert_eq!(
                kvs.get(WORD_INDEX_ATTRS_META_KEY)
                    .and_then(Option::as_deref),
                Some("1"),
                "{label}"
            );
            let layout = crate::word_index::WordIndexLayout::from_meta(
                kvs.get(crate::word_index::WORD_INDEX_META_KEY_V2)
                    .and_then(Option::as_deref)
                    .unwrap(),
                1,
                pq.len() as u64,
            )
            .unwrap();
            for present in [
                b"canary_region_west".as_slice(),
                b"cluster_aurora",
                b"de",
                b"phoenix_token",
            ] {
                let mut key = None;
                for_each_word_v2(present, |k| key = Some(k));
                let key = key.unwrap();
                let r = layout.range(key);
                let mut keep = vec![true];
                layout.keep_chunks_with(
                    key,
                    &pq[usize::try_from(r.start).unwrap()..usize::try_from(r.end).unwrap()],
                    &mut keep,
                );
                assert!(keep[0], "{label}: expected word index hit for {present:?}");
            }
            let mut absent_key = None;
            for_each_word_v2(b"definitely_missing_xyz_9981", |k| absent_key = Some(k));
            let absent_key = absent_key.unwrap();
            let r = layout.range(absent_key);
            let mut keep = vec![true];
            layout.keep_chunks_with(
                absent_key,
                &pq[usize::try_from(r.start).unwrap()..usize::try_from(r.end).unwrap()],
                &mut keep,
            );
            assert!(!keep[0], "{label}: unexpected hit for absent word");
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn direct_log_files_matches_arrow_writer_rows_stats_and_search() {
        let base_ts: u64 = 1_736_935_200_000_000_000;
        let total_rows = CHUNK_ROWS + 120; // > 1 page (2,168 rows)
        let mut records_a = Vec::new();
        let mut records_b = Vec::new();
        for i in 0..total_rows {
            let ts = base_ts + (i as u64) * 10_000;
            let obs = ts + 500;
            let is_err = i.is_multiple_of(17);
            let (sev_num, sev_text): (u8, &[u8]) = if is_err {
                (17, b"ERROR")
            } else if i.is_multiple_of(5) {
                (0, b"WARN")
            } else {
                (9, b"INFO")
            };
            let tid = if i.is_multiple_of(3) {
                let mut t = [0u8; 16];
                t[..8].copy_from_slice(&(i as u64 + 1).to_be_bytes());
                t.to_vec()
            } else {
                Vec::new()
            };
            let sid = if i.is_multiple_of(3) {
                (i as u64 + 1).to_be_bytes().to_vec()
            } else {
                Vec::new()
            };
            let body = if i == 42 {
                format!(
                    r#"{{"action":"block","user":"alice","msg":"caf\u00e9 line\nneedle_unique_42","pad":"{}"}}"#,
                    "z".repeat(80)
                )
            } else if i == CHUNK_ROWS + 15 {
                format!(
                    "firewall deny src=10.1.2.3 dst=10.9.9.9 port=443 page_two_marker {}",
                    "w".repeat(90)
                )
            } else {
                format!(
                    r#"{{"action":"{}","latency_ms":{},"host":"fw-{:02}","pad":"{}"}}"#,
                    if is_err { "deny" } else { "allow" },
                    (i % 250) + 10,
                    i % 7,
                    "a".repeat(72)
                )
            };
            let country: &[u8] = if i.is_multiple_of(11) { b"DE" } else { b"US" };
            let lr = make_log_record_wire(
                ts,
                obs,
                sev_num,
                sev_text,
                body.as_bytes(),
                &tid,
                &sid,
                &[(b"country", country), (b"rule", b"fw-edge")],
            );
            if i < CHUNK_ROWS / 2 {
                records_a.push(lr);
            } else {
                records_b.push(lr);
            }
        }
        let wire_a = wrap_resource_logs_wire(
            b"edge-fw",
            &[(b"region", b"eu-central")],
            b"\x0a\x07fw-core",
            &records_a,
        );
        let wire_b = wrap_resource_logs_wire(
            b"payments-gw",
            &[(b"region", b"us-east")],
            b"\x0a\x07gw-core",
            &records_b,
        );

        // Old path: LogArrowBatcher + ArrowWriter (`encode_parquet_zstd`).
        let mut batcher = LogArrowBatcher::new(total_rows + 16, 64 * 1024 * 1024, Duration::ZERO);
        let now = Instant::now();
        batcher.push_otlp_logs_wire(&wire_a, now).unwrap();
        batcher.push_otlp_logs_wire(&wire_b, now).unwrap();
        let flushed = batcher.finish_batch(base_ts).unwrap().unwrap();
        let old_pq = encode_parquet_zstd(&flushed.batch, 3).unwrap();

        // New path: direct `Encoder::encode` (`LogParquetEncoder`).
        let mut enc = test_log_files(3);
        let files = enc
            .encode(
                ColdSignalKind::Logs,
                Collected {
                    parts: vec![(Bytes::from(wire_a), true), (Bytes::from(wire_b), true)],
                    rows: total_rows,
                    ..Collected::default()
                },
            )
            .unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].rows, total_rows);
        assert_eq!(files[0].partition_unix_ns, base_ts);
        let new_pq = files[0].parquet.clone();

        // 1. Compare decoded Arrow schema and every row & column value.
        let old_rb = read_all_parquet_batches(old_pq.clone(), total_rows + 16);
        let new_rb = read_all_parquet_batches(new_pq.clone(), total_rows + 16);
        assert_eq!(new_rb.schema(), old_rb.schema());
        assert_eq!(new_rb.num_rows(), total_rows);
        assert_eq!(new_rb, old_rb);

        // 2. Compare Parquet metadata, statistics, page index, and KV flags.
        let old_meta = parquet::file::metadata::ParquetMetaDataReader::new()
            .with_page_index_policy(parquet::file::metadata::PageIndexPolicy::Required)
            .parse_and_finish(&old_pq)
            .unwrap();
        let new_meta = parquet::file::metadata::ParquetMetaDataReader::new()
            .with_page_index_policy(parquet::file::metadata::PageIndexPolicy::Required)
            .parse_and_finish(&new_pq)
            .unwrap();
        assert_eq!(new_meta.num_row_groups(), 1);
        assert_eq!(old_meta.num_row_groups(), 1);
        let old_group = old_meta.row_group(0);
        let new_group = new_meta.row_group(0);
        assert_eq!(new_group.num_rows(), old_group.num_rows());
        assert_eq!(new_group.num_columns(), old_group.num_columns());
        for col_idx in 0..old_group.num_columns() {
            let oc = old_group.column(col_idx);
            let nc = new_group.column(col_idx);
            assert_eq!(nc.num_values(), oc.num_values(), "col {col_idx}");
            assert_eq!(nc.compression(), oc.compression(), "col {col_idx}");
            assert_eq!(nc.statistics(), oc.statistics(), "col {col_idx}");
            assert_eq!(
                nc.unencoded_byte_array_data_bytes(),
                oc.unencoded_byte_array_data_bytes(),
                "col {col_idx}"
            );
        }

        let old_pages = old_meta.page_index().unwrap();
        let new_pages = new_meta.page_index().unwrap();
        for col_idx in [7usize, 8usize] {
            assert_eq!(
                new_pages.column_index(0, col_idx),
                old_pages.column_index(0, col_idx),
                "column_index col {col_idx}"
            );
            let old_off = old_pages.offset_index(0, col_idx).unwrap();
            let new_off = new_pages.offset_index(0, col_idx).unwrap();
            let old_rows: Vec<i64> = old_off
                .page_locations
                .iter()
                .map(|p| p.first_row_index)
                .collect();
            let new_rows: Vec<i64> = new_off
                .page_locations
                .iter()
                .map(|p| p.first_row_index)
                .collect();
            assert_eq!(
                new_rows, old_rows,
                "offset_index first_row_index col {col_idx}"
            );
            assert_eq!(
                new_off.unencoded_byte_array_data_bytes, old_off.unencoded_byte_array_data_bytes,
                "offset_index unencoded_bytes col {col_idx}"
            );
        }

        let old_kvs = kv_meta_map(&old_meta);
        let new_kvs = kv_meta_map(&new_meta);
        for key in [
            LOG_BODY_ELIDED_META_KEY,
            WORD_INDEX_ATTRS_META_KEY,
            BODY_TOKEN_FILTER_META_KEY,
        ] {
            assert_eq!(new_kvs.get(key), old_kvs.get(key), "kv {key}");
        }
        assert!(new_kvs.contains_key(crate::word_index::WORD_INDEX_META_KEY_V2));

        // 3. Compare live search results on both files across exact word, regex, dynamic field,
        //    stats/group-by, and sort queries.
        let dir_old = fresh_cold_temp_dir("diff-search-old");
        let dir_new = fresh_cold_temp_dir("diff-search-new");
        let rel = format_signal_partition_key("", "logs", "cmp", base_ts, 1, 1);
        for (root, bytes) in [(&dir_old, &old_pq), (&dir_new, &new_pq)] {
            let path = root.join(&rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, bytes).unwrap();
        }
        let src_old = format!("file://{}", dir_old.display());
        let src_new = format!("file://{}", dir_new.display());
        let queries = [
            ("", "needle_unique_42", ""),
            ("", "page_two_marker", ""),
            ("country=DE action=block", "", ""),
            ("service=payments-gw severity>=ERROR", "", ""),
            (
                "region=eu-central | stats count(), avg(latency_ms) by country | sort -count",
                "",
                "",
            ),
            (
                "country=DE | fields time, service, host, latency_ms | sort -latency_ms | limit 10",
                "",
                "",
            ),
            ("", "", "page_two_marker"),
        ];
        for (q, word, regex) in queries {
            let r_old = crate::search::execute_search(&crate::search::SearchRequest {
                source: src_old.clone(),
                query: q.to_owned(),
                word: word.to_owned(),
                body_regex: regex.to_owned(),
                ..Default::default()
            })
            .await
            .unwrap();
            let r_new = crate::search::execute_search(&crate::search::SearchRequest {
                source: src_new.clone(),
                query: q.to_owned(),
                word: word.to_owned(),
                body_regex: regex.to_owned(),
                ..Default::default()
            })
            .await
            .unwrap();
            assert_eq!(r_new.rows_matched, r_old.rows_matched, "q={q} word={word}");
            assert_eq!(r_new.hits, r_old.hits, "q={q} word={word}");
            assert_eq!(r_new.stats_rows, r_old.stats_rows, "q={q} word={word}");
        }

        let _ = fs::remove_dir_all(&dir_old);
        let _ = fs::remove_dir_all(&dir_new);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn direct_log_files_handles_edge_cases() {
        let base_ts: u64 = 1_736_935_200_000_000_000;
        let mut enc = test_log_files(1);

        // 1. Empty batch returns empty Vec.
        let empty = enc
            .encode(ColdSignalKind::Logs, Collected::default())
            .unwrap();
        assert!(empty.is_empty());

        // 2. Invalid UTF-8 & empty logs: lossy body, unelided raw_otlp_log, lossless restore.
        let bad_lr = make_log_record_wire(
            base_ts,
            base_ts,
            9,
            b"INFO",
            b"bad \xff\xfe\xc3\x28 bytes",
            b"",
            b"",
            &[],
        );
        let empty_lr = make_log_record_wire(base_ts + 1, 0, 0, b"", b"", b"", b"", &[]);
        let wire_utf8 =
            wrap_resource_logs_wire(b"utf8-svc", &[], b"", &[bad_lr.clone(), empty_lr.clone()]);
        let files = enc
            .encode(
                ColdSignalKind::Logs,
                Collected {
                    parts: vec![(Bytes::from(wire_utf8), true)],
                    rows: 2,
                    ..Collected::default()
                },
            )
            .unwrap();
        assert_eq!(files.len(), 1);
        let rb = read_all_parquet_batches(files[0].parquet.clone(), 8);
        assert_eq!(rb.num_rows(), 2);
        let bodies = rb.column_by_name("body").unwrap().as_string::<i32>();
        let raws = rb
            .column_by_name("raw_otlp_log")
            .unwrap()
            .as_binary::<i32>();
        assert!(bodies.value(0).contains('\u{FFFD}'));
        assert_eq!(raws.value(0), bad_lr.as_slice());
        assert_eq!(bodies.value(1), "");
        let mut scratch = Vec::new();
        assert_eq!(
            restore_log_body(raws.value(0), bodies.value(0).as_bytes(), &mut scratch),
            bad_lr.as_slice()
        );
        assert_eq!(
            restore_log_body(raws.value(1), bodies.value(1).as_bytes(), &mut scratch),
            empty_lr.as_slice()
        );

        // 3. Logs of 1 MiB each (5 logs > 4 MiB page limit) split cleanly across multiple pages
        //    and buffers remain bounded after reset.
        let big_body = "M".repeat(1024 * 1024);
        let big_records: Vec<Vec<u8>> = (0..5u64)
            .map(|i| {
                make_log_record_wire(
                    base_ts + i * 1_000,
                    base_ts + i * 1_000,
                    9,
                    b"INFO",
                    big_body.as_bytes(),
                    b"",
                    b"",
                    &[],
                )
            })
            .collect();
        let big_wire = wrap_resource_logs_wire(b"big-svc", &[], b"", &big_records);
        let big_files = enc
            .encode(
                ColdSignalKind::Logs,
                Collected {
                    parts: vec![(Bytes::from(big_wire), true)],
                    rows: 5,
                    ..Collected::default()
                },
            )
            .unwrap();
        assert_eq!(big_files.len(), 1);
        let big_meta = parquet::file::metadata::ParquetMetaDataReader::new()
            .with_page_index_policy(parquet::file::metadata::PageIndexPolicy::Required)
            .parse_and_finish(&big_files[0].parquet)
            .unwrap();
        let body_off = big_meta.page_index().unwrap().offset_index(0, 7).unwrap();
        assert!(body_off.page_locations.len() >= 2);
        let big_rb = read_all_parquet_batches(big_files[0].parquet.clone(), 16);
        assert_eq!(big_rb.num_rows(), 5);
        for r in 0..5 {
            assert_eq!(
                big_rb
                    .column_by_name("body")
                    .unwrap()
                    .as_string::<i32>()
                    .value(r)
                    .len(),
                1024 * 1024
            );
        }
        assert!(enc.log_files.body_col.page_buf.capacity() <= MAX_KEPT_PAGE_BUF);

        // 4. One log per file across multiple sequential files reusing the same encoder.
        for i in 0..4u64 {
            let lr = make_log_record_wire(
                base_ts + i * 1_000_000,
                base_ts + i * 1_000_000,
                9,
                b"INFO",
                format!("single-log-{i}").as_bytes(),
                b"",
                b"",
                &[],
            );
            let wire = wrap_resource_logs_wire(b"one-svc", &[], b"", &[lr]);
            let one_files = enc
                .encode(
                    ColdSignalKind::Logs,
                    Collected {
                        parts: vec![(Bytes::from(wire), true)],
                        rows: 1,
                        ..Collected::default()
                    },
                )
                .unwrap();
            assert_eq!(one_files.len(), 1);
            let rb = read_all_parquet_batches(one_files[0].parquet.clone(), 4);
            assert_eq!(rb.num_rows(), 1);
            assert_eq!(
                rb.column_by_name("body")
                    .unwrap()
                    .as_string::<i32>()
                    .value(0),
                format!("single-log-{i}")
            );
        }

        // 5. Many services (> 64 switches `service_name` from UNCOMPRESSED to ZSTD).
        let mut many_parts = Vec::new();
        for i in 0..70usize {
            let svc = format!("svc-{i:03}");
            let lr = make_log_record_wire(
                base_ts + i as u64,
                base_ts + i as u64,
                9,
                b"INFO",
                format!("hello from {svc}").as_bytes(),
                b"",
                b"",
                &[],
            );
            many_parts.push((
                Bytes::from(wrap_resource_logs_wire(svc.as_bytes(), &[], b"", &[lr])),
                true,
            ));
        }
        let many_files = enc
            .encode(
                ColdSignalKind::Logs,
                Collected {
                    parts: many_parts,
                    rows: 70,
                    ..Collected::default()
                },
            )
            .unwrap();
        assert_eq!(many_files.len(), 1);
        let many_meta = parquet::file::metadata::ParquetMetaDataReader::new()
            .parse_and_finish(&many_files[0].parquet)
            .unwrap();
        assert!(matches!(
            many_meta.row_group(0).column(4).compression(),
            Compression::ZSTD(_)
        ));
        let many_rb = read_all_parquet_batches(many_files[0].parquet.clone(), 100);
        assert_eq!(many_rb.num_rows(), 70);
        assert_eq!(dict_str_at(&many_rb, "service_name", 69), "svc-069");

        // 6. Records with unknown protobuf fields (varint, i64, len, i32) at every nesting level.
        let mut unk = Vec::new();
        encode_varint((99u64 << 3) | u64::from(WIRE_VARINT), &mut unk);
        encode_varint(12345, &mut unk);
        encode_varint((98u64 << 3) | u64::from(WIRE_I64), &mut unk);
        unk.extend_from_slice(&0xDEAD_BEEF_u64.to_le_bytes());
        append_len_field(97, b"unknown-bytes", &mut unk);
        encode_varint((96u64 << 3) | 5, &mut unk);
        unk.extend_from_slice(&42u32.to_le_bytes());

        let mut lr_unk = unk.clone();
        lr_unk.extend_from_slice(&make_log_record_wire(
            base_ts,
            base_ts,
            13,
            b"WARN",
            b"kept-with-unknown-fields",
            b"",
            b"",
            &[(b"k", b"v")],
        ));
        let mut sl_unk = unk.clone();
        append_len_field(2, &lr_unk, &mut sl_unk);
        let mut rl_unk = unk.clone();
        let mut res_unk = unk.clone();
        append_len_field(
            1,
            &make_kv_str_wire(b"service.name", b"unk-svc"),
            &mut res_unk,
        );
        append_len_field(1, &res_unk, &mut rl_unk);
        append_len_field(2, &sl_unk, &mut rl_unk);
        let mut unknown_request = unk;
        append_len_field(1, &rl_unk, &mut unknown_request);
        let unk_files = enc
            .encode(
                ColdSignalKind::Logs,
                Collected {
                    parts: vec![(Bytes::from(unknown_request), true)],
                    rows: 1,
                    ..Collected::default()
                },
            )
            .unwrap();
        assert_eq!(unk_files.len(), 1);
        let unk_rb = read_all_parquet_batches(unk_files[0].parquet.clone(), 4);
        assert_eq!(unk_rb.num_rows(), 1);
        assert_eq!(dict_str_at(&unk_rb, "service_name", 0), "unk-svc");
        assert_eq!(
            unk_rb
                .column_by_name("body")
                .unwrap()
                .as_string::<i32>()
                .value(0),
            "kept-with-unknown-fields"
        );

        // 7. Broken/truncated protobuf message in the middle: valid rows before and after survive.
        let good1 =
            make_log_record_wire(base_ts, base_ts, 9, b"INFO", b"before-break", b"", b"", &[]);
        let broken_lr = vec![(5u8 << 3) | WIRE_LEN, 100, b'x', b'y']; // declared len 100, only 2 bytes
        let good2 = make_log_record_wire(
            base_ts + 2,
            base_ts + 2,
            9,
            b"INFO",
            b"after-break",
            b"",
            b"",
            &[],
        );
        let broken_wire = wrap_resource_logs_wire(b"mix-svc", &[], b"", &[good1, broken_lr]);
        let after_wire = wrap_resource_logs_wire(b"mix-svc", &[], b"", &[good2]);
        let broken_files = enc
            .encode(
                ColdSignalKind::Logs,
                Collected {
                    parts: vec![
                        (Bytes::from(broken_wire), true),
                        (Bytes::from_static(b"\xff\xff\xff"), true),
                        (Bytes::from(after_wire), true),
                    ],
                    rows: 3,
                    ..Collected::default()
                },
            )
            .unwrap();
        assert_eq!(broken_files.len(), 1);
        let broken_rb = read_all_parquet_batches(broken_files[0].parquet.clone(), 8);
        assert_eq!(broken_rb.num_rows(), 2);
        let bcol = broken_rb.column_by_name("body").unwrap().as_string::<i32>();
        assert_eq!(bcol.value(0), "before-break");
        assert_eq!(bcol.value(1), "after-break");

        // 8. Multi-hour batch falls back seamlessly to per-hour Parquet files with zero dropped rows.
        let hour_ns = HOUR_NS.unsigned_abs();
        let h1 = make_log_record_wire(base_ts, base_ts, 9, b"INFO", b"hour-one", b"", b"", &[]);
        let h2 = make_log_record_wire(
            base_ts + hour_ns,
            base_ts + hour_ns,
            9,
            b"INFO",
            b"hour-two",
            b"",
            b"",
            &[],
        );
        let multi_wire = wrap_resource_logs_wire(b"mh-svc", &[], b"", &[h1, h2]);
        let mh_files = enc
            .encode(
                ColdSignalKind::Logs,
                Collected {
                    parts: vec![(Bytes::from(multi_wire), true)],
                    rows: 2,
                    ..Collected::default()
                },
            )
            .unwrap();
        assert_eq!(mh_files.len(), 2);
        let total_mh_rows: usize = mh_files.iter().map(|f| f.rows).sum();
        assert_eq!(total_mh_rows, 2);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn direct_log_column_index_boundary_order_matches_truncated_bounds() {
        let base_ts: u64 = 1_736_935_200_000_000_000;
        let total_rows = CHUNK_ROWS + 2;

        // Untruncated min/max are strictly ascending or descending across the 2 pages,
        // but 64-byte UTF-8 truncation inverts the page bounds -> must be UNORDERED.
        let asc_first_min = format!("{}0", "a".repeat(60));
        let asc_first_max = format!("{}\x7f\x7fx", "a".repeat(62));
        let asc_second_min = format!("{}1", "a".repeat(60));
        let asc_second_max = format!("{}\u{0080}", "a".repeat(62));

        let desc_first_min = format!("{}\u{00e9}", "a".repeat(63));
        let desc_first_max = "b".repeat(10);
        let desc_second_min = "a".repeat(64);
        let desc_second_max = "b".repeat(9);

        let cases = [
            (
                "broken_asc",
                asc_first_min.as_bytes(),
                asc_first_max.as_bytes(),
                asc_second_min.as_bytes(),
                asc_second_max.as_bytes(),
            ),
            (
                "broken_desc",
                desc_first_min.as_bytes(),
                desc_first_max.as_bytes(),
                desc_second_min.as_bytes(),
                desc_second_max.as_bytes(),
            ),
        ];

        let mut enc = test_log_files(1);
        for (label, first_min, first_max, second_min, second_max) in cases {
            let mut records = Vec::with_capacity(total_rows);
            for i in 0..total_rows {
                let ts = base_ts + (i as u64) * 100;
                let body = if i == 0 {
                    first_min
                } else if i < CHUNK_ROWS {
                    first_max
                } else if i == CHUNK_ROWS {
                    second_min
                } else {
                    second_max
                };
                records.push(make_log_record_wire(
                    ts,
                    ts,
                    9,
                    b"INFO",
                    body,
                    b"",
                    b"",
                    &[],
                ));
            }
            let wire = wrap_resource_logs_wire(b"bounds-svc", &[], b"", &records);

            let files = enc
                .encode(
                    ColdSignalKind::Logs,
                    Collected {
                        parts: vec![(Bytes::from(wire), true)],
                        rows: total_rows,
                        ..Collected::default()
                    },
                )
                .unwrap();
            assert_eq!(files.len(), 1, "{label}");
            let new_pq = files[0].parquet.clone();

            let new_meta = parquet::file::metadata::ParquetMetaDataReader::new()
                .with_page_index_policy(parquet::file::metadata::PageIndexPolicy::Required)
                .parse_and_finish(&new_pq)
                .unwrap();
            let new_pages = new_meta.page_index().unwrap();
            assert_eq!(
                new_pages.offset_index(0, 7).unwrap().page_locations.len(),
                2,
                "{label}"
            );
            // (the writer of the parquet crate says ASCENDING here, so there is nothing to compare with)
            assert!(
                format!("{:?}", new_pages.column_index(0, 7)).contains("UNORDERED"),
                "{label}: {:?}",
                new_pages.column_index(0, 7)
            );
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn word_index_indexes_escaped_strings_in_otlp_kvlist_attributes() {
        let ts: u64 = 1_736_935_200_000_000_000;
        let make_kvlist_attr = |outer_key: &[u8], inner: &[(&[u8], &[u8])]| {
            let mut kvl = Vec::new();
            for &(ik, iv) in inner {
                append_len_field(1, &make_kv_str_wire(ik, iv), &mut kvl);
            }
            let mut any = Vec::new();
            append_len_field(6, &kvl, &mut any);
            let mut kv = Vec::new();
            append_len_field(1, outer_key, &mut kv);
            append_len_field(2, &any, &mut kv);
            kv
        };
        let make_array_attr = |outer_key: &[u8], items: &[&[u8]]| {
            let mut arr = Vec::new();
            for &item in items {
                let mut elem = Vec::new();
                append_len_field(1, item, &mut elem);
                append_len_field(1, &elem, &mut arr);
            }
            let mut any = Vec::new();
            append_len_field(5, &arr, &mut any);
            let mut kv = Vec::new();
            append_len_field(1, outer_key, &mut kv);
            append_len_field(2, &any, &mut kv);
            kv
        };

        let mut lr = make_log_record_wire(ts, ts, 17, b"ERROR", b"plain body", b"", b"", &[]);
        append_len_field(
            6,
            &make_kvlist_attr(
                b"error",
                &[
                    (b"trace", b"line1\npanic_token"),
                    (b"raw", b"head\x01ctrl_token"),
                ],
            ),
            &mut lr,
        );
        append_len_field(
            6,
            &make_array_attr(b"notes", &[b"first\tarr_tab_token"]),
            &mut lr,
        );

        let mut res = Vec::new();
        append_len_field(1, &make_kv_str_wire(b"service.name", b"kv-svc"), &mut res);
        append_len_field(
            1,
            &make_kvlist_attr(b"res_err", &[(b"detail", b"top\rres_cr_token")]),
            &mut res,
        );
        let mut sl = Vec::new();
        append_len_field(2, &lr, &mut sl);
        let mut rl = Vec::new();
        append_len_field(1, &res, &mut rl);
        append_len_field(2, &sl, &mut rl);
        let mut wire = Vec::new();
        append_len_field(1, &rl, &mut wire);

        let mut batcher = LogArrowBatcher::new(8, 65_536, Duration::ZERO);
        batcher.push_otlp_logs_wire(&wire, Instant::now()).unwrap();
        let flushed = batcher.finish_batch(ts).unwrap().unwrap();
        let old_pq = encode_parquet_zstd(&flushed.batch, 1).unwrap();

        let mut enc = test_log_files(1);
        let files = enc
            .encode(
                ColdSignalKind::Logs,
                Collected {
                    parts: vec![(Bytes::from(wire), true)],
                    rows: 1,
                    ..Collected::default()
                },
            )
            .unwrap();
        assert_eq!(files.len(), 1);
        let new_pq = files[0].parquet.clone();

        let assert_words = |label: &str, pq: &Bytes, words: &[&[u8]]| {
            let reader = ParquetRecordBatchReaderBuilder::try_new(pq.clone()).unwrap();
            let kvs = kv_meta_map(reader.metadata());
            let layout = crate::word_index::WordIndexLayout::from_meta(
                kvs.get(crate::word_index::WORD_INDEX_META_KEY_V2)
                    .and_then(Option::as_deref)
                    .unwrap(),
                1,
                pq.len() as u64,
            )
            .unwrap();
            for &word in words {
                let mut key = None;
                for_each_word_v2(word, |k| key = Some(k));
                let key = key.unwrap();
                let r = layout.range(key);
                let mut keep = vec![true];
                layout.keep_chunks_with(
                    key,
                    &pq[usize::try_from(r.start).unwrap()..usize::try_from(r.end).unwrap()],
                    &mut keep,
                );
                assert!(keep[0], "{label}: expected word index hit for {word:?}");
            }
        };

        let log_words: &[&[u8]] = &[
            b"panic_token",
            b"ctrl_token",
            b"arr_tab_token",
            b"res_cr_token",
        ];
        assert_words("arrow_writer_logs", &old_pq, log_words);
        assert_words("direct_encoder_logs", &new_pq, log_words);

        // Also cover spans with KeyValueList attributes on both span and resource.
        let mut raw_span = Vec::new();
        append_len_field(
            9,
            &make_kvlist_attr(b"error", &[(b"trace", b"line1\nspan_panic_token")]),
            &mut raw_span,
        );
        let mut span_batcher = SpanArrowBatcher::new(8, 65_536, Duration::ZERO);
        span_batcher
            .push_span(
                &SpanView {
                    trace_id: [0x11; 16],
                    span_id: [0x22; 8],
                    parent_span_id: b"",
                    service_name: b"kv-svc",
                    span_name: b"GET /kv",
                    start_time_unix_nano: ts,
                    end_time_unix_nano: ts + 1_000_000,
                    status_code: 2,
                    kind: 2,
                    http_status_code: Some(500),
                    raw_resource: &res,
                    raw_scope: b"",
                    raw_span: &raw_span,
                },
                Instant::now(),
            )
            .unwrap();
        let flushed_span = span_batcher.finish_batch(ts).unwrap().unwrap();
        let span_pq = encode_parquet_zstd(&flushed_span.batch, 1).unwrap();
        assert_words(
            "arrow_writer_spans",
            &span_pq,
            &[b"span_panic_token", b"res_cr_token"],
        );

        // End-to-end search over the indexed log Parquet file finds the escaped KVList fields.
        let dir = fresh_cold_temp_dir("kvlist-escaped-search");
        let rel = format_signal_partition_key("", "logs", "kv", ts, 1, 1);
        let path = dir.join(&rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, &new_pq).unwrap();
        let src = format!("file://{}", dir.display());
        for query in [
            r#"error.trace="line1\npanic_token""#,
            r#"error.trace="*\npanic_token""#,
            r#"res_err.detail="*\rres_cr_token""#,
        ] {
            let rep = crate::search::execute_search(&crate::search::SearchRequest {
                source: src.clone(),
                signal: "logs".to_owned(),
                query: query.to_owned(),
                ..Default::default()
            })
            .await
            .unwrap();
            assert_eq!(rep.rows_matched, 1, "query={query}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn multi_hour_log_batch_masks_and_counts_pii_once() {
        let base_ts: u64 = 1_736_935_200_000_000_000;
        let hour_ns = HOUR_NS.unsigned_abs();
        let fw = Arc::new(
            PiiFirewall::compile(&crate::pii::PiiConfig {
                enabled: true,
                ..Default::default()
            })
            .unwrap(),
        );
        let (_tx, rx) = watch::channel(Arc::clone(&fw));
        let mut enc = Encoder {
            pii: ColdPiiState::new(false, Some(rx)),
            zstd_level: 1,
            index: IndexScratch::new_v2(),
            log_files: LogParquetEncoder::new(),
            last_parquet_len: 0,
        };

        let parts = vec![
            (
                Bytes::from(wrap_resource_logs_wire(
                    b"pii-svc",
                    &[],
                    b"",
                    &[make_log_record_wire(
                        base_ts,
                        base_ts,
                        9,
                        b"INFO",
                        b"clean log without pii",
                        b"",
                        b"",
                        &[],
                    )],
                )),
                false,
            ),
            (
                Bytes::from(wrap_resource_logs_wire(
                    b"pii-svc",
                    &[],
                    b"",
                    &[make_log_record_wire(
                        base_ts + 1_000,
                        base_ts + 1_000,
                        9,
                        b"INFO",
                        b"login alice@example.com",
                        b"",
                        b"",
                        &[],
                    )],
                )),
                false,
            ),
            (
                Bytes::from(wrap_resource_logs_wire(
                    b"pii-svc",
                    &[],
                    b"",
                    &[make_log_record_wire(
                        base_ts + hour_ns,
                        base_ts + hour_ns,
                        9,
                        b"INFO",
                        b"login bob@example.com",
                        b"",
                        b"",
                        &[],
                    )],
                )),
                false,
            ),
            (
                Bytes::from(wrap_resource_logs_wire(
                    b"pii-svc",
                    &[],
                    b"",
                    &[make_log_record_wire(
                        base_ts + hour_ns + 1_000,
                        base_ts + hour_ns + 1_000,
                        9,
                        b"INFO",
                        b"login carol@example.com",
                        b"",
                        b"",
                        &[],
                    )],
                )),
                false,
            ),
        ];

        let files = enc
            .encode(
                ColdSignalKind::Logs,
                Collected {
                    parts,
                    rows: 4,
                    ..Collected::default()
                },
            )
            .unwrap();
        assert_eq!(files.len(), 2);

        let mut bodies = Vec::new();
        for file in &files {
            let rb = read_all_parquet_batches(file.parquet.clone(), 8);
            let col = rb.column_by_name("body").unwrap().as_string::<i32>();
            for i in 0..col.len() {
                bodies.push(col.value(i).to_owned());
            }
        }
        assert_eq!(bodies.len(), 4);
        for leaked in ["alice@example.com", "bob@example.com", "carol@example.com"] {
            assert!(
                bodies.iter().all(|b| !b.contains(leaked)),
                "PII leaked: {leaked} in {bodies:?}"
            );
        }
        assert_eq!(
            bodies.iter().filter(|b| b.contains("[REDACTED")).count(),
            3,
            "expected 3 redacted bodies, got {bodies:?}"
        );
        assert_eq!(fw.metrics().events_scanned.load(Ordering::Relaxed), 4);
        assert_eq!(fw.metrics().redactions_total.load(Ordering::Relaxed), 3);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn cold_archive_elision_truncation_deep_attrs_store_errors_and_event_counts() {
        // 1. Body elision & restore edge cases never corrupt non-canonical or malformed wire bytes.
        let mut scratch = Vec::new();
        assert_eq!(
            restore_log_body(b"\x2a\x00", b"", &mut scratch),
            b"\x2a\x00"
        );
        assert_eq!(restore_log_body(b"\x2a", b"hi", &mut scratch), b"\x2a");
        // Duplicate empty field 5 is left untouched rather than ambiguously rewritten.
        let dup_elided = b"\x2a\x00\x2a\x00";
        assert_eq!(
            restore_log_body(dup_elided, b"hi", &mut scratch),
            dup_elided
        );
        // Non-empty field 5 is already present and left untouched.
        let non_empty_f5 = b"\x2a\x04\x0a\x02hi";
        assert_eq!(
            restore_log_body(non_empty_f5, b"hi", &mut scratch),
            non_empty_f5
        );
        assert_eq!(elide_log_body_range(non_empty_f5, b""), None);
        // Duplicate field 5 cannot be elided.
        let dup_f5 = b"\x2a\x04\x0a\x02hi\x2a\x04\x0a\x02hi";
        assert_eq!(elide_log_body_range(dup_f5, b"hi"), None);
        // Non-LEN wire type on field 5 is left unelided.
        assert_eq!(elide_log_body_range(b"\x28\x01\x08\x00", b"x"), None);

        // 2. Min/max statistics truncation handles UTF-8 boundaries, binary bounds, and overflow.
        let accents = "\u{00e9}".repeat(40); // 80 bytes UTF-8, 2 bytes per char
        let (min_utf8, min_trunc) = truncate_min_bytes(accents.as_bytes(), true, 63);
        assert!(min_trunc);
        assert_eq!(min_utf8.len(), 62);
        assert!(std::str::from_utf8(&min_utf8).is_ok());

        let (max_utf8, max_trunc) = truncate_max_bytes(accents.as_bytes(), true, 63);
        assert!(max_trunc);
        assert!(std::str::from_utf8(&max_utf8).is_ok());
        assert!(max_utf8.as_slice() > accents.as_bytes());

        // Max Unicode scalar cannot increment within the same UTF-8 length -> kept untruncated.
        let max_scalars = "\u{10FFFF}".repeat(20);
        let (untrunc_max, was_trunc) = truncate_max_bytes(max_scalars.as_bytes(), true, 16);
        assert!(!was_trunc);
        assert_eq!(untrunc_max, max_scalars.as_bytes());

        // Raw binary truncation & all-0xFF overflow guard.
        let raw_ones = vec![0x01u8; 80];
        let (bin_min, bin_min_trunc) = truncate_min_bytes(&raw_ones, false, 64);
        assert!(bin_min_trunc);
        assert_eq!(bin_min.len(), 64);
        let (bin_max, bin_max_trunc) = truncate_max_bytes(&raw_ones, false, 64);
        assert!(bin_max_trunc);
        assert_eq!(bin_max.last(), Some(&0x02));
        let all_ff = vec![0xFFu8; 80];
        let (ff_max, ff_trunc) = truncate_max_bytes(&all_ff, false, 64);
        assert!(!ff_trunc);
        assert_eq!(ff_max, all_ff);

        // SliceChunkReader rejects out-of-bounds offsets cleanly.
        let reader = SliceChunkReader(b"abcd");
        assert_eq!(reader.len(), 4);
        assert!(reader.get_read(10).is_err());
        assert!(reader.get_bytes(2, 5).is_err());
        assert!(reader.get_bytes(u64::MAX, 1).is_err());

        // Non-UTF-8 log body in direct LogParquetEncoder preserves raw bytes & writes valid UTF-8 body.
        let ts: u64 = 1_736_935_200_000_000_000;
        let bad_utf8_body = b"prefix \xff\xfe suffix";
        let raw_lr = make_log_record_wire(ts, ts, 9, b"INFO", bad_utf8_body, b"", b"", &[]);
        let bad_utf8_wire =
            wrap_resource_logs_wire(b"bin-svc", &[], b"", std::slice::from_ref(&raw_lr));
        let mut enc = test_log_files(1);
        let encoded = enc
            .encode(
                ColdSignalKind::Logs,
                Collected {
                    parts: vec![(Bytes::from(bad_utf8_wire), true)],
                    rows: 1,
                    ..Collected::default()
                },
            )
            .unwrap();
        assert_eq!(encoded.len(), 1);
        let decoded_rb = read_all_parquet_batches(encoded[0].parquet.clone(), 8);
        let body_str = decoded_rb
            .column_by_name("body")
            .unwrap()
            .as_string::<i32>()
            .value(0);
        assert!(body_str.contains('\u{FFFD}'));
        let stored_raw = decoded_rb
            .column_by_name("raw_otlp_log")
            .unwrap()
            .as_binary::<i32>()
            .value(0);
        assert_eq!(stored_raw, raw_lr.as_slice());

        // 3. Plain BinaryArray raw_resource, deep nested KVList/ArrayValue (depth >= 16 and >= 32),
        //    and unclosed escaped JSON quotes index cleanly without panicking.
        let mut leaf_int = Vec::new();
        leaf_int.push(3 << 3);
        encode_varint(98_765, &mut leaf_int);
        let mut leaf_str = Vec::new();
        append_len_field(1, b"deep_leaf_marker", &mut leaf_str);
        // Nest inside 18 levels of ArrayValue + KeyValueList so depth >= 16 branch runs.
        let mut nested_val = {
            let mut kvl = Vec::new();
            let mut kv_str_entry = Vec::new();
            append_len_field(1, b"s", &mut kv_str_entry);
            append_len_field(2, &leaf_str, &mut kv_str_entry);
            append_len_field(1, &kv_str_entry, &mut kvl);
            let mut kv_int_entry = Vec::new();
            append_len_field(1, b"n", &mut kv_int_entry);
            append_len_field(2, &leaf_int, &mut kv_int_entry);
            append_len_field(1, &kv_int_entry, &mut kvl);
            let mut av = Vec::new();
            append_len_field(6, &kvl, &mut av);
            av
        };
        for lvl in 0..18usize {
            let mut outer = Vec::new();
            if lvl.is_multiple_of(2) {
                let mut arr = Vec::new();
                append_len_field(1, &nested_val, &mut arr);
                append_len_field(5, &arr, &mut outer);
            } else {
                let mut kvl = Vec::new();
                let mut kv = Vec::new();
                append_len_field(1, b"k", &mut kv);
                append_len_field(2, &nested_val, &mut kv);
                append_len_field(1, &kv, &mut kvl);
                append_len_field(6, &kvl, &mut outer);
            }
            nested_val = outer;
        }
        let mut plain_res = Vec::new();
        let mut outer_kv = Vec::new();
        append_len_field(1, b"deep", &mut outer_kv);
        append_len_field(2, &nested_val, &mut outer_kv);
        append_len_field(1, &outer_kv, &mut plain_res);

        let bodies_col: ArrayRef = Arc::new(StringArray::from(vec![
            r#"{"unclosed":"escape\nstill_no_end"#,
        ]));
        let res_col: ArrayRef = Arc::new(BinaryArray::from_vec(vec![plain_res.as_slice()]));
        let plain_batch =
            RecordBatch::try_from_iter([("body", bodies_col), ("raw_resource", res_col)]).unwrap();
        let mut scratch_idx = IndexScratch::new_v2();
        let _ = build_search_index_into(
            &plain_batch,
            &mut scratch_idx.words,
            &mut scratch_idx.trigrams,
        );
        let layout = scratch_idx
            .words
            .finish_into(&mut scratch_idx.index_bytes)
            .unwrap();
        let mut deep_key = None;
        for_each_word_v2(b"deep_leaf_marker", |k| deep_key = Some(k));
        let deep_range = layout.range(deep_key.unwrap());
        let mut keep = vec![true];
        layout.keep_chunks_with(
            deep_key.unwrap(),
            &scratch_idx.index_bytes[usize::try_from(deep_range.start).unwrap()
                ..usize::try_from(deep_range.end).unwrap()],
            &mut keep,
        );
        assert!(keep[0]);

        // 4. build_object_store / open_object_store validation errors and explicit cloud account wiring.
        for (uri, want) in [
            ("s3://ab/pref", "S3 bucket"),
            ("gs://ab/pref", "GCS bucket"),
            ("az://ab/pref", "Azure container"),
            ("ftp://bucket/pref", "unsupported scheme"),
        ] {
            let cfg = ColdTapConfig {
                destination: uri.to_owned(),
                ..Default::default()
            };
            let err = build_object_store(&cfg).unwrap_err().to_string();
            assert!(err.contains(want), "uri={uri}: {err}");
        }
        let s3_cfg = ColdTapConfig {
            destination: "s3://my-cold-bucket/logs".to_owned(),
            region: "us-west-2".to_owned(),
            endpoint: "http://127.0.0.1:9000".to_owned(),
            allow_http: true,
            ..Default::default()
        };
        let keys = |name, key| StoreAccess {
            account: Some((name, key)),
            ..StoreAccess::default()
        };
        let (_, s3_prefix) =
            open_object_store(&s3_cfg, keys("AKIAEXAMPLE", "secret-example")).unwrap();
        assert_eq!(s3_prefix, "logs");

        let az_cfg = ColdTapConfig {
            destination: "az://my-container/archive".to_owned(),
            endpoint: "http://127.0.0.1:10000".to_owned(),
            allow_http: true,
            ..Default::default()
        };
        let (_, az_prefix) =
            open_object_store(&az_cfg, keys("devstoreaccount1", "dGVzdGtleQ==")).unwrap();
        assert_eq!(az_prefix, "archive");

        // 5. Event counting across signals + >512-byte metric head deduplication after first point.
        assert_eq!(count_cold_wire_events(ColdSignalKind::Logs, b""), 0);
        let full_metrics = build_full_metrics_request("count-svc", ts);
        assert_eq!(
            count_cold_wire_events(ColdSignalKind::Metrics, &full_metrics),
            10
        );

        let long_desc = "d".repeat(MAX_REPEATED_METRIC_HEAD + 64);
        let big_head_req = ExportMetricsServiceRequest {
            resource_metrics: vec![ResourceMetrics {
                resource: Some(Resource {
                    attributes: vec![kv_str("service.name", "head-svc")],
                    dropped_attributes_count: 0,
                    entity_refs: vec![],
                }),
                scope_metrics: vec![ScopeMetrics {
                    scope: None,
                    metrics: vec![Metric {
                        name: "big_head_metric".to_owned(),
                        description: long_desc,
                        unit: "ms".to_owned(),
                        metadata: vec![],
                        data: Some(metric::Data::Gauge(Gauge {
                            data_points: vec![
                                NumberDataPoint {
                                    attributes: vec![],
                                    start_time_unix_nano: ts,
                                    time_unix_nano: ts + 1,
                                    exemplars: vec![],
                                    flags: 0,
                                    value: Some(number_data_point::Value::AsDouble(1.0)),
                                },
                                NumberDataPoint {
                                    attributes: vec![],
                                    start_time_unix_nano: ts,
                                    time_unix_nano: ts + 2,
                                    exemplars: vec![],
                                    flags: 0,
                                    value: Some(number_data_point::Value::AsDouble(2.0)),
                                },
                            ],
                        })),
                    }],
                    schema_url: String::new(),
                }],
                schema_url: String::new(),
            }],
        };
        let mut mbatch = MetricArrowBatcher::new(16, 65_536, Duration::from_secs(5));
        assert_eq!(
            mbatch.push_otlp_metrics_wire(&big_head_req.encode_to_vec()),
            2
        );
        let (mb, _) = mbatch.finish().unwrap().unwrap();
        let raw_m = mb
            .column_by_name("raw_otlp_metric")
            .unwrap()
            .as_binary::<i32>();
        assert!(
            raw_m.value(0).len() > raw_m.value(1).len() + 400,
            "row 0 ({}) should carry long head while row 1 ({}) strips it",
            raw_m.value(0).len(),
            raw_m.value(1).len()
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn cold_upload_spool_recovery_unreadable_file_and_log_archive_paths() {
        let spool_dir = fresh_cold_temp_dir("spool-recovery");
        let dest_dir = fresh_cold_temp_dir("spool-dest");

        // Seed spool with one valid entry plus corrupt/orphan/non-matching entries.
        let mut initial = ColdUploadSpool::open(spool_dir.clone(), 64 * 1024).unwrap();
        let payload_good = vec![b'P'; 1024];
        let payload_broken = vec![b'B'; 512];
        assert!(
            initial
                .save(
                    "logs/broken.parquet",
                    ColdSignalKind::Logs,
                    3,
                    120,
                    &payload_broken,
                    false
                )
                .is_ok()
        );
        assert!(
            initial
                .save(
                    "logs/healthy.parquet",
                    ColdSignalKind::Logs,
                    5,
                    200,
                    &payload_good,
                    false
                )
                .is_ok()
        );
        // Exceeding max_bytes fails when !allow_overflow and succeeds when allow_overflow=true.
        let oversized = vec![b'X'; 65 * 1024];
        assert!(
            initial
                .save(
                    "logs/too_big.parquet",
                    ColdSignalKind::Logs,
                    1,
                    10,
                    &oversized,
                    false
                )
                .is_err()
        );
        assert!(
            initial
                .save(
                    "logs/overflow_ok.parquet",
                    ColdSignalKind::Logs,
                    2,
                    20,
                    &oversized,
                    true
                )
                .is_ok()
        );
        assert!(initial.is_full());
        drop(initial);

        // Add orphan .meta (no parquet), non-numeric .meta, empty .meta, unknown signal kind, and noise.
        fs::write(
            spool_dir.join("cold-0000000000000099.meta"),
            "k\nlogs\n1\n1\n",
        )
        .unwrap();
        fs::write(spool_dir.join("cold-notanumber.meta"), "k\nlogs\n1\n1\n").unwrap();
        fs::write(spool_dir.join("cold-0000000000000098.meta"), "").unwrap();
        fs::write(spool_dir.join("cold-0000000000000098.parquet"), b"x").unwrap();
        fs::write(
            spool_dir.join("cold-0000000000000097.meta"),
            "k\nunknown_sig\n1\n1\n",
        )
        .unwrap();
        fs::write(spool_dir.join("cold-0000000000000097.parquet"), b"x").unwrap();
        fs::write(spool_dir.join("README.txt"), b"ignore").unwrap();

        let reopened = ColdUploadSpool::open(spool_dir.clone(), 64 * 1024).unwrap();
        assert!(!spool_dir.join("cold-0000000000000099.meta").exists());
        assert_eq!(reopened.entries.len(), 3);

        // Remove the first spooled parquet file from disk so drain_spool_once hits the unreadable path,
        // records spool_read_errors + dropped_events, and still replays the remaining healthy files.
        fs::remove_file(spool_dir.join("cold-0000000000000001.parquet")).unwrap();

        let store: Arc<dyn ObjectStore> =
            Arc::new(LocalFileSystem::new_with_prefix(&dest_dir).unwrap());
        let spool_mu = Arc::new(Mutex::new(reopened));
        let metrics = Arc::new(ColdTapMetrics::default());
        let spool_full = Arc::new(AtomicBool::new(true));
        let proof = ArchiveProof::new(Duration::from_secs(1));

        // One that cannot be read now is still there the next time, and does not hold up others.
        let healthy = spool_dir.join("cold-0000000000000002.parquet");
        let aside = spool_dir.join("aside");
        fs::rename(&healthy, &aside).unwrap();
        fs::create_dir(&healthy).unwrap();
        drain_spool_once(&spool_mu, &store, &metrics, &spool_full, &proof).await;
        assert_eq!(metrics.spool_replayed_files.load(Ordering::Relaxed), 1);
        fs::remove_dir(&healthy).unwrap();
        fs::rename(&aside, &healthy).unwrap();

        drain_spool_once(&spool_mu, &store, &metrics, &spool_full, &proof).await;
        assert_eq!(metrics.spool_read_errors.load(Ordering::Relaxed), 2);
        assert_eq!(metrics.dropped_events.load(Ordering::Relaxed), 3);
        assert_eq!(metrics.spool_replayed_files.load(Ordering::Relaxed), 2);
        assert_eq!(metrics.logs_written.load(Ordering::Relaxed), 7);
        assert!(!spool_full.load(Ordering::Acquire));
        assert!(dest_dir.join("logs/healthy.parquet").exists());
        assert!(dest_dir.join("logs/overflow_ok.parquet").exists());

        // Exercise LogArchive::store_now (immediate flush), would_refuse, and Drop-mode backpressure.
        let arch_dir = fresh_cold_temp_dir("log-archive-now");
        let cfg_block = ColdTapConfig {
            enabled: true,
            destination: format!("file://{}", arch_dir.display()),
            max_rows: 1000,
            flush_interval: HumanDuration::from_duration(Duration::from_mins(1)),
            on_backpressure: "block".to_owned(),
            node_id: "now-node".to_owned(),
            ..Default::default()
        };
        let (handle, worker) = spawn_cold_tap(cfg_block).unwrap();
        let archive = handle.logs();
        assert!(!archive.is_raw());
        assert!(!archive.would_refuse(64));
        archive.spool_full.store(true, Ordering::Release);
        assert!(archive.would_refuse(64));
        archive.spool_full.store(false, Ordering::Release);

        let ts: u64 = 1_736_935_200_000_000_000;
        let wire = Bytes::from(wrap_resource_logs_wire(
            b"direct-svc",
            &[],
            b"",
            &[make_log_record_wire(
                ts,
                ts,
                9,
                b"INFO",
                b"flushed by store_now",
                b"",
                b"",
                &[],
            )],
        ));
        archive.send(wire.clone(), 1).await;
        assert!(archive.store_now(Duration::from_secs(5)).await);
        assert_eq!(handle.metrics().logs_written.load(Ordering::Relaxed), 1);

        // Shut down worker; send_last after shutdown counts dropped events cleanly.
        drop(handle);
        worker.await.unwrap();
        archive.send_last(wire.clone(), 2).await;
        assert_eq!(archive.metrics.dropped_events.load(Ordering::Relaxed), 2);

        // In drop mode with spool_full=true, send drops immediately without waiting.
        let drop_dir = fresh_cold_temp_dir("log-archive-drop");
        let cfg_drop = ColdTapConfig {
            enabled: true,
            destination: format!("file://{}", drop_dir.display()),
            on_backpressure: "drop".to_owned(),
            ..Default::default()
        };
        let (drop_handle, drop_worker) = spawn_cold_tap(cfg_drop).unwrap();
        let drop_archive = drop_handle.logs();
        drop_archive.spool_full.store(true, Ordering::Release);
        drop_archive.send(wire, 4).await;
        assert_eq!(
            drop_handle.metrics().dropped_events.load(Ordering::Relaxed),
            4
        );
        drop(drop_handle);
        drop_worker.await.unwrap();

        let _ = fs::remove_dir_all(&spool_dir);
        let _ = fs::remove_dir_all(&dest_dir);
        let _ = fs::remove_dir_all(&arch_dir);
        let _ = fs::remove_dir_all(&drop_dir);
    }
}
