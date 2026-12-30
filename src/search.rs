//! Pure-Rust Cold Lake Search-in-Place Engine (`hallow search` & `POST /api/v1/search`).
//!
//! Queries archived Zstd/uncompressed Parquet (`logs/`, `traces/`, and `metrics/` written by
//! [`crate::cold`]) and raw/Gzip/Zstd NDJSON objects directly in local storage (`file://`),
//! AWS S3 / `MinIO` / R2 (`s3://`), Google Cloud Storage (`gs://`), or Azure Blob Storage
//! (`az://`) with zero external query engine, Hive UTC partition pruning
//! (`year=YYYY/month=MM/day=DD/hour=HH`), pushdown predicates (`service`, `trace_id_hex`,
//! `min_severity`, linear-time `body_regex`), deterministic pagination (`offset`/`limit`), and
//! bounded-memory top-K aggregations (`group_by`).

use crate::cold::build_object_store;
use crate::config::{ColdTapConfig, SearchConfig};
use crate::destinations::{push_json_str, severity_num_to_text};
use crate::replay::partition_prefix_overlaps_range;
use crate::search_cache::DiskRangeCache;
use crate::search_index::{BODY_TOKEN_FILTER_META_KEY, BodyTokenFilter, RegexNeeds};
use crate::sources::mini_json;
use crate::wire::{read_fixed64, read_len_delimited, read_tag, read_varint, skip_field};
use crate::word_index::{
    CHUNK_ROWS, Phrase, WORD_INDEX_META_KEY, WORD_INDEX_META_KEY_V2, WordIndexLayout,
    WordIndexVersion, service_key, trace_id_key,
};
use arrow_array::cast::AsArray;
use arrow_array::types::{Int32Type, TimestampNanosecondType};
use arrow_array::{
    Array, BinaryArray, DictionaryArray, FixedSizeBinaryArray, Float64Array, Int8Array, Int64Array,
    PrimitiveArray, RecordBatch, StringArray, UInt8Array, UInt64Array,
};
use bytes::Bytes;
use flate2::read::MultiGzDecoder;
use futures_util::StreamExt as _;
use object_store::local::LocalFileSystem;
use object_store::path::Path as ObjPath;
use object_store::{ListResult, ObjectMeta, ObjectStore, ObjectStoreExt};
use parquet::arrow::ProjectionMask;
use parquet::arrow::arrow_reader::{
    ArrowReaderMetadata, ArrowReaderOptions, ParquetRecordBatchReaderBuilder, RowSelection,
    RowSelector,
};
use parquet::basic::{LogicalType, Type as PhysicalType};
use parquet::file::metadata::{
    ColumnChunkMetaData, PageIndexPolicy, ParquetMetaData, ParquetMetaDataReader, RowGroupMetaData,
};
use parquet::file::reader::{ChunkReader, Length};
use parquet::file::statistics::Statistics;
use regex_automata::{Input, meta::Regex};
use serde::Deserialize;
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt::Write as _;
use std::io::Read as _;
use std::ops::Range;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Instant;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;

const DEFAULT_LIMIT: usize = 100;
const MAX_LIMIT: usize = 10_000;
const DEFAULT_TOP_K: usize = 20;
const MAX_TOP_K: usize = 1_000;
const DEFAULT_MAX_FILES: usize = 10_000;
const HARD_MAX_FILES: usize = 100_000;
const MAX_AGG_BUCKETS: usize = 65_536;
const MAX_RESERVOIR_SAMPLES: usize = 4_096;
const OVERFLOW_BUCKET_KEY: &str = "__overflow__";
const MAX_DECOMPRESSED_BYTES: usize = 256 * 1024 * 1024;
const DEFAULT_TIMECHART_SPAN_NS: u64 = 300_000_000_000;
const PARQUET_FOOTER_PREFETCH_BYTES: u64 = 12 * 1024;
const RANGE_COALESCE_GAP_BYTES: u64 = 4 * 1024;
const MAX_REPORT_ERRORS: usize = 128;
/// Folders of a bucket that a Leader lists at the same time.
const LISTS_AT_ONCE: usize = 32;

const WIRE_VARINT: u8 = 0;
const WIRE_I64: u8 = 1;
const WIRE_LEN: u8 = 2;

/// Declarative Cold Lake search query accepted by `hallow search` CLI and `POST /api/v1/search`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SearchRequest {
    /// Cold storage URI (`file:///...`, `s3://bucket/prefix`, `gs://bucket/prefix`, `az://container/prefix`).
    pub source: String,
    /// Optional cloud region (e.g., `us-east-1`).
    pub region: String,
    /// Optional custom S3/GCS/Azure endpoint (e.g., `http://127.0.0.1:9000` for `MinIO`).
    pub endpoint: String,
    /// Allow plaintext HTTP for custom endpoints (`MinIO`/local emulators).
    pub allow_http: bool,
    /// Signal to search: `"logs"` (default), `"traces"`, `"metrics"`, or `"all"`.
    pub signal: String,
    /// Inclusive UTC start timestamp filter in nanoseconds since Unix epoch.
    pub from_ns: Option<u64>,
    /// Inclusive UTC end timestamp filter in nanoseconds since Unix epoch.
    pub to_ns: Option<u64>,
    /// Optional exact or glob/prefix wildcard (`"pay*"`, `"*"`) `service.name` filter.
    pub service: String,
    /// Optional hex `trace_id` filter (exact or prefix, case-insensitive).
    pub trace_id_hex: String,
    /// Optional minimum OTLP log severity number (`0` = all; `17` = ERROR+); applies to logs.
    pub min_severity: u8,
    /// Optional linear-time regex matched against log `body`, trace `span_name`, or metric text.
    /// Leading and trailing whitespace is preserved verbatim.
    pub body_regex: String,
    /// Optional whole word or phrase, matched without case in the same text as `body_regex`.
    /// It is not found inside a longer word. Fast on log archives with a word index.
    pub word: String,
    /// Maximum hits returned per page (default `100`, clamped to `1..=10_000`).
    pub limit: usize,
    /// Deterministic pagination offset across matching hits (default `0`).
    pub offset: usize,
    /// Optional aggregation dimension: `""` (none), `"service"`, `"severity"`, `"hour"`, `"span_name"`, `"status"`, or `"metric"`.
    pub group_by: String,
    /// Maximum aggregation buckets returned when `group_by` is set (default `20`, clamped to `1..=1_000`).
    pub top_k: usize,
    /// Bounded safety cap on the number of non-pruned files scanned (default `10_000`).
    pub max_files: usize,
    /// Optional Pipe Query Language expression (e.g., `service=api* severity>=ERROR | stats count() by service`).
    pub query: String,
    /// Optional explicit object-key allowlist used by Leader distributed search to assign disjoint file shards.
    pub files: Vec<String>,
    /// When `true` on the Fleet Leader (`POST /api/v1/search`), fans out matching file shards across healthy workers.
    pub distributed: bool,
}

impl Default for SearchRequest {
    fn default() -> Self {
        Self {
            source: String::new(),
            region: String::new(),
            endpoint: String::new(),
            allow_http: false,
            signal: "logs".to_owned(),
            from_ns: None,
            to_ns: None,
            service: String::new(),
            trace_id_hex: String::new(),
            min_severity: 0,
            body_regex: String::new(),
            word: String::new(),
            limit: DEFAULT_LIMIT,
            offset: 0,
            group_by: String::new(),
            top_k: DEFAULT_TOP_K,
            max_files: DEFAULT_MAX_FILES,
            query: String::new(),
            files: Vec::new(),
            distributed: false,
        }
    }
}

impl SearchRequest {
    /// Validate query syntax, URI scheme, signal, time range, regex, `group_by` dimension, and pipe query.
    ///
    /// # Errors
    /// Returns a diagnostic error string when any field is invalid.
    pub fn validate(&self) -> Result<(), String> {
        let src = self.source.trim();
        if src.is_empty() {
            return Err("search source URI must not be empty".to_owned());
        }
        if !(src.starts_with("file://")
            || src.starts_with("s3://")
            || src.starts_with("gs://")
            || src.starts_with("az://"))
        {
            return Err(format!(
                "unsupported search source scheme in '{src}' (expected file://, s3://, gs://, or az://)"
            ));
        }
        let _ = SearchSignal::parse(&self.signal)?;
        if let (Some(lo), Some(hi)) = (self.from_ns, self.to_ns)
            && lo > hi
        {
            return Err(format!("invalid time range: from_ns ({lo}) > to_ns ({hi})"));
        }
        if !self.body_regex.is_empty() {
            let _ = Regex::new(&self.body_regex)
                .map_err(|e| format!("invalid search body_regex: {e}"))?;
        }
        let _ = GroupBy::parse(&self.group_by)?;
        if !self.query.trim().is_empty() {
            let _ = parse_pipe_query(&self.query)?;
        }
        Ok(())
    }

    /// Serialize this search request as valid compact JSON (used for Leader-to-Worker shard fan-out).
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(256 + self.files.len() * 64 + self.query.len());
        out.push_str("{\"source\":");
        push_json_str(&mut out, &self.source);
        out.push_str(",\"region\":");
        push_json_str(&mut out, &self.region);
        out.push_str(",\"endpoint\":");
        push_json_str(&mut out, &self.endpoint);
        let _ = write!(out, ",\"allow_http\":{},\"signal\":", self.allow_http);
        push_json_str(&mut out, &self.signal);
        out.push_str(",\"from_ns\":");
        match self.from_ns {
            Some(v) => {
                let _ = write!(out, "{v}");
            }
            None => out.push_str("null"),
        }
        out.push_str(",\"to_ns\":");
        match self.to_ns {
            Some(v) => {
                let _ = write!(out, "{v}");
            }
            None => out.push_str("null"),
        }
        out.push_str(",\"service\":");
        push_json_str(&mut out, &self.service);
        out.push_str(",\"trace_id_hex\":");
        push_json_str(&mut out, &self.trace_id_hex);
        let _ = write!(
            out,
            ",\"min_severity\":{},\"body_regex\":",
            self.min_severity
        );
        push_json_str(&mut out, &self.body_regex);
        if !self.word.is_empty() {
            out.push_str(",\"word\":");
            push_json_str(&mut out, &self.word);
        }
        let _ = write!(
            out,
            ",\"limit\":{},\"offset\":{},\"group_by\":",
            self.limit, self.offset
        );
        push_json_str(&mut out, &self.group_by);
        let _ = write!(
            out,
            ",\"top_k\":{},\"max_files\":{},\"query\":",
            self.top_k, self.max_files
        );
        push_json_str(&mut out, &self.query);
        out.push_str(",\"files\":[");
        for (i, f) in self.files.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_json_str(&mut out, f);
        }
        let _ = write!(out, "],\"distributed\":{}}}", self.distributed);
        out
    }
}

/// Single matched log record, trace span, or metric datapoint returned by a Cold Lake search.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SearchHit {
    pub signal: String,
    pub timestamp_ns: u64,
    pub service_name: String,
    pub severity_number: u8,
    pub severity_text: String,
    pub trace_id: String,
    pub span_id: String,
    pub span_name: String,
    pub duration_ns: u64,
    pub status_code: u8,
    pub body: String,
    pub metric_name: String,
    pub metric_value: Option<f64>,
    pub attributes_json: String,
    pub source_file: String,
}

/// Aggregated top-K bucket produced when `group_by` is configured.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SearchBucket {
    pub key: String,
    pub count: u64,
    pub min_ts_ns: u64,
    pub max_ts_ns: u64,
}

/// Single grouped statistics row produced by `| stats ...`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct StatsRow {
    pub group_keys: Vec<(String, String)>,
    pub values: Vec<(String, f64)>,
    pub count: u64,
    /// How many rows had a number, for each entry of `values`. Empty if all `count` rows had one.
    pub value_counts: Vec<u64>,
}

impl StatsRow {
    /// How many rows are behind the value at `idx`.
    fn value_count(&self, idx: usize) -> u64 {
        self.value_counts.get(idx).copied().unwrap_or(self.count)
    }

    /// Set `value_counts`, unless every row had every number.
    fn set_value_counts(&mut self, counts: Vec<u64>) {
        self.value_counts = if counts.iter().all(|n| *n == self.count) {
            Vec::new()
        } else {
            counts
        };
    }
}

/// Time-aligned series bucket produced by `| timechart ...`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct TimechartBucket {
    pub bucket_start_ns: u64,
    pub series: String,
    pub count: u64,
    pub value: f64,
    /// How many rows had a number, if not all `count` rows had one.
    pub value_count: Option<u64>,
}

/// Deterministic summary, paginated hits, pipe stats, timechart, and top-K aggregations returned by [`execute_search`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SearchReport {
    pub files_scanned: u64,
    pub files_pruned: u64,
    pub bytes_read: u64,
    pub rows_scanned: u64,
    pub rows_matched: u64,
    pub total_hits_returned: u64,
    pub file_errors: u64,
    pub truncated: bool,
    pub elapsed_ms: u64,
    pub hits: Vec<SearchHit>,
    pub buckets: Vec<SearchBucket>,
    pub stats_rows: Vec<StatsRow>,
    pub timeline: Vec<TimechartBucket>,
    pub errors: Vec<String>,
    pub distributed: bool,
    pub workers_queried: usize,
}

impl SearchReport {
    /// Serialize the full search report as valid compact JSON (escaping all strings safely).
    pub fn to_json(&self) -> String {
        let cap = 360
            + self.hits.len() * 256
            + self.buckets.len() * 64
            + self.stats_rows.len() * 128
            + self.timeline.len() * 80
            + self.errors.len() * 64;
        let mut out = String::with_capacity(cap);
        let _ = write!(
            out,
            "{{\"files_scanned\":{},\"files_pruned\":{},\"bytes_read\":{},\"rows_scanned\":{},\"rows_matched\":{},\"total_hits_returned\":{},\"file_errors\":{},\"truncated\":{},\"elapsed_ms\":{},\"distributed\":{},\"workers_queried\":{},\"hits\":[",
            self.files_scanned,
            self.files_pruned,
            self.bytes_read,
            self.rows_scanned,
            self.rows_matched,
            self.total_hits_returned,
            self.file_errors,
            self.truncated,
            self.elapsed_ms,
            self.distributed,
            self.workers_queried,
        );
        for (i, hit) in self.hits.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            write_hit_json(&mut out, hit);
        }
        out.push_str("],\"buckets\":[");
        for (i, b) in self.buckets.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"key\":");
            push_json_str(&mut out, &b.key);
            let _ = write!(
                out,
                ",\"count\":{},\"min_ts_ns\":{},\"max_ts_ns\":{}}}",
                b.count, b.min_ts_ns, b.max_ts_ns
            );
        }
        out.push_str("],\"stats_rows\":[");
        for (i, row) in self.stats_rows.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            write_stats_row_json(&mut out, row);
        }
        out.push_str("],\"timeline\":[");
        for (i, tb) in self.timeline.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "{{\"bucket_start_ns\":{},\"series\":",
                tb.bucket_start_ns
            );
            push_json_str(&mut out, &tb.series);
            let _ = write!(out, ",\"count\":{},\"value\":", tb.count);
            write_json_f64(&mut out, tb.value);
            if let Some(n) = tb.value_count {
                let _ = write!(out, ",\"value_count\":{n}");
            }
            out.push('}');
        }
        out.push_str("],\"errors\":[");
        for (i, e) in self.errors.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_json_str(&mut out, e);
        }
        out.push_str("]}");
        out
    }

    /// Deserialize a [`SearchReport`] from JSON bytes (used by Leader distributed shard aggregation).
    ///
    /// # Errors
    /// Returns a diagnostic error string on invalid JSON or malformed field types.
    pub fn from_json(raw: &[u8]) -> Result<Self, String> {
        let mut check_pos = 0usize;
        let Some((_, end_pos)) = mini_json::skip_value(raw, &mut check_pos, 0) else {
            return Err("invalid search report JSON object".to_owned());
        };
        if !raw[end_pos..].trim_ascii().is_empty() {
            return Err("unexpected trailing tokens after search report JSON".to_owned());
        }
        let mut report = Self::default();
        let mut err: Option<String> = None;
        let ok = mini_json::for_each_object_field(raw, |k, v| {
            if err.is_some() {
                return;
            }
            match k {
                "files_scanned" => report.files_scanned = parse_json_u64_val(k, v, &mut err),
                "files_pruned" => report.files_pruned = parse_json_u64_val(k, v, &mut err),
                "bytes_read" => report.bytes_read = parse_json_u64_val(k, v, &mut err),
                "rows_scanned" => report.rows_scanned = parse_json_u64_val(k, v, &mut err),
                "rows_matched" => report.rows_matched = parse_json_u64_val(k, v, &mut err),
                "total_hits_returned" => {
                    report.total_hits_returned = parse_json_u64_val(k, v, &mut err);
                }
                "file_errors" => report.file_errors = parse_json_u64_val(k, v, &mut err),
                "elapsed_ms" => report.elapsed_ms = parse_json_u64_val(k, v, &mut err),
                "truncated" => parse_json_bool(k, v, &mut report.truncated, &mut err),
                "distributed" => parse_json_bool(k, v, &mut report.distributed, &mut err),
                "workers_queried" => parse_json_usize(k, v, &mut report.workers_queried, &mut err),
                "hits" => report.hits = parse_report_hits_json(v, &mut err),
                "buckets" => report.buckets = parse_report_buckets_json(v, &mut err),
                "stats_rows" => report.stats_rows = parse_report_stats_json(v, &mut err),
                "timeline" => report.timeline = parse_report_timeline_json(v, &mut err),
                "errors" => parse_json_string_array(k, v, &mut report.errors, &mut err),
                _ => {}
            }
        });
        if !ok {
            return Err("invalid search report JSON object".to_owned());
        }
        if let Some(msg) = err {
            return Err(msg);
        }
        Ok(report)
    }

    /// Format a clean human-readable CLI report (alias for [`Self::to_table`]).
    pub fn render_text(&self) -> String {
        self.to_table()
    }

    /// Format a clean human-readable CLI report with summary header, optional buckets, stats, timechart, and hits table.
    pub fn to_table(&self) -> String {
        let mut out = String::with_capacity(
            512 + self.hits.len() * 128
                + self.buckets.len() * 64
                + self.stats_rows.len() * 96
                + self.timeline.len() * 64
                + self.errors.len() * 64,
        );
        let trunc_tag = if self.truncated { " [truncated]" } else { "" };
        let dist_tag = if self.distributed {
            format!(" [distributed: {} workers]", self.workers_queried)
        } else {
            String::new()
        };
        let err_tag = if self.file_errors > 0 {
            format!(" file_errors={}", self.file_errors)
        } else {
            String::new()
        };
        let _ = writeln!(
            out,
            "Cold Lake Search: matched={} returned={} scanned_rows={} files={} (pruned={}) bytes_read={}{err_tag} elapsed={}ms{dist_tag}{trunc_tag}",
            self.rows_matched,
            self.total_hits_returned,
            self.rows_scanned,
            self.files_scanned,
            self.files_pruned,
            self.bytes_read,
            self.elapsed_ms,
        );

        render_buckets_table(&mut out, &self.buckets);
        render_stats_table(&mut out, &self.stats_rows);
        render_timeline_table(&mut out, &self.timeline);
        render_hits_table(&mut out, &self.hits);
        if !self.errors.is_empty() {
            let _ = writeln!(out, "\nFile errors ({} total):", self.file_errors);
            for e in &self.errors {
                let _ = writeln!(out, "  - {}", sanitize_table_cell(e, 200));
            }
        }
        out
    }
}

fn write_json_f64(out: &mut String, val: f64) {
    if val.is_finite() {
        let _ = write!(out, "{val}");
    } else {
        out.push_str("null");
    }
}

fn write_hit_json(out: &mut String, hit: &SearchHit) {
    out.push_str("{\"signal\":");
    push_json_str(out, &hit.signal);
    let _ = write!(
        out,
        ",\"timestamp_ns\":{},\"service_name\":",
        hit.timestamp_ns
    );
    push_json_str(out, &hit.service_name);
    let _ = write!(
        out,
        ",\"severity_number\":{},\"severity_text\":",
        hit.severity_number
    );
    push_json_str(out, &hit.severity_text);
    out.push_str(",\"trace_id\":");
    push_json_str(out, &hit.trace_id);
    out.push_str(",\"span_id\":");
    push_json_str(out, &hit.span_id);
    out.push_str(",\"span_name\":");
    push_json_str(out, &hit.span_name);
    let _ = write!(
        out,
        ",\"duration_ns\":{},\"status_code\":{},\"body\":",
        hit.duration_ns, hit.status_code
    );
    push_json_str(out, &hit.body);
    out.push_str(",\"metric_name\":");
    push_json_str(out, &hit.metric_name);
    out.push_str(",\"metric_value\":");
    match hit.metric_value {
        Some(v) => write_json_f64(out, v),
        None => out.push_str("null"),
    }
    out.push_str(",\"attributes_json\":");
    push_json_str(out, &hit.attributes_json);
    out.push_str(",\"source_file\":");
    push_json_str(out, &hit.source_file);
    out.push('}');
}

fn write_stats_row_json(out: &mut String, row: &StatsRow) {
    out.push_str("{\"group_keys\":{");
    for (i, (k, v)) in row.group_keys.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(out, k);
        out.push(':');
        push_json_str(out, v);
    }
    out.push_str("},\"values\":{");
    for (i, (k, v)) in row.values.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(out, k);
        out.push(':');
        write_json_f64(out, *v);
    }
    let _ = write!(out, "}},\"count\":{}", row.count);
    if !row.value_counts.is_empty() {
        out.push_str(",\"value_counts\":{");
        for (i, ((k, _), n)) in row.values.iter().zip(&row.value_counts).enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_json_str(out, k);
            let _ = write!(out, ":{n}");
        }
        out.push('}');
    }
    out.push('}');
}

fn render_buckets_table(out: &mut String, buckets: &[SearchBucket]) {
    if buckets.is_empty() {
        return;
    }
    let _ = writeln!(out, "\nAggregations ({} buckets):", buckets.len());
    let _ = writeln!(
        out,
        "{:<28} {:>10}  {:<21}  {:<21}",
        "KEY", "COUNT", "MIN_TS_NS", "MAX_TS_NS"
    );
    let _ = writeln!(out, "{}", "-".repeat(86));
    for b in buckets {
        let key = sanitize_table_cell(&b.key, 28);
        let _ = writeln!(
            out,
            "{key:<28} {:>10}  {:<21}  {:<21}",
            b.count, b.min_ts_ns, b.max_ts_ns
        );
    }
}

fn render_stats_table(out: &mut String, rows: &[StatsRow]) {
    if rows.is_empty() {
        return;
    }
    let _ = writeln!(out, "\nStats ({} rows):", rows.len());
    for row in rows {
        let group_part = if row.group_keys.is_empty() {
            "all".to_owned()
        } else {
            row.group_keys
                .iter()
                .map(|(k, v)| format!("{k}={}", sanitize_table_cell(v, 24)))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let vals_part = row
            .values
            .iter()
            .map(|(k, v)| format!("{k}={v:.3}"))
            .collect::<Vec<_>>()
            .join("  ");
        let _ = writeln!(
            out,
            "  {group_part:<28}  count={:<8}  {vals_part}",
            row.count
        );
    }
}

fn render_timeline_table(out: &mut String, timeline: &[TimechartBucket]) {
    if timeline.is_empty() {
        return;
    }
    let _ = writeln!(out, "\nTimechart ({} buckets):", timeline.len());
    let _ = writeln!(
        out,
        "{:<20}  {:<20}  {:>10}  {:>14}",
        "TIMESTAMP_UTC", "SERIES", "COUNT", "VALUE"
    );
    let _ = writeln!(out, "{}", "-".repeat(70));
    for tb in timeline {
        let ts = format_utc_timestamp(tb.bucket_start_ns);
        let series = sanitize_table_cell(&tb.series, 20);
        let _ = writeln!(
            out,
            "{ts:<20}  {series:<20}  {:>10}  {:>14.3}",
            tb.count, tb.value
        );
    }
}

fn render_hits_table(out: &mut String, hits: &[SearchHit]) {
    if hits.is_empty() {
        let _ = writeln!(out, "\nNo matching hits returned.");
        return;
    }
    let _ = writeln!(out, "\nHits ({} shown):", hits.len());
    let _ = writeln!(
        out,
        "{:<7}  {:<20}  {:<16}  {:<14}  {:<16}  DETAIL",
        "SIGNAL", "TIMESTAMP_UTC", "SERVICE", "SEV/STATUS", "TRACE_ID"
    );
    let _ = writeln!(out, "{}", "-".repeat(97));
    for hit in hits {
        let ts = format_utc_timestamp(hit.timestamp_ns);
        let svc = sanitize_table_cell(
            if hit.service_name.is_empty() {
                "-"
            } else {
                &hit.service_name
            },
            16,
        );
        let tid = if hit.trace_id.is_empty() {
            "-".to_owned()
        } else {
            sanitize_table_cell(&hit.trace_id, 16)
        };
        let (level_col, detail) = format_hit_level_and_detail(hit);
        let _ = writeln!(
            out,
            "{:<7}  {ts:<20}  {svc:<16}  {level_col:<14}  {tid:<16}  {detail}",
            hit.signal
        );
    }
}

fn format_hit_level_and_detail(hit: &SearchHit) -> (String, String) {
    let level_col = if hit.signal == "traces" {
        let st = status_code_label(hit.status_code);
        let dur = format_duration_human(hit.duration_ns);
        sanitize_table_cell(&format!("{st} {dur}"), 14)
    } else if hit.signal == "metrics" {
        let kind = if hit.severity_text.is_empty() {
            "METRIC"
        } else {
            &hit.severity_text
        };
        sanitize_table_cell(kind, 14)
    } else {
        let sev = if hit.severity_text.is_empty() {
            if hit.severity_number > 0 {
                severity_num_to_text(hit.severity_number)
            } else {
                "UNSET"
            }
        } else {
            &hit.severity_text
        };
        sanitize_table_cell(sev, 14)
    };
    let detail_raw: Cow<'_, str> = if hit.signal == "traces" {
        Cow::Borrowed(&hit.span_name)
    } else if hit.signal == "metrics" {
        if !hit.body.is_empty() {
            Cow::Borrowed(&hit.body)
        } else if let Some(val) = hit.metric_value {
            if hit.attributes_json.is_empty() || hit.attributes_json == "{}" {
                Cow::Owned(format!("{}={val}", hit.metric_name))
            } else {
                Cow::Owned(format!("{}={val} {}", hit.metric_name, hit.attributes_json))
            }
        } else {
            Cow::Borrowed(&hit.metric_name)
        }
    } else {
        Cow::Borrowed(&hit.body)
    };
    (level_col, sanitize_table_cell(detail_raw.as_ref(), 120))
}

/// Lock-free Prometheus telemetry counters for Cold Lake search execution.
#[derive(Debug, Default)]
pub struct SearchMetrics {
    pub queries: AtomicU64,
    pub files_scanned: AtomicU64,
    pub files_pruned: AtomicU64,
    pub bytes_read: AtomicU64,
    pub rows_scanned: AtomicU64,
    pub rows_matched: AtomicU64,
    pub file_errors: AtomicU64,
    pub errors: AtomicU64,
}

impl SearchMetrics {
    /// Record counters from a completed [`SearchReport`].
    pub fn record_report(&self, report: &SearchReport) {
        self.queries.fetch_add(1, Ordering::Relaxed);
        self.files_scanned
            .fetch_add(report.files_scanned, Ordering::Relaxed);
        self.files_pruned
            .fetch_add(report.files_pruned, Ordering::Relaxed);
        self.bytes_read
            .fetch_add(report.bytes_read, Ordering::Relaxed);
        self.rows_scanned
            .fetch_add(report.rows_scanned, Ordering::Relaxed);
        self.rows_matched
            .fetch_add(report.rows_matched, Ordering::Relaxed);
        self.file_errors
            .fetch_add(report.file_errors, Ordering::Relaxed);
    }

    /// Record a failed search query.
    pub fn record_error(&self) {
        self.errors.fetch_add(1, Ordering::Relaxed);
    }

    /// Render Prometheus exposition lines for Cold Lake search metrics.
    pub fn render_prometheus(&self, out: &mut String) {
        let items: [(&str, &AtomicU64); 8] = [
            ("hallow_search_queries_total", &self.queries),
            ("hallow_search_files_scanned_total", &self.files_scanned),
            ("hallow_search_files_pruned_total", &self.files_pruned),
            ("hallow_search_bytes_read_total", &self.bytes_read),
            ("hallow_search_rows_scanned_total", &self.rows_scanned),
            ("hallow_search_rows_matched_total", &self.rows_matched),
            ("hallow_search_file_errors_total", &self.file_errors),
            ("hallow_search_errors_total", &self.errors),
        ];
        for (name, atom) in items {
            let _ = writeln!(out, "{name} {}", atom.load(Ordering::Relaxed));
        }
    }
}

/// Parse a [`SearchRequest`] from either JSON (auto-detected by leading `{`) or TOML.
///
/// # Errors
/// Returns a diagnostic error string on empty input, invalid JSON/TOML syntax, wrong field types,
/// or unknown fields.
pub fn parse_search_request(raw: &str) -> Result<SearchRequest, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("search request body must not be empty".to_owned());
    }
    if trimmed.starts_with('{') {
        parse_search_request_json(trimmed)
    } else {
        toml::from_str::<SearchRequest>(trimmed).map_err(|e| format!("invalid search TOML: {e}"))
    }
}

fn parse_search_request_json(raw: &str) -> Result<SearchRequest, String> {
    let bytes = raw.as_bytes();
    let mut check_pos = 0usize;
    let Some((_, end_pos)) = mini_json::skip_value(bytes, &mut check_pos, 0) else {
        return Err("invalid search JSON object".to_owned());
    };
    if !bytes[end_pos..].trim_ascii().is_empty() {
        return Err("unexpected trailing tokens after search JSON object".to_owned());
    }

    let mut req = SearchRequest::default();
    let mut err: Option<String> = None;

    let ok = mini_json::for_each_object_field(bytes, |k, v| {
        if err.is_some() {
            return;
        }
        match k {
            "source" => parse_json_string_into(k, v, &mut req.source, &mut err),
            "region" => parse_json_string_into(k, v, &mut req.region, &mut err),
            "endpoint" => parse_json_string_into(k, v, &mut req.endpoint, &mut err),
            "signal" => parse_json_string_into(k, v, &mut req.signal, &mut err),
            "service" => parse_json_string_into(k, v, &mut req.service, &mut err),
            "trace_id_hex" => parse_json_string_into(k, v, &mut req.trace_id_hex, &mut err),
            "body_regex" => parse_json_string_into(k, v, &mut req.body_regex, &mut err),
            "word" => parse_json_string_into(k, v, &mut req.word, &mut err),
            "group_by" => parse_json_string_into(k, v, &mut req.group_by, &mut err),
            "query" => parse_json_string_into(k, v, &mut req.query, &mut err),
            "files" => parse_json_string_array(k, v, &mut req.files, &mut err),
            "allow_http" => parse_json_bool(k, v, &mut req.allow_http, &mut err),
            "distributed" => parse_json_bool(k, v, &mut req.distributed, &mut err),
            "from_ns" => parse_json_opt_u64(k, v, &mut req.from_ns, &mut err),
            "to_ns" => parse_json_opt_u64(k, v, &mut req.to_ns, &mut err),
            "min_severity" => parse_json_u8(k, v, &mut req.min_severity, &mut err),
            "limit" => parse_json_usize(k, v, &mut req.limit, &mut err),
            "offset" => parse_json_usize(k, v, &mut req.offset, &mut err),
            "top_k" => parse_json_usize(k, v, &mut req.top_k, &mut err),
            "max_files" => parse_json_usize(k, v, &mut req.max_files, &mut err),
            other => err = Some(format!("unknown field '{other}' in search JSON")),
        }
    });

    if !ok {
        return Err("invalid search JSON object".to_owned());
    }
    if let Some(msg) = err {
        return Err(msg);
    }
    Ok(req)
}

fn parse_json_bool(field: &str, v: &[u8], dst: &mut bool, err: &mut Option<String>) {
    match v {
        b"true" => *dst = true,
        b"false" | b"null" => *dst = false,
        _ => *err = Some(format!("field '{field}' must be a JSON boolean")),
    }
}

fn parse_json_string_array(field: &str, v: &[u8], dst: &mut Vec<String>, err: &mut Option<String>) {
    if v == b"null" {
        dst.clear();
        return;
    }
    let mut items = Vec::new();
    let mut bad_item = false;
    let ok = mini_json::for_each_array_item(v, |item| {
        if item.starts_with(b"\"") {
            items.push(mini_json::value_as_string(item));
        } else {
            bad_item = true;
        }
    });
    if !ok || bad_item {
        *err = Some(format!("field '{field}' must be a JSON array of strings"));
        return;
    }
    *dst = items;
}

fn parse_json_u64_val(field: &str, v: &[u8], err: &mut Option<String>) -> u64 {
    if v == b"null" {
        return 0;
    }
    if let Some(n) = std::str::from_utf8(v)
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
    {
        n
    } else {
        *err = Some(format!("invalid u64 for field '{field}'"));
        0
    }
}

fn parse_json_opt_f64(field: &str, v: &[u8], err: &mut Option<String>) -> Option<f64> {
    if v == b"null" {
        return None;
    }
    if let Some(n) = std::str::from_utf8(v)
        .ok()
        .and_then(|s| s.parse::<f64>().ok())
        .filter(|n| n.is_finite())
    {
        Some(n)
    } else {
        *err = Some(format!("invalid f64 for field '{field}'"));
        None
    }
}

fn parse_report_hits_json(v: &[u8], err: &mut Option<String>) -> Vec<SearchHit> {
    if v == b"null" {
        return Vec::new();
    }
    let mut hits = Vec::new();
    let ok = mini_json::for_each_array_item(v, |item| {
        if err.is_some() {
            return;
        }
        let mut hit = SearchHit::default();
        let item_ok = mini_json::for_each_object_field(item, |k, val| {
            if err.is_some() {
                return;
            }
            match k {
                "signal" => parse_json_string_into(k, val, &mut hit.signal, err),
                "timestamp_ns" => hit.timestamp_ns = parse_json_u64_val(k, val, err),
                "service_name" => parse_json_string_into(k, val, &mut hit.service_name, err),
                "severity_number" => parse_json_u8(k, val, &mut hit.severity_number, err),
                "severity_text" => parse_json_string_into(k, val, &mut hit.severity_text, err),
                "trace_id" => parse_json_string_into(k, val, &mut hit.trace_id, err),
                "span_id" => parse_json_string_into(k, val, &mut hit.span_id, err),
                "span_name" => parse_json_string_into(k, val, &mut hit.span_name, err),
                "duration_ns" => hit.duration_ns = parse_json_u64_val(k, val, err),
                "status_code" => parse_json_u8(k, val, &mut hit.status_code, err),
                "body" => parse_json_string_into(k, val, &mut hit.body, err),
                "metric_name" => parse_json_string_into(k, val, &mut hit.metric_name, err),
                "metric_value" => hit.metric_value = parse_json_opt_f64(k, val, err),
                "attributes_json" => {
                    parse_json_string_into(k, val, &mut hit.attributes_json, err);
                }
                "source_file" => parse_json_string_into(k, val, &mut hit.source_file, err),
                _ => {}
            }
        });
        if !item_ok && err.is_none() {
            *err = Some("invalid hit object in search report JSON".to_owned());
            return;
        }
        hits.push(hit);
    });
    if !ok && err.is_none() {
        *err = Some("field 'hits' must be a JSON array".to_owned());
    }
    hits
}

fn parse_report_buckets_json(v: &[u8], err: &mut Option<String>) -> Vec<SearchBucket> {
    if v == b"null" {
        return Vec::new();
    }
    let mut buckets = Vec::new();
    let ok = mini_json::for_each_array_item(v, |item| {
        if err.is_some() {
            return;
        }
        let mut b = SearchBucket::default();
        let item_ok = mini_json::for_each_object_field(item, |k, val| {
            if err.is_some() {
                return;
            }
            match k {
                "key" => parse_json_string_into(k, val, &mut b.key, err),
                "count" => b.count = parse_json_u64_val(k, val, err),
                "min_ts_ns" => b.min_ts_ns = parse_json_u64_val(k, val, err),
                "max_ts_ns" => b.max_ts_ns = parse_json_u64_val(k, val, err),
                _ => {}
            }
        });
        if !item_ok && err.is_none() {
            *err = Some("invalid bucket object in search report JSON".to_owned());
            return;
        }
        buckets.push(b);
    });
    if !ok && err.is_none() {
        *err = Some("field 'buckets' must be a JSON array".to_owned());
    }
    buckets
}

fn parse_report_stats_json(v: &[u8], err: &mut Option<String>) -> Vec<StatsRow> {
    if v == b"null" {
        return Vec::new();
    }
    let mut rows = Vec::new();
    let ok = mini_json::for_each_array_item(v, |item| {
        if err.is_some() {
            return;
        }
        let mut row = StatsRow::default();
        let mut value_counts: Vec<(String, u64)> = Vec::new();
        let item_ok = mini_json::for_each_object_field(item, |k, val| {
            if err.is_some() {
                return;
            }
            match k {
                "count" => row.count = parse_json_u64_val(k, val, err),
                "group_keys" => {
                    let g_ok = mini_json::for_each_object_field(val, |gk, gv| {
                        if err.is_some() {
                            return;
                        }
                        let mut s = String::new();
                        parse_json_string_into(gk, gv, &mut s, err);
                        row.group_keys.push((gk.to_owned(), s));
                    });
                    if !g_ok && err.is_none() {
                        *err = Some("invalid 'group_keys' object in stats_rows".to_owned());
                    }
                }
                "values" => {
                    let v_ok = mini_json::for_each_object_field(val, |vk, vv| {
                        if err.is_some() {
                            return;
                        }
                        let num = parse_json_opt_f64(vk, vv, err).unwrap_or(0.0);
                        row.values.push((vk.to_owned(), num));
                    });
                    if !v_ok && err.is_none() {
                        *err = Some("invalid 'values' object in stats_rows".to_owned());
                    }
                }
                "value_counts" => {
                    let c_ok = mini_json::for_each_object_field(val, |ck, cv| {
                        value_counts.push((ck.to_owned(), parse_json_u64_val(ck, cv, err)));
                    });
                    if !c_ok && err.is_none() {
                        *err = Some("invalid 'value_counts' object in stats_rows".to_owned());
                    }
                }
                _ => {}
            }
        });
        if !item_ok && err.is_none() {
            *err = Some("invalid stats_row object in search report JSON".to_owned());
            return;
        }
        let counts = row.values.iter().map(|(name, _)| {
            let known = value_counts.iter().find(|(k, _)| k == name);
            known.map_or(row.count, |(_, n)| *n)
        });
        let counts = counts.collect();
        row.set_value_counts(counts);
        rows.push(row);
    });
    if !ok && err.is_none() {
        *err = Some("field 'stats_rows' must be a JSON array".to_owned());
    }
    rows
}

fn parse_report_timeline_json(v: &[u8], err: &mut Option<String>) -> Vec<TimechartBucket> {
    if v == b"null" {
        return Vec::new();
    }
    let mut timeline = Vec::new();
    let ok = mini_json::for_each_array_item(v, |item| {
        if err.is_some() {
            return;
        }
        let mut tb = TimechartBucket::default();
        let item_ok = mini_json::for_each_object_field(item, |k, val| {
            if err.is_some() {
                return;
            }
            match k {
                "bucket_start_ns" => tb.bucket_start_ns = parse_json_u64_val(k, val, err),
                "series" => parse_json_string_into(k, val, &mut tb.series, err),
                "count" => tb.count = parse_json_u64_val(k, val, err),
                "value" => tb.value = parse_json_opt_f64(k, val, err).unwrap_or(0.0),
                "value_count" => parse_json_opt_u64(k, val, &mut tb.value_count, err),
                _ => {}
            }
        });
        if !item_ok && err.is_none() {
            *err = Some("invalid timechart bucket object in search report JSON".to_owned());
            return;
        }
        timeline.push(tb);
    });
    if !ok && err.is_none() {
        *err = Some("field 'timeline' must be a JSON array".to_owned());
    }
    timeline
}

fn parse_json_string_into(field: &str, v: &[u8], dst: &mut String, err: &mut Option<String>) {
    if v == b"null" {
        return;
    }
    if v.starts_with(b"\"") {
        *dst = mini_json::value_as_string(v);
    } else {
        *err = Some(format!("field '{field}' must be a JSON string"));
    }
}

fn parse_json_opt_u64(field: &str, v: &[u8], dst: &mut Option<u64>, err: &mut Option<String>) {
    if v == b"null" {
        *dst = None;
        return;
    }
    let text = if v.starts_with(b"\"") {
        let s = mini_json::value_as_string(v);
        if s.is_empty() {
            *dst = None;
            return;
        }
        Cow::Owned(s)
    } else if let Ok(s) = std::str::from_utf8(v) {
        Cow::Borrowed(s)
    } else {
        *err = Some(format!("field '{field}' must be an unsigned integer"));
        return;
    };
    match text.parse::<u64>() {
        Ok(n) => *dst = Some(n),
        Err(_) => *err = Some(format!("invalid unsigned integer for field '{field}'")),
    }
}

fn parse_json_u8(field: &str, v: &[u8], dst: &mut u8, err: &mut Option<String>) {
    if v == b"null" {
        return;
    }
    match std::str::from_utf8(v)
        .ok()
        .and_then(|s| s.parse::<u8>().ok())
    {
        Some(n) => *dst = n,
        None => *err = Some(format!("invalid u8 for field '{field}'")),
    }
}

fn parse_json_usize(field: &str, v: &[u8], dst: &mut usize, err: &mut Option<String>) {
    if v == b"null" {
        return;
    }
    match std::str::from_utf8(v)
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
    {
        Some(n) => *dst = n,
        None => *err = Some(format!("invalid usize for field '{field}'")),
    }
}

/// Execute a Cold Lake search-in-place query against `req.source`.
///
/// # Errors
/// Returns a diagnostic error string on invalid request parameters or unreachable/invalid storage.
pub async fn execute_search(req: &SearchRequest) -> Result<SearchReport, String> {
    execute_search_with_config(req, &SearchConfig::default(), None).await
}

/// Execute a Cold Lake search-in-place query and update optional [`SearchMetrics`] counters.
///
/// # Errors
/// Returns a diagnostic error string on invalid request parameters or unreachable/invalid storage.
pub async fn execute_search_with_metrics(
    req: &SearchRequest,
    metrics: Option<&SearchMetrics>,
) -> Result<SearchReport, String> {
    execute_search_with_config(req, &SearchConfig::default(), metrics).await
}

/// Execute a Cold Lake search-in-place query with explicit [`SearchConfig`] concurrency/memory
/// controls and optional [`SearchMetrics`] counters.
///
/// # Errors
/// Returns a diagnostic error string on invalid request parameters or unreachable/invalid storage.
pub async fn execute_search_with_config(
    req: &SearchRequest,
    cfg: &SearchConfig,
    metrics: Option<&SearchMetrics>,
) -> Result<SearchReport, String> {
    execute_search_with_config_and_cache(req, cfg, None, metrics).await
}

/// Execute a Cold Lake search-in-place query with explicit [`SearchConfig`], optional shared
/// [`DiskRangeCache`] (reused across concurrent HTTP queries), and optional [`SearchMetrics`].
///
/// # Errors
/// Returns a diagnostic error string on invalid request parameters or unreachable/invalid storage.
pub async fn execute_search_with_config_and_cache(
    req: &SearchRequest,
    cfg: &SearchConfig,
    shared_cache: Option<Arc<DiskRangeCache>>,
    metrics: Option<&SearchMetrics>,
) -> Result<SearchReport, String> {
    let cache = match shared_cache {
        Some(c) => Some(c),
        None if !cfg.cache_dir.trim().is_empty() => Some(Arc::new(DiskRangeCache::open(
            cfg.cache_dir.trim(),
            cfg.cache_max_bytes.as_u64(),
        )?)),
        None => None,
    };
    match execute_search_inner(req, cfg, cache).await {
        Ok(report) => {
            if let Some(m) = metrics {
                m.record_report(&report);
            }
            Ok(report)
        }
        Err(e) => {
            if let Some(m) = metrics {
                m.record_error();
            }
            Err(e)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SearchSignal {
    Logs,
    Traces,
    Metrics,
    All,
}

impl SearchSignal {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "logs" => Ok(Self::Logs),
            "traces" => Ok(Self::Traces),
            "metrics" => Ok(Self::Metrics),
            "all" => Ok(Self::All),
            other => Err(format!(
                "unsupported search signal '{other}' (expected 'logs', 'traces', 'metrics', or 'all')"
            )),
        }
    }

    const fn matches_logs(self) -> bool {
        matches!(self, Self::Logs | Self::All)
    }

    const fn matches_traces(self) -> bool {
        matches!(self, Self::Traces | Self::All)
    }

    const fn matches_metrics(self) -> bool {
        matches!(self, Self::Metrics | Self::All)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GroupBy {
    None,
    Service,
    Severity,
    Hour,
    SpanName,
    Status,
    Metric,
}

impl GroupBy {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" => Ok(Self::None),
            "service" => Ok(Self::Service),
            "severity" => Ok(Self::Severity),
            "hour" => Ok(Self::Hour),
            "span_name" => Ok(Self::SpanName),
            "status" => Ok(Self::Status),
            "metric" => Ok(Self::Metric),
            other => Err(format!(
                "unsupported search group_by '{other}' (expected '', 'service', 'severity', 'hour', 'span_name', 'status', or 'metric')"
            )),
        }
    }

    fn key_for_log(self, ts_ns: u64, service: &str, sev_num: u8, sev_text: &str) -> Option<String> {
        match self {
            Self::None => None,
            Self::Service => Some(if service.is_empty() {
                "unknown".to_owned()
            } else {
                service.to_owned()
            }),
            Self::Severity => Some(severity_bucket_key(sev_num, sev_text)),
            Self::Hour => Some(format_utc_hour(ts_ns)),
            Self::SpanName | Self::Metric => Some("(none)".to_owned()),
            Self::Status => Some(status_code_label(0).to_owned()),
        }
    }

    fn key_for_trace(
        self,
        ts_ns: u64,
        service: &str,
        span_name: &str,
        status_code: u8,
    ) -> Option<String> {
        match self {
            Self::None => None,
            Self::Service => Some(if service.is_empty() {
                "unknown".to_owned()
            } else {
                service.to_owned()
            }),
            Self::Severity => Some("UNSET".to_owned()),
            Self::Hour => Some(format_utc_hour(ts_ns)),
            Self::SpanName => Some(if span_name.is_empty() {
                "(none)".to_owned()
            } else {
                span_name.to_owned()
            }),
            Self::Status => Some(status_code_label(status_code).to_owned()),
            Self::Metric => Some("(none)".to_owned()),
        }
    }

    fn key_for_metric(self, ts_ns: u64, service: &str, metric_name: &str) -> Option<String> {
        match self {
            Self::None => None,
            Self::Service => Some(if service.is_empty() {
                "unknown".to_owned()
            } else {
                service.to_owned()
            }),
            Self::Severity => Some("UNSET".to_owned()),
            Self::Hour => Some(format_utc_hour(ts_ns)),
            Self::SpanName => Some("(none)".to_owned()),
            Self::Status => Some(status_code_label(0).to_owned()),
            Self::Metric => Some(if metric_name.is_empty() {
                "(none)".to_owned()
            } else {
                metric_name.to_owned()
            }),
        }
    }
}

/// Parsed filter predicates from stage 0 of a Pipe Query Language expression.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PipeFilterSpec {
    pub signal: Option<String>,
    pub service: Option<String>,
    pub trace_id_hex: Option<String>,
    pub min_severity: Option<u8>,
    pub body_regex: Option<String>,
    pub extra_body_regexes: Vec<String>,
    pub words: Vec<String>,
}

/// Numeric row field supported by `| stats` and `| timechart` aggregations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MetricField {
    DurationMs,
    DurationNs,
    MetricValue,
    SeverityNumber,
    BodyBytes,
    TimestampNs,
}

impl MetricField {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "duration_ms" => Ok(Self::DurationMs),
            "duration_ns" => Ok(Self::DurationNs),
            "metric_value" => Ok(Self::MetricValue),
            "severity_number" => Ok(Self::SeverityNumber),
            "body_bytes" => Ok(Self::BodyBytes),
            "timestamp_ns" => Ok(Self::TimestampNs),
            other => Err(format!(
                "unsupported aggregation field '{other}' (expected duration_ms, duration_ns, metric_value, severity_number, body_bytes, or timestamp_ns)"
            )),
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::DurationMs => "duration_ms",
            Self::DurationNs => "duration_ns",
            Self::MetricValue => "metric_value",
            Self::SeverityNumber => "severity_number",
            Self::BodyBytes => "body_bytes",
            Self::TimestampNs => "timestamp_ns",
        }
    }

    #[allow(clippy::cast_precision_loss)]
    fn extract(self, row: &MatchedRowRef<'_>) -> Option<f64> {
        match self {
            Self::DurationMs => (row.signal == "traces" || row.duration_ns > 0)
                .then(|| row.duration_ns as f64 / 1_000_000.0),
            Self::DurationNs => {
                (row.signal == "traces" || row.duration_ns > 0).then_some(row.duration_ns as f64)
            }
            Self::MetricValue => row.metric_value.filter(|v| v.is_finite()),
            Self::SeverityNumber => (row.signal == "logs" || row.severity_number > 0)
                .then(|| f64::from(row.severity_number)),
            Self::BodyBytes => Some(row.body_bytes as f64),
            Self::TimestampNs => Some(row.timestamp_ns as f64),
        }
    }
}

/// Supported aggregation functions in `| stats` and `| timechart`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AggFunc {
    Count,
    Sum(MetricField),
    Avg(MetricField),
    Min(MetricField),
    Max(MetricField),
    P50(MetricField),
    P95(MetricField),
    P99(MetricField),
}

impl AggFunc {
    const fn field(self) -> Option<MetricField> {
        match self {
            Self::Count => None,
            Self::Sum(f)
            | Self::Avg(f)
            | Self::Min(f)
            | Self::Max(f)
            | Self::P50(f)
            | Self::P95(f)
            | Self::P99(f) => Some(f),
        }
    }

    const fn needs_reservoir(self) -> bool {
        matches!(self, Self::P50(_) | Self::P95(_) | Self::P99(_))
    }
}

/// Single aggregation expression and its output column alias.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AggSpec {
    pub func: AggFunc,
    pub alias: String,
}

/// Grouping dimension supported in `| stats ... by <dim>` and `| timechart ... by <dim>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PipeDimension {
    Service,
    Severity,
    Hour,
    SpanName,
    Status,
    Metric,
    Signal,
}

impl PipeDimension {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "service" | "service_name" => Ok(Self::Service),
            "severity" => Ok(Self::Severity),
            "hour" => Ok(Self::Hour),
            "span_name" => Ok(Self::SpanName),
            "status" => Ok(Self::Status),
            "metric" | "metric_name" => Ok(Self::Metric),
            "signal" => Ok(Self::Signal),
            other => Err(format!(
                "unsupported pipe group_by dimension '{other}' (expected service, severity, hour, span_name, status, metric, or signal)"
            )),
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Service => "service",
            Self::Severity => "severity",
            Self::Hour => "hour",
            Self::SpanName => "span_name",
            Self::Status => "status",
            Self::Metric => "metric",
            Self::Signal => "signal",
        }
    }

    fn extract(self, row: &MatchedRowRef<'_>) -> String {
        match self {
            Self::Service => {
                if row.service_name.is_empty() {
                    "unknown".to_owned()
                } else {
                    row.service_name.to_owned()
                }
            }
            Self::Severity => {
                if row.signal == "logs" {
                    severity_bucket_key(row.severity_number, row.severity_text)
                } else {
                    "UNSET".to_owned()
                }
            }
            Self::Hour => format_utc_hour(row.timestamp_ns),
            Self::SpanName => {
                if row.span_name.is_empty() {
                    "(none)".to_owned()
                } else {
                    row.span_name.to_owned()
                }
            }
            Self::Status => status_code_label(row.status_code).to_owned(),
            Self::Metric => {
                if row.metric_name.is_empty() {
                    "(none)".to_owned()
                } else {
                    row.metric_name.to_owned()
                }
            }
            Self::Signal => row.signal.to_owned(),
        }
    }
}

/// Parsed `| stats <aggs> [by <dims>]` pipe stage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatsStage {
    pub aggs: Vec<AggSpec>,
    pub group_by: Vec<PipeDimension>,
}

/// Parsed `| timechart [span=<dur>] [<agg>] [by <dim>]` pipe stage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimechartStage {
    pub span_ns: u64,
    pub agg: AggSpec,
    pub group_by: Option<PipeDimension>,
}

/// Parsed `| sort [-|+]<field>` pipe stage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SortStage {
    pub field: String,
    pub descending: bool,
}

/// Complete parsed representation of a Cold Lake Pipe Query Language expression.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedPipeQuery {
    pub filter: PipeFilterSpec,
    pub stats: Option<StatsStage>,
    pub timechart: Option<TimechartStage>,
    pub sort: Option<SortStage>,
    pub limit: Option<usize>,
}

/// Parse a Pipe Query Language expression (e.g., `service=api* severity>=ERROR | stats count(), p95(duration_ms) by service | sort -count | limit 10`).
///
/// # Errors
/// Returns a diagnostic error string on malformed quotes, invalid predicates, unsupported stages,
/// invalid durations/aggregations, or invalid sort/limit arguments.
pub fn parse_pipe_query(raw: &str) -> Result<ParsedPipeQuery, String> {
    if raw.trim().is_empty() {
        return Ok(ParsedPipeQuery::default());
    }
    let stages = split_pipe_stages(raw)?;
    let mut parsed = ParsedPipeQuery::default();
    if let Some(first) = stages.first()
        && !first.trim().is_empty()
    {
        parsed.filter = parse_pipe_filter_stage(first.trim())?;
    }
    for stage_raw in stages.iter().skip(1) {
        let trimmed = stage_raw.trim();
        if trimmed.is_empty() {
            return Err("empty pipe stage in query".to_owned());
        }
        let (cmd, rest) = split_first_word(trimmed);
        match cmd.to_ascii_lowercase().as_str() {
            "stats" => {
                if parsed.stats.is_some() {
                    return Err("duplicate 'stats' stage in pipe query".to_owned());
                }
                parsed.stats = Some(parse_stats_stage(rest)?);
            }
            "timechart" => {
                if parsed.timechart.is_some() {
                    return Err("duplicate 'timechart' stage in pipe query".to_owned());
                }
                parsed.timechart = Some(parse_timechart_stage(rest)?);
            }
            "sort" => {
                if parsed.sort.is_some() {
                    return Err("duplicate 'sort' stage in pipe query".to_owned());
                }
                parsed.sort = Some(parse_sort_stage(rest)?);
            }
            "limit" => {
                if parsed.limit.is_some() {
                    return Err("duplicate 'limit' stage in pipe query".to_owned());
                }
                parsed.limit = Some(parse_limit_stage(rest)?);
            }
            other => {
                return Err(format!(
                    "unknown pipe stage '{other}' (expected stats, timechart, sort, or limit)"
                ));
            }
        }
    }
    validate_sort_field(&parsed)?;
    Ok(parsed)
}

/// Remove any `| limit <N>` stage from a pipe query when fanning out shard requests to workers so
/// the Fleet Leader can apply the exact global limit after merging shard results.
#[cfg_attr(not(feature = "enterprise"), allow(dead_code))]
pub(crate) fn strip_pipe_limit_for_shard(query: &str) -> String {
    let Ok(stages) = split_pipe_stages(query) else {
        return query.to_owned();
    };
    if stages.len() <= 1 {
        return query.to_owned();
    }
    let mut kept = Vec::with_capacity(stages.len());
    kept.push(stages[0].trim());
    let mut removed = false;
    for stage in stages.iter().skip(1) {
        let trimmed = stage.trim();
        let (cmd, _) = split_first_word(trimmed);
        if cmd.eq_ignore_ascii_case("limit") {
            removed = true;
            continue;
        }
        kept.push(trimmed);
    }
    if !removed {
        return query.to_owned();
    }
    if kept.len() == 1 {
        kept[0].to_owned()
    } else {
        kept.join(" | ")
    }
}

/// Return the effective hit pagination limit for `req`, accounting for any non-stats `| limit <N>`.
#[cfg_attr(not(feature = "enterprise"), allow(dead_code))]
pub(crate) fn effective_hit_limit(req: &SearchRequest) -> usize {
    if !req.query.trim().is_empty()
        && let Ok(pipe) = parse_pipe_query(&req.query)
        && pipe.stats.is_none()
        && let Some(lim) = pipe.limit
    {
        return lim.clamp(1, MAX_LIMIT);
    }
    req.limit.clamp(1, MAX_LIMIT)
}

fn split_pipe_stages(raw: &str) -> Result<Vec<&str>, String> {
    let mut stages = Vec::new();
    let mut start = 0usize;
    let mut in_quote: Option<char> = None;
    let mut escaped = false;
    for (idx, ch) in raw.char_indices() {
        if let Some(q) = in_quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                in_quote = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' => in_quote = Some(ch),
            '|' => {
                stages.push(&raw[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if in_quote.is_some() {
        return Err("unterminated quoted string in pipe query".to_owned());
    }
    stages.push(&raw[start..]);
    Ok(stages)
}

fn split_first_word(s: &str) -> (&str, &str) {
    match s.find(char::is_whitespace) {
        Some(idx) => (&s[..idx], s[idx..].trim()),
        None => (s, ""),
    }
}

fn split_whitespace_quote_aware(input: &str) -> Vec<&str> {
    let mut tokens = Vec::new();
    let mut start: Option<usize> = None;
    let mut in_quote: Option<char> = None;
    let mut escaped = false;
    for (idx, ch) in input.char_indices() {
        if let Some(q) = in_quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == q {
                in_quote = None;
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            if start.is_none() {
                start = Some(idx);
            }
            in_quote = Some(ch);
        } else if ch.is_ascii_whitespace() {
            if let Some(s) = start.take() {
                tokens.push(&input[s..idx]);
            }
        } else if start.is_none() {
            start = Some(idx);
        }
    }
    if let Some(s) = start {
        tokens.push(&input[s..]);
    }
    tokens
}

fn unquote_pipe_value(raw: &str) -> String {
    let bytes = raw.as_bytes();
    if bytes.len() >= 2
        && ((bytes[0] == b'"' && bytes[bytes.len() - 1] == b'"')
            || (bytes[0] == b'\'' && bytes[bytes.len() - 1] == b'\''))
    {
        let quote = bytes[0] as char;
        let inner = &raw[1..raw.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\'
                && let Some(next) = chars.next()
            {
                match next {
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    '\\' => out.push('\\'),
                    q if q == quote => out.push(q),
                    other => {
                        out.push('\\');
                        out.push(other);
                    }
                }
            } else {
                out.push(c);
            }
        }
        return out;
    }
    raw.to_owned()
}

fn find_unquoted_predicate_op(tok: &str) -> Option<(&str, &str, &str)> {
    let bytes = tok.as_bytes();
    if matches!(bytes.first(), Some(b'"' | b'\'')) {
        return None;
    }
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'"' || b == b'\'' {
            return None;
        }
        if b == b'>' && bytes.get(i + 1) == Some(&b'=') {
            return Some((&tok[..i], ">=", &tok[i + 2..]));
        }
        if b == b'~' {
            return Some((&tok[..i], "~", &tok[i + 1..]));
        }
        if b == b'=' {
            return Some((&tok[..i], "=", &tok[i + 1..]));
        }
    }
    None
}

fn append_pipe_regex(filter: &mut PipeFilterSpec, pattern: String) -> Result<(), String> {
    if pattern.is_empty() {
        return Ok(());
    }
    let _ = Regex::new(&pattern).map_err(|e| format!("invalid pipe regex '{pattern}': {e}"))?;
    if filter.body_regex.is_none() {
        filter.body_regex = Some(pattern);
    } else {
        filter.extra_body_regexes.push(pattern);
    }
    Ok(())
}

fn parse_severity_threshold(raw: &str) -> Result<u8, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty severity threshold in pipe query".to_owned());
    }
    if let Ok(n) = trimmed.parse::<u8>() {
        return Ok(n);
    }
    match trimmed.to_ascii_uppercase().as_str() {
        "TRACE" => Ok(1),
        "DEBUG" => Ok(5),
        "INFO" => Ok(9),
        "WARN" | "WARNING" => Ok(13),
        "ERROR" | "ERR" => Ok(17),
        "FATAL" | "CRIT" | "CRITICAL" => Ok(21),
        other => Err(format!("invalid severity threshold '{other}'")),
    }
}

fn parse_pipe_filter_stage(stage: &str) -> Result<PipeFilterSpec, String> {
    let mut filter = PipeFilterSpec::default();
    for tok in split_whitespace_quote_aware(stage) {
        if let Some((key, op, raw_val)) = find_unquoted_predicate_op(tok) {
            let val = unquote_pipe_value(raw_val);
            match (key.to_ascii_lowercase().as_str(), op) {
                ("service" | "service_name", "=") => {
                    if val.trim().is_empty() {
                        return Err("service filter value must not be empty".to_owned());
                    }
                    filter.service = Some(val.trim().to_owned());
                }
                ("signal", "=") => {
                    let _ = SearchSignal::parse(&val)?;
                    filter.signal = Some(val.trim().to_ascii_lowercase());
                }
                ("trace_id" | "trace_id_hex", "=") => {
                    if val.trim().is_empty() {
                        return Err("trace_id filter value must not be empty".to_owned());
                    }
                    filter.trace_id_hex = Some(val.trim().to_ascii_lowercase());
                }
                ("severity" | "min_severity", ">=" | "=") => {
                    filter.min_severity = Some(parse_severity_threshold(&val)?);
                }
                ("word", "=") => {
                    if val.trim().is_empty() {
                        return Err("word filter value must not be empty".to_owned());
                    }
                    filter.words.push(val);
                }
                ("body" | "regex" | "body_regex", "~" | "=") => {
                    append_pipe_regex(&mut filter, val)?;
                }
                _ => {
                    return Err(format!("unsupported filter predicate '{tok}'"));
                }
            }
        } else {
            append_pipe_regex(&mut filter, unquote_pipe_value(tok))?;
        }
    }
    Ok(filter)
}

fn split_on_top_level_by(input: &str) -> (&str, Option<&str>) {
    let bytes = input.as_bytes();
    let mut depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            _ if depth == 0 && i + 2 <= bytes.len() => {
                let is_by = bytes[i..i + 2].eq_ignore_ascii_case(b"by");
                let prev_ws = i > 0 && bytes[i - 1].is_ascii_whitespace();
                let next_ws = i + 2 == bytes.len() || bytes[i + 2].is_ascii_whitespace();
                if is_by && prev_ws && next_ws {
                    return (input[..i].trim(), Some(input[i + 2..].trim()));
                }
            }
            _ => {}
        }
        i += 1;
    }
    (input.trim(), None)
}

fn split_top_level_commas(input: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    for (idx, ch) in input.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(input[start..idx].trim());
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(input[start..].trim());
    parts
}

fn parse_agg_spec(raw: &str) -> Result<AggSpec, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty aggregation expression".to_owned());
    }
    let Some(close_idx) = trimmed.rfind(')') else {
        return Err(format!(
            "invalid aggregation '{trimmed}' (expected func(field))"
        ));
    };
    let expr = trimmed[..=close_idx].trim();
    let tail = trimmed[close_idx + 1..].trim();
    let custom_alias = if tail.is_empty() {
        None
    } else {
        let (kw, alias_str) = split_first_word(tail);
        if !kw.eq_ignore_ascii_case("as")
            || alias_str.is_empty()
            || !alias_str
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(format!("invalid aggregation alias clause '{tail}'"));
        }
        Some(alias_str.to_owned())
    };

    let Some(open_idx) = expr.find('(') else {
        return Err(format!(
            "invalid aggregation '{expr}' (missing opening parenthesis)"
        ));
    };
    let fn_name = expr[..open_idx].trim().to_ascii_lowercase();
    let arg = expr[open_idx + 1..expr.len() - 1].trim();
    let (func, default_alias) = match fn_name.as_str() {
        "count" => {
            if !arg.is_empty() && arg != "*" {
                return Err(format!("count() does not accept argument '{arg}'"));
            }
            (AggFunc::Count, "count".to_owned())
        }
        "sum" => {
            let f = MetricField::parse(arg)?;
            (AggFunc::Sum(f), format!("sum_{}", f.as_str()))
        }
        "avg" => {
            let f = MetricField::parse(arg)?;
            (AggFunc::Avg(f), format!("avg_{}", f.as_str()))
        }
        "min" => {
            let f = MetricField::parse(arg)?;
            (AggFunc::Min(f), format!("min_{}", f.as_str()))
        }
        "max" => {
            let f = MetricField::parse(arg)?;
            (AggFunc::Max(f), format!("max_{}", f.as_str()))
        }
        "p50" => {
            let f = MetricField::parse(arg)?;
            (AggFunc::P50(f), format!("p50_{}", f.as_str()))
        }
        "p95" => {
            let f = MetricField::parse(arg)?;
            (AggFunc::P95(f), format!("p95_{}", f.as_str()))
        }
        "p99" => {
            let f = MetricField::parse(arg)?;
            (AggFunc::P99(f), format!("p99_{}", f.as_str()))
        }
        other => {
            return Err(format!(
                "unsupported aggregation function '{other}' (expected count, sum, avg, min, max, p50, p95, or p99)"
            ));
        }
    };
    Ok(AggSpec {
        func,
        alias: custom_alias.unwrap_or(default_alias),
    })
}

fn parse_stats_stage(rest: &str) -> Result<StatsStage, String> {
    if rest.trim().is_empty() {
        return Err("stats stage requires at least one aggregation".to_owned());
    }
    let (aggs_part, dims_opt) = split_on_top_level_by(rest);
    if aggs_part.is_empty() {
        return Err("stats stage requires at least one aggregation before 'by'".to_owned());
    }
    let mut aggs = Vec::new();
    for item in split_top_level_commas(aggs_part) {
        aggs.push(parse_agg_spec(item)?);
    }
    let mut group_by = Vec::new();
    if let Some(dims_str) = dims_opt {
        if dims_str.is_empty() {
            return Err("stats 'by' clause requires at least one dimension".to_owned());
        }
        for dim in split_top_level_commas(dims_str) {
            group_by.push(PipeDimension::parse(dim)?);
        }
    }
    Ok(StatsStage { aggs, group_by })
}

fn parse_timechart_span_ns(raw: &str) -> Result<u64, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "10s" => Ok(10_000_000_000),
        "30s" => Ok(30_000_000_000),
        "1m" => Ok(60_000_000_000),
        "5m" => Ok(300_000_000_000),
        "15m" => Ok(900_000_000_000),
        "30m" => Ok(1_800_000_000_000),
        "1h" => Ok(3_600_000_000_000),
        "6h" => Ok(21_600_000_000_000),
        "1d" => Ok(86_400_000_000_000),
        other => Err(format!(
            "unsupported timechart span '{other}' (expected 10s, 30s, 1m, 5m, 15m, 30m, 1h, 6h, or 1d)"
        )),
    }
}

fn parse_timechart_stage(rest: &str) -> Result<TimechartStage, String> {
    let (head, dim_opt) = split_on_top_level_by(rest);
    let group_by = match dim_opt {
        Some(dim_str) => {
            if dim_str.is_empty() {
                return Err("timechart 'by' clause requires a dimension".to_owned());
            }
            if dim_str.contains(',') {
                return Err("timechart 'by' supports a single series dimension".to_owned());
            }
            Some(PipeDimension::parse(dim_str)?)
        }
        None => None,
    };

    let mut span_ns = DEFAULT_TIMECHART_SPAN_NS;
    let mut agg_parts = Vec::new();
    for tok in head.split_whitespace() {
        if let Some(span_val) = tok
            .strip_prefix("span=")
            .or_else(|| tok.strip_prefix("SPAN="))
        {
            span_ns = parse_timechart_span_ns(span_val)?;
        } else {
            agg_parts.push(tok);
        }
    }
    let agg = if agg_parts.is_empty() {
        AggSpec {
            func: AggFunc::Count,
            alias: "count".to_owned(),
        }
    } else {
        parse_agg_spec(&agg_parts.join(" "))?
    };
    Ok(TimechartStage {
        span_ns,
        agg,
        group_by,
    })
}

fn parse_sort_stage(rest: &str) -> Result<SortStage, String> {
    let parts: Vec<&str> = rest.split_whitespace().collect();
    if parts.is_empty() || parts.len() > 2 {
        return Err("sort stage expects '[-|+]<field>'".to_owned());
    }
    let raw_field = parts[0];
    let (mut descending, field_str) = if let Some(f) = raw_field.strip_prefix('-') {
        (true, f)
    } else if let Some(f) = raw_field.strip_prefix('+') {
        (false, f)
    } else {
        (false, raw_field)
    };
    if let Some(dir) = parts.get(1) {
        if dir.eq_ignore_ascii_case("desc") {
            descending = true;
        } else if dir.eq_ignore_ascii_case("asc") {
            descending = false;
        } else {
            return Err(format!(
                "invalid sort direction '{dir}' (expected asc or desc)"
            ));
        }
    }
    if field_str.is_empty()
        || !field_str
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(format!("invalid sort field '{raw_field}'"));
    }
    Ok(SortStage {
        field: field_str.to_ascii_lowercase(),
        descending,
    })
}

fn parse_limit_stage(rest: &str) -> Result<usize, String> {
    let trimmed = rest.trim();
    let n = trimmed
        .parse::<usize>()
        .map_err(|_| format!("invalid limit '{trimmed}' (expected integer 1..={MAX_LIMIT})"))?;
    if n == 0 {
        return Err("limit must be at least 1".to_owned());
    }
    Ok(n.clamp(1, MAX_LIMIT))
}

fn is_valid_hit_sort_field(field: &str) -> bool {
    matches!(
        field,
        "count"
            | "timestamp"
            | "timestamp_ns"
            | "duration_ms"
            | "duration_ns"
            | "metric_value"
            | "service"
            | "service_name"
            | "severity"
            | "severity_number"
            | "span_name"
            | "status"
            | "status_code"
            | "metric"
            | "metric_name"
            | "signal"
            | "body_bytes"
    )
}

fn validate_sort_field(parsed: &ParsedPipeQuery) -> Result<(), String> {
    let Some(ref sort) = parsed.sort else {
        return Ok(());
    };
    if let Some(ref stats) = parsed.stats {
        let valid = sort.field == "count"
            || stats
                .aggs
                .iter()
                .any(|a| a.alias.eq_ignore_ascii_case(&sort.field))
            || stats
                .group_by
                .iter()
                .any(|d| d.as_str().eq_ignore_ascii_case(&sort.field));
        if !valid {
            return Err(format!("unknown stats sort field '{}'", sort.field));
        }
    } else if !is_valid_hit_sort_field(&sort.field) {
        return Err(format!("unknown sort field '{}'", sort.field));
    }
    Ok(())
}

struct MatchedRowRef<'a> {
    signal: &'a str,
    timestamp_ns: u64,
    service_name: &'a str,
    severity_number: u8,
    severity_text: &'a str,
    span_name: &'a str,
    duration_ns: u64,
    status_code: u8,
    body_bytes: usize,
    metric_name: &'a str,
    metric_value: Option<f64>,
}

struct CompiledSearchFilter {
    signal: SearchSignal,
    from_ns: Option<u64>,
    to_ns: Option<u64>,
    service: String,
    trace_id_hex: String,
    exact_trace_id_bytes: Option<[u8; 16]>,
    min_severity: u8,
    regex: Option<Regex>,
    pipe_regexes: Vec<Regex>,
    phrases: Vec<Phrase>,
    required_body_literals: Vec<String>,
    required_words: Vec<u64>,
    required_words_v2: Vec<u64>,
    group_by: GroupBy,
    limit: usize,
    offset: usize,
    top_k: usize,
    max_files: usize,
    pipe: ParsedPipeQuery,
}

impl CompiledSearchFilter {
    fn from_req(req: &SearchRequest) -> Result<Self, String> {
        req.validate()?;
        let pipe = if req.query.trim().is_empty() {
            ParsedPipeQuery::default()
        } else {
            parse_pipe_query(&req.query)?
        };
        let eff_signal = pipe.filter.signal.as_deref().unwrap_or(&req.signal);
        let signal = SearchSignal::parse(eff_signal)?;
        let group_by = GroupBy::parse(&req.group_by)?;
        let mut required_body_literals = Vec::new();
        let mut required_words = Vec::new();
        let mut required_words_v2 = Vec::new();
        let mut need = |pattern: &str| {
            let (needs, words_v2) = RegexNeeds::of_with_v2(pattern);
            required_body_literals.extend(needs.literals);
            required_words.extend(needs.words);
            required_words_v2.extend(words_v2);
        };
        let regex = if req.body_regex.is_empty() {
            None
        } else {
            need(&req.body_regex);
            Some(
                Regex::new(&req.body_regex)
                    .map_err(|e| format!("invalid search body_regex: {e}"))?,
            )
        };
        let mut pipe_regexes = Vec::new();
        if let Some(pat) = pipe.filter.body_regex.as_deref()
            && !pat.is_empty()
        {
            need(pat);
            pipe_regexes
                .push(Regex::new(pat).map_err(|e| format!("invalid pipe query regex: {e}"))?);
        }
        for pat in &pipe.filter.extra_body_regexes {
            if !pat.is_empty() {
                need(pat);
                pipe_regexes
                    .push(Regex::new(pat).map_err(|e| format!("invalid pipe query regex: {e}"))?);
            }
        }
        let words = pipe.filter.words.iter().chain([&req.word]);
        let phrases: Vec<Phrase> = words.filter_map(|w| Phrase::new(w)).collect();
        for phrase in &phrases {
            required_words.extend(phrase.words());
            required_words_v2.extend(phrase.words_v2());
        }
        required_body_literals.sort();
        required_body_literals.dedup();
        required_words.sort_unstable();
        required_words.dedup();
        required_words_v2.sort_unstable();
        required_words_v2.dedup();
        let service = pipe
            .filter
            .service
            .as_deref()
            .unwrap_or(&req.service)
            .trim()
            .to_owned();
        let trace_id_hex = pipe
            .filter
            .trace_id_hex
            .as_deref()
            .unwrap_or(&req.trace_id_hex)
            .trim()
            .to_ascii_lowercase();
        let exact_trace_id_bytes = decode_exact_trace_id_16(&trace_id_hex);
        let min_severity = pipe
            .filter
            .min_severity
            .map_or(req.min_severity, |p| req.min_severity.max(p));
        let limit = if pipe.stats.is_none() {
            pipe.limit.unwrap_or(req.limit).clamp(1, MAX_LIMIT)
        } else {
            req.limit.clamp(1, MAX_LIMIT)
        };
        Ok(Self {
            signal,
            from_ns: req.from_ns,
            to_ns: req.to_ns,
            service,
            trace_id_hex,
            exact_trace_id_bytes,
            min_severity,
            regex,
            pipe_regexes,
            phrases,
            required_body_literals,
            required_words,
            required_words_v2,
            group_by,
            limit,
            offset: req.offset,
            top_k: req.top_k.clamp(1, MAX_TOP_K),
            max_files: req.max_files.clamp(1, HARD_MAX_FILES),
            pipe,
        })
    }

    fn matches_time(&self, ts_ns: u64) -> bool {
        if let Some(lo) = self.from_ns
            && ts_ns < lo
        {
            return false;
        }
        if let Some(hi) = self.to_ns
            && ts_ns > hi
        {
            return false;
        }
        true
    }

    fn matches_service(&self, svc: &str) -> bool {
        if self.service.is_empty() || self.service == "*" {
            return true;
        }
        if !self.service.contains('*') && !self.service.contains('?') {
            return svc == self.service;
        }
        glob_match(&self.service, svc)
    }

    fn matches_trace_id_hex(&self, trace_hex: &str) -> bool {
        if self.trace_id_hex.is_empty() {
            return true;
        }
        if trace_hex.is_empty() {
            return false;
        }
        trace_hex
            .to_ascii_lowercase()
            .starts_with(&self.trace_id_hex)
    }

    fn matches_text(&self, text: &str) -> bool {
        let bytes = text.as_bytes();
        self.regex.as_ref().is_none_or(|re| re.is_match(bytes))
            && self.pipe_regexes.iter().all(|re| re.is_match(bytes))
            && self.phrases.iter().all(|p| p.is_in(bytes))
    }

    fn text_matcher(&self) -> TextMatcher<'_> {
        let regexes = self.regex.iter().chain(&self.pipe_regexes);
        TextMatcher {
            regexes: regexes.map(|re| (re, re.create_cache())).collect(),
            phrases: &self.phrases,
        }
    }
}

/// [`CompiledSearchFilter::matches_text`] for many rows on one thread.
struct TextMatcher<'a> {
    regexes: Vec<(&'a Regex, regex_automata::meta::Cache)>,
    phrases: &'a [Phrase],
}

impl TextMatcher<'_> {
    fn is_match(&mut self, text: &str) -> bool {
        let input = Input::new(text).earliest(true);
        self.regexes
            .iter_mut()
            .all(|(re, cache)| re.search_half_with(cache, &input).is_some())
            && self.phrases.iter().all(|p| p.is_in(text.as_bytes()))
    }
}

#[derive(Debug, Clone)]
struct NumericAggState {
    sample_count: u64,
    sum: f64,
    min: f64,
    max: f64,
    samples: Vec<f64>,
    rng_state: u64,
    track_samples: bool,
}

impl NumericAggState {
    const fn new(track_samples: bool) -> Self {
        Self {
            sample_count: 0,
            sum: 0.0,
            min: f64::INFINITY,
            max: f64::NEG_INFINITY,
            samples: Vec::new(),
            rng_state: 0x9E37_79B9_7F4A_7C15,
            track_samples,
        }
    }

    #[allow(clippy::cast_possible_truncation)]
    fn push(&mut self, val: f64) {
        if !val.is_finite() {
            return;
        }
        self.sample_count += 1;
        self.sum += val;
        if val < self.min {
            self.min = val;
        }
        if val > self.max {
            self.max = val;
        }
        if self.track_samples {
            if self.samples.len() < MAX_RESERVOIR_SAMPLES {
                self.samples.push(val);
            } else {
                // Deterministic SplitMix64 reservoir sampling (Algorithm R).
                self.rng_state = self.rng_state.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = self.rng_state;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                z ^= z >> 31;
                let slot = (z % self.sample_count) as usize;
                if slot < MAX_RESERVOIR_SAMPLES {
                    self.samples[slot] = val;
                }
            }
        }
    }

    /// How many of the rows had a number for `func`.
    const fn value_count(&self, func: AggFunc, row_count: u64) -> u64 {
        if func.field().is_some() {
            self.sample_count
        } else {
            row_count
        }
    }

    #[allow(clippy::cast_precision_loss)]
    fn eval(&mut self, func: AggFunc, row_count: u64) -> f64 {
        match func {
            AggFunc::Count => row_count as f64,
            AggFunc::Sum(_) => {
                if self.sample_count == 0 {
                    0.0
                } else {
                    self.sum
                }
            }
            AggFunc::Avg(_) => {
                if self.sample_count == 0 {
                    0.0
                } else {
                    self.sum / self.sample_count as f64
                }
            }
            AggFunc::Min(_) => {
                if self.sample_count == 0 {
                    0.0
                } else {
                    self.min
                }
            }
            AggFunc::Max(_) => {
                if self.sample_count == 0 {
                    0.0
                } else {
                    self.max
                }
            }
            AggFunc::P50(_) => self.percentile(0.50),
            AggFunc::P95(_) => self.percentile(0.95),
            AggFunc::P99(_) => self.percentile(0.99),
        }
    }

    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )]
    fn percentile(&mut self, q: f64) -> f64 {
        if self.samples.is_empty() {
            return 0.0;
        }
        self.samples.sort_by(f64::total_cmp);
        let n = self.samples.len();
        if n == 1 {
            return self.samples[0];
        }
        let pos = q.clamp(0.0, 1.0) * (n - 1) as f64;
        let lo = (pos.floor() as usize).min(n - 1);
        let hi = (pos.ceil() as usize).min(n - 1);
        let frac = pos - lo as f64;
        self.samples[lo] + frac * (self.samples[hi] - self.samples[lo])
    }
}

struct StatsGroupState {
    row_count: u64,
    aggs: Vec<NumericAggState>,
}

struct StatsAggregator {
    stage: StatsStage,
    groups: HashMap<Vec<String>, StatsGroupState>,
}

impl StatsAggregator {
    fn new(stage: StatsStage) -> Self {
        Self {
            stage,
            groups: HashMap::new(),
        }
    }

    fn record(&mut self, row: &MatchedRowRef<'_>) {
        let mut key: Vec<String> = self
            .stage
            .group_by
            .iter()
            .map(|dim| dim.extract(row))
            .collect();
        if !self.groups.contains_key(&key) && self.groups.len() >= MAX_AGG_BUCKETS {
            key = vec![OVERFLOW_BUCKET_KEY.to_owned(); self.stage.group_by.len()];
        }
        let state = self.groups.entry(key).or_insert_with(|| StatsGroupState {
            row_count: 0,
            aggs: self
                .stage
                .aggs
                .iter()
                .map(|a| NumericAggState::new(a.func.needs_reservoir()))
                .collect(),
        });
        state.row_count += 1;
        for (spec, agg_state) in self.stage.aggs.iter().zip(&mut state.aggs) {
            if let Some(field) = spec.func.field()
                && let Some(val) = field.extract(row)
            {
                agg_state.push(val);
            }
        }
    }

    fn finish(self, sort: Option<&SortStage>, limit: Option<usize>) -> Vec<StatsRow> {
        let mut rows: Vec<StatsRow> = self
            .groups
            .into_iter()
            .map(|(vals, mut state)| {
                let group_keys = self
                    .stage
                    .group_by
                    .iter()
                    .zip(vals)
                    .map(|(d, v)| (d.as_str().to_owned(), v))
                    .collect();
                let values = self
                    .stage
                    .aggs
                    .iter()
                    .zip(&mut state.aggs)
                    .map(|(spec, agg_state)| {
                        (
                            spec.alias.clone(),
                            agg_state.eval(spec.func, state.row_count),
                        )
                    })
                    .collect();
                let counts = self.stage.aggs.iter().zip(&state.aggs);
                let counts = counts.map(|(spec, agg)| agg.value_count(spec.func, state.row_count));
                let counts = counts.collect();
                let mut row = StatsRow {
                    group_keys,
                    values,
                    count: state.row_count,
                    value_counts: Vec::new(),
                };
                row.set_value_counts(counts);
                row
            })
            .collect();
        sort_stats_rows(&mut rows, sort);
        if let Some(lim) = limit {
            rows.truncate(lim.clamp(1, MAX_LIMIT));
        }
        rows
    }
}

struct TimechartBucketState {
    row_count: u64,
    agg: NumericAggState,
}

struct TimechartAggregator {
    stage: TimechartStage,
    buckets: HashMap<(u64, String), TimechartBucketState>,
}

impl TimechartAggregator {
    fn new(stage: TimechartStage) -> Self {
        Self {
            stage,
            buckets: HashMap::new(),
        }
    }

    fn record(&mut self, row: &MatchedRowRef<'_>) {
        let span = self.stage.span_ns.max(1);
        let bucket_start_ns = (row.timestamp_ns / span) * span;
        let series = self
            .stage
            .group_by
            .map_or_else(|| "all".to_owned(), |d| d.extract(row));
        let mut key = (bucket_start_ns, series);
        if !self.buckets.contains_key(&key) && self.buckets.len() >= MAX_AGG_BUCKETS {
            key = (0, OVERFLOW_BUCKET_KEY.to_owned());
        }
        let track = self.stage.agg.func.needs_reservoir();
        let state = self
            .buckets
            .entry(key)
            .or_insert_with(|| TimechartBucketState {
                row_count: 0,
                agg: NumericAggState::new(track),
            });
        state.row_count += 1;
        if let Some(field) = self.stage.agg.func.field()
            && let Some(val) = field.extract(row)
        {
            state.agg.push(val);
        }
    }

    fn finish(self) -> Vec<TimechartBucket> {
        let mut out: Vec<TimechartBucket> = self
            .buckets
            .into_iter()
            .map(|((bucket_start_ns, series), mut state)| {
                let (func, count) = (self.stage.agg.func, state.row_count);
                TimechartBucket {
                    bucket_start_ns,
                    series,
                    count,
                    value: state.agg.eval(func, count),
                    value_count: Some(state.agg.value_count(func, count)).filter(|n| *n != count),
                }
            })
            .collect();
        out.sort_by(|a, b| {
            a.bucket_start_ns
                .cmp(&b.bucket_start_ns)
                .then_with(|| a.series.cmp(&b.series))
        });
        out
    }
}

#[allow(clippy::cast_precision_loss)]
fn sort_stats_rows(rows: &mut [StatsRow], sort: Option<&SortStage>) {
    rows.sort_by(|a, b| {
        if let Some(spec) = sort {
            let primary = compare_stats_row_field(a, b, &spec.field);
            let ordered = if spec.descending {
                primary.reverse()
            } else {
                primary
            };
            ordered
                .then_with(|| b.count.cmp(&a.count))
                .then_with(|| a.group_keys.cmp(&b.group_keys))
        } else {
            b.count
                .cmp(&a.count)
                .then_with(|| a.group_keys.cmp(&b.group_keys))
        }
    });
}

#[allow(clippy::cast_precision_loss)]
fn compare_stats_row_field(a: &StatsRow, b: &StatsRow, field: &str) -> std::cmp::Ordering {
    let val_a = a
        .values
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(field))
        .map(|(_, v)| *v);
    let val_b = b
        .values
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(field))
        .map(|(_, v)| *v);
    if val_a.is_some() || val_b.is_some() {
        return val_a.unwrap_or(0.0).total_cmp(&val_b.unwrap_or(0.0));
    }
    if field == "count" {
        return a.count.cmp(&b.count);
    }
    let key_a = a
        .group_keys
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(field))
        .map_or("", |(_, v)| v.as_str());
    let key_b = b
        .group_keys
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(field))
        .map_or("", |(_, v)| v.as_str());
    key_a.cmp(key_b)
}

fn sort_hits(hits: &mut [SearchHit], sort: &SortStage) {
    hits.sort_by(|a, b| {
        let primary = match sort.field.as_str() {
            "timestamp" | "timestamp_ns" => a.timestamp_ns.cmp(&b.timestamp_ns),
            "duration_ms" | "duration_ns" => a.duration_ns.cmp(&b.duration_ns),
            "metric_value" => a
                .metric_value
                .unwrap_or(f64::NEG_INFINITY)
                .total_cmp(&b.metric_value.unwrap_or(f64::NEG_INFINITY)),
            "service" | "service_name" => a.service_name.cmp(&b.service_name),
            "severity" | "severity_number" => a.severity_number.cmp(&b.severity_number),
            "span_name" => a.span_name.cmp(&b.span_name),
            "status" | "status_code" => a.status_code.cmp(&b.status_code),
            "metric" | "metric_name" => a.metric_name.cmp(&b.metric_name),
            "signal" => a.signal.cmp(&b.signal),
            "body_bytes" => a.body.len().cmp(&b.body.len()),
            _ => std::cmp::Ordering::Equal,
        };
        let ordered = if sort.descending {
            primary.reverse()
        } else {
            primary
        };
        ordered
            .then_with(|| b.timestamp_ns.cmp(&a.timestamp_ns))
            .then_with(|| a.source_file.cmp(&b.source_file))
            .then_with(|| a.service_name.cmp(&b.service_name))
    });
}

#[derive(Default)]
struct BucketAggregator {
    entries: HashMap<String, (u64, u64, u64)>,
}

impl BucketAggregator {
    fn record(&mut self, key: &str, ts_ns: u64) {
        if let Some(entry) = self.entries.get_mut(key) {
            entry.0 += 1;
            entry.1 = entry.1.min(ts_ns);
            entry.2 = entry.2.max(ts_ns);
            return;
        }
        if self.entries.len() >= MAX_AGG_BUCKETS {
            let entry = self
                .entries
                .entry(OVERFLOW_BUCKET_KEY.to_owned())
                .or_insert((0, ts_ns, ts_ns));
            entry.0 += 1;
            entry.1 = entry.1.min(ts_ns);
            entry.2 = entry.2.max(ts_ns);
            return;
        }
        self.entries.insert(key.to_owned(), (1, ts_ns, ts_ns));
    }

    fn merge_entry(&mut self, key: &str, count: u64, min_ts_ns: u64, max_ts_ns: u64) {
        if let Some(entry) = self.entries.get_mut(key) {
            entry.0 = entry.0.saturating_add(count);
            entry.1 = entry.1.min(min_ts_ns);
            entry.2 = entry.2.max(max_ts_ns);
            return;
        }
        if self.entries.len() >= MAX_AGG_BUCKETS {
            let entry = self
                .entries
                .entry(OVERFLOW_BUCKET_KEY.to_owned())
                .or_insert((0, min_ts_ns, max_ts_ns));
            entry.0 = entry.0.saturating_add(count);
            entry.1 = entry.1.min(min_ts_ns);
            entry.2 = entry.2.max(max_ts_ns);
            return;
        }
        self.entries
            .insert(key.to_owned(), (count, min_ts_ns, max_ts_ns));
    }

    fn into_top_k(self, top_k: usize) -> Vec<SearchBucket> {
        let mut buckets: Vec<SearchBucket> = self
            .entries
            .into_iter()
            .map(|(key, (count, min_ts_ns, max_ts_ns))| SearchBucket {
                key,
                count,
                min_ts_ns,
                max_ts_ns,
            })
            .collect();
        buckets.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.key.cmp(&b.key)));
        buckets.truncate(top_k);
        buckets
    }
}

struct SearchAccumulator {
    report: SearchReport,
    limit: usize,
    offset: usize,
    offset_u64: u64,
    end_u64: u64,
    agg: BucketAggregator,
    stats: Option<StatsAggregator>,
    timechart: Option<TimechartAggregator>,
    hit_sort: Option<SortStage>,
    stats_sort: Option<SortStage>,
    stats_limit: Option<usize>,
}

impl SearchAccumulator {
    fn new(filter: &CompiledSearchFilter) -> Self {
        let offset_u64 = u64::try_from(filter.offset).unwrap_or(u64::MAX);
        let limit_u64 = u64::try_from(filter.limit).unwrap_or(u64::MAX);
        let has_stats = filter.pipe.stats.is_some();
        Self {
            report: SearchReport {
                hits: Vec::with_capacity(filter.limit.min(256)),
                ..Default::default()
            },
            limit: filter.limit,
            offset: filter.offset,
            offset_u64,
            end_u64: offset_u64.saturating_add(limit_u64),
            agg: BucketAggregator::default(),
            stats: filter.pipe.stats.clone().map(StatsAggregator::new),
            timechart: filter.pipe.timechart.clone().map(TimechartAggregator::new),
            hit_sort: (!has_stats).then(|| filter.pipe.sort.clone()).flatten(),
            stats_sort: has_stats.then(|| filter.pipe.sort.clone()).flatten(),
            stats_limit: has_stats.then_some(filter.pipe.limit).flatten(),
        }
    }

    fn record_file_error(&mut self, source_file: &str, err: &str) {
        self.report.file_errors += 1;
        if self.report.errors.len() < MAX_REPORT_ERRORS {
            self.report.errors.push(format!("{source_file}: {err}"));
        }
    }

    fn record_match(&mut self, row: &MatchedRowRef<'_>, group_key: Option<String>) -> bool {
        let idx = self.report.rows_matched;
        self.report.rows_matched += 1;
        if let Some(k) = group_key {
            self.agg.record(&k, row.timestamp_ns);
        }
        if let Some(ref mut stats) = self.stats {
            stats.record(row);
        }
        if let Some(ref mut tc) = self.timechart {
            tc.record(row);
        }
        if self.hit_sort.is_some() {
            return true;
        }
        if idx >= self.offset_u64 && idx < self.end_u64 {
            true
        } else {
            if idx >= self.end_u64 {
                self.report.truncated = true;
            }
            false
        }
    }

    fn push_hit(&mut self, hit: SearchHit) {
        self.report.hits.push(hit);
        if let Some(ref sort) = self.hit_sort {
            let keep = self.offset.saturating_add(self.limit).min(MAX_LIMIT);
            let compact_at = keep.saturating_mul(2).max(256);
            if self.report.hits.len() >= compact_at {
                sort_hits(&mut self.report.hits, sort);
                self.report.hits.truncate(keep);
            }
        }
    }

    fn finish(mut self, top_k: usize, started: Instant) -> SearchReport {
        if let Some(ref sort) = self.hit_sort {
            sort_hits(&mut self.report.hits, sort);
            let start = self.offset.min(self.report.hits.len());
            let end = start.saturating_add(self.limit).min(self.report.hits.len());
            self.report.hits = self.report.hits[start..end].to_vec();
            let returned = u64::try_from(self.report.hits.len()).unwrap_or(u64::MAX);
            if self.offset_u64.saturating_add(returned) < self.report.rows_matched {
                self.report.truncated = true;
            }
        }
        self.report.total_hits_returned = u64::try_from(self.report.hits.len()).unwrap_or(u64::MAX);
        self.report.buckets = self.agg.into_top_k(top_k);
        if let Some(stats) = self.stats {
            self.report.stats_rows = stats.finish(self.stats_sort.as_ref(), self.stats_limit);
        }
        if let Some(tc) = self.timechart {
            self.report.timeline = tc.finish();
        }
        self.report.elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.report
    }
}

type OpenStore = (Arc<dyn ObjectStore>, String);

/// Stores in the cloud that were searched last, by address, region and endpoint. Their open
/// connections save the next search one or two round trips per request.
static CLOUD_STORES: Mutex<VecDeque<([String; 3], OpenStore)>> = Mutex::new(VecDeque::new());
const MAX_CLOUD_STORES: usize = 8;
/// How long the storage may take to show a folder, when it is asked whether it can be read.
#[cfg(feature = "enterprise")]
const ACCESS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

fn open_search_store(req: &SearchRequest) -> Result<OpenStore, String> {
    let [dest, region, endpoint] =
        [&req.source, &req.region, &req.endpoint].map(|part| part.trim().to_owned());
    let allow_http = req.allow_http || endpoint.starts_with("http://");
    let key = [dest.clone(), region.clone(), endpoint.clone()];
    let keep = !dest.starts_with("file://") && !allow_http;
    if keep
        && let Ok(stores) = CLOUD_STORES.lock()
        && let Some((_, store)) = stores.iter().find(|(known, _)| *known == key)
    {
        return Ok(store.clone());
    }
    let store_cfg = ColdTapConfig {
        enabled: true,
        destination: dest,
        region,
        endpoint,
        allow_http,
        ..Default::default()
    };
    let store =
        build_object_store(&store_cfg).map_err(|e| format!("search source store error: {e}"))?;
    if keep && let Ok(mut stores) = CLOUD_STORES.lock() {
        stores.truncate(MAX_CLOUD_STORES - 1);
        stores.push_front((key, store.clone()));
    }
    Ok(store)
}

/// List matching object paths and Hive partition pruning count for `req` without reading file contents.
///
/// Used by the Fleet Leader to shard disjoint Cold Lake files across healthy workers.
///
/// # Errors
/// Returns a diagnostic error string on invalid request parameters or unreachable storage.
pub async fn list_matching_files(req: &SearchRequest) -> Result<(Vec<String>, u64), String> {
    let filter = CompiledSearchFilter::from_req(req)?;
    let dest = req.source.trim();
    if let Some(raw_path) = dest.strip_prefix("file://") {
        let fs_path = Path::new(raw_path);
        if !fs_path.exists() {
            return Err(format!("search source path does not exist: {raw_path}"));
        }
        if fs_path.is_file() {
            let source_name = fs_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(raw_path)
                .to_owned();
            if !is_searchable_extension(&source_name) {
                return Ok((Vec::new(), 0));
            }
            if !partition_prefix_overlaps_range(raw_path, filter.from_ns, filter.to_ns) {
                return Ok((Vec::new(), 1));
            }
            return Ok((vec![source_name], 0));
        }
    }

    let (store, prefix) = open_search_store(req)?;
    let listing = list_candidate_objects_meta(&store, &prefix, &filter, LISTS_AT_ONCE).await;
    if let Some((dir, err)) = listing.failed.first() {
        return Err(format!("{dir}: {err}"));
    }
    let mut objects = listing.objects;
    if objects.len() > filter.max_files {
        objects.truncate(filter.max_files);
    }
    let paths = objects
        .into_iter()
        .map(|obj| obj.location.as_ref().to_owned())
        .collect();
    Ok((paths, listing.pruned))
}

/// Deterministically merge per-shard [`SearchReport`] results from distributed worker queries into
/// a single global report honoring pagination, top-K buckets, pipe `stats`, `timechart`, `sort`, and `limit`.
pub fn merge_search_reports(
    reports: Vec<SearchReport>,
    req: &SearchRequest,
    workers_queried: usize,
    files_pruned: u64,
) -> SearchReport {
    let pipe = parse_pipe_query(&req.query).unwrap_or_default();
    let mut merged = SearchReport {
        files_pruned,
        distributed: true,
        workers_queried,
        ..Default::default()
    };

    let mut all_hits = Vec::new();
    let mut bucket_map: HashMap<String, (u64, u64, u64)> = HashMap::new();
    let mut shard_stats = Vec::new();
    let mut shard_timeline = Vec::new();
    let mut any_truncated = false;

    for rep in reports {
        merged.files_scanned = merged.files_scanned.saturating_add(rep.files_scanned);
        merged.files_pruned = merged.files_pruned.saturating_add(rep.files_pruned);
        merged.bytes_read = merged.bytes_read.saturating_add(rep.bytes_read);
        merged.rows_scanned = merged.rows_scanned.saturating_add(rep.rows_scanned);
        merged.rows_matched = merged.rows_matched.saturating_add(rep.rows_matched);
        merged.file_errors = merged.file_errors.saturating_add(rep.file_errors);
        for err in rep.errors {
            if merged.errors.len() < MAX_REPORT_ERRORS {
                merged.errors.push(err);
            }
        }
        merged.elapsed_ms = merged.elapsed_ms.max(rep.elapsed_ms);
        any_truncated |= rep.truncated;
        all_hits.extend(rep.hits);
        for b in rep.buckets {
            bucket_map
                .entry(b.key)
                .and_modify(|e| {
                    e.0 = e.0.saturating_add(b.count);
                    e.1 = e.1.min(b.min_ts_ns);
                    e.2 = e.2.max(b.max_ts_ns);
                })
                .or_insert((b.count, b.min_ts_ns, b.max_ts_ns));
        }
        shard_stats.extend(rep.stats_rows);
        shard_timeline.extend(rep.timeline);
    }

    merge_hits_into(&mut merged, all_hits, req, &pipe, any_truncated);

    let top_k = req.top_k.clamp(1, MAX_TOP_K);
    let mut buckets: Vec<SearchBucket> = bucket_map
        .into_iter()
        .map(|(key, (count, min_ts_ns, max_ts_ns))| SearchBucket {
            key,
            count,
            min_ts_ns,
            max_ts_ns,
        })
        .collect();
    buckets.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.key.cmp(&b.key)));
    buckets.truncate(top_k);
    merged.buckets = buckets;

    merged.timeline =
        merge_timeline_buckets(shard_timeline, pipe.timechart.as_ref().map(|t| t.agg.func));
    merged.stats_rows = merge_stats_rows(shard_stats, &pipe);
    merged
}

fn merge_hits_into(
    merged: &mut SearchReport,
    mut hits: Vec<SearchHit>,
    req: &SearchRequest,
    pipe: &ParsedPipeQuery,
    any_truncated: bool,
) {
    if pipe.stats.is_none()
        && let Some(ref sort) = pipe.sort
    {
        sort_hits(&mut hits, sort);
    } else {
        hits.sort_by(|a, b| {
            b.timestamp_ns
                .cmp(&a.timestamp_ns)
                .then_with(|| a.source_file.cmp(&b.source_file))
                .then_with(|| a.service_name.cmp(&b.service_name))
        });
    }
    let eff_limit = if pipe.stats.is_none() {
        pipe.limit.unwrap_or(req.limit).clamp(1, MAX_LIMIT)
    } else {
        req.limit.clamp(1, MAX_LIMIT)
    };
    let start = req.offset.min(hits.len());
    let end = start.saturating_add(eff_limit).min(hits.len());
    merged.hits = hits[start..end].to_vec();
    merged.total_hits_returned = u64::try_from(merged.hits.len()).unwrap_or(u64::MAX);
    let offset_u64 = u64::try_from(req.offset).unwrap_or(u64::MAX);
    merged.truncated = any_truncated
        || offset_u64.saturating_add(merged.total_hits_returned) < merged.rows_matched;
}

#[derive(Debug, Clone, Copy)]
enum MergeAggKind {
    Count,
    Sum,
    Min,
    Max,
    WeightedAvg,
}

fn merge_kind_for_func(func: AggFunc) -> MergeAggKind {
    match func {
        AggFunc::Count => MergeAggKind::Count,
        AggFunc::Sum(_) => MergeAggKind::Sum,
        AggFunc::Min(_) => MergeAggKind::Min,
        AggFunc::Max(_) => MergeAggKind::Max,
        AggFunc::Avg(_) | AggFunc::P50(_) | AggFunc::P95(_) | AggFunc::P99(_) => {
            MergeAggKind::WeightedAvg
        }
    }
}

fn infer_merge_kind(alias: &str, lookup: &HashMap<String, MergeAggKind>) -> MergeAggKind {
    if let Some(&k) = lookup.get(&alias.to_ascii_lowercase()) {
        return k;
    }
    let low = alias.to_ascii_lowercase();
    if low == "count" {
        MergeAggKind::Count
    } else if low.starts_with("sum_") {
        MergeAggKind::Sum
    } else if low.starts_with("min_") {
        MergeAggKind::Min
    } else if low.starts_with("max_") {
        MergeAggKind::Max
    } else {
        MergeAggKind::WeightedAvg
    }
}

/// One number of a group, put together from the numbers of several shards.
struct MergedValue {
    kind: MergeAggKind,
    /// How many rows had a number.
    count: u64,
    acc: f64,
}

impl MergedValue {
    const fn new(kind: MergeAggKind) -> Self {
        Self {
            kind,
            count: 0,
            acc: 0.0,
        }
    }

    /// Add the number of one shard, which `count` of its rows had. A shard without any says 0,
    /// which is not a number to compare or to average with.
    #[allow(clippy::cast_precision_loss)]
    fn add(&mut self, value: f64, count: u64) {
        if count == 0 {
            return;
        }
        self.acc = match self.kind {
            MergeAggKind::Count | MergeAggKind::Sum => self.acc + value,
            MergeAggKind::WeightedAvg => value.mul_add(count as f64, self.acc),
            MergeAggKind::Min if self.count > 0 => self.acc.min(value),
            MergeAggKind::Max if self.count > 0 => self.acc.max(value),
            MergeAggKind::Min | MergeAggKind::Max => value,
        };
        self.count = self.count.saturating_add(count);
    }

    #[allow(clippy::cast_precision_loss)]
    fn value(&self) -> f64 {
        match self.kind {
            MergeAggKind::Count => self.count as f64,
            MergeAggKind::WeightedAvg if self.count > 0 => self.acc / self.count as f64,
            _ => self.acc,
        }
    }
}

fn merge_timeline_buckets(
    items: Vec<TimechartBucket>,
    tc_func: Option<AggFunc>,
) -> Vec<TimechartBucket> {
    let kind = tc_func.map_or(MergeAggKind::Count, merge_kind_for_func);
    let mut grouped: HashMap<(u64, String), (u64, MergedValue)> = HashMap::new();
    for item in items {
        let (count, merged) = grouped
            .entry((item.bucket_start_ns, item.series))
            .or_insert((0, MergedValue::new(kind)));
        *count = count.saturating_add(item.count);
        merged.add(item.value, item.value_count.unwrap_or(item.count));
    }
    let mut out: Vec<TimechartBucket> = grouped
        .into_iter()
        .map(
            |((bucket_start_ns, series), (count, merged))| TimechartBucket {
                bucket_start_ns,
                series,
                count,
                value: merged.value(),
                value_count: Some(merged.count).filter(|n| *n != count),
            },
        )
        .collect();
    out.sort_by(|a, b| {
        a.bucket_start_ns
            .cmp(&b.bucket_start_ns)
            .then_with(|| a.series.cmp(&b.series))
    });
    out
}

/// The number of rows of a group, and its values.
type MergedGroup = (u64, Vec<(String, MergedValue)>);

fn merge_stats_rows(rows: Vec<StatsRow>, pipe: &ParsedPipeQuery) -> Vec<StatsRow> {
    let mut kind_lookup: HashMap<String, MergeAggKind> = HashMap::new();
    if let Some(ref stats) = pipe.stats {
        for spec in &stats.aggs {
            kind_lookup
                .entry(spec.alias.to_ascii_lowercase())
                .or_insert(merge_kind_for_func(spec.func));
        }
    }

    // The rows of each group and its values in their first order.
    let mut groups: HashMap<Vec<(String, String)>, MergedGroup> = HashMap::new();
    for mut row in rows {
        let group_keys = std::mem::take(&mut row.group_keys);
        let (count, cols) = groups.entry(group_keys).or_default();
        *count = count.saturating_add(row.count);
        for (idx, (alias, value)) in row.values.iter().enumerate() {
            if row.values[..idx].iter().any(|(name, _)| name == alias) {
                continue; // (the query names this number twice)
            }
            let known = cols.iter().position(|(name, _)| name == alias);
            let at = known.unwrap_or_else(|| {
                let kind = infer_merge_kind(alias, &kind_lookup);
                cols.push((alias.clone(), MergedValue::new(kind)));
                cols.len() - 1
            });
            cols[at].1.add(*value, row.value_count(idx));
        }
    }

    let mut out: Vec<StatsRow> = groups
        .into_iter()
        .map(|(group_keys, (count, cols))| {
            let counts = cols.iter().map(|(_, merged)| merged.count).collect();
            let values = cols.into_iter().map(|(name, m)| (name, m.value()));
            let mut row = StatsRow {
                group_keys,
                values: values.collect(),
                count,
                value_counts: Vec::new(),
            };
            row.set_value_counts(counts);
            row
        })
        .collect();

    sort_stats_rows(&mut out, pipe.sort.as_ref());
    if let Some(lim) = pipe.limit {
        out.truncate(lim.clamp(1, MAX_LIMIT));
    }
    out
}

#[derive(Clone)]
struct CandidateObject {
    location: ObjPath,
    size: Option<u64>,
    e_tag: Option<String>,
    last_modified_ns: i64,
}

impl CandidateObject {
    fn etag_cache_key(&self, file_size: u64) -> String {
        if let Some(ref et) = self.e_tag
            && !et.is_empty()
        {
            return et.clone();
        }
        format!("lm:{}:sz:{file_size}", self.last_modified_ns)
    }
}

#[derive(Clone)]
struct SparseRangeReader {
    file_len: u64,
    segments: Arc<Vec<(u64, Bytes)>>,
}

impl SparseRangeReader {
    fn new(file_len: u64, segments: Vec<(u64, Bytes)>) -> Self {
        Self {
            file_len,
            segments: Arc::new(segments),
        }
    }

    fn find_slice(&self, start: u64, length: Option<usize>) -> parquet::errors::Result<Bytes> {
        let upper = self
            .segments
            .partition_point(|(seg_start, _)| *seg_start <= start);
        if let Some(len) = length {
            let end_needed = start.checked_add(len as u64).ok_or_else(|| {
                parquet::errors::ParquetError::EOF(format!("length overflow at {start}+{len}"))
            })?;
            for (seg_start, seg_bytes) in self.segments[..upper].iter().rev() {
                let seg_end = seg_start.saturating_add(seg_bytes.len() as u64);
                if end_needed <= seg_end {
                    let rel = usize::try_from(start - *seg_start).map_err(|_| {
                        parquet::errors::ParquetError::EOF(format!("offset overflow at {start}"))
                    })?;
                    return Ok(seg_bytes.slice(rel..rel + len));
                }
            }
            Err(parquet::errors::ParquetError::EOF(format!(
                "range {start}..{end_needed} not covered by fetched segments"
            )))
        } else {
            let best = self.segments[..upper]
                .iter()
                .filter(|(seg_start, seg_bytes)| {
                    start < seg_start.saturating_add(seg_bytes.len() as u64)
                })
                .max_by_key(|(seg_start, seg_bytes)| {
                    seg_start.saturating_add(seg_bytes.len() as u64)
                });
            if let Some((seg_start, seg_bytes)) = best {
                let rel = usize::try_from(start - *seg_start).map_err(|_| {
                    parquet::errors::ParquetError::EOF(format!("offset overflow at {start}"))
                })?;
                return Ok(seg_bytes.slice(rel..));
            }
            Err(parquet::errors::ParquetError::EOF(format!(
                "range starting at {start} not covered by fetched segments"
            )))
        }
    }
}

impl Length for SparseRangeReader {
    fn len(&self) -> u64 {
        self.file_len
    }
}

impl ChunkReader for SparseRangeReader {
    type T = std::io::Cursor<Bytes>;

    fn get_read(&self, start: u64) -> parquet::errors::Result<Self::T> {
        let slice = self.find_slice(start, None)?;
        Ok(std::io::Cursor::new(slice))
    }

    fn get_bytes(&self, start: u64, length: usize) -> parquet::errors::Result<Bytes> {
        self.find_slice(start, Some(length))
    }
}

fn segments_cover(segments: &[(u64, Bytes)], range: &Range<u64>) -> bool {
    if range.start >= range.end {
        return true;
    }
    let upper = segments.partition_point(|(seg_start, _)| *seg_start <= range.start);
    for (seg_start, seg_bytes) in segments[..upper].iter().rev() {
        let seg_end = seg_start.saturating_add(seg_bytes.len() as u64);
        if range.end <= seg_end {
            return true;
        }
    }
    false
}

fn segments_overlap(segments: &[(u64, Bytes)], range: &Range<u64>) -> bool {
    if range.start >= range.end {
        return false;
    }
    segments.iter().any(|(seg_start, seg_bytes)| {
        let seg_end = seg_start.saturating_add(seg_bytes.len() as u64);
        *seg_start < range.end && range.start < seg_end
    })
}

fn coalesce_ranges(
    mut ranges: Vec<Range<u64>>,
    max_gap: u64,
    existing: &[(u64, Bytes)],
) -> Vec<Range<u64>> {
    ranges.retain(|r| r.start < r.end);
    if ranges.is_empty() {
        return ranges;
    }
    ranges.sort_by_key(|r| (r.start, r.end));
    let mut merged: Vec<Range<u64>> = Vec::with_capacity(ranges.len());
    for r in ranges {
        if let Some(last) = merged.last_mut()
            && r.start <= last.end.saturating_add(max_gap)
            && !segments_overlap(existing, &(last.end..r.start))
        {
            if r.end > last.end {
                last.end = r.end;
            }
            continue;
        }
        merged.push(r);
    }
    merged
}

struct MemoryBudget {
    sem: Arc<Semaphore>,
    /// Lets one file at a time go over the budget, see [`MemoryBudget::acquire`].
    over: Arc<Semaphore>,
    max_kib: u32,
}

/// The part of the memory budget that one file holds.
#[derive(Default)]
struct HeldMemory {
    permits: Vec<OwnedSemaphorePermit>,
    over: Option<OwnedSemaphorePermit>,
}

impl MemoryBudget {
    fn new(budget_bytes: u64) -> Self {
        let kib = budget_bytes.div_ceil(1024).max(1);
        let max_kib = u32::try_from(kib).unwrap_or(u32::MAX / 2);
        Self {
            sem: Arc::new(Semaphore::new(usize::try_from(max_kib).unwrap_or(1))),
            over: Arc::new(Semaphore::new(1)),
            max_kib,
        }
    }

    /// Wait until the file may use this much more memory. Files that all hold some and wait for
    /// more would wait for each other forever, so one of them may then go over the budget.
    async fn acquire(&self, bytes: u64, held: &mut HeldMemory) {
        if held.over.is_some() {
            return;
        }
        let cost = u32::try_from(bytes.div_ceil(1024).max(1))
            .unwrap_or(self.max_kib)
            .min(self.max_kib);
        if let Ok(permit) = Arc::clone(&self.sem).try_acquire_many_owned(cost) {
            held.permits.push(permit);
            return;
        }
        let more = Arc::clone(&self.sem).acquire_many_owned(cost);
        if held.permits.is_empty() {
            held.permits.extend(more.await.ok());
            return;
        }
        tokio::select! {
            permit = more => held.permits.extend(permit.ok()),
            over = Arc::clone(&self.over).acquire_owned() => held.over = over.ok(),
        }
    }
}

struct SearchExecCtx {
    store: Arc<dyn ObjectStore>,
    filter: Arc<CompiledSearchFilter>,
    cache: Option<Arc<DiskRangeCache>>,
    req_sem: Arc<Semaphore>,
    max_concurrent_requests: usize,
    cpu_sem: Arc<Semaphore>,
    mem_budget: Arc<MemoryBudget>,
    hit_sort: Option<SortStage>,
    max_hits_per_file: usize,
    hits_satisfied: Arc<AtomicBool>,
}

impl SearchExecCtx {
    fn new(
        store: Arc<dyn ObjectStore>,
        filter: Arc<CompiledSearchFilter>,
        cfg: &SearchConfig,
        cache: Option<Arc<DiskRangeCache>>,
    ) -> Self {
        let max_reqs = cfg.max_concurrent_requests.clamp(1, 256);
        let cpu_threads = std::thread::available_parallelism()
            .map_or(4, std::num::NonZeroUsize::get)
            .clamp(1, 64);
        let has_stats = filter.pipe.stats.is_some();
        let hit_sort = (!has_stats).then(|| filter.pipe.sort.clone()).flatten();
        let max_hits_per_file = filter.offset.saturating_add(filter.limit).min(MAX_LIMIT);
        Self {
            store,
            filter,
            cache,
            req_sem: Arc::new(Semaphore::new(max_reqs)),
            max_concurrent_requests: max_reqs,
            cpu_sem: Arc::new(Semaphore::new(cpu_threads)),
            mem_budget: Arc::new(MemoryBudget::new(cfg.memory_budget.as_u64())),
            hit_sort,
            max_hits_per_file,
            hits_satisfied: Arc::new(AtomicBool::new(false)),
        }
    }

    async fn head_object(&self, path: &ObjPath) -> Result<object_store::ObjectMeta, String> {
        let _permit = self
            .req_sem
            .acquire()
            .await
            .map_err(|_| "request semaphore closed".to_owned())?;
        self.store
            .head(path)
            .await
            .map_err(|e| format!("head failed: {e}"))
    }

    async fn get_object_bytes(
        &self,
        path: &ObjPath,
        etag_key: Option<&str>,
        est_size: Option<u64>,
        bytes_read: &mut u64,
        held: &mut HeldMemory,
    ) -> Result<Bytes, String> {
        let pre_reserve = est_size.unwrap_or(64 * 1024);
        self.mem_budget.acquire(pre_reserve, held).await;
        if let (Some(cache), Some(et)) = (&self.cache, etag_key) {
            let c = Arc::clone(cache);
            let p_str = path.as_ref().to_owned();
            let et_owned = et.to_owned();
            if let Ok(Some(hit)) = self
                .run_cpu(move || c.get(&p_str, &et_owned, 0, u64::MAX))
                .await
            {
                return Ok(hit);
            }
        }
        let _permit = self
            .req_sem
            .acquire()
            .await
            .map_err(|_| "request semaphore closed".to_owned())?;
        let res = self
            .store
            .get(path)
            .await
            .map_err(|e| format!("download failed: {e}"))?;
        let data = res
            .bytes()
            .await
            .map_err(|e| format!("read body failed: {e}"))?;
        *bytes_read = bytes_read.saturating_add(data.len() as u64);
        if let (Some(cache), Some(et)) = (&self.cache, etag_key) {
            let c = Arc::clone(cache);
            let p_str = path.as_ref().to_owned();
            let et_owned = et.to_owned();
            let payload = data.clone();
            let _ = self
                .run_cpu(move || c.put(&p_str, &et_owned, 0, u64::MAX, &payload))
                .await;
        }
        Ok(data)
    }

    async fn get_range_bytes(
        &self,
        path: &ObjPath,
        etag_key: &str,
        range: Range<u64>,
        bytes_read: &mut u64,
        held: &mut HeldMemory,
    ) -> Result<Bytes, String> {
        let len = range.end.saturating_sub(range.start);
        self.mem_budget.acquire(len, held).await;
        if let Some(ref cache) = self.cache {
            let c = Arc::clone(cache);
            let p_str = path.as_ref().to_owned();
            let et = etag_key.to_owned();
            let (s, e) = (range.start, range.end);
            if let Ok(Some(hit)) = self.run_cpu(move || c.get(&p_str, &et, s, e)).await {
                return Ok(hit);
            }
        }
        let _permit = self
            .req_sem
            .acquire()
            .await
            .map_err(|_| "request semaphore closed".to_owned())?;
        let data = self
            .store
            .get_range(path, range.clone())
            .await
            .map_err(|e| format!("range read failed: {e}"))?;
        *bytes_read = bytes_read.saturating_add(data.len() as u64);
        if let Some(ref cache) = self.cache {
            let c = Arc::clone(cache);
            let p_str = path.as_ref().to_owned();
            let et = etag_key.to_owned();
            let (s, e) = (range.start, range.end);
            let payload = data.clone();
            let _ = self
                .run_cpu(move || c.put(&p_str, &et, s, e, &payload))
                .await;
        }
        Ok(data)
    }

    async fn get_ranges_bytes(
        &self,
        path: &ObjPath,
        etag_key: &str,
        ranges: &[Range<u64>],
        bytes_read: &mut u64,
        held: &mut HeldMemory,
    ) -> Result<Vec<Bytes>, String> {
        let total_len: u64 = ranges
            .iter()
            .map(|r| r.end.saturating_sub(r.start))
            .fold(0u64, u64::saturating_add);
        self.mem_budget.acquire(total_len, held).await;
        let mut results: Vec<Option<Bytes>> = vec![None; ranges.len()];
        let mut missing_indices: Vec<usize> = Vec::new();
        let mut missing_ranges: Vec<Range<u64>> = Vec::new();

        if let Some(ref cache) = self.cache {
            let c = Arc::clone(cache);
            let p_str = path.as_ref().to_owned();
            let et = etag_key.to_owned();
            let req_ranges = ranges.to_vec();
            let hits = self
                .run_cpu(move || {
                    req_ranges
                        .into_iter()
                        .map(|r| c.get(&p_str, &et, r.start, r.end))
                        .collect::<Vec<_>>()
                })
                .await?;
            for (idx, hit_opt) in hits.into_iter().enumerate() {
                if let Some(b) = hit_opt {
                    results[idx] = Some(b);
                } else {
                    missing_indices.push(idx);
                    missing_ranges.push(ranges[idx].clone());
                }
            }
        } else {
            missing_indices.extend(0..ranges.len());
            missing_ranges.extend(ranges.iter().cloned());
        }

        if !missing_ranges.is_empty() {
            let mut fetched_all = Vec::with_capacity(missing_ranges.len());
            for chunk in missing_ranges.chunks(self.max_concurrent_requests) {
                let need = u32::try_from(chunk.len()).unwrap_or(1).max(1);
                let _permit = self
                    .req_sem
                    .acquire_many(need)
                    .await
                    .map_err(|_| "request semaphore closed".to_owned())?;
                let fetched = self
                    .store
                    .get_ranges(path, chunk)
                    .await
                    .map_err(|e| format!("range read failed: {e}"))?;
                fetched_all.extend(fetched);
            }
            if fetched_all.len() != missing_indices.len() {
                return Err("range read returned mismatched chunk count".to_owned());
            }
            let mut to_cache: Vec<(Range<u64>, Bytes)> = Vec::new();
            for ((idx, range), data) in missing_indices
                .into_iter()
                .zip(missing_ranges)
                .zip(fetched_all)
            {
                *bytes_read = bytes_read.saturating_add(data.len() as u64);
                if self.cache.is_some() {
                    to_cache.push((range, data.clone()));
                }
                results[idx] = Some(data);
            }
            if let Some(ref cache) = self.cache
                && !to_cache.is_empty()
            {
                let c = Arc::clone(cache);
                let p_str = path.as_ref().to_owned();
                let et = etag_key.to_owned();
                let _ = self
                    .run_cpu(move || {
                        for (r, d) in to_cache {
                            c.put(&p_str, &et, r.start, r.end, &d);
                        }
                    })
                    .await;
            }
        }

        Ok(results.into_iter().flatten().collect())
    }

    async fn run_cpu<F, T>(&self, f: F) -> Result<T, String>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        if outside_runtime() {
            return Ok(f());
        }
        let _permit = self
            .cpu_sem
            .acquire()
            .await
            .map_err(|_| "cpu semaphore closed".to_owned())?;
        tokio::task::spawn_blocking(f)
            .await
            .map_err(|e| format!("cpu worker join error: {e}"))
    }
}

/// An open Parquet file: its metadata and the parts of it that were read so far.
struct ParquetFile {
    path: ObjPath,
    etag_key: String,
    size: u64,
    meta: Arc<ParquetMetaData>,
    segments: Vec<(u64, Bytes)>,
    bytes_read: u64,
    held: HeldMemory,
}

impl ParquetFile {
    /// On an error the number of bytes read comes with it.
    async fn open(ctx: &SearchExecCtx, obj: &CandidateObject) -> Result<Self, (u64, String)> {
        let (size, etag_key) = if let Some(size) = obj.size {
            (size, obj.etag_cache_key(size))
        } else {
            let meta = ctx.head_object(&obj.location).await.map_err(|e| (0, e))?;
            let etag = meta.e_tag.filter(|s| !s.is_empty()).unwrap_or_else(|| {
                format!(
                    "lm:{}:sz:{}",
                    meta.last_modified.timestamp_nanos_opt().unwrap_or(0),
                    meta.size
                )
            });
            (meta.size, etag)
        };
        let mut bytes_read = 0;
        let mut held = HeldMemory::default();
        let path = obj.location.clone();
        let (meta, segments) =
            fetch_parquet_footer(ctx, &path, &etag_key, size, &mut bytes_read, &mut held)
                .await
                .map_err(|e| (bytes_read, e))?;
        Ok(Self {
            path,
            etag_key,
            size,
            meta,
            segments,
            bytes_read,
            held,
        })
    }

    fn row_group_rows(&self, rg_idx: usize) -> usize {
        usize::try_from(self.meta.row_group(rg_idx).num_rows()).unwrap_or(0)
    }

    /// Read the ranges that were not read yet.
    async fn fetch(
        &mut self,
        ctx: &SearchExecCtx,
        ranges: impl IntoIterator<Item = Range<u64>>,
    ) -> Result<(), String> {
        let missing: Vec<Range<u64>> = ranges
            .into_iter()
            .filter(|r| r.start < r.end && !segments_cover(&self.segments, r))
            .collect();
        if missing.is_empty() {
            return Ok(());
        }
        let coalesced = coalesce_ranges(missing, RANGE_COALESCE_GAP_BYTES, &self.segments);
        let fetched = ctx
            .get_ranges_bytes(
                &self.path,
                &self.etag_key,
                &coalesced,
                &mut self.bytes_read,
                &mut self.held,
            )
            .await?;
        if fetched.len() != coalesced.len() {
            return Err("range read returned mismatched chunk count".to_owned());
        }
        for (range, data) in coalesced.into_iter().zip(fetched) {
            let expected = usize::try_from(range.end - range.start).unwrap_or(usize::MAX);
            if data.len() != expected {
                return Err(format!(
                    "truncated range read: expected {expected} bytes, got {}",
                    data.len()
                ));
            }
            self.segments.push((range.start, data));
        }
        self.segments.sort_by_key(|(start, _)| *start);
        Ok(())
    }

    /// Load the place of every page, so that only the pages with wanted rows are read. Without
    /// it, as in a file that has no such index, whole columns are read.
    async fn load_page_places(&mut self, ctx: &SearchExecCtx) {
        let meta = Arc::clone(&self.meta);
        if meta.page_index().is_some() {
            return;
        }
        let places = meta.row_groups().iter().flat_map(RowGroupMetaData::columns);
        let ranges: Vec<Range<u64>> = places
            .filter_map(|c| {
                let start = u64::try_from(c.offset_index_offset()?).ok()?;
                Some(start..start + u64::try_from(c.offset_index_length()?).ok()?)
            })
            .collect();
        let (Some(start), Some(end)) = (
            ranges.iter().map(|r| r.start).min(),
            ranges.iter().map(|r| r.end).max(),
        ) else {
            return;
        };
        if end > self.size || self.fetch(ctx, std::iter::once(start..end)).await.is_err() {
            return;
        }
        let bytes = SparseRangeReader::new(self.size, self.segments.clone());
        let mut reader = ParquetMetaDataReader::new_with_metadata(meta.as_ref().clone())
            .with_column_index_policy(PageIndexPolicy::Skip)
            .with_offset_index_policy(PageIndexPolicy::Optional);
        if reader.read_page_indexes(&bytes).is_ok()
            && let Ok(meta) = reader.finish()
        {
            self.meta = Arc::new(meta);
        }
    }

    /// Read what is needed of these columns to decode the wanted rows of a row group, or all rows.
    async fn read_columns(
        &mut self,
        ctx: &SearchExecCtx,
        rg_idx: usize,
        names: &[&str],
        rows: Option<&[usize]>,
    ) -> Result<RowGroupReader, String> {
        let total = self.row_group_rows(rg_idx);
        let selection = rows.map(|rows| row_selection_from_indices(rows, total));
        if rows.is_some_and(|rows| rows.len() < total) {
            self.load_page_places(ctx).await;
        }
        let meta = Arc::clone(&self.meta);
        let mut leaves = Vec::with_capacity(names.len());
        let mut ranges = Vec::with_capacity(names.len());
        for &name in names {
            let rg = meta.row_group(rg_idx);
            let Some(leaf) = leaf_col_index(rg, name) else {
                continue;
            };
            leaves.push(leaf);
            let (start, len) = rg.column(leaf).byte_range();
            let pages = meta
                .page_index()
                .and_then(|index| index.page_locations(rg_idx, leaf));
            match (&selection, pages) {
                (Some(selection), Some(pages)) if !pages.is_empty() => {
                    let first = u64::try_from(pages[0].offset).unwrap_or(start);
                    ranges.push(start..first); // the dictionary
                    ranges.extend(selection.scan_ranges(pages));
                }
                _ => ranges.push(start..start.saturating_add(len)),
            }
        }
        self.fetch(ctx, ranges).await?;
        Ok(RowGroupReader {
            meta: Arc::clone(&self.meta),
            bytes: SparseRangeReader::new(self.size, self.segments.clone()),
            rg_idx,
            leaves,
            selection,
        })
    }
}

/// Columns of one row group, read and ready to decode.
struct RowGroupReader {
    meta: Arc<ParquetMetaData>,
    bytes: SparseRangeReader,
    rg_idx: usize,
    leaves: Vec<usize>,
    selection: Option<RowSelection>,
}

impl RowGroupReader {
    /// The file has none of the columns.
    fn has_no_columns(&self) -> bool {
        self.leaves.is_empty()
    }

    fn for_each_batch(self, mut f: impl FnMut(&RecordBatch)) -> Result<(), String> {
        if self.has_no_columns() {
            return Ok(());
        }
        let meta = ArrowReaderMetadata::try_new(self.meta, ArrowReaderOptions::new())
            .map_err(|e| format!("arrow schema error: {e}"))?;
        let mask = ProjectionMask::leaves(meta.parquet_schema(), self.leaves);
        let mut builder = ParquetRecordBatchReaderBuilder::new_with_metadata(self.bytes, meta)
            .with_row_groups(vec![self.rg_idx])
            .with_projection(mask)
            .with_batch_size(4096);
        if let Some(selection) = self.selection {
            builder = builder.with_row_selection(selection);
        }
        let batches = builder
            .build()
            .map_err(|e| format!("parquet reader build failed: {e}"))?;
        for batch in batches {
            let batch = batch.map_err(|e| format!("parquet batch decode failed: {e}"))?;
            if batch.num_rows() > 0 {
                f(&batch);
            }
        }
        Ok(())
    }
}

async fn fetch_parquet_footer(
    ctx: &SearchExecCtx,
    path: &ObjPath,
    etag_key: &str,
    file_size: u64,
    bytes_read: &mut u64,
    held: &mut HeldMemory,
) -> Result<(Arc<ParquetMetaData>, Vec<(u64, Bytes)>), String> {
    if file_size < 12 {
        return Err(format!("truncated parquet file ({file_size} bytes)"));
    }
    let suffix_len = file_size.min(PARQUET_FOOTER_PREFETCH_BYTES);
    let suffix_start = file_size - suffix_len;
    let tail = ctx
        .get_range_bytes(path, etag_key, suffix_start..file_size, bytes_read, held)
        .await
        .map_err(|e| format!("footer {e}"))?;
    let expected_tail = usize::try_from(suffix_len).unwrap_or(usize::MAX);
    if tail.len() != expected_tail || tail.len() < 8 {
        return Err("truncated parquet footer suffix".to_owned());
    }
    if &tail[tail.len() - 4..] != b"PAR1" {
        return Err("invalid parquet magic".to_owned());
    }
    let len_bytes: [u8; 4] = [
        tail[tail.len() - 8],
        tail[tail.len() - 7],
        tail[tail.len() - 6],
        tail[tail.len() - 5],
    ];
    let footer_len = u64::from(u32::from_le_bytes(len_bytes));
    let total_footer = footer_len.saturating_add(8);
    if footer_len == 0 || total_footer > file_size {
        return Err(format!("invalid parquet footer length ({footer_len})"));
    }
    let mut initial_segments = vec![(suffix_start, tail.clone())];
    let meta = if total_footer <= tail.len() as u64 {
        let start = tail.len() - usize::try_from(total_footer).unwrap_or(tail.len());
        let end = tail.len() - 8;
        ParquetMetaDataReader::decode_metadata(&tail[start..end])
            .map_err(|e| format!("corrupt parquet footer: {e}"))?
    } else {
        let footer_start = file_size - total_footer;
        let prefix = ctx
            .get_range_bytes(path, etag_key, footer_start..suffix_start, bytes_read, held)
            .await
            .map_err(|e| format!("footer prefix {e}"))?;
        let expected_prefix = usize::try_from(suffix_start - footer_start).unwrap_or(usize::MAX);
        if prefix.len() != expected_prefix {
            return Err("truncated parquet footer prefix".to_owned());
        }
        let mut combined = Vec::with_capacity(prefix.len() + tail.len() - 8);
        combined.extend_from_slice(&prefix);
        combined.extend_from_slice(&tail[..tail.len() - 8]);
        initial_segments.insert(0, (footer_start, prefix));
        ParquetMetaDataReader::decode_metadata(&combined)
            .map_err(|e| format!("corrupt parquet footer: {e}"))?
    };
    Ok((Arc::new(meta), initial_segments))
}

fn leaf_col_index(rg: &RowGroupMetaData, name: &str) -> Option<usize> {
    rg.columns().iter().position(|c| {
        let parts = c.column_descr().path().parts();
        parts.len() == 1 && parts[0] == name
    })
}

fn find_leaf_col<'a>(rg: &'a RowGroupMetaData, name: &str) -> Option<&'a ColumnChunkMetaData> {
    leaf_col_index(rg, name).map(|i| rg.column(i))
}

fn next_prefix_bytes(prefix: &[u8]) -> Option<Vec<u8>> {
    let mut out = prefix.to_vec();
    while let Some(last) = out.last_mut() {
        if *last < u8::MAX {
            *last += 1;
            return Some(out);
        }
        out.pop();
    }
    None
}

fn decode_exact_trace_id_16(hex: &str) -> Option<[u8; 16]> {
    if hex.len() != 32 {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 16];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Some(out)
}

fn kv_meta_str<'a>(meta: &'a ParquetMetaData, key: &str) -> Option<&'a str> {
    meta.file_metadata()
        .key_value_metadata()?
        .iter()
        .find(|kv| kv.key == key)
        .and_then(|kv| kv.value.as_deref())
}

fn file_pruned_by_body_token_filter(
    parquet_meta: &ParquetMetaData,
    schema_kind: ParquetSchemaKind,
    filter: &CompiledSearchFilter,
) -> bool {
    if schema_kind != ParquetSchemaKind::Logs || filter.required_body_literals.is_empty() {
        return false;
    }
    let Some(encoded) = kv_meta_str(parquet_meta, BODY_TOKEN_FILTER_META_KEY) else {
        return false;
    };
    let Some(token_filter) = BodyTokenFilter::decode_metadata_value(encoded) else {
        return false;
    };
    filter
        .required_body_literals
        .iter()
        .any(|lit| !token_filter.might_contain_literal(lit))
}

/// The keys of the word index that every matching row has.
fn needed_keys(
    filter: &CompiledSearchFilter,
    kind: ParquetSchemaKind,
    version: WordIndexVersion,
) -> Vec<u64> {
    let mut keys = Vec::new();
    if kind != ParquetSchemaKind::Metrics {
        match version {
            WordIndexVersion::V1 => keys.extend(&filter.required_words),
            WordIndexVersion::V2 => keys.extend(&filter.required_words_v2),
        }
        keys.extend(filter.exact_trace_id_bytes.and_then(|id| trace_id_key(&id)));
    }
    if !filter.service.is_empty() && !filter.service.contains(['*', '?']) {
        keys.push(service_key(filter.service.as_bytes()));
    }
    keys
}

/// The rows that can match, from the word index of the file. `None` when the search needs no
/// exact word, trace id or service, or when the file has no index.
async fn rows_by_word_index(
    ctx: &SearchExecCtx,
    file: &mut ParquetFile,
    schema_kind: ParquetSchemaKind,
) -> Option<Vec<usize>> {
    if file.meta.num_row_groups() != 1 {
        return None;
    }
    let (version, raw) = if let Some(raw) = kv_meta_str(&file.meta, WORD_INDEX_META_KEY_V2) {
        (WordIndexVersion::V2, raw)
    } else if let Some(raw) = kv_meta_str(&file.meta, WORD_INDEX_META_KEY) {
        (WordIndexVersion::V1, raw)
    } else {
        return None;
    };
    let keys = needed_keys(&ctx.filter, schema_kind, version);
    if keys.is_empty() {
        return None;
    }
    let rows = file.row_group_rows(0);
    let index = WordIndexLayout::from_meta(raw, rows, file.size)?;
    let ranges: Vec<Range<u64>> = keys.iter().map(|&key| index.range(key)).collect();
    file.fetch(ctx, ranges.clone()).await.ok()?;
    let bytes = SparseRangeReader::new(file.size, file.segments.clone());
    let mut keep = vec![true; rows.div_ceil(CHUNK_ROWS)];
    for (&key, range) in keys.iter().zip(ranges) {
        let len = usize::try_from(range.end - range.start).ok()?;
        let bytes = bytes.get_bytes(range.start, len).ok()?;
        index.keep_chunks_with(key, &bytes, &mut keep);
    }
    let chunk = |i: usize| i * CHUNK_ROWS..((i + 1) * CHUNK_ROWS).min(rows);
    Some(
        (0..keep.len())
            .filter(|&i| keep[i])
            .flat_map(chunk)
            .collect(),
    )
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Convert a lowercase hex prefix into byte range bounds `[lo, hi_excl)` for raw binary `trace_id`.
/// Returns `None` if `hex` contains any non-hex character (meaning raw binary hex encoding can never match).
fn hex_prefix_byte_bounds(hex: &str) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
    let bytes = hex.as_bytes();
    let mut lo = Vec::with_capacity(bytes.len().div_ceil(2));
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        let hi = hex_nibble(bytes[i])?;
        let l = hex_nibble(bytes[i + 1])?;
        lo.push((hi << 4) | l);
        i += 2;
    }
    if i < bytes.len() {
        let hi = hex_nibble(bytes[i])?;
        let low_byte = hi << 4;
        lo.push(low_byte);
        let mut hi_excl = lo.clone();
        if let Some(last) = hi_excl.last_mut() {
            if *last <= 0xE0 {
                *last += 0x10;
                return Some((lo, Some(hi_excl)));
            }
            hi_excl.pop();
            return Some((lo, next_prefix_bytes(&hi_excl)));
        }
        return Some((lo, None));
    }
    let hi_excl = next_prefix_bytes(&lo);
    Some((lo, hi_excl))
}

#[allow(clippy::cast_sign_loss)]
fn int64_col_stats(col: &ColumnChunkMetaData) -> Option<(i64, i64, Option<u64>)> {
    if let Some(Statistics::Int64(s)) = col.statistics()
        && let (Some(&min_v), Some(&max_v)) = (s.min_opt(), s.max_opt())
    {
        return Some((min_v, max_v, s.null_count_opt()));
    }
    None
}

fn col_all_null(col: &ColumnChunkMetaData, num_rows: u64) -> bool {
    num_rows > 0
        && col
            .statistics()
            .and_then(Statistics::null_count_opt)
            .is_some_and(|n| n >= num_rows)
}

#[allow(clippy::cast_sign_loss)]
fn row_group_pruned_by_time(
    rg: &RowGroupMetaData,
    schema_kind: ParquetSchemaKind,
    filter: &CompiledSearchFilter,
) -> bool {
    if filter.from_ns.is_none() && filter.to_ns.is_none() {
        return false;
    }
    let num_rows = u64::try_from(rg.num_rows()).unwrap_or(0);
    if num_rows == 0 {
        return true;
    }
    match schema_kind {
        ParquetSchemaKind::Traces | ParquetSchemaKind::Metrics => {
            let col_name = if schema_kind == ParquetSchemaKind::Traces {
                "start_time_unix_nano"
            } else {
                "time_unix_nano"
            };
            let Some(col) = find_leaf_col(rg, col_name) else {
                return !filter.matches_time(0);
            };
            if col_all_null(col, num_rows) {
                return !filter.matches_time(0);
            }
            if let Some((min_v, max_v, nulls)) = int64_col_stats(col) {
                let min_u = min_v.max(0) as u64;
                let max_u = max_v.max(0) as u64;
                if let Some(lo) = filter.from_ns
                    && lo > 0
                    && max_u < lo
                {
                    return true;
                }
                if let Some(hi) = filter.to_ns
                    && nulls == Some(0)
                    && min_u > hi
                {
                    return true;
                }
            }
            false
        }
        ParquetSchemaKind::Logs => {
            let t_col = find_leaf_col(rg, "time_unix_nano");
            let o_col = find_leaf_col(rg, "observed_time_unix_nano");
            let t_all_null = t_col.is_none_or(|c| col_all_null(c, num_rows));
            let o_all_null = o_col.is_none_or(|c| col_all_null(c, num_rows));
            if t_all_null && o_all_null {
                return !filter.matches_time(0);
            }
            let t_stats = t_col.and_then(int64_col_stats);
            let o_stats = o_col.and_then(int64_col_stats);

            if let Some(lo) = filter.from_ns
                && lo > 0
            {
                let t_below =
                    t_all_null || t_stats.is_some_and(|(_, t_max, _)| (t_max.max(0) as u64) < lo);
                let o_below =
                    o_all_null || o_stats.is_some_and(|(_, o_max, _)| (o_max.max(0) as u64) < lo);
                if t_below && o_below {
                    return true;
                }
            }
            if let Some(hi) = filter.to_ns {
                if let Some((t_min, _, t_nulls)) = t_stats
                    && t_nulls == Some(0)
                    && t_min > 0
                    && (t_min as u64) > hi
                {
                    return true;
                }
                let t_always_zero = t_all_null || t_stats.is_some_and(|(_, t_max, _)| t_max <= 0);
                if t_always_zero
                    && let Some((o_min, _, o_nulls)) = o_stats
                    && o_nulls == Some(0)
                    && (o_min.max(0) as u64) > hi
                {
                    return true;
                }
            }
            false
        }
    }
}

fn row_group_pruned_by_stats(
    rg: &RowGroupMetaData,
    schema_kind: ParquetSchemaKind,
    filter: &CompiledSearchFilter,
) -> bool {
    let num_rows = u64::try_from(rg.num_rows()).unwrap_or(0);
    if num_rows == 0 {
        return true;
    }
    if row_group_pruned_by_time(rg, schema_kind, filter) {
        return true;
    }

    // Severity pruning applies to logs only.
    if schema_kind == ParquetSchemaKind::Logs && filter.min_severity > 0 {
        let Some(sev_col) = find_leaf_col(rg, "severity_number") else {
            return true;
        };
        if col_all_null(sev_col, num_rows) {
            return true;
        }
        if let Some(Statistics::Int32(s)) = sev_col.statistics()
            && let Some(&max_sev) = s.max_opt()
            && max_sev < i32::from(filter.min_severity)
        {
            return true;
        }
    }

    // Service name statistics pruning (exact or literal prefix before wildcard).
    if !filter.service.is_empty() && !filter.matches_service("") {
        let Some(svc_col) = find_leaf_col(rg, "service_name") else {
            return true;
        };
        if col_all_null(svc_col, num_rows) {
            return true;
        }
        if let Some(Statistics::ByteArray(s)) = svc_col.statistics()
            && let (Some(min_b), Some(max_b)) = (s.min_bytes_opt(), s.max_bytes_opt())
        {
            let wild_idx = filter.service.find(['*', '?']);
            match wild_idx {
                None => {
                    let target = filter.service.as_bytes();
                    if target < min_b || target > max_b {
                        return true;
                    }
                }
                Some(idx) if idx > 0 => {
                    let prefix = &filter.service.as_bytes()[..idx];
                    if max_b < prefix {
                        return true;
                    }
                    if let Some(next_b) = next_prefix_bytes(prefix)
                        && min_b >= next_b.as_slice()
                    {
                        return true;
                    }
                }
                Some(_) => {}
            }
        }
    }

    // Binary trace_id prefix pruning for logs & traces.
    if !filter.trace_id_hex.is_empty()
        && matches!(
            schema_kind,
            ParquetSchemaKind::Logs | ParquetSchemaKind::Traces
        )
    {
        let Some(tid_col) = find_leaf_col(rg, "trace_id") else {
            return true;
        };
        if col_all_null(tid_col, num_rows) {
            return true;
        }
        let is_binary = matches!(
            tid_col.column_descr().physical_type(),
            PhysicalType::BYTE_ARRAY | PhysicalType::FIXED_LEN_BYTE_ARRAY
        ) && !matches!(
            tid_col.column_descr().logical_type_ref(),
            Some(LogicalType::String)
        );
        if is_binary {
            let Some((lo, hi_excl)) = hex_prefix_byte_bounds(&filter.trace_id_hex) else {
                return true;
            };
            let bounds = match tid_col.statistics() {
                Some(Statistics::ByteArray(s)) => s.min_bytes_opt().zip(s.max_bytes_opt()),
                Some(Statistics::FixedLenByteArray(s)) => s.min_bytes_opt().zip(s.max_bytes_opt()),
                _ => None,
            };
            if let Some((min_b, max_b)) = bounds {
                if max_b < lo.as_slice() {
                    return true;
                }
                if let Some(ref hi) = hi_excl
                    && min_b >= hi.as_slice()
                {
                    return true;
                }
            }
        }
    }

    false
}

fn row_selection_from_indices(indices: &[usize], total_rows: usize) -> RowSelection {
    let mut selectors = Vec::new();
    let mut cursor = 0usize;
    let mut i = 0usize;
    while i < indices.len() {
        let start = indices[i];
        if start > cursor {
            selectors.push(RowSelector::skip(start - cursor));
        }
        let mut end = start + 1;
        i += 1;
        while i < indices.len() && indices[i] == end {
            end += 1;
            i += 1;
        }
        selectors.push(RowSelector::select(end - start));
        cursor = end;
    }
    if cursor < total_rows {
        selectors.push(RowSelector::skip(total_rows - cursor));
    }
    RowSelection::from(selectors)
}

fn has_text_filter(filter: &CompiledSearchFilter) -> bool {
    filter.regex.is_some() || !filter.pipe_regexes.is_empty() || !filter.phrases.is_empty()
}

fn has_service_filter(filter: &CompiledSearchFilter) -> bool {
    !filter.service.is_empty() && filter.service != "*"
}

/// A text column, plain or dictionary encoded.
enum TextColumn<'a> {
    Plain(&'a StringArray),
    Dictionary(&'a DictionaryArray<Int32Type>, &'a StringArray),
}

impl<'a> TextColumn<'a> {
    fn of(batch: &'a RecordBatch, name: &str) -> Option<Self> {
        let col = batch.column_by_name(name)?;
        if let Some(dict) = col.as_dictionary_opt::<Int32Type>() {
            return Some(Self::Dictionary(dict, dict.values().as_string_opt()?));
        }
        col.as_string_opt().map(Self::Plain)
    }

    fn get(&self, row: usize) -> Option<&'a str> {
        match self {
            Self::Plain(col) => (!col.is_null(row)).then(|| col.value(row)),
            Self::Dictionary(col, values) => {
                let key = (!col.is_null(row)).then(|| col.keys().value(row))?;
                Some(values.value(usize::try_from(key).ok()?))
            }
        }
    }
}

fn service_batch_matches(batch: &RecordBatch, filter: &CompiledSearchFilter, out: &mut Vec<bool>) {
    let rows = 0..batch.num_rows();
    let empty = filter.matches_service("");
    match TextColumn::of(batch, "service_name") {
        Some(TextColumn::Dictionary(col, values)) => {
            let by_key: Vec<bool> = (0..values.len())
                .map(|i| filter.matches_service(values.value(i)))
                .collect();
            let key = |row| usize::try_from(col.keys().value(row)).ok();
            out.extend(
                rows.map(|row| match key(row).filter(|_| !col.is_null(row)) {
                    Some(key) => by_key.get(key).copied().unwrap_or(empty),
                    None => empty,
                }),
            );
        }
        Some(col) => {
            out.extend(rows.map(|row| col.get(row).map_or(empty, |s| filter.matches_service(s))));
        }
        None => out.extend(rows.map(|_| empty)),
    }
}

/// The time of every row of a batch, `0` where there is none.
fn row_times(batch: &RecordBatch, kind: ParquetSchemaKind) -> impl Fn(usize) -> u64 + '_ {
    let col = |name| {
        batch
            .column_by_name(name)
            .and_then(|c| c.as_primitive_opt::<TimestampNanosecondType>())
    };
    let (main, other) = match kind {
        ParquetSchemaKind::Logs => (col("time_unix_nano"), col("observed_time_unix_nano")),
        ParquetSchemaKind::Traces => (col("start_time_unix_nano"), None),
        ParquetSchemaKind::Metrics => (col("time_unix_nano"), None),
    };
    move |row| {
        let at = |col: Option<&PrimitiveArray<TimestampNanosecondType>>| {
            let col = col.filter(|c| !c.is_null(row))?;
            u64::try_from(col.value(row)).ok().filter(|&t| t > 0)
        };
        at(main).or_else(|| at(other)).unwrap_or(0)
    }
}

/// Which rows of a batch have the wanted trace id.
fn trace_id_matches(batch: &RecordBatch, filter: &CompiledSearchFilter, out: &mut Vec<bool>) {
    let rows = 0..batch.num_rows();
    let col = batch.column_by_name("trace_id");
    // A longer id also matches by its first bytes.
    if let Some(want) = &filter.exact_trace_id_bytes {
        if let Some(col) = col.and_then(|c| c.as_fixed_size_binary_opt()) {
            out.extend(rows.map(|row| !col.is_null(row) && col.value(row).starts_with(want)));
            return;
        }
        if let Some(col) = col.and_then(|c| c.as_binary_opt::<i32>()) {
            out.extend(rows.map(|row| !col.is_null(row) && col.value(row).starts_with(want)));
            return;
        }
    }
    out.extend(rows.map(|row| filter.matches_trace_id_hex(&hex_id_col_at(batch, "trace_id", row))));
}

/// Which rows of a batch match the regexes and phrases.
fn text_matches(
    batch: &RecordBatch,
    kind: ParquetSchemaKind,
    filter: &CompiledSearchFilter,
    out: &mut Vec<bool>,
) {
    let rows = 0..batch.num_rows();
    let mut matcher = filter.text_matcher();
    let name = match kind {
        ParquetSchemaKind::Logs => "body",
        ParquetSchemaKind::Traces => "span_name",
        ParquetSchemaKind::Metrics => "metric_name",
    };
    let text = TextColumn::of(batch, name);
    let text = |row| text.as_ref().and_then(|t| t.get(row)).unwrap_or_default();
    if kind != ParquetSchemaKind::Metrics {
        out.extend(rows.map(|row| matcher.is_match(text(row))));
        return;
    }
    let labels = TextColumn::of(batch, "labels_json");
    let values = batch
        .column_by_name("value")
        .and_then(|c| c.as_any().downcast_ref::<Float64Array>());
    out.extend(rows.map(|row| {
        let name = text(row);
        if matcher.is_match(name) {
            return true;
        }
        let labels = labels
            .as_ref()
            .and_then(|l| l.get(row))
            .filter(|s| !s.is_empty());
        let labels = labels.unwrap_or("{}");
        matcher.is_match(&match values.filter(|v| !v.is_null(row)) {
            Some(v) => format!("{name}={} {labels}", v.value(row)),
            None => format!("{name} {labels}"),
        })
    }));
}

#[allow(clippy::too_many_lines)]
fn needed_agg_sort_cols(
    schema_kind: ParquetSchemaKind,
    filter: &CompiledSearchFilter,
    hit_sort: Option<&SortStage>,
) -> Vec<&'static str> {
    let mut cols: Vec<&'static str> = Vec::new();
    let mut push = |c: &'static str| {
        if !cols.contains(&c) {
            cols.push(c);
        }
    };

    let needs_ts = filter.group_by != GroupBy::None
        || filter.pipe.timechart.is_some()
        || hit_sort.is_some()
        || filter.pipe.stats.as_ref().is_some_and(|s| {
            s.group_by.contains(&PipeDimension::Hour)
                || s.aggs
                    .iter()
                    .any(|a| a.func.field() == Some(MetricField::TimestampNs))
        });
    let needs_service = filter.group_by == GroupBy::Service
        || hit_sort.is_some()
        || filter
            .pipe
            .stats
            .as_ref()
            .is_some_and(|s| s.group_by.contains(&PipeDimension::Service))
        || filter
            .pipe
            .timechart
            .as_ref()
            .is_some_and(|t| t.group_by == Some(PipeDimension::Service));
    let needs_severity = filter.group_by == GroupBy::Severity
        || hit_sort.is_some_and(|s| matches!(s.field.as_str(), "severity" | "severity_number"))
        || filter.pipe.stats.as_ref().is_some_and(|s| {
            s.group_by.contains(&PipeDimension::Severity)
                || s.aggs
                    .iter()
                    .any(|a| a.func.field() == Some(MetricField::SeverityNumber))
        })
        || filter.pipe.timechart.as_ref().is_some_and(|t| {
            t.group_by == Some(PipeDimension::Severity)
                || t.agg.func.field() == Some(MetricField::SeverityNumber)
        });
    let needs_body_bytes = hit_sort.is_some_and(|s| s.field == "body_bytes")
        || filter.pipe.stats.as_ref().is_some_and(|s| {
            s.aggs
                .iter()
                .any(|a| a.func.field() == Some(MetricField::BodyBytes))
        })
        || filter
            .pipe
            .timechart
            .as_ref()
            .is_some_and(|t| t.agg.func.field() == Some(MetricField::BodyBytes));
    let needs_duration = hit_sort
        .is_some_and(|s| matches!(s.field.as_str(), "duration_ms" | "duration_ns"))
        || filter.pipe.stats.as_ref().is_some_and(|s| {
            s.aggs.iter().any(|a| {
                matches!(
                    a.func.field(),
                    Some(MetricField::DurationMs | MetricField::DurationNs)
                )
            })
        })
        || filter.pipe.timechart.as_ref().is_some_and(|t| {
            matches!(
                t.agg.func.field(),
                Some(MetricField::DurationMs | MetricField::DurationNs)
            )
        });
    let needs_span_name = filter.group_by == GroupBy::SpanName
        || hit_sort.is_some_and(|s| s.field == "span_name")
        || filter
            .pipe
            .stats
            .as_ref()
            .is_some_and(|s| s.group_by.contains(&PipeDimension::SpanName))
        || filter
            .pipe
            .timechart
            .as_ref()
            .is_some_and(|t| t.group_by == Some(PipeDimension::SpanName));
    let needs_status = filter.group_by == GroupBy::Status
        || hit_sort.is_some_and(|s| matches!(s.field.as_str(), "status" | "status_code"))
        || filter
            .pipe
            .stats
            .as_ref()
            .is_some_and(|s| s.group_by.contains(&PipeDimension::Status))
        || filter
            .pipe
            .timechart
            .as_ref()
            .is_some_and(|t| t.group_by == Some(PipeDimension::Status));
    let needs_metric_name = filter.group_by == GroupBy::Metric
        || hit_sort.is_some_and(|s| matches!(s.field.as_str(), "metric" | "metric_name"))
        || filter
            .pipe
            .stats
            .as_ref()
            .is_some_and(|s| s.group_by.contains(&PipeDimension::Metric))
        || filter
            .pipe
            .timechart
            .as_ref()
            .is_some_and(|t| t.group_by == Some(PipeDimension::Metric));
    let needs_metric_val = hit_sort.is_some_and(|s| s.field == "metric_value")
        || filter.pipe.stats.as_ref().is_some_and(|s| {
            s.aggs
                .iter()
                .any(|a| a.func.field() == Some(MetricField::MetricValue))
        })
        || filter
            .pipe
            .timechart
            .as_ref()
            .is_some_and(|t| t.agg.func.field() == Some(MetricField::MetricValue));

    match schema_kind {
        ParquetSchemaKind::Logs => {
            if needs_ts {
                push("time_unix_nano");
                push("observed_time_unix_nano");
            }
            if needs_service {
                push("service_name");
            }
            if needs_severity {
                push("severity_number");
                push("severity_text");
            }
            if needs_body_bytes {
                push("body");
            }
        }
        ParquetSchemaKind::Traces => {
            if needs_ts {
                push("start_time_unix_nano");
            }
            if needs_service {
                push("service_name");
            }
            if needs_span_name || needs_body_bytes {
                push("span_name");
            }
            if needs_duration {
                push("duration_ns");
            }
            if needs_status {
                push("status_code");
            }
        }
        ParquetSchemaKind::Metrics => {
            if needs_ts {
                push("time_unix_nano");
            }
            if needs_service {
                push("service_name");
            }
            if needs_metric_name || needs_body_bytes {
                push("metric_name");
            }
            if needs_metric_val || needs_body_bytes {
                push("value");
            }
            if needs_body_bytes {
                push("labels_json");
            }
        }
    }
    cols
}

fn hit_payload_cols(schema_kind: ParquetSchemaKind) -> &'static [&'static str] {
    match schema_kind {
        ParquetSchemaKind::Logs => &[
            "time_unix_nano",
            "observed_time_unix_nano",
            "severity_number",
            "severity_text",
            "service_name",
            "trace_id",
            "span_id",
            "body",
            "raw_otlp_log",
        ],
        ParquetSchemaKind::Traces => &[
            "start_time_unix_nano",
            "service_name",
            "span_name",
            "trace_id",
            "span_id",
            "duration_ns",
            "status_code",
            "raw_otlp_span",
        ],
        ParquetSchemaKind::Metrics => &[
            "time_unix_nano",
            "service_name",
            "metric_name",
            "metric_type",
            "value",
            "labels_json",
        ],
    }
}

#[allow(clippy::cast_sign_loss)]
fn extract_log_ts_at(batch: &RecordBatch, row: usize) -> u64 {
    let primary_ts = batch
        .column_by_name("time_unix_nano")
        .and_then(|c| c.as_primitive_opt::<TimestampNanosecondType>())
        .filter(|c| !c.is_null(row))
        .map_or(0, |c| c.value(row).max(0) as u64);
    if primary_ts > 0 {
        primary_ts
    } else {
        batch
            .column_by_name("observed_time_unix_nano")
            .and_then(|c| c.as_primitive_opt::<TimestampNanosecondType>())
            .filter(|c| !c.is_null(row))
            .map_or(0, |c| c.value(row).max(0) as u64)
    }
}

#[allow(clippy::cast_sign_loss)]
fn extract_single_ts_at(batch: &RecordBatch, col_name: &str, row: usize) -> u64 {
    batch
        .column_by_name(col_name)
        .and_then(|c| c.as_primitive_opt::<TimestampNanosecondType>())
        .filter(|c| !c.is_null(row))
        .map_or(0, |c| c.value(row).max(0) as u64)
}

#[allow(clippy::too_many_lines)]
fn build_hit_from_batch(
    batch: &RecordBatch,
    row: usize,
    schema_kind: ParquetSchemaKind,
    source_file: &str,
) -> SearchHit {
    match schema_kind {
        ParquetSchemaKind::Logs => {
            let ts_ns = extract_log_ts_at(batch, row);
            let sev_num = batch
                .column_by_name("severity_number")
                .and_then(|c| c.as_any().downcast_ref::<UInt8Array>())
                .filter(|c| !c.is_null(row))
                .map_or(0, |c| c.value(row));
            let raw_sev_text = str_col_at(batch, "severity_text", row).unwrap_or_default();
            let sev_text = if raw_sev_text.is_empty() && sev_num > 0 {
                severity_num_to_text(sev_num).to_owned()
            } else {
                raw_sev_text
            };
            let svc = str_col_at(batch, "service_name", row).unwrap_or_default();
            let tid_hex = hex_id_col_at(batch, "trace_id", row);
            let sid_hex = hex_id_col_at(batch, "span_id", row);
            let body = str_col_at(batch, "body", row).unwrap_or_default();
            let attrs = batch
                .column_by_name("raw_otlp_log")
                .and_then(|c| c.as_any().downcast_ref::<BinaryArray>())
                .filter(|c| !c.is_null(row))
                .map_or_else(
                    || "{}".to_owned(),
                    |c| extract_otlp_attrs_json(c.value(row), 6),
                );
            SearchHit {
                signal: "logs".to_owned(),
                timestamp_ns: ts_ns,
                service_name: svc,
                severity_number: sev_num,
                severity_text: sev_text,
                trace_id: tid_hex,
                span_id: sid_hex,
                span_name: String::new(),
                duration_ns: 0,
                status_code: 0,
                body,
                metric_name: String::new(),
                metric_value: None,
                attributes_json: attrs,
                source_file: source_file.to_owned(),
            }
        }
        ParquetSchemaKind::Traces => {
            let ts_ns = extract_single_ts_at(batch, "start_time_unix_nano", row);
            let svc = str_col_at(batch, "service_name", row).unwrap_or_default();
            let span_name = str_col_at(batch, "span_name", row).unwrap_or_default();
            let tid_hex = hex_id_col_at(batch, "trace_id", row);
            let sid_hex = hex_id_col_at(batch, "span_id", row);
            let duration_ns = duration_col_at(batch, "duration_ns", row);
            let status_code = status_col_at(batch, "status_code", row);
            let attrs = batch
                .column_by_name("raw_otlp_span")
                .and_then(|c| c.as_any().downcast_ref::<BinaryArray>())
                .filter(|c| !c.is_null(row))
                .map_or_else(
                    || "{}".to_owned(),
                    |c| extract_otlp_attrs_json(c.value(row), 9),
                );
            SearchHit {
                signal: "traces".to_owned(),
                timestamp_ns: ts_ns,
                service_name: svc,
                severity_number: 0,
                severity_text: String::new(),
                trace_id: tid_hex,
                span_id: sid_hex,
                span_name,
                duration_ns,
                status_code,
                body: String::new(),
                metric_name: String::new(),
                metric_value: None,
                attributes_json: attrs,
                source_file: source_file.to_owned(),
            }
        }
        ParquetSchemaKind::Metrics => {
            let ts_ns = extract_single_ts_at(batch, "time_unix_nano", row);
            let svc = str_col_at(batch, "service_name", row).unwrap_or_default();
            let metric_name = str_col_at(batch, "metric_name", row).unwrap_or_default();
            let metric_type = str_col_at(batch, "metric_type", row).unwrap_or_default();
            let value = batch
                .column_by_name("value")
                .and_then(|c| c.as_any().downcast_ref::<Float64Array>())
                .filter(|c| !c.is_null(row))
                .map(|c| c.value(row));
            let labels_json = str_col_at(batch, "labels_json", row)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "{}".to_owned());
            let formatted = match value {
                Some(v) => format!("{metric_name}={v} {labels_json}"),
                None => format!("{metric_name} {labels_json}"),
            };
            SearchHit {
                signal: "metrics".to_owned(),
                timestamp_ns: ts_ns,
                service_name: svc,
                severity_number: 0,
                severity_text: metric_type,
                trace_id: String::new(),
                span_id: String::new(),
                span_name: String::new(),
                duration_ns: 0,
                status_code: 0,
                body: formatted,
                metric_name,
                metric_value: value,
                attributes_json: labels_json,
                source_file: source_file.to_owned(),
            }
        }
    }
}

#[derive(Clone)]
enum SortKeyValue {
    U64(u64),
    F64(f64),
    Str(String),
    None,
}

impl SortKeyValue {
    fn cmp_val(&self, other: &Self) -> std::cmp::Ordering {
        match (self, other) {
            (Self::U64(a), Self::U64(b)) => a.cmp(b),
            (Self::F64(a), Self::F64(b)) => a.total_cmp(b),
            (Self::Str(a), Self::Str(b)) => a.cmp(b),
            _ => std::cmp::Ordering::Equal,
        }
    }
}

fn extract_sort_key(row: &MatchedRowRef<'_>, field: &str) -> SortKeyValue {
    match field {
        "timestamp" | "timestamp_ns" => SortKeyValue::U64(row.timestamp_ns),
        "duration_ms" | "duration_ns" => SortKeyValue::U64(row.duration_ns),
        "metric_value" => SortKeyValue::F64(row.metric_value.unwrap_or(f64::NEG_INFINITY)),
        "service" | "service_name" => SortKeyValue::Str(row.service_name.to_owned()),
        "severity" | "severity_number" => SortKeyValue::U64(u64::from(row.severity_number)),
        "span_name" => SortKeyValue::Str(row.span_name.to_owned()),
        "status" | "status_code" => SortKeyValue::U64(u64::from(row.status_code)),
        "metric" | "metric_name" => SortKeyValue::Str(row.metric_name.to_owned()),
        "signal" => SortKeyValue::Str(row.signal.to_owned()),
        "body_bytes" => SortKeyValue::U64(row.body_bytes as u64),
        _ => SortKeyValue::None,
    }
}

enum PendingHitPayload {
    Materialized(Box<SearchHit>),
    ParquetRow {
        file_id: usize,
        rg_idx: usize,
        row_in_rg: usize,
    },
}

struct SortedHitCandidate {
    sort_key: SortKeyValue,
    timestamp_ns: u64,
    source_file: String,
    service_name: String,
    seq: u64,
    payload: PendingHitPayload,
}

struct DeferredParquetFile {
    file: ParquetFile,
    source_file: String,
    schema_kind: ParquetSchemaKind,
}

impl DeferredParquetFile {
    /// Read whole rows, in order. An error goes into the report.
    async fn read_hits(
        &mut self,
        ctx: &SearchExecCtx,
        rg_idx: usize,
        rows: &[usize],
        acc: &mut SearchAccumulator,
    ) -> Vec<SearchHit> {
        let mut hits = Vec::with_capacity(rows.len());
        let names = hit_payload_cols(self.schema_kind);
        let read = self.file.read_columns(ctx, rg_idx, names, Some(rows)).await;
        let read = read.and_then(|reader| {
            reader.for_each_batch(|batch| {
                hits.extend((0..batch.num_rows()).map(|row| {
                    build_hit_from_batch(batch, row, self.schema_kind, &self.source_file)
                }));
            })
        });
        let bytes = std::mem::take(&mut self.file.bytes_read);
        acc.report.bytes_read = acc.report.bytes_read.saturating_add(bytes);
        self.file.held = HeldMemory::default();
        if let Err(e) = read {
            acc.record_file_error(&self.source_file, &e);
            return Vec::new();
        }
        hits
    }
}

fn sort_candidates(cands: &mut [SortedHitCandidate], sort: &SortStage) {
    cands.sort_by(|a, b| {
        let primary = a.sort_key.cmp_val(&b.sort_key);
        let ordered = if sort.descending {
            primary.reverse()
        } else {
            primary
        };
        ordered
            .then_with(|| b.timestamp_ns.cmp(&a.timestamp_ns))
            .then_with(|| a.source_file.cmp(&b.source_file))
            .then_with(|| a.service_name.cmp(&b.service_name))
            .then_with(|| a.seq.cmp(&b.seq))
    });
}

fn compact_candidates(
    cands: &mut Vec<SortedHitCandidate>,
    sort: &SortStage,
    offset: usize,
    limit: usize,
) {
    let keep = offset.saturating_add(limit).min(MAX_LIMIT);
    let compact_at = keep.saturating_mul(2).max(256);
    if cands.len() >= compact_at {
        sort_candidates(cands, sort);
        cands.truncate(keep);
    }
}

/// Keep the rows for which `test` says so. It gets every batch with an empty list and adds one
/// answer per row. A file without the columns gives `missing` for every row.
async fn keep_rows(
    ctx: &SearchExecCtx,
    file: &mut ParquetFile,
    rg_idx: usize,
    names: &[&str],
    rows: Option<Vec<usize>>,
    missing: bool,
    test: impl Fn(&RecordBatch, &mut Vec<bool>) + Send + 'static,
) -> Result<Option<Vec<usize>>, String> {
    if rows.as_ref().is_some_and(Vec::is_empty) {
        return Ok(rows);
    }
    let reader = file
        .read_columns(ctx, rg_idx, names, rows.as_deref())
        .await?;
    if reader.has_no_columns() {
        return Ok(if missing { rows } else { Some(Vec::new()) });
    }
    let kept = ctx.run_cpu(move || {
        let mut out = Vec::new();
        let mut pos = 0;
        let mut keep = Vec::new();
        reader.for_each_batch(|batch| {
            keep.clear();
            test(batch, &mut keep);
            let hits = (pos..).zip(&keep).filter(|(_, keep)| **keep);
            out.extend(hits.map(|(i, _)| rows.as_ref().map_or(i, |rows| rows[i])));
            pos += batch.num_rows();
        })?;
        Ok::<_, String>(out)
    });
    kept.await?.map(Some)
}

/// The matching rows of a row group out of `rows`, or out of all when that is `None`. The result
/// is `None` when every row matches. The cheap columns go first.
async fn filter_rg_surviving_rows(
    ctx: &SearchExecCtx,
    file: &mut ParquetFile,
    rg_idx: usize,
    schema_kind: ParquetSchemaKind,
    mut rows: Option<Vec<usize>>,
) -> Result<Option<Vec<usize>>, String> {
    let filter = &ctx.filter;
    if schema_kind == ParquetSchemaKind::Logs && filter.min_severity > 0 {
        let min = filter.min_severity;
        rows = keep_rows(
            ctx,
            file,
            rg_idx,
            &["severity_number"],
            rows,
            false,
            move |batch, out| {
                let col = batch
                    .column_by_name("severity_number")
                    .and_then(|c| c.as_any().downcast_ref::<UInt8Array>());
                let severity = |row| col.filter(|c| !c.is_null(row)).map_or(0, |c| c.value(row));
                out.extend((0..batch.num_rows()).map(|row| severity(row) >= min));
            },
        )
        .await?;
    }
    if filter.from_ns.is_some() || filter.to_ns.is_some() {
        let names: &[&str] = match schema_kind {
            ParquetSchemaKind::Logs => &["time_unix_nano", "observed_time_unix_nano"],
            ParquetSchemaKind::Traces => &["start_time_unix_nano"],
            ParquetSchemaKind::Metrics => &["time_unix_nano"],
        };
        let f = Arc::clone(filter);
        rows = keep_rows(
            ctx,
            file,
            rg_idx,
            names,
            rows,
            filter.matches_time(0),
            move |batch, out| {
                let time = row_times(batch, schema_kind);
                out.extend((0..batch.num_rows()).map(|row| f.matches_time(time(row))));
            },
        )
        .await?;
    }
    if has_service_filter(filter) {
        let f = Arc::clone(filter);
        let missing = filter.matches_service("");
        rows = keep_rows(
            ctx,
            file,
            rg_idx,
            &["service_name"],
            rows,
            missing,
            move |batch, out| {
                service_batch_matches(batch, &f, out);
            },
        )
        .await?;
    }
    if !filter.trace_id_hex.is_empty() && schema_kind != ParquetSchemaKind::Metrics {
        let f = Arc::clone(filter);
        rows = keep_rows(
            ctx,
            file,
            rg_idx,
            &["trace_id"],
            rows,
            false,
            move |batch, out| {
                trace_id_matches(batch, &f, out);
            },
        )
        .await?;
    }
    if has_text_filter(filter) {
        let (names, empty): (&[&str], &str) = match schema_kind {
            ParquetSchemaKind::Logs => (&["body"], ""),
            ParquetSchemaKind::Traces => (&["span_name"], ""),
            ParquetSchemaKind::Metrics => (&["metric_name", "value", "labels_json"], " {}"),
        };
        let missing = filter.matches_text("") || filter.matches_text(empty);
        let f = Arc::clone(filter);
        rows = keep_rows(
            ctx,
            file,
            rg_idx,
            names,
            rows,
            missing,
            move |batch, out| {
                text_matches(batch, schema_kind, &f, out);
            },
        )
        .await?;
    }
    Ok(rows)
}

enum RgRowMatches {
    All(usize),
    Indices(Vec<usize>),
}

impl RgRowMatches {
    fn len(&self) -> usize {
        match self {
            Self::All(n) => *n,
            Self::Indices(v) => v.len(),
        }
    }

    fn slice_rows(&self, rel_lo: usize, rel_hi: usize, dst: &mut Vec<usize>) {
        match self {
            Self::All(_) => dst.extend(rel_lo..rel_hi),
            Self::Indices(v) => dst.extend_from_slice(&v[rel_lo..rel_hi]),
        }
    }
}

struct CompactRowData {
    signal: &'static str,
    timestamp_ns: u64,
    service_name: String,
    severity_number: u8,
    severity_text: String,
    span_name: String,
    duration_ns: u64,
    status_code: u8,
    body_bytes: usize,
    metric_name: String,
    metric_value: Option<f64>,
    group_key: Option<String>,
    rg_idx: usize,
    row_in_rg: usize,
}

impl CompactRowData {
    fn as_ref(&self) -> MatchedRowRef<'_> {
        MatchedRowRef {
            signal: self.signal,
            timestamp_ns: self.timestamp_ns,
            service_name: &self.service_name,
            severity_number: self.severity_number,
            severity_text: &self.severity_text,
            span_name: &self.span_name,
            duration_ns: self.duration_ns,
            status_code: self.status_code,
            body_bytes: self.body_bytes,
            metric_name: &self.metric_name,
            metric_value: self.metric_value,
        }
    }
}

struct OrderedFileBuckets {
    order: Vec<String>,
    map: HashMap<String, (u64, u64, u64)>,
}

impl OrderedFileBuckets {
    fn new() -> Self {
        Self {
            order: Vec::new(),
            map: HashMap::new(),
        }
    }

    fn record(&mut self, key: String, ts_ns: u64) {
        self.merge(key, 1, ts_ns, ts_ns);
    }

    fn merge(&mut self, key: String, count: u64, min_ts: u64, max_ts: u64) {
        if let Some(entry) = self.map.get_mut(&key) {
            entry.0 += count;
            entry.1 = entry.1.min(min_ts);
            entry.2 = entry.2.max(max_ts);
        } else {
            self.order.push(key.clone());
            self.map.insert(key, (count, min_ts, max_ts));
        }
    }

    /// Count a batch by the keys of its dictionary. `false` when the group is not such a column.
    fn count_by_dictionary(
        &mut self,
        batch: &RecordBatch,
        kind: ParquetSchemaKind,
        group_by: GroupBy,
    ) -> bool {
        let (name, empty) = match (group_by, kind) {
            (GroupBy::Service, _) => ("service_name", "unknown"),
            (GroupBy::SpanName, ParquetSchemaKind::Traces) => ("span_name", "(none)"),
            (GroupBy::Metric, ParquetSchemaKind::Metrics) => ("metric_name", "(none)"),
            _ => return false,
        };
        let Some(TextColumn::Dictionary(col, values)) = TextColumn::of(batch, name) else {
            return false;
        };
        let time = row_times(batch, kind);
        let mut groups = vec![(0u64, u64::MAX, 0u64); values.len() + 1];
        let mut order = Vec::new();
        for (row, key) in col.keys().iter().enumerate() {
            let key = key.and_then(|k| usize::try_from(k).ok());
            let key = key.unwrap_or(values.len()).min(values.len());
            let ts = time(row);
            let group = &mut groups[key];
            if group.0 == 0 {
                order.push(key);
            }
            *group = (group.0 + 1, group.1.min(ts), group.2.max(ts));
        }
        for key in order {
            let (count, min_ts, max_ts) = groups[key];
            let text = if key < values.len() {
                values.value(key)
            } else {
                ""
            };
            let text = if text.is_empty() { empty } else { text };
            self.merge(text.to_owned(), count, min_ts, max_ts);
        }
        true
    }

    fn into_vec(mut self) -> Vec<(String, u64, u64, u64)> {
        self.order
            .into_iter()
            .filter_map(|k| self.map.remove(&k).map(|(c, lo, hi)| (k, c, lo, hi)))
            .collect()
    }
}

enum FileAggPayload {
    None,
    BucketsOnly(Vec<(String, u64, u64, u64)>),
    Rows(Vec<CompactRowData>),
}

enum FileScanKind {
    Parquet {
        rg_matches: Vec<(usize, RgRowMatches)>,
        deferred: Option<DeferredParquetFile>,
    },
    Ndjson {
        hits: Vec<SearchHit>,
    },
}

struct FileScanOutcome {
    file_idx: usize,
    source_file: String,
    pruned: bool,
    scanned: bool,
    bytes_read: u64,
    rows_scanned: u64,
    matched_count: u64,
    errors: Vec<String>,
    agg: FileAggPayload,
    kind: FileScanKind,
}

impl FileScanOutcome {
    fn not_scanned(
        file_idx: usize,
        source_file: String,
        bytes_read: u64,
        errors: Vec<String>,
    ) -> Self {
        Self {
            file_idx,
            source_file,
            pruned: errors.is_empty(),
            scanned: false,
            bytes_read,
            rows_scanned: 0,
            matched_count: 0,
            errors,
            agg: FileAggPayload::None,
            kind: FileScanKind::Parquet {
                rg_matches: Vec::new(),
                deferred: None,
            },
        }
    }
}

#[allow(clippy::too_many_lines)]
fn extract_compact_row_from_batch(
    batch: Option<&RecordBatch>,
    r: usize,
    schema_kind: ParquetSchemaKind,
    filter: &CompiledSearchFilter,
    needs_metric_body_bytes: bool,
    rg_idx: usize,
    orig_row: usize,
) -> CompactRowData {
    match schema_kind {
        ParquetSchemaKind::Logs => {
            let ts = batch.map_or(0, |b| extract_log_ts_at(b, r));
            let sv = batch
                .and_then(|b| str_col_at(b, "service_name", r))
                .unwrap_or_default();
            let sn = batch
                .and_then(|b| b.column_by_name("severity_number"))
                .and_then(|c| c.as_any().downcast_ref::<UInt8Array>())
                .filter(|c| !c.is_null(r))
                .map_or(0, |c| c.value(r));
            let raw_st = batch
                .and_then(|b| str_col_at(b, "severity_text", r))
                .unwrap_or_default();
            let st = if raw_st.is_empty() && sn > 0 {
                severity_num_to_text(sn).to_owned()
            } else {
                raw_st
            };
            let b_len = batch
                .and_then(|b| str_col_at(b, "body", r))
                .map_or(0, |s| s.len());
            let gk = filter.group_by.key_for_log(ts, &sv, sn, &st);
            CompactRowData {
                signal: "logs",
                timestamp_ns: ts,
                service_name: sv,
                severity_number: sn,
                severity_text: st,
                span_name: String::new(),
                duration_ns: 0,
                status_code: 0,
                body_bytes: b_len,
                metric_name: String::new(),
                metric_value: None,
                group_key: gk,
                rg_idx,
                row_in_rg: orig_row,
            }
        }
        ParquetSchemaKind::Traces => {
            let ts = batch.map_or(0, |b| extract_single_ts_at(b, "start_time_unix_nano", r));
            let sv = batch
                .and_then(|b| str_col_at(b, "service_name", r))
                .unwrap_or_default();
            let sp = batch
                .and_then(|b| str_col_at(b, "span_name", r))
                .unwrap_or_default();
            let dur = batch.map_or(0, |b| duration_col_at(b, "duration_ns", r));
            let sc = batch.map_or(0, |b| status_col_at(b, "status_code", r));
            let b_len = sp.len();
            let gk = filter.group_by.key_for_trace(ts, &sv, &sp, sc);
            CompactRowData {
                signal: "traces",
                timestamp_ns: ts,
                service_name: sv,
                severity_number: 0,
                severity_text: String::new(),
                span_name: sp,
                duration_ns: dur,
                status_code: sc,
                body_bytes: b_len,
                metric_name: String::new(),
                metric_value: None,
                group_key: gk,
                rg_idx,
                row_in_rg: orig_row,
            }
        }
        ParquetSchemaKind::Metrics => {
            let ts = batch.map_or(0, |b| extract_single_ts_at(b, "time_unix_nano", r));
            let sv = batch
                .and_then(|b| str_col_at(b, "service_name", r))
                .unwrap_or_default();
            let mn = batch
                .and_then(|b| str_col_at(b, "metric_name", r))
                .unwrap_or_default();
            let mv = batch
                .and_then(|b| b.column_by_name("value"))
                .and_then(|c| c.as_any().downcast_ref::<Float64Array>())
                .filter(|c| !c.is_null(r))
                .map(|c| c.value(r));
            let b_len = if needs_metric_body_bytes {
                let labels = batch
                    .and_then(|b| str_col_at(b, "labels_json", r))
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "{}".to_owned());
                match mv {
                    Some(v) => format!("{mn}={v} {labels}").len(),
                    None => format!("{mn} {labels}").len(),
                }
            } else {
                0
            };
            let gk = filter.group_by.key_for_metric(ts, &sv, &mn);
            CompactRowData {
                signal: "metrics",
                timestamp_ns: ts,
                service_name: sv,
                severity_number: 0,
                severity_text: String::new(),
                span_name: String::new(),
                duration_ns: 0,
                status_code: 0,
                body_bytes: b_len,
                metric_name: mn,
                metric_value: mv,
                group_key: gk,
                rg_idx,
                row_in_rg: orig_row,
            }
        }
    }
}

type RgAggOutput = (OrderedFileBuckets, Vec<CompactRowData>);

/// The groups or the compact rows of the matching rows of one row group.
async fn read_aggregates(
    ctx: &SearchExecCtx,
    file: &mut ParquetFile,
    rg_idx: usize,
    schema_kind: ParquetSchemaKind,
    rows: Option<Vec<usize>>,
    buckets_only: bool,
) -> Result<RgAggOutput, String> {
    let filter = Arc::clone(&ctx.filter);
    let count = rows.as_ref().map_or(file.row_group_rows(rg_idx), Vec::len);
    let names = needed_agg_sort_cols(schema_kind, &filter, ctx.hit_sort.as_ref());
    let reader = file
        .read_columns(ctx, rg_idx, &names, rows.as_deref())
        .await?;
    let is_body_bytes = |func: AggFunc| func.field() == Some(MetricField::BodyBytes);
    let needs_metric_body_bytes = ctx
        .hit_sort
        .as_ref()
        .is_some_and(|s| s.field == "body_bytes")
        || filter
            .pipe
            .stats
            .as_ref()
            .is_some_and(|s| s.aggs.iter().any(|a| is_body_bytes(a.func)))
        || filter
            .pipe
            .timechart
            .as_ref()
            .is_some_and(|t| is_body_bytes(t.agg.func));
    let output = ctx.run_cpu(move || {
        let mut buckets = OrderedFileBuckets::new();
        let mut rows_out = Vec::with_capacity(if buckets_only { 0 } else { count });
        let mut pos = 0;
        let mut add = |batch: Option<&RecordBatch>, len: usize| {
            if buckets_only
                && let Some(batch) = batch
                && buckets.count_by_dictionary(batch, schema_kind, filter.group_by)
            {
                pos += len;
                return;
            }
            for row in 0..len {
                let row = extract_compact_row_from_batch(
                    batch,
                    row,
                    schema_kind,
                    &filter,
                    needs_metric_body_bytes,
                    rg_idx,
                    rows.as_ref().map_or(pos + row, |rows| rows[pos + row]),
                );
                if !buckets_only {
                    rows_out.push(row);
                } else if let Some(key) = row.group_key {
                    buckets.record(key, row.timestamp_ns);
                }
            }
            pos += len;
        };
        if reader.has_no_columns() {
            add(None, count);
        } else {
            reader.for_each_batch(|batch| add(Some(batch), batch.num_rows()))?;
        }
        Ok((buckets, rows_out))
    });
    output.await?
}

#[allow(clippy::too_many_lines)]
async fn scan_parquet_object_concurrent(
    ctx: Arc<SearchExecCtx>,
    file_idx: usize,
    obj: CandidateObject,
) -> FileScanOutcome {
    let source_file = obj.location.as_ref().to_owned();
    let mut file = match ParquetFile::open(&ctx, &obj).await {
        Ok(file) => file,
        Err((read, e)) => {
            return FileScanOutcome::not_scanned(file_idx, source_file, read, vec![e]);
        }
    };
    let parquet_meta = Arc::clone(&file.meta);
    let columns = parquet_meta.file_metadata().schema().get_fields();
    let schema_kind = detect_parquet_schema_kind(|name| columns.iter().any(|c| c.name() == name));
    let matches_signal = match schema_kind {
        ParquetSchemaKind::Logs => ctx.filter.signal.matches_logs(),
        ParquetSchemaKind::Traces => ctx.filter.signal.matches_traces(),
        ParquetSchemaKind::Metrics => ctx.filter.signal.matches_metrics(),
    };
    if !matches_signal
        || (schema_kind == ParquetSchemaKind::Metrics && !ctx.filter.trace_id_hex.is_empty())
        || file_pruned_by_body_token_filter(&parquet_meta, schema_kind, &ctx.filter)
    {
        return FileScanOutcome::not_scanned(file_idx, source_file, file.bytes_read, Vec::new());
    }

    let num_rgs = parquet_meta.num_row_groups();
    let selected_rgs: Vec<usize> = (0..num_rgs)
        .filter(|&i| {
            !row_group_pruned_by_stats(parquet_meta.row_group(i), schema_kind, &ctx.filter)
        })
        .collect();
    let mut word_rows = None;
    if !selected_rgs.is_empty() {
        word_rows = rows_by_word_index(&ctx, &mut file, schema_kind).await;
    }
    if num_rgs > 0 && (selected_rgs.is_empty() || word_rows.as_ref().is_some_and(Vec::is_empty)) {
        return FileScanOutcome::not_scanned(file_idx, source_file, file.bytes_read, Vec::new());
    }

    let needs_rows = ctx.filter.pipe.stats.is_some()
        || ctx.filter.pipe.timechart.is_some()
        || ctx.hit_sort.is_some();
    let buckets_only = ctx.filter.group_by != GroupBy::None && !needs_rows;

    let mut rows_scanned = 0u64;
    let mut matched_count = 0u64;
    let mut rg_matches: Vec<(usize, RgRowMatches)> = Vec::new();
    let mut file_buckets = OrderedFileBuckets::new();
    let mut compact_rows: Vec<CompactRowData> = Vec::new();
    let mut errors: Vec<String> = Vec::new();

    for rg_idx in selected_rgs {
        let rg_rows = file.row_group_rows(rg_idx);
        let candidates = word_rows.take();
        let looked_at = candidates.as_ref().map_or(rg_rows, Vec::len);
        rows_scanned = rows_scanned.saturating_add(looked_at as u64);
        let rows = match filter_rg_surviving_rows(&ctx, &mut file, rg_idx, schema_kind, candidates)
            .await
        {
            Ok(rows) => rows,
            Err(e) => {
                errors.push(e);
                break;
            }
        };
        let matched = rows.as_ref().map_or(rg_rows, Vec::len);
        if matched == 0 {
            continue;
        }
        matched_count = matched_count.saturating_add(matched as u64);
        if buckets_only || needs_rows {
            match read_aggregates(
                &ctx,
                &mut file,
                rg_idx,
                schema_kind,
                rows.clone(),
                buckets_only,
            )
            .await
            {
                Ok((buckets, rows_out)) => {
                    for (key, count, min_ts, max_ts) in buckets.into_vec() {
                        file_buckets.merge(key, count, min_ts, max_ts);
                    }
                    compact_rows.extend(rows_out);
                }
                Err(e) => {
                    errors.push(e);
                    break;
                }
            }
        }
        rg_matches.push((
            rg_idx,
            rows.map_or(RgRowMatches::All(rg_rows), RgRowMatches::Indices),
        ));
    }

    let bytes_read = std::mem::take(&mut file.bytes_read);
    let keep_deferred = matched_count > 0
        && (ctx.hit_sort.is_some() || !ctx.hits_satisfied.load(Ordering::Acquire));
    let deferred = keep_deferred.then(|| {
        // Keep cached segments only when small relative to memory budget to keep ready queue lean.
        let seg_bytes: usize = file.segments.iter().map(|(_, b)| b.len()).sum();
        let seg_cap = usize::try_from(
            u64::from(ctx.mem_budget.max_kib)
                .saturating_mul(1024)
                .saturating_div(ctx.max_concurrent_requests.max(1) as u64),
        )
        .unwrap_or(usize::MAX);
        if seg_bytes > seg_cap.max(256 * 1024) {
            file.segments = Vec::new();
        }
        file.held = HeldMemory::default();
        DeferredParquetFile {
            file,
            source_file: source_file.clone(),
            schema_kind,
        }
    });

    let agg = if buckets_only {
        FileAggPayload::BucketsOnly(file_buckets.into_vec())
    } else if needs_rows {
        FileAggPayload::Rows(compact_rows)
    } else {
        FileAggPayload::None
    };

    FileScanOutcome {
        file_idx,
        source_file,
        pruned: false,
        scanned: true,
        bytes_read,
        rows_scanned,
        matched_count,
        errors,
        agg,
        kind: FileScanKind::Parquet {
            rg_matches,
            deferred,
        },
    }
}

async fn scan_ndjson_object_concurrent(
    ctx: Arc<SearchExecCtx>,
    file_idx: usize,
    obj: CandidateObject,
) -> FileScanOutcome {
    let source_file = obj.location.as_ref().to_owned();
    let mut held = HeldMemory::default();
    let mut bytes_read = 0u64;
    let etag_opt = obj.size.map(|sz| obj.etag_cache_key(sz));
    let raw = match ctx
        .get_object_bytes(
            &obj.location,
            etag_opt.as_deref(),
            obj.size,
            &mut bytes_read,
            &mut held,
        )
        .await
    {
        Ok(b) => b,
        Err(e) => {
            return FileScanOutcome {
                file_idx,
                source_file,
                pruned: false,
                scanned: false,
                bytes_read,
                rows_scanned: 0,
                matched_count: 0,
                errors: vec![e],
                agg: FileAggPayload::None,
                kind: FileScanKind::Ndjson { hits: Vec::new() },
            };
        }
    };
    let f = Arc::clone(&ctx.filter);
    let sf = source_file.clone();
    let keep_hits = if ctx.hit_sort.is_none() && ctx.hits_satisfied.load(Ordering::Acquire) {
        0
    } else {
        ctx.max_hits_per_file
    };
    let hit_sort = ctx.hit_sort.clone();
    let buckets_only = f.group_by != GroupBy::None
        && f.pipe.stats.is_none()
        && f.pipe.timechart.is_none()
        && hit_sort.is_none();
    let needs_rows = f.pipe.stats.is_some() || f.pipe.timechart.is_some() || hit_sort.is_some();

    let res = ctx
        .run_cpu(move || {
            let lower = sf.to_ascii_lowercase();
            let mut local_filter_acc = NdjsonLocalCollector {
                rows_scanned: 0,
                matched_count: 0,
                keep_hits,
                hit_sort,
                buckets_only,
                needs_rows,
                buckets: OrderedFileBuckets::new(),
                rows: Vec::new(),
                hits: Vec::new(),
            };
            scan_ndjson_file_local(&lower, &raw, &sf, &f, &mut local_filter_acc)?;
            Ok::<_, String>(local_filter_acc)
        })
        .await;

    match res {
        Ok(Ok(local)) => {
            let agg = if local.buckets_only {
                FileAggPayload::BucketsOnly(local.buckets.into_vec())
            } else if local.needs_rows {
                FileAggPayload::Rows(local.rows)
            } else {
                FileAggPayload::None
            };
            FileScanOutcome {
                file_idx,
                source_file,
                pruned: false,
                scanned: true,
                bytes_read,
                rows_scanned: local.rows_scanned,
                matched_count: local.matched_count,
                errors: Vec::new(),
                agg,
                kind: FileScanKind::Ndjson { hits: local.hits },
            }
        }
        Ok(Err(e)) | Err(e) => FileScanOutcome {
            file_idx,
            source_file,
            pruned: false,
            scanned: false,
            bytes_read,
            rows_scanned: 0,
            matched_count: 0,
            errors: vec![e],
            agg: FileAggPayload::None,
            kind: FileScanKind::Ndjson { hits: Vec::new() },
        },
    }
}

struct NdjsonLocalCollector {
    rows_scanned: u64,
    matched_count: u64,
    keep_hits: usize,
    hit_sort: Option<SortStage>,
    buckets_only: bool,
    needs_rows: bool,
    buckets: OrderedFileBuckets,
    rows: Vec<CompactRowData>,
    hits: Vec<SearchHit>,
}

#[allow(clippy::too_many_lines)]
fn scan_ndjson_file_local(
    lower_path: &str,
    raw: &[u8],
    source_file: &str,
    filter: &CompiledSearchFilter,
    out: &mut NdjsonLocalCollector,
) -> Result<(), String> {
    let data = decompress_bounded(lower_path, raw)?;
    let path_is_traces = path_has_segment(source_file, "traces");

    for line in data.split(|&b| b == b'\n') {
        let trimmed = line.trim_ascii();
        if trimmed.is_empty() {
            continue;
        }
        out.rows_scanned += 1;
        let mut row = ParsedNdjsonRow::parse(trimmed);
        let is_trace = if row.explicit_signal == "traces" {
            true
        } else if row.explicit_signal == "logs" {
            false
        } else {
            path_is_traces
                || !row.span_name.is_empty()
                || (row.has_trace_metrics && row.body.is_empty())
        };
        if (is_trace && !filter.signal.matches_traces())
            || (!is_trace && !filter.signal.matches_logs())
        {
            continue;
        }
        if row.service.is_empty() {
            "unknown".clone_into(&mut row.service);
        }
        if !filter.matches_time(row.ts_ns)
            || !filter.matches_service(&row.service)
            || !filter.matches_trace_id_hex(&row.trace_hex)
        {
            continue;
        }
        let hit = if is_trace {
            if !filter.matches_text(&row.span_name) {
                continue;
            }
            let gk = filter.group_by.key_for_trace(
                row.ts_ns,
                &row.service,
                &row.span_name,
                row.status_code,
            );
            out.matched_count += 1;
            if out.buckets_only {
                if let Some(k) = gk {
                    out.buckets.record(k, row.ts_ns);
                }
            } else if out.needs_rows {
                out.rows.push(CompactRowData {
                    signal: "traces",
                    timestamp_ns: row.ts_ns,
                    service_name: row.service.clone(),
                    severity_number: 0,
                    severity_text: String::new(),
                    span_name: row.span_name.clone(),
                    duration_ns: row.duration_ns,
                    status_code: row.status_code,
                    body_bytes: row.span_name.len(),
                    metric_name: String::new(),
                    metric_value: None,
                    group_key: gk,
                    rg_idx: 0,
                    row_in_rg: 0,
                });
            }
            let want_hit = out.hit_sort.is_some() || out.hits.len() < out.keep_hits;
            want_hit.then(|| SearchHit {
                signal: "traces".to_owned(),
                timestamp_ns: row.ts_ns,
                service_name: row.service,
                severity_number: 0,
                severity_text: String::new(),
                trace_id: row.trace_hex,
                span_id: row.span_hex,
                span_name: row.span_name,
                duration_ns: row.duration_ns,
                status_code: row.status_code,
                body: String::new(),
                metric_name: String::new(),
                metric_value: None,
                attributes_json: if row.attrs_json.is_empty() {
                    "{}".to_owned()
                } else {
                    row.attrs_json
                },
                source_file: source_file.to_owned(),
            })
        } else {
            let sev_num = row.explicit_sev_num.unwrap_or_else(|| {
                if row.sev_text.is_empty() {
                    0
                } else {
                    severity_from_label(&row.sev_text)
                }
            });
            if sev_num < filter.min_severity {
                continue;
            }
            if row.body.is_empty() {
                row.body = String::from_utf8_lossy(trimmed).into_owned();
            }
            if !filter.matches_text(&row.body) {
                continue;
            }
            if row.sev_text.is_empty() && sev_num > 0 {
                severity_num_to_text(sev_num).clone_into(&mut row.sev_text);
            }
            let gk = filter
                .group_by
                .key_for_log(row.ts_ns, &row.service, sev_num, &row.sev_text);
            out.matched_count += 1;
            if out.buckets_only {
                if let Some(k) = gk {
                    out.buckets.record(k, row.ts_ns);
                }
            } else if out.needs_rows {
                out.rows.push(CompactRowData {
                    signal: "logs",
                    timestamp_ns: row.ts_ns,
                    service_name: row.service.clone(),
                    severity_number: sev_num,
                    severity_text: row.sev_text.clone(),
                    span_name: String::new(),
                    duration_ns: 0,
                    status_code: 0,
                    body_bytes: row.body.len(),
                    metric_name: String::new(),
                    metric_value: None,
                    group_key: gk,
                    rg_idx: 0,
                    row_in_rg: 0,
                });
            }
            let want_hit = out.hit_sort.is_some() || out.hits.len() < out.keep_hits;
            want_hit.then(|| SearchHit {
                signal: "logs".to_owned(),
                timestamp_ns: row.ts_ns,
                service_name: row.service,
                severity_number: sev_num,
                severity_text: row.sev_text,
                trace_id: row.trace_hex,
                span_id: row.span_hex,
                span_name: String::new(),
                duration_ns: 0,
                status_code: 0,
                body: row.body,
                metric_name: String::new(),
                metric_value: None,
                attributes_json: if row.attrs_json.is_empty() {
                    "{}".to_owned()
                } else {
                    row.attrs_json
                },
                source_file: source_file.to_owned(),
            })
        };
        if let Some(h) = hit {
            out.hits.push(h);
        }
    }
    Ok(())
}

async fn scan_object_concurrent(
    ctx: Arc<SearchExecCtx>,
    file_idx: usize,
    obj: CandidateObject,
) -> FileScanOutcome {
    let lower = obj.location.as_ref().to_ascii_lowercase();
    if lower.ends_with(".parquet") {
        scan_parquet_object_concurrent(ctx, file_idx, obj).await
    } else {
        scan_ndjson_object_concurrent(ctx, file_idx, obj).await
    }
}

async fn materialize_parquet_rg_hits(
    ctx: &SearchExecCtx,
    df: &mut DeferredParquetFile,
    rg_idx: usize,
    row_indices: &[usize],
    acc: &mut SearchAccumulator,
) {
    if row_indices.is_empty() {
        return;
    }
    for hit in df.read_hits(ctx, rg_idx, row_indices, acc).await {
        acc.push_hit(hit);
    }
}

#[allow(clippy::too_many_lines)]
async fn fold_file_outcome(
    ctx: &SearchExecCtx,
    outcome: FileScanOutcome,
    acc: &mut SearchAccumulator,
    deferred_files: &mut Vec<DeferredParquetFile>,
    sorted_candidates: &mut Vec<SortedHitCandidate>,
    sort_seq: &mut u64,
) {
    acc.report.bytes_read = acc.report.bytes_read.saturating_add(outcome.bytes_read);
    acc.report.rows_scanned = acc.report.rows_scanned.saturating_add(outcome.rows_scanned);
    if outcome.pruned {
        acc.report.files_pruned += 1;
    }
    if outcome.scanned {
        acc.report.files_scanned += 1;
    }
    for e in &outcome.errors {
        acc.record_file_error(&outcome.source_file, e);
    }

    if outcome.matched_count == 0 {
        return;
    }

    let start_global = acc.report.rows_matched;
    let end_global = start_global.saturating_add(outcome.matched_count);

    match outcome.agg {
        FileAggPayload::None => {
            acc.report.rows_matched = end_global;
            if acc.hit_sort.is_none() && end_global > acc.end_u64 {
                acc.report.truncated = true;
            }
        }
        FileAggPayload::BucketsOnly(entries) => {
            acc.report.rows_matched = end_global;
            if acc.hit_sort.is_none() && end_global > acc.end_u64 {
                acc.report.truncated = true;
            }
            for (k, c, lo, hi) in entries {
                acc.agg.merge_entry(&k, c, lo, hi);
            }
        }
        FileAggPayload::Rows(rows) => {
            let mut deferred_file_id: Option<usize> = None;
            let mut deferred_holder = match outcome.kind {
                FileScanKind::Parquet {
                    rg_matches: _,
                    deferred,
                } => (deferred, None),
                FileScanKind::Ndjson { hits } => (None, Some(hits)),
            };
            let mut pq_hit_rows_by_rg: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
            let mut ndjson_hit_iter = deferred_holder.1.take().map(Vec::into_iter);

            for row in rows {
                let row_ref = row.as_ref();
                let need_hit = acc.record_match(&row_ref, row.group_key.clone());
                let nd_hit = ndjson_hit_iter.as_mut().and_then(Iterator::next);
                if need_hit {
                    if let Some(ref sort) = acc.hit_sort {
                        let payload = if let Some(h) = nd_hit {
                            PendingHitPayload::Materialized(Box::new(h))
                        } else {
                            let fid = *deferred_file_id.get_or_insert_with(|| {
                                let id = deferred_files.len();
                                if let Some(df) = deferred_holder.0.take() {
                                    deferred_files.push(df);
                                }
                                id
                            });
                            PendingHitPayload::ParquetRow {
                                file_id: fid,
                                rg_idx: row.rg_idx,
                                row_in_rg: row.row_in_rg,
                            }
                        };
                        let seq = *sort_seq;
                        *sort_seq = sort_seq.saturating_add(1);
                        sorted_candidates.push(SortedHitCandidate {
                            sort_key: extract_sort_key(&row_ref, &sort.field),
                            timestamp_ns: row.timestamp_ns,
                            source_file: outcome.source_file.clone(),
                            service_name: row.service_name,
                            seq,
                            payload,
                        });
                        compact_candidates(sorted_candidates, sort, acc.offset, acc.limit);
                    } else if let Some(h) = nd_hit {
                        acc.push_hit(h);
                    } else {
                        pq_hit_rows_by_rg
                            .entry(row.rg_idx)
                            .or_default()
                            .push(row.row_in_rg);
                    }
                }
            }
            if !pq_hit_rows_by_rg.is_empty()
                && let Some(mut df) = deferred_holder.0
            {
                for (rg_idx, indices) in pq_hit_rows_by_rg {
                    materialize_parquet_rg_hits(ctx, &mut df, rg_idx, &indices, acc).await;
                }
            }
            if acc.hit_sort.is_none() && acc.report.rows_matched >= acc.end_u64 {
                ctx.hits_satisfied.store(true, Ordering::Release);
            }
            return;
        }
    }

    // For FileAggPayload::None and FileAggPayload::BucketsOnly, hit_sort is None.
    // Materialize ONLY rows falling inside [offset_u64, end_u64).
    let win_lo = start_global.max(acc.offset_u64);
    let win_hi = end_global.min(acc.end_u64);
    if win_lo < win_hi {
        let rel_lo = usize::try_from(win_lo - start_global).unwrap_or(0);
        let rel_hi = usize::try_from(win_hi - start_global).unwrap_or(0);
        match outcome.kind {
            FileScanKind::Parquet {
                rg_matches,
                deferred: Some(mut df),
            } => {
                let mut cursor = 0usize;
                for (rg_idx, rgm) in rg_matches {
                    let rg_len = rgm.len();
                    let rg_end = cursor + rg_len;
                    let ov_lo = rel_lo.max(cursor);
                    let ov_hi = rel_hi.min(rg_end);
                    if ov_lo < ov_hi {
                        let mut indices = Vec::with_capacity(ov_hi - ov_lo);
                        rgm.slice_rows(ov_lo - cursor, ov_hi - cursor, &mut indices);
                        materialize_parquet_rg_hits(ctx, &mut df, rg_idx, &indices, acc).await;
                    }
                    cursor = rg_end;
                }
            }
            FileScanKind::Parquet { deferred: None, .. } => {}
            FileScanKind::Ndjson { hits } => {
                for h in hits.into_iter().skip(rel_lo).take(rel_hi - rel_lo) {
                    acc.push_hit(h);
                }
            }
        }
    }
    if acc.hit_sort.is_none() && acc.report.rows_matched >= acc.end_u64 {
        ctx.hits_satisfied.store(true, Ordering::Release);
    }
}

#[allow(clippy::too_many_lines)]
async fn resolve_sorted_candidates(
    ctx: &SearchExecCtx,
    deferred_files: &mut [DeferredParquetFile],
    mut candidates: Vec<SortedHitCandidate>,
    sort: &SortStage,
    acc: &mut SearchAccumulator,
) {
    sort_candidates(&mut candidates, sort);
    let start = acc.offset.min(candidates.len());
    let end = start.saturating_add(acc.limit).min(candidates.len());
    let page: Vec<SortedHitCandidate> = candidates
        .into_iter()
        .skip(start)
        .take(end - start)
        .collect();

    let mut grouped: BTreeMap<(usize, usize), Vec<(usize, usize)>> = BTreeMap::new();
    for (slot, cand) in page.iter().enumerate() {
        if let PendingHitPayload::ParquetRow {
            file_id,
            rg_idx,
            row_in_rg,
        } = cand.payload
        {
            grouped
                .entry((file_id, rg_idx))
                .or_default()
                .push((row_in_rg, slot));
        }
    }

    let mut resolved: Vec<Option<SearchHit>> = page
        .into_iter()
        .map(|c| match c.payload {
            PendingHitPayload::Materialized(h) => Some(*h),
            PendingHitPayload::ParquetRow { .. } => None,
        })
        .collect();

    for ((file_id, rg_idx), mut row_slots) in grouped {
        let df = &mut deferred_files[file_id];
        row_slots.sort_by_key(|&(r, _)| r);
        let row_indices: Vec<usize> = row_slots.iter().map(|&(r, _)| r).collect();
        let hits = df.read_hits(ctx, rg_idx, &row_indices, acc).await;
        for (hit, (_, slot)) in hits.into_iter().zip(row_slots) {
            resolved[slot] = Some(hit);
        }
    }

    acc.report.hits = resolved.into_iter().flatten().collect();
    let returned = u64::try_from(acc.report.hits.len()).unwrap_or(u64::MAX);
    if acc.offset_u64.saturating_add(returned) < acc.report.rows_matched {
        acc.report.truncated = true;
    }
    acc.hit_sort = None;
}

/// `true` on the threads of a local search: they are not part of the async runtime and may block.
fn outside_runtime() -> bool {
    tokio::runtime::Handle::try_current().is_err()
}

/// Searches of local files that run at the same time. Each one uses all cores.
static LOCAL_SEARCHES: Semaphore = Semaphore::const_new(8);

/// Run a future on this thread.
fn block_on<T>(future: impl Future<Output = T>) -> T {
    let mut future = std::pin::pin!(future);
    loop {
        if let Some(out) = block_on_while(future.as_mut(), || true) {
            return out;
        }
    }
}

/// Run a future on this thread, but give up when it pauses and `wanted` says no.
fn block_on_while<T>(future: impl Future<Output = T>, wanted: impl Fn() -> bool) -> Option<T> {
    struct Unpark(std::thread::Thread);
    impl std::task::Wake for Unpark {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Arc::new(Unpark(std::thread::current())).into();
    let mut cx = std::task::Context::from_waker(&waker);
    let mut future = std::pin::pin!(future);
    while wanted() {
        if let std::task::Poll::Ready(out) = future.as_mut().poll(&mut cx) {
            return Some(out);
        }
        std::thread::park();
    }
    None
}

/// The files of a local search. Several threads scan them, one takes the results in order.
struct LocalScans {
    ctx: Arc<SearchExecCtx>,
    objects: Vec<CandidateObject>,
    /// How many files may be scanned ahead of the one that is taken next.
    ahead: usize,
    progress: Mutex<ScanProgress>,
    result_added: Condvar,
    result_taken: Condvar,
}

#[derive(Default)]
struct ScanProgress {
    started: usize,
    taken: usize,
    results: HashMap<usize, FileScanOutcome>,
}

impl LocalScans {
    fn lock(&self) -> MutexGuard<'_, ScanProgress> {
        self.progress.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Scan the next file, if there is one that may be scanned now.
    fn scan_one<'a>(
        &'a self,
        mut progress: MutexGuard<'a, ScanProgress>,
    ) -> Result<(), MutexGuard<'a, ScanProgress>> {
        let idx = progress.started;
        if idx >= self.objects.len() || idx >= progress.taken + self.ahead {
            return Err(progress);
        }
        progress.started += 1;
        drop(progress);
        let object = self.objects[idx].clone();
        let name = object.location.as_ref().to_owned();
        let scan = scan_object_concurrent(Arc::clone(&self.ctx), idx, object);
        let scan = std::panic::AssertUnwindSafe(|| block_on(scan));
        let result = std::panic::catch_unwind(scan).unwrap_or_else(|_| {
            FileScanOutcome::not_scanned(idx, name, 0, vec!["search worker failed".to_owned()])
        });
        self.lock().results.insert(idx, result);
        self.result_added.notify_one();
        Ok(())
    }

    /// Scan files until all are started.
    fn help(&self) {
        loop {
            let progress = self.lock();
            if progress.started >= self.objects.len() {
                return;
            }
            if let Err(progress) = self.scan_one(progress) {
                drop(self.result_taken.wait(progress));
            }
        }
    }

    /// The result of the next file in order. Until it is there, this thread scans files too.
    fn take_next(&self) -> Option<FileScanOutcome> {
        loop {
            let mut progress = self.lock();
            let idx = progress.taken;
            if idx >= self.objects.len() {
                return None;
            }
            if let Some(result) = progress.results.remove(&idx) {
                progress.taken += 1;
                self.result_taken.notify_one();
                return Some(result);
            }
            if let Err(progress) = self.scan_one(progress) {
                drop(self.result_added.wait(progress));
            }
        }
    }
}

/// Lets the helper threads end when the search does.
struct StopScans(Arc<LocalScans>);

impl Drop for StopScans {
    fn drop(&mut self) {
        self.0.lock().started = self.0.objects.len();
        self.0.result_taken.notify_all();
    }
}

async fn run_concurrent_search_over_objects(
    store: Arc<dyn ObjectStore>,
    objects: Vec<CandidateObject>,
    filter: Arc<CompiledSearchFilter>,
    cfg: &SearchConfig,
    cache: Option<Arc<DiskRangeCache>>,
    acc: &mut SearchAccumulator,
) {
    if objects.is_empty() {
        return;
    }
    let ctx = Arc::new(SearchExecCtx::new(store, filter, cfg, cache));
    let mut deferred_files: Vec<DeferredParquetFile> = Vec::new();
    let mut sorted_candidates: Vec<SortedHitCandidate> = Vec::new();
    let mut sort_seq = 0u64;

    let cpu_threads = std::thread::available_parallelism().map_or(4, std::num::NonZeroUsize::get);
    let max_in_flight = (ctx.max_concurrent_requests.max(cpu_threads * 2))
        .clamp(1, 256)
        .min(objects.len());

    if outside_runtime() {
        let scans = StopScans(Arc::new(LocalScans {
            ctx: Arc::clone(&ctx),
            objects,
            ahead: max_in_flight,
            progress: Mutex::default(),
            result_added: Condvar::new(),
            result_taken: Condvar::new(),
        }));
        for _ in 1..cpu_threads.min(max_in_flight) {
            let scans = Arc::clone(&scans.0);
            let helper = std::thread::Builder::new().name("hallow-search".to_owned());
            if helper.spawn(move || scans.help()).is_err() {
                break; // fewer threads do the same work
            }
        }
        while let Some(outcome) = scans.0.take_next() {
            tokio::task::yield_now().await; // (a search that nobody waits for ends here)
            fold_file_outcome(
                &ctx,
                outcome,
                acc,
                &mut deferred_files,
                &mut sorted_candidates,
                &mut sort_seq,
            )
            .await;
        }
        if let Some(sort) = acc.hit_sort.clone() {
            resolve_sorted_candidates(&ctx, &mut deferred_files, sorted_candidates, &sort, acc)
                .await;
        }
        return;
    }

    let mut join_set: JoinSet<FileScanOutcome> = JoinSet::new();
    let mut ready: BTreeMap<usize, FileScanOutcome> = BTreeMap::new();
    let mut next_spawn = 0usize;
    let mut next_fold = 0usize;
    let total = objects.len();

    while next_fold < total {
        while next_spawn < total && join_set.len() < max_in_flight && ready.len() < max_in_flight {
            let file_idx = next_spawn;
            next_spawn += 1;
            let obj = objects[file_idx].clone();
            let task_ctx = Arc::clone(&ctx);
            join_set.spawn(async move { scan_object_concurrent(task_ctx, file_idx, obj).await });
        }

        let Some(joined) = join_set.join_next().await else {
            break;
        };
        match joined {
            Ok(outcome) => {
                ready.insert(outcome.file_idx, outcome);
            }
            Err(e) => {
                acc.record_file_error("<worker>", &format!("search worker failed: {e}"));
                next_fold += 1;
            }
        }

        while let Some(outcome) = ready.remove(&next_fold) {
            fold_file_outcome(
                &ctx,
                outcome,
                acc,
                &mut deferred_files,
                &mut sorted_candidates,
                &mut sort_seq,
            )
            .await;
            next_fold += 1;
        }
    }

    if let Some(sort) = acc.hit_sort.clone() {
        resolve_sorted_candidates(&ctx, &mut deferred_files, sorted_candidates, &sort, acc).await;
    }
}

#[allow(clippy::too_many_lines)]
async fn execute_search_with_store_and_config(
    req: &SearchRequest,
    store: Arc<dyn ObjectStore>,
    prefix: &str,
    cfg: &SearchConfig,
    cache: Option<Arc<DiskRangeCache>>,
) -> Result<SearchReport, String> {
    let filter = Arc::new(CompiledSearchFilter::from_req(req)?);
    let started = Instant::now();
    let mut acc = SearchAccumulator::new(&filter);

    let mut objects = if req.files.is_empty() {
        let listing =
            list_candidate_objects_meta(&store, prefix, &filter, cfg.max_concurrent_requests).await;
        acc.report.files_pruned += listing.pruned;
        if listing.objects.is_empty()
            && let Some((dir, err)) = listing.failed.first()
        {
            return Err(format!("{dir}: {err}"));
        }
        for (dir, err) in &listing.failed {
            acc.record_file_error(dir, err);
        }
        listing.objects
    } else {
        req.files
            .iter()
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|p| CandidateObject {
                location: ObjPath::from(p),
                size: None,
                e_tag: None,
                last_modified_ns: 0,
            })
            .collect()
    };
    if objects.len() > filter.max_files {
        objects.truncate(filter.max_files);
        acc.report.truncated = true;
    }

    run_concurrent_search_over_objects(store, objects, Arc::clone(&filter), cfg, cache, &mut acc)
        .await;
    Ok(acc.finish(filter.top_k, started))
}

async fn execute_search_inner(
    req: &SearchRequest,
    cfg: &SearchConfig,
    cache: Option<Arc<DiskRangeCache>>,
) -> Result<SearchReport, String> {
    if cache.is_some() || !req.source.trim().starts_with("file://") {
        return search_source(req, cfg, cache).await;
    }
    // Local files are searched on threads outside the async runtime. To hand every read and every
    // decode to its blocking threads and back takes longer than the work itself.
    let permit = LOCAL_SEARCHES.acquire().await;
    let permit = permit.map_err(|_| "search is shutting down".to_owned())?;
    let (req, cfg) = (req.clone(), cfg.clone());
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("hallow-search".to_owned())
        .spawn(move || {
            let _permit = permit;
            // (nobody waits for the result of a search that was given up)
            let report = block_on_while(search_source(&req, &cfg, None), || !tx.is_closed());
            if let Some(report) = report {
                let _ = tx.send(report);
            }
        })
        .map_err(|e| format!("search thread did not start: {e}"))?;
    rx.await
        .map_err(|_| "search thread stopped early".to_owned())?
}

#[allow(clippy::too_many_lines)]
async fn search_source(
    req: &SearchRequest,
    cfg: &SearchConfig,
    cache: Option<Arc<DiskRangeCache>>,
) -> Result<SearchReport, String> {
    let filter = Arc::new(CompiledSearchFilter::from_req(req)?);
    let started = Instant::now();
    let mut acc = SearchAccumulator::new(&filter);

    let dest = req.source.trim();
    if let Some(raw_path) = dest.strip_prefix("file://") {
        let fs_path = Path::new(raw_path);
        if !fs_path.exists() {
            return Err(format!("search source path does not exist: {raw_path}"));
        }
        if fs_path.is_file() {
            let source_name = fs_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(raw_path)
                .to_owned();
            if !req.files.is_empty()
                && !req.files.iter().any(|f| f == &source_name || f == raw_path)
            {
                return Ok(acc.finish(filter.top_k, started));
            }
            if !is_searchable_extension(&source_name) {
                return Ok(acc.finish(filter.top_k, started));
            }
            if !partition_prefix_overlaps_range(raw_path, filter.from_ns, filter.to_ns) {
                acc.report.files_pruned += 1;
                return Ok(acc.finish(filter.top_k, started));
            }
            let lower = source_name.to_ascii_lowercase();
            if lower.ends_with(".parquet") {
                let parent = fs_path.parent().unwrap_or_else(|| Path::new("."));
                let local_store: Arc<dyn ObjectStore> = Arc::new(
                    LocalFileSystem::new_with_prefix(parent)
                        .map_err(|e| format!("failed opening parent dir for '{raw_path}': {e}"))?,
                );
                let size = std::fs::metadata(fs_path).ok().map(|m| m.len());
                let obj = CandidateObject {
                    location: ObjPath::from(source_name.as_str()),
                    size,
                    e_tag: None,
                    last_modified_ns: 0,
                };
                run_concurrent_search_over_objects(
                    local_store,
                    vec![obj],
                    Arc::clone(&filter),
                    cfg,
                    cache,
                    &mut acc,
                )
                .await;
            } else {
                let raw = std::fs::read(fs_path)
                    .map_err(|e| format!("failed reading search file '{raw_path}': {e}"))?;
                acc.report.bytes_read = acc.report.bytes_read.saturating_add(raw.len() as u64);
                match scan_ndjson_file(&lower, &raw, &source_name, &filter, &mut acc) {
                    Ok(()) => acc.report.files_scanned += 1,
                    Err(e) => acc.record_file_error(&source_name, &e),
                }
            }
            return Ok(acc.finish(filter.top_k, started));
        }
    }

    let (store, prefix) = open_search_store(req)?;
    execute_search_with_store_and_config(req, store, &prefix, cfg, cache).await
}

#[cfg(test)]
async fn execute_search_sequential_ref(req: &SearchRequest) -> Result<SearchReport, String> {
    let filter = CompiledSearchFilter::from_req(req)?;
    let started = Instant::now();
    let mut acc = SearchAccumulator::new(&filter);

    let dest = req.source.trim();
    if let Some(raw_path) = dest.strip_prefix("file://") {
        let fs_path = Path::new(raw_path);
        if !fs_path.exists() {
            return Err(format!("search source path does not exist: {raw_path}"));
        }
        if fs_path.is_file() {
            let source_name = fs_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(raw_path)
                .to_owned();
            if !req.files.is_empty()
                && !req.files.iter().any(|f| f == &source_name || f == raw_path)
            {
                return Ok(acc.finish(filter.top_k, started));
            }
            if !is_searchable_extension(&source_name) {
                return Ok(acc.finish(filter.top_k, started));
            }
            if !partition_prefix_overlaps_range(raw_path, filter.from_ns, filter.to_ns) {
                acc.report.files_pruned += 1;
                return Ok(acc.finish(filter.top_k, started));
            }
            let raw = std::fs::read(fs_path)
                .map_err(|e| format!("failed reading search file '{raw_path}': {e}"))?;
            acc.report.bytes_read = acc.report.bytes_read.saturating_add(raw.len() as u64);
            scan_raw_object_ref(Bytes::from(raw), &source_name, &filter, &mut acc);
            return Ok(acc.finish(filter.top_k, started));
        }
    }

    let (store, prefix) = open_search_store(req)?;
    let mut objects = if req.files.is_empty() {
        let listing = list_candidate_objects_meta(&store, &prefix, &filter, 1).await;
        acc.report.files_pruned += listing.pruned;
        listing.objects
    } else {
        req.files
            .iter()
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|p| CandidateObject {
                location: ObjPath::from(p),
                size: None,
                e_tag: None,
                last_modified_ns: 0,
            })
            .collect()
    };
    if objects.len() > filter.max_files {
        objects.truncate(filter.max_files);
        acc.report.truncated = true;
    }

    for obj in objects {
        let source_file = obj.location.as_ref();
        let raw = match store.get(&obj.location).await {
            Ok(res) => match res.bytes().await {
                Ok(b) => b,
                Err(e) => {
                    acc.record_file_error(source_file, &format!("read body failed: {e}"));
                    continue;
                }
            },
            Err(e) => {
                acc.record_file_error(source_file, &format!("download failed: {e}"));
                continue;
            }
        };
        acc.report.bytes_read = acc.report.bytes_read.saturating_add(raw.len() as u64);
        scan_raw_object_ref(raw, source_file, &filter, &mut acc);
    }

    Ok(acc.finish(filter.top_k, started))
}

#[cfg(test)]
fn scan_raw_object_ref(
    raw: Bytes,
    source_file: &str,
    filter: &CompiledSearchFilter,
    acc: &mut SearchAccumulator,
) {
    let lower = source_file.to_ascii_lowercase();
    if lower.ends_with(".parquet") {
        scan_parquet_file_ref(raw, source_file, filter, acc);
    } else {
        match scan_ndjson_file(&lower, &raw, source_file, filter, acc) {
            Ok(()) => acc.report.files_scanned += 1,
            Err(e) => acc.record_file_error(source_file, &e),
        }
    }
}

/// The files a search has to look at.
#[derive(Default)]
struct Listing {
    objects: Vec<CandidateObject>,
    pruned: u64,
    /// The folders that could not be listed, each with the reason.
    failed: Vec<(String, String)>,
}

impl Listing {
    fn skips(filter: &CompiledSearchFilter, path: &str) -> bool {
        signal_dir_pruned(filter.signal, path)
            || !partition_prefix_overlaps_range(path, filter.from_ns, filter.to_ns)
    }

    fn add(&mut self, filter: &CompiledSearchFilter, meta: ObjectMeta) {
        let path = meta.location.as_ref();
        if !is_searchable_extension(path) {
            return;
        }
        if Self::skips(filter, path) {
            self.pruned += 1;
            return;
        }
        self.objects.push(CandidateObject {
            location: meta.location,
            size: Some(meta.size),
            e_tag: meta.e_tag,
            last_modified_ns: meta.last_modified.timestamp_nanos_opt().unwrap_or(0),
        });
    }

    fn sorted(mut self) -> Self {
        self.objects.sort_by(|a, b| a.location.cmp(&b.location));
        self.failed.sort();
        self
    }
}

async fn list_candidate_objects_meta(
    store: &Arc<dyn ObjectStore>,
    prefix: &str,
    filter: &CompiledSearchFilter,
    at_once: usize,
) -> Listing {
    if outside_runtime() || at_once < 2 {
        return list_by_folder(store, prefix, filter, at_once).await;
    }
    // One request lists a small archive. To go through the folders takes one after the other.
    tokio::select! {
        biased;
        Some(all) = list_in_one_request(store, prefix, filter) => all,
        listing = list_by_folder(store, prefix, filter, at_once - 1) => listing,
    }
}

/// `None` if there are too many files or if something went wrong.
async fn list_in_one_request(
    store: &Arc<dyn ObjectStore>,
    prefix: &str,
    filter: &CompiledSearchFilter,
) -> Option<Listing> {
    const MOST_FILES: usize = 1_000; // in one answer of S3
    let prefix = (!prefix.is_empty()).then(|| ObjPath::from(prefix));
    let mut files = store.list(prefix.as_ref());
    let mut out = Listing::default();
    let mut count = 0;
    while let Some(meta) = files.next().await {
        out.add(filter, meta.ok()?);
        count += 1;
        if count == MOST_FILES {
            return None;
        }
    }
    Some(out.sorted())
}

/// What the storage said, without the page of HTML or XML around it.
fn plain_storage_error(error: &str) -> String {
    let Some((before, page)) = error.split_once('<') else {
        return error.to_owned();
    };
    let within = |tag: &str| {
        let (_, rest) = page.split_once(&format!("<{tag}>"))?;
        let (text, _) = rest.split_once('<')?;
        Some(text.trim()).filter(|text| !text.is_empty())
    };
    let before = before.trim_end_matches([' ', ':']);
    match within("Message").or_else(|| within("title")) {
        Some(said) => format!("{before}: {said}"),
        None => before.to_owned(),
    }
}

/// Look whether this program can read the folder that `req` searches.
///
/// # Errors
/// Returns why it cannot.
#[cfg(feature = "enterprise")]
pub(crate) async fn check_access(req: &SearchRequest) -> Result<(), String> {
    if req.source.trim().starts_with("file://") {
        return Ok(());
    }
    let (store, prefix) = open_search_store(req)?;
    let dir = (!prefix.is_empty()).then(|| ObjPath::from(prefix));
    let listed = store.list_with_delimiter(dir.as_ref());
    let why = match tokio::time::timeout(ACCESS_TIMEOUT, listed).await {
        Ok(Ok(_) | Err(object_store::Error::NotFound { .. })) => return Ok(()),
        Ok(Err(e)) => plain_storage_error(&e.to_string()),
        Err(_) => format!("no answer within {} seconds", ACCESS_TIMEOUT.as_secs()),
    };
    Err(format!("{}: folder not listed: {why}", req.source.trim()))
}

async fn list_by_folder(
    store: &Arc<dyn ObjectStore>,
    prefix: &str,
    filter: &CompiledSearchFilter,
    at_once: usize,
) -> Listing {
    let mut out = Listing::default();
    let mut dirs = vec![(!prefix.is_empty()).then(|| ObjPath::from(prefix))];
    while !dirs.is_empty() {
        tokio::task::yield_now().await; // (a search that nobody waits for ends here)
        let next = dirs.split_off(dirs.len().saturating_sub(at_once.max(1)));
        for (dir, listed) in list_dirs(store, next).await {
            let listed = match listed {
                Ok(listed) => listed,
                Err(object_store::Error::NotFound { .. }) => continue,
                Err(e) => {
                    let dir = dir.map_or_else(|| "/".to_owned(), String::from);
                    let why = plain_storage_error(&e.to_string());
                    out.failed.push((dir, format!("folder not listed: {why}")));
                    continue;
                }
            };
            for sub in listed.common_prefixes {
                if Listing::skips(filter, sub.as_ref()) {
                    out.pruned += 1;
                } else {
                    dirs.push(Some(sub));
                }
            }
            for meta in listed.objects {
                out.add(filter, meta);
            }
        }
    }
    out.sorted()
}

/// List folders, all at the same time where every request has to wait for a network.
async fn list_dirs(
    store: &Arc<dyn ObjectStore>,
    dirs: Vec<Option<ObjPath>>,
) -> Vec<(Option<ObjPath>, object_store::Result<ListResult>)> {
    let list = async |dir: Option<ObjPath>| {
        let listed = store.list_with_delimiter(dir.as_ref()).await;
        (dir, listed)
    };
    if outside_runtime() {
        let mut out = Vec::with_capacity(dirs.len());
        for dir in dirs {
            out.push(list(dir).await);
        }
        return out;
    }
    // (not as tasks: those would go on for a moment when the other way to list was faster)
    futures_util::future::join_all(dirs.into_iter().map(list)).await
}

fn signal_dir_pruned(signal: SearchSignal, path: &str) -> bool {
    match signal {
        SearchSignal::Logs => path_has_segment(path, "traces") || path_has_segment(path, "metrics"),
        SearchSignal::Traces => path_has_segment(path, "logs") || path_has_segment(path, "metrics"),
        SearchSignal::Metrics => path_has_segment(path, "logs") || path_has_segment(path, "traces"),
        SearchSignal::All => false,
    }
}

fn path_has_segment(path: &str, segment: &str) -> bool {
    path.split('/').any(|seg| seg.eq_ignore_ascii_case(segment))
}

fn is_searchable_extension(path: &str) -> bool {
    let low = path.to_ascii_lowercase();
    let ext = Path::new(&low)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("");
    matches!(ext, "parquet" | "ndjson" | "jsonl" | "json")
        || low.ends_with(".ndjson.gz")
        || low.ends_with(".jsonl.gz")
        || low.ends_with(".ndjson.zst")
        || low.ends_with(".jsonl.zst")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParquetSchemaKind {
    Logs,
    Traces,
    Metrics,
}

fn detect_parquet_schema_kind(has_column: impl Fn(&str) -> bool) -> ParquetSchemaKind {
    if has_column("raw_otlp_metric") || has_column("metric_name") {
        ParquetSchemaKind::Metrics
    } else if has_column("raw_otlp_span")
        || has_column("start_time_unix_nano")
        || has_column("span_name")
    {
        ParquetSchemaKind::Traces
    } else {
        ParquetSchemaKind::Logs
    }
}

#[cfg(test)]
fn scan_parquet_file_ref(
    raw: Bytes,
    source_file: &str,
    filter: &CompiledSearchFilter,
    acc: &mut SearchAccumulator,
) {
    let builder = match ParquetRecordBatchReaderBuilder::try_new(raw) {
        Ok(b) => b,
        Err(e) => {
            acc.record_file_error(source_file, &format!("corrupt parquet: {e}"));
            return;
        }
    };
    let schema = Arc::clone(builder.schema());
    let schema_kind = detect_parquet_schema_kind(|name| schema.index_of(name).is_ok());
    let matches_signal = match schema_kind {
        ParquetSchemaKind::Logs => filter.signal.matches_logs(),
        ParquetSchemaKind::Traces => filter.signal.matches_traces(),
        ParquetSchemaKind::Metrics => filter.signal.matches_metrics(),
    };
    if !matches_signal {
        acc.report.files_pruned += 1;
        return;
    }
    let reader = match builder.with_batch_size(4096).build() {
        Ok(r) => r,
        Err(e) => {
            acc.record_file_error(source_file, &format!("parquet reader build failed: {e}"));
            return;
        }
    };
    acc.report.files_scanned += 1;

    for batch_res in reader {
        let batch = match batch_res {
            Ok(b) => b,
            Err(e) => {
                acc.record_file_error(source_file, &format!("parquet batch decode failed: {e}"));
                break;
            }
        };
        match schema_kind {
            ParquetSchemaKind::Logs => scan_parquet_log_batch(&batch, source_file, filter, acc),
            ParquetSchemaKind::Traces => scan_parquet_trace_batch(&batch, source_file, filter, acc),
            ParquetSchemaKind::Metrics => {
                scan_parquet_metric_batch(&batch, source_file, filter, acc);
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::cast_sign_loss)]
fn scan_parquet_log_batch(
    batch: &RecordBatch,
    source_file: &str,
    filter: &CompiledSearchFilter,
    acc: &mut SearchAccumulator,
) {
    let rows = batch.num_rows();
    let ts_col = batch
        .column_by_name("time_unix_nano")
        .and_then(|c| c.as_primitive_opt::<TimestampNanosecondType>());
    let obs_col = batch
        .column_by_name("observed_time_unix_nano")
        .and_then(|c| c.as_primitive_opt::<TimestampNanosecondType>());
    let sev_col = batch
        .column_by_name("severity_number")
        .and_then(|c| c.as_any().downcast_ref::<UInt8Array>());
    let raw_col = batch
        .column_by_name("raw_otlp_log")
        .and_then(|c| c.as_any().downcast_ref::<BinaryArray>());

    for row in 0..rows {
        acc.report.rows_scanned += 1;
        let primary_ts = ts_col
            .filter(|c| !c.is_null(row))
            .map_or(0, |c| c.value(row).max(0) as u64);
        let ts_ns = if primary_ts > 0 {
            primary_ts
        } else {
            obs_col
                .filter(|c| !c.is_null(row))
                .map_or(0, |c| c.value(row).max(0) as u64)
        };
        if !filter.matches_time(ts_ns) {
            continue;
        }
        let sev_num = sev_col
            .filter(|c| !c.is_null(row))
            .map_or(0, |c| c.value(row));
        if sev_num < filter.min_severity {
            continue;
        }
        let svc = str_col_at(batch, "service_name", row).unwrap_or_default();
        if !filter.matches_service(&svc) {
            continue;
        }
        let tid_hex = hex_id_col_at(batch, "trace_id", row);
        if !filter.matches_trace_id_hex(&tid_hex) {
            continue;
        }
        let body = str_col_at(batch, "body", row).unwrap_or_default();
        if !filter.matches_text(&body) {
            continue;
        }

        let raw_sev_text = str_col_at(batch, "severity_text", row).unwrap_or_default();
        let sev_text = if raw_sev_text.is_empty() && sev_num > 0 {
            severity_num_to_text(sev_num).to_owned()
        } else {
            raw_sev_text
        };
        let group_key = filter.group_by.key_for_log(ts_ns, &svc, sev_num, &sev_text);
        let row_ref = MatchedRowRef {
            signal: "logs",
            timestamp_ns: ts_ns,
            service_name: &svc,
            severity_number: sev_num,
            severity_text: &sev_text,
            span_name: "",
            duration_ns: 0,
            status_code: 0,
            body_bytes: body.len(),
            metric_name: "",
            metric_value: None,
        };
        if acc.record_match(&row_ref, group_key) {
            let sid_hex = hex_id_col_at(batch, "span_id", row);
            let attrs = raw_col.filter(|c| !c.is_null(row)).map_or_else(
                || "{}".to_owned(),
                |c| extract_otlp_attrs_json(c.value(row), 6),
            );
            acc.push_hit(SearchHit {
                signal: "logs".to_owned(),
                timestamp_ns: ts_ns,
                service_name: svc,
                severity_number: sev_num,
                severity_text: sev_text,
                trace_id: tid_hex,
                span_id: sid_hex,
                span_name: String::new(),
                duration_ns: 0,
                status_code: 0,
                body,
                metric_name: String::new(),
                metric_value: None,
                attributes_json: attrs,
                source_file: source_file.to_owned(),
            });
        }
    }
}

#[cfg(test)]
#[allow(clippy::cast_sign_loss)]
fn scan_parquet_trace_batch(
    batch: &RecordBatch,
    source_file: &str,
    filter: &CompiledSearchFilter,
    acc: &mut SearchAccumulator,
) {
    let rows = batch.num_rows();
    let ts_col = batch
        .column_by_name("start_time_unix_nano")
        .and_then(|c| c.as_primitive_opt::<TimestampNanosecondType>());
    let raw_span_col = batch
        .column_by_name("raw_otlp_span")
        .and_then(|c| c.as_any().downcast_ref::<BinaryArray>());

    for row in 0..rows {
        acc.report.rows_scanned += 1;
        let ts_ns = ts_col
            .filter(|c| !c.is_null(row))
            .map_or(0, |c| c.value(row).max(0) as u64);
        if !filter.matches_time(ts_ns) {
            continue;
        }
        let svc = str_col_at(batch, "service_name", row).unwrap_or_default();
        if !filter.matches_service(&svc) {
            continue;
        }
        let span_name = str_col_at(batch, "span_name", row).unwrap_or_default();
        if !filter.matches_text(&span_name) {
            continue;
        }
        let tid_hex = hex_id_col_at(batch, "trace_id", row);
        if !filter.matches_trace_id_hex(&tid_hex) {
            continue;
        }
        let status_code = status_col_at(batch, "status_code", row);
        let duration_ns = duration_col_at(batch, "duration_ns", row);
        let group_key = filter
            .group_by
            .key_for_trace(ts_ns, &svc, &span_name, status_code);
        let row_ref = MatchedRowRef {
            signal: "traces",
            timestamp_ns: ts_ns,
            service_name: &svc,
            severity_number: 0,
            severity_text: "",
            span_name: &span_name,
            duration_ns,
            status_code,
            body_bytes: span_name.len(),
            metric_name: "",
            metric_value: None,
        };
        if acc.record_match(&row_ref, group_key) {
            let sid_hex = hex_id_col_at(batch, "span_id", row);
            let attrs = raw_span_col.filter(|c| !c.is_null(row)).map_or_else(
                || "{}".to_owned(),
                |c| extract_otlp_attrs_json(c.value(row), 9),
            );
            acc.push_hit(SearchHit {
                signal: "traces".to_owned(),
                timestamp_ns: ts_ns,
                service_name: svc,
                severity_number: 0,
                severity_text: String::new(),
                trace_id: tid_hex,
                span_id: sid_hex,
                span_name,
                duration_ns,
                status_code,
                body: String::new(),
                metric_name: String::new(),
                metric_value: None,
                attributes_json: attrs,
                source_file: source_file.to_owned(),
            });
        }
    }
}

#[cfg(test)]
#[allow(clippy::cast_sign_loss)]
fn scan_parquet_metric_batch(
    batch: &RecordBatch,
    source_file: &str,
    filter: &CompiledSearchFilter,
    acc: &mut SearchAccumulator,
) {
    let rows = batch.num_rows();
    let ts_col = batch
        .column_by_name("time_unix_nano")
        .and_then(|c| c.as_primitive_opt::<TimestampNanosecondType>());
    let val_col = batch
        .column_by_name("value")
        .and_then(|c| c.as_any().downcast_ref::<Float64Array>());

    for row in 0..rows {
        acc.report.rows_scanned += 1;
        let ts_ns = ts_col
            .filter(|c| !c.is_null(row))
            .map_or(0, |c| c.value(row).max(0) as u64);
        if !filter.matches_time(ts_ns) {
            continue;
        }
        if !filter.matches_trace_id_hex("") {
            continue;
        }
        let svc = str_col_at(batch, "service_name", row).unwrap_or_default();
        if !filter.matches_service(&svc) {
            continue;
        }
        let metric_name = str_col_at(batch, "metric_name", row).unwrap_or_default();
        let value = val_col.filter(|c| !c.is_null(row)).map(|c| c.value(row));
        let labels_json = str_col_at(batch, "labels_json", row)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "{}".to_owned());
        let formatted = match value {
            Some(v) => format!("{metric_name}={v} {labels_json}"),
            None => format!("{metric_name} {labels_json}"),
        };
        if !filter.matches_text(&metric_name) && !filter.matches_text(&formatted) {
            continue;
        }
        let group_key = filter.group_by.key_for_metric(ts_ns, &svc, &metric_name);
        let row_ref = MatchedRowRef {
            signal: "metrics",
            timestamp_ns: ts_ns,
            service_name: &svc,
            severity_number: 0,
            severity_text: "",
            span_name: "",
            duration_ns: 0,
            status_code: 0,
            body_bytes: formatted.len(),
            metric_name: &metric_name,
            metric_value: value,
        };
        if acc.record_match(&row_ref, group_key) {
            let metric_type = str_col_at(batch, "metric_type", row).unwrap_or_default();
            acc.push_hit(SearchHit {
                signal: "metrics".to_owned(),
                timestamp_ns: ts_ns,
                service_name: svc,
                severity_number: 0,
                severity_text: metric_type,
                trace_id: String::new(),
                span_id: String::new(),
                span_name: String::new(),
                duration_ns: 0,
                status_code: 0,
                body: formatted,
                metric_name,
                metric_value: value,
                attributes_json: labels_json,
                source_file: source_file.to_owned(),
            });
        }
    }
}

fn str_col_at(batch: &RecordBatch, col_name: &str, row: usize) -> Option<String> {
    let col = batch.column_by_name(col_name)?;
    if let Some(dict) = col.as_dictionary_opt::<Int32Type>() {
        if dict.is_null(row) {
            return None;
        }
        let key = usize::try_from(dict.keys().value(row)).ok()?;
        let vals = dict.values().as_any().downcast_ref::<StringArray>()?;
        return Some(vals.value(key).to_owned());
    }
    if let Some(arr) = col.as_any().downcast_ref::<StringArray>() {
        if arr.is_null(row) {
            return None;
        }
        return Some(arr.value(row).to_owned());
    }
    None
}

fn hex_id_col_at(batch: &RecordBatch, col_name: &str, row: usize) -> String {
    let Some(col) = batch.column_by_name(col_name) else {
        return String::new();
    };
    if let Some(arr) = col.as_any().downcast_ref::<FixedSizeBinaryArray>() {
        if arr.is_null(row) {
            return String::new();
        }
        return encode_hex_lower(arr.value(row));
    }
    if let Some(arr) = col.as_any().downcast_ref::<BinaryArray>() {
        if arr.is_null(row) {
            return String::new();
        }
        return encode_hex_lower(arr.value(row));
    }
    if let Some(arr) = col.as_any().downcast_ref::<StringArray>() {
        if arr.is_null(row) {
            return String::new();
        }
        return arr.value(row).to_ascii_lowercase();
    }
    String::new()
}

#[allow(clippy::cast_sign_loss)]
fn duration_col_at(batch: &RecordBatch, col_name: &str, row: usize) -> u64 {
    let Some(col) = batch.column_by_name(col_name) else {
        return 0;
    };
    if let Some(arr) = col.as_any().downcast_ref::<Int64Array>()
        && !arr.is_null(row)
    {
        return arr.value(row).max(0) as u64;
    }
    if let Some(arr) = col.as_any().downcast_ref::<UInt64Array>()
        && !arr.is_null(row)
    {
        return arr.value(row);
    }
    0
}

#[allow(clippy::cast_sign_loss)]
fn status_col_at(batch: &RecordBatch, col_name: &str, row: usize) -> u8 {
    let Some(col) = batch.column_by_name(col_name) else {
        return 0;
    };
    if let Some(arr) = col.as_any().downcast_ref::<Int8Array>()
        && !arr.is_null(row)
    {
        return arr.value(row).max(0) as u8;
    }
    if let Some(arr) = col.as_any().downcast_ref::<UInt8Array>()
        && !arr.is_null(row)
    {
        return arr.value(row);
    }
    0
}

fn decompress_bounded<'a>(lower_path: &str, raw: &'a [u8]) -> Result<Cow<'a, [u8]>, String> {
    let ext = Path::new(lower_path).extension().and_then(|e| e.to_str());
    let limit = (MAX_DECOMPRESSED_BYTES as u64).saturating_add(1);
    if ext.is_some_and(|e| e.eq_ignore_ascii_case("gz")) {
        let mut dec = MultiGzDecoder::new(raw);
        let mut buf = Vec::with_capacity((raw.len().saturating_mul(3)).min(MAX_DECOMPRESSED_BYTES));
        dec.by_ref()
            .take(limit)
            .read_to_end(&mut buf)
            .map_err(|e| format!("gzip decompression failed: {e}"))?;
        if buf.len() > MAX_DECOMPRESSED_BYTES {
            return Err("gzip payload exceeds max decompressed size".to_owned());
        }
        Ok(Cow::Owned(buf))
    } else if ext.is_some_and(|e| e.eq_ignore_ascii_case("zst")) {
        let mut dec = zstd::stream::read::Decoder::new(raw)
            .map_err(|e| format!("zstd decoder init failed: {e}"))?;
        let mut buf = Vec::with_capacity((raw.len().saturating_mul(3)).min(MAX_DECOMPRESSED_BYTES));
        dec.by_ref()
            .take(limit)
            .read_to_end(&mut buf)
            .map_err(|e| format!("zstd decompression failed: {e}"))?;
        if buf.len() > MAX_DECOMPRESSED_BYTES {
            return Err("zstd payload exceeds max decompressed size".to_owned());
        }
        Ok(Cow::Owned(buf))
    } else {
        Ok(Cow::Borrowed(raw))
    }
}

fn scan_ndjson_file(
    lower_path: &str,
    raw: &[u8],
    source_file: &str,
    filter: &CompiledSearchFilter,
    acc: &mut SearchAccumulator,
) -> Result<(), String> {
    let data = decompress_bounded(lower_path, raw)?;
    let path_is_traces = path_has_segment(source_file, "traces");

    for line in data.split(|&b| b == b'\n') {
        let trimmed = line.trim_ascii();
        if trimmed.is_empty() {
            continue;
        }
        acc.report.rows_scanned += 1;
        scan_ndjson_row(trimmed, path_is_traces, source_file, filter, acc);
    }
    Ok(())
}

#[derive(Default)]
struct ParsedNdjsonRow {
    explicit_signal: String,
    ts_ns: u64,
    service: String,
    explicit_sev_num: Option<u8>,
    sev_text: String,
    body: String,
    trace_hex: String,
    span_hex: String,
    span_name: String,
    duration_ns: u64,
    status_code: u8,
    has_trace_metrics: bool,
    attrs_json: String,
}

impl ParsedNdjsonRow {
    fn parse(trimmed: &[u8]) -> Self {
        let mut row = Self::default();
        let _ = mini_json::for_each_object_field(trimmed, |k, v| match k {
            "signal" => row.explicit_signal = mini_json::value_as_string(v).to_ascii_lowercase(),
            "time_unix_nano" | "timestamp_ns" | "start_time_unix_nano" => {
                if let Some(n) = parse_loose_u64(v) {
                    row.ts_ns = n;
                }
            }
            "timestamp" | "ts" | "time" => {
                if let Some(n) = parse_loose_u64(v) {
                    row.ts_ns = normalize_epoch_to_ns(n);
                }
            }
            "service" | "service_name" => row.service = mini_json::value_as_string(v),
            "severity_number" => {
                if let Some(n) = parse_loose_u64(v).and_then(|x| u8::try_from(x).ok()) {
                    row.explicit_sev_num = Some(n);
                }
            }
            "severity" | "level" | "severity_text" => {
                if !v.starts_with(b"\"")
                    && let Some(n) = parse_loose_u64(v).and_then(|x| u8::try_from(x).ok())
                {
                    row.explicit_sev_num = Some(n);
                } else {
                    row.sev_text = mini_json::value_as_string(v);
                }
            }
            "body" | "message" | "msg" | "event" => row.body = mini_json::value_as_string(v),
            "trace_id" => row.trace_hex = mini_json::value_as_string(v).to_ascii_lowercase(),
            "span_id" => row.span_hex = mini_json::value_as_string(v).to_ascii_lowercase(),
            "span_name" => row.span_name = mini_json::value_as_string(v),
            "duration_ns" => {
                if let Some(n) = parse_loose_u64(v) {
                    row.duration_ns = n;
                    row.has_trace_metrics = true;
                }
            }
            "status_code" => {
                if let Some(n) = parse_loose_u64(v).and_then(|x| u8::try_from(x).ok()) {
                    row.status_code = n;
                    row.has_trace_metrics = true;
                } else {
                    row.status_code = parse_status_label(&mini_json::value_as_string(v));
                    row.has_trace_metrics = true;
                }
            }
            "attributes" if v != b"null" => {
                row.attrs_json = String::from_utf8_lossy(v).into_owned();
            }
            _ => {}
        });
        row
    }
}

fn scan_ndjson_trace_row(
    row: ParsedNdjsonRow,
    source_file: &str,
    filter: &CompiledSearchFilter,
    acc: &mut SearchAccumulator,
) {
    if !filter.matches_text(&row.span_name) {
        return;
    }
    let group_key =
        filter
            .group_by
            .key_for_trace(row.ts_ns, &row.service, &row.span_name, row.status_code);
    let row_ref = MatchedRowRef {
        signal: "traces",
        timestamp_ns: row.ts_ns,
        service_name: &row.service,
        severity_number: 0,
        severity_text: "",
        span_name: &row.span_name,
        duration_ns: row.duration_ns,
        status_code: row.status_code,
        body_bytes: row.span_name.len(),
        metric_name: "",
        metric_value: None,
    };
    if acc.record_match(&row_ref, group_key) {
        acc.push_hit(SearchHit {
            signal: "traces".to_owned(),
            timestamp_ns: row.ts_ns,
            service_name: row.service,
            severity_number: 0,
            severity_text: String::new(),
            trace_id: row.trace_hex,
            span_id: row.span_hex,
            span_name: row.span_name,
            duration_ns: row.duration_ns,
            status_code: row.status_code,
            body: String::new(),
            metric_name: String::new(),
            metric_value: None,
            attributes_json: if row.attrs_json.is_empty() {
                "{}".to_owned()
            } else {
                row.attrs_json
            },
            source_file: source_file.to_owned(),
        });
    }
}

fn scan_ndjson_row(
    trimmed: &[u8],
    path_is_traces: bool,
    source_file: &str,
    filter: &CompiledSearchFilter,
    acc: &mut SearchAccumulator,
) {
    let mut row = ParsedNdjsonRow::parse(trimmed);
    let is_trace = if row.explicit_signal == "traces" {
        true
    } else if row.explicit_signal == "logs" {
        false
    } else {
        path_is_traces
            || !row.span_name.is_empty()
            || (row.has_trace_metrics && row.body.is_empty())
    };

    if is_trace && !filter.signal.matches_traces() {
        return;
    }
    if !is_trace && !filter.signal.matches_logs() {
        return;
    }

    if row.service.is_empty() {
        "unknown".clone_into(&mut row.service);
    }
    if !filter.matches_time(row.ts_ns)
        || !filter.matches_service(&row.service)
        || !filter.matches_trace_id_hex(&row.trace_hex)
    {
        return;
    }

    if is_trace {
        scan_ndjson_trace_row(row, source_file, filter, acc);
        return;
    }

    let sev_num = row.explicit_sev_num.unwrap_or_else(|| {
        if row.sev_text.is_empty() {
            0
        } else {
            severity_from_label(&row.sev_text)
        }
    });
    if sev_num < filter.min_severity {
        return;
    }
    if row.body.is_empty() {
        row.body = String::from_utf8_lossy(trimmed).into_owned();
    }
    if !filter.matches_text(&row.body) {
        return;
    }
    if row.sev_text.is_empty() && sev_num > 0 {
        severity_num_to_text(sev_num).clone_into(&mut row.sev_text);
    }
    let group_key = filter
        .group_by
        .key_for_log(row.ts_ns, &row.service, sev_num, &row.sev_text);
    let row_ref = MatchedRowRef {
        signal: "logs",
        timestamp_ns: row.ts_ns,
        service_name: &row.service,
        severity_number: sev_num,
        severity_text: &row.sev_text,
        span_name: "",
        duration_ns: 0,
        status_code: 0,
        body_bytes: row.body.len(),
        metric_name: "",
        metric_value: None,
    };
    if acc.record_match(&row_ref, group_key) {
        acc.push_hit(SearchHit {
            signal: "logs".to_owned(),
            timestamp_ns: row.ts_ns,
            service_name: row.service,
            severity_number: sev_num,
            severity_text: row.sev_text,
            trace_id: row.trace_hex,
            span_id: row.span_hex,
            span_name: String::new(),
            duration_ns: 0,
            status_code: 0,
            body: row.body,
            metric_name: String::new(),
            metric_value: None,
            attributes_json: if row.attrs_json.is_empty() {
                "{}".to_owned()
            } else {
                row.attrs_json
            },
            source_file: source_file.to_owned(),
        });
    }
}

fn extract_otlp_attrs_json(raw_proto: &[u8], attr_field_num: u32) -> String {
    let mut out = String::from("{");
    let mut count = 0usize;
    let mut pos = 0usize;
    while pos < raw_proto.len() {
        let Ok((fnum, wt)) = read_tag(raw_proto, &mut pos) else {
            break;
        };
        if fnum == attr_field_num && wt == WIRE_LEN {
            let Ok(kv) = read_len_delimited(raw_proto, &mut pos) else {
                break;
            };
            if let Some((k, v_json)) = decode_otlp_kv_json(kv) {
                if count > 0 {
                    out.push(',');
                }
                push_json_str(&mut out, &k);
                out.push(':');
                out.push_str(&v_json);
                count += 1;
            }
        } else if skip_field(raw_proto, &mut pos, wt).is_err() {
            break;
        }
    }
    out.push('}');
    out
}

fn decode_otlp_kv_json(kv: &[u8]) -> Option<(String, String)> {
    let mut key = String::new();
    let mut val_json = String::from("null");
    let mut pos = 0usize;
    while pos < kv.len() {
        let (fnum, wt) = read_tag(kv, &mut pos).ok()?;
        match (fnum, wt) {
            (1, WIRE_LEN) => {
                let s = read_len_delimited(kv, &mut pos).ok()?;
                key = String::from_utf8_lossy(s).into_owned();
            }
            (2, WIRE_LEN) => {
                let av = read_len_delimited(kv, &mut pos).ok()?;
                val_json = decode_any_value_json(av);
            }
            _ => skip_field(kv, &mut pos, wt).ok()?,
        }
    }
    if key.is_empty() {
        None
    } else {
        Some((key, val_json))
    }
}

fn decode_any_value_json(av: &[u8]) -> String {
    let mut pos = 0usize;
    while pos < av.len() {
        let Ok((fnum, wt)) = read_tag(av, &mut pos) else {
            break;
        };
        match (fnum, wt) {
            (1, WIRE_LEN) => {
                if let Ok(s) = read_len_delimited(av, &mut pos) {
                    let mut out = String::new();
                    push_json_str(&mut out, &String::from_utf8_lossy(s));
                    return out;
                }
                break;
            }
            (2, WIRE_VARINT) => {
                if let Ok(v) = read_varint(av, &mut pos) {
                    return if v == 0 { "false" } else { "true" }.to_owned();
                }
                break;
            }
            (3, WIRE_VARINT) => {
                if let Ok(v) = read_varint(av, &mut pos) {
                    return i64::from_ne_bytes(v.to_ne_bytes()).to_string();
                }
                break;
            }
            (4, WIRE_I64) => {
                if let Ok(bits) = read_fixed64(av, &mut pos) {
                    let f = f64::from_bits(bits);
                    return if f.is_finite() {
                        f.to_string()
                    } else {
                        "null".to_owned()
                    };
                }
                break;
            }
            (7, WIRE_LEN) => {
                if let Ok(b) = read_len_delimited(av, &mut pos) {
                    let mut out = String::new();
                    push_json_str(&mut out, &encode_hex_lower(b));
                    return out;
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
    "null".to_owned()
}

fn parse_loose_u64(v: &[u8]) -> Option<u64> {
    std::str::from_utf8(v)
        .ok()
        .and_then(|s| s.trim().trim_matches('"').parse::<u64>().ok())
}

const fn normalize_epoch_to_ns(n: u64) -> u64 {
    if n > 10_000_000_000_000_000 {
        n
    } else if n > 10_000_000_000 {
        n.saturating_mul(1_000_000)
    } else {
        n.saturating_mul(1_000_000_000)
    }
}

fn severity_from_label(s: &str) -> u8 {
    match s.trim().to_ascii_uppercase().as_str() {
        "TRACE" => 1,
        "DEBUG" => 5,
        "WARN" | "WARNING" => 13,
        "ERROR" | "ERR" => 17,
        "FATAL" | "CRIT" | "CRITICAL" => 21,
        _ => 9,
    }
}

fn severity_bucket_key(sev_num: u8, sev_text: &str) -> String {
    let trimmed = sev_text.trim();
    if !trimmed.is_empty() {
        return trimmed.to_ascii_uppercase();
    }
    if sev_num > 0 {
        return severity_num_to_text(sev_num).to_owned();
    }
    "UNSET".to_owned()
}

fn parse_status_label(s: &str) -> u8 {
    match s.trim().to_ascii_uppercase().as_str() {
        "OK" => 1,
        "ERROR" | "ERR" => 2,
        _ => 0,
    }
}

const fn status_code_label(code: u8) -> &'static str {
    match code {
        1 => "OK",
        2 => "ERROR",
        _ => "UNSET",
    }
}

/// Linear-time glob matcher supporting `*` (0+ chars) and `?` (single char).
fn glob_match(pattern: &str, text: &str) -> bool {
    let p_chars: Vec<char> = pattern.chars().collect();
    let in_chars: Vec<char> = text.chars().collect();
    let (mut p_idx, mut in_idx) = (0usize, 0usize);
    let mut star_pos: Option<usize> = None;
    let mut match_pos = 0usize;

    while in_idx < in_chars.len() {
        if p_idx < p_chars.len() && (p_chars[p_idx] == '?' || p_chars[p_idx] == in_chars[in_idx]) {
            p_idx += 1;
            in_idx += 1;
        } else if p_idx < p_chars.len() && p_chars[p_idx] == '*' {
            star_pos = Some(p_idx);
            p_idx += 1;
            match_pos = in_idx;
        } else if let Some(sp) = star_pos {
            p_idx = sp + 1;
            match_pos += 1;
            in_idx = match_pos;
        } else {
            return false;
        }
    }
    while p_idx < p_chars.len() && p_chars[p_idx] == '*' {
        p_idx += 1;
    }
    p_idx == p_chars.len()
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Howard Hinnant's exact civil-from-days algorithm converting Unix seconds to UTC `(Y, M, D, H, m, s)`.
#[allow(
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::cast_possible_truncation
)]
fn unix_secs_to_utc_ymdhms(unix_secs: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = (rem / 3_600) as u32;
    let minute = ((rem % 3_600) / 60) as u32;
    let second = (rem % 60) as u32;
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
    (year, m as u32, d as u32, hour, minute, second)
}

fn format_utc_hour(ts_ns: u64) -> String {
    let (year, month, day, hour, _, _) = unix_secs_to_utc_ymdhms(ts_ns / 1_000_000_000);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:00Z")
}

fn format_utc_timestamp(ts_ns: u64) -> String {
    let (year, month, day, hour, minute, second) = unix_secs_to_utc_ymdhms(ts_ns / 1_000_000_000);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[allow(clippy::cast_precision_loss)]
fn format_duration_human(duration_ns: u64) -> String {
    if duration_ns >= 1_000_000_000 {
        format!("{:.2}s", duration_ns as f64 / 1_000_000_000.0)
    } else if duration_ns >= 1_000_000 {
        format!("{:.1}ms", duration_ns as f64 / 1_000_000.0)
    } else if duration_ns >= 1_000 {
        format!("{:.0}us", duration_ns as f64 / 1_000.0)
    } else {
        format!("{duration_ns}ns")
    }
}

fn sanitize_table_cell(s: &str, max_chars: usize) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let count = cleaned.chars().count();
    if count <= max_chars {
        return cleaned;
    }
    if max_chars <= 3 {
        return cleaned.chars().take(max_chars).collect();
    }
    let mut prefix: String = cleaned.chars().take(max_chars - 3).collect();
    prefix.push_str("...");
    prefix
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::too_many_arguments,
    clippy::similar_names
)]
mod tests {
    use super::*;
    use crate::arena::KeptSpan;
    use crate::cold::{LogArrowBatcher, format_signal_partition_key, spawn_cold_tap};
    use crate::framer::TraceBatchFramer;
    use crate::sources::OtlpLogBatchEncoder;
    use crate::wire::{append_len_field, encode_varint};
    use flate2::Compression as GzCompression;
    use flate2::write::GzEncoder;
    use parquet::arrow::ArrowWriter;
    use parquet::basic::Compression as PqCompression;
    use parquet::file::properties::WriterProperties;
    use std::io::Write as _;
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;

    static TMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn fresh_temp_dir(tag: &str) -> std::path::PathBuf {
        let id = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("hallow-search-{tag}-{}-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn build_otlp_span_wire(
        service: &[u8],
        trace_id: [u8; 16],
        span_id: [u8; 8],
        span_name: &[u8],
        start_ns: u64,
        end_ns: u64,
        status_code: u8,
        attrs: &[(&[u8], &[u8])],
    ) -> Bytes {
        // Resource { attributes (1): service.name }
        let mut svc_any = Vec::new();
        append_len_field(1, service, &mut svc_any);
        let mut svc_kv = Vec::new();
        append_len_field(1, b"service.name", &mut svc_kv);
        append_len_field(2, &svc_any, &mut svc_kv);
        let mut res = Vec::new();
        append_len_field(1, &svc_kv, &mut res);

        // Span
        let mut span = Vec::new();
        append_len_field(1, &trace_id, &mut span);
        append_len_field(2, &span_id, &mut span);
        append_len_field(5, span_name, &mut span);
        encode_varint((7u64 << 3) | 1, &mut span);
        span.extend_from_slice(&start_ns.to_le_bytes());
        encode_varint((8u64 << 3) | 1, &mut span);
        span.extend_from_slice(&end_ns.to_le_bytes());
        for &(k, v) in attrs {
            let mut any = Vec::new();
            append_len_field(1, v, &mut any);
            let mut kv = Vec::new();
            append_len_field(1, k, &mut kv);
            append_len_field(2, &any, &mut kv);
            append_len_field(9, &kv, &mut span);
        }
        if status_code > 0 {
            let mut st = Vec::new();
            encode_varint(3u64 << 3, &mut st);
            encode_varint(u64::from(status_code), &mut st);
            append_len_field(15, &st, &mut span);
        }

        let mut framer = TraceBatchFramer::new(16);
        framer.push(&KeptSpan {
            trace_id,
            raw_resource: &res,
            raw_scope: b"",
            raw_span: &span,
            is_error: status_code == 2,
            is_slow: false,
        });
        framer.take_batch().unwrap().0
    }

    fn build_otlp_log_wire_with_trace(
        service: &[u8],
        ts_ns: u64,
        sev_num: u8,
        sev_text: &[u8],
        body: &[u8],
        trace_id: &[u8],
        span_id: &[u8],
        attrs: &[(&[u8], &[u8])],
    ) -> Bytes {
        let mut rec = Vec::new();
        encode_varint((1u64 << 3) | 1, &mut rec);
        rec.extend_from_slice(&ts_ns.to_le_bytes());
        encode_varint(2u64 << 3, &mut rec);
        encode_varint(u64::from(sev_num), &mut rec);
        if !sev_text.is_empty() {
            append_len_field(3, sev_text, &mut rec);
        }
        let mut body_any = Vec::new();
        append_len_field(1, body, &mut body_any);
        append_len_field(5, &body_any, &mut rec);
        for &(k, v) in attrs {
            let mut any = Vec::new();
            append_len_field(1, v, &mut any);
            let mut kv = Vec::new();
            append_len_field(1, k, &mut kv);
            append_len_field(2, &any, &mut kv);
            append_len_field(6, &kv, &mut rec);
        }
        if !trace_id.is_empty() {
            append_len_field(9, trace_id, &mut rec);
        }
        if !span_id.is_empty() {
            append_len_field(10, span_id, &mut rec);
        }

        let mut svc_any = Vec::new();
        append_len_field(1, service, &mut svc_any);
        let mut svc_kv = Vec::new();
        append_len_field(1, b"service.name", &mut svc_kv);
        append_len_field(2, &svc_any, &mut svc_kv);
        let mut res = Vec::new();
        append_len_field(1, &svc_kv, &mut res);
        let mut sl = Vec::new();
        append_len_field(2, &rec, &mut sl);
        let mut rl = Vec::new();
        append_len_field(1, &res, &mut rl);
        append_len_field(2, &sl, &mut rl);
        let mut req = Vec::new();
        append_len_field(1, &rl, &mut req);
        Bytes::from(req)
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn real_cold_tap_zstd_parquet_logs_traces_pruning_filters_pagination_and_group_by() {
        let dir = fresh_temp_dir("cold-tap-e2e");

        // 2025-01-15T10:00:00Z = 1736935200s, 2025-01-16T14:00:00Z = 1737036000s
        let ts_day1_h10: u64 = 1_736_935_200_000_000_000;
        let ts_day2_h14: u64 = 1_737_036_000_000_000_000;

        let tap_cfg = ColdTapConfig {
            enabled: true,
            destination: format!("file://{}", dir.display()),
            max_rows: 1, // flush each batch into its own Hive-partitioned Zstd Parquet file
            node_id: "search-test".to_owned(),
            ..Default::default()
        };
        let (handle, worker) = spawn_cold_tap(tap_cfg).unwrap();

        let tid_a = [
            0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
        ];
        let sid_a = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let tid_b = [0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let sid_b = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x01];

        // Day 1 logs: payments ERROR, payments WARN, auth ERROR
        assert!(handle.try_enqueue_logs(build_otlp_log_wire_with_trace(
            b"payments-api",
            ts_day1_h10 + 100,
            17,
            b"ERROR",
            b"worker=1 seq=7 card declined",
            &tid_a,
            &sid_a,
            &[(b"gateway", b"stripe"), (b"env", b"prod")],
        )));
        assert!(handle.try_enqueue_logs(build_otlp_log_wire_with_trace(
            b"payments-worker",
            ts_day1_h10 + 200,
            13,
            b"WARN",
            b"worker=2 seq=15 retry queued",
            &tid_a,
            &sid_a,
            &[(b"attempt", b"2")],
        )));
        assert!(handle.try_enqueue_logs(build_otlp_log_wire_with_trace(
            b"auth-svc",
            ts_day1_h10 + 300,
            17,
            b"ERROR",
            b"worker=3 seq=150 invalid token",
            &tid_b,
            &sid_b,
            &[],
        )));
        // Day 2 log (separate Hive partition -> pruned when querying Day 1)
        assert!(handle.try_enqueue_logs(build_otlp_log_wire_with_trace(
            b"payments-api",
            ts_day2_h14 + 50,
            21,
            b"FATAL",
            b"day2 outage",
            &tid_a,
            &sid_a,
            &[],
        )));

        // Traces: Day 1 ERROR span + Day 2 OK span
        assert!(handle.try_enqueue(build_otlp_span_wire(
            b"payments-api",
            tid_a,
            sid_a,
            b"POST /v1/charge",
            ts_day1_h10 + 150,
            ts_day1_h10 + 12_150_150,
            2,
            &[(b"http.method", b"POST")],
        )));
        assert!(handle.try_enqueue(build_otlp_span_wire(
            b"checkout-svc",
            tid_b,
            sid_b,
            b"GET /v1/cart",
            ts_day2_h14 + 500,
            ts_day2_h14 + 500_500,
            1,
            &[(b"region", b"us-east-1")],
        )));

        drop(handle);
        worker.await.unwrap();

        let metrics = SearchMetrics::default();

        // 1. Day 1 logs with service wildcard `pay*`, case-insensitive trace prefix, min_severity=17
        let req1 = SearchRequest {
            source: format!("file://{}", dir.display()),
            signal: "logs".to_owned(),
            from_ns: Some(ts_day1_h10),
            to_ns: Some(ts_day1_h10 + 3_599_000_000_000),
            service: "pay*".to_owned(),
            trace_id_hex: "DEAD".to_owned(),
            min_severity: 17,
            ..Default::default()
        };
        let rep1 = execute_search_with_metrics(&req1, Some(&metrics))
            .await
            .unwrap();
        assert_eq!(rep1.rows_matched, 1);
        assert_eq!(rep1.total_hits_returned, 1);
        assert!(!rep1.truncated);
        assert!(rep1.files_pruned >= 2); // traces/ and day=16 pruned
        assert_eq!(rep1.hits[0].signal, "logs");
        assert_eq!(rep1.hits[0].service_name, "payments-api");
        assert_eq!(rep1.hits[0].severity_number, 17);
        assert_eq!(rep1.hits[0].severity_text, "ERROR");
        assert!(rep1.hits[0].trace_id.starts_with("deadbeef"));
        assert_eq!(rep1.hits[0].span_id, "1122334455667788");
        assert!(
            rep1.hits[0]
                .attributes_json
                .contains("\"gateway\":\"stripe\"")
        );

        // 2. Leading & trailing whitespace in `body_regex` MUST be preserved (never trimmed!)
        let req_ws = SearchRequest {
            source: format!("file://{}", dir.display()),
            signal: "logs".to_owned(),
            body_regex: " seq=([1-9]|1[0-5]) ".to_owned(),
            ..Default::default()
        };
        let rep_ws = execute_search(&req_ws).await.unwrap();
        assert_eq!(rep_ws.rows_matched, 2); // matches seq=7 and seq=15, NOT seq=150!

        // 3. `signal = "all"` with pagination (`limit=2`, `offset=1`, `truncated=true`) + `group_by = "service"`
        let req_all = SearchRequest {
            source: format!("file://{}", dir.display()),
            signal: "all".to_owned(),
            limit: 2,
            offset: 1,
            group_by: "service".to_owned(),
            top_k: 2,
            ..Default::default()
        };
        let rep_all = execute_search_with_metrics(&req_all, Some(&metrics))
            .await
            .unwrap();
        assert_eq!(rep_all.rows_matched, 6); // 4 logs + 2 traces
        assert_eq!(rep_all.total_hits_returned, 2);
        assert!(rep_all.truncated);
        assert_eq!(rep_all.buckets.len(), 2);
        assert_eq!(rep_all.buckets[0].key, "payments-api");
        assert_eq!(rep_all.buckets[0].count, 3); // 2 logs + 1 trace
        assert_eq!(rep_all.buckets[0].min_ts_ns, ts_day1_h10 + 100);
        assert_eq!(rep_all.buckets[0].max_ts_ns, ts_day2_h14 + 50);

        // Repeat pagination offset=4 -> exact remaining 2 hits, truncated=false!
        let req_page2 = SearchRequest {
            offset: 4,
            ..req_all.clone()
        };
        let rep_page2 = execute_search(&req_page2).await.unwrap();
        assert_eq!(rep_page2.rows_matched, 6);
        assert_eq!(rep_page2.total_hits_returned, 2);
        assert!(!rep_page2.truncated);

        // 4. Remaining 4 `group_by` dimensions: severity, hour, span_name, status
        let rep_sev = execute_search(&SearchRequest {
            source: format!("file://{}", dir.display()),
            signal: "logs".to_owned(),
            group_by: "severity".to_owned(),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(rep_sev.buckets[0].key, "ERROR");
        assert_eq!(rep_sev.buckets[0].count, 2);

        let rep_hour = execute_search(&SearchRequest {
            source: format!("file://{}", dir.display()),
            signal: "all".to_owned(),
            group_by: "hour".to_owned(),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(rep_hour.buckets[0].key, "2025-01-15T10:00Z");
        assert_eq!(rep_hour.buckets[0].count, 4);
        assert_eq!(rep_hour.buckets[1].key, "2025-01-16T14:00Z");
        assert_eq!(rep_hour.buckets[1].count, 2);

        let rep_span = execute_search(&SearchRequest {
            source: format!("file://{}", dir.display()),
            signal: "traces".to_owned(),
            group_by: "span_name".to_owned(),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(rep_span.rows_matched, 2);
        assert_eq!(rep_span.buckets[0].key, "GET /v1/cart");
        assert_eq!(rep_span.buckets[1].key, "POST /v1/charge");

        let rep_status = execute_search(&SearchRequest {
            source: format!("file://{}", dir.display()),
            signal: "traces".to_owned(),
            body_regex: "charge".to_owned(),
            group_by: "status".to_owned(),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(rep_status.rows_matched, 1);
        assert_eq!(rep_status.hits[0].duration_ns, 12_150_000);
        assert_eq!(rep_status.hits[0].status_code, 2);
        assert!(rep_status.hits[0].attributes_json.contains("POST"));
        assert_eq!(rep_status.buckets[0].key, "ERROR");

        // 5. `max_files` cap marks truncated=true cleanly
        let rep_cap = execute_search(&SearchRequest {
            source: format!("file://{}", dir.display()),
            signal: "all".to_owned(),
            max_files: 2,
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(rep_cap.files_scanned, 2);
        assert!(rep_cap.truncated);

        // 6. Verify JSON, Table & Prometheus metrics rendering
        let json = rep_all.to_json();
        assert!(json.contains("\"rows_matched\":6"));
        assert!(json.contains("\"truncated\":true"));
        assert!(json.contains("\"buckets\":[{\"key\":\"payments-api\""));
        let mut parsed_keys = Vec::new();
        assert!(mini_json::for_each_object_field(json.as_bytes(), |k, _| {
            parsed_keys.push(k.to_owned());
        }));
        assert!(parsed_keys.contains(&"hits".to_owned()));
        assert!(parsed_keys.contains(&"buckets".to_owned()));

        let tbl = rep_all.to_table();
        assert!(tbl.contains("Cold Lake Search:"));
        assert!(tbl.contains("[truncated]"));
        assert!(tbl.contains("Aggregations (2 buckets):"));
        assert!(tbl.contains("payments-api"));
        assert!(tbl.contains("Hits (2 shown):"));

        let mut prom = String::new();
        metrics.render_prometheus(&mut prom);
        assert!(prom.contains("hallow_search_queries_total 2"));
        assert!(prom.contains("hallow_search_rows_matched_total 7"));
        assert!(prom.contains("hallow_search_errors_total 0"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn ndjson_plain_gzip_zstd_and_uncompressed_parquet_search() {
        let dir = fresh_temp_dir("ndjson-uncompressed");
        let ts = 1_736_935_200_000_000_000u64;

        // 1. Plain .ndjson with logs + trace record
        let plain_lines = format!(
            concat!(
                "{{\"timestamp_ns\":{},\"service_name\":\"billing-api\",\"severity_number\":17,\"body\":\"timeout talking to db\",\"trace_id\":\"AABBCCDD\",\"span_id\":\"1122\",\"attributes\":{{\"db\":\"pg\"}}}}\n",
                "{{\"time_unix_nano\":{},\"service\":\"billing-api\",\"severity\":\"WARN\",\"body\":\"slow query\",\"trace_id\":\"aabbccdd\"}}\n",
                "{{\"timestamp\":1736935201,\"service\":\"edge\",\"severity\":17,\"message\":\"edge failure\",\"trace_id\":\"00112233\"}}\n",
                "{{\"timestamp_ns\":{},\"service_name\":\"billing-api\",\"span_name\":\"SELECT invoices\",\"duration_ns\":4500000,\"status_code\":2,\"trace_id\":\"aabbccdd\",\"span_id\":\"9988\",\"attributes\":{{\"rows\":42}}}}\n",
                "\n"
            ),
            ts,
            ts + 10,
            ts + 20,
        );
        std::fs::write(dir.join("a_events.ndjson"), plain_lines.as_bytes()).unwrap();

        // 2. Gzipped .ndjson.gz
        let gz_line = "{\"ts\":1736935202000,\"service\":\"billing-worker\",\"level\":\"ERROR\",\"body\":\"gz invoice failed\",\"trace_id\":\"aabbccdd\"}\n";
        let mut gz = GzEncoder::new(Vec::new(), GzCompression::fast());
        gz.write_all(gz_line.as_bytes()).unwrap();
        std::fs::write(dir.join("b_gzipped.ndjson.gz"), gz.finish().unwrap()).unwrap();

        // 3. Zstd .ndjson.zst
        let zst_line = format!(
            "{{\"timestamp_ns\":{},\"service\":\"billing-zst\",\"severity\":\"FATAL\",\"body\":\"zst disk full\",\"trace_id\":\"aabbccdd\"}}\n",
            ts + 30
        );
        let zst_bytes = zstd::stream::encode_all(zst_line.as_bytes(), 1).unwrap();
        std::fs::write(dir.join("c_zstd.ndjson.zst"), zst_bytes).unwrap();

        // 4. Uncompressed Parquet file written directly via ArrowWriter (Compression::UNCOMPRESSED)
        let mut lenc = OtlpLogBatchEncoder::new("u");
        lenc.push_record(
            b"billing-pq",
            ts + 40,
            17,
            b"ERROR",
            b"uncompressed parquet log",
            &[(b"tier", b"cold")],
        );
        let (wire, _) = lenc.finish().unwrap();
        let mut batcher = LogArrowBatcher::new(16, 1024 * 1024, Duration::from_secs(10));
        let now = Instant::now();
        let _ = crate::wire::scan_export_logs_request(&wire, |l| batcher.push_log(&l, now));
        let fb = batcher.finish_batch(ts + 40).unwrap().unwrap();
        let mut uncomp_buf = Vec::new();
        let props = WriterProperties::builder()
            .set_compression(PqCompression::UNCOMPRESSED)
            .build();
        let mut writer =
            ArrowWriter::try_new(&mut uncomp_buf, fb.batch.schema(), Some(props)).unwrap();
        writer.write(&fb.batch).unwrap();
        writer.close().unwrap();
        let pq_key = format_signal_partition_key("", "logs", "u", ts + 40, 1, 1);
        let pq_full = dir.join(&pq_key);
        std::fs::create_dir_all(pq_full.parent().unwrap()).unwrap();
        std::fs::write(&pq_full, &uncomp_buf).unwrap();

        // 5. Corrupt & ignored files should be tolerated gracefully
        std::fs::write(dir.join("z_bad.parquet"), b"not-parquet").unwrap();
        std::fs::write(dir.join("z_bad.ndjson.gz"), b"not-gzip").unwrap();
        std::fs::write(dir.join("z_bad.ndjson.zst"), b"not-zstd").unwrap();
        std::fs::write(dir.join("README.txt"), b"ignored").unwrap();

        // Search all `billing*` ERROR+ logs across plain, gz, zst, and uncompressed Parquet!
        let rep = execute_search(&SearchRequest {
            source: format!("file://{}", dir.display()),
            signal: "logs".to_owned(),
            service: "billing*".to_owned(),
            min_severity: 17,
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(rep.rows_matched, 4); // plain ERROR + gz ERROR + zst FATAL + uncompressed parquet ERROR
        assert!(
            rep.hits.iter().any(
                |h| h.body == "timeout talking to db" && h.attributes_json == "{\"db\":\"pg\"}"
            )
        );
        assert!(rep.hits.iter().any(|h| h.body == "gz invoice failed"));
        assert!(rep.hits.iter().any(|h| h.body == "zst disk full"));
        assert!(
            rep.hits
                .iter()
                .any(|h| h.body == "uncompressed parquet log")
        );

        // Search trace embedded in NDJSON with `signal = "traces"`
        let trep = execute_search(&SearchRequest {
            source: format!("file://{}", dir.display()),
            signal: "traces".to_owned(),
            trace_id_hex: "AABB".to_owned(),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(trep.rows_matched, 1);
        assert_eq!(trep.hits[0].span_name, "SELECT invoices");
        assert_eq!(trep.hits[0].duration_ns, 4_500_000);
        assert_eq!(trep.hits[0].status_code, 2);
        assert_eq!(trep.hits[0].attributes_json, "{\"rows\":42}");

        // Direct single-file `file://` search
        let single = execute_search(&SearchRequest {
            source: format!("file://{}", dir.join("c_zstd.ndjson.zst").display()),
            signal: "logs".to_owned(),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(single.files_scanned, 1);
        assert_eq!(single.rows_matched, 1);
        assert_eq!(single.hits[0].body, "zst disk full");

        // Single-file ignored extension & pruned single file
        let single_txt = execute_search(&SearchRequest {
            source: format!("file://{}", dir.join("README.txt").display()),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(single_txt.files_scanned, 0);

        let single_pruned = execute_search(&SearchRequest {
            source: format!("file://{}", pq_full.display()),
            from_ns: Some(ts + 86_400_000_000_000),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(single_pruned.files_pruned, 1);
        assert_eq!(single_pruned.files_scanned, 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn parser_validation_metrics_errors_and_edge_cases() {
        // JSON parsing (all fields + stringified u64 + null + preserved whitespace in body_regex)
        let json_req = parse_search_request(
            r#"{
                "source": "file:///tmp/lake",
                "region": "us-west-2",
                "endpoint": "http://127.0.0.1:9000",
                "allow_http": true,
                "signal": "all",
                "from_ns": "1700000000000000000",
                "to_ns": 1700000005000000000,
                "service": "pay*-api",
                "trace_id_hex": "deadbeef",
                "min_severity": 17,
                "body_regex": " err=[0-9]+ ",
                "limit": 50,
                "offset": 10,
                "group_by": "hour",
                "top_k": 15,
                "max_files": 500
            }"#,
        )
        .unwrap();
        assert_eq!(json_req.source, "file:///tmp/lake");
        assert_eq!(json_req.region, "us-west-2");
        assert!(json_req.allow_http);
        assert_eq!(json_req.from_ns, Some(1_700_000_000_000_000_000));
        assert_eq!(json_req.to_ns, Some(1_700_000_005_000_000_000));
        assert_eq!(json_req.body_regex, " err=[0-9]+ ");
        assert_eq!(json_req.limit, 50);
        assert_eq!(json_req.offset, 10);
        assert_eq!(json_req.group_by, "hour");
        assert_eq!(json_req.top_k, 15);
        assert_eq!(json_req.max_files, 500);
        json_req.validate().unwrap();

        // JSON null handling
        let null_req = parse_search_request(
            r#"{"source":"file:///tmp/x","from_ns":null,"to_ns":"","allow_http":false,"region":null,"min_severity":null,"limit":null}"#,
        )
        .unwrap();
        assert_eq!(null_req.from_ns, None);
        assert_eq!(null_req.to_ns, None);
        assert_eq!(null_req.limit, 100);

        // TOML parsing
        let toml_req = parse_search_request(
            "source = \"s3://bucket/prefix\"\nsignal = \"traces\"\ngroup_by = \"status\"\nlimit = 25\n",
        )
        .unwrap();
        assert_eq!(toml_req.source, "s3://bucket/prefix");
        assert_eq!(toml_req.signal, "traces");
        assert_eq!(toml_req.group_by, "status");
        toml_req.validate().unwrap();

        // Parse error paths
        assert!(parse_search_request("   ").is_err());
        assert!(parse_search_request("{bad-json").is_err());
        assert!(parse_search_request("{\"source\":\"file:///a\"} extra").is_err());
        assert!(parse_search_request(r#"{"unknown_key": 1}"#).is_err());
        assert!(parse_search_request(r#"{"source": 123}"#).is_err());
        assert!(parse_search_request(r#"{"allow_http": "yes"}"#).is_err());
        assert!(parse_search_request(r#"{"from_ns": "abc"}"#).is_err());
        assert!(parse_search_request(r#"{"min_severity": 999}"#).is_err());
        assert!(parse_search_request(r#"{"limit": -5}"#).is_err());
        assert!(parse_search_request("unknown_toml = 1").is_err());

        // Validation error paths & metrics.record_error()
        let metrics = SearchMetrics::default();
        for bad in [
            SearchRequest::default(), // empty source
            SearchRequest {
                source: "ftp://bad".to_owned(),
                ..Default::default()
            },
            SearchRequest {
                source: "file:///tmp".to_owned(),
                signal: "profiles".to_owned(),
                ..Default::default()
            },
            SearchRequest {
                source: "file:///tmp".to_owned(),
                from_ns: Some(500),
                to_ns: Some(100),
                ..Default::default()
            },
            SearchRequest {
                source: "file:///tmp".to_owned(),
                body_regex: "[unclosed".to_owned(),
                ..Default::default()
            },
            SearchRequest {
                source: "file:///tmp".to_owned(),
                group_by: "bogus".to_owned(),
                ..Default::default()
            },
            SearchRequest {
                source: "file:///definitely-does-not-exist-hallow-search-999999".to_owned(),
                ..Default::default()
            },
        ] {
            assert!(
                execute_search_with_metrics(&bad, Some(&metrics))
                    .await
                    .is_err()
            );
        }
        assert_eq!(metrics.errors.load(Ordering::Relaxed), 7);
    }

    #[test]
    fn helpers_glob_overflow_otlp_attrs_and_table_formatting() {
        // Glob matching edge cases
        assert!(glob_match("*", "anything"));
        assert!(glob_match("pay*", "payments"));
        assert!(glob_match("*-api", "checkout-api"));
        assert!(glob_match("a?c*e", "axc123e"));
        assert!(!glob_match("pay*", "auth"));
        assert!(!glob_match("a?c", "abbc"));

        // Bucket overflow cap guarantees bounded memory
        let mut agg = BucketAggregator::default();
        for i in 0..=MAX_AGG_BUCKETS + 5 {
            agg.record(&format!("k-{i}"), i as u64);
        }
        let top = agg.into_top_k(5);
        assert_eq!(top[0].key, OVERFLOW_BUCKET_KEY);
        assert_eq!(top[0].count, 6);

        // OTLP AnyValue attribute types (string, bool, int, double, bytes, NaN)
        let mut proto = Vec::new();
        let push_kv = |out: &mut Vec<u8>, k: &[u8], any: &[u8]| {
            let mut kv = Vec::new();
            append_len_field(1, k, &mut kv);
            append_len_field(2, any, &mut kv);
            append_len_field(6, &kv, out);
        };
        let mut a_str = Vec::new();
        append_len_field(1, b"hi\"there", &mut a_str);
        push_kv(&mut proto, b"s", &a_str);
        push_kv(&mut proto, b"b_t", &[2 << 3, 1]);
        push_kv(&mut proto, b"b_f", &[2 << 3, 0]);
        push_kv(&mut proto, b"i", &[3 << 3, 42]);
        let mut a_dbl = vec![(4 << 3) | 1];
        a_dbl.extend_from_slice(&3.5f64.to_le_bytes());
        push_kv(&mut proto, b"d", &a_dbl);
        let mut a_nan = vec![(4 << 3) | 1];
        a_nan.extend_from_slice(&f64::NAN.to_le_bytes());
        push_kv(&mut proto, b"nan", &a_nan);
        let mut a_bytes = Vec::new();
        append_len_field(7, &[0xAB, 0xCD], &mut a_bytes);
        push_kv(&mut proto, b"bin", &a_bytes);
        let attrs = extract_otlp_attrs_json(&proto, 6);
        assert!(attrs.contains(r#""s":"hi\"there""#));
        assert!(attrs.contains("\"b_t\":true"));
        assert!(attrs.contains("\"b_f\":false"));
        assert!(attrs.contains("\"i\":42"));
        assert!(attrs.contains("\"d\":3.5"));
        assert!(attrs.contains("\"nan\":null"));
        assert!(attrs.contains("\"bin\":\"abcd\""));

        // Empty table + duration human formatting + UTF-8 safe cell truncation
        let empty = SearchReport::default();
        assert!(empty.to_table().contains("No matching hits returned."));
        assert_eq!(format_duration_human(500), "500ns");
        assert_eq!(format_duration_human(2_500), "2us");
        assert_eq!(format_duration_human(12_500_000), "12.5ms");
        assert_eq!(format_duration_human(1_500_000_000), "1.50s");
        assert_eq!(sanitize_table_cell("a\nb\tc", 10), "a b c");
        assert_eq!(sanitize_table_cell("abcdef", 5), "ab...");
        assert_eq!(sanitize_table_cell("abcdef", 2), "ab");
        assert_eq!(sanitize_table_cell("日本語テスト", 5), "日本...");

        // Severity & status label helpers
        assert_eq!(severity_from_label("TRACE"), 1);
        assert_eq!(severity_from_label("DEBUG"), 5);
        assert_eq!(severity_from_label("WARN"), 13);
        assert_eq!(severity_from_label("ERROR"), 17);
        assert_eq!(severity_from_label("FATAL"), 21);
        assert_eq!(severity_from_label("OTHER"), 9);
        assert_eq!(parse_status_label("OK"), 1);
        assert_eq!(parse_status_label("ERROR"), 2);
        assert_eq!(parse_status_label("UNSET"), 0);
        assert_eq!(status_code_label(0), "UNSET");
        assert_eq!(status_code_label(1), "OK");
        assert_eq!(status_code_label(2), "ERROR");
        assert_eq!(severity_bucket_key(0, ""), "UNSET");
        assert_eq!(severity_bucket_key(17, ""), "ERROR");
        assert_eq!(
            normalize_epoch_to_ns(1_700_000_000),
            1_700_000_000_000_000_000
        );
        assert_eq!(
            normalize_epoch_to_ns(1_700_000_000_000),
            1_700_000_000_000_000_000
        );
        assert_eq!(
            normalize_epoch_to_ns(1_700_000_000_000_000_123),
            1_700_000_000_000_000_123
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn column_variants_groupby_edge_cases_ndjson_signals_and_table_variants() {
        use arrow_schema::{DataType, Field, Schema};

        // 1. Plain Arrow column types (StringArray, UInt64Array, UInt8Array, null handling, missing columns)
        let schema = Arc::new(Schema::new(vec![
            Field::new("s", DataType::Utf8, true),
            Field::new("tid_str", DataType::Utf8, true),
            Field::new("tid_bin", DataType::Binary, true),
            Field::new("tid_fixed", DataType::FixedSizeBinary(4), true),
            Field::new("dur_u64", DataType::UInt64, true),
            Field::new("st_u8", DataType::UInt8, true),
            Field::new("other_i64", DataType::Int64, true),
        ]));
        let fixed_arr = FixedSizeBinaryArray::try_from_sparse_iter_with_size(
            vec![Some(&[0xAB, 0xCD, 0xEF, 0x01][..]), None].into_iter(),
            4,
        )
        .unwrap();
        let rb = RecordBatch::try_new(
            schema,
            vec![
                Arc::new(StringArray::from(vec![Some("plain-svc"), None])),
                Arc::new(StringArray::from(vec![Some("ABCD"), None])),
                Arc::new(BinaryArray::from(vec![Some(&[0x01, 0x23][..]), None])),
                Arc::new(fixed_arr),
                Arc::new(UInt64Array::from(vec![Some(9_000u64), None])),
                Arc::new(UInt8Array::from(vec![Some(2u8), None])),
                Arc::new(Int64Array::from(vec![Some(10i64), None])),
            ],
        )
        .unwrap();
        assert_eq!(str_col_at(&rb, "s", 0).as_deref(), Some("plain-svc"));
        assert_eq!(str_col_at(&rb, "s", 1), None);
        assert_eq!(str_col_at(&rb, "other_i64", 0), None);
        assert_eq!(hex_id_col_at(&rb, "tid_str", 0), "abcd");
        assert_eq!(hex_id_col_at(&rb, "tid_str", 1), "");
        assert_eq!(hex_id_col_at(&rb, "tid_bin", 0), "0123");
        assert_eq!(hex_id_col_at(&rb, "tid_bin", 1), "");
        assert_eq!(hex_id_col_at(&rb, "tid_fixed", 0), "abcdef01");
        assert_eq!(hex_id_col_at(&rb, "tid_fixed", 1), "");
        assert_eq!(hex_id_col_at(&rb, "other_i64", 0), "");
        assert_eq!(hex_id_col_at(&rb, "missing", 0), "");
        assert_eq!(duration_col_at(&rb, "dur_u64", 0), 9_000);
        assert_eq!(duration_col_at(&rb, "dur_u64", 1), 0);
        assert_eq!(duration_col_at(&rb, "missing", 0), 0);
        assert_eq!(status_col_at(&rb, "st_u8", 0), 2);
        assert_eq!(status_col_at(&rb, "st_u8", 1), 0);
        assert_eq!(status_col_at(&rb, "missing", 0), 0);

        // 2. GroupBy key helpers for every dimension (including empty service / empty span_name)
        let ts = 1_736_935_200_000_000_000u64;
        assert_eq!(GroupBy::None.key_for_log(ts, "svc", 9, "INFO"), None);
        assert_eq!(
            GroupBy::Service.key_for_log(ts, "", 9, "INFO").as_deref(),
            Some("unknown")
        );
        assert_eq!(
            GroupBy::SpanName
                .key_for_log(ts, "svc", 9, "INFO")
                .as_deref(),
            Some("(none)")
        );
        assert_eq!(
            GroupBy::Status.key_for_log(ts, "svc", 9, "INFO").as_deref(),
            Some("UNSET")
        );
        assert_eq!(GroupBy::None.key_for_trace(ts, "svc", "op", 1), None);
        assert_eq!(
            GroupBy::Service.key_for_trace(ts, "", "op", 1).as_deref(),
            Some("unknown")
        );
        assert_eq!(
            GroupBy::Severity
                .key_for_trace(ts, "svc", "op", 1)
                .as_deref(),
            Some("UNSET")
        );
        assert_eq!(
            GroupBy::SpanName.key_for_trace(ts, "svc", "", 1).as_deref(),
            Some("(none)")
        );

        // 3. NDJSON explicit signals, string status_code, raw body fallback, empty service/severity,
        //    plus Parquet observed_time_unix_nano fallback & signal mismatch skip
        let dir = fresh_temp_dir("edge-cases");
        let nd = concat!(
            "{\"signal\":\"logs\",\"timestamp_ns\":1736935200000000000}\n",
            "{\"signal\":\"traces\",\"timestamp_ns\":1736935200000000010,\"service\":\"tr-svc\",\"span_name\":\"rpc\",\"status_code\":\"OK\",\"duration_ns\":500}\n",
            "{\"signal\":\"traces\",\"timestamp_ns\":1736935200000000020,\"service\":\"tr-svc\",\"span_name\":\"rpc-err\",\"status_code\":\"ERROR\",\"attributes\":null}\n",
            "{\"timestamp_ns\":1736935200000000030,\"service\":\"exact-svc\",\"body\":\"hello\",\"trace_id\":\"\"}\n",
        );
        std::fs::write(dir.join("mixed.ndjson"), nd).unwrap();

        // Also write a log parquet with time_unix_nano=0 and observed_time_unix_nano>0 right at root
        let log_wire =
            build_otlp_log_wire_with_trace(b"obs-svc", 0, 17, b"", b"obs-only", b"", b"", &[]);
        let mut batcher = LogArrowBatcher::new(8, 65_536, Duration::from_secs(10));
        let now = Instant::now();
        let _ = crate::wire::scan_export_logs_request(&log_wire, |mut l| {
            l.observed_time_unix_nano = ts + 77;
            batcher.push_log(&l, now);
        });
        let fb = batcher.finish_batch(ts + 77).unwrap().unwrap();
        let pq_bytes = crate::cold::encode_parquet_zstd(&fb.batch, 1).unwrap();
        std::fs::write(dir.join("root_log.parquet"), &pq_bytes).unwrap();

        // Search traces only -> skips root_log.parquet by schema and skips NDJSON logs
        let tr = execute_search(&SearchRequest {
            source: format!("file://{}", dir.display()),
            signal: "traces".to_owned(),
            service: "tr-svc".to_owned(),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(tr.rows_matched, 2);
        assert_eq!(tr.hits[0].status_code, 1);
        assert_eq!(tr.hits[1].status_code, 2);
        assert_eq!(tr.hits[1].attributes_json, "{}");

        // Search logs only -> picks up raw body fallback, observed_time_unix_nano fallback, skips NDJSON traces
        let lg = execute_search(&SearchRequest {
            source: format!("file://{}", dir.display()),
            signal: "logs".to_owned(),
            from_ns: Some(ts),
            to_ns: Some(ts + 1_000),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(lg.rows_matched, 3);
        assert!(lg.hits.iter().any(|h| h.service_name == "obs-svc"
            && h.timestamp_ns == ts + 77
            && h.severity_text == "ERROR"));
        assert!(
            lg.hits
                .iter()
                .any(|h| h.service_name == "unknown" && h.body.contains("\"signal\":\"logs\""))
        );

        // Table rendering with both trace hits and empty-field log hits
        let table_rep = SearchReport {
            files_scanned: 1,
            rows_scanned: 4,
            rows_matched: 3,
            total_hits_returned: 3,
            hits: vec![
                SearchHit {
                    signal: "traces".to_owned(),
                    timestamp_ns: ts,
                    service_name: String::new(),
                    span_name: "GET /health".to_owned(),
                    duration_ns: 2_500_000,
                    status_code: 1,
                    trace_id: "0123456789abcdef0123456789abcdef".to_owned(),
                    ..Default::default()
                },
                SearchHit {
                    signal: "logs".to_owned(),
                    timestamp_ns: ts,
                    service_name: "api".to_owned(),
                    severity_number: 17,
                    severity_text: String::new(),
                    body: "line1\nline2".to_owned(),
                    ..Default::default()
                },
                SearchHit {
                    signal: "logs".to_owned(),
                    timestamp_ns: ts,
                    service_name: "api".to_owned(),
                    severity_number: 0,
                    severity_text: String::new(),
                    body: "unset sev".to_owned(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let rendered = table_rep.to_table();
        assert!(rendered.contains("OK 2.5ms"));
        assert!(rendered.contains("ERROR"));
        assert!(rendered.contains("UNSET"));
        assert!(rendered.contains("line1 line2"));

        // Invalid S3 bucket URI exercises `build_object_store` error path
        let bad_s3 = SearchRequest {
            source: "s3://ab/prefix".to_owned(),
            ..Default::default()
        };
        assert!(execute_search(&bad_s3).await.is_err());

        // Truncated / unknown-field OTLP attributes decode gracefully
        assert_eq!(extract_otlp_attrs_json(b"\xFF\xFF", 6), "{}");
        let mut unknown_kv = Vec::new();
        encode_varint(99u64 << 3, &mut unknown_kv);
        encode_varint(1, &mut unknown_kv);
        let mut wrap = Vec::new();
        append_len_field(6, &unknown_kv, &mut wrap);
        assert_eq!(extract_otlp_attrs_json(&wrap, 6), "{}");
        assert_eq!(decode_any_value_json(&[15u8 << 3, 1]), "null");
        assert_eq!(decode_any_value_json(b"\xFF"), "null");

        // Extra JSON parser error paths (non-object array, bad to_ns, bad offset/top_k/max_files)
        assert!(parse_search_request("[1,2,3]").is_err());
        assert!(parse_search_request(r#"{"to_ns": -1}"#).is_err());
        assert!(parse_search_request(r#"{"offset": "bad"}"#).is_err());
        assert!(parse_search_request(r#"{"top_k": "bad"}"#).is_err());
        assert!(parse_search_request(r#"{"max_files": "bad"}"#).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn cold_tap_metrics_parquet_search_pruning_filters_group_by_json_and_table() {
        use crate::cold::MetricArrowBatcher;
        use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
        use opentelemetry_proto::tonic::common::v1::{AnyValue, KeyValue, any_value};
        use opentelemetry_proto::tonic::metrics::v1::{
            ExponentialHistogram, ExponentialHistogramDataPoint, Gauge, Histogram,
            HistogramDataPoint, Metric, NumberDataPoint, ResourceMetrics, ScopeMetrics, Sum,
            Summary, SummaryDataPoint, metric, number_data_point,
        };
        use opentelemetry_proto::tonic::resource::v1::Resource;
        use prost::Message as _;

        let kv = |k: &str, v: &str| KeyValue {
            key: k.to_owned(),
            value: Some(AnyValue {
                value: Some(any_value::Value::StringValue(v.to_owned())),
            }),
            ..Default::default()
        };

        let make_metrics = |svc: &str, metrics: Vec<Metric>| -> Bytes {
            let req = ExportMetricsServiceRequest {
                resource_metrics: vec![ResourceMetrics {
                    resource: Some(Resource {
                        attributes: vec![kv("service.name", svc)],
                        dropped_attributes_count: 0,
                        entity_refs: vec![],
                    }),
                    scope_metrics: vec![ScopeMetrics {
                        scope: None,
                        metrics,
                        schema_url: String::new(),
                    }],
                    schema_url: String::new(),
                }],
            };
            Bytes::from(req.encode_to_vec())
        };

        let dir = fresh_temp_dir("cold-metrics-search");
        // 2025-01-15T10:00:00Z and 2025-01-16T14:00:00Z
        let ts_day1: u64 = 1_736_935_200_000_000_000;
        let ts_day2: u64 = 1_737_036_000_000_000_000;

        let tap_cfg = ColdTapConfig {
            enabled: true,
            destination: format!("file://{}", dir.display()),
            max_rows: 1,
            node_id: "msearch".to_owned(),
            ..Default::default()
        };
        let (handle, worker) = spawn_cold_tap(tap_cfg).unwrap();

        // Day 1 metrics across services & all 5 OTLP metric types
        assert!(handle.try_enqueue_metrics(make_metrics(
            "payments-api",
            vec![
                Metric {
                    name: "http_requests_total".to_owned(),
                    description: String::new(),
                    unit: "1".to_owned(),
                    metadata: vec![],
                    data: Some(metric::Data::Sum(Sum {
                        data_points: vec![NumberDataPoint {
                            attributes: vec![kv("env", "prod"), kv("method", "POST")],
                            start_time_unix_nano: ts_day1,
                            time_unix_nano: ts_day1 + 100,
                            exemplars: vec![],
                            flags: 0,
                            value: Some(number_data_point::Value::AsInt(42)),
                        }],
                        aggregation_temporality: 2,
                        is_monotonic: true,
                    })),
                },
                Metric {
                    name: "cpu_utilization".to_owned(),
                    description: String::new(),
                    unit: "%".to_owned(),
                    metadata: vec![],
                    data: Some(metric::Data::Gauge(Gauge {
                        data_points: vec![NumberDataPoint {
                            attributes: vec![kv("env", "prod")],
                            start_time_unix_nano: ts_day1,
                            time_unix_nano: ts_day1 + 200,
                            exemplars: vec![],
                            flags: 0,
                            value: Some(number_data_point::Value::AsDouble(78.5)),
                        }],
                    })),
                },
            ],
        )));
        assert!(handle.try_enqueue_metrics(make_metrics(
            "payments-worker",
            vec![
                Metric {
                    name: "http_requests_total".to_owned(),
                    description: String::new(),
                    unit: "1".to_owned(),
                    metadata: vec![],
                    data: Some(metric::Data::Histogram(Histogram {
                        data_points: vec![HistogramDataPoint {
                            attributes: vec![kv("env", "staging")],
                            start_time_unix_nano: ts_day1,
                            time_unix_nano: ts_day1 + 300,
                            count: 4,
                            sum: Some(12.5),
                            bucket_counts: vec![],
                            explicit_bounds: vec![],
                            exemplars: vec![],
                            flags: 0,
                            min: None,
                            max: None,
                        }],
                        aggregation_temporality: 2,
                    })),
                },
                Metric {
                    name: "db_latency_exp".to_owned(),
                    description: String::new(),
                    unit: "ms".to_owned(),
                    metadata: vec![],
                    data: Some(metric::Data::ExponentialHistogram(ExponentialHistogram {
                        data_points: vec![ExponentialHistogramDataPoint {
                            attributes: vec![kv("db", "pg")],
                            start_time_unix_nano: ts_day1,
                            time_unix_nano: ts_day1 + 400,
                            count: 8,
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
                        }],
                        aggregation_temporality: 2,
                    })),
                },
            ],
        )));
        // Day 2 metric (separate Hive partition)
        assert!(handle.try_enqueue_metrics(make_metrics(
            "auth-svc",
            vec![Metric {
                name: "token_latency".to_owned(),
                description: String::new(),
                unit: "s".to_owned(),
                metadata: vec![],
                data: Some(metric::Data::Summary(Summary {
                    data_points: vec![SummaryDataPoint {
                        attributes: vec![kv("region", "eu-west-1")],
                        start_time_unix_nano: ts_day2,
                        time_unix_nano: ts_day2 + 50,
                        count: 3,
                        sum: 9.25,
                        quantile_values: vec![],
                        flags: 0,
                    }],
                })),
            }],
        )));

        // Also write 1 log and 1 trace to verify `signal = "all"` and cross-signal pruning!
        let tid = [0xAAu8; 16];
        let sid = [0xBBu8; 8];
        assert!(handle.try_enqueue_logs(build_otlp_log_wire_with_trace(
            b"payments-api",
            ts_day1 + 150,
            17,
            b"ERROR",
            b"log line",
            &tid,
            &sid,
            &[],
        )));
        assert!(handle.try_enqueue(build_otlp_span_wire(
            b"payments-api",
            tid,
            sid,
            b"POST /charge",
            ts_day1 + 180,
            ts_day1 + 2_180,
            1,
            &[],
        )));

        drop(handle);
        worker.await.unwrap();

        // 1. signal = "metrics" with group_by = "metric"
        let rep_m = execute_search(&SearchRequest {
            source: format!("file://{}", dir.display()),
            signal: "metrics".to_owned(),
            group_by: "metric".to_owned(),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(rep_m.rows_matched, 5);
        assert!(rep_m.files_pruned >= 2); // logs/ and traces/ pruned
        assert_eq!(rep_m.buckets[0].key, "http_requests_total");
        assert_eq!(rep_m.buckets[0].count, 2);
        assert_eq!(rep_m.buckets[0].min_ts_ns, ts_day1 + 100);
        assert_eq!(rep_m.buckets[0].max_ts_ns, ts_day1 + 300);
        assert!(rep_m.hits.iter().any(|h| {
            h.signal == "metrics"
                && h.metric_name == "http_requests_total"
                && h.metric_value == Some(42.0)
                && h.service_name == "payments-api"
                && h.severity_text == "sum"
                && h.attributes_json == r#"{"env":"prod","method":"POST"}"#
        }));
        assert!(rep_m.hits.iter().any(|h| {
            h.metric_name == "db_latency_exp"
                && h.metric_value == Some(8.0)
                && h.severity_text == "exp_histogram"
        }));
        assert!(rep_m.hits.iter().any(|h| {
            h.metric_name == "token_latency"
                && h.metric_value == Some(9.25)
                && h.severity_text == "summary"
        }));

        // 2. signal = "all" searches logs + traces + metrics together!
        let rep_all = execute_search(&SearchRequest {
            source: format!("file://{}", dir.display()),
            signal: "all".to_owned(),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(rep_all.rows_matched, 7); // 5 metrics + 1 log + 1 trace
        assert!(rep_all.hits.iter().any(|h| h.signal == "logs"));
        assert!(rep_all.hits.iter().any(|h| h.signal == "traces"));
        assert!(rep_all.hits.iter().any(|h| h.signal == "metrics"));

        // 3. service glob `pay*` + [from_ns, to_ns] Hive partition & row pruning
        let rep_pruned = execute_search(&SearchRequest {
            source: format!("file://{}", dir.display()),
            signal: "metrics".to_owned(),
            service: "pay*".to_owned(),
            from_ns: Some(ts_day1 + 150),
            to_ns: Some(ts_day1 + 350),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(rep_pruned.rows_matched, 2); // cpu_utilization (+200) and histogram (+300)
        assert!(rep_pruned.files_pruned >= 3); // logs/, traces/, and day=16 pruned

        // 4. body_regex matched against exact anchored metric_name AND formatted "<name>=<val> <labels>"
        let rep_name_re = execute_search(&SearchRequest {
            source: format!("file://{}", dir.display()),
            signal: "metrics".to_owned(),
            body_regex: "^cpu_utilization$".to_owned(),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(rep_name_re.rows_matched, 1);
        assert_eq!(rep_name_re.hits[0].metric_value, Some(78.5));

        let rep_fmt_re = execute_search(&SearchRequest {
            source: format!("file://{}", dir.display()),
            signal: "metrics".to_owned(),
            body_regex: r#"http_requests_total=42 .*"method":"POST""#.to_owned(),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(rep_fmt_re.rows_matched, 1);
        assert_eq!(rep_fmt_re.hits[0].service_name, "payments-api");

        // 5. trace_id_hex filter excludes metrics (metrics have no trace_id)
        let rep_tid = execute_search(&SearchRequest {
            source: format!("file://{}", dir.display()),
            signal: "metrics".to_owned(),
            trace_id_hex: "aaaa".to_owned(),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(rep_tid.rows_matched, 0);

        // 6. signal = "logs" and "traces" prune metrics/ directory cleanly
        let rep_logs_only = execute_search(&SearchRequest {
            source: format!("file://{}", dir.display()),
            signal: "logs".to_owned(),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(rep_logs_only.rows_matched, 1);
        assert!(rep_logs_only.files_pruned >= 2); // traces/ and metrics/

        let rep_traces_only = execute_search(&SearchRequest {
            source: format!("file://{}", dir.display()),
            signal: "traces".to_owned(),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(rep_traces_only.rows_matched, 1);
        assert!(rep_traces_only.files_pruned >= 2); // logs/ and metrics/

        // 7. Root-level metric parquet skipped cleanly when signal = "logs"
        let mut mb = MetricArrowBatcher::new(8, 65_536, Duration::from_secs(10));
        let _ = mb.push_otlp_metrics_wire(&make_metrics(
            "root-svc",
            vec![Metric {
                name: "root_m".to_owned(),
                description: String::new(),
                unit: String::new(),
                metadata: vec![],
                data: Some(metric::Data::Gauge(Gauge {
                    data_points: vec![NumberDataPoint {
                        attributes: vec![],
                        start_time_unix_nano: ts_day1,
                        time_unix_nano: ts_day1 + 10,
                        exemplars: vec![],
                        flags: 0,
                        value: Some(number_data_point::Value::AsDouble(1.0)),
                    }],
                })),
            }],
        ));
        let (root_batch, _) = mb.finish().unwrap().unwrap();
        let root_pq = crate::cold::encode_parquet_zstd(&root_batch, 1).unwrap();
        let root_file = dir.join("root_metric.parquet");
        std::fs::write(&root_file, &root_pq).unwrap();
        let skipped = execute_search(&SearchRequest {
            source: format!("file://{}", root_file.display()),
            signal: "logs".to_owned(),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(skipped.rows_matched, 0);

        // 8. to_json() and to_table() formatting for metrics (including finite, NaN, and manual hits)
        let json_all = rep_all.to_json();
        assert!(json_all.contains(r#""metric_name":"http_requests_total""#));
        assert!(json_all.contains(r#""metric_value":42"#));
        assert!(json_all.contains(r#""metric_name":"","metric_value":null"#));
        assert!(mini_json::for_each_object_field(
            json_all.as_bytes(),
            |_, _| {}
        ));

        let table_m = rep_m.to_table();
        assert!(table_m.contains("metrics"));
        assert!(table_m.contains("http_requests_total=42"));
        assert!(table_m.contains("sum"));
        assert!(table_m.contains("Aggregations"));

        let manual_rep = SearchReport {
            rows_matched: 3,
            total_hits_returned: 3,
            hits: vec![
                SearchHit {
                    signal: "metrics".to_owned(),
                    timestamp_ns: ts_day1,
                    service_name: "svc".to_owned(),
                    metric_name: "m_val_only".to_owned(),
                    metric_value: Some(3.25),
                    ..Default::default()
                },
                SearchHit {
                    signal: "metrics".to_owned(),
                    timestamp_ns: ts_day1,
                    service_name: "svc".to_owned(),
                    metric_name: "m_val_attrs".to_owned(),
                    metric_value: Some(9.5),
                    attributes_json: r#"{"k":"v"}"#.to_owned(),
                    ..Default::default()
                },
                SearchHit {
                    signal: "metrics".to_owned(),
                    timestamp_ns: ts_day1,
                    service_name: "svc".to_owned(),
                    metric_name: "m_nan".to_owned(),
                    metric_value: Some(f64::NAN),
                    ..Default::default()
                },
                SearchHit {
                    signal: "metrics".to_owned(),
                    timestamp_ns: ts_day1,
                    service_name: "svc".to_owned(),
                    metric_name: "m_none".to_owned(),
                    metric_value: None,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let manual_json = manual_rep.to_json();
        assert!(manual_json.contains(r#""metric_name":"m_nan","metric_value":null"#));
        assert!(manual_json.contains(r#""metric_name":"m_val_only","metric_value":3.25"#));
        let manual_tbl = manual_rep.to_table();
        assert!(manual_tbl.contains("METRIC"));
        assert!(manual_tbl.contains("m_val_only=3.25"));
        assert!(manual_tbl.contains(r#"m_val_attrs=9.5 {"k":"v"}"#));
        assert!(manual_tbl.contains("m_none"));

        // 9. GroupBy key_for_metric & GroupBy::Metric across all dimensions
        assert_eq!(GroupBy::None.key_for_metric(ts_day1, "s", "m"), None);
        assert_eq!(
            GroupBy::Service
                .key_for_metric(ts_day1, "svc", "m")
                .as_deref(),
            Some("svc")
        );
        assert_eq!(
            GroupBy::Service.key_for_metric(ts_day1, "", "m").as_deref(),
            Some("unknown")
        );
        assert_eq!(
            GroupBy::Severity
                .key_for_metric(ts_day1, "s", "m")
                .as_deref(),
            Some("UNSET")
        );
        assert_eq!(
            GroupBy::Hour.key_for_metric(ts_day1, "s", "m").as_deref(),
            Some("2025-01-15T10:00Z")
        );
        assert_eq!(
            GroupBy::SpanName
                .key_for_metric(ts_day1, "s", "m")
                .as_deref(),
            Some("(none)")
        );
        assert_eq!(
            GroupBy::Status.key_for_metric(ts_day1, "s", "m").as_deref(),
            Some("UNSET")
        );
        assert_eq!(
            GroupBy::Metric.key_for_metric(ts_day1, "s", "").as_deref(),
            Some("(none)")
        );
        assert_eq!(
            GroupBy::Metric
                .key_for_log(ts_day1, "s", 9, "INFO")
                .as_deref(),
            Some("(none)")
        );
        assert_eq!(
            GroupBy::Metric
                .key_for_trace(ts_day1, "s", "op", 1)
                .as_deref(),
            Some("(none)")
        );

        // 10. JSON & TOML request parsing with signal="metrics" and group_by="metric"
        let parsed_j = parse_search_request(
            r#"{"source":"file:///tmp/m","signal":"metrics","group_by":"metric"}"#,
        )
        .unwrap();
        parsed_j.validate().unwrap();
        let parsed_t = parse_search_request(
            "source = \"file:///tmp/m\"\nsignal = \"metrics\"\ngroup_by = \"metric\"\n",
        )
        .unwrap();
        parsed_t.validate().unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn make_test_metric_wire(svc: &str, name: &str, ts_ns: u64, val: f64) -> Bytes {
        use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
        use opentelemetry_proto::tonic::common::v1::{AnyValue, KeyValue, any_value};
        use opentelemetry_proto::tonic::metrics::v1::{
            Gauge, Metric, NumberDataPoint, ResourceMetrics, ScopeMetrics, metric,
            number_data_point,
        };
        use opentelemetry_proto::tonic::resource::v1::Resource;
        use prost::Message as _;

        let req = ExportMetricsServiceRequest {
            resource_metrics: vec![ResourceMetrics {
                resource: Some(Resource {
                    attributes: vec![KeyValue {
                        key: "service.name".to_owned(),
                        value: Some(AnyValue {
                            value: Some(any_value::Value::StringValue(svc.to_owned())),
                        }),
                        ..Default::default()
                    }],
                    dropped_attributes_count: 0,
                    entity_refs: vec![],
                }),
                scope_metrics: vec![ScopeMetrics {
                    scope: None,
                    metrics: vec![Metric {
                        name: name.to_owned(),
                        description: String::new(),
                        unit: "ms".to_owned(),
                        metadata: vec![],
                        data: Some(metric::Data::Gauge(Gauge {
                            data_points: vec![NumberDataPoint {
                                attributes: vec![],
                                start_time_unix_nano: ts_ns,
                                time_unix_nano: ts_ns,
                                exemplars: vec![],
                                flags: 0,
                                value: Some(number_data_point::Value::AsDouble(val)),
                            }],
                        })),
                    }],
                    schema_url: String::new(),
                }],
                schema_url: String::new(),
            }],
        };
        Bytes::from(req.encode_to_vec())
    }

    fn stat_val(row: &StatsRow, col: &str) -> f64 {
        row.values
            .iter()
            .find(|(k, _)| k == col)
            .map(|(_, v)| *v)
            .unwrap()
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn pipe_query_stats_timechart_sort_limit_on_real_zstd_parquet_all_signals() {
        let dir = fresh_temp_dir("pipe-zstd-all-signals");
        // 2025-01-15T10:00:00Z
        let base_ns: u64 = 1_736_935_200_000_000_000;
        let min_ns: u64 = 60_000_000_000;

        let tap_cfg = ColdTapConfig {
            enabled: true,
            destination: format!("file://{}", dir.display()),
            max_rows: 1,
            node_id: "pipe-node".to_owned(),
            ..Default::default()
        };
        let (handle, worker) = spawn_cold_tap(tap_cfg).unwrap();

        let tid = [0xAA; 16];
        let sid = [0x11; 8];

        // Logs across services & minutes
        assert!(handle.try_enqueue_logs(build_otlp_log_wire_with_trace(
            b"pay-api",
            base_ns + 5_000_000_000,
            17,
            b"ERROR",
            b"timeout charging card",
            &tid,
            &sid,
            &[],
        )));
        assert!(handle.try_enqueue_logs(build_otlp_log_wire_with_trace(
            b"pay-api",
            base_ns + min_ns + 10_000_000_000,
            21,
            b"FATAL",
            b"timeout db unavailable",
            &tid,
            &sid,
            &[],
        )));
        assert!(handle.try_enqueue_logs(build_otlp_log_wire_with_trace(
            b"pay-worker",
            base_ns + min_ns + 20_000_000_000,
            13,
            b"WARN",
            b"retry backoff",
            &tid,
            &sid,
            &[],
        )));
        assert!(handle.try_enqueue_logs(build_otlp_log_wire_with_trace(
            b"auth-svc",
            base_ns + 2 * min_ns + 5_000_000_000,
            17,
            b"ERROR",
            b"bad jwt",
            &tid,
            &sid,
            &[],
        )));

        // Traces with known durations in ms: pay-api -> [10, 20, 30, 40, 50]ms; pay-worker -> [100, 200]ms
        for (i, dur_ms) in [10u64, 20, 30, 40, 50].into_iter().enumerate() {
            let st = base_ns + (i as u64 % 2) * min_ns + (i as u64) * 1_000_000_000;
            assert!(handle.try_enqueue(build_otlp_span_wire(
                b"pay-api",
                tid,
                sid,
                b"POST /charge",
                st,
                st + dur_ms * 1_000_000,
                2,
                &[],
            )));
        }
        for (i, dur_ms) in [100u64, 200].into_iter().enumerate() {
            let st = base_ns + min_ns + (i as u64) * 1_000_000_000;
            assert!(handle.try_enqueue(build_otlp_span_wire(
                b"pay-worker",
                tid,
                sid,
                b"JOB settle",
                st,
                st + dur_ms * 1_000_000,
                1,
                &[],
            )));
        }

        // Metrics for edge-gw across 5m buckets
        assert!(handle.try_enqueue_metrics(make_test_metric_wire(
            "edge-gw",
            "req_latency",
            base_ns + 10_000_000_000,
            10.0,
        )));
        assert!(handle.try_enqueue_metrics(make_test_metric_wire(
            "edge-gw",
            "req_latency",
            base_ns + 20_000_000_000,
            30.0,
        )));
        assert!(handle.try_enqueue_metrics(make_test_metric_wire(
            "edge-gw",
            "cpu_pct",
            base_ns + 5 * min_ns + 10_000_000_000,
            80.0,
        )));
        assert!(handle.try_enqueue_metrics(make_test_metric_wire(
            "edge-gw",
            "cpu_pct",
            base_ns + 5 * min_ns + 20_000_000_000,
            100.0,
        )));

        drop(handle);
        worker.await.unwrap();

        // 1. Full pipe stats query across all signals: service=pay* severity>=ERROR | stats ... by service | sort -count | limit 5
        let rep_pipe = execute_search(&SearchRequest {
            source: format!("file://{}", dir.display()),
            signal: "all".to_owned(),
            query: "service=pay* severity>=ERROR | stats count(), avg(duration_ms), p50(duration_ms), p95(duration_ms), p99(duration_ms), min(duration_ms), max(duration_ms) by service | sort -count | limit 5".to_owned(),
            ..Default::default()
        })
        .await
        .unwrap();
        // pay-api: 2 ERROR/FATAL logs + 5 traces = 7 rows; pay-worker: 0 ERROR+ logs + 2 traces = 2 rows
        assert_eq!(rep_pipe.rows_matched, 9);
        assert_eq!(rep_pipe.stats_rows.len(), 2);
        let row0 = &rep_pipe.stats_rows[0];
        assert_eq!(
            row0.group_keys,
            vec![("service".to_owned(), "pay-api".to_owned())]
        );
        assert_eq!(row0.count, 7);
        assert!((stat_val(row0, "avg_duration_ms") - 30.0).abs() < 1e-6);
        assert!((stat_val(row0, "p50_duration_ms") - 30.0).abs() < 1e-6);
        assert!((stat_val(row0, "p95_duration_ms") - 48.0).abs() < 1e-6);
        assert!((stat_val(row0, "p99_duration_ms") - 49.6).abs() < 1e-6);
        assert!((stat_val(row0, "min_duration_ms") - 10.0).abs() < 1e-6);
        assert!((stat_val(row0, "max_duration_ms") - 50.0).abs() < 1e-6);

        let row1 = &rep_pipe.stats_rows[1];
        assert_eq!(
            row1.group_keys,
            vec![("service".to_owned(), "pay-worker".to_owned())]
        );
        assert_eq!(row1.count, 2);
        assert!((stat_val(row1, "avg_duration_ms") - 150.0).abs() < 1e-6);
        assert!((stat_val(row1, "min_duration_ms") - 100.0).abs() < 1e-6);
        assert!((stat_val(row1, "max_duration_ms") - 200.0).abs() < 1e-6);

        // 2. Metrics pipe stats query with sum/avg/min/max + sort -avg_metric_value + limit 10
        let rep_metrics = execute_search(&SearchRequest {
            source: format!("file://{}", dir.display()),
            query: "signal=metrics service=edge* | stats count(), sum(metric_value), avg(metric_value), min(metric_value), max(metric_value) by metric | sort -avg_metric_value | limit 10".to_owned(),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(rep_metrics.rows_matched, 4);
        assert_eq!(rep_metrics.stats_rows.len(), 2);
        assert_eq!(
            rep_metrics.stats_rows[0].group_keys,
            vec![("metric".to_owned(), "cpu_pct".to_owned())]
        );
        assert!((stat_val(&rep_metrics.stats_rows[0], "sum_metric_value") - 180.0).abs() < 1e-6);
        assert!((stat_val(&rep_metrics.stats_rows[0], "avg_metric_value") - 90.0).abs() < 1e-6);
        assert!((stat_val(&rep_metrics.stats_rows[0], "min_metric_value") - 80.0).abs() < 1e-6);
        assert!((stat_val(&rep_metrics.stats_rows[0], "max_metric_value") - 100.0).abs() < 1e-6);
        assert_eq!(
            rep_metrics.stats_rows[1].group_keys,
            vec![("metric".to_owned(), "req_latency".to_owned())]
        );
        assert!((stat_val(&rep_metrics.stats_rows[1], "avg_metric_value") - 20.0).abs() < 1e-6);

        // 3. Timechart 1m count() by service (exact aligned boundaries)
        let rep_tc1 = execute_search(&SearchRequest {
            source: format!("file://{}", dir.display()),
            signal: "logs".to_owned(),
            query: "| timechart span=1m count() by service".to_owned(),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(rep_tc1.timeline.len(), 4);
        assert_eq!(rep_tc1.timeline[0].bucket_start_ns, base_ns);
        assert_eq!(rep_tc1.timeline[0].series, "pay-api");
        assert_eq!(rep_tc1.timeline[0].count, 1);
        assert!((rep_tc1.timeline[0].value - 1.0).abs() < 1e-6);
        assert_eq!(rep_tc1.timeline[1].bucket_start_ns, base_ns + min_ns);
        assert_eq!(rep_tc1.timeline[1].series, "pay-api");
        assert_eq!(rep_tc1.timeline[2].bucket_start_ns, base_ns + min_ns);
        assert_eq!(rep_tc1.timeline[2].series, "pay-worker");
        assert_eq!(rep_tc1.timeline[3].bucket_start_ns, base_ns + 2 * min_ns);
        assert_eq!(rep_tc1.timeline[3].series, "auth-svc");

        // Verify JSON & render_text() include stats_rows & timeline cleanly
        let text_tc = rep_tc1.render_text();
        assert!(text_tc.contains("Timechart (4 buckets):"));
        assert!(text_tc.contains("pay-api"));
        let text_stats = rep_pipe.render_text();
        assert!(text_stats.contains("Stats (2 rows):"));
        assert!(text_stats.contains("avg_duration_ms=30.000"));

        // 4. Timechart 5m avg(metric_value) without `by` -> series="all"
        let rep_tc2 = execute_search(&SearchRequest {
            source: format!("file://{}", dir.display()),
            query: "signal=metrics | timechart span=5m avg(metric_value)".to_owned(),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(rep_tc2.timeline.len(), 2);
        assert_eq!(rep_tc2.timeline[0].bucket_start_ns, base_ns);
        assert_eq!(rep_tc2.timeline[0].series, "all");
        assert_eq!(rep_tc2.timeline[0].count, 2);
        assert!((rep_tc2.timeline[0].value - 20.0).abs() < 1e-6);
        assert_eq!(rep_tc2.timeline[1].bucket_start_ns, base_ns + 5 * min_ns);
        assert_eq!(rep_tc2.timeline[1].series, "all");
        assert!((rep_tc2.timeline[1].value - 90.0).abs() < 1e-6);

        // 5. Filter stage 0 predicates (body~, bare quoted, trace_id, severity>=, custom aliases, non-stats sort + limit)
        let rep_log_filter = execute_search(&SearchRequest {
            source: format!("file://{}", dir.display()),
            query: r#"service="pay-api" trace_id=aaaa severity>=ERROR body~"timeout.*(card|db)" "timeout" | stats count(*) as total, sum(body_bytes), avg(severity_number), max(timestamp_ns) by severity, signal | sort total desc | limit 2"#.to_owned(),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(rep_log_filter.rows_matched, 2);
        assert_eq!(rep_log_filter.stats_rows.len(), 2);

        // Non-stats hit sorting (`| sort -duration_ms | limit 2`)
        let rep_hit_sort = execute_search(&SearchRequest {
            source: format!("file://{}", dir.display()),
            query: "signal=traces | sort -duration_ms | limit 2".to_owned(),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(rep_hit_sort.rows_matched, 7);
        assert_eq!(rep_hit_sort.total_hits_returned, 2);
        assert!(rep_hit_sort.truncated);
        assert_eq!(rep_hit_sort.hits[0].duration_ns, 200_000_000);
        assert_eq!(rep_hit_sort.hits[1].duration_ns, 100_000_000);

        // Global stats without `by` + `render_text` for global "all" group
        let rep_global = execute_search(&SearchRequest {
            source: format!("file://{}", dir.display()),
            query: "signal=traces | stats count(), sum(duration_ns) | timechart span=1m p95(duration_ms)".to_owned(),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(rep_global.stats_rows.len(), 1);
        assert!(rep_global.stats_rows[0].group_keys.is_empty());
        assert_eq!(rep_global.stats_rows[0].count, 7);
        assert!(rep_global.render_text().contains("all"));
        assert!(!rep_global.timeline.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Files that hold only logs have rows of a service, but no numbers to measure.
    #[test]
    fn shards_without_a_number_do_not_change_the_merged_numbers() {
        let row = |service, value| MatchedRowRef {
            signal: "metrics",
            timestamp_ns: 60_000_000_000,
            service_name: service,
            severity_number: 0,
            severity_text: "",
            span_name: "",
            duration_ns: 0,
            status_code: 0,
            body_bytes: 0,
            metric_name: "",
            metric_value: value,
        };
        let shards = [
            vec![row("up", Some(5.0)), row("down", Some(-5.0))],
            vec![row("up", None), row("down", None), row("none", None)],
            vec![
                row("up", None),
                row("up", Some(7.0)),
                row("up", Some(9.0)),
                row("down", Some(-9.0)),
            ],
        ];
        for func in ["avg", "min", "max", "sum"] {
            let query = format!(
                "| stats {func}(metric_value), count() by service \
                 | timechart span=1m {func}(metric_value) by service"
            );
            let pipe = parse_pipe_query(&query).unwrap();
            let report = |shards: &[Vec<MatchedRowRef<'_>>]| {
                let mut stats = StatsAggregator::new(pipe.stats.clone().unwrap());
                let mut timechart = TimechartAggregator::new(pipe.timechart.clone().unwrap());
                for row in shards.iter().flatten() {
                    stats.record(row);
                    timechart.record(row);
                }
                SearchReport {
                    stats_rows: stats.finish(None, None),
                    timeline: timechart.finish(),
                    ..SearchReport::default()
                }
            };
            let from_shards = shards.chunks(1).map(|shard| {
                let json = report(shard).to_json();
                SearchReport::from_json(json.as_bytes()).unwrap()
            });
            let req = SearchRequest {
                query: query.clone(),
                ..SearchRequest::default()
            };
            let merged = merge_search_reports(from_shards.collect(), &req, 3, 0);
            let single = report(&shards);
            assert_eq!(merged.stats_rows, single.stats_rows, "{func}");
            assert_eq!(merged.timeline, single.timeline, "{func}");
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn distributed_primitives_json_roundtrip_sharding_and_merge_match_full_scan() {
        let dir = fresh_temp_dir("shard-merge-e2e");
        let base_ns: u64 = 1_736_935_200_000_000_000;
        let min_ns: u64 = 60_000_000_000;

        let tap_cfg = ColdTapConfig {
            enabled: true,
            destination: format!("file://{}", dir.display()),
            max_rows: 1,
            node_id: "shard-test".to_owned(),
            ..Default::default()
        };
        let (handle, worker) = spawn_cold_tap(tap_cfg).unwrap();
        let tid = [0xBB; 16];
        let sid = [0x22; 8];

        for i in 0..6u64 {
            let svc: &[u8] = if i % 2 == 0 { b"svc-a" } else { b"svc-b" };
            let ts = base_ns + (i % 3) * min_ns + i * 1_000_000_000;
            assert!(handle.try_enqueue(build_otlp_span_wire(
                svc,
                tid,
                sid,
                b"GET /items",
                ts,
                ts + (i + 1) * 10_000_000,
                if i % 2 == 0 { 1 } else { 2 },
                &[],
            )));
            assert!(handle.try_enqueue_logs(build_otlp_log_wire_with_trace(
                svc,
                ts + 500,
                17,
                b"ERROR",
                format!("err seq={i}").as_bytes(),
                &tid,
                &sid,
                &[],
            )));
        }
        drop(handle);
        worker.await.unwrap();

        let full_req = SearchRequest {
            source: format!("file://{}", dir.display()),
            signal: "all".to_owned(),
            group_by: "service".to_owned(),
            query: "| stats count(), sum(duration_ms), avg(duration_ms), min(duration_ms), max(duration_ms) by service | timechart span=1m count() by service | sort -count | limit 5".to_owned(),
            limit: 50,
            offset: 0,
            distributed: true,
            ..Default::default()
        };

        // SearchRequest JSON round-trip with all fields populated
        let rt_req = SearchRequest {
            region: "us-east-1".to_owned(),
            endpoint: "http://127.0.0.1:9000".to_owned(),
            allow_http: true,
            from_ns: Some(base_ns),
            to_ns: Some(base_ns + 10 * min_ns),
            service: "svc-*".to_owned(),
            trace_id_hex: "bbbb".to_owned(),
            min_severity: 17,
            body_regex: "err|GET".to_owned(),
            files: vec!["a.parquet".to_owned(), "b.parquet".to_owned()],
            ..full_req.clone()
        };
        let rt_json = rt_req.to_json();
        let rt_parsed = parse_search_request(&rt_json).unwrap();
        assert_eq!(rt_parsed, rt_req);

        // Full single-node scan
        let single_rep = execute_search(&full_req).await.unwrap();
        assert_eq!(single_rep.rows_matched, 12);
        assert_eq!(single_rep.files_scanned, 12);

        // List matching files & shard round-robin across 2 disjoint shards
        let (matched_files, pruned) = list_matching_files(&full_req).await.unwrap();
        assert_eq!(matched_files.len(), 12);
        assert_eq!(pruned, single_rep.files_pruned);

        let mut shard0 = Vec::new();
        let mut shard1 = Vec::new();
        for (idx, f) in matched_files.into_iter().enumerate() {
            if idx % 2 == 0 {
                shard0.push(f);
            } else {
                shard1.push(f);
            }
        }
        let shard_query = strip_pipe_limit_for_shard(&full_req.query);
        assert!(!shard_query.contains("limit"));
        assert_eq!(effective_hit_limit(&full_req), 50);

        let mut shard_reports = Vec::new();
        for shard_files in [shard0, shard1] {
            let sreq = SearchRequest {
                distributed: false,
                query: shard_query.clone(),
                files: shard_files,
                ..full_req.clone()
            };
            let srep = execute_search(&sreq).await.unwrap();
            // Verify SearchReport JSON round-trip on every shard report!
            let json = srep.to_json();
            let decoded = SearchReport::from_json(json.as_bytes()).unwrap();
            assert_eq!(decoded, srep);
            shard_reports.push(decoded);
        }

        let merged = merge_search_reports(shard_reports, &full_req, 2, pruned);
        assert!(merged.distributed);
        assert_eq!(merged.workers_queried, 2);
        assert_eq!(merged.files_scanned, single_rep.files_scanned);
        assert_eq!(merged.files_pruned, single_rep.files_pruned);
        assert_eq!(merged.rows_scanned, single_rep.rows_scanned);
        assert_eq!(merged.rows_matched, single_rep.rows_matched);
        assert_eq!(merged.total_hits_returned, single_rep.total_hits_returned);
        assert_eq!(merged.buckets, single_rep.buckets);
        assert_eq!(merged.timeline, single_rep.timeline);
        assert_eq!(merged.stats_rows.len(), single_rep.stats_rows.len());
        for (m_row, s_row) in merged.stats_rows.iter().zip(&single_rep.stats_rows) {
            assert_eq!(m_row.group_keys, s_row.group_keys);
            assert_eq!(m_row.count, s_row.count);
            for ((mk, mv), (sk, sv)) in m_row.values.iter().zip(&s_row.values) {
                assert_eq!(mk, sk);
                assert!((mv - sv).abs() < 1e-6, "col {mk}: merged={mv} single={sv}");
            }
        }
        assert!(merged.render_text().contains("[distributed: 2 workers]"));

        // Round-trip the merged distributed SearchReport as JSON
        let merged_rt = SearchReport::from_json(merged.to_json().as_bytes()).unwrap();
        assert_eq!(merged_rt, merged);

        // Single-file `list_matching_files` & `files` allowlist edge cases
        let one_nd = dir.join("solo.ndjson");
        std::fs::write(
            &one_nd,
            format!("{{\"timestamp_ns\":{base_ns},\"service\":\"s\",\"body\":\"hi\"}}\n"),
        )
        .unwrap();
        let (one_list, one_pruned) = list_matching_files(&SearchRequest {
            source: format!("file://{}", one_nd.display()),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(one_list, vec!["solo.ndjson".to_owned()]);
        assert_eq!(one_pruned, 0);

        let skipped_by_allowlist = execute_search(&SearchRequest {
            source: format!("file://{}", one_nd.display()),
            files: vec!["other.ndjson".to_owned()],
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(skipped_by_allowlist.files_scanned, 0);

        let bad_ext = dir.join("ignore.txt");
        std::fs::write(&bad_ext, b"noop").unwrap();
        assert_eq!(
            list_matching_files(&SearchRequest {
                source: format!("file://{}", bad_ext.display()),
                ..Default::default()
            })
            .await
            .unwrap(),
            (Vec::new(), 0)
        );
        assert!(
            list_matching_files(&SearchRequest {
                source: format!("file://{}/missing.parquet", dir.display()),
                ..Default::default()
            })
            .await
            .is_err()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn pipe_parser_negative_errors_reservoir_bounds_sort_and_merge_variants() {
        // Empty query returns default
        assert_eq!(parse_pipe_query("   ").unwrap(), ParsedPipeQuery::default());

        // Quoted pipe, single quotes, escapes, all spans, all dimensions, all fields
        let complex = parse_pipe_query(
            r#"service='api-*' signal=all min_severity=WARN body~"foo|bar\t\n\d+\"\\\\" | stats count(), sum(duration_ns), avg(metric_value), min(severity_number), max(body_bytes), p50(timestamp_ns) by service, severity, hour, span_name, status, metric, signal | timechart span=1d p99(duration_ms) by status | sort +service | limit 25"#,
        )
        .unwrap();
        assert_eq!(complex.filter.service.as_deref(), Some("api-*"));
        assert_eq!(complex.filter.min_severity, Some(13));
        assert_eq!(
            complex.timechart.as_ref().unwrap().span_ns,
            86_400_000_000_000
        );
        assert_eq!(complex.limit, Some(25));
        assert_eq!(
            effective_hit_limit(&SearchRequest {
                query: "service=api | limit 7".to_owned(),
                ..Default::default()
            }),
            7
        );
        assert_eq!(
            strip_pipe_limit_for_shard("service=api | limit 7"),
            "service=api"
        );
        assert_eq!(strip_pipe_limit_for_shard("service=api"), "service=api");
        assert_eq!(
            strip_pipe_limit_for_shard("service=api | stats count()"),
            "service=api | stats count()"
        );

        // Verify all valid timechart spans & default timechart
        for span in ["10s", "30s", "1m", "5m", "15m", "30m", "1h", "6h", "1d"] {
            assert!(parse_pipe_query(&format!("| timechart span={span}")).is_ok());
        }
        assert_eq!(
            parse_pipe_query("| timechart")
                .unwrap()
                .timechart
                .unwrap()
                .span_ns,
            DEFAULT_TIMECHART_SPAN_NS
        );

        // Verify all severity thresholds
        for (lbl, expected) in [
            ("TRACE", 1u8),
            ("DEBUG", 5),
            ("INFO", 9),
            ("WARN", 13),
            ("ERROR", 17),
            ("FATAL", 21),
            ("19", 19),
        ] {
            assert_eq!(parse_severity_threshold(lbl).unwrap(), expected);
        }

        // Negative syntax error cases
        for bad_query in [
            r#"body~"unterminated"#,
            "service=api | ",
            "service=api || stats count()",
            "| unknown_stage foo",
            "| stats count() | stats count()",
            "| timechart | timechart",
            "| sort -count | sort +count",
            "| limit 5 | limit 10",
            "unknown_key=val",
            "service=",
            "trace_id=",
            "signal=profiles",
            "severity>=BOGUS",
            "severity>=",
            r#"body~"[unclosed""#,
            "| stats",
            "| stats by service",
            "| stats count() by",
            "| stats median(duration_ms)",
            "| stats count(duration_ms)",
            "| stats avg(no_such_field)",
            "| stats count() by bad_dim",
            "| stats avg",
            "| stats avg(duration_ms) nope",
            "| stats avg(duration_ms) as bad-name",
            "| timechart span=7m count()",
            "| timechart by",
            "| timechart by service, metric",
            "| timechart badfn()",
            "| sort",
            "| sort -",
            "| sort a b c",
            "| sort count sideways",
            "| sort -bogus_hit_field",
            "| stats count() by service | sort -bogus_col",
            "| limit",
            "| limit 0",
            "| limit nope",
        ] {
            assert!(
                parse_pipe_query(bad_query).is_err(),
                "expected parse error for: {bad_query}"
            );
        }

        // Deterministic bounded reservoir sampling (> MAX_RESERVOIR_SAMPLES)
        let mut n_agg = NumericAggState::new(true);
        for i in 0u32..u32::try_from(MAX_RESERVOIR_SAMPLES + 500).unwrap_or(5000) {
            n_agg.push(f64::from(i));
        }
        n_agg.push(f64::NAN);
        assert_eq!(n_agg.samples.len(), MAX_RESERVOIR_SAMPLES);
        let p50 = n_agg.eval(AggFunc::P50(MetricField::DurationMs), n_agg.sample_count);
        let p95 = n_agg.eval(AggFunc::P95(MetricField::DurationMs), n_agg.sample_count);
        let p99 = n_agg.eval(AggFunc::P99(MetricField::DurationMs), n_agg.sample_count);
        assert!(p50 < p95 && p95 <= p99);

        // Empty NumericAggState returns 0.0 safely for all functions
        let mut empty_agg = NumericAggState::new(true);
        for func in [
            AggFunc::Sum(MetricField::DurationMs),
            AggFunc::Avg(MetricField::DurationMs),
            AggFunc::Min(MetricField::DurationMs),
            AggFunc::Max(MetricField::DurationMs),
            AggFunc::P50(MetricField::DurationMs),
        ] {
            assert!((empty_agg.eval(func, 0)).abs() < 1e-9);
        }
        let mut one_agg = NumericAggState::new(true);
        one_agg.push(42.0);
        assert!((one_agg.eval(AggFunc::P95(MetricField::DurationMs), 1) - 42.0).abs() < 1e-9);

        // Sort hits across every supported sort field + compaction overflow
        let mut hits = vec![
            SearchHit {
                signal: "traces".to_owned(),
                timestamp_ns: 100,
                service_name: "b".to_owned(),
                severity_number: 9,
                span_name: "op_b".to_owned(),
                duration_ns: 50,
                status_code: 1,
                body: "short".to_owned(),
                metric_name: "m_b".to_owned(),
                metric_value: Some(1.0),
                ..Default::default()
            },
            SearchHit {
                signal: "logs".to_owned(),
                timestamp_ns: 200,
                service_name: "a".to_owned(),
                severity_number: 17,
                span_name: "op_a".to_owned(),
                duration_ns: 10,
                status_code: 2,
                body: "much longer body".to_owned(),
                metric_name: "m_a".to_owned(),
                metric_value: Some(9.0),
                ..Default::default()
            },
        ];
        for field in [
            "timestamp",
            "duration_ms",
            "metric_value",
            "service",
            "severity",
            "span_name",
            "status",
            "metric",
            "signal",
            "body_bytes",
            "count",
        ] {
            sort_hits(
                &mut hits,
                &SortStage {
                    field: field.to_owned(),
                    descending: true,
                },
            );
            sort_hits(
                &mut hits,
                &SortStage {
                    field: field.to_owned(),
                    descending: false,
                },
            );
        }

        // Merge timeline across Sum / Min / Max / Avg and merge stats with inferred kinds
        let tb_a = TimechartBucket {
            bucket_start_ns: 60_000_000_000,
            series: "s".to_owned(),
            count: 2,
            value: 10.0,
            ..TimechartBucket::default()
        };
        let tb_b = TimechartBucket {
            bucket_start_ns: 60_000_000_000,
            series: "s".to_owned(),
            count: 3,
            value: 20.0,
            ..TimechartBucket::default()
        };
        assert!(
            (merge_timeline_buckets(
                vec![tb_a.clone(), tb_b.clone()],
                Some(AggFunc::Sum(MetricField::MetricValue))
            )[0]
            .value
                - 30.0)
                .abs()
                < 1e-6
        );
        assert!(
            (merge_timeline_buckets(
                vec![tb_a.clone(), tb_b.clone()],
                Some(AggFunc::Min(MetricField::MetricValue))
            )[0]
            .value
                - 10.0)
                .abs()
                < 1e-6
        );
        assert!(
            (merge_timeline_buckets(
                vec![tb_a.clone(), tb_b.clone()],
                Some(AggFunc::Max(MetricField::MetricValue))
            )[0]
            .value
                - 20.0)
                .abs()
                < 1e-6
        );
        assert!(
            (merge_timeline_buckets(
                vec![tb_a, tb_b],
                Some(AggFunc::Avg(MetricField::MetricValue))
            )[0]
            .value
                - 16.0)
                .abs()
                < 1e-6
        );

        let inferred_merged = merge_stats_rows(
            vec![
                StatsRow {
                    group_keys: vec![("service".to_owned(), "a".to_owned())],
                    values: vec![
                        ("count".to_owned(), 2.0),
                        ("sum_v".to_owned(), 10.0),
                        ("min_v".to_owned(), 3.0),
                        ("max_v".to_owned(), 7.0),
                        ("avg_v".to_owned(), 5.0),
                    ],
                    count: 2,
                    ..StatsRow::default()
                },
                StatsRow {
                    group_keys: vec![("service".to_owned(), "a".to_owned())],
                    values: vec![
                        ("count".to_owned(), 3.0),
                        ("sum_v".to_owned(), 30.0),
                        ("min_v".to_owned(), 2.0),
                        ("max_v".to_owned(), 15.0),
                        ("avg_v".to_owned(), 10.0),
                    ],
                    count: 3,
                    ..StatsRow::default()
                },
            ],
            &ParsedPipeQuery::default(),
        );
        assert_eq!(inferred_merged[0].count, 5);
        assert!((stat_val(&inferred_merged[0], "sum_v") - 40.0).abs() < 1e-6);
        assert!((stat_val(&inferred_merged[0], "min_v") - 2.0).abs() < 1e-6);
        assert!((stat_val(&inferred_merged[0], "max_v") - 15.0).abs() < 1e-6);
        assert!((stat_val(&inferred_merged[0], "avg_v") - 8.0).abs() < 1e-6);
        assert!(inferred_merged[0].value_counts.is_empty());

        // JSON request/report negative error paths
        assert!(parse_search_request(r#"{"files": "not-array"}"#).is_err());
        assert!(parse_search_request(r#"{"files": [123]}"#).is_err());
        assert!(parse_search_request(r#"{"distributed": "yes"}"#).is_err());
        assert_eq!(
            parse_search_request(r#"{"source":"file:///tmp","files":null,"distributed":null}"#)
                .unwrap()
                .files,
            Vec::<String>::new()
        );
        assert!(SearchReport::from_json(b"{bad").is_err());
        assert!(SearchReport::from_json(b"{} trailing").is_err());
        assert!(SearchReport::from_json(b"[1,2]").is_err());
        assert!(SearchReport::from_json(br#"{"files_scanned":"bad"}"#).is_err());
        assert!(SearchReport::from_json(br#"{"hits":"bad"}"#).is_err());
        assert!(SearchReport::from_json(br#"{"buckets":"bad"}"#).is_err());
        assert!(SearchReport::from_json(br#"{"stats_rows":"bad"}"#).is_err());
        assert!(SearchReport::from_json(br#"{"timeline":"bad"}"#).is_err());
        assert!(SearchReport::from_json(br#"{"hits":[{"metric_value":"nan"}]}"#).is_err());
        assert!(
            SearchReport::from_json(
                br#"{"hits":null,"buckets":null,"stats_rows":null,"timeline":null,"files_scanned":null}"#
            )
            .is_ok()
        );

        // PipeDimension::extract across all dimensions + empty fallbacks
        let empty_row = MatchedRowRef {
            signal: "traces",
            timestamp_ns: 1_736_935_200_000_000_000,
            service_name: "",
            severity_number: 0,
            severity_text: "",
            span_name: "",
            duration_ns: 0,
            status_code: 2,
            body_bytes: 0,
            metric_name: "",
            metric_value: None,
        };
        assert_eq!(PipeDimension::Service.extract(&empty_row), "unknown");
        assert_eq!(PipeDimension::Severity.extract(&empty_row), "UNSET");
        assert_eq!(PipeDimension::Hour.extract(&empty_row), "2025-01-15T10:00Z");
        assert_eq!(PipeDimension::SpanName.extract(&empty_row), "(none)");
        assert_eq!(PipeDimension::Status.extract(&empty_row), "ERROR");
        assert_eq!(PipeDimension::Metric.extract(&empty_row), "(none)");
        assert_eq!(PipeDimension::Signal.extract(&empty_row), "traces");

        // sort_stats_rows by group_key dimension and by count when "count" isn't in values
        let mut s_rows = vec![
            StatsRow {
                group_keys: vec![("service".to_owned(), "zeta".to_owned())],
                values: vec![("avg_duration_ms".to_owned(), 10.0)],
                count: 5,
                ..StatsRow::default()
            },
            StatsRow {
                group_keys: vec![("service".to_owned(), "alpha".to_owned())],
                values: vec![("avg_duration_ms".to_owned(), 20.0)],
                count: 2,
                ..StatsRow::default()
            },
        ];
        sort_stats_rows(
            &mut s_rows,
            Some(&SortStage {
                field: "service".to_owned(),
                descending: false,
            }),
        );
        assert_eq!(s_rows[0].group_keys[0].1, "alpha");
        sort_stats_rows(
            &mut s_rows,
            Some(&SortStage {
                field: "count".to_owned(),
                descending: true,
            }),
        );
        assert_eq!(s_rows[0].count, 5);

        // Bounded-memory hit-sort compaction (> 256 matching hits)
        let compact_req = SearchRequest {
            source: "file:///tmp".to_owned(),
            query: "| sort -timestamp | limit 5".to_owned(),
            ..Default::default()
        };
        let compact_filter = CompiledSearchFilter::from_req(&compact_req).unwrap();
        let mut compact_acc = SearchAccumulator::new(&compact_filter);
        for i in 0..300u64 {
            let r = MatchedRowRef {
                signal: "logs",
                timestamp_ns: i,
                service_name: "svc",
                severity_number: 9,
                severity_text: "INFO",
                span_name: "",
                duration_ns: 0,
                status_code: 0,
                body_bytes: 2,
                metric_name: "",
                metric_value: None,
            };
            if compact_acc.record_match(&r, None) {
                compact_acc.push_hit(SearchHit {
                    signal: "logs".to_owned(),
                    timestamp_ns: i,
                    service_name: "svc".to_owned(),
                    ..Default::default()
                });
            }
        }
        let compact_rep = compact_acc.finish(20, Instant::now());
        assert_eq!(compact_rep.rows_matched, 300);
        assert_eq!(compact_rep.total_hits_returned, 5);
        assert!(compact_rep.truncated);
        assert_eq!(compact_rep.hits[0].timestamp_ns, 299);
        assert_eq!(compact_rep.hits[4].timestamp_ns, 295);
    }

    fn normalize_report_for_parity(mut rep: SearchReport) -> SearchReport {
        rep.elapsed_ms = 0;
        rep.bytes_read = 0;
        rep.rows_scanned = 0;
        rep.files_scanned = 0;
        rep.files_pruned = 0;
        // Normalize error messages to the offending source file prefix so minor
        // wording differences between full-read and range-read parsers do not mask parity.
        rep.errors = rep
            .errors
            .into_iter()
            .map(|e| e.split(':').next().unwrap_or("").to_owned())
            .collect();
        rep
    }

    async fn assert_parity_with_sequential_ref(
        req: &SearchRequest,
    ) -> (SearchReport, SearchReport) {
        let fast = execute_search(req).await.unwrap();
        let seq = execute_search_sequential_ref(req).await.unwrap();
        let fast_norm = normalize_report_for_parity(fast.clone());
        let seq_norm = normalize_report_for_parity(seq.clone());
        assert_eq!(
            fast_norm.to_json(),
            seq_norm.to_json(),
            "JSON mismatch vs sequential reference for req={req:?}"
        );
        assert_eq!(fast.file_errors, seq.file_errors);
        assert!(
            fast.rows_scanned <= seq.rows_scanned,
            "fast scanned more rows ({}) than seq ({})",
            fast.rows_scanned,
            seq.rows_scanned
        );
        assert_eq!(
            fast.files_scanned + fast.files_pruned + fast.file_errors,
            seq.files_scanned + seq.files_pruned + seq.file_errors,
            "file accounting mismatch: fast=({},{},{}) seq=({},{},{})",
            fast.files_scanned,
            fast.files_pruned,
            fast.file_errors,
            seq.files_scanned,
            seq.files_pruned,
            seq.file_errors
        );
        (fast, seq)
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn randomized_differential_parity_range_reads_pruning_and_file_errors() {
        use crate::cold::{MetricArrowBatcher, SpanArrowBatcher};
        use parquet::file::properties::EnabledStatistics;

        let dir = fresh_temp_dir("step1-diff-parity");
        let base_ns: u64 = 1_736_935_200_000_000_000;
        let hour_ns: u64 = 3_600_000_000_000;
        let min_ns: u64 = 60_000_000_000;

        let mut rng_state: u64 = 0x1234_5678_9ABC_DEF0;
        let mut next_u64 = || -> u64 {
            rng_state = rng_state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = rng_state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };

        let services = [
            "payments-api",
            "payments-worker",
            "auth-api",
            "checkout-svc",
            "ledger-core",
            "edge-gw",
        ];
        let words = [
            "timeout",
            "declined",
            "retrying",
            "healthy",
            "kestrel_rare_token",
            "circuit_open",
        ];

        // 1. Write 4 multi-row-group log Parquet files (3 row groups each: distinct hours, services, severities)
        for file_idx in 0..4usize {
            let mut batches = Vec::new();
            let file_ts = base_ns + (file_idx as u64 % 2) * hour_ns;
            for rg_idx in 0..3usize {
                let mut batcher = LogArrowBatcher::new(64, 1024 * 1024, Duration::from_secs(10));
                let now = Instant::now();
                let rg_svc = services[(file_idx * 2 + rg_idx) % services.len()];
                let rg_sev: u8 = match rg_idx {
                    0 => 9,
                    1 => 13,
                    _ => 17,
                };
                for row in 0..24usize {
                    let r = next_u64();
                    let ts = file_ts + (rg_idx as u64) * 10 * min_ns + (row as u64) * 1_000_000_000;
                    let use_obs_only = file_idx == 3 && rg_idx == 0 && row % 5 == 0;
                    let mut tid = [0u8; 16];
                    if file_idx == 2 && rg_idx == 2 && row == 7 {
                        tid = [
                            0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                            0x09, 0x0A, 0x0B, 0x0C,
                        ];
                    } else if row % 7 != 0 {
                        tid[..8].copy_from_slice(&r.to_le_bytes());
                        tid[8..].copy_from_slice(&next_u64().to_le_bytes());
                    }
                    let tid_slice: &[u8] = if row % 7 == 0 { &[] } else { &tid };
                    let sid = r.to_le_bytes();
                    let word = if file_idx == 1 && rg_idx == 2 && row == 5 {
                        "kestrel_rare_token"
                    } else {
                        let widx = usize::try_from(r % ((words.len() - 2) as u64)).unwrap();
                        words[widx]
                    };
                    let body = format!(
                        " seq={} op={word} code={} detail={r:016x} ",
                        row + 1,
                        200 + (r % 300)
                    );
                    let pad = format!("{r:0128x}");
                    let wire = build_otlp_log_wire_with_trace(
                        rg_svc.as_bytes(),
                        if use_obs_only { 0 } else { ts },
                        rg_sev,
                        if row % 4 == 0 {
                            b""
                        } else {
                            severity_num_to_text(rg_sev).as_bytes()
                        },
                        body.as_bytes(),
                        tid_slice,
                        &sid,
                        &[(b"pad", pad.as_bytes()), (b"env", b"prod")],
                    );
                    let _ = crate::wire::scan_export_logs_request(&wire, |mut l| {
                        if use_obs_only {
                            l.observed_time_unix_nano = ts;
                        }
                        batcher.push_log(&l, now);
                    });
                }
                batches.push(batcher.finish_batch(file_ts).unwrap().unwrap().batch);
            }
            let mut buf = Vec::new();
            // File 3 deliberately disables Parquet statistics (simulating old/external files without stats).
            let props = WriterProperties::builder()
                .set_compression(PqCompression::UNCOMPRESSED)
                .set_statistics_enabled(if file_idx == 3 {
                    EnabledStatistics::None
                } else {
                    EnabledStatistics::Page
                })
                .set_max_row_group_row_count(Some(24))
                .build();
            let mut writer =
                ArrowWriter::try_new(&mut buf, batches[0].schema(), Some(props)).unwrap();
            for b in &batches {
                writer.write(b).unwrap();
            }
            writer.close().unwrap();
            let key = format_signal_partition_key(
                "",
                "logs",
                "diff",
                file_ts,
                100 + file_idx as u64,
                file_idx as u64,
            );
            let full = dir.join(&key);
            std::fs::create_dir_all(full.parent().unwrap()).unwrap();
            std::fs::write(&full, &buf).unwrap();
        }

        // 2. Write 2 trace Parquet files + 2 metric Parquet files via real batchers
        for file_idx in 0..2usize {
            let file_ts = base_ns + (file_idx as u64) * hour_ns;
            let mut sbatch = SpanArrowBatcher::new(64, 1024 * 1024, Duration::from_secs(10));
            let now = Instant::now();
            for row in 0..20usize {
                let r = next_u64();
                let svc = services[(file_idx * 3 + row) % services.len()];
                let mut tid = [0u8; 16];
                tid[..8].copy_from_slice(&r.to_le_bytes());
                tid[8..].copy_from_slice(&next_u64().to_le_bytes());
                if file_idx == 1 && row == 9 {
                    tid[0] = 0xDE;
                    tid[1] = 0xAD;
                    tid[2] = 0xBE;
                }
                let sid = r.to_le_bytes();
                let st = file_ts + (row as u64) * min_ns;
                let dur = ((r % 500) + 1) * 1_000_000;
                let span_wire = build_otlp_span_wire(
                    svc.as_bytes(),
                    tid,
                    sid,
                    if row % 2 == 0 {
                        b"POST /v1/charge"
                    } else {
                        b"GET /v1/status"
                    },
                    st,
                    st + dur,
                    u8::try_from(row % 3).unwrap(),
                    &[(b"region", b"us-east-1")],
                );
                let _ = crate::wire::scan_export_trace_request(&span_wire, |s| {
                    sbatch.push_span(&s, now).unwrap();
                });
            }
            let fb = sbatch.finish_batch(file_ts).unwrap().unwrap();
            let pq = crate::cold::encode_parquet_zstd(&fb.batch, 1).unwrap();
            let key = format_signal_partition_key(
                "",
                "traces",
                "diff",
                file_ts,
                200 + file_idx as u64,
                file_idx as u64,
            );
            let full = dir.join(&key);
            std::fs::create_dir_all(full.parent().unwrap()).unwrap();
            std::fs::write(&full, &pq).unwrap();

            let mut mbatch = MetricArrowBatcher::new(64, 1024 * 1024, Duration::from_secs(10));
            for row in 0..16usize {
                let r = next_u64();
                let svc = services[(file_idx + row) % services.len()];
                let mname = if row % 2 == 0 {
                    "req_latency"
                } else {
                    "cpu_pct"
                };
                let val = f64::from(u32::try_from(r % 1000).unwrap()) / 10.0;
                let mw = make_test_metric_wire(svc, mname, file_ts + (row as u64) * min_ns, val);
                mbatch.push_otlp_metrics_wire(&mw);
            }
            let (mb, _) = mbatch.finish().unwrap().unwrap();
            let mpq = crate::cold::encode_parquet_zstd(&mb, 1).unwrap();
            let mkey = format_signal_partition_key(
                "",
                "metrics",
                "diff",
                file_ts,
                300 + file_idx as u64,
                file_idx as u64,
            );
            let mfull = dir.join(&mkey);
            std::fs::create_dir_all(mfull.parent().unwrap()).unwrap();
            std::fs::write(&mfull, &mpq).unwrap();
        }

        // 3. Add NDJSON (.ndjson + .ndjson.gz) plus corrupt & truncated files
        let nd_line = format!(
            "{{\"timestamp_ns\":{},\"service\":\"payments-api\",\"severity\":17,\"body\":\"ndjson timeout\",\"trace_id\":\"deadbeef0000\"}}\n",
            base_ns + 5_000
        );
        std::fs::write(dir.join("good.ndjson"), nd_line.as_bytes()).unwrap();
        std::fs::write(dir.join("corrupt_short.parquet"), b"PAR1").unwrap();
        std::fs::write(dir.join("corrupt_bad_magic.parquet"), b"0123456789ABCDEF").unwrap();
        std::fs::write(dir.join("corrupt_bad.ndjson.gz"), b"not-gzip-data").unwrap();
        std::fs::write(dir.join("corrupt_bad.ndjson.zst"), b"not-zstd-data").unwrap();

        let source = format!("file://{}", dir.display());

        // 4. Deterministic + randomized query matrix covering every feature
        let fixed_queries = vec![
            SearchRequest {
                source: source.clone(),
                signal: "logs".to_owned(),
                trace_id_hex: "deadbeef0102030405060708090a0b0c".to_owned(),
                ..Default::default()
            },
            SearchRequest {
                source: source.clone(),
                signal: "logs".to_owned(),
                trace_id_hex: "DEADb".to_owned(),
                ..Default::default()
            },
            SearchRequest {
                source: source.clone(),
                signal: "logs".to_owned(),
                trace_id_hex: "zzzz_nonhex".to_owned(),
                ..Default::default()
            },
            SearchRequest {
                source: source.clone(),
                signal: "logs".to_owned(),
                body_regex: "kestrel_rare_token".to_owned(),
                ..Default::default()
            },
            SearchRequest {
                source: source.clone(),
                signal: "logs".to_owned(),
                body_regex: " seq=([1-9]|1[0-2]) ".to_owned(),
                min_severity: 13,
                service: "pay*".to_owned(),
                ..Default::default()
            },
            SearchRequest {
                source: source.clone(),
                signal: "all".to_owned(),
                group_by: "service".to_owned(),
                limit: 10,
                offset: 5,
                ..Default::default()
            },
            SearchRequest {
                source: source.clone(),
                signal: "all".to_owned(),
                query: "service=*api* | stats count(), avg(duration_ms), p50(duration_ms), p95(duration_ms), p99(duration_ms), sum(body_bytes), min(severity_number), max(timestamp_ns) by service, signal | sort -count | limit 8".to_owned(),
                ..Default::default()
            },
            SearchRequest {
                source: source.clone(),
                signal: "all".to_owned(),
                query: "| timechart span=5m avg(metric_value) by service".to_owned(),
                ..Default::default()
            },
            SearchRequest {
                source: source.clone(),
                signal: "traces".to_owned(),
                query: "| sort -duration_ms | limit 7".to_owned(),
                offset: 2,
                ..Default::default()
            },
            SearchRequest {
                source: source.clone(),
                signal: "logs".to_owned(),
                query: "| sort +body_bytes | limit 5".to_owned(),
                offset: 3,
                ..Default::default()
            },
            SearchRequest {
                source: source.clone(),
                signal: "metrics".to_owned(),
                body_regex: "req_latency=".to_owned(),
                group_by: "metric".to_owned(),
                ..Default::default()
            },
            SearchRequest {
                source: source.clone(),
                signal: "metrics".to_owned(),
                trace_id_hex: "dead".to_owned(),
                ..Default::default()
            },
            SearchRequest {
                source: source.clone(),
                signal: "all".to_owned(),
                from_ns: Some(base_ns + 10 * min_ns),
                to_ns: Some(base_ns + 25 * min_ns),
                group_by: "hour".to_owned(),
                ..Default::default()
            },
        ];

        for req in &fixed_queries {
            let (fast, seq) = assert_parity_with_sequential_ref(req).await;
            // Verify corrupt/truncated files were counted and surfaced in errors.
            assert_eq!(fast.file_errors, 4, "expected 4 corrupt file errors");
            assert_eq!(fast.errors.len(), 4);
            assert!(fast.bytes_read <= seq.bytes_read);
        }

        // Verify substantial byte reduction on selective & group_by queries!
        let (fast_tid, seq_tid) = assert_parity_with_sequential_ref(&fixed_queries[0]).await;
        assert!(
            fast_tid.bytes_read < seq_tid.bytes_read / 2,
            "expected range+projection bytes_read ({}) < half of sequential ({})",
            fast_tid.bytes_read,
            seq_tid.bytes_read
        );
        let (fast_gb, seq_gb) = assert_parity_with_sequential_ref(&fixed_queries[5]).await;
        assert!(
            fast_gb.bytes_read < seq_gb.bytes_read,
            "expected group_by projection bytes_read ({}) < sequential ({})",
            fast_gb.bytes_read,
            seq_gb.bytes_read
        );

        // 5. 40 randomized queries across all signals, filters, group_by, pagination
        let sig_choices = ["logs", "traces", "metrics", "all"];
        let svc_choices = [
            "",
            "*",
            "payments-api",
            "pay*",
            "*-api",
            "auth-???",
            "nonexistent",
        ];
        let tid_choices = ["", "dead", "deadb", "deadbeef", "00"];
        let sev_choices = [0u8, 9, 13, 17, 21];
        let re_choices = [
            "",
            "timeout",
            "declined|retrying",
            "code=[23][0-9]{2}",
            "POST",
        ];
        let gb_choices = [
            "",
            "service",
            "severity",
            "hour",
            "span_name",
            "status",
            "metric",
        ];
        let word_choices = ["", "", "", "TIMEOUT", "code", "post", "time"];
        for _ in 0..80 {
            let r1 = usize::try_from(next_u64() & 0xFFFF_FFFF).unwrap();
            let r2 = usize::try_from(next_u64() & 0xFFFF_FFFF).unwrap();
            let from_ns = match r1 % 4 {
                0 => None,
                1 => Some(base_ns),
                2 => Some(base_ns + 15 * min_ns),
                _ => Some(base_ns + hour_ns),
            };
            let to_ns = match (r1 >> 3) % 4 {
                0 => None,
                1 => Some(base_ns + 20 * min_ns),
                2 => Some(base_ns + hour_ns + 30 * min_ns),
                _ => Some(base_ns + 2 * hour_ns),
            };
            let (from_ns, to_ns) = match (from_ns, to_ns) {
                (Some(a), Some(b)) if a > b => (Some(b), Some(a)),
                other => other,
            };
            let req = SearchRequest {
                source: source.clone(),
                signal: sig_choices[r1 % sig_choices.len()].to_owned(),
                from_ns,
                to_ns,
                service: svc_choices[(r1 >> 2) % svc_choices.len()].to_owned(),
                trace_id_hex: tid_choices[(r1 >> 5) % tid_choices.len()].to_owned(),
                min_severity: sev_choices[(r1 >> 8) % sev_choices.len()],
                body_regex: re_choices[r2 % re_choices.len()].to_owned(),
                word: word_choices[(r2 >> 13) % word_choices.len()].to_owned(),
                group_by: gb_choices[(r2 >> 3) % gb_choices.len()].to_owned(),
                limit: 1 + (r2 % 15),
                offset: (r2 >> 6) % 8,
                top_k: 1 + ((r2 >> 9) % 10),
                ..Default::default()
            };
            let _ = assert_parity_with_sequential_ref(&req).await;
        }

        // 6. Missing explicit file download error + SearchReport JSON/table round-trip of errors
        let missing_req = SearchRequest {
            source: source.clone(),
            files: vec!["does_not_exist.parquet".to_owned()],
            ..Default::default()
        };
        let (miss_fast, _) = assert_parity_with_sequential_ref(&missing_req).await;
        assert_eq!(miss_fast.file_errors, 1);
        assert_eq!(miss_fast.errors.len(), 1);
        assert!(miss_fast.errors[0].contains("does_not_exist.parquet"));
        let json_rt = SearchReport::from_json(miss_fast.to_json().as_bytes()).unwrap();
        assert_eq!(json_rt, miss_fast);
        let tbl = miss_fast.to_table();
        assert!(tbl.contains("file_errors=1"));
        assert!(tbl.contains("does_not_exist.parquet"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::too_many_lines)]
    async fn a_word_search_reads_only_the_pages_it_needs() {
        let dir = std::env::temp_dir().join(format!("hallow-word-search-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let rows = CHUNK_ROWS * 3 + 100;
        let base = 1_736_935_200_000_000_000u64;
        let id = |file: usize, row: usize| {
            let n = (file * 1_000_000 + row + 1) as u64;
            n.wrapping_mul(0x9E37_79B9_7F4A_7C15).rotate_left(29)
        };
        let body = |file: usize, row: usize| {
            let word = if row == CHUNK_ROWS {
                "Kestrel_tripped"
            } else {
                "ok"
            };
            format!(
                "req={:016x} user={row} {word} GET /api/v1/items/{} took {}ms",
                id(file, row),
                row * 7,
                row % 900
            )
        };
        let mut largest = 0;
        for file in 0..3 {
            let mut b = LogArrowBatcher::new(rows, 1 << 30, Duration::from_hours(1));
            let services = ["payments-api", "auth-svc", "edge"];
            for row in 0..rows {
                let ts = base + (file * rows + row) as u64 * 1_000_000;
                b.push_log(
                    &crate::wire::LogRecordView {
                        time_unix_nano: ts,
                        observed_time_unix_nano: ts,
                        severity_number: 9,
                        severity_text: b"INFO",
                        service_name: services[row % 3].as_bytes(),
                        body: body(file, row).as_bytes(),
                        trace_id: &u128::from(id(file, row)).to_be_bytes(),
                        span_id: b"",
                        raw_resource: b"",
                        raw_scope: b"",
                        raw_log_record: b"",
                        raw_attributes: b"",
                    },
                    Instant::now(),
                );
            }
            let batch = b.finish_batch(base).unwrap().unwrap().batch;
            let bytes = crate::cold::encode_parquet_zstd(&batch, 3).unwrap();
            largest = largest.max(bytes.len() as u64);
            std::fs::create_dir_all(dir.join("logs")).unwrap();
            std::fs::write(dir.join(format!("logs/{file}.parquet")), &bytes).unwrap();
        }
        let base_req = SearchRequest {
            source: format!("file://{}", dir.display()),
            ..Default::default()
        };
        let search = |change: fn(&mut SearchRequest, String), text: String| {
            let mut req = base_req.clone();
            change(&mut req, text);
            async move { assert_parity_with_sequential_ref(&req).await.0 }
        };
        let by_word = |req: &mut SearchRequest, text| req.word = text;

        // Rows at the edges of the chunks, and somewhere inside.
        for (file, row) in [
            (0, 0),
            (1, CHUNK_ROWS - 1),
            (2, CHUNK_ROWS),
            (1, CHUNK_ROWS * 2 + 808),
            (2, rows - 1),
        ] {
            let report = search(by_word, format!("{:016X}", id(file, row))).await;
            assert_eq!(report.rows_matched, 1, "{file} {row}");
            assert_eq!(report.hits[0].body, body(file, row));
            assert!(
                report.bytes_read < largest / 2,
                "{} of {largest}",
                report.bytes_read
            );
            assert!(report.rows_scanned <= 2 * CHUNK_ROWS as u64);
            let by_trace = |req: &mut SearchRequest, text| req.trace_id_hex = text;
            let report = search(by_trace, format!("{:032x}", id(file, row))).await;
            assert_eq!(report.rows_matched, 1);
            assert_eq!(report.hits[0].body, body(file, row));
            let by_regex = |req: &mut SearchRequest, text| req.body_regex = text;
            let report = search(by_regex, format!(r"\breq={:016x}\b", id(file, row))).await;
            assert_eq!(report.rows_matched, 1);
            assert!(report.bytes_read < largest / 2);
        }
        assert_eq!(
            search(by_word, "kestrel_tripped".to_owned())
                .await
                .rows_matched,
            3
        );
        assert_eq!(
            search(by_word, "ok get".to_owned()).await.rows_matched,
            3 * (rows as u64 - 1)
        );
        for absent in [
            "kestrel",
            "tripped",
            "_tripped",
            "notthere",
            "kestrel_tripped ok",
        ] {
            let report = search(by_word, absent.to_owned()).await;
            assert_eq!(report.rows_matched, 0, "{absent}");
        }
        for query in [
            "word=7777 service=auth* | stats count(), max(body_bytes) by service",
            "word=\"GET /api/v1/items/777\" | sort -timestamp_ns | limit 2",
            "word=kestrel_tripped word=ok",
            "word=user | stats count() by service",
            "word=899ms | timechart span=10s count() by service",
        ] {
            search(|req, text| req.query = text, query.to_owned()).await;
        }
        let grouped = |req: &mut SearchRequest, text| {
            req.word = text;
            req.group_by = "service".to_owned();
            req.from_ns = Some(1_736_935_204_096_000_000);
        };
        assert!(!search(grouped, "42ms".to_owned()).await.buckets.is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[derive(Debug)]
    struct InstrumentedDelayStore {
        inner: Arc<dyn ObjectStore>,
        in_flight: Arc<AtomicUsize>,
        peak_in_flight: Arc<AtomicUsize>,
        reverse_delay: bool,
        /// The folder that cannot be listed.
        broken_dir: &'static str,
    }

    /// Counts a request until it is done or given up.
    struct InFlight(Arc<AtomicUsize>);

    impl Drop for InFlight {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    impl InstrumentedDelayStore {
        fn enter(&self) -> InFlight {
            let cur = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            let mut prev = self.peak_in_flight.load(Ordering::SeqCst);
            while cur > prev {
                match self.peak_in_flight.compare_exchange_weak(
                    prev,
                    cur,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                ) {
                    Ok(_) => break,
                    Err(actual) => prev = actual,
                }
            }
            InFlight(Arc::clone(&self.in_flight))
        }

        fn delay_for_path(&self, path: &ObjPath) -> Duration {
            if !self.reverse_delay {
                return Duration::from_millis(2);
            }
            // Earlier lexicographic paths sleep longer so later files consistently finish first.
            let b = path.as_ref().bytes().fold(0u64, |acc, x| {
                acc.wrapping_mul(31).wrapping_add(u64::from(x))
            });
            let ms = 25u64.saturating_sub(b % 24);
            Duration::from_millis(ms)
        }
    }

    impl std::fmt::Display for InstrumentedDelayStore {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "InstrumentedDelayStore({})", self.inner)
        }
    }

    #[async_trait::async_trait]
    impl ObjectStore for InstrumentedDelayStore {
        async fn put_opts(
            &self,
            location: &ObjPath,
            payload: object_store::PutPayload,
            opts: object_store::PutOptions,
        ) -> object_store::Result<object_store::PutResult> {
            self.inner.put_opts(location, payload, opts).await
        }

        async fn put_multipart_opts(
            &self,
            location: &ObjPath,
            opts: object_store::PutMultipartOptions,
        ) -> object_store::Result<Box<dyn object_store::MultipartUpload>> {
            self.inner.put_multipart_opts(location, opts).await
        }

        async fn get_opts(
            &self,
            location: &ObjPath,
            options: object_store::GetOptions,
        ) -> object_store::Result<object_store::GetResult> {
            let _in_flight = self.enter();
            tokio::time::sleep(self.delay_for_path(location)).await;
            self.inner.get_opts(location, options).await
        }

        async fn get_ranges(
            &self,
            location: &ObjPath,
            ranges: &[Range<u64>],
        ) -> object_store::Result<Vec<Bytes>> {
            let _in_flight = self.enter();
            tokio::time::sleep(self.delay_for_path(location)).await;
            self.inner.get_ranges(location, ranges).await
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
        ) -> futures_util::stream::BoxStream<'static, object_store::Result<object_store::ObjectMeta>>
        {
            if self.broken_dir == "-" {
                return self.inner.list(prefix);
            }
            let denied = object_store::Error::Generic {
                store: "test",
                source: "access denied".into(),
            };
            Box::pin(futures_util::stream::iter([Err(denied)]))
        }

        async fn list_with_delimiter(
            &self,
            prefix: Option<&ObjPath>,
        ) -> object_store::Result<object_store::ListResult> {
            let _in_flight = self.enter();
            tokio::time::sleep(Duration::from_millis(2)).await;
            if prefix.map_or("", |dir| dir.as_ref()) == self.broken_dir {
                return Err(object_store::Error::Generic {
                    store: "test",
                    source: "access denied".into(),
                });
            }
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

    #[test]
    fn a_search_that_nobody_waits_for_ends_at_the_next_pause() {
        let pauses = AtomicUsize::new(0);
        let endless = async {
            loop {
                pauses.fetch_add(1, Ordering::SeqCst);
                tokio::task::yield_now().await;
            }
        };
        let out: Option<()> = block_on_while(endless, || pauses.load(Ordering::SeqCst) < 3);
        assert!(out.is_none());
        assert_eq!(
            block_on(async {
                tokio::task::yield_now().await;
                7
            }),
            7
        );
    }

    #[test]
    fn a_storage_error_is_shown_without_its_page() {
        let s3 = "Server returned non-2xx status code: 403 Forbidden: <?xml version=\"1.0\"?>\
                  <Error><Code>AccessDenied</Code><Message>Access Denied.</Message></Error>";
        let plain = "Server returned non-2xx status code: 403 Forbidden";
        assert_eq!(plain_storage_error(s3), format!("{plain}: Access Denied."));
        let page = format!("{plain}: <html><head><title>403 Forbidden</title></head></html>");
        assert_eq!(
            plain_storage_error(&page),
            format!("{plain}: 403 Forbidden")
        );
        assert_eq!(plain_storage_error(&format!("{plain}: <br>")), plain);
        assert_eq!(plain_storage_error("timed out"), "timed out");
    }

    #[tokio::test]
    async fn a_folder_that_cannot_be_listed_is_reported() {
        let dir = fresh_temp_dir("broken-listing");
        for name in ["a", "b/c", "b/d"] {
            std::fs::create_dir_all(dir.join(name)).unwrap();
            let log = b"{\"timestamp_ns\":5,\"service\":\"s\",\"body\":\"hello\"}\n";
            std::fs::write(dir.join(name).join("x.ndjson"), log).unwrap();
        }
        let inner: Arc<dyn ObjectStore> = Arc::new(LocalFileSystem::new_with_prefix(&dir).unwrap());
        let req = SearchRequest {
            source: format!("file://{}", dir.display()),
            ..Default::default()
        };
        let search = async |broken_dir| {
            let store = Arc::new(InstrumentedDelayStore {
                inner: Arc::clone(&inner),
                in_flight: Arc::default(),
                peak_in_flight: Arc::default(),
                reverse_delay: false,
                broken_dir,
            });
            let cfg = SearchConfig::default();
            execute_search_with_store_and_config(&req, store, "", &cfg, None).await
        };
        let all = search("-").await.unwrap();
        assert_eq!((all.rows_matched, all.file_errors), (3, 0));
        let some = search("b/c").await.unwrap();
        assert_eq!((some.rows_matched, some.file_errors), (2, 1));
        assert!(some.errors[0].starts_with("b/c: folder not listed"));
        let none = search("").await.unwrap_err();
        assert!(none.contains("access denied"), "{none}");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn concurrent_out_of_order_finish_request_cap_and_tight_memory_budget_parity() {
        let dir = fresh_temp_dir("step2-concurrent");
        let base_ns: u64 = 1_736_935_200_000_000_000;
        let min_ns: u64 = 60_000_000_000;

        let tap_cfg = ColdTapConfig {
            enabled: true,
            destination: format!("file://{}", dir.display()),
            max_rows: 10,
            node_id: "conc".to_owned(),
            ..Default::default()
        };
        let (handle, worker) = spawn_cold_tap(tap_cfg).unwrap();
        let svcs: [&[u8]; 4] = [b"svc-a", b"svc-b", b"svc-c", b"svc-d"];
        for f in 0..8usize {
            for r in 0..10usize {
                let idx = (f * 10 + r) as u64;
                let tid = [
                    u8::try_from((idx % 200) + 1).unwrap(),
                    0xAA,
                    0xBB,
                    0xCC,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    0,
                    u8::try_from(r).unwrap(),
                ];
                let sid = idx.to_le_bytes();
                let ts = base_ns + (idx % 5) * min_ns + idx * 1_000_000;
                assert!(handle.try_enqueue_logs(build_otlp_log_wire_with_trace(
                    svcs[(f + r) % svcs.len()],
                    ts,
                    if r % 3 == 0 { 17 } else { 9 },
                    if r % 3 == 0 { b"ERROR" } else { b"INFO" },
                    format!("file={f} row={r} idx={idx}").as_bytes(),
                    &tid,
                    &sid,
                    &[(b"idx", idx.to_string().as_bytes())],
                )));
                assert!(handle.try_enqueue(build_otlp_span_wire(
                    svcs[(f + r) % svcs.len()],
                    tid,
                    sid,
                    if r % 2 == 0 {
                        b"POST /buy"
                    } else {
                        b"GET /buy"
                    },
                    ts,
                    ts + (idx + 1) * 5_000_000,
                    if r % 4 == 0 { 2 } else { 1 },
                    &[(b"seq", idx.to_string().as_bytes())],
                )));
            }
        }
        drop(handle);
        worker.await.unwrap();

        // Mix in NDJSON + corrupt file
        std::fs::write(
            dir.join("00_extra.ndjson"),
            format!("{{\"timestamp_ns\":{base_ns},\"service\":\"svc-a\",\"severity\":17,\"body\":\"ndjson_hit\"}}\n"),
        )
        .unwrap();
        std::fs::write(dir.join("zz_broken.parquet"), b"not-parquet").unwrap();

        let source = format!("file://{}", dir.display());
        let queries = vec![
            SearchRequest {
                source: source.clone(),
                signal: "all".to_owned(),
                limit: 11,
                offset: 7,
                ..Default::default()
            },
            SearchRequest {
                source: source.clone(),
                signal: "all".to_owned(),
                group_by: "service".to_owned(),
                top_k: 3,
                limit: 5,
                offset: 3,
                ..Default::default()
            },
            SearchRequest {
                source: source.clone(),
                signal: "all".to_owned(),
                query: "| stats count(), sum(duration_ms), avg(duration_ms), p50(duration_ms), p95(duration_ms), p99(duration_ms) by service, signal | sort -count | limit 6".to_owned(),
                ..Default::default()
            },
            SearchRequest {
                source: source.clone(),
                signal: "all".to_owned(),
                query: "| timechart span=1m avg(duration_ms) by service".to_owned(),
                ..Default::default()
            },
            SearchRequest {
                source: source.clone(),
                signal: "traces".to_owned(),
                query: "| sort -duration_ms | limit 6".to_owned(),
                offset: 4,
                ..Default::default()
            },
        ];

        let base_store: Arc<dyn ObjectStore> =
            Arc::new(LocalFileSystem::new_with_prefix(&dir).unwrap());

        // 1. Cap at 2 concurrent requests with reverse-order delays -> peak_in_flight <= 2 + exact JSON parity!
        let in_flight = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let delay_store: Arc<dyn ObjectStore> = Arc::new(InstrumentedDelayStore {
            inner: Arc::clone(&base_store),
            in_flight: Arc::clone(&in_flight),
            peak_in_flight: Arc::clone(&peak),
            reverse_delay: true,
            broken_dir: "-",
        });
        let cfg_capped = SearchConfig {
            max_concurrent_requests: 2,
            memory_budget: crate::config::ByteSize::bytes(64 * 1024), // 64 KiB tight budget!
            ..Default::default()
        };
        for req in &queries {
            let conc = execute_search_with_store_and_config(
                req,
                Arc::clone(&delay_store),
                "",
                &cfg_capped,
                None,
            )
            .await
            .unwrap();
            let seq = execute_search_sequential_ref(req).await.unwrap();
            assert_eq!(
                normalize_report_for_parity(conc).to_json(),
                normalize_report_for_parity(seq).to_json(),
                "concurrent out-of-order mismatch for req={req:?}"
            );
        }
        assert!(
            peak.load(Ordering::SeqCst) <= 2,
            "observed {} concurrent requests, cap was 2",
            peak.load(Ordering::SeqCst)
        );

        // 2. Higher concurrency (8) with tight 64 KiB memory budget -> exact JSON parity, no deadlock!
        let peak8 = Arc::new(AtomicUsize::new(0));
        let fast_store: Arc<dyn ObjectStore> = Arc::new(InstrumentedDelayStore {
            inner: base_store,
            in_flight: Arc::new(AtomicUsize::new(0)),
            peak_in_flight: Arc::clone(&peak8),
            reverse_delay: true,
            broken_dir: "-",
        });
        let cfg_tight = SearchConfig {
            max_concurrent_requests: 8,
            memory_budget: crate::config::ByteSize::bytes(64 * 1024),
            ..Default::default()
        };
        for req in &queries {
            let conc = execute_search_with_store_and_config(
                req,
                Arc::clone(&fast_store),
                "",
                &cfg_tight,
                None,
            )
            .await
            .unwrap();
            let seq = execute_search_sequential_ref(req).await.unwrap();
            assert_eq!(
                normalize_report_for_parity(conc).to_json(),
                normalize_report_for_parity(seq).to_json(),
                "high-concurrency tight-memory mismatch for req={req:?}"
            );
        }
        assert!(
            peak8.load(Ordering::SeqCst) <= 8,
            "observed {} concurrent requests, cap was 8",
            peak8.load(Ordering::SeqCst)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn the_file_indexes_skip_files_and_files_without_them_are_still_searched() {
        let dir = fresh_temp_dir("step3-index-skip");
        let base_ns: u64 = 1_736_935_200_000_000_000;

        // 1. Write 12 indexed log files + 4 indexed trace files via real cold_tap writer.
        // Each file holds both "alpha-svc" and "zeta-svc" so min/max stats CANNOT prune "middle-svc"
        // (proving the word index does the pruning!).
        let tap_cfg = ColdTapConfig {
            enabled: true,
            destination: format!("file://{}", dir.display()),
            max_rows: 20,
            node_id: "idx".to_owned(),
            ..Default::default()
        };
        let (handle, worker) = spawn_cold_tap(tap_cfg).unwrap();

        let rare_tid = [
            0x77, 0x88, 0x99, 0xAA, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA,
            0xBB, 0xCC,
        ];
        let rare_tid_hex = "778899aa112233445566778899aabbcc";

        for f in 0..12usize {
            for r in 0..20usize {
                let svc: &[u8] = if f == 7 && r == 10 {
                    b"middle-svc"
                } else if r % 2 == 0 {
                    b"alpha-svc"
                } else {
                    b"zeta-svc"
                };
                // Span 0x01..0xFE so trace_id min/max stats CANNOT prune 0x77...
                let mut tid = [0u8; 16];
                if f == 5 && r == 11 {
                    tid = rare_tid;
                } else {
                    tid[0] = if r == 0 {
                        0x01
                    } else if r == 19 {
                        0xFE
                    } else {
                        u8::try_from((f * 13 + r * 7) % 250 + 2).unwrap()
                    };
                    tid[1] = u8::try_from(f).unwrap();
                    tid[2] = u8::try_from(r).unwrap();
                }
                let sid = ((f * 100 + r) as u64).to_le_bytes();
                let body = if f == 3 && r == 9 {
                    "upstream supercalifragilistic kestrel_unique_word ok".to_owned()
                } else if f == 9 && r == 4 {
                    "fraud_alert code=402 declined card".to_owned()
                } else {
                    format!("standard request file={f} row={r} status=200")
                };
                assert!(handle.try_enqueue_logs(build_otlp_log_wire_with_trace(
                    svc,
                    base_ns + (f * 1000 + r) as u64 * 1_000_000,
                    17,
                    b"ERROR",
                    body.as_bytes(),
                    &tid,
                    &sid,
                    &[(b"file", f.to_string().as_bytes())],
                )));
            }
        }
        drop(handle);
        worker.await.unwrap();

        // 2. Write 2 Parquet files without a word index and without body token metadata.
        let legacy_tid = [
            0x77, 0x88, 0x99, 0xAA, 0xFE, 0xED, 0xFA, 0xCE, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
            0x06, 0x07,
        ];
        let legacy_tid_hex = "778899aafeedface0001020304050607";
        for leg in 0..2usize {
            let mut batcher = LogArrowBatcher::new(32, 1024 * 1024, Duration::from_secs(10));
            let now = Instant::now();
            let tid_bytes: &[u8] = if leg == 0 { &legacy_tid } else { &[0x12; 16] };
            let body: &[u8] = if leg == 1 {
                b"legacy_only_secret_marker"
            } else {
                b"legacy normal line"
            };
            let wire = build_otlp_log_wire_with_trace(
                b"alpha-svc",
                base_ns + 500_000 + leg as u64,
                17,
                b"ERROR",
                body,
                tid_bytes,
                &[1, 2, 3, 4, 5, 6, 7, 8],
                &[],
            );
            let _ = crate::wire::scan_export_logs_request(&wire, |l| batcher.push_log(&l, now));
            let fb = batcher.finish_batch(base_ns).unwrap().unwrap();
            let mut buf = Vec::new();
            let props = WriterProperties::builder()
                .set_compression(PqCompression::UNCOMPRESSED)
                .build();
            let mut writer =
                ArrowWriter::try_new(&mut buf, fb.batch.schema(), Some(props)).unwrap();
            writer.write(&fb.batch).unwrap();
            writer.close().unwrap();
            let key = format_signal_partition_key("", "logs", "legacy", base_ns, 999, leg as u64);
            let full = dir.join(&key);
            std::fs::create_dir_all(full.parent().unwrap()).unwrap();
            std::fs::write(&full, &buf).unwrap();
        }

        let source = format!("file://{}", dir.display());

        // A. An exact rare trace id in an indexed file: the word index skips the 11 other files.
        let (rep_tid, _) = assert_parity_with_sequential_ref(&SearchRequest {
            source: source.clone(),
            signal: "logs".to_owned(),
            trace_id_hex: rare_tid_hex.to_owned(),
            ..Default::default()
        })
        .await;
        assert_eq!(rep_tid.rows_matched, 1);
        assert!(
            rep_tid.files_pruned >= 10,
            "expected the trace id to prune >= 10 files, pruned={}",
            rep_tid.files_pruned
        );

        // B. An exact trace id in a file without an index is still found.
        let (rep_leg_tid, _) = assert_parity_with_sequential_ref(&SearchRequest {
            source: source.clone(),
            signal: "logs".to_owned(),
            trace_id_hex: legacy_tid_hex.to_owned(),
            ..Default::default()
        })
        .await;
        assert_eq!(rep_leg_tid.rows_matched, 1);

        // C. An exact service between alpha-svc and zeta-svc: the word index skips the other files.
        let (rep_svc, _) = assert_parity_with_sequential_ref(&SearchRequest {
            source: source.clone(),
            signal: "logs".to_owned(),
            service: "middle-svc".to_owned(),
            ..Default::default()
        })
        .await;
        assert_eq!(rep_svc.rows_matched, 1);
        assert!(
            rep_svc.files_pruned >= 10,
            "expected the service to prune >= 10 files, pruned={}",
            rep_svc.files_pruned
        );

        // D. Rare literal word & regex with required literal -> body token filter skips 11 indexed files!
        let (rep_word, _) = assert_parity_with_sequential_ref(&SearchRequest {
            source: source.clone(),
            signal: "logs".to_owned(),
            body_regex: "kestrel_unique_word".to_owned(),
            ..Default::default()
        })
        .await;
        assert_eq!(rep_word.rows_matched, 1);
        assert!(
            rep_word.files_pruned >= 10,
            "expected body token filter to prune >= 10 files, pruned={}",
            rep_word.files_pruned
        );

        let (rep_re, _) = assert_parity_with_sequential_ref(&SearchRequest {
            source: source.clone(),
            signal: "logs".to_owned(),
            body_regex: "fraud_alert code=[0-9]{3} declined".to_owned(),
            ..Default::default()
        })
        .await;
        assert_eq!(rep_re.rows_matched, 1);
        assert!(
            rep_re.files_pruned >= 10,
            "expected body token filter to prune >= 10 files for regex, pruned={}",
            rep_re.files_pruned
        );

        // E. Substring inside compound word, case-insensitive regex, alternation, optional suffix, legacy word
        for pat in [
            "fragil",
            "(?i)KESTREL_UNIQUE_WORD",
            "kestrel_unique_word|fraud_alert",
            "kestrel_unique_word?",
            "legacy_only_secret_marker",
        ] {
            let (rep, _) = assert_parity_with_sequential_ref(&SearchRequest {
                source: source.clone(),
                signal: "logs".to_owned(),
                body_regex: pat.to_owned(),
                ..Default::default()
            })
            .await;
            assert!(
                rep.rows_matched >= 1,
                "expected match for pattern '{pat}', got 0"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn local_disk_cache_warm_hits_etag_invalidation_restart_and_concurrency() {
        let dir = fresh_temp_dir("step4-cache-data");
        let cache_dir = fresh_temp_dir("step4-cache-store");
        let base_ns: u64 = 1_736_935_200_000_000_000;

        let tap_cfg = ColdTapConfig {
            enabled: true,
            destination: format!("file://{}", dir.display()),
            max_rows: 10,
            node_id: "cnode".to_owned(),
            ..Default::default()
        };
        let (handle, worker) = spawn_cold_tap(tap_cfg).unwrap();
        for f in 0..4usize {
            for r in 0..10usize {
                let body = if f == 2 && r == 5 {
                    "cached_rare_needle_v1"
                } else {
                    "routine log message"
                };
                assert!(handle.try_enqueue_logs(build_otlp_log_wire_with_trace(
                    b"cache-svc",
                    base_ns + (f * 100 + r) as u64 * 1_000_000,
                    17,
                    b"ERROR",
                    body.as_bytes(),
                    &[u8::try_from(f + 1).unwrap(); 16],
                    &[1, 2, 3, 4, 5, 6, 7, 8],
                    &[(b"ver", b"1")],
                )));
            }
        }
        drop(handle);
        worker.await.unwrap();

        let search_cfg = SearchConfig {
            cache_dir: cache_dir.display().to_string(),
            cache_max_bytes: crate::config::ByteSize::bytes(16 * 1024 * 1024),
            ..Default::default()
        };
        let req = SearchRequest {
            source: format!("file://{}", dir.display()),
            signal: "logs".to_owned(),
            body_regex: "cached_rare_needle_v1".to_owned(),
            ..Default::default()
        };

        // 1. Cold cache run reads from backing store and populates NVMe disk cache.
        let cold = execute_search_with_config(&req, &search_cfg, None)
            .await
            .unwrap();
        let seq = execute_search_sequential_ref(&req).await.unwrap();
        assert_eq!(cold.rows_matched, 1);
        assert!(cold.bytes_read > 0);
        assert_eq!(
            normalize_report_for_parity(cold).to_json(),
            normalize_report_for_parity(seq.clone()).to_json()
        );

        // 2. Warm cache run (fresh DiskRangeCache::open simulating restart!) reads 0 upstream bytes.
        let warm = execute_search_with_config(&req, &search_cfg, None)
            .await
            .unwrap();
        assert_eq!(warm.rows_matched, 1);
        assert_eq!(warm.bytes_read, 0, "warm cache must serve 0 upstream bytes");
        assert_eq!(
            normalize_report_for_parity(warm).to_json(),
            normalize_report_for_parity(seq.clone()).to_json()
        );

        // 3. Concurrent searches sharing the same cache_dir all succeed with identical results.
        let mut tasks = Vec::new();
        for _ in 0..6 {
            let r = req.clone();
            let c = search_cfg.clone();
            tasks.push(tokio::spawn(async move {
                execute_search_with_config(&r, &c, None).await.unwrap()
            }));
        }
        for t in tasks {
            let rep = t.await.unwrap();
            assert_eq!(rep.rows_matched, 1);
            assert_eq!(
                normalize_report_for_parity(rep).to_json(),
                normalize_report_for_parity(seq.clone()).to_json()
            );
        }

        // 4. Overwriting a Parquet file changes its ETag/mtime/size -> cache MUST invalidate cleanly!
        let mut target_pq = None;
        let mut stack = vec![dir.clone()];
        while let Some(cur) = stack.pop() {
            for ent in std::fs::read_dir(cur).unwrap().flatten() {
                let p = ent.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().and_then(|e| e.to_str()) == Some("parquet") {
                    target_pq = Some(p);
                    break;
                }
            }
        }
        let target_pq = target_pq.unwrap();
        let mut batcher = LogArrowBatcher::new(8, 65_536, Duration::from_secs(10));
        let now = Instant::now();
        let wire = build_otlp_log_wire_with_trace(
            b"cache-svc",
            base_ns + 999_000_000,
            17,
            b"ERROR",
            b"cached_rare_needle_v2_updated",
            &[0x99; 16],
            &[9; 8],
            &[],
        );
        let _ = crate::wire::scan_export_logs_request(&wire, |l| batcher.push_log(&l, now));
        let fb = batcher.finish_batch(base_ns).unwrap().unwrap();
        let new_pq = crate::cold::encode_parquet_zstd(&fb.batch, 3).unwrap();
        std::fs::write(&target_pq, &new_pq).unwrap();

        let req_v2 = SearchRequest {
            source: format!("file://{}", dir.display()),
            signal: "logs".to_owned(),
            body_regex: "cached_rare_needle_v2_updated".to_owned(),
            ..Default::default()
        };
        let rep_v2 = execute_search_with_config(&req_v2, &search_cfg, None)
            .await
            .unwrap();
        assert_eq!(rep_v2.rows_matched, 1);
        assert!(
            rep_v2.bytes_read > 0,
            "updated ETag must bypass stale cache"
        );

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&cache_dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn v1_and_v2_word_indexed_files_return_identical_search_results_and_prune_pages() {
        let dir = fresh_temp_dir("v1-v2-word-index-parity");
        let base_ns: u64 = 1_736_935_200_000_000_000;
        let rows = CHUNK_ROWS * 2 + 17;

        let mut batcher = LogArrowBatcher::new(rows, 1 << 28, Duration::from_hours(1));
        for row in 0..rows {
            let body = if row == CHUNK_ROWS + 5 {
                "firewall_alert Kestrel_V1V2_Marker caf\u{00e9} src=10.1.2.3"
            } else {
                "routine firewall traffic status=200"
            };
            batcher.push_log(
                &crate::wire::LogRecordView {
                    time_unix_nano: base_ns + row as u64 * 1_000_000,
                    observed_time_unix_nano: base_ns + row as u64 * 1_000_000,
                    severity_number: 9,
                    severity_text: b"INFO",
                    service_name: b"edge-fw",
                    body: body.as_bytes(),
                    trace_id: b"",
                    span_id: b"",
                    raw_resource: b"",
                    raw_scope: b"",
                    raw_log_record: b"",
                    raw_attributes: b"",
                },
                Instant::now(),
            );
        }
        let batch = batcher.finish_batch(base_ns).unwrap().unwrap().batch;

        // Write a new v2-indexed file via encode_parquet_zstd.
        let v2_bytes = crate::cold::encode_parquet_zstd(&batch, 1).unwrap();
        let v2_dir = dir.join("v2/logs");
        std::fs::create_dir_all(&v2_dir).unwrap();
        std::fs::write(v2_dir.join("new.parquet"), &v2_bytes).unwrap();

        // Write an old v1-indexed file using WordIndexBuilder::default() + WORD_INDEX_META_KEY.
        let mut v1_words = crate::word_index::WordIndexBuilder::default();
        let body_col = batch.column_by_name("body").unwrap().as_string::<i32>();
        for r in 0..rows {
            v1_words.next_row();
            v1_words.add_key(service_key(b"edge-fw"));
            v1_words.add_text(body_col.value(r).as_bytes());
        }
        let (v1_idx, mut v1_layout) = v1_words.finish().unwrap();
        let mut v1_buf = Vec::new();
        let props = WriterProperties::builder()
            .set_compression(PqCompression::ZSTD(
                parquet::basic::ZstdLevel::try_new(1).unwrap(),
            ))
            .set_statistics_enabled(parquet::file::properties::EnabledStatistics::Page)
            .set_data_page_row_count_limit(CHUNK_ROWS)
            .set_max_row_group_row_count(Some(rows))
            .build();
        let mut writer = ArrowWriter::try_new(&mut v1_buf, batch.schema(), Some(props)).unwrap();
        writer.write(&batch).unwrap();
        writer.flush().unwrap();
        v1_layout.offset = writer.bytes_written() as u64;
        writer.write_all(&v1_idx).unwrap();
        writer.append_key_value_metadata(parquet::file::metadata::KeyValue::new(
            WORD_INDEX_META_KEY.to_owned(),
            v1_layout.to_meta(),
        ));
        writer.close().unwrap();
        let v1_dir = dir.join("v1/logs");
        std::fs::create_dir_all(&v1_dir).unwrap();
        std::fs::write(v1_dir.join("old.parquet"), &v1_buf).unwrap();

        for (label, sub) in [("v1", dir.join("v1")), ("v2", dir.join("v2"))] {
            let src = format!("file://{}", sub.display());
            for (word, regex) in [
                ("kestrel_v1v2_marker", ""),
                ("", r"\bKestrel_V1V2_Marker\b"),
            ] {
                let req = SearchRequest {
                    source: src.clone(),
                    signal: "logs".to_owned(),
                    word: word.to_owned(),
                    body_regex: regex.to_owned(),
                    ..Default::default()
                };
                let (rep, _) = assert_parity_with_sequential_ref(&req).await;
                assert_eq!(rep.rows_matched, 1, "{label} word={word} regex={regex}");
                assert!(
                    rep.rows_scanned <= CHUNK_ROWS as u64,
                    "{label} scanned {} rows (expected <= {CHUNK_ROWS})",
                    rep.rows_scanned
                );
            }
            let absent = assert_parity_with_sequential_ref(&SearchRequest {
                source: src,
                signal: "logs".to_owned(),
                word: "never_present_token".to_owned(),
                ..Default::default()
            })
            .await
            .0;
            assert_eq!(absent.rows_matched, 0, "{label}");
            assert_eq!(absent.rows_scanned, 0, "{label}");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
