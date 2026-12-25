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
use crate::config::ColdTapConfig;
use crate::destinations::{push_json_str, severity_num_to_text};
use crate::replay::partition_prefix_overlaps_range;
use crate::sources::mini_json;
use crate::wire::{read_fixed64, read_len_delimited, read_tag, read_varint, skip_field};
use arrow_array::cast::AsArray;
use arrow_array::types::{Int32Type, TimestampNanosecondType};
use arrow_array::{
    Array, BinaryArray, FixedSizeBinaryArray, Float64Array, Int8Array, Int64Array, RecordBatch,
    StringArray, UInt8Array, UInt64Array,
};
use arrow_schema::Schema;
use bytes::Bytes;
use flate2::read::GzDecoder;
use object_store::path::Path as ObjPath;
use object_store::{ObjectStore, ObjectStoreExt};
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use regex_automata::meta::Regex;
use serde::Deserialize;
use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::Read as _;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

const DEFAULT_LIMIT: usize = 100;
const MAX_LIMIT: usize = 10_000;
const DEFAULT_TOP_K: usize = 20;
const MAX_TOP_K: usize = 1_000;
const DEFAULT_MAX_FILES: usize = 10_000;
const HARD_MAX_FILES: usize = 100_000;
const MAX_AGG_BUCKETS: usize = 65_536;
const OVERFLOW_BUCKET_KEY: &str = "__overflow__";
const MAX_DECOMPRESSED_BYTES: usize = 256 * 1024 * 1024;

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
            limit: DEFAULT_LIMIT,
            offset: 0,
            group_by: String::new(),
            top_k: DEFAULT_TOP_K,
            max_files: DEFAULT_MAX_FILES,
        }
    }
}

impl SearchRequest {
    /// Validate query syntax, URI scheme, signal, time range, regex, and `group_by` dimension.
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
        Ok(())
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

/// Deterministic summary, paginated hits, and top-K aggregations returned by [`execute_search`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SearchReport {
    pub files_scanned: u64,
    pub files_pruned: u64,
    pub rows_scanned: u64,
    pub rows_matched: u64,
    pub total_hits_returned: u64,
    pub truncated: bool,
    pub elapsed_ms: u64,
    pub hits: Vec<SearchHit>,
    pub buckets: Vec<SearchBucket>,
}

impl SearchReport {
    /// Serialize the full search report as valid compact JSON (escaping all strings safely).
    pub fn to_json(&self) -> String {
        let cap = 256 + self.hits.len() * 256 + self.buckets.len() * 64;
        let mut out = String::with_capacity(cap);
        let _ = write!(
            out,
            "{{\"files_scanned\":{},\"files_pruned\":{},\"rows_scanned\":{},\"rows_matched\":{},\"total_hits_returned\":{},\"truncated\":{},\"elapsed_ms\":{},\"hits\":[",
            self.files_scanned,
            self.files_pruned,
            self.rows_scanned,
            self.rows_matched,
            self.total_hits_returned,
            self.truncated,
            self.elapsed_ms,
        );
        for (i, hit) in self.hits.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"signal\":");
            push_json_str(&mut out, &hit.signal);
            let _ = write!(
                out,
                ",\"timestamp_ns\":{},\"service_name\":",
                hit.timestamp_ns
            );
            push_json_str(&mut out, &hit.service_name);
            let _ = write!(
                out,
                ",\"severity_number\":{},\"severity_text\":",
                hit.severity_number
            );
            push_json_str(&mut out, &hit.severity_text);
            out.push_str(",\"trace_id\":");
            push_json_str(&mut out, &hit.trace_id);
            out.push_str(",\"span_id\":");
            push_json_str(&mut out, &hit.span_id);
            out.push_str(",\"span_name\":");
            push_json_str(&mut out, &hit.span_name);
            let _ = write!(
                out,
                ",\"duration_ns\":{},\"status_code\":{},\"body\":",
                hit.duration_ns, hit.status_code
            );
            push_json_str(&mut out, &hit.body);
            out.push_str(",\"metric_name\":");
            push_json_str(&mut out, &hit.metric_name);
            out.push_str(",\"metric_value\":");
            match hit.metric_value {
                Some(v) if v.is_finite() => {
                    let _ = write!(out, "{v}");
                }
                _ => out.push_str("null"),
            }
            out.push_str(",\"attributes_json\":");
            push_json_str(&mut out, &hit.attributes_json);
            out.push_str(",\"source_file\":");
            push_json_str(&mut out, &hit.source_file);
            out.push('}');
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
        out.push_str("]}");
        out
    }

    /// Format a clean human-readable CLI report with summary header, optional buckets, and hits table.
    pub fn to_table(&self) -> String {
        let mut out = String::with_capacity(512 + self.hits.len() * 128 + self.buckets.len() * 64);
        let trunc_tag = if self.truncated { " [truncated]" } else { "" };
        let _ = writeln!(
            out,
            "Cold Lake Search: matched={} returned={} scanned_rows={} files={} (pruned={}) elapsed={}ms{trunc_tag}",
            self.rows_matched,
            self.total_hits_returned,
            self.rows_scanned,
            self.files_scanned,
            self.files_pruned,
            self.elapsed_ms,
        );

        if !self.buckets.is_empty() {
            let _ = writeln!(out, "\nAggregations ({} buckets):", self.buckets.len());
            let _ = writeln!(
                out,
                "{:<28} {:>10}  {:<21}  {:<21}",
                "KEY", "COUNT", "MIN_TS_NS", "MAX_TS_NS"
            );
            let _ = writeln!(out, "{}", "-".repeat(86));
            for b in &self.buckets {
                let key = sanitize_table_cell(&b.key, 28);
                let _ = writeln!(
                    out,
                    "{key:<28} {:>10}  {:<21}  {:<21}",
                    b.count, b.min_ts_ns, b.max_ts_ns
                );
            }
        }

        if self.hits.is_empty() {
            let _ = writeln!(out, "\nNo matching hits returned.");
            return out;
        }

        let _ = writeln!(out, "\nHits ({} shown):", self.hits.len());
        let _ = writeln!(
            out,
            "{:<7}  {:<20}  {:<16}  {:<14}  {:<16}  DETAIL",
            "SIGNAL", "TIMESTAMP_UTC", "SERVICE", "SEV/STATUS", "TRACE_ID"
        );
        let _ = writeln!(out, "{}", "-".repeat(97));
        for hit in &self.hits {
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
        out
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
    pub rows_scanned: AtomicU64,
    pub rows_matched: AtomicU64,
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
        self.rows_scanned
            .fetch_add(report.rows_scanned, Ordering::Relaxed);
        self.rows_matched
            .fetch_add(report.rows_matched, Ordering::Relaxed);
    }

    /// Record a failed search query.
    pub fn record_error(&self) {
        self.errors.fetch_add(1, Ordering::Relaxed);
    }

    /// Render Prometheus exposition lines for Cold Lake search metrics.
    pub fn render_prometheus(&self, out: &mut String) {
        let items: [(&str, &AtomicU64); 6] = [
            ("hallow_search_queries_total", &self.queries),
            ("hallow_search_files_scanned_total", &self.files_scanned),
            ("hallow_search_files_pruned_total", &self.files_pruned),
            ("hallow_search_rows_scanned_total", &self.rows_scanned),
            ("hallow_search_rows_matched_total", &self.rows_matched),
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
            "group_by" => parse_json_string_into(k, v, &mut req.group_by, &mut err),
            "allow_http" => match v {
                b"true" => req.allow_http = true,
                b"false" | b"null" => req.allow_http = false,
                _ => err = Some("field 'allow_http' must be a JSON boolean".to_owned()),
            },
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
    execute_search_with_metrics(req, None).await
}

/// Execute a Cold Lake search-in-place query and update optional [`SearchMetrics`] counters.
///
/// # Errors
/// Returns a diagnostic error string on invalid request parameters or unreachable/invalid storage.
pub async fn execute_search_with_metrics(
    req: &SearchRequest,
    metrics: Option<&SearchMetrics>,
) -> Result<SearchReport, String> {
    match execute_search_inner(req).await {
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

struct CompiledSearchFilter {
    signal: SearchSignal,
    from_ns: Option<u64>,
    to_ns: Option<u64>,
    service: String,
    trace_id_hex: String,
    min_severity: u8,
    regex: Option<Regex>,
    group_by: GroupBy,
    limit: usize,
    offset: usize,
    top_k: usize,
    max_files: usize,
}

impl CompiledSearchFilter {
    fn from_req(req: &SearchRequest) -> Result<Self, String> {
        req.validate()?;
        let signal = SearchSignal::parse(&req.signal)?;
        let group_by = GroupBy::parse(&req.group_by)?;
        let regex = if req.body_regex.is_empty() {
            None
        } else {
            Some(
                Regex::new(&req.body_regex)
                    .map_err(|e| format!("invalid search body_regex: {e}"))?,
            )
        };
        Ok(Self {
            signal,
            from_ns: req.from_ns,
            to_ns: req.to_ns,
            service: req.service.trim().to_owned(),
            trace_id_hex: req.trace_id_hex.trim().to_ascii_lowercase(),
            min_severity: req.min_severity,
            regex,
            group_by,
            limit: req.limit.clamp(1, MAX_LIMIT),
            offset: req.offset,
            top_k: req.top_k.clamp(1, MAX_TOP_K),
            max_files: req.max_files.clamp(1, HARD_MAX_FILES),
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
        self.regex
            .as_ref()
            .is_none_or(|re| re.is_match(text.as_bytes()))
    }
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
    offset_u64: u64,
    end_u64: u64,
    agg: BucketAggregator,
}

impl SearchAccumulator {
    fn new(limit: usize, offset: usize) -> Self {
        let offset_u64 = u64::try_from(offset).unwrap_or(u64::MAX);
        let limit_u64 = u64::try_from(limit).unwrap_or(u64::MAX);
        Self {
            report: SearchReport {
                hits: Vec::with_capacity(limit.min(256)),
                ..Default::default()
            },
            offset_u64,
            end_u64: offset_u64.saturating_add(limit_u64),
            agg: BucketAggregator::default(),
        }
    }

    fn on_match<F>(&mut self, group_key: Option<String>, ts_ns: u64, build_hit: F)
    where
        F: FnOnce() -> SearchHit,
    {
        let idx = self.report.rows_matched;
        self.report.rows_matched += 1;
        if let Some(k) = group_key {
            self.agg.record(&k, ts_ns);
        }
        if idx >= self.offset_u64 && idx < self.end_u64 {
            self.report.hits.push(build_hit());
        } else if idx >= self.end_u64 {
            self.report.truncated = true;
        }
    }

    fn finish(mut self, top_k: usize, started: Instant) -> SearchReport {
        self.report.total_hits_returned = u64::try_from(self.report.hits.len()).unwrap_or(u64::MAX);
        self.report.buckets = self.agg.into_top_k(top_k);
        self.report.elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.report
    }
}

async fn execute_search_inner(req: &SearchRequest) -> Result<SearchReport, String> {
    let filter = CompiledSearchFilter::from_req(req)?;
    let started = Instant::now();
    let mut acc = SearchAccumulator::new(filter.limit, filter.offset);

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
                return Ok(acc.finish(filter.top_k, started));
            }
            if !partition_prefix_overlaps_range(raw_path, filter.from_ns, filter.to_ns) {
                acc.report.files_pruned += 1;
                return Ok(acc.finish(filter.top_k, started));
            }
            let raw = std::fs::read(fs_path)
                .map_err(|e| format!("failed reading search file '{raw_path}': {e}"))?;
            acc.report.files_scanned += 1;
            scan_raw_object(Bytes::from(raw), &source_name, &filter, &mut acc);
            return Ok(acc.finish(filter.top_k, started));
        }
    }

    let allow_http = req.allow_http || req.endpoint.trim().starts_with("http://");
    let store_cfg = ColdTapConfig {
        enabled: true,
        destination: dest.to_owned(),
        region: req.region.trim().to_owned(),
        endpoint: req.endpoint.trim().to_owned(),
        allow_http,
        ..Default::default()
    };
    let (store, prefix) =
        build_object_store(&store_cfg).map_err(|e| format!("search source store error: {e}"))?;

    let mut objects =
        list_candidate_objects(&store, &prefix, &filter, &mut acc.report.files_pruned).await;
    if objects.len() > filter.max_files {
        objects.truncate(filter.max_files);
        acc.report.truncated = true;
    }

    for path in objects {
        let Ok(get_res) = store.get(&path).await else {
            continue;
        };
        let Ok(raw) = get_res.bytes().await else {
            continue;
        };
        acc.report.files_scanned += 1;
        scan_raw_object(raw, path.as_ref(), &filter, &mut acc);
    }

    Ok(acc.finish(filter.top_k, started))
}

fn scan_raw_object(
    raw: Bytes,
    source_file: &str,
    filter: &CompiledSearchFilter,
    acc: &mut SearchAccumulator,
) {
    let lower = source_file.to_ascii_lowercase();
    if lower.ends_with(".parquet") {
        scan_parquet_file(raw, source_file, filter, acc);
    } else {
        scan_ndjson_file(&lower, &raw, source_file, filter, acc);
    }
}

async fn list_candidate_objects(
    store: &Arc<dyn ObjectStore>,
    prefix: &str,
    filter: &CompiledSearchFilter,
    files_pruned: &mut u64,
) -> Vec<ObjPath> {
    let mut stack: Vec<Option<ObjPath>> = vec![if prefix.is_empty() {
        None
    } else {
        Some(ObjPath::from(prefix))
    }];
    let mut out = Vec::new();

    while let Some(dir) = stack.pop() {
        let Ok(listed) = store.list_with_delimiter(dir.as_ref()).await else {
            continue;
        };
        for sub in listed.common_prefixes {
            let sub_str = sub.as_ref();
            if signal_dir_pruned(filter.signal, sub_str) {
                *files_pruned += 1;
                continue;
            }
            if !partition_prefix_overlaps_range(sub_str, filter.from_ns, filter.to_ns) {
                *files_pruned += 1;
                continue;
            }
            stack.push(Some(sub));
        }
        for meta in listed.objects {
            let p = meta.location.as_ref();
            if !is_searchable_extension(p) {
                continue;
            }
            if signal_dir_pruned(filter.signal, p) {
                *files_pruned += 1;
                continue;
            }
            if !partition_prefix_overlaps_range(p, filter.from_ns, filter.to_ns) {
                *files_pruned += 1;
                continue;
            }
            out.push(meta.location);
        }
    }
    out.sort();
    out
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

fn detect_parquet_schema_kind(schema: &Schema) -> ParquetSchemaKind {
    if schema.index_of("raw_otlp_metric").is_ok() || schema.index_of("metric_name").is_ok() {
        ParquetSchemaKind::Metrics
    } else if schema.index_of("raw_otlp_span").is_ok()
        || schema.index_of("start_time_unix_nano").is_ok()
        || schema.index_of("span_name").is_ok()
    {
        ParquetSchemaKind::Traces
    } else {
        ParquetSchemaKind::Logs
    }
}

fn scan_parquet_file(
    raw: Bytes,
    source_file: &str,
    filter: &CompiledSearchFilter,
    acc: &mut SearchAccumulator,
) {
    let Ok(builder) = ParquetRecordBatchReaderBuilder::try_new(raw) else {
        return;
    };
    let schema_kind = detect_parquet_schema_kind(builder.schema());
    let matches_signal = match schema_kind {
        ParquetSchemaKind::Logs => filter.signal.matches_logs(),
        ParquetSchemaKind::Traces => filter.signal.matches_traces(),
        ParquetSchemaKind::Metrics => filter.signal.matches_metrics(),
    };
    if !matches_signal {
        return;
    }
    let Ok(reader) = builder.with_batch_size(4096).build() else {
        return;
    };

    for batch_res in reader {
        let Ok(batch) = batch_res else {
            continue;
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

        acc.on_match(group_key, ts_ns, || {
            let sid_hex = hex_id_col_at(batch, "span_id", row);
            let attrs = raw_col.filter(|c| !c.is_null(row)).map_or_else(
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
        });
    }
}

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
        let group_key = filter
            .group_by
            .key_for_trace(ts_ns, &svc, &span_name, status_code);

        acc.on_match(group_key, ts_ns, || {
            let sid_hex = hex_id_col_at(batch, "span_id", row);
            let duration_ns = duration_col_at(batch, "duration_ns", row);
            let attrs = raw_span_col.filter(|c| !c.is_null(row)).map_or_else(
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
        });
    }
}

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

        acc.on_match(group_key, ts_ns, || {
            let metric_type = str_col_at(batch, "metric_type", row).unwrap_or_default();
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
        });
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

fn decompress_bounded<'a>(lower_path: &str, raw: &'a [u8]) -> Option<Cow<'a, [u8]>> {
    let ext = Path::new(lower_path).extension().and_then(|e| e.to_str());
    let limit = (MAX_DECOMPRESSED_BYTES as u64).saturating_add(1);
    if ext.is_some_and(|e| e.eq_ignore_ascii_case("gz")) {
        let mut dec = GzDecoder::new(raw);
        let mut buf = Vec::with_capacity((raw.len().saturating_mul(3)).min(MAX_DECOMPRESSED_BYTES));
        dec.by_ref().take(limit).read_to_end(&mut buf).ok()?;
        if buf.len() > MAX_DECOMPRESSED_BYTES {
            return None;
        }
        Some(Cow::Owned(buf))
    } else if ext.is_some_and(|e| e.eq_ignore_ascii_case("zst")) {
        let mut dec = zstd::stream::read::Decoder::new(raw).ok()?;
        let mut buf = Vec::with_capacity((raw.len().saturating_mul(3)).min(MAX_DECOMPRESSED_BYTES));
        dec.by_ref().take(limit).read_to_end(&mut buf).ok()?;
        if buf.len() > MAX_DECOMPRESSED_BYTES {
            return None;
        }
        Some(Cow::Owned(buf))
    } else {
        Some(Cow::Borrowed(raw))
    }
}

fn scan_ndjson_file(
    lower_path: &str,
    raw: &[u8],
    source_file: &str,
    filter: &CompiledSearchFilter,
    acc: &mut SearchAccumulator,
) {
    let Some(data) = decompress_bounded(lower_path, raw) else {
        return;
    };
    let path_is_traces = path_has_segment(source_file, "traces");

    for line in data.split(|&b| b == b'\n') {
        let trimmed = line.trim_ascii();
        if trimmed.is_empty() {
            continue;
        }
        acc.report.rows_scanned += 1;
        scan_ndjson_row(trimmed, path_is_traces, source_file, filter, acc);
    }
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
        if !filter.matches_text(&row.span_name) {
            return;
        }
        let group_key =
            filter
                .group_by
                .key_for_trace(row.ts_ns, &row.service, &row.span_name, row.status_code);
        acc.on_match(group_key, row.ts_ns, || SearchHit {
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

    acc.on_match(group_key, row.ts_ns, || SearchHit {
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
        use arrow_schema::{DataType, Field};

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
}
