//! Compiled zero-allocation pipeline bytecode VM, metrics-from-logs aggregator,
//! and OCSF / ECS / Splunk CIM enterprise schema normalization presets (`#![forbid(unsafe_code)]`).
//!
//! Declarative TOML routes and transform stages are compiled once at startup or live reload
//! into flat, immutable bytecode (`PipelineEngine`). Each shard keeps a reusable
//! [`PipelineVmState`] holding pre-allocated scratch buffers, `regex-automata` caches,
//! suppression windows, and bounded-cardinality metrics-from-logs accumulators so steady-state
//! execution performs **zero heap allocations**.

use crate::avro::{AvroSchema, parse_confluent_wire_header};
use crate::config::{HallowConfig, LogLevel};
use crate::destinations::fields::{LogFields, RECORD_ATTRIBUTES, for_each_attribute, value_text};
use crate::destinations::severity_num_to_text;
use crate::destinations::shape::time_in;
use crate::expr::{
    CompiledExpr, end_of_quoted_name, number_in, resolve_json_raw, unwind_json_array,
};
use crate::log_types::{LogShapeCache, LogTypeRegistry};
use crate::logs::mix64;
use crate::lookup::LookupRegistry;
use crate::obslog::RateLimitedLog;
use crate::patterns::LogOf;
use crate::pii::{PiiCache, PiiFirewall};
use crate::red::DURATION_BOUNDS_MS;
use crate::sources::cloud_streams::decode_base64;
use crate::sources::records::{SEVERITIES, TEXTS};
use crate::sources::{full_source_of, severity_named, severity_of_level, source_of, split_source};
use crate::stateful::{
    AfterStep, CorrelateSpec, DEFAULT_MAX_GROUPS, DEFAULT_MAX_SAMPLES_PER_GROUP, Ending,
    SessionCorrelator, WindowAggregateSpec, WindowAggregator,
};
use crate::tape::{
    ByteRange, EventKind, EventTape, FieldValue, MAX_KEY_BYTES, TapeEvent, YEAR_FROM_CLOCK,
    find_timestamp_ns, is_inside, parse_cef_into, parse_csv_into, parse_json_under, parse_kv_into,
    parse_leef_into, parse_syslog_into, parse_xml_into,
};
use crate::wire::{
    append_len_field, encode_varint, read_fixed64, read_len_delimited, read_tag, read_varint,
    skip_field,
};
use regex_automata::Input;
use regex_automata::meta::{Cache as MetaCache, Regex as MetaRegex};
use regex_automata::util::captures::Captures;
use regex_automata::util::syntax;
use serde::Deserialize;
use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt::{self, Write as _};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

const WIRE_VARINT: u8 = 0;
const WIRE_I64: u8 = 1;
const AGGREGATION_TEMPORALITY_DELTA: u64 = 1;

// ============================================================================
// 1. Declarative TOML Configuration
// ============================================================================

/// Top-level `[pipelines]` configuration block (100% live-reloadable).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PipelinesConfig {
    /// Master switch. When `false` or when no routes are configured, pipelines are bypassed at 0 cost.
    pub enabled: bool,
    /// Ordered routing table evaluated per event until a `final_route` matches.
    pub routes: Vec<RouteConfig>,
    /// Named transform pipelines referenced by routes.
    pub pipelines: Vec<PipelineDef>,
}

impl PipelinesConfig {
    /// Whether a step remembers the logs that came before.
    pub(crate) fn keeps_state(&self) -> bool {
        let mut steps = self.pipelines.iter().flat_map(|pipeline| &pipeline.steps);
        steps.any(TransformStep::keeps_state)
    }
}

/// One conditional route binding a predicate expression to a named pipeline and output tag.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteConfig {
    pub name: String,
    /// Boolean filter expression (empty or `"true"` matches every event).
    #[serde(default = "default_true_expr")]
    pub filter: String,
    /// Name of the pipeline in `[[pipelines.pipelines]]` to run.
    pub pipeline: String,
    /// Logical destination tag emitted on match (default `"default"`). `"null"` is nowhere: a log
    /// that only such routes take is dropped.
    #[serde(default = "default_output_name")]
    pub output: String,
    /// Stop evaluating subsequent routes after this route matches (default `true`).
    #[serde(default = "default_true_bool")]
    pub final_route: bool,
    /// Work on a copy of the log. The routes after this one get the log as it came, also when the
    /// steps of this one change or drop it, and `final_route` does not count. A log that only such
    /// routes take is sent as the copies they made.
    #[serde(default)]
    pub copy: bool,
}

fn default_true_expr() -> String {
    "true".to_owned()
}

fn default_output_name() -> String {
    "default".to_owned()
}

const fn default_true_bool() -> bool {
    true
}

/// Named ordered list of transform stages.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PipelineDef {
    pub name: String,
    #[serde(default)]
    pub steps: Vec<TransformStep>,
}

/// Aggregation kind for `aggregate_metric` (Metrics-from-Logs).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogMetricKind {
    #[default]
    Counter,
    Sum,
    Histogram,
}

/// Built-in enterprise schema normalization preset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NormalizationSchema {
    Ocsf,
    Ecs,
    Cim,
}

/// Declarative transform stage compiled into flat bytecode.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum TransformStep {
    /// Conditional gate: if `expr` is false, either drops the event or stops remaining steps.
    Filter {
        expr: String,
        #[serde(default)]
        drop_on_false: bool,
    },
    /// Run `steps` only for logs for which `expr` is true, and `otherwise` for the others.
    When {
        expr: String,
        #[serde(default)]
        steps: Vec<Self>,
        #[serde(default)]
        otherwise: Vec<Self>,
    },
    ParseJson {
        #[serde(default)]
        source: String,
        /// The JSON is the log: its message becomes the text, and its level, time and service those
        /// of the log.
        #[serde(default)]
        as_log: bool,
        /// The member that is the text, if that is not the first of `message`, `log`, `MESSAGE`,
        /// `msg` and `body`. All others stay fields then, also `@timestamp`.
        #[serde(default)]
        text: String,
        /// Whether a log keeps its line as the text if the JSON has no message.
        #[serde(default = "default_true_bool")]
        keep_text: bool,
        /// The fields get this name and a dot before their own.
        #[serde(default)]
        into: String,
    },
    ParseKv {
        #[serde(default)]
        source: String,
    },
    ParseCsv {
        #[serde(default)]
        source: String,
        #[serde(default)]
        headers: Vec<String>,
        #[serde(default = "default_csv_delim")]
        delimiter: char,
    },
    ParseSyslog {
        #[serde(default)]
        source: String,
    },
    ParseCef {
        #[serde(default)]
        source: String,
    },
    ParseLeef {
        #[serde(default)]
        source: String,
    },
    ParseXml {
        #[serde(default)]
        source: String,
    },
    /// Regex / Grok-style capture extraction mapping capture groups `1..=fields.len()` to fields.
    RegexExtract {
        #[serde(default)]
        source: String,
        pattern: String,
        fields: Vec<String>,
    },
    /// When a log happened, as `field` or the start of its text says: a time as in RFC 3339, an
    /// access log or syslog, or the `time`, `timestamp`, … of a JSON object.
    AutoTimestamp {
        #[serde(default)]
        field: String,
    },
    /// Set `field` to a text. `${other_field}` in it stands for what that field has.
    Set { field: String, value: String },
    /// Copy typed value from `from` field into `to` field.
    CopyField { from: String, to: String },
    /// Rename a field. The text, the service and the level of a log are copied.
    Rename { from: String, to: String },
    /// Tombstone-drop one or more fields. `*` in a name is any text, such as `debug_*`.
    DropFields { fields: Vec<String> },
    /// Tombstone-drop every field NOT listed in `fields`. `*` in a name is any text.
    KeepFields { fields: Vec<String> },
    /// Flatten keys starting with `prefix` by replacing `.` with `delimiter` (e.g. `_`).
    Flatten {
        #[serde(default)]
        prefix: String,
        #[serde(default = "default_underscore")]
        delimiter: String,
    },
    /// Unflatten keys starting with `prefix` by replacing `delimiter` with `.`.
    Unflatten {
        #[serde(default)]
        prefix: String,
        #[serde(default = "default_underscore")]
        delimiter: String,
    },
    /// UTF-8-safe truncate a string field (or `body`/`_raw`) to `max_bytes`.
    Truncate { field: String, max_bytes: usize },
    /// Serialize all active event fields as compact JSON into `target_field` (or `body` if empty).
    /// With `nested`, the field `user.id` is written as `{"user":{"id":1}}`.
    SerializeJson {
        #[serde(default)]
        target_field: String,
        #[serde(default)]
        nested: bool,
    },
    /// Serialize all active event fields as `logfmt` `k=v` into `target_field` (or `body` if empty).
    SerializeKv {
        #[serde(default)]
        target_field: String,
    },
    /// Mark event dropped and halt pipeline execution.
    DropEvent,
    /// Deterministic 1-in-`rate` hash sampling keyed by `key_field` (or body/service).
    Sample {
        rate: u32,
        #[serde(default)]
        key_field: String,
    },
    /// Suppress duplicate events sharing `key_field` within `window_ms` (bounded `max_keys`).
    Suppress {
        key_field: String,
        window_ms: u64,
        #[serde(default = "default_max_suppress_keys")]
        max_keys: usize,
    },
    /// Execute Hallow's single-pass multi-pattern PII firewall on body and all active fields.
    RedactPii,
    /// Zero-copy CSV lookup enrichment from a named table in `[lookups]`.
    EnrichCsv {
        table: String,
        match_field: String,
        #[serde(default)]
        prefix: String,
    },
    /// Zero-copy `MaxMind` MMDB `GeoIP2` City/Country/ASN enrichment from `ip_field`.
    EnrichGeoIp {
        ip_field: String,
        #[serde(default = "default_geo_prefix")]
        prefix: String,
    },
    /// Zero-copy Threat-Intel IOC CIDR/domain lookup enrichment from `table`.
    EnrichIoc { table: String, field: String },
    /// Lock-free Kubernetes Pod & Namespace metadata enrichment from `[lookups.k8s]`.
    EnrichK8s {
        #[serde(default)]
        ip_field: String,
        #[serde(default)]
        pod_field: String,
        #[serde(default)]
        namespace_field: String,
        #[serde(default = "default_k8s_prefix")]
        prefix: String,
        #[serde(default)]
        include_labels: Vec<String>,
    },
    /// Cached cloud instance metadata enrichment (`AWS`/`GCP`/`Azure`/static) from `[lookups.cloud_meta]`.
    EnrichCloudMeta {
        #[serde(default = "default_cloud_prefix")]
        prefix: String,
    },
    /// Non-blocking bounded-cache Redis (`RESP2`/`RESP3`) external enrichment from `[[lookups.redis]]`.
    EnrichRedis {
        conn: String,
        key_field: String,
        #[serde(default)]
        prefix: String,
    },
    /// Non-blocking bounded-cache HTTP JSON external enrichment from `[[lookups.http]]`.
    EnrichHttp {
        conn: String,
        key_field: String,
        #[serde(default)]
        prefix: String,
    },
    /// Metrics-from-Logs: aggregate matched events into bounded-cardinality OTLP metrics.
    AggregateMetric {
        metric_name: String,
        #[serde(default)]
        kind: LogMetricKind,
        #[serde(default)]
        value_field: String,
        #[serde(default)]
        group_by: Vec<String>,
        #[serde(default = "default_max_metric_series")]
        max_series: usize,
    },
    /// Enterprise field normalization preset (`ocsf`, `ecs`, or `cim`).
    NormalizeSchema { schema: NormalizationSchema },
    /// Evaluate a compiled `Hallow-QL` expression and store its typed result in `field`.
    Eval { field: String, expr: String },
    /// Unwind a JSON array field into up to `max_items` cloned events on the `EventTape`.
    Unwind {
        field: String,
        #[serde(default)]
        target: String,
        #[serde(default = "default_unwind_max_items")]
        max_items: usize,
    },
    /// Decode an Apache Avro binary record payload (raw, Confluent-framed, or Base64) using `schema_json`.
    ParseAvro {
        #[serde(default)]
        source: String,
        schema_json: String,
    },
    /// Bounded tumbling-window rollup emitting `count`/`sum`/`avg`/`p95`/`p99` OTLP metrics.
    WindowAggregate {
        name: String,
        #[serde(default = "default_window_ms")]
        window_ms: u64,
        value_field: String,
        #[serde(default)]
        group_by: Vec<String>,
        #[serde(default = "default_window_max_groups")]
        max_groups: usize,
        #[serde(default = "default_window_max_samples")]
        max_samples_per_group: usize,
    },
    /// Bounded multi-event session correlation with `LRU` eviction and optional end marker. The log
    /// that ends a session gets what the others had. A session that gets nothing for `window_ms`, or
    /// has to make room, becomes a log of its own, which goes on after this step.
    Correlate {
        key_field: String,
        #[serde(default = "default_correlate_window_ms")]
        window_ms: u64,
        #[serde(default = "default_correlate_max_sessions")]
        max_sessions: usize,
        #[serde(default = "default_correlate_max_events")]
        max_events_per_session: usize,
        #[serde(default)]
        end_field: String,
        #[serde(default)]
        end_value: String,
    },
}

impl TransformStep {
    fn keeps_state(&self) -> bool {
        match self {
            Self::When {
                steps, otherwise, ..
            } => steps.iter().chain(otherwise).any(Self::keeps_state),
            Self::Suppress { .. }
            | Self::AggregateMetric { .. }
            | Self::WindowAggregate { .. }
            | Self::Correlate { .. } => true,
            _ => false,
        }
    }
}

const fn default_unwind_max_items() -> usize {
    64
}

const fn default_window_ms() -> u64 {
    60_000
}

const fn default_window_max_groups() -> usize {
    DEFAULT_MAX_GROUPS
}

const fn default_window_max_samples() -> usize {
    DEFAULT_MAX_SAMPLES_PER_GROUP
}

const fn default_correlate_window_ms() -> u64 {
    30_000
}

const fn default_correlate_max_sessions() -> usize {
    4096
}

const fn default_correlate_max_events() -> usize {
    64
}

const fn default_csv_delim() -> char {
    ','
}

fn default_underscore() -> String {
    "_".to_owned()
}

const fn default_max_suppress_keys() -> usize {
    4096
}

fn default_geo_prefix() -> String {
    "geo.".to_owned()
}

fn default_k8s_prefix() -> String {
    "k8s.".to_owned()
}

fn default_cloud_prefix() -> String {
    "cloud.".to_owned()
}

const fn default_max_metric_series() -> usize {
    4096
}

// ============================================================================
// 2. Error & Telemetry Types
// ============================================================================

/// Validation / compilation error for declarative pipelines and predicates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PipelineError {
    DuplicatePipeline(String),
    UnknownPipeline { route: String, pipeline: String },
    InvalidExpr { expr: String, message: String },
    InvalidRegex { pattern: String, message: String },
    InvalidStep(String),
}

impl fmt::Display for PipelineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicatePipeline(name) => write!(f, "duplicate pipeline name '{name}'"),
            Self::UnknownPipeline { route, pipeline } => {
                write!(
                    f,
                    "route '{route}' references unknown pipeline '{pipeline}'"
                )
            }
            Self::InvalidExpr { expr, message } => {
                write!(f, "invalid filter expression '{expr}': {message}")
            }
            Self::InvalidRegex { pattern, message } => {
                write!(f, "invalid pipeline regex '{pattern}': {message}")
            }
            Self::InvalidStep(msg) => write!(f, "invalid pipeline step: {msg}"),
        }
    }
}

impl std::error::Error for PipelineError {}

/// Lock-free Prometheus metrics emitted by [`PipelineEngine`].
#[derive(Debug, Default)]
pub struct PipelineMetrics {
    pub events_in: AtomicU64,
    pub events_transformed: AtomicU64,
    pub events_dropped: AtomicU64,
    pub events_suppressed: AtomicU64,
    pub routes_matched: AtomicU64,
    pub metric_points_recorded: AtomicU64,
}

impl PipelineMetrics {
    /// Append Prometheus exposition lines for pipeline execution counters.
    pub fn render_prometheus(&self, out: &mut String) {
        let _ = writeln!(
            out,
            "# HELP hallow_pipeline_events_in_total Events evaluated by compiled pipelines"
        );
        let _ = writeln!(out, "# TYPE hallow_pipeline_events_in_total counter");
        let _ = writeln!(
            out,
            "hallow_pipeline_events_in_total {}",
            self.events_in.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP hallow_pipeline_events_transformed_total Events modified or routed by pipelines"
        );
        let _ = writeln!(
            out,
            "# TYPE hallow_pipeline_events_transformed_total counter"
        );
        let _ = writeln!(
            out,
            "hallow_pipeline_events_transformed_total {}",
            self.events_transformed.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP hallow_pipeline_events_dropped_total Events dropped by filter/sample/suppress/drop steps"
        );
        let _ = writeln!(out, "# TYPE hallow_pipeline_events_dropped_total counter");
        let _ = writeln!(
            out,
            "hallow_pipeline_events_dropped_total {}",
            self.events_dropped.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP hallow_pipeline_events_suppressed_total Duplicate events suppressed by window dedup"
        );
        let _ = writeln!(
            out,
            "# TYPE hallow_pipeline_events_suppressed_total counter"
        );
        let _ = writeln!(
            out,
            "hallow_pipeline_events_suppressed_total {}",
            self.events_suppressed.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "# HELP hallow_pipeline_metric_points_total Log-derived metric observations recorded"
        );
        let _ = writeln!(out, "# TYPE hallow_pipeline_metric_points_total counter");
        let _ = writeln!(
            out,
            "hallow_pipeline_metric_points_total {}",
            self.metric_points_recorded.load(Ordering::Relaxed)
        );
    }
}

/// So many outputs can be told apart by destinations.
pub const MAX_OUTPUTS: usize = 64;

const fn output_bit(idx: usize) -> u64 {
    if idx < MAX_OUTPUTS { 1 << idx } else { 0 }
}

/// Outcome of executing routes/pipelines on a single [`EventTape`] event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionOutcome {
    /// Nothing is left of the event, nor of any that `unwind` made of it.
    pub dropped: bool,
    pub matched_any_route: bool,
    /// The event on the tape is the one to send, and it is masked. Otherwise nothing was done.
    pub changed: bool,
    pub output_idx: Option<usize>,
}

// ============================================================================
// 3. Compiled Predicate Expression AST & Parser (0-Alloc Eval)
// ============================================================================

#[derive(Debug, Clone, PartialEq)]
enum LiteralVal {
    Str(Vec<u8>),
    Int(i64),
    Float(f64),
    Bool(bool),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CmpOp {
    Eq,
    Neq,
    Gt,
    Gte,
    Lt,
    Lte,
    Contains,
    StartsWith,
}

#[derive(Debug, Clone)]
enum Expr {
    Const(bool),
    Exists(Vec<u8>),
    Cmp {
        field: Vec<u8>,
        op: CmpOp,
        rhs: LiteralVal,
    },
    Regex {
        field: Vec<u8>,
        regex_slot: usize,
    },
    /// What only the language of `eval` can say.
    Computed(Box<CompiledExpr>),
    Not(Box<Self>),
    And(Box<Self>, Box<Self>),
    Or(Box<Self>, Box<Self>),
}

#[derive(Debug, Clone, PartialEq)]
enum Token {
    LParen,
    RParen,
    Bang,
    And,
    Or,
    Eq,
    Neq,
    Gte,
    Lte,
    Gt,
    Lt,
    RegexEq,
    Ident(String),
    Str(String),
    Number(String),
    /// One of those that only `eval` knows.
    Other(u8),
}

fn tokenize_quoted_str(input: &str, bytes: &[u8], i: &mut usize) -> Result<Token, PipelineError> {
    let quote = bytes[*i];
    *i += 1;
    let mut text = Vec::new();
    while *i < bytes.len() && bytes[*i] != quote {
        if bytes[*i] == b'\\' && *i + 1 < bytes.len() {
            *i += 1;
        }
        text.push(bytes[*i]);
        *i += 1;
    }
    let is_open = *i >= bytes.len();
    *i += 1;
    // (it starts and ends at a quote, so no letter is cut in two)
    let text = String::from_utf8(text).ok().filter(|_| !is_open);
    text.map(Token::Str)
        .ok_or_else(|| PipelineError::InvalidExpr {
            expr: input.to_owned(),
            message: "unterminated string literal".to_owned(),
        })
}

/// The words of a condition, and where each one starts.
fn tokenize_expr(input: &str) -> Result<(Vec<Token>, Vec<usize>), PipelineError> {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let (mut out, mut starts) = (Vec::new(), Vec::new());
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        starts.push(i);
        match b {
            b'(' => {
                out.push(Token::LParen);
                i += 1;
            }
            b')' => {
                out.push(Token::RParen);
                i += 1;
            }
            b'&' if bytes.get(i + 1) == Some(&b'&') => {
                out.push(Token::And);
                i += 2;
            }
            b'|' if bytes.get(i + 1) == Some(&b'|') => {
                out.push(Token::Or);
                i += 2;
            }
            b'=' if bytes.get(i + 1) == Some(&b'=') => {
                out.push(Token::Eq);
                i += 2;
            }
            b'!' if bytes.get(i + 1) == Some(&b'=') => {
                out.push(Token::Neq);
                i += 2;
            }
            b'!' => {
                out.push(Token::Bang);
                i += 1;
            }
            b'>' if bytes.get(i + 1) == Some(&b'=') => {
                out.push(Token::Gte);
                i += 2;
            }
            b'>' => {
                out.push(Token::Gt);
                i += 1;
            }
            b'<' if bytes.get(i + 1) == Some(&b'=') => {
                out.push(Token::Lte);
                i += 2;
            }
            b'<' => {
                out.push(Token::Lt);
                i += 1;
            }
            b'~' if bytes.get(i + 1) == Some(&b'=') => {
                out.push(Token::RegexEq);
                i += 2;
            }
            b'"' | b'\'' => out.push(tokenize_quoted_str(input, bytes, &mut i)?),
            b'0'..=b'9' | b'-' => {
                let start = i;
                i += 1;
                while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                    i += 1;
                }
                out.push(Token::Number(input[start..i].to_owned()));
            }
            _ if is_ident_start(b) => {
                let start = i;
                while i < bytes.len() && is_ident_cont(bytes[i]) {
                    i = match bytes[i] {
                        b'`' => end_of_quoted_name(bytes, i).ok_or_else(|| {
                            PipelineError::InvalidExpr {
                                expr: input.to_owned(),
                                message: "unterminated name".to_owned(),
                            }
                        })?,
                        _ => i + 1,
                    };
                }
                out.push(Token::Ident(input[start..i].replace('`', "")));
            }
            b',' | b'+' | b'*' | b'/' | b'%' | b'[' | b']' => {
                out.push(Token::Other(b));
                i += 1;
            }
            _ => {
                return Err(PipelineError::InvalidExpr {
                    expr: input.to_owned(),
                    message: format!("unexpected character '{}'", b as char),
                });
            }
        }
    }
    Ok((out, starts))
}

/// Whether routes and the steps `filter` and `when` understand this condition.
pub(crate) fn is_condition(text: &str) -> bool {
    ExprParser::parse(text, &mut Vec::new()).is_ok()
}

const fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || matches!(b, b'_' | b'@' | b'`')
}

const fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'@' | b'`')
}

/// How many `&&` and `||` a condition may have. A chain is as deep as it is long, and the stack has to
/// be large enough for it.
const MAX_OPERATORS: usize = 1000;
/// How many `(` and `!` may be around a part of a condition.
const MAX_NESTING: usize = 64;

struct ExprParser<'a> {
    raw: &'a str,
    tokens: Vec<Token>,
    /// Where each token starts in `raw`.
    starts: Vec<usize>,
    pos: usize,
    nesting: usize,
    regexes: &'a mut Vec<MetaRegex>,
}

impl<'a> ExprParser<'a> {
    fn parse(raw: &'a str, regexes: &'a mut Vec<MetaRegex>) -> Result<Expr, PipelineError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(Expr::Const(true));
        }
        let (tokens, starts) = tokenize_expr(trimmed)?;
        let is_operator = |token: &&Token| matches!(token, Token::And | Token::Or);
        if tokens.iter().filter(is_operator).count() > MAX_OPERATORS {
            return Err(Self::too_long(trimmed));
        }
        let mut parser = Self {
            raw: trimmed,
            tokens,
            starts,
            pos: 0,
            nesting: 0,
            regexes,
        };
        let expr = parser.parse_or()?;
        if parser.pos < parser.tokens.len() {
            return Err(PipelineError::InvalidExpr {
                expr: trimmed.to_owned(),
                message: "unexpected trailing tokens".to_owned(),
            });
        }
        Ok(expr)
    }

    fn too_long(text: &str) -> PipelineError {
        PipelineError::InvalidExpr {
            expr: text.chars().take(100).collect(),
            message: format!(
                "too long: at most {MAX_OPERATORS} times && and ||, and {MAX_NESTING} times ( and ! \
                 around each other"
            ),
        }
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<Token> {
        let tok = self.tokens.get(self.pos)?.clone();
        self.pos += 1;
        Some(tok)
    }

    fn parse_or(&mut self) -> Result<Expr, PipelineError> {
        let mut lhs = self.parse_and()?;
        while matches!(self.peek(), Some(Token::Or)) {
            self.pos += 1;
            let rhs = self.parse_and()?;
            lhs = Expr::Or(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_and(&mut self) -> Result<Expr, PipelineError> {
        let mut lhs = self.parse_unary()?;
        while matches!(self.peek(), Some(Token::And)) {
            self.pos += 1;
            let rhs = self.parse_unary()?;
            lhs = Expr::And(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<Expr, PipelineError> {
        if self.nesting > MAX_NESTING {
            return Err(Self::too_long(self.raw));
        }
        self.nesting += 1;
        let expr = self.parse_part();
        self.nesting -= 1;
        expr
    }

    fn parse_part(&mut self) -> Result<Expr, PipelineError> {
        if matches!(self.peek(), Some(Token::Bang)) {
            self.pos += 1;
            let inner = self.parse_unary()?;
            return Ok(Expr::Not(Box::new(inner)));
        }
        if matches!(self.peek(), Some(Token::LParen)) {
            self.pos += 1;
            let inner = self.parse_or()?;
            if !matches!(self.next(), Some(Token::RParen)) {
                return Err(PipelineError::InvalidExpr {
                    expr: self.raw.to_owned(),
                    message: "expected closing ')'".to_owned(),
                });
            }
            return Ok(inner);
        }
        let start = self.pos;
        let atom = self.parse_atom();
        let is_all = matches!(
            self.peek(),
            None | Some(Token::And | Token::Or | Token::RParen)
        );
        if atom.is_ok() && is_all {
            return atom;
        }
        self.parse_computed(start).map_or(atom, Ok)
    }

    /// A condition with functions or sums, such as `lower(host) == "web"`.
    fn parse_computed(&mut self, start: usize) -> Option<Expr> {
        let mut depth = 0usize;
        let len = self.tokens[start..].iter().position(|token| match token {
            Token::LParen => {
                depth += 1;
                false
            }
            Token::RParen if depth > 0 => {
                depth -= 1;
                false
            }
            Token::RParen => true,
            Token::And | Token::Or => depth == 0,
            _ => false,
        });
        let end = len.map_or(self.tokens.len(), |len| start + len);
        let text_end = self.starts.get(end).copied().unwrap_or(self.raw.len());
        let expr = CompiledExpr::compile(self.raw[*self.starts.get(start)?..text_end].trim());
        let expr = expr.ok().filter(CompiledExpr::is_condition)?;
        self.pos = end;
        Some(Expr::Computed(Box::new(expr)))
    }

    fn parse_atom(&mut self) -> Result<Expr, PipelineError> {
        let Some(Token::Ident(ident)) = self.next() else {
            return Err(PipelineError::InvalidExpr {
                expr: self.raw.to_owned(),
                message: "expected field name or boolean constant".to_owned(),
            });
        };
        if ident == "true" {
            return Ok(Expr::Const(true));
        }
        if ident == "false" {
            return Ok(Expr::Const(false));
        }
        if ident == "exists" && matches!(self.peek(), Some(Token::LParen)) {
            self.pos += 1;
            let Some(Token::Ident(field)) = self.next() else {
                return Err(PipelineError::InvalidExpr {
                    expr: self.raw.to_owned(),
                    message: "exists() requires a field name".to_owned(),
                });
            };
            if !matches!(self.next(), Some(Token::RParen)) {
                return Err(PipelineError::InvalidExpr {
                    expr: self.raw.to_owned(),
                    message: "expected ')' after exists(field)".to_owned(),
                });
            }
            return Ok(Expr::Exists(field.into_bytes()));
        }

        let op_tok = self.next().ok_or_else(|| PipelineError::InvalidExpr {
            expr: self.raw.to_owned(),
            message: format!("expected operator after '{ident}'"),
        })?;
        if op_tok == Token::RegexEq {
            let Some(Token::Str(pat)) = self.next() else {
                return Err(PipelineError::InvalidExpr {
                    expr: self.raw.to_owned(),
                    message: "~= requires a quoted regex pattern".to_owned(),
                });
            };
            let re = compile_regex(&pat)?;
            let slot = self.regexes.len();
            self.regexes.push(re);
            return Ok(Expr::Regex {
                field: ident.into_bytes(),
                regex_slot: slot,
            });
        }

        let op = match op_tok {
            Token::Eq => CmpOp::Eq,
            Token::Neq => CmpOp::Neq,
            Token::Gt => CmpOp::Gt,
            Token::Gte => CmpOp::Gte,
            Token::Lt => CmpOp::Lt,
            Token::Lte => CmpOp::Lte,
            Token::Ident(ref kw) if kw == "contains" => CmpOp::Contains,
            Token::Ident(ref kw) if kw == "starts_with" => CmpOp::StartsWith,
            _ => {
                return Err(PipelineError::InvalidExpr {
                    expr: self.raw.to_owned(),
                    message: format!("unsupported operator after '{ident}'"),
                });
            }
        };

        let rhs = match self.next() {
            Some(Token::Str(s)) => LiteralVal::Str(s.into_bytes()),
            Some(Token::Number(n)) => {
                if let Ok(iv) = n.parse::<i64>() {
                    LiteralVal::Int(iv)
                } else if let Ok(fv) = n.parse::<f64>() {
                    LiteralVal::Float(fv)
                } else {
                    return Err(PipelineError::InvalidExpr {
                        expr: self.raw.to_owned(),
                        message: format!("invalid number literal '{n}'"),
                    });
                }
            }
            Some(Token::Ident(b)) if b == "true" => LiteralVal::Bool(true),
            Some(Token::Ident(b)) if b == "false" => LiteralVal::Bool(false),
            _ => {
                return Err(PipelineError::InvalidExpr {
                    expr: self.raw.to_owned(),
                    message: "expected string, number, or boolean literal".to_owned(),
                });
            }
        };

        if ident == "severity"
            && let LiteralVal::Str(name) = &rhs
            && let Some(expr) = compare_severity(op, &String::from_utf8_lossy(name))
        {
            return Ok(expr);
        }
        Ok(Expr::Cmp {
            field: ident.into_bytes(),
            op,
            rhs,
        })
    }
}

/// `severity == "error"` and `severity >= "warn"`: each name stands for four numbers.
fn compare_severity(op: CmpOp, name: &str) -> Option<Expr> {
    let first = i64::from(severity_named(name)?);
    let is = |op, number| Expr::Cmp {
        field: b"severity".to_vec(),
        op,
        rhs: LiteralVal::Int(number),
    };
    let is_it = || {
        let ends = (is(CmpOp::Gte, first), is(CmpOp::Lte, first + 3));
        Expr::And(Box::new(ends.0), Box::new(ends.1))
    };
    Some(match op {
        CmpOp::Eq => is_it(),
        CmpOp::Neq => Expr::Not(Box::new(is_it())),
        CmpOp::Gte | CmpOp::Lt => is(op, first),
        CmpOp::Gt | CmpOp::Lte => is(op, first + 3),
        _ => return None,
    })
}

/// A regular expression for the text of logs.
///
/// `\d`, `\w` and `\s` mean the ASCII ones, which is faster. A pattern that also matches other
/// letters, such as one with `.` or `[^ ]`, is read as Unicode, so that no letter is cut in two.
pub(crate) fn text_regex(pattern: &str) -> Result<MetaRegex, String> {
    let ascii = syntax::Config::new().unicode(false);
    if let Ok(regex) = MetaRegex::builder().syntax(ascii).build(pattern) {
        return Ok(regex);
    }
    MetaRegex::new(pattern).map_err(|err| match err.syntax_error() {
        Some(regex_syntax::Error::Parse(why)) => why.kind().to_string(),
        Some(regex_syntax::Error::Translate(why)) => why.kind().to_string(),
        _ => err.to_string(),
    })
}

fn compile_regex(pattern: &str) -> Result<MetaRegex, PipelineError> {
    text_regex(pattern).map_err(|message| PipelineError::InvalidRegex {
        pattern: pattern.to_owned(),
        message,
    })
}

fn eval_expr(
    expr: &Expr,
    tape: &EventTape,
    event_idx: usize,
    regexes: &[MetaRegex],
    regex_caches: &mut [MetaCache],
) -> bool {
    match expr {
        Expr::Const(b) => *b,
        Expr::Exists(field) => {
            resolve_event_value(tape, event_idx, field).is_some()
                || tape.has_inside(event_idx, field)
        }
        Expr::Computed(expr) => expr.eval_bool(tape, event_idx),
        Expr::Not(inner) => !eval_expr(inner, tape, event_idx, regexes, regex_caches),
        Expr::And(a, b) => {
            eval_expr(a, tape, event_idx, regexes, regex_caches)
                && eval_expr(b, tape, event_idx, regexes, regex_caches)
        }
        Expr::Or(a, b) => {
            eval_expr(a, tape, event_idx, regexes, regex_caches)
                || eval_expr(b, tape, event_idx, regexes, regex_caches)
        }
        Expr::Regex { field, regex_slot } => {
            let Some(ResolvedVal::Str(bytes)) = resolve_event_value(tape, event_idx, field) else {
                return false;
            };
            let input = Input::new(bytes);
            regexes[*regex_slot]
                .search_with(&mut regex_caches[*regex_slot], &input)
                .is_some()
        }
        Expr::Cmp { field, op, rhs } => {
            let Some(lhs) = resolve_event_value(tape, event_idx, field) else {
                return matches!(op, CmpOp::Neq);
            };
            compare_values(lhs, *op, rhs)
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum ResolvedVal<'a> {
    Str(&'a [u8]),
    Int(i64),
    Float(f64),
    Bool(bool),
    Null,
}

fn resolve_event_value<'a>(
    tape: &'a EventTape,
    event_idx: usize,
    field: &[u8],
) -> Option<ResolvedVal<'a>> {
    let ev = tape.event(event_idx)?;
    match field {
        b"service" | b"_service" => Some(ResolvedVal::Str(tape.slice(ev.service))),
        b"body" | b"_raw" => Some(ResolvedVal::Str(tape.slice(ev.body))),
        _ if tape.source_part(ev, field).is_some() => {
            tape.source_part(ev, field).map(ResolvedVal::Str)
        }
        b"severity" => Some(ResolvedVal::Int(i64::from(ev.severity))),
        b"timestamp_ns" => Some(ResolvedVal::Int(
            i64::try_from(ev.timestamp_ns).unwrap_or(i64::MAX),
        )),
        _ => match tape.get_field(event_idx, field) {
            Some(FieldValue::Str(r) | FieldValue::Json(r)) => Some(ResolvedVal::Str(tape.slice(r))),
            Some(FieldValue::Int(v)) => Some(ResolvedVal::Int(v)),
            Some(FieldValue::Float(v)) => Some(ResolvedVal::Float(v)),
            Some(FieldValue::Bool(v)) => Some(ResolvedVal::Bool(v)),
            Some(FieldValue::Null) => Some(ResolvedVal::Null),
            None => value_inside(tape, event_idx, field),
        },
    }
}

/// What `user.name` is in a field `user` that is an object.
fn value_inside<'a>(
    tape: &'a EventTape,
    event_idx: usize,
    field: &[u8],
) -> Option<ResolvedVal<'a>> {
    let (at, json) = tape.iter_fields(event_idx).find_map(|(name, value)| {
        let FieldValue::Json(json) = value else {
            return None;
        };
        let is_in = field.starts_with(name) && field.get(name.len()) == Some(&b'.');
        is_in.then(|| (name.len() + 1, tape.slice(json)))
    })?;
    let value = resolve_json_raw(json, std::str::from_utf8(&field[at..]).ok()?)?;
    let text = std::str::from_utf8(value).ok()?;
    Some(match value.first()? {
        // (quotes and new lines inside stay as JSON has them)
        b'"' => ResolvedVal::Str(value.strip_prefix(b"\"")?.strip_suffix(b"\"")?),
        b't' => ResolvedVal::Bool(true),
        b'f' => ResolvedVal::Bool(false),
        b'n' => ResolvedVal::Null,
        b'{' | b'[' => ResolvedVal::Str(value),
        _ => match text.parse() {
            Ok(number) => ResolvedVal::Int(number),
            Err(_) => ResolvedVal::Float(text.parse().ok()?),
        },
    })
}

fn compare_values(lhs: ResolvedVal<'_>, op: CmpOp, rhs: &LiteralVal) -> bool {
    match op {
        CmpOp::Contains => {
            if let (ResolvedVal::Str(h), LiteralVal::Str(n)) = (lhs, rhs) {
                return contains_subslice(h, n);
            }
            false
        }
        CmpOp::StartsWith => {
            if let (ResolvedVal::Str(h), LiteralVal::Str(p)) = (lhs, rhs) {
                return h.starts_with(p);
            }
            false
        }
        CmpOp::Eq => is_equal(lhs, rhs),
        CmpOp::Neq => !is_equal(lhs, rhs),
        CmpOp::Gt | CmpOp::Gte | CmpOp::Lt | CmpOp::Lte => {
            let Some(lv) = resolved_as_f64(lhs) else {
                return false;
            };
            let Some(rv) = rhs.as_f64() else {
                return false;
            };
            match op {
                CmpOp::Gt => lv > rv,
                CmpOp::Gte => lv >= rv,
                CmpOp::Lt => lv < rv,
                CmpOp::Lte => lv <= rv,
                _ => false,
            }
        }
    }
}

/// Some senders write all values as text, so `500` is equal to `"500"`, and `true` to `"true"`.
#[allow(clippy::float_cmp)]
fn is_equal(lhs: ResolvedVal<'_>, rhs: &LiteralVal) -> bool {
    let bool_text = |yes: bool| if yes { &b"true"[..] } else { b"false" };
    match (lhs, rhs) {
        (ResolvedVal::Str(a), LiteralVal::Str(b)) => a == b.as_slice(),
        (ResolvedVal::Int(a), LiteralVal::Int(b)) => a == *b,
        (ResolvedVal::Bool(a), LiteralVal::Bool(b)) => a == *b,
        (ResolvedVal::Str(a), LiteralVal::Bool(b)) => a == bool_text(*b),
        (ResolvedVal::Bool(a), LiteralVal::Str(b)) => bool_text(a) == b.as_slice(),
        (ResolvedVal::Bool(_) | ResolvedVal::Null, _) | (_, LiteralVal::Bool(_)) => false,
        _ => resolved_as_f64(lhs).is_some_and(|a| rhs.as_f64() == Some(a)),
    }
}

/// The number that a value is, also one that is text.
#[allow(clippy::cast_precision_loss)]
fn resolved_as_f64(v: ResolvedVal<'_>) -> Option<f64> {
    match v {
        ResolvedVal::Int(i) => Some(i as f64),
        ResolvedVal::Float(f) => Some(f),
        ResolvedVal::Str(b) => number_in(std::str::from_utf8(b).ok()?),
        _ => None,
    }
}

impl LiteralVal {
    #[allow(clippy::cast_precision_loss)]
    fn as_f64(&self) -> Option<f64> {
        match self {
            Self::Int(number) => Some(*number as f64),
            Self::Float(number) => Some(*number),
            Self::Str(text) => number_in(std::str::from_utf8(text).ok()?),
            Self::Bool(_) => None,
        }
    }
}

static NEXT_ALWAYS_SEND_ID: AtomicU64 = AtomicU64::new(1);

/// Compiled `logs.always_send` filters, using the same language as `[[pipelines.routes]]`.
#[derive(Debug, Clone, Default)]
pub(crate) struct AlwaysSendFilters {
    id: u64,
    exprs: Vec<Expr>,
    regexes: Vec<MetaRegex>,
    direct_ok: bool,
    reads_fields: bool,
    reads_source: bool,
}

impl AlwaysSendFilters {
    /// Compile every filter in `logs.always_send` once when settings are read.
    pub(crate) fn compile(filters: &[String]) -> Result<Self, PipelineError> {
        if filters.is_empty() {
            return Ok(Self::default());
        }
        let mut exprs = Vec::with_capacity(filters.len());
        let mut regexes = Vec::new();
        for raw in filters {
            let expr = ExprParser::parse(raw, &mut regexes).map_err(|err| match err {
                PipelineError::InvalidExpr { .. } => err,
                PipelineError::InvalidRegex { pattern, message } => PipelineError::InvalidExpr {
                    expr: raw.clone(),
                    message: format!("invalid regex '{pattern}': {message}"),
                },
                other => PipelineError::InvalidExpr {
                    expr: raw.clone(),
                    message: other.to_string(),
                },
            })?;
            exprs.push(expr);
        }
        let mut direct_ok = true;
        let mut reads_fields = false;
        let mut reads_source = false;
        for expr in &exprs {
            inspect_always_send_expr(expr, &mut direct_ok, &mut reads_fields, &mut reads_source);
        }
        Ok(Self {
            id: NEXT_ALWAYS_SEND_ID.fetch_add(1, Ordering::Relaxed),
            exprs,
            regexes,
            direct_ok,
            reads_fields,
            reads_source,
        })
    }

    /// Whether every configured `always_send` filter can run cheaply on the direct path.
    pub(crate) fn is_direct_eligible(filters: &[String]) -> bool {
        filters.is_empty() || Self::compile(filters).is_ok_and(|compiled| compiled.direct_ok)
    }

    #[inline]
    pub(crate) const fn id(&self) -> u64 {
        self.id
    }

    #[inline]
    pub(crate) const fn is_empty(&self) -> bool {
        self.exprs.is_empty()
    }

    #[inline]
    pub(crate) const fn can_eval_direct(&self) -> bool {
        self.direct_ok
    }

    #[inline]
    pub(crate) const fn reads_fields(&self) -> bool {
        self.reads_fields
    }

    #[inline]
    pub(crate) const fn reads_source(&self) -> bool {
        self.reads_source
    }

    pub(crate) fn create_caches(&self) -> Vec<MetaCache> {
        self.regexes.iter().map(MetaRegex::create_cache).collect()
    }

    /// Evaluate all compiled filters against an event already on `tape`.
    pub(crate) fn matches_tape(
        &self,
        tape: &EventTape,
        event_idx: usize,
        caches: &mut [MetaCache],
    ) -> bool {
        self.exprs
            .iter()
            .any(|expr| eval_expr(expr, tape, event_idx, &self.regexes, caches))
    }

    /// Evaluate all compiled filters directly against `log` (requires `can_eval_direct()`).
    pub(crate) fn matches_log(&self, log: &LogOf<'_>, caches: &mut [MetaCache]) -> bool {
        self.exprs
            .iter()
            .any(|expr| eval_expr_on_log(expr, log, &self.regexes, caches))
    }

    /// Load `log` onto a reusable `tape` and evaluate all compiled filters.
    pub(crate) fn matches_log_on_tape(
        &self,
        log: &LogOf<'_>,
        tape: &mut EventTape,
        caches: &mut [MetaCache],
    ) -> bool {
        tape.clear();
        let ev = tape.push_event(
            EventKind::Log,
            log.timestamp_ns,
            log.severity,
            log.service,
            log.text,
        );
        if self.reads_source {
            tape.set_source(ev, full_source_of(log.fields.scope));
        }
        load_log_fields_into_tape(log.fields, tape, ev);
        self.matches_tape(tape, ev, caches)
    }
}

fn note_always_send_field(field: &[u8], reads_fields: &mut bool, reads_source: &mut bool) {
    match field {
        b"service" | b"_service" | b"body" | b"_raw" | b"severity" | b"timestamp_ns" => {}
        _ if [SOURCE_FIELD, SOURCE_NAME_FIELD].contains(&field) => *reads_source = true,
        _ => *reads_fields = true,
    }
}

fn inspect_always_send_expr(
    expr: &Expr,
    direct_ok: &mut bool,
    reads_fields: &mut bool,
    reads_source: &mut bool,
) {
    match expr {
        Expr::Const(_) => {}
        Expr::Exists(field) | Expr::Cmp { field, .. } | Expr::Regex { field, .. } => {
            note_always_send_field(field, reads_fields, reads_source);
        }
        Expr::Computed(compiled) => {
            *direct_ok = false;
            compiled.for_each_field(&mut |name| {
                note_always_send_field(name.as_bytes(), reads_fields, reads_source);
            });
        }
        Expr::Not(inner) => {
            inspect_always_send_expr(inner, direct_ok, reads_fields, reads_source);
        }
        Expr::And(a, b) | Expr::Or(a, b) => {
            inspect_always_send_expr(a, direct_ok, reads_fields, reads_source);
            inspect_always_send_expr(b, direct_ok, reads_fields, reads_source);
        }
    }
}

enum ResolvedLogVal<'a> {
    Str(Cow<'a, [u8]>),
    Int(i64),
    Float(f64),
    Bool(bool),
    Null,
}

impl<'a> ResolvedLogVal<'a> {
    const fn from_resolved(v: ResolvedVal<'a>) -> Self {
        match v {
            ResolvedVal::Str(s) => Self::Str(Cow::Borrowed(s)),
            ResolvedVal::Int(i) => Self::Int(i),
            ResolvedVal::Float(f) => Self::Float(f),
            ResolvedVal::Bool(b) => Self::Bool(b),
            ResolvedVal::Null => Self::Null,
        }
    }

    fn as_resolved(&self) -> ResolvedVal<'_> {
        match self {
            Self::Str(bytes) => ResolvedVal::Str(bytes.as_ref()),
            Self::Int(v) => ResolvedVal::Int(*v),
            Self::Float(v) => ResolvedVal::Float(*v),
            Self::Bool(v) => ResolvedVal::Bool(*v),
            Self::Null => ResolvedVal::Null,
        }
    }
}

fn eval_expr_on_log(
    expr: &Expr,
    log: &LogOf<'_>,
    regexes: &[MetaRegex],
    regex_caches: &mut [MetaCache],
) -> bool {
    match expr {
        Expr::Const(b) => *b,
        Expr::Exists(field) => {
            resolve_log_value(log, field).is_some() || log_has_inside(log.fields, field)
        }
        Expr::Computed(_) => false,
        Expr::Not(inner) => !eval_expr_on_log(inner, log, regexes, regex_caches),
        Expr::And(a, b) => {
            eval_expr_on_log(a, log, regexes, regex_caches)
                && eval_expr_on_log(b, log, regexes, regex_caches)
        }
        Expr::Or(a, b) => {
            eval_expr_on_log(a, log, regexes, regex_caches)
                || eval_expr_on_log(b, log, regexes, regex_caches)
        }
        Expr::Regex { field, regex_slot } => {
            let Some(val) = resolve_log_value(log, field) else {
                return false;
            };
            let ResolvedVal::Str(bytes) = val.as_resolved() else {
                return false;
            };
            let input = Input::new(bytes);
            regexes[*regex_slot]
                .search_with(&mut regex_caches[*regex_slot], &input)
                .is_some()
        }
        Expr::Cmp { field, op, rhs } => {
            let Some(lhs) = resolve_log_value(log, field) else {
                return matches!(op, CmpOp::Neq);
            };
            compare_values(lhs.as_resolved(), *op, rhs)
        }
    }
}

fn resolve_log_value<'a>(log: &LogOf<'a>, field: &[u8]) -> Option<ResolvedLogVal<'a>> {
    match field {
        b"service" | b"_service" => return Some(ResolvedLogVal::Str(Cow::Borrowed(log.service))),
        b"body" | b"_raw" => return Some(ResolvedLogVal::Str(Cow::Borrowed(log.text))),
        SOURCE_FIELD => {
            let source = source_of(log.fields.scope);
            return (!source.is_empty()).then_some(ResolvedLogVal::Str(Cow::Borrowed(source)));
        }
        SOURCE_NAME_FIELD => {
            let (_, name) = split_source(full_source_of(log.fields.scope));
            if let Some(name) = name {
                return Some(ResolvedLogVal::Str(Cow::Borrowed(name)));
            }
        }
        b"severity" => return Some(ResolvedLogVal::Int(i64::from(log.severity))),
        b"timestamp_ns" => {
            return Some(ResolvedLogVal::Int(
                i64::try_from(log.timestamp_ns).unwrap_or(i64::MAX),
            ));
        }
        _ => {}
    }
    if let Some((tape, ev)) = log.fields.tape {
        match tape.get_field(ev, field) {
            Some(FieldValue::Null) if log.fields.tape_replaces => return None,
            Some(FieldValue::Null) => return Some(ResolvedLogVal::Null),
            Some(FieldValue::Str(r) | FieldValue::Json(r)) => {
                return Some(ResolvedLogVal::Str(Cow::Borrowed(tape.slice(r))));
            }
            Some(FieldValue::Int(v)) => return Some(ResolvedLogVal::Int(v)),
            Some(FieldValue::Float(v)) => return Some(ResolvedLogVal::Float(v)),
            Some(FieldValue::Bool(v)) => return Some(ResolvedLogVal::Bool(v)),
            None => {
                if let Some(v) = value_inside(tape, ev, field) {
                    return Some(ResolvedLogVal::from_resolved(v));
                }
            }
        }
    }
    if let Some((_, text)) = log.fields.own.iter().rfind(|(name, _)| *name == field) {
        return Some(ResolvedLogVal::Str(Cow::Borrowed(text.as_bytes())));
    }
    if let Some((_, text)) = log.fields.list.iter().rfind(|(name, _)| *name == field) {
        return Some(ResolvedLogVal::Str(Cow::Borrowed(text)));
    }
    if let Some(header) = log.fields.syslog {
        let found = match field {
            b"host" => header.host.map(|s| ResolvedLogVal::Str(Cow::Borrowed(s))),
            b"app_name" => header.app.map(|s| ResolvedLogVal::Str(Cow::Borrowed(s))),
            b"proc_id" => header
                .process
                .map(|s| ResolvedLogVal::Str(Cow::Borrowed(s))),
            b"msg_id" => header
                .message
                .map(|s| ResolvedLogVal::Str(Cow::Borrowed(s))),
            b"syslog.priority" => header
                .numbers
                .map(|n| ResolvedLogVal::Str(Cow::Owned(n.priority.to_string().into_bytes()))),
            b"syslog.facility" => header.numbers.map(|n| {
                ResolvedLogVal::Str(Cow::Owned((n.priority >> 3).to_string().into_bytes()))
            }),
            b"syslog.severity" => header.numbers.map(|n| {
                ResolvedLogVal::Str(Cow::Owned((n.priority & 7).to_string().into_bytes()))
            }),
            b"syslog.version" => header
                .numbers
                .and_then(|n| n.version)
                .map(|v| ResolvedLogVal::Str(Cow::Owned(v.to_string().into_bytes()))),
            _ => None,
        };
        if found.is_some() {
            return found;
        }
    }
    if !log.fields.record.is_empty() {
        let mut exact: Option<&'a [u8]> = None;
        let mut nested: Option<(usize, &'a [u8])> = None;
        for_each_attribute(log.fields.record, RECORD_ATTRIBUTES, |name, any| {
            if name == field {
                exact = Some(any);
            } else if field.starts_with(name) && field.get(name.len()) == Some(&b'.') {
                nested = Some((name.len() + 1, any));
            }
        });
        if let Some(any) = exact {
            return decode_any_value(any);
        }
        if let Some((at, any)) = nested {
            return resolve_any_nested(any, &field[at..]);
        }
    }
    None
}

fn decode_any_value(any: &[u8]) -> Option<ResolvedLogVal<'_>> {
    let mut pos = 0usize;
    while pos < any.len() {
        let Ok((af, aw)) = read_tag(any, &mut pos) else {
            break;
        };
        match (af, aw) {
            (1, 2) => {
                let s = read_len_delimited(any, &mut pos).ok()?;
                return Some(ResolvedLogVal::Str(Cow::Borrowed(s)));
            }
            (2, 0) => {
                let b = read_varint(any, &mut pos).ok()?;
                return Some(ResolvedLogVal::Bool(b != 0));
            }
            (3, 0) => {
                let i = read_varint(any, &mut pos).ok()?;
                return Some(ResolvedLogVal::Int(i.cast_signed()));
            }
            (4, 1) => {
                let bits = read_fixed64(any, &mut pos).ok()?;
                return Some(ResolvedLogVal::Float(f64::from_bits(bits)));
            }
            (5..=7, 2) => return Some(ResolvedLogVal::Str(value_text(any))),
            _ if skip_field(any, &mut pos, aw).is_ok() => {}
            _ => break,
        }
    }
    None
}

fn resolve_any_nested(any: &[u8], path: &[u8]) -> Option<ResolvedLogVal<'static>> {
    let mut pos = 0usize;
    let mut is_container = false;
    while pos < any.len() {
        let Ok((af, aw)) = read_tag(any, &mut pos) else {
            break;
        };
        if matches!((af, aw), (5 | 6, 2)) {
            is_container = true;
            break;
        }
        if skip_field(any, &mut pos, aw).is_err() {
            break;
        }
    }
    if !is_container {
        return None;
    }
    let json = value_text(any);
    let path = std::str::from_utf8(path).ok()?;
    let value = resolve_json_raw(&json, path)?;
    let text = std::str::from_utf8(value).ok()?;
    Some(match value.first()? {
        b'"' => ResolvedLogVal::Str(Cow::Owned(
            value.strip_prefix(b"\"")?.strip_suffix(b"\"")?.to_vec(),
        )),
        b't' => ResolvedLogVal::Bool(true),
        b'f' => ResolvedLogVal::Bool(false),
        b'n' => ResolvedLogVal::Null,
        b'{' | b'[' => ResolvedLogVal::Str(Cow::Owned(value.to_vec())),
        _ => match text.parse() {
            Ok(number) => ResolvedLogVal::Int(number),
            Err(_) => ResolvedLogVal::Float(text.parse().ok()?),
        },
    })
}

fn log_has_inside(fields: &LogFields<'_>, prefix: &[u8]) -> bool {
    if let Some((tape, ev)) = fields.tape
        && tape.has_inside(ev, prefix)
    {
        return true;
    }
    if fields.own.iter().any(|(name, _)| is_inside(name, prefix))
        || fields.list.iter().any(|(name, _)| is_inside(name, prefix))
    {
        return true;
    }
    if let Some(header) = fields.syslog
        && prefix == b"syslog"
        && header.numbers.is_some()
    {
        return true;
    }
    let mut found = false;
    for_each_attribute(fields.record, RECORD_ATTRIBUTES, |name, _| {
        found |= is_inside(name, prefix);
    });
    found
}

fn load_log_fields_into_tape(fields: &LogFields<'_>, tape: &mut EventTape, ev: usize) {
    for (name, text) in fields.own {
        let _ = tape.set_str(ev, name, text.as_bytes());
    }
    for (name, text) in fields.list {
        let _ = tape.set_str(ev, name, text);
    }
    if let Some(header) = fields.syslog {
        header.for_each(|name, value| {
            let _ = tape.set_str(ev, name, &value.text());
        });
    }
    if !fields.record.is_empty() {
        crate::server::load_otlp_log_attrs_into_tape(fields.record, tape, ev, None);
    }
    if let Some((src_tape, src_ev)) = fields.tape {
        for (name, value) in src_tape.iter_fields(src_ev) {
            match value {
                FieldValue::Null if fields.tape_replaces => {
                    let _ = tape.drop_field(ev, name);
                }
                FieldValue::Null => {
                    let _ = tape.set_field(ev, name, FieldValue::Null);
                }
                FieldValue::Str(r) => {
                    let _ = tape.set_str(ev, name, src_tape.slice(r));
                }
                FieldValue::Json(r) => {
                    let vr = tape.push_bytes(src_tape.slice(r));
                    let _ = tape.set_field(ev, name, FieldValue::Json(vr));
                }
                FieldValue::Int(v) => {
                    let _ = tape.set_field(ev, name, FieldValue::Int(v));
                }
                FieldValue::Float(v) => {
                    let _ = tape.set_field(ev, name, FieldValue::Float(v));
                }
                FieldValue::Bool(v) => {
                    let _ = tape.set_field(ev, name, FieldValue::Bool(v));
                }
            }
        }
    }
}

// ============================================================================
// 4. Compiled Bytecode Ops & Stateful Shard VM
// ============================================================================

#[derive(Debug, Clone)]
enum SetValueTemplate {
    Literal(Vec<u8>),
    FieldRef(Vec<u8>),
    /// Texts, each with the field that comes after it, and the text at the end.
    Mixed(Vec<(Vec<u8>, Vec<u8>)>, Vec<u8>),
}

impl SetValueTemplate {
    fn new(value: &str) -> Self {
        let (mut parts, mut rest) = (Vec::new(), value);
        while let Some((text, after)) = rest.split_once("${")
            && let Some((name, after)) = after.split_once('}')
        {
            parts.push((text.as_bytes().to_vec(), name.as_bytes().to_vec()));
            rest = after;
        }
        match parts.as_slice() {
            [] => Self::Literal(value.as_bytes().to_vec()),
            [(text, name)] if text.is_empty() && rest.is_empty() => Self::FieldRef(name.clone()),
            _ => Self::Mixed(parts, rest.as_bytes().to_vec()),
        }
    }
}

#[derive(Debug, Clone)]
enum CompiledOp {
    Filter {
        expr: Expr,
        drop_on_false: bool,
    },
    /// Leave out the next `count` steps unless `expr` is true.
    SkipUnless {
        expr: Expr,
        count: usize,
    },
    /// Leave out so many steps.
    Skip(usize),
    ParseJson {
        source: Vec<u8>,
        into: Vec<u8>,
        /// The JSON is the log, and this member is its text. Empty for one with a usual name.
        text: Option<Vec<u8>>,
        keeps_text: bool,
    },
    ParseKv {
        source: Vec<u8>,
    },
    ParseCsv {
        source: Vec<u8>,
        headers: Vec<String>,
        delimiter: u8,
    },
    ParseSyslog {
        source: Vec<u8>,
    },
    ParseCef {
        source: Vec<u8>,
    },
    ParseLeef {
        source: Vec<u8>,
    },
    ParseXml {
        source: Vec<u8>,
    },
    RegexExtract {
        source: Vec<u8>,
        regex_slot: usize,
        capture_slot: usize,
        fields: Vec<Vec<u8>>,
    },
    AutoTimestamp {
        field: Vec<u8>,
    },
    Set {
        field: Vec<u8>,
        value: SetValueTemplate,
    },
    CopyField {
        from: Vec<u8>,
        to: Vec<u8>,
    },
    Rename {
        from: Vec<u8>,
        to: Vec<u8>,
    },
    DropFields(Vec<Vec<u8>>),
    KeepFields(Vec<Vec<u8>>),
    Flatten {
        prefix: Vec<u8>,
        delimiter: Vec<u8>,
    },
    Unflatten {
        prefix: Vec<u8>,
        delimiter: Vec<u8>,
    },
    Truncate {
        field: Vec<u8>,
        max_bytes: usize,
    },
    SerializeJson {
        target_field: Vec<u8>,
        nested: bool,
    },
    SerializeKv {
        target_field: Vec<u8>,
    },
    DropEvent,
    Sample {
        rate: u32,
        key_field: Vec<u8>,
    },
    Suppress {
        slot: usize,
        key_field: Vec<u8>,
        window_ms: u64,
    },
    RedactPii,
    EnrichCsv {
        table: String,
        match_field: Vec<u8>,
        prefix: Vec<u8>,
    },
    EnrichGeoIp {
        ip_field: Vec<u8>,
        prefix: Vec<u8>,
    },
    EnrichIoc {
        table: String,
        field: Vec<u8>,
    },
    EnrichK8s {
        ip_field: String,
        pod_field: String,
        namespace_field: String,
        prefix: String,
        include_labels: Vec<String>,
    },
    EnrichCloudMeta {
        prefix: String,
    },
    EnrichRedis {
        conn: String,
        key_field: Vec<u8>,
        prefix: String,
    },
    EnrichHttp {
        conn: String,
        key_field: Vec<u8>,
        prefix: String,
    },
    AggregateMetric {
        slot: usize,
        value_field: Vec<u8>,
        group_by: Vec<Vec<u8>>,
    },
    NormalizeSchema(NormalizationSchema),
    Eval {
        field: Vec<u8>,
        expr_slot: usize,
        reads_body: bool,
    },
    Unwind {
        field: Vec<u8>,
        target: Vec<u8>,
        max_items: usize,
    },
    ParseAvro {
        source: Vec<u8>,
        schema_slot: usize,
    },
    WindowAggregate {
        slot: usize,
    },
    Correlate {
        slot: usize,
    },
}

/// A route took the log. Its output is not known when it left that to others.
#[derive(Debug, Clone, Copy)]
struct Taken {
    output_idx: Option<usize>,
}

impl Taken {
    /// What routes took of two logs that were one. The first output counts.
    fn either(one: Option<Self>, other: Option<Self>) -> Option<Self> {
        let output = |taken: Option<Self>| taken.and_then(|taken| taken.output_idx);
        let output_idx = output(one).or(output(other));
        one.or(other).map(|_| Self { output_idx })
    }
}

/// Where a route sends what it takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Goes {
    /// To its output.
    Out,
    /// Nowhere, because its output is `null`.
    Nowhere,
    /// Its output is `next_rule`: it changes the log, and the routes after it say where that goes, as if
    /// this one was not there.
    Next,
}

#[derive(Debug, Clone)]
struct CompiledRoute {
    filter: Expr,
    pipeline_idx: usize,
    output_idx: usize,
    goes: Goes,
    final_route: bool,
    copy: bool,
}

#[derive(Debug, Clone)]
struct MetricSpec {
    name: String,
    kind: LogMetricKind,
    group_by: Vec<String>,
    max_series: usize,
}

/// Immutable compiled pipeline engine shared across all shards (`Arc<PipelineEngine>`).
#[derive(Debug, Default)]
pub struct PipelineEngine {
    enabled: bool,
    routes: Vec<CompiledRoute>,
    pipelines: Vec<Vec<CompiledOp>>,
    outputs: Vec<String>,
    regexes: Vec<MetaRegex>,
    capture_regex_indices: Vec<usize>,
    suppress_caps: Vec<usize>,
    metric_specs: Vec<MetricSpec>,
    compiled_exprs: Vec<CompiledExpr>,
    avro_schemas: Vec<AvroSchema>,
    window_specs: Vec<WindowAggregateSpec>,
    correlate_specs: Vec<CorrelateSpec>,
    /// What the routes do.
    uses: Uses,
    /// What finding the type of a log does, when it is on.
    uses_for_types: Uses,
    metrics: PipelineMetrics,
    memory: Arc<StepMemory>,
    /// Where its steps with a memory are from.
    made_from: Option<PipelinesConfig>,
    /// Makes fields of the text of logs of known types, before the routes.
    log_types: Option<Arc<LogTypeRegistry>>,
}

/// What the routes and their steps do with the text and the fields of a log. What they leave alone
/// does not have to be on the tape.
#[derive(Debug, Default)]
pub(crate) struct Uses {
    /// They may use any field.
    all_fields: bool,
    /// The names of the fields that they use.
    fields: Vec<Vec<u8>>,
    /// They can add fields with names that are not in `fields`.
    adds_fields: bool,
    /// One of the steps so far is `redact_pii`.
    masks: bool,
    body: BodyUse,
}

#[derive(Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
enum BodyUse {
    #[default]
    None,
    /// Only what came in.
    Read,
    /// It is changed, or read after `redact_pii`.
    Masked,
}

impl Uses {
    /// Those of the search for the type of a log: it needs the whole text and may add any field.
    fn everything() -> Self {
        Self {
            all_fields: true,
            adds_fields: true,
            body: BodyUse::Masked,
            ..Self::default()
        }
    }

    /// Whether any field may be used.
    pub(crate) const fn all_fields(&self) -> bool {
        self.all_fields
    }

    /// Whether no step uses the field `name`, so that it does not have to be on the tape.
    pub(crate) fn leaves_alone(&self, name: &[u8]) -> bool {
        let uses = |used: &Vec<u8>| used == name || is_inside(name, used) || is_inside(used, name);
        !self.all_fields && !self.fields.iter().any(uses)
    }

    /// Whether steps can add fields whose names are not known before.
    pub(crate) const fn adds_fields(&self) -> bool {
        self.adds_fields
    }

    /// Whether the text of a log has to be on the tape.
    pub(crate) fn reads_body(&self) -> bool {
        self.body != BodyUse::None
    }

    /// Whether `redact_pii` can leave the text of a log to the one who writes it.
    pub(crate) fn can_mask_body_late(&self) -> bool {
        self.body != BodyUse::Masked
    }

    fn of(engine: &PipelineEngine) -> Self {
        let mut uses = Self::default();
        // (a log takes some of these routes, in this order)
        for route in &engine.routes {
            uses.read_by(&route.filter);
            for op in &engine.pipelines[route.pipeline_idx] {
                uses.add(op, engine);
            }
        }
        uses
    }

    fn field(&mut self, name: &[u8]) {
        if !self.fields.iter().any(|known| known == name) {
            self.fields.push(name.to_vec());
        }
    }

    fn read(&mut self, name: &[u8]) {
        if is_body_alias(name) {
            self.use_body(if self.masks {
                BodyUse::Masked
            } else {
                BodyUse::Read
            });
        } else {
            self.field(name);
        }
    }

    fn write(&mut self, name: &[u8]) {
        if is_body_alias(name) {
            self.use_body(BodyUse::Masked);
        } else {
            self.field(name);
        }
    }

    fn use_body(&mut self, body: BodyUse) {
        if body > self.body {
            self.body = body;
        }
    }

    fn parse(&mut self, source: &[u8]) {
        self.read(source);
        self.adds_fields = true;
    }

    fn read_by(&mut self, filter: &Expr) {
        match filter {
            Expr::Const(_) => {}
            Expr::Exists(field) | Expr::Cmp { field, .. } | Expr::Regex { field, .. } => {
                self.read(field);
            }
            Expr::Computed(expr) => expr.for_each_field(&mut |name| self.read(name.as_bytes())),
            Expr::Not(inner) => self.read_by(inner),
            Expr::And(a, b) | Expr::Or(a, b) => {
                self.read_by(a);
                self.read_by(b);
            }
        }
    }

    fn add(&mut self, op: &CompiledOp, engine: &PipelineEngine) {
        match op {
            CompiledOp::DropEvent | CompiledOp::Skip(_) => {}
            CompiledOp::RedactPii => self.masks = true,
            CompiledOp::Filter { expr, .. } | CompiledOp::SkipUnless { expr, .. } => {
                self.read_by(expr);
            }
            CompiledOp::ParseJson { source, text, .. } => {
                self.parse(source);
                if text.is_some() {
                    self.write(b"body");
                }
            }
            CompiledOp::ParseKv { source }
            | CompiledOp::ParseCsv { source, .. }
            | CompiledOp::ParseCef { source }
            | CompiledOp::ParseLeef { source }
            | CompiledOp::ParseXml { source }
            | CompiledOp::ParseAvro { source, .. }
            | CompiledOp::RegexExtract { source, .. } => self.parse(source),
            CompiledOp::ParseSyslog { source } => {
                self.parse(source);
                self.write(b"body");
            }
            CompiledOp::AutoTimestamp { field }
            | CompiledOp::Sample {
                key_field: field, ..
            } => self.read(field),
            CompiledOp::Truncate { field, .. } => self.write(field),
            CompiledOp::Set { field, value } => {
                if let SetValueTemplate::FieldRef(from) = value {
                    self.read(from);
                }
                self.write(field);
            }
            CompiledOp::CopyField { from, to } | CompiledOp::Rename { from, to } => {
                self.read(from);
                self.write(to);
            }
            CompiledOp::DropFields(fields) => {
                for name in fields {
                    self.field(name);
                    self.all_fields |= name.contains(&b'*');
                }
            }
            CompiledOp::Eval {
                field, expr_slot, ..
            } => {
                engine.compiled_exprs[*expr_slot]
                    .for_each_field(&mut |name| self.read(name.as_bytes()));
                self.write(field);
            }
            CompiledOp::Unwind { field, target, .. } => {
                self.read(field);
                self.read(b"body");
                self.write(target);
            }
            CompiledOp::EnrichCsv {
                match_field: field, ..
            }
            | CompiledOp::EnrichGeoIp {
                ip_field: field, ..
            }
            | CompiledOp::EnrichIoc { field, .. }
            | CompiledOp::EnrichRedis {
                key_field: field, ..
            }
            | CompiledOp::EnrichHttp {
                key_field: field, ..
            } => {
                self.field(field);
                self.adds_fields = true;
            }
            CompiledOp::EnrichCloudMeta { .. } => self.adds_fields = true,
            CompiledOp::KeepFields(_)
            | CompiledOp::Flatten { .. }
            | CompiledOp::Unflatten { .. }
            | CompiledOp::SerializeJson { .. }
            | CompiledOp::SerializeKv { .. }
            | CompiledOp::NormalizeSchema(_)
            | CompiledOp::EnrichK8s { .. }
            | CompiledOp::Suppress { .. }
            | CompiledOp::AggregateMetric { .. }
            | CompiledOp::WindowAggregate { .. }
            | CompiledOp::Correlate { .. } => {
                self.all_fields = true;
                self.write(b"body");
            }
        }
    }
}

impl PipelineEngine {
    /// Compiles `[pipelines]` and `[log_types]`. The log types of `before` stay, with their
    /// counts, when their settings are the same. So does what its steps remember.
    ///
    /// # Errors
    /// Returns what is wrong, and in which of the two parts.
    pub fn for_config(cfg: &HallowConfig, before: Option<&Self>) -> Result<Self, String> {
        let mut engine = Self::compile(&cfg.pipelines).map_err(|e| format!("pipelines: {e}"))?;
        if let Some(before) = before
            && engine.made_from.is_some()
            && engine.made_from == before.made_from
        {
            engine.memory = Arc::clone(&before.memory);
        }
        let same = before
            .and_then(|before| before.log_types.as_ref())
            .filter(|types| types.is_made_from(&cfg.log_types));
        let types = if let Some(types) = same {
            Arc::clone(types)
        } else {
            let types = LogTypeRegistry::compile(&cfg.log_types);
            Arc::new(types.map_err(|e| format!("log_types: {e}"))?)
        };
        Ok(engine.with_log_types(types))
    }

    /// Finds the type of each log before the first route.
    #[must_use]
    pub fn with_log_types(mut self, types: Arc<LogTypeRegistry>) -> Self {
        if types.is_enabled() {
            self.enabled = true;
            self.uses_for_types = Uses::everything();
            self.log_types = Some(types);
        }
        self
    }

    /// The log types, when they are on.
    pub fn log_types(&self) -> Option<&LogTypeRegistry> {
        self.log_types.as_deref()
    }

    /// What happens to a log. With `typed` it may be of a known type.
    pub(crate) const fn uses(&self, typed: bool) -> &Uses {
        if typed && self.log_types.is_some() {
            &self.uses_for_types
        } else {
            &self.uses
        }
    }

    /// Whether there are no routes, so that only logs of a known type change.
    pub(crate) const fn has_only_types(&self) -> bool {
        self.routes.is_empty()
    }

    /// Whether the type of a log has to be looked for. If not, it is of no known type.
    #[inline]
    pub(crate) fn may_know_type(
        &self,
        service: &[u8],
        fields: &LogFields<'_>,
        text: &[u8],
        state: &mut PipelineVmState,
    ) -> bool {
        let Some(types) = &self.log_types else {
            return false;
        };
        let may = types.may_know(service, fields, text, &mut state.log_shapes);
        state.is_untyped = !may;
        may
    }

    /// Whether a rule asks where a log came from.
    pub(crate) fn reads_source(&self) -> bool {
        let is_source = |used: &[u8]| [SOURCE_FIELD, SOURCE_NAME_FIELD].contains(&used);
        self.uses.fields.iter().any(|used| is_source(used))
    }

    /// Compile declarative TOML routes and pipelines into flat bytecode.
    ///
    /// # Errors
    /// Returns [`PipelineError`] on duplicate pipeline names, unknown references, invalid
    /// predicates, invalid regex patterns, or invalid step arguments.
    pub fn compile(cfg: &PipelinesConfig) -> Result<Self, PipelineError> {
        let mut engine = Self {
            enabled: cfg.enabled && !cfg.routes.is_empty(),
            ..Self::default()
        };

        let mut name_to_idx: HashMap<&str, usize> = HashMap::new();
        for p in &cfg.pipelines {
            if p.name.trim().is_empty() {
                return Err(PipelineError::InvalidStep(
                    "pipeline name must not be empty".to_owned(),
                ));
            }
            if name_to_idx.contains_key(p.name.as_str()) {
                return Err(PipelineError::DuplicatePipeline(p.name.clone()));
            }
            let mut ops = Vec::with_capacity(p.steps.len());
            engine.compile_steps(&p.steps, &mut ops)?;
            let idx = engine.pipelines.len();
            engine.pipelines.push(ops);
            name_to_idx.insert(p.name.as_str(), idx);
        }

        let mut out_to_idx: HashMap<String, usize> = HashMap::new();
        for r in &cfg.routes {
            let Some(&pipeline_idx) = name_to_idx.get(r.pipeline.as_str()) else {
                return Err(PipelineError::UnknownPipeline {
                    route: r.name.clone(),
                    pipeline: r.pipeline.clone(),
                });
            };
            let filter = ExprParser::parse(&r.filter, &mut engine.regexes)?;
            let passes = r.output.trim() == "next_rule" && !r.final_route && !r.copy;
            let out_name = if passes || r.output.trim().is_empty() {
                "default".to_owned()
            } else {
                r.output.clone()
            };
            let output_idx = if let Some(&existing) = out_to_idx.get(&out_name) {
                existing
            } else {
                let idx = engine.outputs.len();
                engine.outputs.push(out_name.clone());
                out_to_idx.insert(out_name, idx);
                idx
            };
            engine.routes.push(CompiledRoute {
                filter,
                pipeline_idx,
                output_idx,
                goes: match r.output.trim() {
                    "null" => Goes::Nowhere,
                    _ if passes => Goes::Next,
                    _ => Goes::Out,
                },
                final_route: r.final_route,
                copy: r.copy,
            });
        }
        engine.uses = Uses::of(&engine);
        engine.memory = Arc::new(StepMemory::of(&engine));
        engine.made_from = cfg.keeps_state().then(|| cfg.clone());
        Ok(engine)
    }

    fn compile_steps(
        &mut self,
        steps: &[TransformStep],
        ops: &mut Vec<CompiledOp>,
    ) -> Result<(), PipelineError> {
        for step in steps {
            let op = self.compile_step(step)?;
            let TransformStep::When {
                steps, otherwise, ..
            } = step
            else {
                ops.push(op);
                continue;
            };
            let (mut inside, mut others) = (Vec::new(), Vec::new());
            self.compile_steps(steps, &mut inside)?;
            self.compile_steps(otherwise, &mut others)?;
            if !others.is_empty() {
                inside.push(CompiledOp::Skip(others.len()));
            }
            if let CompiledOp::SkipUnless { expr, .. } = op {
                let count = inside.len();
                ops.push(CompiledOp::SkipUnless { expr, count });
            }
            ops.append(&mut inside);
            ops.append(&mut others);
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn compile_step(&mut self, step: &TransformStep) -> Result<CompiledOp, PipelineError> {
        match step {
            // (what is in it comes after it)
            TransformStep::When { expr, .. } => Ok(CompiledOp::SkipUnless {
                expr: ExprParser::parse(expr, &mut self.regexes)?,
                count: 0,
            }),
            TransformStep::Filter {
                expr,
                drop_on_false,
            } => Ok(CompiledOp::Filter {
                expr: ExprParser::parse(expr, &mut self.regexes)?,
                drop_on_false: *drop_on_false,
            }),
            TransformStep::ParseJson {
                source,
                as_log,
                text,
                keep_text,
                into,
            } => {
                let (text, into) = (text.trim(), into.trim());
                if !text.is_empty() && !as_log {
                    return Err(PipelineError::InvalidStep(
                        "parse_json: text needs as_log = true".to_owned(),
                    ));
                }
                let is_own_line = *as_log && source.trim().is_empty();
                if !(*keep_text || is_own_line) {
                    return Err(PipelineError::InvalidStep(
                        "parse_json: keep_text = false needs as_log = true and no source"
                            .to_owned(),
                    ));
                }
                if !into.is_empty() && *as_log {
                    return Err(PipelineError::InvalidStep(
                        "parse_json: into is for fields and as_log for the log itself, so they do not go together".to_owned(),
                    ));
                }
                if into.len() >= MAX_KEY_BYTES {
                    return Err(PipelineError::InvalidStep(format!(
                        "parse_json: into can have up to {} bytes",
                        MAX_KEY_BYTES - 1
                    )));
                }
                Ok(CompiledOp::ParseJson {
                    source: source.as_bytes().to_vec(),
                    into: into.as_bytes().to_vec(),
                    text: as_log.then(|| text.as_bytes().to_vec()),
                    keeps_text: *keep_text,
                })
            }
            TransformStep::ParseKv { source } => Ok(CompiledOp::ParseKv {
                source: source.as_bytes().to_vec(),
            }),
            TransformStep::ParseCsv {
                source,
                headers,
                delimiter,
            } => Ok(CompiledOp::ParseCsv {
                source: source.as_bytes().to_vec(),
                headers: headers.clone(),
                delimiter: u8::try_from(*delimiter).unwrap_or(b','),
            }),
            TransformStep::ParseSyslog { source } => Ok(CompiledOp::ParseSyslog {
                source: source.as_bytes().to_vec(),
            }),
            TransformStep::ParseCef { source } => Ok(CompiledOp::ParseCef {
                source: source.as_bytes().to_vec(),
            }),
            TransformStep::ParseLeef { source } => Ok(CompiledOp::ParseLeef {
                source: source.as_bytes().to_vec(),
            }),
            TransformStep::ParseXml { source } => Ok(CompiledOp::ParseXml {
                source: source.as_bytes().to_vec(),
            }),
            TransformStep::RegexExtract {
                source,
                pattern,
                fields,
            } => {
                if fields.is_empty() {
                    return Err(PipelineError::InvalidStep(
                        "regex_extract requires at least one capture field".to_owned(),
                    ));
                }
                let re = compile_regex(pattern)?;
                let regex_slot = self.regexes.len();
                self.regexes.push(re);
                let capture_slot = self.capture_regex_indices.len();
                self.capture_regex_indices.push(regex_slot);
                Ok(CompiledOp::RegexExtract {
                    source: source.as_bytes().to_vec(),
                    regex_slot,
                    capture_slot,
                    fields: fields.iter().map(|f| f.as_bytes().to_vec()).collect(),
                })
            }
            TransformStep::AutoTimestamp { field } => Ok(CompiledOp::AutoTimestamp {
                field: field.as_bytes().to_vec(),
            }),
            TransformStep::Set { field, value } => {
                if field.trim().is_empty() {
                    return Err(PipelineError::InvalidStep(
                        "set step requires a non-empty field name".to_owned(),
                    ));
                }
                Ok(CompiledOp::Set {
                    field: field.as_bytes().to_vec(),
                    value: SetValueTemplate::new(value),
                })
            }
            TransformStep::CopyField { from, to } => Ok(CompiledOp::CopyField {
                from: from.as_bytes().to_vec(),
                to: to.as_bytes().to_vec(),
            }),
            TransformStep::Rename { from, to } => Ok(CompiledOp::Rename {
                from: from.as_bytes().to_vec(),
                to: to.as_bytes().to_vec(),
            }),
            TransformStep::DropFields { fields } => Ok(CompiledOp::DropFields(
                fields.iter().map(|f| f.as_bytes().to_vec()).collect(),
            )),
            TransformStep::KeepFields { fields } => Ok(CompiledOp::KeepFields(
                fields.iter().map(|f| f.as_bytes().to_vec()).collect(),
            )),
            TransformStep::Flatten { prefix, delimiter } => Ok(CompiledOp::Flatten {
                prefix: prefix.as_bytes().to_vec(),
                delimiter: delimiter.as_bytes().to_vec(),
            }),
            TransformStep::Unflatten { prefix, delimiter } => Ok(CompiledOp::Unflatten {
                prefix: prefix.as_bytes().to_vec(),
                delimiter: delimiter.as_bytes().to_vec(),
            }),
            TransformStep::Truncate { field, max_bytes } => Ok(CompiledOp::Truncate {
                field: field.as_bytes().to_vec(),
                max_bytes: *max_bytes,
            }),
            TransformStep::SerializeJson {
                target_field,
                nested,
            } => Ok(CompiledOp::SerializeJson {
                target_field: target_field.as_bytes().to_vec(),
                nested: *nested,
            }),
            TransformStep::SerializeKv { target_field } => Ok(CompiledOp::SerializeKv {
                target_field: target_field.as_bytes().to_vec(),
            }),
            TransformStep::DropEvent => Ok(CompiledOp::DropEvent),
            TransformStep::Sample { rate, key_field } => Ok(CompiledOp::Sample {
                rate: (*rate).max(1),
                key_field: key_field.as_bytes().to_vec(),
            }),
            TransformStep::Suppress {
                key_field,
                window_ms,
                max_keys,
            } => {
                if key_field.trim().is_empty() {
                    return Err(PipelineError::InvalidStep(
                        "suppress step requires a non-empty key_field".to_owned(),
                    ));
                }
                let slot = self.suppress_caps.len();
                self.suppress_caps.push((*max_keys).max(1));
                Ok(CompiledOp::Suppress {
                    slot,
                    key_field: key_field.as_bytes().to_vec(),
                    window_ms: *window_ms,
                })
            }
            TransformStep::RedactPii => Ok(CompiledOp::RedactPii),
            TransformStep::EnrichCsv {
                table,
                match_field,
                prefix,
            } => Ok(CompiledOp::EnrichCsv {
                table: table.clone(),
                match_field: match_field.as_bytes().to_vec(),
                prefix: prefix.as_bytes().to_vec(),
            }),
            TransformStep::EnrichGeoIp { ip_field, prefix } => Ok(CompiledOp::EnrichGeoIp {
                ip_field: ip_field.as_bytes().to_vec(),
                prefix: prefix.as_bytes().to_vec(),
            }),
            TransformStep::EnrichIoc { table, field } => Ok(CompiledOp::EnrichIoc {
                table: table.clone(),
                field: field.as_bytes().to_vec(),
            }),
            TransformStep::EnrichK8s {
                ip_field,
                pod_field,
                namespace_field,
                prefix,
                include_labels,
            } => Ok(CompiledOp::EnrichK8s {
                ip_field: ip_field.clone(),
                pod_field: pod_field.clone(),
                namespace_field: namespace_field.clone(),
                prefix: prefix.clone(),
                include_labels: include_labels.clone(),
            }),
            TransformStep::EnrichCloudMeta { prefix } => Ok(CompiledOp::EnrichCloudMeta {
                prefix: prefix.clone(),
            }),
            TransformStep::EnrichRedis {
                conn,
                key_field,
                prefix,
            } => {
                if conn.trim().is_empty() || key_field.trim().is_empty() {
                    return Err(PipelineError::InvalidStep(
                        "enrich_redis requires non-empty conn and key_field".to_owned(),
                    ));
                }
                Ok(CompiledOp::EnrichRedis {
                    conn: conn.clone(),
                    key_field: key_field.as_bytes().to_vec(),
                    prefix: prefix.clone(),
                })
            }
            TransformStep::EnrichHttp {
                conn,
                key_field,
                prefix,
            } => {
                if conn.trim().is_empty() || key_field.trim().is_empty() {
                    return Err(PipelineError::InvalidStep(
                        "enrich_http requires non-empty conn and key_field".to_owned(),
                    ));
                }
                Ok(CompiledOp::EnrichHttp {
                    conn: conn.clone(),
                    key_field: key_field.as_bytes().to_vec(),
                    prefix: prefix.clone(),
                })
            }
            TransformStep::AggregateMetric {
                metric_name,
                kind,
                value_field,
                group_by,
                max_series,
            } => {
                if metric_name.trim().is_empty() {
                    return Err(PipelineError::InvalidStep(
                        "aggregate_metric requires a non-empty metric_name".to_owned(),
                    ));
                }
                let slot = self.metric_specs.len();
                self.metric_specs.push(MetricSpec {
                    name: metric_name.clone(),
                    kind: *kind,
                    group_by: group_by.clone(),
                    max_series: (*max_series).max(1),
                });
                Ok(CompiledOp::AggregateMetric {
                    slot,
                    value_field: value_field.as_bytes().to_vec(),
                    group_by: group_by.iter().map(|g| g.as_bytes().to_vec()).collect(),
                })
            }
            TransformStep::NormalizeSchema { schema } => Ok(CompiledOp::NormalizeSchema(*schema)),
            TransformStep::Eval { field, expr } => {
                if field.trim().is_empty() {
                    return Err(PipelineError::InvalidStep(
                        "eval step requires a non-empty field name".to_owned(),
                    ));
                }
                let compiled =
                    CompiledExpr::compile(expr).map_err(|e| PipelineError::InvalidExpr {
                        expr: expr.clone(),
                        message: e.0,
                    })?;
                let expr_slot = self.compiled_exprs.len();
                self.compiled_exprs.push(compiled);
                Ok(CompiledOp::Eval {
                    field: field.as_bytes().to_vec(),
                    expr_slot,
                    reads_body: expr.contains("body") || expr.contains("_raw"),
                })
            }
            TransformStep::Unwind {
                field,
                target,
                max_items,
            } => {
                if field.trim().is_empty() {
                    return Err(PipelineError::InvalidStep(
                        "unwind step requires a non-empty field name".to_owned(),
                    ));
                }
                let tgt = if target.trim().is_empty() {
                    field.as_bytes().to_vec()
                } else {
                    target.as_bytes().to_vec()
                };
                Ok(CompiledOp::Unwind {
                    field: field.as_bytes().to_vec(),
                    target: tgt,
                    max_items: (*max_items).clamp(1, 1024),
                })
            }
            TransformStep::ParseAvro {
                source,
                schema_json,
            } => {
                let schema = AvroSchema::parse_json(schema_json.as_bytes()).map_err(|e| {
                    PipelineError::InvalidStep(format!("parse_avro invalid schema: {e}"))
                })?;
                if !matches!(schema, AvroSchema::Record(_)) {
                    return Err(PipelineError::InvalidStep(
                        "parse_avro schema must be an Avro record".to_owned(),
                    ));
                }
                let schema_slot = self.avro_schemas.len();
                self.avro_schemas.push(schema);
                Ok(CompiledOp::ParseAvro {
                    source: source.as_bytes().to_vec(),
                    schema_slot,
                })
            }
            TransformStep::WindowAggregate {
                name,
                window_ms,
                value_field,
                group_by,
                max_groups,
                max_samples_per_group,
            } => {
                if name.trim().is_empty() || value_field.trim().is_empty() {
                    return Err(PipelineError::InvalidStep(
                        "window_aggregate requires non-empty name and value_field".to_owned(),
                    ));
                }
                let slot = self.window_specs.len();
                self.window_specs.push(WindowAggregateSpec {
                    name: name.clone(),
                    window_ms: (*window_ms).max(1),
                    value_field: value_field.clone(),
                    group_by: group_by.clone(),
                    max_groups: (*max_groups).max(1),
                    max_samples_per_group: (*max_samples_per_group).max(1),
                });
                Ok(CompiledOp::WindowAggregate { slot })
            }
            TransformStep::Correlate {
                key_field,
                window_ms,
                max_sessions,
                max_events_per_session,
                end_field,
                end_value,
            } => {
                if key_field.trim().is_empty() {
                    return Err(PipelineError::InvalidStep(
                        "correlate step requires a non-empty key_field".to_owned(),
                    ));
                }
                let slot = self.correlate_specs.len();
                self.correlate_specs.push(CorrelateSpec {
                    key_field: key_field.clone(),
                    window_ms: (*window_ms).max(1),
                    max_sessions: (*max_sessions).max(1),
                    max_events_per_session: (*max_events_per_session).max(1),
                    end_field: end_field.clone(),
                    end_value: end_value.clone(),
                });
                Ok(CompiledOp::Correlate { slot })
            }
        }
    }

    /// True if pipelines are active with at least one route.
    #[inline]
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Resolve a logical output name by index returned in [`ExecutionOutcome::output_idx`].
    #[inline]
    pub fn output_name(&self, idx: usize) -> Option<&str> {
        self.outputs.get(idx).map(String::as_str)
    }

    /// The names of the outputs in `bits`, as in [`TapeEvent::outputs`](crate::tape::TapeEvent).
    pub(crate) fn outputs_in(&self, bits: u64) -> impl Iterator<Item = &str> {
        let outputs = self.outputs.iter().enumerate();
        let outputs = outputs.filter(move |(idx, _)| bits & output_bit(*idx) != 0);
        outputs.map(|(_, name)| name.as_str())
    }

    /// The outputs that fit the `match_output` of a destination route, one bit for each as in
    /// [`TapeEvent::outputs`](crate::tape::TapeEvent).
    pub fn outputs_like(&self, pattern: &str) -> u64 {
        let outputs = self.outputs.iter().enumerate();
        let like = outputs.filter(|(_, name)| crate::destinations::name_matches(pattern, name));
        like.fold(0, |bits, (idx, _)| bits | output_bit(idx))
    }

    /// Access lock-free pipeline metrics.
    #[inline]
    pub const fn metrics(&self) -> &PipelineMetrics {
        &self.metrics
    }

    /// Execute matching routes and compiled transform pipelines on `event_idx` with **0 allocs**
    /// after shard VM warmup.
    pub fn execute_event(
        &self,
        tape: &mut EventTape,
        event_idx: usize,
        state: &mut PipelineVmState,
        pii: Option<&PiiFirewall>,
        lookups: Option<&LookupRegistry>,
        now_ms: u64,
    ) -> ExecutionOutcome {
        let outcome = self.execute_event_tallied(tape, event_idx, state, pii, lookups, now_ms);
        self.flush_tally(state, pii);
        outcome
    }

    /// Add what `state` counted to the shared metrics. Every core writes to these, so doing it for
    /// each event makes the cores wait for each other.
    pub(crate) fn flush_tally(&self, state: &mut PipelineVmState, pii: Option<&PiiFirewall>) {
        if let (Some(pii), Some(cache)) = (pii, &mut state.pii_cache) {
            pii.flush_tally(cache);
        }
        if let Some(types) = &self.log_types {
            types.flush_counts(&mut state.log_shapes);
        }
        let t = std::mem::take(&mut state.tally);
        for (total, n) in [
            (&self.metrics.events_in, t.events_in),
            (&self.metrics.events_transformed, t.transformed),
            (&self.metrics.events_dropped, t.dropped),
            (&self.metrics.events_suppressed, t.suppressed),
            (&self.metrics.routes_matched, t.routes_matched),
            (&self.metrics.metric_points_recorded, t.metric_points),
        ] {
            if n > 0 {
                total.fetch_add(n, Ordering::Relaxed);
            }
        }
    }

    /// [`Self::execute_event`], counting in `state` until [`Self::flush_tally`].
    pub(crate) fn execute_event_tallied(
        &self,
        tape: &mut EventTape,
        event_idx: usize,
        state: &mut PipelineVmState,
        pii: Option<&PiiFirewall>,
        lookups: Option<&LookupRegistry>,
        now_ms: u64,
    ) -> ExecutionOutcome {
        if !self.enabled {
            return ExecutionOutcome {
                dropped: false,
                matched_any_route: false,
                changed: false,
                output_idx: None,
            };
        }
        state.tally.events_in += 1;
        let is_typed = self.find_log_type(tape, event_idx, state, now_ms);
        let start = Place::start_of(event_idx);
        let tape_len = tape.bytes().len();
        let mut taken = self.run_routes(tape, start, state, pii, lookups, now_ms);
        if !state.unwound.is_empty() {
            let max_len = tape_len + MAX_UNWOUND_BYTES;
            let first = self.run_unwound(tape, event_idx, max_len, state, pii, lookups, now_ms);
            taken = Taken::either(taken, first);
        }
        let is_dropped = |idx: usize| tape.event(idx).is_some_and(|event| event.dropped);
        let dropped = is_dropped(event_idx)
            && state
                .unwound
                .iter()
                .all(|place| is_dropped(place.event_idx));
        state.unwound.clear();

        if dropped {
            state.tally.dropped += 1;
        } else if taken.is_some() {
            state.tally.transformed += 1;
        } else if is_typed {
            mask_event(tape, event_idx, state, pii);
        }
        ExecutionOutcome {
            dropped,
            matched_any_route: taken.is_some(),
            changed: taken.is_some() || is_typed,
            output_idx: taken.and_then(|taken| taken.output_idx),
        }
    }

    /// Finds the type of a log now, and not again when it is executed.
    pub(crate) fn find_type_first(
        &self,
        tape: &mut EventTape,
        event_idx: usize,
        state: &mut PipelineVmState,
        now_ms: u64,
    ) {
        state.is_untyped = false;
        self.find_log_type(tape, event_idx, state, now_ms);
        state.is_untyped = true;
    }

    /// Adds the fields that the text of a log of a known type has.
    fn find_log_type(
        &self,
        tape: &mut EventTape,
        event_idx: usize,
        state: &mut PipelineVmState,
        now_ms: u64,
    ) -> bool {
        let Some(types) = &self.log_types else {
            return false;
        };
        if std::mem::take(&mut state.is_untyped) {
            return false;
        }
        let is_log = |event: &TapeEvent| event.kind == EventKind::Log;
        let now_ms = i64::try_from(now_ms).unwrap_or(i64::MAX);
        tape.event(event_idx).is_some_and(is_log)
            && types.apply_to_tape(tape, event_idx, now_ms, &mut state.log_shapes)
    }

    /// Runs the steps after `unwind` on the events it made of `event_idx`, and the routes with
    /// `copy` on their copies. Those that would take the tape and what comes out of it over
    /// `max_len` bytes are dropped. Gives the output of the first one.
    #[allow(clippy::too_many_arguments)]
    #[cold]
    fn run_unwound(
        &self,
        tape: &mut EventTape,
        event_idx: usize,
        max_len: usize,
        state: &mut PipelineVmState,
        pii: Option<&PiiFirewall>,
        lookups: Option<&LookupRegistry>,
        now_ms: u64,
    ) -> Option<Taken> {
        let out_len = |tape: &EventTape, idx: usize| match tape.event(idx) {
            Some(event) if !event.dropped => tape.text_len(idx),
            _ => 0,
        };
        let mut len = out_len(tape, event_idx);
        let (mut too_many, mut taken) = (0, None);
        let mut next = 0;
        while let Some(&place) = state.unwound.get(next) {
            next += 1;
            if len + tape.bytes().len() <= max_len {
                let by = self.run_routes(tape, place, state, pii, lookups, now_ms);
                taken = Taken::either(taken, by);
                len += out_len(tape, place.event_idx);
            } else if let Some(event) = tape.event_mut(place.event_idx) {
                event.dropped = true;
                too_many += 1;
            }
        }
        if too_many > 0 {
            state.tally.dropped += too_many;
            UNWIND_LOG.emit(
                LogLevel::Warn,
                "unwind_too_large",
                &[
                    ("dropped_events", &too_many.to_string()),
                    ("message", "one log became more than 64 MB and the rest was dropped; drop the list and the text it came from before or right after unwind"),
                ],
            );
        }
        taken
    }

    /// Puts the sessions of `correlate` that end without a last log on the tape, each as a log of its
    /// own, and runs the steps and routes after it.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn end_sessions(
        &self,
        tape: &mut EventTape,
        state: &mut PipelineVmState,
        pii: Option<&PiiFirewall>,
        lookups: Option<&LookupRegistry>,
        now_ms: u64,
        ending: Ending,
    ) {
        for slot in 0..self.correlate_specs.len() {
            let ended = lock(&state.memory.correlators[slot]).end(ending, now_ms);
            for (after, session) in ended {
                let service = session.services.first().map_or("", String::as_str);
                let event_idx = tape.push_event(
                    EventKind::Log,
                    session.last_ts_ns,
                    session.max_severity,
                    service.as_bytes(),
                    session.to_json().as_bytes(),
                );
                SessionCorrelator::write_session_to_tape(&session, tape, event_idx);
                let start = Place {
                    event_idx,
                    route_idx: after.route_idx,
                    op_idx: after.op_idx,
                    is_copy: after.is_copy,
                    body_text: BodyText::Read,
                };
                let max_len = tape.bytes().len() + MAX_UNWOUND_BYTES;
                self.run_routes(tape, start, state, pii, lookups, now_ms);
                if !state.unwound.is_empty() {
                    self.run_unwound(tape, event_idx, max_len, state, pii, lookups, now_ms);
                    state.unwound.clear();
                }
            }
        }
    }

    /// Runs the routes that match an event, from `at` on, and gives the output of the last one, if
    /// there is a route at all. One with the output `next_rule` has none.
    fn run_routes(
        &self,
        tape: &mut EventTape,
        mut at: Place,
        state: &mut PipelineVmState,
        pii: Option<&PiiFirewall>,
        lookups: Option<&LookupRegistry>,
        now_ms: u64,
    ) -> Option<Taken> {
        let (mut output_idx, mut was_copied, mut was_passed) = (None, false, false);
        let mut is_wanted = tape.event(at.event_idx).is_some_and(|e| e.outputs != 0);
        for (route_idx, route) in self.routes.iter().enumerate().skip(at.route_idx) {
            // An event made by `unwind` is already past the filter, and so is a copy.
            if at.op_idx == 0 && !at.is_copy {
                let caches = &mut state.regex_caches;
                if !eval_expr(&route.filter, tape, at.event_idx, &self.regexes, caches) {
                    continue;
                }
                state.tally.routes_matched += 1;
            }
            if route.copy && !at.is_copy {
                was_copied = true;
                at.route_idx = route_idx;
                copy_for_route(tape, at, state);
                continue;
            }
            if route.goes == Goes::Next {
                was_passed = true;
            } else {
                output_idx = Some(route.output_idx);
            }
            if route.goes == Goes::Out
                && let Some(event) = tape.event_mut(at.event_idx)
            {
                event.outputs |= output_bit(route.output_idx);
                is_wanted = true;
            }
            at.route_idx = route_idx;
            let ops = &self.pipelines[route.pipeline_idx];
            self.run_ops(ops, tape, &mut at, state, pii, lookups, now_ms);
            at.op_idx = 0;

            let is_dropped = tape.event(at.event_idx).is_some_and(|e| e.dropped);
            if is_dropped || route.final_route || at.is_copy {
                break;
            }
        }
        if (was_copied || output_idx.is_some())
            && !is_wanted
            && let Some(event) = tape.event_mut(at.event_idx)
        {
            event.dropped = true;
        }
        let taken = (was_passed || output_idx.is_some()).then_some(Taken { output_idx });
        // No step masked it. An event that no route took is masked by the caller.
        let event = tape.event(at.event_idx);
        if taken.is_some() && event.is_some_and(|event| !event.dropped && !event.masked) {
            mask_event(tape, at.event_idx, state, pii);
        }
        taken
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn run_ops(
        &self,
        ops: &[CompiledOp],
        tape: &mut EventTape,
        at: &mut Place,
        state: &mut PipelineVmState,
        pii: Option<&PiiFirewall>,
        lookups: Option<&LookupRegistry>,
        now_ms: u64,
    ) {
        let Place {
            event_idx,
            route_idx,
            mut op_idx,
            is_copy,
            ref mut body_text,
        } = *at;
        while let Some(op) = ops.get(op_idx) {
            op_idx += 1;
            if *body_text != BodyText::Read
                && let Some(ev) = tape.event(event_idx)
            {
                body_text.step(op, tape.slice(ev.body));
            }
            match op {
                CompiledOp::Filter {
                    expr,
                    drop_on_false,
                } => {
                    if !eval_expr(
                        expr,
                        tape,
                        event_idx,
                        &self.regexes,
                        &mut state.regex_caches,
                    ) {
                        if *drop_on_false && let Some(ev) = tape.event_mut(event_idx) {
                            ev.dropped = true;
                        }
                        return;
                    }
                }
                CompiledOp::SkipUnless { expr, count } => {
                    let caches = &mut state.regex_caches;
                    if !eval_expr(expr, tape, event_idx, &self.regexes, caches) {
                        op_idx += count;
                    }
                }
                CompiledOp::Skip(count) => op_idx += count,
                CompiledOp::ParseJson {
                    source,
                    into,
                    text,
                    keeps_text,
                } => {
                    if copy_source_bytes(tape, event_idx, source, &mut state.scratch_a) {
                        let read =
                            parse_json_under(tape, event_idx, into, &state.scratch_a).is_ok();
                        body_text.note(source, &state.scratch_a, read);
                        if let Some(text) = text.as_ref().filter(|_| read) {
                            use_as_log(tape, event_idx, text, *keeps_text, &mut state.scratch_a);
                        }
                    }
                }
                CompiledOp::ParseKv { source } => {
                    if copy_source_bytes(tape, event_idx, source, &mut state.scratch_a) {
                        let read = parse_kv_into(tape, event_idx, &state.scratch_a) > 0;
                        body_text.note(source, &state.scratch_a, read);
                    }
                }
                CompiledOp::ParseCsv {
                    source,
                    headers,
                    delimiter,
                } => {
                    if copy_source_bytes(tape, event_idx, source, &mut state.scratch_a) {
                        let text = &state.scratch_a;
                        let read = parse_csv_into(tape, event_idx, text, headers, *delimiter) > 0;
                        body_text.note_by_position(source, &state.scratch_a, read);
                    }
                }
                CompiledOp::ParseSyslog { source } => {
                    if copy_source_bytes(tape, event_idx, source, &mut state.scratch_a) {
                        let before = field_len(tape, event_idx);
                        let read =
                            parse_syslog_into(tape, event_idx, &state.scratch_a, YEAR_FROM_CLOCK)
                                .is_ok_and(|n| n > 0)
                                || field_len(tape, event_idx) > before;
                        body_text.note_by_position(source, &state.scratch_a, read);
                    }
                }
                CompiledOp::ParseCef { source } => {
                    if copy_source_bytes(tape, event_idx, source, &mut state.scratch_a) {
                        let before = field_len(tape, event_idx);
                        let read = parse_cef_into(tape, event_idx, &state.scratch_a)
                            .is_ok_and(|n| n > 0)
                            || field_len(tape, event_idx) > before;
                        body_text.note_by_position(source, &state.scratch_a, read);
                    }
                }
                CompiledOp::ParseLeef { source } => {
                    if copy_source_bytes(tape, event_idx, source, &mut state.scratch_a) {
                        let before = field_len(tape, event_idx);
                        let read = parse_leef_into(tape, event_idx, &state.scratch_a)
                            .is_ok_and(|n| n > 0)
                            || field_len(tape, event_idx) > before;
                        body_text.note_by_position(source, &state.scratch_a, read);
                    }
                }
                CompiledOp::ParseXml { source } => {
                    if copy_source_bytes(tape, event_idx, source, &mut state.scratch_a) {
                        let before = field_len(tape, event_idx);
                        let read = parse_xml_into(tape, event_idx, &state.scratch_a)
                            .is_ok_and(|n| n > 0)
                            || field_len(tape, event_idx) > before;
                        body_text.note(source, &state.scratch_a, read);
                    }
                }
                CompiledOp::RegexExtract {
                    source,
                    regex_slot,
                    capture_slot,
                    fields,
                } => {
                    if copy_source_bytes(tape, event_idx, source, &mut state.scratch_a) {
                        let input = Input::new(&state.scratch_a);
                        let caps = &mut state.regex_captures[*capture_slot];
                        self.regexes[*regex_slot].search_captures_with(
                            &mut state.regex_caches[*regex_slot],
                            &input,
                            caps,
                        );
                        body_text.note_by_position(source, &state.scratch_a, caps.is_match());
                        if caps.is_match() {
                            for (idx, field_name) in fields.iter().enumerate() {
                                if let Some(span) = caps.get_group(idx + 1) {
                                    let val = &state.scratch_a[span.start..span.end];
                                    let _ = tape.set_str(event_idx, field_name, val);
                                }
                            }
                        }
                    }
                }
                CompiledOp::AutoTimestamp { field } => {
                    if copy_source_bytes(tape, event_idx, field, &mut state.scratch_a)
                        && let Some(ts) = time_of_text(&state.scratch_a)
                        && let Some(ev) = tape.event_mut(event_idx)
                    {
                        ev.timestamp_ns = ts;
                    }
                }
                CompiledOp::Set { field, value } => match value {
                    SetValueTemplate::Literal(lit) => {
                        set_event_or_field_str(tape, event_idx, field, lit);
                    }
                    SetValueTemplate::FieldRef(src) => {
                        if copy_source_bytes(tape, event_idx, src, &mut state.scratch_a)
                            || tape.get_str(event_idx, src).is_some()
                        {
                            set_event_or_field_str(tape, event_idx, field, &state.scratch_a);
                        }
                    }
                    SetValueTemplate::Mixed(parts, end) => {
                        state.scratch_b.clear();
                        for (text, src) in parts {
                            state.scratch_b.extend_from_slice(text);
                            if copy_source_bytes(tape, event_idx, src, &mut state.scratch_a) {
                                state.scratch_b.extend_from_slice(&state.scratch_a);
                            }
                        }
                        state.scratch_b.extend_from_slice(end);
                        set_event_or_field_str(tape, event_idx, field, &state.scratch_b);
                    }
                },
                CompiledOp::CopyField { from, to } => {
                    if copy_to_event(tape, event_idx, from, to, &mut state.scratch_a) {
                    } else if let Some(val) = tape.get_field(event_idx, from) {
                        let _ = tape.set_field(event_idx, to, val);
                    } else if copy_source_bytes(tape, event_idx, from, &mut state.scratch_a) {
                        set_event_or_field_str(tape, event_idx, to, &state.scratch_a);
                    }
                }
                CompiledOp::Rename { from, to } => {
                    if copy_to_event(tape, event_idx, from, to, &mut state.scratch_a) {
                        tape.drop_field(event_idx, from);
                    } else if tape.get_field(event_idx, from).is_some() || !is_of_event(from) {
                        tape.rename_field(event_idx, from, to);
                    } else if copy_source_bytes(tape, event_idx, from, &mut state.scratch_a) {
                        // (every log has a text, a service and a level, so they stay)
                        set_event_or_field_str(tape, event_idx, to, &state.scratch_a);
                    }
                }
                CompiledOp::DropFields(fields) => {
                    for f in fields {
                        let _ = tape.drop_field(event_idx, f);
                    }
                }
                CompiledOp::KeepFields(fields) => {
                    tape.keep_only_fields(event_idx, fields);
                }
                CompiledOp::Flatten { prefix, delimiter } => {
                    rekey_fields(
                        tape,
                        event_idx,
                        prefix,
                        b".",
                        delimiter,
                        &mut state.scratch_a,
                    );
                }
                CompiledOp::Unflatten { prefix, delimiter } => {
                    rekey_fields(
                        tape,
                        event_idx,
                        prefix,
                        delimiter,
                        b".",
                        &mut state.scratch_a,
                    );
                }
                CompiledOp::Truncate { field, max_bytes } => {
                    if is_body_alias(field) {
                        if copy_source_bytes(tape, event_idx, field, &mut state.scratch_a)
                            && state.scratch_a.len() > *max_bytes
                        {
                            let cut = utf8_floor_boundary(&state.scratch_a, *max_bytes);
                            tape.set_body(event_idx, &state.scratch_a[..cut]);
                        }
                    } else {
                        let _ = tape.truncate_field(event_idx, field, *max_bytes);
                    }
                }
                CompiledOp::SerializeJson {
                    target_field,
                    nested,
                } => {
                    if body_text.is_kept() && is_body_alias(target_field) {
                        continue;
                    }
                    state.scratch_a.clear();
                    if *nested {
                        tape.serialize_nested_json_into(event_idx, &mut state.scratch_a);
                    } else {
                        tape.serialize_json_into(event_idx, &mut state.scratch_a);
                    }
                    set_event_or_field_str(tape, event_idx, target_field, &state.scratch_a);
                }
                CompiledOp::SerializeKv { target_field } => {
                    if body_text.is_kept() && is_body_alias(target_field) {
                        continue;
                    }
                    state.scratch_a.clear();
                    tape.serialize_kv_into(event_idx, &mut state.scratch_a);
                    set_event_or_field_str(tape, event_idx, target_field, &state.scratch_a);
                }
                CompiledOp::DropEvent => {
                    if let Some(ev) = tape.event_mut(event_idx) {
                        ev.dropped = true;
                    }
                    return;
                }
                CompiledOp::Sample { rate, key_field } => {
                    if *rate > 1 {
                        let key = match resolve_event_value(tape, event_idx, key_field) {
                            _ if key_field.is_empty() => None,
                            Some(ResolvedVal::Str(s)) => Some(fnv1a_64(s)),
                            Some(ResolvedVal::Int(v)) => Some(fnv1a_64(v.to_string().as_bytes())),
                            Some(ResolvedVal::Float(v)) => Some(fnv1a_64(v.to_string().as_bytes())),
                            Some(ResolvedVal::Bool(v)) => Some(fnv1a_64(v.to_string().as_bytes())),
                            Some(ResolvedVal::Null) | None => None,
                        };
                        // (with its time, or a line that never changes is kept or dropped for good)
                        let choice = key.unwrap_or_else(|| {
                            tape.event(event_idx).map_or(0, |e| {
                                mix64(fnv1a_64(tape.slice(e.body)) ^ mix64(e.timestamp_ns))
                            })
                        });
                        if !choice.is_multiple_of(u64::from(*rate)) {
                            if let Some(ev) = tape.event_mut(event_idx) {
                                ev.dropped = true;
                            }
                            return;
                        }
                    }
                }
                CompiledOp::Suppress {
                    slot,
                    key_field,
                    window_ms,
                } => {
                    if copy_source_bytes(tape, event_idx, key_field, &mut state.scratch_a)
                        && lock(&state.memory.suppressors[*slot]).should_suppress(
                            route_idx,
                            &state.scratch_a,
                            now_ms,
                            *window_ms,
                        )
                    {
                        state.tally.suppressed += 1;
                        if let Some(ev) = tape.event_mut(event_idx) {
                            ev.dropped = true;
                        }
                        return;
                    }
                }
                CompiledOp::RedactPii => mask_event(tape, event_idx, state, pii),
                CompiledOp::EnrichCsv {
                    table,
                    match_field,
                    prefix,
                } => {
                    if let Some(reg) = lookups {
                        let _ = reg.enrich_csv(table, tape, event_idx, match_field, prefix);
                    }
                }
                CompiledOp::EnrichGeoIp { ip_field, prefix } => {
                    if let Some(reg) = lookups {
                        let _ = reg.enrich_geoip(tape, event_idx, ip_field, prefix);
                    }
                }
                CompiledOp::EnrichIoc { table, field } => {
                    if let Some(reg) = lookups {
                        let _ = reg.enrich_ioc(table, tape, event_idx, field);
                    }
                }
                CompiledOp::EnrichK8s {
                    ip_field,
                    pod_field,
                    namespace_field,
                    prefix,
                    include_labels,
                } => {
                    if let Some(reg) = lookups {
                        let _ = reg.enrich_k8s(
                            tape,
                            event_idx,
                            ip_field,
                            pod_field,
                            namespace_field,
                            prefix,
                            include_labels,
                        );
                    }
                }
                CompiledOp::EnrichCloudMeta { prefix } => {
                    if let Some(reg) = lookups {
                        let _ = reg.enrich_cloud_meta(tape, event_idx, prefix);
                    }
                }
                CompiledOp::EnrichRedis {
                    conn,
                    key_field,
                    prefix,
                } => {
                    if let Some(reg) = lookups {
                        let _ = reg.enrich_redis(conn, tape, event_idx, key_field, prefix, now_ms);
                    }
                }
                CompiledOp::EnrichHttp {
                    conn,
                    key_field,
                    prefix,
                } => {
                    if let Some(reg) = lookups {
                        let _ = reg.enrich_http(conn, tape, event_idx, key_field, prefix, now_ms);
                    }
                }
                CompiledOp::AggregateMetric {
                    slot,
                    value_field,
                    group_by,
                } => {
                    let is_count = self.metric_specs[*slot].kind == LogMetricKind::Counter;
                    let val = if value_field.is_empty() || is_count {
                        Some(1.0)
                    } else {
                        resolve_event_value(tape, event_idx, value_field).and_then(resolved_as_f64)
                    };
                    // (a log without the number adds nothing)
                    let Some(val) = val.filter(|val| val.is_finite()) else {
                        continue;
                    };
                    let mut mask = GroupMask::of(tape, event_idx, pii, &mut state.pii_cache);
                    lock(&state.memory.metric_aggs[*slot]).record(
                        tape,
                        event_idx,
                        group_by,
                        val,
                        &mut state.scratch_b,
                        &mut mask,
                    );
                    state.tally.metric_points += 1;
                }
                CompiledOp::NormalizeSchema(schema) => {
                    apply_schema_preset(tape, event_idx, *schema);
                }
                CompiledOp::Eval {
                    field, expr_slot, ..
                } => {
                    let val = self.compiled_exprs[*expr_slot].eval(tape, event_idx);
                    if is_of_event(field) || field == b"service.name" {
                        set_event_or_field_str(tape, event_idx, field, val.as_str().as_bytes());
                    } else {
                        val.to_field_value(tape, event_idx, field);
                    }
                }
                CompiledOp::Unwind {
                    field,
                    target,
                    max_items,
                } => {
                    let first_new = tape.len();
                    let max_items = (*max_items).min(1 + MAX_UNWOUND_EVENTS - state.unwound.len());
                    let has_direct_arr =
                        copy_source_bytes(tape, event_idx, field, &mut state.scratch_a)
                            && state.scratch_a.trim_ascii_start().starts_with(b"[");
                    if has_direct_arr {
                        apply_unwind_step(tape, event_idx, &state.scratch_a, target, max_items);
                    } else if let Some(arr_bytes) =
                        extract_json_array_from_body(tape, event_idx, field)
                    {
                        apply_unwind_step(tape, event_idx, &arr_bytes, target, max_items);
                    }
                    for event_idx in first_new..tape.len() {
                        state.unwound.push(Place {
                            event_idx,
                            route_idx,
                            op_idx,
                            is_copy,
                            body_text: *body_text,
                        });
                    }
                }
                CompiledOp::ParseAvro {
                    source,
                    schema_slot,
                } => {
                    if copy_source_bytes(tape, event_idx, source, &mut state.scratch_a) {
                        apply_parse_avro_step(
                            &self.avro_schemas[*schema_slot],
                            &state.scratch_a,
                            tape,
                            event_idx,
                        );
                        // Binary and base64 bodies hide their contents from the text scan.
                        body_text.note(source, &state.scratch_a, true);
                    }
                }
                CompiledOp::WindowAggregate { slot } => {
                    let mut mask = GroupMask::of(tape, event_idx, pii, &mut state.pii_cache);
                    lock(&state.memory.window_aggs[*slot]).record_masked(
                        tape,
                        event_idx,
                        now_ms,
                        &mut |name, value| mask.text(name.as_bytes(), value.as_bytes()),
                    );
                    state.tally.metric_points += 1;
                }
                CompiledOp::Correlate { slot } => {
                    let after = AfterStep {
                        route_idx,
                        op_idx,
                        is_copy,
                    };
                    let session = lock(&state.memory.correlators[*slot])
                        .ingest_at(tape, event_idx, now_ms, after);
                    if let Some(session) = session {
                        SessionCorrelator::write_session_to_tape(&session, tape, event_idx);
                    }
                }
            }
        }
    }
}

fn mask_event(
    tape: &mut EventTape,
    event_idx: usize,
    state: &mut PipelineVmState,
    pii: Option<&PiiFirewall>,
) {
    let Some(pii) = pii else {
        return;
    };
    if let Some(cache) = &mut state.pii_cache {
        let _ = pii.redact_event_tallied(tape, event_idx, cache);
    } else {
        let _ = pii.redact_event(tape, event_idx, &mut state.scratch_a);
    }
    if let Some(event) = tape.event_mut(event_idx) {
        event.masked = true;
    }
}

/// Masks what metrics from logs are grouped by, unless the log is masked already. The log itself
/// is masked after its last step.
struct GroupMask<'a>(Option<(&'a PiiFirewall, &'a mut PiiCache)>);

impl<'a> GroupMask<'a> {
    fn of(
        tape: &EventTape,
        event_idx: usize,
        pii: Option<&'a PiiFirewall>,
        cache: &'a mut Option<PiiCache>,
    ) -> Self {
        let is_masked = tape.event(event_idx).is_some_and(|event| event.masked);
        let pii = pii.filter(|pii| pii.is_enabled() && !is_masked);
        Self(pii.map(|pii| (pii, cache.get_or_insert_with(|| pii.new_cache()))))
    }

    /// The value to group by, which is empty if the field has to go.
    fn value<'v>(&mut self, name: &[u8], value: &'v [u8]) -> Cow<'v, [u8]> {
        let mut masked = Some(Cow::Borrowed(value));
        // (routes and tables go by the service name, so it is never masked)
        if let Some((pii, cache)) = &mut self.0
            && !matches!(name, b"service" | b"_service" | b"service.name")
        {
            // (it is counted when the log is masked)
            cache.uncounted(|cache| masked = pii.mask_field(name, value, cache));
        }
        masked.unwrap_or_default()
    }

    fn text(&mut self, name: &[u8], value: &[u8]) -> String {
        String::from_utf8_lossy(&self.value(name, value)).into_owned()
    }
}

fn extract_json_array_from_body(
    tape: &EventTape,
    event_idx: usize,
    field: &[u8],
) -> Option<Vec<u8>> {
    let key = std::str::from_utf8(field).ok()?;
    let ev = tape.event(event_idx)?;
    let body = tape.slice(ev.body).trim_ascii();
    if !body.starts_with(b"{") {
        return None;
    }
    let mut found = None;
    let _ = crate::sources::mini_json::for_each_object_field(body, |k, v| {
        if k == key && v.trim_ascii_start().starts_with(b"[") {
            found = Some(v.to_vec());
        }
    });
    found
}

fn apply_unwind_step(
    tape: &mut EventTape,
    event_idx: usize,
    raw_array: &[u8],
    target: &[u8],
    max_items: usize,
) {
    let items = unwind_json_array(raw_array, max_items);
    let Some((first, others)) = items.split_first() else {
        return;
    };
    set_event_or_field_str(tape, event_idx, target, first);
    for item in others {
        if let Some(new_idx) = tape.push_copy(event_idx) {
            set_event_or_field_str(tape, new_idx, target, item);
        }
    }
}

fn apply_parse_avro_step(schema: &AvroSchema, raw: &[u8], tape: &mut EventTape, event_idx: usize) {
    let candidate = parse_confluent_wire_header(raw).map_or(raw, |(_, body)| body);
    if schema.decode_into_tape(candidate, tape, event_idx).is_ok() {
        return;
    }
    if let Ok(text) = std::str::from_utf8(raw)
        && let Some(decoded) = decode_base64(text.trim())
    {
        let payload =
            parse_confluent_wire_header(&decoded).map_or(decoded.as_slice(), |(_, body)| body);
        let _ = schema.decode_into_tape(payload, tape, event_idx);
    }
}

/// Counts of one shard that are not in [`PipelineMetrics`] yet.
#[derive(Debug, Default)]
struct PipelineTally {
    events_in: u64,
    transformed: u64,
    dropped: u64,
    suppressed: u64,
    routes_matched: u64,
    metric_points: u64,
}

/// What `suppress`, `correlate` and the steps that make metrics remember. All cores share it, as each
/// of them gets only a part of the logs.
#[derive(Debug, Default)]
struct StepMemory {
    suppressors: Vec<Mutex<SuppressTable>>,
    metric_aggs: Vec<Mutex<LogMetricAggregator>>,
    window_aggs: Vec<Mutex<WindowAggregator>>,
    correlators: Vec<Mutex<SessionCorrelator>>,
}

impl StepMemory {
    fn of(engine: &PipelineEngine) -> Self {
        fn each<S: Clone, T>(specs: &[S], new: impl Fn(S) -> T) -> Vec<Mutex<T>> {
            let specs = specs.iter().cloned();
            specs.map(|spec| Mutex::new(new(spec))).collect()
        }
        let now_ns = crate::sources::unix_now_ns();
        Self {
            suppressors: each(&engine.suppress_caps, SuppressTable::new),
            metric_aggs: each(&engine.metric_specs, |spec| {
                LogMetricAggregator::new(spec, now_ns)
            }),
            window_aggs: each(&engine.window_specs, WindowAggregator::new),
            correlators: each(&engine.correlate_specs, SessionCorrelator::new),
        }
    }
}

fn lock<T>(shared: &Mutex<T>) -> MutexGuard<'_, T> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Reusable per-shard VM state eliminating all steady-state heap allocations.
pub struct PipelineVmState {
    pii_cache: Option<PiiCache>,
    log_shapes: LogShapeCache,
    /// The next log is of no known type.
    is_untyped: bool,
    tally: PipelineTally,
    regex_caches: Vec<MetaCache>,
    regex_captures: Vec<Captures>,
    scratch_a: Vec<u8>,
    scratch_b: Vec<u8>,
    memory: Arc<StepMemory>,
    /// The events that `unwind` made of the current one.
    unwound: Vec<Place>,
}

impl fmt::Debug for PipelineVmState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PipelineVmState")
            .field("has_pii_cache", &self.pii_cache.is_some())
            .field("regex_caches", &self.regex_caches.len())
            .finish_non_exhaustive()
    }
}

impl PipelineVmState {
    /// Allocate shard-local reusable caches & bounded aggregators for `engine`.
    pub fn new(engine: &PipelineEngine, pii: Option<&PiiFirewall>) -> Self {
        let regex_caches = engine.regexes.iter().map(MetaRegex::create_cache).collect();
        let regex_captures = engine
            .capture_regex_indices
            .iter()
            .map(|&idx| engine.regexes[idx].create_captures())
            .collect();
        Self {
            pii_cache: pii.map(PiiFirewall::new_cache),
            log_shapes: LogShapeCache::default(),
            is_untyped: false,
            tally: PipelineTally::default(),
            regex_caches,
            regex_captures,
            scratch_a: Vec::with_capacity(4096),
            scratch_b: Vec::with_capacity(1024),
            memory: Arc::clone(&engine.memory),
            unwound: Vec::new(),
        }
    }

    /// Count a log that no route and no type changes.
    pub(crate) const fn pass(&mut self) {
        self.is_untyped = false;
        self.tally.events_in += 1;
    }

    /// Mutable access to the per-worker log-type shape & plan cache.
    #[inline]
    pub(crate) const fn log_shapes_mut(&mut self) -> &mut LogShapeCache {
        &mut self.log_shapes
    }

    /// Whether the steps remember the same as those of `other`.
    pub(crate) fn has_memory_of(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.memory, &other.memory)
    }

    /// Flush all accumulated log-derived metrics and completed tumbling windows of all shards
    /// into an OTLP `ExportMetricsServiceRequest` protobuf wire payload (returns `None` when empty).
    pub fn flush_metrics_otlp(&mut self, now_unix_ns: u64) -> Option<Vec<u8>> {
        let mut req = Vec::new();
        let mut metric_entries = Vec::new();
        for agg in &self.memory.metric_aggs {
            lock(agg).encode_metric_into(now_unix_ns, &mut metric_entries);
        }
        if !metric_entries.is_empty() {
            let mut scope = Vec::new();
            append_len_field(1, b"hallow.pipeline", &mut scope);
            append_len_field(2, crate::VERSION.as_bytes(), &mut scope);

            let mut scope_metrics = Vec::with_capacity(metric_entries.len() + 48);
            append_len_field(1, &scope, &mut scope_metrics);
            scope_metrics.extend_from_slice(&metric_entries);

            let mut resource = Vec::new();
            append_otlp_kv_str(1, b"service.name", b"hallow", &mut resource);

            let mut rm = Vec::with_capacity(scope_metrics.len() + 64);
            append_len_field(1, &resource, &mut rm);
            append_len_field(2, &scope_metrics, &mut rm);
            append_len_field(1, &rm, &mut req);
        }

        let now_ms = now_unix_ns / 1_000_000;
        let mut ready_summaries = Vec::new();
        for wagg in &self.memory.window_aggs {
            ready_summaries.extend(lock(wagg).flush_ready(now_ms));
        }
        if let Some(win_req) = WindowAggregator::summaries_to_otlp_metrics(&ready_summaries) {
            req.extend_from_slice(&win_req);
        }

        if req.is_empty() { None } else { Some(req) }
    }

    /// Force-flush all open tumbling windows (e.g. during graceful drain or preview).
    pub fn flush_all_windows_otlp(&mut self) -> Option<Vec<u8>> {
        let mut all = Vec::new();
        for wagg in &self.memory.window_aggs {
            all.extend(lock(wagg).flush_all());
        }
        WindowAggregator::summaries_to_otlp_metrics(&all)
    }
}

// ============================================================================
// 5. Bounded Suppression Window & Metrics-from-Logs Aggregator
// ============================================================================

#[derive(Debug)]
struct SuppressTable {
    cap: usize,
    entries: HashMap<u64, u64>,
}

impl SuppressTable {
    fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            entries: HashMap::with_capacity(cap.min(4096)),
        }
    }

    /// A log can go through the same step in more than one route.
    fn should_suppress(
        &mut self,
        route_idx: usize,
        key: &[u8],
        now_ms: u64,
        window_ms: u64,
    ) -> bool {
        let hash = fnv1a_64(key) ^ mix64(route_idx as u64);
        if let Some(&last_ms) = self.entries.get(&hash)
            && now_ms.saturating_sub(last_ms) < window_ms
        {
            return true;
        }
        if self.entries.len() >= self.cap && !self.entries.contains_key(&hash) {
            self.entries
                .retain(|_, ts| now_ms.saturating_sub(*ts) < window_ms);
            if self.entries.len() >= self.cap {
                self.entries.clear();
            }
        }
        self.entries.insert(hash, now_ms);
        false
    }
}

#[derive(Debug, Clone)]
struct LogMetricPoint {
    labels: Vec<(String, String)>,
    count: u64,
    sum: f64,
    min: f64,
    max: f64,
    buckets: [u64; 14],
}

impl LogMetricPoint {
    fn new(labels: Vec<(String, String)>) -> Self {
        Self {
            labels,
            count: 0,
            sum: 0.0,
            min: f64::INFINITY,
            max: f64::NEG_INFINITY,
            buckets: [0; 14],
        }
    }

    fn observe(&mut self, val: f64) {
        self.count += 1;
        self.sum += val;
        if val < self.min {
            self.min = val;
        }
        if val > self.max {
            self.max = val;
        }
        let mut idx = DURATION_BOUNDS_MS.len();
        for (i, &bound) in DURATION_BOUNDS_MS.iter().enumerate() {
            if val <= bound {
                idx = i;
                break;
            }
        }
        self.buckets[idx] += 1;
    }
}

#[derive(Debug)]
struct LogMetricAggregator {
    spec: MetricSpec,
    window_start_ns: u64,
    series: HashMap<u64, LogMetricPoint>,
    overflow: Option<LogMetricPoint>,
}

impl LogMetricAggregator {
    fn new(spec: MetricSpec, window_start_ns: u64) -> Self {
        Self {
            spec,
            window_start_ns,
            series: HashMap::new(),
            overflow: None,
        }
    }

    fn record(
        &mut self,
        tape: &EventTape,
        event_idx: usize,
        group_by: &[Vec<u8>],
        value: f64,
        key_scratch: &mut Vec<u8>,
        mask: &mut GroupMask<'_>,
    ) {
        use std::io::Write as _;
        key_scratch.clear();
        for field in group_by {
            // (writing to a `Vec` does not fail)
            let _ = match resolve_event_value(tape, event_idx, field) {
                Some(ResolvedVal::Str(v)) => key_scratch.write_all(&mask.value(field, v)),
                Some(ResolvedVal::Int(v)) => write!(key_scratch, "{v}"),
                Some(ResolvedVal::Float(v)) => write!(key_scratch, "{v}"),
                Some(ResolvedVal::Bool(v)) => write!(key_scratch, "{v}"),
                Some(ResolvedVal::Null) | None => Ok(()),
            };
            key_scratch.push(0x1F);
        }
        let fp = fnv1a_64(key_scratch);
        if let Some(pt) = self.series.get_mut(&fp) {
            pt.observe(value);
            return;
        }
        if self.series.len() < self.spec.max_series {
            let mut labels = Vec::with_capacity(self.spec.group_by.len());
            for (name, field) in self.spec.group_by.iter().zip(group_by.iter()) {
                let val_str = match resolve_event_value(tape, event_idx, field) {
                    Some(ResolvedVal::Str(s)) => mask.text(field, s),
                    Some(ResolvedVal::Int(i)) => i.to_string(),
                    Some(ResolvedVal::Float(f)) => f.to_string(),
                    Some(ResolvedVal::Bool(b)) => b.to_string(),
                    _ => String::new(),
                };
                labels.push((name.clone(), val_str));
            }
            let mut pt = LogMetricPoint::new(labels);
            pt.observe(value);
            self.series.insert(fp, pt);
        } else {
            let ov = self.overflow.get_or_insert_with(|| {
                LogMetricPoint::new(vec![("__overflow__".to_owned(), "true".to_owned())])
            });
            ov.observe(value);
        }
    }

    fn encode_metric_into(&mut self, now_unix_ns: u64, scope_metrics_out: &mut Vec<u8>) {
        if self.series.is_empty() && self.overflow.is_none() {
            self.window_start_ns = now_unix_ns;
            return;
        }
        let start_ns = self.window_start_ns;
        self.window_start_ns = now_unix_ns;

        let mut dps = Vec::new();
        for (_, pt) in self.series.drain() {
            encode_log_metric_dp(self.spec.kind, &pt, start_ns, now_unix_ns, &mut dps);
        }
        if let Some(ov) = self.overflow.take() {
            encode_log_metric_dp(self.spec.kind, &ov, start_ns, now_unix_ns, &mut dps);
        }

        let mut metric = Vec::with_capacity(dps.len() + 64);
        append_len_field(1, self.spec.name.as_bytes(), &mut metric);
        match self.spec.kind {
            LogMetricKind::Counter | LogMetricKind::Sum => {
                let mut sum_msg = Vec::with_capacity(dps.len() + 8);
                sum_msg.extend_from_slice(&dps);
                encode_varint((2u64 << 3) | u64::from(WIRE_VARINT), &mut sum_msg);
                encode_varint(AGGREGATION_TEMPORALITY_DELTA, &mut sum_msg);
                encode_varint((3u64 << 3) | u64::from(WIRE_VARINT), &mut sum_msg);
                encode_varint(1, &mut sum_msg);
                append_len_field(7, &sum_msg, &mut metric);
            }
            LogMetricKind::Histogram => {
                let mut hist_msg = Vec::with_capacity(dps.len() + 4);
                hist_msg.extend_from_slice(&dps);
                encode_varint((2u64 << 3) | u64::from(WIRE_VARINT), &mut hist_msg);
                encode_varint(AGGREGATION_TEMPORALITY_DELTA, &mut hist_msg);
                append_len_field(9, &hist_msg, &mut metric);
            }
        }
        append_len_field(2, &metric, scope_metrics_out);
    }
}

fn encode_log_metric_dp(
    kind: LogMetricKind,
    pt: &LogMetricPoint,
    start_ns: u64,
    end_ns: u64,
    out: &mut Vec<u8>,
) {
    let mut dp = Vec::with_capacity(128);
    let attr_field = if kind == LogMetricKind::Histogram {
        9
    } else {
        7
    };
    for (k, v) in &pt.labels {
        append_otlp_kv_str(attr_field, k.as_bytes(), v.as_bytes(), &mut dp);
    }
    encode_varint((2u64 << 3) | u64::from(WIRE_I64), &mut dp);
    dp.extend_from_slice(&start_ns.to_le_bytes());
    encode_varint((3u64 << 3) | u64::from(WIRE_I64), &mut dp);
    dp.extend_from_slice(&end_ns.to_le_bytes());

    match kind {
        LogMetricKind::Counter => {
            // as_int (field 6, sfixed64)
            encode_varint((6u64 << 3) | u64::from(WIRE_I64), &mut dp);
            dp.extend_from_slice(&pt.count.to_le_bytes());
        }
        LogMetricKind::Sum => {
            // as_double (field 4, double)
            encode_varint((4u64 << 3) | u64::from(WIRE_I64), &mut dp);
            dp.extend_from_slice(&pt.sum.to_le_bytes());
        }
        LogMetricKind::Histogram => {
            encode_varint((4u64 << 3) | u64::from(WIRE_I64), &mut dp);
            dp.extend_from_slice(&pt.count.to_le_bytes());
            encode_varint((5u64 << 3) | u64::from(WIRE_I64), &mut dp);
            dp.extend_from_slice(&pt.sum.to_le_bytes());
            let mut bcounts = Vec::with_capacity(14 * 8);
            for &c in &pt.buckets {
                bcounts.extend_from_slice(&c.to_le_bytes());
            }
            append_len_field(6, &bcounts, &mut dp);
            let mut bounds = Vec::with_capacity(DURATION_BOUNDS_MS.len() * 8);
            for &b in &DURATION_BOUNDS_MS {
                bounds.extend_from_slice(&b.to_le_bytes());
            }
            append_len_field(7, &bounds, &mut dp);
            encode_varint((11u64 << 3) | u64::from(WIRE_I64), &mut dp);
            dp.extend_from_slice(&pt.min.to_le_bytes());
            encode_varint((12u64 << 3) | u64::from(WIRE_I64), &mut dp);
            dp.extend_from_slice(&pt.max.to_le_bytes());
        }
    }
    append_len_field(1, &dp, out);
}

fn append_otlp_kv_str(field_num: u32, key: &[u8], val: &[u8], out: &mut Vec<u8>) {
    let mut any_val = Vec::with_capacity(val.len() + 4);
    append_len_field(1, val, &mut any_val);
    let mut kv = Vec::with_capacity(key.len() + any_val.len() + 8);
    append_len_field(1, key, &mut kv);
    append_len_field(2, &any_val, &mut kv);
    append_len_field(field_num, &kv, out);
}

// ============================================================================
// 6. Enterprise Schema Normalization Presets (OCSF / ECS / Splunk CIM)
// ============================================================================

const OCSF_RENAMES: &[(&[u8], &[u8])] = &[
    (b"src_ip", b"src_endpoint.ip"),
    (b"client_ip", b"src_endpoint.ip"),
    (b"src", b"src_endpoint.ip"),
    (b"dst_ip", b"dst_endpoint.ip"),
    (b"dest_ip", b"dst_endpoint.ip"),
    (b"dst", b"dst_endpoint.ip"),
    (b"src_port", b"src_endpoint.port"),
    (b"spt", b"src_endpoint.port"),
    (b"dst_port", b"dst_endpoint.port"),
    (b"dpt", b"dst_endpoint.port"),
    (b"user", b"actor.user.name"),
    (b"suser", b"actor.user.name"),
    (b"username", b"actor.user.name"),
    (b"http.method", b"http_request.http_method"),
    (b"method", b"http_request.http_method"),
    (b"http.status", b"http_response.code"),
    (b"status", b"http_response.code"),
    (b"geo.country_iso", b"src_endpoint.location.country"),
    (b"geo.city", b"src_endpoint.location.city"),
    (b"threat.severity", b"finding_info.severity"),
];

const ECS_RENAMES: &[(&[u8], &[u8])] = &[
    (b"src_ip", b"source.ip"),
    (b"client_ip", b"source.ip"),
    (b"src", b"source.ip"),
    (b"dst_ip", b"destination.ip"),
    (b"dest_ip", b"destination.ip"),
    (b"dst", b"destination.ip"),
    (b"src_port", b"source.port"),
    (b"spt", b"source.port"),
    (b"dst_port", b"destination.port"),
    (b"dpt", b"destination.port"),
    (b"user", b"user.name"),
    (b"suser", b"user.name"),
    (b"username", b"user.name"),
    (b"http.method", b"http.request.method"),
    (b"method", b"http.request.method"),
    (b"http.status", b"http.response.status_code"),
    (b"status", b"http.response.status_code"),
    (b"geo.country_iso", b"source.geo.country_iso_code"),
    (b"geo.city", b"source.geo.city_name"),
    (b"threat.category", b"threat.indicator.type"),
];

const CIM_RENAMES: &[(&[u8], &[u8])] = &[
    (b"src_ip", b"src"),
    (b"client_ip", b"src"),
    (b"source.ip", b"src"),
    (b"dst", b"dest"),
    (b"dst_ip", b"dest"),
    (b"dest_ip", b"dest"),
    (b"destination.ip", b"dest"),
    (b"spt", b"src_port"),
    (b"dpt", b"dest_port"),
    (b"username", b"user"),
    (b"suser", b"user"),
    (b"user.name", b"user"),
    (b"http.method", b"http_method"),
    (b"method", b"http_method"),
    (b"http.status", b"status"),
    (b"geo.country_iso", b"src_country"),
    (b"threat.severity", b"severity"),
];

fn apply_schema_preset(tape: &mut EventTape, event_idx: usize, schema: NormalizationSchema) {
    let mappings = match schema {
        NormalizationSchema::Ocsf => OCSF_RENAMES,
        NormalizationSchema::Ecs => ECS_RENAMES,
        NormalizationSchema::Cim => CIM_RENAMES,
    };
    for &(from, to) in mappings {
        let _ = tape.rename_field(event_idx, from, to);
    }
    match schema {
        NormalizationSchema::Ocsf => {
            let _ = tape.set_str(event_idx, b"metadata.version", b"1.1.0");
            let _ = tape.set_str(event_idx, b"metadata.product.name", b"hallow");
        }
        NormalizationSchema::Ecs => {
            let _ = tape.set_str(event_idx, b"ecs.version", b"8.11.0");
        }
        NormalizationSchema::Cim => {
            let _ = tape.set_str(event_idx, b"cim.version", b"5.3");
        }
    }
}

// ============================================================================
// 7. Internal Zero-Alloc Helpers
// ============================================================================

#[inline]
fn is_body_alias(field: &[u8]) -> bool {
    field.is_empty() || field == b"body" || field == b"_raw"
}

/// Whether it is something that every log has, and not a field.
fn is_of_event(name: &[u8]) -> bool {
    is_body_alias(name) || matches!(name, b"service" | b"_service" | b"severity")
}

/// The field that tells where a log came from, such as `syslog`.
pub(crate) const SOURCE_FIELD: &[u8] = b"hallow.source";
/// The field with the name of the source, for those under `[sources.more]`, such as `dmz`.
pub(crate) const SOURCE_NAME_FIELD: &[u8] = b"hallow.source_name";

/// How many events `unwind` steps and routes with `copy` can make of one, which bounds one after
/// another.
const MAX_UNWOUND_EVENTS: usize = 4096;
/// How much memory the events made of one may take.
const MAX_UNWOUND_BYTES: usize = 64 * 1024 * 1024;
static UNWIND_LOG: RateLimitedLog = RateLimitedLog::new();

/// Which step an event is at.
#[derive(Clone, Copy)]
struct Place {
    event_idx: usize,
    route_idx: usize,
    op_idx: usize,
    /// It is a copy for this route, and no route after it takes it.
    is_copy: bool,
    body_text: BodyText,
}

impl Place {
    const fn start_of(event_idx: usize) -> Self {
        Self {
            event_idx,
            route_idx: 0,
            op_idx: 0,
            is_copy: false,
            body_text: BodyText::Untouched,
        }
    }
}

/// Copy an event for the route it is at, which takes the copy when the other routes are done.
#[cold]
fn copy_for_route(tape: &mut EventTape, at: Place, state: &mut PipelineVmState) {
    if state.unwound.len() < MAX_UNWOUND_EVENTS
        && let Some(event_idx) = tape.push_copy(at.event_idx)
    {
        // (the log itself goes to the outputs of the routes before)
        if let Some(copy) = tape.event_mut(event_idx) {
            copy.outputs = 0;
        }
        state.unwound.push(Place {
            event_idx,
            is_copy: true,
            ..at
        });
        return;
    }
    state.tally.dropped += 1;
    UNWIND_LOG.emit(
        LogLevel::Warn,
        "too_many_copies",
        &[(
            "message",
            "one log became more than 4,096, and routes with copy = true did not get the rest",
        )],
    );
}

/// Whether the steps so far got any fields out of the body. While it is `Unread` or
/// `Unnamed`, `serialize_*` leaves the text alone instead of replacing it with an empty record.
#[derive(Clone, Copy, PartialEq, Eq)]
enum BodyText {
    Untouched,
    /// Not parsed yet, and a step has copied the body into a field.
    Copied,
    Unread,
    /// Unread, and a later step may use a field name that the text does not spell out.
    Unnamed,
    Read,
}

impl BodyText {
    fn is_kept(self) -> bool {
        matches!(self, Self::Unread | Self::Unnamed)
    }

    /// Stops keeping the text once a step writes the body, or removes or rewrites a field that
    /// the text mentions.
    fn step(&mut self, op: &CompiledOp, text: &[u8]) {
        let unnamed = matches!(self, Self::Copied | Self::Unnamed);
        let touches = |field: &[u8]| unnamed || (*self == Self::Unread && names_field(text, field));
        let writes = |field: &[u8]| is_body_alias(field) || touches(field);
        let (changed, unnamed) = match op {
            CompiledOp::KeepFields(_) => (*self != Self::Untouched, false),
            CompiledOp::DropFields(fields) => (fields.iter().any(|f| touches(f)), false),
            CompiledOp::Truncate { field, .. } => (touches(field), false),
            CompiledOp::Unwind { field, target, .. } => (
                writes(target) || is_body_alias(field) || names_field(text, field),
                false,
            ),
            CompiledOp::Set { field, value } => (
                writes(field),
                matches!(value, SetValueTemplate::FieldRef(from) if is_body_alias(from)),
            ),
            CompiledOp::CopyField { from, to } => (writes(to), is_body_alias(from)),
            CompiledOp::Eval {
                field, reads_body, ..
            } => (writes(field), *reads_body),
            CompiledOp::Rename { to, .. } if is_body_alias(to) => (true, false),
            CompiledOp::Rename { .. }
            | CompiledOp::NormalizeSchema(_)
            | CompiledOp::Flatten { .. }
            | CompiledOp::Unflatten { .. } => (false, self.is_kept()),
            _ => (false, false),
        };
        if changed {
            *self = Self::Read;
        } else if unnamed {
            *self = match *self {
                Self::Untouched | Self::Copied => Self::Copied,
                Self::Read => Self::Read,
                Self::Unread | Self::Unnamed => Self::Unnamed,
            };
        }
    }

    /// Broken JSON or XML counts as read: its fields may hold what a later step removes, and
    /// its escapes can hide personal data from the text scan.
    fn note(&mut self, source: &[u8], input: &[u8], got_fields: bool) {
        let read = got_fields
            || (is_body_alias(source)
                && (input.trim_ascii().is_empty()
                    || is_json_like(input)
                    || is_xml_like(input)
                    || has_escapes(input)));
        if read {
            *self = Self::Read;
        } else if is_body_alias(source) {
            *self = match *self {
                Self::Untouched => Self::Unread,
                Self::Copied => Self::Unnamed,
                kept => kept,
            };
        }
    }

    /// For parsers whose field names come from the config or the format, not from the text.
    fn note_by_position(&mut self, source: &[u8], input: &[u8], got_fields: bool) {
        self.note(source, input, got_fields);
        if *self == Self::Unread && is_body_alias(source) {
            *self = Self::Unnamed;
        }
    }
}

/// A syslog priority such as `<34>` is not XML.
fn is_xml_like(input: &[u8]) -> bool {
    matches!(input.trim_ascii_start(), [b'<', c, ..] if c.is_ascii_alphabetic() || matches!(c, b'?' | b'!' | b'_'))
}

fn is_json_like(input: &[u8]) -> bool {
    let text = input.trim_ascii_start();
    let array = text
        .strip_prefix(b"[")
        .is_some_and(|rest| matches!(rest.trim_ascii_start().first(), Some(b'{' | b'[' | b'"')));
    array || text.starts_with(b"{")
}

/// Characters written as `\u0040`, `\x40`, `&#64;` or `%40`. A path like `C:\users` has none.
/// `%40` is the only link escape that counts: it hides the @ of an email address.
fn has_escapes(text: &[u8]) -> bool {
    let hex = |s: &[u8], n: usize| s.len() >= n && s[..n].iter().all(u8::is_ascii_hexdigit);
    memchr::memchr3_iter(b'\\', b'&', b'%', text).any(|i| match &text[i..] {
        [b'\\', b'u', b'{', ..] | [b'%', b'4', b'0', ..] => true,
        [b'\\', b'u' | b'U', rest @ ..] => hex(rest, 4),
        [b'\\', b'x' | b'X', rest @ ..] => hex(rest, 2),
        [b'&', b'#', c, ..] => c.is_ascii_digit() || matches!(c, b'x' | b'X'),
        rest => rest.starts_with(b"&commat;"),
    })
}

fn field_len(tape: &EventTape, event_idx: usize) -> u32 {
    tape.event(event_idx).map_or(0, |e| e.field_len)
}

/// Looks for the last part of the field's path that is a name, so `tokens.0` looks for `tokens`.
fn names_field(text: &[u8], field: &[u8]) -> bool {
    if field.contains(&b'*') {
        return true;
    }
    let name = field
        .rsplit(|b| matches!(b, b'.' | b'[' | b']'))
        .map(|part| part.strip_prefix(b"@").unwrap_or(part))
        .find(|part| !part.iter().all(u8::is_ascii_digit));
    let Some(name) = name else { return true };
    let in_word = |b: Option<&u8>| b.is_some_and(u8::is_ascii_alphanumeric);
    text.windows(name.len()).enumerate().any(|(i, w)| {
        w.eq_ignore_ascii_case(name)
            && !in_word(text[..i].last())
            && !in_word(text.get(i + name.len()))
    })
}

fn copy_source_bytes(tape: &EventTape, event_idx: usize, source: &[u8], dst: &mut Vec<u8>) -> bool {
    dst.clear();
    let slice = if is_body_alias(source) {
        tape.event(event_idx).map(|e| tape.slice(e.body))
    } else if source == b"service" || source == b"_service" {
        tape.event(event_idx).map(|e| tape.slice(e.service))
    } else {
        let came_from = tape.event(event_idx);
        let came_from = came_from.and_then(|event| tape.source_part(event, source));
        came_from.or_else(|| tape.get_str(event_idx, source))
    };
    if let Some(text) = slice {
        dst.extend_from_slice(text);
    } else {
        let text = match tape.get_field(event_idx, source) {
            Some(FieldValue::Int(number)) => number.to_string(),
            Some(FieldValue::Float(number)) => number.to_string(),
            Some(FieldValue::Bool(yes)) => yes.to_string(),
            None if source == b"severity" => {
                let event = tape.event(event_idx).copied().unwrap_or_default();
                let usual = severity_num_to_text(event.severity).as_bytes();
                let text = tape.severity_text(&event, event.severity, usual);
                String::from_utf8_lossy(text).into_owned()
            }
            _ => String::new(),
        };
        dst.extend_from_slice(text.as_bytes());
    }
    !dst.is_empty()
}

fn set_event_or_field_str(tape: &mut EventTape, event_idx: usize, field: &[u8], val: &[u8]) {
    if !set_of_event(tape, event_idx, field, val) {
        let _ = tape.set_str(event_idx, field, val);
    }
}

/// Set the text, the service or the severity of a log, if `name` is one of them.
fn set_of_event(tape: &mut EventTape, event_idx: usize, name: &[u8], value: &[u8]) -> bool {
    match name {
        b"service" | b"_service" => tape.set_service(event_idx, value),
        b"severity" => {
            let Some(severity) = severity_in(value) else {
                return false;
            };
            let text = if value[0].is_ascii_digit() {
                b""
            } else {
                value
            };
            tape.set_severity(event_idx, severity, text);
        }
        _ if is_body_alias(name) => tape.set_body(event_idx, value),
        _ => return false,
    }
    true
}

/// `warn` or an OTLP number such as `13`.
fn severity_in(value: &[u8]) -> Option<u8> {
    let text = std::str::from_utf8(value).ok()?;
    let number = text.parse().ok().filter(|number| (1..=24).contains(number));
    number.or_else(|| severity_named(text))
}

/// Copy a field to the text, the service or the severity of its log, if `to` is one of them.
fn copy_to_event(
    tape: &mut EventTape,
    event_idx: usize,
    from: &[u8],
    to: &[u8],
    scratch: &mut Vec<u8>,
) -> bool {
    !to.is_empty()
        && is_of_event(to)
        && copy_source_bytes(tape, event_idx, from, scratch)
        && set_of_event(tape, event_idx, to, scratch)
}

/// The names that programs give the time of a log.
const TIMES: [&str; 5] = ["@timestamp", "timestamp", "time", "date", "ts"];

/// When a log happened, as its text says: a time, a line with one, or a JSON object.
fn time_of_text(text: &[u8]) -> Option<u64> {
    let mut names = TIMES.iter().filter(|_| text.starts_with(b"{"));
    let of_json = names.find_map(|name| {
        let value = resolve_json_raw(text, name)?;
        let value = value.strip_prefix(b"\"").unwrap_or(value);
        time_in(value.strip_suffix(b"\"").unwrap_or(value))
    });
    of_json.or_else(|| find_timestamp_ns(text, YEAR_FROM_CLOCK))
}

/// Take the text, the severity, the time and the service of a log from its fields, by the names that
/// programs give them. The text and `@timestamp` are no fields any more. With the name of the text, all
/// the others stay as they are.
fn use_as_log(
    tape: &mut EventTape,
    event_idx: usize,
    text_name: &[u8],
    keeps_text: bool,
    scratch: &mut Vec<u8>,
) {
    const SERVICES: [&str; 3] = ["service.name", "service", "service_name"];
    let value_of = |tape: &EventTape, name: &[u8]| tape.get_field(event_idx, name);
    let text_of = |tape: &EventTape, name: &[u8]| match value_of(tape, name)? {
        FieldValue::Str(text) if !text.is_empty() => Some(text),
        _ => None,
    };
    let has_usual_name = text_name.is_empty();
    let text = if has_usual_name {
        let mut texts = TEXTS.iter().map(|name| name.as_bytes());
        texts.find_map(|name| Some((name, text_of(tape, name)?)))
    } else {
        text_of(tape, text_name).map(|text| (text_name, text))
    };
    let service = SERVICES
        .iter()
        .find_map(|name| text_of(tape, name.as_bytes()));
    let severity = SEVERITIES
        .iter()
        .find_map(|name| match value_of(tape, name.as_bytes())? {
            FieldValue::Str(text) => Some((severity_named(tape.str_slice(text)?)?, text)),
            FieldValue::Int(level) => Some((severity_of_level(level)?, ByteRange::EMPTY)),
            _ => None,
        });
    let time = TIMES.iter().find_map(|name| {
        copy_source_bytes(tape, event_idx, name.as_bytes(), scratch);
        time_in(scratch)
    });
    if let Some(event) = tape.event_mut(event_idx) {
        let otherwise = if keeps_text {
            event.body
        } else {
            ByteRange::EMPTY
        };
        event.body = text.map_or(otherwise, |(_, text)| text);
        event.service = service.unwrap_or(event.service);
        (event.severity, event.severity_text) =
            severity.unwrap_or((event.severity, event.severity_text));
        event.timestamp_ns = time.unwrap_or(event.timestamp_ns);
    }
    if let Some((name, _)) = text {
        tape.drop_field(event_idx, name);
    }
    if time.is_some() && has_usual_name {
        tape.drop_field(event_idx, b"@timestamp");
    }
}

fn rekey_fields(
    tape: &mut EventTape,
    event_idx: usize,
    prefix: &[u8],
    from_sep: &[u8],
    to_sep: &[u8],
    scratch: &mut Vec<u8>,
) {
    if from_sep.is_empty() || to_sep.is_empty() || from_sep == to_sep {
        return;
    }
    let Some(ev) = tape.event(event_idx).copied() else {
        return;
    };
    let count = ev.field_len as usize;
    let mut old_key = [0u8; MAX_KEY_BYTES];
    for offset in 0..count {
        let Some(field) = tape.raw_fields(event_idx).get(offset).copied() else {
            continue;
        };
        if !field.active {
            continue;
        }
        let kslice = tape.slice(field.key);
        if !prefix.is_empty() && !kslice.starts_with(prefix) {
            continue;
        }
        if !contains_subslice(kslice, from_sep) {
            continue;
        }
        let klen = kslice.len().min(MAX_KEY_BYTES);
        old_key[..klen].copy_from_slice(&kslice[..klen]);

        scratch.clear();
        let mut i = 0;
        while i < klen {
            if old_key[i..klen].starts_with(from_sep) {
                scratch.extend_from_slice(to_sep);
                i += from_sep.len();
            } else {
                scratch.push(old_key[i]);
                i += 1;
            }
        }
        if scratch.len() <= MAX_KEY_BYTES {
            let _ = tape.rename_field(event_idx, &old_key[..klen], scratch);
        }
    }
}

pub(crate) fn utf8_floor_boundary(s: &[u8], max_bytes: usize) -> usize {
    if max_bytes >= s.len() {
        return s.len();
    }
    let mut cut = max_bytes;
    while cut > 0 && (s[cut] & 0xC0) == 0x80 {
        cut -= 1;
    }
    cut
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[inline]
fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xCBF2_9CE4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lookup::{CsvLookupConfig, IocLookupConfig, LookupsConfig};
    use crate::pii::{PiiAction, PiiConfig};
    use crate::tape::EventKind;
    use std::fs;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn full_cribl_parity_pipeline_json_pii_csv_ioc_ocsf_metrics_and_serialize() {
        let dir = std::env::temp_dir().join(format!("hallow-pipe-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let csv_p = dir.join("hosts.csv");
        let ioc_p = dir.join("ioc.csv");
        let pods_p = dir.join("pods.json");
        fs::write(&csv_p, b"host,team\nweb-01,payments\n").unwrap();
        fs::write(&ioc_p, b"198.51.100.0/24,critical,c2\n").unwrap();
        fs::write(
            &pods_p,
            br#"{"items":[{"metadata":{"name":"web-01","namespace":"prod","uid":"uid-w1","labels":{"tier":"frontend"}},"spec":{"nodeName":"node-a"},"status":{"podIP":"10.0.0.42"}}]}"#,
        )
        .unwrap();

        let lookups = LookupRegistry::load(&LookupsConfig {
            csv: vec![CsvLookupConfig {
                name: "hosts".to_owned(),
                path: csv_p.display().to_string(),
                key_column: "host".to_owned(),
                delimiter: ',',
            }],
            ioc: vec![IocLookupConfig {
                name: "threat".to_owned(),
                path: ioc_p.display().to_string(),
            }],
            k8s: crate::k8s_enrich::K8sEnrichConfig {
                enabled: true,
                static_pods_path: pods_p.display().to_string(),
                ..crate::k8s_enrich::K8sEnrichConfig::default()
            },
            cloud_meta: crate::k8s_enrich::CloudMetaConfig {
                enabled: true,
                provider: "aws".to_owned(),
                static_region: "us-west-2".to_owned(),
                static_instance_id: "i-pipe01".to_owned(),
                ..crate::k8s_enrich::CloudMetaConfig::default()
            },
            ..LookupsConfig::default()
        })
        .unwrap();

        let pii_cfg = PiiConfig {
            enabled: true,
            default_action: PiiAction::Mask,
            mask_keep_last: 4,
            ..PiiConfig::default()
        };
        let pii = PiiFirewall::compile(&pii_cfg).unwrap();

        let cfg: PipelinesConfig = toml::from_str(
            r#"
            enabled = true

            [[routes]]
            name = "security-json"
            filter = 'service == "edge-gw" && (severity >= 9 || body contains "login") && !(body ~= "^DEBUG")'
            pipeline = "sec-norm"
            output = "siem-ocsf"
            final_route = true

            [[pipelines]]
            name = "sec-norm"
            steps = [
              { type = "parse_json" },
              { type = "auto_timestamp", field = "ts" },
              { type = "redact_pii" },
              { type = "enrich_csv", table = "hosts", match_field = "host", prefix = "asset." },
              { type = "enrich_ioc", table = "threat", field = "src_ip" },
              { type = "enrich_k8s", pod_field = "host", include_labels = ["tier"] },
              { type = "enrich_cloud_meta" },
              { type = "set", field = "env", value = "prod" },
              { type = "set", field = "copied_host", value = "${host}" },
              { type = "copy_field", from = "status", to = "raw_status" },
              { type = "rename", from = "asset.team", to = "owner_team" },
              { type = "drop_fields", fields = ["debug_blob"] },
              { type = "truncate", field = "note", max_bytes = 5 },
              { type = "aggregate_metric", metric_name = "hallow_edge_latency_ms", kind = "histogram", value_field = "latency_ms", group_by = ["host"] },
              { type = "aggregate_metric", metric_name = "hallow_edge_events_total", kind = "counter", group_by = ["owner_team"] },
              { type = "aggregate_metric", metric_name = "hallow_edge_bytes_total", kind = "sum", value_field = "bytes", group_by = ["host"] },
              { type = "normalize_schema", schema = "ocsf" },
              { type = "serialize_json", target_field = "serialized" }
            ]
            "#,
        )
        .unwrap();

        let engine = PipelineEngine::compile(&cfg).unwrap();
        assert!(engine.is_enabled());
        let mut state = PipelineVmState::new(&engine, Some(&pii));

        let mut tape = EventTape::default();
        let body = br#"{"ts":"2026-05-01T12:00:00Z","host":"web-01","src_ip":"198.51.100.7","user":"alice@corp.com","status":200,"latency_ms":42.5,"bytes":512,"debug_blob":"dropme","note":"hello world"}"#;
        let ev = tape.push_event(EventKind::Log, 0, 9, b"edge-gw", body);

        let out =
            engine.execute_event(&mut tape, ev, &mut state, Some(&pii), Some(&lookups), 1_000);
        assert!(!out.dropped);
        assert!(out.matched_any_route);
        assert_eq!(
            engine.output_name(out.output_idx.unwrap()),
            Some("siem-ocsf")
        );

        assert!(tape.event(ev).unwrap().timestamp_ns > 0);
        assert_eq!(
            tape.get_str(ev, b"owner_team"),
            Some(b"payments".as_slice())
        );
        assert_eq!(tape.get_str(ev, b"k8s.namespace"), Some(b"prod".as_slice()));
        assert_eq!(
            tape.get_str(ev, b"k8s.label.tier"),
            Some(b"frontend".as_slice())
        );
        assert_eq!(
            tape.get_str(ev, b"cloud.region"),
            Some(b"us-west-2".as_slice())
        );
        assert_eq!(tape.get_str(ev, b"env"), Some(b"prod".as_slice()));
        assert_eq!(tape.get_str(ev, b"copied_host"), Some(b"web-01".as_slice()));
        assert_eq!(
            tape.get_field(ev, b"raw_status"),
            Some(FieldValue::Int(200))
        );
        assert_eq!(tape.get_field(ev, b"debug_blob"), None);
        assert_eq!(tape.get_str(ev, b"note"), Some(b"hello".as_slice()));
        // OCSF normalized + PII redacted email
        assert_eq!(
            tape.get_str(ev, b"src_endpoint.ip"),
            Some(b"198.51.100.7".as_slice())
        );
        assert_eq!(
            tape.get_field(ev, b"http_response.code"),
            Some(FieldValue::Int(200))
        );
        assert_eq!(
            tape.get_str(ev, b"finding_info.severity"),
            Some(b"critical".as_slice())
        );
        assert_eq!(
            tape.get_str(ev, b"metadata.product.name"),
            Some(b"hallow".as_slice())
        );
        let redacted_user =
            std::str::from_utf8(tape.get_str(ev, b"actor.user.name").unwrap()).unwrap();
        assert!(!redacted_user.contains("alice"));
        assert!(tape.get_str(ev, b"serialized").unwrap().starts_with(b"{"));

        // Flush log-derived metrics OTLP wire payload (histogram + counter + sum)
        let otlp_metrics = state.flush_metrics_otlp(1_700_000_000_000_000_000).unwrap();
        assert!(!otlp_metrics.is_empty());
        assert!(
            otlp_metrics
                .windows(b"hallow_edge_latency_ms".len())
                .any(|w| w == b"hallow_edge_latency_ms")
        );
        assert!(
            otlp_metrics
                .windows(b"hallow_edge_events_total".len())
                .any(|w| w == b"hallow_edge_events_total")
        );
        assert!(
            otlp_metrics
                .windows(b"hallow_edge_bytes_total".len())
                .any(|w| w == b"hallow_edge_bytes_total")
        );
        assert!(
            state
                .flush_metrics_otlp(1_700_000_001_000_000_000)
                .is_none()
        );

        let mut prom = String::new();
        engine.metrics().render_prometheus(&mut prom);
        assert!(prom.contains("hallow_pipeline_events_in_total 1"));
        assert!(prom.contains("hallow_pipeline_metric_points_total 3"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn parsers_regex_extract_flatten_unflatten_ecs_cim_and_kv_serialize() {
        let cfg: PipelinesConfig = toml::from_str(
            r#"
            enabled = true

            [[routes]]
            name = "syslog-ecs"
            filter = 'service == "syslog" && exists(body)'
            pipeline = "p-syslog"
            final_route = true

            [[routes]]
            name = "cef-cim"
            filter = 'body starts_with "CEF:"'
            pipeline = "p-cef"
            final_route = true

            [[routes]]
            name = "leef"
            filter = 'body starts_with "LEEF:"'
            pipeline = "p-leef"

            [[routes]]
            name = "xml"
            filter = 'body starts_with "<"'
            pipeline = "p-xml"

            [[routes]]
            name = "csv-kv"
            filter = 'service == "csv-svc"'
            pipeline = "p-csv"

            [[pipelines]]
            name = "p-syslog"
            steps = [
              { type = "parse_syslog" },
              { type = "regex_extract", source = "body", pattern = "user=([a-z]+) ip=([0-9.]+)", fields = ["user", "src_ip"] },
              { type = "normalize_schema", schema = "ecs" },
              { type = "flatten", prefix = "source.", delimiter = "_" },
              { type = "unflatten", prefix = "source_", delimiter = "_" },
              { type = "keep_fields", fields = ["source.ip", "user.name", "ecs.version"] },
              { type = "serialize_kv" }
            ]

            [[pipelines]]
            name = "p-cef"
            steps = [
              { type = "parse_cef" },
              { type = "normalize_schema", schema = "cim" }
            ]

            [[pipelines]]
            name = "p-leef"
            steps = [ { type = "parse_leef" } ]

            [[pipelines]]
            name = "p-xml"
            steps = [ { type = "parse_xml" } ]

            [[pipelines]]
            name = "p-csv"
            steps = [
              { type = "parse_csv", headers = ["host", "extra"], delimiter = "," },
              { type = "parse_kv", source = "extra" }
            ]
            "#,
        )
        .unwrap();

        let engine = PipelineEngine::compile(&cfg).unwrap();
        let mut state = PipelineVmState::new(&engine, None);
        let mut tape = EventTape::default();

        // 1. Syslog + regex extract + ECS + flatten/unflatten + keep_fields + serialize_kv
        let e1 = tape.push_event(
            EventKind::Log,
            0,
            9,
            b"syslog",
            b"<134>1 2026-05-01T00:00:00Z fw1 sshd 99 - - user=root ip=10.1.2.3",
        );
        engine.execute_event(&mut tape, e1, &mut state, None, None, 100);
        assert_eq!(tape.get_str(e1, b"source.ip"), Some(b"10.1.2.3".as_slice()));
        assert_eq!(tape.get_str(e1, b"user.name"), Some(b"root".as_slice()));
        assert_eq!(tape.get_str(e1, b"ecs.version"), Some(b"8.11.0".as_slice()));
        assert!(contains_subslice(
            tape.slice(tape.event(e1).unwrap().body),
            b"source.ip=10.1.2.3"
        ));

        // 2. CEF + CIM
        let e2 = tape.push_event(
            EventKind::Log,
            0,
            9,
            b"fw",
            b"CEF:0|PAN|Firewall|10.1|100|Block|8|src=10.0.0.1 dst=10.0.0.2 spt=1234 dpt=443 suser=bob",
        );
        engine.execute_event(&mut tape, e2, &mut state, None, None, 100);
        assert_eq!(tape.get_str(e2, b"src"), Some(b"10.0.0.1".as_slice()));
        assert_eq!(tape.get_str(e2, b"dest"), Some(b"10.0.0.2".as_slice()));
        assert_eq!(tape.get_str(e2, b"user"), Some(b"bob".as_slice()));
        assert_eq!(tape.get_str(e2, b"cim.version"), Some(b"5.3".as_slice()));

        // 3. LEEF
        let e3 = tape.push_event(
            EventKind::Log,
            0,
            9,
            b"qradar",
            b"LEEF:1.0|IBM|Guardium|11.0|SQL|usrName=admin\tsrc=1.2.3.4",
        );
        engine.execute_event(&mut tape, e3, &mut state, None, None, 100);
        assert_eq!(tape.get_str(e3, b"usrName"), Some(b"admin".as_slice()));

        // 4. XML
        let e4 = tape.push_event(
            EventKind::Log,
            0,
            9,
            b"win",
            b"<Event><ID>4625</ID></Event>",
        );
        engine.execute_event(&mut tape, e4, &mut state, None, None, 100);
        assert_eq!(tape.get_str(e4, b"Event.ID"), Some(b"4625".as_slice()));

        // 5. CSV + nested KV parse
        let e5 = tape.push_event(
            EventKind::Log,
            0,
            9,
            b"csv-svc",
            b"web01,region=us-east tier=1",
        );
        engine.execute_event(&mut tape, e5, &mut state, None, None, 100);
        assert_eq!(tape.get_str(e5, b"host"), Some(b"web01".as_slice()));
        assert_eq!(tape.get_str(e5, b"region"), Some(b"us-east".as_slice()));
    }

    #[test]
    fn filtering_drop_sampling_suppression_overflow_and_compiler_validation() {
        let cfg: PipelinesConfig = toml::from_str(
            r#"
            enabled = true

            [[routes]]
            name = "drop-noise"
            filter = 'service == "noise" || severity < 5'
            pipeline = "dropper"

            [[routes]]
            name = "gate-and-suppress"
            filter = 'service != "noise" && severity <= 20 && severity > 0'
            pipeline = "guard"
            final_route = false

            [[routes]]
            name = "sampler"
            filter = 'true'
            pipeline = "sample-pipe"

            [[pipelines]]
            name = "dropper"
            steps = [ { type = "drop_event" } ]

            [[pipelines]]
            name = "guard"
            steps = [
              { type = "filter", expr = 'body != "skip_me"', drop_on_false = true },
              { type = "suppress", key_field = "body", window_ms = 5000, max_keys = 2 },
              { type = "truncate", field = "body", max_bytes = 6 },
              { type = "aggregate_metric", metric_name = "capped", kind = "counter", group_by = ["service"], max_series = 1 }
            ]

            [[pipelines]]
            name = "sample-pipe"
            steps = [ { type = "sample", rate = 1000, key_field = "service" } ]
            "#,
        )
        .unwrap();

        let engine = PipelineEngine::compile(&cfg).unwrap();
        let mut state = PipelineVmState::new(&engine, None);
        let mut tape = EventTape::default();

        // Explicit DropEvent
        let d1 = tape.push_event(EventKind::Log, 0, 9, b"noise", b"bye");
        assert!(
            engine
                .execute_event(&mut tape, d1, &mut state, None, None, 100)
                .dropped
        );

        // Filter drop_on_false
        let d2 = tape.push_event(EventKind::Log, 0, 9, b"api", b"skip_me");
        assert!(
            engine
                .execute_event(&mut tape, d2, &mut state, None, None, 100)
                .dropped
        );

        // Suppression: first passes guard, second within 5s is suppressed, after 5s passes again!
        let s1 = tape.push_event(EventKind::Log, 0, 9, b"api", b"dup-alert-body");
        let _ = engine.execute_event(&mut tape, s1, &mut state, None, None, 1_000);
        assert_eq!(tape.slice(tape.event(s1).unwrap().body), b"dup-al");

        let s2 = tape.push_event(EventKind::Log, 0, 9, b"api", b"dup-alert-body");
        assert!(
            engine
                .execute_event(&mut tape, s2, &mut state, None, None, 2_000)
                .dropped
        );
        assert_eq!(
            engine.metrics().events_suppressed.load(Ordering::Relaxed),
            1
        );

        // Eviction / overflow on suppress (max_keys=2) & metric max_series=1
        for (i, svc) in [(b"s1".as_slice()), b"s2", b"s3"].into_iter().enumerate() {
            let e = tape.push_event(EventKind::Log, 0, 9, svc, format!("uniq-{i}").as_bytes());
            let _ = engine.execute_event(&mut tape, e, &mut state, None, None, 10_000 + i as u64);
        }
        let otlp = state.flush_metrics_otlp(999).unwrap();
        assert!(contains_subslice(&otlp, b"__overflow__"));

        // Disabled engine is 0-cost no-op
        let off = PipelineEngine::compile(&PipelinesConfig::default()).unwrap();
        assert!(!off.is_enabled());
        let mut off_st = PipelineVmState::new(&off, None);
        assert!(
            !off.execute_event(&mut tape, s1, &mut off_st, None, None, 0)
                .matched_any_route
        );

        // Compiler validation error paths + Display coverage
        let bad_cases = [
            "enabled = true\n[[pipelines]]\nname = ''\n",
            "enabled = true\n[[pipelines]]\nname = 'a'\n[[pipelines]]\nname = 'a'\n",
            "enabled = true\n[[routes]]\nname = 'r'\npipeline = 'missing'\n",
            "enabled = true\n[[routes]]\nname = 'r'\nfilter = 'x == \"unterminated'\npipeline = 'p'\n[[pipelines]]\nname = 'p'\n",
            "enabled = true\n[[routes]]\nname = 'r'\nfilter = 'x ~= \"[bad\"'\npipeline = 'p'\n[[pipelines]]\nname = 'p'\n",
            "enabled = true\n[[pipelines]]\nname = 'p'\nsteps = [{ type = 'regex_extract', pattern = '(a)', fields = [] }]\n",
            "enabled = true\n[[pipelines]]\nname = 'p'\nsteps = [{ type = 'set', field = '', value = '1' }]\n",
            "enabled = true\n[[pipelines]]\nname = 'p'\nsteps = [{ type = 'suppress', key_field = '', window_ms = 100 }]\n",
            "enabled = true\n[[pipelines]]\nname = 'p'\nsteps = [{ type = 'aggregate_metric', metric_name = '' }]\n",
        ];
        for raw in bad_cases {
            let c: PipelinesConfig = toml::from_str(raw).unwrap();
            let err = PipelineEngine::compile(&c).unwrap_err();
            assert!(!err.to_string().is_empty());
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn predicate_edge_cases_geoip_step_and_vm_helpers() {
        // Test full expression grammar: floats, bools, escaped quotes, empty filter, false const,
        // timestamp_ns, null fields, string-int comparison, non-string contains/starts_with.
        let cfg: PipelinesConfig = toml::from_str(
            r#"
            enabled = true

            [[routes]]
            name = "rich-pred"
            filter = 'ok == true && flag == false && score >= 1.5 && code == 200 && msg == "a\"b" && timestamp_ns >= 0 && !false'
            pipeline = "p1"
            output = ""

            [[routes]]
            name = "fallback-empty"
            filter = ""
            pipeline = "p2"

            [[pipelines]]
            name = "p1"
            steps = [
              { type = "enrich_geo_ip", ip_field = "ip" },
              { type = "set", field = "service", value = "renamed-svc" },
              { type = "copy_field", from = "service", to = "svc_copy" },
              { type = "truncate", field = "body", max_bytes = 2 },
              { type = "aggregate_metric", metric_name = "typed_groups", kind = "counter", group_by = ["ok", "score", "code", "nil"] },
              { type = "redact_pii" },
              { type = "sample", rate = 2 }
            ]

            [[pipelines]]
            name = "p2"
            steps = [
              { type = "filter", expr = 'ok contains "x" || ok starts_with "x" || ok > "z" || missing != "x" || nil == "x"' },
              { type = "flatten", prefix = "x", delimiter = "." }
            ]
            "#,
        )
        .unwrap();

        let engine = PipelineEngine::compile(&cfg).unwrap();
        let mut state = PipelineVmState::new(&engine, None);
        assert!(format!("{state:?}").contains("PipelineVmState"));

        let mut tape = EventTape::default();
        // Multi-byte UTF-8 body ("é" is 2 bytes, "aé" = 3 bytes -> max_bytes=2 cuts cleanly to "a")
        let ev = tape.push_event(EventKind::Log, 123, 9, b"svc", "aé".as_bytes());
        tape.set_field(ev, b"ok", FieldValue::Bool(true));
        tape.set_field(ev, b"flag", FieldValue::Bool(false));
        tape.set_field(ev, b"score", FieldValue::Float(2.5));
        tape.set_str(ev, b"code", b"200");
        tape.set_str(ev, b"msg", b"a\"b");
        tape.set_field(ev, b"nil", FieldValue::Null);
        tape.set_str(ev, b"ip", b"198.51.100.7");

        let pii = PiiFirewall::compile(&PiiConfig::default()).unwrap();
        let reg = LookupRegistry::default();
        let out = engine.execute_event(&mut tape, ev, &mut state, Some(&pii), Some(&reg), 100);
        assert!(out.matched_any_route);
        assert_eq!(engine.output_name(out.output_idx.unwrap()), Some("default"));
        assert_eq!(tape.slice(tape.event(ev).unwrap().service), b"renamed-svc");
        assert_eq!(
            tape.get_str(ev, b"svc_copy"),
            Some(b"renamed-svc".as_slice())
        );
        assert_eq!(tape.slice(tape.event(ev).unwrap().body), b"a");
        assert!(state.flush_metrics_otlp(500).is_some());

        // Exercise fallback route with non-string contains/starts_with/gt & missing field !=
        let e2 = tape.push_event(EventKind::Log, 0, 9, b"other", b"raw");
        tape.set_field(e2, b"ok", FieldValue::Bool(false));
        tape.set_field(e2, b"nil", FieldValue::Null);
        let out2 = engine.execute_event(&mut tape, e2, &mut state, None, None, 100);
        assert!(out2.matched_any_route && !out2.dropped);

        // Expression syntax error branches
        let bad_exprs = [
            "a == 1 extra",
            "(a == 1",
            "123 == 1",
            "exists(123)",
            "exists(a",
            "a",
            "a ~= 123",
            "a bogus 1",
            "a == 1.2.3",
            "a == )",
            "a == $",
        ];
        for bad in bad_exprs {
            let mut r = Vec::new();
            assert!(
                ExprParser::parse(bad, &mut r).is_err(),
                "expected err for {bad}"
            );
        }
    }

    #[test]
    fn m14_eval_unwind_avro_window_and_correlate_steps() {
        let avro_schema = r#"{"type":"record","name":"Evt","fields":[{"name":"user","type":"string"},{"name":"code","type":"int"}]}"#;
        let toml = format!(
            r#"
            enabled = true
            [[routes]]
            name = "all"
            filter = "true"
            pipeline = "m14"
            output = "default"
            [[pipelines]]
            name = "m14"
            steps = [
              {{ type = "parse_avro", source = "avro_b64", schema_json = '{avro_schema}' }},
              {{ type = "eval", field = "tag", expr = 'upper(user) + ":" + str(code)' }},
              {{ type = "eval", field = "service", expr = 'lower(trim(service))' }},
              {{ type = "unwind", field = "items", target = "item", max_items = 4 }},
              {{ type = "window_aggregate", name = "lat_win", window_ms = 1000, value_field = "lat", group_by = ["service"], max_groups = 8, max_samples_per_group = 16 }},
              {{ type = "correlate", key_field = "sid", window_ms = 5000, max_sessions = 16, max_events_per_session = 8, end_field = "state", end_value = "done" }}
            ]
            "#
        );
        let cfg: PipelinesConfig = toml::from_str(&toml).unwrap();
        let engine = PipelineEngine::compile(&cfg).unwrap();
        let mut state = PipelineVmState::new(&engine, None);

        // Confluent-framed Avro binary: 0x00 + schema_id(1) + string("ada") [0x06, 'a','d','a'] + zigzag int(42 -> 84 = 0x54)
        let mut raw_avro = vec![0x00, 0x00, 0x00, 0x00, 0x01, 0x06];
        raw_avro.extend_from_slice(b"ada");
        raw_avro.push(0x54);
        let b64 = crate::sources::collectors::encode_base64(&raw_avro);

        let mut tape = EventTape::default();
        let e1 = tape.push_event(EventKind::Log, 1_000_000_000, 9, b"  API  ", b"req1");
        tape.set_str(e1, b"avro_b64", b64.as_bytes());
        tape.set_str(e1, b"items", br#"["x","y","z"]"#);
        tape.set_field(e1, b"lat", FieldValue::Float(12.5));
        tape.set_str(e1, b"sid", b"s-1");
        tape.set_str(e1, b"state", b"open");

        let o1 = engine.execute_event(&mut tape, e1, &mut state, None, None, 1_000);
        assert!(o1.matched_any_route && !o1.dropped);
        assert_eq!(tape.get_str(e1, b"user"), Some(b"ada".as_slice()));
        assert_eq!(tape.get_str(e1, b"tag"), Some(b"ADA:42".as_slice()));
        assert_eq!(tape.slice(tape.event(e1).unwrap().service), b"api");
        // Unwind expanded 3 items onto the tape: e1 + 2 clones!
        assert_eq!(tape.len(), 3);
        assert_eq!(tape.get_str(0, b"item"), Some(b"x".as_slice()));
        assert_eq!(tape.get_str(1, b"item"), Some(b"y".as_slice()));
        assert_eq!(tape.get_str(2, b"item"), Some(b"z".as_slice()));

        // Second event completes correlation session `s-1`
        let e2 = tape.push_event(EventKind::Log, 2_000_000_000, 17, b"api", b"req2");
        tape.set_str(e2, b"avro_b64", &raw_avro);
        tape.set_str(e2, b"items", br#"["solo"]"#);
        tape.set_field(e2, b"lat", FieldValue::Float(47.5));
        tape.set_str(e2, b"sid", b"s-1");
        tape.set_str(e2, b"state", b"done");
        let _ = engine.execute_event(&mut tape, e2, &mut state, None, None, 1_500);
        // Each of the 3 items of the first event counts.
        assert_eq!(
            tape.get_field(e2, b"correlation.event_count"),
            Some(FieldValue::Int(4))
        );
        assert_eq!(
            tape.get_field(e2, b"correlation.completed"),
            Some(FieldValue::Bool(true))
        );

        // Flush tumbling window once window_end (2000ms) <= now_ms (3000ms)
        let metrics_bytes = state.flush_metrics_otlp(3_000_000_000).unwrap();
        assert!(!metrics_bytes.is_empty());
        // Record another sample and verify force-flush & expired correlations
        let e3 = tape.push_event(EventKind::Log, 3_000_000_000, 9, b"api", b"req3");
        tape.set_field(e3, b"lat", FieldValue::Float(5.0));
        tape.set_str(e3, b"sid", b"s-2");
        let _ = engine.execute_event(&mut tape, e3, &mut state, None, None, 3_000);
        assert!(state.flush_all_windows_otlp().is_some());
        let mut tape = EventTape::default();
        engine.end_sessions(&mut tape, &mut state, None, None, 7_999, Ending::Expired);
        assert!(tape.is_empty());
        engine.end_sessions(&mut tape, &mut state, None, None, 8_000, Ending::Expired);
        assert_eq!(tape.len(), 1);
        assert_eq!(tape.get_str(0, b"correlation.key"), Some(&b"s-2"[..]));
        assert_eq!(tape.slice(tape.event(0).unwrap().service), b"api");
        assert_eq!(tape.event(0).unwrap().outputs, 1);

        // Compile-time validation errors for new M14 steps
        for bad_step in [
            r#"{ type = "eval", field = "", expr = "1" }"#,
            r#"{ type = "eval", field = "a", expr = "unknown_fn(1)" }"#,
            r#"{ type = "unwind", field = "" }"#,
            r#"{ type = "parse_avro", schema_json = "not-json" }"#,
            r#"{ type = "parse_avro", schema_json = '"string"' }"#,
            r#"{ type = "window_aggregate", name = "", value_field = "x" }"#,
            r#"{ type = "correlate", key_field = "" }"#,
        ] {
            let raw = format!(
                "enabled = true\n[[routes]]\nname = 'r'\npipeline = 'p'\n[[pipelines]]\nname = 'p'\nsteps = [{bad_step}]\n"
            );
            let bad_cfg: PipelinesConfig = toml::from_str(&raw).unwrap();
            assert!(
                PipelineEngine::compile(&bad_cfg).is_err(),
                "expected error for {bad_step}"
            );
        }
    }

    fn run_steps(steps: &str, body: &[u8]) -> Vec<u8> {
        let cfg: PipelinesConfig = toml::from_str(&format!(
            "enabled = true\n[[routes]]\nname = \"r\"\nfilter = \"true\"\npipeline = \"p\"\n\
             [[pipelines]]\nname = \"p\"\nsteps = [{steps}]\n"
        ))
        .unwrap();
        let pii = PiiFirewall::compile(&PiiConfig {
            enabled: true,
            default_action: PiiAction::Mask,
            detect_email: true,
            ..PiiConfig::default()
        })
        .unwrap();
        let engine = PipelineEngine::compile(&cfg).unwrap();
        let mut state = PipelineVmState::new(&engine, None);
        let mut tape = EventTape::default();
        let ev = tape.push_event(EventKind::Log, 0, 9, b"svc", body);
        engine.execute_event(&mut tape, ev, &mut state, Some(&pii), None, 100);
        tape.slice(tape.event(ev).unwrap().body).to_vec()
    }

    /// The severity, the service, the seconds of the time and the text of a log, and its fields.
    fn log_after(steps: &str, body: &str) -> String {
        let cfg: PipelinesConfig = toml::from_str(&format!(
            "enabled = true\nroutes = [{{name='r',filter='true',pipeline='p'}}]\n\
             pipelines = [{{name='p',steps=[{steps}]}}]"
        ))
        .unwrap();
        let engine = PipelineEngine::compile(&cfg).unwrap();
        let mut state = PipelineVmState::new(&engine, None);
        let mut tape = EventTape::default();
        let at = tape.push_event(EventKind::Log, 5_000_000_000, 9, b"svc", body.as_bytes());
        engine.execute_event(&mut tape, at, &mut state, None, None, 100);
        let event = *tape.event(at).unwrap();
        let mut fields = Vec::new();
        tape.serialize_json_into(at, &mut fields);
        format!(
            "{} {} {} {} {}",
            event.severity,
            tape.str_slice(event.service).unwrap(),
            event.timestamp_ns / 1_000_000_000,
            tape.str_slice(event.body).unwrap(),
            String::from_utf8(fields).unwrap()
        )
    }

    #[test]
    fn metrics_by_any_kind_of_field_are_counted_apart() {
        let cfg: PipelinesConfig = toml::from_str(
            "enabled = true\nroutes = [{name='r',filter='true',pipeline='p'}]\n\
             pipelines = [{name='p',steps=[{type='parse_json'},{type='aggregate_metric',\
             metric_name='requests',kind='counter',group_by=['by']}]}]",
        )
        .unwrap();
        let engine = PipelineEngine::compile(&cfg).unwrap();
        let mut state = PipelineVmState::new(&engine, None);
        for by in [
            "200", "404", "200", "1.5", "true", "false", r#""200""#, r#""ok""#, "null",
        ] {
            let mut tape = EventTape::default();
            let log = format!(r#"{{"by":{by}}}"#);
            let at = tape.push_event(EventKind::Log, 1, 9, b"svc", log.as_bytes());
            engine.execute_event(&mut tape, at, &mut state, None, None, 100);
        }
        // (the number 200 and the text "200" have the same label)
        let aggs = state.memory.metric_aggs.iter();
        let counts: Vec<usize> = aggs.map(|agg| lock(agg).series.len()).collect();
        assert_eq!(counts, [7]);
    }

    #[test]
    fn parsers_lose_nothing_of_a_line() {
        let fields = |steps: &str, body: &str| {
            let log = log_after(steps, body);
            log[log.rfind(" {").unwrap() + 1..].to_owned()
        };
        assert_eq!(
            fields(r#"{type="parse_kv"}"#, "a=1, b=x; c=y,z d=\"q,\" e=,"),
            r#"{"a":1,"b":"x","c":"y,z","d":"q,","e":""}"#
        );
        let names: Vec<String> = (0..70).map(|n| format!("\"n{n}\"")).collect();
        let values: Vec<String> = (0..70).map(|n| format!("v{n}")).collect();
        let step = format!("{{type='parse_csv',headers=[{}]}}", names.join(","));
        let csv = fields(&step, &values.join(","));
        assert!(csv.ends_with(r#","n68":"v68","n69":"v69"}"#), "{csv}");
        let xml = r#"<log><user role="a>b">ann</user><user role='c'>bob</user><ip/><user>cleo</user></log>"#;
        assert_eq!(
            fields(r#"{type="parse_xml"}"#, xml),
            r#"{"log.user.@role":"a>b","log.user":"ann","log.user.@role.1":"c","log.user.1":"bob","log.user.2":"cleo"}"#
        );
    }

    #[test]
    fn a_number_is_equal_to_itself_however_it_is_written() {
        const BODY: &str = r#"{"int":500,"float":500.0,"text":"500","half":0.5,"half_text":"0.50","yes":true,"yes_text":"true","word":"NaN","none":null,"big":9007199254740993}"#;
        for (rule, is_true) in [
            ("int == 500", true),
            ("int == 500.0", true),
            ("int == '500'", true),
            ("int != '500'", false),
            ("float == 500", true),
            ("float == '500'", true),
            ("float != 500", false),
            ("text == 500", true),
            ("text == 500.0", true),
            ("text == '500'", true),
            ("text == '500.0'", false),
            ("half == 0.5", true),
            ("half == '0.5'", true),
            ("half_text == 0.5", true),
            ("half_text == '0.5'", false),
            ("yes == true", true),
            ("yes == 'true'", true),
            ("yes_text == true", true),
            ("yes_text == false", false),
            ("yes == 1", false),
            ("word == 0", false),
            ("word > 0", false),
            ("none == 0", false),
            ("none != 0", true),
            ("missing != 0", true),
            ("big == 9007199254740992", false),
            ("big == 9007199254740993", true),
        ] {
            let step = |rule: &str| {
                format!(
                    r#"{{type="parse_json"}},{{type="when",expr="{rule}",steps=[{{type="set",field="is",value="so"}}]}}"#
                )
            };
            let holds = |rule: &str| log_after(&step(rule), BODY).contains(r#""is":"so""#);
            assert_eq!(holds(rule), is_true, "{rule}");
            // The same with a function in it, which another parser reads.
            if !rule.starts_with("missing") {
                let rule = format!("if({rule}, 1, 0) == 1");
                assert_eq!(holds(&rule), is_true, "{rule}");
            }
        }
    }

    #[test]
    fn a_condition_can_be_long_but_not_without_end() {
        let brackets = |n: usize| format!("{}a == 1{}", "(".repeat(n), ")".repeat(n));
        let nots = |n: usize| format!("{}(a == 1)", "!".repeat(n));
        let chain = |n: usize| vec!["a == 1"; n].join(" || ");
        for (make, most) in [
            (&brackets as &dyn Fn(usize) -> String, MAX_NESTING),
            (&nots, MAX_NESTING - 1),
            (&chain, MAX_OPERATORS + 1),
        ] {
            let parse = |n: usize| ExprParser::parse(&make(n), &mut Vec::new());
            let expr = parse(most).unwrap();
            let tape = EventTape::default();
            eval_expr(&expr, &tape, 0, &[], &mut []);
            drop(expr);
            assert!(parse(most + 1).is_err());
            let error = parse(300_000).unwrap_err().to_string();
            assert!(error.len() < 300, "{error}");
        }
    }

    #[test]
    fn only_logs_with_the_number_count_in_a_sum() {
        let cfg: PipelinesConfig = toml::from_str(
            "enabled = true\nroutes = [{name='r',filter='true',pipeline='p'}]\n\
             pipelines = [{name='p',steps=[{type='parse_json'},\
             {type='aggregate_metric',metric_name='bytes',kind='sum',value_field='n'},\
             {type='aggregate_metric',metric_name='size',kind='histogram',value_field='n'},\
             {type='aggregate_metric',metric_name='logs',kind='counter',value_field='n'}]}]",
        )
        .unwrap();
        let before = crate::sources::unix_now_ns();
        let engine = PipelineEngine::compile(&cfg).unwrap();
        let mut state = PipelineVmState::new(&engine, None);
        for n in [
            "10", "\"2.5\"", "null", "\"NaN\"", "\"inf\"", "\"many\"", "true",
        ] {
            let mut tape = EventTape::default();
            let log = format!(r#"{{"n":{n}}}"#);
            let at = tape.push_event(EventKind::Log, 1, 9, b"svc", log.as_bytes());
            engine.execute_event(&mut tape, at, &mut state, None, None, 100);
        }
        let of = |slot: usize| {
            let agg = lock(&state.memory.metric_aggs[slot]);
            assert!(agg.window_start_ns >= before);
            let point = agg.series.values().next().unwrap();
            (point.count, point.sum)
        };
        assert_eq!(of(0), (2, 12.5));
        assert_eq!(of(1), (2, 12.5));
        assert_eq!(of(2).0, 7);
    }

    #[test]
    fn a_sample_by_any_kind_of_field_keeps_its_part() {
        let kept = |rate: u32, key: &str, log: &dyn Fn(usize) -> String| {
            let cfg: PipelinesConfig = toml::from_str(&format!(
                "enabled = true\nroutes = [{{name='r',filter='true',pipeline='p'}}]\n\
                 pipelines = [{{name='p',steps=[{{type='parse_json'}},{{type='sample',rate={rate},key_field='{key}'}}]}}]"
            ))
            .unwrap();
            let engine = PipelineEngine::compile(&cfg).unwrap();
            let mut state = PipelineVmState::new(&engine, None);
            let logs = (0..4000).map(log).filter(|log| {
                let mut tape = EventTape::default();
                let at = tape.push_event(EventKind::Log, 5_000_000_000, 9, b"svc", log.as_bytes());
                engine.execute_event(&mut tape, at, &mut state, None, None, 100);
                !tape.event(at).unwrap().dropped
            });
            logs.count()
        };
        for rate in [2, 4, 5, 10] {
            let part = 4000 / rate as usize;
            for log in [
                (&|n| format!(r#"{{"id":{n}}}"#)) as &dyn Fn(usize) -> String,
                &|n| format!(r#"{{"id":{n}.5}}"#),
                &|n| format!(r#"{{"id":"{n}"}}"#),
                &|n| format!(r#"{{"id":null,"n":{n}}}"#),
                &|n| format!(r#"{{"n":{n}}}"#),
            ] {
                let kept = kept(rate, "id", log);
                let close = part * 8 / 10..part * 12 / 10;
                assert!(close.contains(&kept), "1 in {rate} of {}: {kept}", log(7));
            }
        }
        // The same number is always kept or always dropped.
        for n in 0..20 {
            let all = kept(3, "id", &|_| format!(r#"{{"id":{n}}}"#));
            assert!([0, 4000].contains(&all), "{n}: {all}");
        }
    }

    #[test]
    fn a_log_happened_when_its_text_says() {
        let step = r#"{type="auto_timestamp"}"#;
        for text in [
            "2026-12-01T08:00:00.250Z ERROR no",
            r#"10.0.0.1 - - [01/Dec/2026:08:00:00 +0000] "GET / HTTP/1.1" 200"#,
            r#"{"at":"2026-11-01T08:00:00Z","time":1796112000250,"level":"info"}"#,
            r#"{"msg":"no","@timestamp":"2026-12-01T08:00:00Z"}"#,
            r#"{"msg":"no","when":"2026-12-01 08:00:00"}"#,
            // PostgreSQL, with the zones it can write
            "2026-12-01 08:00:00.250 UTC [4321] LOG:  ready",
            "2026-12-01 10:00:00.250+02 [4321] LOG:  ready",
            "2026-12-01 10:00:00 +02 [4321] LOG:  ready",
            "2026-12-01 13:30:00+05:30 [4321] LOG:  ready",
            "2026-12-01 03:00:00-05 12 rows",
            r#"{"msg":"no","time":"2026-12-01 10:00:00 +0200"}"#,
            r#"{"msg":"no","time":"2026-12-01 10:00:00+02"}"#,
            r#"{"msg":"no","time":"2026-12-01 08:00:00 UTC"}"#,
        ] {
            let got = log_after(step, text);
            assert!(got.starts_with("9 svc 1796112000 "), "{text}: {got}");
        }
        for text in ["", "no time", r#"{"time":"soon"}"#, r#"{"time":7}"#] {
            let got = log_after(step, text);
            assert!(got.starts_with("9 svc 5"), "{text}: {got}");
        }
    }

    #[test]
    fn json_can_be_the_log() {
        for (rule, is_true) in [
            ("severity == 'error'", false),
            ("severity == 'info'", true),
            ("severity != 'info'", false),
            ("severity >= 'info'", true),
            ("severity > 'info'", false),
            ("severity < 'warn'", true),
            ("severity <= 'debug'", false),
        ] {
            let step = format!(
                r#"{{type="when",expr="{rule}",steps=[{{type="set",field="is",value="so"}}]}}"#
            );
            assert_eq!(log_after(&step, "x").contains("so"), is_true, "{rule}");
        }
        let own = r#"{type="parse_json",as_log=true,text="message"}"#;
        assert_eq!(
            log_after(
                own,
                r#"{"message":"paid","msg":"m","level":"warn","@timestamp":"2026-12-01T00:00:00Z"}"#
            ),
            r#"13 svc 1796083200 paid {"msg":"m","level":"warn","@timestamp":"2026-12-01T00:00:00Z"}"#
        );
        assert_eq!(
            log_after(own, r#"{"msg":"m"}"#),
            r#"9 svc 5 {"msg":"m"} {"msg":"m"}"#
        );
        let whole = r#"{type="parse_json",as_log=true,keep_text=false}"#;
        for (body, want) in [
            (r#"{"a":1}"#, r#"9 svc 5  {"a":1}"#),
            (r#"{"a":1,"msg":"m"}"#, r#"9 svc 5 m {"a":1}"#),
            ("plain", "9 svc 5 plain {}"),
        ] {
            assert_eq!(log_after(whole, body), want);
        }
        let into = r#"{type="parse_json",into="in"}"#;
        assert_eq!(
            log_after(into, r#"{"a":{"b":1},"c":[2]}"#),
            r#"9 svc 5 {"a":{"b":1},"c":[2]} {"in.a.b":1,"in.c.0":2}"#
        );
        let inside = |step: &str| {
            let steps = format!(r#"{{type="parse_json"}},{{{step}}}"#);
            log_after(&steps, r#"{"user":{"name":"ann","tags":["a"]},"users":1}"#)
        };
        for (step, fields) in [
            (r#"type="drop_fields",fields=["user"]"#, r#"{"users":1}"#),
            (
                r#"type="keep_fields",fields=["user"]"#,
                r#"{"user.name":"ann","user.tags.0":"a"}"#,
            ),
            (
                r#"type="rename",from="user",to="by""#,
                r#"{"users":1,"by.name":"ann","by.tags.0":"a"}"#,
            ),
            (
                r#"type="filter",expr="exists(user)",drop_on_false=true"#,
                r#"{"user.name":"ann","user.tags.0":"a","users":1}"#,
            ),
        ] {
            let log = inside(step);
            assert!(log.ends_with(&format!(" {fields}")), "{step}: {log}");
        }
        let read = |body: &str| log_after(r#"{type="parse_json",as_log=true}"#, body);
        for (body, want) in [
            (
                r#"{"@timestamp":"2026-12-01T08:00:00Z","level":"error","message":"no","service":"shop","ms":5}"#,
                r#"17 shop 1796112000 no {"level":"error","service":"shop","ms":5}"#,
            ),
            // pino
            (
                r#"{"level":40,"time":1796112000250,"msg":"slow","user":{"id":7}}"#,
                r#"13 svc 1796112000 slow {"level":40,"time":1796112000250,"user.id":7}"#,
            ),
            // What is not there stays as it was.
            (
                r#"{"level":"high","ms":5}"#,
                r#"9 svc 5 {"level":"high","ms":5} {"level":"high","ms":5}"#,
            ),
            (r#"{"message":"","log":"x"}"#, r#"9 svc 5 x {"message":""}"#),
            ("plain", "9 svc 5 plain {}"),
            (r#"{"message":"cut"#, r#"9 svc 5 {"message":"cut {}"#),
        ] {
            assert_eq!(read(body), want);
        }
        assert_eq!(
            log_after(
                r#"{type="parse_json"}"#,
                r#"{"level":"error","message":"no"}"#
            ),
            r#"9 svc 5 {"level":"error","message":"no"} {"level":"error","message":"no"}"#
        );
    }

    #[test]
    fn steps_can_set_the_text_the_severity_and_the_service() {
        const BODY: &str = r#"{"a":"warning","b":"shop","c":"text","n":17,"yes":true}"#;
        for (step, want) in [
            (
                r#"{type="set",field="severity",value="error"}"#,
                "17 svc BODY abcny",
            ),
            (
                r#"{type="set",field="severity",value="${a}"}"#,
                "13 svc BODY abcny",
            ),
            (
                r#"{type="set",field="severity",value="${n}"}"#,
                "17 svc BODY abcny",
            ),
            (
                r#"{type="eval",field="severity",expr="5 + 0"}"#,
                "5 svc BODY abcny",
            ),
            (
                r#"{type="copy_field",from="a",to="severity"}"#,
                "13 svc BODY abcny",
            ),
            (
                r#"{type="rename",from="a",to="severity"}"#,
                "13 svc BODY bcny",
            ),
            (
                r#"{type="rename",from="b",to="service"}"#,
                "9 shop BODY acny",
            ),
            (r#"{type="rename",from="c",to="body"}"#, "9 svc text abny"),
            (
                r#"{type="copy_field",from="n",to="body"}"#,
                "9 svc 17 abcny",
            ),
            (
                r#"{type="set",field="body",value="${b}-${n}/${no}${c}."}"#,
                "9 svc shop-17/text. abcny",
            ),
            (
                r#"{type="set",field="body",value="a ${b"}"#,
                "9 svc a ${b abcny",
            ),
            (
                r#"{type="set",field="b",value=""},{type="set",field="body",value="${b}"}"#,
                "9 svc  abcny",
            ),
            (
                r#"{type="rename",from="service",to="z"},{type="set",field="body",value="${z}"}"#,
                "9 svc svc abcnyz",
            ),
            (
                r#"{type="rename",from="body",to="z"},{type="set",field="body",value="${z}"}"#,
                "9 svc BODY abcnyz",
            ),
            // It is not a severity, so it is a field.
            (
                r#"{type="rename",from="c",to="severity"}"#,
                "9 svc BODY abnys",
            ),
            (
                r#"{type="set",field="severity",value="99"}"#,
                "9 svc BODY abcnys",
            ),
        ] {
            let got = log_after(&format!(r#"{{type="parse_json"}},{step}"#), BODY);
            let (log, fields) = got.rsplit_once(" {").unwrap();
            let names: String = fields
                .split("\",\"")
                .flat_map(|part| part.split(",\""))
                .filter_map(|part| part.trim_start_matches('"').chars().next())
                .collect();
            let log = log.replace(" 5 ", " ").replace(BODY, "BODY");
            assert_eq!(format!("{log} {names}"), want, "{step}");
        }
        let steps = r#"{type="set",field="severity",value="fatal"},{type="set",field="was",value="${severity}"}"#;
        assert_eq!(log_after(steps, "x"), r#"21 svc 5 x {"was":"fatal"}"#);
        let steps = r#"{type="set",field="severity",value="17"},{type="set",field="was",value="${severity}"}"#;
        assert_eq!(log_after(steps, "x"), r#"17 svc 5 x {"was":"ERROR"}"#);
        // Any number of fields can stay.
        let fields: Vec<_> = (0..100).map(|n| format!("\"f{n}\":1")).collect();
        let names: Vec<_> = (0..100).map(|n| format!("\"f{n}\"")).collect();
        let body = format!("{{{}}}", fields.join(","));
        let steps = format!(
            r#"{{type="parse_json"}},{{type="keep_fields",fields=[{}]}}"#,
            names.join(",")
        );
        assert_eq!(log_after(&steps, &body), format!("9 svc 5 {body} {body}"));
    }

    #[test]
    fn patterns_can_match_any_character() {
        // The way most patterns in the wild are written.
        let extract = r#"{type="regex_extract",source="body",pattern="user=([^ ]+) .*from (\\S+)",fields=["user","ip"]},{type="serialize_json"}"#;
        assert_eq!(
            run_steps(extract, "user=Zoë logs in from 10.0.0.7".as_bytes()),
            r#"{"user":"Zoë","ip":"10.0.0.7"}"#.as_bytes()
        );
        let keep = |pattern: &str| {
            let steps = format!(
                r#"{{type="filter",expr='body ~= "{pattern}"',drop_on_false=true}},{{type="set",field="body",value="kept"}}"#
            );
            run_steps(&steps, "café: paid".as_bytes()) == b"kept"
        };
        assert!(keep("^caf.: paid$"));
        assert!(keep("^[^:]+: "));
        assert!(!keep("^[^é]+: "));
        let plain = r#"{type="eval",field="body",expr='replace(body, "é", "e")'},{type="filter",expr='!(body contains "é")',drop_on_false=true}"#;
        assert_eq!(run_steps(plain, "café".as_bytes()), b"cafe");

        assert!(text_regex(r"\d+").unwrap().is_match("a1"));
        assert_eq!(text_regex("(a").unwrap_err(), "unclosed group");
    }

    #[test]
    fn conditions_can_use_functions() {
        let holds = |expr: &str, body: &str| {
            let steps = format!(
                "{{type='parse_json'}},{{type='when',expr='''{expr}''',steps=[{{type='set',field='body',value='yes'}}],otherwise=[{{type='set',field='body',value='no'}}]}}"
            );
            run_steps(&steps, body.as_bytes()) == b"yes"
        };
        let log = r#"{"path":"/a/app.js","host":"WEB","ip":"10.1.2.3","ms":40,"@type":"web","x-id":"7","app/name":"shop","app":{"k8s/name":"cart"}}"#;
        for expr in [
            r#"ends_with(path, ".js")"#,
            r#"lower(host) == "web""#,
            r#"host == "WEB" && (cidr_match(ip, "10.0.0.0/8") || ms > 90)"#,
            r#"!(ends_with(path, ".css")) && ms * 2 >= 80"#,
            r#"path contains "app" && !is_empty(host) && ms - 1 < 40"#,
            r#"@type == "web" && x-id == "7" && `x-id` == "7""#,
            r#"`app/name` == "shop" && lower(`app/name`) == "shop""#,
            r#"app.`k8s/name` == "cart""#,
        ] {
            assert!(holds(expr, log), "{expr}");
            assert!(!holds(&format!("!({expr})"), log), "{expr}");
        }
        // (a value alone is no condition, so a word written by mistake is an error)
        for bad in [
            "error",
            "lower(host)",
            "ms + 1",
            "ends_with(path",
            "path, host",
            "`path == 1",
            r#"host == "WEB" ends_with(path, ".js")"#,
        ] {
            assert!(!is_condition(bad), "{bad}");
        }
    }

    #[test]
    fn steps_in_when_run_for_the_logs_it_is_about() {
        let run = |steps: &str, body: &str| {
            let routes = format!(
                "routes = [{{ name = 'r', filter = 'true', pipeline = 'p' }}]
                 pipelines = [{{ name = 'p', steps = [{steps}] }}]"
            );
            run_routes(&routes, body.as_bytes())
        };
        let set = |value: &str| format!("{{type='set',field='body',value='{value}'}}");
        let when = |expr: &str, steps: &str, otherwise: &str| {
            format!("{{type='when',expr='{expr}',steps=[{steps}],otherwise=[{otherwise}]}}")
        };
        let is = |text: &str| format!(r#"body contains "{text}""#);

        let inner = when(&is("b"), &set("both"), &set("only a"));
        let steps = when(&is("a"), &inner, &when(&is("b"), &set("only b"), ""));
        for (body, want) in [("ab", "both"), ("a", "only a"), ("b", "only b"), ("c", "c")] {
            assert_eq!(run(&steps, body), format!("{want}\n"));
            let after = r#"{type='eval',field='body',expr='concat(body,"!")'}"#;
            assert_eq!(run(&format!("{steps},{after}"), body), format!("{want}!\n"));
        }
        let drops = when(&is("a"), "{type='drop_event'}", "");
        assert_eq!(run(&drops, "a"), "");
        assert_eq!(run(&drops, "b"), "b\n");

        // Every log that a list becomes goes on after the list.
        let split = "{type='parse_json'},{type='unwind',field='items',target='body'}";
        let steps = format!(
            "{},{}",
            when(&is("items"), &format!("{split},{inner}"), &set("no list")),
            when(&is("only"), &set("one"), "")
        );
        assert_eq!(
            run(&steps, r#"{"items":["ab","a","b"]}"#),
            "both\none\nboth\n"
        );
        assert_eq!(run(&steps, "ab"), "no list\n");

        let cfg = |steps: &str| {
            let text = format!("pipelines = [{{ name = 'p', steps = [{steps}] }}]");
            toml::from_str::<PipelinesConfig>(&text).unwrap()
        };
        let suppress = "{type='suppress',key_field='body',window_ms=9}";
        assert!(cfg(&when("true", "", &when("true", suppress, ""))).keeps_state());
        assert!(!cfg(&steps).keeps_state());
        assert!(PipelineEngine::compile(&cfg(&when("a b", "", ""))).is_err());
        assert!(PipelineEngine::compile(&cfg(&when("true", &when("a b", "", ""), ""))).is_err());
    }

    #[test]
    fn the_output_null_drops_logs() {
        let cfg = r#"enabled = true
            routes = [
                { name = "noise", filter = 'body contains "/healthz"', pipeline = "p", output = "null" },
                { name = "seen", filter = 'body contains "web"', pipeline = "p", output = "null", final_route = false },
                { name = "kept", filter = 'body contains "audit"', pipeline = "p", output = "lake", final_route = false },
                { name = "secret", filter = 'body contains "key"', pipeline = "p", output = "null", copy = true },
                { name = "errors", filter = "severity >= 17", pipeline = "p" },
                { name = "rest", filter = 'body contains "audit"', pipeline = "p", output = "null" },
            ]
            pipelines = [{ name = "p", steps = [] }]"#;
        let engine = PipelineEngine::compile(&toml::from_str(cfg).unwrap()).unwrap();
        let is_dropped = |severity: u8, body: &str| {
            let mut state = PipelineVmState::new(&engine, None);
            let mut tape = EventTape::default();
            let ev = tape.push_event(EventKind::Log, 0, severity, b"svc", body.as_bytes());
            let out = engine.execute_event(&mut tape, ev, &mut state, None, None, 0);
            out.dropped
        };
        assert!(is_dropped(17, "GET /healthz"));
        assert!(is_dropped(9, "web is up"));
        assert!(!is_dropped(17, "web is down"));
        assert!(!is_dropped(9, "paid"));
        assert!(!is_dropped(9, "audit"));
        assert!(is_dropped(9, "key"));
    }

    #[test]
    fn the_output_next_rule_leaves_it_to_the_rules_after_it() {
        let engine = |routes: &str| {
            let text = format!(
                "enabled = true\nroutes = [{{ name = 'n', filter = 'true', pipeline = 'mark', output = 'next_rule', final_route = false }}, {routes}]\n\
                 pipelines = [{{ name = 'mark', steps = [{{ type = 'set', field = 'body', value = 'marked' }}] }}, {{ name = 'same', steps = [] }}]"
            );
            PipelineEngine::compile(&toml::from_str(&text).unwrap()).unwrap()
        };
        let after = |routes: &str| {
            let engine = engine(routes);
            let mut state = PipelineVmState::new(&engine, None);
            let mut tape = EventTape::default();
            let ev = tape.push_event(EventKind::Log, 0, 9, b"svc", b"text");
            let outcome = engine.execute_event(&mut tape, ev, &mut state, None, None, 100);
            let event = tape.event(ev).unwrap();
            let names: Vec<&str> = engine.outputs_in(event.outputs).collect();
            let body = String::from_utf8_lossy(tape.slice(event.body)).into_owned();
            (outcome.dropped, outcome.changed, names.join(" "), body)
        };
        let route = |filter: &str, output: &str| {
            format!("{{ name = 'x', filter = '{filter}', pipeline = 'same', output = '{output}' }}")
        };
        let marked = "marked".to_owned();
        let to = |name: &str| (false, true, name.to_owned(), marked.clone());
        assert_eq!(after(&route("true", "siem")), to("siem"));
        assert_eq!(after(&route("true", "default")), to("default"));
        // As without the rule: nobody else takes it, or the next one drops it.
        assert_eq!(after(&route("false", "siem")), to(""));
        assert!(after(&route("true", "null")).0);
        // A test of the rules names the output of a copy too.
        let engine = engine(
            "{ name = 'c', filter = 'true', pipeline = 'same', output = 'archive', copy = true }",
        );
        let mut state = PipelineVmState::new(&engine, None);
        let mut tape = EventTape::default();
        let ev = tape.push_event(EventKind::Log, 0, 9, b"svc", b"text");
        let outcome = engine.execute_event(&mut tape, ev, &mut state, None, None, 100);
        assert!(outcome.output_idx.is_some());
    }

    #[test]
    fn metrics_from_logs_are_grouped_by_values_that_are_masked_once() {
        const CARD: &str = "4111 1111 1111 1111";
        let pii = PiiFirewall::compile(&PiiConfig {
            enabled: true,
            default_action: PiiAction::Ff1Encrypt,
            ff1_key_hex: "2B7E151628AED2A6ABF7158809CF4F3C".to_owned(),
            detect_credit_card: true,
            ..PiiConfig::default()
        })
        .unwrap();
        let run = |steps: &str| {
            let cfg = format!(
                r#"enabled = true
                routes = [{{ name = "a", filter = "true", pipeline = "a" }}]
                pipelines = [{{ name = "a", steps = [{steps}] }}]"#
            );
            let engine = PipelineEngine::compile(&toml::from_str(&cfg).unwrap()).unwrap();
            let mut state = PipelineVmState::new(&engine, Some(&pii));
            let mut tape = EventTape::default();
            let ev = tape.push_event(EventKind::Log, 0, 9, b"svc", b"paid");
            let _ = tape.set_str(ev, b"card", CARD.as_bytes());
            let _ = tape.set_str(ev, b"ms", b"7");
            engine.execute_event(&mut tape, ev, &mut state, Some(&pii), None, 100);
            let masked = String::from_utf8(tape.get_str(ev, b"card").unwrap().to_vec()).unwrap();
            let metrics = state.flush_metrics_otlp(60_000_000_000).unwrap();
            (masked, String::from_utf8_lossy(&metrics).into_owned())
        };
        for count in [
            r#"{ type = "aggregate_metric", metric_name = "paid", kind = "counter", group_by = ["card"] }"#,
            r#"{ type = "window_aggregate", name = "paid", window_ms = 50, value_field = "ms", group_by = ["card"] }"#,
        ] {
            for steps in [
                count.to_owned(),
                format!(r#"{{ type = "redact_pii" }}, {count}"#),
            ] {
                let (masked, metrics) = run(&steps);
                assert_ne!(masked, CARD);
                assert!(metrics.contains(&masked), "{steps}: {metrics}");
                assert!(!metrics.contains(CARD), "{steps}: {metrics}");
            }
        }
    }

    #[test]
    fn a_log_that_a_route_takes_is_masked_once_also_without_a_step() {
        let pii = PiiFirewall::compile(&PiiConfig {
            enabled: true,
            default_action: PiiAction::Ff1Encrypt,
            ff1_key_hex: "2B7E151628AED2A6ABF7158809CF4F3C".to_owned(),
            detect_credit_card: true,
            ..PiiConfig::default()
        })
        .unwrap();
        let run = |steps: [&str; 2], finals: bool| {
            let cfg = format!(
                r#"enabled = true
                routes = [
                    {{ name = "a", filter = "true", pipeline = "a", final_route = {finals} }},
                    {{ name = "b", filter = "true", pipeline = "b" }},
                ]
                pipelines = [
                    {{ name = "a", steps = [{}] }},
                    {{ name = "b", steps = [{}] }},
                ]"#,
                steps[0], steps[1]
            );
            let engine = PipelineEngine::compile(&toml::from_str(&cfg).unwrap()).unwrap();
            let mut state = PipelineVmState::new(&engine, Some(&pii));
            let mut tape = EventTape::default();
            let body = br#"{"card":"4111 1111 1111 1111"}"#;
            let ev = tape.push_event(EventKind::Log, 0, 9, b"svc", body);
            let _ = tape.set_str(ev, b"paid with", b"4111 1111 1111 1111");
            engine.execute_event(&mut tape, ev, &mut state, Some(&pii), None, 100);
            let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
            let body = text(tape.slice(tape.event(ev).unwrap().body));
            (body, tape.get_str(ev, b"paid with").map(text))
        };
        let mask = r#"{ type = "redact_pii" }"#;
        let masked = run([mask, ""], true);
        assert!(!format!("{masked:?}").contains("4111 1111 1111 1111"));
        for steps in [["", ""], [mask, ""], ["", mask]] {
            for finals in [true, false] {
                assert_eq!(run(steps, finals), masked, "{steps:?} {finals}");
            }
        }
        let list = r#"{"items":["a jane@example.com","b bob@example.com","c"]}"#;
        let split = r#"{type="parse_json"},{type="unwind",field="items",target="body"}"#;
        let routes = format!(
            "routes = [{{ name = 'r', filter = 'true', pipeline = 'p' }}]
             pipelines = [{{ name = 'p', steps = [{split}] }}]"
        );
        let out = run_routes(&routes, list.as_bytes());
        assert_eq!(out.lines().count(), 3);
        assert!(!out.contains("example.com"), "{out}");
    }

    /// The bodies that come out of steps with routes, one line each.
    fn run_routes(routes: &str, body: &[u8]) -> String {
        let cfg: PipelinesConfig = toml::from_str(&format!("enabled = true\n{routes}")).unwrap();
        let pii = PiiFirewall::compile(&PiiConfig {
            enabled: true,
            detect_email: true,
            ..PiiConfig::default()
        })
        .unwrap();
        let engine = PipelineEngine::compile(&cfg).unwrap();
        let mut state = PipelineVmState::new(&engine, None);
        let mut tape = EventTape::default();
        let ev = tape.push_event(EventKind::Log, 0, 9, b"svc", body);
        let outcome = engine.execute_event(&mut tape, ev, &mut state, Some(&pii), None, 100);
        assert_eq!(outcome.dropped, tape.first_kept(0).is_none());
        assert!(state.unwound.is_empty());
        (0..tape.len())
            .filter_map(|idx| tape.event(idx).filter(|event| !event.dropped))
            .map(|event| String::from_utf8_lossy(tape.slice(event.body)).into_owned() + "\n")
            .collect()
    }

    #[test]
    fn steps_after_unwind_run_on_every_new_event() {
        const JSON: &str = r#"{type="parse_json"}"#;
        const SPLIT: &str = r#"{type="unwind",field="items",target="body"}"#;
        let run = |steps: &str, body: &str| {
            let route = "[[routes]]\nname = \"r\"\nfilter = \"true\"\npipeline = \"p\"\n";
            let pipeline = format!("[[pipelines]]\nname = \"p\"\nsteps = [{steps}]\n");
            run_routes(&format!("{route}{pipeline}"), body.as_bytes())
        };
        let mails = r#"{"items":["a jane@example.com","b bob@example.com","c"]}"#;
        let out = run(&format!(r#"{JSON},{SPLIT},{{type="redact_pii"}}"#), mails);
        assert_eq!(out.lines().count(), 3);
        assert!(!out.contains("example.com"), "{out}");

        let levels = r#"{"items":["drop me","keep 1","keep 2"]}"#;
        let keep = r#"{type="filter",expr='body contains "keep"',drop_on_false=true}"#;
        let out = run(&format!("{JSON},{SPLIT},{keep}"), levels);
        assert_eq!(out, "keep 1\nkeep 2\n");
        let none = r#"{type="filter",expr='body contains "other"',drop_on_false=true}"#;
        assert_eq!(run(&format!("{JSON},{SPLIT},{none}"), levels), "");

        // One list in another, and no more events than the limit.
        let nested = r#"{"items":[[1,2],[3],4]}"#;
        let again = r#"{type="unwind",field="body",target="body"}"#;
        let out = run(&format!("{JSON},{SPLIT},{again}"), nested);
        assert_eq!(out, "1\n3\n4\n2\n");
        let long = format!("[{}1]", "1,".repeat(1000));
        let split = r#"{type="unwind",field="body",target="n",max_items=1024}"#;
        let out = run(&format!("{split},{split}"), &long);
        assert_eq!(out.lines().count(), MAX_UNWOUND_EVENTS + 1);
    }

    #[test]
    fn unwind_does_not_make_many_large_events() {
        let routes = |after: &str| {
            format!(
                r#"[[routes]]
                name = "r"
                filter = "true"
                pipeline = "p"
                [[pipelines]]
                name = "p"
                steps = [
                    {{type="parse_json"}},
                    {{type="unwind",field="items",target="item",max_items=1024}},
                    {after}
                ]"#
            )
        };
        let text = "x".repeat(1024 * 1024);
        let body = format!(r#"{{"text":"{text}","items":[{}1]}}"#, "1,".repeat(1000));
        for steps in ["", r#"{type="serialize_json"}"#] {
            let out = run_routes(&routes(steps), body.as_bytes());
            assert!(out.len() > MAX_UNWOUND_BYTES / 8, "{}", out.len());
            assert!(
                out.len() < MAX_UNWOUND_BYTES + 4 * body.len(),
                "{}",
                out.len()
            );
        }
        // All of them fit once the large texts are gone.
        let small = r#"{type="drop_fields",fields=["text","items"]},{type="set",field="body",value="small"}"#;
        let out = run_routes(&routes(small), body.as_bytes());
        assert_eq!(out, "small\n".repeat(1001));
    }

    #[test]
    fn events_made_by_unwind_go_through_later_routes() {
        let routes = r#"
            [[routes]]
            name = "split"
            filter = 'body contains "items"'
            pipeline = "split"
            final_route = false
            [[routes]]
            name = "odd"
            filter = 'body contains "odd"'
            pipeline = "mask"
            [[pipelines]]
            name = "split"
            steps = [{type="parse_json"},{type="unwind",field="items",target="body"}]
            [[pipelines]]
            name = "mask"
            steps = [{type="set",field="body",value="was odd"}]
        "#;
        let out = run_routes(routes, br#"{"items":["odd 1","even 2","odd 3"]}"#);
        assert_eq!(out, "was odd\neven 2\nwas odd\n");
    }

    #[test]
    fn routes_with_copy_leave_the_log_as_it_came() {
        const PIPELINES: &str = r#"
            [[pipelines]]
            name = "errors"
            steps = [{type="filter",expr='body contains "error"',drop_on_false=true},{type="set",field="body",value="page someone"}]
            [[pipelines]]
            name = "split"
            steps = [{type="parse_json"},{type="unwind",field="items",target="body"},{type="filter",expr='body != "b"',drop_on_false=true}]
            [[pipelines]]
            name = "mark"
            steps = [{type="set",field="body",value="marked"}]
            [[pipelines]]
            name = "as it is"
        "#;
        let route = |filter: &str, pipeline: &str, more: &str| {
            format!(
                "[[routes]]\nname = \"r\"\nfilter = '{filter}'\npipeline = \"{pipeline}\"\n{more}\n"
            )
        };
        let run = |routes: &[String], body: &str| {
            run_routes(&(routes.concat() + PIPELINES), body.as_bytes())
        };
        let errors = route("true", "errors", "copy = true");
        let rest = route("true", "as it is", "");

        // What a copy goes through does not change the log, or drop it.
        let both = [errors.clone(), rest.clone()];
        assert_eq!(run(&both, "an error"), "an error\npage someone\n");
        assert_eq!(run(&both, "all good"), "all good\n");

        // The routes after it see what it was, and the ones before it what they made of it.
        let marked = route("true", "mark", "final_route = false");
        let seen = route(r#"body == "marked""#, "as it is", "copy = true");
        let order = [marked.clone(), seen.clone(), rest.clone()];
        assert_eq!(run(&order, "x"), "marked\nmarked\n");
        assert_eq!(run(&[seen, marked, rest.clone()], "x"), "marked\n");

        // Only the copies are sent when no other route takes the log.
        let quiet = route(r#"body contains "quiet""#, "as it is", "");
        let only = [errors.clone(), errors.clone(), quiet];
        assert_eq!(run(&only, "an error"), "page someone\npage someone\n");
        assert_eq!(run(&only, "all good"), "");

        // A copy can become many logs, and each of many logs can be copied.
        let split = |more: &str| route("true", "split", more);
        let items = r#"{"items":["a","b","c"]}"#;
        assert_eq!(
            run(&[split("copy = true"), rest.clone()], items),
            format!("{items}\na\nc\n")
        );
        let each = [
            split("final_route = false"),
            route("true", "mark", "copy = true"),
            rest,
        ];
        assert_eq!(run(&each, items), "a\nc\nmarked\nmarked\n");

        // Personal data is hidden in a copy too.
        let out = run(
            &[route("true", "as it is", "copy = true")],
            "hi bob@example.com",
        );
        assert!(out.starts_with("hi ") && !out.contains("bob@"), "{out}");

        // One log does not become more than the limit.
        let list = format!("[{}1]", "1,".repeat(1000));
        let unwind = r#"
            [[pipelines]]
            name = "list"
            steps = [{type="unwind",field="body",target="body",max_items=1024}]"#;
        let mut many = vec![route("true", "list", "final_route = false")];
        many.extend(vec![route("true", "as it is", "copy = true"); 9]);
        let out = run_routes(&(many.concat() + PIPELINES + unwind), list.as_bytes());
        assert_eq!(out.lines().count(), MAX_UNWOUND_EVENTS + 1);
    }

    #[test]
    fn json_can_be_written_as_it_was_read() {
        let steps = r#"{type="parse_json"},{type="drop_fields",fields=["secret"]},{type="serialize_json",nested=true}"#;
        for (body, want) in [
            (
                r#"{"a":{"b":{"c":1,"d":[]},"e":"x"},"secret":"s","l":[{"id":1},{"id":2,"t":["p","q"]}],"o":{}}"#,
                r#"{"a":{"b":{"c":1,"d":[]},"e":"x"},"l":[{"id":1},{"id":2,"t":["p","q"]}],"o":{}}"#,
            ),
            (r#"{"0":true,"1":null}"#, r#"{"0":true,"1":null}"#),
            (
                r#"{"a":1,"a.b":2,".c":3,"d.":4}"#,
                r#"{"a":1,"a.b":2,".c":3,"d.":4}"#,
            ),
            ("{}", "{}"),
        ] {
            let out = run_steps(steps, body.as_bytes());
            assert_eq!(String::from_utf8_lossy(&out), want);
        }

        let steps = r#"{type="parse_json"},{type="unflatten",prefix="user_"},{type="set",field="o.in",value="1"},{type="serialize_json",nested=true}"#;
        let out = run_steps(steps, br#"{"user_name":"x","user_id":7,"o":{}}"#);
        assert_eq!(
            String::from_utf8_lossy(&out),
            r#"{"o":{"in":"1"},"user":{"name":"x","id":7}}"#
        );
        // (without it each field has its whole name)
        let steps = r#"{type="parse_json"},{type="serialize_json"}"#;
        let out = run_steps(steps, br#"{"a":{"b":[1],"c":{},"d":[]}}"#);
        assert_eq!(
            String::from_utf8_lossy(&out),
            r#"{"a.b.0":1,"a.c":{},"a.d":[]}"#
        );
    }

    #[test]
    fn serialize_keeps_text_that_no_parser_could_read() {
        const JSON: &str = r#"{type="parse_json"},{type="redact_pii"},{type="serialize_json"}"#;
        const KV: &str = r#"{type="parse_kv"},{type="redact_pii"},{type="serialize_kv"}"#;

        // Plain text keeps its words and still has personal data hidden.
        for steps in [JSON, KV] {
            let out = run_steps(steps, b"payment failed for jane.doe@example.com");
            assert!(contains_subslice(&out, b"payment failed for "), "{steps}");
            assert!(!contains_subslice(&out, b"jane.doe@example.com"), "{steps}");
        }

        // Dates in brackets are text, not a JSON array.
        let dated = b"[2026-12-27 10:00] ERROR disk full";
        assert_eq!(run_steps(JSON, dated), dated);

        // Readable JSON is still rewritten from its fields.
        let trimmed = run_steps(
            r#"{type="parse_json"},{type="drop_fields",fields=["b"]},{type="serialize_json"}"#,
            br#"{"a":"1","b":"2"}"#,
        );
        assert_eq!(trimmed, br#"{"a":"1"}"#);

        // One parser that works is enough, whatever the order.
        for steps in [
            r#"{type="parse_json"},{type="parse_kv"},{type="serialize_json"}"#,
            r#"{type="parse_kv"},{type="parse_json"},{type="serialize_json"}"#,
        ] {
            assert_eq!(run_steps(steps, b"a=x"), br#"{"a":"x"}"#, "{steps}");
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn unread_text_never_carries_what_a_step_removes() {
        const DROP: &str = r#"{type="drop_fields",fields=["user.password"]}"#;
        const KEEP: &str = r#"{type="keep_fields",fields=["level"]}"#;
        const SET: &str = r#"{type="set",field="password",value="x"}"#;
        const JSON: &str = r#"{type="parse_json"}"#;
        const OUT: &str = r#"{type="redact_pii"},{type="serialize_json"}"#;

        // Broken JSON goes out as the fields that were read, whatever is left in the text.
        for steps in [DROP, KEEP] {
            for body in [
                br#"{"level":"info","user":{"password":"hunter2"},"msg":"cut o"#.as_slice(),
                br#"{password:"hunter2"}"#,
                br#"[{"password":"hunter2"}]"#,
            ] {
                let out = run_steps(&format!("{JSON},{steps},{OUT}"), body);
                assert!(out.starts_with(b"{"), "{steps} {out:?}");
            }
        }

        // Plain text that spells out the field, or has fields not on the keep list.
        for steps in [DROP, KEEP, SET] {
            for body in [
                b"login password=hunter2".as_slice(),
                b"login Password : hunter2",
                br#"login {"password": "hunter2"}"#,
                br#"login {\"password\":\"hunter2\"}"#,
                b"login <password>hunter2</password>",
                b"login password hunter2",
            ] {
                let out = run_steps(&format!("{JSON},{steps},{OUT}"), body);
                assert!(!contains_subslice(&out, b"hunter2"), "{steps} {out:?}");
            }
        }
        let text = b"passwords rotated on db-01";
        assert_eq!(run_steps(&format!("{JSON},{DROP},{OUT}"), text), text);

        // Fields read from anywhere make the record, not the body text.
        let out = run_steps(
            r#"{type="parse_json"},{type="set",field="extra",value="b=2"},{type="parse_kv",source="extra"},{type="drop_fields",fields=["extra"]},{type="serialize_json"}"#,
            b"plain words",
        );
        assert_eq!(out, br#"{"b":2}"#);

        // Escaped personal data cannot be seen by the text scan.
        for body in [
            br#"{"user":"jane\u0040example.com"#.as_slice(),
            br#"login "jane\u0040example.com""#,
            br"login jane\x40example.com",
            b"login jane&#64;example.com",
            b"login jane&#x40;example.com",
            b"login jane&commat;example.com",
            br"login jane\u{40}example.com",
            b"GET /reset?user=jane%40example.com 200",
        ] {
            let out = run_steps(&format!("{JSON},{OUT}"), body);
            assert!(!contains_subslice(&out, b"example.com"), "{out:?}");
        }

        // Fields taken out by regex_extract or parse_avro are the record from then on.
        let regex =
            r#"{type="regex_extract",pattern="pin ([0-9]+) for ([a-z]+)",fields=["pin","user"]}"#;
        let drop_pin = r#"{type="drop_fields",fields=["pin"]}"#;
        let out = run_steps(
            &format!("{JSON},{regex},{drop_pin},{OUT}"),
            b"pin 9911 for jane",
        );
        assert_eq!(out, br#"{"user":"jane"}"#);
        let avro = r#"{type="parse_avro",schema_json='{"type":"record","name":"r","fields":[{"name":"pin","type":"string"},{"name":"user","type":"string"}]}'}"#;
        let out = run_steps(
            &format!("{JSON},{avro},{drop_pin},{OUT}"),
            b"\x089911\x08jane",
        );
        assert_eq!(out, br#"{"user":"jane"}"#);

        // A record with a stray byte at the end is still not text.
        let out = run_steps(
            &format!("{JSON},{avro},{drop_pin},{OUT}"),
            b"\x089911\x08jane!",
        );
        assert!(!contains_subslice(&out, b"9911"), "{out:?}");

        // Cut-off XML goes out as its fields, and attribute names carry an @ in the config.
        let attr = r#"{type="drop_fields",fields=["login.@password"]}"#;
        for body in [
            br#"<login password="hunter2" user="bob"#.as_slice(),
            b"login password=hunter2",
        ] {
            let out = run_steps(&format!(r#"{{type="parse_xml"}},{attr},{OUT}"#), body);
            assert!(!contains_subslice(&out, b"hunter2"), "{out:?}");
        }

        // Names given by position are never in the text, so a later drop or set ends it.
        let set_pin = r#"{type="set",field="pin",value="x"}"#;
        for step in [drop_pin, set_pin] {
            let out = run_steps(&format!("{regex},{step},{OUT}"), b"code 9911 jane");
            assert!(!contains_subslice(&out, b"9911"), "{step} {out:?}");
        }
        let text = b"disk full on db-01";
        assert_eq!(run_steps(&format!("{regex},{OUT}"), text), text);

        // A place in a list is dropped by the name of the list.
        for field in ["tokens.0", "tokens[0]", "0"] {
            let out = run_steps(
                &format!(r#"{JSON},{{type="drop_fields",fields=["{field}"]}},{OUT}"#),
                br#"app: {"tokens":["hunter2"]}"#,
            );
            assert!(!contains_subslice(&out, b"hunter2"), "{field} {out:?}");
        }

        // A copy of the body that is dropped again takes the body with it.
        for copy in [
            r#"{type="copy_field",from="body",to="tmp"}"#,
            r#"{type="set",field="tmp",value="${body}"}"#,
            r#"{type="eval",field="tmp",expr="body"}"#,
        ] {
            let out = run_steps(
                &format!(r#"{JSON},{copy},{{type="drop_fields",fields=["tmp"]}},{OUT}"#),
                b"pin 9911 for jane",
            );
            assert!(!contains_subslice(&out, b"9911"), "{copy} {out:?}");
            for steps in [
                format!(r#"{copy},{JSON},{{type="drop_fields",fields=["tmp"]}},{OUT}"#),
                format!(r#"{copy},{{type="drop_fields",fields=["tmp"]}},{JSON},{OUT}"#),
                format!("{copy},{KEEP},{JSON},{OUT}"),
            ] {
                let out = run_steps(&steps, b"pin 9911 for jane");
                assert!(!contains_subslice(&out, b"9911"), "{steps} {out:?}");
            }
        }

        // A list in the body that is split into a field is no longer text.
        let unwind = r#"{type="unwind",field="body",target="tmp"}"#;
        let drop_tmp = r#"{type="drop_fields",fields=["tmp"]}"#;
        for steps in [
            format!("{JSON},{unwind},{drop_tmp},{OUT}"),
            format!("{unwind},{drop_tmp},{JSON},{OUT}"),
            format!("{JSON},{unwind},{KEEP},{OUT}"),
        ] {
            let out = run_steps(&steps, b"[9911, 4242]");
            assert!(!contains_subslice(&out, b"9911"), "{steps} {out:?}");
        }

        // Once a step writes the body, the record goes out as its fields.
        for copy in [
            r#"{type="copy_field",from="secret",to="body"}"#,
            r#"{type="set",field="body",value="${secret}"}"#,
            r#"{type="eval",field="body",expr="secret"}"#,
            r#"{type="unwind",field="secret",target="body"}"#,
        ] {
            let drop = r#"{type="drop_fields",fields=["secret"]}"#;
            for steps in [
                format!(
                    r#"{{type="set",field="secret",value="hunter2"}},{JSON},{copy},{drop},{OUT}"#
                ),
                format!(
                    r#"{{type="set",field="secret",value="hunter2"}},{copy},{drop},{JSON},{OUT}"#
                ),
            ] {
                let out = run_steps(&steps, b"plain words");
                assert!(out.starts_with(b"{"), "{steps} {out:?}");
            }
        }

        // Paths and links are not escapes.
        for text in [
            br"open C:\users\xampp failed".as_slice(),
            b"GET /a%20b?c=1&d=2 200",
        ] {
            assert_eq!(run_steps(&format!("{JSON},{OUT}"), text), text);
        }

        // A dropped field may be spelled another way in the text once fields are renamed.
        let out = run_steps(
            &format!(
                r#"{{type="parse_syslog"}},{{type="normalize_schema",schema="ecs"}},{{type="drop_fields",fields=["user.name"]}},{OUT}"#
            ),
            b"login user=bob",
        );
        assert!(!contains_subslice(&out, b"bob"), "{out:?}");
        let out = run_steps(
            &format!(
                r#"{{type="parse_json"}},{{type="normalize_schema",schema="ecs"}},{{type="set",field="user.name",value="x"}},{OUT}"#
            ),
            b"login user=bob",
        );
        assert!(!contains_subslice(&out, b"bob"), "{out:?}");
    }

    #[test]
    fn unread_text_is_remembered_across_routes() {
        let cfg: PipelinesConfig = toml::from_str(
            r#"
            enabled = true
            [[routes]]
            name = "first"
            filter = "true"
            pipeline = "trim"
            final_route = false
            [[routes]]
            name = "second"
            filter = "true"
            pipeline = "out"
            [[pipelines]]
            name = "trim"
            steps = [{ type = "parse_json" }, { type = "drop_fields", fields = ["password"] }]
            [[pipelines]]
            name = "out"
            steps = [{ type = "parse_cef" }, { type = "serialize_json" }]
            "#,
        )
        .unwrap();
        let engine = PipelineEngine::compile(&cfg).unwrap();
        let mut state = PipelineVmState::new(&engine, None);
        let mut tape = EventTape::default();
        for body in [
            br#"{"a":"1","password":"hunter2","#.as_slice(),
            b"password=hunter2",
        ] {
            let ev = tape.push_event(EventKind::Log, 0, 9, b"svc", body);
            engine.execute_event(&mut tape, ev, &mut state, None, None, 100);
            let out = tape.slice(tape.event(ev).unwrap().body);
            assert!(!contains_subslice(out, b"hunter2"), "{out:?}");
        }
    }

    fn run_unwind(routes: &str, body: &[u8]) -> (ExecutionOutcome, Vec<(bool, String)>) {
        let cfg: PipelinesConfig = toml::from_str(&format!("enabled = true\n{routes}")).unwrap();
        let pii = PiiFirewall::compile(&PiiConfig {
            enabled: true,
            default_action: PiiAction::Mask,
            detect_email: true,
            ..PiiConfig::default()
        })
        .unwrap();
        let engine = PipelineEngine::compile(&cfg).unwrap();
        let mut state = PipelineVmState::new(&engine, None);
        let mut tape = EventTape::default();
        let ev = tape.push_event(EventKind::Log, 0, 9, b"svc", body);
        let outcome = engine.execute_event(&mut tape, ev, &mut state, Some(&pii), None, 100);
        let events = (0..tape.len())
            .map(|i| {
                let e = tape.event(i).unwrap();
                let body = String::from_utf8_lossy(tape.slice(e.body)).into_owned();
                (e.dropped, body)
            })
            .collect();
        (outcome, events)
    }

    #[test]
    fn steps_after_unwind_run_on_every_item() {
        const BODY: &[u8] =
            br#"{"secret":"hunter2","users":["a@example.com","b@example.com","c"]}"#;
        const TAIL: &str =
            r#"{type="keep_fields",fields=["user"]},{type="redact_pii"},{type="serialize_json"}"#;
        let want = [
            r#"{"user":"[REDACTED:EMAIL]"}"#,
            r#"{"user":"[REDACTED:EMAIL]"}"#,
            r#"{"user":"c"}"#,
        ];

        // In the same route.
        let split = r#"{type="parse_json"},{type="unwind",field="users",target="user"}"#;
        let (outcome, events) = run_unwind(
            &format!(
                "[[routes]]\nname=\"r\"\nfilter=\"true\"\npipeline=\"p\"\n\
                 [[pipelines]]\nname=\"p\"\nsteps=[{split},{TAIL}]"
            ),
            BODY,
        );
        assert!(!outcome.dropped);
        assert_eq!(events, want.map(|w| (false, w.to_owned())));

        // In the next route.
        let two_routes = |filter: &str| {
            format!(
                "[[routes]]\nname=\"a\"\nfilter=\"true\"\npipeline=\"split\"\nfinal_route=false\n\
                 [[routes]]\nname=\"b\"\nfilter=\"true\"\npipeline=\"out\"\n\
                 [[pipelines]]\nname=\"split\"\nsteps=[{split}]\n\
                 [[pipelines]]\nname=\"out\"\nsteps=[{filter}{TAIL}]"
            )
        };
        let (_, events) = run_unwind(&two_routes(""), BODY);
        assert_eq!(events, want.map(|w| (false, w.to_owned())));

        // Each item is kept or dropped by itself, and the log only counts as dropped with all of them.
        let only = |expr: &str| format!("{{type=\"filter\",expr='{expr}',drop_on_false=true}},");
        let (outcome, events) = run_unwind(&two_routes(&only(r#"user == "c""#)), BODY);
        assert!(!outcome.dropped);
        assert_eq!(
            events.iter().map(|e| e.0).collect::<Vec<_>>(),
            [true, true, false]
        );
        assert_eq!(events[2].1, want[2]);
        let (outcome, events) = run_unwind(&two_routes(&only(r#"user == "z""#)), BODY);
        assert!(outcome.dropped && events.iter().all(|e| e.0));
    }

    #[test]
    fn several_unwind_steps_cannot_multiply_without_limit() {
        let list = format!("[{}]", vec!["1"; 200].join(","));
        let step =
            |f: &str| format!(r#"{{type="unwind",field="{f}",target="{f}1",max_items=1024}}"#);
        let (_, events) = run_unwind(
            &format!(
                "[[routes]]\nname=\"r\"\nfilter=\"true\"\npipeline=\"p\"\n\
                 [[pipelines]]\nname=\"p\"\nsteps=[{},{},{}]",
                step("a"),
                step("b"),
                step("c")
            ),
            format!(r#"{{"a":{list},"b":{list},"c":{list}}}"#).as_bytes(),
        );
        assert!(
            events.len() > 200 && events.len() <= MAX_UNWOUND_EVENTS + 1,
            "{}",
            events.len()
        );
    }

    #[test]
    fn unwind_of_a_large_log_stays_within_the_byte_limit() {
        let items = vec!["\"x@example.com\""; 300].join(",");
        let body = format!(
            r#"{{"pad":"{}","users":[{items}]}}"#,
            "p".repeat(MAX_UNWOUND_BYTES / 100)
        );
        let run = |tail: &str| {
            run_unwind(
                &format!(
                    "[[routes]]\nname=\"r\"\nfilter=\"true\"\npipeline=\"p\"\n\
                     [[pipelines]]\nname=\"p\"\nsteps=[{{type=\"parse_json\"}},\
                     {{type=\"unwind\",field=\"users\",target=\"user\",max_items=1024}},{tail}]"
                ),
                body.as_bytes(),
            )
            .1
        };
        // The items share the body, so all 300 fit.
        let small = run(r#"{type="keep_fields",fields=["user"]},{type="serialize_json"}"#);
        assert_eq!(small.iter().filter(|e| !e.0).count(), 300);

        // Masking rewrites the body for every item: what does not fit is dropped, never sent raw.
        let large = run(r#"{type="redact_pii"}"#);
        let kept: Vec<_> = large.iter().filter(|e| !e.0).collect();
        assert!(!kept.is_empty() && kept.len() < 300, "{}", kept.len());
        assert!(kept.iter().all(|e| !e.1.contains("x@example.com")));
    }

    #[test]
    fn unwound_items_remember_what_was_read_from_the_body() {
        // The text spells out no field, so every item keeps it, in the same and in the next route.
        let steps = r#"{type="set",field="ids",value="[1,2]"},{type="parse_json"},{type="unwind",field="ids",target="id"}"#;
        let (_, events) = run_unwind(
            &format!(
                "[[routes]]\nname=\"a\"\nfilter=\"true\"\npipeline=\"split\"\nfinal_route=false\n\
                 [[routes]]\nname=\"b\"\nfilter=\"true\"\npipeline=\"out\"\n\
                 [[pipelines]]\nname=\"split\"\nsteps=[{steps}]\n\
                 [[pipelines]]\nname=\"out\"\nsteps=[{{type=\"serialize_json\"}}]"
            ),
            b"disk full on db-01",
        );
        assert_eq!(events, vec![(false, "disk full on db-01".to_owned()); 2]);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn a_filter_reads_a_log_the_same_with_and_without_a_tape() {
        use crate::destinations::fields::{SyslogHeader, SyslogNumbers};
        fn field(number: u8, bytes: &[u8]) -> Vec<u8> {
            let mut out = vec![(number << 3) | 2, u8::try_from(bytes.len()).unwrap()];
            out.extend_from_slice(bytes);
            out
        }
        let pair = |name: &str, any: &[u8]| [field(1, name.as_bytes()), field(2, any)].concat();
        let text = |s: &str| field(1, s.as_bytes());
        let half = [vec![0x21], 0.5f64.to_le_bytes().to_vec()].concat();
        let inside = [
            pair("word", &text("deep")),
            pair("count", &[0x18, 7]),
            pair("half", &half),
            pair("yes", &[0x10, 1]),
            pair("no", &[0x10, 0]),
        ];
        let inside: Vec<u8> = inside.iter().flat_map(|pair| field(1, pair)).collect();
        let record: Vec<u8> = [
            pair("r.text", &text("from the record")),
            pair("r.yes", &[0x10, 1]),
            pair("r.count", &[0x18, 42]),
            pair("r.half", &half),
            pair("r.map", &field(6, &inside)),
            pair("r.list", &field(5, &field(1, &text("one")))),
            pair("r.bytes", &field(7, b"raw")),
            pair("r.none", &[]),
        ]
        .iter()
        .flat_map(|pair| field(6, pair))
        .collect();

        let header = SyslogHeader {
            numbers: Some(SyslogNumbers {
                priority: 134,
                version: Some(1),
            }),
            host: Some(b"edge-1"),
            app: Some(b"shop"),
            process: Some(b"42"),
            message: Some(b"ID7"),
            words: b"",
            has_data: false,
        };
        let mut made = EventTape::default();
        let ev = made.push_event(EventKind::Log, 1, 9, b"shop", b"text");
        let _ = made.set_str(ev, b"t.text", b"from a step");
        let json = made.push_bytes(br#"{"a":{"b":5}}"#);
        for (name, value) in [
            (&b"t.count"[..], FieldValue::Int(42)),
            (b"t.half", FieldValue::Float(0.5)),
            (b"t.yes", FieldValue::Bool(true)),
            (b"t.none", FieldValue::Null),
            (b"t.json", FieldValue::Json(json)),
            (b"host", FieldValue::Null),
        ] {
            let _ = made.set_field(ev, name, value);
        }
        let own = [(&b"o.text"[..], "said by Hallow".to_owned())];
        let plain = LogFields {
            list: &[(b"l.text", b"from the source"), (b"l.a.b", b"42")],
            own: &own,
            syslog: Some(&header),
            record: &record,
            ..Default::default()
        };
        let with_tape = LogFields {
            tape: Some((&made, ev)),
            ..plain
        };
        let replaced = LogFields {
            tape_replaces: true,
            ..with_tape
        };

        let names = [
            "service",
            "body",
            "severity",
            "timestamp_ns",
            "host",
            "app_name",
            "proc_id",
            "msg_id",
            "syslog",
            "syslog.priority",
            "syslog.facility",
            "syslog.severity",
            "syslog.version",
            "l.text",
            "l.a",
            "l.a.b",
            "o.text",
            "r.text",
            "r.yes",
            "r.count",
            "r.half",
            "r.map",
            "r.map.word",
            "r.map.count",
            "r.map.half",
            "r.map.yes",
            "r.map.no",
            "r.map.other",
            "r.list",
            "r.bytes",
            "r.none",
            "r",
            "t",
            "t.text",
            "t.count",
            "t.half",
            "t.yes",
            "t.none",
            "t.json",
            "t.json.a.b",
            "nowhere",
        ];
        let mut filters: Vec<String> = Vec::new();
        for name in names {
            filters.push(format!("exists({name})"));
            filters.push(format!(r#"{name} contains "e""#));
            filters.push(format!(r#"{name} ~= "^(from|edge|deep)""#));
            for right in [
                "42",
                "7",
                "0.5",
                "true",
                "false",
                r#""shop""#,
                r#""134""#,
                r#""""#,
            ] {
                filters.push(format!("{name} == {right}"));
                filters.push(format!("{name} != {right}"));
            }
            filters.push(format!("{name} >= 1 && !({name} > 42)"));
            filters.push(format!(r#"{name} == 42 || service == "nobody""#));
        }
        let mut found = 0;
        let mut tape = EventTape::default();
        for filter in filters {
            let made = AlwaysSendFilters::compile(std::slice::from_ref(&filter)).unwrap();
            assert!(made.can_eval_direct(), "{filter}");
            let mut caches = made.create_caches();
            for (kind, fields) in [("plain", &plain), ("tape", &with_tape), ("new", &replaced)] {
                let log = LogOf {
                    service: b"shop",
                    severity: 9,
                    timestamp_ns: 1,
                    text: b"text of the log",
                    fields,
                    outputs: 0,
                };
                let direct = made.matches_log(&log, &mut caches);
                let by_tape = made.matches_log_on_tape(&log, &mut tape, &mut caches);
                assert_eq!(direct, by_tape, "{filter} ({kind})");
                found += u32::from(direct);
            }
        }
        assert!(found > 500, "only {found} found something");
    }
}
