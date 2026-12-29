//! Compiled zero-allocation pipeline bytecode VM, metrics-from-logs aggregator,
//! and OCSF / ECS / Splunk CIM enterprise schema normalization presets (`#![forbid(unsafe_code)]`).
//!
//! Declarative TOML routes and transform stages are compiled once at startup or live reload
//! into flat, immutable bytecode (`PipelineEngine`). Each shard keeps a reusable
//! [`PipelineVmState`] holding pre-allocated scratch buffers, `regex-automata` caches,
//! suppression windows, and bounded-cardinality metrics-from-logs accumulators so steady-state
//! execution performs **zero heap allocations**.

use crate::avro::{AvroSchema, parse_confluent_wire_header};
use crate::config::LogLevel;
use crate::expr::{CompiledExpr, unwind_json_array};
use crate::lookup::LookupRegistry;
use crate::obslog::RateLimitedLog;
use crate::pii::{PiiCache, PiiFirewall};
use crate::red::DURATION_BOUNDS_MS;
use crate::sources::cloud_streams::decode_base64;
use crate::stateful::{
    CorrelateSpec, CorrelatedSession, DEFAULT_MAX_GROUPS, DEFAULT_MAX_SAMPLES_PER_GROUP,
    SessionCorrelator, WindowAggregateSpec, WindowAggregator,
};
use crate::tape::{
    EventTape, FieldValue, MAX_KEY_BYTES, YEAR_FROM_CLOCK, parse_cef_into, parse_csv_into,
    parse_json_into, parse_kv_into, parse_leef_into, parse_syslog_into, parse_timestamp_ns,
    parse_xml_into,
};
use crate::wire::{append_len_field, encode_varint};
use regex_automata::Input;
use regex_automata::meta::{Cache as MetaCache, Regex as MetaRegex};
use regex_automata::util::captures::Captures;
use regex_automata::util::syntax;
use serde::Deserialize;
use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt::{self, Write as _};
use std::sync::atomic::{AtomicU64, Ordering};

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
        steps.any(|step| {
            matches!(
                step,
                TransformStep::Suppress { .. }
                    | TransformStep::AggregateMetric { .. }
                    | TransformStep::WindowAggregate { .. }
                    | TransformStep::Correlate { .. }
            )
        })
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
    /// Logical destination tag emitted on match (default `"default"`). `"null"` drops the logs.
    #[serde(default = "default_output_name")]
    pub output: String,
    /// Stop evaluating subsequent routes after this route matches (default `true`).
    #[serde(default = "default_true_bool")]
    pub final_route: bool,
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
    ParseJson {
        #[serde(default)]
        source: String,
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
    /// Parse RFC 3339 / Unix epoch / CLF / Syslog timestamp from `field` (or body) into `timestamp_ns`.
    AutoTimestamp {
        #[serde(default)]
        field: String,
    },
    /// Set `field` to a literal string or `${other_field}` reference.
    Set { field: String, value: String },
    /// Copy typed value from `from` field into `to` field.
    CopyField { from: String, to: String },
    /// Rename field key in-place.
    Rename { from: String, to: String },
    /// Tombstone-drop one or more fields.
    DropFields { fields: Vec<String> },
    /// Tombstone-drop every field NOT listed in `fields`.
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
    SerializeJson {
        #[serde(default)]
        target_field: String,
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
    /// Bounded multi-event session correlation with `LRU` eviction and optional end marker.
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

/// Outcome of executing routes/pipelines on a single [`EventTape`] event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecutionOutcome {
    /// Nothing is left of the event, nor of any that `unwind` made of it.
    pub dropped: bool,
    pub matched_any_route: bool,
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

fn tokenize_expr(input: &str) -> Result<Vec<Token>, PipelineError> {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut out = Vec::new();
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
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
                i += 1;
                while i < bytes.len() && is_ident_cont(bytes[i]) {
                    i += 1;
                }
                out.push(Token::Ident(input[start..i].to_owned()));
            }
            _ => {
                return Err(PipelineError::InvalidExpr {
                    expr: input.to_owned(),
                    message: format!("unexpected character '{}'", b as char),
                });
            }
        }
    }
    Ok(out)
}

const fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'@'
}

const fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'@')
}

struct ExprParser<'a> {
    raw: &'a str,
    tokens: Vec<Token>,
    pos: usize,
    regexes: &'a mut Vec<MetaRegex>,
}

impl<'a> ExprParser<'a> {
    fn parse(raw: &'a str, regexes: &'a mut Vec<MetaRegex>) -> Result<Expr, PipelineError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(Expr::Const(true));
        }
        let tokens = tokenize_expr(trimmed)?;
        let mut parser = Self {
            raw: trimmed,
            tokens,
            pos: 0,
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
        self.parse_atom()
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

        Ok(Expr::Cmp {
            field: ident.into_bytes(),
            op,
            rhs,
        })
    }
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
        Expr::Exists(field) => resolve_event_value(tape, event_idx, field).is_some(),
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
        b"severity" => Some(ResolvedVal::Int(i64::from(ev.severity))),
        b"timestamp_ns" => Some(ResolvedVal::Int(
            i64::try_from(ev.timestamp_ns).unwrap_or(i64::MAX),
        )),
        _ => match tape.get_field(event_idx, field)? {
            FieldValue::Str(r) => Some(ResolvedVal::Str(tape.slice(r))),
            FieldValue::Int(v) => Some(ResolvedVal::Int(v)),
            FieldValue::Float(v) => Some(ResolvedVal::Float(v)),
            FieldValue::Bool(v) => Some(ResolvedVal::Bool(v)),
            FieldValue::Null => Some(ResolvedVal::Null),
        },
    }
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
        CmpOp::Eq | CmpOp::Neq => {
            let eq = match (lhs, rhs) {
                (ResolvedVal::Str(a), LiteralVal::Str(b)) => a == b.as_slice(),
                (ResolvedVal::Int(a), LiteralVal::Int(b)) => a == *b,
                (ResolvedVal::Float(a), LiteralVal::Float(b)) => (a - *b).abs() < 1e-9,
                (ResolvedVal::Bool(a), LiteralVal::Bool(b)) => a == *b,
                (ResolvedVal::Str(a), LiteralVal::Int(b)) => std::str::from_utf8(a)
                    .ok()
                    .and_then(|s| s.parse::<i64>().ok())
                    .is_some_and(|v| v == *b),
                _ => false,
            };
            if op == CmpOp::Eq { eq } else { !eq }
        }
        CmpOp::Gt | CmpOp::Gte | CmpOp::Lt | CmpOp::Lte => {
            let Some(lv) = resolved_as_f64(lhs) else {
                return false;
            };
            #[allow(clippy::cast_precision_loss)]
            let rv = match rhs {
                LiteralVal::Int(i) => *i as f64,
                LiteralVal::Float(f) => *f,
                _ => return false,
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

#[allow(clippy::cast_precision_loss)]
fn resolved_as_f64(v: ResolvedVal<'_>) -> Option<f64> {
    match v {
        ResolvedVal::Int(i) => Some(i as f64),
        ResolvedVal::Float(f) => Some(f),
        ResolvedVal::Str(b) => std::str::from_utf8(b).ok()?.trim().parse::<f64>().ok(),
        _ => None,
    }
}

// ============================================================================
// 4. Compiled Bytecode Ops & Stateful Shard VM
// ============================================================================

#[derive(Debug, Clone)]
enum SetValueTemplate {
    Literal(Vec<u8>),
    FieldRef(Vec<u8>),
}

#[derive(Debug, Clone)]
enum CompiledOp {
    Filter {
        expr: Expr,
        drop_on_false: bool,
    },
    ParseJson {
        source: Vec<u8>,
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

#[derive(Debug, Clone)]
struct CompiledRoute {
    filter: Expr,
    pipeline_idx: usize,
    output_idx: usize,
    /// Its output is `null`.
    drops: bool,
    final_route: bool,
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
    uses: Uses,
    metrics: PipelineMetrics,
}

/// What the routes and their steps do with the text and the fields of a log. What they leave alone
/// does not have to be on the tape.
#[derive(Debug, Default)]
struct Uses {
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
            Expr::Not(inner) => self.read_by(inner),
            Expr::And(a, b) | Expr::Or(a, b) => {
                self.read_by(a);
                self.read_by(b);
            }
        }
    }

    fn add(&mut self, op: &CompiledOp, engine: &PipelineEngine) {
        match op {
            CompiledOp::DropEvent => {}
            CompiledOp::RedactPii => self.masks = true,
            CompiledOp::Filter { expr, .. } => self.read_by(expr),
            CompiledOp::ParseJson { source }
            | CompiledOp::ParseKv { source }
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
            CompiledOp::DropFields(fields) => fields.iter().for_each(|name| self.field(name)),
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
    /// Whether no step uses the field `name`, so that it does not have to be on the tape.
    pub(crate) fn leaves_alone(&self, name: &[u8]) -> bool {
        !self.uses.all_fields && !self.uses.fields.iter().any(|used| used == name)
    }

    /// Whether steps can add fields whose names are not known before.
    pub(crate) const fn adds_fields(&self) -> bool {
        self.uses.adds_fields
    }

    /// Whether the text of a log has to be on the tape.
    pub(crate) fn reads_body(&self) -> bool {
        self.uses.body != BodyUse::None
    }

    /// Whether `redact_pii` can leave the text of a log to the one who writes it.
    pub(crate) fn can_mask_body_late(&self) -> bool {
        self.uses.body != BodyUse::Masked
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
            for step in &p.steps {
                ops.push(engine.compile_step(step)?);
            }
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
            let out_name = if r.output.trim().is_empty() {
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
                drops: r.output.trim() == "null",
                final_route: r.final_route,
            });
        }
        engine.uses = Uses::of(&engine);
        Ok(engine)
    }

    #[allow(clippy::too_many_lines)]
    fn compile_step(&mut self, step: &TransformStep) -> Result<CompiledOp, PipelineError> {
        match step {
            TransformStep::Filter {
                expr,
                drop_on_false,
            } => Ok(CompiledOp::Filter {
                expr: ExprParser::parse(expr, &mut self.regexes)?,
                drop_on_false: *drop_on_false,
            }),
            TransformStep::ParseJson { source } => Ok(CompiledOp::ParseJson {
                source: source.as_bytes().to_vec(),
            }),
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
                let tmpl = if let Some(inner) =
                    value.strip_prefix("${").and_then(|s| s.strip_suffix('}'))
                {
                    SetValueTemplate::FieldRef(inner.as_bytes().to_vec())
                } else {
                    SetValueTemplate::Literal(value.as_bytes().to_vec())
                };
                Ok(CompiledOp::Set {
                    field: field.as_bytes().to_vec(),
                    value: tmpl,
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
            TransformStep::SerializeJson { target_field } => Ok(CompiledOp::SerializeJson {
                target_field: target_field.as_bytes().to_vec(),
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
                output_idx: None,
            };
        }
        state.tally.events_in += 1;
        let start = Place::start_of(event_idx);
        let tape_len = tape.bytes().len();
        let output_idx = self.run_routes(tape, start, state, pii, lookups, now_ms);
        if !state.unwound.is_empty() {
            let max_len = tape_len + MAX_UNWOUND_BYTES;
            self.run_unwound(tape, event_idx, max_len, state, pii, lookups, now_ms);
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
        } else if output_idx.is_some() {
            state.tally.transformed += 1;
        }
        ExecutionOutcome {
            dropped,
            matched_any_route: output_idx.is_some(),
            output_idx,
        }
    }

    /// Runs the steps after `unwind` on the events it made of `event_idx`. Those that would take
    /// the tape and what comes out of it over `max_len` bytes are dropped.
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
    ) {
        let out_len = |tape: &EventTape, idx: usize| match tape.event(idx) {
            Some(event) if !event.dropped => tape.text_len(idx),
            _ => 0,
        };
        let mut len = out_len(tape, event_idx);
        let mut too_many = 0;
        let mut next = 0;
        while let Some(&place) = state.unwound.get(next) {
            next += 1;
            if len + tape.bytes().len() <= max_len {
                self.run_routes(tape, place, state, pii, lookups, now_ms);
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
    }

    /// Runs the routes that match an event, from `at` on, and gives the output of the last one.
    fn run_routes(
        &self,
        tape: &mut EventTape,
        mut at: Place,
        state: &mut PipelineVmState,
        pii: Option<&PiiFirewall>,
        lookups: Option<&LookupRegistry>,
        now_ms: u64,
    ) -> Option<usize> {
        let (mut output_idx, mut drops) = (None, false);
        for (route_idx, route) in self.routes.iter().enumerate().skip(at.route_idx) {
            // An event made by `unwind` is already past the filter.
            if at.op_idx == 0 {
                let caches = &mut state.regex_caches;
                if !eval_expr(&route.filter, tape, at.event_idx, &self.regexes, caches) {
                    continue;
                }
                state.tally.routes_matched += 1;
            }
            (output_idx, drops) = (Some(route.output_idx), route.drops);
            at.route_idx = route_idx;
            let ops = &self.pipelines[route.pipeline_idx];
            self.run_ops(ops, tape, &mut at, state, pii, lookups, now_ms);
            at.op_idx = 0;

            let is_dropped = tape.event(at.event_idx).is_some_and(|e| e.dropped);
            if is_dropped || route.final_route {
                break;
            }
        }
        if drops && let Some(event) = tape.event_mut(at.event_idx) {
            event.dropped = true;
        }
        // No step masked it. An event that no route took is masked by the caller.
        let event = tape.event(at.event_idx);
        if output_idx.is_some() && event.is_some_and(|event| !event.dropped && !event.masked) {
            mask_event(tape, at.event_idx, state, pii);
        }
        output_idx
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
            op_idx: first_op,
            ref mut body_text,
        } = *at;
        for (op_idx, op) in ops.iter().enumerate().skip(first_op) {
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
                CompiledOp::ParseJson { source } => {
                    if copy_source_bytes(tape, event_idx, source, &mut state.scratch_a) {
                        let read = parse_json_into(tape, event_idx, &state.scratch_a).is_ok();
                        body_text.note(source, &state.scratch_a, read);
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
                        let mut hdr_refs: [&str; 64] = [""; 64];
                        let hlen = headers.len().min(hdr_refs.len());
                        for (dst, src) in hdr_refs[..hlen].iter_mut().zip(headers.iter()) {
                            *dst = src.as_str();
                        }
                        let read = parse_csv_into(
                            tape,
                            event_idx,
                            &state.scratch_a,
                            &hdr_refs[..hlen],
                            *delimiter,
                        ) > 0;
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
                        && let Some(ts) = parse_timestamp_ns(&state.scratch_a, YEAR_FROM_CLOCK)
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
                        if copy_source_bytes(tape, event_idx, src, &mut state.scratch_a) {
                            set_event_or_field_str(tape, event_idx, field, &state.scratch_a);
                        }
                    }
                },
                CompiledOp::CopyField { from, to } => {
                    if let Some(val) = tape.get_field(event_idx, from) {
                        let _ = tape.set_field(event_idx, to, val);
                    } else if copy_source_bytes(tape, event_idx, from, &mut state.scratch_a) {
                        set_event_or_field_str(tape, event_idx, to, &state.scratch_a);
                    }
                }
                CompiledOp::Rename { from, to } => {
                    let _ = tape.rename_field(event_idx, from, to);
                }
                CompiledOp::DropFields(fields) => {
                    for f in fields {
                        let _ = tape.drop_field(event_idx, f);
                    }
                }
                CompiledOp::KeepFields(fields) => {
                    let mut refs: [&[u8]; 64] = [&[]; 64];
                    let len = fields.len().min(refs.len());
                    for (dst, src) in refs[..len].iter_mut().zip(fields.iter()) {
                        *dst = src.as_slice();
                    }
                    tape.keep_only_fields(event_idx, &refs[..len]);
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
                CompiledOp::SerializeJson { target_field } => {
                    if body_text.is_kept() && is_body_alias(target_field) {
                        continue;
                    }
                    state.scratch_a.clear();
                    tape.serialize_json_into(event_idx, &mut state.scratch_a);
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
                        let key_slice = if key_field.is_empty() {
                            tape.event(event_idx)
                                .map_or(&[][..], |e| tape.slice(e.body))
                        } else {
                            match resolve_event_value(tape, event_idx, key_field) {
                                Some(ResolvedVal::Str(s)) => s,
                                _ => &[],
                            }
                        };
                        if !fnv1a_64(key_slice).is_multiple_of(u64::from(*rate)) {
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
                        && state.suppressors[*slot].should_suppress(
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
                    let val = if value_field.is_empty() {
                        1.0
                    } else {
                        resolve_event_value(tape, event_idx, value_field)
                            .and_then(resolved_as_f64)
                            .unwrap_or(1.0)
                    };
                    let mut mask = GroupMask::of(tape, event_idx, pii, &mut state.pii_cache);
                    state.metric_aggs[*slot].record(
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
                    if is_body_alias(field) || field == b"service" || field == b"service.name" {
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
                            op_idx: op_idx + 1,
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
                    state.window_aggs[*slot].record_masked(
                        tape,
                        event_idx,
                        now_ms,
                        &mut |name, value| mask.text(name.as_bytes(), value.as_bytes()),
                    );
                    state.tally.metric_points += 1;
                }
                CompiledOp::Correlate { slot } => {
                    if let Some(session) =
                        state.correlators[*slot].ingest_event(tape, event_idx, now_ms)
                    {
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

/// Reusable per-shard VM state eliminating all steady-state heap allocations.
pub struct PipelineVmState {
    pii_cache: Option<PiiCache>,
    tally: PipelineTally,
    regex_caches: Vec<MetaCache>,
    regex_captures: Vec<Captures>,
    scratch_a: Vec<u8>,
    scratch_b: Vec<u8>,
    suppressors: Vec<SuppressTable>,
    metric_aggs: Vec<LogMetricAggregator>,
    window_aggs: Vec<WindowAggregator>,
    correlators: Vec<SessionCorrelator>,
    /// The events that `unwind` made of the current one.
    unwound: Vec<Place>,
}

impl fmt::Debug for PipelineVmState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PipelineVmState")
            .field("has_pii_cache", &self.pii_cache.is_some())
            .field("regex_caches", &self.regex_caches.len())
            .field("suppressors", &self.suppressors.len())
            .field("metric_aggs", &self.metric_aggs.len())
            .field("window_aggs", &self.window_aggs.len())
            .field("correlators", &self.correlators.len())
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
        let suppressors = engine
            .suppress_caps
            .iter()
            .map(|&cap| SuppressTable::new(cap))
            .collect();
        let metric_aggs = engine
            .metric_specs
            .iter()
            .map(|spec| LogMetricAggregator::new(spec.clone(), 0))
            .collect();
        let window_aggs = engine
            .window_specs
            .iter()
            .cloned()
            .map(WindowAggregator::new)
            .collect();
        let correlators = engine
            .correlate_specs
            .iter()
            .cloned()
            .map(SessionCorrelator::new)
            .collect();
        Self {
            pii_cache: pii.map(PiiFirewall::new_cache),
            tally: PipelineTally::default(),
            regex_caches,
            regex_captures,
            scratch_a: Vec::with_capacity(4096),
            scratch_b: Vec::with_capacity(1024),
            suppressors,
            metric_aggs,
            window_aggs,
            correlators,
            unwound: Vec::new(),
        }
    }

    /// Flush all accumulated log-derived metrics and completed tumbling windows across this shard
    /// into an OTLP `ExportMetricsServiceRequest` protobuf wire payload (returns `None` when empty).
    pub fn flush_metrics_otlp(&mut self, now_unix_ns: u64) -> Option<Vec<u8>> {
        let mut req = Vec::new();
        let mut metric_entries = Vec::new();
        for agg in &mut self.metric_aggs {
            agg.encode_metric_into(now_unix_ns, &mut metric_entries);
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
        for wagg in &mut self.window_aggs {
            ready_summaries.extend(wagg.flush_ready(now_ms));
        }
        if let Some(win_req) = WindowAggregator::summaries_to_otlp_metrics(&ready_summaries) {
            req.extend_from_slice(&win_req);
        }

        if req.is_empty() { None } else { Some(req) }
    }

    /// Force-flush all open tumbling windows (e.g. during graceful drain or preview).
    pub fn flush_all_windows_otlp(&mut self) -> Option<Vec<u8>> {
        let mut all = Vec::new();
        for wagg in &mut self.window_aggs {
            all.extend(wagg.flush_all());
        }
        WindowAggregator::summaries_to_otlp_metrics(&all)
    }

    /// Evict and return all correlated sessions whose inactivity window elapsed at `now_ms`.
    pub fn flush_expired_correlations(&mut self, now_ms: u64) -> Vec<CorrelatedSession> {
        let mut out = Vec::new();
        for corr in &mut self.correlators {
            out.extend(corr.flush_expired(now_ms));
        }
        out
    }
}

// ============================================================================
// 5. Bounded Suppression Window & Metrics-from-Logs Aggregator
// ============================================================================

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

    fn should_suppress(&mut self, key: &[u8], now_ms: u64, window_ms: u64) -> bool {
        let hash = fnv1a_64(key);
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
        key_scratch.clear();
        for field in group_by {
            if let Some(ResolvedVal::Str(v)) = resolve_event_value(tape, event_idx, field) {
                key_scratch.extend_from_slice(&mask.value(field, v));
            }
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

/// How many events `unwind` steps can make of one, which bounds one `unwind` after another.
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
    body_text: BodyText,
}

impl Place {
    const fn start_of(event_idx: usize) -> Self {
        Self {
            event_idx,
            route_idx: 0,
            op_idx: 0,
            body_text: BodyText::Untouched,
        }
    }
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
        tape.get_str(event_idx, source)
    };
    match slice {
        Some(b) if !b.is_empty() => {
            dst.extend_from_slice(b);
            true
        }
        _ => false,
    }
}

fn set_event_or_field_str(tape: &mut EventTape, event_idx: usize, field: &[u8], val: &[u8]) {
    if is_body_alias(field) {
        tape.set_body(event_idx, val);
    } else if field == b"service" || field == b"_service" {
        tape.set_service(event_idx, val);
    } else {
        let _ = tape.set_str(event_idx, field, val);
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
        let expired = state.flush_expired_correlations(10_000);
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].key, "s-2");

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
    fn the_output_null_drops_logs() {
        let cfg = r#"enabled = true
            routes = [
                { name = "noise", filter = 'body contains "/healthz"', pipeline = "p", output = "null" },
                { name = "seen", filter = 'body contains "web"', pipeline = "p", output = "null", final_route = false },
                { name = "errors", filter = "severity >= 17", pipeline = "p" },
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
}
