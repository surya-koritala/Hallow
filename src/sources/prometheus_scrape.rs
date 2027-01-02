//! Pure-safe Prometheus Text Exposition 0.0.4 & `OpenMetrics` 1.0 pull scraper
//! with optional Kubernetes pod annotation service discovery (`#![forbid(unsafe_code)]`,
//! zero new crates).
//!
//! Periodically scrapes configured HTTP/HTTPS targets (and optional Kubernetes pods
//! annotated with `prometheus.io/scrape = "true"`), decompresses gzip responses within
//! strict memory bounds, parses Prometheus 0.0.4 and `OpenMetrics` 1.0 exposition
//! formats, applies linear-time `regex_automata` metric keep/drop filters and label
//! drops, and encodes scraped samples directly into compact OTLP
//! `ExportMetricsServiceRequest` wire batches delivered to [`SourceSink::send_metrics`].

#![forbid(unsafe_code)]

use crate::config::ClientTlsConfig;
use crate::k8s_enrich::K8sPodRecord;
use crate::sources::collectors::encode_base64;
use crate::sources::{
    SourceMetrics, SourceSink, decompress_http_body, resolve_secret, unix_now_ns,
};
use crate::tls::{HallowHttpClient, build_http_client};
use crate::wire::{append_len_field, encode_varint};
use bytes::Bytes;
use http::header::{ACCEPT, ACCEPT_ENCODING, AUTHORIZATION, CONTENT_ENCODING, USER_AGENT};
use http::{HeaderValue, Method, Request};
use http_body_util::{BodyExt, Full, Limited};
use regex_automata::meta::Regex;
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::{Semaphore, watch};
use tokio::task::{JoinHandle, JoinSet};

const DEFAULT_SCRAPE_INTERVAL_MS: u64 = 15_000;
const MIN_SCRAPE_INTERVAL_MS: u64 = 200;
const MAX_SCRAPE_INTERVAL_MS: u64 = 3_600_000;

const DEFAULT_SCRAPE_TIMEOUT_MS: u64 = 5_000;
const MIN_SCRAPE_TIMEOUT_MS: u64 = 100;
const MAX_SCRAPE_TIMEOUT_MS: u64 = 120_000;

const DEFAULT_MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
const MIN_MAX_BODY_BYTES: usize = 1024;
const MAX_MAX_BODY_BYTES: usize = 128 * 1024 * 1024;

const MAX_CONCURRENT_SCRAPES: usize = 64;
const WIRE_VARINT: u8 = 0;
const WIRE_I64: u8 = 1;
const OTLP_SCOPE_NAME: &str = "hallow.source.prometheus_scrape";
const ACCEPT_HEADER: &str =
    "application/openmetrics-text;version=1.0.0, text/plain;version=0.0.4;q=0.9";

/// Closure returning a fresh snapshot of Kubernetes pod records for annotation-based SD.
pub type K8sPodSnapshotFn = Arc<dyn Fn() -> Vec<K8sPodRecord> + Send + Sync>;

/// Declarative `[sources.prometheus_scrape]` configuration.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PrometheusScrapeConfig {
    /// Enable periodic Prometheus / `OpenMetrics` pull scraping.
    pub enabled: bool,
    /// Scrape interval in milliseconds (`200..=3_600_000`, default `15_000`).
    pub scrape_interval_ms: u64,
    /// Per-target HTTP scrape timeout in milliseconds (`100..=120_000`, default `5_000`).
    pub scrape_timeout_ms: u64,
    /// Static HTTP/HTTPS scrape targets.
    pub targets: Vec<PrometheusScrapeTarget>,
    /// Enable Kubernetes pod annotation service discovery.
    pub kubernetes_sd: bool,
    /// Pod annotation enabling scraping (default `"prometheus.io/scrape"`).
    pub k8s_annotation_scrape: String,
    /// Pod annotation specifying target port (default `"prometheus.io/port"`).
    pub k8s_annotation_port: String,
    /// Pod annotation specifying scrape path (default `"prometheus.io/path"`).
    pub k8s_annotation_path: String,
    /// Pod annotation specifying scheme (`http` or `https`, default `"prometheus.io/scheme"`).
    pub k8s_annotation_scheme: String,
    /// Linear-time regex patterns matching metric names to drop.
    pub drop_metrics: Vec<String>,
    /// Linear-time regex patterns matching metric names to keep (when non-empty).
    pub keep_metrics: Vec<String>,
    /// Label keys stripped from every scraped sample before OTLP encoding.
    pub drop_labels: Vec<String>,
    /// Preserve sample timestamps from exposition text when `true`; stamp scrape time when `false`.
    pub honor_timestamps: bool,
    /// Maximum raw and decompressed response body bytes (`1024..=134_217_728`, default `16 MiB`).
    pub max_body_bytes: usize,
    /// Outbound TLS / mTLS settings for HTTPS scrape targets.
    pub tls: ClientTlsConfig,
}

impl Default for PrometheusScrapeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            scrape_interval_ms: DEFAULT_SCRAPE_INTERVAL_MS,
            scrape_timeout_ms: DEFAULT_SCRAPE_TIMEOUT_MS,
            targets: Vec::new(),
            kubernetes_sd: false,
            k8s_annotation_scrape: "prometheus.io/scrape".to_owned(),
            k8s_annotation_port: "prometheus.io/port".to_owned(),
            k8s_annotation_path: "prometheus.io/path".to_owned(),
            k8s_annotation_scheme: "prometheus.io/scheme".to_owned(),
            drop_metrics: Vec::new(),
            keep_metrics: Vec::new(),
            drop_labels: Vec::new(),
            honor_timestamps: true,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            tls: ClientTlsConfig::default(),
        }
    }
}

/// Static or Kubernetes-discovered Prometheus HTTP/HTTPS scrape target.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PrometheusScrapeTarget {
    /// Target metrics URL (`http://...` or `https://...`).
    pub url: String,
    /// Logical Prometheus `job` label (defaults to `"prometheus"`).
    pub job: String,
    /// OTLP `service.name` resource attribute (defaults to `job`).
    pub service: String,
    /// Inline HTTP Bearer token.
    pub bearer_token: String,
    /// Environment variable supplying HTTP Bearer token (takes precedence over `bearer_token`).
    pub bearer_token_env: String,
    /// HTTP Basic authentication username.
    pub username: String,
    /// Inline HTTP Basic authentication password.
    pub password: String,
    /// Environment variable supplying HTTP Basic password (takes precedence over `password`).
    pub password_env: String,
    /// Extra static or discovered labels attached to every scraped sample.
    pub extra_labels: BTreeMap<String, String>,
}

impl PrometheusScrapeConfig {
    /// Validate scrape intervals, timeouts, payload bounds, regexes, TLS pairing, and targets.
    ///
    /// # Errors
    /// Returns a human-readable validation error string when any invariant is violated.
    pub fn validate(&self) -> Result<(), String> {
        if !(MIN_SCRAPE_INTERVAL_MS..=MAX_SCRAPE_INTERVAL_MS).contains(&self.scrape_interval_ms) {
            return Err(format!(
                "sources.prometheus_scrape.scrape_interval_ms ({}) must be in {MIN_SCRAPE_INTERVAL_MS}..={MAX_SCRAPE_INTERVAL_MS}",
                self.scrape_interval_ms
            ));
        }
        if !(MIN_SCRAPE_TIMEOUT_MS..=MAX_SCRAPE_TIMEOUT_MS).contains(&self.scrape_timeout_ms) {
            return Err(format!(
                "sources.prometheus_scrape.scrape_timeout_ms ({}) must be in {MIN_SCRAPE_TIMEOUT_MS}..={MAX_SCRAPE_TIMEOUT_MS}",
                self.scrape_timeout_ms
            ));
        }
        if self.scrape_timeout_ms > self.scrape_interval_ms {
            return Err(format!(
                "sources.prometheus_scrape.scrape_timeout_ms ({}) must not exceed scrape_interval_ms ({})",
                self.scrape_timeout_ms, self.scrape_interval_ms
            ));
        }
        if !(MIN_MAX_BODY_BYTES..=MAX_MAX_BODY_BYTES).contains(&self.max_body_bytes) {
            return Err(format!(
                "sources.prometheus_scrape.max_body_bytes ({}) must be in {MIN_MAX_BODY_BYTES}..={MAX_MAX_BODY_BYTES}",
                self.max_body_bytes
            ));
        }
        if self.enabled && self.targets.is_empty() && !self.kubernetes_sd {
            return Err(
                "sources.prometheus_scrape requires at least one target or kubernetes_sd = true when enabled"
                    .to_owned(),
            );
        }
        if self.kubernetes_sd {
            for (field, val) in [
                ("k8s_annotation_scrape", &self.k8s_annotation_scrape),
                ("k8s_annotation_port", &self.k8s_annotation_port),
                ("k8s_annotation_path", &self.k8s_annotation_path),
                ("k8s_annotation_scheme", &self.k8s_annotation_scheme),
            ] {
                if val.trim().is_empty() {
                    return Err(format!(
                        "sources.prometheus_scrape.{field} must not be empty when kubernetes_sd = true"
                    ));
                }
            }
        }
        for (idx, pat) in self.drop_metrics.iter().enumerate() {
            if pat.is_empty() {
                return Err(format!(
                    "sources.prometheus_scrape.drop_metrics[{idx}] must not be empty"
                ));
            }
            Regex::new(pat).map_err(|e| {
                format!("sources.prometheus_scrape.drop_metrics[{idx}] invalid regex '{pat}': {e}")
            })?;
        }
        for (idx, pat) in self.keep_metrics.iter().enumerate() {
            if pat.is_empty() {
                return Err(format!(
                    "sources.prometheus_scrape.keep_metrics[{idx}] must not be empty"
                ));
            }
            Regex::new(pat).map_err(|e| {
                format!("sources.prometheus_scrape.keep_metrics[{idx}] invalid regex '{pat}': {e}")
            })?;
        }
        for (idx, lbl) in self.drop_labels.iter().enumerate() {
            if lbl.trim().is_empty() {
                return Err(format!(
                    "sources.prometheus_scrape.drop_labels[{idx}] must not be empty"
                ));
            }
        }
        let has_cert = !self.tls.cert_path.trim().is_empty();
        let has_key = !self.tls.key_path.trim().is_empty();
        if has_cert != has_key {
            return Err(
                "sources.prometheus_scrape.tls requires both cert_path and key_path for mTLS"
                    .to_owned(),
            );
        }
        for (idx, target) in self.targets.iter().enumerate() {
            validate_target(target, idx)?;
        }
        Ok(())
    }
}

fn validate_target(target: &PrometheusScrapeTarget, idx: usize) -> Result<(), String> {
    let url = target.url.trim();
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err(format!(
            "sources.prometheus_scrape.targets[{idx}].url must start with http:// or https://"
        ));
    }
    let uri = url.parse::<http::Uri>().map_err(|e| {
        format!("sources.prometheus_scrape.targets[{idx}].url is not a valid URI: {e}")
    })?;
    if uri.authority().is_none_or(|a| a.host().is_empty()) {
        return Err(format!(
            "sources.prometheus_scrape.targets[{idx}].url must include a host"
        ));
    }
    let has_bearer =
        !target.bearer_token.trim().is_empty() || !target.bearer_token_env.trim().is_empty();
    let has_user = !target.username.trim().is_empty();
    let has_pass = !target.password.trim().is_empty() || !target.password_env.trim().is_empty();
    if has_bearer && (has_user || has_pass) {
        return Err(format!(
            "sources.prometheus_scrape.targets[{idx}] cannot configure both bearer_token and basic auth"
        ));
    }
    if has_pass && !has_user {
        return Err(format!(
            "sources.prometheus_scrape.targets[{idx}] requires username when password/password_env is set"
        ));
    }
    for k in target.extra_labels.keys() {
        if k.trim().is_empty() {
            return Err(format!(
                "sources.prometheus_scrape.targets[{idx}].extra_labels cannot contain an empty key"
            ));
        }
    }
    Ok(())
}

// ============================================================================
// Lock-Free Scraper Telemetry
// ============================================================================

/// Lock-free Prometheus telemetry counters for the pull scraper source.
#[derive(Debug, Default)]
pub struct PrometheusScrapeMetrics {
    pub scrapes_ok: AtomicU64,
    pub scrapes_failed: AtomicU64,
    pub samples_scraped: AtomicU64,
    pub samples_dropped: AtomicU64,
    pub k8s_targets_discovered: AtomicU64,
}

impl PrometheusScrapeMetrics {
    /// Append Prometheus exposition lines describing pull scraper health and throughput.
    pub fn render_prometheus(&self, out: &mut String) {
        let _ = writeln!(
            out,
            "hallow_source_prometheus_scrape_scrapes_total{{result=\"ok\"}} {}",
            self.scrapes_ok.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "hallow_source_prometheus_scrape_scrapes_total{{result=\"failed\"}} {}",
            self.scrapes_failed.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "hallow_source_prometheus_scrape_samples_scraped_total {}",
            self.samples_scraped.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "hallow_source_prometheus_scrape_samples_dropped_total {}",
            self.samples_dropped.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "hallow_source_prometheus_scrape_k8s_targets_discovered {}",
            self.k8s_targets_discovered.load(Ordering::Relaxed)
        );
    }
}

// ============================================================================
// Prometheus Text Exposition 0.0.4 & OpenMetrics 1.0 Parser + Filters
// ============================================================================

/// Metric family type parsed from `# TYPE` lines.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PromMetricType {
    Counter,
    Gauge,
    Histogram,
    Summary,
    #[default]
    Untyped,
}

/// Single parsed metric sample from Prometheus Text Exposition 0.0.4 or `OpenMetrics` 1.0.
#[derive(Debug, Clone, PartialEq)]
pub struct ScrapedMetricSample {
    pub name: String,
    pub metric_type: PromMetricType,
    pub labels: Vec<(String, String)>,
    pub value: f64,
    pub timestamp_ns: u64,
}

/// Pre-compiled linear-time metric & label filter (`drop_metrics`, `keep_metrics`, `drop_labels`).
#[derive(Debug, Default)]
pub struct ScrapeMetricFilter {
    drop_metrics: Vec<Regex>,
    keep_metrics: Vec<Regex>,
    drop_labels: HashSet<String>,
}

impl ScrapeMetricFilter {
    /// Compile regex and label-drop filters from [`PrometheusScrapeConfig`].
    ///
    /// # Errors
    /// Returns an error string if any configured regex fails compilation.
    pub fn compile(cfg: &PrometheusScrapeConfig) -> Result<Self, String> {
        let mut drop_metrics = Vec::with_capacity(cfg.drop_metrics.len());
        for pat in &cfg.drop_metrics {
            let re = Regex::new(pat)
                .map_err(|e| format!("failed to compile drop_metrics regex '{pat}': {e}"))?;
            drop_metrics.push(re);
        }
        let mut keep_metrics = Vec::with_capacity(cfg.keep_metrics.len());
        for pat in &cfg.keep_metrics {
            let re = Regex::new(pat)
                .map_err(|e| format!("failed to compile keep_metrics regex '{pat}': {e}"))?;
            keep_metrics.push(re);
        }
        let drop_labels: HashSet<String> = cfg
            .drop_labels
            .iter()
            .map(|l| l.trim().to_owned())
            .filter(|l| !l.is_empty())
            .collect();
        Ok(Self {
            drop_metrics,
            keep_metrics,
            drop_labels,
        })
    }

    /// Filter `samples` according to `keep_metrics`, `drop_metrics`, and `drop_labels`.
    ///
    /// Returns `(kept_samples, dropped_count)`.
    pub fn apply(&self, samples: Vec<ScrapedMetricSample>) -> (Vec<ScrapedMetricSample>, usize) {
        if self.drop_metrics.is_empty()
            && self.keep_metrics.is_empty()
            && self.drop_labels.is_empty()
        {
            return (samples, 0);
        }
        let mut kept = Vec::with_capacity(samples.len());
        let mut dropped = 0usize;
        for mut sample in samples {
            if !self.keep_metrics.is_empty()
                && !self.keep_metrics.iter().any(|re| re.is_match(&sample.name))
            {
                dropped += 1;
                continue;
            }
            if self.drop_metrics.iter().any(|re| re.is_match(&sample.name)) {
                dropped += 1;
                continue;
            }
            if !self.drop_labels.is_empty() {
                sample
                    .labels
                    .retain(|(k, _)| !self.drop_labels.contains(k.as_str()));
            }
            kept.push(sample);
        }
        (kept, dropped)
    }
}

/// Parse a Prometheus Text Exposition 0.0.4 or `OpenMetrics` 1.0 payload into typed samples.
///
/// Handles `# TYPE` (`counter`, `gauge`, `histogram`, `summary`, `untyped`/`unknown`,
/// `gaugehistogram`, `info`, `stateset`), `# HELP`, `# UNIT`, `# EOF`, quoted label escapes
/// (`\"`, `\\`, `\n`), integers/floats/scientific notation/`NaN`/`+Inf`/`-Inf`, Prometheus
/// integer-millisecond timestamps, `OpenMetrics` float-second timestamps, and trailing
/// `OpenMetrics` exemplars (`# {trace_id="..."} ...`). Malformed sample lines are skipped.
pub fn parse_prometheus_exposition(
    text: &str,
    default_ts_ns: u64,
    honor_timestamps: bool,
) -> Vec<ScrapedMetricSample> {
    let mut type_map: HashMap<&str, PromMetricType> = HashMap::new();
    let mut samples = Vec::new();

    for raw_line in text.lines() {
        let line = raw_line.trim_matches([' ', '\t', '\r']);
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix('#') {
            let trimmed = rest.trim_matches([' ', '\t']);
            if trimmed == "EOF" {
                break;
            }
            if let Some(type_rest) = trimmed.strip_prefix("TYPE")
                && type_rest.starts_with([' ', '\t'])
            {
                let mut parts = type_rest.split_whitespace();
                if let (Some(family), Some(kind_str)) = (parts.next(), parts.next())
                    && is_valid_metric_name(family)
                    && let Some(kind) = parse_metric_type(kind_str)
                {
                    type_map.insert(family, kind);
                }
            }
            continue;
        }

        if let Some(sample) = parse_sample_line(line, &type_map, default_ts_ns, honor_timestamps) {
            samples.push(sample);
        }
    }

    samples
}

fn parse_metric_type(raw: &str) -> Option<PromMetricType> {
    if raw.eq_ignore_ascii_case("counter") {
        Some(PromMetricType::Counter)
    } else if raw.eq_ignore_ascii_case("gauge")
        || raw.eq_ignore_ascii_case("info")
        || raw.eq_ignore_ascii_case("stateset")
    {
        Some(PromMetricType::Gauge)
    } else if raw.eq_ignore_ascii_case("histogram") || raw.eq_ignore_ascii_case("gaugehistogram") {
        Some(PromMetricType::Histogram)
    } else if raw.eq_ignore_ascii_case("summary") {
        Some(PromMetricType::Summary)
    } else if raw.eq_ignore_ascii_case("untyped") || raw.eq_ignore_ascii_case("unknown") {
        Some(PromMetricType::Untyped)
    } else {
        None
    }
}

fn resolve_sample_metric_type(
    name: &str,
    type_map: &HashMap<&str, PromMetricType>,
) -> PromMetricType {
    if let Some(&ty) = type_map.get(name) {
        return ty;
    }
    if let Some(base) = name.strip_suffix("_created")
        && type_map.contains_key(base)
    {
        return PromMetricType::Gauge;
    }
    for suffix in ["_bucket", "_count", "_sum", "_total", "_info"] {
        if let Some(base) = name.strip_suffix(suffix)
            && let Some(&ty) = type_map.get(base)
        {
            return ty;
        }
    }
    PromMetricType::Untyped
}

fn is_metric_name_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b':'
}

fn is_metric_name_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b':'
}

fn is_label_name_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_label_name_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_valid_metric_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    is_metric_name_start(first) && bytes[1..].iter().all(|&b| is_metric_name_cont(b))
}

fn skip_spaces_tabs(bytes: &[u8], pos: &mut usize) {
    while *pos < bytes.len() && matches!(bytes[*pos], b' ' | b'\t') {
        *pos += 1;
    }
}

fn parse_sample_line(
    line: &str,
    type_map: &HashMap<&str, PromMetricType>,
    default_ts_ns: u64,
    honor_timestamps: bool,
) -> Option<ScrapedMetricSample> {
    let bytes = line.as_bytes();
    let mut pos = 0usize;

    // 1. Metric name
    if !is_metric_name_start(*bytes.first()?) {
        return None;
    }
    pos += 1;
    while pos < bytes.len() && is_metric_name_cont(bytes[pos]) {
        pos += 1;
    }
    let name = &line[..pos];

    let had_ws_before_brace = pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t');
    skip_spaces_tabs(bytes, &mut pos);

    // 2. Optional `{k="v", ...}` label list
    let mut labels = Vec::new();
    if bytes.get(pos) == Some(&b'{') {
        pos += 1;
        parse_label_set(line, &mut pos, &mut labels)?;
        skip_spaces_tabs(bytes, &mut pos);
    } else if !had_ws_before_brace {
        return None;
    }

    // 3. Value token (float / int / scientific / NaN / +Inf / -Inf)
    let val_start = pos;
    while pos < bytes.len() && !matches!(bytes[pos], b' ' | b'\t') {
        pos += 1;
    }
    if pos == val_start {
        return None;
    }
    let value = parse_prom_float(&line[val_start..pos])?;

    // 4. Optional timestamp (and optional trailing OpenMetrics `# exemplar`)
    skip_spaces_tabs(bytes, &mut pos);
    let mut ts_ns = default_ts_ns;
    if pos < bytes.len() && bytes[pos] != b'#' {
        let ts_start = pos;
        while pos < bytes.len() && !matches!(bytes[pos], b' ' | b'\t') {
            pos += 1;
        }
        let parsed_ts = parse_prom_timestamp_ns(&line[ts_start..pos])?;
        if honor_timestamps {
            ts_ns = parsed_ts;
        }
        skip_spaces_tabs(bytes, &mut pos);
        if pos < bytes.len() && bytes[pos] != b'#' {
            return None;
        }
    }

    let metric_type = resolve_sample_metric_type(name, type_map);
    Some(ScrapedMetricSample {
        name: name.to_owned(),
        metric_type,
        labels,
        value,
        timestamp_ns: ts_ns,
    })
}

fn parse_label_set(line: &str, pos: &mut usize, labels: &mut Vec<(String, String)>) -> Option<()> {
    let bytes = line.as_bytes();
    loop {
        skip_spaces_tabs(bytes, pos);
        if bytes.get(*pos) == Some(&b'}') {
            *pos += 1;
            return Some(());
        }
        let key_start = *pos;
        if !is_label_name_start(*bytes.get(*pos)?) {
            return None;
        }
        *pos += 1;
        while *pos < bytes.len() && is_label_name_cont(bytes[*pos]) {
            *pos += 1;
        }
        let key = &line[key_start..*pos];

        skip_spaces_tabs(bytes, pos);
        if bytes.get(*pos) != Some(&b'=') {
            return None;
        }
        *pos += 1;
        skip_spaces_tabs(bytes, pos);

        let val = parse_quoted_label_value(line, pos)?;
        labels.push((key.to_owned(), val));

        skip_spaces_tabs(bytes, pos);
        match bytes.get(*pos) {
            Some(&b',') => {
                *pos += 1;
            }
            Some(&b'}') => {
                *pos += 1;
                return Some(());
            }
            _ => return None,
        }
    }
}

fn parse_quoted_label_value(line: &str, pos: &mut usize) -> Option<String> {
    let bytes = line.as_bytes();
    if bytes.get(*pos) != Some(&b'"') {
        return None;
    }
    *pos += 1;
    let mut out = String::new();
    let mut seg_start = *pos;
    while *pos < bytes.len() {
        match bytes[*pos] {
            b'"' => {
                out.push_str(&line[seg_start..*pos]);
                *pos += 1;
                return Some(out);
            }
            b'\\' => {
                out.push_str(&line[seg_start..*pos]);
                *pos += 1;
                match *bytes.get(*pos)? {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'n' => out.push('\n'),
                    _ => return None,
                }
                *pos += 1;
                seg_start = *pos;
            }
            _ => {
                *pos += 1;
            }
        }
    }
    None
}

fn parse_prom_float(tok: &str) -> Option<f64> {
    if tok.eq_ignore_ascii_case("nan")
        || tok.eq_ignore_ascii_case("+nan")
        || tok.eq_ignore_ascii_case("-nan")
    {
        return Some(f64::NAN);
    }
    if tok.eq_ignore_ascii_case("+inf")
        || tok.eq_ignore_ascii_case("inf")
        || tok.eq_ignore_ascii_case("+infinity")
        || tok.eq_ignore_ascii_case("infinity")
    {
        return Some(f64::INFINITY);
    }
    if tok.eq_ignore_ascii_case("-inf") || tok.eq_ignore_ascii_case("-infinity") {
        return Some(f64::NEG_INFINITY);
    }
    tok.parse::<f64>().ok()
}

fn parse_prom_timestamp_ns(tok: &str) -> Option<u64> {
    if tok.is_empty() || tok.starts_with('-') {
        return None;
    }
    let clean = tok.strip_prefix('+').unwrap_or(tok);
    // OpenMetrics 1.0 float-second timestamp (decimal point or scientific notation)
    if clean.contains('.') || clean.contains('e') || clean.contains('E') {
        if !clean.contains('e')
            && !clean.contains('E')
            && let Some((sec_s, frac_s)) = clean.split_once('.')
            && !sec_s.is_empty()
            && sec_s.bytes().all(|b| b.is_ascii_digit())
            && frac_s.bytes().all(|b| b.is_ascii_digit())
        {
            let secs: u64 = sec_s.parse().ok()?;
            let mut nanos: u64 = 0;
            let mut scale: u64 = 100_000_000;
            for b in frac_s.bytes().take(9) {
                nanos += u64::from(b - b'0') * scale;
                scale /= 10;
            }
            return secs.checked_mul(1_000_000_000)?.checked_add(nanos);
        }
        let secs = clean.parse::<f64>().ok()?;
        if !secs.is_finite() || secs < 0.0 {
            return None;
        }
        let ns = secs * 1_000_000_000.0;
        #[allow(clippy::cast_precision_loss)]
        if !ns.is_finite() || ns > u64::MAX as f64 {
            return None;
        }
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        return Some(ns as u64);
    }

    // Pure integer timestamp:
    // - `>= 1e11`: Prometheus 0.0.4 Unix milliseconds (13+ digits since 1973)
    // - `1e9 .. 1e11`: OpenMetrics 1.0 integer Unix seconds (10-11 digits, years 2001..5138)
    // - `< 1e9`: small synthetic Prometheus 0.0.4 millisecond timestamp
    let raw: u64 = clean.parse().ok()?;
    if (1_000_000_000..100_000_000_000).contains(&raw) {
        raw.checked_mul(1_000_000_000)
    } else {
        raw.checked_mul(1_000_000)
    }
}

// ============================================================================
// OTLP ExportMetricsServiceRequest Protobuf Encoder
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum OtlpMetricKind {
    Gauge,
    MonotonicSum,
    NonMonotonicSum,
}

fn sample_otlp_kind(sample: &ScrapedMetricSample) -> OtlpMetricKind {
    match sample.metric_type {
        PromMetricType::Counter => OtlpMetricKind::MonotonicSum,
        PromMetricType::Histogram | PromMetricType::Summary => {
            if sample.name.ends_with("_count") || sample.name.ends_with("_bucket") {
                OtlpMetricKind::MonotonicSum
            } else if sample.name.ends_with("_sum") {
                OtlpMetricKind::NonMonotonicSum
            } else {
                OtlpMetricKind::Gauge
            }
        }
        PromMetricType::Gauge | PromMetricType::Untyped => OtlpMetricKind::Gauge,
    }
}

struct MetricGroup {
    name: String,
    kind: OtlpMetricKind,
    datapoints_buf: Vec<u8>,
}

#[allow(clippy::too_many_arguments)]
fn encode_number_datapoint(
    sample: &ScrapedMetricSample,
    job_t: &str,
    instance_t: &str,
    extra_labels: &[(String, String)],
    dp_buf: &mut Vec<u8>,
    tmp_any: &mut Vec<u8>,
    tmp_kv: &mut Vec<u8>,
) {
    dp_buf.clear();
    for (k, v) in &sample.labels {
        if !k.is_empty() {
            append_kv_str(7, k.as_bytes(), v.as_bytes(), tmp_any, tmp_kv, dp_buf);
        }
    }
    if !job_t.is_empty() && !has_label(&sample.labels, "job") && !has_label(extra_labels, "job") {
        append_kv_str(7, b"job", job_t.as_bytes(), tmp_any, tmp_kv, dp_buf);
    }
    if !instance_t.is_empty()
        && !has_label(&sample.labels, "instance")
        && !has_label(extra_labels, "instance")
    {
        append_kv_str(
            7,
            b"instance",
            instance_t.as_bytes(),
            tmp_any,
            tmp_kv,
            dp_buf,
        );
    }
    for (ek, ev) in extra_labels {
        if !ek.is_empty() && !has_label(&sample.labels, ek) {
            append_kv_str(7, ek.as_bytes(), ev.as_bytes(), tmp_any, tmp_kv, dp_buf);
        }
    }

    // NumberDataPoint.time_unix_nano (field 3, fixed64)
    encode_varint((3u64 << 3) | u64::from(WIRE_I64), dp_buf);
    dp_buf.extend_from_slice(&sample.timestamp_ns.to_le_bytes());
    // NumberDataPoint.as_double (field 4, fixed64)
    encode_varint((4u64 << 3) | u64::from(WIRE_I64), dp_buf);
    dp_buf.extend_from_slice(&sample.value.to_le_bytes());
}

/// Encode scraped Prometheus / `OpenMetrics` samples into a compact OTLP
/// `ExportMetricsServiceRequest` protobuf wire batch compatible with
/// [`crate::wire::scan_export_metrics_request`] and
/// [`crate::destinations::http_sinks::encode_prom_write_request`].
///
/// Returns `None` when `samples` is empty, otherwise `Some((wire_bytes, sample_count))`.
pub fn encode_scraped_metrics_to_otlp(
    samples: &[ScrapedMetricSample],
    service: &str,
    job: &str,
    instance: &str,
    extra_labels: &[(String, String)],
) -> Option<(Bytes, usize)> {
    if samples.is_empty() {
        return None;
    }

    let job_t = job.trim();
    let instance_t = instance.trim();
    let svc_t = if !service.trim().is_empty() {
        service.trim()
    } else if !job_t.is_empty() {
        job_t
    } else {
        "prometheus"
    };

    let mut groups: Vec<MetricGroup> = Vec::with_capacity(samples.len().min(256));
    let mut group_idx: HashMap<(&str, OtlpMetricKind), usize> = HashMap::new();
    let mut dp_buf = Vec::with_capacity(256);
    let mut tmp_any = Vec::with_capacity(128);
    let mut tmp_kv = Vec::with_capacity(128);

    for sample in samples {
        let kind = sample_otlp_kind(sample);
        let idx = if let Some(&existing) = group_idx.get(&(sample.name.as_str(), kind)) {
            existing
        } else {
            let next = groups.len();
            groups.push(MetricGroup {
                name: sample.name.clone(),
                kind,
                datapoints_buf: Vec::with_capacity(128),
            });
            group_idx.insert((sample.name.as_str(), kind), next);
            next
        };

        encode_number_datapoint(
            sample,
            job_t,
            instance_t,
            extra_labels,
            &mut dp_buf,
            &mut tmp_any,
            &mut tmp_kv,
        );
        append_len_field(1, &dp_buf, &mut groups[idx].datapoints_buf);
    }

    let mut scope_metrics = Vec::with_capacity(samples.len() * 64 + 64);
    let mut scope_msg = Vec::with_capacity(OTLP_SCOPE_NAME.len() + 8);
    append_len_field(1, OTLP_SCOPE_NAME.as_bytes(), &mut scope_msg);
    append_len_field(1, &scope_msg, &mut scope_metrics);

    let mut metric_msg = Vec::with_capacity(256);
    let mut data_msg = Vec::with_capacity(256);
    for group in &groups {
        metric_msg.clear();
        append_len_field(1, group.name.as_bytes(), &mut metric_msg);
        data_msg.clear();
        data_msg.extend_from_slice(&group.datapoints_buf);
        match group.kind {
            OtlpMetricKind::Gauge => {
                // Metric.gauge = field 5
                append_len_field(5, &data_msg, &mut metric_msg);
            }
            OtlpMetricKind::MonotonicSum | OtlpMetricKind::NonMonotonicSum => {
                // Sum.aggregation_temporality = 2 (CUMULATIVE)
                encode_varint((2u64 << 3) | u64::from(WIRE_VARINT), &mut data_msg);
                encode_varint(2, &mut data_msg);
                // Sum.is_monotonic = field 3
                encode_varint((3u64 << 3) | u64::from(WIRE_VARINT), &mut data_msg);
                encode_varint(
                    u64::from(group.kind == OtlpMetricKind::MonotonicSum),
                    &mut data_msg,
                );
                // Metric.sum = field 7
                append_len_field(7, &data_msg, &mut metric_msg);
            }
        }
        append_len_field(2, &metric_msg, &mut scope_metrics);
    }

    let mut resource = Vec::with_capacity(svc_t.len() + 32);
    append_kv_str(
        1,
        b"service.name",
        svc_t.as_bytes(),
        &mut tmp_any,
        &mut tmp_kv,
        &mut resource,
    );

    let mut resource_metrics = Vec::with_capacity(resource.len() + scope_metrics.len() + 16);
    append_len_field(1, &resource, &mut resource_metrics);
    append_len_field(2, &scope_metrics, &mut resource_metrics);

    let mut req = Vec::with_capacity(resource_metrics.len() + 8);
    append_len_field(1, &resource_metrics, &mut req);

    Some((Bytes::from(req), samples.len()))
}

fn has_label(labels: &[(String, String)], key: &str) -> bool {
    labels.iter().any(|(k, _)| k == key)
}

fn append_kv_str(
    field_num: u32,
    key: &[u8],
    val: &[u8],
    tmp_any: &mut Vec<u8>,
    tmp_kv: &mut Vec<u8>,
    out: &mut Vec<u8>,
) {
    tmp_any.clear();
    append_len_field(1, val, tmp_any);
    tmp_kv.clear();
    append_len_field(1, key, tmp_kv);
    append_len_field(2, tmp_any, tmp_kv);
    append_len_field(field_num, tmp_kv, out);
}

// ============================================================================
// Kubernetes Pod Annotation Service Discovery
// ============================================================================

/// Discover Prometheus scrape targets from Kubernetes pod metadata records using
/// pod annotations (`prometheus.io/scrape`, `port`, `path`, `scheme`) and inject
/// `k8s.namespace.name`, `k8s.pod.name`, and `k8s.node.name` into `extra_labels`.
pub fn discover_k8s_scrape_targets(
    pods: &[K8sPodRecord],
    cfg: &PrometheusScrapeConfig,
) -> Vec<PrometheusScrapeTarget> {
    let scrape_key = cfg.k8s_annotation_scrape.trim();
    let port_key = cfg.k8s_annotation_port.trim();
    let path_key = cfg.k8s_annotation_path.trim();
    let scheme_key = cfg.k8s_annotation_scheme.trim();

    let mut targets = Vec::new();
    for pod in pods {
        let enabled = pod
            .annotations
            .get(scrape_key)
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
        if !enabled {
            continue;
        }
        let ip = pod.pod_ip.trim();
        if ip.is_empty() {
            continue;
        }

        let scheme_raw = pod.annotations.get(scheme_key).map_or("", |s| s.trim());
        let scheme = if scheme_raw.is_empty() || scheme_raw.eq_ignore_ascii_case("http") {
            "http"
        } else if scheme_raw.eq_ignore_ascii_case("https") {
            "https"
        } else {
            continue;
        };

        let port_opt = match pod.annotations.get(port_key).map(|s| s.trim()) {
            None | Some("") => None,
            Some(p_str) => match p_str.parse::<u16>() {
                Ok(p) if p > 0 => Some(p),
                _ => continue,
            },
        };

        let raw_path = pod.annotations.get(path_key).map_or("", |s| s.trim());
        let path = if raw_path.is_empty() {
            "/metrics".to_owned()
        } else if raw_path.starts_with('/') {
            raw_path.to_owned()
        } else {
            format!("/{raw_path}")
        };

        let host = if ip.contains(':') && !(ip.starts_with('[') && ip.ends_with(']')) {
            format!("[{ip}]")
        } else {
            ip.to_owned()
        };
        let url = match port_opt {
            Some(port) => format!("{scheme}://{host}:{port}{path}"),
            None => format!("{scheme}://{host}{path}"),
        };

        let service = pod
            .labels
            .get("app.kubernetes.io/name")
            .or_else(|| pod.labels.get("app"))
            .map(String::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                let owner = pod.owner_name.trim();
                (!owner.is_empty()).then_some(owner)
            })
            .or_else(|| {
                let name = pod.name.trim();
                (!name.is_empty()).then_some(name)
            })
            .unwrap_or("kubernetes-pods")
            .to_owned();

        let mut extra_labels = BTreeMap::new();
        if !pod.namespace.trim().is_empty() {
            extra_labels.insert(
                "k8s.namespace.name".to_owned(),
                pod.namespace.trim().to_owned(),
            );
        }
        if !pod.name.trim().is_empty() {
            extra_labels.insert("k8s.pod.name".to_owned(), pod.name.trim().to_owned());
        }
        if !pod.node_name.trim().is_empty() {
            extra_labels.insert("k8s.node.name".to_owned(), pod.node_name.trim().to_owned());
        }

        targets.push(PrometheusScrapeTarget {
            url,
            job: "kubernetes-pods".to_owned(),
            service,
            extra_labels,
            ..PrometheusScrapeTarget::default()
        });
    }
    targets
}

// ============================================================================
// HTTP Scraper Execution & Periodic Concurrent Scheduler
// ============================================================================

fn extract_instance_from_url(url: &str) -> String {
    if let Ok(uri) = url.trim().parse::<http::Uri>()
        && let Some(auth) = uri.authority()
    {
        return auth.as_str().to_owned();
    }
    let stripped = url
        .trim()
        .strip_prefix("https://")
        .or_else(|| url.trim().strip_prefix("http://"))
        .unwrap_or_else(|| url.trim());
    stripped.split('/').next().unwrap_or("").to_owned()
}

fn build_scrape_request(target: &PrometheusScrapeTarget) -> Result<Request<Full<Bytes>>, String> {
    let mut builder = Request::builder()
        .method(Method::GET)
        .uri(target.url.trim())
        .header(ACCEPT, HeaderValue::from_static(ACCEPT_HEADER))
        .header(ACCEPT_ENCODING, HeaderValue::from_static("gzip"))
        .header(
            USER_AGENT,
            HeaderValue::from_static(concat!("hallow-prom-scrape/", env!("CARGO_PKG_VERSION"))),
        );

    if let Some(tok) = resolve_secret(&target.bearer_token_env, &target.bearer_token) {
        let hv = HeaderValue::from_str(&format!("Bearer {tok}"))
            .map_err(|e| format!("invalid bearer token header: {e}"))?;
        builder = builder.header(AUTHORIZATION, hv);
    } else if !target.username.trim().is_empty() {
        let pass = resolve_secret(&target.password_env, &target.password).unwrap_or_default();
        let raw = format!("{}:{pass}", target.username.trim());
        let hv = HeaderValue::from_str(&format!("Basic {}", encode_base64(raw.as_bytes())))
            .map_err(|e| format!("invalid basic auth header: {e}"))?;
        builder = builder.header(AUTHORIZATION, hv);
    }

    builder
        .body(Full::new(Bytes::new()))
        .map_err(|e| format!("failed to build scrape HTTP request: {e}"))
}

async fn fetch_target_exposition(
    client: &HallowHttpClient,
    target: &PrometheusScrapeTarget,
    timeout: Duration,
    max_body_bytes: usize,
) -> Result<String, String> {
    let req = build_scrape_request(target)?;
    let fetch_fut = async {
        let resp = client
            .request(req)
            .await
            .map_err(|e| format!("HTTP request failed: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(format!("HTTP scrape returned status {status}"));
        }
        let encoding = resp
            .headers()
            .get(CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();

        let limited = Limited::new(resp.into_body(), max_body_bytes);
        let collected = limited
            .collect()
            .await
            .map_err(|e| format!("response body exceeded max_body_bytes or read failed: {e}"))?;
        let raw = collected.to_bytes();

        let normalized_enc = if encoding == "x-gzip" {
            "gzip"
        } else {
            encoding.as_str()
        };
        let body = decompress_http_body(normalized_enc, &raw, max_body_bytes)
            .map_err(|e| format!("failed to decode response body ({encoding}): {e}"))?;

        String::from_utf8(body).map_err(|e| format!("scrape body is not valid UTF-8: {e}"))
    };

    tokio::time::timeout(timeout, fetch_fut)
        .await
        .map_err(|_| format!("scrape timed out after {} ms", timeout.as_millis()))?
}

/// Perform one HTTP/HTTPS scrape of `target`, parse and filter samples, encode OTLP wire bytes,
/// and deliver to `sink`.
///
/// # Errors
/// Returns an error string on transport, timeout, non-2xx status, body limit, or decode failure.
#[allow(clippy::too_many_arguments)]
pub async fn scrape_target_once(
    client: &HallowHttpClient,
    target: &PrometheusScrapeTarget,
    filter: &ScrapeMetricFilter,
    honor_timestamps: bool,
    timeout: Duration,
    max_body_bytes: usize,
    sink: &Arc<dyn SourceSink>,
    metrics: &Arc<PrometheusScrapeMetrics>,
    source_metrics: Option<&Arc<SourceMetrics>>,
) -> Result<usize, String> {
    let text = match fetch_target_exposition(client, target, timeout, max_body_bytes).await {
        Ok(t) => t,
        Err(err) => {
            metrics.scrapes_failed.fetch_add(1, Ordering::Relaxed);
            return Err(err);
        }
    };

    let now_ns = unix_now_ns();
    let parsed = parse_prometheus_exposition(&text, now_ns, honor_timestamps);
    let (kept, dropped) = filter.apply(parsed);
    if dropped > 0 {
        metrics
            .samples_dropped
            .fetch_add(dropped as u64, Ordering::Relaxed);
    }

    let instance = extract_instance_from_url(&target.url);
    let job = if target.job.trim().is_empty() {
        "prometheus"
    } else {
        target.job.trim()
    };
    let service = if target.service.trim().is_empty() {
        job
    } else {
        target.service.trim()
    };
    let extra: Vec<(String, String)> = target
        .extra_labels
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    if let Some((payload, count)) =
        encode_scraped_metrics_to_otlp(&kept, service, job, &instance, &extra)
    {
        if sink.send_metrics_once(payload) {
            metrics.scrapes_ok.fetch_add(1, Ordering::Relaxed);
            metrics
                .samples_scraped
                .fetch_add(count as u64, Ordering::Relaxed);
            Ok(count)
        } else {
            metrics.scrapes_ok.fetch_add(1, Ordering::Relaxed);
            metrics
                .samples_dropped
                .fetch_add(count as u64, Ordering::Relaxed);
            if let Some(sm) = source_metrics {
                sm.backpressure_drops.fetch_add(1, Ordering::Relaxed);
            }
            Ok(0)
        }
    } else {
        metrics.scrapes_ok.fetch_add(1, Ordering::Relaxed);
        Ok(0)
    }
}

fn collect_cycle_targets(
    cfg: &PrometheusScrapeConfig,
    k8s_pods: Option<&K8sPodSnapshotFn>,
    metrics: &PrometheusScrapeMetrics,
) -> Vec<PrometheusScrapeTarget> {
    let mut merged = Vec::with_capacity(cfg.targets.len());
    let mut seen_urls = HashSet::with_capacity(cfg.targets.len());
    for t in &cfg.targets {
        if seen_urls.insert(t.url.trim().to_owned()) {
            merged.push(t.clone());
        }
    }
    if cfg.kubernetes_sd
        && let Some(provider) = k8s_pods
    {
        let pods = provider();
        let discovered = discover_k8s_scrape_targets(&pods, cfg);
        metrics
            .k8s_targets_discovered
            .store(discovered.len() as u64, Ordering::Relaxed);
        for t in discovered {
            if seen_urls.insert(t.url.clone()) {
                merged.push(t);
            }
        }
    }
    merged
}

#[allow(clippy::too_many_arguments)]
async fn run_scrape_cycle(
    client: &HallowHttpClient,
    cfg: &PrometheusScrapeConfig,
    filter: &Arc<ScrapeMetricFilter>,
    k8s_pods: Option<&K8sPodSnapshotFn>,
    sink: &Arc<dyn SourceSink>,
    metrics: &Arc<PrometheusScrapeMetrics>,
    source_metrics: Option<&Arc<SourceMetrics>>,
    shutdown_rx: &mut watch::Receiver<bool>,
) {
    let targets = collect_cycle_targets(cfg, k8s_pods, metrics);
    if targets.is_empty() {
        return;
    }
    let timeout = Duration::from_millis(
        cfg.scrape_timeout_ms
            .clamp(MIN_SCRAPE_TIMEOUT_MS, MAX_SCRAPE_TIMEOUT_MS),
    );
    let max_body_bytes = cfg
        .max_body_bytes
        .clamp(MIN_MAX_BODY_BYTES, MAX_MAX_BODY_BYTES);
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_SCRAPES));
    let mut set = JoinSet::new();

    for target in targets {
        let client_c = client.clone();
        let filter_c = Arc::clone(filter);
        let sink_c = Arc::clone(sink);
        let metrics_c = Arc::clone(metrics);
        let src_metrics_c = source_metrics.cloned();
        let limiter_c = Arc::clone(&sem);
        let honor_ts = cfg.honor_timestamps;
        set.spawn(async move {
            let Ok(_permit) = limiter_c.acquire_owned().await else {
                return;
            };
            let _ = scrape_target_once(
                &client_c,
                &target,
                &filter_c,
                honor_ts,
                timeout,
                max_body_bytes,
                &sink_c,
                &metrics_c,
                src_metrics_c.as_ref(),
            )
            .await;
        });
    }

    loop {
        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    set.abort_all();
                    while set.join_next().await.is_some() {}
                    break;
                }
            }
            next = set.join_next() => {
                if next.is_none() {
                    break;
                }
            }
        }
    }
}

/// Spawn the background Prometheus / `OpenMetrics` periodic concurrent pull scraper task.
///
/// Immediately exits when `cfg.enabled` is `false`, `cfg.validate()` fails, or `shutdown_rx`
/// signals shutdown.
pub fn spawn_prometheus_scrape_source(
    cfg: PrometheusScrapeConfig,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<PrometheusScrapeMetrics>,
    source_metrics: Option<Arc<SourceMetrics>>,
    k8s_pods: Option<K8sPodSnapshotFn>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        if !cfg.enabled || *shutdown_rx.borrow() {
            return;
        }
        if cfg.validate().is_err() {
            metrics.scrapes_failed.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let Ok(client) = build_http_client(&cfg.tls, false) else {
            metrics.scrapes_failed.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let Ok(filter) = ScrapeMetricFilter::compile(&cfg).map(Arc::new) else {
            metrics.scrapes_failed.fetch_add(1, Ordering::Relaxed);
            return;
        };

        let interval = Duration::from_millis(
            cfg.scrape_interval_ms
                .clamp(MIN_SCRAPE_INTERVAL_MS, MAX_SCRAPE_INTERVAL_MS),
        );
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    run_scrape_cycle(
                        &client,
                        &cfg,
                        &filter,
                        k8s_pods.as_ref(),
                        &sink,
                        &metrics,
                        source_metrics.as_ref(),
                        &mut shutdown_rx,
                    )
                    .await;
                }
            }
        }
    })
}

// ============================================================================
// Comprehensive Unit & Live Loopback HTTP Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::destinations::extract_otlp_metrics;
    use crate::destinations::http_sinks::encode_prom_write_request;
    use crate::sources::wire_protocols::decode_prom_remote_write;
    use crate::wire::scan_export_metrics_request;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use http::{Response, StatusCode};
    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
    use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
    use prost::Message as _;
    use std::convert::Infallible;
    use std::io::Write as _;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicBool;
    use tokio::net::TcpListener;

    #[derive(Default)]
    struct CaptureSink {
        metrics_batches: Mutex<Vec<Bytes>>,
        reject_metrics: AtomicBool,
    }

    impl SourceSink for CaptureSink {
        fn send_logs(&self, _otlp_payload: Bytes) -> bool {
            true
        }

        fn send_metrics(&self, otlp_payload: Bytes) -> bool {
            if self.reject_metrics.load(Ordering::Relaxed) {
                return false;
            }
            self.metrics_batches.lock().unwrap().push(otlp_payload);
            true
        }
    }

    fn valid_target(url: &str) -> PrometheusScrapeTarget {
        PrometheusScrapeTarget {
            url: url.to_owned(),
            job: "app".to_owned(),
            service: "checkout".to_owned(),
            ..PrometheusScrapeTarget::default()
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn config_defaults_toml_and_validation_cover_all_error_branches() {
        let def = PrometheusScrapeConfig::default();
        assert!(!def.enabled);
        assert_eq!(def.scrape_interval_ms, 15_000);
        assert_eq!(def.scrape_timeout_ms, 5_000);
        assert_eq!(def.max_body_bytes, 16 * 1024 * 1024);
        assert_eq!(def.k8s_annotation_scrape, "prometheus.io/scrape");
        assert_eq!(def.k8s_annotation_port, "prometheus.io/port");
        assert_eq!(def.k8s_annotation_path, "prometheus.io/path");
        assert_eq!(def.k8s_annotation_scheme, "prometheus.io/scheme");
        assert!(def.validate().is_ok());

        // TOML deserialization + deny_unknown_fields check
        let parsed: PrometheusScrapeConfig = toml::from_str(
            r#"
enabled = true
scrape_interval_ms = 1000
scrape_timeout_ms = 500
honor_timestamps = false
max_body_bytes = 65536
drop_metrics = ["^go_.*"]
keep_metrics = ["^http_.*"]
drop_labels = ["pod_template_hash"]

[[targets]]
url = "http://127.0.0.1:9100/metrics"
job = "node"
service = "edge"
bearer_token = "secret"
extra_labels = { env = "prod" }
"#,
        )
        .unwrap();
        assert!(parsed.validate().is_ok());
        assert!(toml::from_str::<PrometheusScrapeConfig>("unknown_key = true").is_err());
        assert!(toml::from_str::<PrometheusScrapeTarget>("bogus = 1").is_err());

        // Interval bounds
        let mut c = PrometheusScrapeConfig {
            scrape_interval_ms: 199,
            ..Default::default()
        };
        assert!(c.validate().unwrap_err().contains("scrape_interval_ms"));
        c.scrape_interval_ms = 3_600_001;
        assert!(c.validate().unwrap_err().contains("scrape_interval_ms"));

        // Timeout bounds & timeout > interval
        let mut c = PrometheusScrapeConfig {
            scrape_timeout_ms: 99,
            ..Default::default()
        };
        assert!(c.validate().unwrap_err().contains("scrape_timeout_ms"));
        c.scrape_timeout_ms = 120_001;
        assert!(c.validate().unwrap_err().contains("scrape_timeout_ms"));
        c.scrape_interval_ms = 1_000;
        c.scrape_timeout_ms = 2_000;
        assert!(c.validate().unwrap_err().contains("must not exceed"));

        // max_body_bytes bounds
        let mut c = PrometheusScrapeConfig {
            max_body_bytes: 1023,
            ..Default::default()
        };
        assert!(c.validate().unwrap_err().contains("max_body_bytes"));
        c.max_body_bytes = 128 * 1024 * 1024 + 1;
        assert!(c.validate().unwrap_err().contains("max_body_bytes"));

        // enabled with neither targets nor kubernetes_sd
        let c = PrometheusScrapeConfig {
            enabled: true,
            ..Default::default()
        };
        assert!(
            c.validate()
                .unwrap_err()
                .contains("requires at least one target")
        );

        // kubernetes_sd empty annotation keys
        for mutator in [
            (|cfg: &mut PrometheusScrapeConfig| cfg.k8s_annotation_scrape.clear())
                as fn(&mut PrometheusScrapeConfig),
            |cfg| cfg.k8s_annotation_port.clear(),
            |cfg| cfg.k8s_annotation_path.clear(),
            |cfg| cfg.k8s_annotation_scheme.clear(),
        ] {
            let mut kcfg = PrometheusScrapeConfig {
                enabled: true,
                kubernetes_sd: true,
                ..Default::default()
            };
            mutator(&mut kcfg);
            assert!(kcfg.validate().unwrap_err().contains("k8s_annotation_"));
        }

        // drop_metrics / keep_metrics / drop_labels errors
        let mut c = PrometheusScrapeConfig {
            drop_metrics: vec![String::new()],
            ..Default::default()
        };
        assert!(c.validate().unwrap_err().contains("drop_metrics[0]"));
        c.drop_metrics = vec!["[unclosed".to_owned()];
        assert!(c.validate().unwrap_err().contains("invalid regex"));

        let mut c = PrometheusScrapeConfig {
            keep_metrics: vec![String::new()],
            ..Default::default()
        };
        assert!(c.validate().unwrap_err().contains("keep_metrics[0]"));
        c.keep_metrics = vec!["(unclosed".to_owned()];
        assert!(c.validate().unwrap_err().contains("invalid regex"));

        let c = PrometheusScrapeConfig {
            drop_labels: vec!["   ".to_owned()],
            ..Default::default()
        };
        assert!(c.validate().unwrap_err().contains("drop_labels[0]"));

        // Unpaired mTLS cert/key
        let mut c = PrometheusScrapeConfig::default();
        c.tls.cert_path = "/tmp/c.pem".to_owned();
        assert!(c.validate().unwrap_err().contains("cert_path and key_path"));
        c.tls.cert_path.clear();
        c.tls.key_path = "/tmp/k.pem".to_owned();
        assert!(c.validate().unwrap_err().contains("cert_path and key_path"));

        // Target validation errors
        let bad_targets = [
            PrometheusScrapeTarget {
                url: "ftp://example.com/metrics".to_owned(),
                ..Default::default()
            },
            PrometheusScrapeTarget {
                url: "http://bad host/metrics".to_owned(),
                ..Default::default()
            },
            PrometheusScrapeTarget {
                url: "http:///metrics".to_owned(),
                ..Default::default()
            },
            PrometheusScrapeTarget {
                url: "http://127.0.0.1:9100/metrics".to_owned(),
                bearer_token: "tok".to_owned(),
                username: "admin".to_owned(),
                ..Default::default()
            },
            PrometheusScrapeTarget {
                url: "http://127.0.0.1:9100/metrics".to_owned(),
                password: "pw".to_owned(),
                ..Default::default()
            },
            PrometheusScrapeTarget {
                url: "http://127.0.0.1:9100/metrics".to_owned(),
                extra_labels: BTreeMap::from([(String::new(), "v".to_owned())]),
                ..Default::default()
            },
        ];
        for t in bad_targets {
            let cfg = PrometheusScrapeConfig {
                enabled: true,
                targets: vec![t],
                ..Default::default()
            };
            assert!(cfg.validate().is_err());
        }

        // ScrapeMetricFilter direct compile error paths
        assert!(
            ScrapeMetricFilter::compile(&PrometheusScrapeConfig {
                drop_metrics: vec!["[bad".to_owned()],
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            ScrapeMetricFilter::compile(&PrometheusScrapeConfig {
                keep_metrics: vec!["[bad".to_owned()],
                ..Default::default()
            })
            .is_err()
        );
    }

    #[test]
    fn parse_prometheus_004_and_openmetrics_10_covers_all_types_escapes_timestamps_and_malformed() {
        let exposition = "\
# HELP http_requests_total Total HTTP requests.\r\n\
# TYPE http_requests_total counter\r\n\
http_requests_total{method=\"GET\",path=\"/a\\\"b\\\\c\\nd\",} 1027 1395066363000\r\n\
# TYPE cpu_temp gauge\n\
cpu_temp{} -12.5\n\
cpu_temp{core=\"0\"} +Inf\n\
cpu_temp{core=\"1\"} -Inf\n\
cpu_temp{core=\"2\"} NaN\n\
# TYPE req_duration_seconds histogram\n\
req_duration_seconds_bucket{le=\"0.1\"} 24 1700000000.123456789 # {trace_id=\"abc\"} 0.05 1700000000.1\n\
req_duration_seconds_bucket{le=\"+Inf\"} 30 1.7e9\n\
req_duration_seconds_sum 12.75 1700000000\n\
req_duration_seconds_count 30 5000\n\
req_duration_seconds_created 1699999000\n\
# TYPE rpc_latency summary\n\
rpc_latency{quantile=\"0.5\"} 4.2e-2\n\
rpc_latency_sum 1.5e+2\n\
rpc_latency_count 50\n\
# TYPE legacy_metric untyped\n\
legacy_metric 7\n\
# TYPE om_unknown unknown\n\
om_unknown 8\n\
\n\
# TYPE om_requests counter\n\
om_requests_total 12\n\
# TYPE build_meta info\n\
build_meta_info{version=\"1.0\"} 1\n\
# TYPE custom_gh gaugehistogram\n\
custom_gh_bucket{le=\"+Inf\"} 5\n\
# TYPE invalid_type_ignored bogus_kind\n\
# UNIT req_duration_seconds seconds\n\
bare_untyped_metric 99 # {exemplar=\"1\"} 1\n\
# Malformed lines that must be safely skipped:\n\
123bad_name 1\n\
missing_value\n\
missing_val_after_labels{a=\"1\"}\n\
bad_float not_a_number\n\
bad_label{1bad=\"x\"} 1\n\
bad_label_eq{k\"v\"} 1\n\
bad_label_quote{k=v} 1\n\
bad_label_escape{k=\"\\q\"} 1\n\
bad_label_unterm{k=\"abc} 1\n\
bad_label_sep{k=\"v\" x=\"y\"} 1\n\
no_ws_before_val_fail\n\
bad_ts_neg 1 -10\n\
bad_ts_str 1 not_a_ts\n\
bad_ts_inf 1 +Inf\n\
bad_ts_overflow 1 1e30\n\
bad_extra_tok 1 1700000000000 unexpected_trailing\n\
# EOF\n\
after_eof_must_be_ignored 999\n";

        let default_ts = 1_800_000_000_000_000_000u64;
        let samples = parse_prometheus_exposition(exposition, default_ts, true);

        // Verify EOF stopped parsing
        assert!(
            !samples
                .iter()
                .any(|s| s.name == "after_eof_must_be_ignored")
        );
        assert_eq!(samples.len(), 19);

        // 0: counter + escapes + Prometheus ms timestamp
        assert_eq!(samples[0].name, "http_requests_total");
        assert_eq!(samples[0].metric_type, PromMetricType::Counter);
        assert_eq!(
            samples[0].labels,
            vec![
                ("method".to_owned(), "GET".to_owned()),
                ("path".to_owned(), "/a\"b\\c\nd".to_owned()),
            ]
        );
        assert!((samples[0].value - 1027.0).abs() < f64::EPSILON);
        assert_eq!(samples[0].timestamp_ns, 1_395_066_363_000_000_000);

        // 1..=4: gauges including empty {}, +Inf, -Inf, NaN
        assert_eq!(samples[1].metric_type, PromMetricType::Gauge);
        assert!(samples[1].labels.is_empty());
        assert!((samples[1].value - (-12.5)).abs() < f64::EPSILON);
        assert_eq!(samples[1].timestamp_ns, default_ts);
        assert!(samples[2].value.is_infinite() && samples[2].value.is_sign_positive());
        assert!(samples[3].value.is_infinite() && samples[3].value.is_sign_negative());
        assert!(samples[4].value.is_nan());

        // 5..=9: histogram + OpenMetrics decimal/scientific/int timestamps + _created Gauge + exemplar
        assert_eq!(samples[5].metric_type, PromMetricType::Histogram);
        assert_eq!(samples[5].timestamp_ns, 1_700_000_000_123_456_789);
        assert_eq!(samples[6].timestamp_ns, 1_700_000_000_000_000_000);
        assert_eq!(samples[7].timestamp_ns, 1_700_000_000_000_000_000);
        assert_eq!(samples[8].timestamp_ns, 5_000_000_000);
        assert_eq!(samples[9].metric_type, PromMetricType::Gauge);

        // 10..=12: summary
        assert_eq!(samples[10].metric_type, PromMetricType::Summary);
        assert!((samples[10].value - 0.042).abs() < 1e-12);
        assert_eq!(samples[11].metric_type, PromMetricType::Summary);
        assert_eq!(samples[12].metric_type, PromMetricType::Summary);

        // 13..=18: untyped, unknown, OpenMetrics counter _total, info, gaugehistogram, bare untyped
        assert_eq!(samples[13].metric_type, PromMetricType::Untyped);
        assert_eq!(samples[14].metric_type, PromMetricType::Untyped);
        assert_eq!(samples[15].name, "om_requests_total");
        assert_eq!(samples[15].metric_type, PromMetricType::Counter);
        assert_eq!(samples[16].metric_type, PromMetricType::Gauge);
        assert_eq!(samples[17].metric_type, PromMetricType::Histogram);
        assert_eq!(samples[18].name, "bare_untyped_metric");
        assert_eq!(samples[18].metric_type, PromMetricType::Untyped);

        // Verify honor_timestamps = false overrides every sample timestamp to default_ts
        let ignored_ts = parse_prometheus_exposition(exposition, default_ts, false);
        assert_eq!(ignored_ts.len(), samples.len());
        assert!(ignored_ts.iter().all(|s| s.timestamp_ns == default_ts));
    }

    #[test]
    fn filters_keep_drop_metrics_and_drop_labels() {
        let samples = parse_prometheus_exposition(
            "http_requests_total{env=\"prod\",secret=\"x\"} 10\n\
             http_internal_debug{env=\"prod\"} 2\n\
             go_gc_cycles_total{secret=\"y\"} 5\n",
            1_700_000_000_000_000_000,
            true,
        );
        // No-op filter fast path
        let noop = ScrapeMetricFilter::compile(&PrometheusScrapeConfig::default()).unwrap();
        let (all, dropped0) = noop.apply(samples.clone());
        assert_eq!(all.len(), 3);
        assert_eq!(dropped0, 0);

        // Combined keep + drop + drop_labels
        let cfg = PrometheusScrapeConfig {
            keep_metrics: vec!["^http_".to_owned()],
            drop_metrics: vec!["debug$".to_owned()],
            drop_labels: vec!["secret".to_owned()],
            ..Default::default()
        };
        let filter = ScrapeMetricFilter::compile(&cfg).unwrap();
        let (kept, dropped) = filter.apply(samples);
        assert_eq!(dropped, 2);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].name, "http_requests_total");
        assert_eq!(kept[0].labels, vec![("env".to_owned(), "prod".to_owned())]);
    }

    #[test]
    fn otlp_protobuf_roundtrip_verified_with_wire_scanner_prost_and_prom_remote_write() {
        assert!(encode_scraped_metrics_to_otlp(&[], "svc", "job", "127.0.0.1:9100", &[]).is_none());

        let samples = parse_prometheus_exposition(
            "# TYPE http_requests_total counter\n\
             http_requests_total{method=\"GET\",job=\"custom_job\"} 42 1700000000000\n\
             http_requests_total{method=\"POST\"} 7 1700000000000\n\
             # TYPE mem_bytes gauge\n\
             mem_bytes{host=\"n1\"} 1024.5 1700000000000\n\
             # TYPE lat_s histogram\n\
             lat_s_bucket{le=\"0.5\"} 5 1700000000000\n\
             lat_s_sum 1.25 1700000000000\n\
             lat_s_count 5 1700000000000\n\
             # TYPE rpc_s summary\n\
             rpc_s{quantile=\"0.99\"} 0.2 1700000000000\n",
            1_700_000_000_000_000_000,
            true,
        );
        let extra = vec![("k8s.namespace.name".to_owned(), "prod".to_owned())];
        let (wire, count) = encode_scraped_metrics_to_otlp(
            &samples,
            "payments",
            "api-scrape",
            "10.0.0.1:9090",
            &extra,
        )
        .unwrap();
        assert_eq!(count, 7);

        // 1. Verify zero-copy Hallow wire scanner
        let mut seen_services = HashSet::new();
        let mut seen_metrics = HashSet::new();
        let mut seen_keys = HashSet::new();
        let stats = scan_export_metrics_request(&wire, |v| {
            seen_services.insert(String::from_utf8_lossy(v.service_name).into_owned());
            seen_metrics.insert(String::from_utf8_lossy(v.metric_name).into_owned());
            seen_keys.insert(String::from_utf8_lossy(v.label_key).into_owned());
        })
        .unwrap();
        // 6 distinct metrics (http_requests_total grouped into 1 Metric with 2 datapoints)
        assert_eq!(stats.metrics_scanned, 6);
        assert_eq!(stats.datapoints_scanned, 7);
        assert!(seen_services.contains("payments"));
        assert!(seen_metrics.contains("http_requests_total"));
        assert!(seen_metrics.contains("lat_s_bucket"));
        assert!(seen_keys.contains("k8s.namespace.name"));
        assert!(seen_keys.contains("job"));
        assert!(seen_keys.contains("instance"));

        // 2. Verify official opentelemetry-proto prost decode
        let decoded = ExportMetricsServiceRequest::decode(wire.as_ref()).unwrap();
        assert_eq!(decoded.resource_metrics.len(), 1);
        assert_eq!(
            decoded.resource_metrics[0].scope_metrics[0].metrics.len(),
            6
        );

        // 3. Verify round-trip through extract_otlp_metrics -> encode_prom_write_request -> decode_prom_remote_write
        let extracted = extract_otlp_metrics(&wire);
        assert_eq!(extracted.len(), 7);
        assert_eq!(extracted[0].service_name, "payments");
        assert!(extracted[0].is_sum);
        let rw = encode_prom_write_request(&extracted);
        let (_, rw_count) = decode_prom_remote_write(&rw, false, 1024 * 1024).unwrap();
        assert_eq!(rw_count, 7);

        // Fallback service naming when service & job are empty
        let (wire2, _) =
            encode_scraped_metrics_to_otlp(&samples[..1], "", "myjob", "", &[]).unwrap();
        assert_eq!(extract_otlp_metrics(&wire2)[0].service_name, "myjob");
        let (wire3, _) = encode_scraped_metrics_to_otlp(&samples[..1], "", "", "", &[]).unwrap();
        assert_eq!(extract_otlp_metrics(&wire3)[0].service_name, "prometheus");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn discover_k8s_scrape_targets_handles_annotations_ipv6_and_skips_invalid_pods() {
        let cfg = PrometheusScrapeConfig::default();
        let pods = vec![
            K8sPodRecord {
                namespace: "payments".to_owned(),
                name: "checkout-0".to_owned(),
                pod_ip: "10.244.1.15".to_owned(),
                node_name: "node-a".to_owned(),
                owner_name: "checkout".to_owned(),
                labels: BTreeMap::from([(
                    "app.kubernetes.io/name".to_owned(),
                    "checkout-api".to_owned(),
                )]),
                annotations: BTreeMap::from([
                    ("prometheus.io/scrape".to_owned(), "true".to_owned()),
                    ("prometheus.io/port".to_owned(), "9091".to_owned()),
                    ("prometheus.io/path".to_owned(), "custom/metrics".to_owned()),
                    ("prometheus.io/scheme".to_owned(), "https".to_owned()),
                ]),
                ..Default::default()
            },
            // IPv6 pod without port annotation, falls back to /metrics + owner_name service
            K8sPodRecord {
                namespace: "edge".to_owned(),
                name: "proxy-1".to_owned(),
                pod_ip: "fd00::42".to_owned(),
                node_name: "node-b".to_owned(),
                owner_name: "proxy-rs".to_owned(),
                annotations: BTreeMap::from([(
                    "prometheus.io/scrape".to_owned(),
                    "TRUE".to_owned(),
                )]),
                ..Default::default()
            },
            // Pod with leading slash path and pod name fallback
            K8sPodRecord {
                namespace: String::new(),
                name: "standalone".to_owned(),
                pod_ip: "10.0.0.9".to_owned(),
                annotations: BTreeMap::from([
                    ("prometheus.io/scrape".to_owned(), "true".to_owned()),
                    ("prometheus.io/path".to_owned(), "/stats".to_owned()),
                    ("prometheus.io/scheme".to_owned(), "http".to_owned()),
                ]),
                ..Default::default()
            },
            // Skipped: scrape = false
            K8sPodRecord {
                name: "skip-false".to_owned(),
                pod_ip: "10.0.0.2".to_owned(),
                annotations: BTreeMap::from([(
                    "prometheus.io/scrape".to_owned(),
                    "false".to_owned(),
                )]),
                ..Default::default()
            },
            // Skipped: empty pod IP
            K8sPodRecord {
                name: "skip-no-ip".to_owned(),
                annotations: BTreeMap::from([(
                    "prometheus.io/scrape".to_owned(),
                    "true".to_owned(),
                )]),
                ..Default::default()
            },
            // Skipped: invalid scheme
            K8sPodRecord {
                name: "skip-scheme".to_owned(),
                pod_ip: "10.0.0.3".to_owned(),
                annotations: BTreeMap::from([
                    ("prometheus.io/scrape".to_owned(), "true".to_owned()),
                    ("prometheus.io/scheme".to_owned(), "file".to_owned()),
                ]),
                ..Default::default()
            },
            // Skipped: invalid port
            K8sPodRecord {
                name: "skip-port".to_owned(),
                pod_ip: "10.0.0.4".to_owned(),
                annotations: BTreeMap::from([
                    ("prometheus.io/scrape".to_owned(), "true".to_owned()),
                    ("prometheus.io/port".to_owned(), "0".to_owned()),
                ]),
                ..Default::default()
            },
        ];

        let targets = discover_k8s_scrape_targets(&pods, &cfg);
        assert_eq!(targets.len(), 3);

        assert_eq!(targets[0].url, "https://10.244.1.15:9091/custom/metrics");
        assert_eq!(targets[0].job, "kubernetes-pods");
        assert_eq!(targets[0].service, "checkout-api");
        assert_eq!(
            targets[0]
                .extra_labels
                .get("k8s.namespace.name")
                .map(String::as_str),
            Some("payments")
        );
        assert_eq!(
            targets[0]
                .extra_labels
                .get("k8s.pod.name")
                .map(String::as_str),
            Some("checkout-0")
        );
        assert_eq!(
            targets[0]
                .extra_labels
                .get("k8s.node.name")
                .map(String::as_str),
            Some("node-a")
        );

        assert_eq!(targets[1].url, "http://[fd00::42]/metrics");
        assert_eq!(targets[1].service, "proxy-rs");

        assert_eq!(targets[2].url, "http://10.0.0.9/stats");
        assert_eq!(targets[2].service, "standalone");
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn live_http_scrape_covers_plain_gzip_auth_500_timeout_body_cap_and_k8s_sd() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let svc = service_fn(|req: Request<Incoming>| async move {
                        let path = req.uri().path().to_owned();
                        let auth = req
                            .headers()
                            .get(AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        let accept = req
                            .headers()
                            .get(ACCEPT)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        let accept_enc = req
                            .headers()
                            .get(ACCEPT_ENCODING)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();

                        if path == "/plain" {
                            assert!(accept.contains("openmetrics-text"));
                            assert!(accept_enc.contains("gzip"));
                            let body = "# TYPE app_reqs_total counter\n\
                                        app_reqs_total{code=\"200\"} 11\n\
                                        drop_me_metric 99\n";
                            return Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(
                                body,
                            ))));
                        }

                        if path == "/gzip" || path == "/xgzip" {
                            let plain = b"# TYPE gz_temp gauge\ngz_temp{z=\"a\"} 42.25\n# EOF\n";
                            let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
                            enc.write_all(plain).unwrap();
                            let gz = enc.finish().unwrap();
                            let mut resp = Response::new(Full::new(Bytes::from(gz)));
                            let enc_hdr = if path == "/xgzip" { "x-gzip" } else { "gzip" };
                            resp.headers_mut()
                                .insert(CONTENT_ENCODING, HeaderValue::from_static(enc_hdr));
                            return Ok(resp);
                        }

                        if path == "/basic" {
                            let expected = format!("Basic {}", encode_base64(b"prom:s3cr3t"));
                            if auth != expected {
                                let mut r = Response::new(Full::new(Bytes::new()));
                                *r.status_mut() = StatusCode::UNAUTHORIZED;
                                return Ok(r);
                            }
                            return Ok(Response::new(Full::new(Bytes::from_static(
                                b"basic_ok 1\n",
                            ))));
                        }

                        if path == "/bearer" {
                            if auth != "Bearer my-prom-token" {
                                let mut r = Response::new(Full::new(Bytes::new()));
                                *r.status_mut() = StatusCode::FORBIDDEN;
                                return Ok(r);
                            }
                            return Ok(Response::new(Full::new(Bytes::from_static(
                                b"bearer_ok 2\n",
                            ))));
                        }

                        if path == "/empty" {
                            return Ok(Response::new(Full::new(Bytes::from_static(b"# EOF\n"))));
                        }

                        if path == "/err500" {
                            let mut r = Response::new(Full::new(Bytes::from_static(b"boom")));
                            *r.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
                            return Ok(r);
                        }

                        if path == "/slow" {
                            tokio::time::sleep(Duration::from_millis(300)).await;
                            return Ok(Response::new(Full::new(Bytes::from_static(b"late 1\n"))));
                        }

                        if path == "/huge" {
                            let big = "huge_metric 1\n".repeat(400);
                            return Ok(Response::new(Full::new(Bytes::from(big))));
                        }

                        if path == "/bad-utf8" {
                            return Ok(Response::new(Full::new(Bytes::from_static(&[0xFF, 0xFE]))));
                        }

                        if path == "/bad-enc" {
                            let mut r = Response::new(Full::new(Bytes::from_static(b"m 1\n")));
                            r.headers_mut()
                                .insert(CONTENT_ENCODING, HeaderValue::from_static("br"));
                            return Ok(r);
                        }

                        let mut r = Response::new(Full::new(Bytes::new()));
                        *r.status_mut() = StatusCode::NOT_FOUND;
                        Ok(r)
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let client = build_http_client(&ClientTlsConfig::default(), false).unwrap();
        let sink = Arc::new(CaptureSink::default());
        let sink_dyn: Arc<dyn SourceSink> = Arc::clone(&sink) as Arc<dyn SourceSink>;
        let metrics = Arc::new(PrometheusScrapeMetrics::default());
        let src_metrics = Arc::new(SourceMetrics::default());
        let filter = ScrapeMetricFilter::compile(&PrometheusScrapeConfig {
            drop_metrics: vec!["^drop_me_".to_owned()],
            ..Default::default()
        })
        .unwrap();

        // 1. Plain + drop_metrics filter
        let n_plain = scrape_target_once(
            &client,
            &valid_target(&format!("http://{addr}/plain")),
            &filter,
            true,
            Duration::from_secs(2),
            1024 * 1024,
            &sink_dyn,
            &metrics,
            Some(&src_metrics),
        )
        .await
        .unwrap();
        assert_eq!(n_plain, 1);
        assert_eq!(metrics.samples_dropped.load(Ordering::Relaxed), 1);

        // 2. Gzip + x-gzip + default job/service fallback
        let mut xgz_target = PrometheusScrapeTarget {
            url: format!("http://{addr}/xgzip"),
            ..Default::default()
        };
        let n_gz = scrape_target_once(
            &client,
            &xgz_target,
            &filter,
            true,
            Duration::from_secs(2),
            1024 * 1024,
            &sink_dyn,
            &metrics,
            Some(&src_metrics),
        )
        .await
        .unwrap();
        assert_eq!(n_gz, 1);
        xgz_target.url = format!("http://{addr}/gzip");
        assert_eq!(
            scrape_target_once(
                &client,
                &xgz_target,
                &filter,
                true,
                Duration::from_secs(2),
                1024 * 1024,
                &sink_dyn,
                &metrics,
                Some(&src_metrics),
            )
            .await
            .unwrap(),
            1
        );

        // 3. Basic auth (valid + fallback password_env + 401 rejection)
        let mut basic_target = valid_target(&format!("http://{addr}/basic"));
        basic_target.username = "prom".to_owned();
        basic_target.password = "s3cr3t".to_owned();
        basic_target.password_env = "HALLOW_TEST_UNSET_PROM_PW_ENV".to_owned();
        assert_eq!(
            scrape_target_once(
                &client,
                &basic_target,
                &filter,
                true,
                Duration::from_secs(2),
                1024 * 1024,
                &sink_dyn,
                &metrics,
                Some(&src_metrics),
            )
            .await
            .unwrap(),
            1
        );
        basic_target.password = "wrong".to_owned();
        assert!(
            scrape_target_once(
                &client,
                &basic_target,
                &filter,
                true,
                Duration::from_secs(2),
                1024 * 1024,
                &sink_dyn,
                &metrics,
                Some(&src_metrics),
            )
            .await
            .unwrap_err()
            .contains("401")
        );

        // 4. Bearer auth (valid + fallback bearer_token_env + 403 rejection)
        let mut bearer_target = valid_target(&format!("http://{addr}/bearer"));
        bearer_target.bearer_token = "my-prom-token".to_owned();
        bearer_target.bearer_token_env = "HALLOW_TEST_UNSET_PROM_TOK_ENV".to_owned();
        assert_eq!(
            scrape_target_once(
                &client,
                &bearer_target,
                &filter,
                true,
                Duration::from_secs(2),
                1024 * 1024,
                &sink_dyn,
                &metrics,
                Some(&src_metrics),
            )
            .await
            .unwrap(),
            1
        );
        bearer_target.bearer_token = "wrong-tok".to_owned();
        assert!(
            scrape_target_once(
                &client,
                &bearer_target,
                &filter,
                true,
                Duration::from_secs(2),
                1024 * 1024,
                &sink_dyn,
                &metrics,
                Some(&src_metrics),
            )
            .await
            .unwrap_err()
            .contains("403")
        );

        // 5. Empty exposition succeeds with 0 samples
        assert_eq!(
            scrape_target_once(
                &client,
                &valid_target(&format!("http://{addr}/empty")),
                &filter,
                true,
                Duration::from_secs(2),
                1024 * 1024,
                &sink_dyn,
                &metrics,
                Some(&src_metrics),
            )
            .await
            .unwrap(),
            0
        );

        // 6. Backpressure drop when sink returns false
        sink.reject_metrics.store(true, Ordering::Relaxed);
        assert_eq!(
            scrape_target_once(
                &client,
                &valid_target(&format!("http://{addr}/plain")),
                &filter,
                true,
                Duration::from_secs(2),
                1024 * 1024,
                &sink_dyn,
                &metrics,
                Some(&src_metrics),
            )
            .await
            .unwrap(),
            0
        );
        assert_eq!(src_metrics.backpressure_drops.load(Ordering::Relaxed), 1);
        sink.reject_metrics.store(false, Ordering::Relaxed);

        // 7. HTTP 500 error
        assert!(
            scrape_target_once(
                &client,
                &valid_target(&format!("http://{addr}/err500")),
                &filter,
                true,
                Duration::from_secs(2),
                1024 * 1024,
                &sink_dyn,
                &metrics,
                Some(&src_metrics),
            )
            .await
            .unwrap_err()
            .contains("500")
        );

        // 8. Timeout
        assert!(
            scrape_target_once(
                &client,
                &valid_target(&format!("http://{addr}/slow")),
                &filter,
                true,
                Duration::from_millis(80),
                1024 * 1024,
                &sink_dyn,
                &metrics,
                Some(&src_metrics),
            )
            .await
            .unwrap_err()
            .contains("timed out")
        );

        // 9. max_body_bytes cap
        assert!(
            scrape_target_once(
                &client,
                &valid_target(&format!("http://{addr}/huge")),
                &filter,
                true,
                Duration::from_secs(2),
                1024,
                &sink_dyn,
                &metrics,
                Some(&src_metrics),
            )
            .await
            .is_err()
        );

        // 10. Invalid UTF-8 & unsupported Content-Encoding
        assert!(
            scrape_target_once(
                &client,
                &valid_target(&format!("http://{addr}/bad-utf8")),
                &filter,
                true,
                Duration::from_secs(2),
                1024 * 1024,
                &sink_dyn,
                &metrics,
                Some(&src_metrics),
            )
            .await
            .unwrap_err()
            .contains("UTF-8")
        );
        assert!(
            scrape_target_once(
                &client,
                &valid_target(&format!("http://{addr}/bad-enc")),
                &filter,
                true,
                Duration::from_secs(2),
                1024 * 1024,
                &sink_dyn,
                &metrics,
                Some(&src_metrics),
            )
            .await
            .is_err()
        );

        // 11. Periodic background task with static target + K8s SD + graceful shutdown
        let bg_metrics = Arc::new(PrometheusScrapeMetrics::default());
        let bg_sink = Arc::new(CaptureSink::default());
        let (sd_tx, sd_rx) = watch::channel(false);
        let k8s_addr = addr;
        let k8s_provider: K8sPodSnapshotFn = Arc::new(move || {
            vec![K8sPodRecord {
                namespace: "default".to_owned(),
                name: "pod-gz".to_owned(),
                pod_ip: k8s_addr.ip().to_string(),
                node_name: "node-1".to_owned(),
                annotations: BTreeMap::from([
                    ("prometheus.io/scrape".to_owned(), "true".to_owned()),
                    ("prometheus.io/port".to_owned(), k8s_addr.port().to_string()),
                    ("prometheus.io/path".to_owned(), "/gzip".to_owned()),
                ]),
                ..Default::default()
            }]
        });
        let bg_cfg = PrometheusScrapeConfig {
            enabled: true,
            scrape_interval_ms: 250,
            scrape_timeout_ms: 200,
            targets: vec![valid_target(&format!("http://{addr}/plain"))],
            kubernetes_sd: true,
            ..Default::default()
        };
        let handle = spawn_prometheus_scrape_source(
            bg_cfg,
            Arc::clone(&bg_sink) as Arc<dyn SourceSink>,
            Arc::clone(&bg_metrics),
            Some(Arc::clone(&src_metrics)),
            Some(k8s_provider),
            sd_rx,
        );

        tokio::time::sleep(Duration::from_millis(120)).await;
        let _ = sd_tx.send(true);
        handle.await.unwrap();

        assert!(bg_metrics.scrapes_ok.load(Ordering::Relaxed) >= 2);
        assert!(bg_metrics.samples_scraped.load(Ordering::Relaxed) >= 3);
        assert_eq!(bg_metrics.k8s_targets_discovered.load(Ordering::Relaxed), 1);
        assert!(!bg_sink.metrics_batches.lock().unwrap().is_empty());

        // Render Prometheus metrics check
        let mut prom_out = String::new();
        bg_metrics.render_prometheus(&mut prom_out);
        assert!(prom_out.contains("hallow_source_prometheus_scrape_scrapes_total{result=\"ok\"}"));
        assert!(
            prom_out.contains("hallow_source_prometheus_scrape_scrapes_total{result=\"failed\"}")
        );
        assert!(prom_out.contains("hallow_source_prometheus_scrape_samples_scraped_total"));
        assert!(prom_out.contains("hallow_source_prometheus_scrape_samples_dropped_total"));
        assert!(prom_out.contains("hallow_source_prometheus_scrape_k8s_targets_discovered 1"));

        // 12. Graceful shutdown aborting an in-flight slow scrape + empty K8s SD cycle
        let (abort_tx, abort_rx) = watch::channel(false);
        let slow_handle = spawn_prometheus_scrape_source(
            PrometheusScrapeConfig {
                enabled: true,
                scrape_interval_ms: 500,
                scrape_timeout_ms: 500,
                targets: vec![valid_target(&format!("http://{addr}/slow"))],
                ..Default::default()
            },
            Arc::clone(&sink_dyn),
            Arc::new(PrometheusScrapeMetrics::default()),
            None,
            None,
            abort_rx,
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
        let _ = abort_tx.send(true);
        tokio::time::timeout(Duration::from_millis(200), slow_handle)
            .await
            .unwrap()
            .unwrap();

        let (empty_tx, empty_rx) = watch::channel(false);
        let empty_sd_handle = spawn_prometheus_scrape_source(
            PrometheusScrapeConfig {
                enabled: true,
                scrape_interval_ms: 200,
                scrape_timeout_ms: 150,
                kubernetes_sd: true,
                ..Default::default()
            },
            Arc::clone(&sink_dyn),
            Arc::new(PrometheusScrapeMetrics::default()),
            None,
            Some(Arc::new(Vec::new)),
            empty_rx,
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
        let _ = empty_tx.send(true);
        empty_sd_handle.await.unwrap();

        // Disabled & invalid config tasks exit immediately without hanging
        let (_tx1, rx1) = watch::channel(false);
        spawn_prometheus_scrape_source(
            PrometheusScrapeConfig::default(),
            Arc::clone(&sink_dyn),
            Arc::clone(&metrics),
            None,
            None,
            rx1,
        )
        .await
        .unwrap();

        let bad_metrics = Arc::new(PrometheusScrapeMetrics::default());
        let (_tx2, rx2) = watch::channel(false);
        spawn_prometheus_scrape_source(
            PrometheusScrapeConfig {
                enabled: true,
                ..Default::default()
            },
            Arc::clone(&sink_dyn),
            Arc::clone(&bad_metrics),
            None,
            None,
            rx2,
        )
        .await
        .unwrap();
        assert_eq!(bad_metrics.scrapes_failed.load(Ordering::Relaxed), 1);

        let bad_tls_metrics = Arc::new(PrometheusScrapeMetrics::default());
        let (_tx3, rx3) = watch::channel(false);
        spawn_prometheus_scrape_source(
            PrometheusScrapeConfig {
                enabled: true,
                targets: vec![valid_target(&format!("http://{addr}/plain"))],
                tls: ClientTlsConfig {
                    ca_path: "/nonexistent/prom-scrape-ca.pem".to_owned(),
                    ..Default::default()
                },
                ..Default::default()
            },
            Arc::clone(&sink_dyn),
            Arc::clone(&bad_tls_metrics),
            None,
            None,
            rx3,
        )
        .await
        .unwrap();
        assert_eq!(bad_tls_metrics.scrapes_failed.load(Ordering::Relaxed), 1);

        // Helper branch coverage: extract_instance_from_url fallback
        assert_eq!(
            extract_instance_from_url("http://127.0.0.1:9100/metrics"),
            "127.0.0.1:9100"
        );
        assert_eq!(
            extract_instance_from_url("http://bad host/metrics"),
            "bad host"
        );

        srv.abort();
    }
}
