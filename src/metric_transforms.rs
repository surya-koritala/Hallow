//! Pure-Rust compiled OTLP metrics pipeline transform, relabeling, and downsampling engine
//! (`#![forbid(unsafe_code)]`, zero new crates).
//!
//! Operates directly on OTLP `ExportMetricsServiceRequest` Protobuf wire buffers:
//! - Disabled or untouched batches pass through with **zero heap allocations and zero memcpy**
//!   (`Cow::Borrowed`).
//! - Matching metrics execute declarative rules in exact configured order:
//!   `drop_metric`, `keep_metric`, `rename_metric` (with regex capture substitution),
//!   `relabel_add`, `relabel_drop`, `relabel_replace`, and bounded-memory tumbling-window
//!   `downsample` (`avg`, `min`, `max`, `sum`, `last`).
//! - Empty `ScopeMetrics` and `ResourceMetrics` containers are automatically pruned, returning
//!   `Ok(None)` when every metric in a batch is dropped or absorbed.

#![forbid(unsafe_code)]

use crate::sources::{NumberKind, OtlpMetricBatchEncoder};
use crate::wire::{
    MAX_WIRE_DEPTH, WireError, append_len_field, extract_resource_service_name, read_fixed64,
    read_len_delimited, read_tag, read_varint, scan_kv_raw, skip_field,
};
use bytes::Bytes;
use regex_automata::Input;
use regex_automata::meta::Regex as MetaRegex;
use regex_automata::util::captures::Captures;
use serde::Deserialize;
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::{self, Write as _};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

const MIN_DOWNSAMPLE_WINDOW_MS: u64 = 100;
const MAX_DOWNSAMPLE_WINDOW_MS: u64 = 3_600_000;
const DEFAULT_DOWNSAMPLE_WINDOW_MS: u64 = 60_000;

const MIN_DOWNSAMPLE_MAX_SERIES: usize = 1;
const MAX_DOWNSAMPLE_MAX_SERIES: usize = 1_000_000;
const DEFAULT_DOWNSAMPLE_MAX_SERIES: usize = 50_000;

const WIRE_VARINT: u8 = 0;
const WIRE_I64: u8 = 1;
const WIRE_LEN: u8 = 2;

const OTLP_SCOPE_NAME: &str = "hallow.metric_transforms";

// ============================================================================
// 1. Declarative TOML Configuration
// ============================================================================

/// Declarative `[metric_transforms]` configuration block.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MetricTransformsConfig {
    /// Master enable switch. When `false` or `rules` is empty, batches pass through untouched.
    pub enabled: bool,
    /// Ordered list of OTLP metric filtering, renaming, relabeling, and downsampling rules.
    pub rules: Vec<MetricTransformRule>,
}

/// Tumbling-window aggregation function for [`MetricTransformRule::Downsample`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetricDownsampleAgg {
    #[default]
    Avg,
    Min,
    Max,
    Sum,
    Last,
}

/// Declarative OTLP metric transform rule evaluated in configured order.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum MetricTransformRule {
    /// Drop any OTLP `Metric` whose name matches `match_name` regex.
    DropMetric { match_name: String },
    /// Keep ONLY OTLP `Metric`s whose name matches `match_name` regex (drop non-matching).
    KeepMetric { match_name: String },
    /// Rename matching OTLP `Metric` names using regex capture substitution (e.g. `$1`).
    RenameMetric {
        match_name: String,
        replacement: String,
    },
    /// Add or overwrite datapoint attribute `key = value` on matching metrics.
    RelabelAdd {
        #[serde(default = "default_match_all")]
        match_name: String,
        key: String,
        value: String,
    },
    /// Drop datapoint attributes whose key is in `keys` on matching metrics.
    RelabelDrop {
        #[serde(default = "default_match_all")]
        match_name: String,
        keys: Vec<String>,
    },
    /// Rewrite or derive `target_key` from `source_key` using `pattern` -> `replacement` regex
    /// on matching metrics.
    RelabelReplace {
        #[serde(default = "default_match_all")]
        match_name: String,
        source_key: String,
        #[serde(default)]
        target_key: String,
        pattern: String,
        replacement: String,
    },
    /// Send only one value for each time window (`Gauge` and `Sum`). `aggregation` is for gauges: of a
    /// counter with totals the newest one is sent, and one with changes is added up.
    Downsample {
        match_name: String,
        #[serde(default = "default_downsample_window_ms")]
        window_ms: u64,
        #[serde(default)]
        aggregation: MetricDownsampleAgg,
        #[serde(default = "default_downsample_max_series")]
        max_series: usize,
    },
}

fn default_match_all() -> String {
    ".*".to_owned()
}

const fn default_downsample_window_ms() -> u64 {
    DEFAULT_DOWNSAMPLE_WINDOW_MS
}

const fn default_downsample_max_series() -> usize {
    DEFAULT_DOWNSAMPLE_MAX_SERIES
}

impl MetricTransformsConfig {
    /// Validate every rule's regex patterns, keys, and bounded downsampling parameters.
    ///
    /// # Errors
    /// Returns a descriptive error message when any pattern, key, or numeric bound is invalid.
    pub fn validate(&self) -> Result<(), String> {
        for (idx, rule) in self.rules.iter().enumerate() {
            validate_rule(rule, idx)?;
        }
        Ok(())
    }
}

fn validate_regex_field(idx: usize, field: &str, pattern: &str) -> Result<MetaRegex, String> {
    if pattern.is_empty() {
        return Err(format!(
            "metric_transforms.rules[{idx}].{field} must not be empty"
        ));
    }
    MetaRegex::new(pattern).map_err(|err| {
        format!("metric_transforms.rules[{idx}].{field} invalid regex '{pattern}': {err}")
    })
}

fn validate_rule(rule: &MetricTransformRule, idx: usize) -> Result<(), String> {
    match rule {
        MetricTransformRule::DropMetric { match_name }
        | MetricTransformRule::KeepMetric { match_name }
        | MetricTransformRule::RenameMetric { match_name, .. } => {
            let _ = validate_regex_field(idx, "match_name", match_name)?;
        }
        MetricTransformRule::RelabelAdd {
            match_name, key, ..
        } => {
            let _ = validate_regex_field(idx, "match_name", match_name)?;
            if key.trim().is_empty() {
                return Err(format!(
                    "metric_transforms.rules[{idx}].key must not be empty"
                ));
            }
        }
        MetricTransformRule::RelabelDrop { match_name, keys } => {
            let _ = validate_regex_field(idx, "match_name", match_name)?;
            if keys.is_empty() {
                return Err(format!(
                    "metric_transforms.rules[{idx}].keys must not be empty"
                ));
            }
            for (k_idx, key) in keys.iter().enumerate() {
                if key.trim().is_empty() {
                    return Err(format!(
                        "metric_transforms.rules[{idx}].keys[{k_idx}] must not be empty"
                    ));
                }
            }
        }
        MetricTransformRule::RelabelReplace {
            match_name,
            source_key,
            pattern,
            ..
        } => {
            let _ = validate_regex_field(idx, "match_name", match_name)?;
            if source_key.trim().is_empty() {
                return Err(format!(
                    "metric_transforms.rules[{idx}].source_key must not be empty"
                ));
            }
            let _ = validate_regex_field(idx, "pattern", pattern)?;
        }
        MetricTransformRule::Downsample {
            match_name,
            window_ms,
            max_series,
            ..
        } => {
            let _ = validate_regex_field(idx, "match_name", match_name)?;
            if !(MIN_DOWNSAMPLE_WINDOW_MS..=MAX_DOWNSAMPLE_WINDOW_MS).contains(window_ms) {
                return Err(format!(
                    "metric_transforms.rules[{idx}].window_ms ({window_ms}) must be in {MIN_DOWNSAMPLE_WINDOW_MS}..={MAX_DOWNSAMPLE_WINDOW_MS}"
                ));
            }
            if !(MIN_DOWNSAMPLE_MAX_SERIES..=MAX_DOWNSAMPLE_MAX_SERIES).contains(max_series) {
                return Err(format!(
                    "metric_transforms.rules[{idx}].max_series ({max_series}) must be in {MIN_DOWNSAMPLE_MAX_SERIES}..={MAX_DOWNSAMPLE_MAX_SERIES}"
                ));
            }
        }
    }
    Ok(())
}

// ============================================================================
// 2. Lock-Free Engine Metrics
// ============================================================================

/// Lock-free atomic telemetry counters for [`MetricTransformEngine`].
#[derive(Debug, Default)]
pub struct MetricTransformMetrics {
    pub batches_in: AtomicU64,
    pub metrics_in: AtomicU64,
    pub metrics_dropped: AtomicU64,
    pub metrics_renamed: AtomicU64,
    pub datapoints_relabeled: AtomicU64,
    pub downsampled_in: AtomicU64,
    pub downsampled_out: AtomicU64,
    pub downsample_overflow_dropped: AtomicU64,
}

impl MetricTransformMetrics {
    /// Render all metric transform counters in Prometheus text exposition format.
    pub fn render_prometheus(&self, out: &mut String) {
        let counters = [
            (
                "hallow_metric_transforms_batches_in_total",
                "OTLP metric batches processed by metric transforms",
                &self.batches_in,
            ),
            (
                "hallow_metric_transforms_metrics_in_total",
                "OTLP metrics inspected by metric transforms",
                &self.metrics_in,
            ),
            (
                "hallow_metric_transforms_metrics_dropped_total",
                "OTLP metrics dropped by drop_metric or keep_metric rules",
                &self.metrics_dropped,
            ),
            (
                "hallow_metric_transforms_metrics_renamed_total",
                "OTLP metric rename operations applied",
                &self.metrics_renamed,
            ),
            (
                "hallow_metric_transforms_datapoints_relabeled_total",
                "OTLP metric datapoints modified by relabel rules",
                &self.datapoints_relabeled,
            ),
            (
                "hallow_metric_transforms_downsampled_in_total",
                "OTLP numeric datapoints absorbed into downsampling windows",
                &self.downsampled_in,
            ),
            (
                "hallow_metric_transforms_downsampled_out_total",
                "Downsampled OTLP series emitted on window flush",
                &self.downsampled_out,
            ),
            (
                "hallow_metric_transforms_downsample_overflow_dropped_total",
                "Downsampled datapoints dropped due to max_series cap",
                &self.downsample_overflow_dropped,
            ),
        ];

        for (name, help, atom) in counters {
            let _ = writeln!(out, "# HELP {name} {help}");
            let _ = writeln!(out, "# TYPE {name} counter");
            let _ = writeln!(out, "{name} {}", atom.load(Ordering::Relaxed));
        }
    }
}

// ============================================================================
// 3. Compiled Rules & Bounded Downsampling State
// ============================================================================

#[derive(Debug)]
enum CompiledRule {
    DropMetric {
        match_name: MetaRegex,
    },
    KeepMetric {
        match_name: MetaRegex,
    },
    RenameMetric {
        match_name: MetaRegex,
        replacement: String,
    },
    RelabelAdd {
        match_name: MetaRegex,
        key: Vec<u8>,
        encoded_any_val: Vec<u8>,
        encoded_kv: Vec<u8>,
    },
    RelabelDrop {
        match_name: MetaRegex,
        keys: HashSet<Vec<u8>>,
    },
    RelabelReplace {
        match_name: MetaRegex,
        source_key: Vec<u8>,
        target_key: Vec<u8>,
        pattern: MetaRegex,
        replacement: String,
    },
    Downsample {
        match_name: MetaRegex,
        state_idx: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct SeriesKey {
    service_name: String,
    metric_name: String,
    labels: Vec<(String, String)>,
    kind: NumberKind,
}

#[derive(Debug, Clone)]
struct SeriesAccumulator {
    window_start_ms: u64,
    count: u64,
    sum: f64,
    min: f64,
    max: f64,
    last: f64,
    last_time_unix_nano: u64,
    /// Since when a counter counts: the first change, or the last total.
    start_unix_nano: u64,
}

impl SeriesAccumulator {
    const fn new(window_start_ms: u64, value: f64, point: &ParsedNumberDataPoint) -> Self {
        let time_unix_nano = point.time_unix_nano;
        Self {
            start_unix_nano: point.start_unix_nano,
            window_start_ms,
            count: 1,
            sum: value,
            min: value,
            max: value,
            last: value,
            last_time_unix_nano: time_unix_nano,
        }
    }

    fn update(&mut self, value: f64, point: &ParsedNumberDataPoint, kind: NumberKind) {
        let time_unix_nano = point.time_unix_nano;
        let is_newest = time_unix_nano == 0 || time_unix_nano >= self.last_time_unix_nano;
        self.start_unix_nano = match kind {
            NumberKind::Total { .. } if is_newest => point.start_unix_nano,
            NumberKind::Total { .. } => self.start_unix_nano,
            _ => self.start_unix_nano.min(point.start_unix_nano),
        };
        self.count = self.count.saturating_add(1);
        self.sum += value;
        self.min = self.min.min(value);
        self.max = self.max.max(value);
        if is_newest {
            self.last = value;
        }
        if time_unix_nano > self.last_time_unix_nano {
            self.last_time_unix_nano = time_unix_nano;
        }
    }

    #[allow(clippy::cast_precision_loss)]
    fn aggregate(&self, agg: MetricDownsampleAgg, kind: NumberKind) -> f64 {
        let agg = match kind {
            NumberKind::Gauge => agg,
            NumberKind::Change { .. } => MetricDownsampleAgg::Sum,
            NumberKind::Total { .. } => MetricDownsampleAgg::Last,
        };
        match agg {
            MetricDownsampleAgg::Avg => self.sum / (self.count.max(1) as f64),
            MetricDownsampleAgg::Min => self.min,
            MetricDownsampleAgg::Max => self.max,
            MetricDownsampleAgg::Sum => self.sum,
            MetricDownsampleAgg::Last => self.last,
        }
    }
}

#[derive(Debug, Default)]
struct DownsampleState {
    series: HashMap<SeriesKey, SeriesAccumulator>,
}

#[derive(Debug)]
struct DownsampleRuleState {
    window_ms: u64,
    aggregation: MetricDownsampleAgg,
    max_series: usize,
    state: Mutex<DownsampleState>,
}

impl DownsampleRuleState {
    fn new(window_ms: u64, aggregation: MetricDownsampleAgg, max_series: usize) -> Self {
        Self {
            window_ms,
            aggregation,
            max_series,
            state: Mutex::new(DownsampleState::default()),
        }
    }

    fn absorb(
        &self,
        key: SeriesKey,
        value: f64,
        point: &ParsedNumberDataPoint,
        now_ms: u64,
    ) -> bool {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(acc) = guard.series.get_mut(&key) {
            acc.update(value, point, key.kind);
            return true;
        }
        if guard.series.len() >= self.max_series {
            return false;
        }
        guard
            .series
            .insert(key, SeriesAccumulator::new(now_ms, value, point));
        true
    }

    fn drain_ready(
        &self,
        now_ms: u64,
        force: bool,
        grouped: &mut BTreeMap<String, Vec<FlushedSeries>>,
    ) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.series.is_empty() {
            return;
        }
        let ready_keys: Vec<SeriesKey> = guard
            .series
            .iter()
            .filter_map(|(k, acc)| {
                let expired = force || now_ms.saturating_sub(acc.window_start_ms) >= self.window_ms;
                expired.then(|| k.clone())
            })
            .collect();

        for key in ready_keys {
            if let Some(acc) = guard.series.remove(&key) {
                let agg_value = acc.aggregate(self.aggregation, key.kind);
                let ts_ns = if acc.last_time_unix_nano > 0 {
                    acc.last_time_unix_nano
                } else {
                    now_ms.saturating_mul(1_000_000)
                };
                grouped
                    .entry(key.service_name)
                    .or_default()
                    .push(FlushedSeries {
                        metric_name: key.metric_name,
                        labels: key.labels,
                        value: agg_value,
                        time_unix_nano: ts_ns,
                        start_unix_nano: acc.start_unix_nano,
                        kind: key.kind,
                    });
            }
        }
    }
}

struct FlushedSeries {
    metric_name: String,
    labels: Vec<(String, String)>,
    value: f64,
    time_unix_nano: u64,
    start_unix_nano: u64,
    kind: NumberKind,
}

// ============================================================================
// 4. Compiled Metric Transform Engine
// ============================================================================

/// Compiled OTLP metric pipeline transform, relabeling, and bounded downsampling engine.
#[derive(Debug, Default)]
pub struct MetricTransformEngine {
    enabled: bool,
    rules: Vec<CompiledRule>,
    downsample_states: Vec<DownsampleRuleState>,
    metrics: Arc<MetricTransformMetrics>,
}

impl MetricTransformEngine {
    /// Validate and compile a [`MetricTransformsConfig`] into an immutable wire engine.
    ///
    /// # Errors
    /// Returns an error string when configuration validation or regex compilation fails.
    pub fn compile(cfg: &MetricTransformsConfig) -> Result<Self, String> {
        cfg.validate()?;

        let mut rules = Vec::with_capacity(cfg.rules.len());
        let mut downsample_states = Vec::new();

        for (idx, rule) in cfg.rules.iter().enumerate() {
            match rule {
                MetricTransformRule::DropMetric { match_name } => {
                    rules.push(CompiledRule::DropMetric {
                        match_name: validate_regex_field(idx, "match_name", match_name)?,
                    });
                }
                MetricTransformRule::KeepMetric { match_name } => {
                    rules.push(CompiledRule::KeepMetric {
                        match_name: validate_regex_field(idx, "match_name", match_name)?,
                    });
                }
                MetricTransformRule::RenameMetric {
                    match_name,
                    replacement,
                } => {
                    rules.push(CompiledRule::RenameMetric {
                        match_name: validate_regex_field(idx, "match_name", match_name)?,
                        replacement: replacement.clone(),
                    });
                }
                MetricTransformRule::RelabelAdd {
                    match_name,
                    key,
                    value,
                } => {
                    let key_bytes = key.as_bytes().to_vec();
                    let encoded_any_val = encode_string_any_value(value.as_bytes());
                    let encoded_kv = encode_kv_with_any(&key_bytes, &encoded_any_val);
                    rules.push(CompiledRule::RelabelAdd {
                        match_name: validate_regex_field(idx, "match_name", match_name)?,
                        key: key_bytes,
                        encoded_any_val,
                        encoded_kv,
                    });
                }
                MetricTransformRule::RelabelDrop { match_name, keys } => {
                    rules.push(CompiledRule::RelabelDrop {
                        match_name: validate_regex_field(idx, "match_name", match_name)?,
                        keys: keys.iter().map(|k| k.as_bytes().to_vec()).collect(),
                    });
                }
                MetricTransformRule::RelabelReplace {
                    match_name,
                    source_key,
                    target_key,
                    pattern,
                    replacement,
                } => {
                    let effective_target = if target_key.is_empty() {
                        source_key.as_bytes().to_vec()
                    } else {
                        target_key.as_bytes().to_vec()
                    };
                    rules.push(CompiledRule::RelabelReplace {
                        match_name: validate_regex_field(idx, "match_name", match_name)?,
                        source_key: source_key.as_bytes().to_vec(),
                        target_key: effective_target,
                        pattern: validate_regex_field(idx, "pattern", pattern)?,
                        replacement: replacement.clone(),
                    });
                }
                MetricTransformRule::Downsample {
                    match_name,
                    window_ms,
                    aggregation,
                    max_series,
                } => {
                    let state_idx = downsample_states.len();
                    downsample_states.push(DownsampleRuleState::new(
                        *window_ms,
                        *aggregation,
                        *max_series,
                    ));
                    rules.push(CompiledRule::Downsample {
                        match_name: validate_regex_field(idx, "match_name", match_name)?,
                        state_idx,
                    });
                }
            }
        }

        Ok(Self {
            enabled: cfg.enabled && !rules.is_empty(),
            rules,
            downsample_states,
            metrics: Arc::new(MetricTransformMetrics::default()),
        })
    }

    /// Returns `true` when metric transforms are enabled with at least one compiled rule.
    #[inline]
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Access lock-free atomic transform metrics.
    #[inline]
    pub const fn metrics(&self) -> &Arc<MetricTransformMetrics> {
        &self.metrics
    }

    /// Process an OTLP `ExportMetricsServiceRequest` Protobuf wire payload.
    ///
    /// - Returns `Ok(Some(Cow::Borrowed(payload)))` with **zero heap allocations** when disabled,
    ///   when no rules are configured, or when no metric in the batch is modified/dropped/absorbed.
    /// - Returns `Ok(Some(Cow::Owned(rewritten)))` when one or more metrics were transformed.
    /// - Returns `Ok(None)` when every metric in the batch was dropped or absorbed by downsampling.
    ///
    /// # Errors
    /// Returns [`WireError`] on malformed Protobuf wire framing or exceeded nesting depth.
    pub fn process_otlp_metrics<'a>(
        &self,
        payload: &'a [u8],
        now_ms: u64,
    ) -> Result<Option<Cow<'a, [u8]>>, WireError> {
        if !self.enabled || self.rules.is_empty() {
            return Ok(Some(Cow::Borrowed(payload)));
        }

        // Pass 1 (zero heap allocations): validate wire framing completely and check whether any
        // rule touches any metric in the batch.
        let probe = self.probe_export_metrics_request(payload)?;
        if !probe.any_touched {
            self.metrics.batches_in.fetch_add(1, Ordering::Relaxed);
            if probe.metrics_in > 0 {
                self.metrics
                    .metrics_in
                    .fetch_add(probe.metrics_in, Ordering::Relaxed);
            }
            return Ok(Some(Cow::Borrowed(payload)));
        }

        // Pass 2: wire framing is already validated; execute rules in exact order and rewrite.
        let mut counters = BatchCounters::default();
        let outcome = self.rewrite_export_metrics_request(payload, now_ms, &mut counters)?;
        self.commit_counters(&counters);
        Ok(outcome)
    }

    /// Flush all expired tumbling downsampling windows (or all open windows when `force == true`)
    /// into valid OTLP `ExportMetricsServiceRequest` `Gauge` payloads grouped by `service.name`.
    pub fn flush_downsample(&self, now_ms: u64, force: bool) -> Vec<Bytes> {
        if !self.enabled || self.downsample_states.is_empty() {
            return Vec::new();
        }

        let mut grouped: BTreeMap<String, Vec<FlushedSeries>> = BTreeMap::new();
        for rule_state in &self.downsample_states {
            rule_state.drain_ready(now_ms, force, &mut grouped);
        }
        if grouped.is_empty() {
            return Vec::new();
        }

        let mut out = Vec::with_capacity(grouped.len());
        let mut total_emitted = 0u64;

        for (service_name, mut items) in grouped {
            items.sort_by(|a, b| {
                a.metric_name
                    .cmp(&b.metric_name)
                    .then_with(|| a.labels.cmp(&b.labels))
            });
            let mut encoder = OtlpMetricBatchEncoder::new(OTLP_SCOPE_NAME, service_name.as_bytes());
            let mut label_refs: Vec<(&[u8], &[u8])> = Vec::new();
            for item in &items {
                label_refs.clear();
                label_refs.extend(
                    item.labels
                        .iter()
                        .map(|(k, v)| (k.as_bytes(), v.as_bytes())),
                );
                encoder.push_number(
                    item.metric_name.as_bytes(),
                    item.kind,
                    [item.start_unix_nano, item.time_unix_nano],
                    item.value,
                    &label_refs,
                );
            }
            if let Some((bytes, count)) = encoder.finish() {
                total_emitted = total_emitted.saturating_add(count as u64);
                out.push(bytes);
            }
        }

        if total_emitted > 0 {
            self.metrics
                .downsampled_out
                .fetch_add(total_emitted, Ordering::Relaxed);
        }
        out
    }

    fn commit_counters(&self, c: &BatchCounters) {
        self.metrics.batches_in.fetch_add(1, Ordering::Relaxed);
        if c.metrics_in > 0 {
            self.metrics
                .metrics_in
                .fetch_add(c.metrics_in, Ordering::Relaxed);
        }
        if c.metrics_dropped > 0 {
            self.metrics
                .metrics_dropped
                .fetch_add(c.metrics_dropped, Ordering::Relaxed);
        }
        if c.metrics_renamed > 0 {
            self.metrics
                .metrics_renamed
                .fetch_add(c.metrics_renamed, Ordering::Relaxed);
        }
        if c.datapoints_relabeled > 0 {
            self.metrics
                .datapoints_relabeled
                .fetch_add(c.datapoints_relabeled, Ordering::Relaxed);
        }
        if c.downsampled_in > 0 {
            self.metrics
                .downsampled_in
                .fetch_add(c.downsampled_in, Ordering::Relaxed);
        }
        if c.downsample_overflow_dropped > 0 {
            self.metrics
                .downsample_overflow_dropped
                .fetch_add(c.downsample_overflow_dropped, Ordering::Relaxed);
        }
    }

    // ------------------------------------------------------------------------
    // Pass 1: Zero-Allocation Wire Validation & Touch Probe
    // ------------------------------------------------------------------------

    fn probe_export_metrics_request(&self, buf: &[u8]) -> Result<ProbeStats, WireError> {
        let mut stats = ProbeStats::default();
        let mut pos = 0;
        while pos < buf.len() {
            let (field_num, wire_type) = read_tag(buf, &mut pos)?;
            if field_num == 1 && wire_type == WIRE_LEN {
                let rm = read_len_delimited(buf, &mut pos)?;
                self.probe_resource_metrics(rm, 1, &mut stats)?;
            } else {
                skip_field(buf, &mut pos, wire_type)?;
            }
        }
        Ok(stats)
    }

    fn probe_resource_metrics(
        &self,
        buf: &[u8],
        depth: usize,
        stats: &mut ProbeStats,
    ) -> Result<(), WireError> {
        if depth >= MAX_WIRE_DEPTH {
            return Err(WireError::MaxDepthExceeded);
        }
        let mut pos = 0;
        while pos < buf.len() {
            let (field_num, wire_type) = read_tag(buf, &mut pos)?;
            match (field_num, wire_type) {
                (1, WIRE_LEN) => {
                    let res = read_len_delimited(buf, &mut pos)?;
                    let _ = extract_resource_service_name(res)?;
                }
                (2, WIRE_LEN) => {
                    let sm = read_len_delimited(buf, &mut pos)?;
                    self.probe_scope_metrics(sm, depth + 1, stats)?;
                }
                _ => skip_field(buf, &mut pos, wire_type)?,
            }
        }
        Ok(())
    }

    fn probe_scope_metrics(
        &self,
        buf: &[u8],
        depth: usize,
        stats: &mut ProbeStats,
    ) -> Result<(), WireError> {
        if depth >= MAX_WIRE_DEPTH {
            return Err(WireError::MaxDepthExceeded);
        }
        let mut pos = 0;
        while pos < buf.len() {
            let (field_num, wire_type) = read_tag(buf, &mut pos)?;
            if field_num == 2 && wire_type == WIRE_LEN {
                let metric = read_len_delimited(buf, &mut pos)?;
                self.probe_metric(metric, depth + 1, stats)?;
            } else {
                skip_field(buf, &mut pos, wire_type)?;
            }
        }
        Ok(())
    }

    fn probe_metric(
        &self,
        buf: &[u8],
        depth: usize,
        stats: &mut ProbeStats,
    ) -> Result<(), WireError> {
        if depth >= MAX_WIRE_DEPTH {
            return Err(WireError::MaxDepthExceeded);
        }
        stats.metrics_in += 1;

        let mut metric_name: &[u8] = &[];
        let mut data_info: Option<(u32, u32, &[u8])> = None;

        let mut pos = 0;
        while pos < buf.len() {
            let (field_num, wire_type) = read_tag(buf, &mut pos)?;
            match (field_num, wire_type) {
                (1, WIRE_LEN) => metric_name = read_len_delimited(buf, &mut pos)?,
                (5 | 7 | 11, WIRE_LEN) => {
                    let c = read_len_delimited(buf, &mut pos)?;
                    validate_datapoint_container(c, 7, depth + 1)?;
                    data_info = Some((field_num, 7, c));
                }
                (9, WIRE_LEN) => {
                    let c = read_len_delimited(buf, &mut pos)?;
                    validate_datapoint_container(c, 9, depth + 1)?;
                    data_info = Some((field_num, 9, c));
                }
                (10, WIRE_LEN) => {
                    let c = read_len_delimited(buf, &mut pos)?;
                    validate_datapoint_container(c, 1, depth + 1)?;
                    data_info = Some((field_num, 1, c));
                }
                _ => skip_field(buf, &mut pos, wire_type)?,
            }
        }

        if stats.any_touched {
            return Ok(());
        }

        for rule in &self.rules {
            if rule_touches_metric(rule, metric_name, data_info, depth + 1)? {
                stats.any_touched = true;
                break;
            }
        }
        Ok(())
    }

    // ------------------------------------------------------------------------
    // Pass 2: Rule-Ordered Wire Rewriter & Downsampler
    // ------------------------------------------------------------------------

    fn rewrite_export_metrics_request<'a>(
        &self,
        buf: &'a [u8],
        now_ms: u64,
        counters: &mut BatchCounters,
    ) -> Result<Option<Cow<'a, [u8]>>, WireError> {
        let mut out = Vec::with_capacity(buf.len());
        let mut any_changed = false;
        let mut kept_rms = 0usize;

        let mut pos = 0;
        while pos < buf.len() {
            let field_start = pos;
            let (field_num, wire_type) = read_tag(buf, &mut pos)?;
            if field_num == 1 && wire_type == WIRE_LEN {
                let rm = read_len_delimited(buf, &mut pos)?;
                match self.rewrite_resource_metrics(rm, 1, now_ms, counters)? {
                    RewriteResult::Dropped => {
                        any_changed = true;
                    }
                    RewriteResult::Unchanged => {
                        out.extend_from_slice(&buf[field_start..pos]);
                        kept_rms += 1;
                    }
                    RewriteResult::Modified(rewritten_rm) => {
                        append_len_field(1, &rewritten_rm, &mut out);
                        any_changed = true;
                        kept_rms += 1;
                    }
                }
            } else {
                skip_field(buf, &mut pos, wire_type)?;
                out.extend_from_slice(&buf[field_start..pos]);
            }
        }

        if kept_rms == 0 && any_changed {
            return Ok(None);
        }
        if !any_changed {
            return Ok(Some(Cow::Borrowed(buf)));
        }
        Ok(Some(Cow::Owned(out)))
    }

    fn rewrite_resource_metrics(
        &self,
        buf: &[u8],
        depth: usize,
        now_ms: u64,
        counters: &mut BatchCounters,
    ) -> Result<RewriteResult, WireError> {
        if depth >= MAX_WIRE_DEPTH {
            return Err(WireError::MaxDepthExceeded);
        }

        // First scan finds Resource (field 1), which may legally appear after ScopeMetrics.
        let mut service_name: &[u8] = &[];
        let mut pos = 0;
        while pos < buf.len() {
            let (field_num, wire_type) = read_tag(buf, &mut pos)?;
            if field_num == 1 && wire_type == WIRE_LEN {
                let res = read_len_delimited(buf, &mut pos)?;
                let svc = extract_resource_service_name(res)?;
                if !svc.is_empty() {
                    service_name = svc;
                }
            } else {
                skip_field(buf, &mut pos, wire_type)?;
            }
        }

        let mut out = Vec::with_capacity(buf.len());
        let mut any_changed = false;
        let mut kept_sms = 0usize;

        pos = 0;
        while pos < buf.len() {
            let field_start = pos;
            let (field_num, wire_type) = read_tag(buf, &mut pos)?;
            if field_num == 2 && wire_type == WIRE_LEN {
                let sm = read_len_delimited(buf, &mut pos)?;
                match self.rewrite_scope_metrics(sm, depth + 1, service_name, now_ms, counters)? {
                    RewriteResult::Dropped => {
                        any_changed = true;
                    }
                    RewriteResult::Unchanged => {
                        out.extend_from_slice(&buf[field_start..pos]);
                        kept_sms += 1;
                    }
                    RewriteResult::Modified(rewritten_sm) => {
                        append_len_field(2, &rewritten_sm, &mut out);
                        any_changed = true;
                        kept_sms += 1;
                    }
                }
            } else {
                skip_field(buf, &mut pos, wire_type)?;
                out.extend_from_slice(&buf[field_start..pos]);
            }
        }

        if kept_sms == 0 && any_changed {
            return Ok(RewriteResult::Dropped);
        }
        if !any_changed {
            return Ok(RewriteResult::Unchanged);
        }
        Ok(RewriteResult::Modified(out))
    }

    fn rewrite_scope_metrics(
        &self,
        buf: &[u8],
        depth: usize,
        service_name: &[u8],
        now_ms: u64,
        counters: &mut BatchCounters,
    ) -> Result<RewriteResult, WireError> {
        if depth >= MAX_WIRE_DEPTH {
            return Err(WireError::MaxDepthExceeded);
        }

        let mut out = Vec::with_capacity(buf.len());
        let mut any_changed = false;
        let mut kept_metrics = 0usize;

        let mut pos = 0;
        while pos < buf.len() {
            let field_start = pos;
            let (field_num, wire_type) = read_tag(buf, &mut pos)?;
            if field_num == 2 && wire_type == WIRE_LEN {
                let metric = read_len_delimited(buf, &mut pos)?;
                match self.rewrite_metric(metric, depth + 1, service_name, now_ms, counters)? {
                    RewriteResult::Dropped => {
                        any_changed = true;
                    }
                    RewriteResult::Unchanged => {
                        out.extend_from_slice(&buf[field_start..pos]);
                        kept_metrics += 1;
                    }
                    RewriteResult::Modified(rewritten_m) => {
                        append_len_field(2, &rewritten_m, &mut out);
                        any_changed = true;
                        kept_metrics += 1;
                    }
                }
            } else {
                skip_field(buf, &mut pos, wire_type)?;
                out.extend_from_slice(&buf[field_start..pos]);
            }
        }

        if kept_metrics == 0 && any_changed {
            return Ok(RewriteResult::Dropped);
        }
        if !any_changed {
            return Ok(RewriteResult::Unchanged);
        }
        Ok(RewriteResult::Modified(out))
    }

    #[allow(clippy::too_many_lines)]
    fn rewrite_metric(
        &self,
        buf: &[u8],
        depth: usize,
        service_name: &[u8],
        now_ms: u64,
        counters: &mut BatchCounters,
    ) -> Result<RewriteResult, WireError> {
        if depth >= MAX_WIRE_DEPTH {
            return Err(WireError::MaxDepthExceeded);
        }
        counters.metrics_in += 1;

        let mut orig_name: &[u8] = &[];
        let mut data_field: Option<u32> = None;
        let mut pos = 0;
        while pos < buf.len() {
            let (field_num, wire_type) = read_tag(buf, &mut pos)?;
            match (field_num, wire_type) {
                (1, WIRE_LEN) => orig_name = read_len_delimited(buf, &mut pos)?,
                (5 | 7 | 9 | 10 | 11, WIRE_LEN) => {
                    let _ = read_len_delimited(buf, &mut pos)?;
                    data_field = Some(field_num);
                }
                _ => skip_field(buf, &mut pos, wire_type)?,
            }
        }

        let is_numeric = matches!(data_field, Some(5 | 7));
        let mut cur_name: Cow<'_, [u8]> = Cow::Borrowed(orig_name);
        let mut name_changed = false;
        let mut dp_relabel_rules: Vec<usize> = Vec::new();
        let mut downsample_state_idx: Option<usize> = None;

        for (rule_idx, rule) in self.rules.iter().enumerate() {
            match rule {
                CompiledRule::DropMetric { match_name } => {
                    if match_name.is_match(cur_name.as_ref()) {
                        counters.metrics_dropped += 1;
                        return Ok(RewriteResult::Dropped);
                    }
                }
                CompiledRule::KeepMetric { match_name } => {
                    if !match_name.is_match(cur_name.as_ref()) {
                        counters.metrics_dropped += 1;
                        return Ok(RewriteResult::Dropped);
                    }
                }
                CompiledRule::RenameMetric {
                    match_name,
                    replacement,
                } => {
                    if match_name.is_match(cur_name.as_ref()) {
                        let replaced =
                            regex_replace_all(match_name, cur_name.as_ref(), replacement);
                        if replaced.as_slice() != cur_name.as_ref() {
                            cur_name = Cow::Owned(replaced);
                            name_changed = true;
                            counters.metrics_renamed += 1;
                        }
                    }
                }
                CompiledRule::RelabelAdd { match_name, .. }
                | CompiledRule::RelabelDrop { match_name, .. }
                | CompiledRule::RelabelReplace { match_name, .. } => {
                    if match_name.is_match(cur_name.as_ref()) {
                        dp_relabel_rules.push(rule_idx);
                    }
                }
                CompiledRule::Downsample {
                    match_name,
                    state_idx,
                } => {
                    if is_numeric && match_name.is_match(cur_name.as_ref()) {
                        downsample_state_idx = Some(*state_idx);
                        break;
                    }
                }
            }
        }

        if let Some(state_idx) = downsample_state_idx {
            let outcome = self.absorb_numeric_metric(
                buf,
                depth,
                service_name,
                cur_name.as_ref(),
                name_changed,
                &dp_relabel_rules,
                state_idx,
                now_ms,
                counters,
            )?;
            return Ok(outcome);
        }

        if !name_changed && dp_relabel_rules.is_empty() {
            return Ok(RewriteResult::Unchanged);
        }

        let mut out = Vec::with_capacity(buf.len() + 32);
        let mut container_changed = false;
        let mut emitted_name = false;

        pos = 0;
        while pos < buf.len() {
            let field_start = pos;
            let (field_num, wire_type) = read_tag(buf, &mut pos)?;
            match (field_num, wire_type) {
                (1, WIRE_LEN) => {
                    let _ = read_len_delimited(buf, &mut pos)?;
                    if name_changed {
                        if !emitted_name {
                            append_len_field(1, cur_name.as_ref(), &mut out);
                            emitted_name = true;
                        }
                    } else {
                        out.extend_from_slice(&buf[field_start..pos]);
                    }
                }
                (5 | 7 | 11, WIRE_LEN) if !dp_relabel_rules.is_empty() => {
                    let c = read_len_delimited(buf, &mut pos)?;
                    match self.rewrite_datapoint_container(
                        c,
                        7,
                        &dp_relabel_rules,
                        depth + 1,
                        counters,
                    )? {
                        RewriteResult::Modified(rw) => {
                            append_len_field(field_num, &rw, &mut out);
                            container_changed = true;
                        }
                        RewriteResult::Unchanged | RewriteResult::Dropped => {
                            out.extend_from_slice(&buf[field_start..pos]);
                        }
                    }
                }
                (9, WIRE_LEN) if !dp_relabel_rules.is_empty() => {
                    let c = read_len_delimited(buf, &mut pos)?;
                    match self.rewrite_datapoint_container(
                        c,
                        9,
                        &dp_relabel_rules,
                        depth + 1,
                        counters,
                    )? {
                        RewriteResult::Modified(rw) => {
                            append_len_field(9, &rw, &mut out);
                            container_changed = true;
                        }
                        RewriteResult::Unchanged | RewriteResult::Dropped => {
                            out.extend_from_slice(&buf[field_start..pos]);
                        }
                    }
                }
                (10, WIRE_LEN) if !dp_relabel_rules.is_empty() => {
                    let c = read_len_delimited(buf, &mut pos)?;
                    match self.rewrite_datapoint_container(
                        c,
                        1,
                        &dp_relabel_rules,
                        depth + 1,
                        counters,
                    )? {
                        RewriteResult::Modified(rw) => {
                            append_len_field(10, &rw, &mut out);
                            container_changed = true;
                        }
                        RewriteResult::Unchanged | RewriteResult::Dropped => {
                            out.extend_from_slice(&buf[field_start..pos]);
                        }
                    }
                }
                _ => {
                    skip_field(buf, &mut pos, wire_type)?;
                    out.extend_from_slice(&buf[field_start..pos]);
                }
            }
        }

        if name_changed && !emitted_name {
            append_len_field(1, cur_name.as_ref(), &mut out);
        }

        if !name_changed && !container_changed {
            return Ok(RewriteResult::Unchanged);
        }
        Ok(RewriteResult::Modified(out))
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn absorb_numeric_metric(
        &self,
        buf: &[u8],
        depth: usize,
        service_name: &[u8],
        metric_name: &[u8],
        name_changed: bool,
        dp_relabel_rules: &[usize],
        state_idx: usize,
        now_ms: u64,
        counters: &mut BatchCounters,
    ) -> Result<RewriteResult, WireError> {
        let rule_state = &self.downsample_states[state_idx];
        let svc_str = String::from_utf8_lossy(service_name).into_owned();
        let met_str = String::from_utf8_lossy(metric_name).into_owned();

        let mut absorbed_any = false;
        let mut kept_any = false;
        let mut out = Vec::with_capacity(buf.len());
        let mut emitted_name = false;

        let mut pos = 0;
        while pos < buf.len() {
            let field_start = pos;
            let (field_num, wire_type) = read_tag(buf, &mut pos)?;
            match (field_num, wire_type) {
                (1, WIRE_LEN) => {
                    let _ = read_len_delimited(buf, &mut pos)?;
                    if name_changed {
                        if !emitted_name {
                            append_len_field(1, metric_name, &mut out);
                            emitted_name = true;
                        }
                    } else {
                        out.extend_from_slice(&buf[field_start..pos]);
                    }
                }
                (5 | 7, WIRE_LEN) => {
                    let container = read_len_delimited(buf, &mut pos)?;
                    let kind = number_kind(field_num, container)?;
                    let mut container_out = Vec::with_capacity(container.len());
                    let mut cpos = 0;
                    while cpos < container.len() {
                        let dp_start = cpos;
                        let (cf, cwt) = read_tag(container, &mut cpos)?;
                        if cf == 1 && cwt == WIRE_LEN {
                            let dp = read_len_delimited(container, &mut cpos)?;
                            let parsed = parse_number_datapoint(dp, depth + 2)?;
                            if let Some(val) = parsed.value {
                                let (attrs, relabeled) =
                                    self.apply_relabel_rules(dp, 7, dp_relabel_rules, depth + 2)?;
                                if relabeled {
                                    counters.datapoints_relabeled += 1;
                                }
                                let mut labels = extract_sorted_labels(&attrs, depth + 3)?;
                                labels.sort();
                                let key = SeriesKey {
                                    service_name: svc_str.clone(),
                                    metric_name: met_str.clone(),
                                    labels,
                                    kind,
                                };
                                if rule_state.absorb(key, val, &parsed, now_ms) {
                                    counters.downsampled_in += 1;
                                } else {
                                    counters.downsample_overflow_dropped += 1;
                                }
                                absorbed_any = true;
                            } else {
                                container_out.extend_from_slice(&container[dp_start..cpos]);
                                kept_any = true;
                            }
                        } else {
                            skip_field(container, &mut cpos, cwt)?;
                            container_out.extend_from_slice(&container[dp_start..cpos]);
                        }
                    }
                    if kept_any {
                        append_len_field(field_num, &container_out, &mut out);
                    }
                }
                _ => {
                    skip_field(buf, &mut pos, wire_type)?;
                    out.extend_from_slice(&buf[field_start..pos]);
                }
            }
        }

        if absorbed_any && !kept_any {
            return Ok(RewriteResult::Dropped);
        }
        if !absorbed_any && !name_changed {
            return Ok(RewriteResult::Unchanged);
        }
        if name_changed && !emitted_name {
            append_len_field(1, metric_name, &mut out);
        }
        Ok(RewriteResult::Modified(out))
    }

    fn rewrite_datapoint_container(
        &self,
        buf: &[u8],
        attr_field_num: u32,
        dp_relabel_rules: &[usize],
        depth: usize,
        counters: &mut BatchCounters,
    ) -> Result<RewriteResult, WireError> {
        if depth >= MAX_WIRE_DEPTH {
            return Err(WireError::MaxDepthExceeded);
        }

        let mut out = Vec::with_capacity(buf.len() + 32);
        let mut any_changed = false;
        let mut pos = 0;

        while pos < buf.len() {
            let field_start = pos;
            let (field_num, wire_type) = read_tag(buf, &mut pos)?;
            if field_num == 1 && wire_type == WIRE_LEN {
                let dp = read_len_delimited(buf, &mut pos)?;
                match self.rewrite_datapoint(
                    dp,
                    attr_field_num,
                    dp_relabel_rules,
                    depth + 1,
                    counters,
                )? {
                    RewriteResult::Modified(rw) => {
                        append_len_field(1, &rw, &mut out);
                        any_changed = true;
                    }
                    RewriteResult::Unchanged | RewriteResult::Dropped => {
                        out.extend_from_slice(&buf[field_start..pos]);
                    }
                }
            } else {
                skip_field(buf, &mut pos, wire_type)?;
                out.extend_from_slice(&buf[field_start..pos]);
            }
        }

        if !any_changed {
            return Ok(RewriteResult::Unchanged);
        }
        Ok(RewriteResult::Modified(out))
    }

    fn rewrite_datapoint(
        &self,
        buf: &[u8],
        attr_field_num: u32,
        dp_relabel_rules: &[usize],
        depth: usize,
        counters: &mut BatchCounters,
    ) -> Result<RewriteResult, WireError> {
        let (attrs, modified) =
            self.apply_relabel_rules(buf, attr_field_num, dp_relabel_rules, depth)?;
        if !modified {
            return Ok(RewriteResult::Unchanged);
        }
        counters.datapoints_relabeled += 1;

        let mut out = Vec::with_capacity(buf.len() + 64);
        let mut pos = 0;
        while pos < buf.len() {
            let field_start = pos;
            let (field_num, wire_type) = read_tag(buf, &mut pos)?;
            if field_num == attr_field_num && wire_type == WIRE_LEN {
                let _ = read_len_delimited(buf, &mut pos)?;
            } else {
                skip_field(buf, &mut pos, wire_type)?;
                out.extend_from_slice(&buf[field_start..pos]);
            }
        }

        for entry in &attrs {
            match entry {
                AttrEntry::Original { raw_kv, .. } | AttrEntry::StaticAdd { raw_kv, .. } => {
                    append_len_field(attr_field_num, raw_kv, &mut out);
                }
                AttrEntry::DynamicString { key, string_value } => {
                    let any_val = encode_string_any_value(string_value);
                    let kv = encode_kv_with_any(key, &any_val);
                    append_len_field(attr_field_num, &kv, &mut out);
                }
            }
        }
        Ok(RewriteResult::Modified(out))
    }

    fn apply_relabel_rules<'a>(
        &'a self,
        dp_buf: &'a [u8],
        attr_field_num: u32,
        dp_relabel_rules: &[usize],
        depth: usize,
    ) -> Result<(Vec<AttrEntry<'a>>, bool), WireError> {
        if depth >= MAX_WIRE_DEPTH {
            return Err(WireError::MaxDepthExceeded);
        }

        let mut attrs: Vec<AttrEntry<'a>> = Vec::new();
        let mut pos = 0;
        while pos < dp_buf.len() {
            let (field_num, wire_type) = read_tag(dp_buf, &mut pos)?;
            if field_num == attr_field_num && wire_type == WIRE_LEN {
                let raw_kv = read_len_delimited(dp_buf, &mut pos)?;
                let (key, any_val_raw) = scan_kv_raw(raw_kv, depth + 1)?;
                attrs.push(AttrEntry::Original {
                    key,
                    any_val_raw,
                    raw_kv,
                });
            } else {
                skip_field(dp_buf, &mut pos, wire_type)?;
            }
        }

        let mut modified = false;
        for &rule_idx in dp_relabel_rules {
            match &self.rules[rule_idx] {
                CompiledRule::RelabelAdd {
                    key,
                    encoded_any_val,
                    encoded_kv,
                    ..
                } => {
                    if upsert_static_attr(&mut attrs, key, encoded_any_val, encoded_kv) {
                        modified = true;
                    }
                }
                CompiledRule::RelabelDrop { keys, .. } => {
                    let before = attrs.len();
                    attrs.retain(|entry| !keys.contains(entry.key()));
                    if attrs.len() != before {
                        modified = true;
                    }
                }
                CompiledRule::RelabelReplace {
                    source_key,
                    target_key,
                    pattern,
                    replacement,
                    ..
                } => {
                    let src_val = find_attr_decoded_bytes(&attrs, source_key, depth + 1)?;
                    if let Some(src_bytes) = src_val
                        && pattern.is_match(&src_bytes)
                    {
                        let new_val = regex_replace_all(pattern, &src_bytes, replacement);
                        if upsert_dynamic_attr(&mut attrs, target_key, new_val) {
                            modified = true;
                        }
                    }
                }
                _ => {}
            }
        }

        Ok((attrs, modified))
    }
}

// ============================================================================
// 5. Wire Helpers, Zero-Alloc Probe Utilities & Regex Substitution
// ============================================================================

#[derive(Default)]
struct ProbeStats {
    metrics_in: u64,
    any_touched: bool,
}

#[derive(Default)]
struct BatchCounters {
    metrics_in: u64,
    metrics_dropped: u64,
    metrics_renamed: u64,
    datapoints_relabeled: u64,
    downsampled_in: u64,
    downsample_overflow_dropped: u64,
}

enum RewriteResult {
    Dropped,
    Unchanged,
    Modified(Vec<u8>),
}

enum AttrEntry<'a> {
    Original {
        key: &'a [u8],
        any_val_raw: &'a [u8],
        raw_kv: &'a [u8],
    },
    StaticAdd {
        key: &'a [u8],
        any_val_raw: &'a [u8],
        raw_kv: &'a [u8],
    },
    DynamicString {
        key: Vec<u8>,
        string_value: Vec<u8>,
    },
}

impl AttrEntry<'_> {
    fn key(&self) -> &[u8] {
        match self {
            Self::Original { key, .. } | Self::StaticAdd { key, .. } => key,
            Self::DynamicString { key, .. } => key,
        }
    }

    fn matches_encoded_string_any(&self, expected_any_val: &[u8]) -> bool {
        match self {
            Self::Original { any_val_raw, .. } | Self::StaticAdd { any_val_raw, .. } => {
                *any_val_raw == expected_any_val
            }
            Self::DynamicString { string_value, .. } => {
                encode_string_any_value(string_value).as_slice() == expected_any_val
            }
        }
    }
}

fn upsert_static_attr<'a>(
    attrs: &mut Vec<AttrEntry<'a>>,
    key: &'a [u8],
    encoded_any_val: &'a [u8],
    encoded_kv: &'a [u8],
) -> bool {
    let mut first_idx = None;
    let mut match_count = 0usize;
    for (idx, entry) in attrs.iter().enumerate() {
        if entry.key() == key {
            if first_idx.is_none() {
                first_idx = Some(idx);
            }
            match_count += 1;
        }
    }

    let Some(first) = first_idx else {
        attrs.push(AttrEntry::StaticAdd {
            key,
            any_val_raw: encoded_any_val,
            raw_kv: encoded_kv,
        });
        return true;
    };

    if match_count == 1 && attrs[first].matches_encoded_string_any(encoded_any_val) {
        return false;
    }

    attrs[first] = AttrEntry::StaticAdd {
        key,
        any_val_raw: encoded_any_val,
        raw_kv: encoded_kv,
    };
    if match_count > 1 {
        let mut idx = 0usize;
        attrs.retain(|entry| {
            let keep = idx == first || entry.key() != key;
            idx += 1;
            keep
        });
    }
    true
}

fn upsert_dynamic_attr(attrs: &mut Vec<AttrEntry<'_>>, key: &[u8], string_value: Vec<u8>) -> bool {
    let expected_any = encode_string_any_value(&string_value);
    let mut first_idx = None;
    let mut match_count = 0usize;
    for (idx, entry) in attrs.iter().enumerate() {
        if entry.key() == key {
            if first_idx.is_none() {
                first_idx = Some(idx);
            }
            match_count += 1;
        }
    }

    let Some(first) = first_idx else {
        attrs.push(AttrEntry::DynamicString {
            key: key.to_vec(),
            string_value,
        });
        return true;
    };

    if match_count == 1 && attrs[first].matches_encoded_string_any(&expected_any) {
        return false;
    }

    attrs[first] = AttrEntry::DynamicString {
        key: key.to_vec(),
        string_value,
    };
    if match_count > 1 {
        let mut idx = 0usize;
        attrs.retain(|entry| {
            let keep = idx == first || entry.key() != key;
            idx += 1;
            keep
        });
    }
    true
}

fn find_attr_decoded_bytes(
    attrs: &[AttrEntry<'_>],
    source_key: &[u8],
    depth: usize,
) -> Result<Option<Vec<u8>>, WireError> {
    for entry in attrs.iter().rev() {
        if entry.key() != source_key {
            continue;
        }
        return match entry {
            AttrEntry::Original { any_val_raw, .. } | AttrEntry::StaticAdd { any_val_raw, .. } => {
                let decoded = decode_any_value(any_val_raw, depth)?;
                Ok(decoded.as_bytes().map(<[u8]>::to_vec))
            }
            AttrEntry::DynamicString { string_value, .. } => Ok(Some(string_value.clone())),
        };
    }
    Ok(None)
}

fn extract_sorted_labels(
    attrs: &[AttrEntry<'_>],
    depth: usize,
) -> Result<Vec<(String, String)>, WireError> {
    let mut labels = Vec::with_capacity(attrs.len());
    for entry in attrs {
        let key_str = String::from_utf8_lossy(entry.key()).into_owned();
        let val_str = match entry {
            AttrEntry::Original { any_val_raw, .. } | AttrEntry::StaticAdd { any_val_raw, .. } => {
                let decoded = decode_any_value(any_val_raw, depth)?;
                decoded
                    .as_bytes()
                    .map(|b| String::from_utf8_lossy(b).into_owned())
                    .unwrap_or_default()
            }
            AttrEntry::DynamicString { string_value, .. } => {
                String::from_utf8_lossy(string_value).into_owned()
            }
        };
        labels.push((key_str, val_str));
    }
    Ok(labels)
}

struct ParsedNumberDataPoint {
    start_unix_nano: u64,
    time_unix_nano: u64,
    value: Option<f64>,
}

/// What the numbers in a `Gauge` (5) or `Sum` (7) are.
fn number_kind(field_num: u32, container: &[u8]) -> Result<NumberKind, WireError> {
    let (mut temporality, mut only_rises) = (0, false);
    let mut pos = 0;
    while pos < container.len() {
        let (field, wire_type) = read_tag(container, &mut pos)?;
        match (field, wire_type) {
            (2, WIRE_VARINT) => temporality = read_varint(container, &mut pos)?,
            (3, WIRE_VARINT) => only_rises = read_varint(container, &mut pos)? != 0,
            _ => skip_field(container, &mut pos, wire_type)?,
        }
    }
    Ok(match (field_num, temporality) {
        (7, 1) => NumberKind::Change { only_rises },
        (7, _) => NumberKind::Total { only_rises },
        _ => NumberKind::Gauge,
    })
}

fn parse_number_datapoint(buf: &[u8], depth: usize) -> Result<ParsedNumberDataPoint, WireError> {
    if depth >= MAX_WIRE_DEPTH {
        return Err(WireError::MaxDepthExceeded);
    }
    let (mut start_unix_nano, mut time_unix_nano) = (0u64, 0u64);
    let mut value: Option<f64> = None;
    let mut pos = 0;

    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        match (field_num, wire_type) {
            (2, WIRE_I64) => start_unix_nano = read_fixed64(buf, &mut pos)?,
            (3, WIRE_I64) => time_unix_nano = read_fixed64(buf, &mut pos)?,
            (4, WIRE_I64) => {
                let bits = read_fixed64(buf, &mut pos)?;
                value = Some(f64::from_bits(bits));
            }
            (6, WIRE_I64) => {
                let bits = read_fixed64(buf, &mut pos)?;
                #[allow(clippy::cast_precision_loss)]
                let v = i64::from_le_bytes(bits.to_le_bytes()) as f64;
                value = Some(v);
            }
            _ => skip_field(buf, &mut pos, wire_type)?,
        }
    }

    Ok(ParsedNumberDataPoint {
        start_unix_nano,
        time_unix_nano,
        value,
    })
}

fn rule_touches_metric(
    rule: &CompiledRule,
    metric_name: &[u8],
    data_info: Option<(u32, u32, &[u8])>,
    depth: usize,
) -> Result<bool, WireError> {
    match rule {
        CompiledRule::DropMetric { match_name } | CompiledRule::RenameMetric { match_name, .. } => {
            Ok(match_name.is_match(metric_name))
        }
        CompiledRule::KeepMetric { match_name } => Ok(!match_name.is_match(metric_name)),
        CompiledRule::RelabelAdd {
            match_name,
            key,
            encoded_any_val,
            ..
        } => {
            let Some((_, attr_field, container)) = data_info else {
                return Ok(false);
            };
            if !match_name.is_match(metric_name) {
                return Ok(false);
            }
            container_would_change_relabel_add(container, attr_field, key, encoded_any_val, depth)
        }
        CompiledRule::RelabelDrop { match_name, keys } => {
            let Some((_, attr_field, container)) = data_info else {
                return Ok(false);
            };
            if !match_name.is_match(metric_name) {
                return Ok(false);
            }
            container_has_any_attr_key(container, attr_field, keys, depth)
        }
        CompiledRule::RelabelReplace {
            match_name,
            source_key,
            pattern,
            ..
        } => {
            let Some((_, attr_field, container)) = data_info else {
                return Ok(false);
            };
            if !match_name.is_match(metric_name) {
                return Ok(false);
            }
            container_matches_relabel_replace(container, attr_field, source_key, pattern, depth)
        }
        CompiledRule::Downsample { match_name, .. } => {
            let Some((5 | 7, _, container)) = data_info else {
                return Ok(false);
            };
            if !match_name.is_match(metric_name) {
                return Ok(false);
            }
            container_has_numeric_dp(container, depth)
        }
    }
}

fn validate_datapoint_container(
    buf: &[u8],
    attr_field_num: u32,
    depth: usize,
) -> Result<(), WireError> {
    if depth >= MAX_WIRE_DEPTH {
        return Err(WireError::MaxDepthExceeded);
    }
    let mut pos = 0;
    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        if field_num == 1 && wire_type == WIRE_LEN {
            let dp = read_len_delimited(buf, &mut pos)?;
            validate_datapoint(dp, attr_field_num, depth + 1)?;
        } else {
            skip_field(buf, &mut pos, wire_type)?;
        }
    }
    Ok(())
}

fn validate_datapoint(buf: &[u8], attr_field_num: u32, depth: usize) -> Result<(), WireError> {
    if depth >= MAX_WIRE_DEPTH {
        return Err(WireError::MaxDepthExceeded);
    }
    let mut pos = 0;
    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        if field_num == attr_field_num && wire_type == WIRE_LEN {
            let kv = read_len_delimited(buf, &mut pos)?;
            let (_, any_raw) = scan_kv_raw(kv, depth + 1)?;
            let _ = decode_any_value(any_raw, depth + 2)?;
        } else {
            skip_field(buf, &mut pos, wire_type)?;
        }
    }
    Ok(())
}

fn container_would_change_relabel_add(
    buf: &[u8],
    attr_field_num: u32,
    target_key: &[u8],
    expected_any_val: &[u8],
    depth: usize,
) -> Result<bool, WireError> {
    let mut pos = 0;
    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        if field_num == 1 && wire_type == WIRE_LEN {
            let dp = read_len_delimited(buf, &mut pos)?;
            let mut key_count = 0usize;
            let mut exact_match = false;
            let mut dpos = 0;
            while dpos < dp.len() {
                let (df, dwt) = read_tag(dp, &mut dpos)?;
                if df == attr_field_num && dwt == WIRE_LEN {
                    let kv = read_len_delimited(dp, &mut dpos)?;
                    let (k, any_raw) = scan_kv_raw(kv, depth + 2)?;
                    if k == target_key {
                        key_count += 1;
                        exact_match = any_raw == expected_any_val;
                    }
                } else {
                    skip_field(dp, &mut dpos, dwt)?;
                }
            }
            if key_count != 1 || !exact_match {
                return Ok(true);
            }
        } else {
            skip_field(buf, &mut pos, wire_type)?;
        }
    }
    Ok(false)
}

fn container_has_any_attr_key(
    buf: &[u8],
    attr_field_num: u32,
    keys: &HashSet<Vec<u8>>,
    depth: usize,
) -> Result<bool, WireError> {
    let mut pos = 0;
    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        if field_num == 1 && wire_type == WIRE_LEN {
            let dp = read_len_delimited(buf, &mut pos)?;
            let mut dpos = 0;
            while dpos < dp.len() {
                let (df, dwt) = read_tag(dp, &mut dpos)?;
                if df == attr_field_num && dwt == WIRE_LEN {
                    let kv = read_len_delimited(dp, &mut dpos)?;
                    let (k, _) = scan_kv_raw(kv, depth + 2)?;
                    if keys.contains(k) {
                        return Ok(true);
                    }
                } else {
                    skip_field(dp, &mut dpos, dwt)?;
                }
            }
        } else {
            skip_field(buf, &mut pos, wire_type)?;
        }
    }
    Ok(false)
}

fn container_matches_relabel_replace(
    buf: &[u8],
    attr_field_num: u32,
    source_key: &[u8],
    pattern: &MetaRegex,
    depth: usize,
) -> Result<bool, WireError> {
    let mut pos = 0;
    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        if field_num == 1 && wire_type == WIRE_LEN {
            let dp = read_len_delimited(buf, &mut pos)?;
            let mut last_val: Option<&[u8]> = None;
            let mut dpos = 0;
            while dpos < dp.len() {
                let (df, dwt) = read_tag(dp, &mut dpos)?;
                if df == attr_field_num && dwt == WIRE_LEN {
                    let kv = read_len_delimited(dp, &mut dpos)?;
                    let (k, any_raw) = scan_kv_raw(kv, depth + 2)?;
                    if k == source_key {
                        last_val = Some(any_raw);
                    }
                } else {
                    skip_field(dp, &mut dpos, dwt)?;
                }
            }
            if let Some(any_raw) = last_val {
                let decoded = decode_any_value(any_raw, depth + 3)?;
                if let Some(bytes) = decoded.as_bytes()
                    && pattern.is_match(bytes)
                {
                    return Ok(true);
                }
            }
        } else {
            skip_field(buf, &mut pos, wire_type)?;
        }
    }
    Ok(false)
}

fn container_has_numeric_dp(buf: &[u8], depth: usize) -> Result<bool, WireError> {
    let mut pos = 0;
    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        if field_num == 1 && wire_type == WIRE_LEN {
            let dp = read_len_delimited(buf, &mut pos)?;
            if parse_number_datapoint(dp, depth + 1)?.value.is_some() {
                return Ok(true);
            }
        } else {
            skip_field(buf, &mut pos, wire_type)?;
        }
    }
    Ok(false)
}

struct StackBuf {
    buf: [u8; 64],
    len: usize,
}

impl StackBuf {
    const fn new() -> Self {
        Self {
            buf: [0u8; 64],
            len: 0,
        }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl fmt::Write for StackBuf {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let bytes = s.as_bytes();
        let avail = self.buf.len().saturating_sub(self.len);
        let n = bytes.len().min(avail);
        self.buf[self.len..self.len + n].copy_from_slice(&bytes[..n]);
        self.len += n;
        Ok(())
    }
}

enum DecodedAnyValue<'a> {
    Bytes(&'a [u8]),
    Stack(StackBuf),
    None,
}

impl DecodedAnyValue<'_> {
    fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(b) => Some(b),
            Self::Stack(s) => Some(s.as_bytes()),
            Self::None => None,
        }
    }
}

fn decode_any_value(buf: &[u8], depth: usize) -> Result<DecodedAnyValue<'_>, WireError> {
    if depth >= MAX_WIRE_DEPTH {
        return Err(WireError::MaxDepthExceeded);
    }
    let mut out = DecodedAnyValue::None;
    let mut pos = 0;
    while pos < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut pos)?;
        match (field_num, wire_type) {
            (1, WIRE_LEN) => {
                out = DecodedAnyValue::Bytes(read_len_delimited(buf, &mut pos)?);
            }
            (2, WIRE_VARINT) => {
                let v = read_varint(buf, &mut pos)? != 0;
                out = DecodedAnyValue::Bytes(if v { b"true" } else { b"false" });
            }
            (3, WIRE_VARINT) => {
                #[allow(clippy::cast_possible_wrap)]
                let v = read_varint(buf, &mut pos)? as i64;
                let mut sb = StackBuf::new();
                let _ = write!(sb, "{v}");
                out = DecodedAnyValue::Stack(sb);
            }
            (4, WIRE_I64) => {
                let bits = read_fixed64(buf, &mut pos)?;
                let mut sb = StackBuf::new();
                let _ = write!(sb, "{}", f64::from_bits(bits));
                out = DecodedAnyValue::Stack(sb);
            }
            _ => skip_field(buf, &mut pos, wire_type)?,
        }
    }
    Ok(out)
}

fn encode_string_any_value(val: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(val.len() + 8);
    append_len_field(1, val, &mut out);
    out
}

fn encode_kv_with_any(key: &[u8], any_val: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(key.len() + any_val.len() + 10);
    append_len_field(1, key, &mut out);
    append_len_field(2, any_val, &mut out);
    out
}

fn regex_replace_all(re: &MetaRegex, hay: &[u8], repl: &str) -> Vec<u8> {
    let mut caps = re.create_captures();
    let mut out = Vec::with_capacity(hay.len().saturating_add(repl.len()));
    let mut cursor = 0usize;
    let mut last_copied = 0usize;
    let mut prev_nonempty_end: Option<usize> = None;

    while cursor <= hay.len() {
        let inp = Input::new(hay).span(cursor..hay.len());
        re.captures(inp, &mut caps);
        if !caps.is_match() {
            break;
        }
        let Some(full) = caps.get_group(0) else {
            break;
        };
        if full.start == full.end && prev_nonempty_end == Some(full.start) {
            if full.end >= hay.len() {
                break;
            }
            cursor = full.end.saturating_add(utf8_char_len_at(hay, full.end));
            continue;
        }
        out.extend_from_slice(&hay[last_copied..full.start]);
        expand_replacement(hay, &caps, repl, &mut out);
        last_copied = full.end;
        if full.end > full.start {
            prev_nonempty_end = Some(full.end);
            cursor = full.end;
        } else {
            prev_nonempty_end = None;
            if full.end >= hay.len() {
                break;
            }
            cursor = full.end.saturating_add(utf8_char_len_at(hay, full.end));
        }
    }

    out.extend_from_slice(&hay[last_copied..]);
    out
}

#[inline]
fn utf8_char_len_at(hay: &[u8], idx: usize) -> usize {
    hay.get(idx..)
        .and_then(|rest| std::str::from_utf8(rest).ok())
        .and_then(|s| s.chars().next())
        .map_or(1, char::len_utf8)
}

fn expand_replacement(hay: &[u8], caps: &Captures, repl: &str, out: &mut Vec<u8>) {
    let bytes = repl.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'$' || i + 1 >= bytes.len() {
            out.push(bytes[i]);
            i += 1;
            continue;
        }
        let next = bytes[i + 1];
        if next == b'$' {
            out.push(b'$');
            i += 2;
        } else if next == b'{' {
            if let Some(rel_end) = bytes[i + 2..].iter().position(|&b| b == b'}') {
                let inner = &bytes[i + 2..i + 2 + rel_end];
                if let Ok(name_or_idx) = std::str::from_utf8(inner) {
                    if let Ok(group_idx) = name_or_idx.parse::<usize>() {
                        if let Some(span) = caps.get_group(group_idx) {
                            out.extend_from_slice(&hay[span.start..span.end]);
                        }
                        i += 3 + rel_end;
                        continue;
                    }
                    if let Some(span) = caps.get_group_by_name(name_or_idx) {
                        out.extend_from_slice(&hay[span.start..span.end]);
                        i += 3 + rel_end;
                        continue;
                    }
                }
            }
            out.push(b'$');
            i += 1;
        } else if next.is_ascii_digit() {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if let Some(span) = std::str::from_utf8(&bytes[i + 1..j])
                .ok()
                .and_then(|idx_str| idx_str.parse::<usize>().ok())
                .and_then(|group_idx| caps.get_group(group_idx))
            {
                out.extend_from_slice(&hay[span.start..span.end]);
            }
            i = j;
        } else {
            out.push(b'$');
            i += 1;
        }
    }
}

// ============================================================================
// 6. Comprehensive Unit Tests (Spec-Compliant OTLP Protobuf Round-Trips)
// ============================================================================

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::float_cmp, clippy::too_many_lines)]
mod tests {
    use super::*;
    use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
    use opentelemetry_proto::tonic::common::v1::{
        AnyValue, InstrumentationScope, KeyValue, any_value::Value as AnyVal,
    };
    use opentelemetry_proto::tonic::metrics::v1::{
        ExponentialHistogram, ExponentialHistogramDataPoint, Gauge, Histogram, HistogramDataPoint,
        Metric, NumberDataPoint, ResourceMetrics, ScopeMetrics, Sum, Summary, SummaryDataPoint,
        metric::Data, number_data_point::Value as NumVal,
    };
    use opentelemetry_proto::tonic::resource::v1::Resource;
    use prost::Message;

    fn kv_str(k: &str, v: &str) -> KeyValue {
        KeyValue {
            key: k.to_owned(),
            value: Some(AnyValue {
                value: Some(AnyVal::StringValue(v.to_owned())),
            }),
            ..Default::default()
        }
    }

    fn kv_int(k: &str, v: i64) -> KeyValue {
        KeyValue {
            key: k.to_owned(),
            value: Some(AnyValue {
                value: Some(AnyVal::IntValue(v)),
            }),
            ..Default::default()
        }
    }

    fn kv_bool(k: &str, v: bool) -> KeyValue {
        KeyValue {
            key: k.to_owned(),
            value: Some(AnyValue {
                value: Some(AnyVal::BoolValue(v)),
            }),
            ..Default::default()
        }
    }

    fn kv_double(k: &str, v: f64) -> KeyValue {
        KeyValue {
            key: k.to_owned(),
            value: Some(AnyValue {
                value: Some(AnyVal::DoubleValue(v)),
            }),
            ..Default::default()
        }
    }

    fn gauge_metric(name: &str, dps: Vec<NumberDataPoint>) -> Metric {
        Metric {
            name: name.to_owned(),
            description: "desc".to_owned(),
            unit: "1".to_owned(),
            data: Some(Data::Gauge(Gauge { data_points: dps })),
            ..Default::default()
        }
    }

    fn sum_metric(name: &str, dps: Vec<NumberDataPoint>) -> Metric {
        Metric {
            name: name.to_owned(),
            description: "sum-desc".to_owned(),
            unit: "requests".to_owned(),
            data: Some(Data::Sum(Sum {
                data_points: dps,
                aggregation_temporality: 1,
                is_monotonic: true,
            })),
            ..Default::default()
        }
    }

    fn dp_double(attrs: Vec<KeyValue>, ts_ns: u64, val: f64) -> NumberDataPoint {
        NumberDataPoint {
            attributes: attrs,
            time_unix_nano: ts_ns,
            value: Some(NumVal::AsDouble(val)),
            ..Default::default()
        }
    }

    fn dp_int(attrs: Vec<KeyValue>, ts_ns: u64, val: i64) -> NumberDataPoint {
        NumberDataPoint {
            attributes: attrs,
            time_unix_nano: ts_ns,
            value: Some(NumVal::AsInt(val)),
            ..Default::default()
        }
    }

    fn build_request(service: &str, metrics: Vec<Metric>) -> ExportMetricsServiceRequest {
        ExportMetricsServiceRequest {
            resource_metrics: vec![ResourceMetrics {
                resource: Some(Resource {
                    attributes: vec![kv_str("service.name", service)],
                    ..Default::default()
                }),
                scope_metrics: vec![ScopeMetrics {
                    scope: Some(InstrumentationScope {
                        name: "test.scope".to_owned(),
                        version: "1.0".to_owned(),
                        ..Default::default()
                    }),
                    metrics,
                    schema_url: "https://opentelemetry.io/schemas/1.24.0".to_owned(),
                }],
                schema_url: "https://opentelemetry.io/schemas/1.24.0".to_owned(),
            }],
        }
    }

    fn attrs_as_map(attrs: &[KeyValue]) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for kv in attrs {
            let val = match kv.value.as_ref().and_then(|v| v.value.as_ref()) {
                Some(AnyVal::StringValue(s)) => s.clone(),
                Some(AnyVal::IntValue(i)) => i.to_string(),
                Some(AnyVal::BoolValue(b)) => b.to_string(),
                Some(AnyVal::DoubleValue(d)) => d.to_string(),
                _ => String::new(),
            };
            out.insert(kv.key.clone(), val);
        }
        out
    }

    #[test]
    fn disabled_and_untouched_paths_return_zero_copy_borrowed() {
        let req = build_request(
            "checkout",
            vec![gauge_metric(
                "http_requests_total",
                vec![dp_double(
                    vec![kv_str("env", "prod"), kv_int("code", 200)],
                    1_700_000_000_000_000_000,
                    12.5,
                )],
            )],
        );
        let wire = req.encode_to_vec();

        // Disabled engine -> Cow::Borrowed
        let disabled = MetricTransformEngine::default();
        assert!(!disabled.is_enabled());
        assert!(disabled.flush_downsample(10_000, true).is_empty());
        let out = disabled
            .process_otlp_metrics(&wire, 1_000)
            .unwrap()
            .unwrap();
        assert!(matches!(out, Cow::Borrowed(_)));
        assert!(std::ptr::eq(out.as_ptr(), wire.as_ptr()));
        assert_eq!(disabled.metrics().batches_in.load(Ordering::Relaxed), 0);

        // Enabled with empty rules -> Cow::Borrowed
        let empty_cfg = MetricTransformsConfig {
            enabled: true,
            rules: vec![],
        };
        let empty_eng = MetricTransformEngine::compile(&empty_cfg).unwrap();
        assert!(!empty_eng.is_enabled());
        let out2 = empty_eng
            .process_otlp_metrics(&wire, 1_000)
            .unwrap()
            .unwrap();
        assert!(matches!(out2, Cow::Borrowed(_)));

        // Enabled with non-matching rules (including already-matching RelabelAdd,
        // non-matching RelabelDrop, non-matching RelabelReplace, non-matching Downsample)
        // -> zero-alloc Cow::Borrowed!
        let cfg = MetricTransformsConfig {
            enabled: true,
            rules: vec![
                MetricTransformRule::DropMetric {
                    match_name: "^debug_".to_owned(),
                },
                MetricTransformRule::KeepMetric {
                    match_name: "^http_".to_owned(),
                },
                MetricTransformRule::RenameMetric {
                    match_name: "^legacy_(.+)$".to_owned(),
                    replacement: "$1".to_owned(),
                },
                MetricTransformRule::RelabelAdd {
                    match_name: "^http_".to_owned(),
                    key: "env".to_owned(),
                    value: "prod".to_owned(),
                },
                MetricTransformRule::RelabelDrop {
                    match_name: "^http_".to_owned(),
                    keys: vec!["nonexistent".to_owned()],
                },
                MetricTransformRule::RelabelReplace {
                    match_name: "^http_".to_owned(),
                    source_key: "env".to_owned(),
                    target_key: String::new(),
                    pattern: "^staging$".to_owned(),
                    replacement: "prod".to_owned(),
                },
                MetricTransformRule::Downsample {
                    match_name: "^cpu_".to_owned(),
                    window_ms: 10_000,
                    aggregation: MetricDownsampleAgg::Avg,
                    max_series: 100,
                },
            ],
        };
        let eng = MetricTransformEngine::compile(&cfg).unwrap();
        assert!(eng.is_enabled());
        let out3 = eng.process_otlp_metrics(&wire, 1_000).unwrap().unwrap();
        assert!(matches!(out3, Cow::Borrowed(_)));
        assert!(std::ptr::eq(out3.as_ptr(), wire.as_ptr()));
        assert_eq!(eng.metrics().batches_in.load(Ordering::Relaxed), 1);
        assert_eq!(eng.metrics().metrics_in.load(Ordering::Relaxed), 1);
        assert_eq!(eng.metrics().metrics_dropped.load(Ordering::Relaxed), 0);
        assert_eq!(
            eng.metrics().datapoints_relabeled.load(Ordering::Relaxed),
            0
        );
    }

    #[test]
    fn drop_metric_and_keep_metric_filter_partial_and_full_batches() {
        let req = build_request(
            "billing",
            vec![
                gauge_metric("debug_gc_pause", vec![dp_double(vec![], 100, 1.0)]),
                gauge_metric("app_orders_total", vec![dp_double(vec![], 100, 5.0)]),
                gauge_metric("internal_queue_len", vec![dp_double(vec![], 100, 3.0)]),
            ],
        );
        let wire = req.encode_to_vec();

        // Partial drop via DropMetric + KeepMetric
        let cfg = MetricTransformsConfig {
            enabled: true,
            rules: vec![
                MetricTransformRule::DropMetric {
                    match_name: "^debug_".to_owned(),
                },
                MetricTransformRule::KeepMetric {
                    match_name: "^app_".to_owned(),
                },
            ],
        };
        let eng = MetricTransformEngine::compile(&cfg).unwrap();
        let out = eng.process_otlp_metrics(&wire, 1_000).unwrap().unwrap();
        assert!(matches!(out, Cow::Owned(_)));
        let decoded = ExportMetricsServiceRequest::decode(out.as_ref()).unwrap();
        assert_eq!(decoded.resource_metrics.len(), 1);
        assert_eq!(
            decoded.resource_metrics[0].schema_url,
            "https://opentelemetry.io/schemas/1.24.0"
        );
        let sm = &decoded.resource_metrics[0].scope_metrics[0];
        assert_eq!(sm.scope.as_ref().unwrap().name, "test.scope");
        assert_eq!(sm.metrics.len(), 1);
        assert_eq!(sm.metrics[0].name, "app_orders_total");
        assert_eq!(eng.metrics().metrics_in.load(Ordering::Relaxed), 3);
        assert_eq!(eng.metrics().metrics_dropped.load(Ordering::Relaxed), 2);

        // Full drop returns Ok(None) and prunes empty ResourceMetrics/ScopeMetrics
        let drop_all_cfg = MetricTransformsConfig {
            enabled: true,
            rules: vec![MetricTransformRule::DropMetric {
                match_name: ".*".to_owned(),
            }],
        };
        let drop_all = MetricTransformEngine::compile(&drop_all_cfg).unwrap();
        assert!(
            drop_all
                .process_otlp_metrics(&wire, 1_000)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            drop_all.metrics().metrics_dropped.load(Ordering::Relaxed),
            3
        );
    }

    #[test]
    fn rename_metric_supports_literal_capture_groups_named_groups_and_rule_chaining() {
        let req = build_request(
            "gateway",
            vec![
                gauge_metric("legacy_http_duration", vec![dp_double(vec![], 100, 42.0)]),
                gauge_metric("a.b.c", vec![dp_double(vec![], 100, 1.0)]),
                gauge_metric("cost_raw", vec![dp_double(vec![], 100, 9.9)]),
                gauge_metric("same_name", vec![dp_double(vec![], 100, 2.0)]),
            ],
        );
        let wire = req.encode_to_vec();

        let cfg = MetricTransformsConfig {
            enabled: true,
            rules: vec![
                MetricTransformRule::RenameMetric {
                    match_name: "^legacy_(?P<proto>[^_]+)_(.+)$".to_owned(),
                    replacement: "v2_${proto}_${2}_$2".to_owned(),
                },
                MetricTransformRule::RenameMetric {
                    match_name: "\\.".to_owned(),
                    replacement: "_".to_owned(),
                },
                MetricTransformRule::RenameMetric {
                    match_name: "^cost_raw$".to_owned(),
                    replacement: "cost_$$usd".to_owned(),
                },
                // Identity rename should not count as renamed
                MetricTransformRule::RenameMetric {
                    match_name: "^same_name$".to_owned(),
                    replacement: "same_name".to_owned(),
                },
                // Rule after rename matches the NEW renamed metric name!
                MetricTransformRule::RelabelAdd {
                    match_name: "^v2_http_".to_owned(),
                    key: "renamed".to_owned(),
                    value: "yes".to_owned(),
                },
            ],
        };
        let eng = MetricTransformEngine::compile(&cfg).unwrap();
        let out = eng.process_otlp_metrics(&wire, 1_000).unwrap().unwrap();
        let decoded = ExportMetricsServiceRequest::decode(out.as_ref()).unwrap();
        let metrics = &decoded.resource_metrics[0].scope_metrics[0].metrics;
        assert_eq!(metrics[0].name, "v2_http_duration_duration");
        assert_eq!(metrics[0].description, "desc");
        assert_eq!(metrics[0].unit, "1");
        let Some(Data::Gauge(ref g0)) = metrics[0].data else {
            return;
        };
        assert_eq!(
            attrs_as_map(&g0.data_points[0].attributes).get("renamed"),
            Some(&"yes".to_owned())
        );
        assert_eq!(metrics[1].name, "a_b_c");
        assert_eq!(metrics[2].name, "cost_$usd");
        assert_eq!(metrics[3].name, "same_name");
        assert_eq!(eng.metrics().metrics_renamed.load(Ordering::Relaxed), 3);

        // Identity-only batch returns Cow::Borrowed even after Pass 2!
        let id_req = build_request("svc", vec![gauge_metric("same_name", vec![])]);
        let id_wire = id_req.encode_to_vec();
        let id_cfg = MetricTransformsConfig {
            enabled: true,
            rules: vec![MetricTransformRule::RenameMetric {
                match_name: "^same_name$".to_owned(),
                replacement: "same_name".to_owned(),
            }],
        };
        let id_eng = MetricTransformEngine::compile(&id_cfg).unwrap();
        let id_out = id_eng
            .process_otlp_metrics(&id_wire, 1_000)
            .unwrap()
            .unwrap();
        assert!(matches!(id_out, Cow::Borrowed(_)));
    }

    #[test]
    fn relabel_add_drop_replace_work_across_all_five_otlp_metric_types() {
        let req = build_request(
            "payments",
            vec![
                // 1. Gauge (NumberDataPoint attrs field 7)
                Metric {
                    name: "m_gauge".to_owned(),
                    data: Some(Data::Gauge(Gauge {
                        data_points: vec![NumberDataPoint {
                            attributes: vec![
                                kv_str("env", "staging"),
                                kv_str("env", "dup_staging"),
                                kv_str("secret", "dropme"),
                                kv_str("host", "web-01.us-east.internal"),
                                kv_int("http_code", 204),
                            ],
                            value: Some(NumVal::AsDouble(3.5)),
                            ..Default::default()
                        }],
                    })),
                    ..Default::default()
                },
                // 2. Sum (NumberDataPoint attrs field 7)
                Metric {
                    name: "m_sum".to_owned(),
                    data: Some(Data::Sum(Sum {
                        data_points: vec![NumberDataPoint {
                            attributes: vec![
                                kv_str("secret", "dropme"),
                                kv_str("host", "api-02.eu-west.internal"),
                                kv_bool("tls", true),
                                kv_double("weight", 1.5),
                            ],
                            value: Some(NumVal::AsInt(99)),
                            ..Default::default()
                        }],
                        aggregation_temporality: 2,
                        is_monotonic: true,
                    })),
                    ..Default::default()
                },
                // 3. Histogram (HistogramDataPoint attrs field 9)
                Metric {
                    name: "m_hist".to_owned(),
                    data: Some(Data::Histogram(Histogram {
                        data_points: vec![HistogramDataPoint {
                            attributes: vec![
                                kv_str("secret", "dropme"),
                                kv_str("host", "h-03.ap-south.internal"),
                            ],
                            count: 4,
                            sum: Some(12.0),
                            bucket_counts: vec![1, 3],
                            explicit_bounds: vec![5.0],
                            ..Default::default()
                        }],
                        aggregation_temporality: 1,
                    })),
                    ..Default::default()
                },
                // 4. ExponentialHistogram (ExponentialHistogramDataPoint attrs field 1)
                Metric {
                    name: "m_exphist".to_owned(),
                    data: Some(Data::ExponentialHistogram(ExponentialHistogram {
                        data_points: vec![ExponentialHistogramDataPoint {
                            attributes: vec![
                                kv_str("secret", "dropme"),
                                kv_str("host", "eh-04.us-west.internal"),
                            ],
                            count: 2,
                            scale: 1,
                            ..Default::default()
                        }],
                        aggregation_temporality: 1,
                    })),
                    ..Default::default()
                },
                // 5. Summary (SummaryDataPoint attrs field 7)
                Metric {
                    name: "m_summary".to_owned(),
                    data: Some(Data::Summary(Summary {
                        data_points: vec![SummaryDataPoint {
                            attributes: vec![
                                kv_str("secret", "dropme"),
                                kv_str("host", "sum-05.us-east.internal"),
                            ],
                            count: 7,
                            sum: 14.0,
                            ..Default::default()
                        }],
                    })),
                    ..Default::default()
                },
            ],
        );
        let wire = req.encode_to_vec();

        let cfg = MetricTransformsConfig {
            enabled: true,
            rules: vec![
                // Overwrite existing `env` (and deduplicate) or append if missing
                MetricTransformRule::RelabelAdd {
                    match_name: ".*".to_owned(),
                    key: "env".to_owned(),
                    value: "prod".to_owned(),
                },
                // Drop `secret` across all 5 metric types
                MetricTransformRule::RelabelDrop {
                    match_name: ".*".to_owned(),
                    keys: vec!["secret".to_owned()],
                },
                // Derive new `short_host` from `host` while preserving `host`
                MetricTransformRule::RelabelReplace {
                    match_name: ".*".to_owned(),
                    source_key: "host".to_owned(),
                    target_key: "short_host".to_owned(),
                    pattern: "^([^.]+)\\..*$".to_owned(),
                    replacement: "$1".to_owned(),
                },
                // In-place rewrite of `host` (empty target_key defaults to source_key)
                MetricTransformRule::RelabelReplace {
                    match_name: ".*".to_owned(),
                    source_key: "host".to_owned(),
                    target_key: String::new(),
                    pattern: "\\.internal$".to_owned(),
                    replacement: ".mesh".to_owned(),
                },
                // Rewrite numeric AnyValue attribute (`http_code` int -> "2xx")
                MetricTransformRule::RelabelReplace {
                    match_name: "^m_gauge$".to_owned(),
                    source_key: "http_code".to_owned(),
                    target_key: "status_class".to_owned(),
                    pattern: "^([0-9])[0-9]{2}$".to_owned(),
                    replacement: "${1}xx".to_owned(),
                },
            ],
        };
        let eng = MetricTransformEngine::compile(&cfg).unwrap();
        let out = eng.process_otlp_metrics(&wire, 1_000).unwrap().unwrap();
        let decoded = ExportMetricsServiceRequest::decode(out.as_ref()).unwrap();
        let metrics = &decoded.resource_metrics[0].scope_metrics[0].metrics;
        assert_eq!(metrics.len(), 5);
        assert_eq!(
            eng.metrics().datapoints_relabeled.load(Ordering::Relaxed),
            5
        );

        // Verify Gauge (no duplicate `env`!)
        let Some(Data::Gauge(ref g)) = metrics[0].data else {
            unreachable!();
        };
        assert_eq!(
            g.data_points[0]
                .attributes
                .iter()
                .filter(|kv| kv.key == "env")
                .count(),
            1
        );
        let g_map = attrs_as_map(&g.data_points[0].attributes);
        assert_eq!(g_map.get("env").map(String::as_str), Some("prod"));
        assert!(!g_map.contains_key("secret"));
        assert_eq!(g_map.get("short_host").map(String::as_str), Some("web-01"));
        assert_eq!(
            g_map.get("host").map(String::as_str),
            Some("web-01.us-east.mesh")
        );
        assert_eq!(g_map.get("status_class").map(String::as_str), Some("2xx"));
        assert_eq!(g_map.get("http_code").map(String::as_str), Some("204"));

        // Verify Sum preserved temporality, is_monotonic, bool, double
        let Some(Data::Sum(ref s)) = metrics[1].data else {
            unreachable!();
        };
        assert_eq!(s.aggregation_temporality, 2);
        assert!(s.is_monotonic);
        let s_map = attrs_as_map(&s.data_points[0].attributes);
        assert_eq!(s_map.get("env").map(String::as_str), Some("prod"));
        assert!(!s_map.contains_key("secret"));
        assert_eq!(s_map.get("short_host").map(String::as_str), Some("api-02"));
        assert_eq!(s_map.get("tls").map(String::as_str), Some("true"));
        assert_eq!(s_map.get("weight").map(String::as_str), Some("1.5"));

        // Verify Histogram preserved buckets & bounds
        let Some(Data::Histogram(ref h)) = metrics[2].data else {
            unreachable!();
        };
        assert_eq!(h.data_points[0].count, 4);
        assert_eq!(h.data_points[0].bucket_counts, vec![1, 3]);
        let h_map = attrs_as_map(&h.data_points[0].attributes);
        assert_eq!(h_map.get("env").map(String::as_str), Some("prod"));
        assert!(!h_map.contains_key("secret"));
        assert_eq!(h_map.get("short_host").map(String::as_str), Some("h-03"));

        // Verify ExponentialHistogram
        let Some(Data::ExponentialHistogram(ref eh)) = metrics[3].data else {
            unreachable!();
        };
        assert_eq!(eh.data_points[0].count, 2);
        let eh_map = attrs_as_map(&eh.data_points[0].attributes);
        assert_eq!(eh_map.get("env").map(String::as_str), Some("prod"));
        assert!(!eh_map.contains_key("secret"));
        assert_eq!(eh_map.get("short_host").map(String::as_str), Some("eh-04"));

        // Verify Summary
        let Some(Data::Summary(ref summary)) = metrics[4].data else {
            unreachable!();
        };
        assert_eq!(summary.data_points[0].count, 7);
        let summary_map = attrs_as_map(&summary.data_points[0].attributes);
        assert_eq!(summary_map.get("env").map(String::as_str), Some("prod"));
        assert!(!summary_map.contains_key("secret"));
        assert_eq!(
            summary_map.get("short_host").map(String::as_str),
            Some("sum-05")
        );
    }

    #[test]
    fn downsample_all_five_aggregations_window_expiry_and_force_flush() {
        let cases = [
            (MetricDownsampleAgg::Avg, 20.0),
            (MetricDownsampleAgg::Min, 10.0),
            (MetricDownsampleAgg::Max, 30.0),
            (MetricDownsampleAgg::Sum, 60.0),
            (MetricDownsampleAgg::Last, 20.0),
        ];

        for (agg, expected) in cases {
            let cfg = MetricTransformsConfig {
                enabled: true,
                rules: vec![
                    MetricTransformRule::RelabelAdd {
                        match_name: "^cpu_".to_owned(),
                        key: "cluster".to_owned(),
                        value: "prod-1".to_owned(),
                    },
                    MetricTransformRule::Downsample {
                        match_name: "^cpu_".to_owned(),
                        window_ms: 10_000,
                        aggregation: agg,
                        max_series: 100,
                    },
                ],
            };
            let eng = MetricTransformEngine::compile(&cfg).unwrap();

            // Batch 1: two gauges, as_double (10.0) and as_int (30), for same metric name & unsorted labels
            let b1 = build_request(
                "worker-svc",
                vec![
                    gauge_metric(
                        "cpu_util",
                        vec![dp_double(
                            vec![kv_str("b", "2"), kv_str("a", "1")],
                            1_000_000_000,
                            10.0,
                        )],
                    ),
                    gauge_metric(
                        "cpu_util",
                        vec![dp_int(
                            vec![kv_str("a", "1"), kv_str("b", "2")],
                            2_000_000_000,
                            30,
                        )],
                    ),
                ],
            )
            .encode_to_vec();
            // All absorbed -> Ok(None)
            assert!(eng.process_otlp_metrics(&b1, 1_000).unwrap().is_none());

            // Batch 2: third datapoint (20.0) at t=5_000 (still within 10_000ms window)
            let b2 = build_request(
                "worker-svc",
                vec![gauge_metric(
                    "cpu_util",
                    vec![dp_double(
                        vec![kv_str("a", "1"), kv_str("b", "2")],
                        3_000_000_000,
                        20.0,
                    )],
                )],
            )
            .encode_to_vec();
            assert!(eng.process_otlp_metrics(&b2, 5_000).unwrap().is_none());

            // Before window expiry, non-forced flush emits nothing
            assert!(eng.flush_downsample(10_999, false).is_empty());

            // At window expiry (11_000 - 1_000 >= 10_000), flush emits 1 OTLP Gauge payload
            let flushed = eng.flush_downsample(11_000, false);
            assert_eq!(flushed.len(), 1);
            let decoded = ExportMetricsServiceRequest::decode(flushed[0].as_ref()).unwrap();
            let rm = &decoded.resource_metrics[0];
            let res_map = attrs_as_map(&rm.resource.as_ref().unwrap().attributes);
            assert_eq!(
                res_map.get("service.name").map(String::as_str),
                Some("worker-svc")
            );
            let m = &rm.scope_metrics[0].metrics[0];
            assert_eq!(m.name, "cpu_util");
            let Some(Data::Gauge(ref g)) = m.data else {
                unreachable!();
            };
            assert_eq!(g.data_points.len(), 1);
            let dp = &g.data_points[0];
            assert_eq!(dp.time_unix_nano, 3_000_000_000);
            assert_eq!(dp.value, Some(NumVal::AsDouble(expected)));
            let dp_map = attrs_as_map(&dp.attributes);
            assert_eq!(dp_map.get("a").map(String::as_str), Some("1"));
            assert_eq!(dp_map.get("b").map(String::as_str), Some("2"));
            assert_eq!(dp_map.get("cluster").map(String::as_str), Some("prod-1"));

            // Already drained -> empty
            assert!(eng.flush_downsample(12_000, false).is_empty());
            assert_eq!(eng.metrics().downsampled_in.load(Ordering::Relaxed), 3);
            assert_eq!(eng.metrics().downsampled_out.load(Ordering::Relaxed), 1);

            // Force flush drains even before window_ms elapses (and synthesizes ts_ns when dp ts=0)
            let b3 = build_request(
                "worker-svc",
                vec![gauge_metric(
                    "cpu_util",
                    vec![dp_double(vec![kv_str("k", "v")], 0, 7.5)],
                )],
            )
            .encode_to_vec();
            assert!(eng.process_otlp_metrics(&b3, 20_000).unwrap().is_none());
            assert!(eng.flush_downsample(20_100, false).is_empty());
            let forced = eng.flush_downsample(20_100, true);
            assert_eq!(forced.len(), 1);
            let dec_forced = ExportMetricsServiceRequest::decode(forced[0].as_ref()).unwrap();
            let Some(Data::Gauge(ref gf)) =
                dec_forced.resource_metrics[0].scope_metrics[0].metrics[0].data
            else {
                unreachable!();
            };
            assert_eq!(gf.data_points[0].time_unix_nano, 20_100_000_000);
            assert_eq!(gf.data_points[0].value, Some(NumVal::AsDouble(7.5)));
        }
    }

    #[test]
    fn a_counter_stays_one_when_it_is_thinned_out() {
        let cfg = MetricTransformsConfig {
            enabled: true,
            rules: vec![MetricTransformRule::Downsample {
                match_name: ".".to_owned(),
                window_ms: 10_000,
                aggregation: MetricDownsampleAgg::Avg,
                max_series: 100,
            }],
        };
        let eng = MetricTransformEngine::compile(&cfg).unwrap();
        for (second, total, change) in [(1, 100, 5), (2, 110, 10), (3, 140, 30)] {
            let point = |start: u64, value: i64| NumberDataPoint {
                start_time_unix_nano: start,
                ..dp_int(vec![], second * 1_000_000_000, value)
            };
            let counter = |name: &str, temporality: i32, point: NumberDataPoint| {
                let mut metric = sum_metric(name, vec![point]);
                if let Some(Data::Sum(sum)) = &mut metric.data {
                    sum.aggregation_temporality = temporality;
                }
                metric
            };
            let batch = build_request(
                "shop",
                vec![
                    counter("total", 2, point(7, total)),
                    counter("changes", 1, point(second * 1_000, change)),
                ],
            );
            let batch = batch.encode_to_vec();
            assert!(eng.process_otlp_metrics(&batch, 1_000).unwrap().is_none());
        }
        let sent = eng.flush_downsample(11_000, false);
        let sent = ExportMetricsServiceRequest::decode(sent[0].as_ref()).unwrap();
        let metrics = &sent.resource_metrics[0].scope_metrics[0].metrics;
        let read = |metric: &Metric| {
            let Some(Data::Sum(sum)) = &metric.data else {
                panic!("{metric:?}");
            };
            let point = &sum.data_points[0];
            assert!(sum.is_monotonic);
            assert_eq!(point.time_unix_nano, 3_000_000_000);
            let start = point.start_time_unix_nano;
            (
                metric.name.clone(),
                sum.aggregation_temporality,
                start,
                point.value,
            )
        };
        let number = |value| Some(NumVal::AsDouble(value));
        assert_eq!(
            metrics.iter().map(read).collect::<Vec<_>>(),
            [
                ("changes".to_owned(), 1, 1_000, number(45.0)),
                ("total".to_owned(), 2, 7, number(140.0)),
            ]
        );
    }

    #[test]
    fn downsample_enforces_max_series_cap_and_preserves_non_matching_or_histogram_metrics() {
        let cfg = MetricTransformsConfig {
            enabled: true,
            rules: vec![MetricTransformRule::Downsample {
                match_name: "^req_".to_owned(),
                window_ms: 5_000,
                aggregation: MetricDownsampleAgg::Sum,
                max_series: 2,
            }],
        };
        let eng = MetricTransformEngine::compile(&cfg).unwrap();

        // 3 distinct series + 1 repeat of series 1 + 1 Histogram matching `^req_` + 1 untouched Gauge
        let batch = build_request(
            "api",
            vec![
                gauge_metric(
                    "req_count",
                    vec![
                        dp_double(vec![kv_str("id", "1")], 100, 5.0),
                        dp_double(vec![kv_str("id", "2")], 100, 10.0),
                        dp_double(vec![kv_str("id", "3")], 100, 99.0), // overflow dropped!
                        dp_double(vec![kv_str("id", "1")], 200, 7.0), // existing series still updates!
                    ],
                ),
                Metric {
                    name: "req_latency_hist".to_owned(),
                    data: Some(Data::Histogram(Histogram {
                        data_points: vec![HistogramDataPoint {
                            attributes: vec![kv_str("route", "/v1")],
                            count: 3,
                            ..Default::default()
                        }],
                        aggregation_temporality: 1,
                    })),
                    ..Default::default()
                },
                gauge_metric("other_metric", vec![dp_double(vec![], 100, 1.0)]),
            ],
        )
        .encode_to_vec();

        // Immediate output preserves Histogram and `other_metric`, omits absorbed `req_count`
        let out = eng.process_otlp_metrics(&batch, 1_000).unwrap().unwrap();
        let decoded = ExportMetricsServiceRequest::decode(out.as_ref()).unwrap();
        let names: Vec<&str> = decoded.resource_metrics[0].scope_metrics[0]
            .metrics
            .iter()
            .map(|m| m.name.as_str())
            .collect();
        assert_eq!(names, vec!["req_latency_hist", "other_metric"]);

        assert_eq!(eng.metrics().downsampled_in.load(Ordering::Relaxed), 3);
        assert_eq!(
            eng.metrics()
                .downsample_overflow_dropped
                .load(Ordering::Relaxed),
            1
        );

        let flushed = eng.flush_downsample(10_000, false);
        assert_eq!(flushed.len(), 1);
        let dec = ExportMetricsServiceRequest::decode(flushed[0].as_ref()).unwrap();
        let metrics = &dec.resource_metrics[0].scope_metrics[0].metrics;
        assert_eq!(metrics.len(), 2);
        // Sorted deterministically by (metric_name, labels): id=1 (5+7=12), id=2 (10)
        let Some(Data::Gauge(ref g0)) = metrics[0].data else {
            unreachable!();
        };
        let Some(Data::Gauge(ref g1)) = metrics[1].data else {
            unreachable!();
        };
        assert_eq!(g0.data_points[0].value, Some(NumVal::AsDouble(12.0)));
        assert_eq!(g1.data_points[0].value, Some(NumVal::AsDouble(10.0)));
    }

    #[test]
    fn out_of_order_protobuf_fields_and_empty_value_datapoints_are_handled() {
        // Construct Metric with Gauge BEFORE name (field 1), and ResourceMetrics with ScopeMetrics
        // BEFORE Resource (field 1)!
        let mut dp = Vec::new();
        // time_unix_nano = 500
        crate::wire::encode_varint((3u64 << 3) | 1, &mut dp);
        dp.extend_from_slice(&500u64.to_le_bytes());
        // as_double = 4.0
        crate::wire::encode_varint((4u64 << 3) | 1, &mut dp);
        dp.extend_from_slice(&4.0f64.to_bits().to_le_bytes());

        // Second datapoint with NO value field (edge case)
        let mut empty_dp = Vec::new();
        crate::wire::encode_varint((3u64 << 3) | 1, &mut empty_dp);
        empty_dp.extend_from_slice(&600u64.to_le_bytes());

        let mut gauge = Vec::new();
        append_len_field(1, &dp, &mut gauge);
        append_len_field(1, &empty_dp, &mut gauge);

        let mut metric = Vec::new();
        append_len_field(5, &gauge, &mut metric);
        append_len_field(1, b"late_name", &mut metric);

        let mut sm = Vec::new();
        append_len_field(2, &metric, &mut sm);

        let mut res = Vec::new();
        let svc_kv = encode_kv_with_any(b"service.name", &encode_string_any_value(b"late-svc"));
        append_len_field(1, &svc_kv, &mut res);

        let mut rm = Vec::new();
        append_len_field(2, &sm, &mut rm);
        append_len_field(1, &res, &mut rm);

        let mut req = Vec::new();
        append_len_field(1, &rm, &mut req);

        let cfg = MetricTransformsConfig {
            enabled: true,
            rules: vec![
                MetricTransformRule::RenameMetric {
                    match_name: "^late_(.+)$".to_owned(),
                    replacement: "early_$1".to_owned(),
                },
                MetricTransformRule::Downsample {
                    match_name: "^early_".to_owned(),
                    window_ms: 1_000,
                    aggregation: MetricDownsampleAgg::Last,
                    max_series: 10,
                },
            ],
        };
        let eng = MetricTransformEngine::compile(&cfg).unwrap();
        let out = eng.process_otlp_metrics(&req, 100).unwrap().unwrap();
        let decoded = ExportMetricsServiceRequest::decode(out.as_ref()).unwrap();
        let kept_m = &decoded.resource_metrics[0].scope_metrics[0].metrics[0];
        assert_eq!(kept_m.name, "early_name");
        let Some(Data::Gauge(ref g)) = kept_m.data else {
            unreachable!();
        };
        // Only the value-less datapoint remained; the numeric datapoint was absorbed!
        assert_eq!(g.data_points.len(), 1);
        assert_eq!(g.data_points[0].value, None);

        let flushed = eng.flush_downsample(2_000, false);
        assert_eq!(flushed.len(), 1);
        let fdec = ExportMetricsServiceRequest::decode(flushed[0].as_ref()).unwrap();
        let rmap = attrs_as_map(
            &fdec.resource_metrics[0]
                .resource
                .as_ref()
                .unwrap()
                .attributes,
        );
        assert_eq!(
            rmap.get("service.name").map(String::as_str),
            Some("late-svc")
        );
        assert_eq!(
            fdec.resource_metrics[0].scope_metrics[0].metrics[0].name,
            "early_name"
        );
    }

    #[test]
    fn toml_deserialization_validation_errors_and_prometheus_rendering() {
        let valid_toml = r#"
enabled = true

[[rules]]
type = "drop_metric"
match_name = "^go_gc_"

[[rules]]
type = "keep_metric"
match_name = "^(http|cpu)_"

[[rules]]
type = "rename_metric"
match_name = "^http_(.+)$"
replacement = "edge_http_$1"

[[rules]]
type = "relabel_add"
key = "region"
value = "us-east-1"

[[rules]]
type = "relabel_drop"
keys = ["pod_ip", "uid"]

[[rules]]
type = "relabel_replace"
source_key = "path"
target_key = "route"
pattern = "/[0-9]+"
replacement = "/:id"

[[rules]]
type = "downsample"
match_name = "^cpu_"
aggregation = "max"
"#;
        let cfg: MetricTransformsConfig = toml::from_str(valid_toml).unwrap();
        assert!(cfg.enabled);
        assert_eq!(cfg.rules.len(), 7);
        assert!(cfg.validate().is_ok());

        // Verify defaults on deserialized rules
        match &cfg.rules[3] {
            MetricTransformRule::RelabelAdd { match_name, .. } => assert_eq!(match_name, ".*"),
            _ => unreachable!(),
        }
        match &cfg.rules[6] {
            MetricTransformRule::Downsample {
                window_ms,
                aggregation,
                max_series,
                ..
            } => {
                assert_eq!(*window_ms, 60_000);
                assert_eq!(*aggregation, MetricDownsampleAgg::Max);
                assert_eq!(*max_series, 50_000);
            }
            _ => unreachable!(),
        }

        // Unknown TOML field rejected
        let bad_toml = "enabled = true\nunknown_field = 123\n";
        assert!(toml::from_str::<MetricTransformsConfig>(bad_toml).is_err());

        // Validation error paths
        let invalid_rules = [
            MetricTransformRule::DropMetric {
                match_name: String::new(),
            },
            MetricTransformRule::KeepMetric {
                match_name: "[unclosed".to_owned(),
            },
            MetricTransformRule::RenameMetric {
                match_name: "(bad".to_owned(),
                replacement: "x".to_owned(),
            },
            MetricTransformRule::RelabelAdd {
                match_name: ".*".to_owned(),
                key: "   ".to_owned(),
                value: "v".to_owned(),
            },
            MetricTransformRule::RelabelDrop {
                match_name: ".*".to_owned(),
                keys: vec![],
            },
            MetricTransformRule::RelabelDrop {
                match_name: ".*".to_owned(),
                keys: vec!["ok".to_owned(), String::new()],
            },
            MetricTransformRule::RelabelReplace {
                match_name: ".*".to_owned(),
                source_key: String::new(),
                target_key: String::new(),
                pattern: ".*".to_owned(),
                replacement: "x".to_owned(),
            },
            MetricTransformRule::RelabelReplace {
                match_name: ".*".to_owned(),
                source_key: "k".to_owned(),
                target_key: String::new(),
                pattern: "[invalid".to_owned(),
                replacement: "x".to_owned(),
            },
            MetricTransformRule::Downsample {
                match_name: ".*".to_owned(),
                window_ms: 50,
                aggregation: MetricDownsampleAgg::Avg,
                max_series: 10,
            },
            MetricTransformRule::Downsample {
                match_name: ".*".to_owned(),
                window_ms: 3_600_001,
                aggregation: MetricDownsampleAgg::Avg,
                max_series: 10,
            },
            MetricTransformRule::Downsample {
                match_name: ".*".to_owned(),
                window_ms: 1_000,
                aggregation: MetricDownsampleAgg::Avg,
                max_series: 0,
            },
            MetricTransformRule::Downsample {
                match_name: ".*".to_owned(),
                window_ms: 1_000,
                aggregation: MetricDownsampleAgg::Avg,
                max_series: 1_000_001,
            },
        ];
        for rule in invalid_rules {
            let bad_cfg = MetricTransformsConfig {
                enabled: true,
                rules: vec![rule],
            };
            assert!(bad_cfg.validate().is_err());
            assert!(MetricTransformEngine::compile(&bad_cfg).is_err());
        }

        // Prometheus rendering contains all 8 counters
        let eng = MetricTransformEngine::compile(&cfg).unwrap();
        let mut prom = String::new();
        eng.metrics().render_prometheus(&mut prom);
        for metric_name in [
            "hallow_metric_transforms_batches_in_total",
            "hallow_metric_transforms_metrics_in_total",
            "hallow_metric_transforms_metrics_dropped_total",
            "hallow_metric_transforms_metrics_renamed_total",
            "hallow_metric_transforms_datapoints_relabeled_total",
            "hallow_metric_transforms_downsampled_in_total",
            "hallow_metric_transforms_downsampled_out_total",
            "hallow_metric_transforms_downsample_overflow_dropped_total",
        ] {
            assert!(
                prom.contains(metric_name),
                "missing prometheus metric {metric_name}"
            );
        }
    }

    #[test]
    fn malformed_wire_inputs_and_regex_edge_cases_return_clean_errors_without_panicking() {
        let cfg = MetricTransformsConfig {
            enabled: true,
            rules: vec![MetricTransformRule::DropMetric {
                match_name: "^drop_".to_owned(),
            }],
        };
        let eng = MetricTransformEngine::compile(&cfg).unwrap();

        // Invalid field number 0
        assert_eq!(
            eng.process_otlp_metrics(&[0x00], 100),
            Err(WireError::InvalidFieldNumber)
        );
        // Varint overflow
        assert_eq!(
            eng.process_otlp_metrics(&[0x80; 11], 100),
            Err(WireError::VarintOverflow)
        );
        // Truncated length-delimited ResourceMetrics
        assert_eq!(
            eng.process_otlp_metrics(&[0x0A, 0x50, 0x01, 0x02], 100),
            Err(WireError::UnexpectedEof)
        );
        // Unsupported wire type (group = 3)
        assert_eq!(
            eng.process_otlp_metrics(&[(1 << 3) | 3], 100),
            Err(WireError::UnsupportedWireType(3))
        );
        // Malformed wire must not bump counters
        assert_eq!(eng.metrics().batches_in.load(Ordering::Relaxed), 0);

        // Max depth guards on internal helpers
        assert_eq!(
            decode_any_value(&[], MAX_WIRE_DEPTH).err(),
            Some(WireError::MaxDepthExceeded)
        );
        assert_eq!(
            parse_number_datapoint(&[], MAX_WIRE_DEPTH).err(),
            Some(WireError::MaxDepthExceeded)
        );
        assert_eq!(
            validate_datapoint_container(&[], 7, MAX_WIRE_DEPTH),
            Err(WireError::MaxDepthExceeded)
        );
        assert_eq!(
            validate_datapoint(&[], 7, MAX_WIRE_DEPTH),
            Err(WireError::MaxDepthExceeded)
        );

        // Regex replace edge cases: `.*` does NOT double-emit, zero-width matches advance safely
        let re_all = MetaRegex::new(".*").unwrap();
        assert_eq!(regex_replace_all(&re_all, b"abc", "fixed"), b"fixed");
        assert_eq!(regex_replace_all(&re_all, b"", "fixed"), b"fixed");

        let re_zero = MetaRegex::new("a*").unwrap();
        assert_eq!(regex_replace_all(&re_zero, b"aba", "X"), b"XbX");

        let re_lit = MetaRegex::new("x").unwrap();
        assert_eq!(
            regex_replace_all(&re_lit, b"x", "$unclosed${bad$99$"),
            b"$unclosed${bad$"
        );
        // Zero-width regex on multi-byte UTF-8 advances cleanly without panic
        assert_eq!(
            regex_replace_all(&re_zero, "éa".as_bytes(), "X"),
            "XéX".as_bytes()
        );
        assert_eq!(
            regex_replace_all(&MetaRegex::new("^").unwrap(), b"abc", "pre_"),
            b"pre_abc"
        );
        assert_eq!(
            regex_replace_all(&MetaRegex::new("$").unwrap(), b"abc", "_suf"),
            b"abc_suf"
        );
    }

    #[test]
    fn multi_resource_pruning_chained_dynamic_relabel_and_multi_service_downsample() {
        // Build a request with 2 ResourceMetrics:
        // - RM 0 ("drop-svc"): contains only a dropped metric -> entire RM pruned!
        // - RM 1 ("keep-svc"): contains ScopeMetrics 0 (untouched) and ScopeMetrics 1
        //   (one dropped metric, one metric with empty data, one metric renamed from "" -> "unnamed",
        //    one metric exercising chained dynamic RelabelReplace + RelabelAdd + duplicate overwrite + Downsample).
        let empty_data_metric = Metric {
            name: "no_data_metric".to_owned(),
            data: None,
            ..Default::default()
        };
        let unnamed_metric = Metric {
            name: String::new(),
            data: Some(Data::Gauge(Gauge {
                data_points: vec![dp_double(vec![], 10, 1.0)],
            })),
            ..Default::default()
        };
        let mut req = ExportMetricsServiceRequest {
            resource_metrics: vec![
                ResourceMetrics {
                    resource: Some(Resource {
                        attributes: vec![kv_str("service.name", "drop-svc")],
                        ..Default::default()
                    }),
                    scope_metrics: vec![ScopeMetrics {
                        metrics: vec![gauge_metric("drop_only", vec![dp_double(vec![], 1, 1.0)])],
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                ResourceMetrics {
                    resource: Some(Resource {
                        attributes: vec![kv_str("service.name", "keep-svc")],
                        ..Default::default()
                    }),
                    scope_metrics: vec![
                        // ScopeMetrics 0: untouched metric -> takes RewriteResult::Unchanged path
                        ScopeMetrics {
                            scope: Some(InstrumentationScope {
                                name: "untouched.scope".to_owned(),
                                ..Default::default()
                            }),
                            metrics: vec![sum_metric(
                                "steady_sum",
                                vec![dp_int(
                                    vec![kv_bool("ok", false), kv_str("env", "prod")],
                                    100,
                                    5,
                                )],
                            )],
                            ..Default::default()
                        },
                        // ScopeMetrics 1: mixed metrics
                        ScopeMetrics {
                            scope: Some(InstrumentationScope {
                                name: "active.scope".to_owned(),
                                ..Default::default()
                            }),
                            metrics: vec![
                                gauge_metric("drop_me_2", vec![dp_double(vec![], 10, 2.0)]),
                                empty_data_metric,
                                unnamed_metric,
                                // Metric with 2 datapoints: dp0 modified by RelabelReplace chain,
                                // dp1 untouched (no `raw` key) -> covers Unchanged dp inside Modified container
                                gauge_metric(
                                    "chain_metric",
                                    vec![
                                        dp_double(
                                            vec![
                                                kv_str("raw", "us-east-1a"),
                                                kv_str("region", "old1"),
                                                kv_str("region", "old2"),
                                                KeyValue {
                                                    key: "bytes_attr".to_owned(),
                                                    value: Some(AnyValue {
                                                        value: Some(AnyVal::BytesValue(vec![1, 2])),
                                                    }),
                                                    ..Default::default()
                                                },
                                            ],
                                            100,
                                            1.0,
                                        ),
                                        dp_double(vec![kv_str("unrelated", "x")], 100, 2.0),
                                    ],
                                ),
                                // Empty Sum matching Downsample (0 datapoints -> not absorbed)
                                sum_metric("ds_empty", vec![]),
                                // Sum with value-less dp + numeric dp matching Downsample
                                Metric {
                                    name: "ds_mixed".to_owned(),
                                    data: Some(Data::Sum(Sum {
                                        data_points: vec![
                                            NumberDataPoint {
                                                attributes: vec![kv_str("raw", "eu-west-1b")],
                                                time_unix_nano: 500,
                                                value: Some(NumVal::AsInt(42)),
                                                ..Default::default()
                                            },
                                            NumberDataPoint {
                                                attributes: vec![],
                                                time_unix_nano: 600,
                                                value: None,
                                                ..Default::default()
                                            },
                                        ],
                                        aggregation_temporality: 1,
                                        is_monotonic: true,
                                    })),
                                    ..Default::default()
                                },
                            ],
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                },
            ],
        };
        // Append an unknown field on ExportMetricsServiceRequest (field 99 varint = 7)
        let mut wire = req.encode_to_vec();
        crate::wire::encode_varint(99u64 << 3, &mut wire);
        crate::wire::encode_varint(7, &mut wire);

        let cfg = MetricTransformsConfig {
            enabled: true,
            rules: vec![
                MetricTransformRule::DropMetric {
                    match_name: "^drop_".to_owned(),
                },
                MetricTransformRule::RenameMetric {
                    match_name: "^$".to_owned(),
                    replacement: "unnamed_metric".to_owned(),
                },
                // Derive `region` (DynamicString) from `raw` (also overwrites duplicate `region`!)
                MetricTransformRule::RelabelReplace {
                    match_name: "^(chain_metric|ds_mixed)$".to_owned(),
                    source_key: "raw".to_owned(),
                    target_key: "region".to_owned(),
                    pattern: "^([a-z]+-[a-z]+-[0-9]+).$".to_owned(),
                    replacement: "$1".to_owned(),
                },
                // Read from DynamicString `region` in a second RelabelReplace (no-op same value on chain_metric)
                MetricTransformRule::RelabelReplace {
                    match_name: "^chain_metric$".to_owned(),
                    source_key: "region".to_owned(),
                    target_key: "region".to_owned(),
                    pattern: "^us-east-1$".to_owned(),
                    replacement: "us-east-1".to_owned(),
                },
                // RelabelAdd matching existing DynamicString value -> no-op check on DynamicString
                MetricTransformRule::RelabelAdd {
                    match_name: "^chain_metric$".to_owned(),
                    key: "region".to_owned(),
                    value: "us-east-1".to_owned(),
                },
                MetricTransformRule::Downsample {
                    match_name: "^ds_".to_owned(),
                    window_ms: 5_000,
                    aggregation: MetricDownsampleAgg::Avg,
                    max_series: 100,
                },
            ],
        };
        let eng = MetricTransformEngine::compile(&cfg).unwrap();
        let out = eng.process_otlp_metrics(&wire, 1_000).unwrap().unwrap();
        let decoded = ExportMetricsServiceRequest::decode(out.as_ref()).unwrap();
        // RM 0 was pruned; only RM 1 ("keep-svc") survived!
        assert_eq!(decoded.resource_metrics.len(), 1);
        assert_eq!(decoded.resource_metrics[0].scope_metrics.len(), 2);
        // ScopeMetrics 0 untouched
        assert_eq!(
            decoded.resource_metrics[0].scope_metrics[0].metrics[0].name,
            "steady_sum"
        );
        // ScopeMetrics 1 metrics
        let m_names: Vec<&str> = decoded.resource_metrics[0].scope_metrics[1]
            .metrics
            .iter()
            .map(|m| m.name.as_str())
            .collect();
        assert_eq!(
            m_names,
            vec![
                "no_data_metric",
                "unnamed_metric",
                "chain_metric",
                "ds_empty",
                "ds_mixed"
            ]
        );
        // Verify chain_metric dp0 deduplicated `region` to "us-east-1" and kept bytes_attr
        let Some(Data::Gauge(ref cg)) =
            decoded.resource_metrics[0].scope_metrics[1].metrics[2].data
        else {
            unreachable!();
        };
        assert_eq!(
            cg.data_points[0]
                .attributes
                .iter()
                .filter(|kv| kv.key == "region")
                .count(),
            1
        );
        assert_eq!(
            attrs_as_map(&cg.data_points[0].attributes)
                .get("region")
                .map(String::as_str),
            Some("us-east-1")
        );

        // Also ingest a second service ("svc-b") into Downsample and flush both services at once!
        req.resource_metrics = vec![ResourceMetrics {
            resource: Some(Resource {
                attributes: vec![kv_str("service.name", "svc-b")],
                ..Default::default()
            }),
            scope_metrics: vec![ScopeMetrics {
                metrics: vec![gauge_metric(
                    "ds_cpu",
                    vec![dp_double(vec![kv_str("core", "0")], 800, 0.5)],
                )],
                ..Default::default()
            }],
            ..Default::default()
        }];
        assert!(
            eng.process_otlp_metrics(&req.encode_to_vec(), 1_000)
                .unwrap()
                .is_none()
        );

        let flushed = eng.flush_downsample(10_000, false);
        // Two distinct services ("keep-svc" and "svc-b") -> 2 OTLP ExportMetricsServiceRequests!
        assert_eq!(flushed.len(), 2);
        let f0 = ExportMetricsServiceRequest::decode(flushed[0].as_ref()).unwrap();
        let f1 = ExportMetricsServiceRequest::decode(flushed[1].as_ref()).unwrap();
        assert_eq!(
            attrs_as_map(&f0.resource_metrics[0].resource.as_ref().unwrap().attributes)
                .get("service.name")
                .map(String::as_str),
            Some("keep-svc")
        );
        assert_eq!(
            attrs_as_map(&f1.resource_metrics[0].resource.as_ref().unwrap().attributes)
                .get("service.name")
                .map(String::as_str),
            Some("svc-b")
        );

        // Verify Pass 1 probes untouched Metric with `data: None` and untouched Sum with all rules
        let probe_only_req = build_request(
            "probe-svc",
            vec![
                Metric {
                    name: "probe_empty".to_owned(),
                    data: None,
                    ..Default::default()
                },
                sum_metric(
                    "probe_sum",
                    vec![dp_int(vec![kv_str("region", "us-east-1")], 10, 1)],
                ),
            ],
        );
        let probe_cfg = MetricTransformsConfig {
            enabled: true,
            rules: vec![
                MetricTransformRule::RelabelAdd {
                    match_name: "^probe_".to_owned(),
                    key: "region".to_owned(),
                    value: "us-east-1".to_owned(),
                },
                MetricTransformRule::RelabelDrop {
                    match_name: "^probe_".to_owned(),
                    keys: vec!["absent_key".to_owned()],
                },
                MetricTransformRule::RelabelReplace {
                    match_name: "^probe_".to_owned(),
                    source_key: "absent_key".to_owned(),
                    target_key: String::new(),
                    pattern: ".*".to_owned(),
                    replacement: "x".to_owned(),
                },
                MetricTransformRule::Downsample {
                    match_name: "^probe_empty$".to_owned(),
                    window_ms: 1_000,
                    aggregation: MetricDownsampleAgg::Avg,
                    max_series: 10,
                },
            ],
        };
        let probe_eng = MetricTransformEngine::compile(&probe_cfg).unwrap();
        let probe_wire = probe_only_req.encode_to_vec();
        let probe_out = probe_eng
            .process_otlp_metrics(&probe_wire, 100)
            .unwrap()
            .unwrap();
        assert!(matches!(probe_out, Cow::Borrowed(_)));

        // Direct depth guards on probe/rewrite internals
        let mut pstats = ProbeStats::default();
        let mut bc = BatchCounters::default();
        assert_eq!(
            probe_eng.probe_resource_metrics(&[], MAX_WIRE_DEPTH, &mut pstats),
            Err(WireError::MaxDepthExceeded)
        );
        assert_eq!(
            probe_eng.probe_scope_metrics(&[], MAX_WIRE_DEPTH, &mut pstats),
            Err(WireError::MaxDepthExceeded)
        );
        assert_eq!(
            probe_eng.probe_metric(&[], MAX_WIRE_DEPTH, &mut pstats),
            Err(WireError::MaxDepthExceeded)
        );
        assert!(matches!(
            probe_eng.rewrite_resource_metrics(&[], MAX_WIRE_DEPTH, 0, &mut bc),
            Err(WireError::MaxDepthExceeded)
        ));
        assert!(matches!(
            probe_eng.rewrite_scope_metrics(&[], MAX_WIRE_DEPTH, &[], 0, &mut bc),
            Err(WireError::MaxDepthExceeded)
        ));
        assert!(matches!(
            probe_eng.rewrite_metric(&[], MAX_WIRE_DEPTH, &[], 0, &mut bc),
            Err(WireError::MaxDepthExceeded)
        ));
        assert!(matches!(
            probe_eng.rewrite_datapoint_container(&[], 7, &[], MAX_WIRE_DEPTH, &mut bc),
            Err(WireError::MaxDepthExceeded)
        ));
        assert!(matches!(
            probe_eng.apply_relabel_rules(&[], 7, &[], MAX_WIRE_DEPTH),
            Err(WireError::MaxDepthExceeded)
        ));
    }
}
