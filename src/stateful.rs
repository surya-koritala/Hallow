//! Bounded stateful streaming pipeline operators (`WindowAggregator`, `SessionCorrelator`)
//! and pure-safe `ClickHouse` native `RowBinary` wire encoder/decoder (`#![forbid(unsafe_code)]`).
//!
//! All state tables enforce strict memory bounds (`max_groups` with `__overflow__` rollover,
//! deterministic `Algorithm R` reservoir sampling capped at `max_samples_per_group`, and
//! `max_sessions` with `LRU` eviction and `TTL` expiry).

#![forbid(unsafe_code)]

use crate::destinations::{ExtractedLog, push_json_str};
use crate::tape::{EventTape, FieldValue};
use crate::wire::{append_len_field, encode_varint};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Synthetic dimension value used when distinct group keys exceed `max_groups`.
pub const OVERFLOW_GROUP: &str = "__overflow__";
/// Default deterministic reservoir size per `(window, group)` bucket.
pub const DEFAULT_MAX_SAMPLES_PER_GROUP: usize = 256;
/// Default maximum distinct groups retained per tumbling window.
pub const DEFAULT_MAX_GROUPS: usize = 1024;
/// Maximum number of merged fields copied into a single correlated session.
pub const MAX_MERGED_FIELDS_PER_SESSION: usize = 32;

const WIRE_I64: u8 = 1;
const RESERVOIR_SEED: u64 = 0xD1B5_4A32_D192_ED03;

// ============================================================================
// 1. Tumbling Window Aggregator (`TransformStep::WindowAggregate`)
// ============================================================================

/// Configuration for a bounded tumbling-window aggregator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WindowAggregateSpec {
    pub name: String,
    pub window_ms: u64,
    pub value_field: String,
    pub group_by: Vec<String>,
    pub max_groups: usize,
    pub max_samples_per_group: usize,
}

impl Default for WindowAggregateSpec {
    fn default() -> Self {
        Self {
            name: String::new(),
            window_ms: 60_000,
            value_field: String::new(),
            group_by: Vec::new(),
            max_groups: DEFAULT_MAX_GROUPS,
            max_samples_per_group: DEFAULT_MAX_SAMPLES_PER_GROUP,
        }
    }
}

/// Completed summary emitted when a tumbling window flushes.
#[derive(Debug, Clone, PartialEq)]
pub struct WindowSummary {
    pub name: String,
    pub window_start_ms: u64,
    pub window_end_ms: u64,
    pub group_key: Vec<(String, String)>,
    pub count: u64,
    pub sum: f64,
    pub min: f64,
    pub max: f64,
    pub avg: f64,
    pub p50: f64,
    pub p95: f64,
    pub p99: f64,
}

impl WindowSummary {
    /// Serialize this summary as a compact JSON object.
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(192);
        out.push_str("{\"name\":");
        push_json_str(&mut out, &self.name);
        let _ = write!(
            out,
            ",\"window_start_ms\":{},\"window_end_ms\":{},\"group\":{{",
            self.window_start_ms, self.window_end_ms
        );
        for (idx, (k, v)) in self.group_key.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            push_json_str(&mut out, k);
            out.push(':');
            push_json_str(&mut out, v);
        }
        let _ = write!(out, "}},\"count\":{},\"sum\":", self.count);
        push_json_f64(&mut out, self.sum);
        out.push_str(",\"min\":");
        push_json_f64(&mut out, self.min);
        out.push_str(",\"max\":");
        push_json_f64(&mut out, self.max);
        out.push_str(",\"avg\":");
        push_json_f64(&mut out, self.avg);
        out.push_str(",\"p50\":");
        push_json_f64(&mut out, self.p50);
        out.push_str(",\"p95\":");
        push_json_f64(&mut out, self.p95);
        out.push_str(",\"p99\":");
        push_json_f64(&mut out, self.p99);
        out.push('}');
        out
    }
}

#[derive(Debug, Clone)]
struct GroupAccumulator {
    count: u64,
    sum: f64,
    min: f64,
    max: f64,
    samples: Vec<f64>,
    rng_state: u64,
}

impl GroupAccumulator {
    fn new(seed: u64, max_samples: usize) -> Self {
        Self {
            count: 0,
            sum: 0.0,
            min: f64::INFINITY,
            max: f64::NEG_INFINITY,
            samples: Vec::with_capacity(max_samples.min(64)),
            rng_state: if seed == 0 { RESERVOIR_SEED } else { seed },
        }
    }

    fn record(&mut self, value: f64, max_samples: usize) {
        self.count = self.count.saturating_add(1);
        self.sum += value;
        if value < self.min {
            self.min = value;
        }
        if value > self.max {
            self.max = value;
        }
        // Algorithm R deterministic bounded reservoir sampling.
        if self.samples.len() < max_samples {
            self.samples.push(value);
        } else if max_samples > 0 {
            let draw = xorshift64(&mut self.rng_state) % self.count;
            if let Ok(slot) = usize::try_from(draw)
                && let Some(entry) = self.samples.get_mut(slot)
            {
                *entry = value;
            }
        }
    }

    fn finalize(
        mut self,
        name: &str,
        window_start_ms: u64,
        window_end_ms: u64,
        group_key: Vec<(String, String)>,
    ) -> WindowSummary {
        let (min, max, avg) = if self.count == 0 {
            (0.0, 0.0, 0.0)
        } else {
            #[allow(clippy::cast_precision_loss)]
            let denom = self.count as f64;
            (self.min, self.max, self.sum / denom)
        };
        self.samples.sort_by(f64::total_cmp);
        let p50 = compute_quantile(&self.samples, 0.50);
        let p95 = compute_quantile(&self.samples, 0.95);
        let p99 = compute_quantile(&self.samples, 0.99);
        WindowSummary {
            name: name.to_owned(),
            window_start_ms,
            window_end_ms,
            group_key,
            count: self.count,
            sum: self.sum,
            min,
            max,
            avg,
            p50,
            p95,
            p99,
        }
    }
}

#[derive(Debug, Clone)]
struct WindowBucket {
    window_end_ms: u64,
    groups: BTreeMap<Vec<(String, String)>, GroupAccumulator>,
    overflow: Option<GroupAccumulator>,
}

/// Strictly bounded tumbling-window aggregator computing `count`, `sum`, `min`, `max`, `avg`,
/// and reservoir-sampled `p50` / `p95` / `p99` quantiles.
#[derive(Debug, Clone)]
pub struct WindowAggregator {
    spec: WindowAggregateSpec,
    windows: BTreeMap<u64, WindowBucket>,
}

impl WindowAggregator {
    /// Create a new aggregator enforcing non-zero `window_ms` and reservoir cap (default 256).
    pub fn new(mut spec: WindowAggregateSpec) -> Self {
        if spec.window_ms == 0 {
            spec.window_ms = 1;
        }
        if spec.max_samples_per_group == 0 {
            spec.max_samples_per_group = DEFAULT_MAX_SAMPLES_PER_GROUP;
        }
        Self {
            spec,
            windows: BTreeMap::new(),
        }
    }

    /// Record a single event from `tape` into the tumbling window containing `now_ms`.
    ///
    /// Events that are missing, dropped, or lack a finite numeric `value_field` are ignored.
    /// When distinct groups in a window reach `max_groups`, excess groups roll into
    /// [`OVERFLOW_GROUP`] (`"__overflow__"`).
    pub fn record_event(&mut self, tape: &EventTape, event_idx: usize, now_ms: u64) {
        self.record_masked(tape, event_idx, now_ms, &mut |_, value| value);
    }

    /// [`Self::record_event`], with `mask` for the name and value of each group.
    pub(crate) fn record_masked(
        &mut self,
        tape: &EventTape,
        event_idx: usize,
        now_ms: u64,
        mask: &mut dyn FnMut(&str, String) -> String,
    ) {
        let Some(ev) = tape.event(event_idx) else {
            return;
        };
        if ev.dropped {
            return;
        }
        let Some(value) = self.extract_value(tape, event_idx) else {
            return;
        };

        let window_start_ms = (now_ms / self.spec.window_ms) * self.spec.window_ms;
        let window_end_ms = window_start_ms.saturating_add(self.spec.window_ms);
        let group_key = self.extract_group_key(tape, event_idx, ev.service, ev.severity, mask);
        let max_samples = self.spec.max_samples_per_group;
        let max_groups = self.spec.max_groups;

        let bucket = self
            .windows
            .entry(window_start_ms)
            .or_insert_with(|| WindowBucket {
                window_end_ms,
                groups: BTreeMap::new(),
                overflow: None,
            });

        if let Some(acc) = bucket.groups.get_mut(&group_key) {
            acc.record(value, max_samples);
        } else if bucket.groups.len() < max_groups {
            let seed = hash_group_seed(window_start_ms, &group_key);
            let mut acc = GroupAccumulator::new(seed, max_samples);
            acc.record(value, max_samples);
            bucket.groups.insert(group_key, acc);
        } else {
            let acc = bucket
                .overflow
                .get_or_insert_with(|| GroupAccumulator::new(RESERVOIR_SEED, max_samples));
            acc.record(value, max_samples);
        }
    }

    /// Flush all completed windows where `window_end_ms <= now_ms` in chronological order.
    pub fn flush_ready(&mut self, now_ms: u64) -> Vec<WindowSummary> {
        let ready_keys: Vec<u64> = self
            .windows
            .iter()
            .filter_map(|(&start, bucket)| (bucket.window_end_ms <= now_ms).then_some(start))
            .collect();
        let mut out = Vec::new();
        for start in ready_keys {
            if let Some(bucket) = self.windows.remove(&start) {
                self.drain_bucket(start, bucket, &mut out);
            }
        }
        out
    }

    /// Flush all buffered windows regardless of completion timestamp (for preview or drain).
    pub fn flush_all(&mut self) -> Vec<WindowSummary> {
        let windows = std::mem::take(&mut self.windows);
        let mut out = Vec::new();
        for (start, bucket) in windows {
            self.drain_bucket(start, bucket, &mut out);
        }
        out
    }

    /// Encode `count`, `sum`, `avg`, `p95`, and `p99` gauges for `summaries` into an `OTLP`
    /// `ExportMetricsServiceRequest` protobuf payload. Returns `None` when `summaries` is empty.
    pub fn summaries_to_otlp_metrics(summaries: &[WindowSummary]) -> Option<Vec<u8>> {
        if summaries.is_empty() {
            return None;
        }

        // Group datapoints deterministically by metric name so each metric appears once.
        let mut metric_dps: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let mut dp_buf = Vec::with_capacity(160);
        let mut any_buf = Vec::with_capacity(64);
        let mut kv_buf = Vec::with_capacity(96);

        for summary in summaries {
            let prefix = if summary.name.is_empty() {
                "hallow_window"
            } else {
                summary.name.as_str()
            };
            let start_ns = summary.window_start_ms.saturating_mul(1_000_000);
            let end_ns = summary.window_end_ms.saturating_mul(1_000_000);
            #[allow(clippy::cast_precision_loss)]
            let count_f64 = summary.count as f64;
            let series = [
                ("count", count_f64),
                ("sum", summary.sum),
                ("avg", summary.avg),
                ("p95", summary.p95),
                ("p99", summary.p99),
            ];

            for (suffix, val) in series {
                dp_buf.clear();
                for (k, v) in &summary.group_key {
                    append_otlp_kv_string(
                        7,
                        k.as_bytes(),
                        v.as_bytes(),
                        &mut any_buf,
                        &mut kv_buf,
                        &mut dp_buf,
                    );
                }
                append_fixed64_field(2, start_ns, &mut dp_buf);
                append_fixed64_field(3, end_ns, &mut dp_buf);
                let safe_val = if val.is_finite() { val } else { 0.0 };
                append_fixed64_field(4, safe_val.to_bits(), &mut dp_buf);

                let metric_name = format!("{prefix}_{suffix}");
                let entry = metric_dps.entry(metric_name).or_default();
                append_len_field(1, &dp_buf, entry);
            }
        }

        let mut scope = Vec::with_capacity(24);
        append_len_field(1, b"hallow.stateful", &mut scope);

        let mut scope_metrics = Vec::with_capacity(metric_dps.len() * 128 + 32);
        append_len_field(1, &scope, &mut scope_metrics);

        let mut gauge_msg = Vec::new();
        let mut metric_msg = Vec::new();
        for (name, dps_bytes) in metric_dps {
            gauge_msg.clear();
            gauge_msg.extend_from_slice(&dps_bytes);
            metric_msg.clear();
            append_len_field(1, name.as_bytes(), &mut metric_msg);
            // Metric.gauge is field 5.
            append_len_field(5, &gauge_msg, &mut metric_msg);
            append_len_field(2, &metric_msg, &mut scope_metrics);
        }

        let mut resource = Vec::with_capacity(48);
        append_otlp_kv_string(
            1,
            b"service.name",
            b"hallow",
            &mut any_buf,
            &mut kv_buf,
            &mut resource,
        );

        let mut resource_metrics = Vec::with_capacity(resource.len() + scope_metrics.len() + 16);
        append_len_field(1, &resource, &mut resource_metrics);
        append_len_field(2, &scope_metrics, &mut resource_metrics);

        let mut request = Vec::with_capacity(resource_metrics.len() + 8);
        append_len_field(1, &resource_metrics, &mut request);
        Some(request)
    }

    fn drain_bucket(&self, start_ms: u64, bucket: WindowBucket, out: &mut Vec<WindowSummary>) {
        let end_ms = bucket.window_end_ms;
        for (group_key, acc) in bucket.groups {
            out.push(acc.finalize(&self.spec.name, start_ms, end_ms, group_key));
        }
        if let Some(overflow_acc) = bucket.overflow {
            let overflow_key = if self.spec.group_by.is_empty() {
                vec![(OVERFLOW_GROUP.to_owned(), OVERFLOW_GROUP.to_owned())]
            } else {
                self.spec
                    .group_by
                    .iter()
                    .map(|k| (k.clone(), OVERFLOW_GROUP.to_owned()))
                    .collect()
            };
            out.push(overflow_acc.finalize(&self.spec.name, start_ms, end_ms, overflow_key));
        }
    }

    fn extract_value(&self, tape: &EventTape, event_idx: usize) -> Option<f64> {
        if self.spec.value_field.is_empty() {
            return Some(1.0);
        }
        match tape.get_field(event_idx, self.spec.value_field.as_bytes())? {
            FieldValue::Float(v) => v.is_finite().then_some(v),
            #[allow(clippy::cast_precision_loss)]
            FieldValue::Int(i) => Some(i as f64),
            FieldValue::Str(r) => {
                let s = std::str::from_utf8(tape.slice(r)).ok()?.trim();
                let v = s.parse::<f64>().ok()?;
                v.is_finite().then_some(v)
            }
            FieldValue::Json(_) | FieldValue::Bool(_) | FieldValue::Null => None,
        }
    }

    fn extract_group_key(
        &self,
        tape: &EventTape,
        event_idx: usize,
        service: crate::tape::ByteRange,
        severity: u8,
        mask: &mut dyn FnMut(&str, String) -> String,
    ) -> Vec<(String, String)> {
        self.spec
            .group_by
            .iter()
            .map(|dim| {
                let value = tape
                    .get_field(event_idx, dim.as_bytes())
                    .and_then(|fv| field_value_to_string(tape, fv))
                    .unwrap_or_else(|| {
                        if (dim == "service" || dim == "service.name") && !service.is_empty() {
                            String::from_utf8_lossy(tape.slice(service)).into_owned()
                        } else if dim == "severity" {
                            severity.to_string()
                        } else {
                            String::new()
                        }
                    });
                (dim.clone(), mask(dim, value))
            })
            .collect()
    }
}

// ============================================================================
// 2. Bounded Session Correlator (`TransformStep::Correlate`)
// ============================================================================

/// Configuration for a bounded stateful session correlator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CorrelateSpec {
    pub key_field: String,
    pub window_ms: u64,
    pub max_sessions: usize,
    pub max_events_per_session: usize,
    pub end_field: String,
    pub end_value: String,
}

impl Default for CorrelateSpec {
    fn default() -> Self {
        Self {
            key_field: String::new(),
            window_ms: 30_000,
            max_sessions: 4096,
            max_events_per_session: 64,
            end_field: String::new(),
            end_value: String::new(),
        }
    }
}

/// Aggregated state emitted when a correlated session completes, expires, or is evicted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorrelatedSession {
    pub key: String,
    pub first_ts_ns: u64,
    pub last_ts_ns: u64,
    pub duration_ms: u64,
    pub event_count: u64,
    pub max_severity: u8,
    pub services: Vec<String>,
    pub merged_fields: BTreeMap<String, String>,
    pub completed_by_end_marker: bool,
}

impl CorrelatedSession {
    /// Serialize this correlated session as a compact JSON object.
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(256);
        out.push_str("{\"key\":");
        push_json_str(&mut out, &self.key);
        let _ = write!(
            out,
            ",\"first_ts_ns\":{},\"last_ts_ns\":{},\"duration_ms\":{},\"event_count\":{},\"max_severity\":{},\"services\":[",
            self.first_ts_ns,
            self.last_ts_ns,
            self.duration_ms,
            self.event_count,
            self.max_severity
        );
        for (idx, svc) in self.services.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            push_json_str(&mut out, svc);
        }
        out.push_str("],\"merged_fields\":{");
        for (idx, (k, v)) in self.merged_fields.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            push_json_str(&mut out, k);
            out.push(':');
            push_json_str(&mut out, v);
        }
        let _ = write!(
            out,
            "}},\"completed_by_end_marker\":{}}}",
            self.completed_by_end_marker
        );
        out
    }
}

/// Where a session goes on when it ends without a last log: in the route of its logs, after the step
/// that collected them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct AfterStep {
    pub route_idx: usize,
    pub op_idx: usize,
    pub is_copy: bool,
}

/// Which sessions end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ending {
    /// Those that made room for others.
    Evicted,
    /// Those too that got nothing for `window_ms`.
    Expired,
    All,
}

#[derive(Debug, Clone)]
struct ActiveSession {
    session: CorrelatedSession,
    last_seen_ms: u64,
    last_seq: u64,
}

/// Strictly bounded multi-event session correlator with `LRU` eviction and `TTL` expiration.
#[derive(Debug, Clone)]
pub struct SessionCorrelator {
    spec: CorrelateSpec,
    /// By the route of their logs, which may go through the same step in more than one.
    sessions: BTreeMap<(AfterStep, String), ActiveSession>,
    /// Those that made room for others.
    evicted: Vec<(AfterStep, CorrelatedSession)>,
    seq: u64,
}

impl SessionCorrelator {
    /// Create a new correlator with non-zero `max_sessions` and `max_events_per_session` bounds.
    pub fn new(mut spec: CorrelateSpec) -> Self {
        if spec.max_sessions == 0 {
            spec.max_sessions = 1;
        }
        if spec.max_events_per_session == 0 {
            spec.max_events_per_session = 1;
        }
        Self {
            spec,
            sessions: BTreeMap::new(),
            evicted: Vec::new(),
            seq: 0,
        }
    }

    /// Number of currently open in-flight sessions.
    pub fn active_len(&self) -> usize {
        self.sessions.len()
    }

    /// Ingest one event from `tape` into its session keyed by `spec.key_field`.
    ///
    /// Returns a completed session immediately when `end_field == end_value` or
    /// `event_count >= max_events_per_session`. A new open session while at `max_sessions` takes
    /// the place of the one without logs for the longest time, which has nothing to do with this
    /// event and comes with the next [`Self::flush_expired`].
    pub fn ingest_event(
        &mut self,
        tape: &EventTape,
        event_idx: usize,
        now_ms: u64,
    ) -> Option<CorrelatedSession> {
        self.ingest_at(tape, event_idx, now_ms, AfterStep::default())
    }

    pub(crate) fn ingest_at(
        &mut self,
        tape: &EventTape,
        event_idx: usize,
        now_ms: u64,
        after: AfterStep,
    ) -> Option<CorrelatedSession> {
        let ev = tape.event(event_idx)?;
        if ev.dropped || self.spec.key_field.is_empty() {
            return None;
        }
        let key = tape
            .get_field(event_idx, self.spec.key_field.as_bytes())
            .and_then(|fv| field_value_to_string(tape, fv))
            .filter(|k| !k.is_empty())?;

        let end_matched = self.matches_end_marker(tape, event_idx);
        let max_events = u64::try_from(self.spec.max_events_per_session).unwrap_or(u64::MAX);
        let ev_ts_ns = if ev.timestamp_ns > 0 {
            ev.timestamp_ns
        } else {
            now_ms.saturating_mul(1_000_000)
        };
        let service = (!ev.service.is_empty())
            .then(|| String::from_utf8_lossy(tape.slice(ev.service)).into_owned());

        let id = (after, key.clone());
        // Fast path: brand-new session that completes immediately does not evict live sessions.
        if !self.sessions.contains_key(&id) && (end_matched || max_events <= 1) {
            let mut session = CorrelatedSession {
                key,
                first_ts_ns: ev_ts_ns,
                last_ts_ns: ev_ts_ns,
                duration_ms: 0,
                event_count: 1,
                max_severity: ev.severity,
                services: Vec::new(),
                merged_fields: BTreeMap::new(),
                completed_by_end_marker: end_matched,
            };
            if let Some(svc) = service {
                session.services.push(svc);
            }
            merge_event_fields(&mut session.merged_fields, tape, event_idx);
            return Some(session);
        }

        if !self.sessions.contains_key(&id) && self.sessions.len() >= self.spec.max_sessions {
            self.evict_lru();
        }

        self.seq = self.seq.saturating_add(1);
        let seq = self.seq;

        let entry = self
            .sessions
            .entry(id.clone())
            .or_insert_with(|| ActiveSession {
                session: CorrelatedSession {
                    key,
                    first_ts_ns: ev_ts_ns,
                    last_ts_ns: ev_ts_ns,
                    duration_ms: 0,
                    event_count: 0,
                    max_severity: 0,
                    services: Vec::new(),
                    merged_fields: BTreeMap::new(),
                    completed_by_end_marker: false,
                },
                last_seen_ms: now_ms,
                last_seq: seq,
            });

        let session = &mut entry.session;
        if session.event_count == 0 {
            session.first_ts_ns = ev_ts_ns;
            session.last_ts_ns = ev_ts_ns;
        } else {
            session.first_ts_ns = session.first_ts_ns.min(ev_ts_ns);
            session.last_ts_ns = session.last_ts_ns.max(ev_ts_ns);
        }
        session.duration_ms = session.last_ts_ns.saturating_sub(session.first_ts_ns) / 1_000_000;
        session.event_count = session.event_count.saturating_add(1);
        session.max_severity = session.max_severity.max(ev.severity);
        entry.last_seen_ms = now_ms;
        entry.last_seq = seq;

        if let Some(svc) = service
            && !session.services.contains(&svc)
        {
            session.services.push(svc);
        }
        merge_event_fields(&mut session.merged_fields, tape, event_idx);

        if end_matched || session.event_count >= max_events {
            let mut completed = self.sessions.remove(&id)?.session;
            completed.completed_by_end_marker = end_matched;
            return Some(completed);
        }
        None
    }

    /// Evict and return all sessions where `now_ms.saturating_sub(last_seen_ms) >= window_ms`, and
    /// those that had to make room.
    pub fn flush_expired(&mut self, now_ms: u64) -> Vec<CorrelatedSession> {
        let ended = self.end(Ending::Expired, now_ms).into_iter();
        ended.map(|(_, session)| session).collect()
    }

    /// Drain all remaining active sessions ordered from oldest to newest activity.
    pub fn flush_all(&mut self) -> Vec<CorrelatedSession> {
        let ended = self.end(Ending::All, 0).into_iter();
        ended.map(|(_, session)| session).collect()
    }

    /// The sessions that end, from oldest to newest activity.
    pub(crate) fn end(
        &mut self,
        ending: Ending,
        now_ms: u64,
    ) -> Vec<(AfterStep, CorrelatedSession)> {
        let mut ended = std::mem::take(&mut self.evicted);
        if ending == Ending::Evicted {
            return ended;
        }
        let window_ms = self.spec.window_ms;
        let ends = |entry: &ActiveSession| {
            ending == Ending::All || now_ms.saturating_sub(entry.last_seen_ms) >= window_ms
        };
        let mut drained = self
            .sessions
            .extract_if(.., |_, entry| ends(entry))
            .collect::<Vec<_>>();
        drained.sort_by_key(|(_, e)| (e.last_seen_ms, e.last_seq));
        ended.extend(
            drained
                .into_iter()
                .map(|((after, _), e)| (after, e.session)),
        );
        ended
    }

    /// Write merged session fields and canonical `correlation.*` metadata onto `event_idx`.
    pub fn write_session_to_tape(
        session: &CorrelatedSession,
        tape: &mut EventTape,
        event_idx: usize,
    ) {
        if tape.event(event_idx).is_none() {
            return;
        }
        // Write merged fields first so canonical correlation.* metadata cannot be overwritten.
        for (k, v) in &session.merged_fields {
            tape.set_str(event_idx, k.as_bytes(), v.as_bytes());
        }
        tape.set_str(event_idx, b"correlation.key", session.key.as_bytes());
        tape.set_field(
            event_idx,
            b"correlation.event_count",
            FieldValue::Int(i64::try_from(session.event_count).unwrap_or(i64::MAX)),
        );
        tape.set_field(
            event_idx,
            b"correlation.duration_ms",
            FieldValue::Int(i64::try_from(session.duration_ms).unwrap_or(i64::MAX)),
        );
        tape.set_field(
            event_idx,
            b"correlation.max_severity",
            FieldValue::Int(i64::from(session.max_severity)),
        );
        tape.set_field(
            event_idx,
            b"correlation.completed",
            FieldValue::Bool(session.completed_by_end_marker),
        );
    }

    fn matches_end_marker(&self, tape: &EventTape, event_idx: usize) -> bool {
        if self.spec.end_field.is_empty() {
            return false;
        }
        tape.get_field(event_idx, self.spec.end_field.as_bytes())
            .and_then(|fv| field_value_to_string(tape, fv))
            .is_some_and(|v| v == self.spec.end_value)
    }

    fn evict_lru(&mut self) {
        let oldest = self
            .sessions
            .iter()
            .min_by_key(|(_, entry)| (entry.last_seen_ms, entry.last_seq))
            .map(|(id, _)| id.clone());
        if let Some(((after, _), entry)) = oldest.and_then(|id| self.sessions.remove_entry(&id)) {
            self.evicted.push((after, entry.session));
        }
    }
}

fn merge_event_fields(merged: &mut BTreeMap<String, String>, tape: &EventTape, event_idx: usize) {
    for (k_bytes, fv) in tape.iter_fields(event_idx) {
        let Some(val) = field_value_to_string(tape, fv) else {
            continue;
        };
        let key = String::from_utf8_lossy(k_bytes);
        if let Some(existing) = merged.get_mut(key.as_ref()) {
            *existing = val;
        } else if merged.len() < MAX_MERGED_FIELDS_PER_SESSION {
            merged.insert(key.into_owned(), val);
        }
    }
}

// ============================================================================
// 3. ClickHouse Native `RowBinary` Wire Codec
// ============================================================================

/// Encode `logs` into `ClickHouse` native `RowBinary` format matching Hallow's schema:
/// `(timestamp_ns UInt64, severity_num UInt8, severity String, service String, body String)`.
///
/// Integers use little-endian byte order and strings are prefixed with unsigned `LEB128` byte
/// lengths per the `ClickHouse` `RowBinary` specification.
pub fn encode_clickhouse_row_binary(logs: &[ExtractedLog]) -> Vec<u8> {
    let est_bytes: usize = logs
        .iter()
        .map(|l| 12 + l.severity_text.len() + l.service_name.len() + l.body.len() + l.fields.len())
        .sum();
    let mut out = Vec::with_capacity(est_bytes);
    for log in logs {
        out.extend_from_slice(&log.timestamp_ns.to_le_bytes());
        out.push(log.severity_number);
        encode_ch_string(&log.severity_text, &mut out);
        encode_ch_string(&log.service_name, &mut out);
        encode_ch_string(&log.body, &mut out);
        out.extend_from_slice(&log.fields);
    }
    out
}

/// Decode `ClickHouse` native `RowBinary` bytes produced by [`encode_clickhouse_row_binary`].
///
/// # Errors
/// Returns a descriptive error string when the payload is truncated, contains an overflowing
/// `LEB128` length prefix, or holds invalid UTF-8 bytes in any `String` column.
pub fn decode_clickhouse_row_binary(raw: &[u8]) -> Result<Vec<ExtractedLog>, String> {
    let mut rows = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let ts_end = pos
            .checked_add(8)
            .ok_or_else(|| "RowBinary offset overflow reading timestamp_ns".to_owned())?;
        let ts_bytes = raw
            .get(pos..ts_end)
            .ok_or_else(|| "truncated RowBinary row: missing timestamp_ns".to_owned())?;
        let mut ts_arr = [0u8; 8];
        ts_arr.copy_from_slice(ts_bytes);
        let timestamp_ns = u64::from_le_bytes(ts_arr);
        pos = ts_end;

        let severity_number = *raw
            .get(pos)
            .ok_or_else(|| "truncated RowBinary row: missing severity_num".to_owned())?;
        pos += 1;

        let severity_text = decode_ch_string(raw, &mut pos, "severity")?;
        let service_name = decode_ch_string(raw, &mut pos, "service")?;
        let body = decode_ch_string(raw, &mut pos, "body")?;

        rows.push(ExtractedLog {
            timestamp_ns,
            severity_number,
            severity_text,
            service_name,
            body,
            ..ExtractedLog::default()
        });
    }
    Ok(rows)
}

/// The names and texts of a `RowBinary` `Map(String, String)`.
pub(crate) fn decode_ch_map(raw: &[u8]) -> Result<Vec<(String, String)>, String> {
    let mut pos = 0;
    let count = read_ch_leb128(raw, &mut pos, "map")?;
    (0..count)
        .map(|_| {
            let name = decode_ch_string(raw, &mut pos, "map")?;
            Ok((name, decode_ch_string(raw, &mut pos, "map")?))
        })
        .collect()
}

#[inline]
pub(crate) fn encode_ch_string(s: &str, out: &mut Vec<u8>) {
    encode_varint(s.len() as u64, out);
    out.extend_from_slice(s.as_bytes());
}

fn decode_ch_string(raw: &[u8], pos: &mut usize, col: &str) -> Result<String, String> {
    let len_u64 = read_ch_leb128(raw, pos, col)?;
    let len = usize::try_from(len_u64)
        .map_err(|_| format!("RowBinary string length overflow in column {col}"))?;
    let end = pos
        .checked_add(len)
        .ok_or_else(|| format!("RowBinary offset overflow in column {col}"))?;
    let slice = raw
        .get(*pos..end)
        .ok_or_else(|| format!("truncated RowBinary string in column {col}"))?;
    *pos = end;
    std::str::from_utf8(slice)
        .map(str::to_owned)
        .map_err(|e| format!("invalid UTF-8 in RowBinary column {col}: {e}"))
}

fn read_ch_leb128(raw: &[u8], pos: &mut usize, col: &str) -> Result<u64, String> {
    let mut value = 0u64;
    let mut shift = 0u32;
    for i in 0..10 {
        let &byte = raw
            .get(*pos)
            .ok_or_else(|| format!("truncated RowBinary LEB128 length in column {col}"))?;
        *pos += 1;
        if i == 9 && byte > 0x01 {
            return Err(format!("RowBinary LEB128 overflow in column {col}"));
        }
        value |= u64::from(byte & 0x7F) << shift;
        if (byte & 0x80) == 0 {
            return Ok(value);
        }
        shift += 7;
    }
    Err(format!("RowBinary LEB128 overflow in column {col}"))
}

// ============================================================================
// Shared Helpers
// ============================================================================

#[inline]
const fn xorshift64(state: &mut u64) -> u64 {
    let mut x = *state;
    if x == 0 {
        x = RESERVOIR_SEED;
    }
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

fn hash_group_seed(window_start_ms: u64, group_key: &[(String, String)]) -> u64 {
    let mut h = 0xCBF2_9CE4_8422_2325u64 ^ window_start_ms;
    for (k, v) in group_key {
        for &b in k.as_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01B3);
        }
        h ^= 0x1F;
        for &b in v.as_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01B3);
        }
    }
    if h == 0 { RESERVOIR_SEED } else { h }
}

fn compute_quantile(sorted: &[f64], q: f64) -> f64 {
    let Some(&first) = sorted.first() else {
        return 0.0;
    };
    if sorted.len() == 1 {
        return first;
    }
    let last = sorted.len() - 1;
    #[allow(clippy::cast_precision_loss)]
    let pos = q.clamp(0.0, 1.0) * (last as f64);
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let lo = (pos.floor() as usize).min(last);
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let hi = (pos.ceil() as usize).min(last);
    #[allow(clippy::cast_precision_loss)]
    let frac = pos - (lo as f64);
    let lo_v = sorted.get(lo).copied().unwrap_or(first);
    let hi_v = sorted.get(hi).copied().unwrap_or(lo_v);
    lo_v + (hi_v - lo_v) * frac
}

fn field_value_to_string(tape: &EventTape, value: FieldValue) -> Option<String> {
    match value {
        FieldValue::Str(r) | FieldValue::Json(r) => {
            Some(String::from_utf8_lossy(tape.slice(r)).into_owned())
        }
        FieldValue::Int(i) => Some(i.to_string()),
        FieldValue::Float(f) => f.is_finite().then(|| f.to_string()),
        FieldValue::Bool(b) => Some(if b { "true" } else { "false" }.to_owned()),
        FieldValue::Null => None,
    }
}

fn push_json_f64(out: &mut String, value: f64) {
    if value.is_finite() {
        let normalized = if value.to_bits() == (-0.0f64).to_bits() {
            0.0
        } else {
            value
        };
        let _ = write!(out, "{normalized}");
    } else {
        out.push_str("0.0");
    }
}

#[inline]
fn append_fixed64_field(field_number: u32, val: u64, out: &mut Vec<u8>) {
    encode_varint((u64::from(field_number) << 3) | u64::from(WIRE_I64), out);
    out.extend_from_slice(&val.to_le_bytes());
}

fn append_otlp_kv_string(
    field_number: u32,
    key: &[u8],
    value: &[u8],
    any_buf: &mut Vec<u8>,
    kv_buf: &mut Vec<u8>,
    out: &mut Vec<u8>,
) {
    any_buf.clear();
    append_len_field(1, value, any_buf);
    kv_buf.clear();
    append_len_field(1, key, kv_buf);
    append_len_field(2, any_buf, kv_buf);
    append_len_field(field_number, kv_buf, out);
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::float_cmp
)]
mod tests {
    use super::*;
    use crate::tape::EventKind;
    use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
    use opentelemetry_proto::tonic::common::v1::any_value::Value as AnyVal;
    use opentelemetry_proto::tonic::metrics::v1::metric::Data;
    use opentelemetry_proto::tonic::metrics::v1::number_data_point::Value as NumVal;
    use prost::Message as _;

    fn push_test_event(
        tape: &mut EventTape,
        ts_ns: u64,
        severity: u8,
        service: &str,
        body: &str,
    ) -> usize {
        tape.push_event(
            EventKind::Log,
            ts_ns,
            severity,
            service.as_bytes(),
            body.as_bytes(),
        )
    }

    fn assert_logs_eq(actual: &[ExtractedLog], expected: &[ExtractedLog]) {
        assert_eq!(actual.len(), expected.len());
        for (a, e) in actual.iter().zip(expected.iter()) {
            assert_eq!(a.timestamp_ns, e.timestamp_ns);
            assert_eq!(a.severity_number, e.severity_number);
            assert_eq!(a.severity_text, e.severity_text);
            assert_eq!(a.service_name, e.service_name);
            assert_eq!(a.body, e.body);
        }
    }

    #[test]
    fn window_aggregator_tumbling_quantiles_and_json() {
        let spec = WindowAggregateSpec {
            name: "http_latency".to_owned(),
            window_ms: 1_000,
            value_field: "latency_ms".to_owned(),
            group_by: vec!["service".to_owned(), "status".to_owned()],
            max_groups: 8,
            max_samples_per_group: 256,
        };
        let mut agg = WindowAggregator::new(spec);
        let mut tape = EventTape::default();

        // Record 1..=100 in window [1000, 2000), mixing Float, Int, and Str numeric inputs.
        for v in 1u32..=100 {
            let idx = push_test_event(&mut tape, 1_500_000_000, 9, "checkout", "ok");
            match v % 3 {
                0 => {
                    tape.set_field(idx, b"latency_ms", FieldValue::Int(i64::from(v)));
                }
                1 => {
                    tape.set_field(idx, b"latency_ms", FieldValue::Float(f64::from(v)));
                }
                _ => {
                    tape.set_str(idx, b"latency_ms", v.to_string().as_bytes());
                }
            }
            tape.set_str(idx, b"status", b"200");
            agg.record_event(&tape, idx, 1_000 + u64::from(v * 9));
        }

        // Ignored records: missing index, dropped, NaN, Inf, non-numeric str, Bool, Null.
        agg.record_event(&tape, 9999, 1_100);
        let dropped = push_test_event(&mut tape, 1_500_000_000, 9, "checkout", "drop");
        tape.set_field(dropped, b"latency_ms", FieldValue::Float(42.0));
        tape.event_mut(dropped).unwrap().dropped = true;
        agg.record_event(&tape, dropped, 1_100);

        for bad_val in [
            FieldValue::Float(f64::NAN),
            FieldValue::Float(f64::INFINITY),
            FieldValue::Bool(true),
            FieldValue::Null,
        ] {
            let idx = push_test_event(&mut tape, 1_500_000_000, 9, "checkout", "bad");
            tape.set_field(idx, b"latency_ms", bad_val);
            agg.record_event(&tape, idx, 1_100);
        }
        let bad_str = push_test_event(&mut tape, 1_500_000_000, 9, "checkout", "bad_str");
        tape.set_str(bad_str, b"latency_ms", b"not-a-number");
        agg.record_event(&tape, bad_str, 1_100);

        // One event in next window [2000, 3000) should NOT flush at now_ms = 2000.
        let next_idx = push_test_event(&mut tape, 2_100_000_000, 17, "checkout", "slow");
        tape.set_field(next_idx, b"latency_ms", FieldValue::Float(500.0));
        tape.set_str(next_idx, b"status", b"500");
        agg.record_event(&tape, next_idx, 2_100);

        assert!(agg.flush_ready(1_999).is_empty());
        let ready = agg.flush_ready(2_000);
        assert_eq!(ready.len(), 1);
        let s = &ready[0];
        assert_eq!(s.name, "http_latency");
        assert_eq!(s.window_start_ms, 1_000);
        assert_eq!(s.window_end_ms, 2_000);
        assert_eq!(
            s.group_key,
            vec![
                ("service".to_owned(), "checkout".to_owned()),
                ("status".to_owned(), "200".to_owned())
            ]
        );
        assert_eq!(s.count, 100);
        assert!((s.sum - 5_050.0).abs() < 1e-9);
        assert!((s.min - 1.0).abs() < 1e-9);
        assert!((s.max - 100.0).abs() < 1e-9);
        assert!((s.avg - 50.5).abs() < 1e-9);
        assert!((s.p50 - 50.5).abs() < 1e-9);
        assert!((s.p95 - 95.05).abs() < 1e-9);
        assert!((s.p99 - 99.01).abs() < 1e-9);

        let json = s.to_json();
        assert!(json.contains("\"name\":\"http_latency\""));
        assert!(json.contains("\"group\":{\"service\":\"checkout\",\"status\":\"200\"}"));
        assert!(json.contains("\"count\":100"));
        assert!(json.contains("\"p95\":95.05"));

        // Non-finite formatting falls back to 0.0 safely.
        let mut nf = s.clone();
        nf.sum = f64::NAN;
        nf.avg = -0.0;
        let nf_json = nf.to_json();
        assert!(nf_json.contains("\"sum\":0.0"));
        assert!(nf_json.contains("\"avg\":0"));

        let remaining = agg.flush_all();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].window_start_ms, 2_000);
        assert_eq!(remaining[0].p50, 500.0);
        assert_eq!(remaining[0].p99, 500.0);
        assert!(agg.flush_all().is_empty());
    }

    #[test]
    fn window_aggregator_overflow_cap_reservoir_and_defaults() {
        // Test zero window_ms / zero max_samples_per_group defaults + Algorithm R reservoir cap.
        let spec = WindowAggregateSpec {
            name: String::new(),
            window_ms: 0,
            value_field: String::new(),
            group_by: vec!["route".to_owned(), "severity".to_owned()],
            max_groups: 2,
            max_samples_per_group: 0,
        };
        let mut agg = WindowAggregator::new(spec);
        let mut tape = EventTape::default();

        for i in 0..400u64 {
            let route = match i % 5 {
                0 => "/a",
                1 => "/b",
                2 => "/c",
                3 => "/d",
                _ => "/e",
            };
            let idx = push_test_event(&mut tape, 100, 13, "api", "req");
            tape.set_str(idx, b"route", route.as_bytes());
            agg.record_event(&tape, idx, 50);
        }

        // Also test default fallback for missing arbitrary dim and empty group_by overflow.
        let missing_dim = push_test_event(&mut tape, 100, 13, "api", "req");
        agg.record_event(&tape, missing_dim, 50);

        let summaries = agg.flush_all();
        // 2 normal groups + 1 overflow group.
        assert_eq!(summaries.len(), 3);
        let overflow = summaries
            .iter()
            .find(|s| s.group_key.iter().any(|(_, v)| v == OVERFLOW_GROUP))
            .unwrap();
        assert_eq!(overflow.count, 241); // 3 * 80 + 1 missing_dim
        assert_eq!(overflow.sum, 241.0);
        assert_eq!(overflow.avg, 1.0);

        // Verify deterministic Algorithm R reservoir works when samples exceed custom small cap.
        let rspec = WindowAggregateSpec {
            name: "res".to_owned(),
            window_ms: 100,
            value_field: "v".to_owned(),
            group_by: vec![],
            max_groups: 0,
            max_samples_per_group: 16,
        };
        let mut agg_a = WindowAggregator::new(rspec.clone());
        let mut agg_b = WindowAggregator::new(rspec);
        for x in 1..=200 {
            let idx = push_test_event(&mut tape, 100, 9, "svc", "m");
            tape.set_field(idx, b"v", FieldValue::Int(x));
            agg_a.record_event(&tape, idx, 10);
            agg_b.record_event(&tape, idx, 10);
        }
        let sa = agg_a.flush_all();
        let sb = agg_b.flush_all();
        assert_eq!(sa, sb);
        assert_eq!(sa.len(), 1);
        assert_eq!(
            sa[0].group_key,
            vec![(OVERFLOW_GROUP.to_owned(), OVERFLOW_GROUP.to_owned())]
        );
        assert_eq!(sa[0].count, 200);
        assert!(sa[0].min <= sa[0].p50 && sa[0].p50 <= sa[0].p95 && sa[0].p95 <= sa[0].p99);
        assert!(sa[0].p99 <= sa[0].max);
        assert_eq!(sa[0].min, 1.0);
        assert_eq!(sa[0].max, 200.0);

        // Default trait sanity checks.
        let dflt = WindowAggregateSpec::default();
        assert_eq!(dflt.max_samples_per_group, DEFAULT_MAX_SAMPLES_PER_GROUP);
        assert_eq!(dflt.max_groups, DEFAULT_MAX_GROUPS);
    }

    #[test]
    fn window_summaries_encode_valid_otlp_metrics_decoded_by_prost() {
        assert!(WindowAggregator::summaries_to_otlp_metrics(&[]).is_none());

        let summaries = vec![
            WindowSummary {
                name: "req_dur".to_owned(),
                window_start_ms: 1_000,
                window_end_ms: 6_000,
                group_key: vec![("service".to_owned(), "payments".to_owned())],
                count: 42,
                sum: 840.0,
                min: 2.0,
                max: 99.0,
                avg: 20.0,
                p50: 15.0,
                p95: 75.0,
                p99: 95.0,
            },
            WindowSummary {
                name: String::new(),
                window_start_ms: 1_000,
                window_end_ms: 6_000,
                group_key: vec![("service".to_owned(), "auth".to_owned())],
                count: 10,
                sum: f64::INFINITY,
                min: 1.0,
                max: 5.0,
                avg: 3.0,
                p50: 3.0,
                p95: 4.5,
                p99: 5.0,
            },
        ];

        let wire = WindowAggregator::summaries_to_otlp_metrics(&summaries).unwrap();
        let req = ExportMetricsServiceRequest::decode(wire.as_slice()).unwrap();
        assert_eq!(req.resource_metrics.len(), 1);
        let rm = &req.resource_metrics[0];
        let svc_attr = rm.resource.as_ref().unwrap().attributes[0].clone();
        assert_eq!(svc_attr.key, "service.name");
        assert_eq!(
            svc_attr.value.unwrap().value,
            Some(AnyVal::StringValue("hallow".to_owned()))
        );

        let sm = &rm.scope_metrics[0];
        assert_eq!(sm.scope.as_ref().unwrap().name, "hallow.stateful");
        // 5 metrics for req_dur + 5 metrics for default "hallow_window" prefix.
        assert_eq!(sm.metrics.len(), 10);

        let find_gauge_val = |name: &str| -> (u64, u64, f64, String) {
            let m = sm.metrics.iter().find(|m| m.name == name).unwrap();
            let Some(Data::Gauge(g)) = &m.data else {
                panic!("expected Gauge for {name}");
            };
            assert_eq!(g.data_points.len(), 1);
            let dp = &g.data_points[0];
            let Some(NumVal::AsDouble(val)) = dp.value else {
                panic!("expected as_double for {name}");
            };
            let grp = match dp.attributes[0].value.as_ref().unwrap().value.as_ref() {
                Some(AnyVal::StringValue(s)) => s.clone(),
                _ => panic!("expected string attr"),
            };
            (dp.start_time_unix_nano, dp.time_unix_nano, val, grp)
        };

        assert_eq!(
            find_gauge_val("req_dur_count"),
            (1_000_000_000, 6_000_000_000, 42.0, "payments".to_owned())
        );
        assert_eq!(find_gauge_val("req_dur_sum").2, 840.0);
        assert_eq!(find_gauge_val("req_dur_avg").2, 20.0);
        assert_eq!(find_gauge_val("req_dur_p95").2, 75.0);
        assert_eq!(find_gauge_val("req_dur_p99").2, 95.0);
        // Non-finite sum sanitized to 0.0 on the wire.
        assert_eq!(find_gauge_val("hallow_window_sum").2, 0.0);
        assert_eq!(find_gauge_val("hallow_window_count").2, 10.0);
    }

    #[test]
    fn session_correlator_stitching_end_marker_and_write_to_tape() {
        let spec = CorrelateSpec {
            key_field: "tx_id".to_owned(),
            window_ms: 5_000,
            max_sessions: 16,
            max_events_per_session: 10,
            end_field: "phase".to_owned(),
            end_value: "end".to_owned(),
        };
        let mut corr = SessionCorrelator::new(spec);
        let mut tape = EventTape::default();

        // Start event.
        let e1 = push_test_event(&mut tape, 1_000_000_000, 9, "gateway", "start");
        tape.set_str(e1, b"tx_id", b"tx-1");
        tape.set_str(e1, b"phase", b"start");
        tape.set_str(e1, b"user", b"alice");
        tape.set_field(e1, b"attempt", FieldValue::Int(1));
        tape.set_field(e1, b"ok", FieldValue::Bool(true));
        tape.set_field(e1, b"empty", FieldValue::Null);
        assert!(corr.ingest_event(&tape, e1, 1_000).is_none());
        assert_eq!(corr.active_len(), 1);

        // Middle event (updates existing field + higher severity + second service).
        let e2 = push_test_event(&mut tape, 1_250_000_000, 17, "payments", "retry");
        tape.set_str(e2, b"tx_id", b"tx-1");
        tape.set_str(e2, b"phase", b"mid");
        tape.set_field(e2, b"attempt", FieldValue::Int(2));
        tape.set_field(e2, b"amount", FieldValue::Float(19.99));
        // Add >32 extra fields to ensure MAX_MERGED_FIELDS_PER_SESSION cap holds.
        for n in 0..40 {
            let k = format!("extra_{n}");
            tape.set_str(e2, k.as_bytes(), b"val");
        }
        assert!(corr.ingest_event(&tape, e2, 1_250).is_none());

        // End event (timestamp 0 falls back to now_ms * 1_000_000).
        let e3 = push_test_event(&mut tape, 0, 13, "payments", "done");
        tape.set_str(e3, b"tx_id", b"tx-1");
        tape.set_str(e3, b"phase", b"end");
        let completed = corr.ingest_event(&tape, e3, 1_500).unwrap();
        assert_eq!(corr.active_len(), 0);
        assert_eq!(completed.key, "tx-1");
        assert_eq!(completed.first_ts_ns, 1_000_000_000);
        assert_eq!(completed.last_ts_ns, 1_500_000_000);
        assert_eq!(completed.duration_ms, 500);
        assert_eq!(completed.event_count, 3);
        assert_eq!(completed.max_severity, 17);
        assert_eq!(completed.services, vec!["gateway", "payments"]);
        assert_eq!(completed.merged_fields.len(), MAX_MERGED_FIELDS_PER_SESSION);
        assert_eq!(
            completed.merged_fields.get("attempt").map(String::as_str),
            Some("2")
        );
        assert_eq!(
            completed.merged_fields.get("user").map(String::as_str),
            Some("alice")
        );
        assert!(!completed.merged_fields.contains_key("empty"));
        assert!(completed.completed_by_end_marker);

        let json = completed.to_json();
        assert!(json.contains("\"key\":\"tx-1\""));
        assert!(json.contains("\"services\":[\"gateway\",\"payments\"]"));
        assert!(json.contains("\"completed_by_end_marker\":true"));

        // Write correlated session onto a tape event and verify reserved metadata fields.
        let out_idx = push_test_event(&mut tape, 1_500_000_000, 9, "sink", "summary");
        SessionCorrelator::write_session_to_tape(&completed, &mut tape, out_idx);
        assert_eq!(
            tape.get_str(out_idx, b"correlation.key"),
            Some(&b"tx-1"[..])
        );
        assert_eq!(
            tape.get_field(out_idx, b"correlation.event_count"),
            Some(FieldValue::Int(3))
        );
        assert_eq!(
            tape.get_field(out_idx, b"correlation.duration_ms"),
            Some(FieldValue::Int(500))
        );
        assert_eq!(
            tape.get_field(out_idx, b"correlation.max_severity"),
            Some(FieldValue::Int(17))
        );
        assert_eq!(
            tape.get_field(out_idx, b"correlation.completed"),
            Some(FieldValue::Bool(true))
        );
        assert_eq!(tape.get_str(out_idx, b"user"), Some(&b"alice"[..]));

        // Out-of-bounds write_session_to_tape is a safe no-op.
        SessionCorrelator::write_session_to_tape(&completed, &mut tape, 9999);
    }

    #[test]
    fn session_correlator_lru_eviction_ttl_expiry_and_event_cap() {
        let mut corr = SessionCorrelator::new(CorrelateSpec {
            key_field: "sid".to_owned(),
            window_ms: 1_000,
            max_sessions: 2,
            max_events_per_session: 2,
            end_field: "done".to_owned(),
            end_value: "1".to_owned(),
        });
        let mut tape = EventTape::default();

        // Missing key, empty key, dropped event ignored.
        let missing = push_test_event(&mut tape, 100, 9, "a", "no-key");
        assert!(corr.ingest_event(&tape, missing, 100).is_none());
        let empty = push_test_event(&mut tape, 100, 9, "a", "empty");
        tape.set_str(empty, b"sid", b"");
        assert!(corr.ingest_event(&tape, empty, 100).is_none());
        let dropped = push_test_event(&mut tape, 100, 9, "a", "drop");
        tape.set_str(dropped, b"sid", b"s-drop");
        tape.event_mut(dropped).unwrap().dropped = true;
        assert!(corr.ingest_event(&tape, dropped, 100).is_none());

        // Fill max_sessions = 2 with s1 (t=100) and s2 (t=100; newer seq).
        let a = push_test_event(&mut tape, 100_000_000, 9, "a", "1");
        tape.set_str(a, b"sid", b"s1");
        assert!(corr.ingest_event(&tape, a, 100).is_none());

        let b = push_test_event(&mut tape, 100_000_000, 9, "b", "2");
        tape.set_str(b, b"sid", b"s2");
        assert!(corr.ingest_event(&tape, b, 100).is_none());

        // Immediate 1-event end-marker session completes directly without evicting s1 or s2.
        let imm = push_test_event(&mut tape, 120_000_000, 15, "c", "imm");
        tape.set_str(imm, b"sid", b"s-imm");
        tape.set_str(imm, b"done", b"1");
        let done_imm = corr.ingest_event(&tape, imm, 120).unwrap();
        assert_eq!(done_imm.key, "s-imm");
        assert!(done_imm.completed_by_end_marker);
        assert_eq!(corr.active_len(), 2);

        // New ongoing session s3 evicts LRU s1!
        let c = push_test_event(&mut tape, 200_000_000, 9, "c", "3");
        tape.set_str(c, b"sid", b"s3");
        assert!(corr.ingest_event(&tape, c, 200).is_none());
        let evicted = corr.end(Ending::Evicted, 200);
        assert_eq!(evicted.len(), 1);
        assert_eq!(evicted[0].1.key, "s1");
        assert!(!evicted[0].1.completed_by_end_marker);

        // Second event on s2 hits max_events_per_session = 2 and completes it.
        let b2 = push_test_event(&mut tape, 250_000_000, 12, "b", "2b");
        tape.set_str(b2, b"sid", b"s2");
        let capped = corr.ingest_event(&tape, b2, 250).unwrap();
        assert_eq!(capped.key, "s2");
        assert_eq!(capped.event_count, 2);
        assert!(!capped.completed_by_end_marker);

        // TTL expiry flushes s3 at now_ms = 1200 (1200 - 200 >= 1000).
        assert!(corr.flush_expired(1_199).is_empty());
        let expired = corr.flush_expired(1_200);
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].key, "s3");

        // flush_all drains remaining sessions in order + default/zero clamping checks.
        let mut zero_corr = SessionCorrelator::new(CorrelateSpec {
            key_field: "k".to_owned(),
            window_ms: 100,
            max_sessions: 0,
            max_events_per_session: 0,
            end_field: String::new(),
            end_value: String::new(),
        });
        let z = push_test_event(&mut tape, 10, 5, "z", "z");
        tape.set_str(z, b"k", b"zk");
        let z_out = zero_corr.ingest_event(&tape, z, 10).unwrap();
        assert_eq!(z_out.event_count, 1);
        assert!(zero_corr.flush_all().is_empty());
        assert_eq!(CorrelateSpec::default().max_sessions, 4096);
    }

    #[test]
    fn clickhouse_row_binary_roundtrip_and_multibyte_leb128() {
        // Empty input round-trips cleanly.
        assert!(encode_clickhouse_row_binary(&[]).is_empty());
        assert!(decode_clickhouse_row_binary(&[]).unwrap().is_empty());

        let long_ascii = "x".repeat(300); // > 127 bytes -> 2-byte LEB128
        let very_long_unicode = "héllo-日本語-🚀".repeat(1_500); // > 16383 bytes -> 3-byte LEB128
        let logs = vec![
            ExtractedLog {
                timestamp_ns: 1_735_000_000_123_456_789,
                severity_number: 17,
                severity_text: "ERROR".to_owned(),
                service_name: "billing".to_owned(),
                body: long_ascii,
                ..Default::default()
            },
            ExtractedLog {
                timestamp_ns: 0,
                severity_number: 9,
                severity_text: String::new(),
                service_name: "edge-🌐".to_owned(),
                body: very_long_unicode,
                ..Default::default()
            },
        ];

        let encoded = encode_clickhouse_row_binary(&logs);
        let decoded = decode_clickhouse_row_binary(&encoded).unwrap();
        assert_logs_eq(&decoded, &logs);

        // Verify exact little-endian UInt64 + UInt8 + LEB128 prefix of row 0.
        assert_eq!(&encoded[0..8], &1_735_000_000_123_456_789u64.to_le_bytes());
        assert_eq!(encoded[8], 17);
        assert_eq!(encoded[9], 5);
        assert_eq!(&encoded[10..15], b"ERROR");
    }

    #[test]
    fn clickhouse_row_binary_rejects_truncated_overflow_and_bad_utf8() {
        // Truncated timestamp_ns.
        assert!(decode_clickhouse_row_binary(&[1, 2, 3]).is_err());
        // Truncated severity_num.
        assert!(decode_clickhouse_row_binary(&[0u8; 8]).is_err());
        // Truncated LEB128 length.
        let mut trunc_len = vec![0u8; 9];
        trunc_len.push(0x80);
        assert!(decode_clickhouse_row_binary(&trunc_len).is_err());
        // Overflowing 10-byte LEB128 (byte 9 = 0x02).
        let mut overflow_len = vec![0u8; 9];
        overflow_len.extend_from_slice(&[0x80; 9]);
        overflow_len.push(0x02);
        assert!(decode_clickhouse_row_binary(&overflow_len).is_err());
        // 11 continuation bytes.
        let mut eleven_cont = vec![0u8; 9];
        eleven_cont.extend_from_slice(&[0x80; 11]);
        assert!(decode_clickhouse_row_binary(&eleven_cont).is_err());
        // Truncated string payload.
        let mut trunc_str = vec![0u8; 9];
        trunc_str.push(10);
        trunc_str.extend_from_slice(b"abc");
        assert!(decode_clickhouse_row_binary(&trunc_str).is_err());
        // Invalid UTF-8 in severity column.
        let mut bad_utf8 = vec![0u8; 9];
        bad_utf8.push(2);
        bad_utf8.extend_from_slice(&[0xFF, 0xFE]);
        bad_utf8.push(0);
        bad_utf8.push(0);
        assert!(decode_clickhouse_row_binary(&bad_utf8).is_err());
    }
}
