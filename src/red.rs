//! Bounded 100% pre-sampling Span-to-RED-Metrics aggregator (Rate, Errors, Duration)
//! with zero-dependency OTLP `ExportMetricsServiceRequest` wire encoding.
//!
//! Computes exact counts and duration histograms across 100% of ingested spans *before*
//! tail-sampling drops 90–95% of nominal traces, while strictly capping series cardinality
//! via `max_series` with `__overflow__` rollover.

use crate::config::RedMetricsConfig;
use crate::wire::{STATUS_ERROR, STATUS_OK, SpanView, append_len_field, encode_varint};
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};

/// Zero-overhead identity hasher for pre-hashed 64-bit FNV-1a series fingerprints.
#[derive(Debug, Default)]
struct IdentityU64Hasher(u64);

impl Hasher for IdentityU64Hasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = self.0.wrapping_mul(31) ^ u64::from(b);
        }
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = i;
    }
}

type FastSeriesMap = HashMap<u64, SeriesEntry, BuildHasherDefault<IdentityU64Hasher>>;

const WIRE_VARINT: u8 = 0;
const WIRE_I64: u8 = 1;
const AGGREGATION_TEMPORALITY_DELTA: u64 = 1;

/// Standard `OTel` millisecond duration bucket boundaries (13 bounds -> 14 buckets).
pub const DURATION_BOUNDS_MS: [f64; 13] = [
    1.0, 2.5, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0, 5000.0, 10_000.0,
];

/// Coarse span status classification for bounded RED dimensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StatusClass {
    Unset,
    Ok,
    Error,
}

impl StatusClass {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unset => "UNSET",
            Self::Ok => "OK",
            Self::Error => "ERROR",
        }
    }

    #[inline]
    const fn idx(self) -> usize {
        match self {
            Self::Unset => 0,
            Self::Ok => 1,
            Self::Error => 2,
        }
    }
}

#[derive(Debug)]
struct SeriesEntry {
    service: Box<str>,
    operation: Box<str>,
    status: StatusClass,
    snapshot: RedSeriesSnapshot,
}

/// Aggregated counters & explicit-bucket duration histogram for one `(service, operation, status)`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RedSeriesSnapshot {
    pub calls: u64,
    pub errors: u64,
    pub sum_ms: f64,
    pub min_ms: f64,
    pub max_ms: f64,
    pub buckets: [u64; 14],
}

impl RedSeriesSnapshot {
    fn new() -> Self {
        Self {
            calls: 0,
            errors: 0,
            sum_ms: 0.0,
            min_ms: f64::INFINITY,
            max_ms: 0.0,
            buckets: [0; 14],
        }
    }

    #[inline]
    fn record(&mut self, duration_ms: f64, is_error: bool) {
        self.calls += 1;
        if is_error {
            self.errors += 1;
        }
        self.sum_ms += duration_ms;
        if duration_ms < self.min_ms {
            self.min_ms = duration_ms;
        }
        if duration_ms > self.max_ms {
            self.max_ms = duration_ms;
        }
        let bucket_idx = duration_bucket_index(duration_ms);
        self.buckets[bucket_idx] += 1;
    }
}

/// 4-step branch-minimal binary search over `DURATION_BOUNDS_MS` (13 bounds -> 0..=13).
#[inline]
fn duration_bucket_index(duration_ms: f64) -> usize {
    let mut lo = 0usize;
    let mut hi = DURATION_BOUNDS_MS.len();
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if duration_ms <= DURATION_BOUNDS_MS[mid] {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    lo
}

/// Summary counters for the RED metrics aggregator.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RedStats {
    pub spans_recorded: u64,
    pub total_errors: u64,
    pub active_series: usize,
    pub overflow_spans: u64,
    pub flushes: u64,
}

/// Bounded pre-sampling RED metrics table with zero-allocation hot-path lookups
/// for already-registered `(service, operation, status)` series.
#[derive(Debug)]
pub struct RedAggregator {
    enabled: bool,
    max_series: usize,
    keep_errors: bool,
    keep_http_5xx: bool,
    /// Keyed by 64-bit FNV-1a fingerprint with zero-overhead identity hasher.
    series: FastSeriesMap,
    overflow: [Option<RedSeriesSnapshot>; 3],
    window_start_unix_ns: u64,
    stats: RedStats,
}

impl RedAggregator {
    /// Construct a new bounded RED aggregator from validated config.
    pub fn new(
        cfg: &RedMetricsConfig,
        keep_errors: bool,
        keep_http_5xx: bool,
        window_start_unix_ns: u64,
    ) -> Self {
        Self {
            enabled: cfg.enabled,
            max_series: cfg.max_series,
            keep_errors,
            keep_http_5xx,
            series: HashMap::with_capacity_and_hasher(
                cfg.max_series.min(1024),
                BuildHasherDefault::default(),
            ),
            overflow: [None, None, None],
            window_start_unix_ns,
            stats: RedStats::default(),
        }
    }

    /// Return current aggregator statistics.
    pub fn stats(&self) -> RedStats {
        let mut st = self.stats;
        st.active_series = self.series.len();
        st
    }

    /// Hot-reload RED enablement and error-classification flags without resetting active series.
    pub fn update_policy(&mut self, enabled: bool, keep_errors: bool, keep_http_5xx: bool) {
        self.enabled = enabled;
        self.keep_errors = keep_errors;
        self.keep_http_5xx = keep_http_5xx;
    }

    /// Record a span into pre-sampling RED counters & duration histogram.
    #[allow(clippy::cast_precision_loss)]
    pub fn record_span(&mut self, span: &SpanView<'_>) {
        if !self.enabled {
            return;
        }

        let is_error = (self.keep_errors && span.status_code == STATUS_ERROR)
            || (self.keep_http_5xx && span.http_status_code.is_some_and(|c| c >= 500));

        let status = if is_error {
            StatusClass::Error
        } else if span.status_code == STATUS_OK {
            StatusClass::Ok
        } else {
            StatusClass::Unset
        };

        let elapsed_ns = span
            .end_time_unix_nano
            .saturating_sub(span.start_time_unix_nano);
        let duration_ms = (elapsed_ns as f64) / 1_000_000.0;

        self.stats.spans_recorded += 1;
        if is_error {
            self.stats.total_errors += 1;
        }

        let svc = std::str::from_utf8(span.service_name)
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown");
        let op = std::str::from_utf8(span.span_name)
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown");

        let fp = hash_series_key(svc, op, status);
        if let Some(entry) = self.series.get_mut(&fp) {
            if entry.service.as_ref() == svc
                && entry.operation.as_ref() == op
                && entry.status == status
            {
                entry.snapshot.record(duration_ms, is_error);
                return;
            }
            // Extremely rare 64-bit hash collision -> roll safely into bounded overflow bucket.
            self.record_overflow(status, duration_ms, is_error);
            return;
        }

        if self.series.len() < self.max_series {
            let mut snapshot = RedSeriesSnapshot::new();
            snapshot.record(duration_ms, is_error);
            self.series.insert(
                fp,
                SeriesEntry {
                    service: svc.into(),
                    operation: op.into(),
                    status,
                    snapshot,
                },
            );
        } else {
            self.record_overflow(status, duration_ms, is_error);
        }
    }

    fn record_overflow(&mut self, status: StatusClass, duration_ms: f64, is_error: bool) {
        self.stats.overflow_spans += 1;
        self.overflow[status.idx()]
            .get_or_insert_with(RedSeriesSnapshot::new)
            .record(duration_ms, is_error);
    }

    /// Flush all accumulated delta RED series into a valid OTLP `ExportMetricsServiceRequest`
    /// wire buffer, resetting the window to `now_unix_ns`.
    ///
    /// Returns `None` if disabled or no spans were recorded in this window.
    pub fn flush_otlp(&mut self, now_unix_ns: u64) -> Option<Vec<u8>> {
        if !self.enabled || (self.series.is_empty() && self.overflow.iter().all(Option::is_none)) {
            self.window_start_unix_ns = now_unix_ns;
            return None;
        }

        let start_ns = self.window_start_unix_ns;
        self.window_start_unix_ns = now_unix_ns;
        self.stats.flushes += 1;

        let mut calls_dps = Vec::new();
        let mut errors_dps = Vec::new();
        let mut hist_dps = Vec::new();

        for (_, entry) in self.series.drain() {
            encode_series_datapoints(
                &entry.service,
                &entry.operation,
                entry.status,
                &entry.snapshot,
                start_ns,
                now_unix_ns,
                &mut calls_dps,
                &mut errors_dps,
                &mut hist_dps,
            );
        }

        let statuses = [StatusClass::Unset, StatusClass::Ok, StatusClass::Error];
        for (slot, status) in self.overflow.iter_mut().zip(statuses) {
            if let Some(snap) = slot.take() {
                encode_series_datapoints(
                    "__overflow__",
                    "__overflow__",
                    status,
                    &snap,
                    start_ns,
                    now_unix_ns,
                    &mut calls_dps,
                    &mut errors_dps,
                    &mut hist_dps,
                );
            }
        }

        let mut scope_metrics = Vec::new();
        // InstrumentationScope { name: "hallow.red", version: VERSION }
        let mut scope = Vec::new();
        append_len_field(1, b"hallow.red", &mut scope);
        append_len_field(2, crate::VERSION.as_bytes(), &mut scope);
        append_len_field(1, &scope, &mut scope_metrics);

        // Metric 1: hallow_span_calls_total (Delta Monotonic Sum)
        let calls_metric = encode_sum_metric(
            "hallow_span_calls_total",
            "Total spans observed before tail-sampling",
            "1",
            &calls_dps,
        );
        append_len_field(2, &calls_metric, &mut scope_metrics);

        // Metric 2: hallow_span_errors_total (Delta Monotonic Sum)
        if !errors_dps.is_empty() {
            let err_metric = encode_sum_metric(
                "hallow_span_errors_total",
                "Total error spans observed before tail-sampling",
                "1",
                &errors_dps,
            );
            append_len_field(2, &err_metric, &mut scope_metrics);
        }

        // Metric 3: hallow_span_duration_ms (Delta Histogram)
        let dur_metric = encode_histogram_metric(
            "hallow_span_duration_ms",
            "Span duration distribution observed before tail-sampling",
            "ms",
            &hist_dps,
        );
        append_len_field(2, &dur_metric, &mut scope_metrics);

        // Resource { attributes: [service.name = "hallow"] }
        let mut resource = Vec::new();
        append_kv_string(1, "service.name", "hallow", &mut resource);

        // ResourceMetrics { resource: 1, scope_metrics: 2 }
        let mut resource_metrics = Vec::new();
        append_len_field(1, &resource, &mut resource_metrics);
        append_len_field(2, &scope_metrics, &mut resource_metrics);

        // ExportMetricsServiceRequest { resource_metrics: 1 }
        let mut req = Vec::with_capacity(resource_metrics.len() + 16);
        append_len_field(1, &resource_metrics, &mut req);
        Some(req)
    }
}

#[inline]
fn hash_series_key(service: &str, operation: &str, status: StatusClass) -> u64 {
    let mut h: u64 = 0xCBF2_9CE4_8422_2325;
    for &b in service.as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    h ^= 0x1F;
    h = h.wrapping_mul(0x0000_0100_0000_01B3);
    for &b in operation.as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    h ^= (status.idx() as u64) | 0x80;
    h.wrapping_mul(0x0000_0100_0000_01B3)
}

#[allow(clippy::too_many_arguments)]
fn encode_series_datapoints(
    service: &str,
    operation: &str,
    status: StatusClass,
    snap: &RedSeriesSnapshot,
    start_ns: u64,
    end_ns: u64,
    calls_dps: &mut Vec<u8>,
    errors_dps: &mut Vec<u8>,
    hist_dps: &mut Vec<u8>,
) {
    // NumberDataPoint attributes use field 7
    let mut num_attrs = Vec::with_capacity(96);
    append_kv_string(7, "service.name", service, &mut num_attrs);
    append_kv_string(7, "span.name", operation, &mut num_attrs);
    append_kv_string(7, "status.code", status.as_str(), &mut num_attrs);

    let calls_dp = encode_number_dp(start_ns, end_ns, snap.calls, &num_attrs);
    append_len_field(1, &calls_dp, calls_dps);

    if snap.errors > 0 {
        let err_dp = encode_number_dp(start_ns, end_ns, snap.errors, &num_attrs);
        append_len_field(1, &err_dp, errors_dps);
    }

    // HistogramDataPoint attributes use field 9
    let mut hist_attrs = Vec::with_capacity(96);
    append_kv_string(9, "service.name", service, &mut hist_attrs);
    append_kv_string(9, "span.name", operation, &mut hist_attrs);
    append_kv_string(9, "status.code", status.as_str(), &mut hist_attrs);

    let hist_dp = encode_histogram_dp(start_ns, end_ns, snap, &hist_attrs);
    append_len_field(1, &hist_dp, hist_dps);
}

fn encode_sum_metric(name: &str, desc: &str, unit: &str, dps_encoded: &[u8]) -> Vec<u8> {
    let mut sum = Vec::with_capacity(dps_encoded.len() + 8);
    sum.extend_from_slice(dps_encoded);
    encode_varint((2u64 << 3) | u64::from(WIRE_VARINT), &mut sum);
    encode_varint(AGGREGATION_TEMPORALITY_DELTA, &mut sum);
    encode_varint((3u64 << 3) | u64::from(WIRE_VARINT), &mut sum);
    encode_varint(1, &mut sum);

    let mut metric = Vec::with_capacity(sum.len() + 96);
    append_len_field(1, name.as_bytes(), &mut metric);
    append_len_field(2, desc.as_bytes(), &mut metric);
    append_len_field(3, unit.as_bytes(), &mut metric);
    append_len_field(7, &sum, &mut metric);
    metric
}

fn encode_histogram_metric(name: &str, desc: &str, unit: &str, dps_encoded: &[u8]) -> Vec<u8> {
    let mut hist = Vec::with_capacity(dps_encoded.len() + 4);
    hist.extend_from_slice(dps_encoded);
    encode_varint((2u64 << 3) | u64::from(WIRE_VARINT), &mut hist);
    encode_varint(AGGREGATION_TEMPORALITY_DELTA, &mut hist);

    let mut metric = Vec::with_capacity(hist.len() + 96);
    append_len_field(1, name.as_bytes(), &mut metric);
    append_len_field(2, desc.as_bytes(), &mut metric);
    append_len_field(3, unit.as_bytes(), &mut metric);
    append_len_field(9, &hist, &mut metric);
    metric
}

fn encode_number_dp(start_ns: u64, end_ns: u64, value: u64, attrs_field7: &[u8]) -> Vec<u8> {
    let mut dp = Vec::with_capacity(attrs_field7.len() + 36);
    dp.extend_from_slice(attrs_field7);
    append_fixed64_field(2, start_ns, &mut dp);
    append_fixed64_field(3, end_ns, &mut dp);
    let clamped = value.min(i64::MAX.cast_unsigned());
    append_fixed64_field(6, clamped, &mut dp);
    dp
}

fn encode_histogram_dp(
    start_ns: u64,
    end_ns: u64,
    snap: &RedSeriesSnapshot,
    attrs_field9: &[u8],
) -> Vec<u8> {
    let mut dp = Vec::with_capacity(attrs_field9.len() + 280);
    dp.extend_from_slice(attrs_field9);
    // field 2: start_time_unix_nano (fixed64)
    append_fixed64_field(2, start_ns, &mut dp);
    // field 3: time_unix_nano (fixed64)
    append_fixed64_field(3, end_ns, &mut dp);
    // field 4: count (fixed64)
    append_fixed64_field(4, snap.calls, &mut dp);
    // field 5: sum (double)
    append_f64_field(5, snap.sum_ms, &mut dp);

    // field 6: packed repeated fixed64 bucket_counts
    let mut packed_counts = Vec::with_capacity(snap.buckets.len() * 8);
    for &c in &snap.buckets {
        packed_counts.extend_from_slice(&c.to_le_bytes());
    }
    append_len_field(6, &packed_counts, &mut dp);

    // field 7: packed repeated double explicit_bounds
    let mut packed_bounds = Vec::with_capacity(DURATION_BOUNDS_MS.len() * 8);
    for &b in &DURATION_BOUNDS_MS {
        packed_bounds.extend_from_slice(&b.to_bits().to_le_bytes());
    }
    append_len_field(7, &packed_bounds, &mut dp);

    // field 11: min (optional double), field 12: max (optional double)
    if snap.calls > 0 {
        append_f64_field(11, snap.min_ms, &mut dp);
        append_f64_field(12, snap.max_ms, &mut dp);
    }
    dp
}

fn append_fixed64_field(field_number: u32, val: u64, out: &mut Vec<u8>) {
    encode_varint((u64::from(field_number) << 3) | u64::from(WIRE_I64), out);
    out.extend_from_slice(&val.to_le_bytes());
}

fn append_f64_field(field_number: u32, val: f64, out: &mut Vec<u8>) {
    append_fixed64_field(field_number, val.to_bits(), out);
}

fn append_kv_string(field_number: u32, key: &str, value: &str, out: &mut Vec<u8>) {
    let mut any_val = Vec::with_capacity(value.len() + 4);
    append_len_field(1, value.as_bytes(), &mut any_val);
    let mut kv = Vec::with_capacity(key.len() + any_val.len() + 8);
    append_len_field(1, key.as_bytes(), &mut kv);
    append_len_field(2, &any_val, &mut kv);
    append_len_field(field_number, &kv, out);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::STATUS_UNSET;

    fn span<'a>(
        svc: &'a [u8],
        op: &'a [u8],
        dur_ms: u64,
        status: u8,
        http: Option<u16>,
    ) -> SpanView<'a> {
        SpanView {
            trace_id: [1; 16],
            span_id: [2; 8],
            parent_span_id: &[],
            service_name: svc,
            span_name: op,
            start_time_unix_nano: 1_000_000_000,
            end_time_unix_nano: 1_000_000_000 + dur_ms * 1_000_000,
            status_code: status,
            kind: 2,
            http_status_code: http,
            raw_resource: &[],
            raw_scope: &[],
            raw_span: &[],
        }
    }

    #[test]
    fn disabled_aggregator_is_a_clean_noop() {
        let cfg = RedMetricsConfig {
            enabled: false,
            ..Default::default()
        };
        let mut agg = RedAggregator::new(&cfg, true, true, 100);
        agg.record_span(&span(b"api", b"GET /", 12, STATUS_OK, Some(200)));
        assert_eq!(agg.stats().spans_recorded, 0);
        assert!(agg.flush_otlp(200).is_none());
    }

    #[test]
    fn empty_window_flush_returns_none() {
        let cfg = RedMetricsConfig::default();
        let mut agg = RedAggregator::new(&cfg, true, true, 100);
        assert!(agg.flush_otlp(200).is_none());
        assert_eq!(agg.stats().flushes, 0);
    }

    #[test]
    fn max_series_cap_rolls_excess_into_bounded_overflow_buckets() {
        let cfg = RedMetricsConfig {
            enabled: true,
            max_series: 2,
            ..Default::default()
        };
        let mut agg = RedAggregator::new(&cfg, true, true, 1_000);
        agg.record_span(&span(b"svc-a", b"op-1", 5, STATUS_OK, Some(200)));
        agg.record_span(&span(b"svc-a", b"op-1", 15, STATUS_OK, Some(200))); // repeat -> no new series
        agg.record_span(&span(b"svc-b", b"op-2", 25, STATUS_UNSET, None));
        // Next 3 exceed max_series == 2 -> roll into overflow buckets (Unset, Ok, Error).
        agg.record_span(&span(b"svc-c", b"op-3", 50, STATUS_OK, Some(200)));
        agg.record_span(&span(b"svc-d", b"op-4", 120, STATUS_ERROR, Some(500)));
        agg.record_span(&span(b"", b"", 20_000, STATUS_UNSET, None)); // empty names -> "unknown" -> overflow

        let st = agg.stats();
        assert_eq!(st.active_series, 2);
        assert_eq!(st.spans_recorded, 6);
        assert_eq!(st.total_errors, 1);
        assert_eq!(st.overflow_spans, 3);

        let bytes = agg.flush_otlp(2_000).unwrap();
        assert!(!bytes.is_empty());
        assert_eq!(agg.stats().active_series, 0);
        assert_eq!(agg.stats().flushes, 1);
    }
}
