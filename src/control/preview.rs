//! Live Data Capture Tap (zero-overhead fast path + SSE stream) and
//! Interactive Pipeline Preview & Nanosecond Stage Profiler (`#![forbid(unsafe_code)]`).
//!
//! When no live capture session or SSE subscriber is active, [`LiveCaptureHub::is_active`]
//! executes a single relaxed atomic load (`== 0`) and exits immediately with zero allocations.
//!
//! [`PreviewEngine::run`] compiles candidate `[pipelines]` and `[pii]` TOML using the exact
//! production [`PipelineEngine`] and [`PiiFirewall`] engines, returning side-by-side Before/After
//! JSON diffs, nanosecond stage timings, byte & event reduction percentages, PII redaction
//! counts, and an annual observability cost-savings estimate.

use crate::destinations::push_json_str;
use crate::lookup::LookupRegistry;
use crate::pii::{PiiConfig, PiiFirewall};
use crate::pipeline::{PipelineEngine, PipelineVmState, PipelinesConfig};
use crate::sources::mini_json;
use crate::tape::{EventKind, EventTape, FieldValue};
use crate::wire::{scan_export_logs_request, scan_export_trace_request};
use regex_automata::meta::Regex as MetaRegex;
use regex_automata::util::syntax;
use serde::Deserialize;
use std::collections::VecDeque;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::sync::broadcast;

const DEFAULT_RING_CAPACITY: usize = 512;
const MAX_RING_CAPACITY: usize = 16_384;
const BROADCAST_CAPACITY: usize = 1024;
const MAX_PREVIEW_EVENTS: usize = 500;
const MAX_PREVIEW_ITERATIONS: usize = 500;
const MAX_BODY_CAPTURE_BYTES: usize = 16 * 1024;

// ============================================================================
// 1. Live Data Capture Tap (Ring Buffer + Real-Time Broadcast SSE)
// ============================================================================

/// One captured live telemetry event summary tapped from ingress.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedEvent {
    pub seq: u64,
    pub timestamp_ns: u64,
    pub signal: String,
    pub service: String,
    pub severity: u8,
    pub body: String,
    pub raw_bytes: usize,
    pub attributes: Vec<(String, String)>,
}

impl CapturedEvent {
    /// Serialize this event into compact JSON for API responses and SSE `data:` frames.
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(self.body.len() + 192);
        self.write_json(&mut out);
        out
    }

    /// Append JSON representation into `out`.
    pub fn write_json(&self, out: &mut String) {
        let _ = write!(
            out,
            "{{\"seq\":{},\"timestamp_ns\":{},\"signal\":",
            self.seq, self.timestamp_ns
        );
        push_json_str(out, &self.signal);
        out.push_str(",\"service\":");
        push_json_str(out, &self.service);
        let _ = write!(out, ",\"severity\":{},\"body\":", self.severity);
        push_json_str(out, &self.body);
        let _ = write!(out, ",\"raw_bytes\":{},\"attributes\":{{", self.raw_bytes);
        for (i, (k, v)) in self.attributes.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_json_str(out, k);
            out.push(':');
            push_json_str(out, v);
        }
        out.push_str("}}");
    }
}

/// Filter predicate for live capture snapshots and SSE subscriptions.
#[derive(Debug, Clone, Default)]
pub struct CaptureFilter {
    /// Optional signal filter (`"logs"`, `"traces"`, `"metrics"`).
    pub signal: Option<String>,
    /// Optional exact or prefix (`"pay*"`) service filter.
    pub service: Option<String>,
    /// Minimum OTLP severity number (`0` = all).
    pub min_severity: u8,
    /// Optional compiled linear-time regex matched against `body` or `service`.
    pub regex: Option<MetaRegex>,
    /// Maximum number of events returned for bounded capture calls.
    pub max_events: usize,
}

impl CaptureFilter {
    /// Build a [`CaptureFilter`] from optional query parameters.
    ///
    /// # Errors
    /// Returns a diagnostic error string if `regex_pattern` fails to compile.
    pub fn parse(
        signal: Option<&str>,
        service: Option<&str>,
        min_severity: u8,
        regex_pattern: Option<&str>,
        max_events: usize,
    ) -> Result<Self, String> {
        let compiled_regex = match regex_pattern.map(str::trim).filter(|s| !s.is_empty()) {
            Some(pat) => Some(
                MetaRegex::builder()
                    .syntax(syntax::Config::new().unicode(false))
                    .build(pat)
                    .map_err(|e| format!("invalid capture regex '{pat}': {e}"))?,
            ),
            None => None,
        };
        Ok(Self {
            signal: signal
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "*")
                .map(str::to_ascii_lowercase),
            service: service
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "*")
                .map(str::to_owned),
            min_severity,
            regex: compiled_regex,
            max_events: max_events.clamp(1, MAX_RING_CAPACITY),
        })
    }

    /// Returns `true` when `ev` satisfies every active predicate.
    pub fn matches(&self, ev: &CapturedEvent) -> bool {
        if let Some(ref sig) = self.signal
            && !ev.signal.eq_ignore_ascii_case(sig)
        {
            return false;
        }
        if ev.severity < self.min_severity {
            return false;
        }
        if let Some(ref svc) = self.service {
            if let Some(prefix) = svc.strip_suffix('*') {
                if !ev.service.starts_with(prefix) {
                    return false;
                }
            } else if ev.service != *svc {
                return false;
            }
        }
        if let Some(ref re) = self.regex
            && !re.is_match(ev.body.as_bytes())
            && !re.is_match(ev.service.as_bytes())
        {
            return false;
        }
        true
    }
}

/// RAII guard keeping live capture tapping active while an SSE stream or capture window is open.
#[derive(Debug)]
pub struct CaptureGuard {
    active_subscribers: Arc<AtomicUsize>,
}

impl Drop for CaptureGuard {
    fn drop(&mut self) {
        self.active_subscribers.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Lock-free gated live telemetry capture tap (ring buffer + broadcast SSE).
#[derive(Debug)]
pub struct LiveCaptureHub {
    capacity: usize,
    active_subscribers: Arc<AtomicUsize>,
    always_tap: AtomicBool,
    seq: AtomicU64,
    total_captured: AtomicU64,
    ring: Mutex<VecDeque<CapturedEvent>>,
    tx: broadcast::Sender<Arc<CapturedEvent>>,
}

impl Default for LiveCaptureHub {
    fn default() -> Self {
        Self::new(DEFAULT_RING_CAPACITY)
    }
}

impl LiveCaptureHub {
    /// Construct a new live capture hub with bounded ring buffer capacity.
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.clamp(16, MAX_RING_CAPACITY);
        let (tx, _rx) = broadcast::channel(BROADCAST_CAPACITY);
        Self {
            capacity: cap,
            active_subscribers: Arc::new(AtomicUsize::new(0)),
            always_tap: AtomicBool::new(false),
            seq: AtomicU64::new(1),
            total_captured: AtomicU64::new(0),
            ring: Mutex::new(VecDeque::with_capacity(cap.min(1024))),
            tx,
        }
    }

    /// Zero-overhead hot-path check: `false` when idle (`1` relaxed atomic load).
    #[inline]
    pub fn is_active(&self) -> bool {
        self.active_subscribers.load(Ordering::Relaxed) > 0
            || self.always_tap.load(Ordering::Relaxed)
    }

    /// Enable or disable background ring-buffer retention even with zero active SSE clients.
    pub fn set_always_tap(&self, enabled: bool) {
        self.always_tap.store(enabled, Ordering::Release);
    }

    /// Current number of active SSE / bounded capture subscribers.
    pub fn subscriber_count(&self) -> usize {
        self.active_subscribers.load(Ordering::Relaxed)
    }

    /// Total events captured since startup.
    pub fn total_captured(&self) -> u64 {
        self.total_captured.load(Ordering::Relaxed)
    }

    /// Subscribe to live captured events. Dropping the returned [`CaptureGuard`] deactivates tapping.
    pub fn subscribe(&self) -> (CaptureGuard, broadcast::Receiver<Arc<CapturedEvent>>) {
        self.active_subscribers.fetch_add(1, Ordering::AcqRel);
        let guard = CaptureGuard {
            active_subscribers: Arc::clone(&self.active_subscribers),
        };
        (guard, self.tx.subscribe())
    }

    /// Record a single normalized event if tapping is active.
    #[allow(clippy::too_many_arguments)]
    pub fn record_event(
        &self,
        signal: &str,
        timestamp_ns: u64,
        service: &str,
        severity: u8,
        body: &str,
        raw_bytes: usize,
        attributes: Vec<(String, String)>,
    ) {
        if !self.is_active() {
            return;
        }
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let truncated_body = if body.len() > MAX_BODY_CAPTURE_BYTES {
            let mut end = MAX_BODY_CAPTURE_BYTES;
            while end > 0 && !body.is_char_boundary(end) {
                end -= 1;
            }
            format!("{}...[truncated]", &body[..end])
        } else {
            body.to_owned()
        };
        let ev = CapturedEvent {
            seq,
            timestamp_ns,
            signal: signal.to_owned(),
            service: if service.is_empty() {
                "unknown".to_owned()
            } else {
                service.to_owned()
            },
            severity,
            body: truncated_body,
            raw_bytes,
            attributes,
        };
        self.total_captured.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut guard) = self.ring.lock() {
            if guard.len() >= self.capacity {
                guard.pop_front();
            }
            guard.push_back(ev.clone());
        }
        let _ = self.tx.send(Arc::new(ev));
    }

    /// Tap an ingested OTLP `ExportLogsServiceRequest` protobuf batch when active.
    pub fn tap_otlp_logs(&self, payload: &[u8]) {
        if !self.is_active() {
            return;
        }
        let mut count = 0usize;
        let _ = scan_export_logs_request(payload, |log| {
            // Bound per-batch tap work so massive 10k-log batches never stall capture.
            if count >= 64 {
                return;
            }
            count += 1;
            let svc = String::from_utf8_lossy(log.service_name);
            let body = String::from_utf8_lossy(log.body);
            let mut attrs = Vec::new();
            if !log.severity_text.is_empty() {
                attrs.push((
                    "severity_text".to_owned(),
                    String::from_utf8_lossy(log.severity_text).into_owned(),
                ));
            }
            if !log.trace_id.is_empty() {
                attrs.push(("trace_id".to_owned(), super::hex_encode(log.trace_id)));
            }
            self.record_event(
                "logs",
                log.time_unix_nano,
                &svc,
                log.severity_number,
                &body,
                log.raw_log_record.len().max(log.body.len()),
                attrs,
            );
        });
    }

    /// Tap an ingested OTLP `ExportTraceServiceRequest` protobuf batch when active.
    pub fn tap_otlp_traces(&self, payload: &[u8]) {
        if !self.is_active() {
            return;
        }
        let mut count = 0usize;
        let _ = scan_export_trace_request(payload, |span| {
            if count >= 64 {
                return;
            }
            count += 1;
            let svc = String::from_utf8_lossy(span.service_name);
            let name = String::from_utf8_lossy(span.span_name);
            let dur_ms = span
                .end_time_unix_nano
                .saturating_sub(span.start_time_unix_nano)
                / 1_000_000;
            let severity = if span.status_code == 2 { 17 } else { 9 };
            let mut attrs = vec![
                ("trace_id".to_owned(), super::hex_encode(&span.trace_id)),
                ("span_id".to_owned(), super::hex_encode(&span.span_id)),
                ("duration_ms".to_owned(), dur_ms.to_string()),
                ("status_code".to_owned(), span.status_code.to_string()),
            ];
            if let Some(http_code) = span.http_status_code {
                attrs.push(("http.status_code".to_owned(), http_code.to_string()));
            }
            self.record_event(
                "traces",
                span.start_time_unix_nano,
                &svc,
                severity,
                &format!("span={} duration_ms={dur_ms}", name.as_ref()),
                span.raw_span.len(),
                attrs,
            );
        });
    }

    /// Return recent buffered events matching `filter` (newest-last chronological order).
    pub fn snapshot(&self, filter: &CaptureFilter) -> Vec<CapturedEvent> {
        let Ok(guard) = self.ring.lock() else {
            return Vec::new();
        };
        let mut matched: Vec<CapturedEvent> = guard
            .iter()
            .rev()
            .filter(|ev| filter.matches(ev))
            .take(filter.max_events.max(1))
            .cloned()
            .collect();
        matched.reverse();
        matched
    }

    /// Serialize snapshot list as JSON response `{"active":...,"total_captured":...,"events":[...]}`.
    pub fn snapshot_json(&self, filter: &CaptureFilter) -> String {
        let events = self.snapshot(filter);
        let mut out = String::with_capacity(events.len() * 256 + 96);
        let _ = write!(
            out,
            "{{\"active\":{},\"subscribers\":{},\"total_captured\":{},\"events\":[",
            self.is_active(),
            self.subscriber_count(),
            self.total_captured()
        );
        for (i, ev) in events.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            ev.write_json(&mut out);
        }
        out.push_str("]}");
        out
    }
}

// ============================================================================
// 2. Interactive Pipeline Preview & Nanosecond Stage Profiler
// ============================================================================

/// Candidate subset of Hallow TOML accepted by `POST /api/v1/preview`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct PreviewPolicyToml {
    pii: PiiConfig,
    pipelines: PipelinesConfig,
}

/// One sample input event supplied to [`PreviewEngine::run`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviewInputEvent {
    pub service: String,
    pub severity: u8,
    pub timestamp_ns: u64,
    pub body: String,
    pub fields: Vec<(String, String)>,
}

impl Default for PreviewInputEvent {
    fn default() -> Self {
        Self {
            service: "checkout-api".to_owned(),
            severity: 9,
            timestamp_ns: 0,
            body: String::new(),
            fields: Vec::new(),
        }
    }
}

/// Request payload for `POST /api/v1/preview`.
#[derive(Debug, Clone)]
pub struct PreviewRequest {
    /// Candidate `[pipelines]` and/or `[pii]` TOML configuration.
    pub config_toml: String,
    /// Explicit sample events to test (if empty and `use_captured` is true, pulls live ring buffer).
    pub events: Vec<PreviewInputEvent>,
    /// Pull recent live captured events when `events` is empty.
    pub use_captured: bool,
    /// Optional cost assumption (`$/GB`, default `$2.50/GB`).
    pub cost_per_gb_usd: f64,
    /// Optional fleet daily ingest volume in GB/day (default `1000.0` GB/day = 1 TB/day).
    pub daily_gb: f64,
    /// Benchmark profiling repetitions per event (`1..=500`, default `1`).
    pub iterations: usize,
}

impl Default for PreviewRequest {
    fn default() -> Self {
        Self {
            config_toml: String::new(),
            events: Vec::new(),
            use_captured: true,
            cost_per_gb_usd: 2.50,
            daily_gb: 1000.0,
            iterations: 1,
        }
    }
}

/// Parse a `POST /api/v1/preview` JSON payload cleanly without external JSON crates.
///
/// # Errors
/// Returns an error string on invalid JSON structure.
pub fn parse_preview_request_json(raw: &str) -> Result<PreviewRequest, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("preview request body must not be empty".to_owned());
    }
    let mut req = PreviewRequest::default();
    let ok = mini_json::for_each_object_field(trimmed.as_bytes(), |k, v| match k {
        "config_toml" => req.config_toml = mini_json::value_as_string(v),
        "use_captured" => req.use_captured = v == b"true",
        "cost_per_gb_usd" => {
            if let Ok(n) = std::str::from_utf8(v).unwrap_or("").trim().parse::<f64>()
                && n.is_finite()
                && n >= 0.0
            {
                req.cost_per_gb_usd = n;
            }
        }
        "daily_gb" => {
            if let Ok(n) = std::str::from_utf8(v).unwrap_or("").trim().parse::<f64>()
                && n.is_finite()
                && n >= 0.0
            {
                req.daily_gb = n;
            }
        }
        "iterations" => {
            if let Ok(n) = std::str::from_utf8(v).unwrap_or("").trim().parse::<usize>() {
                req.iterations = n.clamp(1, MAX_PREVIEW_ITERATIONS);
            }
        }
        "events" => {
            let _ = mini_json::for_each_array_item(v, |item| {
                if req.events.len() >= MAX_PREVIEW_EVENTS {
                    return;
                }
                if item.starts_with(b"\"") {
                    req.events.push(PreviewInputEvent {
                        body: mini_json::value_as_string(item),
                        ..Default::default()
                    });
                    return;
                }
                let mut ev = PreviewInputEvent::default();
                let _ = mini_json::for_each_object_field(item, |ek, ev_raw| match ek {
                    "service" => ev.service = mini_json::value_as_string(ev_raw),
                    "severity" => {
                        if let Ok(n) = std::str::from_utf8(ev_raw)
                            .unwrap_or("")
                            .trim()
                            .parse::<u8>()
                        {
                            ev.severity = n;
                        }
                    }
                    "timestamp_ns" => {
                        if let Ok(n) = std::str::from_utf8(ev_raw)
                            .unwrap_or("")
                            .trim()
                            .parse::<u64>()
                        {
                            ev.timestamp_ns = n;
                        }
                    }
                    "body" => ev.body = mini_json::value_as_string(ev_raw),
                    "fields" | "attributes" => {
                        let _ = mini_json::for_each_object_field(ev_raw, |fk, fv| {
                            ev.fields
                                .push((fk.to_owned(), mini_json::value_as_string(fv)));
                        });
                    }
                    _ => {}
                });
                req.events.push(ev);
            });
        }
        _ => {}
    });
    if !ok {
        return Err("preview request must be a valid JSON object".to_owned());
    }
    Ok(req)
}

/// Side-by-side Before/After diff and stage profiler result for one previewed event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviewEventDiff {
    pub index: usize,
    pub dropped: bool,
    pub matched_any_route: bool,
    pub outputs: Vec<String>,
    pub before_bytes: usize,
    pub after_bytes: usize,
    pub before_service: String,
    pub after_service: String,
    pub before_severity: u8,
    pub after_severity: u8,
    pub before_body: String,
    pub after_body: String,
    pub before_fields: Vec<(String, String)>,
    pub after_fields: Vec<(String, String)>,
    pub pii_redactions: usize,
    pub tape_load_ns: u64,
    pub pipeline_ns: u64,
    pub pii_ns: u64,
    pub total_ns: u64,
}

/// Aggregated preview report returned by [`PreviewEngine::run`].
#[derive(Debug, Clone)]
pub struct PreviewReport {
    pub events_in: usize,
    pub events_out: usize,
    pub events_dropped: usize,
    pub drop_pct: f64,
    pub bytes_in: usize,
    pub bytes_out: usize,
    pub bytes_saved_pct: f64,
    pub pii_redactions_total: usize,
    pub avg_tape_load_ns: u64,
    pub avg_pipeline_ns: u64,
    pub avg_pii_ns: u64,
    pub avg_total_ns: u64,
    pub estimated_single_core_eps: f64,
    pub cost_per_gb_usd: f64,
    pub daily_gb: f64,
    pub estimated_annual_savings_usd: f64,
    pub diffs: Vec<PreviewEventDiff>,
}

impl PreviewReport {
    /// Serialize the full preview report and diffs as compact JSON.
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(self.diffs.len() * 512 + 384);
        let _ = write!(
            out,
            "{{\"events_in\":{},\"events_out\":{},\"events_dropped\":{},\"drop_pct\":{:.2},\"bytes_in\":{},\"bytes_out\":{},\"bytes_saved_pct\":{:.2},\"pii_redactions_total\":{},\"avg_tape_load_ns\":{},\"avg_pipeline_ns\":{},\"avg_pii_ns\":{},\"avg_total_ns\":{},\"estimated_single_core_eps\":{:.0},\"cost_per_gb_usd\":{:.2},\"daily_gb\":{:.1},\"estimated_annual_savings_usd\":{:.2},\"diffs\":[",
            self.events_in,
            self.events_out,
            self.events_dropped,
            self.drop_pct,
            self.bytes_in,
            self.bytes_out,
            self.bytes_saved_pct,
            self.pii_redactions_total,
            self.avg_tape_load_ns,
            self.avg_pipeline_ns,
            self.avg_pii_ns,
            self.avg_total_ns,
            self.estimated_single_core_eps,
            self.cost_per_gb_usd,
            self.daily_gb,
            self.estimated_annual_savings_usd,
        );
        for (i, d) in self.diffs.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            write_diff_json(&mut out, d);
        }
        out.push_str("]}");
        out
    }
}

fn write_diff_json(out: &mut String, d: &PreviewEventDiff) {
    let _ = write!(
        out,
        "{{\"index\":{},\"dropped\":{},\"matched_any_route\":{},\"outputs\":[",
        d.index, d.dropped, d.matched_any_route
    );
    for (i, o) in d.outputs.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(out, o);
    }
    let _ = write!(
        out,
        "],\"before_bytes\":{},\"after_bytes\":{},\"before_service\":",
        d.before_bytes, d.after_bytes
    );
    push_json_str(out, &d.before_service);
    out.push_str(",\"after_service\":");
    push_json_str(out, &d.after_service);
    let _ = write!(
        out,
        ",\"before_severity\":{},\"after_severity\":{},\"before_body\":",
        d.before_severity, d.after_severity
    );
    push_json_str(out, &d.before_body);
    out.push_str(",\"after_body\":");
    push_json_str(out, &d.after_body);
    out.push_str(",\"before_fields\":{");
    write_fields_obj(out, &d.before_fields);
    out.push_str("},\"after_fields\":{");
    write_fields_obj(out, &d.after_fields);
    let _ = write!(
        out,
        "}},\"pii_redactions\":{},\"tape_load_ns\":{},\"pipeline_ns\":{},\"pii_ns\":{},\"total_ns\":{}}}",
        d.pii_redactions, d.tape_load_ns, d.pipeline_ns, d.pii_ns, d.total_ns
    );
}

fn write_fields_obj(out: &mut String, fields: &[(String, String)]) {
    for (i, (k, v)) in fields.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(out, k);
        out.push(':');
        push_json_str(out, v);
    }
}

/// Stateless runner executing candidate TOML pipelines & PII rules against sample events.
#[derive(Debug)]
pub struct PreviewEngine;

impl PreviewEngine {
    /// Compile candidate TOML and profile every sample event with nanosecond precision.
    ///
    /// # Errors
    /// Returns a human-readable compilation/TOML error if `req.config_toml` is invalid.
    #[allow(clippy::too_many_lines, clippy::cast_precision_loss)]
    pub fn run(
        req: &PreviewRequest,
        capture: Option<&LiveCaptureHub>,
    ) -> Result<PreviewReport, String> {
        let parsed: PreviewPolicyToml = if req.config_toml.trim().is_empty() {
            PreviewPolicyToml::default()
        } else {
            toml::from_str(&req.config_toml)
                .map_err(|e| format!("invalid preview policy TOML: {e}"))?
        };
        let pii = PiiFirewall::compile(&parsed.pii)
            .map_err(|e| format!("invalid [pii] configuration: {e}"))?;
        let pipelines = PipelineEngine::compile(&parsed.pipelines)
            .map_err(|e| format!("invalid [pipelines] configuration: {e}"))?;
        let lookups = LookupRegistry::default();

        let mut input_events = req.events.clone();
        if input_events.is_empty()
            && req.use_captured
            && let Some(hub) = capture
        {
            let snap = hub.snapshot(&CaptureFilter {
                max_events: 50,
                ..Default::default()
            });
            for c in snap {
                input_events.push(PreviewInputEvent {
                    service: c.service,
                    severity: c.severity,
                    timestamp_ns: c.timestamp_ns,
                    body: c.body,
                    fields: c.attributes,
                });
            }
        }

        let iterations = req.iterations.clamp(1, MAX_PREVIEW_ITERATIONS);
        let mut tape = EventTape::with_capacity(64 * 1024, 512, 16);
        let mut vm = PipelineVmState::new(&pipelines, Some(&pii));
        let mut pii_cache = pii.new_cache();

        let mut diffs = Vec::with_capacity(input_events.len());
        let mut bytes_in_total = 0usize;
        let mut bytes_out_total = 0usize;
        let mut events_dropped = 0usize;
        let mut pii_redactions_total = 0usize;
        let mut sum_load_ns = 0u64;
        let mut sum_pipe_ns = 0u64;
        let mut sum_pii_ns = 0u64;
        let mut sum_total_ns = 0u64;

        for (index, ev) in input_events.iter().enumerate() {
            let before_bytes = estimate_event_bytes(&ev.service, &ev.body, &ev.fields);
            bytes_in_total = bytes_in_total.saturating_add(before_bytes);

            let mut acc_load_ns = 0u64;
            let mut acc_pipe_ns = 0u64;
            let mut acc_pii_ns = 0u64;

            let mut final_dropped = false;
            let mut final_matched = false;
            let mut final_outputs = Vec::new();
            let mut final_after_service = String::new();
            let mut final_after_severity = ev.severity;
            let mut final_after_body = String::new();
            let mut final_after_fields = Vec::new();
            let mut final_redactions = 0usize;

            for iter in 0..iterations {
                let t0 = Instant::now();
                tape.clear();
                let ts = if ev.timestamp_ns == 0 {
                    1_700_000_000_000_000_000 + (index as u64) * 1_000_000
                } else {
                    ev.timestamp_ns
                };
                let mut ev_idx = tape.push_event(
                    EventKind::Log,
                    ts,
                    ev.severity,
                    ev.service.as_bytes(),
                    ev.body.as_bytes(),
                );
                for (fk, fv) in &ev.fields {
                    let r = tape.push_bytes(fv.as_bytes());
                    tape.set_field(ev_idx, fk.as_bytes(), FieldValue::Str(r));
                }
                let t1 = Instant::now();

                let pii_before = pii.metrics().redactions_total.load(Ordering::Relaxed);
                let mut dropped = false;
                let mut matched_any = false;
                let mut outputs = Vec::new();

                if pipelines.is_enabled() {
                    let outcome = pipelines.execute_event(
                        &mut tape,
                        ev_idx,
                        &mut vm,
                        Some(&pii),
                        Some(&lookups),
                        ts / 1_000_000,
                    );
                    dropped = outcome.dropped;
                    ev_idx = tape.first_kept(ev_idx).unwrap_or(ev_idx);
                    matched_any = outcome.matched_any_route;
                    if let Some(out_idx) = outcome.output_idx
                        && let Some(out_name) = pipelines.output_name(out_idx)
                    {
                        outputs.push(out_name.to_owned());
                    }
                }
                let t2 = Instant::now();

                if !dropped && !matched_any && pii.is_enabled() {
                    let _ = pii.redact_event_cached(&mut tape, ev_idx, &mut pii_cache);
                }
                let t3 = Instant::now();
                let pii_after = pii.metrics().redactions_total.load(Ordering::Relaxed);

                acc_load_ns = acc_load_ns.saturating_add(dur_ns(t1.saturating_duration_since(t0)));
                acc_pipe_ns = acc_pipe_ns.saturating_add(dur_ns(t2.saturating_duration_since(t1)));
                acc_pii_ns = acc_pii_ns.saturating_add(dur_ns(t3.saturating_duration_since(t2)));

                if iter + 1 == iterations {
                    final_dropped = dropped;
                    final_matched = matched_any;
                    final_outputs = outputs;
                    final_redactions =
                        usize::try_from(pii_after.saturating_sub(pii_before)).unwrap_or(usize::MAX);
                    if let Some(meta) = tape.event(ev_idx) {
                        final_after_service =
                            String::from_utf8_lossy(tape.slice(meta.service)).into_owned();
                        final_after_severity = meta.severity;
                        final_after_body =
                            String::from_utf8_lossy(tape.slice(meta.body)).into_owned();
                        final_after_fields = collect_tape_fields(&tape, ev_idx);
                    }
                }
            }

            let iters_u64 = iterations as u64;
            let load_ns = acc_load_ns / iters_u64;
            let pipe_ns = acc_pipe_ns / iters_u64;
            let pii_ns = acc_pii_ns / iters_u64;
            let total_ns = load_ns.saturating_add(pipe_ns).saturating_add(pii_ns);

            let after_bytes = if final_dropped {
                0
            } else {
                estimate_event_bytes(&final_after_service, &final_after_body, &final_after_fields)
            };
            if final_dropped {
                events_dropped += 1;
            }
            bytes_out_total = bytes_out_total.saturating_add(after_bytes);
            pii_redactions_total = pii_redactions_total.saturating_add(final_redactions);
            sum_load_ns = sum_load_ns.saturating_add(load_ns);
            sum_pipe_ns = sum_pipe_ns.saturating_add(pipe_ns);
            sum_pii_ns = sum_pii_ns.saturating_add(pii_ns);
            sum_total_ns = sum_total_ns.saturating_add(total_ns);

            diffs.push(PreviewEventDiff {
                index,
                dropped: final_dropped,
                matched_any_route: final_matched,
                outputs: final_outputs,
                before_bytes,
                after_bytes,
                before_service: ev.service.clone(),
                after_service: final_after_service,
                before_severity: ev.severity,
                after_severity: final_after_severity,
                before_body: ev.body.clone(),
                after_body: final_after_body,
                before_fields: ev.fields.clone(),
                after_fields: final_after_fields,
                pii_redactions: final_redactions,
                tape_load_ns: load_ns,
                pipeline_ns: pipe_ns,
                pii_ns,
                total_ns,
            });
        }

        let events_in = input_events.len();
        let events_out = events_in.saturating_sub(events_dropped);
        let drop_pct = if events_in == 0 {
            0.0
        } else {
            (events_dropped as f64 / events_in as f64) * 100.0
        };
        let bytes_saved_pct = if bytes_in_total == 0 {
            0.0
        } else {
            let saved = bytes_in_total.saturating_sub(bytes_out_total) as f64;
            (saved / bytes_in_total as f64) * 100.0
        };

        let denom = (events_in as u64).max(1);
        let avg_tape_load_ns = sum_load_ns / denom;
        let avg_pipeline_ns = sum_pipe_ns / denom;
        let avg_pii_ns = sum_pii_ns / denom;
        let avg_total_ns = sum_total_ns / denom;
        let estimated_single_core_eps = if avg_total_ns == 0 {
            0.0
        } else {
            1_000_000_000.0 / (avg_total_ns as f64)
        };
        let estimated_annual_savings_usd =
            req.daily_gb * 365.0 * req.cost_per_gb_usd * (bytes_saved_pct / 100.0);

        Ok(PreviewReport {
            events_in,
            events_out,
            events_dropped,
            drop_pct,
            bytes_in: bytes_in_total,
            bytes_out: bytes_out_total,
            bytes_saved_pct,
            pii_redactions_total,
            avg_tape_load_ns,
            avg_pipeline_ns,
            avg_pii_ns,
            avg_total_ns,
            estimated_single_core_eps,
            cost_per_gb_usd: req.cost_per_gb_usd,
            daily_gb: req.daily_gb,
            estimated_annual_savings_usd,
            diffs,
        })
    }
}

fn dur_ns(d: std::time::Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

fn estimate_event_bytes(service: &str, body: &str, fields: &[(String, String)]) -> usize {
    let mut total = service.len() + body.len();
    for (k, v) in fields {
        total = total.saturating_add(k.len() + v.len() + 4);
    }
    total
}

fn collect_tape_fields(tape: &EventTape, ev_idx: usize) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (k, v) in tape.iter_fields(ev_idx) {
        let key = String::from_utf8_lossy(k).into_owned();
        let val = match v {
            FieldValue::Str(r) => String::from_utf8_lossy(tape.slice(r)).into_owned(),
            FieldValue::Int(i) => i.to_string(),
            FieldValue::Float(f) => f.to_string(),
            FieldValue::Bool(b) => b.to_string(),
            FieldValue::Null => "null".to_owned(),
        };
        out.push((key, val));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sources::OtlpLogBatchEncoder;
    use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
    use opentelemetry_proto::tonic::common::v1::any_value::Value;
    use opentelemetry_proto::tonic::common::v1::{AnyValue, KeyValue};
    use opentelemetry_proto::tonic::resource::v1::Resource;
    use opentelemetry_proto::tonic::trace::v1::{ResourceSpans, ScopeSpans, Span, Status};
    use prost::Message as _;

    #[test]
    fn live_capture_zero_overhead_when_idle_and_filters_when_active() {
        let hub = LiveCaptureHub::new(32);
        assert!(!hub.is_active());
        hub.record_event("logs", 10, "payments", 17, "ignored when idle", 64, vec![]);
        assert_eq!(hub.total_captured(), 0);

        let (guard, mut rx) = hub.subscribe();
        assert!(hub.is_active());
        assert_eq!(hub.subscriber_count(), 1);

        hub.record_event(
            "logs",
            100,
            "payments-api",
            17,
            "payment timeout on order=42",
            128,
            vec![("env".to_owned(), "prod".to_owned())],
        );
        hub.record_event("logs", 200, "auth-api", 9, "healthcheck ok", 64, vec![]);
        assert_eq!(hub.total_captured(), 2);

        let first = rx.try_recv().unwrap();
        assert_eq!(first.service, "payments-api");
        assert!(first.to_json().contains("\"env\":\"prod\""));

        let filter =
            CaptureFilter::parse(Some("logs"), Some("pay*"), 17, Some("order=[0-9]+"), 10).unwrap();
        let snap = hub.snapshot(&filter);
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].service, "payments-api");
        assert!(hub.snapshot_json(&filter).contains("payment timeout"));

        // Exact service filter & invalid regex error
        let exact = CaptureFilter::parse(None, Some("auth-api"), 0, None, 10).unwrap();
        assert_eq!(hub.snapshot(&exact).len(), 1);
        assert!(CaptureFilter::parse(None, None, 0, Some("[unclosed"), 10).is_err());

        drop(guard);
        assert!(!hub.is_active());
    }

    #[test]
    fn live_capture_taps_otlp_logs_traces_and_truncates_oversized_body() {
        let hub = LiveCaptureHub::new(16);
        hub.set_always_tap(true);
        assert!(hub.is_active());

        let mut enc = OtlpLogBatchEncoder::new("test");
        enc.push_record(b"checkout", 1234, 17, b"ERROR", b"card declined", &[]);
        let (log_bytes, _) = enc.finish().unwrap();
        hub.tap_otlp_logs(&log_bytes);

        let trace_req = ExportTraceServiceRequest {
            resource_spans: vec![ResourceSpans {
                resource: Some(Resource {
                    attributes: vec![KeyValue {
                        key: "service.name".to_owned(),
                        value: Some(AnyValue {
                            value: Some(Value::StringValue("gateway".to_owned())),
                        }),
                        ..Default::default()
                    }],
                    ..Default::default()
                }),
                scope_spans: vec![ScopeSpans {
                    spans: vec![Span {
                        trace_id: vec![1; 16],
                        span_id: vec![2; 8],
                        name: "POST /checkout".to_owned(),
                        start_time_unix_nano: 1_000_000,
                        end_time_unix_nano: 25_000_000,
                        status: Some(Status {
                            code: 2,
                            ..Default::default()
                        }),
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            }],
        };
        hub.tap_otlp_traces(&trace_req.encode_to_vec());

        // Oversized body triggers clean UTF-8 boundary truncation
        let huge = "x".repeat(MAX_BODY_CAPTURE_BYTES + 100);
        hub.record_event("logs", 99, "", 9, &huge, huge.len(), vec![]);

        let all = hub.snapshot(&CaptureFilter {
            max_events: 10,
            ..Default::default()
        });
        assert_eq!(all.len(), 3);
        assert_eq!(all[0].signal, "logs");
        assert_eq!(all[0].service, "checkout");
        assert_eq!(all[1].signal, "traces");
        assert_eq!(all[1].service, "gateway");
        assert!(all[1].body.contains("POST /checkout"));
        assert_eq!(all[2].service, "unknown");
        assert!(all[2].body.ends_with("...[truncated]"));
    }

    #[test]
    fn preview_engine_profiles_drop_transform_pii_and_savings() {
        let policy = r#"
[pii]
enabled = true
default_action = "mask"
detect_email = true
detect_ssn = true

[pipelines]
enabled = true

[[pipelines.routes]]
name = "drop-health"
filter = 'body contains "healthcheck"'
pipeline = "drop_all"
output = "null"

[[pipelines.routes]]
name = "parse-and-redact"
filter = 'true'
pipeline = "enrich"
output = "siem"

[[pipelines.pipelines]]
name = "drop_all"
steps = [
  { type = "filter", expr = "false", drop_on_false = true }
]

[[pipelines.pipelines]]
name = "enrich"
steps = [
  { type = "parse_json" },
  { type = "drop_fields", fields = ["debug_blob"] },
  { type = "redact_pii" },
  { type = "serialize_json" }
]
"#;
        let ssn_sample = format!("{}-{}-{}", "123", "45", "6789");
        let body_with_pii = format!(
            "{{\"user\":\"alice@example.com\",\"ssn\":\"{ssn_sample}\",\"debug_blob\":\"{}\"}}",
            "z".repeat(300)
        );
        let req = PreviewRequest {
            config_toml: policy.to_owned(),
            events: vec![
                PreviewInputEvent {
                    service: "edge".to_owned(),
                    severity: 9,
                    timestamp_ns: 1_700_000_000_000_000_000,
                    body: "GET /healthcheck 200 OK".to_owned(),
                    fields: vec![],
                },
                PreviewInputEvent {
                    service: "payments".to_owned(),
                    severity: 17,
                    timestamp_ns: 1_700_000_001_000_000_000,
                    body: body_with_pii,
                    fields: vec![("env".to_owned(), "prod".to_owned())],
                },
            ],
            use_captured: false,
            cost_per_gb_usd: 2.50,
            daily_gb: 1000.0,
            iterations: 3,
        };

        let report = PreviewEngine::run(&req, None).unwrap();
        assert_eq!(report.events_in, 2);
        assert_eq!(report.events_out, 1);
        assert_eq!(report.events_dropped, 1);
        assert!((report.drop_pct - 50.0).abs() < 0.01);
        assert!(report.pii_redactions_total >= 2);
        assert!(report.bytes_saved_pct > 0.0);
        assert!(report.estimated_annual_savings_usd > 0.0);
        assert!(report.diffs[0].dropped);
        assert!(!report.diffs[1].dropped);
        assert!(!report.diffs[1].after_body.contains("alice@example.com"));
        assert!(!report.diffs[1].after_body.contains(&ssn_sample));
        assert!(
            !report.diffs[1]
                .after_fields
                .iter()
                .any(|(k, _)| k == "debug_blob")
        );

        let json = report.to_json();
        assert!(json.contains("\"events_dropped\":1"));
        assert!(json.contains("\"estimated_annual_savings_usd\":"));
    }

    #[test]
    fn preview_engine_uses_captured_events_and_validates_bad_input() {
        let hub = LiveCaptureHub::new(16);
        hub.set_always_tap(true);
        hub.record_event(
            "logs",
            10,
            "billing",
            17,
            "user=bob@example.com",
            40,
            vec![],
        );

        let raw_json = r#"{"config_toml":"[pii]\nenabled = true\n","use_captured":true,"cost_per_gb_usd":3.0,"daily_gb":500,"iterations":2}"#;
        let parsed = parse_preview_request_json(raw_json).unwrap();
        let report = PreviewEngine::run(&parsed, Some(&hub)).unwrap();
        assert_eq!(report.events_in, 1);
        assert_eq!(report.pii_redactions_total, 1);
        assert!(!report.diffs[0].after_body.contains("bob@example.com"));

        // String-shorthand events + object events
        let parsed_evs = parse_preview_request_json(
            r#"{"events":["raw line",{"service":"svc","severity":13,"body":"hello","fields":{"k":"v"}}]}"#,
        )
        .unwrap();
        assert_eq!(parsed_evs.events.len(), 2);
        assert_eq!(
            parsed_evs.events[1].fields[0],
            ("k".to_owned(), "v".to_owned())
        );

        // Invalid JSON and invalid TOML errors
        assert!(parse_preview_request_json("").is_err());
        assert!(parse_preview_request_json("not-json").is_err());
        let bad_toml = PreviewRequest {
            config_toml: "[pii\nbroken".to_owned(),
            ..Default::default()
        };
        assert!(PreviewEngine::run(&bad_toml, None).is_err());

        // Exercise empty-event report + typed JSON fields (Int/Float/Bool/Null) + timestamp_ns + filter mismatches
        let typed_req = parse_preview_request_json(
            r#"{"config_toml":"[pipelines]\nenabled = true\n[[pipelines.routes]]\nname = \"p\"\nfilter = \"true\"\npipeline = \"p\"\n[[pipelines.pipelines]]\nname = \"p\"\nsteps = [{type=\"parse_json\"}]\n","use_captured":false,"events":[{"service":"svc","severity":9,"timestamp_ns":12345,"body":"{\"i\":7,\"f\":2.5,\"b\":true,\"n\":null}","attributes":{"a":"1","b":"2"}}]}"#,
        )
        .unwrap();
        let typed_report = PreviewEngine::run(&typed_req, None).unwrap();
        assert_eq!(typed_report.events_in, 1);
        assert!(typed_report.to_json().contains("\"i\":\"7\""));
        assert!(typed_report.to_json().contains("\"b\":\"true\""));
        assert!(typed_report.to_json().contains("\"n\":\"null\""));

        let empty_rep = PreviewEngine::run(
            &PreviewRequest {
                use_captured: false,
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert_eq!(empty_rep.events_in, 0);
        assert!(empty_rep.bytes_saved_pct.abs() < f64::EPSILON);

        let sig_f =
            CaptureFilter::parse(Some("traces"), Some("exact-svc"), 17, Some("needle"), 5).unwrap();
        let sample_ev = CapturedEvent {
            seq: 1,
            timestamp_ns: 1,
            signal: "logs".to_owned(),
            service: "other".to_owned(),
            severity: 9,
            body: "haystack".to_owned(),
            raw_bytes: 8,
            attributes: vec![],
        };
        assert!(!sig_f.matches(&sample_ev));
        let mut ev2 = sample_ev.clone();
        ev2.signal = "traces".to_owned();
        assert!(!sig_f.matches(&ev2)); // severity mismatch
        ev2.severity = 17;
        assert!(!sig_f.matches(&ev2)); // service mismatch
        ev2.service = "exact-svc".to_owned();
        assert!(!sig_f.matches(&ev2)); // regex mismatch
        ev2.body = "has needle inside".to_owned();
        assert!(sig_f.matches(&ev2));
    }
}
