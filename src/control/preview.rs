//! What rules do to sample logs, before they are used: the same engine as in production, with each
//! log before and after, how long every step takes and what it saves.

use super::api::LiveQuery;
use super::live::{CapturedEvent, LiveCaptureHub};
use crate::destinations::push_json_str;
use crate::expr::without_variables;
use crate::log_types::{LogTypeRegistry, LogTypesConfig};
use crate::lookup::LookupRegistry;
use crate::pii::{PiiConfig, PiiFirewall};
use crate::pipeline::{PipelineEngine, PipelineVmState, PipelinesConfig, SOURCE_FIELD};
use crate::sources::mini_json;
use crate::tape::{EventKind, EventTape, FieldValue};
use serde::Deserialize;
use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

const MAX_PREVIEW_EVENTS: usize = 500;
const MAX_PREVIEW_ITERATIONS: usize = 500;
/// The live logs that rules are tried on, as a query for `/api/v1/capture`.
pub(crate) const LIVE_LOGS: &str = "signal=logs&max_events=50&wait_ms=2000";

/// Candidate subset of Hallow TOML accepted by `POST /api/v1/preview`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
struct PreviewPolicyToml {
    pii: PiiConfig,
    pipelines: PipelinesConfig,
    log_types: LogTypesConfig,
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
    /// On a leader, the group whose live logs to use.
    pub group: Option<String>,
    /// The logs to try the rules on. Without any, `use_captured` takes live ones.
    pub events: Vec<PreviewInputEvent>,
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
            group: None,
            events: Vec::new(),
            use_captured: true,
            cost_per_gb_usd: 2.50,
            daily_gb: 1000.0,
            iterations: 1,
        }
    }
}

impl PreviewRequest {
    pub const fn wants_live_logs(&self) -> bool {
        self.use_captured && self.events.is_empty()
    }

    /// Take the next logs that come in, if the request wants live ones.
    pub async fn add_live_logs(&mut self, hub: &Arc<LiveCaptureHub>) {
        if self.wants_live_logs()
            && let Ok(live) = LiveQuery::parse(Some(LIVE_LOGS))
        {
            let events = hub
                .collect(live.filter, live.wait.unwrap_or_default())
                .await;
            self.events
                .extend(events.iter().map(|event| (&**event).into()));
        }
    }

    /// Take the `events` of an answer of `/api/v1/capture`.
    pub fn add_events(&mut self, answer: &str) {
        if let Ok(live) = parse_preview_request_json(answer) {
            self.events.extend(live.events);
        }
    }
}

impl From<&CapturedEvent> for PreviewInputEvent {
    fn from(event: &CapturedEvent) -> Self {
        Self {
            service: event.service.clone(),
            severity: event.severity,
            timestamp_ns: event.timestamp_ns,
            body: event.body.clone(),
            fields: event.attributes.clone(),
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
        "group" => req.group = Some(mini_json::value_as_string(v)),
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
    pub fn run(req: &PreviewRequest) -> Result<PreviewReport, String> {
        let parsed: PreviewPolicyToml = if req.config_toml.trim().is_empty() {
            PreviewPolicyToml::default()
        } else {
            toml::from_str(&req.config_toml)
                .map_err(|e| format!("invalid preview policy TOML: {e}"))?
        };
        let pii = PiiFirewall::compile(&parsed.pii)
            .map_err(|e| format!("invalid [pii] configuration: {e}"))?;
        let types = LogTypeRegistry::compile(&parsed.log_types)
            .map_err(|e| format!("invalid [log_types] configuration: {e}"))?;
        let pipelines = without_variables(|| PipelineEngine::compile(&parsed.pipelines))
            .map_err(|e| format!("invalid [pipelines] configuration: {e}"))?
            .with_log_types(Arc::new(types));
        let lookups = LookupRegistry::default();

        let iterations = req.iterations.clamp(1, MAX_PREVIEW_ITERATIONS);
        let mut tape = EventTape::with_capacity(64 * 1024, 512, 16);
        let mut vm = PipelineVmState::new(&pipelines, Some(&pii));
        let mut pii_cache = pii.new_cache();

        let mut diffs = Vec::with_capacity(req.events.len());
        let mut bytes_in_total = 0usize;
        let mut bytes_out_total = 0usize;
        let mut events_dropped = 0usize;
        let mut pii_redactions_total = 0usize;
        let mut sum_load_ns = 0u64;
        let mut sum_pipe_ns = 0u64;
        let mut sum_pii_ns = 0u64;
        let mut sum_total_ns = 0u64;

        for (index, ev) in req.events.iter().enumerate() {
            // (where a log is from is only for the rules, and no destination gets that)
            let fields = ev.fields.iter().cloned();
            let (from, before_fields): (Vec<_>, Vec<_>) =
                fields.partition(|(name, _)| name.as_bytes() == SOURCE_FIELD);
            let before_bytes = estimate_event_bytes(&ev.service, &ev.body, &before_fields);
            bytes_in_total = bytes_in_total.saturating_add(before_bytes);

            let mut all_load_ns = Vec::with_capacity(iterations);
            let mut all_pipe_ns = Vec::with_capacity(iterations);
            let mut all_pii_ns = Vec::with_capacity(iterations);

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
                for (_, source) in &from {
                    tape.set_source(ev_idx, source.as_bytes());
                }
                for (fk, fv) in &before_fields {
                    let r = tape.push_bytes(fv.as_bytes());
                    tape.set_field(ev_idx, fk.as_bytes(), FieldValue::Str(r));
                }
                let t1 = Instant::now();

                let pii_before = pii.metrics().redactions_total.load(Ordering::Relaxed);
                let mut dropped = false;
                let mut matched_any = false;
                let mut is_masked = false;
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
                    is_masked = outcome.changed;
                    let sent_to = tape
                        .kept_from(0)
                        .fold(0, |all, (_, event)| all | event.outputs);
                    outputs.extend(pipelines.outputs_in(sent_to).map(str::to_owned));
                }
                let t2 = Instant::now();

                if !dropped && !is_masked && pii.is_enabled() {
                    let _ = pii.redact_event_cached(&mut tape, ev_idx, &mut pii_cache);
                }
                let t3 = Instant::now();
                let pii_after = pii.metrics().redactions_total.load(Ordering::Relaxed);

                all_load_ns.push(dur_ns(t1.saturating_duration_since(t0)));
                all_pipe_ns.push(dur_ns(t2.saturating_duration_since(t1)));
                all_pii_ns.push(dur_ns(t3.saturating_duration_since(t2)));

                // (the others only measure the time: `suppress` has seen the log by then)
                if iter == 0 {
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

            let load_ns = median(&mut all_load_ns);
            let pipe_ns = median(&mut all_pipe_ns);
            let pii_ns = median(&mut all_pii_ns);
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
                before_fields,
                after_fields: final_after_fields,
                pii_redactions: final_redactions,
                tape_load_ns: load_ns,
                pipeline_ns: pipe_ns,
                pii_ns,
                total_ns,
            });
        }

        let events_in = req.events.len();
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

/// The first runs are many times slower than all others, so an average says little.
fn median(times: &mut [u64]) -> u64 {
    times.sort_unstable();
    times.get(times.len() / 2).copied().unwrap_or_default()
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
            FieldValue::Str(r) | FieldValue::Json(r) => {
                String::from_utf8_lossy(tape.slice(r)).into_owned()
            }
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
            group: None,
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

        let report = PreviewEngine::run(&req).unwrap();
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
    fn where_a_log_is_from_is_no_field_of_it() {
        let field = |name: &str, value: &str| (name.to_owned(), value.to_owned());
        let event = PreviewInputEvent {
            body: "paid".to_owned(),
            fields: vec![field("hallow.source", "files"), field("env", "prod")],
            ..PreviewInputEvent::default()
        };
        let same = r#"
[pipelines]
enabled = true
routes = [{ name = "files", filter = 'hallow.source == "files"', pipeline = "same" }]
pipelines = [{ name = "same", steps = [{ type = "drop_fields", fields = ["other"] }] }]
"#;
        let request = PreviewRequest {
            config_toml: same.to_owned(),
            group: None,
            events: vec![event],
            use_captured: false,
            cost_per_gb_usd: 2.5,
            daily_gb: 1.0,
            iterations: 1,
        };
        let report = PreviewEngine::run(&request).unwrap();
        let log = &report.diffs[0];
        assert!(log.matched_any_route);
        assert_eq!(log.before_fields, log.after_fields);
        assert_eq!(log.before_bytes, log.after_bytes);
    }

    /// Without logs of its own, a request takes the next ones that come in.
    #[tokio::test]
    async fn preview_engine_uses_live_logs() {
        let hub = Arc::new(LiveCaptureHub::new(16));
        let json =
            r#"{"config_toml":"[pii]\nenabled = true\n","use_captured":true,"iterations":2}"#;
        let mut parsed = parse_preview_request_json(json).unwrap();
        assert!(parsed.wants_live_logs());
        let sender = {
            let hub = Arc::clone(&hub);
            tokio::spawn(async move {
                let pii = PiiFirewall::compile(&PiiConfig::default()).unwrap();
                let mut request = OtlpLogBatchEncoder::new("test");
                request.push_record(b"billing", 10, 17, b"ERROR", b"user=bob@example.com", &[]);
                let (request, _) = request.finish().unwrap();
                while !hub.is_active() {
                    tokio::task::yield_now().await;
                }
                hub.tap_otlp_logs(&request, &pii);
            })
        };
        parsed.add_live_logs(&hub).await;
        sender.await.unwrap();
        assert!(!parsed.wants_live_logs());
        assert_eq!(parsed.events[0].service, "billing");

        let report = PreviewEngine::run(&parsed).unwrap();
        assert_eq!(report.events_in, 1);
        assert_eq!(report.pii_redactions_total, 1);
        assert!(!report.diffs[0].after_body.contains("bob@example.com"));
    }

    #[test]
    fn a_log_that_comes_once_is_not_suppressed() {
        let policy = r#"[pipelines]
enabled = true
routes = [{ name = "all", filter = "true", pipeline = "once" }]
[[pipelines.pipelines]]
name = "once"
steps = [{ type = "suppress", key_field = "body", window_ms = 60000 }]"#;
        let event = |body: &str| PreviewInputEvent {
            body: body.to_owned(),
            ..PreviewInputEvent::default()
        };
        let report = PreviewEngine::run(&PreviewRequest {
            config_toml: policy.to_owned(),
            events: vec![event("a"), event("b"), event("a")],
            iterations: 20,
            ..PreviewRequest::default()
        })
        .unwrap();
        let dropped = report.diffs.iter().map(|diff| diff.dropped);
        assert_eq!(dropped.collect::<Vec<_>>(), [false, false, true]);
    }

    #[test]
    fn a_preview_does_not_read_variables() {
        let hash_with = |key: &str| {
            let config_toml = format!(
                "[pipelines]\nenabled = true\nroutes = [{{name='r',filter='true',pipeline='p'}}]\n\
                 pipelines = [{{name='p',steps=[{{type='eval',field='hash',\
                 expr=\"hmac_sha256('x', '{key}')\"}}]}}]"
            );
            let request =
                serde_json::json!({ "config_toml": config_toml, "events": [{ "body": "x" }] });
            let request = parse_preview_request_json(&request.to_string()).unwrap();
            PreviewEngine::run(&request).unwrap().to_json()
        };
        let name = ["PATH", "HOME"]
            .into_iter()
            .find(|name| std::env::var_os(name).is_some());
        let (name, value) = (name.unwrap(), std::env::var(name.unwrap()).unwrap());
        let hmac_of = |key: &str| {
            let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key.as_bytes());
            crate::control::hex_encode(ring::hmac::sign(&key, b"x").as_ref())
        };
        let shown = hash_with(name);
        assert!(shown.contains(&hmac_of(name)), "{shown}");
        assert!(!shown.contains(&hmac_of(&value)));
    }

    #[test]
    fn preview_engine_validates_bad_input() {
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
        assert!(PreviewEngine::run(&bad_toml).is_err());

        // Exercise empty-event report + typed JSON fields (Int/Float/Bool/Null) + timestamp_ns + filter mismatches
        let typed_req = parse_preview_request_json(
            r#"{"config_toml":"[pipelines]\nenabled = true\n[[pipelines.routes]]\nname = \"p\"\nfilter = \"true\"\npipeline = \"p\"\n[[pipelines.pipelines]]\nname = \"p\"\nsteps = [{type=\"parse_json\"}]\n","use_captured":false,"events":[{"service":"svc","severity":9,"timestamp_ns":12345,"body":"{\"i\":7,\"f\":2.5,\"b\":true,\"n\":null}","attributes":{"a":"1","b":"2"}}]}"#,
        )
        .unwrap();
        let typed_report = PreviewEngine::run(&typed_req).unwrap();
        assert_eq!(typed_report.events_in, 1);
        assert!(typed_report.to_json().contains("\"i\":\"7\""));
        assert!(typed_report.to_json().contains("\"b\":\"true\""));
        assert!(typed_report.to_json().contains("\"n\":\"null\""));

        let empty_rep = PreviewEngine::run(&PreviewRequest {
            use_captured: false,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(empty_rep.events_in, 0);
        assert!(empty_rep.bytes_saved_pct.abs() < f64::EPSILON);
    }
}
