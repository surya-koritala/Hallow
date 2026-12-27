#![forbid(unsafe_code)]
//! Pure-Rust declarative pipeline unit testing engine (`hallow test`).
//!
//! Executes declarative TOML test suites against real compiled [`PiiFirewall`],
//! [`LookupRegistry`], [`PipelineEngine`], and `[destinations]` routing rules on
//! an [`EventTape`], mirroring production execution semantics in `server.rs`.

use crate::config::HallowConfig;
use crate::destinations::{DestSignal, DestinationConfig, DestinationsConfig, push_json_str};
use crate::lookup::LookupRegistry;
use crate::pii::PiiFirewall;
use crate::pipeline::{PipelineEngine, PipelineVmState};
use crate::sources::mini_json;
use crate::tape::{EventKind, EventTape, FieldValue};
use regex_automata::meta::Regex as MetaRegex;
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::sync::atomic::Ordering;
use std::time::Instant;

// ============================================================================
// 1. Declarative TOML Test Suite Schema
// ============================================================================

/// Top-level declarative pipeline test suite loaded from TOML (`[[tests]]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PipelineTestSuite {
    /// Ordered list of test cases evaluated sequentially against the compiled config.
    pub tests: Vec<PipelineTestCase>,
}

/// Single declarative pipeline test case (`[[tests]]`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PipelineTestCase {
    /// Human-readable test case identifier.
    pub name: String,
    /// Telemetry signal (`"logs"`, `"traces"`, or `"metrics"`; default `"logs"`).
    #[serde(default = "default_signal")]
    pub signal: String,
    /// Input event payload and attributes fed into the `EventTape`.
    #[serde(default)]
    pub input: TestInput,
    /// Expected post-pipeline, post-PII, and destination routing assertions.
    #[serde(default)]
    pub expect: TestExpect,
}

fn default_signal() -> String {
    "logs".to_owned()
}

/// Input severity accepting either an OTLP severity number (`0..=24`) or a level
/// name (`"TRACE"`, `"DEBUG"`, `"INFO"`, `"WARN"`, `"ERROR"`, `"FATAL"`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum TestSeverity {
    /// Numeric OTLP severity (`1`=TRACE, `5`=DEBUG, `9`=INFO, `13`=WARN, `17`=ERROR, `21`=FATAL).
    Number(u8),
    /// Case-insensitive severity level text (e.g. `"ERROR"`, `"WARN"`, `"INFO"`).
    Text(String),
}

impl Default for TestSeverity {
    fn default() -> Self {
        Self::Number(9)
    }
}

impl TestSeverity {
    /// Resolve this severity specifier into a validated OTLP severity number (`0..=24`).
    ///
    /// # Errors
    /// Returns an error string if the numeric value exceeds `24` or the text level is unknown.
    pub fn to_otlp_number(&self) -> Result<u8, String> {
        match self {
            Self::Number(n) => {
                if *n <= 24 {
                    Ok(*n)
                } else {
                    Err(format!(
                        "invalid OTLP severity number {n} (expected 0..=24)"
                    ))
                }
            }
            Self::Text(raw) => {
                let trimmed = raw.trim();
                if let Ok(n) = trimmed.parse::<u8>() {
                    return if n <= 24 {
                        Ok(n)
                    } else {
                        Err(format!(
                            "invalid OTLP severity number {n} (expected 0..=24)"
                        ))
                    };
                }
                match trimmed.to_ascii_uppercase().as_str() {
                    "TRACE" => Ok(1),
                    "DEBUG" => Ok(5),
                    "INFO" => Ok(9),
                    "WARN" | "WARNING" => Ok(13),
                    "ERROR" | "ERR" => Ok(17),
                    "FATAL" | "CRITICAL" | "CRIT" | "EMERG" | "EMERGENCY" | "ALERT" => Ok(21),
                    _ => Err(format!(
                        "unknown severity '{raw}' (expected 0..=24 or TRACE/DEBUG/INFO/WARN/ERROR/FATAL)"
                    )),
                }
            }
        }
    }
}

/// Synthetic input telemetry event constructed on an [`EventTape`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TestInput {
    /// Initial `service.name`.
    pub service: String,
    /// Initial severity (`u8` or level string; default `9` / `INFO`).
    pub severity: TestSeverity,
    /// Event timestamp in Unix nanoseconds (`0` uses a deterministic synthetic timestamp).
    pub timestamp_ns: u64,
    /// Raw event body (`_raw` / `body`).
    pub body: String,
    /// Initial string attributes attached to the event before pipeline execution.
    pub attributes: BTreeMap<String, String>,
}

/// Declarative assertions checked after pipeline execution, PII redaction, and destination routing.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TestExpect {
    /// Expected drop state. `Some(true)` asserts dropped; `Some(false)` or `None` asserts kept.
    pub dropped: Option<bool>,
    /// Assert exact final `service.name`.
    pub service: Option<String>,
    /// Assert final OTLP severity is `>= min_severity`.
    pub min_severity: Option<u8>,
    /// Assert final OTLP severity is `<= max_severity`.
    pub max_severity: Option<u8>,
    /// Assert exact final event body equality.
    pub body_equals: Option<String>,
    /// Assert final event body contains every substring in this list.
    pub body_contains: Vec<String>,
    /// Assert final event body contains none of the substrings in this list.
    pub body_not_contains: Vec<String>,
    /// Assert final event body matches this `regex_automata` regex (not trimmed).
    pub body_regex: Option<String>,
    /// Assert exact stringified field values present on the [`EventTape`].
    pub fields: BTreeMap<String, String>,
    /// Assert these field keys are absent (or tombstoned) on the [`EventTape`].
    pub absent_fields: Vec<String>,
    /// Assert the matched pipeline route's `output` tag equals this string.
    pub route_output: Option<String>,
    /// Assert exact ordered deduplicated destination targets matched from `cfg.destinations.routes`.
    pub destinations: Option<Vec<String>>,
    /// Assert at least this many PII redactions occurred across body and attributes.
    pub pii_redactions_min: Option<u64>,
    /// Assert at most this many PII redactions occurred across body and attributes.
    pub pii_redactions_max: Option<u64>,
}

// ============================================================================
// 2. Execution Result & Report Types
// ============================================================================

/// Outcome and captured final state for a single [`PipelineTestCase`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestCaseResult {
    /// Test case name.
    pub name: String,
    /// `true` when every assertion succeeded (`failures.is_empty()`).
    pub passed: bool,
    /// Whether the event was dropped by a pipeline step (`filter`, `drop_event`, `sample`, `suppress`).
    pub dropped: bool,
    /// Final event `service.name` after execution.
    pub final_service: String,
    /// Final event OTLP severity number after execution.
    pub final_severity: u8,
    /// Final event body after execution and PII redaction.
    pub final_body: String,
    /// Logical pipeline route `output` tag, if a pipeline route matched.
    pub route_output: Option<String>,
    /// Ordered, deduplicated destination target names matched for non-dropped events.
    pub matched_destinations: Vec<String>,
    /// Total PII redactions (including dropped fields) recorded for this test case.
    pub pii_redactions: u64,
    /// Human-readable assertion failure messages (empty when `passed == true`).
    pub failures: Vec<String>,
}

/// Aggregated execution report returned by [`run_pipeline_tests`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestSuiteReport {
    /// Total number of executed test cases.
    pub total: usize,
    /// Number of test cases that passed.
    pub passed: usize,
    /// Number of test cases that failed.
    pub failed: usize,
    /// Total suite execution time in milliseconds.
    pub elapsed_ms: u64,
    /// Per-case detailed execution results in declaration order.
    pub cases: Vec<TestCaseResult>,
}

impl TestSuiteReport {
    /// Returns `true` when every test case in the suite passed (`failed == 0`).
    pub const fn all_passed(&self) -> bool {
        self.failed == 0
    }

    /// Serialize this report as compact machine-readable JSON.
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(256 + self.cases.len() * 192);
        let _ = write!(
            out,
            "{{\"total\":{},\"passed\":{},\"failed\":{},\"all_passed\":{},\"elapsed_ms\":{},\"cases\":[",
            self.total,
            self.passed,
            self.failed,
            self.all_passed(),
            self.elapsed_ms
        );
        for (idx, c) in self.cases.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str("{\"name\":");
            push_json_str(&mut out, &c.name);
            let _ = write!(
                out,
                ",\"passed\":{},\"dropped\":{},\"final_service\":",
                c.passed, c.dropped
            );
            push_json_str(&mut out, &c.final_service);
            let _ = write!(
                out,
                ",\"final_severity\":{},\"final_body\":",
                c.final_severity
            );
            push_json_str(&mut out, &c.final_body);
            out.push_str(",\"route_output\":");
            match &c.route_output {
                Some(tag) => push_json_str(&mut out, tag),
                None => out.push_str("null"),
            }
            out.push_str(",\"matched_destinations\":[");
            for (di, d) in c.matched_destinations.iter().enumerate() {
                if di > 0 {
                    out.push(',');
                }
                push_json_str(&mut out, d);
            }
            let _ = write!(
                out,
                "],\"pii_redactions\":{},\"failures\":[",
                c.pii_redactions
            );
            for (fi, f) in c.failures.iter().enumerate() {
                if fi > 0 {
                    out.push(',');
                }
                push_json_str(&mut out, f);
            }
            out.push_str("]}");
        }
        out.push_str("]}");
        out
    }

    /// Render a human-readable `PASS`/`FAIL` report with exact failure diagnostics.
    pub fn to_text(&self) -> String {
        let mut out = String::with_capacity(128 + self.cases.len() * 64);
        for c in &self.cases {
            let status = if c.passed { "PASS" } else { "FAIL" };
            let _ = writeln!(out, "{status} {}", c.name);
            for failure in &c.failures {
                let _ = writeln!(out, "  - {failure}");
            }
        }
        let _ = writeln!(
            out,
            "\nSummary: {}/{} passed, {} failed ({}ms)",
            self.passed, self.total, self.failed, self.elapsed_ms
        );
        out
    }
}

// ============================================================================
// 3. Real Pipeline, PII & Destination Route Execution Engine
// ============================================================================

/// Pre-validated destination routing table mirroring `crate::destinations::router`.
struct CompiledDestRoutes<'a> {
    enabled: bool,
    enabled_dests: Vec<&'a DestinationConfig>,
    routes: Vec<CompiledDestRoute<'a>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DestPoolMode {
    Fanout,
    Weighted,
    Failover,
}

struct CompiledDestRoute<'a> {
    match_signal: Option<DestSignal>,
    match_service: &'a str,
    targets: Vec<&'a DestinationConfig>,
    weighted_ring: Vec<&'a DestinationConfig>,
    pool_mode: DestPoolMode,
    final_route: bool,
    cursor: usize,
}

impl<'a> CompiledDestRoutes<'a> {
    fn compile(cfg: &'a DestinationsConfig) -> Result<Self, String> {
        if !cfg.enabled || cfg.destinations.is_empty() {
            return Ok(Self {
                enabled: false,
                enabled_dests: Vec::new(),
                routes: Vec::new(),
            });
        }

        let mut enabled_dests = Vec::new();
        let mut name_to_dest: HashMap<&'a str, &'a DestinationConfig> = HashMap::new();
        for d in &cfg.destinations {
            if !d.enabled {
                continue;
            }
            let name = d.name.trim();
            if name.is_empty() {
                return Err("enabled destination requires non-empty name".to_owned());
            }
            if name_to_dest.contains_key(name) {
                return Err(format!("duplicate destination name '{name}'"));
            }
            name_to_dest.insert(name, d);
            enabled_dests.push(d);
        }

        if enabled_dests.is_empty() {
            return Ok(Self {
                enabled: false,
                enabled_dests,
                routes: Vec::new(),
            });
        }

        let mut routes = Vec::with_capacity(cfg.routes.len());
        for r in &cfg.routes {
            let match_signal = match r.match_signal.trim().to_ascii_lowercase().as_str() {
                "" | "*" => None,
                "logs" => Some(DestSignal::Logs),
                "metrics" => Some(DestSignal::Metrics),
                "traces" => Some(DestSignal::Traces),
                other => {
                    return Err(format!(
                        "destination route '{}' has invalid match_signal '{other}'",
                        r.name
                    ));
                }
            };
            let pool_mode = match r.pool_mode.trim().to_ascii_lowercase().as_str() {
                "" | "fanout" => DestPoolMode::Fanout,
                "weighted" => DestPoolMode::Weighted,
                "failover" => DestPoolMode::Failover,
                other => {
                    return Err(format!(
                        "destination route '{}' has invalid pool_mode '{other}'",
                        r.name
                    ));
                }
            };
            let mut targets = Vec::with_capacity(r.targets.len());
            let mut weighted_ring = Vec::new();
            for tname in &r.targets {
                let Some(&dest) = name_to_dest.get(tname.trim()) else {
                    return Err(format!(
                        "destination route '{}' references unknown destination '{tname}'",
                        r.name
                    ));
                };
                targets.push(dest);
                let weight = dest.weight.clamp(1, 100);
                for _ in 0..weight {
                    weighted_ring.push(dest);
                }
            }
            routes.push(CompiledDestRoute {
                match_signal,
                match_service: r.match_service.trim(),
                targets,
                weighted_ring,
                pool_mode,
                final_route: r.final_route,
                cursor: 0,
            });
        }

        Ok(Self {
            enabled: true,
            enabled_dests,
            routes,
        })
    }

    fn evaluate(&mut self, signal: DestSignal, service: &str) -> Vec<String> {
        if !self.enabled {
            return Vec::new();
        }
        let mut matched: Vec<String> = Vec::new();
        if self.routes.is_empty() {
            for d in &self.enabled_dests {
                if d.accepts_signal(signal) {
                    push_unique(&mut matched, d.name.trim());
                }
            }
            return matched;
        }

        for route in &mut self.routes {
            if let Some(req_sig) = route.match_signal
                && req_sig != signal
            {
                continue;
            }
            if !glob_matches(route.match_service, service) {
                continue;
            }
            match route.pool_mode {
                DestPoolMode::Fanout => {
                    for d in &route.targets {
                        if d.accepts_signal(signal) {
                            push_unique(&mut matched, d.name.trim());
                        }
                    }
                }
                DestPoolMode::Weighted => {
                    if !route.weighted_ring.is_empty() {
                        let slot = route.cursor % route.weighted_ring.len();
                        route.cursor = route.cursor.wrapping_add(1);
                        let d = route.weighted_ring[slot];
                        if d.accepts_signal(signal) {
                            push_unique(&mut matched, d.name.trim());
                        }
                    }
                }
                DestPoolMode::Failover => {
                    if let Some(primary) = route.targets.iter().find(|d| d.accepts_signal(signal)) {
                        push_unique(&mut matched, primary.name.trim());
                    }
                }
            }
            if route.final_route {
                break;
            }
        }
        matched
    }
}

struct PreparedCase<'a> {
    case: &'a PipelineTestCase,
    event_kind: EventKind,
    dest_signal: DestSignal,
    severity: u8,
    body_regex: Option<MetaRegex>,
}

fn prepare_cases(suite: &PipelineTestSuite) -> Result<Vec<PreparedCase<'_>>, String> {
    let mut prepared = Vec::with_capacity(suite.tests.len());
    for (idx, case) in suite.tests.iter().enumerate() {
        if case.name.trim().is_empty() {
            return Err(format!("test case #{idx} requires a non-empty name"));
        }
        let (event_kind, dest_signal) = parse_signal(&case.signal)
            .ok_or_else(|| format!("test '{}': unsupported signal '{}'", case.name, case.signal))?;
        let severity = case
            .input
            .severity
            .to_otlp_number()
            .map_err(|e| format!("test '{}': {e}", case.name))?;
        let body_regex = match &case.expect.body_regex {
            Some(pat) => Some(MetaRegex::new(pat).map_err(|err| {
                format!("test '{}': invalid body_regex '{pat}': {err}", case.name)
            })?),
            None => None,
        };
        prepared.push(PreparedCase {
            case,
            event_kind,
            dest_signal,
            severity,
            body_regex,
        });
    }
    Ok(prepared)
}

/// Compile `cfg`'s real [`PiiFirewall`], [`LookupRegistry`], [`PipelineEngine`], and
/// `[destinations]` routing rules, then execute every test case defined in `suite_toml`.
///
/// # Errors
/// JSON request body accepted by `POST /api/v1/test` and `POST /-/test`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PipelineTestApiRequest {
    /// Optional inline Hallow TOML configuration (when omitted, falls back to active config).
    pub config_toml: Option<String>,
    /// Declarative `[[tests]]` TOML test suite evaluated against the configuration.
    pub suite_toml: String,
    /// Optional worker group name used on a Fleet Leader when `config_toml` is omitted.
    pub group: Option<String>,
}

/// Parse a JSON request body for `POST /api/v1/test` / `POST /-/test`.
///
/// Accepts `suite_toml` (aliases: `tests_toml`, `suite`), optional `config_toml`
/// (alias: `config`), and optional `group`.
///
/// # Errors
/// Returns a human-readable error if the payload is not a valid JSON object or
/// omits a non-empty `suite_toml`.
pub fn parse_pipeline_test_request_json(raw: &str) -> Result<PipelineTestApiRequest, String> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return Err("pipeline test request body must be a JSON object".to_owned());
    }
    let mut req = PipelineTestApiRequest::default();
    let ok = mini_json::for_each_object_field(trimmed.as_bytes(), |k, v| match k {
        "config_toml" | "config" => {
            let s = mini_json::value_as_string(v);
            if !s.trim().is_empty() {
                req.config_toml = Some(s);
            }
        }
        "suite_toml" | "tests_toml" | "suite" => {
            req.suite_toml = mini_json::value_as_string(v);
        }
        "group" => {
            let s = mini_json::value_as_string(v);
            if !s.trim().is_empty() {
                req.group = Some(s);
            }
        }
        _ => {}
    });
    if !ok {
        return Err("invalid JSON in pipeline test request".to_owned());
    }
    if req.suite_toml.trim().is_empty() {
        return Err("missing required 'suite_toml' field".to_owned());
    }
    Ok(req)
}

/// Execute a parsed HTTP API pipeline test request against either its inline `config_toml`,
/// the caller's live `fallback_cfg`, or `HallowConfig::default()`.
///
/// # Errors
/// Returns a diagnostic error string on invalid `config_toml`, invalid `suite_toml`, or
/// compilation failures.
pub fn run_pipeline_tests_api(
    req: &PipelineTestApiRequest,
    fallback_cfg: Option<&HallowConfig>,
) -> Result<TestSuiteReport, String> {
    if let Some(raw_cfg) = req.config_toml.as_deref() {
        let cfg = HallowConfig::from_toml_str(raw_cfg)
            .map_err(|err| format!("invalid config_toml: {err}"))?;
        return run_pipeline_tests(&cfg, &req.suite_toml);
    }
    if let Some(cfg) = fallback_cfg {
        return run_pipeline_tests(cfg, &req.suite_toml);
    }
    let default_cfg = HallowConfig::default();
    run_pipeline_tests(&default_cfg, &req.suite_toml)
}

/// Execute a declarative TOML pipeline test suite against a validated [`HallowConfig`].
///
/// # Errors
/// Returns a diagnostic error string if `suite_toml` fails TOML parsing, contains no tests,
/// has an invalid signal/severity/`body_regex`, or if `cfg`'s PII/lookup/pipeline/destination
/// configuration fails compilation.
pub fn run_pipeline_tests(cfg: &HallowConfig, suite_toml: &str) -> Result<TestSuiteReport, String> {
    let started = Instant::now();
    let suite: PipelineTestSuite =
        toml::from_str(suite_toml).map_err(|err| format!("invalid test suite TOML: {err}"))?;
    if suite.tests.is_empty() {
        return Err("pipeline test suite contains no [[tests]] cases".to_owned());
    }

    let prepared = prepare_cases(&suite)?;

    let pii = PiiFirewall::compile(&cfg.pii)
        .map_err(|err| format!("failed to compile [pii] config: {err}"))?;
    let lookups = LookupRegistry::load(&cfg.lookups)
        .map_err(|err| format!("failed to load [lookups] config: {err}"))?;
    let pipelines = PipelineEngine::compile(&cfg.pipelines)
        .map_err(|err| format!("failed to compile [pipelines] config: {err}"))?;
    let mut dest_routes = CompiledDestRoutes::compile(&cfg.destinations)?;

    let mut tape = EventTape::default();
    let mut vm = PipelineVmState::new(&pipelines, Some(&pii));
    let mut pii_cache = pii.new_cache();

    let mut results = Vec::with_capacity(prepared.len());
    let mut passed_count = 0usize;

    for (idx, item) in prepared.iter().enumerate() {
        let res = execute_single_case(
            idx,
            item,
            &mut tape,
            &pipelines,
            &mut vm,
            &pii,
            &mut pii_cache,
            &lookups,
            &mut dest_routes,
        );
        if res.passed {
            passed_count += 1;
        }
        results.push(res);
    }

    let total = results.len();
    let failed = total.saturating_sub(passed_count);
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    Ok(TestSuiteReport {
        total,
        passed: passed_count,
        failed,
        elapsed_ms,
        cases: results,
    })
}

#[allow(clippy::too_many_arguments)]
fn execute_single_case(
    idx: usize,
    item: &PreparedCase<'_>,
    tape: &mut EventTape,
    pipelines: &PipelineEngine,
    vm: &mut PipelineVmState,
    pii: &PiiFirewall,
    pii_cache: &mut crate::pii::PiiCache,
    lookups: &LookupRegistry,
    dest_routes: &mut CompiledDestRoutes<'_>,
) -> TestCaseResult {
    tape.clear();
    let ts = if item.case.input.timestamp_ns == 0 {
        1_700_000_000_000_000_000_u64.saturating_add((idx as u64).saturating_mul(1_000_000))
    } else {
        item.case.input.timestamp_ns
    };
    let mut ev_idx = tape.push_event(
        item.event_kind,
        ts,
        item.severity,
        item.case.input.service.as_bytes(),
        item.case.input.body.as_bytes(),
    );
    for (k, v) in &item.case.input.attributes {
        let _ = tape.set_str(ev_idx, k.as_bytes(), v.as_bytes());
    }

    let pii_before = pii.metrics().redactions_total.load(Ordering::Relaxed);
    let mut dropped = false;
    let mut matched_any_route = false;
    let mut route_output = None;

    if pipelines.is_enabled() {
        let outcome =
            pipelines.execute_event(tape, ev_idx, vm, Some(pii), Some(lookups), ts / 1_000_000);
        dropped = outcome.dropped;
        ev_idx = tape.first_kept(ev_idx).unwrap_or(ev_idx);
        matched_any_route = outcome.matched_any_route;
        route_output = outcome
            .output_idx
            .and_then(|out_idx| pipelines.output_name(out_idx).map(str::to_owned));
    }

    // Exact production parity with `server.rs::process_log_shard_batch`:
    // run standalone PII firewall when event survived and no pipeline route handled it.
    if !dropped && !matched_any_route && pii.is_enabled() {
        let _ = pii.redact_event_cached(tape, ev_idx, pii_cache);
    }

    let pii_after = pii.metrics().redactions_total.load(Ordering::Relaxed);
    let pii_redactions = pii_after.saturating_sub(pii_before);

    let (final_service, final_severity, final_body) = match tape.event(ev_idx) {
        Some(meta) => (
            String::from_utf8_lossy(tape.slice(meta.service)).into_owned(),
            meta.severity,
            String::from_utf8_lossy(tape.slice(meta.body)).into_owned(),
        ),
        None => (
            item.case.input.service.clone(),
            item.severity,
            item.case.input.body.clone(),
        ),
    };

    let matched_destinations = if dropped {
        Vec::new()
    } else {
        dest_routes.evaluate(item.dest_signal, &final_service)
    };

    let failures = evaluate_assertions(
        &item.case.expect,
        item.body_regex.as_ref(),
        tape,
        ev_idx,
        dropped,
        &final_service,
        final_severity,
        &final_body,
        route_output.as_deref(),
        &matched_destinations,
        pii_redactions,
    );

    TestCaseResult {
        name: item.case.name.clone(),
        passed: failures.is_empty(),
        dropped,
        final_service,
        final_severity,
        final_body,
        route_output,
        matched_destinations,
        pii_redactions,
        failures,
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_assertions(
    expect: &TestExpect,
    body_regex: Option<&MetaRegex>,
    tape: &EventTape,
    ev_idx: usize,
    dropped: bool,
    final_service: &str,
    final_severity: u8,
    final_body: &str,
    route_output: Option<&str>,
    matched_destinations: &[String],
    pii_redactions: u64,
) -> Vec<String> {
    let mut failures = Vec::new();

    let expect_dropped = expect.dropped.unwrap_or(false);
    if expect_dropped && !dropped {
        failures.push("expected event to be dropped, but it was kept".to_owned());
    } else if !expect_dropped && dropped {
        failures.push("expected event not to be dropped, but it was dropped".to_owned());
    }

    if let Some(ref exp_svc) = expect.service
        && final_service != exp_svc
    {
        failures.push(format!(
            "service mismatch: expected {exp_svc:?}, got {final_service:?}"
        ));
    }

    if let Some(min_sev) = expect.min_severity
        && final_severity < min_sev
    {
        failures.push(format!(
            "severity {final_severity} is below min_severity {min_sev}"
        ));
    }

    if let Some(max_sev) = expect.max_severity
        && final_severity > max_sev
    {
        failures.push(format!(
            "severity {final_severity} exceeds max_severity {max_sev}"
        ));
    }

    check_body_assertions(expect, body_regex, final_body, &mut failures);
    check_field_assertions(expect, tape, ev_idx, &mut failures);

    if let Some(ref exp_out) = expect.route_output
        && route_output != Some(exp_out.as_str())
    {
        failures.push(format!(
            "route_output mismatch: expected Some({exp_out:?}), got {route_output:?}"
        ));
    }

    if let Some(ref exp_dests) = expect.destinations
        && matched_destinations != exp_dests.as_slice()
    {
        failures.push(format!(
            "destinations mismatch: expected {exp_dests:?}, got {matched_destinations:?}"
        ));
    }

    if let Some(min_r) = expect.pii_redactions_min
        && pii_redactions < min_r
    {
        failures.push(format!(
            "pii_redactions {pii_redactions} is below pii_redactions_min {min_r}"
        ));
    }

    if let Some(max_r) = expect.pii_redactions_max
        && pii_redactions > max_r
    {
        failures.push(format!(
            "pii_redactions {pii_redactions} exceeds pii_redactions_max {max_r}"
        ));
    }

    failures
}

fn check_body_assertions(
    expect: &TestExpect,
    body_regex: Option<&MetaRegex>,
    final_body: &str,
    failures: &mut Vec<String>,
) {
    if let Some(ref exp_body) = expect.body_equals
        && final_body != exp_body
    {
        failures.push(format!(
            "body_equals mismatch: expected {exp_body:?}, got {final_body:?}"
        ));
    }

    for needle in &expect.body_contains {
        if !final_body.contains(needle.as_str()) {
            failures.push(format!(
                "body missing expected substring {needle:?} (actual={final_body:?})"
            ));
        }
    }

    for needle in &expect.body_not_contains {
        if final_body.contains(needle.as_str()) {
            failures.push(format!(
                "body contains forbidden substring {needle:?} (actual={final_body:?})"
            ));
        }
    }

    if let (Some(pat), Some(re)) = (&expect.body_regex, body_regex)
        && !re.is_match(final_body.as_bytes())
    {
        failures.push(format!(
            "body did not match regex {pat:?} (actual={final_body:?})"
        ));
    }
}

fn check_field_assertions(
    expect: &TestExpect,
    tape: &EventTape,
    ev_idx: usize,
    failures: &mut Vec<String>,
) {
    for (key, exp_val) in &expect.fields {
        match tape.get_field(ev_idx, key.as_bytes()) {
            Some(fv) => {
                let actual = stringify_field(tape, fv);
                if actual != *exp_val {
                    failures.push(format!(
                        "field {key:?} mismatch: expected {exp_val:?}, got {actual:?}"
                    ));
                }
            }
            None => {
                failures.push(format!(
                    "expected field {key:?} = {exp_val:?}, but field is absent"
                ));
            }
        }
    }

    for key in &expect.absent_fields {
        if let Some(fv) = tape.get_field(ev_idx, key.as_bytes()) {
            let actual = stringify_field(tape, fv);
            failures.push(format!(
                "expected field {key:?} to be absent, but found {actual:?}"
            ));
        }
    }
}

fn parse_signal(raw: &str) -> Option<(EventKind, DestSignal)> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "logs" | "log" => Some((EventKind::Log, DestSignal::Logs)),
        "traces" | "trace" => Some((EventKind::TraceSpan, DestSignal::Traces)),
        "metrics" | "metric" => Some((EventKind::MetricPoint, DestSignal::Metrics)),
        _ => None,
    }
}

fn stringify_field(tape: &EventTape, fv: FieldValue) -> String {
    match fv {
        FieldValue::Str(r) => String::from_utf8_lossy(tape.slice(r)).into_owned(),
        FieldValue::Int(n) => n.to_string(),
        FieldValue::Float(x) => x.to_string(),
        FieldValue::Bool(b) => {
            if b {
                "true".to_owned()
            } else {
                "false".to_owned()
            }
        }
        FieldValue::Null => "null".to_owned(),
    }
}

fn push_unique(list: &mut Vec<String>, item: &str) {
    if !list.iter().any(|existing| existing == item) {
        list.push(item.to_owned());
    }
}

/// Glob pattern matching supporting `*` wildcards (matches `destinations/router.rs::service_matches`
/// semantics for `""`, `"*"`, `"prefix*"`, and exact strings, plus general `*` globs).
fn glob_matches(pattern: &str, text: &str) -> bool {
    if pattern.is_empty() || pattern == "*" {
        return true;
    }
    if !pattern.contains('*') {
        return pattern == text;
    }
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pat_idx, mut txt_idx) = (0usize, 0usize);
    let mut wildcard_pat: Option<usize> = None;
    let mut backtrack_txt = 0usize;

    while txt_idx < t.len() {
        if pat_idx < p.len() && p[pat_idx] == t[txt_idx] {
            pat_idx += 1;
            txt_idx += 1;
        } else if pat_idx < p.len() && p[pat_idx] == b'*' {
            wildcard_pat = Some(pat_idx);
            pat_idx += 1;
            backtrack_txt = txt_idx;
        } else if let Some(wp) = wildcard_pat {
            pat_idx = wp + 1;
            backtrack_txt += 1;
            txt_idx = backtrack_txt;
        } else {
            return false;
        }
    }
    while pat_idx < p.len() && p[pat_idx] == b'*' {
        pat_idx += 1;
    }
    pat_idx == p.len()
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn end_to_end_json_pii_eval_csv_ocsf_drop_suppress_and_dest_routing() -> Result<(), String> {
        let dir = std::env::temp_dir().join(format!("hallow-pt-e2e-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let csv_path = dir.join("owners.csv");
        fs::write(&csv_path, b"host,team\nweb-01,payments\n").map_err(|e| e.to_string())?;

        let cfg_toml = format!(
            r#"
[pii]
enabled = true
default_action = "mask"
mask_keep_last = 4

[[lookups.csv]]
name = "owners"
path = "{}"
key_column = "host"

[pipelines]
enabled = true

[[pipelines.routes]]
name = "drop-health"
filter = 'body contains "healthcheck"'
pipeline = "drop_pipe"
output = "dropped"
final_route = true

[[pipelines.routes]]
name = "sec-json"
filter = 'service == "checkout-api" && body starts_with "{{"'
pipeline = "sec_norm"
output = "siem-ocsf"
final_route = true

[[pipelines.routes]]
name = "kv-suppress"
filter = 'service == "kv-svc"'
pipeline = "kv_pipe"
output = "ops-kv"
final_route = true

[[pipelines.routes]]
name = "syslog-parse"
filter = 'service == "syslog-raw"'
pipeline = "syslog_pipe"
output = "syslog-out"
final_route = true

[[pipelines.pipelines]]
name = "drop_pipe"
steps = [
  {{ type = "drop_event" }}
]

[[pipelines.pipelines]]
name = "sec_norm"
steps = [
  {{ type = "parse_json" }},
  {{ type = "redact_pii" }},
  {{ type = "enrich_csv", table = "owners", match_field = "host", prefix = "asset." }},
  {{ type = "eval", field = "score", expr = "10 + 5" }},
  {{ type = "eval", field = "ratio", expr = "3.5" }},
  {{ type = "eval", field = "is_high", expr = "true" }},
  {{ type = "rename", from = "asset.team", to = "owner_team" }},
  {{ type = "drop_fields", fields = ["debug_secret"] }},
  {{ type = "set", field = "env", value = "prod" }},
  {{ type = "normalize_schema", schema = "ocsf" }}
]

[[pipelines.pipelines]]
name = "kv_pipe"
steps = [
  {{ type = "parse_kv" }},
  {{ type = "suppress", key_field = "dedup_id", window_ms = 5000 }}
]

[[pipelines.pipelines]]
name = "syslog_pipe"
steps = [
  {{ type = "parse_syslog" }}
]

[destinations]
enabled = true

[[destinations.destinations]]
name = "siem_splunk"
kind = "splunk_hec"
endpoint = "https://splunk.internal:8088"
weight = 2

[[destinations.destinations]]
name = "archive_ch"
kind = "clickhouse"
endpoint = "http://ch.internal:8123"
weight = 1

[[destinations.destinations]]
name = "metrics_prom"
kind = "prom_remote_write"
endpoint = "http://prom.internal:9090/api/v1/write"

[[destinations.destinations]]
name = "disabled_sink"
enabled = false
kind = "loki"
endpoint = "http://loki.internal:3100"

[[destinations.routes]]
name = "checkout-fanout"
match_signal = "logs"
match_service = "checkout*"
targets = ["siem_splunk", "archive_ch"]
pool_mode = "fanout"
final_route = true

[[destinations.routes]]
name = "metrics-route"
match_signal = "metrics"
match_service = "*"
targets = ["metrics_prom"]
pool_mode = "fanout"
final_route = true

[[destinations.routes]]
name = "fallback-failover"
match_signal = "*"
match_service = "*svc"
targets = ["archive_ch", "siem_splunk"]
pool_mode = "failover"
final_route = false

[[destinations.routes]]
name = "catchall-weighted"
match_signal = "logs"
match_service = ""
targets = ["siem_splunk", "archive_ch"]
pool_mode = "weighted"
final_route = true
"#,
            csv_path.display().to_string().replace('\\', "\\\\")
        );

        let cfg = HallowConfig::from_toml_str(&cfg_toml).map_err(|e| e.to_string())?;

        let suite_toml = r#"
[[tests]]
name = "json_pii_eval_csv_ocsf_and_fanout"
signal = "logs"
[tests.input]
service = "checkout-api"
severity = "ERROR"
body = '{"host":"web-01","user":"alice@corp.io","ssn":"123-45-6789","src_ip":"10.0.0.5","debug_secret":"dropme","empty_val":null}'
[tests.input.attributes]
region = "us-east-1"
[tests.expect]
dropped = false
service = "checkout-api"
min_severity = 17
max_severity = 20
body_contains = ["***-**-6789", "web-01"]
body_not_contains = ["123-45-6789", "alice@corp.io"]
body_regex = '\*\*\*-\*\*-6789'
route_output = "siem-ocsf"
destinations = ["siem_splunk", "archive_ch"]
pii_redactions_min = 2
pii_redactions_max = 10
absent_fields = ["debug_secret", "src_ip"]
[tests.expect.fields]
owner_team = "payments"
"src_endpoint.ip" = "10.0.0.5"
"metadata.product.name" = "hallow"
score = "15"
ratio = "3.5"
is_high = "true"
empty_val = "null"
env = "prod"
region = "us-east-1"

[[tests]]
name = "healthcheck_dropped"
[tests.input]
service = "checkout-api"
severity = 9
body = "GET /healthcheck 200 OK"
[tests.expect]
dropped = true
route_output = "dropped"
destinations = []

[[tests]]
name = "kv_suppress_first_kept"
[tests.input]
service = "kv-svc"
severity = "WARN"
timestamp_ns = 1700000001000000000
body = "dedup_id=abc123 status=503"
[tests.expect]
dropped = false
min_severity = 13
max_severity = 13
route_output = "ops-kv"
destinations = ["archive_ch", "siem_splunk"]
[tests.expect.fields]
dedup_id = "abc123"
status = "503"

[[tests]]
name = "kv_suppress_duplicate_dropped"
[tests.input]
service = "kv-svc"
severity = "WARN"
timestamp_ns = 1700000002000000000
body = "dedup_id=abc123 status=503"
[tests.expect]
dropped = true
route_output = "ops-kv"
destinations = []

[[tests]]
name = "syslog_severity_and_service_parse"
[tests.input]
service = "syslog-raw"
severity = "DEBUG"
body = "<131>1 2026-01-15T10:00:00Z host1 sshd 42 - - failed password"
[tests.expect]
dropped = false
service = "sshd"
min_severity = 17
max_severity = 17
body_equals = "failed password"
route_output = "syslog-out"
destinations = ["siem_splunk"]

[[tests]]
name = "standalone_pii_when_no_pipeline_route_matches"
[tests.input]
service = "unmatched-svc"
severity = "INFO"
body = "contact bob@example.org for SSN 123-45-6789"
[tests.expect]
dropped = false
body_not_contains = ["bob@example.org", "123-45-6789"]
pii_redactions_min = 2
pii_redactions_max = 2

[[tests]]
name = "metrics_signal_routes_to_prom"
signal = "metrics"
[tests.input]
service = "prom-agent"
severity = "TRACE"
body = "http_requests_total 42"
[tests.expect]
dropped = false
min_severity = 1
max_severity = 4
destinations = ["metrics_prom"]
"#;

        let report = run_pipeline_tests(&cfg, suite_toml)?;
        let _ = fs::remove_dir_all(&dir);

        assert!(report.all_passed(), "failures: {}", report.to_text());
        assert_eq!(report.total, 7);
        assert_eq!(report.passed, 7);
        assert_eq!(report.failed, 0);

        let text = report.to_text();
        assert!(text.contains("PASS json_pii_eval_csv_ocsf_and_fanout"));
        assert!(text.contains("Summary: 7/7 passed, 0 failed"));

        let json = report.to_json();
        assert!(json.contains("\"all_passed\":true"));
        assert!(json.contains("\"total\":7"));
        assert!(json.contains("\"route_output\":\"siem-ocsf\""));
        assert!(json.contains("\"route_output\":null"));
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn collects_every_failure_message_and_renders_fail_text_and_json() -> Result<(), String> {
        let cfg = HallowConfig::from_toml_str(
            r#"
[pii]
enabled = true

[pipelines]
enabled = true

[[pipelines.routes]]
name = "r1"
filter = 'service == "drop-me"'
pipeline = "p_drop"
output = "trash"

[[pipelines.routes]]
name = "r2"
filter = 'service == "app"'
pipeline = "p_keep"
output = "main"

[[pipelines.pipelines]]
name = "p_drop"
steps = [{ type = "drop_event" }]

[[pipelines.pipelines]]
name = "p_keep"
steps = [
  { type = "set", field = "keep_me", value = "actual" },
  { type = "set", field = "unwanted", value = "present" }
]

[destinations]
enabled = true
[[destinations.destinations]]
name = "only_dest"
kind = "loki"
endpoint = "http://127.0.0.1:3100"
"#,
        )
        .map_err(|e| e.to_string())?;

        let suite_toml = r#"
[[tests]]
name = "all_assertions_fail_on_kept"
[tests.input]
service = "app"
severity = "FATAL"
body = "plain hello body"
[tests.expect]
dropped = true
service = "wrong-svc"
min_severity = 24
max_severity = 10
body_equals = "other"
body_contains = ["missing-sub"]
body_not_contains = ["hello"]
body_regex = "^NOMATCH$"
route_output = "other-out"
destinations = ["wrong_dest"]
pii_redactions_min = 1
absent_fields = ["unwanted"]
[tests.expect.fields]
keep_me = "expected"
missing_key = "val"

[[tests]]
name = "unexpected_drop_and_pii_max_fail"
[tests.input]
service = "drop-me"
severity = "17"
body = "dropped event"
[tests.expect]
dropped = false

[[tests]]
name = "pii_max_exceeded"
[tests.input]
service = "unmatched"
severity = "INFO"
body = "leak alice@corp.io and bob@corp.io"
[tests.expect]
pii_redactions_max = 1
"#;

        let report = run_pipeline_tests(&cfg, suite_toml)?;
        assert!(!report.all_passed());
        assert_eq!(report.total, 3);
        assert_eq!(report.passed, 0);
        assert_eq!(report.failed, 3);

        // First case should collect every single mismatch in one pass.
        let first = &report.cases[0];
        assert!(!first.passed);
        assert_eq!(first.failures.len(), 14, "failures={:?}", first.failures);

        let second = &report.cases[1];
        assert!(second.dropped);
        assert!(
            second
                .failures
                .iter()
                .any(|f| f.contains("expected event not to be dropped"))
        );

        let third = &report.cases[2];
        assert!(
            third
                .failures
                .iter()
                .any(|f| f.contains("exceeds pii_redactions_max"))
        );

        let text = report.to_text();
        assert!(text.contains("FAIL all_assertions_fail_on_kept"));
        assert!(text.contains("  - service mismatch"));
        assert!(text.contains("Summary: 0/3 passed, 3 failed"));

        let json = report.to_json();
        assert!(json.contains("\"all_passed\":false"));
        assert!(json.contains("\"failures\":["));
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn validates_errors_signals_severities_regex_whitespace_and_glob_edges() -> Result<(), String> {
        let cfg = HallowConfig::default();

        // Invalid TOML, empty suite, empty name, bad signal, bad severities, bad regex:
        assert!(run_pipeline_tests(&cfg, "[[tests]\nbroken").is_err());
        assert!(run_pipeline_tests(&cfg, "").is_err());
        assert!(run_pipeline_tests(&cfg, "[[tests]]\nname = \"   \"\n").is_err());
        assert!(
            run_pipeline_tests(&cfg, "[[tests]]\nname = \"t\"\nsignal = \"profiles\"\n").is_err()
        );
        assert!(
            run_pipeline_tests(
                &cfg,
                "[[tests]]\nname = \"t\"\n[tests.input]\nseverity = 99\n"
            )
            .is_err()
        );
        assert!(
            run_pipeline_tests(
                &cfg,
                "[[tests]]\nname = \"t\"\n[tests.input]\nseverity = \"99\"\n"
            )
            .is_err()
        );
        assert!(
            run_pipeline_tests(
                &cfg,
                "[[tests]]\nname = \"t\"\n[tests.input]\nseverity = \"BOGUS\"\n"
            )
            .is_err()
        );
        assert!(
            run_pipeline_tests(
                &cfg,
                "[[tests]]\nname = \"t\"\n[tests.expect]\nbody_regex = \"[unclosed\"\n"
            )
            .is_err()
        );

        // Leading/trailing whitespace in body_regex MUST NOT be trimmed.
        let ws_suite = r#"
[[tests]]
name = "regex_preserves_spaces"
signal = "traces"
[tests.input]
service = "trace-svc"
severity = "WARNING"
body = "  exact  "
[tests.expect]
body_regex = "^  exact  $"
min_severity = 13
"#;
        let ws_report = run_pipeline_tests(&cfg, ws_suite)?;
        assert!(ws_report.all_passed());

        // Destination config compilation errors & disabled destinations edge cases:
        let mut bad_dest_cfg = HallowConfig::default();
        bad_dest_cfg.destinations.enabled = true;
        bad_dest_cfg
            .destinations
            .destinations
            .push(DestinationConfig {
                name: String::new(),
                enabled: true,
                endpoint: "http://127.0.0.1:8123".to_owned(),
                ..Default::default()
            });
        assert!(run_pipeline_tests(&bad_dest_cfg, ws_suite).is_err());

        let mut dup_dest_cfg = HallowConfig::default();
        dup_dest_cfg.destinations.enabled = true;
        for _ in 0..2 {
            dup_dest_cfg
                .destinations
                .destinations
                .push(DestinationConfig {
                    name: "dup".to_owned(),
                    enabled: true,
                    endpoint: "http://127.0.0.1:8123".to_owned(),
                    ..Default::default()
                });
        }
        assert!(run_pipeline_tests(&dup_dest_cfg, ws_suite).is_err());

        let mut bad_route_cfg = HallowConfig::default();
        bad_route_cfg.destinations.enabled = true;
        bad_route_cfg
            .destinations
            .destinations
            .push(DestinationConfig {
                name: "d1".to_owned(),
                enabled: true,
                endpoint: "http://127.0.0.1:8123".to_owned(),
                ..Default::default()
            });
        bad_route_cfg
            .destinations
            .routes
            .push(crate::destinations::DestinationRouteConfig {
                name: "bad_sig".to_owned(),
                match_signal: "bogus".to_owned(),
                targets: vec!["d1".to_owned()],
                ..Default::default()
            });
        assert!(run_pipeline_tests(&bad_route_cfg, ws_suite).is_err());

        bad_route_cfg.destinations.routes[0].match_signal = "traces".to_owned();
        bad_route_cfg.destinations.routes[0].pool_mode = "bogus_mode".to_owned();
        assert!(run_pipeline_tests(&bad_route_cfg, ws_suite).is_err());

        bad_route_cfg.destinations.routes[0].pool_mode = "fanout".to_owned();
        bad_route_cfg.destinations.routes[0].targets = vec!["unknown_target".to_owned()];
        assert!(run_pipeline_tests(&bad_route_cfg, ws_suite).is_err());

        // All destinations disabled -> cleanly returns empty matched_destinations.
        let mut all_off_cfg = HallowConfig::default();
        all_off_cfg.destinations.enabled = true;
        all_off_cfg
            .destinations
            .destinations
            .push(DestinationConfig {
                name: "off".to_owned(),
                enabled: false,
                endpoint: "http://127.0.0.1:8123".to_owned(),
                ..Default::default()
            });
        let off_rep = run_pipeline_tests(&all_off_cfg, ws_suite)?;
        assert!(off_rep.all_passed());
        assert!(off_rep.cases[0].matched_destinations.is_empty());

        // Glob matcher edge cases:
        assert!(glob_matches("", "anything"));
        assert!(glob_matches("*", "anything"));
        assert!(glob_matches("pay*", "payments-api"));
        assert!(glob_matches("*api", "payments-api"));
        assert!(glob_matches("pay*api", "payments-api"));
        assert!(glob_matches("pay**", "payments"));
        assert!(!glob_matches("pay*svc", "payments-api"));
        assert!(!glob_matches("exact", "other"));

        // Invalid [pii], [lookups], and [pipelines] config compilation error paths:
        let mut bad_pii_cfg = HallowConfig::default();
        bad_pii_cfg.pii.enabled = true;
        bad_pii_cfg.pii.default_action = crate::pii::PiiAction::Ff1Encrypt;
        bad_pii_cfg.pii.ff1_key_hex = "bad_hex".to_owned();
        assert!(run_pipeline_tests(&bad_pii_cfg, ws_suite).is_err());

        let mut bad_lookup_cfg = HallowConfig::default();
        bad_lookup_cfg
            .lookups
            .csv
            .push(crate::lookup::CsvLookupConfig {
                name: "missing".to_owned(),
                path: "/nonexistent/hallow_missing_lookup_file.csv".to_owned(),
                key_column: "k".to_owned(),
                delimiter: ',',
            });
        assert!(run_pipeline_tests(&bad_lookup_cfg, ws_suite).is_err());

        let mut bad_pipe_cfg = HallowConfig::default();
        bad_pipe_cfg.pipelines.enabled = true;
        bad_pipe_cfg
            .pipelines
            .routes
            .push(crate::pipeline::RouteConfig {
                name: "r_bad".to_owned(),
                filter: "true".to_owned(),
                pipeline: "nonexistent_pipeline".to_owned(),
                output: "default".to_owned(),
                final_route: true,
            });
        assert!(run_pipeline_tests(&bad_pipe_cfg, ws_suite).is_err());

        // Overlapping non-final routes deduplicate repeated destination targets cleanly:
        let dedup_cfg = HallowConfig::from_toml_str(
            r#"
[destinations]
enabled = true
[[destinations.destinations]]
name = "d_shared"
kind = "loki"
endpoint = "http://127.0.0.1:3100"
[[destinations.routes]]
name = "r1"
match_signal = "logs"
match_service = "app*"
targets = ["d_shared"]
final_route = false
[[destinations.routes]]
name = "r2"
match_signal = "logs"
match_service = "*"
targets = ["d_shared"]
final_route = true
"#,
        )
        .map_err(|e| e.to_string())?;
        let dedup_suite = r#"
[[tests]]
name = "dedup_targets"
[tests.input]
service = "app-1"
body = "ok"
[tests.expect]
destinations = ["d_shared"]
"#;
        let dedup_rep = run_pipeline_tests(&dedup_cfg, dedup_suite)?;
        assert!(dedup_rep.all_passed());

        // Direct stringify_field coverage for Bool(false) and severity defaults:
        let tape = EventTape::default();
        assert_eq!(stringify_field(&tape, FieldValue::Bool(false)), "false");
        assert_eq!(TestSeverity::default().to_otlp_number()?, 9);
        assert_eq!(TestSeverity::Text("INFO".to_owned()).to_otlp_number()?, 9);
        assert_eq!(TestSeverity::Text("DEBUG".to_owned()).to_otlp_number()?, 5);
        assert_eq!(TestSeverity::Text("TRACE".to_owned()).to_otlp_number()?, 1);
        assert_eq!(TestSeverity::Text("FATAL".to_owned()).to_otlp_number()?, 21);

        // HTTP API parser & runner coverage (inline config, aliases, fallback, default, errors):
        assert!(parse_pipeline_test_request_json("[]").is_err());
        assert!(parse_pipeline_test_request_json("{invalid").is_err());
        assert!(parse_pipeline_test_request_json("{}").is_err());

        let api_json = r#"{"config":"[pii]\nenabled = true\ndefault_action = \"mask\"\nmask_keep_last = 4\n","tests_toml":"[[tests]]\nname = \"mask_email\"\n[tests.input]\nservice = \"auth\"\nbody = \"login alice@example.com\"\n[tests.expect]\nbody_not_contains = [\"alice@example.com\"]\npii_redactions_min = 1\n","group":"prod","ignored":true}"#;
        let parsed_req = parse_pipeline_test_request_json(api_json)?;
        assert_eq!(parsed_req.group.as_deref(), Some("prod"));
        let api_rep = run_pipeline_tests_api(&parsed_req, None)?;
        assert!(api_rep.all_passed());
        assert_eq!(api_rep.total, 1);

        // Fallback config path when config_toml is omitted:
        let fb_req = parse_pipeline_test_request_json(
            r#"{"suite_toml":"[[tests]]\nname = \"dedup_fb\"\n[tests.input]\nservice = \"app-1\"\nbody = \"ok\"\n[tests.expect]\ndestinations = [\"d_shared\"]\n"}"#,
        )?;
        assert!(run_pipeline_tests_api(&fb_req, Some(&dedup_cfg))?.all_passed());

        // Default config path when both config_toml and fallback_cfg are None:
        let def_req = parse_pipeline_test_request_json(
            r#"{"suite":"[[tests]]\nname = \"default_ok\"\n[tests.input]\nservice = \"svc\"\nbody = \"hi\"\n[tests.expect]\nbody_equals = \"hi\"\n"}"#,
        )?;
        assert!(run_pipeline_tests_api(&def_req, None)?.all_passed());

        // Invalid inline config_toml surfaces a clear diagnostic error:
        let bad_cfg_req = parse_pipeline_test_request_json(
            r#"{"config_toml":"[pii\nbroken","suite_toml":"[[tests]]\nname = \"x\"\n"}"#,
        )?;
        assert!(run_pipeline_tests_api(&bad_cfg_req, None).is_err());
        Ok(())
    }
}
