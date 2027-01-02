//! Cold-Lake Scheduled Pipe Query Alerting Engine (`#![forbid(unsafe_code)]`, 0 new crates).
//!
//! Evaluates declarative Pipe Query Language alerts against archived Cold Lake telemetry
//! (`file://`, `s3://`, `gs://`, `az://`), enforces per-rule intervals and notification
//! cooldowns, persists rules atomically to disk while redacting secrets from public API
//! responses, and dispatches live `HTTP` `POST` alerts to `Webhook`, `Slack`, and `PagerDuty`.

#![forbid(unsafe_code)]

use crate::control::change::hidden_address;
use crate::control::secrets::save_private;
use crate::destinations::push_json_str;
use crate::search::{SearchReport, SearchRequest, parse_search_request};
use crate::sources::{mini_json, unix_now_ns};
use crate::tls::HallowHttpClient;
use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{HeaderValue, Method, Request, Uri};
use http_body_util::Full;
use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

/// Maximum number of Cold Lake alert rules stored in a [`ColdAlertStore`].
pub const MAX_COLD_ALERTS: usize = 100;

/// Default evaluation interval in seconds (`60s`).
pub const DEFAULT_INTERVAL_SECS: u64 = 60;
/// Minimum allowed evaluation interval in seconds (`10s`).
pub const MIN_INTERVAL_SECS: u64 = 10;
/// Maximum allowed evaluation interval in seconds (`24h`).
pub const MAX_INTERVAL_SECS: u64 = 86_400;

/// Default query lookback window in seconds (`5m`).
pub const DEFAULT_LOOKBACK_SECS: u64 = 300;
/// Minimum allowed query lookback window in seconds (`1m`).
pub const MIN_LOOKBACK_SECS: u64 = 60;
/// Maximum allowed query lookback window in seconds (`7d`).
pub const MAX_LOOKBACK_SECS: u64 = 604_800;

/// Default notification cooldown window in seconds (`5m`).
pub const DEFAULT_COOLDOWN_SECS: u64 = 300;
/// Default `PagerDuty` Events API v2 enqueue endpoint.
pub const DEFAULT_PAGERDUTY_URL: &str = "https://events.pagerduty.com/v2/enqueue";

const MAX_NAME_LEN: usize = 120;
const MAX_SOURCE_LEN: usize = 2048;
const MAX_QUERY_LEN: usize = 4096;
const MAX_METRIC_FIELD_LEN: usize = 128;
const MAX_URL_LEN: usize = 2048;
const MAX_TOKEN_LEN: usize = 2048;
const NOTIFY_TIMEOUT: Duration = Duration::from_secs(5);
const FLOAT_EQ_EPSILON: f64 = 1e-9;

/// Declarative Cold Lake scheduled alert rule and its latest evaluation state.
#[derive(Debug, Clone, PartialEq)]
pub struct ColdAlertRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub source: String,
    pub signal: String,
    pub query: String,
    pub distributed: bool,
    pub interval_secs: u64,
    pub lookback_secs: u64,
    pub metric_field: String,
    pub condition_op: String,
    pub threshold: f64,
    pub cooldown_secs: u64,
    pub notify_kind: String,
    pub notify_url: String,
    pub notify_token: String,
    pub last_run_ms: u64,
    pub last_value: f64,
    pub last_status: String,
    pub last_error: String,
    pub last_fired_ms: u64,
    pub fire_count: u64,
}

impl Default for ColdAlertRule {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            enabled: true,
            source: String::new(),
            signal: "logs".to_owned(),
            query: String::new(),
            distributed: false,
            interval_secs: DEFAULT_INTERVAL_SECS,
            lookback_secs: DEFAULT_LOOKBACK_SECS,
            metric_field: "rows_matched".to_owned(),
            condition_op: "gt".to_owned(),
            threshold: 0.0,
            cooldown_secs: DEFAULT_COOLDOWN_SECS,
            notify_kind: "webhook".to_owned(),
            notify_url: String::new(),
            notify_token: String::new(),
            last_run_ms: 0,
            last_value: 0.0,
            last_status: "pending".to_owned(),
            last_error: String::new(),
            last_fired_ms: 0,
            fire_count: 0,
        }
    }
}

impl ColdAlertRule {
    /// Serialize this alert rule as compact public `JSON` with `notify_token` redacted to `""`
    /// and `"has_token": true|false` indicating whether a secret is configured.
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(384);
        self.write_json(&mut out, false);
        out
    }

    fn write_json(&self, out: &mut String, include_secret: bool) {
        out.push_str("{\"id\":");
        push_json_str(out, &self.id);
        out.push_str(",\"name\":");
        push_json_str(out, &self.name);
        let _ = write!(out, ",\"enabled\":{},\"source\":", self.enabled);
        push_json_str(out, &self.source);
        out.push_str(",\"signal\":");
        push_json_str(out, &self.signal);
        out.push_str(",\"query\":");
        push_json_str(out, &self.query);
        let _ = write!(
            out,
            ",\"distributed\":{},\"interval_secs\":{},\"lookback_secs\":{},\"metric_field\":",
            self.distributed, self.interval_secs, self.lookback_secs
        );
        push_json_str(out, &self.metric_field);
        out.push_str(",\"condition_op\":");
        push_json_str(out, &self.condition_op);
        out.push_str(",\"threshold\":");
        write_json_f64(out, self.threshold);
        let _ = write!(
            out,
            ",\"cooldown_secs\":{},\"notify_kind\":",
            self.cooldown_secs
        );
        push_json_str(out, &self.notify_kind);
        out.push_str(",\"notify_url\":");
        // (the address of a chat webhook is its password)
        let shown = (!include_secret).then(|| hidden_address(&self.notify_url));
        push_json_str(out, shown.flatten().as_ref().unwrap_or(&self.notify_url));
        out.push_str(",\"notify_token\":");
        let token_out = if include_secret {
            self.notify_token.as_str()
        } else {
            ""
        };
        push_json_str(out, token_out);
        let _ = write!(
            out,
            ",\"has_token\":{},\"last_run_ms\":{},\"last_value\":",
            !self.notify_token.is_empty(),
            self.last_run_ms
        );
        write_json_f64(out, self.last_value);
        out.push_str(",\"last_status\":");
        push_json_str(out, &self.last_status);
        out.push_str(",\"last_error\":");
        push_json_str(out, &self.last_error);
        let _ = write!(
            out,
            ",\"last_fired_ms\":{},\"fire_count\":{}}}",
            self.last_fired_ms, self.fire_count
        );
    }
}

/// Outcome of evaluating a single [`ColdAlertRule`] against a [`SearchReport`].
#[derive(Debug, Clone, PartialEq)]
pub struct ColdAlertEvaluation {
    pub rule_id: String,
    pub rule_name: String,
    pub status: String,
    pub observed_value: f64,
    pub threshold: f64,
    pub rows_matched: usize,
    pub notified: bool,
    pub cooldown_suppressed: bool,
    pub error: String,
    pub evaluated_at_ms: u64,
}

impl ColdAlertEvaluation {
    /// Serialize this evaluation result as compact `JSON`.
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(256 + self.error.len());
        out.push_str("{\"rule_id\":");
        push_json_str(&mut out, &self.rule_id);
        out.push_str(",\"rule_name\":");
        push_json_str(&mut out, &self.rule_name);
        out.push_str(",\"status\":");
        push_json_str(&mut out, &self.status);
        out.push_str(",\"observed_value\":");
        write_json_f64(&mut out, self.observed_value);
        out.push_str(",\"threshold\":");
        write_json_f64(&mut out, self.threshold);
        let _ = write!(
            out,
            ",\"rows_matched\":{},\"notified\":{},\"cooldown_suppressed\":{},\"error\":",
            self.rows_matched, self.notified, self.cooldown_suppressed
        );
        push_json_str(&mut out, &self.error);
        let _ = write!(out, ",\"evaluated_at_ms\":{}}}", self.evaluated_at_ms);
        out
    }
}

/// Lock-free `Prometheus` telemetry counters for Cold Lake scheduled alerting.
#[derive(Debug, Default)]
pub struct ColdAlertMetrics {
    pub evaluations_total: AtomicU64,
    pub fires_total: AtomicU64,
    pub notifications_sent_total: AtomicU64,
    pub notification_errors_total: AtomicU64,
}

impl ColdAlertMetrics {
    /// Append `Prometheus` exposition lines for Cold Lake alerting counters to `out`.
    pub fn render_prometheus(&self, out: &mut String) {
        let _ = writeln!(
            out,
            "# HELP hallow_cold_alerts_evaluations_total Total Cold Lake alert rule evaluations.\n\
             # TYPE hallow_cold_alerts_evaluations_total counter\n\
             hallow_cold_alerts_evaluations_total {}\n\
             # HELP hallow_cold_alerts_fires_total Total Cold Lake alert rule condition fires.\n\
             # TYPE hallow_cold_alerts_fires_total counter\n\
             hallow_cold_alerts_fires_total {}\n\
             # HELP hallow_cold_alerts_notifications_sent_total Total Cold Lake alert notifications delivered successfully.\n\
             # TYPE hallow_cold_alerts_notifications_sent_total counter\n\
             hallow_cold_alerts_notifications_sent_total {}\n\
             # HELP hallow_cold_alerts_notification_errors_total Total Cold Lake alert notification delivery failures.\n\
             # TYPE hallow_cold_alerts_notification_errors_total counter\n\
             hallow_cold_alerts_notification_errors_total {}",
            self.evaluations_total.load(Ordering::Relaxed),
            self.fires_total.load(Ordering::Relaxed),
            self.notifications_sent_total.load(Ordering::Relaxed),
            self.notification_errors_total.load(Ordering::Relaxed),
        );
    }
}

/// Thread-safe, bounded store for Cold Lake scheduled pipe-query alert rules with optional
/// atomic `JSON` persistence and live `Webhook`/`Slack`/`PagerDuty` notification dispatch.
#[derive(Debug)]
pub struct ColdAlertStore {
    persist_path: Option<PathBuf>,
    rules: RwLock<Vec<ColdAlertRule>>,
    metrics: Arc<ColdAlertMetrics>,
}

impl Default for ColdAlertStore {
    fn default() -> Self {
        Self {
            persist_path: None,
            rules: RwLock::new(Vec::new()),
            metrics: Arc::new(ColdAlertMetrics::default()),
        }
    }
}

impl ColdAlertStore {
    /// Open a Cold Lake alert store, loading any previously persisted rules from `persist_path`.
    ///
    /// # Errors
    /// Returns a diagnostic error string if `persist_path` exists but cannot be read.
    pub fn open(persist_path: Option<PathBuf>) -> Result<Self, String> {
        let mut loaded = Vec::new();
        if let Some(ref path) = persist_path
            && path.exists()
        {
            let raw = fs::read_to_string(path)
                .map_err(|e| format!("failed reading cold alerts '{}': {e}", path.display()))?;
            loaded = Self::parse(&raw);
        }
        Ok(Self {
            persist_path,
            rules: RwLock::new(loaded),
            metrics: Arc::new(ColdAlertMetrics::default()),
        })
    }

    fn parse(raw: &str) -> Vec<ColdAlertRule> {
        let mut loaded = Vec::new();
        let _ = mini_json::for_each_object_field(raw.as_bytes(), |k, v| {
            if k == "alerts" {
                let _ = mini_json::for_each_array_item(v, |item| {
                    if loaded.len() >= MAX_COLD_ALERTS {
                        return;
                    }
                    if let Some(rule) = parse_persisted_rule(item) {
                        loaded.push(rule);
                    }
                });
            }
        });
        loaded
    }

    /// The alerts for the other leaders, with their tokens.
    #[cfg(feature = "enterprise")]
    pub(crate) fn stored_json(&self) -> String {
        let rules = self
            .rules
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::format_list_json(&rules, true)
    }

    /// Take the alerts of another leader, in the form of [`Self::stored_json`].
    ///
    /// # Errors
    /// Returns a message if `raw` is damaged or cannot be saved here.
    #[cfg(feature = "enterprise")]
    pub(crate) fn replace(&self, raw: &str) -> Result<(), String> {
        serde_json::from_str::<serde::de::IgnoredAny>(raw).map_err(|e| e.to_string())?;
        let next = Self::parse(raw);
        let mut rules = self
            .rules
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.persist_slice(&next)?;
        *rules = next;
        Ok(())
    }

    /// Return the shared atomic metrics handle for Cold Lake alert evaluation and notifications.
    pub const fn metrics(&self) -> &Arc<ColdAlertMetrics> {
        &self.metrics
    }

    /// Render all alert rules as public `{"alerts":[...]}` `JSON` with `notify_token` redacted
    /// and `"has_token": true|false` populated.
    pub fn list_json(&self) -> String {
        let guard = self
            .rules
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::format_list_json(&guard, false)
    }

    /// Create or update a Cold Lake alert rule from a `JSON` request body.
    ///
    /// Validates all rule fields, URL scheme, finite threshold, interval/lookback bounds, and
    /// verifies that the rule's search request and Pipe Query Language expression parse cleanly
    /// via [`crate::search::parse_search_request`]. Preserves an existing rule's `notify_token`
    /// and runtime state when updating with an empty `notify_token`.
    ///
    /// Returns `(saved_rule, {"alert":{...},"alerts":[...]})` with secrets redacted in `JSON`.
    ///
    /// # Errors
    /// Returns a diagnostic error string on invalid `JSON`, validation failure, capacity limit,
    /// or persistence I/O failure.
    pub fn upsert_from_json(&self, raw_json: &str) -> Result<(ColdAlertRule, String), String> {
        let mut candidate = parse_upsert_payload(raw_json)?;
        validate_rule(&mut candidate)?;

        let now_ns = unix_now_ns();
        let probe_req = Self::build_search_request(&candidate, now_ns);
        let parsed_req = parse_search_request(&probe_req.to_json())?;
        parsed_req.validate()?;

        if candidate.id.is_empty() {
            candidate.id = generate_rule_id(&candidate.name, now_ns / 1_000_000);
        }

        let (saved, response_json) = {
            let mut guard = self
                .rules
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut next = guard.clone();
            if let Some(existing) = next.iter_mut().find(|r| r.id == candidate.id) {
                if hidden_address(&existing.notify_url).as_ref() == Some(&candidate.notify_url) {
                    candidate.notify_url.clone_from(&existing.notify_url);
                }
                if candidate.notify_token.is_empty() && !existing.notify_token.is_empty() {
                    if candidate.notify_url != existing.notify_url {
                        return Err(
                            "enter the token again, because the address of the alert changed"
                                .to_owned(),
                        );
                    }
                    candidate.notify_token.clone_from(&existing.notify_token);
                }
                candidate.last_run_ms = existing.last_run_ms;
                candidate.last_value = existing.last_value;
                candidate.last_status.clone_from(&existing.last_status);
                candidate.last_error.clone_from(&existing.last_error);
                candidate.last_fired_ms = existing.last_fired_ms;
                candidate.fire_count = existing.fire_count;
                *existing = candidate.clone();
            } else {
                if next.len() >= MAX_COLD_ALERTS {
                    return Err(format!("cold alerts limit reached ({MAX_COLD_ALERTS})"));
                }
                next.insert(0, candidate.clone());
            }
            self.persist_slice(&next)?;
            *guard = next;

            let mut out = String::with_capacity(384 + guard.len() * 384);
            out.push_str("{\"alert\":");
            candidate.write_json(&mut out, false);
            out.push_str(",\"alerts\":[");
            for (i, rule) in guard.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                rule.write_json(&mut out, false);
            }
            out.push_str("]}");
            (candidate, out)
        };

        Ok((saved, response_json))
    }

    /// Delete an alert rule by `id`, returning the updated redacted `{"alerts":[...]}` `JSON`.
    ///
    /// # Errors
    /// Returns a diagnostic error string if `id` is empty, not found, or persistence fails.
    pub fn delete_by_id(&self, id: &str) -> Result<String, String> {
        let needle = id.trim();
        if needle.is_empty() {
            return Err("missing 'id' query parameter".to_owned());
        }
        let mut guard = self
            .rules
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut next = guard.clone();
        let before = next.len();
        next.retain(|r| r.id != needle);
        if next.len() == before {
            return Err(format!("cold alert '{needle}' not found"));
        }
        self.persist_slice(&next)?;
        *guard = next;
        Ok(Self::format_list_json(&guard, false))
    }

    /// Return the IDs of all enabled rules due for evaluation at `now_ms`
    /// (`now_ms >= last_run_ms + interval_secs * 1000`).
    pub fn due_rule_ids(&self, now_ms: u64) -> Vec<String> {
        let guard = self
            .rules
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .iter()
            .filter(|rule| {
                rule.enabled
                    && now_ms
                        >= rule
                            .last_run_ms
                            .saturating_add(rule.interval_secs.saturating_mul(1_000))
            })
            .map(|rule| rule.id.clone())
            .collect()
    }

    /// Retrieve a cloned [`ColdAlertRule`] by exact `id`.
    pub fn get_rule(&self, id: &str) -> Option<ColdAlertRule> {
        let needle = id.trim();
        let guard = self
            .rules
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.iter().find(|r| r.id == needle).cloned()
    }

    /// Build a [`SearchRequest`] covering `[now_ns - lookback_secs, now_ns]` for `rule`.
    pub fn build_search_request(rule: &ColdAlertRule, now_ns: u64) -> SearchRequest {
        let lookback_ns = rule.lookback_secs.saturating_mul(1_000_000_000);
        SearchRequest {
            source: rule.source.clone(),
            signal: rule.signal.clone(),
            query: rule.query.clone(),
            distributed: rule.distributed,
            from_ns: Some(now_ns.saturating_sub(lookback_ns)),
            to_ns: Some(now_ns),
            limit: 100,
            ..SearchRequest::default()
        }
    }

    /// Extract the numeric metric value evaluated against `rule.threshold` from `report`.
    ///
    /// Supports `"rows_matched"` (default), `"count"` (max `row.count` across `stats_rows` or
    /// fallback to `rows_matched`), and any aggregate key in `stats_rows` (such as
    /// `"avg_duration_ms"` or `"p95_duration_ms"`), picking the maximum finite value across
    /// groups and falling back to `rows_matched` when `stats_rows` is empty or lacks the key.
    #[allow(clippy::cast_precision_loss)]
    pub fn extract_observed_value(rule: &ColdAlertRule, report: &SearchReport) -> f64 {
        let field = rule.metric_field.trim();
        if field.is_empty() || field.eq_ignore_ascii_case("rows_matched") {
            return report.rows_matched as f64;
        }
        if field.eq_ignore_ascii_case("count") {
            if let Some(max_count) = report.stats_rows.iter().map(|row| row.count).max() {
                return max_count as f64;
            }
            return report.rows_matched as f64;
        }
        let mut max_val: Option<f64> = None;
        for row in &report.stats_rows {
            for (key, value) in &row.values {
                if key.eq_ignore_ascii_case(field) && value.is_finite() {
                    max_val = Some(max_val.map_or(*value, |cur| cur.max(*value)));
                }
            }
        }
        max_val.unwrap_or(report.rows_matched as f64)
    }

    /// Evaluate a numeric alert comparison operator (`gt`, `gte`, `lt`, `lte`, `eq`).
    pub fn condition_matches(op: &str, observed: f64, threshold: f64) -> bool {
        if !observed.is_finite() || !threshold.is_finite() {
            return false;
        }
        match op.trim().to_ascii_lowercase().as_str() {
            "gt" => observed > threshold,
            "gte" => observed >= threshold,
            "lt" => observed < threshold,
            "lte" => observed <= threshold,
            "eq" => (observed - threshold).abs() <= FLOAT_EQ_EPSILON,
            _ => false,
        }
    }

    /// Evaluate `rule_id` using a completed [`SearchReport`] (or query error), enforce
    /// `cooldown_secs` unless `ignore_cooldown` is `true`, dispatch live `HTTP` `POST`
    /// notifications (`webhook`, `slack`, `pagerduty`), persist updated rule state, and
    /// update [`ColdAlertMetrics`].
    ///
    /// # Errors
    /// Returns a diagnostic error string if `rule_id` does not exist or disk persistence fails.
    pub async fn evaluate_rule_with_report(
        &self,
        rule_id: &str,
        report_res: Result<SearchReport, String>,
        client: &HallowHttpClient,
        now_ms: u64,
        ignore_cooldown: bool,
    ) -> Result<ColdAlertEvaluation, String> {
        let Some(rule) = self.get_rule(rule_id) else {
            return Err(format!("cold alert '{rule_id}' not found"));
        };
        self.metrics
            .evaluations_total
            .fetch_add(1, Ordering::Relaxed);

        let report = match report_res {
            Ok(rep) => rep,
            Err(err_msg) => {
                return self.finish_error_evaluation(&rule, err_msg, now_ms);
            }
        };

        let observed_value = Self::extract_observed_value(&rule, &report);
        let rows_matched = usize::try_from(report.rows_matched).unwrap_or(usize::MAX);
        if !Self::condition_matches(&rule.condition_op, observed_value, rule.threshold) {
            return self.finish_ok_evaluation(&rule, observed_value, rows_matched, now_ms);
        }

        self.metrics.fires_total.fetch_add(1, Ordering::Relaxed);

        let cooldown_ms = rule.cooldown_secs.saturating_mul(1_000);
        let cooldown_suppressed = !ignore_cooldown
            && rule.last_fired_ms > 0
            && cooldown_ms > 0
            && now_ms.saturating_sub(rule.last_fired_ms) < cooldown_ms;

        let (notified, notify_err) = if cooldown_suppressed {
            (false, String::new())
        } else {
            match dispatch_notification_with_timeout(
                &rule,
                observed_value,
                rows_matched,
                now_ms,
                client,
                NOTIFY_TIMEOUT,
            )
            .await
            {
                Ok(()) => {
                    self.metrics
                        .notifications_sent_total
                        .fetch_add(1, Ordering::Relaxed);
                    (true, String::new())
                }
                Err(err_msg) => {
                    self.metrics
                        .notification_errors_total
                        .fetch_add(1, Ordering::Relaxed);
                    (false, err_msg)
                }
            }
        };

        self.update_rule_state(&rule.id, |slot| {
            slot.last_run_ms = now_ms;
            slot.last_value = observed_value;
            "firing".clone_into(&mut slot.last_status);
            slot.last_error.clone_from(&notify_err);
            slot.fire_count = slot.fire_count.saturating_add(1);
            if notified {
                slot.last_fired_ms = now_ms;
            }
        })?;

        Ok(ColdAlertEvaluation {
            rule_id: rule.id,
            rule_name: rule.name,
            status: "firing".to_owned(),
            observed_value,
            threshold: rule.threshold,
            rows_matched,
            notified,
            cooldown_suppressed,
            error: notify_err,
            evaluated_at_ms: now_ms,
        })
    }

    fn finish_error_evaluation(
        &self,
        rule: &ColdAlertRule,
        err_msg: String,
        now_ms: u64,
    ) -> Result<ColdAlertEvaluation, String> {
        self.update_rule_state(&rule.id, |slot| {
            slot.last_run_ms = now_ms;
            "error".clone_into(&mut slot.last_status);
            slot.last_error.clone_from(&err_msg);
        })?;
        Ok(ColdAlertEvaluation {
            rule_id: rule.id.clone(),
            rule_name: rule.name.clone(),
            status: "error".to_owned(),
            observed_value: 0.0,
            threshold: rule.threshold,
            rows_matched: 0,
            notified: false,
            cooldown_suppressed: false,
            error: err_msg,
            evaluated_at_ms: now_ms,
        })
    }

    fn finish_ok_evaluation(
        &self,
        rule: &ColdAlertRule,
        observed_value: f64,
        rows_matched: usize,
        now_ms: u64,
    ) -> Result<ColdAlertEvaluation, String> {
        self.update_rule_state(&rule.id, |slot| {
            slot.last_run_ms = now_ms;
            slot.last_value = observed_value;
            "ok".clone_into(&mut slot.last_status);
            slot.last_error.clear();
        })?;
        Ok(ColdAlertEvaluation {
            rule_id: rule.id.clone(),
            rule_name: rule.name.clone(),
            status: "ok".to_owned(),
            observed_value,
            threshold: rule.threshold,
            rows_matched,
            notified: false,
            cooldown_suppressed: false,
            error: String::new(),
            evaluated_at_ms: now_ms,
        })
    }

    fn update_rule_state<F>(&self, rule_id: &str, mutator: F) -> Result<(), String>
    where
        F: FnOnce(&mut ColdAlertRule),
    {
        let mut guard = self
            .rules
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut next = guard.clone();
        if let Some(slot) = next.iter_mut().find(|r| r.id == rule_id) {
            mutator(slot);
            self.persist_slice(&next)?;
            *guard = next;
        }
        Ok(())
    }

    fn format_list_json(rules: &[ColdAlertRule], include_secret: bool) -> String {
        let mut out = String::with_capacity(64 + rules.len() * 384);
        out.push_str("{\"alerts\":[");
        for (i, rule) in rules.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            rule.write_json(&mut out, include_secret);
        }
        out.push_str("]}");
        out
    }

    fn persist_slice(&self, rules: &[ColdAlertRule]) -> Result<(), String> {
        let Some(ref path) = self.persist_path else {
            return Ok(());
        };
        save_private(path, Self::format_list_json(rules, true).as_bytes())
    }
}

// ============================================================================
// JSON Parsing, Validation & Notification Helpers
// ============================================================================

fn write_json_f64(out: &mut String, val: f64) {
    if val.is_finite() {
        let _ = write!(out, "{val}");
    } else {
        out.push('0');
    }
}

fn parse_persisted_rule(raw: &[u8]) -> Option<ColdAlertRule> {
    let mut rule = ColdAlertRule::default();
    let ok = mini_json::for_each_object_field(raw, |k, v| match k {
        "id" => rule.id = mini_json::value_as_string(v),
        "name" => rule.name = mini_json::value_as_string(v),
        "enabled" => rule.enabled = v == b"true",
        "source" => rule.source = mini_json::value_as_string(v),
        "signal" => rule.signal = mini_json::value_as_string(v),
        "query" => rule.query = mini_json::value_as_string(v),
        "distributed" => rule.distributed = v == b"true",
        "interval_secs" => rule.interval_secs = parse_u64_default(v, DEFAULT_INTERVAL_SECS),
        "lookback_secs" => rule.lookback_secs = parse_u64_default(v, DEFAULT_LOOKBACK_SECS),
        "metric_field" => rule.metric_field = mini_json::value_as_string(v),
        "condition_op" => rule.condition_op = mini_json::value_as_string(v),
        "threshold" => rule.threshold = parse_f64_default(v),
        "cooldown_secs" => rule.cooldown_secs = parse_u64_default(v, DEFAULT_COOLDOWN_SECS),
        "notify_kind" => rule.notify_kind = mini_json::value_as_string(v),
        "notify_url" => rule.notify_url = mini_json::value_as_string(v),
        "notify_token" => rule.notify_token = mini_json::value_as_string(v),
        "last_run_ms" => rule.last_run_ms = parse_u64_default(v, 0),
        "last_value" => rule.last_value = parse_f64_default(v),
        "last_status" => rule.last_status = mini_json::value_as_string(v),
        "last_error" => rule.last_error = mini_json::value_as_string(v),
        "last_fired_ms" => rule.last_fired_ms = parse_u64_default(v, 0),
        "fire_count" => rule.fire_count = parse_u64_default(v, 0),
        _ => {}
    });
    (ok && !rule.id.is_empty() && !rule.name.is_empty()).then_some(rule)
}

fn parse_u64_default(v: &[u8], default: u64) -> u64 {
    std::str::from_utf8(v)
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(default)
}

fn parse_f64_default(v: &[u8]) -> f64 {
    std::str::from_utf8(v)
        .ok()
        .and_then(|s| s.parse::<f64>().ok())
        .filter(|n| n.is_finite())
        .unwrap_or(0.0)
}

fn parse_upsert_payload(raw_json: &str) -> Result<ColdAlertRule, String> {
    let bytes = raw_json.trim().as_bytes();
    let mut check_pos = 0usize;
    let Some((_, end_pos)) = mini_json::skip_value(bytes, &mut check_pos, 0) else {
        return Err("cold alert payload must be a valid JSON object".to_owned());
    };
    if !bytes[end_pos..].trim_ascii().is_empty() {
        return Err("unexpected trailing tokens after cold alert JSON".to_owned());
    }

    let mut rule = ColdAlertRule::default();
    let mut err: Option<String> = None;

    let ok = mini_json::for_each_object_field(bytes, |k, v| {
        if err.is_some() {
            return;
        }
        match k {
            "id" => parse_str_trimmed(k, v, true, &mut rule.id, &mut err),
            "name" => parse_str_trimmed(k, v, false, &mut rule.name, &mut err),
            "enabled" => parse_bool_into(k, v, &mut rule.enabled, &mut err),
            "source" => parse_str_trimmed(k, v, false, &mut rule.source, &mut err),
            "signal" => {
                let mut val = String::new();
                parse_str_trimmed(k, v, false, &mut val, &mut err);
                if err.is_none() {
                    rule.signal = val.to_ascii_lowercase();
                }
            }
            "query" => parse_str_raw(k, v, true, &mut rule.query, &mut err),
            "distributed" => parse_bool_into(k, v, &mut rule.distributed, &mut err),
            "interval_secs" => parse_u64_into(k, v, &mut rule.interval_secs, &mut err),
            "lookback_secs" => parse_u64_into(k, v, &mut rule.lookback_secs, &mut err),
            "metric_field" => parse_str_trimmed(k, v, true, &mut rule.metric_field, &mut err),
            "condition_op" => {
                let mut val = String::new();
                parse_str_trimmed(k, v, false, &mut val, &mut err);
                if err.is_none() {
                    rule.condition_op = val.to_ascii_lowercase();
                }
            }
            "threshold" => parse_finite_f64_into(k, v, &mut rule.threshold, &mut err),
            "cooldown_secs" => parse_u64_into(k, v, &mut rule.cooldown_secs, &mut err),
            "notify_kind" => {
                let mut val = String::new();
                parse_str_trimmed(k, v, false, &mut val, &mut err);
                if err.is_none() {
                    rule.notify_kind = val.to_ascii_lowercase();
                }
            }
            "notify_url" => parse_str_trimmed(k, v, true, &mut rule.notify_url, &mut err),
            "notify_token" => parse_str_trimmed(k, v, true, &mut rule.notify_token, &mut err),
            _ => {}
        }
    });

    if !ok {
        return Err("cold alert payload must be a JSON object".to_owned());
    }
    if let Some(msg) = err {
        return Err(msg);
    }
    Ok(rule)
}

fn parse_str_raw(
    field: &str,
    v: &[u8],
    allow_null: bool,
    dst: &mut String,
    err: &mut Option<String>,
) {
    if allow_null && v == b"null" {
        dst.clear();
    } else if v.starts_with(b"\"") {
        *dst = mini_json::value_as_string(v);
    } else {
        *err = Some(format!("field '{field}' must be a JSON string"));
    }
}

fn parse_str_trimmed(
    field: &str,
    v: &[u8],
    allow_null: bool,
    dst: &mut String,
    err: &mut Option<String>,
) {
    if allow_null && v == b"null" {
        dst.clear();
    } else if v.starts_with(b"\"") {
        mini_json::value_as_string(v).trim().clone_into(dst);
    } else {
        *err = Some(format!("field '{field}' must be a JSON string"));
    }
}

fn parse_bool_into(field: &str, v: &[u8], dst: &mut bool, err: &mut Option<String>) {
    match v {
        b"true" => *dst = true,
        b"false" => *dst = false,
        _ => *err = Some(format!("field '{field}' must be a JSON boolean")),
    }
}

fn parse_u64_into(field: &str, v: &[u8], dst: &mut u64, err: &mut Option<String>) {
    if let Some(n) = std::str::from_utf8(v)
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
    {
        *dst = n;
    } else {
        *err = Some(format!("field '{field}' must be a non-negative integer"));
    }
}

fn parse_finite_f64_into(field: &str, v: &[u8], dst: &mut f64, err: &mut Option<String>) {
    let raw = std::str::from_utf8(v).unwrap_or("").trim();
    let parsed = (!raw.starts_with('"'))
        .then(|| raw.parse::<f64>().ok())
        .flatten()
        .filter(|n| n.is_finite());
    if let Some(n) = parsed {
        *dst = n;
    } else {
        *err = Some(format!("field '{field}' must be a finite number"));
    }
}

fn validate_rule(rule: &mut ColdAlertRule) -> Result<(), String> {
    if rule.name.is_empty() || rule.name.len() > MAX_NAME_LEN {
        return Err(format!(
            "cold alert 'name' must be 1..={MAX_NAME_LEN} characters"
        ));
    }
    if rule.source.is_empty() || rule.source.len() > MAX_SOURCE_LEN {
        return Err("cold alert 'source' must be a non-empty cold lake URI".to_owned());
    }
    if !matches!(rule.signal.as_str(), "logs" | "traces" | "metrics") {
        return Err(format!(
            "invalid signal '{}' (expected logs, traces, or metrics)",
            rule.signal
        ));
    }
    if rule.query.len() > MAX_QUERY_LEN {
        return Err(format!(
            "cold alert 'query' exceeds maximum length ({MAX_QUERY_LEN})"
        ));
    }
    if !(MIN_INTERVAL_SECS..=MAX_INTERVAL_SECS).contains(&rule.interval_secs) {
        return Err(format!(
            "interval_secs must be between {MIN_INTERVAL_SECS} and {MAX_INTERVAL_SECS}"
        ));
    }
    if !(MIN_LOOKBACK_SECS..=MAX_LOOKBACK_SECS).contains(&rule.lookback_secs) {
        return Err(format!(
            "lookback_secs must be between {MIN_LOOKBACK_SECS} and {MAX_LOOKBACK_SECS}"
        ));
    }
    if rule.metric_field.is_empty() {
        "rows_matched".clone_into(&mut rule.metric_field);
    } else if rule.metric_field.len() > MAX_METRIC_FIELD_LEN {
        return Err(format!(
            "metric_field exceeds maximum length ({MAX_METRIC_FIELD_LEN})"
        ));
    }
    if !matches!(
        rule.condition_op.as_str(),
        "gt" | "gte" | "lt" | "lte" | "eq"
    ) {
        return Err(format!(
            "invalid condition_op '{}' (expected gt, gte, lt, lte, or eq)",
            rule.condition_op
        ));
    }
    if !rule.threshold.is_finite() {
        return Err("field 'threshold' must be a finite number".to_owned());
    }
    if !matches!(rule.notify_kind.as_str(), "webhook" | "slack" | "pagerduty") {
        return Err(format!(
            "invalid notify_kind '{}' (expected webhook, slack, or pagerduty)",
            rule.notify_kind
        ));
    }
    if rule.notify_kind == "pagerduty" && rule.notify_url.is_empty() {
        DEFAULT_PAGERDUTY_URL.clone_into(&mut rule.notify_url);
    }
    if !is_valid_http_url(&rule.notify_url) {
        return Err("notify_url must be a valid http:// or https:// URL".to_owned());
    }
    if rule.notify_token.len() > MAX_TOKEN_LEN
        || rule.notify_token.bytes().any(|b| b == b'\r' || b == b'\n')
    {
        return Err("notify_token is invalid or exceeds maximum length".to_owned());
    }
    Ok(())
}

fn is_valid_http_url(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_URL_LEN
        || !(trimmed.starts_with("http://") || trimmed.starts_with("https://"))
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return false;
    }
    trimmed
        .parse::<Uri>()
        .is_ok_and(|u| u.host().is_some_and(|h| !h.is_empty()))
}

fn generate_rule_id(name: &str, now_ms: u64) -> String {
    static NEXT_RULE_SEQ: AtomicU64 = AtomicU64::new(1);
    let raw_slug: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .take(40)
        .collect();
    let trimmed = raw_slug.trim_matches('-');
    let slug = if trimmed.is_empty() { "alert" } else { trimmed };
    let seq = NEXT_RULE_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{slug}-{now_ms}-{seq}")
}

fn build_notification_body(
    rule: &ColdAlertRule,
    observed_value: f64,
    rows_matched: usize,
    evaluated_at_ms: u64,
) -> String {
    match rule.notify_kind.as_str() {
        "slack" => build_slack_body(rule, observed_value, rows_matched),
        "pagerduty" => build_pagerduty_body(rule, observed_value, rows_matched, evaluated_at_ms),
        _ => build_webhook_body(rule, observed_value, rows_matched, evaluated_at_ms),
    }
}

fn build_slack_body(rule: &ColdAlertRule, observed_value: f64, rows_matched: usize) -> String {
    let mut out = String::with_capacity(256);
    out.push_str("{\"text\":");
    push_json_str(
        &mut out,
        &format!(
            "[Hallow Cold Alert] {} FIRING: {}={observed_value} ({} {}, rows_matched={rows_matched}, signal={}, source={})",
            rule.name,
            rule.metric_field,
            rule.condition_op,
            rule.threshold,
            rule.signal,
            rule.source
        ),
    );
    out.push('}');
    out
}

fn build_pagerduty_body(
    rule: &ColdAlertRule,
    observed_value: f64,
    rows_matched: usize,
    evaluated_at_ms: u64,
) -> String {
    let mut out = String::with_capacity(512);
    out.push_str("{\"routing_key\":");
    push_json_str(&mut out, &rule.notify_token);
    out.push_str(",\"event_action\":\"trigger\",\"dedup_key\":");
    push_json_str(&mut out, &format!("hallow-cold-alert-{}", rule.id));
    out.push_str(",\"payload\":{\"summary\":");
    push_json_str(
        &mut out,
        &format!(
            "[Hallow Cold Alert] {}: {}={observed_value} ({} {})",
            rule.name, rule.metric_field, rule.condition_op, rule.threshold
        ),
    );
    out.push_str(",\"source\":");
    push_json_str(&mut out, &rule.source);
    out.push_str(",\"severity\":\"error\",\"custom_details\":{\"rule_id\":");
    push_json_str(&mut out, &rule.id);
    out.push_str(",\"signal\":");
    push_json_str(&mut out, &rule.signal);
    out.push_str(",\"query\":");
    push_json_str(&mut out, &rule.query);
    out.push_str(",\"metric_field\":");
    push_json_str(&mut out, &rule.metric_field);
    out.push_str(",\"condition_op\":");
    push_json_str(&mut out, &rule.condition_op);
    out.push_str(",\"observed_value\":");
    write_json_f64(&mut out, observed_value);
    out.push_str(",\"threshold\":");
    write_json_f64(&mut out, rule.threshold);
    let _ = write!(
        out,
        ",\"rows_matched\":{rows_matched},\"evaluated_at_ms\":{evaluated_at_ms}}}}}}}"
    );
    out
}

fn build_webhook_body(
    rule: &ColdAlertRule,
    observed_value: f64,
    rows_matched: usize,
    evaluated_at_ms: u64,
) -> String {
    let mut out = String::with_capacity(384);
    out.push_str("{\"event\":\"cold_alert.firing\",\"rule_id\":");
    push_json_str(&mut out, &rule.id);
    out.push_str(",\"rule_name\":");
    push_json_str(&mut out, &rule.name);
    out.push_str(",\"source\":");
    push_json_str(&mut out, &rule.source);
    out.push_str(",\"signal\":");
    push_json_str(&mut out, &rule.signal);
    out.push_str(",\"query\":");
    push_json_str(&mut out, &rule.query);
    out.push_str(",\"metric_field\":");
    push_json_str(&mut out, &rule.metric_field);
    out.push_str(",\"condition_op\":");
    push_json_str(&mut out, &rule.condition_op);
    out.push_str(",\"observed_value\":");
    write_json_f64(&mut out, observed_value);
    out.push_str(",\"threshold\":");
    write_json_f64(&mut out, rule.threshold);
    let _ = write!(
        out,
        ",\"rows_matched\":{rows_matched},\"evaluated_at_ms\":{evaluated_at_ms}}}"
    );
    out
}

async fn dispatch_notification_with_timeout(
    rule: &ColdAlertRule,
    observed_value: f64,
    rows_matched: usize,
    evaluated_at_ms: u64,
    client: &HallowHttpClient,
    timeout: Duration,
) -> Result<(), String> {
    let body = build_notification_body(rule, observed_value, rows_matched, evaluated_at_ms);
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(&rule.notify_url)
        .header(CONTENT_TYPE, "application/json");
    if rule.notify_kind != "pagerduty" && !rule.notify_token.is_empty() {
        let mut auth_val = HeaderValue::from_str(&format!("Bearer {}", rule.notify_token))
            .map_err(|e| format!("invalid notify_token header: {e}"))?;
        auth_val.set_sensitive(true);
        builder = builder.header(AUTHORIZATION, auth_val);
    }
    let request = builder
        .body(Full::new(Bytes::from(body)))
        .map_err(|e| format!("failed building notification request: {e}"))?;
    match tokio::time::timeout(timeout, client.request(request)).await {
        Ok(Ok(resp)) => {
            let status = resp.status();
            if status.is_success() {
                Ok(())
            } else {
                Err(format!(
                    "notification {} returned HTTP {}",
                    rule.notify_kind,
                    status.as_u16()
                ))
            }
        }
        Ok(Err(e)) => Err(format!(
            "notification {} request failed: {e}",
            rule.notify_kind
        )),
        Err(_) => Err(format!("notification {} timed out", rule.notify_kind)),
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::float_cmp,
    clippy::too_many_lines
)]
mod tests {
    use super::*;
    use crate::cold::spawn_cold_tap;
    use crate::config::{ClientTlsConfig, ColdTapConfig};
    use crate::search::{StatsRow, execute_search};
    use crate::sources::OtlpLogBatchEncoder;
    use crate::tls::build_http_client;
    use http::{Response, StatusCode};
    use http_body_util::BodyExt as _;
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
    use std::convert::Infallible;
    use std::net::SocketAddr;
    use std::sync::Mutex;
    use tokio::net::TcpListener;
    use tokio::task::JoinHandle;

    #[derive(Debug, Clone)]
    struct CapturedRequest {
        path: String,
        auth_header: Option<String>,
        content_type: Option<String>,
        body: String,
    }

    fn fresh_temp_dir(prefix: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hallow-cold-alerts-{prefix}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    async fn spawn_capture_server(
        response_status: StatusCode,
    ) -> (SocketAddr, Arc<Mutex<Vec<CapturedRequest>>>, JoinHandle<()>) {
        let captured = Arc::new(Mutex::new(Vec::new()));
        let captured_srv = Arc::clone(&captured);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let sink = Arc::clone(&captured_srv);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                        let sink_req = Arc::clone(&sink);
                        async move {
                            let path = req.uri().path().to_owned();
                            let auth_header = req
                                .headers()
                                .get(AUTHORIZATION)
                                .and_then(|v| v.to_str().ok())
                                .map(ToOwned::to_owned);
                            let content_type = req
                                .headers()
                                .get(CONTENT_TYPE)
                                .and_then(|v| v.to_str().ok())
                                .map(ToOwned::to_owned);
                            let raw_body = req
                                .into_body()
                                .collect()
                                .await
                                .map_or_else(|_| Bytes::new(), http_body_util::Collected::to_bytes);
                            let body = String::from_utf8_lossy(&raw_body).into_owned();
                            sink_req
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .push(CapturedRequest {
                                    path,
                                    auth_header,
                                    content_type,
                                    body,
                                });
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(response_status)
                                    .body(Full::new(Bytes::from_static(b"{\"ok\":true}")))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        (addr, captured, handle)
    }

    fn assert_valid_json(raw: &str) {
        let bytes = raw.as_bytes();
        let mut pos = 0usize;
        let span = mini_json::skip_value(bytes, &mut pos, 0);
        assert!(span.is_some(), "invalid JSON: {raw}");
        let (_, end) = span.unwrap();
        assert!(bytes[end..].trim_ascii().is_empty(), "trailing JSON: {raw}");
    }

    #[test]
    fn crud_persistence_token_redaction_preservation_and_due_rules() {
        let dir = fresh_temp_dir("crud");
        let persist_path = dir.join("nested").join("cold_alerts.json");

        // Fresh open on non-existent file succeeds with empty list
        let store = ColdAlertStore::open(Some(persist_path.clone())).unwrap();
        assert_eq!(store.list_json(), "{\"alerts\":[]}");
        assert!(store.get_rule("missing").is_none());

        // Create webhook rule with Bearer token
        let (created, upsert_json) = store
            .upsert_from_json(
                r#"{
                    "name": "High Error Burst",
                    "enabled": true,
                    "source": "s3://telemetry-lake/prod",
                    "signal": "logs",
                    "query": "service=pay* severity>=ERROR | stats count() by service",
                    "distributed": true,
                    "interval_secs": 30,
                    "lookback_secs": 600,
                    "metric_field": "count",
                    "condition_op": "gte",
                    "threshold": 5.0,
                    "cooldown_secs": 120,
                    "notify_kind": "webhook",
                    "notify_url": "https://hooks.internal/alerts",
                    "notify_token": "super-secret-bearer-token"
                }"#,
            )
            .unwrap();
        assert!(created.id.starts_with("high-error-burst-"));
        assert_eq!(created.notify_token, "super-secret-bearer-token");
        assert_valid_json(&upsert_json);
        assert_valid_json(&created.to_json());
        // Public JSON MUST redact notify_token and set has_token:true
        assert!(!upsert_json.contains("super-secret-bearer-token"));
        assert!(upsert_json.contains("\"notify_token\":\"\""));
        assert!(upsert_json.contains("\"has_token\":true"));
        assert!(!created.to_json().contains("super-secret-bearer-token"));
        assert!(created.to_json().contains("\"has_token\":true"));
        assert!(!store.list_json().contains("super-secret-bearer-token"));

        // Disk file MUST persist the real token cleanly
        let disk_raw = fs::read_to_string(&persist_path).unwrap();
        assert_valid_json(&disk_raw);
        assert!(disk_raw.contains("super-secret-bearer-token"));

        // Update existing rule with empty notify_token -> preserves existing token!
        let update_payload = format!(
            r#"{{
                "id": "{}",
                "name": "High Error Burst v2",
                "enabled": true,
                "source": "s3://telemetry-lake/prod",
                "signal": "logs",
                "query": "service=pay* | stats count() by service",
                "interval_secs": 60,
                "lookback_secs": 300,
                "metric_field": "",
                "condition_op": "gt",
                "threshold": 10,
                "notify_kind": "webhook",
                "notify_url": "https://hooks.internal/alerts",
                "notify_token": ""
            }}"#,
            created.id
        );
        // The token does not go to another address unless it is entered again.
        let moved = store.upsert_from_json(&update_payload.replace("/alerts", "/other"));
        assert!(moved.unwrap_err().contains("enter the token again"));
        let (updated, update_json) = store.upsert_from_json(&update_payload).unwrap();
        assert_eq!(updated.id, created.id);
        assert_eq!(updated.name, "High Error Burst v2");
        assert_eq!(updated.metric_field, "rows_matched");
        assert_eq!(updated.notify_token, "super-secret-bearer-token");
        assert!(!update_json.contains("super-secret-bearer-token"));
        assert!(update_json.contains("\"has_token\":true"));

        // The address of a chat webhook is its password, so people see it without that.
        let slack = update_payload
            .replace(
                "https://hooks.internal/alerts",
                "https://hooks.slack.com/services/T0/B0/zz",
            )
            .replace("\"notify_token\": \"\"", "\"notify_token\": \"t\"");
        let (_, shown) = store.upsert_from_json(&slack).unwrap();
        assert!(
            shown.contains("https://hooks.slack.com/services/(hidden)") && !shown.contains("B0")
        );
        assert!(!store.list_json().contains("B0"));
        let again = slack.replace("T0/B0/zz", "(hidden)");
        let (kept, _) = store.upsert_from_json(&again).unwrap();
        assert_eq!(kept.notify_url, "https://hooks.slack.com/services/T0/B0/zz");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&persist_path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        // Update with a new token -> replaces old token
        let rotate_payload = format!(
            r#"{{
                "id": "{}",
                "name": "High Error Burst v2",
                "source": "s3://telemetry-lake/prod",
                "signal": "logs",
                "condition_op": "gt",
                "threshold": 10,
                "notify_kind": "webhook",
                "notify_url": "https://hooks.internal/alerts-v2",
                "notify_token": "rotated-secret-tok"
            }}"#,
            created.id
        );
        let (rotated, _) = store.upsert_from_json(&rotate_payload).unwrap();
        assert_eq!(rotated.notify_token, "rotated-secret-tok");

        // Create PagerDuty rule with empty notify_url -> defaults to DEFAULT_PAGERDUTY_URL
        // Also tests non-alphanumeric name slug fallback ("alert-...") and null optional fields
        let (pd_rule, pd_json) = store
            .upsert_from_json(
                r#"{
                    "id": null,
                    "name": "!!!",
                    "enabled": false,
                    "source": "file:///tmp/lake",
                    "signal": "traces",
                    "query": null,
                    "condition_op": "gt",
                    "threshold": 1,
                    "notify_kind": "pagerduty",
                    "notify_url": null,
                    "notify_token": null,
                    "unknown_extra": 123
                }"#,
            )
            .unwrap();
        assert!(pd_rule.id.starts_with("alert-"));
        assert_eq!(pd_rule.notify_url, DEFAULT_PAGERDUTY_URL);
        assert!(pd_json.contains("\"has_token\":false"));

        // Reopen from disk and verify rules + tokens survived round-trip
        let reopened = ColdAlertStore::open(Some(persist_path)).unwrap();
        let reloaded_wh = reopened.get_rule(&created.id).unwrap();
        assert_eq!(reloaded_wh.notify_token, "rotated-secret-tok");
        assert_eq!(reloaded_wh.name, "High Error Burst v2");
        let reloaded_pd = reopened.get_rule(&pd_rule.id).unwrap();
        assert!(!reloaded_pd.enabled);
        assert_eq!(reloaded_pd.notify_url, DEFAULT_PAGERDUTY_URL);

        // due_rule_ids: disabled rule is skipped; enabled rule due when now_ms >= last_run_ms + interval * 1000
        assert!(reopened.due_rule_ids(59_999).is_empty());
        assert_eq!(reopened.due_rule_ids(60_000), vec![created.id.clone()]);

        // Non-finite float serialization fallback
        let nan_rule = ColdAlertRule {
            last_value: f64::NAN,
            ..ColdAlertRule::default()
        };
        assert_valid_json(&nan_rule.to_json());

        // Delete error paths & successful delete
        assert!(reopened.delete_by_id("   ").is_err());
        assert!(reopened.delete_by_id("no-such-id").is_err());
        let after_del = reopened.delete_by_id(&created.id).unwrap();
        assert_valid_json(&after_del);
        assert!(!after_del.contains(&created.id));
        assert!(reopened.get_rule(&created.id).is_none());

        // Reading a directory as persist_path returns Err
        assert!(ColdAlertStore::open(Some(dir.clone())).is_err());

        // Persisting under a non-directory parent fails cleanly without mutating memory
        let blocking_file = dir.join("not-a-dir");
        fs::write(&blocking_file, b"x").unwrap();
        let bad_store = ColdAlertStore::open(Some(blocking_file.join("alerts.json"))).unwrap();
        assert!(
            bad_store
                .upsert_from_json(
                    r#"{"name":"r","source":"file:///tmp/x","notify_url":"http://127.0.0.1/h"}"#
                )
                .is_err()
        );
        assert_eq!(bad_store.list_json(), "{\"alerts\":[]}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn upsert_validation_and_capacity_limit_errors() {
        let store = ColdAlertStore::default();

        // Malformed JSON / trailing tokens / non-object
        assert!(store.upsert_from_json("{bad").is_err());
        assert!(store.upsert_from_json("{} trailing").is_err());
        assert!(store.upsert_from_json("[1,2,3]").is_err());

        // Type mismatches on fields (including trailing field to exercise early-exit guard)
        assert!(
            store
                .upsert_from_json(r#"{"name":123,"source":"file:///tmp/x"}"#)
                .is_err()
        );
        assert!(
            store
                .upsert_from_json(r#"{"name":"a","query":123}"#)
                .is_err()
        );
        assert!(
            store
                .upsert_from_json(r#"{"name":"a","enabled":"yes"}"#)
                .is_err()
        );
        assert!(
            store
                .upsert_from_json(r#"{"name":"a","interval_secs":"60"}"#)
                .is_err()
        );

        // NaN, Infinity, string threshold
        let base_prefix = r#"{"name":"r","source":"file:///tmp/x","signal":"logs","condition_op":"gt","notify_kind":"webhook","notify_url":"http://127.0.0.1:8080/h""#;
        assert!(
            store
                .upsert_from_json(&format!("{base_prefix},\"threshold\":NaN}}"))
                .is_err()
        );
        assert!(
            store
                .upsert_from_json(&format!("{base_prefix},\"threshold\":1e400}}"))
                .is_err()
        );
        assert!(
            store
                .upsert_from_json(&format!("{base_prefix},\"threshold\":\"NaN\"}}"))
                .is_err()
        );

        // Empty / oversized name
        assert!(
            store
                .upsert_from_json(
                    r#"{"name":"","source":"file:///tmp/x","notify_url":"http://127.0.0.1/h"}"#
                )
                .is_err()
        );
        let long_name = "a".repeat(MAX_NAME_LEN + 1);
        assert!(
            store
                .upsert_from_json(&format!(
                    r#"{{"name":"{long_name}","source":"file:///tmp/x","notify_url":"http://127.0.0.1/h"}}"#
                ))
                .is_err()
        );

        // Empty source & invalid source URI scheme
        assert!(
            store
                .upsert_from_json(r#"{"name":"r","source":"","notify_url":"http://127.0.0.1/h"}"#)
                .is_err()
        );
        assert!(
            store
                .upsert_from_json(
                    r#"{"name":"r","source":"ftp://bucket/x","notify_url":"http://127.0.0.1/h"}"#
                )
                .is_err()
        );

        // Invalid signal
        assert!(
            store
                .upsert_from_json(
                    r#"{"name":"r","source":"file:///tmp/x","signal":"profiles","notify_url":"http://127.0.0.1/h"}"#
                )
                .is_err()
        );

        // Invalid condition_op
        assert!(
            store
                .upsert_from_json(
                    r#"{"name":"r","source":"file:///tmp/x","condition_op":"neq","notify_url":"http://127.0.0.1/h"}"#
                )
                .is_err()
        );

        // Invalid interval_secs & lookback_secs
        assert!(
            store
                .upsert_from_json(&format!("{base_prefix},\"interval_secs\":5}}"))
                .is_err()
        );
        assert!(
            store
                .upsert_from_json(&format!("{base_prefix},\"interval_secs\":90000}}"))
                .is_err()
        );
        assert!(
            store
                .upsert_from_json(&format!("{base_prefix},\"lookback_secs\":30}}"))
                .is_err()
        );
        assert!(
            store
                .upsert_from_json(&format!("{base_prefix},\"lookback_secs\":700000}}"))
                .is_err()
        );

        // Oversized query & metric_field
        let huge_q = "a".repeat(MAX_QUERY_LEN + 1);
        assert!(
            store
                .upsert_from_json(&format!("{base_prefix},\"query\":\"{huge_q}\"}}"))
                .is_err()
        );
        let huge_mf = "m".repeat(MAX_METRIC_FIELD_LEN + 1);
        assert!(
            store
                .upsert_from_json(&format!("{base_prefix},\"metric_field\":\"{huge_mf}\"}}"))
                .is_err()
        );

        // Invalid notify_kind & notify_url & notify_token
        assert!(
            store
                .upsert_from_json(
                    r#"{"name":"r","source":"file:///tmp/x","notify_kind":"email","notify_url":"http://127.0.0.1/h"}"#
                )
                .is_err()
        );
        assert!(
            store
                .upsert_from_json(
                    r#"{"name":"r","source":"file:///tmp/x","notify_kind":"webhook","notify_url":"ftp://bad"}"#
                )
                .is_err()
        );
        assert!(
            store
                .upsert_from_json(
                    r#"{"name":"r","source":"file:///tmp/x","notify_kind":"webhook","notify_url":""}"#
                )
                .is_err()
        );
        assert!(
            store
                .upsert_from_json(
                    r#"{"name":"r","source":"file:///tmp/x","notify_kind":"webhook","notify_url":"http://"}"#
                )
                .is_err()
        );
        assert!(
            store
                .upsert_from_json(
                    r#"{"name":"r","source":"file:///tmp/x","notify_kind":"webhook","notify_url":"http://127.0.0.1/bad url"}"#
                )
                .is_err()
        );
        assert!(
            store
                .upsert_from_json(&format!(
                    "{base_prefix},\"notify_token\":\"bad\\nheader\"}}"
                ))
                .is_err()
        );

        // Invalid Pipe Query syntax rejected via parse_search_request + validate
        assert!(
            store
                .upsert_from_json(&format!(
                    "{base_prefix},\"query\":\"service=api | bogus_stage foo\"}}"
                ))
                .is_err()
        );

        // Capacity cap (MAX_COLD_ALERTS = 100)
        for i in 0..MAX_COLD_ALERTS {
            let body = format!(
                r#"{{"id":"rule-{i}","name":"Rule {i}","source":"file:///tmp/x","notify_url":"http://127.0.0.1/h"}}"#
            );
            assert!(store.upsert_from_json(&body).is_ok());
        }
        let overflow = r#"{"id":"rule-overflow","name":"Overflow","source":"file:///tmp/x","notify_url":"http://127.0.0.1/h"}"#;
        let err = store.upsert_from_json(overflow).unwrap_err();
        assert!(err.contains("limit reached"));

        // Direct validate_rule non-finite threshold guard
        let mut bad_rule = ColdAlertRule {
            name: "r".to_owned(),
            source: "file:///tmp/x".to_owned(),
            threshold: f64::NAN,
            notify_url: "http://127.0.0.1/h".to_owned(),
            ..ColdAlertRule::default()
        };
        assert!(validate_rule(&mut bad_rule).is_err());
    }

    #[test]
    fn extract_observed_value_condition_matches_and_build_search_request() {
        let mut rule = ColdAlertRule {
            id: "r1".to_owned(),
            name: "Latency p95".to_owned(),
            source: "s3://lake/traces".to_owned(),
            signal: "traces".to_owned(),
            query: "service=pay* | stats count(), p95(duration_ms) by service".to_owned(),
            distributed: true,
            lookback_secs: 300,
            metric_field: "rows_matched".to_owned(),
            ..ColdAlertRule::default()
        };

        let now_ns = 1_700_000_600_000_000_000u64;
        let req = ColdAlertStore::build_search_request(&rule, now_ns);
        assert_eq!(req.source, "s3://lake/traces");
        assert_eq!(req.signal, "traces");
        assert_eq!(req.query, rule.query);
        assert!(req.distributed);
        assert_eq!(req.from_ns, Some(now_ns - 300 * 1_000_000_000));
        assert_eq!(req.to_ns, Some(now_ns));
        assert_eq!(req.limit, 100);

        let report_with_stats = SearchReport {
            rows_matched: 12,
            stats_rows: vec![
                StatsRow {
                    group_keys: vec![("service".to_owned(), "pay-api".to_owned())],
                    values: vec![
                        ("avg_duration_ms".to_owned(), 45.5),
                        ("p95_duration_ms".to_owned(), 182.0),
                    ],
                    count: 7,
                    ..StatsRow::default()
                },
                StatsRow {
                    group_keys: vec![("service".to_owned(), "pay-worker".to_owned())],
                    values: vec![
                        ("avg_duration_ms".to_owned(), 110.25),
                        ("p95_duration_ms".to_owned(), 250.5),
                    ],
                    count: 5,
                    ..StatsRow::default()
                },
            ],
            ..SearchReport::default()
        };
        let empty_stats_report = SearchReport {
            rows_matched: 9,
            ..SearchReport::default()
        };

        // rows_matched & empty field
        assert_eq!(
            ColdAlertStore::extract_observed_value(&rule, &report_with_stats),
            12.0
        );
        rule.metric_field.clear();
        assert_eq!(
            ColdAlertStore::extract_observed_value(&rule, &report_with_stats),
            12.0
        );

        // count -> max row.count across stats_rows, or fallback to rows_matched when empty
        rule.metric_field = "count".to_owned();
        assert_eq!(
            ColdAlertStore::extract_observed_value(&rule, &report_with_stats),
            7.0
        );
        assert_eq!(
            ColdAlertStore::extract_observed_value(&rule, &empty_stats_report),
            9.0
        );

        // aggregate stats fields -> max across groups, fallback to rows_matched if missing
        rule.metric_field = "p95_duration_ms".to_owned();
        assert_eq!(
            ColdAlertStore::extract_observed_value(&rule, &report_with_stats),
            250.5
        );
        rule.metric_field = "AVG_DURATION_MS".to_owned();
        assert_eq!(
            ColdAlertStore::extract_observed_value(&rule, &report_with_stats),
            110.25
        );
        rule.metric_field = "missing_metric".to_owned();
        assert_eq!(
            ColdAlertStore::extract_observed_value(&rule, &report_with_stats),
            12.0
        );

        // All 5 comparison operators + edge cases
        assert!(ColdAlertStore::condition_matches("gt", 10.1, 10.0));
        assert!(!ColdAlertStore::condition_matches("gt", 10.0, 10.0));

        assert!(ColdAlertStore::condition_matches("gte", 10.0, 10.0));
        assert!(ColdAlertStore::condition_matches("gte", 10.1, 10.0));
        assert!(!ColdAlertStore::condition_matches("gte", 9.9, 10.0));

        assert!(ColdAlertStore::condition_matches("lt", 9.9, 10.0));
        assert!(!ColdAlertStore::condition_matches("lt", 10.0, 10.0));

        assert!(ColdAlertStore::condition_matches("lte", 10.0, 10.0));
        assert!(ColdAlertStore::condition_matches("lte", 9.9, 10.0));
        assert!(!ColdAlertStore::condition_matches("lte", 10.1, 10.0));

        assert!(ColdAlertStore::condition_matches("eq", 10.0, 10.0));
        assert!(!ColdAlertStore::condition_matches("eq", 10.5, 10.0));

        assert!(!ColdAlertStore::condition_matches("unknown", 10.0, 10.0));
        assert!(!ColdAlertStore::condition_matches("gt", f64::NAN, 10.0));
        assert!(!ColdAlertStore::condition_matches(
            "lt",
            10.0,
            f64::INFINITY
        ));
    }

    #[tokio::test]
    async fn loopback_notifications_webhook_slack_pagerduty_cooldown_errors_and_prometheus() {
        let (ok_addr, ok_captured, ok_srv) = spawn_capture_server(StatusCode::OK).await;
        let (err_addr, _err_captured, err_srv) =
            spawn_capture_server(StatusCode::INTERNAL_SERVER_ERROR).await;

        let client = build_http_client(&ClientTlsConfig::default(), false).unwrap();
        let store = ColdAlertStore::default();

        // 1. Webhook with Bearer token
        let (wh_rule, _) = store
            .upsert_from_json(&format!(
                r#"{{
                    "id": "wh-alert",
                    "name": "Webhook Error Alert",
                    "source": "file:///tmp/lake",
                    "signal": "logs",
                    "query": "severity>=ERROR | stats count() by service",
                    "metric_field": "count",
                    "condition_op": "gte",
                    "threshold": 3,
                    "cooldown_secs": 300,
                    "notify_kind": "webhook",
                    "notify_url": "http://{ok_addr}/webhook",
                    "notify_token": "wh-bearer-xyz"
                }}"#
            ))
            .unwrap();

        // 2. Slack target
        let (slack_rule, _) = store
            .upsert_from_json(&format!(
                r#"{{
                    "id": "slack-alert",
                    "name": "Slack Latency Alert",
                    "source": "file:///tmp/lake",
                    "signal": "traces",
                    "query": "| stats p95(duration_ms) by service",
                    "metric_field": "p95_duration_ms",
                    "condition_op": "gt",
                    "threshold": 100.0,
                    "cooldown_secs": 60,
                    "notify_kind": "slack",
                    "notify_url": "http://{ok_addr}/slack"
                }}"#
            ))
            .unwrap();

        // 3. PagerDuty Events v2 target with routing_key
        let (pd_rule, _) = store
            .upsert_from_json(&format!(
                r#"{{
                    "id": "pd-alert",
                    "name": "PagerDuty Outage",
                    "source": "file:///tmp/lake",
                    "signal": "logs",
                    "condition_op": "gt",
                    "threshold": 0,
                    "cooldown_secs": 60,
                    "notify_kind": "pagerduty",
                    "notify_url": "http://{ok_addr}/pagerduty",
                    "notify_token": "pd-routing-key-999"
                }}"#
            ))
            .unwrap();

        // 4. Failing HTTP 500 webhook target
        let (fail_rule, _) = store
            .upsert_from_json(&format!(
                r#"{{
                    "id": "fail-alert",
                    "name": "HTTP 500 Target",
                    "source": "file:///tmp/lake",
                    "signal": "logs",
                    "condition_op": "gt",
                    "threshold": 0,
                    "notify_kind": "webhook",
                    "notify_url": "http://{err_addr}/boom"
                }}"#
            ))
            .unwrap();

        // Missing rule ID returns Err
        assert!(
            store
                .evaluate_rule_with_report(
                    "does-not-exist",
                    Ok(SearchReport::default()),
                    &client,
                    1000,
                    false
                )
                .await
                .is_err()
        );

        // Search error updates rule to "error"
        let err_eval = store
            .evaluate_rule_with_report(
                &wh_rule.id,
                Err("s3 timeout".to_owned()),
                &client,
                1_000_000,
                false,
            )
            .await
            .unwrap();
        assert_eq!(err_eval.status, "error");
        assert_eq!(err_eval.error, "s3 timeout");
        assert!(!err_eval.notified);
        assert_valid_json(&err_eval.to_json());
        assert_eq!(store.get_rule(&wh_rule.id).unwrap().last_status, "error");

        // Below threshold -> status "ok", no notification
        let ok_report = SearchReport {
            rows_matched: 2,
            stats_rows: vec![StatsRow {
                group_keys: vec![("service".to_owned(), "api".to_owned())],
                values: vec![],
                count: 2,
                ..StatsRow::default()
            }],
            ..SearchReport::default()
        };
        let ok_eval = store
            .evaluate_rule_with_report(&wh_rule.id, Ok(ok_report), &client, 1_010_000, false)
            .await
            .unwrap();
        assert_eq!(ok_eval.status, "ok");
        assert_eq!(ok_eval.observed_value, 2.0);
        assert!(!ok_eval.notified);
        assert!(!ok_eval.cooldown_suppressed);

        // Fire Webhook alert -> sends HTTP POST with Bearer header
        let fire_report = SearchReport {
            rows_matched: 5,
            stats_rows: vec![StatsRow {
                group_keys: vec![("service".to_owned(), "pay".to_owned())],
                values: vec![],
                count: 5,
                ..StatsRow::default()
            }],
            ..SearchReport::default()
        };
        let wh_eval = store
            .evaluate_rule_with_report(
                &wh_rule.id,
                Ok(fire_report.clone()),
                &client,
                1_100_000,
                false,
            )
            .await
            .unwrap();
        assert_eq!(wh_eval.status, "firing");
        assert_eq!(wh_eval.observed_value, 5.0);
        assert_eq!(wh_eval.rows_matched, 5);
        assert!(wh_eval.notified);
        assert!(!wh_eval.cooldown_suppressed);
        assert_valid_json(&wh_eval.to_json());

        // Within cooldown (50s < 300s) with ignore_cooldown=false -> suppressed!
        let sup_eval = store
            .evaluate_rule_with_report(
                &wh_rule.id,
                Ok(fire_report.clone()),
                &client,
                1_150_000,
                false,
            )
            .await
            .unwrap();
        assert_eq!(sup_eval.status, "firing");
        assert!(!sup_eval.notified);
        assert!(sup_eval.cooldown_suppressed);

        // Within cooldown with ignore_cooldown=true (manual Evaluate Now) -> notifies!
        let forced_eval = store
            .evaluate_rule_with_report(
                &wh_rule.id,
                Ok(fire_report.clone()),
                &client,
                1_160_000,
                true,
            )
            .await
            .unwrap();
        assert_eq!(forced_eval.status, "firing");
        assert!(forced_eval.notified);
        assert!(!forced_eval.cooldown_suppressed);

        // After cooldown expires (300s after 1_160_000) -> notifies again!
        let after_cd = store
            .evaluate_rule_with_report(&wh_rule.id, Ok(fire_report), &client, 1_460_000, false)
            .await
            .unwrap();
        assert!(after_cd.notified);
        assert!(!after_cd.cooldown_suppressed);

        // Fire Slack alert
        let slack_report = SearchReport {
            rows_matched: 4,
            stats_rows: vec![StatsRow {
                group_keys: vec![("service".to_owned(), "checkout".to_owned())],
                values: vec![("p95_duration_ms".to_owned(), 240.5)],
                count: 4,
                ..StatsRow::default()
            }],
            ..SearchReport::default()
        };
        let slack_eval = store
            .evaluate_rule_with_report(&slack_rule.id, Ok(slack_report), &client, 1_500_000, false)
            .await
            .unwrap();
        assert_eq!(slack_eval.status, "firing");
        assert_eq!(slack_eval.observed_value, 240.5);
        assert!(slack_eval.notified);

        // Fire PagerDuty alert
        let pd_report = SearchReport {
            rows_matched: 3,
            ..SearchReport::default()
        };
        let pd_eval = store
            .evaluate_rule_with_report(
                &pd_rule.id,
                Ok(pd_report.clone()),
                &client,
                1_510_000,
                false,
            )
            .await
            .unwrap();
        assert_eq!(pd_eval.status, "firing");
        assert!(pd_eval.notified);

        // Fire HTTP 500 failing alert -> records notification_errors_total!
        let fail_eval = store
            .evaluate_rule_with_report(&fail_rule.id, Ok(pd_report), &client, 1_520_000, false)
            .await
            .unwrap();
        assert_eq!(fail_eval.status, "firing");
        assert!(!fail_eval.notified);
        assert!(fail_eval.error.contains("HTTP 500"));

        // Verify all captured HTTP requests on loopback server
        let reqs = ok_captured
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        // 3 webhook (initial + ignore_cooldown + after cooldown) + 1 slack + 1 pagerduty = 5
        assert_eq!(reqs.len(), 5);

        let wh_req = reqs.iter().find(|r| r.path == "/webhook").unwrap();
        assert_eq!(wh_req.auth_header.as_deref(), Some("Bearer wh-bearer-xyz"));
        assert_eq!(wh_req.content_type.as_deref(), Some("application/json"));
        assert_valid_json(&wh_req.body);
        assert!(wh_req.body.contains("\"event\":\"cold_alert.firing\""));
        assert!(wh_req.body.contains("\"rule_id\":\"wh-alert\""));

        let slack_req = reqs.iter().find(|r| r.path == "/slack").unwrap();
        assert!(slack_req.auth_header.is_none());
        assert_valid_json(&slack_req.body);
        assert!(slack_req.body.contains("\"text\":"));
        assert!(slack_req.body.contains("Slack Latency Alert"));
        assert!(slack_req.body.contains("240.5"));

        let pd_req = reqs.iter().find(|r| r.path == "/pagerduty").unwrap();
        assert!(pd_req.auth_header.is_none());
        assert_valid_json(&pd_req.body);
        assert!(
            pd_req
                .body
                .contains("\"routing_key\":\"pd-routing-key-999\"")
        );
        assert!(pd_req.body.contains("\"event_action\":\"trigger\""));
        assert!(
            pd_req
                .body
                .contains("\"dedup_key\":\"hallow-cold-alert-pd-alert\"")
        );
        assert!(pd_req.body.contains("\"custom_details\":{"));

        // Verify network transport error & timeout paths directly
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);
        let dead_rule = ColdAlertRule {
            id: "dead".to_owned(),
            name: "Dead".to_owned(),
            notify_kind: "webhook".to_owned(),
            notify_url: format!("http://{closed_addr}/dead"),
            ..ColdAlertRule::default()
        };
        let net_err = dispatch_notification_with_timeout(
            &dead_rule,
            1.0,
            1,
            1_000,
            &client,
            Duration::from_secs(2),
        )
        .await
        .unwrap_err();
        assert!(net_err.contains("request failed"));

        let stall_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stall_addr = stall_listener.local_addr().unwrap();
        let stall_srv = tokio::spawn(async move {
            let Ok((_stream, _)) = stall_listener.accept().await else {
                return;
            };
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let slow_rule = ColdAlertRule {
            id: "slow".to_owned(),
            name: "Slow".to_owned(),
            notify_kind: "webhook".to_owned(),
            notify_url: format!("http://{stall_addr}/slow"),
            ..ColdAlertRule::default()
        };
        let timeout_err = dispatch_notification_with_timeout(
            &slow_rule,
            1.0,
            1,
            1_000,
            &client,
            Duration::from_millis(30),
        )
        .await
        .unwrap_err();
        assert!(timeout_err.contains("timed out"));

        // Invalid header value & invalid request URI error paths
        let bad_tok_rule = ColdAlertRule {
            notify_kind: "webhook".to_owned(),
            notify_url: format!("http://{ok_addr}/webhook"),
            notify_token: "bad\x00token".to_owned(),
            ..ColdAlertRule::default()
        };
        assert!(
            dispatch_notification_with_timeout(
                &bad_tok_rule,
                1.0,
                1,
                1_000,
                &client,
                Duration::from_secs(1),
            )
            .await
            .unwrap_err()
            .contains("invalid notify_token header")
        );
        let bad_uri_rule = ColdAlertRule {
            notify_kind: "webhook".to_owned(),
            notify_url: "http://bad host/\r\n".to_owned(),
            ..ColdAlertRule::default()
        };
        assert!(
            dispatch_notification_with_timeout(
                &bad_uri_rule,
                1.0,
                1,
                1_000,
                &client,
                Duration::from_secs(1),
            )
            .await
            .unwrap_err()
            .contains("failed building notification request")
        );

        // Verify Prometheus metrics output
        // Evaluations: 1 err + 1 ok + 4 wh fires + 1 slack + 1 pd + 1 fail = 9
        // Fires: 4 wh + 1 slack + 1 pd + 1 fail = 7
        // Notifications sent: 3 wh + 1 slack + 1 pd = 5
        // Notification errors: 1 (HTTP 500)
        let mut prom = String::new();
        store.metrics().render_prometheus(&mut prom);
        assert!(prom.contains("hallow_cold_alerts_evaluations_total 9"));
        assert!(prom.contains("hallow_cold_alerts_fires_total 7"));
        assert!(prom.contains("hallow_cold_alerts_notifications_sent_total 5"));
        assert!(prom.contains("hallow_cold_alerts_notification_errors_total 1"));

        ok_srv.abort();
        err_srv.abort();
        stall_srv.abort();
    }

    #[tokio::test]
    async fn end_to_end_live_parquet_cold_lake_search_to_loopback_webhook_alert() {
        let lake_dir = fresh_temp_dir("live-parquet-lake");
        let state_dir = fresh_temp_dir("live-parquet-state");
        let persist_path = state_dir.join("cold_alerts.json");

        // 1. Archive real OTLP logs into Zstd Parquet files in the local Cold Lake
        let eval_time_ns: u64 = 1_736_935_500_000_000_000; // 2025-01-15T10:05:00Z
        let now_ms = eval_time_ns / 1_000_000;

        let tap_cfg = ColdTapConfig {
            enabled: true,
            destination: format!("file://{}", lake_dir.display()),
            max_rows: 1,
            node_id: "alert-e2e".to_owned(),
            ..ColdTapConfig::default()
        };
        let (handle, worker) = spawn_cold_tap(tap_cfg).unwrap();

        let mut enc = OtlpLogBatchEncoder::new("cold-alerts-e2e");
        // 3 ERROR logs from payments-api inside the 5m lookback window
        for i in 0..3u64 {
            enc.push_record(
                b"payments-api",
                eval_time_ns - 60_000_000_000 + i * 1_000_000_000,
                17,
                b"ERROR",
                b"payment gateway 503",
                &[(b"env", b"prod")],
            );
        }
        // 1 INFO log (filtered out by severity>=ERROR)
        enc.push_record(
            b"payments-api",
            eval_time_ns - 30_000_000_000,
            9,
            b"INFO",
            b"health ok",
            &[],
        );
        // 1 ERROR log from auth-api (different group with count=1)
        enc.push_record(
            b"auth-api",
            eval_time_ns - 20_000_000_000,
            17,
            b"ERROR",
            b"token expired",
            &[],
        );
        let (wire, count) = enc.finish().unwrap();
        assert_eq!(count, 5);
        assert!(handle.try_enqueue_logs(wire));
        drop(handle);
        worker.await.unwrap();

        // 2. Spawn live loopback webhook receiver
        let (hook_addr, hook_captured, hook_srv) = spawn_capture_server(StatusCode::OK).await;
        let client = build_http_client(&ClientTlsConfig::default(), false).unwrap();

        // 3. Create alert rule targeting the real Parquet cold lake with Pipe Query stats
        let store = ColdAlertStore::open(Some(persist_path.clone())).unwrap();
        let (rule, _) = store
            .upsert_from_json(&format!(
                r#"{{
                    "id": "payments-error-spike",
                    "name": "Payments 503 Spike",
                    "source": "file://{}",
                    "signal": "logs",
                    "query": "severity>=ERROR | stats count() by service | sort -count",
                    "interval_secs": 60,
                    "lookback_secs": 300,
                    "metric_field": "count",
                    "condition_op": "gte",
                    "threshold": 3,
                    "cooldown_secs": 300,
                    "notify_kind": "webhook",
                    "notify_url": "http://{hook_addr}/cold-alert",
                    "notify_token": "e2e-secret-token"
                }}"#,
                lake_dir.display()
            ))
            .unwrap();

        // 4. Build SearchRequest, execute live Parquet search, and evaluate alert!
        let search_req = ColdAlertStore::build_search_request(&rule, eval_time_ns);
        let report_res = execute_search(&search_req).await;
        let eval = store
            .evaluate_rule_with_report(&rule.id, report_res, &client, now_ms, false)
            .await
            .unwrap();

        assert_eq!(eval.status, "firing");
        assert_eq!(eval.rows_matched, 4); // 3 payments-api ERROR + 1 auth-api ERROR
        assert_eq!(eval.observed_value, 3.0); // max group count (payments-api = 3)
        assert!(eval.notified);
        assert!(!eval.cooldown_suppressed);
        assert!(eval.error.is_empty());

        // 5. Verify live loopback webhook received authenticated JSON payload
        let reqs = hook_captured
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].path, "/cold-alert");
        assert_eq!(
            reqs[0].auth_header.as_deref(),
            Some("Bearer e2e-secret-token")
        );
        assert_valid_json(&reqs[0].body);
        assert!(
            reqs[0]
                .body
                .contains("\"rule_id\":\"payments-error-spike\"")
        );
        assert!(reqs[0].body.contains("\"observed_value\":3"));
        assert!(reqs[0].body.contains("\"rows_matched\":4"));

        // 6. Verify persisted state reflects firing status + fire_count=1 + redacted public JSON
        let reloaded = ColdAlertStore::open(Some(persist_path)).unwrap();
        let saved_rule = reloaded.get_rule(&rule.id).unwrap();
        assert_eq!(saved_rule.last_status, "firing");
        assert_eq!(saved_rule.fire_count, 1);
        assert_eq!(saved_rule.last_fired_ms, now_ms);
        assert_eq!(saved_rule.last_value, 3.0);
        assert!(!reloaded.list_json().contains("e2e-secret-token"));

        hook_srv.abort();
        let _ = fs::remove_dir_all(&lake_dir);
        let _ = fs::remove_dir_all(&state_dir);
    }
}
