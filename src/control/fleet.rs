//! Fleet Leader, Worker Group Policy Bundles, Cryptographic HMAC Signing,
//! Deterministic Canary Rollouts, 1-Click Rollback, Alerting Dispatcher,
//! and Zero-Downtime Worker Agent (`#![forbid(unsafe_code)]`, 0 new crates).

use crate::config::{ClientTlsConfig, HallowConfig, ServerTlsConfig};
use crate::control::auth::{Action, AuditLog, AuthConfig, AuthManager, Principal};
use crate::control::gitops::{GitOpsConfig, GitOpsManager};
use crate::control::ha::{HaCoordinator, HaStatusSnapshot, LeaderHaConfig};
use crate::control::preview::{
    CaptureFilter, LiveCaptureHub, PreviewEngine, parse_preview_request_json,
};
use crate::control::saml::{
    build_authn_request_redirect, parse_form_urlencoded_field, render_sp_metadata,
    verify_saml_response,
};
use crate::control::{
    ControlBody, ControlPlaneConfig, hex_decode, hex_encode, json_error, parse_query_params,
    ui_assets,
};
use crate::destinations::push_json_str;
use crate::sources::collectors::{dry_run_collector, parse_collector_dry_run_request};
use crate::sources::{mini_json, resolve_secret, unix_now_ns};
use crate::tls::{HallowHttpClient, build_http_client, build_server_acceptor, read_body};
use bytes::{BufMut, Bytes, BytesMut};
use http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, HeaderValue, LOCATION, WWW_AUTHENTICATE,
};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use ring::{digest, hmac};
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::fmt::Write as _;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

const MAX_API_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_DISTRIBUTED_SEARCH_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
const MAX_ANSWER_BYTES: usize = 32 * 1024 * 1024;
const ANSWER_TIMEOUT: Duration = Duration::from_secs(15);
const DISTRIBUTED_SEARCH_TIMEOUT: Duration = Duration::from_secs(30);

// ============================================================================
// 1. Leader & Alerting Configuration
// ============================================================================

/// Alerting thresholds and outbound notification targets (`Webhook`, `Slack`, `PagerDuty`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AlertingConfig {
    /// Mark a worker stale when no heartbeat arrives within this duration (ms, default `15_000`).
    pub stale_worker_after_ms: u64,
    /// Fire an alert when a worker's cumulative DLQ writes reach or exceed this threshold (`0` = off).
    pub dlq_alert_threshold: u64,
    /// Fire an alert when a worker's cumulative destination failures reach this threshold (`0` = off).
    pub failure_alert_threshold: u64,
    /// Minimum cooldown between repeated notifications for the same alert key (ms, default `60_000`).
    pub cooldown_ms: u64,
    /// Optional generic JSON Webhook URL.
    pub webhook_url: String,
    /// Optional Slack Incoming Webhook URL.
    pub slack_webhook_url: String,
    /// Optional `PagerDuty` Events API v2 routing key.
    pub pagerduty_routing_key: String,
    /// Optional `PagerDuty` Events API v2 URL (defaults to `https://events.pagerduty.com/v2/enqueue`).
    pub pagerduty_url: String,
}

impl Default for AlertingConfig {
    fn default() -> Self {
        Self {
            stale_worker_after_ms: 15_000,
            dlq_alert_threshold: 1,
            failure_alert_threshold: 1,
            cooldown_ms: 60_000,
            webhook_url: String::new(),
            slack_webhook_url: String::new(),
            pagerduty_routing_key: String::new(),
            pagerduty_url: "https://events.pagerduty.com/v2/enqueue".to_owned(),
        }
    }
}

/// Top-level configuration for `hallow leader`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LeaderConfig {
    pub bind_addr: SocketAddr,
    pub data_dir: Option<PathBuf>,
    pub signing_secret: String,
    pub signing_secret_env: String,
    pub ui_enabled: bool,
    pub capture_capacity: usize,
    pub auth: AuthConfig,
    pub alerts: AlertingConfig,
    pub gitops: GitOpsConfig,
    pub ha: LeaderHaConfig,
    pub tls: ClientTlsConfig,
    pub server_tls: ServerTlsConfig,
}

impl Default for LeaderConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::from(([0, 0, 0, 0], 9095)),
            data_dir: None,
            signing_secret: String::new(),
            signing_secret_env: String::new(),
            ui_enabled: true,
            capture_capacity: 512,
            auth: AuthConfig::default(),
            alerts: AlertingConfig::default(),
            gitops: GitOpsConfig::default(),
            ha: LeaderHaConfig::default(),
            tls: ClientTlsConfig::default(),
            server_tls: ServerTlsConfig::default(),
        }
    }
}

impl LeaderConfig {
    /// Load a `LeaderConfig` TOML file from disk.
    ///
    /// # Errors
    /// Returns a diagnostic string on I/O or TOML parse error.
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed reading leader config '{}': {e}", path.display()))?;
        toml::from_str(&raw).map_err(|e| format!("invalid leader config TOML: {e}"))
    }

    /// Resolve HMAC-SHA256 bundle signing key (`signing_secret_env` overrides literal).
    pub fn resolve_signing_secret(&self) -> Option<String> {
        resolve_secret(&self.signing_secret_env, &self.signing_secret)
    }
}

// ============================================================================
// 2. Cryptographic Bundle Signing & Unified Line Diff
// ============================================================================

/// Compute SHA-256 hex digest of a TOML policy bundle.
pub fn compute_bundle_sha256(config_toml: &str) -> String {
    hex_encode(digest::digest(&digest::SHA256, config_toml.as_bytes()).as_ref())
}

/// Compute canonical HMAC-SHA256 hex signature binding `(group, version, sha256, config_toml)`.
pub fn sign_bundle_hmac(
    secret: &[u8],
    group: &str,
    version: u64,
    sha256: &str,
    config_toml: &str,
) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(group.as_bytes());
    ctx.update(b":");
    ctx.update(version.to_string().as_bytes());
    ctx.update(b":");
    ctx.update(sha256.as_bytes());
    ctx.update(b":");
    ctx.update(config_toml.as_bytes());
    hex_encode(ctx.sign().as_ref())
}

/// Verify an HMAC-SHA256 hex signature in constant time via `ring`.
pub fn verify_bundle_hmac(
    secret: &[u8],
    group: &str,
    version: u64,
    sha256: &str,
    config_toml: &str,
    sig_hex: &str,
) -> bool {
    let Some(sig_bytes) = hex_decode(sig_hex) else {
        return false;
    };
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let mut payload = Vec::with_capacity(group.len() + sha256.len() + config_toml.len() + 32);
    payload.extend_from_slice(group.as_bytes());
    payload.push(b':');
    payload.extend_from_slice(version.to_string().as_bytes());
    payload.push(b':');
    payload.extend_from_slice(sha256.as_bytes());
    payload.push(b':');
    payload.extend_from_slice(config_toml.as_bytes());
    hmac::verify(&key, &payload, &sig_bytes).is_ok()
}

/// Compute deterministic FNV-1a bucket (`0..100`) for Canary worker ordering.
pub fn canary_bucket(group: &str, worker_id: &str) -> u8 {
    let mut h: u64 = 0xCBF2_9CE4_8422_2325;
    for b in group
        .as_bytes()
        .iter()
        .chain(b":")
        .chain(worker_id.as_bytes())
    {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    #[allow(clippy::cast_possible_truncation)]
    {
        (h % 100) as u8
    }
}

/// Pure-Rust unified line diff between two TOML policy versions using LCS.
#[allow(clippy::many_single_char_names)]
pub fn unified_line_diff(
    from_label: &str,
    from_text: &str,
    to_label: &str,
    to_text: &str,
) -> String {
    let a: Vec<&str> = from_text.lines().collect();
    let b: Vec<&str> = to_text.lines().collect();
    let (m, n) = (a.len(), b.len());

    let mut out = String::with_capacity(from_text.len().max(to_text.len()) + 64);
    let _ = writeln!(out, "--- {from_label}");
    let _ = writeln!(out, "+++ {to_label}");

    // Guard DP memory on pathological huge configs (> 2000 lines) with linear line diff fallback.
    if m.saturating_mul(n) > 4_000_000 {
        for line in &a {
            let _ = writeln!(out, "-{line}");
        }
        for line in &b {
            let _ = writeln!(out, "+{line}");
        }
        return out;
    }

    let stride = n + 1;
    let mut dp = vec![0u32; (m + 1) * stride];
    for i in (0..m).rev() {
        for j in (0..n).rev() {
            dp[i * stride + j] = if a[i] == b[j] {
                dp[(i + 1) * stride + (j + 1)] + 1
            } else {
                dp[(i + 1) * stride + j].max(dp[i * stride + (j + 1)])
            };
        }
    }

    let (mut i, mut j) = (0usize, 0usize);
    while i < m && j < n {
        if a[i] == b[j] {
            let _ = writeln!(out, " {}", a[i]);
            i += 1;
            j += 1;
        } else if dp[(i + 1) * stride + j] >= dp[i * stride + (j + 1)] {
            let _ = writeln!(out, "-{}", a[i]);
            i += 1;
        } else {
            let _ = writeln!(out, "+{}", b[j]);
            j += 1;
        }
    }
    while i < m {
        let _ = writeln!(out, "-{}", a[i]);
        i += 1;
    }
    while j < n {
        let _ = writeln!(out, "+{}", b[j]);
        j += 1;
    }
    out
}

// ============================================================================
// 3. Fleet State: Worker Groups, Versioned Bundles, Workers & Alerts
// ============================================================================

/// Immutable versioned configuration bundle stored by the Leader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleVersion {
    pub version: u64,
    pub sha256: String,
    pub signature_hmac: String,
    pub author: String,
    pub description: String,
    pub created_ns: u64,
    pub config_toml: String,
}

impl BundleVersion {
    fn write_json(&self, out: &mut String, include_toml: bool) {
        let _ = write!(out, "{{\"version\":{},\"sha256\":", self.version);
        push_json_str(out, &self.sha256);
        let _ = write!(
            out,
            ",\"signed\":{},\"author\":",
            !self.signature_hmac.is_empty()
        );
        push_json_str(out, &self.author);
        out.push_str(",\"description\":");
        push_json_str(out, &self.description);
        let _ = write!(out, ",\"created_ns\":{}", self.created_ns);
        if include_toml {
            out.push_str(",\"config_toml\":");
            push_json_str(out, &self.config_toml);
        }
        out.push('}');
    }

    fn to_storage_json(&self) -> String {
        let mut out = String::with_capacity(self.config_toml.len() + 256);
        let _ = write!(out, "{{\"version\":{},\"sha256\":", self.version);
        push_json_str(&mut out, &self.sha256);
        out.push_str(",\"signature_hmac\":");
        push_json_str(&mut out, &self.signature_hmac);
        out.push_str(",\"author\":");
        push_json_str(&mut out, &self.author);
        out.push_str(",\"description\":");
        push_json_str(&mut out, &self.description);
        let _ = write!(out, ",\"created_ns\":{},\"config_toml\":", self.created_ns);
        push_json_str(&mut out, &self.config_toml);
        out.push('}');
        out
    }

    fn from_storage_json(raw: &[u8]) -> Option<Self> {
        let mut b = Self {
            version: 0,
            sha256: String::new(),
            signature_hmac: String::new(),
            author: String::new(),
            description: String::new(),
            created_ns: 0,
            config_toml: String::new(),
        };
        let ok = mini_json::for_each_object_field(raw, |k, v| match k {
            "version" => b.version = parse_u64_slice(v),
            "sha256" => b.sha256 = mini_json::value_as_string(v),
            "signature_hmac" => b.signature_hmac = mini_json::value_as_string(v),
            "author" => b.author = mini_json::value_as_string(v),
            "description" => b.description = mini_json::value_as_string(v),
            "created_ns" => b.created_ns = parse_u64_slice(v),
            "config_toml" => b.config_toml = mini_json::value_as_string(v),
            _ => {}
        });
        (ok && b.version > 0).then_some(b)
    }
}

/// Logical Worker Group state holding immutable bundles and active/canary pointers.
#[derive(Debug, Clone)]
pub struct WorkerGroupState {
    pub name: String,
    pub description: String,
    pub active_version: u64,
    pub previous_version: u64,
    pub canary_version: u64,
    pub canary_pct: u8,
    pub bundles: BTreeMap<u64, BundleVersion>,
}

/// Per-destination telemetry summary reported by a worker in its heartbeat.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkerDestSnapshot {
    pub name: String,
    pub kind: String,
    pub endpoint: String,
    pub resource: String,
    pub compression: String,
    pub dlq_uri: String,
    pub events_sent: u64,
    pub batches_sent: u64,
    pub bytes_sent: u64,
    pub failures: u64,
    pub dlq_written: u64,
    pub dlq_replayed: u64,
    pub failovers: u64,
}

/// Heartbeat payload sent periodically from a Worker Agent to the Leader.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkerHeartbeat {
    pub worker_id: String,
    pub group: String,
    pub hallow_version: String,
    pub admin_url: String,
    pub applied_version: u64,
    pub applied_sha256: String,
    pub last_reload_error: String,
    pub logs_ingested: u64,
    pub spans_ingested: u64,
    pub logs_folded: u64,
    /// Summary records sent in place of folded logs (`0` from workers older than v0.28).
    pub logs_summaries: u64,
    /// Logs dropped by pipeline rules before they reach the folder and `logs_ingested`.
    pub rules_dropped: u64,
    pub traces_dropped: u64,
    pub pii_redactions: u64,
    pub dest_events_sent: u64,
    pub dest_failures: u64,
    pub dest_dlq_written: u64,
    pub cpu_shards: u64,
    pub destinations: Vec<WorkerDestSnapshot>,
}

/// Records received and records removed (rules, folding net of the summaries sent instead, trace
/// sampling), so a console can show the cut that destinations really see.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VolumeCut {
    pub received: u64,
    pub removed: u64,
}

impl VolumeCut {
    #[must_use]
    pub fn of(hb: &WorkerHeartbeat) -> Self {
        Self {
            received: hb
                .logs_ingested
                .saturating_add(hb.spans_ingested)
                .saturating_add(hb.rules_dropped),
            removed: hb
                .logs_folded
                .saturating_sub(hb.logs_summaries)
                .saturating_add(hb.traces_dropped)
                .saturating_add(hb.rules_dropped),
        }
    }

    #[must_use]
    #[allow(clippy::cast_precision_loss)]
    pub fn percent(self) -> f64 {
        if self.received == 0 {
            0.0
        } else {
            self.removed.min(self.received) as f64 / self.received as f64 * 100.0
        }
    }
}

impl WorkerHeartbeat {
    /// Serialize heartbeat to compact JSON.
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(512);
        out.push_str("{\"worker_id\":");
        push_json_str(&mut out, &self.worker_id);
        out.push_str(",\"group\":");
        push_json_str(&mut out, &self.group);
        out.push_str(",\"hallow_version\":");
        push_json_str(&mut out, &self.hallow_version);
        out.push_str(",\"admin_url\":");
        push_json_str(&mut out, &self.admin_url);
        let _ = write!(
            out,
            ",\"applied_version\":{},\"applied_sha256\":",
            self.applied_version
        );
        push_json_str(&mut out, &self.applied_sha256);
        out.push_str(",\"last_reload_error\":");
        push_json_str(&mut out, &self.last_reload_error);
        let _ = write!(
            out,
            ",\"logs_ingested\":{},\"spans_ingested\":{},\"logs_folded\":{},\"logs_summaries\":{},\"rules_dropped\":{},\"traces_dropped\":{},\"pii_redactions\":{},\"dest_events_sent\":{},\"dest_failures\":{},\"dest_dlq_written\":{},\"cpu_shards\":{},\"destinations\":[",
            self.logs_ingested,
            self.spans_ingested,
            self.logs_folded,
            self.logs_summaries,
            self.rules_dropped,
            self.traces_dropped,
            self.pii_redactions,
            self.dest_events_sent,
            self.dest_failures,
            self.dest_dlq_written,
            self.cpu_shards
        );
        for (i, d) in self.destinations.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"name\":");
            push_json_str(&mut out, &d.name);
            out.push_str(",\"kind\":");
            push_json_str(&mut out, &d.kind);
            out.push_str(",\"endpoint\":");
            push_json_str(&mut out, &d.endpoint);
            out.push_str(",\"resource\":");
            push_json_str(&mut out, &d.resource);
            out.push_str(",\"compression\":");
            push_json_str(&mut out, &d.compression);
            out.push_str(",\"dlq_uri\":");
            push_json_str(&mut out, &d.dlq_uri);
            let _ = write!(
                out,
                ",\"events_sent\":{},\"batches_sent\":{},\"bytes_sent\":{},\"failures\":{},\"dlq_written\":{},\"dlq_replayed\":{},\"failovers\":{}}}",
                d.events_sent,
                d.batches_sent,
                d.bytes_sent,
                d.failures,
                d.dlq_written,
                d.dlq_replayed,
                d.failovers
            );
        }
        out.push_str("]}");
        out
    }

    fn from_json(raw: &[u8]) -> Result<Self, String> {
        let mut hb = Self::default();
        let ok = mini_json::for_each_object_field(raw, |k, v| match k {
            "worker_id" => hb.worker_id = mini_json::value_as_string(v),
            "group" => hb.group = mini_json::value_as_string(v),
            "hallow_version" => hb.hallow_version = mini_json::value_as_string(v),
            "admin_url" => hb.admin_url = mini_json::value_as_string(v),
            "applied_version" => hb.applied_version = parse_u64_slice(v),
            "applied_sha256" => hb.applied_sha256 = mini_json::value_as_string(v),
            "last_reload_error" => hb.last_reload_error = mini_json::value_as_string(v),
            "logs_ingested" => hb.logs_ingested = parse_u64_slice(v),
            "spans_ingested" => hb.spans_ingested = parse_u64_slice(v),
            "logs_folded" => hb.logs_folded = parse_u64_slice(v),
            "logs_summaries" => hb.logs_summaries = parse_u64_slice(v),
            "rules_dropped" => hb.rules_dropped = parse_u64_slice(v),
            "traces_dropped" => hb.traces_dropped = parse_u64_slice(v),
            "pii_redactions" => hb.pii_redactions = parse_u64_slice(v),
            "dest_events_sent" => hb.dest_events_sent = parse_u64_slice(v),
            "dest_failures" => hb.dest_failures = parse_u64_slice(v),
            "dest_dlq_written" => hb.dest_dlq_written = parse_u64_slice(v),
            "cpu_shards" => hb.cpu_shards = parse_u64_slice(v),
            "destinations" => {
                let _ = mini_json::for_each_array_item(v, |item| {
                    let mut d = WorkerDestSnapshot::default();
                    let _ = mini_json::for_each_object_field(item, |dk, dv| match dk {
                        "name" => d.name = mini_json::value_as_string(dv),
                        "kind" => d.kind = mini_json::value_as_string(dv),
                        "endpoint" => d.endpoint = mini_json::value_as_string(dv),
                        "resource" => d.resource = mini_json::value_as_string(dv),
                        "compression" => d.compression = mini_json::value_as_string(dv),
                        "dlq_uri" => d.dlq_uri = mini_json::value_as_string(dv),
                        "events_sent" => d.events_sent = parse_u64_slice(dv),
                        "batches_sent" => d.batches_sent = parse_u64_slice(dv),
                        "bytes_sent" => d.bytes_sent = parse_u64_slice(dv),
                        "failures" => d.failures = parse_u64_slice(dv),
                        "dlq_written" => d.dlq_written = parse_u64_slice(dv),
                        "dlq_replayed" => d.dlq_replayed = parse_u64_slice(dv),
                        "failovers" => d.failovers = parse_u64_slice(dv),
                        _ => {}
                    });
                    if !d.name.is_empty() {
                        hb.destinations.push(d);
                    }
                });
            }
            _ => {}
        });
        if !ok || hb.worker_id.trim().is_empty() {
            return Err("heartbeat requires valid JSON with non-empty worker_id".to_owned());
        }
        if hb.group.trim().is_empty() {
            "default".clone_into(&mut hb.group);
        }
        Ok(hb)
    }
}

/// Live worker record maintained by the Leader.
#[derive(Debug, Clone)]
pub struct WorkerRecord {
    pub hb: WorkerHeartbeat,
    pub last_seen_ns: u64,
    pub target_version: u64,
    pub canary_assigned: bool,
}

/// Leader's directive returned to a worker on every heartbeat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeartbeatReply {
    pub target_version: u64,
    pub target_sha256: String,
    pub canary_assigned: bool,
}

impl HeartbeatReply {
    /// Serialize reply as compact JSON.
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(128);
        let _ = write!(
            out,
            "{{\"target_version\":{},\"target_sha256\":",
            self.target_version
        );
        push_json_str(&mut out, &self.target_sha256);
        let _ = write!(out, ",\"canary_assigned\":{}}}", self.canary_assigned);
        out
    }

    fn from_json(raw: &[u8]) -> Option<Self> {
        let mut out = Self {
            target_version: 0,
            target_sha256: String::new(),
            canary_assigned: false,
        };
        let ok = mini_json::for_each_object_field(raw, |k, v| match k {
            "target_version" => out.target_version = parse_u64_slice(v),
            "target_sha256" => out.target_sha256 = mini_json::value_as_string(v),
            "canary_assigned" => out.canary_assigned = v == b"true",
            _ => {}
        });
        ok.then_some(out)
    }
}

/// Live operational alert detected by the Leader health evaluator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertEvent {
    pub key: String,
    pub severity: String,
    pub worker_id: String,
    pub group: String,
    pub message: String,
    pub fired_ns: u64,
}

impl AlertEvent {
    fn write_json(&self, out: &mut String) {
        out.push_str("{\"key\":");
        push_json_str(out, &self.key);
        out.push_str(",\"severity\":");
        push_json_str(out, &self.severity);
        out.push_str(",\"worker_id\":");
        push_json_str(out, &self.worker_id);
        out.push_str(",\"group\":");
        push_json_str(out, &self.group);
        out.push_str(",\"message\":");
        push_json_str(out, &self.message);
        let _ = write!(out, ",\"fired_ns\":{}}}", self.fired_ns);
    }
}

#[derive(Debug, Default)]
struct FleetInner {
    groups: BTreeMap<String, WorkerGroupState>,
    workers: BTreeMap<String, WorkerRecord>,
    active_alerts: Vec<AlertEvent>,
    alert_last_sent_ms: HashMap<String, u64>,
}

const MAX_SAVED_QUERIES: usize = 200;

/// Persisted cold-lake Pipe Query preset managed via `/api/v1/search/saved`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedLakeQuery {
    pub id: String,
    pub name: String,
    pub query: String,
    pub source: String,
    pub signal: String,
    pub distributed: bool,
    pub created_at_ms: u64,
}

impl SavedLakeQuery {
    fn write_json(&self, out: &mut String) {
        out.push_str("{\"id\":");
        push_json_str(out, &self.id);
        out.push_str(",\"name\":");
        push_json_str(out, &self.name);
        out.push_str(",\"query\":");
        push_json_str(out, &self.query);
        out.push_str(",\"source\":");
        push_json_str(out, &self.source);
        out.push_str(",\"signal\":");
        push_json_str(out, &self.signal);
        let _ = write!(
            out,
            ",\"distributed\":{},\"created_at_ms\":{}}}",
            self.distributed, self.created_at_ms
        );
    }
}

/// Thread-safe, bounded store for saved cold-lake search queries with optional atomic JSON persistence.
#[derive(Debug)]
pub struct SavedQueryStore {
    persist_path: Option<PathBuf>,
    items: RwLock<Vec<SavedLakeQuery>>,
}

impl Default for SavedQueryStore {
    fn default() -> Self {
        Self {
            persist_path: None,
            items: RwLock::new(Vec::new()),
        }
    }
}

impl SavedQueryStore {
    /// Open a saved query store, reloading any persisted queries from `persist_path` when present.
    ///
    /// # Errors
    /// Returns an error if an existing saved queries file cannot be read.
    pub fn open(persist_path: Option<PathBuf>) -> Result<Self, String> {
        let mut loaded = Vec::new();
        if let Some(ref path) = persist_path
            && path.exists()
        {
            let raw = fs::read_to_string(path)
                .map_err(|e| format!("failed reading saved queries '{}': {e}", path.display()))?;
            let _ = mini_json::for_each_object_field(raw.as_bytes(), |k, v| {
                if k == "queries" {
                    let _ = mini_json::for_each_array_item(v, |item| {
                        if loaded.len() >= MAX_SAVED_QUERIES {
                            return;
                        }
                        let mut q = SavedLakeQuery {
                            id: String::new(),
                            name: String::new(),
                            query: String::new(),
                            source: String::new(),
                            signal: "logs".to_owned(),
                            distributed: false,
                            created_at_ms: 0,
                        };
                        let _ = mini_json::for_each_object_field(item, |fk, fv| match fk {
                            "id" => q.id = mini_json::value_as_string(fv),
                            "name" => q.name = mini_json::value_as_string(fv),
                            "query" => q.query = mini_json::value_as_string(fv),
                            "source" => q.source = mini_json::value_as_string(fv),
                            "signal" => q.signal = mini_json::value_as_string(fv),
                            "distributed" => q.distributed = fv == b"true",
                            "created_at_ms" => q.created_at_ms = parse_u64_slice(fv),
                            _ => {}
                        });
                        if !q.id.is_empty() && !q.name.is_empty() {
                            loaded.push(q);
                        }
                    });
                }
            });
        }
        Ok(Self {
            persist_path,
            items: RwLock::new(loaded),
        })
    }

    fn format_list_json(items: &[SavedLakeQuery]) -> String {
        let mut out = String::with_capacity(64 + items.len() * 192);
        out.push_str("{\"queries\":[");
        for (i, q) in items.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            q.write_json(&mut out);
        }
        out.push_str("]}");
        out
    }

    fn persist_locked(&self, items: &[SavedLakeQuery]) -> Result<(), String> {
        let Some(ref path) = self.persist_path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "failed creating saved queries dir '{}': {e}",
                    parent.display()
                )
            })?;
        }
        let tmp = path.with_extension("json.tmp");
        let json = Self::format_list_json(items);
        fs::write(&tmp, json.as_bytes())
            .map_err(|e| format!("failed writing saved queries '{}': {e}", tmp.display()))?;
        fs::rename(&tmp, path)
            .map_err(|e| format!("failed persisting saved queries '{}': {e}", path.display()))
    }

    /// Render all saved queries as `{"queries":[...]}`.
    pub fn list_json(&self) -> String {
        let guard = self
            .items
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Self::format_list_json(&guard)
    }

    /// Create or update a saved lake query from a JSON request body.
    ///
    /// # Errors
    /// Returns a validation or persistence error string.
    pub fn upsert_from_json(&self, raw_json: &str) -> Result<(SavedLakeQuery, String), String> {
        let trimmed = raw_json.trim();
        if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
            return Err("saved query payload must be a JSON object".to_owned());
        }
        let mut id = String::new();
        let mut name = String::new();
        let mut query = String::new();
        let mut source = String::new();
        let mut signal = String::from("logs");
        let mut distributed = false;
        let ok = mini_json::for_each_object_field(trimmed.as_bytes(), |k, v| match k {
            "id" => mini_json::value_as_string(v).trim().clone_into(&mut id),
            "name" => mini_json::value_as_string(v).trim().clone_into(&mut name),
            "query" => query = mini_json::value_as_string(v),
            "source" => mini_json::value_as_string(v).trim().clone_into(&mut source),
            "signal" => {
                let s = mini_json::value_as_string(v).trim().to_ascii_lowercase();
                if !s.is_empty() {
                    signal = s;
                }
            }
            "distributed" => distributed = v == b"true",
            _ => {}
        });
        if !ok {
            return Err("invalid JSON in saved query payload".to_owned());
        }
        if name.is_empty() || name.len() > 120 {
            return Err("saved query 'name' must be 1..=120 characters".to_owned());
        }
        if !matches!(signal.as_str(), "logs" | "traces" | "metrics") {
            return Err(format!(
                "invalid signal '{signal}' (expected logs, traces, or metrics)"
            ));
        }
        if query.len() > 4096 || source.len() > 2048 {
            return Err("saved query or source exceeds maximum length".to_owned());
        }

        let now_ms = unix_now_ns() / 1_000_000;
        let clean_id = if id.is_empty() {
            let slug: String = name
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
            format!("{slug}-{now_ms}")
        } else {
            id
        };

        let saved = SavedLakeQuery {
            id: clean_id,
            name,
            query,
            source,
            signal,
            distributed,
            created_at_ms: now_ms,
        };

        let mut guard = self
            .items
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(slot) = guard.iter_mut().find(|existing| {
            existing.id == saved.id || existing.name.eq_ignore_ascii_case(&saved.name)
        }) {
            *slot = saved.clone();
        } else {
            if guard.len() >= MAX_SAVED_QUERIES {
                return Err(format!("saved queries limit reached ({MAX_SAVED_QUERIES})"));
            }
            guard.insert(0, saved.clone());
        }
        self.persist_locked(&guard)?;

        let mut out = String::with_capacity(256 + guard.len() * 192);
        out.push_str("{\"saved\":");
        saved.write_json(&mut out);
        out.push_str(",\"queries\":[");
        for (i, q) in guard.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            q.write_json(&mut out);
        }
        out.push_str("]}");
        Ok((saved, out))
    }

    /// Delete a saved query by `id`, returning updated `{"queries":[...]}` JSON.
    ///
    /// # Errors
    /// Returns an error if `id` is empty, not found, or persistence fails.
    pub fn delete_by_id(&self, id: &str) -> Result<String, String> {
        let needle = id.trim();
        if needle.is_empty() {
            return Err("missing 'id' query parameter".to_owned());
        }
        let mut guard = self
            .items
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let before = guard.len();
        guard.retain(|q| q.id != needle);
        if guard.len() == before {
            return Err(format!("saved query '{needle}' not found"));
        }
        self.persist_locked(&guard)?;
        Ok(Self::format_list_json(&guard))
    }
}

/// Extract and percent-decode a query parameter value from a URL query string.
pub fn extract_query_param(query: Option<&str>, key: &str) -> Option<String> {
    let q = query?;
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(percent_decode_simple(v));
        }
    }
    None
}

fn percent_decode_simple(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hi = (bytes[i + 1] as char).to_digit(16);
                let lo = (bytes[i + 2] as char).to_digit(16);
                if let (Some(h), Some(l)) = (hi, lo) {
                    #[allow(clippy::cast_possible_truncation)]
                    out.push(((h << 4) | l) as u8);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Thread-safe Fleet Control Plane engine managing worker groups, signed immutable bundles,
/// canary rollouts, rollbacks, worker telemetry, alerting, RBAC, and audit logging.
#[derive(Debug)]
pub struct FleetManager {
    data_dir: Option<PathBuf>,
    signing_secret: Option<Vec<u8>>,
    alerts_cfg: AlertingConfig,
    http_client: HallowHttpClient,
    inner: RwLock<FleetInner>,
    pub auth: Arc<AuthManager>,
    pub audit: Arc<AuditLog>,
    pub capture: Arc<LiveCaptureHub>,
    pub gitops: Arc<GitOpsManager>,
    pub ha: Option<Arc<HaCoordinator>>,
    pub opamp: Arc<crate::control::opamp::OpAmpRegistry>,
    pub saved_queries: Arc<SavedQueryStore>,
    pub cold_alerts: Arc<crate::control::cold_alerts::ColdAlertStore>,
    ha_node_id: String,
    ui_enabled: bool,
}

impl FleetManager {
    /// Initialize a [`FleetManager`], reloading any persisted worker groups & audit trail.
    ///
    /// # Errors
    /// Returns a diagnostic string on invalid auth/TLS/HA config or disk state error.
    pub fn open(cfg: &LeaderConfig) -> Result<Self, String> {
        let auth = Arc::new(AuthManager::from_config(&cfg.auth)?);
        let audit_path = cfg.data_dir.as_ref().map(|d| d.join("audit.jsonl"));
        let audit = Arc::new(AuditLog::open(audit_path)?);
        let saved_queries_path = cfg.data_dir.as_ref().map(|d| d.join("saved_queries.json"));
        let saved_queries = Arc::new(SavedQueryStore::open(saved_queries_path)?);
        let cold_alerts_path = cfg.data_dir.as_ref().map(|d| d.join("cold_alerts.json"));
        let cold_alerts = Arc::new(crate::control::cold_alerts::ColdAlertStore::open(
            cold_alerts_path,
        )?);
        let capture = Arc::new(LiveCaptureHub::new(cfg.capture_capacity));
        let gitops = Arc::new(GitOpsManager::new(cfg.gitops.clone())?);
        let ha = if cfg.ha.enabled {
            Some(Arc::new(HaCoordinator::new(&cfg.ha)?))
        } else {
            None
        };
        let ha_node_id = cfg.ha.resolve_node_id();
        let http_client = build_http_client(&cfg.tls, false)
            .map_err(|e| format!("failed creating leader HTTP client: {e}"))?;

        let mut inner = FleetInner::default();
        if let Some(ref dir) = cfg.data_dir {
            load_groups_from_disk(dir, &mut inner.groups)?;
        }
        inner
            .groups
            .entry("default".to_owned())
            .or_insert_with(|| WorkerGroupState {
                name: "default".to_owned(),
                description: "Default Hallow worker group".to_owned(),
                active_version: 0,
                previous_version: 0,
                canary_version: 0,
                canary_pct: 0,
                bundles: BTreeMap::new(),
            });

        Ok(Self {
            data_dir: cfg.data_dir.clone(),
            signing_secret: cfg.resolve_signing_secret().map(String::into_bytes),
            alerts_cfg: cfg.alerts.clone(),
            http_client,
            inner: RwLock::new(inner),
            auth,
            audit,
            capture,
            gitops,
            ha,
            opamp: Arc::new(crate::control::opamp::OpAmpRegistry::default()),
            saved_queries,
            cold_alerts,
            ha_node_id,
            ui_enabled: cfg.ui_enabled,
        })
    }

    /// Return HA status JSON for `GET /api/v1/ha/status`.
    pub fn ha_status_json(&self) -> String {
        self.ha.as_ref().map_or_else(
            || HaStatusSnapshot::disabled(self.ha_node_id.clone()).to_json(),
            |ha| ha.status_json(),
        )
    }

    /// Render Leader operational & HA metrics in Prometheus text exposition format.
    pub fn metrics_prometheus(&self) -> String {
        let (workers, groups, alerts) = self.inner.read().map_or((0, 0, 0), |g| {
            (g.workers.len(), g.groups.len(), g.active_alerts.len())
        });
        let (ha_enabled, ha_active, ha_epoch) = self.ha.as_ref().map_or((0u8, 1u8, 0u64), |ha| {
            let snap = ha.snapshot();
            (1, u8::from(ha.is_active()), snap.epoch)
        });
        let mut out = format!(
            "# HELP hallow_leader_ha_enabled Whether Active-Standby HA mode is enabled (1=yes, 0=no).\n\
             # TYPE hallow_leader_ha_enabled gauge\n\
             hallow_leader_ha_enabled {ha_enabled}\n\
             # HELP hallow_leader_ha_active Whether this leader replica currently holds the Active lease.\n\
             # TYPE hallow_leader_ha_active gauge\n\
             hallow_leader_ha_active {ha_active}\n\
             # HELP hallow_leader_ha_epoch Current monotonically increasing HA leader election epoch.\n\
             # TYPE hallow_leader_ha_epoch gauge\n\
             hallow_leader_ha_epoch {ha_epoch}\n\
             # HELP hallow_leader_workers_total Total registered workers known to this leader.\n\
             # TYPE hallow_leader_workers_total gauge\n\
             hallow_leader_workers_total {workers}\n\
             # HELP hallow_leader_groups_total Total worker groups managed by this leader.\n\
             # TYPE hallow_leader_groups_total gauge\n\
             hallow_leader_groups_total {groups}\n\
             # HELP hallow_leader_active_alerts Active fleet alerts.\n\
             # TYPE hallow_leader_active_alerts gauge\n\
             hallow_leader_active_alerts {alerts}\n"
        );
        self.opamp.metrics().render_prometheus(&mut out);
        self.cold_alerts.metrics().render_prometheus(&mut out);
        out
    }

    /// Evaluate all due scheduled cold-lake alert rules (only when Active Leader in HA mode).
    pub async fn evaluate_due_cold_alerts(&self) {
        if let Some(ref ha) = self.ha
            && !ha.is_active()
        {
            return;
        }
        let eval_ns = unix_now_ns();
        let now_ms = eval_ns / 1_000_000;
        let due_ids = self.cold_alerts.due_rule_ids(now_ms);
        for rule_id in due_ids {
            let Some(rule) = self.cold_alerts.get_rule(&rule_id) else {
                continue;
            };
            let req =
                crate::control::cold_alerts::ColdAlertStore::build_search_request(&rule, eval_ns);
            let report_res = self.execute_distributed_search(&req).await;
            let _ = self
                .cold_alerts
                .evaluate_rule_with_report(&rule_id, report_res, &self.http_client, now_ms, false)
                .await;
        }
    }

    /// Evaluate a single cold-lake alert rule on demand (bypassing cooldown) and return JSON.
    ///
    /// # Errors
    /// Returns an error string if the rule ID does not exist.
    pub async fn evaluate_cold_alert_now(
        &self,
        rule_id: &str,
    ) -> Result<(crate::control::cold_alerts::ColdAlertEvaluation, String), String> {
        let Some(rule) = self.cold_alerts.get_rule(rule_id) else {
            return Err(format!("cold alert rule '{rule_id}' not found"));
        };
        let eval_ns = unix_now_ns();
        let now_ms = eval_ns / 1_000_000;
        let req = crate::control::cold_alerts::ColdAlertStore::build_search_request(&rule, eval_ns);
        let report_res = self.execute_distributed_search(&req).await;
        let eval = self
            .cold_alerts
            .evaluate_rule_with_report(rule_id, report_res, &self.http_client, now_ms, true)
            .await?;
        let alerts_json = self.cold_alerts.list_json();
        let alerts_arr = alerts_json
            .strip_prefix("{\"alerts\":")
            .and_then(|s| s.strip_suffix('}'))
            .unwrap_or("[]");
        let combined = format!(
            "{{\"evaluation\":{},\"alerts\":{alerts_arr}}}",
            eval.to_json()
        );
        Ok((eval, combined))
    }

    /// Return the active bundle TOML for `group` (or `"default"`) if published, used to push
    /// `OpAMP` remote configuration to connected `OpenTelemetry` Collectors.
    pub fn active_bundle_toml(&self, group: &str) -> Option<String> {
        let g = self.inner.read().ok()?;
        let grp = g.groups.get(group).or_else(|| g.groups.get("default"))?;
        if grp.active_version == 0 {
            return None;
        }
        grp.bundles
            .get(&grp.active_version)
            .map(|b| b.config_toml.clone())
    }

    /// Replicate a group's metadata (and optionally one or all immutable bundles) to the shared HA object store.
    ///
    /// Pass `bundle_version = Some(v)` with `v > 0` to replicate bundle `v` before `meta.json`,
    /// `Some(0)` to replicate all bundles in `group` before `meta.json`, or `None` for `meta.json` only.
    ///
    /// # Errors
    /// Returns a diagnostic string if the HA store write fails.
    pub async fn replicate_group_to_ha(
        &self,
        group: &str,
        bundle_version: Option<u64>,
    ) -> Result<(), String> {
        let Some(ref ha) = self.ha else {
            return Ok(());
        };
        let snapshot = {
            let guard = self
                .inner
                .read()
                .map_err(|_| "fleet lock poisoned".to_owned())?;
            let Some(grp) = guard.groups.get(group) else {
                return Ok(());
            };
            let meta_json = serialize_group_meta_json(grp);
            let bundles: Vec<(u64, String)> = match bundle_version {
                Some(0) => grp
                    .bundles
                    .iter()
                    .map(|(&ver, b)| (ver, b.to_storage_json()))
                    .collect(),
                Some(ver) => grp
                    .bundles
                    .get(&ver)
                    .map(|b| vec![(ver, b.to_storage_json())])
                    .unwrap_or_default(),
                None => Vec::new(),
            };
            (meta_json, bundles)
        };
        let (meta_json, bundles) = snapshot;
        for (ver, bundle_json) in bundles {
            ha.persist_bundle_remote(group, ver, &bundle_json).await?;
        }
        ha.persist_group_meta_remote(group, &meta_json).await?;
        Ok(())
    }

    /// Reload all worker groups and immutable bundles from the shared HA object store into memory
    /// (and warm local `data_dir` if configured). Called on startup and upon Standby -> Active promotion.
    ///
    /// # Errors
    /// Returns a diagnostic string if listing or reading from the HA object store fails.
    pub async fn reload_from_ha(&self) -> Result<usize, String> {
        let Some(ref ha) = self.ha else {
            return Ok(0);
        };
        let remote = ha.load_remote_groups().await?;
        if remote.is_empty() {
            return Ok(0);
        }

        let mut loaded: BTreeMap<String, WorkerGroupState> = BTreeMap::new();
        for (group_name, meta_json, bundle_jsons) in remote {
            let Some(mut state) = parse_group_meta_json(meta_json.as_bytes()) else {
                continue;
            };
            if state.name.is_empty() {
                state.name = group_name;
            }
            for bjson in bundle_jsons {
                if let Some(bundle) = BundleVersion::from_storage_json(bjson.as_bytes()) {
                    state.bundles.insert(bundle.version, bundle);
                }
            }
            if let Some(ref dir) = self.data_dir {
                for bundle in state.bundles.values() {
                    let _ = persist_bundle_file(dir, &state.name, bundle);
                }
                let _ = persist_group_meta(dir, &state);
            }
            loaded.insert(state.name.clone(), state);
        }

        let count = loaded.len();
        if count > 0 {
            loaded
                .entry("default".to_owned())
                .or_insert_with(|| WorkerGroupState {
                    name: "default".to_owned(),
                    description: "Default Hallow worker group".to_owned(),
                    active_version: 0,
                    previous_version: 0,
                    canary_version: 0,
                    canary_pct: 0,
                    bundles: BTreeMap::new(),
                });
            let mut guard = self
                .inner
                .write()
                .map_err(|_| "fleet lock poisoned".to_owned())?;
            guard.groups = loaded;
        }
        Ok(count)
    }

    fn spawn_ha_replication_if_enabled(&self, group: &str, bundle_version: Option<u64>) {
        let Some(ref ha) = self.ha else {
            return;
        };
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let Ok(guard) = self.inner.read() else {
            return;
        };
        let Some(grp) = guard.groups.get(group) else {
            return;
        };
        let meta_json = serialize_group_meta_json(grp);
        let bundle_payload =
            bundle_version.and_then(|v| grp.bundles.get(&v).map(|b| (v, b.to_storage_json())));
        drop(guard);

        let ha = Arc::clone(ha);
        let group_owned = group.to_owned();
        handle.spawn(async move {
            if let Some((ver, b_json)) = bundle_payload {
                let _ = ha.persist_bundle_remote(&group_owned, ver, &b_json).await;
            }
            let _ = ha.persist_group_meta_remote(&group_owned, &meta_json).await;
        });
    }

    /// Create a new named Worker Group.
    ///
    /// # Errors
    /// Returns a diagnostic string if `name` is invalid or already exists.
    pub fn create_group(
        &self,
        principal: &Principal,
        name: &str,
        description: &str,
    ) -> Result<(), String> {
        let clean = self.create_group_local(principal, name, description)?;
        self.spawn_ha_replication_if_enabled(&clean, None);
        Ok(())
    }

    fn create_group_local(
        &self,
        principal: &Principal,
        name: &str,
        description: &str,
    ) -> Result<String, String> {
        let clean = name.trim();
        if !is_safe_group_name(clean) {
            return Err("group name must be 1..=64 ASCII [A-Za-z0-9._-] without '..'".to_owned());
        }
        let mut guard = self
            .inner
            .write()
            .map_err(|_| "fleet lock poisoned".to_owned())?;
        if guard.groups.contains_key(clean) {
            return Err(format!("worker group '{clean}' already exists"));
        }
        let state = WorkerGroupState {
            name: clean.to_owned(),
            description: description.trim().to_owned(),
            active_version: 0,
            previous_version: 0,
            canary_version: 0,
            canary_pct: 0,
            bundles: BTreeMap::new(),
        };
        if let Some(ref dir) = self.data_dir {
            persist_group_meta(dir, &state)?;
        }
        guard.groups.insert(clean.to_owned(), state);
        drop(guard);
        self.audit
            .record(principal, "group.create", clean, "ok", description.trim());
        Ok(clean.to_owned())
    }

    /// Strictly validate, sign (HMAC-SHA256), and persist a new immutable policy bundle version.
    ///
    /// # Errors
    /// Returns a validation or persistence error string if TOML is invalid or group is missing.
    pub fn upload_bundle(
        &self,
        principal: &Principal,
        group: &str,
        config_toml: &str,
        description: &str,
    ) -> Result<BundleVersion, String> {
        let bundle = self.upload_bundle_local(principal, group, config_toml, description)?;
        self.spawn_ha_replication_if_enabled(group, Some(bundle.version));
        Ok(bundle)
    }

    fn upload_bundle_local(
        &self,
        principal: &Principal,
        group: &str,
        config_toml: &str,
        description: &str,
    ) -> Result<BundleVersion, String> {
        // Strict full-schema validation BEFORE accepting the bundle!
        HallowConfig::from_toml_str(config_toml)
            .map_err(|e| format!("bundle validation failed: {e}"))?;

        let mut guard = self
            .inner
            .write()
            .map_err(|_| "fleet lock poisoned".to_owned())?;
        let grp = guard
            .groups
            .get_mut(group)
            .ok_or_else(|| format!("worker group '{group}' not found"))?;
        let next_ver = grp.bundles.keys().next_back().copied().unwrap_or(0) + 1;
        let sha256 = compute_bundle_sha256(config_toml);
        let signature_hmac = self
            .signing_secret
            .as_deref()
            .map_or_else(String::new, |s| {
                sign_bundle_hmac(s, group, next_ver, &sha256, config_toml)
            });
        let bundle = BundleVersion {
            version: next_ver,
            sha256: sha256.clone(),
            signature_hmac,
            author: principal.subject.clone(),
            description: description.trim().to_owned(),
            created_ns: unix_now_ns(),
            config_toml: config_toml.to_owned(),
        };
        if let Some(ref dir) = self.data_dir {
            persist_bundle_file(dir, group, &bundle)?;
        }
        grp.bundles.insert(next_ver, bundle.clone());
        if let Some(ref dir) = self.data_dir {
            persist_group_meta(dir, grp)?;
        }
        drop(guard);
        self.audit.record(
            principal,
            "bundle.upload",
            &format!("{group}:v{next_ver}"),
            "ok",
            &format!("sha256={} {}", &sha256[..12], description.trim()),
        );
        Ok(bundle)
    }

    /// Deploy `version` to `group` at `canary_pct` (`1..=99` = Canary subset, `100` = Full promote).
    ///
    /// # Errors
    /// Returns an error string if the group or version does not exist or `canary_pct == 0 || > 100`.
    pub fn deploy_bundle(
        &self,
        principal: &Principal,
        group: &str,
        version: u64,
        canary_pct: u8,
    ) -> Result<(u64, u64, u8), String> {
        let res = self.deploy_bundle_local(principal, group, version, canary_pct)?;
        self.spawn_ha_replication_if_enabled(group, None);
        Ok(res)
    }

    fn deploy_bundle_local(
        &self,
        principal: &Principal,
        group: &str,
        version: u64,
        canary_pct: u8,
    ) -> Result<(u64, u64, u8), String> {
        if !(1..=100).contains(&canary_pct) {
            return Err("canary_pct must be within 1..=100".to_owned());
        }
        let mut guard = self
            .inner
            .write()
            .map_err(|_| "fleet lock poisoned".to_owned())?;
        let grp = guard
            .groups
            .get_mut(group)
            .ok_or_else(|| format!("worker group '{group}' not found"))?;
        if !grp.bundles.contains_key(&version) {
            return Err(format!("bundle v{version} not found in group '{group}'"));
        }
        if canary_pct == 100 {
            if grp.active_version != 0 && grp.active_version != version {
                grp.previous_version = grp.active_version;
            }
            grp.active_version = version;
            grp.canary_version = 0;
            grp.canary_pct = 0;
        } else {
            grp.canary_version = version;
            grp.canary_pct = canary_pct;
        }
        if let Some(ref dir) = self.data_dir {
            persist_group_meta(dir, grp)?;
        }
        let res = (grp.active_version, grp.canary_version, grp.canary_pct);
        drop(guard);
        self.audit.record(
            principal,
            "bundle.deploy",
            &format!("{group}:v{version}"),
            "ok",
            &format!("canary_pct={canary_pct}"),
        );
        Ok(res)
    }

    /// One-click Rollback: aborts an active Canary immediately, or reverts `active_version`
    /// back to `previous_version`.
    ///
    /// # Errors
    /// Returns an error string if there is neither an active canary nor a previous active version.
    pub fn rollback(&self, principal: &Principal, group: &str) -> Result<(u64, String), String> {
        let res = self.rollback_local(principal, group)?;
        self.spawn_ha_replication_if_enabled(group, None);
        Ok(res)
    }

    fn rollback_local(&self, principal: &Principal, group: &str) -> Result<(u64, String), String> {
        let mut guard = self
            .inner
            .write()
            .map_err(|_| "fleet lock poisoned".to_owned())?;
        let grp = guard
            .groups
            .get_mut(group)
            .ok_or_else(|| format!("worker group '{group}' not found"))?;
        let detail = if grp.canary_version > 0 {
            let aborted = grp.canary_version;
            grp.canary_version = 0;
            grp.canary_pct = 0;
            format!(
                "aborted canary v{aborted}, keeping active v{}",
                grp.active_version
            )
        } else if grp.previous_version > 0 {
            let old_active = grp.active_version;
            std::mem::swap(&mut grp.active_version, &mut grp.previous_version);
            format!("reverted active v{old_active} -> v{}", grp.active_version)
        } else {
            return Err(format!(
                "group '{group}' has no active canary or previous version to roll back"
            ));
        };
        if let Some(ref dir) = self.data_dir {
            persist_group_meta(dir, grp)?;
        }
        let active = grp.active_version;
        drop(guard);
        self.audit
            .record(principal, "bundle.rollback", group, "ok", &detail);
        Ok((active, detail))
    }

    /// Produce a unified line diff between two versions in `group` (`from = 0` diffs against empty).
    ///
    /// # Errors
    /// Returns an error string if group or requested version is missing.
    pub fn diff_versions(&self, group: &str, from_ver: u64, to_ver: u64) -> Result<String, String> {
        let guard = self
            .inner
            .read()
            .map_err(|_| "fleet lock poisoned".to_owned())?;
        let grp = guard
            .groups
            .get(group)
            .ok_or_else(|| format!("worker group '{group}' not found"))?;
        let from_text = if from_ver == 0 {
            ""
        } else {
            grp.bundles
                .get(&from_ver)
                .map(|b| b.config_toml.as_str())
                .ok_or_else(|| format!("bundle v{from_ver} not found"))?
        };
        let to_text = grp
            .bundles
            .get(&to_ver)
            .map(|b| b.config_toml.as_str())
            .ok_or_else(|| format!("bundle v{to_ver} not found"))?;
        Ok(unified_line_diff(
            &format!("{group}@v{from_ver}"),
            from_text,
            &format!("{group}@v{to_ver}"),
            to_text,
        ))
    }

    /// Fetch an immutable bundle by `(group, version)`.
    pub fn get_bundle(&self, group: &str, version: u64) -> Option<BundleVersion> {
        let guard = self.inner.read().ok()?;
        guard.groups.get(group)?.bundles.get(&version).cloned()
    }

    /// Record a worker heartbeat and deterministically compute its target bundle version
    /// (honoring Canary rollout percentage monotonically across the group's registered workers).
    pub fn record_heartbeat(&self, hb: WorkerHeartbeat) -> HeartbeatReply {
        let now = unix_now_ns();
        let Ok(mut guard) = self.inner.write() else {
            return HeartbeatReply {
                target_version: 0,
                target_sha256: String::new(),
                canary_assigned: false,
            };
        };

        // Ensure group exists if a new worker auto-registers into a named group.
        let group_name = hb.group.clone();
        guard
            .groups
            .entry(group_name.clone())
            .or_insert_with(|| WorkerGroupState {
                name: group_name.clone(),
                description: "Auto-registered worker group".to_owned(),
                active_version: 0,
                previous_version: 0,
                canary_version: 0,
                canary_pct: 0,
                bundles: BTreeMap::new(),
            });

        let wid = hb.worker_id.clone();
        guard.workers.insert(
            wid.clone(),
            WorkerRecord {
                hb,
                last_seen_ns: now,
                target_version: 0,
                canary_assigned: false,
            },
        );

        let (target_ver, canary_assigned, target_sha) =
            resolve_worker_assignment(&guard, &group_name, &wid);

        if let Some(rec) = guard.workers.get_mut(&wid) {
            rec.target_version = target_ver;
            rec.canary_assigned = canary_assigned;
        }

        HeartbeatReply {
            target_version: target_ver,
            target_sha256: target_sha,
            canary_assigned,
        }
    }

    /// Evaluate worker health, DLQ growth, and failure thresholds; dispatch Webhook/Slack/PagerDuty alerts.
    pub async fn evaluate_alerts(&self) -> Vec<AlertEvent> {
        let now_ns = unix_now_ns();
        let current_ms = now_ns / 1_000_000;
        let mut to_notify = Vec::new();
        let alerts = {
            let Ok(mut guard) = self.inner.write() else {
                return Vec::new();
            };
            let mut active = Vec::new();
            for rec in guard.workers.values() {
                let age_ms = current_ms.saturating_sub(rec.last_seen_ns / 1_000_000);
                if age_ms > self.alerts_cfg.stale_worker_after_ms {
                    active.push(AlertEvent {
                        key: format!("stale:{}", rec.hb.worker_id),
                        severity: "critical".to_owned(),
                        worker_id: rec.hb.worker_id.clone(),
                        group: rec.hb.group.clone(),
                        message: format!(
                            "worker '{}' heartbeat stale for {} ms",
                            rec.hb.worker_id, age_ms
                        ),
                        fired_ns: now_ns,
                    });
                }
                if self.alerts_cfg.dlq_alert_threshold > 0
                    && rec.hb.dest_dlq_written >= self.alerts_cfg.dlq_alert_threshold
                {
                    active.push(AlertEvent {
                        key: format!("dlq:{}", rec.hb.worker_id),
                        severity: "warning".to_owned(),
                        worker_id: rec.hb.worker_id.clone(),
                        group: rec.hb.group.clone(),
                        message: format!(
                            "worker '{}' wrote {} batches to DLQ",
                            rec.hb.worker_id, rec.hb.dest_dlq_written
                        ),
                        fired_ns: now_ns,
                    });
                }
                if self.alerts_cfg.failure_alert_threshold > 0
                    && rec.hb.dest_failures >= self.alerts_cfg.failure_alert_threshold
                {
                    active.push(AlertEvent {
                        key: format!("failures:{}", rec.hb.worker_id),
                        severity: "critical".to_owned(),
                        worker_id: rec.hb.worker_id.clone(),
                        group: rec.hb.group.clone(),
                        message: format!(
                            "worker '{}' recorded {} destination delivery failures",
                            rec.hb.worker_id, rec.hb.dest_failures
                        ),
                        fired_ns: now_ns,
                    });
                }
            }
            for ev in &active {
                let last_ms = guard.alert_last_sent_ms.get(&ev.key).copied().unwrap_or(0);
                if last_ms == 0 || current_ms.saturating_sub(last_ms) >= self.alerts_cfg.cooldown_ms
                {
                    guard.alert_last_sent_ms.insert(ev.key.clone(), current_ms);
                    to_notify.push(ev.clone());
                }
            }
            guard.active_alerts.clone_from(&active);
            active
        };

        for alert in &to_notify {
            self.dispatch_alert_notifications(alert).await;
        }
        alerts
    }

    async fn dispatch_alert_notifications(&self, alert: &AlertEvent) {
        if !self.alerts_cfg.webhook_url.trim().is_empty() {
            let mut body = String::new();
            alert.write_json(&mut body);
            let _ = post_json_fire_and_forget(
                &self.http_client,
                self.alerts_cfg.webhook_url.trim(),
                body,
            )
            .await;
        }
        if !self.alerts_cfg.slack_webhook_url.trim().is_empty() {
            let mut body = String::from("{\"text\":");
            push_json_str(
                &mut body,
                &format!(
                    "[Hallow {}] {} (group={}): {}",
                    alert.severity.to_uppercase(),
                    alert.worker_id,
                    alert.group,
                    alert.message
                ),
            );
            body.push('}');
            let _ = post_json_fire_and_forget(
                &self.http_client,
                self.alerts_cfg.slack_webhook_url.trim(),
                body,
            )
            .await;
        }
        if !self.alerts_cfg.pagerduty_routing_key.trim().is_empty()
            && !self.alerts_cfg.pagerduty_url.trim().is_empty()
        {
            let mut body = String::from("{\"routing_key\":");
            push_json_str(&mut body, self.alerts_cfg.pagerduty_routing_key.trim());
            body.push_str(",\"event_action\":\"trigger\",\"dedup_key\":");
            push_json_str(&mut body, &alert.key);
            body.push_str(",\"payload\":{\"summary\":");
            push_json_str(&mut body, &alert.message);
            body.push_str(",\"source\":");
            push_json_str(&mut body, &alert.worker_id);
            body.push_str(",\"severity\":");
            push_json_str(&mut body, &alert.severity);
            body.push_str("}}");
            let _ = post_json_fire_and_forget(
                &self.http_client,
                self.alerts_cfg.pagerduty_url.trim(),
                body,
            )
            .await;
        }
    }

    /// Return aggregated fleet overview JSON for `GET /api/v1/overview`.
    pub fn overview_json(&self) -> String {
        let now_ms = unix_now_ns() / 1_000_000;
        let Ok(guard) = self.inner.read() else {
            return "{}".to_owned();
        };
        let mut healthy = 0usize;
        let mut stale = 0usize;
        let mut logs_in = 0u64;
        let mut spans_in = 0u64;
        let mut logs_folded = 0u64;
        let mut traces_dropped = 0u64;
        let mut pii_redactions = 0u64;
        let mut dest_sent = 0u64;
        let mut dest_failures = 0u64;
        let mut dest_dlq = 0u64;
        let mut cut = VolumeCut::default();

        for rec in guard.workers.values() {
            let age_ms = now_ms.saturating_sub(rec.last_seen_ns / 1_000_000);
            if age_ms <= self.alerts_cfg.stale_worker_after_ms {
                healthy += 1;
            } else {
                stale += 1;
            }
            let c = VolumeCut::of(&rec.hb);
            cut.received = cut.received.saturating_add(c.received);
            cut.removed = cut.removed.saturating_add(c.removed);
            logs_in = logs_in.saturating_add(rec.hb.logs_ingested);
            spans_in = spans_in.saturating_add(rec.hb.spans_ingested);
            logs_folded = logs_folded.saturating_add(rec.hb.logs_folded);
            traces_dropped = traces_dropped.saturating_add(rec.hb.traces_dropped);
            pii_redactions = pii_redactions.saturating_add(rec.hb.pii_redactions);
            dest_sent = dest_sent.saturating_add(rec.hb.dest_events_sent);
            dest_failures = dest_failures.saturating_add(rec.hb.dest_failures);
            dest_dlq = dest_dlq.saturating_add(rec.hb.dest_dlq_written);
        }
        format!(
            "{{\"mode\":\"leader\",\"version\":\"{}\",\"workers_total\":{},\"workers_healthy\":{},\"workers_stale\":{},\"groups_total\":{},\"active_alerts\":{},\"logs_ingested\":{},\"spans_ingested\":{},\"logs_folded\":{},\"traces_dropped\":{},\"pii_redactions\":{},\"dest_events_sent\":{},\"dest_failures\":{},\"dest_dlq_written\":{},\"events_received\":{},\"events_removed\":{},\"hot_reduction_pct\":{:.2}}}",
            crate::VERSION,
            guard.workers.len(),
            healthy,
            stale,
            guard.groups.len(),
            guard.active_alerts.len(),
            logs_in,
            spans_in,
            logs_folded,
            traces_dropped,
            pii_redactions,
            dest_sent,
            dest_failures,
            dest_dlq,
            cut.received,
            cut.removed,
            cut.percent()
        )
    }

    /// Return all worker groups and bundle metadata as JSON.
    pub fn groups_json(&self) -> String {
        let Ok(guard) = self.inner.read() else {
            return "{\"groups\":[]}".to_owned();
        };
        let mut out = String::from("{\"groups\":[");
        for (idx, grp) in guard.groups.values().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            let worker_count = guard
                .workers
                .values()
                .filter(|w| w.hb.group == grp.name)
                .count();
            out.push_str("{\"name\":");
            push_json_str(&mut out, &grp.name);
            out.push_str(",\"description\":");
            push_json_str(&mut out, &grp.description);
            let _ = write!(
                out,
                ",\"active_version\":{},\"previous_version\":{},\"canary_version\":{},\"canary_pct\":{},\"worker_count\":{},\"bundles\":[",
                grp.active_version,
                grp.previous_version,
                grp.canary_version,
                grp.canary_pct,
                worker_count
            );
            for (bi, b) in grp.bundles.values().enumerate() {
                if bi > 0 {
                    out.push(',');
                }
                b.write_json(&mut out, false);
            }
            out.push_str("]}");
        }
        out.push_str("]}");
        out
    }

    /// Return all bundle versions (including `config_toml`) for a specific group.
    ///
    /// # Errors
    /// Returns an error string if the worker group does not exist.
    pub fn group_bundles_json(&self, group: &str) -> Result<String, String> {
        let guard = self
            .inner
            .read()
            .map_err(|_| "fleet lock poisoned".to_owned())?;
        let grp = guard
            .groups
            .get(group)
            .ok_or_else(|| format!("worker group '{group}' not found"))?;
        let mut out = String::from("{\"group\":");
        push_json_str(&mut out, &grp.name);
        let _ = write!(
            out,
            ",\"active_version\":{},\"previous_version\":{},\"canary_version\":{},\"canary_pct\":{},\"bundles\":[",
            grp.active_version, grp.previous_version, grp.canary_version, grp.canary_pct
        );
        for (i, b) in grp.bundles.values().enumerate() {
            if i > 0 {
                out.push(',');
            }
            b.write_json(&mut out, true);
        }
        out.push_str("]}");
        Ok(out)
    }

    /// Return all registered workers and their live status/convergence as JSON.
    pub fn workers_json(&self) -> String {
        let now_ms = unix_now_ns() / 1_000_000;
        let Ok(guard) = self.inner.read() else {
            return "{\"workers\":[]}".to_owned();
        };
        let mut out = String::from("{\"workers\":[");
        for (i, rec) in guard.workers.values().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let age_ms = now_ms.saturating_sub(rec.last_seen_ns / 1_000_000);
            let status = if age_ms <= self.alerts_cfg.stale_worker_after_ms {
                "healthy"
            } else {
                "stale"
            };
            let (target_ver, canary_assigned, _) =
                resolve_worker_assignment(&guard, &rec.hb.group, &rec.hb.worker_id);
            out.push_str("{\"worker_id\":");
            push_json_str(&mut out, &rec.hb.worker_id);
            out.push_str(",\"group\":");
            push_json_str(&mut out, &rec.hb.group);
            out.push_str(",\"status\":");
            push_json_str(&mut out, status);
            out.push_str(",\"hallow_version\":");
            push_json_str(&mut out, &rec.hb.hallow_version);
            out.push_str(",\"admin_url\":");
            push_json_str(&mut out, &rec.hb.admin_url);
            let _ = write!(
                out,
                ",\"applied_version\":{},\"target_version\":{},\"canary_assigned\":{},\"last_seen_age_ms\":{},\"logs_ingested\":{},\"spans_ingested\":{},\"pii_redactions\":{},\"dest_events_sent\":{},\"dest_failures\":{},\"dest_dlq_written\":{},\"cpu_shards\":{},\"last_reload_error\":",
                rec.hb.applied_version,
                target_ver,
                canary_assigned,
                age_ms,
                rec.hb.logs_ingested,
                rec.hb.spans_ingested,
                rec.hb.pii_redactions,
                rec.hb.dest_events_sent,
                rec.hb.dest_failures,
                rec.hb.dest_dlq_written,
                rec.hb.cpu_shards
            );
            push_json_str(&mut out, &rec.hb.last_reload_error);
            out.push('}');
        }
        out.push_str("]}");
        out
    }

    /// Return aggregated per-destination delivery & DLQ metrics across all workers.
    pub fn destinations_json(&self) -> String {
        let Ok(guard) = self.inner.read() else {
            return "{\"destinations\":[]}".to_owned();
        };
        let mut out = String::from("{\"destinations\":[");
        let mut first = true;
        for rec in guard.workers.values() {
            for d in &rec.hb.destinations {
                if !first {
                    out.push(',');
                }
                first = false;
                out.push_str("{\"worker_id\":");
                push_json_str(&mut out, &rec.hb.worker_id);
                out.push_str(",\"admin_url\":");
                push_json_str(&mut out, &rec.hb.admin_url);
                out.push_str(",\"name\":");
                push_json_str(&mut out, &d.name);
                out.push_str(",\"kind\":");
                push_json_str(&mut out, &d.kind);
                out.push_str(",\"endpoint\":");
                push_json_str(&mut out, &d.endpoint);
                out.push_str(",\"resource\":");
                push_json_str(&mut out, &d.resource);
                out.push_str(",\"compression\":");
                push_json_str(&mut out, &d.compression);
                out.push_str(",\"dlq_uri\":");
                push_json_str(&mut out, &d.dlq_uri);
                let _ = write!(
                    out,
                    ",\"events_sent\":{},\"batches_sent\":{},\"bytes_sent\":{},\"failures\":{},\"dlq_written\":{},\"dlq_replayed\":{},\"failovers\":{}}}",
                    d.events_sent,
                    d.batches_sent,
                    d.bytes_sent,
                    d.failures,
                    d.dlq_written,
                    d.dlq_replayed,
                    d.failovers
                );
            }
        }
        out.push_str("]}");
        out
    }

    /// Return active alerts JSON.
    pub fn alerts_json(&self) -> String {
        let Ok(guard) = self.inner.read() else {
            return "{\"alerts\":[]}".to_owned();
        };
        let mut out = String::from("{\"alerts\":[");
        for (i, a) in guard.active_alerts.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            a.write_json(&mut out);
        }
        out.push_str("]}");
        out
    }

    fn first_healthy_worker_admin_url(&self, requested_worker: Option<&str>) -> Option<String> {
        let guard = self.inner.read().ok()?;
        if let Some(wid) = requested_worker
            && let Some(rec) = guard.workers.get(wid)
            && !rec.hb.admin_url.is_empty()
        {
            return Some(rec.hb.admin_url.clone());
        }
        guard
            .workers
            .values()
            .find(|w| !w.hb.admin_url.is_empty())
            .map(|w| w.hb.admin_url.clone())
    }

    fn healthy_searchable_workers(&self) -> Vec<(String, String)> {
        let now_ms = unix_now_ns() / 1_000_000;
        let Ok(guard) = self.inner.read() else {
            return Vec::new();
        };
        guard
            .workers
            .iter()
            .filter_map(|(wid, rec)| {
                let age_ms = now_ms.saturating_sub(rec.last_seen_ns / 1_000_000);
                let url = rec.hb.admin_url.trim();
                let valid_scheme = url.starts_with("http://") || url.starts_with("https://");
                (age_ms <= self.alerts_cfg.stale_worker_after_ms && valid_scheme)
                    .then(|| (wid.clone(), url.trim_end_matches('/').to_owned()))
            })
            .collect()
    }

    /// Execute a Cold Lake search, optionally sharding matched files across healthy workers when
    /// `req.distributed` is `true` with automatic local failover for any unreachable shard.
    ///
    /// # Errors
    /// Returns a diagnostic error string on invalid search parameters or storage failure.
    pub async fn execute_distributed_search(
        &self,
        req: &crate::search::SearchRequest,
    ) -> Result<crate::search::SearchReport, String> {
        if !req.distributed {
            return crate::search::execute_search(req).await;
        }
        let workers = self.healthy_searchable_workers();
        if workers.is_empty() {
            return crate::search::execute_search(req).await;
        }
        let (matched_files, files_pruned) = crate::search::list_matching_files(req).await?;
        if matched_files.is_empty() {
            return Ok(crate::search::SearchReport {
                files_pruned,
                distributed: true,
                workers_queried: 0,
                ..Default::default()
            });
        }

        let active_workers = workers.len().min(matched_files.len());
        let mut shards: Vec<Vec<String>> = vec![Vec::new(); active_workers];
        for (idx, file) in matched_files.into_iter().enumerate() {
            shards[idx % active_workers].push(file);
        }

        let effective_limit = crate::search::effective_hit_limit(req);
        let shard_limit = req.offset.saturating_add(effective_limit).clamp(1, 10_000);
        let shard_query = crate::search::strip_pipe_limit_for_shard(&req.query);

        let mut handles = Vec::with_capacity(active_workers);
        for (idx, shard_files) in shards.into_iter().enumerate() {
            let admin_url = workers[idx].1.clone();
            let client = self.http_client.clone();
            let shard_req = crate::search::SearchRequest {
                distributed: false,
                offset: 0,
                limit: shard_limit,
                query: shard_query.clone(),
                files: shard_files,
                ..req.clone()
            };
            handles.push(tokio::spawn(async move {
                query_worker_shard_with_failover(client, admin_url, shard_req).await
            }));
        }

        let mut shard_reports = Vec::with_capacity(handles.len());
        let mut workers_succeeded = 0usize;
        for handle in handles {
            let (rep, remote_ok) = handle
                .await
                .map_err(|e| format!("distributed search shard task failed: {e}"))??;
            if remote_ok {
                workers_succeeded += 1;
            }
            shard_reports.push(rep);
        }

        Ok(crate::search::merge_search_reports(
            shard_reports,
            req,
            workers_succeeded,
            files_pruned,
        ))
    }
}

async fn query_worker_shard_with_failover(
    client: HallowHttpClient,
    admin_url: String,
    shard_req: crate::search::SearchRequest,
) -> Result<(crate::search::SearchReport, bool), String> {
    if let Some(remote_rep) = query_worker_shard_http(&client, &admin_url, &shard_req).await {
        return Ok((remote_rep, true));
    }
    let local_rep = crate::search::execute_search(&shard_req).await?;
    Ok((local_rep, false))
}

async fn query_worker_shard_http(
    client: &HallowHttpClient,
    admin_url: &str,
    shard_req: &crate::search::SearchRequest,
) -> Option<crate::search::SearchReport> {
    let url = format!("{admin_url}/api/v1/search");
    let http_req = Request::builder()
        .method(Method::POST)
        .uri(&url)
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(shard_req.to_json())))
        .ok()?;
    let resp = tokio::time::timeout(DISTRIBUTED_SEARCH_TIMEOUT, client.request(http_req))
        .await
        .ok()?
        .ok()?;
    if resp.status() != StatusCode::OK {
        return None;
    }
    let bytes = tokio::time::timeout(
        DISTRIBUTED_SEARCH_TIMEOUT,
        read_body_bounded(resp.into_body(), MAX_DISTRIBUTED_SEARCH_RESPONSE_BYTES),
    )
    .await
    .ok()?
    .ok()?;
    crate::search::SearchReport::from_json(&bytes).ok()
}

fn resolve_worker_assignment(
    inner: &FleetInner,
    group_name: &str,
    worker_id: &str,
) -> (u64, bool, String) {
    let Some(grp) = inner.groups.get(group_name) else {
        return (0, false, String::new());
    };
    let mut canary_assigned = false;
    let target_ver = if grp.canary_version > 0 && grp.canary_pct > 0 {
        let mut peers: Vec<(u8, &str)> = inner
            .workers
            .values()
            .filter(|w| w.hb.group == group_name)
            .map(|w| {
                (
                    canary_bucket(group_name, &w.hb.worker_id),
                    w.hb.worker_id.as_str(),
                )
            })
            .collect();
        peers.sort_unstable();
        let total = peers.len().max(1);
        let canary_count = ((total * usize::from(grp.canary_pct)).div_ceil(100)).min(total);
        let rank = peers
            .iter()
            .position(|(_, id)| *id == worker_id)
            .unwrap_or(total);
        if rank < canary_count {
            canary_assigned = true;
            grp.canary_version
        } else {
            grp.active_version
        }
    } else {
        grp.active_version
    };
    let sha = grp
        .bundles
        .get(&target_ver)
        .map_or_else(String::new, |b| b.sha256.clone());
    (target_ver, canary_assigned, sha)
}

// ============================================================================
// 4. Persistent On-Disk Group & Bundle Storage
// ============================================================================

fn is_safe_group_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn persist_bundle_file(dir: &Path, group: &str, bundle: &BundleVersion) -> Result<(), String> {
    let gdir = dir.join("groups").join(group);
    fs::create_dir_all(&gdir).map_err(|e| format!("failed creating group dir: {e}"))?;
    let path = gdir.join(format!("v{}.toml", bundle.version));
    let tmp = gdir.join(format!("v{}.toml.tmp", bundle.version));
    fs::write(&tmp, &bundle.config_toml).map_err(|e| format!("failed writing bundle: {e}"))?;
    fs::rename(&tmp, &path).map_err(|e| format!("failed committing bundle: {e}"))?;
    Ok(())
}

fn serialize_group_meta_json(grp: &WorkerGroupState) -> String {
    let mut json = String::with_capacity(512);
    json.push_str("{\"name\":");
    push_json_str(&mut json, &grp.name);
    json.push_str(",\"description\":");
    push_json_str(&mut json, &grp.description);
    let _ = write!(
        json,
        ",\"active_version\":{},\"previous_version\":{},\"canary_version\":{},\"canary_pct\":{},\"bundles\":[",
        grp.active_version, grp.previous_version, grp.canary_version, grp.canary_pct
    );
    for (i, b) in grp.bundles.values().enumerate() {
        if i > 0 {
            json.push(',');
        }
        let _ = write!(json, "{{\"version\":{},\"sha256\":", b.version);
        push_json_str(&mut json, &b.sha256);
        json.push_str(",\"signature_hmac\":");
        push_json_str(&mut json, &b.signature_hmac);
        json.push_str(",\"author\":");
        push_json_str(&mut json, &b.author);
        json.push_str(",\"description\":");
        push_json_str(&mut json, &b.description);
        let _ = write!(json, ",\"created_ns\":{}}}", b.created_ns);
    }
    json.push_str("]}");
    json
}

fn parse_group_meta_json(raw: &[u8]) -> Option<WorkerGroupState> {
    let mut state = WorkerGroupState {
        name: String::new(),
        description: String::new(),
        active_version: 0,
        previous_version: 0,
        canary_version: 0,
        canary_pct: 0,
        bundles: BTreeMap::new(),
    };
    let ok = mini_json::for_each_object_field(raw, |k, v| match k {
        "name" => state.name = mini_json::value_as_string(v),
        "description" => state.description = mini_json::value_as_string(v),
        "active_version" => state.active_version = parse_u64_slice(v),
        "previous_version" => state.previous_version = parse_u64_slice(v),
        "canary_version" => state.canary_version = parse_u64_slice(v),
        "canary_pct" => {
            state.canary_pct = u8::try_from(parse_u64_slice(v)).unwrap_or(0);
        }
        _ => {}
    });
    ok.then_some(state)
}

fn persist_group_meta(dir: &Path, grp: &WorkerGroupState) -> Result<(), String> {
    let gdir = dir.join("groups").join(&grp.name);
    fs::create_dir_all(&gdir).map_err(|e| format!("failed creating group dir: {e}"))?;
    let json = serialize_group_meta_json(grp);
    let path = gdir.join("meta.json");
    let tmp = gdir.join("meta.json.tmp");
    fs::write(&tmp, json).map_err(|e| format!("failed writing group meta: {e}"))?;
    fs::rename(&tmp, &path).map_err(|e| format!("failed committing group meta: {e}"))?;
    Ok(())
}

fn load_groups_from_disk(
    dir: &Path,
    out: &mut BTreeMap<String, WorkerGroupState>,
) -> Result<(), String> {
    let groups_dir = dir.join("groups");
    if !groups_dir.exists() {
        return Ok(());
    }
    let entries = fs::read_dir(&groups_dir)
        .map_err(|e| format!("failed reading groups dir '{}': {e}", groups_dir.display()))?;
    for entry in entries.flatten() {
        let meta_path = entry.path().join("meta.json");
        if !meta_path.exists() {
            continue;
        }
        let raw = fs::read_to_string(&meta_path)
            .map_err(|e| format!("failed reading '{}': {e}", meta_path.display()))?;
        let mut state = WorkerGroupState {
            name: String::new(),
            description: String::new(),
            active_version: 0,
            previous_version: 0,
            canary_version: 0,
            canary_pct: 0,
            bundles: BTreeMap::new(),
        };
        let _ = mini_json::for_each_object_field(raw.as_bytes(), |k, v| match k {
            "name" => state.name = mini_json::value_as_string(v),
            "description" => state.description = mini_json::value_as_string(v),
            "active_version" => state.active_version = parse_u64_slice(v),
            "previous_version" => state.previous_version = parse_u64_slice(v),
            "canary_version" => state.canary_version = parse_u64_slice(v),
            "canary_pct" => {
                state.canary_pct = u8::try_from(parse_u64_slice(v)).unwrap_or(0);
            }
            "bundles" => {
                let _ = mini_json::for_each_array_item(v, |item| {
                    let mut b = BundleVersion {
                        version: 0,
                        sha256: String::new(),
                        signature_hmac: String::new(),
                        author: String::new(),
                        description: String::new(),
                        created_ns: 0,
                        config_toml: String::new(),
                    };
                    let _ = mini_json::for_each_object_field(item, |bk, bv| match bk {
                        "version" => b.version = parse_u64_slice(bv),
                        "sha256" => b.sha256 = mini_json::value_as_string(bv),
                        "signature_hmac" => b.signature_hmac = mini_json::value_as_string(bv),
                        "author" => b.author = mini_json::value_as_string(bv),
                        "description" => b.description = mini_json::value_as_string(bv),
                        "created_ns" => b.created_ns = parse_u64_slice(bv),
                        _ => {}
                    });
                    if b.version > 0 {
                        let toml_path = entry.path().join(format!("v{}.toml", b.version));
                        if let Ok(toml_str) = fs::read_to_string(&toml_path) {
                            b.config_toml = toml_str;
                            state.bundles.insert(b.version, b);
                        }
                    }
                });
            }
            _ => {}
        });
        if !state.name.is_empty() {
            out.insert(state.name.clone(), state);
        }
    }
    Ok(())
}

// ============================================================================
// 5. Leader HTTP & SSE Server (`hallow leader`)
// ============================================================================

/// Handle to a running Hallow Control Plane Leader server.
#[derive(Debug)]
pub struct RunningLeader {
    pub addr: SocketAddr,
    pub fleet: Arc<FleetManager>,
    shutdown_tx: Option<watch::Sender<bool>>,
    server_task: Option<JoinHandle<()>>,
    alert_task: Option<JoinHandle<()>>,
    ha_task: Option<JoinHandle<()>>,
}

impl RunningLeader {
    /// Gracefully shut down the Leader HTTP server, release HA lease (if Active), and stop background tasks.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(t) = self.ha_task.take() {
            let _ = t.await;
        }
        if let Some(ref ha) = self.fleet.ha {
            ha.release_lease().await;
        }
        if let Some(t) = self.server_task.take() {
            let _ = t.await;
        }
        if let Some(t) = self.alert_task.take() {
            let _ = t.await;
        }
    }

    /// Simulate an ungraceful leader process crash (stops server & renewal without releasing lease).
    #[cfg(test)]
    pub async fn crash_without_release(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(t) = self.ha_task.take() {
            t.abort();
            let _ = t.await;
        }
        if let Some(t) = self.server_task.take() {
            let _ = t.await;
        }
        if let Some(t) = self.alert_task.take() {
            let _ = t.await;
        }
    }
}

/// Bind and launch the Hallow Fleet Leader HTTP(S)/mTLS + SSE + `SolidJS` UI server.
///
/// # Errors
/// Returns an error string if the config, TLS/mTLS setup, HA object store, disk state, or TCP bind fails.
#[allow(clippy::too_many_lines)]
pub async fn start_leader(mut cfg: LeaderConfig) -> Result<RunningLeader, String> {
    let tls_acceptor = build_server_acceptor(&cfg.server_tls, &[b"h2", b"http/1.1"])
        .map_err(|e| format!("failed building leader server TLS: {e}"))?;
    let listener = TcpListener::bind(cfg.bind_addr)
        .await
        .map_err(|e| format!("failed binding leader on {}: {e}", cfg.bind_addr))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("failed reading leader local_addr: {e}"))?;

    if cfg.ha.enabled && cfg.ha.resolve_advertise_url().is_empty() {
        let scheme = if cfg.server_tls.enabled {
            "https"
        } else {
            "http"
        };
        let host = if addr.ip().is_unspecified() {
            "127.0.0.1".to_owned()
        } else {
            addr.ip().to_string()
        };
        cfg.ha.advertise_url = format!("{scheme}://{host}:{}", addr.port());
    }

    let fleet = Arc::new(FleetManager::open(&cfg)?);

    // Eagerly populate OIDC RS256 JWKS before accepting traffic when `jwks_url` is configured.
    if !cfg.auth.jwt.jwks_url.trim().is_empty() {
        let _ = tokio::time::timeout(Duration::from_secs(5), fleet.auth.refresh_jwks()).await;
    }

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    let ha_task = if let Some(ref ha) = fleet.ha {
        let _ = tokio::time::timeout(Duration::from_secs(3), fleet.reload_from_ha()).await;
        let init_fleet = Arc::clone(&fleet);
        let _ = tokio::time::timeout(
            Duration::from_secs(3),
            ha.step_election_with_hook(move || async move {
                let _ = init_fleet.reload_from_ha().await;
            }),
        )
        .await;
        let promote_fleet = Arc::clone(&fleet);
        Some(Arc::clone(ha).spawn_loop(shutdown_rx.clone(), move || {
            let f = Arc::clone(&promote_fleet);
            async move {
                let _ = f.reload_from_ha().await;
            }
        }))
    } else {
        None
    };

    let alert_fleet = Arc::clone(&fleet);
    let jwks_enabled = !cfg.auth.jwt.jwks_url.trim().is_empty();
    let mut alert_shutdown = shutdown_rx.clone();
    let alert_task = tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut jwks_ticks: u32 = 0;
        loop {
            tokio::select! {
                _ = alert_shutdown.changed() => break,
                _ = tick.tick() => {
                    let _ = alert_fleet.evaluate_alerts().await;
                    alert_fleet.evaluate_due_cold_alerts().await;
                    if jwks_enabled {
                        jwks_ticks = jwks_ticks.wrapping_add(1);
                        // Refresh JWKS every 5 minutes (60 * 5s) for live key rotation.
                        if jwks_ticks.is_multiple_of(60) {
                            let _ = tokio::time::timeout(
                                Duration::from_secs(5),
                                alert_fleet.auth.refresh_jwks(),
                            )
                            .await;
                        }
                    }
                }
            }
        }
    });

    let srv_fleet = Arc::clone(&fleet);
    let server_task = tokio::spawn(async move {
        let mut conns: Vec<JoinHandle<()>> = Vec::new();
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { continue };
                    let _ = stream.set_nodelay(true);
                    let f = Arc::clone(&srv_fleet);
                    let acc = tls_acceptor.clone();
                    let mut c_shut = shutdown_rx.clone();
                    let h = tokio::spawn(async move {
                        if let Some(acceptor) = acc {
                            let Ok(Ok(tls_stream)) = tokio::time::timeout(
                                Duration::from_secs(5),
                                acceptor.accept(stream),
                            )
                            .await
                            else {
                                return;
                            };
                            let peer_cert: Option<Arc<[u8]>> = tls_stream
                                .get_ref()
                                .1
                                .peer_certificates()
                                .and_then(|certs| certs.first())
                                .map(|c| Arc::<[u8]>::from(c.as_ref()));
                            let svc = service_fn(move |req| {
                                let fleet = Arc::clone(&f);
                                let pc = peer_cert.clone();
                                async move {
                                    Ok::<_, Infallible>(
                                        Box::pin(handle_leader_req(req, fleet, pc.as_deref()))
                                            .await,
                                    )
                                }
                            });
                            let builder = AutoServerBuilder::new(TokioExecutor::new());
                            let mut conn = std::pin::pin!(
                                builder.serve_connection(TokioIo::new(tls_stream), svc)
                            );
                            tokio::select! {
                                _ = conn.as_mut() => {}
                                _ = c_shut.changed() => {
                                    conn.as_mut().graceful_shutdown();
                                    let _ = tokio::time::timeout(Duration::from_secs(2), conn.as_mut()).await;
                                }
                            }
                        } else {
                            let svc = service_fn(move |req| {
                                let fleet = Arc::clone(&f);
                                async move {
                                    Ok::<_, Infallible>(
                                        Box::pin(handle_leader_req(req, fleet, None)).await,
                                    )
                                }
                            });
                            let builder = AutoServerBuilder::new(TokioExecutor::new());
                            let mut conn = std::pin::pin!(
                                builder.serve_connection(TokioIo::new(stream), svc)
                            );
                            tokio::select! {
                                _ = conn.as_mut() => {}
                                _ = c_shut.changed() => {
                                    conn.as_mut().graceful_shutdown();
                                    let _ = tokio::time::timeout(Duration::from_secs(2), conn.as_mut()).await;
                                }
                            }
                        }
                    });
                    conns.retain(|t| !t.is_finished());
                    conns.push(h);
                }
            }
        }
        for c in conns {
            let _ = tokio::time::timeout(Duration::from_secs(2), c).await;
        }
    });

    Ok(RunningLeader {
        addr,
        fleet,
        shutdown_tx: Some(shutdown_tx),
        server_task: Some(server_task),
        alert_task: Some(alert_task),
        ha_task,
    })
}

/// Run the Leader server until `SIGINT`/`SIGTERM`, writing startup address to `stdout`.
///
/// # Errors
/// Returns an error string if startup fails.
pub async fn run_leader_until_signal<W: std::io::Write>(
    cfg: LeaderConfig,
    stdout: &mut W,
) -> Result<(), String> {
    #[cfg(unix)]
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    let leader = start_leader(cfg).await?;
    let _ = writeln!(
        stdout,
        "hallow leader {} listening on http://{}",
        crate::VERSION,
        leader.addr
    );
    let _ = stdout.flush();

    #[cfg(unix)]
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        () = async {
            if let Some(ref mut s) = sigterm {
                let _ = s.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        } => {}
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;

    leader.shutdown().await;
    Ok(())
}

#[allow(clippy::too_many_lines)]
async fn handle_leader_req(
    req: Request<Incoming>,
    fleet: Arc<FleetManager>,
    peer_cert_der: Option<&[u8]>,
) -> Response<ControlBody> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let query_str = req.uri().query().map(str::to_owned);

    // Local-only probes, metrics, and HA status are always served by both Active and Standby leaders.
    match (method.clone(), path.as_str()) {
        (Method::GET, "/healthz") => return text_resp(StatusCode::OK, "ok\n"),
        (Method::HEAD, "/healthz" | "/readyz") => return text_resp(StatusCode::OK, ""),
        (Method::GET, "/readyz") => return text_resp(StatusCode::OK, "ready\n"),
        (Method::GET, "/api/v1/ha/status") => {
            return json_resp(StatusCode::OK, fleet.ha_status_json());
        }
        (Method::GET, "/metrics") => {
            return text_resp_owned(StatusCode::OK, fleet.metrics_prometheus());
        }
        _ => {}
    }

    // Active-Standby HA write-fencing: redirect mutating requests to the Active leader (307)
    // or return 503 if no active leader is currently elected.
    if let Some(ref ha) = fleet.ha
        && !ha.is_active()
        && matches!(
            method,
            Method::POST | Method::PUT | Method::DELETE | Method::PATCH
        )
    {
        return standby_redirect_or_unavailable(ha, req.uri());
    }

    let authz = |headers: &http::HeaderMap, action: Action, group: Option<&str>| {
        fleet
            .auth
            .authorize_with_peer_cert(headers, peer_cert_der, action, group)
    };

    match (method.clone(), path.as_str()) {
        (Method::GET, "/api/v1/auth/saml/metadata") => {
            let xml = render_sp_metadata(fleet.auth.saml_config());
            let mut resp = Response::new(ControlBody::full(Bytes::from(xml)));
            *resp.status_mut() = StatusCode::OK;
            resp.headers_mut().insert(
                CONTENT_TYPE,
                HeaderValue::from_static("application/samlmetadata+xml; charset=utf-8"),
            );
            resp
        }
        (Method::GET, "/api/v1/auth/saml/login") => {
            let saml_cfg = fleet.auth.saml_config();
            if !saml_cfg.enabled {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    json_error("SAML 2.0 SSO is not enabled on this leader"),
                );
            }
            let q = parse_query_params(query_str.as_deref());
            let relay = q
                .get("RelayState")
                .or_else(|| q.get("relay_state"))
                .map(String::as_str);
            let now_secs = i64::try_from(unix_now_ns() / 1_000_000_000).unwrap_or(0);
            match build_authn_request_redirect(saml_cfg, relay, now_secs) {
                Ok(url) => {
                    let mut resp = Response::new(ControlBody::static_bytes(b""));
                    *resp.status_mut() = StatusCode::FOUND;
                    if let Ok(loc) = HeaderValue::from_str(&url) {
                        resp.headers_mut().insert(LOCATION, loc);
                    }
                    resp
                }
                Err(msg) => json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
            }
        }
        (Method::POST, "/api/v1/auth/saml/acs") => {
            let saml_cfg = fleet.auth.saml_config();
            if !saml_cfg.enabled {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    json_error("SAML 2.0 SSO is not enabled on this leader"),
                );
            }
            let Ok(body) = read_body_bounded(req.into_body(), MAX_API_BODY_BYTES).await else {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    json_error("SAML ACS body too large"),
                );
            };
            let saml_b64 = parse_form_urlencoded_field(&body, "SAMLResponse").or_else(|| {
                let mut found = None;
                let _ = mini_json::for_each_object_field(&body, |k, v| {
                    if k == "SAMLResponse" {
                        found = Some(mini_json::value_as_string(v));
                    }
                });
                found
            });
            let Some(b64) = saml_b64 else {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    json_error("missing SAMLResponse form parameter"),
                );
            };
            let now_secs = i64::try_from(unix_now_ns() / 1_000_000_000).unwrap_or(0);
            match verify_saml_response(saml_cfg, &b64, now_secs) {
                Ok(assertion) => {
                    let principal = assertion.to_principal();
                    fleet.audit.record(
                        &principal,
                        "saml.login",
                        &assertion.issuer,
                        "ok",
                        &format!("role={}", assertion.role.as_str()),
                    );
                    json_resp(StatusCode::OK, assertion.to_json())
                }
                Err(msg) => json_resp(StatusCode::UNAUTHORIZED, json_error(&msg)),
            }
        }
        (Method::GET, "/api/v1/config" | "/api/v1/groups") => {
            if let Err(e) = authz(req.headers(), Action::Read, None) {
                return auth_err_resp(&e);
            }
            json_resp(StatusCode::OK, fleet.groups_json())
        }
        (Method::GET, "/api/v1/gitops/status") => {
            if let Err(e) = authz(req.headers(), Action::Read, None) {
                return auth_err_resp(&e);
            }
            json_resp(StatusCode::OK, fleet.gitops.status_json())
        }
        (Method::POST, "/api/v1/gitops/sync") => {
            let headers = req.headers().clone();
            if let Err(e) = authz(&headers, Action::Edit, None) {
                return auth_err_resp(&e);
            }
            let Ok(body) = read_body_bounded(req.into_body(), MAX_API_BODY_BYTES).await else {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    json_error("gitops sync body too large"),
                );
            };
            let mut group: Option<String> = None;
            let mut force_deploy = false;
            if !body.is_empty() {
                let _ = mini_json::for_each_object_field(&body, |k, v| match k {
                    "group" => {
                        let g = mini_json::value_as_string(v);
                        if !g.trim().is_empty() {
                            group = Some(g);
                        }
                    }
                    "force_deploy" => force_deploy = v == b"true",
                    _ => {}
                });
            }
            let p = match authz(&headers, Action::Edit, group.as_deref()) {
                Ok(p) => p,
                Err(e) => return auth_err_resp(&e),
            };
            match fleet
                .gitops
                .pull_sync(&fleet, &p, group.as_deref(), force_deploy)
                .await
            {
                Ok(st) => {
                    if let Err(msg) = fleet.replicate_group_to_ha(&st.group, Some(0)).await {
                        return json_resp(StatusCode::SERVICE_UNAVAILABLE, json_error(&msg));
                    }
                    json_resp(StatusCode::OK, st.to_json())
                }
                Err(msg) => json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
            }
        }
        (Method::POST, "/api/v1/gitops/push") => {
            let headers = req.headers().clone();
            if let Err(e) = authz(&headers, Action::Edit, None) {
                return auth_err_resp(&e);
            }
            let Ok(body) = read_body_bounded(req.into_body(), MAX_API_BODY_BYTES).await else {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    json_error("gitops push body too large"),
                );
            };
            let mut group = "default".to_owned();
            let mut version: Option<u64> = None;
            let mut message = String::new();
            if !body.is_empty() {
                let _ = mini_json::for_each_object_field(&body, |k, v| match k {
                    "group" => {
                        let g = mini_json::value_as_string(v);
                        if !g.trim().is_empty() {
                            group = g;
                        }
                    }
                    "version" => {
                        let parsed = parse_u64_slice(v);
                        if parsed > 0 {
                            version = Some(parsed);
                        }
                    }
                    "message" => message = mini_json::value_as_string(v),
                    _ => {}
                });
            }
            let p = match authz(&headers, Action::Edit, Some(&group)) {
                Ok(p) => p,
                Err(e) => return auth_err_resp(&e),
            };
            match fleet
                .gitops
                .push_bundle(&fleet, &p, &group, version, &message)
                .await
            {
                Ok(st) => json_resp(StatusCode::OK, st.to_json()),
                Err(msg) => json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
            }
        }
        (Method::GET, "/api/v1/packs") => {
            if let Err(e) = authz(req.headers(), Action::Read, None) {
                return auth_err_resp(&e);
            }
            json_resp(StatusCode::OK, crate::control::packs::packs_catalog_json())
        }
        (Method::POST, "/api/v1/packs/preview") => {
            if let Err(e) = authz(req.headers(), Action::Preview, None) {
                return auth_err_resp(&e);
            }
            let Ok(body) = read_body_bounded(req.into_body(), MAX_API_BODY_BYTES).await else {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    json_error("pack preview body too large"),
                );
            };
            handle_pack_preview_body(&body)
        }
        (Method::POST, "/api/v1/packs/install") => {
            let headers = req.headers().clone();
            if let Err(e) = authz(&headers, Action::Edit, None) {
                return auth_err_resp(&e);
            }
            let Ok(body) = read_body_bounded(req.into_body(), MAX_API_BODY_BYTES).await else {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    json_error("pack install body too large"),
                );
            };
            let (pack_id, group, canary_pct) = parse_pack_install_body(&body);
            let p = match authz(&headers, Action::Edit, Some(&group)) {
                Ok(p) => p,
                Err(e) => return auth_err_resp(&e),
            };
            let Some(pack) = crate::control::packs::find_pack(&pack_id) else {
                return json_resp(
                    StatusCode::NOT_FOUND,
                    json_error(&format!("unknown pack '{pack_id}'")),
                );
            };
            let desc = format!("Install Pack: {}", pack.name);
            let bundle = match fleet.upload_bundle_local(&p, &group, pack.config_toml, &desc) {
                Ok(b) => b,
                Err(msg) => return json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
            };
            match fleet.deploy_bundle_local(&p, &group, bundle.version, canary_pct) {
                Ok((active, canary, pct)) => {
                    if let Err(msg) = fleet
                        .replicate_group_to_ha(&group, Some(bundle.version))
                        .await
                    {
                        return json_resp(StatusCode::SERVICE_UNAVAILABLE, json_error(&msg));
                    }
                    let mut out =
                        String::from("{\"installed\":true,\"mode\":\"leader\",\"pack_id\":");
                    push_json_str(&mut out, pack.id);
                    out.push_str(",\"group\":");
                    push_json_str(&mut out, &group);
                    let _ = write!(
                        out,
                        ",\"version\":{},\"active_version\":{active},\"canary_version\":{canary},\"canary_pct\":{pct}}}",
                        bundle.version
                    );
                    json_resp(StatusCode::OK, out)
                }
                Err(msg) => json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
            }
        }
        (Method::POST, "/api/v1/config/apply") => {
            let headers = req.headers().clone();
            if let Err(e) = authz(&headers, Action::Edit, None) {
                return auth_err_resp(&e);
            }
            let Ok(body) = read_body_bounded(req.into_body(), MAX_API_BODY_BYTES).await else {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    json_error("config apply body too large"),
                );
            };
            let mut group = "default".to_owned();
            let mut config_toml = String::new();
            let mut desc = "Live Console Apply".to_owned();
            let mut canary_pct = 100u8;
            if body.first().copied() == Some(b'{') {
                let _ = mini_json::for_each_object_field(&body, |k, v| match k {
                    "group" => {
                        let g = mini_json::value_as_string(v);
                        if !g.trim().is_empty() {
                            group = g;
                        }
                    }
                    "config_toml" => config_toml = mini_json::value_as_string(v),
                    "description" => {
                        let d = mini_json::value_as_string(v);
                        if !d.trim().is_empty() {
                            desc = d;
                        }
                    }
                    "canary_pct" => {
                        canary_pct = u8::try_from(parse_u64_slice(v)).unwrap_or(100);
                    }
                    _ => {}
                });
            } else if let Ok(raw) = std::str::from_utf8(&body) {
                raw.clone_into(&mut config_toml);
            }
            let p = match authz(&headers, Action::Edit, Some(&group)) {
                Ok(p) => p,
                Err(e) => return auth_err_resp(&e),
            };
            let bundle = match fleet.upload_bundle_local(&p, &group, &config_toml, &desc) {
                Ok(b) => b,
                Err(msg) => return json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
            };
            match fleet.deploy_bundle_local(&p, &group, bundle.version, canary_pct) {
                Ok((active, canary, pct)) => {
                    if let Err(msg) = fleet
                        .replicate_group_to_ha(&group, Some(bundle.version))
                        .await
                    {
                        return json_resp(StatusCode::SERVICE_UNAVAILABLE, json_error(&msg));
                    }
                    let mut out = String::from("{\"applied\":true,\"mode\":\"leader\",\"group\":");
                    push_json_str(&mut out, &group);
                    let _ = write!(out, ",\"version\":{},\"sha256\":", bundle.version);
                    push_json_str(&mut out, &bundle.sha256);
                    let _ = write!(
                        out,
                        ",\"active_version\":{active},\"canary_version\":{canary},\"canary_pct\":{pct}}}"
                    );
                    json_resp(StatusCode::OK, out)
                }
                Err(msg) => json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
            }
        }
        (Method::GET, "/api/v1/whoami") => match authz(req.headers(), Action::Read, None) {
            Ok(p) => {
                let mut body = p.to_json();
                body.pop(); // strip trailing '}'
                let _ = write!(
                    body,
                    ",\"mode\":\"leader\",\"saml_enabled\":{},\"mtls_enabled\":{},\"jwt_enabled\":{},\"crypto_provider\":\"{}\"}}",
                    fleet.auth.saml_config().enabled,
                    fleet.auth.mtls_enabled(),
                    fleet.auth.jwt_enabled(),
                    crate::tls::crypto_provider_name()
                );
                json_resp(StatusCode::OK, body)
            }
            Err(e) => auth_err_resp(&e),
        },
        (Method::GET, "/api/v1/overview") => {
            if let Err(e) = authz(req.headers(), Action::Read, None) {
                return auth_err_resp(&e);
            }
            json_resp(StatusCode::OK, fleet.overview_json())
        }
        (Method::GET, "/api/v1/destinations") => {
            if let Err(e) = authz(req.headers(), Action::Read, None) {
                return auth_err_resp(&e);
            }
            json_resp(StatusCode::OK, fleet.destinations_json())
        }
        (Method::POST, "/api/v1/connections/test") => {
            let p = match authz(req.headers(), Action::Operate, None) {
                Ok(p) => p,
                Err(e) => return auth_err_resp(&e),
            };
            let Ok(body) = read_body_bounded(req.into_body(), MAX_API_BODY_BYTES).await else {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    json_error("connection test body too large"),
                );
            };
            let (resp, summary) = handle_connection_test_body(&body).await;
            fleet
                .audit
                .record(&p, "connection.test", "connector", "ok", &summary);
            resp
        }
        (Method::POST, "/api/v1/collectors/test") => {
            let p = match authz(req.headers(), Action::Operate, None) {
                Ok(p) => p,
                Err(e) => return auth_err_resp(&e),
            };
            let Ok(body) = read_body_bounded(req.into_body(), MAX_API_BODY_BYTES).await else {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    json_error("collector test body too large"),
                );
            };
            let (resp, summary) = handle_collector_test_body(&body).await;
            fleet
                .audit
                .record(&p, "collector.test", "collector", "ok", &summary);
            resp
        }
        (Method::GET, "/api/v1/workers") => {
            if let Err(e) = authz(req.headers(), Action::Read, None) {
                return auth_err_resp(&e);
            }
            json_resp(StatusCode::OK, fleet.workers_json())
        }
        (Method::POST, "/api/v1/workers/heartbeat") => {
            if let Err(e) = authz(req.headers(), Action::Operate, None) {
                return auth_err_resp(&e);
            }
            let Ok(body) = read_body_bounded(req.into_body(), MAX_API_BODY_BYTES).await else {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    json_error("invalid heartbeat body"),
                );
            };
            match WorkerHeartbeat::from_json(&body) {
                Ok(hb) => json_resp(StatusCode::OK, fleet.record_heartbeat(hb).to_json()),
                Err(msg) => json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
            }
        }
        (Method::POST, "/api/v1/groups") => {
            let p = match authz(req.headers(), Action::Admin, None) {
                Ok(p) => p,
                Err(e) => return auth_err_resp(&e),
            };
            let Ok(body) = read_body_bounded(req.into_body(), MAX_API_BODY_BYTES).await else {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    json_error("failed reading request body"),
                );
            };
            let mut name = String::new();
            let mut desc = String::new();
            let _ = mini_json::for_each_object_field(&body, |k, v| match k {
                "name" => name = mini_json::value_as_string(v),
                "description" => desc = mini_json::value_as_string(v),
                _ => {}
            });
            match fleet.create_group_local(&p, &name, &desc) {
                Ok(clean) => {
                    if let Err(msg) = fleet.replicate_group_to_ha(&clean, None).await {
                        return json_resp(StatusCode::SERVICE_UNAVAILABLE, json_error(&msg));
                    }
                    json_resp(StatusCode::CREATED, fleet.groups_json())
                }
                Err(msg) => json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
            }
        }
        (Method::POST, "/api/v1/preview") => {
            let p = match authz(req.headers(), Action::Preview, None) {
                Ok(p) => p,
                Err(e) => return auth_err_resp(&e),
            };
            let Ok(body) = read_body_bounded(req.into_body(), MAX_API_BODY_BYTES).await else {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    json_error("preview body too large"),
                );
            };
            let Ok(raw) = std::str::from_utf8(&body) else {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    json_error("preview body must be UTF-8"),
                );
            };
            let parsed = match parse_preview_request_json(raw) {
                Ok(r) => r,
                Err(msg) => return json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
            };
            match PreviewEngine::run(&parsed, Some(&fleet.capture)) {
                Ok(rep) => {
                    fleet.audit.record(
                        &p,
                        "pipeline.preview",
                        "inline",
                        "ok",
                        &format!("events={} saved={:.1}%", rep.events_in, rep.bytes_saved_pct),
                    );
                    json_resp(StatusCode::OK, rep.to_json())
                }
                Err(msg) => json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
            }
        }
        (Method::POST, "/api/v1/test") => {
            let p = match authz(req.headers(), Action::Preview, None) {
                Ok(p) => p,
                Err(e) => return auth_err_resp(&e),
            };
            let Ok(body) = read_body_bounded(req.into_body(), MAX_API_BODY_BYTES).await else {
                return json_resp(StatusCode::BAD_REQUEST, json_error("test body too large"));
            };
            let Ok(raw) = std::str::from_utf8(&body) else {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    json_error("test body must be UTF-8"),
                );
            };
            let parsed = match crate::pipeline_test::parse_pipeline_test_request_json(raw) {
                Ok(r) => r,
                Err(msg) => return json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
            };
            let fallback_cfg = if parsed.config_toml.is_none() {
                let grp = parsed.group.as_deref().unwrap_or("default");
                match fleet.active_bundle_toml(grp) {
                    Some(toml_str) => match HallowConfig::from_toml_str(&toml_str) {
                        Ok(cfg) => Some(cfg),
                        Err(err) => {
                            return json_resp(
                                StatusCode::BAD_REQUEST,
                                json_error(&format!("active bundle invalid: {err}")),
                            );
                        }
                    },
                    None => None,
                }
            } else {
                None
            };
            match crate::pipeline_test::run_pipeline_tests_api(&parsed, fallback_cfg.as_ref()) {
                Ok(rep) => {
                    fleet.audit.record(
                        &p,
                        "pipeline.test",
                        parsed.group.as_deref().unwrap_or("inline"),
                        "ok",
                        &format!("passed={}/{} failed={}", rep.passed, rep.total, rep.failed),
                    );
                    json_resp(StatusCode::OK, rep.to_json())
                }
                Err(msg) => json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
            }
        }
        (Method::GET, "/api/v1/capture") => {
            if let Err(e) = authz(req.headers(), Action::Preview, None) {
                return auth_err_resp(&e);
            }
            handle_capture_snapshot(&fleet.capture, query_str.as_deref())
        }
        (Method::POST, "/api/v1/capture") => {
            if let Err(e) = authz(req.headers(), Action::Preview, None) {
                return auth_err_resp(&e);
            }
            handle_capture_control(&fleet.capture, req.into_body()).await
        }
        (Method::GET, "/api/v1/capture/stream") => {
            if let Err(e) = authz(req.headers(), Action::Preview, None) {
                return auth_err_resp(&e);
            }
            let params = parse_query_params(query_str.as_deref());
            // If a healthy worker with admin_url is attached and local hub has no events, proxy worker SSE!
            if let Some(worker_admin) =
                fleet.first_healthy_worker_admin_url(params.get("worker").map(String::as_str))
            {
                return proxy_worker_sse(
                    fleet.http_client.clone(),
                    worker_admin,
                    query_str.unwrap_or_default(),
                    Arc::clone(&fleet.capture),
                );
            }
            handle_capture_sse(Arc::clone(&fleet.capture), query_str.as_deref())
        }
        (Method::GET, "/api/v1/audit") => {
            if let Err(e) = authz(req.headers(), Action::Read, None) {
                return auth_err_resp(&e);
            }
            let q = parse_query_params(query_str.as_deref());
            let limit = q.get("limit").and_then(|s| s.parse().ok()).unwrap_or(100);
            json_resp(
                StatusCode::OK,
                fleet.audit.query_json(
                    q.get("actor").filter(|s| !s.is_empty()).map(String::as_str),
                    q.get("action")
                        .filter(|s| !s.is_empty())
                        .map(String::as_str),
                    limit,
                ),
            )
        }
        (Method::GET, "/api/v1/audit/verify") => {
            if let Err(e) = authz(req.headers(), Action::Read, None) {
                return auth_err_resp(&e);
            }
            json_resp(StatusCode::OK, fleet.audit.verify_chain().to_json())
        }
        (Method::GET, "/api/v1/alerts") => {
            if let Err(e) = authz(req.headers(), Action::Read, None) {
                return auth_err_resp(&e);
            }
            json_resp(StatusCode::OK, fleet.alerts_json())
        }
        (Method::POST, "/api/v1/alerts/evaluate") => {
            let p = match authz(req.headers(), Action::Operate, None) {
                Ok(p) => p,
                Err(e) => return auth_err_resp(&e),
            };
            let alerts = fleet.evaluate_alerts().await;
            fleet.audit.record(
                &p,
                "alerts.evaluate",
                "fleet",
                "ok",
                &format!("active={}", alerts.len()),
            );
            json_resp(StatusCode::OK, fleet.alerts_json())
        }
        (Method::POST, "/api/v1/dlq/replay") => {
            let p = match authz(req.headers(), Action::Operate, None) {
                Ok(p) => p,
                Err(e) => return auth_err_resp(&e),
            };
            let q = parse_query_params(query_str.as_deref());
            let dest = q.get("dest").map_or("", String::as_str);
            let Some(admin_url) =
                fleet.first_healthy_worker_admin_url(q.get("worker").map(String::as_str))
            else {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    json_error("no connected worker with admin_url for DLQ replay"),
                );
            };
            let target_url = if dest.is_empty() {
                format!("{}/-/dlq/replay", admin_url.trim_end_matches('/'))
            } else {
                format!(
                    "{}/-/dlq/replay?dest={dest}",
                    admin_url.trim_end_matches('/')
                )
            };
            fleet
                .audit
                .record(&p, "dlq.replay", dest, "ok", &target_url);
            proxy_post_json(&fleet.http_client, &target_url, Bytes::new()).await
        }
        (Method::POST, "/api/v1/replay") => {
            let p = match authz(req.headers(), Action::Operate, None) {
                Ok(p) => p,
                Err(e) => return auth_err_resp(&e),
            };
            let Ok(body) = read_body_bounded(req.into_body(), MAX_API_BODY_BYTES).await else {
                return json_resp(StatusCode::BAD_REQUEST, json_error("replay body too large"));
            };
            let Ok(raw) = std::str::from_utf8(&body) else {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    json_error("replay body must be UTF-8"),
                );
            };
            let parsed = match crate::replay::parse_replay_request(raw) {
                Ok(r) => r,
                Err(msg) => return json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
            };
            match crate::replay::execute_replay(&parsed).await {
                Ok(rep) => {
                    fleet.audit.record(
                        &p,
                        "cold.replay",
                        &parsed.source,
                        "ok",
                        &format!("replayed={}", rep.rows_replayed),
                    );
                    json_resp(StatusCode::OK, rep.to_json())
                }
                Err(msg) => json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
            }
        }
        (Method::POST, "/v1/opamp") => {
            if let Err(e) = authz(req.headers(), Action::Operate, None) {
                return auth_err_resp(&e);
            }
            let Ok(body) = read_body_bounded(req.into_body(), MAX_API_BODY_BYTES).await else {
                let err_wire = crate::control::opamp::encode_error_response(
                    &[],
                    crate::control::opamp::SERVER_ERROR_BAD_REQUEST,
                    "opamp body too large",
                );
                let mut resp = Response::new(ControlBody::full(Bytes::from(err_wire)));
                *resp.status_mut() = StatusCode::BAD_REQUEST;
                resp.headers_mut().insert(
                    CONTENT_TYPE,
                    HeaderValue::from_static("application/x-protobuf"),
                );
                return resp;
            };
            let group_name = query_str
                .as_deref()
                .and_then(|q| {
                    q.split('&')
                        .find_map(|p| p.strip_prefix("group="))
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                })
                .unwrap_or_else(|| "default".to_owned());
            let active_toml = fleet.active_bundle_toml(&group_name);
            let desired = active_toml
                .as_deref()
                .map(|toml| ("hallow.toml", toml.as_bytes(), "application/toml"));
            match fleet.opamp.handle_exchange(&body, desired, unix_now_ns()) {
                Ok(wire) => {
                    let mut resp = Response::new(ControlBody::full(Bytes::from(wire)));
                    *resp.status_mut() = StatusCode::OK;
                    resp.headers_mut().insert(
                        CONTENT_TYPE,
                        HeaderValue::from_static("application/x-protobuf"),
                    );
                    resp
                }
                Err(msg) => {
                    let err_wire = crate::control::opamp::encode_error_response(
                        &[],
                        crate::control::opamp::SERVER_ERROR_BAD_REQUEST,
                        &msg,
                    );
                    let mut resp = Response::new(ControlBody::full(Bytes::from(err_wire)));
                    *resp.status_mut() = StatusCode::BAD_REQUEST;
                    resp.headers_mut().insert(
                        CONTENT_TYPE,
                        HeaderValue::from_static("application/x-protobuf"),
                    );
                    resp
                }
            }
        }
        (Method::GET, "/api/v1/opamp/agents") => {
            if let Err(e) = authz(req.headers(), Action::Read, None) {
                return auth_err_resp(&e);
            }
            json_resp(
                StatusCode::OK,
                fleet.opamp.list_agents_json(unix_now_ns(), 30_000),
            )
        }
        (Method::POST, "/api/v1/search") => {
            let p = match authz(req.headers(), Action::Read, None) {
                Ok(p) => p,
                Err(e) => return auth_err_resp(&e),
            };
            let Ok(body) = read_body_bounded(req.into_body(), MAX_API_BODY_BYTES).await else {
                return json_resp(StatusCode::BAD_REQUEST, json_error("search body too large"));
            };
            let Ok(raw) = std::str::from_utf8(&body) else {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    json_error("search body must be UTF-8"),
                );
            };
            let parsed = match crate::search::parse_search_request(raw) {
                Ok(r) => r,
                Err(msg) => return json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
            };
            match fleet.execute_distributed_search(&parsed).await {
                Ok(rep) => {
                    fleet.audit.record(
                        &p,
                        "cold.search",
                        &parsed.source,
                        "ok",
                        &format!(
                            "matched={} distributed={} workers={}",
                            rep.rows_matched, rep.distributed, rep.workers_queried
                        ),
                    );
                    json_resp(StatusCode::OK, rep.to_json())
                }
                Err(msg) => json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
            }
        }
        (Method::GET, "/api/v1/search/saved") => {
            if let Err(e) = authz(req.headers(), Action::Read, None) {
                return auth_err_resp(&e);
            }
            json_resp(StatusCode::OK, fleet.saved_queries.list_json())
        }
        (Method::POST, "/api/v1/search/saved") => {
            let p = match authz(req.headers(), Action::Edit, None) {
                Ok(p) => p,
                Err(e) => return auth_err_resp(&e),
            };
            let Ok(body) = read_body_bounded(req.into_body(), MAX_API_BODY_BYTES).await else {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    json_error("saved query body too large"),
                );
            };
            let Ok(raw) = std::str::from_utf8(&body) else {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    json_error("saved query body must be UTF-8"),
                );
            };
            match fleet.saved_queries.upsert_from_json(raw) {
                Ok((saved, json)) => {
                    fleet.audit.record(
                        &p,
                        "cold.search.save",
                        &saved.id,
                        "ok",
                        &format!("name={} signal={}", saved.name, saved.signal),
                    );
                    json_resp(StatusCode::CREATED, json)
                }
                Err(msg) => json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
            }
        }
        (Method::DELETE, "/api/v1/search/saved") => {
            let p = match authz(req.headers(), Action::Edit, None) {
                Ok(p) => p,
                Err(e) => return auth_err_resp(&e),
            };
            let id = extract_query_param(query_str.as_deref(), "id").unwrap_or_default();
            match fleet.saved_queries.delete_by_id(&id) {
                Ok(json) => {
                    fleet
                        .audit
                        .record(&p, "cold.search.delete", &id, "ok", "deleted");
                    json_resp(StatusCode::OK, json)
                }
                Err(msg) if msg.contains("not found") => {
                    json_resp(StatusCode::NOT_FOUND, json_error(&msg))
                }
                Err(msg) => json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
            }
        }
        (Method::GET, "/api/v1/search/alerts") => {
            if let Err(e) = authz(req.headers(), Action::Read, None) {
                return auth_err_resp(&e);
            }
            json_resp(StatusCode::OK, fleet.cold_alerts.list_json())
        }
        (Method::POST, "/api/v1/search/alerts") => {
            let p = match authz(req.headers(), Action::Edit, None) {
                Ok(p) => p,
                Err(e) => return auth_err_resp(&e),
            };
            let Ok(body) = read_body_bounded(req.into_body(), MAX_API_BODY_BYTES).await else {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    json_error("cold alert body too large"),
                );
            };
            let Ok(raw) = std::str::from_utf8(&body) else {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    json_error("cold alert body must be UTF-8"),
                );
            };
            match fleet.cold_alerts.upsert_from_json(raw) {
                Ok((rule, json)) => {
                    fleet.audit.record(
                        &p,
                        "cold.alerts.save",
                        &rule.id,
                        "ok",
                        &format!("name={} notify={}", rule.name, rule.notify_kind),
                    );
                    json_resp(StatusCode::CREATED, json)
                }
                Err(msg) => json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
            }
        }
        (Method::DELETE, "/api/v1/search/alerts") => {
            let p = match authz(req.headers(), Action::Edit, None) {
                Ok(p) => p,
                Err(e) => return auth_err_resp(&e),
            };
            let id = extract_query_param(query_str.as_deref(), "id").unwrap_or_default();
            match fleet.cold_alerts.delete_by_id(&id) {
                Ok(json) => {
                    fleet
                        .audit
                        .record(&p, "cold.alerts.delete", &id, "ok", "deleted");
                    json_resp(StatusCode::OK, json)
                }
                Err(msg) if msg.contains("not found") => {
                    json_resp(StatusCode::NOT_FOUND, json_error(&msg))
                }
                Err(msg) => json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
            }
        }
        (Method::POST, "/api/v1/search/alerts/evaluate") => {
            let p = match authz(req.headers(), Action::Operate, None) {
                Ok(p) => p,
                Err(e) => return auth_err_resp(&e),
            };
            let id = extract_query_param(query_str.as_deref(), "id").unwrap_or_default();
            if id.trim().is_empty() {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    json_error("missing 'id' query parameter"),
                );
            }
            match fleet.evaluate_cold_alert_now(&id).await {
                Ok((eval, json)) => {
                    fleet.audit.record(
                        &p,
                        "cold.alerts.evaluate",
                        &id,
                        &eval.status,
                        &format!(
                            "value={} threshold={} notified={}",
                            eval.observed_value, eval.threshold, eval.notified
                        ),
                    );
                    json_resp(StatusCode::OK, json)
                }
                Err(msg) if msg.contains("not found") => {
                    json_resp(StatusCode::NOT_FOUND, json_error(&msg))
                }
                Err(msg) => json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
            }
        }
        _ => {
            handle_dynamic_leader_routes(
                method,
                &path,
                query_str.as_deref(),
                req,
                fleet,
                peer_cert_der,
            )
            .await
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn handle_dynamic_leader_routes(
    method: Method,
    path: &str,
    query: Option<&str>,
    req: Request<Incoming>,
    fleet: Arc<FleetManager>,
    peer_cert_der: Option<&[u8]>,
) -> Response<ControlBody> {
    let authz = |headers: &http::HeaderMap, action: Action, group: Option<&str>| {
        fleet
            .auth
            .authorize_with_peer_cert(headers, peer_cert_der, action, group)
    };
    // Dynamic group routes: /api/v1/groups/{group}/(bundles|diff|deploy|rollback)
    if let Some(rest) = path.strip_prefix("/api/v1/groups/") {
        let parts: Vec<&str> = rest.split('/').collect();
        if parts.len() == 2 {
            let (group, sub) = (parts[0], parts[1]);
            match (method.clone(), sub) {
                (Method::GET, "bundles") => {
                    if let Err(e) = authz(req.headers(), Action::Read, Some(group)) {
                        return auth_err_resp(&e);
                    }
                    return match fleet.group_bundles_json(group) {
                        Ok(j) => json_resp(StatusCode::OK, j),
                        Err(m) => json_resp(StatusCode::NOT_FOUND, json_error(&m)),
                    };
                }
                (Method::POST, "bundles") => {
                    let p = match authz(req.headers(), Action::Edit, Some(group)) {
                        Ok(p) => p,
                        Err(e) => return auth_err_resp(&e),
                    };
                    let Ok(body) = read_body_bounded(req.into_body(), MAX_API_BODY_BYTES).await
                    else {
                        return json_resp(StatusCode::BAD_REQUEST, json_error("bundle too large"));
                    };
                    let mut config_toml = String::new();
                    let mut desc = String::new();
                    if body.first().copied() == Some(b'{') {
                        let _ = mini_json::for_each_object_field(&body, |k, v| match k {
                            "config_toml" => config_toml = mini_json::value_as_string(v),
                            "description" => desc = mini_json::value_as_string(v),
                            _ => {}
                        });
                    } else if let Ok(raw) = std::str::from_utf8(&body) {
                        raw.clone_into(&mut config_toml);
                    }
                    return match fleet.upload_bundle_local(&p, group, &config_toml, &desc) {
                        Ok(b) => {
                            if let Err(msg) =
                                fleet.replicate_group_to_ha(group, Some(b.version)).await
                            {
                                return json_resp(
                                    StatusCode::SERVICE_UNAVAILABLE,
                                    json_error(&msg),
                                );
                            }
                            let mut out = String::new();
                            b.write_json(&mut out, false);
                            json_resp(StatusCode::CREATED, out)
                        }
                        Err(m) => json_resp(StatusCode::BAD_REQUEST, json_error(&m)),
                    };
                }
                (Method::GET, "diff") => {
                    if let Err(e) = authz(req.headers(), Action::Read, Some(group)) {
                        return auth_err_resp(&e);
                    }
                    let q = parse_query_params(query);
                    let from_v: u64 = q.get("from").and_then(|s| s.parse().ok()).unwrap_or(0);
                    let to_v: u64 = q.get("to").and_then(|s| s.parse().ok()).unwrap_or(0);
                    return match fleet.diff_versions(group, from_v, to_v) {
                        Ok(diff) => {
                            let mut out = format!("{{\"from\":{from_v},\"to\":{to_v},\"diff\":");
                            push_json_str(&mut out, &diff);
                            out.push('}');
                            json_resp(StatusCode::OK, out)
                        }
                        Err(m) => json_resp(StatusCode::BAD_REQUEST, json_error(&m)),
                    };
                }
                (Method::POST, "deploy") => {
                    let p = match authz(req.headers(), Action::Edit, Some(group)) {
                        Ok(p) => p,
                        Err(e) => return auth_err_resp(&e),
                    };
                    let Ok(body) = read_body_bounded(req.into_body(), MAX_API_BODY_BYTES).await
                    else {
                        return json_resp(
                            StatusCode::BAD_REQUEST,
                            json_error("invalid deploy body"),
                        );
                    };
                    let mut version = 0u64;
                    let mut canary_pct = 100u8;
                    let _ = mini_json::for_each_object_field(&body, |k, v| match k {
                        "version" => version = parse_u64_slice(v),
                        "canary_pct" => {
                            canary_pct = u8::try_from(parse_u64_slice(v)).unwrap_or(100);
                        }
                        _ => {}
                    });
                    return match fleet.deploy_bundle_local(&p, group, version, canary_pct) {
                        Ok((active, canary, pct)) => {
                            if let Err(msg) = fleet.replicate_group_to_ha(group, None).await {
                                return json_resp(
                                    StatusCode::SERVICE_UNAVAILABLE,
                                    json_error(&msg),
                                );
                            }
                            json_resp(
                                StatusCode::OK,
                                format!(
                                    "{{\"group\":\"{group}\",\"active_version\":{active},\"canary_version\":{canary},\"canary_pct\":{pct}}}"
                                ),
                            )
                        }
                        Err(m) => json_resp(StatusCode::BAD_REQUEST, json_error(&m)),
                    };
                }
                (Method::POST, "rollback") => {
                    let p = match authz(req.headers(), Action::Edit, Some(group)) {
                        Ok(p) => p,
                        Err(e) => return auth_err_resp(&e),
                    };
                    return match fleet.rollback_local(&p, group) {
                        Ok((active, detail)) => {
                            if let Err(msg) = fleet.replicate_group_to_ha(group, None).await {
                                return json_resp(
                                    StatusCode::SERVICE_UNAVAILABLE,
                                    json_error(&msg),
                                );
                            }
                            let mut out = format!(
                                "{{\"group\":\"{group}\",\"active_version\":{active},\"detail\":"
                            );
                            push_json_str(&mut out, &detail);
                            out.push('}');
                            json_resp(StatusCode::OK, out)
                        }
                        Err(m) => json_resp(StatusCode::BAD_REQUEST, json_error(&m)),
                    };
                }
                _ => {}
            }
        }
    }

    // Signed bundle download for Worker Agents: GET /api/v1/bundles/{group}/{version}
    if method == Method::GET
        && let Some(rest) = path.strip_prefix("/api/v1/bundles/")
    {
        let parts: Vec<&str> = rest.split('/').collect();
        if parts.len() == 2 {
            let group = parts[0];
            if let Err(e) = authz(req.headers(), Action::Read, Some(group)) {
                return auth_err_resp(&e);
            }
            if let Ok(ver) = parts[1].parse::<u64>()
                && let Some(bundle) = fleet.get_bundle(group, ver)
            {
                let mut resp = Response::new(ControlBody::full(Bytes::from(bundle.config_toml)));
                *resp.status_mut() = StatusCode::OK;
                resp.headers_mut().insert(
                    CONTENT_TYPE,
                    HeaderValue::from_static("text/plain; charset=utf-8"),
                );
                if let Ok(v) = HeaderValue::from_str(&bundle.sha256) {
                    resp.headers_mut().insert("x-hallow-sha256", v);
                }
                if !bundle.signature_hmac.is_empty()
                    && let Ok(v) = HeaderValue::from_str(&bundle.signature_hmac)
                {
                    resp.headers_mut().insert("x-hallow-signature", v);
                }
                if let Ok(v) = HeaderValue::from_str(&bundle.version.to_string()) {
                    resp.headers_mut().insert("x-hallow-version", v);
                }
                return resp;
            }
            if let Some(ref ha) = fleet.ha
                && !ha.is_active()
            {
                return standby_redirect_or_unavailable(ha, req.uri());
            }
            return json_resp(StatusCode::NOT_FOUND, json_error("bundle not found"));
        }
    }

    // Embedded SolidJS Web Console UI (GET/HEAD /, /index.html, and /assets/*)
    if (method == Method::GET || method == Method::HEAD)
        && fleet.ui_enabled
        && !path.starts_with("/api/")
        && let Some((ct, bytes)) = ui_assets::serve_ui_asset(path)
    {
        return static_asset_resp(
            ct,
            if method == Method::HEAD { &[] } else { bytes },
            path.starts_with("/assets/"),
        );
    }

    json_resp(StatusCode::NOT_FOUND, json_error("not found"))
}

// ============================================================================
// 6. Shared Capture Snapshot / Control / SSE Streaming Helpers (Leader & Node)
// ============================================================================

/// Serve `GET /api/v1/capture` filtered ring-buffer snapshot.
pub fn handle_capture_snapshot(hub: &LiveCaptureHub, query: Option<&str>) -> Response<ControlBody> {
    let q = parse_query_params(query);
    let min_sev = q
        .get("min_severity")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let max_ev = q
        .get("max_events")
        .and_then(|s| s.parse().ok())
        .unwrap_or(100);
    let filter = match CaptureFilter::parse(
        q.get("signal").map(String::as_str),
        q.get("service").map(String::as_str),
        min_sev,
        q.get("regex").map(String::as_str),
        max_ev,
    ) {
        Ok(f) => f,
        Err(msg) => return json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
    };
    json_resp(StatusCode::OK, hub.snapshot_json(&filter))
}

/// Handle `POST /api/v1/capture` (toggle retention or emit synthetic/test events into ring).
pub async fn handle_capture_control(hub: &LiveCaptureHub, body: Incoming) -> Response<ControlBody> {
    let Ok(bytes) = read_body_bounded(body, MAX_API_BODY_BYTES).await else {
        return json_resp(
            StatusCode::BAD_REQUEST,
            json_error("capture body too large"),
        );
    };
    if !bytes.is_empty() {
        let _ = mini_json::for_each_object_field(&bytes, |k, v| match k {
            "always_tap" => hub.set_always_tap(v == b"true"),
            "emit" => {
                let mut sig = "logs".to_owned();
                let mut svc = "manual".to_owned();
                let mut sev = 9u8;
                let mut msg = String::new();
                let _ = mini_json::for_each_object_field(v, |ek, ev| match ek {
                    "signal" => sig = mini_json::value_as_string(ev),
                    "service" => svc = mini_json::value_as_string(ev),
                    "severity" => sev = u8::try_from(parse_u64_slice(ev)).unwrap_or(9),
                    "body" => msg = mini_json::value_as_string(ev),
                    _ => {}
                });
                hub.set_always_tap(true);
                hub.record_event(&sig, unix_now_ns(), &svc, sev, &msg, msg.len(), vec![]);
            }
            _ => {}
        });
    }
    json_resp(
        StatusCode::OK,
        hub.snapshot_json(&CaptureFilter {
            max_events: 100,
            ..Default::default()
        }),
    )
}

/// Live connectivity probe outcome returned by `POST /api/v1/connections/test`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionProbeResult {
    pub reachable: bool,
    pub latency_ms: u64,
    pub protocol: String,
    pub status_code: u16,
    pub message: String,
}

impl ConnectionProbeResult {
    /// Serialize probe result to compact JSON.
    pub fn to_json(&self) -> String {
        let mut out = format!(
            "{{\"reachable\":{},\"latency_ms\":{},\"status_code\":{},\"protocol\":",
            self.reachable, self.latency_ms, self.status_code
        );
        push_json_str(&mut out, &self.protocol);
        out.push_str(",\"message\":");
        push_json_str(&mut out, &self.message);
        out.push('}');
        out
    }
}

fn parse_probe_target(
    kind: &str,
    raw_endpoint: &str,
) -> Result<(&'static str, String, String), String> {
    let first = raw_endpoint
        .split(',')
        .next()
        .map(str::trim)
        .unwrap_or_default();
    if first.is_empty() {
        return Err("endpoint must not be empty".to_owned());
    }
    let (scheme, rest) = if let Some(r) = first.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = first.strip_prefix("http://") {
        ("http", r)
    } else if let Some(r) = first.strip_prefix("tcp://") {
        ("tcp", r)
    } else if let Some(r) = first.strip_prefix("udp://") {
        ("tcp", r)
    } else {
        ("tcp", first)
    };

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, hp)| hp)
        .trim();
    if host_port.is_empty() {
        return Err("endpoint host must not be empty".to_owned());
    }

    let has_port = if host_port.starts_with('[') {
        host_port.contains("]:")
    } else {
        host_port.contains(':')
    };
    let addr = if has_port {
        host_port.to_owned()
    } else {
        let default_port = match (scheme, kind) {
            ("https", _) => 443,
            ("http", _) => 80,
            (_, "kafka") => 9092,
            (_, "syslog") => 514,
            (_, "splunk_s2s") => 9997,
            (_, "clickhouse") => 8123,
            _ => 80,
        };
        format!("{host_port}:{default_port}")
    };
    Ok((scheme, addr, path.to_owned()))
}

/// Probe live TCP (and HTTP status line for `http://`) reachability within a strict 2.5s timeout.
pub async fn probe_connection(kind: &str, endpoint: &str) -> ConnectionProbeResult {
    let started = std::time::Instant::now();
    let (scheme, addr, path) = match parse_probe_target(kind, endpoint) {
        Ok(t) => t,
        Err(msg) => {
            return ConnectionProbeResult {
                reachable: false,
                latency_ms: 0,
                protocol: "invalid".to_owned(),
                status_code: 0,
                message: msg,
            };
        }
    };

    let conn = tokio::time::timeout(
        Duration::from_millis(2500),
        tokio::net::TcpStream::connect(&addr),
    )
    .await;
    let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    let mut stream = match conn {
        Ok(Ok(s)) => s,
        Ok(Err(err)) => {
            return ConnectionProbeResult {
                reachable: false,
                latency_ms,
                protocol: scheme.to_owned(),
                status_code: 0,
                message: format!("TCP connect to {addr} failed: {err}"),
            };
        }
        Err(_) => {
            return ConnectionProbeResult {
                reachable: false,
                latency_ms,
                protocol: scheme.to_owned(),
                status_code: 0,
                message: format!("Connection to {addr} timed out after 2500 ms"),
            };
        }
    };

    if scheme == "http" {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let host_hdr = addr.clone();
        let req_bytes = format!(
            "HEAD {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: Hallow-Probe/{}\r\nConnection: close\r\n\r\n",
            crate::VERSION
        );
        let mut status_code = 0u16;
        if stream.write_all(req_bytes.as_bytes()).await.is_ok() {
            let mut buf = [0u8; 256];
            if let Ok(Ok(n)) =
                tokio::time::timeout(Duration::from_millis(1200), stream.read(&mut buf)).await
                && n > 0
                && let Ok(line) = std::str::from_utf8(&buf[..n])
            {
                status_code = line
                    .split_whitespace()
                    .nth(1)
                    .and_then(|s| s.parse::<u16>().ok())
                    .unwrap_or(0);
            }
        }
        let total_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let message = if status_code > 0 {
            format!("HTTP {status_code} from {addr} ({total_ms} ms)")
        } else {
            format!("HTTP socket reachable on {addr} ({total_ms} ms)")
        };
        return ConnectionProbeResult {
            reachable: true,
            latency_ms: total_ms,
            protocol: "http".to_owned(),
            status_code,
            message,
        };
    }

    ConnectionProbeResult {
        reachable: true,
        latency_ms,
        protocol: if scheme == "https" {
            "https+tcp".to_owned()
        } else {
            "tcp".to_owned()
        },
        status_code: 0,
        message: format!("Socket reachable on {addr} ({latency_ms} ms)"),
    }
}

/// Parse `POST /api/v1/packs/preview` JSON body and run the Pack through `PreviewEngine`.
pub fn handle_pack_preview_body(body: &[u8]) -> Response<ControlBody> {
    let mut id = String::new();
    let mut cost_per_gb = 2.50f64;
    let mut daily_gb = 1000.0f64;
    let _ = mini_json::for_each_object_field(body, |k, v| match k {
        "id" => id = mini_json::value_as_string(v),
        "cost_per_gb_usd" => {
            if let Ok(s) = std::str::from_utf8(v)
                && let Ok(n) = s.trim().parse::<f64>()
                && n.is_finite()
                && n >= 0.0
            {
                cost_per_gb = n;
            }
        }
        "daily_gb" => {
            if let Ok(s) = std::str::from_utf8(v)
                && let Ok(n) = s.trim().parse::<f64>()
                && n.is_finite()
                && n >= 0.0
            {
                daily_gb = n;
            }
        }
        _ => {}
    });
    match crate::control::packs::preview_pack_json(id.trim(), cost_per_gb, daily_gb) {
        Ok(json) => json_resp(StatusCode::OK, json),
        Err(msg) => json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
    }
}

/// Parse `POST /api/v1/packs/install` JSON body into `(pack_id, group, canary_pct)`.
pub fn parse_pack_install_body(body: &[u8]) -> (String, String, u8) {
    let mut id = String::new();
    let mut group = "default".to_owned();
    let mut canary_pct = 100u8;
    let _ = mini_json::for_each_object_field(body, |k, v| match k {
        "id" => id = mini_json::value_as_string(v),
        "group" => {
            let g = mini_json::value_as_string(v);
            if !g.trim().is_empty() {
                group = g;
            }
        }
        "canary_pct" => {
            canary_pct = u8::try_from(parse_u64_slice(v)).unwrap_or(100);
        }
        _ => {}
    });
    (id.trim().to_owned(), group, canary_pct)
}

/// Handle `POST /api/v1/collectors/test` body for both Leader and Standalone Worker.
pub async fn handle_collector_test_body(body: &[u8]) -> (Response<ControlBody>, String) {
    let (cfg, max_records) = match parse_collector_dry_run_request(body) {
        Ok(parsed) => parsed,
        Err(msg) => {
            return (
                json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
                format!("invalid collector dry-run request: {msg}"),
            );
        }
    };
    let report = dry_run_collector(&cfg, max_records).await;
    let summary = format!(
        "preset={} ok={} status={} records={}",
        report.preset, report.ok, report.status_code, report.records_found
    );
    (json_resp(StatusCode::OK, report.to_json()), summary)
}

/// Handle `POST /api/v1/connections/test` body for both Leader and Standalone Worker.
pub async fn handle_connection_test_body(body: &[u8]) -> (Response<ControlBody>, String) {
    let mut kind = String::new();
    let mut endpoint = String::new();
    let _ = mini_json::for_each_object_field(body, |k, v| match k {
        "kind" => kind = mini_json::value_as_string(v),
        "endpoint" => endpoint = mini_json::value_as_string(v),
        _ => {}
    });
    if endpoint.trim().is_empty() {
        return (
            json_resp(StatusCode::BAD_REQUEST, json_error("endpoint is required")),
            "invalid empty endpoint".to_owned(),
        );
    }
    let res = probe_connection(kind.trim(), endpoint.trim()).await;
    let summary = format!(
        "kind={} reachable={} latency_ms={}",
        kind.trim(),
        res.reachable,
        res.latency_ms
    );
    (json_resp(StatusCode::OK, res.to_json()), summary)
}

/// Serve real `text/event-stream` SSE (`GET /api/v1/capture/stream`) tapping live traffic.
pub fn handle_capture_sse(hub: Arc<LiveCaptureHub>, query: Option<&str>) -> Response<ControlBody> {
    let q = parse_query_params(query);
    let min_sev = q
        .get("min_severity")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let max_ev = q
        .get("max_events")
        .and_then(|s| s.parse().ok())
        .unwrap_or(200);
    let filter = match CaptureFilter::parse(
        q.get("signal").map(String::as_str),
        q.get("service").map(String::as_str),
        min_sev,
        q.get("regex").map(String::as_str),
        max_ev,
    ) {
        Ok(f) => f,
        Err(msg) => return json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
    };

    let (tx, rx) = mpsc::channel::<Bytes>(64);
    tokio::spawn(async move {
        let (_guard, mut sub) = hub.subscribe();
        let _ = tx
            .send(Bytes::from_static(b": hallow live capture connected\n\n"))
            .await;
        // Flush any matching recent events from ring buffer first.
        for ev in hub.snapshot(&filter) {
            let frame = format!(
                "id: {}\nevent: telemetry\ndata: {}\n\n",
                ev.seq,
                ev.to_json()
            );
            if tx.send(Bytes::from(frame)).await.is_err() {
                return;
            }
        }
        let mut keepalive = tokio::time::interval_at(
            tokio::time::Instant::now() + Duration::from_secs(15),
            Duration::from_secs(15),
        );
        keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                () = tx.closed() => break,
                _ = keepalive.tick() => {
                    if tx.send(Bytes::from_static(b": keepalive\n\n")).await.is_err() {
                        break;
                    }
                }
                recv = sub.recv() => {
                    match recv {
                        Ok(ev) => {
                            if filter.matches(&ev) {
                                let frame = format!(
                                    "id: {}\nevent: telemetry\ndata: {}\n\n",
                                    ev.seq,
                                    ev.to_json()
                                );
                                if tx.send(Bytes::from(frame)).await.is_err() {
                                    break;
                                }
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            }
        }
    });

    sse_resp(rx)
}

fn proxy_worker_sse(
    client: HallowHttpClient,
    worker_admin: String,
    query: String,
    local_fallback: Arc<LiveCaptureHub>,
) -> Response<ControlBody> {
    let (tx, rx) = mpsc::channel::<Bytes>(64);
    tokio::spawn(async move {
        let base = worker_admin.trim_end_matches('/');
        let url = if query.is_empty() {
            format!("{base}/api/v1/capture/stream")
        } else {
            format!("{base}/api/v1/capture/stream?{query}")
        };
        let Ok(req) = Request::builder()
            .method(Method::GET)
            .uri(&url)
            .body(Full::new(Bytes::new()))
        else {
            return;
        };
        match tokio::time::timeout(Duration::from_secs(5), client.request(req)).await {
            Ok(Ok(mut resp)) if resp.status().is_success() => {
                while let Some(frame_res) = resp.body_mut().frame().await {
                    if tx.is_closed() {
                        break;
                    }
                    if let Ok(frame) = frame_res
                        && let Some(data) = frame.data_ref()
                        && tx.send(data.clone()).await.is_err()
                    {
                        break;
                    }
                }
            }
            _ => {
                // Fallback to leader's own hub if worker unreachable
                let (_g, mut sub) = local_fallback.subscribe();
                let _ = tx
                    .send(Bytes::from_static(b": local fallback stream\n\n"))
                    .await;
                while let Ok(ev) = sub.recv().await {
                    let frame = format!(
                        "id: {}\nevent: telemetry\ndata: {}\n\n",
                        ev.seq,
                        ev.to_json()
                    );
                    if tx.send(Bytes::from(frame)).await.is_err() {
                        break;
                    }
                }
            }
        }
    });
    sse_resp(rx)
}

// ============================================================================
// 7. Worker Agent Loop (Heartbeat -> Signed Bundle Pull -> Zero-Downtime Reload)
// ============================================================================

/// Live telemetry snapshot provider injected into the Worker Agent by `RunningServer`.
pub trait WorkerTelemetrySource: Send + Sync + 'static {
    fn snapshot(&self, applied_version: u64, applied_sha: &str, last_err: &str) -> WorkerHeartbeat;
    /// Apply a verified TOML policy bundle live without dropping active traffic.
    ///
    /// # Errors
    /// Returns an error string if TOML validation or live reload fails.
    fn apply_policy_bundle(&self, raw_toml: &str) -> Result<(), String>;
}

/// Type alias for Worker Agent configuration (`[control_plane]` with multi-leader HA failover).
pub type WorkerAgentConfig = ControlPlaneConfig;

/// Shared observable state of a running Worker Agent (useful for telemetry & testing).
#[derive(Debug, Default)]
pub struct WorkerAgentState {
    pub applied_version: AtomicU64,
    pub canary_assigned: AtomicBool,
    pub reloads_succeeded: AtomicU64,
    pub reloads_failed: AtomicU64,
    pub last_sha256: Mutex<String>,
    pub last_error: Mutex<String>,
    pub active_leader_url: Mutex<String>,
}

/// Spawn the background Worker Agent inside a Hallow data-plane node.
///
/// Supports multi-leader HA failover (`leader_urls`) and automatic HTTP `307 Temporary Redirect`
/// following (up to 2 hops) when a heartbeat hits a Standby leader.
///
/// # Errors
/// Returns a diagnostic error string if the outbound HTTP/TLS client cannot be built.
pub fn spawn_worker_agent(
    cfg: &ControlPlaneConfig,
    source: Arc<dyn WorkerTelemetrySource>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(Arc<WorkerAgentState>, JoinHandle<()>), String> {
    let client = build_http_client(&cfg.tls, false)
        .map_err(|e| format!("failed building worker agent HTTP client: {e}"))?;
    let state = Arc::new(WorkerAgentState::default());
    let agent_state = Arc::clone(&state);
    let auth_token = cfg.resolve_auth_token();
    let signing_secret = cfg.resolve_signing_secret().map(String::into_bytes);
    let interval_ms = cfg.heartbeat_interval_ms.clamp(100, 300_000);
    let leader_candidates = cfg.candidate_leader_urls();
    let group = cfg.worker_group.clone();

    let task = tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(interval_ms));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                _ = tick.tick() => {
                    run_worker_sync_cycle_candidates(
                        &client,
                        &leader_candidates,
                        &group,
                        auth_token.as_deref(),
                        signing_secret.as_deref(),
                        &source,
                        &agent_state,
                    )
                    .await;
                }
            }
        }
    });

    Ok((state, task))
}

#[cfg(test)]
async fn run_worker_sync_cycle(
    client: &HallowHttpClient,
    leader_base: &str,
    group: &str,
    auth_token: Option<&str>,
    signing_secret: Option<&[u8]>,
    source: &Arc<dyn WorkerTelemetrySource>,
    state: &Arc<WorkerAgentState>,
) {
    let candidates = vec![leader_base.trim().trim_end_matches('/').to_owned()];
    run_worker_sync_cycle_candidates(
        client,
        &candidates,
        group,
        auth_token,
        signing_secret,
        source,
        state,
    )
    .await;
}

const MAX_WORKER_REDIRECT_HOPS: usize = 2;

fn extract_url_origin(url: &str) -> Option<String> {
    let scheme_end = url.find("://")?;
    let rest = &url[scheme_end + 3..];
    let authority_end = rest.find('/').unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return None;
    }
    Some(format!("{}://{authority}", &url[..scheme_end]))
}

struct WorkerHttpReq<'a> {
    method: Method,
    candidates: &'a [String],
    preferred_base: Option<&'a str>,
    path: &'a str,
    body: Bytes,
    auth_token: Option<&'a str>,
    timeout: Duration,
}

async fn worker_request_with_failover(
    client: &HallowHttpClient,
    spec: &WorkerHttpReq<'_>,
) -> Option<(Response<Incoming>, String)> {
    let mut bases: Vec<&str> = Vec::with_capacity(spec.candidates.len() + 1);
    if let Some(pref) = spec.preferred_base {
        let p = pref.trim().trim_end_matches('/');
        if !p.is_empty() {
            bases.push(p);
        }
    }
    for cand in spec.candidates {
        let c = cand.trim().trim_end_matches('/');
        if !c.is_empty() && !bases.contains(&c) {
            bases.push(c);
        }
    }

    for base in bases {
        let mut current_base = base.to_owned();
        let mut current_url = format!("{current_base}{}", spec.path);
        for hop in 0..=MAX_WORKER_REDIRECT_HOPS {
            let mut req_b = Request::builder()
                .method(spec.method.clone())
                .uri(&current_url);
            if spec.method == Method::POST {
                req_b = req_b.header(CONTENT_TYPE, "application/json");
            }
            if let Some(tok) = spec.auth_token {
                req_b = req_b.header(AUTHORIZATION, format!("Bearer {tok}"));
            }
            let Ok(req) = req_b.body(Full::new(spec.body.clone())) else {
                break;
            };
            match tokio::time::timeout(spec.timeout, client.request(req)).await {
                Ok(Ok(resp)) => {
                    let status = resp.status();
                    if status == StatusCode::TEMPORARY_REDIRECT {
                        if hop >= MAX_WORKER_REDIRECT_HOPS {
                            break;
                        }
                        let Some(loc) = resp
                            .headers()
                            .get(LOCATION)
                            .and_then(|v| v.to_str().ok())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        else {
                            break;
                        };
                        if let Some(origin) = extract_url_origin(loc) {
                            current_base = origin;
                            loc.clone_into(&mut current_url);
                        } else if loc.starts_with('/') {
                            current_url = format!("{current_base}{loc}");
                        } else {
                            break;
                        }
                        continue;
                    }
                    if status == StatusCode::SERVICE_UNAVAILABLE
                        || status == StatusCode::BAD_GATEWAY
                    {
                        break;
                    }
                    return Some((resp, current_base));
                }
                Ok(Err(_)) | Err(_) => break,
            }
        }
    }
    None
}

async fn worker_post_json(
    client: &HallowHttpClient,
    candidates: &[String],
    preferred_base: Option<&str>,
    path: &str,
    json_body: String,
    auth_token: Option<&str>,
) -> Option<(Response<Incoming>, String)> {
    worker_request_with_failover(
        client,
        &WorkerHttpReq {
            method: Method::POST,
            candidates,
            preferred_base,
            path,
            body: Bytes::from(json_body),
            auth_token,
            timeout: Duration::from_secs(5),
        },
    )
    .await
}

async fn worker_get(
    client: &HallowHttpClient,
    candidates: &[String],
    preferred_base: Option<&str>,
    path: &str,
    auth_token: Option<&str>,
) -> Option<(Response<Incoming>, String)> {
    worker_request_with_failover(
        client,
        &WorkerHttpReq {
            method: Method::GET,
            candidates,
            preferred_base,
            path,
            body: Bytes::new(),
            auth_token,
            timeout: Duration::from_secs(10),
        },
    )
    .await
}

#[allow(clippy::too_many_lines)]
async fn run_worker_sync_cycle_candidates(
    client: &HallowHttpClient,
    leader_candidates: &[String],
    group: &str,
    auth_token: Option<&str>,
    signing_secret: Option<&[u8]>,
    source: &Arc<dyn WorkerTelemetrySource>,
    state: &Arc<WorkerAgentState>,
) {
    if leader_candidates.is_empty() {
        return;
    }
    let cur_ver = state.applied_version.load(Ordering::Acquire);
    let cur_sha = state
        .last_sha256
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    let cur_err = state
        .last_error
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    let preferred = state
        .active_leader_url
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    let hb = source.snapshot(cur_ver, &cur_sha, &cur_err);

    let Some((resp, resolved_base)) = worker_post_json(
        client,
        leader_candidates,
        (!preferred.is_empty()).then_some(preferred.as_str()),
        "/api/v1/workers/heartbeat",
        hb.to_json(),
        auth_token,
    )
    .await
    else {
        return;
    };
    if !resp.status().is_success() {
        return;
    }
    if let Ok(mut g) = state.active_leader_url.lock() {
        g.clone_from(&resolved_base);
    }
    let Some(body) = read_body(resp, MAX_ANSWER_BYTES, ANSWER_TIMEOUT).await else {
        return;
    };
    let Some(reply) = HeartbeatReply::from_json(&body) else {
        return;
    };
    state
        .canary_assigned
        .store(reply.canary_assigned, Ordering::Release);

    if reply.target_version == 0 || reply.target_version == cur_ver {
        return;
    }

    // Fetch, verify SHA-256 + HMAC-SHA256, and live-reload target bundle!
    let bundle_path = format!("/api/v1/bundles/{group}/{}", reply.target_version);
    let Some((resp, _)) = worker_get(
        client,
        leader_candidates,
        Some(resolved_base.as_str()),
        &bundle_path,
        auth_token,
    )
    .await
    else {
        return;
    };
    if !resp.status().is_success() {
        return;
    }
    let sig_hdr = resp
        .headers()
        .get("x-hallow-signature")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let Some(raw_bytes) = read_body(resp, MAX_ANSWER_BYTES, ANSWER_TIMEOUT).await else {
        return;
    };
    let Ok(toml_str) = std::str::from_utf8(&raw_bytes) else {
        record_worker_error(state, "pulled bundle is not valid UTF-8");
        return;
    };

    let actual_sha = compute_bundle_sha256(toml_str);
    if !reply.target_sha256.is_empty() && actual_sha != reply.target_sha256 {
        record_worker_error(state, "bundle SHA-256 checksum mismatch");
        return;
    }
    if let Some(secret) = signing_secret
        && !verify_bundle_hmac(
            secret,
            group,
            reply.target_version,
            &actual_sha,
            toml_str,
            &sig_hdr,
        )
    {
        record_worker_error(state, "bundle HMAC-SHA256 signature verification failed");
        return;
    }

    match source.apply_policy_bundle(toml_str) {
        Ok(()) => {
            state
                .applied_version
                .store(reply.target_version, Ordering::Release);
            state.reloads_succeeded.fetch_add(1, Ordering::Relaxed);
            if let Ok(mut g) = state.last_sha256.lock() {
                *g = actual_sha;
            }
            if let Ok(mut g) = state.last_error.lock() {
                g.clear();
            }
        }
        Err(err) => record_worker_error(state, &err),
    }
}

fn record_worker_error(state: &WorkerAgentState, msg: &str) {
    state.reloads_failed.fetch_add(1, Ordering::Relaxed);
    if let Ok(mut g) = state.last_error.lock() {
        msg.clone_into(&mut g);
    }
}

// ============================================================================
// 8. HTTP Response & Proxy Helpers
// ============================================================================

fn parse_u64_slice(raw: &[u8]) -> u64 {
    std::str::from_utf8(raw)
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
}

async fn read_body_bounded(mut body: Incoming, max: usize) -> Result<Bytes, ()> {
    let mut buf = BytesMut::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|_| ())?;
        if let Some(chunk) = frame.data_ref() {
            if buf.len().saturating_add(chunk.len()) > max {
                return Err(());
            }
            buf.put_slice(chunk);
        }
    }
    Ok(buf.freeze())
}

fn text_resp(status: StatusCode, body: &'static str) -> Response<ControlBody> {
    let mut resp = Response::new(ControlBody::static_bytes(body.as_bytes()));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
}

fn text_resp_owned(status: StatusCode, body: String) -> Response<ControlBody> {
    let mut resp = Response::new(ControlBody::full(Bytes::from(body)));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    resp
}

fn standby_redirect_or_unavailable(ha: &HaCoordinator, uri: &http::Uri) -> Response<ControlBody> {
    if let Some(leader_url) = ha.active_leader_url()
        && leader_url != ha.advertise_url()
    {
        let pq = uri
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str);
        let location = format!("{leader_url}{pq}");
        let mut body = String::with_capacity(leader_url.len() + 48);
        body.push_str("{\"error\":\"standby_leader\",\"leader_url\":");
        push_json_str(&mut body, &leader_url);
        body.push('}');
        let mut resp = json_resp(StatusCode::TEMPORARY_REDIRECT, body);
        if let Ok(hdr) = HeaderValue::from_str(&location) {
            resp.headers_mut().insert(LOCATION, hdr);
        }
        return resp;
    }
    json_resp(
        StatusCode::SERVICE_UNAVAILABLE,
        "{\"error\":\"no_active_leader\"}".to_owned(),
    )
}

/// Build a JSON `Response<ControlBody>`.
pub fn json_resp(status: StatusCode, body: String) -> Response<ControlBody> {
    let mut resp = Response::new(ControlBody::full(Bytes::from(body)));
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    resp
}

fn auth_err_resp(err: &crate::control::auth::AuthError) -> Response<ControlBody> {
    let mut resp = json_resp(err.status_code(), err.to_json());
    if err.status_code() == StatusCode::UNAUTHORIZED {
        resp.headers_mut()
            .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    }
    resp
}

fn sse_resp(rx: mpsc::Receiver<Bytes>) -> Response<ControlBody> {
    let mut resp = Response::new(ControlBody::stream(rx));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("text/event-stream"));
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    resp
}

/// Build a static asset response for the embedded `SolidJS` UI.
pub fn static_asset_resp(
    content_type: &'static str,
    bytes: &'static [u8],
    _immutable: bool,
) -> Response<ControlBody> {
    let mut resp = Response::new(ControlBody::static_bytes(bytes));
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    if let Ok(etag) =
        HeaderValue::from_str(&format!("\"hallow-{}-{}\"", crate::VERSION, bytes.len()))
    {
        resp.headers_mut().insert(http::header::ETAG, etag);
    }
    resp
}

async fn post_json_fire_and_forget(client: &HallowHttpClient, url: &str, body: String) -> bool {
    let Ok(req) = Request::builder()
        .method(Method::POST)
        .uri(url)
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))
    else {
        return false;
    };
    matches!(
        tokio::time::timeout(Duration::from_secs(5), client.request(req)).await,
        Ok(Ok(r)) if r.status().is_success()
    )
}

async fn proxy_post_json(
    client: &HallowHttpClient,
    url: &str,
    body: Bytes,
) -> Response<ControlBody> {
    let Ok(req) = Request::builder()
        .method(Method::POST)
        .uri(url)
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(body))
    else {
        return json_resp(StatusCode::BAD_GATEWAY, json_error("invalid proxy URL"));
    };
    match tokio::time::timeout(Duration::from_secs(15), client.request(req)).await {
        Ok(Ok(resp)) => {
            let status = resp.status();
            let bytes = resp
                .into_body()
                .collect()
                .await
                .map_or_else(|_| Bytes::new(), http_body_util::Collected::to_bytes);
            json_resp(status, String::from_utf8_lossy(&bytes).into_owned())
        }
        _ => json_resp(
            StatusCode::BAD_GATEWAY,
            json_error("worker proxy request failed"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::auth::{Role, TokenRule};

    fn admin_principal() -> Principal {
        Principal {
            subject: "admin".to_owned(),
            role: Role::Admin,
            groups: vec!["*".to_owned()],
            auth_method: "token".to_owned(),
        }
    }

    struct FailingSource;
    impl WorkerTelemetrySource for FailingSource {
        fn snapshot(&self, v: u64, s: &str, e: &str) -> WorkerHeartbeat {
            WorkerHeartbeat {
                worker_id: "w-bad-sig".to_owned(),
                group: "default".to_owned(),
                applied_version: v,
                applied_sha256: s.to_owned(),
                last_reload_error: e.to_owned(),
                ..Default::default()
            }
        }
        fn apply_policy_bundle(&self, _raw: &str) -> Result<(), String> {
            Err("simulated reload failure".to_owned())
        }
    }

    #[test]
    fn bundle_signing_unified_diff_canary_and_rollback_persist_cleanly() {
        let dir = std::env::temp_dir().join(format!("hallow-fleet-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let cfg = LeaderConfig {
            data_dir: Some(dir.clone()),
            signing_secret: "fleet-hmac-secret".to_owned(),
            ..Default::default()
        };
        let fm = FleetManager::open(&cfg).unwrap();
        let admin = admin_principal();

        fm.create_group(&admin, "prod-us", "Production US cluster")
            .unwrap();
        assert!(fm.create_group(&admin, "prod-us", "dup").is_err());
        assert!(fm.create_group(&admin, "../escape", "bad").is_err());

        // Invalid TOML bundle rejected cleanly
        assert!(
            fm.upload_bundle(
                &admin,
                "prod-us",
                "[arena]\nmax_trace_mem = \"1MiB\"\n",
                "bad"
            )
            .is_err()
        );

        let v1_toml = "[pii]\nenabled = true\ndetect_email = true\n";
        let v2_toml = "[pii]\nenabled = true\ndetect_email = true\ndetect_ssn = true\n";
        let b1 = fm
            .upload_bundle(&admin, "prod-us", v1_toml, "initial pii")
            .unwrap();
        let b2 = fm
            .upload_bundle(&admin, "prod-us", v2_toml, "add ssn")
            .unwrap();
        assert_eq!(b1.version, 1);
        assert_eq!(b2.version, 2);
        assert!(verify_bundle_hmac(
            b"fleet-hmac-secret",
            "prod-us",
            2,
            &b2.sha256,
            v2_toml,
            &b2.signature_hmac
        ));
        assert!(!verify_bundle_hmac(
            b"wrong-secret",
            "prod-us",
            2,
            &b2.sha256,
            v2_toml,
            &b2.signature_hmac
        ));

        let diff = fm.diff_versions("prod-us", 1, 2).unwrap();
        assert!(diff.contains("+detect_ssn = true"));

        // Register 2 workers in prod-us
        let hb_a = WorkerHeartbeat {
            worker_id: "worker-a".to_owned(),
            group: "prod-us".to_owned(),
            hallow_version: crate::VERSION.to_owned(),
            logs_ingested: 1000,
            logs_folded: 900,
            ..Default::default()
        };
        let hb_b = WorkerHeartbeat {
            worker_id: "worker-b".to_owned(),
            group: "prod-us".to_owned(),
            hallow_version: crate::VERSION.to_owned(),
            logs_ingested: 1000,
            logs_folded: 950,
            ..Default::default()
        };
        fm.record_heartbeat(hb_a.clone());
        fm.record_heartbeat(hb_b.clone());
        assert!(fm.overview_json().contains("\"hot_reduction_pct\":92.50"));

        // Deploy v1 to 100%
        fm.deploy_bundle(&admin, "prod-us", 1, 100).unwrap();
        assert_eq!(fm.record_heartbeat(hb_a.clone()).target_version, 1);
        assert_eq!(fm.record_heartbeat(hb_b.clone()).target_version, 1);

        // Deploy v2 at 50% canary -> EXACTLY 1 worker gets v2 (canary), 1 stays on v1!
        fm.deploy_bundle(&admin, "prod-us", 2, 50).unwrap();
        let ra = fm.record_heartbeat(hb_a.clone());
        let rb = fm.record_heartbeat(hb_b.clone());
        assert_ne!(ra.target_version, rb.target_version);
        assert_eq!(ra.target_version + rb.target_version, 3);
        assert!(ra.canary_assigned ^ rb.canary_assigned);

        // 1-click Rollback while canary active aborts canary immediately
        let (active_after_abort, detail) = fm.rollback(&admin, "prod-us").unwrap();
        assert_eq!(active_after_abort, 1);
        assert!(detail.contains("aborted canary v2"));

        // Promote v2 to 100%, then rollback reverts to v1!
        fm.deploy_bundle(&admin, "prod-us", 2, 100).unwrap();
        let (reverted, _) = fm.rollback(&admin, "prod-us").unwrap();
        assert_eq!(reverted, 1);

        // Reopen persisted FleetManager from disk -> groups & bundles preserved!
        let reopened = FleetManager::open(&cfg).unwrap();
        assert!(reopened.get_bundle("prod-us", 2).is_some());
        assert!(reopened.overview_json().contains("\"mode\":\"leader\""));
        assert!(reopened.groups_json().contains("\"prod-us\""));
        assert!(
            reopened
                .group_bundles_json("prod-us")
                .unwrap()
                .contains("detect_ssn")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn volume_cut_counts_rule_drops_and_the_summaries_sent_for_folded_logs() {
        let hb = WorkerHeartbeat {
            worker_id: "w1".into(),
            logs_ingested: 10_904,
            logs_folded: 7_146,
            logs_summaries: 2_680,
            rules_dropped: 5_639,
            ..Default::default()
        };
        let cut = VolumeCut::of(&hb);
        assert_eq!(cut.received, 16_543);
        assert_eq!(cut.received - cut.removed, 6_438);
        assert!((cut.percent() - 61.08).abs() < 0.01);
        assert!(VolumeCut::default().percent().abs() < f64::EPSILON);
        let back = WorkerHeartbeat::from_json(hb.to_json().as_bytes());
        assert!(back.is_ok_and(|b| b.logs_summaries == 2_680 && b.rules_dropped == 5_639));
    }

    #[tokio::test]
    async fn leader_server_and_alerting_webhooks_work_end_to_end() {
        // Local mock alert receiver (Webhook + Slack + PagerDuty)
        let alert_hits = Arc::new(AtomicU64::new(0));
        let hits_clone = Arc::clone(&alert_hits);
        let alert_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let alert_addr = alert_listener.local_addr().unwrap();
        let alert_srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = alert_listener.accept().await else {
                    break;
                };
                let hc = Arc::clone(&hits_clone);
                tokio::spawn(async move {
                    let svc = service_fn(move |_req| {
                        hc.fetch_add(1, Ordering::Relaxed);
                        async move {
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::new()))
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

        let cfg = LeaderConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            auth: AuthConfig {
                tokens: vec![TokenRule {
                    subject: "ops-admin".to_owned(),
                    token: "leader-secret-tok".to_owned(),
                    role: Role::Admin,
                    groups: vec!["*".to_owned()],
                    ..Default::default()
                }],
                ..Default::default()
            },
            alerts: AlertingConfig {
                dlq_alert_threshold: 1,
                failure_alert_threshold: 1,
                webhook_url: format!("http://{alert_addr}/hook"),
                slack_webhook_url: format!("http://{alert_addr}/slack"),
                pagerduty_routing_key: "pd-key-test".to_owned(),
                pagerduty_url: format!("http://{alert_addr}/pd"),
                ..Default::default()
            },
            ..Default::default()
        };
        let leader = start_leader(cfg).await.unwrap();

        // Trigger a worker heartbeat with DLQ & failure counts -> fires Webhook + Slack + PagerDuty!
        leader.fleet.record_heartbeat(WorkerHeartbeat {
            worker_id: "w-alert".to_owned(),
            group: "default".to_owned(),
            dest_dlq_written: 3,
            dest_failures: 2,
            ..Default::default()
        });
        let alerts = leader.fleet.evaluate_alerts().await;
        assert_eq!(alerts.len(), 2);
        // 2 alerts x 3 channels (webhook + slack + pagerduty) = 6 HTTP deliveries!
        assert_eq!(alert_hits.load(Ordering::Relaxed), 6);

        // Verify live HTTP endpoints (401 without token, 200 with Bearer token)
        let client = build_http_client(&ClientTlsConfig::default(), false).unwrap();
        let unauth = client
            .request(
                Request::builder()
                    .uri(format!("http://{}/api/v1/overview", leader.addr))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        let authed = client
            .request(
                Request::builder()
                    .uri(format!("http://{}/api/v1/audit/verify", leader.addr))
                    .header(AUTHORIZATION, "Bearer leader-secret-tok")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(authed.status(), StatusCode::OK);
        let body = authed.into_body().collect().await.unwrap().to_bytes();
        assert!(String::from_utf8_lossy(&body).contains("\"valid\":true"));

        // Verify embedded UI root serves HTML without auth block
        let ui_resp = client
            .request(
                Request::builder()
                    .uri(format!("http://{}/", leader.addr))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ui_resp.status(), StatusCode::OK);

        leader.shutdown().await;
        alert_srv.abort();
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn leader_api_routes_capture_sse_diff_replay_and_config_errors() {
        let dir = std::env::temp_dir().join(format!("hallow-fleet-api-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // LeaderConfig::from_file valid + invalid + missing
        let cfg_path = dir.join("leader.toml");
        fs::write(
            &cfg_path,
            "bind_addr = \"127.0.0.1:0\"\nui_enabled = true\n",
        )
        .unwrap();
        let mut cfg = LeaderConfig::from_file(&cfg_path).unwrap();
        cfg.data_dir = Some(dir.join("state"));
        cfg.signing_secret = "sig-test".to_owned();
        cfg.alerts.stale_worker_after_ms = 0; // force stale worker detection cleanly
        assert!(LeaderConfig::from_file(&dir.join("missing.toml")).is_err());

        // Unified line diff edge cases (deletions + huge fallback)
        let del_diff = unified_line_diff("a", "line1\nline2\nline3\n", "b", "line1\nline3\n");
        assert!(del_diff.contains("-line2"));
        let huge = "x\n".repeat(2100);
        let huge_diff = unified_line_diff("a", &huge, "b", "y\n".repeat(2100).as_str());
        assert!(huge_diff.contains("-x") && huge_diff.contains("+y"));

        let leader = start_leader(cfg).await.unwrap();
        let base = format!("http://{}", leader.addr);
        let client = build_http_client(&ClientTlsConfig::default(), false).unwrap();

        let call = |method: Method, path: &str, body: Option<&str>| {
            let c = client.clone();
            let url = format!("{base}{path}");
            let b = body.map(str::to_owned);
            async move {
                let req = Request::builder()
                    .method(method)
                    .uri(url)
                    .body(Full::new(Bytes::from(b.unwrap_or_default())))
                    .unwrap();
                let resp = c.request(req).await.unwrap();
                let st = resp.status();
                let bytes = resp.into_body().collect().await.unwrap().to_bytes();
                (st, String::from_utf8_lossy(&bytes).into_owned())
            }
        };

        assert_eq!(call(Method::GET, "/healthz", None).await.0, StatusCode::OK);
        assert_eq!(call(Method::GET, "/readyz", None).await.0, StatusCode::OK);
        assert!(
            call(Method::GET, "/api/v1/whoami", None)
                .await
                .1
                .contains("\"mode\":\"leader\"")
        );
        assert!(
            call(Method::GET, "/api/v1/overview", None)
                .await
                .1
                .contains("\"mode\":\"leader\"")
        );
        assert!(
            call(Method::GET, "/api/v1/destinations", None)
                .await
                .1
                .contains("destinations")
        );
        assert!(
            call(Method::GET, "/api/v1/workers", None)
                .await
                .1
                .contains("workers")
        );
        assert!(
            call(Method::GET, "/api/v1/groups", None)
                .await
                .1
                .contains("default")
        );
        assert!(
            call(Method::GET, "/api/v1/groups/default/bundles", None)
                .await
                .1
                .contains("default")
        );
        assert_eq!(
            call(Method::GET, "/api/v1/groups/nope/bundles", None)
                .await
                .0,
            StatusCode::NOT_FOUND
        );

        // Raw TOML upload + invalid bundle + deploy + rollback + missing bundle 404
        assert_eq!(
            call(
                Method::POST,
                "/api/v1/groups/default/bundles",
                Some("[pii]\nenabled = true\n")
            )
            .await
            .0,
            StatusCode::CREATED
        );
        assert_eq!(
            call(
                Method::POST,
                "/api/v1/groups/default/bundles",
                Some("[broken")
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            call(Method::GET, "/api/v1/bundles/default/999", None)
                .await
                .0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            call(Method::POST, "/api/v1/groups/default/rollback", None)
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            call(Method::GET, "/api/v1/groups/default/diff?from=0&to=1", None)
                .await
                .0,
            StatusCode::OK
        );

        // Heartbeat with destinations + alerts evaluate + stale worker
        let hb = WorkerHeartbeat {
            worker_id: "w-stale".to_owned(),
            group: "default".to_owned(),
            hallow_version: crate::VERSION.to_owned(),
            destinations: vec![WorkerDestSnapshot {
                name: "ch".to_owned(),
                kind: "clickhouse".to_owned(),
                endpoint: "http://127.0.0.1:8123".to_owned(),
                resource: "default.hallow_logs".to_owned(),
                compression: "zstd".to_owned(),
                dlq_uri: String::new(),
                events_sent: 10,
                batches_sent: 1,
                bytes_sent: 512,
                failures: 0,
                dlq_written: 0,
                dlq_replayed: 0,
                failovers: 0,
            }],
            ..Default::default()
        };
        assert_eq!(
            call(
                Method::POST,
                "/api/v1/workers/heartbeat",
                Some(&hb.to_json())
            )
            .await
            .0,
            StatusCode::OK
        );
        assert!(
            call(Method::GET, "/api/v1/destinations", None)
                .await
                .1
                .contains("\"ch\"")
        );
        assert_eq!(
            call(Method::POST, "/api/v1/workers/heartbeat", Some("bad"))
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(
            call(Method::POST, "/api/v1/alerts/evaluate", None)
                .await
                .1
                .contains("w-stale")
        );
        assert!(
            call(Method::GET, "/api/v1/alerts", None)
                .await
                .1
                .contains("w-stale")
        );
        assert!(
            call(Method::GET, "/api/v1/audit?limit=20", None)
                .await
                .1
                .contains("entries")
        );

        // Capture control (emit + snapshot + local SSE stream)
        let emit_body = r#"{"always_tap":true,"emit":{"signal":"logs","service":"pay","severity":17,"body":"captured-via-post"}}"#;
        assert!(
            call(Method::POST, "/api/v1/capture", Some(emit_body))
                .await
                .1
                .contains("captured-via-post")
        );
        assert!(
            call(Method::GET, "/api/v1/capture?service=pay", None)
                .await
                .1
                .contains("captured-via-post")
        );
        assert_eq!(
            call(Method::GET, "/api/v1/capture?regex=[bad", None)
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
        let sse_req = Request::builder()
            .method(Method::GET)
            .uri(format!("{base}/api/v1/capture/stream?service=pay"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        let mut sse_resp = client.request(sse_req).await.unwrap();
        assert_eq!(sse_resp.status(), StatusCode::OK);
        let f1 = sse_resp.body_mut().frame().await.unwrap().unwrap();
        assert!(String::from_utf8_lossy(f1.data_ref().unwrap()).contains("connected"));
        let f2 = sse_resp.body_mut().frame().await.unwrap().unwrap();
        assert!(String::from_utf8_lossy(f2.data_ref().unwrap()).contains("captured-via-post"));
        // Emit a real-time event AFTER subscription so live broadcast arm of handle_capture_sse executes!
        leader
            .fleet
            .capture
            .record_event("logs", 2, "pay", 17, "live-broadcast-frame", 20, vec![]);
        let f3 = tokio::time::timeout(Duration::from_secs(3), sse_resp.body_mut().frame())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(String::from_utf8_lossy(f3.data_ref().unwrap()).contains("live-broadcast-frame"));
        drop(sse_resp);
        assert_eq!(
            call(Method::GET, "/api/v1/capture/stream?regex=[bad", None)
                .await
                .0,
            StatusCode::BAD_REQUEST
        );

        // DLQ replay error (no admin_url) + Cold replay empty dir + invalid scheme + 404 unknown route
        assert_eq!(
            call(Method::POST, "/api/v1/dlq/replay", None).await.0,
            StatusCode::BAD_REQUEST
        );
        let empty_lake = dir.join("lake");
        fs::create_dir_all(&empty_lake).unwrap();
        let replay_req = format!(
            r#"{{"source":"file://{}","target":{{"name":"t","kind":"clickhouse","endpoint":"http://127.0.0.1:8123"}}}}"#,
            empty_lake.display()
        );
        assert!(
            call(Method::POST, "/api/v1/replay", Some(&replay_req))
                .await
                .1
                .contains("rows_replayed")
        );
        // Cold search API on Leader (empty lake + bad payload)
        let search_req = format!(r#"{{"source":"file://{}"}}"#, empty_lake.display());
        assert!(
            call(Method::POST, "/api/v1/search", Some(&search_req))
                .await
                .1
                .contains("rows_matched")
        );
        assert_eq!(
            call(Method::POST, "/api/v1/search", Some("not-valid [["))
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
        // OpenTelemetry OpAMP binary protobuf exchange + agents list + malformed error
        assert_eq!(
            call(
                Method::POST,
                "/api/v1/groups/default/deploy",
                Some(r#"{"version":1,"canary_pct":100}"#)
            )
            .await
            .0,
            StatusCode::OK
        );
        let opamp_wire =
            crate::control::opamp::encode_agent_to_server(&crate::control::opamp::AgentToServer {
                instance_uid: b"otelcol-test-001".to_vec(),
                sequence_num: 1,
                capabilities: crate::control::opamp::AGENT_CAP_REPORTS_STATUS
                    | crate::control::opamp::AGENT_CAP_ACCEPTS_REMOTE_CONFIG,
                agent_description: Some(crate::control::opamp::AgentDescription {
                    identifying_attributes: std::collections::BTreeMap::from([
                        ("service.name".to_owned(), "otelcol-contrib".to_owned()),
                        ("service.version".to_owned(), "0.120.0".to_owned()),
                    ]),
                    non_identifying_attributes: std::collections::BTreeMap::from([(
                        "os.type".to_owned(),
                        "linux".to_owned(),
                    )]),
                }),
                health: Some(crate::control::opamp::ComponentHealth {
                    healthy: true,
                    status: "StatusOK".to_owned(),
                    ..Default::default()
                }),
                ..Default::default()
            });
        let opamp_req = Request::builder()
            .method(Method::POST)
            .uri(format!("{base}/v1/opamp"))
            .header(CONTENT_TYPE, "application/x-protobuf")
            .body(Full::new(Bytes::from(opamp_wire)))
            .unwrap();
        let opamp_resp = client.request(opamp_req).await.unwrap();
        assert_eq!(opamp_resp.status(), StatusCode::OK);
        let opamp_bytes = opamp_resp.into_body().collect().await.unwrap().to_bytes();
        let decoded_opamp = crate::control::opamp::decode_server_to_agent(&opamp_bytes).unwrap();
        assert_eq!(decoded_opamp.instance_uid, b"otelcol-test-001");
        assert!(decoded_opamp.remote_config.is_some());
        assert!(
            call(Method::GET, "/api/v1/opamp/agents", None)
                .await
                .1
                .contains("otelcol-contrib")
        );
        assert_eq!(
            call(Method::POST, "/v1/opamp", Some("")).await.0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            call(
                Method::POST,
                "/api/v1/replay",
                Some(r#"{"source":"ftp://bad","target":{"name":"t","kind":"clickhouse","endpoint":"http://127.0.0.1:8123"}}"#)
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
        // Proxy DLQ replay to unreachable worker returns 502 Bad Gateway cleanly
        leader.fleet.record_heartbeat(WorkerHeartbeat {
            worker_id: "w-dead-dlq".to_owned(),
            group: "default".to_owned(),
            admin_url: "http://127.0.0.1:1".to_owned(),
            ..Default::default()
        });
        assert_eq!(
            call(Method::POST, "/api/v1/dlq/replay?worker=w-dead-dlq", None)
                .await
                .0,
            StatusCode::BAD_GATEWAY
        );
        // Worker sync cycle against auth-enforced leader without token handles 401 cleanly
        let st_unauth = Arc::new(WorkerAgentState::default());
        let src_u: Arc<dyn WorkerTelemetrySource> = Arc::new(FailingSource);
        run_worker_sync_cycle(
            &client,
            &format!("http://{}", leader.addr),
            "default",
            None,
            None,
            &src_u,
            &st_unauth,
        )
        .await;
        assert_eq!(
            call(Method::GET, "/nope", None).await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            call(Method::POST, "/api/v1/replay", Some("not-valid-toml [["))
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            call(Method::POST, "/api/v1/preview", Some("not-json"))
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            call(
                Method::POST,
                "/api/v1/preview",
                Some(r#"{"config_toml":"[broken"}"#)
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );

        // Exercise proxy_worker_sse fallback when worker admin_url is unreachable
        leader.fleet.record_heartbeat(WorkerHeartbeat {
            worker_id: "w-dead-admin".to_owned(),
            group: "auto-created-group".to_owned(),
            admin_url: "http://127.0.0.1:1".to_owned(),
            logs_ingested: 200,
            logs_folded: 150,
            ..Default::default()
        });
        assert!(leader.fleet.overview_json().contains("\"workers_stale\":"));
        assert!(leader.fleet.workers_json().contains("\"stale\""));
        assert!(!verify_bundle_hmac(
            b"sig",
            "default",
            1,
            "sha",
            "toml",
            "not-hex!!"
        ));
        assert!(
            leader
                .fleet
                .deploy_bundle(&admin_principal(), "default", 1, 0)
                .is_err()
        );
        assert!(
            leader
                .fleet
                .deploy_bundle(&admin_principal(), "missing-grp", 1, 50)
                .is_err()
        );
        assert!(
            leader
                .fleet
                .deploy_bundle(&admin_principal(), "default", 99, 50)
                .is_err()
        );
        assert!(
            leader
                .fleet
                .rollback(&admin_principal(), "missing-grp")
                .is_err()
        );
        assert!(leader.fleet.diff_versions("missing-grp", 0, 1).is_err());
        assert!(leader.fleet.diff_versions("default", 99, 1).is_err());
        assert!(leader.fleet.diff_versions("default", 0, 99).is_err());
        assert!(
            leader
                .fleet
                .upload_bundle(&admin_principal(), "missing-grp", "", "")
                .is_err()
        );
        assert_eq!(
            call(Method::POST, "/api/v1/groups", Some(r#"{"name":"../bad"}"#))
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            call(
                Method::POST,
                "/api/v1/groups/default/deploy",
                Some(r#"{"version":999,"canary_pct":50}"#)
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            call(
                Method::GET,
                "/api/v1/groups/default/diff?from=0&to=999",
                None
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );

        let fb_req = Request::builder()
            .method(Method::GET)
            .uri(format!("{base}/api/v1/capture/stream?worker=w-dead-admin"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        let mut fb_resp = client.request(fb_req).await.unwrap();
        assert_eq!(fb_resp.status(), StatusCode::OK);
        let fb_frame = tokio::time::timeout(Duration::from_secs(3), fb_resp.body_mut().frame())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(String::from_utf8_lossy(fb_frame.data_ref().unwrap()).contains("fallback"));
        leader
            .fleet
            .capture
            .record_event("logs", 1, "fb-svc", 9, "fallback-event", 14, vec![]);
        let fb_ev = tokio::time::timeout(Duration::from_secs(3), fb_resp.body_mut().frame())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(String::from_utf8_lossy(fb_ev.data_ref().unwrap()).contains("fallback-event"));
        drop(fb_resp);

        // Exercise worker agent against unreachable leader (graceful no-op)
        let unreachable_src: Arc<dyn WorkerTelemetrySource> = Arc::new(FailingSource);
        let st_unreach = Arc::new(WorkerAgentState::default());
        run_worker_sync_cycle(
            &client,
            "http://127.0.0.1:1",
            "default",
            Some("tok"),
            None,
            &unreachable_src,
            &st_unreach,
        )
        .await;
        assert_eq!(st_unreach.applied_version.load(Ordering::Relaxed), 0);

        // Exercise worker agent HMAC mismatch rejection & reload error handling
        leader
            .fleet
            .deploy_bundle(&admin_principal(), "default", 1, 100)
            .unwrap();
        let src_arc: Arc<dyn WorkerTelemetrySource> = Arc::new(FailingSource);
        let st_bad_sig = Arc::new(WorkerAgentState::default());
        run_worker_sync_cycle(
            &client,
            &base,
            "default",
            None,
            Some(b"wrong-signing-secret"),
            &src_arc,
            &st_bad_sig,
        )
        .await;
        assert_eq!(st_bad_sig.reloads_failed.load(Ordering::Relaxed), 1);
        assert!(st_bad_sig.last_error.lock().unwrap().contains("HMAC"));

        run_worker_sync_cycle(
            &client,
            &base,
            "default",
            None,
            Some(b"sig-test"),
            &src_arc,
            &st_bad_sig,
        )
        .await;
        assert_eq!(st_bad_sig.reloads_failed.load(Ordering::Relaxed), 2);
        assert!(
            st_bad_sig
                .last_error
                .lock()
                .unwrap()
                .contains("simulated reload failure")
        );

        // Verify leader auth rejection across protected routes when auth is enforced
        let authed_leader = start_leader(LeaderConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            auth: AuthConfig {
                tokens: vec![TokenRule {
                    subject: "a".to_owned(),
                    token: "only-tok".to_owned(),
                    role: Role::Admin,
                    groups: vec!["*".to_owned()],
                    ..Default::default()
                }],
                ..Default::default()
            },
            ..Default::default()
        })
        .await
        .unwrap();
        let ab = format!("http://{}", authed_leader.addr);
        for (m, p) in [
            (Method::GET, "/api/v1/whoami"),
            (Method::GET, "/api/v1/destinations"),
            (Method::GET, "/api/v1/config"),
            (Method::POST, "/api/v1/config/apply"),
            (Method::GET, "/api/v1/packs"),
            (Method::POST, "/api/v1/packs/preview"),
            (Method::POST, "/api/v1/packs/install"),
            (Method::POST, "/api/v1/connections/test"),
            (Method::GET, "/api/v1/workers"),
            (Method::POST, "/api/v1/workers/heartbeat"),
            (Method::POST, "/api/v1/preview"),
            (Method::GET, "/api/v1/capture"),
            (Method::POST, "/api/v1/capture"),
            (Method::GET, "/api/v1/capture/stream"),
            (Method::GET, "/api/v1/audit"),
            (Method::GET, "/api/v1/alerts"),
            (Method::POST, "/api/v1/alerts/evaluate"),
            (Method::POST, "/api/v1/dlq/replay"),
            (Method::POST, "/api/v1/replay"),
            (Method::GET, "/api/v1/groups/default/bundles"),
            (Method::GET, "/api/v1/groups/default/diff?from=0&to=1"),
            (Method::POST, "/api/v1/groups/default/deploy"),
            (Method::POST, "/api/v1/groups/default/rollback"),
            (Method::GET, "/api/v1/bundles/default/1"),
        ] {
            let req = Request::builder()
                .method(m)
                .uri(format!("{ab}{p}"))
                .body(Full::new(Bytes::new()))
                .unwrap();
            let resp = client.request(req).await.unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::UNAUTHORIZED,
                "route {p} must enforce auth"
            );
        }

        // Test live connection probe (HTTP reachable, TCP reachable, refused, invalid)
        let probe_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let probe_addr = probe_listener.local_addr().unwrap();
        let probe_srv = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
            while let Ok((mut s, _)) = probe_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    let _ = s.read(&mut buf).await;
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                });
            }
        });
        let http_res = call(
            Method::POST,
            "/api/v1/connections/test",
            Some(&format!(
                "{{\"kind\":\"clickhouse\",\"endpoint\":\"http://{probe_addr}/?query=SELECT+1\"}}"
            )),
        )
        .await;
        assert_eq!(http_res.0, StatusCode::OK);
        assert!(http_res.1.contains("\"reachable\":true"));
        assert!(http_res.1.contains("\"status_code\":200"));

        let tcp_res = probe_connection("kafka", &format!("{probe_addr},127.0.0.1:1")).await;
        assert!(tcp_res.reachable);
        assert_eq!(tcp_res.protocol, "tcp");

        probe_srv.abort();

        let bad_res = call(
            Method::POST,
            "/api/v1/connections/test",
            Some("{\"kind\":\"kafka\",\"endpoint\":\"\"}"),
        )
        .await;
        assert_eq!(bad_res.0, StatusCode::BAD_REQUEST);
        assert!(!probe_connection("kafka", "").await.reachable);
        assert!(!probe_connection("clickhouse", "http://").await.reachable);
        assert!(
            !probe_connection("clickhouse", "http://127.0.0.1:1")
                .await
                .reachable
        );
        assert!(
            parse_probe_target("clickhouse", "https://example.com")
                .unwrap()
                .1
                .ends_with(":443")
        );
        assert!(
            parse_probe_target("kafka", "broker.local")
                .unwrap()
                .1
                .ends_with(":9092")
        );
        assert!(
            parse_probe_target("syslog", "tcp://syslog.local")
                .unwrap()
                .1
                .ends_with(":514")
        );
        assert!(
            parse_probe_target("splunk_s2s", "splunk.local")
                .unwrap()
                .1
                .ends_with(":9997")
        );
        assert!(
            parse_probe_target("clickhouse", "ch.local")
                .unwrap()
                .1
                .ends_with(":8123")
        );
        assert_eq!(
            parse_probe_target("otlp_http", "http://[::1]:4318")
                .unwrap()
                .1,
            "[::1]:4318"
        );

        // Exercise HEAD on static assets & healthz + live POST /api/v1/config/apply
        assert_eq!(call(Method::HEAD, "/healthz", None).await.0, StatusCode::OK);
        assert_eq!(call(Method::HEAD, "/readyz", None).await.0, StatusCode::OK);
        assert_eq!(
            call(Method::HEAD, "/assets/hallow-ui.js", None).await.0,
            StatusCode::OK
        );
        assert_eq!(
            call(Method::GET, "/api/v1/config", None).await.0,
            StatusCode::OK
        );
        let apply_res = call(
            Method::POST,
            "/api/v1/config/apply",
            Some(r#"{"group":"default","config_toml":"[pii]\nenabled = true\n","description":"live ui apply","canary_pct":100}"#),
        )
        .await;
        assert_eq!(apply_res.0, StatusCode::OK);
        assert!(apply_res.1.contains("\"applied\":true"));
        assert_eq!(
            call(Method::POST, "/api/v1/config/apply", Some("[broken"))
                .await
                .0,
            StatusCode::BAD_REQUEST
        );

        // Exercise Packs catalog, preview, and install endpoints on Leader
        let packs_res = call(Method::GET, "/api/v1/packs", None).await;
        assert_eq!(packs_res.0, StatusCode::OK);
        assert!(packs_res.1.contains("aws-cloudtrail"));
        let pp_res = call(
            Method::POST,
            "/api/v1/packs/preview",
            Some(r#"{"id":"aws-cloudtrail","cost_per_gb_usd":2.5,"daily_gb":1000}"#),
        )
        .await;
        assert_eq!(pp_res.0, StatusCode::OK);
        assert!(pp_res.1.contains("\"events_dropped\":3"));
        assert_eq!(
            call(
                Method::POST,
                "/api/v1/packs/preview",
                Some(r#"{"id":"missing-pack"}"#),
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
        let install_res = call(
            Method::POST,
            "/api/v1/packs/install",
            Some(r#"{"id":"nginx-envoy-access","group":"default","canary_pct":100}"#),
        )
        .await;
        assert_eq!(install_res.0, StatusCode::OK);
        assert!(install_res.1.contains("\"installed\":true"));
        assert_eq!(
            call(
                Method::POST,
                "/api/v1/packs/install",
                Some(r#"{"id":"missing-pack"}"#),
            )
            .await
            .0,
            StatusCode::NOT_FOUND
        );

        // Exercise GitOps status/sync/push endpoints (disabled -> 400; live GenericHttp -> 200)
        let go_status = call(Method::GET, "/api/v1/gitops/status", None).await;
        assert_eq!(go_status.0, StatusCode::OK);
        assert!(go_status.1.contains("\"state\":\"disabled\""));
        assert_eq!(
            call(
                Method::POST,
                "/api/v1/gitops/sync",
                Some(r#"{"group":"default","force_deploy":true}"#),
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            call(
                Method::POST,
                "/api/v1/gitops/push",
                Some(r#"{"group":"default","version":1,"message":"sync"}"#),
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );

        let go_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let go_addr = go_listener.local_addr().unwrap();
        let go_store = Arc::new(Mutex::new("[pii]\nenabled = true\n".to_owned()));
        let go_store_c = Arc::clone(&go_store);
        let go_srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = go_listener.accept().await else {
                    break;
                };
                let sc = Arc::clone(&go_store_c);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let s = Arc::clone(&sc);
                        async move {
                            if req.method() == Method::PUT {
                                let body = req
                                    .into_body()
                                    .collect()
                                    .await
                                    .map(http_body_util::Collected::to_bytes)
                                    .unwrap_or_default();
                                *s.lock().unwrap() = String::from_utf8_lossy(&body).into_owned();
                                let mut r = Response::new(Full::new(Bytes::new()));
                                *r.status_mut() = StatusCode::OK;
                                r.headers_mut().insert(
                                    http::header::ETAG,
                                    HeaderValue::from_static("etag-pushed"),
                                );
                                return Ok::<_, Infallible>(r);
                            }
                            let cur = s.lock().unwrap().clone();
                            let mut r = Response::new(Full::new(Bytes::from(cur)));
                            r.headers_mut().insert(
                                http::header::ETAG,
                                HeaderValue::from_static("\"etag-v1\""),
                            );
                            Ok(r)
                        }
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        let go_leader = start_leader(LeaderConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            gitops: GitOpsConfig {
                enabled: true,
                provider: "generic_http".to_owned(),
                api_base_url: format!("http://{go_addr}"),
                path_prefix: "groups".to_owned(),
                group: "default".to_owned(),
                auto_deploy: true,
                ..GitOpsConfig::default()
            },
            ..LeaderConfig::default()
        })
        .await
        .unwrap();
        let go_base = format!("http://{}", go_leader.addr);
        let go_sync_req = Request::builder()
            .method(Method::POST)
            .uri(format!("{go_base}/api/v1/gitops/sync"))
            .body(Full::new(Bytes::from_static(
                br#"{"group":"default","force_deploy":true}"#,
            )))
            .unwrap();
        let go_sync_resp = client.request(go_sync_req).await.unwrap();
        assert_eq!(go_sync_resp.status(), StatusCode::OK);
        let go_sync_body =
            String::from_utf8_lossy(&go_sync_resp.into_body().collect().await.unwrap().to_bytes())
                .into_owned();
        assert!(
            go_sync_body.contains("\"state\":\"in_sync\""),
            "{go_sync_body}"
        );
        assert!(go_sync_body.contains("\"active_version\":1"));

        let go_push_req = Request::builder()
            .method(Method::POST)
            .uri(format!("{go_base}/api/v1/gitops/push"))
            .body(Full::new(Bytes::from_static(
                br#"{"group":"default","version":1,"message":"push v1"}"#,
            )))
            .unwrap();
        let go_push_resp = client.request(go_push_req).await.unwrap();
        assert_eq!(go_push_resp.status(), StatusCode::OK);
        let go_push_body =
            String::from_utf8_lossy(&go_push_resp.into_body().collect().await.unwrap().to_bytes())
                .into_owned();
        assert!(go_push_body.contains("\"remote_blob_sha\":\"etag-pushed\""));
        go_leader.shutdown().await;
        go_srv.abort();

        // Test bind collision error on run_leader_until_signal
        let mut sink_out = Vec::new();
        assert!(
            run_leader_until_signal(
                LeaderConfig {
                    bind_addr: authed_leader.addr,
                    ..Default::default()
                },
                &mut sink_out
            )
            .await
            .is_err()
        );

        authed_leader.shutdown().await;
        leader.shutdown().await;
        let _ = fs::remove_dir_all(&dir);
    }

    struct RecordingWorkerSource {
        worker_id: String,
        group: String,
        applied_tomls: Mutex<Vec<String>>,
    }

    impl WorkerTelemetrySource for RecordingWorkerSource {
        fn snapshot(&self, v: u64, sha: &str, err: &str) -> WorkerHeartbeat {
            WorkerHeartbeat {
                worker_id: self.worker_id.clone(),
                group: self.group.clone(),
                hallow_version: crate::VERSION.to_owned(),
                applied_version: v,
                applied_sha256: sha.to_owned(),
                last_reload_error: err.to_owned(),
                ..Default::default()
            }
        }

        fn apply_policy_bundle(&self, raw_toml: &str) -> Result<(), String> {
            HallowConfig::from_toml_str(raw_toml).map_err(|e| e.to_string())?;
            self.applied_tomls.lock().unwrap().push(raw_toml.to_owned());
            Ok(())
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn ha_two_leaders_redirect_307_failover_and_worker_agent_end_to_end() {
        let dir =
            std::env::temp_dir().join(format!("hallow-ha-e2e-{}-graceful", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let store_uri = format!("file://{}", dir.join("shared-ha").display());

        let base_ha = LeaderHaConfig {
            enabled: true,
            store_uri: store_uri.clone(),
            lease_ttl_ms: 1_000,
            renew_interval_ms: 250,
            ..Default::default()
        };

        let cfg1 = LeaderConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            data_dir: Some(dir.join("leader-1")),
            signing_secret: "ha-shared-hmac".to_owned(),
            ha: LeaderHaConfig {
                node_id: "leader-1".to_owned(),
                ..base_ha.clone()
            },
            ..Default::default()
        };
        let cfg2 = LeaderConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            data_dir: Some(dir.join("leader-2")),
            signing_secret: "ha-shared-hmac".to_owned(),
            ha: LeaderHaConfig {
                node_id: "leader-2".to_owned(),
                ..base_ha.clone()
            },
            ..Default::default()
        };

        let l1 = start_leader(cfg1).await.unwrap();
        let l2 = start_leader(cfg2).await.unwrap();

        let (active, standby) = if l1.fleet.ha.as_ref().unwrap().is_active() {
            (l1, l2)
        } else {
            (l2, l1)
        };
        assert!(active.fleet.ha.as_ref().unwrap().is_active());
        assert!(!standby.fleet.ha.as_ref().unwrap().is_active());
        assert_eq!(active.fleet.ha.as_ref().unwrap().snapshot().epoch, 1);

        let active_url = format!("http://{}", active.addr);
        let standby_url = format!("http://{}", standby.addr);
        let client = build_http_client(&ClientTlsConfig::default(), false).unwrap();

        // Healthz, HA status, and /metrics all served locally on both Active and Standby
        for (url, expected_role) in [(&active_url, "active"), (&standby_url, "standby")] {
            let hz = client
                .request(
                    Request::builder()
                        .uri(format!("{url}/healthz"))
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(hz.status(), StatusCode::OK);

            let ha_resp = client
                .request(
                    Request::builder()
                        .uri(format!("{url}/api/v1/ha/status"))
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(ha_resp.status(), StatusCode::OK);
            let ha_body =
                String::from_utf8_lossy(&ha_resp.into_body().collect().await.unwrap().to_bytes())
                    .into_owned();
            assert!(ha_body.contains("\"enabled\":true"), "{ha_body}");
            assert!(
                ha_body.contains(&format!("\"role\":\"{expected_role}\"")),
                "{ha_body}"
            );
            assert!(ha_body.contains("\"epoch\":1"), "{ha_body}");

            let metrics_resp = client
                .request(
                    Request::builder()
                        .uri(format!("{url}/metrics"))
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(metrics_resp.status(), StatusCode::OK);
            let mbody = String::from_utf8_lossy(
                &metrics_resp.into_body().collect().await.unwrap().to_bytes(),
            )
            .into_owned();
            assert!(mbody.contains("hallow_leader_ha_enabled 1"));
        }

        // Mutating request hitting Standby returns 307 with exact Location header to Active!
        let standby_post = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "{standby_url}/api/v1/groups/default/bundles?src=test"
                    ))
                    .body(Full::new(Bytes::from_static(b"[pii]\nenabled = true\n")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(standby_post.status(), StatusCode::TEMPORARY_REDIRECT);
        assert_eq!(
            standby_post
                .headers()
                .get(LOCATION)
                .and_then(|v| v.to_str().ok()),
            Some(format!("{active_url}/api/v1/groups/default/bundles?src=test").as_str())
        );
        let redir_body =
            String::from_utf8_lossy(&standby_post.into_body().collect().await.unwrap().to_bytes())
                .into_owned();
        assert!(
            redir_body.contains("\"error\":\"standby_leader\""),
            "{redir_body}"
        );
        assert!(redir_body.contains(&active_url), "{redir_body}");

        // Upload & deploy bundle v1 on Active leader
        let v1_toml = "[pii]\nenabled = true\ndetect_email = true\n";
        let up_v1 = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("{active_url}/api/v1/groups/default/bundles"))
                    .body(Full::new(Bytes::from(v1_toml)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(up_v1.status(), StatusCode::CREATED);

        let dep_v1 = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("{active_url}/api/v1/groups/default/deploy"))
                    .body(Full::new(Bytes::from_static(
                        br#"{"version":1,"canary_pct":100}"#,
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dep_v1.status(), StatusCode::OK);

        // Start WorkerAgent configured with [standby_url, active_url]:
        // first heartbeat hits Standby -> follows 307 to Active -> pulls & applies v1!
        let worker_src = Arc::new(RecordingWorkerSource {
            worker_id: "ha-worker-1".to_owned(),
            group: "default".to_owned(),
            applied_tomls: Mutex::new(Vec::new()),
        });
        let worker_cfg = WorkerAgentConfig {
            enabled: true,
            leader_url: standby_url.clone(),
            leader_urls: vec![standby_url.clone(), active_url.clone()],
            worker_group: "default".to_owned(),
            worker_id: "ha-worker-1".to_owned(),
            signing_secret: "ha-shared-hmac".to_owned(),
            heartbeat_interval_ms: 150,
            ..Default::default()
        };
        let (worker_shut_tx, worker_shut_rx) = watch::channel(false);
        let (worker_state, worker_task) = spawn_worker_agent(
            &worker_cfg,
            Arc::clone(&worker_src) as Arc<dyn WorkerTelemetrySource>,
            worker_shut_rx,
        )
        .unwrap();

        // Wait for worker to converge onto v1 via 307 redirect
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while worker_state.applied_version.load(Ordering::Acquire) != 1 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "worker failed to receive v1 via 307 redirect"
            );
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        assert_eq!(worker_state.reloads_succeeded.load(Ordering::Relaxed), 1);
        assert_eq!(
            worker_state.active_leader_url.lock().unwrap().as_str(),
            active_url.as_str()
        );

        // Stop Active -> measure Standby promotion latency (< 3s) to epoch=2!
        let failover_started = std::time::Instant::now();
        active.shutdown().await;

        let promo_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while !standby.fleet.ha.as_ref().unwrap().is_active() {
            assert!(
                tokio::time::Instant::now() < promo_deadline,
                "standby failed to promote within 3s"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let failover_ms = failover_started.elapsed().as_millis();
        println!("measured graceful failover latency: {failover_ms}ms");
        assert!(
            failover_ms < 3_000,
            "failover took {failover_ms}ms (expected < 3000ms)"
        );
        assert_eq!(standby.fleet.ha.as_ref().unwrap().snapshot().epoch, 2);

        // Promoted leader immediately serves v1 bundle reloaded from shared object store!
        let fetched_v1 = client
            .request(
                Request::builder()
                    .uri(format!("{standby_url}/api/v1/bundles/default/1"))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(fetched_v1.status(), StatusCode::OK);
        let v1_body =
            String::from_utf8_lossy(&fetched_v1.into_body().collect().await.unwrap().to_bytes())
                .into_owned();
        assert_eq!(v1_body, v1_toml);

        // Promoted leader accepts new mutations (upload + deploy v2)
        let v2_toml = "[pii]\nenabled = true\ndetect_email = true\ndetect_ssn = true\n";
        let up_v2 = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("{standby_url}/api/v1/groups/default/bundles"))
                    .body(Full::new(Bytes::from(v2_toml)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(up_v2.status(), StatusCode::CREATED);

        let dep_v2 = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("{standby_url}/api/v1/groups/default/deploy"))
                    .body(Full::new(Bytes::from_static(
                        br#"{"version":2,"canary_pct":100}"#,
                    )))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dep_v2.status(), StatusCode::OK);

        // WorkerAgent seamlessly fails over from dead Active -> promoted Standby and applies v2!
        let v2_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while worker_state.applied_version.load(Ordering::Acquire) != 2 {
            assert!(
                tokio::time::Instant::now() < v2_deadline,
                "worker failed to failover and apply v2 from promoted leader"
            );
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        assert_eq!(worker_state.reloads_succeeded.load(Ordering::Relaxed), 2);
        assert_eq!(
            worker_state.active_leader_url.lock().unwrap().as_str(),
            standby_url.as_str()
        );

        let _ = worker_shut_tx.send(true);
        let _ = worker_task.await;
        standby.shutdown().await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn ha_ungraceful_crash_ttl_expiry_failover_under_3s_and_503_when_no_leader() {
        let dir = std::env::temp_dir().join(format!("hallow-ha-e2e-{}-crash", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let store_uri = format!("file://{}", dir.join("shared-ha").display());

        let base_ha = LeaderHaConfig {
            enabled: true,
            store_uri,
            lease_ttl_ms: 1_000,
            renew_interval_ms: 250,
            ..Default::default()
        };

        let l1 = start_leader(LeaderConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            ha: LeaderHaConfig {
                node_id: "crash-leader-1".to_owned(),
                ..base_ha.clone()
            },
            ..Default::default()
        })
        .await
        .unwrap();
        let l2 = start_leader(LeaderConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            ha: LeaderHaConfig {
                node_id: "crash-leader-2".to_owned(),
                ..base_ha
            },
            ..Default::default()
        })
        .await
        .unwrap();

        let (active, standby) = if l1.fleet.ha.as_ref().unwrap().is_active() {
            (l1, l2)
        } else {
            (l2, l1)
        };
        let active_url = format!("http://{}", active.addr);
        let standby_url = format!("http://{}", standby.addr);
        let client = build_http_client(&ClientTlsConfig::default(), false).unwrap();

        // Create a group + upload bundle on Active before hard crash
        assert_eq!(
            client
                .request(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!("{active_url}/api/v1/groups"))
                        .body(Full::new(Bytes::from_static(
                            br#"{"name":"crash-grp","description":"survives crash"}"#,
                        )))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::CREATED
        );

        // Hard crash Active WITHOUT calling release_lease() -> Standby must promote after TTL!
        let crash_started = std::time::Instant::now();
        active.crash_without_release().await;

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while !standby.fleet.ha.as_ref().unwrap().is_active() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "standby did not promote within 3s after ungraceful crash"
            );
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        let elapsed_ms = crash_started.elapsed().as_millis();
        println!("measured ungraceful crash TTL-expiry failover latency: {elapsed_ms}ms");
        assert!(
            elapsed_ms < 3_000,
            "crash failover took {elapsed_ms}ms (expected < 3000ms)"
        );
        assert_eq!(standby.fleet.ha.as_ref().unwrap().snapshot().epoch, 2);

        // Verify crash-grp survived into promoted Standby!
        let groups_resp = client
            .request(
                Request::builder()
                    .uri(format!("{standby_url}/api/v1/groups"))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(groups_resp.status(), StatusCode::OK);
        let gbody =
            String::from_utf8_lossy(&groups_resp.into_body().collect().await.unwrap().to_bytes())
                .into_owned();
        assert!(gbody.contains("\"crash-grp\""), "{gbody}");

        // Verify standby_redirect_or_unavailable returns 503 when no active leader URL is known
        let no_leader_ha = HaCoordinator::new(&LeaderHaConfig {
            enabled: true,
            store_uri: format!("file://{}", dir.join("empty-ha").display()),
            node_id: "solo-standby".to_owned(),
            ..Default::default()
        })
        .unwrap();
        let uri: http::Uri = "/api/v1/groups".parse().unwrap();
        let resp_503 = standby_redirect_or_unavailable(&no_leader_ha, &uri);
        assert_eq!(resp_503.status(), StatusCode::SERVICE_UNAVAILABLE);

        standby.shutdown().await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn ha_helm_toml_parsing_and_worker_503_failover() {
        // Verify exact TOML emitted by Helm leader-configmap.yaml parses cleanly into LeaderConfig
        let helm_toml = r#"
[ha]
enabled = true
store_uri = "s3://example/ha"
region = "us-east-1"
endpoint = "http://rustfs.local:9000"
allow_http = false
lease_ttl_ms = 4000
renew_interval_ms = 1000
"#;
        let parsed: LeaderConfig = toml::from_str(helm_toml).unwrap();
        assert!(parsed.ha.enabled);
        assert_eq!(parsed.ha.store_uri, "s3://example/ha");
        assert_eq!(parsed.ha.region, "us-east-1");
        assert_eq!(parsed.ha.endpoint, "http://rustfs.local:9000");
        assert!(!parsed.ha.allow_http);
        assert_eq!(parsed.ha.lease_ttl_ms, 4_000);
        assert_eq!(parsed.ha.renew_interval_ms, 1_000);

        // Verify disabled HA leader still serves /api/v1/ha/status and /metrics cleanly
        let solo = start_leader(LeaderConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            ..Default::default()
        })
        .await
        .unwrap();
        let solo_url = format!("http://{}", solo.addr);
        let client = build_http_client(&ClientTlsConfig::default(), false).unwrap();
        let st_resp = client
            .request(
                Request::builder()
                    .uri(format!("{solo_url}/api/v1/ha/status"))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(st_resp.status(), StatusCode::OK);
        let st_body =
            String::from_utf8_lossy(&st_resp.into_body().collect().await.unwrap().to_bytes())
                .into_owned();
        assert!(st_body.contains("\"enabled\":false"), "{st_body}");
        assert!(st_body.contains("\"role\":\"active\""), "{st_body}");

        // Mock 503 leader first in candidate list -> worker automatically fails over to healthy leader!
        let srv_503_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_503_addr = srv_503_listener.local_addr().unwrap();
        let srv_503 = tokio::spawn(async move {
            while let Ok((stream, _)) = srv_503_listener.accept().await {
                tokio::spawn(async move {
                    let svc = service_fn(|_req: Request<Incoming>| async {
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::SERVICE_UNAVAILABLE)
                                .body(Full::new(Bytes::from_static(
                                    br#"{"error":"no_active_leader"}"#,
                                )))
                                .unwrap(),
                        )
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let admin = admin_principal();
        solo.fleet
            .upload_bundle(&admin, "default", "[pii]\nenabled = true\n", "v1")
            .unwrap();
        solo.fleet.deploy_bundle(&admin, "default", 1, 100).unwrap();

        let src: Arc<dyn WorkerTelemetrySource> = Arc::new(RecordingWorkerSource {
            worker_id: "w-503-failover".to_owned(),
            group: "default".to_owned(),
            applied_tomls: Mutex::new(Vec::new()),
        });
        let st = Arc::new(WorkerAgentState::default());
        let candidates = vec![format!("http://{srv_503_addr}"), solo_url.clone()];
        run_worker_sync_cycle_candidates(&client, &candidates, "default", None, None, &src, &st)
            .await;
        assert_eq!(st.applied_version.load(Ordering::Acquire), 1);
        assert_eq!(
            st.active_leader_url.lock().unwrap().as_str(),
            solo_url.as_str()
        );

        srv_503.abort();
        solo.shutdown().await;
    }

    async fn spawn_mock_search_worker(
        counter: Arc<AtomicU64>,
    ) -> (SocketAddr, watch::Sender<bool>, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shut_tx, mut shut_rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    _ = shut_rx.changed() => break,
                    res = listener.accept() => res,
                };
                let Ok((stream, _)) = accepted else {
                    break;
                };
                let c = Arc::clone(&counter);
                let mut conn_shut = shut_rx.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let c = Arc::clone(&c);
                        async move {
                            if req.method() == Method::POST && req.uri().path() == "/api/v1/search"
                            {
                                c.fetch_add(1, Ordering::Relaxed);
                                let body = req
                                    .into_body()
                                    .collect()
                                    .await
                                    .map(http_body_util::Collected::to_bytes)
                                    .unwrap_or_default();
                                let raw = std::str::from_utf8(&body).unwrap_or("");
                                let mut resp = match crate::search::parse_search_request(raw) {
                                    Ok(parsed) => {
                                        match crate::search::execute_search(&parsed).await {
                                            Ok(rep) => json_resp(StatusCode::OK, rep.to_json()),
                                            Err(msg) => {
                                                json_resp(StatusCode::BAD_REQUEST, json_error(&msg))
                                            }
                                        }
                                    }
                                    Err(msg) => {
                                        json_resp(StatusCode::BAD_REQUEST, json_error(&msg))
                                    }
                                };
                                resp.headers_mut().insert(
                                    http::header::CONNECTION,
                                    HeaderValue::from_static("close"),
                                );
                                return Ok::<_, Infallible>(resp);
                            }
                            Ok(json_resp(StatusCode::NOT_FOUND, json_error("not found")))
                        }
                    });
                    let builder = AutoServerBuilder::new(TokioExecutor::new());
                    let conn = builder.serve_connection(TokioIo::new(stream), svc);
                    tokio::select! {
                        _ = conn_shut.changed() => {}
                        _ = conn => {}
                    }
                });
            }
        });
        (addr, shut_tx, task)
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines, clippy::similar_names)]
    async fn distributed_cold_lake_search_multi_worker_fanout_and_failover() {
        use crate::cold::spawn_cold_tap;
        use crate::config::ColdTapConfig;
        use crate::sources::OtlpLogBatchEncoder;

        let dir =
            std::env::temp_dir().join(format!("hallow-fleet-dist-search-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // Write 6 real Hive-partitioned Zstd Parquet files across 2 services & 3 minutes
        let base_ns: u64 = 1_736_935_200_000_000_000;
        let min_ns: u64 = 60_000_000_000;
        let (tap_handle, tap_worker) = spawn_cold_tap(ColdTapConfig {
            enabled: true,
            destination: format!("file://{}", dir.display()),
            max_rows: 1,
            node_id: "dist-lake".to_owned(),
            ..Default::default()
        })
        .unwrap();

        for i in 0..6u64 {
            let svc: &[u8] = if i % 2 == 0 {
                b"checkout-api"
            } else {
                b"payments-api"
            };
            let mut enc = OtlpLogBatchEncoder::new("dist-test");
            enc.push_record(
                svc,
                base_ns + (i % 3) * min_ns + i * 1_000_000_000,
                17,
                b"ERROR",
                format!("distributed error event #{i}").as_bytes(),
                &[(b"shard", b"cold")],
            );
            let (wire, _) = enc.finish().unwrap();
            assert!(tap_handle.try_enqueue_logs(wire));
        }
        drop(tap_handle);
        tap_worker.await.unwrap();

        // Spin up 2 live mock workers executing real `crate::search::execute_search`
        let w1_hits = Arc::new(AtomicU64::new(0));
        let w2_hits = Arc::new(AtomicU64::new(0));
        let (w1_addr, w1_shut, w1_task) = spawn_mock_search_worker(Arc::clone(&w1_hits)).await;
        let (w2_addr, w2_shut, w2_task) = spawn_mock_search_worker(Arc::clone(&w2_hits)).await;

        let leader = start_leader(LeaderConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            ..Default::default()
        })
        .await
        .unwrap();
        let base_url = format!("http://{}", leader.addr);
        let client = build_http_client(&ClientTlsConfig::default(), false).unwrap();

        // 0. Before any workers register, distributed=true seamlessly falls back locally
        let query_str = "| stats count() by service | timechart span=1m count()";
        let req_payload = crate::search::SearchRequest {
            source: format!("file://{}", dir.display()),
            signal: "logs".to_owned(),
            query: query_str.to_owned(),
            distributed: true,
            ..Default::default()
        };
        let fallback_resp = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("{base_url}/api/v1/search"))
                    .body(Full::new(Bytes::from(req_payload.to_json())))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(fallback_resp.status(), StatusCode::OK);
        let fallback_bytes = fallback_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        let fallback_rep = crate::search::SearchReport::from_json(&fallback_bytes).unwrap();
        assert!(!fallback_rep.distributed);
        assert_eq!(fallback_rep.workers_queried, 0);
        assert_eq!(fallback_rep.rows_matched, 6);
        assert_eq!(fallback_rep.files_scanned, 6);

        // 1. Register both live workers via heartbeats with their admin_url
        for (wid, waddr) in [("worker-1", w1_addr), ("worker-2", w2_addr)] {
            let hb = WorkerHeartbeat {
                worker_id: wid.to_owned(),
                group: "default".to_owned(),
                hallow_version: crate::VERSION.to_owned(),
                admin_url: format!("http://{waddr}"),
                ..Default::default()
            };
            let hb_resp = client
                .request(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!("{base_url}/api/v1/workers/heartbeat"))
                        .body(Full::new(Bytes::from(hb.to_json())))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(hb_resp.status(), StatusCode::OK);
        }

        // 2. Distributed fan-out across both healthy workers!
        let dist_resp = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("{base_url}/api/v1/search"))
                    .body(Full::new(Bytes::from(req_payload.to_json())))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dist_resp.status(), StatusCode::OK);
        let dist_bytes = dist_resp.into_body().collect().await.unwrap().to_bytes();
        let dist_rep = crate::search::SearchReport::from_json(&dist_bytes).unwrap();
        assert!(dist_rep.distributed);
        assert_eq!(dist_rep.workers_queried, 2);
        assert_eq!(dist_rep.rows_matched, 6);
        assert_eq!(dist_rep.files_scanned, 6);
        assert_eq!(dist_rep.stats_rows, fallback_rep.stats_rows);
        assert_eq!(dist_rep.timeline, fallback_rep.timeline);
        assert_eq!(w1_hits.load(Ordering::Relaxed), 1);
        assert_eq!(w2_hits.load(Ordering::Relaxed), 1);

        // 3. Empty matched files short-circuits cleanly with distributed=true, workers_queried=0
        let empty_req = crate::search::SearchRequest {
            from_ns: Some(base_ns + 86_400_000_000_000 * 30),
            ..req_payload.clone()
        };
        let empty_resp = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("{base_url}/api/v1/search"))
                    .body(Full::new(Bytes::from(empty_req.to_json())))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(empty_resp.status(), StatusCode::OK);
        let empty_bytes = empty_resp.into_body().collect().await.unwrap().to_bytes();
        let empty_rep = crate::search::SearchReport::from_json(&empty_bytes).unwrap();
        assert!(empty_rep.distributed);
        assert_eq!(empty_rep.workers_queried, 0);
        assert_eq!(empty_rep.rows_matched, 0);
        assert!(empty_rep.files_pruned >= 1);

        // 4. Non-200 worker error failover + unreachable worker failover -> ZERO rows lost!
        let err_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let err_addr = err_listener.local_addr().unwrap();
        let err_task = tokio::spawn(async move {
            while let Ok((stream, _)) = err_listener.accept().await {
                tokio::spawn(async move {
                    let svc = service_fn(|_req: Request<Incoming>| async {
                        let mut r = json_resp(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            json_error("simulated worker error"),
                        );
                        r.headers_mut()
                            .insert(http::header::CONNECTION, HeaderValue::from_static("close"));
                        Ok::<_, Infallible>(r)
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        let hb_err = WorkerHeartbeat {
            worker_id: "worker-3".to_owned(),
            group: "default".to_owned(),
            hallow_version: crate::VERSION.to_owned(),
            admin_url: format!("http://{err_addr}"),
            ..Default::default()
        };
        assert_eq!(
            client
                .request(
                    Request::builder()
                        .method(Method::POST)
                        .uri(format!("{base_url}/api/v1/workers/heartbeat"))
                        .body(Full::new(Bytes::from(hb_err.to_json())))
                        .unwrap(),
                )
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );

        // Shut down worker-2 completely while worker-3 returns HTTP 500 -> only worker-1 succeeds remotely!
        let _ = w2_shut.send(true);
        let _ = w2_task.await;

        let failover_resp = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("{base_url}/api/v1/search"))
                    .body(Full::new(Bytes::from(req_payload.to_json())))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(failover_resp.status(), StatusCode::OK);
        let failover_bytes = failover_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        let failover_rep = crate::search::SearchReport::from_json(&failover_bytes).unwrap();
        assert!(failover_rep.distributed);
        assert_eq!(failover_rep.workers_queried, 1);
        assert_eq!(failover_rep.rows_matched, 6);
        assert_eq!(failover_rep.files_scanned, 6);
        assert_eq!(failover_rep.stats_rows, fallback_rep.stats_rows);
        assert_eq!(failover_rep.timeline, fallback_rep.timeline);
        assert_eq!(w1_hits.load(Ordering::Relaxed), 2);

        err_task.abort();
        let _ = w1_shut.send(true);
        let _ = w1_task.await;
        leader.shutdown().await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn leader_pipeline_test_api_runs_inline_and_active_bundle_suites() {
        let leader = start_leader(LeaderConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            ..Default::default()
        })
        .await
        .unwrap();
        let base_url = format!("http://{}", leader.addr);
        let client = build_http_client(&ClientTlsConfig::default(), false).unwrap();

        // 1. Inline config_toml with passing + failing cases returns 200 with structured report
        let inline_payload = r#"{"config_toml":"[pii]\nenabled = true\ndefault_action = \"mask\"\nmask_keep_last = 4\n","suite_toml":"[[tests]]\nname = \"mask_ok\"\n[tests.input]\nservice = \"api\"\nbody = \"email=bob@example.com\"\n[tests.expect]\nbody_not_contains = [\"bob@example.com\"]\npii_redactions_min = 1\n\n[[tests]]\nname = \"expect_fail\"\n[tests.input]\nservice = \"api\"\nbody = \"ok\"\n[tests.expect]\ndropped = true\n"}"#;
        let resp = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("{base_url}/api/v1/test"))
                    .body(Full::new(Bytes::from(inline_payload)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = String::from_utf8(
            resp.into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(body.contains("\"total\":2"), "{body}");
        assert!(body.contains("\"passed\":1"), "{body}");
        assert!(body.contains("\"failed\":1"), "{body}");
        assert!(body.contains("\"all_passed\":false"), "{body}");

        // 2. Fallback to default group active bundle (none yet -> HallowConfig::default())
        let fallback_payload = r#"{"group":"default","suite_toml":"[[tests]]\nname = \"passthrough\"\n[tests.input]\nservice = \"svc\"\nbody = \"hello\"\n[tests.expect]\nbody_equals = \"hello\"\n"}"#;
        let fb_resp = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("{base_url}/api/v1/test"))
                    .body(Full::new(Bytes::from(fallback_payload)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(fb_resp.status(), StatusCode::OK);
        let fb_body = String::from_utf8(
            fb_resp
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(fb_body.contains("\"all_passed\":true"), "{fb_body}");

        // 3. Missing suite_toml -> 400 Bad Request
        let bad_resp = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("{base_url}/api/v1/test"))
                    .body(Full::new(Bytes::from("{}")))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);

        leader.shutdown().await;
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn leader_saved_lake_queries_crud_and_disk_persistence() {
        let dir = std::env::temp_dir().join(format!(
            "hallow-saved-queries-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let leader = start_leader(LeaderConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            data_dir: Some(dir.clone()),
            ..Default::default()
        })
        .await
        .unwrap();
        let base_url = format!("http://{}", leader.addr);
        let client = build_http_client(&ClientTlsConfig::default(), false).unwrap();

        // 1. Initial GET returns empty list
        let init = client
            .request(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("{base_url}/api/v1/search/saved"))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(init.status(), StatusCode::OK);
        let init_body = String::from_utf8(
            init.into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert_eq!(init_body, "{\"queries\":[]}");

        // 2. POST creates a saved query and persists to saved_queries.json
        let create_payload = r#"{"id":"err-spike","name":"Checkout Error Spike","query":"| stats count() by service | timechart span=1m count()","source":"s3://lake/hallow","signal":"logs","distributed":true}"#;
        let created = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("{base_url}/api/v1/search/saved"))
                    .body(Full::new(Bytes::from(create_payload)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(created.status(), StatusCode::CREATED);
        let created_body = String::from_utf8(
            created
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(
            created_body.contains("\"id\":\"err-spike\""),
            "{created_body}"
        );
        assert!(
            created_body.contains("\"distributed\":true"),
            "{created_body}"
        );
        assert!(dir.join("saved_queries.json").exists());

        // 3. Reloading a new SavedQueryStore from disk restores the persisted query
        let reloaded = SavedQueryStore::open(Some(dir.join("saved_queries.json"))).unwrap();
        assert!(reloaded.list_json().contains("Checkout Error Spike"));

        // 4. Invalid signal & empty name rejected with 400
        let bad = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("{base_url}/api/v1/search/saved"))
                    .body(Full::new(Bytes::from(r#"{"name":"Bad","signal":"bogus"}"#)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST);

        // 5. DELETE missing returns 404; DELETE existing returns 200 and empties store
        let del_miss = client
            .request(
                Request::builder()
                    .method(Method::DELETE)
                    .uri(format!("{base_url}/api/v1/search/saved?id=does-not-exist"))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del_miss.status(), StatusCode::NOT_FOUND);

        let del_ok = client
            .request(
                Request::builder()
                    .method(Method::DELETE)
                    .uri(format!("{base_url}/api/v1/search/saved?id=err-spike"))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del_ok.status(), StatusCode::OK);
        let del_body = String::from_utf8(
            del_ok
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert_eq!(del_body, "{\"queries\":[]}");

        // Direct query param decoding check
        assert_eq!(
            extract_query_param(Some("a=1&id=my%20query+1"), "id").as_deref(),
            Some("my query 1")
        );

        leader.shutdown().await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn leader_cold_alerts_crud_evaluate_and_persistence_end_to_end() {
        let dir = std::env::temp_dir().join(format!(
            "hallow-cold-alerts-http-{}-{}",
            std::process::id(),
            unix_now_ns()
        ));
        let lake_dir = dir.join("lake");
        fs::create_dir_all(&lake_dir).unwrap();

        // Seed 3 real ERROR logs into Parquet cold lake
        let mut enc = crate::sources::OtlpLogBatchEncoder::new("checkout-api");
        let seed_ns = unix_now_ns();
        for i in 0..3u64 {
            enc.push_record(
                b"checkout-api",
                seed_ns.saturating_sub(5_000_000_000) + i * 1_000_000,
                17,
                b"ERROR",
                b"payment gateway timeout",
                &[],
            );
        }
        let (otlp_bytes, _) = enc.finish().unwrap();
        let tap_cfg = crate::config::ColdTapConfig {
            enabled: true,
            destination: format!("file://{}", lake_dir.display()),
            max_rows: 1,
            node_id: "fleet-alert-e2e".to_owned(),
            ..Default::default()
        };
        let (handle, worker) = crate::cold::spawn_cold_tap(tap_cfg).unwrap();
        assert!(handle.try_enqueue_logs(otlp_bytes));
        drop(handle);
        worker.await.unwrap();

        // Spin up a real loopback webhook receiver
        let wh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let wh_addr = wh_listener.local_addr().unwrap();
        let wh_received = Arc::new(Mutex::new(Vec::<String>::new()));
        let wh_received_bg = Arc::clone(&wh_received);
        let wh_task = tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((stream, _)) = wh_listener.accept().await else {
                    break;
                };
                let rec = Arc::clone(&wh_received_bg);
                tokio::spawn(async move {
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(
                            TokioIo::new(stream),
                            service_fn(move |req: Request<Incoming>| {
                                let rec = Arc::clone(&rec);
                                async move {
                                    let body = req.into_body().collect().await.unwrap().to_bytes();
                                    rec.lock()
                                        .unwrap()
                                        .push(String::from_utf8_lossy(&body).into_owned());
                                    Ok::<_, Infallible>(
                                        Response::builder()
                                            .status(StatusCode::OK)
                                            .body(Full::new(Bytes::from_static(b"ok")))
                                            .unwrap(),
                                    )
                                }
                            }),
                        )
                        .await;
                });
            }
        });

        let cfg = LeaderConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            data_dir: Some(dir.clone()),
            signing_secret: "secret".to_owned(),
            ..Default::default()
        };
        let leader = start_leader(cfg).await.unwrap();
        let base_url = format!("http://{}", leader.addr);
        let client = build_http_client(&ClientTlsConfig::default(), false).unwrap();

        // 1. Initial GET returns empty alerts
        let init = client
            .request(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("{base_url}/api/v1/search/alerts"))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(init.status(), StatusCode::OK);
        let init_body = String::from_utf8(
            init.into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert_eq!(init_body, "{\"alerts\":[]}");

        // 2. POST creates a cold alert rule pointing at local Parquet + webhook
        let create_payload = format!(
            "{{\"id\":\"checkout-err\",\"name\":\"Checkout Errors\",\"source\":\"file://{}\",\"signal\":\"logs\",\"query\":\"service=checkout-api | stats count() by service\",\"lookback_secs\":300,\"interval_secs\":60,\"condition_op\":\"gte\",\"threshold\":3,\"notify_kind\":\"webhook\",\"notify_url\":\"http://{wh_addr}/alert\",\"notify_token\":\"top-secret-tok\",\"cooldown_secs\":300,\"enabled\":true}}",
            lake_dir.display()
        );
        let created = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("{base_url}/api/v1/search/alerts"))
                    .body(Full::new(Bytes::from(create_payload)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(created.status(), StatusCode::CREATED);
        let created_body = String::from_utf8(
            created
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(created_body.contains("Checkout Errors"), "{created_body}");
        assert!(!created_body.contains("top-secret-tok"), "{created_body}");
        assert!(dir.join("cold_alerts.json").exists());

        // 3. Invalid POST rejected with 400
        let bad = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("{base_url}/api/v1/search/alerts"))
                    .body(Full::new(Bytes::from(r#"{"name":"Bad","source":""}"#)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST);

        // 4. POST /api/v1/search/alerts/evaluate fires rule & delivers real webhook
        let eval_resp = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!(
                        "{base_url}/api/v1/search/alerts/evaluate?id=checkout-err"
                    ))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(eval_resp.status(), StatusCode::OK);
        let eval_body = String::from_utf8(
            eval_resp
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(eval_body.contains("\"status\":\"firing\""), "{eval_body}");
        assert!(eval_body.contains("\"notified\":true"), "{eval_body}");
        assert!(!wh_received.lock().unwrap().is_empty());

        // 5. Missing evaluate ID returns 404
        let eval_miss = client
            .request(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("{base_url}/api/v1/search/alerts/evaluate?id=nope"))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(eval_miss.status(), StatusCode::NOT_FOUND);

        // 6. Scheduler pass + Prometheus metrics check
        leader.fleet.evaluate_due_cold_alerts().await;
        let prom = leader.fleet.metrics_prometheus();
        assert!(
            prom.contains("hallow_cold_alerts_evaluations_total"),
            "{prom}"
        );

        // 7. DELETE missing returns 404; DELETE existing returns 200
        let del_miss = client
            .request(
                Request::builder()
                    .method(Method::DELETE)
                    .uri(format!("{base_url}/api/v1/search/alerts?id=missing"))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del_miss.status(), StatusCode::NOT_FOUND);

        let del_ok = client
            .request(
                Request::builder()
                    .method(Method::DELETE)
                    .uri(format!("{base_url}/api/v1/search/alerts?id=checkout-err"))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(del_ok.status(), StatusCode::OK);
        let del_body = String::from_utf8(
            del_ok
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert_eq!(del_body, "{\"alerts\":[]}");

        wh_task.abort();
        leader.shutdown().await;
        let _ = fs::remove_dir_all(&dir);
    }
}
