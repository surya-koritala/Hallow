//! Worker side of a fleet: heartbeats to the leader, signed policy bundles and
//! hot reload, with failover between leaders.

use crate::control::{ControlPlaneConfig, hex_decode, hex_encode};
use crate::destinations::push_json_str;
use crate::sources::mini_json;
use crate::tls::{HallowHttpClient, build_http_client, read_body};
use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_TYPE, LOCATION};
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use ring::{digest, hmac};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::watch;
use tokio::task::JoinHandle;

const MAX_ANSWER_BYTES: usize = 32 * 1024 * 1024;
const ANSWER_TIMEOUT: Duration = Duration::from_secs(15);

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

    #[cfg(feature = "enterprise")]
    pub(crate) fn from_json(raw: &[u8]) -> Result<Self, String> {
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

    pub(crate) fn from_json(raw: &[u8]) -> Option<Self> {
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

#[cfg(all(test, feature = "enterprise"))]
pub(crate) async fn run_worker_sync_cycle(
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
pub(crate) async fn run_worker_sync_cycle_candidates(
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

pub(crate) fn parse_u64_slice(raw: &[u8]) -> u64 {
    std::str::from_utf8(raw)
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
}
