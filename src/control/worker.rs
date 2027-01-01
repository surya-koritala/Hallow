//! Worker side of a fleet: heartbeats to the leader, signed policy bundles and
//! hot reload, with failover between leaders.

use crate::agents::AgentsReport;
use crate::config::{ColdTapConfig, LogLevel, can_write_to, state_dir};
use crate::control::savings::SavingsReport;
use crate::control::secrets::save_private;
use crate::control::upgrade::{SIGNATURE_FILE, UpgradeReport, Upgrader, archive_file};
use crate::control::{ControlPlaneConfig, hex_decode, hex_encode};
use crate::destinations::push_json_str;
use crate::log_types::LogTypesReport;
use crate::obslog::log_event;
use crate::patterns::PatternsReport;
use crate::pii::PiiByKind;
use crate::tls::{HallowHttpClient, build_http_client, read_body};
use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_TYPE, LOCATION};
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use ring::{digest, hmac};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// How often the leader hears what agents did and which logs come most.
const DETAILS_EVERY_MS: u64 = 10_000;
const MAX_ANSWER_BYTES: usize = 32 * 1024 * 1024;
const ANSWER_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_RELEASE_BYTES: usize = 256 * 1024 * 1024;
const RELEASE_TIMEOUT: Duration = Duration::from_mins(10);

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

/// The last settings from a leader, for a start while it does not answer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeptSettings {
    /// The addresses of the leader that they came from.
    #[serde(default)]
    pub leaders: Vec<String>,
    pub group: String,
    pub version: u64,
    pub sha256: String,
    pub signature: String,
    pub config_toml: String,
}

impl KeptSettings {
    fn path() -> PathBuf {
        state_dir().join("leader_settings.json")
    }

    /// Those of its leader for the group that this machine is in, if nobody changed them since.
    pub(crate) fn read(cfg: &ControlPlaneConfig) -> Option<Self> {
        if !cfg.enabled {
            return None;
        }
        let raw = std::fs::read(Self::path()).ok()?;
        let kept: Self = serde_json::from_slice(&raw).ok()?;
        let (text, sha256) = (kept.config_toml.as_str(), kept.sha256.as_str());
        let is_signed = cfg.resolve_signing_secret().is_none_or(|secret| {
            let secret = secret.as_bytes();
            verify_bundle_hmac(
                secret,
                &kept.group,
                kept.version,
                sha256,
                text,
                &kept.signature,
            )
        });
        let is_whole = is_signed && compute_bundle_sha256(text) == sha256;
        let leaders = cfg.candidate_leader_urls();
        let is_ours = kept.group == cfg.worker_group
            && kept.leaders.iter().any(|leader| leaders.contains(leader));
        (is_whole && is_ours).then_some(kept)
    }

    /// Tokens of destinations can be in them, so only the user that runs Hallow can read them.
    pub(crate) fn write(&self) {
        let raw = serde_json::to_vec(self).unwrap_or_default();
        if can_write_to(&state_dir())
            && let Err(error) = save_private(&Self::path(), &raw)
        {
            log_event(
                LogLevel::Warn,
                "leader_settings_not_kept",
                &[("error", &error)],
            );
        }
    }

    pub(crate) fn forget() {
        let _ = std::fs::remove_file(Self::path());
    }
}

/// Per-destination telemetry summary reported by a worker in its heartbeat.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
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
    /// How long nothing has got through, in ms. `0` while it works.
    pub failing_ms: u64,
    /// What went wrong last.
    pub problem: String,
    /// Logs and spans that it refused for good.
    pub refused: u64,
    /// Logs and spans that were lost on the way.
    pub dropped: u64,
    /// Logs that it did not get, because they are like others before them.
    pub held_back: u64,
}

/// Heartbeat payload sent periodically from a Worker Agent to the Leader.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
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
    /// Logs that went to the archive alone, because they are like others before them.
    pub logs_folded: u64,
    /// Summary records sent in place of folded logs (`0` from workers older than v0.28).
    pub logs_summaries: u64,
    /// Logs dropped by pipeline rules before they reach the folder and `logs_ingested`.
    pub rules_dropped: u64,
    /// Logs and spans that no route takes to a destination.
    pub unrouted: u64,
    pub traces_dropped: u64,
    pub pii_redactions: u64,
    pub pii_by_kind: PiiByKind,
    pub dest_events_sent: u64,
    pub dest_failures: u64,
    pub dest_dlq_written: u64,
    pub cpu_shards: u64,
    pub destinations: Vec<WorkerDestSnapshot>,
    /// Where this machine stores full copies of its logs, for searching from the leader.
    pub archive: Option<ArchivePlace>,
    /// Parts of the settings that this machine's own file has, such as `pii`.
    pub own_parts: Vec<String>,
    /// It is being stopped, so its silence after this is no surprise.
    pub stopping: bool,
    /// It runs in Kubernetes, where a new one with another name takes its place.
    pub in_kubernetes: bool,
    /// From a machine older than v0.29, which does not say what is wrong.
    #[serde(default = "yes")]
    pub is_old: bool,
    pub upgrade: UpgradeReport,
    /// What agents did since the start. Not in every report.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agents: Option<AgentsReport>,
    /// The kinds of logs that come most. Not in every report.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub patterns: Option<PatternsReport>,
    /// The types of logs that were found. Not in every report.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_types: Option<LogTypesReport>,
    /// What the destinations got of what came in. Not in every report.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub savings: Option<SavingsReport>,
}

const fn yes() -> bool {
    true
}

/// A folder with stored logs, and how to reach it.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ArchivePlace {
    /// `file://`, `s3://`, `gs://` or `az://` address.
    pub source: String,
    pub region: String,
    pub endpoint: String,
    pub allow_http: bool,
    /// Everything that comes in is stored, also after a crash or an outage.
    pub keeps_all: bool,
}

impl ArchivePlace {
    /// The folder that `[cold_tap]` writes to, when it is on.
    pub fn of(tap: &ColdTapConfig) -> Option<Self> {
        tap.enabled.then(|| Self {
            source: tap.destination.clone(),
            region: tap.region.clone(),
            endpoint: tap.endpoint.clone(),
            allow_http: tap.allow_http,
            keeps_all: tap.keeps_all(),
        })
    }

    /// Append the fields as JSON, without braces.
    pub fn write_json_fields(&self, out: &mut String) {
        out.push_str("\"source\":");
        push_json_str(out, &self.source);
        out.push_str(",\"region\":");
        push_json_str(out, &self.region);
        out.push_str(",\"endpoint\":");
        push_json_str(out, &self.endpoint);
        let _ = write!(out, ",\"allow_http\":{}", self.allow_http);
    }
}

/// Records received and records removed (rules, routes, only new logs, trace sampling), so a console can show the cut that destinations really see.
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
                .saturating_add(hb.rules_dropped)
                .saturating_add(hb.unrouted),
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
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    #[cfg(feature = "enterprise")]
    pub(crate) fn from_json(raw: &[u8]) -> Result<Self, String> {
        let mut hb: Self =
            serde_json::from_slice(raw).map_err(|e| format!("this is not a heartbeat: {e}"))?;
        if hb.worker_id.trim().is_empty() {
            return Err("a heartbeat needs a worker_id".to_owned());
        }
        if hb.group.trim().is_empty() {
            "default".clone_into(&mut hb.group);
        }
        hb.destinations.retain(|dest| !dest.name.is_empty());
        Ok(hb)
    }
}

/// Leader's directive returned to a worker on every heartbeat.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HeartbeatReply {
    pub target_version: u64,
    pub target_sha256: String,
    pub canary_assigned: bool,
    /// The version of Hallow to change to now, or nothing.
    pub upgrade_to: String,
}

/// Live telemetry snapshot provider injected into the Worker Agent by `RunningServer`.
pub trait WorkerTelemetrySource: Send + Sync + 'static {
    fn snapshot(&self, applied_version: u64, applied_sha: &str, last_err: &str) -> WorkerHeartbeat;
    /// Apply a verified TOML policy bundle live without dropping active traffic.
    ///
    /// # Errors
    /// Returns an error string if TOML validation or live reload fails.
    fn apply_policy_bundle(&self, raw_toml: &str) -> Result<(), String>;
    /// Keep these settings, which work, for the next start.
    fn keep(&self, _settings: KeptSettings) {}
    /// The version and the hash of the settings that it started with.
    fn kept(&self) -> Option<(u64, String)> {
        None
    }
    /// What agents did since the start.
    fn agents(&self) -> Option<AgentsReport> {
        None
    }
    /// The kinds of logs that come most.
    fn patterns(&self) -> Option<PatternsReport> {
        None
    }
    /// The types of logs that were found.
    fn log_types(&self) -> Option<LogTypesReport> {
        None
    }
    /// What the destinations got of what came in.
    fn savings(&self) -> Option<SavingsReport> {
        None
    }
    /// Changes the version of this machine when the leader says so.
    fn upgrader(&self) -> Option<&Arc<Upgrader>> {
        None
    }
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
    /// When the leader last heard what is not in every report.
    details_told_ms: AtomicU64,
    /// What went wrong when this machine last talked to the leader. `None` before the first try.
    contact: Mutex<Option<String>>,
}

impl WorkerAgentState {
    /// The leader that answered last, or nothing before the first answer.
    pub(crate) fn leader(&self) -> String {
        self.active_leader_url
            .lock()
            .map(|url| url.clone())
            .unwrap_or_default()
    }

    /// Resolves when another leader than this one answers.
    pub(crate) async fn leaves(&self, leader: &str) {
        while self.leader() == leader {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    /// Log when the leader starts or stops answering. An empty text means that it answers.
    fn note_contact(&self, leader: &str, problem: &str) {
        let Ok(mut contact) = self.contact.lock() else {
            return;
        };
        if contact.as_deref() == Some(problem) {
            return;
        }
        *contact = Some(problem.to_owned());
        drop(contact);
        let leader = ("leader", leader);
        if problem.is_empty() {
            log_event(LogLevel::Info, "leader_connected", &[leader]);
        } else {
            log_event(
                LogLevel::Warn,
                "leader_failed",
                &[leader, ("error", problem)],
            );
        }
    }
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
    let (version, sha256) = source.kept().unwrap_or_default();
    let state = Arc::new(WorkerAgentState {
        applied_version: version.into(),
        last_sha256: sha256.into(),
        ..WorkerAgentState::default()
    });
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
        let mut last = source.snapshot(agent_state.applied_version.load(Ordering::Acquire), "", "");
        last.stopping = true;
        last.agents = source.agents();
        last.patterns = source.patterns();
        last.log_types = source.log_types();
        last.savings = source.savings();
        let leader = agent_state.leader();
        let goodbye = worker_post_json(
            &client,
            &leader_candidates,
            (!leader.is_empty()).then_some(leader.as_str()),
            "/api/v1/workers/heartbeat",
            last.to_json(),
            auth_token.as_deref(),
        );
        let _ = tokio::time::timeout(GOODBYE_TIMEOUT, goodbye).await;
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
/// How long a machine that stops waits for the leader to hear so.
const GOODBYE_TIMEOUT: Duration = Duration::from_secs(1);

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
    let mut hb = source.snapshot(cur_ver, &cur_sha, &cur_err);
    // This can be long, so it is not in every report.
    let now_ms = crate::sources::unix_now_ns() / 1_000_000;
    let told_ms = state.details_told_ms.load(Ordering::Relaxed);
    let has_details = now_ms.abs_diff(told_ms) >= DETAILS_EVERY_MS;
    if has_details {
        hb.agents = source.agents();
        hb.patterns = source.patterns();
        hb.log_types = source.log_types();
        hb.savings = source.savings();
    }

    let answer = worker_post_json(
        client,
        leader_candidates,
        (!preferred.is_empty()).then_some(preferred.as_str()),
        "/api/v1/workers/heartbeat",
        hb.to_json(),
        auth_token,
    )
    .await;
    if let Some(upgrader) = source.upgrader() {
        let accepted = |(resp, _): &(Response<Incoming>, String)| resp.status().is_success();
        upgrader.note_leader(answer.as_ref().is_some_and(accepted));
    }
    let Some((resp, resolved_base)) = answer else {
        state.note_contact(&leader_candidates.join(", "), "no answer");
        return;
    };
    let status = resp.status();
    if !status.is_success() {
        let problem = if matches!(status.as_u16(), 401 | 403) {
            format!(
                "it refuses the key of this machine ({status}). Make a machine key in the console \
                 of the leader and set it as control_plane.auth_token"
            )
        } else {
            format!("it answered {status}")
        };
        state.note_contact(&resolved_base, &problem);
        return;
    }
    state.note_contact(&resolved_base, "");
    if has_details {
        state.details_told_ms.store(now_ms, Ordering::Relaxed);
    }
    if let Ok(mut g) = state.active_leader_url.lock() {
        g.clone_from(&resolved_base);
    }
    let Some(body) = read_body(resp, MAX_ANSWER_BYTES, ANSWER_TIMEOUT).await else {
        return;
    };
    let Ok(reply) = serde_json::from_slice::<HeartbeatReply>(&body) else {
        return;
    };
    state
        .canary_assigned
        .store(reply.canary_assigned, Ordering::Release);
    if let Some(upgrader) = source.upgrader()
        && upgrader.begin(&reply.upgrade_to)
    {
        let (client, upgrader) = (client.clone(), Arc::clone(upgrader));
        let leaders = leader_candidates.to_vec();
        let (leader, token) = (resolved_base.clone(), auth_token.map(str::to_owned));
        tokio::spawn(async move {
            let version = &reply.upgrade_to;
            let from = (leaders.as_slice(), leader.as_str(), token.as_deref());
            upgrader
                .take(get_release(&client, from, version).await)
                .await;
        });
        return;
    }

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
            source.keep(KeptSettings {
                leaders: leader_candidates.to_vec(),
                group: group.to_owned(),
                version: reply.target_version,
                sha256: actual_sha.clone(),
                signature: sig_hdr,
                config_toml: toml_str.to_owned(),
            });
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

/// Get the release `version` for this machine and its signature from the leader.
async fn get_release(
    client: &HallowHttpClient,
    (leaders, leader, token): (&[String], &str, Option<&str>),
    version: &str,
) -> Result<(Bytes, Bytes), String> {
    let platform = UpgradeReport::platform_here();
    let get = async |name: &str| {
        let path = format!("/api/v1/releases/{version}/{name}");
        let failed = |why: &str| format!("{name} did not come from the leader: {why}");
        let (resp, _) = worker_get(client, leaders, Some(leader), &path, token)
            .await
            .ok_or_else(|| failed("no answer"))?;
        if !resp.status().is_success() {
            return Err(failed(&format!("it answered {}", resp.status())));
        }
        read_body(resp, MAX_RELEASE_BYTES, RELEASE_TIMEOUT)
            .await
            .ok_or_else(|| failed("the connection broke"))
    };
    Ok((
        get(&archive_file(platform)).await?,
        get(SIGNATURE_FILE).await?,
    ))
}

fn record_worker_error(state: &WorkerAgentState, msg: &str) {
    state.reloads_failed.fetch_add(1, Ordering::Relaxed);
    if let Ok(mut g) = state.last_error.lock()
        && *g != msg
    {
        msg.clone_into(&mut g);
        log_event(LogLevel::Warn, "leader_settings_failed", &[("error", msg)]);
    }
}
