// SPDX-License-Identifier: LicenseRef-Hallow-Enterprise
//! The leader: groups of machines, signed versions of their settings, staged
//! rollouts, undo and alerts.

use crate::accept;
use crate::config::{ClientTlsConfig, HallowConfig, LogLevel, ServerTlsConfig};
use crate::control::api::{
    ConnectionTest, LiveQuery, SavedQueryStore, extract_query_param, handle_collector_test_body,
    handle_connection_test_body, handle_pack_preview_body, json_resp, parse_u64_slice,
    static_asset_resp,
};
use crate::control::change::{
    ChangeError, ChangeRequest, change_resp, hide_secrets, line_diff, restore_secrets,
};
use crate::control::channel::CONNECT_PATH;
use crate::control::preview::{LIVE_LOGS, PreviewEngine, parse_preview_request_json};
use crate::control::secrets::{SecretsConfig, fill_in, save_private};
use crate::control::worker::{
    ArchivePlace, HeartbeatReply, VolumeCut, WorkerHeartbeat, compute_bundle_sha256,
    sign_bundle_hmac,
};
use crate::control::{ControlBody, json_error, mcp, parse_query_params, ui_assets};
use crate::destinations::{push_json_str, push_stopped};
use crate::enterprise::accounts::Accounts;
use crate::enterprise::alerts::{ALERTS_FILE, Alerts, Channel, ChannelKind, Timing};
use crate::enterprise::archives::Archives;
use crate::enterprise::auth::{
    Action, AuditEntry, AuditLog, AuthConfig, AuthError, AuthManager, Principal, Role,
    cookie_names_start_with,
};
use crate::enterprise::changes::{GroupNow, destinations_in, moved_on};
use crate::enterprise::gitops::{GitOpsConfig, GitOpsManager};
use crate::enterprise::ha::{HaCoordinator, HaStatusSnapshot, LeaderHaConfig};
use crate::enterprise::health::{self, Kept, Trouble, known_machines};
use crate::enterprise::history::History;
use crate::enterprise::machines::{Machine, Machines};
use crate::enterprise::oidc::CompanyLogin;
use crate::enterprise::prices::{PRICE_LIST, Prices, stored_prices};
use crate::enterprise::saml::SamlLogin;
use crate::enterprise::savings::DestinationPrices;
use crate::enterprise::signin::{self, CONSOLE_HEADER, Conn};
use crate::enterprise::upgrades::{Upgrades, UpgradesConfig};
use crate::enterprise::{MAX_API_BODY_BYTES, read_body_bounded};
use crate::expr::percent_encode;
use crate::obslog::log_event;
use crate::pii::PiiByKind;
use crate::replay::SendStored;
use crate::sources::collectors::parse_collector_dry_run_request;
use crate::sources::{mini_json, resolve_secret, unix_now_ns};
use crate::tls::{HallowHttpClient, build_http_client, build_server_acceptor};
use bytes::Bytes;
use http::header::{CONTENT_TYPE, HOST, HeaderValue, LOCATION, WWW_AUTHENTICATE};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::convert::Infallible;
use std::fmt::Write as _;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

const DISTRIBUTED_SEARCH_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a machine may take to send its saved logs again.
const REPLAY_TIMEOUT: Duration = Duration::from_mins(1);
/// How long a machine may take to test a connection.
const TEST_TIMEOUT: Duration = Duration::from_secs(45);

// ============================================================================
// 1. Leader & Alerting Configuration
// ============================================================================

/// Alerting thresholds and outbound notification targets (`Webhook`, `Slack`, `PagerDuty`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AlertingConfig {
    /// Mark a worker stale when no heartbeat arrives within this duration (ms, default `15_000`).
    pub stale_worker_after_ms: u64,
    /// How long something has to be wrong before anyone is told (ms, default `60_000`).
    pub alert_after_ms: u64,
    /// How many logs a destination has to refuse within 5 minutes (`0` = never tell).
    pub dlq_alert_threshold: u64,
    /// `0` = never tell that nothing gets through to a destination.
    pub failure_alert_threshold: u64,
    /// Tell again after this, as long as it is not fixed (ms, default 4 hours, `0` = never).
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
            alert_after_ms: 60_000,
            dlq_alert_threshold: 1,
            failure_alert_threshold: 1,
            cooldown_ms: 4 * 60 * 60 * 1_000,
            webhook_url: String::new(),
            slack_webhook_url: String::new(),
            pagerduty_routing_key: String::new(),
            pagerduty_url: "https://events.pagerduty.com/v2/enqueue".to_owned(),
        }
    }
}

impl AlertingConfig {
    /// Where the settings file sends alerts to.
    fn channels(&self) -> Vec<Channel> {
        let pagerduty = (&self.pagerduty_url, &self.pagerduty_routing_key);
        let all = [
            ("Webhook", ChannelKind::Webhook, &self.webhook_url, ""),
            ("Slack", ChannelKind::Slack, &self.slack_webhook_url, ""),
            (
                "PagerDuty",
                ChannelKind::PagerDuty,
                pagerduty.0,
                pagerduty.1.as_str(),
            ),
        ];
        all.into_iter()
            .filter(|(_, kind, url, key)| {
                !url.trim().is_empty()
                    && (*kind != ChannelKind::PagerDuty || !key.trim().is_empty())
            })
            .map(|(name, kind, url, key)| Channel {
                id: format!("file-{}", name.to_lowercase()),
                name: name.to_owned(),
                kind,
                url: url.trim().to_owned(),
                key: key.trim().to_owned(),
                groups: Vec::new(),
                from_file: true,
            })
            .collect()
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
    /// Has no effect any more. The machines keep their live logs.
    pub capture_capacity: usize,
    pub auth: AuthConfig,
    pub alerts: AlertingConfig,
    pub gitops: GitOpsConfig,
    pub ha: LeaderHaConfig,
    pub upgrades: UpgradesConfig,
    /// Address or file of the list where the console looks up what a model costs.
    pub model_prices: String,
    pub tls: ClientTlsConfig,
    pub server_tls: ServerTlsConfig,
    pub secrets: SecretsConfig,
    /// Give the account `admin` a new password at this start (`--reset-admin`).
    #[serde(skip)]
    pub reset_admin: bool,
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
            upgrades: UpgradesConfig::default(),
            model_prices: PRICE_LIST.to_owned(),
            tls: ClientTlsConfig::default(),
            server_tls: ServerTlsConfig::default(),
            secrets: SecretsConfig::default(),
            reset_admin: false,
        }
    }
}

impl LeaderConfig {
    /// Load a `LeaderConfig` TOML file from disk and read the secrets it refers to.
    ///
    /// # Errors
    /// Returns a diagnostic string on I/O or TOML parse error, or when a secret cannot be read.
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed reading leader config '{}': {e}", path.display()))?;
        let wrong = |e| format!("invalid leader config TOML: {e}");
        let cfg: Self = toml::from_str(&raw).map_err(wrong)?;
        let mut table: toml::Table = toml::from_str(&raw).map_err(wrong)?;
        if fill_in(&mut table, &cfg.secrets)? {
            return table.try_into().map_err(wrong);
        }
        Ok(cfg)
    }

    /// Resolve HMAC-SHA256 bundle signing key (`signing_secret_env` overrides literal).
    pub fn resolve_signing_secret(&self) -> Option<String> {
        resolve_secret(&self.signing_secret_env, &self.signing_secret)
    }

    /// Base address where people open the console in a browser.
    pub fn console_url(&self) -> String {
        console_url_for(
            &self.auth.public_url,
            self.bind_addr,
            self.server_tls.enabled,
        )
    }
}

fn console_url_for(public_url: &str, bind_addr: SocketAddr, tls: bool) -> String {
    let configured = public_url.trim().trim_end_matches('/');
    if !configured.is_empty() {
        return configured.to_owned();
    }
    let scheme = if tls { "https" } else { "http" };
    let host = if bind_addr.ip().is_unspecified() || bind_addr.ip().is_loopback() {
        "localhost".to_owned()
    } else if bind_addr.ip().is_ipv6() {
        format!("[{}]", bind_addr.ip())
    } else {
        bind_addr.ip().to_string()
    };
    format!("{scheme}://{host}:{}", bind_addr.port())
}

// ============================================================================
// 2. Cryptographic Bundle Signing & Unified Line Diff
// ============================================================================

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
            push_json_str(out, &hide_secrets(&self.config_toml));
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

/// Live worker record maintained by the Leader.
#[derive(Debug, Clone)]
pub struct WorkerRecord {
    pub hb: WorkerHeartbeat,
    pub last_seen_ns: u64,
    pub target_version: u64,
    pub canary_assigned: bool,
    /// What it did since this leader or the one before heard from it first.
    pub(super) trouble: Trouble,
}

#[derive(Debug, Default)]
pub(super) struct FleetInner {
    groups: BTreeMap<String, WorkerGroupState>,
    pub(super) workers: BTreeMap<String, WorkerRecord>,
}

/// Thread-safe Fleet Control Plane engine managing worker groups, signed immutable bundles,
/// canary rollouts, rollbacks, worker telemetry, alerting, RBAC, and audit logging.
#[derive(Debug)]
pub struct FleetManager {
    pub(super) data_dir: Option<PathBuf>,
    signing_secret: Option<Vec<u8>>,
    pub(super) alerts_cfg: AlertingConfig,
    http_client: HallowHttpClient,
    pub(super) inner: RwLock<FleetInner>,
    pub(super) alerts: Alerts,
    pub(super) history: Arc<History>,
    pub(super) kept: Kept,
    pub(super) upgrades: Upgrades,
    pub(super) prices: Prices,
    pub(super) destination_prices: DestinationPrices,
    pub auth: Arc<AuthManager>,
    pub audit: Arc<AuditLog>,
    pub(crate) machines: Arc<Machines>,
    pub gitops: Arc<GitOpsManager>,
    pub ha: Option<Arc<HaCoordinator>>,
    pub opamp: Arc<crate::enterprise::opamp::OpAmpRegistry>,
    pub saved_queries: Arc<SavedQueryStore>,
    pub cold_alerts: Arc<crate::control::cold_alerts::ColdAlertStore>,
    /// The company login, when it is set up.
    pub company: Option<CompanyLogin>,
    /// The same with SAML.
    pub saml: Option<SamlLogin>,
    /// Configured public address of this leader (empty if unset).
    pub(super) public_url: String,
    /// Where people open the console in a browser.
    pub(super) console_url: String,
    /// In-memory one-time `WebAuthn` challenges.
    pub(super) passkeys: crate::enterprise::passkeys::Challenges,
    /// Hours until people have to sign in again.
    pub session_hours: u64,
    /// The first admin is made here, because the settings let nobody in.
    needs_admin: bool,
    /// This leader ran before, without any sign-in.
    ran_without_sign_in: bool,
    /// The other leaders have the people of this one.
    has_shared_people: AtomicBool,
    ha_node_id: String,
    ui_enabled: bool,
    /// Which folders of stored logs the leader itself can read.
    storage_access: Mutex<BTreeMap<String, Access>>,
}

/// When the storage was asked, and why it cannot be read.
type Access = (Instant, Result<(), String>);

/// How long the answer of a storage counts.
const ACCESS_KNOWN: Duration = Duration::from_mins(5);

/// Name of the shared file with people, keys and sessions.
pub(crate) const ACCOUNTS_FILE: &str = "accounts.json";
const SAVED_QUERIES_FILE: &str = "saved_queries.json";
const COLD_ALERTS_FILE: &str = "cold_alerts.json";
/// The audit log in the shared storage.
const AUDIT_FOLDER: &str = "audit";

/// When a shared file could not be `taken`, keep a copy of it, because this leader saves its own.
pub(super) async fn keep_damaged(
    ha: &HaCoordinator,
    name: &str,
    taken: Result<(), String>,
) -> Result<(), String> {
    let Err(error) = taken else { return Ok(()) };
    let fields = [("file", name), ("error", &error)];
    log_event(LogLevel::Warn, "shared_file_not_read", &fields);
    ha.set_aside(name).await
}

impl FleetManager {
    /// Initialize a [`FleetManager`], reloading any persisted worker groups & audit trail.
    ///
    /// # Errors
    /// Returns a diagnostic string on invalid auth/TLS/HA config or disk state error.
    pub fn open(cfg: &LeaderConfig) -> Result<Self, String> {
        let accounts_path = cfg.data_dir.as_ref().map(|d| d.join(ACCOUNTS_FILE));
        let audit_path = cfg.data_dir.as_ref().map(|d| d.join("audit.jsonl"));
        let ran_without_sign_in = audit_path.as_ref().is_some_and(|p| p.exists())
            && accounts_path.as_ref().is_some_and(|p| !p.exists());
        let accounts = Arc::new(Accounts::open(accounts_path)?);
        let auth = Arc::new(AuthManager::with_accounts(&cfg.auth, accounts)?);
        let company = CompanyLogin::new(&cfg.auth.oidc, &cfg.auth.public_url)?;
        let saml = SamlLogin::new(&cfg.auth.saml, &cfg.auth.public_url)?;
        let audit = Arc::new(AuditLog::open(audit_path)?);
        let saved_queries_path = cfg.data_dir.as_ref().map(|d| d.join(SAVED_QUERIES_FILE));
        let saved_queries = Arc::new(SavedQueryStore::open(saved_queries_path)?);
        let cold_alerts_path = cfg.data_dir.as_ref().map(|d| d.join(COLD_ALERTS_FILE));
        let cold_alerts = Arc::new(crate::control::cold_alerts::ColdAlertStore::open(
            cold_alerts_path,
        )?);
        let gitops = Arc::new(GitOpsManager::new(cfg.gitops.clone())?);
        let ha = if cfg.ha.enabled {
            Some(Arc::new(HaCoordinator::new(&cfg.ha)?))
        } else {
            None
        };
        let ha_node_id = cfg.ha.resolve_node_id();
        let http_client = build_http_client(&cfg.tls, false)
            .map_err(|e| format!("failed creating leader HTTP client: {e}"))?;

        let alerts = Alerts::open(
            cfg.data_dir.as_ref().map(|dir| dir.join(ALERTS_FILE)),
            cfg.alerts.channels(),
            Timing {
                after_ms: cfg.alerts.alert_after_ms,
                repeat_ms: cfg.alerts.cooldown_ms,
            },
            &cfg.auth.public_url,
            http_client.clone(),
        )?;
        let mut inner = FleetInner::default();
        if let Some(ref dir) = cfg.data_dir {
            load_groups_from_disk(dir, &mut inner.groups)?;
            inner.workers = known_machines(dir);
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

        let history = History::open(cfg.data_dir.as_deref())?;
        history.set_prices(stored_prices(cfg.data_dir.as_deref())?);
        Ok(Self {
            data_dir: cfg.data_dir.clone(),
            signing_secret: cfg.resolve_signing_secret().map(String::into_bytes),
            alerts_cfg: cfg.alerts.clone(),
            machines: Arc::new(Machines::new(http_client.clone())),
            upgrades: Upgrades::open(cfg.data_dir.as_deref(), &cfg.upgrades, http_client.clone())?,
            prices: Prices::new(&cfg.model_prices, http_client.clone()),
            destination_prices: DestinationPrices::stored(cfg.data_dir.as_deref())?,
            http_client,
            inner: RwLock::new(inner),
            alerts,
            history: Arc::new(history),
            kept: Kept::new(cfg.data_dir.as_deref()),
            auth,
            audit,
            gitops,
            ha,
            opamp: Arc::new(crate::enterprise::opamp::OpAmpRegistry::default()),
            saved_queries,
            cold_alerts,
            company,
            saml,
            public_url: cfg.auth.public_url.trim().trim_end_matches('/').to_owned(),
            console_url: cfg.console_url(),
            passkeys: crate::enterprise::passkeys::Challenges::default(),
            session_hours: cfg.auth.session_hours.clamp(1, 24 * 30),
            needs_admin: !cfg.auth.lets_people_in(),
            ran_without_sign_in,
            has_shared_people: AtomicBool::new(false),
            ha_node_id,
            ui_enabled: cfg.ui_enabled,
            storage_access: Mutex::default(),
        })
    }

    /// Save people, keys and sessions for the other leaders.
    ///
    /// # Errors
    /// Returns a message if the shared storage cannot be written.
    pub async fn share_accounts(&self) -> Result<(), String> {
        let Some(ref ha) = self.ha else {
            return Ok(());
        };
        if let Some(saved) = ha.load_state(ACCOUNTS_FILE).await? {
            self.auth.accounts.take_links(&saved);
        }
        ha.save_state(ACCOUNTS_FILE, self.auth.accounts.to_json()?)
            .await?;
        self.has_shared_people.store(true, Ordering::Release);
        Ok(())
    }

    /// Save what was recorded, searches and alerts for the other leaders.
    async fn share_records(&self, ha: &HaCoordinator) -> Result<(), String> {
        let (files, next) = self.audit.to_share();
        for (number, text) in files {
            ha.save_state(&format!("{AUDIT_FOLDER}/{number:010}.jsonl"), text)
                .await?;
        }
        self.audit.was_shared(next);
        ha.save_state(SAVED_QUERIES_FILE, self.saved_queries.list_json())
            .await?;
        ha.save_state(COLD_ALERTS_FILE, self.cold_alerts.stored_json())
            .await
    }

    /// Keep the other leaders up to date until `stop`. Every change of these leaves a record.
    async fn keep_records_shared(&self, mut stop: watch::Receiver<bool>) {
        let Some(ha) = &self.ha else {
            return;
        };
        let mut is_stopping = false;
        while !is_stopping {
            tokio::select! {
                _ = stop.changed() => is_stopping = true,
                () = self.audit.changed() => {}
            }
            // (one that takes over is not active yet when it has the records of the last one)
            while !ha.is_active() && !is_stopping {
                tokio::select! {
                    _ = stop.changed() => is_stopping = true,
                    () = tokio::time::sleep(Duration::from_millis(200)) => {}
                }
            }
            if !ha.is_active() {
                continue;
            }
            if let Err(error) = self.share_records(ha).await {
                log_event(LogLevel::Warn, "records_not_shared", &[("error", &error)]);
                self.audit.note_change();
                tokio::select! {
                    _ = stop.changed() => is_stopping = true,
                    () = tokio::time::sleep(Duration::from_secs(5)) => {}
                }
            }
        }
    }

    async fn records_from_ha(&self, ha: &HaCoordinator) -> Result<(), String> {
        let records = ha.load_states(AUDIT_FOLDER).await?;
        keep_damaged(ha, AUDIT_FOLDER, self.audit.take_over(&records)).await?;
        if let Some(searches) = ha.load_state(SAVED_QUERIES_FILE).await? {
            let taken = self.saved_queries.replace(&searches);
            keep_damaged(ha, SAVED_QUERIES_FILE, taken).await?;
        }
        if let Some(alerts) = ha.load_state(COLD_ALERTS_FILE).await? {
            keep_damaged(ha, COLD_ALERTS_FILE, self.cold_alerts.replace(&alerts)).await?;
        }
        Ok(())
    }

    /// Make the first admin when nobody can sign in yet, or give the admin a new password. Returns
    /// the text to print.
    ///
    /// # Errors
    /// Returns a message if the account cannot be saved.
    pub async fn first_start(&self, reset_admin: bool) -> Result<Option<String>, String> {
        let accounts = &self.auth.accounts;
        let first = self.needs_admin && !accounts.has_people();
        if self.ha.as_ref().is_some_and(|ha| !ha.is_active()) {
            let kept = "The admin keeps the password, because this leader did not become the active \
                        one. Stop the other leaders first, then start this one with --reset-admin.";
            return Ok(reset_admin.then(|| kept.to_owned()));
        }
        if !(first || reset_admin) {
            return Ok(None);
        }
        // For people who keep the password in a secret store.
        let chosen = std::env::var("HALLOW_ADMIN_PASSWORD")
            .ok()
            .filter(|p| !p.is_empty());
        let made = accounts.set_admin(chosen.as_deref())?;
        let link_key = accounts.add_sign_in_link("admin", 24)?;
        // Machines that already report here keep doing so. The console asks to give them keys.
        let had_machines = self.ran_without_sign_in
            || self
                .inner
                .read()
                .is_ok_and(|g| g.groups.values().any(|g| g.active_version > 0));
        if first && had_machines {
            accounts.set_open_machines(true)?;
        }
        self.share_accounts().await?;
        let base = &self.console_url;
        let link_line =
            format!("Open {base}/#/start/{link_key} to begin. It works once, for 24 hours.");
        let mut text = match made {
            Some(password) => format!(
                "{link_line}\n\n\
                 Or sign in with the name admin and this password:\n\n    {password}\n\n\
                 It is shown only now, and you choose your own at the first sign-in."
            ),
            None => format!(
                "{link_line}\n\n\
                 Or sign in with the name admin and the password from HALLOW_ADMIN_PASSWORD."
            ),
        };
        if self.data_dir.is_none() && self.ha.is_none() {
            text.push_str("\nThere is no --data-dir, so accounts are gone when the leader stops.");
        }
        Ok(Some(text))
    }

    /// Regular work: save "last used" times, and make the first admin when this leader only now
    /// became the active one.
    async fn keep_accounts(&self) {
        if self.ha.as_ref().is_some_and(|ha| !ha.is_active()) {
            return;
        }
        match self.first_start(false).await {
            Ok(Some(text)) => eprintln!("{text}"),
            Ok(None) => {}
            Err(e) => eprintln!("cannot make the first admin: {e}"),
        }
        // (one that ran alone before has people that the others do not know)
        let is_new = self.auth.accounts.has_people()
            && self.ha.is_some()
            && !self.has_shared_people.load(Ordering::Acquire);
        match self.auth.accounts.save_times() {
            Ok(false) if !is_new => {}
            Ok(_) => {
                if let Err(e) = self.share_accounts().await {
                    eprintln!("cannot share the accounts: {e}");
                }
            }
            Err(e) => eprintln!("cannot save the accounts: {e}"),
        }
    }

    /// The group a machine reported before, if any.
    pub(super) fn group_of(&self, worker_id: &str) -> Option<String> {
        let guard = self.inner.read().ok()?;
        guard.workers.get(worker_id).map(|w| w.hb.group.clone())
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
        let alerts = self.alerts.count(None);
        let (workers, groups) = self
            .inner
            .read()
            .map_or((0, 0), |g| (g.workers.len(), g.groups.len()));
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
        let changes = !due_ids.is_empty();
        for rule_id in due_ids {
            let Some(rule) = self.cold_alerts.get_rule(&rule_id) else {
                continue;
            };
            let report_res = self.search_for_alert(&rule, eval_ns).await;
            let _ = self
                .cold_alerts
                .evaluate_rule_with_report(&rule_id, report_res, &self.http_client, now_ms, false)
                .await;
        }
        // (the other leaders get what the alerts found)
        if changes {
            self.audit.note_change();
        }
    }

    /// Run the search of an alert. Whoever saved it was allowed to read this folder.
    async fn search_for_alert(
        &self,
        rule: &crate::control::cold_alerts::ColdAlertRule,
        now_ns: u64,
    ) -> Result<crate::search::SearchReport, String> {
        let mut req =
            crate::control::cold_alerts::ColdAlertStore::build_search_request(rule, now_ns);
        self.open_archive(&Principal::local_admin(), &mut req)
            .map_err(|e| e.to_string())?;
        self.execute_distributed_search(&req).await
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
        let report_res = self.search_for_alert(&rule, eval_ns).await;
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

    /// The folders with stored logs, from every version of the settings and from the machines.
    pub fn archives(&self) -> Archives {
        let mut all = Archives::default();
        if let Ok(inner) = self.inner.read() {
            for group in inner.groups.values() {
                for bundle in group.bundles.values() {
                    all.add_settings(&group.name, &bundle.config_toml);
                }
            }
            for worker in inner.workers.values() {
                if let Some(ref place) = worker.hb.archive {
                    all.add(&worker.hb.group, place.clone());
                }
            }
        }
        all
    }

    /// Point a search at the stored logs it asks for, when `who` may read them.
    fn open_archive(
        &self,
        who: &Principal,
        req: &mut crate::search::SearchRequest,
    ) -> Result<(), AuthError> {
        let place = self.archives().open(
            who,
            &ArchivePlace {
                source: req.source.clone(),
                region: req.region.clone(),
                endpoint: req.endpoint.clone(),
                allow_http: req.allow_http,
                ..ArchivePlace::default()
            },
        )?;
        if who.role != Role::Admin {
            req.files.clear();
        }
        req.source = place.source;
        req.region = place.region;
        req.endpoint = place.endpoint;
        req.allow_http = place.allow_http;
        Ok(())
    }

    /// Whether `who` may use a saved search or alert that reads `source`.
    fn may_read(&self, who: &Principal, source: &str) -> Result<(), AuthError> {
        let place = ArchivePlace {
            source: source.to_owned(),
            ..ArchivePlace::default()
        };
        self.archives().open(who, &place).map(drop)
    }

    /// Whether a machine of `who` already sends to `endpoint`.
    fn sends_to(&self, who: &Principal, endpoint: &str) -> bool {
        let same = |known: &str| known.trim_end_matches('/') == endpoint.trim_end_matches('/');
        self.inner.read().is_ok_and(|inner| {
            inner
                .workers
                .values()
                .filter(|w| who.sees(&w.hb.group))
                .any(|w| w.hb.destinations.iter().any(|d| same(&d.endpoint)))
        })
    }

    /// The settings that the machines of `group` have now, or those of `"default"`.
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
        if let Some(accounts) = ha.load_state(ACCOUNTS_FILE).await? {
            keep_damaged(ha, ACCOUNTS_FILE, self.auth.accounts.replace(&accounts)).await?;
        }
        self.health_from_ha().await?;
        self.records_from_ha(ha).await?;
        // (what only this leader has)
        self.audit.note_change();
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
            let share = async || {
                if let Some((ver, b_json)) = &bundle_payload {
                    ha.persist_bundle_remote(&group_owned, *ver, b_json).await?;
                }
                ha.persist_group_meta_remote(&group_owned, &meta_json).await
            };
            if let Err(error) = share().await {
                let fields = [("group", group_owned.as_str()), ("error", &error)];
                log_event(LogLevel::Error, "settings_not_shared", &fields);
            }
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
            return Err(
                "The name of a group has 1 to 64 letters, digits, dots, dashes or underscores"
                    .to_owned(),
            );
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

    pub(super) fn upload_bundle_local(
        &self,
        principal: &Principal,
        group: &str,
        config_toml: &str,
        description: &str,
    ) -> Result<BundleVersion, String> {
        if config_toml.trim().is_empty() {
            return Err("there are no settings in it".to_owned());
        }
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
        self.deploy_if_still(principal, group, version, canary_pct, None)
            .map_err(|e| e.message().to_owned())
    }

    /// Like `deploy_bundle`. With `seen`, only while that version is still the active one.
    pub(super) fn deploy_if_still(
        &self,
        principal: &Principal,
        group: &str,
        version: u64,
        canary_pct: u8,
        seen: Option<u64>,
    ) -> Result<(u64, u64, u8), ChangeError> {
        if !(1..=100).contains(&canary_pct) {
            return Err("canary_pct must be within 1..=100".to_owned().into());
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
            return Err(format!("bundle v{version} not found in group '{group}'").into());
        }
        if seen.is_some_and(|seen| seen != grp.active_version) {
            return Err(moved_on(group, grp.active_version));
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

    /// The settings of a group, and the machines that have them.
    pub(super) fn group_now(&self, group: &str) -> Result<GroupNow, ChangeError> {
        let guard = self
            .inner
            .read()
            .map_err(|_| "fleet lock poisoned".to_owned())?;
        let grp = guard
            .groups
            .get(group)
            .ok_or_else(|| ChangeError::Missing(format!("worker group '{group}' not found")))?;
        let machines = || guard.workers.values().filter(|w| w.hb.group == group);
        let sent: BTreeSet<String> = [grp.active_version, grp.canary_version]
            .iter()
            .filter_map(|version| grp.bundles.get(version))
            .flat_map(|bundle| destinations_in(&bundle.config_toml).destinations)
            .map(|d| d.name)
            .collect();
        Ok(GroupNow {
            active: grp.active_version,
            trial: (grp.canary_version > 0).then_some((grp.canary_version, grp.canary_pct)),
            config_toml: grp
                .bundles
                .get(&grp.active_version)
                .map(|b| b.config_toml.clone())
                .unwrap_or_default(),
            machines: machines().count(),
            own: machines()
                .flat_map(|w| w.hb.destinations.iter().map(|d| d.name.clone()))
                .filter(|name| !sent.contains(name))
                .collect(),
            own_parts: machines().flat_map(|w| w.hb.own_parts.clone()).collect(),
        })
    }

    /// The settings of one version.
    pub(super) fn version_text(&self, group: &str, version: u64) -> Result<String, ChangeError> {
        let guard = self
            .inner
            .read()
            .map_err(|_| "fleet lock poisoned".to_owned())?;
        let bundle = guard
            .groups
            .get(group)
            .and_then(|g| g.bundles.get(&version));
        bundle.map(|b| b.config_toml.clone()).ok_or_else(|| {
            ChangeError::Missing(format!("the group '{group}' has no version {version}"))
        })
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
        Ok(line_diff(
            &format!("{group}@v{from_ver}"),
            &hide_secrets(from_text),
            &format!("{group}@v{to_ver}"),
            &hide_secrets(to_text),
        ))
    }

    /// Fetch an immutable bundle by `(group, version)`.
    pub fn get_bundle(&self, group: &str, version: u64) -> Option<BundleVersion> {
        let guard = self.inner.read().ok()?;
        guard.groups.get(group)?.bundles.get(&version).cloned()
    }

    /// Record a worker heartbeat and deterministically compute its target bundle version
    /// (honoring Canary rollout percentage monotonically across the group's registered workers).
    pub fn record_heartbeat(&self, mut hb: WorkerHeartbeat) -> HeartbeatReply {
        let now = unix_now_ns();
        let Ok(mut guard) = self.inner.write() else {
            return HeartbeatReply::default();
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
        let before = guard.workers.get_mut(&wid);
        let was_busy = (before.as_ref()).is_some_and(|before| !before.hb.upgrade.to.is_empty());
        let trouble = if let Some(before) = before {
            let trouble = before.trouble.after(&before.hb, &mut hb, now / 1_000_000);
            self.history.add(&before.hb, &hb, now / 1_000_000);
            if hb.agents.is_none() {
                hb.agents = before.hb.agents.take();
            }
            if hb.patterns.is_none() {
                hb.patterns = before.hb.patterns.take();
            }
            if hb.log_types.is_none() {
                hb.log_types = before.hb.log_types.take();
            }
            if hb.savings.is_none() {
                hb.savings = before.hb.savings.take();
            }
            trouble
        } else {
            self.kept.later();
            Trouble::default().after(&hb.clone(), &mut hb, now / 1_000_000)
        };
        if hb.stopping && hb.in_kubernetes {
            // A new one with another name takes its place.
            guard.workers.remove(&wid);
        } else {
            let record = WorkerRecord {
                hb,
                last_seen_ns: now,
                target_version: 0,
                canary_assigned: false,
                trouble,
            };
            guard.workers.insert(wid.clone(), record);
        }

        let (target_ver, canary_assigned, target_sha) =
            resolve_worker_assignment(&guard, &group_name, &wid);

        if let Some(rec) = guard.workers.get_mut(&wid) {
            rec.target_version = target_ver;
            rec.canary_assigned = canary_assigned;
        }
        let upgrade_to = self
            .upgrades
            .next_for(&mut guard, &wid, was_busy, now / 1_000_000);

        HeartbeatReply {
            target_version: target_ver,
            target_sha256: target_sha,
            canary_assigned,
            upgrade_to,
        }
    }

    /// Return aggregated fleet overview JSON for `GET /api/v1/overview`.
    pub fn overview_json(&self, who: &Principal) -> String {
        let now_ms = unix_now_ns() / 1_000_000;
        let Ok(guard) = self.inner.read() else {
            return "{}".to_owned();
        };
        let (mut healthy, mut stopped, mut stale) = (0usize, 0usize, 0usize);
        let mut logs_in = 0u64;
        let mut spans_in = 0u64;
        let mut logs_held_back = 0u64;
        let mut traces_dropped = 0u64;
        let mut pii_redactions = 0u64;
        let mut pii_by_kind = PiiByKind::default();
        let mut dest_sent = 0u64;
        let mut dest_failures = 0u64;
        let mut dest_dlq = 0u64;
        let mut cut = VolumeCut::default();

        for rec in guard.workers.values().filter(|w| who.sees(&w.hb.group)) {
            match self.state_of(rec, now_ms) {
                "healthy" => healthy += 1,
                "stopped" => stopped += 1,
                _ => stale += 1,
            }
            let c = VolumeCut::of(&rec.hb);
            cut.received = cut.received.saturating_add(c.received);
            cut.removed = cut.removed.saturating_add(c.removed);
            logs_in = logs_in.saturating_add(rec.hb.logs_ingested);
            spans_in = spans_in.saturating_add(rec.hb.spans_ingested);
            logs_held_back = logs_held_back.saturating_add(rec.hb.logs_folded);
            traces_dropped = traces_dropped.saturating_add(rec.hb.traces_dropped);
            pii_redactions = pii_redactions.saturating_add(rec.hb.pii_redactions);
            pii_by_kind = pii_by_kind.saturating_add(rec.hb.pii_by_kind);
            dest_sent = dest_sent.saturating_add(rec.hb.dest_events_sent);
            dest_failures = dest_failures.saturating_add(rec.hb.dest_failures);
            dest_dlq = dest_dlq.saturating_add(rec.hb.dest_dlq_written);
        }
        format!(
            "{{\"mode\":\"leader\",\"version\":\"{}\",\"workers_total\":{},\"workers_healthy\":{},\"workers_stopped\":{},\"workers_stale\":{},\"groups_total\":{},\"active_alerts\":{},\"logs_ingested\":{},\"spans_ingested\":{},\"logs_held_back\":{logs_held_back},\"logs_folded\":{logs_held_back},\"traces_dropped\":{},\"pii_redactions\":{},\"pii_by_kind\":{},\"dest_events_sent\":{},\"dest_failures\":{},\"dest_dlq_written\":{},\"events_received\":{},\"events_removed\":{},\"hot_reduction_pct\":{:.2}}}",
            crate::VERSION,
            healthy + stopped + stale,
            healthy,
            stopped,
            stale,
            guard.groups.keys().filter(|g| who.sees(g)).count(),
            self.alerts.count(Some(who)),
            logs_in,
            spans_in,
            traces_dropped,
            pii_redactions,
            pii_by_kind.to_json(),
            dest_sent,
            dest_failures,
            dest_dlq,
            cut.received,
            cut.removed,
            cut.percent()
        )
    }

    /// Return all worker groups and bundle metadata as JSON.
    pub fn groups_json(&self, who: &Principal) -> String {
        let Ok(guard) = self.inner.read() else {
            return "{\"groups\":[]}".to_owned();
        };
        let mut out = String::from("{\"groups\":[");
        let groups = guard.groups.values().filter(|g| who.sees(&g.name));
        for (idx, grp) in groups.enumerate() {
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
    pub fn workers_json(&self, who: &Principal) -> String {
        let now_ms = unix_now_ns() / 1_000_000;
        let Ok(guard) = self.inner.read() else {
            return "{\"workers\":[]}".to_owned();
        };
        let mut out = String::from("{\"workers\":[");
        let workers = guard.workers.values().filter(|w| who.sees(&w.hb.group));
        for (i, rec) in workers.enumerate() {
            if i > 0 {
                out.push(',');
            }
            let age_ms = now_ms.saturating_sub(rec.last_seen_ns / 1_000_000);
            let status = self.state_of(rec, now_ms);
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
            let _ = write!(out, ",\"upgrade\":{}}}", self.upgrades.stand(rec));
        }
        out.push_str("]}");
        out
    }

    /// Return aggregated per-destination delivery & DLQ metrics across all workers.
    pub fn destinations_json(&self, who: &Principal) -> String {
        let Ok(guard) = self.inner.read() else {
            return "{\"destinations\":[]}".to_owned();
        };
        let mut out = String::from("{\"destinations\":[");
        let mut first = true;
        for rec in guard.workers.values().filter(|w| who.sees(&w.hb.group)) {
            for d in &rec.hb.destinations {
                if !first {
                    out.push(',');
                }
                first = false;
                out.push_str("{\"worker_id\":");
                push_json_str(&mut out, &rec.hb.worker_id);
                out.push_str(",\"group\":");
                push_json_str(&mut out, &rec.hb.group);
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
                    ",\"events_sent\":{},\"batches_sent\":{},\"bytes_sent\":{},\"failures\":{},\"dlq_written\":{},\"dlq_replayed\":{},\"failovers\":{},\"failing_ms\":{},\"refused\":{},\"lost\":{},\"held_back\":{},\"problem\":",
                    d.events_sent,
                    d.batches_sent,
                    d.bytes_sent,
                    d.failures,
                    d.dlq_written,
                    d.dlq_replayed,
                    d.failovers,
                    d.failing_ms,
                    d.refused,
                    d.dropped,
                    d.held_back
                );
                push_json_str(&mut out, &d.problem);
                out.push('}');
            }
        }
        out.push_str("],\"stopped\":[");
        for (name, group) in guard.groups.iter().filter(|(name, _)| who.sees(name)) {
            if let Some(now) = group.bundles.get(&group.active_version) {
                push_stopped(
                    &mut out,
                    name,
                    &destinations_in(&now.config_toml).destinations,
                );
            }
        }
        out.push_str("],\"groups\":");
        let groups: Vec<_> = (guard.groups.keys().filter(|name| who.sees(name)))
            .map(|name| {
                let machines = || guard.workers.values().filter(|w| w.hb.group == *name);
                let keep_all = |w: &&WorkerRecord| {
                    let archive = w.hb.archive.as_ref();
                    archive.is_some_and(|archive| archive.keeps_all)
                };
                serde_json::json!({
                    "name": name,
                    "machines": machines().count(),
                    "keep_all": machines().filter(keep_all).count(),
                })
            })
            .collect();
        let _ = write!(out, "{}}}", serde_json::json!(groups));
        out
    }

    /// The machines that are running and that `who` may do this with: all of them, or those of one
    /// `group`, or one `worker`.
    fn running(
        &self,
        who: &Principal,
        action: Action,
        group: Option<&str>,
        worker: Option<&str>,
    ) -> Vec<Machine> {
        let now_ms = unix_now_ns() / 1_000_000;
        let Ok(guard) = self.inner.read() else {
            return Vec::new();
        };
        let is_wanted = |asked: Option<&str>, name: &str| {
            asked.is_none_or(|asked| asked.is_empty() || asked == name)
        };
        guard
            .workers
            .iter()
            .filter(|(id, rec)| {
                self.reports(rec, now_ms)
                    && is_wanted(group, &rec.hb.group)
                    && is_wanted(worker, id)
                    && who.allows(action, Some(&rec.hb.group))
            })
            .map(|(id, rec)| Machine {
                id: id.clone(),
                group: rec.hb.group.clone(),
                admin_url: rec.hb.admin_url.trim().to_owned(),
            })
            .filter(|machine| !machine.admin_url.is_empty() || self.machines.has_line(&machine.id))
            .collect()
    }

    /// Those of `machines` that store their logs and can send them to the destination `dest`.
    fn with_stored_logs(
        &self,
        mut machines: Vec<Machine>,
        dest: &str,
    ) -> Result<Vec<Machine>, &'static str> {
        let Ok(guard) = self.inner.read() else {
            return Err("the machines are not known now");
        };
        let says = |machine: &Machine, test: fn(&WorkerHeartbeat, &str) -> bool| {
            let known = guard.workers.get(&machine.id);
            known.is_some_and(|rec| test(&rec.hb, dest))
        };
        machines.retain(|m| says(m, |hb, dest| hb.destinations.iter().any(|d| d.name == dest)));
        if machines.is_empty() {
            return Err("no machine that is connected now sends to this destination");
        }
        machines.retain(|m| says(m, |hb, _| hb.archive.is_some()));
        if machines.is_empty() {
            return Err("the machines that send to this destination do not store their logs");
        }
        Ok(machines)
    }

    /// The machine that does the test that `body` asks for: one of the group that it names, because
    /// what counts is what those machines reach. Without one the leader does it.
    fn tester(
        &self,
        who: &Principal,
        action: Action,
        body: &[u8],
    ) -> Result<Option<Machine>, AuthError> {
        let mut group = String::new();
        let _ = mini_json::for_each_object_field(body, |key, value| {
            if key == "group" {
                group = mini_json::value_as_string(value);
            }
        });
        if group.is_empty() {
            return Ok(None);
        }
        if !who.allows(action, Some(&group)) {
            let msg = format!("you cannot test connections for {group}");
            return Err(AuthError::Forbidden(msg));
        }
        let machines = self.running(who, action, Some(&group), None);
        Ok(machines.into_iter().next())
    }

    /// Let `machine` do a test. Its answer says which machine that was.
    async fn test_at(
        &self,
        machine: &Machine,
        path: &str,
        body: Bytes,
    ) -> (Response<ControlBody>, String) {
        let asked = self
            .machines
            .fetch(machine, Method::POST, path, body, TEST_TIMEOUT);
        let answer = asked.await.and_then(|(status, body)| {
            let body: serde_json::Map<String, serde_json::Value> =
                serde_json::from_slice(&body).map_err(|e| e.to_string())?;
            Ok((status, body))
        });
        match answer {
            Ok((status, mut body)) => {
                let works = body.get("reachable").or_else(|| body.get("ok"));
                let works = works.is_some_and(|works| works == true);
                body.insert("tested_by".to_owned(), machine.id.as_str().into());
                let body = serde_json::Value::Object(body).to_string();
                let summary = format!("by={} works={works}", machine.id);
                (json_resp(status, body), summary)
            }
            Err(e) => (
                json_resp(StatusCode::BAD_GATEWAY, json_error(&e)),
                format!("by={} failed: {e}", machine.id),
            ),
        }
    }

    /// The machines that may read this folder of stored logs: those of the groups that write to it.
    /// Only admins read folders that no group writes to, and any machine may help them.
    fn readers(&self, source: &str) -> Vec<Machine> {
        let groups = self.archives().groups_of(source);
        let mut machines = self.running(&Principal::local_admin(), Action::Read, None, None);
        machines.retain(|machine| groups.is_empty() || groups.contains(&machine.group));
        machines
    }

    /// Whether the leader itself can read the folder of `req`. It asks the storage again after
    /// [`ACCESS_KNOWN`].
    async fn storage_access(&self, req: &crate::search::SearchRequest) -> Result<(), String> {
        let known = || {
            let all = self.storage_access.lock();
            let mut all = all.unwrap_or_else(PoisonError::into_inner);
            all.retain(|_, (asked, _)| asked.elapsed() < ACCESS_KNOWN);
            all
        };
        let before = known().get(&req.source).map(|(_, access)| access.clone());
        if let Some(access) = before {
            return access;
        }
        let access = crate::search::check_access(req).await;
        known().insert(req.source.clone(), (Instant::now(), access.clone()));
        access
    }

    /// Execute a Cold Lake search, optionally sharding matched files across healthy workers when
    /// `req.distributed` is `true` with automatic local failover for any unreachable shard.
    /// Where only the machines can read the storage, one of them does the whole search.
    ///
    /// # Errors
    /// Returns a diagnostic error string on invalid search parameters or storage failure.
    pub async fn execute_distributed_search(
        &self,
        req: &crate::search::SearchRequest,
    ) -> Result<crate::search::SearchReport, String> {
        let workers = self.readers(&req.source);
        if !workers.is_empty()
            && let Err(why) = self.storage_access(req).await
        {
            return search_on_one_machine(&self.machines, &workers, req)
                .await
                .map_err(|error| if error.is_empty() { why } else { error });
        }
        if !req.distributed || workers.is_empty() {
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
            let (machines, machine) = (Arc::clone(&self.machines), workers[idx].clone());
            let shard_req = crate::search::SearchRequest {
                distributed: false,
                offset: 0,
                limit: shard_limit,
                query: shard_query.clone(),
                files: shard_files,
                ..req.clone()
            };
            handles.push(tokio::spawn(async move {
                query_worker_shard_with_failover(&machines, &machine, shard_req).await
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

/// Let one of `readers` do the whole search. The error is what a machine said, or empty when none
/// answered.
async fn search_on_one_machine(
    machines: &Machines,
    readers: &[Machine],
    req: &crate::search::SearchRequest,
) -> Result<crate::search::SearchReport, String> {
    let whole = crate::search::SearchRequest {
        distributed: false,
        ..req.clone()
    };
    let body = Bytes::from(whole.to_json());
    let started = Instant::now();
    let mut said = String::new();
    for machine in readers {
        let left = DISTRIBUTED_SEARCH_TIMEOUT.saturating_sub(started.elapsed());
        if left.is_zero() {
            break;
        }
        let answer = machines
            .fetch(machine, Method::POST, "/api/v1/search", body.clone(), left)
            .await;
        let Ok((status, body)) = answer else {
            continue;
        };
        if status == StatusCode::OK
            && let Ok(report) = crate::search::SearchReport::from_json(&body)
        {
            return Ok(crate::search::SearchReport {
                distributed: true,
                workers_queried: 1,
                ..report
            });
        }
        let error = serde_json::from_slice::<serde_json::Value>(&body).ok();
        if let Some(error) = error.as_ref().and_then(|e| e["error"].as_str()) {
            said = format!("{}: {error}", machine.id);
        }
        if status == StatusCode::BAD_REQUEST {
            break;
        }
    }
    Err(said)
}

async fn query_worker_shard_with_failover(
    machines: &Machines,
    machine: &Machine,
    shard_req: crate::search::SearchRequest,
) -> Result<(crate::search::SearchReport, bool), String> {
    let body = Bytes::from(shard_req.to_json());
    let timeout = DISTRIBUTED_SEARCH_TIMEOUT;
    let answer = machines
        .fetch(machine, Method::POST, "/api/v1/search", body, timeout)
        .await;
    if let Ok((StatusCode::OK, body)) = answer
        && let Ok(report) = crate::search::SearchReport::from_json(&body)
    {
        return Ok((report, true));
    }
    let local_rep = crate::search::execute_search(&shard_req).await?;
    Ok((local_rep, false))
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
    save_private(&path, bundle.config_toml.as_bytes())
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
    save_private(
        &gdir.join("meta.json"),
        serialize_group_meta_json(grp).as_bytes(),
    )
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
    /// How to sign in for the first time, when this start made the first admin.
    pub first_admin: Option<String>,
    shutdown_tx: Option<watch::Sender<bool>>,
    server_task: Option<JoinHandle<()>>,
    alert_task: Option<JoinHandle<()>>,
    git_task: JoinHandle<()>,
    share_task: JoinHandle<()>,
    ha_task: Option<JoinHandle<()>>,
}

impl RunningLeader {
    /// Gracefully shut down the Leader HTTP server, release HA lease (if Active), and stop background tasks.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        self.fleet.machines.close();
        // (it may wait for an answer)
        self.git_task.abort();
        if let Some(t) = self.ha_task.take() {
            let _ = t.await;
        }
        let _ = tokio::time::timeout(Duration::from_secs(2), &mut self.share_task).await;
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
        self.fleet.machines.close();
        self.git_task.abort();
        self.share_task.abort();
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
    crate::sources::prepare_listener(&socket2::SockRef::from(&listener));
    let addr = listener
        .local_addr()
        .map_err(|e| format!("failed reading leader local_addr: {e}"))?;
    cfg.bind_addr = addr;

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
        let promote_fleet = Arc::clone(&fleet);
        let task = Arc::clone(ha).spawn_loop(shutdown_rx.clone(), move || {
            let f = Arc::clone(&promote_fleet);
            async move { f.reload_from_ha().await.map(|_| ()) }
        });
        // (one that takes longer goes on behind this)
        ha.first_election(Duration::from_secs(3)).await;
        if cfg.reset_admin {
            ha.until_active().await;
        }
        Some(task)
    } else {
        None
    };
    let first_admin = fleet.first_start(cfg.reset_admin).await?;

    let alert_fleet = Arc::clone(&fleet);
    let jwks_enabled = !cfg.auth.jwt.jwks_url.trim().is_empty();
    let mut alert_shutdown = shutdown_rx.clone();
    let git_fleet = Arc::clone(&fleet);
    let git_shutdown = shutdown_rx.clone();
    let git_task = tokio::spawn(async move {
        let git = &git_fleet.gitops;
        git.keep_in_sync(&git_fleet, git_shutdown).await;
    });
    let share_fleet = Arc::clone(&fleet);
    let share_shutdown = shutdown_rx.clone();
    let share_task =
        tokio::spawn(async move { share_fleet.keep_records_shared(share_shutdown).await });
    let alert_task = tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut jwks_ticks: u32 = 0;
        loop {
            tokio::select! {
                _ = alert_shutdown.changed() => break,
                _ = tick.tick() => {
                    alert_fleet.evaluate_alerts().await;
                    alert_fleet.keep_health().await;
                    alert_fleet.evaluate_due_cold_alerts().await;
                    alert_fleet.keep_accounts().await;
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
                (stream, peer, place) = accept::client(&listener) => {
                    let f = Arc::clone(&srv_fleet);
                    let acc = tls_acceptor.clone();
                    let mut c_shut = shutdown_rx.clone();
                    let h = tokio::spawn(async move {
                        let _place = place;
                        let conn_info = Conn { ip: peer.ip(), tls: acc.is_some() };
                        if let Some(acceptor) = acc {
                            let Some(tls_stream) =
                                accept::tls(&acceptor, stream, "leader").await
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
                                        Box::pin(handle_leader_req(
                                            req,
                                            fleet,
                                            pc.as_deref(),
                                            conn_info,
                                        ))
                                        .await,
                                    )
                                }
                            });
                            let builder = accept::http_server();
                            let mut conn = std::pin::pin!(
                                builder.serve_connection_with_upgrades(TokioIo::new(tls_stream), svc)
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
                                        Box::pin(handle_leader_req(req, fleet, None, conn_info))
                                            .await,
                                    )
                                }
                            });
                            let builder = accept::http_server();
                            let mut conn = std::pin::pin!(
                                builder.serve_connection_with_upgrades(TokioIo::new(stream), svc)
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
        first_admin,
        shutdown_tx: Some(shutdown_tx),
        server_task: Some(server_task),
        alert_task: Some(alert_task),
        git_task,
        share_task,
        ha_task,
    })
}

#[cfg(unix)]
async fn wait_for(signal: &mut Option<tokio::signal::unix::Signal>) {
    match signal {
        Some(s) => {
            let _ = s.recv().await;
        }
        None => std::future::pending().await,
    }
}

/// Run the Leader server until `SIGINT`/`SIGTERM`, writing startup address to `stdout`.
///
/// # Errors
/// Returns an error string if startup fails.
pub async fn run_leader_until_signal<W: std::io::Write>(
    cfg: LeaderConfig,
    config_path: Option<&Path>,
    stdout: &mut W,
) -> Result<(), String> {
    #[cfg(unix)]
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    #[cfg(unix)]
    let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();
    #[cfg(unix)]
    let leader = tokio::select! {
        leader = start_leader(cfg) => leader?,
        () = wait_for(&mut sigterm) => return Ok(()),
    };
    #[cfg(not(unix))]
    let leader = start_leader(cfg).await?;
    let _ = writeln!(
        stdout,
        "hallow leader {} listening on http://{}",
        crate::VERSION,
        leader.addr
    );
    if let Some(ref text) = leader.first_admin {
        let _ = writeln!(stdout, "\n{text}\n");
    }
    let _ = stdout.flush();

    #[cfg(unix)]
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            () = wait_for(&mut sigterm) => break,
            () = wait_for(&mut sighup) => {
                let text = match config_path.map(LeaderConfig::from_file) {
                    None => "SIGHUP: there is no settings file to read again".to_owned(),
                    Some(Ok(new)) => {
                        leader.fleet.auth.reload(&new.auth);
                        "SIGHUP: access tokens and certificate rules are read again. \
                         Other settings need a restart."
                            .to_owned()
                    }
                    Some(Err(e)) => format!("SIGHUP: nothing changed, {e}"),
                };
                let _ = writeln!(stdout, "{text}");
                let _ = stdout.flush();
            }
        }
    }
    #[cfg(not(unix))]
    crate::stop::told_to_stop().await;

    leader.shutdown().await;
    Ok(())
}

#[allow(clippy::too_many_lines)]
async fn handle_leader_req(
    req: Request<Incoming>,
    fleet: Arc<FleetManager>,
    peer_cert_der: Option<&[u8]>,
    conn: Conn,
) -> Response<ControlBody> {
    let asked = (!matches!(*req.method(), Method::GET | Method::HEAD)).then(|| {
        (
            req.headers().clone(),
            format!("{} {}", req.method(), req.uri().path()),
        )
    });
    let audit_fleet = Arc::clone(&fleet);
    let resp = answer_leader_req(req, fleet, peer_cert_der, conn).await;
    // Someone who is signed in tried to change something they may not.
    if resp.status() == StatusCode::FORBIDDEN
        && let Some((headers, what)) = asked
        && let Ok(who) = audit_fleet
            .auth
            .authenticate_with_peer_cert(&headers, peer_cert_der)
    {
        audit_fleet
            .audit
            .record(&who, "refused", &what, "denied", "");
    }
    resp
}

/// Whether a request comes from a person's browser: from the console, or on the way back from the
/// company login.
fn from_browser(headers: &http::HeaderMap) -> bool {
    headers.contains_key(CONSOLE_HEADER) || cookie_names_start_with(headers, "hallow_")
}

/// The one host that a request is for.
fn asked_host<B>(req: &Request<B>) -> Option<&str> {
    let mut hosts = req.headers().get_all(HOST).iter();
    match (hosts.next(), hosts.next()) {
        (Some(host), None) => host.to_str().ok(),
        (None, _) => req.uri().authority().map(http::uri::Authority::as_str),
        _ => None,
    }
}

/// A standby leader passes what the console asks on to the active one, so people see the same
/// whichever leader they reach.
async fn pass_to_active(
    fleet: &FleetManager,
    leader_url: &str,
    req: Request<Incoming>,
    conn: Conn,
) -> Response<ControlBody> {
    let failed = |msg: &str| json_resp(StatusCode::BAD_GATEWAY, json_error(msg));
    let host = asked_host(&req).map(str::to_owned);
    let (head, body) = req.into_parts();
    let Ok(body) = read_body_bounded(body, MAX_API_BODY_BYTES).await else {
        return json_resp(
            StatusCode::BAD_REQUEST,
            json_error("the request is too large"),
        );
    };
    let path = head
        .uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str);
    // (one before 0.31.2 has no key, and only looks whether this is there)
    let key = fleet.ha.as_ref().map(|ha| ha.leader_key());
    let key = key.filter(|key| !key.is_empty());
    let key = key.unwrap_or_else(|| "1".to_owned());
    let mut builder = Request::builder()
        .method(head.method)
        .uri(format!("{}{path}", leader_url.trim_end_matches('/')))
        .header(PASSED_ON, key);
    // The active leader has to know the address in the browser, for passkeys and cookies.
    let host = host.and_then(|host| HeaderValue::from_str(&host).ok());
    let by_tls = conn.tls.then(|| HeaderValue::from_static("https"));
    let scheme = by_tls.or_else(|| head.headers.get(FORWARDED_PROTO).cloned());
    for (name, value) in [(FORWARDED_HOST, host), (FORWARDED_PROTO, scheme)] {
        if let Some(value) = value {
            builder = builder.header(name, value);
        }
    }
    for (name, value) in &head.headers {
        let name = name.as_str();
        if !HOP_HEADERS.contains(&name) && ![FORWARDED_HOST, FORWARDED_PROTO].contains(&name) {
            builder = builder.header(name, value);
        }
    }
    let Ok(out) = builder.body(Full::new(body)) else {
        return failed("the active leader has a bad address");
    };
    let answer = tokio::time::timeout(Duration::from_mins(1), fleet.http_client.request(out)).await;
    let Ok(Ok(answer)) = answer else {
        return failed("the active leader does not answer");
    };
    let (mut head, mut body) = answer.into_parts();
    for name in HOP_HEADERS {
        head.headers.remove(*name);
    }
    let (tx, rx) = mpsc::channel::<Bytes>(64);
    tokio::spawn(async move {
        while let Some(Ok(frame)) = body.frame().await {
            if let Ok(data) = frame.into_data()
                && tx.send(data).await.is_err()
            {
                break;
            }
        }
    });
    Response::from_parts(head, ControlBody::stream(rx))
}

/// The HTTP API for an assistant that came over this connection.
fn api_for_assistant(
    fleet: &Arc<FleetManager>,
    peer_cert_der: Option<&[u8]>,
    conn: Conn,
) -> mcp::Api {
    let (fleet, cert) = (Arc::clone(fleet), peer_cert_der.map(Arc::<[u8]>::from));
    Arc::new(move |req| {
        let (fleet, cert) = (Arc::clone(&fleet), cert.clone());
        Box::pin(async move { handle_leader_req(req, fleet, cert.as_deref(), conn).await })
    })
}

/// Marks a request that a standby leader passed on, so it never goes in circles. It has the key of the
/// leaders, which shows that no one else sent it.
const PASSED_ON: &str = "x-hallow-passed-on";
const FORWARDED_HOST: &str = "x-forwarded-host";
const FORWARDED_PROTO: &str = "x-forwarded-proto";
/// Headers that belong to one connection and are not passed on.
const HOP_HEADERS: &[&str] = &[
    "connection",
    "content-length",
    "host",
    "keep-alive",
    "transfer-encoding",
    "upgrade",
];

#[allow(clippy::too_many_lines)]
async fn answer_leader_req(
    mut req: Request<Incoming>,
    fleet: Arc<FleetManager>,
    peer_cert_der: Option<&[u8]>,
    conn: Conn,
) -> Response<ControlBody> {
    let by_leader = req.headers().get(PASSED_ON).is_some_and(|shown| {
        let key = fleet.ha.as_ref().map(|ha| ha.leader_key());
        key.is_some_and(|key| !key.is_empty() && shown.as_bytes() == key.as_bytes())
    });
    if by_leader && let Some(host) = req.headers_mut().remove(FORWARDED_HOST) {
        req.headers_mut().insert(HOST, host);
    }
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

    if let Some(ref ha) = fleet.ha
        && !ha.is_active()
        && ((path.starts_with("/api/") && from_browser(req.headers())) || path == mcp::PATH)
        && !req.headers().contains_key(PASSED_ON)
        && let Some(url) = ha.active_leader_url()
        && url != ha.advertise_url()
    {
        return pass_to_active(&fleet, &url, req, conn).await;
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

    if signin::owns(&path) {
        return signin::handle(req, &fleet, peer_cert_der, conn).await;
    }
    if let Err(e) = signin::check_same_site(&method, req.headers()) {
        return auth_err_resp(&e);
    }
    if health::is_ours(&method, &path) {
        return health::handle(req, &fleet, peer_cert_der).await;
    }

    let authz = |headers: &http::HeaderMap, action: Action, group: Option<&str>| {
        fleet
            .auth
            .authorize_with_peer_cert(headers, peer_cert_der, action, group)
    };

    if path == mcp::PATH {
        if let Err(e) = authz(req.headers(), Action::Read, None) {
            return auth_err_resp(&e);
        }
        let api = api_for_assistant(&fleet, peer_cert_der, conn);
        return mcp::answer(req, true, api).await;
    }

    match (method.clone(), path.as_str()) {
        (Method::GET, "/api/v1/config" | "/api/v1/groups") => {
            match authz(req.headers(), Action::Read, None) {
                Ok(who) => json_resp(StatusCode::OK, fleet.groups_json(&who)),
                Err(e) => auth_err_resp(&e),
            }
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
        (Method::GET, "/api/v1/config/settings") => {
            let q = parse_query_params(query_str.as_deref());
            let group = q.get("group").map_or("default", |g| g.trim()).to_owned();
            if let Err(e) = authz(req.headers(), Action::Read, Some(&group)) {
                return auth_err_resp(&e);
            }
            change_resp(fleet.settings_json(&group))
        }
        (Method::POST, "/api/v1/config/plan") => {
            let headers = req.headers().clone();
            if let Err(e) = authz(&headers, Action::Read, None) {
                return auth_err_resp(&e);
            }
            let change = match read_change(req).await {
                Ok(change) => change,
                Err(resp) => return resp,
            };
            if let Err(e) = authz(&headers, Action::Read, Some(change.group())) {
                return auth_err_resp(&e);
            }
            change_resp(fleet.plan_json(&change))
        }
        (Method::POST, "/api/v1/config/apply" | "/api/v1/packs/install") => {
            let headers = req.headers().clone();
            if let Err(e) = authz(&headers, Action::Edit, None) {
                return auth_err_resp(&e);
            }
            let change = match read_change(req).await {
                Ok(change) => change,
                Err(resp) => return resp,
            };
            let p = match authz(&headers, Action::Edit, Some(change.group())) {
                Ok(p) => p,
                Err(e) => return auth_err_resp(&e),
            };
            let done = fleet.apply_change(&p, &change);
            if let Ok((version @ 1.., _)) = done
                && let Err(msg) = fleet
                    .replicate_group_to_ha(change.group(), Some(version))
                    .await
            {
                return json_resp(StatusCode::SERVICE_UNAVAILABLE, json_error(&msg));
            }
            change_resp(done.map(|(_, json)| json))
        }
        (Method::GET, "/api/v1/whoami") => match authz(req.headers(), Action::Read, None) {
            Ok(p) => {
                let mut body = p.to_json();
                body.pop(); // strip trailing '}'
                let _ = write!(
                    body,
                    ",\"mode\":\"leader\",\"saml_enabled\":{},\"mtls_enabled\":{},\"jwt_enabled\":{},\"crypto_provider\":\"{}\"}}",
                    fleet.saml.is_some(),
                    fleet.auth.mtls_enabled(),
                    fleet.auth.jwt_enabled(),
                    crate::tls::crypto_provider_name()
                );
                json_resp(StatusCode::OK, body)
            }
            Err(e) => auth_err_resp(&e),
        },
        (Method::GET, "/api/v1/overview") => match authz(req.headers(), Action::Read, None) {
            Ok(who) => json_resp(StatusCode::OK, fleet.overview_json(&who)),
            Err(e) => auth_err_resp(&e),
        },
        (Method::GET, "/api/v1/destinations") => match authz(req.headers(), Action::Read, None) {
            Ok(who) => json_resp(StatusCode::OK, fleet.destinations_json(&who)),
            Err(e) => auth_err_resp(&e),
        },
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
            // (new settings may name variables with secrets)
            let asked = ConnectionTest::parse(&body);
            let action = if asked.settings.is_empty() {
                Action::Operate
            } else {
                Action::Edit
            };
            let (resp, summary) = match fleet.tester(&p, action, &body) {
                Ok(Some(machine)) => fleet.test_at(&machine, &path, body).await,
                Ok(None) => handle_connection_test_body(&body, None).await,
                Err(e) => return auth_err_resp(&e),
            };
            fleet
                .audit
                .record(&p, "connection.test", "connector", "ok", &summary);
            resp
        }
        (Method::POST, "/api/v1/found") => {
            let p = match authz(req.headers(), Action::Edit, None) {
                Ok(p) => p,
                Err(e) => return auth_err_resp(&e),
            };
            let Ok(body) = read_body_bounded(req.into_body(), MAX_API_BODY_BYTES).await else {
                return json_resp(StatusCode::BAD_REQUEST, json_error("body too large"));
            };
            match fleet.tester(&p, Action::Edit, &body) {
                Ok(Some(machine)) => fleet.test_at(&machine, &path, body).await.0,
                Ok(None) => {
                    let msg = "none of the machines of this group is running";
                    json_resp(StatusCode::BAD_REQUEST, json_error(msg))
                }
                Err(e) => auth_err_resp(&e),
            }
        }
        (Method::POST, "/api/v1/collectors/test") => {
            // (it may name variables with secrets, as settings may)
            let p = match authz(req.headers(), Action::Edit, None) {
                Ok(p) => p,
                Err(e) => return auth_err_resp(&e),
            };
            let Ok(body) = read_body_bounded(req.into_body(), MAX_API_BODY_BYTES).await else {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    json_error("collector test body too large"),
                );
            };
            let (resp, summary) = match fleet.tester(&p, Action::Edit, &body) {
                Ok(Some(machine)) => fleet.test_at(&machine, &path, body).await,
                Ok(None) if names_a_variable(&body) => {
                    let msg = "the variable is on your machines, and none of this group is running. \
                               Enter a key for this test instead";
                    return json_resp(StatusCode::BAD_REQUEST, json_error(msg));
                }
                Ok(None) => handle_collector_test_body(&body).await,
                Err(e) => return auth_err_resp(&e),
            };
            fleet
                .audit
                .record(&p, "collector.test", "collector", "ok", &summary);
            resp
        }
        (Method::GET, "/api/v1/workers") => match authz(req.headers(), Action::Read, None) {
            Ok(who) => json_resp(StatusCode::OK, fleet.workers_json(&who)),
            Err(e) => auth_err_resp(&e),
        },
        (Method::POST, "/api/v1/workers/heartbeat") => {
            let who = match authz(req.headers(), Action::Work, None) {
                Ok(who) => who,
                Err(e) => return auth_err_resp(&e),
            };
            let Ok(body) = read_body_bounded(req.into_body(), MAX_API_BODY_BYTES).await else {
                return json_resp(
                    StatusCode::BAD_REQUEST,
                    json_error("invalid heartbeat body"),
                );
            };
            match WorkerHeartbeat::from_json(&body) {
                Ok(hb) => {
                    let before = fleet.group_of(&hb.worker_id);
                    for group in [Some(&hb.group), before.as_ref()].into_iter().flatten() {
                        if !who.allows(Action::Work, Some(group)) {
                            let msg = format!("this key is not for the group {group}");
                            return json_resp(StatusCode::FORBIDDEN, json_error(&msg));
                        }
                    }
                    let reply = serde_json::to_string(&fleet.record_heartbeat(hb));
                    json_resp(StatusCode::OK, reply.unwrap_or_default())
                }
                Err(msg) => json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
            }
        }
        (Method::GET, CONNECT_PATH) => {
            let who = match authz(req.headers(), Action::Work, None) {
                Ok(who) => who,
                Err(e) => return auth_err_resp(&e),
            };
            let mut asked = parse_query_params(query_str.as_deref());
            let (worker, group) = (asked.remove("worker"), asked.remove("group"));
            let (Some(worker), Some(group)) = (worker, group) else {
                let msg = "say which machine and group this is";
                return json_resp(StatusCode::BAD_REQUEST, json_error(msg));
            };
            // Only for machines that report, under the same rules as their reports.
            match fleet.group_of(&worker) {
                Some(known) if known == group && who.allows(Action::Work, Some(&group)) => {
                    fleet.machines.accept(req, worker)
                }
                Some(_) => {
                    let msg = format!("this key is not for {worker} in the group {group}");
                    json_resp(StatusCode::FORBIDDEN, json_error(&msg))
                }
                None => {
                    let msg = format!("{worker} did not report yet");
                    json_resp(StatusCode::CONFLICT, json_error(&msg))
                }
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
                    json_resp(StatusCode::CREATED, fleet.groups_json(&p))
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
            let mut parsed = match parse_preview_request_json(raw) {
                Ok(r) => r,
                Err(msg) => return json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
            };
            if parsed.wants_live_logs() {
                let group = parsed.group.as_deref();
                let machines = fleet.running(&p, Action::Preview, group, None);
                let wanted = match LiveQuery::parse(Some(LIVE_LOGS)) {
                    Ok(wanted) => wanted,
                    Err(resp) => return resp,
                };
                let events = fleet.machines.live_events(machines, LIVE_LOGS, &wanted);
                let answer = serde_json::json!({ "events": events.await });
                parsed.add_events(&answer.to_string());
            }
            match PreviewEngine::run(&parsed) {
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
            if let Some(ref toml) = parsed.config_toml
                && p.role != Role::Admin
                && HallowConfig::from_toml_str(toml)
                    .is_ok_and(|cfg| cfg.lookups != crate::lookup::LookupsConfig::default())
            {
                let e = AuthError::Forbidden(
                    "only an admin can test rules with lookup files, because they are read from \
                     the leader's disk"
                        .to_owned(),
                );
                return auth_err_resp(&e);
            }
            let fallback_cfg = if parsed.config_toml.is_none() {
                let grp = parsed.group.as_deref().unwrap_or("default");
                if !p.sees(grp) {
                    let e = AuthError::Forbidden(format!("you cannot see the group {grp}"));
                    return auth_err_resp(&e);
                }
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
        (Method::GET, "/api/v1/capture" | "/api/v1/capture/stream") => {
            let who = match authz(req.headers(), Action::Preview, None) {
                Ok(who) => who,
                Err(e) => return auth_err_resp(&e),
            };
            let query = query_str.unwrap_or_default();
            let wanted = match LiveQuery::parse(Some(&query)) {
                Ok(wanted) => wanted,
                Err(resp) => return resp,
            };
            let params = parse_query_params(Some(&query));
            let asked = |name: &str| params.get(name).map(String::as_str);
            let machines = fleet.running(&who, Action::Preview, asked("group"), asked("worker"));
            if path == "/api/v1/capture" {
                let events = fleet.machines.live_events(machines, &query, &wanted).await;
                let body = serde_json::json!({ "events": events });
                return json_resp(StatusCode::OK, body.to_string());
            }
            let place = [asked("worker"), asked("group")]
                .into_iter()
                .flatten()
                .find(|name| !name.is_empty())
                .unwrap_or("*");
            let detail = format!("machines={}", machines.len());
            fleet.audit.record(&who, "logs.watch", place, "ok", &detail);
            fleet.machines.watch(machines, &query, &wanted)
        }
        (Method::GET, "/api/v1/audit") => {
            let who = match authz(req.headers(), Action::Read, None) {
                Ok(who) => who,
                Err(e) => return auth_err_resp(&e),
            };
            let visible = |e: &AuditEntry| {
                who.sees_all()
                    || e.actor == who.subject
                    || who
                        .groups
                        .iter()
                        .any(|g| e.resource.split(':').next() == Some(g))
            };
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
                    visible,
                ),
            )
        }
        (Method::GET, "/api/v1/audit/verify") => {
            if let Err(e) = authz(req.headers(), Action::Read, None) {
                return auth_err_resp(&e);
            }
            json_resp(StatusCode::OK, fleet.audit.verify_chain().to_json())
        }
        (Method::POST, "/api/v1/dlq/replay") => {
            let p = match authz(req.headers(), Action::Operate, None) {
                Ok(p) => p,
                Err(e) => return auth_err_resp(&e),
            };
            let q = parse_query_params(query_str.as_deref());
            let asked = |name: &str| q.get(name).map(String::as_str);
            let dest = asked("dest").unwrap_or_default();
            let machines = fleet.running(&p, Action::Operate, asked("group"), asked("worker"));
            if machines.is_empty() {
                let msg = "none of these machines is connected";
                return json_resp(StatusCode::BAD_REQUEST, json_error(msg));
            }
            let count = machines.len();
            let path = format!("/api/v1/dlq/replay?dest={}", percent_encode(dest));
            let answers = fleet
                .machines
                .fetch_all(machines, &Method::POST, &path, REPLAY_TIMEOUT)
                .await;
            let total = |name: &str| -> u64 {
                let counts = answers.iter().filter_map(|(_, body)| body[name].as_u64());
                counts.sum()
            };
            let done = serde_json::json!({
                "scanned": total("scanned"),
                "replayed": total("replayed"),
                "failed": total("failed"),
                "machines": count,
                "answered": answers.len(),
            })
            .to_string();
            let result = match answers.len() {
                0 => "failed",
                n if n < count => "partial",
                _ => "ok",
            };
            fleet.audit.record(&p, "dlq.replay", dest, result, &done);
            if answers.is_empty() {
                let msg = "none of these machines answered";
                return json_resp(StatusCode::BAD_GATEWAY, json_error(msg));
            }
            json_resp(StatusCode::OK, done)
        }
        (Method::POST, "/api/v1/stored/send") => {
            let p = match authz(req.headers(), Action::Operate, None) {
                Ok(p) => p,
                Err(e) => return auth_err_resp(&e),
            };
            let mut q = parse_query_params(query_str.as_deref());
            let (group, worker) = (q.remove("group"), q.remove("worker"));
            let bad = |msg: &str| json_resp(StatusCode::BAD_REQUEST, json_error(msg));
            let mut ask = match SendStored::parse(q) {
                Ok(ask) => ask,
                Err(msg) => return bad(&msg),
            };
            let machines = fleet.running(&p, Action::Operate, group.as_deref(), worker.as_deref());
            let machines = match fleet.with_stored_logs(machines, &ask.destination) {
                Ok(machines) => machines,
                Err(msg) => return bad(msg),
            };
            let count = machines.len();
            ask.limit = ask.limit.div_ceil(count as u64);
            let path = format!("/api/v1/stored/send?{}", ask.query());
            let answers = fleet
                .machines
                .fetch_all(machines, &Method::POST, &path, REPLAY_TIMEOUT)
                .await;
            let total = |name: &str| -> u64 {
                let counts = answers.iter().filter_map(|(_, body)| body[name].as_u64());
                counts.sum()
            };
            let say = |name: &str| {
                answers
                    .iter()
                    .filter(|(_, body)| body[name] == true)
                    .count()
            };
            let (failed, running) = (total("failed") + total("unreadable"), say("running"));
            let done = serde_json::json!({
                "sent": total("sent"),
                "already_sent": total("already_sent"),
                "failed": total("failed"),
                "unreadable": total("unreadable"),
                "limit_reached": say("limit_reached") > 0,
                "machines": count,
                "answered": answers.len(),
                "running": running,
            })
            .to_string();
            let result = match answers.len() {
                0 => "failed",
                n if n < count || failed > 0 => "partial",
                _ => "ok",
            };
            let what = format!("{done} {}", ask.query());
            fleet
                .audit
                .record(&p, "stored.send", &ask.destination, result, &what);
            if answers.is_empty() {
                let msg = "none of these machines answered";
                return json_resp(StatusCode::BAD_GATEWAY, json_error(msg));
            }
            json_resp(StatusCode::OK, done)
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
            let mut parsed = match crate::replay::parse_replay_request(raw) {
                Ok(r) => r,
                Err(msg) => return json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
            };
            let asked = ArchivePlace {
                source: parsed.source.clone(),
                region: parsed.region.clone(),
                endpoint: parsed.endpoint.clone(),
                allow_http: parsed.allow_http,
                ..ArchivePlace::default()
            };
            let place = fleet.archives().open(&p, &asked).and_then(|place| {
                if p.role == Role::Admin || fleet.sends_to(&p, &parsed.target.endpoint) {
                    return Ok(place);
                }
                Err(AuthError::Forbidden(
                    "your groups do not send logs to this address. Only an admin can send stored \
                     logs to a new place"
                        .to_owned(),
                ))
            });
            match place {
                Ok(place) => {
                    parsed.source = place.source;
                    parsed.region = place.region;
                    parsed.endpoint = place.endpoint;
                    parsed.allow_http = place.allow_http;
                }
                Err(e) => return auth_err_resp(&e),
            }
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
            let group_name = extract_query_param(query_str.as_deref(), "group")
                .filter(|g| !g.is_empty())
                .unwrap_or_else(|| "default".to_owned());
            if let Err(e) = authz(req.headers(), Action::Work, Some(&group_name)) {
                return auth_err_resp(&e);
            }
            let Ok(body) = read_body_bounded(req.into_body(), MAX_API_BODY_BYTES).await else {
                let err_wire = crate::enterprise::opamp::encode_error_response(
                    &[],
                    crate::enterprise::opamp::SERVER_ERROR_BAD_REQUEST,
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
            // (they are collectors, which cannot read the settings of Hallow)
            match fleet.opamp.handle_exchange(&body, None, unix_now_ns()) {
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
                    let err_wire = crate::enterprise::opamp::encode_error_response(
                        &[],
                        crate::enterprise::opamp::SERVER_ERROR_BAD_REQUEST,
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
        (Method::GET, "/api/v1/opamp/agents") => match authz(req.headers(), Action::Read, None) {
            Ok(who) if who.sees_all() => json_resp(
                StatusCode::OK,
                fleet.opamp.list_agents_json(unix_now_ns(), 30_000),
            ),
            Ok(_) => json_resp(StatusCode::OK, "{\"agents\":[]}".to_owned()),
            Err(e) => auth_err_resp(&e),
        },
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
            let mut parsed = match crate::search::parse_search_request(raw) {
                Ok(r) => r,
                Err(msg) => return json_resp(StatusCode::BAD_REQUEST, json_error(&msg)),
            };
            if let Err(e) = fleet.open_archive(&p, &mut parsed) {
                return auth_err_resp(&e);
            }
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
        (Method::GET, "/api/v1/archives") => match authz(req.headers(), Action::Read, None) {
            Ok(p) => json_resp(StatusCode::OK, fleet.archives().json(&p).to_string()),
            Err(e) => auth_err_resp(&e),
        },
        (Method::GET, "/api/v1/search/saved") => match authz(req.headers(), Action::Read, None) {
            Ok(p) => json_resp(
                StatusCode::OK,
                fleet
                    .archives()
                    .only_readable(&p, fleet.saved_queries.list_json()),
            ),
            Err(e) => auth_err_resp(&e),
        },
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
            if let Err(e) = may_save(&fleet, &p, raw, |id| fleet.saved_queries.source_of(id)) {
                return auth_err_resp(&e);
            }
            match fleet.saved_queries.upsert_from_json(raw) {
                Ok((saved, json)) => {
                    let json = fleet.archives().only_readable(&p, json);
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
            let source = fleet.saved_queries.source_of(&id);
            if let Some(Err(e)) = source.map(|s| fleet.may_read(&p, &s)) {
                return auth_err_resp(&e);
            }
            match fleet.saved_queries.delete_by_id(&id) {
                Ok(json) => {
                    let json = fleet.archives().only_readable(&p, json);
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
        (Method::GET, "/api/v1/search/alerts") => match authz(req.headers(), Action::Read, None) {
            Ok(p) => json_resp(
                StatusCode::OK,
                fleet
                    .archives()
                    .only_readable(&p, fleet.cold_alerts.list_json()),
            ),
            Err(e) => auth_err_resp(&e),
        },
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
            let source_of = |id: &str| fleet.cold_alerts.get_rule(id).map(|r| r.source);
            if let Err(e) = may_save(&fleet, &p, raw, source_of) {
                return auth_err_resp(&e);
            }
            match fleet.cold_alerts.upsert_from_json(raw) {
                Ok((rule, json)) => {
                    let json = fleet.archives().only_readable(&p, json);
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
            let source = fleet.cold_alerts.get_rule(&id).map(|r| r.source);
            if let Some(Err(e)) = source.map(|s| fleet.may_read(&p, &s)) {
                return auth_err_resp(&e);
            }
            match fleet.cold_alerts.delete_by_id(&id) {
                Ok(json) => {
                    let json = fleet.archives().only_readable(&p, json);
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
            let source = fleet.cold_alerts.get_rule(&id).map(|r| r.source);
            if let Some(Err(e)) = source.map(|s| fleet.may_read(&p, &s)) {
                return auth_err_resp(&e);
            }
            match fleet.evaluate_cold_alert_now(&id).await {
                Ok((eval, json)) => {
                    let json = fleet.archives().only_readable(&p, json);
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

async fn read_change(req: Request<Incoming>) -> Result<ChangeRequest, Response<ControlBody>> {
    let wrong = |msg: &str| json_resp(StatusCode::BAD_REQUEST, json_error(msg));
    let body = read_body_bounded(req.into_body(), MAX_API_BODY_BYTES)
        .await
        .map_err(|()| wrong("the settings are too large"))?;
    ChangeRequest::parse(&body).map_err(|msg| wrong(&msg))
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
                    let upload = ChangeRequest::parse(&body).map_err(ChangeError::from);
                    let made = upload.and_then(|upload| {
                        let now = fleet.group_now(group)?;
                        let text = restore_secrets(&upload.config_toml, &now.config_toml)?;
                        let title = upload.description.as_str();
                        Ok(fleet.upload_bundle_local(&p, group, &text, title)?)
                    });
                    return match made {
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
                        Err(e) => change_resp(Err(e)),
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
                    let mut unknown = None;
                    let _ = mini_json::for_each_object_field(&body, |k, v| match k {
                        "version" => version = parse_u64_slice(v),
                        // 0 is refused below. A typo must not mean "all machines".
                        "canary_pct" => {
                            canary_pct = u8::try_from(parse_u64_slice(v)).unwrap_or(0);
                        }
                        _ => unknown = Some(format!("unknown field '{k}'")),
                    });
                    if let Some(msg) = unknown {
                        return json_resp(StatusCode::BAD_REQUEST, json_error(&msg));
                    }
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
            let for_machine = authz(req.headers(), Action::Work, Some(group)).is_ok();
            if !for_machine && let Err(e) = authz(req.headers(), Action::Read, Some(group)) {
                return auth_err_resp(&e);
            }
            if let Ok(ver) = parts[1].parse::<u64>()
                && let Some(mut bundle) = fleet.get_bundle(group, ver)
            {
                if !for_machine {
                    bundle.config_toml = hide_secrets(&bundle.config_toml);
                }
                // Signed now, so settings from before the secret was set or changed work too.
                let signature = match fleet.signing_secret {
                    Some(ref secret) => {
                        let (sha, text) = (&bundle.sha256, &bundle.config_toml);
                        sign_bundle_hmac(secret, group, ver, sha, text)
                    }
                    None => String::new(),
                };
                let mut resp = Response::new(ControlBody::full(Bytes::from(bundle.config_toml)));
                *resp.status_mut() = StatusCode::OK;
                resp.headers_mut().insert(
                    CONTENT_TYPE,
                    HeaderValue::from_static("text/plain; charset=utf-8"),
                );
                if let Ok(v) = HeaderValue::from_str(&bundle.sha256) {
                    resp.headers_mut().insert("x-hallow-sha256", v);
                }
                if !signature.is_empty()
                    && let Ok(v) = HeaderValue::from_str(&signature)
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
// 8. HTTP Response & Proxy Helpers
// ============================================================================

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

/// Whether `who` may save this search or alert: they must be allowed to read the folder it names,
/// and the folder of the one it replaces.
fn may_save(
    fleet: &FleetManager,
    who: &Principal,
    raw: &str,
    source_of: impl Fn(&str) -> Option<String>,
) -> Result<(), AuthError> {
    let mut id = String::new();
    let mut source = String::new();
    let _ = mini_json::for_each_object_field(raw.trim().as_bytes(), |k, v| match k {
        "id" => mini_json::value_as_string(v).trim().clone_into(&mut id),
        "source" => source = mini_json::value_as_string(v),
        _ => {}
    });
    fleet.may_read(who, &source)?;
    source_of(&id).map_or(Ok(()), |old| fleet.may_read(who, &old))
}

/// Whether a collector test takes a key from a variable of the machine that does it.
fn names_a_variable(body: &[u8]) -> bool {
    parse_collector_dry_run_request(body)
        .is_ok_and(|(cfg, _)| !cfg.token_env.is_empty() || !cfg.oauth_client_secret_env.is_empty())
}

pub(super) fn auth_err_resp(err: &crate::enterprise::auth::AuthError) -> Response<ControlBody> {
    let mut resp = json_resp(err.status_code(), err.to_json());
    if err.status_code() == StatusCode::UNAUTHORIZED {
        resp.headers_mut()
            .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::api::{parse_probe_target, probe_connection};
    use crate::control::worker::{
        WorkerAgentConfig, WorkerAgentState, WorkerDestSnapshot, WorkerTelemetrySource,
        run_worker_sync_cycle, run_worker_sync_cycle_candidates, spawn_worker_agent,
        verify_bundle_hmac,
    };
    use crate::enterprise::auth::{Role, TokenRule};
    use http::header::AUTHORIZATION;
    use std::sync::atomic::AtomicU64;
    use std::sync::atomic::Ordering;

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
    #[allow(clippy::too_many_lines)]
    fn bundle_signing_unified_diff_canary_and_rollback_persist_cleanly() {
        let dir = std::env::temp_dir().join(format!("hallow-fleet-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let cfg = LeaderConfig {
            auth: AuthConfig::no_sign_in(),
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
        assert!(
            fm.overview_json(&admin_principal())
                .contains("\"hot_reduction_pct\":92.50")
        );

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
        assert!(
            reopened
                .overview_json(&admin_principal())
                .contains("\"mode\":\"leader\"")
        );
        assert!(
            reopened
                .groups_json(&admin_principal())
                .contains("\"prod-us\"")
        );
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

    #[test]
    fn leader_overview_sums_pii_by_kind_and_accepts_old_heartbeats() {
        let fm = FleetManager::open(&LeaderConfig::default()).unwrap();
        let hb_a = WorkerHeartbeat {
            worker_id: "w-a".to_owned(),
            group: "prod".to_owned(),
            pii_redactions: 6,
            pii_by_kind: PiiByKind {
                email: 2,
                credit_card: 1,
                aws_key: 1,
                github_token: 1,
                custom: 1,
                ..Default::default()
            },
            ..Default::default()
        };
        let hb_b = WorkerHeartbeat {
            worker_id: "w-b".to_owned(),
            group: "prod".to_owned(),
            pii_redactions: 5,
            pii_by_kind: PiiByKind {
                email: 1,
                ssn: 1,
                jwt: 1,
                gcp_key: 1,
                phone: 1,
                ..Default::default()
            },
            ..Default::default()
        };
        // Heartbeat from an older worker without `pii_by_kind` is accepted with zeros.
        let hb_old = WorkerHeartbeat::from_json(
            br#"{"worker_id":"w-old","group":"prod","pii_redactions":3}"#,
        )
        .unwrap();
        assert_eq!(hb_old.pii_by_kind, PiiByKind::default());

        let hb_other = WorkerHeartbeat {
            worker_id: "w-other".to_owned(),
            group: "staging".to_owned(),
            pii_redactions: 10,
            pii_by_kind: PiiByKind {
                ipv4: 10,
                ..Default::default()
            },
            ..Default::default()
        };
        fm.record_heartbeat(hb_a);
        fm.record_heartbeat(hb_b);
        fm.record_heartbeat(hb_old);
        fm.record_heartbeat(hb_other);

        let all: serde_json::Value =
            serde_json::from_str(&fm.overview_json(&admin_principal())).unwrap();
        assert_eq!(all["pii_redactions"], 24);
        assert_eq!(
            all["pii_by_kind"],
            serde_json::json!({
                "email": 3,
                "credit_card": 1,
                "ssn": 1,
                "jwt": 1,
                "aws_key": 1,
                "gcp_key": 1,
                "github_token": 1,
                "ipv4": 10,
                "phone": 1,
                "custom": 1
            })
        );

        let prod_only = Principal {
            subject: "prod-viewer".to_owned(),
            role: Role::Viewer,
            auth_method: "token".to_owned(),
            groups: vec!["prod".to_owned()],
        };
        let scoped: serde_json::Value =
            serde_json::from_str(&fm.overview_json(&prod_only)).unwrap();
        assert_eq!(scoped["pii_redactions"], 14);
        assert_eq!(scoped["pii_by_kind"]["ipv4"], 0);
        assert_eq!(scoped["pii_by_kind"]["email"], 3);
    }

    /// A server that says yes to everything and counts how often it was asked.
    async fn count_requests() -> (SocketAddr, Arc<AtomicU64>, tokio::task::JoinHandle<()>) {
        let hits = Arc::new(AtomicU64::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let counted = Arc::clone(&hits);
        let server = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let hits = Arc::clone(&counted);
                tokio::spawn(async move {
                    let service = service_fn(move |_req| {
                        hits.fetch_add(1, Ordering::Relaxed);
                        async { Ok::<_, Infallible>(Response::new(Full::new(Bytes::new()))) }
                    });
                    let _ = accept::http_server()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        (addr, hits, server)
    }

    #[tokio::test]
    async fn leader_server_and_alerting_webhooks_work_end_to_end() {
        let (alert_addr, alert_hits, alert_srv) = count_requests().await;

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
                alert_after_ms: 0,
                webhook_url: format!("http://{alert_addr}/hook"),
                slack_webhook_url: format!("http://{alert_addr}/slack"),
                pagerduty_routing_key: "pd-key-test".to_owned(),
                pagerduty_url: format!("http://{alert_addr}/pd"),
                ..Default::default()
            },
            ..Default::default()
        };
        let leader = start_leader(cfg).await.unwrap();

        // One destination is down and refused logs before: 2 alerts for 3 channels.
        let mut report = WorkerHeartbeat {
            worker_id: "w-alert".to_owned(),
            group: "default".to_owned(),
            destinations: vec![WorkerDestSnapshot {
                name: "splunk".to_owned(),
                ..Default::default()
            }],
            ..Default::default()
        };
        leader.fleet.record_heartbeat(report.clone());
        report.destinations[0].refused = 3;
        report.destinations[0].failing_ms = 5;
        leader.fleet.record_heartbeat(report);
        assert_eq!(leader.fleet.evaluate_alerts().await, 2);
        for _ in 0..100 {
            if alert_hits.load(Ordering::Relaxed) == 6 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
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
            "bind_addr = \"127.0.0.1:0\"\nui_enabled = true\n[auth]\nopen = true\n",
        )
        .unwrap();
        let mut cfg = LeaderConfig::from_file(&cfg_path).unwrap();
        cfg.data_dir = Some(dir.join("state"));
        cfg.signing_secret = "sig-test".to_owned();
        cfg.alerts.stale_worker_after_ms = 0; // force stale worker detection cleanly
        cfg.alerts.alert_after_ms = 0;
        assert!(LeaderConfig::from_file(&dir.join("missing.toml")).is_err());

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
                ..Default::default()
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

        // No machine counts what agents do.
        let agents = call(Method::GET, "/api/v1/agents?range=7d", None).await.1;
        assert!(
            agents.contains(r#""machines":1,"machines_on":0"#),
            "{agents}"
        );
        assert_eq!(
            call(Method::GET, "/api/v1/agents?range=2y", None).await.0,
            StatusCode::BAD_REQUEST
        );

        // Prices of models are kept as they were sent.
        let path = "/api/v1/agents/prices";
        let price = r#"{"cached_input":null,"input":0.3,"model":"small*","output":1.2}"#;
        let prices = format!("[{price}]");
        assert_eq!(
            call(Method::PUT, path, Some(&prices)).await.0,
            StatusCode::OK
        );
        let bad = call(Method::PUT, path, Some(r#"[{"model":"a","input":-1}]"#)).await;
        assert_eq!(bad.0, StatusCode::BAD_REQUEST);
        assert_eq!(
            call(Method::DELETE, path, None).await.0,
            StatusCode::NOT_FOUND
        );
        let kept = call(Method::GET, path, None).await.1;
        assert_eq!(kept, format!("{{\"prices\":{prices}}}"));

        // So is the price of a destination, and it counts for its group.
        let path = "/api/v1/savings/prices";
        let price = r#"{"group":"web","destination":"splunk","per_gb":2.5}"#;
        assert_eq!(call(Method::PUT, path, Some(price)).await.0, StatusCode::OK);
        let bad = r#"{"group":"web","destination":"splunk","per_gb":-2.5}"#;
        assert_eq!(
            call(Method::PUT, path, Some(bad)).await.0,
            StatusCode::BAD_REQUEST
        );
        let savings = call(Method::GET, "/api/v1/savings", None).await;
        assert_eq!(savings.0, StatusCode::OK);
        assert!(savings.1.starts_with(r#"{"groups":["#), "{}", savings.1);

        // Live logs, without a machine that has any
        assert_eq!(
            call(Method::GET, "/api/v1/capture?service=pay", None)
                .await
                .1,
            r#"{"events":[]}"#
        );
        assert_eq!(
            call(Method::GET, "/api/v1/capture?regex=[bad", None)
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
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
        let opamp_wire = crate::enterprise::opamp::encode_agent_to_server(
            &crate::enterprise::opamp::AgentToServer {
                instance_uid: b"otelcol-test-001".to_vec(),
                sequence_num: 1,
                capabilities: crate::enterprise::opamp::AGENT_CAP_REPORTS_STATUS
                    | crate::enterprise::opamp::AGENT_CAP_ACCEPTS_REMOTE_CONFIG,
                agent_description: Some(crate::enterprise::opamp::AgentDescription {
                    identifying_attributes: std::collections::BTreeMap::from([
                        ("service.name".to_owned(), "otelcol-contrib".to_owned()),
                        ("service.version".to_owned(), "0.120.0".to_owned()),
                    ]),
                    non_identifying_attributes: std::collections::BTreeMap::from([(
                        "os.type".to_owned(),
                        "linux".to_owned(),
                    )]),
                }),
                health: Some(crate::enterprise::opamp::ComponentHealth {
                    healthy: true,
                    status: "StatusOK".to_owned(),
                    ..Default::default()
                }),
                ..Default::default()
            },
        );
        let opamp_req = Request::builder()
            .method(Method::POST)
            .uri(format!("{base}/v1/opamp"))
            .header(CONTENT_TYPE, "application/x-protobuf")
            .body(Full::new(Bytes::from(opamp_wire)))
            .unwrap();
        let opamp_resp = client.request(opamp_req).await.unwrap();
        assert_eq!(opamp_resp.status(), StatusCode::OK);
        let opamp_bytes = opamp_resp.into_body().collect().await.unwrap().to_bytes();
        let decoded_opamp = crate::enterprise::opamp::decode_server_to_agent(&opamp_bytes).unwrap();
        assert_eq!(decoded_opamp.instance_uid, b"otelcol-test-001");
        // (a collector cannot read the settings of Hallow)
        assert!(decoded_opamp.remote_config.is_none());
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

        // A machine in a group that nobody made
        leader.fleet.record_heartbeat(WorkerHeartbeat {
            worker_id: "w-dead-admin".to_owned(),
            group: "auto-created-group".to_owned(),
            admin_url: "http://127.0.0.1:1".to_owned(),
            logs_ingested: 200,
            logs_folded: 150,
            ..Default::default()
        });
        assert!(
            leader
                .fleet
                .overview_json(&admin_principal())
                .contains("\"workers_stale\":")
        );
        assert!(
            leader
                .fleet
                .workers_json(&admin_principal())
                .contains("\"stale\"")
        );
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
            (Method::GET, "/api/v1/capture/stream"),
            (Method::GET, "/api/v1/workers/connect"),
            (Method::POST, "/api/v1/collectors/test"),
            (Method::POST, "/api/v1/found"),
            (Method::GET, "/api/v1/audit"),
            (Method::GET, "/api/v1/agents"),
            (Method::GET, "/api/v1/patterns"),
            (Method::GET, "/api/v1/log-types"),
            (Method::GET, "/api/v1/savings"),
            (Method::PUT, "/api/v1/savings/prices"),
            (Method::GET, "/api/v1/agents/prices"),
            (Method::GET, "/api/v1/agents/prices/listed?models=a"),
            (Method::PUT, "/api/v1/agents/prices"),
            (Method::GET, "/api/v1/alerts"),
            (Method::POST, "/api/v1/alerts/evaluate"),
            (Method::POST, "/api/v1/dlq/replay"),
            (Method::POST, "/api/v1/stored/send"),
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
        // An address cannot add lines to the request.
        for bad in ["http://a/x HTTP/1.1\r\nHost: b", "http://a/x y", "a\t:80"] {
            assert!(parse_probe_target("webhook", bad).is_err(), "{bad:?}");
        }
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
                    let _ = accept::http_server()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        let go_leader = start_leader(LeaderConfig {
            auth: AuthConfig::no_sign_in(),
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            gitops: GitOpsConfig {
                enabled: true,
                provider: "generic_http".to_owned(),
                api_base_url: format!("http://{go_addr}"),
                path_prefix: "groups".to_owned(),
                group: "default".to_owned(),
                auto_deploy: true,
                poll_interval_ms: 1_000,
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
        // What changes there is found without being asked.
        "[pii]\nenabled = false\n".clone_into(&mut go_store.lock().unwrap());
        for _ in 0..100 {
            if go_leader.fleet.get_bundle("default", 2).is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let found = go_leader.fleet.get_bundle("default", 2).unwrap();
        assert_eq!(found.config_toml, "[pii]\nenabled = false\n");
        assert_eq!(found.author, "git");
        go_leader.shutdown().await;
        go_srv.abort();

        // Test bind collision error on run_leader_until_signal
        let mut sink_out = Vec::new();
        assert!(
            run_leader_until_signal(
                LeaderConfig {
                    auth: AuthConfig::no_sign_in(),
                    bind_addr: authed_leader.addr,
                    ..Default::default()
                },
                None,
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
            auth: AuthConfig::no_sign_in(),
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
            auth: AuthConfig::no_sign_in(),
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
            auth: AuthConfig::no_sign_in(),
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
            auth: AuthConfig::no_sign_in(),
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
            auth: AuthConfig::no_sign_in(),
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
                    let _ = accept::http_server()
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
                    let builder = accept::http_server();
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
            auth: AuthConfig::no_sign_in(),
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
                    let _ = accept::http_server()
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

    /// A machine that answers every search with `status` and `answer`.
    async fn spawn_answering_machine(
        status: StatusCode,
        answer: String,
    ) -> (SocketAddr, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let answer = answer.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        assert_eq!(req.uri().path(), "/api/v1/search");
                        let resp = json_resp(status, answer.clone());
                        async { Ok::<_, Infallible>(resp) }
                    });
                    let _ = accept::http_server()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        (addr, task)
    }

    #[tokio::test]
    async fn a_machine_searches_where_the_leader_cannot_read_the_storage() {
        let report = crate::search::SearchReport {
            rows_matched: 7,
            files_scanned: 2,
            ..Default::default()
        };
        let bad_query = json_error("unknown pipe command");
        let (good, good_task) = spawn_answering_machine(StatusCode::OK, report.to_json()).await;
        let (strict, strict_task) =
            spawn_answering_machine(StatusCode::BAD_REQUEST, bad_query).await;
        let leader = start_leader(LeaderConfig {
            auth: AuthConfig::no_sign_in(),
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            ..Default::default()
        })
        .await
        .unwrap();
        let client = build_http_client(&ClientTlsConfig::default(), false).unwrap();
        let ask = async |path: &str, body: String| {
            let req = Request::builder()
                .method(Method::POST)
                .uri(format!("http://{}{path}", leader.addr))
                .body(Full::new(Bytes::from(body)))
                .unwrap();
            let resp = client.request(req).await.unwrap();
            let status = resp.status();
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            (status, String::from_utf8(body.to_vec()).unwrap())
        };
        // Nothing listens at the address of the storage.
        let search = crate::search::SearchRequest {
            source: "s3://company-logs/web".to_owned(),
            endpoint: "http://127.0.0.1:9".to_owned(),
            allow_http: true,
            ..Default::default()
        }
        .to_json();

        let (status, body) = ask("/api/v1/search", search.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

        let join = async |id: &str, addr: SocketAddr| {
            let hb = WorkerHeartbeat {
                worker_id: id.to_owned(),
                group: "default".to_owned(),
                hallow_version: crate::VERSION.to_owned(),
                admin_url: format!("http://{addr}"),
                ..Default::default()
            };
            let (status, body) = ask("/api/v1/workers/heartbeat", hb.to_json()).await;
            assert_eq!(status, StatusCode::OK, "{body}");
        };
        join("web-2", good).await;
        for _ in 0..2 {
            let (status, body) = ask("/api/v1/search", search.clone()).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let found = crate::search::SearchReport::from_json(body.as_bytes()).unwrap();
            assert_eq!((found.rows_matched, found.workers_queried), (7, 1));
        }

        // What the machine says about the search is shown.
        join("web-1", strict).await;
        let (status, body) = ask("/api/v1/search", search).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("web-1: unknown pipe command"), "{body}");

        good_task.abort();
        strict_task.abort();
        leader.shutdown().await;
    }

    #[tokio::test]
    async fn leader_pipeline_test_api_runs_inline_and_active_bundle_suites() {
        let leader = start_leader(LeaderConfig {
            auth: AuthConfig::no_sign_in(),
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
            auth: AuthConfig::no_sign_in(),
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
                    let _ = accept::http_server()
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
            auth: AuthConfig::no_sign_in(),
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

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_next_leader_has_the_records_searches_and_alerts() {
        let dir = std::env::temp_dir().join(format!("hallow-next-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let settings = |name: &str| LeaderConfig {
            auth: AuthConfig::no_sign_in(),
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            data_dir: Some(dir.join(name)),
            ha: LeaderHaConfig {
                enabled: true,
                store_uri: format!("file://{}", dir.join("shared").display()),
                node_id: name.to_owned(),
                lease_ttl_ms: 1_000,
                renew_interval_ms: 250,
                ..Default::default()
            },
            ..Default::default()
        };
        let until = async |is_so: &dyn Fn() -> bool| {
            for _ in 0..200 {
                if is_so() {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            false
        };
        let first = start_leader(settings("first")).await.unwrap();
        let second = start_leader(settings("second")).await.unwrap();
        let is_active = |leader: &RunningLeader| leader.fleet.ha.as_ref().unwrap().is_active();
        assert!(is_active(&first) && !is_active(&second));
        let person = Principal::local_admin();
        let record = |leader: &RunningLeader, what: &str| {
            leader.fleet.audit.record(&person, what, "", "ok", "");
        };
        let search = r#"{"name":"errors","query":"severity=ERROR","source":"file:///x"}"#;
        let alert = r#"{"name":"many","query":"stats count()","source":"file:///x","signal":"logs",
            "lookback_secs":300,"interval_secs":60,"condition_op":"gte","threshold":3,
            "notify_kind":"webhook","notify_url":"http://127.0.0.1:1/a","notify_token":"tok-1",
            "cooldown_secs":300,"enabled":false}"#;
        first.fleet.saved_queries.upsert_from_json(search).unwrap();
        first.fleet.cold_alerts.upsert_from_json(alert).unwrap();
        record(&first, "test.first");
        let shared = dir.join("shared/state");
        let has = |file: &str, text: &str| {
            fs::read_to_string(shared.join(file)).is_ok_and(|saved| saved.contains(text))
        };
        let is_shared =
            || has("cold_alerts.json", "tok-1") && has("audit/0000000000.jsonl", "test.first");
        assert!(until(&is_shared).await);

        first.crash_without_release().await;
        assert!(until(&|| is_active(&second)).await);
        let all = |leader: &RunningLeader, what: &str| {
            let fleet = &leader.fleet;
            assert!(fleet.audit.verify_chain().valid);
            assert!(fleet.saved_queries.list_json().contains("errors"));
            assert!(fleet.cold_alerts.stored_json().contains("tok-1"));
            assert_eq!(fleet.audit.query(None, Some("test.first"), 9).len(), 1);
            assert_eq!(fleet.audit.query(None, Some(what), 9).len(), 1);
        };
        record(&second, "test.second");
        all(&second, "test.second");
        // One that stops in order says everything before.
        second.shutdown().await;
        let first = start_leader(settings("first")).await.unwrap();
        assert!(until(&|| is_active(&first)).await);
        all(&first, "test.second");
        first.shutdown().await;
        let _ = fs::remove_dir_all(&dir);
    }
}
