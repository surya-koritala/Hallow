// SPDX-License-Identifier: LicenseRef-Hallow-Enterprise
//! Pure-Rust HTTPS `GitOps` Bundle Sync (`GitHub`, `GitLab`, and Generic HTTP)
//! for `hallow leader` (`#![forbid(unsafe_code)]`, 0 external crates, no `git` binary).

#![forbid(unsafe_code)]

use crate::config::{ClientTlsConfig, HallowConfig, LogLevel};
use crate::control::change::{hide_secrets, restore_secrets};
use crate::control::hex_encode;
use crate::destinations::push_json_str;
use crate::enterprise::auth::{Principal, Role};
use crate::enterprise::fleet::{BundleVersion, FleetManager};
use crate::obslog::log_event;
use crate::sources::collectors::encode_base64;
use crate::sources::{mini_json, resolve_secret, unix_now_ns};
use crate::tls::{HallowHttpClient, build_http_client};
use bytes::Bytes;
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, ETAG, HeaderValue, USER_AGENT};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use ring::digest;
use serde::Deserialize;
use std::fmt::Write as _;
use std::sync::RwLock;
use std::time::Duration;

const DEFAULT_GITHUB_API_BASE: &str = "https://api.github.com";
const DEFAULT_GITLAB_API_BASE: &str = "https://gitlab.com/api/v4";
const GITHUB_API_VERSION: &str = "2022-11-28";
const GITOPS_HTTP_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_GITOPS_BODY_BYTES: usize = 4 * 1024 * 1024;

// ============================================================================
// 1. Provider, Configuration & Status Types
// ============================================================================

/// Supported pure-Rust HTTPS `GitOps` backing providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitOpsProvider {
    /// `GitHub` Contents REST API (`/repos/{repo}/contents/{path}`).
    Github,
    /// `GitLab` Repository Files REST API (`/projects/{id}/repository/files/{path}`).
    Gitlab,
    /// Generic HTTP/HTTPS endpoint serving and accepting raw TOML bundles.
    GenericHttp,
}

impl GitOpsProvider {
    /// Canonical lowercase provider identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Github => "github",
            Self::Gitlab => "gitlab",
            Self::GenericHttp => "generic_http",
        }
    }

    /// Parse a case-insensitive provider name into a [`GitOpsProvider`].
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "github" | "gh" => Some(Self::Github),
            "gitlab" | "gl" => Some(Self::Gitlab),
            "generic_http" | "generic-http" | "http" | "https" => Some(Self::GenericHttp),
            _ => None,
        }
    }
}

/// Declarative `[gitops]` configuration for `hallow leader`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GitOpsConfig {
    /// Enable remote `GitOps` pull/push synchronization.
    pub enabled: bool,
    /// Backing provider: `"github"`, `"gitlab"`, or `"generic_http"`.
    pub provider: String,
    /// Provider API base URL (defaults to `https://api.github.com` for `github`
    /// and `https://gitlab.com/api/v4` for `gitlab`).
    pub api_base_url: String,
    /// Repository slug (e.g. `"org/hallow-configs"`). Required for `github`/`gitlab`.
    pub repo: String,
    /// Branch or ref to read from and commit to (default `"main"`).
    pub branch: String,
    /// Directory prefix holding `<group>.toml` files (default `"groups"`).
    pub path_prefix: String,
    /// Default worker group name targeted by pull sync (default `"default"`).
    pub group: String,
    /// Literal API token (prefer `token_env` in production).
    pub token: String,
    /// Environment variable name supplying the provider API token.
    pub token_env: String,
    /// Automatically upload and deploy drifted bundles during `pull_sync`.
    pub auto_deploy: bool,
    /// Rollout percentage (`1..=100`, default `100`) used when deploying synced bundles.
    pub canary_pct: u8,
    /// How often the leader looks for changes of `group`, in milliseconds. `0` is never, and the
    /// default is `30_000`.
    pub poll_interval_ms: u64,
    /// Outbound TLS / mTLS settings for talking to the `GitOps` endpoint.
    pub tls: ClientTlsConfig,
}

impl Default for GitOpsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: "github".to_owned(),
            api_base_url: String::new(),
            repo: String::new(),
            branch: "main".to_owned(),
            path_prefix: "groups".to_owned(),
            group: "default".to_owned(),
            token: String::new(),
            token_env: String::new(),
            auto_deploy: false,
            canary_pct: 100,
            poll_interval_ms: 30_000,
            tls: ClientTlsConfig::default(),
        }
    }
}

impl GitOpsConfig {
    /// Resolve the effective provider API token (`token_env` overrides literal `token`).
    pub fn resolve_token(&self) -> Option<String> {
        resolve_secret(&self.token_env, &self.token).and_then(|raw| {
            let trimmed = raw.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_owned())
        })
    }
}

/// Snapshot of the last observed `GitOps` synchronization state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GitOpsStatus {
    pub enabled: bool,
    pub provider: String,
    pub repo: String,
    pub branch: String,
    pub group: String,
    pub state: String,
    pub remote_blob_sha: String,
    pub remote_content_sha256: String,
    pub local_sha256: String,
    pub active_version: u64,
    pub last_sync_ns: u64,
    pub last_error: String,
}

impl GitOpsStatus {
    /// Serialize the status snapshot as compact JSON.
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(256);
        let _ = write!(out, "{{\"enabled\":{},\"provider\":", self.enabled);
        push_json_str(&mut out, &self.provider);
        out.push_str(",\"repo\":");
        push_json_str(&mut out, &self.repo);
        out.push_str(",\"branch\":");
        push_json_str(&mut out, &self.branch);
        out.push_str(",\"group\":");
        push_json_str(&mut out, &self.group);
        out.push_str(",\"state\":");
        push_json_str(&mut out, &self.state);
        out.push_str(",\"remote_blob_sha\":");
        push_json_str(&mut out, &self.remote_blob_sha);
        out.push_str(",\"remote_content_sha256\":");
        push_json_str(&mut out, &self.remote_content_sha256);
        out.push_str(",\"local_sha256\":");
        push_json_str(&mut out, &self.local_sha256);
        let _ = write!(
            out,
            ",\"active_version\":{},\"last_sync_ns\":{},\"last_error\":",
            self.active_version, self.last_sync_ns
        );
        push_json_str(&mut out, &self.last_error);
        out.push('}');
        out
    }
}

// ============================================================================
// 2. Pure-Rust Base64 Decoder & RFC 3986 Percent-Encoder
// ============================================================================

/// Percent-encode a string using RFC 3986 unreserved characters (`A-Za-z0-9-._~`).
pub fn url_encode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

/// Decode standard RFC 4648 `Base64` while stripping ASCII whitespace
/// (such as the embedded newlines inserted by the `GitHub` Contents API).
///
/// # Errors
/// Returns a diagnostic string on invalid characters, malformed padding, or truncated input.
pub fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.is_empty() {
        return Ok(Vec::new());
    }

    let data = if let Some(pad_start) = clean.iter().position(|&b| b == b'=') {
        if !clean[pad_start..].iter().all(|&b| b == b'=') {
            return Err("invalid Base64: padding '=' appears before end of input".to_owned());
        }
        let pad_len = clean.len() - pad_start;
        if pad_len > 2 || !clean.len().is_multiple_of(4) {
            return Err("invalid Base64: malformed trailing padding".to_owned());
        }
        &clean[..pad_start]
    } else {
        clean.as_slice()
    };

    if data.len() % 4 == 1 {
        return Err("invalid Base64: truncated trailing quantum".to_owned());
    }

    let mut out = Vec::with_capacity((data.len() * 3) / 4);
    let mut i = 0;
    while i < data.len() {
        let v0 = b64_std_val(data[i])?;
        let Some(&b1) = data.get(i + 1) else {
            return Err("invalid Base64: truncated trailing quantum".to_owned());
        };
        let v1 = b64_std_val(b1)?;
        out.push((v0 << 2) | (v1 >> 4));
        if let Some(&b2) = data.get(i + 2) {
            let v2 = b64_std_val(b2)?;
            out.push((v1 << 4) | (v2 >> 2));
            if let Some(&b3) = data.get(i + 3) {
                let v3 = b64_std_val(b3)?;
                out.push((v2 << 6) | v3);
            }
        }
        i += 4;
    }
    Ok(out)
}

#[inline]
fn b64_std_val(b: u8) -> Result<u8, String> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(format!("invalid Base64 byte 0x{b:02X}")),
    }
}

fn encode_path_segments(path: &str) -> String {
    path.split('/')
        .map(url_encode)
        .collect::<Vec<_>>()
        .join("/")
}

fn build_file_path(path_prefix: &str, group: &str) -> Result<String, String> {
    let clean_group = group.trim();
    if clean_group.is_empty()
        || clean_group.len() > 64
        || clean_group.contains("..")
        || !clean_group
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(
            "gitops group name must be 1..=64 ASCII [A-Za-z0-9._-] without '..'".to_owned(),
        );
    }

    let prefix = path_prefix.trim().trim_matches('/');
    if prefix.is_empty() {
        return Ok(format!("{clean_group}.toml"));
    }
    if prefix.split('/').any(|seg| seg.is_empty() || seg == "..") || prefix.contains('\0') {
        return Err("gitops path_prefix contains invalid path segment".to_owned());
    }
    Ok(format!("{prefix}/{clean_group}.toml"))
}

fn resolve_api_base_url(provider: GitOpsProvider, raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if !trimmed.is_empty() {
        return Ok(trimmed.to_owned());
    }
    match provider {
        GitOpsProvider::Github => Ok(DEFAULT_GITHUB_API_BASE.to_owned()),
        GitOpsProvider::Gitlab => Ok(DEFAULT_GITLAB_API_BASE.to_owned()),
        GitOpsProvider::GenericHttp => {
            Err("gitops api_base_url is required for generic_http provider".to_owned())
        }
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex_encode(digest::digest(&digest::SHA256, bytes).as_ref())
}

fn parse_u64_slice(raw: &[u8]) -> u64 {
    std::str::from_utf8(raw)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

// ============================================================================
// 3. GitOpsManager (Pull Sync, Drift Detection, Auto-Deploy & Push Commit)
// ============================================================================

#[derive(Debug)]
struct RemoteFile {
    blob_sha: String,
    content: String,
}

#[derive(Debug, Default)]
struct GroupSnapshot {
    active_version: u64,
    latest_version: u64,
    active_sha256: String,
    active: Option<BundleVersion>,
    latest: Option<BundleVersion>,
}

/// Whether the settings in Git are those of `bundle`. Tokens and passwords are not in Git.
fn is_same(remote: &str, bundle: &BundleVersion) -> bool {
    bundle.config_toml == remote || hide_secrets(&bundle.config_toml) == remote
}

/// Thread-safe pure-Rust HTTPS `GitOps` synchronizer attached to a `hallow leader`.
#[derive(Debug)]
pub struct GitOpsManager {
    cfg: GitOpsConfig,
    provider: GitOpsProvider,
    api_base_url: String,
    repo: String,
    branch: String,
    default_group: String,
    http_client: HallowHttpClient,
    status: RwLock<GitOpsStatus>,
}

impl GitOpsManager {
    /// Construct and validate a [`GitOpsManager`] from [`GitOpsConfig`].
    ///
    /// # Errors
    /// Returns a diagnostic string if the provider, rollout percentage, repository/URL
    /// fields (when enabled), or outbound TLS configuration is invalid.
    pub fn new(cfg: GitOpsConfig) -> Result<Self, String> {
        let provider = GitOpsProvider::parse(&cfg.provider)
            .ok_or_else(|| format!("unsupported gitops provider '{}'", cfg.provider))?;
        let repo = cfg.repo.trim().trim_matches('/').to_owned();
        let branch = if cfg.branch.trim().is_empty() {
            "main".to_owned()
        } else {
            cfg.branch.trim().to_owned()
        };
        let default_group = if cfg.group.trim().is_empty() {
            "default".to_owned()
        } else {
            cfg.group.trim().to_owned()
        };

        let api_base_url = if cfg.enabled {
            if !(1..=100).contains(&cfg.canary_pct) {
                return Err("gitops canary_pct must be within 1..=100".to_owned());
            }
            if provider != GitOpsProvider::GenericHttp && repo.is_empty() {
                return Err(format!(
                    "gitops repo is required for '{}' provider",
                    provider.as_str()
                ));
            }
            resolve_api_base_url(provider, &cfg.api_base_url)?
        } else {
            cfg.api_base_url.trim().trim_end_matches('/').to_owned()
        };

        let http_client = build_http_client(&cfg.tls, false)
            .map_err(|e| format!("failed creating gitops HTTP client: {e}"))?;

        let initial_state = if cfg.enabled { "idle" } else { "disabled" };
        let initial_status = GitOpsStatus {
            enabled: cfg.enabled,
            provider: provider.as_str().to_owned(),
            repo: repo.clone(),
            branch: branch.clone(),
            group: default_group.clone(),
            state: initial_state.to_owned(),
            ..GitOpsStatus::default()
        };

        Ok(Self {
            cfg,
            provider,
            api_base_url,
            repo,
            branch,
            default_group,
            http_client,
            status: RwLock::new(initial_status),
        })
    }

    /// Return whether `GitOps` synchronization is enabled.
    pub const fn is_enabled(&self) -> bool {
        self.cfg.enabled
    }

    /// Return a cloned snapshot of the current [`GitOpsStatus`].
    pub fn status(&self) -> GitOpsStatus {
        self.status
            .read()
            .map_or_else(|_| GitOpsStatus::default(), |g| g.clone())
    }

    /// Return the current [`GitOpsStatus`] serialized as compact JSON.
    pub fn status_json(&self) -> String {
        self.status().to_json()
    }

    /// Pull `{path_prefix}/{group}.toml` from the remote provider, detect drift against the
    /// active bundle in `fleet`, and optionally upload + deploy when `force_deploy || auto_deploy`.
    ///
    /// # Errors
    /// Returns a diagnostic string when disabled, when the remote fetch or `Base64` decode fails,
    /// when the remote TOML fails strict schema validation, or when bundle deployment fails.
    pub async fn pull_sync(
        &self,
        fleet: &FleetManager,
        principal: &Principal,
        override_group: Option<&str>,
        force_deploy: bool,
    ) -> Result<GitOpsStatus, String> {
        if !self.cfg.enabled {
            return Err("gitops sync is disabled".to_owned());
        }

        let group = override_group
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.default_group);
        let file_path = match build_file_path(&self.cfg.path_prefix, group) {
            Ok(p) => p,
            Err(e) => {
                self.record_error(group, &e);
                return Err(e);
            }
        };

        let remote = match self.fetch_remote_file(&file_path).await {
            Ok(Some(f)) => f,
            Ok(None) => {
                let err = format!("remote file '{file_path}' not found (HTTP 404)");
                self.record_error(group, &err);
                return Err(err);
            }
            Err(e) => {
                self.record_error(group, &e);
                return Err(e);
            }
        };

        if let Err(e) = toml::from_str::<toml::Table>(&remote.content) {
            let err = format!("invalid remote TOML in '{file_path}': {e}");
            self.record_error(group, &err);
            return Err(err);
        }

        let remote_sha = sha256_hex(remote.content.as_bytes());
        let snap = match read_group_snapshot(fleet, group) {
            Ok(s) => s,
            Err(e) => {
                self.record_error(group, &e);
                return Err(e);
            }
        };
        let now_there = snap.active.as_ref().or(snap.latest.as_ref());
        let now_there = now_there.map_or("", |bundle| bundle.config_toml.as_str());
        let restored =
            restore_secrets(&remote.content, now_there).map_err(|e| e.message().to_owned());
        let checked = restored.and_then(|settings: String| {
            HallowConfig::from_toml_str(&settings).map_err(|e| e.to_string())?;
            Ok(settings)
        });
        let settings = match checked {
            Ok(settings) => settings,
            Err(e) => {
                let err = format!("invalid remote TOML in '{file_path}': {e}");
                self.record_error(group, &err);
                return Err(err);
            }
        };

        let now = unix_now_ns();
        let (state, local_sha256, active_version) = match self.apply_or_detect_drift(
            fleet,
            principal,
            group,
            (&remote.content, &settings),
            &snap,
            force_deploy,
        ) {
            Ok(res) => res,
            Err(e) => {
                self.record_error(group, &e);
                return Err(e);
            }
        };

        let status = GitOpsStatus {
            enabled: true,
            provider: self.provider.as_str().to_owned(),
            repo: self.repo.clone(),
            branch: self.branch.clone(),
            group: group.to_owned(),
            state: state.to_owned(),
            remote_blob_sha: remote.blob_sha,
            remote_content_sha256: remote_sha,
            local_sha256,
            active_version,
            last_sync_ns: now,
            last_error: String::new(),
        };
        self.set_status(status.clone());
        Ok(status)
    }

    /// Look for changes in Git until `stop`, and deploy them with `auto_deploy`.
    pub(super) async fn keep_in_sync(
        &self,
        fleet: &FleetManager,
        mut stop: tokio::sync::watch::Receiver<bool>,
    ) {
        if !self.cfg.enabled || self.cfg.poll_interval_ms == 0 {
            return;
        }
        let every = Duration::from_millis(self.cfg.poll_interval_ms.max(1_000));
        let mut tick = tokio::time::interval(every);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let git = Principal {
            subject: "git".to_owned(),
            role: Role::Admin,
            groups: vec!["*".to_owned()],
            auth_method: "gitops".to_owned(),
        };
        let mut last_error = String::new();
        loop {
            tokio::select! {
                _ = stop.changed() => return,
                _ = tick.tick() => {}
            }
            if fleet.ha.as_ref().is_some_and(|ha| !ha.is_active()) {
                continue;
            }
            let error = self.pull_sync(fleet, &git, None, false).await.err();
            let error = error.unwrap_or_default();
            if !error.is_empty() && error != last_error {
                log_event(LogLevel::Warn, "gitops_sync_failed", &[("error", &error)]);
            }
            last_error = error;
        }
    }

    /// Push the selected (or active / latest) bundle for `group` to the remote `GitOps` store
    /// using HTTP `PUT` and record a `gitops.push` audit entry in `fleet.audit`. Tokens and
    /// passwords are written as `(hidden)`, and [`Self::pull_sync`] puts those of the group back.
    ///
    /// # Errors
    /// Returns a diagnostic string when disabled, when the group or bundle is missing, or when
    /// the remote `PUT` request fails.
    pub async fn push_bundle(
        &self,
        fleet: &FleetManager,
        principal: &Principal,
        group: &str,
        version: Option<u64>,
        message: &str,
    ) -> Result<GitOpsStatus, String> {
        if !self.cfg.enabled {
            return Err("gitops sync is disabled".to_owned());
        }

        let clean_group = group.trim();
        let file_path = match build_file_path(&self.cfg.path_prefix, clean_group) {
            Ok(p) => p,
            Err(e) => {
                self.record_error(clean_group, &e);
                return Err(e);
            }
        };

        let snap = match read_group_snapshot(fleet, clean_group) {
            Ok(s) => s,
            Err(e) => {
                self.record_error(clean_group, &e);
                return Err(e);
            }
        };

        let target_ver = version.unwrap_or(if snap.active_version > 0 {
            snap.active_version
        } else {
            snap.latest_version
        });
        if target_ver == 0 {
            let err = format!("worker group '{clean_group}' has no bundles to push");
            self.record_error(clean_group, &err);
            return Err(err);
        }

        let Some(bundle) = fleet.get_bundle(clean_group, target_ver) else {
            let err = format!("bundle v{target_ver} not found in group '{clean_group}'");
            self.record_error(clean_group, &err);
            return Err(err);
        };

        let commit_msg = if message.trim().is_empty() {
            format!("chore(gitops): sync {clean_group} v{target_ver}")
        } else {
            message.trim().to_owned()
        };

        let settings = hide_secrets(&bundle.config_toml);
        let remote_blob_sha = match self
            .put_remote_file(&file_path, &settings, &commit_msg)
            .await
        {
            Ok(sha) => sha,
            Err(e) => {
                self.record_error(clean_group, &e);
                return Err(e);
            }
        };

        let content_sha = sha256_hex(settings.as_bytes());
        let short_sha = content_sha.get(..12).unwrap_or(&content_sha);
        fleet.audit.record(
            principal,
            "gitops.push",
            &format!("{clean_group}:v{}", bundle.version),
            "ok",
            &format!(
                "provider={} repo={} branch={} sha256={short_sha} msg={commit_msg}",
                self.provider.as_str(),
                self.repo,
                self.branch
            ),
        );

        let status = GitOpsStatus {
            enabled: true,
            provider: self.provider.as_str().to_owned(),
            repo: self.repo.clone(),
            branch: self.branch.clone(),
            group: clean_group.to_owned(),
            state: "in_sync".to_owned(),
            remote_blob_sha,
            remote_content_sha256: content_sha,
            local_sha256: bundle.sha256,
            active_version: bundle.version,
            last_sync_ns: unix_now_ns(),
            last_error: String::new(),
        };
        self.set_status(status.clone());
        Ok(status)
    }

    // ------------------------------------------------------------------------
    // Internal Status & Drift Helpers
    // ------------------------------------------------------------------------

    fn set_status(&self, next: GitOpsStatus) {
        if let Ok(mut guard) = self.status.write() {
            *guard = next;
        }
    }

    fn record_error(&self, group: &str, err: &str) {
        if let Ok(mut guard) = self.status.write() {
            group.clone_into(&mut guard.group);
            "error".clone_into(&mut guard.state);
            guard.last_sync_ns = unix_now_ns();
            err.clone_into(&mut guard.last_error);
        }
    }

    /// `settings` are those in `remote`, with tokens and passwords.
    fn apply_or_detect_drift(
        &self,
        fleet: &FleetManager,
        principal: &Principal,
        group: &str,
        (remote, settings): (&str, &str),
        snap: &GroupSnapshot,
        force_deploy: bool,
    ) -> Result<(&'static str, String, u64), String> {
        let is = |bundle: &Option<BundleVersion>| {
            bundle
                .as_ref()
                .is_some_and(|bundle| is_same(remote, bundle))
        };
        if is(&snap.active) {
            return Ok(("in_sync", snap.active_sha256.clone(), snap.active_version));
        }
        // (these were deployed already: only some machines have them so far, or somebody went back)
        let is_known = is(&snap.latest);
        if !force_deploy && (!self.cfg.auto_deploy || is_known) {
            return Ok(("drifted", snap.active_sha256.clone(), snap.active_version));
        }

        let desc = format!("GitOps pull ({})", self.branch);
        let bundle = fleet.upload_bundle(principal, group, settings, &desc)?;
        let (active_ver, _, _) =
            fleet.deploy_bundle(principal, group, bundle.version, self.cfg.canary_pct)?;
        let short_sha = bundle.sha256.get(..12).unwrap_or(&bundle.sha256);
        fleet.audit.record(
            principal,
            "gitops.pull",
            &format!("{group}:v{}", bundle.version),
            "ok",
            &format!(
                "provider={} branch={} sha256={short_sha} canary_pct={}",
                self.provider.as_str(),
                self.branch,
                self.cfg.canary_pct
            ),
        );
        let local_sha = if active_ver == bundle.version {
            bundle.sha256
        } else {
            snap.active_sha256.clone()
        };
        Ok(("in_sync", local_sha, active_ver))
    }

    // ------------------------------------------------------------------------
    // Provider HTTP Operations
    // ------------------------------------------------------------------------

    fn user_agent() -> Result<HeaderValue, String> {
        HeaderValue::from_str(&format!("Hallow-GitOps/{}", crate::VERSION))
            .map_err(|e| format!("invalid User-Agent header: {e}"))
    }

    fn bearer_header(&self) -> Result<Option<HeaderValue>, String> {
        self.cfg
            .resolve_token()
            .map(|tok| {
                HeaderValue::from_str(&format!("Bearer {tok}"))
                    .map_err(|e| format!("invalid Authorization header value: {e}"))
            })
            .transpose()
    }

    fn gitlab_token_header(&self) -> Result<Option<HeaderValue>, String> {
        self.cfg
            .resolve_token()
            .map(|tok| {
                HeaderValue::from_str(&tok)
                    .map_err(|e| format!("invalid PRIVATE-TOKEN header value: {e}"))
            })
            .transpose()
    }

    async fn send_request(&self, req: Request<Full<Bytes>>) -> Result<Response<Incoming>, String> {
        tokio::time::timeout(GITOPS_HTTP_TIMEOUT, self.http_client.request(req))
            .await
            .map_err(|_| {
                format!(
                    "gitops {} request timed out after {}s",
                    self.provider.as_str(),
                    GITOPS_HTTP_TIMEOUT.as_secs()
                )
            })?
            .map_err(|e| format!("gitops {} request failed: {e}", self.provider.as_str()))
    }

    async fn fetch_remote_file(&self, file_path: &str) -> Result<Option<RemoteFile>, String> {
        match self.provider {
            GitOpsProvider::Github => self.fetch_github_file(file_path).await,
            GitOpsProvider::Gitlab => self.fetch_gitlab_file(file_path).await,
            GitOpsProvider::GenericHttp => self.fetch_generic_http_file(file_path).await,
        }
    }

    async fn fetch_github_file(&self, file_path: &str) -> Result<Option<RemoteFile>, String> {
        let url = format!(
            "{}/repos/{}/contents/{}?ref={}",
            self.api_base_url,
            encode_path_segments(&self.repo),
            encode_path_segments(file_path),
            url_encode(&self.branch)
        );
        let mut builder = Request::builder()
            .method(Method::GET)
            .uri(&url)
            .header(ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .header(USER_AGENT, Self::user_agent()?);
        if let Some(auth) = self.bearer_header()? {
            builder = builder.header(AUTHORIZATION, auth);
        }
        let req = builder
            .body(Full::new(Bytes::new()))
            .map_err(|e| format!("failed building GitHub GET request: {e}"))?;

        let resp = self.send_request(req).await?;
        let status = resp.status();
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(format!("GitHub GET returned HTTP {status}"));
        }
        let body = read_limited_body(resp).await?;
        parse_base64_file_json(&body, "GitHub", "sha", "commit_id").map(Some)
    }

    async fn fetch_gitlab_file(&self, file_path: &str) -> Result<Option<RemoteFile>, String> {
        let url = format!(
            "{}/projects/{}/repository/files/{}?ref={}",
            self.api_base_url,
            url_encode(&self.repo),
            url_encode(file_path),
            url_encode(&self.branch)
        );
        let mut builder = Request::builder()
            .method(Method::GET)
            .uri(&url)
            .header(ACCEPT, "application/json")
            .header(USER_AGENT, Self::user_agent()?);
        if let Some(tok) = self.gitlab_token_header()? {
            builder = builder.header("PRIVATE-TOKEN", tok);
        }
        let req = builder
            .body(Full::new(Bytes::new()))
            .map_err(|e| format!("failed building GitLab GET request: {e}"))?;

        let resp = self.send_request(req).await?;
        let status = resp.status();
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(format!("GitLab GET returned HTTP {status}"));
        }
        let body = read_limited_body(resp).await?;
        parse_base64_file_json(&body, "GitLab", "blob_id", "commit_id").map(Some)
    }

    async fn fetch_generic_http_file(&self, file_path: &str) -> Result<Option<RemoteFile>, String> {
        let url = format!("{}/{}", self.api_base_url, encode_path_segments(file_path));
        let mut builder = Request::builder()
            .method(Method::GET)
            .uri(&url)
            .header(ACCEPT, "application/toml, text/plain, */*")
            .header(USER_AGENT, Self::user_agent()?);
        if let Some(auth) = self.bearer_header()? {
            builder = builder.header(AUTHORIZATION, auth);
        }
        let req = builder
            .body(Full::new(Bytes::new()))
            .map_err(|e| format!("failed building generic HTTP GET request: {e}"))?;

        let resp = self.send_request(req).await?;
        let status = resp.status();
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(format!("generic HTTP GET returned HTTP {status}"));
        }
        let blob_sha = resp
            .headers()
            .get(ETAG)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        let body = read_limited_body(resp).await?;
        let content = String::from_utf8(body)
            .map_err(|e| format!("generic HTTP response is not valid UTF-8: {e}"))?;
        Ok(Some(RemoteFile { blob_sha, content }))
    }

    async fn put_remote_file(
        &self,
        file_path: &str,
        toml_body: &str,
        commit_msg: &str,
    ) -> Result<String, String> {
        match self.provider {
            GitOpsProvider::Github => self.put_github_file(file_path, toml_body, commit_msg).await,
            GitOpsProvider::Gitlab => self.put_gitlab_file(file_path, toml_body, commit_msg).await,
            GitOpsProvider::GenericHttp => self.put_generic_http_file(file_path, toml_body).await,
        }
    }

    async fn put_github_file(
        &self,
        file_path: &str,
        toml_body: &str,
        commit_msg: &str,
    ) -> Result<String, String> {
        let existing_sha = self
            .fetch_github_file(file_path)
            .await?
            .map(|f| f.blob_sha)
            .filter(|s| !s.is_empty());

        let b64 = encode_base64(toml_body.as_bytes());
        let mut payload = String::with_capacity(b64.len() + commit_msg.len() + 128);
        payload.push_str("{\"message\":");
        push_json_str(&mut payload, commit_msg);
        payload.push_str(",\"content\":");
        push_json_str(&mut payload, &b64);
        payload.push_str(",\"branch\":");
        push_json_str(&mut payload, &self.branch);
        if let Some(ref sha) = existing_sha {
            payload.push_str(",\"sha\":");
            push_json_str(&mut payload, sha);
        }
        payload.push('}');

        let url = format!(
            "{}/repos/{}/contents/{}",
            self.api_base_url,
            encode_path_segments(&self.repo),
            encode_path_segments(file_path)
        );
        let mut builder = Request::builder()
            .method(Method::PUT)
            .uri(&url)
            .header(ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", GITHUB_API_VERSION)
            .header(CONTENT_TYPE, "application/json")
            .header(USER_AGENT, Self::user_agent()?);
        if let Some(auth) = self.bearer_header()? {
            builder = builder.header(AUTHORIZATION, auth);
        }
        let req = builder
            .body(Full::new(Bytes::from(payload)))
            .map_err(|e| format!("failed building GitHub PUT request: {e}"))?;

        let resp = self.send_request(req).await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(format!("GitHub PUT returned HTTP {status}"));
        }
        let body = read_limited_body(resp).await?;
        let returned_sha = parse_github_push_sha(&body);
        Ok(if returned_sha.is_empty() {
            existing_sha.unwrap_or_default()
        } else {
            returned_sha
        })
    }

    async fn put_gitlab_file(
        &self,
        file_path: &str,
        toml_body: &str,
        commit_msg: &str,
    ) -> Result<String, String> {
        let b64 = encode_base64(toml_body.as_bytes());
        let mut payload = String::with_capacity(b64.len() + commit_msg.len() + 128);
        payload.push_str("{\"branch\":");
        push_json_str(&mut payload, &self.branch);
        payload.push_str(",\"encoding\":\"base64\",\"content\":");
        push_json_str(&mut payload, &b64);
        payload.push_str(",\"commit_message\":");
        push_json_str(&mut payload, commit_msg);
        payload.push('}');

        let url = format!(
            "{}/projects/{}/repository/files/{}",
            self.api_base_url,
            url_encode(&self.repo),
            url_encode(file_path)
        );
        // (GitLab only changes files that are there, and only makes those that are not)
        let is_new = self.fetch_gitlab_file(file_path).await?.is_none();
        let mut builder = Request::builder()
            .method(if is_new { Method::POST } else { Method::PUT })
            .uri(&url)
            .header(ACCEPT, "application/json")
            .header(CONTENT_TYPE, "application/json")
            .header(USER_AGENT, Self::user_agent()?);
        if let Some(tok) = self.gitlab_token_header()? {
            builder = builder.header("PRIVATE-TOKEN", tok);
        }
        let req = builder
            .body(Full::new(Bytes::from(payload)))
            .map_err(|e| format!("failed building GitLab PUT request: {e}"))?;

        let resp = self.send_request(req).await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(format!("GitLab PUT returned HTTP {status}"));
        }
        let body = read_limited_body(resp).await?;
        Ok(parse_gitlab_push_sha(&body))
    }

    async fn put_generic_http_file(
        &self,
        file_path: &str,
        toml_body: &str,
    ) -> Result<String, String> {
        let url = format!("{}/{}", self.api_base_url, encode_path_segments(file_path));
        let mut builder = Request::builder()
            .method(Method::PUT)
            .uri(&url)
            .header(CONTENT_TYPE, "application/toml")
            .header(USER_AGENT, Self::user_agent()?);
        if let Some(auth) = self.bearer_header()? {
            builder = builder.header(AUTHORIZATION, auth);
        }
        let req = builder
            .body(Full::new(Bytes::from(toml_body.to_owned())))
            .map_err(|e| format!("failed building generic HTTP PUT request: {e}"))?;

        let resp = self.send_request(req).await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(format!("generic HTTP PUT returned HTTP {status}"));
        }
        Ok(resp
            .headers()
            .get(ETAG)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_owned())
    }
}

// ============================================================================
// 4. Response & Fleet State Helpers
// ============================================================================

async fn read_limited_body(resp: Response<Incoming>) -> Result<Vec<u8>, String> {
    let mut body = resp.into_body();
    let mut out = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|e| format!("failed reading HTTP response body: {e}"))?;
        if let Ok(chunk) = frame.into_data() {
            if out.len().saturating_add(chunk.len()) > MAX_GITOPS_BODY_BYTES {
                return Err(format!(
                    "remote GitOps response exceeded {MAX_GITOPS_BODY_BYTES} byte limit"
                ));
            }
            out.extend_from_slice(&chunk);
        }
    }
    Ok(out)
}

fn parse_base64_file_json(
    body: &[u8],
    provider_label: &str,
    primary_sha_key: &str,
    fallback_sha_key: &str,
) -> Result<RemoteFile, String> {
    let mut primary_sha = String::new();
    let mut fallback_sha = String::new();
    let mut encoding = String::new();
    let mut content_b64 = String::new();
    let mut saw_content = false;

    let ok = mini_json::for_each_object_field(body, |k, v| {
        if k == primary_sha_key {
            primary_sha = mini_json::value_as_string(v);
        } else if k == fallback_sha_key {
            fallback_sha = mini_json::value_as_string(v);
        } else if k == "encoding" {
            encoding = mini_json::value_as_string(v);
        } else if k == "content" {
            content_b64 = mini_json::value_as_string(v);
            saw_content = true;
        }
    });
    if !ok {
        return Err(format!("invalid JSON response from {provider_label}"));
    }
    if !encoding.is_empty() && !encoding.eq_ignore_ascii_case("base64") {
        return Err(format!(
            "unsupported {provider_label} content encoding '{encoding}'"
        ));
    }
    if !saw_content {
        return Err(format!("{provider_label} response missing 'content' field"));
    }
    let decoded = decode_base64(&content_b64)
        .map_err(|e| format!("{provider_label} content Base64 decode failed: {e}"))?;
    let content = String::from_utf8(decoded)
        .map_err(|e| format!("{provider_label} decoded content is not valid UTF-8: {e}"))?;
    let blob_sha = if primary_sha.is_empty() {
        fallback_sha
    } else {
        primary_sha
    };
    Ok(RemoteFile { blob_sha, content })
}

fn parse_github_push_sha(body: &[u8]) -> String {
    let mut content_sha = String::new();
    let mut commit_sha = String::new();
    let _ = mini_json::for_each_object_field(body, |k, v| match k {
        "content" => {
            let _ = mini_json::for_each_object_field(v, |ck, cv| {
                if ck == "sha" {
                    content_sha = mini_json::value_as_string(cv);
                }
            });
        }
        "commit" => {
            let _ = mini_json::for_each_object_field(v, |ck, cv| {
                if ck == "sha" {
                    commit_sha = mini_json::value_as_string(cv);
                }
            });
        }
        _ => {}
    });
    if content_sha.is_empty() {
        commit_sha
    } else {
        content_sha
    }
}

fn parse_gitlab_push_sha(body: &[u8]) -> String {
    let mut blob_id = String::new();
    let mut commit_id = String::new();
    let _ = mini_json::for_each_object_field(body, |k, v| match k {
        "blob_id" => blob_id = mini_json::value_as_string(v),
        "commit_id" => commit_id = mini_json::value_as_string(v),
        _ => {}
    });
    if blob_id.is_empty() {
        commit_id
    } else {
        blob_id
    }
}

fn read_group_snapshot(fleet: &FleetManager, group: &str) -> Result<GroupSnapshot, String> {
    let json = fleet.group_bundles_json(group)?;
    let mut snap = GroupSnapshot::default();
    let ok = mini_json::for_each_object_field(json.as_bytes(), |k, v| match k {
        "active_version" => snap.active_version = parse_u64_slice(v),
        "bundles" => {
            let _ = mini_json::for_each_array_item(v, |item| {
                let mut ver = 0u64;
                let _ = mini_json::for_each_object_field(item, |bk, bv| {
                    if bk == "version" {
                        ver = parse_u64_slice(bv);
                    }
                });
                if ver > snap.latest_version {
                    snap.latest_version = ver;
                }
            });
        }
        _ => {}
    });
    if !ok {
        return Err(format!(
            "failed reading bundle metadata for group '{group}'"
        ));
    }
    snap.active = fleet.get_bundle(group, snap.active_version);
    snap.latest = fleet.get_bundle(group, snap.latest_version);
    if let Some(active) = &snap.active {
        snap.active_sha256.clone_from(&active.sha256);
    }
    Ok(snap)
}

// ============================================================================
// 5. Unit & Live Mock HTTP Integration Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enterprise::fleet::LeaderConfig;
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
    use std::collections::HashMap;
    use std::convert::Infallible;
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;
    use tokio::task::JoinHandle;

    #[derive(Debug, Clone)]
    struct RecordedReq {
        method: Method,
        path_and_query: String,
        headers: HashMap<String, String>,
        body: String,
    }

    #[derive(Debug, Default)]
    struct MockState {
        files: HashMap<String, (String, String)>,
        etags: HashMap<String, String>,
        requests: Vec<RecordedReq>,
    }

    fn admin_principal() -> Principal {
        Principal {
            subject: "gitops-admin".to_owned(),
            role: Role::Admin,
            groups: vec!["*".to_owned()],
            auth_method: "test".to_owned(),
        }
    }

    fn wrap_base64_lines(b64: &str, width: usize) -> String {
        let mut out = String::with_capacity(b64.len() + b64.len() / width + 2);
        for (i, ch) in b64.chars().enumerate() {
            if i > 0 && i % width == 0 {
                out.push('\n');
            }
            out.push(ch);
        }
        out.push('\n');
        out
    }

    fn json_response(status: StatusCode, body: String) -> Response<Full<Bytes>> {
        Response::builder()
            .status(status)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(body)))
            .unwrap()
    }

    async fn spawn_mock_server<F>(
        state: Arc<Mutex<MockState>>,
        handler: F,
    ) -> (SocketAddr, JoinHandle<()>)
    where
        F: Fn(&RecordedReq, &mut MockState) -> Response<Full<Bytes>> + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handler = Arc::new(handler);
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let st = Arc::clone(&state);
                let h = Arc::clone(&handler);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let st = Arc::clone(&st);
                        let h = Arc::clone(&h);
                        async move {
                            let method = req.method().clone();
                            let path_and_query = req.uri().path_and_query().map_or_else(
                                || req.uri().path().to_owned(),
                                |pq| pq.as_str().to_owned(),
                            );
                            let mut headers = HashMap::new();
                            for (name, val) in req.headers() {
                                if let Ok(s) = val.to_str() {
                                    headers
                                        .insert(name.as_str().to_ascii_lowercase(), s.to_owned());
                                }
                            }
                            let bytes = req.into_body().collect().await.unwrap().to_bytes();
                            let recorded = RecordedReq {
                                method,
                                path_and_query,
                                headers,
                                body: String::from_utf8_lossy(&bytes).into_owned(),
                            };
                            let mut guard = st.lock().unwrap();
                            guard.requests.push(recorded.clone());
                            let resp = h(&recorded, &mut guard);
                            Ok::<_, Infallible>(resp)
                        }
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        (addr, task)
    }

    #[test]
    fn provider_parse_helpers_and_config() {
        assert_eq!(
            GitOpsProvider::parse("github"),
            Some(GitOpsProvider::Github)
        );
        assert_eq!(
            GitOpsProvider::parse("GitLab"),
            Some(GitOpsProvider::Gitlab)
        );
        assert_eq!(
            GitOpsProvider::parse("generic_http"),
            Some(GitOpsProvider::GenericHttp)
        );
        assert_eq!(
            GitOpsProvider::parse("generic-http"),
            Some(GitOpsProvider::GenericHttp)
        );
        assert_eq!(
            GitOpsProvider::parse("https"),
            Some(GitOpsProvider::GenericHttp)
        );
        assert_eq!(GitOpsProvider::parse("svn"), None);
        assert_eq!(GitOpsProvider::Github.as_str(), "github");
        assert_eq!(GitOpsProvider::Gitlab.as_str(), "gitlab");
        assert_eq!(GitOpsProvider::GenericHttp.as_str(), "generic_http");

        assert_eq!(
            url_encode("org/sub repo/file-1_a.toml~"),
            "org%2Fsub%20repo%2Ffile-1_a.toml~"
        );

        let samples = [
            "",
            "f",
            "fo",
            "foo",
            "foob",
            "fooba",
            "foobar",
            "[pii]\nenabled = true\n",
        ];
        for s in samples {
            let encoded = wrap_base64_lines(&encode_base64(s.as_bytes()), 8);
            let decoded = decode_base64(&encoded).unwrap();
            assert_eq!(decoded, s.as_bytes());
        }
        assert!(decode_base64("abc").is_ok());
        assert!(decode_base64("a").is_err());
        assert!(decode_base64("ab=c").is_err());
        assert!(decode_base64("ab===").is_err());
        assert!(decode_base64("a?bc").is_err());
        assert!(decode_base64("a===").is_err());

        assert_eq!(
            build_file_path("groups", "default").unwrap(),
            "groups/default.toml"
        );
        assert_eq!(
            build_file_path("  /envs/prod/ ", "edge-1").unwrap(),
            "envs/prod/edge-1.toml"
        );
        assert_eq!(build_file_path("", "default").unwrap(), "default.toml");
        assert!(build_file_path("../etc", "default").is_err());
        assert!(build_file_path("groups", "../bad").is_err());
        assert!(build_file_path("groups", "a/b").is_err());

        let parsed: GitOpsConfig = toml::from_str(
            "enabled = true\nprovider = \"gitlab\"\nrepo = \"acme/cfg\"\nauto_deploy = true\n",
        )
        .unwrap();
        assert!(parsed.enabled);
        assert_eq!(parsed.provider, "gitlab");
        assert_eq!(parsed.branch, "main");
        assert_eq!(parsed.path_prefix, "groups");
        assert_eq!(parsed.canary_pct, 100);
        assert_eq!(parsed.poll_interval_ms, 30_000);
        assert!(toml::from_str::<GitOpsConfig>("unknown_key = 1\n").is_err());

        let st = GitOpsStatus {
            enabled: true,
            provider: "github".to_owned(),
            repo: "acme/cfg".to_owned(),
            branch: "main".to_owned(),
            group: "default".to_owned(),
            state: "in_sync".to_owned(),
            remote_blob_sha: "abc".to_owned(),
            remote_content_sha256: "def".to_owned(),
            local_sha256: "def".to_owned(),
            active_version: 2,
            last_sync_ns: 42,
            last_error: "quote \"test\"".to_owned(),
        };
        let json = st.to_json();
        assert!(json.contains("\"state\":\"in_sync\""));
        assert!(json.contains("\"active_version\":2"));
        assert!(json.contains("\"quote \\\"test\\\"\""));
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn github_pull_drift_deploy_in_sync_and_push() {
        let initial_toml = "[pii]\nenabled = true\n".to_owned();
        let state = Arc::new(Mutex::new(MockState::default()));
        state.lock().unwrap().files.insert(
            "groups/default.toml".to_owned(),
            (initial_toml.clone(), "gh-sha-v1".to_owned()),
        );

        let (addr, srv) = spawn_mock_server(Arc::clone(&state), |req, st| {
            let Some(rest) = req
                .path_and_query
                .strip_prefix("/repos/acme/hallow-configs/contents/")
            else {
                return json_response(
                    StatusCode::NOT_FOUND,
                    "{\"message\":\"not found\"}".to_owned(),
                );
            };
            let path = rest.split('?').next().unwrap_or(rest).to_owned();
            if req.method == Method::GET {
                let Some((toml, sha)) = st.files.get(&path) else {
                    return json_response(
                        StatusCode::NOT_FOUND,
                        "{\"message\":\"Not Found\"}".to_owned(),
                    );
                };
                let b64 = wrap_base64_lines(&encode_base64(toml.as_bytes()), 12);
                let mut body = String::from("{\"sha\":");
                push_json_str(&mut body, sha);
                body.push_str(",\"encoding\":\"base64\",\"content\":");
                push_json_str(&mut body, &b64);
                body.push('}');
                return json_response(StatusCode::OK, body);
            }
            if req.method == Method::PUT {
                let mut content_b64 = String::new();
                let mut expected_sha = String::new();
                let _ = mini_json::for_each_object_field(req.body.as_bytes(), |k, v| match k {
                    "content" => content_b64 = mini_json::value_as_string(v),
                    "sha" => expected_sha = mini_json::value_as_string(v),
                    _ => {}
                });
                if let Some((_, cur_sha)) = st.files.get(&path)
                    && expected_sha != *cur_sha
                {
                    return json_response(
                        StatusCode::CONFLICT,
                        "{\"message\":\"sha mismatch\"}".to_owned(),
                    );
                }
                let decoded = String::from_utf8(decode_base64(&content_b64).unwrap()).unwrap();
                let new_sha = format!("gh-sha-{}", st.files.len() + 10);
                st.files.insert(path, (decoded, new_sha.clone()));
                let mut body = String::from("{\"content\":{\"sha\":");
                push_json_str(&mut body, &new_sha);
                body.push_str("},\"commit\":{\"sha\":\"commit-123\"}}");
                return json_response(StatusCode::OK, body);
            }
            json_response(StatusCode::METHOD_NOT_ALLOWED, "{}".to_owned())
        })
        .await;

        let fleet = FleetManager::open(&LeaderConfig::default()).unwrap();
        let admin = admin_principal();
        let mgr = GitOpsManager::new(GitOpsConfig {
            enabled: true,
            provider: "github".to_owned(),
            api_base_url: format!("http://{addr}"),
            repo: "acme/hallow-configs".to_owned(),
            branch: "main".to_owned(),
            path_prefix: "groups".to_owned(),
            group: "default".to_owned(),
            token: "test-gitops-token".to_owned(),
            auto_deploy: false,
            canary_pct: 100,
            ..GitOpsConfig::default()
        })
        .unwrap();

        // 1. Initial pull detects drift without deploying
        let s1 = mgr.pull_sync(&fleet, &admin, None, false).await.unwrap();
        assert_eq!(s1.state, "drifted");
        assert_eq!(s1.remote_blob_sha, "gh-sha-v1");
        assert_eq!(s1.active_version, 0);
        assert!(fleet.get_bundle("default", 1).is_none());

        // 2. Force deploy uploads and activates v1 -> in_sync
        let s2 = mgr.pull_sync(&fleet, &admin, None, true).await.unwrap();
        assert_eq!(s2.state, "in_sync");
        assert_eq!(s2.active_version, 1);
        assert_eq!(s2.local_sha256, s2.remote_content_sha256);
        assert_eq!(
            fleet.get_bundle("default", 1).unwrap().config_toml,
            initial_toml
        );

        // 3. Second pull reports in_sync without creating duplicate version
        let s3 = mgr.pull_sync(&fleet, &admin, None, false).await.unwrap();
        assert_eq!(s3.state, "in_sync");
        assert_eq!(s3.active_version, 1);
        assert!(fleet.get_bundle("default", 2).is_none());

        // 4. Push updated bundle v2 back via GitHub Contents API PUT (with existing sha)
        let v2_toml = "[pii]\nenabled = false\n";
        let b2 = fleet
            .upload_bundle(&admin, "default", v2_toml, "update pii")
            .unwrap();
        fleet
            .deploy_bundle(&admin, "default", b2.version, 100)
            .unwrap();
        let s4 = mgr
            .push_bundle(&fleet, &admin, "default", None, "sync v2")
            .await
            .unwrap();
        assert_eq!(s4.state, "in_sync");
        assert_eq!(s4.active_version, 2);
        assert_eq!(s4.remote_blob_sha, "gh-sha-11");
        assert_eq!(
            state
                .lock()
                .unwrap()
                .files
                .get("groups/default.toml")
                .unwrap()
                .0,
            v2_toml
        );
        assert!(
            fleet
                .audit
                .query_json(None, Some("gitops.push"), 5, |_| true)
                .contains("gitops.push")
        );

        // 5. Push to a new remote file path omits sha on PUT
        fleet.create_group(&admin, "edge", "edge group").unwrap();
        fleet
            .upload_bundle(&admin, "edge", v2_toml, "init edge")
            .unwrap();
        let s5 = mgr
            .push_bundle(&fleet, &admin, "edge", None, "create edge config")
            .await
            .unwrap();
        assert_eq!(s5.state, "in_sync");
        assert_eq!(s5.group, "edge");

        {
            let reqs = &state.lock().unwrap().requests;
            let first = &reqs[0];
            assert_eq!(first.method, Method::GET);
            assert_eq!(
                first.path_and_query,
                "/repos/acme/hallow-configs/contents/groups/default.toml?ref=main"
            );
            assert_eq!(
                first.headers.get("authorization").map(String::as_str),
                Some("Bearer test-gitops-token")
            );
            assert_eq!(
                first.headers.get("accept").map(String::as_str),
                Some("application/vnd.github+json")
            );
            assert!(
                first
                    .headers
                    .get("user-agent")
                    .is_some_and(|ua| ua.starts_with("Hallow-GitOps/"))
            );
            let update_put = reqs
                .iter()
                .find(|r| r.method == Method::PUT && r.path_and_query.ends_with("default.toml"))
                .unwrap();
            assert!(update_put.body.contains("\"sha\":\"gh-sha-v1\""));
            assert!(update_put.body.contains("\"message\":\"sync v2\""));
            let create_put = reqs
                .iter()
                .find(|r| r.method == Method::PUT && r.path_and_query.ends_with("edge.toml"))
                .unwrap();
            assert!(!create_put.body.contains("\"sha\":"));
        }

        srv.abort();
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn gitlab_pull_and_push() {
        let remote_toml = "[pii]\nenabled = true\n".to_owned();
        let state = Arc::new(Mutex::new(MockState::default()));
        state.lock().unwrap().files.insert(
            "groups%2Fdefault.toml".to_owned(),
            (remote_toml.clone(), "gl-blob-1".to_owned()),
        );

        let (addr, srv) = spawn_mock_server(Arc::clone(&state), |req, st| {
            let Some(rest) = req
                .path_and_query
                .strip_prefix("/projects/acme%2Fobs%2Fhallow-configs/repository/files/")
            else {
                return json_response(StatusCode::NOT_FOUND, "{}".to_owned());
            };
            let encoded_path = rest.split('?').next().unwrap_or(rest).to_owned();
            if req.headers.get("private-token").map(String::as_str) != Some("test-gitops-token") {
                return json_response(StatusCode::UNAUTHORIZED, "{}".to_owned());
            }
            if req.method == Method::GET {
                let Some((toml, blob_id)) = st.files.get(&encoded_path) else {
                    return json_response(StatusCode::NOT_FOUND, "{}".to_owned());
                };
                let b64 = encode_base64(toml.as_bytes());
                let mut body = String::from("{\"blob_id\":");
                push_json_str(&mut body, blob_id);
                body.push_str(
                    ",\"commit_id\":\"gl-commit-1\",\"encoding\":\"base64\",\"content\":",
                );
                push_json_str(&mut body, &b64);
                body.push('}');
                return json_response(StatusCode::OK, body);
            }
            let is_there = st.files.contains_key(&encoded_path);
            if req.method == if is_there { Method::PUT } else { Method::POST } {
                let mut b64 = String::new();
                let mut encoding = String::new();
                let _ = mini_json::for_each_object_field(req.body.as_bytes(), |k, v| match k {
                    "content" => b64 = mini_json::value_as_string(v),
                    "encoding" => encoding = mini_json::value_as_string(v),
                    _ => {}
                });
                assert_eq!(encoding, "base64");
                let decoded = String::from_utf8(decode_base64(&b64).unwrap()).unwrap();
                st.files
                    .insert(encoded_path, (decoded, "gl-blob-2".to_owned()));
                return json_response(
                    StatusCode::OK,
                    "{\"blob_id\":\"gl-blob-2\",\"commit_id\":\"gl-commit-2\"}".to_owned(),
                );
            }
            json_response(StatusCode::METHOD_NOT_ALLOWED, "{}".to_owned())
        })
        .await;

        let fleet = FleetManager::open(&LeaderConfig::default()).unwrap();
        let admin = admin_principal();
        let mgr = GitOpsManager::new(GitOpsConfig {
            enabled: true,
            provider: "gitlab".to_owned(),
            api_base_url: format!("http://{addr}"),
            repo: "acme/obs/hallow-configs".to_owned(),
            branch: "main".to_owned(),
            path_prefix: "groups".to_owned(),
            group: "default".to_owned(),
            token: "test-gitops-token".to_owned(),
            auto_deploy: true,
            canary_pct: 100,
            ..GitOpsConfig::default()
        })
        .unwrap();

        let pulled = mgr.pull_sync(&fleet, &admin, None, false).await.unwrap();
        assert_eq!(pulled.state, "in_sync");
        assert_eq!(pulled.remote_blob_sha, "gl-blob-1");
        assert_eq!(pulled.active_version, 1);

        let v2_toml = "[pii]\nenabled = false\n";
        let b2 = fleet
            .upload_bundle(&admin, "default", v2_toml, "gl push")
            .unwrap();
        fleet
            .deploy_bundle(&admin, "default", b2.version, 100)
            .unwrap();
        let pushed = mgr
            .push_bundle(
                &fleet,
                &admin,
                "default",
                Some(b2.version),
                "push to gitlab",
            )
            .await
            .unwrap();
        assert_eq!(pushed.state, "in_sync");
        assert_eq!(pushed.remote_blob_sha, "gl-blob-2");
        assert_eq!(
            state
                .lock()
                .unwrap()
                .files
                .get("groups%2Fdefault.toml")
                .unwrap()
                .0,
            v2_toml
        );

        // A file that is not there yet is made, and has no passwords in it.
        let with_key = "[pii]\nenabled = true\nhash_salt = 'salt-1' # ours\n";
        fleet.create_group(&admin, "edge", "").unwrap();
        let made = fleet.upload_bundle(&admin, "edge", with_key, "").unwrap();
        fleet
            .deploy_bundle(&admin, "edge", made.version, 100)
            .unwrap();
        let push = mgr.push_bundle(&fleet, &admin, "edge", None, "");
        assert_eq!(push.await.unwrap().state, "in_sync");
        let in_git = |text: Option<&str>| {
            let mut state = state.lock().unwrap();
            let file = state.files.get_mut("groups%2Fedge.toml").unwrap();
            if let Some(text) = text {
                text.clone_into(&mut file.0);
            }
            file.0.clone()
        };
        assert!(!in_git(None).contains("salt-1"), "{}", in_git(None));
        // They are not lost when it comes back from there.
        let pull = async || mgr.pull_sync(&fleet, &admin, Some("edge"), false).await;
        assert_eq!(pull().await.unwrap().state, "in_sync");
        in_git(Some(&in_git(None).replace("true", "false")));
        assert_eq!(pull().await.unwrap().active_version, 2);
        let now = fleet.get_bundle("edge", 2).unwrap().config_toml;
        assert!(
            now.contains("salt-1") && now.contains("enabled = false"),
            "{now}"
        );
        assert_eq!(pull().await.unwrap().active_version, 2);
        // What somebody took back is not deployed again until it changes in Git.
        fleet.deploy_bundle(&admin, "edge", 1, 100).unwrap();
        let back = pull().await.unwrap();
        assert_eq!((back.state.as_str(), back.active_version), ("drifted", 1));

        srv.abort();
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn generic_http_pull_and_push() {
        let state = Arc::new(Mutex::new(MockState::default()));
        {
            let mut st = state.lock().unwrap();
            st.files.insert(
                "/groups/default.toml".to_owned(),
                ("[pii]\nenabled = true\n".to_owned(), "raw".to_owned()),
            );
            st.etags
                .insert("/groups/default.toml".to_owned(), "\"etag-v1\"".to_owned());
        }

        let (addr, srv) = spawn_mock_server(Arc::clone(&state), |req, st| {
            if req.method == Method::GET {
                let Some((toml, _)) = st.files.get(&req.path_and_query) else {
                    return Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(Full::new(Bytes::new()))
                        .unwrap();
                };
                let etag = st
                    .etags
                    .get(&req.path_and_query)
                    .cloned()
                    .unwrap_or_default();
                return Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "application/toml")
                    .header(ETAG, etag)
                    .body(Full::new(Bytes::from(toml.clone())))
                    .unwrap();
            }
            if req.method == Method::PUT {
                st.files.insert(
                    req.path_and_query.clone(),
                    (req.body.clone(), "raw".to_owned()),
                );
                st.etags
                    .insert(req.path_and_query.clone(), "\"etag-v2\"".to_owned());
                return Response::builder()
                    .status(StatusCode::OK)
                    .header(ETAG, "\"etag-v2\"")
                    .body(Full::new(Bytes::new()))
                    .unwrap();
            }
            Response::builder()
                .status(StatusCode::METHOD_NOT_ALLOWED)
                .body(Full::new(Bytes::new()))
                .unwrap()
        })
        .await;

        let fleet = FleetManager::open(&LeaderConfig::default()).unwrap();
        let admin = admin_principal();
        let mgr = GitOpsManager::new(GitOpsConfig {
            enabled: true,
            provider: "generic_http".to_owned(),
            api_base_url: format!("http://{addr}"),
            path_prefix: "groups".to_owned(),
            group: "default".to_owned(),
            token: "test-gitops-token".to_owned(),
            ..GitOpsConfig::default()
        })
        .unwrap();

        let s1 = mgr.pull_sync(&fleet, &admin, None, false).await.unwrap();
        assert_eq!(s1.state, "drifted");
        assert_eq!(s1.remote_blob_sha, "\"etag-v1\"");

        let s2 = mgr.pull_sync(&fleet, &admin, None, true).await.unwrap();
        assert_eq!(s2.state, "in_sync");
        assert_eq!(s2.active_version, 1);

        let v2_toml = "[pii]\nenabled = false\n";
        let b2 = fleet
            .upload_bundle(&admin, "default", v2_toml, "http push")
            .unwrap();
        fleet
            .deploy_bundle(&admin, "default", b2.version, 100)
            .unwrap();
        let s3 = mgr
            .push_bundle(&fleet, &admin, "default", None, "ignored")
            .await
            .unwrap();
        assert_eq!(s3.state, "in_sync");
        assert_eq!(s3.remote_blob_sha, "\"etag-v2\"");
        assert_eq!(
            state
                .lock()
                .unwrap()
                .files
                .get("/groups/default.toml")
                .unwrap()
                .0,
            v2_toml
        );

        let put_req = state
            .lock()
            .unwrap()
            .requests
            .iter()
            .find(|r| r.method == Method::PUT)
            .unwrap()
            .clone();
        assert_eq!(
            put_req.headers.get("content-type").map(String::as_str),
            Some("application/toml")
        );
        assert_eq!(
            put_req.headers.get("authorization").map(String::as_str),
            Some("Bearer test-gitops-token")
        );

        srv.abort();
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn error_handling_cases() {
        let fleet = FleetManager::open(&LeaderConfig::default()).unwrap();
        let admin = admin_principal();

        // Disabled config
        let disabled = GitOpsManager::new(GitOpsConfig::default()).unwrap();
        assert!(!disabled.is_enabled());
        assert_eq!(disabled.status().state, "disabled");
        assert!(disabled.status_json().contains("\"state\":\"disabled\""));
        assert!(
            disabled
                .pull_sync(&fleet, &admin, None, false)
                .await
                .is_err()
        );
        assert_eq!(disabled.status().state, "disabled");
        assert!(
            disabled
                .push_bundle(&fleet, &admin, "default", None, "m")
                .await
                .is_err()
        );
        assert_eq!(disabled.status().state, "disabled");

        // Invalid configs
        assert!(
            GitOpsManager::new(GitOpsConfig {
                provider: "bogus".to_owned(),
                ..GitOpsConfig::default()
            })
            .is_err()
        );
        assert!(
            GitOpsManager::new(GitOpsConfig {
                enabled: true,
                repo: "acme/cfg".to_owned(),
                canary_pct: 0,
                ..GitOpsConfig::default()
            })
            .is_err()
        );
        assert!(
            GitOpsManager::new(GitOpsConfig {
                enabled: true,
                provider: "github".to_owned(),
                repo: String::new(),
                ..GitOpsConfig::default()
            })
            .is_err()
        );
        assert!(
            GitOpsManager::new(GitOpsConfig {
                enabled: true,
                provider: "generic_http".to_owned(),
                api_base_url: String::new(),
                ..GitOpsConfig::default()
            })
            .is_err()
        );

        // Mock server serving 404 for default and invalid TOML for broken
        let state = Arc::new(Mutex::new(MockState::default()));
        let (addr, srv) = spawn_mock_server(Arc::clone(&state), |req, _| {
            if req.path_and_query.contains("broken.toml") {
                return Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from_static(b"[broken")))
                    .unwrap();
            }
            Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Full::new(Bytes::new()))
                .unwrap()
        })
        .await;

        let mgr = GitOpsManager::new(GitOpsConfig {
            enabled: true,
            provider: "generic_http".to_owned(),
            api_base_url: format!("http://{addr}"),
            ..GitOpsConfig::default()
        })
        .unwrap();

        // 404 remote file
        let err_404 = mgr
            .pull_sync(&fleet, &admin, None, false)
            .await
            .unwrap_err();
        assert!(err_404.contains("404"));
        assert_eq!(mgr.status().state, "error");

        // Invalid remote TOML
        let err_toml = mgr
            .pull_sync(&fleet, &admin, Some("broken"), true)
            .await
            .unwrap_err();
        assert!(err_toml.contains("invalid remote TOML"));
        assert_eq!(mgr.status().state, "error");

        // Missing bundle on push (empty default group and missing version)
        let err_empty = mgr
            .push_bundle(&fleet, &admin, "default", None, "empty")
            .await
            .unwrap_err();
        assert!(err_empty.contains("no bundles"));
        assert_eq!(mgr.status().state, "error");

        let err_ver = mgr
            .push_bundle(&fleet, &admin, "default", Some(42), "missing ver")
            .await
            .unwrap_err();
        assert!(err_ver.contains("v42 not found"));
        assert_eq!(mgr.status().state, "error");

        let err_grp = mgr
            .push_bundle(&fleet, &admin, "nonexistent", None, "missing group")
            .await
            .unwrap_err();
        assert!(err_grp.contains("not found"));
        assert_eq!(mgr.status().state, "error");

        // Invalid group & path_prefix, base64 errors, and parse_base64_file_json errors
        assert!(
            mgr.pull_sync(&fleet, &admin, Some("../bad"), false)
                .await
                .is_err()
        );
        assert!(
            mgr.push_bundle(&fleet, &admin, "../bad", None, "x")
                .await
                .is_err()
        );
        assert!(build_file_path("a/../b", "default").is_err());
        assert_eq!(build_file_path("", "default").unwrap(), "default.toml");
        assert!(decode_base64("ab=c").is_err());
        assert!(decode_base64("abc=").is_ok());
        assert!(decode_base64("a===").is_err());
        assert!(decode_base64("a").is_err());
        assert!(decode_base64("@@@@").is_err());
        assert!(parse_base64_file_json(b"not-json", "GH", "sha", "sha").is_err());
        assert!(
            parse_base64_file_json(br#"{"encoding":"utf8","content":"x"}"#, "GH", "sha", "sha")
                .is_err()
        );
        assert!(parse_base64_file_json(br#"{"sha":"1"}"#, "GH", "sha", "sha").is_err());
        assert!(parse_base64_file_json(br#"{"content":"@@@@"}"#, "GH", "sha", "sha").is_err());
        assert!(parse_base64_file_json(br#"{"content":"//8="}"#, "GH", "sha", "sha").is_err());

        // HTTP 500 across GitHub / GitLab / GenericHttp GET and PUT
        let err_state = Arc::new(Mutex::new(MockState::default()));
        let (err_addr, err_srv) = spawn_mock_server(Arc::clone(&err_state), |_, _| {
            Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body(Full::new(Bytes::from_static(b"boom")))
                .unwrap()
        })
        .await;
        fleet
            .upload_bundle(&admin, "default", "[pii]\nenabled = true\n", "v1")
            .unwrap();
        for prov in ["github", "gitlab", "generic_http"] {
            let m = GitOpsManager::new(GitOpsConfig {
                enabled: true,
                provider: prov.to_owned(),
                api_base_url: format!("http://{err_addr}"),
                repo: "org/repo".to_owned(),
                token: "tok".to_owned(),
                ..GitOpsConfig::default()
            })
            .unwrap();
            assert!(m.pull_sync(&fleet, &admin, None, false).await.is_err());
            assert!(
                m.push_bundle(&fleet, &admin, "default", Some(1), "msg")
                    .await
                    .is_err()
            );
        }

        err_srv.abort();
        srv.abort();
    }
}
