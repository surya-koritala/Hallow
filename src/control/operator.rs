//! Pure-Rust Kubernetes CRD Operator Controller (`#![forbid(unsafe_code)]`, zero new crates).
//!
//! Reconciles declarative `hallow.io/v1alpha1` Custom Resources (`HallowPipeline`,
//! `HallowSource`, and `HallowDestination`) from the Kubernetes API server into validated,
//! deterministically merged `HallowConfig` bundles deployed to a Hallow Fleet Leader,
//! reporting per-CRD reconciliation phase, bundle version/SHA-256, and `Ready` conditions
//! back to each resource's `/status` subresource.

#![forbid(unsafe_code)]

use crate::config::{ClientTlsConfig, HallowConfig, LogLevel};
use crate::control::hex_encode;
use crate::destinations::push_json_str;
use crate::obslog::log_event;
use crate::sources::{mini_json, unix_now_ns};
use crate::tls::{HallowHttpClient, build_http_client};
use bytes::Bytes;
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderValue, LOCATION};
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use ring::digest;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::sync::watch;

/// Kubernetes CRD API group managed by the Hallow Operator.
pub const CRD_GROUP: &str = "hallow.io";
/// Kubernetes CRD API version managed by the Hallow Operator.
pub const CRD_VERSION: &str = "v1alpha1";
/// Fallback in-cluster Kubernetes API server base URL.
pub const DEFAULT_K8S_API_URL: &str = "https://kubernetes.default.svc";
/// Default Hallow Fleet Leader base URL.
pub const DEFAULT_LEADER_URL: &str = "http://127.0.0.1:9095";
/// Default projected Kubernetes `ServiceAccount` bearer token path.
pub const DEFAULT_SA_TOKEN_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/token";
/// Default projected Kubernetes cluster CA bundle path.
pub const DEFAULT_SA_CA_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt";
/// Default CRD reconciliation poll interval.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(5);

const HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_K8S_LIST_BYTES: usize = 32 * 1024 * 1024;
const MAX_API_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
const MAX_LEADER_HOPS: usize = 2;

// ============================================================================
// 1. Configuration & CRD Data Model
// ============================================================================

/// Detect the Kubernetes API base URL from `KUBERNETES_SERVICE_HOST` and
/// `KUBERNETES_SERVICE_PORT`, falling back to [`DEFAULT_K8S_API_URL`].
fn detect_k8s_api_url_with<F>(env_fn: F) -> String
where
    F: Fn(&str) -> Option<String>,
{
    let host = env_fn("KUBERNETES_SERVICE_HOST").unwrap_or_default();
    let port = env_fn("KUBERNETES_SERVICE_PORT").unwrap_or_default();
    let host = host.trim();
    let port = port.trim();
    if host.is_empty() || port.is_empty() {
        return DEFAULT_K8S_API_URL.to_owned();
    }
    if host.contains(':') && !host.starts_with('[') {
        format!("https://[{host}]:{port}")
    } else {
        format!("https://{host}:{port}")
    }
}

/// Configuration for [`HallowOperator`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorConfig {
    /// Kubernetes API server base URL (auto-detected from `KUBERNETES_SERVICE_HOST`/`PORT`).
    pub api_url: String,
    /// Optional Kubernetes namespace scope; empty watches cluster-wide across all namespaces.
    pub namespace: String,
    /// Hallow Fleet Leader base URL (default `http://127.0.0.1:9095`).
    pub leader_url: String,
    /// Default Fleet Worker Group when a CRD omits `spec.workerGroup`.
    pub default_group: String,
    /// Optional Bearer token authenticating with the Hallow Fleet Leader API.
    pub leader_token: Option<String>,
    /// Optional explicit Kubernetes API Bearer token (overrides `sa_token_path`).
    pub k8s_token: Option<String>,
    /// Path to Kubernetes `ServiceAccount` token file when `k8s_token` is `None`.
    pub sa_token_path: PathBuf,
    /// Optional explicit CA PEM file for the Kubernetes API server.
    /// When `None`, automatically uses `/var/run/secrets/kubernetes.io/serviceaccount/ca.crt`
    /// if present and `api_url` uses `https://`.
    pub ca_cert_path: Option<PathBuf>,
    /// Reconciliation polling interval (default `5s`).
    pub poll_interval: Duration,
    /// Outbound TLS / mTLS and corporate proxy configuration.
    pub tls: ClientTlsConfig,
}

impl Default for OperatorConfig {
    fn default() -> Self {
        Self {
            api_url: detect_k8s_api_url_with(|k| std::env::var(k).ok()),
            namespace: String::new(),
            leader_url: DEFAULT_LEADER_URL.to_owned(),
            default_group: "default".to_owned(),
            leader_token: None,
            k8s_token: None,
            sa_token_path: PathBuf::from(DEFAULT_SA_TOKEN_PATH),
            ca_cert_path: None,
            poll_interval: DEFAULT_POLL_INTERVAL,
            tls: ClientTlsConfig::default(),
        }
    }
}

impl OperatorConfig {
    /// Validate operator URLs, default worker group, and poll interval.
    ///
    /// # Errors
    /// Returns a diagnostic message if any required configuration field is invalid.
    pub fn validate(&self) -> Result<(), String> {
        let api = self.api_url.trim();
        if !api.starts_with("http://") && !api.starts_with("https://") {
            return Err(format!(
                "operator api_url must start with http:// or https:// (got '{api}')"
            ));
        }
        let leader = self.leader_url.trim();
        if !leader.starts_with("http://") && !leader.starts_with("https://") {
            return Err(format!(
                "operator leader_url must start with http:// or https:// (got '{leader}')"
            ));
        }
        if !is_safe_group_name(self.default_group.trim()) {
            return Err(format!(
                "operator default_group '{}' must be 1..=64 ASCII [A-Za-z0-9._-] without '..'",
                self.default_group
            ));
        }
        if !self.namespace.trim().is_empty() && !is_safe_k8s_segment(self.namespace.trim()) {
            return Err(format!(
                "operator namespace '{}' contains invalid path characters",
                self.namespace
            ));
        }
        if self.poll_interval.is_zero() {
            return Err("operator poll_interval must be greater than zero".to_owned());
        }
        Ok(())
    }

    /// Build the Kubernetes list URL for `kind` (cluster-wide or namespaced).
    pub fn list_url(&self, kind: CrdKind) -> String {
        let base = self.api_url.trim().trim_end_matches('/');
        let ns = self.namespace.trim();
        if ns.is_empty() {
            format!("{base}/apis/{CRD_GROUP}/{CRD_VERSION}/{}", kind.plural())
        } else {
            format!(
                "{base}/apis/{CRD_GROUP}/{CRD_VERSION}/namespaces/{ns}/{}",
                kind.plural()
            )
        }
    }

    /// Build the Kubernetes `/status` subresource PATCH URL for `item`.
    pub fn status_url(&self, item: &K8sCrdItem) -> String {
        let base = self.api_url.trim().trim_end_matches('/');
        let ns = if item.namespace.trim().is_empty() {
            "default"
        } else {
            item.namespace.trim()
        };
        format!(
            "{base}/apis/{CRD_GROUP}/{CRD_VERSION}/namespaces/{ns}/{}/{}/status",
            item.kind.plural(),
            item.name.trim()
        )
    }

    fn effective_k8s_tls(&self) -> ClientTlsConfig {
        self.effective_k8s_tls_with_default_ca(Path::new(DEFAULT_SA_CA_PATH))
    }

    fn effective_k8s_tls_with_default_ca(&self, default_ca: &Path) -> ClientTlsConfig {
        let mut tls = self.tls.clone();
        if let Some(ref explicit_ca) = self.ca_cert_path
            && !explicit_ca.as_os_str().is_empty()
        {
            tls.ca_path = explicit_ca.to_string_lossy().into_owned();
        } else if tls.ca_path.trim().is_empty()
            && self.api_url.trim().starts_with("https://")
            && default_ca.is_file()
        {
            tls.ca_path = default_ca.to_string_lossy().into_owned();
        }
        tls
    }

    fn resolve_k8s_token(&self) -> Result<Option<String>, String> {
        self.resolve_k8s_token_with_default_path(Path::new(DEFAULT_SA_TOKEN_PATH))
    }

    fn resolve_k8s_token_with_default_path(
        &self,
        default_sa_path: &Path,
    ) -> Result<Option<String>, String> {
        if let Some(ref tok) = self.k8s_token {
            let trimmed = tok.trim();
            if !trimmed.is_empty() {
                return Ok(Some(trimmed.to_owned()));
            }
        }
        if self.sa_token_path.as_os_str().is_empty() {
            return Ok(None);
        }
        match fs::read_to_string(&self.sa_token_path) {
            Ok(raw) => {
                let trimmed = raw.trim();
                Ok((!trimmed.is_empty()).then(|| trimmed.to_owned()))
            }
            Err(err)
                if err.kind() == ErrorKind::NotFound && self.sa_token_path == default_sa_path =>
            {
                Ok(None)
            }
            Err(err) => Err(format!(
                "failed reading Kubernetes service account token '{}': {err}",
                self.sa_token_path.display()
            )),
        }
    }
}

/// Supported `hallow.io/v1alpha1` Custom Resource kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CrdKind {
    /// `HallowPipeline` (`hallowpipelines.hallow.io`).
    Pipeline,
    /// `HallowSource` (`hallowsources.hallow.io`).
    Source,
    /// `HallowDestination` (`hallowdestinations.hallow.io`).
    Destination,
}

impl CrdKind {
    /// Deterministic iteration order across all 3 Hallow CRD kinds.
    pub const ALL: [Self; 3] = [Self::Source, Self::Pipeline, Self::Destination];

    /// Plural Kubernetes API resource name.
    pub const fn plural(self) -> &'static str {
        match self {
            Self::Pipeline => "hallowpipelines",
            Self::Source => "hallowsources",
            Self::Destination => "hallowdestinations",
        }
    }

    /// Kubernetes CRD `kind` name.
    pub const fn kind_name(self) -> &'static str {
        match self {
            Self::Pipeline => "HallowPipeline",
            Self::Source => "HallowSource",
            Self::Destination => "HallowDestination",
        }
    }

    /// Deterministic merge order key (`Source` -> `Pipeline` -> `Destination`).
    pub const fn sort_order(self) -> u8 {
        match self {
            Self::Source => 0,
            Self::Pipeline => 1,
            Self::Destination => 2,
        }
    }
}

/// Parsed Kubernetes Custom Resource item fetched from `hallow.io/v1alpha1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct K8sCrdItem {
    pub kind: CrdKind,
    pub name: String,
    pub namespace: String,
    pub generation: u64,
    pub worker_group: String,
    pub enabled: bool,
    pub priority: i32,
    pub toml: String,
}

/// Reconciliation outcome for a single Hallow Worker Group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupReconcileResult {
    pub group: String,
    pub applied: bool,
    pub bundle_version: u64,
    pub bundle_sha256: String,
    pub error: Option<String>,
}

/// Aggregate counters and per-group results from a single [`HallowOperator::reconcile_once`] pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReconcileSummary {
    pub crds_discovered: usize,
    pub groups_reconciled: usize,
    pub bundles_deployed: usize,
    pub errors: usize,
    pub groups: Vec<GroupReconcileResult>,
}

impl ReconcileSummary {
    /// Serialize the reconciliation summary as compact JSON.
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(128 + self.groups.len() * 128);
        let _ = write!(
            out,
            "{{\"crds_discovered\":{},\"groups_reconciled\":{},\"bundles_deployed\":{},\"errors\":{},\"groups\":[",
            self.crds_discovered, self.groups_reconciled, self.bundles_deployed, self.errors
        );
        for (i, g) in self.groups.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"group\":");
            push_json_str(&mut out, &g.group);
            let _ = write!(
                out,
                ",\"applied\":{},\"bundle_version\":{},\"bundle_sha256\":",
                g.applied, g.bundle_version
            );
            push_json_str(&mut out, &g.bundle_sha256);
            out.push_str(",\"error\":");
            match g.error {
                Some(ref err) => push_json_str(&mut out, err),
                None => out.push_str("null"),
            }
            out.push('}');
        }
        out.push_str("]}");
        out
    }
}

// ============================================================================
// 2. Kubernetes JSON Parsing & Status Patch Formatting
// ============================================================================

/// Parse a Kubernetes `hallow.io/v1alpha1` resource list JSON document (`{"items":[...]}`).
///
/// # Errors
/// Returns an error string if the top-level payload is not a JSON object or `items` is malformed.
pub fn parse_crd_list_json(
    kind: CrdKind,
    default_group: &str,
    raw: &[u8],
) -> Result<Vec<K8sCrdItem>, String> {
    let mut items = Vec::new();
    let mut items_err = None;
    let ok = mini_json::for_each_object_field(raw, |key, val| {
        if key != "items" || val == b"null" {
            return;
        }
        if !mini_json::for_each_array_item(val, |entry| {
            if let Some(item) = parse_crd_item(kind, default_group, entry) {
                items.push(item);
            }
        }) {
            items_err = Some(format!(
                "invalid 'items' array in Kubernetes {} list JSON",
                kind.kind_name()
            ));
        }
    });
    if !ok {
        return Err(format!(
            "invalid Kubernetes {} list JSON object",
            kind.kind_name()
        ));
    }
    if let Some(err) = items_err {
        return Err(err);
    }
    Ok(items)
}

fn parse_crd_item(kind: CrdKind, default_group: &str, raw: &[u8]) -> Option<K8sCrdItem> {
    let mut name = String::new();
    let mut namespace = String::new();
    let mut generation = 0u64;
    let mut worker_group = String::new();
    let mut enabled = true;
    let mut priority = 100i32;
    let mut toml = String::new();

    let ok = mini_json::for_each_object_field(raw, |key, val| match key {
        "metadata" => {
            let _ = mini_json::for_each_object_field(val, |mk, mv| match mk {
                "name" => {
                    if let Some(s) = json_string_opt(mv) {
                        name = s;
                    }
                }
                "namespace" => {
                    if let Some(s) = json_string_opt(mv) {
                        namespace = s;
                    }
                }
                "generation" => {
                    if let Some(g) = parse_u64_slice(mv) {
                        generation = g;
                    }
                }
                _ => {}
            });
        }
        "spec" => {
            let _ = mini_json::for_each_object_field(val, |sk, sv| match sk {
                "workerGroup" => {
                    if let Some(s) = json_string_opt(sv) {
                        worker_group = s;
                    }
                }
                "enabled" => {
                    if let Some(b) = parse_bool_slice(sv) {
                        enabled = b;
                    }
                }
                "priority" => {
                    if let Some(p) = parse_i32_slice(sv) {
                        priority = p;
                    }
                }
                "toml" => {
                    if let Some(s) = json_string_opt(sv) {
                        toml = s;
                    }
                }
                _ => {}
            });
        }
        _ => {}
    });

    if !ok || name.trim().is_empty() {
        return None;
    }
    if namespace.trim().is_empty() {
        "default".clone_into(&mut namespace);
    }
    let clean_group = worker_group.trim();
    let resolved_group = if clean_group.is_empty() {
        default_group.trim().to_owned()
    } else {
        clean_group.to_owned()
    };

    Some(K8sCrdItem {
        kind,
        name: name.trim().to_owned(),
        namespace: namespace.trim().to_owned(),
        generation,
        worker_group: resolved_group,
        enabled,
        priority,
        toml,
    })
}

struct StatusPatch<'a> {
    observed_generation: u64,
    phase: &'a str,
    bundle_version: u64,
    bundle_sha256: &'a str,
    last_synced_at: &'a str,
    ready: bool,
    reason: &'a str,
    message: &'a str,
}

fn build_status_patch_json(patch: &StatusPatch<'_>) -> String {
    let mut out = String::with_capacity(256 + patch.message.len() * 2);
    let _ = write!(
        out,
        "{{\"status\":{{\"observedGeneration\":{},\"phase\":",
        patch.observed_generation
    );
    push_json_str(&mut out, patch.phase);
    let _ = write!(
        out,
        ",\"bundleVersion\":{},\"bundleSha256\":",
        patch.bundle_version
    );
    push_json_str(&mut out, patch.bundle_sha256);
    out.push_str(",\"lastSyncedAt\":");
    push_json_str(&mut out, patch.last_synced_at);
    out.push_str(",\"message\":");
    push_json_str(&mut out, patch.message);
    out.push_str(",\"conditions\":[{\"type\":\"Ready\",\"status\":");
    push_json_str(&mut out, if patch.ready { "True" } else { "False" });
    out.push_str(",\"reason\":");
    push_json_str(&mut out, patch.reason);
    out.push_str(",\"message\":");
    push_json_str(&mut out, patch.message);
    out.push_str(",\"lastTransitionTime\":");
    push_json_str(&mut out, patch.last_synced_at);
    out.push_str("}]}}");
    out
}

// ============================================================================
// 3. Deterministic TOML Deep-Merge & Strict HallowConfig Validation
// ============================================================================

/// Deterministically merge all enabled CRDs for a Worker Group into one validated
/// `HallowConfig` TOML document.
///
/// Enabled CRDs are sorted by `(priority, kind_order, namespace, name)`. Sub-tables
/// (such as `[sources.http]`, `[pii]`, `[pipelines]`, `[destinations]`) are recursively
/// merged, array-of-tables (such as `[[pipelines.routes]]`, `[[pipelines.pipelines]]`,
/// `[[destinations.destinations]]`, `[[destinations.routes]]`) are concatenated in
/// sorted order, and the final document is strictly validated with
/// [`HallowConfig::from_toml_str`] before returning.
///
/// # Errors
/// Returns a diagnostic message if any CRD contains invalid TOML syntax, introduces a
/// table/array type conflict during merging, or fails [`HallowConfig`] validation.
pub fn compile_group_bundle_toml(items: &[K8sCrdItem]) -> Result<String, String> {
    let mut enabled: Vec<&K8sCrdItem> = items.iter().filter(|item| item.enabled).collect();
    enabled.sort_by(|a, b| {
        (
            a.priority,
            a.kind.sort_order(),
            a.namespace.as_str(),
            a.name.as_str(),
        )
            .cmp(&(
                b.priority,
                b.kind.sort_order(),
                b.namespace.as_str(),
                b.name.as_str(),
            ))
    });

    let mut merged = toml::Table::new();
    for item in enabled {
        let fragment: toml::Table = toml::from_str(&item.toml).map_err(|err| {
            format!(
                "invalid TOML in {}/{}/{}: {err}",
                item.kind.kind_name(),
                item.namespace,
                item.name
            )
        })?;
        deep_merge_tables(&mut merged, fragment).map_err(|err| {
            format!(
                "merge conflict applying {}/{}/{}: {err}",
                item.kind.kind_name(),
                item.namespace,
                item.name
            )
        })?;
    }

    let rendered = toml::to_string_pretty(&merged)
        .map_err(|err| format!("failed rendering merged group TOML: {err}"))?;

    HallowConfig::from_toml_str(&rendered)
        .map_err(|err| format!("merged bundle failed HallowConfig validation: {err}"))?;

    Ok(rendered)
}

fn deep_merge_tables(dst: &mut toml::Table, src: toml::Table) -> Result<(), String> {
    for (key, src_val) in src {
        match dst.get_mut(&key) {
            Some(dst_val) => deep_merge_values(&key, dst_val, src_val)?,
            None => {
                dst.insert(key, src_val);
            }
        }
    }
    Ok(())
}

fn deep_merge_values(key: &str, dst: &mut toml::Value, src: toml::Value) -> Result<(), String> {
    match (dst, src) {
        (toml::Value::Table(dst_tbl), toml::Value::Table(src_tbl)) => {
            deep_merge_tables(dst_tbl, src_tbl)
        }
        (toml::Value::Array(dst_arr), toml::Value::Array(src_arr)) => {
            dst_arr.extend(src_arr);
            Ok(())
        }
        (toml::Value::Table(_), _) | (_, toml::Value::Table(_)) => Err(format!(
            "cannot merge table with non-table value at key '{key}'"
        )),
        (toml::Value::Array(_), _) | (_, toml::Value::Array(_)) => Err(format!(
            "cannot merge array with non-array value at key '{key}'"
        )),
        (dst_scalar, src_scalar) => {
            *dst_scalar = src_scalar;
            Ok(())
        }
    }
}

/// Compute lowercase hex SHA-256 digest of a compiled TOML bundle.
pub fn compute_bundle_sha256(config_toml: &str) -> String {
    hex_encode(digest::digest(&digest::SHA256, config_toml.as_bytes()).as_ref())
}

// ============================================================================
// 4. Operator Reconciliation Controller
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
struct SyncedGroupState {
    sha256: String,
    bundle_version: u64,
}

type CrdKey = (CrdKind, String, String);

#[derive(Debug, Clone, PartialEq, Eq)]
struct PatchedStatusKey {
    generation: u64,
    phase: String,
    bundle_version: u64,
    bundle_sha256: String,
    message: String,
}

/// Pure-Rust Kubernetes CRD Operator reconciling `hallow.io/v1alpha1` CRDs to a Hallow Leader.
#[derive(Debug)]
pub struct HallowOperator {
    cfg: OperatorConfig,
    k8s_client: HallowHttpClient,
    leader_client: HallowHttpClient,
    last_synced: BTreeMap<String, SyncedGroupState>,
    last_patched: BTreeMap<CrdKey, PatchedStatusKey>,
    /// `last_synced` has what the leader got before this start.
    knows_before: bool,
}

/// The settings of a group that has nothing in Kubernetes any more.
const NOTHING_LEFT: &str = "# Nothing in Kubernetes is for this group any more.\n";

impl HallowOperator {
    /// Validate `cfg` and initialize outbound Kubernetes and Fleet Leader HTTP/TLS clients.
    ///
    /// # Errors
    /// Returns an error string if configuration validation or TLS client setup fails.
    pub fn new(cfg: OperatorConfig) -> Result<Self, String> {
        cfg.validate()?;
        let k8s_tls = cfg.effective_k8s_tls();
        let k8s_client = build_http_client(&k8s_tls, false)
            .map_err(|err| format!("failed building Kubernetes HTTP client: {err}"))?;
        let leader_client = build_http_client(&cfg.tls, false)
            .map_err(|err| format!("failed building Leader HTTP client: {err}"))?;
        Ok(Self {
            cfg,
            k8s_client,
            leader_client,
            last_synced: BTreeMap::new(),
            last_patched: BTreeMap::new(),
            knows_before: false,
        })
    }

    /// Inspect active operator configuration.
    pub const fn config(&self) -> &OperatorConfig {
        &self.cfg
    }

    /// Return the last successfully deployed `(version, sha256)` for `group`, if any.
    pub fn last_synced_group(&self, group: &str) -> Option<(u64, &str)> {
        self.last_synced
            .get(group)
            .map(|s| (s.bundle_version, s.sha256.as_str()))
    }

    /// Execute one full reconciliation pass across all `HallowSource`, `HallowPipeline`,
    /// and `HallowDestination` CRDs.
    ///
    /// # Errors
    /// Returns an error string if Kubernetes token resolution or CRD listing fails.
    /// Per-group TOML validation, Leader sync, and `/status` patch failures are isolated
    /// per group, reflected in each CRD's `/status`, and counted in [`ReconcileSummary::errors`].
    #[allow(clippy::too_many_lines)]
    pub async fn reconcile_once(&mut self) -> Result<ReconcileSummary, String> {
        let k8s_token = self.cfg.resolve_k8s_token()?;
        let all_items = self.fetch_all_crds(k8s_token.as_deref()).await?;

        let mut summary = ReconcileSummary {
            crds_discovered: all_items.len(),
            ..ReconcileSummary::default()
        };

        let mut by_group: BTreeMap<String, Vec<K8sCrdItem>> = BTreeMap::new();
        for item in all_items {
            by_group
                .entry(item.worker_group.clone())
                .or_default()
                .push(item);
        }

        let synced_at = format_rfc3339_utc(unix_now_ns() / 1_000_000_000);
        if !self.knows_before {
            match self.synced_before().await {
                Ok(before) => {
                    self.last_synced.extend(before);
                    self.knows_before = true;
                }
                Err(err) => log_event(
                    LogLevel::Warn,
                    "operator.leader_not_read",
                    &[("error", &err)],
                ),
            }
        }
        self.clear_groups_without_items(&by_group, &mut summary)
            .await;

        for (group, group_items) in by_group {
            summary.groups_reconciled += 1;
            let (enabled_items, disabled_items): (Vec<K8sCrdItem>, Vec<K8sCrdItem>) =
                group_items.into_iter().partition(|item| item.enabled);

            for item in &disabled_items {
                let patch = StatusPatch {
                    observed_generation: item.generation,
                    phase: "Disabled",
                    bundle_version: 0,
                    bundle_sha256: "",
                    last_synced_at: &synced_at,
                    ready: false,
                    reason: "Disabled",
                    message: "CRD is disabled (spec.enabled = false)",
                };
                if let Err(err) = self
                    .patch_crd_status_if_changed(item, &patch, k8s_token.as_deref())
                    .await
                {
                    summary.errors += 1;
                    log_event(
                        LogLevel::Warn,
                        "operator.status_patch_failed",
                        &[("group", &group), ("crd", &item.name), ("error", &err)],
                    );
                }
            }

            if enabled_items.is_empty() {
                summary.groups.push(GroupReconcileResult {
                    group,
                    applied: false,
                    bundle_version: 0,
                    bundle_sha256: String::new(),
                    error: None,
                });
                continue;
            }

            if !is_safe_group_name(&group) {
                let err_msg = format!(
                    "invalid workerGroup '{group}': must be 1..=64 ASCII [A-Za-z0-9._-] without '..'"
                );
                summary.errors += 1;
                self.patch_group_items(
                    &enabled_items,
                    "Invalid",
                    0,
                    "",
                    &synced_at,
                    false,
                    "ValidationFailed",
                    &err_msg,
                    k8s_token.as_deref(),
                    &mut summary.errors,
                )
                .await;
                summary.groups.push(GroupReconcileResult {
                    group,
                    applied: false,
                    bundle_version: 0,
                    bundle_sha256: String::new(),
                    error: Some(err_msg),
                });
                continue;
            }

            let merged_toml = match compile_group_bundle_toml(&enabled_items) {
                Ok(toml_doc) => toml_doc,
                Err(err_msg) => {
                    summary.errors += 1;
                    self.patch_group_items(
                        &enabled_items,
                        "Invalid",
                        0,
                        "",
                        &synced_at,
                        false,
                        "ValidationFailed",
                        &err_msg,
                        k8s_token.as_deref(),
                        &mut summary.errors,
                    )
                    .await;
                    summary.groups.push(GroupReconcileResult {
                        group,
                        applied: false,
                        bundle_version: 0,
                        bundle_sha256: String::new(),
                        error: Some(err_msg),
                    });
                    continue;
                }
            };

            let sha256 = compute_bundle_sha256(&merged_toml);
            if let Some(cached) = self.last_synced.get(&group).cloned()
                && cached.sha256 == sha256
            {
                let msg = format!(
                    "Synced bundle v{} to group '{group}' from {} CRD(s)",
                    cached.bundle_version,
                    enabled_items.len()
                );
                self.patch_group_items(
                    &enabled_items,
                    "Synced",
                    cached.bundle_version,
                    &cached.sha256,
                    &synced_at,
                    true,
                    "Reconciled",
                    &msg,
                    k8s_token.as_deref(),
                    &mut summary.errors,
                )
                .await;
                summary.groups.push(GroupReconcileResult {
                    group,
                    applied: false,
                    bundle_version: cached.bundle_version,
                    bundle_sha256: cached.sha256,
                    error: None,
                });
                continue;
            }

            match self
                .sync_group_to_leader(&group, &merged_toml, enabled_items.len(), &sha256)
                .await
            {
                Ok((version, deployed_sha)) => {
                    self.last_synced.insert(
                        group.clone(),
                        SyncedGroupState {
                            sha256: deployed_sha.clone(),
                            bundle_version: version,
                        },
                    );
                    summary.bundles_deployed += 1;
                    let msg = format!(
                        "Synced bundle v{version} to group '{group}' from {} CRD(s)",
                        enabled_items.len()
                    );
                    self.patch_group_items(
                        &enabled_items,
                        "Synced",
                        version,
                        &deployed_sha,
                        &synced_at,
                        true,
                        "Reconciled",
                        &msg,
                        k8s_token.as_deref(),
                        &mut summary.errors,
                    )
                    .await;
                    summary.groups.push(GroupReconcileResult {
                        group,
                        applied: true,
                        bundle_version: version,
                        bundle_sha256: deployed_sha,
                        error: None,
                    });
                }
                Err(err_msg) => {
                    summary.errors += 1;
                    let (prev_ver, prev_sha) = self
                        .last_synced
                        .get(&group)
                        .map_or((0, String::new()), |s| (s.bundle_version, s.sha256.clone()));
                    self.patch_group_items(
                        &enabled_items,
                        "Error",
                        prev_ver,
                        &prev_sha,
                        &synced_at,
                        false,
                        "LeaderSyncFailed",
                        &err_msg,
                        k8s_token.as_deref(),
                        &mut summary.errors,
                    )
                    .await;
                    summary.groups.push(GroupReconcileResult {
                        group,
                        applied: false,
                        bundle_version: prev_ver,
                        bundle_sha256: prev_sha,
                        error: Some(err_msg),
                    });
                }
            }
        }

        Ok(summary)
    }

    /// The groups whose settings came from an operator for the same namespaces.
    async fn synced_before(&self) -> Result<Vec<(String, SyncedGroupState)>, String> {
        let get = async |path: &str| {
            let (status, body) = self.ask_leader(Method::GET, path, Bytes::new()).await?;
            if !status.is_success() {
                return Err(format!("Leader GET {path} returned HTTP {status}"));
            }
            serde_json::from_slice::<serde_json::Value>(&body).map_err(|e| format!("{path}: {e}"))
        };
        let all = get("/api/v1/groups").await?;
        let groups = all["groups"].as_array().into_iter().flatten();
        let mut found = Vec::new();
        for group in groups.filter_map(|group| group["name"].as_str()) {
            let now = get(&format!("/api/v1/groups/{group}/bundles")).await?;
            let mut bundles = now["bundles"].as_array().into_iter().flatten();
            let active = bundles.find(|bundle| bundle["version"] == now["active_version"]);
            let Some(active) = active else {
                continue;
            };
            let text = |name: &str| active[name].as_str().unwrap_or_default();
            let from = text("description");
            // (the operator of 0.31.0 did not say for which namespaces it was)
            let is_of_0_31_0 = self.cfg.namespace.trim().is_empty()
                && from.starts_with("reconciled from ")
                && from.ends_with(" K8s CRDs");
            if is_of_0_31_0 || from.starts_with(&self.scope()) {
                let state = SyncedGroupState {
                    sha256: text("sha256").to_owned(),
                    bundle_version: active["version"].as_u64().unwrap_or_default(),
                };
                found.push((group.to_owned(), state));
            }
        }
        Ok(found)
    }

    /// How the description of settings from this operator starts.
    fn scope(&self) -> String {
        match self.cfg.namespace.trim() {
            "" => "From Kubernetes, all namespaces:".to_owned(),
            namespace => format!("From Kubernetes, namespace {namespace}:"),
        }
    }

    /// Take the settings back when everything for a group was deleted or switched off.
    async fn clear_groups_without_items(
        &mut self,
        by_group: &BTreeMap<String, Vec<K8sCrdItem>>,
        summary: &mut ReconcileSummary,
    ) {
        let sha256 = compute_bundle_sha256(NOTHING_LEFT);
        let has_items = |group: &str| {
            let items = by_group.get(group).into_iter().flatten();
            items.into_iter().any(|item| item.enabled)
        };
        let synced = self.last_synced.iter();
        let left = synced.filter(|(group, now)| now.sha256 != sha256 && !has_items(group));
        let left: Vec<String> = left.map(|(group, _)| group.clone()).collect();
        for group in left {
            let cleared = self.sync_group_to_leader(&group, NOTHING_LEFT, 0, &sha256);
            match cleared.await {
                Ok((bundle_version, sha256)) => {
                    summary.bundles_deployed += 1;
                    let state = SyncedGroupState {
                        sha256,
                        bundle_version,
                    };
                    self.last_synced.insert(group, state);
                }
                Err(err) => {
                    summary.errors += 1;
                    log_event(
                        LogLevel::Warn,
                        "operator.group_not_cleared",
                        &[("group", &group), ("error", &err)],
                    );
                }
            }
        }
    }

    /// Run the periodic reconciliation loop until `shutdown_rx` signals `true` or closes.
    pub async fn run(&mut self, mut shutdown_rx: watch::Receiver<bool>) {
        if *shutdown_rx.borrow() {
            return;
        }
        let mut ticker = tokio::time::interval(self.cfg.poll_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    match self.reconcile_once().await {
                        Ok(summary) => {
                            if summary.bundles_deployed > 0 || summary.errors > 0 {
                                let crds = summary.crds_discovered.to_string();
                                let deployed = summary.bundles_deployed.to_string();
                                let errors = summary.errors.to_string();
                                log_event(
                                    if summary.errors > 0 { LogLevel::Warn } else { LogLevel::Info },
                                    "operator.reconcile",
                                    &[
                                        ("crds", &crds),
                                        ("bundles_deployed", &deployed),
                                        ("errors", &errors),
                                    ],
                                );
                            }
                        }
                        Err(err) => {
                            log_event(
                                LogLevel::Warn,
                                "operator.reconcile_failed",
                                &[("error", &err)],
                            );
                        }
                    }
                }
            }
        }
    }

    async fn fetch_all_crds(&self, k8s_token: Option<&str>) -> Result<Vec<K8sCrdItem>, String> {
        let mut all = Vec::new();
        for kind in CrdKind::ALL {
            let url = self.cfg.list_url(kind);
            let mut req_builder = Request::builder()
                .method(Method::GET)
                .uri(&url)
                .header(ACCEPT, HeaderValue::from_static("application/json"));
            if let Some(tok) = k8s_token {
                let hv = HeaderValue::from_str(&format!("Bearer {tok}"))
                    .map_err(|err| format!("invalid Kubernetes bearer token header: {err}"))?;
                req_builder = req_builder.header(AUTHORIZATION, hv);
            }
            let req = req_builder
                .body(Full::new(Bytes::new()))
                .map_err(|err| format!("failed building Kubernetes list request: {err}"))?;

            let (status, _, body) =
                send_http_request(&self.k8s_client, req, MAX_K8S_LIST_BYTES).await?;
            if !status.is_success() {
                return Err(format!(
                    "Kubernetes API GET {url} returned HTTP {status}: {}",
                    body_snippet(&body)
                ));
            }
            let items = parse_crd_list_json(kind, &self.cfg.default_group, &body)?;
            all.extend(items);
        }
        Ok(all)
    }

    async fn sync_group_to_leader(
        &self,
        group: &str,
        merged_toml: &str,
        crd_count: usize,
        local_sha256: &str,
    ) -> Result<(u64, String), String> {
        // 1. Ensure worker group exists (ignoring 400 already-exists / 409 conflict).
        let mut create_body = String::with_capacity(group.len() + 64);
        create_body.push_str("{\"name\":");
        push_json_str(&mut create_body, group);
        create_body.push_str(",\"description\":\"Managed by Hallow Kubernetes Operator\"}");

        let (create_status, create_resp) = self
            .ask_leader(Method::POST, "/api/v1/groups", Bytes::from(create_body))
            .await?;
        let already_exists = create_status == StatusCode::CONFLICT
            || (create_status == StatusCode::BAD_REQUEST
                && body_snippet(&create_resp)
                    .to_ascii_lowercase()
                    .contains("already exists"));
        if !create_status.is_success() && !already_exists {
            return Err(format!(
                "Leader POST /api/v1/groups for '{group}' returned HTTP {create_status}: {}",
                body_snippet(&create_resp)
            ));
        }

        // 2. Publish validated TOML bundle.
        let desc = format!("{} {crd_count} resources", self.scope());
        let mut upload_body = String::with_capacity(merged_toml.len() + desc.len() + 64);
        upload_body.push_str("{\"config_toml\":");
        push_json_str(&mut upload_body, merged_toml);
        upload_body.push_str(",\"description\":");
        push_json_str(&mut upload_body, &desc);
        upload_body.push('}');

        let upload_path = format!("/api/v1/groups/{group}/bundles");
        let (upload_status, upload_resp) = self
            .ask_leader(Method::POST, &upload_path, Bytes::from(upload_body))
            .await?;
        if !upload_status.is_success() {
            return Err(format!(
                "Leader POST /api/v1/groups/{group}/bundles returned HTTP {upload_status}: {}",
                body_snippet(&upload_resp)
            ));
        }

        let mut version = 0u64;
        let mut bundle_sha = String::new();
        let _ = mini_json::for_each_object_field(&upload_resp, |k, v| match k {
            "version" => {
                if let Some(n) = parse_u64_slice(v) {
                    version = n;
                }
            }
            "sha256" => {
                if let Some(s) = json_string_opt(v) {
                    bundle_sha = s;
                }
            }
            _ => {}
        });
        if version == 0 {
            return Err(format!(
                "Leader bundle upload for '{group}' returned invalid version in response: {}",
                body_snippet(&upload_resp)
            ));
        }
        if bundle_sha.is_empty() {
            local_sha256.clone_into(&mut bundle_sha);
        }

        // 3. Promote uploaded bundle to 100% active on the group (fleet.rs requires canary_pct 1..=100;
        //    100 sets active_version = version and clears canary_pct = 0).
        let deploy_body = format!("{{\"version\":{version},\"canary_pct\":100}}");
        let deploy_path = format!("/api/v1/groups/{group}/deploy");
        let (deploy_status, deploy_resp) = self
            .ask_leader(Method::POST, &deploy_path, Bytes::from(deploy_body))
            .await?;
        if !deploy_status.is_success() {
            return Err(format!(
                "Leader POST /api/v1/groups/{group}/deploy returned HTTP {deploy_status}: {}",
                body_snippet(&deploy_resp)
            ));
        }

        let mut active_version = version;
        let _ = mini_json::for_each_object_field(&deploy_resp, |k, v| {
            if k == "active_version"
                && let Some(n) = parse_u64_slice(v)
                && n > 0
            {
                active_version = n;
            }
        });

        Ok((active_version, bundle_sha))
    }

    /// Ask the leader. One that waits for its turn says which one is active.
    async fn ask_leader(
        &self,
        method: Method,
        path: &str,
        body: Bytes,
    ) -> Result<(StatusCode, Bytes), String> {
        let base = self.cfg.leader_url.trim().trim_end_matches('/');
        let mut url = format!("{base}{path}");
        for _ in 0..=MAX_LEADER_HOPS {
            let req = self.build_leader_request(method.clone(), &url, body.clone())?;
            let (status, next, answer) =
                send_http_request(&self.leader_client, req, MAX_API_RESPONSE_BYTES).await?;
            match next {
                Some(next) if status == StatusCode::TEMPORARY_REDIRECT => url = next,
                _ => return Ok((status, answer)),
            }
        }
        Err(format!("no leader at {base} is active"))
    }

    fn build_leader_request(
        &self,
        method: Method,
        url: &str,
        body: Bytes,
    ) -> Result<Request<Full<Bytes>>, String> {
        let mut req_builder = Request::builder()
            .method(method)
            .uri(url)
            .header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
            .header(ACCEPT, HeaderValue::from_static("application/json"));
        if let Some(ref tok) = self.cfg.leader_token {
            let trimmed = tok.trim();
            if !trimmed.is_empty() {
                let hv = HeaderValue::from_str(&format!("Bearer {trimmed}"))
                    .map_err(|err| format!("invalid Leader bearer token header: {err}"))?;
                req_builder = req_builder.header(AUTHORIZATION, hv);
            }
        }
        req_builder
            .body(Full::new(body))
            .map_err(|err| format!("failed building Leader request for {url}: {err}"))
    }

    #[allow(clippy::too_many_arguments)]
    async fn patch_group_items(
        &mut self,
        items: &[K8sCrdItem],
        phase: &str,
        bundle_version: u64,
        bundle_sha256: &str,
        last_synced_at: &str,
        ready: bool,
        reason: &str,
        message: &str,
        k8s_token: Option<&str>,
        error_count: &mut usize,
    ) {
        for item in items {
            let patch = StatusPatch {
                observed_generation: item.generation,
                phase,
                bundle_version,
                bundle_sha256,
                last_synced_at,
                ready,
                reason,
                message,
            };
            if let Err(err) = self
                .patch_crd_status_if_changed(item, &patch, k8s_token)
                .await
            {
                *error_count += 1;
                log_event(
                    LogLevel::Warn,
                    "operator.status_patch_failed",
                    &[
                        ("crd", &item.name),
                        ("namespace", &item.namespace),
                        ("error", &err),
                    ],
                );
            }
        }
    }

    async fn patch_crd_status_if_changed(
        &mut self,
        item: &K8sCrdItem,
        patch: &StatusPatch<'_>,
        k8s_token: Option<&str>,
    ) -> Result<(), String> {
        if !is_safe_k8s_segment(&item.namespace) || !is_safe_k8s_segment(&item.name) {
            return Err(format!(
                "refusing status patch for unsafe CRD metadata '{}/{}'",
                item.namespace, item.name
            ));
        }

        let key: CrdKey = (item.kind, item.namespace.clone(), item.name.clone());
        let state = PatchedStatusKey {
            generation: patch.observed_generation,
            phase: patch.phase.to_owned(),
            bundle_version: patch.bundle_version,
            bundle_sha256: patch.bundle_sha256.to_owned(),
            message: patch.message.to_owned(),
        };
        if self.last_patched.get(&key) == Some(&state) {
            return Ok(());
        }

        let url = self.cfg.status_url(item);
        let payload = build_status_patch_json(patch);
        let mut req_builder = Request::builder()
            .method(Method::PATCH)
            .uri(&url)
            .header(
                CONTENT_TYPE,
                HeaderValue::from_static("application/merge-patch+json"),
            )
            .header(ACCEPT, HeaderValue::from_static("application/json"));
        if let Some(tok) = k8s_token {
            let hv = HeaderValue::from_str(&format!("Bearer {tok}"))
                .map_err(|err| format!("invalid Kubernetes bearer token header: {err}"))?;
            req_builder = req_builder.header(AUTHORIZATION, hv);
        }
        let req = req_builder
            .body(Full::new(Bytes::from(payload)))
            .map_err(|err| format!("failed building Kubernetes status PATCH request: {err}"))?;

        let (status, _, body) =
            send_http_request(&self.k8s_client, req, MAX_API_RESPONSE_BYTES).await?;
        if !status.is_success() {
            return Err(format!(
                "Kubernetes API PATCH {url} returned HTTP {status}: {}",
                body_snippet(&body)
            ));
        }

        self.last_patched.insert(key, state);
        Ok(())
    }
}

// ============================================================================
// 5. Internal HTTP, Validation & UTC Formatting Helpers
// ============================================================================

/// Gives the status, the address in `Location` and the body.
async fn send_http_request(
    client: &HallowHttpClient,
    req: Request<Full<Bytes>>,
    max_bytes: usize,
) -> Result<(StatusCode, Option<String>, Bytes), String> {
    let resp = tokio::time::timeout(HTTP_REQUEST_TIMEOUT, client.request(req))
        .await
        .map_err(|_| "HTTP request timed out".to_owned())?
        .map_err(|err| format!("HTTP request failed: {err}"))?;
    let status = resp.status();
    let location = resp.headers().get(LOCATION);
    let location = location.and_then(|to| to.to_str().ok()).map(str::to_owned);
    let limited = Limited::new(resp.into_body(), max_bytes);
    let body = tokio::time::timeout(HTTP_REQUEST_TIMEOUT, limited.collect())
        .await
        .map_err(|_| "HTTP response body timed out".to_owned())?
        .map_err(|err| format!("failed reading HTTP response body: {err}"))?
        .to_bytes();
    Ok((status, location, body))
}

fn body_snippet(body: &[u8]) -> String {
    let raw = String::from_utf8_lossy(body);
    let trimmed = raw.trim();
    if trimmed.len() <= 256 {
        trimmed.to_owned()
    } else {
        let mut end = 256;
        while !trimmed.is_char_boundary(end) && end > 0 {
            end -= 1;
        }
        format!("{}...", &trimmed[..end])
    }
}

fn is_safe_group_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_safe_k8s_segment(seg: &str) -> bool {
    !seg.is_empty()
        && !seg.contains('/')
        && !seg.contains("..")
        && !seg
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
}

fn json_string_opt(raw: &[u8]) -> Option<String> {
    if raw == b"null" || !raw.starts_with(b"\"") {
        return None;
    }
    Some(mini_json::value_as_string(raw))
}

fn parse_bool_slice(raw: &[u8]) -> Option<bool> {
    match raw {
        b"true" => Some(true),
        b"false" => Some(false),
        _ => None,
    }
}

fn parse_u64_slice(raw: &[u8]) -> Option<u64> {
    std::str::from_utf8(raw).ok()?.trim().parse::<u64>().ok()
}

fn parse_i32_slice(raw: &[u8]) -> Option<i32> {
    std::str::from_utf8(raw).ok()?.trim().parse::<i32>().ok()
}

/// Howard Hinnant `civil_from_days` algorithm (`0` -> `1970-01-01`).
const fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097).cast_unsigned();
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe.cast_signed() + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    #[allow(clippy::cast_possible_truncation)]
    (year, m as u32, d as u32)
}

/// Format Unix epoch seconds as an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_rfc3339_utc(unix_secs: u64) -> String {
    let days = i64::try_from(unix_secs / 86_400).unwrap_or(0);
    let rem = unix_secs % 86_400;
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

// ============================================================================
// 6. Comprehensive Unit & Live Loopback Integration Tests
// ============================================================================

#[cfg(test)]
#[cfg(feature = "enterprise")]
mod tests {
    use super::*;
    use crate::enterprise::auth::{Principal, Role, TokenRule};
    use crate::enterprise::fleet::{LeaderConfig, start_leader};
    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
    use std::convert::Infallible;
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    #[derive(Debug, Default)]
    struct MockK8sState {
        sources_json: String,
        pipelines_json: String,
        destinations_json: String,
        required_bearer: Option<String>,
        fail_list_status: Option<StatusCode>,
        fail_patch_status: Option<StatusCode>,
        patches: Vec<(String, String, String)>, // (path, content_type, body)
        list_calls: usize,
    }

    struct MockK8sServer {
        addr: SocketAddr,
        state: Arc<Mutex<MockK8sState>>,
        shutdown_tx: watch::Sender<bool>,
        task: tokio::task::JoinHandle<()>,
    }

    impl MockK8sServer {
        async fn start(initial: MockK8sState) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let state = Arc::new(Mutex::new(initial));
            let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
            let srv_state = Arc::clone(&state);

            let task = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = shutdown_rx.changed() => break,
                        accepted = listener.accept() => {
                            let Ok((stream, _)) = accepted else { break };
                            let st = Arc::clone(&srv_state);
                            tokio::spawn(async move {
                                let svc = service_fn(move |req: Request<Incoming>| {
                                    let st = Arc::clone(&st);
                                    async move {
                                        Ok::<_, Infallible>(handle_mock_k8s(req, &st).await)
                                    }
                                });
                                let _ = AutoServerBuilder::new(TokioExecutor::new())
                                    .serve_connection(TokioIo::new(stream), svc)
                                    .await;
                            });
                        }
                    }
                }
            });

            Self {
                addr,
                state,
                shutdown_tx,
                task,
            }
        }

        fn url(&self) -> String {
            format!("http://{}", self.addr)
        }

        async fn shutdown(self) {
            let _ = self.shutdown_tx.send(true);
            let _ = self.task.await;
        }
    }

    async fn handle_mock_k8s(
        req: Request<Incoming>,
        state: &Arc<Mutex<MockK8sState>>,
    ) -> http::Response<Full<Bytes>> {
        let method = req.method().clone();
        let path = req.uri().path().to_owned();
        let content_type = req
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let auth_hdr = req
            .headers()
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let body = req
            .into_body()
            .collect()
            .await
            .map(http_body_util::Collected::to_bytes)
            .unwrap_or_default();

        let mut guard = state.lock().unwrap();
        if let Some(ref expected) = guard.required_bearer {
            let want = format!("Bearer {expected}");
            if auth_hdr != want {
                return http::Response::builder()
                    .status(StatusCode::UNAUTHORIZED)
                    .body(Full::new(Bytes::from_static(
                        br#"{"message":"unauthorized"}"#,
                    )))
                    .unwrap();
            }
        }

        if method == Method::GET {
            guard.list_calls += 1;
            if let Some(code) = guard.fail_list_status {
                return http::Response::builder()
                    .status(code)
                    .body(Full::new(Bytes::from_static(b"k8s list error")))
                    .unwrap();
            }
            let payload = if path.ends_with("/hallowsources") {
                guard.sources_json.clone()
            } else if path.ends_with("/hallowpipelines") {
                guard.pipelines_json.clone()
            } else if path.ends_with("/hallowdestinations") {
                guard.destinations_json.clone()
            } else {
                return http::Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Full::new(Bytes::from_static(b"not found")))
                    .unwrap();
            };
            return http::Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(payload)))
                .unwrap();
        }

        if method == Method::PATCH && path.ends_with("/status") {
            let body_str = String::from_utf8_lossy(&body).into_owned();
            guard.patches.push((path, content_type, body_str));
            if let Some(code) = guard.fail_patch_status {
                return http::Response::builder()
                    .status(code)
                    .body(Full::new(Bytes::from_static(b"status patch failed")))
                    .unwrap();
            }
            return http::Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(b"{}")))
                .unwrap();
        }

        http::Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .body(Full::new(Bytes::new()))
            .unwrap()
    }

    #[allow(clippy::too_many_arguments)]
    fn crd_json_item(
        kind: &str,
        ns: &str,
        name: &str,
        generation: u64,
        group: &str,
        enabled: bool,
        priority: i32,
        toml_str: &str,
    ) -> String {
        let mut out = String::new();
        out.push_str("{\"apiVersion\":\"hallow.io/v1alpha1\",\"kind\":");
        push_json_str(&mut out, kind);
        out.push_str(",\"metadata\":{\"name\":");
        push_json_str(&mut out, name);
        out.push_str(",\"namespace\":");
        push_json_str(&mut out, ns);
        let _ = write!(
            out,
            ",\"generation\":{generation}}},\"spec\":{{\"workerGroup\":"
        );
        push_json_str(&mut out, group);
        let _ = write!(
            out,
            ",\"enabled\":{enabled},\"priority\":{priority},\"toml\":"
        );
        push_json_str(&mut out, toml_str);
        out.push_str("}}");
        out
    }

    fn crd_list_json(items: &[String]) -> String {
        format!(
            "{{\"apiVersion\":\"hallow.io/v1alpha1\",\"items\":[{}]}}",
            items.join(",")
        )
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn config_detection_urls_tls_and_token_resolution() {
        assert_eq!(
            detect_k8s_api_url_with(|k| match k {
                "KUBERNETES_SERVICE_HOST" => Some("10.96.0.1".to_owned()),
                "KUBERNETES_SERVICE_PORT" => Some("443".to_owned()),
                _ => None,
            }),
            "https://10.96.0.1:443"
        );
        assert_eq!(
            detect_k8s_api_url_with(|k| match k {
                "KUBERNETES_SERVICE_HOST" => Some("fd00::1".to_owned()),
                "KUBERNETES_SERVICE_PORT" => Some("6443".to_owned()),
                _ => None,
            }),
            "https://[fd00::1]:6443"
        );
        assert_eq!(detect_k8s_api_url_with(|_| None), DEFAULT_K8S_API_URL);

        let mut cfg = OperatorConfig::default();
        assert!(cfg.validate().is_ok());
        assert_eq!(
            cfg.list_url(CrdKind::Pipeline),
            format!(
                "{}/apis/hallow.io/v1alpha1/hallowpipelines",
                cfg.api_url.trim_end_matches('/')
            )
        );

        cfg.api_url = "https://k8s.local:6443/".to_owned();
        cfg.namespace = "observability".to_owned();
        assert_eq!(
            cfg.list_url(CrdKind::Source),
            "https://k8s.local:6443/apis/hallow.io/v1alpha1/namespaces/observability/hallowsources"
        );
        assert_eq!(
            cfg.list_url(CrdKind::Destination),
            "https://k8s.local:6443/apis/hallow.io/v1alpha1/namespaces/observability/hallowdestinations"
        );

        let sample = K8sCrdItem {
            kind: CrdKind::Pipeline,
            name: "p1".to_owned(),
            namespace: String::new(),
            generation: 1,
            worker_group: "default".to_owned(),
            enabled: true,
            priority: 100,
            toml: String::new(),
        };
        assert_eq!(
            cfg.status_url(&sample),
            "https://k8s.local:6443/apis/hallow.io/v1alpha1/namespaces/default/hallowpipelines/p1/status"
        );

        // Validation errors
        let mut bad = cfg.clone();
        bad.api_url = "ftp://bad".to_owned();
        assert!(bad.validate().unwrap_err().contains("api_url"));

        let mut bad = cfg.clone();
        bad.leader_url = "ws://bad".to_owned();
        assert!(bad.validate().unwrap_err().contains("leader_url"));

        let mut bad = cfg.clone();
        bad.default_group = "../escape".to_owned();
        assert!(bad.validate().unwrap_err().contains("default_group"));

        let mut bad = cfg.clone();
        bad.namespace = "ns/bad".to_owned();
        assert!(bad.validate().unwrap_err().contains("namespace"));

        let mut bad = cfg.clone();
        bad.poll_interval = Duration::ZERO;
        assert!(bad.validate().unwrap_err().contains("poll_interval"));

        // Temp files for auto-CA and SA token resolution
        let tmp_dir = std::env::temp_dir().join(format!("hallow-op-test-{}", unix_now_ns()));
        fs::create_dir_all(&tmp_dir).unwrap();
        let fake_ca = tmp_dir.join("ca.crt");
        fs::write(&fake_ca, b"dummy-ca").unwrap();
        let explicit_ca = tmp_dir.join("custom-ca.crt");
        fs::write(&explicit_ca, b"custom-ca").unwrap();
        let fake_tok = tmp_dir.join("token");
        fs::write(&fake_tok, b"  sa-jwt-secret \n").unwrap();

        let auto_tls = cfg.effective_k8s_tls_with_default_ca(&fake_ca);
        assert_eq!(auto_tls.ca_path, fake_ca.to_string_lossy());

        cfg.ca_cert_path = Some(explicit_ca.clone());
        let exp_tls = cfg.effective_k8s_tls_with_default_ca(&fake_ca);
        assert_eq!(exp_tls.ca_path, explicit_ca.to_string_lossy());

        // Token resolution: explicit override > SA file > default missing Ok(None) > custom missing Err
        let mut tok_cfg = OperatorConfig {
            sa_token_path: tmp_dir.join("missing-default-token"),
            ..Default::default()
        };
        assert_eq!(
            tok_cfg
                .resolve_k8s_token_with_default_path(&tok_cfg.sa_token_path)
                .unwrap(),
            None
        );
        assert!(
            tok_cfg
                .resolve_k8s_token_with_default_path(Path::new("/different/default"))
                .is_err()
        );
        tok_cfg.sa_token_path = fake_tok.clone();
        assert_eq!(
            tok_cfg.resolve_k8s_token().unwrap().as_deref(),
            Some("sa-jwt-secret")
        );
        tok_cfg.k8s_token = Some("override-token".to_owned());
        assert_eq!(
            tok_cfg.resolve_k8s_token().unwrap().as_deref(),
            Some("override-token")
        );
        tok_cfg.k8s_token = None;
        tok_cfg.sa_token_path = PathBuf::new();
        assert_eq!(tok_cfg.resolve_k8s_token().unwrap(), None);

        let _ = fs::remove_dir_all(&tmp_dir);

        // RFC 3339 formatting & snippet truncation
        assert_eq!(format_rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_rfc3339_utc(1_709_208_000), "2024-02-29T12:00:00Z");
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
        assert!(body_snippet(&vec![b'a'; 300]).ends_with("..."));
    }

    #[test]
    fn parse_crd_list_json_handles_defaults_nulls_and_errors() {
        let json = br#"{
            "apiVersion": "hallow.io/v1alpha1",
            "kind": "HallowPipelineList",
            "items": [
                {
                    "metadata": {"name": "defaults-crd", "generation": 4},
                    "spec": {"workerGroup": null, "toml": "[pii]\nenabled = true\n"}
                },
                {
                    "metadata": {"name": "explicit-crd", "namespace": "prod", "generation": 7},
                    "spec": {"workerGroup": "eu-west", "enabled": false, "priority": 25, "toml": "[sampling]\nkeep_errors = true\n"}
                },
                {
                    "metadata": {"name": ""},
                    "spec": {"toml": ""}
                }
            ]
        }"#;
        let items = parse_crd_list_json(CrdKind::Pipeline, "fallback-grp", json).unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].name, "defaults-crd");
        assert_eq!(items[0].namespace, "default");
        assert_eq!(items[0].worker_group, "fallback-grp");
        assert!(items[0].enabled);
        assert_eq!(items[0].priority, 100);
        assert_eq!(items[0].generation, 4);

        assert_eq!(items[1].name, "explicit-crd");
        assert_eq!(items[1].namespace, "prod");
        assert_eq!(items[1].worker_group, "eu-west");
        assert!(!items[1].enabled);
        assert_eq!(items[1].priority, 25);

        assert!(
            parse_crd_list_json(CrdKind::Source, "default", br#"{"items":null}"#)
                .unwrap()
                .is_empty()
        );
        assert!(parse_crd_list_json(CrdKind::Source, "default", b"not-json").is_err());
        assert!(
            parse_crd_list_json(CrdKind::Destination, "default", br#"{"items":"bad"}"#).is_err()
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn compile_group_bundle_toml_merges_multiple_crds_deterministically_and_validates() {
        let items = vec![
            K8sCrdItem {
                kind: CrdKind::Destination,
                name: "dest-loki".to_owned(),
                namespace: "obs".to_owned(),
                generation: 1,
                worker_group: "prod".to_owned(),
                enabled: true,
                priority: 200,
                toml: r#"
[destinations]
enabled = true

[[destinations.destinations]]
name = "loki-main"
kind = "loki"
endpoint = "http://loki:3100/loki/api/v1/push"

[[destinations.routes]]
name = "route-logs"
match_signal = "logs"
targets = ["splunk-sec", "loki-main"]
"#
                .to_owned(),
            },
            K8sCrdItem {
                kind: CrdKind::Destination,
                name: "dest-splunk".to_owned(),
                namespace: "obs".to_owned(),
                generation: 1,
                worker_group: "prod".to_owned(),
                enabled: true,
                priority: 150,
                toml: r#"
[destinations]
enabled = true

[[destinations.destinations]]
name = "splunk-sec"
kind = "splunk_hec"
endpoint = "http://splunk:8088/services/collector/event"
"#
                .to_owned(),
            },
            K8sCrdItem {
                kind: CrdKind::Pipeline,
                name: "pipe-tag".to_owned(),
                namespace: "obs".to_owned(),
                generation: 2,
                worker_group: "prod".to_owned(),
                enabled: true,
                priority: 60,
                toml: r#"
[pipelines]
enabled = true

[[pipelines.routes]]
name = "tag-prod"
filter = "true"
pipeline = "enrich_prod"

[[pipelines.pipelines]]
name = "enrich_prod"
[[pipelines.pipelines.steps]]
type = "set"
field = "env"
value = "prod"
"#
                .to_owned(),
            },
            K8sCrdItem {
                kind: CrdKind::Pipeline,
                name: "pipe-drop-health".to_owned(),
                namespace: "obs".to_owned(),
                generation: 1,
                worker_group: "prod".to_owned(),
                enabled: true,
                priority: 50,
                toml: r#"
[pii]
enabled = true

[pipelines]
enabled = true

[[pipelines.routes]]
name = "drop-health"
filter = "body contains 'healthz'"
pipeline = "drop_all"

[[pipelines.pipelines]]
name = "drop_all"
[[pipelines.pipelines.steps]]
type = "drop_event"
"#
                .to_owned(),
            },
            K8sCrdItem {
                kind: CrdKind::Source,
                name: "src-http".to_owned(),
                namespace: "obs".to_owned(),
                generation: 1,
                worker_group: "prod".to_owned(),
                enabled: true,
                priority: 10,
                toml: r#"
[sources.http]
enabled = true
addr = "0.0.0.0:8088"
"#
                .to_owned(),
            },
            K8sCrdItem {
                kind: CrdKind::Source,
                name: "src-syslog".to_owned(),
                namespace: "obs".to_owned(),
                generation: 1,
                worker_group: "prod".to_owned(),
                enabled: true,
                priority: 20,
                toml: r#"
[sources.syslog]
enabled = true
udp_addr = "0.0.0.0:5140"
"#
                .to_owned(),
            },
            K8sCrdItem {
                kind: CrdKind::Pipeline,
                name: "disabled-broken".to_owned(),
                namespace: "obs".to_owned(),
                generation: 1,
                worker_group: "prod".to_owned(),
                enabled: false,
                priority: 1,
                toml: "not = valid = toml [[[".to_owned(),
            },
        ];

        let merged_a = compile_group_bundle_toml(&items).unwrap();
        let mut reversed = items.clone();
        reversed.reverse();
        let merged_b = compile_group_bundle_toml(&reversed).unwrap();
        assert_eq!(merged_a, merged_b);
        assert_eq!(
            compute_bundle_sha256(&merged_a),
            compute_bundle_sha256(&merged_b)
        );

        let parsed = HallowConfig::from_toml_str(&merged_a).unwrap();
        assert!(parsed.sources.http.enabled);
        assert!(parsed.sources.syslog.enabled);
        assert!(parsed.pii.enabled);
        assert!(parsed.pipelines.enabled);
        assert_eq!(parsed.pipelines.routes.len(), 2);
        assert_eq!(parsed.pipelines.routes[0].name, "drop-health");
        assert_eq!(parsed.pipelines.routes[1].name, "tag-prod");
        assert_eq!(parsed.pipelines.pipelines.len(), 2);
        assert!(parsed.destinations.enabled);
        assert_eq!(parsed.destinations.destinations.len(), 2);
        assert_eq!(parsed.destinations.destinations[0].name, "splunk-sec");
        assert_eq!(parsed.destinations.destinations[1].name, "loki-main");
        assert_eq!(parsed.destinations.routes.len(), 1);

        // Merge conflict: table vs non-table and array vs non-array
        let table_conflict = vec![
            K8sCrdItem {
                kind: CrdKind::Pipeline,
                name: "a".to_owned(),
                namespace: "default".to_owned(),
                generation: 1,
                worker_group: "g".to_owned(),
                enabled: true,
                priority: 1,
                toml: "[pii]\nenabled = true\n".to_owned(),
            },
            K8sCrdItem {
                kind: CrdKind::Pipeline,
                name: "b".to_owned(),
                namespace: "default".to_owned(),
                generation: 1,
                worker_group: "g".to_owned(),
                enabled: true,
                priority: 2,
                toml: "pii = \"oops\"\n".to_owned(),
            },
        ];
        assert!(
            compile_group_bundle_toml(&table_conflict)
                .unwrap_err()
                .contains("cannot merge table")
        );

        let array_conflict = vec![
            K8sCrdItem {
                kind: CrdKind::Pipeline,
                name: "a".to_owned(),
                namespace: "default".to_owned(),
                generation: 1,
                worker_group: "g".to_owned(),
                enabled: true,
                priority: 1,
                toml: "[[pipelines.routes]]\nname = \"r1\"\npipeline = \"p1\"\n".to_owned(),
            },
            K8sCrdItem {
                kind: CrdKind::Pipeline,
                name: "b".to_owned(),
                namespace: "default".to_owned(),
                generation: 1,
                worker_group: "g".to_owned(),
                enabled: true,
                priority: 2,
                toml: "[pipelines]\nroutes = \"not-an-array\"\n".to_owned(),
            },
        ];
        assert!(
            compile_group_bundle_toml(&array_conflict)
                .unwrap_err()
                .contains("cannot merge array")
        );

        // Scalar override by higher priority + syntax error + HallowConfig validation error
        let scalar_override = vec![
            K8sCrdItem {
                kind: CrdKind::Pipeline,
                name: "a".to_owned(),
                namespace: "default".to_owned(),
                generation: 1,
                worker_group: "g".to_owned(),
                enabled: true,
                priority: 10,
                toml: "[sampling]\nprobabilistic_rate = 0.1\n".to_owned(),
            },
            K8sCrdItem {
                kind: CrdKind::Pipeline,
                name: "b".to_owned(),
                namespace: "default".to_owned(),
                generation: 1,
                worker_group: "g".to_owned(),
                enabled: true,
                priority: 20,
                toml: "[sampling]\nprobabilistic_rate = 0.25\n".to_owned(),
            },
        ];
        let merged_override = compile_group_bundle_toml(&scalar_override).unwrap();
        let cfg_override = HallowConfig::from_toml_str(&merged_override).unwrap();
        assert!((cfg_override.sampling.probabilistic_rate - 0.25).abs() < f64::EPSILON);

        let syntax_bad = vec![K8sCrdItem {
            kind: CrdKind::Source,
            name: "bad-syntax".to_owned(),
            namespace: "default".to_owned(),
            generation: 1,
            worker_group: "g".to_owned(),
            enabled: true,
            priority: 1,
            toml: "[sources.http\nbroken".to_owned(),
        }];
        assert!(
            compile_group_bundle_toml(&syntax_bad)
                .unwrap_err()
                .contains("invalid TOML in HallowSource/default/bad-syntax")
        );

        let schema_bad = vec![K8sCrdItem {
            kind: CrdKind::Pipeline,
            name: "bad-schema".to_owned(),
            namespace: "default".to_owned(),
            generation: 1,
            worker_group: "g".to_owned(),
            enabled: true,
            priority: 1,
            toml: "[sampling]\nprobabilistic_rate = 9.9\n".to_owned(),
        }];
        assert!(
            compile_group_bundle_toml(&schema_bad)
                .unwrap_err()
                .contains("HallowConfig validation")
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn operator_reconciles_crds_against_live_leader_with_idempotency_invalid_isolation_and_run_loop()
     {
        // 1. Start a REAL Hallow Fleet Leader with Admin Bearer RBAC enabled.
        let mut leader_cfg = LeaderConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            ..Default::default()
        };
        leader_cfg.auth.tokens.push(TokenRule {
            subject: "k8s-operator".to_owned(),
            token: "leader-secret-token".to_owned(),
            role: Role::Admin,
            groups: vec!["*".to_owned()],
            ..Default::default()
        });
        let leader = start_leader(leader_cfg).await.unwrap();
        let leader_url = format!("http://{}", leader.addr);

        // 2. Start Mock K8s API server serving all 3 CRD kinds + recording PATCH .../status bodies.
        let mock_k8s = MockK8sServer::start(MockK8sState {
            required_bearer: Some("k8s-sa-token".to_owned()),
            sources_json: crd_list_json(&[crd_json_item(
                "HallowSource",
                "observability",
                "http-in",
                1,
                "default",
                true,
                10,
                "[sources.http]\nenabled = true\naddr = \"0.0.0.0:8088\"\n",
            )]),
            pipelines_json: crd_list_json(&[
                crd_json_item(
                    "HallowPipeline",
                    "observability",
                    "pii-guard",
                    2,
                    "default",
                    true,
                    50,
                    "[pii]\nenabled = true\n",
                ),
                crd_json_item(
                    "HallowPipeline",
                    "observability",
                    "disabled-rule",
                    1,
                    "default",
                    false,
                    60,
                    "broken = [[",
                ),
                crd_json_item(
                    "HallowPipeline",
                    "payments",
                    "payments-sampling",
                    3,
                    "payments-fleet",
                    true,
                    100,
                    "[sampling]\nkeep_errors = true\nprobabilistic_rate = 0.2\n",
                ),
                crd_json_item(
                    "HallowPipeline",
                    "staging",
                    "bad-pipeline",
                    4,
                    "broken-group",
                    true,
                    100,
                    "[unknown_section]\nfoo = 1\n",
                ),
                crd_json_item(
                    "HallowPipeline",
                    "staging",
                    "only-disabled",
                    1,
                    "disabled-only",
                    false,
                    100,
                    "[pii]\nenabled = true\n",
                ),
                crd_json_item(
                    "HallowPipeline",
                    "staging",
                    "bad-group-name",
                    1,
                    "../escape",
                    true,
                    100,
                    "[pii]\nenabled = true\n",
                ),
            ]),
            destinations_json: crd_list_json(&[crd_json_item(
                "HallowDestination",
                "observability",
                "loki-out",
                5,
                "default",
                true,
                100,
                "[destinations]\nenabled = true\n[[destinations.destinations]]\nname = \"loki\"\nkind = \"loki\"\nendpoint = \"http://loki:3100/loki/api/v1/push\"\n",
            )]),
            ..Default::default()
        })
        .await;

        let op_cfg = OperatorConfig {
            api_url: mock_k8s.url(),
            namespace: String::new(),
            leader_url: leader_url.clone(),
            default_group: "default".to_owned(),
            leader_token: Some("leader-secret-token".to_owned()),
            k8s_token: Some("k8s-sa-token".to_owned()),
            poll_interval: Duration::from_millis(40),
            ..Default::default()
        };
        let mut op = HallowOperator::new(op_cfg).unwrap();
        assert_eq!(op.config().default_group, "default");

        // 3. First reconcile: deploys v1 to "default" and "payments-fleet", marks "broken-group" & "../escape" Invalid.
        let s1 = op.reconcile_once().await.unwrap();
        assert_eq!(s1.crds_discovered, 8);
        assert_eq!(s1.groups_reconciled, 5);
        assert_eq!(s1.bundles_deployed, 2);
        assert_eq!(s1.errors, 2);
        let summary_json = s1.to_json();
        assert!(summary_json.contains("\"bundles_deployed\":2"));
        assert!(summary_json.contains("\"payments-fleet\""));

        let (def_ver, def_sha) = op.last_synced_group("default").unwrap();
        assert_eq!(def_ver, 1);
        assert_eq!(def_sha.len(), 64);
        assert_eq!(op.last_synced_group("payments-fleet").unwrap().0, 1);
        assert!(op.last_synced_group("broken-group").is_none());

        // Verify directly on the live Fleet Leader that v1 is active on both valid groups!
        let default_bundle = leader.fleet.get_bundle("default", 1).unwrap();
        assert_eq!(default_bundle.sha256, def_sha);
        assert!(leader.fleet.get_bundle("payments-fleet", 1).is_some());
        assert!(leader.fleet.get_bundle("broken-group", 1).is_none());

        // Verify K8s status patches!
        {
            let guard = mock_k8s.state.lock().unwrap();
            assert_eq!(guard.patches.len(), 8);
            for (_, ct, _) in &guard.patches {
                assert_eq!(ct, "application/merge-patch+json");
            }
            let pii_patch = guard
                .patches
                .iter()
                .find(|(p, _, _)| {
                    p.ends_with("/namespaces/observability/hallowpipelines/pii-guard/status")
                })
                .unwrap();
            assert!(pii_patch.2.contains("\"phase\":\"Synced\""));
            assert!(pii_patch.2.contains("\"observedGeneration\":2"));
            assert!(pii_patch.2.contains("\"bundleVersion\":1"));
            assert!(
                pii_patch
                    .2
                    .contains(&format!("\"bundleSha256\":\"{def_sha}\""))
            );
            assert!(
                pii_patch
                    .2
                    .contains("\"type\":\"Ready\",\"status\":\"True\"")
            );

            let disabled_patch = guard
                .patches
                .iter()
                .find(|(p, _, _)| p.ends_with("/disabled-rule/status"))
                .unwrap();
            assert!(disabled_patch.2.contains("\"phase\":\"Disabled\""));

            let invalid_patch = guard
                .patches
                .iter()
                .find(|(p, _, _)| p.ends_with("/bad-pipeline/status"))
                .unwrap();
            assert!(invalid_patch.2.contains("\"phase\":\"Invalid\""));
            assert!(invalid_patch.2.contains("\"reason\":\"ValidationFailed\""));
            assert!(invalid_patch.2.contains("\"status\":\"False\""));
        }

        // 4. Second reconcile with identical CRDs -> strictly idempotent (0 new bundles, 0 extra patches)!
        let patches_before = mock_k8s.state.lock().unwrap().patches.len();
        let s2 = op.reconcile_once().await.unwrap();
        assert_eq!(s2.bundles_deployed, 0);
        assert!(leader.fleet.get_bundle("default", 2).is_none());
        assert_eq!(mock_k8s.state.lock().unwrap().patches.len(), patches_before);

        // 5. Mutate a CRD in "default" -> deploys v2 and patches observedGeneration=6, bundleVersion=2!
        {
            let mut guard = mock_k8s.state.lock().unwrap();
            guard.pipelines_json = crd_list_json(&[crd_json_item(
                "HallowPipeline",
                "observability",
                "pii-guard",
                6,
                "default",
                true,
                50,
                "[pii]\nenabled = true\n[sampling]\nprobabilistic_rate = 0.5\n",
            )]);
        }
        // (nothing is left for "payments-fleet", so its settings are taken back)
        let s3 = op.reconcile_once().await.unwrap();
        assert_eq!(s3.bundles_deployed, 2);
        let cleared = leader.fleet.get_bundle("payments-fleet", 2).unwrap();
        assert_eq!(cleared.config_toml, NOTHING_LEFT);
        assert_eq!(s3.errors, 0);
        assert_eq!(op.last_synced_group("default").unwrap().0, 2);
        assert!(leader.fleet.get_bundle("default", 2).is_some());

        // 6. Mutate CRD again so run() itself deploys v3 (exercising Info log path) and shuts down cleanly.
        {
            let mut guard = mock_k8s.state.lock().unwrap();
            guard.pipelines_json = crd_list_json(&[crd_json_item(
                "HallowPipeline",
                "observability",
                "pii-guard",
                7,
                "default",
                true,
                50,
                "[pii]\nenabled = true\n[sampling]\nprobabilistic_rate = 0.75\n",
            )]);
        }
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let calls_before = mock_k8s.state.lock().unwrap().list_calls;
        let run_handle = tokio::spawn(async move {
            op.run(shutdown_rx).await;
            op
        });
        tokio::time::sleep(Duration::from_millis(120)).await;
        shutdown_tx.send(true).unwrap();
        let mut op = tokio::time::timeout(Duration::from_secs(3), run_handle)
            .await
            .unwrap()
            .unwrap();
        assert!(mock_k8s.state.lock().unwrap().list_calls > calls_before);
        assert_eq!(op.last_synced_group("default").unwrap().0, 3);

        // One that starts again sends nothing that is there already.
        let mut again = HallowOperator::new(op.config().clone()).unwrap();
        assert_eq!(again.reconcile_once().await.unwrap().bundles_deployed, 0);
        assert_eq!(again.last_synced_group("default").unwrap().0, 3);
        // Without anything for a group its settings are taken back, and the other groups stay.
        let pipelines = {
            let mut guard = mock_k8s.state.lock().unwrap();
            guard.sources_json = crd_list_json(&[]);
            guard.destinations_json = crd_list_json(&[]);
            std::mem::replace(&mut guard.pipelines_json, crd_list_json(&[]))
        };
        let mut elsewhere = HallowOperator::new(OperatorConfig {
            namespace: "payments".to_owned(),
            ..again.config().clone()
        })
        .unwrap();
        assert_eq!(
            elsewhere.reconcile_once().await.unwrap().bundles_deployed,
            0
        );
        let mut later = HallowOperator::new(again.config().clone()).unwrap();
        for deployed in [1, 0] {
            let done = later.reconcile_once().await.unwrap();
            assert_eq!((done.bundles_deployed, done.errors), (deployed, 0));
        }
        let cleared = leader.fleet.get_bundle("default", 4).unwrap();
        assert_eq!(cleared.config_toml, NOTHING_LEFT);
        // So are those of the operator of 0.31.0, which said less about them.
        let admin = Principal::local_admin();
        let (toml, old) = ("[pii]\nenabled = true\n", "reconciled from 2 K8s CRDs");
        let fleet = &leader.fleet;
        fleet.create_group(&admin, "older", "").unwrap();
        let made = fleet.upload_bundle(&admin, "older", toml, old).unwrap();
        fleet
            .deploy_bundle(&admin, "older", made.version, 100)
            .unwrap();
        for (namespace, deployed) in [("payments", 0), ("", 1)] {
            let mut next = HallowOperator::new(OperatorConfig {
                namespace: namespace.to_owned(),
                ..again.config().clone()
            })
            .unwrap();
            let done = next.reconcile_once().await.unwrap();
            assert_eq!(done.bundles_deployed, deployed, "{namespace}");
        }
        mock_k8s.state.lock().unwrap().pipelines_json = pipelines;

        // Already-shut-down receiver exits immediately.
        let (_tx2, rx2) = watch::channel(true);
        op.run(rx2).await;

        // 7. Test Leader auth failure -> patches phase = "Error" with LeaderSyncFailed.
        let mut bad_auth_op = HallowOperator::new(OperatorConfig {
            api_url: mock_k8s.url(),
            leader_url: leader_url.clone(),
            leader_token: Some("wrong-token".to_owned()),
            k8s_token: Some("k8s-sa-token".to_owned()),
            poll_interval: Duration::from_millis(50),
            ..Default::default()
        })
        .unwrap();
        let s_err = bad_auth_op.reconcile_once().await.unwrap();
        assert_eq!(s_err.bundles_deployed, 0);
        assert!(s_err.errors >= 1);
        assert!(
            mock_k8s
                .state
                .lock()
                .unwrap()
                .patches
                .iter()
                .any(|(_, _, body)| body.contains("\"phase\":\"Error\"")
                    && body.contains("\"reason\":\"LeaderSyncFailed\""))
        );

        // 8. Test K8s status PATCH failure (both enabled & disabled CRDs) and K8s GET list failure.
        {
            let mut guard = mock_k8s.state.lock().unwrap();
            guard.fail_patch_status = Some(StatusCode::INTERNAL_SERVER_ERROR);
            guard.pipelines_json = crd_list_json(&[
                crd_json_item(
                    "HallowPipeline",
                    "observability",
                    "disabled-fail-patch",
                    1,
                    "default",
                    false,
                    10,
                    "[pii]\nenabled = true\n",
                ),
                crd_json_item(
                    "HallowPipeline",
                    "observability",
                    "enabled-fail-patch",
                    2,
                    "default",
                    true,
                    20,
                    "[unknown_field]\nx = 1\n",
                ),
            ]);
        }
        let s_patch_fail = bad_auth_op.reconcile_once().await.unwrap();
        assert!(s_patch_fail.errors >= 1);

        {
            let mut guard = mock_k8s.state.lock().unwrap();
            guard.fail_patch_status = None;
            guard.fail_list_status = Some(StatusCode::FORBIDDEN);
        }
        let list_err = bad_auth_op.reconcile_once().await.unwrap_err();
        assert!(list_err.contains("403"));

        mock_k8s.shutdown().await;
        leader.shutdown().await;
    }

    #[tokio::test]
    async fn operator_rejects_unsafe_crd_patch_and_handles_run_loop_list_errors() {
        let mock_k8s = MockK8sServer::start(MockK8sState {
            fail_list_status: Some(StatusCode::SERVICE_UNAVAILABLE),
            ..Default::default()
        })
        .await;

        let mut op = HallowOperator::new(OperatorConfig {
            api_url: mock_k8s.url(),
            leader_url: "http://127.0.0.1:9".to_owned(),
            poll_interval: Duration::from_millis(30),
            k8s_token: None,
            sa_token_path: PathBuf::new(),
            ..Default::default()
        })
        .unwrap();

        let unsafe_item = K8sCrdItem {
            kind: CrdKind::Pipeline,
            name: "../evil".to_owned(),
            namespace: "default".to_owned(),
            generation: 1,
            worker_group: "default".to_owned(),
            enabled: true,
            priority: 100,
            toml: String::new(),
        };
        let patch = StatusPatch {
            observed_generation: 1,
            phase: "Invalid",
            bundle_version: 0,
            bundle_sha256: "",
            last_synced_at: "2026-01-01T00:00:00Z",
            ready: false,
            reason: "ValidationFailed",
            message: "bad",
        };
        assert!(
            op.patch_crd_status_if_changed(&unsafe_item, &patch, None)
                .await
                .unwrap_err()
                .contains("unsafe CRD metadata")
        );

        // Exercise error logging branch in run()
        let (tx, rx) = watch::channel(false);
        let h = tokio::spawn(async move {
            op.run(rx).await;
        });
        tokio::time::sleep(Duration::from_millis(80)).await;
        tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(2), h)
            .await
            .unwrap()
            .unwrap();

        mock_k8s.shutdown().await;
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn operator_handles_leader_upload_deploy_and_client_error_paths() {
        // Invalid operator config / TLS CA errors in HallowOperator::new
        let bad_ca_op = HallowOperator::new(OperatorConfig {
            api_url: "https://127.0.0.1:6443".to_owned(),
            ca_cert_path: Some(PathBuf::from("/nonexistent/hallow-op-ca.pem")),
            ..Default::default()
        });
        assert!(bad_ca_op.unwrap_err().contains("Kubernetes HTTP client"));

        let bad_leader_tls = HallowOperator::new(OperatorConfig {
            api_url: "http://127.0.0.1:6443".to_owned(),
            tls: ClientTlsConfig {
                ca_path: "/nonexistent/leader-ca.pem".to_owned(),
                ..Default::default()
            },
            ..Default::default()
        });
        assert!(bad_leader_tls.is_err());

        // Helper edge cases
        assert_eq!(parse_bool_slice(b"maybe"), None);
        let utf8_long = "é".repeat(200);
        assert!(body_snippet(utf8_long.as_bytes()).ends_with("..."));

        // Mock Leader exercising: 409 Conflict on create, upload 500, upload missing version,
        // upload missing sha256 fallback + deploy 500, and deploy 200 success.
        let mode = Arc::new(Mutex::new(0u8));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let leader_addr = listener.local_addr().unwrap();
        let (l_tx, mut l_rx) = watch::channel(false);
        let srv_mode = Arc::clone(&mode);
        let leader_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = l_rx.changed() => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { break };
                        let m = Arc::clone(&srv_mode);
                        tokio::spawn(async move {
                            let svc = service_fn(move |req: Request<Incoming>| {
                                let m = Arc::clone(&m);
                                async move {
                                    let path = req.uri().path().to_owned();
                                    let cur = *m.lock().unwrap();
                                    let resp = if path == "/api/v1/groups" {
                                        http::Response::builder()
                                            .status(StatusCode::CONFLICT)
                                            .body(Full::new(Bytes::from_static(b"exists")))
                                            .unwrap()
                                    } else if path.ends_with("/bundles") {
                                        match cur {
                                            0 => http::Response::builder()
                                                .status(StatusCode::INTERNAL_SERVER_ERROR)
                                                .body(Full::new(Bytes::from_static(b"upload boom")))
                                                .unwrap(),
                                            1 => http::Response::builder()
                                                .status(StatusCode::CREATED)
                                                .body(Full::new(Bytes::from_static(b"{}")))
                                                .unwrap(),
                                            _ => http::Response::builder()
                                                .status(StatusCode::CREATED)
                                                .body(Full::new(Bytes::from_static(b"{\"version\":7}")))
                                                .unwrap(),
                                        }
                                    } else if path.ends_with("/deploy") {
                                        if cur == 2 {
                                            http::Response::builder()
                                                .status(StatusCode::BAD_GATEWAY)
                                                .body(Full::new(Bytes::from_static(b"deploy boom")))
                                                .unwrap()
                                        } else {
                                            http::Response::builder()
                                                .status(StatusCode::OK)
                                                .body(Full::new(Bytes::from_static(b"{\"active_version\":7}")))
                                                .unwrap()
                                        }
                                    } else {
                                        http::Response::builder()
                                            .status(StatusCode::NOT_FOUND)
                                            .body(Full::new(Bytes::new()))
                                            .unwrap()
                                    };
                                    Ok::<_, Infallible>(resp)
                                }
                            });
                            let _ = AutoServerBuilder::new(TokioExecutor::new())
                                .serve_connection(TokioIo::new(stream), svc)
                                .await;
                        });
                    }
                }
            }
        });

        let mock_k8s = MockK8sServer::start(MockK8sState {
            sources_json: crd_list_json(&[]),
            pipelines_json: crd_list_json(&[crd_json_item(
                "HallowPipeline",
                "default",
                "p1",
                1,
                "default",
                true,
                100,
                "[pii]\nenabled = true\n",
            )]),
            destinations_json: crd_list_json(&[]),
            ..Default::default()
        })
        .await;

        let mut op = HallowOperator::new(OperatorConfig {
            api_url: mock_k8s.url(),
            leader_url: format!("http://{leader_addr}"),
            k8s_token: None,
            sa_token_path: PathBuf::new(),
            ..Default::default()
        })
        .unwrap();

        // Mode 0: upload 500
        let r0 = op.reconcile_once().await.unwrap();
        assert!(
            r0.groups[0]
                .error
                .as_deref()
                .unwrap()
                .contains("upload boom")
        );

        // Mode 1: upload missing version
        *mode.lock().unwrap() = 1;
        let r1 = op.reconcile_once().await.unwrap();
        assert!(
            r1.groups[0]
                .error
                .as_deref()
                .unwrap()
                .contains("invalid version")
        );

        // Mode 2: upload omits sha256 -> local fallback, deploy returns 502
        *mode.lock().unwrap() = 2;
        let r2 = op.reconcile_once().await.unwrap();
        assert!(
            r2.groups[0]
                .error
                .as_deref()
                .unwrap()
                .contains("deploy boom")
        );

        // Mode 3: upload omits sha256 -> local fallback, deploy returns 200 active_version=7
        *mode.lock().unwrap() = 3;
        let r3 = op.reconcile_once().await.unwrap();
        assert_eq!(r3.bundles_deployed, 1);
        assert_eq!(r3.groups[0].bundle_version, 7);
        assert_eq!(r3.groups[0].bundle_sha256.len(), 64);

        let _ = l_tx.send(true);
        let _ = leader_task.await;
        mock_k8s.shutdown().await;
    }
}
