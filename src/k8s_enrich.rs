//! Lock-free Kubernetes Pod/Namespace metadata enrichment and cloud instance metadata
//! (AWS `IMDSv2`, GCP, Azure, static) caching (`#![forbid(unsafe_code)]`, zero extra crates).
//!
//! Snapshots are immutable (`Arc<K8sPodIndex>`) and rotated asynchronously via a
//! `tokio::sync::watch` channel so hot-path enrichment never takes a lock or blocks on I/O.

#![forbid(unsafe_code)]

use crate::config::{ClientTlsConfig, LogLevel};
use crate::obslog::RateLimitedLog;
use crate::sources::mini_json;
use crate::tape::{EventTape, MAX_KEY_BYTES};
use crate::tls::{HallowHttpClient, build_http_client};
use bytes::Bytes;
use http::header::{AUTHORIZATION, HeaderName, HeaderValue};
use http::{Method, Request};
use http_body_util::{BodyExt, Full, Limited};
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tokio::task::JoinHandle;

const DEFAULT_K8S_API_SERVER: &str = "https://kubernetes.default.svc";
const DEFAULT_K8S_TOKEN_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/token";
const DEFAULT_K8S_CA_PATH: &str = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt";
const DEFAULT_K8S_POLL_INTERVAL_MS: u64 = 15_000;
const MIN_K8S_POLL_INTERVAL_MS: u64 = 10;
const K8S_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const CLOUD_META_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_K8S_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
const MAX_CLOUD_META_BYTES: usize = 1024 * 1024;
static PODS_LOG: RateLimitedLog = RateLimitedLog::new();

const AWS_IMDS_DEFAULT_BASE: &str = "http://169.254.169.254";
const GCP_META_DEFAULT_BASE: &str = "http://metadata.google.internal";
const AZURE_IMDS_DEFAULT_BASE: &str = "http://169.254.169.254";
const AWS_IMDS_TTL_SECS: &str = "21600";

/// Configuration for Kubernetes Pod/Namespace metadata enrichment.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct K8sEnrichConfig {
    /// Enable periodic Kubernetes API polling (or static snapshot loading).
    pub enabled: bool,
    /// Kubernetes API server base URL (default: `https://kubernetes.default.svc`).
    pub api_server: String,
    /// Service account bearer token file path.
    pub token_path: String,
    /// Cluster CA certificate PEM file path (used when `tls.ca_path` is empty).
    pub ca_path: String,
    /// Optional local JSON `PodList` snapshot path for offline, unit, or CI runs.
    pub static_pods_path: String,
    /// Optional namespace filter; empty queries `/api/v1/pods` across all namespaces.
    pub namespace: String,
    /// Only ask for the pods of the node in the variable `NODE_NAME`. This is for Hallow on every
    /// node with the logs of that node, where each asking for all pods is a lot for a large cluster.
    pub own_node_only: bool,
    /// Polling interval in milliseconds (default: `15_000`).
    pub poll_interval_ms: u64,
    /// Outbound TLS / mTLS configuration for connecting to the Kubernetes API server.
    pub tls: ClientTlsConfig,
}

impl Default for K8sEnrichConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            api_server: DEFAULT_K8S_API_SERVER.to_owned(),
            token_path: DEFAULT_K8S_TOKEN_PATH.to_owned(),
            ca_path: DEFAULT_K8S_CA_PATH.to_owned(),
            static_pods_path: String::new(),
            namespace: String::new(),
            own_node_only: false,
            poll_interval_ms: DEFAULT_K8S_POLL_INTERVAL_MS,
            tls: ClientTlsConfig::default(),
        }
    }
}

/// Configuration for cloud instance metadata discovery (AWS `IMDSv2` / GCP / Azure / static).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CloudMetaConfig {
    /// Enable cloud instance metadata enrichment.
    pub enabled: bool,
    /// Provider selector: `"auto"`, `"aws"`, `"gcp"`, `"azure"`, or `"static"`.
    pub provider: String,
    /// Optional custom HTTP base URL override (primarily for local E2E testing).
    pub endpoint: String,
    /// Static cloud region fallback/override.
    pub static_region: String,
    /// Static availability zone fallback/override.
    pub static_zone: String,
    /// Static instance/host identifier fallback/override.
    pub static_instance_id: String,
    /// Static cloud account / project / subscription ID fallback/override.
    pub static_account_id: String,
    /// Static instance/machine type fallback/override.
    pub static_host_type: String,
}

impl Default for CloudMetaConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: "auto".to_owned(),
            endpoint: String::new(),
            static_region: String::new(),
            static_zone: String::new(),
            static_instance_id: String::new(),
            static_account_id: String::new(),
            static_host_type: String::new(),
        }
    }
}

/// Metadata extracted for a single Kubernetes Pod.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct K8sPodRecord {
    pub namespace: String,
    pub name: String,
    pub uid: String,
    pub pod_ip: String,
    pub node_name: String,
    pub owner_kind: String,
    pub owner_name: String,
    pub labels: BTreeMap<String, String>,
    pub annotations: BTreeMap<String, String>,
}

/// Immutable, lock-free indexed snapshot of Kubernetes pods.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct K8sPodIndex {
    records: Vec<K8sPodRecord>,
    by_ip: HashMap<String, usize>,
    by_ns_pod: HashMap<String, HashMap<String, usize>>,
    by_pod: HashMap<String, usize>,
}

impl K8sPodIndex {
    /// Create an empty pod index.
    pub fn empty() -> Self {
        Self::default()
    }

    /// Immutable slice of all indexed pod records (used by Prometheus Kubernetes SD).
    #[inline]
    pub fn records(&self) -> &[K8sPodRecord] {
        &self.records
    }

    /// Parse a standard Kubernetes `PodList` JSON document (`{"items": [...]}`).
    ///
    /// # Errors
    /// Returns an error string if the JSON is malformed or `items` is not an array.
    pub fn parse_pod_list_json(raw: &[u8]) -> Result<Self, String> {
        let mut records = Vec::new();
        let mut items_err = None;
        let ok = mini_json::for_each_object_field(raw, |key, val| {
            if key != "items" || val == b"null" {
                return;
            }
            if !mini_json::for_each_array_item(val, |item| {
                if let Some(rec) = parse_pod_item(item) {
                    records.push(rec);
                }
            }) {
                items_err = Some("invalid 'items' array in Kubernetes PodList JSON".to_owned());
            }
        });
        if !ok {
            return Err("invalid Kubernetes PodList JSON object".to_owned());
        }
        if let Some(err) = items_err {
            return Err(err);
        }

        let mut index = Self {
            by_ip: HashMap::with_capacity(records.len()),
            by_ns_pod: HashMap::with_capacity(records.len()),
            by_pod: HashMap::with_capacity(records.len()),
            records,
        };
        for (idx, rec) in index.records.iter().enumerate() {
            if !rec.pod_ip.is_empty() {
                index.by_ip.insert(rec.pod_ip.clone(), idx);
            }
            if !rec.namespace.is_empty() && !rec.name.is_empty() {
                index
                    .by_ns_pod
                    .entry(rec.namespace.clone())
                    .or_default()
                    .insert(rec.name.clone(), idx);
            }
            if !rec.name.is_empty() {
                index.by_pod.entry(rec.name.clone()).or_insert(idx);
            }
        }
        Ok(index)
    }

    /// Read and parse a Kubernetes `PodList` JSON snapshot from disk.
    ///
    /// # Errors
    /// Returns an error string if the file cannot be read or contains invalid `PodList` JSON.
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let raw = fs::read(path)
            .map_err(|e| format!("failed to read pod snapshot '{}': {e}", path.display()))?;
        Self::parse_pod_list_json(&raw)
    }

    /// Look up a pod record by its IP address.
    #[inline]
    pub fn lookup_by_ip(&self, ip: &str) -> Option<&K8sPodRecord> {
        self.by_ip
            .get(ip.trim())
            .and_then(|&idx| self.records.get(idx))
    }

    /// Look up a pod record by exact `(namespace, pod)` pair (zero heap allocations).
    #[inline]
    pub fn lookup_by_ns_pod(&self, namespace: &str, pod: &str) -> Option<&K8sPodRecord> {
        self.by_ns_pod
            .get(namespace.trim())
            .and_then(|pods| pods.get(pod.trim()))
            .and_then(|&idx| self.records.get(idx))
    }

    /// Look up a pod record by pod name fallback.
    #[inline]
    pub fn lookup_by_pod_name(&self, pod: &str) -> Option<&K8sPodRecord> {
        self.by_pod
            .get(pod.trim())
            .and_then(|&idx| self.records.get(idx))
    }

    /// Number of indexed pod records.
    #[inline]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Returns `true` if no pod records are indexed.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Enrich a single non-dropped event on `tape` with matching Kubernetes pod metadata.
    ///
    /// Match precedence: `ip_field` -> `(ns_field, pod_field)` -> `pod_field`.
    /// Returns `true` if `event_idx` matched a pod record.
    #[allow(clippy::too_many_arguments)]
    pub fn enrich_event(
        &self,
        tape: &mut EventTape,
        event_idx: usize,
        ip_field: &str,
        pod_field: &str,
        ns_field: &str,
        prefix: &str,
        include_labels: &[String],
    ) -> bool {
        if self.is_empty() || tape.event(event_idx).is_none_or(|ev| ev.dropped) {
            return false;
        }
        let Some(rec_idx) = self.match_event_idx(
            tape,
            event_idx,
            ip_field.as_bytes(),
            pod_field.as_bytes(),
            ns_field.as_bytes(),
        ) else {
            return false;
        };
        let Some(rec) = self.records.get(rec_idx) else {
            return false;
        };
        let include_all_labels = include_labels.iter().any(|l| l == "*");
        let mut kbuf = [0u8; MAX_KEY_BYTES];
        apply_pod_record(
            tape,
            event_idx,
            prefix.as_bytes(),
            rec,
            include_all_labels,
            include_labels,
            &mut kbuf,
        );
        true
    }

    /// Enrich all non-dropped events on `tape` with matching Kubernetes pod metadata.
    ///
    /// Match precedence per event: `ip_field` -> `(ns_field, pod_field)` -> `pod_field`.
    /// Stamps `{prefix}namespace`, `{prefix}pod.name`, `{prefix}pod.uid`, `{prefix}node.name`,
    /// `{prefix}owner.kind`, `{prefix}owner.name`, and requested `{prefix}label.<k>` entries
    /// (or all labels when `include_labels` contains `"*"`).
    ///
    /// Returns `true` if at least one event matched a pod record.
    pub fn enrich_tape(
        &self,
        tape: &mut EventTape,
        ip_field: &str,
        pod_field: &str,
        ns_field: &str,
        prefix: &str,
        include_labels: &[String],
    ) -> bool {
        if self.is_empty() || tape.is_empty() {
            return false;
        }
        let mut enriched_any = false;
        for event_idx in 0..tape.len() {
            if self.enrich_event(
                tape,
                event_idx,
                ip_field,
                pod_field,
                ns_field,
                prefix,
                include_labels,
            ) {
                enriched_any = true;
            }
        }
        enriched_any
    }

    fn match_event_idx(
        &self,
        tape: &EventTape,
        event_idx: usize,
        ip_key: &[u8],
        pod_key: &[u8],
        ns_key: &[u8],
    ) -> Option<usize> {
        if !ip_key.is_empty()
            && let Some(ip) = tape_trimmed_str(tape, event_idx, ip_key)
            && let Some(&idx) = self.by_ip.get(ip.trim())
        {
            return Some(idx);
        }

        let pod = (!pod_key.is_empty())
            .then(|| tape_trimmed_str(tape, event_idx, pod_key))
            .flatten();
        let ns = (!ns_key.is_empty())
            .then(|| tape_trimmed_str(tape, event_idx, ns_key))
            .flatten();

        if let (Some(ns_val), Some(pod_val)) = (ns, pod)
            && let Some(&idx) = self
                .by_ns_pod
                .get(ns_val.trim())
                .and_then(|pods| pods.get(pod_val.trim()))
        {
            return Some(idx);
        }
        if let Some(pod_val) = pod {
            return self.by_pod.get(pod_val.trim()).copied();
        }
        None
    }
}

/// Cached cloud instance metadata discovered from IMDS or static configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CloudMetadata {
    pub provider: String,
    pub region: String,
    pub zone: String,
    pub instance_id: String,
    pub account_id: String,
    pub host_type: String,
}

impl CloudMetadata {
    /// Build a [`CloudMetadata`] snapshot from the static fields of [`CloudMetaConfig`].
    pub fn from_config_static(cfg: &CloudMetaConfig) -> Self {
        let configured_provider = cfg.provider.trim();
        let provider =
            if configured_provider.is_empty() || configured_provider.eq_ignore_ascii_case("auto") {
                "static".to_owned()
            } else {
                configured_provider.to_ascii_lowercase()
            };
        Self {
            provider,
            region: cfg.static_region.trim().to_owned(),
            zone: cfg.static_zone.trim().to_owned(),
            instance_id: cfg.static_instance_id.trim().to_owned(),
            account_id: cfg.static_account_id.trim().to_owned(),
            host_type: cfg.static_host_type.trim().to_owned(),
        }
    }

    /// Parse an AWS `IMDSv2` `/latest/dynamic/instance-identity/document` JSON payload.
    pub fn parse_aws_imds_json(raw: &[u8]) -> Option<Self> {
        let mut meta = Self {
            provider: "aws".to_owned(),
            ..Self::default()
        };
        let ok = mini_json::for_each_object_field(raw, |key, val| match key {
            "region" => assign_json_string(&mut meta.region, val),
            "availabilityZone" => assign_json_string(&mut meta.zone, val),
            "instanceId" => assign_json_string(&mut meta.instance_id, val),
            "accountId" => assign_json_string(&mut meta.account_id, val),
            "instanceType" => assign_json_string(&mut meta.host_type, val),
            _ => {}
        });
        (ok && meta.is_populated()).then_some(meta)
    }

    /// Parse a GCP Metadata Server `/computeMetadata/v1/?recursive=true` JSON payload.
    pub fn parse_gcp_meta_json(raw: &[u8]) -> Option<Self> {
        let mut meta = Self {
            provider: "gcp".to_owned(),
            ..Self::default()
        };
        let ok = mini_json::for_each_object_field(raw, |key, val| match key {
            "instance" => {
                let _ = mini_json::for_each_object_field(val, |ik, iv| match ik {
                    "id" => {
                        if let Some(s) = json_scalar_string(iv) {
                            meta.instance_id = s;
                        }
                    }
                    "zone" => {
                        if let Some(z) = json_string_opt(iv) {
                            let short_zone = last_path_segment(&z);
                            short_zone.clone_into(&mut meta.zone);
                            if meta.region.is_empty()
                                && let Some(r) = gcp_region_from_zone(short_zone)
                            {
                                r.clone_into(&mut meta.region);
                            }
                        }
                    }
                    "machineType" => {
                        if let Some(mt) = json_string_opt(iv) {
                            last_path_segment(&mt).clone_into(&mut meta.host_type);
                        }
                    }
                    _ => {}
                });
            }
            "project" => {
                let _ = mini_json::for_each_object_field(val, |pk, pv| {
                    if pk == "projectId" {
                        assign_json_string(&mut meta.account_id, pv);
                    }
                });
            }
            _ => {}
        });
        (ok && meta.is_populated()).then_some(meta)
    }

    /// Parse an Azure IMDS `/metadata/instance?api-version=2021-02-01` JSON payload.
    pub fn parse_azure_imds_json(raw: &[u8]) -> Option<Self> {
        let mut meta = Self {
            provider: "azure".to_owned(),
            ..Self::default()
        };
        let ok = mini_json::for_each_object_field(raw, |key, val| {
            if key != "compute" {
                return;
            }
            let _ = mini_json::for_each_object_field(val, |ck, cv| match ck {
                "location" => assign_json_string(&mut meta.region, cv),
                "zone" => assign_json_string(&mut meta.zone, cv),
                "vmId" => assign_json_string(&mut meta.instance_id, cv),
                "subscriptionId" => assign_json_string(&mut meta.account_id, cv),
                "vmSize" => assign_json_string(&mut meta.host_type, cv),
                _ => {}
            });
        });
        (ok && meta.is_populated()).then_some(meta)
    }

    /// Returns `true` when at least one metadata attribute beyond `provider` is populated.
    #[inline]
    pub fn is_populated(&self) -> bool {
        !self.region.is_empty()
            || !self.zone.is_empty()
            || !self.instance_id.is_empty()
            || !self.account_id.is_empty()
            || !self.host_type.is_empty()
    }

    /// Stamp cloud metadata onto a single non-dropped event on `tape`.
    ///
    /// Returns `true` if the event was enriched.
    pub fn enrich_event(&self, tape: &mut EventTape, event_idx: usize, prefix: &str) -> bool {
        if !self.is_populated() || tape.event(event_idx).is_none_or(|ev| ev.dropped) {
            return false;
        }
        let mut kbuf = [0u8; MAX_KEY_BYTES];
        let p = prefix.as_bytes();
        set_prefixed_str(tape, event_idx, p, b"provider", &self.provider, &mut kbuf);
        set_prefixed_str(tape, event_idx, p, b"region", &self.region, &mut kbuf);
        set_prefixed_str(
            tape,
            event_idx,
            p,
            b"availability_zone",
            &self.zone,
            &mut kbuf,
        );
        set_prefixed_str(tape, event_idx, p, b"host.id", &self.instance_id, &mut kbuf);
        set_prefixed_str(
            tape,
            event_idx,
            p,
            b"account.id",
            &self.account_id,
            &mut kbuf,
        );
        set_prefixed_str(tape, event_idx, p, b"host.type", &self.host_type, &mut kbuf);
        true
    }

    /// Stamp cloud metadata onto all non-dropped events in `tape`.
    ///
    /// Writes `{prefix}provider`, `{prefix}region`, `{prefix}availability_zone`,
    /// `{prefix}host.id`, `{prefix}account.id`, and `{prefix}host.type` for each
    /// non-empty field. Returns `true` if at least one event was enriched.
    pub fn enrich_tape(&self, tape: &mut EventTape, prefix: &str) -> bool {
        if !self.is_populated() || tape.is_empty() {
            return false;
        }
        let mut enriched_any = false;
        for event_idx in 0..tape.len() {
            if self.enrich_event(tape, event_idx, prefix) {
                enriched_any = true;
            }
        }
        enriched_any
    }
}

fn pods_url(cfg: &K8sEnrichConfig, node: &str) -> Result<String, String> {
    let base = cfg.api_server.trim().trim_end_matches('/');
    if base.is_empty() {
        return Err("k8s api_server must not be empty".to_owned());
    }
    let pods = match cfg.namespace.trim() {
        "" => "pods".to_owned(),
        namespace => format!("namespaces/{namespace}/pods"),
    };
    // (from the memory of the API server, and not from its database)
    let mut url = format!("{base}/api/v1/{pods}?resourceVersion=0");
    if cfg.own_node_only {
        if node.trim().is_empty() {
            return Err("own_node_only needs the variable NODE_NAME".to_owned());
        }
        let node = crate::expr::percent_encode(node.trim());
        let _ = write!(url, "&fieldSelector=spec.nodeName%3D{node}");
    }
    Ok(url)
}

/// Perform a single fetch of Kubernetes pods (from `static_pods_path` when set, else HTTP/HTTPS API).
///
/// # Errors
/// Returns an error string if the snapshot file cannot be parsed, TLS/token loading fails,
/// or the Kubernetes API request fails or returns a non-success HTTP status.
pub async fn fetch_k8s_pods_once(cfg: &K8sEnrichConfig) -> Result<K8sPodIndex, String> {
    let static_path = cfg.static_pods_path.trim();
    if !static_path.is_empty() {
        return K8sPodIndex::from_file(Path::new(static_path));
    }

    let url = pods_url(cfg, &std::env::var("NODE_NAME").unwrap_or_default())?;

    let tls_cfg = effective_k8s_tls_config(cfg);
    let client = build_http_client(&tls_cfg, false)
        .map_err(|e| format!("failed to build k8s HTTP client: {e}"))?;
    let token = load_k8s_token(cfg.token_path.trim())?;

    let mut req_builder = Request::builder().method(Method::GET).uri(&url);
    if let Some(tok) = token {
        let hv = HeaderValue::from_str(&format!("Bearer {tok}"))
            .map_err(|e| format!("invalid k8s bearer token header: {e}"))?;
        req_builder = req_builder.header(AUTHORIZATION, hv);
    }
    let req = req_builder
        .body(Full::new(Bytes::new()))
        .map_err(|e| format!("failed to build k8s request: {e}"))?;

    let body = send_http_request(&client, req, K8S_REQUEST_TIMEOUT, MAX_K8S_RESPONSE_BYTES).await?;
    K8sPodIndex::parse_pod_list_json(&body)
}

/// Probe cloud instance metadata once according to `cfg.provider`.
///
/// # Errors
/// Returns an error string if the provider is unsupported or all probed metadata endpoints fail.
pub async fn fetch_cloud_metadata_once(cfg: &CloudMetaConfig) -> Result<CloudMetadata, String> {
    let provider = cfg.provider.trim().to_ascii_lowercase();
    if provider == "static" {
        return Ok(CloudMetadata::from_config_static(cfg));
    }

    let client = build_http_client(&ClientTlsConfig::default(), false)
        .map_err(|e| format!("failed to build cloud metadata HTTP client: {e}"))?;
    let endpoint_override = cfg.endpoint.trim().trim_end_matches('/');

    match provider.as_str() {
        "aws" => {
            let base = if endpoint_override.is_empty() {
                AWS_IMDS_DEFAULT_BASE
            } else {
                endpoint_override
            };
            fetch_aws_imds(&client, base).await
        }
        "gcp" => {
            let base = if endpoint_override.is_empty() {
                GCP_META_DEFAULT_BASE
            } else {
                endpoint_override
            };
            fetch_gcp_meta(&client, base).await
        }
        "azure" => {
            let base = if endpoint_override.is_empty() {
                AZURE_IMDS_DEFAULT_BASE
            } else {
                endpoint_override
            };
            fetch_azure_imds(&client, base).await
        }
        "" | "auto" => {
            let static_meta = CloudMetadata::from_config_static(cfg);
            if static_meta.is_populated() {
                return Ok(static_meta);
            }
            let aws_base = if endpoint_override.is_empty() {
                AWS_IMDS_DEFAULT_BASE
            } else {
                endpoint_override
            };
            let gcp_base = if endpoint_override.is_empty() {
                GCP_META_DEFAULT_BASE
            } else {
                endpoint_override
            };
            let azure_base = if endpoint_override.is_empty() {
                AZURE_IMDS_DEFAULT_BASE
            } else {
                endpoint_override
            };
            let aws_err = match fetch_aws_imds(&client, aws_base).await {
                Ok(m) => return Ok(m),
                Err(e) => e,
            };
            let gcp_err = match fetch_gcp_meta(&client, gcp_base).await {
                Ok(m) => return Ok(m),
                Err(e) => e,
            };
            let azure_err = match fetch_azure_imds(&client, azure_base).await {
                Ok(m) => return Ok(m),
                Err(e) => e,
            };
            Err(format!(
                "cloud metadata auto-detection failed (aws: {aws_err}; gcp: {gcp_err}; azure: {azure_err})"
            ))
        }
        other => Err(format!("unsupported cloud metadata provider '{other}'")),
    }
}

/// Spawn a background Kubernetes pod-index poller that atomically publishes fresh
/// immutable snapshots via a `tokio::sync::watch` channel.
///
/// When `cfg.enabled` is `false`, no background task is spawned and `(rx, None)` is returned.
pub fn spawn_k8s_pod_poller(
    cfg: K8sEnrichConfig,
    initial: Arc<K8sPodIndex>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> (watch::Receiver<Arc<K8sPodIndex>>, Option<JoinHandle<()>>) {
    let (tx, rx) = watch::channel(initial);
    if !cfg.enabled {
        return (rx, None);
    }

    let interval_ms = if cfg.poll_interval_ms == 0 {
        DEFAULT_K8S_POLL_INTERVAL_MS
    } else {
        cfg.poll_interval_ms.max(MIN_K8S_POLL_INTERVAL_MS)
    };
    let handle = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_millis(interval_ms));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            if *shutdown_rx.borrow() || tx.is_closed() {
                break;
            }
            tokio::select! {
                _ = ticker.tick() => {
                    if *shutdown_rx.borrow() || tx.is_closed() {
                        break;
                    }
                    match fetch_k8s_pods_once(&cfg).await {
                        Ok(next) => {
                            let _ = tx.send(Arc::new(next));
                        }
                        Err(error) => {
                            PODS_LOG.emit(LogLevel::Warn, "k8s_pods_not_read", &[("error", &error)]);
                        }
                    }
                }
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
    });
    (rx, Some(handle))
}

fn effective_k8s_tls_config(cfg: &K8sEnrichConfig) -> ClientTlsConfig {
    let mut tls_cfg = cfg.tls.clone();
    let fallback_ca = cfg.ca_path.trim();
    if tls_cfg.ca_path.trim().is_empty()
        && !fallback_ca.is_empty()
        && Path::new(fallback_ca).is_file()
    {
        fallback_ca.clone_into(&mut tls_cfg.ca_path);
    }
    tls_cfg
}

fn load_k8s_token(path: &str) -> Result<Option<String>, String> {
    if path.is_empty() {
        return Ok(None);
    }
    match fs::read_to_string(path) {
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(trimmed.to_owned()))
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound && path == DEFAULT_K8S_TOKEN_PATH => Ok(None),
        Err(e) => Err(format!("failed to read k8s token '{path}': {e}")),
    }
}

async fn fetch_aws_imds(client: &HallowHttpClient, base: &str) -> Result<CloudMetadata, String> {
    let token_url = format!("{base}/latest/api/token");
    let token_req = Request::builder()
        .method(Method::PUT)
        .uri(&token_url)
        .header(
            HeaderName::from_static("x-aws-ec2-metadata-token-ttl-seconds"),
            HeaderValue::from_static(AWS_IMDS_TTL_SECS),
        )
        .body(Full::new(Bytes::new()))
        .map_err(|e| format!("failed to build AWS IMDSv2 token request: {e}"))?;
    let token_bytes =
        send_http_request(client, token_req, CLOUD_META_TIMEOUT, MAX_CLOUD_META_BYTES).await?;
    let token = std::str::from_utf8(&token_bytes)
        .map_err(|e| format!("AWS IMDSv2 token is not valid UTF-8: {e}"))?
        .trim();
    if token.is_empty() {
        return Err("AWS IMDSv2 returned an empty session token".to_owned());
    }
    let token_hdr = HeaderValue::from_str(token)
        .map_err(|e| format!("AWS IMDSv2 token contains invalid header bytes: {e}"))?;

    let doc_url = format!("{base}/latest/dynamic/instance-identity/document");
    let doc_req = Request::builder()
        .method(Method::GET)
        .uri(&doc_url)
        .header(
            HeaderName::from_static("x-aws-ec2-metadata-token"),
            token_hdr,
        )
        .body(Full::new(Bytes::new()))
        .map_err(|e| format!("failed to build AWS IMDSv2 document request: {e}"))?;
    let doc_bytes =
        send_http_request(client, doc_req, CLOUD_META_TIMEOUT, MAX_CLOUD_META_BYTES).await?;
    CloudMetadata::parse_aws_imds_json(&doc_bytes)
        .ok_or_else(|| "invalid or empty AWS IMDSv2 instance identity document".to_owned())
}

async fn fetch_gcp_meta(client: &HallowHttpClient, base: &str) -> Result<CloudMetadata, String> {
    let url = format!("{base}/computeMetadata/v1/?recursive=true");
    let req = Request::builder()
        .method(Method::GET)
        .uri(&url)
        .header(
            HeaderName::from_static("metadata-flavor"),
            HeaderValue::from_static("Google"),
        )
        .body(Full::new(Bytes::new()))
        .map_err(|e| format!("failed to build GCP metadata request: {e}"))?;
    let body = send_http_request(client, req, CLOUD_META_TIMEOUT, MAX_CLOUD_META_BYTES).await?;
    CloudMetadata::parse_gcp_meta_json(&body)
        .ok_or_else(|| "invalid or empty GCP metadata JSON".to_owned())
}

async fn fetch_azure_imds(client: &HallowHttpClient, base: &str) -> Result<CloudMetadata, String> {
    let url = format!("{base}/metadata/instance?api-version=2021-02-01");
    let req = Request::builder()
        .method(Method::GET)
        .uri(&url)
        .header(
            HeaderName::from_static("metadata"),
            HeaderValue::from_static("true"),
        )
        .body(Full::new(Bytes::new()))
        .map_err(|e| format!("failed to build Azure IMDS request: {e}"))?;
    let body = send_http_request(client, req, CLOUD_META_TIMEOUT, MAX_CLOUD_META_BYTES).await?;
    CloudMetadata::parse_azure_imds_json(&body)
        .ok_or_else(|| "invalid or empty Azure IMDS JSON".to_owned())
}

async fn send_http_request(
    client: &HallowHttpClient,
    req: Request<Full<Bytes>>,
    timeout: Duration,
    max_bytes: usize,
) -> Result<Bytes, String> {
    let resp = tokio::time::timeout(timeout, client.request(req))
        .await
        .map_err(|_| "HTTP request timed out".to_owned())?
        .map_err(|e| format!("HTTP request failed: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("HTTP request returned status {status}"));
    }
    let limited = Limited::new(resp.into_body(), max_bytes);
    let collected = tokio::time::timeout(timeout, limited.collect())
        .await
        .map_err(|_| "HTTP response body read timed out".to_owned())?
        .map_err(|e| format!("HTTP response body read failed: {e}"))?;
    Ok(collected.to_bytes())
}

fn parse_pod_item(item: &[u8]) -> Option<K8sPodRecord> {
    let mut rec = K8sPodRecord::default();
    let ok = mini_json::for_each_object_field(item, |key, val| match key {
        "metadata" => parse_pod_metadata(val, &mut rec),
        "spec" => {
            let _ = mini_json::for_each_object_field(val, |sk, sv| {
                if sk == "nodeName" {
                    assign_json_string(&mut rec.node_name, sv);
                }
            });
        }
        "status" => parse_pod_status(val, &mut rec),
        _ => {}
    });
    if !ok || (rec.name.is_empty() && rec.pod_ip.is_empty()) {
        return None;
    }
    Some(rec)
}

fn parse_pod_metadata(val: &[u8], rec: &mut K8sPodRecord) {
    let _ = mini_json::for_each_object_field(val, |mk, mv| match mk {
        "namespace" => assign_json_string(&mut rec.namespace, mv),
        "name" => assign_json_string(&mut rec.name, mv),
        "uid" => assign_json_string(&mut rec.uid, mv),
        "labels" => parse_string_map(mv, &mut rec.labels),
        "annotations" => parse_string_map(mv, &mut rec.annotations),
        "ownerReferences" => {
            let mut idx = 0usize;
            let _ = mini_json::for_each_array_item(mv, |owner| {
                if idx == 0 {
                    let _ = mini_json::for_each_object_field(owner, |ok, ov| match ok {
                        "kind" => assign_json_string(&mut rec.owner_kind, ov),
                        "name" => assign_json_string(&mut rec.owner_name, ov),
                        _ => {}
                    });
                }
                idx += 1;
            });
        }
        _ => {}
    });
}

fn parse_pod_status(val: &[u8], rec: &mut K8sPodRecord) {
    let mut fallback_ip = String::new();
    let _ = mini_json::for_each_object_field(val, |sk, sv| match sk {
        "podIP" => assign_json_string(&mut rec.pod_ip, sv),
        "podIPs" => {
            let mut idx = 0usize;
            let _ = mini_json::for_each_array_item(sv, |entry| {
                if idx == 0 {
                    let _ = mini_json::for_each_object_field(entry, |ek, ev| {
                        if ek == "ip" {
                            assign_json_string(&mut fallback_ip, ev);
                        }
                    });
                }
                idx += 1;
            });
        }
        _ => {}
    });
    if rec.pod_ip.is_empty() && !fallback_ip.is_empty() {
        rec.pod_ip = fallback_ip;
    }
}

fn parse_string_map(raw: &[u8], out: &mut BTreeMap<String, String>) {
    let _ = mini_json::for_each_object_field(raw, |k, v| {
        if let Some(s) = json_string_opt(v) {
            out.insert(k.to_owned(), s);
        }
    });
}

#[inline]
fn json_string_opt(raw: &[u8]) -> Option<String> {
    raw.starts_with(b"\"")
        .then(|| mini_json::value_as_string(raw))
}

#[inline]
fn json_scalar_string(raw: &[u8]) -> Option<String> {
    if raw == b"null" || raw.is_empty() || raw.starts_with(b"{") || raw.starts_with(b"[") {
        return None;
    }
    Some(mini_json::value_as_string(raw))
}

#[inline]
fn assign_json_string(target: &mut String, raw: &[u8]) {
    if let Some(s) = json_string_opt(raw) {
        *target = s;
    }
}

#[inline]
fn last_path_segment(s: &str) -> &str {
    s.rsplit('/').next().unwrap_or(s)
}

fn gcp_region_from_zone(zone: &str) -> Option<&str> {
    let (region, suffix) = zone.rsplit_once('-')?;
    (!region.is_empty() && !suffix.is_empty()).then_some(region)
}

#[inline]
fn tape_trimmed_str<'a>(tape: &'a EventTape, event_idx: usize, key: &[u8]) -> Option<&'a str> {
    let s = tape
        .get_str(event_idx, key)
        .and_then(|b| std::str::from_utf8(b).ok())?
        .trim();
    (!s.is_empty()).then_some(s)
}

fn apply_pod_record(
    tape: &mut EventTape,
    event_idx: usize,
    prefix: &[u8],
    rec: &K8sPodRecord,
    include_all_labels: bool,
    include_labels: &[String],
    kbuf: &mut [u8; MAX_KEY_BYTES],
) {
    set_prefixed_str(tape, event_idx, prefix, b"namespace", &rec.namespace, kbuf);
    set_prefixed_str(tape, event_idx, prefix, b"pod.name", &rec.name, kbuf);
    set_prefixed_str(tape, event_idx, prefix, b"pod.uid", &rec.uid, kbuf);
    set_prefixed_str(tape, event_idx, prefix, b"node.name", &rec.node_name, kbuf);
    set_prefixed_str(
        tape,
        event_idx,
        prefix,
        b"owner.kind",
        &rec.owner_kind,
        kbuf,
    );
    set_prefixed_str(
        tape,
        event_idx,
        prefix,
        b"owner.name",
        &rec.owner_name,
        kbuf,
    );

    if include_all_labels {
        for (k, v) in &rec.labels {
            set_label_str(tape, event_idx, prefix, k, v, kbuf);
        }
    } else {
        for label_key in include_labels {
            if let Some(val) = rec.labels.get(label_key) {
                set_label_str(tape, event_idx, prefix, label_key, val, kbuf);
            }
        }
    }
}

fn set_prefixed_str(
    tape: &mut EventTape,
    event_idx: usize,
    prefix: &[u8],
    suffix: &[u8],
    val: &str,
    kbuf: &mut [u8; MAX_KEY_BYTES],
) {
    if val.is_empty() {
        return;
    }
    let total = prefix.len().saturating_add(suffix.len());
    if total > kbuf.len() {
        return;
    }
    kbuf[..prefix.len()].copy_from_slice(prefix);
    kbuf[prefix.len()..total].copy_from_slice(suffix);
    let _ = tape.set_str(event_idx, &kbuf[..total], val.as_bytes());
}

fn set_label_str(
    tape: &mut EventTape,
    event_idx: usize,
    prefix: &[u8],
    label_key: &str,
    val: &str,
    kbuf: &mut [u8; MAX_KEY_BYTES],
) {
    const LABEL_INFIX: &[u8] = b"label.";
    if label_key.is_empty() {
        return;
    }
    let lbytes = label_key.as_bytes();
    let mid = prefix.len().saturating_add(LABEL_INFIX.len());
    let total = mid.saturating_add(lbytes.len());
    if total > kbuf.len() {
        return;
    }
    kbuf[..prefix.len()].copy_from_slice(prefix);
    kbuf[prefix.len()..mid].copy_from_slice(LABEL_INFIX);
    kbuf[mid..total].copy_from_slice(lbytes);
    let _ = tape.set_str(event_idx, &kbuf[..total], val.as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tape::EventKind;
    use http::{Response, StatusCode};
    use hyper::body::Incoming;
    use hyper::server::conn::http1;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use std::convert::Infallible;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;

    const SAMPLE_POD_LIST: &[u8] = br#"{
        "apiVersion": "v1",
        "kind": "PodList",
        "items": [
            {
                "metadata": {
                    "name": "checkout-abc",
                    "namespace": "prod",
                    "uid": "uid-111",
                    "labels": {
                        "app": "checkout",
                        "tier": "backend",
                        "ignored": "skip-me"
                    },
                    "annotations": {
                        "prometheus.io/scrape": "true",
                        "empty-null": null
                    },
                    "ownerReferences": [
                        { "kind": "ReplicaSet", "name": "checkout-7f9d" },
                        { "kind": "Deployment", "name": "checkout" }
                    ]
                },
                "spec": { "nodeName": "node-1" },
                "status": { "podIP": "10.244.1.10" }
            },
            {
                "metadata": {
                    "name": "checkout-abc",
                    "namespace": "staging",
                    "uid": "uid-222",
                    "labels": { "app": "checkout", "env": "stage" }
                },
                "spec": { "nodeName": "node-2" },
                "status": { "podIP": null, "podIPs": [ { "ip": "10.244.2.20" } ] }
            }
        ]
    }"#;

    #[test]
    fn k8s_pod_index_parses_and_looks_up() {
        assert!(K8sPodIndex::empty().is_empty());
        assert_eq!(K8sPodIndex::empty().len(), 0);
        assert!(K8sPodIndex::parse_pod_list_json(b"not-json").is_err());
        assert!(K8sPodIndex::parse_pod_list_json(br#"{"items": 123}"#).is_err());

        let dir = std::env::temp_dir().join(format!("hallow-k8s-idx-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let snap_path = dir.join("pods.json");
        fs::write(&snap_path, SAMPLE_POD_LIST).unwrap();

        let idx = K8sPodIndex::from_file(&snap_path).unwrap();
        assert_eq!(idx.len(), 2);
        assert!(!idx.is_empty());
        assert!(K8sPodIndex::from_file(&dir.join("missing.json")).is_err());

        let prod = idx.lookup_by_ip("10.244.1.10").unwrap();
        assert_eq!(prod.namespace, "prod");
        assert_eq!(prod.owner_kind, "ReplicaSet");
        assert_eq!(prod.owner_name, "checkout-7f9d");
        assert_eq!(
            prod.annotations
                .get("prometheus.io/scrape")
                .map(String::as_str),
            Some("true")
        );
        assert!(!prod.annotations.contains_key("empty-null"));

        let staging = idx.lookup_by_ns_pod("staging", "checkout-abc").unwrap();
        assert_eq!(staging.uid, "uid-222");
        assert_eq!(staging.pod_ip, "10.244.2.20");
        assert_eq!(
            idx.lookup_by_pod_name("checkout-abc").unwrap().uid,
            "uid-111"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn k8s_pod_index_enriches_tape_labels_and_fallbacks() {
        let idx = K8sPodIndex::parse_pod_list_json(SAMPLE_POD_LIST).unwrap();
        let mut tape = EventTape::default();
        let ev_ip = tape.push_event(EventKind::Log, 1, 9, b"svc", b"by ip");
        tape.set_str(ev_ip, b"src.ip", b"10.244.1.10");

        let ev_ns_pod = tape.push_event(EventKind::Log, 2, 9, b"svc", b"by ns pod");
        tape.set_str(ev_ns_pod, b"ns", b"staging");
        tape.set_str(ev_ns_pod, b"pod", b"checkout-abc");

        let ev_pod_only = tape.push_event(EventKind::Log, 3, 9, b"svc", b"by pod");
        tape.set_str(ev_pod_only, b"pod", b"checkout-abc");

        let ev_dropped = tape.push_event(EventKind::Log, 4, 9, b"svc", b"dropped");
        tape.set_str(ev_dropped, b"src.ip", b"10.244.1.10");
        tape.event_mut(ev_dropped).unwrap().dropped = true;

        let ev_miss = tape.push_event(EventKind::Log, 5, 9, b"svc", b"miss");
        tape.set_str(ev_miss, b"src.ip", b"10.0.0.99");

        let allow = vec!["app".to_owned(), "tier".to_owned()];
        assert!(idx.enrich_tape(&mut tape, "src.ip", "pod", "ns", "k8s.", &allow));
        assert_eq!(
            tape.get_str(ev_ip, b"k8s.namespace"),
            Some(b"prod".as_slice())
        );
        assert_eq!(
            tape.get_str(ev_ip, b"k8s.pod.name"),
            Some(b"checkout-abc".as_slice())
        );
        assert_eq!(
            tape.get_str(ev_ip, b"k8s.pod.uid"),
            Some(b"uid-111".as_slice())
        );
        assert_eq!(
            tape.get_str(ev_ip, b"k8s.node.name"),
            Some(b"node-1".as_slice())
        );
        assert_eq!(
            tape.get_str(ev_ip, b"k8s.owner.kind"),
            Some(b"ReplicaSet".as_slice())
        );
        assert_eq!(
            tape.get_str(ev_ip, b"k8s.owner.name"),
            Some(b"checkout-7f9d".as_slice())
        );
        assert_eq!(
            tape.get_str(ev_ip, b"k8s.label.app"),
            Some(b"checkout".as_slice())
        );
        assert_eq!(
            tape.get_str(ev_ip, b"k8s.label.tier"),
            Some(b"backend".as_slice())
        );
        assert_eq!(tape.get_str(ev_ip, b"k8s.label.ignored"), None);

        assert_eq!(
            tape.get_str(ev_ns_pod, b"k8s.pod.uid"),
            Some(b"uid-222".as_slice())
        );
        assert_eq!(
            tape.get_str(ev_pod_only, b"k8s.pod.uid"),
            Some(b"uid-111".as_slice())
        );
        assert_eq!(tape.get_str(ev_dropped, b"k8s.pod.uid"), None);
        assert_eq!(tape.get_str(ev_miss, b"k8s.pod.uid"), None);

        // Wildcard "*" includes every label.
        let wildcard = vec!["*".to_owned()];
        assert!(idx.enrich_tape(&mut tape, "src.ip", "pod", "ns", "k8s.", &wildcard));
        assert_eq!(
            tape.get_str(ev_ip, b"k8s.label.ignored"),
            Some(b"skip-me".as_slice())
        );
        assert_eq!(
            tape.get_str(ev_ns_pod, b"k8s.label.env"),
            Some(b"stage".as_slice())
        );

        // Empty miss tape returns false.
        let mut miss_tape = EventTape::default();
        let _ = miss_tape.push_event(EventKind::Log, 1, 9, b"svc", b"nope");
        assert!(!idx.enrich_tape(&mut miss_tape, "src.ip", "pod", "ns", "k8s.", &[]));
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn k8s_http_fetch_and_poller_update_snapshot() {
        let dir = std::env::temp_dir().join(format!("hallow-k8s-http-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let token_path = dir.join("token");
        fs::write(&token_path, "test-sa-token\n").unwrap();
        let static_path = dir.join("static.json");
        fs::write(&static_path, SAMPLE_POD_LIST).unwrap();

        let static_cfg = K8sEnrichConfig {
            enabled: true,
            static_pods_path: static_path.display().to_string(),
            ..K8sEnrichConfig::default()
        };
        assert_eq!(fetch_k8s_pods_once(&static_cfg).await.unwrap().len(), 2);

        let disabled_cfg = K8sEnrichConfig::default();
        let (_sd_tx, sd_rx) = watch::channel(false);
        let (rx_disabled, handle_none) =
            spawn_k8s_pod_poller(disabled_cfg, Arc::new(K8sPodIndex::empty()), sd_rx);
        assert!(handle_none.is_none());
        assert!(rx_disabled.borrow().is_empty());

        let hit_counter = Arc::new(AtomicUsize::new(0));
        let counter_srv = Arc::clone(&hit_counter);
        let (base_url, srv_task) = spawn_mock_http_server(move |req| {
            let auth = req
                .headers()
                .get(AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if auth != "Bearer test-sa-token" {
                return Response::builder()
                    .status(StatusCode::UNAUTHORIZED)
                    .body(Full::new(Bytes::from_static(b"unauthorized")))
                    .unwrap();
            }
            let path = req.uri().path();
            if path == "/api/v1/pods" || path == "/api/v1/namespaces/prod/pods" {
                let n = counter_srv.fetch_add(1, Ordering::SeqCst);
                let pod_name = if path == "/api/v1/pods" {
                    "all-pod"
                } else if n <= 1 {
                    "prod-pod-v1"
                } else {
                    "prod-pod-v2"
                };
                let body = format!(
                    r#"{{"items":[{{"metadata":{{"name":"{pod_name}","namespace":"prod","uid":"u-{n}"}},"spec":{{"nodeName":"n-1"}},"status":{{"podIP":"10.0.1.5"}}}}]}}"#
                );
                return Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from(body)))
                    .unwrap();
            }
            Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Full::new(Bytes::from_static(b"not found")))
                .unwrap()
        })
        .await;

        // All-namespaces path `/api/v1/pods`.
        let all_cfg = K8sEnrichConfig {
            enabled: true,
            api_server: base_url.clone(),
            token_path: token_path.display().to_string(),
            namespace: String::new(),
            poll_interval_ms: 25,
            ..K8sEnrichConfig::default()
        };
        assert_eq!(
            pods_url(&all_cfg, "").unwrap(),
            format!("{base_url}/api/v1/pods?resourceVersion=0")
        );
        let own = K8sEnrichConfig {
            own_node_only: true,
            ..all_cfg.clone()
        };
        let url = pods_url(&own, "node-1").unwrap();
        assert!(url.ends_with("&fieldSelector=spec.nodeName%3Dnode-1"));
        assert!(pods_url(&own, " ").is_err());
        let all_idx = fetch_k8s_pods_once(&all_cfg).await.unwrap();
        assert!(all_idx.lookup_by_pod_name("all-pod").is_some());

        // Namespaced path `/api/v1/namespaces/prod/pods` + live poller updates.
        let ns_cfg = K8sEnrichConfig {
            namespace: "prod".to_owned(),
            ..all_cfg.clone()
        };
        let (sd_tx, sd_rx) = watch::channel(false);
        let (mut poll_rx, handle) =
            spawn_k8s_pod_poller(ns_cfg, Arc::new(K8sPodIndex::empty()), sd_rx);
        let handle = handle.unwrap();

        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                poll_rx.changed().await.unwrap();
                if poll_rx.borrow().lookup_by_pod_name("prod-pod-v2").is_some() {
                    break;
                }
            }
        })
        .await
        .unwrap();

        sd_tx.send(true).unwrap();
        handle.await.unwrap();

        // Missing non-default token path fails cleanly.
        let bad_tok_cfg = K8sEnrichConfig {
            token_path: dir.join("missing-token").display().to_string(),
            ..all_cfg
        };
        assert!(fetch_k8s_pods_once(&bad_tok_cfg).await.is_err());

        srv_task.abort();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cloud_metadata_parsers_and_enrich_tape() {
        let empty_static = CloudMetadata::from_config_static(&CloudMetaConfig::default());
        assert!(!empty_static.is_populated());

        let static_cfg = CloudMetaConfig {
            enabled: true,
            provider: "static".to_owned(),
            static_region: "us-west-2".to_owned(),
            static_zone: "us-west-2b".to_owned(),
            static_instance_id: "host-42".to_owned(),
            static_account_id: "acct-9".to_owned(),
            static_host_type: "baremetal.xl".to_owned(),
            ..CloudMetaConfig::default()
        };
        let static_meta = CloudMetadata::from_config_static(&static_cfg);
        assert!(static_meta.is_populated());
        assert_eq!(static_meta.provider, "static");

        let aws = CloudMetadata::parse_aws_imds_json(
            br#"{"region":"us-east-1","availabilityZone":"us-east-1a","instanceId":"i-abc","accountId":"123456789012","instanceType":"c7g.2xlarge"}"#,
        )
        .unwrap();
        assert_eq!(aws.provider, "aws");
        assert_eq!(aws.region, "us-east-1");
        assert_eq!(aws.zone, "us-east-1a");
        assert_eq!(aws.instance_id, "i-abc");
        assert_eq!(aws.account_id, "123456789012");
        assert_eq!(aws.host_type, "c7g.2xlarge");

        let gcp = CloudMetadata::parse_gcp_meta_json(
            br#"{"instance":{"id":987654321,"zone":"projects/123/zones/us-central1-a","machineType":"projects/123/machineTypes/n2-standard-8"},"project":{"projectId":"hallow-prod"}}"#,
        )
        .unwrap();
        assert_eq!(gcp.provider, "gcp");
        assert_eq!(gcp.region, "us-central1");
        assert_eq!(gcp.zone, "us-central1-a");
        assert_eq!(gcp.instance_id, "987654321");
        assert_eq!(gcp.account_id, "hallow-prod");
        assert_eq!(gcp.host_type, "n2-standard-8");

        let azure = CloudMetadata::parse_azure_imds_json(
            br#"{"compute":{"location":"eastus2","zone":"1","vmId":"vm-99","subscriptionId":"sub-77","vmSize":"Standard_D8s_v5"}}"#,
        )
        .unwrap();
        assert_eq!(azure.provider, "azure");
        assert_eq!(azure.region, "eastus2");
        assert_eq!(azure.zone, "1");
        assert_eq!(azure.instance_id, "vm-99");
        assert_eq!(azure.account_id, "sub-77");
        assert_eq!(azure.host_type, "Standard_D8s_v5");

        assert!(CloudMetadata::parse_aws_imds_json(b"{}").is_none());
        assert!(CloudMetadata::parse_gcp_meta_json(b"bad").is_none());
        assert!(CloudMetadata::parse_azure_imds_json(br#"{"compute":{}}"#).is_none());

        let mut tape = EventTape::default();
        let ev = tape.push_event(EventKind::Log, 1, 9, b"svc", b"cloud test");
        assert!(!empty_static.enrich_tape(&mut tape, "cloud."));
        assert!(aws.enrich_tape(&mut tape, "cloud."));
        assert_eq!(tape.get_str(ev, b"cloud.provider"), Some(b"aws".as_slice()));
        assert_eq!(
            tape.get_str(ev, b"cloud.region"),
            Some(b"us-east-1".as_slice())
        );
        assert_eq!(
            tape.get_str(ev, b"cloud.availability_zone"),
            Some(b"us-east-1a".as_slice())
        );
        assert_eq!(
            tape.get_str(ev, b"cloud.host.id"),
            Some(b"i-abc".as_slice())
        );
        assert_eq!(
            tape.get_str(ev, b"cloud.account.id"),
            Some(b"123456789012".as_slice())
        );
        assert_eq!(
            tape.get_str(ev, b"cloud.host.type"),
            Some(b"c7g.2xlarge".as_slice())
        );
    }

    fn mock_cloud_response(req: &Request<Incoming>) -> Response<Full<Bytes>> {
        let method = req.method().clone();
        let uri = req.uri().path_and_query().map_or("", |pq| pq.as_str());
        let (status, body): (StatusCode, &'static [u8]) = match (method, uri) {
            (Method::PUT, "/latest/api/token")
                if req
                    .headers()
                    .get("x-aws-ec2-metadata-token-ttl-seconds")
                    .and_then(|v| v.to_str().ok())
                    == Some("21600") =>
            {
                (StatusCode::OK, b"imds-token-xyz")
            }
            (Method::PUT, "/latest/api/token") => (StatusCode::BAD_REQUEST, b""),
            (Method::GET, "/latest/dynamic/instance-identity/document")
                if req
                    .headers()
                    .get("x-aws-ec2-metadata-token")
                    .and_then(|v| v.to_str().ok())
                    == Some("imds-token-xyz") =>
            {
                (
                    StatusCode::OK,
                    br#"{"region":"eu-west-1","availabilityZone":"eu-west-1b","instanceId":"i-999","accountId":"111122223333","instanceType":"m7i.large"}"#,
                )
            }
            (Method::GET, "/latest/dynamic/instance-identity/document") => {
                (StatusCode::UNAUTHORIZED, b"")
            }
            (Method::GET, "/computeMetadata/v1/?recursive=true")
                if req
                    .headers()
                    .get("metadata-flavor")
                    .and_then(|v| v.to_str().ok())
                    == Some("Google") =>
            {
                (
                    StatusCode::OK,
                    br#"{"instance":{"id":"555","zone":"projects/p/zones/europe-west4-b","machineType":"projects/p/machineTypes/e2-standard-4"},"project":{"projectId":"proj-1"}}"#,
                )
            }
            (Method::GET, "/computeMetadata/v1/?recursive=true") => (StatusCode::FORBIDDEN, b""),
            (Method::GET, "/metadata/instance?api-version=2021-02-01")
                if req.headers().get("metadata").and_then(|v| v.to_str().ok()) == Some("true") =>
            {
                (
                    StatusCode::OK,
                    br#"{"compute":{"location":"westus3","zone":"2","vmId":"az-1","subscriptionId":"sub-1","vmSize":"Standard_B2s"}}"#,
                )
            }
            (Method::GET, "/metadata/instance?api-version=2021-02-01") => {
                (StatusCode::BAD_REQUEST, b"")
            }
            _ => (StatusCode::NOT_FOUND, b""),
        };
        Response::builder()
            .status(status)
            .body(Full::new(Bytes::from_static(body)))
            .unwrap()
    }

    #[tokio::test]
    async fn cloud_metadata_live_http_aws_gcp_azure_and_auto() {
        let (base_url, srv_task) = spawn_mock_http_server(|req| mock_cloud_response(&req)).await;

        let aws_cfg = CloudMetaConfig {
            enabled: true,
            provider: "aws".to_owned(),
            endpoint: base_url.clone(),
            ..CloudMetaConfig::default()
        };
        let aws = fetch_cloud_metadata_once(&aws_cfg).await.unwrap();
        assert_eq!(aws.provider, "aws");
        assert_eq!(aws.region, "eu-west-1");
        assert_eq!(aws.instance_id, "i-999");

        let gcp_cfg = CloudMetaConfig {
            provider: "gcp".to_owned(),
            ..aws_cfg.clone()
        };
        let gcp = fetch_cloud_metadata_once(&gcp_cfg).await.unwrap();
        assert_eq!(gcp.provider, "gcp");
        assert_eq!(gcp.region, "europe-west4");
        assert_eq!(gcp.zone, "europe-west4-b");

        let azure_cfg = CloudMetaConfig {
            provider: "azure".to_owned(),
            ..aws_cfg.clone()
        };
        let azure = fetch_cloud_metadata_once(&azure_cfg).await.unwrap();
        assert_eq!(azure.provider, "azure");
        assert_eq!(azure.region, "westus3");
        assert_eq!(azure.zone, "2");

        let auto_cfg = CloudMetaConfig {
            provider: "auto".to_owned(),
            ..aws_cfg.clone()
        };
        let auto = fetch_cloud_metadata_once(&auto_cfg).await.unwrap();
        assert_eq!(auto.provider, "aws");

        let static_cfg = CloudMetaConfig {
            provider: "static".to_owned(),
            static_region: "onprem-dc1".to_owned(),
            ..CloudMetaConfig::default()
        };
        let static_res = fetch_cloud_metadata_once(&static_cfg).await.unwrap();
        assert_eq!(static_res.region, "onprem-dc1");

        let bad_cfg = CloudMetaConfig {
            provider: "oracle".to_owned(),
            ..CloudMetaConfig::default()
        };
        assert!(fetch_cloud_metadata_once(&bad_cfg).await.is_err());

        // Auto-detect all-fail path against a 500 server + GCP/Azure fallbacks
        let (fail_url, fail_srv) = spawn_mock_http_server(|_| {
            Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body(Full::new(Bytes::new()))
                .unwrap()
        })
        .await;
        let auto_fail = CloudMetaConfig {
            enabled: true,
            provider: "auto".to_owned(),
            endpoint: fail_url.clone(),
            ..CloudMetaConfig::default()
        };
        assert!(fetch_cloud_metadata_once(&auto_fail).await.is_err());

        // K8s fetch & parser error paths + disabled poller no-op
        assert!(K8sPodIndex::from_file(Path::new("/nonexistent/pods.json")).is_err());
        assert!(K8sPodIndex::parse_pod_list_json(b"not-json").is_err());
        assert!(K8sPodIndex::parse_pod_list_json(br#"{"items":"bad"}"#).is_err());
        assert!(
            fetch_k8s_pods_once(&K8sEnrichConfig {
                api_server: String::new(),
                ..Default::default()
            })
            .await
            .is_err()
        );
        assert!(
            fetch_k8s_pods_once(&K8sEnrichConfig {
                api_server: fail_url,
                token_path: String::new(),
                ..Default::default()
            })
            .await
            .is_err()
        );
        assert!(load_k8s_token("/nonexistent/custom-k8s-token").is_err());
        let (_stx, srx) = watch::channel(false);
        let (_, disabled_h) = spawn_k8s_pod_poller(
            K8sEnrichConfig::default(),
            Arc::new(K8sPodIndex::empty()),
            srx,
        );
        assert!(disabled_h.is_none());

        fail_srv.abort();
        srv_task.abort();
    }

    async fn spawn_mock_http_server<F>(handler: F) -> (String, JoinHandle<()>)
    where
        F: Fn(Request<Incoming>) -> Response<Full<Bytes>> + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handler = Arc::new(handler);
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let handler = Arc::clone(&handler);
                        async move { Ok::<_, Infallible>(handler(req)) }
                    });
                    let _ = http1::Builder::new().serve_connection(io, svc).await;
                });
            }
        });
        (format!("http://{addr}"), task)
    }
}
