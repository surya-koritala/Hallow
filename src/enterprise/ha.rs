// SPDX-License-Identifier: LicenseRef-Hallow-Enterprise
//! Active-Standby High-Availability Control Plane Leader Coordination
//! backed by Object-Store Atomic Compare-and-Swap (`PutMode::Create` / `PutMode::Update`)
//! Leases and Shared Group/Bundle State Replication (`#![forbid(unsafe_code)]`, 0 new crates).

#![forbid(unsafe_code)]

use crate::config::{ColdTapConfig, LogLevel};
use crate::destinations::push_json_str;
use crate::enterprise::accounts::new_secret;
use crate::obslog::log_event;
use crate::sources::{mini_json, unix_now_ns};
use bytes::Bytes;
use object_store::path::Path as ObjPath;
use object_store::{
    Error as StoreError, ObjectStore, ObjectStoreExt, PutMode, PutOptions, PutPayload, PutResult,
    UpdateVersion,
};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex as AsyncMutex, watch};
use tokio::task::JoinHandle;

const LEASE_FILENAME: &str = "leader-lease.json";
const CAS_LOCK_FILENAME: &str = "leader-lease.json.cas-lock";
const CAS_LOCK_TTL_MS: u64 = 2_000;
const MIN_LEASE_TTL_MS: u64 = 1_000;
const MAX_LEASE_TTL_MS: u64 = 60_000;
const MIN_RENEW_INTERVAL_MS: u64 = 200;

// ============================================================================
// 1. HA Configuration & Wire Models
// ============================================================================

/// Declarative `[ha]` configuration section for Active-Standby `hallow leader` HA.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LeaderHaConfig {
    /// Enable Active-Standby HA leader election and object-store state replication.
    pub enabled: bool,
    /// Shared object-store URI (`s3://bucket/prefix`, `gs://bucket/prefix`, `az://container/prefix`, or `file:///shared/ha`).
    pub store_uri: String,
    /// Optional cloud region override for `s3://` object stores.
    pub region: String,
    /// Optional custom S3-compatible endpoint URL (e.g. `MinIO` / `RustFS` / R2).
    pub endpoint: String,
    /// Allow plain HTTP for local S3-compatible testing (default `true`).
    pub allow_http: bool,
    /// Stable unique leader replica identifier (defaults to `HALLOW_HA_NODE_ID`, hostname/pid if empty).
    pub node_id: String,
    /// Externally reachable HTTP(S) base URL of this leader replica (overridden by `HALLOW_HA_ADVERTISE_URL`).
    pub advertise_url: String,
    /// Lease TTL in milliseconds (default `4000`, clamped to `1000..=60_000`).
    pub lease_ttl_ms: u64,
    /// Renewal and standby poll interval in milliseconds (default `1000`, clamped to `200..=lease_ttl_ms/2`).
    pub renew_interval_ms: u64,
}

impl Default for LeaderHaConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            store_uri: String::new(),
            region: String::new(),
            endpoint: String::new(),
            allow_http: true,
            node_id: String::new(),
            advertise_url: String::new(),
            lease_ttl_ms: 4_000,
            renew_interval_ms: 1_000,
        }
    }
}

impl LeaderHaConfig {
    /// Return effective lease TTL clamped within `1_000..=60_000` ms.
    pub fn effective_lease_ttl_ms(&self) -> u64 {
        self.lease_ttl_ms.clamp(MIN_LEASE_TTL_MS, MAX_LEASE_TTL_MS)
    }

    /// Return effective renew/poll interval clamped within `200..=lease_ttl_ms/2` ms.
    pub fn effective_renew_interval_ms(&self) -> u64 {
        let max_renew = (self.effective_lease_ttl_ms() / 2).max(MIN_RENEW_INTERVAL_MS);
        self.renew_interval_ms
            .clamp(MIN_RENEW_INTERVAL_MS, max_renew)
    }

    /// Resolve the effective leader node identifier.
    ///
    /// Precedence:
    /// 1. `HALLOW_HA_NODE_ID` environment variable (if set and non-empty)
    /// 2. Explicit `node_id` config field (if non-empty)
    /// 3. `POD_NAME` environment variable (Kubernetes `StatefulSet` pod identity)
    /// 4. `<HOSTNAME>-<pid>` (or `hallow-leader-<pid>` if `HOSTNAME` is unset)
    pub fn resolve_node_id(&self) -> String {
        self.resolve_node_id_with(|k| std::env::var(k).ok())
    }

    fn resolve_node_id_with<F>(&self, env_lookup: F) -> String
    where
        F: Fn(&str) -> Option<String>,
    {
        if let Some(env_id) = env_lookup("HALLOW_HA_NODE_ID") {
            let trimmed = env_id.trim();
            if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        }
        let configured = self.node_id.trim();
        if !configured.is_empty() {
            return configured.to_owned();
        }
        if let Some(pod) = env_lookup("POD_NAME") {
            let trimmed = pod.trim();
            if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        }
        if let Some(host) = env_lookup("HOSTNAME") {
            let trimmed = host.trim();
            if !trimmed.is_empty() {
                return format!("{trimmed}-{}", std::process::id());
            }
        }
        format!("hallow-leader-{}", std::process::id())
    }

    /// Resolve the effective externally reachable advertise URL (trimmed of trailing `/`).
    ///
    /// Precedence:
    /// 1. `HALLOW_HA_ADVERTISE_URL` environment variable (if set and non-empty)
    /// 2. Explicit `advertise_url` config field (if non-empty)
    pub fn resolve_advertise_url(&self) -> String {
        self.resolve_advertise_url_with(|k| std::env::var(k).ok())
    }

    fn resolve_advertise_url_with<F>(&self, env_lookup: F) -> String
    where
        F: Fn(&str) -> Option<String>,
    {
        if let Some(env_url) = env_lookup("HALLOW_HA_ADVERTISE_URL") {
            let trimmed = env_url.trim().trim_end_matches('/');
            if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        }
        self.advertise_url.trim().trim_end_matches('/').to_owned()
    }
}

/// Persisted object-store lease record governing Active leader ownership and fencing epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaLeaseRecord {
    pub leader_id: String,
    pub advertise_url: String,
    pub epoch: u64,
    pub expires_unix_ms: u64,
    /// What a standby leader shows when it passes a request on. All leaders keep the same one.
    /// (empty before 0.31.2)
    pub key: String,
}

impl HaLeaseRecord {
    /// Serialize the lease record as compact JSON.
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(160);
        out.push_str("{\"leader_id\":");
        push_json_str(&mut out, &self.leader_id);
        out.push_str(",\"advertise_url\":");
        push_json_str(&mut out, &self.advertise_url);
        let _ = write!(
            out,
            ",\"epoch\":{},\"expires_unix_ms\":{},\"key\":",
            self.epoch, self.expires_unix_ms
        );
        push_json_str(&mut out, &self.key);
        out.push('}');
        out
    }

    /// Parse a compact JSON lease record.
    ///
    /// # Errors
    /// Returns a diagnostic string if JSON is malformed or missing required fields.
    pub fn from_json(raw: &[u8]) -> Result<Self, String> {
        let mut rec = Self {
            leader_id: String::new(),
            advertise_url: String::new(),
            epoch: 0,
            expires_unix_ms: 0,
            key: String::new(),
        };
        let ok = mini_json::for_each_object_field(raw, |k, v| match k {
            "leader_id" => rec.leader_id = mini_json::value_as_string(v),
            "advertise_url" => rec.advertise_url = mini_json::value_as_string(v),
            "epoch" => rec.epoch = parse_u64_slice(v),
            "expires_unix_ms" => rec.expires_unix_ms = parse_u64_slice(v),
            "key" => rec.key = mini_json::value_as_string(v),
            _ => {}
        });
        if !ok || rec.leader_id.trim().is_empty() || rec.epoch == 0 {
            return Err("invalid HA lease record JSON".to_owned());
        }
        Ok(rec)
    }
}

/// Current High-Availability role of a leader replica.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HaRole {
    Active,
    Standby,
}

impl HaRole {
    /// Canonical lowercase role label (`"active"` or `"standby"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Standby => "standby",
        }
    }
}

/// Observable point-in-time snapshot of HA election state returned by `/api/v1/ha/status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HaStatusSnapshot {
    pub enabled: bool,
    pub role: HaRole,
    pub node_id: String,
    pub leader_id: String,
    pub leader_url: String,
    pub epoch: u64,
    pub lease_expires_ms: u64,
}

impl HaStatusSnapshot {
    /// Snapshot emitted when HA mode is disabled (standalone single-leader mode).
    pub fn disabled(node_id: String) -> Self {
        Self {
            enabled: false,
            role: HaRole::Active,
            leader_id: node_id.clone(),
            node_id,
            leader_url: String::new(),
            epoch: 0,
            lease_expires_ms: 0,
        }
    }

    /// Serialize snapshot to compact JSON for `GET /api/v1/ha/status`.
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(200);
        let _ = write!(out, "{{\"enabled\":{},\"role\":", self.enabled);
        push_json_str(&mut out, self.role.as_str());
        out.push_str(",\"node_id\":");
        push_json_str(&mut out, &self.node_id);
        out.push_str(",\"leader_id\":");
        push_json_str(&mut out, &self.leader_id);
        out.push_str(",\"leader_url\":");
        push_json_str(&mut out, &self.leader_url);
        let _ = write!(
            out,
            ",\"epoch\":{},\"lease_expires_ms\":{}}}",
            self.epoch, self.lease_expires_ms
        );
        out
    }
}

#[derive(Debug, Clone)]
struct HaRuntimeState {
    role: HaRole,
    leader_id: String,
    leader_url: String,
    leader_key: String,
    epoch: u64,
    lease_expires_ms: u64,
    held_version: Option<UpdateVersion>,
    stepped: bool,
}

impl Default for HaRuntimeState {
    fn default() -> Self {
        Self {
            role: HaRole::Standby,
            leader_id: String::new(),
            leader_url: String::new(),
            leader_key: String::new(),
            epoch: 0,
            lease_expires_ms: 0,
            held_version: None,
            stepped: false,
        }
    }
}

// ============================================================================
// 2. HaCoordinator (Atomic CAS Lease Election + Shared State Replication)
// ============================================================================

/// Active-Standby HA coordinator using object-store conditional writes (`PutMode::Create`
/// and `PutMode::Update`) for split-brain-free leader election and shared state replication.
#[derive(Debug)]
pub struct HaCoordinator {
    store: Arc<dyn ObjectStore>,
    prefix: String,
    node_id: String,
    advertise_url: String,
    lease_ttl_ms: u64,
    renew_interval_ms: u64,
    lease_path: ObjPath,
    lock_path: ObjPath,
    active: AtomicBool,
    /// Until when the lease can be relied on, in milliseconds since `started`.
    sure_until_ms: AtomicU64,
    started: Instant,
    state: RwLock<HaRuntimeState>,
    lease_op_lock: AsyncMutex<()>,
    /// Whether this replica stops, so it does not take over any more.
    stopping: watch::Sender<bool>,
}

impl HaCoordinator {
    /// Initialize an [`HaCoordinator`] backed by the object store configured in `cfg.store_uri`.
    ///
    /// # Errors
    /// Returns a diagnostic string if `store_uri` is empty or the underlying `object_store` fails setup.
    pub fn new(cfg: &LeaderHaConfig) -> Result<Self, String> {
        let uri = cfg.store_uri.trim();
        if uri.is_empty() {
            return Err("HA store_uri must not be empty when [ha].enabled = true".to_owned());
        }
        let store_cfg = ColdTapConfig {
            enabled: true,
            destination: uri.to_owned(),
            region: cfg.region.trim().to_owned(),
            endpoint: cfg.endpoint.trim().to_owned(),
            allow_http: cfg.allow_http,
            ..ColdTapConfig::default()
        };
        let (store, prefix) = crate::cold::build_object_store(&store_cfg)
            .map_err(|e| format!("failed initializing HA object store '{uri}': {e}"))?;
        Ok(Self::with_store(cfg, store, &prefix))
    }

    /// Construct an [`HaCoordinator`] using an explicit `ObjectStore` instance and prefix.
    pub fn with_store(cfg: &LeaderHaConfig, store: Arc<dyn ObjectStore>, prefix: &str) -> Self {
        let clean_prefix = prefix.trim_matches('/').to_owned();
        let lease_path = join_prefixed_path(&clean_prefix, LEASE_FILENAME);
        let lock_path = join_prefixed_path(&clean_prefix, CAS_LOCK_FILENAME);
        Self {
            store,
            prefix: clean_prefix,
            node_id: cfg.resolve_node_id(),
            advertise_url: cfg.resolve_advertise_url(),
            lease_ttl_ms: cfg.effective_lease_ttl_ms(),
            renew_interval_ms: cfg.effective_renew_interval_ms(),
            lease_path,
            lock_path,
            active: AtomicBool::new(false),
            sure_until_ms: AtomicU64::new(0),
            started: Instant::now(),
            state: RwLock::new(HaRuntimeState::default()),
            lease_op_lock: AsyncMutex::new(()),
            stopping: watch::Sender::new(false),
        }
    }

    /// Return `true` iff this replica currently holds a valid Active leader lease. When it cannot be
    /// renewed for a while this ends before another leader can take over.
    #[inline]
    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Acquire)
            && self.running_ms() < self.sure_until_ms.load(Ordering::Acquire)
    }

    fn running_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// The lease was asked for at `asked_ms`. A quarter of its time is left for clocks that differ.
    fn rely_on_lease(&self, asked_ms: u64) {
        self.sure_until_ms
            .store(self.sure_until(asked_ms), Ordering::Release);
    }

    fn sure_until(&self, asked_ms: u64) -> u64 {
        asked_ms.saturating_add(self.lease_ttl_ms - self.lease_ttl_ms / 4)
    }

    fn lease(&self, epoch: u64, expires_unix_ms: u64) -> HaLeaseRecord {
        HaLeaseRecord {
            leader_id: self.node_id.clone(),
            advertise_url: self.advertise_url.clone(),
            epoch,
            expires_unix_ms,
            key: self.leader_key(),
        }
    }

    fn check_active(&self) -> Result<(), String> {
        if self.is_active() {
            return Ok(());
        }
        Err("another leader may have taken over, so this one does not save it".to_owned())
    }

    /// Return this replica's resolved HA node identifier.
    #[inline]
    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    /// Return this replica's resolved externally reachable advertise URL.
    #[inline]
    pub fn advertise_url(&self) -> &str {
        &self.advertise_url
    }

    /// Return the current observable [`HaStatusSnapshot`].
    pub fn snapshot(&self) -> HaStatusSnapshot {
        let guard = self
            .state
            .read()
            .map_or_else(|_| HaRuntimeState::default(), |g| g.clone());
        let role = if self.is_active() {
            HaRole::Active
        } else {
            HaRole::Standby
        };
        HaStatusSnapshot {
            enabled: true,
            role,
            node_id: self.node_id.clone(),
            leader_id: guard.leader_id,
            leader_url: guard.leader_url,
            epoch: guard.epoch,
            lease_expires_ms: guard.lease_expires_ms,
        }
    }

    /// Serialize the current HA status snapshot to compact JSON.
    pub fn status_json(&self) -> String {
        self.snapshot().to_json()
    }

    /// Return the currently known Active leader's base URL, if known and lease is unexpired.
    pub fn active_leader_url(&self) -> Option<String> {
        if self.is_active() {
            return (!self.advertise_url.is_empty()).then(|| self.advertise_url.clone());
        }
        let guard = self.state.read().ok()?;
        let url = guard.leader_url.trim().trim_end_matches('/');
        if url.is_empty() || guard.leader_id.is_empty() {
            return None;
        }
        if guard.lease_expires_ms <= unix_now_ms() {
            return None;
        }
        Some(url.to_owned())
    }

    /// The key in the lease, which only the leaders know. It shows that one of them passed a request
    /// on.
    pub fn leader_key(&self) -> String {
        let state = self.state.read();
        state.map_or_else(|_| String::new(), |state| state.leader_key.clone())
    }

    /// Spawn the background lease election & renewal task.
    ///
    /// Invokes `on_promote` whenever this replica transitions from Standby to Active
    /// (after winning atomic CAS and immediately before advertising `is_active() == true`).
    pub fn spawn_loop<F, Fut>(
        self: Arc<Self>,
        mut shutdown_rx: watch::Receiver<bool>,
        on_promote: F,
    ) -> JoinHandle<()>
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), String>> + Send + 'static,
    {
        let period = Duration::from_millis(self.renew_interval_ms);
        tokio::spawn(async move {
            let already_stepped = self.state.read().is_ok_and(|g| g.stepped);
            let start = if already_stepped {
                tokio::time::Instant::now() + period
            } else {
                tokio::time::Instant::now()
            };
            let mut tick = tokio::time::interval_at(start, period);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => break,
                    _ = tick.tick() => {
                        let mut step = std::pin::pin!(self.step_election_with_hook(&on_promote));
                        tokio::select! {
                            biased;
                            _ = shutdown_rx.changed() => {
                                // (it gives the lease back when it is just taking over)
                                self.stopping.send_replace(true);
                                let _ = tokio::time::timeout(Duration::from_secs(5), step).await;
                                break;
                            }
                            _ = &mut step => {}
                        }
                    }
                }
            }
        })
    }

    /// Execute one election or renewal cycle without a custom promotion hook.
    /// Returns `true` iff this call promoted this replica from Standby to Active.
    pub async fn step_election(&self) -> bool {
        self.step_election_with_hook(|| async { Ok(()) }).await
    }

    /// Execute one election or renewal cycle, running `on_promote` after winning the lease
    /// and before setting `is_active() = true` so promoted state is immediately consistent.
    /// When it fails, this replica gives the lease back and stays on standby.
    pub async fn step_election_with_hook<F, Fut>(&self, on_promote: F) -> bool
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<(), String>>,
    {
        let _op = self.lease_op_lock.lock().await;
        if let Ok(mut g) = self.state.write() {
            g.stepped = true;
        }
        if self.is_active() {
            self.renew_active_lease().await;
            return false;
        }
        if self.active.load(Ordering::Acquire) {
            self.demote_to_standby();
        }
        self.try_acquire_lease(on_promote).await
    }

    /// Wait for the end of the first election, but not longer than `most`.
    pub async fn first_election(&self, most: Duration) {
        let is_over = async {
            while !self.state.read().is_ok_and(|state| state.stepped) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            drop(self.lease_op_lock.lock().await);
        };
        let _ = tokio::time::timeout(most, is_over).await;
    }

    /// Wait until this replica is the active one, or until a lease from before would have ended.
    pub async fn until_active(&self) {
        let is_active = async {
            while !self.is_active() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        let most = Duration::from_millis(self.lease_ttl_ms * 2);
        if tokio::time::timeout(most, is_active).await.is_err() {
            // (one that takes over just now may need longer to read everything)
            drop(self.lease_op_lock.lock().await);
        }
    }

    /// Gracefully release the Active lease by setting `expires_unix_ms = 0` via atomic CAS
    /// so a Standby replica promotes on its next tick without waiting out the full TTL.
    pub async fn release_lease(&self) {
        let _op = self.lease_op_lock.lock().await;
        if !self.is_active() {
            return;
        }
        let (held_version, cur_epoch, cur_expires_ms) = {
            let Ok(guard) = self.state.read() else {
                self.demote_to_standby();
                return;
            };
            (
                guard.held_version.clone(),
                guard.epoch,
                guard.lease_expires_ms,
            )
        };

        self.demote_to_standby();

        if let Some(ver) = held_version {
            let expected = self.lease(cur_epoch, cur_expires_ms);
            let released = self.lease(cur_epoch, 0);
            let _ = self.cas_update_lease(&ver, &expected, &released).await;
        }
    }

    async fn renew_active_lease(&self) {
        let (now_ms, asked_ms) = (unix_now_ms(), self.running_ms());
        let (held_version, cur_epoch, cur_expires_ms) = {
            let Ok(guard) = self.state.read() else {
                self.demote_to_standby();
                return;
            };
            (
                guard.held_version.clone(),
                guard.epoch,
                guard.lease_expires_ms,
            )
        };

        let Some(ver) = held_version else {
            self.demote_to_standby();
            return;
        };

        // Strict local lease-expiry fencing: if our own lease already expired (e.g., OS pause),
        // demote immediately rather than assuming ownership.
        if now_ms >= cur_expires_ms {
            self.demote_to_standby();
            self.refresh_peer_status().await;
            return;
        }

        let expected = self.lease(cur_epoch, cur_expires_ms);
        let new_expires_ms = now_ms
            .saturating_add(self.lease_ttl_ms)
            .max(cur_expires_ms.saturating_add(1));
        let renewed = self.lease(cur_epoch, new_expires_ms);

        if let Ok(put_res) = self.cas_update_lease(&ver, &expected, &renewed).await {
            self.rely_on_lease(asked_ms);
            if let Ok(mut g) = self.state.write() {
                g.lease_expires_ms = new_expires_ms;
                g.held_version = Some(UpdateVersion {
                    e_tag: put_res.e_tag,
                    version: put_res.version,
                });
            }
        } else {
            // Fenced or lost object-store connectivity -> demote immediately!
            self.demote_to_standby();
            self.refresh_peer_status().await;
        }
    }

    async fn try_acquire_lease<F, Fut>(&self, on_promote: F) -> bool
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<(), String>>,
    {
        let (now_ms, asked_ms) = (unix_now_ms(), self.running_ms());
        match self.store.get(&self.lease_path).await {
            Err(StoreError::NotFound { .. }) => {
                let rec = HaLeaseRecord {
                    key: new_secret().unwrap_or_default(),
                    ..self.lease(1, now_ms.saturating_add(self.lease_ttl_ms))
                };
                let payload = PutPayload::from(Bytes::from(rec.to_json()));
                match self
                    .store
                    .put_opts(&self.lease_path, payload, PutOptions::from(PutMode::Create))
                    .await
                {
                    Ok(put_res) => {
                        self.promote_after_win(asked_ms, rec, put_res, on_promote)
                            .await
                    }
                    Err(StoreError::AlreadyExists { .. } | StoreError::Precondition { .. }) => {
                        self.refresh_peer_status().await;
                        false
                    }
                    Err(_) => false,
                }
            }
            Ok(get_res) => {
                let meta_ver = UpdateVersion {
                    e_tag: get_res.meta.e_tag.clone(),
                    version: get_res.meta.version.clone(),
                };
                let Ok(raw) = get_res.bytes().await else {
                    return false;
                };
                let Ok(old) = HaLeaseRecord::from_json(&raw) else {
                    return false;
                };
                self.record_observed_lease(&old);
                if old.expires_unix_ms > now_ms {
                    return false;
                }
                let expires_ms = now_ms.saturating_add(self.lease_ttl_ms);
                let mut new_rec = self.lease(old.epoch.saturating_add(1), expires_ms);
                if new_rec.key.is_empty() {
                    new_rec.key = new_secret().unwrap_or_default();
                }
                match self.cas_update_lease(&meta_ver, &old, &new_rec).await {
                    Ok(put_res) => {
                        self.promote_after_win(asked_ms, new_rec, put_res, on_promote)
                            .await
                    }
                    Err(StoreError::Precondition { .. } | StoreError::AlreadyExists { .. }) => {
                        self.refresh_peer_status().await;
                        false
                    }
                    Err(_) => false,
                }
            }
            Err(_) => false,
        }
    }

    async fn promote_after_win<F, Fut>(
        &self,
        mut asked_ms: u64,
        mut rec: HaLeaseRecord,
        put_res: PutResult,
        on_promote: F,
    ) -> bool
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<(), String>>,
    {
        let version_of = |put: PutResult| UpdateVersion {
            e_tag: put.e_tag,
            version: put.version,
        };
        let mut held_version = version_of(put_res);
        // Reload remote groups/bundles BEFORE exposing `is_active() == true`! Without them, this
        // replica would save what it has over what the others know.
        let mut taking_over = std::pin::pin!(on_promote());
        let mut stopping = self.stopping.subscribe();
        let (mut is_ready, mut is_last) = (false, false);
        let done = loop {
            if !is_ready {
                tokio::select! {
                    biased;
                    _ = stopping.wait_for(|stops| *stops) => {}
                    done = &mut taking_over => match done {
                        Ok(()) => is_ready = true,
                        Err(error) => break Err(error),
                    },
                    () = tokio::time::sleep(Duration::from_millis(self.renew_interval_ms)) => {}
                }
            }
            if *self.stopping.borrow() {
                break Err("this leader stops".to_owned());
            }
            if is_ready {
                // It has to last until the next renewal. One that was renewed just now is as good
                // as it gets.
                let left_ms = self.sure_until(asked_ms).saturating_sub(self.running_ms());
                if left_ms > self.renew_interval_ms || (is_last && left_ms > 0) {
                    break Ok(());
                }
                if is_last {
                    break Err("the shared storage is too slow".to_owned());
                }
                is_last = true;
            }
            // (with many groups, that takes longer than the lease)
            let (now_ms, now_asked_ms) = (unix_now_ms(), self.running_ms());
            let longer = HaLeaseRecord {
                expires_unix_ms: now_ms
                    .saturating_add(self.lease_ttl_ms)
                    .max(rec.expires_unix_ms.saturating_add(1)),
                ..rec.clone()
            };
            match self.cas_update_lease(&held_version, &rec, &longer).await {
                Ok(put) => (held_version, rec, asked_ms) = (version_of(put), longer, now_asked_ms),
                Err(error) => break Err(format!("the lease was lost: {error}")),
            }
        };
        if let Err(error) = done {
            log_event(LogLevel::Warn, "cannot_take_over", &[("error", &error)]);
            let released = HaLeaseRecord {
                expires_unix_ms: 0,
                ..rec.clone()
            };
            let _ = self.cas_update_lease(&held_version, &rec, &released).await;
            return false;
        }
        self.rely_on_lease(asked_ms);
        if let Ok(mut g) = self.state.write() {
            g.role = HaRole::Active;
            g.leader_id = rec.leader_id;
            g.leader_url = rec.advertise_url;
            g.leader_key = rec.key;
            g.epoch = rec.epoch;
            g.lease_expires_ms = rec.expires_unix_ms;
            g.held_version = Some(held_version);
        }
        self.active.store(true, Ordering::Release);
        true
    }

    fn demote_to_standby(&self) {
        self.active.store(false, Ordering::Release);
        if let Ok(mut g) = self.state.write() {
            g.role = HaRole::Standby;
            g.held_version = None;
            if g.leader_id == self.node_id {
                g.lease_expires_ms = 0;
            }
        }
    }

    fn record_observed_lease(&self, rec: &HaLeaseRecord) {
        if let Ok(mut g) = self.state.write() {
            g.leader_id.clone_from(&rec.leader_id);
            g.leader_url.clone_from(&rec.advertise_url);
            g.leader_key.clone_from(&rec.key);
            g.epoch = rec.epoch;
            g.lease_expires_ms = rec.expires_unix_ms;
        }
    }

    async fn refresh_peer_status(&self) {
        if let Ok(get_res) = self.store.get(&self.lease_path).await
            && let Ok(raw) = get_res.bytes().await
            && let Ok(rec) = HaLeaseRecord::from_json(&raw)
        {
            self.record_observed_lease(&rec);
        }
    }

    /// Perform an atomic Compare-and-Swap lease update.
    ///
    /// Uses native `PutMode::Update(UpdateVersion)` on S3/GCS/Azure/InMemory.
    /// When a backend (such as `LocalFileSystem`) returns `Error::NotImplemented` for
    /// `PutMode::Update`, falls back to an atomic `PutMode::Create` lockfile + verify +
    /// atomic `PutMode::Overwrite` rename protocol preserving linearizable CAS semantics.
    async fn cas_update_lease(
        &self,
        expected_ver: &UpdateVersion,
        expected_rec: &HaLeaseRecord,
        new_rec: &HaLeaseRecord,
    ) -> Result<PutResult, StoreError> {
        let payload_bytes = Bytes::from(new_rec.to_json());
        let opts = PutOptions::from(PutMode::Update(expected_ver.clone()));
        match self
            .store
            .put_opts(
                &self.lease_path,
                PutPayload::from(payload_bytes.clone()),
                opts,
            )
            .await
        {
            Err(StoreError::NotImplemented { .. }) => {
                self.cas_update_via_create_lock(expected_ver, expected_rec, payload_bytes)
                    .await
            }
            other => other,
        }
    }

    async fn cas_update_via_create_lock(
        &self,
        expected_ver: &UpdateVersion,
        expected_rec: &HaLeaseRecord,
        payload_bytes: Bytes,
    ) -> Result<PutResult, StoreError> {
        let now_ms = unix_now_ms();
        let mut lock_json = String::with_capacity(96);
        lock_json.push_str("{\"holder\":");
        push_json_str(&mut lock_json, &self.node_id);
        let _ = write!(
            lock_json,
            ",\"expires_unix_ms\":{}}}",
            now_ms.saturating_add(CAS_LOCK_TTL_MS)
        );

        match self
            .store
            .put_opts(
                &self.lock_path,
                PutPayload::from(Bytes::from(lock_json)),
                PutOptions::from(PutMode::Create),
            )
            .await
        {
            Ok(_) => {}
            Err(StoreError::AlreadyExists { .. }) => {
                // Reclaim crashed CAS lock if its short TTL has expired.
                if let Ok(lock_get) = self.store.get(&self.lock_path).await
                    && let Ok(raw) = lock_get.bytes().await
                {
                    let mut lock_exp = 0u64;
                    let _ = mini_json::for_each_object_field(&raw, |k, v| {
                        if k == "expires_unix_ms" {
                            lock_exp = parse_u64_slice(v);
                        }
                    });
                    if lock_exp > 0 && lock_exp <= now_ms {
                        let _ = self.store.delete(&self.lock_path).await;
                    }
                }
                return Err(precondition_err(
                    &self.lease_path,
                    "concurrent HA lease CAS lock held",
                ));
            }
            Err(e) => return Err(e),
        }

        // Critical section guarded by atomic `PutMode::Create` lockfile: verify ETag + record
        // match expectations before performing atomic `PutMode::Overwrite` rename.
        let outcome = async {
            let current = self.store.get(&self.lease_path).await?;
            if let Some(ref exp_etag) = expected_ver.e_tag
                && current.meta.e_tag.as_deref() != Some(exp_etag.as_str())
            {
                return Err(precondition_err(
                    &self.lease_path,
                    "HA lease ETag mismatch during CAS",
                ));
            }
            let cur_bytes = current.bytes().await?;
            let cur_rec = HaLeaseRecord::from_json(&cur_bytes).map_err(|msg| {
                precondition_err(&self.lease_path, &format!("corrupt lease: {msg}"))
            })?;
            if &cur_rec != expected_rec {
                return Err(precondition_err(
                    &self.lease_path,
                    "HA lease record changed during CAS",
                ));
            }
            self.store
                .put_opts(
                    &self.lease_path,
                    PutPayload::from(payload_bytes),
                    PutOptions::from(PutMode::Overwrite),
                )
                .await
        }
        .await;

        let _ = self.store.delete(&self.lock_path).await;
        outcome
    }

    // ========================================================================
    // 3. Shared Fleet State Replication (Groups + Immutable Bundles)
    // ========================================================================

    /// Persist a worker group's metadata JSON to `<prefix>/state/groups/<group>/meta.json`.
    ///
    /// # Errors
    /// Returns a diagnostic string on invalid group name or object-store write failure.
    pub async fn persist_group_meta_remote(
        &self,
        group_name: &str,
        meta_json: &str,
    ) -> Result<(), String> {
        validate_ha_group_name(group_name)?;
        self.check_active()?;
        let path = join_prefixed_path(
            &self.prefix,
            &format!("state/groups/{group_name}/meta.json"),
        );
        self.store
            .put(&path, PutPayload::from(Bytes::from(meta_json.to_owned())))
            .await
            .map(|_| ())
            .map_err(|e| format!("failed replicating HA group meta '{group_name}': {e}"))
    }

    /// Persist an immutable policy bundle JSON to `<prefix>/state/groups/<group>/v<version>.json`.
    ///
    /// # Errors
    /// Returns a diagnostic string on invalid group name or object-store write failure.
    pub async fn persist_bundle_remote(
        &self,
        group_name: &str,
        version: u64,
        bundle_json: &str,
    ) -> Result<(), String> {
        validate_ha_group_name(group_name)?;
        if version == 0 {
            return Err("bundle version must be >= 1".to_owned());
        }
        self.check_active()?;
        let path = join_prefixed_path(
            &self.prefix,
            &format!("state/groups/{group_name}/v{version}.json"),
        );
        let failed =
            |e: StoreError| format!("failed replicating HA bundle '{group_name}:v{version}': {e}");
        let bundle = PutPayload::from(Bytes::from(bundle_json.to_owned()));
        // (a version never changes, so one that is there already is of another leader)
        let create = PutOptions::from(PutMode::Create);
        match self.store.put_opts(&path, bundle, create).await {
            Ok(_) => Ok(()),
            Err(StoreError::AlreadyExists { .. } | StoreError::Precondition { .. }) => {
                let there = self.store.get(&path).await.map_err(failed)?;
                if there.bytes().await.map_err(failed)? == bundle_json.as_bytes() {
                    return Ok(());
                }
                Err(format!(
                    "another leader has made version {version} of '{group_name}' too"
                ))
            }
            Err(e) => Err(failed(e)),
        }
    }

    /// Save a file next to the groups, such as the people and keys.
    ///
    /// # Errors
    /// Returns a message if the shared storage cannot be written, or if another leader may have
    /// taken over.
    pub async fn save_state(&self, name: &str, json: String) -> Result<(), String> {
        self.check_active()?;
        self.save_state_from_outside(name, json).await
    }

    /// Like [`Self::save_state`], for a command that is no leader itself.
    ///
    /// # Errors
    /// Returns a message if the shared storage cannot be written.
    pub async fn save_state_from_outside(&self, name: &str, json: String) -> Result<(), String> {
        let path = join_prefixed_path(&self.prefix, &format!("state/{name}"));
        self.store
            .put(&path, PutPayload::from(Bytes::from(json)))
            .await
            .map(|_| ())
            .map_err(|e| format!("cannot save {name} to the shared storage: {e}"))
    }

    /// Read a file saved with [`Self::save_state`], or `None` when there is none yet.
    ///
    /// # Errors
    /// Returns a message if the shared storage cannot be read.
    pub async fn load_state(&self, name: &str) -> Result<Option<String>, String> {
        let path = join_prefixed_path(&self.prefix, &format!("state/{name}"));
        let failed = |e: StoreError| format!("cannot read {name} from the shared storage: {e}");
        let raw = match self.store.get(&path).await {
            Ok(found) => found.bytes().await.map_err(failed)?,
            Err(StoreError::NotFound { .. }) => return Ok(None),
            Err(e) => return Err(failed(e)),
        };
        Ok(Some(String::from_utf8_lossy(&raw).into_owned()))
    }

    /// Keep a copy of a damaged file, or of a folder of files, before the leader saves its own.
    ///
    /// # Errors
    /// Returns a message if the shared storage cannot be read or written.
    pub async fn set_aside(&self, name: &str) -> Result<(), String> {
        let path = join_prefixed_path(&self.prefix, &format!("state/{name}"));
        let aside = format!("state/damaged/{}/{name}", unix_now_ms());
        let listed = self.store.list_with_delimiter(Some(&path)).await;
        let in_folder = listed.map_or_else(|_| Vec::new(), |listed| listed.objects);
        let mut copies: Vec<(ObjPath, String)> = in_folder
            .into_iter()
            .filter_map(|of| {
                let to = format!("{aside}/{}", of.location.filename()?);
                Some((of.location, to))
            })
            .collect();
        if copies.is_empty() {
            copies.push((path, aside));
        }
        for (from, to) in copies {
            let to = join_prefixed_path(&self.prefix, &to);
            let done = self.store.copy(&from, &to).await;
            done.map_err(|e| format!("cannot keep a copy of {name}: {e}"))?;
        }
        Ok(())
    }

    /// Read all files that were saved with [`Self::save_state`] in the folder `name`, by their names.
    ///
    /// # Errors
    /// Returns a message if the shared storage cannot be read.
    pub async fn load_states(&self, name: &str) -> Result<Vec<String>, String> {
        let root = join_prefixed_path(&self.prefix, &format!("state/{name}"));
        let failed = |e: StoreError| format!("cannot read {name} from the shared storage: {e}");
        let listed = match self.store.list_with_delimiter(Some(&root)).await {
            Ok(listed) => listed,
            Err(StoreError::NotFound { .. }) => return Ok(Vec::new()),
            Err(e) => return Err(failed(e)),
        };
        let mut paths: Vec<_> = listed.objects.into_iter().map(|of| of.location).collect();
        paths.sort();
        let mut texts = Vec::with_capacity(paths.len());
        for path in paths {
            let found = self.store.get(&path).await.map_err(failed)?;
            let raw = found.bytes().await.map_err(failed)?;
            texts.push(String::from_utf8_lossy(&raw).into_owned());
        }
        Ok(texts)
    }

    /// Load all replicated groups and their bundle JSON payloads from `<prefix>/state/groups/`.
    ///
    /// Returns a sorted `Vec<(group_name, meta_json, bundle_jsons)>`.
    ///
    /// # Errors
    /// Returns a diagnostic string on object-store listing or read failure.
    pub async fn load_remote_groups(&self) -> Result<Vec<(String, String, Vec<String>)>, String> {
        let root = join_prefixed_path(&self.prefix, "state/groups");
        let listed = match self.store.list_with_delimiter(Some(&root)).await {
            Ok(l) => l,
            Err(StoreError::NotFound { .. }) => return Ok(Vec::new()),
            Err(e) => return Err(format!("failed listing HA remote groups: {e}")),
        };

        let mut results = Vec::new();
        for group_prefix in listed.common_prefixes {
            let Some(group_name) = group_prefix
                .parts()
                .next_back()
                .map(|p| p.as_ref().to_owned())
            else {
                continue;
            };
            if validate_ha_group_name(&group_name).is_err() {
                continue;
            }
            let group_listed = match self.store.list_with_delimiter(Some(&group_prefix)).await {
                Ok(l) => l,
                Err(StoreError::NotFound { .. }) => continue,
                Err(e) => {
                    return Err(format!(
                        "failed listing HA remote group '{group_name}': {e}"
                    ));
                }
            };

            let mut meta_path: Option<ObjPath> = None;
            let mut bundle_paths: BTreeMap<u64, ObjPath> = BTreeMap::new();
            for obj in group_listed.objects {
                let Some(fname) = obj.location.filename() else {
                    continue;
                };
                if fname == "meta.json" {
                    meta_path = Some(obj.location);
                } else if let Some(ver) = parse_bundle_json_filename(fname) {
                    bundle_paths.insert(ver, obj.location);
                }
            }

            let Some(mpath) = meta_path else {
                continue;
            };
            let meta_bytes = self
                .store
                .get(&mpath)
                .await
                .map_err(|e| format!("failed reading HA group meta '{group_name}': {e}"))?
                .bytes()
                .await
                .map_err(|e| format!("failed buffering HA group meta '{group_name}': {e}"))?;
            let meta_json = String::from_utf8_lossy(&meta_bytes).into_owned();

            let mut bundles = Vec::with_capacity(bundle_paths.len());
            for (ver, bpath) in bundle_paths {
                let raw = self
                    .store
                    .get(&bpath)
                    .await
                    .map_err(|e| format!("failed reading HA bundle '{group_name}:v{ver}': {e}"))?
                    .bytes()
                    .await
                    .map_err(|e| {
                        format!("failed buffering HA bundle '{group_name}:v{ver}': {e}")
                    })?;
                bundles.push(String::from_utf8_lossy(&raw).into_owned());
            }
            results.push((group_name, meta_json, bundles));
        }

        results.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(results)
    }
}

// ============================================================================
// 4. Internal Helpers
// ============================================================================

fn unix_now_ms() -> u64 {
    unix_now_ns() / 1_000_000
}

fn parse_u64_slice(raw: &[u8]) -> u64 {
    std::str::from_utf8(raw)
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
}

fn join_prefixed_path(prefix: &str, rel: &str) -> ObjPath {
    let clean_rel = rel.trim_matches('/');
    if prefix.is_empty() {
        ObjPath::from(clean_rel)
    } else {
        ObjPath::from(format!("{prefix}/{clean_rel}"))
    }
}

fn validate_ha_group_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 64
        || name.contains("..")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err("invalid HA group name".to_owned());
    }
    Ok(())
}

fn parse_bundle_json_filename(fname: &str) -> Option<u64> {
    let rest = fname.strip_prefix('v')?.strip_suffix(".json")?;
    let ver = rest.parse::<u64>().ok()?;
    (ver > 0).then_some(ver)
}

fn precondition_err(path: &ObjPath, msg: &str) -> StoreError {
    StoreError::Precondition {
        path: path.to_string(),
        source: msg.to_owned().into(),
    }
}

// ============================================================================
// 5. Unit & Integration Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use object_store::memory::InMemory;
    use std::fs;
    use std::sync::atomic::AtomicU64;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_ha_dir(label: &str) -> std::path::PathBuf {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "hallow-ha-test-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn ha_config_defaults_clamping_and_env_overrides() {
        let cfg = LeaderHaConfig::default();
        assert!(!cfg.enabled);
        assert!(cfg.allow_http);
        assert_eq!(cfg.effective_lease_ttl_ms(), 4_000);
        assert_eq!(cfg.effective_renew_interval_ms(), 1_000);

        let clamped_low = LeaderHaConfig {
            lease_ttl_ms: 100,
            renew_interval_ms: 10,
            ..Default::default()
        };
        assert_eq!(clamped_low.effective_lease_ttl_ms(), 1_000);
        assert_eq!(clamped_low.effective_renew_interval_ms(), 200);

        let clamped_high = LeaderHaConfig {
            lease_ttl_ms: 999_999,
            renew_interval_ms: 999_999,
            ..Default::default()
        };
        assert_eq!(clamped_high.effective_lease_ttl_ms(), 60_000);
        assert_eq!(clamped_high.effective_renew_interval_ms(), 30_000);

        // Env override precedence (tested purely without unsafe env mutation)
        let cfg_with_vals = LeaderHaConfig {
            node_id: "cfg-node".to_owned(),
            advertise_url: "http://cfg-host:9095/".to_owned(),
            ..Default::default()
        };
        assert_eq!(
            cfg_with_vals.resolve_node_id_with(|_| None),
            "cfg-node".to_owned()
        );
        assert_eq!(
            cfg_with_vals.resolve_node_id_with(|k| {
                (k == "HALLOW_HA_NODE_ID").then(|| "pod-override-0".to_owned())
            }),
            "pod-override-0"
        );
        assert_eq!(
            cfg_with_vals.resolve_advertise_url_with(|_| None),
            "http://cfg-host:9095"
        );
        assert_eq!(
            cfg_with_vals.resolve_advertise_url_with(|k| {
                (k == "HALLOW_HA_ADVERTISE_URL")
                    .then(|| "http://hallow-leader-0.hallow-leader:9095/".to_owned())
            }),
            "http://hallow-leader-0.hallow-leader:9095"
        );

        let empty_cfg = LeaderHaConfig::default();
        assert_eq!(
            empty_cfg.resolve_node_id_with(|k| (k == "POD_NAME").then(|| "leader-0".to_owned())),
            "leader-0"
        );
        assert!(
            empty_cfg
                .resolve_node_id_with(|k| (k == "HOSTNAME").then(|| "box1".to_owned()))
                .starts_with("box1-")
        );
        assert!(
            empty_cfg
                .resolve_node_id_with(|_| None)
                .starts_with("hallow-leader-")
        );
    }

    #[test]
    fn lease_record_and_status_json_roundtrip() {
        let rec = HaLeaseRecord {
            leader_id: "leader-0".to_owned(),
            advertise_url: "http://leader-0:9095".to_owned(),
            epoch: 3,
            expires_unix_ms: 1_700_000_004_000,
            key: "k\"1".to_owned(),
        };
        let raw = rec.to_json();
        let parsed = HaLeaseRecord::from_json(raw.as_bytes()).unwrap();
        assert_eq!(parsed, rec);
        assert!(HaLeaseRecord::from_json(b"{}").is_err());
        assert!(HaLeaseRecord::from_json(b"not-json").is_err());

        let disabled = HaStatusSnapshot::disabled("solo-node".to_owned()).to_json();
        assert!(disabled.contains("\"enabled\":false"));
        assert!(disabled.contains("\"role\":\"active\""));
        assert!(disabled.contains("\"node_id\":\"solo-node\""));
    }

    #[tokio::test]
    async fn a_leader_that_cannot_read_what_the_others_know_does_not_take_over() {
        let dir = temp_ha_dir("cannot-read");
        let ha = HaCoordinator::new(&LeaderHaConfig {
            enabled: true,
            store_uri: format!("file://{}", dir.display()),
            node_id: "one".to_owned(),
            lease_ttl_ms: 1_000,
            renew_interval_ms: 200,
            ..Default::default()
        })
        .unwrap();
        let unreadable = || async { Err("no answer".to_owned()) };
        assert!(!ha.step_election_with_hook(unreadable).await);
        assert!(!ha.is_active());
        assert!(ha.save_state("people.json", "1".to_owned()).await.is_err());

        // It gave the lease back, so the next one need not wait for its end. And it keeps the lease
        // when it takes longer to read everything.
        let slowly = || async {
            tokio::time::sleep(Duration::from_millis(1_600)).await;
            Ok(())
        };
        assert!(ha.step_election_with_hook(slowly).await);
        assert!(ha.is_active());
        // Also when that blocks it, so that it cannot renew the lease in between.
        ha.release_lease().await;
        let blocked = || async {
            std::thread::sleep(Duration::from_millis(800));
            Ok(())
        };
        assert!(ha.step_election_with_hook(blocked).await);
        assert!(ha.is_active());
        ha.save_state("people.json", "2".to_owned()).await.unwrap();
        ha.save_state("log/1.jsonl", "3".to_owned()).await.unwrap();
        for name in ["people.json", "log"] {
            ha.set_aside(name).await.unwrap();
        }
        let mut kept: Vec<&str> = Vec::new();
        for at in fs::read_dir(dir.join("state/damaged")).unwrap() {
            let at = at.unwrap().path();
            for (name, text) in [("people.json", "2"), ("log/1.jsonl", "3")] {
                if fs::read_to_string(at.join(name)).is_ok_and(|found| found == text) {
                    kept.push(name);
                }
            }
        }
        kept.sort_unstable();
        assert_eq!(kept, ["log/1.jsonl", "people.json"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_leader_can_stop_while_it_takes_over() {
        let dir = temp_ha_dir("stop-early");
        let ha = |name: &str| {
            let cfg = LeaderHaConfig {
                enabled: true,
                store_uri: format!("file://{}", dir.display()),
                node_id: name.to_owned(),
                lease_ttl_ms: 60_000,
                renew_interval_ms: 30_000,
                ..Default::default()
            };
            Arc::new(HaCoordinator::new(&cfg).unwrap())
        };
        let (stop, stopped) = watch::channel(false);
        let first = ha("first");
        let never = || std::future::pending::<Result<(), String>>();
        let task = Arc::clone(&first).spawn_loop(stopped, never);
        first.first_election(Duration::from_millis(300)).await;
        assert!(!first.is_active());
        stop.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .unwrap()
            .unwrap();
        // The next one need not wait for the end of the lease.
        let second = ha("second");
        assert!(second.step_election().await);
        let key = second.leader_key();
        second.release_lease().await;
        // Also when it has everything just as it stops.
        let (stop, stopped) = watch::channel(false);
        let third = ha("third");
        let task = Arc::clone(&third).spawn_loop(stopped, move || {
            stop.send_replace(true);
            async {
                tokio::task::yield_now().await;
                Ok(())
            }
        });
        task.await.unwrap();
        assert!(!third.is_active());
        // All of them know the same key, also after a restart.
        let fourth = ha("fourth");
        assert!(fourth.step_election().await);
        assert!(!key.is_empty() && fourth.leader_key() == key);
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn file_store_cas_election_renewal_fencing_and_state_replication() {
        let dir = temp_ha_dir("file-cas");
        let uri = format!("file://{}", dir.display());

        let cfg_a = LeaderHaConfig {
            enabled: true,
            store_uri: uri.clone(),
            node_id: "leader-a".to_owned(),
            advertise_url: "http://127.0.0.1:19095".to_owned(),
            lease_ttl_ms: 1_000,
            renew_interval_ms: 250,
            ..Default::default()
        };
        let cfg_b = LeaderHaConfig {
            node_id: "leader-b".to_owned(),
            advertise_url: "http://127.0.0.1:19096".to_owned(),
            ..cfg_a.clone()
        };

        let ha_a = Arc::new(HaCoordinator::new(&cfg_a).unwrap());
        let ha_b = Arc::new(HaCoordinator::new(&cfg_b).unwrap());

        // Concurrent initial election -> strictly ONE becomes Active (epoch=1), ONE stays Standby!
        let (won_a, won_b) = tokio::join!(ha_a.step_election(), ha_b.step_election());
        assert!(won_a ^ won_b, "exactly one contender must win initial CAS");
        let (active, standby) = if won_a {
            (&ha_a, &ha_b)
        } else {
            (&ha_b, &ha_a)
        };
        assert!(active.is_active());
        assert!(!standby.is_active());
        assert_eq!(active.snapshot().epoch, 1);
        assert_eq!(
            standby.active_leader_url().as_deref(),
            Some(active.advertise_url())
        );

        // Active renews cleanly while Standby remains blocked
        assert!(!active.step_election().await);
        assert!(active.is_active());
        assert!(!standby.step_election().await);
        assert!(!standby.is_active());

        // Shared state replication: persist group meta + 2 bundles -> load back cleanly
        active
            .persist_bundle_remote(
                "prod-us",
                1,
                r#"{"version":1,"config_toml":"[pii]\nenabled=true\n"}"#,
            )
            .await
            .unwrap();
        active
            .persist_bundle_remote(
                "prod-us",
                2,
                r#"{"version":2,"config_toml":"[pii]\nenabled=false\n"}"#,
            )
            .await
            .unwrap();
        active
            .persist_group_meta_remote("prod-us", r#"{"name":"prod-us","active_version":2}"#)
            .await
            .unwrap();

        let loaded = standby.load_remote_groups().await.unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].0, "prod-us");
        assert!(loaded[0].1.contains("\"active_version\":2"));
        assert_eq!(loaded[0].2.len(), 2);
        assert!(loaded[0].2[0].contains("\"version\":1"));
        assert!(loaded[0].2[1].contains("\"version\":2"));

        // Graceful release -> Standby promotes immediately to epoch=2!
        active.release_lease().await;
        assert!(!active.is_active());
        assert!(standby.step_election().await);
        assert!(standby.is_active());
        assert_eq!(standby.snapshot().epoch, 2);
        assert_eq!(standby.snapshot().leader_id, standby.node_id());

        // Simulate ungraceful crash (standby stops renewing, does NOT release) -> wait TTL -> old node re-elects epoch=3!
        tokio::time::sleep(Duration::from_millis(1_150)).await;
        assert!(active.step_election().await);
        assert!(active.is_active());
        assert_eq!(active.snapshot().epoch, 3);

        // Old leader attempts to renew its stale lease -> fenced & immediately demotes to Standby!
        assert!(!standby.step_election().await);
        assert!(!standby.is_active());
        assert_eq!(standby.snapshot().epoch, 3);
        assert_eq!(
            standby.active_leader_url().as_deref(),
            Some(active.advertise_url())
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn native_inmemory_put_mode_update_cas_prevents_split_brain() {
        let store: Arc<dyn ObjectStore> = Arc::new(InMemory::new());
        let cfg_a = LeaderHaConfig {
            enabled: true,
            store_uri: "memory://ha".to_owned(),
            node_id: "s3-node-a".to_owned(),
            advertise_url: "http://node-a:9095".to_owned(),
            lease_ttl_ms: 1_000,
            renew_interval_ms: 250,
            ..Default::default()
        };
        let cfg_b = LeaderHaConfig {
            node_id: "s3-node-b".to_owned(),
            advertise_url: "http://node-b:9095".to_owned(),
            ..cfg_a.clone()
        };

        let ha_a = Arc::new(HaCoordinator::with_store(
            &cfg_a,
            Arc::clone(&store),
            "hallow-ha",
        ));
        let ha_b = Arc::new(HaCoordinator::with_store(
            &cfg_b,
            Arc::clone(&store),
            "hallow-ha",
        ));

        assert!(ha_a.step_election().await);
        assert!(ha_a.is_active());
        assert_eq!(ha_a.snapshot().epoch, 1);

        assert!(!ha_b.step_election().await);
        assert!(!ha_b.is_active());
        assert_eq!(
            ha_b.active_leader_url().as_deref(),
            Some("http://node-a:9095")
        );

        // Native PutMode::Update renewal succeeds for Active
        assert!(!ha_a.step_election().await);
        assert!(ha_a.is_active());

        // Release via native PutMode::Update -> B takes over with epoch=2
        ha_a.release_lease().await;
        assert!(ha_b.step_election().await);
        assert!(ha_b.is_active());
        assert_eq!(ha_b.snapshot().epoch, 2);

        // Verify prefix path isolation on InMemory state replication
        ha_b.persist_bundle_remote("default", 1, r#"{"version":1,"config_toml":""}"#)
            .await
            .unwrap();
        ha_b.persist_group_meta_remote("default", r#"{"name":"default","active_version":1}"#)
            .await
            .unwrap();
        let groups = ha_a.load_remote_groups().await.unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].0, "default");
        assert_eq!(groups[0].2.len(), 1);
    }

    #[test]
    fn ha_coordinator_rejects_empty_store_uri_and_bad_group_names() {
        let cfg = LeaderHaConfig {
            enabled: true,
            store_uri: String::new(),
            ..Default::default()
        };
        assert!(HaCoordinator::new(&cfg).is_err());
        assert!(validate_ha_group_name("../escape").is_err());
        assert!(validate_ha_group_name("").is_err());
        assert!(validate_ha_group_name("prod-us_1.0").is_ok());
        assert_eq!(parse_bundle_json_filename("v42.json"), Some(42));
        assert_eq!(parse_bundle_json_filename("v0.json"), None);
        assert_eq!(parse_bundle_json_filename("meta.json"), None);
    }

    #[tokio::test]
    async fn file_store_cas_lock_contention_expired_lock_reclaim_and_remote_group_edge_cases() {
        let dir = std::env::temp_dir().join(format!("hallow-ha-lock-edge-{}", unix_now_ns()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let uri = format!("file://{}", dir.display());

        let cfg = LeaderHaConfig {
            enabled: true,
            store_uri: uri,
            node_id: "node-edge".to_owned(),
            advertise_url: "http://node-edge:9095".to_owned(),
            lease_ttl_ms: 1_000,
            renew_interval_ms: 250,
            ..Default::default()
        };
        let ha = HaCoordinator::new(&cfg).unwrap();

        // Empty store returns 0 remote groups cleanly; version 0 is rejected.
        assert!(ha.load_remote_groups().await.unwrap().is_empty());
        assert!(ha.persist_bundle_remote("default", 0, "{}").await.is_err());

        // Acquire initial lease, then plant a live CAS lock -> renewal must observe contention & demote.
        assert!(ha.step_election().await);
        assert!(ha.is_active());
        let future_lock = format!(
            "{{\"owner\":\"other\",\"expires_unix_ms\":{}}}",
            unix_now_ms() + 60_000
        );
        ha.store
            .put(&ha.lock_path, PutPayload::from(Bytes::from(future_lock)))
            .await
            .unwrap();
        assert!(!ha.step_election().await);
        assert!(!ha.is_active());

        // Plant an expired CAS lock -> next renewal/takeover reclaims stale lock cleanly.
        let expired_lock = r#"{"owner":"dead","expires_unix_ms":1}"#.to_owned();
        ha.store
            .put(&ha.lock_path, PutPayload::from(Bytes::from(expired_lock)))
            .await
            .unwrap();
        // Force lease expiry so step_election attempts CAS update through the lockfile path.
        let expired_lease = HaLeaseRecord {
            leader_id: "other-dead".to_owned(),
            advertise_url: "http://other:9095".to_owned(),
            epoch: 1,
            expires_unix_ms: 1,
            key: String::new(),
        };
        ha.store
            .put(
                &ha.lease_path,
                PutPayload::from(Bytes::from(expired_lease.to_json())),
            )
            .await
            .unwrap();
        // First step detects and deletes the expired lockfile.
        let _ = ha.step_election().await;
        // Second step succeeds cleanly after stale lock removal.
        assert!(ha.step_election().await);
        assert!(ha.is_active());
        assert_eq!(ha.snapshot().epoch, 2);

        // Non-meta directories and stray files inside state/groups are skipped safely.
        ha.store
            .put(
                &join_prefixed_path(&ha.prefix, "state/groups/nometa/v1.json"),
                PutPayload::from(Bytes::from_static(b"{}")),
            )
            .await
            .unwrap();
        ha.store
            .put(
                &join_prefixed_path(&ha.prefix, "state/groups/valid/meta.json"),
                PutPayload::from(Bytes::from_static(b"{\"name\":\"valid\"}")),
            )
            .await
            .unwrap();
        ha.store
            .put(
                &join_prefixed_path(&ha.prefix, "state/groups/valid/stray.txt"),
                PutPayload::from(Bytes::from_static(b"ignored")),
            )
            .await
            .unwrap();
        let groups = ha.load_remote_groups().await.unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].0, "valid");
        assert!(groups[0].2.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_leader_that_cannot_renew_stops_before_another_one_starts() {
        let store: Arc<dyn ObjectStore> = Arc::new(object_store::memory::InMemory::new());
        let leader = |name: &str| {
            let cfg = LeaderHaConfig {
                enabled: true,
                node_id: name.to_owned(),
                lease_ttl_ms: 1_000,
                ..LeaderHaConfig::default()
            };
            HaCoordinator::with_store(&cfg, Arc::clone(&store), "leaders")
        };
        let (first, second) = (leader("first"), leader("second"));
        assert!(first.step_election().await);
        let save = async |by: &HaCoordinator, text: &str| {
            let bundle = by.persist_bundle_remote("web", 1, text).await;
            bundle.and(by.persist_group_meta_remote("web", "{}").await)
        };
        save(&first, "one").await.unwrap();
        save(&first, "one").await.unwrap();
        tokio::time::sleep(Duration::from_millis(800)).await;
        assert!(!first.is_active());
        assert!(!second.step_election().await);
        assert!(save(&first, "one").await.is_err());

        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(second.step_election().await);
        // A version that is there already stays as it is.
        let error = save(&second, "two").await.unwrap_err();
        assert!(error.contains("version 1 of 'web'"), "{error}");
        assert!(!first.step_election().await);
        assert!(!first.is_active() && second.is_active());
    }
}
