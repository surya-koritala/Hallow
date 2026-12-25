//! Lock-free, fixed-memory OTLP Metrics Cardinality Firewall.
//!
//! Architecture:
//! - Pre-allocated pool of `CardinalitySlot`s sized strictly by `cardinality.max_cardinality_mem`
//!   so tracking millions of rogue labels can NEVER OOM.
//! - Each slot embeds a lock-free `AtomicHll` (`p = 10` -> 1,024 `AtomicU8` registers,
//!   ~3.25% standard error across 10..10M+ distinct values) plus a 32-slot lock-free
//!   `HeavyHitterSet` that locks in known-good frequent label values prior to a breach.
//! - Clean metric batches pass through with **zero heap allocations and zero memcpy**
//!   (`Cow::Borrowed`). Only batches with an active quarantined label are wire-rewritten
//!   (replacing overflowing values with `"__overflow__"` or dropping the tag) while
//!   preserving 100% valid OTLP Protobuf framing.

use crate::config::{CardinalityAction, CardinalityConfig, LogLevel};
use crate::obslog;
use crate::wire::{
    MAX_WIRE_DEPTH, WireError, append_len_field, encode_varint, extract_resource_service_name,
    hash_label_value, hash_metric_label_key, read_len_delimited, read_tag,
    scan_export_metrics_request, scan_kv_raw, skip_field,
};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

const HLL_P: u32 = 10;
const HLL_M: usize = 1 << HLL_P; // 1,024 registers (1 KiB per slot)
const HLL_MASK: usize = HLL_M - 1;
const HEAVY_HITTER_CAP: usize = 32;
const MAX_ALERT_RECORDS: usize = 256;

const WIRE_LEN: u8 = 2;

/// Lock-free `HyperLogLog` (`p = 10`, `1,024` `AtomicU8` registers, zero `unsafe`).
#[derive(Debug)]
pub struct AtomicHll {
    registers: [AtomicU8; HLL_M],
}

impl Default for AtomicHll {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicHll {
    /// Construct a zeroed lock-free HLL register array.
    pub fn new() -> Self {
        Self {
            registers: std::array::from_fn(|_| AtomicU8::new(0)),
        }
    }

    /// Observe a 64-bit uniformly mixed value hash lock-free (`O(1)` atomic `fetch_max`).
    #[inline]
    pub fn observe(&self, hash: u64) {
        #[allow(clippy::cast_possible_truncation)]
        let idx = (hash as usize) & HLL_MASK;
        let remaining = hash >> HLL_P;
        // rho = number of leading zeros in remaining (64 - HLL_P) bits + 1, clamped to 1..=55.
        let lz = remaining.leading_zeros().saturating_sub(HLL_P);
        #[allow(clippy::cast_possible_truncation)]
        let rho = (lz + 1).min(55) as u8;
        self.registers[idx].fetch_max(rho, Ordering::Relaxed);
    }

    /// Estimate distinct cardinality with exact linear-counting small-range correction.
    #[allow(
        clippy::cast_precision_loss,
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss
    )]
    pub fn estimate(&self) -> u64 {
        let mut inv_sum = 0.0f64;
        let mut zeros = 0usize;
        for reg in &self.registers {
            let v = reg.load(Ordering::Relaxed);
            if v == 0 {
                zeros += 1;
            }
            inv_sum += f64::from(1.0f32) / (1u64 << v) as f64;
        }
        // alpha_m for m = 1024: 0.7213 / (1 + 1.079 / m)
        let m = HLL_M as f64;
        let alpha_m = 0.7213 / (1.0 + 1.079 / m);
        let raw = alpha_m * m * m / inv_sum;

        if raw <= 2.5 * m && zeros > 0 {
            (m * (m / zeros as f64).ln()).round() as u64
        } else {
            raw.round() as u64
        }
    }

    /// Clear all registers lock-free for a fresh tumbling window.
    pub fn reset(&self) {
        for reg in &self.registers {
            reg.store(0, Ordering::Relaxed);
        }
    }
}

/// Fixed 32-entry lock-free set locking in legitimate high-frequency values seen pre-breach.
#[derive(Debug)]
struct HeavyHitterSet {
    hashes: [AtomicU64; HEAVY_HITTER_CAP],
}

impl HeavyHitterSet {
    fn new() -> Self {
        Self {
            hashes: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    /// Insert `val_hash` if space remains (only called while healthy before quarantine).
    #[inline]
    fn record_if_room(&self, val_hash: u64) {
        let h = if val_hash == 0 { 1 } else { val_hash };
        for slot in &self.hashes {
            let cur = slot.load(Ordering::Relaxed);
            if cur == h {
                return;
            }
            if cur == 0
                && slot
                    .compare_exchange(0, h, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok()
            {
                return;
            }
        }
    }

    /// Returns `true` if `val_hash` is a preserved legitimate heavy-hitter value.
    #[inline]
    fn contains(&self, val_hash: u64) -> bool {
        let h = if val_hash == 0 { 1 } else { val_hash };
        for slot in &self.hashes {
            let cur = slot.load(Ordering::Relaxed);
            if cur == h {
                return true;
            }
            if cur == 0 {
                return false;
            }
        }
        false
    }

    fn reset(&self) {
        for slot in &self.hashes {
            slot.store(0, Ordering::Relaxed);
        }
    }
}

/// One fixed-size lock-free cardinality tracking slot (~1.3 KiB).
#[derive(Debug)]
struct CardinalitySlot {
    key_hash: AtomicU64,
    epoch: AtomicU64,
    observations: AtomicU64,
    quarantined: AtomicBool,
    hll: AtomicHll,
    heavy_hitters: HeavyHitterSet,
}

impl CardinalitySlot {
    fn new() -> Self {
        Self {
            key_hash: AtomicU64::new(0),
            epoch: AtomicU64::new(0),
            observations: AtomicU64::new(0),
            quarantined: AtomicBool::new(false),
            hll: AtomicHll::new(),
            heavy_hitters: HeavyHitterSet::new(),
        }
    }

    fn reset_contents(&self) {
        self.hll.reset();
        self.heavy_hitters.reset();
        self.observations.store(0, Ordering::Relaxed);
        self.quarantined.store(false, Ordering::Release);
    }

    fn reset_for_epoch(&self, new_epoch: u64) {
        self.reset_contents();
        self.epoch.store(new_epoch, Ordering::Release);
    }
}

/// Cardinality decision for a single `(metric, label_key, label_value)` observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LabelDecision {
    Allow,
    Quarantine,
}

/// Structured breach counter entry emitted on Prometheus `/metrics`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BreachRecord {
    pub service: String,
    pub metric: String,
    pub label_key: String,
    pub quarantined_count: u64,
}

/// Lock-free aggregate firewall counters exposed via `/metrics`.
#[derive(Debug, Default)]
pub struct CardinalityMetrics {
    pub requests_processed: AtomicU64,
    pub datapoints_scanned: AtomicU64,
    pub attributes_scanned: AtomicU64,
    pub attributes_quarantined: AtomicU64,
    pub batches_rewritten: AtomicU64,
    pub wire_scan_errors: AtomicU64,
}

#[derive(Debug)]
struct CardinalityPolicy {
    enabled: bool,
    action: CardinalityAction,
    default_cap: u32,
    window_secs: u64,
    allowlist_keys: HashSet<Box<[u8]>>,
    metric_overrides: BTreeMap<Box<[u8]>, u32>,
}

impl CardinalityPolicy {
    fn from_config(cfg: &CardinalityConfig) -> Self {
        let allowlist_keys = cfg
            .allowlist_keys
            .iter()
            .map(|k| k.as_bytes().to_vec().into_boxed_slice())
            .collect();
        let metric_overrides = cfg
            .metric_overrides
            .iter()
            .map(|(m, &cap)| (m.as_bytes().to_vec().into_boxed_slice(), cap))
            .collect();
        Self {
            enabled: cfg.enabled,
            action: cfg.action,
            default_cap: cfg.default_max_label_cardinality,
            window_secs: cfg.window_interval.as_duration().as_secs().max(1),
            allowlist_keys,
            metric_overrides,
        }
    }
}

/// Fixed-memory, lock-free OTLP Metrics Cardinality Firewall.
#[derive(Debug)]
pub struct CardinalityFirewall {
    policy: RwLock<Arc<CardinalityPolicy>>,
    slots: Box<[CardinalitySlot]>,
    mask: usize,
    metrics: CardinalityMetrics,
    /// Bounded alert registry (max 256 active `(service, metric, label_key)` entries).
    breaches: Mutex<BTreeMap<(String, String, String), u64>>,
}

impl CardinalityFirewall {
    /// Pre-allocate the fixed-memory lock-free cardinality tracker up front.
    ///
    /// When `cfg.enabled == false`, allocates only the minimal 64-slot standby table (~80 KiB)
    /// instead of the full `max_cardinality_mem` slab so edge agents stay ultra-low-RAM.
    pub fn new(cfg: &CardinalityConfig) -> Self {
        let slot_count = if cfg.enabled {
            let mem_bytes =
                usize::try_from(cfg.max_cardinality_mem.as_u64()).unwrap_or(16 * 1024 * 1024);
            let slot_size = std::mem::size_of::<CardinalitySlot>().max(1);
            let raw_slots = (mem_bytes / slot_size).clamp(64, 65_536);
            let pow2_slots = (raw_slots + 1).next_power_of_two() / 2;
            pow2_slots.max(64)
        } else {
            64
        };

        let slots: Box<[CardinalitySlot]> = (0..slot_count)
            .map(|_| CardinalitySlot::new())
            .collect::<Vec<_>>()
            .into_boxed_slice();

        Self {
            policy: RwLock::new(Arc::new(CardinalityPolicy::from_config(cfg))),
            slots,
            mask: slot_count - 1,
            metrics: CardinalityMetrics::default(),
            breaches: Mutex::new(BTreeMap::new()),
        }
    }

    #[inline]
    fn policy_snapshot(&self) -> Arc<CardinalityPolicy> {
        Arc::clone(
            &self
                .policy
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// Hot-reload cardinality policy fields (caps, action, allowlist, overrides, enablement)
    /// without reallocating the fixed HLL slot table.
    pub fn reload(&self, cfg: &CardinalityConfig) {
        let next = Arc::new(CardinalityPolicy::from_config(cfg));
        let mut guard = self
            .policy
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let raised_cap =
            next.default_cap > guard.default_cap || next.metric_overrides != guard.metric_overrides;
        *guard = Arc::clone(&next);
        drop(guard);

        // If caps were raised, immediately clear quarantine bits on slots now within budget.
        if raised_cap {
            let cap_u64 = u64::from(next.default_cap);
            for slot in &self.slots {
                if slot.quarantined.load(Ordering::Acquire) && slot.hll.estimate() <= cap_u64 {
                    slot.quarantined.store(false, Ordering::Release);
                }
            }
        }
    }

    /// Number of pre-allocated lock-free HLL slots.
    pub fn slot_count(&self) -> usize {
        self.slots.len()
    }

    /// Reference to atomic firewall metrics.
    pub fn metrics(&self) -> &CardinalityMetrics {
        &self.metrics
    }

    /// Snapshot all active quarantined `(service, metric, label_key)` alert records.
    pub fn active_breaches(&self) -> Vec<BreachRecord> {
        let Ok(guard) = self.breaches.lock() else {
            return Vec::new();
        };
        guard
            .iter()
            .map(|((service, metric, label_key), &count)| BreachRecord {
                service: service.clone(),
                metric: metric.clone(),
                label_key: label_key.clone(),
                quarantined_count: count,
            })
            .collect()
    }

    /// Render firewall counters & per-breach alert series in Prometheus text format.
    pub fn render_prometheus(&self, out: &mut String) {
        let m = &self.metrics;
        let _ = writeln!(
            out,
            "hallow_metrics_requests_accepted_total {}",
            m.requests_processed.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "hallow_metrics_datapoints_scanned_total {}",
            m.datapoints_scanned.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "hallow_metrics_attributes_scanned_total {}",
            m.attributes_scanned.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "hallow_metrics_attributes_quarantined_total {}",
            m.attributes_quarantined.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "hallow_metrics_batches_rewritten_total {}",
            m.batches_rewritten.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "hallow_metrics_wire_scan_errors_total {}",
            m.wire_scan_errors.load(Ordering::Relaxed)
        );

        let breaches = self.active_breaches();
        let _ = writeln!(out, "hallow_cardinality_active_breaches {}", breaches.len());
        for b in breaches {
            let _ = writeln!(
                out,
                "hallow_cardinality_quarantined_total{{service=\"{}\",metric=\"{}\",label_key=\"{}\"}} {}",
                escape_prom_label(&b.service),
                escape_prom_label(&b.metric),
                escape_prom_label(&b.label_key),
                b.quarantined_count
            );
        }
    }

    /// Observe one `(metric_name, label_key, label_value)` lock-free and decide Allow vs Quarantine.
    #[inline]
    pub fn observe_label(
        &self,
        metric_name: &[u8],
        label_key: &[u8],
        key_hash: u64,
        val_hash: u64,
        now_unix_secs: u64,
    ) -> LabelDecision {
        let policy = self.policy_snapshot();
        self.observe_label_with_policy(
            &policy,
            metric_name,
            label_key,
            key_hash,
            val_hash,
            now_unix_secs,
        )
    }

    #[inline]
    fn observe_label_with_policy(
        &self,
        policy: &CardinalityPolicy,
        metric_name: &[u8],
        label_key: &[u8],
        key_hash: u64,
        val_hash: u64,
        now_unix_secs: u64,
    ) -> LabelDecision {
        if !policy.enabled || policy.allowlist_keys.contains(label_key) {
            return LabelDecision::Allow;
        }
        let cap = policy
            .metric_overrides
            .get(metric_name)
            .copied()
            .unwrap_or(policy.default_cap);
        let epoch = (now_unix_secs / policy.window_secs).max(1);

        let slot = self.resolve_slot(key_hash, epoch);
        let cur_epoch = slot.epoch.load(Ordering::Acquire);
        if cur_epoch < epoch
            && slot
                .epoch
                .compare_exchange(cur_epoch, epoch, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            slot.reset_contents();
        }

        if slot.quarantined.load(Ordering::Acquire) {
            if slot.heavy_hitters.contains(val_hash) {
                return LabelDecision::Allow;
            }
            return LabelDecision::Quarantine;
        }

        slot.hll.observe(val_hash);
        let obs = slot.observations.fetch_add(1, Ordering::Relaxed) + 1;
        if obs <= HEAVY_HITTER_CAP as u64 * 4 {
            slot.heavy_hitters.record_if_room(val_hash);
        }

        // Check HLL estimate periodically (every 32 observations once past cap/2, or always near cap)
        // to avoid scanning 1024 registers on every single data point!
        let cap_u64 = u64::from(cap);
        if obs >= cap_u64
            && (obs == cap_u64 || obs.trailing_zeros() >= 5)
            && slot.hll.estimate() > cap_u64
        {
            slot.quarantined.store(true, Ordering::Release);
            if !slot.heavy_hitters.contains(val_hash) {
                return LabelDecision::Quarantine;
            }
        }

        LabelDecision::Allow
    }

    /// Inspect an OTLP `ExportMetricsServiceRequest` wire buffer and return either:
    /// - `Cow::Borrowed(wire)` (**zero heap allocations, zero memcpy**) when clean or `audit_only`,
    /// - `Cow::Owned(rewritten)` with quarantined labels replaced by `"__overflow__"` or dropped.
    ///
    /// # Errors
    /// Returns [`WireError`] on malformed Protobuf framing.
    pub fn process_otlp_metrics<'a>(
        &self,
        wire: &'a [u8],
        now_unix_secs: u64,
    ) -> Result<Cow<'a, [u8]>, WireError> {
        #[derive(Clone, Copy)]
        struct PendingBreach<'b> {
            service: &'b [u8],
            metric: &'b [u8],
            label_key: &'b [u8],
            count: u64,
        }

        let policy = self.policy_snapshot();
        if !policy.enabled {
            self.metrics
                .requests_processed
                .fetch_add(1, Ordering::Relaxed);
            return Ok(Cow::Borrowed(wire));
        }

        // Pass 1 (zero heap allocations): scan & update lock-free AtomicHLLs.
        // Coalesce consecutive identical `(service, metric, label_key)` breach records so a
        // 1,000-datapoint cardinality bomb acquires the alert mutex once instead of 1,000 times.
        let mut any_quarantined = false;
        let mut batch_quarantined = 0u64;
        let mut pending_breach: Option<PendingBreach<'_>> = None;
        let stats = scan_export_metrics_request(wire, |lbl| {
            let decision = self.observe_label_with_policy(
                &policy,
                lbl.metric_name,
                lbl.label_key,
                lbl.label_key_hash,
                lbl.label_value_hash,
                now_unix_secs,
            );
            if decision == LabelDecision::Quarantine {
                any_quarantined = true;
                batch_quarantined += 1;
                match pending_breach {
                    Some(ref mut pb)
                        if pb.service == lbl.service_name
                            && pb.metric == lbl.metric_name
                            && pb.label_key == lbl.label_key =>
                    {
                        pb.count += 1;
                    }
                    Some(pb) => {
                        self.record_breach_alert(pb.service, pb.metric, pb.label_key, pb.count);
                        pending_breach = Some(PendingBreach {
                            service: lbl.service_name,
                            metric: lbl.metric_name,
                            label_key: lbl.label_key,
                            count: 1,
                        });
                    }
                    None => {
                        pending_breach = Some(PendingBreach {
                            service: lbl.service_name,
                            metric: lbl.metric_name,
                            label_key: lbl.label_key,
                            count: 1,
                        });
                    }
                }
            }
        });
        if batch_quarantined > 0 {
            self.metrics
                .attributes_quarantined
                .fetch_add(batch_quarantined, Ordering::Relaxed);
        }
        if let Some(pb) = pending_breach {
            self.record_breach_alert(pb.service, pb.metric, pb.label_key, pb.count);
        }

        let stats = match stats {
            Ok(st) => st,
            Err(err) => {
                self.metrics
                    .wire_scan_errors
                    .fetch_add(1, Ordering::Relaxed);
                return Err(err);
            }
        };

        self.metrics
            .requests_processed
            .fetch_add(1, Ordering::Relaxed);

        self.metrics
            .datapoints_scanned
            .fetch_add(stats.datapoints_scanned, Ordering::Relaxed);
        self.metrics
            .attributes_scanned
            .fetch_add(stats.attributes_scanned, Ordering::Relaxed);

        if !any_quarantined || policy.action == CardinalityAction::AuditOnly {
            return Ok(Cow::Borrowed(wire));
        }

        // Pass 2 (only on breached batches): rewrite offending attributes on the wire!
        let rewritten = self.rewrite_export_metrics_request(&policy, wire, now_unix_secs)?;
        self.metrics
            .batches_rewritten
            .fetch_add(1, Ordering::Relaxed);
        Ok(Cow::Owned(rewritten))
    }

    #[inline]
    fn resolve_slot(&self, key_hash: u64, epoch: u64) -> &CardinalitySlot {
        let kh = if key_hash == 0 { 1 } else { key_hash };
        #[allow(clippy::cast_possible_truncation)]
        let start = (kh as usize) & self.mask;

        for probe in 0..4usize {
            let slot = &self.slots[(start + probe) & self.mask];
            let cur = slot.key_hash.load(Ordering::Acquire);
            if cur == kh {
                return slot;
            }
            if cur == 0
                && slot
                    .key_hash
                    .compare_exchange(0, kh, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            {
                slot.reset_for_epoch(epoch);
                return slot;
            }
            // Reclaim stale slot from an older window if all probes are busy.
            if slot.epoch.load(Ordering::Acquire) < epoch
                && slot
                    .key_hash
                    .compare_exchange(cur, kh, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            {
                slot.reset_for_epoch(epoch);
                return slot;
            }
        }
        // Bounded fallback under extreme synthetic key flood: fold cleanly into primary bucket.
        &self.slots[start]
    }

    fn record_breach_alert(&self, service: &[u8], metric: &[u8], label_key: &[u8], delta: u64) {
        let Ok(mut guard) = self.breaches.lock() else {
            return;
        };
        let svc = std::str::from_utf8(service)
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown");
        let met = std::str::from_utf8(metric)
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown");
        let key = std::str::from_utf8(label_key)
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown");

        // Fast lookup without allocating Strings if already present!
        for ((s, m, k), cnt) in guard.iter_mut() {
            if s == svc && m == met && k == key {
                *cnt += delta;
                return;
            }
        }
        if guard.len() < MAX_ALERT_RECORDS {
            obslog::log_event(
                LogLevel::Warn,
                "cardinality_breach_detected",
                &[("service", svc), ("metric", met), ("label_key", key)],
            );
            guard.insert((svc.to_owned(), met.to_owned(), key.to_owned()), delta);
        }
    }

    fn should_quarantine_for_rewrite(
        &self,
        policy: &CardinalityPolicy,
        metric_name: &[u8],
        label_key: &[u8],
        val_raw: &[u8],
        now_unix_secs: u64,
    ) -> bool {
        if policy.allowlist_keys.contains(label_key) {
            return false;
        }
        let key_hash = hash_metric_label_key(metric_name, label_key);
        let val_hash = hash_label_value(val_raw);
        let epoch = (now_unix_secs / policy.window_secs).max(1);
        let slot = self.resolve_slot(key_hash, epoch);
        slot.quarantined.load(Ordering::Acquire) && !slot.heavy_hitters.contains(val_hash)
    }

    fn rewrite_export_metrics_request(
        &self,
        policy: &CardinalityPolicy,
        buf: &[u8],
        now_unix_secs: u64,
    ) -> Result<Vec<u8>, WireError> {
        let mut out = Vec::with_capacity(buf.len());
        let mut pos = 0;
        while pos < buf.len() {
            let field_start = pos;
            let (field_num, wire_type) = read_tag(buf, &mut pos)?;
            if field_num == 1 && wire_type == WIRE_LEN {
                let rm = read_len_delimited(buf, &mut pos)?;
                let rewritten_rm = self.rewrite_resource_metrics(policy, rm, 1, now_unix_secs)?;
                append_len_field(1, &rewritten_rm, &mut out);
            } else {
                skip_field(buf, &mut pos, wire_type)?;
                out.extend_from_slice(&buf[field_start..pos]);
            }
        }
        Ok(out)
    }

    fn rewrite_resource_metrics(
        &self,
        policy: &CardinalityPolicy,
        buf: &[u8],
        depth: usize,
        now_unix_secs: u64,
    ) -> Result<Vec<u8>, WireError> {
        if depth >= MAX_WIRE_DEPTH {
            return Err(WireError::MaxDepthExceeded);
        }
        let mut out = Vec::with_capacity(buf.len());
        let mut pos = 0;
        while pos < buf.len() {
            let field_start = pos;
            let (field_num, wire_type) = read_tag(buf, &mut pos)?;
            if field_num == 2 && wire_type == WIRE_LEN {
                let sm = read_len_delimited(buf, &mut pos)?;
                let rewritten_sm =
                    self.rewrite_scope_metrics(policy, sm, depth + 1, now_unix_secs)?;
                append_len_field(2, &rewritten_sm, &mut out);
            } else {
                skip_field(buf, &mut pos, wire_type)?;
                out.extend_from_slice(&buf[field_start..pos]);
            }
        }
        Ok(out)
    }

    fn rewrite_scope_metrics(
        &self,
        policy: &CardinalityPolicy,
        buf: &[u8],
        depth: usize,
        now_unix_secs: u64,
    ) -> Result<Vec<u8>, WireError> {
        if depth >= MAX_WIRE_DEPTH {
            return Err(WireError::MaxDepthExceeded);
        }
        let mut out = Vec::with_capacity(buf.len());
        let mut pos = 0;
        while pos < buf.len() {
            let field_start = pos;
            let (field_num, wire_type) = read_tag(buf, &mut pos)?;
            if field_num == 2 && wire_type == WIRE_LEN {
                let metric = read_len_delimited(buf, &mut pos)?;
                let rewritten_m = self.rewrite_metric(policy, metric, depth + 1, now_unix_secs)?;
                append_len_field(2, &rewritten_m, &mut out);
            } else {
                skip_field(buf, &mut pos, wire_type)?;
                out.extend_from_slice(&buf[field_start..pos]);
            }
        }
        Ok(out)
    }

    fn rewrite_metric(
        &self,
        policy: &CardinalityPolicy,
        buf: &[u8],
        depth: usize,
        now_unix_secs: u64,
    ) -> Result<Vec<u8>, WireError> {
        if depth >= MAX_WIRE_DEPTH {
            return Err(WireError::MaxDepthExceeded);
        }
        let mut metric_name: &[u8] = &[];
        let mut pos = 0;
        while pos < buf.len() {
            let (field_num, wire_type) = read_tag(buf, &mut pos)?;
            if field_num == 1 && wire_type == WIRE_LEN {
                metric_name = read_len_delimited(buf, &mut pos)?;
            } else {
                skip_field(buf, &mut pos, wire_type)?;
            }
        }

        let mut out = Vec::with_capacity(buf.len());
        pos = 0;
        while pos < buf.len() {
            let field_start = pos;
            let (field_num, wire_type) = read_tag(buf, &mut pos)?;
            match (field_num, wire_type) {
                (5 | 7 | 11, WIRE_LEN) => {
                    let c = read_len_delimited(buf, &mut pos)?;
                    let rw = self.rewrite_datapoint_container(
                        policy,
                        c,
                        7,
                        metric_name,
                        depth + 1,
                        now_unix_secs,
                    )?;
                    append_len_field(field_num, &rw, &mut out);
                }
                (9, WIRE_LEN) => {
                    let c = read_len_delimited(buf, &mut pos)?;
                    let rw = self.rewrite_datapoint_container(
                        policy,
                        c,
                        9,
                        metric_name,
                        depth + 1,
                        now_unix_secs,
                    )?;
                    append_len_field(9, &rw, &mut out);
                }
                (10, WIRE_LEN) => {
                    let c = read_len_delimited(buf, &mut pos)?;
                    let rw = self.rewrite_datapoint_container(
                        policy,
                        c,
                        1,
                        metric_name,
                        depth + 1,
                        now_unix_secs,
                    )?;
                    append_len_field(10, &rw, &mut out);
                }
                _ => {
                    skip_field(buf, &mut pos, wire_type)?;
                    out.extend_from_slice(&buf[field_start..pos]);
                }
            }
        }
        Ok(out)
    }

    fn rewrite_datapoint_container(
        &self,
        policy: &CardinalityPolicy,
        buf: &[u8],
        attr_field_num: u32,
        metric_name: &[u8],
        depth: usize,
        now_unix_secs: u64,
    ) -> Result<Vec<u8>, WireError> {
        if depth >= MAX_WIRE_DEPTH {
            return Err(WireError::MaxDepthExceeded);
        }
        let mut out = Vec::with_capacity(buf.len());
        let mut pos = 0;
        while pos < buf.len() {
            let field_start = pos;
            let (field_num, wire_type) = read_tag(buf, &mut pos)?;
            if field_num == 1 && wire_type == WIRE_LEN {
                let dp = read_len_delimited(buf, &mut pos)?;
                let rw = self.rewrite_datapoint(
                    policy,
                    dp,
                    attr_field_num,
                    metric_name,
                    depth + 1,
                    now_unix_secs,
                )?;
                append_len_field(1, &rw, &mut out);
            } else {
                skip_field(buf, &mut pos, wire_type)?;
                out.extend_from_slice(&buf[field_start..pos]);
            }
        }
        Ok(out)
    }

    fn rewrite_datapoint(
        &self,
        policy: &CardinalityPolicy,
        buf: &[u8],
        attr_field_num: u32,
        metric_name: &[u8],
        depth: usize,
        now_unix_secs: u64,
    ) -> Result<Vec<u8>, WireError> {
        if depth >= MAX_WIRE_DEPTH {
            return Err(WireError::MaxDepthExceeded);
        }
        let mut out = Vec::with_capacity(buf.len());
        let mut pos = 0;
        while pos < buf.len() {
            let field_start = pos;
            let (field_num, wire_type) = read_tag(buf, &mut pos)?;
            if field_num == attr_field_num && wire_type == WIRE_LEN {
                let kv = read_len_delimited(buf, &mut pos)?;
                let (key, val_raw) = scan_kv_raw(kv, depth + 1)?;
                if self.should_quarantine_for_rewrite(
                    policy,
                    metric_name,
                    key,
                    val_raw,
                    now_unix_secs,
                ) {
                    match policy.action {
                        CardinalityAction::RewriteOverflow => {
                            let overflow_kv = encode_overflow_kv(key);
                            append_len_field(attr_field_num, &overflow_kv, &mut out);
                        }
                        CardinalityAction::DropTag => {
                            // Omit this KeyValue attribute cleanly.
                        }
                        CardinalityAction::AuditOnly => {
                            out.extend_from_slice(&buf[field_start..pos]);
                        }
                    }
                } else {
                    out.extend_from_slice(&buf[field_start..pos]);
                }
            } else {
                skip_field(buf, &mut pos, wire_type)?;
                out.extend_from_slice(&buf[field_start..pos]);
            }
        }
        Ok(out)
    }
}

/// Encode `KeyValue { key: <key>, value: AnyValue { string_value: "__overflow__" } }`.
fn encode_overflow_kv(key: &[u8]) -> Vec<u8> {
    // AnyValue { string_value (field 1) = "__overflow__" }
    let mut any_val = Vec::with_capacity(16);
    append_len_field(1, b"__overflow__", &mut any_val);
    let mut kv = Vec::with_capacity(key.len() + any_val.len() + 8);
    append_len_field(1, key, &mut kv);
    append_len_field(2, &any_val, &mut kv);
    kv
}

fn escape_prom_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            _ => out.push(ch),
        }
    }
    out
}

/// One synthetic OTLP Sum datapoint: `(attributes, integer_value)`.
pub type SyntheticDataPoint<'a> = (&'a [(&'a [u8], &'a [u8])], i64);

/// Helper to build a synthetic OTLP `ExportMetricsServiceRequest` wire batch without `prost`
/// (reused by `hallow-benchgen` cardinality-bomb mode & tests).
pub fn encode_synthetic_metrics_batch(
    service: &[u8],
    metric_name: &[u8],
    datapoints: &[SyntheticDataPoint<'_>],
) -> Vec<u8> {
    let mut sum_body = Vec::with_capacity(datapoints.len() * 64 + 8);
    for (attrs, val) in datapoints {
        let mut dp = Vec::with_capacity(64);
        for (k, v) in *attrs {
            let mut any_v = Vec::with_capacity(v.len() + 4);
            append_len_field(1, v, &mut any_v);
            let mut kv = Vec::with_capacity(k.len() + any_v.len() + 8);
            append_len_field(1, k, &mut kv);
            append_len_field(2, &any_v, &mut kv);
            append_len_field(7, &kv, &mut dp);
        }
        // time_unix_nano (field 3, fixed64)
        encode_varint((3u64 << 3) | 1, &mut dp);
        dp.extend_from_slice(&1_700_000_000_000_000_000u64.to_le_bytes());
        // as_int (field 6, sfixed64)
        encode_varint((6u64 << 3) | 1, &mut dp);
        dp.extend_from_slice(&val.to_le_bytes());
        append_len_field(1, &dp, &mut sum_body);
    }
    // aggregation_temporality = DELTA (1), is_monotonic = true (1)
    encode_varint(2u64 << 3, &mut sum_body);
    encode_varint(1, &mut sum_body);
    encode_varint(3u64 << 3, &mut sum_body);
    encode_varint(1, &mut sum_body);

    let mut metric = Vec::with_capacity(metric_name.len() + sum_body.len() + 8);
    append_len_field(1, metric_name, &mut metric);
    append_len_field(7, &sum_body, &mut metric);

    let mut sm = Vec::with_capacity(metric.len() + 8);
    append_len_field(2, &metric, &mut sm);

    let mut res = Vec::with_capacity(service.len() + 24);
    let mut svc_any = Vec::with_capacity(service.len() + 4);
    append_len_field(1, service, &mut svc_any);
    let mut svc_kv = Vec::with_capacity(service.len() + 20);
    append_len_field(1, b"service.name", &mut svc_kv);
    append_len_field(2, &svc_any, &mut svc_kv);
    append_len_field(1, &svc_kv, &mut res);

    // Quick sanity reference to keep extract_resource_service_name used & verified
    debug_assert_eq!(extract_resource_service_name(&res).ok(), Some(service));

    let mut rm = Vec::with_capacity(res.len() + sm.len() + 8);
    append_len_field(1, &res, &mut rm);
    append_len_field(2, &sm, &mut rm);

    let mut req = Vec::with_capacity(rm.len() + 8);
    append_len_field(1, &rm, &mut req);
    req
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ByteSize, HumanDuration};
    use std::time::Duration;

    #[test]
    fn atomic_hll_stays_within_theoretical_error_across_10_to_1m_distinct() {
        let hll = AtomicHll::default();
        assert_eq!(hll.estimate(), 0);

        for target in [10u64, 100, 1_000, 10_000, 100_000, 1_000_000] {
            hll.reset();
            for i in 0..target {
                let h = hash_label_value(&i.to_le_bytes());
                hll.observe(h);
            }
            let est = hll.estimate();
            #[allow(clippy::cast_precision_loss)]
            let rel_err = ((est as f64) - (target as f64)).abs() / (target as f64);
            // Theoretical SE for p=10 is 3.25%; allow 4*SE (~13%) margin for deterministic safety.
            assert!(
                rel_err < 0.14,
                "HLL estimate for {target} was {est} (rel_err={:.2}%)",
                rel_err * 100.0
            );
        }
    }

    #[test]
    fn firewall_clean_passthrough_is_borrowed_and_quarantines_on_breach_with_window_recovery() {
        let cfg = CardinalityConfig {
            enabled: true,
            max_cardinality_mem: ByteSize::bytes(1024 * 1024),
            default_max_label_cardinality: 64,
            window_interval: HumanDuration::from_duration(Duration::from_mins(1)),
            action: CardinalityAction::RewriteOverflow,
            allowlist_keys: vec!["env".to_owned()],
            metric_overrides: BTreeMap::new(),
        };
        let fw = CardinalityFirewall::new(&cfg);
        assert!(fw.slot_count() >= 64);

        // Clean low-cardinality batch -> zero-copy Cow::Borrowed!
        let clean = encode_synthetic_metrics_batch(
            b"checkout",
            b"req_total",
            &[(&[(b"env", b"prod"), (b"user_id", b"vip_1")], 1)],
        );
        let res = fw.process_otlp_metrics(&clean, 100).unwrap();
        assert!(matches!(res, Cow::Borrowed(_)));

        // Flood 200 distinct user_ids -> triggers quarantine, preserves vip_1 heavy hitter,
        // rewrites long-tail IDs to __overflow__, and allows allowlisted `env` untouched!
        let mut quarantined_batches = 0u32;
        for i in 0..200u32 {
            let uid = format!("user_{i}");
            let batch = encode_synthetic_metrics_batch(
                b"checkout",
                b"req_total",
                &[(&[(b"env", uid.as_bytes()), (b"user_id", uid.as_bytes())], 1)],
            );
            let out = fw.process_otlp_metrics(&batch, 100).unwrap();
            if matches!(out, Cow::Owned(_)) {
                quarantined_batches += 1;
            }
        }
        assert!(quarantined_batches > 50);
        assert!(!fw.active_breaches().is_empty());

        // Legitimate heavy hitter `vip_1` stays unmasked even while `user_id` is quarantined!
        let vip = encode_synthetic_metrics_batch(
            b"checkout",
            b"req_total",
            &[(&[(b"user_id", b"vip_1")], 1)],
        );
        assert!(matches!(
            fw.process_otlp_metrics(&vip, 100).unwrap(),
            Cow::Borrowed(_)
        ));

        // Advance past window rollover (+60s -> next epoch): metric automatically recovers!
        let fresh = encode_synthetic_metrics_batch(
            b"checkout",
            b"req_total",
            &[(&[(b"user_id", b"brand_new_after_fix")], 1)],
        );
        assert!(matches!(
            fw.process_otlp_metrics(&fresh, 180).unwrap(),
            Cow::Borrowed(_)
        ));

        // Prometheus rendering includes escape handling and breach series!
        let mut prom = String::new();
        fw.render_prometheus(&mut prom);
        assert!(prom.contains("hallow_cardinality_quarantined_total{service=\"checkout\",metric=\"req_total\",label_key=\"user_id\"}"));
        assert_eq!(escape_prom_label("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
    }

    #[test]
    fn disabled_firewall_and_audit_only_pass_through_cleanly() {
        let disabled = CardinalityFirewall::new(&CardinalityConfig {
            enabled: false,
            ..Default::default()
        });
        let raw = encode_synthetic_metrics_batch(b"s", b"m", &[(&[(b"k", b"v")], 1)]);
        assert!(matches!(
            disabled.process_otlp_metrics(&raw, 10).unwrap(),
            Cow::Borrowed(_)
        ));

        // AuditOnly fires breach alerts while keeping payload borrowed/unmodified!
        let audit = CardinalityFirewall::new(&CardinalityConfig {
            enabled: true,
            max_cardinality_mem: ByteSize::bytes(1024 * 1024),
            default_max_label_cardinality: 16,
            action: CardinalityAction::AuditOnly,
            ..Default::default()
        });
        for i in 0..80u32 {
            let v = format!("id_{i}");
            let b = encode_synthetic_metrics_batch(b"svc", b"m", &[(&[(b"uid", v.as_bytes())], 1)]);
            assert!(matches!(
                audit.process_otlp_metrics(&b, 10).unwrap(),
                Cow::Borrowed(_)
            ));
        }
        assert!(!audit.active_breaches().is_empty());
        assert_eq!(audit.metrics().batches_rewritten.load(Ordering::Relaxed), 0);

        // Malformed protobuf increments wire_scan_errors cleanly.
        assert!(
            audit
                .process_otlp_metrics(
                    &[
                        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
                    ],
                    10
                )
                .is_err()
        );
        assert_eq!(audit.metrics().wire_scan_errors.load(Ordering::Relaxed), 1);
    }
}
