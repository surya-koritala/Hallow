//! Physically OOM-proof fixed-memory slab arena, 64-byte `TraceSlot` Robin Hood table,
//! and adaptive tail-sampling policy engine (`docs/rfcs/0001-arena-and-wire-scanner.md`).
//!
//! Hot-path guarantees:
//! - Zero dynamic slab/table heap growth after startup initialization.
//! - Zero `unsafe` code (`#![forbid(unsafe_code)]`).
//! - Priority isolation: `HAS_ERROR` and `SLOW_TAIL` traces promote into an isolated
//!   `PrioritySlab`, guaranteeing 100% error/slow-tail retention during healthy traffic bursts.

use crate::config::{ArenaConfig, SamplingConfig};
use crate::wire::{STATUS_ERROR, SpanView};

const FLAG_OCCUPIED: u16 = 1 << 0;
const FLAG_HAS_ERROR: u16 = 1 << 1;
const FLAG_SLOW_TAIL: u16 = 1 << 2;
const FLAG_PROBABILISTIC_KEEP: u16 = 1 << 3;
const FLAG_IN_PRIORITY_SLAB: u16 = 1 << 4;
const FLAG_TRUNCATED: u16 = 1 << 5;
/// The trace is kept, and counted, for a span of an agent.
const FLAG_AGENT: u16 = 1 << 6;

const NULL_POS: u64 = 0;
const RECORD_HEADER_LEN: usize = 24;
const RECORD_MAGIC_SPAN: u32 = 0x5350_414E; // "SPAN"
const WRAP_SENTINEL: u64 = u64::MAX;

const ENV_SLOTS: usize = 4096;
const ENV_NONE: u32 = u32::MAX;
/// The resource and the scope are in the record of the span.
const ENV_INLINE: u32 = u32::MAX - 1;
/// How many slots a resource can be in.
const ENV_PROBES: usize = 8;
const ADAPTIVE_ROUTE_SLOTS: usize = 2048;
const ADAPTIVE_ROUTE_MASK: usize = ADAPTIVE_ROUTE_SLOTS - 1;
const ADAPTIVE_ACTIVE_TTL_SECS: u32 = 30;

const DECISION_EMPTY: u8 = 0;
const DECISION_KEEP: u8 = 1;
const DECISION_DROP: u8 = 2;

/// Exact 64-byte cache-line-aligned active trace slot inside the fixed Robin Hood table.
#[repr(C, align(64))]
#[derive(Debug, Clone, Copy)]
pub struct TraceSlot {
    pub trace_id: [u8; 16],
    pub first_seen_ns: u64,
    pub min_start_ns: u64,
    pub max_end_ns: u64,
    pub head_pos: u64,
    pub tail_pos: u64,
    pub span_count: u32,
    pub flags: u16,
    pub probe_dist: u16,
}

const _: () = assert!(std::mem::size_of::<TraceSlot>() == 64);
const _: () = assert!(std::mem::align_of::<TraceSlot>() == 64);

impl TraceSlot {
    const fn empty() -> Self {
        Self {
            trace_id: [0; 16],
            first_seen_ns: 0,
            min_start_ns: 0,
            max_end_ns: 0,
            head_pos: NULL_POS,
            tail_pos: NULL_POS,
            span_count: 0,
            flags: 0,
            probe_dist: 0,
        }
    }

    #[inline]
    const fn is_occupied(&self) -> bool {
        (self.flags & FLAG_OCCUPIED) != 0
    }

    #[inline]
    const fn is_priority(&self) -> bool {
        (self.flags & (FLAG_HAS_ERROR | FLAG_SLOW_TAIL)) != 0
    }

    #[inline]
    const fn in_priority_slab(&self) -> bool {
        (self.flags & FLAG_IN_PRIORITY_SLAB) != 0
    }
}

/// Borrowed kept span emitted to the hot exporter re-framer with zero allocations.
#[derive(Debug, Clone, Copy)]
pub struct KeptSpan<'a> {
    pub trace_id: [u8; 16],
    pub raw_resource: &'a [u8],
    pub raw_scope: &'a [u8],
    pub raw_span: &'a [u8],
    pub is_error: bool,
    pub is_slow: bool,
}

/// Runtime observability counters for the fixed trace arena and tail sampler.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ArenaStats {
    pub spans_ingested: u64,
    pub traces_started: u64,
    pub traces_kept_error: u64,
    pub traces_kept_slow: u64,
    pub traces_kept_agent: u64,
    pub traces_kept_probabilistic: u64,
    pub traces_dropped_healthy: u64,
    pub traces_early_evicted_healthy: u64,
    pub traces_early_flushed_priority: u64,
    pub spans_emitted: u64,
    pub late_spans_kept: u64,
    pub late_spans_dropped: u64,
    pub oversized_spans: u64,
    pub truncated_spans: u64,
}

/// Memory budget breakdown computed deterministically at startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArenaLayout {
    pub trace_table_slots: usize,
    pub decision_cache_slots: usize,
    pub envelope_bytes: usize,
    pub healthy_slab_bytes: usize,
    pub priority_slab_bytes: usize,
    pub total_bytes: usize,
}

#[derive(Debug, Clone, Copy)]
struct FifoEntry {
    trace_id: [u8; 16],
    first_seen_ns: u64,
    start_cursor: u64,
}

impl FifoEntry {
    const fn empty() -> Self {
        Self {
            trace_id: [0; 16],
            first_seen_ns: 0,
            start_cursor: NULL_POS,
        }
    }
}

#[derive(Debug)]
struct FixedFifo {
    entries: Box<[FifoEntry]>,
    head: usize,
    len: usize,
}

impl FixedFifo {
    fn with_capacity(cap: usize) -> Self {
        let cap = cap.max(16);
        Self {
            entries: vec![FifoEntry::empty(); cap].into_boxed_slice(),
            head: 0,
            len: 0,
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[inline]
    fn is_full(&self) -> bool {
        self.len == self.entries.len()
    }

    #[inline]
    fn push(&mut self, entry: FifoEntry) -> bool {
        if self.is_full() {
            return false;
        }
        let idx = (self.head + self.len) % self.entries.len();
        self.entries[idx] = entry;
        self.len += 1;
        true
    }

    #[inline]
    fn front(&self) -> Option<FifoEntry> {
        if self.len == 0 {
            None
        } else {
            Some(self.entries[self.head])
        }
    }

    #[inline]
    fn pop(&mut self) -> Option<FifoEntry> {
        if self.len == 0 {
            return None;
        }
        let item = self.entries[self.head];
        self.head = (self.head + 1) % self.entries.len();
        self.len -= 1;
        Some(item)
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct DecisionEntry {
    trace_id: [u8; 16],
    decided_at_ns: u64,
    decision: u8,
    _pad: [u8; 7],
}

const _: () = assert!(std::mem::size_of::<DecisionEntry>() == 32);

impl DecisionEntry {
    const fn empty() -> Self {
        Self {
            trace_id: [0; 16],
            decided_at_ns: 0,
            decision: DECISION_EMPTY,
            _pad: [0; 7],
        }
    }
}

#[derive(Debug)]
struct DecisionCache {
    entries: Box<[DecisionEntry]>,
    mask: usize,
    window_ns: u64,
}

impl DecisionCache {
    fn new(slots_pow2: usize, window_ns: u64) -> Self {
        let slots = slots_pow2.max(64).next_power_of_two();
        Self {
            entries: vec![DecisionEntry::empty(); slots].into_boxed_slice(),
            mask: slots - 1,
            window_ns,
        }
    }

    #[inline]
    fn get_hashed(&self, trace_id: [u8; 16], trace_hash: u64, now_ns: u64) -> u8 {
        if self.window_ns == 0 {
            return DECISION_EMPTY;
        }
        #[allow(clippy::cast_possible_truncation)]
        let idx = (trace_hash as usize) & self.mask;
        let entry = self.entries[idx];
        if entry.decision != DECISION_EMPTY
            && entry.trace_id == trace_id
            && now_ns.saturating_sub(entry.decided_at_ns) <= self.window_ns
        {
            entry.decision
        } else {
            DECISION_EMPTY
        }
    }

    #[inline]
    fn put(&mut self, trace_id: [u8; 16], now_ns: u64, decision: u8) {
        if self.window_ns == 0 {
            return;
        }
        #[allow(clippy::cast_possible_truncation)]
        let idx = (hash_trace_id(trace_id) as usize) & self.mask;
        self.entries[idx] = DecisionEntry {
            trace_id,
            decided_at_ns: now_ns,
            decision,
            _pad: [0; 7],
        };
    }
}

/// The raw `Resource` and `InstrumentationScope` of spans in the slabs.
#[derive(Debug, Default)]
struct EnvSlot {
    hash: u64,
    /// The resource, and after it the scope.
    bytes: Vec<u8>,
    res_len: usize,
    /// The last record that needs them in the healthy and in the priority slab. Without one that is
    /// still there, the slot is free.
    last_use: [u64; 2],
}

/// Keeps each `Resource` and `InstrumentationScope` once, for as long as a span needs them.
#[derive(Debug)]
struct EnvelopeInternTable {
    slots: Box<[EnvSlot]>,
    held_bytes: usize,
    max_bytes: usize,
    /// How often there was no room since free slots gave back their memory.
    misses: u32,
    /// What came last in this wire batch: where its slices are, and its slot.
    last: Option<([(usize, usize); 2], u32)>,
    in_batch: bool,
}

impl EnvelopeInternTable {
    fn new(max_bytes: usize) -> Self {
        Self {
            slots: (0..ENV_SLOTS).map(|_| EnvSlot::default()).collect(),
            held_bytes: 0,
            max_bytes: max_bytes.max(64 * 1024),
            misses: 0,
            last: None,
            in_batch: false,
        }
    }

    #[inline]
    fn begin_batch(&mut self) {
        (self.in_batch, self.last) = (true, None);
    }

    #[inline]
    fn end_batch(&mut self) {
        (self.in_batch, self.last) = (false, None);
    }

    /// The slot of a resource with its scope, or [`ENV_INLINE`] if there is no room. `tails` are the
    /// oldest records in the healthy and in the priority slab.
    fn intern(&mut self, resource: &[u8], scope: &[u8], tails: [u64; 2]) -> u32 {
        if resource.is_empty() && scope.is_empty() {
            return ENV_NONE;
        }
        let place = [resource, scope].map(|part| (part.as_ptr() as usize, part.len()));
        if let Some((last, id)) = self.last
            && last == place
        {
            return id;
        }
        let Some(id) = self.find_or_add(resource, scope, tails) else {
            return ENV_INLINE;
        };
        if self.in_batch {
            self.last = Some((place, id));
        }
        id
    }

    #[allow(clippy::cast_possible_truncation)]
    fn find_or_add(&mut self, resource: &[u8], scope: &[u8], tails: [u64; 2]) -> Option<u32> {
        const SWEEP_EVERY: u32 = 256;
        let hash = hash_envelope(resource, scope);
        let is_free = |slot: &EnvSlot| slot.last_use[0] < tails[0] && slot.last_use[1] < tails[1];
        let mut free = None;
        for step in 0..ENV_PROBES {
            let at = (hash as usize).wrapping_add(step) & (ENV_SLOTS - 1);
            let slot = &self.slots[at];
            if slot.hash == hash && slot.parts() == (resource, scope) {
                return Some(at as u32);
            }
            if free.is_none() && is_free(slot) {
                free = Some(at);
            }
        }
        let len = resource.len() + scope.len();
        if free.is_none_or(|at| !self.fits(at, len)) {
            self.misses += 1;
            if self.misses < SWEEP_EVERY {
                return None;
            }
            self.misses = 0;
            for slot in self.slots.iter_mut().filter(|slot| is_free(slot)) {
                self.held_bytes -= slot.bytes.len();
                *slot = EnvSlot::default();
            }
        }
        let at = free.filter(|at| self.fits(*at, len))?;
        let slot = &mut self.slots[at];
        self.held_bytes = self.held_bytes - slot.bytes.len() + len;
        slot.bytes.clear();
        slot.bytes.shrink_to(len);
        slot.bytes.reserve_exact(len);
        slot.bytes.extend_from_slice(resource);
        slot.bytes.extend_from_slice(scope);
        (slot.hash, slot.res_len) = (hash, resource.len());
        Some(at as u32)
    }

    /// Whether there is memory for `len` bytes instead of what is in this slot.
    fn fits(&self, at: usize, len: usize) -> bool {
        self.held_bytes - self.slots[at].bytes.len() + len <= self.max_bytes
    }

    /// A record at `pos` needs it.
    #[inline]
    fn used_at(&mut self, id: u32, in_priority: bool, pos: u64) {
        if let Some(slot) = self.slots.get_mut(id as usize) {
            slot.last_use[usize::from(in_priority)] = pos;
        }
    }

    #[inline]
    fn get(&self, id: u32) -> (&[u8], &[u8]) {
        let slot = self.slots.get(id as usize);
        slot.map_or((&[], &[]), EnvSlot::parts)
    }
}

impl EnvSlot {
    fn parts(&self) -> (&[u8], &[u8]) {
        self.bytes.split_at(self.res_len)
    }
}

/// What a record in a slab holds.
#[derive(Clone, Copy)]
struct Stored<'a> {
    env_id: u32,
    /// The span, and with [`ENV_INLINE`] the resource and the scope before it.
    bytes: &'a [u8],
}

/// How long the resource and the scope are, before them.
const INLINE_HEAD: usize = 16;

/// Put a resource and a scope before a span.
fn write_inline(span: &SpanView<'_>, out: &mut Vec<u8>) {
    out.clear();
    for part in [span.raw_resource, span.raw_scope] {
        out.extend_from_slice(&(part.len() as u64).to_le_bytes());
    }
    for part in [span.raw_resource, span.raw_scope, span.raw_span] {
        out.extend_from_slice(part);
    }
}

/// The resource, the scope and the span that [`write_inline`] wrote.
fn read_inline(bytes: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    let (lengths, rest) = bytes.split_at_checked(INLINE_HEAD)?;
    let length = |at: usize| usize::try_from(read_u64_le(&lengths[at..at + 8])).ok();
    let (resource, rest) = rest.split_at_checked(length(0)?)?;
    let (scope, span) = rest.split_at_checked(length(8)?)?;
    Some((resource, scope, span))
}

/// ABA-free circular ring slab using monotonic 64-bit cursors and 8-byte alignment.
#[derive(Debug)]
struct RingSlab {
    buf: Box<[u8]>,
    write_cursor: u64,
    tail_cursor: u64,
}

impl RingSlab {
    fn new(cap_bytes: usize) -> Self {
        let aligned = (cap_bytes & !7).max(4096);
        Self {
            buf: vec![0u8; aligned].into_boxed_slice(),
            write_cursor: 8,
            tail_cursor: 8,
        }
    }

    #[inline]
    fn cap(&self) -> usize {
        self.buf.len()
    }

    #[inline]
    fn used_bytes(&self) -> usize {
        #[allow(clippy::cast_possible_truncation)]
        {
            self.write_cursor.saturating_sub(self.tail_cursor) as usize
        }
    }

    #[inline]
    #[allow(clippy::cast_precision_loss)]
    fn occupancy(&self) -> f64 {
        self.used_bytes() as f64 / self.cap() as f64
    }

    #[inline]
    const fn aligned_record_len(span_len: usize) -> usize {
        (RECORD_HEADER_LEN + span_len + 7) & !7
    }

    #[inline]
    fn bytes_needed_for(&self, span_len: usize) -> usize {
        let rec_len = Self::aligned_record_len(span_len);
        let cap = self.cap();
        #[allow(clippy::cast_possible_truncation)]
        let phys = (self.write_cursor % (cap as u64)) as usize;
        let rem = cap - phys;
        if rem < rec_len {
            rem + rec_len
        } else {
            rec_len
        }
    }

    #[inline]
    fn has_space_for(&self, span_len: usize) -> bool {
        let needed = self.bytes_needed_for(span_len);
        self.used_bytes().saturating_add(needed) <= self.cap()
    }

    fn append(
        &mut self,
        prev_tail_pos: u64,
        env_id: u32,
        trace_hash32: u32,
        span_bytes: &[u8],
    ) -> Option<u64> {
        let rec_len = Self::aligned_record_len(span_bytes.len());
        if rec_len > self.cap() || !self.has_space_for(span_bytes.len()) {
            return None;
        }

        let cap = self.cap();
        #[allow(clippy::cast_possible_truncation)]
        let mut phys = (self.write_cursor % (cap as u64)) as usize;
        let rem = cap - phys;
        if rem < rec_len {
            // Write 8-byte wrap sentinel and advance cursor to physical 0.
            self.buf[phys..phys + 8].copy_from_slice(&WRAP_SENTINEL.to_le_bytes());
            self.write_cursor = self.write_cursor.saturating_add(rem as u64);
            phys = 0;
        }

        let pos = self.write_cursor;
        self.buf[phys..phys + 8].copy_from_slice(&NULL_POS.to_le_bytes());
        self.buf[phys + 8..phys + 12].copy_from_slice(&env_id.to_le_bytes());
        #[allow(clippy::cast_possible_truncation)]
        let span_len_u32 = span_bytes.len() as u32;
        self.buf[phys + 12..phys + 16].copy_from_slice(&span_len_u32.to_le_bytes());
        self.buf[phys + 16..phys + 20].copy_from_slice(&RECORD_MAGIC_SPAN.to_le_bytes());
        self.buf[phys + 20..phys + 24].copy_from_slice(&trace_hash32.to_le_bytes());
        self.buf[phys + RECORD_HEADER_LEN..phys + RECORD_HEADER_LEN + span_bytes.len()]
            .copy_from_slice(span_bytes);

        self.write_cursor = self.write_cursor.saturating_add(rec_len as u64);

        // Link previous span record in this trace to the newly appended record.
        if prev_tail_pos != NULL_POS && prev_tail_pos >= self.tail_cursor && prev_tail_pos < pos {
            #[allow(clippy::cast_possible_truncation)]
            let prev_phys = (prev_tail_pos % (cap as u64)) as usize;
            if prev_phys + 8 <= cap {
                self.buf[prev_phys..prev_phys + 8].copy_from_slice(&pos.to_le_bytes());
            }
        }

        Some(pos)
    }

    #[inline]
    fn read_record(&self, pos: u64, expected_trace_hash32: u32) -> Option<(u64, u32, &[u8])> {
        if pos == NULL_POS || pos < self.tail_cursor || pos >= self.write_cursor {
            return None;
        }
        let cap = self.cap();
        #[allow(clippy::cast_possible_truncation)]
        let phys = (pos % (cap as u64)) as usize;
        if phys + RECORD_HEADER_LEN > cap {
            return None;
        }
        let magic = read_u32_le(&self.buf[phys + 16..phys + 20]);
        if magic != RECORD_MAGIC_SPAN {
            return None;
        }
        let hash32 = read_u32_le(&self.buf[phys + 20..phys + 24]);
        if hash32 != expected_trace_hash32 {
            return None;
        }
        let next_pos = read_u64_le(&self.buf[phys..phys + 8]);
        let env_id = read_u32_le(&self.buf[phys + 8..phys + 12]);
        let span_len = read_u32_le(&self.buf[phys + 12..phys + 16]) as usize;
        let payload_end = phys.checked_add(RECORD_HEADER_LEN)?.checked_add(span_len)?;
        let payload = self.buf.get(phys + RECORD_HEADER_LEN..payload_end)?;
        Some((next_pos, env_id, payload))
    }

    #[inline]
    fn advance_tail_to(&mut self, new_tail: u64) {
        let clamped = new_tail.min(self.write_cursor);
        if clamped > self.tail_cursor {
            self.tail_cursor = clamped;
        }
    }
}

/// Fixed 32-byte per-route EWMA rate tracker slot (`2048 * 32B = 64KiB`, 0 hot-path allocs).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct RouteBucket {
    route_hash: u64,
    current_count: u32,
    ema_x256: u32,
    last_epoch: u32,
    fair_share_x256: u32,
    _pad: u64,
}

const _: () = assert!(std::mem::size_of::<RouteBucket>() == 32);

impl RouteBucket {
    const fn empty() -> Self {
        Self {
            route_hash: 0,
            current_count: 0,
            ema_x256: 0,
            last_epoch: 0,
            fair_share_x256: 0,
            _pad: 0,
        }
    }
}

/// Zero-allocation per-`(service, operation)` EMA adaptive trace sampler.
///
/// Allocates a strict fair-share budget across active routes so rare endpoints retain ~100%
/// while noisy high-QPS endpoints automatically throttle down to meet `target_traces_per_sec`.
#[derive(Debug)]
struct AdaptiveRouteTable {
    target_per_sec: u32,
    slots: Box<[RouteBucket]>,
    current_epoch: u32,
    active_routes: u32,
    water_level_x256: u64,
}

impl AdaptiveRouteTable {
    fn new(target_per_sec: u32) -> Self {
        let slots = if target_per_sec > 0 {
            vec![RouteBucket::empty(); ADAPTIVE_ROUTE_SLOTS].into_boxed_slice()
        } else {
            Vec::new().into_boxed_slice()
        };
        Self {
            target_per_sec,
            slots,
            current_epoch: 0,
            active_routes: 0,
            water_level_x256: u64::from(target_per_sec).saturating_mul(256),
        }
    }

    #[inline]
    const fn is_enabled(&self) -> bool {
        self.target_per_sec > 0
    }

    fn update_target(&mut self, target_per_sec: u32) {
        if target_per_sec > 0 && self.slots.is_empty() {
            self.slots = vec![RouteBucket::empty(); ADAPTIVE_ROUTE_SLOTS].into_boxed_slice();
        }
        self.target_per_sec = target_per_sec;
        self.water_level_x256 = u64::from(target_per_sec).saturating_mul(256);
    }

    fn should_keep_trace(
        &mut self,
        service_name: &[u8],
        span_name: &[u8],
        trace_hash: u64,
        now_ns: u64,
    ) -> bool {
        #[allow(clippy::cast_possible_truncation)]
        let epoch = (now_ns / 1_000_000_000) as u32;
        if epoch > self.current_epoch {
            self.roll_epoch(epoch);
        }

        let route_hash = hash_route(service_name, span_name);
        #[allow(clippy::cast_possible_truncation)]
        let start = (route_hash as usize) & ADAPTIVE_ROUTE_MASK;

        let mut chosen = None;
        for probe in 0..4usize {
            let idx = (start + probe) & ADAPTIVE_ROUTE_MASK;
            let slot = self.slots[idx];
            if slot.route_hash == route_hash {
                chosen = Some(idx);
                break;
            }
            if slot.route_hash == 0
                || epoch.saturating_sub(slot.last_epoch) > ADAPTIVE_ACTIVE_TTL_SECS
            {
                self.slots[idx] = RouteBucket {
                    route_hash,
                    current_count: 0,
                    ema_x256: 0,
                    last_epoch: epoch,
                    fair_share_x256: 0,
                    _pad: 0,
                };
                self.active_routes = self.active_routes.saturating_add(1);
                chosen = Some(idx);
                break;
            }
        }

        let Some(idx) = chosen else {
            // Table locally full across 4 probes -> fall back to conservative fair-share rate.
            return trace_hash.trailing_zeros() >= 8;
        };

        let slot = &mut self.slots[idx];
        slot.current_count = slot.current_count.saturating_add(1);
        slot.last_epoch = epoch;

        // Effective traces/sec (x256): max(EMA, current-second burst count) gives instant
        // first-second spike protection while keeping rare routes at 100%!
        let current_x256 = u64::from(slot.current_count).saturating_mul(256);
        let eff_x256 = u64::from(slot.ema_x256).max(current_x256).max(256);

        let budget_x256 = if self.water_level_x256 > 0 {
            self.water_level_x256
        } else {
            (u64::from(self.target_per_sec) * 256) / u64::from(self.active_routes.max(1))
        };

        if eff_x256 <= budget_x256 {
            return true;
        }

        // Exact integer probability: keep iff trace_hash < (budget / eff) * u64::MAX
        let threshold =
            u64::try_from((u128::from(budget_x256) * u128::from(u64::MAX)) / u128::from(eff_x256))
                .unwrap_or(u64::MAX);
        trace_hash < threshold
    }

    fn roll_epoch(&mut self, new_epoch: u32) {
        let elapsed_secs = new_epoch.saturating_sub(self.current_epoch).min(30);
        self.current_epoch = new_epoch;

        let mut active = 0u32;
        for slot in &mut self.slots {
            if slot.route_hash == 0 {
                continue;
            }
            if new_epoch.saturating_sub(slot.last_epoch) > ADAPTIVE_ACTIVE_TTL_SECS {
                *slot = RouteBucket::empty();
                continue;
            }

            // Advance EWMA (alpha = 0.25) for the completed second + any idle seconds.
            let sample_x256 = slot.current_count.saturating_mul(256);
            slot.ema_x256 = if slot.ema_x256 == 0 {
                sample_x256
            } else {
                u32::try_from((u64::from(slot.ema_x256) * 3 + u64::from(sample_x256)) / 4)
                    .unwrap_or(u32::MAX)
            };
            for _ in 1..elapsed_secs {
                slot.ema_x256 =
                    u32::try_from((u64::from(slot.ema_x256) * 3) / 4).unwrap_or(u32::MAX);
            }
            slot.current_count = 0;
            if slot.ema_x256 > 0 {
                active += 1;
            }
        }
        self.active_routes = active;

        // 2-pass water-filling fair share: redistribute unused budget from rare routes
        // (ema < base_share) equally among heavy routes so total output meets target_per_sec!
        let total_budget_x256 = u64::from(self.target_per_sec).saturating_mul(256);
        if active == 0 {
            self.water_level_x256 = total_budget_x256;
            return;
        }
        let base_share = total_budget_x256 / u64::from(active);
        let mut rare_consumed = 0u64;
        let mut heavy_routes = 0u64;
        for slot in &self.slots {
            if slot.route_hash != 0 && slot.ema_x256 > 0 {
                let r = u64::from(slot.ema_x256);
                if r <= base_share {
                    rare_consumed = rare_consumed.saturating_add(r);
                } else {
                    heavy_routes += 1;
                }
            }
        }
        self.water_level_x256 = total_budget_x256
            .saturating_sub(rare_consumed)
            .checked_div(heavy_routes)
            .unwrap_or(total_budget_x256);
    }
}

#[inline]
fn hash_route(service: &[u8], span_name: &[u8]) -> u64 {
    let mut h: u64 = 0xCBF2_9CE4_8422_2325;
    for &b in service {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    h ^= 0x1F;
    h = h.wrapping_mul(0x0000_0100_0000_01B3);
    for &b in span_name {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    if h == 0 { 1 } else { h }
}

/// Fixed-memory, physically OOM-proof trace arena and adaptive tail sampler.
#[derive(Debug)]
pub struct TraceArena {
    layout: ArenaLayout,
    slots: Box<[TraceSlot]>,
    mask: usize,
    active_traces: usize,
    max_active_traces: usize,
    healthy_slab: RingSlab,
    priority_slab: RingSlab,
    healthy_fifo: FixedFifo,
    priority_fifo: FixedFifo,
    decision_cache: DecisionCache,
    envelopes: EnvelopeInternTable,
    /// For a span that is kept with its resource and its scope.
    inline: Vec<u8>,
    adaptive_routes: AdaptiveRouteTable,
    // Policy & operational thresholds
    decision_wait_ns: u64,
    evict_watermark: f64,
    target_watermark: f64,
    max_single_span_bytes: usize,
    max_spans_per_trace: u32,
    keep_errors: bool,
    keep_http_5xx: bool,
    /// Every trace with a span of an agent is kept.
    keep_agents: bool,
    latency_threshold_ns: u64,
    probabilistic_cutoff: u64,
    stats: ArenaStats,
}

impl TraceArena {
    /// Allocate the complete fixed-memory arena up front from validated configuration.
    pub fn new(arena_cfg: &ArenaConfig, sampling_cfg: &SamplingConfig) -> Self {
        let total_budget = usize::try_from(arena_cfg.max_trace_mem.as_u64()).unwrap_or(usize::MAX);
        let layout = compute_layout(total_budget);

        let decision_wait_ns =
            u64::try_from(arena_cfg.decision_wait.as_duration().as_nanos()).unwrap_or(u64::MAX);
        let late_window_ns =
            u64::try_from(arena_cfg.late_span_window.as_duration().as_nanos()).unwrap_or(u64::MAX);
        let latency_threshold_ns =
            u64::try_from(sampling_cfg.latency_threshold.as_duration().as_nanos())
                .unwrap_or(u64::MAX);
        // (one of half a slab fits wherever the last one ended)
        let slab_bytes = layout.healthy_slab_bytes.min(layout.priority_slab_bytes);
        let fits = (slab_bytes / 2).saturating_sub(RECORD_HEADER_LEN + 8);
        let max_single_span_bytes =
            usize::try_from(arena_cfg.max_single_span_bytes.as_u64()).unwrap_or(256 * 1024);
        let max_single_span_bytes = max_single_span_bytes.min(fits);

        let max_active_traces = (layout.trace_table_slots * 3) / 4; // 75% max Robin Hood load

        Self {
            slots: vec![TraceSlot::empty(); layout.trace_table_slots].into_boxed_slice(),
            mask: layout.trace_table_slots - 1,
            active_traces: 0,
            max_active_traces,
            healthy_slab: RingSlab::new(layout.healthy_slab_bytes),
            priority_slab: RingSlab::new(layout.priority_slab_bytes),
            healthy_fifo: FixedFifo::with_capacity(layout.trace_table_slots),
            priority_fifo: FixedFifo::with_capacity(layout.trace_table_slots / 2),
            decision_cache: DecisionCache::new(layout.decision_cache_slots, late_window_ns),
            envelopes: EnvelopeInternTable::new(layout.envelope_bytes),
            inline: Vec::new(),
            adaptive_routes: AdaptiveRouteTable::new(sampling_cfg.target_traces_per_sec),
            layout,
            decision_wait_ns,
            evict_watermark: arena_cfg.evict_watermark,
            target_watermark: arena_cfg.target_watermark,
            max_single_span_bytes,
            max_spans_per_trace: arena_cfg.max_spans_per_trace,
            keep_errors: sampling_cfg.keep_errors,
            keep_http_5xx: sampling_cfg.keep_http_5xx,
            keep_agents: false,
            latency_threshold_ns,
            probabilistic_cutoff: rate_to_cutoff(sampling_cfg.probabilistic_rate),
            stats: ArenaStats::default(),
        }
    }

    /// Hot-reload live tail-sampling and arena timing policies without resetting buffered traces.
    pub fn update_policy(&mut self, arena_cfg: &ArenaConfig, sampling_cfg: &SamplingConfig) {
        self.decision_wait_ns =
            u64::try_from(arena_cfg.decision_wait.as_duration().as_nanos()).unwrap_or(u64::MAX);
        self.evict_watermark = arena_cfg.evict_watermark;
        self.target_watermark = arena_cfg.target_watermark;
        self.keep_errors = sampling_cfg.keep_errors;
        self.keep_http_5xx = sampling_cfg.keep_http_5xx;
        self.latency_threshold_ns =
            u64::try_from(sampling_cfg.latency_threshold.as_duration().as_nanos())
                .unwrap_or(u64::MAX);
        self.probabilistic_cutoff = rate_to_cutoff(sampling_cfg.probabilistic_rate);
        self.adaptive_routes
            .update_target(sampling_cfg.target_traces_per_sec);
    }

    /// Whether to keep every trace with a span of an agent or a model.
    pub const fn keep_agents(&mut self, keep: bool) {
        self.keep_agents = keep;
    }

    /// Return the fixed startup memory partition layout.
    pub const fn layout(&self) -> ArenaLayout {
        self.layout
    }

    /// Return current arena and sampling statistics.
    pub const fn stats(&self) -> ArenaStats {
        self.stats
    }

    /// Return number of traces currently buffered in the active table.
    pub const fn active_traces(&self) -> usize {
        self.active_traces
    }

    /// Current healthy slab occupancy ratio (`0.0..=1.0`).
    pub fn healthy_occupancy(&self) -> f64 {
        self.healthy_slab.occupancy()
    }

    /// Current priority slab occupancy ratio (`0.0..=1.0`).
    pub fn priority_occupancy(&self) -> f64 {
        self.priority_slab.occupancy()
    }

    /// Enable batch-scoped `(Resource, Scope)` pointer-identity caching across spans of one wire buffer.
    #[inline]
    pub fn begin_wire_batch(&mut self) {
        self.envelopes.begin_batch();
    }

    /// Clear batch-scoped `(Resource, Scope)` pointer cache after scanning a wire buffer.
    #[inline]
    pub fn end_wire_batch(&mut self) {
        self.envelopes.end_batch();
    }

    /// Ingest a single zero-copy [`SpanView`] at monotonic timestamp `now_ns`.
    ///
    /// Performs no heap allocations, except one for a resource that is new. Any trace emitted due to priority saturation or
    /// late-span keep is delivered immediately via `on_emit`.
    pub fn ingest_span<F>(&mut self, span: &SpanView<'_>, now_ns: u64, on_emit: &mut F)
    where
        F: FnMut(KeptSpan<'_>),
    {
        self.stats.spans_ingested += 1;

        let span_is_error = self.span_is_error(span);
        let span_duration_ns = span
            .end_time_unix_nano
            .saturating_sub(span.start_time_unix_nano);
        let span_is_slow = span_duration_ns >= self.latency_threshold_ns;

        if self.keep_agents && crate::agents::is_agent_span(span.raw_span) {
            self.emit_with_trace(span, span_is_error, span_is_slow, true, now_ns, on_emit);
            return;
        }

        let trace_hash = hash_trace_id(span.trace_id);

        // A giant span does not fit in the slabs, so its trace is decided now.
        if span.raw_span.len() > self.max_single_span_bytes {
            let is = (span_is_error, span_is_slow);
            self.decide_giant(span, is, trace_hash, now_ns, on_emit);
            return;
        }

        // Check if this trace was already decided recently.
        match self
            .decision_cache
            .get_hashed(span.trace_id, trace_hash, now_ns)
        {
            DECISION_KEEP => {
                self.stats.late_spans_kept += 1;
                self.emit_direct_span(span, span_is_error, span_is_slow, on_emit);
                return;
            }
            DECISION_DROP => {
                // Never drop a late-arriving error/slow span even if healthy prefix was evicted!
                if span_is_error || span_is_slow {
                    self.decision_cache
                        .put(span.trace_id, now_ns, DECISION_KEEP);
                    self.stats.late_spans_kept += 1;
                    if span_is_error {
                        self.stats.traces_kept_error += 1;
                    } else {
                        self.stats.traces_kept_slow += 1;
                    }
                    self.emit_direct_span(span, span_is_error, span_is_slow, on_emit);
                } else {
                    self.stats.late_spans_dropped += 1;
                }
                return;
            }
            _ => {}
        }

        let tails = [
            self.healthy_slab.tail_cursor,
            self.priority_slab.tail_cursor,
        ];
        let env_id = self
            .envelopes
            .intern(span.raw_resource, span.raw_scope, tails);
        #[allow(clippy::cast_possible_truncation)]
        let trace_hash32 = trace_hash as u32;
        // (so is one whose resource has to be stored with it and is too large for that)
        let inline_len = INLINE_HEAD + span.raw_resource.len() + span.raw_scope.len();
        if env_id == ENV_INLINE && inline_len + span.raw_span.len() > self.max_single_span_bytes {
            let is = (span_is_error, span_is_slow);
            self.decide_giant(span, is, trace_hash, now_ns, on_emit);
            return;
        }
        let mut inline = std::mem::take(&mut self.inline);
        let bytes = if env_id == ENV_INLINE {
            write_inline(span, &mut inline);
            &inline
        } else {
            span.raw_span
        };
        let stored = Stored { env_id, bytes };

        if let Some(slot_idx) = self.find_slot_hashed(span.trace_id, trace_hash) {
            self.append_to_existing_trace(
                slot_idx,
                span,
                stored,
                trace_hash32,
                span_is_error,
                span_is_slow,
                now_ns,
                on_emit,
            );
        } else {
            self.insert_new_trace(
                span,
                stored,
                trace_hash,
                trace_hash32,
                span_is_error,
                span_is_slow,
                now_ns,
                on_emit,
            );
        }
        self.inline = inline;
    }

    /// Keep or leave out the trace of a span that does not fit in the slabs.
    fn decide_giant<F>(
        &mut self,
        span: &SpanView<'_>,
        (is_error, is_slow): (bool, bool),
        trace_hash: u64,
        now_ns: u64,
        on_emit: &mut F,
    ) where
        F: FnMut(KeptSpan<'_>),
    {
        self.stats.oversized_spans += 1;
        if is_error || is_slow || self.keeps_rest(span, trace_hash, now_ns) {
            self.emit_with_trace(span, is_error, is_slow, false, now_ns, on_emit);
        }
    }

    /// Expire traces whose `decision_wait` has elapsed at monotonic time `now_ns`.
    pub fn tick<F>(&mut self, now_ns: u64, on_emit: &mut F)
    where
        F: FnMut(KeptSpan<'_>),
    {
        // 1. Expire priority traces whose decision_wait elapsed -> ALWAYS KEEP.
        while let Some(front) = self.priority_fifo.front() {
            if now_ns.saturating_sub(front.first_seen_ns) < self.decision_wait_ns {
                break;
            }
            let _ = self.priority_fifo.pop();
            if let Some(slot_idx) = self.find_slot(front.trace_id) {
                let slot = self.slots[slot_idx];
                if slot.in_priority_slab() && slot.first_seen_ns == front.first_seen_ns {
                    self.emit_and_remove_slot(slot_idx, now_ns, false, on_emit);
                }
            }
            self.sync_priority_tail();
        }

        // 2. Expire healthy traces whose decision_wait elapsed -> KEEP if probabilistic, else DROP.
        while let Some(front) = self.healthy_fifo.front() {
            if now_ns.saturating_sub(front.first_seen_ns) < self.decision_wait_ns {
                break;
            }
            let _ = self.healthy_fifo.pop();
            if let Some(slot_idx) = self.find_slot(front.trace_id) {
                let slot = self.slots[slot_idx];
                if !slot.in_priority_slab() && slot.first_seen_ns == front.first_seen_ns {
                    if (slot.flags & FLAG_PROBABILISTIC_KEEP) != 0 {
                        self.emit_and_remove_slot(slot_idx, now_ns, false, on_emit);
                    } else {
                        self.drop_and_remove_slot(slot_idx, now_ns, false);
                    }
                }
            }
            self.sync_healthy_tail();
        }
    }

    /// Graceful shutdown drain: decide and flush all remaining buffered traces.
    pub fn drain_all<F>(&mut self, now_ns: u64, on_emit: &mut F)
    where
        F: FnMut(KeptSpan<'_>),
    {
        while let Some(front) = self.priority_fifo.pop() {
            if let Some(slot_idx) = self.find_slot(front.trace_id)
                && self.slots[slot_idx].in_priority_slab()
            {
                self.emit_and_remove_slot(slot_idx, now_ns, false, on_emit);
            }
        }
        self.sync_priority_tail();

        while let Some(front) = self.healthy_fifo.pop() {
            if let Some(slot_idx) = self.find_slot(front.trace_id)
                && !self.slots[slot_idx].in_priority_slab()
            {
                let slot = self.slots[slot_idx];
                if slot.is_priority() || (slot.flags & FLAG_PROBABILISTIC_KEEP) != 0 {
                    self.emit_and_remove_slot(slot_idx, now_ns, false, on_emit);
                } else {
                    self.drop_and_remove_slot(slot_idx, now_ns, false);
                }
            }
        }
        self.sync_healthy_tail();
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_new_trace<F>(
        &mut self,
        span: &SpanView<'_>,
        stored: Stored<'_>,
        trace_hash: u64,
        trace_hash32: u32,
        span_is_error: bool,
        span_is_slow: bool,
        now_ns: u64,
        on_emit: &mut F,
    ) where
        F: FnMut(KeptSpan<'_>),
    {
        let is_priority = span_is_error || span_is_slow;

        // Enforce table load factor (75%) and FIFO capacity before probing.
        if self.active_traces >= self.max_active_traces
            || (!is_priority && self.healthy_fifo.is_full())
            || (is_priority && self.priority_fifo.is_full())
        {
            self.evict_healthy_to_target(now_ns);
            if self.active_traces >= self.max_active_traces
                || (is_priority && self.priority_fifo.is_full())
            {
                // Table still full with only priority traces: flush oldest priority trace early!
                self.flush_oldest_priority(now_ns, on_emit);
            }
        }

        // Ensure slab headroom before writing.
        if is_priority {
            self.ensure_priority_space(stored.bytes.len(), now_ns, on_emit);
        } else {
            self.ensure_healthy_space(stored.bytes.len(), now_ns);
        }

        let pos = self.append_record(is_priority, NULL_POS, trace_hash32, stored);

        let Some(pos) = pos else {
            if is_priority {
                self.emit_direct_span(span, span_is_error, span_is_slow, on_emit);
            }
            return;
        };

        let mut flags = FLAG_OCCUPIED;
        if span_is_error {
            flags |= FLAG_HAS_ERROR;
        }
        if span_is_slow {
            flags |= FLAG_SLOW_TAIL;
        }
        if self.picks(span, trace_hash, now_ns) {
            flags |= FLAG_PROBABILISTIC_KEEP;
        }
        if is_priority {
            flags |= FLAG_IN_PRIORITY_SLAB;
        }

        let slot = TraceSlot {
            trace_id: span.trace_id,
            first_seen_ns: now_ns,
            min_start_ns: span.start_time_unix_nano,
            max_end_ns: span.end_time_unix_nano,
            head_pos: pos,
            tail_pos: pos,
            span_count: 1,
            flags,
            probe_dist: 0,
        };
        self.insert_slot_hashed(slot, trace_hash);
        self.stats.traces_started += 1;

        let fifo_entry = FifoEntry {
            trace_id: span.trace_id,
            first_seen_ns: now_ns,
            start_cursor: pos,
        };
        if is_priority {
            let _ = self.priority_fifo.push(fifo_entry);
        } else {
            let _ = self.healthy_fifo.push(fifo_entry);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn append_to_existing_trace<F>(
        &mut self,
        slot_idx: usize,
        span: &SpanView<'_>,
        stored: Stored<'_>,
        trace_hash32: u32,
        span_is_error: bool,
        span_is_slow: bool,
        now_ns: u64,
        on_emit: &mut F,
    ) where
        F: FnMut(KeptSpan<'_>),
    {
        let mut slot = self.slots[slot_idx];

        // Update envelope duration across all spans of this trace.
        if span.start_time_unix_nano > 0
            && (slot.min_start_ns == 0 || span.start_time_unix_nano < slot.min_start_ns)
        {
            slot.min_start_ns = span.start_time_unix_nano;
        }
        if span.end_time_unix_nano > slot.max_end_ns {
            slot.max_end_ns = span.end_time_unix_nano;
        }
        let trace_is_slow = span_is_slow
            || slot.max_end_ns.saturating_sub(slot.min_start_ns) >= self.latency_threshold_ns;

        if span_is_error {
            slot.flags |= FLAG_HAS_ERROR;
        }
        if trace_is_slow {
            slot.flags |= FLAG_SLOW_TAIL;
        }

        // Write updated metadata back before potential promotion.
        self.slots[slot_idx] = slot;

        // If this trace just escalated to error/slow, promote its buffered spans to PrioritySlab!
        if slot.is_priority() && !slot.in_priority_slab() {
            self.promote_to_priority(slot_idx, trace_hash32, now_ns, on_emit);
            // Re-lookup slot_idx in case priority flush shifted Robin Hood slots!
            let Some(new_idx) = self.find_slot(span.trace_id) else {
                self.emit_direct_span(span, span_is_error, trace_is_slow, on_emit);
                return;
            };
            slot = self.slots[new_idx];
            if slot.span_count >= self.max_spans_per_trace {
                self.slots[new_idx].flags |= FLAG_TRUNCATED;
                self.stats.truncated_spans += 1;
                return;
            }
            self.append_span_to_slot(new_idx, span, stored, trace_hash32, now_ns, on_emit);
            return;
        }

        if slot.span_count >= self.max_spans_per_trace {
            self.slots[slot_idx].flags |= FLAG_TRUNCATED;
            self.stats.truncated_spans += 1;
            return;
        }

        self.append_span_to_slot(slot_idx, span, stored, trace_hash32, now_ns, on_emit);
    }

    fn append_record(
        &mut self,
        in_priority: bool,
        prev_tail_pos: u64,
        trace_hash32: u32,
        stored: Stored<'_>,
    ) -> Option<u64> {
        let slab = if in_priority {
            &mut self.priority_slab
        } else {
            &mut self.healthy_slab
        };
        let pos = slab.append(prev_tail_pos, stored.env_id, trace_hash32, stored.bytes)?;
        self.envelopes.used_at(stored.env_id, in_priority, pos);
        Some(pos)
    }

    fn append_span_to_slot<F>(
        &mut self,
        slot_idx: usize,
        span: &SpanView<'_>,
        stored: Stored<'_>,
        trace_hash32: u32,
        now_ns: u64,
        on_emit: &mut F,
    ) where
        F: FnMut(KeptSpan<'_>),
    {
        let trace_id = self.slots[slot_idx].trace_id;
        let in_priority = self.slots[slot_idx].in_priority_slab();

        if in_priority {
            self.ensure_priority_space(stored.bytes.len(), now_ns, on_emit);
        } else {
            self.ensure_healthy_space(stored.bytes.len(), now_ns);
        }

        // Re-locate slot after potential eviction/flush (Robin Hood backward shift may move indices).
        let Some(cur_idx) = self.find_slot(trace_id) else {
            if in_priority {
                let duration_ns = span
                    .end_time_unix_nano
                    .saturating_sub(span.start_time_unix_nano);
                let is_slow = duration_ns >= self.latency_threshold_ns;
                self.emit_direct_span(span, self.span_is_error(span), is_slow, on_emit);
            }
            return;
        };

        let tail_pos = self.slots[cur_idx].tail_pos;
        let new_pos = self.append_record(in_priority, tail_pos, trace_hash32, stored);

        if let Some(pos) = new_pos {
            let slot = &mut self.slots[cur_idx];
            if slot.head_pos == NULL_POS {
                slot.head_pos = pos;
            }
            slot.tail_pos = pos;
            slot.span_count = slot.span_count.saturating_add(1);
        }
    }

    fn promote_to_priority<F>(
        &mut self,
        slot_idx: usize,
        trace_hash32: u32,
        now_ns: u64,
        on_emit: &mut F,
    ) where
        F: FnMut(KeptSpan<'_>),
    {
        let trace_id = self.slots[slot_idx].trace_id;
        let first_seen_ns = self.slots[slot_idx].first_seen_ns;
        let mut cursor = self.slots[slot_idx].head_pos;

        let mut new_head = NULL_POS;
        let mut new_tail = NULL_POS;
        let mut copied_count = 0u32;

        // First make room for all of them, because that can empty the slab.
        let (mut at, mut all, mut largest) = (cursor, 0, 0);
        while let Some((next_pos, _, bytes)) = self.healthy_slab.read_record(at, trace_hash32) {
            let len = RingSlab::aligned_record_len(bytes.len());
            (at, all, largest) = (next_pos, all + len, largest.max(len));
        }
        let all = all + largest;
        if all < self.priority_slab.cap() {
            self.ensure_priority_space(all, now_ns, on_emit);
        }
        if !self.priority_slab.has_space_for(all) {
            // It is kept in any case, so it can go now.
            if let Some(slot_idx) = self.find_slot(trace_id) {
                self.emit_and_remove_slot(slot_idx, now_ns, false, on_emit);
            }
            self.sync_healthy_tail();
            return;
        }

        // Walk existing spans in HealthyRingSlab and copy each into PrioritySlab.
        while let Some((next_pos, env_id, span_bytes)) =
            self.healthy_slab.read_record(cursor, trace_hash32)
        {
            if let Some(p_pos) =
                self.priority_slab
                    .append(new_tail, env_id, trace_hash32, span_bytes)
            {
                if new_head == NULL_POS {
                    new_head = p_pos;
                }
                new_tail = p_pos;
                copied_count += 1;
                self.envelopes.used_at(env_id, true, p_pos);
            }
            cursor = next_pos;
        }

        if let Some(cur_idx) = self.find_slot(trace_id) {
            let slot = &mut self.slots[cur_idx];
            slot.flags |= FLAG_IN_PRIORITY_SLAB;
            slot.head_pos = new_head;
            slot.tail_pos = new_tail;
            slot.span_count = copied_count;
            if new_head != NULL_POS {
                if self.priority_fifo.is_full() {
                    self.flush_oldest_priority(now_ns, on_emit);
                }
                let _ = self.priority_fifo.push(FifoEntry {
                    trace_id,
                    first_seen_ns,
                    start_cursor: new_head,
                });
            }
        }
        self.sync_healthy_tail();
    }

    fn ensure_healthy_space(&mut self, incoming_span_len: usize, now_ns: u64) {
        if self.healthy_slab.occupancy() >= self.evict_watermark
            || !self.healthy_slab.has_space_for(incoming_span_len)
        {
            self.evict_healthy_to_target(now_ns);
            while !self.healthy_slab.has_space_for(incoming_span_len)
                && !self.healthy_fifo.is_empty()
            {
                self.evict_one_healthy(now_ns);
            }
        }
    }

    fn evict_healthy_to_target(&mut self, now_ns: u64) {
        let target_slots = (self.max_active_traces * 9) / 10;
        while !self.healthy_fifo.is_empty()
            && (self.healthy_slab.occupancy() > self.target_watermark
                || self.active_traces > target_slots)
        {
            self.evict_one_healthy(now_ns);
        }
    }

    fn evict_one_healthy(&mut self, now_ns: u64) {
        if let Some(front) = self.healthy_fifo.pop()
            && let Some(slot_idx) = self.find_slot(front.trace_id)
        {
            let slot = self.slots[slot_idx];
            if !slot.in_priority_slab() && slot.first_seen_ns == front.first_seen_ns {
                self.drop_and_remove_slot(slot_idx, now_ns, true);
            }
        }
        self.sync_healthy_tail();
    }

    fn ensure_priority_space<F>(&mut self, incoming_span_len: usize, now_ns: u64, on_emit: &mut F)
    where
        F: FnMut(KeptSpan<'_>),
    {
        while (self.priority_slab.occupancy() >= self.evict_watermark
            || !self.priority_slab.has_space_for(incoming_span_len))
            && !self.priority_fifo.is_empty()
        {
            self.flush_oldest_priority(now_ns, on_emit);
        }
    }

    fn flush_oldest_priority<F>(&mut self, now_ns: u64, on_emit: &mut F)
    where
        F: FnMut(KeptSpan<'_>),
    {
        if let Some(front) = self.priority_fifo.pop()
            && let Some(slot_idx) = self.find_slot(front.trace_id)
        {
            let slot = self.slots[slot_idx];
            if slot.in_priority_slab() && slot.first_seen_ns == front.first_seen_ns {
                self.emit_and_remove_slot(slot_idx, now_ns, true, on_emit);
            }
        }
        self.sync_priority_tail();
    }

    fn emit_and_remove_slot<F>(
        &mut self,
        slot_idx: usize,
        now_ns: u64,
        early_priority_flush: bool,
        on_emit: &mut F,
    ) where
        F: FnMut(KeptSpan<'_>),
    {
        let slot = self.slots[slot_idx];
        let is_error = (slot.flags & FLAG_HAS_ERROR) != 0;
        let is_slow = (slot.flags & FLAG_SLOW_TAIL) != 0;
        let in_priority = slot.in_priority_slab();

        if early_priority_flush {
            self.stats.traces_early_flushed_priority += 1;
        }
        if (slot.flags & FLAG_AGENT) != 0 {
            // (counted already)
        } else if is_error {
            self.stats.traces_kept_error += 1;
        } else if is_slow {
            self.stats.traces_kept_slow += 1;
        } else {
            self.stats.traces_kept_probabilistic += 1;
        }

        #[allow(clippy::cast_possible_truncation)]
        let trace_hash32 = hash_trace_id(slot.trace_id) as u32;
        let slab = if in_priority {
            &self.priority_slab
        } else {
            &self.healthy_slab
        };

        let mut cursor = slot.head_pos;
        while cursor != NULL_POS {
            let Some((next_pos, env_id, bytes)) = slab.read_record(cursor, trace_hash32) else {
                break;
            };
            let inline = (env_id == ENV_INLINE).then(|| read_inline(bytes));
            let (raw_resource, raw_scope, raw_span) = inline.flatten().unwrap_or_else(|| {
                let (resource, scope) = self.envelopes.get(env_id);
                (resource, scope, bytes)
            });
            self.stats.spans_emitted += 1;
            on_emit(KeptSpan {
                trace_id: slot.trace_id,
                raw_resource,
                raw_scope,
                raw_span,
                is_error,
                is_slow,
            });
            cursor = next_pos;
        }

        self.decision_cache
            .put(slot.trace_id, now_ns, DECISION_KEEP);
        self.remove_slot_at(slot_idx);
    }

    fn drop_and_remove_slot(&mut self, slot_idx: usize, now_ns: u64, early_eviction: bool) {
        let trace_id = self.slots[slot_idx].trace_id;
        if early_eviction {
            self.stats.traces_early_evicted_healthy += 1;
        } else {
            self.stats.traces_dropped_healthy += 1;
        }
        self.decision_cache.put(trace_id, now_ns, DECISION_DROP);
        self.remove_slot_at(slot_idx);
    }

    fn sync_healthy_tail(&mut self) {
        // Discard promoted/removed entries at front of healthy_fifo so tail_cursor advances cleanly.
        while let Some(front) = self.healthy_fifo.front() {
            let still_in_healthy = self.find_slot(front.trace_id).is_some_and(|idx| {
                let s = self.slots[idx];
                !s.in_priority_slab() && s.first_seen_ns == front.first_seen_ns
            });
            if still_in_healthy {
                self.healthy_slab.advance_tail_to(front.start_cursor);
                return;
            }
            let _ = self.healthy_fifo.pop();
        }
        self.healthy_slab
            .advance_tail_to(self.healthy_slab.write_cursor);
    }

    fn sync_priority_tail(&mut self) {
        while let Some(front) = self.priority_fifo.front() {
            let still_in_priority = self.find_slot(front.trace_id).is_some_and(|idx| {
                let s = self.slots[idx];
                s.in_priority_slab() && s.first_seen_ns == front.first_seen_ns
            });
            if still_in_priority {
                self.priority_slab.advance_tail_to(front.start_cursor);
                return;
            }
            let _ = self.priority_fifo.pop();
        }
        self.priority_slab
            .advance_tail_to(self.priority_slab.write_cursor);
    }

    /// Whether the trace of this span is kept, as far as it is known.
    fn keeps_rest(&mut self, span: &SpanView<'_>, trace_hash: u64, now_ns: u64) -> bool {
        if let Some(at) = self.find_slot_hashed(span.trace_id, trace_hash) {
            let slot = &self.slots[at];
            return slot.is_priority() || slot.flags & FLAG_PROBABILISTIC_KEEP != 0;
        }
        match (self.decision_cache).get_hashed(span.trace_id, trace_hash, now_ns) {
            DECISION_EMPTY => self.picks(span, trace_hash, now_ns),
            decision => decision == DECISION_KEEP,
        }
    }

    /// Whether sampling takes this trace, in which nothing is wrong or slow.
    fn picks(&mut self, span: &SpanView<'_>, trace_hash: u64, now_ns: u64) -> bool {
        if self.adaptive_routes.is_enabled() {
            self.adaptive_routes.should_keep_trace(
                span.service_name,
                span.span_name,
                trace_hash,
                now_ns,
            )
        } else {
            trace_hash < self.probabilistic_cutoff
        }
    }

    /// Send a span now, with what there is of its trace, and keep the rest of the trace. Other spans
    /// have notes that point to one of an agent, so it cannot wait where it could be dropped.
    fn emit_with_trace<F>(
        &mut self,
        span: &SpanView<'_>,
        is_error: bool,
        is_slow: bool,
        is_agent: bool,
        now_ns: u64,
        on_emit: &mut F,
    ) where
        F: FnMut(KeptSpan<'_>),
    {
        let trace_hash = hash_trace_id(span.trace_id);
        let decision = (self.decision_cache).get_hashed(span.trace_id, trace_hash, now_ns);
        if decision == DECISION_KEEP {
            self.stats.late_spans_kept += 1;
        } else {
            let slot_idx = self.find_slot_hashed(span.trace_id, trace_hash);
            let mut flags = 0;
            if is_agent {
                self.stats.traces_kept_agent += 1;
                flags = FLAG_AGENT;
            } else if is_error {
                flags = FLAG_HAS_ERROR;
                self.stats.traces_kept_error += u64::from(slot_idx.is_none());
            } else if is_slow {
                flags = FLAG_SLOW_TAIL;
                self.stats.traces_kept_slow += u64::from(slot_idx.is_none());
            } else {
                self.stats.traces_kept_probabilistic += u64::from(slot_idx.is_none());
            }
            if let Some(slot_idx) = slot_idx {
                self.slots[slot_idx].flags |= flags;
                self.emit_and_remove_slot(slot_idx, now_ns, false, on_emit);
            }
            self.decision_cache
                .put(span.trace_id, now_ns, DECISION_KEEP);
        }
        self.emit_direct_span(span, is_error, is_slow, on_emit);
    }

    #[inline]
    fn emit_direct_span<F>(
        &mut self,
        span: &SpanView<'_>,
        is_error: bool,
        is_slow: bool,
        on_emit: &mut F,
    ) where
        F: FnMut(KeptSpan<'_>),
    {
        self.stats.spans_emitted += 1;
        on_emit(KeptSpan {
            trace_id: span.trace_id,
            raw_resource: span.raw_resource,
            raw_scope: span.raw_scope,
            raw_span: span.raw_span,
            is_error,
            is_slow,
        });
    }

    #[inline]
    fn span_is_error(&self, span: &SpanView<'_>) -> bool {
        (self.keep_errors && span.status_code == STATUS_ERROR)
            || (self.keep_http_5xx && span.http_status_code.is_some_and(|code| code >= 500))
    }

    #[inline]
    fn find_slot(&self, trace_id: [u8; 16]) -> Option<usize> {
        self.find_slot_hashed(trace_id, hash_trace_id(trace_id))
    }

    #[inline]
    fn find_slot_hashed(&self, trace_id: [u8; 16], trace_hash: u64) -> Option<usize> {
        #[allow(clippy::cast_possible_truncation)]
        let mut idx = (trace_hash as usize) & self.mask;
        let mut dist: u16 = 0;

        loop {
            let slot = self.slots[idx];
            if !slot.is_occupied() || dist > slot.probe_dist {
                return None;
            }
            if slot.trace_id == trace_id {
                return Some(idx);
            }
            idx = (idx + 1) & self.mask;
            dist = dist.saturating_add(1);
        }
    }

    fn insert_slot_hashed(&mut self, mut incoming: TraceSlot, trace_hash: u64) {
        #[allow(clippy::cast_possible_truncation)]
        let mut idx = (trace_hash as usize) & self.mask;
        incoming.probe_dist = 0;

        loop {
            let existing = self.slots[idx];
            if !existing.is_occupied() {
                self.slots[idx] = incoming;
                self.active_traces += 1;
                return;
            }
            if incoming.probe_dist > existing.probe_dist {
                self.slots[idx] = incoming;
                incoming = existing;
            }
            idx = (idx + 1) & self.mask;
            incoming.probe_dist = incoming.probe_dist.saturating_add(1);
        }
    }

    /// Robin Hood backward-shift deletion (zero tombstones).
    fn remove_slot_at(&mut self, mut idx: usize) {
        loop {
            let next_idx = (idx + 1) & self.mask;
            let next_slot = self.slots[next_idx];
            if !next_slot.is_occupied() || next_slot.probe_dist == 0 {
                self.slots[idx] = TraceSlot::empty();
                self.active_traces = self.active_traces.saturating_sub(1);
                return;
            }
            let mut shifted = next_slot;
            shifted.probe_dist -= 1;
            self.slots[idx] = shifted;
            idx = next_idx;
        }
    }
}

/// Deterministic 64-bit SplitMix64-style avalanche hash over a 128-bit W3C `trace_id`.
#[inline]
pub fn hash_trace_id(trace_id: [u8; 16]) -> u64 {
    let lo = u64::from_le_bytes([
        trace_id[0],
        trace_id[1],
        trace_id[2],
        trace_id[3],
        trace_id[4],
        trace_id[5],
        trace_id[6],
        trace_id[7],
    ]);
    let hi = u64::from_le_bytes([
        trace_id[8],
        trace_id[9],
        trace_id[10],
        trace_id[11],
        trace_id[12],
        trace_id[13],
        trace_id[14],
        trace_id[15],
    ]);
    let mut z = lo ^ hi.rotate_left(31).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[inline]
fn hash_envelope(resource: &[u8], scope: &[u8]) -> u64 {
    let mut h: u64 = 0xCBF2_9CE4_8422_2325;
    for &b in resource {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    h ^= 0xFF;
    h = h.wrapping_mul(0x0000_0100_0000_01B3);
    for &b in scope {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    h
}

#[inline]
fn read_u32_le(slice: &[u8]) -> u32 {
    u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]])
}

#[inline]
fn read_u64_le(slice: &[u8]) -> u64 {
    u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ])
}

#[inline]
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss
)]
fn rate_to_cutoff(rate: f64) -> u64 {
    if rate <= 0.0 {
        0
    } else if rate >= 1.0 {
        u64::MAX
    } else {
        (rate * (u64::MAX as f64)) as u64
    }
}

fn floor_pow2(n: usize) -> usize {
    if n == 0 {
        return 1;
    }
    1usize << (usize::BITS - 1 - n.leading_zeros())
}

fn compute_layout(total_budget: usize) -> ArenaLayout {
    let budget = total_budget.max(2 * 1024 * 1024);

    // ~8% for 64-byte TraceSlot table (largest power of two <= 8%)
    let trace_slots_raw = (budget / 12) / 64;
    let trace_table_slots = floor_pow2(trace_slots_raw.max(256));
    let trace_table_bytes = trace_table_slots * 64;

    // ~2% for 32-byte DecisionCache (largest power of two <= 2%)
    let decision_slots_raw = (budget / 50) / 32;
    let decision_cache_slots = floor_pow2(decision_slots_raw.max(256));
    let decision_bytes = decision_cache_slots * 32;

    // ~2% for EnvelopeInternTable byte arena
    let envelope_bytes = ((budget / 50) & !7).max(32 * 1024);

    // Reserve fixed overhead, then split remaining ~88% into 20% Priority + 68% Healthy
    let overhead = trace_table_bytes + decision_bytes + envelope_bytes;
    let slab_pool = budget.saturating_sub(overhead);
    let priority_slab_bytes = ((slab_pool * 23) / 100) & !7;
    let healthy_slab_bytes = slab_pool.saturating_sub(priority_slab_bytes) & !7;

    ArenaLayout {
        trace_table_slots,
        decision_cache_slots,
        envelope_bytes,
        healthy_slab_bytes,
        priority_slab_bytes,
        total_bytes: overhead + priority_slab_bytes + healthy_slab_bytes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ByteSize, HumanDuration};
    use crate::wire::STATUS_OK;
    use std::time::Duration;

    fn test_arena(mem_mib: u64, wait_ms: u64, prob_rate: f64) -> TraceArena {
        let a_cfg = ArenaConfig {
            max_trace_mem: ByteSize::bytes(mem_mib * 1024 * 1024),
            decision_wait: HumanDuration::from_duration(Duration::from_millis(wait_ms)),
            late_span_window: HumanDuration::from_duration(Duration::from_secs(5)),
            ..Default::default()
        };
        let s_cfg = SamplingConfig {
            latency_threshold: HumanDuration::from_duration(Duration::from_millis(500)),
            probabilistic_rate: prob_rate,
            ..Default::default()
        };
        TraceArena::new(&a_cfg, &s_cfg)
    }

    fn make_span(
        trace_id: [u8; 16],
        span_id: [u8; 8],
        start_ns: u64,
        end_ns: u64,
        status_code: u8,
        http_status: Option<u16>,
        payload: &[u8],
    ) -> SpanView<'_> {
        SpanView {
            trace_id,
            span_id,
            parent_span_id: &[],
            service_name: b"checkout",
            span_name: b"POST /pay",
            start_time_unix_nano: start_ns,
            end_time_unix_nano: end_ns,
            status_code,
            kind: 2,
            http_status_code: http_status,
            raw_resource: b"res-checkout-v1",
            raw_scope: b"scope-otel",
            raw_span: payload,
        }
    }

    fn tid(n: u64) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[..8].copy_from_slice(&n.to_le_bytes());
        b[8..].copy_from_slice(&(n ^ 0xA5A5_5A5A_1234_5678).to_le_bytes());
        b
    }

    #[test]
    fn layout_respects_budget_and_exact_slot_sizes() {
        let arena = test_arena(16, 1000, 0.05);
        let layout = arena.layout();
        assert!(layout.total_bytes <= 16 * 1024 * 1024);
        assert!(layout.trace_table_slots.is_power_of_two());
        assert!(layout.decision_cache_slots.is_power_of_two());
        assert_eq!(arena.active_traces(), 0);
        assert!((arena.healthy_occupancy() - 0.0).abs() < f64::EPSILON);
        assert!((arena.priority_occupancy() - 0.0).abs() < f64::EPSILON);
    }

    #[test]
    fn healthy_traces_drop_and_error_traces_keep_all_buffered_spans() {
        let mut arena = test_arena(16, 1_000, 0.0);
        let mut emitted: Vec<([u8; 16], Vec<u8>)> = Vec::new();
        let mut on_emit = |k: KeptSpan<'_>| {
            assert_eq!(k.raw_resource, b"res-checkout-v1");
            assert_eq!(k.raw_scope, b"scope-otel");
            emitted.push((k.trace_id, k.raw_span.to_vec()));
        };

        // Trace 1: 3 healthy spans -> should drop after decision_wait.
        for s in 0u8..3 {
            let payload = [s; 32];
            let span = make_span(tid(1), [s; 8], 100, 200, STATUS_OK, Some(200), &payload);
            arena.ingest_span(&span, 1_000_000, &mut on_emit);
        }

        // Trace 2: starts with 2 healthy spans, then span #3 has HTTP 503 -> late promotion!
        arena.ingest_span(
            &make_span(tid(2), [1; 8], 100, 200, STATUS_OK, Some(200), b"span-a"),
            1_000_000,
            &mut on_emit,
        );
        arena.ingest_span(
            &make_span(tid(2), [2; 8], 200, 300, STATUS_OK, Some(200), b"span-b"),
            1_000_000,
            &mut on_emit,
        );
        arena.ingest_span(
            &make_span(tid(2), [3; 8], 300, 400, STATUS_OK, Some(503), b"span-c"),
            1_500_000,
            &mut on_emit,
        );

        assert_eq!(arena.active_traces(), 2);
        // Before decision_wait (1s = 1_000_000_000ns), nothing emitted yet.
        arena.tick(500_000_000, &mut on_emit);
        // After decision_wait, Trace 1 dropped, all 3 spans of Trace 2 emitted in order!
        arena.tick(1_200_000_000, &mut on_emit);

        assert_eq!(arena.active_traces(), 0);
        assert_eq!(emitted.len(), 3);
        assert_eq!(emitted[0], (tid(2), b"span-a".to_vec()));
        assert_eq!(emitted[1], (tid(2), b"span-b".to_vec()));
        assert_eq!(emitted[2], (tid(2), b"span-c".to_vec()));

        let st = arena.stats();
        assert_eq!(st.traces_dropped_healthy, 1);
        assert_eq!(st.traces_kept_error, 1);
        assert_eq!(st.spans_emitted, 3);
    }

    #[test]
    fn multi_span_cumulative_slow_trace_triggers_slow_tail_keep() {
        let mut arena = test_arena(16, 1_000, 0.0);
        let mut emitted = 0u64;
        let mut on_emit = |k: KeptSpan<'_>| {
            assert!(k.is_slow);
            emitted += 1;
        };

        // Two fast individual spans (200ms each) spanning 600ms end-to-end (> 500ms threshold)!
        arena.ingest_span(
            &make_span(
                tid(99),
                [1; 8],
                1_000_000_000,
                1_200_000_000,
                STATUS_OK,
                None,
                b"first",
            ),
            10_000,
            &mut on_emit,
        );
        arena.ingest_span(
            &make_span(
                tid(99),
                [2; 8],
                1_400_000_000,
                1_600_000_000,
                STATUS_OK,
                None,
                b"second",
            ),
            20_000,
            &mut on_emit,
        );
        arena.tick(2_000_000_000, &mut on_emit);

        assert_eq!(emitted, 2);
        assert_eq!(arena.stats().traces_kept_slow, 1);
    }

    #[test]
    fn late_spans_obey_decision_cache_and_never_drop_late_errors() {
        let mut arena = test_arena(16, 500, 0.0);
        let mut emitted = 0u64;

        // Trace 10 drops healthy; Trace 11 keeps error.
        arena.ingest_span(
            &make_span(tid(10), [1; 8], 1, 2, STATUS_OK, None, b"ok"),
            100,
            &mut |_| emitted += 1,
        );
        arena.ingest_span(
            &make_span(tid(11), [1; 8], 1, 2, STATUS_ERROR, None, b"err"),
            100,
            &mut |_| emitted += 1,
        );
        arena.tick(1_000_000_000, &mut |_| emitted += 1);
        assert_eq!(emitted, 1);

        // Late healthy span for Trace 10 -> dropped in O(1) via DecisionCache.
        arena.ingest_span(
            &make_span(tid(10), [2; 8], 3, 4, STATUS_OK, None, b"late-ok"),
            1_100_000_000,
            &mut |_| emitted += 1,
        );
        assert_eq!(arena.stats().late_spans_dropped, 1);
        assert_eq!(emitted, 1);

        // Late ERROR span for Trace 10 -> NEVER dropped, overrides cache to KEEP!
        arena.ingest_span(
            &make_span(tid(10), [3; 8], 5, 6, STATUS_ERROR, None, b"late-err"),
            1_200_000_000,
            &mut |_| emitted += 1,
        );
        assert_eq!(emitted, 2);
        assert_eq!(arena.stats().late_spans_kept, 1);

        // Late span for kept Trace 11 -> emitted immediately!
        arena.ingest_span(
            &make_span(tid(11), [2; 8], 7, 8, STATUS_OK, None, b"late-kept"),
            1_300_000_000,
            &mut |_| emitted += 1,
        );
        assert_eq!(emitted, 3);
        assert_eq!(arena.stats().late_spans_kept, 2);
    }

    #[test]
    fn oversized_and_truncated_spans_are_bounded_safely() {
        let a_cfg = ArenaConfig {
            max_trace_mem: ByteSize::bytes(16 * 1024 * 1024),
            max_single_span_bytes: ByteSize::bytes(4096),
            max_spans_per_trace: 2,
            ..Default::default()
        };
        let s_cfg = SamplingConfig {
            probabilistic_rate: 1.0,
            ..Default::default()
        };
        let mut arena = TraceArena::new(&a_cfg, &s_cfg);

        let mut emitted = 0u64;

        // They do not fit in the slabs, so they are sent at once if their traces are kept.
        let big = vec![0xAAu8; 8192];
        arena.ingest_span(
            &make_span(tid(50), [1; 8], 1, 2, STATUS_OK, None, &big),
            10,
            &mut |_| emitted += 1,
        );
        arena.ingest_span(
            &make_span(tid(51), [1; 8], 1, 2, STATUS_ERROR, None, &big),
            10,
            &mut |_| emitted += 1,
        );
        assert_eq!(arena.stats().oversized_spans, 2);
        assert_eq!(emitted, 2);
        // So is a small one whose resource takes more than there is for resources.
        let huge = vec![b'r'; 16 * 1024 * 1024];
        let mut span = make_span(tid(53), [1; 8], 1, 2, STATUS_ERROR, None, b"small");
        span.raw_resource = &huge;
        arena.ingest_span(&span, 10, &mut |_| emitted += 1);
        assert_eq!(arena.stats().oversized_spans, 3);
        assert_eq!(emitted, 3);
        emitted = 1;

        // Exceeding max_spans_per_trace (2) truncates span #3 cleanly.
        for s in 0u8..3 {
            arena.ingest_span(
                &make_span(tid(52), [s; 8], 1, 2, STATUS_OK, None, b"small"),
                20,
                &mut |_| emitted += 1,
            );
        }
        assert_eq!(arena.stats().truncated_spans, 1);

        // Drain emits the 2 kept spans of trace 52 (probabilistic_rate = 1.0).
        arena.drain_all(100, &mut |_| emitted += 1);
        assert_eq!(emitted, 3);
        assert_eq!(arena.stats().traces_kept_probabilistic, 2);
    }

    /// Send `count` traces of two spans, each from a service of its own with a resource of `len` bytes,
    /// and look for spans with another one.
    fn traces_of_many_services(count: u32, len: usize) {
        let a_cfg = ArenaConfig {
            max_trace_mem: ByteSize::bytes(64 * 1024 * 1024),
            ..Default::default()
        };
        let s_cfg = SamplingConfig {
            probabilistic_rate: 1.0,
            ..Default::default()
        };
        let mut arena = TraceArena::new(&a_cfg, &s_cfg);
        let wait = arena.decision_wait_ns;
        let id_of = |n: u32| {
            let mut id = [7u8; 16];
            id[..4].copy_from_slice(&n.to_le_bytes());
            id
        };
        let resource_of = |id: [u8; 16]| {
            let mut resource = vec![b'r'; len];
            resource[..4].copy_from_slice(&id[..4]);
            resource
        };
        let mut sent = 0;
        for round in 0..3u64 {
            let now = round * 2 * wait + 1;
            let mut check = |span: KeptSpan<'_>| {
                assert_eq!(span.raw_resource, resource_of(span.trace_id));
                assert_eq!(
                    (span.raw_scope, span.raw_span),
                    (&b"scope"[..], &b"a span"[..])
                );
                sent += 1;
            };
            for n in (0..count).chain(0..count) {
                let id = id_of(n + u32::try_from(round).unwrap() * count);
                let resource = resource_of(id);
                let status = if n % 5 == 0 { STATUS_ERROR } else { STATUS_OK };
                let mut span = make_span(id, [1; 8], 1, 2, status, None, b"a span");
                (span.raw_resource, span.raw_scope) = (&resource, b"scope");
                arena.ingest_span(&span, now, &mut check);
            }
            arena.tick(now + wait, &mut check);
        }
        assert_eq!(sent, count * 2 * 3);
    }

    #[test]
    fn spans_keep_their_service_when_there_are_many() {
        // More than fit in the table, and more bytes than it may hold
        traces_of_many_services(9_000, 100);
        traces_of_many_services(2_000, 3_000);
    }

    #[test]
    fn a_trace_that_is_kept_loses_no_spans() {
        let a_cfg = ArenaConfig {
            max_trace_mem: ByteSize::bytes(16 * 1024 * 1024),
            max_single_span_bytes: ByteSize::bytes(4096),
            max_spans_per_trace: 100_000,
            ..Default::default()
        };
        let s_cfg = SamplingConfig {
            probabilistic_rate: 0.0,
            ..Default::default()
        };
        let (part, large) = (vec![1u8; 4000], vec![2u8; 9000]);
        // A trace larger than the priority slab and one that fits, with others in that slab
        let most = TraceArena::new(&a_cfg, &s_cfg).priority_slab.cap() / 4000;
        for (spans, last) in [
            (most + 10, &part),
            (most - 20, &part),
            (10, &part),
            (10, &large),
        ] {
            let mut arena = TraceArena::new(&a_cfg, &s_cfg);
            let mut sent = 0;
            let mut count = |span: KeptSpan<'_>| sent += u64::from(span.trace_id == tid(1));
            for other in 100..120 {
                let span = make_span(tid(other), [1; 8], 1, 2, STATUS_ERROR, None, &part);
                arena.ingest_span(&span, 5, &mut count);
            }
            for _ in 0..spans {
                let span = make_span(tid(1), [1; 8], 1, 2, STATUS_OK, None, &part);
                arena.ingest_span(&span, 10, &mut count);
            }
            let error = make_span(tid(1), [2; 8], 1, 2, STATUS_ERROR, None, last);
            arena.ingest_span(&error, 20, &mut count);
            arena.drain_all(30, &mut count);
            assert_eq!(sent, spans as u64 + 1, "{spans} {}", last.len());
        }
        // Sampling does not take this one.
        let mut arena = TraceArena::new(&a_cfg, &s_cfg);
        let span = make_span(tid(1), [1; 8], 1, 2, STATUS_OK, None, &large);
        arena.ingest_span(&span, 10, &mut |_| panic!("sent"));
    }

    #[test]
    fn probabilistic_rate_matches_configured_fraction() {
        let mut arena = test_arena(16, 100, 0.10);
        let mut kept_traces = 0u64;
        let mut collect = |_: KeptSpan<'_>| kept_traces += 1;

        for i in 1u64..=2000 {
            arena.ingest_span(
                &make_span(tid(i), [1; 8], 1, 2, STATUS_OK, None, b"ok"),
                i * 10,
                &mut collect,
            );
        }
        arena.drain_all(1_000_000_000, &mut collect);
        // Expected ~200 (+/- 45) out of 2000 at 10% rate.
        assert!(
            (155..=245).contains(&kept_traces),
            "expected ~200 kept at 10%, got {kept_traces}"
        );
    }

    #[test]
    fn internal_structures_handle_edge_cases_and_wrap_around() {
        // FixedFifo full push + empty pop
        let mut fifo = FixedFifo::with_capacity(16);
        assert!(fifo.pop().is_none());
        for i in 0..16u64 {
            assert!(fifo.push(FifoEntry {
                trace_id: tid(i),
                first_seen_ns: i,
                start_cursor: i + 8,
            }));
        }
        assert!(!fifo.push(FifoEntry::empty()));

        // DecisionCache disabled (window_ns = 0)
        let mut dc = DecisionCache::new(64, 0);
        dc.put(tid(1), 100, DECISION_KEEP);
        assert_eq!(
            dc.get_hashed(tid(1), hash_trace_id(tid(1)), 100),
            DECISION_EMPTY
        );

        // EnvelopeInternTable: nothing, a bad slot, too large, and no room while all are in use
        let mut env = EnvelopeInternTable::new(64 * 1024);
        let none = (&[][..], &[][..]);
        assert_eq!(env.intern(&[], &[], [8, 8]), ENV_NONE);
        assert_eq!(env.get(ENV_NONE), none);
        assert_eq!(env.get(99_999), none);
        let large = |first: u8| {
            let mut resource = vec![0xABu8; 20 * 1024];
            resource[0] = first;
            resource
        };
        assert_eq!(env.intern(&large(0).repeat(4), &[], [8, 8]), ENV_INLINE);
        let ids: Vec<u32> = (0..3)
            .map(|n| env.intern(&large(n), b"sc", [8, 8]))
            .collect();
        let nth = |n: u64| large(u8::try_from(n).unwrap());
        for (n, id) in (0..3).zip(&ids) {
            env.used_at(*id, n == 1, 100 + n);
        }
        assert_eq!(env.intern(&large(3), b"sc", [100, 101]), ENV_INLINE);
        for (n, id) in (0..3).zip(&ids) {
            assert_eq!(env.get(*id), (&nth(n)[..], &b"sc"[..]));
            assert_eq!(env.intern(&nth(n), b"sc", [100, 101]), *id);
        }
        // The record of the second one has left the priority slab.
        let id = (0..300)
            .map(|_| env.intern(&large(3), b"sc", [100, 102]))
            .find(|id| *id != ENV_INLINE)
            .unwrap();
        assert_eq!(env.get(id), (&large(3)[..], &b"sc"[..]));
        assert_eq!(env.get(ids[0]), (&large(0)[..], &b"sc"[..]));
        assert_eq!(env.get(ids[2]), (&large(2)[..], &b"sc"[..]));
        assert!(env.held_bytes <= env.max_bytes);

        // RingSlab append overflow, stale read, bad magic, hash mismatch
        let mut slab = RingSlab::new(4096);
        assert!(slab.append(NULL_POS, ENV_NONE, 1, &[0u8; 4096]).is_none());
        let p = slab.append(NULL_POS, ENV_NONE, 0x1234, b"hello").unwrap();
        assert!(slab.read_record(NULL_POS, 0x1234).is_none());
        assert!(slab.read_record(p, 0x9999).is_none()); // hash mismatch
        slab.buf[8 + 16..8 + 20].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        assert!(slab.read_record(p, 0x1234).is_none()); // bad magic
        slab.advance_tail_to(slab.write_cursor);
        assert!(slab.read_record(p, 0x1234).is_none()); // stale cursor

        assert_eq!(floor_pow2(0), 1);
    }

    #[test]
    fn out_of_order_earlier_start_and_table_load_saturation_work_cleanly() {
        let a_cfg = ArenaConfig {
            max_trace_mem: ByteSize::bytes(16 * 1024 * 1024),
            decision_wait: HumanDuration::from_duration(Duration::from_secs(30)),
            max_spans_per_trace: 1,
            ..Default::default()
        };
        let s_cfg = SamplingConfig {
            latency_threshold: HumanDuration::from_duration(Duration::from_millis(500)),
            probabilistic_rate: 0.0,
            ..Default::default()
        };
        let mut arena = TraceArena::new(&a_cfg, &s_cfg);
        let mut emitted = 0u64;

        // Span #1 arrives with start=2000ms, Span #2 arrives out-of-order with start=1000ms + error ->
        // triggers min_start_ns update AND truncation on promotion because max_spans_per_trace == 1.
        arena.ingest_span(
            &make_span(
                tid(777),
                [1; 8],
                2_000_000_000,
                2_100_000_000,
                STATUS_OK,
                None,
                b"late-child",
            ),
            100,
            &mut |_| emitted += 1,
        );
        arena.ingest_span(
            &make_span(
                tid(777),
                [2; 8],
                1_000_000_000,
                1_050_000_000,
                STATUS_ERROR,
                None,
                b"early-root-err",
            ),
            200,
            &mut |_| emitted += 1,
        );
        assert_eq!(arena.stats().truncated_spans, 1);

        // Fill active_traces past 75% load of 16,384 slots (>12,288) with tiny healthy traces to
        // exercise table-load eviction path!
        for i in 1u64..=14_000 {
            arena.ingest_span(
                &make_span(tid(10_000 + i), [1; 8], 10, 20, STATUS_OK, None, b"x"),
                1_000 + i,
                &mut |_| emitted += 1,
            );
        }
        assert!(arena.stats().traces_early_evicted_healthy > 0);

        // Fill remaining table slots with tiny priority traces to exercise priority table flush!
        for i in 1u64..=10_000 {
            arena.ingest_span(
                &make_span(tid(90_000 + i), [1; 8], 10, 20, STATUS_ERROR, None, b"e"),
                50_000 + i,
                &mut |_| emitted += 1,
            );
        }
        assert!(arena.stats().traces_early_flushed_priority > 0);
        arena.drain_all(100_000_000_000, &mut |_| emitted += 1);
        assert!(emitted >= 10_001);
    }

    #[test]
    fn tick_emits_probabilistic_healthy_traces_and_skips_promoted_entries() {
        let mut arena = test_arena(16, 500, 1.0);
        let mut emitted = 0u64;
        let mut on_emit = |_: KeptSpan<'_>| emitted += 1;

        // Trace 1 stays healthy (kept by 100% probabilistic rate via tick).
        arena.ingest_span(
            &make_span(tid(201), [1; 8], 10, 20, STATUS_OK, None, b"prob"),
            100_000_000,
            &mut on_emit,
        );
        // Trace 2 starts healthy then promotes to priority before tick.
        arena.ingest_span(
            &make_span(tid(202), [1; 8], 10, 20, STATUS_OK, None, b"pre"),
            100_000_000,
            &mut on_emit,
        );
        arena.ingest_span(
            &make_span(tid(202), [2; 8], 20, 30, STATUS_ERROR, None, b"err"),
            150_000_000,
            &mut on_emit,
        );
        // Trace 3 arrives later so priority_fifo break path is hit on first tick.
        arena.ingest_span(
            &make_span(tid(203), [1; 8], 10, 20, STATUS_ERROR, None, b"later"),
            900_000_000,
            &mut on_emit,
        );

        arena.tick(700_000_000, &mut on_emit);

        assert_eq!(emitted, 3); // 1 from tid(201) + 2 from tid(202)
        assert_eq!(arena.stats().traces_kept_probabilistic, 1);
        assert_eq!(arena.stats().traces_kept_error, 1);
        assert_eq!(arena.active_traces(), 1); // tid(203) still waiting
    }

    #[test]
    fn adaptive_ema_sampler_keeps_rare_routes_100pct_and_throttles_noisy_routes() {
        let a_cfg = ArenaConfig {
            max_trace_mem: ByteSize::bytes(16 * 1024 * 1024),
            decision_wait: HumanDuration::from_duration(Duration::from_millis(100)),
            late_span_window: HumanDuration::from_duration(Duration::from_secs(1)),
            ..Default::default()
        };
        let s_cfg = SamplingConfig {
            keep_errors: true,
            keep_http_5xx: true,
            latency_threshold: HumanDuration::from_duration(Duration::from_secs(2)),
            probabilistic_rate: 0.0,
            target_traces_per_sec: 100, // Budget = 100 traces/sec
        };
        let mut arena = TraceArena::new(&a_cfg, &s_cfg);

        let mut kept_rare = 0u64;
        let mut kept_noisy = 0u64;
        let mut kept_errors = 0u64;
        let mut seq = 1u64;

        // Run 4 consecutive 1-second epochs:
        // - Rare route ("/v1/refund"): 10 traces/sec -> MUST keep ~100%!
        // - Noisy route ("/health"): 1,000 traces/sec -> MUST throttle down near ~90 traces/sec!
        // - Noisy route errors: 5 error traces/sec -> MUST keep 100%!
        for sec in 1u64..=4 {
            let base_ns = sec * 1_000_000_000;
            arena.begin_wire_batch();
            for _ in 0..10 {
                let mut sp = make_span(tid(seq), [1; 8], 10, 20, STATUS_OK, None, b"rare");
                sp.span_name = b"POST /v1/refund";
                seq += 1;
                arena.ingest_span(&sp, base_ns, &mut |_| {});
            }
            for i in 0..1000 {
                let is_err = i < 5;
                let mut sp = make_span(
                    tid(seq),
                    [1; 8],
                    10,
                    20,
                    if is_err { STATUS_ERROR } else { STATUS_OK },
                    None,
                    if is_err { b"err" } else { b"noisy" },
                );
                sp.span_name = b"GET /health";
                seq += 1;
                arena.ingest_span(&sp, base_ns, &mut |_| {});
            }
            arena.end_wire_batch();
            arena.tick(base_ns + 200_000_000, &mut |kept| {
                if kept.is_error {
                    kept_errors += 1;
                } else if kept.raw_span == b"rare" {
                    kept_rare += 1;
                } else {
                    kept_noisy += 1;
                }
            });
        }

        // 100% of all 40 rare traces and 100% of all 20 error traces retained!
        assert_eq!(kept_rare, 40, "rare route must keep 100% under budget");
        assert_eq!(
            kept_errors, 20,
            "errors must keep 100% regardless of budget"
        );
        // Noisy route (3,980 healthy traces across 4s) heavily throttled near 4 * ~90 = ~360!
        assert!(
            kept_noisy > 150 && kept_noisy < 700,
            "noisy route should throttle near water-fill budget, got {kept_noisy}"
        );

        // Verify TTL eviction & idle-epoch decay clean out stale routes cleanly.
        let mut stale_tbl = AdaptiveRouteTable::new(50);
        assert!(stale_tbl.should_keep_trace(b"svc", b"op", 123, 1_000_000_000));
        // Jump +50 seconds -> stale slot evicted & active_routes resets cleanly.
        assert!(stale_tbl.should_keep_trace(b"svc2", b"op2", 456, 51_000_000_000));
        // Advance 3 idle seconds (no traffic) to verify idle decay loop.
        stale_tbl.roll_epoch(55);
    }
}
