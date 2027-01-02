//! Scratch buffers, runtime values, fast byte and SWAR helpers, and per-value caches.
//!
//! Keeps per-worker memory bounded across large logs while avoiding allocations during execution.

use super::super::grok::{PosSpan, parse_querystring_map};
use super::super::steps::format_java_double;
use super::super::values::{normalize_status_static, parse_str_to_epoch_ms};
use super::super::web::{parse_datadog_url, parse_user_agent, percent_decode_lossy};
use super::json::{JsonSeg, JsonSpan};
use super::kv::KvSpan;
use super::symbols::{PlanOutput, TargetFormat};
use super::{
    BUILTIN_LOG_TYPE, BUILTIN_SPAN_ID, BUILTIN_STATUS, BUILTIN_TRACE_ID, DATE_CACHE_SIZE,
    DirectRouteUpdate, MAX_CACHED_VAL_LEN, MAX_PLAN_SPANS, MAX_SCRATCH_BYTES, PlanInputKind,
    ReadyApply, RegisterRouteSpec, STATUS_CACHE_SIZE, VAL_KEY_MAX, WEB_CACHE_SIZE,
};
use crate::byte_marks::KvMaskBlock;
use crate::destinations::fields::SYSLOG_FIELD_NAMES;
use crate::tape::{ByteRange, PLAIN_KEY, PLAIN_VAL, fmt_i64_buf};
use serde_json::{Map, Number, Value};
use std::sync::Arc;

/// Reusable per-worker scratch buffers for scanning and plan execution.
#[derive(Debug, Default)]
pub(super) struct PlanScratch {
    pub(super) kv_masks: Vec<KvMaskBlock>,
    pub(super) kv_spans: Vec<KvSpan>,
    pub(super) pos_spans: Vec<PosSpan>,
    pub(super) json_marks: Vec<u32>,
    pub(super) json_keys: Vec<JsonSeg>,
    pub(super) json_spans: Vec<JsonSpan>,
    pub(super) seg_stack: Vec<JsonSeg>,
    pub(super) seg_hashes: Vec<u64>,
    pub(super) span_segs: Vec<JsonSeg>,
    pub(super) key_unesc: Vec<u8>,
    pub(super) unescape_buf: Vec<u8>,
    /// True when the current JSON scan came from the plain-ASCII bitmask pass (all strings plain and in body).
    pub(super) json_all_plain: bool,
    pub(super) op_buf: Vec<u8>,
    pub(super) op_vals: Vec<RuntimeVal>,
    pub(super) out_vals: Vec<RuntimeVal>,
    pub(super) arr_buf: Vec<u8>,
    pub(super) web_hits: Vec<Arc<[CachedField]>>,
    pub(super) tags_out: Vec<TagOut>,
    pub(super) key_tmp: Vec<u8>,
    /// Rare unescaped spans collected during block fill for follow-up arena copy.
    pub(super) slow_spans: Vec<(usize, u16)>,
    pub(super) float_buf: String,
    pub(super) emitted_keys: Vec<u8>,
    pub(super) emitted_key_spans: Vec<(u32, u16)>,
    pub(super) layout_vals: Vec<(u32, u32)>,
    pub(super) layout_kinds: Vec<u8>,
    pub(super) ready: ReadyApply,
    pub(super) route_update: Option<DirectRouteUpdate>,
    pub(super) register_route: Option<RegisterRouteSpec>,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct TagOut {
    pub(super) name_start: u32,
    pub(super) name_len: u32,
    pub(super) val_start: u32,
    pub(super) val_len: u32,
    pub(super) plain_key: bool,
    pub(super) plain_val: bool,
}

impl PlanScratch {
    pub(super) fn reset_scan(&mut self) {
        self.kv_masks.clear();
        self.kv_spans.clear();
        self.pos_spans.clear();
        self.json_marks.clear();
        self.json_keys.clear();
        self.json_spans.clear();
        self.seg_stack.clear();
        self.seg_hashes.clear();
        self.span_segs.clear();
        self.key_unesc.clear();
        self.unescape_buf.clear();
        self.layout_vals.clear();
        self.layout_kinds.clear();
        self.json_all_plain = false;
        if self.layout_vals.capacity() > 256 {
            self.layout_vals.shrink_to(256);
        }
        if self.layout_kinds.capacity() > 256 {
            self.layout_kinds.shrink_to(256);
        }
        if self.kv_masks.capacity() > 1024 {
            self.kv_masks.shrink_to(1024);
        }
        if self.kv_spans.capacity() > MAX_PLAN_SPANS {
            self.kv_spans.shrink_to(MAX_PLAN_SPANS);
        }
        if self.pos_spans.capacity() > 256 {
            self.pos_spans.shrink_to(256);
        }
        if self.json_marks.capacity() > MAX_SCRATCH_BYTES / 4 {
            self.json_marks.shrink_to(MAX_SCRATCH_BYTES / 4);
        }
        if self.json_keys.capacity() > MAX_PLAN_SPANS {
            self.json_keys.shrink_to(MAX_PLAN_SPANS);
        }
        if self.json_spans.capacity() > MAX_PLAN_SPANS {
            self.json_spans.shrink_to(MAX_PLAN_SPANS);
        }
        if self.span_segs.capacity() > 4096 {
            self.span_segs.shrink_to(4096);
        }
        if self.unescape_buf.capacity() > MAX_SCRATCH_BYTES {
            self.unescape_buf.shrink_to(MAX_SCRATCH_BYTES);
        }
        if self.key_unesc.capacity() > MAX_SCRATCH_BYTES {
            self.key_unesc.shrink_to(MAX_SCRATCH_BYTES);
        }
    }

    pub(super) fn reset_exec(&mut self) {
        self.op_buf.clear();
        self.op_vals.clear();
        self.out_vals.clear();
        self.arr_buf.clear();
        self.web_hits.clear();
        self.tags_out.clear();
        self.key_tmp.clear();
        self.slow_spans.clear();
        self.float_buf.clear();
        self.emitted_keys.clear();
        self.emitted_key_spans.clear();
        self.ready = ReadyApply::default();
        self.route_update = None;
        self.register_route = None;
        if self.op_buf.capacity() > MAX_SCRATCH_BYTES {
            self.op_buf.shrink_to(MAX_SCRATCH_BYTES);
        }
        if self.op_vals.capacity() > 1024 {
            self.op_vals.shrink_to(1024);
        }
        if self.out_vals.capacity() > 1024 {
            self.out_vals.shrink_to(1024);
        }
        if self.arr_buf.capacity() > MAX_SCRATCH_BYTES {
            self.arr_buf.shrink_to(MAX_SCRATCH_BYTES);
        }
        if self.web_hits.capacity() > 64 {
            self.web_hits.shrink_to(64);
        }
        if self.tags_out.capacity() > 64 {
            self.tags_out.shrink_to(64);
        }
        if self.key_tmp.capacity() > 1024 {
            self.key_tmp.shrink_to(1024);
        }
        if self.slow_spans.capacity() > 1024 {
            self.slow_spans.shrink_to(1024);
        }
        if self.float_buf.capacity() > 256 {
            self.float_buf.shrink_to(256);
        }
        if self.emitted_keys.capacity() > MAX_SCRATCH_BYTES {
            self.emitted_keys.shrink_to(MAX_SCRATCH_BYTES);
        }
        if self.emitted_key_spans.capacity() > 1024 {
            self.emitted_key_spans.shrink_to(1024);
        }
    }
}

/// Where string bytes live during plan execution.
#[derive(Debug, Clone, Copy)]
pub(super) enum StrLoc {
    /// Subslice of original event body bytes already on the tape.
    Body { start: u32, len: u32 },
    /// Subslice of `scratch.unescape_buf`.
    Unescape { start: u32, len: u32 },
    /// Subslice of `scratch.op_buf`.
    OpBuf { start: u32, len: u32 },
    /// Subslice of `branch.const_slab`.
    Const { start: u32, len: u32 },
    /// Static string literal (e.g. canonical status name).
    Static(&'static str),
    /// Original event service slice (`meta.service`).
    Service,
}

/// Zero-allocation runtime value during plan execution.
#[derive(Debug, Clone, Copy)]
pub(super) enum RuntimeVal {
    Missing,
    Str {
        loc: StrLoc,
        plain: bool,
    },
    Int(i64),
    Float(f64),
    Bool(bool),
    /// Canonicalized JSON array bytes inside `scratch.arr_buf`.
    JsonArr {
        start: u32,
        len: u32,
    },
    /// Uncanonicalized JSON array slice inside original `body`.
    RawArr {
        start: u32,
        len: u32,
    },
    /// Index into `scratch.web_hits` (flattened URL / User-Agent fields).
    WebHit(u16),
}

/// Immutable evaluation context passed through phase 1 without borrowing `scratch`.
#[derive(Clone, Copy)]
pub(super) struct EvalEnv<'a> {
    pub(super) input_kind: PlanInputKind,
    pub(super) body: &'a [u8],
    pub(super) const_slab: &'a str,
    pub(super) init_service: Option<&'a str>,
}

/// Compact inline key representing a scalar runtime value for single-entry answer caching.
#[derive(Debug, Clone, Copy)]
pub(super) struct ValKey {
    /// `0` = empty, `1` = Str bytes, `2` = Int, `3` = Float bits, `4` = Bool, `5` = Missing.
    kind: u8,
    len: u8,
    bytes: [u8; VAL_KEY_MAX],
}

impl Default for ValKey {
    fn default() -> Self {
        Self {
            kind: 0,
            len: 0,
            bytes: [0u8; VAL_KEY_MAX],
        }
    }
}

impl ValKey {
    #[inline]
    pub(super) fn from_runtime(
        rv: RuntimeVal,
        env: EvalEnv<'_>,
        scratch: &PlanScratch,
    ) -> Option<Self> {
        let mut key = Self::default();
        match rv {
            RuntimeVal::Str { loc, .. } => {
                let raw = resolve_env_bytes(loc, env, scratch);
                if raw.len() > VAL_KEY_MAX {
                    return None;
                }
                key.kind = 1;
                #[allow(clippy::cast_possible_truncation)]
                {
                    key.len = raw.len() as u8;
                }
                key.bytes[..raw.len()].copy_from_slice(raw);
                Some(key)
            }
            RuntimeVal::Int(i) => {
                key.kind = 2;
                key.len = 8;
                key.bytes[..8].copy_from_slice(&i.to_le_bytes());
                Some(key)
            }
            RuntimeVal::Float(f) => {
                key.kind = 3;
                key.len = 8;
                key.bytes[..8].copy_from_slice(&f.to_bits().to_le_bytes());
                Some(key)
            }
            RuntimeVal::Bool(b) => {
                key.kind = 4;
                key.len = 1;
                key.bytes[0] = u8::from(b);
                Some(key)
            }
            RuntimeVal::Missing => {
                key.kind = 5;
                key.len = 0;
                Some(key)
            }
            RuntimeVal::JsonArr { .. } | RuntimeVal::RawArr { .. } | RuntimeVal::WebHit(_) => None,
        }
    }

    #[inline]
    pub(super) fn matches_runtime(
        &self,
        rv: RuntimeVal,
        env: EvalEnv<'_>,
        scratch: &PlanScratch,
    ) -> bool {
        match (self.kind, rv) {
            (1, RuntimeVal::Str { loc, .. }) => {
                let raw = resolve_env_bytes(loc, env, scratch);
                usize::from(self.len) == raw.len() && bytes_eq_fast(&self.bytes[..raw.len()], raw)
            }
            (2, RuntimeVal::Int(i)) => {
                u64::from_le_bytes([
                    self.bytes[0],
                    self.bytes[1],
                    self.bytes[2],
                    self.bytes[3],
                    self.bytes[4],
                    self.bytes[5],
                    self.bytes[6],
                    self.bytes[7],
                ]) == i.cast_unsigned()
            }
            (3, RuntimeVal::Float(f)) => {
                u64::from_le_bytes([
                    self.bytes[0],
                    self.bytes[1],
                    self.bytes[2],
                    self.bytes[3],
                    self.bytes[4],
                    self.bytes[5],
                    self.bytes[6],
                    self.bytes[7],
                ]) == f.to_bits()
            }
            (4, RuntimeVal::Bool(b)) => self.bytes[0] == u8::from(b),
            (5, RuntimeVal::Missing) => true,
            _ => false,
        }
    }
}

#[derive(Debug, Clone)]
pub(super) enum CachedScalar {
    Str(String),
    Int(i64),
    Float(f64),
    Bool(bool),
}

#[derive(Debug, Clone)]
pub(super) struct CachedField {
    pub(super) sub_path: String,
    pub(super) val: CachedScalar,
    pub(super) plain_key: bool,
    pub(super) plain_val: bool,
    pub(super) dotted: bool,
}

#[derive(Debug, Clone, Default)]
struct StatusSlot {
    raw: [u8; 32],
    len: u8,
    norm: &'static str,
    sev: u8,
}

#[derive(Debug, Clone, Copy, Default)]
struct DateSecSlot {
    prefix: [u8; 19],
    tz: [u8; 6],
    tz_len: u8,
    valid: bool,
    base_ms: i64,
}

#[derive(Debug, Default)]
pub(super) struct DateSecCache {
    slots: [DateSecSlot; DATE_CACHE_SIZE],
    next: usize,
}

impl DateSecCache {
    #[inline]
    fn lookup(&self, prefix: &[u8], tz: &[u8]) -> Option<i64> {
        for slot in &self.slots {
            if slot.valid
                && usize::from(slot.tz_len) == tz.len()
                && bytes_eq_fast(&slot.prefix, prefix)
                && &slot.tz[..tz.len()] == tz
            {
                return Some(slot.base_ms);
            }
        }
        None
    }

    fn insert(&mut self, prefix: &[u8], tz: &[u8], base_ms: i64) {
        if prefix.len() != 19 || tz.len() > 6 {
            return;
        }
        let slot = &mut self.slots[self.next];
        self.next = (self.next + 1) % DATE_CACHE_SIZE;
        slot.prefix.copy_from_slice(prefix);
        slot.tz[..tz.len()].copy_from_slice(tz);
        #[allow(clippy::cast_possible_truncation)]
        {
            slot.tz_len = tz.len() as u8;
        }
        slot.base_ms = base_ms;
        slot.valid = true;
    }
}

#[derive(Debug, Clone, Default)]
struct WebCacheSlot {
    key: Vec<u8>,
    flag: bool,
    valid: bool,
    fields: Arc<[CachedField]>,
}

/// Bounded per-value caches for status words, ISO-8601 seconds, URLs, user agents, and querystrings.
#[derive(Debug, Default)]
pub(super) struct ValueCaches {
    status: Vec<StatusSlot>,
    pub(super) date: DateSecCache,
    url: Vec<WebCacheSlot>,
    ua: Vec<WebCacheSlot>,
    qs: Vec<WebCacheSlot>,
}

impl ValueCaches {
    #[inline]
    pub(super) fn status_from_bytes(&mut self, raw: &[u8]) -> (&'static str, u8) {
        if raw.len() <= 32 && !raw.is_empty() {
            if self.status.is_empty() {
                self.status = vec![StatusSlot::default(); STATUS_CACHE_SIZE];
            }
            let h = hash_bytes_fast(0, raw);
            let idx = usize::try_from(h & (STATUS_CACHE_SIZE as u64 - 1)).unwrap_or(0);
            let slot = &mut self.status[idx];
            if usize::from(slot.len) == raw.len() && bytes_eq_fast(&slot.raw[..raw.len()], raw) {
                return (slot.norm, slot.sev);
            }
            let norm = std::str::from_utf8(raw).map_or("info", compute_status_from_str);
            let sev = status_to_otlp_severity(norm);
            slot.raw[..raw.len()].copy_from_slice(raw);
            #[allow(clippy::cast_possible_truncation)]
            {
                slot.len = raw.len() as u8;
            }
            slot.norm = norm;
            slot.sev = sev;
            return (norm, sev);
        }
        let norm = std::str::from_utf8(raw).map_or("info", compute_status_from_str);
        (norm, status_to_otlp_severity(norm))
    }

    pub(super) fn web_fields_bytes(
        &mut self,
        is_ua: bool,
        raw: &[u8],
        flag: bool,
    ) -> Arc<[CachedField]> {
        let build = || {
            let s = std::str::from_utf8(raw).unwrap_or("");
            let map = if is_ua {
                if flag {
                    parse_user_agent(&percent_decode_lossy(s))
                } else {
                    parse_user_agent(s)
                }
            } else {
                parse_datadog_url(s, flag)
            };
            Arc::<[CachedField]>::from(flatten_web_map(&map))
        };
        if raw.len() > MAX_CACHED_VAL_LEN {
            return build();
        }
        let table = if is_ua { &mut self.ua } else { &mut self.url };
        if table.is_empty() {
            *table = vec![WebCacheSlot::default(); WEB_CACHE_SIZE];
        }
        let h = hash_bytes_fast(u64::from(flag), raw);
        let idx = usize::try_from(h & (WEB_CACHE_SIZE as u64 - 1)).unwrap_or(0);
        let slot = &mut table[idx];
        if slot.valid && slot.flag == flag && bytes_eq_fast(&slot.key, raw) {
            return Arc::clone(&slot.fields);
        }
        let fields = build();
        slot.key.clear();
        slot.key.extend_from_slice(raw);
        slot.flag = flag;
        slot.valid = true;
        slot.fields = Arc::clone(&fields);
        fields
    }

    pub(super) fn qs_fields_bytes(&mut self, raw: &[u8]) -> Arc<[CachedField]> {
        let build = || {
            let s = std::str::from_utf8(raw).unwrap_or("");
            let map = parse_querystring_map(s);
            Arc::<[CachedField]>::from(flatten_web_map(&map))
        };
        if raw.len() > MAX_CACHED_VAL_LEN {
            return build();
        }
        if self.qs.is_empty() {
            self.qs = vec![WebCacheSlot::default(); WEB_CACHE_SIZE];
        }
        let h = hash_bytes_fast(0x4321, raw);
        let idx = usize::try_from(h & (WEB_CACHE_SIZE as u64 - 1)).unwrap_or(0);
        let slot = &mut self.qs[idx];
        if slot.valid && bytes_eq_fast(&slot.key, raw) {
            return Arc::clone(&slot.fields);
        }
        let fields = build();
        slot.key.clear();
        slot.key.extend_from_slice(raw);
        slot.valid = true;
        slot.fields = Arc::clone(&fields);
        fields
    }
}

/// Widen `start` and `len` to `usize` before adding so `start + len` never overflows `u32`.
#[inline(always)]
#[allow(clippy::inline_always)]
pub(super) fn slice_u32(buf: &[u8], start: u32, len: u32) -> &[u8] {
    let s = start as usize;
    let e = s + len as usize;
    &buf[s..e]
}

#[inline]
pub(super) fn hash_bytes_fast(mut h: u64, bytes: &[u8]) -> u64 {
    const K: u64 = 0x517c_c1b7_2722_0a95;
    h = h.wrapping_mul(K) ^ (bytes.len() as u64);
    let (chunks, rest) = bytes.as_chunks::<8>();
    for c in chunks {
        h = (h ^ u64::from_le_bytes(*c)).wrapping_mul(K);
    }
    if !rest.is_empty() {
        let mut tail = [0u8; 8];
        tail[..rest.len()].copy_from_slice(rest);
        h = (h ^ u64::from_le_bytes(tail)).wrapping_mul(K);
    }
    h
}

#[inline]
pub(super) fn bytes_eq_fast(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let (ac, ar) = a.as_chunks::<8>();
    let (bc, br) = b.as_chunks::<8>();
    for (x, y) in ac.iter().zip(bc) {
        if u64::from_ne_bytes(*x) != u64::from_ne_bytes(*y) {
            return false;
        }
    }
    if ar.is_empty() {
        return true;
    }
    if let (Some(ax), Some(bx)) = (a.last_chunk::<8>(), b.last_chunk::<8>()) {
        return u64::from_ne_bytes(*ax) == u64::from_ne_bytes(*bx);
    }
    ar == br
}

/// Compare `haystack[start..start + len]` with `expected[exp_off..exp_off + len]` using 8-byte
/// loads (no `memcmp`). `expected` must have at least 8 zero bytes of trailing padding.
#[inline(always)]
#[allow(clippy::inline_always)]
pub(super) fn eq_key_in_buf(
    haystack: &[u8],
    start: usize,
    expected: &[u8],
    exp_off: usize,
    len: usize,
) -> bool {
    if len == 0 {
        return true;
    }
    if len <= 8 {
        if let (Some(h), Some(e)) = (
            haystack.get(start..).and_then(|s| s.first_chunk::<8>()),
            expected.get(exp_off..).and_then(|s| s.first_chunk::<8>()),
        ) {
            let mask = u64::MAX >> (64 - len * 8);
            return ((u64::from_le_bytes(*h) ^ u64::from_le_bytes(*e)) & mask) == 0;
        }
        let mut i = 0;
        while i < len {
            if haystack[start + i] != expected[exp_off + i] {
                return false;
            }
            i += 1;
        }
        return true;
    }
    let h = &haystack[start..start + len];
    let e = &expected[exp_off..exp_off + len];
    let (hc, _) = h.as_chunks::<8>();
    let (ec, _) = e.as_chunks::<8>();
    for (x, y) in hc.iter().zip(ec) {
        if u64::from_ne_bytes(*x) != u64::from_ne_bytes(*y) {
            return false;
        }
    }
    if let (Some(ht), Some(et)) = (h.last_chunk::<8>(), e.last_chunk::<8>()) {
        return u64::from_ne_bytes(*ht) == u64::from_ne_bytes(*et);
    }
    true
}

#[inline]
pub(super) fn is_plain_json_bytes(raw: &[u8]) -> bool {
    raw.iter()
        .all(|&b| b.wrapping_sub(0x20) < 0x60 && b != b'"' && b != b'\\')
}

/// Parse 8 ASCII digits at once using SWAR (returns `None` if any byte is not `'0'..='9'`).
#[inline(always)]
#[allow(clippy::inline_always)]
fn swar_8_digits(chunk: [u8; 8]) -> Option<u64> {
    let val = u64::from_le_bytes(chunk);
    let v = val.wrapping_sub(0x3030_3030_3030_3030);
    if ((v | val.wrapping_add(0x4646_4646_4646_4646)) & 0x8080_8080_8080_8080) != 0 {
        return None;
    }
    let a = (v.wrapping_mul(0x0A01) >> 8) & 0x00FF_00FF_00FF_00FF;
    let b = (a.wrapping_mul(0x0064_0001) >> 16) & 0x0000_FFFF_0000_FFFF;
    Some(b.wrapping_mul((10_000u64 << 32) + 1) >> 32)
}

/// Parse `len` (`1..=8`) ASCII digits starting at `buf[start..]` using one 8-byte load when possible.
#[inline(always)]
#[allow(clippy::inline_always)]
fn swar_1_to_8_in_buf(buf: &[u8], start: usize, len: usize) -> Option<u64> {
    if len == 8 {
        return swar_8_digits(*buf.get(start..)?.first_chunk::<8>()?);
    }
    if let Some(chunk) = buf.get(start..).and_then(|s| s.first_chunk::<8>()) {
        let raw = u64::from_le_bytes(*chunk);
        let shift = (8 - len) * 8;
        let padded = (raw << shift) | (0x3030_3030_3030_3030u64 >> (len * 8));
        return swar_8_digits(padded.to_le_bytes());
    }
    let mut tmp = [b'0'; 8];
    tmp[8 - len..].copy_from_slice(&buf[start..start + len]);
    swar_8_digits(tmp)
}

/// Parse `len` (`1..=19`) ASCII digits starting at `buf[start..]` 8 bytes at a time.
#[inline]
pub(super) fn parse_u64_swar_in_buf(buf: &[u8], start: usize, len: usize) -> Option<u64> {
    const POW10: [u64; 9] = [
        1,
        10,
        100,
        1_000,
        10_000,
        100_000,
        1_000_000,
        10_000_000,
        100_000_000,
    ];
    match len {
        1..=8 => swar_1_to_8_in_buf(buf, start, len),
        9..=16 => {
            let hi = swar_8_digits(*buf.get(start..)?.first_chunk::<8>()?)?;
            let rem = len - 8;
            let lo = swar_1_to_8_in_buf(buf, start + 8, rem)?;
            Some(hi * POW10[rem] + lo)
        }
        17..=19 => {
            let p0 = swar_8_digits(*buf.get(start..)?.first_chunk::<8>()?)?;
            let p1 = swar_8_digits(*buf.get(start + 8..)?.first_chunk::<8>()?)?;
            let rem = len - 16;
            let p2 = swar_1_to_8_in_buf(buf, start + 16, rem)?;
            Some((p0 * 100_000_000 + p1) * POW10[rem] + p2)
        }
        _ => None,
    }
}

#[inline(always)]
#[allow(clippy::inline_always)]
pub(super) fn signed_from_u64(acc: u64, neg: bool) -> Option<i64> {
    if neg {
        if acc <= i64::MAX.cast_unsigned() + 1 {
            Some(acc.wrapping_neg().cast_signed())
        } else {
            None
        }
    } else {
        i64::try_from(acc).ok()
    }
}

#[inline]
pub(super) const fn body_subrange(body: ByteRange, start: u32, len: u32) -> ByteRange {
    if len == 0 {
        ByteRange::EMPTY
    } else {
        ByteRange {
            start: body.start.saturating_add(start),
            len,
        }
    }
}

#[inline]
pub(super) fn plain_flags(key: bool, val: bool) -> u8 {
    (u8::from(key) * PLAIN_KEY) | (u8::from(val) * PLAIN_VAL)
}

pub(super) fn fmt_json_float(f: f64) -> String {
    Number::from_f64(f).map_or_else(|| f.to_string(), |n| n.to_string())
}

#[inline]
pub(super) fn builtin_kind_for(name: &[u8]) -> u8 {
    match name {
        b"hallow.log_type" => BUILTIN_LOG_TYPE,
        b"status" => BUILTIN_STATUS,
        b"trace_id" => BUILTIN_TRACE_ID,
        b"span_id" => BUILTIN_SPAN_ID,
        _ => 0,
    }
}

/// Build the per-output collision bitset against incoming field names and optional syslog header names.
pub(super) fn compute_output_skip_bits(
    outputs: &[PlanOutput],
    key_slab: &[u8],
    names: &[(u16, u16)],
    sig: &[u8],
    syslog_mask: u8,
) -> (bool, Vec<u64>) {
    let words = outputs.len().div_ceil(64);
    let mut skip_bits = Vec::new();
    let mut any_collision = false;
    for (idx, out) in outputs.iter().enumerate() {
        if out.is_dynamic_obj || out.check_all {
            continue;
        }
        let out_key = slice_u32(key_slab, out.key_off, out.key_len);
        let mut collides = names.iter().any(|&(off, len)| {
            let l = usize::from(len);
            l == out_key.len() && eq_key_in_buf(out_key, 0, sig, usize::from(off), l)
        });
        if !collides && syslog_mask != 0 {
            collides = SYSLOG_FIELD_NAMES
                .iter()
                .enumerate()
                .any(|(bit, &sname)| (syslog_mask & (1u8 << bit)) != 0 && sname == out_key);
        }
        if collides {
            if !any_collision {
                skip_bits.resize(words, 0);
                any_collision = true;
            }
            skip_bits[idx >> 6] |= 1u64 << (idx & 63);
        }
    }
    (any_collision, skip_bits)
}

#[inline]
pub(super) fn resolve_loc_bytes<'a>(
    loc: StrLoc,
    orig_body: &'a [u8],
    orig_service: &'a [u8],
    unescape_buf: &'a [u8],
    op_buf: &'a [u8],
    const_slab: &'a str,
) -> &'a [u8] {
    match loc {
        StrLoc::Body { start, len } => slice_u32(orig_body, start, len),
        StrLoc::Unescape { start, len } => slice_u32(unescape_buf, start, len),
        StrLoc::OpBuf { start, len } => slice_u32(op_buf, start, len),
        StrLoc::Const { start, len } => {
            let s = start as usize;
            let e = s + len as usize;
            const_slab.as_bytes().get(s..e).unwrap_or(b"")
        }
        StrLoc::Static(s) => s.as_bytes(),
        StrLoc::Service => orig_service,
    }
}

#[inline]
pub(super) fn resolve_env_bytes<'a>(
    loc: StrLoc,
    env: EvalEnv<'a>,
    scratch: &'a PlanScratch,
) -> &'a [u8] {
    resolve_loc_bytes(
        loc,
        env.body,
        env.init_service.unwrap_or("").as_bytes(),
        &scratch.unescape_buf,
        &scratch.op_buf,
        env.const_slab,
    )
}

#[inline]
pub(super) fn resolve_str_loc<'a>(
    loc: StrLoc,
    env: EvalEnv<'a>,
    scratch: &'a PlanScratch,
) -> &'a str {
    match loc {
        StrLoc::Body { start, len } => {
            let s = start as usize;
            let e = s + len as usize;
            env.body
                .get(s..e)
                .and_then(|b| std::str::from_utf8(b).ok())
                .unwrap_or("")
        }
        StrLoc::Unescape { start, len } => {
            std::str::from_utf8(slice_u32(&scratch.unescape_buf, start, len)).unwrap_or("")
        }
        StrLoc::OpBuf { start, len } => {
            std::str::from_utf8(slice_u32(&scratch.op_buf, start, len)).unwrap_or("")
        }
        StrLoc::Const { start, len } => {
            let s = start as usize;
            let e = s + len as usize;
            env.const_slab.get(s..e).unwrap_or("")
        }
        StrLoc::Static(s) => s,
        StrLoc::Service => env.init_service.unwrap_or(""),
    }
}

#[inline]
pub(super) fn with_runtime_bytes<R>(
    rv: RuntimeVal,
    env: EvalEnv<'_>,
    scratch: &PlanScratch,
    f: impl FnOnce(&[u8]) -> R,
) -> Option<R> {
    match rv {
        RuntimeVal::Str { loc, .. } => Some(f(resolve_env_bytes(loc, env, scratch))),
        RuntimeVal::Int(i) => {
            let mut buf = [0u8; 32];
            Some(f(fmt_i64_buf(i, &mut buf)))
        }
        RuntimeVal::Float(x) => Some(f(fmt_json_float(x).as_bytes())),
        RuntimeVal::Bool(b) => Some(f(if b { b"true" } else { b"false" })),
        _ => None,
    }
}

/// View any scalar `RuntimeVal` as `&str` (matching `values::value_as_string`) without allocating
/// for strings, integers, or booleans.
#[inline]
pub(super) fn with_runtime_str<R>(
    rv: RuntimeVal,
    env: EvalEnv<'_>,
    scratch: &PlanScratch,
    f: impl FnOnce(&str) -> R,
) -> Option<R> {
    match rv {
        RuntimeVal::Str { loc, .. } => Some(f(resolve_str_loc(loc, env, scratch))),
        RuntimeVal::Int(i) => {
            let mut buf = [0u8; 32];
            let s = std::str::from_utf8(fmt_i64_buf(i, &mut buf)).ok()?;
            Some(f(s))
        }
        RuntimeVal::Float(x) => Some(f(&fmt_json_float(x))),
        RuntimeVal::Bool(b) => Some(f(if b { "true" } else { "false" })),
        _ => None,
    }
}

#[inline]
fn push_op_bytes(op_buf: &mut Vec<u8>, bytes: &[u8]) -> Option<StrLoc> {
    let start = u32::try_from(op_buf.len()).ok()?;
    let len = u32::try_from(bytes.len()).ok()?;
    let _ = start.checked_add(len)?;
    op_buf.extend_from_slice(bytes);
    Some(StrLoc::OpBuf { start, len })
}

#[inline]
pub(super) fn runtime_val_to_str_loc(rv: RuntimeVal, scratch: &mut PlanScratch) -> Option<StrLoc> {
    match rv {
        RuntimeVal::Str { loc, .. } => Some(loc),
        RuntimeVal::Int(i) => {
            let mut buf = [0u8; 32];
            push_op_bytes(&mut scratch.op_buf, fmt_i64_buf(i, &mut buf))
        }
        RuntimeVal::Float(f) => push_op_bytes(&mut scratch.op_buf, fmt_json_float(f).as_bytes()),
        RuntimeVal::Bool(true) => Some(StrLoc::Static("true")),
        RuntimeVal::Bool(false) => Some(StrLoc::Static("false")),
        _ => None,
    }
}

pub(super) fn convert_runtime_val(
    rv: RuntimeVal,
    fmt: TargetFormat,
    env: EvalEnv<'_>,
    scratch: &mut PlanScratch,
) -> RuntimeVal {
    match fmt {
        TargetFormat::ValueAsString => match rv {
            RuntimeVal::Str { .. } => rv,
            _ => runtime_val_to_str_loc(rv, scratch).map_or(RuntimeVal::Missing, |loc| {
                RuntimeVal::Str { loc, plain: true }
            }),
        },
        TargetFormat::String => match rv {
            RuntimeVal::Str { .. } => rv,
            RuntimeVal::Int(i) => {
                let mut buf = [0u8; 32];
                push_op_bytes(&mut scratch.op_buf, fmt_i64_buf(i, &mut buf)).map_or(
                    RuntimeVal::Missing,
                    |loc| RuntimeVal::Str { loc, plain: true },
                )
            }
            RuntimeVal::Float(f) => {
                push_op_bytes(&mut scratch.op_buf, format_java_double(f).as_bytes()).map_or(
                    RuntimeVal::Missing,
                    |loc| RuntimeVal::Str { loc, plain: true },
                )
            }
            RuntimeVal::Bool(b) => RuntimeVal::Str {
                loc: StrLoc::Static(if b { "true" } else { "false" }),
                plain: true,
            },
            _ => RuntimeVal::Missing,
        },
        TargetFormat::Integer => match rv {
            RuntimeVal::Int(i) => RuntimeVal::Int(i),
            RuntimeVal::Float(f) =>
            {
                #[allow(clippy::cast_possible_truncation)]
                RuntimeVal::Int(f as i64)
            }
            RuntimeVal::Bool(b) => RuntimeVal::Int(i64::from(b)),
            RuntimeVal::Str { loc, .. } => {
                let s = resolve_str_loc(loc, env, scratch).trim();
                if let Ok(i) = s.parse::<i64>() {
                    RuntimeVal::Int(i)
                } else if let Ok(f) = s.parse::<f64>() {
                    #[allow(clippy::cast_possible_truncation)]
                    RuntimeVal::Int(f as i64)
                } else {
                    RuntimeVal::Missing
                }
            }
            _ => RuntimeVal::Missing,
        },
        TargetFormat::Float => match rv {
            RuntimeVal::Int(i) =>
            {
                #[allow(clippy::cast_precision_loss)]
                RuntimeVal::Float(i as f64)
            }
            RuntimeVal::Float(f) if f.is_finite() => RuntimeVal::Float(f),
            RuntimeVal::Str { loc, .. } => {
                let s = resolve_str_loc(loc, env, scratch).trim();
                s.parse::<f64>()
                    .ok()
                    .filter(|f| f.is_finite())
                    .map_or(RuntimeVal::Missing, RuntimeVal::Float)
            }
            _ => RuntimeVal::Missing,
        },
        TargetFormat::Boolean => match rv {
            RuntimeVal::Bool(b) => RuntimeVal::Bool(b),
            RuntimeVal::Str { loc, .. } => {
                let raw = resolve_env_bytes(loc, env, scratch);
                if raw.eq_ignore_ascii_case(b"true") || raw == b"1" {
                    RuntimeVal::Bool(true)
                } else if raw.eq_ignore_ascii_case(b"false") || raw == b"0" {
                    RuntimeVal::Bool(false)
                } else {
                    RuntimeVal::Missing
                }
            }
            _ => RuntimeVal::Missing,
        },
    }
}

/// The value as `fmt`. One that cannot be converted stays as it is.
pub(super) fn convert_or_keep(
    rv: RuntimeVal,
    fmt: Option<TargetFormat>,
    env: EvalEnv<'_>,
    scratch: &mut PlanScratch,
) -> RuntimeVal {
    let Some(fmt) = fmt else { return rv };
    match convert_runtime_val(rv, fmt, env, scratch) {
        RuntimeVal::Missing if fmt != TargetFormat::ValueAsString => rv,
        converted => converted,
    }
}

pub(super) fn append_template_val(
    rv: RuntimeVal,
    env: EvalEnv<'_>,
    scratch: &mut PlanScratch,
) -> bool {
    match rv {
        RuntimeVal::Str { loc, .. } => match loc {
            StrLoc::Body { start, len } => {
                scratch
                    .op_buf
                    .extend_from_slice(slice_u32(env.body, start, len));
                true
            }
            StrLoc::Unescape { start, len } => {
                scratch
                    .op_buf
                    .extend_from_slice(slice_u32(&scratch.unescape_buf, start, len));
                true
            }
            StrLoc::OpBuf { start, len } => {
                let s = start as usize;
                let e = s + len as usize;
                scratch.op_buf.extend_from_within(s..e);
                true
            }
            StrLoc::Const { start, len } => {
                scratch
                    .op_buf
                    .extend_from_slice(slice_u32(env.const_slab.as_bytes(), start, len));
                true
            }
            StrLoc::Static(s) => {
                scratch.op_buf.extend_from_slice(s.as_bytes());
                true
            }
            StrLoc::Service => {
                scratch
                    .op_buf
                    .extend_from_slice(env.init_service.unwrap_or("").as_bytes());
                true
            }
        },
        RuntimeVal::Int(i) => {
            let mut buf = [0u8; 32];
            scratch.op_buf.extend_from_slice(fmt_i64_buf(i, &mut buf));
            true
        }
        RuntimeVal::Float(f) => {
            scratch
                .op_buf
                .extend_from_slice(fmt_json_float(f).as_bytes());
            true
        }
        RuntimeVal::Bool(b) => {
            scratch
                .op_buf
                .extend_from_slice(if b { b"true" } else { b"false" });
            true
        }
        _ => false,
    }
}

fn flatten_web_map(map: &Map<String, Value>) -> Vec<CachedField> {
    let mut out = Vec::new();
    let mut path = String::new();
    flatten_web_rec(map, &mut path, false, &mut out);
    out
}

fn flatten_web_rec(
    map: &Map<String, Value>,
    path: &mut String,
    dotted: bool,
    out: &mut Vec<CachedField>,
) {
    let len = path.len();
    for (k, v) in map {
        let is_dotted = dotted || k.is_empty() || k.contains('.');
        if len > 0 {
            path.push('.');
        }
        path.push_str(k);
        let scalar = match v {
            Value::Object(inner) => {
                flatten_web_rec(inner, path, is_dotted, out);
                None
            }
            Value::String(s) => Some((
                CachedScalar::Str(s.clone()),
                is_plain_json_bytes(s.as_bytes()),
            )),
            Value::Number(n) => n
                .as_i64()
                .map(|i| (CachedScalar::Int(i), true))
                .or_else(|| n.as_f64().map(|f| (CachedScalar::Float(f), true))),
            Value::Bool(b) => Some((CachedScalar::Bool(*b), true)),
            Value::Null | Value::Array(_) => None,
        };
        if let Some((val, plain_val)) = scalar {
            out.push(CachedField {
                sub_path: path.clone(),
                plain_key: is_plain_json_bytes(path.as_bytes()),
                plain_val,
                val,
                dotted: is_dotted,
            });
        }
        path.truncate(len);
    }
}

pub(super) fn parse_date_fast(
    raw: &[u8],
    received_ms: i64,
    cache: &mut DateSecCache,
) -> Option<i64> {
    let mut s = 0usize;
    let mut e = raw.len();
    while s < e && matches!(raw[s], b' ' | b'\t' | b'\r' | b'\n') {
        s += 1;
    }
    while e > s && matches!(raw[e - 1], b' ' | b'\t' | b'\r' | b'\n') {
        e -= 1;
    }
    let b = &raw[s..e];
    if b.is_empty() {
        return None;
    }
    if b[0].is_ascii_digit()
        && b.len() <= 19
        && let Some(acc) = parse_u64_swar_in_buf(b, 0, b.len())
        && let Ok(v) = i64::try_from(acc)
    {
        return Some(v);
    }
    // ISO-8601 / RFC 3339: `YYYY-MM-DD[T ]HH:MM:SS[(.|,)frac][Z|±HH[:]MM]`
    if b.len() >= 19
        && b[4] == b'-'
        && b[7] == b'-'
        && (b[10] == b'T' || b[10] == b' ')
        && b[13] == b':'
        && b[16] == b':'
    {
        let prefix = &b[..19];
        let mut pos = 19usize;
        let mut frac_ms = 0i64;
        let mut frac_ok = true;
        if pos < b.len() && (b[pos] == b'.' || b[pos] == b',') {
            pos += 1;
            let f_start = pos;
            while pos < b.len() && b[pos].is_ascii_digit() {
                pos += 1;
            }
            let f = &b[f_start..pos];
            if f.is_empty() || f.len() > 9 {
                frac_ok = false;
            } else {
                let d0 = i64::from(f[0] - b'0');
                let d1 = f.get(1).map_or(0, |&c| i64::from(c - b'0'));
                let d2 = f.get(2).map_or(0, |&c| i64::from(c - b'0'));
                frac_ms = d0 * 100 + d1 * 10 + d2;
            }
        }
        let tz = &b[pos..];
        if frac_ok && tz.len() <= 6 && tz.is_ascii() {
            if let Some(base_ms) = cache.lookup(prefix, tz) {
                return Some(base_ms + frac_ms);
            }
            let ms = crate::tape::parse_timestamp_ns(b, 1970)
                .map(|ns| (ns / 1_000_000).cast_signed())?;
            if prefix[17] != b'6' && ms >= frac_ms {
                cache.insert(prefix, tz, ms - frac_ms);
            }
            return Some(ms);
        }
    }
    let t = std::str::from_utf8(raw).ok()?.trim();
    parse_str_to_epoch_ms(t, received_ms)
}

#[inline]
pub(super) const fn status_from_code(code: i64) -> Option<&'static str> {
    match code {
        0 => Some("emergency"),
        1 => Some("alert"),
        2 => Some("critical"),
        3 => Some("error"),
        4 => Some("warn"),
        5 => Some("notice"),
        6 => Some("info"),
        7 => Some("debug"),
        _ => None,
    }
}

#[inline]
fn compute_status_from_str(s: &str) -> &'static str {
    if let Ok(code) = s.trim().parse::<i64>()
        && let Some(word) = status_from_code(code)
    {
        return word;
    }
    normalize_status_static(s)
}

#[inline]
pub(super) const fn status_to_otlp_severity(s: &str) -> u8 {
    match s.as_bytes() {
        b"debug" | b"trace" => 5,
        b"notice" => 10,
        b"warn" | b"warning" => 13,
        b"error" | b"err" => 17,
        b"crit" | b"critical" => 21,
        b"alert" => 22,
        b"emerg" | b"emergency" | b"fatal" => 23,
        _ => 9,
    }
}
