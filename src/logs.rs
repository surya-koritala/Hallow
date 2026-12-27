//! Zero-allocation SIMD (`memchr`) log tokenizer and fixed-memory
//! depth-4 Drain log-storm folder.
//!
//! - Hot-path tokenizer writes strictly into a stack-allocated `[Token<'a>; 64]` array
//!   (0 heap allocations, bounded scan cap of 4,096 bytes per log body).
//! - Drain folder pre-allocates a hard-capped slab (`max_templates`, default 4,096) with
//!   O(1) intrusive index LRU eviction so adversarial garbage logs can never OOM.
//! - First occurrence of every template in a fold window is emitted **immediately**
//!   (`< 1ms` on-call alert latency); subsequent duplicates fold into a counter and flush
//!   one summary `LogRecord` carrying `hallow.dedup.count` + `hallow.template_id` at window close.

use crate::config::LogsConfig;
use crate::destinations::fields::value_text;
use crate::pipeline::utf8_floor_boundary;
use crate::wire::{
    LogRecordView, append_len_field, encode_varint, read_len_delimited, read_tag, skip_field,
};
use bytes::Bytes;
use std::collections::HashMap;

/// Maximum tokens extracted from a single log message (stack-allocated, zero heap).
pub const MAX_LOG_TOKENS: usize = 64;

/// Maximum bytes scanned from a single log body so adversarial 10MB lines never stall.
pub const MAX_LOG_BODY_SCAN_BYTES: usize = 4_096;

/// Hard per-template stored sample payload cap (bytes) for window-close summary records.
const MAX_SAMPLE_BYTES: usize = 2_048;
/// The text of a log keeps this much, also when its other fields fill the sample.
const MIN_SAMPLE_TEXT: usize = 256;
/// The number of the text in a `LogRecord`.
const RECORD_BODY: u32 = 5;

/// Sentinel hash representing a wildcard (`*`) slot in Drain templates & prefix tree nodes.
pub const WILDCARD_HASH: u64 = 0xFFFF_FFFF_FFFF_FFFD;

const NONE_IDX: u32 = u32::MAX;
const WIRE_VARINT: u8 = 0;

/// Token classification produced by the branch-minimal SIMD tokenizer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    /// Static literal word (e.g. `"timeout"`, `"pool=primary"`).
    Static,
    /// Dynamic value wildcard (UUID, IP, number, hex hash, timestamp).
    Wildcard,
    /// Structured `key=<dynamic>` pair preserving the static `key=` prefix (e.g. `user_id=*`).
    KeyWildcard,
}

/// Zero-copy borrowed token slice with its precomputed 64-bit hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Token<'a> {
    pub bytes: &'a [u8],
    pub kind: TokenKind,
    pub hash: u64,
}

impl Token<'_> {
    const EMPTY: Self = Self {
        bytes: &[],
        kind: TokenKind::Static,
        hash: 0,
    };
}

/// Stack-allocated token sequence (zero heap allocations).
#[derive(Debug, Clone, Copy)]
pub struct TokenizedLog<'a> {
    tokens: [Token<'a>; MAX_LOG_TOKENS],
    len: usize,
}

impl<'a> TokenizedLog<'a> {
    /// Borrow the active token slice (`len <= MAX_LOG_TOKENS`).
    #[inline]
    pub fn as_slice(&self) -> &[Token<'a>] {
        &self.tokens[..self.len]
    }

    /// Number of extracted tokens.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no non-empty tokens were found.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Tokenize a raw log body into a stack-allocated `[Token<'a>; 64]` using SIMD `memchr3`.
///
/// Performs **zero heap allocations** and caps scanning at [`MAX_LOG_BODY_SCAN_BYTES`].
#[inline]
pub fn tokenize_log_body(body: &[u8]) -> TokenizedLog<'_> {
    let mut out = TokenizedLog {
        tokens: [Token::EMPTY; MAX_LOG_TOKENS],
        len: 0,
    };
    let capped = if body.len() > MAX_LOG_BODY_SCAN_BYTES {
        &body[..MAX_LOG_BODY_SCAN_BYTES]
    } else {
        body
    };

    let mut pos = 0usize;
    let total = capped.len();
    let is_json = capped.first() == Some(&b'{');

    while pos < total && out.len < MAX_LOG_TOKENS {
        // Fast skip leading delimiters.
        if is_json {
            while pos < total
                && matches!(
                    capped[pos],
                    b' ' | b'\t' | b'\n' | b'\r' | b',' | b'{' | b'}'
                )
            {
                pos += 1;
            }
        } else {
            while pos < total && matches!(capped[pos], b' ' | b'\t' | b'\n' | b'\r') {
                pos += 1;
            }
        }
        if pos >= total {
            break;
        }

        // SIMD scan for the next boundary.
        let rest = &capped[pos..];
        let rel_end = if is_json {
            memchr::memchr3(b',', b'}', b'\n', rest).unwrap_or(rest.len())
        } else {
            memchr::memchr3(b' ', b'\t', b'\n', rest).unwrap_or(rest.len())
        };
        let raw_tok = &rest[..rel_end];
        pos += rel_end;

        let trimmed = trim_edge_punct(raw_tok);
        if trimmed.is_empty() {
            continue;
        }

        let token = classify_token(trimmed);
        out.tokens[out.len] = token;
        out.len += 1;
    }

    out
}

/// Fast, zero-allocation affinity hash over `(service_name, first 2 static body tokens)`.
///
/// Ensures every record belonging to the same log template hashes deterministically to the same
/// shared-nothing Drain shard so storm folding remains 100% deduplicated while distinct services
/// and templates fan out across CPU cores in parallel.
#[inline]
pub fn log_affinity_hash(service_name: &[u8], body: &[u8]) -> u64 {
    let mut h = hash_bytes(service_name);
    let capped = if body.len() > 512 { &body[..512] } else { body };
    let mut pos = 0usize;
    let total = capped.len();
    let mut statics_found = 0u8;
    let mut scanned = 0u8;

    while pos < total && statics_found < 2 && scanned < 8 {
        while pos < total && matches!(capped[pos], b' ' | b'\t' | b'\n' | b'\r') {
            pos += 1;
        }
        if pos >= total {
            break;
        }
        let rest = &capped[pos..];
        let rel_end = memchr::memchr3(b' ', b'\t', b'\n', rest).unwrap_or(rest.len());
        let raw_tok = &rest[..rel_end];
        pos += rel_end;
        scanned += 1;

        let trimmed = trim_edge_punct(raw_tok);
        if trimmed.is_empty() {
            continue;
        }
        let tok = classify_token(trimmed);
        if tok.kind != TokenKind::Wildcard {
            h = h.rotate_left(13) ^ tok.hash.wrapping_mul(0x9E37_79B9_7F4A_7C15);
            statics_found += 1;
        }
    }
    h ^= h >> 30;
    h = h.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    h ^ (h >> 31)
}

#[inline]
fn trim_edge_punct(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if matches!(
            b,
            b'\r' | b'[' | b']' | b'(' | b')' | b',' | b';' | b'"' | b'\''
        ) {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = s.last() {
        if matches!(
            b,
            b'\r' | b'[' | b']' | b'(' | b')' | b',' | b';' | b'"' | b'\'' | b':'
        ) {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

#[inline]
fn classify_token(tok: &[u8]) -> Token<'_> {
    // Check structured `key=value` or JSON `"key":value` tokens via SIMD memchr.
    if let Some(sep_idx) = memchr::memchr2(b'=', b':', tok)
        && sep_idx > 0
        && sep_idx + 1 < tok.len()
        && !(tok[sep_idx] == b':' && is_dynamic_value(tok))
    {
        let rhs = trim_edge_punct(&tok[sep_idx + 1..]);
        if !rhs.is_empty() && is_dynamic_value(rhs) {
            let prefix = &tok[..=sep_idx];
            return Token {
                bytes: prefix,
                kind: TokenKind::KeyWildcard,
                hash: hash_key_wildcard(prefix),
            };
        }
    }

    if is_dynamic_value(tok) {
        Token {
            bytes: tok,
            kind: TokenKind::Wildcard,
            hash: WILDCARD_HASH,
        }
    } else {
        Token {
            bytes: tok,
            kind: TokenKind::Static,
            hash: hash_bytes(tok),
        }
    }
}

/// Branch-minimal byte classifier for dynamic log parameters (zero regex).
///
/// Detects numbers/floats/units (`42`, `-3.14`, `150ms`), UUIDs (`8-4-4-4-12`),
/// hex hashes/pointers (`0x...`, >=8 hex chars with a digit), IPv4/IPv6, and ISO timestamps.
#[inline]
pub fn is_dynamic_value(s: &[u8]) -> bool {
    if s.is_empty() {
        return false;
    }
    if is_uuid(s) || is_number_or_unit(s) || is_hex_id(s) || is_ip_addr(s) || is_iso_timestamp(s) {
        return true;
    }
    false
}

#[inline]
fn is_number_or_unit(s: &[u8]) -> bool {
    let mut i = 0;
    if s[0] == b'-' || s[0] == b'+' {
        i = 1;
        if i >= s.len() {
            return false;
        }
    }
    let mut digits = 0usize;
    let mut dots = 0usize;
    while i < s.len() {
        let b = s[i];
        if b.is_ascii_digit() {
            digits += 1;
            i += 1;
        } else if b == b'.' && dots == 0 && digits > 0 {
            dots += 1;
            i += 1;
        } else {
            break;
        }
    }
    if digits == 0 {
        return false;
    }
    if i == s.len() {
        return true;
    }
    // Allow short metric unit suffixes like `ms`, `us`, `ns`, `s`, `mb`, `kb`, `gb`, `%`, `b`.
    let suffix = &s[i..];
    matches!(
        suffix,
        b"ms"
            | b"us"
            | b"ns"
            | b"s"
            | b"m"
            | b"h"
            | b"%"
            | b"B"
            | b"b"
            | b"KB"
            | b"MB"
            | b"GB"
            | b"KiB"
            | b"MiB"
            | b"GiB"
            | b"kb"
            | b"mb"
            | b"gb"
    )
}

#[inline]
fn is_uuid(s: &[u8]) -> bool {
    if s.len() != 36 {
        return false;
    }
    if s[8] != b'-' || s[13] != b'-' || s[18] != b'-' || s[23] != b'-' {
        return false;
    }
    s.iter()
        .enumerate()
        .all(|(idx, &b)| matches!(idx, 8 | 13 | 18 | 23) || b.is_ascii_hexdigit())
}

#[inline]
fn is_hex_id(s: &[u8]) -> bool {
    if let Some(rest) = s.strip_prefix(b"0x").or_else(|| s.strip_prefix(b"0X")) {
        return !rest.is_empty() && rest.iter().all(u8::is_ascii_hexdigit);
    }
    if s.len() < 8 {
        return false;
    }
    let mut has_digit = false;
    for &b in s {
        if b.is_ascii_digit() {
            has_digit = true;
        } else if !matches!(b, b'a'..=b'f' | b'A'..=b'F') {
            return false;
        }
    }
    has_digit
}

#[inline]
fn is_ip_addr(s: &[u8]) -> bool {
    // Strip optional `:port` on IPv4 (e.g. `10.0.1.5:5432`).
    let host = if let Some(colon) = memchr::memchr(b':', s) {
        if memchr::memchr(b':', &s[colon + 1..]).is_some() {
            // Multiple colons -> candidate IPv6.
            return s.len() >= 3
                && s.iter()
                    .all(|&b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
                && s.iter().any(u8::is_ascii_hexdigit);
        }
        let port = &s[colon + 1..];
        if port.is_empty() || !port.iter().all(u8::is_ascii_digit) {
            return false;
        }
        &s[..colon]
    } else {
        s
    };

    // Fast IPv4 check: 4 dot-separated decimal octets (0..=255).
    let mut octets = 0u8;
    let mut cur_val = 0u16;
    let mut cur_digits = 0u8;
    for &b in host {
        if b == b'.' {
            if cur_digits == 0 || cur_val > 255 {
                return false;
            }
            octets += 1;
            cur_val = 0;
            cur_digits = 0;
        } else if b.is_ascii_digit() {
            cur_val = cur_val * 10 + u16::from(b - b'0');
            cur_digits += 1;
            if cur_digits > 3 {
                return false;
            }
        } else {
            return false;
        }
    }
    octets == 3 && cur_digits > 0 && cur_val <= 255
}

#[inline]
fn is_iso_timestamp(s: &[u8]) -> bool {
    // Matches `YYYY-MM-DD`, `YYYY-MM-DDTHH:MM:SS...`, or `HH:MM:SS(.fff)`.
    if s.len() >= 10
        && s[4] == b'-'
        && s[7] == b'-'
        && s[0..4].iter().all(u8::is_ascii_digit)
        && s[5..7].iter().all(u8::is_ascii_digit)
        && s[8..10].iter().all(u8::is_ascii_digit)
    {
        return true;
    }
    s.len() >= 8
        && s[2] == b':'
        && s[5] == b':'
        && s[0..2].iter().all(u8::is_ascii_digit)
        && s[3..5].iter().all(u8::is_ascii_digit)
        && s[6..8].iter().all(u8::is_ascii_digit)
}

#[inline]
fn hash_bytes(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xCBF2_9CE4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    mix64(h)
}

#[inline]
fn hash_key_wildcard(prefix: &[u8]) -> u64 {
    let mut h: u64 = 0xCBF2_9CE4_8422_2325;
    for &b in prefix {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    h ^= 0x2A; // '*'
    h = h.wrapping_mul(0x0000_0100_0000_01B3);
    mix64(h)
}

#[inline]
const fn mix64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^= x >> 31;
    if x == 0 || x == WILDCARD_HASH { 1 } else { x }
}

/// Depth-4 Drain prefix bucket key: `(service_hash, severity, token_len, tok0, tok1, tok2)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct PrefixKey {
    service_hash: u64,
    severity: u8,
    token_len: u8,
    p0: u64,
    p1: u64,
    p2: u64,
}

impl PrefixKey {
    #[inline]
    fn from_tokens(service_hash: u64, severity: u8, tokens: &[Token<'_>]) -> Self {
        let p0 = tokens.first().map_or(0, |t| t.hash);
        let p1 = tokens.get(1).map_or(0, |t| t.hash);
        let p2 = tokens.get(2).map_or(0, |t| t.hash);
        #[allow(clippy::cast_possible_truncation)]
        Self {
            service_hash,
            severity,
            token_len: tokens.len().min(MAX_LOG_TOKENS) as u8,
            p0,
            p1,
            p2,
        }
    }
}

/// Fixed-size Drain template slot stored in a bounded slab with O(1) intrusive LRU links.
#[derive(Debug)]
struct TemplateSlot {
    in_use: bool,
    template_id: u64,
    prefix_key: PrefixKey,
    token_len: u8,
    token_hashes: [u64; MAX_LOG_TOKENS],
    window_start_ns: u64,
    window_count: u64,
    sample_resource: Vec<u8>,
    sample_scope: Vec<u8>,
    sample_record: Vec<u8>,
    prev: u32,
    next: u32,
}

impl TemplateSlot {
    fn empty() -> Self {
        Self {
            in_use: false,
            template_id: 0,
            prefix_key: PrefixKey {
                service_hash: 0,
                severity: 0,
                token_len: 0,
                p0: 0,
                p1: 0,
                p2: 0,
            },
            token_len: 0,
            token_hashes: [0; MAX_LOG_TOKENS],
            window_start_ns: 0,
            window_count: 0,
            sample_resource: Vec::new(),
            sample_scope: Vec::new(),
            sample_record: Vec::new(),
            prev: NONE_IDX,
            next: NONE_IDX,
        }
    }
}

/// Emitted hot log event (either an immediate first occurrence or a window-close folded summary).
#[derive(Debug, Clone, Copy)]
pub struct EmittedLog<'a> {
    pub raw_resource: &'a [u8],
    pub raw_scope: &'a [u8],
    pub raw_log_record: &'a [u8],
    /// `None` for immediate first occurrence / passthrough; `Some((template_id, total_window_count))`
    /// for window-close folded summary records carrying `hallow.dedup.count` + `hallow.template_id`.
    pub folded_summary: Option<(u64, u64)>,
}

/// Aggregate counters published by [`DrainLogFolder`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LogFolderStats {
    pub logs_ingested: u64,
    pub logs_emitted_immediate: u64,
    pub logs_folded_suppressed: u64,
    pub logs_summaries_emitted: u64,
    pub templates_active: usize,
    pub templates_evicted: u64,
}

/// Fixed-memory depth-4 Drain log-storm folder with O(1) LRU eviction and fold-window emission.
#[derive(Debug)]
pub struct DrainLogFolder {
    enabled: bool,
    max_templates: usize,
    fold_window_ns: u64,
    similarity_threshold: f64,
    max_children_per_node: usize,
    passthrough_severity_min: u8,
    slots: Vec<TemplateSlot>,
    free_list: Vec<u32>,
    buckets: HashMap<PrefixKey, Vec<u32>>,
    lru_head: u32,
    lru_tail: u32,
    next_template_seq: u64,
    stats: LogFolderStats,
}

impl DrainLogFolder {
    /// Pre-allocate the bounded Drain template slab up front when enabled, or start with
    /// zero template slab memory when `cfg.enabled == false` (lazily allocated if hot-reloaded on).
    pub fn new(cfg: &LogsConfig) -> Self {
        let cap = cfg.max_templates.max(1);
        let (slots, free_list, buckets) = if cfg.enabled {
            let mut slots = Vec::with_capacity(cap);
            let mut free_list = Vec::with_capacity(cap);
            for i in (0..cap).rev() {
                slots.push(TemplateSlot::empty());
                #[allow(clippy::cast_possible_truncation)]
                free_list.push(i as u32);
            }
            (slots, free_list, HashMap::with_capacity(cap.min(4_096)))
        } else {
            (Vec::new(), Vec::new(), HashMap::new())
        };
        let fold_window_ns =
            u64::try_from(cfg.fold_window.as_duration().as_nanos()).unwrap_or(5_000_000_000);
        Self {
            enabled: cfg.enabled,
            max_templates: cap,
            fold_window_ns: fold_window_ns.max(1),
            similarity_threshold: cfg.similarity_threshold,
            max_children_per_node: cfg.max_children_per_node.max(1),
            passthrough_severity_min: cfg.passthrough_severity_min,
            slots,
            free_list,
            buckets,
            lru_head: NONE_IDX,
            lru_tail: NONE_IDX,
            next_template_seq: 1,
            stats: LogFolderStats::default(),
        }
    }

    /// Snapshot current folder statistics.
    pub const fn stats(&self) -> LogFolderStats {
        self.stats
    }

    /// Hot-reload Drain log-folding parameters without dropping active templates or windows.
    pub fn update_config(&mut self, cfg: &LogsConfig) {
        let fold_window_ns =
            u64::try_from(cfg.fold_window.as_duration().as_nanos()).unwrap_or(5_000_000_000);
        self.enabled = cfg.enabled;
        if self.enabled && self.slots.is_empty() {
            let cap = self.max_templates.max(1);
            self.slots.reserve_exact(cap);
            self.free_list.reserve_exact(cap);
            for i in (0..cap).rev() {
                self.slots.push(TemplateSlot::empty());
                #[allow(clippy::cast_possible_truncation)]
                self.free_list.push(i as u32);
            }
            self.buckets.reserve(cap.min(4_096));
        }
        self.fold_window_ns = fold_window_ns.max(1);
        self.similarity_threshold = cfg.similarity_threshold;
        self.max_children_per_node = cfg.max_children_per_node.max(1);
        self.passthrough_severity_min = cfg.passthrough_severity_min;
    }

    /// Ingest one scanned OTLP `LogRecord`, invoking `on_emit` immediately for first occurrences
    /// or passthrough logs, and folding repeated storm duplicates in fixed memory.
    pub fn ingest_log<F>(&mut self, log: &LogRecordView<'_>, now_ns: u64, on_emit: &mut F)
    where
        F: FnMut(EmittedLog<'_>),
    {
        self.stats.logs_ingested += 1;

        if !self.enabled
            || (self.passthrough_severity_min > 0
                && log.severity_number >= self.passthrough_severity_min)
        {
            self.stats.logs_emitted_immediate += 1;
            on_emit(EmittedLog {
                raw_resource: log.raw_resource,
                raw_scope: log.raw_scope,
                raw_log_record: log.raw_log_record,
                folded_summary: None,
            });
            return;
        }

        let tokenized = tokenize_log_body(log.body);
        let tokens = tokenized.as_slice();
        let svc_hash = hash_bytes(log.service_name);
        let prefix = PrefixKey::from_tokens(svc_hash, log.severity_number, tokens);

        let slot_idx = if let Some(found) = self.find_matching_slot(prefix, tokens) {
            self.refine_template(found, tokens);
            self.touch_lru(found);
            found
        } else {
            self.allocate_template(prefix, tokens, now_ns, on_emit)
        };

        let slot = &mut self.slots[slot_idx as usize];
        // If this template's fold window already elapsed, flush any pending summary first!
        if slot.window_count > 0
            && now_ns.saturating_sub(slot.window_start_ns) >= self.fold_window_ns
        {
            if slot.window_count > 1 {
                self.stats.logs_summaries_emitted += 1;
                on_emit(EmittedLog {
                    raw_resource: &slot.sample_resource,
                    raw_scope: &slot.sample_scope,
                    raw_log_record: &slot.sample_record,
                    folded_summary: Some((slot.template_id, slot.window_count)),
                });
            }
            slot.window_count = 0;
        }

        if slot.window_count == 0 {
            // Immediate first-occurrence emission -> < 1ms alert latency!
            slot.window_start_ns = now_ns;
            slot.window_count = 1;
            store_sample(&mut slot.sample_resource, log.raw_resource, None);
            store_sample(&mut slot.sample_scope, log.raw_scope, None);
            store_sample(
                &mut slot.sample_record,
                log.raw_log_record,
                Some(RECORD_BODY),
            );
            self.stats.logs_emitted_immediate += 1;
            on_emit(EmittedLog {
                raw_resource: log.raw_resource,
                raw_scope: log.raw_scope,
                raw_log_record: log.raw_log_record,
                folded_summary: None,
            });
        } else {
            slot.window_count += 1;
            self.stats.logs_folded_suppressed += 1;
        }
    }

    /// Advance wall clock and emit folded summaries (`hallow.dedup.count`, `hallow.template_id`)
    /// for all templates whose `fold_window` has expired.
    pub fn tick<F>(&mut self, now_ns: u64, on_emit: &mut F)
    where
        F: FnMut(EmittedLog<'_>),
    {
        for slot in &mut self.slots {
            if !slot.in_use || slot.window_count == 0 {
                continue;
            }
            if now_ns.saturating_sub(slot.window_start_ns) >= self.fold_window_ns {
                if slot.window_count > 1 {
                    self.stats.logs_summaries_emitted += 1;
                    on_emit(EmittedLog {
                        raw_resource: &slot.sample_resource,
                        raw_scope: &slot.sample_scope,
                        raw_log_record: &slot.sample_record,
                        folded_summary: Some((slot.template_id, slot.window_count)),
                    });
                }
                slot.window_count = 0;
            }
        }
    }

    /// Graceful shutdown drain: flush every template that has folded duplicates (`window_count > 1`).
    pub fn drain_all<F>(&mut self, on_emit: &mut F)
    where
        F: FnMut(EmittedLog<'_>),
    {
        for slot in &mut self.slots {
            if slot.in_use && slot.window_count > 1 {
                self.stats.logs_summaries_emitted += 1;
                on_emit(EmittedLog {
                    raw_resource: &slot.sample_resource,
                    raw_scope: &slot.sample_scope,
                    raw_log_record: &slot.sample_record,
                    folded_summary: Some((slot.template_id, slot.window_count)),
                });
                slot.window_count = 0;
            }
        }
    }

    fn find_matching_slot(&self, prefix: PrefixKey, tokens: &[Token<'_>]) -> Option<u32> {
        let candidates = self.buckets.get(&prefix)?;
        let len = tokens.len();
        if len == 0 {
            return candidates.first().copied();
        }

        let mut best_idx = None;
        let mut best_sim = 0.0f64;
        for &idx in candidates {
            let slot = &self.slots[idx as usize];
            if !slot.in_use || usize::from(slot.token_len) != len {
                continue;
            }
            let mut matched = 0usize;
            for (pos, tok) in tokens.iter().enumerate() {
                let tpl_h = slot.token_hashes[pos];
                if tpl_h == WILDCARD_HASH || tok.kind == TokenKind::Wildcard || tpl_h == tok.hash {
                    matched += 1;
                }
            }
            #[allow(clippy::cast_precision_loss)]
            let sim = matched as f64 / len as f64;
            if sim >= self.similarity_threshold && sim > best_sim {
                best_sim = sim;
                best_idx = Some(idx);
                if (sim - 1.0).abs() < f64::EPSILON {
                    break;
                }
            }
        }
        best_idx
    }

    fn refine_template(&mut self, slot_idx: u32, tokens: &[Token<'_>]) {
        let slot = &mut self.slots[slot_idx as usize];
        for (pos, tok) in tokens.iter().enumerate() {
            if slot.token_hashes[pos] != tok.hash {
                slot.token_hashes[pos] = WILDCARD_HASH;
            }
        }
    }

    fn allocate_template<F>(
        &mut self,
        prefix: PrefixKey,
        tokens: &[Token<'_>],
        now_ns: u64,
        on_emit: &mut F,
    ) -> u32
    where
        F: FnMut(EmittedLog<'_>),
    {
        // Enforce bounded bucket fan-out (Drain `max_children_per_node`).
        if let Some(bucket) = self.buckets.get(&prefix)
            && bucket.len() >= self.max_children_per_node
            && let Some(&fallback_idx) = bucket.last()
        {
            self.refine_template(fallback_idx, tokens);
            self.touch_lru(fallback_idx);
            return fallback_idx;
        }

        let idx = if let Some(free_idx) = self.free_list.pop() {
            self.stats.templates_active += 1;
            free_idx
        } else {
            self.evict_lru_tail(on_emit)
        };

        let tpl_id = compute_template_id(prefix, tokens, self.next_template_seq);
        self.next_template_seq += 1;

        let slot = &mut self.slots[idx as usize];
        slot.in_use = true;
        slot.template_id = tpl_id;
        slot.prefix_key = prefix;
        #[allow(clippy::cast_possible_truncation)]
        {
            slot.token_len = tokens.len().min(MAX_LOG_TOKENS) as u8;
        }
        for (pos, tok) in tokens.iter().enumerate() {
            slot.token_hashes[pos] = tok.hash;
        }
        slot.window_start_ns = now_ns;
        slot.window_count = 0;

        self.buckets.entry(prefix).or_default().push(idx);
        self.push_lru_head(idx);
        idx
    }

    fn evict_lru_tail<F>(&mut self, on_emit: &mut F) -> u32
    where
        F: FnMut(EmittedLog<'_>),
    {
        let victim = self.lru_tail;
        debug_assert_ne!(victim, NONE_IDX);
        self.unlink_lru(victim);

        let old_prefix = {
            let slot = &mut self.slots[victim as usize];
            if slot.window_count > 1 {
                self.stats.logs_summaries_emitted += 1;
                on_emit(EmittedLog {
                    raw_resource: &slot.sample_resource,
                    raw_scope: &slot.sample_scope,
                    raw_log_record: &slot.sample_record,
                    folded_summary: Some((slot.template_id, slot.window_count)),
                });
            }
            slot.window_count = 0;
            slot.in_use = false;
            slot.prefix_key
        };

        if let Some(vec) = self.buckets.get_mut(&old_prefix) {
            if let Some(pos) = vec.iter().position(|&x| x == victim) {
                vec.swap_remove(pos);
            }
            if vec.is_empty() {
                self.buckets.remove(&old_prefix);
            }
        }

        self.stats.templates_evicted += 1;
        debug_assert!(self.stats.templates_active <= self.max_templates);
        victim
    }

    fn push_lru_head(&mut self, idx: u32) {
        let old_head = self.lru_head;
        self.slots[idx as usize].prev = NONE_IDX;
        self.slots[idx as usize].next = old_head;
        if old_head == NONE_IDX {
            self.lru_tail = idx;
        } else {
            self.slots[old_head as usize].prev = idx;
        }
        self.lru_head = idx;
    }

    fn unlink_lru(&mut self, idx: u32) {
        let prev = self.slots[idx as usize].prev;
        let next = self.slots[idx as usize].next;
        if prev == NONE_IDX {
            self.lru_head = next;
        } else {
            self.slots[prev as usize].next = next;
        }
        if next == NONE_IDX {
            self.lru_tail = prev;
        } else {
            self.slots[next as usize].prev = prev;
        }
        self.slots[idx as usize].prev = NONE_IDX;
        self.slots[idx as usize].next = NONE_IDX;
    }

    fn touch_lru(&mut self, idx: u32) {
        if self.lru_head == idx {
            return;
        }
        self.unlink_lru(idx);
        self.push_lru_head(idx);
    }
}

/// Copy a message. Of a long one, only the fields that fit are kept, and the text (field `body`) is
/// cut.
fn store_sample(dst: &mut Vec<u8>, src: &[u8], body: Option<u32>) {
    dst.clear();
    if src.len() <= MAX_SAMPLE_BYTES {
        dst.extend_from_slice(src);
        return;
    }
    let (mut at, mut text) = (0, None);
    while at < src.len() {
        let start = at;
        let Ok((number, wire)) = read_tag(src, &mut at) else {
            break;
        };
        let value = at;
        if skip_field(src, &mut at, wire).is_err() {
            break;
        }
        if Some(number) == body && wire == 2 {
            text = read_len_delimited(src, &mut { value }).ok();
        } else if dst.len() + (at - start) <= MAX_SAMPLE_BYTES {
            dst.extend_from_slice(&src[start..at]);
        }
    }
    if let (Some(number), Some(text)) = (body, text) {
        let text = value_text(text);
        let room = MAX_SAMPLE_BYTES
            .saturating_sub(dst.len())
            .max(MIN_SAMPLE_TEXT);
        let cut = utf8_floor_boundary(&text, room);
        let mut value = Vec::with_capacity(cut + 8);
        append_len_field(1, &text[..cut], &mut value);
        append_len_field(number, &value, dst);
    }
}

fn compute_template_id(prefix: PrefixKey, tokens: &[Token<'_>], seq: u64) -> u64 {
    let mut h =
        prefix.service_hash ^ (u64::from(prefix.severity) << 8) ^ u64::from(prefix.token_len);
    for t in tokens {
        h = mix64(h ^ t.hash);
    }
    mix64(h ^ seq)
}

/// Re-frames emitted OTLP `LogRecord`s into compact, valid `ExportLogsServiceRequest`
/// protobuf batches, coalescing consecutive records sharing identical `(resource, scope)`
/// with zero per-record heap allocations and exact-sized output `Bytes`.
#[derive(Debug)]
pub struct LogBatchFramer {
    max_records: usize,
    count: usize,
    buf: Vec<u8>,
    cur_resource: Vec<u8>,
    cur_scope: Vec<u8>,
    cur_records: Vec<u8>,
    has_group: bool,
    rec_scratch: Vec<u8>,
    sl_scratch: Vec<u8>,
    rl_scratch: Vec<u8>,
}

impl LogBatchFramer {
    /// Create a new OTLP log batch framer.
    pub fn new(max_records: usize) -> Self {
        Self {
            max_records: max_records.max(1),
            count: 0,
            buf: Vec::with_capacity(64 * 1024),
            cur_resource: Vec::with_capacity(128),
            cur_scope: Vec::with_capacity(64),
            cur_records: Vec::with_capacity(64 * 1024),
            has_group: false,
            rec_scratch: Vec::with_capacity(1024),
            sl_scratch: Vec::with_capacity(64 * 1024),
            rl_scratch: Vec::with_capacity(64 * 1024),
        }
    }

    fn flush_current_group(&mut self) {
        if !self.has_group || self.cur_records.is_empty() {
            self.has_group = false;
            self.cur_records.clear();
            return;
        }
        self.sl_scratch.clear();
        if !self.cur_scope.is_empty() {
            append_len_field(1, &self.cur_scope, &mut self.sl_scratch);
        }
        self.sl_scratch.extend_from_slice(&self.cur_records);

        self.rl_scratch.clear();
        if !self.cur_resource.is_empty() {
            append_len_field(1, &self.cur_resource, &mut self.rl_scratch);
        }
        append_len_field(2, &self.sl_scratch, &mut self.rl_scratch);
        append_len_field(1, &self.rl_scratch, &mut self.buf);

        self.cur_records.clear();
        self.has_group = false;
    }

    /// Bytes of the logs that are waiting for the next batch.
    pub fn pending_bytes(&self) -> usize {
        self.buf.len() + self.cur_records.len()
    }

    /// Push one emitted log record into the current outbound OTLP `ExportLogsServiceRequest`.
    pub fn push(&mut self, log: &EmittedLog<'_>) {
        if !self.has_group
            || self.cur_resource.as_slice() != log.raw_resource
            || self.cur_scope.as_slice() != log.raw_scope
        {
            self.flush_current_group();
            self.cur_resource.clear();
            self.cur_resource.extend_from_slice(log.raw_resource);
            self.cur_scope.clear();
            self.cur_scope.extend_from_slice(log.raw_scope);
            self.has_group = true;
        }

        if let Some((template_id, dedup_count)) = log.folded_summary {
            self.rec_scratch.clear();
            self.rec_scratch.extend_from_slice(log.raw_log_record);
            append_kv_int(
                6,
                b"hallow.dedup.count",
                dedup_count.cast_signed(),
                &mut self.rec_scratch,
            );
            let mut hex_buf = [0u8; 16];
            format_hex_u64(template_id, &mut hex_buf);
            append_kv_str(6, b"hallow.template_id", &hex_buf, &mut self.rec_scratch);
            append_len_field(2, &self.rec_scratch, &mut self.cur_records);
        } else {
            append_len_field(2, log.raw_log_record, &mut self.cur_records);
        }
        self.count += 1;
    }

    /// Returns `true` when buffered records hit `max_records`.
    #[inline]
    pub const fn should_flush(&self) -> bool {
        self.count >= self.max_records
    }

    /// Take the exact-sized encoded `ExportLogsServiceRequest` wire bytes while retaining
    /// pre-allocated scratch buffers for zero-growth steady-state reuse.
    pub fn take_batch(&mut self) -> Option<(Bytes, usize)> {
        if self.count == 0 {
            return None;
        }
        self.flush_current_group();
        let count = self.count;
        self.count = 0;
        let out = Bytes::copy_from_slice(&self.buf);
        self.buf.clear();
        Some((out, count))
    }
}

fn append_kv_int(field_num: u32, key: &[u8], val: i64, out: &mut Vec<u8>) {
    let mut any_val = Vec::with_capacity(12);
    encode_varint((3u64 << 3) | u64::from(WIRE_VARINT), &mut any_val);
    encode_varint(val.cast_unsigned(), &mut any_val);
    let mut kv = Vec::with_capacity(key.len() + any_val.len() + 8);
    append_len_field(1, key, &mut kv);
    append_len_field(2, &any_val, &mut kv);
    append_len_field(field_num, &kv, out);
}

fn append_kv_str(field_num: u32, key: &[u8], val: &[u8], out: &mut Vec<u8>) {
    let mut any_val = Vec::with_capacity(val.len() + 4);
    append_len_field(1, val, &mut any_val);
    let mut kv = Vec::with_capacity(key.len() + any_val.len() + 8);
    append_len_field(1, key, &mut kv);
    append_len_field(2, &any_val, &mut kv);
    append_len_field(field_num, &kv, out);
}

fn format_hex_u64(v: u64, dst: &mut [u8; 16]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (i, slot) in dst.iter_mut().enumerate() {
        let shift = (15 - i) * 4;
        *slot = HEX[((v >> shift) & 0xF) as usize];
    }
}

/// Build a synthetic OTLP `ExportLogsServiceRequest` wire batch without `prost`
/// (reused by `hallow-benchgen` log-storm mode & tests).
pub fn encode_synthetic_logs_batch(
    service: &[u8],
    severity_number: u8,
    severity_text: &[u8],
    bodies: &[&[u8]],
) -> Vec<u8> {
    let mut res = Vec::with_capacity(service.len() + 32);
    append_kv_str(1, b"service.name", service, &mut res);

    let mut scope = Vec::with_capacity(24);
    append_len_field(1, b"hallow-loggen", &mut scope);

    let mut sl = Vec::with_capacity(bodies.len() * 96 + 32);
    append_len_field(1, &scope, &mut sl);

    for (idx, body) in bodies.iter().enumerate() {
        let mut lr = Vec::with_capacity(body.len() + 48);
        let ts = 1_700_000_000_000_000_000u64 + (idx as u64) * 1_000;
        // field 1: time_unix_nano (fixed64)
        encode_varint((1u64 << 3) | 1, &mut lr);
        lr.extend_from_slice(&ts.to_le_bytes());
        // field 2: severity_number (varint)
        encode_varint(2u64 << 3, &mut lr);
        encode_varint(u64::from(severity_number), &mut lr);
        // field 3: severity_text
        if !severity_text.is_empty() {
            append_len_field(3, severity_text, &mut lr);
        }
        // field 5: body AnyValue { string_value (1) }
        let mut any_body = Vec::with_capacity(body.len() + 4);
        append_len_field(1, body, &mut any_body);
        append_len_field(5, &any_body, &mut lr);
        // field 11: observed_time_unix_nano (fixed64)
        encode_varint((11u64 << 3) | 1, &mut lr);
        lr.extend_from_slice(&ts.to_le_bytes());

        append_len_field(2, &lr, &mut sl);
    }

    let mut rl = Vec::with_capacity(res.len() + sl.len() + 16);
    append_len_field(1, &res, &mut rl);
    append_len_field(2, &sl, &mut rl);

    let mut req = Vec::with_capacity(rl.len() + 8);
    append_len_field(1, &rl, &mut req);
    req
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::scan_export_logs_request;
    use std::time::Duration;

    #[test]
    fn tokenizer_classifies_dynamic_tokens_and_caps_adversarial_lines() {
        let line = b"2026-12-23T05:14:53Z ERROR db_timeout pool=primary conn_id=98234 ip=10.0.14.22:5432 trace=550e8400-e29b-41d4-a716-446655440000 latency=5002ms ptr=0x7ffee123 ipv6=2001:db8::1 hash=deadbeef01";
        let tok = tokenize_log_body(line);
        let s = tok.as_slice();
        assert_eq!(s.len(), 11);
        assert_eq!(s[0].kind, TokenKind::Wildcard); // ISO timestamp
        assert_eq!(s[1].kind, TokenKind::Static); // ERROR
        assert_eq!(s[2].kind, TokenKind::Static); // db_timeout
        assert_eq!(s[3].kind, TokenKind::Static); // pool=primary
        assert_eq!(s[4].kind, TokenKind::KeyWildcard); // conn_id=*
        assert_eq!(s[4].bytes, b"conn_id=");
        assert_eq!(s[5].kind, TokenKind::KeyWildcard); // ip=*
        assert_eq!(s[6].kind, TokenKind::KeyWildcard); // trace=*
        assert_eq!(s[7].kind, TokenKind::KeyWildcard); // latency=*
        assert_eq!(s[8].kind, TokenKind::KeyWildcard); // ptr=*
        assert_eq!(s[9].kind, TokenKind::KeyWildcard); // ipv6=*
        assert_eq!(s[10].kind, TokenKind::KeyWildcard); // hash=*

        // Adversarial 100KB single line is strictly bounded to MAX_LOG_TOKENS!
        let huge = vec![b'a'; 100_000];
        let capped = tokenize_log_body(&huge);
        assert_eq!(capped.len(), 1);
        assert_eq!(capped.as_slice()[0].bytes.len(), MAX_LOG_BODY_SCAN_BYTES);

        // Edge cases
        assert!(tokenize_log_body(b"   \t\n  ").is_empty());
        assert!(!is_dynamic_value(b""));
        assert!(!is_dynamic_value(b"-"));
        assert!(!is_dynamic_value(b"999.0.0.1"));
        assert!(!is_dynamic_value(b"10.0.0.1:abc"));
        assert!(!is_dynamic_value(b"deadbeef")); // all alpha hex without digit stays static word
    }

    #[test]
    fn a_summary_of_a_long_log_is_a_valid_log() {
        for (body_len, field_len, resource_len) in [(5000, 9, 9), (9, 5000, 9), (9, 9, 5000)] {
            let text = |len: usize| "é".repeat(len / 2);
            let mut enc = crate::sources::OtlpLogBatchEncoder::new("test");
            let field = text(field_len);
            let fields: [(&[u8], &[u8]); 3] =
                [(b"long", field.as_bytes()), (b"host", b"h1"), (b"n", b"7")];
            let body = format!("started {}", text(body_len));
            enc.push_record(b"svc", 5, 9, b"INFO", body.as_bytes(), &fields);
            let (batch, _) = enc.finish().unwrap();
            let mut resource = Vec::new();
            crate::direct_path::append_attribute(
                1,
                b"r",
                text(resource_len).as_bytes(),
                &mut resource,
            );
            crate::direct_path::append_attribute(1, b"zone", b"z1", &mut resource);

            let mut folder = DrainLogFolder::new(&LogsConfig::default());
            let mut framer = LogBatchFramer::new(100);
            for _ in 0..3 {
                scan_export_logs_request(&batch, |log| {
                    let log = LogRecordView {
                        raw_resource: &resource,
                        ..log
                    };
                    folder.ingest_log(&log, 1, &mut |_| {});
                })
                .unwrap();
            }
            folder.drain_all(&mut |log| framer.push(&log));
            let (summary, count) = framer.take_batch().unwrap();
            assert_eq!(count, 1);
            let mut seen = 0;
            scan_export_logs_request(&summary, |log| {
                seen += 1;
                let mut names = Vec::new();
                let fields = crate::destinations::fields::LogFields::of(&log);
                fields.for_each(|name, value| {
                    let value = String::from_utf8_lossy(&value.text()).into_owned();
                    names.push(format!("{}={value}", String::from_utf8_lossy(name)));
                });
                assert!(log.body.starts_with(b"started "));
                assert!(std::str::from_utf8(log.body).is_ok());
                assert!(names.contains(&"host=h1".to_owned()), "{names:?}");
                assert!(names.contains(&"zone=z1".to_owned()), "{names:?}");
                assert!(
                    names.contains(&"hallow.dedup.count=3".to_owned()),
                    "{names:?}"
                );
            })
            .unwrap();
            assert_eq!(seen, 1);
        }
    }

    #[test]
    fn drain_folder_collapses_50000_log_storm_and_emits_first_immediately() {
        let cfg = LogsConfig {
            enabled: true,
            max_templates: 128,
            fold_window: crate::config::HumanDuration::from_duration(Duration::from_secs(5)),
            similarity_threshold: 0.5,
            max_children_per_node: 16,
            passthrough_severity_min: 0,
            batch_max_records: 128,
            ..Default::default()
        };
        let mut folder = DrainLogFolder::new(&cfg);
        let mut emitted_immediate = 0u64;
        let mut emitted_summaries: Vec<(u64, u64)> = Vec::new();

        // Build 5,000 storm logs with unique conn_id, latency, and UUID per line.
        let lines: Vec<String> = (0..5_000)
            .map(|i| {
                format!(
                    "ERROR db_timeout pool=primary conn_id={i} latency={}ms req=550e8400-e29b-41d4-a716-{i:012x}",
                    100 + (i % 500)
                )
            })
            .collect();
        let body_refs: Vec<&[u8]> = lines.iter().map(String::as_bytes).collect();
        let wire = encode_synthetic_logs_batch(b"payments-api", 17, b"ERROR", &body_refs);

        let mut framer = LogBatchFramer::new(128);
        scan_export_logs_request(&wire, |view| {
            folder.ingest_log(&view, 1_000_000_000, &mut |ev| {
                if let Some(summary) = ev.folded_summary {
                    emitted_summaries.push(summary);
                } else {
                    emitted_immediate += 1;
                }
                framer.push(&ev);
            });
        })
        .unwrap();

        // Occurrence #1 emitted immediately; remaining 4,999 folded!
        assert_eq!(emitted_immediate, 1);
        assert!(emitted_summaries.is_empty());
        assert_eq!(folder.stats().logs_folded_suppressed, 4_999);
        assert_eq!(folder.stats().templates_active, 1);

        // Advance past 5s window -> emits 1 summary with count = 5,000!
        folder.tick(7_000_000_000, &mut |ev| {
            if let Some(summary) = ev.folded_summary {
                emitted_summaries.push(summary);
            } else {
                emitted_immediate += 1;
            }
            framer.push(&ev);
        });
        assert_eq!(emitted_summaries.len(), 1);
        assert_eq!(emitted_summaries[0].1, 5_000);

        let (batch_bytes, rec_count) = framer.take_batch().unwrap();
        assert_eq!(rec_count, 2); // 1 immediate + 1 summary out of 5,000 (99.96% cut!)
        let scanned = scan_export_logs_request(&batch_bytes, |_| {}).unwrap();
        assert_eq!(scanned.logs_scanned, 2);
    }

    #[test]
    fn drain_folder_evicts_lru_cleanly_under_random_garbage_flood_and_respects_passthrough() {
        let cfg = LogsConfig {
            enabled: true,
            max_templates: 64,
            fold_window: crate::config::HumanDuration::from_duration(Duration::from_secs(5)),
            similarity_threshold: 0.8,
            max_children_per_node: 8,
            passthrough_severity_min: 21, // FATAL bypasses folding
            batch_max_records: 64,
            ..Default::default()
        };
        let mut folder = DrainLogFolder::new(&cfg);
        let mut total_emitted = 0u64;

        // Flood 300 completely distinct static templates -> strictly capped at 64 via LRU!
        for i in 0..300usize {
            let body = format!("alpha{i} beta{i} gamma{i} delta{i}");
            let wire = encode_synthetic_logs_batch(b"svc", 9, b"INFO", &[body.as_bytes()]);
            scan_export_logs_request(&wire, |v| {
                folder.ingest_log(&v, 1_000_000_000 + (i as u64) * 1000, &mut |_| {
                    total_emitted += 1;
                });
            })
            .unwrap();
        }
        assert_eq!(folder.stats().templates_active, 64);
        assert!(folder.stats().templates_evicted >= 200);

        // FATAL (severity 21) always passes through immediately without folding.
        let fatal_wire = encode_synthetic_logs_batch(
            b"svc",
            21,
            b"FATAL",
            &[b"panic disk full", b"panic disk full", b"panic disk full"],
        );
        let before = total_emitted;
        scan_export_logs_request(&fatal_wire, |v| {
            folder.ingest_log(&v, 2_000_000_000, &mut |_| total_emitted += 1);
        })
        .unwrap();
        assert_eq!(total_emitted - before, 3);

        folder.drain_all(&mut |_| total_emitted += 1);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn drain_folder_handles_disabled_empty_refinement_window_rollover_and_bucket_cap() {
        // 1) Disabled folder forwards every record untouched.
        let disabled_cfg = LogsConfig {
            enabled: false,
            ..Default::default()
        };
        let mut disabled = DrainLogFolder::new(&disabled_cfg);
        let wire = encode_synthetic_logs_batch(b"svc", 9, b"INFO", &[b"hello", b"hello"]);
        let mut cnt = 0u64;
        scan_export_logs_request(&wire, |v| {
            disabled.ingest_log(&v, 100, &mut |_| cnt += 1);
        })
        .unwrap();
        assert_eq!(cnt, 2);

        // 2) Framer empty take_batch + should_flush boundary
        let mut framer = LogBatchFramer::new(1);
        assert!(framer.take_batch().is_none());
        assert!(!framer.should_flush());

        // 3) Refinement, window rollover during ingest, empty body, bucket cap, and LRU summary flush
        let cfg = LogsConfig {
            enabled: true,
            max_templates: 4,
            fold_window: crate::config::HumanDuration::from_duration(Duration::from_millis(100)),
            similarity_threshold: 0.5,
            max_children_per_node: 2,
            passthrough_severity_min: 0,
            batch_max_records: 1,
            ..Default::default()
        };
        let mut folder = DrainLogFolder::new(&cfg);
        let mut summaries = 0u64;

        // Empty body log matches itself cleanly.
        let empty_wire = encode_synthetic_logs_batch(b"svc", 9, b"INFO", &[b"", b""]);
        scan_export_logs_request(&empty_wire, |v| {
            folder.ingest_log(&v, 1_000_000, &mut |ev| {
                if ev.folded_summary.is_some() {
                    summaries += 1;
                }
            });
        })
        .unwrap();

        // Two similar logs trigger `refine_template` (generalizing differing 4th token to wildcard)
        // and then window rollover DURING `ingest_log` when timestamp jumps past fold_window!
        let similar_wire = encode_synthetic_logs_batch(
            b"svc",
            17,
            b"ERROR",
            &[
                b"db timeout primary region_a",
                b"db timeout primary region_b",
                b"db timeout primary region_c",
            ],
        );
        scan_export_logs_request(&similar_wire, |v| {
            folder.ingest_log(&v, 1_000_000, &mut |ev| {
                framer.push(&ev);
                if framer.should_flush() {
                    assert!(framer.take_batch().is_some());
                }
            });
        })
        .unwrap();
        // Jump timestamp past 100ms fold_window during ingest_log -> flushes previous window summary!
        scan_export_logs_request(&similar_wire, |v| {
            folder.ingest_log(&v, 500_000_000, &mut |ev| {
                if ev.folded_summary.is_some() {
                    summaries += 1;
                }
            });
        })
        .unwrap();
        assert!(summaries >= 1);

        // Saturate max_children_per_node=2 on identical 3-token prefix with completely different tails
        // AND trigger LRU eviction of a template that currently holds window_count > 1!
        let high_sim_cfg = LogsConfig {
            enabled: true,
            max_templates: 3,
            fold_window: crate::config::HumanDuration::from_duration(Duration::from_mins(1)),
            similarity_threshold: 0.95,
            max_children_per_node: 2,
            passthrough_severity_min: 0,
            batch_max_records: 8,
            ..Default::default()
        };
        let mut capped = DrainLogFolder::new(&high_sim_cfg);
        let mut evict_summaries = 0u64;
        let same_prefix = encode_synthetic_logs_batch(
            b"svc",
            9,
            b"INFO",
            &[
                b"aa bb cc dd1 ee1 ff1",
                b"aa bb cc dd1 ee1 ff1",
                b"aa bb cc dd2 ee2 ff2",
                b"aa bb cc dd3 ee3 ff3", // hits max_children_per_node fallback!
                b"xx yy zz one",
                b"uu vv ww two",
                b"pp qq rr three", // evicts LRU tail with window_count > 1!
            ],
        );
        scan_export_logs_request(&same_prefix, |v| {
            capped.ingest_log(&v, 1_000_000, &mut |ev| {
                if ev.folded_summary.is_some() {
                    evict_summaries += 1;
                }
            });
        })
        .unwrap();
        assert!(evict_summaries >= 1);
        assert!(capped.stats().templates_evicted >= 1);

        // Exercise `touch_lru` on middle/tail slot, `tick` before expiry, and `drain_all` with count > 1!
        let lru_wire = encode_synthetic_logs_batch(
            b"svc",
            9,
            b"",
            &[
                b"first template alpha",
                b"second template beta",
                b"first template alpha", // moves tail slot back to MRU head!
                b"first template alpha",
            ],
        );
        let mut drain_folder = DrainLogFolder::new(&high_sim_cfg);
        scan_export_logs_request(&lru_wire, |v| {
            drain_folder.ingest_log(&v, 1_000_000, &mut |_| {});
        })
        .unwrap();
        // Tick before 60s window expires -> 0 summaries emitted yet.
        let mut early_summaries = 0u64;
        drain_folder.tick(5_000_000, &mut |ev| {
            if ev.folded_summary.is_some() {
                early_summaries += 1;
            }
        });
        assert_eq!(early_summaries, 0);
        // Graceful drain_all flushes the template with window_count = 3!
        let mut drained = Vec::new();
        drain_folder.drain_all(&mut |ev| {
            if let Some(s) = ev.folded_summary {
                drained.push(s);
            }
        });
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].1, 3);

        // Tokenizer punctuation, numbers, timestamps & invalid IP edge cases
        assert!(is_dynamic_value(b"+42.5"));
        assert!(is_dynamic_value(b"05:14:53"));
        assert!(!is_dynamic_value(b"0x"));
        assert!(!is_dynamic_value(b"10.0.1.999"));
        assert!(!is_dynamic_value(b"10.0.1.1234"));
        assert!(!is_dynamic_value(b"10.0..1"));
        assert!(!is_dynamic_value(b"10.0.a.1"));
        assert!(!is_dynamic_value(b"12345678-1234-1234-1234-12345678901z"));
        let punct = tokenize_log_body(b"  [\"hello\"], (\"123\"): ;;; ");
        assert_eq!(punct.len(), 2);
        assert_eq!(punct.as_slice()[0].bytes, b"hello");
        assert_eq!(punct.as_slice()[1].kind, TokenKind::Wildcard);

        // Disabled DrainLogFolder starts with zero template slab allocations and lazily initializes on hot-reload!
        let mut lazy_cfg = LogsConfig {
            enabled: false,
            max_templates: 16,
            ..Default::default()
        };
        let mut lazy = DrainLogFolder::new(&lazy_cfg);
        assert!(lazy.slots.is_empty());
        lazy_cfg.enabled = true;
        lazy.update_config(&lazy_cfg);
        assert_eq!(lazy.slots.len(), 16);
    }
}
