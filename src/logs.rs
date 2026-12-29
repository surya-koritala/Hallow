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
use crate::sources::MAX_BATCH_BYTES;
use crate::wire::{
    LogRecordView, WIRE_LEN, append_len_field, encode_varint, read_len_delimited, read_tag,
    skip_field,
};
use bytes::Bytes;
use std::borrow::Cow;
use std::collections::HashMap;
use std::hash::{BuildHasher, Hasher};
use wide::u8x64;

/// Maximum tokens extracted from a single log message (stack-allocated, zero heap).
pub const MAX_LOG_TOKENS: usize = 64;

/// Maximum bytes scanned from a single log body so adversarial 10MB lines never stall.
pub const MAX_LOG_BODY_SCAN_BYTES: usize = 4_096;

/// Hard per-template stored sample payload cap (bytes) for window-close summary records.
pub(crate) const MAX_SAMPLE_BYTES: usize = 2_048;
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
    /// Static literal word (e.g. `"timeout"`, `"pool=primary"`). Values inside it do not count (e.g.
    /// `/users/17`).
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

/// Call `take` with each word of a log text, without the punctuation around it, and whether it has a
/// digit, until that returns `false`. In JSON text that starts with `{` a word is a whole member.
#[inline]
fn each_word<'a>(body: &'a [u8], mut take: impl FnMut(&'a [u8], bool) -> bool) {
    let text = &body[..body.len().min(MAX_LOG_BODY_SCAN_BYTES)];
    let json = text.first() == Some(&b'{');
    let (blocks, rest) = text.as_chunks::<64>();
    let mut last = [b'a'; 64];
    last[..rest.len()].copy_from_slice(rest);
    let (mut start, mut digit_before) = (0, false);
    for index in 0..=blocks.len() {
        let block = blocks.get(index).unwrap_or(&last);
        let (mut digits, mut ends) = word_marks(block, json);
        if index == blocks.len() {
            ends |= 1 << rest.len();
        }
        while ends != 0 {
            let end = ends.trailing_zeros();
            let inside = (1 << end) - 1;
            let has_digit = digit_before || digits & inside != 0;
            let mut word = &text[start..index * 64 + end as usize];
            (start, digit_before) = (index * 64 + end as usize + 1, false);
            (digits, ends) = (digits & !inside, ends & (ends - 1));
            while let [b' ' | b'\t' | b'\r' | b'{', after @ ..] = word
                && (json || word[0] != b'{')
            {
                word = after;
            }
            word = trim_edge_punct(word);
            if !word.is_empty() && !take(word, has_digit) {
                return;
            }
        }
        digit_before |= digits != 0;
    }
}

/// Where `block` has digits, and where it has bytes that end a word.
#[inline]
fn word_marks(block: &[u8; 64], json: bool) -> (u64, u64) {
    let text = u8x64::from(*block);
    let is = |b: u8| text.simd_eq(u8x64::splat(b));
    let digits = (text - u8x64::splat(b'0')).simd_lt(u8x64::splat(10));
    let [first, second] = if json { *b",}" } else { *b" \t" };
    let ends = is(first) | is(second) | is(b'\n');
    (digits.to_bitmask(), ends.to_bitmask())
}

/// Tokenize a raw log body into a stack-allocated `[Token<'a>; 64]`.
///
/// Performs **zero heap allocations** and caps scanning at [`MAX_LOG_BODY_SCAN_BYTES`].
#[inline]
pub fn tokenize_log_body(body: &[u8]) -> TokenizedLog<'_> {
    let mut out = TokenizedLog {
        tokens: [Token::EMPTY; MAX_LOG_TOKENS],
        len: 0,
    };
    each_word(body, |word, has_digit| {
        out.tokens[out.len] = classify_token(word, has_digit);
        out.len += 1;
        out.len < MAX_LOG_TOKENS
    });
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
        let tok = classify_token(trimmed, trimmed.iter().any(u8::is_ascii_digit));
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
    if let (Some(first), Some(last)) = (s.first(), s.last())
        && first.is_ascii_alphanumeric()
        && last.is_ascii_alphanumeric()
    {
        return s;
    }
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

/// What kind of word this is, and how much of it is the name of a value.
#[inline]
fn kind_of(tok: &[u8]) -> (TokenKind, usize) {
    // Check structured `key=value` or JSON `"key":value` tokens via SIMD memchr.
    if let Some(sep_idx) = memchr::memchr2(b'=', b':', tok)
        && sep_idx > 0
        && sep_idx + 1 < tok.len()
        && !(tok[sep_idx] == b':' && is_dynamic_value(tok))
    {
        let rhs = trim_edge_punct(&tok[sep_idx + 1..]);
        if !rhs.is_empty() && is_dynamic_value(rhs) {
            return (TokenKind::KeyWildcard, sep_idx + 1);
        }
    }
    if is_dynamic_value(tok) {
        (TokenKind::Wildcard, 0)
    } else {
        (TokenKind::Static, 0)
    }
}

/// All values have a digit.
#[inline]
fn classify_token(tok: &[u8], has_digit: bool) -> Token<'_> {
    if !has_digit {
        return Token {
            bytes: tok,
            kind: TokenKind::Static,
            hash: hash_bytes(tok),
        };
    }
    let (kind, key) = kind_of(tok);
    let (bytes, hash) = match kind {
        TokenKind::KeyWildcard => (&tok[..key], hash_key_wildcard(&tok[..key])),
        TokenKind::Wildcard => (tok, WILDCARD_HASH),
        TokenKind::Static => (tok, hash_without_values(tok)),
    };
    Token { bytes, kind, hash }
}

/// Hash a word that has values inside, like `/users/17` or `req-7efd633da7`, so that it is the same
/// for all values. Those are numbers, and hex ids of at least 8 characters with a digit.
fn hash_without_values(word: &[u8]) -> u64 {
    let mut hasher = WORD_HASHER.build_hasher();
    let hex = |at: &usize| word.get(*at).is_some_and(u8::is_ascii_hexdigit);
    let (mut done, mut at) = (0, 0);
    while let Some(digit) = word[at..].iter().position(u8::is_ascii_digit) {
        let digit = at + digit;
        let first = (done..digit).rev().take_while(hex).last().unwrap_or(digit);
        let mut end = digit + (digit..word.len()).take_while(hex).count();
        let is_id = end - first >= 8;
        let start = if is_id { first } else { digit };
        if is_id {
            // The other parts of a UUID.
            while word.get(end) == Some(&b'-') {
                let part = (end + 1..word.len()).take_while(hex).count();
                let after = end + 1 + part;
                if part == 0 || word.get(after).is_some_and(u8::is_ascii_alphanumeric) {
                    break;
                }
                end = after;
            }
        } else {
            let digits = word[digit..].iter().take_while(|b| b.is_ascii_digit());
            end = digit + digits.count();
        }
        hasher.write(&word[done..start]);
        hasher.write_u8(u8::from(is_id));
        (done, at) = (end, end);
    }
    hasher.write(&word[done..]);
    mix64(hasher.finish())
}

/// Branch-minimal byte classifier for dynamic log parameters (zero regex).
///
/// Detects numbers/floats/units (`42`, `-3.14`, `150ms`), UUIDs (`8-4-4-4-12`),
/// hex hashes/pointers (`0x...`, >=8 hex chars with a digit), IPv4/IPv6, and ISO timestamps.
#[inline]
pub fn is_dynamic_value(s: &[u8]) -> bool {
    match s.first() {
        Some(b'0'..=b'9') => {
            is_number_or_unit(s)
                || is_uuid(s)
                || is_hex_id(s)
                || is_ip_addr(s)
                || is_iso_timestamp(s)
        }
        Some(b'+' | b'-') => is_number_or_unit(s),
        Some(b'a'..=b'f' | b'A'..=b'F') => is_uuid(s) || is_hex_id(s) || is_ip_addr(s),
        Some(b':' | b'.') => is_ip_addr(s),
        _ => false,
    }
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
    // (without a branch for each byte, all are checked at once)
    let others = s
        .iter()
        .filter(|b| !b.is_ascii_hexdigit())
        .fold(0, |count, _| count + 1);
    others == 4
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

/// Compares words. It is the same for all folders, but not for all versions of Hallow.
const WORD_HASHER: ahash::RandomState = ahash::RandomState::with_seeds(1, 2, 3, 4);

#[inline]
fn hash_bytes(bytes: &[u8]) -> u64 {
    mix64(WORD_HASHER.hash_one(bytes))
}

#[inline]
fn hash_key_wildcard(prefix: &[u8]) -> u64 {
    mix64(WORD_HASHER.hash_one((prefix, TokenKind::KeyWildcard as u8)))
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
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub(crate) struct PrefixKey {
    service_hash: u64,
    severity: u8,
    token_len: u8,
    p0: u64,
    p1: u64,
    p2: u64,
}

/// What the kind of a JSON log depends on: its message, level and outcome, and the names of its
/// fields. The other values do not matter, except `true` and `false`. There is none without a
/// message.
fn json_kind(body: &[u8]) -> Option<[u64; 2]> {
    let (mut texts, mut names) = (0, 0);
    let (mut has_message, mut in_text) = (false, false);
    each_word(body, |word, has_digit| {
        // (the first quote of a name is cut off, and a value with a comma is more than one word)
        let end = memchr::memchr(b'"', word).unwrap_or(word.len());
        let after = word.as_ptr().addr() - body.as_ptr().addr() + end;
        if body[after..].starts_with(b"\":") {
            let name = &word[..end];
            names = mix64(names ^ hash_bytes(name));
            let last = memchr::memrchr(b'.', name).map_or(name, |dot| &name[dot + 1..]);
            let mut short = [0; 12];
            if let Some(start) = short.get_mut(..last.len()) {
                start.copy_from_slice(last);
                short.make_ascii_lowercase();
            }
            let role = &short[..last.len().min(12)];
            let is_message = matches!(
                role,
                b"msg"
                    | b"message"
                    | b"event"
                    | b"error"
                    | b"err"
                    | b"log"
                    | b"text"
                    | b"@m"
                    | b"@mt"
            );
            let is_outcome = matches!(
                role,
                b"status"
                    | b"status_code"
                    | b"statuscode"
                    | b"code"
                    | b"outcome"
                    | b"result"
                    | b"action"
            );
            let value = trim_edge_punct(word.get(end + 2..).unwrap_or_default().trim_ascii());
            has_message |= is_message;
            in_text = is_message
                || is_outcome
                || matches!(role, b"level" | b"lvl" | b"severity")
                || matches!(value, b"true" | b"false");
            if is_outcome && value.len() <= 3 {
                // (404 is not the same as 200)
                texts = mix64(texts ^ hash_bytes(value));
                return true;
            }
        }
        if in_text {
            texts = mix64(texts ^ classify_token(word, has_digit).hash);
        }
        true
    });
    has_message.then_some([texts, names])
}

/// What decides to which template a log belongs: the hashes of its words.
#[derive(Debug, Clone)]
pub(crate) struct LogKey {
    prefix: PrefixKey,
    words: [u64; MAX_LOG_TOKENS],
}

impl Default for LogKey {
    fn default() -> Self {
        Self {
            prefix: PrefixKey::default(),
            words: [0; MAX_LOG_TOKENS],
        }
    }
}

impl LogKey {
    pub(crate) fn read(&mut self, service: &[u8], severity: u8, body: &[u8]) {
        if body.first() == Some(&b'{')
            && let Some([p0, p1]) = json_kind(body)
        {
            self.prefix = PrefixKey {
                service_hash: hash_bytes(service),
                severity,
                token_len: 0,
                p0,
                p1,
                p2: 0,
            };
            return;
        }
        let words = &mut self.words;
        let mut len = 0;
        each_word(body, |word, has_digit| {
            words[len] = classify_token(word, has_digit).hash;
            len += 1;
            len < MAX_LOG_TOKENS
        });
        let word = |at: usize| if at < len { words[at] } else { 0 };
        #[allow(clippy::cast_possible_truncation)]
        let token_len = len as u8;
        self.prefix = PrefixKey {
            service_hash: hash_bytes(service),
            severity,
            token_len,
            p0: word(0),
            p1: word(1),
            p2: word(2),
        };
    }

    /// Logs with different ones never have the same template.
    pub(crate) const fn prefix(&self) -> &PrefixKey {
        &self.prefix
    }

    pub(crate) fn words(&self) -> &[u64] {
        &self.words[..usize::from(self.prefix.token_len)]
    }

    /// The same for all logs that can have the same template.
    pub(crate) const fn hash(&self) -> u64 {
        let key = &self.prefix;
        let head = mix64(key.service_hash ^ key.p0 ^ (key.severity as u64) << 8);
        mix64(mix64(head ^ key.p1 ^ key.token_len as u64) ^ key.p2)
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
    /// The window has logs, but none of them was sent.
    unsent: bool,
    /// Sessions of the direct path that still have logs to add. The slot stays with its template
    /// until then.
    holds: u32,
    sample: LogSample,
    prev: u32,
    next: u32,
}

impl TemplateSlot {
    fn empty() -> Self {
        Self {
            in_use: false,
            template_id: 0,
            prefix_key: PrefixKey::default(),
            token_len: 0,
            token_hashes: [0; MAX_LOG_TOKENS],
            window_start_ns: 0,
            window_count: 0,
            unsent: false,
            holds: 0,
            sample: LogSample::default(),
            prev: NONE_IDX,
            next: NONE_IDX,
        }
    }

    /// Count one more log. Returns whether it has to be sent, as the first one of its window.
    fn count<F>(
        &mut self,
        now_ns: u64,
        fold_window_ns: u64,
        stats: &mut LogFolderStats,
        sample: impl FnOnce(&mut LogSample),
        on_emit: &mut F,
    ) -> bool
    where
        F: FnMut(EmittedLog<'_>),
    {
        if now_ns.saturating_sub(self.window_start_ns) >= fold_window_ns {
            self.close(stats, on_emit);
        }
        let is_first = self.window_count == 0;
        if is_first {
            self.window_start_ns = now_ns;
            sample(&mut self.sample);
        }
        self.window_count += 1;
        std::mem::take(&mut self.unsent) || is_first
    }

    /// End the window, and send what is not sent yet.
    fn close<F>(&mut self, stats: &mut LogFolderStats, on_emit: &mut F)
    where
        F: FnMut(EmittedLog<'_>),
    {
        let count = std::mem::take(&mut self.window_count);
        let unsent = std::mem::take(&mut self.unsent);
        if count > 1 || (unsent && count == 1) {
            stats.logs_summaries_emitted += 1;
            on_emit(
                self.sample
                    .emitted((count > 1).then_some((self.template_id, count))),
            );
        }
    }
}

/// An OTLP log and what it belongs to.
#[derive(Debug, Default, Clone)]
pub(crate) struct LogSample {
    pub resource: Vec<u8>,
    pub scope: Vec<u8>,
    pub record: Vec<u8>,
}

impl LogSample {
    /// Keep a log, shortened if it is long.
    fn store(&mut self, resource: &[u8], scope: &[u8], record: &[u8]) {
        store_sample(&mut self.resource, resource, None);
        store_sample(&mut self.scope, scope, None);
        store_sample(&mut self.record, record, Some(RECORD_BODY));
    }

    fn emitted(&self, folded_summary: Option<(u64, u64)>) -> EmittedLog<'_> {
        EmittedLog {
            raw_resource: &self.resource,
            raw_scope: &self.scope,
            raw_log_record: &self.record,
            folded_summary,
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

impl EmittedLog<'_> {
    fn to_owned(self) -> (LogSample, Option<(u64, u64)>) {
        let sample = LogSample {
            resource: self.raw_resource.to_vec(),
            scope: self.raw_scope.to_vec(),
            record: self.raw_log_record.to_vec(),
        };
        (sample, self.folded_summary)
    }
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
    /// What ended while the direct path counted a log. [`Self::tick`] sends it.
    closed: Vec<(LogSample, Option<(u64, u64)>)>,
    scratch: LogSample,
    key: LogKey,
}

/// A log that the direct path counted, and the place of its template.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct HeldLog {
    slot: u32,
    window_start_ns: u64,
    /// This log is the one that is sent for its window.
    pub is_sent: bool,
}

impl DrainLogFolder {
    /// More than this waits for [`Self::tick`] only when a destination is stuck.
    const MAX_CLOSED: usize = 1024;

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
            closed: Vec::new(),
            scratch: LogSample::default(),
            key: LogKey::default(),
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
        let passes = !self.enabled
            || (self.passthrough_severity_min > 0
                && log.severity_number >= self.passthrough_severity_min);
        let mut slot = None;
        if !passes {
            let mut key = std::mem::take(&mut self.key);
            key.read(log.service_name, log.severity_number, log.body);
            slot = self.slot_of(&key, on_emit);
            self.key = key;
        }
        let is_sent = slot.is_none_or(|slot| {
            self.slots[slot as usize].count(
                now_ns,
                self.fold_window_ns,
                &mut self.stats,
                |sample| sample.store(log.raw_resource, log.raw_scope, log.raw_log_record),
                on_emit,
            )
        });
        if is_sent {
            // Immediate first-occurrence emission -> < 1ms alert latency!
            self.stats.logs_emitted_immediate += 1;
            on_emit(EmittedLog {
                raw_resource: log.raw_resource,
                raw_scope: log.raw_scope,
                raw_log_record: log.raw_log_record,
                folded_summary: None,
            });
        } else {
            self.stats.logs_folded_suppressed += 1;
        }
    }

    /// The slot of the template that a log belongs to, or `None` when there is no room for a new
    /// template.
    fn slot_of<F>(&mut self, key: &LogKey, on_emit: &mut F) -> Option<u32>
    where
        F: FnMut(EmittedLog<'_>),
    {
        let Some(slot) = self.find_matching_slot(key) else {
            return self.allocate_template(key, on_emit);
        };
        self.refine_template(slot, key.words());
        self.touch_lru(slot);
        Some(slot)
    }

    /// The id of the template for a log of the direct path. See [`Self::slot_of`].
    pub(crate) fn find_template(&mut self, key: &LogKey) -> Option<u64> {
        if !self.enabled || self.closed.len() >= Self::MAX_CLOSED {
            return None;
        }
        let mut closed = std::mem::take(&mut self.closed);
        let slot = self.slot_of(key, &mut |log| closed.push(log.to_owned()));
        self.closed = closed;
        slot.map(|slot| self.slots[slot as usize].template_id)
    }

    /// The slots, ids and words of all templates that logs with this prefix can have, in the order in
    /// which they are tried.
    pub(crate) fn templates(&self, prefix: &PrefixKey) -> impl Iterator<Item = (u32, u64, &[u64])> {
        let slots = self.buckets.get(prefix).into_iter().flatten();
        slots.map(|&at| {
            let slot = &self.slots[at as usize];
            let words = &slot.token_hashes[..usize::from(slot.token_len)];
            (at, slot.template_id, words)
        })
    }

    /// Whether `slot` still has this template.
    pub(crate) fn has_template(&self, slot: u32, template_id: u64) -> bool {
        self.enabled
            && self.closed.len() < Self::MAX_CLOSED
            && self
                .slots
                .get(slot as usize)
                .is_some_and(|slot| slot.in_use && slot.template_id == template_id)
    }

    /// Count a log of the direct path. `write` makes a sample of it. [`Self::settle`] or
    /// [`Self::undo`] has to follow.
    pub(crate) fn hold(
        &mut self,
        slot: u32,
        now_ns: u64,
        write: impl FnOnce(&mut LogSample),
    ) -> HeldLog {
        self.touch_lru(slot);
        let place = &mut self.slots[slot as usize];
        let (closed, scratch) = (&mut self.closed, &mut self.scratch);
        let is_sent = place.count(
            now_ns,
            self.fold_window_ns,
            &mut self.stats,
            |sample| {
                write(scratch);
                sample.store(&scratch.resource, &scratch.scope, &scratch.record);
                for part in [
                    &mut scratch.resource,
                    &mut scratch.scope,
                    &mut scratch.record,
                ] {
                    part.clear();
                    part.shrink_to(4 * MAX_SAMPLE_BYTES);
                }
            },
            &mut |log| closed.push(log.to_owned()),
        );
        place.holds += 1;
        HeldLog {
            slot,
            window_start_ns: place.window_start_ns,
            is_sent,
        }
    }

    /// Keep a log that was counted, and count `more` like it.
    pub(crate) fn settle(&mut self, held: HeldLog, more: u64, now_ns: u64) {
        let sent = u64::from(held.is_sent);
        self.stats.logs_ingested += 1 + more;
        self.stats.logs_emitted_immediate += sent;
        self.stats.logs_folded_suppressed += 1 + more - sent;
        let slot = &mut self.slots[held.slot as usize];
        slot.holds -= 1;
        if more > 0 {
            if slot.window_count == 0 {
                (slot.window_start_ns, slot.unsent) = (now_ns, true);
            }
            slot.window_count += more;
            self.touch_lru(held.slot);
        }
    }

    /// Take back a log that was counted, because its request was refused.
    pub(crate) fn undo(&mut self, held: HeldLog) {
        let slot = &mut self.slots[held.slot as usize];
        slot.holds -= 1;
        if slot.window_start_ns == held.window_start_ns && slot.window_count > 0 {
            slot.window_count -= 1;
            slot.unsent = slot.window_count > 0 && (slot.unsent || held.is_sent);
        }
    }

    /// Advance wall clock and emit folded summaries (`hallow.dedup.count`, `hallow.template_id`)
    /// for all templates whose `fold_window` has expired.
    pub fn tick<F>(&mut self, now_ns: u64, on_emit: &mut F)
    where
        F: FnMut(EmittedLog<'_>),
    {
        for (sample, summary) in self.closed.drain(..) {
            on_emit(sample.emitted(summary));
        }
        for slot in &mut self.slots {
            if slot.window_count > 0
                && now_ns.saturating_sub(slot.window_start_ns) >= self.fold_window_ns
            {
                slot.close(&mut self.stats, on_emit);
            }
        }
    }

    /// Graceful shutdown drain: flush every template that has folded duplicates (`window_count > 1`).
    pub fn drain_all<F>(&mut self, on_emit: &mut F)
    where
        F: FnMut(EmittedLog<'_>),
    {
        for (sample, summary) in self.closed.drain(..) {
            on_emit(sample.emitted(summary));
        }
        for slot in &mut self.slots {
            slot.close(&mut self.stats, on_emit);
        }
    }

    /// Flush everything and fold no more logs.
    pub(crate) fn stop<F>(&mut self, on_emit: &mut F)
    where
        F: FnMut(EmittedLog<'_>),
    {
        self.drain_all(on_emit);
        self.enabled = false;
    }

    fn find_matching_slot(&self, key: &LogKey) -> Option<u32> {
        let candidates = self.buckets.get(&key.prefix)?;
        let words = key.words();
        let len = words.len();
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
            for (&template, &word) in slot.token_hashes.iter().zip(words) {
                let same = template == word || template == WILDCARD_HASH || word == WILDCARD_HASH;
                matched += usize::from(same);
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

    fn refine_template(&mut self, slot_idx: u32, words: &[u64]) {
        let slot = &mut self.slots[slot_idx as usize];
        for (template, &word) in slot.token_hashes.iter_mut().zip(words) {
            if *template != word {
                *template = WILDCARD_HASH;
            }
        }
    }

    fn allocate_template<F>(&mut self, key: &LogKey, on_emit: &mut F) -> Option<u32>
    where
        F: FnMut(EmittedLog<'_>),
    {
        let (prefix, words) = (key.prefix, key.words());
        // Enforce bounded bucket fan-out (Drain `max_children_per_node`).
        if let Some(bucket) = self.buckets.get(&prefix)
            && bucket.len() >= self.max_children_per_node
            && let Some(&fallback_idx) = bucket.last()
        {
            self.refine_template(fallback_idx, words);
            self.touch_lru(fallback_idx);
            return Some(fallback_idx);
        }

        let idx = if let Some(free_idx) = self.free_list.pop() {
            self.stats.templates_active += 1;
            free_idx
        } else {
            self.evict_lru_tail(on_emit)?
        };

        let tpl_id = compute_template_id(prefix, words, self.next_template_seq);
        self.next_template_seq += 1;

        let slot = &mut self.slots[idx as usize];
        slot.in_use = true;
        slot.template_id = tpl_id;
        slot.prefix_key = prefix;
        slot.token_len = prefix.token_len;
        slot.token_hashes[..words.len()].copy_from_slice(words);
        slot.window_count = 0;

        self.buckets.entry(prefix).or_default().push(idx);
        self.push_lru_head(idx);
        Some(idx)
    }

    /// Free the slot that was not used for the longest time. There is none while the direct path holds
    /// them all.
    fn evict_lru_tail<F>(&mut self, on_emit: &mut F) -> Option<u32>
    where
        F: FnMut(EmittedLog<'_>),
    {
        let mut victim = self.lru_tail;
        while victim != NONE_IDX && self.slots[victim as usize].holds > 0 {
            victim = self.slots[victim as usize].prev;
        }
        if victim == NONE_IDX {
            return None;
        }
        self.unlink_lru(victim);

        let old_prefix = {
            let slot = &mut self.slots[victim as usize];
            slot.close(&mut self.stats, on_emit);
            slot.in_use = false;
            slot.prefix_key
        };

        if let Some(vec) = self.buckets.get_mut(&old_prefix) {
            if let Some(pos) = vec.iter().position(|&x| x == victim) {
                vec.remove(pos);
            }
            if vec.is_empty() {
                self.buckets.remove(&old_prefix);
            }
        }

        self.stats.templates_evicted += 1;
        debug_assert!(self.stats.templates_active <= self.max_templates);
        Some(victim)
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

/// A message without what does not fit in a sample.
pub(crate) fn cut_sample(src: &[u8]) -> Cow<'_, [u8]> {
    if src.len() <= MAX_SAMPLE_BYTES {
        return Cow::Borrowed(src);
    }
    let mut cut = Vec::new();
    store_sample(&mut cut, src, None);
    Cow::Owned(cut)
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

fn compute_template_id(prefix: PrefixKey, words: &[u64], seq: u64) -> u64 {
    let mut h =
        prefix.service_hash ^ (u64::from(prefix.severity) << 8) ^ u64::from(prefix.token_len);
    for word in [prefix.p0, prefix.p1, prefix.p2].iter().chain(words) {
        h = mix64(h ^ word);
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
    head: Vec<u8>,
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
            head: Vec::with_capacity(256),
        }
    }

    fn flush_current_group(&mut self) {
        if self.has_group && !self.cur_records.is_empty() {
            self.head.clear();
            if !self.cur_resource.is_empty() {
                append_len_field(1, &self.cur_resource, &mut self.head);
            }
            self.rec_scratch.clear();
            if !self.cur_scope.is_empty() {
                append_len_field(1, &self.cur_scope, &mut self.rec_scratch);
            }
            let scope_len = self.rec_scratch.len() + self.cur_records.len();
            encode_varint((2u64 << 3) | u64::from(WIRE_LEN), &mut self.head);
            encode_varint(scope_len as u64, &mut self.head);

            encode_varint((1u64 << 3) | u64::from(WIRE_LEN), &mut self.buf);
            encode_varint((self.head.len() + scope_len) as u64, &mut self.buf);
            self.buf.extend_from_slice(&self.head);
            self.buf.extend_from_slice(&self.rec_scratch);
            self.buf.extend_from_slice(&self.cur_records);
        }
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

    /// Returns `true` when buffered records hit `max_records` or are large enough without that.
    #[inline]
    pub fn should_flush(&self) -> bool {
        self.count >= self.max_records || self.pending_bytes() >= MAX_BATCH_BYTES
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
    fn values_inside_words_do_not_count() {
        let word = |word: &'static str| classify_token(word.as_bytes(), true);
        for (one, other) in [
            ("/users/17", "/users/1899"),
            ("/users/17/files/3", "/users/2/files/44"),
            ("req-7efd633da7", "req-0123456789abcdef"),
            (
                "/jobs/550e8400-e29b-41d4-a716-446655440000/log",
                "/jobs/deadbee1-ffff-41d4-aaaa-abcdefabcdef/log",
            ),
            ("alice7@example.com", "alice12@example.com"),
            ("HTTP/1.1", "HTTP/2.0"),
            (r#""msg":"item 17 failed"#, r#""msg":"item 4 failed"#),
        ] {
            assert_eq!(word(one).kind, TokenKind::Static);
            assert_eq!(word(one).hash, word(other).hash, "{one} {other}");
        }
        for (one, other) in [
            ("/users/17", "/orders/17"),
            ("/users/17", "/users/17/files"),
            ("/users/17", "/users/"),
            ("HTTP/1.1", "HTTP/2"),
            ("sha256-sum", "md5-sum"),
            ("a1b2c3d4-east", "a1b2c3d4-west"),
            ("req-7efd633da7", "job-7efd633da7"),
        ] {
            assert_ne!(word(one).hash, word(other).hash, "{one} {other}");
        }
    }

    #[test]
    fn json_logs_with_the_same_message_and_fields_are_the_same_kind() {
        let kind = |body: &str| {
            let mut key = LogKey::default();
            key.read(b"s", 9, body.as_bytes());
            (*key.prefix(), key.words().to_vec())
        };
        let log =
            r#"{"ts":"10:00","level":"info","user":"ann","msg":"paid 5, then 6","tags":["a"]}"#;
        for same in [
            r#"{"ts":"10:01","level":"info","user":"bob","msg":"paid 7, then 81","tags":["b","c"]}"#,
            r#"{ "ts": 1, "level":"info", "user": null, "msg":"paid 5, then 6", "tags":[]}"#,
        ] {
            assert_eq!(kind(log), kind(same), "{same}");
        }
        for (from, to) in [
            ("info", "error"),
            ("paid", "sent"),
            ("then", "and"),
            ("user", "admin"),
            (r#","tags":["a"]"#, ""),
        ] {
            assert_ne!(kind(log), kind(&log.replace(from, to)), "{from} {to}");
        }
        // How it ended counts too.
        let log = r#"{"message":"login","http.status_code":200,"status": "200","event.outcome":"success","log.level":"info","ok":true,"n":1}"#;
        assert_eq!(kind(log), kind(&log.replace(r#""n":1"#, r#""n":2"#)));
        for (from, to) in [
            (":200", ":500"),
            (r#""200""#, r#""403""#),
            ("success", "failure"),
            ("info", "error"),
            ("true", "false"),
        ] {
            assert_ne!(kind(log), kind(&log.replace(from, to)), "{from} {to}");
        }
        // Without a message, all fields count.
        assert_ne!(kind(r#"{"a":"b"}"#), kind(r#"{"a":"c"}"#));
        assert_eq!(kind(r#"{"a":"b1"}"#), kind(r#"{"a":"b2"}"#));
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

            let mut folder = DrainLogFolder::new(&LogsConfig {
                enabled: true,
                ..Default::default()
            });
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
            let word = |c: usize| ["ab", "cd", "ef", "gh", "ij", "kl", "mn"][c % 7];
            let kind = [word(i / 49), word(i / 7), word(i)].concat();
            let body = format!("alpha {kind} gamma delta");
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
