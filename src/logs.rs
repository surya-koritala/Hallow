//! Reads the words of logs without allocating, and packs OTLP logs into batches.
//!
//! A word is a value (a number, an id, an address, a time), a name with such a value, or static. Which
//! logs are alike is decided in `src/patterns.rs`.

use crate::destinations::fields::RECORD_ATTRIBUTES;
use crate::patterns::Again;
use crate::sources::MAX_BATCH_BYTES;
use crate::wire::{WIRE_LEN, append_len_field, encode_varint};
use bytes::Bytes;
use std::hash::{BuildHasher, Hasher};
use wide::u8x64;

/// Maximum tokens extracted from a single log message (stack-allocated, zero heap).
pub const MAX_LOG_TOKENS: usize = 64;

/// Maximum bytes scanned from a single log body so adversarial 10MB lines never stall.
pub const MAX_LOG_BODY_SCAN_BYTES: usize = 4_096;

/// The hash of every value, and of a word that does not count.
pub const WILDCARD_HASH: u64 = 0xFFFF_FFFF_FFFF_FFFD;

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

/// Call `take` with each word in the first `limit` bytes of a log text, without the punctuation around
/// it, and whether it has a digit, until that returns `false`. In JSON text that starts with `{` a word
/// is a whole member.
#[inline]
pub(crate) fn each_word<'a>(
    body: &'a [u8],
    limit: usize,
    mut take: impl FnMut(&'a [u8], bool) -> bool,
) {
    let text = &body[..body.len().min(limit)];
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
    each_word(body, MAX_LOG_BODY_SCAN_BYTES, |word, has_digit| {
        out.tokens[out.len] = classify_token(word, has_digit);
        out.len += 1;
        out.len < MAX_LOG_TOKENS
    });
    out
}

#[inline]
pub(crate) fn trim_edge_punct(mut s: &[u8]) -> &[u8] {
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
pub(crate) fn classify_token(tok: &[u8], has_digit: bool) -> Token<'_> {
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
pub(crate) fn hash_without_values(word: &[u8]) -> u64 {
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

/// Compares words. It is the same everywhere, but not for all versions of Hallow.
const WORD_HASHER: ahash::RandomState = ahash::RandomState::with_seeds(1, 2, 3, 4);

#[inline]
pub(crate) fn hash_bytes(bytes: &[u8]) -> u64 {
    mix64(WORD_HASHER.hash_one(bytes))
}

#[inline]
fn hash_key_wildcard(prefix: &[u8]) -> u64 {
    mix64(WORD_HASHER.hash_one((prefix, TokenKind::KeyWildcard as u8)))
}

#[inline]
pub(crate) const fn mix64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^= x >> 31;
    if x == 0 || x == WILDCARD_HASH { 1 } else { x }
}

/// An OTLP log to send, and what it belongs to.
#[derive(Debug, Clone, Copy)]
pub struct EmittedLog<'a> {
    pub raw_resource: &'a [u8],
    pub raw_scope: &'a [u8],
    pub raw_log_record: &'a [u8],
    /// It stands for others like it.
    pub again: Option<Again>,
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

        if let Some(again) = log.again {
            self.rec_scratch.clear();
            for (name, value) in again.fields() {
                let value = value.as_bytes();
                append_kv_str(RECORD_ATTRIBUTES, name, value, &mut self.rec_scratch);
            }
            self.rec_scratch.extend_from_slice(log.raw_log_record);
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

fn append_kv_str(field_num: u32, key: &[u8], val: &[u8], out: &mut Vec<u8>) {
    let mut any_val = Vec::with_capacity(val.len() + 4);
    append_len_field(1, val, &mut any_val);
    let mut kv = Vec::with_capacity(key.len() + any_val.len() + 8);
    append_len_field(1, key, &mut kv);
    append_len_field(2, &any_val, &mut kv);
    append_len_field(field_num, &kv, out);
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
}
