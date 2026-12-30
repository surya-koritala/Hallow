//! Compact file-level trigram token filter for log `body` metadata, and what every match of a
//! regex has to contain.
//!
//! Soundness invariant: every filter check may ONLY return `false` when it is mathematically
//! certain that no row in the file can match. Whenever a regex construct is ambiguous,
//! unsupported, or metadata is absent/corrupt, callers fall back to scanning.

use crate::word_index::{for_each_word, for_each_word_v2, is_word_byte};
use regex_syntax::hir::{Class, Hir, HirKind, Look};
use std::cell::RefCell;

/// Parquet key/value metadata key storing the encoded body trigram bloom filter.
pub const BODY_TOKEN_FILTER_META_KEY: &str = "hallow.body_token_filter.v1";

const FILTER_NUM_HASHES: u8 = 3;
const MIN_FILTER_BYTES: usize = 256;
const MAX_FILTER_BYTES: usize = 4096;

/// Compact bloom filter of the ASCII-lowercased 3-byte trigrams inside words, stored in Parquet
/// key/value metadata. It rules out files for a search for a piece of a word.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BodyTokenFilter {
    bits: Vec<u8>,
    k: u8,
}

impl BodyTokenFilter {
    /// Allocate a new filter sized adaptively to `approx_body_bytes` (256 B ..= 4 KiB, power-of-2 bytes).
    pub fn with_body_bytes_hint(approx_body_bytes: usize) -> Self {
        let bytes = if approx_body_bytes <= 2_048 {
            MIN_FILTER_BYTES
        } else if approx_body_bytes <= 16_384 {
            1024
        } else if approx_body_bytes <= 65_536 {
            2048
        } else {
            MAX_FILTER_BYTES
        };
        Self {
            bits: vec![0u8; bytes],
            k: FILTER_NUM_HASHES,
        }
    }

    /// Insert all ASCII-lowercased 3-byte trigrams that were collected in `seen`.
    pub fn insert_trigrams(&mut self, seen: &TrigramSet) {
        let bit_mask = (self.bits.len() * 8) - 1;
        for (word, &bits) in seen.0.iter().enumerate() {
            let mut left = bits;
            while left != 0 {
                let id = word * 64 + left.trailing_zeros() as usize;
                left &= left - 1;
                if id >= TRIGRAM_SPACE {
                    continue;
                }
                let c2 = id % TRIGRAM_ALPHA;
                let rest = id / TRIGRAM_ALPHA;
                let c1 = rest % TRIGRAM_ALPHA;
                let c0 = rest / TRIGRAM_ALPHA;
                let (h1, h2) = hash_trigram(CODE_TO_BYTE[c0], CODE_TO_BYTE[c1], CODE_TO_BYTE[c2]);
                for i in 0..u64::from(self.k) {
                    let idx = usize::try_from(h1.wrapping_add(i.wrapping_mul(h2))).unwrap_or(0)
                        & bit_mask;
                    self.bits[idx >> 3] |= 1u8 << (idx & 7);
                }
            }
        }
    }

    /// Returns `false` ONLY if `literal` is definitely NOT a substring of any indexed text. Only
    /// the trigrams inside a word are looked at, so a literal without one gives `true`.
    pub fn might_contain_literal(&self, literal: &str) -> bool {
        if self.bits.is_empty() || !self.bits.len().is_power_of_two() {
            return true;
        }
        let bit_mask = (self.bits.len() * 8) - 1;
        let is_set = |idx: usize| self.bits[idx >> 3] & (1u8 << (idx & 7)) != 0;
        let mut in_words = literal
            .as_bytes()
            .windows(3)
            .filter(|w| w.iter().all(|&b| is_word_byte(b)));
        in_words.all(|w| {
            let [b0, b1, b2] = [0, 1, 2].map(|i| w[i].to_ascii_lowercase());
            let (h1, h2) = hash_trigram(b0, b1, b2);
            (0..u64::from(self.k)).all(|i| {
                is_set(usize::try_from(h1.wrapping_add(i.wrapping_mul(h2))).unwrap_or(0) & bit_mask)
            })
        })
    }

    /// Encode this filter into a compact ASCII metadata string (Zstd-compressed if smaller).
    pub fn encode_metadata_value(&self) -> String {
        let compressed = zstd_compress_fast(&self.bits);
        let (mode, payload): (&str, &[u8]) = match compressed.as_deref() {
            Some(c) if c.len() < self.bits.len() => ("z", c),
            _ => ("r", &self.bits),
        };
        let b64 = base64_encode(payload);
        format!("v1:{}:{mode}:{b64}", self.k)
    }

    /// Decode a metadata value back into a [`BodyTokenFilter`]. Returns `None` on any unknown
    /// format or corruption so callers safely fall back to scanning.
    pub fn decode_metadata_value(raw: &str) -> Option<Self> {
        let mut parts = raw.splitn(4, ':');
        if parts.next()? != "v1" {
            return None;
        }
        let k: u8 = parts.next()?.parse().ok()?;
        if k == 0 || k > 16 {
            return None;
        }
        let mode = parts.next()?;
        let payload = base64_decode(parts.next()?)?;
        let bits = match mode {
            "r" => payload,
            "z" => zstd_decompress_bounded(&payload, MAX_FILTER_BYTES * 4)?,
            _ => return None,
        };
        if bits.is_empty() || !bits.len().is_power_of_two() || bits.len() > MAX_FILTER_BYTES * 4 {
            return None;
        }
        Some(Self { bits, k })
    }
}

/// Size of the ASCII-lowercased word alphabet (`0-9`, `a-z`, `_`).
const TRIGRAM_ALPHA: usize = 37;
const TRIGRAM_SPACE: usize = TRIGRAM_ALPHA * TRIGRAM_ALPHA * TRIGRAM_ALPHA;
/// `ceil(37^3 / 64)` = 792 `u64` words (6.2 KiB, L1-cache resident).
const TRIGRAM_WORDS: usize = TRIGRAM_SPACE.div_ceil(64);
const NON_WORD_CODE: u8 = 37;

const CODE_TO_BYTE: [u8; TRIGRAM_ALPHA] = *b"0123456789abcdefghijklmnopqrstuvwxyz_";

const TRIGRAM_CODE: [u8; 256] = {
    let mut t = [NON_WORD_CODE; 256];
    let mut b = 0u8;
    loop {
        t[b as usize] = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'z' => b - b'a' + 10,
            b'A'..=b'Z' => b - b'A' + 10,
            b'_' => 36,
            _ => NON_WORD_CODE,
        };
        if b == u8::MAX {
            break;
        }
        b += 1;
    }
    t
};

/// Maps folded word bytes (`b | 0x20` for `[0-9A-Za-z_]`) to dense `0..37` codes.
const FOLDED_TO_CODE: [u8; 128] = {
    let mut t = [0u8; 128];
    let mut b = 0u8;
    while b < 128 {
        t[b as usize] = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'z' => b - b'a' + 10,
            0x7F => 36, // b'_' | 0x20
            _ => 0,
        };
        b += 1;
    }
    t
};

/// The distinct ASCII-lowercased trigrams of the words of a file, one bit each.
#[derive(Debug, Clone)]
pub struct TrigramSet(Vec<u64>);

impl Default for TrigramSet {
    fn default() -> Self {
        Self(vec![0; TRIGRAM_WORDS])
    }
}

impl TrigramSet {
    /// Reset all bits so the 6.2 KiB bitset can be reused for the next file.
    pub(crate) fn clear(&mut self) {
        self.0.fill(0);
    }

    /// Add every trigram of the words in `text`.
    pub fn add_text(&mut self, text: &[u8]) {
        let (mut c0, mut c1, mut len) = (0usize, 0usize, 0usize);
        for &raw in text {
            let c = usize::from(TRIGRAM_CODE[usize::from(raw)]);
            if c >= TRIGRAM_ALPHA {
                len = 0;
                continue;
            }
            len += 1;
            if len >= 3 {
                let id = (c0 * TRIGRAM_ALPHA + c1) * TRIGRAM_ALPHA + c;
                self.0[id >> 6] |= 1u64 << (id & 63);
            }
            c0 = c1;
            c1 = c;
        }
    }

    /// Add all trigrams of an already-split ASCII word (`[0-9A-Za-z_]`).
    #[inline]
    pub(crate) fn add_word_bytes(&mut self, word: &[u8]) {
        if word.len() < 3 {
            return;
        }
        let mut c0 = usize::from(FOLDED_TO_CODE[usize::from((word[0] | 0x20) & 0x7F)]);
        let mut c1 = usize::from(FOLDED_TO_CODE[usize::from((word[1] | 0x20) & 0x7F)]);
        for &b in &word[2..] {
            let c2 = usize::from(FOLDED_TO_CODE[usize::from((b | 0x20) & 0x7F)]);
            let id = (c0 * TRIGRAM_ALPHA + c1) * TRIGRAM_ALPHA + c2;
            self.0[id >> 6] |= 1u64 << (id & 63);
            c0 = c1;
            c1 = c2;
        }
    }

    /// Add all trigrams of a 1..=8-byte word packed as little-endian folded bytes (`b | 0x20`).
    #[inline]
    pub(crate) fn add_short_folded(&mut self, packed: u64, len: usize) {
        if len < 3 {
            return;
        }
        let bytes = packed.to_le_bytes();
        let limit = len.min(8);
        let mut c0 = usize::from(FOLDED_TO_CODE[usize::from(bytes[0] & 0x7F)]);
        let mut c1 = usize::from(FOLDED_TO_CODE[usize::from(bytes[1] & 0x7F)]);
        for &b in &bytes[2..limit] {
            let c2 = usize::from(FOLDED_TO_CODE[usize::from(b & 0x7F)]);
            let id = (c0 * TRIGRAM_ALPHA + c1) * TRIGRAM_ALPHA + c2;
            self.0[id >> 6] |= 1u64 << (id & 63);
            c0 = c1;
            c1 = c2;
        }
    }
}

#[inline]
fn hash_trigram(b0: u8, b1: u8, b2: u8) -> (u64, u64) {
    let key = u64::from(u32::from_le_bytes([b0, b1, b2, 0x5A]));
    let mut z = key.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    let h1 = z;
    let h2 = (z.rotate_right(32)) | 1;
    (h1, h2)
}

thread_local! {
    static FILTER_ZSTD: RefCell<Option<zstd::bulk::Compressor<'static>>> =
        const { RefCell::new(None) };
}

fn zstd_compress_fast(raw: &[u8]) -> Option<Vec<u8>> {
    FILTER_ZSTD.with(|cell| {
        let mut slot = cell.borrow_mut();
        if slot.is_none() {
            *slot = zstd::bulk::Compressor::new(1).ok();
        }
        slot.as_mut()?.compress(raw).ok()
    })
}

fn zstd_decompress_bounded(raw: &[u8], max_bytes: usize) -> Option<Vec<u8>> {
    use std::io::Read as _;
    let mut dec = zstd::stream::read::Decoder::new(raw).ok()?;
    let mut out = Vec::with_capacity(raw.len().min(max_bytes));
    let limit = u64::try_from(max_bytes.saturating_add(1)).ok()?;
    dec.by_ref().take(limit).read_to_end(&mut out).ok()?;
    if out.len() > max_bytes {
        return None;
    }
    Some(out)
}

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut chunks = input.chunks_exact(3);
    for chunk in &mut chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(B64_TABLE[((n >> 18) & 63) as usize] as char);
        out.push(B64_TABLE[((n >> 12) & 63) as usize] as char);
        out.push(B64_TABLE[((n >> 6) & 63) as usize] as char);
        out.push(B64_TABLE[(n & 63) as usize] as char);
    }
    let rem = chunks.remainder();
    match rem.len() {
        1 => {
            let n = u32::from(rem[0]) << 16;
            out.push(B64_TABLE[((n >> 18) & 63) as usize] as char);
            out.push(B64_TABLE[((n >> 12) & 63) as usize] as char);
        }
        2 => {
            let n = (u32::from(rem[0]) << 16) | (u32::from(rem[1]) << 8);
            out.push(B64_TABLE[((n >> 18) & 63) as usize] as char);
            out.push(B64_TABLE[((n >> 12) & 63) as usize] as char);
            out.push(B64_TABLE[((n >> 6) & 63) as usize] as char);
        }
        _ => {}
    }
    out
}

fn b64_val(b: u8) -> Option<u32> {
    match b {
        b'A'..=b'Z' => Some(u32::from(b - b'A')),
        b'a'..=b'z' => Some(u32::from(b - b'a' + 26)),
        b'0'..=b'9' => Some(u32::from(b - b'0' + 52)),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let bytes = input.trim_end_matches('=').as_bytes();
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let mut pos = 0usize;
    while pos + 4 <= bytes.len() {
        let v0 = b64_val(bytes[pos])?;
        let v1 = b64_val(bytes[pos + 1])?;
        let v2 = b64_val(bytes[pos + 2])?;
        let v3 = b64_val(bytes[pos + 3])?;
        let word = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        out.push(((word >> 16) & 0xFF) as u8);
        out.push(((word >> 8) & 0xFF) as u8);
        out.push((word & 0xFF) as u8);
        pos += 4;
    }
    match bytes.len() - pos {
        0 => Some(out),
        2 => {
            let v0 = b64_val(bytes[pos])?;
            let v1 = b64_val(bytes[pos + 1])?;
            let word = (v0 << 18) | (v1 << 12);
            out.push(((word >> 16) & 0xFF) as u8);
            Some(out)
        }
        3 => {
            let v0 = b64_val(bytes[pos])?;
            let v1 = b64_val(bytes[pos + 1])?;
            let v2 = b64_val(bytes[pos + 2])?;
            let word = (v0 << 18) | (v1 << 12) | (v2 << 6);
            out.push(((word >> 16) & 0xFF) as u8);
            out.push(((word >> 8) & 0xFF) as u8);
            Some(out)
        }
        _ => None,
    }
}

/// What every match of a regex has to contain.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RegexNeeds {
    /// Pieces of text of at least three bytes, compared without ASCII case.
    pub literals: Vec<String>,
    /// Hashes of whole words, see [`crate::word_index`].
    pub words: Vec<u64>,
}

impl RegexNeeds {
    /// Read the needs from the parsed regex. Anything that is not certain is left out, so an
    /// invalid or unusual pattern gives an empty result and the file is searched.
    pub fn of(pattern: &str) -> Self {
        Self::of_with_v2(pattern).0
    }

    /// Like [`Self::of`], also returning v2 word-index keys for the required whole words.
    pub(crate) fn of_with_v2(pattern: &str) -> (Self, Vec<u64>) {
        let Ok(hir) = regex_automata::util::syntax::parse(pattern) else {
            return (Self::default(), Vec::new());
        };
        let mut parts = Vec::new();
        if !push_parts(&hir, &mut parts) {
            return (Self::default(), Vec::new());
        }
        let mut out = Self::default();
        let mut words_v2 = Vec::new();
        let mut run: Vec<u8> = Vec::new();
        let mut closed_left = false;
        for part in parts.into_iter().chain([Part::Unknown]) {
            if let Part::Bytes(b) = part {
                run.extend_from_slice(&b);
                continue;
            }
            let closed_right = matches!(part, Part::Boundary);
            out.add_run(&run, closed_left, closed_right, &mut words_v2);
            run.clear();
            closed_left = closed_right;
        }
        out.literals.sort();
        out.literals.dedup();
        out.words.sort_unstable();
        out.words.dedup();
        words_v2.sort_unstable();
        words_v2.dedup();
        (out, words_v2)
    }

    fn add_run(
        &mut self,
        run: &[u8],
        closed_left: bool,
        closed_right: bool,
        words_v2: &mut Vec<u64>,
    ) {
        if run.len() >= 3
            && let Ok(text) = std::str::from_utf8(run)
        {
            self.literals.push(text.to_owned());
        }
        // A word at an open end can be a piece of a longer word, so it is left out.
        let mut words = run;
        if !closed_left {
            let cut = words.iter().take_while(|&&b| is_word_byte(b)).count();
            words = &words[cut..];
        }
        if !closed_right {
            let cut = words.iter().rev().take_while(|&&b| is_word_byte(b)).count();
            words = &words[..words.len() - cut];
        }
        for_each_word(words, |h| self.words.push(h));
        for_each_word_v2(words, |h| words_v2.push(h));
    }
}

/// A regex as a row of parts, for [`RegexNeeds`].
enum Part {
    /// These bytes, in any ASCII case.
    Bytes(Vec<u8>),
    /// The byte next to this point is not part of the word on the other side.
    Boundary,
    Unknown,
}

const MAX_REGEX_PARTS: usize = 4096;

/// `false` when the pattern is too big to look at.
fn push_parts(hir: &Hir, out: &mut Vec<Part>) -> bool {
    if out.len() >= MAX_REGEX_PARTS {
        return false;
    }
    match hir.kind() {
        HirKind::Empty => {}
        HirKind::Literal(lit) => out.push(Part::Bytes(lit.0.to_vec())),
        HirKind::Class(class) => out.push(class_part(class)),
        HirKind::Look(look) => out.push(match look {
            Look::WordAsciiNegate | Look::WordUnicodeNegate => Part::Unknown,
            _ => Part::Boundary,
        }),
        HirKind::Capture(c) => return push_parts(&c.sub, out),
        HirKind::Concat(subs) => return subs.iter().all(|s| push_parts(s, out)),
        HirKind::Repetition(r) if r.min > 0 => {
            if !push_parts(&r.sub, out) {
                return false;
            }
            if r.max != Some(1) {
                out.push(Part::Unknown);
                return push_parts(&r.sub, out);
            }
        }
        HirKind::Repetition(_) | HirKind::Alternation(_) => out.push(Part::Unknown),
    }
    true
}

fn class_part(class: &Class) -> Part {
    let ranges: Vec<(u32, u32)> = match class {
        Class::Unicode(c) => c
            .iter()
            .map(|r| (r.start().into(), r.end().into()))
            .collect(),
        Class::Bytes(c) => c
            .iter()
            .map(|r| (r.start().into(), r.end().into()))
            .collect(),
    };
    // The two cases of one letter, as in `(?i)a`.
    if let [(up, up_end), (low, low_end)] = ranges[..]
        && up == up_end
        && low == low_end
        && let (Ok(up), Ok(low)) = (u8::try_from(up), u8::try_from(low))
        && low.is_ascii_lowercase()
        && up == low.to_ascii_uppercase()
    {
        return Part::Bytes(vec![low]);
    }
    let holds_word_byte = |&(lo, hi): &(u32, u32)| {
        (lo..=hi.min(0x7F)).any(|c| u8::try_from(c).is_ok_and(is_word_byte))
    };
    if ranges.is_empty() || ranges.iter().any(holds_word_byte) {
        Part::Unknown
    } else {
        Part::Boundary
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn body_token_filter_roundtrip_and_zero_false_negatives() {
        let mut f = BodyTokenFilter::with_body_bytes_hint(4096);
        let mut seen = TrigramSet::default();
        for text in [
            &b"upstream timeout kestrel_circuit_breaker_tripped shard=42"[..],
            b"fraud_alert code=402 declined card_bin=411111",
        ] {
            seen.add_text(text);
        }
        f.insert_trigrams(&seen);

        let encoded = f.encode_metadata_value();
        let decoded = BodyTokenFilter::decode_metadata_value(&encoded).unwrap();
        assert_eq!(decoded, f);

        // Exact words, substrings inside words, and case-insensitive matches must ALWAYS return true.
        assert!(decoded.might_contain_literal("kestrel_circuit_breaker_tripped"));
        assert!(decoded.might_contain_literal("breaker"));
        assert!(decoded.might_contain_literal("CIRCUIT_BREAKER"));
        assert!(decoded.might_contain_literal("fraud_alert code="));
        assert!(decoded.might_contain_literal("declined"));
        assert!(decoded.might_contain_literal("ab")); // < 3 bytes -> conservative true

        // Absent rare words should be rejected.
        assert!(!decoded.might_contain_literal("definitely_absent_unicorn_token"));
        assert!(!decoded.might_contain_literal("nonexistent_payment_gateway"));

        // Corrupt / unknown metadata safely returns None (caller falls back to scanning).
        assert!(BodyTokenFilter::decode_metadata_value("v2:3:r:AAAA").is_none());
        assert!(BodyTokenFilter::decode_metadata_value("garbage").is_none());
    }

    #[test]
    fn regex_needs_are_certain() {
        let literals = |p: &str| RegexNeeds::of(p).literals;
        assert_eq!(literals("kestrel_tripped"), vec!["kestrel_tripped"]);
        assert_eq!(
            literals("fraud_alert code=[0-9]{3} declined"),
            vec![" declined", "fraud_alert code="]
        );
        assert_eq!(literals(" seq=([1-9]|1[0-5]) "), vec![" seq="]);
        assert_eq!(literals("timeout.*(card|db)"), vec!["timeout"]);
        assert!(literals("foo?").is_empty());
        assert!(literals("alpha|beta").is_empty());
        assert_eq!(literals("foo+bar"), vec!["foo", "obar"]);
        assert_eq!(literals("(?i)ERROR_CODE"), vec!["error_code"]);
        assert_eq!(literals("(?x)foo bar"), vec!["foobar"]);
        assert_eq!(literals(r"v1\.orders"), vec!["v1.orders"]);
        // The Kelvin sign also matches `(?i)k`, so the letter is not certain.
        assert_eq!(literals("(?i)token"), Vec::<String>::new());
        assert_eq!(RegexNeeds::of("(unclosed"), RegexNeeds::default());
        assert_eq!(
            RegexNeeds::of("((a{100}){100}){100}"),
            RegexNeeds::default()
        );
    }

    #[test]
    fn regex_words_are_whole_words_only() {
        let check = |pattern: &str, want: &str| {
            let mut words = Vec::new();
            for_each_word(want.as_bytes(), |h| words.push(h));
            words.sort_unstable();
            assert_eq!(RegexNeeds::of(pattern).words, words, "{pattern}");
        };
        check("timeout", "");
        check(r"\btimeout\b", "timeout");
        check(r"^timeout$", "timeout");
        check(r"\Btimeout\b", "");
        check("GET /api/v1/items", "api v1");
        check(r"\sretry \d+ now\b", "retry now");
        check(r"(\W|x)retry ", "");
        check(r"(?i)\bERROR\b", "error");
        check(r"\bfoo\w*\b", "");
        check(r"\bfoo\s+bar\b", "foo bar");
        check(r"\bfoo\s*bar\b", "");
        check(r"( one )+two ", "one two");
        check("caf\u{e9} x", "");
    }

    proptest::proptest! {
        #[test]
        fn a_match_always_has_what_the_regex_needs(
            pattern in r"(\\b|\^|\$|\\s|\\W|\\w|[abK1_ =.]|[ab]\+|[ab ]\*|\(a\|b1\)|\(\?i\)|\(ab \)\+|\(b\)\?){1,8}",
            texts in proptest::collection::vec("[abAB1_ =kK\u{212A}\u{e9}\n]{0,12}", 32),
        ) {
            let Ok(re) = regex_automata::meta::Regex::new(&pattern) else { return Ok(()); };
            let needs = RegexNeeds::of(&pattern);
            for text in texts.iter().filter(|t| re.is_match(t.as_str())) {
                let mut words = Vec::new();
                for_each_word(text.as_bytes(), |h| words.push(h));
                proptest::prop_assert!(needs.words.iter().all(|w| words.contains(w)), "{pattern:?} in {text:?}");
                let low = text.to_ascii_lowercase();
                for l in &needs.literals {
                    proptest::prop_assert!(low.contains(&l.to_ascii_lowercase()), "{pattern:?} in {text:?}: {l:?}");
                }
            }
        }
    }

    #[test]
    fn dense_trigram_paths_and_v2_regex_needs_match() {
        let sample = b"AZ_09 a1_Z9 kestrel_circuit_breaker_tripped 0123456789 _aB_";
        let mut via_text = TrigramSet::default();
        via_text.add_text(sample);

        let mut via_words = TrigramSet::default();
        for w in sample.split(|&b| !is_word_byte(b)) {
            if w.len() <= 8 {
                let mut buf = [0u8; 8];
                for (dst, &src) in buf.iter_mut().zip(w) {
                    *dst = src | 0x20;
                }
                via_words.add_short_folded(u64::from_le_bytes(buf), w.len());
            } else {
                via_words.add_word_bytes(w);
            }
        }
        assert_eq!(via_text.0, via_words.0);

        let mut f1 = BodyTokenFilter::with_body_bytes_hint(4096);
        let mut f2 = BodyTokenFilter::with_body_bytes_hint(4096);
        f1.insert_trigrams(&via_text);
        f2.insert_trigrams(&via_words);
        assert_eq!(f1, f2);
        assert!(f1.might_contain_literal("_ab_"));
        assert!(f1.might_contain_literal("az_09"));

        via_words.clear();
        assert!(via_words.0.iter().all(|&w| w == 0));

        let (needs, v2) = RegexNeeds::of_with_v2(r"\bGET /api/v1/items\b");
        assert_eq!(needs, RegexNeeds::of(r"\bGET /api/v1/items\b"));
        let mut expected_v2 = Vec::new();
        for_each_word_v2(b"get api v1 items", |h| expected_v2.push(h));
        expected_v2.sort_unstable();
        expected_v2.dedup();
        assert_eq!(v2, expected_v2);
    }
}
