//! Compact file-level trigram token filter for log `body` metadata and sound regex
//! required-literal extraction.
//!
//! Soundness invariant: every filter check may ONLY return `false` when it is mathematically
//! certain that no row in the file can match. Whenever a regex construct is ambiguous,
//! unsupported, or metadata is absent/corrupt, callers fall back to scanning.

use std::io::Write as _;

/// Parquet key/value metadata key storing the encoded body trigram bloom filter.
pub const BODY_TOKEN_FILTER_META_KEY: &str = "hallow.body_token_filter.v1";
/// Parquet key/value metadata key indicating all non-null `trace_id` values have exact byte length `N`.
pub const TRACE_ID_EXACT_LEN_META_KEY: &str = "hallow.trace_id_exact_len";

const FILTER_NUM_HASHES: u8 = 3;
const MIN_FILTER_BYTES: usize = 256;
const MAX_FILTER_BYTES: usize = 4096;

/// Compact ASCII-lowercased 3-byte trigram bloom filter stored in Parquet key/value metadata.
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

    /// Insert all ASCII-lowercased 3-byte trigrams from `text`.
    pub fn insert_text(&mut self, text: &str) {
        let bytes = text.as_bytes();
        if bytes.len() < 3 {
            return;
        }
        let bit_mask = (self.bits.len() * 8) - 1;
        let mut b0 = bytes[0].to_ascii_lowercase();
        let mut b1 = bytes[1].to_ascii_lowercase();
        for &raw in &bytes[2..] {
            let b2 = raw.to_ascii_lowercase();
            let (h1, h2) = hash_trigram(b0, b1, b2);
            for i in 0..u64::from(self.k) {
                let idx =
                    usize::try_from(h1.wrapping_add(i.wrapping_mul(h2))).unwrap_or(0) & bit_mask;
                self.bits[idx >> 3] |= 1u8 << (idx & 7);
            }
            b0 = b1;
            b1 = b2;
        }
    }

    /// Returns `false` ONLY if `literal` (length >= 3) is definitely NOT a substring of any
    /// indexed text; returns `true` when it may be present or `literal.len() < 3`.
    pub fn might_contain_literal(&self, literal: &str) -> bool {
        let bytes = literal.as_bytes();
        if bytes.len() < 3 || self.bits.is_empty() || !self.bits.len().is_power_of_two() {
            return true;
        }
        let bit_mask = (self.bits.len() * 8) - 1;
        let mut b0 = bytes[0].to_ascii_lowercase();
        let mut b1 = bytes[1].to_ascii_lowercase();
        for &raw in &bytes[2..] {
            let b2 = raw.to_ascii_lowercase();
            let (h1, h2) = hash_trigram(b0, b1, b2);
            for i in 0..u64::from(self.k) {
                let idx =
                    usize::try_from(h1.wrapping_add(i.wrapping_mul(h2))).unwrap_or(0) & bit_mask;
                if (self.bits[idx >> 3] & (1u8 << (idx & 7))) == 0 {
                    return false;
                }
            }
            b0 = b1;
            b1 = b2;
        }
        true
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

fn zstd_compress_fast(raw: &[u8]) -> Option<Vec<u8>> {
    let mut enc = zstd::stream::write::Encoder::new(Vec::with_capacity(raw.len()), 1).ok()?;
    enc.write_all(raw).ok()?;
    enc.finish().ok()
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

/// Extract guaranteed required literal substrings (length >= 3 bytes) that EVERY match of `pattern`
/// must contain. Returns an empty `Vec` whenever unsure or when no 3+ byte literal is guaranteed.
pub fn extract_required_literals(pattern: &str) -> Vec<String> {
    if pattern.is_empty() {
        return Vec::new();
    }
    let chars: Vec<char> = pattern.chars().collect();
    let mut parser = RegexLitParser {
        chars: &chars,
        pos: 0,
        case_insensitive: false,
    };
    let Some(res) = parser.parse_alt() else {
        return Vec::new();
    };
    if parser.pos != chars.len() {
        return Vec::new();
    }
    let mut out = res.required;
    if res.prefix.len() >= 3 {
        out.push(res.prefix);
    }
    if res.suffix.len() >= 3 {
        out.push(res.suffix);
    }
    out.sort();
    out.dedup();
    out
}

#[derive(Default)]
struct LitSummary {
    prefix: String,
    suffix: String,
    is_pure: bool,
    required: Vec<String>,
}

impl LitSummary {
    fn opaque() -> Self {
        Self::default()
    }

    fn literal(ch: char) -> Self {
        let mut s = String::new();
        s.push(ch);
        Self {
            prefix: s.clone(),
            suffix: s,
            is_pure: true,
            required: Vec::new(),
        }
    }

    fn concat(mut self, other: Self) -> Self {
        if self.is_pure && other.is_pure {
            self.prefix.push_str(&other.prefix);
            self.suffix.clone_from(&self.prefix);
            return self;
        }
        let mut required = self.required;
        required.extend(other.required);
        if self.is_pure {
            let mut prefix = self.prefix;
            prefix.push_str(&other.prefix);
            return Self {
                prefix,
                suffix: other.suffix,
                is_pure: false,
                required,
            };
        }
        if other.is_pure {
            let mut suffix = self.suffix;
            suffix.push_str(&other.suffix);
            return Self {
                prefix: self.prefix,
                suffix,
                is_pure: false,
                required,
            };
        }
        let mut mid = self.suffix;
        mid.push_str(&other.prefix);
        if mid.len() >= 3 {
            required.push(mid);
        }
        Self {
            prefix: self.prefix,
            suffix: other.suffix,
            is_pure: false,
            required,
        }
    }
}

struct RegexLitParser<'a> {
    chars: &'a [char],
    pos: usize,
    case_insensitive: bool,
}

impl RegexLitParser<'_> {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn parse_alt(&mut self) -> Option<LitSummary> {
        let first = self.parse_concat()?;
        let mut has_alt = false;
        while self.peek() == Some('|') {
            self.pos += 1;
            has_alt = true;
            let _ = self.parse_concat()?;
        }
        if has_alt {
            // Conservative on alternation: unless we intersect branches, do not emit literals.
            Some(LitSummary::opaque())
        } else {
            Some(first)
        }
    }

    fn parse_concat(&mut self) -> Option<LitSummary> {
        let mut acc: Option<LitSummary> = None;
        while let Some(ch) = self.peek() {
            if ch == '|' || ch == ')' {
                break;
            }
            let item = self.parse_quantified()?;
            acc = Some(match acc {
                Some(prev) => prev.concat(item),
                None => item,
            });
        }
        Some(acc.unwrap_or_else(|| LitSummary {
            prefix: String::new(),
            suffix: String::new(),
            is_pure: true,
            required: Vec::new(),
        }))
    }

    fn parse_quantified(&mut self) -> Option<LitSummary> {
        let atom = self.parse_atom()?;
        let mut min_rep = 1usize;
        let mut max_rep: Option<usize> = Some(1);
        match self.peek() {
            Some('*') => {
                self.pos += 1;
                min_rep = 0;
                max_rep = None;
            }
            Some('?') => {
                self.pos += 1;
                min_rep = 0;
                max_rep = Some(1);
            }
            Some('+') => {
                self.pos += 1;
                min_rep = 1;
                max_rep = None;
            }
            Some('{') => {
                if let Some((lo, hi)) = self.try_parse_brace_quantifier() {
                    min_rep = lo;
                    max_rep = hi;
                }
            }
            _ => {}
        }
        // Optional non-greedy `?` modifier after quantifier
        if (min_rep != 1 || max_rep != Some(1)) && self.peek() == Some('?') {
            self.pos += 1;
        }
        if min_rep == 0 {
            return Some(LitSummary::opaque());
        }
        if min_rep == 1 && max_rep == Some(1) {
            return Some(atom);
        }
        // min_rep >= 1 and possibly repeated >1 times:
        // The first occurrence still guarantees `atom.prefix` at the start and the last
        // occurrence guarantees `atom.suffix` at the end, plus all `atom.required`.
        let mut required = atom.required;
        if atom.is_pure && atom.prefix.len() >= 3 {
            required.push(atom.prefix.clone());
        }
        Some(LitSummary {
            prefix: atom.prefix,
            suffix: atom.suffix,
            is_pure: false,
            required,
        })
    }

    fn try_parse_brace_quantifier(&mut self) -> Option<(usize, Option<usize>)> {
        let save = self.pos;
        if self.peek() != Some('{') {
            return None;
        }
        self.pos += 1;
        let lo_start = self.pos;
        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.pos += 1;
        }
        if self.pos == lo_start {
            self.pos = save;
            return None;
        }
        let lo_str: String = self.chars[lo_start..self.pos].iter().collect();
        let Ok(lo) = lo_str.parse::<usize>() else {
            self.pos = save;
            return None;
        };
        match self.peek() {
            Some('}') => {
                self.pos += 1;
                Some((lo, Some(lo)))
            }
            Some(',') => {
                self.pos += 1;
                if self.peek() == Some('}') {
                    self.pos += 1;
                    return Some((lo, None));
                }
                let hi_start = self.pos;
                while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                    self.pos += 1;
                }
                if self.peek() != Some('}') || self.pos == hi_start {
                    self.pos = save;
                    return None;
                }
                let hi_str: String = self.chars[hi_start..self.pos].iter().collect();
                let Ok(hi) = hi_str.parse::<usize>() else {
                    self.pos = save;
                    return None;
                };
                self.pos += 1;
                Some((lo, Some(hi)))
            }
            _ => {
                self.pos = save;
                None
            }
        }
    }

    fn parse_atom(&mut self) -> Option<LitSummary> {
        let ch = self.peek()?;
        match ch {
            '(' => self.parse_group(),
            '[' => {
                self.skip_char_class()?;
                Some(LitSummary::opaque())
            }
            '\\' => self.parse_escape(),
            '.' | '^' | '$' => {
                self.pos += 1;
                Some(LitSummary::opaque())
            }
            '*' | '+' | '?' => None,
            _ => {
                self.pos += 1;
                if self.case_insensitive && !ch.is_ascii() {
                    Some(LitSummary::opaque())
                } else {
                    Some(LitSummary::literal(ch))
                }
            }
        }
    }

    fn parse_group(&mut self) -> Option<LitSummary> {
        self.pos += 1; // consume '('
        let saved_ci = self.case_insensitive;
        if self.peek() == Some('?') {
            self.pos += 1;
            match self.peek() {
                Some(':') => {
                    self.pos += 1;
                }
                Some('i' | 'm' | 's' | 'U' | 'u' | 'R' | '-') => {
                    let mut neg = false;
                    while let Some(fc) = self.peek() {
                        match fc {
                            '-' => {
                                neg = true;
                                self.pos += 1;
                            }
                            'i' => {
                                self.case_insensitive = !neg;
                                self.pos += 1;
                            }
                            'm' | 's' | 'U' | 'u' | 'R' => {
                                self.pos += 1;
                            }
                            ':' => {
                                self.pos += 1;
                                let inner = self.parse_alt()?;
                                if self.peek() != Some(')') {
                                    return None;
                                }
                                self.pos += 1;
                                self.case_insensitive = saved_ci;
                                return Some(inner);
                            }
                            ')' => {
                                // Standalone inline flag like `(?i)` applies to the rest of enclosing group.
                                self.pos += 1;
                                return Some(LitSummary {
                                    prefix: String::new(),
                                    suffix: String::new(),
                                    is_pure: true,
                                    required: Vec::new(),
                                });
                            }
                            // Bail out conservatively on `(?x)` (whitespace-ignoring) or unknown flags.
                            _ => return None,
                        }
                    }
                    return None;
                }
                _ => return None,
            }
        }
        let inner = self.parse_alt()?;
        if self.peek() != Some(')') {
            return None;
        }
        self.pos += 1;
        self.case_insensitive = saved_ci;
        Some(inner)
    }

    fn skip_char_class(&mut self) -> Option<()> {
        self.pos += 1; // consume '['
        let mut depth = 1usize;
        if self.peek() == Some('^') {
            self.pos += 1;
        }
        if self.peek() == Some(']') {
            self.pos += 1;
        }
        while let Some(ch) = self.peek() {
            match ch {
                '\\' => {
                    self.pos += 2;
                    if self.pos > self.chars.len() {
                        return None;
                    }
                }
                '[' => {
                    self.pos += 1;
                    if self.peek() == Some(':') {
                        // POSIX class `[:alpha:]`
                        self.pos += 1;
                        while let Some(pc) = self.peek() {
                            self.pos += 1;
                            if pc == ':' && self.peek() == Some(']') {
                                self.pos += 1;
                                break;
                            }
                        }
                    } else {
                        depth += 1;
                    }
                }
                ']' => {
                    self.pos += 1;
                    depth -= 1;
                    if depth == 0 {
                        return Some(());
                    }
                }
                _ => self.pos += 1,
            }
        }
        None
    }

    fn parse_escape(&mut self) -> Option<LitSummary> {
        self.pos += 1; // consume '\'
        let ch = self.peek()?;
        self.pos += 1;
        match ch {
            'n' => Some(LitSummary::literal('\n')),
            'r' => Some(LitSummary::literal('\r')),
            't' => Some(LitSummary::literal('\t')),
            'd' | 'D' | 'w' | 'W' | 's' | 'S' | 'b' | 'B' | 'A' | 'z' | '0'..='9' => {
                Some(LitSummary::opaque())
            }
            'p' | 'P' => {
                if self.peek() == Some('{') {
                    while let Some(c) = self.peek() {
                        self.pos += 1;
                        if c == '}' {
                            break;
                        }
                    }
                }
                Some(LitSummary::opaque())
            }
            'x' | 'u' | 'U' => {
                // Bail out conservatively on hex/unicode escapes.
                None
            }
            c if c.is_ascii_punctuation() || c == ' ' => Some(LitSummary::literal(c)),
            _ => None,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn body_token_filter_roundtrip_and_zero_false_negatives() {
        let mut f = BodyTokenFilter::with_body_bytes_hint(4096);
        f.insert_text("upstream timeout kestrel_circuit_breaker_tripped shard=42");
        f.insert_text("fraud_alert code=402 declined card_bin=411111");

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
    fn regex_required_literal_extraction_soundness() {
        assert_eq!(
            extract_required_literals("kestrel_circuit_breaker_tripped"),
            vec!["kestrel_circuit_breaker_tripped"]
        );
        assert_eq!(
            extract_required_literals("fraud_alert code=[0-9]{3} declined"),
            vec![" declined", "fraud_alert code="]
        );
        assert_eq!(
            extract_required_literals(" seq=([1-9]|1[0-5]) "),
            vec![" seq="]
        );
        assert_eq!(
            extract_required_literals("timeout.*(card|db)"),
            vec!["timeout"]
        );
        // Optional trailing char: "foo?" only guarantees "fo" (< 3 bytes -> empty).
        assert!(extract_required_literals("foo?").is_empty());
        // Top-level alternation: empty (conservative).
        assert!(extract_required_literals("alpha|beta").is_empty());
        // `foo+bar` guarantees "foo" and "obar".
        assert_eq!(extract_required_literals("foo+bar"), vec!["foo", "obar"]);
        // Inline `(?i)` with ASCII literal is safe (trigrams are ASCII-lowercased).
        assert_eq!(
            extract_required_literals("(?i)ERROR_CODE"),
            vec!["ERROR_CODE"]
        );
        // Whitespace-ignoring `(?x)` bails out safely.
        assert!(extract_required_literals("(?x)foo bar").is_empty());
        // Escaped punctuation literals.
        assert_eq!(extract_required_literals(r"v1\.orders"), vec!["v1.orders"]);
    }
}
