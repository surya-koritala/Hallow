//! Single-pass multi-pattern PII & compliance redaction engine (`#![forbid(unsafe_code)]`).
//!
//! Compiles all enabled built-in compliance detectors (SSN, Luhn-verified credit cards,
//! emails, JWTs, AWS/GCP/GitHub secrets, optional IPv4/phone) plus custom regex rules into
//! deterministic linear-time `regex-automata` regexes, one per rule. Built-in rules only look at
//! the parts of the text that can hold a match, which one SIMD pass over the text finds.
//!
//! Supported compliance actions:
//! - `Mask`: static token or format-preserving last-N masking (e.g. `***-**-6789`)
//! - `Sha256Hash`: keyed/salted hardware-accelerated SHA-256 deterministic join token
//! - `Ff1Encrypt`: NIST SP 800-38G FF1 Format-Preserving Encryption over AES-128/256
//!   preserving exact length and punctuation (e.g. `4111-1111-1111-1111` -> `7839-4021-...`)
//! - `DropField`: tombstone-deletes the entire offending field on [`EventTape`]
//!
//! On clean telemetry (no PII matches), returns `Cow::Borrowed` with **zero heap allocations**.

use crate::byte_marks::{Wanted, find_starts};
use crate::destinations::fields::{
    RESOURCE_ATTRIBUTES, SCOPE_ATTRIBUTES, Value, for_each_attribute, for_each_resource_field,
    is_number, next_field, value_text,
};
use crate::direct_path::is_plain_json_text;
use crate::pipeline::text_regex;
use crate::tape::{ByteRange, EventTape, FieldValue, MAX_KEY_BYTES, fmt_i64_buf};
use crate::wire::{append_len_field, read_len_delimited, read_tag, read_varint, skip_field};
use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};
use aes::{Aes128, Aes256};
use memchr::{memchr, memchr_iter, memchr2, memrchr};
use regex_automata::Input;
use regex_automata::meta::{Cache as MetaCache, Regex as MetaRegex};
use ring::digest;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::fmt::{self, Write as _};
use std::ops::Range;
use std::sync::atomic::{AtomicU64, Ordering};
use wide::u8x16;

/// Compliance action applied when a PII pattern matches.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PiiAction {
    #[default]
    Mask,
    Sha256Hash,
    Ff1Encrypt,
    DropField,
}

/// Custom user-defined regex redaction rule.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomPiiRule {
    pub name: String,
    pub pattern: String,
    #[serde(default)]
    pub action: PiiAction,
    #[serde(default)]
    pub replacement: String,
    #[serde(default)]
    pub keep_last: usize,
}

/// Declarative `[pii]` configuration block (live-reloadable).
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PiiConfig {
    pub enabled: bool,
    pub default_action: PiiAction,
    pub detect_ssn: bool,
    pub detect_credit_card: bool,
    pub detect_email: bool,
    pub detect_jwt: bool,
    pub detect_aws_key: bool,
    pub detect_gcp_key: bool,
    pub detect_github_token: bool,
    pub detect_ipv4: bool,
    pub detect_phone: bool,
    /// Number of trailing characters preserved in `Mask` mode (e.g. `4` -> `***-**-6789`).
    pub mask_keep_last: usize,
    /// Hex characters emitted by `Sha256Hash` (`8..=64`, default `16`).
    pub hash_hex_len: usize,
    /// Optional salt mixed into `Sha256Hash` (prefer `hash_salt_env` in production).
    pub hash_salt: String,
    /// Optional environment variable name supplying `Sha256Hash` salt.
    pub hash_salt_env: String,
    /// Optional 32-hex (AES-128) or 64-hex (AES-256) key for NIST SP 800-38G FF1 encryption.
    pub ff1_key_hex: String,
    /// Optional environment variable name supplying the FF1 hex key.
    pub ff1_key_env: String,
    /// Optional FF1 tweak bytes (domain separation per tenant/field).
    pub ff1_tweak: String,
    /// Field keys skipped during event redaction (e.g. `trace_id`, `span_id`).
    pub skip_fields: Vec<String>,
    /// Additional user-defined regex rules, which come after the built-in ones.
    pub custom_rules: Vec<CustomPiiRule>,
}

impl Default for PiiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            default_action: PiiAction::Mask,
            detect_ssn: true,
            detect_credit_card: true,
            detect_email: true,
            detect_jwt: true,
            detect_aws_key: true,
            detect_gcp_key: true,
            detect_github_token: true,
            detect_ipv4: false,
            detect_phone: false,
            mask_keep_last: 0,
            hash_hex_len: 16,
            hash_salt: String::new(),
            hash_salt_env: String::new(),
            ff1_key_hex: String::new(),
            ff1_key_env: String::new(),
            ff1_tweak: "hallow-ff1".to_owned(),
            skip_fields: vec!["trace_id".to_owned(), "span_id".to_owned()],
            custom_rules: Vec::new(),
        }
    }
}

impl PiiConfig {
    /// Resolve `hash_salt` (`hash_salt_env` takes precedence over literal `hash_salt`).
    pub fn resolve_hash_salt(&self) -> String {
        let env_name = self.hash_salt_env.trim();
        if !env_name.is_empty()
            && let Ok(val) = std::env::var(env_name)
            && !val.is_empty()
        {
            return val;
        }
        self.hash_salt.clone()
    }

    /// Resolve FF1 hex key (`ff1_key_env` takes precedence over literal `ff1_key_hex`).
    pub fn resolve_ff1_key_hex(&self) -> String {
        let env_name = self.ff1_key_env.trim();
        if !env_name.is_empty()
            && let Ok(val) = std::env::var(env_name)
            && !val.trim().is_empty()
        {
            return val.trim().to_owned();
        }
        self.ff1_key_hex.trim().to_owned()
    }
}

/// Errors encountered while compiling a [`PiiFirewall`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PiiError {
    InvalidRegex { rule: String, message: String },
    InvalidFf1Key(String),
}

impl fmt::Display for PiiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRegex { rule, message } => {
                write!(f, "invalid PII regex for rule '{rule}': {message}")
            }
            Self::InvalidFf1Key(msg) => write!(f, "invalid FF1 encryption key: {msg}"),
        }
    }
}

impl std::error::Error for PiiError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum PiiKind {
    Email = 0,
    CreditCard = 1,
    Ssn = 2,
    Jwt = 3,
    AwsKey = 4,
    GcpKey = 5,
    GithubToken = 6,
    Ipv4 = 7,
    Phone = 8,
    Custom = 9,
}

impl PiiKind {
    const COUNT: usize = 10;
}

/// Count of hidden personal values, broken down by detector kind.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PiiByKind {
    pub email: u64,
    pub credit_card: u64,
    pub ssn: u64,
    pub jwt: u64,
    pub aws_key: u64,
    pub gcp_key: u64,
    pub github_token: u64,
    pub ipv4: u64,
    pub phone: u64,
    pub custom: u64,
}

impl PiiByKind {
    /// Add another breakdown to this one, saturating at `u64::MAX`.
    #[must_use]
    pub const fn saturating_add(self, other: Self) -> Self {
        Self {
            email: self.email.saturating_add(other.email),
            credit_card: self.credit_card.saturating_add(other.credit_card),
            ssn: self.ssn.saturating_add(other.ssn),
            jwt: self.jwt.saturating_add(other.jwt),
            aws_key: self.aws_key.saturating_add(other.aws_key),
            gcp_key: self.gcp_key.saturating_add(other.gcp_key),
            github_token: self.github_token.saturating_add(other.github_token),
            ipv4: self.ipv4.saturating_add(other.ipv4),
            phone: self.phone.saturating_add(other.phone),
            custom: self.custom.saturating_add(other.custom),
        }
    }

    /// Render as a compact JSON object.
    #[must_use]
    pub fn to_json(self) -> String {
        format!(
            "{{\"email\":{},\"credit_card\":{},\"ssn\":{},\"jwt\":{},\"aws_key\":{},\"gcp_key\":{},\"github_token\":{},\"ipv4\":{},\"phone\":{},\"custom\":{}}}",
            self.email,
            self.credit_card,
            self.ssn,
            self.jwt,
            self.aws_key,
            self.gcp_key,
            self.github_token,
            self.ipv4,
            self.phone,
            self.custom,
        )
    }
}

/// Lock-free runtime counters published by `/metrics`.
#[derive(Debug, Default)]
pub struct PiiMetrics {
    pub events_scanned: AtomicU64,
    pub fields_scanned: AtomicU64,
    pub redactions_total: AtomicU64,
    pub fields_dropped: AtomicU64,
    pub depth_limit_redactions: AtomicU64,
    by_kind: [AtomicU64; PiiKind::COUNT],
}

impl PiiMetrics {
    /// Snapshot of hidden personal values by kind.
    #[must_use]
    pub fn by_kind(&self) -> PiiByKind {
        let load = |kind: PiiKind| self.by_kind[kind as usize].load(Ordering::Relaxed);
        PiiByKind {
            email: load(PiiKind::Email),
            credit_card: load(PiiKind::CreditCard),
            ssn: load(PiiKind::Ssn),
            jwt: load(PiiKind::Jwt),
            aws_key: load(PiiKind::AwsKey),
            gcp_key: load(PiiKind::GcpKey),
            github_token: load(PiiKind::GithubToken),
            ipv4: load(PiiKind::Ipv4),
            phone: load(PiiKind::Phone),
            custom: load(PiiKind::Custom),
        }
    }

    /// Render PII firewall metrics in Prometheus text exposition format.
    pub fn render_prometheus(&self, out: &mut String) {
        let _ = writeln!(
            out,
            "hallow_pii_events_scanned_total {}",
            self.events_scanned.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "hallow_pii_fields_scanned_total {}",
            self.fields_scanned.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "hallow_pii_redactions_total {}",
            self.redactions_total.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "hallow_pii_fields_dropped_total {}",
            self.fields_dropped.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "hallow_pii_depth_limit_redactions_total {}",
            self.depth_limit_redactions.load(Ordering::Relaxed)
        );
    }
}

/// Maximum recursive OTLP `AnyValue` container nesting depth (`ArrayValue` / `KeyValueList`)
/// traversed before replacing/dropping the over-deep subtree (never copied unmasked).
const MAX_OTLP_REDACT_DEPTH: u8 = 32;
const DEPTH_LIMIT_REDACTED: &[u8] = b"[REDACTED:DEPTH_LIMIT]";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PostValidator {
    None,
    Ssn,
    CreditCardLuhn,
}

#[derive(Debug, Clone)]
struct CompiledRule {
    name: String,
    kind: PiiKind,
    action: PiiAction,
    replacement: Vec<u8>,
    keep_last: usize,
    validator: PostValidator,
    /// What replaces a match is always plain text that JSON does not have to escape.
    plain: bool,
}

impl CompiledRule {
    fn new(
        name: &str,
        kind: PiiKind,
        action: PiiAction,
        replacement: &[u8],
        keep_last: usize,
        validator: PostValidator,
    ) -> Self {
        Self {
            name: name.to_owned(),
            kind,
            action,
            replacement: replacement.to_vec(),
            keep_last,
            validator,
            plain: match action {
                PiiAction::Mask => keep_last == 0 && is_plain_json_text(replacement),
                PiiAction::Sha256Hash => true,
                PiiAction::Ff1Encrypt | PiiAction::DropField => false,
            },
        }
    }
}

/// Per-shard reusable scratchpad & regex caches for lock-free, zero-allocation scanning.
pub struct PiiCache {
    pub scratch: Vec<u8>,
    scan: Scan,
    tally: PiiTally,
    clean: CleanTexts,
}

impl PiiCache {
    /// Do something that masks without counting it, because the same is masked and counted again.
    pub(crate) fn uncounted<T>(&mut self, mask: impl FnOnce(&mut Self) -> T) -> T {
        let tally = std::mem::take(&mut self.tally);
        let masked = mask(self);
        self.tally = tally;
        masked
    }

    /// Count a log body already known to have no matches (for example via byte marks).
    #[inline]
    pub(crate) fn count_clean_body(&mut self, input: &[u8]) {
        self.tally.events += 1;
        self.tally.fields += u64::from(!input.is_empty());
    }

    /// Add batched counts from the direct fast path (which only runs in email-only mode).
    #[inline]
    pub(crate) fn add_fast_counts(&mut self, events: u64, fields: u64, redactions: u64) {
        self.tally.events += events;
        self.tally.fields += fields;
        self.tally.redactions += redactions;
        self.tally.by_kind[PiiKind::Email as usize] += redactions;
    }

    /// Count clean fields that skipped full regex scanning (e.g. cached headers or clean body subslices).
    #[inline]
    pub(crate) fn add_scanned_fields(&mut self, fields: u64) {
        self.tally.fields += fields;
    }

    /// Drop oversized scratch allocations before returning a session to the pool.
    pub(crate) fn trim(&mut self) {
        self.tally = PiiTally::default();
        self.clean = CleanTexts::default();
        self.scratch.clear();
        if self.scratch.capacity() > 64 * 1024 {
            self.scratch = Vec::with_capacity(512);
        }
        self.scan.windows.clear();
        if self.scan.windows.capacity() > 1024 {
            self.scan.windows = Vec::with_capacity(16);
        }
        self.scan.body_windows.clear();
        if self.scan.body_windows.capacity() > 1024 {
            self.scan.body_windows = Vec::with_capacity(16);
        }
        self.scan.single_email_match = None;
    }
}

/// Short texts that had nothing to mask. The same hosts and names come with most logs.
#[derive(Default)]
struct CleanTexts(Vec<[u8; Self::SLOT]>);

impl CleanTexts {
    /// A text and, at the end, its length.
    const SLOT: usize = 32;
    const SLOTS: usize = 256;

    /// The place for a text, and the text as it would be there. `None` for long texts.
    #[inline]
    fn slot(text: &[u8]) -> Option<(usize, [u8; Self::SLOT])> {
        let mut slot = [0; Self::SLOT];
        slot.get_mut(..text.len())
            .filter(|part| part.len() < Self::SLOT)?
            .copy_from_slice(text);
        slot[Self::SLOT - 1] = u8::try_from(text.len()).ok()?;
        let (words, _) = slot.as_chunks::<8>();
        let hash = words.iter().fold(0u64, |hash, word| {
            (hash.rotate_left(23) ^ u64::from_le_bytes(*word)).wrapping_mul(0x9E37_79B9_7F4A_7C15)
        });
        Some(((hash >> 56) as usize, slot))
    }

    #[inline]
    fn has(&self, text: &[u8]) -> bool {
        Self::slot(text).is_some_and(|(at, slot)| self.0.get(at) == Some(&slot))
    }

    fn add(&mut self, text: &[u8]) {
        if let Some((at, slot)) = Self::slot(text) {
            self.0.resize(Self::SLOTS, [0; Self::SLOT]);
            self.0[at] = slot;
        }
    }
}

/// What looking for matches in one text needs.
#[derive(Default)]
struct Scan {
    /// One for each rule. When empty, each regex takes one from its own shared pool.
    caches: Vec<Option<MetaCache>>,
    windows: Vec<Window>,
    /// Trigger windows collected from the raw event body so clean body-subslice fields can skip scanning.
    body_windows: Vec<Window>,
    /// Exact `(start, end)` match in `orig_body` when email-only body redaction found one `@` window and one match.
    single_email_match: Option<(usize, usize)>,
    /// The next match of each rule.
    next: Vec<Next>,
}

#[derive(Debug, Clone, Copy)]
struct Next {
    /// `usize::MAX` when there is none.
    start: usize,
    end: usize,
    /// Where in the list of windows the rule is.
    window: usize,
}

/// Counts kept by one worker and added to [`PiiMetrics`] once per batch, because updating the
/// shared counters for every log makes the cores wait for each other.
#[derive(Debug, Clone, Copy, Default)]
struct PiiTally {
    events: u64,
    fields: u64,
    redactions: u64,
    dropped: u64,
    by_kind: [u64; PiiKind::COUNT],
}

impl PiiTally {
    fn count(&mut self, res: &RedactOutcome<'_>) {
        match res {
            RedactOutcome::Clean(_) => {}
            RedactOutcome::Redacted { matches } => self.redactions += *matches as u64,
            RedactOutcome::DropField => {
                self.redactions += 1;
                self.dropped += 1;
            }
        }
    }
}

/// Where masked text is written: a plain buffer, or straight into the record being encoded.
pub(crate) trait MaskOut {
    /// Called once, before the first kept or masked part.
    fn begin(&mut self);
    /// Undo everything written since `begin`, when a fast pass must fall back to full matching.
    fn rewind(&mut self);
    fn keep(&mut self, input: &[u8], part: Range<usize>);
    /// `plain` says that `write` only adds text that JSON does not have to escape.
    fn mask(&mut self, plain: bool, write: impl FnOnce(&mut Vec<u8>));
    /// Position of the first `@` or `%` in `input[from..]`.
    #[inline]
    fn find_email_mark(&self, input: &[u8], from: usize) -> Option<usize> {
        memchr2(b'@', b'%', &input[from..]).map(|at| from + at)
    }
    /// Whether `input` may contain an e-mail address with `%40` in place of its `@`.
    #[inline]
    fn has_web_email(&self, input: &[u8]) -> bool {
        has_web_email(input)
    }
}

impl MaskOut for Vec<u8> {
    fn begin(&mut self) {
        self.clear();
    }
    fn rewind(&mut self) {
        self.clear();
    }
    fn keep(&mut self, input: &[u8], part: Range<usize>) {
        self.extend_from_slice(&input[part]);
    }
    fn mask(&mut self, _plain: bool, write: impl FnOnce(&mut Vec<u8>)) {
        write(self);
    }
}

impl fmt::Debug for PiiCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PiiCache")
            .field("scratch_cap", &self.scratch.capacity())
            .field("windows_cap", &self.scan.windows.capacity())
            .field("tally", &self.tally)
            .finish_non_exhaustive()
    }
}

/// A part of the input that may hold personal data, and which triggers were found in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Window {
    start: usize,
    end: usize,
    triggers: u16,
    /// `start` is right after a JSON escape.
    after_escape: bool,
}

// In the order of the built-in rules.
const TRIG_SSN: u16 = 1 << 0;
const TRIG_CC: u16 = 1 << 1;
const TRIG_JWT: u16 = 1 << 2;
const TRIG_AWS: u16 = 1 << 3;
const TRIG_GCP: u16 = 1 << 4;
const TRIG_GH: u16 = 1 << 5;
const TRIG_EMAIL: u16 = 1 << 6;
const TRIG_IPV4: u16 = 1 << 7;
const TRIG_PHONE: u16 = 1 << 8;
/// An e-mail address in a web address, where its `@` is `%40`.
const TRIG_WEB_EMAIL: u16 = 1 << 9;

/// The bytes that show where a match of a built-in rule can be.
#[derive(Debug, Clone)]
struct Triggers {
    /// Those of the rules that are on.
    on: u16,
    byte_bits: Box<[u16; 256]>,
    wanted: Wanted,
}

impl Triggers {
    fn new(cfg: &PiiConfig) -> Self {
        let on = [
            (cfg.detect_ssn, TRIG_SSN),
            (cfg.detect_credit_card, TRIG_CC),
            (cfg.detect_jwt, TRIG_JWT),
            (cfg.detect_aws_key, TRIG_AWS),
            (cfg.detect_gcp_key, TRIG_GCP),
            (cfg.detect_github_token, TRIG_GH),
            (cfg.detect_email, TRIG_EMAIL),
            (cfg.detect_ipv4, TRIG_IPV4),
            (cfg.detect_phone, TRIG_PHONE),
            (cfg.detect_email, TRIG_WEB_EMAIL),
        ]
        .iter()
        .filter(|(on, _)| cfg.enabled && *on)
        .fold(0, |all, (_, trigger)| all | trigger);

        let mut byte_bits = Box::new([0u16; 256]);
        for (trigger, bytes) in [
            (TRIG_SSN, &b"-"[..]),
            (TRIG_CC, b"3456\\"),
            (TRIG_JWT, b"J"),
            (TRIG_AWS, b"A"),
            (TRIG_GCP, b"z"),
            (TRIG_GH, b"_"),
            (TRIG_EMAIL, b"@"),
            (TRIG_IPV4, b"."),
            (TRIG_PHONE, b"0123456789"),
            (TRIG_WEB_EMAIL, b"%"),
        ] {
            for &byte in bytes {
                byte_bits[usize::from(byte)] |= trigger & on;
            }
        }
        let wanted = |trigger: u16| if on & trigger == 0 { 0 } else { u64::MAX };
        Self {
            on,
            byte_bits,
            wanted: Wanted {
                card: wanted(TRIG_CC),
                ssn: wanted(TRIG_SSN),
                github: wanted(TRIG_GH),
                ip: wanted(TRIG_IPV4),
                phone: wanted(TRIG_PHONE),
            },
        }
    }
}

/// How to find the matches of one rule.
#[derive(Debug, Clone)]
struct Finder {
    /// 0 for custom rules, whose matches can be anywhere in the text.
    trigger: u16,
    /// `None` for e-mail addresses, which [`next_email`] finds.
    regex: Option<MetaRegex>,
}

impl Finder {
    fn new(trigger: u16, pattern: &str, rule: &str) -> Result<Self, PiiError> {
        let regex = if trigger == TRIG_EMAIL {
            None
        } else {
            let regex = text_regex(pattern).map_err(|message| PiiError::InvalidRegex {
                rule: rule.to_owned(),
                message,
            })?;
            Some(regex)
        };
        Ok(Self { trigger, regex })
    }

    /// The first match in `window` that starts at `from` or later.
    #[inline]
    fn find(
        &self,
        input: &[u8],
        from: usize,
        window: Window,
        cache: Option<&mut MetaCache>,
    ) -> Option<(usize, usize)> {
        let part = from.max(window.start)..window.end;
        let Some(regex) = &self.regex else {
            return next_email(input, from, part);
        };
        // (the letter that ends an escape would look like the start of the word)
        let hidden = if window.after_escape { window.start } else { 0 };
        let part = Input::new(&input[hidden..]).span(part.start - hidden..part.end - hidden);
        let found = match cache {
            Some(cache) => regex.search_with(cache, &part),
            None => regex.find(part),
        };
        found.map(|m| (m.start() + hidden, m.end() + hidden))
    }

    /// The first match that starts at `from` or later, going on in the window that `next` is at.
    #[inline]
    fn find_next(
        &self,
        input: &[u8],
        from: usize,
        windows: &[Window],
        next: &mut Next,
        mut cache: Option<&mut MetaCache>,
    ) {
        let mut found = None;
        if self.trigger == 0 {
            let all = Window {
                start: 0,
                end: input.len(),
                triggers: 0,
                after_escape: false,
            };
            found = self.find(input, from, all, cache);
        } else {
            while let Some(&window) = windows.get(next.window) {
                if window.triggers & self.trigger != 0 && from < window.end {
                    found = self.find(input, from, window, cache.as_deref_mut());
                    if found.is_some() {
                        break;
                    }
                }
                next.window += 1;
            }
        }
        (next.start, next.end) = found.unwrap_or((usize::MAX, usize::MAX));
    }
}

/// Outcome of scanning one byte slice through [`PiiFirewall`].
#[derive(Debug, PartialEq, Eq)]
pub enum RedactOutcome<'a> {
    /// No PII matched: zero-copy, zero-allocation borrowed pass-through.
    Clean(Cow<'a, [u8]>),
    /// One or more PII spans were redacted into the output buffer.
    Redacted { matches: usize },
    /// A `DropField` rule matched: caller should tombstone the entire field.
    DropField,
}

/// Precomputed classification of `skip_fields` so common configs avoid per-field slice scans.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SkipFieldsMode {
    None,
    TraceSpan { trace: bool, span: bool },
    Custom,
}

/// Outcome of direct-path body redaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirectBodyMask {
    Clean,
    Redacted,
    DropField,
}

/// Outcome of direct-path single-field redaction into `PiiCache::scratch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirectFieldMask {
    Clean,
    Redacted,
    DropField,
}

/// Compiled single-pass multi-pattern PII redaction firewall.
pub struct PiiFirewall {
    enabled: bool,
    triggers: Triggers,
    rules: Vec<CompiledRule>,
    /// One for each rule.
    finders: Vec<Finder>,
    hash_salt: Vec<u8>,
    hash_hex_len: usize,
    ff1: Option<Ff1Cipher>,
    skip_fields: Vec<Vec<u8>>,
    skip_mode: SkipFieldsMode,
    metrics: PiiMetrics,
}

impl fmt::Debug for PiiFirewall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PiiFirewall")
            .field("enabled", &self.enabled)
            .field("rule_count", &self.rules.len())
            .field("has_ff1", &self.ff1.is_some())
            .finish_non_exhaustive()
    }
}

/// The `int_value` of an OTLP `AnyValue`.
#[inline]
fn whole_number(value: &[u8]) -> Option<i64> {
    let mut at = 0;
    let is_whole = matches!(read_tag(value, &mut at), Ok((3, 0)));
    let number = is_whole.then(|| read_varint(value, &mut at))?.ok()?;
    Some(number.cast_signed())
}

fn own(text: Option<Cow<'_, [u8]>>) -> Option<Cow<'static, [u8]>> {
    text.map(|text| Cow::Owned(text.into_owned()))
}

/// Whether `masked` is the same JSON as `before` with other texts in it. Where a name or a number was
/// masked, it is not, and is a text then, as in [`PiiFirewall::mask_any`].
fn only_texts_differ(before: &[u8], masked: &[u8]) -> bool {
    use serde_json::Value;
    fn is_like(one: &Value, other: &Value) -> bool {
        match (one, other) {
            (Value::String(_), Value::String(_)) => true,
            (Value::Array(one), Value::Array(other)) => {
                one.len() == other.len() && one.iter().zip(other).all(|(a, b)| is_like(a, b))
            }
            (Value::Object(one), Value::Object(other)) => {
                one.len() == other.len()
                    && one
                        .iter()
                        .all(|(name, a)| other.get(name).is_some_and(|b| is_like(a, b)))
            }
            _ => one == other,
        }
    }
    let [before, masked] = [before, masked].map(serde_json::from_slice::<Value>);
    matches!((before, masked), (Ok(before), Ok(masked)) if is_like(&before, &masked))
}

impl PiiFirewall {
    /// Compile all enabled built-in and custom patterns.
    ///
    /// # Errors
    /// Returns [`PiiError`] if any regex fails to compile or FF1 encryption is configured
    /// without a valid 128-bit (32 hex chars) or 256-bit (64 hex chars) AES key.
    pub fn compile(cfg: &PiiConfig) -> Result<Self, PiiError> {
        let mut patterns: Vec<String> = Vec::new();
        let mut rules: Vec<CompiledRule> = Vec::new();
        let mut finders: Vec<Finder> = Vec::new();
        let triggers = Triggers::new(cfg);

        if cfg.enabled {
            collect_builtin_pii_rules(cfg, &mut patterns, &mut rules);
            let on = (0..u16::BITS)
                .map(|rule| 1 << rule)
                .filter(|trigger| triggers.on & trigger != 0);
            for ((trigger, pattern), rule) in on.zip(&patterns).zip(&rules) {
                finders.push(Finder::new(trigger, pattern, &rule.name)?);
            }
            for custom in &cfg.custom_rules {
                finders.push(Finder::new(0, &custom.pattern, &custom.name)?);
                let repl = if custom.replacement.is_empty() {
                    format!("[REDACTED:{}]", custom.name.to_ascii_uppercase()).into_bytes()
                } else {
                    custom.replacement.as_bytes().to_vec()
                };
                rules.push(CompiledRule::new(
                    &custom.name,
                    PiiKind::Custom,
                    custom.action,
                    &repl,
                    custom.keep_last,
                    PostValidator::None,
                ));
            }
        }

        let needs_ff1 = rules.iter().any(|r| r.action == PiiAction::Ff1Encrypt);
        let key_hex = cfg.resolve_ff1_key_hex();
        let ff1 = if !key_hex.is_empty() {
            Some(Ff1Cipher::from_hex(&key_hex, cfg.ff1_tweak.as_bytes())?)
        } else if needs_ff1 {
            return Err(PiiError::InvalidFf1Key(
                "ff1_encrypt action requires a 32-hex (AES-128) or 64-hex (AES-256) key".to_owned(),
            ));
        } else {
            None
        };

        let skip_fields: Vec<Vec<u8>> = cfg
            .skip_fields
            .iter()
            .map(|s| s.as_bytes().to_vec())
            .collect();
        let skip_mode = if skip_fields.is_empty() {
            SkipFieldsMode::None
        } else if skip_fields
            .iter()
            .all(|s| matches!(s.as_slice(), b"trace_id" | b"span_id"))
        {
            SkipFieldsMode::TraceSpan {
                trace: skip_fields.iter().any(|s| s.as_slice() == b"trace_id"),
                span: skip_fields.iter().any(|s| s.as_slice() == b"span_id"),
            }
        } else {
            SkipFieldsMode::Custom
        };

        Ok(Self {
            enabled: !rules.is_empty(),
            triggers,
            finders,
            rules,
            hash_salt: cfg.resolve_hash_salt().into_bytes(),
            hash_hex_len: cfg.hash_hex_len.clamp(8, 64),
            ff1,
            skip_fields,
            skip_mode,
            metrics: PiiMetrics::default(),
        })
    }

    /// Returns `true` if the firewall is enabled and has at least one compiled pattern.
    #[inline]
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Whether there are no custom rules, which come last.
    #[inline]
    pub(crate) fn has_only_builtin(&self) -> bool {
        self.finders.last().is_some_and(|last| last.trigger != 0)
    }

    /// Classification of `skip_fields` for fast per-field checks.
    #[inline]
    pub(crate) const fn skip_mode(&self) -> SkipFieldsMode {
        self.skip_mode
    }

    /// Whether `key` is in `skip_fields`.
    #[inline]
    pub(crate) fn is_skipped_key(&self, key: &[u8]) -> bool {
        !self.skip_fields.is_empty() && self.skip_fields.iter().any(|sk| sk.as_slice() == key)
    }

    /// Whether built-in rules can match an integer starting with `first_digit`.
    #[inline]
    pub(crate) const fn int_may_match_builtin(&self, first_digit: u8) -> bool {
        (self.triggers.on & TRIG_CC) != 0 && matches!(first_digit, b'3'..=b'6')
    }

    /// Whether built-in credit-card detection is enabled.
    #[inline]
    pub(crate) const fn has_cc_trigger(&self) -> bool {
        (self.triggers.on & TRIG_CC) != 0
    }

    /// Whether only built-in e-mail detection is enabled.
    #[inline]
    pub(crate) fn is_email_only(&self) -> bool {
        self.has_only_builtin() && self.triggers.on == TRIG_EMAIL | TRIG_WEB_EMAIL
    }

    /// Exact `(start, end, replacement)` when email-only body redaction found one `@` and one match.
    #[inline]
    pub(crate) fn single_body_email_match(
        &self,
        cache: &PiiCache,
    ) -> Option<(usize, usize, &[u8])> {
        let (start, end) = cache.scan.single_email_match?;
        let repl = self.email_static_replacement()?;
        Some((start, end, repl))
    }

    /// Whether the last `mask_body_direct` recorded zero trigger windows on the body.
    #[inline(always)]
    #[allow(clippy::inline_always)]
    pub(crate) const fn body_windows_empty(cache: &PiiCache) -> bool {
        cache.scan.body_windows.is_empty()
    }

    /// Whether `start..end` does not overlap any trigger window recorded from the raw body.
    #[inline(always)]
    #[allow(clippy::inline_always)]
    pub(crate) fn body_subslice_no_window(start: usize, end: usize, cache: &PiiCache) -> bool {
        let windows = &cache.scan.body_windows;
        match windows.as_slice() {
            [] => true,
            [w] => start >= w.end || w.start >= end,
            _ => !overlaps_any_window(windows, start, end),
        }
    }

    /// Static plain-JSON replacement bytes when only built-in e-mail masking is enabled with a
    /// fixed replacement token.
    #[inline]
    pub(crate) fn email_static_replacement(&self) -> Option<&[u8]> {
        if !self.is_email_only() {
            return None;
        }
        let rule = self.rules.first()?;
        (rule.action == PiiAction::Mask && rule.keep_last == 0 && rule.plain)
            .then_some(rule.replacement.as_slice())
    }

    /// Access lock-free runtime metrics.
    #[inline]
    pub const fn metrics(&self) -> &PiiMetrics {
        &self.metrics
    }

    /// Allocate a dedicated per-shard [`PiiCache`] (once at shard init) so hot-path scans
    /// never contend on internal regex cache pools or allocate heap memory.
    pub fn new_cache(&self) -> PiiCache {
        if !self.enabled {
            return PiiCache {
                scratch: Vec::new(),
                scan: Scan::default(),
                tally: PiiTally::default(),
                clean: CleanTexts::default(),
            };
        }
        // Only the rare `%40` web-email fallback uses a regex when email-only is enabled.
        let caches = if self.is_email_only() {
            Vec::new()
        } else {
            self.finders
                .iter()
                .map(|finder| finder.regex.as_ref().map(MetaRegex::create_cache))
                .collect()
        };
        PiiCache {
            scratch: Vec::with_capacity(512),
            scan: Scan {
                caches,
                windows: Vec::with_capacity(16),
                body_windows: Vec::with_capacity(16),
                single_email_match: None,
                next: Vec::with_capacity(self.finders.len()),
            },
            tally: PiiTally::default(),
            clean: CleanTexts::default(),
        }
    }

    /// Single-pass scan & redaction using a dedicated per-shard [`PiiCache`] (zero locks, zero allocs).
    pub fn redact_slice_cached<'a>(
        &self,
        input: &'a [u8],
        cache: &mut PiiCache,
    ) -> RedactOutcome<'a> {
        self.redact_prefiltered(input, &mut cache.scratch, &mut cache.scan)
    }

    /// Single-pass scan & redaction of `input` into caller-supplied reusable `out` buffer.
    ///
    /// On clean inputs (no validated PII matches), returns [`RedactOutcome::Clean`] without
    /// touching `out` or performing any heap allocation.
    pub fn redact_slice<'a>(&self, input: &'a [u8], out: &mut Vec<u8>) -> RedactOutcome<'a> {
        self.redact_prefiltered(input, out, &mut Scan::default())
    }

    /// `text` with personal data hidden, to show it. This is not counted.
    pub(crate) fn hide(&self, text: &str) -> String {
        if !self.enabled {
            return text.to_owned();
        }
        let (mut out, mut cache) = (Vec::new(), self.new_cache());
        let mut by_kind = [0; PiiKind::COUNT];
        match self.redact_uncounted(text.as_bytes(), &mut out, &mut cache.scan, &mut by_kind) {
            RedactOutcome::Clean(_) => text.to_owned(),
            RedactOutcome::Redacted { .. } => String::from_utf8_lossy(&out).into_owned(),
            RedactOutcome::DropField => String::new(),
        }
    }

    /// Mask one log body into `out`, counting in `cache` until [`Self::flush_tally`].
    /// With `DropField`, `out` may already hold part of the text and must be cut back.
    pub(crate) fn mask_body<'a, O: MaskOut>(
        &self,
        input: &'a [u8],
        cache: &mut PiiCache,
        out: &mut O,
    ) -> RedactOutcome<'a> {
        cache.tally.events += 1;
        cache.tally.fields += u64::from(!input.is_empty());
        let res = self.redact_uncounted(input, out, &mut cache.scan, &mut cache.tally.by_kind);
        cache.tally.count(&res);
        res
    }

    /// The value of a field with everything personal masked, or nothing when the field has to go.
    pub(crate) fn mask_field<'a>(
        &self,
        key: &[u8],
        value: &'a [u8],
        cache: &mut PiiCache,
    ) -> Option<Cow<'a, [u8]>> {
        if !self.enabled || self.skip_fields.iter().any(|skip| skip.as_slice() == key) {
            return Some(Cow::Borrowed(value));
        }
        cache.tally.fields += 1;
        if cache.clean.has(value) {
            return Some(Cow::Borrowed(value));
        }
        let mut masked = Vec::new();
        let res = self.redact_uncounted(
            value,
            &mut masked,
            &mut cache.scan,
            &mut cache.tally.by_kind,
        );
        cache.tally.count(&res);
        match res {
            RedactOutcome::Clean(text) => {
                cache.clean.add(value);
                Some(text)
            }
            RedactOutcome::Redacted { .. } => Some(Cow::Owned(masked)),
            RedactOutcome::DropField => None,
        }
    }

    /// Whether to look for personal data in the digits of a number. Only a card number is that long,
    /// and custom rules can look for any number.
    #[inline]
    pub(crate) fn looks_into(&self, number: i64) -> bool {
        number >= 1_000_000_000_000 || !self.has_only_builtin()
    }

    /// Whether an `AnyValue` is a number or yes / no with nothing personal in it.
    pub(crate) fn is_safe_number(&self, value: &[u8]) -> bool {
        is_number(value) && whole_number(value).is_none_or(|number| !self.looks_into(number))
    }

    /// Mask the personal data in the number of an `AnyValue`. What is left is in `cache.scratch`.
    fn rewrite_number(&self, value: &[u8], cache: &mut PiiCache) -> KvRewrite {
        let Some(number) = whole_number(value).filter(|number| self.looks_into(*number)) else {
            return KvRewrite::Clean;
        };
        self.metrics.fields_scanned.fetch_add(1, Ordering::Relaxed);
        match self.redact_slice_cached(number.to_string().as_bytes(), cache) {
            RedactOutcome::Clean(_) => KvRewrite::Clean,
            RedactOutcome::Redacted { .. } => KvRewrite::Redacted,
            RedactOutcome::DropField => KvRewrite::Drop,
        }
    }

    /// An OTLP `AnyValue` with the texts inside a list or map and with bytes masked: they become
    /// JSON and hex digits later, and the detectors do not see through escapes and hex digits.
    /// Nothing when the field has to go.
    pub(crate) fn mask_inside<'a>(
        &self,
        key: &[u8],
        value: &'a [u8],
        cache: &mut PiiCache,
    ) -> Option<Cow<'a, [u8]>> {
        let is_plain = self.is_safe_number(value) || matches!(read_tag(value, &mut 0), Ok((1, 2)));
        if !self.enabled || is_plain || self.skip_fields.iter().any(|skip| skip.as_slice() == key) {
            return Some(Cow::Borrowed(value));
        }
        let mut masked = Vec::with_capacity(value.len());
        match self.rewrite_any_value(value, cache, &mut masked, 0) {
            KvRewrite::Clean => Some(Cow::Borrowed(value)),
            KvRewrite::Redacted => Some(Cow::Owned(masked)),
            KvRewrite::Drop => None,
        }
    }

    /// The masked OTLP `AnyValue` of a field, or nothing when it has to go. A list or map becomes one
    /// text only when there is something to mask in its names and numbers.
    pub(crate) fn mask_any<'a>(
        &self,
        key: &[u8],
        value: &'a [u8],
        cache: &mut PiiCache,
    ) -> Option<Cow<'a, [u8]>> {
        let mut end = 0;
        let is_one = read_tag(value, &mut end)
            .and_then(|(_, wire)| skip_field(value, &mut end, wire))
            .is_ok()
            && end == value.len();
        if !is_one {
            // More than one value, of which only the first one counts elsewhere.
            let text = value_text(value);
            let text = self.mask_field(key, &text, cache)?;
            let mut first = Vec::with_capacity(text.len() + 8);
            append_len_field(1, &text, &mut first);
            return Some(Cow::Owned(first));
        }
        if self.is_safe_number(value) {
            return Some(Cow::Borrowed(value));
        }
        let inside = self.mask_inside(key, value, cache)?;
        let masked = match self.mask_field(key, &value_text(&inside), cache)? {
            Cow::Owned(text) => Some(text),
            Cow::Borrowed(_) => None,
        };
        let Some(text) = masked else {
            return Some(inside);
        };
        let mut value = Vec::with_capacity(text.len() + 8);
        append_len_field(1, &text, &mut value);
        Some(Cow::Owned(value))
    }

    /// The masked text of a field, or nothing when it has to go.
    pub(crate) fn mask_value<'a>(
        &self,
        key: &[u8],
        value: Value<'a>,
        cache: &mut PiiCache,
    ) -> Option<Cow<'a, [u8]>> {
        match value {
            Value::Safe(_) | Value::SafeAny(_) | Value::Tape(..) => Some(value.text()),
            Value::Text(text) => self.mask_field(key, text, cache),
            Value::Any(any) if self.is_safe_number(any) => Some(value_text(any)),
            Value::Any(any) => match self.mask_inside(key, any, cache)? {
                Cow::Borrowed(any) => match value_text(any) {
                    Cow::Borrowed(text) => self.mask_field(key, text, cache),
                    Cow::Owned(text) => own(self.mask_field(key, &text, cache)),
                },
                Cow::Owned(any) => own(self.mask_field(key, &value_text(&any), cache)),
            },
        }
    }

    /// Add what `cache` counted to the shared metrics. Every core writes to these, so doing it for
    /// each log makes the cores wait for each other.
    pub(crate) fn flush_tally(&self, cache: &mut PiiCache) {
        self.add_counts(std::mem::take(&mut cache.tally));
    }

    fn add_counts(&self, t: PiiTally) {
        for (total, n) in [
            (&self.metrics.events_scanned, t.events),
            (&self.metrics.fields_scanned, t.fields),
            (&self.metrics.redactions_total, t.redactions),
            (&self.metrics.fields_dropped, t.dropped),
        ] {
            if n > 0 {
                total.fetch_add(n, Ordering::Relaxed);
            }
        }
        for (total, n) in self.metrics.by_kind.iter().zip(t.by_kind) {
            if n > 0 {
                total.fetch_add(n, Ordering::Relaxed);
            }
        }
    }

    fn redact_prefiltered<'a>(
        &self,
        input: &'a [u8],
        out: &mut Vec<u8>,
        scan: &mut Scan,
    ) -> RedactOutcome<'a> {
        let mut tally = PiiTally::default();
        let res = self.redact_uncounted(input, out, scan, &mut tally.by_kind);
        tally.count(&res);
        self.add_counts(tally);
        res
    }

    fn redact_uncounted<'a, O: MaskOut>(
        &self,
        input: &'a [u8],
        out: &mut O,
        scan: &mut Scan,
        by_kind: &mut [u64; PiiKind::COUNT],
    ) -> RedactOutcome<'a> {
        if !self.enabled || input.is_empty() {
            return RedactOutcome::Clean(Cow::Borrowed(input));
        }
        let only_builtin = self.has_only_builtin();
        let has_web = if self.is_email_only() {
            if let Some(res) = self.redact_email_only(input, out, None, None, by_kind) {
                return res;
            }
            true
        } else {
            self.triggers.on & TRIG_WEB_EMAIL != 0 && out.has_web_email(input)
        };
        collect_trigger_windows(input, &self.triggers, has_web, &mut scan.windows);
        if only_builtin && scan.windows.is_empty() {
            return RedactOutcome::Clean(Cow::Borrowed(input));
        }
        self.redact_matches(input, out, scan, by_kind)
    }

    /// Fast path when only built-in e-mail detection is on. Returns `None` after rewinding `out`
    /// if `%40` appears, so the caller can fall back to full window matching.
    fn redact_email_only<'a, O: MaskOut>(
        &self,
        input: &'a [u8],
        out: &mut O,
        mut record_windows: Option<&mut Vec<Window>>,
        mut record_single: Option<&mut Option<(usize, usize)>>,
        by_kind: &mut [u64; PiiKind::COUNT],
    ) -> Option<RedactOutcome<'a>> {
        if let Some(w) = record_windows.as_deref_mut() {
            w.clear();
        }
        if let Some(slot) = record_single.as_deref_mut() {
            *slot = None;
        }
        let rule = &self.rules[0];
        let mut cursor = 0usize;
        let mut scan_pos = 0usize;
        let mut last_copied = 0usize;
        let mut match_count = 0usize;
        let mut first_match: Option<(usize, usize)> = None;

        while scan_pos < input.len() {
            let Some(at) = out.find_email_mark(input, scan_pos) else {
                break;
            };
            if input[at] == b'%' {
                if input[at + 1..].starts_with(b"40") {
                    if match_count > 0 {
                        out.rewind();
                    }
                    return None;
                }
                // `%` is allowed inside an e-mail local part, so keep `cursor` unchanged.
                scan_pos = at + 1;
                continue;
            }
            if let Some(w) = record_windows.as_deref_mut() {
                w.push(Window {
                    start: at,
                    end: at + 1,
                    triggers: TRIG_EMAIL,
                    after_escape: false,
                });
            }
            if let Some((start, end)) = match_email_at(input, cursor, at) {
                if rule.action == PiiAction::DropField {
                    by_kind[rule.kind as usize] += 1;
                    return Some(RedactOutcome::DropField);
                }
                if match_count == 0 {
                    out.begin();
                    first_match = Some((start, end));
                }
                out.keep(input, last_copied..start);
                out.mask(rule.plain, |o| {
                    self.emit_redacted(rule, &input[start..end], o);
                });
                last_copied = end;
                match_count += 1;
                cursor = end;
                scan_pos = end;
            } else {
                cursor = at + 1;
                scan_pos = at + 1;
            }
        }

        if match_count == 0 {
            Some(RedactOutcome::Clean(Cow::Borrowed(input)))
        } else {
            by_kind[rule.kind as usize] += match_count as u64;
            if match_count == 1
                && record_windows.as_deref().is_some_and(|w| w.len() == 1)
                && let Some(slot) = record_single
            {
                *slot = first_match;
            }
            out.keep(input, last_copied..input.len());
            Some(RedactOutcome::Redacted {
                matches: match_count,
            })
        }
    }

    /// Same matches as one regex for all rules: the one that starts first, and of those the one
    /// whose rule comes first. But that regex may read on to the end of the text after each match,
    /// for a longer match of another rule, so here every rule remembers its own next match.
    fn redact_matches<'a, O: MaskOut>(
        &self,
        input: &'a [u8],
        out: &mut O,
        scan: &mut Scan,
        by_kind: &mut [u64; PiiKind::COUNT],
    ) -> RedactOutcome<'a> {
        let Scan {
            caches,
            windows,
            next,
            ..
        } = scan;
        let mut cursor = 0usize;
        let mut last_copied = 0usize;
        let mut match_count = 0usize;
        let mut found = [0u64; PiiKind::COUNT];

        next.clear();
        next.resize(
            self.finders.len(),
            Next {
                start: 0,
                end: 0,
                window: 0,
            },
        );
        let mut find_next = |next: &mut [Next], cursor: usize, all: bool| {
            for (rule, next) in next.iter_mut().enumerate() {
                if all || next.start < cursor {
                    let cache = caches.get_mut(rule).and_then(Option::as_mut);
                    self.finders[rule].find_next(input, cursor, windows, next, cache);
                }
            }
        };
        find_next(next, 0, true);
        while cursor < input.len()
            && let Some((rule, &Next { start, end, .. })) = next
                .iter()
                .enumerate()
                .min_by_key(|(_, next)| next.start)
                .filter(|(_, next)| next.start != usize::MAX)
        {
            let rule = &self.rules[rule];
            let matched = &input[start..end];

            let valid = match rule.validator {
                PostValidator::None => true,
                PostValidator::Ssn => is_valid_us_ssn(matched),
                PostValidator::CreditCardLuhn => is_valid_luhn_pan(matched),
            };

            if valid {
                if rule.action == PiiAction::DropField {
                    by_kind[rule.kind as usize] += 1;
                    return RedactOutcome::DropField;
                }
                if match_count == 0 {
                    out.begin();
                }
                out.keep(input, last_copied..start);
                out.mask(rule.plain, |o| self.emit_redacted(rule, matched, o));
                last_copied = end;
                match_count += 1;
                found[rule.kind as usize] += 1;
            }
            cursor = if end > cursor { end } else { cursor + 1 };
            find_next(next, cursor, false);
        }

        if match_count == 0 {
            RedactOutcome::Clean(Cow::Borrowed(input))
        } else {
            for (dst, n) in by_kind.iter_mut().zip(found) {
                *dst += n;
            }
            out.keep(input, last_copied..input.len());
            RedactOutcome::Redacted {
                matches: match_count,
            }
        }
    }

    /// Scan and redact an event's body and all active string fields directly on an [`EventTape`]
    /// using a shard-local [`PiiCache`] with **zero heap allocations** in steady state.
    pub fn redact_event_cached(
        &self,
        tape: &mut EventTape,
        event_idx: usize,
        cache: &mut PiiCache,
    ) -> usize {
        let total = self.redact_event_tallied(tape, event_idx, cache);
        self.flush_tally(cache);
        total
    }

    /// [`Self::redact_event_cached`], counting in `cache` until [`Self::flush_tally`].
    pub(crate) fn redact_event_tallied(
        &self,
        tape: &mut EventTape,
        event_idx: usize,
        cache: &mut PiiCache,
    ) -> usize {
        self.redact_event_inner(
            tape,
            event_idx,
            &mut cache.scratch,
            &mut cache.scan,
            &mut cache.tally,
            Some(&mut cache.clean),
        )
    }

    /// Scan and redact an event's body and all active string fields directly on an [`EventTape`].
    /// Returns the total number of redacted matches + dropped fields on this event.
    pub fn redact_event(
        &self,
        tape: &mut EventTape,
        event_idx: usize,
        scratch: &mut Vec<u8>,
    ) -> usize {
        let mut tally = PiiTally::default();
        let total = self.redact_event_inner(
            tape,
            event_idx,
            scratch,
            &mut Scan::default(),
            &mut tally,
            None,
        );
        self.add_counts(tally);
        total
    }

    /// Redact `body` while recording the complete sorted trigger windows in `scan.body_windows`
    /// (for built-in-only firewalls). Returns `(outcome, body_windows_complete)`.
    fn redact_body_recording_windows<'a, O: MaskOut>(
        &self,
        body: &'a [u8],
        out: &mut O,
        scan: &mut Scan,
        by_kind: &mut [u64; PiiKind::COUNT],
    ) -> (RedactOutcome<'a>, bool) {
        scan.single_email_match = None;
        if self.is_email_only() {
            if let Some(res) = self.redact_email_only(
                body,
                out,
                Some(&mut scan.body_windows),
                Some(&mut scan.single_email_match),
                by_kind,
            ) {
                let complete = !matches!(res, RedactOutcome::DropField);
                return (res, complete);
            }
            scan.single_email_match = None;
            collect_trigger_windows(body, &self.triggers, true, &mut scan.windows);
            let res = self.redact_matches(body, out, scan, by_kind);
            std::mem::swap(&mut scan.windows, &mut scan.body_windows);
            return (res, true);
        }
        let has_web = self.triggers.on & TRIG_WEB_EMAIL != 0 && out.has_web_email(body);
        collect_trigger_windows(body, &self.triggers, has_web, &mut scan.windows);
        if scan.windows.is_empty() {
            scan.body_windows.clear();
            return (RedactOutcome::Clean(Cow::Borrowed(body)), true);
        }
        let res = self.redact_matches(body, out, scan, by_kind);
        std::mem::swap(&mut scan.windows, &mut scan.body_windows);
        (res, true)
    }

    /// Mask a log body once on the direct type-output path, recording trigger windows in
    /// `cache.scan.body_windows` so clean body-subslice fields skip per-field scanning.
    /// Returns `(outcome, body_windows_ready)`.
    #[inline]
    pub(crate) fn mask_body_direct<O: MaskOut>(
        &self,
        body: &[u8],
        no_email_marks: bool,
        cache: &mut PiiCache,
        out: &mut O,
    ) -> (DirectBodyMask, bool) {
        cache.scan.single_email_match = None;
        if !self.enabled {
            return (DirectBodyMask::Clean, false);
        }
        cache.tally.events += 1;
        if body.is_empty() {
            cache.scan.body_windows.clear();
            return (DirectBodyMask::Clean, false);
        }
        cache.tally.fields += 1;
        if self.is_email_only() && no_email_marks {
            cache.scan.body_windows.clear();
            return (DirectBodyMask::Clean, true);
        }
        let (res, complete) = if self.has_only_builtin() {
            self.redact_body_recording_windows(body, out, &mut cache.scan, &mut cache.tally.by_kind)
        } else {
            (
                self.redact_uncounted(body, out, &mut cache.scan, &mut cache.tally.by_kind),
                false,
            )
        };
        cache.tally.count(&res);
        let outcome = match res {
            RedactOutcome::Clean(_) => DirectBodyMask::Clean,
            RedactOutcome::Redacted { .. } => DirectBodyMask::Redacted,
            RedactOutcome::DropField => DirectBodyMask::DropField,
        };
        (outcome, complete)
    }

    /// Whether `orig_body[start..end]` cannot match any built-in PII rule given the trigger
    /// windows recorded from `orig_body`.
    #[inline(always)]
    #[allow(clippy::inline_always)]
    pub(crate) fn body_subslice_is_clean(
        orig_body: &[u8],
        start: usize,
        end: usize,
        cache: &PiiCache,
    ) -> bool {
        let left_ok = start == 0 || {
            let prev = orig_body[start - 1];
            !is_ascii_word(prev) && prev != b'\\'
        };
        if !left_ok {
            return false;
        }
        let windows = &cache.scan.body_windows;
        match windows.as_slice() {
            [] => true,
            [w] => start >= w.end || w.start >= end,
            _ => !overlaps_any_window(windows, start, end),
        }
    }

    /// Redact a single non-empty field value (already counted in `tally.fields`) into
    /// `cache.scratch`, using the short clean-text cache first.
    #[inline]
    pub(crate) fn redact_value_into_scratch(
        &self,
        value: &[u8],
        cache: &mut PiiCache,
    ) -> DirectFieldMask {
        if cache.clean.has(value) {
            return DirectFieldMask::Clean;
        }
        let res = self.redact_uncounted(
            value,
            &mut cache.scratch,
            &mut cache.scan,
            &mut cache.tally.by_kind,
        );
        cache.tally.count(&res);
        match res {
            RedactOutcome::Clean(_) => {
                cache.clean.add(value);
                DirectFieldMask::Clean
            }
            RedactOutcome::Redacted { .. } => DirectFieldMask::Redacted,
            RedactOutcome::DropField => DirectFieldMask::DropField,
        }
    }

    /// Conservative check whether a constant string could match any built-in PII rule.
    pub(crate) fn const_has_builtin_trigger(bytes: &[u8]) -> bool {
        if bytes.len() < 5 {
            return false;
        }
        let mut has_digit = false;
        let mut has_token_char = false;
        for &b in bytes {
            match b {
                b'@' | b'%' | b'\\' => return true,
                b'0'..=b'9' => has_digit = true,
                b'J' | b'A' | b'z' | b'_' => has_token_char = true,
                _ => {}
            }
        }
        has_digit || (has_token_char && bytes.len() >= 16)
    }

    fn prescan_body_windows(&self, body: &[u8], out: &mut Vec<Window>) {
        out.clear();
        if self.is_email_only() {
            let mut pos = 0usize;
            while pos < body.len() {
                let Some(rel) = memchr2(b'@', b'%', &body[pos..]) else {
                    break;
                };
                let at = pos + rel;
                if body[at] == b'@' {
                    out.push(Window {
                        start: at,
                        end: at + 1,
                        triggers: TRIG_EMAIL,
                        after_escape: false,
                    });
                    pos = at + 1;
                } else if body[at + 1..].starts_with(b"40") {
                    out.push(Window {
                        start: at,
                        end: at + 3,
                        triggers: TRIG_WEB_EMAIL,
                        after_escape: false,
                    });
                    pos = at + 3;
                } else {
                    pos = at + 1;
                }
            }
        } else {
            let has_web = self.triggers.on & TRIG_WEB_EMAIL != 0 && has_web_email(body);
            collect_trigger_windows(body, &self.triggers, has_web, out);
        }
    }

    #[allow(clippy::too_many_lines)]
    fn redact_event_inner(
        &self,
        tape: &mut EventTape,
        event_idx: usize,
        scratch: &mut Vec<u8>,
        scan: &mut Scan,
        tally: &mut PiiTally,
        mut clean: Option<&mut CleanTexts>,
    ) -> usize {
        if !self.enabled {
            return 0;
        }
        tally.events += 1;
        let mut total = 0usize;
        let Some(init_ev) = tape.event(event_idx).copied() else {
            return 0;
        };
        let orig_body = init_ev.body;
        let only_builtin = self.has_only_builtin();
        let mut body_windows_ready = false;

        // 1. Redact raw event body (zero-copy when clean) and keep its trigger windows for Step 2.
        if !orig_body.is_empty() && !init_ev.masks_body_late {
            tally.fields += 1;
            let outcome = {
                let body = tape.slice(orig_body);
                let (res, complete) = if only_builtin {
                    self.redact_body_recording_windows(body, scratch, scan, &mut tally.by_kind)
                } else {
                    (
                        self.redact_uncounted(body, scratch, scan, &mut tally.by_kind),
                        false,
                    )
                };
                body_windows_ready = complete;
                tally.count(&res);
                match res {
                    RedactOutcome::Clean(_) => 0,
                    RedactOutcome::Redacted { matches } => matches,
                    RedactOutcome::DropField => usize::MAX,
                }
            };
            if outcome == usize::MAX {
                tape.set_body(event_idx, b"");
                total += 1;
            } else if outcome > 0 {
                tape.set_body(event_idx, scratch);
                total += outcome;
            }
        } else if only_builtin && !orig_body.is_empty() && init_ev.field_len >= 2 {
            self.prescan_body_windows(tape.slice(orig_body), &mut scan.body_windows);
            body_windows_ready = true;
        }

        // 2. Redact every active field on the event.
        let field_count = init_ev.field_len as usize;
        let mut key_buf = [0u8; MAX_KEY_BYTES];
        let mut num_buf = [0u8; 32];
        for offset in 0..field_count {
            let field = match tape.raw_fields(event_idx).get(offset).copied() {
                Some(f) if f.active => f,
                _ => continue,
            };
            let (value, sub_range) = match field.value {
                FieldValue::Str(text) | FieldValue::Json(text) if !text.is_empty() => {
                    (tape.slice(text), Some(text))
                }
                FieldValue::Int(number) if self.looks_into(number) => {
                    (fmt_i64_buf(number, &mut num_buf), None)
                }
                _ => continue,
            };
            if !self.skip_fields.is_empty() {
                let key_bytes = tape.slice(field.key);
                if self.skip_fields.iter().any(|sk| sk.as_slice() == key_bytes) {
                    continue;
                }
            }
            tally.fields += 1;

            // Body subslices with a clean left boundary and no overlapping body trigger window
            // cannot match any built-in PII rule.
            if body_windows_ready
                && let Some(r) = sub_range
                && is_subrange(r, orig_body)
            {
                let rel_start = (r.start - orig_body.start) as usize;
                let rel_end = rel_start + r.len as usize;
                let orig_bytes = tape.slice(orig_body);
                let left_ok = rel_start == 0 || {
                    let prev = orig_bytes[rel_start - 1];
                    !is_ascii_word(prev) && prev != b'\\'
                };
                if left_ok && !overlaps_any_window(&scan.body_windows, rel_start, rel_end) {
                    continue;
                }
            }

            // Positive 13+ digit integers can only match built-in credit cards (`[3-6]...`).
            if sub_range.is_none()
                && only_builtin
                && ((self.triggers.on & TRIG_CC) == 0
                    || !matches!(value.first(), Some(b'3'..=b'6')))
            {
                continue;
            }

            if clean.as_ref().is_some_and(|c| c.has(value)) {
                continue;
            }

            let action = {
                let res = self.redact_uncounted(value, scratch, scan, &mut tally.by_kind);
                tally.count(&res);
                match res {
                    RedactOutcome::Clean(_) => {
                        if let Some(c) = clean.as_deref_mut() {
                            c.add(value);
                        }
                        0
                    }
                    RedactOutcome::Redacted { matches } => matches,
                    RedactOutcome::DropField => usize::MAX,
                }
            };
            if action == 0 {
                continue;
            }
            let key_slice = tape.slice(field.key);
            let klen = key_slice.len().min(MAX_KEY_BYTES);
            key_buf[..klen].copy_from_slice(&key_slice[..klen]);
            if action == usize::MAX {
                tape.drop_field(event_idx, &key_buf[..klen]);
                total += 1;
            } else {
                let is_json = matches!(field.value, FieldValue::Json(before)
                    if only_texts_differ(tape.slice(before), scratch));
                let new_r = tape.push_bytes(scratch);
                let value = if is_json {
                    FieldValue::Json(new_r)
                } else {
                    FieldValue::Str(new_r)
                };
                tape.set_field(event_idx, &key_buf[..klen], value);
                total += action;
            }
        }
        total
    }

    /// Redact PII in an OTLP `ExportLogsServiceRequest` wire payload, preserving valid Protobuf
    /// framing across resource/scope attributes, `LogRecord.body`, `attributes`, `severity_text`,
    /// and `event_name`. Returns `Cow::Borrowed` on clean payloads or when PII firewall is disabled.
    pub fn redact_otlp_logs<'a>(&self, wire: &'a [u8]) -> Cow<'a, [u8]> {
        if !self.enabled || wire.is_empty() {
            return Cow::Borrowed(wire);
        }
        let mut cache = self.new_cache();
        self.redact_otlp_logs_cached(wire, &mut cache)
    }

    /// Cached variant of [`Self::redact_otlp_logs`] using a reusable per-worker [`PiiCache`].
    pub fn redact_otlp_logs_cached<'a>(
        &self,
        wire: &'a [u8],
        cache: &mut PiiCache,
    ) -> Cow<'a, [u8]> {
        if !self.enabled || wire.is_empty() {
            return Cow::Borrowed(wire);
        }
        let mut out = Vec::with_capacity(wire.len());
        if self.rewrite_proto_msg(wire, cache, &mut out, ProtoSchema::ExportLogs, 0) {
            Cow::Owned(out)
        } else {
            Cow::Borrowed(wire)
        }
    }

    /// Redact PII in an OTLP `ExportTraceServiceRequest` wire payload, preserving valid Protobuf
    /// framing across resource/scope attributes, `Span.name`, `attributes`, `events`, `links`,
    /// `status.message`, and `trace_state`.
    pub fn redact_otlp_traces<'a>(&self, wire: &'a [u8]) -> Cow<'a, [u8]> {
        if !self.enabled || wire.is_empty() {
            return Cow::Borrowed(wire);
        }
        let mut cache = self.new_cache();
        self.redact_otlp_traces_cached(wire, &mut cache)
    }

    /// Cached variant of [`Self::redact_otlp_traces`] using a reusable per-worker [`PiiCache`].
    pub fn redact_otlp_traces_cached<'a>(
        &self,
        wire: &'a [u8],
        cache: &mut PiiCache,
    ) -> Cow<'a, [u8]> {
        if !self.enabled || wire.is_empty() {
            return Cow::Borrowed(wire);
        }
        let mut out = Vec::with_capacity(wire.len());
        if self.rewrite_proto_msg(wire, cache, &mut out, ProtoSchema::ExportTraces, 0) {
            Cow::Owned(out)
        } else {
            Cow::Borrowed(wire)
        }
    }

    /// Redact PII in an OTLP `ExportMetricsServiceRequest` wire payload, preserving valid Protobuf
    /// framing across resource/scope attributes, `Metric` name/description/unit/metadata, and all
    /// datapoint attributes & exemplar filtered attributes (Gauge, Sum, Histogram, `ExpHistogram`, Summary).
    pub fn redact_otlp_metrics<'a>(&self, wire: &'a [u8]) -> Cow<'a, [u8]> {
        if !self.enabled || wire.is_empty() {
            return Cow::Borrowed(wire);
        }
        let mut cache = self.new_cache();
        self.redact_otlp_metrics_cached(wire, &mut cache)
    }

    /// Cached variant of [`Self::redact_otlp_metrics`] using a reusable per-worker [`PiiCache`].
    pub fn redact_otlp_metrics_cached<'a>(
        &self,
        wire: &'a [u8],
        cache: &mut PiiCache,
    ) -> Cow<'a, [u8]> {
        if !self.enabled || wire.is_empty() {
            return Cow::Borrowed(wire);
        }
        let mut out = Vec::with_capacity(wire.len());
        if self.rewrite_proto_msg(wire, cache, &mut out, ProtoSchema::ExportMetrics, 0) {
            Cow::Owned(out)
        } else {
            Cow::Borrowed(wire)
        }
    }

    /// An OTLP `Resource` with everything personal masked but the service name, which routes and
    /// tables go by.
    pub(crate) fn redact_resource(&self, resource: &[u8], cache: &mut PiiCache) -> Vec<u8> {
        let mut out = Vec::with_capacity(resource.len());
        for_each_resource_field(resource, |field, is_service| {
            if is_service || !self.enabled {
                out.extend_from_slice(field);
            } else if next_field(field, &mut 0).is_some() {
                let schema = ProtoSchema::Resource;
                self.redact_part(field, schema, RESOURCE_ATTRIBUTES, cache, &mut out);
            }
        });
        out
    }

    /// An OTLP `InstrumentationScope` with everything personal masked.
    pub(crate) fn redact_scope(&self, scope: &[u8], cache: &mut PiiCache) -> Vec<u8> {
        if !self.enabled {
            return scope.to_vec();
        }
        let mut out = Vec::with_capacity(scope.len());
        let mut at = 0;
        loop {
            let start = at;
            let Some(field) = next_field(scope, &mut at) else {
                return out;
            };
            // (nothing says what is in fields that do not exist yet)
            if matches!(field, (1..=3, 2) | (4, 0)) {
                let schema = ProtoSchema::Scope;
                self.redact_part(&scope[start..at], schema, SCOPE_ATTRIBUTES, cache, &mut out);
            }
        }
    }

    /// Append one field of an OTLP resource or scope, masked. Its attributes have the number
    /// `attributes`.
    fn redact_part(
        &self,
        field: &[u8],
        schema: ProtoSchema,
        attributes: u32,
        cache: &mut PiiCache,
        out: &mut Vec<u8>,
    ) {
        let start = out.len();
        self.rewrite_proto_msg(field, cache, out, schema, 0);
        // Lists and maps become text later, which also has names and numbers in it.
        let mut masked = None;
        for_each_attribute(&out[start..], attributes, |name, value| {
            if !is_number(value)
                && let Cow::Owned(text) = value_text(value)
            {
                let text = self.mask_field(name, &text, cache);
                if !matches!(text, Some(Cow::Borrowed(_))) {
                    masked = Some(text.map(|text| {
                        let (mut value, mut pair) = (Vec::new(), Vec::new());
                        append_len_field(1, &text, &mut value);
                        append_len_field(1, name, &mut pair);
                        append_len_field(2, &value, &mut pair);
                        pair
                    }));
                }
            }
        });
        if let Some(pair) = masked {
            out.truncate(start);
            if let Some(pair) = pair {
                append_len_field(attributes, &pair, out);
            }
        }
    }

    /// The severity text of a log with everything personal masked.
    #[inline]
    pub(crate) fn mask_severity<'a>(&self, text: &'a [u8], cache: &mut PiiCache) -> Cow<'a, [u8]> {
        // Only a custom rule finds something in a short word, and those have no trigger.
        let is_word = || text.len() <= 8 && text.iter().all(u8::is_ascii_alphabetic);
        if !self.enabled || self.has_only_builtin() && is_word() {
            return Cow::Borrowed(text);
        }
        self.mask_field(b"severity_text", text, cache)
            .unwrap_or_default()
    }

    #[allow(clippy::too_many_lines)]
    fn rewrite_proto_msg(
        &self,
        input: &[u8],
        cache: &mut PiiCache,
        out: &mut Vec<u8>,
        schema: ProtoSchema,
        depth: u8,
    ) -> bool {
        if depth >= MAX_OTLP_REDACT_DEPTH {
            // Never copy unmasked payloads past the nesting limit: replace AnyValue with an
            // explicit sentinel or drop the over-deep container and count the event.
            self.metrics
                .depth_limit_redactions
                .fetch_add(1, Ordering::Relaxed);
            self.metrics
                .redactions_total
                .fetch_add(1, Ordering::Relaxed);
            if matches!(schema, ProtoSchema::AnyValue) {
                append_len_field(1, DEPTH_LIMIT_REDACTED, out);
            }
            return true;
        }
        let mut pos = 0usize;
        let mut modified = false;
        while pos < input.len() {
            let field_start = pos;
            let Ok((fnum, wt)) = read_tag(input, &mut pos) else {
                out.extend_from_slice(&input[field_start..]);
                return modified;
            };
            if wt != 2 {
                if skip_field(input, &mut pos, wt).is_err() {
                    out.extend_from_slice(&input[field_start..]);
                    return modified;
                }
                let field = &input[field_start..pos];
                let is_value = matches!(schema, ProtoSchema::AnyValue);
                match self.rewrite_number(field, cache) {
                    KvRewrite::Redacted if is_value => {
                        modified = true;
                        append_len_field(1, &cache.scratch, out);
                    }
                    KvRewrite::Drop if is_value => modified = true,
                    _ => out.extend_from_slice(field),
                }
                continue;
            }
            let Ok(payload) = read_len_delimited(input, &mut pos) else {
                out.extend_from_slice(&input[field_start..]);
                return modified;
            };
            match proto_field_action(schema, fnum) {
                ProtoFieldAction::Copy => {
                    out.extend_from_slice(&input[field_start..pos]);
                }
                ProtoFieldAction::RedactBytes => {
                    self.metrics.fields_scanned.fetch_add(1, Ordering::Relaxed);
                    match self.redact_slice_cached(payload, cache) {
                        RedactOutcome::Clean(_) => {
                            out.extend_from_slice(&input[field_start..pos]);
                        }
                        RedactOutcome::Redacted { .. } => {
                            modified = true;
                            append_len_field(fnum, &cache.scratch, out);
                        }
                        RedactOutcome::DropField => {
                            modified = true;
                        }
                    }
                }
                ProtoFieldAction::KeyValue => {
                    if self.is_kv_skipped(payload) {
                        out.extend_from_slice(&input[field_start..pos]);
                    } else {
                        let mut child = Vec::with_capacity(payload.len());
                        match self.rewrite_key_value(payload, cache, &mut child, depth) {
                            KvRewrite::Clean => {
                                out.extend_from_slice(&input[field_start..pos]);
                            }
                            KvRewrite::Redacted => {
                                modified = true;
                                append_len_field(fnum, &child, out);
                            }
                            KvRewrite::Drop => {
                                modified = true;
                            }
                        }
                    }
                }
                ProtoFieldAction::Sub(sub_schema) => {
                    if matches!(
                        sub_schema,
                        ProtoSchema::LogRecord
                            | ProtoSchema::Span
                            | ProtoSchema::NumberDataPoint
                            | ProtoSchema::HistogramDataPoint
                            | ProtoSchema::ExpHistogramDataPoint
                            | ProtoSchema::SummaryDataPoint
                    ) {
                        self.metrics.events_scanned.fetch_add(1, Ordering::Relaxed);
                    }
                    let next_depth = if matches!(
                        sub_schema,
                        ProtoSchema::ArrayValue | ProtoSchema::KeyValueList
                    ) {
                        depth.saturating_add(1)
                    } else {
                        depth
                    };
                    let mut child = Vec::with_capacity(payload.len());
                    if self.rewrite_proto_msg(payload, cache, &mut child, sub_schema, next_depth) {
                        modified = true;
                        append_len_field(fnum, &child, out);
                    } else {
                        out.extend_from_slice(&input[field_start..pos]);
                    }
                }
            }
        }
        modified
    }

    fn is_kv_skipped(&self, kv_bytes: &[u8]) -> bool {
        if self.skip_fields.is_empty() {
            return false;
        }
        let mut pos = 0usize;
        while pos < kv_bytes.len() {
            let Ok((fnum, wt)) = read_tag(kv_bytes, &mut pos) else {
                break;
            };
            if fnum == 1 && wt == 2 {
                if let Ok(key) = read_len_delimited(kv_bytes, &mut pos) {
                    return self.skip_fields.iter().any(|s| s.as_slice() == key);
                }
                break;
            }
            if skip_field(kv_bytes, &mut pos, wt).is_err() {
                break;
            }
        }
        false
    }

    fn rewrite_key_value(
        &self,
        kv_bytes: &[u8],
        cache: &mut PiiCache,
        out: &mut Vec<u8>,
        depth: u8,
    ) -> KvRewrite {
        if depth >= MAX_OTLP_REDACT_DEPTH {
            self.metrics
                .depth_limit_redactions
                .fetch_add(1, Ordering::Relaxed);
            self.metrics.fields_dropped.fetch_add(1, Ordering::Relaxed);
            return KvRewrite::Drop;
        }
        let mut pos = 0usize;
        let mut modified = false;
        while pos < kv_bytes.len() {
            let field_start = pos;
            let Ok((fnum, wt)) = read_tag(kv_bytes, &mut pos) else {
                out.extend_from_slice(&kv_bytes[field_start..]);
                return rewritten(modified);
            };
            if fnum == 2 && wt == 2 {
                let Ok(any_bytes) = read_len_delimited(kv_bytes, &mut pos) else {
                    out.extend_from_slice(&kv_bytes[field_start..]);
                    return rewritten(modified);
                };
                let mut child = Vec::with_capacity(any_bytes.len());
                match self.rewrite_any_value(any_bytes, cache, &mut child, depth) {
                    KvRewrite::Clean => out.extend_from_slice(&kv_bytes[field_start..pos]),
                    KvRewrite::Redacted => {
                        modified = true;
                        append_len_field(2, &child, out);
                    }
                    KvRewrite::Drop => return KvRewrite::Drop,
                }
            } else {
                if skip_field(kv_bytes, &mut pos, wt).is_err() {
                    out.extend_from_slice(&kv_bytes[field_start..]);
                    return rewritten(modified);
                }
                out.extend_from_slice(&kv_bytes[field_start..pos]);
            }
        }
        rewritten(modified)
    }

    fn rewrite_any_value(
        &self,
        any_bytes: &[u8],
        cache: &mut PiiCache,
        out: &mut Vec<u8>,
        depth: u8,
    ) -> KvRewrite {
        if depth >= MAX_OTLP_REDACT_DEPTH {
            self.metrics
                .depth_limit_redactions
                .fetch_add(1, Ordering::Relaxed);
            self.metrics
                .redactions_total
                .fetch_add(1, Ordering::Relaxed);
            append_len_field(1, DEPTH_LIMIT_REDACTED, out);
            return KvRewrite::Redacted;
        }
        let mut pos = 0usize;
        let mut modified = false;
        while pos < any_bytes.len() {
            let field_start = pos;
            let Ok((fnum, wt)) = read_tag(any_bytes, &mut pos) else {
                out.extend_from_slice(&any_bytes[field_start..]);
                return rewritten(modified);
            };
            if wt != 2 {
                if skip_field(any_bytes, &mut pos, wt).is_err() {
                    out.extend_from_slice(&any_bytes[field_start..]);
                    return rewritten(modified);
                }
                let field = &any_bytes[field_start..pos];
                match self.rewrite_number(field, cache) {
                    KvRewrite::Clean => out.extend_from_slice(field),
                    KvRewrite::Redacted => {
                        modified = true;
                        append_len_field(1, &cache.scratch, out);
                    }
                    KvRewrite::Drop => return KvRewrite::Drop,
                }
                continue;
            }
            let Ok(payload) = read_len_delimited(any_bytes, &mut pos) else {
                out.extend_from_slice(&any_bytes[field_start..]);
                return rewritten(modified);
            };
            match fnum {
                1 | 7 => {
                    self.metrics.fields_scanned.fetch_add(1, Ordering::Relaxed);
                    match self.redact_slice_cached(payload, cache) {
                        RedactOutcome::Clean(_) => {
                            out.extend_from_slice(&any_bytes[field_start..pos]);
                        }
                        RedactOutcome::Redacted { .. } => {
                            modified = true;
                            append_len_field(fnum, &cache.scratch, out);
                        }
                        RedactOutcome::DropField => return KvRewrite::Drop,
                    }
                }
                5 => {
                    let mut child = Vec::with_capacity(payload.len());
                    if self.rewrite_proto_msg(
                        payload,
                        cache,
                        &mut child,
                        ProtoSchema::ArrayValue,
                        depth.saturating_add(1),
                    ) {
                        modified = true;
                        append_len_field(5, &child, out);
                    } else {
                        out.extend_from_slice(&any_bytes[field_start..pos]);
                    }
                }
                6 => {
                    let mut child = Vec::with_capacity(payload.len());
                    if self.rewrite_proto_msg(
                        payload,
                        cache,
                        &mut child,
                        ProtoSchema::KeyValueList,
                        depth.saturating_add(1),
                    ) {
                        modified = true;
                        append_len_field(6, &child, out);
                    } else {
                        out.extend_from_slice(&any_bytes[field_start..pos]);
                    }
                }
                _ => out.extend_from_slice(&any_bytes[field_start..pos]),
            }
        }
        rewritten(modified)
    }

    fn emit_redacted(&self, rule: &CompiledRule, matched: &[u8], out: &mut Vec<u8>) {
        match rule.action {
            PiiAction::Mask => {
                if rule.keep_last > 0 && matched.len() > rule.keep_last {
                    let mask_len = matched.len() - rule.keep_last;
                    for &b in &matched[..mask_len] {
                        if b.is_ascii_alphanumeric() {
                            out.push(b'*');
                        } else {
                            out.push(b);
                        }
                    }
                    out.extend_from_slice(&matched[mask_len..]);
                } else {
                    out.extend_from_slice(&rule.replacement);
                }
            }
            PiiAction::Sha256Hash => {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                let mut ctx = digest::Context::new(&digest::SHA256);
                if !self.hash_salt.is_empty() {
                    ctx.update(&self.hash_salt);
                    ctx.update(&[0x1F]);
                }
                ctx.update(rule.name.as_bytes());
                ctx.update(&[0x1F]);
                ctx.update(matched);
                let d = ctx.finish();
                out.extend_from_slice(b"sha256:");
                let mut written = 0usize;
                for &byte in d.as_ref() {
                    if written >= self.hash_hex_len {
                        break;
                    }
                    out.push(HEX[(byte >> 4) as usize]);
                    written += 1;
                    if written >= self.hash_hex_len {
                        break;
                    }
                    out.push(HEX[(byte & 0x0F) as usize]);
                    written += 1;
                }
            }
            PiiAction::Ff1Encrypt => {
                if let Some(ref cipher) = self.ff1
                    && cipher.encrypt_preserving_format_into(matched, out)
                {
                    return;
                }
                out.extend_from_slice(&rule.replacement);
            }
            PiiAction::DropField => {}
        }
    }
}

// ============================================================================
// Built-In Detector Table & Compliance Post-Validators (Zero-Alloc)
// ============================================================================

fn collect_builtin_pii_rules(
    cfg: &PiiConfig,
    patterns: &mut Vec<String>,
    rules: &mut Vec<CompiledRule>,
) {
    let builtins: [(bool, &str, PiiKind, &str, &str, PostValidator); 10] = [
        (
            cfg.detect_ssn,
            "ssn",
            PiiKind::Ssn,
            r"\b\d{3}-\d{2}-\d{4}\b",
            "[REDACTED:SSN]",
            PostValidator::Ssn,
        ),
        (
            cfg.detect_credit_card,
            "credit_card",
            PiiKind::CreditCard,
            r"\b(?:[3-6]\d{3}[ -]?\d{4}[ -]?\d{4}[ -]?\d{1,7}|3[47]\d{2}[ -]?\d{6}[ -]?\d{5})\b",
            "[REDACTED:CC]",
            PostValidator::CreditCardLuhn,
        ),
        (
            cfg.detect_jwt,
            "jwt",
            PiiKind::Jwt,
            r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
            "[REDACTED:JWT]",
            PostValidator::None,
        ),
        (
            cfg.detect_aws_key,
            "aws_key",
            PiiKind::AwsKey,
            r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b",
            "[REDACTED:AWS_KEY]",
            PostValidator::None,
        ),
        (
            cfg.detect_gcp_key,
            "gcp_key",
            PiiKind::GcpKey,
            r"\bAIza[0-9A-Za-z_-]{35}\b",
            "[REDACTED:GCP_KEY]",
            PostValidator::None,
        ),
        (
            cfg.detect_github_token,
            "github_token",
            PiiKind::GithubToken,
            r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b",
            "[REDACTED:GITHUB_TOKEN]",
            PostValidator::None,
        ),
        (
            cfg.detect_email,
            "email",
            PiiKind::Email,
            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,12}\b",
            "[REDACTED:EMAIL]",
            PostValidator::None,
        ),
        (
            cfg.detect_ipv4,
            "ipv4",
            PiiKind::Ipv4,
            r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b",
            "[REDACTED:IP]",
            PostValidator::None,
        ),
        (
            cfg.detect_phone,
            "phone",
            PiiKind::Phone,
            r"\b(?:\+?1[-.\s])?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b",
            "[REDACTED:PHONE]",
            PostValidator::None,
        ),
        (
            cfg.detect_email,
            "email",
            PiiKind::Email,
            r"\b[A-Za-z0-9._%+-]+%40[A-Za-z0-9.-]+\.[A-Za-z]{2,12}\b",
            "[REDACTED:EMAIL]",
            PostValidator::None,
        ),
    ];

    for (on, name, kind, pat, repl, validator) in builtins {
        if on {
            patterns.push(pat.to_owned());
            rules.push(CompiledRule::new(
                name,
                kind,
                cfg.default_action,
                repl.as_bytes(),
                cfg.mask_keep_last,
                validator,
            ));
        }
    }
}

#[inline]
fn is_subrange(inner: ByteRange, outer: ByteRange) -> bool {
    inner.start >= outer.start
        && u64::from(inner.start - outer.start) + u64::from(inner.len) <= u64::from(outer.len)
}

#[inline]
fn overlaps_any_window(windows: &[Window], start: usize, end: usize) -> bool {
    for w in windows {
        if w.start >= end {
            return false;
        }
        if w.end > start {
            return true;
        }
    }
    false
}

#[inline]
const fn is_ascii_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[inline]
fn is_ascii_word_boundary(input: &[u8], pos: usize) -> bool {
    let left_w = pos > 0 && is_ascii_word(input[pos - 1]);
    let right_w = pos < input.len() && is_ascii_word(input[pos]);
    left_w != right_w
}

/// The length of the JSON escape at the start of `text`, if it ends in a letter or digit.
#[inline]
fn escape_len(text: &[u8]) -> Option<usize> {
    match text {
        [b'\\', b'n' | b't' | b'r' | b'b' | b'f', ..] => Some(2),
        [b'\\', b'u', hex @ ..] if hex.len() >= 4 && hex[..4].iter().all(u8::is_ascii_hexdigit) => {
            Some(6)
        }
        _ => None,
    }
}

/// Where the last JSON escape ends, if that is in `from..=to`. The letter that ends an escape is
/// not part of the word that follows, and no built-in rule matches a backslash.
fn after_escape(input: &[u8], from: usize, to: usize) -> Option<usize> {
    let near = from.saturating_sub(6);
    let slash = near + memrchr(b'\\', &input[near..to])?;
    let end = slash + escape_len(&input[slash..])?;
    (from..=to).contains(&end).then_some(end)
}

const EMAIL_LOCAL: u8 = 1;
const EMAIL_DOMAIN: u8 = 2;

/// Which part of an e-mail address each byte can be in.
const EMAIL_BYTES: [u8; 256] = {
    let mut table = [0u8; 256];
    let mut b = 0u8;
    while b < 128 {
        if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-') {
            table[b as usize] = EMAIL_LOCAL | EMAIL_DOMAIN;
        } else if matches!(b, b'_' | b'%' | b'+') {
            table[b as usize] = EMAIL_LOCAL;
        }
        b += 1;
    }
    table
};

#[inline]
const fn is_email_local(b: u8) -> bool {
    EMAIL_BYTES[b as usize] & EMAIL_LOCAL != 0
}

#[inline]
const fn is_email_domain(b: u8) -> bool {
    EMAIL_BYTES[b as usize] & EMAIL_DOMAIN != 0
}

#[inline]
const fn is_jwt_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

/// Exact deterministic matcher for `\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,12}\b`
/// (ASCII / `unicode(false)` mode) anchored on `@` at `at` with search lower bound `cursor`.
#[inline]
pub(crate) fn match_email_at(input: &[u8], cursor: usize, at: usize) -> Option<(usize, usize)> {
    if let Some((start, end)) = match_short_email(input, cursor, at) {
        return Some((start, end));
    }
    match_any_email(input, cursor, at)
}

/// The common case of [`match_any_email`], where each side of the `@` is shorter than 16 bytes,
/// compared 16 bytes at once. `None` only means that a closer look is needed.
// (inlined, because handing the result over through memory costs as much as finding it)
#[inline(always)]
#[allow(clippy::inline_always)]
fn match_short_email(input: &[u8], cursor: usize, at: usize) -> Option<(usize, usize)> {
    let classes = |text: [u8; 16]| {
        let text = u8x16::from(text);
        let is = |b: u8| text.simd_eq(u8x16::splat(b));
        let from = |first: u8, count: u8, text: u8x16| {
            (text - u8x16::splat(first)).simd_lt(u8x16::splat(count))
        };
        let letter = from(b'a', 26, text | u8x16::splat(0x20));
        let dot = is(b'.');
        let domain = letter | from(b'0', 10, text) | dot | is(b'-');
        (letter, dot, domain, is(b'_') | is(b'%') | is(b'+'))
    };
    // With less than 16 bytes on one side, the ones past the `@` are shifted out.
    let near = &input[at.saturating_sub(16)..];
    let (_, _, domain, local) = classes(*near.first_chunk::<16>()?);
    let known = at.min(16);
    if known == 0 {
        return None;
    }
    let before = ((domain | local).to_bitmask() << (32 - known)).leading_ones() as usize;
    let start = at - before;
    // The byte before `start` is no address byte, so a word starts there if `start` is in one.
    if before == 16
        || start < cursor
        || !is_ascii_word(input[start])
        || (start > 0 && input[start - 1] == b'\\')
    {
        return None;
    }

    let after = &input[at + 1..];
    let (near, skip) = match after.first_chunk::<16>() {
        Some(near) => (near, 0),
        None => (input.last_chunk::<16>()?, 16 - after.len()),
    };
    let (letter, dot, domain, _) = classes(*near);
    let [letter, dot, domain] = [letter, dot, domain].map(|c| c.to_bitmask() >> skip);
    let len = domain.trailing_ones();
    let last_dot = (dot & ((1 << len) - 1)).checked_ilog2()?;
    let ending = len - last_dot - 1;
    let letters = (letter >> (last_dot + 1)).trailing_ones();
    let end = len as usize;
    (len < 16
        && last_dot > 0
        && (2..=12).contains(&ending)
        && letters >= ending
        && after.get(end) != Some(&b'_'))
    .then_some((start, at + 1 + end))
}

/// Where the text after a JSON escape starts whose letters an address at `left` would include.
/// Only when this must be an escape: in other text the letter belongs to the name, as in
/// `CORP\nancy@example.com`.
fn letter_after_escape(input: &[u8], left: usize) -> Option<usize> {
    /// JSON text has a quote before any escape, and the first one is near the start.
    const FIRST_QUOTE: usize = 4096;
    let before = &input[..left];
    let slashes = before.iter().rev().take_while(|&&b| b == b'\\').count();
    if slashes % 2 == 0 || memchr(b'"', &before[..left.min(FIRST_QUOTE)]).is_none() {
        return None;
    }
    Some(left - 1 + escape_len(&input[left - 1..])?)
}

fn match_any_email(input: &[u8], cursor: usize, at: usize) -> Option<(usize, usize)> {
    let mut left = at;
    while left > cursor && is_email_local(input[left - 1]) {
        left -= 1;
    }
    let word_start = |hidden: usize| {
        (left.max(hidden)..at).find(|&s| is_ascii_word_boundary(&input[hidden..], s - hidden))
    };
    let start = letter_after_escape(input, left)
        .and_then(word_start)
        .or_else(|| word_start(0))?;

    let mut right = at + 1;
    while right < input.len() && is_email_domain(input[right]) {
        right += 1;
    }
    let mut q = right;
    while q > at + 2 {
        let domain = &input[at + 1..q];
        let dot_rel = memrchr(b'.', domain)?;
        let dot = at + 1 + dot_rel;
        if dot > at + 1 {
            let mut tld_end = dot + 1;
            while tld_end < right && input[tld_end].is_ascii_alphabetic() {
                tld_end += 1;
            }
            let tld_len = tld_end - (dot + 1);
            if (2..=12).contains(&tld_len) && is_ascii_word_boundary(input, tld_end) {
                return Some((start, tld_end));
            }
        }
        q = dot;
    }
    None
}

/// Whether there may be an e-mail address with `%40` in place of its `@`.
#[inline]
pub(crate) fn has_web_email(input: &[u8]) -> bool {
    memchr_iter(b'%', input).any(|at| input[at + 1..].starts_with(b"40"))
}

/// The first e-mail address that starts at `from` or later and has its `@` in `part`.
#[inline]
fn next_email(input: &[u8], from: usize, part: Range<usize>) -> Option<(usize, usize)> {
    let mut cursor = part.start;
    let mut from = from;
    loop {
        let at = cursor + memchr(b'@', &input[cursor..part.end])?;
        if let Some((start, end)) = match_email_at(input, from, at) {
            return Some((start, end));
        }
        cursor = at + 1;
        from = cursor;
    }
}

/// Add a window, which starts at `escape` when that is known to be right after a JSON escape.
/// Windows that touch become one, except that none goes over an escape.
#[inline]
fn push_merged_window(
    windows: &mut Vec<Window>,
    trigger: u16,
    start: usize,
    end: usize,
    escape: Option<usize>,
) {
    let mut new = Window {
        start: escape.unwrap_or(start),
        end,
        triggers: trigger,
        after_escape: escape.is_some(),
    };
    while let Some(last) = windows.last_mut()
        && new.start <= last.end
    {
        new.end = new.end.max(last.end);
        new.triggers |= last.triggers;
        if new.after_escape && last.start < new.start {
            last.end = new.start;
            break;
        }
        new.start = if last.after_escape {
            last.start
        } else {
            new.start.min(last.start)
        };
        new.after_escape |= last.after_escape;
        windows.pop();
    }
    windows.push(new);
}

/// Every credit card rule starts with four digits, maybe a separator, and four more digits.
#[inline]
fn starts_like_card(text: &[u8]) -> bool {
    let Some((first, rest)) = text.split_first_chunk::<4>() else {
        return false;
    };
    let rest = match rest {
        [b' ' | b'-', rest @ ..] => rest,
        _ => rest,
    };
    let digits = |four: &[u8; 4]| four.iter().all(u8::is_ascii_digit);
    digits(first) && rest.first_chunk::<4>().is_some_and(digits)
}

#[inline]
#[allow(clippy::too_many_lines)]
fn inspect_trigger_pos(input: &[u8], pos: usize, bits: u16, windows: &mut Vec<Window>) {
    let len = input.len();
    // Where to go on looking for the end of a long token. Starting at `pos` each time would read
    // text that repeats the start of a token over and over.
    let reached = windows.last().map_or(0, |last| last.end);
    if (bits & TRIG_EMAIL) != 0
        && pos >= 1
        && pos + 5 <= len
        && is_email_local(input[pos - 1])
        && is_email_domain(input[pos + 1])
    {
        // A short address reaches as far as the loops below would go.
        let (ws, we) = match_short_email(input, 0, pos).unwrap_or_else(|| {
            let mut ws = pos - 1;
            while ws > 0 && is_email_local(input[ws - 1]) {
                ws -= 1;
            }
            let mut we = pos + 2;
            while we < len && is_email_domain(input[we]) {
                we += 1;
            }
            (ws, we)
        });
        // (the matcher looks for an escape itself)
        push_merged_window(windows, TRIG_EMAIL, ws, we, None);
    }
    if (bits & TRIG_WEB_EMAIL) != 0 && input[pos..].starts_with(b"%40") {
        let before = input[..pos].iter().rev();
        let start = pos - before.take_while(|&&b| is_email_local(b)).count();
        let after = input[pos + 3..].iter();
        let end = pos + 3 + after.take_while(|&&b| is_email_domain(b)).count();
        let escape = after_escape(input, start, pos);
        push_merged_window(windows, TRIG_WEB_EMAIL, start, end, escape);
    }
    // A card right after an escape that ends in a digit, which hides where the number starts.
    if (bits & TRIG_CC) != 0
        && input[pos] == b'\\'
        && let Some(skip) = escape_len(&input[pos..])
        && starts_like_card(&input[pos + skip..])
    {
        let start = pos + skip;
        push_merged_window(windows, TRIG_CC, start, (start + 24).min(len), Some(start));
    }
    let mut push = |trigger, start, end| {
        let escape = after_escape(input, start, pos);
        push_merged_window(windows, trigger, start, end, escape);
    };
    if (bits & TRIG_SSN) != 0
        && pos >= 3
        && pos + 8 <= len
        && input[pos + 3] == b'-'
        && [pos - 3..pos, pos + 1..pos + 3, pos + 4..pos + 8]
            .into_iter()
            .all(|part| input[part].iter().all(u8::is_ascii_digit))
    {
        push(TRIG_SSN, pos - 3, pos + 8);
    }
    if (bits & TRIG_CC) != 0
        && pos + 13 <= len
        && starts_like_card(&input[pos..])
        && (pos == 0 || !is_ascii_word(input[pos - 1]) || after_escape(input, pos, pos).is_some())
    {
        push(TRIG_CC, pos, (pos + 24).min(len));
    }
    if (bits & TRIG_JWT) != 0 && pos >= 14 && pos + 18 <= len && &input[pos - 3..pos] == b".ey" {
        let mut ws = pos - 3;
        while ws > 0 && is_jwt_char(input[ws - 1]) {
            ws -= 1;
        }
        let mut we = reached.max(pos + 1);
        while we < len && (is_jwt_char(input[we]) || input[we] == b'.') {
            we += 1;
        }
        push(TRIG_JWT, ws, we);
    }
    if (bits & TRIG_AWS) != 0
        && pos + 20 <= len
        && matches!(&input[pos..pos + 4], b"AKIA" | b"ASIA" | b"ABIA" | b"ACCA")
    {
        push(TRIG_AWS, pos, pos + 20);
    }
    if (bits & TRIG_GCP) != 0 && pos >= 2 && pos + 37 <= len && &input[pos - 2..pos + 2] == b"AIza"
    {
        push(TRIG_GCP, pos - 2, pos + 37);
    }
    if (bits & TRIG_GH) != 0 {
        if pos >= 3
            && pos + 37 <= len
            && matches!(
                &input[pos - 3..pos],
                b"ghp" | b"gho" | b"ghu" | b"ghs" | b"ghr"
            )
        {
            push(TRIG_GH, pos - 3, pos + 37);
        } else if pos >= 6
            && pos + 27 <= len
            && &input[pos - 6..pos] == b"github"
            && input[pos + 1..].starts_with(b"pat_")
        {
            let mut we = reached.max(pos + 5);
            while we < len && is_ascii_word(input[we]) {
                we += 1;
            }
            push(TRIG_GH, pos - 6, we);
        }
    }
    if (bits & TRIG_IPV4) != 0
        && pos >= 1
        && pos + 6 <= len
        && input[pos - 1].is_ascii_digit()
        && input[pos + 1].is_ascii_digit()
    {
        let mut ws = pos - 1;
        let min_ws = pos.saturating_sub(12);
        while ws > min_ws && (input[ws - 1].is_ascii_digit() || input[ws - 1] == b'.') {
            ws -= 1;
        }
        let mut we = pos + 2;
        let max_we = (pos + 14).min(len);
        while we < max_we && (input[we].is_ascii_digit() || input[we] == b'.') {
            we += 1;
        }
        push(TRIG_IPV4, ws, we);
    }
    if (bits & TRIG_PHONE) != 0
        && pos + 12 <= len
        && input[pos + 1].is_ascii_digit()
        && input[pos + 2].is_ascii_digit()
        && matches!(
            input[pos + 3],
            b'-' | b'.' | b' ' | b'\t' | b'\r' | b'\n' | 0x0b | 0x0c | b')'
        )
    {
        push(TRIG_PHONE, pos.saturating_sub(4), (pos + 15).min(len));
    }
}

/// Scan `input` once for bytes needed by active built-in detectors, populating `windows` with
/// sorted, disjoint byte ranges around confirmed candidate hits.
fn collect_trigger_windows(
    input: &[u8],
    triggers: &Triggers,
    has_web: bool,
    windows: &mut Vec<Window>,
) {
    const BLOCKS: usize = 16;
    windows.clear();
    let Triggers {
        on,
        byte_bits,
        wanted,
    } = triggers;
    if *on == 0 {
        return;
    }
    let mut inspect = |mut starts: u64, from: usize| {
        while starts != 0 {
            let pos = from + starts.trailing_zeros() as usize;
            starts &= starts - 1;
            inspect_trigger_pos(input, pos, byte_bits[usize::from(input[pos])], windows);
        }
    };
    if has_web {
        // (rare, and not what `find_starts` looks for)
        for pos in 0..input.len() {
            inspect(1, pos);
        }
        return;
    }
    let mut starts = [0u64; BLOCKS];
    let (whole, rest) = input.as_chunks::<64>();
    for (part, text) in whole.chunks(BLOCKS).enumerate() {
        find_starts(text, wanted, &mut starts);
        for (block, &starts) in starts[..text.len()].iter().enumerate() {
            inspect(starts, (part * BLOCKS + block) * 64);
        }
    }
    if rest.is_empty() {
        return;
    }
    // The last 64 bytes are read where they are, because reading a fresh copy has to wait for it.
    let mut padded = [0u8; 64];
    let (last, seen) = if let Some(last) = input.last_chunk::<64>() {
        (last, 64 - rest.len())
    } else {
        padded[..rest.len()].copy_from_slice(rest);
        (&padded, 0)
    };
    find_starts(std::slice::from_ref(last), wanted, &mut starts);
    inspect(starts[0] >> seen, whole.len() * 64);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KvRewrite {
    Clean,
    Redacted,
    Drop,
}

const fn rewritten(modified: bool) -> KvRewrite {
    if modified {
        KvRewrite::Redacted
    } else {
        KvRewrite::Clean
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProtoSchema {
    ExportLogs,
    ResourceLogs,
    ScopeLogs,
    LogRecord,
    ExportTraces,
    ResourceSpans,
    ScopeSpans,
    Span,
    SpanEvent,
    SpanLink,
    SpanStatus,
    ExportMetrics,
    ResourceMetrics,
    ScopeMetrics,
    Metric,
    NumberMetricData,
    NumberDataPoint,
    HistogramData,
    HistogramDataPoint,
    ExpHistogramData,
    ExpHistogramDataPoint,
    SummaryData,
    SummaryDataPoint,
    Exemplar,
    Resource,
    Scope,
    AnyValue,
    ArrayValue,
    KeyValueList,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProtoFieldAction {
    Copy,
    RedactBytes,
    KeyValue,
    Sub(ProtoSchema),
}

const fn proto_field_action(schema: ProtoSchema, field_num: u32) -> ProtoFieldAction {
    match (schema, field_num) {
        (ProtoSchema::ExportLogs, 1) => ProtoFieldAction::Sub(ProtoSchema::ResourceLogs),
        (
            ProtoSchema::ResourceLogs | ProtoSchema::ResourceSpans | ProtoSchema::ResourceMetrics,
            1,
        ) => ProtoFieldAction::Sub(ProtoSchema::Resource),
        (ProtoSchema::ResourceLogs, 2) => ProtoFieldAction::Sub(ProtoSchema::ScopeLogs),
        (ProtoSchema::ScopeLogs | ProtoSchema::ScopeSpans | ProtoSchema::ScopeMetrics, 1) => {
            ProtoFieldAction::Sub(ProtoSchema::Scope)
        }
        (ProtoSchema::ScopeLogs, 2) => ProtoFieldAction::Sub(ProtoSchema::LogRecord),
        (ProtoSchema::LogRecord, 5) | (ProtoSchema::ArrayValue, 1) => {
            ProtoFieldAction::Sub(ProtoSchema::AnyValue)
        }
        (ProtoSchema::ExportTraces, 1) => ProtoFieldAction::Sub(ProtoSchema::ResourceSpans),
        (ProtoSchema::ResourceSpans, 2) => ProtoFieldAction::Sub(ProtoSchema::ScopeSpans),
        (ProtoSchema::ScopeSpans, 2) => ProtoFieldAction::Sub(ProtoSchema::Span),
        (ProtoSchema::Span, 11) => ProtoFieldAction::Sub(ProtoSchema::SpanEvent),
        (ProtoSchema::Span, 13) => ProtoFieldAction::Sub(ProtoSchema::SpanLink),
        (ProtoSchema::Span, 15) => ProtoFieldAction::Sub(ProtoSchema::SpanStatus),
        (ProtoSchema::ExportMetrics, 1) => ProtoFieldAction::Sub(ProtoSchema::ResourceMetrics),
        (ProtoSchema::ResourceMetrics, 2) => ProtoFieldAction::Sub(ProtoSchema::ScopeMetrics),
        (ProtoSchema::ScopeMetrics, 2) => ProtoFieldAction::Sub(ProtoSchema::Metric),
        (ProtoSchema::Metric, 5 | 7) => ProtoFieldAction::Sub(ProtoSchema::NumberMetricData),
        (ProtoSchema::Metric, 9) => ProtoFieldAction::Sub(ProtoSchema::HistogramData),
        (ProtoSchema::Metric, 10) => ProtoFieldAction::Sub(ProtoSchema::ExpHistogramData),
        (ProtoSchema::Metric, 11) => ProtoFieldAction::Sub(ProtoSchema::SummaryData),
        (ProtoSchema::NumberMetricData, 1) => ProtoFieldAction::Sub(ProtoSchema::NumberDataPoint),
        (ProtoSchema::HistogramData, 1) => ProtoFieldAction::Sub(ProtoSchema::HistogramDataPoint),
        (ProtoSchema::ExpHistogramData, 1) => {
            ProtoFieldAction::Sub(ProtoSchema::ExpHistogramDataPoint)
        }
        (ProtoSchema::SummaryData, 1) => ProtoFieldAction::Sub(ProtoSchema::SummaryDataPoint),
        (ProtoSchema::NumberDataPoint, 5)
        | (ProtoSchema::HistogramDataPoint, 8)
        | (ProtoSchema::ExpHistogramDataPoint, 11) => ProtoFieldAction::Sub(ProtoSchema::Exemplar),
        (ProtoSchema::AnyValue, 5) => ProtoFieldAction::Sub(ProtoSchema::ArrayValue),
        (ProtoSchema::AnyValue, 6) => ProtoFieldAction::Sub(ProtoSchema::KeyValueList),
        (ProtoSchema::LogRecord, 3 | 12)
        | (ProtoSchema::Span, 3 | 5)
        | (ProtoSchema::SpanLink, 3)
        | (ProtoSchema::SpanEvent | ProtoSchema::SpanStatus, 2)
        | (ProtoSchema::Metric, 1..=3)
        | (ProtoSchema::Scope, 1 | 2)
        | (ProtoSchema::AnyValue, 1 | 7) => ProtoFieldAction::RedactBytes,
        (ProtoSchema::LogRecord, 6)
        | (ProtoSchema::Span | ProtoSchema::HistogramDataPoint, 9)
        | (ProtoSchema::SpanEvent | ProtoSchema::Scope, 3)
        | (ProtoSchema::SpanLink, 4)
        | (ProtoSchema::Metric, 12)
        | (
            ProtoSchema::NumberDataPoint | ProtoSchema::SummaryDataPoint | ProtoSchema::Exemplar,
            7,
        )
        | (
            ProtoSchema::ExpHistogramDataPoint | ProtoSchema::Resource | ProtoSchema::KeyValueList,
            1,
        ) => ProtoFieldAction::KeyValue,
        _ => ProtoFieldAction::Copy,
    }
}

/// Validate US Social Security Number format `AAA-GG-SSSS` against SSA allocation rules.
#[inline]
pub fn is_valid_us_ssn(raw: &[u8]) -> bool {
    if raw.len() != 11 || raw[3] != b'-' || raw[6] != b'-' {
        return false;
    }
    let Some(area) = parse_digits_u32(&raw[0..3]) else {
        return false;
    };
    let Some(group) = parse_digits_u32(&raw[4..6]) else {
        return false;
    };
    let Some(serial) = parse_digits_u32(&raw[7..11]) else {
        return false;
    };
    area != 0 && area != 666 && area < 900 && group != 0 && serial != 0
}

/// Validate a payment card number (13..=19 ASCII digits ignoring `-` and spaces) via exact Luhn.
#[inline]
pub fn is_valid_luhn_pan(raw: &[u8]) -> bool {
    let mut digits = [0u8; 24];
    let mut len = 0usize;
    for &b in raw {
        if b.is_ascii_digit() {
            if len >= 19 {
                return false;
            }
            digits[len] = b - b'0';
            len += 1;
        } else if b != b'-' && b != b' ' {
            return false;
        }
    }
    if !(13..=19).contains(&len) {
        return false;
    }
    let mut sum = 0u32;
    let mut double = false;
    for i in (0..len).rev() {
        let mut d = u32::from(digits[i]);
        if double {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        double = !double;
    }
    sum.is_multiple_of(10)
}

#[inline]
fn parse_digits_u32(slice: &[u8]) -> Option<u32> {
    let mut v = 0u32;
    for &b in slice {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v * 10 + u32::from(b - b'0');
    }
    Some(v)
}

// ============================================================================
// NIST SP 800-38G FF1 Format-Preserving Encryption (10-round AES Feistel, 0-alloc)
// ============================================================================

const FF1_MAX_DIGITS: usize = 64;

#[derive(Clone)]
enum AesKey {
    K128(Aes128),
    K256(Aes256),
}

impl AesKey {
    #[inline]
    fn encrypt_block(&self, block: &mut [u8; 16]) {
        let mut arr = Array::from(*block);
        match self {
            Self::K128(c) => c.encrypt_block(&mut arr),
            Self::K256(c) => c.encrypt_block(&mut arr),
        }
        block.copy_from_slice(arr.as_slice());
    }
}

/// Pure-safe (`#![forbid(unsafe_code)]`) **NIST SP 800-38G FF1** Format-Preserving Encryption
/// cipher over hardware-accelerated AES-128 / AES-256 (radix 10 digits or radix 36 alphanumeric).
#[derive(Clone)]
pub struct Ff1Cipher {
    key: AesKey,
    tweak: Vec<u8>,
}

impl fmt::Debug for Ff1Cipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ff1Cipher")
            .field("tweak_len", &self.tweak.len())
            .finish_non_exhaustive()
    }
}

impl Ff1Cipher {
    /// Construct an FF1 cipher from a 32-hex (AES-128) or 64-hex (AES-256) key and tweak bytes.
    ///
    /// # Errors
    /// Returns [`PiiError::InvalidFf1Key`] if hex decoding fails or length is not 16 or 32 bytes.
    pub fn from_hex(key_hex: &str, tweak: &[u8]) -> Result<Self, PiiError> {
        let raw = decode_hex(key_hex)?;
        let key = match raw.len() {
            16 => {
                let mut k = [0u8; 16];
                k.copy_from_slice(&raw);
                AesKey::K128(Aes128::new(&Array::from(k)))
            }
            32 => {
                let mut k = [0u8; 32];
                k.copy_from_slice(&raw);
                AesKey::K256(Aes256::new(&Array::from(k)))
            }
            other => {
                return Err(PiiError::InvalidFf1Key(format!(
                    "expected 16-byte (AES-128) or 32-byte (AES-256) key, got {other} bytes"
                )));
            }
        };
        Ok(Self {
            key,
            tweak: tweak.to_vec(),
        })
    }

    /// Encrypt numeric digits in `input` via FF1 (radix 10) while keeping punctuation (`-`, ` `)
    /// at their exact original positions, appending into `out` with zero heap allocations.
    pub fn encrypt_preserving_format_into(&self, input: &[u8], out: &mut Vec<u8>) -> bool {
        let mut digits = [0u8; FF1_MAX_DIGITS];
        let mut d_len = 0usize;
        for &b in input {
            if b.is_ascii_digit() {
                if d_len >= FF1_MAX_DIGITS {
                    return false;
                }
                digits[d_len] = b - b'0';
                d_len += 1;
            }
        }
        // NIST SP 800-38G radix 10 requires radix^n >= 1,000,000 -> n >= 6 digits.
        if d_len < 6 {
            return false;
        }
        if !self.ff1_transform_radix10(&mut digits[..d_len], true) {
            return false;
        }
        let mut idx = 0usize;
        for &b in input {
            if b.is_ascii_digit() {
                out.push(b'0' + digits[idx]);
                idx += 1;
            } else {
                out.push(b);
            }
        }
        true
    }

    /// Decrypt numeric digits previously encrypted by [`Self::encrypt_preserving_format_into`].
    pub fn decrypt_preserving_format_into(&self, input: &[u8], out: &mut Vec<u8>) -> bool {
        let mut digits = [0u8; FF1_MAX_DIGITS];
        let mut d_len = 0usize;
        for &b in input {
            if b.is_ascii_digit() {
                if d_len >= FF1_MAX_DIGITS {
                    return false;
                }
                digits[d_len] = b - b'0';
                d_len += 1;
            }
        }
        if d_len < 6 {
            return false;
        }
        if !self.ff1_transform_radix10(&mut digits[..d_len], false) {
            return false;
        }
        let mut idx = 0usize;
        for &b in input {
            if b.is_ascii_digit() {
                out.push(b'0' + digits[idx]);
                idx += 1;
            } else {
                out.push(b);
            }
        }
        true
    }

    fn cbc_mac_feed(&self, data: &[u8], cbc: &mut [u8; 16], buf: &mut [u8; 16], pos: &mut usize) {
        for &byte in data {
            buf[*pos] = byte;
            *pos += 1;
            if *pos == 16 {
                for i in 0..16 {
                    cbc[i] ^= buf[i];
                }
                self.key.encrypt_block(cbc);
                *pos = 0;
            }
        }
    }

    /// Exact NIST SP 800-38G FF1 10-round Feistel transform for radix 10 (`6 <= n <= 64`).
    fn ff1_transform_radix10(&self, digits: &mut [u8], encrypt: bool) -> bool {
        let total_len = digits.len();
        if !(6..=FF1_MAX_DIGITS).contains(&total_len) {
            return false;
        }
        let left_init = total_len / 2;
        let right_init = total_len - left_init;
        let b_bytes = (right_init * 3322).div_ceil(1000).div_ceil(8);
        let d_bytes = 4 * b_bytes.div_ceil(4) + 4;
        let tweak_len = self.tweak.len();

        let p_block = build_ff1_p_block(left_init, total_len, tweak_len);
        let pad_len = (16 - ((tweak_len + b_bytes + 1) % 16)) % 16;
        let mut base_cbc = [0u8; 16];
        let mut cur_block = [0u8; 16];
        let mut block_pos = 0usize;
        self.cbc_mac_feed(&p_block, &mut base_cbc, &mut cur_block, &mut block_pos);
        self.cbc_mac_feed(&self.tweak, &mut base_cbc, &mut cur_block, &mut block_pos);
        let zeros = [0u8; 16];
        self.cbc_mac_feed(
            &zeros[..pad_len],
            &mut base_cbc,
            &mut cur_block,
            &mut block_pos,
        );

        let mut left = [0u8; 32];
        let mut right = [0u8; 32];
        left[..left_init].copy_from_slice(&digits[..left_init]);
        right[..right_init].copy_from_slice(&digits[left_init..]);
        let mut left_len = left_init;
        let mut right_len = right_init;

        for step in 0..10u8 {
            let round = if encrypt { step } else { 9 - step };
            let (src_side, src_len, tgt_side, tgt_len) = if encrypt {
                (&right[..right_len], right_len, &left[..left_len], left_len)
            } else {
                (&left[..left_len], left_len, &right[..right_len], right_len)
            };

            let mut num_bytes = [0u8; 16];
            digits_to_be_bytes(src_side, &mut num_bytes[16 - b_bytes..]);

            let mut round_cbc = base_cbc;
            let mut round_buf = cur_block;
            let mut round_pos = block_pos;
            self.cbc_mac_feed(&[round], &mut round_cbc, &mut round_buf, &mut round_pos);
            self.cbc_mac_feed(
                &num_bytes[16 - b_bytes..],
                &mut round_cbc,
                &mut round_buf,
                &mut round_pos,
            );

            let mut expanded = [0u8; 32];
            expanded[..16].copy_from_slice(&round_cbc);
            if d_bytes > 16 {
                let mut blk = round_cbc;
                blk[15] ^= 1;
                self.key.encrypt_block(&mut blk);
                expanded[16..32].copy_from_slice(&blk);
            }

            let mut y_digits = [0u8; 32];
            be_bytes_mod_10_pow(&expanded[..d_bytes], &mut y_digits[..tgt_len]);

            let mut next_val = [0u8; 32];
            if encrypt {
                add_mod_10_pow(tgt_side, &y_digits[..tgt_len], &mut next_val[..tgt_len]);
                let mut saved = [0u8; 32];
                saved[..src_len].copy_from_slice(src_side);
                left[..src_len].copy_from_slice(&saved[..src_len]);
                left_len = src_len;
                right[..tgt_len].copy_from_slice(&next_val[..tgt_len]);
                right_len = tgt_len;
            } else {
                sub_mod_10_pow(tgt_side, &y_digits[..tgt_len], &mut next_val[..tgt_len]);
                let mut saved = [0u8; 32];
                saved[..src_len].copy_from_slice(src_side);
                right[..src_len].copy_from_slice(&saved[..src_len]);
                right_len = src_len;
                left[..tgt_len].copy_from_slice(&next_val[..tgt_len]);
                left_len = tgt_len;
            }
        }

        digits[..left_len].copy_from_slice(&left[..left_len]);
        digits[left_len..left_len + right_len].copy_from_slice(&right[..right_len]);
        true
    }
}

fn build_ff1_p_block(left_len: usize, total_len: usize, tweak_len: usize) -> [u8; 16] {
    let mut p_block = [0u8; 16];
    p_block[0] = 0x01;
    p_block[1] = 0x02;
    p_block[2] = 0x01;
    p_block[5] = 10; // radix = 10
    p_block[6] = 10; // 10 rounds
    #[allow(clippy::cast_possible_truncation)]
    {
        p_block[7] = (left_len & 0xFF) as u8;
    }
    let n32 = u32::try_from(total_len).unwrap_or(0);
    let t32 = u32::try_from(tweak_len).unwrap_or(0);
    p_block[8..12].copy_from_slice(&n32.to_be_bytes());
    p_block[12..16].copy_from_slice(&t32.to_be_bytes());
    p_block
}

/// Convert big-endian radix-10 digits (`len <= 32`) into big-endian bytes (`dst.len() <= 16`).
fn digits_to_be_bytes(digits: &[u8], dst: &mut [u8]) {
    dst.fill(0);
    for &d in digits {
        let mut carry = u16::from(d);
        for slot in dst.iter_mut().rev() {
            let v = u16::from(*slot) * 10 + carry;
            *slot = (v & 0xFF) as u8;
            carry = v >> 8;
        }
    }
}

/// Compute `NUM_256(bytes) mod 10^dst.len()` directly into big-endian radix-10 digits (`dst`).
fn be_bytes_mod_10_pow(bytes: &[u8], dst: &mut [u8]) {
    dst.fill(0);
    for &byte in bytes {
        let mut carry = u16::from(byte);
        for d in dst.iter_mut().rev() {
            let v = u16::from(*d) * 256 + carry;
            *d = (v % 10) as u8;
            carry = v / 10;
        }
    }
}

fn add_mod_10_pow(lhs: &[u8], rhs: &[u8], out: &mut [u8]) {
    let mut carry = 0u8;
    for i in (0..out.len()).rev() {
        let s = lhs[i] + rhs[i] + carry;
        if s >= 10 {
            out[i] = s - 10;
            carry = 1;
        } else {
            out[i] = s;
            carry = 0;
        }
    }
}

fn sub_mod_10_pow(lhs: &[u8], rhs: &[u8], out: &mut [u8]) {
    let mut borrow = 0u8;
    for i in (0..out.len()).rev() {
        let sub = rhs[i] + borrow;
        if lhs[i] >= sub {
            out[i] = lhs[i] - sub;
            borrow = 0;
        } else {
            out[i] = lhs[i] + 10 - sub;
            borrow = 1;
        }
    }
}

fn decode_hex(s: &str) -> Result<Vec<u8>, PiiError> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) || bytes.is_empty() {
        return Err(PiiError::InvalidFf1Key(
            "hex key must have even non-zero length".to_owned(),
        ));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, PiiError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(PiiError::InvalidFf1Key(format!(
            "invalid hex byte 0x{b:02x}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tape::EventKind;

    /// The hand-written e-mail matcher against the regex it stands for, on random text.
    #[test]
    fn email_matcher_finds_the_same_as_the_regex() {
        const BYTES: &[u8] = b"abzAZ09...__%+--@@@@ /\xc3\xa9\\\\\\nu\"";
        let regex = regex_automata::meta::Regex::builder()
            .syntax(
                regex_automata::util::syntax::Config::new()
                    .unicode(false)
                    .utf8(false),
            )
            .configure(regex_automata::meta::Config::new().utf8_empty(false))
            .build(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,12}\b")
            .unwrap();
        let mut seed = 0x2545_f491_4f6c_dd1d_u64;
        let mut random = move |below: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            usize::try_from(seed % below as u64).unwrap()
        };
        let mut found = 0;
        for round in 0..200_000 {
            let mut text: Vec<u8> = (0..random(70))
                .map(|_| BYTES[random(BYTES.len())])
                .collect();
            if round % 2 == 0 {
                let at = random(text.len() + 1);
                let name = &b"john.smith_9@mail-1.example.com"[random(12)..][..19];
                text.splice(at..at, name.iter().copied());
            }
            let (mut got, mut want) = (Vec::new(), Vec::new());
            let mut cursor = 0;
            while let Some((start, end)) = find_email(&regex, &text, cursor) {
                want.push((start, end));
                cursor = end;
            }
            cursor = 0;
            while let Some(at) = memchr(b'@', &text[cursor..]).map(|at| cursor + at) {
                if let Some((start, end)) = match_email_at(&text, cursor, at) {
                    got.push((start, end));
                    cursor = end;
                } else {
                    cursor = at + 1;
                }
            }
            found += got.len();
            assert_eq!(got, want, "{:?}", text.escape_ascii().to_string());
        }
        assert!(found > 10_000, "{found}");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn looking_only_near_triggers_finds_the_same_as_the_regex() {
        const PIECES: [&[u8]; 47] = [
            b"123-45-6789",
            b"078-05-1120",
            b"4111111111111111",
            b"4111 1111 1111 1111",
            b"5500-0000-0000-0004",
            b"3782 822463 10005",
            b"378282246310005",
            b"6011000990139424",
            b"4111",
            b"3456",
            b"55",
            b"000001234567",
            b"john.smith@example.com",
            b"a@b.co",
            b"@",
            b"@example.org",
            b"AKIAIOSFODNN7EXAMPLE",
            b"ASIA",
            b"AIzaSyA1234567890abcdefghijklmnopqrstuv",
            b"AIza",
            b"ghp_abcdefghijklmnopqrstuvwxyz0123456789",
            b"github_pat_11ABCDEFG0abcdefghijklmnop",
            b"gh",
            b"_",
            b"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl",
            b".eyJ",
            b"10.1.2.3",
            b"255.255.255.255",
            b"1.2.3",
            b"(555) 123-4567",
            b"1-555-123-4567",
            b"555.123.4567",
            b"-",
            b" ",
            b" ",
            b".",
            b"=",
            b"status=200 path=/api/v1/x_y ",
            b"\xc3\xa9",
            b"\xff",
            b"\\n",
            b"\\t",
            b"\\u003c",
            b"\\u00a0",
            b"\\u0009",
            b"\\\"",
            b"\\",
        ];
        const CUSTOM: [(&str, &str); 4] = [
            ("path", r"/api/v\d+"),
            ("digits", r"\d{3}[-.]\d+"),
            ("anything_at", r"[a-z.]+@"),
            ("maybe_nothing", r"(?:gh)?"),
        ];
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut random = move |below: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            usize::try_from(seed % below as u64).unwrap()
        };
        let mut redacted = 0;
        for on in 0..512u32 {
            let on = |detector: u32| on >> detector & 1 == 1;
            let cfg = PiiConfig {
                enabled: true,
                default_action: PiiAction::Mask,
                detect_ssn: on(0),
                detect_credit_card: on(1),
                detect_jwt: on(2),
                detect_aws_key: on(3),
                detect_gcp_key: on(4),
                detect_github_token: on(5),
                detect_email: on(6),
                detect_ipv4: on(7),
                detect_phone: on(8),
                custom_rules: CUSTOM[..random(CUSTOM.len() + 1)]
                    .iter()
                    .map(|&(name, pattern)| CustomPiiRule {
                        name: name.to_owned(),
                        pattern: pattern.to_owned(),
                        ..Default::default()
                    })
                    .collect(),
                ..Default::default()
            };
            let fw = PiiFirewall::compile(&cfg).unwrap();
            let regex = plain_regexes(&cfg);
            let mut cache = fw.new_cache();
            for _ in 0..100 {
                let mut text = Vec::new();
                for _ in 0..random(24) {
                    text.extend_from_slice(PIECES[random(PIECES.len())]);
                    if random(3) == 0 {
                        text.push(b' ');
                    }
                }
                let expected = redact_reference_full(&fw, &regex, &text);
                let actual = redact_fast_cached(&fw, &mut cache, &text);
                let shown = |(kind, text): &(u8, Vec<u8>)| (*kind, text.escape_ascii().to_string());
                assert_eq!(
                    shown(&actual),
                    shown(&expected),
                    "{} {cfg:?}",
                    text.escape_ascii()
                );
                redacted += usize::from(actual.0 == 1);
            }
        }
        assert!(redacted > 10_000, "{redacted}");
    }

    /// In JSON text a line end before a card number is the letter `n` after a backslash.
    #[test]
    fn json_escapes_are_not_part_of_the_word_that_follows() {
        let all = PiiConfig {
            enabled: true,
            detect_ipv4: true,
            detect_phone: true,
            ..Default::default()
        };
        let only_email = PiiConfig {
            detect_email: true,
            ..all_off_pii_config()
        };
        let secrets = [
            "john.smith_9@mail-1.example.com",
            "a-long-name.of-someone@a-long-name.example.com",
            "123-45-6789",
            "4111111111111111",
            "4111 1111 1111 1111",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl",
            "AKIAIOSFODNN7EXAMPLE",
            "AIzaSyA1234567890abcdefghijklmnopqrstuv",
            "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
            "github_pat_11ABCDEFG0abcdefghijklmnop",
            "10.1.2.3",
            "555-123-4567",
            "1-555-123-4567",
        ];
        let escapes = [
            r"\n", r"\t", r"\r", r"\b", r"\f", r"\u003c", r"\u00a0", r"\u0009", r"\\n",
        ];
        for (cfg, secrets) in [(&all, &secrets[..]), (&only_email, &secrets[..2])] {
            let fw = PiiFirewall::compile(cfg).unwrap();
            let mut cache = fw.new_cache();
            for secret in secrets {
                for escape in escapes {
                    for before in ["", "4111 1111 1111 1111", "a@b.co", "at 10.1.2.3"] {
                        let mut mask = |between: &str| {
                            let text = format!(r#"{{"m":"{before}{between}{secret}\n{secret}"}}"#);
                            let (_, masked) = redact_fast_cached(&fw, &mut cache, text.as_bytes());
                            String::from_utf8(masked).unwrap()
                        };
                        let masked = mask(escape);
                        assert!(!masked.contains(secret), "{masked}");
                        // (an address after a backslash that is text may include the letter)
                        if !(escape.starts_with(r"\\") && secret.contains('@')) {
                            assert_eq!(masked, mask("~").replacen('~', escape, 1));
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn a_name_after_a_backslash_is_masked_as_a_whole() {
        let fw = PiiFirewall::compile(&PiiConfig {
            enabled: true,
            ..Default::default()
        })
        .unwrap();
        let mut cache = fw.new_cache();
        for (text, name) in [
            (r"CORP\~", "u1234@corp.example"),
            (r"CORP\~ logged in", "nancy@corp.example"),
            (r#"{"user":"CORP\\~"}"#, "u1234@corp.example"),
            (r#"{"user":"CORP\\~"}"#, "nancy@corp.example"),
            // (nothing is left of the address without the escape)
            (r#"{"user":"\~"}"#, "u1234@corp.example"),
        ] {
            let (_, masked) =
                redact_fast_cached(&fw, &mut cache, text.replace('~', name).as_bytes());
            let want = text.replace('~', "[REDACTED:EMAIL]");
            assert_eq!(String::from_utf8(masked).unwrap(), want);
        }
    }

    #[test]
    fn repeated_starts_do_not_take_quadratic_time() {
        let fw = PiiFirewall::compile(&PiiConfig {
            enabled: true,
            detect_ipv4: true,
            detect_phone: true,
            custom_rules: vec![CustomPiiRule {
                name: "order".to_owned(),
                pattern: r"order-\d+".to_owned(),
                ..Default::default()
            }],
            ..Default::default()
        })
        .unwrap();
        let mut cache = fw.new_cache();
        let started = std::time::Instant::now();
        for piece in [
            ".eyJ",
            "eyJ.",
            "github_pat_",
            "ghp_",
            "a@",
            "a@a.",
            "a.",
            "@",
            "1.",
            "123-45-",
            "4111 ",
            "4111",
            "AKIA",
            "AIza",
            "555-",
            "\\na@b.co",
            "\\\\",
        ] {
            let text = piece.repeat((1 << 20) / piece.len());
            let _ = fw.mask_body(text.as_bytes(), &mut cache, &mut Vec::new());
        }
        // (less than a second; quadratic work would take many minutes)
        assert!(started.elapsed().as_secs() < 60);
    }

    #[test]
    fn single_pass_pii_mask_hash_ff1_drop_and_clean_fast_path() {
        let cfg = PiiConfig {
            enabled: true,
            default_action: PiiAction::Mask,
            detect_ipv4: true,
            detect_phone: true,
            ..Default::default()
        };
        let fw = PiiFirewall::compile(&cfg).unwrap();
        assert!(fw.is_enabled());

        let mut scratch = Vec::with_capacity(512);
        // Clean text returns Borrowed with 0 matches
        let clean =
            b"GET /healthz status=200 latency_ms=4 trace=000-00-0000 card=4111-1111-1111-1112";
        assert!(matches!(
            fw.redact_slice(clean, &mut scratch),
            RedactOutcome::Clean(Cow::Borrowed(_))
        ));

        // Multiple PII classes redacted in ONE single linear pass.
        // Build synthetic test tokens dynamically so static secret scanners do not
        // flag unit-test fixtures as leaked credentials.
        let fake_aws = ["AK", "IA", "IOSFODNN7EXAMPLE"].concat();
        let fake_gcp = ["AI", "za", "00000000000000000000000000000000000"].concat();
        let fake_gh = ["gh", "p_", "000000000000000000000000000000000000"].concat();
        let fake_jwt = [
            "ey",
            "JhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        ]
        .concat();
        let sensitive = format!(
            "user=alice@example.com ssn=123-45-6789 card=4111-1111-1111-1111 aws={fake_aws} gcp={fake_gcp} gh={fake_gh} jwt={fake_jwt} ip=198.51.100.7 phone=415-555-2671"
        );
        let res = fw.redact_slice(sensitive.as_bytes(), &mut scratch);
        assert!(matches!(res, RedactOutcome::Redacted { matches: 9 }));
        let out = String::from_utf8(scratch.clone()).unwrap();
        assert!(out.contains("[REDACTED:EMAIL]"));
        assert!(out.contains("[REDACTED:SSN]"));
        assert!(out.contains("[REDACTED:CC]"));
        assert!(out.contains("[REDACTED:AWS_KEY]"));
        assert!(out.contains("[REDACTED:GCP_KEY]"));
        assert!(out.contains("[REDACTED:GITHUB_TOKEN]"));
        assert!(out.contains("[REDACTED:JWT]"));
        assert!(out.contains("[REDACTED:IP]"));
        assert!(out.contains("[REDACTED:PHONE]"));
        assert!(!out.contains("123-45-6789"));
        assert!(!out.contains("4111-1111-1111-1111"));

        // Keep-last-4 format-preserving mask
        let keep4 = PiiFirewall::compile(&PiiConfig {
            enabled: true,
            mask_keep_last: 4,
            ..Default::default()
        })
        .unwrap();
        assert!(matches!(
            keep4.redact_slice(b"ssn=123-45-6789", &mut scratch),
            RedactOutcome::Redacted { matches: 1 }
        ));
        assert_eq!(scratch, b"ssn=***-**-6789");

        // Deterministic salted SHA-256 hash
        let hashed = PiiFirewall::compile(&PiiConfig {
            enabled: true,
            default_action: PiiAction::Sha256Hash,
            hash_salt: "tenant-prod-salt".to_owned(),
            hash_hex_len: 16,
            ..Default::default()
        })
        .unwrap();
        let mut h1 = Vec::new();
        let mut h2 = Vec::new();
        assert!(matches!(
            hashed.redact_slice(b"alice@example.com", &mut h1),
            RedactOutcome::Redacted { matches: 1 }
        ));
        assert!(matches!(
            hashed.redact_slice(b"alice@example.com", &mut h2),
            RedactOutcome::Redacted { matches: 1 }
        ));
        assert_eq!(h1, h2);
        assert!(h1.starts_with(b"sha256:"));
        assert_eq!(h1.len(), "sha256:".len() + 16);
    }

    #[test]
    fn nist_ff1_fpe_is_bijective_format_preserving_and_matches_nist_vector() {
        // NIST SP 800-38G Sample #1: AES-128, radix=10, T="", X="0123456789" -> "2433477484"
        let nist = Ff1Cipher::from_hex("2B7E151628AED2A6ABF7158809CF4F3C", b"").unwrap();
        let mut ct = Vec::new();
        assert!(nist.encrypt_preserving_format_into(b"0123456789", &mut ct));
        assert_eq!(
            String::from_utf8(ct.clone()).unwrap(),
            "2433477484",
            "must match official NIST SP 800-38G FF1 Sample #1 vector exactly!"
        );
        let mut pt = Vec::new();
        assert!(nist.decrypt_preserving_format_into(&ct, &mut pt));
        assert_eq!(pt, b"0123456789");

        // NIST SP 800-38G Sample #2: AES-128, radix=10, T=39383736353433323130, X="0123456789" -> "6124200773"
        let nist2 = Ff1Cipher::from_hex("2B7E151628AED2A6ABF7158809CF4F3C", b"9876543210").unwrap();
        let mut ct2 = Vec::new();
        assert!(nist2.encrypt_preserving_format_into(b"0123456789", &mut ct2));
        assert_eq!(
            String::from_utf8(ct2.clone()).unwrap(),
            "6124200773",
            "must match official NIST SP 800-38G FF1 Sample #2 vector with tweak!"
        );

        // AES-256 format-preserving round-trip on formatted PAN & SSN
        let aes256 = Ff1Cipher::from_hex(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
            b"prod-pci",
        )
        .unwrap();
        for sample in [b"4111-1111-1111-1111".as_slice(), b"123-45-6789"] {
            let mut enc = Vec::new();
            let mut dec = Vec::new();
            assert!(aes256.encrypt_preserving_format_into(sample, &mut enc));
            assert_eq!(enc.len(), sample.len());
            assert_ne!(enc.as_slice(), sample);
            assert!(aes256.decrypt_preserving_format_into(&enc, &mut dec));
            assert_eq!(dec.as_slice(), sample);
        }
    }

    #[test]
    fn redact_event_integrates_with_event_tape_custom_rules_drop_field_and_metrics() {
        let cfg = PiiConfig {
            enabled: true,
            default_action: PiiAction::Ff1Encrypt,
            ff1_key_hex: "2B7E151628AED2A6ABF7158809CF4F3C".to_owned(),
            custom_rules: vec![CustomPiiRule {
                name: "internal_secret".to_owned(),
                pattern: r"SECRET_[0-9]{6}".to_owned(),
                action: PiiAction::DropField,
                replacement: String::new(),
                keep_last: 0,
            }],
            ..Default::default()
        };
        let fw = PiiFirewall::compile(&cfg).unwrap();
        let mut tape = EventTape::default();
        let ev = tape.push_event(EventKind::Log, 0, 9, b"pay", b"pan=4111-1111-1111-1111");
        tape.set_str(ev, b"ssn", b"123-45-6789");
        tape.set_str(ev, b"secret_hdr", b"token=SECRET_987654");
        tape.set_str(ev, b"trace_id", b"123-45-6789"); // skipped via skip_fields!

        let mut scratch = Vec::with_capacity(256);
        let hits = fw.redact_event(&mut tape, ev, &mut scratch);
        assert_eq!(hits, 3);
        assert_ne!(
            tape.slice(tape.event(ev).unwrap().body),
            b"pan=4111-1111-1111-1111"
        );
        assert_ne!(tape.get_str(ev, b"ssn").unwrap(), b"123-45-6789");
        assert_eq!(tape.get_str(ev, b"ssn").unwrap().len(), 11);
        assert!(tape.get_str(ev, b"secret_hdr").is_none());
        assert_eq!(
            tape.get_str(ev, b"trace_id"),
            Some(b"123-45-6789".as_slice())
        );

        let mut prom = String::new();
        fw.metrics().render_prometheus(&mut prom);
        assert!(prom.contains("hallow_pii_events_scanned_total 1"));
        assert!(prom.contains("hallow_pii_fields_dropped_total 1"));
    }

    #[test]
    fn a_masked_list_or_object_stays_one() {
        let fw = PiiFirewall::compile(&PiiConfig {
            enabled: true,
            ..Default::default()
        })
        .unwrap();
        let mut tape = EventTape::default();
        let ev = tape.push_event(EventKind::Log, 0, 9, b"shop", b"paid");
        for (name, json) in [
            (&b"user"[..], r#"{"mail":"ann@example.com","n":1}"#),
            (b"mails", r#"["ann@example.com","none"]"#),
            (b"cards", "[4111111111111111]"),
        ] {
            let text = tape.push_bytes(json.as_bytes());
            tape.set_field(ev, name, FieldValue::Json(text));
        }
        assert_eq!(fw.redact_event(&mut tape, ev, &mut Vec::new()), 3);
        let mut out = Vec::new();
        tape.serialize_json_into(ev, &mut out);
        let log: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(log["user"]["n"], 1, "{log}");
        assert_eq!(log["mails"][1], "none", "{log}");
        // This is no JSON any more, so it is a text.
        assert!(log["cards"].as_str().unwrap().starts_with('['), "{log}");
        assert!(!log.to_string().contains("ann@") && !log.to_string().contains("4111111111111111"));
    }

    #[test]
    fn validators_and_error_paths_handle_bad_keys_regexes_and_disabled_mode() {
        assert!(!is_valid_us_ssn(b"000-12-3456"));
        assert!(!is_valid_us_ssn(b"666-12-3456"));
        assert!(!is_valid_us_ssn(b"900-12-3456"));
        assert!(!is_valid_us_ssn(b"123-00-3456"));
        assert!(!is_valid_us_ssn(b"123-45-0000"));
        assert!(is_valid_us_ssn(b"123-45-6789"));

        assert!(is_valid_luhn_pan(b"4111-1111-1111-1111"));
        assert!(!is_valid_luhn_pan(b"4111-1111-1111-1112"));
        assert!(!is_valid_luhn_pan(b"12345"));

        // Disabled firewall is a zero-cost no-op
        let off = PiiFirewall::compile(&PiiConfig::default()).unwrap();
        assert!(!off.is_enabled());
        let mut scratch = Vec::new();
        assert!(matches!(
            off.redact_slice(b"123-45-6789", &mut scratch),
            RedactOutcome::Clean(_)
        ));

        // Invalid custom regex & invalid FF1 keys return clean typed PiiError
        let bad_rx = PiiConfig {
            enabled: true,
            custom_rules: vec![CustomPiiRule {
                name: "broken".to_owned(),
                pattern: "[unclosed".to_owned(),
                action: PiiAction::Mask,
                replacement: String::new(),
                keep_last: 0,
            }],
            ..Default::default()
        };
        assert!(
            PiiFirewall::compile(&bad_rx)
                .unwrap_err()
                .to_string()
                .contains("invalid PII regex")
        );

        let missing_key = PiiConfig {
            enabled: true,
            default_action: PiiAction::Ff1Encrypt,
            ..Default::default()
        };
        assert!(
            PiiFirewall::compile(&missing_key)
                .unwrap_err()
                .to_string()
                .contains("invalid FF1")
        );
        assert!(Ff1Cipher::from_hex("abc", b"").is_err());
        assert!(Ff1Cipher::from_hex("zzzz", b"").is_err());
        assert!(Ff1Cipher::from_hex("01020304", b"").is_err());

        // Cached scan, empty slice, Debug impls, FF1 fallback on non-numeric matches, DropField on body
        let fw_cache = PiiFirewall::compile(&PiiConfig {
            enabled: true,
            default_action: PiiAction::Ff1Encrypt,
            ff1_key_hex: "2B7E151628AED2A6ABF7158809CF4F3C".to_owned(),
            custom_rules: vec![CustomPiiRule {
                name: "drop_body".to_owned(),
                pattern: "DROP_ME".to_owned(),
                action: PiiAction::DropField,
                replacement: "X".to_owned(),
                keep_last: 0,
            }],
            ..Default::default()
        })
        .unwrap();
        let mut cache = fw_cache.new_cache();
        assert!(format!("{fw_cache:?}").contains("PiiFirewall"));
        assert!(format!("{cache:?}").contains("PiiCache"));
        assert!(matches!(
            fw_cache.redact_slice_cached(b"", &mut cache),
            RedactOutcome::Clean(_)
        ));
        // Email has <6 digits so FF1 falls back cleanly to static mask token
        assert!(matches!(
            fw_cache.redact_slice_cached(b"alice@example.com", &mut cache),
            RedactOutcome::Redacted { matches: 1 }
        ));
        assert_eq!(cache.scratch, b"[REDACTED:EMAIL]");

        let mut tape = EventTape::default();
        let ev = tape.push_event(EventKind::Log, 0, 9, b"s", b"DROP_ME now");
        tape.set_field(ev, b"n", FieldValue::Int(42));
        tape.set_str(ev, b"empty", b"");
        let hits = fw_cache.redact_event(&mut tape, ev, &mut scratch);
        assert_eq!(hits, 1);
        assert!(tape.slice(tape.event(ev).unwrap().body).is_empty());
        assert_eq!(off.redact_event(&mut tape, ev, &mut scratch), 0);

        let cipher = Ff1Cipher::from_hex("2B7E151628AED2A6ABF7158809CF4F3C", b"").unwrap();
        assert!(format!("{cipher:?}").contains("Ff1Cipher"));
        assert!(!cipher.encrypt_preserving_format_into(b"123", &mut scratch));
        assert!(!cipher.decrypt_preserving_format_into(b"123", &mut scratch));
        assert!(!is_valid_luhn_pan(b"123456789012345678901"));
        assert!(!is_valid_luhn_pan(b"4111-1111-1111-111a"));
        assert!(!is_valid_us_ssn(b"abc-de-fghi"));
        assert!(!is_valid_us_ssn(b"12345"));
    }

    #[test]
    fn card_numbers_that_are_numbers_are_masked() {
        use opentelemetry_proto::tonic::common::v1::{
            AnyValue, ArrayValue, any_value::Value as Any,
        };
        use prost::Message as _;
        const CARD: i64 = 4_111_111_111_111_111;
        const TIME: i64 = 1_776_000_020_123;

        let whole = |n: i64| AnyValue {
            value: Some(Any::IntValue(n)),
        };
        let firewall = |action, custom: &str| {
            let rule = CustomPiiRule {
                name: "customer".to_owned(),
                pattern: custom.to_owned(),
                action,
                replacement: String::new(),
                keep_last: 0,
            };
            PiiFirewall::compile(&PiiConfig {
                enabled: true,
                default_action: action,
                skip_fields: vec!["order".to_owned()],
                custom_rules: if custom.is_empty() {
                    vec![]
                } else {
                    vec![rule]
                },
                ..Default::default()
            })
            .unwrap()
        };
        let fw = firewall(PiiAction::Mask, "");
        let mut cache = fw.new_cache();
        for (key, number, want) in [
            ("card", CARD, "[REDACTED:CC]"),
            ("order", CARD, "4111111111111111"),
            ("card", CARD + 1, "4111111111111112"),
            ("at", TIME, "1776000020123"),
            ("n", 7, "7"),
        ] {
            let mut tape = EventTape::with_capacity(256, 8, 1);
            let ev = tape.push_event(EventKind::Log, 1, 9, b"shop", b"paid");
            tape.set_field(ev, key.as_bytes(), FieldValue::Int(number));
            fw.redact_event(&mut tape, ev, &mut Vec::new());
            let is_masked = want.starts_with('[');
            let kept = tape.get_field(ev, key.as_bytes()) == Some(FieldValue::Int(number));
            assert_eq!(kept, !is_masked, "{key} {number}");

            let any = whole(number).encode_to_vec();
            let text = fw.mask_value(key.as_bytes(), Value::Any(&any), &mut cache);
            assert_eq!(text.unwrap(), want.as_bytes(), "{key} {number}");
            let still = fw.mask_any(key.as_bytes(), &any, &mut cache).unwrap();
            assert_eq!(value_text(&still), want.as_bytes(), "{key} {number}");
            let list = AnyValue {
                value: Some(Any::ArrayValue(ArrayValue {
                    values: vec![whole(1), whole(number)],
                })),
            };
            let list = list.encode_to_vec();
            let masked = fw.mask_any(key.as_bytes(), &list, &mut cache).unwrap();
            let text = String::from_utf8(value_text(&masked).into_owned()).unwrap();
            assert_eq!(text.contains("REDACTED"), is_masked, "{key} {text}");
            assert_eq!(
                text.contains(&number.to_string()),
                !is_masked,
                "{key} {text}"
            );
        }

        let card = whole(CARD).encode_to_vec();
        let fw = firewall(PiiAction::DropField, "");
        assert_eq!(fw.mask_any(b"card", &card, &mut fw.new_cache()), None);
        // (a rule of your own can be for short numbers)
        let fw = firewall(PiiAction::Mask, r"\b77\d{4}\b");
        let customer = whole(771_234).encode_to_vec();
        let text = fw.mask_value(b"id", Value::Any(&customer), &mut fw.new_cache());
        assert_eq!(text.unwrap(), b"[REDACTED:CUSTOMER]".as_slice());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn redact_otlp_wire_masks_logs_traces_and_metrics_without_corrupting_protobuf() {
        use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
        use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
        use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
        use opentelemetry_proto::tonic::common::v1::{
            AnyValue, ArrayValue, KeyValue, KeyValueList, any_value,
        };
        use opentelemetry_proto::tonic::logs::v1::{LogRecord, ResourceLogs, ScopeLogs};
        use opentelemetry_proto::tonic::metrics::v1::{
            Gauge, Metric, NumberDataPoint, ResourceMetrics, ScopeMetrics, metric,
            number_data_point,
        };
        use opentelemetry_proto::tonic::resource::v1::Resource;
        use opentelemetry_proto::tonic::trace::v1::{
            ResourceSpans, ScopeSpans, Span, Status, span,
        };
        use prost::Message as _;

        let kv = |k: &str, v: &str| KeyValue {
            key: k.to_owned(),
            value: Some(AnyValue {
                value: Some(any_value::Value::StringValue(v.to_owned())),
            }),
            ..Default::default()
        };

        let fw = PiiFirewall::compile(&PiiConfig {
            enabled: true,
            ..Default::default()
        })
        .unwrap();

        let email = "alice.secret@example.com";
        let card = "4111-1111-1111-1111";

        // 1) Logs: body, attributes, nested kvlist/array, and resource attributes
        let log_req = ExportLogsServiceRequest {
            resource_logs: vec![ResourceLogs {
                resource: Some(Resource {
                    attributes: vec![kv("service.name", "billing"), kv("owner", email)],
                    ..Default::default()
                }),
                scope_logs: vec![ScopeLogs {
                    log_records: vec![LogRecord {
                        body: Some(AnyValue {
                            value: Some(any_value::Value::StringValue(format!(
                                "charged {email} card={card}"
                            ))),
                        }),
                        attributes: vec![
                            kv("customer_email", email),
                            KeyValue {
                                key: "nested".to_owned(),
                                value: Some(AnyValue {
                                    value: Some(any_value::Value::ArrayValue(ArrayValue {
                                        values: vec![AnyValue {
                                            value: Some(any_value::Value::KvlistValue(
                                                KeyValueList {
                                                    values: vec![kv("pan", card)],
                                                },
                                            )),
                                        }],
                                    })),
                                }),
                                ..Default::default()
                            },
                        ],
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            }],
        };
        let log_wire = log_req.encode_to_vec();
        let masked_logs = fw.redact_otlp_logs(&log_wire);
        assert!(!String::from_utf8_lossy(&masked_logs).contains(email));
        assert!(!String::from_utf8_lossy(&masked_logs).contains(card));
        let decoded_logs = ExportLogsServiceRequest::decode(masked_logs.as_ref()).unwrap();
        assert_eq!(
            decoded_logs.resource_logs[0].scope_logs[0]
                .log_records
                .len(),
            1
        );

        // 2) Traces: span name, attributes, event, link, status message, resource
        let trace_req = ExportTraceServiceRequest {
            resource_spans: vec![ResourceSpans {
                resource: Some(Resource {
                    attributes: vec![kv("service.name", "checkout"), kv("user", email)],
                    ..Default::default()
                }),
                scope_spans: vec![ScopeSpans {
                    spans: vec![Span {
                        trace_id: vec![1u8; 16],
                        span_id: vec![2u8; 8],
                        name: format!("POST /pay/{email}"),
                        attributes: vec![kv("card", card)],
                        events: vec![span::Event {
                            name: format!("charged {card}"),
                            attributes: vec![kv("receipt_to", email)],
                            ..Default::default()
                        }],
                        links: vec![span::Link {
                            attributes: vec![kv("ref_email", email)],
                            ..Default::default()
                        }],
                        status: Some(Status {
                            message: format!("declined {card} for {email}"),
                            code: 2,
                        }),
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            }],
        };
        let trace_wire = trace_req.encode_to_vec();
        let masked_traces = fw.redact_otlp_traces(&trace_wire);
        assert!(!String::from_utf8_lossy(&masked_traces).contains(email));
        assert!(!String::from_utf8_lossy(&masked_traces).contains(card));
        let decoded_traces = ExportTraceServiceRequest::decode(masked_traces.as_ref()).unwrap();
        assert_eq!(
            decoded_traces.resource_spans[0].scope_spans[0].spans[0].trace_id,
            vec![1u8; 16]
        );

        // 3) Metrics: resource, metric description, datapoint attributes
        let metric_req = ExportMetricsServiceRequest {
            resource_metrics: vec![ResourceMetrics {
                resource: Some(Resource {
                    attributes: vec![kv("service.name", "payments"), kv("owner", email)],
                    ..Default::default()
                }),
                scope_metrics: vec![ScopeMetrics {
                    metrics: vec![Metric {
                        name: "payments_total".to_owned(),
                        description: format!("charges for {email}"),
                        data: Some(metric::Data::Gauge(Gauge {
                            data_points: vec![NumberDataPoint {
                                attributes: vec![kv("email", email), kv("pan", card)],
                                value: Some(number_data_point::Value::AsDouble(1.0)),
                                ..Default::default()
                            }],
                        })),
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            }],
        };
        let metric_wire = metric_req.encode_to_vec();
        let masked_metrics = fw.redact_otlp_metrics(&metric_wire);
        assert!(!String::from_utf8_lossy(&masked_metrics).contains(email));
        assert!(!String::from_utf8_lossy(&masked_metrics).contains(card));
        let decoded_metrics = ExportMetricsServiceRequest::decode(masked_metrics.as_ref()).unwrap();
        assert_eq!(
            decoded_metrics.resource_metrics[0].scope_metrics[0].metrics[0].name,
            "payments_total"
        );

        // Clean payload returns Cow::Borrowed (zero copy)
        let clean_log = ExportLogsServiceRequest {
            resource_logs: vec![ResourceLogs {
                scope_logs: vec![ScopeLogs {
                    log_records: vec![LogRecord {
                        body: Some(AnyValue {
                            value: Some(any_value::Value::StringValue("healthy ok".to_owned())),
                        }),
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            }],
        }
        .encode_to_vec();
        assert!(matches!(fw.redact_otlp_logs(&clean_log), Cow::Borrowed(_)));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn otlp_wire_redaction_covers_exemplars_trace_state_preserves_parent_span_id_and_nested_depths()
    {
        use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
        use opentelemetry_proto::tonic::collector::metrics::v1::ExportMetricsServiceRequest;
        use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
        use opentelemetry_proto::tonic::common::v1::{AnyValue, KeyValue, KeyValueList, any_value};
        use opentelemetry_proto::tonic::logs::v1::{LogRecord, ResourceLogs, ScopeLogs};
        use opentelemetry_proto::tonic::metrics::v1::{
            Exemplar, Gauge, Metric, NumberDataPoint, ResourceMetrics, ScopeMetrics, exemplar,
            metric, number_data_point,
        };
        use opentelemetry_proto::tonic::trace::v1::{ResourceSpans, ScopeSpans, Span, span};
        use prost::Message as _;

        let fw = PiiFirewall::compile(&PiiConfig {
            enabled: true,
            detect_email: true,
            ..Default::default()
        })
        .unwrap();

        let kv = |k: &str, v: &str| KeyValue {
            key: k.to_owned(),
            value: Some(AnyValue {
                value: Some(any_value::Value::StringValue(v.to_owned())),
            }),
            ..Default::default()
        };

        // 1) Email in Metric Exemplar.filtered_attributes (field 7)
        let ex_email = "exemplar.user@example.com";
        let metric_req = ExportMetricsServiceRequest {
            resource_metrics: vec![ResourceMetrics {
                scope_metrics: vec![ScopeMetrics {
                    metrics: vec![Metric {
                        name: "latency_ms".to_owned(),
                        data: Some(metric::Data::Gauge(Gauge {
                            data_points: vec![NumberDataPoint {
                                value: Some(number_data_point::Value::AsDouble(42.0)),
                                exemplars: vec![Exemplar {
                                    filtered_attributes: vec![kv("actor", ex_email)],
                                    span_id: vec![0xAA; 8],
                                    trace_id: vec![0xBB; 16],
                                    value: Some(exemplar::Value::AsDouble(42.0)),
                                    ..Default::default()
                                }],
                                ..Default::default()
                            }],
                        })),
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            }],
        };
        let metric_wire = metric_req.encode_to_vec();
        let masked_metrics = fw.redact_otlp_metrics(&metric_wire);
        assert!(
            !String::from_utf8_lossy(&masked_metrics).contains(ex_email),
            "Exemplar.filtered_attributes (field 7) must be redacted"
        );
        let decoded_m = ExportMetricsServiceRequest::decode(masked_metrics.as_ref()).unwrap();
        let Some(metric::Data::Gauge(g)) =
            &decoded_m.resource_metrics[0].scope_metrics[0].metrics[0].data
        else {
            panic!("expected gauge");
        };
        let ex_val = match g.data_points[0].exemplars[0].filtered_attributes[0]
            .value
            .as_ref()
            .and_then(|v| v.value.as_ref())
        {
            Some(any_value::Value::StringValue(s)) => s.as_str(),
            other => panic!("unexpected exemplar value: {other:?}"),
        };
        assert_eq!(ex_val, "[REDACTED:EMAIL]");
        assert_eq!(g.data_points[0].exemplars[0].span_id, vec![0xAA; 8]);
        assert_eq!(g.data_points[0].exemplars[0].trace_id, vec![0xBB; 16]);

        // 2) Email in Span.trace_state (field 3) and Span.Link.trace_state (field 3);
        //    Span.parent_span_id (field 4) contains bytes that match the email regex ("a@b.co!!")
        //    and MUST remain byte-identical!
        let span_ts_email = "span.ts@example.com";
        let link_ts_email = "link.ts@example.com";
        let parent_id_email_bytes = b"a@b.co!!".to_vec();
        let trace_req = ExportTraceServiceRequest {
            resource_spans: vec![ResourceSpans {
                scope_spans: vec![ScopeSpans {
                    spans: vec![Span {
                        trace_id: vec![1u8; 16],
                        span_id: vec![2u8; 8],
                        trace_state: format!("vendor={span_ts_email}"),
                        parent_span_id: parent_id_email_bytes.clone(),
                        name: "GET /checkout".to_owned(),
                        links: vec![span::Link {
                            trace_id: vec![3u8; 16],
                            span_id: vec![4u8; 8],
                            trace_state: format!("link={link_ts_email}"),
                            ..Default::default()
                        }],
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            }],
        };
        let trace_wire = trace_req.encode_to_vec();
        let masked_traces = fw.redact_otlp_traces(&trace_wire);
        let trace_text = String::from_utf8_lossy(&masked_traces);
        assert!(
            !trace_text.contains(span_ts_email),
            "Span.trace_state (field 3) must be redacted"
        );
        assert!(
            !trace_text.contains(link_ts_email),
            "Span.Link.trace_state (field 3) must be redacted"
        );
        let decoded_t = ExportTraceServiceRequest::decode(masked_traces.as_ref()).unwrap();
        let sp = &decoded_t.resource_spans[0].scope_spans[0].spans[0];
        assert_eq!(sp.trace_state, "vendor=[REDACTED:EMAIL]");
        assert_eq!(sp.links[0].trace_state, "link=[REDACTED:EMAIL]");
        assert_eq!(
            sp.parent_span_id, parent_id_email_bytes,
            "Span.parent_span_id (field 4) must remain byte-identical"
        );

        // 3) Nested LogRecord.body: 3, 6, and 20 levels deep must all mask the leaf email properly,
        //    and nesting beyond MAX_OTLP_REDACT_DEPTH (36 levels) must NEVER leak unmasked bytes
        //    and must increment hallow_pii_depth_limit_redactions_total.
        let build_nested_log = |levels: usize, secret_email: &str| -> Vec<u8> {
            let mut val = AnyValue {
                value: Some(any_value::Value::StringValue(format!(
                    "contact {secret_email}"
                ))),
            };
            for lvl in (0..levels).rev() {
                val = AnyValue {
                    value: Some(any_value::Value::KvlistValue(KeyValueList {
                        values: vec![KeyValue {
                            key: format!("lvl_{lvl}"),
                            value: Some(val),
                            ..Default::default()
                        }],
                    })),
                };
            }
            ExportLogsServiceRequest {
                resource_logs: vec![ResourceLogs {
                    scope_logs: vec![ScopeLogs {
                        log_records: vec![LogRecord {
                            body: Some(val),
                            ..Default::default()
                        }],
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
            }
            .encode_to_vec()
        };

        for levels in [3usize, 6, 20] {
            let secret = format!("nested{levels}@example.com");
            let wire = build_nested_log(levels, &secret);
            let masked = fw.redact_otlp_logs(&wire);
            let text = String::from_utf8_lossy(&masked);
            assert!(
                !text.contains(&secret),
                "email nested {levels} levels deep must be masked"
            );
            assert!(
                text.contains("[REDACTED:EMAIL]"),
                "email nested {levels} levels deep must be replaced with [REDACTED:EMAIL]"
            );
            let decoded = ExportLogsServiceRequest::decode(masked.as_ref()).unwrap();
            let mut cur = decoded.resource_logs[0].scope_logs[0].log_records[0]
                .body
                .as_ref()
                .unwrap();
            for _ in 0..levels {
                match cur.value.as_ref() {
                    Some(any_value::Value::KvlistValue(kvl)) => {
                        cur = kvl.values[0].value.as_ref().unwrap();
                    }
                    other => panic!("expected nested kvlist at level {levels}, got {other:?}"),
                }
            }
            assert_eq!(
                cur.value,
                Some(any_value::Value::StringValue(
                    "contact [REDACTED:EMAIL]".to_owned()
                ))
            );
        }
        assert_eq!(
            fw.metrics().depth_limit_redactions.load(Ordering::Relaxed),
            0
        );

        // Over-deep nesting (36 > MAX_OTLP_REDACT_DEPTH=32): never leaks unmasked data, increments counter
        let over_deep_secret = "overdeep36@example.com";
        let over_deep_wire = build_nested_log(36, over_deep_secret);
        let masked_over_deep = fw.redact_otlp_logs(&over_deep_wire);
        assert!(
            !String::from_utf8_lossy(&masked_over_deep).contains(over_deep_secret),
            "over-deep payload must NEVER copy unmasked bytes"
        );
        assert!(
            fw.metrics().depth_limit_redactions.load(Ordering::Relaxed) >= 1,
            "over-deep redaction must increment depth_limit_redactions"
        );
        let mut prom = String::new();
        fw.metrics().render_prometheus(&mut prom);
        assert!(prom.contains("hallow_pii_depth_limit_redactions_total 1"));
    }

    /// One regex for all rules, run over the whole text.
    /// One regex for each rule.
    fn plain_regexes(cfg: &PiiConfig) -> Vec<MetaRegex> {
        let mut patterns = Vec::new();
        collect_builtin_pii_rules(cfg, &mut patterns, &mut Vec::new());
        patterns.extend(cfg.custom_rules.iter().map(|rule| rule.pattern.clone()));
        let regex = |pattern: &String| text_regex(pattern).unwrap();
        patterns.iter().map(regex).collect()
    }

    /// The letters and digits of JSON escapes replaced, so that they are in no word.
    fn without_escapes(input: &[u8], is_escape: impl Fn(usize) -> bool) -> Vec<u8> {
        let mut out = input.to_vec();
        for at in 0..input.len() {
            if let Some(len) = escape_len(&input[at..])
                && is_escape(at)
            {
                out[at + 1..at + len].fill(b'!');
            }
        }
        out
    }

    /// An address does not include the letter of an escape before it, unless there would be no
    /// address then or this may not be an escape.
    fn find_email(regex: &MetaRegex, input: &[u8], from: usize) -> Option<(usize, usize)> {
        let json = without_escapes(input, |at| {
            let slashes = input[..=at].iter().rev().take_while(|&&b| b == b'\\');
            slashes.count() % 2 == 1 && input[..at].contains(&b'"')
        });
        let [json, text] = [&json, input].map(|text| {
            let found = regex.find(Input::new(text).span(from..input.len()))?;
            Some((found.start(), found.end()))
        });
        let sign = |(start, _)| input[start..].iter().position(|&b| b == b'@').unwrap() + start;
        json.filter(|&json| text.is_none_or(|text| sign(json) <= sign(text)))
            .or(text)
    }

    fn redact_reference_full(
        fw: &PiiFirewall,
        regexes: &[MetaRegex],
        input: &[u8],
    ) -> (u8, Vec<u8>) {
        let mut out = Vec::new();
        let (mut cursor, mut last_copied, mut count) = (0, 0, 0);
        let plain = without_escapes(input, |_| true);
        while cursor < input.len() {
            let first = regexes.iter().enumerate().filter_map(|(rule, regex)| {
                let find = |text: &[u8]| {
                    let found = regex.find(Input::new(text).span(cursor..text.len()))?;
                    Some((found.start(), found.end()))
                };
                let (start, end) = match fw.finders[rule].trigger {
                    0 => find(input),
                    TRIG_EMAIL => find_email(regex, input, cursor),
                    _ => find(&plain),
                }?;
                Some((start, rule, end))
            });
            let Some((start, rule, end)) = first.min() else {
                break;
            };
            let rule = &fw.rules[rule];
            let matched = &input[start..end];
            let valid = match rule.validator {
                PostValidator::None => true,
                PostValidator::Ssn => is_valid_us_ssn(matched),
                PostValidator::CreditCardLuhn => is_valid_luhn_pan(matched),
            };
            if valid {
                if rule.action == PiiAction::DropField {
                    return (2, Vec::new());
                }
                out.extend_from_slice(&input[last_copied..start]);
                fw.emit_redacted(rule, matched, &mut out);
                last_copied = end;
                count += 1;
            }
            cursor = if end > cursor { end } else { cursor + 1 };
        }
        out.extend_from_slice(&input[last_copied..]);
        (u8::from(count > 0), out)
    }

    fn redact_fast_cached(fw: &PiiFirewall, cache: &mut PiiCache, input: &[u8]) -> (u8, Vec<u8>) {
        match fw.redact_slice_cached(input, cache) {
            RedactOutcome::Clean(_) => (0, input.to_vec()),
            RedactOutcome::Redacted { .. } => (1, cache.scratch.clone()),
            RedactOutcome::DropField => (2, Vec::new()),
        }
    }

    fn all_off_pii_config() -> PiiConfig {
        PiiConfig {
            enabled: true,
            detect_ssn: false,
            detect_credit_card: false,
            detect_email: false,
            detect_jwt: false,
            detect_aws_key: false,
            detect_gcp_key: false,
            detect_github_token: false,
            detect_ipv4: false,
            detect_phone: false,
            ..Default::default()
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn prefiltered_masking_matches_full_regex_byte_for_byte_across_all_detectors_and_actions() {
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        let aws = "AKIAIOSFODNN7EXAMPLE";
        let gcp = "AIzaSyD-9x0123456789abcdefGHIJKLMNOPQRS";
        let gh1 = "ghp_0123456789abcdef0123456789abcdef0123";
        let gh2 = "github_pat_0123456789abcdef0123456789_extra";
        let corpus: Vec<Vec<u8>> = vec![
            b"".to_vec(),
            b"clean log with no sensitive data at all 12345".to_vec(),
            b"user=alice@example.com status=200".to_vec(),
            b"a@b.com.c@d.com".to_vec(),
            b"...a@b.com ..@b.com a@.com a@b.co.uk1 a@b.abcdefghijklm a@b.com_foo a@b.com-foo"
                .to_vec(),
            b"foo@bar@baz.com x.y+z%1-2_3@sub.domain.co.uk".to_vec(),
            b"ssn=123-45-6789 invalid=000-00-0000 invalid2=666-12-3456".to_vec(),
            b"123-45-6789@example.com 000-00-0000@example.com".to_vec(),
            b"cc=4111-1111-1111-1111 badcc=4111-1111-1111-1112 amex=378282246310005".to_vec(),
            b"4111-1111-1111-1111@foo.com".to_vec(),
            format!("auth=Bearer {jwt} done").into_bytes(),
            format!("aws={aws} gcp={gcp}").into_bytes(),
            format!("gh={gh1} pat={gh2}").into_bytes(),
            b"ip=192.168.1.42 badip=999.1.2.3 ip2=10.0.0.1".to_vec(),
            b"tel=415-555-0199 p2=+1-415-555-0199 p3=a+1-415-555-0199 p4=a(415) 555-0199"
                .to_vec(),
            format!("all: alice@example.com 123-45-6789 4111-1111-1111-1111 {jwt} {aws} {gcp} {gh1} {gh2} 10.1.2.3 415-555-0199")
                .into_bytes(),
            b"nonutf8 \xff\xfe alice@example.com \x00\x08 123-45-6789 \xff".to_vec(),
            b"GET /users?mail=alice%40example.com&n=100%25 a@b.com %40 100% x%40y.z a%40b%40c.org"
                .to_vec(),
            b"{\"path\":\"\\nbob%2Btag%40example.com\"} 4111-1111-1111-1111%40foo.com".to_vec(),
        ];

        // 1. Every detector alone, plus all 9 together
        let mut configs = Vec::new();
        for bit in 0u16..9 {
            let mut c = all_off_pii_config();
            c.detect_ssn = bit == 0;
            c.detect_credit_card = bit == 1;
            c.detect_email = bit == 2;
            c.detect_jwt = bit == 3;
            c.detect_aws_key = bit == 4;
            c.detect_gcp_key = bit == 5;
            c.detect_github_token = bit == 6;
            c.detect_ipv4 = bit == 7;
            c.detect_phone = bit == 8;
            configs.push(c);
        }
        // Pairs & triples (SIMD 2/3 byte paths + table path)
        for pair in [(2, 0), (2, 3), (2, 5), (0, 4), (2, 1), (7, 8)] {
            let mut c = all_off_pii_config();
            for b in [pair.0, pair.1] {
                match b {
                    0 => c.detect_ssn = true,
                    1 => c.detect_credit_card = true,
                    2 => c.detect_email = true,
                    3 => c.detect_jwt = true,
                    4 => c.detect_aws_key = true,
                    5 => c.detect_gcp_key = true,
                    6 => c.detect_github_token = true,
                    7 => c.detect_ipv4 = true,
                    _ => c.detect_phone = true,
                }
            }
            configs.push(c);
        }
        // All 9 together across all 4 actions + mask_keep_last
        for (action, keep_last) in [
            (PiiAction::Mask, 0),
            (PiiAction::Mask, 4),
            (PiiAction::Sha256Hash, 0),
            (PiiAction::Ff1Encrypt, 0),
            (PiiAction::DropField, 0),
        ] {
            configs.push(PiiConfig {
                enabled: true,
                default_action: action,
                mask_keep_last: keep_last,
                hash_salt: "test-salt".to_owned(),
                ff1_key_hex: "00112233445566778899aabbccddeeff".to_owned(),
                detect_ssn: true,
                detect_credit_card: true,
                detect_email: true,
                detect_jwt: true,
                detect_aws_key: true,
                detect_gcp_key: true,
                detect_github_token: true,
                detect_ipv4: true,
                detect_phone: true,
                ..Default::default()
            });
        }

        for cfg in &configs {
            let fw = PiiFirewall::compile(cfg).unwrap();
            let regex = plain_regexes(cfg);
            let mut cache = fw.new_cache();
            for sample in &corpus {
                let expected = redact_reference_full(&fw, &regex, sample);
                let actual = redact_fast_cached(&fw, &mut cache, sample);
                assert_eq!(
                    actual,
                    expected,
                    "prefilter mismatch for cfg={cfg:?} input={:?}",
                    String::from_utf8_lossy(sample)
                );
            }
        }
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(256))]

        #[test]
        fn proptest_prefiltered_masking_matches_full_regex(
            mask_bits in 1u16..512,
            parts in proptest::collection::vec(
                proptest::prop_oneof![
                    proptest::collection::vec(proptest::prelude::any::<u8>(), 0..24),
                    proptest::prelude::Just(b"alice@example.com".to_vec()),
                    proptest::prelude::Just(b".b@c.co".to_vec()),
                    proptest::prelude::Just(b"bob%2Bx%40example.com".to_vec()),
                    proptest::prelude::Just(b"%40".to_vec()),
                    proptest::prelude::Just(b"123-45-6789".to_vec()),
                    proptest::prelude::Just(b"000-00-0000".to_vec()),
                    proptest::prelude::Just(b"4111-1111-1111-1111".to_vec()),
                    proptest::prelude::Just(b"AKIAIOSFODNN7EXAMPLE".to_vec()),
                    proptest::prelude::Just(b"AIzaSyD-9x0123456789abcdefGHIJKLMNOPQRS".to_vec()),
                    proptest::prelude::Just(b"ghp_0123456789abcdef0123456789abcdef0123".to_vec()),
                    proptest::prelude::Just(b"10.0.1.25".to_vec()),
                    proptest::prelude::Just(b"+1-415-555-0199".to_vec()),
                    proptest::prelude::Just(b"@.-_ ".to_vec()),
                    proptest::prelude::Just(b"\\n".to_vec()),
                    proptest::prelude::Just(b"\\u00a0".to_vec()),
                ],
                1..8,
            ),
        ) {
            let mut input = Vec::new();
            for p in parts {
                input.extend_from_slice(&p);
            }
            let cfg = PiiConfig {
                enabled: true,
                detect_ssn: (mask_bits & (1 << 0)) != 0,
                detect_credit_card: (mask_bits & (1 << 1)) != 0,
                detect_email: (mask_bits & (1 << 2)) != 0,
                detect_jwt: (mask_bits & (1 << 3)) != 0,
                detect_aws_key: (mask_bits & (1 << 4)) != 0,
                detect_gcp_key: (mask_bits & (1 << 5)) != 0,
                detect_github_token: (mask_bits & (1 << 6)) != 0,
                detect_ipv4: (mask_bits & (1 << 7)) != 0,
                detect_phone: (mask_bits & (1 << 8)) != 0,
                ..Default::default()
            };
            let fw = PiiFirewall::compile(&cfg).unwrap();
            let mut cache = fw.new_cache();
            let expected = redact_reference_full(&fw, &plain_regexes(&cfg), &input);
            let actual = redact_fast_cached(&fw, &mut cache, &input);
            proptest::prop_assert_eq!(actual, expected);
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn email_only_marked_and_rewind_paths_match_full_regex() {
        use crate::byte_marks::{ByteMarks, EMAIL_MARK};

        struct MarkedVec<'a> {
            out: Vec<u8>,
            start: usize,
            marks: &'a ByteMarks,
            base: usize,
        }

        impl MaskOut for MarkedVec<'_> {
            fn begin(&mut self) {
                self.start = self.out.len();
            }
            fn rewind(&mut self) {
                self.out.truncate(self.start);
            }
            fn keep(&mut self, input: &[u8], part: Range<usize>) {
                self.out.extend_from_slice(&input[part]);
            }
            fn mask(&mut self, _plain: bool, write: impl FnOnce(&mut Vec<u8>)) {
                write(&mut self.out);
            }
            fn find_email_mark(&self, input: &[u8], from: usize) -> Option<usize> {
                self.marks
                    .next::<EMAIL_MARK>(self.base + from, self.base + input.len())
                    .map(|at| at - self.base)
            }
            fn has_web_email(&self, input: &[u8]) -> bool {
                let end = self.base + input.len();
                let mut at = 0;
                while let Some(hit) = self.marks.next::<EMAIL_MARK>(self.base + at, end) {
                    let pos = hit - self.base;
                    if input[pos] == b'%' && input[pos + 1..].starts_with(b"40") {
                        return true;
                    }
                    at = pos + 1;
                }
                false
            }
        }

        let cases: &[&[u8]] = &[
            b"",
            b"plain 100% done with no email",
            b"trailing %",
            b"trailing %4",
            b"trailing %40",
            b"user%20name@example.com",
            b"100%25 user%2Btag%20x@sub.example.co.uk 50%",
            b"first=alice@example.com second=bob%40example.org tail",
            b"a@b.com%40c.org",
            b"a@b.com %40",
            b"foo%40bar@example.com",
            b"a@b.c%40d.com",
            b"bad@nope user%20ok@example.com",
            b"\xff\xfe alice@example.com bob%40example.com \x00%",
        ];

        let mut long_cases: Vec<Vec<u8>> = cases.iter().copied().map(<[u8]>::to_vec).collect();
        // Place marks right across 64-byte block edges.
        for pad in [0usize, 50, 62, 63, 64, 126, 127, 128] {
            let mut buf = vec![b'x'; pad];
            buf.extend_from_slice(b" a%20b@example.com c@d.org e%40f.net ");
            buf.extend(std::iter::repeat_n(b'y', 80));
            long_cases.push(buf);
        }

        for action in [PiiAction::Mask, PiiAction::DropField] {
            for all_builtins in [false, true] {
                let mut cfg = all_off_pii_config();
                cfg.default_action = action;
                cfg.detect_email = true;
                if all_builtins {
                    cfg.detect_ssn = true;
                    cfg.detect_credit_card = true;
                }
                let fw = PiiFirewall::compile(&cfg).unwrap();
                let regex = plain_regexes(&cfg);
                let mut cache = fw.new_cache();

                for sample in &long_cases {
                    let expected = redact_reference_full(&fw, &regex, sample);
                    let plain = redact_fast_cached(&fw, &mut cache, sample);
                    assert_eq!(plain, expected, "plain mismatch for {sample:?}");

                    // Embed inside a padded buffer at non-zero offset to test block alignment.
                    let base = 19;
                    let mut padded = vec![b'@'; base];
                    padded.extend_from_slice(sample);
                    padded.extend_from_slice(b"%40tail@z.com");
                    let mut marks = ByteMarks::default();
                    marks.cover(&padded, padded.len());

                    let mut out = MarkedVec {
                        out: b"PREFIX:".to_vec(),
                        start: 7,
                        marks: &marks,
                        base,
                    };
                    let res = fw.mask_body(sample, &mut cache, &mut out);
                    let marked = match res {
                        RedactOutcome::Clean(_) => {
                            assert_eq!(out.out, b"PREFIX:");
                            (0, sample.clone())
                        }
                        RedactOutcome::Redacted { .. } => {
                            assert!(out.out.starts_with(b"PREFIX:"));
                            (1, out.out[7..].to_vec())
                        }
                        RedactOutcome::DropField => (2, Vec::new()),
                    };
                    assert_eq!(
                        marked, expected,
                        "marked mismatch (action={action:?}, all={all_builtins}) for {sample:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn cache_trim_clears_clean_texts() {
        let mut cfg = all_off_pii_config();
        cfg.detect_email = true;
        let fw = PiiFirewall::compile(&cfg).unwrap();
        let mut cache = fw.new_cache();
        assert!(fw.mask_field(b"host", b"edge-01", &mut cache).is_some());
        assert!(cache.clean.has(b"edge-01"));
        cache.trim();
        assert!(!cache.clean.has(b"edge-01"));
        assert!(cache.clean.0.is_empty());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn body_precheck_matches_per_field_for_all_kinds_kv_and_json() {
        use crate::log_types::{LogShapeCache, LogTypeRegistry, LogTypesConfig};
        use crate::tape::EventKind;
        type EventSnap = (Vec<u8>, Vec<(Vec<u8>, Vec<u8>)>);

        let reg = LogTypeRegistry::compile(&LogTypesConfig {
            enabled: true,
            only_sure: false,
            allow: vec!["fortinet-fortigate".to_owned(), "suricata".to_owned()],
            ..Default::default()
        })
        .unwrap();

        // Every built-in PII kind (SSN, CC, JWT, AWS, GCP, GitHub ghp_ & github_pat_, email,
        // %40 web email, IPv4, phone), plus custom token, overlapping non-Luhn card, and clean text.
        let payloads: &[(&str, &str)] = &[
            ("clean", "normal_user_activity_2025"),
            ("ssn", "123-45-6789"),
            ("cc_plain", "4111111111111111"),
            ("cc_spaced", "4111 1111 1111 1111"),
            ("cc_overlap", "5555 4111 1111 1111 1111"),
            (
                "jwt",
                "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl",
            ),
            ("aws", "AKIAIOSFODNN7EXAMPLE"),
            ("gcp", "AIzaSyA1234567890abcdefghijklmnopqrstuv"),
            ("gh_classic", "ghp_abcdefghijklmnopqrstuvwxyz0123456789"),
            ("gh_fine", "github_pat_11ABCDEFG0abcdefghijklmnop"),
            ("email", "alice.smith@example.com"),
            ("web_email", "https://ex.test/?u=bob%40example.org"),
            ("ipv4", "192.168.42.77"),
            ("phone_dash", "555-123-4567"),
            ("phone_plus", "+1-555-987-6543"),
            ("phone_paren", "(555) 234-5678"),
            ("custom", "CUST-98765"),
            ("esc_email", r"alice\u0040example.com"),
        ];

        // Reference per-field masking without body pre-check or CleanTexts shortcut.
        let redact_reference_tape = |fw: &PiiFirewall,
                                     tape: &mut EventTape,
                                     ev_idx: usize|
         -> (usize, u64, u64, u64, u64) {
            let mut total = 0usize;
            let events = 1u64;
            let mut fields = 0u64;
            let mut redactions = 0u64;
            let mut dropped = 0u64;
            let mut scratch = Vec::new();
            let mut scan = Scan::default();
            let mut by_kind = [0u64; PiiKind::COUNT];

            let ev = *tape.event(ev_idx).unwrap();
            if !ev.body.is_empty() && !ev.masks_body_late {
                fields += 1;
                let outcome = {
                    let res = fw.redact_uncounted(
                        tape.slice(ev.body),
                        &mut scratch,
                        &mut scan,
                        &mut by_kind,
                    );
                    match res {
                        RedactOutcome::Clean(_) => 0,
                        RedactOutcome::Redacted { matches } => {
                            redactions += matches as u64;
                            matches
                        }
                        RedactOutcome::DropField => {
                            redactions += 1;
                            dropped += 1;
                            usize::MAX
                        }
                    }
                };
                if outcome == usize::MAX {
                    tape.set_body(ev_idx, b"");
                    total += 1;
                } else if outcome > 0 {
                    tape.set_body(ev_idx, &scratch);
                    total += outcome;
                }
            }
            let field_count = ev.field_len as usize;
            let mut key_buf = [0u8; MAX_KEY_BYTES];
            for offset in 0..field_count {
                let field = match tape.raw_fields(ev_idx).get(offset).copied() {
                    Some(f) if f.active => f,
                    _ => continue,
                };
                let mut num_buf = [0u8; 32];
                let value = match field.value {
                    FieldValue::Str(r) | FieldValue::Json(r) if !r.is_empty() => tape.slice(r),
                    FieldValue::Int(n) if fw.looks_into(n) => fmt_i64_buf(n, &mut num_buf),
                    _ => continue,
                };
                let key_bytes = tape.slice(field.key);
                if fw.skip_fields.iter().any(|sk| sk.as_slice() == key_bytes) {
                    continue;
                }
                fields += 1;
                let action = {
                    let res = fw.redact_uncounted(value, &mut scratch, &mut scan, &mut by_kind);
                    match res {
                        RedactOutcome::Clean(_) => 0,
                        RedactOutcome::Redacted { matches } => {
                            redactions += matches as u64;
                            matches
                        }
                        RedactOutcome::DropField => {
                            redactions += 1;
                            dropped += 1;
                            usize::MAX
                        }
                    }
                };
                if action == 0 {
                    continue;
                }
                let klen = key_bytes.len().min(MAX_KEY_BYTES);
                key_buf[..klen].copy_from_slice(&key_bytes[..klen]);
                if action == usize::MAX {
                    tape.drop_field(ev_idx, &key_buf[..klen]);
                    total += 1;
                } else {
                    let new_r = tape.push_bytes(&scratch);
                    tape.set_field(ev_idx, &key_buf[..klen], FieldValue::Str(new_r));
                    total += action;
                }
            }
            (total, events, fields, redactions, dropped)
        };

        let snapshot = |tape: &EventTape, ev_idx: usize| -> EventSnap {
            let ev = *tape.event(ev_idx).unwrap();
            let body = tape.slice(ev.body).to_vec();
            let fields = tape
                .iter_fields(ev_idx)
                .map(|(k, v)| {
                    let vb = match v {
                        FieldValue::Str(r) | FieldValue::Json(r) => tape.slice(r).to_vec(),
                        FieldValue::Int(i) => i.to_string().into_bytes(),
                        FieldValue::Float(f) => f.to_string().into_bytes(),
                        FieldValue::Bool(b) => b.to_string().into_bytes(),
                        FieldValue::Null => b"null".to_vec(),
                    };
                    (k.to_vec(), vb)
                })
                .collect();
            (body, fields)
        };

        let mut configs: Vec<(&str, PiiConfig)> = Vec::new();
        // 1. Email-only mode (Mask and DropField).
        for action in [PiiAction::Mask, PiiAction::DropField] {
            let mut cfg = all_off_pii_config();
            cfg.detect_email = true;
            cfg.default_action = action;
            configs.push((
                if action == PiiAction::Mask {
                    "email_only_mask"
                } else {
                    "email_only_drop"
                },
                cfg,
            ));
        }
        // 2. All built-in detectors across all 4 actions (+ keep_last = 4).
        for (name, action, keep_last) in [
            ("all_mask", PiiAction::Mask, 0usize),
            ("all_mask_keep4", PiiAction::Mask, 4usize),
            ("all_sha256", PiiAction::Sha256Hash, 0usize),
            ("all_ff1", PiiAction::Ff1Encrypt, 0usize),
            ("all_drop", PiiAction::DropField, 0usize),
        ] {
            let mut cfg = PiiConfig {
                enabled: true,
                detect_ipv4: true,
                detect_phone: true,
                default_action: action,
                mask_keep_last: keep_last,
                hash_salt: "test-salt".to_owned(),
                ff1_key_hex: "00112233445566778899aabbccddeeff".to_owned(),
                skip_fields: vec!["hallow.log_type".to_owned()],
                ..Default::default()
            };
            if name == "all_mask" {
                cfg.skip_fields.clear();
            }
            configs.push((name, cfg));
        }
        // 3. Built-in + custom regex rule.
        let mut custom_cfg = PiiConfig {
            enabled: true,
            detect_ipv4: true,
            detect_phone: true,
            ..Default::default()
        };
        custom_cfg.custom_rules.push(CustomPiiRule {
            name: "cust".to_owned(),
            pattern: r"\bCUST-\d{5}\b".to_owned(),
            action: PiiAction::Mask,
            replacement: "[REDACTED:CUST]".to_owned(),
            keep_last: 0,
        });
        configs.push(("all_plus_custom", custom_cfg));

        let mut shapes = LogShapeCache::default();
        for (cfg_name, cfg) in &configs {
            let fw = PiiFirewall::compile(cfg).unwrap();
            let mut cache = fw.new_cache();
            for &(tag, secret) in payloads {
                // Build a FortiGate KV log and a Suricata JSON log embedding `secret` in a field.
                let kv_body = format!(
                    "date=2025-05-10 time=11:37:47 devname=\"hq-fw1\" devid=\"FG100ETK18001234\" \
                     eventtime=1746873467369913239 tz=\"-0700\" logid=\"0000000013\" \
                     type=\"traffic\" subtype=\"forward\" level=\"notice\" vd=\"vdom1\" \
                     srcip=192.0.2.11 srcport=58012 dstip=203.0.113.55 dstport=80 \
                     sessionid=105048 proto=6 action=\"close\" user=\"{secret}\" \
                     msg=\"check {secret} end\" duration=116"
                );
                let json_secret = if tag == "esc_email" {
                    secret.to_owned()
                } else {
                    secret.replace('\\', "\\\\").replace('"', "\\\"")
                };
                let json_body = format!(
                    r#"{{"timestamp":"2025-05-10T11:37:47.000000+0000","flow_id":674704251484567,"event_type":"alert","src_ip":"192.0.2.11","src_port":58012,"dest_ip":"203.0.113.55","dest_port":80,"proto":"TCP","card_int":4111111111111111,"alert":{{"action":"allowed","signature":"{json_secret}","category":"Test"}},"payload_str":"{json_secret}"}}"#
                );

                for (fmt_name, body, late) in [
                    ("kv", kv_body.as_str(), false),
                    ("kv_late", kv_body.as_str(), true),
                    ("json", json_body.as_str(), false),
                    ("json_late", json_body.as_str(), true),
                ] {
                    let mut tape_fast = EventTape::default();
                    let ev_fast = tape_fast.push_event(EventKind::Log, 0, 9, b"", body.as_bytes());
                    assert!(
                        reg.apply_to_tape(&mut tape_fast, ev_fast, 0, &mut shapes),
                        "expected log_type match for {fmt_name}/{tag}"
                    );
                    if late {
                        tape_fast.event_mut(ev_fast).unwrap().masks_body_late = true;
                    }
                    let mut tape_ref = tape_fast.clone();

                    let before_ev = fw.metrics().events_scanned.load(Ordering::Relaxed);
                    let before_f = fw.metrics().fields_scanned.load(Ordering::Relaxed);
                    let before_r = fw.metrics().redactions_total.load(Ordering::Relaxed);
                    let before_d = fw.metrics().fields_dropped.load(Ordering::Relaxed);

                    let got_total = fw.redact_event_cached(&mut tape_fast, ev_fast, &mut cache);
                    let got_ev = fw.metrics().events_scanned.load(Ordering::Relaxed) - before_ev;
                    let got_f = fw.metrics().fields_scanned.load(Ordering::Relaxed) - before_f;
                    let got_r = fw.metrics().redactions_total.load(Ordering::Relaxed) - before_r;
                    let got_d = fw.metrics().fields_dropped.load(Ordering::Relaxed) - before_d;

                    let (ref_total, ref_ev, ref_f, ref_r, ref_d) =
                        redact_reference_tape(&fw, &mut tape_ref, ev_fast);

                    let label = format!("{cfg_name}/{fmt_name}/{tag}");
                    assert_eq!(got_total, ref_total, "{label}: total redactions mismatch");
                    assert_eq!(
                        (got_ev, got_f, got_r, got_d),
                        (ref_ev, ref_f, ref_r, ref_d),
                        "{label}: metrics mismatch"
                    );
                    assert_eq!(
                        snapshot(&tape_fast, ev_fast),
                        snapshot(&tape_ref, ev_fast),
                        "{label}: body/fields mismatch"
                    );
                }
            }
        }
    }

    #[test]
    fn pii_by_kind_counts_all_builtin_and_custom_rules() {
        let mut cfg = PiiConfig {
            enabled: true,
            detect_ipv4: true,
            detect_phone: true,
            ..Default::default()
        };
        cfg.custom_rules.push(CustomPiiRule {
            name: "cust_a".to_owned(),
            pattern: r"\bCUST-\d{4}\b".to_owned(),
            ..Default::default()
        });
        cfg.custom_rules.push(CustomPiiRule {
            name: "cust_b".to_owned(),
            pattern: r"\bACCT-\d{4}\b".to_owned(),
            ..Default::default()
        });
        let fw = PiiFirewall::compile(&cfg).unwrap();
        let mut cache = fw.new_cache();
        let mut out = Vec::new();

        // Clean text leaves every counter at zero.
        let _ = fw.redact_slice_cached(b"plain text with nothing personal", &mut cache);
        assert_eq!(fw.metrics().by_kind(), PiiByKind::default());

        let samples: &[&[u8]] = &[
            b"mail=alice@example.com web=bob%40example.org",
            b"card=4111111111111111",
            b"ssn=123-45-6789",
            b"jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl",
            b"aws=AKIAIOSFODNN7EXAMPLE",
            b"gcp=AIzaSyA1234567890abcdefghijklmnopqrstuv",
            b"gh=ghp_abcdefghijklmnopqrstuvwxyz0123456789",
            b"ip=192.168.1.10",
            b"phone=555-123-4567",
            b"own=CUST-1234 and ACCT-5678",
        ];
        for sample in samples {
            let _ = fw.mask_body(sample, &mut cache, &mut out);
        }
        fw.flush_tally(&mut cache);

        let expected = PiiByKind {
            email: 2,
            credit_card: 1,
            ssn: 1,
            jwt: 1,
            aws_key: 1,
            gcp_key: 1,
            github_token: 1,
            ipv4: 1,
            phone: 1,
            custom: 2,
        };
        assert_eq!(fw.metrics().by_kind(), expected);
        assert_eq!(fw.metrics().redactions_total.load(Ordering::Relaxed), 12);

        // Email-only fast path and DropField both attribute to their kind.
        let mut email_only = all_off_pii_config();
        email_only.detect_email = true;
        let email_fw = PiiFirewall::compile(&email_only).unwrap();
        let mut email_cache = email_fw.new_cache();
        email_cache.add_fast_counts(2, 2, 3);
        email_fw.flush_tally(&mut email_cache);
        assert_eq!(email_fw.metrics().by_kind().email, 3);

        let parsed: PiiByKind = serde_json::from_str(&expected.to_json()).unwrap();
        assert_eq!(parsed, expected);
        let partial: PiiByKind = serde_json::from_str(r#"{"email":4}"#).unwrap();
        assert_eq!(partial.email, 4);
        assert_eq!(partial.custom, 0);
    }
}
