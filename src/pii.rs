//! Single-pass multi-pattern PII & compliance redaction engine (`#![forbid(unsafe_code)]`).
//!
//! Compiles all enabled built-in compliance detectors (SSN, Luhn-verified credit cards,
//! emails, JWTs, AWS/GCP/GitHub secrets, optional IPv4/phone) plus custom regex rules into
//! ONE deterministic linear-time `regex-automata` meta-automaton (ReDoS-proof, SIMD prefiltered).
//!
//! Supported compliance actions:
//! - `Mask`: static token or format-preserving last-N masking (e.g. `***-**-6789`)
//! - `Sha256Hash`: keyed/salted hardware-accelerated SHA-256 deterministic join token
//! - `Ff1Encrypt`: NIST SP 800-38G FF1 Format-Preserving Encryption over AES-128/256
//!   preserving exact length and punctuation (e.g. `4111-1111-1111-1111` -> `7839-4021-...`)
//! - `DropField`: tombstone-deletes the entire offending field on [`EventTape`]
//!
//! On clean telemetry (no PII matches), returns `Cow::Borrowed` with **zero heap allocations**.

use crate::tape::{EventTape, FieldValue, MAX_KEY_BYTES};
use aes::cipher::{Array, BlockCipherEncrypt, KeyInit};
use aes::{Aes128, Aes256};
use regex_automata::Input;
use regex_automata::meta::{Cache as MetaCache, Regex as MetaRegex};
use regex_automata::util::syntax;
use ring::digest;
use serde::Deserialize;
use std::borrow::Cow;
use std::fmt::{self, Write as _};
use std::sync::atomic::{AtomicU64, Ordering};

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

/// Custom user-defined regex redaction rule compiled into the same single-pass automaton.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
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
    /// Additional user-defined regex rules compiled into the same single-pass automaton.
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

/// Lock-free runtime counters published by `/metrics`.
#[derive(Debug, Default)]
pub struct PiiMetrics {
    pub events_scanned: AtomicU64,
    pub fields_scanned: AtomicU64,
    pub redactions_total: AtomicU64,
    pub fields_dropped: AtomicU64,
}

impl PiiMetrics {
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
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PostValidator {
    None,
    Ssn,
    CreditCardLuhn,
}

#[derive(Debug, Clone)]
struct CompiledRule {
    name: String,
    action: PiiAction,
    replacement: Vec<u8>,
    keep_last: usize,
    validator: PostValidator,
}

/// Per-shard reusable scratchpad & automaton cache for lock-free, zero-allocation scanning.
pub struct PiiCache {
    meta: Option<MetaCache>,
    pub scratch: Vec<u8>,
}

impl fmt::Debug for PiiCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PiiCache")
            .field("has_meta_cache", &self.meta.is_some())
            .field("scratch_cap", &self.scratch.capacity())
            .finish()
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

/// Compiled single-pass multi-pattern PII redaction firewall.
pub struct PiiFirewall {
    enabled: bool,
    automaton: Option<MetaRegex>,
    rules: Vec<CompiledRule>,
    hash_salt: Vec<u8>,
    hash_hex_len: usize,
    ff1: Option<Ff1Cipher>,
    skip_fields: Vec<Vec<u8>>,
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

impl PiiFirewall {
    /// Compile all enabled built-in and custom patterns into one deterministic multi-pattern DFA.
    ///
    /// # Errors
    /// Returns [`PiiError`] if any regex fails to compile or FF1 encryption is configured
    /// without a valid 128-bit (32 hex chars) or 256-bit (64 hex chars) AES key.
    pub fn compile(cfg: &PiiConfig) -> Result<Self, PiiError> {
        let mut patterns: Vec<String> = Vec::new();
        let mut rules: Vec<CompiledRule> = Vec::new();

        if cfg.enabled {
            collect_builtin_pii_rules(cfg, &mut patterns, &mut rules);
            for custom in &cfg.custom_rules {
                if let Err(err) = MetaRegex::builder()
                    .syntax(syntax::Config::new().unicode(false))
                    .build(&custom.pattern)
                {
                    return Err(PiiError::InvalidRegex {
                        rule: custom.name.clone(),
                        message: err.to_string(),
                    });
                }
                let repl = if custom.replacement.is_empty() {
                    format!("[REDACTED:{}]", custom.name.to_ascii_uppercase()).into_bytes()
                } else {
                    custom.replacement.as_bytes().to_vec()
                };
                patterns.push(custom.pattern.clone());
                rules.push(CompiledRule {
                    name: custom.name.clone(),
                    action: custom.action,
                    replacement: repl,
                    keep_last: custom.keep_last,
                    validator: PostValidator::None,
                });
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

        let automaton = if patterns.is_empty() {
            None
        } else {
            Some(
                MetaRegex::builder()
                    .syntax(syntax::Config::new().unicode(false))
                    .build_many(&patterns)
                    .map_err(|err| PiiError::InvalidRegex {
                        rule: "multi_pattern".to_owned(),
                        message: err.to_string(),
                    })?,
            )
        };

        Ok(Self {
            enabled: cfg.enabled && automaton.is_some(),
            automaton,
            rules,
            hash_salt: cfg.resolve_hash_salt().into_bytes(),
            hash_hex_len: cfg.hash_hex_len.clamp(8, 64),
            ff1,
            skip_fields: cfg
                .skip_fields
                .iter()
                .map(|s| s.as_bytes().to_vec())
                .collect(),
            metrics: PiiMetrics::default(),
        })
    }

    /// Returns `true` if the firewall is enabled and has at least one compiled pattern.
    #[inline]
    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Access lock-free runtime metrics.
    #[inline]
    pub const fn metrics(&self) -> &PiiMetrics {
        &self.metrics
    }

    /// Allocate a dedicated per-shard [`PiiCache`] (once at shard init) so hot-path scans
    /// never contend on internal regex cache pools or allocate heap memory.
    pub fn new_cache(&self) -> PiiCache {
        PiiCache {
            meta: self.automaton.as_ref().map(MetaRegex::create_cache),
            scratch: Vec::with_capacity(512),
        }
    }

    /// Single-pass scan & redaction using a dedicated per-shard [`PiiCache`] (zero locks, zero allocs).
    pub fn redact_slice_cached<'a>(
        &self,
        input: &'a [u8],
        cache: &mut PiiCache,
    ) -> RedactOutcome<'a> {
        let (Some(regex), Some(meta_cache)) = (&self.automaton, &mut cache.meta) else {
            return RedactOutcome::Clean(Cow::Borrowed(input));
        };
        self.redact_with_finder(input, &mut cache.scratch, |inp| {
            regex.search_with(meta_cache, &inp)
        })
    }

    /// Single-pass scan & redaction of `input` into caller-supplied reusable `out` buffer.
    ///
    /// On clean inputs (no validated PII matches), returns [`RedactOutcome::Clean`] without
    /// touching `out` or performing any heap allocation.
    pub fn redact_slice<'a>(&self, input: &'a [u8], out: &mut Vec<u8>) -> RedactOutcome<'a> {
        let Some(ref regex) = self.automaton else {
            return RedactOutcome::Clean(Cow::Borrowed(input));
        };
        self.redact_with_finder(input, out, |inp| regex.find(inp))
    }

    fn redact_with_finder<'a, F>(
        &self,
        input: &'a [u8],
        out: &mut Vec<u8>,
        mut finder: F,
    ) -> RedactOutcome<'a>
    where
        F: FnMut(Input<'a>) -> Option<regex_automata::Match>,
    {
        if input.is_empty() {
            return RedactOutcome::Clean(Cow::Borrowed(input));
        }

        let mut cursor = 0usize;
        let mut last_copied = 0usize;
        let mut match_count = 0usize;

        while cursor < input.len() {
            let Some(m) = finder(Input::new(input).span(cursor..input.len())) else {
                break;
            };
            let start = m.start();
            let end = m.end();
            let rule = &self.rules[m.pattern().as_usize()];
            let matched = &input[start..end];

            let valid = match rule.validator {
                PostValidator::None => true,
                PostValidator::Ssn => is_valid_us_ssn(matched),
                PostValidator::CreditCardLuhn => is_valid_luhn_pan(matched),
            };

            if valid {
                if rule.action == PiiAction::DropField {
                    self.metrics
                        .redactions_total
                        .fetch_add(1, Ordering::Relaxed);
                    self.metrics.fields_dropped.fetch_add(1, Ordering::Relaxed);
                    return RedactOutcome::DropField;
                }
                if match_count == 0 {
                    out.clear();
                }
                out.extend_from_slice(&input[last_copied..start]);
                self.emit_redacted(rule, matched, out);
                last_copied = end;
                match_count += 1;
            }
            cursor = if end > cursor { end } else { cursor + 1 };
        }

        if match_count == 0 {
            RedactOutcome::Clean(Cow::Borrowed(input))
        } else {
            out.extend_from_slice(&input[last_copied..]);
            self.metrics
                .redactions_total
                .fetch_add(match_count as u64, Ordering::Relaxed);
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
        if !self.enabled {
            return 0;
        }
        let mut scratch = std::mem::take(&mut cache.scratch);
        let n = self.redact_event_inner(tape, event_idx, cache.meta.as_mut(), &mut scratch);
        cache.scratch = scratch;
        n
    }

    /// Scan and redact an event's body and all active string fields directly on an [`EventTape`].
    /// Returns the total number of redacted matches + dropped fields on this event.
    pub fn redact_event(
        &self,
        tape: &mut EventTape,
        event_idx: usize,
        scratch: &mut Vec<u8>,
    ) -> usize {
        self.redact_event_inner(tape, event_idx, None, scratch)
    }

    fn redact_event_inner(
        &self,
        tape: &mut EventTape,
        event_idx: usize,
        mut meta_cache: Option<&mut MetaCache>,
        scratch: &mut Vec<u8>,
    ) -> usize {
        if !self.enabled {
            return 0;
        }
        self.metrics.events_scanned.fetch_add(1, Ordering::Relaxed);
        let mut total = 0usize;

        // 1. Redact raw event body (zero-copy when clean).
        if let Some(ev) = tape.event(event_idx).copied()
            && !ev.body.is_empty()
        {
            self.metrics.fields_scanned.fetch_add(1, Ordering::Relaxed);
            let outcome = {
                let body = tape.slice(ev.body);
                let res = match (&self.automaton, meta_cache.as_deref_mut()) {
                    (Some(regex), Some(mc)) => {
                        self.redact_with_finder(body, scratch, |inp| regex.search_with(mc, &inp))
                    }
                    _ => self.redact_slice(body, scratch),
                };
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
        }

        // 2. Redact every active string field on the event (stack key copy -> 0 allocs).
        let Some(ev) = tape.event(event_idx).copied() else {
            return total;
        };
        let field_count = ev.field_len as usize;
        let mut key_buf = [0u8; MAX_KEY_BYTES];
        for offset in 0..field_count {
            let field = match tape.raw_fields(event_idx).get(offset).copied() {
                Some(f) if f.active => f,
                _ => continue,
            };
            let FieldValue::Str(val_range) = field.value else {
                continue;
            };
            if val_range.is_empty() {
                continue;
            }
            if !self.skip_fields.is_empty() {
                let key_bytes = tape.slice(field.key);
                if self.skip_fields.iter().any(|sk| sk.as_slice() == key_bytes) {
                    continue;
                }
            }
            self.metrics.fields_scanned.fetch_add(1, Ordering::Relaxed);
            let action = {
                let val_bytes = tape.slice(val_range);
                let res = match (&self.automaton, meta_cache.as_deref_mut()) {
                    (Some(regex), Some(mc)) => self
                        .redact_with_finder(val_bytes, scratch, |inp| regex.search_with(mc, &inp)),
                    _ => self.redact_slice(val_bytes, scratch),
                };
                match res {
                    RedactOutcome::Clean(_) => 0,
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
                let new_r = tape.push_bytes(scratch);
                tape.set_field(event_idx, &key_buf[..klen], FieldValue::Str(new_r));
                total += action;
            }
        }
        total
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
    let builtins: [(bool, &str, &str, &str, PostValidator); 9] = [
        (
            cfg.detect_ssn,
            "ssn",
            r"\b\d{3}-\d{2}-\d{4}\b",
            "[REDACTED:SSN]",
            PostValidator::Ssn,
        ),
        (
            cfg.detect_credit_card,
            "credit_card",
            r"\b(?:[3-6]\d{3}[ -]?\d{4}[ -]?\d{4}[ -]?\d{1,7}|3[47]\d{2}[ -]?\d{6}[ -]?\d{5})\b",
            "[REDACTED:CC]",
            PostValidator::CreditCardLuhn,
        ),
        (
            cfg.detect_jwt,
            "jwt",
            r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
            "[REDACTED:JWT]",
            PostValidator::None,
        ),
        (
            cfg.detect_aws_key,
            "aws_key",
            r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b",
            "[REDACTED:AWS_KEY]",
            PostValidator::None,
        ),
        (
            cfg.detect_gcp_key,
            "gcp_key",
            r"\bAIza[0-9A-Za-z_-]{35}\b",
            "[REDACTED:GCP_KEY]",
            PostValidator::None,
        ),
        (
            cfg.detect_github_token,
            "github_token",
            r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b",
            "[REDACTED:GITHUB_TOKEN]",
            PostValidator::None,
        ),
        (
            cfg.detect_email,
            "email",
            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,12}\b",
            "[REDACTED:EMAIL]",
            PostValidator::None,
        ),
        (
            cfg.detect_ipv4,
            "ipv4",
            r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b",
            "[REDACTED:IP]",
            PostValidator::None,
        ),
        (
            cfg.detect_phone,
            "phone",
            r"\b(?:\+?1[-.\s])?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b",
            "[REDACTED:PHONE]",
            PostValidator::None,
        ),
    ];

    for (on, name, pat, repl, validator) in builtins {
        if on {
            patterns.push(pat.to_owned());
            rules.push(CompiledRule {
                name: name.to_owned(),
                action: cfg.default_action,
                replacement: repl.as_bytes().to_vec(),
                keep_last: cfg.mask_keep_last,
                validator,
            });
        }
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
}
