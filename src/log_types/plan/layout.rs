//! Whole-layout templates for direct zero-tape log emission.
//!
//! Learns the exact fixed literal pieces between values (key names, delimiters, quotes, braces)
//! together with per-value actions and branch-guard value mappings. Matching a log walks the
//! precomputed `ByteMarks` directly without building `KvSpan`/`JsonSpan` tables or re-running
//! `eval_branch_phase1`, then writes pre-encoded output prefixes and raw value slices in one
//! tight loop. Anything a learned layout cannot handle falls back cleanly to the existing path.

use super::super::detect::{Detector, MAX_HITS};
use super::super::grok::{KvRuleInfo, Rest};
use super::super::query::{TermMatcher, eval_range};
use super::super::steps::format_java_double;
use super::super::values::normalize_status_static;
use super::direct::{
    DF_BUILTIN_MASK, DF_CONST_PII_CLEAN, DF_IS_HOST, DF_IS_HOST_NAME, DF2_CONST_NON_EMPTY,
    DF2_DEFAULT_SPAN, DF2_DEFAULT_TRACE, DF2_SPLUNK_SOURCE, DF2_SPLUNK_SOURCETYPE,
    DirectBranchEmit, DirectEmitSlot, DirectEntry, DirectSkipSrc, DirectValKind, PAD_SPAN_KEY,
    PAD_SPAN_LEN, PAD_STATUS_KEY, PAD_STATUS_LEN, PAD_TRACE_KEY, PAD_TRACE_LEN,
    capture_splunk_host, emit_body_str_entry, emit_const_entry, emit_f64_entry, emit_i64_entry,
    emit_non_body_str_entry, emit_redacted_entry, pii_skips_entry, pii_skips_literal,
    pii_skips_trace_span, resolve_direct_init,
};
use super::json::JsonKind;
use super::kv::{KvParsedVal, parse_kv_unquoted_scalar, trim_end_kv_ws};
use super::symbols::{PlanOp, PlanOutput, PlanQuery, SymVal, TargetFormat, TemplatePart};
use super::values::{
    PlanScratch, RuntimeVal, StrLoc, ValueCaches, bytes_eq_fast, is_plain_json_bytes,
    parse_date_fast, parse_u64_swar_in_buf, resolve_loc_bytes, signed_from_u64, slice_u32,
    status_from_code, status_to_otlp_severity,
};
use super::{
    BUILTIN_LOG_TYPE, BUILTIN_SPAN_ID, BUILTIN_STATUS, BUILTIN_TRACE_ID, BranchOutcome, BranchPlan,
    CompiledPlan, DirectFormMode, DirectLogMeta, DirectPii, ExecOpts, MAX_BRANCHES_PER_PLAN,
    PlanInputKind, RouteCandidate, SLAB_TYPE_ID_OFF, extra_texts_match,
};
use crate::byte_marks::{ByteMarks, EMAIL_MARK, SPECIAL, TextMarks, kind};
use crate::destinations::fields::SyslogHeader;
use crate::direct_path::{FastOut, copy_padded_fast, copy_slice_fast};
use crate::pii::{DirectFieldMask, PiiFirewall, SkipFieldsMode};
use crate::tape::{MAX_FIELDS_PER_EVENT, MAX_NESTING_DEPTH, fmt_i64_buf};
use memchr::{memchr2, memmem};
use serde_json::Value;

const MAX_DIRECT_LAYOUTS: usize = 512;
const MAX_LAYOUT_STEPS: usize = 16 * 1024;
/// So many layouts are learned at first, and after that one for every `LOGS_PER_LEARN` logs, so
/// that logs which never look alike cost little.
const FREE_LEARNS: u64 = 512;
const LOGS_PER_LEARN: u64 = 32;
const LAYOUT_MAX_PIECES: usize = 128;
const LAYOUT_MAX_LIT_BYTES: usize = 4096;
const EMPTY_SLOT: u16 = u16::MAX;

const PIECE_KV_QUOTED: u8 = 0;
const PIECE_KV_UNQUOTED: u8 = 1;
const PIECE_JSON_STR: u8 = 2;
const PIECE_JSON_INT: u8 = 3;
const PIECE_JSON_BOOL: u8 = 4;
const PIECE_JSON_ARRAY: u8 = 5;

const KV_CLASS_NON_SCANNED: u8 = 0;
const KV_CLASS_STR: u8 = 1;
const KV_CLASS_BIG_INT: u8 = 2;
const KV_CLASS_SLOW: u8 = 3;

const CACHE_UNSET_U16: u16 = u16::MAX - 2;
const LOOKUP_DEFAULT_U16: u16 = u16::MAX - 1;
const CACHE_NONE_U16: u16 = u16::MAX;

#[inline]
pub(super) fn encode_exec_opts(opts: ExecOpts) -> u8 {
    u8::from(opts.allow_unmatched_json)
        | (u8::from(opts.require_specific) << 1)
        | (u8::from(opts.require_recent_form) << 2)
}

/// Context recorded on a non-layout direct hit so `commit_direct_plan` can learn a whole layout.
#[derive(Debug, Clone, Copy, Default)]
pub(super) enum LayoutLearnCtx {
    #[default]
    None,
    Route(RouteCandidate),
    ForType {
        use_event_service: bool,
        opts_bits: u8,
    },
}

/// Compact handle returned on a whole-layout match.
#[derive(Debug, Clone, Copy)]
pub(super) struct DirectLayoutHit {
    pub(super) layout_id: u16,
    pub(super) branch_slot: u8,
    /// `Some(true)` when `ByteMarks` already proved the full body has no `@` or `%`.
    pub(super) no_email_marks: Option<bool>,
    /// `Some(true)` when `ByteMarks` already proved the full body has no `SPECIAL` bytes.
    pub(super) body_plain_ascii: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LayoutBodyKind {
    Kv {
        keeps_zeros: bool,
        splits_at_comma: bool,
        other_open_quotes: u128,
    },
    Json,
}

#[derive(Debug, Clone)]
enum LayoutScope {
    Route {
        service: Vec<u8>,
        cand: RouteCandidate,
        marker_in_lits: bool,
        marker_val_prefix: Option<(u16, [u8; 8], u8)>,
        extra_texts: [u32; MAX_HITS],
        extra_len: u8,
    },
    ForType {
        use_event_service: bool,
        opts_bits: u8,
    },
}

#[derive(Debug, Clone, Copy)]
struct LayoutPiece {
    lit_off: u32,
    lit_len: u16,
    kind: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FastValRef {
    Piece(u16, u8),
    Op(u16),
    Const { start: u32, len: u32, plain: bool },
}

#[derive(Debug, Clone, Copy)]
enum FastTmplPart {
    Lit { start: u32, len: u32 },
    Piece(u16, u8),
}

#[derive(Debug, Clone, Copy)]
#[allow(clippy::struct_excessive_bools)]
struct FastIntRange {
    low: Option<f64>,
    low_inc: bool,
    high: Option<f64>,
    high_inc: bool,
    cs: u32,
    cl: u32,
    plain: bool,
    is_match_all: bool,
}

#[derive(Debug, Clone)]
enum FastOp {
    Date {
        sources: Vec<(u16, u8, bool)>,
    },
    Status {
        sources: Vec<(FastValRef, bool)>,
        parse_code: bool,
        last_raw: [u8; 24],
        last_len: u8,
        last_res: (&'static str, u8),
    },
    Service {
        sources: Vec<(u16, u8, bool)>,
    },
    StringBuilder {
        parts: Vec<FastTmplPart>,
        replace_missing: bool,
        has_placeholder: bool,
        prev: Option<FastValRef>,
    },
    IntRangeCategory {
        piece_idx: u16,
        piece_kind: u8,
        ranges: Vec<FastIntRange>,
        prev: Option<FastValRef>,
        last_raw: [u8; 16],
        last_len: u8,
        last_hit: u16,
    },
    Lookup {
        piece_idx: u16,
        piece_kind: u8,
        entries: Vec<(Vec<u8>, u32, u32, bool)>,
        default_val: Option<(u32, u32, bool)>,
        prev: Option<FastValRef>,
        last_raw: [u8; 16],
        last_len: u8,
        last_hit: u16,
    },
    RemapStr {
        piece_idx: u16,
        piece_kind: u8,
        java_float: bool,
        sets_changed: bool,
        sets_specific: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FastEntryKind {
    Const,
    KvQuotedStr,
    JsonStr,
    JsonInt,
    JsonBool,
    KvUnquoted,
    KvUnquotedAsStr,
    JsonScalarAsStr,
    JsonArray,
    Computed,
}

#[derive(Debug, Clone, Copy)]
struct FastEntry {
    slab_off: u32,
    slab_len: u16,
    prefix_len: u16,
    src_idx: u16,
    out_idx: u16,
    kind: FastEntryKind,
    flags: u8,
    flags2: u8,
}

#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
struct LayoutBranch {
    /// Raw bytes of `guard_piece` that selected this branch (empty when unguarded).
    guard_val: Vec<u8>,
    branch_idx: usize,
    ops: Vec<FastOp>,
    /// Output evaluation specs mapping `computed_slot` -> `(FastValRef, email_clean_if_body_clean)`.
    computed_refs: Vec<(FastValRef, bool)>,
    entries: Vec<FastEntry>,
    init_service_piece: Option<(u16, u8)>,
    trace_piece: Option<(u16, u8)>,
    span_piece: Option<(u16, u8)>,
    /// Sum of guaranteed non-empty scanned strings (`hallow.log_type` + `Const` + `KvQuotedStr` + `KvUnquotedAsStr` + `JsonScalarAsStr`).
    static_scanned_count: u64,
    /// True if every entry in `entries` is free of builtin/trace/span collisions for the super-fast loop.
    fast_loop_ok: bool,
    static_any_grok_matched: bool,
    static_non_catchall_grok: bool,
    static_grok_extracted: usize,
    static_any_changed: bool,
    static_specific_changes: u32,
    initial_custom_non_empty: bool,
    has_message_grok: bool,
    json_hint: bool,
}

#[derive(Debug, Clone)]
struct DirectLayout {
    plan_id: usize,
    type_idx: usize,
    body_kind: LayoutBodyKind,
    scope: LayoutScope,
    /// The value that selects among `branches`, or `u16::MAX` when unguarded.
    guard_piece: u16,
    branches: Vec<LayoutBranch>,
}

/// Fixed text, then a value. A log is followed from step to step, so layouts that begin alike
/// share their first steps.
#[derive(Debug, Clone, Copy)]
struct LayoutStep {
    /// The first 16 bytes of the text, and which of them it has.
    text: u128,
    mask: u128,
    piece: LayoutPiece,
    may_end: bool,
    /// The step to try after this one, and the one to try in its place.
    next: u16,
    other: u16,
}

impl LayoutStep {
    fn new(piece: LayoutPiece, text: &[u8]) -> Self {
        let mut start = [0u8; 16];
        let len = text.len().min(16);
        start[..len].copy_from_slice(&text[..len]);
        Self {
            text: u128::from_le_bytes(start),
            mask: if len == 0 {
                0
            } else {
                u128::MAX >> (128 - len * 8)
            },
            piece,
            may_end: false,
            next: EMPTY_SLOT,
            other: EMPTY_SLOT,
        }
    }

    /// Whether `body` has the text of this step at `pos`.
    #[inline(always)]
    #[allow(clippy::inline_always)]
    fn is_at(&self, body: &[u8], pos: usize, end_limit: usize, lit_slab: &[u8]) -> bool {
        let len = usize::from(self.piece.lit_len);
        if pos + len > end_limit {
            return false;
        }
        let here = body.get(pos..).and_then(|rest| rest.first_chunk::<16>());
        if let Some(here) = here {
            return (u128::from_le_bytes(*here) ^ self.text) & self.mask == 0
                && (len <= 16
                    || eq_lit_fast(body, pos, lit_slab, self.piece.lit_off as usize, len));
        }
        eq_lit_fast(body, pos, lit_slab, self.piece.lit_off as usize, len)
    }
}

/// A layout that is complete after a step and this fixed text.
#[derive(Debug, Clone, Copy)]
struct LayoutEnd {
    layout: u16,
    trail_off: u32,
    trail_len: u16,
}

impl LayoutEnd {
    #[inline]
    fn is_rest_of(self, body: &[u8], pos: usize, end_limit: usize, lit_slab: &[u8]) -> bool {
        let len = usize::from(self.trail_len);
        pos + len == end_limit && eq_lit_fast(body, pos, lit_slab, self.trail_off as usize, len)
    }
}

/// Where the logs of one service or type begin.
#[derive(Debug)]
struct LayoutRoot {
    of: LayoutScopeKey<Vec<u8>>,
    body_kind: LayoutBodyKind,
    next: u16,
    /// The bytes that no unquoted value starts with.
    no_start: Box<[bool; 256]>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LayoutScopeKey<S> {
    Route(S),
    ForType {
        type_idx: usize,
        use_event_service: bool,
        opts_bits: u8,
    },
}

impl LayoutScopeKey<Vec<u8>> {
    fn is(&self, other: LayoutScopeKey<&[u8]>) -> bool {
        match (self, other) {
            (Self::Route(service), LayoutScopeKey::Route(other)) => bytes_eq_fast(service, other),
            (
                &Self::ForType {
                    type_idx,
                    use_event_service,
                    opts_bits,
                },
                other @ LayoutScopeKey::ForType { .. },
            ) => {
                other
                    == LayoutScopeKey::ForType {
                        type_idx,
                        use_event_service,
                        opts_bits,
                    }
            }
            _ => false,
        }
    }
}

/// Bounded per-worker cache of learned whole-log layouts.
#[derive(Debug, Default)]
pub(super) struct DirectLayoutCache {
    slots: Vec<Option<DirectLayout>>,
    roots: Vec<LayoutRoot>,
    steps: Vec<LayoutStep>,
    /// What may come to an end after each step.
    ends: Vec<Vec<LayoutEnd>>,
    /// The fixed texts of all steps, with 32 zero bytes at the end.
    lit_slab: Vec<u8>,
    marks: TextMarks,
    logs: u64,
    learns: u64,
}

/// Compare `haystack[pos..pos + len]` against `lit_slab[off..off + len]`.
/// `lit_slab` has 32 trailing zero bytes; caller checks `pos + len <= haystack.len()`.
#[inline(always)]
#[allow(clippy::inline_always)]
fn eq_lit_fast(haystack: &[u8], pos: usize, lit_slab: &[u8], off: usize, len: usize) -> bool {
    if len == 0 {
        return true;
    }
    if len <= 8 {
        if let (Some(h), Some(e)) = (
            haystack.get(pos..).and_then(|s| s.first_chunk::<8>()),
            lit_slab.get(off..).and_then(|s| s.first_chunk::<8>()),
        ) {
            let mask = u64::MAX >> (64 - len * 8);
            return ((u64::from_le_bytes(*h) ^ u64::from_le_bytes(*e)) & mask) == 0;
        }
        return haystack[pos..pos + len] == lit_slab[off..off + len];
    }
    if len <= 16 {
        if let (Some(h), Some(e)) = (
            haystack.get(pos..).and_then(|s| s.first_chunk::<16>()),
            lit_slab.get(off..).and_then(|s| s.first_chunk::<16>()),
        ) {
            let mask = u128::MAX >> (128 - len * 8);
            return ((u128::from_le_bytes(*h) ^ u128::from_le_bytes(*e)) & mask) == 0;
        }
        let h = &haystack[pos..pos + len];
        let e = &lit_slab[off..off + len];
        if let (Some(h0), Some(e0), Some(h1), Some(e1)) = (
            h.first_chunk::<8>(),
            e.first_chunk::<8>(),
            h.last_chunk::<8>(),
            e.last_chunk::<8>(),
        ) {
            return u64::from_ne_bytes(*h0) == u64::from_ne_bytes(*e0)
                && u64::from_ne_bytes(*h1) == u64::from_ne_bytes(*e1);
        }
        return h == e;
    }
    let h = &haystack[pos..pos + len];
    let e = &lit_slab[off..off + len];
    if len <= 32
        && let (Some(h0), Some(e0), Some(h1), Some(e1)) = (
            h.first_chunk::<16>(),
            e.first_chunk::<16>(),
            h.last_chunk::<16>(),
            e.last_chunk::<16>(),
        )
    {
        return u128::from_ne_bytes(*h0) == u128::from_ne_bytes(*e0)
            && u128::from_ne_bytes(*h1) == u128::from_ne_bytes(*e1);
    }
    let (hc, _) = h.as_chunks::<16>();
    let (ec, _) = e.as_chunks::<16>();
    for (a, b) in hc.iter().zip(ec) {
        if u128::from_ne_bytes(*a) != u128::from_ne_bytes(*b) {
            return false;
        }
    }
    if let (Some(ht), Some(et)) = (h.last_chunk::<16>(), e.last_chunk::<16>()) {
        return u128::from_ne_bytes(*ht) == u128::from_ne_bytes(*et);
    }
    true
}

/// Classify a plain ASCII unquoted KV value while rejecting `=` (and `,` when `reject_comma`).
#[inline(always)]
#[allow(clippy::inline_always)]
fn scan_unquoted_kv_val(s: &[u8], keeps_zeros: bool, reject_comma: bool) -> Option<u8> {
    let len = s.len();
    let b0 = s[0];
    if b0 == b'=' || (reject_comma && b0 == b',') {
        return None;
    }
    if !b0.is_ascii_digit() && !matches!(b0, b'-' | b'+' | b'.') {
        for &b in &s[1..] {
            if b == b'=' || (reject_comma && b == b',') {
                return None;
            }
        }
        if (b0 == b't' && len == 4 && s == b"true") || (b0 == b'f' && len == 5 && s == b"false") {
            return Some(KV_CLASS_NON_SCANNED);
        }
        return Some(KV_CLASS_STR);
    }
    if matches!(b0, b'1'..=b'9') {
        let mut i = 1usize;
        while i < len && s[i].is_ascii_digit() {
            i += 1;
        }
        if i == len {
            if len <= 12 {
                return Some(KV_CLASS_NON_SCANNED);
            }
            if len <= 18 || (len == 19 && b0 <= b'8') {
                return Some(KV_CLASS_BIG_INT);
            }
            return Some(KV_CLASS_SLOW);
        }
        let mut dots = 0u8;
        let mut could_be_float = true;
        for &b in &s[i..] {
            if b == b'=' || (reject_comma && b == b',') {
                return None;
            }
            if b == b'.' {
                dots = dots.saturating_add(1);
            } else if !(b.is_ascii_digit() || matches!(b, b'e' | b'E' | b'+' | b'-')) {
                could_be_float = false;
            }
        }
        if dots == 1 && could_be_float && s[len - 1] != b'.' {
            return Some(KV_CLASS_SLOW);
        }
        return Some(KV_CLASS_STR);
    }
    if b0 == b'0' {
        if len == 1 {
            return Some(KV_CLASS_NON_SCANNED);
        }
        for &b in &s[1..] {
            if b == b'=' || (reject_comma && b == b',') {
                return None;
            }
        }
        if keeps_zeros && s[1].is_ascii_digit() {
            return Some(KV_CLASS_STR);
        }
        return Some(KV_CLASS_SLOW);
    }
    for &b in &s[1..] {
        if b == b'=' || (reject_comma && b == b',') {
            return None;
        }
    }
    if b0 == b'-'
        && (2..=19).contains(&len)
        && matches!(s[1], b'1'..=b'9')
        && s[2..].iter().all(u8::is_ascii_digit)
    {
        return Some(KV_CLASS_NON_SCANNED);
    }
    Some(KV_CLASS_SLOW)
}

/// The same as [`scan_unquoted_kv_val`] for `body[pos..end]`, by its marks.
#[inline(always)]
#[allow(clippy::inline_always)]
fn class_of_value(
    body: &[u8],
    marks: &TextMarks,
    pos: usize,
    end: usize,
    keeps_zeros: bool,
    reject_comma: bool,
) -> Option<u8> {
    let len = end - pos;
    let slow = || scan_unquoted_kv_val(&body[pos..end], keeps_zeros, reject_comma);
    if len >= TextMarks::READ {
        return slow();
    }
    let all = (1u64 << len) - 1;
    let commas = if reject_comma {
        marks.from::<{ kind::COMMA }>(pos)
    } else {
        0
    };
    if (marks.from::<{ kind::EQUALS }>(pos) | commas) & all != 0 {
        return None;
    }
    let others = marks.from::<{ kind::NO_DIGIT }>(pos) & all;
    match body[pos] {
        b'1'..=b'9' if others == 0 && len <= 12 => Some(KV_CLASS_NON_SCANNED),
        b'1'..=b'9' if others != 0 => {
            let dots = marks.from::<{ kind::DOT }>(pos) & all;
            // With one dot it may be a number.
            if dots == 0 || dots & (dots - 1) != 0 {
                Some(KV_CLASS_STR)
            } else {
                slow()
            }
        }
        b't' | b'f' if !(4..=5).contains(&len) => Some(KV_CLASS_STR),
        b'0'..=b'9' | b'-' | b'+' | b'.' | b't' | b'f' => slow(),
        _ => Some(KV_CLASS_STR),
    }
}

/// Match a canonical JSON integer at/// Match a canonical JSON integer at `body[pos..end_limit]` (rejecting `-0`, floats, and overflow).
#[inline(always)]
#[allow(clippy::inline_always)]
fn match_json_int(body: &[u8], pos: usize, end_limit: usize) -> Option<usize> {
    if pos >= end_limit {
        return None;
    }
    let neg = body[pos] == b'-';
    let d_start = pos + usize::from(neg);
    if d_start >= end_limit {
        return None;
    }
    let first = body[d_start];
    let end = if first == b'0' {
        if neg {
            return None;
        }
        let next = d_start + 1;
        if next < end_limit && body[next].is_ascii_digit() {
            return None;
        }
        next
    } else if matches!(first, b'1'..=b'9') {
        let mut p = d_start + 1;
        while p < end_limit && body[p].is_ascii_digit() {
            p += 1;
        }
        let d_len = p - d_start;
        if d_len > 19 {
            return None;
        }
        if d_len == 19 {
            let acc = parse_u64_swar_in_buf(body, d_start, 19)?;
            let _ = signed_from_u64(acc, neg)?;
        }
        p
    } else {
        return None;
    };
    if end < end_limit && matches!(body[end], b'.' | b'e' | b'E') {
        return None;
    }
    Some(end)
}

/// Match a plain ASCII non-empty JSON array `[...]` starting at `body[pos] == b'['`.
fn match_plain_json_array(
    body: &[u8],
    pos: usize,
    end_limit: usize,
    marks: &TextMarks,
) -> Option<usize> {
    if pos >= end_limit || body[pos] != b'[' {
        return None;
    }
    let mut p = pos + 1;
    let mut depth = 1usize;
    let mut has_content = false;
    while p < end_limit {
        let b = body[p];
        match b {
            b'"' => {
                has_content = true;
                let s = p + 1;
                let close = marks.next::<{ kind::SPECIAL }>(s, end_limit);
                if close >= end_limit || body[close] != b'"' {
                    return None;
                }
                p = close + 1;
            }
            b'[' | b'{' => {
                has_content = true;
                depth += 1;
                if depth > MAX_NESTING_DEPTH {
                    return None;
                }
                p += 1;
            }
            b']' | b'}' => {
                depth -= 1;
                p += 1;
                if depth == 0 {
                    return (b == b']' && has_content).then_some(p);
                }
            }
            b'\\' => return None,
            b' ' | b'\t' | b'\r' | b'\n' => p += 1,
            b if b < 0x20 || !b.is_ascii() => return None,
            _ => {
                has_content = true;
                p += 1;
            }
        }
    }
    None
}

/// True when `raw` is already a canonical single plain-string JSON array (`["..."]` with no spaces).
#[inline]
fn is_canonical_single_str_array(raw: &[u8]) -> bool {
    raw.len() >= 4
        && raw[0] == b'['
        && raw[1] == b'"'
        && raw[raw.len() - 2] == b'"'
        && raw[raw.len() - 1] == b']'
        && is_plain_json_bytes(&raw[2..raw.len() - 2])
}

fn no_value_starts(kind: LayoutBodyKind) -> Box<[bool; 256]> {
    let mut no = Box::new([false; 256]);
    if let LayoutBodyKind::Kv {
        other_open_quotes, ..
    } = kind
    {
        for (byte, no) in (0u8..=255).zip(no.iter_mut()) {
            *no = matches!(byte, b' ' | b'"' | b'{')
                || !byte.is_ascii()
                || (other_open_quotes >> byte) & 1 == 1;
        }
    }
    no
}

/// Where the first name of a `key=value` log starts. Many logs have a date and a host before it,
/// which no rule reads. `None` when that text has anything but plain words.
#[inline]
fn first_name(body: &[u8]) -> Option<usize> {
    const IN_WORDS: [bool; 256] = {
        let mut is = [false; 256];
        let mut byte = 0u8;
        while byte < 0x80 {
            is[byte as usize] = byte.is_ascii_alphanumeric()
                || matches!(byte, b' ' | b'.' | b':' | b'-' | b'_' | b'/' | b'+');
            byte += 1;
        }
        is
    };
    let start = Rest::AfterHeader.start_bytes(body);
    let mut all = true;
    for byte in &body[..start] {
        all &= IN_WORDS[usize::from(*byte)];
    }
    all.then_some(start)
}

/// Where a value ends, where the text after it starts, and the class of an unquoted one.
#[inline(always)]
#[allow(clippy::inline_always)]
fn match_value(
    kind: u8,
    body_kind: LayoutBodyKind,
    no_start: &[bool; 256],
    body: &[u8],
    pos: usize,
    end_limit: usize,
    marks: &TextMarks,
) -> Option<(usize, usize, u8)> {
    if kind == PIECE_KV_QUOTED || kind == PIECE_JSON_STR {
        let hit = marks.next::<{ kind::SPECIAL }>(pos, end_limit);
        if hit >= end_limit || body[hit] != b'"' {
            return None;
        }
        if kind == PIECE_KV_QUOTED && (hit <= pos || body[pos] == b' ' || body[hit - 1] == b' ') {
            return None;
        }
        return Some((hit, hit + 1, KV_CLASS_STR));
    }
    let end = match (kind, body_kind) {
        (
            PIECE_KV_UNQUOTED,
            LayoutBodyKind::Kv {
                keeps_zeros,
                splits_at_comma,
                ..
            },
        ) => {
            if pos >= end_limit || no_start[usize::from(body[pos])] {
                return None;
            }
            let end = marks.next::<{ kind::SEPARATOR }>(pos, end_limit);
            if marks.next::<{ kind::SPECIAL }>(pos, end) < end {
                return None;
            }
            let class = class_of_value(body, marks, pos, end, keeps_zeros, splits_at_comma)?;
            return Some((end, end, class));
        }
        (PIECE_JSON_INT, _) => {
            let digits = marks.from::<{ kind::NO_DIGIT }>(pos).trailing_zeros() as usize;
            let end = pos + digits;
            if (1..=18).contains(&digits) && end < end_limit && body[pos] != b'0' {
                if matches!(body[end], b'.' | b'e' | b'E') {
                    return None;
                }
                end
            } else {
                match_json_int(body, pos, end_limit)?
            }
        }
        (PIECE_JSON_BOOL, _) => {
            let rest = body.get(pos..end_limit)?;
            if rest.starts_with(b"true") {
                pos + 4
            } else if rest.starts_with(b"false") {
                pos + 5
            } else {
                return None;
            }
        }
        (PIECE_JSON_ARRAY, _) => match_plain_json_array(body, pos, end_limit, marks)?,
        _ => return None,
    };
    Some((end, end, KV_CLASS_NON_SCANNED))
}

impl DirectLayout {
    #[inline]
    fn select_branch(&self, body: &[u8], vals: &[(u32, u32)]) -> Option<usize> {
        if self.guard_piece == u16::MAX {
            return (!self.branches.is_empty()).then_some(0);
        }
        let (s, l) = *vals.get(usize::from(self.guard_piece))?;
        let raw = slice_u32(body, s, l);
        self.branches
            .iter()
            .position(|b| bytes_eq_fast(b.guard_val.as_slice(), raw))
    }

    #[inline]
    fn route_markers_ok(&self, detector: &Detector, body: &[u8], vals: &[(u32, u32)]) -> bool {
        let LayoutScope::Route {
            cand,
            marker_in_lits,
            marker_val_prefix,
            extra_texts,
            extra_len,
            ..
        } = &self.scope
        else {
            return false;
        };
        let marker_ok = if *marker_in_lits {
            true
        } else if let Some((p_idx, pref, plen)) = marker_val_prefix {
            let Some(&(s, l)) = vals.get(usize::from(*p_idx)) else {
                return false;
            };
            slice_u32(body, s, l).starts_with(&pref[..usize::from(*plen)])
        } else {
            detector
                .text(cand.marker_id)
                .is_some_and(|n| memmem::find(body, n.as_bytes()).is_some())
        };
        if !marker_ok {
            return false;
        }
        let elen = usize::from(*extra_len);
        if elen == 0 {
            return true;
        }
        let dummy = RouteCandidate {
            type_idx: cand.type_idx,
            marker_id: cand.marker_id,
            extra_texts: *extra_texts,
            extra_len: *extra_len,
            marker_guaranteed: true,
        };
        extra_texts_match(detector, &dummy, body)
    }
}

#[inline]
fn eval_piece_int_fast(
    body: &[u8],
    piece_idx: u16,
    piece_kind: u8,
    keeps_zeros: bool,
    scratch: &PlanScratch,
) -> Option<i64> {
    let (s, l) = scratch.layout_vals[usize::from(piece_idx)];
    let start = s as usize;
    let len = l as usize;
    match piece_kind {
        PIECE_JSON_INT => {
            let neg = body[start] == b'-';
            let d_start = start + usize::from(neg);
            let d_len = len - usize::from(neg);
            let acc = parse_u64_swar_in_buf(body, d_start, d_len)?;
            signed_from_u64(acc, neg)
        }
        PIECE_KV_UNQUOTED => {
            let cls = scratch.layout_kinds[usize::from(piece_idx)];
            if cls == KV_CLASS_NON_SCANNED || cls == KV_CLASS_BIG_INT {
                let neg = body[start] == b'-';
                let d_start = start + usize::from(neg);
                let d_len = len - usize::from(neg);
                if d_len == 0 || !body[d_start].is_ascii_digit() {
                    return None;
                }
                let acc = parse_u64_swar_in_buf(body, d_start, d_len)?;
                return signed_from_u64(acc, neg);
            }
            if cls == KV_CLASS_STR {
                return None;
            }
            match parse_kv_unquoted_scalar(body, start, len, keeps_zeros) {
                KvParsedVal::Int(i) => Some(i),
                _ => None,
            }
        }
        _ => None,
    }
}

#[inline]
fn eval_piece_runtime(
    body: &[u8],
    piece_idx: u16,
    piece_kind: u8,
    keeps_zeros: bool,
    scratch: &PlanScratch,
) -> RuntimeVal {
    let (start, len) = scratch.layout_vals[usize::from(piece_idx)];
    match piece_kind {
        PIECE_KV_QUOTED | PIECE_JSON_STR => RuntimeVal::Str {
            loc: StrLoc::Body { start, len },
            plain: true,
        },
        PIECE_JSON_INT => eval_piece_int_fast(body, piece_idx, piece_kind, keeps_zeros, scratch)
            .map_or(RuntimeVal::Missing, RuntimeVal::Int),
        PIECE_JSON_BOOL => RuntimeVal::Bool(body[start as usize] == b't'),
        PIECE_JSON_ARRAY => RuntimeVal::RawArr { start, len },
        PIECE_KV_UNQUOTED => {
            let cls = scratch.layout_kinds[usize::from(piece_idx)];
            if cls == KV_CLASS_STR {
                return RuntimeVal::Str {
                    loc: StrLoc::Body { start, len },
                    plain: true,
                };
            }
            match parse_kv_unquoted_scalar(body, start as usize, len as usize, keeps_zeros) {
                KvParsedVal::Str => RuntimeVal::Str {
                    loc: StrLoc::Body { start, len },
                    plain: true,
                },
                KvParsedVal::Int(i) => RuntimeVal::Int(i),
                KvParsedVal::Float(f) => RuntimeVal::Float(f),
                KvParsedVal::Bool(b) => RuntimeVal::Bool(b),
            }
        }
        _ => RuntimeVal::Missing,
    }
}

#[inline]
fn eval_fast_ref(
    r: FastValRef,
    body: &[u8],
    keeps_zeros: bool,
    scratch: &PlanScratch,
) -> RuntimeVal {
    match r {
        FastValRef::Piece(p, k) => eval_piece_runtime(body, p, k, keeps_zeros, scratch),
        FastValRef::Op(i) => scratch
            .op_vals
            .get(usize::from(i))
            .copied()
            .unwrap_or(RuntimeVal::Missing),
        FastValRef::Const { start, len, plain } => RuntimeVal::Str {
            loc: StrLoc::Const { start, len },
            plain,
        },
    }
}

#[inline]
fn piece_raw_bytes<'a>(body: &'a [u8], vals: &[(u32, u32)], piece_idx: u16) -> &'a [u8] {
    let (s, l) = vals[usize::from(piece_idx)];
    slice_u32(body, s, l)
}

impl LayoutBranch {
    /// Evaluate only the metadata/branch ops needed for this matched layout branch, populating
    /// `scratch.ready` and `scratch.out_vals`. Returns `false` if the log fails match opts or
    /// hits an unplannable corner case (caller falls back to existing path).
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn eval_fast(
        &mut self,
        body_kind: LayoutBodyKind,
        body: &[u8],
        const_slab: &str,
        incoming_service_empty: bool,
        opts: ExecOpts,
        received_ms: i64,
        scratch: &mut PlanScratch,
        caches: &mut ValueCaches,
    ) -> bool {
        scratch.reset_exec();
        let keeps_zeros = matches!(
            body_kind,
            LayoutBodyKind::Kv {
                keeps_zeros: true,
                ..
            }
        );

        let mut any_changed = self.static_any_changed;
        let mut specific_changes = self.static_specific_changes;
        let mut timestamp_ms: Option<i64> = None;
        let mut status: Option<(&'static str, u8)> = None;
        let mut service_val: Option<StrLoc> = if incoming_service_empty {
            self.init_service_piece
                .and_then(|(p, k)| piece_to_str_loc(body, p, k, keeps_zeros, scratch))
        } else {
            None
        };

        for op in &mut self.ops {
            let out_val = match op {
                FastOp::Date { sources } => {
                    for &(p, k, non_gen) in &*sources {
                        let parsed = match k {
                            PIECE_KV_QUOTED | PIECE_JSON_STR => {
                                let raw = piece_raw_bytes(body, &scratch.layout_vals, p);
                                parse_date_fast(raw, received_ms, &mut caches.date)
                            }
                            PIECE_JSON_INT => eval_piece_int_fast(body, p, k, keeps_zeros, scratch),
                            PIECE_KV_UNQUOTED => {
                                let cls = scratch.layout_kinds[usize::from(p)];
                                if cls == KV_CLASS_NON_SCANNED || cls == KV_CLASS_BIG_INT {
                                    eval_piece_int_fast(body, p, k, keeps_zeros, scratch)
                                } else {
                                    let (s, l) = scratch.layout_vals[usize::from(p)];
                                    match parse_kv_unquoted_scalar(
                                        body,
                                        s as usize,
                                        l as usize,
                                        keeps_zeros,
                                    ) {
                                        KvParsedVal::Int(i) => Some(i),
                                        KvParsedVal::Float(f) =>
                                        {
                                            #[allow(clippy::cast_possible_truncation)]
                                            Some(f as i64)
                                        }
                                        KvParsedVal::Str => parse_date_fast(
                                            slice_u32(body, s, l),
                                            received_ms,
                                            &mut caches.date,
                                        ),
                                        KvParsedVal::Bool(_) => None,
                                    }
                                }
                            }
                            _ => None,
                        };
                        if let Some(ms) = parsed {
                            timestamp_ms = Some(ms);
                            if non_gen {
                                any_changed = true;
                                specific_changes = specific_changes.saturating_add(1);
                            }
                            break;
                        }
                    }
                    scratch.op_vals.push(RuntimeVal::Missing);
                    continue;
                }
                FastOp::Status {
                    sources,
                    parse_code,
                    last_raw,
                    last_len,
                    last_res,
                } => {
                    for &(src, non_gen) in &*sources {
                        let resolved = match src {
                            FastValRef::Piece(p, PIECE_KV_QUOTED | PIECE_JSON_STR) => {
                                let raw = piece_raw_bytes(body, &scratch.layout_vals, p);
                                if *last_len > 0
                                    && usize::from(*last_len) == raw.len()
                                    && bytes_eq_fast(&last_raw[..raw.len()], raw)
                                {
                                    Some(*last_res)
                                } else {
                                    let pair = if *parse_code {
                                        caches.status_from_bytes(raw)
                                    } else {
                                        let norm = std::str::from_utf8(raw)
                                            .map_or("info", normalize_status_static);
                                        (norm, status_to_otlp_severity(norm))
                                    };
                                    if !raw.is_empty() && raw.len() <= last_raw.len() {
                                        last_raw[..raw.len()].copy_from_slice(raw);
                                        #[allow(clippy::cast_possible_truncation)]
                                        {
                                            *last_len = raw.len() as u8;
                                        }
                                        *last_res = pair;
                                    }
                                    Some(pair)
                                }
                            }
                            other => match eval_fast_ref(other, body, keeps_zeros, scratch) {
                                RuntimeVal::Int(code) if *parse_code => {
                                    status_from_code(code).map(|w| (w, status_to_otlp_severity(w)))
                                }
                                RuntimeVal::Str { loc, .. } => {
                                    let raw = resolve_loc_bytes(
                                        loc,
                                        body,
                                        b"",
                                        &scratch.unescape_buf,
                                        &scratch.op_buf,
                                        const_slab,
                                    );
                                    Some(if *parse_code {
                                        caches.status_from_bytes(raw)
                                    } else {
                                        let norm = std::str::from_utf8(raw)
                                            .map_or("info", normalize_status_static);
                                        (norm, status_to_otlp_severity(norm))
                                    })
                                }
                                _ => None,
                            },
                        };
                        if let Some(pair) = resolved {
                            status = Some(pair);
                            if non_gen {
                                any_changed = true;
                                specific_changes = specific_changes.saturating_add(1);
                            }
                            break;
                        }
                    }
                    match status {
                        Some((norm, _)) => RuntimeVal::Str {
                            loc: StrLoc::Static(norm),
                            plain: true,
                        },
                        None => RuntimeVal::Missing,
                    }
                }
                FastOp::Service { sources } => {
                    for &(p, k, non_gen) in &*sources {
                        if let Some(loc) = piece_to_str_loc(body, p, k, keeps_zeros, scratch) {
                            service_val = Some(loc);
                            if non_gen {
                                any_changed = true;
                                specific_changes = specific_changes.saturating_add(1);
                            }
                            break;
                        }
                    }
                    match service_val {
                        Some(loc) => RuntimeVal::Str { loc, plain: false },
                        None => RuntimeVal::Missing,
                    }
                }
                FastOp::StringBuilder {
                    parts,
                    replace_missing,
                    has_placeholder,
                    prev,
                    ..
                } => {
                    let out_start = scratch.op_buf.len();
                    let mut ok = true;
                    for part in &*parts {
                        match *part {
                            FastTmplPart::Lit { start, len } => {
                                scratch.op_buf.extend_from_slice(slice_u32(
                                    const_slab.as_bytes(),
                                    start,
                                    len,
                                ));
                            }
                            FastTmplPart::Piece(piece, kind) => {
                                let (s, l) = scratch.layout_vals[usize::from(piece)];
                                match kind {
                                    PIECE_KV_QUOTED | PIECE_JSON_STR | PIECE_JSON_INT
                                    | PIECE_JSON_BOOL => {
                                        scratch.op_buf.extend_from_slice(slice_u32(body, s, l));
                                    }
                                    PIECE_KV_UNQUOTED => {
                                        let cls = scratch.layout_kinds[usize::from(piece)];
                                        if cls == KV_CLASS_SLOW {
                                            match parse_kv_unquoted_scalar(
                                                body,
                                                s as usize,
                                                l as usize,
                                                keeps_zeros,
                                            ) {
                                                KvParsedVal::Str => scratch
                                                    .op_buf
                                                    .extend_from_slice(slice_u32(body, s, l)),
                                                KvParsedVal::Int(i) => {
                                                    let mut nb = [0u8; 32];
                                                    scratch
                                                        .op_buf
                                                        .extend_from_slice(fmt_i64_buf(i, &mut nb));
                                                }
                                                KvParsedVal::Float(f) => {
                                                    scratch.op_buf.extend_from_slice(
                                                        super::values::fmt_json_float(f).as_bytes(),
                                                    );
                                                }
                                                KvParsedVal::Bool(b) => {
                                                    scratch.op_buf.extend_from_slice(if b {
                                                        b"true"
                                                    } else {
                                                        b"false"
                                                    });
                                                }
                                            }
                                        } else {
                                            scratch.op_buf.extend_from_slice(slice_u32(body, s, l));
                                        }
                                    }
                                    _ => {
                                        if !*replace_missing {
                                            ok = false;
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if ok {
                        let out_len = scratch.op_buf.len() - out_start;
                        let (Ok(start), Ok(len)) =
                            (u32::try_from(out_start), u32::try_from(out_len))
                        else {
                            return false;
                        };
                        if start.checked_add(len).is_none() {
                            return false;
                        }
                        if *has_placeholder {
                            any_changed = true;
                            specific_changes = specific_changes.saturating_add(1);
                        }
                        let plain = is_plain_json_bytes(&scratch.op_buf[out_start..]);
                        RuntimeVal::Str {
                            loc: StrLoc::OpBuf { start, len },
                            plain,
                        }
                    } else {
                        scratch.op_buf.truncate(out_start);
                        prev.map_or(RuntimeVal::Missing, |pr| {
                            eval_fast_ref(pr, body, keeps_zeros, scratch)
                        })
                    }
                }
                FastOp::IntRangeCategory {
                    piece_idx,
                    piece_kind,
                    ranges,
                    prev,
                    last_raw,
                    last_len,
                    last_hit,
                } => {
                    let raw = piece_raw_bytes(body, &scratch.layout_vals, *piece_idx);
                    let hit_idx = if *last_hit != CACHE_UNSET_U16
                        && usize::from(*last_len) == raw.len()
                        && bytes_eq_fast(&last_raw[..raw.len()], raw)
                    {
                        (*last_hit != CACHE_NONE_U16).then_some(usize::from(*last_hit))
                    } else {
                        let num = match eval_piece_int_fast(
                            body,
                            *piece_idx,
                            *piece_kind,
                            keeps_zeros,
                            scratch,
                        ) {
                            Some(i) =>
                            {
                                #[allow(clippy::cast_precision_loss)]
                                Some(i as f64)
                            }
                            None => match eval_piece_runtime(
                                body,
                                *piece_idx,
                                *piece_kind,
                                keeps_zeros,
                                scratch,
                            ) {
                                RuntimeVal::Float(f) => Some(f),
                                _ => None,
                            },
                        };
                        let found = num.and_then(|v| {
                            ranges
                                .iter()
                                .position(|r| eval_range(v, r.low, r.low_inc, r.high, r.high_inc))
                        });
                        let code = found
                            .and_then(|i| u16::try_from(i).ok())
                            .filter(|&i| i < CACHE_UNSET_U16)
                            .unwrap_or(CACHE_NONE_U16);
                        if raw.len() <= last_raw.len()
                            && (found.is_none() || code != CACHE_NONE_U16)
                        {
                            last_raw[..raw.len()].copy_from_slice(raw);
                            #[allow(clippy::cast_possible_truncation)]
                            {
                                *last_len = raw.len() as u8;
                            }
                            *last_hit = code;
                        }
                        found
                    };
                    if let Some(idx) = hit_idx {
                        let r = ranges[idx];
                        if !r.is_match_all {
                            any_changed = true;
                            specific_changes = specific_changes.saturating_add(1);
                        }
                        RuntimeVal::Str {
                            loc: StrLoc::Const {
                                start: r.cs,
                                len: r.cl,
                            },
                            plain: r.plain,
                        }
                    } else {
                        prev.map_or(RuntimeVal::Missing, |pr| {
                            eval_fast_ref(pr, body, keeps_zeros, scratch)
                        })
                    }
                }
                FastOp::Lookup {
                    piece_idx,
                    piece_kind,
                    entries,
                    default_val,
                    prev,
                    last_raw,
                    last_len,
                    last_hit,
                } => {
                    let raw = piece_raw_bytes(body, &scratch.layout_vals, *piece_idx);
                    let use_raw_key = *piece_kind != PIECE_KV_UNQUOTED
                        || scratch.layout_kinds[usize::from(*piece_idx)] != KV_CLASS_SLOW;
                    if !use_raw_key {
                        return false;
                    }
                    let hit = if *last_hit != CACHE_UNSET_U16
                        && usize::from(*last_len) == raw.len()
                        && bytes_eq_fast(&last_raw[..raw.len()], raw)
                    {
                        match *last_hit {
                            CACHE_NONE_U16 => None,
                            LOOKUP_DEFAULT_U16 => {
                                default_val.map(|(cs, cl, plain)| (cs, cl, plain, false))
                            }
                            idx => entries
                                .get(usize::from(idx))
                                .map(|&(_, cs, cl, plain)| (cs, cl, plain, true)),
                        }
                    } else {
                        let mut code = CACHE_NONE_U16;
                        let found = if let Some((i, &(_, cs, cl, plain))) = entries
                            .iter()
                            .enumerate()
                            .find(|(_, (ek, ..))| ek.as_slice() == raw)
                        {
                            if let Ok(i16) = u16::try_from(i)
                                && i16 < CACHE_UNSET_U16
                            {
                                code = i16;
                            }
                            Some((cs, cl, plain, true))
                        } else if let Some((cs, cl, plain)) = *default_val {
                            code = LOOKUP_DEFAULT_U16;
                            Some((cs, cl, plain, false))
                        } else {
                            None
                        };
                        if raw.len() <= last_raw.len()
                            && (found.is_none() || code != CACHE_NONE_U16)
                        {
                            last_raw[..raw.len()].copy_from_slice(raw);
                            #[allow(clippy::cast_possible_truncation)]
                            {
                                *last_len = raw.len() as u8;
                            }
                            *last_hit = code;
                        }
                        found
                    };
                    if let Some((cs, cl, plain, is_specific)) = hit {
                        any_changed = true;
                        if is_specific {
                            specific_changes = specific_changes.saturating_add(1);
                        }
                        RuntimeVal::Str {
                            loc: StrLoc::Const { start: cs, len: cl },
                            plain,
                        }
                    } else {
                        prev.map_or(RuntimeVal::Missing, |pr| {
                            eval_fast_ref(pr, body, keeps_zeros, scratch)
                        })
                    }
                }
                FastOp::RemapStr {
                    piece_idx,
                    piece_kind,
                    java_float,
                    sets_changed,
                    sets_specific,
                } => {
                    if *sets_changed {
                        any_changed = true;
                    }
                    if *sets_specific {
                        specific_changes = specific_changes.saturating_add(1);
                    }
                    let (start, len) = scratch.layout_vals[usize::from(*piece_idx)];
                    if *piece_kind == PIECE_KV_UNQUOTED
                        && scratch.layout_kinds[usize::from(*piece_idx)] == KV_CLASS_SLOW
                    {
                        match parse_kv_unquoted_scalar(
                            body,
                            start as usize,
                            len as usize,
                            keeps_zeros,
                        ) {
                            KvParsedVal::Str => RuntimeVal::Str {
                                loc: StrLoc::Body { start, len },
                                plain: true,
                            },
                            KvParsedVal::Int(i) => {
                                let mut nb = [0u8; 32];
                                let d = fmt_i64_buf(i, &mut nb);
                                let Some(loc) = push_op_buf(&mut scratch.op_buf, d) else {
                                    return false;
                                };
                                RuntimeVal::Str { loc, plain: true }
                            }
                            KvParsedVal::Float(f) => {
                                let s = if *java_float {
                                    format_java_double(f)
                                } else {
                                    super::values::fmt_json_float(f)
                                };
                                let Some(loc) = push_op_buf(&mut scratch.op_buf, s.as_bytes())
                                else {
                                    return false;
                                };
                                RuntimeVal::Str { loc, plain: true }
                            }
                            KvParsedVal::Bool(b) => RuntimeVal::Str {
                                loc: StrLoc::Static(if b { "true" } else { "false" }),
                                plain: true,
                            },
                        }
                    } else {
                        // (put there at once, because a copy has to wait for its parts)
                        scratch.op_vals.push(RuntimeVal::Str {
                            loc: StrLoc::Body { start, len },
                            plain: true,
                        });
                        continue;
                    }
                }
            };
            scratch.op_vals.push(out_val);
        }

        // Exact `matched` + caller-opts checks matching `eval_branch_phase1`.
        let matched = if self.has_message_grok && !self.json_hint {
            self.static_any_grok_matched || (self.initial_custom_non_empty && any_changed)
        } else {
            (self.initial_custom_non_empty || self.static_any_grok_matched) && any_changed
        };
        if !(matched || opts.allow_unmatched_json && self.initial_custom_non_empty) {
            return false;
        }
        if opts.require_specific && !(self.static_non_catchall_grok || specific_changes > 0) {
            return false;
        }
        if opts.require_recent_form
            && !(self.static_non_catchall_grok || self.static_grok_extracted > 0 || self.json_hint)
        {
            return false;
        }

        for &(val_ref, _) in &self.computed_refs {
            let mut rv = eval_fast_ref(val_ref, body, keeps_zeros, scratch);
            if let RuntimeVal::RawArr { start, len } = rv {
                let raw = slice_u32(body, start, len);
                if is_canonical_single_str_array(raw) {
                    rv = RuntimeVal::Str {
                        loc: StrLoc::Body { start, len },
                        plain: false,
                    };
                } else {
                    let Ok(val) = serde_json::from_slice::<Value>(raw) else {
                        return false;
                    };
                    let canon = val.to_string();
                    let (Ok(a_start), Ok(a_len)) = (
                        u32::try_from(scratch.arr_buf.len()),
                        u32::try_from(canon.len()),
                    ) else {
                        return false;
                    };
                    if a_start.checked_add(a_len).is_none() {
                        return false;
                    }
                    scratch.arr_buf.extend_from_slice(canon.as_bytes());
                    rv = RuntimeVal::JsonArr {
                        start: a_start,
                        len: a_len,
                    };
                }
            }
            scratch.out_vals.push(rv);
        }

        let trace_id = self
            .trace_piece
            .and_then(|(p, k)| piece_to_str_loc(body, p, k, keeps_zeros, scratch));
        let span_id = self
            .span_piece
            .and_then(|(p, k)| piece_to_str_loc(body, p, k, keeps_zeros, scratch));
        scratch.ready = super::ReadyApply {
            timestamp_ms,
            status,
            service: service_val.filter(|_| incoming_service_empty),
            trace_id,
            span_id,
            new_body: None,
        };
        true
    }
}

#[inline]
fn push_op_buf(op_buf: &mut Vec<u8>, bytes: &[u8]) -> Option<StrLoc> {
    let start = u32::try_from(op_buf.len()).ok()?;
    let len = u32::try_from(bytes.len()).ok()?;
    let _ = start.checked_add(len)?;
    op_buf.extend_from_slice(bytes);
    Some(StrLoc::OpBuf { start, len })
}

#[inline]
fn piece_to_str_loc(
    body: &[u8],
    piece_idx: u16,
    piece_kind: u8,
    keeps_zeros: bool,
    scratch: &mut PlanScratch,
) -> Option<StrLoc> {
    let (start, len) = scratch.layout_vals[usize::from(piece_idx)];
    match piece_kind {
        PIECE_KV_QUOTED | PIECE_JSON_STR | PIECE_JSON_INT | PIECE_JSON_BOOL => {
            Some(StrLoc::Body { start, len })
        }
        PIECE_KV_UNQUOTED => {
            let cls = scratch.layout_kinds[usize::from(piece_idx)];
            if cls != KV_CLASS_SLOW {
                return Some(StrLoc::Body { start, len });
            }
            match parse_kv_unquoted_scalar(body, start as usize, len as usize, keeps_zeros) {
                KvParsedVal::Str => Some(StrLoc::Body { start, len }),
                KvParsedVal::Int(i) => {
                    let mut nb = [0u8; 32];
                    push_op_buf(&mut scratch.op_buf, fmt_i64_buf(i, &mut nb))
                }
                KvParsedVal::Float(f) => push_op_buf(
                    &mut scratch.op_buf,
                    super::values::fmt_json_float(f).as_bytes(),
                ),
                KvParsedVal::Bool(true) => Some(StrLoc::Static("true")),
                KvParsedVal::Bool(false) => Some(StrLoc::Static("false")),
            }
        }
        _ => None,
    }
}

impl DirectLayoutCache {
    #[inline]
    fn get(&self, id: u16) -> Option<&DirectLayout> {
        self.slots.get(usize::from(id))?.as_ref()
    }

    pub(super) fn invalidate_plan(&mut self, plan_id: usize) {
        for slot in &mut self.slots {
            if slot.as_ref().is_some_and(|l| l.plan_id == plan_id) {
                *slot = None;
            }
        }
    }

    /// Follow `body` from step to step up to its end. The values go into `scratch.layout_vals`, and
    /// the classes of those of a `key=value` log into `scratch.layout_kinds`. The answer is the last
    /// step and where the text after its value starts.
    #[inline]
    fn follow(
        &mut self,
        root: usize,
        body: &[u8],
        end_limit: usize,
        scratch: &mut PlanScratch,
    ) -> Option<(usize, usize)> {
        scratch.layout_vals.clear();
        scratch.layout_kinds.clear();
        let Self {
            roots,
            steps,
            ends,
            lit_slab,
            marks,
            ..
        } = self;
        let LayoutRoot {
            body_kind,
            next: first,
            no_start,
            ..
        } = &mut roots[root];
        let is_kv = matches!(body_kind, LayoutBodyKind::Kv { .. });
        let mut pos = if is_kv {
            first_name(&body[..end_limit])?
        } else {
            0
        };
        let mut last = EMPTY_SLOT;
        let mut id = *first;
        loop {
            let (mut before, mut tries) = (EMPTY_SLOT, 0u32);
            let (step, start, (end, after, class)) = loop {
                let step = steps.get(usize::from(id))?;
                let start = pos + usize::from(step.piece.lit_len);
                if step.is_at(body, pos, end_limit, lit_slab)
                    && let Some(value) = match_value(
                        step.piece.kind,
                        *body_kind,
                        no_start,
                        body,
                        start,
                        end_limit,
                        marks,
                    )
                {
                    break (step, start, value);
                }
                (before, id, tries) = (id, step.other, tries + 1);
            };
            let (next, may_end) = (step.next, step.may_end);
            #[allow(clippy::cast_possible_truncation)]
            scratch
                .layout_vals
                .push((start as u32, (end - start) as u32));
            if is_kv {
                scratch.layout_kinds.push(class);
            }
            if tries > 1 {
                // Try it first the next time.
                steps[usize::from(before)].other = steps[usize::from(id)].other;
                let front = match last {
                    EMPTY_SLOT => std::mem::replace(first, id),
                    last => std::mem::replace(&mut steps[usize::from(last)].next, id),
                };
                steps[usize::from(id)].other = front;
            }
            pos = after;
            if may_end
                && ends[usize::from(id)]
                    .iter()
                    .any(|e| e.is_rest_of(body, pos, end_limit, lit_slab))
            {
                return Some((usize::from(id), pos));
            }
            (last, id) = (id, next);
        }
    }

    /// Match `body` with the layouts learned for a service or a type, using the `ByteMarks` that
    /// are there already.
    #[allow(clippy::too_many_arguments)]
    fn find(
        &mut self,
        of: LayoutScopeKey<&[u8]>,
        plans: &[Option<CompiledPlan>],
        detector: Option<&Detector>,
        opts: ExecOpts,
        service: &[u8],
        body: &[u8],
        body_marks: Option<(&ByteMarks, usize)>,
        is_json: bool,
        received_ms: i64,
        scratch: &mut PlanScratch,
        caches: &mut ValueCaches,
    ) -> Option<(usize, DirectLayoutHit)> {
        self.logs += 1;
        if self.roots.is_empty() || body.is_empty() || body.len() > u32::MAX as usize {
            return None;
        }
        let end_limit = if is_json {
            body.len()
        } else {
            let el = trim_end_kv_ws(body);
            if el == 0 || (el < body.len() && !body[el..].iter().all(|&b| b == b' ')) {
                return None;
            }
            el
        };
        let marks_info =
            body_marks.map(|(m, at)| m.any_two::<SPECIAL, EMAIL_MARK>(at, at + end_limit));
        let full_body_marked = marks_info.is_some() && end_limit == body.len();
        let no_email_marks = full_body_marked.then(|| marks_info.is_some_and(|(_, e)| !e));
        let body_plain_ascii =
            full_body_marked.then(|| marks_info.is_some_and(|(special, _)| !special));

        if !self.marks.set(&body[..end_limit]) {
            return None;
        }

        for root in 0..self.roots.len() {
            let start = &self.roots[root];
            if matches!(start.body_kind, LayoutBodyKind::Json) != is_json || !start.of.is(of) {
                continue;
            }
            let Some((step, pos)) = self.follow(root, body, end_limit, scratch) else {
                continue;
            };
            for end in &self.ends[step] {
                if !end.is_rest_of(body, pos, end_limit, &self.lit_slab) {
                    continue;
                }
                let Some(Some(layout)) = self.slots.get_mut(usize::from(end.layout)) else {
                    continue;
                };
                if let Some(detector) = detector
                    && !layout.route_markers_ok(detector, body, &scratch.layout_vals)
                {
                    continue;
                }
                let Some(branch_slot) = layout.select_branch(body, &scratch.layout_vals) else {
                    continue;
                };
                let branch = &mut layout.branches[branch_slot];
                let Some(Some(plan)) = plans.get(layout.plan_id) else {
                    continue;
                };
                let Some(BranchOutcome::Plan(bp)) = plan.branches.get(branch.branch_idx) else {
                    continue;
                };
                if !branch.eval_fast(
                    layout.body_kind,
                    body,
                    bp.const_slab.as_str(),
                    service.is_empty(),
                    opts,
                    received_ms,
                    scratch,
                    caches,
                ) {
                    continue;
                }
                let hit = DirectLayoutHit {
                    layout_id: end.layout,
                    branch_slot: u8::try_from(branch_slot).ok()?,
                    no_email_marks,
                    body_plain_ascii,
                };
                return Some((layout.type_idx, hit));
            }
        }
        None
    }

    /// Find the type of a log by the layouts that logs of its service had before.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn try_match_route(
        &mut self,
        plans: &[Option<CompiledPlan>],
        detector: &Detector,
        service: &[u8],
        body: &[u8],
        body_marks: Option<(&ByteMarks, usize)>,
        is_json: bool,
        received_ms: i64,
        scratch: &mut PlanScratch,
        caches: &mut ValueCaches,
    ) -> Option<(usize, DirectLayoutHit)> {
        let opts = ExecOpts {
            allow_unmatched_json: false,
            require_specific: false,
            require_recent_form: true,
            replace_body: false,
        };
        self.find(
            LayoutScopeKey::Route(service),
            plans,
            Some(detector),
            opts,
            service,
            body,
            body_marks,
            is_json,
            received_ms,
            scratch,
            caches,
        )
    }

    /// Find the layout of a log whose type is known (`Named` / `WrittenBy` / `OfService`).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn try_match_for_type(
        &mut self,
        plans: &[Option<CompiledPlan>],
        type_idx: usize,
        use_event_service: bool,
        opts: ExecOpts,
        service: &[u8],
        body: &[u8],
        body_marks: Option<(&ByteMarks, usize)>,
        is_json: bool,
        received_ms: i64,
        scratch: &mut PlanScratch,
        caches: &mut ValueCaches,
    ) -> Option<DirectLayoutHit> {
        let of = LayoutScopeKey::ForType {
            type_idx,
            use_event_service,
            opts_bits: encode_exec_opts(opts),
        };
        self.find(
            of,
            plans,
            None,
            opts,
            service,
            body,
            body_marks,
            is_json,
            received_ms,
            scratch,
            caches,
        )
        .map(|(_, hit)| hit)
    }

    /// The step after `last`, or the first one of `root`, with this fixed text and kind of value.
    fn step_for(
        &mut self,
        root: usize,
        last: Option<usize>,
        lit: &[u8],
        kind: u8,
    ) -> Option<usize> {
        let front = last.map_or(self.roots[root].next, |step| self.steps[step].next);
        let mut id = front;
        while let Some(step) = self.steps.get(usize::from(id)) {
            let at = step.piece.lit_off as usize;
            let text = &self.lit_slab[at..at + usize::from(step.piece.lit_len)];
            if step.piece.kind == kind && text == lit {
                return Some(usize::from(id));
            }
            id = step.other;
        }
        let id = u16::try_from(self.steps.len())
            .ok()
            .filter(|id| *id != EMPTY_SLOT)?;
        let (lit_off, lit_len) = self.keep_text(lit)?;
        let piece = LayoutPiece {
            lit_off,
            lit_len,
            kind,
        };
        let mut step = LayoutStep::new(piece, lit);
        step.other = front;
        self.steps.push(step);
        self.ends.push(Vec::new());
        match last {
            Some(step) => self.steps[step].next = id,
            None => self.roots[root].next = id,
        }
        Some(usize::from(id))
    }

    fn keep_text(&mut self, text: &[u8]) -> Option<(u32, u16)> {
        let end = self.lit_slab.len().saturating_sub(32);
        let place = (u32::try_from(end).ok()?, u16::try_from(text.len()).ok()?);
        self.lit_slab.truncate(end);
        self.lit_slab.extend_from_slice(text);
        self.lit_slab.resize(self.lit_slab.len() + 32, 0);
        Some(place)
    }

    /// Learn (or attach a new branch to) a whole-log layout right after a direct plan commit.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(super) fn learn_from_plan(
        &mut self,
        type_idx: usize,
        plan_id: usize,
        branch_idx: usize,
        plan: &CompiledPlan,
        kv_info: Option<KvRuleInfo<'_>>,
        learn_ctx: LayoutLearnCtx,
        detector: &Detector,
        service: &[u8],
        body: &[u8],
        scratch: &PlanScratch,
    ) {
        if self.learns >= FREE_LEARNS + self.logs / LOGS_PER_LEARN {
            return;
        }
        self.learns += 1;
        let BranchOutcome::Plan(bp) = &plan.branches[branch_idx] else {
            return;
        };
        let DirectEmitSlot::Ready(direct) = &bp.direct else {
            return;
        };
        if direct.has_check_all || direct.has_web_hit || bp.message != SymVal::RawMessage {
            return;
        }
        if !scratch.tags_out.is_empty() || !scratch.web_hits.is_empty() {
            return;
        }
        if body.is_empty() || body.len() > u32::MAX as usize {
            return;
        }

        // Build literal pieces + span-to-piece map from the current scan.
        let mut lit_slab = Vec::new();
        let mut pieces = Vec::new();
        let mut span_to_piece: Vec<u16> = Vec::new();
        let mut span_ranges: Vec<(u32, u32)> = Vec::new();
        let (body_kind, trail_off, trail_len) = match plan.input_kind {
            PlanInputKind::Kv { keeps_zeros } => {
                let Some(info) = kv_info else {
                    return;
                };
                let kv = info.kv;
                if info.rule_idx != 0
                    || kv.delim != "="
                    || kv.pair_delim == ";"
                    || !kv.splits_at_space
                    || kv.has_space
                    || kv.has_quote
                    || !kv
                        .pair_delim
                        .bytes()
                        .all(|b| matches!(b, b' ' | b',' | b';'))
                {
                    return;
                }
                let mut other_open_quotes = 0u128;
                let mut has_dquote = false;
                for &(open, close) in &kv.quotes {
                    if open == '"' {
                        if close != '"' {
                            return;
                        }
                        has_dquote = true;
                    } else if open.is_ascii()
                        && let Ok(b) = u8::try_from(open)
                    {
                        other_open_quotes |= 1u128 << b;
                    }
                }
                if !has_dquote {
                    return;
                }
                let end_limit = trim_end_kv_ws(body);
                if end_limit == 0
                    || (end_limit < body.len() && !body[end_limit..].iter().all(|&b| b == b' '))
                    || !crate::byte_marks::is_plain_ascii_no_bs(&body[..end_limit])
                {
                    return;
                }
                if scratch.kv_spans.is_empty() || scratch.kv_spans.len() > LAYOUT_MAX_PIECES {
                    return;
                }
                let Some(start) = first_name(&body[..end_limit]) else {
                    return;
                };
                if scratch.kv_spans[0].key_start as usize != start {
                    return;
                }
                let mut prev_end = start;
                for (si, sp) in scratch.kv_spans.iter().enumerate() {
                    if sp.in_unescape || !sp.plain_val || sp.val_len == 0 {
                        return;
                    }
                    let vs = sp.val_start as usize;
                    let ve = vs + sp.val_len as usize;
                    if vs <= prev_end || ve > end_limit {
                        return;
                    }
                    // Ensure clean left boundary (`"` or `=`) for PII and no trimmed spaces inside.
                    let prev_b = body[vs - 1];
                    if sp.quoted {
                        if prev_b != b'"' || ve >= end_limit || body[ve] != b'"' {
                            return;
                        }
                        if body[vs] == b' ' || body[ve - 1] == b' ' {
                            return;
                        }
                    } else {
                        if prev_b != b'=' {
                            return;
                        }
                        if ve < end_limit && body[ve] != b' ' {
                            return;
                        }
                        if scan_unquoted_kv_val(&body[vs..ve], keeps_zeros, kv.splits_at_comma)
                            .is_none()
                        {
                            return;
                        }
                    }
                    // The first name has no space, so `Rest::AfterHeader` starts at it.
                    if si == 0
                        && body[start..vs]
                            .iter()
                            .any(|&b| matches!(b, b'\t'..=b'\r' | b' '))
                    {
                        return;
                    }
                    let lit = &body[prev_end..vs];
                    if lit_slab.len().saturating_add(lit.len()) > LAYOUT_MAX_LIT_BYTES {
                        return;
                    }
                    let Ok(lit_off) = u32::try_from(lit_slab.len()) else {
                        return;
                    };
                    let Ok(lit_len) = u16::try_from(lit.len()) else {
                        return;
                    };
                    lit_slab.extend_from_slice(lit);
                    let Ok(p_idx) = u16::try_from(pieces.len()) else {
                        return;
                    };
                    pieces.push(LayoutPiece {
                        lit_off,
                        lit_len,
                        kind: if sp.quoted {
                            PIECE_KV_QUOTED
                        } else {
                            PIECE_KV_UNQUOTED
                        },
                    });
                    span_to_piece.push(p_idx);
                    span_ranges.push((sp.val_start, sp.val_len));
                    prev_end = if sp.quoted { ve + 1 } else { ve };
                }
                let trail = &body[prev_end..end_limit];
                if lit_slab.len().saturating_add(trail.len()) > LAYOUT_MAX_LIT_BYTES {
                    return;
                }
                let Ok(trail_off) = u32::try_from(lit_slab.len()) else {
                    return;
                };
                let Ok(trail_len) = u16::try_from(trail.len()) else {
                    return;
                };
                lit_slab.extend_from_slice(trail);
                (
                    LayoutBodyKind::Kv {
                        keeps_zeros,
                        splits_at_comma: kv.splits_at_comma,
                        other_open_quotes,
                    },
                    trail_off,
                    trail_len,
                )
            }
            PlanInputKind::Json => {
                if !scratch.json_all_plain
                    || scratch.json_spans.is_empty()
                    || scratch.json_spans.len() > LAYOUT_MAX_PIECES
                {
                    return;
                }
                let end_limit = body.len();
                let mut prev_end = 0usize;
                for sp in &scratch.json_spans {
                    if sp.in_unescape {
                        return;
                    }
                    let piece_kind = match sp.kind {
                        JsonKind::Str => PIECE_JSON_STR,
                        JsonKind::Int => PIECE_JSON_INT,
                        JsonKind::Bool(_) => PIECE_JSON_BOOL,
                        JsonKind::Array => PIECE_JSON_ARRAY,
                        JsonKind::Null | JsonKind::EmptyArray | JsonKind::EmptyObj => {
                            span_to_piece.push(u16::MAX);
                            continue;
                        }
                        JsonKind::Float => return,
                    };
                    let vs = sp.val_start as usize;
                    let ve = vs + sp.val_len as usize;
                    if vs == 0 || vs < prev_end || ve > end_limit {
                        return;
                    }
                    // Verify clean left boundary for PII (`"` or `:` or whitespace, never word/`\`).
                    let prev_b = body[vs - 1];
                    if prev_b.is_ascii_alphanumeric() || prev_b == b'_' || prev_b == b'\\' {
                        return;
                    }
                    match piece_kind {
                        PIECE_JSON_STR if prev_b != b'"' || ve >= end_limit || body[ve] != b'"' => {
                            return;
                        }
                        PIECE_JSON_INT if match_json_int(body, vs, end_limit) != Some(ve) => {
                            return;
                        }
                        _ => {}
                    }
                    let lit = &body[prev_end..vs];
                    if lit_slab.len().saturating_add(lit.len()) > LAYOUT_MAX_LIT_BYTES {
                        return;
                    }
                    let Ok(lit_off) = u32::try_from(lit_slab.len()) else {
                        return;
                    };
                    let Ok(lit_len) = u16::try_from(lit.len()) else {
                        return;
                    };
                    lit_slab.extend_from_slice(lit);
                    let Ok(p_idx) = u16::try_from(pieces.len()) else {
                        return;
                    };
                    pieces.push(LayoutPiece {
                        lit_off,
                        lit_len,
                        kind: piece_kind,
                    });
                    span_to_piece.push(p_idx);
                    span_ranges.push((sp.val_start, sp.val_len));
                    prev_end = if piece_kind == PIECE_JSON_STR {
                        ve + 1
                    } else {
                        ve
                    };
                }
                if pieces.is_empty() {
                    return;
                }
                let trail = &body[prev_end..end_limit];
                if lit_slab.len().saturating_add(trail.len()) > LAYOUT_MAX_LIT_BYTES {
                    return;
                }
                let Ok(trail_off) = u32::try_from(lit_slab.len()) else {
                    return;
                };
                let Ok(trail_len) = u16::try_from(trail.len()) else {
                    return;
                };
                lit_slab.extend_from_slice(trail);
                (LayoutBodyKind::Json, trail_off, trail_len)
            }
            PlanInputKind::Positional => return,
        };
        lit_slab.resize(lit_slab.len() + 32, 0);

        // Determine branch guard span (must be either unguarded or depend on one input span).
        let (guard_piece, guard_val) = if bp.guards.is_empty() {
            (u16::MAX, Vec::new())
        } else if let Some(SymVal::Span(g_span)) = bp.guard_cache.val {
            let Some(&p_idx) = span_to_piece.get(usize::from(g_span)) else {
                return;
            };
            if p_idx == u16::MAX {
                return;
            }
            let (gs, gl) = span_ranges[usize::from(p_idx)];
            if gl > 64 {
                return;
            }
            (p_idx, slice_u32(body, gs, gl).to_vec())
        } else {
            return;
        };

        let Some(built_branch) =
            build_layout_branch(branch_idx, bp, direct, &span_to_piece, &pieces, guard_val)
        else {
            return;
        };

        let scope = match learn_ctx {
            LayoutLearnCtx::None => return,
            LayoutLearnCtx::Route(cand) => {
                if service.len() > super::MAX_CACHED_VAL_LEN {
                    return;
                }
                build_route_scope(
                    service,
                    cand,
                    detector,
                    &lit_slab,
                    &pieces,
                    trail_off,
                    trail_len,
                    &span_ranges,
                    body,
                )
            }
            LayoutLearnCtx::ForType {
                use_event_service,
                opts_bits,
            } => LayoutScope::ForType {
                use_event_service,
                opts_bits,
            },
        };

        let _ = self.keep(
            &lit_slab,
            &pieces,
            (trail_off, trail_len),
            DirectLayout {
                plan_id,
                type_idx,
                body_kind,
                scope,
                guard_piece,
                branches: vec![built_branch],
            },
        );
    }

    /// Add a layout, or its branch when the layout is there already.
    fn keep(
        &mut self,
        lit_slab: &[u8],
        pieces: &[LayoutPiece],
        (trail_off, trail_len): (u32, u16),
        mut layout: DirectLayout,
    ) -> Option<()> {
        let text = |off: u32, len: u16| &lit_slab[off as usize..off as usize + usize::from(len)];
        if self.slots.len() >= MAX_DIRECT_LAYOUTS
            || self.steps.len() + pieces.len() > MAX_LAYOUT_STEPS
        {
            *self = Self {
                logs: self.logs,
                learns: self.learns,
                ..Self::default()
            };
        }
        let of = match &layout.scope {
            LayoutScope::Route { service, .. } => LayoutScopeKey::Route(service.clone()),
            &LayoutScope::ForType {
                use_event_service,
                opts_bits,
            } => LayoutScopeKey::ForType {
                type_idx: layout.type_idx,
                use_event_service,
                opts_bits,
            },
        };
        let known = |r: &LayoutRoot| r.body_kind == layout.body_kind && r.of == of;
        let root = if let Some(root) = self.roots.iter().position(known) {
            root
        } else {
            self.roots.push(LayoutRoot {
                of,
                body_kind: layout.body_kind,
                next: EMPTY_SLOT,
                no_start: no_value_starts(layout.body_kind),
            });
            self.roots.len() - 1
        };
        let mut last = None;
        for piece in pieces {
            last =
                Some(self.step_for(root, last, text(piece.lit_off, piece.lit_len), piece.kind)?);
        }
        let last = last?;
        let trail = text(trail_off, trail_len);
        for end in &self.ends[last] {
            let at = end.trail_off as usize;
            if self.lit_slab[at..at + usize::from(end.trail_len)] != *trail {
                continue;
            }
            let Some(Some(existing)) = self.slots.get_mut(usize::from(end.layout)) else {
                continue;
            };
            if existing.plan_id == layout.plan_id
                && existing.type_idx == layout.type_idx
                && existing.guard_piece == layout.guard_piece
                && same_scope(&existing.scope, &layout.scope)
            {
                let branch = layout.branches.pop()?;
                let known = existing
                    .branches
                    .iter()
                    .any(|b| b.guard_val == branch.guard_val);
                if !known && existing.branches.len() < MAX_BRANCHES_PER_PLAN {
                    existing.branches.push(branch);
                }
                return Some(());
            }
        }
        let id = u16::try_from(self.slots.len()).ok()?;
        let (trail_off, trail_len) = self.keep_text(trail)?;
        self.steps[last].may_end = true;
        self.ends[last].push(LayoutEnd {
            layout: id,
            trail_off,
            trail_len,
        });
        self.slots.push(Some(layout));
        Some(())
    }
}

fn same_scope(a: &LayoutScope, b: &LayoutScope) -> bool {
    match (a, b) {
        (
            LayoutScope::Route {
                service: sa,
                cand: ca,
                ..
            },
            LayoutScope::Route {
                service: sb,
                cand: cb,
                ..
            },
        ) => sa == sb && ca == cb,
        (
            LayoutScope::ForType {
                use_event_service: ua,
                opts_bits: oa,
            },
            LayoutScope::ForType {
                use_event_service: ub,
                opts_bits: ob,
            },
        ) => ua == ub && oa == ob,
        _ => false,
    }
}

fn needle_in_lits(
    needle: &[u8],
    lit_slab: &[u8],
    pieces: &[LayoutPiece],
    trail_off: u32,
    trail_len: u16,
) -> bool {
    if needle.is_empty() {
        return true;
    }
    for p in pieces {
        let s = p.lit_off as usize;
        let e = s + usize::from(p.lit_len);
        if memmem::find(&lit_slab[s..e], needle).is_some() {
            return true;
        }
    }
    let ts = trail_off as usize;
    let te = ts + usize::from(trail_len);
    memmem::find(&lit_slab[ts..te], needle).is_some()
}

#[allow(clippy::too_many_arguments)]
fn build_route_scope(
    service: &[u8],
    cand: RouteCandidate,
    detector: &Detector,
    lit_slab: &[u8],
    pieces: &[LayoutPiece],
    trail_off: u32,
    trail_len: u16,
    span_ranges: &[(u32, u32)],
    body: &[u8],
) -> LayoutScope {
    let mut marker_in_lits = cand.marker_guaranteed;
    let mut marker_val_prefix = None;
    if !marker_in_lits && let Some(needle) = detector.text(cand.marker_id) {
        let nb = needle.as_bytes();
        if needle_in_lits(nb, lit_slab, pieces, trail_off, trail_len) {
            marker_in_lits = true;
        } else {
            // Check if needle spans end of `lit[i]` + prefix of `val[i]` (e.g. `devid="FG`).
            for (i, p) in pieces.iter().enumerate() {
                let lit =
                    &lit_slab[p.lit_off as usize..p.lit_off as usize + usize::from(p.lit_len)];
                let (vs, vl) = span_ranges[i];
                let val = slice_u32(body, vs, vl);
                let max_split = nb.len().saturating_sub(1).min(lit.len());
                for split in (1..=max_split).rev() {
                    let tail = &nb[split..];
                    if tail.len() <= 8 && lit.ends_with(&nb[..split]) && val.starts_with(tail) {
                        let mut pref = [0u8; 8];
                        pref[..tail.len()].copy_from_slice(tail);
                        if let (Ok(p_idx), Ok(plen)) = (u16::try_from(i), u8::try_from(tail.len()))
                        {
                            marker_val_prefix = Some((p_idx, pref, plen));
                        }
                        break;
                    }
                }
                if marker_val_prefix.is_some() {
                    break;
                }
            }
        }
    }

    let mut extra_texts = [0u32; MAX_HITS];
    let mut extra_len = 0u8;
    for &tid in &cand.extra_texts[..usize::from(cand.extra_len)] {
        if let Some(needle) = detector.text(tid as usize)
            && !needle_in_lits(needle.as_bytes(), lit_slab, pieces, trail_off, trail_len)
            && usize::from(extra_len) < MAX_HITS
        {
            extra_texts[usize::from(extra_len)] = tid;
            extra_len += 1;
        }
    }

    LayoutScope::Route {
        service: service.to_vec(),
        cand,
        marker_in_lits,
        marker_val_prefix,
        extra_texts,
        extra_len,
    }
}

fn map_sym_val(sv: SymVal, span_to_piece: &[u16], pieces: &[LayoutPiece]) -> Option<FastValRef> {
    match sv {
        SymVal::Span(s) => {
            let p = *span_to_piece.get(usize::from(s))?;
            if p == u16::MAX {
                return None;
            }
            Some(FastValRef::Piece(p, pieces[usize::from(p)].kind))
        }
        SymVal::Op(i) => Some(FastValRef::Op(i)),
        SymVal::ConstStr { start, len, plain } => Some(FastValRef::Const { start, len, plain }),
        SymVal::RawMessage | SymVal::InitService => None,
    }
}

#[allow(clippy::too_many_lines)]
fn build_layout_branch(
    branch_idx: usize,
    bp: &BranchPlan,
    direct: &DirectBranchEmit,
    span_to_piece: &[u16],
    pieces: &[LayoutPiece],
    guard_val: Vec<u8>,
) -> Option<LayoutBranch> {
    // Track which `PlanOp` indices are pure `Remap(String)` on a piece so entries can reference
    // the piece directly without touching `out_vals`.
    let mut op_remap_piece: Vec<Option<(u16, u8)>> = Vec::with_capacity(bp.ops.len());
    let mut op_email_clean: Vec<bool> = Vec::with_capacity(bp.ops.len());
    let mut ops = Vec::with_capacity(bp.ops.len());

    for op in &bp.ops {
        let (fast_op, remap_p, clean) = match op {
            PlanOp::Date { sources } => {
                let mut fsrcs = Vec::with_capacity(sources.len());
                for &(sv, non_gen) in sources {
                    let FastValRef::Piece(p, k) = map_sym_val(sv, span_to_piece, pieces)? else {
                        return None;
                    };
                    fsrcs.push((p, k, non_gen));
                }
                (FastOp::Date { sources: fsrcs }, None, false)
            }
            PlanOp::Status {
                sources,
                parse_code,
            } => {
                let mut fsrcs = Vec::with_capacity(sources.len());
                for &(sv, non_gen) in sources {
                    let r = map_sym_val(sv, span_to_piece, pieces)?;
                    fsrcs.push((r, non_gen));
                }
                (
                    FastOp::Status {
                        sources: fsrcs,
                        parse_code: *parse_code,
                        last_raw: [0u8; 24],
                        last_len: 0,
                        last_res: ("info", 9),
                    },
                    None,
                    false,
                )
            }
            PlanOp::Service { sources } => {
                let mut fsrcs = Vec::with_capacity(sources.len());
                for &(sv, non_gen) in sources {
                    let FastValRef::Piece(p, k) = map_sym_val(sv, span_to_piece, pieces)? else {
                        return None;
                    };
                    fsrcs.push((p, k, non_gen));
                }
                (FastOp::Service { sources: fsrcs }, None, false)
            }
            PlanOp::Remap {
                src,
                fmt: Some(fmt @ (TargetFormat::String | TargetFormat::ValueAsString)),
                prev: None,
                sets_changed,
                sets_specific,
            } => {
                let FastValRef::Piece(p, k) = map_sym_val(*src, span_to_piece, pieces)? else {
                    return None;
                };
                if k == PIECE_JSON_ARRAY {
                    return None;
                }
                let java_float = matches!(fmt, TargetFormat::String);
                let direct_p =
                    (!*sets_changed && !*sets_specific && (k != PIECE_KV_UNQUOTED || java_float))
                        .then_some((p, k));
                (
                    FastOp::RemapStr {
                        piece_idx: p,
                        piece_kind: k,
                        java_float,
                        sets_changed: *sets_changed,
                        sets_specific: *sets_specific,
                    },
                    direct_p,
                    false,
                )
            }
            PlanOp::StringBuilder {
                parts,
                replace_missing,
                has_placeholder,
                prev,
            } => {
                let mut fparts = Vec::with_capacity(parts.len());
                let mut lits_email_clean = true;
                for part in parts {
                    match *part {
                        TemplatePart::Lit { start, len } => {
                            let bytes = slice_u32(bp.const_slab.as_bytes(), start, len);
                            if memchr2(b'@', b'%', bytes).is_some() {
                                lits_email_clean = false;
                            }
                            fparts.push(FastTmplPart::Lit { start, len });
                        }
                        TemplatePart::Val(sv) => {
                            let FastValRef::Piece(p, k) = map_sym_val(sv, span_to_piece, pieces)?
                            else {
                                return None;
                            };
                            if k == PIECE_JSON_ARRAY {
                                return None;
                            }
                            fparts.push(FastTmplPart::Piece(p, k));
                        }
                    }
                }
                let fprev = match prev {
                    Some(sv) => Some(map_sym_val(*sv, span_to_piece, pieces)?),
                    None => None,
                };
                (
                    FastOp::StringBuilder {
                        parts: fparts,
                        replace_missing: *replace_missing,
                        has_placeholder: *has_placeholder,
                        prev: fprev,
                    },
                    None,
                    lits_email_clean && fprev.is_none(),
                )
            }
            PlanOp::Category {
                categories,
                prev,
                cache,
            } => {
                let Some(SymVal::Span(c_span)) = cache.val else {
                    return None;
                };
                let p_idx = *span_to_piece.get(usize::from(c_span))?;
                if p_idx == u16::MAX {
                    return None;
                }
                let p_kind = pieces[usize::from(p_idx)].kind;
                let mut ranges = Vec::with_capacity(categories.len());
                let mut all_const_clean = true;
                for &(cs, cl, plain, ref pq, is_match_all) in categories {
                    let PlanQuery::ValTerm {
                        val: SymVal::Span(s),
                        matcher:
                            TermMatcher::Range {
                                low,
                                low_inc,
                                high,
                                high_inc,
                            },
                        coerce_str: false,
                        ..
                    } = pq
                    else {
                        return None;
                    };
                    if *s != c_span {
                        return None;
                    }
                    let cbytes = slice_u32(bp.const_slab.as_bytes(), cs, cl);
                    if PiiFirewall::const_has_builtin_trigger(cbytes) {
                        all_const_clean = false;
                    }
                    ranges.push(FastIntRange {
                        low: *low,
                        low_inc: *low_inc,
                        high: *high,
                        high_inc: *high_inc,
                        cs,
                        cl,
                        plain,
                        is_match_all,
                    });
                }
                let fprev = match prev {
                    Some(sv) => Some(map_sym_val(*sv, span_to_piece, pieces)?),
                    None => None,
                };
                (
                    FastOp::IntRangeCategory {
                        piece_idx: p_idx,
                        piece_kind: p_kind,
                        ranges,
                        prev: fprev,
                        last_raw: [0u8; 16],
                        last_len: 0,
                        last_hit: CACHE_UNSET_U16,
                    },
                    None,
                    all_const_clean && fprev.is_none(),
                )
            }
            PlanOp::Lookup {
                src,
                entries,
                default_val,
                prev,
                ..
            } => {
                let FastValRef::Piece(p_idx, p_kind) = map_sym_val(*src, span_to_piece, pieces)?
                else {
                    return None;
                };
                if p_kind == PIECE_JSON_ARRAY {
                    return None;
                }
                let mut fentries = Vec::with_capacity(entries.len());
                let mut all_const_clean = true;
                for (ek, cs, cl, plain) in entries {
                    let cbytes = slice_u32(bp.const_slab.as_bytes(), *cs, *cl);
                    if PiiFirewall::const_has_builtin_trigger(cbytes) {
                        all_const_clean = false;
                    }
                    fentries.push((ek.as_bytes().to_vec(), *cs, *cl, *plain));
                }
                if let Some((cs, cl, _)) = default_val
                    && PiiFirewall::const_has_builtin_trigger(slice_u32(
                        bp.const_slab.as_bytes(),
                        *cs,
                        *cl,
                    ))
                {
                    all_const_clean = false;
                }
                let fprev = match prev {
                    Some(sv) => Some(map_sym_val(*sv, span_to_piece, pieces)?),
                    None => None,
                };
                (
                    FastOp::Lookup {
                        piece_idx: p_idx,
                        piece_kind: p_kind,
                        entries: fentries,
                        default_val: *default_val,
                        prev: fprev,
                        last_raw: [0u8; 16],
                        last_len: 0,
                        last_hit: CACHE_UNSET_U16,
                    },
                    None,
                    all_const_clean && fprev.is_none(),
                )
            }
            _ => return None,
        };
        op_remap_piece.push(remap_p);
        op_email_clean.push(clean);
        ops.push(fast_op);
    }

    let init_service_piece = match bp.init_service_sym {
        None | Some(SymVal::InitService) => None,
        Some(sv) => {
            let FastValRef::Piece(p, k) = map_sym_val(sv, span_to_piece, pieces)? else {
                return None;
            };
            Some((p, k))
        }
    };
    let trace_piece = match bp.trace_id {
        None => None,
        Some(sv) => {
            let FastValRef::Piece(p, k) = map_sym_val(sv, span_to_piece, pieces)? else {
                return None;
            };
            Some((p, k))
        }
    };
    let span_piece = match bp.span_id {
        None => None,
        Some(sv) => {
            let FastValRef::Piece(p, k) = map_sym_val(sv, span_to_piece, pieces)? else {
                return None;
            };
            Some((p, k))
        }
    };

    let mut computed_refs: Vec<(FastValRef, bool)> = Vec::new();
    let mut entries = Vec::with_capacity(direct.entries.len());
    let mut static_scanned_count = u64::from(bp.type_id_len > 0);
    let mut fast_loop_ok =
        direct.log_type_pii_clean && trace_piece.is_none() && span_piece.is_none();

    for &e in &direct.entries {
        if (e.flags & DF_BUILTIN_MASK) != 0
            || (e.flags2 & (DF2_DEFAULT_TRACE | DF2_DEFAULT_SPAN)) != 0
        {
            fast_loop_ok = false;
        }
        let (kind, src_idx) = match e.val_kind {
            DirectValKind::Const => {
                if (e.flags2 & DF2_CONST_NON_EMPTY) != 0 {
                    static_scanned_count += 1;
                    if (e.flags & DF_CONST_PII_CLEAN) == 0 {
                        fast_loop_ok = false;
                    }
                }
                (FastEntryKind::Const, 0)
            }
            DirectValKind::JsonStr => {
                let p = *span_to_piece.get(usize::from(e.src_idx))?;
                if p == u16::MAX {
                    return None;
                }
                (FastEntryKind::JsonStr, p)
            }
            DirectValKind::JsonInt => {
                let p = *span_to_piece.get(usize::from(e.src_idx))?;
                if p == u16::MAX {
                    return None;
                }
                (FastEntryKind::JsonInt, p)
            }
            DirectValKind::JsonBool => {
                let p = *span_to_piece.get(usize::from(e.src_idx))?;
                if p == u16::MAX {
                    return None;
                }
                (FastEntryKind::JsonBool, p)
            }
            DirectValKind::KvSpan => {
                let p = *span_to_piece.get(usize::from(e.src_idx))?;
                if p == u16::MAX {
                    return None;
                }
                if pieces[usize::from(p)].kind == PIECE_KV_QUOTED {
                    static_scanned_count += 1;
                    (FastEntryKind::KvQuotedStr, p)
                } else {
                    (FastEntryKind::KvUnquoted, p)
                }
            }
            DirectValKind::Computed => {
                let out_meta = bp.outputs[usize::from(e.out_idx)];
                if let SymVal::Op(op_idx) = out_meta.val
                    && let Some((p, pk)) = op_remap_piece[usize::from(op_idx)]
                {
                    match pk {
                        PIECE_KV_QUOTED => {
                            static_scanned_count += 1;
                            (FastEntryKind::KvQuotedStr, p)
                        }
                        PIECE_JSON_STR => (FastEntryKind::JsonStr, p),
                        PIECE_JSON_INT | PIECE_JSON_BOOL => {
                            static_scanned_count += 1;
                            (FastEntryKind::JsonScalarAsStr, p)
                        }
                        PIECE_KV_UNQUOTED => {
                            static_scanned_count += 1;
                            (FastEntryKind::KvUnquotedAsStr, p)
                        }
                        _ => return None,
                    }
                } else if let SymVal::Span(sp_idx) = out_meta.val {
                    let p = *span_to_piece.get(usize::from(sp_idx))?;
                    if p == u16::MAX || pieces[usize::from(p)].kind != PIECE_JSON_ARRAY {
                        return None;
                    }
                    let slot = u16::try_from(computed_refs.len()).ok()?;
                    computed_refs.push((FastValRef::Piece(p, PIECE_JSON_ARRAY), false));
                    (FastEntryKind::JsonArray, slot)
                } else {
                    let r = map_sym_val(out_meta.val, span_to_piece, pieces)?;
                    let clean = match r {
                        FastValRef::Op(oi) => op_email_clean[usize::from(oi)],
                        FastValRef::Const { start, len, .. } => {
                            !PiiFirewall::const_has_builtin_trigger(slice_u32(
                                bp.const_slab.as_bytes(),
                                start,
                                len,
                            ))
                        }
                        FastValRef::Piece(..) => false,
                    };
                    let slot = u16::try_from(computed_refs.len()).ok()?;
                    computed_refs.push((r, clean));
                    (FastEntryKind::Computed, slot)
                }
            }
            DirectValKind::JsonFloat | DirectValKind::PosSpan | DirectValKind::WebHit => {
                return None;
            }
        };
        entries.push(FastEntry {
            slab_off: e.slab_off,
            slab_len: e.slab_len,
            prefix_len: e.prefix_len,
            src_idx,
            out_idx: e.out_idx,
            kind,
            flags: e.flags,
            flags2: e.flags2,
        });
    }

    // Ensure every JSON array piece is validated by `computed_refs` during `eval_fast`.
    for (p_idx, piece) in pieces.iter().enumerate() {
        if piece.kind == PIECE_JSON_ARRAY {
            let pid = u16::try_from(p_idx).ok()?;
            if !computed_refs
                .iter()
                .any(|&(r, _)| r == FastValRef::Piece(pid, PIECE_JSON_ARRAY))
            {
                return None;
            }
        }
    }

    Some(LayoutBranch {
        guard_val,
        branch_idx,
        ops,
        computed_refs,
        entries,
        init_service_piece,
        trace_piece,
        span_piece,
        static_scanned_count,
        fast_loop_ok,
        static_any_grok_matched: bp.static_any_grok_matched,
        static_non_catchall_grok: bp.static_non_catchall_grok,
        static_grok_extracted: bp.static_grok_extracted,
        static_any_changed: bp.static_any_changed,
        static_specific_changes: bp.static_specific_changes,
        initial_custom_non_empty: bp.initial_custom_non_empty,
        has_message_grok: bp.has_message_grok,
        json_hint: bp.json_hint,
    })
}

/// Resolve row metadata (`DirectLogMeta`) for a whole-layout hit.
pub(super) fn prepare_direct_layout(
    plans: &[Option<CompiledPlan>],
    layouts: &DirectLayoutCache,
    hit: DirectLayoutHit,
    orig_body: &[u8],
    orig_service: &[u8],
    incoming_count: usize,
    scratch: &PlanScratch,
) -> Option<DirectLogMeta> {
    let layout = layouts.get(hit.layout_id)?;
    let branch_l = layout.branches.get(usize::from(hit.branch_slot))?;
    let plan = plans.get(layout.plan_id)?.as_ref()?;
    let BranchOutcome::Plan(bp) = plan.branches.get(branch_l.branch_idx)? else {
        return None;
    };
    let DirectEmitSlot::Ready(direct) = &bp.direct else {
        return None;
    };
    let total_max = incoming_count
        .saturating_add(4)
        .saturating_add(branch_l.entries.len());
    if total_max > MAX_FIELDS_PER_EVENT {
        return None;
    }
    let service_override = scratch.ready.service.map(|loc| {
        resolve_loc_bytes(
            loc,
            orig_body,
            orig_service,
            &scratch.unescape_buf,
            &scratch.op_buf,
            &bp.const_slab,
        )
        .to_vec()
    });
    let est_fields_bytes = direct
        .total_names_bytes
        .saturating_add(orig_body.len().saturating_mul(2))
        .saturating_add(scratch.op_buf.len().saturating_mul(2))
        .saturating_add(scratch.arr_buf.len().saturating_mul(2))
        .saturating_add(branch_l.entries.len().saturating_mul(8))
        .saturating_add(128);
    Some(DirectLogMeta {
        timestamp_ms: scratch.ready.timestamp_ms,
        status: scratch.ready.status,
        service_override,
        has_splunk_special: direct.has_splunk_special,
        est_fields_bytes,
        no_email_marks: hit.no_email_marks,
        body_plain_ascii: hit.body_plain_ascii,
    })
}

/// Emit all fields for a whole-layout hit directly into `out`.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(super) fn write_direct_layout_fields(
    plans: &mut [Option<CompiledPlan>],
    layouts: &DirectLayoutCache,
    hit: DirectLayoutHit,
    form: DirectFormMode,
    orig_body: &[u8],
    orig_service: &[u8],
    incoming_syslog: Option<&SyslogHeader<'_>>,
    incoming_list: &[(&[u8], &[u8])],
    pii: Option<&mut DirectPii<'_>>,
    scratch: &mut PlanScratch,
    out: &mut FastOut<'_>,
    splunk_host: &mut Vec<u8>,
) {
    let Some(layout) = layouts.get(hit.layout_id) else {
        return;
    };
    let Some(lb) = layout.branches.get(usize::from(hit.branch_slot)) else {
        return;
    };
    let Some(Some(plan)) = plans.get_mut(layout.plan_id) else {
        return;
    };
    let BranchOutcome::Plan(bp) = &mut plan.branches[lb.branch_idx] else {
        return;
    };
    let bp = bp.as_mut();
    let DirectEmitSlot::Ready(direct) = &mut bp.direct else {
        return;
    };
    let keeps_zeros = matches!(
        layout.body_kind,
        LayoutBodyKind::Kv {
            keeps_zeros: true,
            ..
        }
    );

    let smask = incoming_syslog.map_or(0, SyslogHeader::name_mask);

    // Super-fast specialized path: Webhook/Sumo/ClickHouse JSON, no incoming collisions,
    // and PII either disabled or built-in clean / single-email-match without custom skips.
    let can_super_fast = form == DirectFormMode::Json
        && lb.fast_loop_ok
        && incoming_list.is_empty()
        && (smask & direct.syslog_collision_mask) == 0
        && match pii.as_deref() {
            None => true,
            Some(p) => {
                p.only_builtin
                    && p.body_windows_ready
                    && p.skip_mode != SkipFieldsMode::Custom
                    && !p.fw.has_cc_trigger()
                    && (PiiFirewall::body_windows_empty(p.cache)
                        || p.fw.single_body_email_match(p.cache).is_some())
            }
        };

    if can_super_fast {
        write_layout_super_fast(
            lb,
            direct,
            bp.const_slab.as_str(),
            keeps_zeros,
            orig_body,
            pii,
            scratch,
            out,
        );
        return;
    }

    write_layout_general(
        lb,
        direct,
        bp.outputs.as_slice(),
        bp.key_slab.as_slice(),
        bp.const_slab.as_str(),
        bp.type_id_len,
        keeps_zeros,
        form,
        smask,
        orig_body,
        orig_service,
        incoming_list,
        pii,
        scratch,
        out,
        splunk_host,
    );
}

#[inline]
fn write_val_with_single_email(
    dst: &mut [u8],
    pos: &mut usize,
    orig_body: &[u8],
    start: usize,
    len: usize,
    single_email: Option<(usize, usize, &[u8])>,
    redactions: &mut u64,
) {
    if let Some((ms, me, repl)) = single_email
        && start <= ms
        && me <= start + len
    {
        copy_slice_fast(dst, pos, orig_body, start, ms - start);
        copy_slice_fast(dst, pos, repl, 0, repl.len());
        copy_slice_fast(dst, pos, orig_body, me, start + len - me);
        *redactions += 1;
        return;
    }
    copy_slice_fast(dst, pos, orig_body, start, len);
}

/// Tight zero-branching inner loop for Webhook/Sumo/`ClickHouse` JSON with clean or single-email body.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn write_layout_super_fast(
    lb: &LayoutBranch,
    direct: &DirectBranchEmit,
    const_slab: &str,
    keeps_zeros: bool,
    orig_body: &[u8],
    mut pii: Option<&mut DirectPii<'_>>,
    scratch: &mut PlanScratch,
    out: &mut FastOut<'_>,
) {
    let single_email = match pii.as_deref() {
        Some(p) => {
            let fw = p.fw;
            fw.single_body_email_match(p.cache)
        }
        None => None,
    };
    let email_repl_pad = single_email.map_or(0, |(_, _, r)| {
        r.len().saturating_mul(lb.entries.len().max(1))
    });
    let max_row = direct
        .total_names_bytes
        .saturating_add(orig_body.len().saturating_mul(2))
        .saturating_add(scratch.op_buf.len().saturating_mul(2))
        .saturating_add(scratch.arr_buf.len().saturating_mul(2))
        .saturating_add(lb.entries.len().saturating_mul(32))
        .saturating_add(email_repl_pad)
        .saturating_add(128);
    out.ensure(max_row);

    let wire_slab = direct.wire_slab.as_slice();
    let vals = scratch.layout_vals.as_slice();
    let kinds = scratch.layout_kinds.as_slice();
    let ready = scratch.ready;
    let mut scanned = lb.static_scanned_count;
    let mut redactions = 0u64;

    let (mut dst, mut pos) = out.raw_parts_mut();

    // 1. `hallow.log_type` (always plain & clean in super-fast mode).
    copy_padded_fast(
        dst,
        &mut pos,
        wire_slab,
        0,
        usize::from(direct.log_type_full_len),
    );

    // 2. `status` builtin.
    if let Some((status_word, _)) = ready.status {
        let sb = status_word.as_bytes();
        copy_padded_fast(dst, &mut pos, &PAD_STATUS_KEY, 0, PAD_STATUS_LEN);
        copy_slice_fast(dst, &mut pos, sb, 0, sb.len());
        dst[pos] = b'"';
        pos += 1;
        scanned += u64::from(!sb.is_empty());
    }

    // 3. Branch outputs in exact `BTreeMap` DFS order.
    for &e in &lb.entries {
        let soff = e.slab_off as usize;
        let plen = usize::from(e.prefix_len);
        match e.kind {
            FastEntryKind::Const => {
                copy_padded_fast(dst, &mut pos, wire_slab, soff, usize::from(e.slab_len));
            }
            FastEntryKind::KvQuotedStr => {
                let (s, l) = vals[usize::from(e.src_idx)];
                copy_padded_fast(dst, &mut pos, wire_slab, soff, plen);
                write_val_with_single_email(
                    dst,
                    &mut pos,
                    orig_body,
                    s as usize,
                    l as usize,
                    single_email,
                    &mut redactions,
                );
                dst[pos] = b'"';
                pos += 1;
            }
            FastEntryKind::JsonStr => {
                let (s, l) = vals[usize::from(e.src_idx)];
                let len = l as usize;
                scanned += u64::from(len > 0);
                copy_padded_fast(dst, &mut pos, wire_slab, soff, plen);
                write_val_with_single_email(
                    dst,
                    &mut pos,
                    orig_body,
                    s as usize,
                    len,
                    single_email,
                    &mut redactions,
                );
                dst[pos] = b'"';
                pos += 1;
            }
            FastEntryKind::JsonInt => {
                let (s, l) = vals[usize::from(e.src_idx)];
                let start = s as usize;
                let len = l as usize;
                scanned += u64::from(len >= 13 && orig_body[start] != b'-');
                copy_padded_fast(dst, &mut pos, wire_slab, soff, plen);
                copy_slice_fast(dst, &mut pos, orig_body, start, len);
                dst[pos] = b'"';
                pos += 1;
            }
            FastEntryKind::JsonBool | FastEntryKind::JsonScalarAsStr => {
                let (s, l) = vals[usize::from(e.src_idx)];
                copy_padded_fast(dst, &mut pos, wire_slab, soff, plen);
                copy_slice_fast(dst, &mut pos, orig_body, s as usize, l as usize);
                dst[pos] = b'"';
                pos += 1;
            }
            FastEntryKind::KvUnquoted => {
                let idx = usize::from(e.src_idx);
                let (s, l) = vals[idx];
                let cls = kinds[idx];
                if cls == KV_CLASS_SLOW {
                    let start = s as usize;
                    let len = l as usize;
                    copy_padded_fast(dst, &mut pos, wire_slab, soff, plen);
                    match parse_kv_unquoted_scalar(orig_body, start, len, keeps_zeros) {
                        KvParsedVal::Str => {
                            scanned += 1;
                            write_val_with_single_email(
                                dst,
                                &mut pos,
                                orig_body,
                                start,
                                len,
                                single_email,
                                &mut redactions,
                            );
                        }
                        KvParsedVal::Int(n) => {
                            let mut nb = [0u8; 32];
                            let d = fmt_i64_buf(n, &mut nb);
                            scanned += u64::from(n >= 1_000_000_000_000);
                            copy_slice_fast(dst, &mut pos, d, 0, d.len());
                        }
                        KvParsedVal::Float(f) => {
                            scratch.float_buf.clear();
                            let _ = std::fmt::Write::write_fmt(
                                &mut scratch.float_buf,
                                format_args!("{f}"),
                            );
                            let fb = scratch.float_buf.as_bytes();
                            copy_slice_fast(dst, &mut pos, fb, 0, fb.len());
                        }
                        KvParsedVal::Bool(b) => {
                            let lit = if b {
                                b"true".as_slice()
                            } else {
                                b"false".as_slice()
                            };
                            copy_slice_fast(dst, &mut pos, lit, 0, lit.len());
                        }
                    }
                    dst[pos] = b'"';
                    pos += 1;
                } else {
                    scanned += u64::from(cls != KV_CLASS_NON_SCANNED);
                    copy_padded_fast(dst, &mut pos, wire_slab, soff, plen);
                    if cls == KV_CLASS_STR && single_email.is_some() {
                        write_val_with_single_email(
                            dst,
                            &mut pos,
                            orig_body,
                            s as usize,
                            l as usize,
                            single_email,
                            &mut redactions,
                        );
                    } else {
                        copy_slice_fast(dst, &mut pos, orig_body, s as usize, l as usize);
                    }
                    dst[pos] = b'"';
                    pos += 1;
                }
            }
            FastEntryKind::KvUnquotedAsStr => {
                let idx = usize::from(e.src_idx);
                let (s, l) = vals[idx];
                let cls = kinds[idx];
                copy_padded_fast(dst, &mut pos, wire_slab, soff, plen);
                if cls == KV_CLASS_SLOW {
                    match parse_kv_unquoted_scalar(orig_body, s as usize, l as usize, keeps_zeros) {
                        KvParsedVal::Str => write_val_with_single_email(
                            dst,
                            &mut pos,
                            orig_body,
                            s as usize,
                            l as usize,
                            single_email,
                            &mut redactions,
                        ),
                        KvParsedVal::Int(n) => {
                            let mut nb = [0u8; 32];
                            let d = fmt_i64_buf(n, &mut nb);
                            copy_slice_fast(dst, &mut pos, d, 0, d.len());
                        }
                        KvParsedVal::Float(f) => {
                            let s_fmt = format_java_double(f);
                            let fb = s_fmt.as_bytes();
                            copy_slice_fast(dst, &mut pos, fb, 0, fb.len());
                        }
                        KvParsedVal::Bool(b) => {
                            let lit = if b {
                                b"true".as_slice()
                            } else {
                                b"false".as_slice()
                            };
                            copy_slice_fast(dst, &mut pos, lit, 0, lit.len());
                        }
                    }
                } else {
                    write_val_with_single_email(
                        dst,
                        &mut pos,
                        orig_body,
                        s as usize,
                        l as usize,
                        single_email,
                        &mut redactions,
                    );
                }
                dst[pos] = b'"';
                pos += 1;
            }
            FastEntryKind::JsonArray | FastEntryKind::Computed => {
                let cslot = usize::from(e.src_idx);
                let rv = scratch.out_vals[cslot];
                let (_, email_clean) = lb.computed_refs[cslot];
                match rv {
                    RuntimeVal::Missing | RuntimeVal::WebHit(_) | RuntimeVal::RawArr { .. } => {}
                    RuntimeVal::Str {
                        loc: StrLoc::Body { start, len },
                        plain,
                    } => {
                        let s = start as usize;
                        let l = len as usize;
                        scanned += u64::from(l > 0);
                        if plain {
                            copy_padded_fast(dst, &mut pos, wire_slab, soff, plen);
                            write_val_with_single_email(
                                dst,
                                &mut pos,
                                orig_body,
                                s,
                                l,
                                single_email,
                                &mut redactions,
                            );
                            dst[pos] = b'"';
                            pos += 1;
                        } else {
                            // e.g. canonical single-element JSON array `["POLICY"]` needs JSON escaping.
                            out.set_pos(pos);
                            out.write_padded_32(wire_slab, soff, plen);
                            if let Some((ms, me, repl)) = single_email
                                && s <= ms
                                && me <= s + l
                            {
                                out.write_json_text(&orig_body[s..ms]);
                                out.write_bytes(repl);
                                out.write_json_text(&orig_body[me..s + l]);
                                redactions += 1;
                            } else {
                                out.write_json_text(&orig_body[s..s + l]);
                            }
                            out.push(b'"');
                            out.ensure(max_row);
                            (dst, pos) = out.raw_parts_mut();
                        }
                    }
                    RuntimeVal::Str { loc, plain } => {
                        let raw = resolve_loc_bytes(
                            loc,
                            orig_body,
                            b"",
                            &scratch.unescape_buf,
                            &scratch.op_buf,
                            const_slab,
                        );
                        let skip_pii = raw.is_empty()
                            || pii.is_none()
                            || (pii.as_deref().is_some_and(|p| p.fw.is_email_only())
                                && memchr2(b'@', b'%', raw).is_none())
                            || (matches!(loc, StrLoc::Const { .. }) && email_clean);
                        if !raw.is_empty() {
                            scanned += 1;
                        }
                        if !skip_pii && let Some(p) = pii.as_deref_mut() {
                            match p.fw.redact_value_into_scratch(raw, p.cache) {
                                DirectFieldMask::Clean => {}
                                DirectFieldMask::Redacted => {
                                    out.set_pos(pos);
                                    out.write_json_kv_escaped(
                                        wire_slab,
                                        soff,
                                        plen,
                                        &p.cache.scratch,
                                    );
                                    out.ensure(max_row);
                                    (dst, pos) = out.raw_parts_mut();
                                    continue;
                                }
                                DirectFieldMask::DropField => continue,
                            }
                        }
                        if plain {
                            copy_padded_fast(dst, &mut pos, wire_slab, soff, plen);
                            copy_slice_fast(dst, &mut pos, raw, 0, raw.len());
                            dst[pos] = b'"';
                            pos += 1;
                        } else {
                            out.set_pos(pos);
                            out.write_json_kv_escaped(wire_slab, soff, plen, raw);
                            out.ensure(max_row);
                            (dst, pos) = out.raw_parts_mut();
                        }
                    }
                    RuntimeVal::JsonArr { start, len } => {
                        let raw = slice_u32(&scratch.arr_buf, start, len);
                        if !raw.is_empty() {
                            scanned += 1;
                        }
                        let mut redacted = false;
                        let skip_pii = raw.is_empty()
                            || pii.is_none()
                            || (pii.as_deref().is_some_and(|p| p.fw.is_email_only())
                                && memchr2(b'@', b'%', raw).is_none());
                        if !skip_pii && let Some(p) = pii.as_deref_mut() {
                            match p.fw.redact_value_into_scratch(raw, p.cache) {
                                DirectFieldMask::Clean => {}
                                DirectFieldMask::Redacted => redacted = true,
                                DirectFieldMask::DropField => continue,
                            }
                        }
                        out.set_pos(pos);
                        if redacted && let Some(p) = pii.as_deref() {
                            out.write_json_kv_escaped(wire_slab, soff, plen, &p.cache.scratch);
                        } else {
                            out.write_json_kv_escaped(wire_slab, soff, plen, raw);
                        }
                        out.ensure(max_row);
                        (dst, pos) = out.raw_parts_mut();
                    }
                    RuntimeVal::Int(n) => {
                        let mut nb = [0u8; 32];
                        let d = fmt_i64_buf(n, &mut nb);
                        scanned += u64::from(n >= 1_000_000_000_000);
                        copy_padded_fast(dst, &mut pos, wire_slab, soff, plen);
                        copy_slice_fast(dst, &mut pos, d, 0, d.len());
                        dst[pos] = b'"';
                        pos += 1;
                    }
                    RuntimeVal::Float(f) => {
                        scratch.float_buf.clear();
                        let _ =
                            std::fmt::Write::write_fmt(&mut scratch.float_buf, format_args!("{f}"));
                        let fb = scratch.float_buf.as_bytes();
                        copy_padded_fast(dst, &mut pos, wire_slab, soff, plen);
                        copy_slice_fast(dst, &mut pos, fb, 0, fb.len());
                        dst[pos] = b'"';
                        pos += 1;
                    }
                    RuntimeVal::Bool(b) => {
                        let lit = if b {
                            b"true".as_slice()
                        } else {
                            b"false".as_slice()
                        };
                        copy_padded_fast(dst, &mut pos, wire_slab, soff, plen);
                        copy_slice_fast(dst, &mut pos, lit, 0, lit.len());
                        dst[pos] = b'"';
                        pos += 1;
                    }
                }
            }
        }
    }

    out.set_pos(pos);
    if let Some(p) = pii {
        p.cache.add_fast_counts(0, scanned, redactions);
    }
}

/// General layout emitter handling Splunk HEC, incoming field collisions, custom PII, and multi-PII.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn write_layout_general(
    lb: &LayoutBranch,
    direct: &mut DirectBranchEmit,
    outputs: &[PlanOutput],
    key_slab: &[u8],
    const_slab: &str,
    type_id_len: u32,
    keeps_zeros: bool,
    form: DirectFormMode,
    smask: u8,
    orig_body: &[u8],
    orig_service: &[u8],
    incoming_list: &[(&[u8], &[u8])],
    mut pii: Option<&mut DirectPii<'_>>,
    scratch: &mut PlanScratch,
    out: &mut FastOut<'_>,
    splunk_host: &mut Vec<u8>,
) {
    let (init_builtins, any_collision, skip_src, force_track) =
        resolve_direct_init(direct, smask, incoming_list, outputs, key_slab);
    let skip_bits: &[u64] = match skip_src {
        DirectSkipSrc::None => &[],
        DirectSkipSrc::Syslog => direct.last_syslog_skip.as_slice(),
        DirectSkipSrc::List => direct
            .last_list_init
            .as_ref()
            .map_or(&[], |c| c.skip_bits.as_slice()),
    };

    let write_members = matches!(form, DirectFormMode::Json | DirectFormMode::Splunk { .. });
    let (is_splunk, skip_source, skip_sourcetype) = match form {
        DirectFormMode::Splunk {
            skip_source,
            skip_sourcetype,
        } => (true, skip_source, skip_sourcetype),
        DirectFormMode::SplunkHost => (true, false, false),
        DirectFormMode::None | DirectFormMode::Json => (false, false, false),
    };
    let wire_slab = direct.wire_slab.as_slice();
    let ready = scratch.ready;

    // 1. `hallow.log_type`.
    if (init_builtins & BUILTIN_LOG_TYPE) == 0 {
        let type_id = slice_u32(key_slab, SLAB_TYPE_ID_OFF, type_id_len);
        let mut drop_lt = false;
        let mut red_lt = false;
        if let Some(p) = pii.as_deref_mut()
            && !type_id.is_empty()
            && !pii_skips_literal(p, b"hallow.log_type")
        {
            p.cache.add_scanned_fields(1);
            if !p.only_builtin || !direct.log_type_pii_clean {
                match p.fw.redact_value_into_scratch(type_id, p.cache) {
                    DirectFieldMask::Clean => {}
                    DirectFieldMask::Redacted => red_lt = true,
                    DirectFieldMask::DropField => drop_lt = true,
                }
            }
        }
        if !drop_lt && write_members {
            if red_lt && let Some(p) = pii.as_deref() {
                out.write_json_kv_escaped(
                    wire_slab,
                    0,
                    usize::from(direct.log_type_prefix_len),
                    &p.cache.scratch,
                );
            } else {
                out.write_padded_32(wire_slab, 0, usize::from(direct.log_type_full_len));
            }
        }
    }
    let mut present_builtins = init_builtins | BUILTIN_LOG_TYPE;

    // 2. `status` builtin.
    if let Some((status_word, _)) = ready.status {
        if (init_builtins & BUILTIN_STATUS) == 0 {
            let sbytes = status_word.as_bytes();
            let mut drop_st = false;
            let mut red_st = false;
            if let Some(p) = pii.as_deref_mut()
                && !sbytes.is_empty()
                && !pii_skips_literal(p, b"status")
            {
                p.cache.add_scanned_fields(1);
                if !p.only_builtin {
                    match p.fw.redact_value_into_scratch(sbytes, p.cache) {
                        DirectFieldMask::Clean => {}
                        DirectFieldMask::Redacted => red_st = true,
                        DirectFieldMask::DropField => drop_st = true,
                    }
                }
            }
            if !drop_st && write_members {
                if red_st && let Some(p) = pii.as_deref() {
                    out.write_json_kv_escaped(&PAD_STATUS_KEY, 0, PAD_STATUS_LEN, &p.cache.scratch);
                } else {
                    out.write_plain_kv_bytes(&PAD_STATUS_KEY, 0, PAD_STATUS_LEN, sbytes);
                }
            }
        }
        present_builtins |= BUILTIN_STATUS;
    }

    // 3. `trace_id` and `span_id` builtins.
    for (name, pad_key, pad_len, bit, loc, df2) in [
        (
            b"trace_id".as_slice(),
            &PAD_TRACE_KEY,
            PAD_TRACE_LEN,
            BUILTIN_TRACE_ID,
            ready.trace_id,
            DF2_DEFAULT_TRACE,
        ),
        (
            b"span_id".as_slice(),
            &PAD_SPAN_KEY,
            PAD_SPAN_LEN,
            BUILTIN_SPAN_ID,
            ready.span_id,
            DF2_DEFAULT_SPAN,
        ),
    ] {
        if let Some(loc) = loc {
            if (init_builtins & bit) == 0 {
                let val = resolve_loc_bytes(
                    loc,
                    orig_body,
                    orig_service,
                    &scratch.unescape_buf,
                    &scratch.op_buf,
                    const_slab,
                );
                let mut drop_id = false;
                let mut red_id = false;
                if let Some(p) = pii.as_deref_mut()
                    && !val.is_empty()
                    && !pii_skips_trace_span(p, df2, name)
                {
                    p.cache.add_scanned_fields(1);
                    let clean = if let StrLoc::Body { start, len } = loc {
                        let s = start as usize;
                        p.body_windows_ready
                            && PiiFirewall::body_subslice_no_window(s, s + len as usize, p.cache)
                    } else {
                        false
                    };
                    if !clean {
                        match p.fw.redact_value_into_scratch(val, p.cache) {
                            DirectFieldMask::Clean => {}
                            DirectFieldMask::Redacted => red_id = true,
                            DirectFieldMask::DropField => drop_id = true,
                        }
                    }
                }
                if !drop_id && write_members {
                    if red_id && let Some(p) = pii.as_deref() {
                        out.write_json_kv_escaped(pad_key, 0, pad_len, &p.cache.scratch);
                    } else {
                        out.write_json_kv_escaped(pad_key, 0, pad_len, val);
                    }
                }
            }
            present_builtins |= bit;
        }
    }

    // 4. Branch outputs in exact `BTreeMap` DFS order.
    let vals = scratch.layout_vals.as_slice();
    let kinds = scratch.layout_kinds.as_slice();
    for &e in &lb.entries {
        if force_track {
            let out_meta = outputs[usize::from(e.out_idx)];
            let key = slice_u32(key_slab, out_meta.key_off, out_meta.key_len);
            let collided = incoming_list.iter().any(|&(k, _)| bytes_eq_fast(k, key))
                || (present_builtins & (e.flags & DF_BUILTIN_MASK)) != 0
                || (smask != 0
                    && crate::destinations::fields::SYSLOG_FIELD_NAMES
                        .iter()
                        .enumerate()
                        .any(|(bit, &sn)| (smask & (1u8 << bit)) != 0 && sn == key));
            if collided {
                continue;
            }
        } else {
            if (present_builtins & (e.flags & DF_BUILTIN_MASK)) != 0 {
                continue;
            }
            if any_collision
                && ((skip_bits[usize::from(e.out_idx) >> 6] >> (e.out_idx & 63)) & 1) != 0
            {
                continue;
            }
        }

        let is_host = (e.flags & DF_IS_HOST) != 0;
        let is_host_name = (e.flags & DF_IS_HOST_NAME) != 0;
        let splunk_skipped = is_splunk
            && ((skip_source && (e.flags2 & DF2_SPLUNK_SOURCE) != 0)
                || (skip_sourcetype && (e.flags2 & DF2_SPLUNK_SOURCETYPE) != 0));
        let emit_member = write_members && !splunk_skipped && !(is_splunk && is_host);
        let want_host =
            is_splunk && !splunk_skipped && splunk_host.is_empty() && (is_host || is_host_name);

        let de = DirectEntry {
            slab_off: e.slab_off,
            slab_len: e.slab_len,
            prefix_len: e.prefix_len,
            src_idx: e.src_idx,
            out_idx: e.out_idx,
            val_kind: DirectValKind::Const,
            flags: e.flags,
            flags2: e.flags2,
        };

        match e.kind {
            FastEntryKind::Const => emit_const_entry(
                de,
                wire_slab,
                outputs,
                key_slab,
                const_slab,
                emit_member,
                want_host,
                pii.as_deref_mut(),
                out,
                splunk_host,
            ),
            FastEntryKind::KvQuotedStr
            | FastEntryKind::JsonStr
            | FastEntryKind::JsonScalarAsStr => {
                let (s, l) = vals[usize::from(e.src_idx)];
                emit_body_str_entry(
                    de,
                    wire_slab,
                    outputs,
                    key_slab,
                    orig_body,
                    s as usize,
                    l as usize,
                    true,
                    emit_member,
                    want_host,
                    pii.as_deref_mut(),
                    out,
                    splunk_host,
                );
            }
            FastEntryKind::JsonInt => {
                let (s, l) = vals[usize::from(e.src_idx)];
                emit_raw_int_general(
                    de,
                    wire_slab,
                    outputs,
                    key_slab,
                    orig_body,
                    s as usize,
                    l as usize,
                    emit_member,
                    want_host,
                    pii.as_deref_mut(),
                    out,
                    splunk_host,
                );
            }
            FastEntryKind::JsonBool => {
                let (s, l) = vals[usize::from(e.src_idx)];
                let raw = slice_u32(orig_body, s, l);
                if want_host {
                    capture_splunk_host(splunk_host, raw, true);
                }
                if emit_member {
                    out.write_plain_kv(
                        wire_slab,
                        e.slab_off as usize,
                        usize::from(e.prefix_len),
                        orig_body,
                        s as usize,
                        l as usize,
                    );
                }
            }
            FastEntryKind::KvUnquoted => {
                let idx = usize::from(e.src_idx);
                let (s, l) = vals[idx];
                let start = s as usize;
                let len = l as usize;
                match kinds[idx] {
                    KV_CLASS_STR => emit_body_str_entry(
                        de,
                        wire_slab,
                        outputs,
                        key_slab,
                        orig_body,
                        start,
                        len,
                        true,
                        emit_member,
                        want_host,
                        pii.as_deref_mut(),
                        out,
                        splunk_host,
                    ),
                    KV_CLASS_NON_SCANNED
                        if orig_body[start] == b't' || orig_body[start] == b'f' =>
                    {
                        let raw = &orig_body[start..start + len];
                        if want_host {
                            capture_splunk_host(splunk_host, raw, true);
                        }
                        if emit_member {
                            out.write_plain_kv(
                                wire_slab,
                                e.slab_off as usize,
                                usize::from(e.prefix_len),
                                orig_body,
                                start,
                                len,
                            );
                        }
                    }
                    KV_CLASS_NON_SCANNED | KV_CLASS_BIG_INT => emit_raw_int_general(
                        de,
                        wire_slab,
                        outputs,
                        key_slab,
                        orig_body,
                        start,
                        len,
                        emit_member,
                        want_host,
                        pii.as_deref_mut(),
                        out,
                        splunk_host,
                    ),
                    _ => match parse_kv_unquoted_scalar(orig_body, start, len, keeps_zeros) {
                        KvParsedVal::Str => emit_body_str_entry(
                            de,
                            wire_slab,
                            outputs,
                            key_slab,
                            orig_body,
                            start,
                            len,
                            true,
                            emit_member,
                            want_host,
                            pii.as_deref_mut(),
                            out,
                            splunk_host,
                        ),
                        KvParsedVal::Int(i) => emit_i64_entry(
                            de,
                            wire_slab,
                            outputs,
                            key_slab,
                            i,
                            emit_member,
                            want_host,
                            pii.as_deref_mut(),
                            out,
                            splunk_host,
                        ),
                        KvParsedVal::Float(f) => emit_f64_entry(
                            de,
                            wire_slab,
                            f,
                            &mut scratch.float_buf,
                            emit_member,
                            want_host,
                            out,
                            splunk_host,
                        ),
                        KvParsedVal::Bool(b) => {
                            let lit = if b {
                                b"true".as_slice()
                            } else {
                                b"false".as_slice()
                            };
                            if want_host {
                                capture_splunk_host(splunk_host, lit, true);
                            }
                            if emit_member {
                                out.write_plain_kv_bytes(
                                    wire_slab,
                                    e.slab_off as usize,
                                    usize::from(e.prefix_len),
                                    lit,
                                );
                            }
                        }
                    },
                }
            }
            FastEntryKind::KvUnquotedAsStr => {
                let idx = usize::from(e.src_idx);
                let (s, l) = vals[idx];
                let start = s as usize;
                let len = l as usize;
                if kinds[idx] == KV_CLASS_SLOW {
                    match parse_kv_unquoted_scalar(orig_body, start, len, keeps_zeros) {
                        KvParsedVal::Str => emit_body_str_entry(
                            de,
                            wire_slab,
                            outputs,
                            key_slab,
                            orig_body,
                            start,
                            len,
                            true,
                            emit_member,
                            want_host,
                            pii.as_deref_mut(),
                            out,
                            splunk_host,
                        ),
                        KvParsedVal::Int(i) => {
                            let mut nb = [0u8; 32];
                            let d = fmt_i64_buf(i, &mut nb);
                            emit_non_body_str_entry(
                                de,
                                wire_slab,
                                outputs,
                                key_slab,
                                d,
                                true,
                                emit_member,
                                want_host,
                                pii.as_deref_mut(),
                                out,
                                splunk_host,
                            );
                        }
                        KvParsedVal::Float(f) => {
                            let s_fmt = format_java_double(f);
                            emit_non_body_str_entry(
                                de,
                                wire_slab,
                                outputs,
                                key_slab,
                                s_fmt.as_bytes(),
                                true,
                                emit_member,
                                want_host,
                                pii.as_deref_mut(),
                                out,
                                splunk_host,
                            );
                        }
                        KvParsedVal::Bool(b) => emit_non_body_str_entry(
                            de,
                            wire_slab,
                            outputs,
                            key_slab,
                            if b { b"true" } else { b"false" },
                            true,
                            emit_member,
                            want_host,
                            pii.as_deref_mut(),
                            out,
                            splunk_host,
                        ),
                    }
                } else {
                    emit_body_str_entry(
                        de,
                        wire_slab,
                        outputs,
                        key_slab,
                        orig_body,
                        start,
                        len,
                        true,
                        emit_member,
                        want_host,
                        pii.as_deref_mut(),
                        out,
                        splunk_host,
                    );
                }
            }
            FastEntryKind::JsonArray | FastEntryKind::Computed => {
                let rv = scratch.out_vals[usize::from(e.src_idx)];
                match rv {
                    RuntimeVal::Missing | RuntimeVal::WebHit(_) | RuntimeVal::RawArr { .. } => {}
                    RuntimeVal::Str {
                        loc: StrLoc::Body { start, len },
                        plain,
                    } => emit_body_str_entry(
                        de,
                        wire_slab,
                        outputs,
                        key_slab,
                        orig_body,
                        start as usize,
                        len as usize,
                        plain,
                        emit_member,
                        want_host,
                        pii.as_deref_mut(),
                        out,
                        splunk_host,
                    ),
                    RuntimeVal::Str { loc, plain } => {
                        let bytes = resolve_loc_bytes(
                            loc,
                            orig_body,
                            orig_service,
                            &scratch.unescape_buf,
                            &scratch.op_buf,
                            const_slab,
                        );
                        emit_non_body_str_entry(
                            de,
                            wire_slab,
                            outputs,
                            key_slab,
                            bytes,
                            plain,
                            emit_member,
                            want_host,
                            pii.as_deref_mut(),
                            out,
                            splunk_host,
                        );
                    }
                    RuntimeVal::JsonArr { start, len } => {
                        let slice = slice_u32(&scratch.arr_buf, start, len);
                        emit_non_body_str_entry(
                            de,
                            wire_slab,
                            outputs,
                            key_slab,
                            slice,
                            false,
                            emit_member,
                            want_host,
                            pii.as_deref_mut(),
                            out,
                            splunk_host,
                        );
                    }
                    RuntimeVal::Int(i) => emit_i64_entry(
                        de,
                        wire_slab,
                        outputs,
                        key_slab,
                        i,
                        emit_member,
                        want_host,
                        pii.as_deref_mut(),
                        out,
                        splunk_host,
                    ),
                    RuntimeVal::Float(f) => emit_f64_entry(
                        de,
                        wire_slab,
                        f,
                        &mut scratch.float_buf,
                        emit_member,
                        want_host,
                        out,
                        splunk_host,
                    ),
                    RuntimeVal::Bool(b) => {
                        let lit = if b {
                            b"true".as_slice()
                        } else {
                            b"false".as_slice()
                        };
                        if want_host {
                            capture_splunk_host(splunk_host, lit, true);
                        }
                        if emit_member {
                            out.write_plain_kv_bytes(
                                wire_slab,
                                e.slab_off as usize,
                                usize::from(e.prefix_len),
                                lit,
                            );
                        }
                    }
                }
            }
        }
    }
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn emit_raw_int_general(
    entry: DirectEntry,
    wire_slab: &[u8],
    outputs: &[PlanOutput],
    key_slab: &[u8],
    orig_body: &[u8],
    start: usize,
    len: usize,
    emit_member: bool,
    want_host: bool,
    pii: Option<&mut DirectPii<'_>>,
    out: &mut FastOut<'_>,
    splunk_host: &mut Vec<u8>,
) {
    let raw = &orig_body[start..start + len];
    let ge_1e12 = len >= 13 && raw[0] != b'-';
    if let Some(p) = pii
        && (ge_1e12 || !p.only_builtin)
        && !pii_skips_entry(p, entry.flags2, outputs, key_slab, entry.out_idx)
    {
        p.cache.add_scanned_fields(1);
        let skip_cc = p.only_builtin && !p.fw.int_may_match_builtin(raw[0]);
        if !skip_cc {
            match p.fw.redact_value_into_scratch(raw, p.cache) {
                DirectFieldMask::Clean => {}
                DirectFieldMask::Redacted => {
                    emit_redacted_entry(
                        entry,
                        wire_slab,
                        &p.cache.scratch,
                        emit_member,
                        want_host,
                        out,
                        splunk_host,
                    );
                    return;
                }
                DirectFieldMask::DropField => return,
            }
        }
    }
    if want_host {
        capture_splunk_host(splunk_host, raw, true);
    }
    if emit_member {
        out.write_plain_kv(
            wire_slab,
            entry.slab_off as usize,
            usize::from(entry.prefix_len),
            orig_body,
            start,
            len,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_give_the_same_answer_as_single_bytes() {
        let mut state = 7u64;
        let mut next = |n: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from(state % n as u64).unwrap()
        };
        let letters = b"0123456789...--+eE=,:/atfrueals_~\x7f";
        let mut marks = TextMarks::default();
        for _ in 0..200_000 {
            let len = 1 + next(40);
            let digits = next(2) == 0;
            let mut text: Vec<u8> = (0..len)
                .map(|_| letters[next(if digits { 11 } else { letters.len() })])
                .collect();
            if next(9) == 0 {
                text = [&b"true"[..], b"false", b"0", b"-7", b"007"][next(5)].to_vec();
            }
            let (keeps_zeros, reject_comma) = (next(2) == 0, next(2) == 0);
            let expected = scan_unquoted_kv_val(&text, keeps_zeros, reject_comma);
            let end = text.len();
            for after in [&b""[..], b" x=1 and more text"] {
                let body = [text.as_slice(), after].concat();
                assert!(marks.set(&body));
                let got = class_of_value(&body, &marks, 0, end, keeps_zeros, reject_comma);
                assert_eq!(got, expected, "{}", String::from_utf8_lossy(&body));
            }
        }
    }

    #[test]
    fn a_step_is_only_at_its_own_text() {
        let text = b" the text of one step, which is not short at all";
        let slab = [&text[..], &[0; 32]].concat();
        for len in 0..text.len() {
            let piece = LayoutPiece {
                lit_off: 0,
                lit_len: u16::try_from(len).unwrap(),
                kind: PIECE_JSON_STR,
            };
            let step = LayoutStep::new(piece, &text[..len]);
            for after in [&b""[..], b"9 bytes !"] {
                let body = [&b"ab"[..], &text[..len], after].concat();
                assert!(step.is_at(&body, 2, body.len(), &slab));
                assert!(!step.is_at(&body, 2, 1 + len, &slab));
                for wrong in 0..len {
                    let mut body = body.clone();
                    body[2 + wrong] ^= 1;
                    assert!(!step.is_at(&body, 2, body.len(), &slab), "{len} {wrong}");
                }
            }
        }
    }
}
