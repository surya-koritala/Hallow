//! Single-pass zero-copy key-value scanners, layout expectations, and scalar auto-typing.
//!
//! Scans plain ASCII bodies via 64-byte bitmasks and falls back to the full quote/escape scanner.

use super::super::grok::{
    KeyValue, KvRuleInfo, extract_kv_key, looks_like_next_kv_pair, quoted_value,
    trim_leading_pair_delims,
};
use super::super::steps::{CompiledLogType, CompiledProcessor};
use super::values::{
    PlanScratch, RuntimeVal, StrLoc, eq_key_in_buf, hash_bytes_fast, is_plain_json_bytes,
    parse_u64_swar_in_buf, signed_from_u64,
};
use super::{MAX_PLAN_SLAB_BYTES, MAX_PLAN_SPANS};
use crate::byte_marks::{KvMarkSummary, KvMaskBlock, is_plain_ascii_no_bs, mark_kv_blocks};
use crate::logs::mix64;
use memchr::{memchr, memchr2};

/// One scanned key=value field referencing `body` (or `scratch.unescape_buf` when escaped).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct KvSpan {
    pub(super) key_start: u32,
    pub(super) key_len: u16,
    pub(super) val_start: u32,
    pub(super) val_len: u32,
    pub(super) quoted: bool,
    pub(super) in_unescape: bool,
    pub(super) plain_val: bool,
}

#[derive(Debug, Clone)]
pub(super) struct KvExpect {
    /// `(offset_in_key_bytes, key_len)` for each expected key in scan order.
    pub(super) keys: Vec<(u32, u16)>,
    /// Expected keys concatenated with 8 trailing zero bytes for 8-byte loads.
    pub(super) key_bytes: Vec<u8>,
    /// True when every expected key consists solely of fast KV key bytes (`0-9A-Za-z-._`).
    pub(super) all_fast_keys: bool,
}

#[derive(Debug)]
pub(super) enum KvFastResult {
    PredictedHit,
    Done(Option<u64>),
    Fallback { trimmed_plain: bool },
}

#[derive(Debug, Clone, Copy)]
pub(super) enum KvPrep {
    Fast {
        off: usize,
        end_limit: usize,
        summary: KvMarkSummary,
        other_open_quotes: u128,
        sig: u64,
    },
    Fallback {
        trimmed_plain: bool,
    },
    TooLong,
}

#[derive(Debug, Clone, Copy)]
pub(super) enum KvParsedVal {
    Str,
    Int(i64),
    Float(f64),
    Bool(bool),
}

pub(super) fn earlier_kv_rule_may_match(
    compiled: &CompiledLogType,
    rule_idx: usize,
    body: &[u8],
) -> bool {
    if rule_idx == 0 {
        return false;
    }
    let end = trim_end_kv_ws(body);
    earlier_kv_rule_in_procs(&compiled.processors, rule_idx, &body[..end])
}

fn earlier_kv_rule_in_procs(procs: &[CompiledProcessor], rule_idx: usize, trimmed: &[u8]) -> bool {
    for proc in procs {
        match proc {
            CompiledProcessor::Grok { source, parser } if source == "message" => {
                return parser.earlier_rule_may_match(rule_idx, trimmed);
            }
            CompiledProcessor::Pipeline {
                filter: None,
                processors,
            } if earlier_kv_rule_in_procs(processors, rule_idx, trimmed) => {
                return true;
            }
            _ => {}
        }
    }
    false
}

#[inline]
pub(super) fn kv_hash_from_spans(body: &[u8], spans: &[KvSpan]) -> Option<u64> {
    if spans.is_empty() {
        return None;
    }
    let mut layout_hash = 0x1111_2222_3333_4444u64;
    for sp in spans {
        let s = sp.key_start as usize;
        let e = s + usize::from(sp.key_len);
        layout_hash = hash_bytes_fast(layout_hash, &body[s..e]);
    }
    Some(mix64(layout_hash ^ (spans.len() as u64)))
}

pub(super) fn build_kv_expect(body: &[u8], scratch: &PlanScratch) -> Option<KvExpect> {
    let cap: usize = scratch
        .kv_spans
        .iter()
        .map(|s| usize::from(s.key_len))
        .sum();
    if cap > MAX_PLAN_SLAB_BYTES {
        return None;
    }
    let mut key_bytes = Vec::with_capacity(cap + 8);
    let mut keys = Vec::with_capacity(scratch.kv_spans.len());
    let mut all_fast_keys = true;
    for span in &scratch.kv_spans {
        let off = u32::try_from(key_bytes.len()).ok()?;
        let s = span.key_start as usize;
        let e = s + usize::from(span.key_len);
        let kb = &body[s..e];
        if span.key_len == 0
            || !kb
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
        {
            all_fast_keys = false;
        }
        key_bytes.extend_from_slice(kb);
        keys.push((off, span.key_len));
    }
    key_bytes.extend_from_slice(&[0u8; 8]);
    Some(KvExpect {
        keys,
        key_bytes,
        all_fast_keys,
    })
}

/// Bitset of ASCII opening quotes other than `"` when a `KeyValue` rule fits the bitmask scanner.
#[inline]
fn kv_fast_config(kv: &KeyValue) -> Option<u128> {
    if kv.delim != "=" || kv.pair_delim == ";" {
        return None;
    }
    let pd = kv.pair_delim.as_bytes();
    if pd.is_empty() || !pd.iter().all(|&b| matches!(b, b' ' | b',' | b';')) {
        return None;
    }
    let mut has_dquote = false;
    let mut other_open = 0u128;
    for &(open, close) in &kv.quotes {
        if open == '"' {
            if close != '"' {
                return None;
            }
            has_dquote = true;
        } else if open.is_ascii()
            && let Ok(b) = u8::try_from(open)
        {
            other_open |= 1u128 << b;
        }
    }
    has_dquote.then_some(other_open)
}

#[inline]
pub(super) fn trim_end_kv_ws(bytes: &[u8]) -> usize {
    let mut end = bytes.len();
    while end > 0 && matches!(bytes[end - 1], b' ' | b'\t' | b'\r' | b'\n') {
        end -= 1;
    }
    end
}

#[inline(always)]
#[allow(clippy::inline_always)]
fn starts_with_short(haystack: &[u8], needle: &[u8]) -> bool {
    if haystack.len() < needle.len() {
        return false;
    }
    let mut i = 0;
    while i < needle.len() {
        if haystack[i] != needle[i] {
            return false;
        }
        i += 1;
    }
    true
}

#[inline]
fn kv_third_key_u64(body: &[u8], off: usize, masks: &[KvMaskBlock]) -> u64 {
    let Some(eq1) = next_mask_bit(masks, off, |m| m.eq) else {
        return 0;
    };
    let Some(eq2) = next_mask_bit(masks, eq1 + 1, |m| m.eq) else {
        return 0;
    };
    let Some(eq3) = next_mask_bit(masks, eq2 + 1, |m| m.eq) else {
        return 0;
    };
    let floor = eq2 + 1;
    let key_end = if eq3 > floor && body[eq3 - 1] == b' ' {
        skip_mask_rev(masks, eq3, floor, |m| m.space)
    } else {
        eq3
    };
    let key_start = skip_mask_rev(masks, key_end, floor, |m| m.key);
    let len = (key_end - key_start).min(8);
    if len == 0 {
        return 0;
    }
    if let Some(chunk) = body.get(key_start..).and_then(|s| s.first_chunk::<8>()) {
        let mask = u64::MAX >> (64 - len * 8);
        return u64::from_le_bytes(*chunk) & mask;
    }
    let mut tmp = [0u8; 8];
    tmp[..len].copy_from_slice(&body[key_start..key_start + len]);
    u64::from_le_bytes(tmp)
}

#[inline]
fn kv_struct_sig(summary: KvMarkSummary, third_key: u64) -> u64 {
    mix64(
        third_key
            ^ (u64::from(summary.eq_count) << 32)
            ^ u64::from(summary.quote_count).wrapping_mul(0x9E37_79B9),
    )
}

#[inline]
pub(super) fn prep_kv_masks(
    body: &[u8],
    kv_info: KvRuleInfo<'_>,
    out: &mut Vec<KvMaskBlock>,
) -> KvPrep {
    if body.len() > u32::MAX as usize {
        return KvPrep::TooLong;
    }
    let end_limit = trim_end_kv_ws(body);
    let trimmed = &body[..end_limit];
    let Some(other_open_quotes) = kv_fast_config(kv_info.kv) else {
        return KvPrep::Fallback {
            trimmed_plain: is_plain_ascii_no_bs(trimmed),
        };
    };
    let Some(summary) = mark_kv_blocks(trimmed, out) else {
        return KvPrep::Fallback {
            trimmed_plain: false,
        };
    };
    let off = kv_info.rest.start_bytes(trimmed);
    let third = kv_third_key_u64(trimmed, off, out);
    KvPrep::Fast {
        off,
        end_limit,
        summary,
        other_open_quotes,
        sig: kv_struct_sig(summary, third),
    }
}

#[inline(always)]
#[allow(clippy::inline_always)]
fn advance_eq(masks: &[KvMaskBlock], cur: &mut Option<usize>, pos: usize) -> Option<usize> {
    if let Some(at) = *cur
        && at < pos
    {
        *cur = next_mask_bit(masks, pos, |m| m.eq);
    }
    *cur
}

#[inline(always)]
#[allow(clippy::inline_always)]
fn advance_quote(masks: &[KvMaskBlock], cur: &mut Option<usize>, pos: usize) -> Option<usize> {
    if let Some(at) = *cur
        && at < pos
    {
        *cur = next_mask_bit(masks, pos, |m| m.quote);
    }
    *cur
}

#[inline(always)]
#[allow(clippy::inline_always)]
fn next_mask_bit(
    blocks: &[KvMaskBlock],
    start: usize,
    get: impl Fn(&KvMaskBlock) -> u64,
) -> Option<usize> {
    let mut bi = start >> 6;
    if bi >= blocks.len() {
        return None;
    }
    let first = get(&blocks[bi]) & (u64::MAX << (start & 63));
    if first != 0 {
        return Some((bi << 6) + first.trailing_zeros() as usize);
    }
    bi += 1;
    while bi < blocks.len() {
        let m = get(&blocks[bi]);
        if m != 0 {
            return Some((bi << 6) + m.trailing_zeros() as usize);
        }
        bi += 1;
    }
    None
}

#[inline(always)]
#[allow(clippy::inline_always)]
fn skip_mask_fwd(
    blocks: &[KvMaskBlock],
    start: usize,
    end_limit: usize,
    get: impl Fn(&KvMaskBlock) -> u64,
) -> usize {
    if start >= end_limit {
        return end_limit;
    }
    let mut bi = start >> 6;
    let inv = !get(&blocks[bi]) & (u64::MAX << (start & 63));
    if inv != 0 {
        return ((bi << 6) + inv.trailing_zeros() as usize).min(end_limit);
    }
    bi += 1;
    while bi < blocks.len() {
        let inv = !get(&blocks[bi]);
        if inv != 0 {
            return ((bi << 6) + inv.trailing_zeros() as usize).min(end_limit);
        }
        bi += 1;
    }
    end_limit
}

#[inline(always)]
#[allow(clippy::inline_always)]
fn skip_mask_rev(
    blocks: &[KvMaskBlock],
    pos: usize,
    floor: usize,
    get: impl Fn(&KvMaskBlock) -> u64,
) -> usize {
    if pos <= floor {
        return floor;
    }
    let last = pos - 1;
    let mut bi = last >> 6;
    let floor_bi = floor >> 6;
    let top_mask = u64::MAX >> (63 - (last & 63));
    let inv = !get(&blocks[bi]) & top_mask;
    if inv != 0 {
        let idx = (bi << 6) + (64 - inv.leading_zeros() as usize);
        return idx.max(floor);
    }
    while bi > floor_bi {
        bi -= 1;
        let inv = !get(&blocks[bi]);
        if inv != 0 {
            let idx = (bi << 6) + (64 - inv.leading_zeros() as usize);
            return idx.max(floor);
        }
    }
    floor
}

#[inline(always)]
#[allow(clippy::inline_always)]
fn mask_any_in_range(
    blocks: &[KvMaskBlock],
    start: usize,
    end: usize,
    get: impl Fn(&KvMaskBlock) -> u64,
) -> bool {
    if start >= end {
        return false;
    }
    let start_blk = start >> 6;
    let last = end - 1;
    let end_blk = last >> 6;
    let start_mask = u64::MAX << (start & 63);
    let end_mask = u64::MAX >> (63 - (last & 63));
    if start_blk == end_blk {
        return (get(&blocks[start_blk]) & start_mask & end_mask) != 0;
    }
    if (get(&blocks[start_blk]) & start_mask) != 0 {
        return true;
    }
    let mut bi = start_blk + 1;
    while bi < end_blk {
        if get(&blocks[bi]) != 0 {
            return true;
        }
        bi += 1;
    }
    (get(&blocks[end_blk]) & end_mask) != 0
}

/// Fast bitmask KV scanner operating on precomputed [`KvMaskBlock`]s.
/// When `pred` is given, compares each key with 8-byte loads and skips hashing if all match;
/// on mismatch, retroactively hashes the already-emitted prefix without restarting or remaking masks.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(super) fn scan_kv_from_masks(
    body: &[u8],
    mut off: usize,
    end_limit: usize,
    kv_info: KvRuleInfo<'_>,
    any_comma: bool,
    other_open_quotes: u128,
    pred: Option<&KvExpect>,
    scratch: &mut PlanScratch,
) -> KvFastResult {
    let kv = kv_info.kv;
    let pd_bytes = kv.pair_delim.as_bytes();
    let pd_comma = kv.splits_at_comma;
    let pd_semi = pd_bytes.contains(&b';');
    let pd_not_single_space = pd_bytes != b" ";
    let simple_space_end = kv.splits_at_space && !kv.has_space;
    let mut layout_hash = 0x1111_2222_3333_4444u64;
    let mut pred_ok = pred.is_some();

    let PlanScratch {
        kv_masks, kv_spans, ..
    } = scratch;
    let masks = kv_masks.as_slice();
    let mut next_eq = next_mask_bit(masks, off, |m| m.eq);
    let mut next_quote = next_mask_bit(masks, off, |m| m.quote);

    while off < end_limit {
        if body[off] == b' ' {
            off += 1;
            if off < end_limit && body[off] == b' ' {
                off = skip_mask_fwd(masks, off, end_limit, |m| m.space);
            }
        }
        if off < end_limit && ((body[off] == b',' && pd_comma) || (body[off] == b';' && pd_semi)) {
            while off < end_limit {
                let b = body[off];
                if b == b' ' {
                    off = skip_mask_fwd(masks, off, end_limit, |m| m.space);
                } else if (b == b',' && pd_comma) || (b == b';' && pd_semi) {
                    off += 1;
                } else {
                    break;
                }
            }
        }
        if off >= end_limit {
            break;
        }

        let Some(eq_pos) = advance_eq(masks, &mut next_eq, off) else {
            break;
        };

        let key_end = if eq_pos > off && body[eq_pos - 1] == b' ' {
            skip_mask_rev(masks, eq_pos, off, |m| m.space)
        } else {
            eq_pos
        };
        let mut key_matched_fast = false;
        let mut key_start = 0usize;
        if pred_ok
            && let Some(p) = pred
            && p.all_fast_keys
            && let Some(&(exp_off, exp_len)) = p.keys.get(kv_spans.len())
        {
            let elen = usize::from(exp_len);
            if key_end >= off + elen {
                let cand = key_end - elen;
                let boundary_ok = if cand == off {
                    true
                } else {
                    let prev_idx = cand - 1;
                    let prev_b = body[prev_idx];
                    ((masks[prev_idx >> 6].key >> (prev_idx & 63)) & 1) == 0
                        && !matches!(prev_b, b'@' | b'/' | b'$')
                };
                if boundary_ok && eq_key_in_buf(body, cand, &p.key_bytes, exp_off as usize, elen) {
                    key_start = cand;
                    key_matched_fast = true;
                }
            }
        }
        if !key_matched_fast {
            key_start = skip_mask_rev(masks, key_end, off, |m| m.key);
            if key_start > off {
                let before_key = body[key_start - 1];
                if matches!(before_key, b'@' | b'/' | b'$')
                    || (key_start == key_end && matches!(before_key, b'"' | b'\''))
                {
                    return KvFastResult::Fallback {
                        trimmed_plain: true,
                    };
                }
            }
        }
        let after_delim_off = eq_pos + 1;
        if key_start == key_end {
            off = after_delim_off;
            continue;
        }

        let after_ws_off = if after_delim_off < end_limit && body[after_delim_off] == b' ' {
            skip_mask_fwd(masks, after_delim_off, end_limit, |m| m.space)
        } else {
            after_delim_off
        };
        if after_ws_off >= end_limit {
            break;
        }

        let first = body[after_ws_off];
        let (val_start, val_len, quoted, plain_val, next_off, keep) = if first == b'"' {
            if kv.has_quote && body[..end_limit].get(after_ws_off + 1) == Some(&b'"') {
                return KvFastResult::Fallback {
                    trimmed_plain: true,
                };
            }
            let inner_off = after_ws_off + 1;
            let (close_q, next_off) = match advance_quote(masks, &mut next_quote, inner_off) {
                Some(q) => (q, q + 1),
                None => (end_limit, end_limit),
            };
            if close_q == inner_off {
                (0, 0, true, true, next_off, false)
            } else {
                let vs = if body[inner_off] == b' ' {
                    skip_mask_fwd(masks, inner_off, close_q, |m| m.space)
                } else {
                    inner_off
                };
                let ve = if close_q > vs && body[close_q - 1] == b' ' {
                    skip_mask_rev(masks, close_q, vs, |m| m.space)
                } else {
                    close_q
                };
                (vs, ve - vs, true, true, next_off, true)
            }
        } else if (other_open_quotes & (1u128 << first)) != 0 {
            return KvFastResult::Fallback {
                trimmed_plain: true,
            };
        } else {
            let is_empty = if after_ws_off > after_delim_off {
                (pd_not_single_space
                    && starts_with_short(&body[after_delim_off..end_limit], pd_bytes))
                    || {
                        let k_end = skip_mask_fwd(masks, after_ws_off, end_limit, |m| m.key);
                        k_end > after_ws_off && k_end < end_limit && body[k_end] == b'='
                    }
            } else {
                (pd_comma && first == b',')
                    || (first == b';'
                        && pd_bytes[0] == b';'
                        && starts_with_short(&body[after_delim_off..end_limit], pd_bytes))
            };
            if is_empty {
                (0, 0, false, false, after_ws_off, false)
            } else {
                if first == b'{' {
                    return KvFastResult::Fallback {
                        trimmed_plain: true,
                    };
                }
                let val_end = if simple_space_end {
                    let ve = next_mask_bit(masks, after_ws_off, |m| m.space).unwrap_or(end_limit);
                    if advance_eq(masks, &mut next_eq, after_ws_off).is_some_and(|e| e < ve) {
                        return KvFastResult::Fallback {
                            trimmed_plain: true,
                        };
                    }
                    ve
                } else if let Some(neq) = advance_eq(masks, &mut next_eq, after_ws_off) {
                    let k_start = skip_mask_rev(masks, neq, after_ws_off, |m| m.key);
                    if k_start < neq && k_start > after_ws_off && body[k_start - 1] == b' ' {
                        skip_mask_rev(masks, k_start, after_ws_off, |m| m.space)
                    } else {
                        return KvFastResult::Fallback {
                            trimmed_plain: true,
                        };
                    }
                } else {
                    end_limit
                };
                if pd_comma
                    && any_comma
                    && mask_any_in_range(masks, after_ws_off, val_end, |m| m.comma)
                {
                    return KvFastResult::Fallback {
                        trimmed_plain: true,
                    };
                }
                let ve = if val_end > after_ws_off && body[val_end - 1] == b' ' {
                    skip_mask_rev(masks, val_end, after_ws_off, |m| m.space)
                } else {
                    val_end
                };
                let plain =
                    advance_quote(masks, &mut next_quote, after_ws_off).is_none_or(|q| q >= ve);
                (
                    after_ws_off,
                    ve - after_ws_off,
                    false,
                    plain,
                    val_end,
                    ve > after_ws_off,
                )
            }
        };

        off = next_off;
        if !keep {
            continue;
        }
        if kv_spans.len() >= MAX_PLAN_SPANS {
            return KvFastResult::Done(None);
        }
        let Ok(key_len) = u16::try_from(key_end - key_start) else {
            return KvFastResult::Done(None);
        };
        let Ok(key_start_u32) = u32::try_from(key_start) else {
            return KvFastResult::Done(None);
        };
        let Ok(val_start_u32) = u32::try_from(val_start) else {
            return KvFastResult::Done(None);
        };
        let Ok(val_len_u32) = u32::try_from(val_len) else {
            return KvFastResult::Done(None);
        };
        if pred_ok {
            let matched = key_matched_fast
                || pred.is_some_and(|p| {
                    !p.all_fast_keys
                        && p.keys
                            .get(kv_spans.len())
                            .is_some_and(|&(exp_off, exp_len)| {
                                exp_len == key_len
                                    && eq_key_in_buf(
                                        body,
                                        key_start,
                                        &p.key_bytes,
                                        exp_off as usize,
                                        usize::from(key_len),
                                    )
                            })
                });
            if !matched {
                pred_ok = false;
                for span in &*kv_spans {
                    let ks = span.key_start as usize;
                    let ke = ks + usize::from(span.key_len);
                    layout_hash = hash_bytes_fast(layout_hash, &body[ks..ke]);
                }
                layout_hash = hash_bytes_fast(layout_hash, &body[key_start..key_end]);
            }
        } else {
            layout_hash = hash_bytes_fast(layout_hash, &body[key_start..key_end]);
        }
        kv_spans.push(KvSpan {
            key_start: key_start_u32,
            key_len,
            val_start: val_start_u32,
            val_len: val_len_u32,
            quoted,
            in_unescape: false,
            plain_val,
        });
    }

    if pred_ok {
        if pred.is_some_and(|p| kv_spans.len() == p.keys.len()) {
            return KvFastResult::PredictedHit;
        }
        for span in &*kv_spans {
            let ks = span.key_start as usize;
            let ke = ks + usize::from(span.key_len);
            layout_hash = hash_bytes_fast(layout_hash, &body[ks..ke]);
        }
    }
    if kv_spans.is_empty() {
        return KvFastResult::Done(None);
    }
    KvFastResult::Done(Some(mix64(layout_hash ^ (kv_spans.len() as u64))))
}

#[cfg(test)]
pub(super) fn scan_kv_fast(
    input: &str,
    kv_info: KvRuleInfo<'_>,
    pred: Option<&KvExpect>,
    scratch: &mut PlanScratch,
) -> KvFastResult {
    let body = input.as_bytes();
    match prep_kv_masks(body, kv_info, &mut scratch.kv_masks) {
        KvPrep::TooLong => KvFastResult::Done(None),
        KvPrep::Fallback { trimmed_plain } => KvFastResult::Fallback { trimmed_plain },
        KvPrep::Fast {
            off,
            end_limit,
            summary,
            other_open_quotes,
            ..
        } => scan_kv_from_masks(
            body,
            off,
            end_limit,
            kv_info,
            summary.any_comma,
            other_open_quotes,
            pred,
            scratch,
        ),
    }
}

#[cfg(test)]
pub(super) fn scan_kv(
    input: &str,
    kv_info: KvRuleInfo<'_>,
    scratch: &mut PlanScratch,
) -> Option<u64> {
    match scan_kv_fast(input, kv_info, None, scratch) {
        KvFastResult::PredictedHit => None,
        KvFastResult::Done(res) => res,
        KvFastResult::Fallback { trimmed_plain } => {
            scratch.kv_spans.clear();
            scan_kv_slow(input, kv_info, trimmed_plain, scratch)
        }
    }
}

/// Trim spaces when `body_plain` guarantees no other Unicode whitespace exists, else `str::trim`.
#[inline]
fn trim_val_str(s: &str, body_plain: bool) -> (usize, usize) {
    if body_plain {
        let bytes = s.as_bytes();
        let mut start = 0;
        while start < bytes.len() && bytes[start] == b' ' {
            start += 1;
        }
        let mut end = bytes.len();
        while end > start && bytes[end - 1] == b' ' {
            end -= 1;
        }
        (start, end)
    } else {
        let trimmed_start = s.trim_start();
        let start = s.len() - trimmed_start.len();
        let trimmed = trimmed_start.trim_end();
        (start, start + trimmed.len())
    }
}

/// Reference single-pass KV scanner mirroring `grok::KeyValue::read` without allocating a `BTreeMap`.
/// Returns the layout hash over emitted keys, or `None` if unplannable (empty or > max spans).
#[allow(clippy::too_many_lines)]
pub(super) fn scan_kv_slow(
    input: &str,
    kv_info: KvRuleInfo<'_>,
    body_plain: bool,
    scratch: &mut PlanScratch,
) -> Option<u64> {
    if input.len() > u32::MAX as usize {
        return None;
    }
    let kv = kv_info.kv;
    let trimmed = input.trim_end_matches([' ', '\t', '\r', '\n']);
    let mut off = kv_info.rest.start(trimmed);
    let end_limit = trimmed.len();
    let delim = kv.delim.as_str();
    let delim_is_eq = delim == "=";
    let pair_delim = kv.pair_delim.as_str();
    let mut layout_hash = 0x1111_2222_3333_4444u64;

    while off < end_limit {
        let rest = &trimmed[off..end_limit];
        let trimmed_rest = trim_leading_pair_delims(rest, pair_delim);
        off += rest.len() - trimmed_rest.len();
        if off >= end_limit {
            break;
        }
        let rest = &trimmed[off..end_limit];
        let d_pos = if delim_is_eq {
            memchr(b'=', rest.as_bytes())
        } else {
            kv.finder.find(rest.as_bytes())
        };
        let Some(d_pos) = d_pos else {
            break;
        };
        let before_delim = rest[..d_pos].trim_end_matches([' ', '\t']);
        let key = extract_kv_key(before_delim);
        let after_delim_off = off + d_pos + delim.len();
        let after_delim = &trimmed[after_delim_off..end_limit];
        let after_ws = after_delim.trim_start_matches(' ');
        let after_ws_off = after_delim_off + (after_delim.len() - after_ws.len());

        if key.is_empty() {
            off = after_delim_off;
            continue;
        }
        let trailing_quote = usize::from(before_delim.ends_with(['"', '\'']));
        let key_start = off + before_delim.len() - trailing_quote - key.len();

        let is_doubled_quote_value = after_ws.starts_with("\"\"")
            && kv.has_quote
            && after_ws
                .as_bytes()
                .get(2)
                .is_some_and(|&b| !matches!(b, b',' | b' ' | b'\t' | b'\r' | b'\n'));

        let quote_match = if is_doubled_quote_value {
            None
        } else {
            after_ws.chars().next().and_then(|first_ch| {
                kv.quotes
                    .iter()
                    .find(|(open, _)| *open == first_ch)
                    .copied()
            })
        };

        let (val_start, val_len, quoted, in_unescape, plain_val, next_off, keep) =
            if let Some((open_ch, close_ch)) = quote_match {
                let inner_off = after_ws_off + open_ch.len_utf8();
                let inner = &trimmed[inner_off..end_limit];
                let fast_end = if close_ch.is_ascii()
                    && let Ok(close_b) = u8::try_from(close_ch)
                {
                    let hit = if body_plain {
                        memchr(close_b, inner.as_bytes())
                    } else {
                        memchr2(close_b, b'\\', inner.as_bytes())
                    };
                    match hit {
                        None => Some((inner.len(), end_limit)),
                        Some(pos) if inner.as_bytes()[pos] == close_b => {
                            Some((pos, inner_off + pos + 1))
                        }
                        Some(_) => None,
                    }
                } else {
                    None
                };
                if let Some((raw_len, after_q)) = fast_end {
                    let raw_val = &inner[..raw_len];
                    let keep = !raw_val.is_empty();
                    let (ts, te) = trim_val_str(raw_val, body_plain);
                    let plain = body_plain
                        && (close_ch == '"' || memchr(b'"', &raw_val.as_bytes()[ts..te]).is_none());
                    (inner_off + ts, te - ts, true, false, plain, after_q, keep)
                } else {
                    let (val_cow, _, rem) = quoted_value(inner, close_ch);
                    let next_off = end_limit - rem.len();
                    let keep = !val_cow.is_empty();
                    let trimmed_val = val_cow.trim();
                    let u_start = scratch.unescape_buf.len();
                    if keep {
                        scratch
                            .unescape_buf
                            .extend_from_slice(trimmed_val.as_bytes());
                    }
                    let plain = is_plain_json_bytes(trimmed_val.as_bytes());
                    (
                        u_start,
                        trimmed_val.len(),
                        true,
                        true,
                        plain,
                        next_off,
                        keep,
                    )
                }
            } else if (after_delim.starts_with(pair_delim) && pair_delim != " ")
                || (after_delim.starts_with(',') && kv.splits_at_comma)
                || (after_delim.starts_with([' ', '\t'])
                    && looks_like_next_kv_pair(after_ws, delim))
            {
                (0, 0, false, false, false, after_ws_off, false)
            } else {
                let end = kv.end_of_value(after_ws);
                let raw_val = &after_ws[..end];
                let (ts, te) = trim_val_str(raw_val, body_plain);
                let trimmed_val = &raw_val[ts..te];
                let invalid = (delim_is_eq
                    && !kv.has_equals
                    && memchr(b'=', trimmed_val.as_bytes()).is_some())
                    || (trimmed_val.starts_with('{') && !kv.has_brace);
                let keep = !trimmed_val.is_empty() && !invalid;
                let plain = body_plain && memchr(b'"', trimmed_val.as_bytes()).is_none();
                (
                    after_ws_off + ts,
                    te - ts,
                    false,
                    false,
                    plain,
                    after_ws_off + end,
                    keep,
                )
            };

        off = next_off;
        if !keep {
            continue;
        }
        if scratch.kv_spans.len() >= MAX_PLAN_SPANS {
            return None;
        }
        let key_len = u16::try_from(key.len()).ok()?;
        let key_start_u32 = u32::try_from(key_start).ok()?;
        let val_start_u32 = u32::try_from(val_start).ok()?;
        let val_len_u32 = u32::try_from(val_len).ok()?;
        layout_hash = hash_bytes_fast(layout_hash, key.as_bytes());
        scratch.kv_spans.push(KvSpan {
            key_start: key_start_u32,
            key_len,
            val_start: val_start_u32,
            val_len: val_len_u32,
            quoted,
            in_unescape,
            plain_val,
        });
    }

    if scratch.kv_spans.is_empty() {
        return None;
    }
    Some(mix64(layout_hash ^ (scratch.kv_spans.len() as u64)))
}

#[cold]
fn parse_kv_long_int(digits: &[u8], neg: bool) -> Option<i64> {
    let mut has_8_or_9 = false;
    let mut acc = 0u64;
    for &b in digits {
        let d = b.wrapping_sub(b'0');
        if d >= 10 {
            return None;
        }
        has_8_or_9 |= d >= 8;
        acc = acc.checked_mul(10)?.checked_add(u64::from(d))?;
    }
    if digits.len() > 1 && digits[0] == b'0' && has_8_or_9 {
        return None;
    }
    signed_from_u64(acc, neg)
}

#[inline]
fn parse_kv_float_or_str(s_bytes: &[u8], digit_off: usize) -> KvParsedVal {
    let digits = &s_bytes[digit_off..];
    let Some(dot) = memchr(b'.', digits) else {
        return KvParsedVal::Str;
    };
    if dot + 1 >= digits.len() {
        return KvParsedVal::Str;
    }
    if !digits[..dot].iter().all(u8::is_ascii_digit) {
        return KvParsedVal::Str;
    }
    for &b in &digits[dot + 1..] {
        if !(b.is_ascii_digit() || matches!(b, b'-' | b'+' | b'e' | b'E')) {
            return KvParsedVal::Str;
        }
    }
    if let Ok(s) = std::str::from_utf8(s_bytes)
        && let Ok(f) = s.parse::<f64>()
        && f.is_finite()
    {
        return KvParsedVal::Float(f);
    }
    KvParsedVal::Str
}

/// Fast SWAR zero-alloc equivalent of `grok::auto_type_kv_scalar` + `keeps_zeros`.
#[inline]
pub(super) fn parse_kv_unquoted_scalar(
    buf: &[u8],
    start: usize,
    len: usize,
    keeps_zeros: bool,
) -> KvParsedVal {
    if len == 0 {
        return KvParsedVal::Str;
    }
    let b0 = buf[start];
    if b0.is_ascii_digit() {
        if keeps_zeros && len > 1 && b0 == b'0' && buf[start + 1].is_ascii_digit() {
            return KvParsedVal::Str;
        }
        if len <= 19 {
            if !(len > 1 && b0 == b'0' && buf[start..start + len].iter().any(|&b| b >= b'8'))
                && let Some(acc) = parse_u64_swar_in_buf(buf, start, len)
                && let Ok(i) = i64::try_from(acc)
            {
                return KvParsedVal::Int(i);
            }
        } else if let Some(i) = parse_kv_long_int(&buf[start..start + len], false) {
            return KvParsedVal::Int(i);
        }
        return parse_kv_float_or_str(&buf[start..start + len], 0);
    }
    match b0 {
        b't' if len == 4 && &buf[start..start + 4] == b"true" => KvParsedVal::Bool(true),
        b'f' if len == 5 && &buf[start..start + 5] == b"false" => KvParsedVal::Bool(false),
        b'-' | b'+' => {
            let d_len = len - 1;
            if d_len == 0 {
                return KvParsedVal::Str;
            }
            let neg = b0 == b'-';
            let d_start = start + 1;
            if d_len <= 19 {
                if !(d_len > 1
                    && buf[d_start] == b'0'
                    && buf[d_start..d_start + d_len].iter().any(|&b| b >= b'8'))
                    && let Some(acc) = parse_u64_swar_in_buf(buf, d_start, d_len)
                    && let Some(i) = signed_from_u64(acc, neg)
                {
                    return KvParsedVal::Int(i);
                }
            } else if let Some(i) = parse_kv_long_int(&buf[d_start..d_start + d_len], neg) {
                return KvParsedVal::Int(i);
            }
            parse_kv_float_or_str(&buf[start..start + len], 1)
        }
        b'.' => parse_kv_float_or_str(&buf[start..start + len], 0),
        _ => KvParsedVal::Str,
    }
}

/// Fast zero-alloc equivalent of `grok::auto_type_kv_scalar` + `keeps_zeros` + `quoted`.
#[inline]
pub(super) fn eval_kv_span(
    span: KvSpan,
    body: &[u8],
    unescape_buf: &[u8],
    keeps_zeros: bool,
) -> RuntimeVal {
    let loc = if span.in_unescape {
        StrLoc::Unescape {
            start: span.val_start,
            len: span.val_len,
        }
    } else {
        StrLoc::Body {
            start: span.val_start,
            len: span.val_len,
        }
    };
    if span.quoted {
        return RuntimeVal::Str {
            loc,
            plain: span.plain_val,
        };
    }
    let src = if span.in_unescape { unescape_buf } else { body };
    match parse_kv_unquoted_scalar(
        src,
        span.val_start as usize,
        span.val_len as usize,
        keeps_zeros,
    ) {
        KvParsedVal::Str => RuntimeVal::Str {
            loc,
            plain: span.plain_val,
        },
        KvParsedVal::Int(i) => RuntimeVal::Int(i),
        KvParsedVal::Float(f) => RuntimeVal::Float(f),
        KvParsedVal::Bool(b) => RuntimeVal::Bool(b),
    }
}
