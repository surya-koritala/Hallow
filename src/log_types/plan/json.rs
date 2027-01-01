//! Single-pass zero-copy JSON structural scanners, number parsing, and layout expectations.
//!
//! Uses a bitmask structural pass for plain ASCII JSON and a full escape-decoding scanner otherwise.

use super::values::{
    PlanScratch, RuntimeVal, StrLoc, eq_key_in_buf, hash_bytes_fast, is_plain_json_bytes,
    parse_u64_swar_in_buf, signed_from_u64,
};
use super::{MAX_PLAN_SLAB_BYTES, MAX_PLAN_SPANS};
use crate::byte_marks::{JsonMarkOutcome, mark_json_blocks};
use crate::logs::mix64;
use crate::tape::MAX_NESTING_DEPTH;
use memchr::{memchr, memchr2};

/// Value kind recorded during single-pass JSON scanning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum JsonKind {
    Str,
    Int,
    Float,
    Bool(bool),
    Null,
    EmptyArray,
    Array,
    EmptyObj,
}

/// One path segment of a scanned JSON leaf, tagged with the object that owns the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct JsonSeg {
    pub(super) start: u32,
    pub(super) len: u16,
    pub(super) parent_obj_id: u16,
    pub(super) in_key_buf: bool,
}

/// One scanned JSON leaf value and its nested path segments.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct JsonSpan {
    pub(super) seg_start: u32,
    pub(super) seg_len: u16,
    pub(super) obj_id: u16,
    pub(super) val_start: u32,
    pub(super) val_len: u32,
    pub(super) kind: JsonKind,
    pub(super) in_unescape: bool,
    pub(super) plain_val: bool,
    /// Structural layout tag separating scalar, top-level special string, array, empty object, or stripped values.
    pub(super) layout_tag: u8,
    pub(super) int_val: i64,
    pub(super) float_val: f64,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct JsonExpectKey {
    pub(super) off: u32,
    pub(super) len: u16,
    pub(super) parent_obj_id: u16,
    pub(super) is_special_top_key: bool,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct JsonExpectSpan {
    pub(super) seg_len: u16,
    pub(super) obj_id: u16,
    pub(super) layout_tag: u8,
}

#[derive(Debug, Clone)]
pub(super) struct JsonExpect {
    /// Expected keys in exact DFS parse order.
    pub(super) keys: Vec<JsonExpectKey>,
    /// Expected emitted spans in exact emit order.
    pub(super) spans: Vec<JsonExpectSpan>,
    /// Expected keys concatenated with 8 trailing zero bytes for 8-byte loads.
    pub(super) key_bytes: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum JsonPrep {
    Ok { sig: u64 },
    Invalid,
    Fallback,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum JsonFastResult {
    PredictedHit,
    Hashed(u64),
    Invalid,
    Fallback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PredWalkResult {
    Hit,
    Mismatch,
    Invalid,
}

#[inline]
pub(super) fn seg_bytes<'a>(seg: JsonSeg, body: &'a [u8], key_unesc: &'a [u8]) -> &'a [u8] {
    let s = seg.start as usize;
    let e = s + usize::from(seg.len);
    if seg.in_key_buf {
        &key_unesc[s..e]
    } else {
        &body[s..e]
    }
}

#[inline]
pub(super) const fn eval_json_span(span: JsonSpan) -> RuntimeVal {
    match span.kind {
        JsonKind::Str => {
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
            RuntimeVal::Str {
                loc,
                plain: span.plain_val,
            }
        }
        JsonKind::Int => RuntimeVal::Int(span.int_val),
        JsonKind::Float => RuntimeVal::Float(span.float_val),
        JsonKind::Bool(b) => RuntimeVal::Bool(b),
        JsonKind::Array => RuntimeVal::RawArr {
            start: span.val_start,
            len: span.val_len,
        },
        JsonKind::EmptyObj | JsonKind::Null | JsonKind::EmptyArray => RuntimeVal::Missing,
    }
}

pub(super) fn build_json_expect(body: &[u8], scratch: &PlanScratch) -> Option<JsonExpect> {
    let mut key_bytes = Vec::with_capacity(scratch.json_keys.len() * 10 + 8);
    let mut keys = Vec::with_capacity(scratch.json_keys.len());
    for &seg in &scratch.json_keys {
        let b = seg_bytes(seg, body, &scratch.key_unesc);
        if key_bytes.len().saturating_add(b.len()) > MAX_PLAN_SLAB_BYTES {
            return None;
        }
        let off = u32::try_from(key_bytes.len()).ok()?;
        let len = u16::try_from(b.len()).ok()?;
        let is_special_top_key =
            seg.parent_obj_id == 0 && matches!(b, b"message" | b"status" | b"service");
        key_bytes.extend_from_slice(b);
        keys.push(JsonExpectKey {
            off,
            len,
            parent_obj_id: seg.parent_obj_id,
            is_special_top_key,
        });
    }
    key_bytes.extend_from_slice(&[0u8; 8]);
    let spans = scratch
        .json_spans
        .iter()
        .map(|s| JsonExpectSpan {
            seg_len: s.seg_len,
            obj_id: s.obj_id,
            layout_tag: s.layout_tag,
        })
        .collect();
    Some(JsonExpect {
        keys,
        spans,
        key_bytes,
    })
}

#[inline]
fn json_struct_sig(colon_count: u32, comma_count: u32, quote_count: u32) -> u64 {
    let strings = quote_count >> 1;
    mix64(u64::from(colon_count) ^ (u64::from(comma_count) << 21) ^ (u64::from(strings) << 42))
}

#[inline]
pub(super) fn prep_json_marks(body: &[u8], out: &mut Vec<u32>) -> JsonPrep {
    if body.len() > u32::MAX as usize {
        return JsonPrep::Invalid;
    }
    let (start, end) = trim_json_ws(body, 0, body.len());
    if start >= end {
        return JsonPrep::Invalid;
    }
    if body[start] != b'{' || body[end - 1] != b'}' {
        if body[start] < 0x20
            || !body[start].is_ascii()
            || body[end - 1] < 0x20
            || !body[end - 1].is_ascii()
        {
            return JsonPrep::Fallback;
        }
        return JsonPrep::Invalid;
    }
    let Ok(base_offset) = u32::try_from(start) else {
        return JsonPrep::Invalid;
    };
    match mark_json_blocks(&body[start..end], base_offset, out) {
        JsonMarkOutcome::Ok {
            colon_count,
            comma_count,
            quote_count,
        } => JsonPrep::Ok {
            sig: json_struct_sig(colon_count, comma_count, quote_count),
        },
        JsonMarkOutcome::Invalid => JsonPrep::Invalid,
        JsonMarkOutcome::Fallback => JsonPrep::Fallback,
    }
}

#[inline]
pub(super) fn try_json_pred_walk(
    body: &[u8],
    expect: &JsonExpect,
    scratch: &mut PlanScratch,
) -> PredWalkResult {
    let PlanScratch {
        json_marks,
        json_spans,
        ..
    } = scratch;
    let mut walk = JsonMarkPredWalk {
        src: body,
        marks: json_marks.as_slice(),
        mi: 0,
        next_obj_id: 0,
        expect,
        key_idx: 0,
    };
    match walk.parse_object(0, json_spans) {
        PredWalkResult::Hit
            if walk.mi == walk.marks.len()
                && walk.key_idx == expect.keys.len()
                && json_spans.len() == expect.spans.len() =>
        {
            PredWalkResult::Hit
        }
        PredWalkResult::Invalid => PredWalkResult::Invalid,
        PredWalkResult::Hit | PredWalkResult::Mismatch => PredWalkResult::Mismatch,
    }
}

#[inline(always)]
#[allow(clippy::inline_always)]
const fn json_scalar_layout_tag(kind: JsonKind) -> u8 {
    match kind {
        JsonKind::Str => 0,
        JsonKind::Array => 2,
        JsonKind::EmptyObj => 3,
        JsonKind::Null | JsonKind::EmptyArray => 4,
        JsonKind::Int => 5,
        JsonKind::Float => 6,
        JsonKind::Bool(_) => 7,
    }
}

#[inline(always)]
#[allow(clippy::inline_always)]
fn push_seg_hash(seg_hashes: &mut Vec<u64>, parent_obj_id: u16, key: &[u8]) {
    let prev = seg_hashes.last().copied().unwrap_or(0);
    let next = hash_bytes_fast(
        prev.wrapping_mul(0x517c_c1b7_2722_0a95) ^ u64::from(parent_obj_id),
        key,
    );
    seg_hashes.push(next);
}

#[inline(always)]
#[allow(clippy::inline_always)]
const fn mix_span_hash(
    layout_hash: u64,
    seg_len: u16,
    obj_id: u16,
    layout_tag: u8,
    path_hash: u64,
) -> u64 {
    layout_hash.wrapping_mul(0x517c_c1b7_2722_0a95)
        ^ ((seg_len as u64) << 24)
        ^ ((obj_id as u64) << 8)
        ^ (layout_tag as u64)
        ^ path_hash
}

#[inline(always)]
#[allow(clippy::inline_always)]
fn ws_between(src: &[u8], start: usize, end: usize) -> bool {
    if start == end {
        return true;
    }
    let mut i = start;
    while i < end {
        if !matches!(src[i], b' ' | b'\t' | b'\r' | b'\n') {
            return false;
        }
        i += 1;
    }
    true
}

#[inline(always)]
#[allow(clippy::inline_always)]
fn trim_json_ws(src: &[u8], mut start: usize, mut end: usize) -> (usize, usize) {
    while start < end && matches!(src[start], b' ' | b'\t' | b'\r' | b'\n') {
        start += 1;
    }
    while end > start && matches!(src[end - 1], b' ' | b'\t' | b'\r' | b'\n') {
        end -= 1;
    }
    (start, end)
}

#[inline]
pub(super) fn parse_json_number_in_buf(
    src: &[u8],
    start: usize,
    end: usize,
) -> Option<(JsonKind, i64, f64)> {
    if start >= end {
        return None;
    }
    let neg = src[start] == b'-';
    let d_start = start + usize::from(neg);
    if d_start >= end {
        return None;
    }
    let d_len = end - d_start;
    if d_len <= 19
        && (d_len == 1 || src[d_start] != b'0')
        && let Some(acc) = parse_u64_swar_in_buf(src, d_start, d_len)
    {
        return signed_from_u64(acc, neg).map(|v| (JsonKind::Int, v, 0.0));
    }
    parse_json_number_slice(&src[start..end])
}

#[inline]
fn parse_json_number_slice(slice: &[u8]) -> Option<(JsonKind, i64, f64)> {
    let end = slice.len();
    let mut pos = 0usize;
    let neg = *slice.first()? == b'-';
    if neg {
        pos += 1;
    }
    if pos >= end {
        return None;
    }
    let digit_start = pos;
    let mut acc = 0u64;
    if slice[pos] == b'0' {
        pos += 1;
        if pos < end && slice[pos].is_ascii_digit() {
            return None;
        }
    } else if slice[pos].is_ascii_digit() {
        while pos < end && slice[pos].is_ascii_digit() {
            let d = u64::from(slice[pos] - b'0');
            acc = acc.wrapping_mul(10).wrapping_add(d);
            pos += 1;
        }
    } else {
        return None;
    }
    let digit_count = pos - digit_start;
    let mut is_float = false;
    if pos < end && slice[pos] == b'.' {
        is_float = true;
        pos += 1;
        let frac_start = pos;
        while pos < end && slice[pos].is_ascii_digit() {
            pos += 1;
        }
        if pos == frac_start {
            return None;
        }
    }
    if pos < end && matches!(slice[pos], b'e' | b'E') {
        is_float = true;
        pos += 1;
        if pos < end && matches!(slice[pos], b'+' | b'-') {
            pos += 1;
        }
        let exp_start = pos;
        while pos < end && slice[pos].is_ascii_digit() {
            pos += 1;
        }
        if pos == exp_start {
            return None;
        }
    }
    if pos != end {
        return None;
    }
    if !is_float {
        let val = if digit_count <= 19 {
            signed_from_u64(acc, neg)?
        } else {
            return None;
        };
        return Some((JsonKind::Int, val, 0.0));
    }
    let s = std::str::from_utf8(slice).ok()?;
    let f = s.parse::<f64>().ok()?;
    if !f.is_finite() {
        return None;
    }
    Some((JsonKind::Float, 0, f))
}

#[inline]
fn parse_json_scalar_in_buf(
    src: &[u8],
    start: usize,
    end: usize,
) -> Option<(JsonKind, i64, f64, bool)> {
    if start >= end {
        return None;
    }
    match src[start] {
        b'-' | b'0'..=b'9' => {
            let (kind, i, f) = parse_json_number_in_buf(src, start, end)?;
            Some((kind, i, f, true))
        }
        b't' => (&src[start..end] == b"true").then_some((JsonKind::Bool(true), 0, 0.0, true)),
        b'f' => (&src[start..end] == b"false").then_some((JsonKind::Bool(false), 0, 0.0, true)),
        b'n' => (&src[start..end] == b"null").then_some((JsonKind::Null, 0, 0.0, false)),
        _ => None,
    }
}

fn skip_value_marks(
    src: &[u8],
    marks: &[u32],
    mi: &mut usize,
    after_prev: usize,
    depth: usize,
) -> Option<usize> {
    if depth > MAX_NESTING_DEPTH {
        return None;
    }
    let mark = *marks.get(*mi)? as usize;
    match src[mark] {
        b'"' => {
            if !ws_between(src, after_prev, mark) {
                return None;
            }
            let close = *marks.get(*mi + 1)? as usize;
            *mi += 2;
            Some(close + 1)
        }
        b'{' => {
            if !ws_between(src, after_prev, mark) {
                return None;
            }
            *mi += 1;
            let next = *marks.get(*mi)? as usize;
            if src[next] == b'}' {
                if !ws_between(src, mark + 1, next) {
                    return None;
                }
                *mi += 1;
                return Some(next + 1);
            }
            let mut prev = mark;
            loop {
                let key_open = *marks.get(*mi)? as usize;
                if src[key_open] != b'"' || !ws_between(src, prev + 1, key_open) {
                    return None;
                }
                let key_close = *marks.get(*mi + 1)? as usize;
                let colon = *marks.get(*mi + 2)? as usize;
                if src[colon] != b':' || !ws_between(src, key_close + 1, colon) {
                    return None;
                }
                *mi += 3;
                let val_end = skip_value_marks(src, marks, mi, colon + 1, depth + 1)?;
                let sep = *marks.get(*mi)? as usize;
                if !ws_between(src, val_end, sep) {
                    return None;
                }
                match src[sep] {
                    b',' => {
                        *mi += 1;
                        prev = sep;
                    }
                    b'}' => {
                        *mi += 1;
                        return Some(sep + 1);
                    }
                    _ => return None,
                }
            }
        }
        b'[' => {
            if !ws_between(src, after_prev, mark) {
                return None;
            }
            *mi += 1;
            let next = *marks.get(*mi)? as usize;
            if src[next] == b']' && ws_between(src, mark + 1, next) {
                *mi += 1;
                return Some(next + 1);
            }
            let mut prev = mark;
            loop {
                let elem_end = skip_value_marks(src, marks, mi, prev + 1, depth + 1)?;
                let sep = *marks.get(*mi)? as usize;
                if !ws_between(src, elem_end, sep) {
                    return None;
                }
                match src[sep] {
                    b',' => {
                        *mi += 1;
                        prev = sep;
                    }
                    b']' => {
                        *mi += 1;
                        return Some(sep + 1);
                    }
                    _ => return None,
                }
            }
        }
        b',' | b']' | b'}' => {
            let (tok_start, tok_end) = trim_json_ws(src, after_prev, mark);
            let _ = parse_json_scalar_in_buf(src, tok_start, tok_end)?;
            Some(mark)
        }
        _ => None,
    }
}

struct JsonMarkPredWalk<'a> {
    src: &'a [u8],
    marks: &'a [u32],
    mi: usize,
    next_obj_id: u16,
    expect: &'a JsonExpect,
    key_idx: usize,
}

impl JsonMarkPredWalk<'_> {
    #[inline(always)]
    #[allow(clippy::inline_always, clippy::too_many_arguments)]
    fn emit_predicted(
        &self,
        spans: &mut Vec<JsonSpan>,
        seg_len: u16,
        obj_id: u16,
        val_start: u32,
        val_len: u32,
        kind: JsonKind,
        plain_val: bool,
        layout_tag: u8,
        int_val: i64,
        float_val: f64,
    ) -> PredWalkResult {
        let Some(&es) = self.expect.spans.get(spans.len()) else {
            return PredWalkResult::Mismatch;
        };
        if es.seg_len != seg_len || es.obj_id != obj_id || es.layout_tag != layout_tag {
            return PredWalkResult::Mismatch;
        }
        spans.push(JsonSpan {
            seg_start: 0,
            seg_len,
            obj_id,
            val_start,
            val_len,
            kind,
            in_unescape: false,
            plain_val,
            layout_tag,
            int_val,
            float_val,
        });
        PredWalkResult::Hit
    }

    #[allow(clippy::too_many_lines)]
    fn parse_object(&mut self, depth: usize, spans: &mut Vec<JsonSpan>) -> PredWalkResult {
        if depth > MAX_NESTING_DEPTH || self.mi >= self.marks.len() {
            return PredWalkResult::Invalid;
        }
        let open_pos = self.marks[self.mi] as usize;
        if self.src[open_pos] != b'{' {
            return PredWalkResult::Invalid;
        }
        self.mi += 1;
        let obj_id = self.next_obj_id;
        let Some(next_id) = self.next_obj_id.checked_add(1) else {
            return PredWalkResult::Invalid;
        };
        self.next_obj_id = next_id;
        let Some(&next_mark) = self.marks.get(self.mi) else {
            return PredWalkResult::Invalid;
        };
        let next_pos = next_mark as usize;
        if self.src[next_pos] == b'}' {
            if !ws_between(self.src, open_pos + 1, next_pos) {
                return PredWalkResult::Invalid;
            }
            self.mi += 1;
            if depth > 0 {
                let Ok(seg_len) = u16::try_from(depth) else {
                    return PredWalkResult::Invalid;
                };
                return self.emit_predicted(
                    spans,
                    seg_len,
                    obj_id,
                    0,
                    0,
                    JsonKind::EmptyObj,
                    false,
                    3,
                    0,
                    0.0,
                );
            }
            return PredWalkResult::Hit;
        }
        let Ok(child_seg_len) = u16::try_from(depth + 1) else {
            return PredWalkResult::Invalid;
        };
        let mut prev_pos = open_pos;
        loop {
            if self.mi + 4 > self.marks.len() {
                return PredWalkResult::Invalid;
            }
            let key_open = self.marks[self.mi] as usize;
            if self.src[key_open] != b'"' || !ws_between(self.src, prev_pos + 1, key_open) {
                return PredWalkResult::Invalid;
            }
            let key_close = self.marks[self.mi + 1] as usize;
            let colon = self.marks[self.mi + 2] as usize;
            if self.src[colon] != b':' || !ws_between(self.src, key_close + 1, colon) {
                return PredWalkResult::Invalid;
            }
            let val_mark = self.marks[self.mi + 3] as usize;
            self.mi += 3;

            let key_start = key_open + 1;
            let key_len = key_close - key_start;
            let Some(&ek) = self.expect.keys.get(self.key_idx) else {
                return PredWalkResult::Mismatch;
            };
            if ek.parent_obj_id != obj_id
                || usize::from(ek.len) != key_len
                || !eq_key_in_buf(
                    self.src,
                    key_start,
                    &self.expect.key_bytes,
                    ek.off as usize,
                    key_len,
                )
            {
                return PredWalkResult::Mismatch;
            }
            self.key_idx += 1;

            let val_end = match self.src[val_mark] {
                b'"' => {
                    if !ws_between(self.src, colon + 1, val_mark) {
                        return PredWalkResult::Invalid;
                    }
                    let Some(&val_close_m) = self.marks.get(self.mi + 1) else {
                        return PredWalkResult::Invalid;
                    };
                    let val_close = val_close_m as usize;
                    self.mi += 2;
                    let val_start = val_mark + 1;
                    let val_len = val_close - val_start;
                    let layout_tag = u8::from(ek.is_special_top_key);
                    let Ok(val_start_u32) = u32::try_from(val_start) else {
                        return PredWalkResult::Invalid;
                    };
                    let Ok(val_len_u32) = u32::try_from(val_len) else {
                        return PredWalkResult::Invalid;
                    };
                    let res = self.emit_predicted(
                        spans,
                        child_seg_len,
                        obj_id,
                        val_start_u32,
                        val_len_u32,
                        JsonKind::Str,
                        true,
                        layout_tag,
                        0,
                        0.0,
                    );
                    if res != PredWalkResult::Hit {
                        return res;
                    }
                    val_close + 1
                }
                b'{' => {
                    if !ws_between(self.src, colon + 1, val_mark) {
                        return PredWalkResult::Invalid;
                    }
                    let res = self.parse_object(depth + 1, spans);
                    if res != PredWalkResult::Hit {
                        return res;
                    }
                    self.marks[self.mi - 1] as usize + 1
                }
                b'[' => {
                    if !ws_between(self.src, colon + 1, val_mark) {
                        return PredWalkResult::Invalid;
                    }
                    let res = self.parse_array(child_seg_len, obj_id, depth + 1, spans);
                    if res != PredWalkResult::Hit {
                        return res;
                    }
                    self.marks[self.mi - 1] as usize + 1
                }
                b',' | b'}' => {
                    let (tok_start, tok_end) = trim_json_ws(self.src, colon + 1, val_mark);
                    let Some((kind, int_val, float_val, plain)) =
                        parse_json_scalar_in_buf(self.src, tok_start, tok_end)
                    else {
                        return PredWalkResult::Invalid;
                    };
                    let Ok(vs) = u32::try_from(tok_start) else {
                        return PredWalkResult::Invalid;
                    };
                    let Ok(vl) = u32::try_from(tok_end - tok_start) else {
                        return PredWalkResult::Invalid;
                    };
                    let layout_tag = json_scalar_layout_tag(kind);
                    let res = self.emit_predicted(
                        spans,
                        child_seg_len,
                        obj_id,
                        vs,
                        vl,
                        kind,
                        plain,
                        layout_tag,
                        int_val,
                        float_val,
                    );
                    if res != PredWalkResult::Hit {
                        return res;
                    }
                    val_mark
                }
                _ => return PredWalkResult::Invalid,
            };

            let Some(&sep_m) = self.marks.get(self.mi) else {
                return PredWalkResult::Invalid;
            };
            let sep_pos = sep_m as usize;
            if !ws_between(self.src, val_end, sep_pos) {
                return PredWalkResult::Invalid;
            }
            match self.src[sep_pos] {
                b',' => {
                    self.mi += 1;
                    prev_pos = sep_pos;
                }
                b'}' => {
                    self.mi += 1;
                    return PredWalkResult::Hit;
                }
                _ => return PredWalkResult::Invalid,
            }
        }
    }

    fn parse_array(
        &mut self,
        seg_len: u16,
        obj_id: u16,
        depth: usize,
        spans: &mut Vec<JsonSpan>,
    ) -> PredWalkResult {
        if depth > MAX_NESTING_DEPTH {
            return PredWalkResult::Invalid;
        }
        let arr_open = self.marks[self.mi] as usize;
        self.mi += 1;
        let Some(&next_m) = self.marks.get(self.mi) else {
            return PredWalkResult::Invalid;
        };
        let next = next_m as usize;
        if self.src[next] == b']' && ws_between(self.src, arr_open + 1, next) {
            self.mi += 1;
            return self.emit_predicted(
                spans,
                seg_len,
                obj_id,
                0,
                0,
                JsonKind::EmptyArray,
                false,
                4,
                0,
                0.0,
            );
        }
        let mut prev = arr_open;
        loop {
            let Some(elem_end) =
                skip_value_marks(self.src, self.marks, &mut self.mi, prev + 1, depth + 1)
            else {
                return PredWalkResult::Invalid;
            };
            let Some(&sep_m) = self.marks.get(self.mi) else {
                return PredWalkResult::Invalid;
            };
            let sep = sep_m as usize;
            if !ws_between(self.src, elem_end, sep) {
                return PredWalkResult::Invalid;
            }
            match self.src[sep] {
                b',' => {
                    self.mi += 1;
                    prev = sep;
                }
                b']' => {
                    self.mi += 1;
                    let Ok(arr_start_u32) = u32::try_from(arr_open) else {
                        return PredWalkResult::Invalid;
                    };
                    let Ok(arr_len_u32) = u32::try_from(sep + 1 - arr_open) else {
                        return PredWalkResult::Invalid;
                    };
                    return self.emit_predicted(
                        spans,
                        seg_len,
                        obj_id,
                        arr_start_u32,
                        arr_len_u32,
                        JsonKind::Array,
                        false,
                        2,
                        0,
                        0.0,
                    );
                }
                _ => return PredWalkResult::Invalid,
            }
        }
    }
}

struct JsonMarkHashWalk<'a> {
    src: &'a [u8],
    marks: &'a [u32],
    mi: usize,
    layout_hash: u64,
    next_obj_id: u16,
}

impl JsonMarkHashWalk<'_> {
    #[allow(clippy::too_many_arguments)]
    fn emit_span(
        &mut self,
        seg_stack: &[JsonSeg],
        seg_hashes: &[u64],
        span_segs: &mut Vec<JsonSeg>,
        spans: &mut Vec<JsonSpan>,
        obj_id: u16,
        val_start: u32,
        val_len: u32,
        kind: JsonKind,
        plain_val: bool,
        int_val: i64,
        float_val: f64,
    ) -> Option<()> {
        if spans.len() >= MAX_PLAN_SPANS {
            return None;
        }
        let seg_start = u32::try_from(span_segs.len()).ok()?;
        let seg_len = u16::try_from(seg_stack.len()).ok()?;
        let layout_tag = match kind {
            JsonKind::Str if seg_len == 1 => {
                let seg = seg_stack[0];
                let s = seg.start as usize;
                let b = &self.src[s..s + usize::from(seg.len)];
                u8::from(matches!(b, b"message" | b"status" | b"service"))
            }
            _ => json_scalar_layout_tag(kind),
        };
        let path_hash = seg_hashes.last().copied().unwrap_or(0);
        self.layout_hash = mix_span_hash(self.layout_hash, seg_len, obj_id, layout_tag, path_hash);
        span_segs.extend_from_slice(seg_stack);
        spans.push(JsonSpan {
            seg_start,
            seg_len,
            obj_id,
            val_start,
            val_len,
            kind,
            in_unescape: false,
            plain_val,
            layout_tag,
            int_val,
            float_val,
        });
        Some(())
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn parse_object(
        &mut self,
        depth: usize,
        seg_stack: &mut Vec<JsonSeg>,
        seg_hashes: &mut Vec<u64>,
        span_segs: &mut Vec<JsonSeg>,
        json_keys: &mut Vec<JsonSeg>,
        spans: &mut Vec<JsonSpan>,
    ) -> Option<()> {
        if depth > MAX_NESTING_DEPTH || self.mi >= self.marks.len() {
            return None;
        }
        let open_pos = self.marks[self.mi] as usize;
        if self.src[open_pos] != b'{' {
            return None;
        }
        self.mi += 1;
        let obj_id = self.next_obj_id;
        self.next_obj_id = self.next_obj_id.checked_add(1)?;
        let next_pos = *self.marks.get(self.mi)? as usize;
        if self.src[next_pos] == b'}' {
            if !ws_between(self.src, open_pos + 1, next_pos) {
                return None;
            }
            self.mi += 1;
            if depth > 0 {
                self.emit_span(
                    seg_stack,
                    seg_hashes,
                    span_segs,
                    spans,
                    obj_id,
                    0,
                    0,
                    JsonKind::EmptyObj,
                    false,
                    0,
                    0.0,
                )?;
            }
            return Some(());
        }
        let mut prev_pos = open_pos;
        loop {
            let key_open = *self.marks.get(self.mi)? as usize;
            if self.src[key_open] != b'"' || !ws_between(self.src, prev_pos + 1, key_open) {
                return None;
            }
            let key_close = *self.marks.get(self.mi + 1)? as usize;
            let colon = *self.marks.get(self.mi + 2)? as usize;
            if self.src[colon] != b':' || !ws_between(self.src, key_close + 1, colon) {
                return None;
            }
            self.mi += 3;

            let key_start = key_open + 1;
            let key_len = key_close - key_start;
            let seg = JsonSeg {
                start: u32::try_from(key_start).ok()?,
                len: u16::try_from(key_len).ok()?,
                parent_obj_id: obj_id,
                in_key_buf: false,
            };
            json_keys.push(seg);
            seg_stack.push(seg);
            push_seg_hash(seg_hashes, obj_id, &self.src[key_start..key_close]);

            let val_mark = *self.marks.get(self.mi)? as usize;
            let val_end = match self.src[val_mark] {
                b'"' => {
                    if !ws_between(self.src, colon + 1, val_mark) {
                        return None;
                    }
                    let val_close = *self.marks.get(self.mi + 1)? as usize;
                    self.mi += 2;
                    let val_start = val_mark + 1;
                    let val_len = val_close - val_start;
                    self.emit_span(
                        seg_stack,
                        seg_hashes,
                        span_segs,
                        spans,
                        obj_id,
                        u32::try_from(val_start).ok()?,
                        u32::try_from(val_len).ok()?,
                        JsonKind::Str,
                        true,
                        0,
                        0.0,
                    )?;
                    val_close + 1
                }
                b'{' => {
                    if !ws_between(self.src, colon + 1, val_mark) {
                        return None;
                    }
                    self.parse_object(
                        depth + 1,
                        seg_stack,
                        seg_hashes,
                        span_segs,
                        json_keys,
                        spans,
                    )?;
                    self.marks[self.mi - 1] as usize + 1
                }
                b'[' => {
                    if !ws_between(self.src, colon + 1, val_mark) {
                        return None;
                    }
                    self.parse_array(obj_id, depth + 1, seg_stack, seg_hashes, span_segs, spans)?;
                    self.marks[self.mi - 1] as usize + 1
                }
                b',' | b'}' => {
                    let (tok_start, tok_end) = trim_json_ws(self.src, colon + 1, val_mark);
                    let (kind, int_val, float_val, plain) =
                        parse_json_scalar_in_buf(self.src, tok_start, tok_end)?;
                    self.emit_span(
                        seg_stack,
                        seg_hashes,
                        span_segs,
                        spans,
                        obj_id,
                        u32::try_from(tok_start).ok()?,
                        u32::try_from(tok_end - tok_start).ok()?,
                        kind,
                        plain,
                        int_val,
                        float_val,
                    )?;
                    val_mark
                }
                _ => return None,
            };
            seg_stack.pop();
            seg_hashes.pop();

            let sep_pos = *self.marks.get(self.mi)? as usize;
            if !ws_between(self.src, val_end, sep_pos) {
                return None;
            }
            match self.src[sep_pos] {
                b',' => {
                    self.mi += 1;
                    prev_pos = sep_pos;
                }
                b'}' => {
                    self.mi += 1;
                    return Some(());
                }
                _ => return None,
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn parse_array(
        &mut self,
        obj_id: u16,
        depth: usize,
        seg_stack: &[JsonSeg],
        seg_hashes: &[u64],
        span_segs: &mut Vec<JsonSeg>,
        spans: &mut Vec<JsonSpan>,
    ) -> Option<()> {
        if depth > MAX_NESTING_DEPTH {
            return None;
        }
        let arr_open = self.marks[self.mi] as usize;
        self.mi += 1;
        let next = *self.marks.get(self.mi)? as usize;
        if self.src[next] == b']' && ws_between(self.src, arr_open + 1, next) {
            self.mi += 1;
            return self.emit_span(
                seg_stack,
                seg_hashes,
                span_segs,
                spans,
                obj_id,
                0,
                0,
                JsonKind::EmptyArray,
                false,
                0,
                0.0,
            );
        }
        let mut prev = arr_open;
        loop {
            let elem_end =
                skip_value_marks(self.src, self.marks, &mut self.mi, prev + 1, depth + 1)?;
            let sep = *self.marks.get(self.mi)? as usize;
            if !ws_between(self.src, elem_end, sep) {
                return None;
            }
            match self.src[sep] {
                b',' => {
                    self.mi += 1;
                    prev = sep;
                }
                b']' => {
                    self.mi += 1;
                    let arr_len = sep + 1 - arr_open;
                    return self.emit_span(
                        seg_stack,
                        seg_hashes,
                        span_segs,
                        spans,
                        obj_id,
                        u32::try_from(arr_open).ok()?,
                        u32::try_from(arr_len).ok()?,
                        JsonKind::Array,
                        false,
                        0,
                        0.0,
                    );
                }
                _ => return None,
            }
        }
    }
}

pub(super) fn walk_json_marks_hash(src: &[u8], scratch: &mut PlanScratch) -> Option<u64> {
    scratch.json_spans.clear();
    scratch.seg_stack.clear();
    scratch.seg_hashes.clear();
    scratch.span_segs.clear();
    scratch.json_keys.clear();
    let PlanScratch {
        json_marks,
        json_spans,
        seg_stack,
        seg_hashes,
        span_segs,
        json_keys,
        ..
    } = scratch;
    let mut walk = JsonMarkHashWalk {
        src,
        marks: json_marks.as_slice(),
        mi: 0,
        layout_hash: 0x5555_6666_7777_8888u64,
        next_obj_id: 0,
    };
    walk.parse_object(0, seg_stack, seg_hashes, span_segs, json_keys, json_spans)?;
    if walk.mi != walk.marks.len() {
        return None;
    }
    Some(mix64(walk.layout_hash ^ (json_spans.len() as u64)))
}

#[cfg(test)]
pub(super) fn scan_json_fast(
    input: &str,
    pred: Option<&JsonExpect>,
    scratch: &mut PlanScratch,
) -> JsonFastResult {
    let src = input.as_bytes();
    match prep_json_marks(src, &mut scratch.json_marks) {
        JsonPrep::Ok { .. } => {
            scratch.json_all_plain = true;
        }
        JsonPrep::Invalid => return JsonFastResult::Invalid,
        JsonPrep::Fallback => return JsonFastResult::Fallback,
    }

    if let Some(expect) = pred {
        match try_json_pred_walk(src, expect, scratch) {
            PredWalkResult::Hit => return JsonFastResult::PredictedHit,
            PredWalkResult::Invalid => return JsonFastResult::Invalid,
            PredWalkResult::Mismatch => {}
        }
    }

    match walk_json_marks_hash(src, scratch) {
        Some(h) => JsonFastResult::Hashed(h),
        None => JsonFastResult::Invalid,
    }
}

#[cfg(test)]
pub(super) fn scan_json(input: &str, scratch: &mut PlanScratch) -> Option<u64> {
    match scan_json_fast(input, None, scratch) {
        JsonFastResult::Hashed(h) => Some(h),
        JsonFastResult::PredictedHit | JsonFastResult::Invalid => None,
        JsonFastResult::Fallback => {
            scratch.json_spans.clear();
            scratch.seg_stack.clear();
            scratch.seg_hashes.clear();
            scratch.span_segs.clear();
            scratch.json_keys.clear();
            scratch.key_unesc.clear();
            scratch.unescape_buf.clear();
            scratch.json_all_plain = false;
            scan_json_slow(input, false, scratch)
        }
    }
}

struct JsonScanner<'a> {
    src: &'a [u8],
    pos: usize,
    end: usize,
    body_plain: bool,
    layout_hash: u64,
    next_obj_id: u16,
}

pub(super) fn scan_json_slow(
    input: &str,
    body_plain: bool,
    scratch: &mut PlanScratch,
) -> Option<u64> {
    if input.len() > u32::MAX as usize {
        return None;
    }
    let trimmed_start = input.trim_start();
    let start = input.len() - trimmed_start.len();
    let trimmed = trimmed_start.trim_end();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return None;
    }
    let end = start + trimmed.len();
    let mut s = JsonScanner {
        src: input.as_bytes(),
        pos: start,
        end,
        body_plain,
        layout_hash: 0x5555_6666_7777_8888u64,
        next_obj_id: 0,
    };
    s.parse_object(scratch, 0)?;
    s.skip_ws();
    if s.pos != s.end {
        return None;
    }
    Some(mix64(s.layout_hash ^ (scratch.json_spans.len() as u64)))
}

impl JsonScanner<'_> {
    #[inline]
    fn skip_ws(&mut self) {
        while self.pos < self.end && matches!(self.src[self.pos], b' ' | b'\t' | b'\r' | b'\n') {
            self.pos += 1;
        }
    }

    fn parse_object(&mut self, scratch: &mut PlanScratch, depth: usize) -> Option<()> {
        if depth > MAX_NESTING_DEPTH || self.pos >= self.end || self.src[self.pos] != b'{' {
            return None;
        }
        self.pos += 1;
        let obj_id = self.next_obj_id;
        self.next_obj_id = self.next_obj_id.checked_add(1)?;
        self.skip_ws();
        if self.pos < self.end && self.src[self.pos] == b'}' {
            self.pos += 1;
            if depth > 0 {
                self.emit_span(
                    scratch,
                    obj_id,
                    0,
                    0,
                    JsonKind::EmptyObj,
                    false,
                    false,
                    0,
                    0.0,
                )?;
            }
            return Some(());
        }
        loop {
            self.skip_ws();
            let seg = self.scan_key_string(obj_id, scratch)?;
            scratch.json_keys.push(seg);
            self.skip_ws();
            if self.pos >= self.end || self.src[self.pos] != b':' {
                return None;
            }
            self.pos += 1;
            self.skip_ws();

            scratch.seg_stack.push(seg);
            push_seg_hash(
                &mut scratch.seg_hashes,
                seg.parent_obj_id,
                seg_bytes(seg, self.src, &scratch.key_unesc),
            );
            self.parse_value(scratch, obj_id, depth + 1)?;
            scratch.seg_stack.pop();
            scratch.seg_hashes.pop();

            self.skip_ws();
            if self.pos >= self.end {
                return None;
            }
            match self.src[self.pos] {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    return Some(());
                }
                _ => return None,
            }
        }
    }

    #[inline]
    fn eat(&mut self, lit: &[u8]) -> bool {
        if self.src.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            true
        } else {
            false
        }
    }

    fn parse_value(&mut self, scratch: &mut PlanScratch, obj_id: u16, depth: usize) -> Option<()> {
        if self.pos >= self.end {
            return None;
        }
        match self.src[self.pos] {
            b'{' => self.parse_object(scratch, depth),
            b'[' => self.parse_array(scratch, obj_id, depth),
            b'"' => {
                let (v_start, v_len, in_unesc, plain) = self.scan_val_string(scratch)?;
                self.emit_span(
                    scratch,
                    obj_id,
                    v_start,
                    v_len,
                    JsonKind::Str,
                    in_unesc,
                    plain,
                    0,
                    0.0,
                )
            }
            b't' | b'f' | b'n' => {
                let start = self.pos;
                let (lit, kind, plain) = match self.src[self.pos] {
                    b't' => (b"true".as_slice(), JsonKind::Bool(true), true),
                    b'f' => (b"false".as_slice(), JsonKind::Bool(false), true),
                    _ => (b"null".as_slice(), JsonKind::Null, false),
                };
                if !self.eat(lit) {
                    return None;
                }
                self.emit_span(
                    scratch,
                    obj_id,
                    u32::try_from(start).ok()?,
                    u32::try_from(lit.len()).ok()?,
                    kind,
                    false,
                    plain,
                    0,
                    0.0,
                )
            }
            b'-' | b'0'..=b'9' => {
                let start = self.pos;
                let (kind, int_val, float_val) = self.scan_number()?;
                self.emit_span(
                    scratch,
                    obj_id,
                    u32::try_from(start).ok()?,
                    u32::try_from(self.pos - start).ok()?,
                    kind,
                    false,
                    true,
                    int_val,
                    float_val,
                )
            }
            _ => None,
        }
    }

    fn parse_array(&mut self, scratch: &mut PlanScratch, obj_id: u16, depth: usize) -> Option<()> {
        if depth > MAX_NESTING_DEPTH {
            return None;
        }
        let arr_start = self.pos;
        self.pos += 1; // '['
        self.skip_ws();
        if self.pos < self.end && self.src[self.pos] == b']' {
            self.pos += 1;
            return self.emit_span(
                scratch,
                obj_id,
                0,
                0,
                JsonKind::EmptyArray,
                false,
                false,
                0,
                0.0,
            );
        }
        loop {
            self.skip_ws();
            self.skip_json_value(depth + 1)?;
            self.skip_ws();
            if self.pos >= self.end {
                return None;
            }
            match self.src[self.pos] {
                b',' => self.pos += 1,
                b']' => {
                    self.pos += 1;
                    let arr_len = self.pos - arr_start;
                    return self.emit_span(
                        scratch,
                        obj_id,
                        u32::try_from(arr_start).ok()?,
                        u32::try_from(arr_len).ok()?,
                        JsonKind::Array,
                        false,
                        false,
                        0,
                        0.0,
                    );
                }
                _ => return None,
            }
        }
    }

    fn skip_json_value(&mut self, depth: usize) -> Option<()> {
        if depth > MAX_NESTING_DEPTH || self.pos >= self.end {
            return None;
        }
        match self.src[self.pos] {
            b'{' => {
                self.pos += 1;
                self.skip_ws();
                if self.pos < self.end && self.src[self.pos] == b'}' {
                    self.pos += 1;
                    return Some(());
                }
                loop {
                    self.skip_ws();
                    self.skip_json_string()?;
                    self.skip_ws();
                    if self.pos >= self.end || self.src[self.pos] != b':' {
                        return None;
                    }
                    self.pos += 1;
                    self.skip_ws();
                    self.skip_json_value(depth + 1)?;
                    self.skip_ws();
                    if self.pos >= self.end {
                        return None;
                    }
                    match self.src[self.pos] {
                        b',' => self.pos += 1,
                        b'}' => {
                            self.pos += 1;
                            return Some(());
                        }
                        _ => return None,
                    }
                }
            }
            b'[' => {
                self.pos += 1;
                self.skip_ws();
                if self.pos < self.end && self.src[self.pos] == b']' {
                    self.pos += 1;
                    return Some(());
                }
                loop {
                    self.skip_ws();
                    self.skip_json_value(depth + 1)?;
                    self.skip_ws();
                    if self.pos >= self.end {
                        return None;
                    }
                    match self.src[self.pos] {
                        b',' => self.pos += 1,
                        b']' => {
                            self.pos += 1;
                            return Some(());
                        }
                        _ => return None,
                    }
                }
            }
            b'"' => self.skip_json_string(),
            b't' => self.eat(b"true").then_some(()),
            b'f' => self.eat(b"false").then_some(()),
            b'n' => self.eat(b"null").then_some(()),
            b'-' | b'0'..=b'9' => {
                let _ = self.scan_number()?;
                Some(())
            }
            _ => None,
        }
    }

    fn skip_json_string(&mut self) -> Option<()> {
        if self.pos >= self.end || self.src[self.pos] != b'"' {
            return None;
        }
        self.pos += 1;
        if self.body_plain {
            let hit = memchr(b'"', &self.src[self.pos..self.end])?;
            self.pos += hit + 1;
            return Some(());
        }
        loop {
            let rem = &self.src[self.pos..self.end];
            let hit = memchr2(b'"', b'\\', rem)?;
            if rem[..hit].iter().any(|&b| b < 0x20) {
                return None;
            }
            self.pos += hit;
            if self.src[self.pos] == b'"' {
                self.pos += 1;
                return Some(());
            }
            self.pos += 1;
            let mut tmp = [0u8; 4];
            let _ = self.decode_escape(&mut tmp)?;
        }
    }

    /// Scan a JSON string starting at `"`, decoding escapes into `unesc` only when needed.
    /// Returns `(start, len, in_unesc, plain)`.
    #[inline]
    fn scan_string_into(&mut self, unesc: &mut Vec<u8>) -> Option<(usize, usize, bool, bool)> {
        if self.pos >= self.end || self.src[self.pos] != b'"' {
            return None;
        }
        self.pos += 1;
        let start = self.pos;
        if self.body_plain {
            let hit = memchr(b'"', &self.src[start..self.end])?;
            self.pos = start + hit + 1;
            return Some((start, hit, false, true));
        }
        let rem = &self.src[start..self.end];
        let hit = memchr2(b'"', b'\\', rem)?;
        if rem[..hit].iter().any(|&b| b < 0x20) {
            return None;
        }
        if rem[hit] == b'"' {
            self.pos = start + hit + 1;
            return Some((start, hit, false, is_plain_json_bytes(&rem[..hit])));
        }
        let out_start = unesc.len();
        self.decode_string_into(unesc, start, hit)?;
        let out_len = unesc.len() - out_start;
        let plain = is_plain_json_bytes(&unesc[out_start..]);
        Some((out_start, out_len, true, plain))
    }

    #[inline]
    fn scan_key_string(
        &mut self,
        parent_obj_id: u16,
        scratch: &mut PlanScratch,
    ) -> Option<JsonSeg> {
        let (start, len, in_key_buf, _) = self.scan_string_into(&mut scratch.key_unesc)?;
        Some(JsonSeg {
            start: u32::try_from(start).ok()?,
            len: u16::try_from(len).ok()?,
            parent_obj_id,
            in_key_buf,
        })
    }

    #[inline]
    fn scan_val_string(&mut self, scratch: &mut PlanScratch) -> Option<(u32, u32, bool, bool)> {
        let (start, len, in_unesc, plain) = self.scan_string_into(&mut scratch.unescape_buf)?;
        Some((
            u32::try_from(start).ok()?,
            u32::try_from(len).ok()?,
            in_unesc,
            plain,
        ))
    }

    fn decode_string_into(
        &mut self,
        out: &mut Vec<u8>,
        start: usize,
        first_bs: usize,
    ) -> Option<()> {
        out.extend_from_slice(&self.src[start..start + first_bs]);
        self.pos = start + first_bs;
        loop {
            self.pos += 1; // '\\'
            let mut esc_buf = [0u8; 4];
            let esc = self.decode_escape(&mut esc_buf)?;
            out.extend_from_slice(esc);
            let rem = &self.src[self.pos..self.end];
            let hit = memchr2(b'"', b'\\', rem)?;
            if rem[..hit].iter().any(|&b| b < 0x20) {
                return None;
            }
            out.extend_from_slice(&rem[..hit]);
            self.pos += hit;
            if self.src[self.pos] == b'"' {
                self.pos += 1;
                return Some(());
            }
        }
    }

    fn decode_escape<'b>(&mut self, buf: &'b mut [u8; 4]) -> Option<&'b [u8]> {
        if self.pos >= self.end {
            return None;
        }
        let b = self.src[self.pos];
        self.pos += 1;
        let single = match b {
            b'"' => b'"',
            b'\\' => b'\\',
            b'/' => b'/',
            b'b' => 0x08,
            b'f' => 0x0C,
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'u' => {
                let code = self.parse_hex4()?;
                let ch = if (0xD800..=0xDBFF).contains(&code) {
                    if self.src.get(self.pos..self.pos + 2) != Some(b"\\u") {
                        return None;
                    }
                    self.pos += 2;
                    let low = self.parse_hex4()?;
                    if !(0xDC00..=0xDFFF).contains(&low) {
                        return None;
                    }
                    let cp =
                        0x1_0000 + ((u32::from(code - 0xD800) << 10) | u32::from(low - 0xDC00));
                    char::from_u32(cp)?
                } else if (0xDC00..=0xDFFF).contains(&code) {
                    return None;
                } else {
                    char::from_u32(u32::from(code))?
                };
                return Some(ch.encode_utf8(buf).as_bytes());
            }
            _ => return None,
        };
        buf[0] = single;
        Some(&buf[..1])
    }

    fn parse_hex4(&mut self) -> Option<u16> {
        let slice = self.src.get(self.pos..self.pos + 4)?;
        let mut v = 0u16;
        for &b in slice {
            let d = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => return None,
            };
            v = (v << 4) | d;
        }
        self.pos += 4;
        Some(v)
    }

    fn scan_number(&mut self) -> Option<(JsonKind, i64, f64)> {
        let start = self.pos;
        while self.pos < self.end
            && matches!(
                self.src[self.pos],
                b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E'
            )
        {
            self.pos += 1;
        }
        parse_json_number_in_buf(self.src, start, self.pos)
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_span(
        &mut self,
        scratch: &mut PlanScratch,
        obj_id: u16,
        val_start: u32,
        val_len: u32,
        kind: JsonKind,
        in_unescape: bool,
        plain_val: bool,
        int_val: i64,
        float_val: f64,
    ) -> Option<()> {
        if scratch.json_spans.len() >= MAX_PLAN_SPANS {
            return None;
        }
        let seg_start = u32::try_from(scratch.span_segs.len()).ok()?;
        let seg_len = u16::try_from(scratch.seg_stack.len()).ok()?;
        let layout_tag = match kind {
            JsonKind::Str if seg_len == 1 => {
                let b = seg_bytes(scratch.seg_stack[0], self.src, &scratch.key_unesc);
                u8::from(matches!(b, b"message" | b"status" | b"service"))
            }
            _ => json_scalar_layout_tag(kind),
        };
        let path_hash = scratch.seg_hashes.last().copied().unwrap_or(0);
        self.layout_hash = mix_span_hash(self.layout_hash, seg_len, obj_id, layout_tag, path_hash);
        scratch.span_segs.extend_from_slice(&scratch.seg_stack);
        scratch.json_spans.push(JsonSpan {
            seg_start,
            seg_len,
            obj_id,
            val_start,
            val_len,
            kind,
            in_unescape,
            plain_val,
            layout_tag,
            int_val,
            float_val,
        });
        Some(())
    }
}
