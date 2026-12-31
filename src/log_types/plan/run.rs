//! Runtime execution of compiled branch plans and phase-two writes into `EventTape`.
//!
//! Phase one evaluates guards and value ops without borrowing the tape; phase two writes fields.

use super::super::grok::{PosSpan, PosVal};
use super::super::query::{
    TermMatcher, contains_ci, eval_cmp, eval_range, eval_str_matcher, wildcard_match_ci,
};
use super::super::values::{epoch_to_unix_ns, normalize_status_static};
use super::json::{JsonKind, JsonSpan, eval_json_span};
use super::kv::{KvParsedVal, KvSpan, eval_kv_span, parse_kv_unquoted_scalar};
use super::symbols::{
    EmitChunk, PlanOp, PlanOutput, PlanQuery, SingleValGuardCache, SymVal, TemplatePart,
};
use super::values::{
    CachedField, CachedScalar, EvalEnv, PlanScratch, RuntimeVal, StrLoc, TagOut, ValKey,
    ValueCaches, append_template_val, body_subrange, builtin_kind_for, compute_output_skip_bits,
    convert_runtime_val, eq_key_in_buf, fmt_json_float, is_plain_json_bytes, parse_date_fast,
    plain_flags, resolve_env_bytes, resolve_str_loc, runtime_val_to_str_loc, slice_u32,
    status_from_code, status_to_otlp_severity, with_runtime_bytes, with_runtime_str,
};
use super::{
    BUILTIN_LOG_TYPE, BUILTIN_SPAN_ID, BUILTIN_STATUS, BUILTIN_TRACE_ID, BranchPlan, ExecOpts,
    MAX_CACHED_INIT_FIELDS, MAX_CACHED_INIT_SIG_BYTES, PlanExec, PlanInputKind, ReadyApply,
    SLAB_LOG_TYPE_KEY, SLAB_SPAN_ID_KEY, SLAB_STATUS_KEY, SLAB_TRACE_ID_KEY, SLAB_TYPE_ID_OFF,
};
use crate::tape::{
    ByteRange, EventTape, FieldValue, PLAIN_KEY, PLAIN_VAL, TapeEvent, TapeField, TapeFieldBatch,
    fmt_i64_buf,
};
use serde_json::Value;
use std::sync::Arc;

/// Cached summary of the last incoming field-name list seen by a branch so repeated logs
/// with the same incoming fields skip per-output `has_field_before` scans.
#[derive(Debug, Clone)]
pub(super) struct LastInitFields {
    /// `(offset_in_sig, len)` for each active incoming field in order.
    names: Vec<(u16, u16)>,
    /// Concatenated active incoming field names + 8 trailing zero bytes for 8-byte loads.
    sig: Vec<u8>,
    /// Bitmask of `BUILTIN_*` already active in the incoming fields.
    builtins: u8,
    /// True if any static output in `branch.outputs` collides with an incoming field name.
    any_collision: bool,
    /// Bit `i` is 1 iff `branch.outputs[i]` collides with an active incoming field name.
    skip_bits: Vec<u64>,
}

pub(super) fn guards_match_cached(
    guards: &mut [(PlanQuery, bool)],
    cache: &mut SingleValGuardCache,
    env: EvalEnv<'_>,
    scratch: &PlanScratch,
) -> bool {
    if let Some(sv) = cache.val {
        let rv = eval_sym_val(sv, env, scratch);
        if cache.last_key.matches_runtime(rv, env, scratch) {
            return cache.last_ans;
        }
        let ans = guards
            .iter_mut()
            .all(|(q, expected)| eval_input_query(q, env, scratch) == *expected);
        if let Some(key) = ValKey::from_runtime(rv, env, scratch) {
            cache.last_key = key;
            cache.last_ans = ans;
        }
        return ans;
    }
    guards
        .iter_mut()
        .all(|(q, expected)| eval_input_query(q, env, scratch) == *expected)
}

pub(super) fn eval_input_query(q: &mut PlanQuery, env: EvalEnv<'_>, scratch: &PlanScratch) -> bool {
    match q {
        PlanQuery::Const(b) => *b,
        PlanQuery::Not(inner) => !eval_input_query(inner, env, scratch),
        PlanQuery::And(items) => items.iter_mut().all(|e| eval_input_query(e, env, scratch)),
        PlanQuery::Or(items) => items.iter_mut().any(|e| eval_input_query(e, env, scratch)),
        PlanQuery::ValTerm {
            val,
            matcher,
            coerce_str,
            last_key,
            last_ans,
        } => {
            let rv = eval_sym_val(*val, env, scratch);
            let use_cache = matches!(
                matcher,
                TermMatcher::Wildcard(_) | TermMatcher::Range { .. } | TermMatcher::Cmp { .. }
            );
            if use_cache && last_key.matches_runtime(rv, env, scratch) {
                return *last_ans;
            }
            let ans = if *coerce_str {
                match (rv, &*matcher) {
                    (RuntimeVal::Str { loc, .. }, TermMatcher::Exact(lit)) => {
                        resolve_env_bytes(loc, env, scratch).eq_ignore_ascii_case(lit.as_bytes())
                    }
                    (RuntimeVal::Str { loc, .. }, TermMatcher::Exists) => {
                        !resolve_env_bytes(loc, env, scratch).is_empty()
                    }
                    _ => with_runtime_str(rv, env, scratch, |s| eval_str_matcher(s, matcher))
                        .unwrap_or(false),
                }
            } else {
                eval_runtime_matcher(rv, matcher, env, scratch)
            };
            if use_cache && let Some(key) = ValKey::from_runtime(rv, env, scratch) {
                *last_key = key;
                *last_ans = ans;
            }
            ans
        }
        PlanQuery::MsgTerm {
            val,
            matcher,
            last_key,
            last_ans,
        } => {
            let rv = eval_sym_val(*val, env, scratch);
            if last_key.matches_runtime(rv, env, scratch) {
                return *last_ans;
            }
            let ans = with_runtime_str(rv, env, scratch, |s| match matcher {
                TermMatcher::Exists => true,
                TermMatcher::Exact(part) => contains_ci(s, part),
                TermMatcher::Wildcard(pat) => {
                    if pat.contains('*') || pat.contains('?') {
                        wildcard_match_ci(pat, s)
                    } else {
                        contains_ci(s, pat)
                    }
                }
                TermMatcher::Range { .. } | TermMatcher::Cmp { .. } => false,
            })
            .unwrap_or(false);
            if let Some(key) = ValKey::from_runtime(rv, env, scratch) {
                *last_key = key;
                *last_ans = ans;
            }
            ans
        }
    }
}

#[inline]
fn eval_sym_val(sym: SymVal, env: EvalEnv<'_>, scratch: &PlanScratch) -> RuntimeVal {
    match sym {
        SymVal::Span(idx) => match env.input_kind {
            PlanInputKind::Kv { keeps_zeros } => {
                let span = scratch.kv_spans[usize::from(idx)];
                eval_kv_span(span, env.body, &scratch.unescape_buf, keeps_zeros)
            }
            PlanInputKind::Json => eval_json_span(scratch.json_spans[usize::from(idx)]),
            PlanInputKind::Positional => eval_pos_span(scratch.pos_spans[usize::from(idx)]),
        },
        SymVal::Op(idx) => scratch
            .op_vals
            .get(usize::from(idx))
            .copied()
            .unwrap_or(RuntimeVal::Missing),
        SymVal::ConstStr { start, len, plain } => RuntimeVal::Str {
            loc: StrLoc::Const { start, len },
            plain,
        },
        SymVal::RawMessage => {
            u32::try_from(env.body.len()).map_or(RuntimeVal::Missing, |len| RuntimeVal::Str {
                loc: StrLoc::Body { start: 0, len },
                plain: false,
            })
        }
        SymVal::InitService => match env.init_service {
            Some(_) => RuntimeVal::Str {
                loc: StrLoc::Service,
                plain: false,
            },
            None => RuntimeVal::Missing,
        },
    }
}

#[inline]
pub(super) const fn eval_pos_span(span: PosSpan) -> RuntimeVal {
    if !span.present {
        return RuntimeVal::Missing;
    }
    match span.val {
        PosVal::Str | PosVal::QueryString => RuntimeVal::Str {
            loc: StrLoc::Body {
                start: span.start,
                len: span.len,
            },
            plain: span.plain_val,
        },
        PosVal::UnescapedStr => RuntimeVal::Str {
            loc: StrLoc::Unescape {
                start: span.start,
                len: span.len,
            },
            plain: span.plain_val,
        },
        PosVal::Int(i) => RuntimeVal::Int(i),
        PosVal::Float(f) => RuntimeVal::Float(f),
        PosVal::Bool(b) => RuntimeVal::Bool(b),
    }
}

fn eval_num_matcher(
    a: f64,
    matcher: &TermMatcher,
    match_str: impl FnOnce(&str, bool) -> bool,
) -> bool {
    match matcher {
        TermMatcher::Exists => true,
        TermMatcher::Range {
            low,
            low_inc,
            high,
            high_inc,
        } => eval_range(a, *low, *low_inc, *high, *high_inc),
        TermMatcher::Cmp { op, val: rhs } => eval_cmp(a, *op, *rhs),
        TermMatcher::Exact(lit) => lit
            .parse::<f64>()
            .map_or_else(|_| match_str(lit, false), |b| (a - b).abs() < f64::EPSILON),
        TermMatcher::Wildcard(pat) => pat
            .parse::<f64>()
            .map_or_else(|_| match_str(pat, true), |b| (a - b).abs() < f64::EPSILON),
    }
}

fn eval_runtime_matcher(
    rv: RuntimeVal,
    matcher: &TermMatcher,
    env: EvalEnv<'_>,
    scratch: &PlanScratch,
) -> bool {
    match rv {
        RuntimeVal::Str { loc, .. } => match matcher {
            TermMatcher::Exists => !resolve_env_bytes(loc, env, scratch).is_empty(),
            TermMatcher::Exact(lit) => {
                resolve_env_bytes(loc, env, scratch).eq_ignore_ascii_case(lit.as_bytes())
            }
            _ => eval_str_matcher(resolve_str_loc(loc, env, scratch), matcher),
        },
        RuntimeVal::Int(i) =>
        {
            #[allow(clippy::cast_precision_loss)]
            eval_num_matcher(i as f64, matcher, |pat, wild| {
                let mut buf = [0u8; 32];
                let s = std::str::from_utf8(fmt_i64_buf(i, &mut buf)).unwrap_or("");
                if wild {
                    wildcard_match_ci(pat, s)
                } else {
                    s.eq_ignore_ascii_case(pat)
                }
            })
        }
        RuntimeVal::Float(f) => eval_num_matcher(f, matcher, |pat, wild| {
            let s = fmt_json_float(f);
            if wild {
                wildcard_match_ci(pat, &s)
            } else {
                s.eq_ignore_ascii_case(pat)
            }
        }),
        RuntimeVal::Bool(b) => match matcher {
            TermMatcher::Exists => true,
            TermMatcher::Exact(lit) => lit.eq_ignore_ascii_case(if b { "true" } else { "false" }),
            TermMatcher::Wildcard(pat) => wildcard_match_ci(pat, if b { "true" } else { "false" }),
            TermMatcher::Range { .. } | TermMatcher::Cmp { .. } => false,
        },
        RuntimeVal::Missing
        | RuntimeVal::JsonArr { .. }
        | RuntimeVal::RawArr { .. }
        | RuntimeVal::WebHit(_) => false,
    }
}

#[inline]
fn eval_prev(prev: Option<SymVal>, env: EvalEnv<'_>, scratch: &PlanScratch) -> RuntimeVal {
    prev.map_or(RuntimeVal::Missing, |p| eval_sym_val(p, env, scratch))
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(super) fn eval_branch_phase1(
    branch: &mut BranchPlan,
    input_kind: PlanInputKind,
    body: &[u8],
    init_service: Option<&str>,
    incoming_service_empty: bool,
    opts: ExecOpts,
    received_ms: i64,
    scratch: &mut PlanScratch,
    caches: &mut ValueCaches,
) -> Result<ReadyApply, PlanExec> {
    if body.len() > u32::MAX as usize {
        return Err(PlanExec::Fallback);
    }
    scratch.reset_exec();
    let BranchPlan {
        ops,
        const_slab,
        outputs,
        computed_outputs,
        message,
        trace_id,
        span_id,
        init_service_sym,
        static_any_grok_matched,
        static_non_catchall_grok,
        static_grok_extracted,
        static_any_changed,
        static_specific_changes,
        initial_custom_non_empty,
        has_message_grok,
        json_hint,
        ..
    } = branch;
    let env = EvalEnv {
        input_kind,
        body,
        const_slab: const_slab.as_str(),
        init_service,
    };
    scratch.op_vals.reserve(ops.len());

    let mut any_changed = *static_any_changed;
    let mut specific_changes = *static_specific_changes;
    let mut timestamp_ms: Option<i64> = None;
    let mut status: Option<(&'static str, u8)> = None;
    let mut service_val: Option<StrLoc> = match *init_service_sym {
        Some(SymVal::InitService) => env.init_service.map(|_| StrLoc::Service),
        Some(sv) => runtime_val_to_str_loc(eval_sym_val(sv, env, scratch), scratch),
        None => None,
    };

    for op in &mut *ops {
        let out_val = match op {
            PlanOp::Remap {
                src,
                fmt,
                prev,
                sets_changed,
                sets_specific,
            } => {
                let rv = eval_sym_val(*src, env, scratch);
                let out = match fmt {
                    Some(f) => convert_runtime_val(rv, *f, env, scratch),
                    None => rv,
                };
                if matches!(out, RuntimeVal::Missing) {
                    eval_prev(*prev, env, scratch)
                } else {
                    if *sets_changed {
                        any_changed = true;
                    }
                    if *sets_specific {
                        specific_changes = specific_changes.saturating_add(1);
                    }
                    out
                }
            }
            PlanOp::Date { sources } => {
                for &(src, non_gen) in &*sources {
                    let parsed = match eval_sym_val(src, env, scratch) {
                        RuntimeVal::Int(i) => Some(i),
                        RuntimeVal::Float(f) =>
                        {
                            #[allow(clippy::cast_possible_truncation)]
                            Some(f as i64)
                        }
                        RuntimeVal::Str { loc, .. } => {
                            let raw = resolve_env_bytes(loc, env, scratch);
                            parse_date_fast(raw, received_ms, &mut caches.date)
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
                RuntimeVal::Missing
            }
            PlanOp::Status {
                sources,
                parse_code,
            } => {
                for &(src, non_gen) in &*sources {
                    let resolved = match eval_sym_val(src, env, scratch) {
                        RuntimeVal::Int(code) if *parse_code => {
                            status_from_code(code).map(|w| (w, status_to_otlp_severity(w)))
                        }
                        RuntimeVal::Str { loc, .. } => Some(if *parse_code {
                            caches.status_from_bytes(resolve_env_bytes(loc, env, scratch))
                        } else {
                            let norm = normalize_status_static(resolve_str_loc(loc, env, scratch));
                            (norm, status_to_otlp_severity(norm))
                        }),
                        _ => None,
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
            PlanOp::Service { sources } => {
                for &(src, non_gen) in &*sources {
                    let rv = eval_sym_val(src, env, scratch);
                    if let Some(loc) = runtime_val_to_str_loc(rv, scratch) {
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
            PlanOp::Category {
                categories,
                prev,
                cache,
            } => {
                let mut hit_idx: Option<usize> = None;
                let mut single_rv: Option<RuntimeVal> = None;
                if let Some(sv) = cache.val {
                    let rv = eval_sym_val(sv, env, scratch);
                    if cache.last_key.matches_runtime(rv, env, scratch) {
                        if cache.last_hit != u16::MAX {
                            hit_idx = Some(usize::from(cache.last_hit));
                        }
                    } else {
                        single_rv = Some(rv);
                    }
                }
                if hit_idx.is_none() && (cache.val.is_none() || single_rv.is_some()) {
                    for (idx, (_, _, _, pq, _)) in categories.iter_mut().enumerate() {
                        if eval_input_query(pq, env, scratch) {
                            hit_idx = Some(idx);
                            break;
                        }
                    }
                    if let Some(rv) = single_rv
                        && hit_idx.is_none_or(|i| i < usize::from(u16::MAX))
                        && let Some(key) = ValKey::from_runtime(rv, env, scratch)
                    {
                        cache.last_key = key;
                        cache.last_hit = hit_idx
                            .and_then(|i| u16::try_from(i).ok())
                            .unwrap_or(u16::MAX);
                    }
                }
                if let Some(idx) = hit_idx {
                    let &(cs, cl, plain, _, is_match_all) = &categories[idx];
                    if !is_match_all {
                        any_changed = true;
                        specific_changes = specific_changes.saturating_add(1);
                    }
                    RuntimeVal::Str {
                        loc: StrLoc::Const { start: cs, len: cl },
                        plain,
                    }
                } else {
                    eval_prev(*prev, env, scratch)
                }
            }
            PlanOp::Lookup {
                src,
                entries,
                default_val,
                prev,
                cache,
            } => {
                const HIT_DEFAULT: u16 = u16::MAX - 1;
                let rv = eval_sym_val(*src, env, scratch);
                let hit = if cache.last_key.matches_runtime(rv, env, scratch) {
                    match cache.last_hit {
                        u16::MAX => None,
                        HIT_DEFAULT => default_val.map(|(cs, cl, plain)| (cs, cl, plain, false)),
                        idx => entries
                            .get(usize::from(idx))
                            .map(|&(_, cs, cl, plain)| (cs, cl, plain, true)),
                    }
                } else {
                    let mut found_code = u16::MAX;
                    let found = with_runtime_bytes(rv, env, scratch, |k| {
                        if let Some((i, &(_, cs, cl, plain))) = entries
                            .iter()
                            .enumerate()
                            .find(|(_, (ek, ..))| ek.as_bytes() == k)
                        {
                            if let Ok(i16) = u16::try_from(i)
                                && i16 < HIT_DEFAULT
                            {
                                found_code = i16;
                            }
                            Some((cs, cl, plain, true))
                        } else if let Some((cs, cl, plain)) = *default_val {
                            found_code = HIT_DEFAULT;
                            Some((cs, cl, plain, false))
                        } else {
                            None
                        }
                    })
                    .flatten();
                    if (found.is_none() || found_code != u16::MAX)
                        && let Some(key) = ValKey::from_runtime(rv, env, scratch)
                    {
                        cache.last_key = key;
                        cache.last_hit = found_code;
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
                    eval_prev(*prev, env, scratch)
                }
            }
            PlanOp::StringBuilder {
                parts,
                replace_missing,
                has_placeholder,
                prev,
            } => {
                let out_start = scratch.op_buf.len();
                let mut ok = true;
                for part in &*parts {
                    match part {
                        TemplatePart::Lit { start, len } => {
                            scratch.op_buf.extend_from_slice(slice_u32(
                                env.const_slab.as_bytes(),
                                *start,
                                *len,
                            ));
                        }
                        TemplatePart::Val(sv) => {
                            let rv = eval_sym_val(*sv, env, scratch);
                            if !append_template_val(rv, env, scratch) && !*replace_missing {
                                ok = false;
                                break;
                            }
                        }
                    }
                }
                if ok {
                    let out_len = scratch.op_buf.len() - out_start;
                    let (Ok(start), Ok(len)) = (u32::try_from(out_start), u32::try_from(out_len))
                    else {
                        return Err(PlanExec::Fallback);
                    };
                    if start.checked_add(len).is_none() {
                        return Err(PlanExec::Fallback);
                    }
                    let plain = is_plain_json_bytes(&scratch.op_buf[out_start..]);
                    if *has_placeholder {
                        any_changed = true;
                        specific_changes = specific_changes.saturating_add(1);
                    }
                    RuntimeVal::Str {
                        loc: StrLoc::OpBuf { start, len },
                        plain,
                    }
                } else {
                    scratch.op_buf.truncate(out_start);
                    eval_prev(*prev, env, scratch)
                }
            }
            PlanOp::Web {
                sources,
                is_ua,
                flag,
                must_be_non_empty,
            } => {
                let mut res = RuntimeVal::Missing;
                for &src in &*sources {
                    let rv = eval_sym_val(src, env, scratch);
                    if let Some(fields) = with_runtime_bytes(rv, env, scratch, |raw| {
                        caches.web_fields_bytes(*is_ua, raw, *flag)
                    }) {
                        if !fields.is_empty()
                            && let Ok(slot) = u16::try_from(scratch.web_hits.len())
                        {
                            scratch.web_hits.push(fields);
                            any_changed = true;
                            specific_changes = specific_changes.saturating_add(1);
                            res = RuntimeVal::WebHit(slot);
                        }
                        break;
                    }
                }
                if *must_be_non_empty && matches!(res, RuntimeVal::Missing) {
                    return Err(PlanExec::Fallback);
                }
                res
            }
            PlanOp::QueryString { src, live } => {
                if *live {
                    let rv = eval_sym_val(*src, env, scratch);
                    let mut res = RuntimeVal::Missing;
                    if let Some(fields) =
                        with_runtime_bytes(rv, env, scratch, |raw| caches.qs_fields_bytes(raw))
                        && !fields.is_empty()
                        && let Ok(slot) = u16::try_from(scratch.web_hits.len())
                    {
                        scratch.web_hits.push(fields);
                        res = RuntimeVal::WebHit(slot);
                    }
                    res
                } else {
                    RuntimeVal::Missing
                }
            }
            PlanOp::AddTag {
                target_lower,
                src,
                fmt,
                sets_specific,
            } => {
                let raw = eval_sym_val(*src, env, scratch);
                let val = match fmt {
                    Some(f) => convert_runtime_val(raw, *f, env, scratch),
                    None => raw,
                };
                if !matches!(val, RuntimeVal::Missing) {
                    if let Some(lower_val) =
                        with_runtime_str(val, env, scratch, str::to_ascii_lowercase)
                    {
                        let dup = scratch.tags_out.iter().any(|t| {
                            let tn = slice_u32(&scratch.op_buf, t.name_start, t.name_len);
                            let tv = slice_u32(&scratch.op_buf, t.val_start, t.val_len);
                            tn == target_lower.as_bytes() && tv == lower_val.as_bytes()
                        });
                        if !dup {
                            let (Ok(name_start), Ok(name_len)) = (
                                u32::try_from(scratch.op_buf.len()),
                                u32::try_from(target_lower.len()),
                            ) else {
                                return Err(PlanExec::Fallback);
                            };
                            scratch.op_buf.extend_from_slice(target_lower.as_bytes());
                            let (Ok(val_start), Ok(val_len)) = (
                                u32::try_from(scratch.op_buf.len()),
                                u32::try_from(lower_val.len()),
                            ) else {
                                return Err(PlanExec::Fallback);
                            };
                            if name_start.checked_add(name_len).is_none()
                                || val_start.checked_add(val_len).is_none()
                            {
                                return Err(PlanExec::Fallback);
                            }
                            scratch.op_buf.extend_from_slice(lower_val.as_bytes());
                            scratch.tags_out.push(TagOut {
                                name_start,
                                name_len,
                                val_start,
                                val_len,
                                plain_key: is_plain_json_bytes(target_lower.as_bytes()),
                                plain_val: is_plain_json_bytes(lower_val.as_bytes()),
                            });
                        }
                    }
                    any_changed = true;
                    if *sets_specific {
                        specific_changes = specific_changes.saturating_add(1);
                    }
                }
                RuntimeVal::Missing
            }
        };
        scratch.op_vals.push(out_val);
    }

    // Check `ev.matched` and caller-specific match constraints (exact match with `steps.rs` & `mod.rs`).
    let matched = if *has_message_grok && !*json_hint {
        *static_any_grok_matched || (*initial_custom_non_empty && any_changed)
    } else {
        (*initial_custom_non_empty || *static_any_grok_matched) && any_changed
    };
    if !(matched || opts.allow_unmatched_json && *initial_custom_non_empty) {
        return Err(PlanExec::NotMatched);
    }
    if opts.require_specific && !(*static_non_catchall_grok || specific_changes > 0) {
        return Err(PlanExec::NotMatched);
    }
    if opts.require_recent_form
        && !(*static_non_catchall_grok || *static_grok_extracted > 0 || *json_hint)
    {
        return Err(PlanExec::NotMatched);
    }

    // Resolve only computed outputs (direct spans and constants bypass `RuntimeVal` completely).
    scratch.out_vals.reserve(computed_outputs.len());
    for &out_idx in &*computed_outputs {
        let out = outputs[usize::from(out_idx)];
        let mut rv = eval_sym_val(out.val, env, scratch);
        if let RuntimeVal::RawArr { start, len } = rv {
            let raw = slice_u32(env.body, start, len);
            let Ok(val) = serde_json::from_slice::<Value>(raw) else {
                return Err(PlanExec::Fallback);
            };
            let canon = val.to_string();
            let (Ok(a_start), Ok(a_len)) = (
                u32::try_from(scratch.arr_buf.len()),
                u32::try_from(canon.len()),
            ) else {
                return Err(PlanExec::Fallback);
            };
            if a_start.checked_add(a_len).is_none() {
                return Err(PlanExec::Fallback);
            }
            scratch.arr_buf.extend_from_slice(canon.as_bytes());
            rv = RuntimeVal::JsonArr {
                start: a_start,
                len: a_len,
            };
        }
        scratch.out_vals.push(rv);
    }

    let new_body = if opts.replace_body && *message != SymVal::RawMessage {
        let msg_rv = eval_sym_val(*message, env, scratch);
        runtime_val_to_str_loc(msg_rv, scratch)
            .filter(|&loc| resolve_env_bytes(loc, env, scratch) != env.body)
    } else {
        None
    };

    let new_service = if incoming_service_empty {
        service_val
    } else {
        None
    };

    let trace_id = trace_id.and_then(|sv| {
        let rv = eval_sym_val(sv, env, scratch);
        runtime_val_to_str_loc(rv, scratch)
    });
    let span_id = span_id.and_then(|sv| {
        let rv = eval_sym_val(sv, env, scratch);
        runtime_val_to_str_loc(rv, scratch)
    });

    Ok(ReadyApply {
        timestamp_ms,
        status,
        service: new_service,
        trace_id,
        span_id,
        new_body,
    })
}

#[inline]
fn matches_last_init(cache: &LastInitFields, raw_fields: &[TapeField], tape_bytes: &[u8]) -> bool {
    let mut idx = 0usize;
    for f in raw_fields {
        if !f.active {
            continue;
        }
        let Some(&(off, len)) = cache.names.get(idx) else {
            return false;
        };
        let len_usize = usize::from(len);
        if f.key.len as usize != len_usize {
            return false;
        }
        if !eq_key_in_buf(
            tape_bytes,
            f.key.start as usize,
            &cache.sig,
            usize::from(off),
            len_usize,
        ) {
            return false;
        }
        idx += 1;
    }
    idx == cache.names.len()
}

fn build_last_init(
    raw_fields: &[TapeField],
    tape_bytes: &[u8],
    outputs: &[PlanOutput],
    key_slab: &[u8],
) -> Option<LastInitFields> {
    let mut names = Vec::new();
    let mut sig = Vec::new();
    let mut builtins = 0u8;
    for f in raw_fields {
        if !f.active {
            continue;
        }
        if names.len() >= MAX_CACHED_INIT_FIELDS {
            return None;
        }
        let k = f.key.as_slice(tape_bytes);
        if sig.len() + k.len() > MAX_CACHED_INIT_SIG_BYTES {
            return None;
        }
        let off = u16::try_from(sig.len()).ok()?;
        let len = u16::try_from(k.len()).ok()?;
        sig.extend_from_slice(k);
        names.push((off, len));
        builtins |= builtin_kind_for(k);
    }
    sig.extend_from_slice(&[0u8; 8]);
    let (any_collision, skip_bits) = compute_output_skip_bits(outputs, key_slab, &names, &sig, 0);
    Some(LastInitFields {
        names,
        sig,
        builtins,
        any_collision,
        skip_bits,
    })
}

#[inline]
const fn slab_sub(slab: ByteRange, off: u32, len: u32) -> ByteRange {
    ByteRange {
        start: slab.start.saturating_add(off),
        len,
    }
}

trait PushBytes {
    fn push_bytes_arena(&mut self, data: &[u8]) -> ByteRange;
}

impl PushBytes for EventTape {
    #[inline]
    fn push_bytes_arena(&mut self, data: &[u8]) -> ByteRange {
        self.push_bytes(data)
    }
}

impl PushBytes for TapeFieldBatch<'_> {
    #[inline]
    fn push_bytes_arena(&mut self, data: &[u8]) -> ByteRange {
        self.push_bytes(data)
    }
}

struct Phase2Ctx<'a> {
    input_kind: PlanInputKind,
    meta: TapeEvent,
    slab_range: ByteRange,
    key_slab: &'a [u8],
    const_slab: &'a str,
    outputs: &'a [PlanOutput],
    kv_spans: &'a [KvSpan],
    pos_spans: &'a [PosSpan],
    json_spans: &'a [JsonSpan],
    unescape_buf: &'a [u8],
    op_buf: &'a [u8],
    out_vals: &'a [RuntimeVal],
    arr_buf: &'a [u8],
    web_hits: &'a [Arc<[CachedField]>],
    prefix: usize,
    present_builtins: u8,
    can_skip_dyn_scan: bool,
    can_skip_output_scan: bool,
    skip_bits: &'a [u64],
}

#[allow(clippy::too_many_lines)]
fn emit_single_output(
    out_idx: usize,
    ctx: &Phase2Ctx<'_>,
    key_tmp: &mut Vec<u8>,
    batch: &mut TapeFieldBatch<'_>,
) {
    let out = ctx.outputs[out_idx];
    let rv = if out.computed_slot == u16::MAX {
        match out.val {
            SymVal::ConstStr { start, len, plain } => RuntimeVal::Str {
                loc: StrLoc::Const { start, len },
                plain,
            },
            SymVal::Span(span_idx) => match ctx.input_kind {
                PlanInputKind::Json => eval_json_span(ctx.json_spans[usize::from(span_idx)]),
                PlanInputKind::Kv { keeps_zeros } => {
                    let body = ctx.meta.body.as_slice(batch.bytes());
                    eval_kv_span(
                        ctx.kv_spans[usize::from(span_idx)],
                        body,
                        ctx.unescape_buf,
                        keeps_zeros,
                    )
                }
                PlanInputKind::Positional => eval_pos_span(ctx.pos_spans[usize::from(span_idx)]),
            },
            _ => RuntimeVal::Missing,
        }
    } else {
        ctx.out_vals[usize::from(out.computed_slot)]
    };

    if out.is_dynamic_obj {
        if let RuntimeVal::WebHit(slot) = rv {
            let prefix_bytes = slice_u32(ctx.key_slab, out.key_off, out.key_len);
            let hit: &[CachedField] = &ctx.web_hits[usize::from(slot)];
            key_tmp.clear();
            key_tmp.extend_from_slice(prefix_bytes);
            let prefix_len = key_tmp.len();
            for f in hit {
                key_tmp.truncate(prefix_len);
                if !f.sub_path.is_empty() {
                    key_tmp.push(b'.');
                    key_tmp.extend_from_slice(f.sub_path.as_bytes());
                }
                let check_all = out.check_all || f.dotted;
                let skip = if ctx.can_skip_dyn_scan && !check_all {
                    (ctx.present_builtins & builtin_kind_for(key_tmp)) != 0
                } else {
                    let limit = if check_all { usize::MAX } else { ctx.prefix };
                    batch.has_field_in(limit, key_tmp)
                };
                if skip {
                    continue;
                }
                let fval = match &f.val {
                    CachedScalar::Str(s) => FieldValue::Str(batch.push_bytes(s.as_bytes())),
                    CachedScalar::Int(i) => FieldValue::Int(*i),
                    CachedScalar::Float(x) => FieldValue::Float(*x),
                    CachedScalar::Bool(b) => FieldValue::Bool(*b),
                };
                let flags = plain_flags(out.plain_key && f.plain_key, f.plain_val);
                let _ = batch.push_new_plain(key_tmp, fval, flags);
            }
        }
        return;
    }

    if matches!(
        rv,
        RuntimeVal::Missing | RuntimeVal::WebHit(_) | RuntimeVal::RawArr { .. }
    ) {
        return;
    }

    let skip = if ctx.can_skip_output_scan && !out.check_all {
        (ctx.present_builtins & out.builtin_kind) != 0
            || (!ctx.skip_bits.is_empty()
                && ((ctx.skip_bits[out_idx >> 6] >> (out_idx & 63)) & 1) != 0)
    } else {
        let key_bytes = slice_u32(ctx.key_slab, out.key_off, out.key_len);
        let limit = if out.check_all {
            usize::MAX
        } else {
            ctx.prefix
        };
        batch.has_field_in(limit, key_bytes)
    };
    if skip {
        return;
    }

    let (field_val, plain_val) = match rv {
        RuntimeVal::Bool(b) => (FieldValue::Bool(b), true),
        RuntimeVal::Int(i) => (FieldValue::Int(i), true),
        RuntimeVal::Float(f) => (FieldValue::Float(f), true),
        RuntimeVal::Str { loc, plain } => {
            let r = str_loc_to_range(
                loc,
                ctx.meta.body,
                ctx.meta.service,
                ctx.unescape_buf,
                ctx.op_buf,
                ctx.const_slab,
                batch,
            );
            (FieldValue::Str(r), plain)
        }
        RuntimeVal::JsonArr { start, len } => {
            let slice = slice_u32(ctx.arr_buf, start, len);
            (FieldValue::Json(batch.push_bytes(slice)), false)
        }
        RuntimeVal::Missing | RuntimeVal::WebHit(_) | RuntimeVal::RawArr { .. } => return,
    };

    let key_range = slab_sub(ctx.slab_range, out.key_off, out.key_len);
    let flags = plain_flags(out.plain_key, plain_val);
    let _ = batch.push_range_plain(key_range, field_val, flags);
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(super) fn apply_phase2_to_tape(
    branch: &mut BranchPlan,
    input_kind: PlanInputKind,
    type_id_plain: bool,
    ready: &ReadyApply,
    meta: TapeEvent,
    scratch: &mut PlanScratch,
    tape: &mut EventTape,
    event: usize,
) {
    let (init_matched, no_active_initial, init_builtins, any_collision) = {
        let raw_fields = tape.raw_fields(event);
        if raw_fields.is_empty() {
            (true, true, 0u8, false)
        } else {
            let tape_bytes = tape.bytes();
            let hit = branch
                .last_init
                .as_ref()
                .is_some_and(|c| matches_last_init(c, raw_fields, tape_bytes));
            let cached = if hit {
                branch.last_init.as_ref()
            } else if let Some(built) =
                build_last_init(raw_fields, tape_bytes, &branch.outputs, &branch.key_slab)
            {
                Some(&*branch.last_init.insert(built))
            } else {
                None
            };
            match cached {
                Some(c) => (true, c.names.is_empty(), c.builtins, c.any_collision),
                None => (false, false, 0, false),
            }
        }
    };

    // Copy the key slab (builtin names + `type_id` + output names + const values) at most once per tape batch.
    let stamp = tape.batch_stamp();
    let slab_range = match branch.last_slab {
        Some((tid, tape_gen, r))
            if tid == stamp.0
                && tape_gen == stamp.1
                && (r.start as usize).saturating_add(r.len as usize) <= tape.bytes().len() =>
        {
            r
        }
        _ => {
            let r = tape.push_bytes(&branch.key_slab);
            if r.len as usize != branch.key_slab.len() {
                return;
            }
            branch.last_slab = Some((stamp.0, stamp.1, r));
            r
        }
    };

    if branch.template_slab_start != Some(slab_range.start) {
        for chunk in &mut branch.emit_chunks {
            if let EmitChunk::StaticBlock(blk) = chunk {
                let blk = blk.as_mut();
                for (f, &key_off) in blk.template_fields.iter_mut().zip(&blk.key_offs) {
                    f.key.start = slab_range.start.saturating_add(key_off);
                }
                for &(slot, val_off, val_len) in &blk.const_vals {
                    let r = if val_len == 0 {
                        ByteRange::EMPTY
                    } else {
                        slab_sub(slab_range, val_off, val_len)
                    };
                    blk.template_fields[usize::from(slot)].value = FieldValue::Str(r);
                }
            }
        }
        branch.template_slab_start = Some(slab_range.start);
    }

    let PlanScratch {
        kv_spans,
        pos_spans,
        json_spans,
        json_all_plain,
        unescape_buf,
        op_buf,
        out_vals,
        arr_buf,
        web_hits,
        tags_out,
        key_tmp,
        slow_spans,
        ..
    } = scratch;
    let json_all_plain = *json_all_plain;

    if let Some(body_loc) = ready.new_body {
        let range = str_loc_to_range(
            body_loc,
            meta.body,
            meta.service,
            unescape_buf,
            op_buf,
            &branch.const_slab,
            tape,
        );
        if let Some(ev) = tape.event_mut(event) {
            ev.body = range;
        }
    }
    if let Some(svc_loc) = ready.service {
        let range = str_loc_to_range(
            svc_loc,
            meta.body,
            meta.service,
            unescape_buf,
            op_buf,
            &branch.const_slab,
            tape,
        );
        if let Some(ev) = tape.event_mut(event) {
            ev.service = range;
        }
    }
    if let Some(ev) = tape.event_mut(event) {
        if let Some(time) = ready.timestamp_ms.filter(|time| *time > 0) {
            ev.timestamp_ns = epoch_to_unix_ns(time);
        }
        if let Some((_, sev)) = ready.status {
            ev.severity = sev;
        }
    }

    let type_val_range = slab_sub(slab_range, SLAB_TYPE_ID_OFF, branch.type_id_len);
    let log_type_flags = plain_flags(true, type_id_plain);
    let log_type_pushed_before_batch = !(init_matched && (init_builtins & BUILTIN_LOG_TYPE) == 0);
    if log_type_pushed_before_batch {
        let _ = tape.set_field_plain(
            event,
            b"hallow.log_type",
            FieldValue::Str(type_val_range),
            log_type_flags,
        );
    }

    let dyn_fields: usize = web_hits.iter().map(|h| h.len()).sum();
    let max_new = 4 + tags_out.len() + branch.outputs.len() + dyn_fields;
    let Some(mut batch) = tape.begin_field_batch(event, max_new) else {
        return;
    };

    if !log_type_pushed_before_batch {
        let _ = batch.push_range_plain(
            slab_sub(slab_range, SLAB_LOG_TYPE_KEY.0, SLAB_LOG_TYPE_KEY.1),
            FieldValue::Str(type_val_range),
            log_type_flags,
        );
    }
    let mut present_builtins = init_builtins | BUILTIN_LOG_TYPE;

    if let Some((status_word, _)) = ready.status {
        let absent = if init_matched {
            (init_builtins & BUILTIN_STATUS) == 0
        } else {
            !batch.has_field_in(usize::MAX, b"status")
        };
        if absent {
            let r = batch.push_bytes(status_word.as_bytes());
            let _ = batch.push_range_plain(
                slab_sub(slab_range, SLAB_STATUS_KEY.0, SLAB_STATUS_KEY.1),
                FieldValue::Str(r),
                PLAIN_KEY | PLAIN_VAL,
            );
        }
        present_builtins |= BUILTIN_STATUS;
    }
    for (name, slab_key, bit, loc) in [
        (
            b"trace_id".as_slice(),
            SLAB_TRACE_ID_KEY,
            BUILTIN_TRACE_ID,
            ready.trace_id,
        ),
        (
            b"span_id".as_slice(),
            SLAB_SPAN_ID_KEY,
            BUILTIN_SPAN_ID,
            ready.span_id,
        ),
    ] {
        if let Some(loc) = loc {
            let absent = if init_matched {
                (init_builtins & bit) == 0
            } else {
                !batch.has_field_in(usize::MAX, name)
            };
            if absent {
                let r = str_loc_to_range(
                    loc,
                    meta.body,
                    meta.service,
                    unescape_buf,
                    op_buf,
                    &branch.const_slab,
                    &mut batch,
                );
                let _ = batch.push_range_plain(
                    slab_sub(slab_range, slab_key.0, slab_key.1),
                    FieldValue::Str(r),
                    PLAIN_KEY,
                );
            }
            present_builtins |= bit;
        }
    }

    let has_tags = !tags_out.is_empty();
    for tag in &*tags_out {
        let name = slice_u32(op_buf, tag.name_start, tag.name_len);
        let val = slice_u32(op_buf, tag.val_start, tag.val_len);
        if !name.is_empty() && !batch.has_field_in(usize::MAX, name) {
            let r = batch.push_bytes(val);
            let _ = batch.push_new_plain(
                name,
                FieldValue::Str(r),
                plain_flags(tag.plain_key, tag.plain_val),
            );
        }
    }

    if branch.outputs.is_empty() {
        return;
    }

    let prefix = batch.cur_len();
    let can_skip_output_scan = init_matched && !has_tags;
    let skip_bits: &[u64] = if any_collision {
        branch
            .last_init
            .as_ref()
            .map_or(&[], |c| c.skip_bits.as_slice())
    } else {
        &[]
    };
    let can_block_copy = can_skip_output_scan && !any_collision;
    let ctx = Phase2Ctx {
        input_kind,
        meta,
        slab_range,
        key_slab: &branch.key_slab,
        const_slab: &branch.const_slab,
        outputs: &branch.outputs,
        kv_spans,
        pos_spans,
        json_spans,
        unescape_buf,
        op_buf,
        out_vals,
        arr_buf,
        web_hits,
        prefix,
        present_builtins,
        can_skip_dyn_scan: no_active_initial && !has_tags,
        can_skip_output_scan,
        skip_bits,
    };

    for chunk in &branch.emit_chunks {
        match chunk {
            EmitChunk::StaticBlock(blk) => {
                let blk = blk.as_ref();
                if can_block_copy
                    && let Some(dst_start) =
                        batch.extend_template_start(&blk.template_fields, &blk.template_plain)
                {
                    slow_spans.clear();
                    {
                        let (tape_bytes, fields, plain) =
                            batch.split_for_fill(dst_start, blk.template_fields.len());
                        if !blk.runs.json_str.is_empty() {
                            if json_all_plain {
                                for &(slot, span_idx) in &blk.runs.json_str {
                                    let sp = json_spans[usize::from(span_idx)];
                                    fields[usize::from(slot)].value = FieldValue::Str(
                                        body_subrange(meta.body, sp.val_start, sp.val_len),
                                    );
                                }
                            } else {
                                for &(slot, span_idx) in &blk.runs.json_str {
                                    let sp = json_spans[usize::from(span_idx)];
                                    let si = usize::from(slot);
                                    if sp.in_unescape {
                                        slow_spans.push((dst_start + si, span_idx));
                                    } else {
                                        fields[si].value = FieldValue::Str(body_subrange(
                                            meta.body,
                                            sp.val_start,
                                            sp.val_len,
                                        ));
                                        if !sp.plain_val {
                                            plain[si] &= !PLAIN_VAL;
                                        }
                                    }
                                }
                            }
                        }
                        for &(slot, span_idx) in &blk.runs.json_int {
                            fields[usize::from(slot)].value =
                                FieldValue::Int(json_spans[usize::from(span_idx)].int_val);
                        }
                        for &(slot, span_idx) in &blk.runs.json_float {
                            fields[usize::from(slot)].value =
                                FieldValue::Float(json_spans[usize::from(span_idx)].float_val);
                        }
                        for &(slot, span_idx) in &blk.runs.json_bool {
                            if let JsonKind::Bool(b) = json_spans[usize::from(span_idx)].kind {
                                fields[usize::from(slot)].value = FieldValue::Bool(b);
                            }
                        }
                        if !blk.runs.kv_span.is_empty() {
                            let keeps_zeros =
                                matches!(input_kind, PlanInputKind::Kv { keeps_zeros: true });
                            let body_base = meta.body.start as usize;
                            for &(slot, span_idx) in &blk.runs.kv_span {
                                let sp = kv_spans[usize::from(span_idx)];
                                let si = usize::from(slot);
                                if sp.in_unescape {
                                    slow_spans.push((dst_start + si, span_idx));
                                    continue;
                                }
                                if sp.quoted {
                                    fields[si].value = FieldValue::Str(body_subrange(
                                        meta.body,
                                        sp.val_start,
                                        sp.val_len,
                                    ));
                                    if !sp.plain_val {
                                        plain[si] &= !PLAIN_VAL;
                                    }
                                } else {
                                    let s = body_base + sp.val_start as usize;
                                    let len = sp.val_len as usize;
                                    match parse_kv_unquoted_scalar(tape_bytes, s, len, keeps_zeros)
                                    {
                                        KvParsedVal::Str => {
                                            fields[si].value = FieldValue::Str(body_subrange(
                                                meta.body,
                                                sp.val_start,
                                                sp.val_len,
                                            ));
                                            if !sp.plain_val {
                                                plain[si] &= !PLAIN_VAL;
                                            }
                                        }
                                        KvParsedVal::Int(i) => {
                                            fields[si].value = FieldValue::Int(i);
                                        }
                                        KvParsedVal::Float(f) => {
                                            fields[si].value = FieldValue::Float(f);
                                        }
                                        KvParsedVal::Bool(b) => {
                                            fields[si].value = FieldValue::Bool(b);
                                        }
                                    }
                                }
                            }
                        }
                        for &(slot, span_idx) in &blk.runs.pos_str {
                            let sp = pos_spans[usize::from(span_idx)];
                            let si = usize::from(slot);
                            fields[si].value =
                                FieldValue::Str(body_subrange(meta.body, sp.start, sp.len));
                            if !sp.plain_val {
                                plain[si] &= !PLAIN_VAL;
                            }
                        }
                        for &(slot, span_idx) in &blk.runs.pos_int {
                            if let PosVal::Int(i) = pos_spans[usize::from(span_idx)].val {
                                fields[usize::from(slot)].value = FieldValue::Int(i);
                            }
                        }
                        for &(slot, span_idx) in &blk.runs.pos_other {
                            let sp = pos_spans[usize::from(span_idx)];
                            let si = usize::from(slot);
                            match sp.val {
                                PosVal::Str | PosVal::QueryString => {
                                    fields[si].value =
                                        FieldValue::Str(body_subrange(meta.body, sp.start, sp.len));
                                    if !sp.plain_val {
                                        plain[si] &= !PLAIN_VAL;
                                    }
                                }
                                PosVal::UnescapedStr => {
                                    slow_spans.push((dst_start + si, span_idx));
                                }
                                PosVal::Int(i) => fields[si].value = FieldValue::Int(i),
                                PosVal::Float(f) => fields[si].value = FieldValue::Float(f),
                                PosVal::Bool(b) => fields[si].value = FieldValue::Bool(b),
                            }
                        }
                    }
                    if !slow_spans.is_empty() {
                        for &(abs_idx, span_idx) in &*slow_spans {
                            let (u_start, u_len, val_plain) = match input_kind {
                                PlanInputKind::Json => {
                                    let sp = json_spans[usize::from(span_idx)];
                                    (sp.val_start, sp.val_len, sp.plain_val)
                                }
                                PlanInputKind::Kv { .. } => {
                                    let sp = kv_spans[usize::from(span_idx)];
                                    (sp.val_start, sp.val_len, sp.plain_val)
                                }
                                PlanInputKind::Positional => {
                                    let sp = pos_spans[usize::from(span_idx)];
                                    (sp.start, sp.len, sp.plain_val)
                                }
                            };
                            let r = batch.push_bytes(slice_u32(unescape_buf, u_start, u_len));
                            let key_plain = blk.template_plain[abs_idx - dst_start] & PLAIN_KEY;
                            batch.set_slot(
                                abs_idx,
                                FieldValue::Str(r),
                                key_plain | (u8::from(val_plain) * PLAIN_VAL),
                            );
                        }
                    }
                    for &(slot, comp_idx) in &blk.runs.computed {
                        let rv = out_vals[usize::from(comp_idx)];
                        let abs_idx = dst_start + usize::from(slot);
                        let key_plain = blk.template_plain[usize::from(slot)] & PLAIN_KEY;
                        match rv {
                            RuntimeVal::Bool(b) => {
                                batch.set_slot(abs_idx, FieldValue::Bool(b), key_plain | PLAIN_VAL);
                            }
                            RuntimeVal::Int(i) => {
                                batch.set_slot(abs_idx, FieldValue::Int(i), key_plain | PLAIN_VAL);
                            }
                            RuntimeVal::Float(f) => {
                                batch.set_slot(
                                    abs_idx,
                                    FieldValue::Float(f),
                                    key_plain | PLAIN_VAL,
                                );
                            }
                            RuntimeVal::Str {
                                loc,
                                plain: val_plain,
                            } => {
                                let r = str_loc_to_range(
                                    loc,
                                    meta.body,
                                    meta.service,
                                    unescape_buf,
                                    op_buf,
                                    &branch.const_slab,
                                    &mut batch,
                                );
                                batch.set_slot(
                                    abs_idx,
                                    FieldValue::Str(r),
                                    key_plain | (u8::from(val_plain) * PLAIN_VAL),
                                );
                            }
                            RuntimeVal::JsonArr { start, len } => {
                                let r = batch.push_bytes(slice_u32(arr_buf, start, len));
                                batch.set_slot(abs_idx, FieldValue::Json(r), key_plain);
                            }
                            RuntimeVal::Missing
                            | RuntimeVal::WebHit(_)
                            | RuntimeVal::RawArr { .. } => {
                                batch.deactivate_slot(abs_idx);
                            }
                        }
                    }
                } else {
                    let start_idx = usize::from(blk.out_start);
                    for out_idx in start_idx..start_idx + blk.template_fields.len() {
                        emit_single_output(out_idx, &ctx, key_tmp, &mut batch);
                    }
                }
            }
            EmitChunk::Single(out_idx) => {
                emit_single_output(usize::from(*out_idx), &ctx, key_tmp, &mut batch);
            }
        }
    }
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn str_loc_to_range(
    loc: StrLoc,
    body: ByteRange,
    service: ByteRange,
    unescape_buf: &[u8],
    op_buf: &[u8],
    const_slab: &str,
    arena: &mut impl PushBytes,
) -> ByteRange {
    match loc {
        StrLoc::Body { start, len } => body_subrange(body, start, len),
        StrLoc::Service => service,
        StrLoc::Unescape { start, len } => {
            arena.push_bytes_arena(slice_u32(unescape_buf, start, len))
        }
        StrLoc::OpBuf { start, len } => arena.push_bytes_arena(slice_u32(op_buf, start, len)),
        StrLoc::Const { start, len } => {
            let s = start as usize;
            let e = s + len as usize;
            arena.push_bytes_arena(const_slab.as_bytes().get(s..e).unwrap_or(b""))
        }
        StrLoc::Static(s) => arena.push_bytes_arena(s.as_bytes()),
    }
}
