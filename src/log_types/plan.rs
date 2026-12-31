//! Per-layout compiled plans and routing caches for key-value, JSON, and positional log types.
//!
//! Holds core plan types, cache state, and the tape and direct entry points used by log detection.

mod direct;
mod json;
mod kv;
mod layout;
mod run;
mod symbols;
mod values;

#[cfg(test)]
mod tests;

use super::detect::{Detector, MAX_HITS};
use super::grok::{CompiledGrokParser, KvRuleInfo, PosMatchOutcome};
use super::kind::LogType;
use super::steps::CompiledLogType;
use crate::byte_marks::{ByteMarks, is_plain_ascii_no_bs};
use crate::logs::{hash_bytes, mix64};
use crate::pii::{PiiCache, PiiFirewall, SkipFieldsMode};
use crate::tape::{ByteRange, EventTape, TapeEvent};
use direct::DirectEmitSlot;
use json::{
    JsonExpect, JsonPrep, PredWalkResult, prep_json_marks, scan_json_slow, seg_bytes,
    try_json_pred_walk, walk_json_marks_hash,
};
use kv::{
    KvExpect, KvFastResult, KvPrep, earlier_kv_rule_may_match, kv_hash_from_spans, prep_kv_masks,
    scan_kv_from_masks, scan_kv_slow,
};
use layout::{DirectLayoutCache, DirectLayoutHit, LayoutLearnCtx, encode_exec_opts};
use memchr::memmem;
use run::{LastInitFields, apply_phase2_to_tape, eval_branch_phase1};
use std::collections::{HashMap, VecDeque};
use symbols::{
    EmitChunk, PlanOp, PlanOutput, PlanQuery, SingleValGuardCache, SymVal, build_plan,
    select_or_compile_branch, verify_layout,
};
use values::{PlanScratch, StrLoc, ValueCaches, is_plain_json_bytes};

const MAX_PLANS: usize = 1024;
const MAX_ROUTES: usize = 1024;
const MAX_KV_TYPES: usize = 8;
const MAX_LAST_PLANS: usize = 16;
const PRED_TABLE_SIZE: usize = 64;
const PRED_TABLE_MASK: usize = PRED_TABLE_SIZE - 1;
const VAL_KEY_MAX: usize = 32;
const MAX_BRANCHES_PER_PLAN: usize = 8;
const MAX_PLAN_SPANS: usize = 2048;
const MAX_PLAN_SLAB_BYTES: usize = 128 * 1024;
const MAX_WIRE_SLAB_BYTES: usize = 128 * 1024;
const MAX_SCRATCH_BYTES: usize = 64 * 1024;
const STATUS_CACHE_SIZE: usize = 64;
const DATE_CACHE_SIZE: usize = 16;
const WEB_CACHE_SIZE: usize = 64;
const MAX_CACHED_VAL_LEN: usize = 256;
const BUILTIN_LOG_TYPE: u8 = 1 << 0;
const BUILTIN_STATUS: u8 = 1 << 1;
const BUILTIN_TRACE_ID: u8 = 1 << 2;
const BUILTIN_SPAN_ID: u8 = 1 << 3;
const MAX_CACHED_INIT_FIELDS: usize = 32;
const MAX_CACHED_INIT_SIG_BYTES: usize = 512;
const SLAB_BUILTIN_PREFIX: &[u8] = b"hallow.log_typestatustrace_idspan_id";
const SLAB_LOG_TYPE_KEY: (u32, u32) = (0, 15);
const SLAB_STATUS_KEY: (u32, u32) = (15, 6);
const SLAB_TRACE_ID_KEY: (u32, u32) = (21, 8);
const SLAB_SPAN_ID_KEY: (u32, u32) = (29, 7);
const SLAB_TYPE_ID_OFF: u32 = 36;

/// Outcome of trying to run a compiled plan for one log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PlanExec {
    /// Plan applied all updates and fields straight to the tape.
    Applied,
    /// Plan determined this log does not match the type's requirements.
    NotMatched,
    /// Layout or step is not plannable; fall back to the reference tree path.
    Fallback,
}

/// Matching constraints for the caller's entry point in `apply_to_tape`.
#[derive(Debug, Clone, Copy)]
#[allow(clippy::struct_excessive_bools)]
pub(super) struct ExecOpts {
    /// `named` hint path: accept parsed JSON objects even when `matched == false`.
    pub(super) allow_unmatched_json: bool,
    /// `written_by` / `of_service` path: require structural grok or specific changes.
    pub(super) require_specific: bool,
    /// `try_recent` / route path: require structural grok, extracted fields, or `json_hint`.
    pub(super) require_recent_form: bool,
    /// Replace event body if `message` changed.
    pub(super) replace_body: bool,
}

/// Destination field format supported by direct type-output emission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DirectFormMode {
    None,
    Json,
    Splunk {
        skip_source: bool,
        skip_sourcetype: bool,
    },
    SplunkHost,
}

/// PII firewall context passed while writing plan fields directly into output.
pub(crate) struct DirectPii<'a> {
    pub(crate) fw: &'a PiiFirewall,
    pub(crate) cache: &'a mut PiiCache,
    pub(crate) body_windows_ready: bool,
    pub(crate) only_builtin: bool,
    pub(crate) skip_mode: SkipFieldsMode,
}

/// Metadata resolved from phase 1 before writing directly into destination buffers.
pub(crate) struct DirectLogMeta {
    pub(crate) timestamp_ms: Option<i64>,
    pub(crate) status: Option<(&'static str, u8)>,
    pub(crate) service_override: Option<Vec<u8>>,
    pub(crate) has_splunk_special: bool,
    pub(crate) est_fields_bytes: usize,
    pub(crate) no_email_marks: Option<bool>,
    pub(crate) body_plain_ascii: Option<bool>,
}

/// Compiled straight-line execution plan for one guard outcome of a `(type, layout)`.
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
struct BranchPlan {
    guards: Vec<(PlanQuery, bool)>,
    guard_cache: SingleValGuardCache,
    ops: Vec<PlanOp>,
    /// Builtin names + `type_id` + all output field names + constant output values concatenated
    /// into one slab (copied to `EventTape` at most once per tape batch).
    key_slab: Vec<u8>,
    /// Length of `type_id` stored at `SLAB_TYPE_ID_OFF` inside `key_slab`.
    type_id_len: u32,
    /// Cached `(tape_id, tape_generation, slab_range)` for zero-copy reuse across events in one batch.
    last_slab: Option<(u64, u64, ByteRange)>,
    /// `slab_range.start` that all `StaticBlock` templates are currently rebased to.
    template_slab_start: Option<u32>,
    /// Constant strings referenced by `SymVal::ConstStr` and ops.
    const_slab: String,
    outputs: Vec<PlanOutput>,
    /// Indices into `outputs` evaluated in phase 1 into `scratch.out_vals`.
    computed_outputs: Vec<u16>,
    /// Output emission schedule preserving exact `BTreeMap` DFS order.
    emit_chunks: Vec<EmitChunk>,
    /// Last non-empty incoming field-name list seen by this branch.
    last_init: Option<LastInitFields>,
    /// Lazily prepared direct-output wire slab and collision cache.
    direct: DirectEmitSlot,
    message: SymVal,
    trace_id: Option<SymVal>,
    span_id: Option<SymVal>,
    /// Initial `service` symbol when no `Service` op runs (e.g. top-level JSON `"service"`).
    init_service_sym: Option<SymVal>,
    /// Static `ExecTrack` components guaranteed before runtime ops run.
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
enum BranchOutcome {
    Plan(Box<BranchPlan>),
    Fallback {
        guards: Vec<(PlanQuery, bool)>,
        guard_cache: SingleValGuardCache,
        const_slab: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PlanInputKind {
    Kv { keeps_zeros: bool },
    Json,
    Positional,
}

#[derive(Clone, Copy)]
enum ScanMode<'a> {
    Json,
    Kv(KvRuleInfo<'a>),
    Positional {
        parser: &'a CompiledGrokParser,
        rule_idx: u16,
        present_mask: u64,
        is_catch_all: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RouteKind {
    Json,
    Kv,
    Positional,
}

#[derive(Debug, Clone)]
enum PlanExpect {
    Kv(KvExpect),
    Json(JsonExpect),
    Positional { rule_idx: u16, present_mask: u64 },
}

/// Compiled plan for one `(type_idx, layout_hash)` with full key verification data and branches.
#[derive(Debug, Clone)]
struct CompiledPlan {
    input_kind: PlanInputKind,
    layout_hash: u64,
    /// Concatenated layout signature bytes for full verification on hash hit.
    layout_sig: Vec<u8>,
    /// Padded key expectation used to skip hashing, lookup, and `verify_layout` on predicted hit.
    expect: PlanExpect,
    span_count: u16,
    type_id_plain: bool,
    branches: Vec<BranchOutcome>,
}

#[derive(Debug, Clone)]
enum PlanEntry {
    Compiled(CompiledPlan),
    Fallback,
}

#[derive(Debug, Clone, Copy)]
enum PlanSlot {
    Compiled(usize),
    Fallback,
}

/// Candidate remembered for skipping `log_shape_id` on a known `(service, layout_hash)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RouteCandidate {
    type_idx: usize,
    marker_id: usize,
    /// Non-key distinguishing texts required alongside `marker_id`.
    extra_texts: [u32; MAX_HITS],
    extra_len: u8,
    /// True for JSON routes when `marker_id` is a quoted unescaped key guaranteed by the layout.
    marker_guaranteed: bool,
}

#[derive(Debug, Clone)]
struct RouteBucket {
    service: Vec<u8>,
    candidates: Vec<RouteCandidate>,
}

#[derive(Debug, Clone)]
struct PredictedRoute {
    service: Vec<u8>,
    cand: RouteCandidate,
    plan_id: usize,
}

#[derive(Debug, Clone)]
struct SigPredRoute {
    sig: u64,
    service: Vec<u8>,
    cand: RouteCandidate,
    plan_id: usize,
}

#[derive(Debug, Clone, Copy)]
struct SigPredPlan {
    type_idx: usize,
    sig: u64,
    plan_id: usize,
}

/// Bounded per-worker cache of compiled layout plans and fast layout routes.
#[derive(Debug, Default)]
pub(super) struct PlanCache {
    entries: HashMap<(usize, u64), PlanSlot>,
    order: VecDeque<(usize, u64)>,
    plans: Vec<Option<CompiledPlan>>,
    free_plans: Vec<usize>,
    routes: HashMap<u64, RouteBucket>,
    route_order: VecDeque<u64>,
    kv_types: Vec<(usize, usize)>,
    pos_types: Vec<(usize, usize)>,
    last_plan_for_type: Vec<(usize, usize)>,
    /// Direct-mapped 64-slot tables predicting the plan from a cheap structural signature.
    json_pred_routes: Vec<Option<SigPredRoute>>,
    kv_pred_routes: Vec<Option<SigPredRoute>>,
    sig_pred_plans: Vec<Option<SigPredPlan>>,
    last_kv_route: Option<PredictedRoute>,
    last_json_route: Option<PredictedRoute>,
    last_pos_route: Option<PredictedRoute>,
    layouts: DirectLayoutCache,
    scratch: PlanScratch,
    caches: ValueCaches,
    #[cfg(test)]
    pub(super) disabled: bool,
    #[cfg(test)]
    pub(super) plan_hits: u64,
    #[cfg(test)]
    pub(super) pred_hits: u64,
    #[cfg(test)]
    pub(super) layout_hits: u64,
}

/// One log's phase-1 execution result (no borrow of `EventTape`), ready for phase-2 tape writes.
#[derive(Debug, Default, Clone, Copy)]
struct ReadyApply {
    timestamp_ms: Option<i64>,
    status: Option<(&'static str, u8)>,
    service: Option<StrLoc>,
    trace_id: Option<StrLoc>,
    span_id: Option<StrLoc>,
    new_body: Option<StrLoc>,
}

/// Completed phase-1 plan evaluation awaiting phase-2 writes to `EventTape`.
#[derive(Debug, Clone, Copy)]
struct ReadyPlan {
    plan_id: usize,
    branch_idx: usize,
    type_id_plain: bool,
    #[cfg(test)]
    need_verify: bool,
}

#[derive(Debug, Clone, Copy)]
enum DirectRouteUpdate {
    Json {
        sig: Option<u64>,
        cand: RouteCandidate,
    },
    Kv {
        update_sig: bool,
        sig: Option<u64>,
        cand: RouteCandidate,
        rotate_idx: usize,
    },
    Pos {
        cand: RouteCandidate,
        rotate_idx: Option<usize>,
    },
}

#[derive(Debug, Clone, Copy)]
struct RegisterRouteSpec {
    marker_id: usize,
    texts: [u32; MAX_HITS],
    texts_len: u8,
    route_kind: RouteKind,
}

/// Execution target for direct zero-tape emission: either a whole-layout template or a plan.
#[derive(Debug, Clone, Copy)]
enum DirectExecKind {
    Plan(ReadyPlan),
    Layout(DirectLayoutHit),
}

/// Completed phase-1 evaluation for direct (zero-tape) emission into destination output.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DirectReadyPlan {
    pub(super) type_idx: usize,
    exec: DirectExecKind,
    struct_sig: Option<u64>,
    update_sig_plan: bool,
    learn_ctx: LayoutLearnCtx,
}

/// Result of direct route prediction on raw bytes.
pub(super) enum DirectRouteOutcome {
    Hit(DirectReadyPlan),
    Miss,
    /// Body is not plain ASCII (or contains escapes); caller falls back to the tape path.
    Fallback,
}

#[inline]
fn pos_layout_hash(rule_idx: u16, present_mask: u64) -> u64 {
    mix64(0x9999_AAAA_BBBB_CCCCu64 ^ (u64::from(rule_idx) << 48) ^ present_mask)
}

#[inline]
pub(super) fn first_non_ws_is_brace(body: &[u8]) -> Option<bool> {
    for &b in body {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            continue;
        }
        if !b.is_ascii() {
            return None;
        }
        return Some(b == b'{');
    }
    Some(false)
}

#[inline]
fn get_body_text<'a>(body: &'a [u8], cache: &mut Option<&'a str>) -> Option<&'a str> {
    if let Some(t) = *cache {
        return Some(t);
    }
    let t = std::str::from_utf8(body).ok()?;
    *cache = Some(t);
    Some(t)
}

#[inline]
fn pred_slot(sig: u64) -> usize {
    usize::try_from(sig & (PRED_TABLE_MASK as u64)).unwrap_or(0)
}

#[inline]
fn sig_plan_slot(type_idx: usize, sig: u64) -> usize {
    pred_slot(mix64(sig ^ (type_idx as u64)))
}

fn set_predicted_route(
    slot: &mut Option<PredictedRoute>,
    service: &[u8],
    cand: RouteCandidate,
    plan_id: usize,
) {
    if service.len() > MAX_CACHED_VAL_LEN {
        return;
    }
    if let Some(pred) = slot {
        pred.service.clear();
        pred.service.extend_from_slice(service);
        pred.cand = cand;
        pred.plan_id = plan_id;
    } else {
        *slot = Some(PredictedRoute {
            service: service.to_vec(),
            cand,
            plan_id,
        });
    }
}

fn set_sig_route(
    last: &mut Option<PredictedRoute>,
    table: &mut Vec<Option<SigPredRoute>>,
    sig: Option<u64>,
    service: &[u8],
    cand: RouteCandidate,
    plan_id: usize,
) {
    if service.len() > MAX_CACHED_VAL_LEN {
        return;
    }
    set_predicted_route(last, service, cand, plan_id);
    if let Some(sig) = sig {
        if table.is_empty() {
            *table = vec![None; PRED_TABLE_SIZE];
        }
        let slot = &mut table[pred_slot(sig)];
        if let Some(existing) = slot {
            existing.sig = sig;
            existing.service.clear();
            existing.service.extend_from_slice(service);
            existing.cand = cand;
            existing.plan_id = plan_id;
        } else {
            *slot = Some(SigPredRoute {
                sig,
                service: service.to_vec(),
                cand,
                plan_id,
            });
        }
    }
}

#[inline]
const fn route_kind_of(mode: ScanMode<'_>) -> RouteKind {
    match mode {
        ScanMode::Json => RouteKind::Json,
        ScanMode::Kv(_) => RouteKind::Kv,
        ScanMode::Positional { .. } => RouteKind::Positional,
    }
}

impl PlanCache {
    /// Fast path before `log_shape_id`: if `(service, layout)` was validated before and its
    /// distinguishing texts are present, scan once and apply the compiled plan directly to `tape`.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn try_apply_route(
        &mut self,
        types: &[LogType],
        detector: &Detector,
        replace_body: bool,
        meta: TapeEvent,
        received_ms: i64,
        tape: &mut EventTape,
        event: usize,
    ) -> Option<usize> {
        let dp = {
            let body = tape.slice(meta.body);
            let service = tape.slice(meta.service);
            match self.phase1_route(
                types,
                detector,
                replace_body,
                body,
                None,
                service,
                false,
                received_ms,
            ) {
                DirectRouteOutcome::Hit(dp) => dp,
                DirectRouteOutcome::Miss | DirectRouteOutcome::Fallback => return None,
            }
        };
        let DirectExecKind::Plan(rp) = dp.exec else {
            return None;
        };
        self.finish_plan_phase2(&rp, meta, tape, event);
        let _ = self.apply_plan_updates(
            &dp,
            rp.plan_id,
            &types[dp.type_idx],
            None,
            tape.slice(meta.service),
            tape.slice(meta.body),
        );
        Some(dp.type_idx)
    }

    /// Direct (zero-tape) variant of [`Self::try_apply_route`] for plain bodies.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn try_eval_route_direct(
        &mut self,
        types: &[LogType],
        detector: &Detector,
        body: &[u8],
        body_marks: Option<(&ByteMarks, usize)>,
        service: &[u8],
        received_ms: i64,
    ) -> DirectRouteOutcome {
        self.phase1_route(
            types,
            detector,
            false,
            body,
            body_marks,
            service,
            true,
            received_ms,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn phase1_route(
        &mut self,
        types: &[LogType],
        detector: &Detector,
        replace_body: bool,
        body: &[u8],
        body_marks: Option<(&ByteMarks, usize)>,
        service: &[u8],
        plain_only: bool,
        received_ms: i64,
    ) -> DirectRouteOutcome {
        #[cfg(test)]
        if self.disabled {
            return DirectRouteOutcome::Miss;
        }
        if self.routes.is_empty() {
            return DirectRouteOutcome::Miss;
        }
        let is_json = match first_non_ws_is_brace(body) {
            Some(b) => b,
            None if plain_only => return DirectRouteOutcome::Fallback,
            None => {
                let Ok(t) = std::str::from_utf8(body) else {
                    return DirectRouteOutcome::Miss;
                };
                t.trim_start().starts_with('{')
            }
        };
        if plain_only
            && let Some((type_idx, hit)) = self.layouts.try_match_route(
                &self.plans,
                detector,
                service,
                body,
                body_marks,
                is_json,
                received_ms,
                &mut self.scratch,
                &mut self.caches,
            )
        {
            return DirectRouteOutcome::Hit(DirectReadyPlan {
                type_idx,
                exec: DirectExecKind::Layout(hit),
                struct_sig: None,
                update_sig_plan: false,
                learn_ctx: LayoutLearnCtx::None,
            });
        }
        let opts = ExecOpts {
            allow_unmatched_json: false,
            require_specific: false,
            require_recent_form: true,
            replace_body,
        };
        if is_json {
            self.phase1_route_json(
                types,
                detector,
                opts,
                body,
                service,
                plain_only,
                received_ms,
            )
        } else {
            match self.phase1_route_kv(
                types,
                detector,
                opts,
                body,
                service,
                plain_only,
                received_ms,
            ) {
                DirectRouteOutcome::Miss => self.phase1_route_pos(
                    types,
                    detector,
                    opts,
                    body,
                    service,
                    plain_only,
                    received_ms,
                ),
                other => other,
            }
        }
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn phase1_route_json(
        &mut self,
        types: &[LogType],
        detector: &Detector,
        opts: ExecOpts,
        body: &[u8],
        service: &[u8],
        plain_only: bool,
        received_ms: i64,
    ) -> DirectRouteOutcome {
        enum JsonRouteHit {
            Predicted {
                plan_id: usize,
                cand: RouteCandidate,
                struct_sig: Option<u64>,
                update_sig: bool,
            },
            Hashed {
                layout_hash: u64,
                cand: RouteCandidate,
                struct_sig: Option<u64>,
            },
        }

        let hit = {
            let Self {
                plans,
                routes,
                json_pred_routes,
                last_json_route,
                scratch,
                ..
            } = self;
            scratch.reset_scan();

            let (resolved, struct_sig) = match prep_json_marks(body, &mut scratch.json_marks) {
                JsonPrep::Invalid => return DirectRouteOutcome::Miss,
                JsonPrep::Fallback if plain_only => return DirectRouteOutcome::Fallback,
                JsonPrep::Fallback => {
                    let Ok(text) = std::str::from_utf8(body) else {
                        return DirectRouteOutcome::Miss;
                    };
                    let Some(layout_hash) = scan_json_slow(text, false, scratch) else {
                        return DirectRouteOutcome::Miss;
                    };
                    (Err(layout_hash), None)
                }
                JsonPrep::Ok { sig } => {
                    scratch.json_all_plain = true;
                    let sig_hit = json_pred_routes
                        .get(pred_slot(sig))
                        .and_then(Option::as_ref)
                        .filter(|p| p.sig == sig && p.service.as_slice() == service)
                        .map(|p| (p.plan_id, p.cand, false));
                    let pred_choice = sig_hit.or_else(|| {
                        last_json_route
                            .as_ref()
                            .filter(|p| p.service.as_slice() == service)
                            .map(|p| (p.plan_id, p.cand, true))
                    });
                    let pred_res = if let Some((plan_id, cand, from_fallback)) = pred_choice
                        && let Some(PlanExpect::Json(expect)) = plans
                            .get(plan_id)
                            .and_then(Option::as_ref)
                            .map(|p| &p.expect)
                    {
                        match try_json_pred_walk(body, expect, scratch) {
                            PredWalkResult::Hit => {
                                let texts_ok = (cand.marker_guaranteed
                                    || detector.text(cand.marker_id).is_some_and(|n| {
                                        memmem::find(body, n.as_bytes()).is_some()
                                    }))
                                    && extra_texts_match(detector, &cand, body);
                                texts_ok.then_some((plan_id, cand, from_fallback))
                            }
                            PredWalkResult::Invalid => return DirectRouteOutcome::Miss,
                            PredWalkResult::Mismatch => None,
                        }
                    } else {
                        None
                    };
                    if let Some(hit) = pred_res {
                        (Ok(hit), Some(sig))
                    } else {
                        let Some(h) = walk_json_marks_hash(body, scratch) else {
                            return DirectRouteOutcome::Miss;
                        };
                        (Err(h), Some(sig))
                    }
                }
            };

            match resolved {
                Ok((plan_id, cand, update_sig)) => JsonRouteHit::Predicted {
                    plan_id,
                    cand,
                    struct_sig,
                    update_sig,
                },
                Err(layout_hash) => {
                    let route_key = make_route_key(service, layout_hash);
                    let Some(bucket) = routes.get(&route_key) else {
                        return DirectRouteOutcome::Miss;
                    };
                    if bucket.service.as_slice() != service {
                        return DirectRouteOutcome::Miss;
                    }
                    let Some(cand) = bucket
                        .candidates
                        .iter()
                        .find(|cand| candidate_texts_match(detector, cand, body))
                        .copied()
                    else {
                        return DirectRouteOutcome::Miss;
                    };
                    JsonRouteHit::Hashed {
                        layout_hash,
                        cand,
                        struct_sig,
                    }
                }
            }
        };

        let (rp, cand, struct_sig, update_route) = match hit {
            JsonRouteHit::Predicted {
                plan_id,
                cand,
                struct_sig,
                update_sig,
            } => {
                let Some(kind) = types.get(cand.type_idx) else {
                    return DirectRouteOutcome::Miss;
                };
                let Some(compiled) = kind.compiled() else {
                    return DirectRouteOutcome::Miss;
                };
                let Ok(rp) = self.eval_plan_phase1(
                    plan_id,
                    false,
                    kind.id.as_bytes(),
                    compiled,
                    kind.ocsf(),
                    ScanMode::Json,
                    body,
                    None,
                    service.is_empty(),
                    opts,
                    received_ms,
                ) else {
                    return DirectRouteOutcome::Miss;
                };
                (rp, cand, struct_sig, update_sig)
            }
            JsonRouteHit::Hashed {
                layout_hash,
                cand,
                struct_sig,
            } => {
                let Some(kind) = types.get(cand.type_idx) else {
                    return DirectRouteOutcome::Miss;
                };
                let Some(compiled) = kind.compiled() else {
                    return DirectRouteOutcome::Miss;
                };
                let Ok(rp) = self.eval_scanned_phase1(
                    cand.type_idx,
                    kind.id.as_bytes(),
                    compiled,
                    kind.ocsf(),
                    ScanMode::Json,
                    layout_hash,
                    body,
                    None,
                    service.is_empty(),
                    opts,
                    received_ms,
                ) else {
                    return DirectRouteOutcome::Miss;
                };
                (rp, cand, struct_sig, true)
            }
        };

        self.scratch.route_update = update_route.then_some(DirectRouteUpdate::Json {
            sig: struct_sig,
            cand,
        });
        DirectRouteOutcome::Hit(DirectReadyPlan {
            type_idx: cand.type_idx,
            exec: DirectExecKind::Plan(rp),
            struct_sig,
            update_sig_plan: false,
            learn_ctx: LayoutLearnCtx::Route(cand),
        })
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn phase1_route_kv(
        &mut self,
        types: &[LogType],
        detector: &Detector,
        opts: ExecOpts,
        body: &[u8],
        service: &[u8],
        plain_only: bool,
        received_ms: i64,
    ) -> DirectRouteOutcome {
        enum KvAttempt {
            Predicted {
                plan_id: usize,
                cand: RouteCandidate,
                sig: u64,
                update_sig: bool,
            },
            Hashed {
                layout_hash: u64,
                sig: Option<u64>,
            },
            Skip,
            NonPlain,
        }

        if self.kv_types.is_empty() {
            return DirectRouteOutcome::Miss;
        }

        let mut text_cache: Option<&str> = None;
        for idx in 0..self.kv_types.len() {
            let (type_idx, marker_id) = self.kv_types[idx];
            let Some(needle) = detector.text(marker_id) else {
                continue;
            };
            let Some(kind) = types.get(type_idx) else {
                continue;
            };
            let Some(compiled) = kind.compiled() else {
                continue;
            };
            let Some(kv_info) = compiled.message_kv_rule() else {
                continue;
            };
            if memmem::find(body, needle.as_bytes()).is_none() {
                continue;
            }
            if earlier_kv_rule_may_match(compiled, kv_info.rule_idx, body) {
                continue;
            }

            let attempt = {
                let Self {
                    plans,
                    kv_pred_routes,
                    last_kv_route,
                    scratch,
                    ..
                } = self;
                scratch.reset_scan();
                match prep_kv_masks(body, kv_info, &mut scratch.kv_masks) {
                    KvPrep::TooLong => KvAttempt::Skip,
                    KvPrep::Fallback { .. } if plain_only => KvAttempt::NonPlain,
                    KvPrep::Fallback { trimmed_plain } => {
                        let Some(text) = get_body_text(body, &mut text_cache) else {
                            return DirectRouteOutcome::Miss;
                        };
                        match scan_kv_slow(text, kv_info, trimmed_plain, scratch) {
                            Some(h) => KvAttempt::Hashed {
                                layout_hash: h,
                                sig: None,
                            },
                            None => KvAttempt::Skip,
                        }
                    }
                    KvPrep::Fast {
                        off,
                        end_limit,
                        summary,
                        other_open_quotes,
                        sig,
                    } => {
                        let sig_hit = kv_pred_routes
                            .get(pred_slot(sig))
                            .and_then(Option::as_ref)
                            .filter(|p| {
                                p.sig == sig
                                    && p.service.as_slice() == service
                                    && p.cand.type_idx == type_idx
                                    && p.cand.marker_id == marker_id
                            })
                            .map(|p| (p.plan_id, p.cand, false));
                        let pred_choice = sig_hit.or_else(|| {
                            last_kv_route
                                .as_ref()
                                .filter(|p| {
                                    p.service.as_slice() == service
                                        && p.cand.type_idx == type_idx
                                        && p.cand.marker_id == marker_id
                                })
                                .map(|p| (p.plan_id, p.cand, true))
                        });
                        let expect = pred_choice.and_then(|(pid, _, _)| {
                            plans
                                .get(pid)
                                .and_then(Option::as_ref)
                                .and_then(|p| match &p.expect {
                                    PlanExpect::Kv(e) => Some(e),
                                    PlanExpect::Json(_) | PlanExpect::Positional { .. } => None,
                                })
                        });
                        match scan_kv_from_masks(
                            body,
                            off,
                            end_limit,
                            kv_info,
                            summary.any_comma,
                            other_open_quotes,
                            expect,
                            scratch,
                        ) {
                            KvFastResult::PredictedHit => {
                                if let Some((plan_id, cand, from_fallback)) = pred_choice {
                                    if extra_texts_match(detector, &cand, body) {
                                        KvAttempt::Predicted {
                                            plan_id,
                                            cand,
                                            sig,
                                            update_sig: from_fallback,
                                        }
                                    } else {
                                        match kv_hash_from_spans(body, &scratch.kv_spans) {
                                            Some(h) => KvAttempt::Hashed {
                                                layout_hash: h,
                                                sig: Some(sig),
                                            },
                                            None => KvAttempt::Skip,
                                        }
                                    }
                                } else {
                                    KvAttempt::Skip
                                }
                            }
                            KvFastResult::Done(Some(h)) => KvAttempt::Hashed {
                                layout_hash: h,
                                sig: Some(sig),
                            },
                            KvFastResult::Done(None) => KvAttempt::Skip,
                            KvFastResult::Fallback { .. } if plain_only => KvAttempt::NonPlain,
                            KvFastResult::Fallback { trimmed_plain } => {
                                let Some(text) = get_body_text(body, &mut text_cache) else {
                                    return DirectRouteOutcome::Miss;
                                };
                                scratch.kv_spans.clear();
                                match scan_kv_slow(text, kv_info, trimmed_plain, scratch) {
                                    Some(h) => KvAttempt::Hashed {
                                        layout_hash: h,
                                        sig: None,
                                    },
                                    None => KvAttempt::Skip,
                                }
                            }
                        }
                    }
                }
            };

            match attempt {
                KvAttempt::NonPlain => return DirectRouteOutcome::Fallback,
                KvAttempt::Skip => {}
                KvAttempt::Predicted {
                    plan_id,
                    cand,
                    sig,
                    update_sig,
                } => {
                    if let Ok(rp) = self.eval_plan_phase1(
                        plan_id,
                        false,
                        kind.id.as_bytes(),
                        compiled,
                        kind.ocsf(),
                        ScanMode::Kv(kv_info),
                        body,
                        None,
                        service.is_empty(),
                        opts,
                        received_ms,
                    ) {
                        self.scratch.route_update = Some(DirectRouteUpdate::Kv {
                            update_sig,
                            sig: Some(sig),
                            cand,
                            rotate_idx: idx,
                        });
                        return DirectRouteOutcome::Hit(DirectReadyPlan {
                            type_idx: cand.type_idx,
                            exec: DirectExecKind::Plan(rp),
                            struct_sig: Some(sig),
                            update_sig_plan: false,
                            learn_ctx: LayoutLearnCtx::Route(cand),
                        });
                    }
                }
                KvAttempt::Hashed { layout_hash, sig } => {
                    let route_key = make_route_key(service, layout_hash);
                    let Some(cand) = self
                        .routes
                        .get(&route_key)
                        .filter(|b| b.service.as_slice() == service)
                        .and_then(|b| {
                            b.candidates
                                .iter()
                                .find(|c| {
                                    c.type_idx == type_idx
                                        && c.marker_id == marker_id
                                        && extra_texts_match(detector, c, body)
                                })
                                .copied()
                        })
                    else {
                        continue;
                    };
                    if let Ok(rp) = self.eval_scanned_phase1(
                        type_idx,
                        kind.id.as_bytes(),
                        compiled,
                        kind.ocsf(),
                        ScanMode::Kv(kv_info),
                        layout_hash,
                        body,
                        None,
                        service.is_empty(),
                        opts,
                        received_ms,
                    ) {
                        self.scratch.route_update = Some(DirectRouteUpdate::Kv {
                            update_sig: true,
                            sig,
                            cand,
                            rotate_idx: idx,
                        });
                        return DirectRouteOutcome::Hit(DirectReadyPlan {
                            type_idx: cand.type_idx,
                            exec: DirectExecKind::Plan(rp),
                            struct_sig: sig,
                            update_sig_plan: false,
                            learn_ctx: LayoutLearnCtx::Route(cand),
                        });
                    }
                }
            }
        }
        DirectRouteOutcome::Miss
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn phase1_route_pos(
        &mut self,
        types: &[LogType],
        detector: &Detector,
        opts: ExecOpts,
        body: &[u8],
        service: &[u8],
        plain_only: bool,
        received_ms: i64,
    ) -> DirectRouteOutcome {
        if self.pos_types.is_empty() {
            return DirectRouteOutcome::Miss;
        }
        if plain_only && !is_plain_ascii_no_bs(body) {
            return DirectRouteOutcome::Fallback;
        }

        let mut skipped_pair = None;
        if let Some((pred_plan_id, pred_cand)) = self
            .last_pos_route
            .as_ref()
            .filter(|p| p.service.as_slice() == service)
            .map(|p| (p.plan_id, p.cand))
            && let Some(needle) = detector.text(pred_cand.marker_id)
            && let Some(kind) = types.get(pred_cand.type_idx)
            && let Some(compiled) = kind.compiled()
            && let Some(parser) = compiled.message_positional_parser()
        {
            if memmem::find(body, needle.as_bytes()).is_none() {
                skipped_pair = Some((pred_cand.type_idx, pred_cand.marker_id));
            } else {
                self.scratch.reset_scan();
                match parser.match_positional_bytes(
                    body,
                    &mut self.scratch.pos_spans,
                    &mut self.scratch.unescape_buf,
                ) {
                    PosMatchOutcome::Matched {
                        rule_idx,
                        present_mask,
                        is_catch_all,
                    } => {
                        if let Ok(rule_idx_u16) = u16::try_from(rule_idx) {
                            let mode = ScanMode::Positional {
                                parser,
                                rule_idx: rule_idx_u16,
                                present_mask,
                                is_catch_all,
                            };
                            let pred_matches = self
                                .plans
                                .get(pred_plan_id)
                                .and_then(Option::as_ref)
                                .is_some_and(|p| {
                                    matches!(
                                        p.expect,
                                        PlanExpect::Positional {
                                            rule_idx: r,
                                            present_mask: m,
                                        } if r == rule_idx_u16 && m == present_mask
                                    )
                                });
                            if pred_matches
                                && extra_texts_match(detector, &pred_cand, body)
                                && let Ok(rp) = self.eval_plan_phase1(
                                    pred_plan_id,
                                    false,
                                    kind.id.as_bytes(),
                                    compiled,
                                    kind.ocsf(),
                                    mode,
                                    body,
                                    None,
                                    service.is_empty(),
                                    opts,
                                    received_ms,
                                )
                            {
                                return DirectRouteOutcome::Hit(DirectReadyPlan {
                                    type_idx: pred_cand.type_idx,
                                    exec: DirectExecKind::Plan(rp),
                                    struct_sig: None,
                                    update_sig_plan: false,
                                    learn_ctx: LayoutLearnCtx::None,
                                });
                            }
                            skipped_pair = Some((pred_cand.type_idx, pred_cand.marker_id));
                            let layout_hash = pos_layout_hash(rule_idx_u16, present_mask);
                            let route_key = make_route_key(service, layout_hash);
                            let matched_cand = self
                                .routes
                                .get(&route_key)
                                .filter(|b| b.service.as_slice() == service)
                                .and_then(|b| {
                                    b.candidates
                                        .iter()
                                        .find(|c| {
                                            c.type_idx == pred_cand.type_idx
                                                && c.marker_id == pred_cand.marker_id
                                                && extra_texts_match(detector, c, body)
                                        })
                                        .copied()
                                });
                            if let Some(cand) = matched_cand
                                && let Ok(rp) = self.eval_scanned_phase1(
                                    cand.type_idx,
                                    kind.id.as_bytes(),
                                    compiled,
                                    kind.ocsf(),
                                    mode,
                                    layout_hash,
                                    body,
                                    None,
                                    service.is_empty(),
                                    opts,
                                    received_ms,
                                )
                            {
                                self.scratch.route_update = Some(DirectRouteUpdate::Pos {
                                    cand,
                                    rotate_idx: None,
                                });
                                return DirectRouteOutcome::Hit(DirectReadyPlan {
                                    type_idx: cand.type_idx,
                                    exec: DirectExecKind::Plan(rp),
                                    struct_sig: None,
                                    update_sig_plan: false,
                                    learn_ctx: LayoutLearnCtx::None,
                                });
                            }
                        } else {
                            skipped_pair = Some((pred_cand.type_idx, pred_cand.marker_id));
                        }
                    }
                    _ => {
                        skipped_pair = Some((pred_cand.type_idx, pred_cand.marker_id));
                    }
                }
            }
        }

        for idx in 0..self.pos_types.len() {
            let (type_idx, marker_id) = self.pos_types[idx];
            if skipped_pair == Some((type_idx, marker_id)) {
                continue;
            }
            let Some(needle) = detector.text(marker_id) else {
                continue;
            };
            let Some(kind) = types.get(type_idx) else {
                continue;
            };
            let Some(compiled) = kind.compiled() else {
                continue;
            };
            let Some(parser) = compiled.message_positional_parser() else {
                continue;
            };
            if memmem::find(body, needle.as_bytes()).is_none() {
                continue;
            }
            self.scratch.reset_scan();
            let PosMatchOutcome::Matched {
                rule_idx,
                present_mask,
                is_catch_all,
            } = parser.match_positional_bytes(
                body,
                &mut self.scratch.pos_spans,
                &mut self.scratch.unescape_buf,
            )
            else {
                continue;
            };
            let Ok(rule_idx_u16) = u16::try_from(rule_idx) else {
                continue;
            };
            let layout_hash = pos_layout_hash(rule_idx_u16, present_mask);
            let route_key = make_route_key(service, layout_hash);
            let Some(cand) = self
                .routes
                .get(&route_key)
                .filter(|b| b.service.as_slice() == service)
                .and_then(|b| {
                    b.candidates
                        .iter()
                        .find(|c| {
                            c.type_idx == type_idx
                                && c.marker_id == marker_id
                                && extra_texts_match(detector, c, body)
                        })
                        .copied()
                })
            else {
                continue;
            };
            let mode = ScanMode::Positional {
                parser,
                rule_idx: rule_idx_u16,
                present_mask,
                is_catch_all,
            };
            if let Ok(rp) = self.eval_scanned_phase1(
                type_idx,
                kind.id.as_bytes(),
                compiled,
                kind.ocsf(),
                mode,
                layout_hash,
                body,
                None,
                service.is_empty(),
                opts,
                received_ms,
            ) {
                self.scratch.route_update = Some(DirectRouteUpdate::Pos {
                    cand,
                    rotate_idx: Some(idx),
                });
                return DirectRouteOutcome::Hit(DirectReadyPlan {
                    type_idx: cand.type_idx,
                    exec: DirectExecKind::Plan(rp),
                    struct_sig: None,
                    update_sig_plan: false,
                    learn_ctx: LayoutLearnCtx::None,
                });
            }
        }
        DirectRouteOutcome::Miss
    }

    /// Scan once and execute (or compile + execute) a plan for known `type_idx`.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn try_apply_for_type(
        &mut self,
        type_idx: usize,
        kind: &LogType,
        use_event_service: bool,
        register_route: Option<(&Detector, usize, &[u32])>,
        opts: ExecOpts,
        meta: TapeEvent,
        received_ms: i64,
        tape: &mut EventTape,
        event: usize,
    ) -> PlanExec {
        let reg_spec = register_route.map(|(_, marker_id, texts)| {
            let mut arr = [0u32; MAX_HITS];
            let len = texts.len().min(MAX_HITS);
            arr[..len].copy_from_slice(&texts[..len]);
            (marker_id, arr, u8::try_from(len).unwrap_or(0))
        });
        let dp = {
            let body = tape.slice(meta.body);
            let service = tape.slice(meta.service);
            match self.phase1_for_type(
                type_idx,
                kind,
                use_event_service,
                reg_spec,
                opts,
                body,
                None,
                service,
                false,
                received_ms,
            ) {
                Ok(dp) => dp,
                Err(exec) => return exec,
            }
        };
        let DirectExecKind::Plan(rp) = dp.exec else {
            return PlanExec::Fallback;
        };
        self.finish_plan_phase2(&rp, meta, tape, event);
        let _ = self.apply_plan_updates(
            &dp,
            rp.plan_id,
            kind,
            register_route.map(|(d, ..)| d),
            tape.slice(meta.service),
            tape.slice(meta.body),
        );
        PlanExec::Applied
    }

    /// Direct (zero-tape) variant of [`Self::try_apply_for_type`] for plain bodies.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn try_eval_for_type_direct(
        &mut self,
        type_idx: usize,
        kind: &LogType,
        use_event_service: bool,
        register_route: Option<(usize, [u32; MAX_HITS], u8)>,
        opts: ExecOpts,
        body: &[u8],
        body_marks: Option<(&ByteMarks, usize)>,
        service: &[u8],
        received_ms: i64,
    ) -> Result<DirectReadyPlan, PlanExec> {
        self.phase1_for_type(
            type_idx,
            kind,
            use_event_service,
            register_route,
            opts,
            body,
            body_marks,
            service,
            true,
            received_ms,
        )
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn phase1_for_type(
        &mut self,
        type_idx: usize,
        kind: &LogType,
        use_event_service: bool,
        register_route: Option<(usize, [u32; MAX_HITS], u8)>,
        opts: ExecOpts,
        body: &[u8],
        body_marks: Option<(&ByteMarks, usize)>,
        service: &[u8],
        plain_only: bool,
        received_ms: i64,
    ) -> Result<DirectReadyPlan, PlanExec> {
        enum TypeScan<'a> {
            Predicted {
                mode: ScanMode<'a>,
                plan_id: usize,
                struct_sig: Option<u64>,
                update_sig: bool,
            },
            Hashed {
                mode: ScanMode<'a>,
                layout_hash: u64,
                struct_sig: Option<u64>,
            },
        }

        #[cfg(test)]
        if self.disabled {
            return Err(PlanExec::Fallback);
        }
        let Some(compiled) = kind.compiled() else {
            return Err(PlanExec::Fallback);
        };

        let fallback_pred_id = self.last_plan_id_for_type(type_idx);
        let mut text_cache: Option<&str> = None;
        let is_json = match first_non_ws_is_brace(body) {
            Some(b) => b,
            None if plain_only => return Err(PlanExec::Fallback),
            None => {
                let Some(text) = get_body_text(body, &mut text_cache) else {
                    return Err(PlanExec::Fallback);
                };
                text.trim_start().starts_with('{')
            }
        };
        if plain_only
            && register_route.is_none()
            && let Some(hit) = self.layouts.try_match_for_type(
                &self.plans,
                type_idx,
                use_event_service,
                opts,
                service,
                body,
                body_marks,
                is_json,
                received_ms,
                &mut self.scratch,
                &mut self.caches,
            )
        {
            return Ok(DirectReadyPlan {
                type_idx,
                exec: DirectExecKind::Layout(hit),
                struct_sig: None,
                update_sig_plan: false,
                learn_ctx: LayoutLearnCtx::None,
            });
        }
        let init_service = use_event_service
            .then(|| std::str::from_utf8(service).ok().filter(|s| !s.is_empty()))
            .flatten();

        let scan = {
            let Self {
                plans,
                sig_pred_plans,
                scratch,
                ..
            } = self;
            if is_json {
                scratch.reset_scan();
                match prep_json_marks(body, &mut scratch.json_marks) {
                    JsonPrep::Ok { sig } => {
                        scratch.json_all_plain = true;
                        let sig_hit = sig_pred_plans
                            .get(sig_plan_slot(type_idx, sig))
                            .and_then(Option::as_ref)
                            .filter(|p| p.type_idx == type_idx && p.sig == sig)
                            .map(|p| (p.plan_id, false));
                        let pred_choice =
                            sig_hit.or_else(|| fallback_pred_id.map(|pid| (pid, true)));
                        let pred_hit = if let Some((pid, from_fb)) = pred_choice
                            && let Some(PlanExpect::Json(expect)) =
                                plans.get(pid).and_then(Option::as_ref).map(|p| &p.expect)
                        {
                            match try_json_pred_walk(body, expect, scratch) {
                                PredWalkResult::Hit => Some(Ok((pid, from_fb))),
                                PredWalkResult::Invalid => Some(Err(())),
                                PredWalkResult::Mismatch => None,
                            }
                        } else {
                            None
                        };
                        match pred_hit {
                            Some(Ok((plan_id, update_sig))) => Some(TypeScan::Predicted {
                                mode: ScanMode::Json,
                                plan_id,
                                struct_sig: Some(sig),
                                update_sig,
                            }),
                            Some(Err(())) => None,
                            None => walk_json_marks_hash(body, scratch).map(|layout_hash| {
                                TypeScan::Hashed {
                                    mode: ScanMode::Json,
                                    layout_hash,
                                    struct_sig: Some(sig),
                                }
                            }),
                        }
                    }
                    JsonPrep::Fallback if !plain_only => get_body_text(body, &mut text_cache)
                        .and_then(|t| scan_json_slow(t, false, scratch))
                        .map(|layout_hash| TypeScan::Hashed {
                            mode: ScanMode::Json,
                            layout_hash,
                            struct_sig: None,
                        }),
                    JsonPrep::Invalid | JsonPrep::Fallback => None,
                }
            } else if let Some(info) = compiled.message_kv_rule()
                && !earlier_kv_rule_may_match(compiled, info.rule_idx, body)
            {
                scratch.reset_scan();
                match prep_kv_masks(body, info, &mut scratch.kv_masks) {
                    KvPrep::Fast {
                        off,
                        end_limit,
                        summary,
                        other_open_quotes,
                        sig,
                    } => {
                        let sig_hit = sig_pred_plans
                            .get(sig_plan_slot(type_idx, sig))
                            .and_then(Option::as_ref)
                            .filter(|p| p.type_idx == type_idx && p.sig == sig)
                            .map(|p| (p.plan_id, false));
                        let pred_choice =
                            sig_hit.or_else(|| fallback_pred_id.map(|pid| (pid, true)));
                        let expect = pred_choice.and_then(|(pid, _)| {
                            plans
                                .get(pid)
                                .and_then(Option::as_ref)
                                .and_then(|p| match &p.expect {
                                    PlanExpect::Kv(e) => Some(e),
                                    PlanExpect::Json(_) | PlanExpect::Positional { .. } => None,
                                })
                        });
                        match scan_kv_from_masks(
                            body,
                            off,
                            end_limit,
                            info,
                            summary.any_comma,
                            other_open_quotes,
                            expect,
                            scratch,
                        ) {
                            KvFastResult::PredictedHit => {
                                pred_choice.map(|(plan_id, update_sig)| TypeScan::Predicted {
                                    mode: ScanMode::Kv(info),
                                    plan_id,
                                    struct_sig: Some(sig),
                                    update_sig,
                                })
                            }
                            KvFastResult::Done(Some(layout_hash)) => Some(TypeScan::Hashed {
                                mode: ScanMode::Kv(info),
                                layout_hash,
                                struct_sig: Some(sig),
                            }),
                            KvFastResult::Fallback { trimmed_plain } if !plain_only => {
                                scratch.kv_spans.clear();
                                get_body_text(body, &mut text_cache)
                                    .and_then(|t| scan_kv_slow(t, info, trimmed_plain, scratch))
                                    .map(|layout_hash| TypeScan::Hashed {
                                        mode: ScanMode::Kv(info),
                                        layout_hash,
                                        struct_sig: None,
                                    })
                            }
                            KvFastResult::Done(None) | KvFastResult::Fallback { .. } => None,
                        }
                    }
                    KvPrep::Fallback { trimmed_plain } if !plain_only => {
                        get_body_text(body, &mut text_cache)
                            .and_then(|t| scan_kv_slow(t, info, trimmed_plain, scratch))
                            .map(|layout_hash| TypeScan::Hashed {
                                mode: ScanMode::Kv(info),
                                layout_hash,
                                struct_sig: None,
                            })
                    }
                    KvPrep::TooLong | KvPrep::Fallback { .. } => None,
                }
            } else if let Some(parser) = compiled.message_positional_parser() {
                if plain_only && !is_plain_ascii_no_bs(body) {
                    None
                } else {
                    scratch.reset_scan();
                    match parser.match_positional_bytes(
                        body,
                        &mut scratch.pos_spans,
                        &mut scratch.unescape_buf,
                    ) {
                        PosMatchOutcome::Matched {
                            rule_idx,
                            present_mask,
                            is_catch_all,
                        } => u16::try_from(rule_idx).ok().map(|rule_idx_u16| {
                            let mode = ScanMode::Positional {
                                parser,
                                rule_idx: rule_idx_u16,
                                present_mask,
                                is_catch_all,
                            };
                            let pred_hit = fallback_pred_id.and_then(|pid| {
                                let plan = plans.get(pid)?.as_ref()?;
                                matches!(
                                    plan.expect,
                                    PlanExpect::Positional {
                                        rule_idx: r,
                                        present_mask: m,
                                    } if r == rule_idx_u16 && m == present_mask
                                )
                                .then_some(pid)
                            });
                            match pred_hit {
                                Some(plan_id) => TypeScan::Predicted {
                                    mode,
                                    plan_id,
                                    struct_sig: None,
                                    update_sig: false,
                                },
                                None => TypeScan::Hashed {
                                    mode,
                                    layout_hash: pos_layout_hash(rule_idx_u16, present_mask),
                                    struct_sig: None,
                                },
                            }
                        }),
                        PosMatchOutcome::NoMatch | PosMatchOutcome::Fallback => None,
                    }
                }
            } else {
                None
            }
        };

        let Some(scan) = scan else {
            return Err(PlanExec::Fallback);
        };

        let (rp, route_kind, struct_sig, update_sig) = match scan {
            TypeScan::Predicted {
                mode,
                plan_id,
                struct_sig,
                update_sig,
            } => {
                let rp = self.eval_plan_phase1(
                    plan_id,
                    false,
                    kind.id.as_bytes(),
                    compiled,
                    kind.ocsf(),
                    mode,
                    body,
                    init_service,
                    service.is_empty(),
                    opts,
                    received_ms,
                )?;
                (rp, route_kind_of(mode), struct_sig, update_sig)
            }
            TypeScan::Hashed {
                mode,
                layout_hash,
                struct_sig,
            } => {
                let rp = self.eval_scanned_phase1(
                    type_idx,
                    kind.id.as_bytes(),
                    compiled,
                    kind.ocsf(),
                    mode,
                    layout_hash,
                    body,
                    init_service,
                    service.is_empty(),
                    opts,
                    received_ms,
                )?;
                (rp, route_kind_of(mode), struct_sig, true)
            }
        };

        self.scratch.register_route =
            register_route.map(|(marker_id, texts, texts_len)| RegisterRouteSpec {
                marker_id,
                texts,
                texts_len,
                route_kind,
            });
        let learn_ctx = if register_route.is_some() {
            LayoutLearnCtx::None
        } else {
            LayoutLearnCtx::ForType {
                use_event_service,
                opts_bits: encode_exec_opts(opts),
            }
        };
        Ok(DirectReadyPlan {
            type_idx,
            exec: DirectExecKind::Plan(rp),
            struct_sig,
            update_sig_plan: update_sig,
            learn_ctx,
        })
    }

    /// Commit route prediction caches and MRU ordering after a plan hit is applied.
    #[allow(clippy::too_many_lines)]
    fn apply_plan_updates(
        &mut self,
        dp: &DirectReadyPlan,
        plan_id: usize,
        kind: &LogType,
        detector: Option<&Detector>,
        service: &[u8],
        body: &[u8],
    ) -> Option<(RouteCandidate, RouteKind)> {
        if dp.update_sig_plan {
            self.set_sig_plan_for_type(dp.type_idx, dp.struct_sig, plan_id);
        }
        if let Some(upd) = self.scratch.route_update.take() {
            match upd {
                DirectRouteUpdate::Json { sig, cand } => {
                    set_sig_route(
                        &mut self.last_json_route,
                        &mut self.json_pred_routes,
                        sig,
                        service,
                        cand,
                        plan_id,
                    );
                }
                DirectRouteUpdate::Kv {
                    update_sig,
                    sig,
                    cand,
                    rotate_idx,
                } => {
                    if update_sig {
                        set_sig_route(
                            &mut self.last_kv_route,
                            &mut self.kv_pred_routes,
                            sig,
                            service,
                            cand,
                            plan_id,
                        );
                    }
                    if rotate_idx > 0 && rotate_idx < self.kv_types.len() {
                        self.kv_types[..=rotate_idx].rotate_right(1);
                    }
                }
                DirectRouteUpdate::Pos { cand, rotate_idx } => {
                    set_predicted_route(&mut self.last_pos_route, service, cand, plan_id);
                    if let Some(idx) = rotate_idx
                        && idx > 0
                        && idx < self.pos_types.len()
                    {
                        self.pos_types[..=idx].rotate_right(1);
                    }
                }
            }
        }
        if let (Some(spec), Some(detector)) = (self.scratch.register_route.take(), detector) {
            let kv_delim = match spec.route_kind {
                RouteKind::Kv => kind
                    .compiled()
                    .and_then(CompiledLogType::message_kv_rule)
                    .map(|k| k.kv.delim.as_str()),
                RouteKind::Json | RouteKind::Positional => None,
            };
            let built = self
                .plans
                .get(plan_id)
                .and_then(Option::as_ref)
                .map(|plan| {
                    let cand = build_route_candidate(
                        detector,
                        dp.type_idx,
                        spec.marker_id,
                        &spec.texts[..usize::from(spec.texts_len)],
                        body,
                        spec.route_kind,
                        kv_delim,
                        Some(&plan.expect),
                        &self.scratch,
                    );
                    (plan.layout_hash, cand)
                });
            if let Some((layout_hash, cand)) = built {
                self.register_route(service, layout_hash, cand, spec.route_kind);
                match spec.route_kind {
                    RouteKind::Json => set_sig_route(
                        &mut self.last_json_route,
                        &mut self.json_pred_routes,
                        dp.struct_sig,
                        service,
                        cand,
                        plan_id,
                    ),
                    RouteKind::Kv => set_sig_route(
                        &mut self.last_kv_route,
                        &mut self.kv_pred_routes,
                        dp.struct_sig,
                        service,
                        cand,
                        plan_id,
                    ),
                    RouteKind::Positional => {
                        set_predicted_route(&mut self.last_pos_route, service, cand, plan_id);
                    }
                }
                return Some((cand, spec.route_kind));
            }
        }
        None
    }

    /// Commit caches and test counters after a direct-output hit is accepted.
    pub(super) fn commit_direct_plan(
        &mut self,
        dp: &DirectReadyPlan,
        kind: &LogType,
        detector: &Detector,
        service: &[u8],
        body: &[u8],
    ) {
        match dp.exec {
            DirectExecKind::Layout(_) => {
                #[cfg(test)]
                {
                    self.plan_hits += 1;
                    self.pred_hits += 1;
                    self.layout_hits += 1;
                }
            }
            DirectExecKind::Plan(rp) => {
                let registered =
                    self.apply_plan_updates(dp, rp.plan_id, kind, Some(detector), service, body);
                let learn_ctx = match registered {
                    Some((cand, RouteKind::Kv | RouteKind::Json)) => LayoutLearnCtx::Route(cand),
                    _ => dp.learn_ctx,
                };
                if !matches!(learn_ctx, LayoutLearnCtx::None)
                    && let Some(Some(plan)) = self.plans.get(rp.plan_id)
                {
                    let kv_info = kind.compiled().and_then(CompiledLogType::message_kv_rule);
                    self.layouts.learn_from_plan(
                        dp.type_idx,
                        rp.plan_id,
                        rp.branch_idx,
                        plan,
                        kv_info,
                        learn_ctx,
                        detector,
                        service,
                        body,
                        &self.scratch,
                    );
                }
                #[cfg(test)]
                {
                    self.plan_hits += 1;
                    if !rp.need_verify {
                        self.pred_hits += 1;
                    }
                }
            }
        }
    }

    /// Compile and register a plan + layout route right after `compare` matches a log,
    /// so the very next log of the same layout hits the compiled plan directly.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn learn_from_match(
        &mut self,
        type_idx: usize,
        kind: &LogType,
        detector: &Detector,
        marker_id: usize,
        texts: &[u32],
        service: &[u8],
        text: &str,
    ) {
        #[cfg(test)]
        if self.disabled {
            return;
        }
        let Some(compiled) = kind.compiled() else {
            return;
        };
        let Some((mode, layout_hash, struct_sig)) = scan_body(compiled, text, &mut self.scratch)
        else {
            return;
        };
        let body = text.as_bytes();
        let slot = self.get_or_build_plan(
            type_idx,
            kind.id.as_bytes(),
            compiled,
            kind.ocsf(),
            mode,
            layout_hash,
            body,
            None,
        );
        if let PlanSlot::Compiled(plan_id) = slot {
            self.set_sig_plan_for_type(type_idx, struct_sig, plan_id);
            let expect = self
                .plans
                .get(plan_id)
                .and_then(Option::as_ref)
                .map(|p| &p.expect);
            let (route_kind, kv_delim) = match mode {
                ScanMode::Json => (RouteKind::Json, None),
                ScanMode::Kv(k) => (RouteKind::Kv, Some(k.kv.delim.as_str())),
                ScanMode::Positional { .. } => (RouteKind::Positional, None),
            };
            let cand = build_route_candidate(
                detector,
                type_idx,
                marker_id,
                texts,
                body,
                route_kind,
                kv_delim,
                expect,
                &self.scratch,
            );
            self.register_route(service, layout_hash, cand, route_kind);
            match route_kind {
                RouteKind::Json => set_sig_route(
                    &mut self.last_json_route,
                    &mut self.json_pred_routes,
                    struct_sig,
                    service,
                    cand,
                    plan_id,
                ),
                RouteKind::Kv => set_sig_route(
                    &mut self.last_kv_route,
                    &mut self.kv_pred_routes,
                    struct_sig,
                    service,
                    cand,
                    plan_id,
                ),
                RouteKind::Positional => {
                    set_predicted_route(&mut self.last_pos_route, service, cand, plan_id);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn get_or_build_plan(
        &mut self,
        type_idx: usize,
        id_bytes: &[u8],
        compiled: &CompiledLogType,
        ocsf: bool,
        mode: ScanMode<'_>,
        layout_hash: u64,
        body: &[u8],
        init_service: Option<&str>,
    ) -> PlanSlot {
        let key = (type_idx, layout_hash);
        if let Some(existing) = self.entries.get(&key).copied() {
            existing
        } else {
            let entry = build_plan(
                id_bytes,
                compiled,
                ocsf,
                mode,
                layout_hash,
                body,
                init_service,
                &self.scratch,
            );
            self.insert_plan(key, entry)
        }
    }

    #[inline]
    fn last_plan_id_for_type(&self, type_idx: usize) -> Option<usize> {
        self.last_plan_for_type
            .iter()
            .find(|&&(t, _)| t == type_idx)
            .map(|&(_, id)| id)
    }

    fn set_last_plan_for_type(&mut self, type_idx: usize, plan_id: usize) {
        if let Some(pos) = self
            .last_plan_for_type
            .iter()
            .position(|&(t, _)| t == type_idx)
        {
            self.last_plan_for_type[pos].1 = plan_id;
            if pos > 0 {
                self.last_plan_for_type[..=pos].rotate_right(1);
            }
        } else if self.last_plan_for_type.len() < MAX_LAST_PLANS {
            self.last_plan_for_type.push((type_idx, plan_id));
            self.last_plan_for_type.rotate_right(1);
        } else {
            self.last_plan_for_type.rotate_right(1);
            self.last_plan_for_type[0] = (type_idx, plan_id);
        }
    }

    fn set_sig_plan_for_type(&mut self, type_idx: usize, sig: Option<u64>, plan_id: usize) {
        self.set_last_plan_for_type(type_idx, plan_id);
        if let Some(sig) = sig {
            if self.sig_pred_plans.is_empty() {
                self.sig_pred_plans = vec![None; PRED_TABLE_SIZE];
            }
            self.sig_pred_plans[sig_plan_slot(type_idx, sig)] = Some(SigPredPlan {
                type_idx,
                sig,
                plan_id,
            });
        }
    }

    fn invalidate_plan_id(&mut self, plan_id: usize) {
        for slot in [
            &mut self.last_kv_route,
            &mut self.last_json_route,
            &mut self.last_pos_route,
        ] {
            if slot.as_ref().is_some_and(|p| p.plan_id == plan_id) {
                *slot = None;
            }
        }
        for table in [&mut self.json_pred_routes, &mut self.kv_pred_routes] {
            for slot in table {
                if slot.as_ref().is_some_and(|p| p.plan_id == plan_id) {
                    *slot = None;
                }
            }
        }
        for slot in &mut self.sig_pred_plans {
            if slot.as_ref().is_some_and(|p| p.plan_id == plan_id) {
                *slot = None;
            }
        }
        self.last_plan_for_type.retain(|&(_, id)| id != plan_id);
        self.layouts.invalidate_plan(plan_id);
    }

    fn insert_plan(&mut self, key: (usize, u64), entry: PlanEntry) -> PlanSlot {
        let slot = match entry {
            PlanEntry::Compiled(plan) => {
                let id = if let Some(id) = self.free_plans.pop() {
                    self.plans[id] = Some(plan);
                    id
                } else {
                    let id = self.plans.len();
                    self.plans.push(Some(plan));
                    id
                };
                PlanSlot::Compiled(id)
            }
            PlanEntry::Fallback => PlanSlot::Fallback,
        };
        if let Some(prev) = self.entries.insert(key, slot) {
            if let PlanSlot::Compiled(old_id) = prev {
                if let Some(s) = self.plans.get_mut(old_id) {
                    *s = None;
                }
                self.free_plans.push(old_id);
                self.invalidate_plan_id(old_id);
            }
            return slot;
        }
        self.order.push_back(key);
        if self.order.len() > MAX_PLANS
            && let Some(oldest) = self.order.pop_front()
            && let Some(PlanSlot::Compiled(old_id)) = self.entries.remove(&oldest)
        {
            if let Some(s) = self.plans.get_mut(old_id) {
                *s = None;
            }
            self.free_plans.push(old_id);
            self.invalidate_plan_id(old_id);
        }
        slot
    }

    fn register_route(
        &mut self,
        service: &[u8],
        layout_hash: u64,
        cand: RouteCandidate,
        kind: RouteKind,
    ) {
        if service.len() > MAX_CACHED_VAL_LEN {
            return;
        }
        let route_key = make_route_key(service, layout_hash);
        if let Some(bucket) = self.routes.get_mut(&route_key) {
            if bucket.service.as_slice() == service
                && !bucket.candidates.contains(&cand)
                && bucket.candidates.len() < 4
            {
                bucket.candidates.push(cand);
            }
        } else {
            self.routes.insert(
                route_key,
                RouteBucket {
                    service: service.to_vec(),
                    candidates: vec![cand],
                },
            );
            self.route_order.push_back(route_key);
            if self.route_order.len() > MAX_ROUTES
                && let Some(oldest) = self.route_order.pop_front()
            {
                self.routes.remove(&oldest);
            }
        }
        let mru = match kind {
            RouteKind::Kv => &mut self.kv_types,
            RouteKind::Positional => &mut self.pos_types,
            RouteKind::Json => return,
        };
        let pair = (cand.type_idx, cand.marker_id);
        if let Some(pos) = mru.iter().position(|&p| p == pair) {
            mru[..=pos].rotate_right(1);
        } else if mru.len() < MAX_KV_TYPES {
            mru.push(pair);
            mru.rotate_right(1);
        } else {
            mru.rotate_right(1);
            mru[0] = pair;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_scanned_phase1(
        &mut self,
        type_idx: usize,
        id_bytes: &[u8],
        compiled: &CompiledLogType,
        ocsf: bool,
        mode: ScanMode<'_>,
        layout_hash: u64,
        body: &[u8],
        init_service: Option<&str>,
        incoming_service_empty: bool,
        opts: ExecOpts,
        received_ms: i64,
    ) -> Result<ReadyPlan, PlanExec> {
        let slot = self.get_or_build_plan(
            type_idx,
            id_bytes,
            compiled,
            ocsf,
            mode,
            layout_hash,
            body,
            init_service,
        );

        let PlanSlot::Compiled(plan_id) = slot else {
            return Err(PlanExec::Fallback);
        };

        let rp = self.eval_plan_phase1(
            plan_id,
            true,
            id_bytes,
            compiled,
            ocsf,
            mode,
            body,
            init_service,
            incoming_service_empty,
            opts,
            received_ms,
        )?;
        self.set_last_plan_for_type(type_idx, plan_id);
        Ok(rp)
    }

    #[allow(clippy::too_many_arguments)]
    fn eval_plan_phase1(
        &mut self,
        plan_id: usize,
        need_verify: bool,
        id_bytes: &[u8],
        compiled: &CompiledLogType,
        ocsf: bool,
        mode: ScanMode<'_>,
        body: &[u8],
        init_service: Option<&str>,
        incoming_service_empty: bool,
        opts: ExecOpts,
        received_ms: i64,
    ) -> Result<ReadyPlan, PlanExec> {
        let Self {
            plans,
            scratch,
            caches,
            ..
        } = self;

        let Some(plan) = plans.get_mut(plan_id).and_then(Option::as_mut) else {
            return Err(PlanExec::Fallback);
        };
        if need_verify && !verify_layout(plan, mode, body, scratch) {
            return Err(PlanExec::Fallback);
        }
        let Some(branch_idx) = select_or_compile_branch(
            plan,
            id_bytes,
            compiled,
            ocsf,
            mode,
            body,
            init_service,
            scratch,
        ) else {
            return Err(PlanExec::Fallback);
        };
        let input_kind = plan.input_kind;
        let BranchOutcome::Plan(branch) = &mut plan.branches[branch_idx] else {
            return Err(PlanExec::Fallback);
        };
        let ready = eval_branch_phase1(
            branch.as_mut(),
            input_kind,
            body,
            init_service,
            incoming_service_empty,
            opts,
            received_ms,
            scratch,
            caches,
        )?;
        scratch.ready = ready;
        Ok(ReadyPlan {
            plan_id,
            branch_idx,
            type_id_plain: plan.type_id_plain,
            #[cfg(test)]
            need_verify,
        })
    }

    fn finish_plan_phase2(
        &mut self,
        rp: &ReadyPlan,
        meta: TapeEvent,
        tape: &mut EventTape,
        event: usize,
    ) {
        let Self {
            plans,
            scratch,
            #[cfg(test)]
            plan_hits,
            #[cfg(test)]
            pred_hits,
            ..
        } = self;
        let Some(Some(plan)) = plans.get_mut(rp.plan_id) else {
            return;
        };
        let input_kind = plan.input_kind;
        let BranchOutcome::Plan(branch) = &mut plan.branches[rp.branch_idx] else {
            return;
        };
        let ready = scratch.ready;
        apply_phase2_to_tape(
            branch.as_mut(),
            input_kind,
            rp.type_id_plain,
            &ready,
            meta,
            scratch,
            tape,
            event,
        );
        #[cfg(test)]
        {
            *plan_hits += 1;
            if !rp.need_verify {
                *pred_hits += 1;
            }
        }
    }
}

#[inline]
fn scan_body<'a>(
    compiled: &'a CompiledLogType,
    text: &str,
    scratch: &mut PlanScratch,
) -> Option<(ScanMode<'a>, u64, Option<u64>)> {
    let body = text.as_bytes();
    if text.trim_start().starts_with('{') {
        scratch.reset_scan();
        return match prep_json_marks(body, &mut scratch.json_marks) {
            JsonPrep::Ok { sig } => {
                scratch.json_all_plain = true;
                walk_json_marks_hash(body, scratch).map(|h| (ScanMode::Json, h, Some(sig)))
            }
            JsonPrep::Fallback => {
                scan_json_slow(text, false, scratch).map(|h| (ScanMode::Json, h, None))
            }
            JsonPrep::Invalid => None,
        };
    }
    if let Some(info) = compiled.message_kv_rule() {
        if earlier_kv_rule_may_match(compiled, info.rule_idx, body) {
            return None;
        }
        scratch.reset_scan();
        return match prep_kv_masks(body, info, &mut scratch.kv_masks) {
            KvPrep::Fast {
                off,
                end_limit,
                summary,
                other_open_quotes,
                sig,
            } => match scan_kv_from_masks(
                body,
                off,
                end_limit,
                info,
                summary.any_comma,
                other_open_quotes,
                None,
                scratch,
            ) {
                KvFastResult::Done(Some(h)) => Some((ScanMode::Kv(info), h, Some(sig))),
                KvFastResult::Fallback { trimmed_plain } => {
                    scratch.kv_spans.clear();
                    scan_kv_slow(text, info, trimmed_plain, scratch)
                        .map(|h| (ScanMode::Kv(info), h, None))
                }
                KvFastResult::Done(None) | KvFastResult::PredictedHit => None,
            },
            KvPrep::Fallback { trimmed_plain } => scan_kv_slow(text, info, trimmed_plain, scratch)
                .map(|h| (ScanMode::Kv(info), h, None)),
            KvPrep::TooLong => None,
        };
    }
    let parser = compiled.message_positional_parser()?;
    scratch.reset_scan();
    let PosMatchOutcome::Matched {
        rule_idx,
        present_mask,
        is_catch_all,
    } = parser.match_positional_bytes(body, &mut scratch.pos_spans, &mut scratch.unescape_buf)
    else {
        return None;
    };
    let rule_idx_u16 = u16::try_from(rule_idx).ok()?;
    Some((
        ScanMode::Positional {
            parser,
            rule_idx: rule_idx_u16,
            present_mask,
            is_catch_all,
        },
        pos_layout_hash(rule_idx_u16, present_mask),
        None,
    ))
}

#[allow(clippy::too_many_arguments)]
fn build_route_candidate(
    detector: &Detector,
    type_idx: usize,
    marker_id: usize,
    texts: &[u32],
    body: &[u8],
    route_kind: RouteKind,
    kv_delim: Option<&str>,
    expect: Option<&PlanExpect>,
    scratch: &PlanScratch,
) -> RouteCandidate {
    let mut extra_texts = [0u32; MAX_HITS];
    let mut extra_len = 0u8;
    for &tid in texts {
        let id = tid as usize;
        if id == marker_id {
            continue;
        }
        let Some(needle) = detector.text(id) else {
            continue;
        };
        if route_kind != RouteKind::Positional
            && is_layout_guaranteed_literal(needle.as_bytes(), body, kv_delim, expect, scratch)
        {
            continue;
        }
        if usize::from(extra_len) < MAX_HITS {
            extra_texts[usize::from(extra_len)] = tid;
            extra_len += 1;
        }
    }
    let marker_guaranteed = route_kind == RouteKind::Json
        && detector.text(marker_id).is_some_and(|needle| {
            is_layout_guaranteed_literal(needle.as_bytes(), body, None, expect, scratch)
        });
    RouteCandidate {
        type_idx,
        marker_id,
        extra_texts,
        extra_len,
        marker_guaranteed,
    }
}

fn is_layout_guaranteed_literal(
    needle: &[u8],
    body: &[u8],
    kv_delim: Option<&str>,
    expect: Option<&PlanExpect>,
    scratch: &PlanScratch,
) -> bool {
    if let Some(delim) = kv_delim {
        let Some(key_part) = needle.strip_suffix(delim.as_bytes()) else {
            return false;
        };
        return scratch.kv_spans.iter().any(|span| {
            let s = span.key_start as usize;
            let e = s + usize::from(span.key_len);
            &body[s..e] == key_part && body[e..].starts_with(delim.as_bytes())
        });
    }
    let Some(inner) = needle
        .strip_prefix(b"\"")
        .and_then(|s| s.strip_suffix(b"\""))
    else {
        return false;
    };
    if !is_plain_json_bytes(inner) {
        return false;
    }
    if !scratch.span_segs.is_empty() {
        return scratch
            .span_segs
            .iter()
            .any(|&seg| !seg.in_key_buf && seg_bytes(seg, body, &scratch.key_unesc) == inner);
    }
    if let Some(PlanExpect::Json(je)) = expect {
        return je.keys.iter().any(|k| {
            let s = k.off as usize;
            let e = s + usize::from(k.len);
            &je.key_bytes[s..e] == inner
        });
    }
    false
}

#[inline]
fn extra_texts_match(detector: &Detector, cand: &RouteCandidate, body: &[u8]) -> bool {
    let len = usize::from(cand.extra_len);
    if len == 0 {
        return true;
    }
    cand.extra_texts[..len].iter().all(|&id| {
        detector
            .text(id as usize)
            .is_some_and(|needle| memmem::find(body, needle.as_bytes()).is_some())
    })
}

#[inline]
fn candidate_texts_match(detector: &Detector, cand: &RouteCandidate, body: &[u8]) -> bool {
    detector
        .text(cand.marker_id)
        .is_some_and(|needle| memmem::find(body, needle.as_bytes()).is_some())
        && extra_texts_match(detector, cand, body)
}

#[inline]
fn make_route_key(service: &[u8], layout_hash: u64) -> u64 {
    mix64(hash_bytes(service) ^ layout_hash)
}
