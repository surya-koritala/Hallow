//! Symbolic planner that compiles a log type's steps into straight-line branch plans.
//!
//! Also encodes and checks layout signatures when a scanned log hits a cached layout hash.

use super::super::grok::{PosFilter, PosVal, PosValKind};
use super::super::query::{QueryExpr, TermMatcher};
use super::super::steps::{CompiledLogType, CompiledProcessor};
use super::super::values::is_generic_source_field;
use super::direct::DirectEmitSlot;
use super::json::{JsonKind, JsonSeg, build_json_expect, seg_bytes, walk_json_marks_hash};
use super::kv::build_kv_expect;
use super::run::{eval_input_query, guards_match_cached};
use super::values::{
    EvalEnv, PlanScratch, ValKey, builtin_kind_for, bytes_eq_fast, is_plain_json_bytes, plain_flags,
};
use super::{
    BranchOutcome, BranchPlan, CompiledPlan, MAX_BRANCHES_PER_PLAN, MAX_PLAN_SLAB_BYTES, PlanEntry,
    PlanExpect, PlanInputKind, SLAB_BUILTIN_PREFIX, ScanMode,
};
use crate::tape::{ByteRange, FieldValue, MAX_KEY_BYTES, TapeField};
use std::collections::BTreeMap;

/// Last-answer cache for a branch whose guards all depend on one input symbol.
#[derive(Debug, Clone, Default)]
pub(super) struct SingleValGuardCache {
    pub(super) val: Option<SymVal>,
    pub(super) last_key: ValKey,
    pub(super) last_ans: bool,
}

/// Last-answer cache for a category processor whose queries all depend on one symbol.
#[derive(Debug, Clone, Default)]
pub(super) struct CategoryCache {
    pub(super) val: Option<SymVal>,
    pub(super) last_key: ValKey,
    /// Matched category index, or `u16::MAX` when no category matched.
    pub(super) last_hit: u16,
}

/// Last-answer cache for a lookup processor.
#[derive(Debug, Clone, Default)]
pub(super) struct LookupCache {
    pub(super) last_key: ValKey,
    /// Matched entry index, `u16::MAX - 1` for default, or `u16::MAX` for miss.
    pub(super) last_hit: u16,
}

/// Symbolic value reference inside a compiled plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SymVal {
    Span(u16),
    Op(u16),
    ConstStr { start: u32, len: u32, plain: bool },
    RawMessage,
    InitService,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TargetFormat {
    /// `values::value_as_string` semantics (for `message` / `service` string coercion).
    ValueAsString,
    String,
    Integer,
    Float,
    Boolean,
}

impl TargetFormat {
    fn parse(fmt: &str) -> Option<Self> {
        match fmt.to_ascii_lowercase().as_str() {
            "string" => Some(Self::String),
            "integer" | "int" => Some(Self::Integer),
            "double" | "float" => Some(Self::Float),
            "boolean" | "bool" => Some(Self::Boolean),
            _ => None,
        }
    }
}

/// Compiled query evaluated directly on spans or op outputs without tree lookups.
#[derive(Debug, Clone)]
pub(super) enum PlanQuery {
    Const(bool),
    Not(Box<Self>),
    And(Vec<Self>),
    Or(Vec<Self>),
    ValTerm {
        val: SymVal,
        matcher: TermMatcher,
        /// Treat scalar numbers/booleans as strings (for non-`@` `message`/`service`/`status`).
        coerce_str: bool,
        last_key: ValKey,
        last_ans: bool,
    },
    MsgTerm {
        val: SymVal,
        matcher: TermMatcher,
        last_key: ValKey,
        last_ans: bool,
    },
}

impl PlanQuery {
    fn uses_only_inputs(&self) -> bool {
        match self {
            Self::Const(_) => true,
            Self::Not(inner) => inner.uses_only_inputs(),
            Self::And(items) | Self::Or(items) => items.iter().all(Self::uses_only_inputs),
            Self::ValTerm { val, .. } | Self::MsgTerm { val, .. } => !matches!(val, SymVal::Op(_)),
        }
    }

    fn collect_single_val(&self, found: &mut Option<SymVal>) -> bool {
        match self {
            Self::Const(_) => true,
            Self::Not(inner) => inner.collect_single_val(found),
            Self::And(items) | Self::Or(items) => items.iter().all(|e| e.collect_single_val(found)),
            Self::ValTerm { val, .. } | Self::MsgTerm { val, .. } => match *found {
                None => {
                    *found = Some(*val);
                    true
                }
                Some(prev) => prev == *val,
            },
        }
    }
}

fn single_val_of_guards(guards: &[(PlanQuery, bool)]) -> Option<SymVal> {
    if guards.is_empty() {
        return None;
    }
    let mut found = None;
    for (q, _) in guards {
        if !q.collect_single_val(&mut found) {
            return None;
        }
    }
    found
}

fn single_val_of_categories(cats: &[(u32, u32, bool, PlanQuery, bool)]) -> Option<SymVal> {
    if cats.is_empty() {
        return None;
    }
    let mut found = None;
    for (_, _, _, q, _) in cats {
        if !q.collect_single_val(&mut found) {
            return None;
        }
    }
    found
}

#[derive(Debug, Clone)]
pub(super) enum TemplatePart {
    Lit { start: u32, len: u32 },
    Val(SymVal),
}

#[derive(Debug, Clone)]
pub(super) enum PlanOp {
    Remap {
        src: SymVal,
        fmt: Option<TargetFormat>,
        prev: Option<SymVal>,
        sets_changed: bool,
        sets_specific: bool,
    },
    Date {
        sources: Vec<(SymVal, bool)>,
    },
    Status {
        sources: Vec<(SymVal, bool)>,
        parse_code: bool,
    },
    Service {
        sources: Vec<(SymVal, bool)>,
    },
    Category {
        categories: Vec<(u32, u32, bool, PlanQuery, bool)>,
        prev: Option<SymVal>,
        cache: CategoryCache,
    },
    Lookup {
        src: SymVal,
        entries: Vec<(String, u32, u32, bool)>,
        default_val: Option<(u32, u32, bool)>,
        prev: Option<SymVal>,
        cache: LookupCache,
    },
    StringBuilder {
        parts: Vec<TemplatePart>,
        replace_missing: bool,
        has_placeholder: bool,
        prev: Option<SymVal>,
    },
    Web {
        sources: Vec<SymVal>,
        is_ua: bool,
        flag: bool,
        /// When `target` already held a value (e.g. IIS `http.url_details.queryString`),
        /// an empty URL/UA result must fall back so the prior value is preserved.
        must_be_non_empty: bool,
    },
    QueryString {
        src: SymVal,
        /// False when overwritten by a later processor (e.g. IIS `url-parser`).
        live: bool,
    },
    AddTag {
        target_lower: String,
        src: SymVal,
        fmt: Option<TargetFormat>,
        sets_specific: bool,
    },
}

/// One output field emitted onto `EventTape`, already in exact `BTreeMap` DFS order.
#[derive(Debug, Clone, Copy)]
#[allow(clippy::struct_excessive_bools)]
pub(super) struct PlanOutput {
    pub(super) key_off: u32,
    pub(super) key_len: u32,
    pub(super) val: SymVal,
    /// Index into `scratch.out_vals` if computed in phase 1, else `u16::MAX` for direct spans/consts.
    pub(super) computed_slot: u16,
    pub(super) is_dynamic_obj: bool,
    pub(super) plain_key: bool,
    /// Mirrors `add_fields`'s `check_all` flag for dotted/empty keys.
    pub(super) check_all: bool,
    /// Bitmask (`BUILTIN_*`) if key is `hallow.log_type`, `status`, `trace_id`, or `span_id`.
    pub(super) builtin_kind: u8,
}

/// Outputs within a [`StaticBlock`] grouped by value kind so phase 2 writes each run in one tight loop.
#[derive(Debug, Clone, Default)]
pub(super) struct BlockRuns {
    pub(super) json_str: Vec<(u16, u16)>,
    pub(super) json_int: Vec<(u16, u16)>,
    pub(super) json_float: Vec<(u16, u16)>,
    pub(super) json_bool: Vec<(u16, u16)>,
    pub(super) kv_span: Vec<(u16, u16)>,
    pub(super) pos_str: Vec<(u16, u16)>,
    pub(super) pos_int: Vec<(u16, u16)>,
    pub(super) pos_other: Vec<(u16, u16)>,
    /// `(slot_in_block, comp_idx)` referencing `scratch.out_vals[comp_idx]`.
    pub(super) computed: Vec<(u16, u16)>,
}

/// Prebuilt contiguous template of static outputs copied into `EventTape` as one block.
#[derive(Debug, Clone)]
pub(super) struct StaticBlock {
    pub(super) out_start: u16,
    pub(super) template_fields: Vec<TapeField>,
    pub(super) template_plain: Vec<u8>,
    pub(super) key_offs: Vec<u32>,
    /// `(slot_in_block, val_slab_off, val_len)` for `ConstStr` values appended to `key_slab`.
    pub(super) const_vals: Vec<(u16, u32, u32)>,
    pub(super) runs: BlockRuns,
}

#[derive(Debug, Clone)]
pub(super) enum EmitChunk {
    StaticBlock(Box<StaticBlock>),
    Single(u16),
}

// ============================================================================
// Layout Verification (Full Key Comparison on Hash Hit)
// ============================================================================

fn encode_layout_sig(is_kv: bool, body: &[u8], scratch: &PlanScratch) -> Option<Vec<u8>> {
    if is_kv {
        let cap: usize = scratch
            .kv_spans
            .iter()
            .map(|s| 2 + usize::from(s.key_len))
            .sum();
        if cap > MAX_PLAN_SLAB_BYTES {
            return None;
        }
        let mut out = Vec::with_capacity(cap);
        for span in &scratch.kv_spans {
            out.extend_from_slice(&span.key_len.to_le_bytes());
            let s = span.key_start as usize;
            let e = s + usize::from(span.key_len);
            out.extend_from_slice(&body[s..e]);
        }
        return Some(out);
    }
    let mut out = Vec::with_capacity((scratch.json_spans.len() * 16).min(MAX_PLAN_SLAB_BYTES));
    for span in &scratch.json_spans {
        if out.len().saturating_add(5) > MAX_PLAN_SLAB_BYTES {
            return None;
        }
        out.extend_from_slice(&span.seg_len.to_le_bytes());
        out.extend_from_slice(&span.obj_id.to_le_bytes());
        out.push(span.layout_tag);
        let s0 = span.seg_start as usize;
        let s1 = s0 + usize::from(span.seg_len);
        for &seg in &scratch.span_segs[s0..s1] {
            let bytes = seg_bytes(seg, body, &scratch.key_unesc);
            if out.len().saturating_add(4 + bytes.len()) > MAX_PLAN_SLAB_BYTES {
                return None;
            }
            out.extend_from_slice(&seg.len.to_le_bytes());
            out.extend_from_slice(&seg.parent_obj_id.to_le_bytes());
            out.extend_from_slice(bytes);
        }
    }
    Some(out)
}

#[inline]
pub(super) fn verify_layout(
    plan: &CompiledPlan,
    mode: ScanMode<'_>,
    body: &[u8],
    scratch: &PlanScratch,
) -> bool {
    if let ScanMode::Positional {
        rule_idx,
        present_mask,
        ..
    } = mode
    {
        return matches!(
            plan.expect,
            PlanExpect::Positional {
                rule_idx: r,
                present_mask: m,
            } if r == rule_idx && m == present_mask
        );
    }
    let is_kv = matches!(mode, ScanMode::Kv(_));
    if matches!(plan.input_kind, PlanInputKind::Positional)
        || matches!(plan.input_kind, PlanInputKind::Kv { .. }) != is_kv
    {
        return false;
    }
    let sig = plan.layout_sig.as_slice();
    let mut off = 0usize;
    if is_kv {
        if scratch.kv_spans.len() != usize::from(plan.span_count) {
            return false;
        }
        for span in &scratch.kv_spans {
            if off + 2 > sig.len() {
                return false;
            }
            let expected_len = u16::from_le_bytes([sig[off], sig[off + 1]]);
            off += 2;
            if span.key_len != expected_len {
                return false;
            }
            let len = usize::from(expected_len);
            if off + len > sig.len() {
                return false;
            }
            let s = span.key_start as usize;
            if !bytes_eq_fast(&body[s..s + len], &sig[off..off + len]) {
                return false;
            }
            off += len;
        }
        return off == sig.len();
    }
    if scratch.json_spans.len() != usize::from(plan.span_count) {
        return false;
    }
    for span in &scratch.json_spans {
        if off + 5 > sig.len() {
            return false;
        }
        let seg_len = u16::from_le_bytes([sig[off], sig[off + 1]]);
        let obj_id = u16::from_le_bytes([sig[off + 2], sig[off + 3]]);
        let tag = sig[off + 4];
        off += 5;
        if span.seg_len != seg_len || span.obj_id != obj_id || span.layout_tag != tag {
            return false;
        }
        let s0 = span.seg_start as usize;
        let s1 = s0 + usize::from(span.seg_len);
        for &seg in &scratch.span_segs[s0..s1] {
            if off + 4 > sig.len() {
                return false;
            }
            let expected_len = u16::from_le_bytes([sig[off], sig[off + 1]]);
            let expected_parent = u16::from_le_bytes([sig[off + 2], sig[off + 3]]);
            off += 4;
            if seg.len != expected_len || seg.parent_obj_id != expected_parent {
                return false;
            }
            let len = usize::from(expected_len);
            if off + len > sig.len() {
                return false;
            }
            let got = seg_bytes(seg, body, &scratch.key_unesc);
            if !bytes_eq_fast(got, &sig[off..off + len]) {
                return false;
            }
            off += len;
        }
    }
    off == sig.len()
}

// ============================================================================
// Symbolic Planner (Runs Type Steps Once per Layout/Branch)
// ============================================================================

#[derive(Debug, Clone)]
enum SymNode {
    Object {
        obj_id: Option<u16>,
        /// True when this object came from input JSON (so it still exists even when empty).
        explicit_empty: bool,
        map: BTreeMap<String, Self>,
    },
    Leaf {
        val: SymVal,
        is_array: bool,
    },
    MaybeLeaf(SymVal),
    DynamicObj(u16),
}

fn node_certainly_exists(node: &SymNode) -> bool {
    match node {
        SymNode::Leaf { .. } => true,
        SymNode::MaybeLeaf(_) | SymNode::DynamicObj(_) => false,
        SymNode::Object {
            explicit_empty,
            map,
            ..
        } => *explicit_empty || map.values().any(node_certainly_exists),
    }
}

enum WriteTarget<'a> {
    NoOp,
    BlockedByAncestor,
    Absent,
    Existing(&'a SymNode),
}

#[derive(Clone, Copy)]
enum WriteSlot {
    Absent,
    Certain(SymVal),
    Maybe(SymVal),
}

impl WriteSlot {
    const fn prev(self) -> Option<SymVal> {
        match self {
            Self::Absent => None,
            Self::Certain(v) | Self::Maybe(v) => Some(v),
        }
    }

    const fn into_node(self, op_idx: u16) -> SymNode {
        match self {
            Self::Certain(_) => SymNode::Leaf {
                val: SymVal::Op(op_idx),
                is_array: false,
            },
            Self::Absent | Self::Maybe(_) => SymNode::MaybeLeaf(SymVal::Op(op_idx)),
        }
    }
}

#[allow(clippy::struct_excessive_bools)]
struct SymState {
    tree: BTreeMap<String, SymNode>,
    ops: Vec<PlanOp>,
    const_slab: String,
    guards: Vec<(PlanQuery, bool)>,
    message: SymVal,
    message_is_str: bool,
    status: Option<SymVal>,
    service: Option<SymVal>,
    service_is_str: bool,
    init_service_sym: Option<SymVal>,
    trace_id: Option<SymVal>,
    span_id: Option<SymVal>,
    has_service_op: bool,
    has_tag_ops: bool,
    last_date_sources: Option<Vec<SymVal>>,
    static_any_grok_matched: bool,
    static_non_catchall_grok: bool,
    static_grok_extracted: usize,
    static_any_changed: bool,
    static_specific_changes: u32,
    initial_custom_non_empty: bool,
    kv_grok_consumed: bool,
}

impl SymState {
    const fn new(kv_grok_consumed: bool) -> Self {
        Self {
            tree: BTreeMap::new(),
            ops: Vec::new(),
            const_slab: String::new(),
            guards: Vec::new(),
            message: SymVal::RawMessage,
            message_is_str: true,
            status: None,
            service: Some(SymVal::InitService),
            service_is_str: true,
            init_service_sym: Some(SymVal::InitService),
            trace_id: None,
            span_id: None,
            has_service_op: false,
            has_tag_ops: false,
            last_date_sources: None,
            static_any_grok_matched: false,
            static_non_catchall_grok: false,
            static_grok_extracted: 0,
            static_any_changed: false,
            static_specific_changes: 0,
            initial_custom_non_empty: false,
            kv_grok_consumed,
        }
    }

    fn push_const(&mut self, s: &str) -> Result<(u32, u32, bool), ()> {
        if self.const_slab.len().saturating_add(s.len()) > MAX_PLAN_SLAB_BYTES {
            return Err(());
        }
        let start = u32::try_from(self.const_slab.len()).map_err(|_| ())?;
        let len = u32::try_from(s.len()).map_err(|_| ())?;
        self.const_slab.push_str(s);
        let plain = is_plain_json_bytes(s.as_bytes());
        Ok((start, len, plain))
    }

    fn push_op(&mut self, op: PlanOp) -> Result<u16, ()> {
        let idx = u16::try_from(self.ops.len()).map_err(|_| ())?;
        self.ops.push(op);
        Ok(idx)
    }

    const fn mark_changed(&mut self, specific: bool) {
        self.static_any_changed = true;
        if specific {
            self.static_specific_changes = self.static_specific_changes.saturating_add(1);
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_plan(
    type_id: &[u8],
    compiled: &CompiledLogType,
    ocsf: bool,
    mode: ScanMode<'_>,
    layout_hash: u64,
    body: &[u8],
    init_service: Option<&str>,
    scratch: &PlanScratch,
) -> PlanEntry {
    let raw_count = match mode {
        ScanMode::Kv(_) => scratch.kv_spans.len(),
        ScanMode::Json => scratch.json_spans.len(),
        ScanMode::Positional { .. } => scratch.pos_spans.len(),
    };
    let Ok(span_count) = u16::try_from(raw_count) else {
        return PlanEntry::Fallback;
    };
    let (input_kind, expect, layout_sig) = match mode {
        ScanMode::Kv(info) => {
            let Some(kv_exp) = build_kv_expect(body, scratch) else {
                return PlanEntry::Fallback;
            };
            let Some(sig) = encode_layout_sig(true, body, scratch) else {
                return PlanEntry::Fallback;
            };
            (
                PlanInputKind::Kv {
                    keeps_zeros: info.kv.keeps_zeros,
                },
                PlanExpect::Kv(kv_exp),
                sig,
            )
        }
        ScanMode::Json => {
            let Some(json_exp) = build_json_expect(body, scratch) else {
                return PlanEntry::Fallback;
            };
            let Some(sig) = encode_layout_sig(false, body, scratch) else {
                return PlanEntry::Fallback;
            };
            (PlanInputKind::Json, PlanExpect::Json(json_exp), sig)
        }
        ScanMode::Positional {
            rule_idx,
            present_mask,
            ..
        } => (
            PlanInputKind::Positional,
            PlanExpect::Positional {
                rule_idx,
                present_mask,
            },
            Vec::new(),
        ),
    };
    let branch = compile_branch(type_id, compiled, ocsf, mode, body, init_service, scratch);
    if matches!(branch, BranchOutcome::Fallback { ref guards, .. } if guards.is_empty()) {
        return PlanEntry::Fallback;
    }
    PlanEntry::Compiled(CompiledPlan {
        input_kind,
        layout_hash,
        layout_sig,
        expect,
        span_count,
        type_id_plain: is_plain_json_bytes(type_id),
        branches: vec![branch],
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn select_or_compile_branch(
    plan: &mut CompiledPlan,
    type_id: &[u8],
    compiled: &CompiledLogType,
    ocsf: bool,
    mode: ScanMode<'_>,
    body: &[u8],
    init_service: Option<&str>,
    scratch: &mut PlanScratch,
) -> Option<usize> {
    for (idx, branch) in plan.branches.iter_mut().enumerate() {
        let (guards, guard_cache, const_slab, is_plan) = match branch {
            BranchOutcome::Plan(b) => {
                let b = b.as_mut();
                (
                    b.guards.as_mut_slice(),
                    &mut b.guard_cache,
                    b.const_slab.as_str(),
                    true,
                )
            }
            BranchOutcome::Fallback {
                guards,
                guard_cache,
                const_slab,
            } => (
                guards.as_mut_slice(),
                guard_cache,
                const_slab.as_str(),
                false,
            ),
        };
        let env = EvalEnv {
            input_kind: plan.input_kind,
            body,
            const_slab,
            init_service,
        };
        if guards_match_cached(guards, guard_cache, env, scratch) {
            return is_plan.then_some(idx);
        }
    }
    if plan.branches.len() >= MAX_BRANCHES_PER_PLAN {
        return None;
    }
    // Predicted JSON scans omit `span_segs` on the hot path; repopulate from `json_marks`
    // only on the rare cold path when compiling a new guard branch.
    if plan.input_kind == PlanInputKind::Json
        && scratch.span_segs.is_empty()
        && !scratch.json_spans.is_empty()
    {
        walk_json_marks_hash(body, scratch)?;
    }
    let outcome = compile_branch(type_id, compiled, ocsf, mode, body, init_service, scratch);
    let is_plan = matches!(outcome, BranchOutcome::Plan(_));
    let idx = plan.branches.len();
    plan.branches.push(outcome);
    is_plan.then_some(idx)
}

fn compile_branch(
    type_id: &[u8],
    compiled: &CompiledLogType,
    ocsf: bool,
    mode: ScanMode<'_>,
    body: &[u8],
    init_service: Option<&str>,
    scratch: &PlanScratch,
) -> BranchOutcome {
    let (input_kind, mut sym) = match mode {
        ScanMode::Kv(info) => (
            PlanInputKind::Kv {
                keeps_zeros: info.kv.keeps_zeros,
            },
            SymState::new(false),
        ),
        ScanMode::Positional { .. } => (PlanInputKind::Positional, SymState::new(false)),
        ScanMode::Json => {
            let mut sym = SymState::new(true);
            if seed_json_sym_state(&mut sym, body, scratch).is_err() {
                return BranchOutcome::Fallback {
                    guards: Vec::new(),
                    guard_cache: SingleValGuardCache::default(),
                    const_slab: String::new(),
                };
            }
            (PlanInputKind::Json, sym)
        }
    };
    let res = run_sym_processors(
        &compiled.processors,
        &mut sym,
        input_kind,
        mode,
        body,
        init_service,
        scratch,
    );
    finish_branch(res, sym, type_id, compiled, ocsf, input_kind, mode, scratch)
}

fn seed_json_sym_state(sym: &mut SymState, body: &[u8], scratch: &PlanScratch) -> Result<(), ()> {
    // Build initial JSON tree mirroring `serde_json::from_str` + `reset_event`.
    for (idx, span) in scratch.json_spans.iter().enumerate() {
        let span_idx = u16::try_from(idx).map_err(|_| ())?;
        let s0 = span.seg_start as usize;
        let s1 = s0 + usize::from(span.seg_len);
        let segs = &scratch.span_segs[s0..s1];
        if segs.is_empty() {
            continue;
        }
        let node = match span.kind {
            JsonKind::Null | JsonKind::EmptyArray => {
                insert_json_leaf(&mut sym.tree, segs, body, &scratch.key_unesc, None);
                continue;
            }
            JsonKind::EmptyObj => SymNode::Object {
                obj_id: Some(span.obj_id),
                explicit_empty: true,
                map: BTreeMap::new(),
            },
            JsonKind::Array => SymNode::Leaf {
                val: SymVal::Span(span_idx),
                is_array: true,
            },
            JsonKind::Str | JsonKind::Int | JsonKind::Float | JsonKind::Bool(_) => SymNode::Leaf {
                val: SymVal::Span(span_idx),
                is_array: false,
            },
        };
        insert_json_leaf(&mut sym.tree, segs, body, &scratch.key_unesc, Some(node));
    }

    // Mirror `reset_event` top-level `message`, `status`, `service`, `timestamp` before null strip.
    if let Some(SymNode::Leaf {
        val: SymVal::Span(s_idx),
        is_array: false,
    }) = sym.tree.get("message").cloned()
        && scratch.json_spans[usize::from(s_idx)].layout_tag == 1
    {
        sym.message = SymVal::Span(s_idx);
        sym.message_is_str = true;
        sym.tree.remove("message");
    }
    if let Some(SymNode::Leaf {
        val: SymVal::Span(s_idx),
        is_array: false,
    }) = sym.tree.get("status").cloned()
        && scratch.json_spans[usize::from(s_idx)].layout_tag == 1
    {
        let op_idx = sym.push_op(PlanOp::Status {
            sources: vec![(SymVal::Span(s_idx), false)],
            parse_code: false,
        })?;
        sym.status = Some(SymVal::Op(op_idx));
    }
    if let Some(SymNode::Leaf {
        val: SymVal::Span(s_idx),
        is_array: false,
    }) = sym.tree.get("service").cloned()
        && scratch.json_spans[usize::from(s_idx)].layout_tag == 1
    {
        sym.service = Some(SymVal::Span(s_idx));
        sym.init_service_sym = Some(SymVal::Span(s_idx));
        sym.service_is_str = true;
    }
    if let Some(SymNode::Leaf {
        val: sv,
        is_array: false,
    }) = sym.tree.get("timestamp").cloned()
    {
        let _ = sym.push_op(PlanOp::Date {
            sources: vec![(sv, false)],
        })?;
        sym.last_date_sources = Some(vec![sv]);
    }

    sym.initial_custom_non_empty = !sym.tree.is_empty();
    Ok(())
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn finish_branch(
    res: Result<(), ()>,
    mut sym: SymState,
    type_id: &[u8],
    compiled: &CompiledLogType,
    ocsf: bool,
    input_kind: PlanInputKind,
    mode: ScanMode<'_>,
    scratch: &PlanScratch,
) -> BranchOutcome {
    let guard_cache = SingleValGuardCache {
        val: single_val_of_guards(&sym.guards),
        ..SingleValGuardCache::default()
    };
    if res.is_err() {
        return BranchOutcome::Fallback {
            guards: sym.guards,
            guard_cache,
            const_slab: sym.const_slab,
        };
    }
    if !ocsf {
        sym.tree.remove("ocsf");
    }
    let Ok(type_id_len) = u32::try_from(type_id.len()) else {
        return BranchOutcome::Fallback {
            guards: sym.guards,
            guard_cache,
            const_slab: sym.const_slab,
        };
    };
    if SLAB_BUILTIN_PREFIX.len().saturating_add(type_id.len()) > MAX_PLAN_SLAB_BYTES {
        return BranchOutcome::Fallback {
            guards: sym.guards,
            guard_cache,
            const_slab: sym.const_slab,
        };
    }
    let mut key_slab = Vec::with_capacity(
        (SLAB_BUILTIN_PREFIX.len() + type_id.len() + sym.tree.len() * 16).min(MAX_PLAN_SLAB_BYTES),
    );
    key_slab.extend_from_slice(SLAB_BUILTIN_PREFIX);
    key_slab.extend_from_slice(type_id);
    let mut outputs = Vec::with_capacity(sym.tree.len() * 2);
    let mut path = String::with_capacity(64);
    let mut empty_root = false;
    if flatten_sym_tree(
        &sym.tree,
        &mut path,
        &mut empty_root,
        false,
        &mut key_slab,
        &mut outputs,
    )
    .is_err()
    {
        return BranchOutcome::Fallback {
            guards: sym.guards,
            guard_cache,
            const_slab: sym.const_slab,
        };
    }
    for (op_idx, op) in sym.ops.iter_mut().enumerate() {
        if let PlanOp::QueryString { live, .. } = op {
            let target = u16::try_from(op_idx).ok().map(SymVal::Op);
            *live =
                target.is_some_and(|sv| outputs.iter().any(|o| o.is_dynamic_obj && o.val == sv));
        }
    }

    let pos_rule = match mode {
        ScanMode::Positional {
            parser, rule_idx, ..
        } => parser.positional_rule(usize::from(rule_idx)),
        ScanMode::Json | ScanMode::Kv(_) => None,
    };
    let mut computed_outputs: Vec<u16> = Vec::new();
    let mut emit_chunks: Vec<EmitChunk> = Vec::new();
    let mut cur_block: Option<StaticBlock> = None;

    for (out_idx, out) in outputs.iter_mut().enumerate() {
        let Ok(out_idx_u16) = u16::try_from(out_idx) else {
            return BranchOutcome::Fallback {
                guards: sym.guards,
                guard_cache,
                const_slab: sym.const_slab,
            };
        };
        let needs_compute = out.is_dynamic_obj
            || match out.val {
                SymVal::Op(_) | SymVal::RawMessage | SymVal::InitService => true,
                SymVal::ConstStr { .. } => false,
                SymVal::Span(span_idx) => match input_kind {
                    PlanInputKind::Json => !matches!(
                        scratch.json_spans[usize::from(span_idx)].kind,
                        JsonKind::Str | JsonKind::Int | JsonKind::Float | JsonKind::Bool(_)
                    ),
                    PlanInputKind::Kv { .. } | PlanInputKind::Positional => false,
                },
            };
        if needs_compute {
            let Ok(comp_idx) = u16::try_from(computed_outputs.len()) else {
                return BranchOutcome::Fallback {
                    guards: sym.guards,
                    guard_cache,
                    const_slab: sym.const_slab,
                };
            };
            computed_outputs.push(out_idx_u16);
            out.computed_slot = comp_idx;
        } else {
            out.computed_slot = u16::MAX;
        }

        let block_eligible = !out.is_dynamic_obj
            && !out.check_all
            && out.builtin_kind == 0
            && out.key_len > 0
            && (out.key_len as usize) <= MAX_KEY_BYTES;
        if !block_eligible {
            if let Some(blk) = cur_block.take() {
                emit_chunks.push(EmitChunk::StaticBlock(Box::new(blk)));
            }
            emit_chunks.push(EmitChunk::Single(out_idx_u16));
            continue;
        }

        let blk = cur_block.get_or_insert_with(|| StaticBlock {
            out_start: out_idx_u16,
            template_fields: Vec::new(),
            template_plain: Vec::new(),
            key_offs: Vec::new(),
            const_vals: Vec::new(),
            runs: BlockRuns::default(),
        });
        let Ok(slot) = u16::try_from(blk.template_fields.len()) else {
            if let Some(done) = cur_block.take() {
                emit_chunks.push(EmitChunk::StaticBlock(Box::new(done)));
            }
            emit_chunks.push(EmitChunk::Single(out_idx_u16));
            continue;
        };
        blk.key_offs.push(out.key_off);
        blk.template_fields.push(TapeField {
            key: ByteRange {
                start: out.key_off,
                len: out.key_len,
            },
            value: FieldValue::Null,
            active: true,
        });
        if out.computed_slot != u16::MAX {
            blk.template_plain.push(plain_flags(out.plain_key, false));
            blk.runs.computed.push((slot, out.computed_slot));
        } else if let SymVal::ConstStr { start, len, plain } = out.val {
            let val_off = if len == 0 {
                0
            } else {
                let s = start as usize;
                let e = s + len as usize;
                if key_slab.len().saturating_add(len as usize) > MAX_PLAN_SLAB_BYTES {
                    return BranchOutcome::Fallback {
                        guards: sym.guards,
                        guard_cache,
                        const_slab: sym.const_slab,
                    };
                }
                let Ok(off) = u32::try_from(key_slab.len()) else {
                    return BranchOutcome::Fallback {
                        guards: sym.guards,
                        guard_cache,
                        const_slab: sym.const_slab,
                    };
                };
                key_slab.extend_from_slice(&sym.const_slab.as_bytes()[s..e]);
                off
            };
            blk.const_vals.push((slot, val_off, len));
            blk.template_plain.push(plain_flags(out.plain_key, plain));
        } else if let SymVal::Span(span_idx) = out.val {
            blk.template_plain.push(plain_flags(out.plain_key, true));
            match input_kind {
                PlanInputKind::Json => match scratch.json_spans[usize::from(span_idx)].kind {
                    JsonKind::Str => blk.runs.json_str.push((slot, span_idx)),
                    JsonKind::Int => blk.runs.json_int.push((slot, span_idx)),
                    JsonKind::Float => blk.runs.json_float.push((slot, span_idx)),
                    JsonKind::Bool(_) => blk.runs.json_bool.push((slot, span_idx)),
                    _ => {}
                },
                PlanInputKind::Kv { .. } => {
                    blk.runs.kv_span.push((slot, span_idx));
                }
                PlanInputKind::Positional => {
                    let binding = pos_rule.and_then(|r| r.bindings.get(usize::from(span_idx)));
                    match binding {
                        Some(b)
                            if matches!(b.filter, PosFilter::None | PosFilter::NullIf(_))
                                && matches!(b.kind, PosValKind::Str) =>
                        {
                            blk.runs.pos_str.push((slot, span_idx));
                        }
                        Some(b)
                            if (matches!(b.filter, PosFilter::None | PosFilter::NullIf(_))
                                && matches!(b.kind, PosValKind::Integer | PosValKind::Date))
                                || matches!(b.filter, PosFilter::Integer) =>
                        {
                            blk.runs.pos_int.push((slot, span_idx));
                        }
                        _ => blk.runs.pos_other.push((slot, span_idx)),
                    }
                }
            }
        }
    }
    if let Some(blk) = cur_block.take() {
        emit_chunks.push(EmitChunk::StaticBlock(Box::new(blk)));
    }

    BranchOutcome::Plan(Box::new(BranchPlan {
        guards: sym.guards,
        guard_cache,
        ops: sym.ops,
        key_slab,
        type_id_len,
        last_slab: None,
        template_slab_start: None,
        const_slab: sym.const_slab,
        outputs,
        computed_outputs,
        emit_chunks,
        last_init: None,
        direct: DirectEmitSlot::Unbuilt,
        message: sym.message,
        trace_id: sym.trace_id,
        span_id: sym.span_id,
        init_service_sym: sym.init_service_sym,
        static_any_grok_matched: sym.static_any_grok_matched,
        static_non_catchall_grok: sym.static_non_catchall_grok,
        static_grok_extracted: sym.static_grok_extracted,
        static_any_changed: sym.static_any_changed,
        static_specific_changes: sym.static_specific_changes,
        initial_custom_non_empty: sym.initial_custom_non_empty,
        has_message_grok: compiled.has_message_grok,
        json_hint: compiled.json_hint,
    }))
}

fn insert_json_leaf(
    root: &mut BTreeMap<String, SymNode>,
    segs: &[JsonSeg],
    body: &[u8],
    key_unesc: &[u8],
    leaf: Option<SymNode>,
) {
    let Some((last, parents)) = segs.split_last() else {
        return;
    };
    let mut cur = root;
    for (depth, &seg) in parents.iter().enumerate() {
        let Ok(name) = std::str::from_utf8(seg_bytes(seg, body, key_unesc)) else {
            return;
        };
        let child_obj_id = segs[depth + 1].parent_obj_id;
        let entry = cur
            .entry(name.to_owned())
            .or_insert_with(|| SymNode::Object {
                obj_id: Some(child_obj_id),
                explicit_empty: true,
                map: BTreeMap::new(),
            });
        let needs_replace = match entry {
            SymNode::Object { obj_id, .. } => *obj_id != Some(child_obj_id),
            _ => true,
        };
        if needs_replace {
            *entry = SymNode::Object {
                obj_id: Some(child_obj_id),
                explicit_empty: true,
                map: BTreeMap::new(),
            };
        }
        let SymNode::Object { map, .. } = entry else {
            return;
        };
        cur = map;
    }
    let Ok(leaf_name) = std::str::from_utf8(seg_bytes(*last, body, key_unesc)) else {
        return;
    };
    match leaf {
        Some(node) => {
            cur.insert(leaf_name.to_owned(), node);
        }
        None => {
            // `null` or `[]` overwrites any earlier duplicate key and is then stripped.
            cur.remove(leaf_name);
        }
    }
}

fn flatten_sym_tree(
    map: &BTreeMap<String, SymNode>,
    path: &mut String,
    empty_root: &mut bool,
    dotted: bool,
    key_slab: &mut Vec<u8>,
    outputs: &mut Vec<PlanOutput>,
) -> Result<(), ()> {
    let length = path.len();
    for (name, node) in map {
        if length == 0 && name.is_empty() {
            *empty_root = true;
        }
        let check_all = dotted || *empty_root || name.is_empty() || name.contains('.');
        if length > 0 {
            path.push('.');
        }
        path.push_str(name);
        match node {
            SymNode::Object { map: inner, .. } => {
                flatten_sym_tree(inner, path, empty_root, check_all, key_slab, outputs)?;
            }
            SymNode::Leaf { val, .. } | SymNode::MaybeLeaf(val) => {
                if !path.is_empty() {
                    push_plan_output(path, *val, false, check_all, key_slab, outputs)?;
                }
            }
            SymNode::DynamicObj(op_idx) => {
                if !path.is_empty() {
                    push_plan_output(
                        path,
                        SymVal::Op(*op_idx),
                        true,
                        check_all,
                        key_slab,
                        outputs,
                    )?;
                }
            }
        }
        path.truncate(length);
    }
    Ok(())
}

fn push_plan_output(
    path: &str,
    val: SymVal,
    is_dynamic_obj: bool,
    check_all: bool,
    key_slab: &mut Vec<u8>,
    outputs: &mut Vec<PlanOutput>,
) -> Result<(), ()> {
    let bytes = path.as_bytes();
    if key_slab.len().saturating_add(bytes.len()) > MAX_PLAN_SLAB_BYTES {
        return Err(());
    }
    let key_off = u32::try_from(key_slab.len()).map_err(|_| ())?;
    let key_len = u32::try_from(bytes.len()).map_err(|_| ())?;
    key_slab.extend_from_slice(bytes);
    let plain_key = is_plain_json_bytes(bytes);
    let builtin_kind = builtin_kind_for(bytes);
    outputs.push(PlanOutput {
        key_off,
        key_len,
        val,
        computed_slot: u16::MAX,
        is_dynamic_obj,
        plain_key,
        check_all,
        builtin_kind,
    });
    Ok(())
}

fn collect_scalar_sources(
    tree: &BTreeMap<String, SymNode>,
    sources: &[String],
    stop_at_certain: bool,
) -> Result<(Vec<(SymVal, bool)>, bool), ()> {
    let mut resolved = Vec::new();
    let mut hit_certain = false;
    for src in sources {
        match sym_lookup(tree, src)? {
            None | Some(SymNode::Object { .. } | SymNode::Leaf { is_array: true, .. }) => {}
            Some(SymNode::DynamicObj(_)) => return Err(()),
            Some(SymNode::Leaf {
                val,
                is_array: false,
            }) => {
                resolved.push((*val, !is_generic_source_field(src)));
                if stop_at_certain {
                    hit_certain = true;
                    break;
                }
            }
            Some(SymNode::MaybeLeaf(val)) => {
                resolved.push((*val, !is_generic_source_field(src)));
            }
        }
    }
    Ok((resolved, hit_certain))
}

fn take_first_scalar_source(
    sym: &mut SymState,
    sources: &[String],
) -> Result<Option<(SymVal, bool)>, ()> {
    for src in sources {
        match sym_lookup(&sym.tree, src)? {
            None | Some(SymNode::Object { .. } | SymNode::Leaf { is_array: true, .. }) => {
                let _ = sym_remove(&mut sym.tree, src);
            }
            Some(SymNode::DynamicObj(_) | SymNode::MaybeLeaf(_)) => return Err(()),
            Some(SymNode::Leaf {
                is_array: false, ..
            }) => {
                if let Some(SymNode::Leaf { val, .. }) = sym_remove(&mut sym.tree, src) {
                    return Ok(Some((val, !is_generic_source_field(src))));
                }
            }
        }
    }
    Ok(None)
}

fn set_op_target(
    sym: &mut SymState,
    target: &str,
    certain: bool,
    make_op: impl FnOnce(Option<SymVal>) -> PlanOp,
) -> Result<(), ()> {
    if certain {
        let op_idx = sym.push_op(make_op(None))?;
        sym_set(
            &mut sym.tree,
            target,
            SymNode::Leaf {
                val: SymVal::Op(op_idx),
                is_array: false,
            },
        )
    } else {
        let slot = prepare_conditional_write(&sym.tree, target)?;
        let op_idx = sym.push_op(make_op(slot.prev()))?;
        sym_set(&mut sym.tree, target, slot.into_node(op_idx))
    }
}

fn ensure_str_sym(sym: &mut SymState, val: SymVal, is_str: bool) -> Result<SymVal, ()> {
    if is_str {
        return Ok(val);
    }
    Ok(SymVal::Op(sym.push_op(PlanOp::Remap {
        src: val,
        fmt: Some(TargetFormat::ValueAsString),
        prev: None,
        sets_changed: false,
        sets_specific: false,
    })?))
}

#[allow(clippy::too_many_lines)]
fn run_sym_processors(
    procs: &[CompiledProcessor],
    sym: &mut SymState,
    input_kind: PlanInputKind,
    mode: ScanMode<'_>,
    body: &[u8],
    init_service: Option<&str>,
    scratch: &PlanScratch,
) -> Result<(), ()> {
    for proc in procs {
        match proc {
            CompiledProcessor::Pipeline { filter, processors } => {
                let take = if let Some(q) = filter {
                    match compile_query(q, sym)? {
                        PlanQuery::Const(b) => b,
                        mut other => {
                            if !other.uses_only_inputs() {
                                return Err(());
                            }
                            let env = EvalEnv {
                                input_kind,
                                body,
                                const_slab: &sym.const_slab,
                                init_service,
                            };
                            let outcome = eval_input_query(&mut other, env, scratch);
                            sym.guards.push((other, outcome));
                            outcome
                        }
                    }
                } else {
                    true
                };
                if take {
                    run_sym_processors(
                        processors,
                        sym,
                        input_kind,
                        mode,
                        body,
                        init_service,
                        scratch,
                    )?;
                }
            }
            CompiledProcessor::Grok { source, parser } => {
                if source == "message" {
                    if sym.kv_grok_consumed
                        || sym.message != SymVal::RawMessage
                        || !sym.tree.is_empty()
                    {
                        return Err(());
                    }
                    match mode {
                        ScanMode::Kv(info) => {
                            let this_kv = parser.kv_rule_info().ok_or(())?;
                            if !std::ptr::eq(this_kv.kv, info.kv) {
                                return Err(());
                            }
                            sym.kv_grok_consumed = true;
                            for (idx, span) in scratch.kv_spans.iter().enumerate() {
                                let span_idx = u16::try_from(idx).map_err(|_| ())?;
                                let ks = span.key_start as usize;
                                let ke = ks + usize::from(span.key_len);
                                let key = std::str::from_utf8(&body[ks..ke]).map_err(|_| ())?;
                                sym_set(
                                    &mut sym.tree,
                                    key,
                                    SymNode::Leaf {
                                        val: SymVal::Span(span_idx),
                                        is_array: false,
                                    },
                                )?;
                            }
                            let extracted = sym.tree.len();
                            if extracted == 0 {
                                return Err(());
                            }
                            sym.static_any_grok_matched = true;
                            sym.static_grok_extracted =
                                sym.static_grok_extracted.saturating_add(extracted);
                            if !info.is_catch_all {
                                sym.static_non_catchall_grok = true;
                            }
                            sym.mark_changed(!info.is_catch_all || extracted > 0);
                        }
                        ScanMode::Positional {
                            parser: matched_parser,
                            rule_idx,
                            is_catch_all,
                            ..
                        } => {
                            if !std::ptr::eq(parser, matched_parser) {
                                return Err(());
                            }
                            let pos_rule =
                                parser.positional_rule(usize::from(rule_idx)).ok_or(())?;
                            sym.kv_grok_consumed = true;
                            for (idx, (binding, span)) in
                                pos_rule.bindings.iter().zip(&scratch.pos_spans).enumerate()
                            {
                                if !span.present {
                                    continue;
                                }
                                let span_idx = u16::try_from(idx).map_err(|_| ())?;
                                if matches!(span.val, PosVal::QueryString) {
                                    let op_idx = sym.push_op(PlanOp::QueryString {
                                        src: SymVal::Span(span_idx),
                                        live: true,
                                    })?;
                                    sym_set(
                                        &mut sym.tree,
                                        &binding.dest,
                                        SymNode::DynamicObj(op_idx),
                                    )?;
                                } else {
                                    sym_set(
                                        &mut sym.tree,
                                        &binding.dest,
                                        SymNode::Leaf {
                                            val: SymVal::Span(span_idx),
                                            is_array: false,
                                        },
                                    )?;
                                }
                            }
                            let extracted = sym.tree.len();
                            sym.static_any_grok_matched = true;
                            sym.static_grok_extracted =
                                sym.static_grok_extracted.saturating_add(extracted);
                            if !is_catch_all {
                                sym.static_non_catchall_grok = true;
                            }
                            sym.mark_changed(!is_catch_all || extracted > 0);
                        }
                        ScanMode::Json => return Err(()),
                    }
                } else {
                    // Grok on an absent or non-scalar non-message field is a guaranteed no-op.
                    if !matches!(
                        sym_lookup(&sym.tree, source)?,
                        None | Some(SymNode::Object { .. } | SymNode::Leaf { is_array: true, .. })
                    ) {
                        return Err(());
                    }
                }
            }
            CompiledProcessor::AttributeRemapper {
                sources,
                source_is_tag,
                target,
                target_is_tag,
                preserve_source,
                override_on_conflict,
                target_format,
            } => {
                sym_attribute_remapper(
                    sym,
                    sources,
                    *source_is_tag,
                    target,
                    *target_is_tag,
                    *preserve_source,
                    *override_on_conflict,
                    target_format.as_deref(),
                )?;
            }
            CompiledProcessor::DateRemapper { sources } => {
                let (resolved, _) = collect_scalar_sources(&sym.tree, sources, false)?;
                if !resolved.is_empty() {
                    let syms_only: Vec<SymVal> = resolved.iter().map(|&(v, _)| v).collect();
                    let all_generic = resolved.iter().all(|&(_, non_gen)| !non_gen);
                    if all_generic && sym.last_date_sources.as_ref() == Some(&syms_only) {
                        continue;
                    }
                    sym.last_date_sources = Some(syms_only);
                    let _ = sym.push_op(PlanOp::Date { sources: resolved })?;
                }
            }
            CompiledProcessor::StatusRemapper { sources } => {
                let (resolved, _) = collect_scalar_sources(&sym.tree, sources, false)?;
                if !resolved.is_empty() {
                    let op_idx = sym.push_op(PlanOp::Status {
                        sources: resolved,
                        parse_code: true,
                    })?;
                    sym.status = Some(SymVal::Op(op_idx));
                }
            }
            CompiledProcessor::ServiceRemapper { sources } => {
                let (resolved, hit_certain) = collect_scalar_sources(&sym.tree, sources, true)?;
                if !resolved.is_empty() {
                    if hit_certain
                        && let &[(sv, non_gen)] = resolved.as_slice()
                        && !sym.has_service_op
                        && !matches!(sv, SymVal::Op(_))
                    {
                        sym.service = Some(sv);
                        sym.init_service_sym = Some(sv);
                        sym.service_is_str = matches!(
                            sv,
                            SymVal::ConstStr { .. } | SymVal::RawMessage | SymVal::InitService
                        );
                        if non_gen {
                            sym.mark_changed(true);
                        }
                        continue;
                    }
                    let op_idx = sym.push_op(PlanOp::Service { sources: resolved })?;
                    sym.service = Some(SymVal::Op(op_idx));
                    sym.service_is_str = true;
                    sym.has_service_op = true;
                }
            }
            CompiledProcessor::MessageRemapper { sources } => {
                if let Some((val, non_gen)) = take_first_scalar_source(sym, sources)? {
                    sym.message = val;
                    sym.message_is_str = matches!(
                        val,
                        SymVal::ConstStr { .. } | SymVal::RawMessage | SymVal::InitService
                    );
                    if non_gen {
                        sym.mark_changed(true);
                    }
                }
            }
            CompiledProcessor::TraceIdRemapper { sources } => {
                if let Some((val, _)) = take_first_scalar_source(sym, sources)? {
                    sym.trace_id = Some(val);
                    sym.mark_changed(true);
                }
            }
            CompiledProcessor::SpanIdRemapper { sources } => {
                if let Some((val, _)) = take_first_scalar_source(sym, sources)? {
                    sym.span_id = Some(val);
                    sym.mark_changed(true);
                }
            }
            CompiledProcessor::Category { target, categories } => {
                let mut compiled_cats = Vec::new();
                let mut always_matched = false;
                for (name, query) in categories {
                    let is_match_all = matches!(query, QueryExpr::MatchAll);
                    match compile_query(query, sym)? {
                        PlanQuery::Const(false) => {}
                        PlanQuery::Const(true) => {
                            let (cs, cl, plain) = sym.push_const(name)?;
                            if compiled_cats.is_empty() {
                                sym_set(
                                    &mut sym.tree,
                                    target,
                                    SymNode::Leaf {
                                        val: SymVal::ConstStr {
                                            start: cs,
                                            len: cl,
                                            plain,
                                        },
                                        is_array: false,
                                    },
                                )?;
                                if !is_match_all {
                                    sym.mark_changed(true);
                                }
                                always_matched = true;
                                break;
                            }
                            compiled_cats.push((
                                cs,
                                cl,
                                plain,
                                PlanQuery::Const(true),
                                is_match_all,
                            ));
                            always_matched = true;
                            break;
                        }
                        other => {
                            let (cs, cl, plain) = sym.push_const(name)?;
                            compiled_cats.push((cs, cl, plain, other, is_match_all));
                        }
                    }
                }
                if !compiled_cats.is_empty() {
                    let cache = CategoryCache {
                        val: single_val_of_categories(&compiled_cats),
                        last_key: ValKey::default(),
                        last_hit: u16::MAX,
                    };
                    set_op_target(sym, target, always_matched, |prev| PlanOp::Category {
                        categories: compiled_cats,
                        prev,
                        cache,
                    })?;
                }
            }
            CompiledProcessor::Lookup {
                source,
                target,
                table,
                default_lookup,
            } => {
                let (val, is_certain) = match sym_lookup(&sym.tree, source)? {
                    None | Some(SymNode::Object { .. } | SymNode::Leaf { is_array: true, .. }) => {
                        continue;
                    }
                    Some(SymNode::DynamicObj(_)) => return Err(()),
                    Some(SymNode::Leaf {
                        val,
                        is_array: false,
                    }) => (*val, default_lookup.is_some()),
                    Some(SymNode::MaybeLeaf(val)) => (*val, false),
                };
                let mut entries = Vec::with_capacity(table.len());
                for (k, v) in table {
                    let (cs, cl, plain) = sym.push_const(v)?;
                    entries.push((k.clone(), cs, cl, plain));
                }
                let default_val = match default_lookup {
                    Some(d) => Some(sym.push_const(d)?),
                    None => None,
                };
                set_op_target(sym, target, is_certain, |prev| PlanOp::Lookup {
                    src: val,
                    entries,
                    default_val,
                    prev,
                    cache: LookupCache {
                        last_key: ValKey::default(),
                        last_hit: u16::MAX,
                    },
                })?;
            }
            CompiledProcessor::StringBuilder {
                target,
                template,
                replace_missing,
            } => {
                sym_string_builder(sym, target, template, *replace_missing)?;
            }
            CompiledProcessor::UrlParser {
                sources,
                target,
                normalize_ending_slashes: flag,
            }
            | CompiledProcessor::UserAgentParser {
                sources,
                target,
                encoded: flag,
            } => {
                let is_ua = matches!(proc, CompiledProcessor::UserAgentParser { .. });
                let (resolved, _) = collect_scalar_sources(&sym.tree, sources, true)?;
                if !resolved.is_empty() {
                    let must_be_non_empty = match sym_write_target(&sym.tree, target) {
                        WriteTarget::Absent => false,
                        WriteTarget::Existing(_) => true,
                        WriteTarget::NoOp | WriteTarget::BlockedByAncestor => return Err(()),
                    };
                    let op_idx = sym.push_op(PlanOp::Web {
                        sources: resolved.into_iter().map(|(v, _)| v).collect(),
                        is_ua,
                        flag: *flag,
                        must_be_non_empty,
                    })?;
                    sym_set(&mut sym.tree, target, SymNode::DynamicObj(op_idx))?;
                }
            }
            CompiledProcessor::GeoIp { sources, target } => {
                let mut has_src = false;
                for src in sources {
                    if matches!(
                        sym_lookup(&sym.tree, src)?,
                        Some(
                            SymNode::Leaf {
                                is_array: false,
                                ..
                            } | SymNode::MaybeLeaf(_)
                        )
                    ) {
                        has_src = true;
                        break;
                    }
                }
                if has_src {
                    if !matches!(sym_write_target(&sym.tree, target), WriteTarget::Absent) {
                        return Err(());
                    }
                    // Record an uncertain empty object so later existence/exclusion checks stay sound.
                    sym_set(
                        &mut sym.tree,
                        target,
                        SymNode::Object {
                            obj_id: None,
                            explicit_empty: false,
                            map: BTreeMap::new(),
                        },
                    )?;
                }
            }
            CompiledProcessor::ExcludeAttribute { attribute } => {
                if let Some(node) = sym_lookup(&sym.tree, attribute)? {
                    if !node_certainly_exists(node) {
                        return Err(());
                    }
                    let _ = sym_remove(&mut sym.tree, attribute);
                    sym.static_any_changed = true;
                } else {
                    let _ = sym_remove(&mut sym.tree, attribute);
                }
            }
            CompiledProcessor::Schema { .. }
            | CompiledProcessor::Arithmetic { .. }
            | CompiledProcessor::Array { .. }
            | CompiledProcessor::ArrayMap { .. } => return Err(()),
        }
    }
    Ok(())
}

fn has_later_source(sym: &SymState, sources: &[String], pos: usize) -> bool {
    sources[pos + 1..].iter().any(|s| sym_src_may_exist(sym, s))
}

#[allow(
    clippy::too_many_arguments,
    clippy::fn_params_excessive_bools,
    clippy::too_many_lines
)]
fn sym_attribute_remapper(
    sym: &mut SymState,
    sources: &[String],
    source_is_tag: bool,
    target: &str,
    target_is_tag: bool,
    preserve_source: bool,
    override_on_conflict: bool,
    target_format: Option<&str>,
) -> Result<(), ()> {
    if target.is_empty() {
        return Ok(());
    }
    let is_in_place = sources.iter().any(|s| s == target);
    if !target_is_tag
        && !override_on_conflict
        && !is_in_place
        && let Some(node) = sym_lookup(&sym.tree, target)?
    {
        return if node_certainly_exists(node) {
            Ok(())
        } else {
            Err(())
        };
    }
    if source_is_tag {
        return if sym.has_tag_ops { Err(()) } else { Ok(()) };
    }

    let fmt = target_format.and_then(TargetFormat::parse);
    let cast_can_fail = matches!(
        fmt,
        Some(TargetFormat::Integer | TargetFormat::Float | TargetFormat::Boolean)
    );
    let any_non_generic = sources.iter().any(|s| !is_generic_source_field(s));

    for (src_pos, src) in sources.iter().enumerate() {
        if src == "message" {
            if cast_can_fail && has_later_source(sym, sources, src_pos) {
                return Err(());
            }
            let val = ensure_str_sym(sym, sym.message, sym.message_is_str)?;
            return finish_remapper_scalar(
                sym,
                val,
                target,
                target_is_tag,
                fmt,
                any_non_generic,
                false,
            );
        }
        if src == "status" || src == "service" {
            if let Some(existing) = sym_lookup(&sym.tree, src)?.cloned() {
                let SymNode::Leaf {
                    val,
                    is_array: false,
                } = existing
                else {
                    return Err(());
                };
                if cast_can_fail && has_later_source(sym, sources, src_pos) {
                    return Err(());
                }
                if !(preserve_source || src == target) {
                    let _ = sym_remove(&mut sym.tree, src);
                }
                return finish_remapper_scalar(
                    sym,
                    val,
                    target,
                    target_is_tag,
                    fmt,
                    any_non_generic,
                    false,
                );
            }
            let (fallback, is_str) = if src == "status" {
                (sym.status, true)
            } else {
                (sym.service, sym.service_is_str)
            };
            if let Some(val) = fallback {
                if has_later_source(sym, sources, src_pos) {
                    return Err(());
                }
                let val = ensure_str_sym(sym, val, is_str)?;
                return finish_remapper_scalar(
                    sym,
                    val,
                    target,
                    target_is_tag,
                    fmt,
                    any_non_generic,
                    true,
                );
            }
            continue;
        }

        if path_crosses_array(&sym.tree, src) {
            return Err(());
        }
        let keep = preserve_source || src == target;
        let Some(existing) = sym_lookup(&sym.tree, src)?.cloned() else {
            if !keep {
                let _ = sym_remove(&mut sym.tree, src);
            }
            continue;
        };
        match existing {
            SymNode::DynamicObj(_) => return Err(()),
            SymNode::MaybeLeaf(val) => {
                if !keep || has_later_source(sym, sources, src_pos) {
                    return Err(());
                }
                return finish_remapper_scalar(
                    sym,
                    val,
                    target,
                    target_is_tag,
                    fmt,
                    any_non_generic,
                    true,
                );
            }
            SymNode::Object { .. } | SymNode::Leaf { is_array: true, .. } => {
                if matches!(existing, SymNode::Object { .. }) && !node_certainly_exists(&existing) {
                    return Err(());
                }
                let moved = if keep {
                    existing
                } else {
                    sym_remove(&mut sym.tree, src).unwrap_or(existing)
                };
                if fmt.is_some() {
                    continue;
                }
                if !target_is_tag {
                    sym_set(&mut sym.tree, target, moved)?;
                }
                sym.mark_changed(any_non_generic);
                return Ok(());
            }
            SymNode::Leaf {
                val,
                is_array: false,
            } => {
                if cast_can_fail && has_later_source(sym, sources, src_pos) {
                    return Err(());
                }
                if !keep {
                    let _ = sym_remove(&mut sym.tree, src);
                }
                return finish_remapper_scalar(
                    sym,
                    val,
                    target,
                    target_is_tag,
                    fmt,
                    any_non_generic,
                    false,
                );
            }
        }
    }
    Ok(())
}

fn finish_remapper_scalar(
    sym: &mut SymState,
    val: SymVal,
    target: &str,
    target_is_tag: bool,
    fmt: Option<TargetFormat>,
    any_non_generic: bool,
    src_may_be_missing: bool,
) -> Result<(), ()> {
    if target_is_tag {
        if target.contains(':') {
            return Err(());
        }
        let _ = sym.push_op(PlanOp::AddTag {
            target_lower: target.to_ascii_lowercase(),
            src: val,
            fmt,
            sets_specific: any_non_generic,
        })?;
        sym.has_tag_ops = true;
        return Ok(());
    }
    let always_succeeds = !src_may_be_missing
        && matches!(
            fmt,
            None | Some(TargetFormat::String | TargetFormat::ValueAsString)
        );
    if always_succeeds {
        let out_val = if let Some(f) = fmt {
            let op_idx = sym.push_op(PlanOp::Remap {
                src: val,
                fmt: Some(f),
                prev: None,
                sets_changed: false,
                sets_specific: false,
            })?;
            SymVal::Op(op_idx)
        } else {
            val
        };
        sym_set(
            &mut sym.tree,
            target,
            SymNode::Leaf {
                val: out_val,
                is_array: false,
            },
        )?;
        sym.mark_changed(any_non_generic);
        return Ok(());
    }
    set_op_target(sym, target, false, |prev| PlanOp::Remap {
        src: val,
        fmt,
        prev,
        sets_changed: true,
        sets_specific: any_non_generic,
    })
}

fn sym_src_may_exist(sym: &SymState, src: &str) -> bool {
    match src {
        "message" => true,
        "status" => sym.status.is_some() || !matches!(sym_lookup(&sym.tree, src), Ok(None)),
        "service" => sym.service.is_some() || !matches!(sym_lookup(&sym.tree, src), Ok(None)),
        _ => !matches!(sym_lookup(&sym.tree, src), Ok(None)) || path_crosses_array(&sym.tree, src),
    }
}

#[allow(clippy::too_many_lines)]
fn sym_string_builder(
    sym: &mut SymState,
    target: &str,
    template: &str,
    replace_missing: bool,
) -> Result<(), ()> {
    let mut parts = Vec::new();
    let mut has_dynamic = false;
    let mut any_maybe = false;
    let mut lit_acc = String::new();
    let has_placeholder = template.contains("%{");

    let mut rest = template;
    while let Some(start) = rest.find("%{") {
        lit_acc.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find('}') else {
            lit_acc.push_str(&rest[start..]);
            rest = "";
            break;
        };
        let key = after[..end].trim();
        let resolved: Option<(SymVal, bool)> = if key == "message" {
            Some((sym.message, false))
        } else if key == "status" || key == "service" {
            let fallback = if key == "status" {
                sym.status
            } else {
                sym.service
            };
            match sym_lookup(&sym.tree, key)? {
                Some(SymNode::Leaf {
                    val,
                    is_array: false,
                }) => Some((*val, false)),
                Some(SymNode::MaybeLeaf(val)) => {
                    if fallback.is_some() {
                        return Err(());
                    }
                    Some((*val, true))
                }
                Some(_) => return Err(()),
                None => fallback.map(|v| (v, true)),
            }
        } else {
            if path_crosses_array(&sym.tree, key) {
                return Err(());
            }
            match sym_lookup(&sym.tree, key)? {
                None | Some(SymNode::Object { .. }) => None,
                Some(SymNode::DynamicObj(_) | SymNode::Leaf { is_array: true, .. }) => {
                    return Err(());
                }
                Some(SymNode::Leaf {
                    val,
                    is_array: false,
                }) => Some((*val, false)),
                Some(SymNode::MaybeLeaf(val)) => Some((*val, true)),
            }
        };

        match resolved {
            Some((sv, is_maybe)) => {
                if !lit_acc.is_empty() {
                    let (cs, cl, _) = sym.push_const(&lit_acc)?;
                    parts.push(TemplatePart::Lit { start: cs, len: cl });
                    lit_acc.clear();
                }
                parts.push(TemplatePart::Val(sv));
                has_dynamic = true;
                any_maybe |= is_maybe;
            }
            None if replace_missing => {}
            None => return Ok(()),
        }
        rest = &after[end + 1..];
    }
    lit_acc.push_str(rest);

    if !has_dynamic {
        let (cs, cl, plain) = sym.push_const(&lit_acc)?;
        sym_set(
            &mut sym.tree,
            target,
            SymNode::Leaf {
                val: SymVal::ConstStr {
                    start: cs,
                    len: cl,
                    plain,
                },
                is_array: false,
            },
        )?;
        if has_placeholder {
            sym.mark_changed(true);
        }
        return Ok(());
    }
    if !lit_acc.is_empty() {
        let (cs, cl, _) = sym.push_const(&lit_acc)?;
        parts.push(TemplatePart::Lit { start: cs, len: cl });
    }
    set_op_target(sym, target, !any_maybe || replace_missing, |prev| {
        PlanOp::StringBuilder {
            parts,
            replace_missing,
            has_placeholder,
            prev,
        }
    })
}

fn compile_query(q: &QueryExpr, sym: &SymState) -> Result<PlanQuery, ()> {
    match q {
        QueryExpr::MatchAll => Ok(PlanQuery::Const(true)),
        QueryExpr::Not(inner) => match compile_query(inner, sym)? {
            PlanQuery::Const(b) => Ok(PlanQuery::Const(!b)),
            other => Ok(PlanQuery::Not(Box::new(other))),
        },
        QueryExpr::And(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match compile_query(item, sym)? {
                    PlanQuery::Const(false) => return Ok(PlanQuery::Const(false)),
                    PlanQuery::Const(true) => {}
                    other => out.push(other),
                }
            }
            if out.is_empty() {
                Ok(PlanQuery::Const(true))
            } else if out.len() == 1 {
                Ok(out.remove(0))
            } else {
                Ok(PlanQuery::And(out))
            }
        }
        QueryExpr::Or(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match compile_query(item, sym)? {
                    PlanQuery::Const(true) => return Ok(PlanQuery::Const(true)),
                    PlanQuery::Const(false) => {}
                    other => out.push(other),
                }
            }
            if out.is_empty() {
                Ok(PlanQuery::Const(false))
            } else if out.len() == 1 {
                Ok(out.remove(0))
            } else {
                Ok(PlanQuery::Or(out))
            }
        }
        QueryExpr::Term {
            field,
            is_attr,
            matcher,
        } => compile_query_term(field.as_deref(), *is_attr, matcher, sym),
    }
}

fn normalize_matcher(matcher: &TermMatcher) -> TermMatcher {
    match matcher {
        TermMatcher::Wildcard(pat) if !pat.contains('*') && !pat.contains('?') => {
            TermMatcher::Exact(pat.clone())
        }
        other => other.clone(),
    }
}

fn compile_query_term(
    field: Option<&str>,
    is_attr: bool,
    matcher: &TermMatcher,
    sym: &SymState,
) -> Result<PlanQuery, ()> {
    let norm = normalize_matcher(matcher);
    let Some(f) = field else {
        return Ok(match &norm {
            TermMatcher::Exists => PlanQuery::Const(true),
            TermMatcher::Range { .. } | TermMatcher::Cmp { .. } => PlanQuery::Const(false),
            TermMatcher::Exact(_) | TermMatcher::Wildcard(_) => PlanQuery::MsgTerm {
                val: sym.message,
                matcher: norm,
                last_key: ValKey::default(),
                last_ans: false,
            },
        });
    };
    if !is_attr {
        match f {
            "status" => {
                return Ok(sym
                    .status
                    .map_or(PlanQuery::Const(false), |val| PlanQuery::ValTerm {
                        val,
                        matcher: norm,
                        coerce_str: true,
                        last_key: ValKey::default(),
                        last_ans: false,
                    }));
            }
            "service" => {
                return Ok(sym
                    .service
                    .map_or(PlanQuery::Const(false), |val| PlanQuery::ValTerm {
                        val,
                        matcher: norm,
                        coerce_str: true,
                        last_key: ValKey::default(),
                        last_ans: false,
                    }));
            }
            "message" => {
                return Ok(PlanQuery::ValTerm {
                    val: sym.message,
                    matcher: norm,
                    coerce_str: true,
                    last_key: ValKey::default(),
                    last_ans: false,
                });
            }
            "source" => {
                return if sym.has_tag_ops {
                    Err(())
                } else {
                    Ok(PlanQuery::Const(true))
                };
            }
            _ if sym.has_tag_ops => return Err(()),
            _ => {}
        }
    }
    match sym_lookup(&sym.tree, f)? {
        None => Ok(PlanQuery::Const(false)),
        Some(SymNode::Object { map, .. }) => {
            if matches!(norm, TermMatcher::Exists) && !map.is_empty() {
                if map.values().any(node_certainly_exists) {
                    Ok(PlanQuery::Const(true))
                } else {
                    Err(())
                }
            } else {
                Ok(PlanQuery::Const(false))
            }
        }
        Some(SymNode::DynamicObj(_) | SymNode::Leaf { is_array: true, .. }) => Err(()),
        Some(
            SymNode::Leaf {
                val,
                is_array: false,
            }
            | SymNode::MaybeLeaf(val),
        ) => Ok(PlanQuery::ValTerm {
            val: *val,
            matcher: norm,
            coerce_str: false,
            last_key: ValKey::default(),
            last_ans: false,
        }),
    }
}

// ============================================================================
// Symbolic Tree Helpers (Mirroring `get_nested_value`, `remove_nested_value`, `set_nested_value`)
// ============================================================================

fn sym_lookup<'a>(
    root: &'a BTreeMap<String, SymNode>,
    path: &str,
) -> Result<Option<&'a SymNode>, ()> {
    if let Some(direct) = root.get(path) {
        return Ok(Some(direct));
    }
    let mut cur = root;
    let mut parts = path.split('.').filter(|p| !p.is_empty()).peekable();
    while let Some(part) = parts.next() {
        let Some(node) = cur.get(part) else {
            return Ok(None);
        };
        if parts.peek().is_none() {
            return Ok(Some(node));
        }
        match node {
            SymNode::Object { map, .. } => cur = map,
            SymNode::DynamicObj(_) => return Err(()),
            SymNode::Leaf { .. } | SymNode::MaybeLeaf(_) => return Ok(None),
        }
    }
    Ok(None)
}

fn sym_write_target<'a>(root: &'a BTreeMap<String, SymNode>, path: &str) -> WriteTarget<'a> {
    if !path.is_empty() && !path.contains('.') {
        return match root.get(path) {
            Some(node) => WriteTarget::Existing(node),
            None => WriteTarget::Absent,
        };
    }
    let mut parts = path.split('.').filter(|p| !p.is_empty()).peekable();
    if parts.peek().is_none() {
        return WriteTarget::NoOp;
    }
    let mut cur = root;
    while let Some(part) = parts.next() {
        let Some(node) = cur.get(part) else {
            return WriteTarget::Absent;
        };
        if parts.peek().is_none() {
            return WriteTarget::Existing(node);
        }
        let SymNode::Object { map, .. } = node else {
            return WriteTarget::BlockedByAncestor;
        };
        cur = map;
    }
    WriteTarget::NoOp
}

fn prepare_conditional_write(
    tree: &BTreeMap<String, SymNode>,
    target: &str,
) -> Result<WriteSlot, ()> {
    match sym_write_target(tree, target) {
        WriteTarget::Absent => Ok(WriteSlot::Absent),
        WriteTarget::Existing(SymNode::Leaf {
            val,
            is_array: false,
        }) => Ok(WriteSlot::Certain(*val)),
        WriteTarget::Existing(SymNode::MaybeLeaf(val)) => Ok(WriteSlot::Maybe(*val)),
        WriteTarget::NoOp
        | WriteTarget::BlockedByAncestor
        | WriteTarget::Existing(
            SymNode::Object { .. } | SymNode::DynamicObj(_) | SymNode::Leaf { is_array: true, .. },
        ) => Err(()),
    }
}

fn sym_remove(root: &mut BTreeMap<String, SymNode>, path: &str) -> Option<SymNode> {
    if let Some(direct) = root.remove(path) {
        return Some(direct);
    }
    let parts: Vec<&str> = path.split('.').filter(|p| !p.is_empty()).collect();
    if parts.is_empty() {
        return None;
    }
    sym_remove_rec(root, &parts)
}

fn sym_remove_rec(map: &mut BTreeMap<String, SymNode>, parts: &[&str]) -> Option<SymNode> {
    if parts.len() == 1 {
        return map.remove(parts[0]);
    }
    let removed = if let Some(SymNode::Object {
        map: child,
        explicit_empty,
        ..
    }) = map.get_mut(parts[0])
    {
        *explicit_empty = false;
        sym_remove_rec(child, &parts[1..])
    } else {
        None
    };
    if let Some(SymNode::Object { map: child, .. }) = map.get(parts[0])
        && child.is_empty()
    {
        map.remove(parts[0]);
    }
    removed
}

fn sym_set(root: &mut BTreeMap<String, SymNode>, path: &str, value: SymNode) -> Result<(), ()> {
    if !path.is_empty() && !path.contains('.') {
        root.insert(path.to_owned(), value);
        return Ok(());
    }
    let mut parts = path.split('.').filter(|p| !p.is_empty()).peekable();
    let mut cur = root;
    while let Some(part) = parts.next() {
        if parts.peek().is_none() {
            cur.insert(part.to_owned(), value);
            return Ok(());
        }
        let entry = cur
            .entry(part.to_owned())
            .or_insert_with(|| SymNode::Object {
                obj_id: None,
                explicit_empty: false,
                map: BTreeMap::new(),
            });
        if matches!(entry, SymNode::DynamicObj(_)) {
            return Err(());
        }
        if !matches!(entry, SymNode::Object { .. }) {
            *entry = SymNode::Object {
                obj_id: None,
                explicit_empty: false,
                map: BTreeMap::new(),
            };
        }
        let SymNode::Object { map, .. } = entry else {
            return Ok(());
        };
        cur = map;
    }
    Ok(())
}

fn path_crosses_array(root: &BTreeMap<String, SymNode>, path: &str) -> bool {
    if path.starts_with('.') || path.ends_with('.') || path.contains("..") {
        return true;
    }
    let mut cur = root;
    let mut parts = path.split('.').filter(|p| !p.is_empty()).peekable();
    while let Some(part) = parts.next() {
        let Some(node) = cur.get(part) else {
            return false;
        };
        if parts.peek().is_none() {
            return false;
        }
        match node {
            SymNode::Object { map, .. } => cur = map,
            SymNode::Leaf { is_array: true, .. } => return true,
            _ => return false,
        }
    }
    false
}
