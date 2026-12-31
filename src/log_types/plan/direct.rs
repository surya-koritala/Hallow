//! Direct zero-tape emission of compiled plan outputs straight into destination row buffers.
//!
//! Pre-encodes wire keys into a padded slab and reuses incoming-field collision caches and PII windows.

use super::json::{JsonKind, JsonSpan};
use super::kv::{KvParsedVal, KvSpan, parse_kv_unquoted_scalar};
use super::layout::{prepare_direct_layout, write_direct_layout_fields};
use super::run::eval_pos_span;
use super::symbols::{PlanOutput, SymVal};
use super::values::{
    CachedField, CachedScalar, PlanScratch, RuntimeVal, StrLoc, builtin_kind_for, bytes_eq_fast,
    compute_output_skip_bits, eq_key_in_buf, resolve_loc_bytes, slice_u32,
};
use super::{
    BUILTIN_LOG_TYPE, BUILTIN_SPAN_ID, BUILTIN_STATUS, BUILTIN_TRACE_ID, BranchOutcome, BranchPlan,
    DirectExecKind, DirectFormMode, DirectLogMeta, DirectPii, DirectReadyPlan,
    MAX_CACHED_INIT_FIELDS, MAX_CACHED_INIT_SIG_BYTES, MAX_WIRE_SLAB_BYTES, PlanCache,
    PlanInputKind, SLAB_TYPE_ID_OFF,
};
use crate::destinations::fields::{SYSLOG_FIELD_NAMES, SyslogHeader};
use crate::direct_path::{FastOut, push_json_bytes_lossy, push_json_text};
use crate::pii::{DirectFieldMask, PiiFirewall, SkipFieldsMode};
use crate::tape::{MAX_FIELDS_PER_EVENT, MAX_KEY_BYTES, fmt_i64_buf};
use std::sync::Arc;

pub(super) const DF_BUILTIN_MASK: u8 = 0x0F;
pub(super) const DF_CHECK_ALL: u8 = 1 << 4;
pub(super) const DF_IS_HOST: u8 = 1 << 5;
pub(super) const DF_IS_HOST_NAME: u8 = 1 << 6;
pub(super) const DF_CONST_PII_CLEAN: u8 = 1 << 7;

pub(super) const DF2_SPLUNK_SOURCE: u8 = 1 << 0;
pub(super) const DF2_SPLUNK_SOURCETYPE: u8 = 1 << 1;
pub(super) const DF2_DEFAULT_TRACE: u8 = 1 << 2;
pub(super) const DF2_DEFAULT_SPAN: u8 = 1 << 3;
pub(super) const DF2_CONST_NON_EMPTY: u8 = 1 << 4;

const fn pad64(src: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    let mut i = 0;
    while i < src.len() {
        out[i] = src[i];
        i += 1;
    }
    out
}

pub(super) const PAD_STATUS_KEY: [u8; 64] = pad64(b",\"status\":\"");
pub(super) const PAD_STATUS_LEN: usize = 11;
pub(super) const PAD_TRACE_KEY: [u8; 64] = pad64(b",\"trace_id\":\"");
pub(super) const PAD_TRACE_LEN: usize = 13;
pub(super) const PAD_SPAN_KEY: [u8; 64] = pad64(b",\"span_id\":\"");
pub(super) const PAD_SPAN_LEN: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DirectValKind {
    Const,
    JsonStr,
    JsonInt,
    JsonFloat,
    JsonBool,
    KvSpan,
    PosSpan,
    Computed,
    WebHit,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct DirectEntry {
    pub(super) slab_off: u32,
    /// Full `,"key":"val"` length for `Const`; `,"key":"` length for dynamic values.
    pub(super) slab_len: u16,
    /// Length of `,"key":"` prefix (also used when a `Const` value is redacted by PII).
    pub(super) prefix_len: u16,
    pub(super) src_idx: u16,
    pub(super) out_idx: u16,
    pub(super) val_kind: DirectValKind,
    pub(super) flags: u8,
    pub(super) flags2: u8,
}

#[derive(Debug, Clone)]
pub(super) struct DirectListInit {
    pub(super) syslog_mask: u8,
    pub(super) names: Vec<(u16, u16)>,
    pub(super) sig: Vec<u8>,
    pub(super) builtins: u8,
    pub(super) any_collision: bool,
    pub(super) skip_bits: Vec<u64>,
}

/// Pre-encoded JSON/Splunk member wire bytes and incoming-field collision cache for one branch.
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
pub(super) struct DirectBranchEmit {
    /// Pre-encoded wire bytes, starting with `,"hallow.log_type":"<id>"`, padded with 64 zero bytes.
    pub(super) wire_slab: Vec<u8>,
    pub(super) log_type_full_len: u16,
    pub(super) log_type_prefix_len: u16,
    pub(super) log_type_pii_clean: bool,
    pub(super) entries: Vec<DirectEntry>,
    pub(super) total_names_bytes: usize,
    /// Bit `k` (0..8) is 1 iff any output collides with `SYSLOG_FIELD_NAMES[k]`.
    pub(super) syslog_collision_mask: u8,
    pub(super) last_syslog_mask: u8,
    pub(super) last_syslog_skip: Vec<u64>,
    pub(super) last_list_init: Option<DirectListInit>,
    pub(super) has_splunk_special: bool,
    pub(super) has_check_all: bool,
    pub(super) has_web_hit: bool,
}

#[derive(Debug, Clone, Default)]
pub(super) enum DirectEmitSlot {
    #[default]
    Unbuilt,
    Ready(DirectBranchEmit),
    Unsupported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DirectSkipSrc {
    None,
    Syslog,
    List,
}

impl PlanCache {
    /// Prepare the branch's pre-encoded wire slab (once per branch) and resolve row metadata
    /// before writing directly into destination buffers. Returns `None` if the branch must fall
    /// back to the tape path (e.g. > `MAX_FIELDS_PER_EVENT`).
    pub(in super::super) fn prepare_direct(
        &mut self,
        dp: &DirectReadyPlan,
        orig_body: &[u8],
        orig_service: &[u8],
        incoming_count: usize,
    ) -> Option<DirectLogMeta> {
        let rp = match dp.exec {
            DirectExecKind::Layout(hit) => {
                return prepare_direct_layout(
                    &self.plans,
                    &self.layouts,
                    hit,
                    orig_body,
                    orig_service,
                    incoming_count,
                    &self.scratch,
                );
            }
            DirectExecKind::Plan(rp) => rp,
        };
        let Self { plans, scratch, .. } = self;
        let plan = plans.get_mut(rp.plan_id)?.as_mut()?;
        let input_kind = plan.input_kind;
        let type_id_plain = plan.type_id_plain;
        let BranchOutcome::Plan(branch) = &mut plan.branches[rp.branch_idx] else {
            return None;
        };
        let branch = branch.as_mut();
        if matches!(branch.direct, DirectEmitSlot::Unbuilt) {
            branch.direct = match DirectBranchEmit::build(
                branch,
                input_kind,
                type_id_plain,
                &scratch.json_spans,
            ) {
                Some(built) => DirectEmitSlot::Ready(built),
                None => DirectEmitSlot::Unsupported,
            };
        }
        let DirectEmitSlot::Ready(direct) = &branch.direct else {
            return None;
        };
        let dyn_fields: usize = scratch.web_hits.iter().map(|h| h.len()).sum();
        let total_max = incoming_count
            .saturating_add(4)
            .saturating_add(scratch.tags_out.len())
            .saturating_add(direct.entries.len())
            .saturating_add(dyn_fields);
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
                &branch.const_slab,
            )
            .to_vec()
        });
        let est_fields_bytes = direct
            .total_names_bytes
            .saturating_add(orig_body.len().saturating_mul(2))
            .saturating_add(scratch.op_buf.len().saturating_mul(2))
            .saturating_add(scratch.arr_buf.len().saturating_mul(2))
            .saturating_add(direct.entries.len().saturating_mul(24))
            .saturating_add(dyn_fields.saturating_mul(48))
            .saturating_add(128);
        Some(DirectLogMeta {
            timestamp_ms: scratch.ready.timestamp_ms,
            status: scratch.ready.status,
            service_override,
            has_splunk_special: direct.has_splunk_special || !scratch.tags_out.is_empty(),
            est_fields_bytes,
            no_email_marks: None,
            body_plain_ascii: None,
        })
    }

    /// Write `hallow.log_type`, builtins, tags, and all branch outputs directly into `out`,
    /// reusing pre-encoded wire name bytes, incoming-field collision state, and body PII windows.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub(in super::super) fn write_direct_fields(
        &mut self,
        dp: &DirectReadyPlan,
        form: DirectFormMode,
        orig_body: &[u8],
        orig_service: &[u8],
        incoming_syslog: Option<&SyslogHeader<'_>>,
        incoming_list: &[(&[u8], &[u8])],
        mut pii: Option<&mut DirectPii<'_>>,
        out: &mut FastOut<'_>,
        splunk_host: &mut Vec<u8>,
    ) {
        let rp = match dp.exec {
            DirectExecKind::Layout(hit) => {
                write_direct_layout_fields(
                    &mut self.plans,
                    &self.layouts,
                    hit,
                    form,
                    orig_body,
                    orig_service,
                    incoming_syslog,
                    incoming_list,
                    pii,
                    &mut self.scratch,
                    out,
                    splunk_host,
                );
                return;
            }
            DirectExecKind::Plan(rp) => rp,
        };
        let Self { plans, scratch, .. } = self;
        let Some(Some(plan)) = plans.get_mut(rp.plan_id) else {
            return;
        };
        let input_kind = plan.input_kind;
        let BranchOutcome::Plan(branch) = &mut plan.branches[rp.branch_idx] else {
            return;
        };
        let branch = branch.as_mut();
        let DirectEmitSlot::Ready(direct) = &mut branch.direct else {
            return;
        };
        let outputs = branch.outputs.as_slice();
        let key_slab = branch.key_slab.as_slice();
        let const_slab = branch.const_slab.as_str();
        let type_id_len = branch.type_id_len;

        let smask = incoming_syslog.map_or(0, SyslogHeader::name_mask);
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

        let PlanScratch {
            ready,
            kv_spans,
            pos_spans,
            json_spans,
            unescape_buf,
            op_buf,
            out_vals,
            arr_buf,
            web_hits,
            tags_out,
            key_tmp,
            float_buf,
            emitted_keys,
            emitted_key_spans,
            ..
        } = scratch;
        let ready = *ready;

        let track_keys =
            force_track || !tags_out.is_empty() || direct.has_check_all || direct.has_web_hit;
        if track_keys {
            emitted_keys.clear();
            emitted_key_spans.clear();
            for &(name, _) in incoming_list {
                record_emitted_key(emitted_keys, emitted_key_spans, name);
            }
            if smask != 0 {
                for (bit, &sname) in SYSLOG_FIELD_NAMES.iter().enumerate() {
                    if (smask & (1u8 << bit)) != 0 {
                        record_emitted_key(emitted_keys, emitted_key_spans, sname);
                    }
                }
            }
        }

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

        // 1. `hallow.log_type`.
        if (init_builtins & BUILTIN_LOG_TYPE) == 0 {
            if track_keys {
                record_emitted_key(emitted_keys, emitted_key_spans, b"hallow.log_type");
            }
            let type_id = slice_u32(key_slab, SLAB_TYPE_ID_OFF, type_id_len);
            let mut drop_lt = false;
            let mut redacted_lt = false;
            if let Some(p) = pii.as_deref_mut()
                && !type_id.is_empty()
                && !pii_skips_literal(p, b"hallow.log_type")
            {
                p.cache.add_scanned_fields(1);
                if !p.only_builtin || !direct.log_type_pii_clean {
                    match p.fw.redact_value_into_scratch(type_id, p.cache) {
                        DirectFieldMask::Clean => {}
                        DirectFieldMask::Redacted => redacted_lt = true,
                        DirectFieldMask::DropField => drop_lt = true,
                    }
                }
            }
            if !drop_lt && write_members {
                if redacted_lt {
                    if let Some(p) = pii.as_deref() {
                        out.write_json_kv_escaped(
                            wire_slab,
                            0,
                            usize::from(direct.log_type_prefix_len),
                            &p.cache.scratch,
                        );
                    }
                } else {
                    out.write_padded_32(wire_slab, 0, usize::from(direct.log_type_full_len));
                }
            }
        }
        let mut present_builtins = init_builtins | BUILTIN_LOG_TYPE;

        // 2. `status` builtin.
        if let Some((status_word, _)) = ready.status {
            if (init_builtins & BUILTIN_STATUS) == 0 {
                if track_keys {
                    record_emitted_key(emitted_keys, emitted_key_spans, b"status");
                }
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
                    if red_st {
                        if let Some(p) = pii.as_deref() {
                            out.write_json_kv_escaped(
                                &PAD_STATUS_KEY,
                                0,
                                PAD_STATUS_LEN,
                                &p.cache.scratch,
                            );
                        }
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
                    if track_keys {
                        record_emitted_key(emitted_keys, emitted_key_spans, name);
                    }
                    let val = resolve_loc_bytes(
                        loc,
                        orig_body,
                        orig_service,
                        unescape_buf,
                        op_buf,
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
                                && PiiFirewall::body_subslice_is_clean(
                                    orig_body,
                                    s,
                                    s + len as usize,
                                    p.cache,
                                )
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
                        if red_id {
                            if let Some(p) = pii.as_deref() {
                                out.write_json_kv_escaped(pad_key, 0, pad_len, &p.cache.scratch);
                            }
                        } else {
                            out.write_json_kv_escaped(pad_key, 0, pad_len, val);
                        }
                    }
                }
                present_builtins |= bit;
            }
        }

        // 4. `tags_out`.
        for tag in &*tags_out {
            let name = slice_u32(op_buf, tag.name_start, tag.name_len);
            let val = slice_u32(op_buf, tag.val_start, tag.val_len);
            if name.is_empty()
                || name.len() > MAX_KEY_BYTES
                || emitted_has_key(emitted_keys, emitted_key_spans, usize::MAX, name)
            {
                continue;
            }
            record_emitted_key(emitted_keys, emitted_key_spans, name);
            let mut drop_t = false;
            let mut red_t = false;
            if let Some(p) = pii.as_deref_mut()
                && !val.is_empty()
                && !p.fw.is_skipped_key(name)
            {
                p.cache.add_scanned_fields(1);
                match p.fw.redact_value_into_scratch(val, p.cache) {
                    DirectFieldMask::Clean => {}
                    DirectFieldMask::Redacted => red_t = true,
                    DirectFieldMask::DropField => drop_t = true,
                }
            }
            if drop_t || !write_members {
                continue;
            }
            if red_t {
                if let Some(p) = pii.as_deref() {
                    out.write_raw_kv(name, tag.plain_key, &p.cache.scratch, false);
                }
            } else {
                out.write_raw_kv(name, tag.plain_key, val, tag.plain_val);
            }
        }

        let prefix_end = emitted_key_spans.len();
        let keeps_zeros = matches!(input_kind, PlanInputKind::Kv { keeps_zeros: true });

        // 5. Branch outputs in exact `BTreeMap` DFS order.
        for &entry in &direct.entries {
            if entry.val_kind == DirectValKind::WebHit {
                emit_web_hit_direct(
                    entry,
                    outputs,
                    key_slab,
                    out_vals,
                    web_hits,
                    key_tmp,
                    float_buf,
                    emitted_keys,
                    emitted_key_spans,
                    prefix_end,
                    write_members,
                    pii.as_deref_mut(),
                    out,
                );
                continue;
            }

            if track_keys {
                let out_meta = outputs[usize::from(entry.out_idx)];
                let key = slice_u32(key_slab, out_meta.key_off, out_meta.key_len);
                let limit = if (entry.flags & DF_CHECK_ALL) != 0 {
                    usize::MAX
                } else {
                    prefix_end
                };
                if emitted_has_key(emitted_keys, emitted_key_spans, limit, key) {
                    continue;
                }
            } else {
                if (present_builtins & (entry.flags & DF_BUILTIN_MASK)) != 0 {
                    continue;
                }
                if any_collision
                    && ((skip_bits[usize::from(entry.out_idx) >> 6] >> (entry.out_idx & 63)) & 1)
                        != 0
                {
                    continue;
                }
            }

            let is_host = (entry.flags & DF_IS_HOST) != 0;
            let is_host_name = (entry.flags & DF_IS_HOST_NAME) != 0;
            let splunk_skipped = is_splunk
                && ((skip_source && (entry.flags2 & DF2_SPLUNK_SOURCE) != 0)
                    || (skip_sourcetype && (entry.flags2 & DF2_SPLUNK_SOURCETYPE) != 0));
            let emit_member = write_members && !splunk_skipped && !(is_splunk && is_host);
            let want_host =
                is_splunk && !splunk_skipped && splunk_host.is_empty() && (is_host || is_host_name);

            match entry.val_kind {
                DirectValKind::Const => {
                    if track_keys {
                        record_out_key(
                            emitted_keys,
                            emitted_key_spans,
                            outputs,
                            key_slab,
                            entry.out_idx,
                        );
                    }
                    emit_const_entry(
                        entry,
                        wire_slab,
                        outputs,
                        key_slab,
                        const_slab,
                        emit_member,
                        want_host,
                        pii.as_deref_mut(),
                        out,
                        splunk_host,
                    );
                }
                DirectValKind::JsonStr => {
                    if track_keys {
                        record_out_key(
                            emitted_keys,
                            emitted_key_spans,
                            outputs,
                            key_slab,
                            entry.out_idx,
                        );
                    }
                    let sp = json_spans[usize::from(entry.src_idx)];
                    emit_body_str_entry(
                        entry,
                        wire_slab,
                        outputs,
                        key_slab,
                        orig_body,
                        sp.val_start as usize,
                        sp.val_len as usize,
                        true,
                        emit_member,
                        want_host,
                        pii.as_deref_mut(),
                        out,
                        splunk_host,
                    );
                }
                DirectValKind::JsonInt => {
                    if track_keys {
                        record_out_key(
                            emitted_keys,
                            emitted_key_spans,
                            outputs,
                            key_slab,
                            entry.out_idx,
                        );
                    }
                    let n = json_spans[usize::from(entry.src_idx)].int_val;
                    emit_i64_entry(
                        entry,
                        wire_slab,
                        outputs,
                        key_slab,
                        n,
                        emit_member,
                        want_host,
                        pii.as_deref_mut(),
                        out,
                        splunk_host,
                    );
                }
                DirectValKind::JsonFloat => {
                    if track_keys {
                        record_out_key(
                            emitted_keys,
                            emitted_key_spans,
                            outputs,
                            key_slab,
                            entry.out_idx,
                        );
                    }
                    let f = json_spans[usize::from(entry.src_idx)].float_val;
                    emit_f64_entry(
                        entry,
                        wire_slab,
                        f,
                        float_buf,
                        emit_member,
                        want_host,
                        out,
                        splunk_host,
                    );
                }
                DirectValKind::JsonBool => {
                    if let JsonKind::Bool(b) = json_spans[usize::from(entry.src_idx)].kind {
                        if track_keys {
                            record_out_key(
                                emitted_keys,
                                emitted_key_spans,
                                outputs,
                                key_slab,
                                entry.out_idx,
                            );
                        }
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
                                entry.slab_off as usize,
                                usize::from(entry.prefix_len),
                                lit,
                            );
                        }
                    }
                }
                DirectValKind::KvSpan => {
                    if track_keys {
                        record_out_key(
                            emitted_keys,
                            emitted_key_spans,
                            outputs,
                            key_slab,
                            entry.out_idx,
                        );
                    }
                    let sp = kv_spans[usize::from(entry.src_idx)];
                    emit_kv_span_entry(
                        entry,
                        wire_slab,
                        outputs,
                        key_slab,
                        sp,
                        orig_body,
                        unescape_buf,
                        keeps_zeros,
                        float_buf,
                        emit_member,
                        want_host,
                        pii.as_deref_mut(),
                        out,
                        splunk_host,
                    );
                }
                DirectValKind::PosSpan => {
                    let rv = eval_pos_span(pos_spans[usize::from(entry.src_idx)]);
                    if !matches!(rv, RuntimeVal::Missing) {
                        if track_keys {
                            record_out_key(
                                emitted_keys,
                                emitted_key_spans,
                                outputs,
                                key_slab,
                                entry.out_idx,
                            );
                        }
                        emit_runtime_entry(
                            entry,
                            wire_slab,
                            outputs,
                            key_slab,
                            const_slab,
                            rv,
                            orig_body,
                            orig_service,
                            unescape_buf,
                            op_buf,
                            arr_buf,
                            float_buf,
                            emit_member,
                            want_host,
                            pii.as_deref_mut(),
                            out,
                            splunk_host,
                        );
                    }
                }
                DirectValKind::Computed => {
                    let rv = out_vals[usize::from(entry.src_idx)];
                    if !matches!(
                        rv,
                        RuntimeVal::Missing | RuntimeVal::WebHit(_) | RuntimeVal::RawArr { .. }
                    ) {
                        if track_keys {
                            record_out_key(
                                emitted_keys,
                                emitted_key_spans,
                                outputs,
                                key_slab,
                                entry.out_idx,
                            );
                        }
                        emit_runtime_entry(
                            entry,
                            wire_slab,
                            outputs,
                            key_slab,
                            const_slab,
                            rv,
                            orig_body,
                            orig_service,
                            unescape_buf,
                            op_buf,
                            arr_buf,
                            float_buf,
                            emit_member,
                            want_host,
                            pii.as_deref_mut(),
                            out,
                            splunk_host,
                        );
                    }
                }
                DirectValKind::WebHit => {}
            }
        }
    }
}

impl DirectBranchEmit {
    #[allow(clippy::too_many_lines)]
    fn build(
        branch: &BranchPlan,
        input_kind: PlanInputKind,
        type_id_plain: bool,
        json_spans: &[JsonSpan],
    ) -> Option<Self> {
        let mut wire_slab =
            Vec::with_capacity((branch.outputs.len() * 24 + 128).min(MAX_WIRE_SLAB_BYTES));
        let type_id = slice_u32(&branch.key_slab, SLAB_TYPE_ID_OFF, branch.type_id_len);
        wire_slab.extend_from_slice(b",\"hallow.log_type\":\"");
        let log_type_prefix_len = u16::try_from(wire_slab.len()).ok()?;
        if type_id_plain {
            wire_slab.extend_from_slice(type_id);
        } else {
            push_json_text(&mut wire_slab, type_id);
        }
        wire_slab.push(b'"');
        let log_type_full_len = u16::try_from(wire_slab.len()).ok()?;
        let log_type_pii_clean = !PiiFirewall::const_has_builtin_trigger(type_id);

        let mut entries = Vec::with_capacity(branch.outputs.len());
        let mut total_names_bytes = usize::from(log_type_full_len) + 64;
        let mut syslog_collision_mask = 0u8;
        let mut has_splunk_special = false;
        let mut has_check_all = false;
        let mut has_web_hit = false;

        for (out_idx, out) in branch.outputs.iter().enumerate() {
            let key = slice_u32(&branch.key_slab, out.key_off, out.key_len);
            if key.is_empty() || key.len() > MAX_KEY_BYTES {
                continue;
            }
            let out_idx_u16 = u16::try_from(out_idx).ok()?;

            if out.is_dynamic_obj
                || matches!(
                    key,
                    b"splunk.source" | b"splunk.sourcetype" | b"hallow_event_id" | b"event.id"
                )
            {
                has_splunk_special = true;
            }
            let mut flags = out.builtin_kind & DF_BUILTIN_MASK;
            let mut flags2 = 0u8;
            if out.check_all {
                flags |= DF_CHECK_ALL;
                has_check_all = true;
            }
            if key == b"host" {
                flags |= DF_IS_HOST;
            } else if key == b"host.name" {
                flags |= DF_IS_HOST_NAME;
            } else if key == b"trace_id" {
                flags2 |= DF2_DEFAULT_TRACE;
            } else if key == b"span_id" {
                flags2 |= DF2_DEFAULT_SPAN;
            } else if key == b"splunk.source" {
                flags2 |= DF2_SPLUNK_SOURCE;
            } else if key == b"splunk.sourcetype" {
                flags2 |= DF2_SPLUNK_SOURCETYPE;
            }
            for (bit, &sname) in SYSLOG_FIELD_NAMES.iter().enumerate() {
                if key == sname {
                    syslog_collision_mask |= 1u8 << bit;
                    break;
                }
            }

            if out.is_dynamic_obj {
                has_web_hit = true;
                entries.push(DirectEntry {
                    slab_off: 0,
                    slab_len: 0,
                    prefix_len: 0,
                    src_idx: out.computed_slot,
                    out_idx: out_idx_u16,
                    val_kind: DirectValKind::WebHit,
                    flags,
                    flags2,
                });
                continue;
            }

            let slab_off = u32::try_from(wire_slab.len()).ok()?;
            if out.plain_key {
                wire_slab.push(b',');
                wire_slab.push(b'"');
                wire_slab.extend_from_slice(key);
                wire_slab.extend_from_slice(b"\":\"");
            } else {
                wire_slab.push(b',');
                push_json_bytes_lossy(&mut wire_slab, key);
                wire_slab.extend_from_slice(b":\"");
            }
            let prefix_len = u16::try_from(wire_slab.len() - slab_off as usize).ok()?;

            let (val_kind, src_idx) = if out.computed_slot != u16::MAX {
                (DirectValKind::Computed, out.computed_slot)
            } else if let SymVal::ConstStr { start, len, plain } = out.val {
                let raw = slice_u32(branch.const_slab.as_bytes(), start, len);
                if plain {
                    wire_slab.extend_from_slice(raw);
                } else {
                    push_json_text(&mut wire_slab, raw);
                }
                wire_slab.push(b'"');
                if !raw.is_empty() {
                    flags2 |= DF2_CONST_NON_EMPTY;
                }
                if !PiiFirewall::const_has_builtin_trigger(raw) {
                    flags |= DF_CONST_PII_CLEAN;
                }
                (DirectValKind::Const, 0)
            } else if let SymVal::Span(span_idx) = out.val {
                let vk = match input_kind {
                    PlanInputKind::Kv { .. } => DirectValKind::KvSpan,
                    PlanInputKind::Positional => DirectValKind::PosSpan,
                    PlanInputKind::Json => match json_spans[usize::from(span_idx)].kind {
                        JsonKind::Str => DirectValKind::JsonStr,
                        JsonKind::Int => DirectValKind::JsonInt,
                        JsonKind::Float => DirectValKind::JsonFloat,
                        JsonKind::Bool(_) => DirectValKind::JsonBool,
                        _ => return None,
                    },
                };
                (vk, span_idx)
            } else {
                continue;
            };

            if wire_slab.len() > MAX_WIRE_SLAB_BYTES {
                return None;
            }
            let slab_len = u16::try_from(wire_slab.len() - slab_off as usize).ok()?;
            total_names_bytes = total_names_bytes.saturating_add(usize::from(slab_len) + 2);
            entries.push(DirectEntry {
                slab_off,
                slab_len,
                prefix_len,
                src_idx,
                out_idx: out_idx_u16,
                val_kind,
                flags,
                flags2,
            });
        }

        // Pad slab with 64 zero bytes so every entry copies via fixed 32/64-byte moves.
        wire_slab.resize(wire_slab.len() + 64, 0);

        Some(Self {
            wire_slab,
            log_type_full_len,
            log_type_prefix_len,
            log_type_pii_clean,
            entries,
            total_names_bytes,
            syslog_collision_mask,
            last_syslog_mask: 0,
            last_syslog_skip: Vec::new(),
            last_list_init: None,
            has_splunk_special,
            has_check_all,
            has_web_hit,
        })
    }
}

#[inline]
pub(super) fn resolve_direct_init(
    direct: &mut DirectBranchEmit,
    smask: u8,
    incoming_list: &[(&[u8], &[u8])],
    outputs: &[PlanOutput],
    key_slab: &[u8],
) -> (u8, bool, DirectSkipSrc, bool) {
    if incoming_list.is_empty() {
        let active_col = smask & direct.syslog_collision_mask;
        if active_col == 0 {
            return (0, false, DirectSkipSrc::None, false);
        }
        if direct.last_syslog_mask == active_col {
            return (0, true, DirectSkipSrc::Syslog, false);
        }
        let words = outputs.len().div_ceil(64);
        direct.last_syslog_skip.clear();
        direct.last_syslog_skip.resize(words, 0);
        for (idx, out) in outputs.iter().enumerate() {
            if out.is_dynamic_obj || out.check_all {
                continue;
            }
            let out_key = slice_u32(key_slab, out.key_off, out.key_len);
            let collides = SYSLOG_FIELD_NAMES
                .iter()
                .enumerate()
                .any(|(bit, &sname)| (active_col & (1u8 << bit)) != 0 && sname == out_key);
            if collides {
                direct.last_syslog_skip[idx >> 6] |= 1u64 << (idx & 63);
            }
        }
        direct.last_syslog_mask = active_col;
        return (0, true, DirectSkipSrc::Syslog, false);
    }

    let hit = direct.last_list_init.as_ref().is_some_and(|c| {
        c.syslog_mask == smask
            && c.names.len() == incoming_list.len()
            && c.names
                .iter()
                .zip(incoming_list)
                .all(|(&(off, len), &(k, _))| {
                    let l = usize::from(len);
                    k.len() == l && eq_key_in_buf(k, 0, &c.sig, usize::from(off), l)
                })
    });
    if hit && let Some(c) = direct.last_list_init.as_ref() {
        return (c.builtins, c.any_collision, DirectSkipSrc::List, false);
    }

    if let Some(built) = build_direct_list_init(smask, incoming_list, outputs, key_slab) {
        let builtins = built.builtins;
        let any_col = built.any_collision;
        direct.last_list_init = Some(built);
        return (builtins, any_col, DirectSkipSrc::List, false);
    }

    let mut builtins = 0u8;
    for &(name, _) in incoming_list {
        builtins |= builtin_kind_for(name);
    }
    (builtins, false, DirectSkipSrc::None, true)
}

fn build_direct_list_init(
    smask: u8,
    incoming_list: &[(&[u8], &[u8])],
    outputs: &[PlanOutput],
    key_slab: &[u8],
) -> Option<DirectListInit> {
    if incoming_list.len() > MAX_CACHED_INIT_FIELDS {
        return None;
    }
    let mut names = Vec::with_capacity(incoming_list.len());
    let mut sig = Vec::new();
    let mut builtins = 0u8;
    for &(k, _) in incoming_list {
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
    let (any_collision, skip_bits) =
        compute_output_skip_bits(outputs, key_slab, &names, &sig, smask);
    Some(DirectListInit {
        syslog_mask: smask,
        names,
        sig,
        builtins,
        any_collision,
        skip_bits,
    })
}

#[inline]
fn record_emitted_key(buf: &mut Vec<u8>, spans: &mut Vec<(u32, u16)>, key: &[u8]) {
    if let (Ok(off), Ok(len)) = (u32::try_from(buf.len()), u16::try_from(key.len())) {
        buf.extend_from_slice(key);
        spans.push((off, len));
    }
}

#[inline]
fn record_out_key(
    buf: &mut Vec<u8>,
    spans: &mut Vec<(u32, u16)>,
    outputs: &[PlanOutput],
    key_slab: &[u8],
    out_idx: u16,
) {
    let out = outputs[usize::from(out_idx)];
    let key = slice_u32(key_slab, out.key_off, out.key_len);
    record_emitted_key(buf, spans, key);
}

#[inline]
fn emitted_has_key(buf: &[u8], spans: &[(u32, u16)], limit: usize, key: &[u8]) -> bool {
    let end = limit.min(spans.len());
    let klen = key.len();
    for &(off, len) in &spans[..end] {
        if usize::from(len) == klen {
            let s = off as usize;
            if bytes_eq_fast(&buf[s..s + klen], key) {
                return true;
            }
        }
    }
    false
}

#[inline(always)]
#[allow(clippy::inline_always)]
pub(super) fn pii_skips_literal(pii: &DirectPii<'_>, key: &[u8]) -> bool {
    match pii.skip_mode {
        SkipFieldsMode::None | SkipFieldsMode::TraceSpan { .. } => false,
        SkipFieldsMode::Custom => pii.fw.is_skipped_key(key),
    }
}

#[inline(always)]
#[allow(clippy::inline_always)]
pub(super) fn pii_skips_trace_span(pii: &DirectPii<'_>, df2: u8, key: &[u8]) -> bool {
    match pii.skip_mode {
        SkipFieldsMode::None => false,
        SkipFieldsMode::TraceSpan { trace, span } => {
            (trace && (df2 & DF2_DEFAULT_TRACE) != 0) || (span && (df2 & DF2_DEFAULT_SPAN) != 0)
        }
        SkipFieldsMode::Custom => pii.fw.is_skipped_key(key),
    }
}

#[inline(always)]
#[allow(clippy::inline_always)]
pub(super) fn pii_skips_entry(
    pii: &DirectPii<'_>,
    flags2: u8,
    outputs: &[PlanOutput],
    key_slab: &[u8],
    out_idx: u16,
) -> bool {
    match pii.skip_mode {
        SkipFieldsMode::None => false,
        SkipFieldsMode::TraceSpan { trace, span } => {
            (trace && (flags2 & DF2_DEFAULT_TRACE) != 0)
                || (span && (flags2 & DF2_DEFAULT_SPAN) != 0)
        }
        SkipFieldsMode::Custom => {
            let out = outputs[usize::from(out_idx)];
            let key = slice_u32(key_slab, out.key_off, out.key_len);
            pii.fw.is_skipped_key(key)
        }
    }
}

#[inline]
pub(super) fn capture_splunk_host(splunk_host: &mut Vec<u8>, bytes: &[u8], plain: bool) {
    if !bytes.is_empty() && splunk_host.is_empty() {
        if plain {
            splunk_host.push(b'"');
            splunk_host.extend_from_slice(bytes);
            splunk_host.push(b'"');
        } else {
            push_json_bytes_lossy(splunk_host, bytes);
        }
    }
}

#[inline]
pub(super) fn emit_redacted_entry(
    entry: DirectEntry,
    wire_slab: &[u8],
    red: &[u8],
    emit_member: bool,
    want_host: bool,
    out: &mut FastOut<'_>,
    splunk_host: &mut Vec<u8>,
) {
    if want_host {
        capture_splunk_host(splunk_host, red, false);
    }
    if emit_member {
        out.write_json_kv_escaped(
            wire_slab,
            entry.slab_off as usize,
            usize::from(entry.prefix_len),
            red,
        );
    }
}

#[inline(always)]
#[allow(clippy::inline_always, clippy::too_many_arguments)]
pub(super) fn emit_const_entry(
    entry: DirectEntry,
    wire_slab: &[u8],
    outputs: &[PlanOutput],
    key_slab: &[u8],
    const_slab: &str,
    emit_member: bool,
    want_host: bool,
    pii: Option<&mut DirectPii<'_>>,
    out: &mut FastOut<'_>,
    splunk_host: &mut Vec<u8>,
) {
    let SymVal::ConstStr { start, len, plain } = outputs[usize::from(entry.out_idx)].val else {
        return;
    };
    let raw = slice_u32(const_slab.as_bytes(), start, len);
    if let Some(p) = pii
        && (entry.flags2 & DF2_CONST_NON_EMPTY) != 0
        && !pii_skips_entry(p, entry.flags2, outputs, key_slab, entry.out_idx)
    {
        p.cache.add_scanned_fields(1);
        if !p.only_builtin || (entry.flags & DF_CONST_PII_CLEAN) == 0 {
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
        capture_splunk_host(splunk_host, raw, plain);
    }
    if emit_member {
        out.write_padded_32(
            wire_slab,
            entry.slab_off as usize,
            usize::from(entry.slab_len),
        );
    }
}

#[inline(always)]
#[allow(clippy::inline_always, clippy::too_many_arguments)]
pub(super) fn emit_body_str_entry(
    entry: DirectEntry,
    wire_slab: &[u8],
    outputs: &[PlanOutput],
    key_slab: &[u8],
    orig_body: &[u8],
    start: usize,
    len: usize,
    plain_val: bool,
    emit_member: bool,
    want_host: bool,
    pii: Option<&mut DirectPii<'_>>,
    out: &mut FastOut<'_>,
    splunk_host: &mut Vec<u8>,
) {
    if let Some(p) = pii
        && len > 0
        && !pii_skips_entry(p, entry.flags2, outputs, key_slab, entry.out_idx)
    {
        p.cache.add_scanned_fields(1);
        let clean = p.body_windows_ready
            && PiiFirewall::body_subslice_is_clean(orig_body, start, start + len, p.cache);
        if !clean {
            match p
                .fw
                .redact_value_into_scratch(&orig_body[start..start + len], p.cache)
            {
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
        capture_splunk_host(splunk_host, &orig_body[start..start + len], plain_val);
    }
    if emit_member {
        if plain_val {
            out.write_plain_kv(
                wire_slab,
                entry.slab_off as usize,
                usize::from(entry.prefix_len),
                orig_body,
                start,
                len,
            );
        } else {
            out.write_json_kv_escaped(
                wire_slab,
                entry.slab_off as usize,
                usize::from(entry.prefix_len),
                &orig_body[start..start + len],
            );
        }
    }
}

#[inline]
#[allow(clippy::too_many_arguments)]
pub(super) fn emit_non_body_str_entry(
    entry: DirectEntry,
    wire_slab: &[u8],
    outputs: &[PlanOutput],
    key_slab: &[u8],
    val: &[u8],
    plain_val: bool,
    emit_member: bool,
    want_host: bool,
    pii: Option<&mut DirectPii<'_>>,
    out: &mut FastOut<'_>,
    splunk_host: &mut Vec<u8>,
) {
    if let Some(p) = pii
        && !val.is_empty()
        && !pii_skips_entry(p, entry.flags2, outputs, key_slab, entry.out_idx)
    {
        p.cache.add_scanned_fields(1);
        match p.fw.redact_value_into_scratch(val, p.cache) {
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
    if want_host {
        capture_splunk_host(splunk_host, val, plain_val);
    }
    if emit_member {
        if plain_val {
            out.write_plain_kv_bytes(
                wire_slab,
                entry.slab_off as usize,
                usize::from(entry.prefix_len),
                val,
            );
        } else {
            out.write_json_kv_escaped(
                wire_slab,
                entry.slab_off as usize,
                usize::from(entry.prefix_len),
                val,
            );
        }
    }
}

#[inline(always)]
#[allow(clippy::inline_always, clippy::too_many_arguments)]
pub(super) fn emit_i64_entry(
    entry: DirectEntry,
    wire_slab: &[u8],
    outputs: &[PlanOutput],
    key_slab: &[u8],
    n: i64,
    emit_member: bool,
    want_host: bool,
    pii: Option<&mut DirectPii<'_>>,
    out: &mut FastOut<'_>,
    splunk_host: &mut Vec<u8>,
) {
    let mut num_buf = [0u8; 32];
    let digits = fmt_i64_buf(n, &mut num_buf);
    if let Some(p) = pii
        && p.fw.looks_into(n)
        && !pii_skips_entry(p, entry.flags2, outputs, key_slab, entry.out_idx)
    {
        p.cache.add_scanned_fields(1);
        let skip_cc = p.only_builtin
            && !digits
                .first()
                .is_some_and(|&d| p.fw.int_may_match_builtin(d));
        if !skip_cc {
            match p.fw.redact_value_into_scratch(digits, p.cache) {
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
        capture_splunk_host(splunk_host, digits, true);
    }
    if emit_member {
        out.write_plain_kv_bytes(
            wire_slab,
            entry.slab_off as usize,
            usize::from(entry.prefix_len),
            digits,
        );
    }
}

#[inline]
#[allow(clippy::too_many_arguments)]
pub(super) fn emit_f64_entry(
    entry: DirectEntry,
    wire_slab: &[u8],
    f: f64,
    float_buf: &mut String,
    emit_member: bool,
    want_host: bool,
    out: &mut FastOut<'_>,
    splunk_host: &mut Vec<u8>,
) {
    float_buf.clear();
    let _ = std::fmt::Write::write_fmt(float_buf, format_args!("{f}"));
    let bytes = float_buf.as_bytes();
    if want_host {
        capture_splunk_host(splunk_host, bytes, true);
    }
    if emit_member {
        out.write_plain_kv_bytes(
            wire_slab,
            entry.slab_off as usize,
            usize::from(entry.prefix_len),
            bytes,
        );
    }
}

#[inline(always)]
#[allow(
    clippy::inline_always,
    clippy::too_many_arguments,
    clippy::too_many_lines
)]
fn emit_kv_span_entry(
    entry: DirectEntry,
    wire_slab: &[u8],
    outputs: &[PlanOutput],
    key_slab: &[u8],
    sp: KvSpan,
    orig_body: &[u8],
    unescape_buf: &[u8],
    keeps_zeros: bool,
    float_buf: &mut String,
    emit_member: bool,
    want_host: bool,
    pii: Option<&mut DirectPii<'_>>,
    out: &mut FastOut<'_>,
    splunk_host: &mut Vec<u8>,
) {
    let start = sp.val_start as usize;
    let len = sp.val_len as usize;
    if sp.in_unescape {
        let src = &unescape_buf[start..start + len];
        if sp.quoted {
            emit_non_body_str_entry(
                entry,
                wire_slab,
                outputs,
                key_slab,
                src,
                sp.plain_val,
                emit_member,
                want_host,
                pii,
                out,
                splunk_host,
            );
            return;
        }
        match parse_kv_unquoted_scalar(unescape_buf, start, len, keeps_zeros) {
            KvParsedVal::Str => emit_non_body_str_entry(
                entry,
                wire_slab,
                outputs,
                key_slab,
                src,
                sp.plain_val,
                emit_member,
                want_host,
                pii,
                out,
                splunk_host,
            ),
            KvParsedVal::Int(i) => emit_i64_entry(
                entry,
                wire_slab,
                outputs,
                key_slab,
                i,
                emit_member,
                want_host,
                pii,
                out,
                splunk_host,
            ),
            KvParsedVal::Float(f) => {
                emit_f64_entry(
                    entry,
                    wire_slab,
                    f,
                    float_buf,
                    emit_member,
                    want_host,
                    out,
                    splunk_host,
                );
            }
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
                        entry.slab_off as usize,
                        usize::from(entry.prefix_len),
                        lit,
                    );
                }
            }
        }
        return;
    }

    if sp.quoted || len == 0 {
        emit_body_str_entry(
            entry,
            wire_slab,
            outputs,
            key_slab,
            orig_body,
            start,
            len,
            sp.plain_val,
            emit_member,
            want_host,
            pii,
            out,
            splunk_host,
        );
        return;
    }

    let b0 = orig_body[start];
    // Fast path 1: non-numeric word (not starting with digit, sign, dot, or true/false).
    if !(b0.is_ascii_digit()
        || matches!(b0, b'-' | b'+' | b'.')
        || b0 == b't' && len == 4 && &orig_body[start..start + 4] == b"true"
        || b0 == b'f' && len == 5 && &orig_body[start..start + 5] == b"false")
    {
        emit_body_str_entry(
            entry,
            wire_slab,
            outputs,
            key_slab,
            orig_body,
            start,
            len,
            sp.plain_val,
            emit_member,
            want_host,
            pii,
            out,
            splunk_host,
        );
        return;
    }

    // Fast path 2: short positive integer (< 10^12, no leading zero): text matches formatted i64
    // verbatim and built-in PII never looks into integers < 10^12.
    let is_short_pos_int = (len == 1 && b0 == b'0')
        || (len <= 12
            && matches!(b0, b'1'..=b'9')
            && orig_body[start + 1..start + len]
                .iter()
                .all(u8::is_ascii_digit));
    if is_short_pos_int {
        if let Some(p) = pii
            && !p.only_builtin
            && !pii_skips_entry(p, entry.flags2, outputs, key_slab, entry.out_idx)
        {
            p.cache.add_scanned_fields(1);
            match p
                .fw
                .redact_value_into_scratch(&orig_body[start..start + len], p.cache)
            {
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
        if want_host {
            capture_splunk_host(splunk_host, &orig_body[start..start + len], true);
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
        return;
    }

    match parse_kv_unquoted_scalar(orig_body, start, len, keeps_zeros) {
        KvParsedVal::Str => emit_body_str_entry(
            entry,
            wire_slab,
            outputs,
            key_slab,
            orig_body,
            start,
            len,
            sp.plain_val,
            emit_member,
            want_host,
            pii,
            out,
            splunk_host,
        ),
        KvParsedVal::Int(i) => emit_i64_entry(
            entry,
            wire_slab,
            outputs,
            key_slab,
            i,
            emit_member,
            want_host,
            pii,
            out,
            splunk_host,
        ),
        KvParsedVal::Float(f) => {
            emit_f64_entry(
                entry,
                wire_slab,
                f,
                float_buf,
                emit_member,
                want_host,
                out,
                splunk_host,
            );
        }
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
                    entry.slab_off as usize,
                    usize::from(entry.prefix_len),
                    lit,
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn emit_runtime_entry(
    entry: DirectEntry,
    wire_slab: &[u8],
    outputs: &[PlanOutput],
    key_slab: &[u8],
    const_slab: &str,
    rv: RuntimeVal,
    orig_body: &[u8],
    orig_service: &[u8],
    unescape_buf: &[u8],
    op_buf: &[u8],
    arr_buf: &[u8],
    float_buf: &mut String,
    emit_member: bool,
    want_host: bool,
    pii: Option<&mut DirectPii<'_>>,
    out: &mut FastOut<'_>,
    splunk_host: &mut Vec<u8>,
) {
    match rv {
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
                    entry.slab_off as usize,
                    usize::from(entry.prefix_len),
                    lit,
                );
            }
        }
        RuntimeVal::Int(i) => emit_i64_entry(
            entry,
            wire_slab,
            outputs,
            key_slab,
            i,
            emit_member,
            want_host,
            pii,
            out,
            splunk_host,
        ),
        RuntimeVal::Float(f) => {
            emit_f64_entry(
                entry,
                wire_slab,
                f,
                float_buf,
                emit_member,
                want_host,
                out,
                splunk_host,
            );
        }
        RuntimeVal::Str {
            loc: StrLoc::Body { start, len },
            plain,
        } => emit_body_str_entry(
            entry,
            wire_slab,
            outputs,
            key_slab,
            orig_body,
            start as usize,
            len as usize,
            plain,
            emit_member,
            want_host,
            pii,
            out,
            splunk_host,
        ),
        RuntimeVal::Str { loc, plain } => {
            let bytes = resolve_loc_bytes(
                loc,
                orig_body,
                orig_service,
                unescape_buf,
                op_buf,
                const_slab,
            );
            emit_non_body_str_entry(
                entry,
                wire_slab,
                outputs,
                key_slab,
                bytes,
                plain,
                emit_member,
                want_host,
                pii,
                out,
                splunk_host,
            );
        }
        RuntimeVal::JsonArr { start, len } => {
            let slice = slice_u32(arr_buf, start, len);
            emit_non_body_str_entry(
                entry,
                wire_slab,
                outputs,
                key_slab,
                slice,
                false,
                emit_member,
                want_host,
                pii,
                out,
                splunk_host,
            );
        }
        RuntimeVal::Missing | RuntimeVal::WebHit(_) | RuntimeVal::RawArr { .. } => {}
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn emit_web_hit_direct(
    entry: DirectEntry,
    outputs: &[PlanOutput],
    key_slab: &[u8],
    out_vals: &[RuntimeVal],
    web_hits: &[Arc<[CachedField]>],
    key_tmp: &mut Vec<u8>,
    float_buf: &mut String,
    emitted_keys: &mut Vec<u8>,
    emitted_key_spans: &mut Vec<(u32, u16)>,
    prefix_end: usize,
    write_members: bool,
    mut pii: Option<&mut DirectPii<'_>>,
    out: &mut FastOut<'_>,
) {
    let RuntimeVal::WebHit(slot) = out_vals[usize::from(entry.src_idx)] else {
        return;
    };
    let out_meta = outputs[usize::from(entry.out_idx)];
    let prefix_bytes = slice_u32(key_slab, out_meta.key_off, out_meta.key_len);
    let hit: &[CachedField] = &web_hits[usize::from(slot)];
    key_tmp.clear();
    key_tmp.extend_from_slice(prefix_bytes);
    let prefix_len = key_tmp.len();

    for f in hit {
        key_tmp.truncate(prefix_len);
        if !f.sub_path.is_empty() {
            key_tmp.push(b'.');
            key_tmp.extend_from_slice(f.sub_path.as_bytes());
        }
        if key_tmp.is_empty() || key_tmp.len() > MAX_KEY_BYTES {
            continue;
        }
        let check_all = (entry.flags & DF_CHECK_ALL) != 0 || f.dotted;
        let limit = if check_all { usize::MAX } else { prefix_end };
        if emitted_has_key(emitted_keys, emitted_key_spans, limit, key_tmp) {
            continue;
        }
        record_emitted_key(emitted_keys, emitted_key_spans, key_tmp);
        let plain_key = out_meta.plain_key && f.plain_key;

        match &f.val {
            CachedScalar::Str(s) => {
                let raw = s.as_bytes();
                let mut drop_f = false;
                let mut red_f = false;
                if let Some(p) = pii.as_deref_mut()
                    && !raw.is_empty()
                    && !p.fw.is_skipped_key(key_tmp)
                {
                    p.cache.add_scanned_fields(1);
                    match p.fw.redact_value_into_scratch(raw, p.cache) {
                        DirectFieldMask::Clean => {}
                        DirectFieldMask::Redacted => red_f = true,
                        DirectFieldMask::DropField => drop_f = true,
                    }
                }
                if !drop_f && write_members {
                    if red_f {
                        if let Some(p) = pii.as_deref() {
                            out.write_raw_kv(key_tmp, plain_key, &p.cache.scratch, false);
                        }
                    } else {
                        out.write_raw_kv(key_tmp, plain_key, raw, f.plain_val);
                    }
                }
            }
            CachedScalar::Int(i) => {
                let mut num_buf = [0u8; 32];
                let digits = fmt_i64_buf(*i, &mut num_buf);
                let mut drop_f = false;
                let mut red_f = false;
                if let Some(p) = pii.as_deref_mut()
                    && p.fw.looks_into(*i)
                    && !p.fw.is_skipped_key(key_tmp)
                {
                    p.cache.add_scanned_fields(1);
                    let skip_cc = p.only_builtin
                        && !digits
                            .first()
                            .is_some_and(|&d| p.fw.int_may_match_builtin(d));
                    if !skip_cc {
                        match p.fw.redact_value_into_scratch(digits, p.cache) {
                            DirectFieldMask::Clean => {}
                            DirectFieldMask::Redacted => red_f = true,
                            DirectFieldMask::DropField => drop_f = true,
                        }
                    }
                }
                if !drop_f && write_members {
                    if red_f {
                        if let Some(p) = pii.as_deref() {
                            out.write_raw_kv(key_tmp, plain_key, &p.cache.scratch, false);
                        }
                    } else {
                        out.write_raw_kv(key_tmp, plain_key, digits, true);
                    }
                }
            }
            CachedScalar::Float(x) => {
                if write_members {
                    float_buf.clear();
                    let _ = std::fmt::Write::write_fmt(float_buf, format_args!("{x}"));
                    out.write_raw_kv(key_tmp, plain_key, float_buf.as_bytes(), true);
                }
            }
            CachedScalar::Bool(b) => {
                if write_members {
                    let lit = if *b {
                        b"true".as_slice()
                    } else {
                        b"false".as_slice()
                    };
                    out.write_raw_kv(key_tmp, plain_key, lit, true);
                }
            }
        }
    }
}
