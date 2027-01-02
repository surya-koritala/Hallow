//! The steps of a log type, ready to run.

use super::definition::{ArrayOp, LogTypeDef, ProcessorDef, SchemaMapperDef};
use super::event::ParsedLogEvent;
use super::grok::{CompiledGrokParser, set_nested_value};
use super::query::{QueryExpr, eval_query, parse_query};
use super::values::{
    eval_arithmetic, eval_string_builder, find_tag_value, get_nested_through_arrays,
    get_nested_value, get_nested_value_mut, is_generic_source_field, parse_value_to_epoch_ms,
    remove_nested_value, value_as_string, value_to_status,
};
use super::web::{parse_datadog_url, parse_user_agent, percent_decode_lossy};
use serde_json::{Map, Number, Value};
use std::collections::HashMap;

#[derive(Debug)]
pub(super) enum CompiledProcessor {
    Pipeline {
        filter: Option<QueryExpr>,
        processors: Vec<CompiledProcessor>,
    },
    Grok {
        source: String,
        parser: CompiledGrokParser,
    },
    AttributeRemapper {
        sources: Vec<String>,
        source_is_tag: bool,
        target: String,
        target_is_tag: bool,
        preserve_source: bool,
        override_on_conflict: bool,
        target_format: Option<String>,
    },
    DateRemapper {
        sources: Vec<String>,
    },
    StatusRemapper {
        sources: Vec<String>,
    },
    MessageRemapper {
        sources: Vec<String>,
    },
    ServiceRemapper {
        sources: Vec<String>,
    },
    TraceIdRemapper {
        sources: Vec<String>,
    },
    SpanIdRemapper {
        sources: Vec<String>,
    },
    Category {
        target: String,
        categories: Vec<(String, QueryExpr)>,
    },
    StringBuilder {
        target: String,
        template: String,
        replace_missing: bool,
    },
    UrlParser {
        sources: Vec<String>,
        target: String,
        normalize_ending_slashes: bool,
    },
    UserAgentParser {
        sources: Vec<String>,
        target: String,
        encoded: bool,
    },
    Schema {
        schema_type: String,
        version: String,
        class_name: String,
        class_uid: i64,
        profiles: Vec<String>,
        mappers: Vec<CompiledSchemaMapper>,
    },
    Arithmetic {
        expression: String,
        target: String,
        replace_missing: bool,
    },
    Lookup {
        source: String,
        target: String,
        table: HashMap<String, String>,
        default_lookup: Option<String>,
    },
    Array {
        operation: ArrayOp,
    },
    ArrayMap {
        source: String,
        target: String,
        preserve_source: bool,
        processors: Vec<CompiledProcessor>,
    },
    GeoIp {
        sources: Vec<String>,
        target: String,
    },
    ExcludeAttribute {
        attribute: String,
    },
}

#[derive(Debug)]
pub(super) enum CompiledSchemaMapper {
    Category {
        target_name: String,
        target_id: String,
        categories: Vec<(String, i64, QueryExpr)>,
        fallback_name: Option<String>,
        fallback_id: Option<i64>,
        fallback_name_sources: Vec<String>,
    },
    Remapper {
        sources: Vec<String>,
        target: String,
        preserve_source: bool,
        override_on_conflict: bool,
        target_format: Option<String>,
    },
}

#[derive(Debug)]
pub(super) struct CompiledLogType {
    pub(super) json_hint: bool,
    pub(super) has_message_grok: bool,
    pub(super) processors: Vec<CompiledProcessor>,
}

impl CompiledLogType {
    /// Returns the root `KeyValue` grok rule if a top-level `message` KV grok runs first.
    pub(super) fn message_kv_rule(&self) -> Option<super::grok::KvRuleInfo<'_>> {
        find_message_kv_rule(&self.processors)
    }

    /// Returns the first top-level `message` grok parser with compiled positional rules.
    pub(super) fn message_positional_parser(&self) -> Option<&CompiledGrokParser> {
        find_message_positional_parser(&self.processors)
    }
}

fn find_message_kv_rule(procs: &[CompiledProcessor]) -> Option<super::grok::KvRuleInfo<'_>> {
    for proc in procs {
        match proc {
            CompiledProcessor::Grok { source, parser } if source == "message" => {
                return parser.kv_rule_info();
            }
            CompiledProcessor::Pipeline {
                filter: None,
                processors,
            } => {
                if let Some(info) = find_message_kv_rule(processors) {
                    return Some(info);
                }
            }
            CompiledProcessor::Pipeline {
                filter: Some(_), ..
            } => return None,
            _ => {}
        }
    }
    None
}

fn find_message_positional_parser(procs: &[CompiledProcessor]) -> Option<&CompiledGrokParser> {
    for proc in procs {
        match proc {
            CompiledProcessor::Grok { source, parser } if source == "message" => {
                return parser.has_positional_rules().then_some(parser);
            }
            CompiledProcessor::Pipeline {
                filter: None,
                processors,
            } => {
                if let Some(parser) = find_message_positional_parser(processors) {
                    return Some(parser);
                }
            }
            CompiledProcessor::Pipeline {
                filter: Some(_), ..
            } => return None,
            _ => {}
        }
    }
    None
}

#[derive(Default)]
#[allow(clippy::struct_excessive_bools)]
pub(super) struct ExecTrack {
    pub(super) any_grok_matched: bool,
    pub(super) matched_non_catchall_grok: bool,
    pub(super) matched_rule_has_literals: bool,
    pub(super) grok_extracted_fields: usize,
    pub(super) any_changed: bool,
    pub(super) specific_changes: u32,
}

impl CompiledLogType {
    /// Runs the steps on a log and sets `matched` when it is of this type.
    pub(super) fn run(&self, ev: &mut ParsedLogEvent, received_ms: i64) -> ExecTrack {
        let is_json = !ev.custom.is_empty();
        let mut track = ExecTrack::default();
        run_processors(&self.processors, ev, received_ms, &mut track);
        ev.matched = if self.has_message_grok && !self.json_hint {
            track.any_grok_matched || (is_json && track.any_changed)
        } else {
            (is_json || track.any_grok_matched) && track.any_changed
        };
        track
    }
}

pub(super) fn compile_log_type(def: &LogTypeDef) -> Result<CompiledLogType, String> {
    let mut has_message_grok = false;
    let processors = compile_processor_list(&def.id, &def.processors, &mut has_message_grok)?;
    Ok(CompiledLogType {
        json_hint: def.json_hint,
        has_message_grok,
        processors,
    })
}

pub(super) fn compile_processor_list(
    type_id: &str,
    procs: &[ProcessorDef],
    has_message_grok: &mut bool,
) -> Result<Vec<CompiledProcessor>, String> {
    let mut out = Vec::with_capacity(procs.len());
    for p in procs {
        if let Some(cp) = compile_processor(type_id, p, has_message_grok)? {
            out.push(cp);
        }
    }
    Ok(out)
}

#[allow(clippy::too_many_lines)]
pub(super) fn compile_processor(
    type_id: &str,
    proc_def: &ProcessorDef,
    has_message_grok: &mut bool,
) -> Result<Option<CompiledProcessor>, String> {
    match proc_def {
        ProcessorDef::Pipeline {
            enabled,
            filter,
            processors,
            ..
        } => {
            if !enabled {
                return Ok(None);
            }
            let compiled_filter = filter
                .as_deref()
                .map(str::trim)
                .filter(|q| !q.is_empty())
                .map(parse_query);
            let sub = compile_processor_list(type_id, processors, has_message_grok)?;
            Ok(Some(CompiledProcessor::Pipeline {
                filter: compiled_filter,
                processors: sub,
            }))
        }
        ProcessorDef::GrokParser {
            name,
            enabled,
            source,
            support_rules,
            match_rules,
        } => {
            if !enabled {
                return Ok(None);
            }
            if source == "message" {
                *has_message_grok = true;
            }
            let parser = CompiledGrokParser::compile_datadog(support_rules, match_rules)
                .map_err(|e| format!("type '{type_id}' grok-parser '{name}': {e}"))?;
            Ok(Some(CompiledProcessor::Grok {
                source: source.clone(),
                parser,
            }))
        }
        ProcessorDef::AttributeRemapper {
            enabled,
            sources,
            source_type,
            target,
            target_type,
            preserve_source,
            override_on_conflict,
            target_format,
            ..
        } => {
            if !enabled {
                return Ok(None);
            }
            Ok(Some(CompiledProcessor::AttributeRemapper {
                sources: sources.clone(),
                source_is_tag: source_type.eq_ignore_ascii_case("tag"),
                target: target.clone(),
                target_is_tag: target_type.eq_ignore_ascii_case("tag"),
                preserve_source: *preserve_source,
                override_on_conflict: *override_on_conflict,
                target_format: target_format.clone(),
            }))
        }
        ProcessorDef::DateRemapper {
            enabled, sources, ..
        } => {
            if !enabled {
                return Ok(None);
            }
            Ok(Some(CompiledProcessor::DateRemapper {
                sources: sources.clone(),
            }))
        }
        ProcessorDef::StatusRemapper {
            enabled, sources, ..
        } => {
            if !enabled {
                return Ok(None);
            }
            Ok(Some(CompiledProcessor::StatusRemapper {
                sources: sources.clone(),
            }))
        }
        ProcessorDef::MessageRemapper {
            enabled, sources, ..
        } => {
            if !enabled {
                return Ok(None);
            }
            Ok(Some(CompiledProcessor::MessageRemapper {
                sources: sources.clone(),
            }))
        }
        ProcessorDef::ServiceRemapper {
            enabled, sources, ..
        } => {
            if !enabled {
                return Ok(None);
            }
            Ok(Some(CompiledProcessor::ServiceRemapper {
                sources: sources.clone(),
            }))
        }
        ProcessorDef::TraceIdRemapper {
            enabled, sources, ..
        } => {
            if !enabled {
                return Ok(None);
            }
            Ok(Some(CompiledProcessor::TraceIdRemapper {
                sources: sources.clone(),
            }))
        }
        ProcessorDef::SpanIdRemapper {
            enabled, sources, ..
        } => {
            if !enabled {
                return Ok(None);
            }
            Ok(Some(CompiledProcessor::SpanIdRemapper {
                sources: sources.clone(),
            }))
        }
        ProcessorDef::CategoryProcessor {
            enabled,
            target,
            categories,
            ..
        } => {
            if !enabled {
                return Ok(None);
            }
            let compiled_cats = categories
                .iter()
                .map(|c| (c.name.clone(), parse_query(&c.query)))
                .collect();
            Ok(Some(CompiledProcessor::Category {
                target: target.clone(),
                categories: compiled_cats,
            }))
        }
        ProcessorDef::StringBuilderProcessor {
            enabled,
            target,
            template,
            replace_missing,
            ..
        } => {
            if !enabled {
                return Ok(None);
            }
            Ok(Some(CompiledProcessor::StringBuilder {
                target: target.clone(),
                template: template.clone(),
                replace_missing: *replace_missing,
            }))
        }
        ProcessorDef::UrlParser {
            enabled,
            sources,
            target,
            normalize_ending_slashes,
            ..
        } => {
            if !enabled {
                return Ok(None);
            }
            Ok(Some(CompiledProcessor::UrlParser {
                sources: sources.clone(),
                target: target.clone(),
                normalize_ending_slashes: *normalize_ending_slashes,
            }))
        }
        ProcessorDef::UserAgentParser {
            enabled,
            sources,
            target,
            encoded,
            ..
        } => {
            if !enabled {
                return Ok(None);
            }
            Ok(Some(CompiledProcessor::UserAgentParser {
                sources: sources.clone(),
                target: target.clone(),
                encoded: *encoded,
            }))
        }
        ProcessorDef::SchemaProcessor {
            enabled,
            schema_type,
            version,
            class_name,
            class_uid,
            profiles,
            mappers,
            ..
        } => {
            if !enabled {
                return Ok(None);
            }
            let compiled_mappers = mappers
                .iter()
                .map(|m| match m {
                    SchemaMapperDef::SchemaCategoryMapper {
                        target_name,
                        target_id,
                        categories,
                        fallback_name,
                        fallback_id,
                        fallback_name_sources,
                        ..
                    } => CompiledSchemaMapper::Category {
                        target_name: target_name.clone(),
                        target_id: target_id.clone(),
                        categories: categories
                            .iter()
                            .map(|c| (c.name.clone(), c.id, parse_query(&c.query)))
                            .collect(),
                        fallback_name: fallback_name.clone(),
                        fallback_id: *fallback_id,
                        fallback_name_sources: fallback_name_sources.clone(),
                    },
                    SchemaMapperDef::SchemaRemapper {
                        sources,
                        target,
                        preserve_source,
                        override_on_conflict,
                        target_format,
                        ..
                    } => CompiledSchemaMapper::Remapper {
                        sources: sources.clone(),
                        target: target.clone(),
                        preserve_source: *preserve_source,
                        override_on_conflict: *override_on_conflict,
                        target_format: target_format.clone(),
                    },
                })
                .collect();
            Ok(Some(CompiledProcessor::Schema {
                schema_type: schema_type.clone(),
                version: version.clone(),
                class_name: class_name.clone(),
                class_uid: *class_uid,
                profiles: profiles.clone(),
                mappers: compiled_mappers,
            }))
        }
        ProcessorDef::ArithmeticProcessor {
            enabled,
            expression,
            target,
            replace_missing,
            ..
        } => {
            if !enabled {
                return Ok(None);
            }
            Ok(Some(CompiledProcessor::Arithmetic {
                expression: expression.clone(),
                target: target.clone(),
                replace_missing: *replace_missing,
            }))
        }
        ProcessorDef::LookupProcessor {
            enabled,
            source,
            target,
            lookup_table,
            default_lookup,
            ..
        } => {
            if !enabled {
                return Ok(None);
            }
            let table: HashMap<String, String> = lookup_table.iter().cloned().collect();
            Ok(Some(CompiledProcessor::Lookup {
                source: source.clone(),
                target: target.clone(),
                table,
                default_lookup: default_lookup.clone(),
            }))
        }
        ProcessorDef::ArrayProcessor {
            enabled, operation, ..
        } => {
            if !enabled {
                return Ok(None);
            }
            Ok(Some(CompiledProcessor::Array {
                operation: operation.clone(),
            }))
        }
        ProcessorDef::ArrayMapProcessor {
            enabled,
            source,
            target,
            preserve_source,
            processors,
            ..
        } => {
            if !enabled {
                return Ok(None);
            }
            let mut sub_has_mg = false;
            let compiled_sub = compile_processor_list(type_id, processors, &mut sub_has_mg)?;
            Ok(Some(CompiledProcessor::ArrayMap {
                source: source.clone(),
                target: target.clone(),
                preserve_source: *preserve_source,
                processors: compiled_sub,
            }))
        }
        ProcessorDef::GeoIpParser {
            enabled,
            sources,
            target,
            ..
        } => {
            if !enabled {
                return Ok(None);
            }
            Ok(Some(CompiledProcessor::GeoIp {
                sources: sources.clone(),
                target: target.clone(),
            }))
        }
        ProcessorDef::ExcludeAttribute {
            enabled,
            attribute_to_exclude,
            ..
        } => {
            if !enabled || attribute_to_exclude.is_empty() {
                return Ok(None);
            }
            Ok(Some(CompiledProcessor::ExcludeAttribute {
                attribute: attribute_to_exclude.clone(),
            }))
        }
    }
}

#[allow(clippy::too_many_lines)]
pub(super) fn run_processors(
    procs: &[CompiledProcessor],
    ev: &mut ParsedLogEvent,
    received_ms: i64,
    track: &mut ExecTrack,
) {
    for proc in procs {
        match proc {
            CompiledProcessor::Pipeline { filter, processors } => {
                if let Some(q) = filter
                    && !eval_query(q, ev)
                {
                    continue;
                }
                run_processors(processors, ev, received_ms, track);
            }
            CompiledProcessor::Grok { source, parser } => {
                let other = match source.as_str() {
                    "message" => None,
                    _ => match get_nested_value(&ev.custom, source).and_then(value_as_string) {
                        None => continue,
                        text => text,
                    },
                };
                let text = other.as_deref().unwrap_or(&ev.message);
                if let Some(info) = parser.parse_into_detailed(text, received_ms, &mut ev.custom) {
                    if source == "message" {
                        track.any_grok_matched = true;
                        track.grok_extracted_fields = track
                            .grok_extracted_fields
                            .saturating_add(info.extracted_fields);
                        if !info.is_catch_all {
                            track.matched_non_catchall_grok = true;
                        }
                        if info.has_literals {
                            track.matched_rule_has_literals = true;
                        }
                    }
                    track.any_changed = true;
                    if !info.is_catch_all || info.extracted_fields > 0 {
                        track.specific_changes = track.specific_changes.saturating_add(1);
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
                if exec_attribute_remapper(
                    ev,
                    sources,
                    *source_is_tag,
                    target,
                    *target_is_tag,
                    *preserve_source,
                    *override_on_conflict,
                    target_format.as_deref(),
                ) {
                    track.any_changed = true;
                    if sources.iter().any(|s| !is_generic_source_field(s)) {
                        track.specific_changes = track.specific_changes.saturating_add(1);
                    }
                }
            }
            CompiledProcessor::DateRemapper { sources } => {
                for src in sources {
                    if let Some(val) = get_nested_value(&ev.custom, src)
                        && let Some(ms) = parse_value_to_epoch_ms(val, received_ms)
                    {
                        ev.timestamp_ms = Some(ms);
                        if !is_generic_source_field(src) {
                            track.any_changed = true;
                            track.specific_changes = track.specific_changes.saturating_add(1);
                        }
                        break;
                    }
                }
            }
            CompiledProcessor::StatusRemapper { sources } => {
                for src in sources {
                    if let Some(val) = get_nested_value(&ev.custom, src)
                        && let Some(norm) = value_to_status(val)
                    {
                        ev.status = Some(norm);
                        if !is_generic_source_field(src) {
                            track.any_changed = true;
                            track.specific_changes = track.specific_changes.saturating_add(1);
                        }
                        break;
                    }
                }
            }
            CompiledProcessor::MessageRemapper { sources } => {
                for src in sources {
                    let text = get_nested_value(&ev.custom, src).and_then(value_as_string);
                    if let Some(s) = text {
                        remove_nested_value(&mut ev.custom, src);
                        ev.message = s;
                        if !is_generic_source_field(src) {
                            track.any_changed = true;
                            track.specific_changes = track.specific_changes.saturating_add(1);
                        }
                        break;
                    }
                }
            }
            CompiledProcessor::ServiceRemapper { sources } => {
                for src in sources {
                    if let Some(val) = get_nested_value(&ev.custom, src)
                        && let Some(s) = value_as_string(val)
                    {
                        ev.service = Some(s);
                        if !is_generic_source_field(src) {
                            track.any_changed = true;
                            track.specific_changes = track.specific_changes.saturating_add(1);
                        }
                        break;
                    }
                }
            }
            CompiledProcessor::TraceIdRemapper { sources } => {
                for src in sources {
                    let id = get_nested_value(&ev.custom, src).and_then(value_as_string);
                    if let Some(s) = id {
                        remove_nested_value(&mut ev.custom, src);
                        ev.trace_id = Some(s);
                        track.any_changed = true;
                        track.specific_changes = track.specific_changes.saturating_add(1);
                        break;
                    }
                }
            }
            CompiledProcessor::SpanIdRemapper { sources } => {
                for src in sources {
                    let id = get_nested_value(&ev.custom, src).and_then(value_as_string);
                    if let Some(s) = id {
                        remove_nested_value(&mut ev.custom, src);
                        ev.span_id = Some(s);
                        track.any_changed = true;
                        track.specific_changes = track.specific_changes.saturating_add(1);
                        break;
                    }
                }
            }
            CompiledProcessor::Category { target, categories } => {
                for (name, query) in categories {
                    if eval_query(query, ev) {
                        set_nested_value(&mut ev.custom, target, Value::String(name.clone()));
                        if !matches!(query, QueryExpr::MatchAll) {
                            track.any_changed = true;
                            track.specific_changes = track.specific_changes.saturating_add(1);
                        }
                        break;
                    }
                }
            }
            CompiledProcessor::StringBuilder {
                target,
                template,
                replace_missing,
            } => {
                if let Some(built) = eval_string_builder(template, ev, *replace_missing) {
                    set_nested_value(&mut ev.custom, target, Value::String(built));
                    if template.contains("%{") {
                        track.any_changed = true;
                        track.specific_changes = track.specific_changes.saturating_add(1);
                    }
                }
            }
            CompiledProcessor::UrlParser {
                sources,
                target,
                normalize_ending_slashes,
            } => {
                for src in sources {
                    if let Some(val) = get_nested_value(&ev.custom, src)
                        && let Some(s) = value_as_string(val)
                    {
                        let details = parse_datadog_url(&s, *normalize_ending_slashes);
                        if !details.is_empty() {
                            set_nested_value(&mut ev.custom, target, Value::Object(details));
                            track.any_changed = true;
                            track.specific_changes = track.specific_changes.saturating_add(1);
                        }
                        break;
                    }
                }
            }
            CompiledProcessor::UserAgentParser {
                sources,
                target,
                encoded,
            } => {
                for src in sources {
                    if let Some(val) = get_nested_value(&ev.custom, src)
                        && let Some(s) = value_as_string(val)
                    {
                        let decoded = if *encoded {
                            percent_decode_lossy(&s)
                        } else {
                            s
                        };
                        let details = parse_user_agent(&decoded);
                        if !details.is_empty() {
                            set_nested_value(&mut ev.custom, target, Value::Object(details));
                            track.any_changed = true;
                            track.specific_changes = track.specific_changes.saturating_add(1);
                        }
                        break;
                    }
                }
            }
            CompiledProcessor::Schema {
                schema_type,
                version,
                class_name,
                class_uid,
                profiles,
                mappers,
            } => {
                if schema_type.eq_ignore_ascii_case("ocsf") {
                    apply_ocsf_envelope(ev, version, class_name, *class_uid, profiles);
                }
                for mapper in mappers {
                    match mapper {
                        CompiledSchemaMapper::Category {
                            target_name,
                            target_id,
                            categories,
                            fallback_name,
                            fallback_id,
                            fallback_name_sources,
                        } => {
                            let mut matched_cat: Option<(&str, i64)> = None;
                            for (name, id, query) in categories {
                                if eval_query(query, ev) {
                                    matched_cat = Some((name.as_str(), *id));
                                    break;
                                }
                            }
                            let resolved = match matched_cat {
                                Some((name, id)) => {
                                    let is_fallback_cat = *fallback_id == Some(id)
                                        && fallback_name.as_deref() == Some(name);
                                    if is_fallback_cat && !fallback_name_sources.is_empty() {
                                        let from_src = fallback_name_sources.iter().find_map(|s| {
                                            get_nested_value(&ev.custom, s)
                                                .and_then(value_as_string)
                                        });
                                        Some((from_src.unwrap_or_else(|| name.to_owned()), id))
                                    } else {
                                        Some((name.to_owned(), id))
                                    }
                                }
                                None => fallback_id.map(|fid| {
                                    let from_src = fallback_name_sources.iter().find_map(|s| {
                                        get_nested_value(&ev.custom, s).and_then(value_as_string)
                                    });
                                    let nm = from_src
                                        .or_else(|| fallback_name.clone())
                                        .unwrap_or_else(|| "Other".to_owned());
                                    (nm, fid)
                                }),
                            };
                            if let Some((name, id)) = resolved {
                                if !target_name.is_empty() {
                                    set_nested_value(
                                        &mut ev.custom,
                                        target_name,
                                        Value::String(name),
                                    );
                                }
                                if !target_id.is_empty() {
                                    set_nested_value(
                                        &mut ev.custom,
                                        target_id,
                                        Value::Number(Number::from(id)),
                                    );
                                }
                                track.any_changed = true;
                                if matched_cat.is_some() {
                                    track.specific_changes =
                                        track.specific_changes.saturating_add(1);
                                }
                            }
                        }
                        CompiledSchemaMapper::Remapper {
                            sources,
                            target,
                            preserve_source,
                            override_on_conflict,
                            target_format,
                        } => {
                            if exec_attribute_remapper(
                                ev,
                                sources,
                                false,
                                target,
                                false,
                                *preserve_source,
                                *override_on_conflict,
                                target_format.as_deref(),
                            ) {
                                track.any_changed = true;
                                if sources.iter().any(|s| !is_generic_source_field(s)) {
                                    track.specific_changes =
                                        track.specific_changes.saturating_add(1);
                                }
                            }
                        }
                    }
                }
            }
            CompiledProcessor::Arithmetic {
                expression,
                target,
                replace_missing,
            } => {
                if let Some(val) = eval_arithmetic(expression, ev, *replace_missing) {
                    set_nested_value(&mut ev.custom, target, val);
                    track.any_changed = true;
                    track.specific_changes = track.specific_changes.saturating_add(1);
                }
            }
            CompiledProcessor::Lookup {
                source,
                target,
                table,
                default_lookup,
            } => {
                if let Some(src_val) =
                    get_nested_value(&ev.custom, source).and_then(value_as_string)
                {
                    if let Some(mapped) = table.get(&src_val) {
                        set_nested_value(&mut ev.custom, target, Value::String(mapped.clone()));
                        track.any_changed = true;
                        track.specific_changes = track.specific_changes.saturating_add(1);
                    } else if let Some(def) = default_lookup {
                        set_nested_value(&mut ev.custom, target, Value::String(def.clone()));
                        track.any_changed = true;
                    }
                }
            }
            CompiledProcessor::Array { operation } => {
                if exec_array_processor(ev, operation) {
                    track.any_changed = true;
                    track.specific_changes = track.specific_changes.saturating_add(1);
                }
            }
            CompiledProcessor::ArrayMap {
                source,
                target,
                preserve_source,
                processors,
            } => {
                if exec_array_map_processor(
                    ev,
                    source,
                    target,
                    *preserve_source,
                    processors,
                    received_ms,
                ) {
                    track.any_changed = true;
                    track.specific_changes = track.specific_changes.saturating_add(1);
                }
            }
            CompiledProcessor::GeoIp { sources, target } => {
                // No MaxMind GeoIP database is bundled. When a source IP is present, emit an
                // empty object `{}` to match Datadog's unmapped-IP output structure.
                for src in sources {
                    if let Some(val) = get_nested_value(&ev.custom, src)
                        && let Some(ip) = value_as_string(val)
                        && !ip.trim().is_empty()
                    {
                        set_nested_value(&mut ev.custom, target, Value::Object(Map::new()));
                        break;
                    }
                }
            }
            CompiledProcessor::ExcludeAttribute { attribute } => {
                if remove_nested_value(&mut ev.custom, attribute).is_some() {
                    track.any_changed = true;
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
pub(super) fn exec_attribute_remapper(
    ev: &mut ParsedLogEvent,
    sources: &[String],
    source_is_tag: bool,
    target: &str,
    target_is_tag: bool,
    preserve_source: bool,
    override_on_conflict: bool,
    target_format: Option<&str>,
) -> bool {
    if target.is_empty() {
        return false;
    }
    let is_in_place = sources.iter().any(|s| s == target);
    if !target_is_tag
        && !override_on_conflict
        && !is_in_place
        && get_nested_value(&ev.custom, target).is_some()
    {
        return false;
    }

    for src in sources {
        let found = if source_is_tag {
            find_tag_value(&ev.tags, src).map(Value::String)
        } else if src == "message" {
            Some(Value::String(ev.message.clone()))
        } else if src == "status" {
            let from_custom = if preserve_source || src == target {
                get_nested_value(&ev.custom, src).cloned()
            } else {
                remove_nested_value(&mut ev.custom, src)
            };
            from_custom.or_else(|| ev.status.clone().map(Value::String))
        } else if src == "service" {
            let from_custom = if preserve_source || src == target {
                get_nested_value(&ev.custom, src).cloned()
            } else {
                remove_nested_value(&mut ev.custom, src)
            };
            from_custom.or_else(|| ev.service.clone().map(Value::String))
        } else if preserve_source || src == target {
            get_nested_value(&ev.custom, src)
                .cloned()
                .or_else(|| get_nested_through_arrays(&ev.custom, src))
        } else {
            remove_nested_value(&mut ev.custom, src)
                .or_else(|| get_nested_through_arrays(&ev.custom, src))
        };

        let Some(raw_val) = found else {
            continue;
        };

        // (one that cannot be converted stays as it is)
        let final_val = target_format
            .and_then(|fmt| convert_target_format(&raw_val, fmt))
            .unwrap_or(raw_val);

        if target_is_tag {
            if let Some(s) = value_as_string(&final_val) {
                let tag = format!("{}:{}", target.to_ascii_lowercase(), s.to_ascii_lowercase());
                if !ev.tags.iter().any(|t| t == &tag) {
                    ev.tags.push(tag);
                }
            }
        } else {
            set_nested_value(&mut ev.custom, target, final_val);
        }
        return true;
    }
    false
}

/// The value as `fmt`, or `None` when it cannot be that.
pub(super) fn convert_target_format(val: &Value, fmt: &str) -> Option<Value> {
    match fmt.to_ascii_lowercase().as_str() {
        "string" => match val {
            Value::Number(n) if n.is_f64() => n.as_f64().map(format_java_double).map(Value::String),
            _ => value_as_string(val).map(Value::String),
        },
        "integer" | "int" => match val {
            Value::Number(n) => n
                .as_i64()
                .or_else(|| {
                    #[allow(clippy::cast_possible_truncation)]
                    n.as_f64().map(|f| f as i64)
                })
                .map(|i| Value::Number(Number::from(i))),
            Value::String(s) => s
                .trim()
                .parse::<i64>()
                .ok()
                .or_else(|| {
                    #[allow(clippy::cast_possible_truncation)]
                    s.trim().parse::<f64>().ok().map(|f| f as i64)
                })
                .map(|i| Value::Number(Number::from(i))),
            Value::Bool(b) => Some(Value::Number(Number::from(i64::from(*b)))),
            _ => None,
        },
        "double" | "float" => match val {
            Value::Number(n) => n.as_f64().and_then(Number::from_f64).map(Value::Number),
            Value::String(s) => s
                .trim()
                .parse::<f64>()
                .ok()
                .and_then(Number::from_f64)
                .map(Value::Number),
            _ => None,
        },
        "boolean" | "bool" => match val {
            Value::Bool(b) => Some(Value::Bool(*b)),
            Value::String(s) => {
                if s.eq_ignore_ascii_case("true") || s == "1" {
                    Some(Value::Bool(true))
                } else if s.eq_ignore_ascii_case("false") || s == "0" {
                    Some(Value::Bool(false))
                } else {
                    None
                }
            }
            _ => None,
        },
        _ => None,
    }
}

/// Format an `f64` matching Java's `Double.toString` (used by Datadog's `targetFormat: string`):
/// uses `E` scientific notation for `|f| >= 1e7` or `0 < |f| < 1e-3`.
pub(super) fn format_java_double(f: f64) -> String {
    let abs = f.abs();
    if abs > 0.0 && !(1e-3..1e7).contains(&abs) {
        let s = format!("{f:E}");
        if let Some((mant, exp)) = s.split_once('E')
            && !mant.contains('.')
        {
            return format!("{mant}.0E{exp}");
        }
        s
    } else {
        let s = f.to_string();
        if s.contains('.') { s } else { format!("{s}.0") }
    }
}

pub(super) fn apply_ocsf_envelope(
    ev: &mut ParsedLogEvent,
    version: &str,
    class_name: &str,
    class_uid: i64,
    profiles: &[String],
) {
    if !version.is_empty() {
        set_nested_value(
            &mut ev.custom,
            "ocsf.metadata.version",
            Value::String(version.to_owned()),
        );
    }
    if !profiles.is_empty() {
        set_nested_value(
            &mut ev.custom,
            "ocsf.metadata.profiles",
            Value::Array(profiles.iter().cloned().map(Value::String).collect()),
        );
    }
    set_nested_value(
        &mut ev.custom,
        "ocsf.class_uid",
        Value::Number(Number::from(class_uid)),
    );
    let cat_uid = class_uid / 1000;
    set_nested_value(
        &mut ev.custom,
        "ocsf.category_uid",
        Value::Number(Number::from(cat_uid)),
    );
    if let Some(cat_name) = ocsf_category_name(cat_uid) {
        set_nested_value(
            &mut ev.custom,
            "ocsf.category_name",
            Value::String(cat_name.to_owned()),
        );
    }
    if !class_name.is_empty() {
        set_nested_value(
            &mut ev.custom,
            "ocsf.class_name",
            Value::String(class_name.to_owned()),
        );
    }
}

pub(super) const fn ocsf_category_name(cat_uid: i64) -> Option<&'static str> {
    match cat_uid {
        1 => Some("System Activity"),
        2 => Some("Findings"),
        3 => Some("Identity & Access Management"),
        4 => Some("Network Activity"),
        5 => Some("Discovery"),
        6 => Some("Application Activity"),
        7 => Some("Remediation"),
        8 => Some("Unmanned Systems"),
        _ => None,
    }
}

pub(super) fn exec_array_processor(ev: &mut ParsedLogEvent, op: &ArrayOp) -> bool {
    match op {
        ArrayOp::Append {
            source,
            target,
            preserve_source,
        } => {
            let found = if *preserve_source {
                get_nested_value(&ev.custom, source).cloned()
            } else {
                remove_nested_value(&mut ev.custom, source)
            };
            let Some(val) = found else {
                return false;
            };
            match get_nested_value_mut(&mut ev.custom, target) {
                Some(Value::Array(arr)) => {
                    arr.push(val);
                }
                _ => {
                    set_nested_value(&mut ev.custom, target, Value::Array(vec![val]));
                }
            }
            true
        }
        ArrayOp::Select {
            source,
            target,
            value_to_extract,
        } => {
            let Some(Value::Array(arr)) = get_nested_value(&ev.custom, source) else {
                return false;
            };
            let picked = if let Some(filter_kv) = value_to_extract.strip_prefix("filter:") {
                let (k, v) = filter_kv.split_once(':').unwrap_or((filter_kv, ""));
                arr.iter()
                    .find(|item| {
                        item.as_object()
                            .and_then(|o| get_nested_value(o, k))
                            .and_then(value_as_string)
                            .is_some_and(|s| s == v)
                    })
                    .cloned()
            } else if let Ok(idx) = value_to_extract.parse::<usize>() {
                arr.get(idx).cloned()
            } else {
                arr.iter()
                    .find(|item| value_as_string(item).is_some_and(|s| s == *value_to_extract))
                    .cloned()
            };
            if let Some(v) = picked {
                set_nested_value(&mut ev.custom, target, v);
                true
            } else {
                false
            }
        }
        ArrayOp::Length { source, target } => {
            let Some(Value::Array(arr)) = get_nested_value(&ev.custom, source) else {
                return false;
            };
            let len = i64::try_from(arr.len()).unwrap_or(0);
            set_nested_value(&mut ev.custom, target, Value::Number(Number::from(len)));
            true
        }
    }
}

pub(super) fn exec_array_map_processor(
    ev: &mut ParsedLogEvent,
    source: &str,
    target: &str,
    preserve_source: bool,
    processors: &[CompiledProcessor],
    received_ms: i64,
) -> bool {
    if source.is_empty() || target.is_empty() {
        return false;
    }
    let src_val = if preserve_source {
        get_nested_value(&ev.custom, source).cloned()
    } else {
        remove_nested_value(&mut ev.custom, source)
    };
    let Some(Value::Array(items)) = src_val else {
        return false;
    };

    let mut mapped = Vec::with_capacity(items.len());
    for elem in items {
        let mut sub_ev = ParsedLogEvent {
            message: String::new(),
            timestamp_ms: ev.timestamp_ms,
            status: ev.status.clone(),
            service: ev.service.clone(),
            trace_id: None,
            span_id: None,
            tags: ev.tags.clone(),
            custom: Map::new(),
            matched: false,
        };
        sub_ev.custom.insert("$sourceElem".to_owned(), elem);
        let mut sub_track = ExecTrack::default();
        run_processors(processors, &mut sub_ev, received_ms, &mut sub_track);
        if let Some(target_elem) = sub_ev.custom.remove("$targetElem")
            && !target_elem.is_null()
        {
            mapped.push(target_elem);
        }
    }
    if mapped.is_empty() {
        return false;
    }
    set_nested_value(&mut ev.custom, target, Value::Array(mapped));
    true
}
