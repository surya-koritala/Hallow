//! One log type: what tells its logs from others, and its steps, which are made ready the first
//! time a log needs them.

use super::definition::{ArrayOp, LogTypeDef, ProcessorDef};
use super::event::ParsedLogEvent;
use super::grok::CompiledGrokParser;
use super::steps::{CompiledLogType, ExecTrack, compile_log_type};
use crate::config::LogLevel;
use crate::obslog::log_event;
use serde::Deserialize;
use std::sync::OnceLock;

/// The part of a definition that is needed to tell its logs from others.
#[derive(Debug, Deserialize)]
pub(super) struct Marks {
    pub(super) id: String,
    #[serde(default)]
    pub(super) sources: Vec<String>,
    #[serde(default)]
    pub(super) detect_literals: Vec<String>,
    #[serde(default)]
    detect_least: u32,
    #[serde(default)]
    json_hint: bool,
}

#[derive(Debug)]
pub(super) struct LogType {
    pub(super) id: String,
    pub(super) json_hint: bool,
    /// How many of its texts a log must have when nothing names the type.
    pub(super) least: u32,
    /// The length of all the text that logs of this type may have.
    pub(super) specificity: u32,
    /// The definition as JSON, for one that comes with Hallow.
    builtin: &'static str,
    ocsf: bool,
    steps: OnceLock<Option<CompiledLogType>>,
}

impl LogType {
    /// One that comes with Hallow. Tests check that the steps of each are right.
    pub(super) fn builtin(json: &'static str, ocsf: bool) -> Result<(Self, Marks), String> {
        let marks: Marks = serde_json::from_str(json).map_err(|e| e.to_string())?;
        Ok((Self::new(&marks, json, ocsf, OnceLock::new()), marks))
    }

    /// One of the user, whose steps are checked at once.
    pub(super) fn from_def(mut def: LogTypeDef, ocsf: bool) -> Result<(Self, Marks), String> {
        if !ocsf {
            def.processors = without_ocsf(&def.processors);
        }
        let steps = OnceLock::from(Some(compile_log_type(&def)?));
        let marks = Marks {
            id: def.id,
            sources: def.sources,
            detect_literals: def.detect_literals,
            detect_least: def.detect_least,
            json_hint: def.json_hint,
        };
        Ok((Self::new(&marks, "", ocsf, steps), marks))
    }

    fn new(
        marks: &Marks,
        builtin: &'static str,
        ocsf: bool,
        steps: OnceLock<Option<CompiledLogType>>,
    ) -> Self {
        let length = marks.detect_literals.iter().map(String::len).sum::<usize>();
        Self {
            id: marks.id.clone(),
            json_hint: marks.json_hint,
            least: marks.detect_least,
            specificity: u32::try_from(length).unwrap_or(u32::MAX),
            builtin,
            ocsf,
            steps,
        }
    }

    fn compile_builtin(&self) -> Option<CompiledLogType> {
        let steps = serde_json::from_str::<LogTypeDef>(self.builtin)
            .map_err(|e| e.to_string())
            .and_then(|mut def| {
                if !self.ocsf {
                    def.processors = without_ocsf(&def.processors);
                }
                compile_log_type(&def)
            });
        steps
            .inspect_err(|e| {
                let fields = [("log_type", self.id.as_str()), ("error", e)];
                log_event(LogLevel::Error, "log_type_not_usable", &fields);
            })
            .ok()
    }

    pub(super) fn compiled(&self) -> Option<&CompiledLogType> {
        self.steps.get_or_init(|| self.compile_builtin()).as_ref()
    }

    pub(super) const fn ocsf(&self) -> bool {
        self.ocsf
    }

    /// Runs the steps on a log and sets `matched` when it is of this type. `None` when the steps
    /// cannot be used.
    pub(super) fn run(
        &self,
        event: &mut ParsedLogEvent,
        service: Option<&str>,
        received_ms: i64,
    ) -> Option<ExecTrack> {
        let steps = self.compiled()?;
        if let Some(service) = service
            && event.service.is_none()
        {
            event.service = Some(service.to_owned());
        }
        let track = steps.run(event, received_ms);
        if !self.ocsf {
            event.custom.remove("ocsf");
        }
        Some(track)
    }
}

/// The steps without those that only write the `ocsf` copy of what others found. All steps when
/// others need that copy.
fn without_ocsf(all: &[ProcessorDef]) -> Vec<ProcessorDef> {
    let mut steps = all.to_vec();
    drop_ocsf(&mut steps);
    let needed = serde_json::to_string(&steps).is_ok_and(|left| left.contains("ocsf."));
    if needed { all.to_vec() } else { steps }
}

fn drop_ocsf(steps: &mut Vec<ProcessorDef>) {
    let other = |target: &str| target != "ocsf" && !target.starts_with("ocsf.");
    steps.retain_mut(|step| match step {
        ProcessorDef::Pipeline { processors, .. } => {
            drop_ocsf(processors);
            !processors.is_empty()
        }
        ProcessorDef::SchemaProcessor { schema_type, .. } => schema_type != "ocsf",
        ProcessorDef::GrokParser {
            support_rules,
            match_rules,
            ..
        } => {
            !match_rules.contains("ocsf.")
                || CompiledGrokParser::compile_datadog(support_rules, match_rules)
                    .map_or(true, |rules| rules.fields().any(other))
        }
        ProcessorDef::AttributeRemapper { target, .. }
        | ProcessorDef::CategoryProcessor { target, .. }
        | ProcessorDef::StringBuilderProcessor { target, .. }
        | ProcessorDef::UrlParser { target, .. }
        | ProcessorDef::UserAgentParser { target, .. }
        | ProcessorDef::ArithmeticProcessor { target, .. }
        | ProcessorDef::LookupProcessor { target, .. }
        | ProcessorDef::ArrayMapProcessor { target, .. }
        | ProcessorDef::GeoIpParser { target, .. }
        | ProcessorDef::ArrayProcessor {
            operation:
                ArrayOp::Append { target, .. }
                | ArrayOp::Select { target, .. }
                | ArrayOp::Length { target, .. },
            ..
        }
        | ProcessorDef::ExcludeAttribute {
            attribute_to_exclude: target,
            ..
        } => other(target),
        _ => true,
    });
}
