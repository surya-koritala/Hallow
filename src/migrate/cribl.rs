//! Cribl Stream: inputs, pipelines, routes and outputs.

use super::cribl_js::{
    cribl_eval_value_to_step, cribl_filter_to_hallow, extract_cribl_suppress_key,
    is_simple_field_ident, parse_cribl_regex, strip_js_regex_delimiters,
};
use super::cribl_out::{migrate_cribl_output, output_steps};
use super::flows::{Graph, LogOrigin, Only, takes_metrics};
use super::tree::{Opts, Val};
use super::vrl::Names;
use super::{
    MigratedConfig, MigratedHttp, MigratedKafka, MigratedPiiRule, MigratedPipeRoute,
    MigratedPipeline, MigratedPromScrape, MigratedS3Sqs, MigratedStatsd, MigratedStep,
    MigratedSyslog, ensure_http_scheme, extract_env_var, files_rule, is_condition, sanitize_ident,
    toml_quote, unquote_single_js_literal,
};
use crate::pipeline::text_regex;
use crate::tape::is_like;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// The files of one group, without those of its packs, which have routes of their own.
pub(super) fn own_files<'a>(
    files: &'a [(PathBuf, String)],
    ir: &mut MigratedConfig,
) -> Result<Vec<&'a (PathBuf, String)>, String> {
    let group = |(path, _): &(PathBuf, String)| {
        let mut parts = path.iter().skip_while(|part| *part != "groups").skip(1);
        let name = parts.next()?.to_string_lossy().into_owned();
        parts.next().map(|_| name)
    };
    let groups: BTreeSet<String> = files.iter().filter_map(group).collect();
    if groups.len() > 1 {
        let groups: Vec<String> = groups.into_iter().collect();
        return Err(format!(
            "these are the settings of the groups {}; each has its own routes, so give the folder of one group",
            groups.join(", ")
        ));
    }
    let names = files
        .iter()
        .filter(|(path, _)| path.ends_with("package.json"));
    let mut packs: Vec<&Path> = names.filter_map(|(path, _)| path.parent()).collect();
    packs.retain(|pack| files.iter().any(|(path, _)| !path.starts_with(pack)));
    for pack in &packs {
        ir.warnings.push(format!(
            "the Cribl pack '{}' has routes of its own and is not taken over; move its folder by itself",
            pack.file_name().unwrap_or_default().to_string_lossy()
        ));
    }
    let is_own = |(path, _): &&(PathBuf, String)| !packs.iter().any(|pack| path.starts_with(pack));
    Ok(files.iter().filter(is_own).collect())
}

/// Settings that Hallow does by itself or that do not change what arrives.
const NO_WORDS: [&str; 78] = [
    "id",
    "type",
    "disabled",
    "description",
    "environment",
    "streamtags",
    "notifications",
    "systemFields",
    "status",
    "authType",
    "awsAuthenticationMethod",
    "signatureVersion",
    "durationSeconds",
    "sendToRoutes",
    "connections",
    "pipeline",
    "metadata",
    "pq",
    "pqEnabled",
    "pqMode",
    "pqPath",
    "pqMaxSize",
    "pqMaxFileSize",
    "pqCompress",
    "pqOnBackpressure",
    "pqStrictOrdering",
    "pqRatePerSec",
    "pqControls",
    "onBackpressure",
    "onDiskFullBackpressure",
    "concurrency",
    "maxPayloadSizeKB",
    "maxPayloadEvents",
    "maxRecordSizeKB",
    "flushEventCount",
    "flushPeriodSec",
    "timeoutSec",
    "connectionTimeout",
    "requestTimeout",
    "writeTimeout",
    "socketTimeout",
    "authenticationTimeout",
    "keepAlive",
    "keepAliveTime",
    "keepAliveTimeout",
    "reuseConnections",
    "useRoundRobinDns",
    "dnsResolvePeriodSec",
    "loadBalanceStatsPeriodSec",
    "maxConcurrentSenders",
    "failedRequestLoggingMode",
    "safeHeaders",
    "responseRetrySettings",
    "timeoutRetrySettings",
    "responseHonorRetryAfterHeader",
    "maxRetries",
    "maxBackOff",
    "initialBackoff",
    "backoffRate",
    "ack",
    "stagePath",
    "addIdToStagePath",
    "removeEmptyDirs",
    "maxFileSizeMB",
    "maxFileOpenTimeSec",
    "maxFileIdleTimeSec",
    "maxOpenFiles",
    "maxConcurrentFileParts",
    "writeHighWaterMark",
    "verifyPermissions",
    "compressionLevel",
    "maxActiveReq",
    "maxActiveCxn",
    "maxRequestsPerSocket",
    "maxBufferSize",
    "activityLogSampleRate",
    "shutdownTimeoutMs",
    "staleChannelFlushMs",
];

/// Say which settings were not read. Cribl writes down nearly all there are, so those that are off
/// or as they usually are need no words.
pub(super) fn tell_unread(what: &str, id: &str, opts: &Opts<'_>, ir: &mut MigratedConfig) {
    let is_usual = |path: &str| match opts.text(path).as_deref() {
        Some("/.*/" | "/^$/") => true,
        Some("true") => path.ends_with("rejectUnauthorized"),
        _ => false,
    };
    let mut unread = opts.unread(&NO_WORDS);
    unread.retain(|path| !opts.is_off(path) && !is_usual(path));
    if !unread.is_empty() {
        ir.warnings.push(format!(
            "Cribl {what} '{id}': not taken over: {}",
            unread.join(", ")
        ));
    }
}

/// A file of Cribl's folder of settings, as a part of a bundle.
pub(super) fn in_its_place(path: &Path, val: Val) -> Val {
    let name = |path: &Path| {
        let name = path.file_stem().and_then(|name| name.to_str());
        name.unwrap_or_default().to_owned()
    };
    let nothing = Val::Map(Vec::new());
    match name(path).as_str() {
        "route" | "routes" => Val::Map(vec![("routes".to_owned(), val)]),
        // `pipelines/NAME/conf.yml`
        "conf" => {
            let id = path.parent().map(name).unwrap_or_default();
            let pipeline = Val::Map(vec![("conf".to_owned(), val)]);
            let pipelines = Val::Map(vec![(id, pipeline)]);
            Val::Map(vec![("pipelines".to_owned(), pipelines)])
        }
        _ if ["inputs", "outputs", "pipelines"]
            .iter()
            .any(|part| val.get(part).is_some()) =>
        {
            val
        }
        _ => nothing,
    }
}

pub(super) fn migrate(root: &Val, ir: &mut MigratedConfig) -> Result<(), String> {
    let Some(top) = root.as_map() else {
        return Err("Cribl Stream YAML root must be a mapping".to_owned());
    };

    let has_bundle_section = top
        .iter()
        .any(|(k, _)| matches!(k.as_str(), "inputs" | "pipelines" | "routes" | "outputs"));
    let has_standalone_pipeline = root.get("conf").and_then(|c| c.get("functions")).is_some()
        || root.get("functions").is_some();

    if !has_bundle_section && !has_standalone_pipeline {
        return Err(
            "Cribl Stream YAML must contain at least one of inputs, pipelines, routes, outputs, or conf.functions"
                .to_owned(),
        );
    }

    let mut inputs = read_inputs(root, ir);
    agree_on_names(&mut inputs, root);

    let mut pipelines = Vec::new();
    if let Some(all) = root.get("pipelines") {
        pipelines = cribl_entries(all, "pipeline");
    }
    if has_standalone_pipeline {
        let id = root.get_str("id");
        pipelines.push((id.unwrap_or_else(|| "cribl_pipeline".to_owned()), root));
    }
    let mut sources = Vec::new();
    let mut marked: Vec<(String, Val)> = Vec::new();
    for (id, cfg) in pipelines {
        let mut cfg = cfg.clone();
        mark_inputs(&mut cfg, &inputs, &mut sources, ir);
        marked.push((id, cfg));
    }
    let pipelines: Vec<(String, &Val)> = marked.iter().map(|(id, cfg)| (id.clone(), cfg)).collect();
    let mut default = None;
    let mut nowhere = BTreeSet::from(["devnull".to_owned()]);
    let mut outputs = Vec::new();
    if let Some(all) = root.get("outputs") {
        for (id, cfg) in cribl_entries(all, "output") {
            match cfg.get_str("type").as_deref() {
                Some("devnull") => {
                    nowhere.insert(id);
                }
                Some("default") => default = cfg.get_str("defaultId"),
                _ => outputs.push((id, cfg)),
            }
        }
    }

    first_rules(&mut inputs, &pipelines, ir);
    let mut routes = Routes {
        inputs: &inputs,
        pipelines,
        outputs: &outputs,
        default: default.clone(),
        made: Vec::new(),
        came: BTreeMap::new(),
    };
    routes.quick_connect(ir);
    if let Some(routes_val) = root.get("routes") {
        let route_items = routes_val
            .as_seq()
            .or_else(|| routes_val.get("routes").and_then(Val::as_seq))
            .unwrap_or(&[]);
        routes.migrate(route_items, ir);
    }
    routes.pipelines_left(ir);
    finish_rules(&sources, ir);

    let mut names = BTreeMap::new();
    for (id, cfg) in &outputs {
        let known = ir.destinations.len();
        let came = routes.came.get(id).cloned();
        let came = came.unwrap_or_else(|| all_names(&inputs));
        migrate_cribl_output(id, cfg, &came, ir);
        if let Some(dest) = ir.destinations.get(known) {
            names.insert(id.clone(), dest.name.clone());
        }
    }
    for rule in &mut ir.pipe_routes {
        let default = default.as_ref().filter(|_| rule.output == "default");
        if nowhere.contains(default.unwrap_or(&rule.output)) {
            "null".clone_into(&mut rule.output);
        }
    }
    route_cribl_outputs(&names, default.as_deref(), &inputs, ir);
    Ok(())
}

fn read_inputs<'a>(root: &'a Val, ir: &mut MigratedConfig) -> Vec<Input<'a>> {
    let mut inputs = Vec::new();
    if let Some(all) = root.get("inputs") {
        for (id, cfg) in cribl_entries(all, "input") {
            if cribl_is_disabled(cfg) {
                continue;
            }
            let kind = cfg.get_str("type").unwrap_or_else(|| id.clone());
            let kind = kind.to_ascii_lowercase();
            let opts = Opts::new(cfg);
            let read =
                |ir: &mut MigratedConfig, _: &mut Graph| migrate_cribl_input(&id, &kind, &opts, ir);
            let (origin, place) = ir.with_own_place(&id, read, &mut Graph::default());
            if let Some(mut origin) = origin {
                origin.place = place;
                tell_unread("input", &id, &opts, ir);
                ir.mapped_sources += 1;
                inputs.push(Input {
                    id: format!("{kind}:{id}"),
                    names: names_of(origin.source),
                    steps: first_steps(origin.source),
                    origin,
                    cfg,
                });
            }
        }
    }
    inputs
}

/// Put the conditions about inputs into all steps, and tell which fields of Cribl are not there.
fn finish_rules(sources: &[String], ir: &mut MigratedConfig) {
    let mut inner = InnerFields::default();
    for pipeline in &mut ir.pipelines {
        finish_steps(&mut pipeline.steps, sources);
        inner.read(&pipeline.steps);
    }
    for rule in &ir.pipe_routes {
        inner.read_text(&rule.filter);
    }
    let unknown: Vec<&str> = inner
        .read
        .difference(&inner.set)
        .map(String::as_str)
        .collect();
    if !unknown.is_empty() {
        ir.warnings.push(format!(
            "Hallow does not have these fields of Cribl itself, so change the rules that ask for them: {}",
            unknown.join(", ")
        ));
    }
}

/// Let each destination get the logs of the routes that send to it.
fn route_cribl_outputs(
    names: &BTreeMap<String, String>,
    default: Option<&str>,
    inputs: &[Input<'_>],
    ir: &mut MigratedConfig,
) {
    let all: BTreeSet<String> = ir.destinations.iter().map(|d| d.name.clone()).collect();
    let used: BTreeSet<String> = ir.pipe_routes.iter().map(|r| r.output.clone()).collect();
    let mut reached = BTreeSet::new();
    for output in &used {
        let id = default.filter(|_| output == "default").unwrap_or(output);
        let targets = match names.get(id) {
            Some(name) => BTreeSet::from([name.clone()]),
            None if matches!(id, "null" | PASSED_ON) => continue,
            None if id == "default" => {
                ir.warnings.push(
                    "Cribl routes send to 'default', which the bundle does not name; those logs go to every destination"
                        .to_owned(),
                );
                all.clone()
            }
            None => {
                ir.warnings.push(format!(
                    "Cribl routes send to output '{id}', which has no destination in Hallow yet; those logs go nowhere"
                ));
                continue;
            }
        };
        ir.route_to(&format!("to_{output}"), "", output, &targets);
        reached.extend(targets);
    }
    if reached.is_empty() {
        ir.route_to("migrated_default", "", "", &all);
        return;
    }
    let unused: Vec<&str> = all.difference(&reached).map(String::as_str).collect();
    if !unused.is_empty() {
        ir.warnings.push(format!(
            "no Cribl route sends to these outputs, so they get no logs: {}",
            unused.join(", ")
        ));
    }
    // Rules only see logs.
    let takers = ir.destinations.iter().filter(|d| takes_metrics(d.kind));
    let takers: BTreeSet<String> = takers.map(|d| d.name.clone()).collect();
    for signal in ["metrics", "traces"] {
        let mut from = inputs.iter().filter(|input| has_signal(input, signal));
        let Some(first) = from.next() else {
            continue;
        };
        if takers.is_empty() {
            ir.warnings.push(format!(
                "no destination takes the {signal} of the Cribl input '{}' yet, so they go nowhere",
                first.id
            ));
        }
        ir.route_to(signal, signal, "", &takers);
    }
}

fn has_signal(input: &Input<'_>, signal: &str) -> bool {
    match input.origin.source {
        "otlp" => true,
        "statsd" | "prometheus_scrape" | "prom_rw" | "host_metrics" => signal == "metrics",
        _ => false,
    }
}

/// The output of a rule whose logs go on to the next one.
const PASSED_ON: &str = "none";

/// An input that Hallow has a source for.
#[derive(Debug)]
struct Input<'a> {
    /// Its type and name, as in `__inputId`.
    id: String,
    /// What tells its logs from others.
    origin: LogOrigin,
    names: Names,
    /// What Cribl does with its logs before the routes.
    steps: Vec<MigratedStep>,
    cfg: &'a Val,
}

/// The names in Hallow of what logs of a source have, and the names in Cribl.
fn names_of(source: &str) -> Names {
    let mut names = Names::new(match source {
        "files" => &[("log.file.path", "source"), ("host.name", "host")],
        "syslog" => &[
            ("app_name", "appname"),
            ("proc_id", "procid"),
            ("msg_id", "msgid"),
            ("syslog.facility", "facility"),
            ("syslog.severity", "severity"),
            ("syslog.version", ""),
            ("syslog.priority", ""),
        ],
        "kafka" => &[
            ("kafka.topic", ""),
            ("kafka.partition", ""),
            ("kafka.offset", ""),
            ("kafka.key", ""),
        ],
        "journald" => &[
            ("journald.unit", "_SYSTEMD_UNIT"),
            ("journald.priority", "PRIORITY"),
            ("syslog.identifier", "SYSLOG_IDENTIFIER"),
            ("process.pid", "_PID"),
            ("journald.cursor", "__CURSOR"),
            ("host.name", "host"),
        ],
        "datadog_logs" => &[
            ("service", "service"),
            ("severity", "status"),
            ("dd.source", "ddsource"),
            ("dd.tags", "ddtags"),
        ],
        _ => &[],
    });
    names.set("body", "_raw");
    for (ours, theirs) in [
        ("splunk.source", "source"),
        ("splunk.sourcetype", "sourcetype"),
        ("splunk.index", "index"),
    ] {
        if !names.has(theirs) {
            names.set(ours, theirs);
        }
    }
    names
}

fn all_names<'a>(inputs: impl IntoIterator<Item = &'a Input<'a>>) -> Names {
    let mut inputs = inputs.into_iter();
    let first = inputs.next().map(|input| input.names.clone());
    let mut all = first.unwrap_or_else(|| names_of(""));
    for input in inputs {
        all.join(&input.names);
    }
    all
}

/// What Cribl does with each log of a source.
fn first_steps(source: &str) -> Vec<MigratedStep> {
    match source {
        // (it has the text without what comes before it, and `_raw`)
        "syslog" => vec![MigratedStep::CopyField {
            from: "body".to_owned(),
            to: "message".to_owned(),
        }],
        "files" | "s3_sqs" => vec![MigratedStep::AutoTimestamp {
            field: String::new(),
        }],
        _ => Vec::new(),
    }
}

/// Where the settings use a name that stands for different fields of Hallow, such as `host`, let all
/// logs have the same one.
fn agree_on_names(inputs: &mut [Input<'_>], root: &Val) {
    let is_used = |name: &str, inputs: &[Input<'_>]| {
        let parts = ["pipelines", "routes", "outputs", "conf", "functions"];
        let mut parts = parts.iter().filter_map(|part| root.get(part));
        // (an event of Splunk has a source of its own)
        let has_own =
            |input: &Input<'_>| name == "source" && input.origin.source.starts_with("splunk_");
        parts.any(|part| has_word(part, name))
            || inputs.iter().any(|i| has_own(i) || has_word(i.cfg, name))
    };
    for (name, usual) in [("host", "host"), ("source", "splunk.source")] {
        let ours: BTreeSet<String> = inputs.iter().map(|input| input.names.of(name)).collect();
        if !is_used(name, inputs) {
            // (then no log has a field that only a rule would give it)
            if name == "source" {
                for input in inputs.iter_mut() {
                    input.names.fields.retain(|(ours, _)| ours != usual);
                }
            }
            continue;
        }
        if ours.len() < 2 {
            continue;
        }
        for input in inputs.iter_mut() {
            let from = input.names.of(name);
            if from != usual && input.names.has(name) {
                input.names.set(&from, "");
                input.names.set(usual, name);
                input.steps.push(MigratedStep::CopyField {
                    from,
                    to: usual.to_owned(),
                });
            }
        }
    }
}

/// Whether a value in `val` has this word in it.
fn has_word(val: &Val, word: &str) -> bool {
    match val {
        Val::Map(all) => all.iter().any(|(_, val)| has_word(val, word)),
        Val::Seq(all) => all.iter().any(|val| has_word(val, word)),
        Val::Scalar(text) => {
            let is_part = |c: Option<char>| c.is_some_and(|c| c.is_alphanumeric() || c == '_');
            text.match_indices(word).any(|(at, _)| {
                !is_part(text[..at].chars().next_back())
                    && !is_part(text[at + word.len()..].chars().next())
            })
        }
    }
}

/// The names in Hallow of the fields in a piece of JavaScript.
pub(super) fn name_in_rules(names: &Names, field: &str) -> String {
    match field {
        "_raw" => "_raw".to_owned(),
        _ => names.of(field),
    }
}

fn cribl_entries<'a>(val: &'a Val, fallback_prefix: &str) -> Vec<(String, &'a Val)> {
    match val {
        Val::Map(entries) => entries.iter().map(|(k, v)| (k.clone(), v)).collect(),
        Val::Seq(items) => items
            .iter()
            .enumerate()
            .map(|(idx, item)| {
                let id = item
                    .get_str("id")
                    .or_else(|| item.get_str("name"))
                    .unwrap_or_else(|| format!("{fallback_prefix}_{idx}"));
                (id, item)
            })
            .collect(),
        Val::Scalar(_) => Vec::new(),
    }
}

pub(super) fn cribl_is_disabled(cfg: &Val) -> bool {
    cfg.get_str("disabled")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
}

fn cribl_src_field(raw: Option<&str>) -> String {
    match raw.map(str::trim) {
        None | Some("" | "_raw" | "body") => String::new(),
        Some(other) => other.to_owned(),
    }
}

/// Add the source for an input. Returns what tells its logs from others.
fn migrate_cribl_input(
    id: &str,
    kind: &str,
    cfg: &Opts<'_>,
    ir: &mut MigratedConfig,
) -> Option<LogOrigin> {
    if kind == "file" {
        return Some(files(id, cfg, ir));
    }
    let source = source_of(id, kind, cfg, ir)?;
    let topics = cfg.list("topics");
    let only = match source {
        "kafka" if !topics.is_empty() => Only::Values("kafka.topic", topics),
        _ => Only::Nothing,
    };
    Some(LogOrigin::new(id, source, only))
}

/// The files of an input. In Cribl a `*` in a pattern stands for folders too, and the pattern is
/// about the whole path.
fn files(id: &str, cfg: &Opts<'_>, ir: &mut MigratedConfig) -> LogOrigin {
    let folder = cfg.text("path").unwrap_or_else(|| "/var/log".to_owned());
    let folder = folder.trim_end_matches('/');
    let is_flat = cfg.text("depth").as_deref() == Some("0");
    let path_of = |name: &str| {
        let name = name.replace("/*/", "/**/");
        if name.starts_with('/') {
            return name;
        }
        let name = name.strip_prefix("*/").unwrap_or(&name);
        let name = match name.strip_suffix("/*") {
            Some(start) => format!("{start}/**/*"),
            None => name.to_owned(),
        };
        if is_flat {
            format!("{folder}/{name}")
        } else {
            format!("{folder}/**/{name}")
        }
    };
    let names = cfg.list("filenames");
    let without = names.iter().filter_map(|name| name.strip_prefix('!'));
    let without: Vec<String> = without.map(path_of).collect();
    let mut only: Vec<String> = names
        .iter()
        .filter(|name| !name.starts_with('!'))
        .map(|name| path_of(name))
        .collect();
    if only.is_empty() {
        only.push(path_of("*.log"));
    }
    let origin = LogOrigin {
        is_part: !without.is_empty(),
        ..LogOrigin::new(id, "files", Only::Rule(files_rule(&only, &without)))
    };
    ir.add_files(only);
    origin
}

/// What `hallow.source` says of the logs of an input.
#[allow(clippy::too_many_lines)]
fn source_of(
    id: &str,
    kind: &str,
    cfg: &Opts<'_>,
    ir: &mut MigratedConfig,
) -> Option<&'static str> {
    let host = cfg.text("host").unwrap_or_else(|| "0.0.0.0".to_owned());
    let port = |default: &str| cfg.text("port").unwrap_or_else(|| default.to_owned());
    let on = || ("enabled", "true".to_owned());
    Some(match kind {
        "syslog" => {
            let slot = ir.syslog.get_or_insert_with(MigratedSyslog::default);
            if let Some(udp_port) = cfg.text("udpPort") {
                slot.udp_addr = format!("{host}:{udp_port}");
            }
            if let Some(tcp_port) = cfg.text("tcpPort") {
                slot.tcp_addr = format!("{host}:{tcp_port}");
            }
            if slot.udp_addr.is_empty() && slot.tcp_addr.is_empty() {
                let port = cfg.text("port").unwrap_or_else(|| "5140".to_owned());
                slot.udp_addr = format!("{host}:{port}");
            }
            if slot.default_service.is_empty() {
                "syslog".clone_into(&mut slot.default_service);
            }
            "syslog"
        }
        "splunk_hec" => {
            let port = cfg.text("port").unwrap_or_else(|| "8088".to_owned());
            let slot = ir.http.get_or_insert_with(MigratedHttp::default);
            if slot.addr.is_empty() {
                slot.addr = format!("{host}:{port}");
            }
            let tokens = cfg.seq("authTokens");
            if tokens.len() > 1 {
                ir.warnings.push(format!(
                    "Cribl splunk_hec input '{id}' has {} tokens; Hallow takes one",
                    tokens.len()
                ));
            }
            let first = tokens.first().and_then(|one| one.get_str("token"));
            let token_opt = cfg.text("token").or(first);
            if let Some(tok) = token_opt {
                if let Some(env_name) = extract_env_var(&tok) {
                    slot.splunk_hec_token_env = env_name;
                } else {
                    ir.warnings.push(format!(
                        "Cribl splunk_hec input '{id}' has literal token; configure sources.http.splunk_hec_token_env"
                    ));
                }
            }
            "splunk_hec"
        }
        "open_telemetry" | "otlp" => {
            ir.ingress_notes.push(format!(
                "Migrated from Cribl open_telemetry input '{id}' (native Hallow OTLP ingress)."
            ));
            let grpc_port = cfg
                .text("grpcPort")
                .or_else(|| cfg.text("port"))
                .unwrap_or_else(|| "4317".to_owned());
            ir.set_ingress_grpc(&format!("{host}:{grpc_port}"));
            if let Some(http_port) = cfg.text("httpPort") {
                ir.set_ingress_http(&format!("{host}:{http_port}"));
            }
            "otlp"
        }
        "kafka" | "confluent_cloud" | "msk" => {
            let brokers = cfg.list("brokers");
            let topics = cfg.list("topics");
            let valid = !brokers.is_empty() && !topics.is_empty();
            if !valid {
                ir.warnings.push(format!(
                    "Cribl kafka input '{id}' missing brokers or topics; sources.kafka left disabled"
                ));
            }
            let start_offset = if cfg
                .text("fromBeginning")
                .is_some_and(|v| v.eq_ignore_ascii_case("true"))
            {
                "earliest"
            } else {
                "latest"
            };
            let group = cfg.text("groupId");
            let new = MigratedKafka {
                enabled: valid,
                brokers,
                topics,
                consumer_group: group.unwrap_or_else(|| "hallow-consumer".to_owned()),
                start_offset: start_offset.to_owned(),
                more: Vec::new(),
            };
            ir.add_kafka(new);
            "kafka"
        }
        "s3" | "sqs" => {
            let queue_url = cfg
                .text("queueName")
                .or_else(|| cfg.text("sqsQueueUrl"))
                .or_else(|| cfg.text("queueUrl"))
                .unwrap_or_default();
            let region = cfg
                .text("region")
                .or_else(|| cfg.text("awsRegion"))
                .unwrap_or_else(|| "us-east-1".to_owned());
            let enabled = !queue_url.is_empty();
            if !enabled {
                ir.warnings.push(format!(
                    "Cribl s3 input '{id}' missing SQS queueName/queueUrl; sources.s3_sqs left disabled"
                ));
            }
            ir.s3_sqs = Some(MigratedS3Sqs {
                enabled,
                sqs_queue_url: queue_url,
                region,
            });
            "s3_sqs"
        }
        "http" | "http_raw" | "datadog" | "datadog_agent" | "elastic" | "loki" => {
            let port = cfg.text("port").unwrap_or_else(|| "8088".to_owned());
            let slot = ir.http.get_or_insert_with(MigratedHttp::default);
            if slot.addr.is_empty() {
                slot.addr = format!("{host}:{port}");
            }
            match kind {
                "elastic" => "elastic_bulk",
                "loki" => "loki",
                "http" | "http_raw" => "webhook",
                _ => "datadog_logs",
            }
        }
        "statsd" | "statsd_ext" => {
            let slot = ir.statsd.get_or_insert_with(MigratedStatsd::default);
            if let Some(udp_port) = cfg.text("udpPort").or_else(|| cfg.text("port")) {
                slot.udp_addr = format!("{host}:{udp_port}");
            }
            if let Some(tcp_port) = cfg.text("tcpPort") {
                slot.tcp_addr = format!("{host}:{tcp_port}");
            }
            if slot.udp_addr.is_empty() && slot.tcp_addr.is_empty() {
                slot.udp_addr = format!("{host}:8125");
            }
            "statsd"
        }
        "prometheus" | "prometheus_rw" => {
            let raw_targets = cfg
                .get("targetList")
                .or_else(|| cfg.get("targets"))
                .and_then(Val::as_seq);
            let mut targets = Vec::new();
            if let Some(items) = raw_targets {
                for item in items {
                    let raw_url = item
                        .as_scalar()
                        .map(str::to_owned)
                        .or_else(|| item.get_str("url"))
                        .or_else(|| item.get_str("host"));
                    if let Some(u) = raw_url {
                        let url = ensure_http_scheme(&u, false);
                        if url
                            .parse::<http::Uri>()
                            .is_ok_and(|uri| uri.authority().is_some_and(|a| !a.host().is_empty()))
                        {
                            let job = item
                                .get_str("job")
                                .unwrap_or_else(|| sanitize_ident(id, "prometheus"));
                            targets.push((url, job));
                        }
                    }
                }
            }
            if targets.is_empty() {
                let slot = ir.http.get_or_insert_with(MigratedHttp::default);
                if slot.addr.is_empty() {
                    let port = cfg.text("port").unwrap_or_else(|| "8088".to_owned());
                    slot.addr = format!("{host}:{port}");
                }
                ir.warnings.push(format!(
                    "Cribl prometheus input '{id}' mapped to [sources.http] (POST /api/v1/write Remote Write)"
                ));
            } else {
                let interval_ms = cfg
                    .text("interval")
                    .and_then(|s| s.parse::<u64>().ok())
                    .map_or(15_000, |sec| {
                        sec.saturating_mul(1_000).clamp(200, 3_600_000)
                    });
                ir.prometheus_scrape = Some(MigratedPromScrape {
                    enabled: true,
                    scrape_interval_ms: interval_ms,
                    targets,
                    kubernetes_sd: false,
                });
            }
            "prometheus_scrape"
        }
        "splunk" => {
            let addr = format!("{host}:{}", port("9997"));
            ir.section(
                "sources.splunk_s2s",
                vec![on(), ("addr", toml_quote(&addr))],
            );
            "splunk_s2s"
        }
        "snmp" => {
            let addr = format!("{host}:{}", port("162"));
            ir.section("sources.snmp", vec![on(), ("udp_addr", toml_quote(&addr))]);
            "snmp"
        }
        "netflow" => {
            let addr = format!("{host}:{}", port("2055"));
            ir.section(
                "sources.netflow",
                vec![on(), ("udp_addr", toml_quote(&addr))],
            );
            "netflow"
        }
        "journal_files" => {
            ir.section("sources.journald", vec![on()]);
            "journald"
        }
        "kinesis" => {
            let quoted = |key: &str| toml_quote(&cfg.text(key).unwrap_or_default());
            let settings = vec![
                on(),
                ("stream_name", quoted("streamName")),
                ("region", quoted("region")),
            ];
            ir.section("sources.kinesis", settings);
            "kinesis"
        }
        "google_pubsub" => {
            let name = cfg.text("subscriptionName").unwrap_or_default();
            ir.section(
                "sources.pubsub",
                vec![on(), ("subscription", toml_quote(&name))],
            );
            "pubsub"
        }
        other => {
            ir.warnings.push(format!(
                "Cribl input '{id}' (type='{other}') has no automatic mapping; configure manually"
            ));
            return None;
        }
    })
}

/// The steps of a pipeline for logs with these names. A pipeline that it runs is one of `all`.
pub(super) fn pipeline_steps(
    id: &str,
    all: &[(String, &Val)],
    depth: usize,
    names: &mut Names,
    ir: &mut MigratedConfig,
) -> Vec<MigratedStep> {
    let cfg = all.iter().find(|(name, _)| name == id);
    let functions = cfg.and_then(|(_, cfg)| {
        let inside = cfg.get("conf").and_then(|c| c.get("functions"));
        inside.or_else(|| cfg.get("functions"))?.as_seq()
    });
    let pipe = Pipe { id, all, depth };
    let mut steps = Vec::new();
    pipe.functions(functions.unwrap_or_default(), &mut steps, names, ir);
    steps
}

/// Where a function is.
struct Pipe<'a> {
    id: &'a str,
    all: &'a [(String, &'a Val)],
    /// How many pipelines run this one.
    depth: usize,
}

impl Pipe<'_> {
    fn functions(
        &self,
        functions: &[Val],
        steps: &mut Vec<MigratedStep>,
        names: &mut Names,
        ir: &mut MigratedConfig,
    ) {
        for (at, func) in functions.iter().enumerate() {
            if cribl_is_disabled(func) {
                continue;
            }
            self.function(func, steps, names, ir);
            let is_final = func.get_str("final").is_some_and(|v| v == "true");
            if !is_final {
                continue;
            }
            // Nothing after it runs for the logs that it is about.
            let filter = func.get_str("filter").unwrap_or_default();
            let of = |field: &str| name_in_rules(names, field);
            let expr = cribl_filter_to_hallow(&filter, &of);
            if expr.as_deref() == Some("true") {
                return;
            }
            let mut otherwise = Vec::new();
            self.functions(&functions[at + 1..], &mut otherwise, names, ir);
            if let Some(expr) = expr.filter(|_| !otherwise.is_empty()) {
                steps.push(MigratedStep::When {
                    expr,
                    steps: Vec::new(),
                    otherwise,
                });
            } else {
                steps.append(&mut otherwise);
            }
            return;
        }
    }

    /// The steps of a function, which run for the logs that its filter is about.
    fn function(
        &self,
        func: &Val,
        steps: &mut Vec<MigratedStep>,
        names: &mut Names,
        ir: &mut MigratedConfig,
    ) {
        let pipe_name = self.id;
        let func_id = func.get_str("id").unwrap_or_default().to_ascii_lowercase();
        let conf = func.get("conf");
        let filter = func.get_str("filter").unwrap_or_default();
        if matches!(func_id.as_str(), "drop" | "filter") {
            let is_drop = func_id == "drop";
            migrate_cribl_drop_or_filter(pipe_name, &filter, conf, is_drop, steps, names, ir);
            return;
        }
        let expr = cribl_filter_to_hallow(&filter, &|field| name_in_rules(names, field));
        let mut inside = Vec::new();
        if func_id == "chain" {
            let next = conf.and_then(|c| c.get_str("processor"));
            let next = next.filter(|_| self.depth < 8).unwrap_or_default();
            if self.all.iter().any(|(id, _)| *id == next) {
                inside = pipeline_steps(&next, self.all, self.depth + 1, names, ir);
            } else {
                ir.warnings.push(format!(
                    "Cribl pipeline '{pipe_name}' runs the pipeline '{next}', which is not there"
                ));
            }
        } else {
            let mut new = Vec::new();
            function_steps(pipe_name, &func_id, conf, &mut new, names, ir);
            add_steps(new, &mut inside, names);
        }
        match expr {
            Some(expr) if expr == "true" || inside.is_empty() => steps.append(&mut inside),
            Some(expr) => steps.push(MigratedStep::When {
                expr,
                steps: inside,
                otherwise: Vec::new(),
            }),
            None => {
                steps.append(&mut inside);
                ir.warnings.push(format!(
                    "Cribl pipeline '{pipe_name}' function '{func_id}' has the filter '{filter}', which needs a translation by hand; until then its steps run for all logs"
                ));
            }
        }
    }
}

/// Add steps with the names that their fields have in Hallow.
pub(super) fn add_steps(
    new: impl IntoIterator<Item = MigratedStep>,
    steps: &mut Vec<MigratedStep>,
    names: &mut Names,
) {
    use MigratedStep as Step;
    let from = |names: &Names, field: String| match field.as_str() {
        "" => field,
        _ => names.of(&field),
    };
    let to = |names: &mut Names, field: &str| {
        let ours = names.target(field);
        names.was_set(&ours);
        ours
    };
    for mut step in new {
        match &mut step {
            Step::ParseJson { source, into, .. } => {
                *source = from(names, std::mem::take(source));
                if source.is_empty() && into.is_empty() {
                    names.read_text(false);
                }
            }
            Step::ParseKv { source }
            | Step::ParseCsv { source, .. }
            | Step::ParseSyslog { source }
            | Step::ParseCef { source }
            | Step::ParseLeef { source }
            | Step::ParseXml { source } => *source = from(names, std::mem::take(source)),
            Step::RegexExtract { source, fields, .. } => {
                *source = from(names, std::mem::take(source));
                for field in fields {
                    *field = to(names, field);
                }
            }
            Step::AutoTimestamp { field: key } | Step::Suppress { key_field: key, .. } => {
                *key = from(names, std::mem::take(key));
            }
            Step::Set { field, .. } | Step::Eval { field, .. } => *field = to(names, field),
            Step::Rename { from: old, to: new } => {
                *old = from(names, std::mem::take(old));
                *new = to(names, new);
            }
            Step::CopyField { to: new, .. } => *new = to(names, new),
            Step::SerializeJson { target_field } | Step::SerializeKv { target_field }
                if !target_field.is_empty() =>
            {
                *target_field = to(names, target_field);
            }
            Step::DropFields { fields } | Step::KeepFields { fields } => {
                *fields = fields.iter().flat_map(|name| names.all_of(name)).collect();
            }
            _ => {}
        }
        steps.push(step);
    }
}

fn function_steps(
    pipe_name: &str,
    func_id: &str,
    conf: Option<&Val>,
    steps: &mut Vec<MigratedStep>,
    names: &Names,
    ir: &mut MigratedConfig,
) {
    match func_id {
        "serde" | "parser" => {
            migrate_cribl_serde(pipe_name, conf, steps, ir);
        }
        "serialize" => {
            migrate_cribl_serialize(pipe_name, conf, steps, ir);
        }
        "mask" => {
            migrate_cribl_mask(pipe_name, conf, steps, names, ir);
        }
        "eval" => {
            migrate_cribl_eval(pipe_name, conf, steps, names, ir);
        }
        "regex_extract" => {
            migrate_cribl_regex_extract(pipe_name, conf, steps, ir);
        }
        "rename" => {
            migrate_cribl_rename(pipe_name, conf, steps, ir);
        }
        "sampling" => {
            migrate_cribl_sampling(pipe_name, conf, steps, names, ir);
        }
        "suppress" => {
            migrate_cribl_suppress(pipe_name, conf, steps, ir);
        }
        "regex_filter" => {
            migrate_cribl_regex_filter(pipe_name, conf, steps, names, ir);
        }
        "auto_timestamp" => {
            let field = cribl_src_field(conf.and_then(|c| c.get_str("srcField")).as_deref());
            steps.push(MigratedStep::AutoTimestamp { field });
            ir.mapped_transforms += 1;
        }
        "comment" => {
            // Pure documentation annotation in Cribl; skipped without warning.
        }
        "numerify" => {
            ir.warnings.push(format!(
                "Cribl pipeline '{pipe_name}' uses 'numerify'; Hallow typed parsers (parse_json/parse_kv) and eval numeric casts handle numeric typing automatically"
            ));
        }
        other => {
            ir.warnings.push(format!(
                "Cribl pipeline '{pipe_name}' function '{other}' has no automatic mapping; review manually"
            ));
        }
    }
}

/// Drop the logs whose text, or another field, matches.
fn migrate_cribl_regex_filter(
    pipe_name: &str,
    conf: Option<&Val>,
    steps: &mut Vec<MigratedStep>,
    names: &Names,
    ir: &mut MigratedConfig,
) {
    let Some(conf) = conf else {
        return;
    };
    let field = conf.get_str("field").unwrap_or_else(|| "_raw".to_owned());
    let field = name_in_rules(names, &field);
    // (then it drops the others)
    let is_kept = conf.get_str("invert").as_deref() == Some("true");
    let more = conf.get("regexList").and_then(Val::as_seq);
    let more = more.unwrap_or_default().iter();
    let all = conf.get_str("regex").into_iter();
    // (a log fits when one of them does)
    let (mut fits, mut is_known) = (Vec::new(), true);
    for regex in all.chain(more.filter_map(|one| one.get_str("regex"))) {
        let pattern = toml_quote(&strip_js_regex_delimiters(&regex));
        let expr = format!("{field} ~= {pattern}");
        if is_condition(&expr) {
            fits.push(expr);
        } else {
            is_known = false;
            ir.warnings.push(format!(
                "Cribl pipeline '{pipe_name}': the pattern '{regex}' of regex_filter needs a translation by hand; until then its logs stay"
            ));
        }
    }
    // (without one of them, a rule that keeps what fits would drop too much)
    if !fits.is_empty() && (is_known || !is_kept) {
        let not = if is_kept { "" } else { "!" };
        steps.push(MigratedStep::Filter {
            expr: format!("{not}({})", fits.join(" || ")),
            drop_on_false: true,
        });
    }
    ir.mapped_transforms += 1;
}

fn migrate_cribl_drop_or_filter(
    pipe_name: &str,
    fn_filter: &str,
    conf: Option<&Val>,
    is_drop: bool,
    steps: &mut Vec<MigratedStep>,
    names: &Names,
    ir: &mut MigratedConfig,
) {
    // Which logs it is about, and its own condition.
    let about = Some(fn_filter.trim()).filter(|js| !matches!(*js, "" | "true"));
    let own = conf.and_then(|c| c.get_str("filter"));
    let own = own.filter(|js| !matches!(js.trim(), "" | "true"));
    let eff_filter = match (about, own) {
        (Some(about), Some(own)) if is_drop => format!("({about}) && ({own})"),
        (Some(about), Some(own)) => format!("!({about}) || ({own})"),
        (Some(about), None) => about.to_owned(),
        (None, own) => own.unwrap_or_default(),
    };
    let trimmed = eff_filter.trim();
    if is_drop {
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("true") {
            steps.push(MigratedStep::DropEvent);
            ir.mapped_transforms += 1;
            return;
        }
        if trimmed.eq_ignore_ascii_case("false") {
            return;
        }
    } else {
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("true") {
            return;
        }
        if trimmed.eq_ignore_ascii_case("false") {
            steps.push(MigratedStep::DropEvent);
            ir.mapped_transforms += 1;
            return;
        }
    }

    let of = |field: &str| name_in_rules(names, field);
    if let Some(translated) = cribl_filter_to_hallow(trimmed, &of) {
        let keep_expr = if is_drop {
            format!("!({translated})")
        } else {
            translated
        };
        if is_condition(&keep_expr) {
            steps.push(MigratedStep::Filter {
                expr: keep_expr,
                drop_on_false: true,
            });
            ir.mapped_transforms += 1;
            return;
        }
    }

    let kind = if is_drop { "drop" } else { "filter" };
    ir.warnings.push(format!(
        "Cribl {kind} filter '{trimmed}' in pipeline '{pipe_name}' requires manual Hallow-QL translation"
    ));
}

fn migrate_cribl_serde(
    pipe_name: &str,
    conf: Option<&Val>,
    steps: &mut Vec<MigratedStep>,
    ir: &mut MigratedConfig,
) {
    let mode = conf
        .and_then(|c| c.get_str("mode"))
        .unwrap_or_else(|| "extract".to_owned())
        .to_ascii_lowercase();
    let kind = conf
        .and_then(|c| c.get_str("type"))
        .unwrap_or_else(|| "json".to_owned())
        .to_ascii_lowercase();

    if mode == "reserialize" || mode == "serialize" {
        migrate_cribl_serialize(pipe_name, conf, steps, ir);
        return;
    }

    let source = cribl_src_field(conf.and_then(|c| c.get_str("srcField")).as_deref());
    match kind.as_str() {
        "json" => {
            let mut step = MigratedStep::parse_json(source);
            if let MigratedStep::ParseJson { into, .. } = &mut step {
                *into = cribl_src_field(conf.and_then(|c| c.get_str("dstField")).as_deref());
            }
            steps.push(step);
            ir.mapped_transforms += 1;
        }
        "kvp" | "kv" => {
            steps.push(MigratedStep::ParseKv { source });
            ir.mapped_transforms += 1;
        }
        "csv" | "delim" | "clf" | "elff" => {
            let headers = conf.map(|c| c.get_str_list("fields")).unwrap_or_default();
            let delimiter = conf
                .and_then(|c| c.get_str("delimChar"))
                .and_then(|d| d.chars().next())
                .unwrap_or(',');
            if kind == "clf" || kind == "elff" {
                ir.warnings.push(format!(
                    "Cribl parser type '{kind}' in pipeline '{pipe_name}' mapped to parse_csv; verify delimiter and header fields"
                ));
            }
            steps.push(MigratedStep::ParseCsv {
                source,
                headers,
                delimiter,
            });
            ir.mapped_transforms += 1;
        }
        "syslog" => {
            steps.push(MigratedStep::ParseSyslog { source });
            ir.mapped_transforms += 1;
        }
        "cef" => {
            steps.push(MigratedStep::ParseCef { source });
            ir.mapped_transforms += 1;
        }
        "leef" => {
            steps.push(MigratedStep::ParseLeef { source });
            ir.mapped_transforms += 1;
        }
        "xml" => {
            steps.push(MigratedStep::ParseXml { source });
            ir.mapped_transforms += 1;
        }
        other => {
            ir.warnings.push(format!(
                "Cribl serde/parser type '{other}' in pipeline '{pipe_name}' has no direct Hallow parser; review manually"
            ));
        }
    }
}

fn migrate_cribl_serialize(
    pipe_name: &str,
    conf: Option<&Val>,
    steps: &mut Vec<MigratedStep>,
    ir: &mut MigratedConfig,
) {
    let kind = conf
        .and_then(|c| c.get_str("type"))
        .unwrap_or_else(|| "json".to_owned())
        .to_ascii_lowercase();
    let target_field = cribl_src_field(conf.and_then(|c| c.get_str("dstField")).as_deref());
    match kind.as_str() {
        "json" => {
            steps.push(MigratedStep::SerializeJson { target_field });
            ir.mapped_transforms += 1;
        }
        "kvp" | "kv" => {
            steps.push(MigratedStep::SerializeKv { target_field });
            ir.mapped_transforms += 1;
        }
        other => {
            ir.warnings.push(format!(
                "Cribl serialize type '{other}' in pipeline '{pipe_name}' has no automatic mapping; review manually"
            ));
        }
    }
}

fn migrate_cribl_mask(
    pipe_name: &str,
    conf: Option<&Val>,
    steps: &mut Vec<MigratedStep>,
    names: &Names,
    ir: &mut MigratedConfig,
) {
    let fields = conf.and_then(|c| c.get("fields")).and_then(Val::as_seq);
    let fields = fields.into_iter().flatten().filter_map(Val::text);
    let mut fields: Vec<String> = fields.collect();
    if fields.is_empty() {
        fields.push("_raw".to_owned());
    }
    let has_wildcard = fields.iter().any(|field| field.contains('*'));
    let Some(rules) = conf.and_then(|c| c.get("rules")).and_then(Val::as_seq) else {
        return;
    };

    for (idx, rule) in rules.iter().enumerate() {
        if cribl_is_disabled(rule) {
            continue;
        }
        let Some(raw_re) = rule.get_str("matchRegex") else {
            continue;
        };
        let pattern = strip_js_regex_delimiters(&raw_re);
        let replace_expr = rule.get_str("replaceExpr").unwrap_or_default();
        if text_regex(&pattern).is_err() {
            ir.warnings.push(format!(
                "Cribl mask rule #{idx} regex '{raw_re}' in pipeline '{pipe_name}' uses unsupported syntax; review manually"
            ));
            continue;
        }

        let rule_name = sanitize_ident(&format!("{pipe_name}_mask_{idx}"), "cribl_mask");
        let text = match replace_expr.trim() {
            "" => Some("[REDACTED]".to_owned()),
            expr => unquote_single_js_literal(expr),
        };
        let (action, replacement) = match text {
            Some(text) if !has_wildcard && !text.contains('$') => {
                for field in &fields {
                    let field = name_in_rules(names, field);
                    let (pattern, text) = (toml_quote(&pattern), toml_quote(&text));
                    let step = MigratedStep::Eval {
                        expr: format!("regex_replace({field}, {pattern}, {text})"),
                        field: field.clone(),
                    };
                    steps.push(if field == "_raw" {
                        step
                    } else {
                        MigratedStep::When {
                            expr: format!("exists({field})"),
                            steps: vec![step],
                            otherwise: Vec::new(),
                        }
                    });
                }
                ir.mapped_transforms += 1;
                continue;
            }
            Some(text) => ("mask", text),
            None if replace_expr.to_ascii_lowercase().contains("sha256") => {
                ("sha256_hash", String::new())
            }
            None => ("", String::new()),
        };
        if action.is_empty() {
            ir.warnings.push(format!(
                "Cribl mask rule #{idx} JS expression '{replace_expr}' in pipeline '{pipe_name}' needs manual [pii.custom_rules] review"
            ));
        } else {
            // Only the rules for personal data can do this, and these are for all fields of all logs.
            if !steps.contains(&MigratedStep::RedactPii) {
                steps.push(MigratedStep::RedactPii);
            }
            ir.pii_enabled = true;
            ir.mapped_transforms += 1;
            ir.warnings.push(format!(
                "Cribl mask rule #{idx} in pipeline '{pipe_name}' is under [pii] now: it works on all fields of all logs, and [pii] also hides email addresses and other personal data"
            ));
            ir.pii_custom_rules.push(MigratedPiiRule {
                name: rule_name,
                pattern,
                action,
                replacement,
            });
        }
    }
}

fn migrate_cribl_eval(
    pipe_name: &str,
    conf: Option<&Val>,
    steps: &mut Vec<MigratedStep>,
    names: &Names,
    ir: &mut MigratedConfig,
) {
    let Some(c) = conf else {
        return;
    };
    let known = steps.len();
    let of = |field: &str| name_in_rules(names, field);
    for entry in c.get("add").and_then(Val::as_seq).unwrap_or_default() {
        if cribl_is_disabled(entry) {
            continue;
        }
        let Some(name) = entry.get_str("name") else {
            continue;
        };
        let raw_val = entry.get_str("value").unwrap_or_default();
        let step = if name == "_time" {
            time_step(&raw_val).ok_or(raw_val)
        } else {
            cribl_eval_value_to_step(&name, &raw_val, &of)
        };
        match step {
            Ok(step) => steps.push(step),
            Err(expr) => {
                ir.warnings.push(format!(
                    "Cribl eval expression for '{name}' ('{expr}') in pipeline '{pipe_name}' needs manual Hallow-QL translation"
                ));
            }
        }
    }

    // (what it keeps counts only against what it removes)
    let kept = c.get_str_list("keep");
    let removed = c.get_str_list("remove");
    let is_kept = |field: &String| kept.contains(field);
    let is_all = removed.iter().any(|field| field == "*");
    // Fields of Cribl itself are not in Hallow.
    let is_theirs = |field: &str| field.starts_with("__") || field.starts_with("cribl_");
    if (is_all || removed.iter().any(|field| field == "_raw")) && !kept.iter().any(|f| f == "_raw")
    {
        steps.push(MigratedStep::Set {
            field: "_raw".to_owned(),
            value: String::new(),
        });
    }
    let list = if is_all { &kept } else { &removed };
    let is_ours = |field: &&String| *field != "*" && *field != "_raw" && !is_theirs(field);
    let is_wanted = |field: &&String| is_ours(field) && (is_all || !is_kept(field));
    let fields: Vec<String> = list.iter().filter(is_wanted).cloned().collect();
    let is_hit = |kept: &&String| {
        let is_hit =
            |field: &String| field.contains('*') && is_like(kept.as_bytes(), field.as_bytes());
        !is_all && fields.iter().any(is_hit)
    };
    // (these have another name while the others go)
    let mut others = Vec::new();
    for field in kept.iter().filter(is_ours).filter(is_hit) {
        if field.contains('*') {
            ir.warnings.push(format!(
                "Cribl eval in pipeline '{pipe_name}' keeps '{field}' while it removes {}; check which fields are left",
                fields.join(", ")
            ));
        } else {
            others.push((field.clone(), format!("hallow.kept.{field}")));
        }
    }
    let rename = |(from, to): (&String, &String)| MigratedStep::Rename {
        from: from.clone(),
        to: to.clone(),
    };
    steps.extend(others.iter().map(|(name, other)| rename((name, other))));
    if is_all {
        steps.push(MigratedStep::KeepFields { fields });
    } else if !fields.is_empty() {
        steps.push(MigratedStep::DropFields { fields });
    }
    steps.extend(others.iter().map(|(name, other)| rename((other, name))));
    if steps.len() > known {
        ir.mapped_transforms += 1;
    }
}

/// `_time` from a field: `ts`, `new Date(ts).getTime() / 1000` or `C.Time.strptime(ts, '%Y')`.
fn time_step(js: &str) -> Option<MigratedStep> {
    let js = js.trim();
    let starts = ["new Date(", "Date.parse(", "C.Time.strptime(", "Number("];
    let inside = starts.iter().find_map(|start| js.strip_prefix(start));
    let field = inside.map_or(js, |rest| rest.split([',', ')']).next().unwrap_or(rest));
    let field = field.trim();
    (is_simple_field_ident(field) && !field.starts_with("C.")).then(|| {
        MigratedStep::AutoTimestamp {
            field: field.to_owned(),
        }
    })
}

fn migrate_cribl_regex_extract(
    pipe_name: &str,
    conf: Option<&Val>,
    steps: &mut Vec<MigratedStep>,
    ir: &mut MigratedConfig,
) {
    let Some(c) = conf else {
        return;
    };
    let source = cribl_src_field(
        c.get_str("source")
            .or_else(|| c.get_str("srcField"))
            .as_deref(),
    );
    let mut patterns = Vec::new();
    if let Some(re) = c.get_str("regex") {
        patterns.push(re);
    }
    if let Some(list) = c.get("regexList").and_then(Val::as_seq) {
        for item in list {
            if let Some(re) = item
                .get_str("regex")
                .or_else(|| item.as_scalar().map(str::to_owned))
            {
                patterns.push(re);
            }
        }
    }

    let mut emitted = false;
    for raw_re in patterns {
        if let Some((pattern, fields)) = parse_cribl_regex(&raw_re) {
            steps.push(MigratedStep::RegexExtract {
                source: source.clone(),
                pattern,
                fields,
            });
            emitted = true;
        } else {
            ir.warnings.push(format!(
                "Cribl regex_extract pattern '{raw_re}' in pipeline '{pipe_name}' could not be converted (needs capture groups and RE2-compatible syntax)"
            ));
        }
    }
    if emitted {
        ir.mapped_transforms += 1;
    }
}

fn migrate_cribl_rename(
    pipe_name: &str,
    conf: Option<&Val>,
    steps: &mut Vec<MigratedStep>,
    ir: &mut MigratedConfig,
) {
    let Some(c) = conf else {
        return;
    };
    if c.get_str("renameExpr").is_some() {
        ir.warnings.push(format!(
            "Cribl renameExpr JS expression in pipeline '{pipe_name}' requires manual Hallow-QL review"
        ));
    }
    let mut emitted = false;
    if let Some(pairs) = c.get("rename").and_then(Val::as_seq) {
        for pair in pairs {
            let from = pair
                .get_str("currentName")
                .or_else(|| pair.get_str("from"))
                .unwrap_or_default();
            let to = pair
                .get_str("newName")
                .or_else(|| pair.get_str("to"))
                .unwrap_or_default();
            if !from.is_empty() && !to.is_empty() && from != to {
                steps.push(MigratedStep::Rename { from, to });
                emitted = true;
            }
        }
    }
    if emitted {
        ir.mapped_transforms += 1;
    }
}

fn migrate_cribl_sampling(
    pipe_name: &str,
    conf: Option<&Val>,
    steps: &mut Vec<MigratedStep>,
    names: &Names,
    ir: &mut MigratedConfig,
) {
    let of = |field: &str| name_in_rules(names, field);
    let rate_of = |val: &Val| {
        let rate = val.get_str("sampleRate").or_else(|| val.get_str("rate"))?;
        rate.parse::<u32>().ok()
    };
    let key_field = conf.and_then(|c| c.get_str("keyField"));
    let key_field = key_field.map_or_else(String::new, |field| of(&field));
    let sample = |rate: u32| match rate {
        0 | 1 => Vec::new(),
        _ => vec![MigratedStep::Sample {
            rate,
            key_field: key_field.clone(),
        }],
    };
    let rules = conf.and_then(|c| c.get("rules")).and_then(Val::as_seq);
    let Some(rules) = rules.filter(|rules| !rules.is_empty()) else {
        steps.extend(sample(conf.and_then(rate_of).unwrap_or(1)));
        ir.mapped_transforms += 1;
        return;
    };
    // (the first rule for a log counts)
    let mut others = Vec::new();
    for rule in rules.iter().rev() {
        let filter = rule.get_str("filter").unwrap_or_default();
        let inside = sample(rate_of(rule).unwrap_or(1));
        match cribl_filter_to_hallow(&filter, &of) {
            Some(expr) if expr == "true" => others = inside,
            Some(expr) if !(inside.is_empty() && others.is_empty()) => {
                others = vec![MigratedStep::When {
                    expr,
                    steps: inside,
                    otherwise: others,
                }];
            }
            Some(_) => {}
            None => ir.warnings.push(format!(
                "Cribl sampling in pipeline '{pipe_name}': the rule for '{filter}' needs a translation by hand; until then it is left out"
            )),
        }
    }
    steps.append(&mut others);
    ir.mapped_transforms += 1;
}

fn migrate_cribl_suppress(
    pipe_name: &str,
    conf: Option<&Val>,
    steps: &mut Vec<MigratedStep>,
    ir: &mut MigratedConfig,
) {
    let raw_key = conf.and_then(|c| c.get_str("keyExpr")).unwrap_or_default();
    let key_field = extract_cribl_suppress_key(&raw_key).unwrap_or_else(|| {
        if !raw_key.trim().is_empty() {
            ir.warnings.push(format!(
                "Cribl suppress keyExpr '{raw_key}' in pipeline '{pipe_name}' defaulted to key_field=\"body\"; review composite key"
            ));
        }
        "body".to_owned()
    });
    let drop_period_sec = conf
        .and_then(|c| c.get_str("dropPeriodSec"))
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(30)
        .max(1);
    let window_ms = drop_period_sec.saturating_mul(1_000);
    if let Some(allow) = conf
        .and_then(|c| c.get_str("allow"))
        .and_then(|s| s.parse::<u64>().ok())
        && allow > 1
    {
        ir.warnings.push(format!(
            "Cribl suppress allow={allow} in pipeline '{pipe_name}' mapped to Hallow suppress (allows 1 event per key per {window_ms}ms window)"
        ));
    }
    let max_keys = conf
        .and_then(|c| c.get_str("maxCacheSize"))
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&n| n > 0);
    steps.push(MigratedStep::Suppress {
        key_field,
        window_ms,
        max_keys,
    });
    ir.mapped_transforms += 1;
}

/// Let the logs of an input be as they are in Cribl when they come to the routes: with their fields,
/// their time and the steps of the pipeline of the input.
fn first_rules(inputs: &mut [Input<'_>], all: &[(String, &Val)], ir: &mut MigratedConfig) {
    let is_part = |input: &&Input<'_>| input.origin.is_part;
    if inputs.iter().any(|input| is_part(&input)) {
        let files = inputs.iter().filter(|i| i.origin.source == "files");
        let each: Vec<String> = files
            .map(|i| format!("({})", i.origin.condition()))
            .collect();
        let rule = MigratedPipeRoute {
            name: ir.unique_rule_name("files_left_out"),
            filter: format!("hallow.source == \"files\" && !({})", each.join(" || ")),
            pipeline: ir.as_it_is(),
            output: "null".to_owned(),
            copy: false,
            final_route: true,
        };
        ir.pipe_routes.push(rule);
    }
    for input in inputs.iter_mut() {
        let fields = input.cfg.get("metadata").and_then(Val::as_seq);
        for field in fields.unwrap_or_default() {
            let name = field.get_str("name").unwrap_or_default();
            let value = field.get_str("value").unwrap_or_default();
            let of = |field: &str| name_in_rules(&input.names, field);
            match cribl_eval_value_to_step(&name, &value, &of) {
                Ok(step) => add_steps([step], &mut input.steps, &mut input.names),
                Err(_) => ir.warnings.push(format!(
                    "Cribl input '{}': the field '{name}' ('{value}') needs a translation by hand",
                    input.id
                )),
            }
        }
        if let Some(id) = input.cfg.get_str("pipeline").filter(|id| id != "passthru") {
            if all.iter().any(|(name, _)| *name == id) {
                let known = Told::before(ir);
                let mut steps = pipeline_steps(&id, all, 0, &mut input.names, ir);
                input.steps.append(&mut steps);
                known.tell_once(true, ir);
            } else {
                ir.warnings.push(format!(
                    "Cribl input '{}' runs the pipeline '{id}', which is not there",
                    input.id
                ));
            }
        }
    }
    let mut left: Vec<usize> = (0..inputs.len()).collect();
    left.retain(|at| !inputs[*at].steps.is_empty());
    while let Some(first) = left.first().copied() {
        let input = &inputs[first];
        let (same, others) = left.iter().partition(|at| {
            let other = &inputs[**at];
            other.origin.is_with(&input.origin) && other.steps == input.steps
        });
        left = others;
        let name = input.id.replace(':', "_");
        let pipeline = ir.unique_pipe_name(&name);
        ir.pipelines.push(MigratedPipeline {
            name: pipeline.clone(),
            steps: input.steps.clone(),
            ..MigratedPipeline::default()
        });
        let rule = MigratedPipeRoute {
            name: ir.unique_rule_name(&name),
            filter: condition_of(inputs, &same),
            pipeline,
            output: PASSED_ON.to_owned(),
            ..MigratedPipeRoute::default()
        };
        ir.pipe_routes.push(rule);
    }
}

/// A condition for the logs of these inputs.
fn condition_of(inputs: &[Input<'_>], meant: &[usize]) -> String {
    let mut each = BTreeSet::new();
    for at in meant {
        let origin = &inputs[*at].origin;
        let source = origin.source_condition(inputs.iter().map(|input| &input.origin));
        let mut same = inputs.iter().enumerate();
        let is_all = same.all(|(i, other)| !other.origin.is_with(origin) || meant.contains(&i));
        let only = origin.condition();
        each.insert(if is_all || only.is_empty() {
            source
        } else {
            format!("({source} && {only})")
        });
    }
    let each: Vec<String> = each.into_iter().collect();
    match &each[..] {
        [one] => {
            let inside = one.strip_prefix('(').and_then(|one| one.strip_suffix(')'));
            inside.unwrap_or(one).to_owned()
        }
        _ => each.join(" || "),
    }
}

/// What was said before a pipeline was read, which can happen for several routes.
struct Told {
    warnings: usize,
    transforms: usize,
    masks: usize,
}

impl Told {
    const fn before(ir: &MigratedConfig) -> Self {
        Self {
            warnings: ir.warnings.len(),
            transforms: ir.mapped_transforms,
            masks: ir.pii_custom_rules.len(),
        }
    }

    fn tell_once(self, is_first: bool, ir: &mut MigratedConfig) {
        for warning in ir.warnings.split_off(self.warnings) {
            ir.warn_once(&warning);
        }
        if !is_first {
            ir.mapped_transforms = self.transforms;
            ir.pii_custom_rules.truncate(self.masks);
        }
    }
}

/// Cribl's routes, which are rules in Hallow.
struct Routes<'a> {
    inputs: &'a [Input<'a>],
    pipelines: Vec<(String, &'a Val)>,
    outputs: &'a [(String, &'a Val)],
    /// The output that `default` stands for.
    default: Option<String>,
    /// The name of each pipeline there, its steps and its name here.
    made: Vec<(String, Vec<MigratedStep>, String)>,
    /// What the fields are called that come to each output.
    came: BTreeMap<String, Names>,
}

impl Routes<'_> {
    /// Inputs that are connected to outputs without routes.
    fn quick_connect(&mut self, ir: &mut MigratedConfig) {
        for (at, input) in self.inputs.iter().enumerate() {
            if uses_routes(input) {
                continue;
            }
            let ways = input.cfg.get("connections").and_then(Val::as_seq);
            let ways = ways.unwrap_or_default();
            for (idx, way) in ways.iter().enumerate() {
                let output = way.get_str("output");
                let output = output.unwrap_or_else(|| "default".to_owned());
                let rule = MigratedPipeRoute {
                    name: format!("{}_to_{output}", input.id),
                    filter: condition_of(self.inputs, &[at]),
                    pipeline: way.get_str("pipeline").unwrap_or_default(),
                    output,
                    copy: false,
                    final_route: idx + 1 == ways.len(),
                };
                self.add(rule, input.names.clone(), ir);
            }
        }
    }

    fn migrate(&mut self, routes: &[Val], ir: &mut MigratedConfig) {
        for (idx, route) in routes.iter().enumerate() {
            if cribl_is_disabled(route) {
                continue;
            }
            let name = route.get_str("name").or_else(|| route.get_str("id"));
            let name = name.unwrap_or_else(|| format!("cribl_route_{idx}"));
            let filter = route.get_str("filter").unwrap_or_else(|| "true".to_owned());
            let (filter, names, is_known) = self.filter(&name, &filter, ir);
            let is_final = route
                .get_str("final")
                .or_else(|| route.get_str("final_route"));
            let is_final = is_final.is_none_or(|v| !v.eq_ignore_ascii_case("false"));
            let rule = MigratedPipeRoute {
                name,
                filter,
                pipeline: route.get_str("pipeline").unwrap_or_default(),
                output: route
                    .get_str("output")
                    .unwrap_or_else(|| "default".to_owned()),
                copy: false,
                // (with a filter that is not known it must not keep logs from the next routes)
                final_route: is_final && is_known,
            };
            self.add(rule, names, ir);
        }
    }

    /// Add a rule for a route. Its pipeline and its name are those of Cribl yet.
    fn add(&mut self, mut rule: MigratedPipeRoute, mut names: Names, ir: &mut MigratedConfig) {
        if rule.pipeline.is_empty() {
            "passthru".clone_into(&mut rule.pipeline);
        }
        if self.is_devnull(&rule.pipeline) {
            "devnull".clone_into(&mut rule.output);
        }
        let default = self.default.clone().filter(|_| rule.output == "default");
        let output = default.unwrap_or_else(|| rule.output.clone());
        rule.pipeline = self.pipeline(&rule.name, &rule.pipeline, &output, &mut names, ir);
        let mut made = ir.pipelines.iter();
        let changes = made.any(|made| made.name == rule.pipeline && !made.steps.is_empty());
        // (the next routes there get the log as it came)
        rule.copy = changes && !rule.final_route;
        if changes && rule.final_route {
            // (and so do the outputs before)
            let before = ir.pipe_routes.iter_mut();
            for known in before.filter(|known| known.output != PASSED_ON && !known.final_route) {
                known.copy = true;
            }
        }
        rule.name = ir.unique_rule_name(&rule.name);
        for (id, _) in self.outputs {
            if *id == output || output == "default" {
                self.came.entry(id.clone()).or_default().join(&names);
            }
        }
        ir.pipe_routes.push(rule);
    }

    /// The filter of a route, the names of the logs that it is about, and whether it could be read.
    fn filter(&self, name: &str, filter: &str, ir: &mut MigratedConfig) -> (String, Names, bool) {
        let mut sources = Vec::new();
        let (js, meant) = by_source(self.inputs, filter, &mut sources, ir);
        let names = all_names(meant.iter().map(|at| &self.inputs[*at]));
        let found = cribl_filter_to_hallow(&js, &|field| name_in_rules(&names, field));
        let found = found.map(|filter| with_sources(&filter, &sources));
        let found = found.filter(|filter| is_condition(filter));
        let is_known = found.is_some();
        let found = found.unwrap_or_else(|| {
            let all = if meant.len() < self.inputs.len() {
                condition_of(self.inputs, &meant)
            } else {
                "true".to_owned()
            };
            ir.warnings.push(format!(
                "Cribl route '{name}' filter '{filter}' uses complex JS; defaulted to \"{all}\", and the next routes get these logs too — translate manually"
            ));
            all
        });
        (found, names, is_known)
    }

    /// Whether this is the pipeline that comes with Cribl and drops everything.
    fn is_devnull(&self, pipeline: &str) -> bool {
        pipeline == "devnull" && !self.is_there(pipeline)
    }

    fn is_there(&self, pipeline: &str) -> bool {
        self.pipelines.iter().any(|(id, _)| id == pipeline)
    }

    /// The name in Hallow of the pipeline of a route, with what its output does to each log.
    fn pipeline(
        &mut self,
        route: &str,
        id: &str,
        output: &str,
        names: &mut Names,
        ir: &mut MigratedConfig,
    ) -> String {
        if self.is_devnull(id) {
            return ir.as_it_is();
        }
        let is_first = !self.made.iter().any(|(known, ..)| known == id);
        let is_empty = id.eq_ignore_ascii_case("passthru") && !self.is_there(id);
        if is_first && !is_empty && !self.is_there(id) {
            ir.warnings.push(format!(
                "Cribl route '{route}' references pipeline '{id}' not defined in bundle; generated empty stub pipeline '{id}'"
            ));
        }
        let known = Told::before(ir);
        let mut steps = pipeline_steps(id, &self.pipelines, 0, names, ir);
        known.tell_once(is_first, ir);
        let known = Told::before(ir);
        let cfg = self.outputs.iter().find(|(id, _)| id == output);
        let mut after = cfg.map_or_else(Vec::new, |(_, cfg)| {
            output_steps(output, cfg, &self.pipelines, names, ir)
        });
        known.tell_once(true, ir);
        // (Cribl does not send these)
        let mut inner = InnerFields::default();
        self.inputs
            .iter()
            .for_each(|input| inner.read(&input.steps));
        inner.read(&steps);
        inner.read(&after);
        if !inner.set.is_empty() {
            after.push(MigratedStep::DropFields {
                fields: vec!["__*".to_owned()],
            });
        }
        if is_empty && after.is_empty() {
            return ir.as_it_is();
        }
        let name = match (is_empty, after.is_empty()) {
            (true, _) => format!("for_{output}"),
            (_, true) => id.to_owned(),
            _ => format!("{id}_for_{output}"),
        };
        steps.append(&mut after);
        let mut made = self.made.iter();
        if let Some((.., known)) = made.find(|(of, inside, _)| of == id && *inside == steps) {
            return known.clone();
        }
        let name = ir.unique_pipe_name(&name);
        ir.pipelines.push(MigratedPipeline {
            name: name.clone(),
            steps: steps.clone(),
            ..MigratedPipeline::default()
        });
        self.made.push((id.to_owned(), steps, name.clone()));
        name
    }

    /// Pipelines that no route uses.
    fn pipelines_left(&mut self, ir: &mut MigratedConfig) {
        let ids: Vec<String> = self.pipelines.iter().map(|(id, _)| id.clone()).collect();
        for id in ids {
            if !self.made.iter().any(|(known, ..)| *known == id) {
                self.pipeline("", &id, "", &mut all_names(self.inputs), ir);
            }
        }
    }
}

/// The start of the name that stands for a condition about the source, until the rest of the
/// filter is read.
pub(super) const MARK: &str = "hallow_is_";

/// Marks where a filter asks for `__inputId`, and the inputs that the filter is about. The condition
/// for each mark is added to `sources`.
fn by_source(
    inputs: &[Input<'_>],
    filter: &str,
    sources: &mut Vec<String>,
    ir: &mut MigratedConfig,
) -> (String, Vec<usize>) {
    const NAME: &str = "__inputId";
    let mut out = String::new();
    let known = sources.len();
    let mut about = BTreeSet::new();
    let mut rest = filter;
    while let Some((before, after)) = rest.split_once(NAME) {
        let after = after.trim_start();
        let tests = ["===", "==", "!==", "!=", ".startsWith(", ".includes("];
        let found = tests.into_iter().find(|test| after.starts_with(test));
        let literal = found.and_then(|test| {
            let quoted = after[test.len()..].trim_start();
            let quote = quoted.chars().next().filter(|c| matches!(c, '\'' | '"'))?;
            let (value, after) = quoted[1..].split_once(quote)?;
            let after = if test.ends_with('(') {
                after.trim_start().strip_prefix(')')?
            } else {
                after
            };
            Some((test, value, after))
        });
        let Some((test, value, after)) = literal else {
            out.push_str(before);
            out.push_str(NAME);
            rest = after;
            continue;
        };
        let is_meant = |input: &Input<'_>| match test {
            ".startsWith(" => input.id.starts_with(value),
            ".includes(" => input.id.contains(value),
            // (`syslog:in_syslog:tcp`)
            _ => value == input.id || value.starts_with(&format!("{}:", input.id)),
        };
        let all = 0..inputs.len();
        let (meant, others): (Vec<usize>, Vec<usize>) = all.partition(|at| is_meant(&inputs[*at]));
        if meant.is_empty() {
            ir.warnings.push(format!(
                "Cribl asks for the input '{value}', which is not there"
            ));
        }
        for (at, other) in meant
            .iter()
            .flat_map(|at| others.iter().map(move |o| (at, o)))
        {
            let (input, other) = (&inputs[*at], &inputs[*other]);
            if input.origin.is_with(&other.origin) && input.origin.only == Only::Nothing {
                ir.warn_once(&format!(
                    "Cribl asks for the input '{value}'; Hallow does not tell its logs from those of '{}'",
                    other.id
                ));
            }
        }
        let is_not = test.starts_with('!');
        let not = if is_not { "!" } else { "" };
        let mark = format!("Boolean({}{}_)", MARK, sources.len());
        out.extend([before, not, &mark]);
        sources.push(if meant.is_empty() {
            format!("hallow.source == {}", toml_quote(value))
        } else {
            condition_of(inputs, &meant)
        });
        about.extend(if is_not { others } else { meant });
        rest = after;
    }
    out.push_str(rest);
    let mut about: Vec<usize> = about.into_iter().collect();
    if sources.len() == known {
        about = (0..inputs.len()).collect();
        about.retain(|at| uses_routes(&inputs[*at]));
    }
    (out, about)
}

/// Put the conditions in the places of their marks.
fn with_sources(filter: &str, sources: &[String]) -> String {
    let mut filter = filter.to_owned();
    for (at, source) in sources.iter().enumerate() {
        let mark = format!("exists({MARK}{at}_)");
        let is_simple = filter == mark || !source.contains([' ', '(']);
        let inside = source.contains(" && ") || source.contains(" || ");
        let source = if is_simple || !inside {
            source.clone()
        } else {
            format!("({source})")
        };
        filter = filter.replace(&mark, &source);
    }
    filter
}

/// Mark where the functions of a pipeline ask which input a log is from.
fn mark_inputs(
    val: &mut Val,
    inputs: &[Input<'_>],
    sources: &mut Vec<String>,
    ir: &mut MigratedConfig,
) {
    match val {
        Val::Map(all) => all
            .iter_mut()
            .for_each(|(_, val)| mark_inputs(val, inputs, sources, ir)),
        Val::Seq(all) => all
            .iter_mut()
            .for_each(|val| mark_inputs(val, inputs, sources, ir)),
        Val::Scalar(js) if js.contains("__inputId") => {
            *js = by_source(inputs, js, sources, ir).0;
        }
        Val::Scalar(_) => {}
    }
}

/// The fields that start with `__`, which Cribl does not send: those that steps set, and those that
/// they read.
#[derive(Default)]
struct InnerFields {
    set: BTreeSet<String>,
    read: BTreeSet<String>,
}

impl InnerFields {
    fn read(&mut self, steps: &[MigratedStep]) {
        use MigratedStep as Step;
        for step in steps {
            let set: &[String] = match step {
                Step::When {
                    expr,
                    steps,
                    otherwise,
                } => {
                    self.read_text(expr);
                    self.read(steps);
                    self.read(otherwise);
                    continue;
                }
                Step::Filter { expr, .. } => {
                    self.read_text(expr);
                    continue;
                }
                Step::Eval { field, expr } => {
                    self.read_text(expr);
                    std::slice::from_ref(field)
                }
                Step::CopyField { from, to } | Step::Rename { from, to } => {
                    self.read_text(from);
                    std::slice::from_ref(to)
                }
                Step::Set { field, .. } => std::slice::from_ref(field),
                Step::RegexExtract { source, fields, .. } => {
                    self.read_text(source);
                    fields
                }
                _ => continue,
            };
            let set = set.iter().filter(|field| field.starts_with("__"));
            self.set.extend(set.cloned());
        }
    }

    fn read_text(&mut self, text: &str) {
        let is_name = |c: char| c.is_ascii_alphanumeric() || c == '_';
        // (every other part is in quotes)
        for part in text.split('"').step_by(2) {
            let names = part.split(|c| !is_name(c));
            let names = names.filter(|name| name.starts_with("__"));
            self.read.extend(names.map(str::to_owned));
        }
    }
}

/// Put the conditions into the steps.
fn finish_steps(steps: &mut [MigratedStep], sources: &[String]) {
    for step in steps {
        match step {
            MigratedStep::Filter { expr, .. } | MigratedStep::Eval { expr, .. } => {
                *expr = with_sources(expr, sources);
            }
            MigratedStep::When {
                expr,
                steps,
                otherwise,
            } => {
                *expr = with_sources(expr, sources);
                finish_steps(steps, sources);
                finish_steps(otherwise, sources);
            }
            _ => {}
        }
    }
}

/// Whether the logs of an input go through the routes, and not to its own outputs.
fn uses_routes(input: &Input<'_>) -> bool {
    let set = input.cfg.get_str("sendToRoutes");
    set.is_none_or(|text| !text.eq_ignore_ascii_case("false"))
}
