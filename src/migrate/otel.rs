//! The `OpenTelemetry` Collector: receivers, processors, connectors, exporters and pipelines.

use super::flows::{Graph, LogOrigin, Only, Origin};
use super::looks::with_times;
use super::tree::{Opts, Val};
use super::vrl::{Condition, Names};
use super::{
    MigratedConfig, MigratedDest, MigratedFluent, MigratedHttp, MigratedKafka, MigratedPromScrape,
    MigratedStatsd, MigratedStep, MigratedSyslog, ensure_http_scheme, files_rule,
    is_valid_human_duration, normalize_compression, parse_named_groups, toml_quote, toml_str_array,
    unquote_single_js_literal,
};
use crate::config::HumanDuration;
use crate::pipeline::text_regex;
use std::collections::BTreeSet;

/// Settings that Hallow does by itself or that do not change what arrives.
const NO_WORDS: [&str; 26] = [
    "retry_on_failure",
    "sending_queue",
    "timeout",
    "read_buffer_size",
    "write_buffer_size",
    "keepalive",
    "balancer_name",
    "wait_for_ready",
    "error_mode",
    "poll_interval",
    "max_concurrent_files",
    "fingerprint_size",
    "max_log_size",
    "force_flush_period",
    "include_file_path",
    "include_file_name",
    "storage",
    "encoding",
    "check_interval",
    "spike_limit_mib",
    "spike_limit_percentage",
    "num_traces",
    "expected_new_traces_per_sec",
    "max_idle_conns",
    "http2_read_idle_timeout",
    "create_schema",
];

#[allow(clippy::too_many_lines)]
pub(super) fn migrate(root: &Val, ir: &mut MigratedConfig) -> Result<(), String> {
    if root.as_map().is_none() {
        return Err("OpenTelemetry Collector YAML root must be a mapping".to_owned());
    }
    let part = |name: &str| root.get(name).and_then(Val::as_map).unwrap_or_default();
    let parts = ["receivers", "processors", "exporters", "service"];
    if parts.iter().all(|name| root.get(name).is_none()) {
        return Err(
            "OpenTelemetry Collector YAML must contain at least one of receivers, processors, exporters, or service"
                .to_owned(),
        );
    }
    let pipelines = root
        .get("service")
        .and_then(|service| service.get("pipelines"));
    let pipelines = pipelines.and_then(Val::as_map).unwrap_or_default();
    let all_of = |name: &str| {
        part(name)
            .iter()
            .map(|(id, _)| id.clone())
            .collect::<Vec<_>>()
    };
    // Only a piece of a file: everything belongs together.
    let whole = ["logs", "metrics", "traces"].map(|signal| {
        let lists = ["receivers", "processors", "exporters"];
        let lists = lists.map(|name| {
            let ids = all_of(name).into_iter().map(Val::Scalar).collect();
            (name.to_owned(), Val::Seq(ids))
        });
        (signal.to_owned(), Val::Map(lists.to_vec()))
    });
    let has_pipelines = !pipelines.is_empty();
    let pipelines = if has_pipelines { pipelines } else { &whole[..] };

    let used = |list: &str| {
        let ids = pipelines
            .iter()
            .flat_map(|(_, pipeline)| pipeline.get_str_list(list));
        ids.collect::<BTreeSet<String>>()
    };
    let (receivers, exporters) = (used("receivers"), used("exporters"));
    let (connectors, extensions) = (part("connectors"), part("extensions"));
    let is_connector = |id: &str| connectors.iter().any(|(name, _)| name == id);
    let mut graph = Graph::default();
    for (id, val) in part("receivers") {
        if receivers.contains(id) {
            receiver(id, &Opts::new(val), &mut graph, ir);
        }
    }
    let mut dests: Vec<(&String, String)> = Vec::new();
    for (id, val) in part("exporters") {
        let known = ir.destinations.len();
        if exporters.contains(id) {
            exporter(id, &Opts::new(val), extensions, ir);
        }
        if let Some(dest) = ir.destinations.get_mut(known) {
            dests.push((id, dest.name.clone()));
            if dest.index == OF_OTEL {
                index_of_receivers(dest, &receivers_of(id, pipelines), &mut ir.warnings);
            }
        }
    }
    for list in ["receivers", "exporters"] {
        let ids = used(list).into_iter();
        let is_there = |id: &String| part(list).iter().any(|(name, _)| name == id);
        for id in ids.filter(|id| !is_there(id) && !is_connector(id)) {
            ir.warnings.push(format!(
                "OTel pipelines name '{id}', which is not under {list}"
            ));
        }
    }

    let mut ends: Vec<(String, Vec<String>)> = Vec::new();
    let mut joints: Vec<(String, Vec<String>)> = Vec::new();
    let mut told = BTreeSet::new();
    for (name, pipeline) in pipelines {
        let signal = name.split('/').next().unwrap_or(name);
        let mut inputs: Vec<String> = Vec::new();
        for id in pipeline.get_str_list("receivers") {
            inputs.push(format!("{id} {signal}"));
        }
        let mut names = Names::default();
        for id in pipeline.get_str_list("processors") {
            let val = part("processors").iter().find(|(known, _)| *known == id);
            let nothing = Val::Map(Vec::new());
            let opts = Opts::new(val.map_or(&nothing, |(_, val)| val));
            let is_logs = signal == "logs";
            let is_new = told.insert((id.clone(), is_logs));
            let is_told = is_new && (has_pipelines || is_logs);
            let steps = processor(&id, &opts, signal, is_told, &mut names, ir);
            if is_logs && !steps.is_empty() {
                graph.step(&id, &[], steps);
                // (one processor can stand in many pipelines)
                let own = format!("{id} in {name}");
                graph.alias(&id, &own, &inputs);
                inputs = vec![own];
            }
        }
        for id in pipeline.get_str_list("exporters") {
            if is_connector(&id) {
                joints.push((id, inputs.clone()));
            } else if let Some((_, dest)) = dests.iter().find(|(known, _)| **known == id) {
                ends.push((dest.clone(), inputs.clone()));
            }
        }
    }
    join(connectors, &joints, &mut graph, ir);
    for (dest, inputs) in ends {
        graph.destination(&dest, &inputs);
    }
    graph.into_flows(ir).write(ir);
    Ok(())
}

/// The receivers whose logs go to an exporter.
fn receivers_of(exporter: &str, pipelines: &[(String, Val)]) -> BTreeSet<String> {
    let of_logs = pipelines
        .iter()
        .filter(|(name, _)| name.split('/').next() == Some("logs"));
    let there = of_logs.filter(|(_, pipeline)| {
        let exporters = pipeline.get_str_list("exporters");
        exporters.iter().any(|id| id == exporter)
    });
    there
        .flat_map(|(_, pipeline)| pipeline.get_str_list("receivers"))
        .collect()
}

/// Where logs go that do not say it.
const OF_OTEL: &str = "logs-generic.otel-default";

/// The collector has other indexes for logs that it read itself.
fn index_of_receivers(
    dest: &mut MigratedDest,
    receivers: &BTreeSet<String>,
    warnings: &mut Vec<String>,
) {
    let set_of = |id: &String| {
        let kind = kind_of(id);
        let is_own = matches!(
            kind.as_str(),
            "filelog" | "syslog" | "tcplog" | "udplog" | "journald" | "windowseventlog"
        );
        is_own.then(|| format!("logs-{kind}receiver.otel-default"))
    };
    let sets: BTreeSet<Option<String>> = receivers.iter().map(set_of).collect();
    match (sets.len(), sets.into_iter().flatten().next()) {
        (1, Some(index)) => dest.index = index,
        (_, Some(index)) => warnings.push(format!(
            "OTel exporter '{}': logs that went to {index} go to {OF_OTEL} with the others",
            dest.name
        )),
        _ => {}
    }
}

/// Connectors, which get data from `joints`, and give it to the pipelines that name them.
fn join(
    connectors: &[(String, Val)],
    joints: &[(String, Vec<String>)],
    graph: &mut Graph,
    ir: &mut MigratedConfig,
) {
    for (id, _) in connectors {
        let kind = kind_of(id);
        let inputs = joints.iter().filter(|(known, _)| known == id);
        let inputs: Vec<String> = inputs.flat_map(|(_, inputs)| inputs.clone()).collect();
        if kind == "spanmetrics" {
            ir.warnings.push(format!(
                "OTel connector '{id}': Hallow makes metrics of all spans by itself, see [red_metrics]"
            ));
        } else if kind != "forward" {
            ir.warnings.push(format!(
                "OTel connector '{id}' has no match in Hallow; everything passes it unchanged"
            ));
        }
        for signal in ["logs", "metrics", "traces"] {
            graph.step(&format!("{id} {signal}"), &inputs, Vec::new());
        }
    }
}

fn tell_unread(what: &str, id: &str, opts: &Opts<'_>, ir: &mut MigratedConfig) {
    let unread = opts.unread(&NO_WORDS);
    if !unread.is_empty() {
        ir.warnings.push(format!(
            "OTel {what} '{id}': not taken over: {}",
            unread.join(", ")
        ));
    }
}

fn kind_of(id: &str) -> String {
    let kind = id.split('/').next().unwrap_or(id);
    let kind = kind.trim().to_ascii_lowercase();
    // (newer versions write these with `_` between the words)
    let short = kind.replace('_', "");
    let was_short = [
        "filelog",
        "fluentforward",
        "hostmetrics",
        "k8sattributes",
        "prometheusremotewrite",
        "resourcedetection",
        "spanmetrics",
        "tcplog",
        "udplog",
        "windowseventlog",
    ];
    if was_short.contains(&short.as_str()) {
        short
    } else {
        kind
    }
}

#[allow(clippy::too_many_lines)]
fn receiver(id: &str, opts: &Opts<'_>, graph: &mut Graph, ir: &mut MigratedConfig) {
    let kind = kind_of(id);
    let endpoint = |default: &str| opts.text("endpoint").unwrap_or_else(|| default.to_owned());
    let mut only = Only::Nothing;
    let mut is_part = false;
    let mut steps = Vec::new();
    let source = match kind.as_str() {
        "otlp" => {
            ir.ingress_notes.push(format!(
                "Migrated from OTel receiver '{id}' (native Hallow OTLP ingress)."
            ));
            if let Some(addr) = opts.text("protocols.grpc.endpoint") {
                ir.set_ingress_grpc(&addr);
            }
            if let Some(addr) = opts.text("protocols.http.endpoint") {
                ir.set_ingress_http(&addr);
            }
            let _ = (opts.get("protocols.grpc"), opts.get("protocols.http"));
            "otlp"
        }
        "syslog" | "tcplog" | "udplog" => {
            let slot = ir.syslog.get_or_insert_with(MigratedSyslog::default);
            let is_udp = kind != "tcplog";
            let own = opts.text("listen_address");
            if let Some(udp) = opts
                .text("udp.listen_address")
                .or_else(|| own.clone().filter(|_| is_udp))
            {
                slot.udp_addr = udp;
            }
            if let Some(tcp) = opts
                .text("tcp.listen_address")
                .or_else(|| own.filter(|_| !is_udp))
            {
                slot.tcp_addr = tcp;
            }
            if slot.udp_addr.is_empty() && slot.tcp_addr.is_empty() {
                "0.0.0.0:5140".clone_into(&mut slot.udp_addr);
            }
            let _ = (opts.text("protocol"), opts.text("location"));
            if kind == "syslog" {
                // (the names there)
                let copy = |from: &str, to: &str| MigratedStep::CopyField {
                    from: from.to_owned(),
                    to: to.to_owned(),
                };
                steps.extend([copy("body", "message"), copy("host", "hostname")]);
                let names = [
                    ("app_name", "appname"),
                    ("syslog.facility", "facility"),
                    ("syslog.priority", "priority"),
                    ("syslog.version", "version"),
                ];
                steps.extend(names.map(|(from, to)| MigratedStep::Rename {
                    from: from.to_owned(),
                    to: to.to_owned(),
                }));
                ir.warn_once("OpenTelemetry sends a log from syslog with all that stands before its text; Hallow sends the text, and a severity is ERROR and not err");
            }
            for operator in opts.seq("operators") {
                steps.extend(operator_steps(id, &Opts::new(operator), ir));
            }
            "syslog"
        }
        "splunk_hec" | "loki" | "datadog" => {
            let addr = endpoint("0.0.0.0:8088");
            let slot = ir.http.get_or_insert_with(MigratedHttp::default);
            if slot.addr.is_empty() {
                slot.addr = addr;
            } else if slot.addr != addr {
                let known = slot.addr.clone();
                ir.warnings.push(format!(
                    "OTel receiver '{id}': Hallow takes all of this on {known}, so nothing listens on {addr}"
                ));
            }
            match kind.as_str() {
                "loki" => "loki",
                "datadog" => "datadog_logs",
                _ => "splunk_hec",
            }
        }
        "filelog" => {
            let (include, exclude) = (opts.list("include"), opts.list("exclude"));
            if include.is_empty() {
                ir.warnings.push(format!(
                    "OTel filelog receiver '{id}' missing include paths; sources.files left disabled"
                ));
            }
            only = Only::Rule(files_rule(&include, &exclude));
            is_part = !exclude.is_empty();
            ir.add_files(include);
            let files = ir.files.get_or_insert_default();
            // (the collector reads only new lines when nothing is set)
            files.from_end |= opts.text("start_at").as_deref() != Some("beginning");
            files.multiline |= opts.get("multiline").is_some();
            // (on, unless it says no)
            if opts
                .text("include_file_name")
                .is_none_or(|text| text != "false")
            {
                steps.push(MigratedStep::RegexExtract {
                    source: "log.file.path".to_owned(),
                    pattern: r"([^/\\]+)$".to_owned(),
                    fields: vec!["log.file.name".to_owned()],
                });
            }
            for operator in opts.seq("operators") {
                steps.extend(operator_steps(id, &Opts::new(operator), ir));
            }
            "files"
        }
        "prometheus" => {
            prometheus(id, opts, ir);
            "prometheus_scrape"
        }
        "hostmetrics" => {
            ir.section("sources.host_metrics", vec![("enabled", "true".to_owned())]);
            let _ = (opts.get("scrapers"), opts.get("collection_interval"));
            "host_metrics"
        }
        "statsd" => {
            let slot = ir.statsd.get_or_insert_with(MigratedStatsd::default);
            slot.udp_addr = endpoint("0.0.0.0:8125");
            "statsd"
        }
        "fluentforward" => {
            let addr = endpoint("0.0.0.0:24224");
            ir.fluent = Some(MigratedFluent { addr });
            "fluent"
        }
        "journald" => {
            let units = opts.list("units");
            let mut settings = vec![("enabled", "true".to_owned())];
            if !units.is_empty() {
                settings.push(("units", toml_str_array(&units)));
            }
            if let Some(directory) = opts.text("directory") {
                settings.push(("directory", toml_quote(&directory)));
            }
            ir.section("sources.journald", settings);
            "journald"
        }
        "k8s_events" => {
            ir.section("sources.k8s_events", vec![("enabled", "true".to_owned())]);
            let _ = opts.get("auth_type");
            "k8s_events"
        }
        "kafka" => {
            let brokers = opts.list("brokers");
            let mut topics = opts.list("topic");
            for signal in ["logs", "metrics", "traces"] {
                topics.extend(opts.list(&format!("{signal}.topic")));
            }
            let start = opts.text("initial_offset");
            ir.add_kafka(
                id,
                MigratedKafka {
                    enabled: !brokers.is_empty() && !topics.is_empty(),
                    brokers,
                    topics: topics.clone(),
                    consumer_group: opts
                        .text("group_id")
                        .unwrap_or_else(|| "hallow-consumer".to_owned()),
                    start_offset: start.unwrap_or_else(|| "latest".to_owned()),
                    more: Vec::new(),
                },
            );
            if !topics.is_empty() {
                only = Only::Values("kafka.topic", topics);
            }
            "kafka"
        }
        other => {
            ir.warnings.push(format!(
                "OTel receiver '{id}' (type='{other}') has no automatic mapping; configure manually"
            ));
            return;
        }
    };
    ir.mapped_sources += 1;
    let origin = LogOrigin {
        is_part,
        ..LogOrigin::new(id, source, only)
    };
    let logs = format!("{id} logs");
    if steps.is_empty() {
        graph.source(&logs, vec![Origin::Logs(origin)]);
    } else {
        let read = format!("{id} files");
        graph.source(&read, vec![Origin::Logs(origin)]);
        graph.step(&logs, &[read], steps);
    }
    graph.source(&format!("{id} metrics"), vec![Origin::Metrics]);
    graph.source(&format!("{id} traces"), vec![Origin::Traces]);
    tell_unread("receiver", id, opts, ir);
}

fn prometheus(id: &str, opts: &Opts<'_>, ir: &mut MigratedConfig) {
    let mut targets = Vec::new();
    let mut in_kubernetes = false;
    for job in opts.seq("config.scrape_configs") {
        let name = job.get_str("job_name").unwrap_or_default();
        let scheme = job.get_str("scheme").unwrap_or_else(|| "http".to_owned());
        let path = job
            .get_str("metrics_path")
            .unwrap_or_else(|| "/metrics".to_owned());
        in_kubernetes |= job.get("kubernetes_sd_configs").is_some();
        let lists = job
            .get("static_configs")
            .and_then(Val::as_seq)
            .unwrap_or_default();
        for host in lists.iter().flat_map(|list| list.get_str_list("targets")) {
            targets.push((format!("{scheme}://{host}{path}"), name.clone()));
        }
    }
    if targets.is_empty() && !in_kubernetes {
        ir.warnings.push(format!(
            "OTel prometheus receiver '{id}' has no targets that Hallow can take over; add them to [sources.prometheus_scrape]"
        ));
        return;
    }
    let every = opts.text("config.global.scrape_interval");
    let every = every.and_then(|every| HumanDuration::parse(&every).ok());
    let slot = ir
        .prometheus_scrape
        .get_or_insert_with(MigratedPromScrape::default);
    slot.enabled = true;
    slot.kubernetes_sd |= in_kubernetes;
    slot.scrape_interval_ms = every.map_or(60_000, |every| {
        u64::try_from(every.as_duration().as_millis()).unwrap_or(60_000)
    });
    slot.targets.extend(targets);
}

/// A field of the collector, such as `attributes.level` or `attributes["level"]`.
fn field_of(path: &str) -> String {
    let path = path.trim();
    let starts = [
        "resource.attributes",
        "log.attributes",
        "attributes",
        "resource",
    ];
    let rest = starts.iter().find_map(|start| path.strip_prefix(start));
    let Some(rest) = rest else {
        let path = path.strip_prefix("log.").unwrap_or(path);
        return match path {
            "severity_number" => "severity".to_owned(),
            "service.name" => "service".to_owned(),
            _ => path.trim_start_matches("body.").to_owned(),
        };
    };
    let name = rest.trim_matches(['.', '[', ']', '"', '\'', ' ']);
    if name == "service.name" {
        return "service".to_owned();
    }
    name.replace("\"][\"", ".")
}

/// The steps of one of the `operators` of a file.
fn operator_steps(id: &str, opts: &Opts<'_>, ir: &mut MigratedConfig) -> Vec<MigratedStep> {
    let kind = opts.text("type").unwrap_or_default();
    let source = opts.text("parse_from").map(|path| field_of(&path));
    let source = source.filter(|field| field != "body").unwrap_or_default();
    let field = opts.text("field").map(|path| field_of(&path));
    let mut steps = Vec::new();
    match (kind.as_str(), field) {
        // (Hallow reads the lines of containers and puts long ones together by itself)
        ("container" | "recombine" | "noop", _) => {}
        ("json_parser", _) if opts.text("parse_to").as_deref() == Some("body") => {
            steps.push(MigratedStep::json_log(true));
        }
        ("json_parser", _) => steps.push(MigratedStep::parse_json(source)),
        ("key_value_parser", _) => steps.push(MigratedStep::ParseKv { source }),
        ("syslog_parser", _) => steps.push(MigratedStep::ParseSyslog { source }),
        ("time_parser", _) => steps.push(MigratedStep::AutoTimestamp { field: source }),
        ("severity_parser", _) => steps.push(MigratedStep::CopyField {
            from: source,
            to: "severity".to_owned(),
        }),
        ("regex_parser", _) => {
            let groups = opts
                .text("regex")
                .and_then(|regex| parse_named_groups(&regex));
            let Some((pattern, fields)) = groups else {
                ir.warnings.push(format!(
                    "OTel receiver '{id}': its regex_parser needs a look"
                ));
                return steps;
            };
            steps.push(MigratedStep::RegexExtract {
                source,
                pattern,
                fields,
            });
        }
        ("remove", Some(field)) => steps.push(MigratedStep::DropFields {
            fields: vec![field],
        }),
        ("add", Some(field)) => {
            let value = opts.text("value").unwrap_or_default();
            if value.starts_with("EXPR(") {
                ir.warnings.push(format!(
                    "OTel receiver '{id}': the value of '{field}', {value}, needs a step by hand"
                ));
                return steps;
            }
            steps.push(MigratedStep::Set { field, value });
        }
        ("move" | "copy", _) => {
            let place = |name: &str| opts.text(name).map(|path| field_of(&path));
            let (Some(from), Some(to)) = (place("from"), place("to")) else {
                return steps;
            };
            steps.push(if kind == "move" {
                MigratedStep::Rename { from, to }
            } else {
                MigratedStep::CopyField { from, to }
            });
        }
        _ => {
            ir.warnings.push(format!(
                "OTel receiver '{id}': the operator '{kind}' has no match in Hallow"
            ));
        }
    }
    // (a parser can say where the time and the level are)
    if let Some(path) = opts.text("timestamp.parse_from") {
        steps.push(MigratedStep::AutoTimestamp {
            field: field_of(&path),
        });
    }
    if let Some(path) = opts.text("severity.parse_from") {
        steps.push(MigratedStep::CopyField {
            from: field_of(&path),
            to: "severity".to_owned(),
        });
    }
    steps
}

/// The steps for logs. For metrics and traces there are only the settings of all of Hallow.
fn processor(
    id: &str,
    opts: &Opts<'_>,
    signal: &str,
    is_new: bool,
    names: &mut Names,
    ir: &mut MigratedConfig,
) -> Vec<MigratedStep> {
    let warnings = ir.warnings.len();
    let kind = kind_of(id);
    let mut steps = Vec::new();
    let is_general = matches!(kind.as_str(), "memory_limiter" | "tail_sampling" | "batch");
    match kind.as_str() {
        "memory_limiter" => memory_limiter(id, opts, ir),
        "tail_sampling" => {
            let wait = opts.text("decision_wait");
            if let Some(wait) = wait.filter(|wait| is_valid_human_duration(wait)) {
                ir.decision_wait = Some(wait);
            }
            for policy in opts.seq("policies") {
                tail_policy(policy, ir);
            }
        }
        "batch" => {
            let _ = ["send_batch_size", "send_batch_max_size", "timeout"].map(|name| opts.text(name));
        }
        "k8sattributes" => ir.warnings.push(format!(
            "OTel processor '{id}': logs of pods have the names of their pod, namespace and container in Hallow; for labels see enrich_k8s"
        )),
        "resourcedetection" => ir.warnings.push(format!(
            "OTel processor '{id}': see enrich_cloud_meta for facts about the machine"
        )),
        "probabilistic_sampler" => {
            let percent = opts.text("sampling_percentage");
            let percent = percent.and_then(|text| text.parse::<f64>().ok()).unwrap_or(100.0);
            if signal == "traces" {
                ir.probabilistic_rate = Some(format!("{:.4}", (percent / 100.0).clamp(0.0, 1.0)));
            } else if percent <= 0.0 {
                steps.push(MigratedStep::DropEvent);
            } else if percent < 100.0 {
                #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
                let rate = (100.0 / percent).round() as u32;
                steps.push(MigratedStep::Sample {
                    rate,
                    key_field: String::new(),
                });
            }
            let _ = (opts.get("hash_seed"), opts.get("mode"));
        }
        _ if signal != "logs" => {
            if is_new {
                ir.warnings.push(format!(
                    "OTel processor '{id}' changes {signal}, and the rules of Hallow are for logs; {signal} pass unchanged"
                ));
            }
            return steps;
        }
        "attributes" | "resource" => {
            let list = if kind == "resource" { "attributes" } else { "actions" };
            for action in opts.seq(list) {
                steps.extend(action_step(id, action, ir));
            }
        }
        "filter" => {
            let mut conditions = opts.list("logs.log_record");
            conditions.extend(opts.list("log_conditions"));
            for text in conditions {
                let condition = Condition::of(&ottl(&text), names).not();
                if let Some(known) = condition.into_step() {
                    steps.push(known);
                } else {
                    ir.warnings.push(format!(
                        "OTel filter '{id}': the condition '{text}' needs a rule by hand; until then its logs stay"
                    ));
                }
            }
        }
        "transform" => {
            for text in transform_statements(opts) {
                match statement_step(&text, names) {
                    Some(step) => steps.push(step),
                    None => ir.warnings.push(format!(
                        "OTel transform '{id}': the statement '{text}' needs a step by hand"
                    )),
                }
            }
        }
        other => {
            ir.warnings.push(format!(
                "OTel processor '{id}' (type='{other}') has no automatic mapping; translate to [pipelines] if needed"
            ));
        }
    }
    if is_new || is_general {
        ir.mapped_transforms += usize::from(is_new);
        tell_unread("processor", id, opts, ir);
    }
    if !is_new {
        ir.warnings.truncate(warnings);
    }
    steps
}

fn memory_limiter(id: &str, opts: &Opts<'_>, ir: &mut MigratedConfig) {
    let limit = opts
        .text("limit_mib")
        .and_then(|text| text.parse::<u64>().ok());
    let Some(mib) = limit else {
        ir.max_trace_mem = Some("512MiB".to_owned());
        ir.warnings.push(format!(
            "OTel memory_limiter '{id}' had no limit_mib; defaulted [arena].max_trace_mem = \"512MiB\""
        ));
        return;
    };
    let clamped = mib.clamp(16, 65_536);
    if clamped != mib {
        ir.warnings.push(format!(
            "OTel memory_limiter limit_mib={mib} clamped to valid Hallow range ({clamped}MiB)"
        ));
    }
    ir.max_trace_mem = Some(format!("{clamped}MiB"));
}

fn tail_policy(policy: &Val, ir: &mut MigratedConfig) {
    let kind = policy
        .get_str("type")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let setting = |name: &str| policy.get(&kind).and_then(|part| part.get_str(name));
    match kind.as_str() {
        "status_code" => {
            let codes = policy
                .get("status_code")
                .map(|part| part.get_str_list("status_codes"));
            let codes = codes.unwrap_or_default();
            if codes.is_empty() || codes.iter().any(|code| code.eq_ignore_ascii_case("error")) {
                ir.keep_errors = Some(true);
            }
        }
        "latency" => {
            let ms = setting("threshold_ms").and_then(|text| text.parse::<u64>().ok());
            ir.latency_threshold = ms.map(|ms| format!("{}ms", ms.clamp(1, 3_600_000)));
        }
        "probabilistic" => {
            let percent = setting("sampling_percentage").and_then(|text| text.parse::<f64>().ok());
            let rate = percent.map(|percent| (percent / 100.0).clamp(0.0, 1.0));
            ir.probabilistic_rate = rate.map(|rate| format!("{rate:.4}"));
        }
        "rate_limiting" => {
            let most = setting("spans_per_second").and_then(|text| text.parse::<u32>().ok());
            ir.target_traces_per_sec = most.map(|most| most.min(10_000_000));
        }
        other => {
            ir.warnings.push(format!(
                "OTel tail_sampling policy type '{other}' has no direct [sampling] equivalent; review manually"
            ));
        }
    }
}

/// `insert` is for a field that is not there, and `update` for one that is.
fn only_if(action: &str, field: &str, step: MigratedStep) -> MigratedStep {
    let expr = match action {
        "insert" => format!("!exists({field})"),
        "update" => format!("exists({field})"),
        _ => return step,
    };
    MigratedStep::When {
        expr,
        steps: vec![step],
        otherwise: Vec::new(),
    }
}

/// One of the `actions` of an `attributes` or `resource` processor.
fn action_step(id: &str, action: &Val, ir: &mut MigratedConfig) -> Option<MigratedStep> {
    let key = field_of(&action.get_str("key")?);
    let name = action
        .get_str("action")
        .unwrap_or_else(|| "upsert".to_owned());
    let from = action.get_str("from_attribute").map(|path| field_of(&path));
    match (name.as_str(), action.get_str("value"), from) {
        ("delete", ..) => Some(MigratedStep::DropFields { fields: vec![key] }),
        ("insert" | "update" | "upsert", Some(value), _) => {
            let field = key.clone();
            Some(only_if(&name, &key, MigratedStep::Set { field, value }))
        }
        ("insert" | "update" | "upsert", None, Some(from)) => {
            let to = key.clone();
            Some(only_if(&name, &key, MigratedStep::CopyField { from, to }))
        }
        ("hash", ..) => Some(MigratedStep::Eval {
            expr: format!("sha256({key})"),
            field: key,
        }),
        ("extract", ..) => {
            let (pattern, fields) = parse_named_groups(&action.get_str("pattern")?)?;
            Some(MigratedStep::RegexExtract {
                source: key,
                pattern,
                fields,
            })
        }
        _ => {
            ir.warnings.push(format!(
                "OTel processor '{id}': the action '{name}' of '{key}' has no match in Hallow"
            ));
            None
        }
    }
}

fn transform_statements(opts: &Opts<'_>) -> Vec<String> {
    let mut all = Vec::new();
    for block in opts.seq("log_statements") {
        // (a list of statements, or blocks with a context)
        match block.text() {
            Some(text) => all.push(text),
            None => all.extend(block.get_str_list("statements")),
        }
    }
    all
}

/// `set(attributes["a"], "b")` and others.
fn statement_step(text: &str, names: &Names) -> Option<MigratedStep> {
    if let Some((statement, condition)) = text.split_once(" where ") {
        let step = statement_step(statement, names)?;
        return Condition::of(&ottl(condition), names).around(vec![step]);
    }
    let open = text.find('(')?;
    let (name, inner) = (
        text[..open].trim(),
        text[open + 1..].trim().strip_suffix(')')?,
    );
    let args = super::vrl::split_top_level_commas(inner);
    match (name, &args[..]) {
        ("set", [to, from]) => {
            let field = field_of(to);
            if let Some(value) = unquote_single_js_literal(from) {
                return Some(MigratedStep::Set { field, value });
            }
            let is_path = from.starts_with("attributes[")
                || from.starts_with("resource.attributes[")
                || matches!(from.as_str(), "body" | "log.body");
            is_path.then(|| MigratedStep::CopyField {
                from: field_of(from),
                to: field,
            })
        }
        ("delete_key", [map, key]) if map.contains("attributes") => {
            Some(MigratedStep::DropFields {
                fields: vec![unquote_single_js_literal(key)?],
            })
        }
        ("replace_pattern", [target, pattern, new]) => {
            let field = field_of(target);
            let pattern = unquote_single_js_literal(pattern)?;
            let new = unquote_single_js_literal(new)?;
            // (what `$1` means there)
            if new.contains('$') || text_regex(&pattern).is_err() {
                return None;
            }
            let (pattern, new) = (toml_quote(&pattern), toml_quote(&new));
            let step = MigratedStep::Eval {
                expr: format!("regex_replace({field}, {pattern}, {new})"),
                field: field.clone(),
            };
            Some(only_if("update", &field, step))
        }
        ("keep_keys", [map, keys]) if map.contains("attributes") => {
            let keys = keys.strip_prefix('[')?.strip_suffix(']')?;
            let keys = super::vrl::split_top_level_commas(keys);
            let fields = keys.iter().map(|key| unquote_single_js_literal(key));
            Some(MigratedStep::KeepFields {
                fields: fields.collect::<Option<_>>()?,
            })
        }
        ("merge_maps", [_, from, ..])
            if matches!(from.as_str(), "ParseJSON(body)" | "ParseJSON(log.body)") =>
        {
            Some(MigratedStep::parse_json(String::new()))
        }
        _ => None,
    }
}

/// A condition of the collector in the words of Vector, which are translated already.
fn ottl(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text.trim();
    while let Some(first) = rest.chars().next() {
        if first == '"' {
            let end = end_of_text(rest).unwrap_or(rest.len());
            out.push_str(&rest[..end]);
            rest = &rest[end..];
            continue;
        }
        let is_word = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.');
        let len = rest.find(|c| !is_word(c)).unwrap_or(rest.len());
        if len == 0 {
            out.push(first);
            rest = &rest[first.len_utf8()..];
            continue;
        }
        let word = &rest[..len];
        rest = &rest[len..];
        if word.ends_with("attributes") && rest.starts_with('[') {
            let end = rest.find(']').map_or(rest.len(), |end| end + 1);
            let name = rest[..end].trim_matches(['[', ']', '"', ' ']);
            out.push('.');
            out.push_str(if name == "service.name" {
                "service"
            } else {
                name
            });
            rest = &rest[end..];
            continue;
        }
        let level = word.strip_prefix("SEVERITY_NUMBER_").map(|level| {
            let digits = level.trim_start_matches(|c: char| c.is_ascii_alphabetic());
            let step = digits.parse::<u8>().unwrap_or(1).max(1) - 1;
            let name = level.trim_end_matches(|c: char| c.is_ascii_digit());
            let number = if name == "UNSPECIFIED" {
                0
            } else {
                crate::sources::severity_text_to_otlp(name) + step
            };
            number.to_string()
        });
        match word.strip_prefix("log.").unwrap_or(word) {
            "and" => out.push_str("&&"),
            "or" => out.push_str("||"),
            "not" => {
                out.push('!');
                rest = rest.trim_start();
            }
            "nil" => out.push_str("null"),
            "body" => out.push_str(".body"),
            "severity_number" => out.push_str(".severity"),
            "IsMatch" => out.push_str("match"),
            word => out.push_str(level.as_deref().unwrap_or(word)),
        }
    }
    // (patterns are plain texts there)
    let (mut all, mut rest) = (String::with_capacity(out.len()), &*out);
    while let Some(at) = rest.find("match(") {
        let Some(open) = rest[at..].find('"').map(|open| at + open) else {
            break;
        };
        let Some(close) = end_of_text(&rest[open..]).map(|end| open + end) else {
            break;
        };
        let pattern = rest[open + 1..close - 1]
            .replace("\\\"", "\"")
            .replace("\\\\", "\\")
            .replace('\'', "\\'");
        all.extend([&rest[..open], "r'", &pattern, "'"]);
        rest = &rest[close..];
    }
    all + rest
}

/// Where the text in quotes ends that `raw` starts with, with its second quote.
fn end_of_text(raw: &str) -> Option<usize> {
    let mut is_escaped = false;
    let end = raw.char_indices().skip(1).find(|(_, c)| {
        let is_end = *c == '"' && !is_escaped;
        is_escaped = *c == '\\' && !is_escaped;
        is_end
    });
    end.map(|(at, _)| at + 1)
}

/// `https://host:port` without the path that Hallow adds by itself.
fn otlp_base(endpoint: &str) -> String {
    let endpoint = endpoint.trim_end_matches('/');
    let paths = ["/v1/logs", "/v1/metrics", "/v1/traces"];
    let base = paths.iter().find_map(|path| endpoint.strip_suffix(path));
    base.unwrap_or(endpoint).to_owned()
}

fn exporter(id: &str, opts: &Opts<'_>, extensions: &[(String, Val)], ir: &mut MigratedConfig) {
    let kind = kind_of(id);
    if matches!(kind.as_str(), "debug" | "logging" | "nop") {
        ir.warnings.push(format!(
            "OTel '{id}' exporter omitted; Hallow shows live logs on the page Logs"
        ));
        return;
    }
    let mut dest = MigratedDest {
        name: ir.unique_dest_name(id),
        ..MigratedDest::default()
    };
    if let Some(name) = opts.text_of(&["compression", "compress"]) {
        dest.compression = normalize_compression(&name);
    }
    if !exporter_kind(id, &kind, opts, &mut dest, ir) {
        ir.warnings.push(format!(
            "OTel exporter '{id}' (type='{kind}') has no automatic mapping; configure manually"
        ));
        return;
    }
    if opts.text("sending_queue.storage").is_some() {
        dest.keep_on_disk(None);
    }
    for (name, value) in opts.map("headers") {
        dest.headers
            .extend(value.text().map(|value| (name.clone(), value)));
    }
    sign_in(id, opts, extensions, &mut dest, ir);
    for (theirs, ours) in [
        ("tls.ca_file", "ca_path"),
        ("tls.cert_file", "cert_path"),
        ("tls.key_file", "key_path"),
    ] {
        dest.tls.extend(opts.text(theirs).map(|path| (ours, path)));
    }
    if opts.is_on("tls.insecure_skip_verify") {
        ir.warnings.push(format!(
            "OTel exporter '{id}' does not check certificates; Hallow always does, so give it the certificate in tls.ca_path"
        ));
    }
    let _ = opts.is_on("tls.insecure");
    ir.destinations.push(dest);
    ir.mapped_destinations += 1;
    tell_unread("exporter", id, opts, ir);
}

/// Names and passwords, also those of the `extensions` that an exporter names.
fn sign_in(
    id: &str,
    opts: &Opts<'_>,
    extensions: &[(String, Val)],
    dest: &mut MigratedDest,
    ir: &mut MigratedConfig,
) {
    let user = opts.text_of(&[
        "username",
        "user",
        "auth.sasl.username",
        "auth.plain_text.username",
    ]);
    let password = ["password", "auth.sasl.password", "auth.plain_text.password"];
    let password = opts.text_of(&password);
    if let Some(mechanism) = opts.text("auth.sasl.mechanism") {
        dest.more.push(("sasl_mechanism", toml_quote(&mechanism)));
    }
    if let Some(user) = user {
        dest.username = user;
    }
    if let Some(password) = password {
        dest.set_password(&password, id, ir);
    }
    let Some(name) = opts.text("auth.authenticator") else {
        return;
    };
    let Some((_, extension)) = extensions.iter().find(|(known, _)| *known == name) else {
        return;
    };
    let extension = Opts::new(extension);
    if let Some(token) = extension.text("token") {
        dest.set_token(&token, id, ir);
        dest.more.push(("auth_mode", toml_quote("bearer")));
    } else if let Some(user) = extension.text("client_auth.username") {
        dest.username = user;
        let password = extension.text("client_auth.password").unwrap_or_default();
        dest.set_password(&password, id, ir);
        dest.more.push(("auth_mode", toml_quote("basic")));
    } else {
        ir.warnings.push(format!(
            "OTel exporter '{id}' signs in with '{name}', which needs a look"
        ));
    }
}

/// The index of the logs and the names in it, as the collector writes them for Elasticsearch and for
/// `OpenSearch`.
fn look_of_search(kind: &str, opts: &Opts<'_>, dest: &mut MigratedDest) {
    let text = |name: &str, default: &str| opts.text(name).unwrap_or_else(|| default.to_owned());
    let (usual, days, names) = if kind == "opensearch" {
        let (set, space) = (text("dataset", "default"), text("namespace", "namespace"));
        let days = match text("logs_index_time_format", "").as_str() {
            "" => String::new(),
            // (they are written like yyyy.MM.dd)
            form => {
                let form = form.replace("yyyy", "%Y").replace("MM", "%m");
                format!("-{}", form.replace("dd", "%d").replace("HH", "%H"))
            }
        };
        let names = ["body", "severity.text", "severity.number", "resource"];
        (format!("ss4o_logs-{set}-{space}"), days, names)
    } else {
        let days = if opts.is_on("logstash_format.enabled") {
            let between = text("logstash_format.prefix_separator", "-");
            let form = text("logstash_format.date_format", "%Y.%m.%d");
            format!("{between}{form}")
        } else {
            String::new()
        };
        let resource = "resource.attributes";
        let names = ["body.text", "severity_text", "severity_number", resource];
        (OF_OTEL.to_owned(), days, names)
    };
    let index = opts.text_of(&["logs_index", "index"]).unwrap_or(usual);
    dest.index = with_times(&format!("{index}{days}"));
    dest.fields_at("attributes");
    let [text, severity, severity_number, resource] = names;
    dest.resource_at(resource);
    dest.set_names(&[
        ("time", "@timestamp"),
        ("text", text),
        // (it is one of the fields of the resource)
        ("service", ""),
        ("severity", severity),
        ("severity_number", severity_number),
    ]);
}

/// Whether Hallow has this kind of destination.
#[allow(clippy::too_many_lines)]
fn exporter_kind(
    id: &str,
    kind: &str,
    opts: &Opts<'_>,
    dest: &mut MigratedDest,
    ir: &mut MigratedConfig,
) -> bool {
    let text = |name: &str, default: &str| opts.text(name).unwrap_or_else(|| default.to_owned());
    let http = |default: &str, prefers_tls: bool| {
        ensure_http_scheme(&text("endpoint", default), prefers_tls)
    };
    match kind {
        "otlp" | "otlp_grpc" => {
            dest.kind = "otlp_grpc";
            dest.endpoint = http("http://127.0.0.1:4317", !opts.is_on("tls.insecure"));
        }
        "otlphttp" | "otlp_http" => {
            dest.kind = "otlp_http";
            let own = ["logs_endpoint", "metrics_endpoint", "traces_endpoint"];
            let endpoint = opts.text("endpoint").or_else(|| opts.text_of(&own));
            let endpoint = endpoint.unwrap_or_else(|| "http://127.0.0.1:4318".to_owned());
            dest.endpoint = otlp_base(&ensure_http_scheme(&endpoint, false));
        }
        "clickhouse" => {
            dest.kind = "clickhouse";
            dest.endpoint = http("http://127.0.0.1:8123", false);
            if dest.endpoint.contains(":9000") || text("endpoint", "").starts_with("tcp://") {
                ir.warnings.push(format!(
                    "OTel exporter '{id}' uses the native port of ClickHouse; Hallow sends over HTTP, mostly port 8123"
                ));
            }
            dest.database = text("database", "default");
            dest.table = text("logs_table_name", "otel_logs");
            // (the columns of the table that it makes)
            dest.fields_at("LogAttributes");
            dest.resource_at("ResourceAttributes");
            dest.set_names(&[
                ("time", "Timestamp"),
                ("text", "Body"),
                ("service", "ServiceName"),
                ("severity", "SeverityText"),
                ("severity_number", "SeverityNumber"),
                ("trace_id", "TraceId"),
                ("span_id", "SpanId"),
            ]);
            let _ = [opts.text("ttl"), opts.text("traces_table_name")];
        }
        "loki" => {
            dest.kind = "loki";
            dest.endpoint = http("http://127.0.0.1:3100", false);
            let end = "/loki/api/v1/push";
            dest.endpoint = dest.endpoint.trim_end_matches(end).to_owned();
        }
        "datadog" => {
            dest.kind = "datadog_logs";
            let site = text("api.site", "datadoghq.com");
            dest.endpoint = format!("https://http-intake.logs.{site}");
            if let Some(key) = opts.text("api.key") {
                dest.set_token(&key, id, ir);
            }
            ir.warnings.push(format!(
                "OTel exporter '{id}': Hallow sends logs to Datadog; for metrics add a destination of kind datadog_series"
            ));
        }
        "splunk_hec" => {
            dest.kind = "splunk_hec";
            dest.endpoint = http("https://127.0.0.1:8088", true);
            let end = ["/services/collector/event", "/services/collector"];
            let base = end.iter().find_map(|end| dest.endpoint.strip_suffix(end));
            dest.endpoint = base.unwrap_or(&dest.endpoint).to_owned();
            // (without one, the token says it)
            for key in ["index", "source", "sourcetype"] {
                dest.more.push((key, toml_quote(&text(key, ""))));
            }
            let level = "otel_to_hec_fields.severity";
            let named = |part: &str| {
                let usual = format!("otel.log.severity.{part}");
                text(&format!("{level}_{part}"), &usual)
            };
            dest.set_names(&[
                ("service", "service.name"),
                ("severity", &named("text")),
                ("severity_number", &named("number")),
            ]);
            if let Some(token) = opts.text("token") {
                dest.set_token(&token, id, ir);
            }
        }
        "kafka" => {
            dest.kind = "kafka";
            dest.brokers = opts.list("brokers");
            if dest.brokers.is_empty() {
                dest.brokers.push("127.0.0.1:9092".to_owned());
            }
            let topics = ["logs.topic", "topic", "metrics.topic", "traces.topic"];
            let topic = opts.text_of(&topics);
            dest.topic = topic.unwrap_or_else(|| "hallow-events".to_owned());
            let form = opts.text_of(&["logs.encoding", "encoding"]);
            let form = form.unwrap_or_else(|| "otlp_proto".to_owned());
            let is_text = matches!(form.as_str(), "raw" | "text");
            let format = if is_text { "text" } else { "json" };
            dest.more.push(("format", toml_quote(format)));
            if form.starts_with("otlp") {
                ir.warnings.push(format!(
                    "OTel exporter '{id}' writes {form}; Hallow writes one JSON object for each log"
                ));
            }
            let _ = opts.text("protocol_version");
        }
        "elasticsearch" | "opensearch" => {
            dest.kind = "elastic_bulk";
            let first = opts.list("endpoints").first().cloned();
            let endpoint = first.or_else(|| opts.text_of(&["endpoint", "http.endpoint"]));
            let endpoint = endpoint.unwrap_or_else(|| "http://127.0.0.1:9200".to_owned());
            dest.endpoint = ensure_http_scheme(&endpoint, false);
            look_of_search(kind, opts, dest);
        }
        "prometheusremotewrite" => {
            dest.kind = "prom_remote_write";
            dest.endpoint = http("http://127.0.0.1:9090/api/v1/write", false);
        }
        "awss3" => {
            dest.kind = "object_storage";
            let Some(bucket) = opts.text("s3uploader.s3_bucket") else {
                ir.warnings.push(format!(
                    "OTel awss3 exporter '{id}' missing s3uploader.s3_bucket"
                ));
                return false;
            };
            let part = |name: &str, usual: &str| {
                let part = opts.text(&format!("s3uploader.{name}"));
                part.unwrap_or_else(|| usual.to_owned())
            };
            let days = "year=%Y/month=%m/day=%d/hour=%H/minute=%M";
            let folders = [
                part("s3_base_prefix", ""),
                part("s3_prefix", ""),
                part("s3_partition_format", days),
            ];
            let folders = folders.iter().flat_map(|folder| folder.split('/'));
            let folders: Vec<&str> = folders.filter(|folder| !folder.is_empty()).collect();
            let folders = with_times(&folders.join("/"));
            dest.endpoint = format!("s3://{bucket}/{folders}");
            let is_text = opts.text("marshaler").as_deref() == Some("body");
            let format = if is_text { "text" } else { "json" };
            dest.more.push(("format", toml_quote(format)));
            if !is_text {
                ir.warnings.push(format!(
                    "OTel exporter '{id}' writes files in the format of OTLP; Hallow writes one JSON object for each log"
                ));
            }
            let names = [("region", "region"), ("endpoint", "storage_endpoint")];
            for (theirs, ours) in names {
                let value = opts.text(&format!("s3uploader.{theirs}"));
                dest.more
                    .extend(value.map(|value| (ours, toml_quote(&value))));
            }
        }
        "syslog" => {
            dest.kind = "syslog";
            dest.endpoint = format!("{}:{}", text("endpoint", "127.0.0.1"), text("port", "514"));
            dest.syslog_protocol = text("network", "tcp");
        }
        "awscloudwatchlogs" => {
            dest.kind = "cloudwatch_logs";
            dest.index = text("log_group_name", "hallow");
            dest.topic = text("log_stream_name", "hallow");
            if opts.is_on("raw_log") {
                dest.more.push(("format", toml_quote("text")));
            } else {
                dest.more.push(("format", toml_quote("json")));
                dest.fields_at("attributes");
                dest.resource_at("resource");
                dest.set_names(&[
                    ("time", ""),
                    ("text", "body"),
                    ("service", ""),
                    ("severity", "severity_text"),
                    ("severity_number", "severity_number"),
                ]);
            }
            let region = opts
                .text("region")
                .map(|name| ("region", toml_quote(&name)));
            dest.more.extend(region);
        }
        _ => return false,
    }
    true
}
