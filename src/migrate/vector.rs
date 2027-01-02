//! Vector: sources, transforms and sinks in TOML, YAML or JSON.

use super::flows::{Graph, LogOrigin, Only, Origin};
use super::looks::{of_vector, template};
use super::tree::{Opts, Val};
use super::vrl::{Condition, Names, steps_of};
use super::{
    MigratedConfig, MigratedDest, MigratedFluent, MigratedHttp, MigratedKafka, MigratedNats,
    MigratedPromScrape, MigratedS3Sqs, MigratedStatsd, MigratedStep, MigratedSyslog,
    extract_env_var, files_rule, keep_share, normalize_compression, strip_scheme, toml_quote,
    toml_str_array,
};
use crate::sources::tail::glob_matches;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Settings that Hallow does by itself or that do not change what arrives.
const NO_WORDS: [&str; 25] = [
    "type",
    "inputs",
    "buffer.max_events",
    "buffer.max_size",
    "buffer.type",
    "connection_limit",
    "dangerously_allow_unconfined_template_resolution",
    "data_dir",
    "fingerprint",
    "glob_minimum_cooldown_ms",
    "healthcheck",
    "healthcheck_uri",
    "keepalive",
    "log_namespace",
    "max_line_bytes",
    "max_length",
    "max_read_bytes",
    "receive_buffer_bytes",
    "request.concurrency",
    "request.adaptive_concurrency",
    "request.retry_initial_backoff_secs",
    "request.retry_jitter_mode",
    "request.retry_max_duration_secs",
    "rotate_wait_secs",
    "shutdown_timeout_secs",
];

pub(super) fn migrate(root: &Val, ir: &mut MigratedConfig) -> Result<(), String> {
    if root.as_map().is_none() {
        return Err("Vector settings must be a table".to_owned());
    }
    let part = |name: &str| root.get(name).and_then(Val::as_map).unwrap_or_default();
    let (sources, transforms, sinks) = (part("sources"), part("transforms"), part("sinks"));
    if sources.is_empty() && transforms.is_empty() && sinks.is_empty() {
        return Err("no sources, transforms or sinks found in the Vector settings".to_owned());
    }
    for name in ["enrichment_tables", "secret"] {
        if root.get(name).is_some() {
            ir.warnings.push(format!(
                "vector '{name}' are not taken over; see [lookups] and [secrets]"
            ));
        }
    }
    let mut graph = Graph::default();
    let mut names: BTreeMap<String, Names> = BTreeMap::new();
    for (id, val) in sources {
        let opts = Opts::new(val);
        if let Some(is_json) = source(id, &opts, &mut graph, ir) {
            let mut known = of_vector(&opts.text("type").unwrap_or_default());
            if is_json {
                known.read_text(false);
            }
            names.insert(id.clone(), known);
        }
    }

    let mut inputs: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for (id, val) in transforms.iter().chain(sinks) {
        inputs.insert(id, val.get_str_list("inputs"));
    }
    if inputs.values().all(Vec::is_empty) {
        // Only a piece of a file: all of it one after the other.
        let mut last: Vec<String> = sources.iter().map(|(id, _)| format!("{id}*")).collect();
        for (id, _) in transforms {
            let before = std::mem::replace(&mut last, vec![id.clone()]);
            inputs.insert(id, before);
        }
        for (id, _) in sinks {
            inputs.insert(id, last.clone());
        }
    }

    // Each step after those it gets logs from, because names change on the way.
    let mut left: Vec<&(String, Val)> = transforms.iter().collect();
    while !left.is_empty() {
        let waiting: BTreeSet<&str> = left.iter().map(|(id, _)| id.as_str()).collect();
        let needs = |input: &str| waiting.contains(input.split('.').next().unwrap_or(input));
        let is_ready = |id: &str| !inputs[id].iter().any(|input| needs(input));
        // (settings in a circle do not start in Vector either)
        let next = left.iter().position(|(id, _)| is_ready(id)).unwrap_or(0);
        let (id, val) = left.remove(next);
        let from = inputs.get(id.as_str()).map_or(&[][..], Vec::as_slice);
        let mut now = names_from(from, &names);
        transform(id, &Opts::new(val), from, &mut now, &mut graph, ir);
        names.insert(id.clone(), now);
    }
    for (id, val) in sinks {
        let known = (ir.destinations.len(), ir.mapped_destinations);
        let of_logs = names_from(&inputs[id.as_str()], &names);
        sink(id, &Opts::new(val), &of_logs, ir);
        if ir.mapped_destinations > known.1
            && let Some(dest) = ir.destinations.get(known.0)
        {
            graph.destination(&dest.name, &inputs[id.as_str()]);
        }
    }
    graph.into_flows(ir).write(ir);
    Ok(())
}

/// What the fields of the logs from these inputs are called.
fn names_from(inputs: &[String], names: &BTreeMap<String, Names>) -> Names {
    let is_one = |id: &str| {
        let mut inputs = inputs.iter();
        inputs.any(|input| {
            let of = input.split('.').next().unwrap_or(input);
            input == id || of == id || (input.contains('*') && glob_matches(input, id))
        })
    };
    let mut all = Names::default();
    for (_, one) in names.iter().filter(|(id, _)| is_one(id)) {
        all.join(one);
    }
    all
}

/// A file of a folder with one file for each source, transform and sink.
pub(super) fn in_its_place(path: &Path, val: Val) -> Val {
    let folder = path.parent().and_then(Path::file_name);
    let folder = folder.and_then(|name| name.to_str()).unwrap_or_default();
    let name = path.file_stem().and_then(|name| name.to_str());
    match name {
        Some(name) if matches!(folder, "sources" | "transforms" | "sinks") => {
            let one = Val::Map(vec![(name.to_owned(), val)]);
            Val::Map(vec![(folder.to_owned(), one)])
        }
        _ => val,
    }
}

fn tell_unread(what: &str, id: &str, opts: &Opts<'_>, ir: &mut MigratedConfig) {
    let codec = opts.text("framing.method").unwrap_or_default();
    let _ = opts.get("framing");
    if !matches!(codec.as_str(), "" | "bytes" | "newline_delimited") {
        ir.warnings.push(format!(
            "vector {what} '{id}': '{codec}' says where a log ends there; in Hallow a log ends with its line"
        ));
    }
    let mut unread = opts.unread(&NO_WORDS);
    unread.retain(|path| !opts.is_off(path));
    if !unread.is_empty() {
        ir.warnings.push(format!(
            "vector {what} '{id}': not taken over: {}",
            unread.join(", ")
        ));
    }
}

/// The programs that `remap` has in files of their own.
pub(super) fn programs(files: &[(PathBuf, String)]) -> Vec<(PathBuf, String)> {
    let mut found: Vec<(PathBuf, String)> = Vec::new();
    for (path, text) in files {
        let Ok(val) = Val::of_file(path, text) else {
            continue;
        };
        let val = in_its_place(path, val);
        let steps = val.get("transforms").and_then(Val::as_map);
        for (_, step) in steps.unwrap_or_default() {
            let Some(name) = step.get_str("file") else {
                continue;
            };
            let folder = path.parent().unwrap_or(path);
            let places = [PathBuf::from(&name), folder.join(&name)];
            let read = |place: PathBuf| Some((std::fs::read_to_string(&place).ok()?, place));
            if let Some((text, place)) = places.into_iter().find_map(read)
                && !found.iter().any(|(known, _)| *known == place)
            {
                found.push((place, text));
            }
        }
    }
    found
}

/// The files of Vector's patterns, without those of `exclude`.
fn files(id: &str, include: Vec<String>, exclude: &[String], ir: &mut MigratedConfig) -> LogOrigin {
    let origin = LogOrigin {
        is_part: !exclude.is_empty(),
        ..LogOrigin::new(id, "files", Only::Rule(files_rule(&include, exclude)))
    };
    ir.add_files(include);
    origin
}

/// Gives whether its logs have the fields of their text already, or nothing if there is no such
/// source.
#[allow(clippy::too_many_lines)]
fn source(id: &str, opts: &Opts<'_>, graph: &mut Graph, ir: &mut MigratedConfig) -> Option<bool> {
    let kind = opts.text("type").unwrap_or_default().to_ascii_lowercase();
    let address = |default: &str| opts.text("address").unwrap_or_else(|| default.to_owned());
    let mode = opts.text("mode").unwrap_or_default().to_ascii_lowercase();
    let logs = |name: &'static str| vec![Origin::Logs(LogOrigin::new(id, name, Only::Nothing))];
    let mut origins = match kind.as_str() {
        "syslog" | "socket" if !mode.starts_with("unix") => {
            let is_tcp = mode == "tcp";
            let addr = address(if is_tcp {
                "0.0.0.0:6514"
            } else {
                "0.0.0.0:5140"
            });
            let slot = ir.syslog.get_or_insert_with(MigratedSyslog::default);
            let place = if is_tcp {
                &mut slot.tcp_addr
            } else {
                &mut slot.udp_addr
            };
            let taken = !place.is_empty() && *place != addr;
            if place.is_empty() {
                place.clone_from(&addr);
            }
            if slot.default_service.is_empty() {
                "syslog".clone_into(&mut slot.default_service);
            }
            if taken {
                ir.warnings.push(format!(
                    "vector source '{id}': Hallow listens for syslog on one UDP and one TCP address, so {addr} is missing"
                ));
            }
            if kind == "socket" {
                ir.warnings.push(format!(
                    "vector source '{id}' is a socket for lines; the syslog source reads it and takes lines that are not syslog as they are"
                ));
            }
            logs("syslog")
        }
        "syslog" | "socket" => {
            let mode = if mode == "unix_datagram" {
                "dgram"
            } else {
                "stream"
            };
            let path = opts.text("path").unwrap_or_default();
            ir.section(
                "sources.unix_socket",
                vec![
                    ("enabled", "true".to_owned()),
                    ("path", toml_quote(&path)),
                    ("mode", toml_quote(mode)),
                ],
            );
            logs("unix_socket")
        }
        "splunk_hec"
        | "http_server"
        | "http"
        | "datadog_agent"
        | "datadog_logs"
        | "prometheus_remote_write" => {
            let addr = address("0.0.0.0:8088");
            http_intake(id, &addr, ir);
            match kind.as_str() {
                "splunk_hec" => {
                    let tokens = opts.list("valid_tokens");
                    if let Some(token) = opts.text("token").or_else(|| tokens.first().cloned()) {
                        if let Some(name) = extract_env_var(&token) {
                            if let Some(slot) = ir.http.as_mut() {
                                slot.splunk_hec_token_env = name;
                            }
                        } else {
                            ir.warnings.push(format!(
                                "vector source '{id}' has literal Splunk HEC token; configure sources.http.splunk_hec_token_env"
                            ));
                        }
                    }
                    logs("splunk_hec")
                }
                "datadog_agent" | "datadog_logs" => {
                    let key = opts.text("api_key").and_then(|key| extract_env_var(&key));
                    if let (Some(name), Some(slot)) = (key, ir.http.as_mut()) {
                        slot.datadog_api_key_env = name;
                    }
                    if opts.is_on("multiple_outputs") {
                        graph.source(&format!("{id}.logs"), logs("datadog_logs"));
                        graph.source(&format!("{id}.metrics"), vec![Origin::Metrics]);
                        Vec::new()
                    } else {
                        let mut all = logs("datadog_logs");
                        all.push(Origin::Metrics);
                        all
                    }
                }
                "prometheus_remote_write" => vec![Origin::Metrics],
                _ => {
                    ir.warnings.push(format!(
                        "vector source '{id}': senders must use the path /ingest/NAME in Hallow"
                    ));
                    logs("webhook")
                }
            }
        }
        "kafka" => kafka_source(id, opts, ir),
        "file" => {
            if opts.get("multiline").is_some() {
                ir.files.get_or_insert_default().multiline = true;
                ir.warnings.push(format!(
                    "vector source '{id}': Hallow finds by itself which lines belong together, such as a stack trace; the patterns of multiline are not taken over"
                ));
            }
            if opts.text("read_from").as_deref() == Some("end") {
                ir.files.get_or_insert_default().from_end = true;
            }
            let include = opts.list("include");
            if include.is_empty() {
                ir.warnings.push(format!(
                    "vector file source '{id}' has empty include list; sources.files left disabled"
                ));
            }
            let exclude = opts.list("exclude");
            vec![Origin::Logs(files(id, include, &exclude, ir))]
        }
        "kubernetes_logs" => {
            let exclude = opts.list("exclude_paths_glob_patterns");
            let include = vec!["/var/log/pods/*/*/*.log".to_owned()];
            ir.warnings.push(format!(
                "vector source '{id}': logs have the names of their pod, namespace, container and node; labels, images and addresses need the step enrich_k8s"
            ));
            vec![Origin::Logs(files(id, include, &exclude, ir))]
        }
        "docker_logs" => {
            let include = vec!["/var/lib/docker/containers/*/*-json.log".to_owned()];
            ir.warnings.push(format!(
                "vector source '{id}': Hallow reads the log files of Docker, so logs do not have the name of the container"
            ));
            vec![Origin::Logs(files(id, include, &[], ir))]
        }
        "journald" => {
            let units = opts.list("include_units");
            let without = opts.list("exclude_units");
            let mut settings = vec![("enabled", "true".to_owned())];
            for (name, units) in [("units", units), ("exclude_units", without)] {
                if !units.is_empty() {
                    settings.push((name, toml_str_array(&units)));
                }
            }
            ir.section("sources.journald", settings);
            logs("journald")
        }
        "statsd" => {
            let addr = address("0.0.0.0:8125");
            let slot = ir.statsd.get_or_insert_with(MigratedStatsd::default);
            if mode == "tcp" {
                slot.tcp_addr = addr;
            } else {
                slot.udp_addr = addr;
            }
            vec![Origin::Metrics]
        }
        "opentelemetry" => {
            ir.ingress_notes.push(format!(
                "Migrated from Vector source '{id}' (Hallow ingests OTLP natively on [ingress])."
            ));
            if let Some(addr) = opts.text("grpc.address") {
                ir.set_ingress_grpc(&addr);
            }
            if let Some(addr) = opts.text("http.address") {
                ir.set_ingress_http(&addr);
            }
            graph.source(&format!("{id}.logs"), logs("otlp"));
            graph.source(&format!("{id}.metrics"), vec![Origin::Metrics]);
            graph.source(&format!("{id}.traces"), vec![Origin::Traces]);
            Vec::new()
        }
        "fluent" => {
            let addr = address("0.0.0.0:24224");
            ir.fluent = Some(MigratedFluent { addr });
            logs("fluent")
        }
        "logstash" => {
            let addr = address("0.0.0.0:5044");
            let settings = vec![("enabled", "true".to_owned()), ("addr", toml_quote(&addr))];
            ir.section("sources.beats", settings);
            logs("beats")
        }
        "nats" => nats_source(id, opts, ir),
        "aws_s3" => {
            let url = opts.text("sqs.queue_url").unwrap_or_default();
            ir.s3_sqs = Some(MigratedS3Sqs {
                enabled: !url.is_empty(),
                sqs_queue_url: url,
                region: opts.text("region").unwrap_or_default(),
            });
            logs("s3_sqs")
        }
        "gcp_pubsub" => {
            let project = opts.text("project").unwrap_or_default();
            let name = opts.text("subscription").unwrap_or_default();
            let name = format!("projects/{project}/subscriptions/{name}");
            let mut settings = vec![
                ("enabled", "true".to_owned()),
                ("subscription", toml_quote(&name)),
            ];
            if let Some(path) = opts.text("credentials_path") {
                settings.push(("service_account_json_path", toml_quote(&path)));
            }
            ir.section("sources.pubsub", settings);
            logs("pubsub")
        }
        "prometheus_scrape" => {
            let every = opts.text("scrape_interval_secs");
            let every = every
                .and_then(|secs| secs.parse::<u64>().ok())
                .unwrap_or(15);
            let slot = ir
                .prometheus_scrape
                .get_or_insert_with(MigratedPromScrape::default);
            slot.enabled = true;
            slot.scrape_interval_ms = every * 1000;
            let targets = opts.list("endpoints").into_iter();
            slot.targets.extend(targets.map(|url| (url, id.to_owned())));
            vec![Origin::Metrics]
        }
        "host_metrics" => {
            ir.section("sources.host_metrics", vec![("enabled", "true".to_owned())]);
            vec![Origin::Metrics]
        }
        "internal_metrics" | "internal_logs" => {
            ir.warnings.push(format!(
                "vector source '{id}' (type='{kind}') is about Vector itself; Hallow has its own numbers at /metrics"
            ));
            return None;
        }
        other => {
            ir.warnings.push(format!(
                "vector source '{id}' (type='{other}') has no automatic mapping; configure manually"
            ));
            return None;
        }
    };
    ir.mapped_sources += 1;
    let codec = opts.text("decoding.codec").unwrap_or_default();
    let is_json = codec == "json";
    if !matches!(codec.as_str(), "" | "json" | "bytes") {
        ir.warnings.push(format!(
            "vector source '{id}' reads its logs as {codec}; Hallow takes the text, so add a step that reads it"
        ));
    }
    if is_json {
        // The fields are there before the first step.
        let name = format!("{id} (decoding)");
        graph.source(&name, std::mem::take(&mut origins));
        graph.step(id, &[name], vec![MigratedStep::json_log(false)]);
    } else if !origins.is_empty() {
        graph.source(id, origins);
    }
    tell_unread("source", id, opts, ir);
    Some(is_json)
}

/// One address takes what is sent over HTTP.
fn http_intake(id: &str, addr: &str, ir: &mut MigratedConfig) {
    let slot = ir.http.get_or_insert_with(MigratedHttp::default);
    if slot.addr.is_empty() {
        addr.clone_into(&mut slot.addr);
    } else if slot.addr != addr {
        let known = slot.addr.clone();
        ir.warnings.push(format!(
            "vector source '{id}': Hallow takes all of this on {known}, so nothing listens on {addr}"
        ));
    }
}

fn kafka_source(id: &str, opts: &Opts<'_>, ir: &mut MigratedConfig) -> Vec<Origin> {
    let brokers = opts.list("bootstrap_servers");
    let topics = opts.list("topics");
    if brokers.is_empty() || topics.is_empty() {
        ir.warnings.push(format!(
            "vector kafka source '{id}' missing bootstrap_servers or topics; disabled until populated"
        ));
    }
    let start = match opts.text("auto_offset_reset").as_deref() {
        Some("smallest" | "earliest" | "beginning") => "earliest",
        _ => "latest",
    };
    let mut more = Vec::new();
    if let Some(name) = opts.text("sasl.username") {
        let mechanism = opts
            .text("sasl.mechanism")
            .unwrap_or_else(|| "PLAIN".to_owned());
        more.push(("sasl_mechanism", toml_quote(&mechanism)));
        more.push(("sasl_username", toml_quote(&name)));
        let password = opts.text("sasl.password").unwrap_or_default();
        if let Some(name) = extract_env_var(&password) {
            more.push(("sasl_password_env", toml_quote(&name)));
        } else {
            ir.warnings.push(format!(
                "vector kafka source '{id}' has a literal password; put it in a variable and set sources.kafka.sasl_password_env"
            ));
        }
    }
    if opts.is_on("tls.enabled") {
        more.push(("tls_enabled", "true".to_owned()));
        let ca = opts.text("tls.ca_file").unwrap_or_default();
        if !ca.is_empty() {
            more.push(("tls", format!("{{ ca_path = {} }}", toml_quote(&ca))));
        }
    }
    let _ = opts.is_on("sasl.enabled");
    ir.add_kafka(
        id,
        MigratedKafka {
            enabled: !brokers.is_empty() && !topics.is_empty(),
            brokers,
            topics: topics.clone(),
            consumer_group: opts
                .text("group_id")
                .unwrap_or_else(|| "hallow-consumer".to_owned()),
            start_offset: start.to_owned(),
            more,
        },
    );
    let only = if topics.is_empty() {
        Only::Nothing
    } else {
        Only::Values("kafka.topic", topics)
    };
    vec![Origin::Logs(LogOrigin::new(id, "kafka", only))]
}

fn nats_source(id: &str, opts: &Opts<'_>, ir: &mut MigratedConfig) -> Vec<Origin> {
    let addr = opts.text_of(&["url", "addr"]);
    let addr = addr.unwrap_or_else(|| "127.0.0.1:4222".to_owned());
    let addr = strip_scheme(&addr).to_owned();
    let mut subjects = opts.list("subjects");
    subjects.extend(opts.text("subject"));
    if subjects.is_empty() {
        ir.warnings.push(format!(
            "vector nats source '{id}' missing subject; sources.nats left disabled"
        ));
    }
    let slot = ir.nats.get_or_insert_with(MigratedNats::default);
    if slot.addr.is_empty() {
        slot.addr = addr;
    } else if slot.addr != addr {
        let known = slot.addr.clone();
        ir.warnings.push(format!(
            "vector source '{id}': Hallow reads from one NATS server ({known}), so {addr} is missing"
        ));
        return Vec::new();
    }
    for subject in &subjects {
        if !slot.subjects.contains(subject) {
            slot.subjects.push(subject.clone());
        }
    }
    slot.enabled = !slot.subjects.is_empty();
    let has_wildcard = subjects.iter().any(|subject| subject.contains(['*', '>']));
    let only = if subjects.is_empty() {
        Only::Nothing
    } else if has_wildcard {
        let each = subjects.iter().map(|subject| {
            let words = subject.split('.').map(|word| match word {
                "*" => "[^.]+".to_owned(),
                ">" => ".+".to_owned(),
                word => super::escape_regex_literal(word),
            });
            words.collect::<Vec<_>>().join("\\.")
        });
        let pattern = format!("^({})$", each.collect::<Vec<_>>().join("|"));
        Only::Rule(format!("nats.subject ~= {}", toml_quote(&pattern)))
    } else {
        Only::Values("nats.subject", subjects)
    };
    vec![Origin::Logs(LogOrigin::new(id, "nats", only))]
}

/// The program of a condition, which is a text or a table.
fn condition_of(val: &Val, names: &Names) -> (String, Condition) {
    let program = val.text().or_else(|| {
        let kind = val.get_str("type").unwrap_or_else(|| "vrl".to_owned());
        (kind == "vrl").then(|| val.get_str("source"))?
    });
    let Some(program) = program else {
        return ("this condition".to_owned(), Condition::default());
    };
    let condition = Condition::of(&program, names);
    (program, condition)
}

/// The steps of a `remap`.
fn program(
    id: &str,
    opts: &Opts<'_>,
    names: &mut Names,
    ir: &mut MigratedConfig,
) -> Vec<MigratedStep> {
    let file = opts.text("file");
    let source = opts.text("source").or_else(|| ir.program(file.as_deref()?));
    if source.is_none() {
        ir.warnings.push(format!(
            "vector remap transform '{id}': its program {} was not read, so its logs pass unchanged; put it into 'source'",
            file.unwrap_or_default()
        ));
    }
    let source = source.unwrap_or_default();
    if source.contains("!(") {
        ir.warn_once("where a function with ! fails, vector stops the program for that log; Hallow goes on with the next step");
    }
    let (known, unknown) = steps_of(&source, names);
    if !unknown.is_empty() {
        let first: String = unknown[0].chars().take(80).collect();
        ir.warnings.push(format!(
            "vector remap transform '{id}' contains {} VRL statement(s) requiring manual Hallow-QL review, the first is: {}",
            unknown.len(),
            first.replace('\n', " ")
        ));
    }
    known
}

fn transform(
    id: &str,
    opts: &Opts<'_>,
    inputs: &[String],
    names: &mut Names,
    graph: &mut Graph,
    ir: &mut MigratedConfig,
) {
    let kind = opts.text("type").unwrap_or_default().to_ascii_lowercase();
    let mut steps = Vec::new();
    match kind.as_str() {
        "remap" => {
            steps = program(id, opts, names, ir);
        }
        "filter" => {
            let condition = opts.get("condition").map(|val| condition_of(val, names));
            let (program, condition) =
                condition.unwrap_or_else(|| ("(none)".to_owned(), Condition::default()));
            if let Some(known) = condition.into_step() {
                steps.push(known);
            } else {
                ir.warnings.push(format!(
                    "vector filter transform '{id}' condition '{}' needs manual Hallow-QL translation; until then all logs pass",
                    program.trim()
                ));
            }
        }
        "route" | "exclusive_route" => {
            route(id, opts, inputs, names, graph, ir);
            ir.mapped_transforms += 1;
            tell_unread("transform", id, opts, ir);
            return;
        }
        "sample" => {
            let rate = opts.text("rate").and_then(|rate| rate.parse::<u32>().ok());
            let ratio = opts
                .text("ratio")
                .and_then(|ratio| ratio.parse::<f64>().ok());
            let key = opts
                .text("key_field")
                .map(|key| names.of(key.trim_start_matches('.')));
            let key_field = key.unwrap_or_default();
            steps.push(match (rate, ratio) {
                (None, Some(ratio)) => {
                    keep_share(ratio, key_field, &format!("vector transform '{id}'"), ir)
                }
                (rate, _) => MigratedStep::Sample {
                    rate: rate.unwrap_or(10).max(1),
                    key_field,
                },
            });
        }
        "dedupe" => {
            let fields = opts.list("fields.match");
            let field = fields.iter().find(|name| !name.contains("timestamp"));
            let field = field.map_or("message", |name| name.trim_start_matches('.'));
            let field = names.of(field);
            ir.warnings.push(format!(
                "vector dedupe transform '{id}' compares the last events; Hallow drops logs with the same '{field}' for one minute"
            ));
            steps.push(MigratedStep::Suppress {
                key_field: field,
                window_ms: 60_000,
                max_keys: None,
            });
        }
        "reduce" => {
            if let Some(key) = opts.list("group_by").first() {
                let key = names.of(key.trim_start_matches('.'));
                ir.warnings.push(format!(
                    "vector reduce transform '{id}' mapped to correlate(key_field='{key}'); verify merge/end rules"
                ));
                steps.push(MigratedStep::Correlate { key_field: key });
            } else {
                ir.warnings.push(format!(
                    "vector reduce transform '{id}' missing group_by; review manually as a Hallow correlate/window_aggregate step"
                ));
            }
        }
        "log_to_metric" => {
            let metrics = opts.seq("metrics").iter();
            let steps = metrics.filter_map(|one| metric_of_logs(id, &Opts::new(one), names, ir));
            let steps = steps.collect();
            graph.metrics_of_logs(id, inputs, steps);
            ir.mapped_transforms += 1;
            return;
        }
        other => {
            ir.warnings.push(format!(
                "vector transform '{id}' (type='{other}') has no automatic mapping, logs pass it unchanged; review manually"
            ));
            graph.step(id, inputs, Vec::new());
            return;
        }
    }
    ir.mapped_transforms += 1;
    graph.step(id, inputs, steps);
    tell_unread("transform", id, opts, ir);
}

/// `route` sends a log to each output whose condition is true, `exclusive_route` to the first.
fn route(
    id: &str,
    opts: &Opts<'_>,
    inputs: &[String],
    names: &Names,
    graph: &mut Graph,
    ir: &mut MigratedConfig,
) {
    let is_first_only = opts.get("routes").is_some();
    let routes: Vec<(String, &Val)> = if is_first_only {
        let each = opts.seq("routes").iter();
        each.filter_map(|route| Some((route.get_str("name")?, route.get("condition")?)))
            .collect()
    } else {
        let each = opts.map("route").iter();
        each.map(|(name, val)| (name.clone(), val)).collect()
    };
    let mut none_before = Condition::always();
    let mut is_known = true;
    for (name, val) in routes {
        let (program, condition) = condition_of(val, names);
        if !condition.is_known() {
            ir.warnings.push(format!(
                "vector route '{id}.{name}' condition '{}' needs manual Hallow-QL translation; until then it gets no logs",
                program.trim()
            ));
            is_known = false;
            graph.step(
                &format!("{id}.{name}"),
                inputs,
                vec![MigratedStep::DropEvent],
            );
            continue;
        }
        let mine = if is_first_only {
            none_before.clone().and(condition.clone())
        } else {
            condition.clone()
        };
        let steps = mine.into_step().into_iter().collect();
        graph.step(&format!("{id}.{name}"), inputs, steps);
        none_before = none_before.and(condition.not());
    }
    let rest = none_before.into_step().into_iter().collect();
    if !is_known {
        ir.warnings.push(format!(
            "vector route '{id}._unmatched' also gets the logs of the conditions that need a translation"
        ));
    }
    graph.step(&format!("{id}._unmatched"), inputs, rest);
    let _ = opts.get("reroute_unmatched");
}

fn metric_of_logs(
    id: &str,
    metric: &Opts<'_>,
    names: &Names,
    ir: &mut MigratedConfig,
) -> Option<MigratedStep> {
    let kind = metric.text("type").unwrap_or_default();
    let field = metric.text("field").unwrap_or_default();
    let field = names.of(field.trim_start_matches('.'));
    let kind = match kind.as_str() {
        "counter" if metric.is_on("increment_by_value") => "sum",
        "counter" => "counter",
        "histogram" => "histogram",
        other => {
            ir.warnings.push(format!(
                "vector log_to_metric '{id}': a {other} of '{field}' has no match in Hallow"
            ));
            return None;
        }
    };
    let name = metric.text("name").unwrap_or_else(|| field.clone());
    let name = match metric.text("namespace") {
        Some(namespace) => format!("{namespace}_{name}"),
        None => name,
    };
    // (`service = "{{ service }}"`)
    let tags = metric.map("tags").iter().filter_map(|(_, value)| {
        let field = value.text()?;
        let field = field.strip_prefix("{{")?.strip_suffix("}}")?.trim();
        Some(names.of(field.trim_start_matches('.')))
    });
    Some(MigratedStep::AggregateMetric {
        metric_name: name,
        kind,
        value_field: if kind == "counter" {
            String::new()
        } else {
            field
        },
        group_by: tags.collect(),
    })
}

/// `theirs` with its dates and fields, or its start if Hallow does not know what they are.
fn filled(id: &str, theirs: &str, names: &Names, ir: &mut MigratedConfig) -> String {
    template(theirs, |field| names.of(field)).unwrap_or_else(|| {
        let fixed = theirs.split(['%', '{']).next().unwrap_or_default();
        let fixed = fixed.trim_end_matches(['-', '.', '_', '/']).to_owned();
        ir.warnings.push(format!(
            "vector sink '{id}': '{theirs}' has a part that Hallow does not know, so it is '{fixed}' now"
        ));
        fixed
    })
}

fn sink(id: &str, opts: &Opts<'_>, names: &Names, ir: &mut MigratedConfig) {
    let kind = opts.text("type").unwrap_or_default().to_ascii_lowercase();
    if matches!(kind.as_str(), "console" | "blackhole") {
        ir.warnings.push(format!(
            "vector sink '{id}' (type='{kind}') is left out; Hallow shows live logs on the page Logs"
        ));
        return;
    }
    let mut dest = MigratedDest {
        name: ir.unique_dest_name(id),
        ..MigratedDest::default()
    };
    if let Some(name) = opts.text("compression") {
        dest.compression = normalize_compression(&name);
    }
    let is_on_disk = |val: &Val| {
        let kind = val.get_str("type").unwrap_or_default();
        kind.starts_with("disk")
    };
    let buffer = opts.get("buffer");
    if buffer.is_some_and(|val| {
        is_on_disk(val) || val.as_seq().is_some_and(|all| all.iter().any(is_on_disk))
    }) {
        let bytes = buffer.and_then(|val| val.get_str("max_size"));
        dest.keep_on_disk(bytes.and_then(|bytes| bytes.parse().ok()));
    }
    if buffer.and_then(|val| val.get_str("when_full")).as_deref() == Some("drop_newest") {
        dest.more.push(("on_backpressure", toml_quote("drop")));
    }
    if !sink_kind(id, &kind, opts, names, &mut dest, ir) {
        ir.warnings.push(format!(
            "vector sink '{id}' (type='{kind}') has no automatic mapping; configure manually"
        ));
        return;
    }
    look(id, opts, names, &mut dest, ir);
    sign_in(id, opts, &mut dest, ir);
    for (name, value) in opts.map("request.headers") {
        if let Some(value) = value.text() {
            dest.set_header(name, &value, id, ir);
        }
    }
    for (theirs, ours, each) in [
        ("batch.max_bytes", "batch_max_bytes", 1.0),
        ("batch.max_events", "batch_max_rows", 1.0),
        ("batch.timeout_secs", "batch_max_wait_ms", 1000.0),
        ("request.timeout_secs", "timeout_ms", 1000.0),
    ] {
        let number = opts.text(theirs).and_then(|text| text.parse::<f64>().ok());
        if let Some(number) = number.filter(|number| (0.001..1e12).contains(number)) {
            dest.more.push((ours, format!("{:.0}", number * each)));
        }
    }
    let codec = opts.text("encoding.codec").unwrap_or_default();
    if !matches!(codec.as_str(), "" | "json" | "text" | "raw_message") {
        ir.warnings.push(format!(
            "vector sink '{id}' writes {codec}; Hallow has another form there"
        ));
    }
    ir.destinations.push(dest);
    ir.mapped_destinations += 1;
    tell_unread("sink", id, opts, ir);
}

/// The names of what is in a log there.
fn look(
    id: &str,
    opts: &Opts<'_>,
    names: &Names,
    dest: &mut MigratedDest,
    ir: &mut MigratedConfig,
) {
    let codec = opts.text("encoding.codec").unwrap_or_default();
    let is_json = !matches!(codec.as_str(), "text" | "raw_message");
    let is_stream = opts.text("mode").as_deref() == Some("data_stream");
    let mut time = match dest.kind {
        "elastic_bulk" if is_stream => "@timestamp",
        // (they have another place for it)
        "splunk_hec" | "loki" | "cloudwatch_logs" => "",
        _ if names.has_no_time => "",
        _ => "timestamp",
    };
    let is_line = matches!(dest.kind, "splunk_hec" | "loki" | "cloudwatch_logs");
    let is_message = matches!(
        dest.kind,
        "kafka" | "nats" | "redis" | "sqs" | "firehose" | "kinesis" | "object_storage"
    );
    let is_object = matches!(dest.kind, "elastic_bulk" | "webhook" | "clickhouse");
    if dest.kind == "webhook" && !is_json {
        ir.warnings.push(format!(
            "vector sink '{id}' sends only the text; Hallow sends a list of JSON objects"
        ));
    }
    if is_line && is_json {
        dest.more.push(("format", toml_quote("json")));
    }
    let is_datadog = dest.kind == "datadog_logs";
    if !(is_datadog || is_object || (is_line || is_message) && is_json) {
        return;
    }
    let mut names = names.clone();
    let mut without = opts.list("encoding.except_fields");
    if opts.is_on("remove_label_fields") {
        without.extend(opts.map("labels").iter().filter_map(|(_, value)| {
            let value = value.text()?;
            let field = value.strip_prefix("{{")?.strip_suffix("}}")?.trim();
            Some(field.to_owned())
        }));
    }
    for field in &without {
        let field = field.trim_start_matches('.');
        if field == "timestamp" {
            time = "";
        }
        for ours in names.all_of(field) {
            names.set(&ours, "");
        }
    }
    if is_datadog {
        // (Datadog has a place of its own for the host)
        for (_, theirs) in &mut names.fields {
            if matches!(theirs.as_str(), "host" | "hostname") {
                theirs.clear();
            }
        }
        dest.keep_names_of_fields(&names);
        return;
    }
    if names.is_nested {
        dest.fields_at("attributes");
    } else if !is_line {
        dest.fields_at(".");
    }
    dest.keep_names(&names, time);
    if !time.is_empty() {
        let form = match opts.text("encoding.timestamp_format").as_deref() {
            Some("unix" | "unix_float") => "seconds",
            Some("unix_ms") => "milliseconds",
            None | Some("rfc3339") => "",
            Some(form) => {
                ir.warnings.push(format!(
                    "vector sink '{id}' writes times as {form}; Hallow writes them like 2026-12-01T08:00:00Z"
                ));
                ""
            }
        };
        if !form.is_empty() {
            dest.more.push(("time_format", toml_quote(form)));
        }
    }
    ir.warn_once("vector gives each log a field source_type; Hallow does not send one, and in rules it is hallow.source");
    if names.fields.iter().any(|(_, theirs)| theirs == "facility") {
        ir.warn_once("the facility and the severity of syslog have other values in Hallow: a facility is a number (auth is 4), and a severity is ERROR and not err");
        ir.warn_once("vector sends the host of a log from syslog twice, as host and as hostname; Hallow sends host");
    }
}

/// Passwords, tokens and certificates.
fn sign_in(id: &str, opts: &Opts<'_>, dest: &mut MigratedDest, ir: &mut MigratedConfig) {
    let strategy = opts.text("auth.strategy");
    if strategy.as_deref() == Some("aws") {
        if dest.kind == "elastic_bulk" {
            dest.sign_for_aws(opts.text_of(&["aws.region", "auth.region"]));
        } else if matches!(dest.kind, "webhook" | "prom_remote_write" | "loki") {
            ir.warnings.push(format!(
                "vector sink '{id}' signs its requests with AWS keys; Hallow does not for a destination of this kind"
            ));
        }
    }
    dest.more.extend(
        opts.text("auth.assume_role")
            .map(|role| ("aws_role_arn", toml_quote(&role))),
    );
    if let Some(key) = opts.text("auth.access_key_id") {
        dest.username = key;
        let secret = opts.text("auth.secret_access_key").unwrap_or_default();
        dest.set_password(&secret, id, ir);
    }
    if let Some(user) = opts.text_of(&["auth.user", "sasl.username"]) {
        dest.username = user;
    }
    if let Some(password) = opts.text_of(&["auth.password", "sasl.password"]) {
        dest.set_password(&password, id, ir);
    }
    if let Some(token) = opts.text("auth.token") {
        dest.set_token(&token, id, ir);
    }
    if opts.is_on("sasl.enabled")
        && let Some(mechanism) = opts.text("sasl.mechanism")
    {
        dest.more.push(("sasl_mechanism", toml_quote(&mechanism)));
    }
    let is_on = opts.is_on("tls.enabled");
    for (theirs, ours) in [
        ("tls.ca_file", "ca_path"),
        ("tls.crt_file", "cert_path"),
        ("tls.key_file", "key_path"),
    ] {
        dest.tls.extend(opts.text(theirs).map(|path| (ours, path)));
    }
    if is_on || (dest.kind == "kafka" && !dest.tls.is_empty()) {
        dest.more.push(("tls_enabled", "true".to_owned()));
    }
    for name in ["tls.verify_certificate", "tls.verify_hostname"] {
        if opts.text(name).as_deref() == Some("false") {
            ir.warnings.push(format!(
                "vector sink '{id}' does not check certificates; Hallow always does, so give it the certificate in tls.ca_path"
            ));
        }
    }
}

/// Whether Hallow has this kind of destination.
#[allow(clippy::too_many_lines)]
fn sink_kind(
    id: &str,
    kind: &str,
    opts: &Opts<'_>,
    names: &Names,
    dest: &mut MigratedDest,
    ir: &mut MigratedConfig,
) -> bool {
    let text = |name: &str, default: &str| opts.text(name).unwrap_or_else(|| default.to_owned());
    // (with dates and fields in it)
    let filled_in = |name: &str, default: &str, ir: &mut MigratedConfig| {
        filled(id, &text(name, default), names, ir)
    };
    let codec = opts.text("encoding.codec");
    let set_format = |dest: &mut MigratedDest| {
        let format = match codec.as_deref() {
            Some("text" | "raw_message") => "text",
            _ => "json",
        };
        dest.more.push(("format", toml_quote(format)));
    };
    let region = |dest: &mut MigratedDest| {
        let region = opts.text("region").map(|name| toml_quote(&name));
        dest.more.extend(region.map(|name| ("region", name)));
        dest.endpoint = opts.text("endpoint").unwrap_or_default();
    };
    match kind {
        "clickhouse" => {
            dest.kind = "clickhouse";
            dest.endpoint = text("endpoint", "http://127.0.0.1:8123");
            dest.database = text("database", "default");
            dest.table = filled_in("table", "hallow_logs", ir);
        }
        "elasticsearch" | "opensearch" => {
            dest.kind = "elastic_bulk";
            let endpoints = opts.list("endpoints");
            let first = endpoints.first().cloned();
            let endpoint = first.or_else(|| opts.text("endpoint"));
            dest.endpoint = endpoint.unwrap_or_else(|| "http://127.0.0.1:9200".to_owned());
            if endpoints.len() > 1 {
                ir.warnings.push(format!(
                    "vector sink '{id}' listed {} endpoints; using first '{}'",
                    endpoints.len(),
                    dest.endpoint
                ));
            }
            let of_stream = |name: &str, usual: &str| {
                let part = opts.text(&format!("data_stream.{name}"));
                part.unwrap_or_else(|| usual.to_owned())
            };
            let index = if opts.text("mode").as_deref() == Some("data_stream") {
                let (kind, set) = (of_stream("type", "logs"), of_stream("dataset", "generic"));
                format!("{kind}-{set}-{}", of_stream("namespace", "default"))
            } else {
                let index = opts.text_of(&["bulk.index", "index"]);
                index.unwrap_or_else(|| "vector-%Y.%m.%d".to_owned())
            };
            dest.index = filled(id, &index, names, ir);
        }
        "loki" => {
            dest.kind = "loki";
            dest.endpoint = text("endpoint", "http://127.0.0.1:3100");
            let tenant = opts.text("tenant_id");
            dest.headers
                .extend(tenant.map(|id| ("X-Scope-OrgID".to_owned(), id)));
            let mut labels = Vec::new();
            for (name, value) in opts.map("labels") {
                let value = value.text().unwrap_or_default();
                if name.contains(['*', '{']) || value.contains('*') {
                    ir.warnings.push(format!(
                        "vector sink '{id}': the label '{name}' stands for many; name each one in labels"
                    ));
                    continue;
                }
                labels.push((name.clone(), filled(id, &value, names, ir)));
            }
            dest.set_labels(&labels);
            if !opts.map("structured_metadata").is_empty() {
                dest.fields_at("structured_metadata");
                ir.warnings.push(format!(
                    "vector sink '{id}': Hallow sends all fields as structured metadata, with their own names"
                ));
            }
        }
        "splunk_hec_logs" | "splunk_hec" => {
            dest.kind = "splunk_hec";
            dest.endpoint = text("endpoint", "https://127.0.0.1:8088");
            // (without one, the token says it)
            for key in ["index", "source", "sourcetype"] {
                let value = filled_in(key, "", ir);
                dest.more.push((key, toml_quote(&value)));
            }
            let is_text = matches!(codec.as_deref(), Some("text" | "raw_message"));
            if is_text && opts.list("indexed_fields").is_empty() {
                dest.fields_at("");
            }
            if let Some(token) = opts.text_of(&["default_token", "token"]) {
                dest.set_token(&token, id, ir);
            }
        }
        "datadog_logs" | "datadog_metrics" => {
            let (name, host) = match kind {
                "datadog_logs" => ("datadog_logs", "http-intake.logs"),
                _ => ("datadog_series", "api"),
            };
            dest.kind = name;
            let site = text("site", "datadoghq.com");
            let endpoint = opts.text("endpoint");
            dest.endpoint = endpoint.unwrap_or_else(|| format!("https://{host}.{site}"));
            if let Some(key) = opts.text_of(&["default_api_key", "api_key"]) {
                dest.set_token(&key, id, ir);
            }
        }
        "kafka" => {
            dest.kind = "kafka";
            dest.brokers = opts.list("bootstrap_servers");
            if dest.brokers.is_empty() {
                dest.brokers.push("127.0.0.1:9092".to_owned());
                ir.warnings.push(format!(
                    "vector kafka sink '{id}' missing bootstrap_servers; defaulted to 127.0.0.1:9092"
                ));
            }
            dest.topic = filled_in("topic", "hallow-events", ir);
            set_format(dest);
        }
        "nats" => {
            dest.kind = "nats";
            let url = opts.text_of(&["url", "addr"]);
            let url = url.unwrap_or_else(|| "127.0.0.1:4222".to_owned());
            strip_scheme(&url).clone_into(&mut dest.endpoint);
            dest.topic = filled_in("subject", "hallow.events", ir);
            set_format(dest);
        }
        "redis" => {
            dest.kind = "redis";
            dest.endpoint = text("endpoint", &text("url", "redis://127.0.0.1:6379"));
            dest.topic = filled_in("key", "logs", ir);
            let data_type = text("data_type", "list");
            dest.more.push(("redis_type", toml_quote(&data_type)));
            set_format(dest);
        }
        "postgres" => {
            dest.kind = "postgres";
            dest.endpoint = text("endpoint", "postgres://127.0.0.1:5432/postgres");
            dest.table = filled_in("table", "hallow_logs", ir);
            ir.warnings.push(format!(
                "vector sink '{id}' has a column for each field; Hallow writes timestamp, service, severity, body and attributes"
            ));
        }
        "aws_s3" | "gcp_cloud_storage" | "azure_blob" => {
            dest.kind = "object_storage";
            let (scheme, bucket) = match kind {
                "aws_s3" => ("s3", "bucket"),
                "gcp_cloud_storage" => ("gs", "bucket"),
                _ => ("az", "container_name"),
            };
            let bucket = opts.text(bucket).unwrap_or_default();
            let prefix = opts.text_of(&["key_prefix", "blob_prefix"]);
            let usual = match kind {
                "azure_blob" => "blob/%F",
                _ => "date=%F",
            };
            let prefix = filled(id, prefix.as_deref().unwrap_or(usual), names, ir);
            dest.endpoint = format!("{scheme}://{bucket}/{prefix}");
            dest.endpoint
                .truncate(dest.endpoint.trim_end_matches('/').len());
            let region = opts
                .text("region")
                .map(|name| ("region", toml_quote(&name)));
            let place = opts
                .text("endpoint")
                .map(|url| ("storage_endpoint", toml_quote(&url)));
            dest.more.extend(region.into_iter().chain(place));
            if bucket.is_empty() {
                ir.warnings
                    .push(format!("vector {kind} sink '{id}' missing bucket"));
                return false;
            }
            set_format(dest);
        }
        "aws_sqs" => {
            dest.kind = "sqs";
            region(dest);
            dest.endpoint = text("queue_url", "");
            set_format(dest);
        }
        "aws_kinesis_firehose" | "aws_kinesis_streams" => {
            dest.kind = match kind {
                "aws_kinesis_firehose" => "firehose",
                _ => "kinesis",
            };
            region(dest);
            dest.topic = text("stream_name", "");
            if dest.kind == "firehose" {
                set_format(dest);
            }
        }
        "aws_cloudwatch_logs" => {
            dest.kind = "cloudwatch_logs";
            region(dest);
            dest.index = filled_in("group_name", "", ir);
            dest.topic = filled_in("stream_name", "", ir);
        }
        "prometheus_remote_write" => {
            dest.kind = "prom_remote_write";
            dest.endpoint = text("endpoint", "http://127.0.0.1:9090/api/v1/write");
        }
        "opentelemetry" => {
            let is_grpc = opts.text("protocol.type").as_deref() == Some("grpc");
            let (name, usual) = if is_grpc {
                ("otlp_grpc", "http://127.0.0.1:4317")
            } else {
                ("otlp_http", "http://127.0.0.1:4318")
            };
            dest.kind = name;
            let uri = opts.text_of(&["protocol.uri", "protocol.endpoint", "endpoint"]);
            let uri = uri.unwrap_or_else(|| usual.to_owned());
            for (name, value) in opts.map("protocol.request.headers") {
                if let Some(value) = value.text() {
                    dest.set_header(name, &value, id, ir);
                }
            }
            // (Hallow adds the path of each kind of data)
            let paths = ["/v1/logs", "/v1/metrics", "/v1/traces"];
            let base = paths.iter().find_map(|path| uri.strip_suffix(path));
            base.unwrap_or(&uri).clone_into(&mut dest.endpoint);
            let _ = opts.text("protocol.method");
            let _ = opts.get("protocol.encoding");
        }
        "socket" | "syslog" => {
            dest.kind = "syslog";
            dest.endpoint = text("address", "127.0.0.1:514");
            dest.syslog_protocol = text("mode", "tcp");
        }
        "humio_logs" => {
            dest.kind = "logscale";
            dest.endpoint = text("endpoint", "https://cloud.humio.com");
            if let Some(token) = opts.text("token") {
                dest.set_token(&token, id, ir);
            }
        }
        "http" => {
            dest.kind = "webhook";
            let uri = opts.text_of(&["uri", "endpoint"]);
            dest.endpoint = uri.unwrap_or_else(|| "http://127.0.0.1:8080".to_owned());
        }
        _ => return false,
    }
    true
}
