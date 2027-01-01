//! The outputs of Cribl Stream.

use super::cribl::{add_steps, cribl_is_disabled, name_in_rules, pipeline_steps, tell_unread};
use super::cribl_js::{cribl_eval_value_to_step, is_simple_field_ident, text_of};
use super::looks::place;
use super::tree::{Opts, Val};
use super::vrl::Names;
use super::{
    MigratedConfig, MigratedDest, MigratedStep, bytes_in, ensure_http_scheme,
    normalize_compression, sanitize_ident, toml_quote, unquote_single_js_literal,
};

/// What an output of Cribl does with each log that it sends, as steps.
pub(super) fn output_steps(
    id: &str,
    cfg: &Val,
    pipelines: &[(String, &Val)],
    names: &mut Names,
    ir: &mut MigratedConfig,
) -> Vec<MigratedStep> {
    let mut steps = Vec::new();
    if let Some(name) = cfg.get_str("pipeline").filter(|name| name != "passthru") {
        if pipelines.iter().any(|(id, _)| *id == name) {
            steps = pipeline_steps(&name, pipelines, 0, names, ir);
        } else {
            ir.warnings.push(format!(
                "Cribl output '{id}' runs the pipeline '{name}', which is not there"
            ));
        }
    }
    let kind = cfg.get_str("type").unwrap_or_default().to_ascii_lowercase();
    let mut new = Vec::new();
    match kind.as_str() {
        "datadog" if cfg.get_str("message").is_some() => {
            let fields = ["host", "source", "ddsource", "ddtags"].map(str::to_owned);
            new.push(MigratedStep::KeepFields {
                fields: fields.into(),
            });
        }
        "click_house" | "clickhouse" => {
            let mut fields = Vec::new();
            for (column, js) in columns(cfg) {
                if is_simple_field_ident(&js) {
                    fields.push(js);
                } else {
                    fields.push(column.clone());
                    let of = |field: &str| name_in_rules(names, field);
                    match cribl_eval_value_to_step(&column, &js, &of) {
                        Ok(step) => new.push(step),
                        Err(_) => ir.warnings.push(format!(
                            "Cribl output '{id}': the column '{column}' ('{js}') needs a translation by hand"
                        )),
                    }
                }
            }
            fields.retain(|field| !matches!(field.as_str(), "_raw" | "_time"));
            if !fields.is_empty() {
                new.push(MigratedStep::KeepFields { fields });
            }
        }
        _ => {}
    }
    add_steps(new, &mut steps, names);
    if kind == "datadog" {
        let set = |field: &str, value: String| MigratedStep::Set {
            field: field.to_owned(),
            value,
        };
        if let Some(service) = cfg.get_str("service") {
            steps.push(set("service", service));
            names.was_set("service");
        }
        if let Some(source) = cfg.get_str("source") {
            // (that of the log comes first)
            steps.push(MigratedStep::When {
                expr: format!("!exists({})", names.of("source")),
                steps: vec![set("dd.source", source)],
                otherwise: Vec::new(),
            });
        }
        let tags = cfg.get_str_list("tags");
        if !tags.is_empty() {
            steps.push(set("dd.tags", tags.join(",")));
        }
    }
    steps
}

/// The columns of a table that the settings name, and what is in each.
fn columns(cfg: &Val) -> Vec<(String, String)> {
    let all = cfg.get("columnMappings").and_then(Val::as_seq);
    let of = |one: &Val| {
        Some((
            one.get_str("columnName")?,
            one.get_str("columnValueExpression")?,
        ))
    };
    all.unwrap_or_default().iter().filter_map(of).collect()
}

/// `js`, or `usual` with a warning if Hallow cannot say the same.
fn filled(
    id: &str,
    what: &str,
    js: &str,
    usual: &str,
    names: &Names,
    ir: &mut MigratedConfig,
) -> String {
    let of = |field: &str| place_of(names, field);
    if let Some(text) = text_of(js, &of) {
        return text;
    }
    // (some write a plain name)
    let is_plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/');
    if !js.is_empty() && !js.starts_with("C.") && js.chars().all(is_plain) {
        return js.to_owned();
    }
    ir.warnings.push(format!(
        "Cribl output '{id}': the {what} '{js}' needs a translation by hand, so it is '{usual}' now"
    ));
    usual.to_owned()
}

/// What the place for a field is called in a text. Hallow has something of its own for some names.
fn place_of(names: &Names, field: &str) -> String {
    let ours = names.of(field);
    let is_own = matches!(
        ours.as_str(),
        "service" | "service.name" | "severity" | "level" | "date"
    );
    if is_own && !names.has_ours(&ours) {
        format!("field:{ours}")
    } else {
        ours
    }
}

/// A secret that is not written in a way that only Cribl can read.
fn secret(id: &str, cfg: &Opts<'_>, keys: &[&str], ir: &mut MigratedConfig) -> Option<String> {
    let get = |key: &&str| cfg.text(key).or_else(|| cfg.text(&format!("auth.{key}")));
    let text = keys.iter().find_map(get)?;
    if !text.starts_with("#42:") {
        return Some(text);
    }
    let name = sanitize_ident(id, "output").to_ascii_uppercase();
    let name = format!("{name}_SECRET");
    ir.warnings.push(format!(
        "Cribl output '{id}': its secret is encrypted; put it into the environment variable {name}"
    ));
    Some(format!("${{{name}}}"))
}

fn user(id: &str, cfg: &Opts<'_>, dest: &mut MigratedDest, ir: &mut MigratedConfig) {
    if let Some(name) = cfg.text_of(&["username", "auth.username"]) {
        dest.username = name;
        if let Some(password) = secret(id, cfg, &["password"], ir) {
            dest.set_password(&password, id, ir);
        }
    }
}

/// The address of an output, or the first of many.
fn address(id: &str, cfg: &Opts<'_>, usual: &str, ir: &mut MigratedConfig) -> String {
    let all = cfg.get("urls").and_then(Val::as_seq).unwrap_or_default();
    let url = |one: &Val| one.get_str("url").or_else(|| one.text());
    let mut all = all.iter().filter_map(url);
    let set = cfg.text("url").or_else(|| cfg.text("endpoint"));
    let is_one = set.is_some() && cfg.text("loadBalanced").as_deref() != Some("true");
    let first = if is_one { set } else { all.next().or(set) };
    if !is_one && all.next().is_some() {
        ir.warnings.push(format!(
            "Cribl output '{id}' has several addresses; Hallow uses the first one"
        ));
    }
    first.unwrap_or_else(|| usual.to_owned())
}

/// Datadog has places of its own for the host, the source, the service and the tags.
fn names_in_datadog(names: &mut Names, dest: &mut MigratedDest) {
    let source = names.of("source");
    names.fields.retain(|(_, theirs)| {
        !matches!(theirs.as_str(), "host" | "ddsource" | "ddtags" | "status")
    });
    names.set(&source, "ddsource");
    let of_log = if names.has("service") { "service" } else { "" };
    let mut all = vec![("severity", ""), ("service", of_log)];
    let fields = names.fields.iter().map(|(a, b)| (a.as_str(), b.as_str()));
    all.extend(fields.filter(|(ours, theirs)| {
        !matches!(*ours, "body" | "service" | "severity") && ours != theirs
    }));
    dest.set_names(&all);
}

/// Without a list of columns each field goes to the column with its name.
fn names_in_a_table(columns: &[(String, String)], names: &Names, dest: &mut MigratedDest) {
    dest.fields_at(".");
    if columns.is_empty() {
        return dest.keep_names(names, "_time");
    }
    let (mut time, mut text) = ("", "");
    let mut all = Vec::new();
    for (column, js) in columns {
        match js.as_str() {
            "_time" => time = column,
            "_raw" => text = column,
            _ if is_simple_field_ident(js) => all.push((names.of(js), column.as_str())),
            _ => {}
        }
    }
    let mut list = vec![
        ("time", time),
        ("text", text),
        ("service", ""),
        ("severity", ""),
    ];
    list.extend(all.iter().map(|(ours, column)| (ours.as_str(), *column)));
    dest.set_names(&list);
}

/// The names of what is in each log there.
fn look(id: &str, cfg: &Opts<'_>, names: &Names, dest: &mut MigratedDest, ir: &mut MigratedConfig) {
    let mut names = names.clone();
    let is_text = match dest.kind {
        "loki" => cfg.text("message").is_some(),
        "kafka" | "object_storage" => cfg.text("format").as_deref() == Some("raw"),
        _ => false,
    };
    let source = names.of("source");
    match dest.kind {
        "elastic_bulk" => {
            for (_, theirs) in &mut names.fields {
                if theirs == "host" {
                    "host.name".clone_into(theirs);
                }
            }
            if !names.has_ours("host") {
                names.set("host", "host.name");
            }
            dest.fields_at(".");
            dest.keep_names(&names, "@timestamp");
        }
        "splunk_hec" => {
            // (without one, the token says it)
            let is_kept = source == "splunk.source" || !names.has("source");
            let text = if is_kept {
                String::new()
            } else {
                place(&source)
            };
            dest.more.push(("source", toml_quote(&text)));
            dest.more.push(("sourcetype", toml_quote("")));
            for ours in ["splunk.source", "splunk.sourcetype"] {
                names.fields.retain(|(known, _)| known != ours);
            }
            names.set("splunk.index", "");
            if !is_kept {
                names.set(&source, "");
            }
            dest.keep_names_of_fields(&names);
        }
        "datadog_logs" => names_in_datadog(&mut names, dest),
        "clickhouse" => names_in_a_table(&columns(cfg.val()), &names, dest),
        "webhook" | "kafka" | "object_storage" | "loki" => {
            if dest.kind != "webhook" {
                let format = if is_text { "text" } else { "json" };
                dest.more.push(("format", toml_quote(format)));
            }
            if is_text {
                return;
            }
            if dest.kind != "loki" {
                dest.fields_at(".");
            }
            dest.keep_names(&names, "_time");
            dest.more.push(("time_format", toml_quote("seconds")));
            let form = cfg.text("format").unwrap_or_default();
            if dest.kind == "webhook" && form != "json_array" {
                ir.warnings.push(format!(
                    "Cribl output '{id}' sends lines of JSON; Hallow sends a list of JSON objects"
                ));
            }
        }
        _ => return,
    }
    ir.warn_once("Cribl gives each log the fields cribl_pipe and cribl_breaker; Hallow does not");
    if !is_text && names.has("severity") {
        ir.warn_once("in logs from syslog, _raw is the text without what stands before it, and severityName and facilityName are left out");
    }
}

/// The folder of a storage like S3.
fn lake(id: &str, cfg: &Opts<'_>, names: &Names, ir: &mut MigratedConfig) -> Option<MigratedDest> {
    let raw_bucket = cfg.text("bucket").unwrap_or_default();
    // (there it is a piece of JavaScript, such as `'logs'`)
    let bucket = unquote_single_js_literal(raw_bucket.trim());
    let bucket = bucket.unwrap_or_else(|| raw_bucket.trim().to_owned());
    let bucket = bucket.to_ascii_lowercase();
    let valid_bucket = bucket.len() >= 3
        && bucket.len() <= 63
        && bucket
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.');
    if !valid_bucket {
        ir.warnings.push(format!(
            "Cribl s3 output '{id}' has missing or dynamic bucket '{raw_bucket}'; set up a destination of the kind object_storage by hand"
        ));
        return None;
    }
    let mut folders = vec![bucket];
    let folder = cfg.text("destPath").or_else(|| cfg.text("prefix"));
    if let Some(js) = folder.filter(|js| !js.trim().is_empty()) {
        // (at least what comes before the part that is not known)
        let start = js.split("${").next().unwrap_or_default();
        let is_plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/');
        let start = if start.chars().all(is_plain) {
            start
        } else {
            ""
        };
        folders.push(filled(
            id,
            "folder",
            js.trim(),
            start.trim_end_matches('/'),
            names,
            ir,
        ));
    }
    let usual = "C.Time.strftime(_time, '%Y/%m/%d')";
    let parts = cfg.text("partitionExpr");
    let parts = parts.unwrap_or_else(|| usual.to_owned());
    if !parts.trim().is_empty() {
        folders.push(filled(id, "folder", parts.trim(), "", names, ir));
    }
    let folders = folders.iter().flat_map(|folder| folder.split('/'));
    let folders: Vec<&str> = folders
        .filter(|name| !name.is_empty() && *name != "..")
        .collect();
    let mut dest = MigratedDest {
        name: ir.unique_dest_name(id),
        kind: "object_storage",
        endpoint: format!("s3://{}", folders.join("/")),
        // (it does so if nothing is set)
        compression: normalize_compression(
            &cfg.text("compress").unwrap_or_else(|| "gzip".to_owned()),
        ),
        ..MigratedDest::default()
    };
    let endpoint = cfg.text("endpoint");
    let endpoint = endpoint.map_or_else(String::new, |e| ensure_http_scheme(&e, true));
    let region = cfg.text("region").unwrap_or_default();
    for (key, value) in [("region", region), ("storage_endpoint", endpoint)] {
        if !value.is_empty() {
            dest.more.push((key, toml_quote(&value)));
        }
    }
    if let Some(key) = cfg.text("awsApiKey") {
        dest.username = key;
        if let Some(secret) = secret(id, cfg, &["awsSecretKey"], ir) {
            dest.set_password(&secret, id, ir);
        }
    }
    let role = cfg.text("assumeRoleArn");
    if let Some(role) = role.filter(|_| cfg.is_on("enableAssumeRole")) {
        dest.more.push(("aws_role_arn", toml_quote(&role)));
    }
    Some(dest)
}

/// A user with a password, or a token.
fn sign_in(id: &str, cfg: &Opts<'_>, dest: &mut MigratedDest, ir: &mut MigratedConfig) {
    user(id, cfg, dest, ir);
    if dest.username.is_empty()
        && let Some(token) = secret(id, cfg, &["token"], ir)
    {
        dest.set_token(&token, id, ir);
    }
}

/// Passwords of Kafka.
fn kafka_sign_in(id: &str, cfg: &Opts<'_>, dest: &mut MigratedDest, ir: &mut MigratedConfig) {
    if cfg.text("sasl.disabled").as_deref() != Some("false") {
        return;
    }
    let mechanism = cfg.text("sasl.mechanism");
    let mechanism = mechanism.unwrap_or_else(|| "plain".to_owned());
    let mechanism = mechanism.to_ascii_uppercase();
    dest.more.push(("sasl_mechanism", toml_quote(&mechanism)));
    dest.username = cfg.text("sasl.username").unwrap_or_default();
    if let Some(password) = secret(id, cfg, &["sasl.password"], ir) {
        dest.set_password(&password, id, ir);
    }
}

/// What all outputs can have: headers, certificates, and logs that wait on the disk.
fn in_common(id: &str, cfg: &Opts<'_>, dest: &mut MigratedDest, ir: &mut MigratedConfig) {
    for (list, name) in [("extraHttpHeaders", "name"), ("metadata", "key")] {
        for one in cfg.seq(list) {
            if let (Some(name), Some(value)) = (one.get_str(name), one.get_str("value")) {
                let value = unquote_single_js_literal(&value).unwrap_or(value);
                dest.set_header(&name, &value, id, ir);
            }
        }
    }
    if cfg.text("tls.disabled").as_deref() == Some("false") {
        if matches!(dest.kind, "kafka" | "syslog" | "splunk_s2s") {
            dest.more.push(("tls_enabled", "true".to_owned()));
        }
        for (theirs, ours) in [
            ("tls.caPath", "ca_path"),
            ("tls.certPath", "cert_path"),
            ("tls.privKeyPath", "key_path"),
        ] {
            dest.tls.extend(cfg.text(theirs).map(|path| (ours, path)));
        }
    }
    let checks = ["rejectUnauthorized", "tls.rejectUnauthorized"].map(|name| cfg.text(name));
    if checks.iter().any(|set| set.as_deref() == Some("false")) {
        ir.warnings.push(format!(
            "Cribl output '{id}' does not check certificates; Hallow always does, so give it the certificate in tls.ca_path"
        ));
    }
    let waits = cfg.is_on("pqEnabled") || cfg.text("onBackpressure").as_deref() == Some("queue");
    if waits && dest.wal_mode.is_empty() {
        let size = cfg.text("pqMaxSize").and_then(|size| bytes_in(&size));
        dest.keep_on_disk(size);
    }
    if cfg.text("onBackpressure").as_deref() == Some("drop") {
        dest.more.push(("on_backpressure", toml_quote("drop")));
    }
}

/// `host:port` of an output that has one, or of the first of many.
fn host_and_port(id: &str, cfg: &Opts<'_>, port: &str, ir: &mut MigratedConfig) -> String {
    let hosts = cfg.seq("hosts");
    let one = cfg.text("host");
    let first = match (hosts, one) {
        ([first, ..], None) => first,
        ([first, ..], Some(_)) if cfg.is_on("loadBalanced") => first,
        (_, one) => {
            let host = one.unwrap_or_else(|| "127.0.0.1".to_owned());
            let port = cfg.text("port").unwrap_or_else(|| port.to_owned());
            return format!("{host}:{port}");
        }
    };
    if hosts.len() > 1 {
        ir.warnings.push(format!(
            "Cribl output '{id}' has several addresses; Hallow uses the first one"
        ));
    }
    let _ = (cfg.text("loadBalanced"), cfg.text("port"));
    let host = first.get_str("host").unwrap_or_default();
    let port = first.get_str("port").unwrap_or_else(|| port.to_owned());
    format!("{host}:{port}")
}

/// The address where Datadog takes logs.
fn datadog_address(cfg: &Opts<'_>) -> String {
    let site = cfg.text("site").unwrap_or_else(|| "us".to_owned());
    let own = cfg.text("customUrl").unwrap_or_default();
    let site = match site.as_str() {
        "us" => "datadoghq.com",
        "us3" => "us3.datadoghq.com",
        "us5" => "us5.datadoghq.com",
        "eu" => "datadoghq.eu",
        "ap1" => "ap1.datadoghq.com",
        "fed1" => "ddog-gov.com",
        "custom" => &own,
        site => site,
    }
    .to_owned();
    let url = cfg.text("url").unwrap_or(site);
    if url.contains("://") {
        url
    } else {
        format!("https://http-intake.logs.{url}")
    }
}

pub(super) fn migrate_cribl_output(id: &str, cfg: &Val, names: &Names, ir: &mut MigratedConfig) {
    if cribl_is_disabled(cfg) {
        return;
    }
    let cfg = &Opts::new(cfg);
    if let Some(mut dest) = output(id, cfg, names, ir) {
        // (the steps of its logs have these already)
        for name in ["columnMappings", "message", "service", "source", "tags"] {
            let _ = cfg.get(name);
        }
        in_common(id, cfg, &mut dest, ir);
        look(id, cfg, names, &mut dest, ir);
        ir.destinations.push(dest);
        ir.mapped_destinations += 1;
        tell_unread("output", id, cfg, ir);
    }
}

#[allow(clippy::too_many_lines)]
fn output(
    id: &str,
    cfg: &Opts<'_>,
    names: &Names,
    ir: &mut MigratedConfig,
) -> Option<MigratedDest> {
    let kind = cfg
        .text("type")
        .unwrap_or_else(|| id.to_owned())
        .to_ascii_lowercase();

    if matches!(kind.as_str(), "s3" | "minio" | "cloudflare_r2") {
        return lake(id, cfg, names, ir);
    }

    if kind == "open_telemetry" || kind == "otlp" {
        let raw_ep = cfg
            .text("endpoint")
            .or_else(|| cfg.text("url"))
            .unwrap_or_else(|| "http://127.0.0.1:4317".to_owned());
        let is_tls = cfg.text("tls.disabled").as_deref() == Some("false");
        let endpoint = ensure_http_scheme(&raw_ep, is_tls);
        let proto = cfg
            .text("protocol")
            .unwrap_or_else(|| "grpc".to_owned())
            .to_ascii_lowercase();
        let mut dest = MigratedDest {
            name: ir.unique_dest_name(id),
            kind: if proto == "http" {
                "otlp_http"
            } else {
                "otlp_grpc"
            },
            endpoint,
            ..MigratedDest::default()
        };
        sign_in(id, cfg, &mut dest, ir);
        return Some(dest);
    }

    let dest_name = ir.unique_dest_name(id);
    let mut dest = MigratedDest {
        name: dest_name,
        ..MigratedDest::default()
    };

    if let Some(comp) = cfg.text("compress").or_else(|| cfg.text("compression")) {
        dest.compression = normalize_compression(&comp);
    }

    match kind.as_str() {
        "splunk_hec" => {
            dest.kind = "splunk_hec";
            let url = address(id, cfg, "https://127.0.0.1:8088", ir);
            dest.endpoint = ensure_http_scheme(&url, true);
            let index = cfg.text("index").filter(|index| !index.is_empty());
            dest.index = index.map_or_else(
                || place("splunk.index"),
                |index| filled(id, "index", &index, "main", names, ir),
            );
            if let Some(token) = secret(id, cfg, &["token"], ir) {
                dest.set_token(&token, id, ir);
            }
        }
        "splunk" | "splunk_lb" => {
            dest.kind = "splunk_s2s";
            dest.endpoint = host_and_port(id, cfg, "9997", ir);
        }
        "click_house" | "clickhouse" => {
            dest.kind = "clickhouse";
            let url = address(id, cfg, "http://127.0.0.1:8123", ir);
            dest.endpoint = ensure_http_scheme(&url, false);
            dest.database = cfg.text("database").unwrap_or_else(|| "default".to_owned());
            dest.table = cfg
                .text("tableName")
                .or_else(|| cfg.text("table"))
                .unwrap_or_else(|| "hallow_logs".to_owned());
            user(id, cfg, &mut dest, ir);
        }
        "elastic" | "elasticsearch" | "opensearch" => {
            dest.kind = "elastic_bulk";
            let url = address(id, cfg, "http://127.0.0.1:9200", ir);
            dest.endpoint = ensure_http_scheme(&url, false);
            let index = cfg.text("index").unwrap_or_default();
            dest.index = filled(id, "index", &index, "hallow-logs", names, ir);
            user(id, cfg, &mut dest, ir);
            if dest.username.is_empty()
                && let Some(key) = secret(id, cfg, &["apiKey", "manualAPIKey"], ir)
            {
                dest.set_token(&key, id, ir);
            }
        }
        "datadog" => {
            dest.kind = "datadog_logs";
            dest.endpoint = datadog_address(cfg);
            if let Some(key) = secret(id, cfg, &["apiKey", "token"], ir) {
                dest.set_token(&key, id, ir);
            }
        }
        "loki" | "grafana_cloud" => {
            dest.kind = "loki";
            let url = cfg.text("lokiUrl");
            let url = url.unwrap_or_else(|| address(id, cfg, "http://127.0.0.1:3100", ir));
            dest.endpoint = ensure_http_scheme(&url, false);
            sign_in(id, cfg, &mut dest, ir);
            let labels = cfg.get("labels").and_then(Val::as_seq);
            let labels = labels.unwrap_or_default().iter().filter_map(|label| {
                let name = label.get_str("name")?;
                let js = label.get_str("value")?;
                Some((name, filled(id, "label", &js, "", names, ir)))
            });
            let labels: Vec<(String, String)> = labels.filter(|(_, v)| !v.is_empty()).collect();
            dest.set_labels(&labels);
        }
        "kafka" | "confluent_cloud" | "msk" => {
            dest.kind = "kafka";
            let brokers = cfg.list("brokers");
            dest.brokers = if brokers.is_empty() {
                vec!["127.0.0.1:9092".to_owned()]
            } else {
                brokers
            };
            dest.topic = cfg
                .text("topic")
                .unwrap_or_else(|| "hallow-events".to_owned());
            kafka_sign_in(id, cfg, &mut dest, ir);
        }
        "syslog" => {
            dest.kind = "syslog";
            dest.endpoint = host_and_port(id, cfg, "514", ir);
            let proto = cfg
                .text("protocol")
                .unwrap_or_else(|| "tcp".to_owned())
                .to_ascii_lowercase();
            dest.syslog_protocol = if proto == "udp" {
                "udp".to_owned()
            } else {
                "tcp".to_owned()
            };
        }
        "prometheus" => {
            dest.kind = "prom_remote_write";
            let raw_url = cfg
                .text("url")
                .or_else(|| cfg.text("endpoint"))
                .unwrap_or_else(|| "http://127.0.0.1:9090/api/v1/write".to_owned());
            dest.endpoint = ensure_http_scheme(&raw_url, false);
            sign_in(id, cfg, &mut dest, ir);
        }
        "webhook" | "http" => {
            dest.kind = "webhook";
            let raw_url = cfg
                .text("url")
                .or_else(|| cfg.text("endpoint"))
                .unwrap_or_else(|| "http://127.0.0.1:8080".to_owned());
            dest.endpoint = ensure_http_scheme(&raw_url, false);
            sign_in(id, cfg, &mut dest, ir);
        }
        other => {
            ir.warnings.push(format!(
                "Cribl output '{id}' (type='{other}') has no automatic mapping; configure manually"
            ));
            return None;
        }
    }
    Some(dest)
}
