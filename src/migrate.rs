#![forbid(unsafe_code)]
//! Pure-Rust configuration migration engine (`hallow migrate`).
//!
//! Converts existing telemetry agent configurations from:
//! - **Vector** (`TOML`, `YAML` or `JSON`)
//! - **`OpenTelemetry` Collector** (`YAML`)
//! - **`Fluent Bit`** (the classic format or `YAML`)
//! - **Cribl Stream** (`YAML`: one pipeline, a bundle, or its folder of settings)
//!
//! into clean, idiomatic `hallow.toml` configurations. Every emitted document is
//! validated through [`crate::config::HallowConfig::from_toml_str`] before returning,
//! guaranteeing that `hallow migrate` never produces an invalid configuration.

mod cribl;
mod cribl_js;
mod cribl_out;
mod flows;
mod fluent_bit;
mod looks;
mod otel;
mod tree;
mod vector;
mod vrl;

use self::tree::Val;
use crate::config::HallowConfig;
use crate::destinations::push_json_str;
use crate::pipeline::{is_condition, text_regex};
use crate::sources::tail::glob_matches;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

/// Supported external telemetry agent configuration formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrateSource {
    /// Vector (`sources`, `transforms`, `sinks`).
    Vector,
    /// `OpenTelemetry` Collector YAML (`receivers:`, `processors:`, `exporters:`).
    Otel,
    /// `Fluent Bit` (`[INPUT]`, `[FILTER]`, `[OUTPUT]`, or `pipeline:` in YAML).
    FluentBit,
    /// Cribl Stream YAML (`pipeline.yml` or combined `inputs`/`pipelines`/`routes`/`outputs`).
    Cribl,
}

impl MigrateSource {
    /// Parse a CLI format identifier (`vector`, `otel`, `fluent-bit`, `cribl`, and common aliases).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "vector" => Some(Self::Vector),
            "otel" | "otel-collector" | "otel_collector" | "opentelemetry" => Some(Self::Otel),
            "fluent-bit" | "fluentbit" | "fluent_bit" => Some(Self::FluentBit),
            "cribl" | "cribl-stream" | "cribl_stream" => Some(Self::Cribl),
            _ => None,
        }
    }

    /// Canonical lowercase CLI string identifier for this migration format.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Vector => "vector",
            Self::Otel => "otel",
            Self::FluentBit => "fluent-bit",
            Self::Cribl => "cribl",
        }
    }
}

/// Result of migrating an external agent configuration to `hallow.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrateReport {
    /// Validated `hallow.toml` document ready to write to disk or pass to `hallow validate`.
    pub toml: String,
    /// Human-readable warnings for unmapped plugins, manual review items, or secret best practices.
    pub warnings: Vec<String>,
    /// Number of external sources/receivers/inputs mapped.
    pub mapped_sources: usize,
    /// Number of external sinks/exporters/outputs mapped.
    pub mapped_destinations: usize,
    /// Number of external transforms/processors/filters mapped.
    pub mapped_transforms: usize,
}

impl MigrateReport {
    /// Render a machine-readable JSON summary of migration counts and warnings.
    pub fn to_summary_json(&self) -> String {
        let mut out = String::with_capacity(128 + self.warnings.len() * 48);
        let _ = write!(
            out,
            "{{\"mapped_sources\":{},\"mapped_destinations\":{},\"mapped_transforms\":{},\"warnings\":[",
            self.mapped_sources, self.mapped_destinations, self.mapped_transforms
        );
        for (i, warning) in self.warnings.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_json_str(&mut out, warning);
        }
        out.push_str("]}");
        out
    }
}

/// Migrate one file of Vector, the `OpenTelemetry` Collector, `Fluent Bit` or Cribl Stream into a
/// strictly validated `hallow.toml` document.
///
/// # Errors
/// Returns an error string if the input is empty, syntactically malformed for `source`,
/// or if the generated configuration fails [`HallowConfig::from_toml_str`].
pub fn migrate_config(source: MigrateSource, input: &str) -> Result<MigrateReport, String> {
    migrate_files(source, &[(PathBuf::new(), input.to_owned())])
}

/// Like [`migrate_config`] for settings that stand in several files.
///
/// # Errors
/// Returns an error string that names the file.
pub fn migrate_files(
    source: MigrateSource,
    files: &[(PathBuf, String)],
) -> Result<MigrateReport, String> {
    if files.iter().all(|(_, text)| text.trim().is_empty()) {
        return Err(format!(
            "cannot migrate empty {} configuration",
            source.as_str()
        ));
    }

    let mut ir = MigratedConfig::new(source);
    let names = files.iter().filter_map(|(path, _)| path.file_name());
    ir.files_read = names
        .map(|name| name.to_string_lossy().into_owned())
        .collect();
    match source {
        MigrateSource::Vector => vector::migrate(&ir.read(files)?, &mut ir)?,
        MigrateSource::Otel => otel::migrate(&ir.read(files)?, &mut ir)?,
        MigrateSource::Cribl => cribl::migrate(&ir.read(files)?, &mut ir)?,
        MigrateSource::FluentBit => fluent_bit::migrate(files, &mut ir)?,
    }

    let toml = ir.render_toml();
    let mut secrets = BTreeSet::new();
    let (toml, used, missing) = fill_in_variables(&toml, |name| {
        if is_secret(name) {
            secrets.insert(name.to_owned());
            return None;
        }
        std::env::var(name).ok()
    });
    let mut toml = toml.replace(looks::PLACE, "${");
    HallowConfig::from_toml_str(&toml).map_err(|err| {
        if missing.is_empty() {
            return format!("internal migration validation error: {err}");
        }
        let names: Vec<&str> = missing.iter().map(String::as_str).collect();
        format!(
            "{} is only a part of a value, and Hallow reads variables only as a whole value. Set it for this command, such as {}=... hallow migrate ({err})",
            names.join(", "),
            names[0]
        )
    })?;
    for name in used {
        ir.warnings.push(format!(
            "{name} is only a part of a value, so what it has now stands in the file"
        ));
    }
    for name in missing {
        if secrets.contains(&name) {
            ir.warnings.push(format!(
                "{name} is only a part of a value and may be a secret, so it is not written down; put it in by hand"
            ));
            continue;
        }
        ir.warnings.push(format!(
            "{name} is only a part of a value, and Hallow reads variables only as a whole value (env://{name}); put it in by hand"
        ));
    }
    ir.render_warnings(&mut toml);

    Ok(MigrateReport {
        toml,
        warnings: ir.warnings,
        mapped_sources: ir.mapped_sources,
        mapped_destinations: ir.mapped_destinations,
        mapped_transforms: ir.mapped_transforms,
    })
}

/// Read the files at these paths, those in the folders among them, and those that they name.
///
/// # Errors
/// Returns which file cannot be read, and why.
pub fn read_files(
    source: MigrateSource,
    paths: &[PathBuf],
) -> Result<Vec<(PathBuf, String)>, String> {
    fn walk(path: &Path, depth: usize, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
        if !path.is_dir() {
            out.push(path.to_owned());
            return Ok(());
        }
        // (a link can lead back to where it is)
        if depth > 16 {
            return Ok(());
        }
        let entries = std::fs::read_dir(path)?;
        let mut inner = Vec::new();
        for entry in entries {
            inner.push(entry?.path());
        }
        inner.sort();
        for path in inner {
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            if name.starts_with('.') {
                continue; // such as the `._*` files that a Mac adds
            }
            let kind = path.extension().and_then(|kind| kind.to_str());
            let is_settings = matches!(kind, Some("toml" | "yaml" | "yml" | "json" | "conf"));
            if path.is_dir() || is_settings {
                walk(&path, depth + 1, out)?;
            }
        }
        Ok(())
    }
    let mut files = Vec::new();
    for path in paths {
        let failed = |err| format!("failed to read '{}': {err}", path.display());
        let mut found = Vec::new();
        walk(path, 0, &mut found).map_err(failed)?;
        for file in found {
            let failed = |err| format!("failed to read '{}': {err}", file.display());
            let text = std::fs::read_to_string(&file).map_err(failed)?;
            files.push((file, text));
        }
    }
    if files.is_empty() {
        return Err("there are no settings in that folder".to_owned());
    }
    if source == MigrateSource::FluentBit {
        files = fluent_bit::with_named_files(files);
    }
    if source == MigrateSource::Vector {
        let programs = vector::programs(&files);
        files.extend(programs);
    }
    Ok(files)
}

// ============================================================================
// Shared Intermediate Representation & Safe TOML Renderer
// ============================================================================

#[derive(Debug, Default)]
struct MigratedSyslog {
    udp_addr: String,
    tcp_addr: String,
    default_service: String,
}

#[derive(Debug, Default)]
struct MigratedHttp {
    addr: String,
    splunk_hec_token_env: String,
    datadog_api_key_env: String,
}

#[derive(Debug, Default)]
struct MigratedKafka {
    enabled: bool,
    brokers: Vec<String>,
    topics: Vec<String>,
    consumer_group: String,
    start_offset: String,
    /// More settings, with their values as TOML.
    more: Vec<(&'static str, String)>,
}

#[derive(Debug, Default)]
struct MigratedFiles {
    enabled: bool,
    paths: Vec<String>,
    checkpoint_path: String,
    multiline: bool,
    /// Files that are new to it are read from their end.
    from_end: bool,
}

#[derive(Debug, Default)]
struct MigratedStatsd {
    udp_addr: String,
    tcp_addr: String,
}

#[derive(Debug, Default)]
struct MigratedFluent {
    addr: String,
}

#[derive(Debug, Default)]
struct MigratedNats {
    enabled: bool,
    addr: String,
    subjects: Vec<String>,
}

#[derive(Debug, Default)]
struct MigratedS3Sqs {
    enabled: bool,
    sqs_queue_url: String,
    region: String,
}

#[derive(Debug, Default)]
struct MigratedPromScrape {
    enabled: bool,
    scrape_interval_ms: u64,
    targets: Vec<(String, String)>,
    kubernetes_sd: bool,
}

#[derive(Debug)]
struct MigratedPiiRule {
    name: String,
    pattern: String,
    action: &'static str,
    replacement: String,
}

/// A rule: which logs, which steps, and the name of what comes out.
#[derive(Debug, Default)]
struct MigratedPipeRoute {
    name: String,
    filter: String,
    pipeline: String,
    output: String,
    /// The rules after it get the log as it came.
    copy: bool,
    final_route: bool,
}

/// Which destinations get what.
#[derive(Debug)]
struct MigratedDestRoute {
    name: String,
    match_signal: &'static str,
    match_output: String,
    targets: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
enum MigratedStep {
    ParseJson {
        source: String,
        /// The fields are those of the log, and its `message` is the text.
        as_log: bool,
        /// Without a `message` the line stays the text.
        keeps_text: bool,
        into: String,
    },
    ParseKv {
        source: String,
    },
    ParseCsv {
        source: String,
        headers: Vec<String>,
        delimiter: char,
    },
    ParseSyslog {
        source: String,
    },
    ParseCef {
        source: String,
    },
    ParseLeef {
        source: String,
    },
    ParseXml {
        source: String,
    },
    RegexExtract {
        source: String,
        pattern: String,
        fields: Vec<String>,
    },
    AutoTimestamp {
        field: String,
    },
    Filter {
        expr: String,
        drop_on_false: bool,
    },
    When {
        expr: String,
        steps: Vec<Self>,
        otherwise: Vec<Self>,
    },
    DropEvent,
    Set {
        field: String,
        value: String,
    },
    Eval {
        field: String,
        expr: String,
    },
    Rename {
        from: String,
        to: String,
    },
    CopyField {
        from: String,
        to: String,
    },
    DropFields {
        fields: Vec<String>,
    },
    KeepFields {
        fields: Vec<String>,
    },
    SerializeJson {
        target_field: String,
    },
    SerializeKv {
        target_field: String,
    },
    RedactPii,
    Sample {
        rate: u32,
        key_field: String,
    },
    Suppress {
        key_field: String,
        window_ms: u64,
        max_keys: Option<usize>,
    },
    Correlate {
        key_field: String,
    },
    AggregateMetric {
        metric_name: String,
        kind: &'static str,
        value_field: String,
        group_by: Vec<String>,
    },
}

impl MigratedStep {
    /// Read the fields of a JSON text.
    const fn parse_json(source: String) -> Self {
        Self::ParseJson {
            source,
            as_log: false,
            keeps_text: true,
            into: String::new(),
        }
    }

    /// The text of the log is JSON with all that there is to know about it.
    const fn json_log(keeps_text: bool) -> Self {
        Self::ParseJson {
            source: String::new(),
            as_log: true,
            keeps_text,
            into: String::new(),
        }
    }
}

#[derive(Debug, Default)]
struct MigratedPipeline {
    name: String,
    /// What its steps were in the other tool.
    from: String,
    steps: Vec<MigratedStep>,
}

#[derive(Debug, Default)]
struct MigratedDest {
    name: String,
    kind: &'static str,
    endpoint: String,
    brokers: Vec<String>,
    database: String,
    table: String,
    index: String,
    topic: String,
    syslog_protocol: String,
    compression: String,
    token: String,
    token_env: String,
    username: String,
    password: String,
    password_env: String,
    wal_mode: &'static str,
    wal_dir: String,
    wal_max_bytes: String,
    headers: Vec<(String, String)>,
    /// Paths of certificates and keys.
    tls: Vec<(&'static str, String)>,
    /// More settings, with their values as TOML.
    more: Vec<(&'static str, String)>,
}

impl MigratedDest {
    fn set_token(&mut self, raw: &str, id: &str, ir: &mut MigratedConfig) {
        assign_secret(raw, &mut self.token, &mut self.token_env, id, ir);
    }

    /// A header of each request. A token in it has a setting of its own, which can be a variable.
    fn set_header(&mut self, name: &str, value: &str, id: &str, ir: &mut MigratedConfig) {
        let takes_token = matches!(
            self.kind,
            "webhook" | "elastic_bulk" | "loki" | "otlp_http" | "otlp_grpc" | "prom_remote_write"
        );
        let has_none = [&self.token, &self.token_env, &self.username]
            .iter()
            .all(|text| text.is_empty());
        let token = value.trim().strip_prefix("Bearer ");
        match token.filter(|_| takes_token && has_none) {
            Some(token) if name.eq_ignore_ascii_case("authorization") => {
                self.set_token(token, id, ir);
            }
            _ => self.headers.push((name.to_owned(), value.to_owned())),
        }
    }

    fn set_password(&mut self, raw: &str, id: &str, ir: &mut MigratedConfig) {
        assign_secret(raw, &mut self.password, &mut self.password_env, id, ir);
    }

    /// Its requests are signed with AWS keys. Only the kind `opensearch` does that.
    fn sign_for_aws(&mut self, region: Option<String>) {
        self.kind = "opensearch";
        self.more.push(("auth_mode", toml_quote("aws_sigv4")));
        let region = region.map(|name| ("region", toml_quote(&name)));
        self.more.extend(region);
    }

    /// Logs wait on the disk when the destination is slow or away.
    fn keep_on_disk(&mut self, max_bytes: Option<u64>) {
        self.wal_mode = "on_backpressure";
        self.wal_dir = format!("/var/lib/hallow/wal/{}", self.name);
        self.wal_max_bytes = max_bytes.map_or_else(|| "2GiB".to_owned(), |max| max.to_string());
    }
}

#[derive(Debug)]
struct MigratedConfig {
    source: MigrateSource,
    /// The names of the files, without their folders.
    files_read: Vec<String>,
    /// Programs of Vector that stand in files of their own.
    programs: Vec<(PathBuf, String)>,
    grpc_addr: Option<String>,
    http_addr: Option<String>,
    ingress_notes: Vec<String>,
    max_trace_mem: Option<String>,
    decision_wait: Option<String>,
    keep_errors: Option<bool>,
    latency_threshold: Option<String>,
    probabilistic_rate: Option<String>,
    target_traces_per_sec: Option<u32>,
    pii_enabled: bool,
    pii_custom_rules: Vec<MigratedPiiRule>,
    syslog: Option<MigratedSyslog>,
    http: Option<MigratedHttp>,
    kafka: Option<MigratedKafka>,
    files: Option<MigratedFiles>,
    statsd: Option<MigratedStatsd>,
    fluent: Option<MigratedFluent>,
    nats: Option<MigratedNats>,
    s3_sqs: Option<MigratedS3Sqs>,
    prometheus_scrape: Option<MigratedPromScrape>,
    /// Sections with nothing special about them, with their values as TOML.
    sections: Vec<(&'static str, Vec<(&'static str, String)>)>,
    /// Sources of a kind that is there already, with their names. Only their sources count.
    more: Vec<(String, MigratedConfig)>,
    pipe_routes: Vec<MigratedPipeRoute>,
    pipelines: Vec<MigratedPipeline>,
    destinations: Vec<MigratedDest>,
    dest_routes: Vec<MigratedDestRoute>,
    used_dest_names: BTreeSet<String>,
    used_pipe_names: BTreeSet<String>,
    used_rule_names: BTreeSet<String>,
    warnings: Vec<String>,
    mapped_sources: usize,
    mapped_destinations: usize,
    mapped_transforms: usize,
}

impl MigratedConfig {
    /// Say so if a file that the settings name is not among those that were read.
    fn check_named_file(&mut self, path: &str) {
        let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
        if !self.files_read.iter().any(|read| glob_matches(name, read)) {
            self.warnings
                .push(format!("'{path}' was not read; name it too, or its folder"));
        }
    }

    const fn new(source: MigrateSource) -> Self {
        Self {
            source,
            files_read: Vec::new(),
            programs: Vec::new(),
            grpc_addr: None,
            http_addr: None,
            ingress_notes: Vec::new(),
            max_trace_mem: None,
            decision_wait: None,
            keep_errors: None,
            latency_threshold: None,
            probabilistic_rate: None,
            target_traces_per_sec: None,
            pii_enabled: false,
            pii_custom_rules: Vec::new(),
            syslog: None,
            http: None,
            kafka: None,
            files: None,
            statsd: None,
            fluent: None,
            nats: None,
            s3_sqs: None,
            prometheus_scrape: None,
            sections: Vec::new(),
            more: Vec::new(),
            pipe_routes: Vec::new(),
            pipelines: Vec::new(),
            destinations: Vec::new(),
            dest_routes: Vec::new(),
            used_dest_names: BTreeSet::new(),
            used_pipe_names: BTreeSet::new(),
            used_rule_names: BTreeSet::new(),
            warnings: Vec::new(),
            mapped_sources: 0,
            mapped_destinations: 0,
            mapped_transforms: 0,
        }
    }

    /// Read a source with `read`. When it cannot share the settings of those of its kind that are
    /// there, it gets its own ones under a name, which comes back too.
    fn with_own_place<T>(
        &mut self,
        id: &str,
        read: impl Fn(&mut Self, &mut flows::Graph) -> T,
        graph: &mut flows::Graph,
    ) -> (T, Option<String>) {
        let mut trial = Self::new(self.source);
        read(&mut trial, &mut flows::Graph::default());
        if !self.clashes(&trial) {
            return (read(self, graph), None);
        }
        let at = self.more.iter().position(|(_, own)| own.takes(&trial));
        let at = at.unwrap_or_else(|| {
            self.more
                .push((self.place_name(id), Self::new(self.source)));
            self.more.len() - 1
        });
        let mut own = std::mem::replace(&mut self.more[at].1, trial);
        self.swap_sources(&mut own);
        let out = read(self, graph);
        self.swap_sources(&mut own);
        self.more[at].1 = own;
        (out, Some(self.more[at].0.clone()))
    }

    /// A name for the settings of one more source that is free.
    fn place_name(&self, id: &str) -> String {
        let fits = |c: char| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '-'
            }
        };
        let plain: String = id.chars().map(fits).take(56).collect();
        let plain = plain.trim_matches('-');
        let plain = if plain.is_empty() { "more" } else { plain };
        let is_free = |name: &String| self.more.iter().all(|(known, _)| known != name);
        let others = (2..).map(|n| format!("{plain}-{n}"));
        let mut names = std::iter::once(plain.to_owned()).chain(others);
        names.find(is_free).unwrap_or_default()
    }

    /// Whether `new` is a source of a kind that is here, with the same address.
    fn takes(&self, new: &Self) -> bool {
        let same = |a: &str, b: &str| !a.is_empty() && a == b;
        let both = |a: bool, b: bool| a && b;
        let syslog = self.syslog.as_ref().zip(new.syslog.as_ref());
        let statsd = self.statsd.as_ref().zip(new.statsd.as_ref());
        let is_there = syslog
            .is_some_and(|(a, b)| same(&a.udp_addr, &b.udp_addr) || same(&a.tcp_addr, &b.tcp_addr))
            || statsd.is_some_and(|(a, b)| {
                same(&a.udp_addr, &b.udp_addr) || same(&a.tcp_addr, &b.tcp_addr)
            })
            || both(self.http.is_some(), new.http.is_some())
            || both(self.kafka.is_some(), new.kafka.is_some())
            || both(self.fluent.is_some(), new.fluent.is_some())
            || both(self.nats.is_some(), new.nats.is_some())
            || both(self.s3_sqs.is_some(), new.s3_sqs.is_some())
            || new
                .sections
                .iter()
                .any(|(name, _)| self.sections.iter().any(|(known, _)| known == name));
        is_there && !self.clashes(new)
    }

    fn swap_sources(&mut self, other: &mut Self) {
        std::mem::swap(&mut self.syslog, &mut other.syslog);
        std::mem::swap(&mut self.http, &mut other.http);
        std::mem::swap(&mut self.kafka, &mut other.kafka);
        std::mem::swap(&mut self.files, &mut other.files);
        std::mem::swap(&mut self.statsd, &mut other.statsd);
        std::mem::swap(&mut self.fluent, &mut other.fluent);
        std::mem::swap(&mut self.nats, &mut other.nats);
        std::mem::swap(&mut self.s3_sqs, &mut other.s3_sqs);
        std::mem::swap(&mut self.prometheus_scrape, &mut other.prometheus_scrape);
        std::mem::swap(&mut self.sections, &mut other.sections);
    }

    /// Whether a source of `new` has another address than the one of its kind here, or reads
    /// something else.
    fn clashes(&self, new: &Self) -> bool {
        /// What a machine has only once.
        const ONCE: [&str; 3] = [
            "sources.host_metrics",
            "sources.journald",
            "sources.k8s_events",
        ];
        let other = |a: &str, b: &str| !a.is_empty() && !b.is_empty() && a != b;
        let syslog = self.syslog.as_ref().zip(new.syslog.as_ref());
        let http = self.http.as_ref().zip(new.http.as_ref());
        let kafka = self.kafka.as_ref().zip(new.kafka.as_ref());
        let statsd = self.statsd.as_ref().zip(new.statsd.as_ref());
        let fluent = self.fluent.as_ref().zip(new.fluent.as_ref());
        let nats = self.nats.as_ref().zip(new.nats.as_ref());
        let s3_sqs = self.s3_sqs.as_ref().zip(new.s3_sqs.as_ref());
        let sections = new.sections.iter().any(|(name, settings)| {
            let known = self.sections.iter().find(|(known, _)| known == name);
            let value = |key: &str| {
                let mut known = known.iter().flat_map(|(_, settings)| settings);
                known.find(|(known, _)| *known == key).map(|(_, v)| v)
            };
            let is_other = |(key, now): &(&str, String)| value(key).is_some_and(|v| v != now);
            !ONCE.contains(name) && settings.iter().any(is_other)
        });
        syslog.is_some_and(|(a, b)| {
            other(&a.udp_addr, &b.udp_addr) || other(&a.tcp_addr, &b.tcp_addr)
        }) || http.is_some_and(|(a, b)| other(&a.addr, &b.addr))
            || kafka.is_some_and(|(a, b)| {
                // (one without brokers is only a reminder)
                let is_whole = !a.brokers.is_empty() && !b.brokers.is_empty();
                let differs = a.brokers != b.brokers || a.consumer_group != b.consumer_group;
                is_whole && (differs || a.more != b.more)
            })
            || statsd.is_some_and(|(a, b)| {
                other(&a.udp_addr, &b.udp_addr) || other(&a.tcp_addr, &b.tcp_addr)
            })
            || fluent.is_some_and(|(a, b)| other(&a.addr, &b.addr))
            || nats.is_some_and(|(a, b)| other(&a.addr, &b.addr))
            || s3_sqs.is_some_and(|(a, b)| other(&a.sqs_queue_url, &b.sqs_queue_url))
            || sections
    }

    /// What is in the file with a program that a step names.
    fn program(&self, path: &str) -> Option<String> {
        let name = Path::new(path).file_name()?;
        let mut all = self.programs.iter();
        let found = all.find(|(known, _)| known.file_name() == Some(name))?;
        Some(found.1.clone())
    }

    /// One tree with the settings of all files.
    fn read(&mut self, files: &[(PathBuf, String)]) -> Result<Val, String> {
        let mut all = Val::Map(Vec::new());
        let files: Vec<&(PathBuf, String)> = match self.source {
            MigrateSource::Cribl => cribl::own_files(files, self)?,
            _ => files.iter().collect(),
        };
        let (programs, files): (Vec<_>, Vec<_>) = files
            .into_iter()
            .partition(|(path, _)| path.extension().is_some_and(|kind| kind == "vrl"));
        self.programs = programs.into_iter().cloned().collect();
        for (path, text) in files.iter().filter(|(_, text)| !text.trim().is_empty()) {
            let val = Val::of_file(path, text).map_err(|err| {
                if path.as_os_str().is_empty() {
                    err
                } else {
                    format!("{}: {err}", path.display())
                }
            })?;
            let val = match self.source {
                _ if files.len() == 1 => val,
                MigrateSource::Vector => vector::in_its_place(path, val),
                MigrateSource::Cribl => cribl::in_its_place(path, val),
                MigrateSource::Otel | MigrateSource::FluentBit => val,
            };
            // (a file with nothing but a list or a text is not one with settings)
            if val.as_map().is_some() || files.len() == 1 {
                let is_change = self.source == MigrateSource::Cribl
                    && path.components().any(|part| part.as_os_str() == "local");
                all = if files.len() == 1 {
                    val
                } else if is_change {
                    all.changed_by(val)
                } else {
                    all.merged(val)
                };
            }
        }
        if self.source != MigrateSource::Cribl {
            self.name_variables(&mut all);
        }
        Ok(all)
    }

    /// Write `${NAME}` as `env://NAME` where it is all of a value, and put in the defaults of
    /// others.
    fn name_variables(&mut self, val: &mut Val) {
        match val {
            Val::Map(entries) => {
                for (_, val) in entries {
                    self.name_variables(val);
                }
            }
            Val::Seq(items) => {
                for val in items {
                    self.name_variables(val);
                }
            }
            Val::Scalar(text) => {
                if let Some(new) = self.with_named_variables(text) {
                    *text = new;
                }
            }
        }
    }

    fn with_named_variables(&mut self, text: &str) -> Option<String> {
        let mut out = String::new();
        let mut rest = text;
        while let Some((before, after)) = rest.split_once("${") {
            let (inner, after) = after.split_once('}')?;
            out.push_str(before);
            let inner = inner.strip_prefix("env:").unwrap_or(inner);
            let end = inner.find(|c: char| !c.is_ascii_alphanumeric() && c != '_');
            let (name, default) = inner.split_at(end.unwrap_or(inner.len()));
            let default = default
                .strip_prefix(":-")
                .or_else(|| default.strip_prefix('-'));
            let is_whole = out.is_empty() && after.is_empty() && !name.is_empty();
            let is_set = || std::env::var_os(name).is_some();
            if let Some(default) = default.filter(|text| !is_whole || !text.is_empty() && !is_set())
            {
                out.push_str(default);
                self.warnings.push(format!(
                    "'${{{inner}}}': Hallow has no defaults for variables, so '{default}' stands there now; write env://{name} to use the variable"
                ));
            } else if is_whole {
                return Some(format!("env://{name}"));
            } else {
                let _ = write!(out, "${{{inner}}}");
            }
            rest = after;
        }
        out.push_str(rest);
        (out != text).then_some(out)
    }

    fn warn_once(&mut self, warning: &str) {
        if !self.warnings.iter().any(|known| known == warning) {
            self.warnings.push(warning.to_owned());
        }
    }

    fn unique_dest_name(&mut self, raw: &str) -> String {
        unique_name(&mut self.used_dest_names, raw, "dest")
    }

    fn unique_pipe_name(&mut self, raw: &str) -> String {
        unique_name(&mut self.used_pipe_names, raw, "pipeline")
    }

    fn unique_rule_name(&mut self, raw: &str) -> String {
        unique_name(&mut self.used_rule_names, raw, "rule")
    }

    /// The pipeline with no steps.
    fn as_it_is(&mut self) -> String {
        if let Some(known) = self.pipelines.iter().find(|pipe| pipe.steps.is_empty()) {
            return known.name.clone();
        }
        let name = self.unique_pipe_name("as_it_is");
        self.pipelines.push(MigratedPipeline {
            name: name.clone(),
            ..MigratedPipeline::default()
        });
        name
    }

    fn add_files(&mut self, paths: Vec<String>) {
        let files = self.files.get_or_insert_default();
        for path in paths {
            if !files.paths.contains(&path) {
                files.paths.push(path);
            }
        }
        files.enabled = !files.paths.is_empty();
    }

    fn add_kafka(&mut self, new: MigratedKafka) {
        let Some(known) = self.kafka.as_mut() else {
            self.kafka = Some(new);
            return;
        };
        // (one without brokers is only a reminder)
        if known.brokers.is_empty() {
            *known = new;
            return;
        }
        if new.brokers.is_empty() {
            return;
        }
        for topic in new.topics {
            if !known.topics.contains(&topic) {
                known.topics.push(topic);
            }
        }
        known.enabled |= new.enabled;
    }

    fn section(&mut self, name: &'static str, settings: Vec<(&'static str, String)>) {
        let Some((_, known)) = self.sections.iter_mut().find(|(known, _)| *known == name) else {
            self.sections.push((name, settings));
            return;
        };
        for (key, value) in settings {
            match known.iter().find(|(known, _)| *known == key) {
                None => known.push((key, value)),
                Some((_, first)) if *first == value => {}
                Some((_, first)) => self.warnings.push(format!(
                    "[{name}] is there once in Hallow, so its {key} is {first}, not also {value}"
                )),
            }
        }
    }

    /// Send logs to destinations: those of one signal, those with one output, or all.
    fn route_to(
        &mut self,
        name: &str,
        match_signal: &'static str,
        match_output: &str,
        targets: &BTreeSet<String>,
    ) {
        if targets.is_empty() {
            return;
        }
        self.dest_routes.push(MigratedDestRoute {
            name: name.to_owned(),
            match_signal,
            match_output: match_output.to_owned(),
            targets: targets.iter().cloned().collect(),
        });
    }

    fn set_ingress_grpc(&mut self, raw: &str) {
        let Some(addr) = normalize_socket_addr(raw, 4317) else {
            self.warnings.push(format!(
                "could not parse OTLP gRPC address '{raw}'; keeping default ingress.grpc_addr"
            ));
            return;
        };
        if addr_port(&addr) == Some(9090) || self.http_addr.as_deref() == Some(addr.as_str()) {
            self.warnings.push(format!(
                "OTLP gRPC address '{addr}' collides with another listener; keeping default 0.0.0.0:4317"
            ));
            return;
        }
        self.grpc_addr = Some(addr);
    }

    fn set_ingress_http(&mut self, raw: &str) {
        let Some(addr) = normalize_socket_addr(raw, 4318) else {
            self.warnings.push(format!(
                "could not parse OTLP HTTP address '{raw}'; keeping default ingress.http_addr"
            ));
            return;
        };
        if addr_port(&addr) == Some(9090)
            || self.grpc_addr.as_deref() == Some(addr.as_str())
            || (self.grpc_addr.is_none() && addr_port(&addr) == Some(4317))
        {
            self.warnings.push(format!(
                "OTLP HTTP address '{addr}' collides with another listener; keeping default 0.0.0.0:4318"
            ));
            return;
        }
        self.http_addr = Some(addr);
    }

    fn render_toml(&self) -> String {
        let mut out = String::with_capacity(1024);
        let _ = writeln!(
            out,
            "# Generated by `hallow migrate --from {}`",
            self.source.as_str()
        );
        let _ = writeln!(
            out,
            "# Validate with `hallow validate -c <file>` before deploying.\n"
        );

        self.render_core_sections(&mut out);
        self.render_sources(&mut out);
        self.render_pipelines(&mut out);
        self.render_destinations(&mut out);
        out
    }

    fn render_warnings(&self, out: &mut String) {
        if !self.warnings.is_empty() {
            out.push_str("# --- Migration Warnings ---\n");
            for w in &self.warnings {
                for line in w.lines() {
                    let _ = writeln!(out, "# WARNING: {line}");
                }
            }
        }
    }

    fn render_core_sections(&self, out: &mut String) {
        if self.grpc_addr.is_some() || self.http_addr.is_some() || !self.ingress_notes.is_empty() {
            out.push_str("[ingress]\n");
            for note in &self.ingress_notes {
                let _ = writeln!(out, "# {note}");
            }
            if let Some(ref g) = self.grpc_addr {
                let _ = writeln!(out, "grpc_addr = {}", toml_quote(g));
            }
            if let Some(ref h) = self.http_addr {
                let _ = writeln!(out, "http_addr = {}", toml_quote(h));
            }
            out.push('\n');
        }

        if self.max_trace_mem.is_some() || self.decision_wait.is_some() {
            out.push_str("[arena]\n");
            if let Some(ref mem) = self.max_trace_mem {
                let _ = writeln!(out, "max_trace_mem = {}", toml_quote(mem));
            }
            if let Some(ref wait) = self.decision_wait {
                let _ = writeln!(out, "decision_wait = {}", toml_quote(wait));
            }
            out.push('\n');
        }

        if self.keep_errors.is_some()
            || self.latency_threshold.is_some()
            || self.probabilistic_rate.is_some()
            || self.target_traces_per_sec.is_some()
        {
            out.push_str("[sampling]\n");
            if let Some(v) = self.keep_errors {
                let _ = writeln!(out, "keep_errors = {v}");
            }
            if let Some(ref lat) = self.latency_threshold {
                let _ = writeln!(out, "latency_threshold = {}", toml_quote(lat));
            }
            if let Some(ref rate) = self.probabilistic_rate {
                let _ = writeln!(out, "probabilistic_rate = {rate}");
            }
            if let Some(tps) = self.target_traces_per_sec {
                let _ = writeln!(out, "target_traces_per_sec = {tps}");
            }
            out.push('\n');
        }

        if !self.destinations.is_empty() {
            out.push_str(
                "# (everything goes to the destinations below)\n[hot_export]\nenabled = false\n\n",
            );
        }

        if self.pii_enabled {
            out.push_str("[pii]\nenabled = true\n\n");
            for rule in &self.pii_custom_rules {
                out.push_str("[[pii.custom_rules]]\n");
                let _ = writeln!(out, "name = {}", toml_quote(&rule.name));
                let _ = writeln!(out, "pattern = {}", toml_quote(&rule.pattern));
                let _ = writeln!(out, "action = {}", toml_quote(rule.action));
                if !rule.replacement.is_empty() {
                    let _ = writeln!(out, "replacement = {}", toml_quote(&rule.replacement));
                }
                out.push('\n');
            }
        }
    }

    fn render_sources(&self, out: &mut String) {
        if let Some(ref s) = self.syslog {
            out.push_str("[sources.syslog]\nenabled = true\n");
            let _ = writeln!(out, "udp_addr = {}", toml_quote(&s.udp_addr));
            let _ = writeln!(out, "tcp_addr = {}", toml_quote(&s.tcp_addr));
            if !s.default_service.is_empty() {
                let _ = writeln!(out, "default_service = {}", toml_quote(&s.default_service));
            }
            out.push('\n');
        }
        if let Some(ref h) = self.http {
            out.push_str("[sources.http]\nenabled = true\n");
            let _ = writeln!(out, "addr = {}", toml_quote(&h.addr));
            if !h.splunk_hec_token_env.is_empty() {
                let _ = writeln!(
                    out,
                    "splunk_hec_token_env = {}",
                    toml_quote(&h.splunk_hec_token_env)
                );
            }
            if !h.datadog_api_key_env.is_empty() {
                let _ = writeln!(
                    out,
                    "datadog_api_key_env = {}",
                    toml_quote(&h.datadog_api_key_env)
                );
            }
            out.push('\n');
        }
        if let Some(ref k) = self.kafka {
            let _ = writeln!(out, "[sources.kafka]\nenabled = {}", k.enabled);
            let _ = writeln!(out, "brokers = {}", toml_str_array(&k.brokers));
            let _ = writeln!(out, "topics = {}", toml_str_array(&k.topics));
            if !k.consumer_group.is_empty() {
                let _ = writeln!(out, "consumer_group = {}", toml_quote(&k.consumer_group));
            }
            if !k.start_offset.is_empty() {
                let _ = writeln!(out, "start_offset = {}", toml_quote(&k.start_offset));
            }
            for (key, value) in &k.more {
                let _ = writeln!(out, "{key} = {value}");
            }
            out.push('\n');
        }
        if let Some(ref f) = self.files {
            let _ = writeln!(out, "[sources.files]\nenabled = {}", f.enabled);
            let _ = writeln!(out, "paths = {}", toml_str_array(&f.paths));
            if !f.checkpoint_path.is_empty() {
                let _ = writeln!(out, "checkpoint_path = {}", toml_quote(&f.checkpoint_path));
            }
            if f.multiline {
                out.push_str("multiline = true\n");
            }
            if f.from_end {
                out.push_str("start_at_beginning = false\n");
            }
            out.push('\n');
        }
        if let Some(ref st) = self.statsd {
            out.push_str("[sources.statsd]\nenabled = true\n");
            let _ = writeln!(out, "udp_addr = {}", toml_quote(&st.udp_addr));
            let _ = writeln!(out, "tcp_addr = {}", toml_quote(&st.tcp_addr));
            out.push('\n');
        }
        if let Some(ref fl) = self.fluent {
            out.push_str("[sources.fluent]\nenabled = true\n");
            let _ = writeln!(out, "addr = {}", toml_quote(&fl.addr));
            out.push('\n');
        }
        if let Some(ref n) = self.nats {
            let _ = writeln!(out, "[sources.nats]\nenabled = {}", n.enabled);
            let _ = writeln!(out, "addr = {}", toml_quote(&n.addr));
            let _ = writeln!(out, "subjects = {}", toml_str_array(&n.subjects));
            out.push('\n');
        }
        if let Some(ref s3) = self.s3_sqs {
            let _ = writeln!(out, "[sources.s3_sqs]\nenabled = {}", s3.enabled);
            if !s3.sqs_queue_url.is_empty() {
                let _ = writeln!(out, "sqs_queue_url = {}", toml_quote(&s3.sqs_queue_url));
            }
            if !s3.region.is_empty() {
                let _ = writeln!(out, "region = {}", toml_quote(&s3.region));
            }
            out.push('\n');
        }
        self.render_metric_sources(out);
        for (name, settings) in &self.sections {
            let _ = writeln!(out, "[{name}]");
            for (key, value) in settings {
                let _ = writeln!(out, "{key} = {value}");
            }
            out.push('\n');
        }
        for (name, more) in &self.more {
            let mut text = String::new();
            more.render_sources(&mut text);
            out.push_str(&text.replace("[sources.", &format!("[sources.more.{name}.")));
        }
    }

    fn render_metric_sources(&self, out: &mut String) {
        if let Some(ref ps) = self.prometheus_scrape {
            let _ = writeln!(out, "[sources.prometheus_scrape]\nenabled = {}", ps.enabled);
            if ps.scrape_interval_ms > 0 {
                let _ = writeln!(out, "scrape_interval_ms = {}", ps.scrape_interval_ms);
                if ps.scrape_interval_ms < 5_000 {
                    let _ = writeln!(out, "scrape_timeout_ms = {}", ps.scrape_interval_ms);
                }
            }
            if ps.kubernetes_sd {
                out.push_str("kubernetes_sd = true\n");
            }
            out.push('\n');
            for (url, job) in &ps.targets {
                out.push_str("[[sources.prometheus_scrape.targets]]\n");
                let _ = writeln!(out, "url = {}", toml_quote(url));
                if !job.is_empty() {
                    let _ = writeln!(out, "job = {}", toml_quote(job));
                }
                out.push('\n');
            }
        }
    }

    fn render_pipelines(&self, out: &mut String) {
        if self.pipelines.is_empty() && self.pipe_routes.is_empty() {
            return;
        }
        out.push_str("[pipelines]\nenabled = true\n\n");
        if self.pipe_routes.is_empty() {
            for (idx, pipe) in self.pipelines.iter().enumerate() {
                let is_last = idx + 1 == self.pipelines.len();
                out.push_str("[[pipelines.routes]]\n");
                let _ = writeln!(
                    out,
                    "name = {}",
                    toml_quote(&format!("route_{}", pipe.name))
                );
                out.push_str("filter = \"true\"\n");
                let _ = writeln!(out, "pipeline = {}", toml_quote(&pipe.name));
                let _ = writeln!(out, "final_route = {is_last}\n");
            }
        } else {
            for route in &self.pipe_routes {
                out.push_str("[[pipelines.routes]]\n");
                let _ = writeln!(out, "name = {}", toml_quote(&route.name));
                let _ = writeln!(out, "filter = {}", toml_quote(&route.filter));
                let _ = writeln!(out, "pipeline = {}", toml_quote(&route.pipeline));
                if !route.output.is_empty() {
                    let _ = writeln!(out, "output = {}", toml_quote(&route.output));
                }
                if route.copy {
                    out.push_str("copy = true\n");
                }
                let _ = writeln!(out, "final_route = {}\n", route.final_route);
            }
        }
        for pipe in &self.pipelines {
            if !pipe.from.is_empty() {
                let _ = writeln!(out, "# from {}", pipe.from.replace(char::is_control, " "));
            }
            out.push_str("[[pipelines.pipelines]]\n");
            let _ = writeln!(out, "name = {}", toml_quote(&pipe.name));
            out.push_str("steps = [\n");
            for step in &pipe.steps {
                out.push_str("  ");
                render_step(out, step);
                out.push_str(",\n");
            }
            out.push_str("]\n\n");
        }
    }

    fn render_destinations(&self, out: &mut String) {
        if self.destinations.is_empty() {
            return;
        }
        out.push_str("[destinations]\nenabled = true\n\n");
        for d in &self.destinations {
            out.push_str("[[destinations.destinations]]\n");
            let _ = writeln!(out, "name = {}", toml_quote(&d.name));
            let _ = writeln!(out, "kind = {}", toml_quote(d.kind));
            if !d.endpoint.is_empty() {
                let _ = writeln!(out, "endpoint = {}", toml_quote(&d.endpoint));
            }
            if !d.brokers.is_empty() {
                let _ = writeln!(out, "brokers = {}", toml_str_array(&d.brokers));
            }
            if !d.database.is_empty() {
                let _ = writeln!(out, "database = {}", toml_quote(&d.database));
            }
            if !d.table.is_empty() {
                let _ = writeln!(out, "table = {}", toml_quote(&d.table));
            }
            if !d.index.is_empty() {
                let _ = writeln!(out, "index = {}", toml_quote(&d.index));
            }
            if !d.topic.is_empty() {
                let _ = writeln!(out, "topic = {}", toml_quote(&d.topic));
            }
            if !d.syslog_protocol.is_empty() {
                let _ = writeln!(out, "syslog_protocol = {}", toml_quote(&d.syslog_protocol));
            }
            if !d.compression.is_empty() {
                let _ = writeln!(out, "compression = {}", toml_quote(&d.compression));
            }
            if !d.token_env.is_empty() {
                let _ = writeln!(out, "token_env = {}", toml_quote(&d.token_env));
            } else if !d.token.is_empty() {
                let _ = writeln!(out, "token = {}", toml_quote(&d.token));
            }
            if !d.username.is_empty() {
                let _ = writeln!(out, "username = {}", toml_quote(&d.username));
            }
            if !d.password_env.is_empty() {
                let _ = writeln!(out, "password_env = {}", toml_quote(&d.password_env));
            } else if !d.password.is_empty() {
                let _ = writeln!(out, "password = {}", toml_quote(&d.password));
            }
            if !d.wal_mode.is_empty() {
                let _ = writeln!(out, "wal_mode = {}", toml_quote(d.wal_mode));
                let _ = writeln!(out, "wal_dir = {}", toml_quote(&d.wal_dir));
                let _ = writeln!(out, "wal_max_bytes = {}", toml_quote(&d.wal_max_bytes));
            }
            for (key, value) in &d.more {
                let _ = writeln!(out, "{key} = {value}");
            }
            let table = |pairs: Vec<String>| format!("{{ {} }}", pairs.join(", "));
            if !d.headers.is_empty() {
                let each = d.headers.iter();
                let pairs = each
                    .map(|(name, value)| format!("{} = {}", toml_quote(name), toml_quote(value)));
                let _ = writeln!(out, "extra_headers = {}", table(pairs.collect()));
            }
            if !d.tls.is_empty() {
                let each = d.tls.iter();
                let pairs = each.map(|(name, path)| format!("{name} = {}", toml_quote(path)));
                let _ = writeln!(out, "tls = {}", table(pairs.collect()));
            }
            out.push('\n');
        }
        for route in &self.dest_routes {
            out.push_str("[[destinations.routes]]\n");
            let _ = writeln!(out, "name = {}", toml_quote(&route.name));
            for (key, value) in [
                ("match_signal", route.match_signal),
                ("match_output", &route.match_output),
            ] {
                if !value.is_empty() {
                    let _ = writeln!(out, "{key} = {}", toml_quote(value));
                }
            }
            let _ = writeln!(out, "targets = {}", toml_str_array(&route.targets));
            out.push_str("pool_mode = \"fanout\"\nfinal_route = false\n\n");
        }
    }
}

/// Keep a part of the logs, from 0 to 1. Hallow keeps one of so many.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn keep_share(share: f64, key_field: String, what: &str, ir: &mut MigratedConfig) -> MigratedStep {
    if share <= 0.0 {
        return MigratedStep::DropEvent;
    }
    let rate = (1.0 / share).round().max(1.0) as u32;
    let kept = 1.0 / f64::from(rate);
    if (kept - share).abs() > share * 0.05 {
        ir.warnings.push(format!(
            "{what} keeps {:.0}% of the logs; Hallow keeps one of so many, so it keeps {:.0}%",
            share * 100.0,
            kept * 100.0
        ));
    }
    MigratedStep::Sample { rate, key_field }
}

fn render_optional_source_step(out: &mut String, kind: &str, source: &str) {
    if source.is_empty() {
        let _ = write!(out, "{{ type = \"{kind}\" }}");
    } else {
        let _ = write!(
            out,
            "{{ type = \"{kind}\", source = {} }}",
            toml_quote(source)
        );
    }
}

#[allow(clippy::too_many_lines)]
fn render_step(out: &mut String, step: &MigratedStep) {
    match step {
        MigratedStep::ParseJson {
            source,
            as_log,
            keeps_text,
            into,
        } => {
            out.push_str("{ type = \"parse_json\"");
            if *as_log {
                out.push_str(", as_log = true, text = \"message\"");
                if !keeps_text {
                    out.push_str(", keep_text = false");
                }
            }
            for (key, value) in [("source", source), ("into", into)] {
                if !value.is_empty() {
                    let _ = write!(out, ", {key} = {}", toml_quote(value));
                }
            }
            out.push_str(" }");
        }
        MigratedStep::ParseKv { source } => render_optional_source_step(out, "parse_kv", source),
        MigratedStep::ParseCsv {
            source,
            headers,
            delimiter,
        } => {
            out.push_str("{ type = \"parse_csv\"");
            if !source.is_empty() {
                let _ = write!(out, ", source = {}", toml_quote(source));
            }
            if !headers.is_empty() {
                let _ = write!(out, ", headers = {}", toml_str_array(headers));
            }
            if *delimiter != ',' {
                let _ = write!(out, ", delimiter = {}", toml_quote(&delimiter.to_string()));
            }
            out.push_str(" }");
        }
        MigratedStep::ParseSyslog { source } => {
            render_optional_source_step(out, "parse_syslog", source);
        }
        MigratedStep::ParseCef { source } => render_optional_source_step(out, "parse_cef", source),
        MigratedStep::ParseLeef { source } => {
            render_optional_source_step(out, "parse_leef", source);
        }
        MigratedStep::ParseXml { source } => render_optional_source_step(out, "parse_xml", source),
        MigratedStep::RegexExtract {
            source,
            pattern,
            fields,
        } => {
            out.push_str("{ type = \"regex_extract\"");
            if !source.is_empty() {
                let _ = write!(out, ", source = {}", toml_quote(source));
            }
            let _ = write!(
                out,
                ", pattern = {}, fields = {} }}",
                toml_quote(pattern),
                toml_str_array(fields)
            );
        }
        MigratedStep::AutoTimestamp { field } => {
            if field.is_empty() {
                out.push_str("{ type = \"auto_timestamp\" }");
            } else {
                let _ = write!(
                    out,
                    "{{ type = \"auto_timestamp\", field = {} }}",
                    toml_quote(field)
                );
            }
        }
        MigratedStep::Filter {
            expr,
            drop_on_false,
        } => {
            let _ = write!(
                out,
                "{{ type = \"filter\", expr = {}, drop_on_false = {drop_on_false} }}",
                toml_quote(expr)
            );
        }
        MigratedStep::When {
            expr,
            steps,
            otherwise,
        } => {
            let _ = write!(out, "{{ type = \"when\", expr = {}", toml_quote(expr));
            for (key, steps) in [("steps", steps), ("otherwise", otherwise)] {
                if !steps.is_empty() {
                    let _ = write!(out, ", {key} = [");
                    for (idx, step) in steps.iter().enumerate() {
                        out.push_str(if idx == 0 { "" } else { ", " });
                        render_step(out, step);
                    }
                    out.push(']');
                }
            }
            out.push_str(" }");
        }
        MigratedStep::DropEvent => out.push_str("{ type = \"drop_event\" }"),
        MigratedStep::Set { field, value } => {
            let _ = write!(
                out,
                "{{ type = \"set\", field = {}, value = {} }}",
                toml_quote(field),
                toml_quote(value)
            );
        }
        MigratedStep::Eval { field, expr } => {
            let _ = write!(
                out,
                "{{ type = \"eval\", field = {}, expr = {} }}",
                toml_quote(field),
                toml_quote(expr)
            );
        }
        MigratedStep::Rename { from, to } => {
            let _ = write!(
                out,
                "{{ type = \"rename\", from = {}, to = {} }}",
                toml_quote(from),
                toml_quote(to)
            );
        }
        MigratedStep::CopyField { from, to } => {
            let _ = write!(
                out,
                "{{ type = \"copy_field\", from = {}, to = {} }}",
                toml_quote(from),
                toml_quote(to)
            );
        }
        MigratedStep::DropFields { fields } => {
            let _ = write!(
                out,
                "{{ type = \"drop_fields\", fields = {} }}",
                toml_str_array(fields)
            );
        }
        MigratedStep::KeepFields { fields } => {
            let _ = write!(
                out,
                "{{ type = \"keep_fields\", fields = {} }}",
                toml_str_array(fields)
            );
        }
        MigratedStep::SerializeJson { target_field } => {
            if target_field.is_empty() {
                out.push_str("{ type = \"serialize_json\", nested = true }");
            } else {
                let _ = write!(
                    out,
                    "{{ type = \"serialize_json\", target_field = {}, nested = true }}",
                    toml_quote(target_field)
                );
            }
        }
        MigratedStep::SerializeKv { target_field } => {
            if target_field.is_empty() {
                out.push_str("{ type = \"serialize_kv\" }");
            } else {
                let _ = write!(
                    out,
                    "{{ type = \"serialize_kv\", target_field = {} }}",
                    toml_quote(target_field)
                );
            }
        }
        MigratedStep::RedactPii => out.push_str("{ type = \"redact_pii\" }"),
        MigratedStep::Sample { rate, key_field } => {
            out.push_str("{ type = \"sample\"");
            let _ = write!(out, ", rate = {rate}");
            if !key_field.is_empty() {
                let _ = write!(out, ", key_field = {}", toml_quote(key_field));
            }
            out.push_str(" }");
        }
        MigratedStep::Suppress {
            key_field,
            window_ms,
            max_keys,
        } => {
            let _ = write!(
                out,
                "{{ type = \"suppress\", key_field = {}, window_ms = {window_ms}",
                toml_quote(key_field)
            );
            if let Some(mk) = max_keys {
                let _ = write!(out, ", max_keys = {mk}");
            }
            out.push_str(" }");
        }
        MigratedStep::Correlate { key_field } => {
            let _ = write!(
                out,
                "{{ type = \"correlate\", key_field = {} }}",
                toml_quote(key_field)
            );
        }
        MigratedStep::AggregateMetric {
            metric_name,
            kind,
            value_field,
            group_by,
        } => {
            let _ = write!(
                out,
                "{{ type = \"aggregate_metric\", metric_name = {}, kind = \"{kind}\"",
                toml_quote(metric_name)
            );
            if !value_field.is_empty() {
                let _ = write!(out, ", value_field = {}", toml_quote(value_field));
            }
            let _ = write!(out, ", group_by = {} }}", toml_str_array(group_by));
        }
    }
}

// ============================================================================
// Shared String, Secret, Address & Validation Helpers
// ============================================================================

/// `raw` as a name that is not taken yet.
fn unique_name(taken: &mut BTreeSet<String>, raw: &str, fallback: &str) -> String {
    let base = sanitize_ident(raw, fallback);
    let more = (2u32..).map(|n| format!("{base}_{n}"));
    let mut candidates = std::iter::once(base.clone()).chain(more);
    let free = candidates.find(|name| !taken.contains(name));
    let name = free.unwrap_or(base);
    taken.insert(name.clone());
    name
}

/// Put the values of variables into the texts that they are only a part of, because Hallow reads
/// `env://NAME` as a whole value. Returns also the names of those, and of the ones that are not set.
fn fill_in_variables(
    toml: &str,
    mut value_of: impl FnMut(&str) -> Option<String>,
) -> (String, BTreeSet<String>, BTreeSet<String>) {
    let (mut used, mut missing) = (BTreeSet::new(), BTreeSet::new());
    let mut out = String::with_capacity(toml.len());
    let mut rest = toml;
    while let Some(at) = [rest.find("env://"), rest.find("${")]
        .into_iter()
        .flatten()
        .min()
    {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let is_reference = rest.starts_with("env://");
        let start = if is_reference { "env://" } else { "${" };
        let after = &rest[start.len()..];
        let end = after.find(|c: char| !c.is_ascii_alphanumeric() && c != '_');
        let (name, after) = after.split_at(end.unwrap_or(after.len()));
        let is_whole = if is_reference {
            out.ends_with('"') && after.starts_with('"')
        } else {
            !after.starts_with('}')
        };
        let value = Some(name).filter(|name| !is_whole && !name.is_empty());
        match value.map(|name| (name, value_of(name))) {
            Some((name, Some(value))) => {
                used.insert(name.to_owned());
                out.push_str(toml_quote(&value).trim_matches('"'));
                rest = after.strip_prefix('}').unwrap_or(after);
            }
            other => {
                missing.extend(other.map(|(name, _)| name.to_owned()));
                out.push_str(start);
                rest = &rest[start.len()..];
            }
        }
    }
    out.push_str(rest);
    (out, used, missing)
}

/// The bytes in `5GB`, `500M` or `1024`.
fn bytes_in(size: &str) -> Option<u64> {
    let size = size.trim().to_ascii_uppercase();
    let end = size.find(|c: char| !c.is_ascii_digit());
    let (number, unit) = size.split_at(end.unwrap_or(size.len()));
    let shift = match unit.trim().trim_end_matches('B').trim_end_matches('I') {
        "" => 0,
        "K" => 10,
        "M" => 20,
        "G" => 30,
        "T" => 40,
        _ => return None,
    };
    number.parse::<u64>().ok()?.checked_mul(1 << shift)
}

/// Whether a variable with this name may have something that should not stand in a file.
fn is_secret(name: &str) -> bool {
    let name = name.to_ascii_uppercase();
    [
        "TOKEN",
        "SECRET",
        "PASS",
        "PWD",
        "KEY",
        "CREDENTIAL",
        "AUTH",
    ]
    .iter()
    .any(|word| name.contains(word))
}

fn split_csv_values(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

fn split_two_tokens(raw: &str) -> Option<(&str, &str)> {
    let t = raw.trim();
    let pos = t.find(|c: char| c.is_ascii_whitespace())?;
    let first = t[..pos].trim();
    let rest = t[pos..].trim();
    if first.is_empty() || rest.is_empty() {
        None
    } else {
        Some((first, rest))
    }
}

fn extract_env_var(raw: &str) -> Option<String> {
    let t = raw.trim();
    if let Some(name) = t.strip_prefix("env://") {
        return Some(name.to_owned());
    }
    let inner = t
        .strip_prefix("${env:")
        .or_else(|| t.strip_prefix("${"))
        .and_then(|s| s.strip_suffix('}'))?;
    let name = inner.split(':').next().unwrap_or(inner).trim();
    if !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        Some(name.to_owned())
    } else {
        None
    }
}

fn assign_secret(
    raw: &str,
    literal_out: &mut String,
    env_out: &mut String,
    label: &str,
    ir: &mut MigratedConfig,
) {
    if let Some(env_name) = extract_env_var(raw) {
        *env_out = env_name;
    } else if !raw.trim().is_empty() {
        raw.trim().clone_into(literal_out);
        ir.warnings.push(format!(
            "destination '{label}' contains a literal credential; move it to an environment variable (*_env) before production deployment"
        ));
    }
}

fn normalize_compression(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "gzip" | "gz" => "gzip".to_owned(),
        "zstd" => "zstd".to_owned(),
        "snappy" => "snappy".to_owned(),
        _ => "none".to_owned(),
    }
}

fn strip_scheme(raw: &str) -> &str {
    let t = raw.trim();
    if let Some((_, rest)) = t.split_once("://") {
        rest
    } else {
        t
    }
}

fn ensure_http_scheme(raw: &str, prefer_https: bool) -> String {
    let t = raw.trim();
    if t.starts_with("http://") || t.starts_with("https://") {
        t.to_owned()
    } else if prefer_https {
        format!("https://{t}")
    } else {
        format!("http://{t}")
    }
}

fn normalize_socket_addr(raw: &str, default_port: u16) -> Option<String> {
    let cleaned = strip_scheme(raw).split('/').next()?.trim();
    if cleaned.is_empty() {
        return None;
    }
    let candidate = if let Some(port) = cleaned.strip_prefix(':') {
        format!("0.0.0.0:{port}")
    } else if let Some(rest) = cleaned.strip_prefix("localhost:") {
        format!("127.0.0.1:{rest}")
    } else if cleaned.eq_ignore_ascii_case("localhost") {
        format!("127.0.0.1:{default_port}")
    } else if !cleaned.contains(':') {
        format!("{cleaned}:{default_port}")
    } else {
        cleaned.to_owned()
    };
    candidate.parse::<SocketAddr>().ok().map(|a| a.to_string())
}

fn addr_port(addr: &str) -> Option<u16> {
    addr.parse::<SocketAddr>().ok().map(|s| s.port())
}

fn is_valid_human_duration(raw: &str) -> bool {
    let t = raw.trim();
    let split = t.find(|c: char| !c.is_ascii_digit()).unwrap_or(t.len());
    let (num, unit) = t.split_at(split);
    !num.is_empty() && num.parse::<u64>().is_ok() && matches!(unit.trim(), "ms" | "s" | "m" | "h")
}

fn sanitize_ident(raw: &str, fallback: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('_') {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        fallback.to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn toml_quote(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn toml_str_array(items: &[String]) -> String {
    let mut out = String::from("[");
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        out.push_str(&toml_quote(item));
    }
    out.push(']');
    out
}

/// A condition for the files that these patterns find, without those of `exclude`.
fn files_rule(include: &[String], exclude: &[String]) -> String {
    let one_of = |patterns: &[String]| {
        if let [path] = patterns
            && !path.contains(['*', '?', '[', '{'])
        {
            return format!("log.file.path == {}", toml_quote(path));
        }
        let each: Vec<String> = patterns.iter().map(|pattern| path_regex(pattern)).collect();
        let regex = match &each[..] {
            [one] => format!("^{one}$"),
            _ => format!("^({})$", each.join("|")),
        };
        format!("log.file.path ~= {}", toml_quote(&regex))
    };
    match (include.is_empty(), exclude.is_empty()) {
        (true, true) => "true".to_owned(),
        (false, true) => one_of(include),
        (true, false) => format!("!({})", one_of(exclude)),
        (false, false) => format!("{} && !({})", one_of(include), one_of(exclude)),
    }
}

/// A pattern for paths, such as `/var/log/**/*.log`, as a regular expression.
fn path_regex(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len() + 8);
    let mut rest = pattern;
    let mut depth = 0u32;
    while let Some(ch) = rest.chars().next() {
        if let Some(after) = rest.strip_prefix("**/") {
            out.push_str("(.*/)?");
            rest = after;
            continue;
        }
        if let Some(after) = rest.strip_prefix("**") {
            out.push_str(".*");
            rest = after;
            continue;
        }
        rest = &rest[ch.len_utf8()..];
        match ch {
            '*' => out.push_str("[^/]*"),
            '?' => out.push_str("[^/]"),
            '[' => {
                let Some((class, after)) = rest.split_once(']') else {
                    out.push_str("\\[");
                    continue;
                };
                let class = class
                    .strip_prefix('!')
                    .map_or_else(|| class.to_owned(), |others| format!("^{others}"));
                let _ = write!(out, "[{class}]");
                rest = after;
            }
            '{' if rest.contains('}') => {
                out.push('(');
                depth += 1;
            }
            '}' if depth > 0 => {
                out.push(')');
                depth -= 1;
            }
            ',' if depth > 0 => out.push('|'),
            _ => out.push_str(&escape_regex_literal(ch.encode_utf8(&mut [0; 4]))),
        }
    }
    out
}

/// A regular expression with names for its groups, and these names. The groups that have none
/// catch nothing.
fn parse_named_groups(pattern: &str) -> Option<(String, Vec<String>)> {
    regex_groups(pattern, false)
}

/// Like [`parse_named_groups`], but with `name_all` the groups with no name are `group_2` and so on.
fn regex_groups(pattern: &str, name_all: bool) -> Option<(String, Vec<String>)> {
    let mut out = String::with_capacity(pattern.len() + 8);
    let mut fields: Vec<String> = Vec::new();
    let mut in_class = false;
    let mut rest = pattern;
    while let Some(ch) = rest.chars().next() {
        rest = &rest[ch.len_utf8()..];
        if ch != '(' || in_class {
            in_class = match ch {
                '[' => true,
                ']' => false,
                _ => in_class,
            };
            out.push(ch);
            if ch == '\\' {
                let next = rest.chars().next()?;
                out.push(next);
                rest = &rest[next.len_utf8()..];
            }
            continue;
        }
        let named = rest.strip_prefix("?P<").or_else(|| rest.strip_prefix("?<"));
        let named = named.and_then(|named| named.split_once('>'));
        let is_name = |name: &str| {
            let mut chars = name.chars();
            !name.is_empty() && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        };
        if let Some((name, after)) = named.filter(|(name, _)| is_name(name)) {
            fields.push(name.to_owned());
            let _ = write!(out, "(?P<{name}>");
            rest = after;
        } else if rest.starts_with('?') {
            out.push('(');
        } else if name_all {
            fields.push(format!("group_{}", fields.len() + 1));
            out.push('(');
        } else {
            out.push_str("(?:");
        }
    }
    (!fields.is_empty() && text_regex(&out).is_ok()).then_some((out, fields))
}

/// The text of one literal, such as `'it\'s'`.
fn unquote_single_js_literal(raw: &str) -> Option<String> {
    let text = raw.trim();
    let quote = text.chars().next().filter(|c| matches!(c, '\'' | '"'))?;
    let inner = text[1..].strip_suffix(quote)?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => out.push(match chars.next()? {
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                other => other,
            }),
            // (`'a' + 'b'` is more than one)
            _ if ch == quote => return None,
            _ => out.push(ch),
        }
    }
    Some(out)
}

fn escape_regex_literal(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if matches!(
            ch,
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_cribl;
#[cfg(test)]
mod tests_fluent;
#[cfg(test)]
mod tests_otel;
#[cfg(test)]
mod tests_vector;
