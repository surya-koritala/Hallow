#![forbid(unsafe_code)]
//! Native Rust configuration migration engine (`hallow migrate`).
//!
//! Converts existing telemetry agent configurations from:
//! - **Vector** (`TOML`, parsed via `toml::Value`)
//! - **`OpenTelemetry` Collector** (`YAML`, parsed via a built-in indentation-aware parser)
//! - **`Fluent Bit`** (`INI` `[INPUT]` / `[FILTER]` / `[OUTPUT]` sections)
//! - **Cribl Stream** (`YAML` standalone `pipeline.yml` or combined bundle)
//!
//! into clean, idiomatic `hallow.toml` configurations. Every emitted document is
//! validated through [`crate::config::HallowConfig::from_toml_str`] before returning,
//! guaranteeing that `hallow migrate` never produces an invalid configuration.

use crate::config::HallowConfig;
use crate::destinations::push_json_str;
use regex_automata::meta::Regex as MetaRegex;
use regex_automata::util::syntax;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::SocketAddr;

/// Supported external telemetry agent configuration formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrateSource {
    /// Vector TOML configuration (`[sources.*]`, `[transforms.*]`, `[sinks.*]`).
    Vector,
    /// `OpenTelemetry` Collector YAML (`receivers:`, `processors:`, `exporters:`).
    Otel,
    /// `Fluent Bit` classic INI (`[INPUT]`, `[FILTER]`, `[OUTPUT]`).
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
    /// Number of external sinks/exporters/outputs mapped (including `[cold_tap]` and `[hot_export]`).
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

/// Migrate a Vector TOML, `OpenTelemetry` Collector YAML, `Fluent Bit` INI, or Cribl Stream YAML
/// configuration into a strictly validated `hallow.toml` document.
///
/// # Errors
/// Returns an error string if the input is empty, syntactically malformed for `source`,
/// or if the generated configuration fails [`HallowConfig::from_toml_str`].
pub fn migrate_config(source: MigrateSource, input: &str) -> Result<MigrateReport, String> {
    if input.trim().is_empty() {
        return Err(format!(
            "cannot migrate empty {} configuration",
            source.as_str()
        ));
    }

    let mut ir = MigratedConfig::new(source);
    match source {
        MigrateSource::Vector => migrate_vector(input, &mut ir)?,
        MigrateSource::Otel => migrate_otel(input, &mut ir)?,
        MigrateSource::FluentBit => migrate_fluent_bit(input, &mut ir)?,
        MigrateSource::Cribl => migrate_cribl(input, &mut ir)?,
    }

    let toml = ir.render_toml();
    HallowConfig::from_toml_str(&toml)
        .map_err(|err| format!("internal migration validation error: {err}"))?;

    Ok(MigrateReport {
        toml,
        warnings: ir.warnings,
        mapped_sources: ir.mapped_sources,
        mapped_destinations: ir.mapped_destinations,
        mapped_transforms: ir.mapped_transforms,
    })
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
}

#[derive(Debug, Default)]
struct MigratedFiles {
    enabled: bool,
    paths: Vec<String>,
    checkpoint_path: String,
    multiline: bool,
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
struct MigratedColdTap {
    destination: String,
    region: String,
    endpoint: String,
}

#[derive(Debug, Default)]
struct MigratedHotExport {
    endpoint: String,
    protocol: String,
    headers: Vec<(String, String)>,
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
}

#[derive(Debug)]
struct MigratedPiiRule {
    name: String,
    pattern: String,
    action: &'static str,
    replacement: String,
}

#[derive(Debug)]
struct MigratedPipeRoute {
    name: String,
    filter: String,
    pipeline: String,
    output: String,
    final_route: bool,
}

#[derive(Debug)]
enum MigratedStep {
    ParseJson {
        source: String,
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
}

#[derive(Debug)]
struct MigratedPipeline {
    name: String,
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
    wal_max_bytes: &'static str,
}

#[derive(Debug)]
struct MigratedConfig {
    source: MigrateSource,
    grpc_addr: Option<String>,
    http_addr: Option<String>,
    ingress_notes: Vec<String>,
    max_trace_mem: Option<String>,
    decision_wait: Option<String>,
    keep_errors: Option<bool>,
    latency_threshold: Option<String>,
    probabilistic_rate: Option<String>,
    target_traces_per_sec: Option<u32>,
    hot_export: Option<MigratedHotExport>,
    cold_tap: Option<MigratedColdTap>,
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
    pipe_routes: Vec<MigratedPipeRoute>,
    pipelines: Vec<MigratedPipeline>,
    destinations: Vec<MigratedDest>,
    used_dest_names: BTreeSet<String>,
    used_pipe_names: BTreeSet<String>,
    warnings: Vec<String>,
    mapped_sources: usize,
    mapped_destinations: usize,
    mapped_transforms: usize,
}

impl MigratedConfig {
    const fn new(source: MigrateSource) -> Self {
        Self {
            source,
            grpc_addr: None,
            http_addr: None,
            ingress_notes: Vec::new(),
            max_trace_mem: None,
            decision_wait: None,
            keep_errors: None,
            latency_threshold: None,
            probabilistic_rate: None,
            target_traces_per_sec: None,
            hot_export: None,
            cold_tap: None,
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
            pipe_routes: Vec::new(),
            pipelines: Vec::new(),
            destinations: Vec::new(),
            used_dest_names: BTreeSet::new(),
            used_pipe_names: BTreeSet::new(),
            warnings: Vec::new(),
            mapped_sources: 0,
            mapped_destinations: 0,
            mapped_transforms: 0,
        }
    }

    fn unique_dest_name(&mut self, raw: &str) -> String {
        let base = sanitize_ident(raw, "dest");
        if self.used_dest_names.insert(base.clone()) {
            return base;
        }
        for suffix in 2u32..10_000 {
            let candidate = format!("{base}_{suffix}");
            if self.used_dest_names.insert(candidate.clone()) {
                return candidate;
            }
        }
        base
    }

    fn unique_pipe_name(&mut self, raw: &str) -> String {
        let base = sanitize_ident(raw, "pipeline");
        if self.used_pipe_names.insert(base.clone()) {
            return base;
        }
        for suffix in 2u32..10_000 {
            let candidate = format!("{base}_{suffix}");
            if self.used_pipe_names.insert(candidate.clone()) {
                return candidate;
            }
        }
        base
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

        if !self.warnings.is_empty() {
            out.push_str("# --- Migration Warnings ---\n");
            for w in &self.warnings {
                for line in w.lines() {
                    let _ = writeln!(out, "# WARNING: {line}");
                }
            }
        }
        out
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

        if let Some(ref hot) = self.hot_export {
            out.push_str("[hot_export]\nenabled = true\n");
            let _ = writeln!(out, "endpoint = {}", toml_quote(&hot.endpoint));
            if !hot.protocol.is_empty() {
                let _ = writeln!(out, "protocol = {}", toml_quote(&hot.protocol));
            }
            if !hot.headers.is_empty() {
                out.push_str("\n[hot_export.headers]\n");
                for (k, v) in &hot.headers {
                    let _ = writeln!(out, "{} = {}", toml_quote(k), toml_quote(v));
                }
            }
            out.push('\n');
        }

        if let Some(ref cold) = self.cold_tap {
            out.push_str("[cold_tap]\nenabled = true\n");
            let _ = writeln!(out, "destination = {}", toml_quote(&cold.destination));
            if !cold.region.is_empty() {
                let _ = writeln!(out, "region = {}", toml_quote(&cold.region));
            }
            if !cold.endpoint.is_empty() {
                let _ = writeln!(out, "endpoint = {}", toml_quote(&cold.endpoint));
            }
            out.push('\n');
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
        if let Some(ref ps) = self.prometheus_scrape {
            let _ = writeln!(out, "[sources.prometheus_scrape]\nenabled = {}", ps.enabled);
            if ps.scrape_interval_ms > 0 {
                let _ = writeln!(out, "scrape_interval_ms = {}", ps.scrape_interval_ms);
                if ps.scrape_interval_ms < 5_000 {
                    let _ = writeln!(out, "scrape_timeout_ms = {}", ps.scrape_interval_ms);
                }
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
                let _ = writeln!(out, "final_route = {}\n", route.final_route);
            }
        }
        for pipe in &self.pipelines {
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
                let _ = writeln!(out, "wal_max_bytes = {}", toml_quote(d.wal_max_bytes));
            }
            out.push('\n');
        }
        let target_names: Vec<String> = self.destinations.iter().map(|d| d.name.clone()).collect();
        out.push_str("[[destinations.routes]]\n");
        out.push_str("name = \"migrated_default\"\n");
        let _ = writeln!(out, "targets = {}", toml_str_array(&target_names));
        out.push_str("pool_mode = \"fanout\"\nfinal_route = true\n\n");
    }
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
        MigratedStep::ParseJson { source } => {
            render_optional_source_step(out, "parse_json", source);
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
                out.push_str("{ type = \"serialize_json\" }");
            } else {
                let _ = write!(
                    out,
                    "{{ type = \"serialize_json\", target_field = {} }}",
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
    }
}

// ============================================================================
// 1. Vector TOML Migration
// ============================================================================

fn migrate_vector(input: &str, ir: &mut MigratedConfig) -> Result<(), String> {
    let doc: toml::Value =
        toml::from_str(input).map_err(|err| format!("failed to parse Vector TOML: {err}"))?;
    let Some(root) = doc.as_table() else {
        return Err("Vector TOML root must be a table".to_owned());
    };

    if let Some(sources) = root.get("sources").and_then(toml::Value::as_table) {
        for (name, val) in sources {
            if let Some(tbl) = val.as_table() {
                migrate_vector_source(name, tbl, ir);
            }
        }
    }
    if let Some(transforms) = root.get("transforms").and_then(toml::Value::as_table) {
        for (name, val) in transforms {
            if let Some(tbl) = val.as_table() {
                migrate_vector_transform(name, tbl, ir);
            }
        }
    }
    if let Some(sinks) = root.get("sinks").and_then(toml::Value::as_table) {
        for (name, val) in sinks {
            if let Some(tbl) = val.as_table() {
                migrate_vector_sink(name, tbl, ir);
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn migrate_vector_source(
    name: &str,
    tbl: &toml::map::Map<String, toml::Value>,
    ir: &mut MigratedConfig,
) {
    let kind = toml_str(tbl, "type")
        .unwrap_or_default()
        .to_ascii_lowercase();
    match kind.as_str() {
        "syslog" => {
            let mode = toml_str(tbl, "mode")
                .unwrap_or_else(|| "udp".to_owned())
                .to_ascii_lowercase();
            let addr = toml_str(tbl, "address").unwrap_or_else(|| {
                if mode == "tcp" {
                    "0.0.0.0:6514".to_owned()
                } else {
                    "0.0.0.0:5140".to_owned()
                }
            });
            let slot = ir.syslog.get_or_insert_with(MigratedSyslog::default);
            if mode == "tcp" {
                slot.tcp_addr = addr;
            } else {
                slot.udp_addr = addr;
            }
            if slot.default_service.is_empty() {
                "syslog".clone_into(&mut slot.default_service);
            }
            ir.mapped_sources += 1;
        }
        "splunk_hec" | "http_server" | "datadog_logs" => {
            let addr = toml_str(tbl, "address").unwrap_or_else(|| "0.0.0.0:8088".to_owned());
            let slot = ir.http.get_or_insert_with(MigratedHttp::default);
            if slot.addr.is_empty() {
                slot.addr = addr;
            }
            if kind == "splunk_hec"
                && let Some(tok) = toml_str(tbl, "token")
            {
                if let Some(env_name) = extract_env_var(&tok) {
                    slot.splunk_hec_token_env = env_name;
                } else {
                    ir.warnings.push(format!(
                        "vector source '{name}' has literal Splunk HEC token; configure sources.http.splunk_hec_token_env"
                    ));
                }
            }
            if kind == "datadog_logs"
                && let Some(key) = toml_str(tbl, "api_key")
                && let Some(env_name) = extract_env_var(&key)
            {
                slot.datadog_api_key_env = env_name;
            }
            ir.mapped_sources += 1;
        }
        "kafka" => {
            let brokers = toml_str_or_list(tbl, "bootstrap_servers");
            let topics = toml_str_or_list(tbl, "topics");
            let group = toml_str(tbl, "group_id").unwrap_or_else(|| "hallow-consumer".to_owned());
            let valid = !brokers.is_empty() && !topics.is_empty();
            if !valid {
                ir.warnings.push(format!(
                    "vector kafka source '{name}' missing bootstrap_servers or topics; disabled until populated"
                ));
            }
            ir.kafka = Some(MigratedKafka {
                enabled: valid,
                brokers,
                topics,
                consumer_group: group,
                start_offset: "latest".to_owned(),
            });
            ir.mapped_sources += 1;
        }
        "file" => {
            let paths = toml_str_or_list(tbl, "include");
            let multiline = tbl.contains_key("multiline");
            let slot = ir.files.get_or_insert_with(MigratedFiles::default);
            for p in paths {
                if !slot.paths.contains(&p) {
                    slot.paths.push(p);
                }
            }
            slot.multiline |= multiline;
            slot.enabled = !slot.paths.is_empty();
            if !slot.enabled {
                ir.warnings.push(format!(
                    "vector file source '{name}' has empty include list; sources.files left disabled"
                ));
            }
            ir.mapped_sources += 1;
        }
        "statsd" => {
            let mode = toml_str(tbl, "mode")
                .unwrap_or_else(|| "udp".to_owned())
                .to_ascii_lowercase();
            let addr = toml_str(tbl, "address").unwrap_or_else(|| "0.0.0.0:8125".to_owned());
            let slot = ir.statsd.get_or_insert_with(MigratedStatsd::default);
            if mode == "tcp" {
                slot.tcp_addr = addr;
            } else {
                slot.udp_addr = addr;
            }
            ir.mapped_sources += 1;
        }
        "opentelemetry" => {
            ir.ingress_notes.push(format!(
                "Migrated from Vector opentelemetry source '{name}' (Hallow ingests OTLP natively on [ingress])."
            ));
            if let Some(grpc_addr) = tbl
                .get("grpc")
                .and_then(toml::Value::as_table)
                .and_then(|g| toml_str(g, "address"))
            {
                ir.set_ingress_grpc(&grpc_addr);
            }
            if let Some(http_addr) = tbl
                .get("http")
                .and_then(toml::Value::as_table)
                .and_then(|h| toml_str(h, "address"))
            {
                ir.set_ingress_http(&http_addr);
            }
            ir.mapped_sources += 1;
        }
        "fluent" => {
            let addr = toml_str(tbl, "address").unwrap_or_else(|| "0.0.0.0:24224".to_owned());
            ir.fluent = Some(MigratedFluent { addr });
            ir.mapped_sources += 1;
        }
        "nats" => {
            let raw_addr = toml_str(tbl, "url")
                .or_else(|| toml_str(tbl, "addr"))
                .unwrap_or_else(|| "127.0.0.1:4222".to_owned());
            let addr = strip_scheme(&raw_addr).to_owned();
            let mut subjects = toml_str_or_list(tbl, "subjects");
            if subjects.is_empty()
                && let Some(s) = toml_str(tbl, "subject")
            {
                subjects.push(s);
            }
            let enabled = !addr.is_empty() && !subjects.is_empty();
            if !enabled {
                ir.warnings.push(format!(
                    "vector nats source '{name}' missing subject; sources.nats left disabled"
                ));
            }
            ir.nats = Some(MigratedNats {
                enabled,
                addr,
                subjects,
            });
            ir.mapped_sources += 1;
        }
        other => {
            ir.warnings.push(format!(
                "vector source '{name}' (type='{other}') has no automatic mapping; configure manually"
            ));
        }
    }
}

fn migrate_vector_transform(
    name: &str,
    tbl: &toml::map::Map<String, toml::Value>,
    ir: &mut MigratedConfig,
) {
    let kind = toml_str(tbl, "type")
        .unwrap_or_default()
        .to_ascii_lowercase();
    match kind.as_str() {
        "remap" => {
            let source = toml_str(tbl, "source").unwrap_or_default();
            let (steps, unmapped_lines) = translate_vrl_remap(&source);
            if !unmapped_lines.is_empty() {
                ir.warnings.push(format!(
                    "vector remap transform '{name}' contains {} VRL statement(s) requiring manual Hallow-QL review",
                    unmapped_lines.len()
                ));
            }
            if !steps.is_empty() {
                let pipe_name = ir.unique_pipe_name(name);
                ir.pipelines.push(MigratedPipeline {
                    name: pipe_name,
                    steps,
                });
            }
            ir.mapped_transforms += 1;
        }
        "filter" => {
            let cond = toml_str(tbl, "condition").or_else(|| {
                tbl.get("condition")
                    .and_then(toml::Value::as_table)
                    .and_then(|c| toml_str(c, "source"))
            });
            if let Some(raw_cond) = cond {
                if let Some(expr) = translate_simple_vrl_condition(&raw_cond)
                    && is_valid_hallow_filter_expr(&expr)
                {
                    let pipe_name = ir.unique_pipe_name(name);
                    ir.pipelines.push(MigratedPipeline {
                        name: pipe_name,
                        steps: vec![MigratedStep::Filter {
                            expr,
                            drop_on_false: true,
                        }],
                    });
                } else {
                    ir.warnings.push(format!(
                        "vector filter transform '{name}' condition '{}' needs manual Hallow-QL translation",
                        raw_cond.trim()
                    ));
                }
            } else {
                ir.warnings.push(format!(
                    "vector filter transform '{name}' has no recognizable condition; review manually"
                ));
            }
            ir.mapped_transforms += 1;
        }
        "reduce" => {
            let group_by = toml_str_or_list(tbl, "group_by");
            if let Some(first_key) = group_by.first() {
                let pipe_name = ir.unique_pipe_name(name);
                ir.pipelines.push(MigratedPipeline {
                    name: pipe_name,
                    steps: vec![MigratedStep::Correlate {
                        key_field: first_key.clone(),
                    }],
                });
                ir.warnings.push(format!(
                    "vector reduce transform '{name}' mapped to correlate(key_field='{first_key}'); verify merge/end rules"
                ));
            } else {
                ir.warnings.push(format!(
                    "vector reduce transform '{name}' missing group_by; review manually as a Hallow correlate/window_aggregate step"
                ));
            }
            ir.mapped_transforms += 1;
        }
        other => {
            ir.warnings.push(format!(
                "vector transform '{name}' (type='{other}') has no automatic mapping; review manually"
            ));
        }
    }
}

#[allow(clippy::too_many_lines)]
fn migrate_vector_sink(
    name: &str,
    tbl: &toml::map::Map<String, toml::Value>,
    ir: &mut MigratedConfig,
) {
    let kind = toml_str(tbl, "type")
        .unwrap_or_default()
        .to_ascii_lowercase();
    if kind == "aws_s3" {
        let bucket = toml_str(tbl, "bucket").unwrap_or_default();
        if bucket.trim().is_empty() {
            ir.warnings.push(format!(
                "vector aws_s3 sink '{name}' missing bucket; skipped [cold_tap] mapping"
            ));
            return;
        }
        let prefix = toml_str(tbl, "key_prefix")
            .unwrap_or_default()
            .trim_matches('/')
            .to_owned();
        let destination = if prefix.is_empty() {
            format!("s3://{}", bucket.trim())
        } else {
            format!("s3://{}/{prefix}", bucket.trim())
        };
        let region = toml_str(tbl, "region").unwrap_or_default();
        let endpoint = toml_str(tbl, "endpoint").unwrap_or_default();
        if ir.cold_tap.is_some() {
            ir.warnings.push(format!(
                "multiple S3 sinks found; vector sink '{name}' overwrote [cold_tap]"
            ));
        }
        ir.cold_tap = Some(MigratedColdTap {
            destination,
            region,
            endpoint,
        });
        ir.mapped_destinations += 1;
        return;
    }

    let dest_name = ir.unique_dest_name(name);
    let mut dest = MigratedDest {
        name: dest_name.clone(),
        ..MigratedDest::default()
    };

    if let Some(comp) = toml_str(tbl, "compression") {
        dest.compression = normalize_compression(&comp);
    }
    if vector_sink_has_disk_buffer(tbl) {
        dest.wal_mode = "on_backpressure";
        dest.wal_dir = format!("/var/lib/hallow/wal/{dest_name}");
        dest.wal_max_bytes = "2GiB";
    }

    match kind.as_str() {
        "clickhouse" => {
            dest.kind = "clickhouse";
            dest.endpoint =
                toml_str(tbl, "endpoint").unwrap_or_else(|| "http://127.0.0.1:8123".to_owned());
            dest.database = toml_str(tbl, "database").unwrap_or_else(|| "default".to_owned());
            dest.table = toml_str(tbl, "table").unwrap_or_else(|| "hallow_logs".to_owned());
        }
        "elasticsearch" | "opensearch" => {
            dest.kind = "elastic_bulk";
            let endpoints = toml_str_or_list(tbl, "endpoints");
            dest.endpoint = endpoints
                .first()
                .cloned()
                .or_else(|| toml_str(tbl, "endpoint"))
                .unwrap_or_else(|| "http://127.0.0.1:9200".to_owned());
            if endpoints.len() > 1 {
                ir.warnings.push(format!(
                    "vector sink '{name}' listed {} endpoints; using first '{}'",
                    endpoints.len(),
                    dest.endpoint
                ));
            }
            dest.index = tbl
                .get("bulk")
                .and_then(toml::Value::as_table)
                .and_then(|b| toml_str(b, "index"))
                .or_else(|| toml_str(tbl, "index"))
                .unwrap_or_else(|| "hallow-logs".to_owned());
        }
        "loki" => {
            dest.kind = "loki";
            dest.endpoint =
                toml_str(tbl, "endpoint").unwrap_or_else(|| "http://127.0.0.1:3100".to_owned());
        }
        "splunk_hec_logs" | "splunk_hec" => {
            dest.kind = "splunk_hec";
            dest.endpoint =
                toml_str(tbl, "endpoint").unwrap_or_else(|| "https://127.0.0.1:8088".to_owned());
            dest.index = toml_str(tbl, "index").unwrap_or_else(|| "main".to_owned());
            if let Some(tok) = toml_str(tbl, "default_token").or_else(|| toml_str(tbl, "token")) {
                assign_secret(&tok, &mut dest.token, &mut dest.token_env, name, ir);
            }
        }
        "datadog_logs" => {
            dest.kind = "datadog_logs";
            let site = toml_str(tbl, "site").unwrap_or_else(|| "datadoghq.com".to_owned());
            dest.endpoint = toml_str(tbl, "endpoint")
                .unwrap_or_else(|| format!("https://http-intake.logs.{site}"));
            if let Some(key) = toml_str(tbl, "default_api_key").or_else(|| toml_str(tbl, "api_key"))
            {
                assign_secret(&key, &mut dest.token, &mut dest.token_env, name, ir);
            }
        }
        "kafka" => {
            dest.kind = "kafka";
            let brokers = toml_str_or_list(tbl, "bootstrap_servers");
            if brokers.is_empty() {
                dest.brokers.push("127.0.0.1:9092".to_owned());
                ir.warnings.push(format!(
                    "vector kafka sink '{name}' missing bootstrap_servers; defaulted to 127.0.0.1:9092"
                ));
            } else {
                dest.brokers = brokers;
            }
            dest.topic = toml_str(tbl, "topic").unwrap_or_else(|| "hallow-events".to_owned());
        }
        "prometheus_remote_write" => {
            dest.kind = "prom_remote_write";
            dest.endpoint = toml_str(tbl, "endpoint")
                .unwrap_or_else(|| "http://127.0.0.1:9090/api/v1/write".to_owned());
        }
        "nats" => {
            dest.kind = "nats";
            let raw = toml_str(tbl, "url")
                .or_else(|| toml_str(tbl, "addr"))
                .unwrap_or_else(|| "127.0.0.1:4222".to_owned());
            strip_scheme(&raw).clone_into(&mut dest.endpoint);
            dest.topic = toml_str(tbl, "subject").unwrap_or_else(|| "hallow.events".to_owned());
        }
        "http" => {
            dest.kind = "webhook";
            dest.endpoint = toml_str(tbl, "uri")
                .or_else(|| toml_str(tbl, "endpoint"))
                .unwrap_or_else(|| "http://127.0.0.1:8080".to_owned());
        }
        other => {
            ir.warnings.push(format!(
                "vector sink '{name}' (type='{other}') has no automatic mapping; configure manually"
            ));
            return;
        }
    }

    ir.destinations.push(dest);
    ir.mapped_destinations += 1;
}

fn vector_sink_has_disk_buffer(tbl: &toml::map::Map<String, toml::Value>) -> bool {
    match tbl.get("buffer") {
        Some(toml::Value::Table(b)) => toml_str(b, "type")
            .is_some_and(|t| t.eq_ignore_ascii_case("disk") || t.eq_ignore_ascii_case("disk_v2")),
        Some(toml::Value::Array(items)) => items.iter().any(|item| {
            item.as_table().is_some_and(|b| {
                toml_str(b, "type").is_some_and(|t| {
                    t.eq_ignore_ascii_case("disk") || t.eq_ignore_ascii_case("disk_v2")
                })
            })
        }),
        _ => false,
    }
}

fn translate_vrl_remap(source: &str) -> (Vec<MigratedStep>, Vec<String>) {
    let mut steps = Vec::new();
    let mut unmapped = Vec::new();
    let mut dropped = Vec::new();

    for raw_line in source.lines() {
        let line = strip_vrl_comment(raw_line)
            .trim()
            .trim_end_matches(';')
            .trim();
        if line.is_empty() {
            continue;
        }
        if let Some(parse_src) = extract_vrl_parse_json(line) {
            steps.push(MigratedStep::ParseJson { source: parse_src });
            continue;
        }
        if let Some(inner) = line
            .strip_prefix("del(")
            .and_then(|s| s.strip_suffix(')'))
            .map(str::trim)
            && let Some(field) = clean_vrl_path(inner)
        {
            dropped.push(field);
            continue;
        }
        if let Some((lhs, rhs)) = split_vrl_assignment(line)
            && let Some(target_field) = clean_vrl_path(lhs)
            && let Some(step) = translate_vrl_assignment(&target_field, rhs)
        {
            steps.push(step);
            continue;
        }
        unmapped.push(line.to_owned());
    }

    if !dropped.is_empty() {
        steps.push(MigratedStep::DropFields { fields: dropped });
    }
    (steps, unmapped)
}

fn strip_vrl_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_double || in_single => {
                i += 2;
                continue;
            }
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' if !in_single && !in_double => return &line[..i],
            _ => {}
        }
        i += 1;
    }
    line
}

fn split_vrl_assignment(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut paren_depth = 0usize;
    let mut brace_depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_single || in_double => {
                i += 2;
                continue;
            }
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'(' if !in_single && !in_double => paren_depth += 1,
            b')' if !in_single && !in_double => paren_depth = paren_depth.saturating_sub(1),
            b'{' if !in_single && !in_double => brace_depth += 1,
            b'}' if !in_single && !in_double => brace_depth = brace_depth.saturating_sub(1),
            b'=' if !in_single && !in_double && paren_depth == 0 && brace_depth == 0 => {
                let prev = if i > 0 { Some(bytes[i - 1]) } else { None };
                let next = bytes.get(i + 1).copied();
                if !matches!(prev, Some(b'!' | b'<' | b'>' | b'=')) && next != Some(b'=') {
                    return Some((line[..i].trim(), line[i + 1..].trim()));
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn extract_vrl_parse_json(line: &str) -> Option<String> {
    let rhs = if let Some((lhs, rhs)) = split_vrl_assignment(line) {
        if lhs != "." && clean_vrl_path(lhs).is_none() {
            return None;
        }
        rhs
    } else {
        line
    };
    let inner = rhs
        .strip_prefix("parse_json!(")
        .or_else(|| rhs.strip_prefix("parse_json("))
        .and_then(|s| s.strip_suffix(')'))?
        .trim();
    let field = clean_vrl_path(inner)?;
    if matches!(field.as_str(), "message" | "body" | "_raw") {
        Some(String::new())
    } else {
        Some(field)
    }
}

fn translate_vrl_assignment(target_field: &str, rhs: &str) -> Option<MigratedStep> {
    if let Some(old_inner) = rhs
        .strip_prefix("del(")
        .and_then(|s| s.strip_suffix(')'))
        .map(str::trim)
        && let Some(old_field) = clean_vrl_path(old_inner)
    {
        return Some(MigratedStep::Rename {
            from: old_field,
            to: target_field.to_owned(),
        });
    }
    if let Some(lit) = unquote_single_js_literal(rhs) {
        return Some(MigratedStep::Set {
            field: target_field.to_owned(),
            value: lit,
        });
    }
    if let Some(src_field) = clean_vrl_path(rhs) {
        if !src_field.contains('-') && crate::expr::CompiledExpr::compile(&src_field).is_ok() {
            return Some(MigratedStep::Eval {
                field: target_field.to_owned(),
                expr: src_field,
            });
        }
        return Some(MigratedStep::CopyField {
            from: src_field,
            to: target_field.to_owned(),
        });
    }
    let expr = translate_vrl_expr(rhs, 0)?;
    if crate::expr::CompiledExpr::compile(&expr).is_ok() {
        Some(MigratedStep::Eval {
            field: target_field.to_owned(),
            expr,
        })
    } else {
        None
    }
}

fn translate_vrl_expr(raw: &str, depth: usize) -> Option<String> {
    if depth > 24 {
        return None;
    }
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(inner) = strip_outer_parens(s) {
        let translated = translate_vrl_expr(inner, depth + 1)?;
        return Some(format!("({translated})"));
    }
    if s.starts_with("if")
        && s.as_bytes()
            .get(2)
            .is_some_and(|&b| b.is_ascii_whitespace() || b == b'(')
    {
        return translate_vrl_if_expr(s, depth + 1);
    }
    if let Some((lhs, op, rhs)) = split_vrl_binary(s) {
        let l = translate_vrl_expr(lhs, depth + 1)?;
        let r = translate_vrl_expr(rhs, depth + 1)?;
        if op == "??" {
            return Some(format!("coalesce({l}, {r})"));
        }
        return Some(format!("{l} {op} {r}"));
    }
    if let Some(rest) = s.strip_prefix('!') {
        let inner = translate_vrl_expr(rest, depth + 1)?;
        return Some(format!("!{inner}"));
    }
    if let Some(rest) = s.strip_prefix('-')
        && !rest.trim().is_empty()
        && !rest.chars().next().is_some_and(|c| c.is_ascii_digit())
    {
        let inner = translate_vrl_expr(rest, depth + 1)?;
        return Some(format!("-{inner}"));
    }
    translate_vrl_atom(s, depth + 1)
}

fn translate_vrl_if_expr(s: &str, depth: usize) -> Option<String> {
    let after_if = s[2..].trim_start();
    let open_brace = find_top_level_char(after_if, b'{')?;
    let cond_raw = after_if[..open_brace].trim();
    let after_open = &after_if[open_brace + 1..];
    let close_brace = find_matching_brace(after_open)?;
    let then_raw = after_open[..close_brace].trim();
    let rest = after_open[close_brace + 1..].trim_start();
    let after_else = rest.strip_prefix("else")?;
    if !after_else
        .as_bytes()
        .first()
        .is_some_and(|&b| b.is_ascii_whitespace() || b == b'{')
    {
        return None;
    }
    let else_part = after_else.trim_start();
    let else_hql = if else_part.starts_with("if")
        && else_part
            .as_bytes()
            .get(2)
            .is_some_and(|&b| b.is_ascii_whitespace() || b == b'(')
    {
        translate_vrl_if_expr(else_part, depth + 1)?
    } else {
        let inner_after = else_part.strip_prefix('{')?;
        let end_brace = find_matching_brace(inner_after)?;
        if !inner_after[end_brace + 1..].trim().is_empty() {
            return None;
        }
        translate_vrl_expr(inner_after[..end_brace].trim(), depth + 1)?
    };
    let cond_hql = translate_vrl_expr(cond_raw, depth + 1)?;
    let then_hql = translate_vrl_expr(then_raw, depth + 1)?;
    Some(format!("if({cond_hql}, {then_hql}, {else_hql})"))
}

fn translate_vrl_atom(s: &str, depth: usize) -> Option<String> {
    if let Some(raw_inner) = s
        .strip_prefix("r'")
        .and_then(|rest| rest.strip_suffix('\''))
        && !raw_inner.contains('\'')
    {
        return Some(toml_quote(raw_inner));
    }
    if let Some(lit) = unquote_single_js_literal(s) {
        return Some(toml_quote(&lit));
    }
    if matches!(s, "true" | "false" | "null")
        || s.parse::<i64>().is_ok()
        || s.parse::<f64>().is_ok()
    {
        return Some(s.to_owned());
    }
    if let Some(field) = clean_vrl_expr_path(s) {
        return Some(field);
    }
    if let Some((fn_name, arg_str)) = split_vrl_call(s) {
        return translate_vrl_call(fn_name, arg_str, depth);
    }
    None
}

fn split_vrl_call(s: &str) -> Option<(&str, &str)> {
    let open = s.find('(')?;
    let prefix = s[..open].trim();
    if prefix.is_empty() || !s.ends_with(')') {
        return None;
    }
    let inner = &s[open + 1..];
    if find_closing_paren_any_quote(inner)? + 1 != inner.len() {
        return None;
    }
    let fn_name = prefix.strip_suffix('!').unwrap_or(prefix);
    if fn_name.is_empty()
        || !fn_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return None;
    }
    Some((fn_name, &inner[..inner.len() - 1]))
}

fn translate_vrl_call(fn_name: &str, arg_str: &str, depth: usize) -> Option<String> {
    let raw_args = split_top_level_commas(arg_str);
    if fn_name == "sha2" {
        return translate_vrl_sha2(&raw_args, depth);
    }
    if fn_name == "ip_cidr_contains" {
        if raw_args.len() != 2 {
            return None;
        }
        let cidr = translate_vrl_expr(&raw_args[0], depth + 1)?;
        let ip = translate_vrl_expr(&raw_args[1], depth + 1)?;
        return Some(format!("cidr_match({ip}, {cidr})"));
    }
    if fn_name == "replace" && raw_args.len() == 3 {
        let is_regex = raw_args[1].trim().starts_with("r'");
        let a0 = translate_vrl_expr(&raw_args[0], depth + 1)?;
        let a1 = translate_vrl_expr(&raw_args[1], depth + 1)?;
        let a2 = translate_vrl_expr(&raw_args[2], depth + 1)?;
        let target_fn = if is_regex { "regex_replace" } else { "replace" };
        return Some(format!("{target_fn}({a0}, {a1}, {a2})"));
    }
    if fn_name == "now" {
        return raw_args.is_empty().then(|| "now_ms()".to_owned());
    }
    let mapped = match fn_name {
        "downcase" => "lower",
        "upcase" => "upper",
        "trim" | "strip_whitespace" => "trim",
        "encode_base64" => "base64_encode",
        "decode_base64" => "base64_decode",
        "encode_percent" => "url_encode",
        "decode_percent" => "url_decode",
        "encode_json" => "encode_json_str",
        "to_int" => "to_int",
        "to_float" => "to_float",
        "to_string" => "to_string",
        "to_bool" => "to_bool",
        "strlen" | "length" => "len",
        "contains" => "contains",
        "starts_with" => "starts_with",
        "ends_with" => "ends_with",
        "match" => "regex_match",
        "truncate" => "truncate",
        "exists" => "exists",
        "is_null" => "is_null",
        "is_empty" => "is_empty",
        "abs" => "abs",
        "floor" => "floor",
        "ceil" => "ceil",
        "round" => "round",
        "coalesce" => "coalesce",
        _ => return None,
    };
    let mut translated = Vec::with_capacity(raw_args.len());
    for arg in &raw_args {
        translated.push(translate_vrl_expr(arg, depth + 1)?);
    }
    Some(format!("{mapped}({})", translated.join(", ")))
}

fn translate_vrl_sha2(raw_args: &[String], depth: usize) -> Option<String> {
    if raw_args.is_empty() || raw_args.len() > 2 {
        return None;
    }
    let src = translate_vrl_expr(&raw_args[0], depth + 1)?;
    if raw_args.len() == 1 {
        return Some(format!("sha512({src})"));
    }
    let variant_raw = raw_args[1].trim();
    let variant_val = variant_raw
        .strip_prefix("variant:")
        .map_or(variant_raw, str::trim);
    let variant = unquote_single_js_literal(variant_val)?;
    match variant.trim().to_ascii_uppercase().as_str() {
        "SHA-256" | "SHA256" => Some(format!("sha256({src})")),
        "SHA-512" | "SHA512" => Some(format!("sha512({src})")),
        _ => None,
    }
}

fn split_vrl_binary(s: &str) -> Option<(&str, &'static str, &str)> {
    const PRECEDENCE: &[&[&str]] = &[
        &["??"],
        &["||"],
        &["&&"],
        &["==", "!="],
        &["<=", ">=", "<", ">"],
        &["+", "-"],
        &["*", "/", "%"],
    ];
    for group in PRECEDENCE {
        if let Some(found) = find_rightmost_top_level_op(s, group) {
            return Some(found);
        }
    }
    None
}

fn find_rightmost_top_level_op<'a>(
    s: &'a str,
    ops: &[&'static str],
) -> Option<(&'a str, &'static str, &'a str)> {
    let bytes = s.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut paren = 0usize;
    let mut brace = 0usize;
    let mut found: Option<(&'a str, &'static str, &'a str)> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_single || in_double => {
                i += 2;
                continue;
            }
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'(' if !in_single && !in_double => paren += 1,
            b')' if !in_single && !in_double => paren = paren.saturating_sub(1),
            b'{' if !in_single && !in_double => brace += 1,
            b'}' if !in_single && !in_double => brace = brace.saturating_sub(1),
            _ if !in_single && !in_double && paren == 0 && brace == 0 => {
                let mut matched = false;
                for &op in ops {
                    if s[i..].starts_with(op) && is_valid_binary_op_boundary(bytes, i, op) {
                        let lhs = s[..i].trim();
                        let rhs = s[i + op.len()..].trim();
                        if !lhs.is_empty() && !rhs.is_empty() {
                            found = Some((lhs, op, rhs));
                        }
                        i += op.len();
                        matched = true;
                        break;
                    }
                }
                if matched {
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }
    found
}

fn is_valid_binary_op_boundary(bytes: &[u8], pos: usize, op: &str) -> bool {
    if (op == "<" || op == ">") && bytes.get(pos + 1) == Some(&b'=') {
        return false;
    }
    if op == "-" {
        let prev = bytes[..pos]
            .iter()
            .rev()
            .find(|b| !b.is_ascii_whitespace())
            .copied();
        if matches!(
            prev,
            None | Some(
                b'(' | b','
                    | b'='
                    | b'!'
                    | b'<'
                    | b'>'
                    | b'+'
                    | b'-'
                    | b'*'
                    | b'/'
                    | b'%'
                    | b'&'
                    | b'|'
                    | b'?'
            )
        ) {
            return false;
        }
    }
    true
}

fn strip_outer_parens(s: &str) -> Option<&str> {
    if !s.starts_with('(') || !s.ends_with(')') {
        return None;
    }
    let inner = &s[1..];
    if find_closing_paren_any_quote(inner)? + 1 == inner.len() {
        Some(&inner[..inner.len() - 1])
    } else {
        None
    }
}

fn find_top_level_char(s: &str, target: u8) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut paren = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_single || in_double => {
                i += 2;
                continue;
            }
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'(' if !in_single && !in_double => paren += 1,
            b')' if !in_single && !in_double => paren = paren.saturating_sub(1),
            b if b == target && !in_single && !in_double && paren == 0 => return Some(i),
            _ => {}
        }
        i += 1;
    }
    None
}

fn find_matching_brace(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_single || in_double => {
                i += 2;
                continue;
            }
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'{' if !in_single && !in_double => depth += 1,
            b'}' if !in_single && !in_double => {
                if depth == 0 {
                    return Some(i);
                }
                depth -= 1;
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn find_closing_paren_any_quote(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_single || in_double => {
                i += 2;
                continue;
            }
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'(' if !in_single && !in_double => depth += 1,
            b')' if !in_single && !in_double => {
                if depth == 0 {
                    return Some(i);
                }
                depth -= 1;
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn split_top_level_commas(s: &str) -> Vec<String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let bytes = trimmed.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut paren = 0usize;
    let mut brace = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_single || in_double => {
                i += 2;
                continue;
            }
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'(' if !in_single && !in_double => paren += 1,
            b')' if !in_single && !in_double => paren = paren.saturating_sub(1),
            b'{' if !in_single && !in_double => brace += 1,
            b'}' if !in_single && !in_double => brace = brace.saturating_sub(1),
            b',' if !in_single && !in_double && paren == 0 && brace == 0 => {
                out.push(trimmed[start..i].trim().to_owned());
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    out.push(trimmed[start..].trim().to_owned());
    out
}

fn clean_vrl_expr_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim().strip_prefix('.')?;
    let first = trimmed.as_bytes().first()?;
    if !(first.is_ascii_alphabetic() || *first == b'_') {
        return None;
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'[' | b']'))
    {
        return None;
    }
    Some(trimmed.to_owned())
}

fn translate_simple_vrl_condition(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    for op in ["!=", "==", ">=", "<=", ">", "<"] {
        if let Some((lhs, rhs)) = s.split_once(op) {
            let field = clean_vrl_path(lhs.trim())?;
            let rhs_t = rhs.trim();
            if let Some(lit) = unquote_simple(rhs_t) {
                return Some(format!("{field} {op} {}", toml_quote(&lit)));
            }
            if rhs_t.parse::<i64>().is_ok() {
                return Some(format!("{field} {op} {rhs_t}"));
            }
        }
    }
    if let Some(inner) = s
        .strip_prefix("contains!(")
        .or_else(|| s.strip_prefix("contains("))
        .and_then(|v| v.strip_suffix(')'))
        && let Some((arg1, arg2)) = inner.split_once(',')
    {
        let field = clean_vrl_path(arg1.trim())?;
        let lit = unquote_simple(arg2.trim())?;
        return Some(format!("{field} contains {}", toml_quote(&lit)));
    }
    None
}

fn clean_vrl_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim().strip_prefix('.')?;
    if trimmed.is_empty()
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return None;
    }
    Some(trimmed.to_owned())
}

// ============================================================================
// 2. OpenTelemetry Collector YAML Parser & Migration (Zero Extra Crates)
// ============================================================================

#[derive(Debug, Clone)]
enum YamlVal {
    Scalar(String),
    Seq(Vec<Self>),
    Map(Vec<(String, Self)>),
}

impl YamlVal {
    fn as_map(&self) -> Option<&[(String, Self)]> {
        match self {
            Self::Map(entries) => Some(entries),
            _ => None,
        }
    }

    fn as_seq(&self) -> Option<&[Self]> {
        match self {
            Self::Seq(items) => Some(items),
            _ => None,
        }
    }

    fn as_scalar(&self) -> Option<&str> {
        match self {
            Self::Scalar(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn get(&self, key: &str) -> Option<&Self> {
        self.as_map()
            .and_then(|m| m.iter().find(|(k, _)| k == key).map(|(_, v)| v))
    }

    fn get_str(&self, key: &str) -> Option<String> {
        self.get(key)
            .and_then(Self::as_scalar)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    }

    fn get_str_list(&self, key: &str) -> Vec<String> {
        match self.get(key) {
            Some(Self::Seq(items)) => items
                .iter()
                .filter_map(Self::as_scalar)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect(),
            Some(Self::Scalar(s)) => split_csv_values(s),
            _ => Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
struct YamlLine {
    indent: usize,
    text: String,
}

fn preprocess_yaml_lines(input: &str) -> Result<Vec<YamlLine>, String> {
    let mut lines = Vec::new();
    for (idx, raw) in input.lines().enumerate() {
        let stripped = strip_yaml_comment(raw);
        let trimmed_end = stripped.trim_end();
        if trimmed_end.trim().is_empty() {
            continue;
        }
        let indent = trimmed_end
            .bytes()
            .take_while(|&b| b == b' ' || b == b'\t')
            .count();
        if trimmed_end.as_bytes()[..indent].contains(&b'\t') {
            return Err(format!(
                "YAML line {} uses tab indentation; spaces are required",
                idx + 1
            ));
        }
        let text = trimmed_end[indent..].to_owned();
        if text == "---" || text == "..." {
            continue;
        }
        lines.push(YamlLine { indent, text });
    }
    Ok(lines)
}

fn strip_yaml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_double => {
                i += 2;
                continue;
            }
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' if !in_single && !in_double && (i == 0 || bytes[i - 1].is_ascii_whitespace()) => {
                return &line[..i];
            }
            _ => {}
        }
        i += 1;
    }
    line
}

fn parse_yaml_document(input: &str) -> Result<YamlVal, String> {
    let lines = preprocess_yaml_lines(input)?;
    if lines.is_empty() {
        return Err("YAML document contains no configuration keys".to_owned());
    }
    let mut idx = 0usize;
    let base_indent = lines[0].indent;
    parse_yaml_block(&lines, &mut idx, base_indent, 0)
}

fn parse_yaml_block(
    lines: &[YamlLine],
    idx: &mut usize,
    indent: usize,
    depth: usize,
) -> Result<YamlVal, String> {
    if depth > 32 {
        return Err("YAML nesting depth exceeded 32".to_owned());
    }
    let Some(first) = lines.get(*idx) else {
        return Ok(YamlVal::Map(Vec::new()));
    };
    if first.text.starts_with("- ") || first.text == "-" {
        parse_yaml_seq(lines, idx, indent, depth)
    } else {
        parse_yaml_map(lines, idx, indent, depth)
    }
}

fn parse_yaml_seq(
    lines: &[YamlLine],
    idx: &mut usize,
    indent: usize,
    depth: usize,
) -> Result<YamlVal, String> {
    let mut items = Vec::new();
    while let Some(line) = lines.get(*idx) {
        if line.indent < indent {
            break;
        }
        if line.indent > indent {
            return Err(format!("unexpected indentation near '{}'", line.text));
        }
        let rest = if let Some(r) = line.text.strip_prefix("- ") {
            r.trim()
        } else if line.text == "-" {
            ""
        } else {
            break;
        };
        *idx += 1;
        if rest.is_empty() {
            if let Some(next) = lines.get(*idx)
                && next.indent > indent
            {
                let child_indent = next.indent;
                items.push(parse_yaml_block(lines, idx, child_indent, depth + 1)?);
            } else {
                items.push(YamlVal::Scalar(String::new()));
            }
        } else if let Some((k, v_part)) = split_yaml_kv(rest) {
            let mut entries = Vec::new();
            let first_val = parse_yaml_kv_value(v_part, lines, idx, indent + 2, depth + 1)?;
            entries.push((k, first_val));
            if let Some(next) = lines.get(*idx)
                && next.indent > indent
            {
                let map_indent = next.indent;
                if let YamlVal::Map(more) = parse_yaml_map(lines, idx, map_indent, depth + 1)? {
                    entries.extend(more);
                }
            }
            items.push(YamlVal::Map(entries));
        } else {
            items.push(parse_yaml_inline_value(rest));
        }
    }
    Ok(YamlVal::Seq(items))
}

fn parse_yaml_map(
    lines: &[YamlLine],
    idx: &mut usize,
    indent: usize,
    depth: usize,
) -> Result<YamlVal, String> {
    let mut entries = Vec::new();
    while let Some(line) = lines.get(*idx) {
        if line.indent < indent {
            break;
        }
        if line.indent > indent {
            return Err(format!("unexpected indentation near '{}'", line.text));
        }
        if line.text.starts_with("- ") || line.text == "-" {
            break;
        }
        let Some((key, val_part)) = split_yaml_kv(&line.text) else {
            return Err(format!("invalid YAML key-value line '{}'", line.text));
        };
        *idx += 1;
        let val = parse_yaml_kv_value(val_part, lines, idx, indent, depth + 1)?;
        entries.push((key, val));
    }
    Ok(YamlVal::Map(entries))
}

fn parse_yaml_kv_value(
    val_part: &str,
    lines: &[YamlLine],
    idx: &mut usize,
    parent_indent: usize,
    depth: usize,
) -> Result<YamlVal, String> {
    let trimmed = val_part.trim();
    if trimmed.is_empty() {
        if let Some(next) = lines.get(*idx) {
            if next.indent > parent_indent {
                let child_indent = next.indent;
                return parse_yaml_block(lines, idx, child_indent, depth);
            }
            if next.indent == parent_indent && (next.text.starts_with("- ") || next.text == "-") {
                return parse_yaml_seq(lines, idx, parent_indent, depth);
            }
        }
        return Ok(YamlVal::Map(Vec::new()));
    }
    Ok(parse_yaml_inline_value(trimmed))
}

fn split_yaml_kv(line: &str) -> Option<(String, &str)> {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b':' if !in_single && !in_double => {
                let at_end = i + 1 == bytes.len();
                let next_ws = bytes.get(i + 1).is_some_and(u8::is_ascii_whitespace);
                if at_end || next_ws {
                    let key_raw = line[..i].trim();
                    let key = unquote_yaml_scalar(key_raw);
                    let rest = if at_end { "" } else { &line[i + 1..] };
                    return Some((key, rest));
                }
            }
            _ => {}
        }
    }
    None
}

fn parse_yaml_inline_value(raw: &str) -> YamlVal {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let items = split_yaml_flow(inner)
            .into_iter()
            .filter(|item| !item.is_empty())
            .map(|item| parse_yaml_inline_value(&item))
            .collect();
        return YamlVal::Seq(items);
    }
    if let Some(inner) = trimmed.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
        let mut entries = Vec::new();
        for part in split_yaml_flow(inner) {
            if let Some((k, v)) = split_yaml_kv(&part) {
                entries.push((k, parse_yaml_inline_value(v)));
            }
        }
        return YamlVal::Map(entries);
    }
    YamlVal::Scalar(unquote_yaml_scalar(trimmed))
}

fn split_yaml_flow(inner: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut depth = 0usize;
    for ch in inner.chars() {
        match ch {
            '\'' if !in_double => {
                in_single = !in_single;
                cur.push(ch);
            }
            '"' if !in_single => {
                in_double = !in_double;
                cur.push(ch);
            }
            '[' | '{' if !in_single && !in_double => {
                depth += 1;
                cur.push(ch);
            }
            ']' | '}' if !in_single && !in_double => {
                depth = depth.saturating_sub(1);
                cur.push(ch);
            }
            ',' if !in_single && !in_double && depth == 0 => {
                out.push(cur.trim().to_owned());
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let tail = cur.trim();
    if !tail.is_empty() {
        out.push(tail.to_owned());
    }
    out
}

fn unquote_yaml_scalar(raw: &str) -> String {
    let t = raw.trim();
    if let Some(inner) = t.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return inner
            .replace("\\\"", "\"")
            .replace("\\\\", "\\")
            .replace("\\n", "\n");
    }
    if let Some(inner) = t.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        return inner.replace("''", "'");
    }
    t.to_owned()
}

fn migrate_otel(input: &str, ir: &mut MigratedConfig) -> Result<(), String> {
    let root = parse_yaml_document(input)?;
    let Some(top) = root.as_map() else {
        return Err("OpenTelemetry Collector YAML root must be a mapping".to_owned());
    };
    let has_known = top.iter().any(|(k, _)| {
        matches!(
            k.as_str(),
            "receivers" | "processors" | "exporters" | "service"
        )
    });
    if !has_known {
        return Err(
            "OpenTelemetry Collector YAML must contain at least one of receivers, processors, exporters, or service"
                .to_owned(),
        );
    }

    if let Some(receivers) = root.get("receivers").and_then(YamlVal::as_map) {
        for (name, cfg) in receivers {
            migrate_otel_receiver(name, cfg, ir);
        }
    }
    if let Some(processors) = root.get("processors").and_then(YamlVal::as_map) {
        for (name, cfg) in processors {
            migrate_otel_processor(name, cfg, ir);
        }
    }
    if let Some(exporters) = root.get("exporters").and_then(YamlVal::as_map) {
        for (name, cfg) in exporters {
            migrate_otel_exporter(name, cfg, ir);
        }
    }
    Ok(())
}

fn migrate_otel_receiver(name: &str, cfg: &YamlVal, ir: &mut MigratedConfig) {
    let kind = name.split('/').next().unwrap_or(name).to_ascii_lowercase();
    match kind.as_str() {
        "otlp" => {
            ir.ingress_notes.push(format!(
                "Migrated from OTel receiver '{name}' (native Hallow OTLP ingress)."
            ));
            if let Some(protos) = cfg.get("protocols") {
                if let Some(grpc_ep) = protos.get("grpc").and_then(|g| g.get_str("endpoint")) {
                    ir.set_ingress_grpc(&grpc_ep);
                }
                if let Some(http_ep) = protos.get("http").and_then(|h| h.get_str("endpoint")) {
                    ir.set_ingress_http(&http_ep);
                }
            }
            ir.mapped_sources += 1;
        }
        "syslog" => {
            let slot = ir.syslog.get_or_insert_with(MigratedSyslog::default);
            if let Some(udp) = cfg.get("udp").and_then(|u| u.get_str("listen_address")) {
                slot.udp_addr = udp;
            }
            if let Some(tcp) = cfg.get("tcp").and_then(|t| t.get_str("listen_address")) {
                slot.tcp_addr = tcp;
            }
            if slot.udp_addr.is_empty() && slot.tcp_addr.is_empty() {
                "0.0.0.0:5140".clone_into(&mut slot.udp_addr);
            }
            ir.mapped_sources += 1;
        }
        "splunk_hec" => {
            let addr = cfg
                .get_str("endpoint")
                .unwrap_or_else(|| "0.0.0.0:8088".to_owned());
            let slot = ir.http.get_or_insert_with(MigratedHttp::default);
            if slot.addr.is_empty() {
                slot.addr = addr;
            }
            ir.mapped_sources += 1;
        }
        "filelog" => {
            let paths = cfg.get_str_list("include");
            let slot = ir.files.get_or_insert_with(MigratedFiles::default);
            for p in paths {
                if !slot.paths.contains(&p) {
                    slot.paths.push(p);
                }
            }
            slot.enabled = !slot.paths.is_empty();
            if !slot.enabled {
                ir.warnings.push(format!(
                    "OTel filelog receiver '{name}' missing include paths; sources.files left disabled"
                ));
            }
            ir.mapped_sources += 1;
        }
        "prometheus" => {
            let slot = ir.http.get_or_insert_with(MigratedHttp::default);
            if slot.addr.is_empty() {
                "0.0.0.0:8088".clone_into(&mut slot.addr);
            }
            ir.warnings.push(format!(
                "OTel prometheus scrape receiver '{name}' mapped to [sources.http] (POST /api/v1/write Prometheus Remote Write); point Prometheus remote_write here"
            ));
            ir.mapped_sources += 1;
        }
        "kafka" => {
            let brokers = cfg.get_str_list("brokers");
            let topics = cfg.get_str_list("topic");
            let valid = !brokers.is_empty() && !topics.is_empty();
            ir.kafka = Some(MigratedKafka {
                enabled: valid,
                brokers,
                topics,
                consumer_group: cfg
                    .get_str("group_id")
                    .unwrap_or_else(|| "hallow-consumer".to_owned()),
                start_offset: "latest".to_owned(),
            });
            ir.mapped_sources += 1;
        }
        other => {
            ir.warnings.push(format!(
                "OTel receiver '{name}' (type='{other}') has no automatic mapping; configure manually"
            ));
        }
    }
}

fn migrate_otel_processor(name: &str, cfg: &YamlVal, ir: &mut MigratedConfig) {
    let kind = name.split('/').next().unwrap_or(name).to_ascii_lowercase();
    match kind.as_str() {
        "memory_limiter" => {
            if let Some(mib_raw) = cfg.get_str("limit_mib")
                && let Ok(mib) = mib_raw.parse::<u64>()
            {
                let clamped = mib.clamp(16, 65_536);
                if clamped != mib {
                    ir.warnings.push(format!(
                        "OTel memory_limiter limit_mib={mib} clamped to valid Hallow range ({clamped}MiB)"
                    ));
                }
                ir.max_trace_mem = Some(format!("{clamped}MiB"));
            } else {
                ir.max_trace_mem = Some("512MiB".to_owned());
                ir.warnings.push(format!(
                    "OTel memory_limiter '{name}' had no limit_mib; defaulted [arena].max_trace_mem = \"512MiB\""
                ));
            }
            ir.mapped_transforms += 1;
        }
        "tail_sampling" => {
            if let Some(wait) = cfg.get_str("decision_wait")
                && is_valid_human_duration(&wait)
            {
                ir.decision_wait = Some(wait);
            }
            if let Some(policies) = cfg.get("policies").and_then(YamlVal::as_seq) {
                for policy in policies {
                    migrate_otel_tail_policy(policy, ir);
                }
            }
            ir.mapped_transforms += 1;
        }
        "batch" => {
            ir.warnings.push(format!(
                "OTel batch processor '{name}' is handled natively by Hallow per-exporter/destination batching"
            ));
            ir.mapped_transforms += 1;
        }
        other => {
            ir.warnings.push(format!(
                "OTel processor '{name}' (type='{other}') has no automatic mapping; translate to [pipelines] if needed"
            ));
        }
    }
}

fn migrate_otel_tail_policy(policy: &YamlVal, ir: &mut MigratedConfig) {
    let ptype = policy
        .get_str("type")
        .unwrap_or_default()
        .to_ascii_lowercase();
    match ptype.as_str() {
        "status_code" => {
            let codes = policy
                .get("status_code")
                .map(|sc| sc.get_str_list("status_codes"))
                .unwrap_or_default();
            if codes.is_empty() || codes.iter().any(|c| c.eq_ignore_ascii_case("error")) {
                ir.keep_errors = Some(true);
            }
        }
        "latency" => {
            if let Some(ms_raw) = policy
                .get("latency")
                .and_then(|l| l.get_str("threshold_ms"))
                && let Ok(ms) = ms_raw.parse::<u64>()
            {
                let clamped = ms.clamp(1, 3_600_000);
                ir.latency_threshold = Some(format!("{clamped}ms"));
            }
        }
        "probabilistic" => {
            if let Some(pct_raw) = policy
                .get("probabilistic")
                .and_then(|p| p.get_str("sampling_percentage"))
                && let Ok(pct) = pct_raw.parse::<f64>()
            {
                let rate = (pct / 100.0).clamp(0.0, 1.0);
                ir.probabilistic_rate = Some(format!("{rate:.4}"));
            }
        }
        "rate_limiting" => {
            if let Some(sps_raw) = policy
                .get("rate_limiting")
                .and_then(|r| r.get_str("spans_per_second"))
                && let Ok(sps) = sps_raw.parse::<u32>()
            {
                ir.target_traces_per_sec = Some(sps.min(10_000_000));
            }
        }
        other => {
            ir.warnings.push(format!(
                "OTel tail_sampling policy type '{other}' has no direct [sampling] equivalent; review manually"
            ));
        }
    }
}

#[allow(clippy::too_many_lines)]
fn migrate_otel_exporter(name: &str, cfg: &YamlVal, ir: &mut MigratedConfig) {
    let kind = name.split('/').next().unwrap_or(name).to_ascii_lowercase();
    if kind == "otlp" {
        let raw_ep = cfg
            .get_str("endpoint")
            .unwrap_or_else(|| "http://127.0.0.1:4317".to_owned());
        let insecure = cfg
            .get("tls")
            .and_then(|t| t.get_str("insecure"))
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        let endpoint = ensure_http_scheme(&raw_ep, !insecure);
        let mut headers = Vec::new();
        if let Some(hdrs) = cfg.get("headers").and_then(YamlVal::as_map) {
            for (k, v) in hdrs {
                if let Some(sv) = v.as_scalar() {
                    headers.push((k.clone(), sv.to_owned()));
                }
            }
        }
        if ir.hot_export.is_none() {
            ir.hot_export = Some(MigratedHotExport {
                endpoint,
                protocol: "grpc".to_owned(),
                headers,
            });
            ir.mapped_destinations += 1;
            return;
        }
        let dest_name = ir.unique_dest_name(name);
        ir.destinations.push(MigratedDest {
            name: dest_name,
            kind: "otlp_http",
            endpoint,
            ..MigratedDest::default()
        });
        ir.mapped_destinations += 1;
        return;
    }

    if kind == "awss3" {
        if let Some(s3) = cfg.get("s3uploader")
            && let Some(bucket) = s3.get_str("s3_bucket")
        {
            let prefix = s3
                .get_str("s3_prefix")
                .unwrap_or_default()
                .trim_matches('/')
                .to_owned();
            let destination = if prefix.is_empty() {
                format!("s3://{bucket}")
            } else {
                format!("s3://{bucket}/{prefix}")
            };
            ir.cold_tap = Some(MigratedColdTap {
                destination,
                region: s3.get_str("region").unwrap_or_default(),
                endpoint: s3.get_str("endpoint").unwrap_or_default(),
            });
            ir.mapped_destinations += 1;
            return;
        }
        ir.warnings.push(format!(
            "OTel awss3 exporter '{name}' missing s3uploader.s3_bucket; skipped [cold_tap]"
        ));
        return;
    }

    let dest_name = ir.unique_dest_name(name);
    let mut dest = MigratedDest {
        name: dest_name,
        ..MigratedDest::default()
    };
    if let Some(comp) = cfg
        .get_str("compression")
        .or_else(|| cfg.get_str("compress"))
    {
        dest.compression = normalize_compression(&comp);
    }

    match kind.as_str() {
        "otlphttp" => {
            dest.kind = "otlp_http";
            let raw_ep = cfg
                .get_str("endpoint")
                .unwrap_or_else(|| "http://127.0.0.1:4318".to_owned());
            dest.endpoint = ensure_http_scheme(&raw_ep, false);
        }
        "clickhouse" => {
            dest.kind = "clickhouse";
            let raw_ep = cfg
                .get_str("endpoint")
                .unwrap_or_else(|| "http://127.0.0.1:8123".to_owned());
            dest.endpoint = ensure_http_scheme(&raw_ep, false);
            dest.database = cfg
                .get_str("database")
                .unwrap_or_else(|| "default".to_owned());
            dest.table = cfg
                .get_str("logs_table_name")
                .or_else(|| cfg.get_str("traces_table_name"))
                .or_else(|| cfg.get_str("table"))
                .unwrap_or_else(|| "hallow_logs".to_owned());
        }
        "loki" => {
            dest.kind = "loki";
            let raw_ep = cfg
                .get_str("endpoint")
                .unwrap_or_else(|| "http://127.0.0.1:3100".to_owned());
            dest.endpoint = ensure_http_scheme(&raw_ep, false);
        }
        "datadog" => {
            dest.kind = "datadog_logs";
            let site = cfg
                .get("api")
                .and_then(|a| a.get_str("site"))
                .unwrap_or_else(|| "datadoghq.com".to_owned());
            dest.endpoint = format!("https://http-intake.logs.{site}");
            if let Some(key) = cfg.get("api").and_then(|a| a.get_str("key")) {
                assign_secret(&key, &mut dest.token, &mut dest.token_env, name, ir);
            }
        }
        "splunk_hec" => {
            dest.kind = "splunk_hec";
            let raw_ep = cfg
                .get_str("endpoint")
                .unwrap_or_else(|| "https://127.0.0.1:8088".to_owned());
            dest.endpoint = ensure_http_scheme(&raw_ep, true);
            dest.index = cfg.get_str("index").unwrap_or_else(|| "main".to_owned());
            if let Some(tok) = cfg.get_str("token") {
                assign_secret(&tok, &mut dest.token, &mut dest.token_env, name, ir);
            }
        }
        "kafka" => {
            dest.kind = "kafka";
            let brokers = cfg.get_str_list("brokers");
            if brokers.is_empty() {
                dest.brokers.push("127.0.0.1:9092".to_owned());
            } else {
                dest.brokers = brokers;
            }
            dest.topic = cfg
                .get_str("topic")
                .unwrap_or_else(|| "hallow-events".to_owned());
        }
        "elasticsearch" | "opensearch" => {
            dest.kind = "elastic_bulk";
            let endpoints = cfg.get_str_list("endpoints");
            let raw_ep = endpoints
                .first()
                .cloned()
                .or_else(|| cfg.get_str("endpoint"))
                .unwrap_or_else(|| "http://127.0.0.1:9200".to_owned());
            dest.endpoint = ensure_http_scheme(&raw_ep, false);
            dest.index = cfg
                .get_str("logs_index")
                .or_else(|| cfg.get_str("index"))
                .unwrap_or_else(|| "hallow-logs".to_owned());
        }
        "prometheusremotewrite" => {
            dest.kind = "prom_remote_write";
            let raw_ep = cfg
                .get_str("endpoint")
                .unwrap_or_else(|| "http://127.0.0.1:9090/api/v1/write".to_owned());
            dest.endpoint = ensure_http_scheme(&raw_ep, false);
        }
        "debug" | "logging" => {
            ir.warnings.push(format!(
                "OTel '{name}' debug exporter omitted; use Hallow's Live Capture UI or [logging] level=\"debug\""
            ));
            return;
        }
        other => {
            ir.warnings.push(format!(
                "OTel exporter '{name}' (type='{other}') has no automatic mapping; configure manually"
            ));
            return;
        }
    }

    ir.destinations.push(dest);
    ir.mapped_destinations += 1;
}

// ============================================================================
// 3. Fluent Bit INI Parser & Migration
// ============================================================================

#[derive(Debug)]
struct IniSection {
    header: String,
    pairs: Vec<(String, String)>,
}

impl IniSection {
    fn get(&self, key: &str) -> Option<&str> {
        self.pairs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
    }

    fn get_all(&self, key: &str) -> Vec<&str> {
        self.pairs
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

fn parse_fluent_bit_ini(input: &str) -> Result<Vec<IniSection>, String> {
    let mut sections: Vec<IniSection> = Vec::new();
    for (idx, raw) in input.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(inner) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let header = inner.trim().to_ascii_uppercase();
            if header.is_empty() {
                return Err(format!("empty INI section header on line {}", idx + 1));
            }
            sections.push(IniSection {
                header,
                pairs: Vec::new(),
            });
            continue;
        }
        let Some(cur) = sections.last_mut() else {
            return Err(format!(
                "Fluent Bit key-value line {} appeared before any [SECTION] header",
                idx + 1
            ));
        };
        let split_pos = line
            .find(|c: char| c.is_ascii_whitespace())
            .ok_or_else(|| format!("malformed Fluent Bit INI directive on line {}", idx + 1))?;
        let key = line[..split_pos].trim().to_owned();
        let val = line[split_pos..].trim().to_owned();
        cur.pairs.push((key, val));
    }
    if sections.is_empty() {
        return Err("no Fluent Bit [INPUT], [FILTER], or [OUTPUT] sections found".to_owned());
    }
    Ok(sections)
}

fn migrate_fluent_bit(input: &str, ir: &mut MigratedConfig) -> Result<(), String> {
    let sections = parse_fluent_bit_ini(input)?;
    for (idx, sec) in sections.iter().enumerate() {
        match sec.header.as_str() {
            "INPUT" => migrate_fb_input(sec, ir),
            "FILTER" => migrate_fb_filter(idx, sec, ir),
            "OUTPUT" => migrate_fb_output(idx, sec, ir),
            "SERVICE" | "PARSER" | "MULTILINE_PARSER" => {}
            other => {
                ir.warnings.push(format!(
                    "Fluent Bit section '[{other}]' has no automatic mapping; skipped"
                ));
            }
        }
    }
    Ok(())
}

fn migrate_fb_input(sec: &IniSection, ir: &mut MigratedConfig) {
    let name = sec.get("Name").unwrap_or("").trim().to_ascii_lowercase();
    let listen = sec.get("Listen").unwrap_or("0.0.0.0").trim();
    match name.as_str() {
        "tail" => {
            let paths = sec.get("Path").map(split_csv_values).unwrap_or_default();
            let slot = ir.files.get_or_insert_with(MigratedFiles::default);
            for p in paths {
                if !slot.paths.contains(&p) {
                    slot.paths.push(p);
                }
            }
            if let Some(db) = sec.get("DB")
                && slot.checkpoint_path.is_empty()
            {
                db.clone_into(&mut slot.checkpoint_path);
            }
            if sec
                .get("Multiline")
                .is_some_and(|v| v.eq_ignore_ascii_case("on"))
                || sec.get("multiline.parser").is_some()
            {
                slot.multiline = true;
            }
            slot.enabled = !slot.paths.is_empty();
            if !slot.enabled {
                ir.warnings.push(
                    "Fluent Bit [INPUT] tail missing Path; sources.files left disabled".to_owned(),
                );
            }
            ir.mapped_sources += 1;
        }
        "syslog" => {
            let port = sec.get("Port").unwrap_or("5140").trim();
            let mode = sec.get("Mode").unwrap_or("udp").trim().to_ascii_lowercase();
            let addr = format!("{listen}:{port}");
            let slot = ir.syslog.get_or_insert_with(MigratedSyslog::default);
            if mode == "tcp" {
                slot.tcp_addr = addr;
            } else {
                slot.udp_addr = addr;
            }
            ir.mapped_sources += 1;
        }
        "forward" => {
            let port = sec.get("Port").unwrap_or("24224").trim();
            ir.fluent = Some(MigratedFluent {
                addr: format!("{listen}:{port}"),
            });
            ir.mapped_sources += 1;
        }
        "http" => {
            let port = sec.get("Port").unwrap_or("8088").trim();
            let slot = ir.http.get_or_insert_with(MigratedHttp::default);
            if slot.addr.is_empty() {
                slot.addr = format!("{listen}:{port}");
            }
            ir.mapped_sources += 1;
        }
        "opentelemetry" => {
            let port = sec.get("Port").unwrap_or("4318").trim();
            ir.ingress_notes.push(
                "Migrated from Fluent Bit [INPUT] opentelemetry (native Hallow OTLP HTTP ingress)."
                    .to_owned(),
            );
            ir.set_ingress_http(&format!("{listen}:{port}"));
            ir.mapped_sources += 1;
        }
        "statsd" => {
            let port = sec.get("Port").unwrap_or("8125").trim();
            let slot = ir.statsd.get_or_insert_with(MigratedStatsd::default);
            slot.udp_addr = format!("{listen}:{port}");
            ir.mapped_sources += 1;
        }
        other => {
            ir.warnings.push(format!(
                "Fluent Bit [INPUT] Name='{other}' has no automatic mapping; configure manually"
            ));
        }
    }
}

fn migrate_fb_filter(idx: usize, sec: &IniSection, ir: &mut MigratedConfig) {
    let name = sec.get("Name").unwrap_or("").trim().to_ascii_lowercase();
    match name.as_str() {
        "grep" => {
            let mut steps = Vec::new();
            for rule in sec.get_all("Regex") {
                if let Some((field, pat)) = split_two_tokens(rule) {
                    let expr = format!("{field} ~= {}", toml_quote(pat));
                    if is_valid_hallow_filter_expr(&expr) {
                        steps.push(MigratedStep::Filter {
                            expr,
                            drop_on_false: true,
                        });
                    } else {
                        ir.warnings.push(format!(
                            "Fluent Bit grep Regex '{rule}' could not be compiled as Hallow filter; review manually"
                        ));
                    }
                }
            }
            for rule in sec.get_all("Exclude") {
                if let Some((field, pat)) = split_two_tokens(rule) {
                    let expr = format!("!({field} ~= {})", toml_quote(pat));
                    if is_valid_hallow_filter_expr(&expr) {
                        steps.push(MigratedStep::Filter {
                            expr,
                            drop_on_false: true,
                        });
                    } else {
                        ir.warnings.push(format!(
                            "Fluent Bit grep Exclude '{rule}' could not be compiled as Hallow filter; review manually"
                        ));
                    }
                }
            }
            if !steps.is_empty() {
                let pipe_name = ir.unique_pipe_name(&format!("fb_grep_{idx}"));
                ir.pipelines.push(MigratedPipeline {
                    name: pipe_name,
                    steps,
                });
            }
            ir.mapped_transforms += 1;
        }
        "modify" => {
            let mut steps = Vec::new();
            let mut dropped = Vec::new();
            for (k, v) in &sec.pairs {
                match k.to_ascii_lowercase().as_str() {
                    "set" | "add" => {
                        if let Some((field, val)) = split_two_tokens(v) {
                            steps.push(MigratedStep::Set {
                                field: field.to_owned(),
                                value: val.to_owned(),
                            });
                        }
                    }
                    "rename" => {
                        if let Some((from, to)) = split_two_tokens(v) {
                            steps.push(MigratedStep::Rename {
                                from: from.to_owned(),
                                to: to.to_owned(),
                            });
                        }
                    }
                    "copy" => {
                        if let Some((from, to)) = split_two_tokens(v) {
                            steps.push(MigratedStep::CopyField {
                                from: from.to_owned(),
                                to: to.to_owned(),
                            });
                        }
                    }
                    "remove" => {
                        let f = v.trim();
                        if !f.is_empty() {
                            dropped.push(f.to_owned());
                        }
                    }
                    _ => {}
                }
            }
            if !dropped.is_empty() {
                steps.push(MigratedStep::DropFields { fields: dropped });
            }
            if !steps.is_empty() {
                let pipe_name = ir.unique_pipe_name(&format!("fb_modify_{idx}"));
                ir.pipelines.push(MigratedPipeline {
                    name: pipe_name,
                    steps,
                });
            }
            ir.mapped_transforms += 1;
        }
        other => {
            ir.warnings.push(format!(
                "Fluent Bit [FILTER] Name='{other}' has no automatic mapping; translate to [pipelines] if needed"
            ));
        }
    }
}

#[allow(clippy::too_many_lines)]
fn migrate_fb_output(idx: usize, sec: &IniSection, ir: &mut MigratedConfig) {
    let name = sec.get("Name").unwrap_or("").trim().to_ascii_lowercase();
    let tls_on = sec.get("TLS").is_some_and(|v| v.eq_ignore_ascii_case("on"));
    let scheme = if tls_on { "https" } else { "http" };
    let host = sec.get("Host").unwrap_or("127.0.0.1").trim();

    if name == "s3" {
        let bucket = sec.get("bucket").unwrap_or("").trim();
        if bucket.is_empty() {
            ir.warnings
                .push("Fluent Bit [OUTPUT] s3 missing bucket; skipped [cold_tap]".to_owned());
            return;
        }
        let region = sec.get("region").unwrap_or("").trim().to_owned();
        let prefix = sec
            .get("s3_key_format")
            .unwrap_or("")
            .split('$')
            .next()
            .unwrap_or("")
            .trim_matches('/')
            .to_owned();
        let destination = if prefix.is_empty() {
            format!("s3://{bucket}")
        } else {
            format!("s3://{bucket}/{prefix}")
        };
        ir.cold_tap = Some(MigratedColdTap {
            destination,
            region,
            endpoint: sec.get("endpoint").unwrap_or("").trim().to_owned(),
        });
        ir.mapped_destinations += 1;
        return;
    }

    let dest_name = ir.unique_dest_name(sec.get("Alias").unwrap_or(&format!("{name}_{idx}")));
    let mut dest = MigratedDest {
        name: dest_name,
        ..MigratedDest::default()
    };
    if let Some(comp) = sec.get("compress") {
        dest.compression = normalize_compression(comp);
    }

    match name.as_str() {
        "es" | "opensearch" => {
            let port = sec.get("Port").unwrap_or("9200").trim();
            dest.kind = "elastic_bulk";
            dest.endpoint = format!("{scheme}://{host}:{port}");
            sec.get("Index")
                .or_else(|| sec.get("Logstash_Prefix"))
                .unwrap_or("hallow-logs")
                .trim()
                .clone_into(&mut dest.index);
            if let Some(u) = sec.get("HTTP_User") {
                u.trim().clone_into(&mut dest.username);
            }
            if let Some(p) = sec.get("HTTP_Passwd") {
                assign_secret(p, &mut dest.password, &mut dest.password_env, &name, ir);
            }
        }
        "loki" => {
            let port = sec.get("Port").unwrap_or("3100").trim();
            dest.kind = "loki";
            dest.endpoint = format!("{scheme}://{host}:{port}");
        }
        "splunk" => {
            let port = sec.get("Port").unwrap_or("8088").trim();
            dest.kind = "splunk_hec";
            dest.endpoint = format!("{scheme}://{host}:{port}");
            if let Some(tok) = sec.get("Splunk_Token") {
                assign_secret(tok, &mut dest.token, &mut dest.token_env, &name, ir);
            }
        }
        "datadog" => {
            let dd_host = sec
                .get("Host")
                .unwrap_or("http-intake.logs.datadoghq.com")
                .trim();
            let dd_scheme = if sec
                .get("TLS")
                .is_some_and(|v| v.eq_ignore_ascii_case("off"))
            {
                "http"
            } else {
                "https"
            };
            dest.kind = "datadog_logs";
            dest.endpoint = format!("{dd_scheme}://{dd_host}");
            if let Some(key) = sec.get("apikey") {
                assign_secret(key, &mut dest.token, &mut dest.token_env, &name, ir);
            }
        }
        "kafka" => {
            dest.kind = "kafka";
            let brokers = sec.get("Brokers").map(split_csv_values).unwrap_or_default();
            dest.brokers = if brokers.is_empty() {
                vec!["127.0.0.1:9092".to_owned()]
            } else {
                brokers
            };
            sec.get("Topics")
                .and_then(|t| t.split(',').next())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("hallow-events")
                .clone_into(&mut dest.topic);
        }
        "http" => {
            let port = sec.get("Port").unwrap_or("8080").trim();
            let uri = sec.get("URI").unwrap_or("/").trim();
            let sep = if uri.starts_with('/') { "" } else { "/" };
            dest.kind = "webhook";
            dest.endpoint = format!("{scheme}://{host}:{port}{sep}{uri}");
        }
        "opentelemetry" => {
            let port = sec.get("Port").unwrap_or("4318").trim();
            dest.kind = "otlp_http";
            dest.endpoint = format!("{scheme}://{host}:{port}");
        }
        "stdout" | "null" => {
            ir.warnings.push(format!(
                "Fluent Bit [OUTPUT] '{name}' omitted; use Hallow Live Capture UI or [logging]"
            ));
            return;
        }
        other => {
            ir.warnings.push(format!(
                "Fluent Bit [OUTPUT] Name='{other}' has no automatic mapping; configure manually"
            ));
            return;
        }
    }

    ir.destinations.push(dest);
    ir.mapped_destinations += 1;
}

// ============================================================================
// 4. Cribl Stream YAML Migration (pipeline.yml & Combined Bundle)
// ============================================================================

fn migrate_cribl(input: &str, ir: &mut MigratedConfig) -> Result<(), String> {
    let root = parse_yaml_document(input)?;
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

    if let Some(inputs) = root.get("inputs") {
        for (id, cfg) in cribl_entries(inputs, "input") {
            migrate_cribl_input(&id, cfg, ir);
        }
    }

    let mut pipe_id_map: BTreeMap<String, String> = BTreeMap::new();
    if let Some(pipelines) = root.get("pipelines") {
        for (id, cfg) in cribl_entries(pipelines, "pipeline") {
            let mapped = migrate_cribl_pipeline(&id, cfg, ir);
            pipe_id_map.insert(id, mapped);
        }
    }
    if has_standalone_pipeline {
        let pipe_id = root
            .get_str("id")
            .unwrap_or_else(|| "cribl_pipeline".to_owned());
        let mapped = migrate_cribl_pipeline(&pipe_id, &root, ir);
        pipe_id_map.insert(pipe_id, mapped);
    }

    if let Some(routes_val) = root.get("routes") {
        let route_items = routes_val
            .as_seq()
            .or_else(|| routes_val.get("routes").and_then(YamlVal::as_seq))
            .unwrap_or(&[]);
        migrate_cribl_routes(route_items, &mut pipe_id_map, ir);
    }

    if let Some(outputs) = root.get("outputs") {
        for (id, cfg) in cribl_entries(outputs, "output") {
            migrate_cribl_output(&id, cfg, ir);
        }
    }

    Ok(())
}

fn cribl_entries<'a>(val: &'a YamlVal, fallback_prefix: &str) -> Vec<(String, &'a YamlVal)> {
    match val {
        YamlVal::Map(entries) => entries.iter().map(|(k, v)| (k.clone(), v)).collect(),
        YamlVal::Seq(items) => items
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
        YamlVal::Scalar(_) => Vec::new(),
    }
}

fn cribl_is_disabled(cfg: &YamlVal) -> bool {
    cfg.get_str("disabled")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
}

fn cribl_src_field(raw: Option<&str>) -> String {
    match raw.map(str::trim) {
        None | Some("" | "_raw" | "body") => String::new(),
        Some(other) => other.to_owned(),
    }
}

#[allow(clippy::too_many_lines)]
fn migrate_cribl_input(id: &str, cfg: &YamlVal, ir: &mut MigratedConfig) {
    if cribl_is_disabled(cfg) {
        return;
    }
    let kind = cfg
        .get_str("type")
        .unwrap_or_else(|| id.to_owned())
        .to_ascii_lowercase();
    let host = cfg.get_str("host").unwrap_or_else(|| "0.0.0.0".to_owned());

    match kind.as_str() {
        "syslog" => {
            let slot = ir.syslog.get_or_insert_with(MigratedSyslog::default);
            if let Some(udp_port) = cfg.get_str("udpPort") {
                slot.udp_addr = format!("{host}:{udp_port}");
            }
            if let Some(tcp_port) = cfg.get_str("tcpPort") {
                slot.tcp_addr = format!("{host}:{tcp_port}");
            }
            if slot.udp_addr.is_empty() && slot.tcp_addr.is_empty() {
                let port = cfg.get_str("port").unwrap_or_else(|| "5140".to_owned());
                slot.udp_addr = format!("{host}:{port}");
            }
            if slot.default_service.is_empty() {
                "syslog".clone_into(&mut slot.default_service);
            }
            ir.mapped_sources += 1;
        }
        "splunk_hec" => {
            let port = cfg.get_str("port").unwrap_or_else(|| "8088".to_owned());
            let slot = ir.http.get_or_insert_with(MigratedHttp::default);
            if slot.addr.is_empty() {
                slot.addr = format!("{host}:{port}");
            }
            let token_opt = cfg.get_str("token").or_else(|| {
                cfg.get("authTokens")
                    .and_then(YamlVal::as_seq)
                    .and_then(|s| s.first())
                    .and_then(|item| item.get_str("token"))
            });
            if let Some(tok) = token_opt {
                if let Some(env_name) = extract_env_var(&tok) {
                    slot.splunk_hec_token_env = env_name;
                } else {
                    ir.warnings.push(format!(
                        "Cribl splunk_hec input '{id}' has literal token; configure sources.http.splunk_hec_token_env"
                    ));
                }
            }
            ir.mapped_sources += 1;
        }
        "open_telemetry" | "otlp" => {
            ir.ingress_notes.push(format!(
                "Migrated from Cribl open_telemetry input '{id}' (native Hallow OTLP ingress)."
            ));
            let grpc_port = cfg
                .get_str("grpcPort")
                .or_else(|| cfg.get_str("port"))
                .unwrap_or_else(|| "4317".to_owned());
            ir.set_ingress_grpc(&format!("{host}:{grpc_port}"));
            if let Some(http_port) = cfg.get_str("httpPort") {
                ir.set_ingress_http(&format!("{host}:{http_port}"));
            }
            ir.mapped_sources += 1;
        }
        "kafka" | "confluent_cloud" | "msk" => {
            let brokers = cfg.get_str_list("brokers");
            let topics = cfg.get_str_list("topics");
            let valid = !brokers.is_empty() && !topics.is_empty();
            if !valid {
                ir.warnings.push(format!(
                    "Cribl kafka input '{id}' missing brokers or topics; sources.kafka left disabled"
                ));
            }
            let start_offset = if cfg
                .get_str("fromBeginning")
                .is_some_and(|v| v.eq_ignore_ascii_case("true"))
            {
                "earliest"
            } else {
                "latest"
            };
            ir.kafka = Some(MigratedKafka {
                enabled: valid,
                brokers,
                topics,
                consumer_group: cfg
                    .get_str("groupId")
                    .unwrap_or_else(|| "hallow-consumer".to_owned()),
                start_offset: start_offset.to_owned(),
            });
            ir.mapped_sources += 1;
        }
        "s3" | "sqs" => {
            let queue_url = cfg
                .get_str("queueName")
                .or_else(|| cfg.get_str("sqsQueueUrl"))
                .or_else(|| cfg.get_str("queueUrl"))
                .unwrap_or_default();
            let region = cfg
                .get_str("region")
                .or_else(|| cfg.get_str("awsRegion"))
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
            ir.mapped_sources += 1;
        }
        "http" | "http_raw" | "datadog" | "elastic" | "loki" => {
            let port = cfg.get_str("port").unwrap_or_else(|| "8088".to_owned());
            let slot = ir.http.get_or_insert_with(MigratedHttp::default);
            if slot.addr.is_empty() {
                slot.addr = format!("{host}:{port}");
            }
            ir.mapped_sources += 1;
        }
        "statsd" | "statsd_ext" => {
            let slot = ir.statsd.get_or_insert_with(MigratedStatsd::default);
            if let Some(udp_port) = cfg.get_str("udpPort").or_else(|| cfg.get_str("port")) {
                slot.udp_addr = format!("{host}:{udp_port}");
            }
            if let Some(tcp_port) = cfg.get_str("tcpPort") {
                slot.tcp_addr = format!("{host}:{tcp_port}");
            }
            if slot.udp_addr.is_empty() && slot.tcp_addr.is_empty() {
                slot.udp_addr = format!("{host}:8125");
            }
            ir.mapped_sources += 1;
        }
        "prometheus" | "prometheus_rw" => {
            let raw_targets = cfg
                .get("targetList")
                .or_else(|| cfg.get("targets"))
                .and_then(YamlVal::as_seq);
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
                    let port = cfg.get_str("port").unwrap_or_else(|| "8088".to_owned());
                    slot.addr = format!("{host}:{port}");
                }
                ir.warnings.push(format!(
                    "Cribl prometheus input '{id}' mapped to [sources.http] (POST /api/v1/write Remote Write)"
                ));
            } else {
                let interval_ms = cfg
                    .get_str("interval")
                    .and_then(|s| s.parse::<u64>().ok())
                    .map_or(15_000, |sec| {
                        sec.saturating_mul(1_000).clamp(200, 3_600_000)
                    });
                ir.prometheus_scrape = Some(MigratedPromScrape {
                    enabled: true,
                    scrape_interval_ms: interval_ms,
                    targets,
                });
            }
            ir.mapped_sources += 1;
        }
        other => {
            ir.warnings.push(format!(
                "Cribl input '{id}' (type='{other}') has no automatic mapping; configure manually"
            ));
        }
    }
}

fn migrate_cribl_pipeline(id: &str, cfg: &YamlVal, ir: &mut MigratedConfig) -> String {
    let pipe_name = ir.unique_pipe_name(id);
    let funcs = cfg
        .get("conf")
        .and_then(|c| c.get("functions"))
        .or_else(|| cfg.get("functions"))
        .and_then(YamlVal::as_seq)
        .unwrap_or(&[]);

    let mut steps = Vec::new();
    for func in funcs {
        migrate_cribl_function(&pipe_name, func, &mut steps, ir);
    }
    ir.pipelines.push(MigratedPipeline {
        name: pipe_name.clone(),
        steps,
    });
    pipe_name
}

#[allow(clippy::too_many_lines)]
fn migrate_cribl_function(
    pipe_name: &str,
    func: &YamlVal,
    steps: &mut Vec<MigratedStep>,
    ir: &mut MigratedConfig,
) {
    if cribl_is_disabled(func) {
        return;
    }
    let func_id = func.get_str("id").unwrap_or_default().to_ascii_lowercase();
    let conf = func.get("conf");
    let fn_filter = func.get_str("filter").unwrap_or_default();

    if func_id != "drop"
        && func_id != "filter"
        && func_id != "comment"
        && !fn_filter.trim().is_empty()
        && !fn_filter.trim().eq_ignore_ascii_case("true")
    {
        ir.warnings.push(format!(
            "Cribl pipeline '{pipe_name}' function '{func_id}' has conditional filter '{fn_filter}'; review as a separate Hallow route or filter step"
        ));
    }

    match func_id.as_str() {
        "serde" | "parser" => {
            migrate_cribl_serde(pipe_name, conf, steps, ir);
        }
        "serialize" => {
            migrate_cribl_serialize(pipe_name, conf, steps, ir);
        }
        "drop" => {
            migrate_cribl_drop_or_filter(pipe_name, &fn_filter, conf, true, steps, ir);
        }
        "filter" => {
            migrate_cribl_drop_or_filter(pipe_name, &fn_filter, conf, false, steps, ir);
        }
        "mask" => {
            migrate_cribl_mask(pipe_name, conf, steps, ir);
        }
        "eval" => {
            migrate_cribl_eval(pipe_name, conf, steps, ir);
        }
        "regex_extract" => {
            migrate_cribl_regex_extract(pipe_name, conf, steps, ir);
        }
        "rename" => {
            migrate_cribl_rename(pipe_name, conf, steps, ir);
        }
        "sampling" => {
            migrate_cribl_sampling(pipe_name, conf, steps, ir);
        }
        "suppress" => {
            migrate_cribl_suppress(pipe_name, conf, steps, ir);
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

fn migrate_cribl_drop_or_filter(
    pipe_name: &str,
    fn_filter: &str,
    conf: Option<&YamlVal>,
    is_drop: bool,
    steps: &mut Vec<MigratedStep>,
    ir: &mut MigratedConfig,
) {
    let eff_filter = if fn_filter.trim().is_empty() {
        conf.and_then(|c| c.get_str("filter")).unwrap_or_default()
    } else {
        fn_filter.to_owned()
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

    if let Some(translated) = cribl_filter_to_hallow(trimmed) {
        let keep_expr = if is_drop {
            format!("!({translated})")
        } else {
            translated
        };
        if is_valid_hallow_filter_expr(&keep_expr) {
            steps.push(MigratedStep::Filter {
                expr: keep_expr,
                drop_on_false: true,
            });
            ir.mapped_transforms += 1;
            return;
        }
    }

    if let Some(hql) = cribl_js_to_hallow_ql(trimmed) {
        let keep_hql = if is_drop { format!("!({hql})") } else { hql };
        if crate::expr::CompiledExpr::compile(&keep_hql).is_ok() {
            let tmp_field = "__hallow_filter".to_owned();
            steps.push(MigratedStep::Eval {
                field: tmp_field.clone(),
                expr: keep_hql,
            });
            steps.push(MigratedStep::Filter {
                expr: "__hallow_filter == true".to_owned(),
                drop_on_false: true,
            });
            steps.push(MigratedStep::DropFields {
                fields: vec![tmp_field],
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
    conf: Option<&YamlVal>,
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
            steps.push(MigratedStep::ParseJson { source });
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
    conf: Option<&YamlVal>,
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
    conf: Option<&YamlVal>,
    steps: &mut Vec<MigratedStep>,
    ir: &mut MigratedConfig,
) {
    ir.pii_enabled = true;
    steps.push(MigratedStep::RedactPii);
    ir.mapped_transforms += 1;

    let Some(rules) = conf.and_then(|c| c.get("rules")).and_then(YamlVal::as_seq) else {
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
        let compiles = MetaRegex::builder()
            .syntax(syntax::Config::new().unicode(false))
            .build(&pattern)
            .is_ok();
        if !compiles {
            ir.warnings.push(format!(
                "Cribl mask rule #{idx} regex '{raw_re}' in pipeline '{pipe_name}' uses unsupported syntax; review manually"
            ));
            continue;
        }

        let rule_name = sanitize_ident(&format!("{pipe_name}_mask_{idx}"), "cribl_mask");
        if replace_expr.trim().is_empty() {
            ir.pii_custom_rules.push(MigratedPiiRule {
                name: rule_name,
                pattern,
                action: "mask",
                replacement: "[REDACTED]".to_owned(),
            });
        } else if let Some(lit) = unquote_single_js_literal(&replace_expr) {
            ir.pii_custom_rules.push(MigratedPiiRule {
                name: rule_name,
                pattern,
                action: "mask",
                replacement: lit,
            });
        } else if replace_expr.to_ascii_lowercase().contains("sha256") {
            ir.pii_custom_rules.push(MigratedPiiRule {
                name: rule_name,
                pattern,
                action: "sha256_hash",
                replacement: String::new(),
            });
        } else {
            ir.warnings.push(format!(
                "Cribl mask rule #{idx} JS expression '{replace_expr}' in pipeline '{pipe_name}' needs manual [pii.custom_rules] review"
            ));
        }
    }
}

fn migrate_cribl_eval(
    pipe_name: &str,
    conf: Option<&YamlVal>,
    steps: &mut Vec<MigratedStep>,
    ir: &mut MigratedConfig,
) {
    let Some(c) = conf else {
        return;
    };
    let mut mapped_any = false;

    if let Some(adds) = c.get("add").and_then(YamlVal::as_seq) {
        for entry in adds {
            if cribl_is_disabled(entry) {
                continue;
            }
            let Some(name) = entry.get_str("name") else {
                continue;
            };
            let raw_val = entry.get_str("value").unwrap_or_default();
            match cribl_eval_value_to_step(&name, &raw_val) {
                Ok(step) => {
                    steps.push(step);
                    mapped_any = true;
                }
                Err(expr) => {
                    ir.warnings.push(format!(
                        "Cribl eval expression for '{name}' ('{expr}') in pipeline '{pipe_name}' needs manual Hallow-QL translation"
                    ));
                }
            }
        }
    }

    let remove_list = c.get_str_list("remove");
    if !remove_list.is_empty() {
        let mut exact = Vec::new();
        for f in remove_list {
            if f.contains('*') {
                ir.warnings.push(format!(
                    "Cribl eval remove wildcard '{f}' in pipeline '{pipe_name}' needs explicit field list in drop_fields"
                ));
            } else {
                exact.push(f);
            }
        }
        if !exact.is_empty() {
            steps.push(MigratedStep::DropFields { fields: exact });
            mapped_any = true;
        }
    }

    let keep_list = c.get_str_list("keep");
    if !keep_list.is_empty() {
        let mut exact = Vec::new();
        for f in keep_list {
            if f.contains('*') {
                ir.warnings.push(format!(
                    "Cribl eval keep wildcard '{f}' in pipeline '{pipe_name}' needs explicit field list in keep_fields"
                ));
            } else {
                exact.push(f);
            }
        }
        if !exact.is_empty() {
            steps.push(MigratedStep::KeepFields { fields: exact });
            mapped_any = true;
        }
    }

    if mapped_any {
        ir.mapped_transforms += 1;
    }
}

fn migrate_cribl_regex_extract(
    pipe_name: &str,
    conf: Option<&YamlVal>,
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
    if let Some(list) = c.get("regexList").and_then(YamlVal::as_seq) {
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
    conf: Option<&YamlVal>,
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
    if let Some(pairs) = c.get("rename").and_then(YamlVal::as_seq) {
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
    conf: Option<&YamlVal>,
    steps: &mut Vec<MigratedStep>,
    ir: &mut MigratedConfig,
) {
    let mut rate = conf
        .and_then(|c| c.get_str("sampleRate").or_else(|| c.get_str("rate")))
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);

    if let Some(rules) = conf.and_then(|c| c.get("rules")).and_then(YamlVal::as_seq)
        && !rules.is_empty()
    {
        if rate == 0 {
            rate = rules
                .first()
                .and_then(|r| r.get_str("rate").or_else(|| r.get_str("sampleRate")))
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(10);
        }
        if rules.len() > 1 {
            ir.warnings.push(format!(
                "Cribl sampling in pipeline '{pipe_name}' defines {} conditional rules; mapped primary rate=1/{rate}, split remaining rules into dedicated Hallow routes",
                rules.len()
            ));
        }
    }

    let eff_rate = rate.max(1);
    let key_field = conf.and_then(|c| c.get_str("keyField")).unwrap_or_default();
    steps.push(MigratedStep::Sample {
        rate: eff_rate,
        key_field,
    });
    ir.mapped_transforms += 1;
}

fn migrate_cribl_suppress(
    pipe_name: &str,
    conf: Option<&YamlVal>,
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

fn migrate_cribl_routes(
    routes: &[YamlVal],
    pipe_id_map: &mut BTreeMap<String, String>,
    ir: &mut MigratedConfig,
) {
    let mut used_route_names = BTreeSet::new();
    let mut drop_pipe_name: Option<String> = None;

    for (idx, route) in routes.iter().enumerate() {
        if cribl_is_disabled(route) {
            continue;
        }
        let raw_name = route
            .get_str("name")
            .or_else(|| route.get_str("id"))
            .unwrap_or_else(|| format!("cribl_route_{idx}"));
        let base_rname = sanitize_ident(&raw_name, "cribl_route");
        let mut route_name = base_rname.clone();
        if !used_route_names.insert(route_name.clone()) {
            for suffix in 2u32..10_000 {
                let cand = format!("{base_rname}_{suffix}");
                if used_route_names.insert(cand.clone()) {
                    route_name = cand;
                    break;
                }
            }
        }

        let raw_filter = route.get_str("filter").unwrap_or_else(|| "true".to_owned());
        let filter = if let Some(translated) = cribl_filter_to_hallow(&raw_filter) {
            translated
        } else {
            ir.warnings.push(format!(
                "Cribl route '{raw_name}' filter '{raw_filter}' uses complex JS; defaulted to \"true\" — translate manually"
            ));
            "true".to_owned()
        };

        let raw_pipe = route
            .get_str("pipeline")
            .unwrap_or_else(|| "passthru".to_owned());
        let output = route
            .get_str("output")
            .unwrap_or_else(|| "default".to_owned());
        let final_route = route
            .get_str("final")
            .or_else(|| route.get_str("final_route"))
            .is_none_or(|v| !v.eq_ignore_ascii_case("false"));

        let pipeline = if let Some(mapped) = pipe_id_map.get(&raw_pipe) {
            if output.eq_ignore_ascii_case("devnull") {
                ir.warnings.push(format!(
                    "Cribl route '{raw_name}' targets 'devnull' after pipeline '{raw_pipe}'; add a drop_event step if events should be discarded"
                ));
            }
            mapped.clone()
        } else if output.eq_ignore_ascii_case("devnull")
            && (raw_pipe.eq_ignore_ascii_case("passthru") || raw_pipe.is_empty())
        {
            if let Some(ref existing_drop) = drop_pipe_name {
                existing_drop.clone()
            } else {
                let dp = ir.unique_pipe_name("cribl_devnull_drop");
                ir.pipelines.push(MigratedPipeline {
                    name: dp.clone(),
                    steps: vec![MigratedStep::DropEvent],
                });
                drop_pipe_name = Some(dp.clone());
                dp
            }
        } else {
            let stub = ir.unique_pipe_name(&raw_pipe);
            ir.pipelines.push(MigratedPipeline {
                name: stub.clone(),
                steps: Vec::new(),
            });
            pipe_id_map.insert(raw_pipe.clone(), stub.clone());
            if !raw_pipe.eq_ignore_ascii_case("passthru") {
                ir.warnings.push(format!(
                    "Cribl route '{raw_name}' references pipeline '{raw_pipe}' not defined in bundle; generated empty stub pipeline '{stub}'"
                ));
            }
            stub
        };

        ir.pipe_routes.push(MigratedPipeRoute {
            name: route_name,
            filter,
            pipeline,
            output,
            final_route,
        });
    }
}

#[allow(clippy::too_many_lines)]
fn migrate_cribl_output(id: &str, cfg: &YamlVal, ir: &mut MigratedConfig) {
    if cribl_is_disabled(cfg) {
        return;
    }
    let kind = cfg
        .get_str("type")
        .unwrap_or_else(|| id.to_owned())
        .to_ascii_lowercase();

    if kind == "devnull" {
        ir.warnings.push(format!(
            "Cribl devnull output '{id}' omitted; use Hallow pipeline drop_event or filter steps to discard events"
        ));
        return;
    }

    if kind == "s3" {
        let raw_bucket = cfg.get_str("bucket").unwrap_or_default();
        let bucket = raw_bucket.trim().to_ascii_lowercase();
        let valid_bucket = bucket.len() >= 3
            && bucket.len() <= 63
            && bucket
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.');
        if !valid_bucket {
            ir.warnings.push(format!(
                "Cribl s3 output '{id}' has missing or dynamic bucket '{raw_bucket}'; configure [cold_tap] manually"
            ));
            return;
        }
        let prefix = cfg
            .get_str("destPath")
            .or_else(|| cfg.get_str("prefix"))
            .unwrap_or_default()
            .trim_matches(|c| c == '\'' || c == '"' || c == '`')
            .split('$')
            .next()
            .unwrap_or("")
            .trim_matches('/')
            .replace("..", "");
        let destination = if prefix.is_empty() || prefix.contains(char::is_whitespace) {
            format!("s3://{bucket}")
        } else {
            format!("s3://{bucket}/{prefix}")
        };
        let endpoint = cfg
            .get_str("endpoint")
            .map(|e| ensure_http_scheme(&e, true))
            .unwrap_or_default();
        ir.cold_tap = Some(MigratedColdTap {
            destination,
            region: cfg.get_str("region").unwrap_or_default(),
            endpoint,
        });
        ir.mapped_destinations += 1;
        return;
    }

    if kind == "open_telemetry" || kind == "otlp" {
        let raw_ep = cfg
            .get_str("endpoint")
            .or_else(|| cfg.get_str("url"))
            .unwrap_or_else(|| "http://127.0.0.1:4317".to_owned());
        let endpoint = ensure_http_scheme(&raw_ep, false);
        let proto = cfg
            .get_str("protocol")
            .unwrap_or_else(|| "grpc".to_owned())
            .to_ascii_lowercase();
        if proto != "http" && ir.hot_export.is_none() {
            ir.hot_export = Some(MigratedHotExport {
                endpoint,
                protocol: "grpc".to_owned(),
                headers: Vec::new(),
            });
            ir.mapped_destinations += 1;
            return;
        }
        let dest_name = ir.unique_dest_name(id);
        ir.destinations.push(MigratedDest {
            name: dest_name,
            kind: "otlp_http",
            endpoint,
            ..MigratedDest::default()
        });
        ir.mapped_destinations += 1;
        return;
    }

    let dest_name = ir.unique_dest_name(id);
    let mut dest = MigratedDest {
        name: dest_name.clone(),
        ..MigratedDest::default()
    };

    if let Some(comp) = cfg
        .get_str("compress")
        .or_else(|| cfg.get_str("compression"))
    {
        dest.compression = normalize_compression(&comp);
    }
    if cfg
        .get_str("pqEnabled")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"))
    {
        dest.wal_mode = "on_backpressure";
        dest.wal_dir = format!("/var/lib/hallow/wal/{dest_name}");
        dest.wal_max_bytes = "2GiB";
    }

    match kind.as_str() {
        "splunk_hec" => {
            dest.kind = "splunk_hec";
            let raw_url = cfg
                .get_str("url")
                .or_else(|| cfg.get_str_list("urls").into_iter().next())
                .unwrap_or_else(|| "https://127.0.0.1:8088".to_owned());
            dest.endpoint = ensure_http_scheme(&raw_url, true);
            dest.index = cfg.get_str("index").unwrap_or_else(|| "main".to_owned());
            if let Some(tok) = cfg.get_str("token") {
                assign_secret(&tok, &mut dest.token, &mut dest.token_env, id, ir);
            }
        }
        "splunk" | "splunk_lb" => {
            dest.kind = "splunk_s2s";
            let host = cfg
                .get_str("host")
                .unwrap_or_else(|| "127.0.0.1".to_owned());
            let port = cfg.get_str("port").unwrap_or_else(|| "9997".to_owned());
            dest.endpoint = format!("{host}:{port}");
        }
        "clickhouse" => {
            dest.kind = "clickhouse";
            let raw_url = cfg
                .get_str("url")
                .or_else(|| cfg.get_str("endpoint"))
                .unwrap_or_else(|| "http://127.0.0.1:8123".to_owned());
            dest.endpoint = ensure_http_scheme(&raw_url, false);
            dest.database = cfg
                .get_str("database")
                .unwrap_or_else(|| "default".to_owned());
            dest.table = cfg
                .get_str("tableName")
                .or_else(|| cfg.get_str("table"))
                .unwrap_or_else(|| "hallow_logs".to_owned());
            if let Some(u) = cfg.get_str("username") {
                dest.username = u;
            }
            if let Some(p) = cfg.get_str("password") {
                assign_secret(&p, &mut dest.password, &mut dest.password_env, id, ir);
            }
        }
        "elastic" | "elasticsearch" | "opensearch" => {
            dest.kind = "elastic_bulk";
            let raw_url = cfg
                .get_str("url")
                .or_else(|| cfg.get_str_list("urls").into_iter().next())
                .or_else(|| cfg.get_str("endpoint"))
                .unwrap_or_else(|| "http://127.0.0.1:9200".to_owned());
            dest.endpoint = ensure_http_scheme(&raw_url, false);
            dest.index = cfg
                .get_str("index")
                .unwrap_or_else(|| "hallow-logs".to_owned());
            if let Some(u) = cfg.get_str("username") {
                dest.username = u;
            }
            if let Some(p) = cfg.get_str("password") {
                assign_secret(&p, &mut dest.password, &mut dest.password_env, id, ir);
            } else if let Some(key) = cfg.get_str("apiKey") {
                assign_secret(&key, &mut dest.token, &mut dest.token_env, id, ir);
            }
        }
        "datadog" => {
            dest.kind = "datadog_logs";
            let site = cfg
                .get_str("site")
                .unwrap_or_else(|| "datadoghq.com".to_owned());
            dest.endpoint = cfg.get_str("url").map_or_else(
                || format!("https://http-intake.logs.{site}"),
                |u| ensure_http_scheme(&u, true),
            );
            if let Some(key) = cfg.get_str("apiKey").or_else(|| cfg.get_str("token")) {
                assign_secret(&key, &mut dest.token, &mut dest.token_env, id, ir);
            }
        }
        "loki" | "grafana_cloud" => {
            dest.kind = "loki";
            let raw_url = cfg
                .get_str("url")
                .or_else(|| cfg.get_str("endpoint"))
                .unwrap_or_else(|| "http://127.0.0.1:3100".to_owned());
            dest.endpoint = ensure_http_scheme(&raw_url, false);
            if let Some(u) = cfg.get_str("username") {
                dest.username = u;
            }
            if let Some(p) = cfg.get_str("password") {
                assign_secret(&p, &mut dest.password, &mut dest.password_env, id, ir);
            }
        }
        "kafka" | "confluent_cloud" | "msk" => {
            dest.kind = "kafka";
            let brokers = cfg.get_str_list("brokers");
            dest.brokers = if brokers.is_empty() {
                vec!["127.0.0.1:9092".to_owned()]
            } else {
                brokers
            };
            dest.topic = cfg
                .get_str("topic")
                .unwrap_or_else(|| "hallow-events".to_owned());
        }
        "syslog" => {
            dest.kind = "syslog";
            let host = cfg
                .get_str("host")
                .unwrap_or_else(|| "127.0.0.1".to_owned());
            let port = cfg.get_str("port").unwrap_or_else(|| "514".to_owned());
            dest.endpoint = format!("{host}:{port}");
            let proto = cfg
                .get_str("protocol")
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
                .get_str("url")
                .or_else(|| cfg.get_str("endpoint"))
                .unwrap_or_else(|| "http://127.0.0.1:9090/api/v1/write".to_owned());
            dest.endpoint = ensure_http_scheme(&raw_url, false);
        }
        "webhook" | "http" => {
            dest.kind = "webhook";
            let raw_url = cfg
                .get_str("url")
                .or_else(|| cfg.get_str("endpoint"))
                .unwrap_or_else(|| "http://127.0.0.1:8080".to_owned());
            dest.endpoint = ensure_http_scheme(&raw_url, false);
        }
        other => {
            ir.warnings.push(format!(
                "Cribl output '{id}' (type='{other}') has no automatic mapping; configure manually"
            ));
            return;
        }
    }

    ir.destinations.push(dest);
    ir.mapped_destinations += 1;
}

// --- Cribl JS Filter, Eval & Regex Translation Helpers ---

fn cribl_filter_to_hallow(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("true") {
        return Some("true".to_owned());
    }
    if trimmed.eq_ignore_ascii_case("false") {
        return Some("false".to_owned());
    }

    let step1 = normalize_js_ops_and_quotes(trimmed);
    let step2 = rewrite_js_method_predicates(&step1);
    if is_valid_hallow_filter_expr(&step2) {
        Some(step2)
    } else {
        None
    }
}

/// Convert `===`/`!==` to `==`/`!=` and single-quoted JS string literals to double-quoted
/// literals outside of already double-quoted strings.
fn normalize_js_ops_and_quotes(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len() + 8);
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                out.push('"');
                i += 1;
                while i < bytes.len() {
                    let b = bytes[i];
                    if b == b'\\' && i + 1 < bytes.len() {
                        out.push('\\');
                        out.push(bytes[i + 1] as char);
                        i += 2;
                        continue;
                    }
                    out.push(b as char);
                    i += 1;
                    if b == b'"' {
                        break;
                    }
                }
            }
            b'\'' => {
                out.push('"');
                i += 1;
                while i < bytes.len() {
                    let b = bytes[i];
                    if b == b'\\' && i + 1 < bytes.len() {
                        let next = bytes[i + 1];
                        if next == b'\'' {
                            out.push('\'');
                        } else {
                            out.push('\\');
                            out.push(next as char);
                        }
                        i += 2;
                        continue;
                    }
                    if b == b'\'' {
                        i += 1;
                        break;
                    }
                    if b == b'"' {
                        out.push_str("\\\"");
                    } else {
                        out.push(b as char);
                    }
                    i += 1;
                }
                out.push('"');
            }
            b'=' if bytes.get(i..i + 3) == Some(b"===") => {
                push_spaced_op(&mut out, "==", bytes.get(i + 3));
                i += 3;
            }
            b'=' if bytes.get(i..i + 2) == Some(b"==") => {
                push_spaced_op(&mut out, "==", bytes.get(i + 2));
                i += 2;
            }
            b'!' if bytes.get(i..i + 3) == Some(b"!==") => {
                push_spaced_op(&mut out, "!=", bytes.get(i + 3));
                i += 3;
            }
            b'!' if bytes.get(i..i + 2) == Some(b"!=") => {
                push_spaced_op(&mut out, "!=", bytes.get(i + 2));
                i += 2;
            }
            b => {
                out.push(b as char);
                i += 1;
            }
        }
    }
    out
}

fn push_spaced_op(out: &mut String, op: &str, next: Option<&u8>) {
    if !out.is_empty() && !out.ends_with(' ') {
        out.push(' ');
    }
    out.push_str(op);
    if !matches!(next, Some(b' ' | b'\t')) {
        out.push(' ');
    }
}

/// Rewrite simple JS predicate calls like `field.includes("x")`, `field.startsWith("x")`,
/// `Boolean(field)`, and `field.match(/pat/)` into Hallow filter syntax.
fn rewrite_js_method_predicates(input: &str) -> String {
    let mut s = input.to_owned();
    for (method, hallow_op) in [
        (".includes(", " contains "),
        (".startsWith(", " starts_with "),
    ] {
        while let Some(pos) = s.find(method) {
            let after = &s[pos + method.len()..];
            let Some(close_rel) = find_closing_paren(after) else {
                break;
            };
            let arg = after[..close_rel].trim();
            let rest = &after[close_rel + 1..];
            s = format!("{}{hallow_op}{arg}{rest}", &s[..pos]);
        }
    }
    while let Some(pos) = s.find("Boolean(") {
        let after = &s[pos + "Boolean(".len()..];
        let Some(close_rel) = find_closing_paren(after) else {
            break;
        };
        let arg = after[..close_rel].trim();
        let rest = &after[close_rel + 1..];
        s = format!("{}exists({arg}){rest}", &s[..pos]);
    }
    while let Some(pos) = s.find(".endsWith(") {
        let after = &s[pos + ".endsWith(".len()..];
        let Some(close_rel) = find_closing_paren(after) else {
            break;
        };
        let arg = after[..close_rel].trim();
        let Some(lit) = unquote_single_js_literal(arg) else {
            break;
        };
        let pat = format!("{}$", escape_regex_literal(&lit));
        let rest = &after[close_rel + 1..];
        s = format!("{} ~= {}{rest}", &s[..pos], toml_quote(&pat));
    }
    while let Some(pos) = s.find(".match(") {
        let after = &s[pos + ".match(".len()..];
        let Some(close_rel) = find_closing_paren(after) else {
            break;
        };
        let arg = after[..close_rel].trim();
        let pat = strip_js_regex_delimiters(arg);
        let rest = &after[close_rel + 1..];
        s = format!("{} ~= {}{rest}", &s[..pos], toml_quote(&pat));
    }
    s
}

fn find_closing_paren(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut in_double = false;
    let mut depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_double => {
                i += 2;
                continue;
            }
            b'"' => in_double = !in_double,
            b'(' if !in_double => depth += 1,
            b')' if !in_double => {
                if depth == 0 {
                    return Some(i);
                }
                depth -= 1;
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn unquote_single_js_literal(raw: &str) -> Option<String> {
    let t = raw.trim();
    let bytes = t.as_bytes();
    if bytes.len() < 2 {
        return None;
    }
    let quote = bytes[0];
    if (quote != b'\'' && quote != b'"') || bytes[bytes.len() - 1] != quote {
        return None;
    }
    let mut out = String::with_capacity(bytes.len() - 2);
    let mut i = 1usize;
    while i + 1 < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            if i + 2 >= bytes.len() {
                return None;
            }
            out.push(bytes[i + 1] as char);
            i += 2;
            continue;
        }
        if b == quote {
            // Unescaped quote before end -> e.g. `'a' + 'b'`, not a single string literal.
            return None;
        }
        out.push(b as char);
        i += 1;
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

fn cribl_eval_value_to_step(field: &str, raw_value: &str) -> Result<MigratedStep, String> {
    let t = raw_value.trim();
    if t.is_empty() {
        return Err(raw_value.to_owned());
    }
    if let Some(lit) = unquote_single_js_literal(t) {
        return Ok(MigratedStep::Set {
            field: field.to_owned(),
            value: lit,
        });
    }
    if is_simple_field_ident(t) && !matches!(t, "true" | "false" | "null") {
        return Ok(MigratedStep::CopyField {
            from: t.to_owned(),
            to: field.to_owned(),
        });
    }

    if let Some(expr) = cribl_js_to_hallow_ql(t) {
        Ok(MigratedStep::Eval {
            field: field.to_owned(),
            expr,
        })
    } else {
        Err(raw_value.to_owned())
    }
}

/// Auto-translate common Cribl Stream JS expressions into validated `Hallow-QL` v2.
fn cribl_js_to_hallow_ql(raw: &str) -> Option<String> {
    let normalized = normalize_js_ops_and_quotes(raw.trim());
    let with_helpers = rewrite_cribl_c_helpers(&normalized)?;
    let translated = rewrite_js_postfix_methods(&with_helpers);
    crate::expr::CompiledExpr::compile(&translated)
        .ok()
        .map(|_| translated)
}

fn rewrite_cribl_c_helpers(input: &str) -> Option<String> {
    const DIRECT_MAP: &[(&str, &str)] = &[
        ("C.Text.slugify(", "slugify("),
        ("C.Crypto.sha256(", "sha256("),
        ("C.Crypto.sha512(", "sha512("),
        ("C.Mask.sha256(", "sha256("),
        ("C.Encode.base64(", "base64_encode("),
        ("C.Decode.base64(", "base64_decode("),
        ("C.Encode.hex(", "hex_encode("),
        ("C.Decode.hex(", "hex_decode("),
        ("Boolean(", "exists("),
        ("Date.now(", "now_ms("),
    ];

    let mut s = input.to_owned();
    for &(from, to) in DIRECT_MAP {
        let mut cursor = 0usize;
        while let Some(pos) = find_outside_double_quotes(&s, from, cursor) {
            let valid_start = pos == 0
                || !s.as_bytes()[pos - 1].is_ascii_alphanumeric() && s.as_bytes()[pos - 1] != b'_';
            if !valid_start {
                cursor = pos + from.len();
                continue;
            }
            s.replace_range(pos..pos + from.len(), to);
            cursor = pos + to.len();
        }
    }

    let mut cursor = 0usize;
    while let Some(pos) = find_outside_double_quotes(&s, "C.Net.cidrMatch(", cursor) {
        let after = &s[pos + "C.Net.cidrMatch(".len()..];
        let close_rel = find_closing_paren(after)?;
        let args = split_top_level_commas(&after[..close_rel]);
        if args.len() != 2 {
            return None;
        }
        let replacement = format!("cidr_match({}, {})", args[1], args[0]);
        let end = pos + "C.Net.cidrMatch(".len() + close_rel + 1;
        s.replace_range(pos..end, &replacement);
        cursor = pos + replacement.len();
    }
    Some(s)
}

fn rewrite_js_postfix_methods(input: &str) -> String {
    const METHODS: &[(&str, &str, bool)] = &[
        (".toLowerCase(", "lower", false),
        (".toUpperCase(", "upper", false),
        (".trim(", "trim", false),
        (".trimStart(", "trim_start", false),
        (".trimEnd(", "trim_end", false),
        (".startsWith(", "starts_with", true),
        (".endsWith(", "ends_with", true),
        (".includes(", "contains", true),
        (".replace(", "replace", true),
    ];

    let mut s = input.to_owned();
    for _ in 0..32 {
        let mut earliest: Option<(usize, &str, &str, bool)> = None;
        for &(needle, fn_name, takes_args) in METHODS {
            if let Some(pos) = find_outside_double_quotes(&s, needle, 0)
                && earliest.is_none_or(|(best, ..)| pos < best)
            {
                earliest = Some((pos, needle, fn_name, takes_args));
            }
        }
        let Some((dot_pos, needle, fn_name, takes_args)) = earliest else {
            break;
        };
        let Some(recv_start) = find_js_receiver_start(&s, dot_pos) else {
            break;
        };
        let after_open = &s[dot_pos + needle.len()..];
        let Some(close_rel) = find_closing_paren(after_open) else {
            break;
        };
        let args_raw = after_open[..close_rel].trim();
        let recv = s[recv_start..dot_pos].trim();
        let replacement = if takes_args {
            if args_raw.is_empty() {
                break;
            }
            format!("{fn_name}({recv}, {args_raw})")
        } else {
            if !args_raw.is_empty() {
                break;
            }
            format!("{fn_name}({recv})")
        };
        let end = dot_pos + needle.len() + close_rel + 1;
        s.replace_range(recv_start..end, &replacement);
    }
    s
}

fn find_outside_double_quotes(s: &str, needle: &str, start: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut in_double = false;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && in_double {
            i += 2;
            continue;
        }
        if bytes[i] == b'"' {
            in_double = !in_double;
            i += 1;
            continue;
        }
        if !in_double && i >= start && s[i..].starts_with(needle) {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn find_js_receiver_start(s: &str, dot_pos: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut end = dot_pos;
    while end > 0 && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    if end == 0 {
        return None;
    }
    let last = bytes[end - 1];
    if last == b')' {
        let mut depth = 0usize;
        let mut in_double = false;
        let mut i = end;
        while i > 0 {
            i -= 1;
            if bytes[i] == b'"' && (i == 0 || bytes[i - 1] != b'\\') {
                in_double = !in_double;
            } else if !in_double {
                if bytes[i] == b')' {
                    depth += 1;
                } else if bytes[i] == b'(' {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        let mut fn_start = i;
                        while fn_start > 0
                            && (bytes[fn_start - 1].is_ascii_alphanumeric()
                                || matches!(bytes[fn_start - 1], b'_' | b'.'))
                        {
                            fn_start -= 1;
                        }
                        return Some(fn_start);
                    }
                }
            }
        }
        return None;
    }
    if last == b'"' {
        let mut i = end - 1;
        while i > 0 {
            i -= 1;
            if bytes[i] == b'"' && (i == 0 || bytes[i - 1] != b'\\') {
                return Some(i);
            }
        }
        return None;
    }
    let mut i = end;
    while i > 0
        && (bytes[i - 1].is_ascii_alphanumeric()
            || matches!(bytes[i - 1], b'_' | b'.' | b'[' | b']'))
    {
        i -= 1;
    }
    if i == end || bytes[i] == b'.' {
        None
    } else {
        Some(i)
    }
}

fn is_simple_field_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

fn strip_js_regex_delimiters(raw: &str) -> String {
    let t = raw.trim();
    if let Some(rest) = t.strip_prefix('/')
        && let Some(last_slash) = rest.rfind('/')
    {
        let body = &rest[..last_slash];
        let flags = &rest[last_slash + 1..];
        if flags
            .bytes()
            .all(|b| matches!(b, b'g' | b'i' | b'm' | b's' | b'u' | b'y'))
        {
            if flags.contains('i') && !body.starts_with("(?i)") {
                return format!("(?i){body}");
            }
            return body.to_owned();
        }
    }
    t.to_owned()
}

fn parse_cribl_regex(raw: &str) -> Option<(String, Vec<String>)> {
    let stripped = strip_js_regex_delimiters(raw);
    if stripped.is_empty() {
        return None;
    }

    let bytes = stripped.as_bytes();
    let mut normalized = String::with_capacity(stripped.len() + 8);
    let mut fields: Vec<String> = Vec::new();
    let mut in_class = false;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' && i + 1 < bytes.len() {
            normalized.push('\\');
            normalized.push(bytes[i + 1] as char);
            i += 2;
            continue;
        }
        if b == b'[' && !in_class {
            in_class = true;
            normalized.push('[');
            i += 1;
            continue;
        }
        if b == b']' && in_class {
            in_class = false;
            normalized.push(']');
            i += 1;
            continue;
        }
        if b == b'(' && !in_class {
            if bytes.get(i + 1) == Some(&b'?') {
                // Check `(?<name>...)` or `(?P<name>...)`
                let name_start = if bytes.get(i + 2) == Some(&b'<') {
                    Some(i + 3)
                } else if bytes.get(i + 2) == Some(&b'P') && bytes.get(i + 3) == Some(&b'<') {
                    Some(i + 4)
                } else {
                    None
                };
                if let Some(ns) = name_start
                    && let Some(end_rel) = bytes[ns..].iter().position(|&c| c == b'>')
                {
                    let name_bytes = &bytes[ns..ns + end_rel];
                    if !name_bytes.is_empty()
                        && name_bytes
                            .iter()
                            .all(|&c| c.is_ascii_alphanumeric() || c == b'_')
                        && let Ok(name_str) = std::str::from_utf8(name_bytes)
                    {
                        fields.push(name_str.to_owned());
                        normalized.push_str("(?P<");
                        normalized.push_str(name_str);
                        normalized.push('>');
                        i = ns + end_rel + 1;
                        continue;
                    }
                }
                normalized.push('(');
                i += 1;
                continue;
            }
            let idx = fields.len() + 1;
            fields.push(format!("group_{idx}"));
            normalized.push('(');
            i += 1;
            continue;
        }
        normalized.push(b as char);
        i += 1;
    }

    if fields.is_empty() {
        return None;
    }
    MetaRegex::builder()
        .syntax(syntax::Config::new().unicode(false))
        .build(&normalized)
        .ok()?;
    Some((normalized, fields))
}

fn extract_cribl_suppress_key(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    if is_simple_field_ident(t) {
        return Some(t.to_owned());
    }
    if let Some(lit) = unquote_single_js_literal(t)
        && is_simple_field_ident(lit.trim())
    {
        return Some(lit.trim().to_owned());
    }
    if let Some(inner) = t
        .strip_prefix('`')
        .and_then(|s| s.strip_suffix('`'))
        .and_then(|s| s.strip_prefix("${"))
        .and_then(|s| s.strip_suffix('}'))
        && is_simple_field_ident(inner.trim())
    {
        return Some(inner.trim().to_owned());
    }
    None
}

// ============================================================================
// Shared String, Secret, Address & Validation Helpers
// ============================================================================

fn toml_str(tbl: &toml::map::Map<String, toml::Value>, key: &str) -> Option<String> {
    tbl.get(key)
        .and_then(toml::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn toml_str_or_list(tbl: &toml::map::Map<String, toml::Value>, key: &str) -> Vec<String> {
    match tbl.get(key) {
        Some(toml::Value::Array(items)) => items
            .iter()
            .filter_map(toml::Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect(),
        Some(toml::Value::String(s)) => split_csv_values(s),
        _ => Vec::new(),
    }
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

fn unquote_simple(raw: &str) -> Option<String> {
    let t = raw.trim();
    if let Some(inner) = t.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return Some(inner.replace("\\\"", "\"").replace("\\\\", "\\"));
    }
    if let Some(inner) = t.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        return Some(inner.to_owned());
    }
    None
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

fn is_valid_hallow_filter_expr(expr: &str) -> bool {
    let probe = format!(
        "[pipelines]\nenabled = true\n[[pipelines.routes]]\nname = \"probe\"\npipeline = \"p\"\n[[pipelines.pipelines]]\nname = \"p\"\nsteps = [{{ type = \"filter\", expr = {}, drop_on_false = true }}]\n",
        toml_quote(expr)
    );
    HallowConfig::from_toml_str(&probe).is_ok()
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrate_source_parse_and_as_str_roundtrip() {
        assert_eq!(MigrateSource::parse("vector"), Some(MigrateSource::Vector));
        assert_eq!(MigrateSource::parse("VECTOR"), Some(MigrateSource::Vector));
        assert_eq!(MigrateSource::parse("otel"), Some(MigrateSource::Otel));
        assert_eq!(
            MigrateSource::parse("otel-collector"),
            Some(MigrateSource::Otel)
        );
        assert_eq!(
            MigrateSource::parse("opentelemetry"),
            Some(MigrateSource::Otel)
        );
        assert_eq!(
            MigrateSource::parse("fluent-bit"),
            Some(MigrateSource::FluentBit)
        );
        assert_eq!(
            MigrateSource::parse("fluentbit"),
            Some(MigrateSource::FluentBit)
        );
        assert_eq!(MigrateSource::parse("unknown"), None);

        assert_eq!(MigrateSource::Vector.as_str(), "vector");
        assert_eq!(MigrateSource::Otel.as_str(), "otel");
        assert_eq!(MigrateSource::FluentBit.as_str(), "fluent-bit");
    }

    #[test]
    fn vector_full_pipeline_disk_wal_s3_clickhouse_kafka_validates() {
        let vector_toml = r#"
[sources.sys_in]
type = "syslog"
address = "0.0.0.0:5140"
mode = "udp"

[sources.hec_in]
type = "splunk_hec"
address = "0.0.0.0:8088"
token = "${SPLUNK_INGEST_TOKEN}"

[sources.kafka_in]
type = "kafka"
bootstrap_servers = "kafka-1:9092,kafka-2:9092"
topics = ["app-logs", "audit-logs"]
group_id = "vector-prod"

[sources.app_files]
type = "file"
include = ["/var/log/app/*.log"]

[sources.app_files.multiline]
mode = "continue_through"

[sources.statsd_in]
type = "statsd"
address = "0.0.0.0:8125"
mode = "udp"

[sources.otel_in]
type = "opentelemetry"
[sources.otel_in.grpc]
address = "0.0.0.0:4317"
[sources.otel_in.http]
address = "0.0.0.0:4318"

[sources.fluent_in]
type = "fluent"
address = "0.0.0.0:24224"

[sources.nats_in]
type = "nats"
url = "nats://nats.internal:4222"
subject = "telemetry.>"

[transforms.parse_and_clean]
type = "remap"
source = '''
. = parse_json!(.message)
del(.debug_trace)
.src_ip = del(.client_ip)
.env = "prod"
if exists(.custom) { .x = 1 }
'''

[transforms.drop_debug]
type = "filter"
condition = '.level != "debug"'

[transforms.group_sessions]
type = "reduce"
group_by = ["session_id"]

[sinks.ch_out]
type = "clickhouse"
endpoint = "http://clickhouse:8123"
database = "observability"
table = "logs_v2"
compression = "gzip"
[sinks.ch_out.buffer]
type = "disk"
max_size = 2147483648

[sinks.es_out]
type = "elasticsearch"
endpoints = ["http://es-1:9200", "http://es-2:9200"]
[sinks.es_out.bulk]
index = "prod-logs"

[sinks.loki_out]
type = "loki"
endpoint = "http://loki:3100"

[sinks.splunk_out]
type = "splunk_hec_logs"
endpoint = "https://splunk:8088"
default_token = "${SPLUNK_OUT_TOKEN}"
index = "sec"

[sinks.dd_out]
type = "datadog_logs"
default_api_key = "${DD_API_KEY}"

[sinks.kafka_out]
type = "kafka"
bootstrap_servers = "kafka-out:9092"
topic = "filtered-logs"
compression = "zstd"

[sinks.prom_out]
type = "prometheus_remote_write"
endpoint = "http://mimir:9009/api/v1/push"

[sinks.nats_out]
type = "nats"
url = "nats://127.0.0.1:4222"
subject = "out.logs"

[sinks.cold_archive]
type = "aws_s3"
bucket = "corp-telemetry-lake"
region = "us-west-2"
key_prefix = "vector/prod/"
"#;

        let report = migrate_config(MigrateSource::Vector, vector_toml).unwrap();
        assert_eq!(report.mapped_sources, 8);
        assert_eq!(report.mapped_transforms, 3);
        assert_eq!(report.mapped_destinations, 9);

        // Verify generated TOML strictly passes HallowConfig validation and matches expectations.
        let cfg = HallowConfig::from_toml_str(&report.toml).unwrap();
        assert!(cfg.sources.syslog.enabled);
        assert!(cfg.sources.http.enabled);
        assert_eq!(cfg.sources.http.splunk_hec_token_env, "SPLUNK_INGEST_TOKEN");
        assert!(cfg.sources.kafka.enabled);
        assert_eq!(cfg.sources.kafka.brokers.len(), 2);
        assert!(cfg.sources.files.enabled);
        assert!(cfg.sources.files.multiline);
        assert!(cfg.sources.statsd.enabled);
        assert!(cfg.sources.fluent.enabled);
        assert!(cfg.sources.nats.enabled);
        assert!(cfg.cold_tap.enabled);
        assert_eq!(
            cfg.cold_tap.destination,
            "s3://corp-telemetry-lake/vector/prod"
        );
        assert_eq!(cfg.cold_tap.region, "us-west-2");
        assert!(cfg.pipelines.enabled);
        assert_eq!(cfg.pipelines.pipelines.len(), 3);

        // Verify disk buffer automatically mapped to WAL settings on ClickHouse destination.
        let ch = cfg
            .destinations
            .destinations
            .iter()
            .find(|d| d.name == "ch_out")
            .unwrap();
        assert_eq!(ch.wal_mode, "on_backpressure");
        assert_eq!(ch.wal_dir, "/var/lib/hallow/wal/ch_out");
        assert_eq!(ch.wal_max_bytes.as_u64(), 2 * 1024 * 1024 * 1024);
        assert_eq!(ch.database, "observability");
        assert_eq!(ch.table, "logs_v2");
        assert_eq!(ch.compression, "gzip");

        // Verify summary JSON renders cleanly.
        let summary = report.to_summary_json();
        assert!(summary.contains("\"mapped_sources\":8"));
        assert!(summary.contains("\"mapped_destinations\":9"));
        assert!(summary.contains("\"mapped_transforms\":3"));
        assert!(!report.warnings.is_empty());
    }

    #[test]
    fn otel_collector_yaml_tail_sampling_memory_limiter_and_exporters_validate() {
        let otel_yaml = r"
# Production OpenTelemetry Collector gateway config
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
      http:
        endpoint: 0.0.0.0:4318
  syslog/prod:
    tcp:
      listen_address: 0.0.0.0:6514
  splunk_hec:
    endpoint: 0.0.0.0:8088
  filelog/pods:
    include:
      - /var/log/pods/*/*/*.log
      - /var/log/containers/*.log
  prometheus:
    config: {}

processors:
  memory_limiter:
    check_interval: 1s
    limit_mib: 1024
  tail_sampling:
    decision_wait: 15s
    policies:
      - name: keep-errors
        type: status_code
        status_code:
          status_codes: [ERROR]
      - name: slow-traces
        type: latency
        latency:
          threshold_ms: 1500
      - name: baseline-sample
        type: probabilistic
        probabilistic:
          sampling_percentage: 5
      - name: rate-cap
        type: rate_limiting
        rate_limiting:
          spans_per_second: 2500
  batch:
    send_batch_size: 1024

exporters:
  otlp:
    endpoint: tempo.monitoring.svc:4317
    tls:
      insecure: true
    headers:
      X-Scope-OrgID: prod
  otlphttp/backup:
    endpoint: https://otlp.backup.internal:4318
    compression: zstd
  clickhouse:
    endpoint: http://clickhouse:8123
    database: otel
    logs_table_name: otel_logs
  loki:
    endpoint: http://loki:3100/loki/api/v1/push
  datadog:
    api:
      key: ${env:DD_API_KEY}
      site: us5.datadoghq.com
  splunk_hec:
    endpoint: https://splunk.internal:8088
    token: ${env:SPLUNK_HEC_TOKEN}
    index: otel
  kafka:
    brokers: [kafka-0:9092, kafka-1:9092]
    topic: otel-logs
  elasticsearch:
    endpoints: [https://es.internal:9200]
    logs_index: otel-logs
  debug:
    verbosity: detailed
";

        let report = migrate_config(MigrateSource::Otel, otel_yaml).unwrap();
        assert_eq!(report.mapped_sources, 5);
        assert_eq!(report.mapped_transforms, 3);
        assert_eq!(report.mapped_destinations, 8);

        let cfg = HallowConfig::from_toml_str(&report.toml).unwrap();
        assert_eq!(cfg.arena.max_trace_mem.as_u64(), 1024 * 1024 * 1024);
        assert_eq!(cfg.arena.decision_wait.as_duration().as_secs(), 15);
        assert!(cfg.sampling.keep_errors);
        assert_eq!(
            cfg.sampling.latency_threshold.as_duration().as_millis(),
            1500
        );
        assert!((cfg.sampling.probabilistic_rate - 0.05).abs() < 1e-4);
        assert_eq!(cfg.sampling.target_traces_per_sec, 2500);
        assert_eq!(cfg.hot_export.endpoint, "http://tempo.monitoring.svc:4317");
        assert_eq!(
            cfg.hot_export
                .headers
                .get("X-Scope-OrgID")
                .map(String::as_str),
            Some("prod")
        );
        assert!(cfg.sources.syslog.enabled);
        assert!(cfg.sources.files.enabled);
        assert_eq!(cfg.sources.files.paths.len(), 2);
        assert_eq!(cfg.destinations.destinations.len(), 7);
    }

    #[test]
    fn fluent_bit_ini_inputs_filters_outputs_and_s3_validate() {
        let fb_ini = r"
[SERVICE]
    Flush        5
    Log_Level    info

[INPUT]
    Name              tail
    Path              /var/log/containers/*.log,/var/log/syslog
    DB                /var/lib/fluent-bit/tail.db
    Multiline         On

[INPUT]
    Name   syslog
    Listen 0.0.0.0
    Port   5140
    Mode   udp

[INPUT]
    Name   forward
    Listen 0.0.0.0
    Port   24224

[INPUT]
    Name   http
    Listen 0.0.0.0
    Port   8088

[INPUT]
    Name   opentelemetry
    Listen 0.0.0.0
    Port   4318

[FILTER]
    Name    grep
    Match   *
    Regex   body ERROR|WARN
    Exclude body healthcheck

[FILTER]
    Name   modify
    Match  *
    Set    cluster prod-us-east
    Rename msg message
    Copy   host source_host
    Remove debug_id

[OUTPUT]
    Name            opensearch
    Match           *
    Host            opensearch.internal
    Port            9200
    TLS             On
    Index           app-logs
    HTTP_User       ingest
    HTTP_Passwd     ${OS_PASSWORD}

[OUTPUT]
    Name  loki
    Match *
    Host  loki.internal
    Port  3100

[OUTPUT]
    Name         splunk
    Match        *
    Host         splunk.internal
    Port         8088
    TLS          On
    Splunk_Token ${SPLUNK_TOKEN}

[OUTPUT]
    Name   datadog
    Match  *
    Host   http-intake.logs.datadoghq.com
    TLS    On
    apikey ${DD_KEY}

[OUTPUT]
    Name    kafka
    Match   *
    Brokers kafka-0:9092,kafka-1:9092
    Topics  fb-logs

[OUTPUT]
    Name          s3
    Match         *
    bucket        fb-cold-archive
    region        us-east-1
    s3_key_format /fluent-bit/$TAG/%Y/%m/%d/$UUID.gz

[OUTPUT]
    Name     http
    Match    *
    Host     webhook.internal
    Port     8443
    URI      /ingest
    TLS      On
    compress gzip
";

        let report = migrate_config(MigrateSource::FluentBit, fb_ini).unwrap();
        assert_eq!(report.mapped_sources, 5);
        assert_eq!(report.mapped_transforms, 2);
        assert_eq!(report.mapped_destinations, 7);

        let cfg = HallowConfig::from_toml_str(&report.toml).unwrap();
        assert!(cfg.sources.files.enabled);
        assert_eq!(cfg.sources.files.paths.len(), 2);
        assert!(cfg.sources.files.multiline);
        assert!(cfg.sources.syslog.enabled);
        assert!(cfg.sources.fluent.enabled);
        assert!(cfg.sources.http.enabled);
        assert!(cfg.cold_tap.enabled);
        assert_eq!(cfg.cold_tap.destination, "s3://fb-cold-archive/fluent-bit");
        assert!(cfg.pipelines.enabled);
        assert_eq!(cfg.pipelines.pipelines.len(), 2);
        assert_eq!(cfg.destinations.destinations.len(), 6);
    }

    #[test]
    fn rejects_empty_and_malformed_inputs_and_warns_on_unknown_plugins() {
        assert!(migrate_config(MigrateSource::Vector, "   ").is_err());
        assert!(migrate_config(MigrateSource::Vector, "[sources.bad\nnot valid toml").is_err());
        assert!(migrate_config(MigrateSource::Otel, "not_otel: true\n").is_err());
        assert!(migrate_config(MigrateSource::Otel, "receivers:\n\totlp: {}\n").is_err());
        assert!(migrate_config(MigrateSource::FluentBit, "KeyWithoutSection value\n").is_err());
        assert!(migrate_config(MigrateSource::FluentBit, "# comment only\n").is_err());

        // Unknown plugins in Vector/OTel/Fluent Bit produce warnings and still validate cleanly.
        let vec_unknown = r#"
[sources.custom_src]
type = "journald"
[transforms.custom_tf]
type = "lua"
[sinks.custom_sink]
type = "console"
"#;
        let rep = migrate_config(MigrateSource::Vector, vec_unknown).unwrap();
        assert_eq!(rep.mapped_sources, 0);
        assert_eq!(rep.mapped_transforms, 0);
        assert_eq!(rep.mapped_destinations, 0);
        assert_eq!(rep.warnings.len(), 3);
        HallowConfig::from_toml_str(&rep.toml).unwrap();

        let otel_edge = r#"
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: ":9090"
      http:
        endpoint: "not-a-valid-host:99999"
  unknown_recv: {}
processors:
  memory_limiter:
    limit_mib: 4
  tail_sampling:
    policies:
      - name: exotic
        type: string_attribute
  custom_proc: {}
exporters:
  awss3:
    s3uploader:
      s3_bucket: otel-bucket
      region: eu-west-1
  prometheusremotewrite:
    endpoint: http://prom:9090/api/v1/write
  mystery_exp: {}
"#;
        let otel_rep = migrate_config(MigrateSource::Otel, otel_edge).unwrap();
        assert!(otel_rep.warnings.len() >= 5);
        let cfg = HallowConfig::from_toml_str(&otel_rep.toml).unwrap();
        assert_eq!(cfg.arena.max_trace_mem.as_u64(), 16 * 1024 * 1024);
        assert!(cfg.cold_tap.enabled);
        assert_eq!(cfg.cold_tap.destination, "s3://otel-bucket");

        let fb_unknown = r"
[UNKNOWN]
    Foo bar
[INPUT]
    Name cpu
[FILTER]
    Name lua
[OUTPUT]
    Name stdout
[OUTPUT]
    Name custom_sink
";
        let fb_rep = migrate_config(MigrateSource::FluentBit, fb_unknown).unwrap();
        assert!(fb_rep.warnings.len() >= 4);
        HallowConfig::from_toml_str(&fb_rep.toml).unwrap();
    }

    #[test]
    fn duplicate_destination_names_and_literal_secret_warnings_are_handled_safely() {
        let fb_dups = r"
[OUTPUT]
    Name   loki
    Alias  shared_loki
    Host   loki-a
    Port   3100

[OUTPUT]
    Name   loki
    Alias  shared_loki
    Host   loki-b
    Port   3100

[OUTPUT]
    Name         splunk
    Host         splunk.local
    Port         8088
    Splunk_Token example-placeholder-val
";
        let rep = migrate_config(MigrateSource::FluentBit, fb_dups).unwrap();
        let cfg = HallowConfig::from_toml_str(&rep.toml).unwrap();
        assert_eq!(cfg.destinations.destinations.len(), 3);
        assert_eq!(cfg.destinations.destinations[0].name, "shared_loki");
        assert_eq!(cfg.destinations.destinations[1].name, "shared_loki_2");
        assert!(
            rep.warnings
                .iter()
                .any(|w| w.contains("literal credential"))
        );
    }

    #[test]
    fn vector_filter_contains_and_empty_source_guards_validate() {
        let vec_partial = r#"
[sources.empty_kafka]
type = "kafka"

[sources.empty_files]
type = "file"

[sources.empty_nats]
type = "nats"

[transforms.keep_err]
type = "filter"
condition = 'contains!(.body, "timeout")'

[transforms.complex_filter]
type = "filter"
condition = 'match(.body, r"foo") && .x == .y'

[sinks.web_out]
type = "http"
uri = "https://hooks.example.com/ingest"
"#;
        let rep = migrate_config(MigrateSource::Vector, vec_partial).unwrap();
        let cfg = HallowConfig::from_toml_str(&rep.toml).unwrap();
        assert!(!cfg.sources.kafka.enabled);
        assert!(!cfg.sources.files.enabled);
        assert!(!cfg.sources.nats.enabled);
        assert_eq!(cfg.pipelines.pipelines.len(), 1);
        assert_eq!(cfg.destinations.destinations.len(), 1);
        assert!(rep.warnings.len() >= 4);
    }

    #[test]
    fn vector_edge_variants_tcp_array_buffers_numeric_vrl_and_duplicate_s3_validate() {
        let vec_edges = r#"
[sources.sys_tcp]
type = "syslog"
mode = "tcp"

[sources.sys_udp_default]
type = "syslog"

[sources.dd_in]
type = "datadog_logs"
address = "0.0.0.0:8088"
api_key = "${DD_INGEST_KEY}"

[sources.hec_lit]
type = "splunk_hec"
token = "placeholder-token-value"

[sources.statsd_tcp]
type = "statsd"
mode = "tcp"
address = "0.0.0.0:8126"

[sources.otel_bad]
type = "opentelemetry"
[sources.otel_bad.grpc]
address = "invalid-host:99999"
[sources.otel_bad.http]
address = "0.0.0.0:4317"

[transforms.vrl_single_quote]
type = "remap"
source = """
# comment line
.tag = 'alpha'
"""

[transforms.num_filter]
type = "filter"
[transforms.num_filter.condition]
source = ".status >= 500"

[transforms.empty_filter]
type = "filter"

[transforms.no_group_reduce]
type = "reduce"

[sinks.ch_arr_buf]
type = "clickhouse"
endpoint = "http://ch:8123"
compression = "snappy"
[[sinks.ch_arr_buf.buffer]]
type = "disk_v2"

[sinks.k_no_brokers]
type = "kafka"
compression = "lz4"

[sinks.s3_empty]
type = "aws_s3"

[sinks.s3_one]
type = "aws_s3"
bucket = "bucket-one"

[sinks.s3_two]
type = "aws_s3"
bucket = "bucket-two"
endpoint = "http://127.0.0.1:9000"
"#;
        let rep = migrate_config(MigrateSource::Vector, vec_edges).unwrap();
        let cfg = HallowConfig::from_toml_str(&rep.toml).unwrap();
        assert_eq!(cfg.sources.syslog.tcp_addr, "0.0.0.0:6514");
        assert_eq!(cfg.sources.syslog.udp_addr, "0.0.0.0:5140");
        assert_eq!(cfg.sources.http.datadog_api_key_env, "DD_INGEST_KEY");
        assert_eq!(cfg.sources.statsd.tcp_addr, "0.0.0.0:8126");
        assert_eq!(cfg.cold_tap.destination, "s3://bucket-two");
        assert_eq!(cfg.cold_tap.endpoint, "http://127.0.0.1:9000");
        let ch = cfg
            .destinations
            .destinations
            .iter()
            .find(|d| d.name == "ch_arr_buf")
            .unwrap();
        assert_eq!(ch.wal_mode, "on_backpressure");
        assert_eq!(ch.compression, "snappy");
    }

    #[test]
    fn otel_yaml_edge_constructs_and_error_paths_are_covered() {
        let otel_more = r#"---
receivers:
  syslog/udp:
    udp:
      listen_address: 0.0.0.0:5140
  syslog/default: {}
  filelog/empty: {}
  kafka/in:
    brokers: "k1:9092,k2:9092"
    topic: "otel-in"
    group_id: 'otel-grp'
  prometheus/metrics:
    config: { scrape_configs: [{ job_name: "a \"b\" # not comment" }] }

processors:
  memory_limiter: {}

exporters:
  otlp/primary:
    endpoint: collector.internal:4317
    headers:
      x-note: 'it''s ok'
  otlp/secondary:
    endpoint: https://backup.internal:4318
  awss3/valid:
    s3uploader:
      s3_bucket: otel-lake
      s3_prefix: /traces/raw/
      region: us-east-1
  awss3/missing:
    s3uploader: {}
  kafka/default: {}
...
"#;
        let rep = migrate_config(MigrateSource::Otel, otel_more).unwrap();
        let cfg = HallowConfig::from_toml_str(&rep.toml).unwrap();
        assert_eq!(cfg.hot_export.endpoint, "https://collector.internal:4317");
        assert_eq!(
            cfg.hot_export.headers.get("x-note").map(String::as_str),
            Some("it's ok")
        );
        assert!(cfg.sources.kafka.enabled);
        assert_eq!(cfg.cold_tap.destination, "s3://otel-lake/traces/raw");

        // Malformed YAML parser paths:
        assert!(parse_yaml_document("# only comment\n---\n").is_err());
        assert!(parse_yaml_document("- a\n- b\n").is_ok());
        assert!(migrate_config(MigrateSource::Otel, "- item1\n- item2\n").is_err());
        assert!(parse_yaml_document("a:\n  b: 1\n    c: 2\n").is_err());
        assert!(parse_yaml_document("a:\n  - 1\n    - 2\n").is_err());
        assert!(parse_yaml_document("not_a_kv_line\n").is_err());
        let nested_seq = parse_yaml_document("items:\n  -\n    k: v\n  -\n").unwrap();
        assert_eq!(
            nested_seq
                .get("items")
                .and_then(YamlVal::as_seq)
                .map(<[_]>::len),
            Some(2)
        );
        // Deep nesting cap:
        let mut deep = String::new();
        for i in 0..40 {
            for _ in 0..i {
                deep.push_str("  ");
            }
            let _ = writeln!(deep, "k{i}:");
        }
        assert!(parse_yaml_document(&deep).is_err());
    }

    #[test]
    fn fluent_bit_edge_cases_and_helper_functions_are_covered() {
        let fb_edges = r"
[INPUT]
    Name             tail
    multiline.parser java

[INPUT]
    Name   syslog
    Mode   tcp
    Port   6514

[INPUT]
    Name   statsd
    Listen 0.0.0.0
    Port   8125

[FILTER]
    Name    grep
    Regex   body [unclosed_regex
    Exclude body (unclosed_regex

[OUTPUT]
    Name   s3

[OUTPUT]
    Name   s3
    bucket plain-bucket

[OUTPUT]
    Name   datadog
    TLS    Off
    apikey dd-placeholder-key

[OUTPUT]
    Name kafka

[OUTPUT]
    Name opentelemetry
    Host otel.internal
    Port 4318

[OUTPUT]
    Name        es
    Host        es.internal
    HTTP_User   u
    HTTP_Passwd literal-pass-placeholder
";
        let rep = migrate_config(MigrateSource::FluentBit, fb_edges).unwrap();
        let cfg = HallowConfig::from_toml_str(&rep.toml).unwrap();
        assert!(!cfg.sources.files.enabled);
        assert!(cfg.sources.files.multiline);
        assert_eq!(cfg.sources.syslog.tcp_addr, "0.0.0.0:6514");
        assert!(cfg.sources.statsd.enabled);
        assert_eq!(cfg.cold_tap.destination, "s3://plain-bucket");
        assert!(
            cfg.destinations
                .destinations
                .iter()
                .any(|d| d.kind == crate::destinations::DestinationKind::OtlpHttp)
        );
        assert!(migrate_config(MigrateSource::FluentBit, "[]\nName tail\n").is_err());
        assert!(migrate_config(MigrateSource::FluentBit, "[INPUT]\nNoValueHere\n").is_err());

        // Direct helper edge-case checks:
        assert_eq!(
            toml_quote("a\\b\n\r\t\x01\""),
            "\"a\\\\b\\n\\r\\t\\u0001\\\"\""
        );
        assert_eq!(sanitize_ident("!!!", "fallback"), "fallback");
        assert_eq!(normalize_socket_addr("", 4317), None);
        assert_eq!(
            normalize_socket_addr("localhost:4317", 4317).as_deref(),
            Some("127.0.0.1:4317")
        );
        assert_eq!(
            normalize_socket_addr("localhost", 4318).as_deref(),
            Some("127.0.0.1:4318")
        );
        assert_eq!(
            normalize_socket_addr("127.0.0.1", 4318).as_deref(),
            Some("127.0.0.1:4318")
        );
        assert_eq!(extract_env_var("${bad-name!}"), None);
        assert_eq!(split_two_tokens("onlyone"), None);
        assert_eq!(unquote_simple("bare"), None);
        assert_eq!(translate_simple_vrl_condition("   "), None);
        assert_eq!(clean_vrl_path(".bad$field"), None);
        assert!(YamlVal::Scalar("x".to_owned()).as_map().is_none());
        assert!(YamlVal::Scalar("x".to_owned()).as_seq().is_none());
        assert_eq!(YamlVal::Seq(Vec::new()).as_scalar(), None);
        assert!(YamlVal::Map(Vec::new()).get_str_list("missing").is_empty());

        // Duplicate pipeline names deduplicate cleanly:
        let mut ir = MigratedConfig::new(MigrateSource::Vector);
        assert_eq!(ir.unique_pipe_name("p"), "p");
        assert_eq!(ir.unique_pipe_name("p"), "p_2");
    }

    #[test]
    fn cribl_source_parse_and_as_str_roundtrip() {
        assert_eq!(MigrateSource::parse("cribl"), Some(MigrateSource::Cribl));
        assert_eq!(
            MigrateSource::parse("cribl-stream"),
            Some(MigrateSource::Cribl)
        );
        assert_eq!(
            MigrateSource::parse("CRIBL_STREAM"),
            Some(MigrateSource::Cribl)
        );
        assert_eq!(MigrateSource::Cribl.as_str(), "cribl");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn cribl_full_bundle_inputs_pipelines_routes_and_outputs_validate() -> Result<(), String> {
        let cribl_bundle = r#"
inputs:
  syslog_in:
    type: syslog
    host: 0.0.0.0
    udpPort: 5140
    tcpPort: 6514
  hec_in:
    type: splunk_hec
    host: 0.0.0.0
    port: 8088
    authTokens:
      - token: "${SPLUNK_HEC_IN_TOKEN}"
  otel_in:
    type: open_telemetry
    host: 0.0.0.0
    grpcPort: 4317
    httpPort: 4318
  kafka_in:
    type: kafka
    brokers: [kafka-1:9092, kafka-2:9092]
    topics: [app-logs]
    groupId: cribl-prod
    fromBeginning: true
  s3_in:
    type: s3
    queueName: "https://sqs.us-east-1.amazonaws.com/123456789012/cribl-s3-q"
    region: us-east-1
  statsd_in:
    type: statsd
    host: 0.0.0.0
    udpPort: 8125
    tcpPort: 8126
  prom_in:
    type: prometheus
    interval: 10
    targetList:
      - url: "http://app-1:9100/metrics"
        job: app_metrics
  disabled_in:
    type: syslog
    disabled: true
    udpPort: 9999

pipelines:
  - id: main_sec
    conf:
      functions:
        - id: comment
          conf:
            comment: "Parse JSON, mask PII, enrich, and suppress duplicates"
        - id: serde
          conf:
            mode: extract
            type: json
            srcField: _raw
        - id: serde
          conf:
            mode: extract
            type: kvp
            srcField: kv_blob
        - id: serde
          conf:
            mode: extract
            type: csv
            srcField: csv_line
            fields: [col_a, col_b]
            delimChar: ";"
        - id: serde
          conf:
            mode: extract
            type: syslog
        - id: serde
          conf:
            mode: extract
            type: cef
        - id: serde
          conf:
            mode: extract
            type: leef
        - id: serde
          conf:
            mode: extract
            type: xml
        - id: drop
          filter: "level === 'debug' || _raw.includes('healthcheck')"
        - id: mask
          conf:
            rules:
              - matchRegex: "/secret=[A-Za-z0-9]+/g"
                replaceExpr: "'secret=[MASKED]'"
              - matchRegex: "/token=[A-Za-z0-9]+/i"
                replaceExpr: "C.Mask.sha256(g0)"
              - matchRegex: "/custom=[0-9]+/"
                replaceExpr: "`custom=${g0.slice(-2)}`"
              - matchRegex: "/[unclosed/"
                replaceExpr: "'x'"
              - matchRegex: "/disabled=1/"
                disabled: true
        - id: eval
          conf:
            add:
              - name: env
                value: "'prod'"
              - name: orig_host
                value: host
              - name: lower_host
                value: host.toLowerCase()
              - name: total_cost
                value: "10 + 20"
              - name: skipped_eval
                disabled: true
                value: "'nope'"
              - name: complex_js
                value: "C.Lookup('geo.csv').match(ip)"
            remove:
              - debug_blob
              - "tmp_*"
            keep:
              - env
              - orig_host
              - "keep_*"
        - id: regex_extract
          conf:
            source: _raw
            regex: "/user=(?<username>\\w+) ip=(?<client_ip>[0-9.]+)/i"
            regexList:
              - regex: "/code=([0-9]{3})/"
        - id: rename
          conf:
            rename:
              - currentName: orig_host
                newName: server_host
            renameExpr: "name.toLowerCase()"
        - id: sampling
          conf:
            rules:
              - filter: "true"
                rate: 5
              - filter: "level == 'info'"
                rate: 20
        - id: suppress
          conf:
            keyExpr: "`${server_host}`"
            allow: 2
            dropPeriodSec: 60
            maxCacheSize: 2048
        - id: auto_timestamp
          conf:
            srcField: timestamp
        - id: serialize
          conf:
            type: json
            dstField: rendered_json
        - id: serde
          conf:
            mode: reserialize
            type: kvp
            dstField: rendered_kv
        - id: numerify
          conf: {}
        - id: disabled_fn
          disabled: true
          conf: {}
        - id: mystery_cribl_fn
          conf: {}

routes:
- id: r_sec
  name: route_security
  filter: "host=='web' && sourcetype!='noise' && _raw.startsWith('ERR') && Boolean(host) && _raw.match(/fail/i)"
  pipeline: main_sec
  output: splunk_prod
  final: true
- id: r_disabled
  filter: "true"
  pipeline: main_sec
  output: splunk_prod
  disabled: true
- id: r_drop_noise
  filter: "sourcetype == 'health'"
  pipeline: passthru
  output: devnull
  final: true
- id: r_complex
  filter: "C.Text.isValidJson(_raw) ? true : false"
  pipeline: external_missing_pipe
  output: ch_out
  final: false

outputs:
  splunk_prod:
    type: splunk_hec
    url: https://splunk.internal:8088/services/collector
    token: "${SPLUNK_HEC_OUT}"
    index: sec_idx
    pqEnabled: true
    compress: gzip
  ch_out:
    type: clickhouse
    url: http://clickhouse.internal:8123
    database: logs_db
    tableName: events_v2
    username: writer
    password: "${CH_PASS}"
  s3_lake:
    type: s3
    bucket: Corp-Cribl-Lake
    destPath: /cribl/prod/${_time}
    region: us-west-2
  es_out:
    type: elastic
    url: https://es.internal:9200
    index: cribl-logs
    apiKey: "${ES_API_KEY}"
  os_out:
    type: opensearch
    urls: [https://os.internal:9200]
    username: admin
    password: "${OS_PASS}"
  dd_out:
    type: datadog
    site: us3.datadoghq.com
    apiKey: "${DD_OUT_KEY}"
  loki_out:
    type: loki
    url: http://loki.internal:3100
    username: loki_u
    password: "${LOKI_PASS}"
  kafka_out:
    type: kafka
    brokers: [kafka-out:9092]
    topic: cribl-out
    compression: zstd
  syslog_out:
    type: syslog
    host: siem.internal
    port: 514
    protocol: udp
  prom_out:
    type: prometheus
    url: http://mimir.internal:9009/api/v1/push
  otel_grpc:
    type: open_telemetry
    endpoint: tempo.internal:4317
    protocol: grpc
  otel_http:
    type: otlp
    endpoint: https://otlp.internal:4318
    protocol: http
  hook_out:
    type: webhook
    url: https://hooks.internal/ingest
  s2s_out:
    type: splunk
    host: idx.internal
    port: 9997
  trash_out:
    type: devnull
  disabled_out:
    type: loki
    disabled: true
    url: http://ignored:3100
  unknown_out:
    type: exotic_vendor
"#;

        let report = migrate_config(MigrateSource::Cribl, cribl_bundle)?;
        let cfg = HallowConfig::from_toml_str(&report.toml).map_err(|e| e.to_string())?;

        assert_eq!(report.mapped_sources, 7);
        assert_eq!(report.mapped_transforms, 17);
        assert_eq!(report.mapped_destinations, 14);

        // Sources
        assert!(cfg.sources.syslog.enabled);
        assert_eq!(cfg.sources.syslog.udp_addr, "0.0.0.0:5140");
        assert_eq!(cfg.sources.syslog.tcp_addr, "0.0.0.0:6514");
        assert!(cfg.sources.http.enabled);
        assert_eq!(cfg.sources.http.splunk_hec_token_env, "SPLUNK_HEC_IN_TOKEN");
        assert!(cfg.sources.kafka.enabled);
        assert_eq!(cfg.sources.kafka.start_offset, "earliest");
        assert!(cfg.sources.s3_sqs.enabled);
        assert!(cfg.sources.statsd.enabled);
        assert!(cfg.sources.prometheus_scrape.enabled);
        assert_eq!(cfg.sources.prometheus_scrape.targets.len(), 1);

        // PII enabled with valid custom rules
        assert!(cfg.pii.enabled);
        assert_eq!(cfg.pii.custom_rules.len(), 2);

        // Pipelines & Routes (disabled route omitted, devnull drop & stub created)
        assert!(cfg.pipelines.enabled);
        assert_eq!(cfg.pipelines.routes.len(), 3);
        assert_eq!(cfg.pipelines.routes[0].output, "splunk_prod");
        assert!(cfg.pipelines.routes[0].filter.contains("host == \"web\""));
        assert!(cfg.pipelines.routes[0].filter.contains("exists(host)"));
        assert_eq!(cfg.pipelines.routes[2].filter, "true");

        // Cold tap & hot export & destinations
        assert!(cfg.cold_tap.enabled);
        assert_eq!(cfg.cold_tap.destination, "s3://corp-cribl-lake/cribl/prod");
        assert!(cfg.hot_export.enabled);
        assert_eq!(cfg.hot_export.endpoint, "http://tempo.internal:4317");
        assert_eq!(cfg.destinations.destinations.len(), 12);

        let splunk = cfg
            .destinations
            .destinations
            .iter()
            .find(|d| d.name == "splunk_prod");
        assert!(splunk.is_some());
        if let Some(sp) = splunk {
            assert_eq!(sp.wal_mode, "on_backpressure");
            assert_eq!(sp.compression, "gzip");
            assert_eq!(sp.token_env, "SPLUNK_HEC_OUT");
        }
        let sys_out = cfg
            .destinations
            .destinations
            .iter()
            .find(|d| d.name == "syslog_out");
        assert!(sys_out.is_some_and(|d| d.syslog_protocol == "udp"));

        // Warnings captured for unknown plugins/functions/devnull/complex JS
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("mystery_cribl_fn"))
        );
        assert!(report.warnings.iter().any(|w| w.contains("exotic_vendor")));
        assert!(report.warnings.iter().any(|w| w.contains("devnull")));
        assert!(report.warnings.iter().any(|w| w.contains("numerify")));
        assert!(!report.warnings.iter().any(|w| w.contains("comment")));
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn cribl_standalone_pipeline_yml_and_edge_cases_validate() -> Result<(), String> {
        let standalone = r#"
id: apache-cleanup
conf:
  output: default
  functions:
    - id: serde
      conf:
        mode: extract
        type: clf
    - id: drop
      conf:
        filter: "true"
    - id: drop
      filter: "false"
    - id: drop
      filter: "C.UnknownFn(x)"
    - id: mask
      conf:
        rules:
          - matchRegex: "/\\bPIN=[0-9]{4}\\b/"
    - id: regex_extract
      filter: "host == 'edge'"
      conf:
        source: msg
        regex: "/val=(\\d+)/"
    - id: regex_extract
      conf:
        regex: "no_capture_groups"
    - id: auto_timestamp
      conf: {}
    - id: serialize
      conf:
        type: json
    - id: serialize
      conf:
        type: kvp
    - id: sampling
      conf:
        sampleRate: 4
        keyField: trace_id
    - id: suppress
      conf:
        keyExpr: "host + ':' + service"
        dropPeriodSec: 15
    - id: serde
      conf:
        mode: extract
        type: unknown_fmt
    - id: serialize
      conf:
        type: unknown_ser
"#;
        let rep = migrate_config(MigrateSource::Cribl, standalone)?;
        let cfg = HallowConfig::from_toml_str(&rep.toml).map_err(|e| e.to_string())?;
        assert!(cfg.pipelines.enabled);
        assert_eq!(cfg.pipelines.pipelines.len(), 1);
        assert_eq!(cfg.pipelines.pipelines[0].name, "apache-cleanup");
        assert!(cfg.pii.enabled);
        assert!(rep.warnings.len() >= 5);

        // Edge cases for inputs/outputs as YAML sequences, empty/missing required fields, invalid root:
        let seq_bundle = r#"
inputs:
  - id: http_raw_in
    type: http_raw
    port: 9080
  - id: prom_rw_in
    type: prometheus_rw
  - id: kafka_empty
    type: kafka
  - id: s3_empty
    type: s3
  - id: hec_literal
    type: splunk_hec
    token: literal-placeholder
  - id: syslog_default
    type: syslog
  - id: statsd_default
    type: statsd
  - id: prom_fast
    type: prometheus
    interval: 2
    targetList:
      - "http://fast-app:9100/metrics"
  - id: unknown_in
    type: custom_input
pipelines:
  - id: p_real
    conf:
      functions:
        - id: rename
          conf:
            rename:
              - from: a
                to: b
routes:
  routes:
    - id: dup_r
      filter: "host == 'a'"
      pipeline: passthru
      output: default
    - id: dup_r
      filter: "host == 'b'"
      pipeline: passthru
      output: devnull
    - id: dup_r2
      filter: "host == 'c'"
      pipeline: passthru
      output: devnull
    - id: r_pipe_devnull
      filter: 'msg.includes("x\\\"y") && host == "z"'
      pipeline: p_real
      output: devnull
outputs:
  - id: bad_s3
    type: s3
    bucket: "${DYNAMIC}"
  - id: s3_min
    type: s3
    bucket: simple-cribl-bucket
    endpoint: http://127.0.0.1:9000
  - id: kafka_defaults
    type: kafka
  - id: syslog_tcp_default
    type: syslog
"#;
        let rep2 = migrate_config(MigrateSource::Cribl, seq_bundle)?;
        let cfg2 = HallowConfig::from_toml_str(&rep2.toml).map_err(|e| e.to_string())?;
        assert!(!cfg2.sources.kafka.enabled);
        assert!(!cfg2.sources.s3_sqs.enabled);
        assert!(cfg2.sources.http.enabled);
        assert!(cfg2.sources.syslog.enabled);
        assert!(cfg2.sources.statsd.enabled);
        assert!(cfg2.sources.prometheus_scrape.enabled);
        assert_eq!(cfg2.sources.prometheus_scrape.scrape_timeout_ms, 2_000);
        assert_eq!(cfg2.cold_tap.destination, "s3://simple-cribl-bucket");
        assert_eq!(cfg2.pipelines.routes.len(), 4);
        assert_eq!(cfg2.destinations.destinations.len(), 2);

        // Invalid Cribl YAML inputs
        assert!(migrate_config(MigrateSource::Cribl, "   ").is_err());
        assert!(migrate_config(MigrateSource::Cribl, "- list_root\n").is_err());
        assert!(migrate_config(MigrateSource::Cribl, "unrelated_key: true\n").is_err());

        // Helper unit checks
        assert_eq!(unquote_single_js_literal("'a' + 'b'"), None);
        assert_eq!(unquote_single_js_literal("x"), None);
        assert_eq!(unquote_single_js_literal("'bad\\"), None);
        assert_eq!(
            unquote_single_js_literal("'ok\\'s'"),
            Some("ok's".to_owned())
        );
        assert_eq!(
            extract_cribl_suppress_key("'my_field'"),
            Some("my_field".to_owned())
        );
        assert_eq!(
            extract_cribl_suppress_key("bare_field"),
            Some("bare_field".to_owned())
        );
        assert_eq!(extract_cribl_suppress_key(""), None);
        assert_eq!(cribl_filter_to_hallow("false"), Some("false".to_owned()));
        assert_eq!(cribl_filter_to_hallow(""), Some("true".to_owned()));
        assert!(cribl_filter_to_hallow("msg.includes(\"a)b\")").is_some());
        assert_eq!(find_closing_paren("(nested) rest"), None);
        assert_eq!(find_closing_paren("a(b)c)tail"), Some(5));
        assert!(parse_cribl_regex("/(?P<id>[0-9]+)(?:\\s+)([a-z]+)/").is_some());
        assert!(parse_cribl_regex("/[()]+(?<val>\\d+)/").is_some());
        assert!(parse_cribl_regex("").is_none());
        assert!(cribl_eval_value_to_step("u", "host.toUpperCase()").is_ok());
        assert!(cribl_eval_value_to_step("t", "host.trim()").is_ok());
        assert!(cribl_eval_value_to_step("e", "   ").is_err());
        assert!(cribl_entries(&YamlVal::Scalar("x".to_owned()), "p").is_empty());
        assert!(!is_simple_field_ident(""));
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn vector_vrl_auto_translator_emits_validated_hallow_ql_v2() -> Result<(), String> {
        let vector_vrl = r#"
[transforms.enrich_vrl]
type = "remap"
source = '''
# Normalize fields & enrich with Hallow-QL v2
. = parse_json!(.payload)
del(.secret_token)
.low_host = downcase(.host) # trailing comment
.up_env = upcase(.env)
.clean_msg = trim(.msg)
.stripped = strip_whitespace(.raw_msg)
.hash256 = sha2(.email, variant: "SHA-256")
.hash512 = sha2(.email, variant: "SHA-512")
.hash_def = sha2(.email)
.b64_enc = encode_base64(.payload)
.b64_dec = decode_base64!(.b64_in)
.url_enc = encode_percent(.q)
.url_dec = decode_percent!(.q)
.json_esc = encode_json(.msg)
.replaced = replace(.path, "/v1", "/v2")
.re_replaced = replace(.msg, r'\d+', "X")
.is_priv = ip_cidr_contains!("10.0.0.0/8", .client_ip)
.code_i = to_int!(.code)
.lat_f = to_float!(.latency)
.code_s = to_string(.code)
.ok_b = to_bool!(.flag)
.ingested_ms = now()
.msg_len = strlen(.msg)
.has_err = contains(.msg, "err")
.is_api = starts_with(.path, "/api")
.is_json = ends_with(.path, ".json")
.re_ok = match(.msg, r'^ERR')
.short_msg = truncate(.msg, 32)
.has_user = exists(.user)
.no_err = is_null(.err)
.empty_tag = is_empty(.tag)
.abs_delta = abs(-5)
.flr = floor(.lat)
.cl = ceil(.lat)
.rnd = round(.lat)
.fallback = .nick ?? "anon"
.sum_val = (.a + .b) * 2 - 1
.neg_val = -.offset
.not_ok = !.ok
.copied = .service
.copied_dash = .my-field
.literal_env = "prod"
.tier = if .status >= 500 { "crit" } else if .status >= 400 { "warn" } else { "ok" }
.zone = if ip_cidr_contains!("10.0.0.0/8", .client_ip) { "internal" } else { "external" }
.bad_sha = sha2(.email, variant: "MD5")
.unsupported = custom_vrl_macro(.x)
'''
"#;
        let rep = migrate_config(MigrateSource::Vector, vector_vrl)?;
        let cfg = HallowConfig::from_toml_str(&rep.toml).map_err(|e| e.to_string())?;
        assert_eq!(cfg.pipelines.pipelines.len(), 1);
        let pipe = &cfg.pipelines.pipelines[0];
        assert!(pipe.steps.len() >= 40);

        // Verify key emitted Hallow-QL v2 expressions in rendered TOML:
        assert!(rep.toml.contains("source = \"payload\""));
        assert!(
            rep.toml
                .contains("type = \"drop_fields\", fields = [\"secret_token\"]")
        );
        assert!(rep.toml.contains("expr = \"lower(host)\""));
        assert!(rep.toml.contains("expr = \"upper(env)\""));
        assert!(rep.toml.contains("expr = \"trim(msg)\""));
        assert!(rep.toml.contains("expr = \"trim(raw_msg)\""));
        assert!(rep.toml.contains("expr = \"sha256(email)\""));
        assert!(rep.toml.contains("expr = \"sha512(email)\""));
        assert!(rep.toml.contains("expr = \"base64_encode(payload)\""));
        assert!(rep.toml.contains("expr = \"base64_decode(b64_in)\""));
        assert!(
            rep.toml
                .contains("expr = \"replace(path, \\\"/v1\\\", \\\"/v2\\\")\"")
        );
        assert!(pipe.steps.iter().any(|s| matches!(
            s,
            crate::pipeline::TransformStep::Eval { field, expr }
                if field == "re_replaced" && expr == r#"regex_replace(msg, "\\d+", "X")"#
        )));
        assert!(
            rep.toml
                .contains("expr = \"cidr_match(client_ip, \\\"10.0.0.0/8\\\")\"")
        );
        assert!(rep.toml.contains("expr = \"to_int(code)\""));
        assert!(rep.toml.contains("expr = \"to_float(latency)\""));
        assert!(rep.toml.contains("expr = \"to_string(code)\""));
        assert!(rep.toml.contains("expr = \"now_ms()\""));
        assert!(rep.toml.contains("expr = \"coalesce(nick, \\\"anon\\\")\""));
        assert!(rep.toml.contains(
            "expr = \"if(status >= 500, \\\"crit\\\", if(status >= 400, \\\"warn\\\", \\\"ok\\\"))\""
        ));
        assert!(rep.toml.contains(
            "expr = \"if(cidr_match(client_ip, \\\"10.0.0.0/8\\\"), \\\"internal\\\", \\\"external\\\")\""
        ));
        assert!(
            rep.toml
                .contains("type = \"copy_field\", from = \"my-field\", to = \"copied_dash\"")
        );

        // Unsupported VRL constructs fall back cleanly to migration warning (2 lines: bad_sha & unsupported)
        assert!(
            rep.warnings
                .iter()
                .any(|w| w.contains("2 VRL statement(s) requiring manual Hallow-QL review")),
            "warnings: {:?}",
            rep.warnings
        );

        // Edge-case helper coverage for VRL parser
        assert!(translate_vrl_expr("", 0).is_none());
        assert!(translate_vrl_expr(".a", 25).is_none());
        assert!(translate_vrl_expr("if .a { 1 }", 0).is_none());
        assert!(translate_vrl_expr("if .a { 1 } elseX { 2 }", 0).is_none());
        assert!(translate_vrl_expr("if .a { 1 } else { 2 } trailing", 0).is_none());
        assert!(translate_vrl_expr("ip_cidr_contains!(.only_one)", 0).is_none());
        assert!(translate_vrl_expr("sha2()", 0).is_none());
        assert!(translate_vrl_expr("sha2(.a, .b, .c)", 0).is_none());
        assert_eq!(
            extract_vrl_parse_json("parse_json!(.body)").as_deref(),
            Some("")
        );
        assert!(extract_vrl_parse_json("bad = parse_json!(.a)").is_none());
        assert!(clean_vrl_expr_path(".9bad").is_none());
        assert!(clean_vrl_expr_path(".bad$").is_none());
        assert!(split_vrl_call("not_a_call").is_none());
        assert!(split_vrl_call("fn(a) + fn(b)").is_none());
        assert!(split_vrl_call("bad-fn(a)").is_none());
        assert!(strip_outer_parens("(a) + (b)").is_none());
        assert!(find_matching_brace("{unclosed").is_none());
        assert!(find_top_level_char("(a{b})", b'{').is_none());
        assert!(find_closing_paren_any_quote("(')' + (").is_none());
        assert_eq!(strip_vrl_comment(r#".a = "x#y" # real"#), r#".a = "x#y" "#);
        Ok(())
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn cribl_js_v2_eval_and_filter_auto_translation_validates() -> Result<(), String> {
        let cribl_js = r#"
id: js_v2_pipe
conf:
  functions:
    - id: eval
      conf:
        add:
          - name: low_host
            value: "host.toLowerCase()"
          - name: up_host
            value: "host.toUpperCase()"
          - name: trimmed
            value: "host.trim()"
          - name: chained
            value: "host.trim().toLowerCase()"
          - name: is_api
            value: "path.startsWith('/api')"
          - name: is_json
            value: "path.endsWith('.json')"
          - name: has_err
            value: "msg.includes('error')"
          - name: slug
            value: "C.Text.slugify(title)"
          - name: digest256
            value: "C.Crypto.sha256(email)"
          - name: digest512
            value: "C.Crypto.sha512(email)"
          - name: b64e
            value: "C.Encode.base64(payload)"
          - name: b64d
            value: "C.Decode.base64(encoded)"
          - name: hexe
            value: "C.Encode.hex(payload)"
          - name: hexd
            value: "C.Decode.hex(hex_in)"
          - name: in_cidr
            value: "C.Net.cidrMatch('10.0.0.0/8', client_ip)"
          - name: tier
            value: "env === 'prod' && status !== 200 ? host.toLowerCase() : C.Text.slugify(host)"
          - name: lit_recv
            value: "'HELLO'.toLowerCase()"
          - name: expr_recv
            value: "(prefix + host).trim()"
          - name: replaced
            value: "path.replace('/v1', '/v2')"
          - name: ts_now
            value: "Date.now()"
          - name: bad_cidr
            value: "C.Net.cidrMatch('10.0.0.0/8')"
    - id: filter
      conf:
        filter: "C.Net.cidrMatch('10.0.0.0/8', client_ip) && path.endsWith('.json')"
    - id: filter
      conf:
        filter: "host === 'web' && path.endsWith('.log')"
    - id: filter
      conf:
        filter: "true"
    - id: filter
      conf:
        filter: "false"
    - id: filter
      conf:
        filter: "C.UnsupportedFn(x)"
    - id: drop
      filter: "C.Net.cidrMatch('192.168.0.0/16', client_ip)"
"#;
        let rep = migrate_config(MigrateSource::Cribl, cribl_js)?;
        let cfg = HallowConfig::from_toml_str(&rep.toml).map_err(|e| e.to_string())?;
        assert_eq!(cfg.pipelines.pipelines.len(), 1);

        // Verify exact Hallow-QL v2 translations
        assert!(rep.toml.contains("expr = \"lower(host)\""));
        assert!(rep.toml.contains("expr = \"upper(host)\""));
        assert!(rep.toml.contains("expr = \"trim(host)\""));
        assert!(rep.toml.contains("expr = \"lower(trim(host))\""));
        assert!(
            rep.toml
                .contains("expr = \"starts_with(path, \\\"/api\\\")\"")
        );
        assert!(
            rep.toml
                .contains("expr = \"ends_with(path, \\\".json\\\")\"")
        );
        assert!(rep.toml.contains("expr = \"contains(msg, \\\"error\\\")\""));
        assert!(rep.toml.contains("expr = \"slugify(title)\""));
        assert!(rep.toml.contains("expr = \"sha256(email)\""));
        assert!(rep.toml.contains("expr = \"sha512(email)\""));
        assert!(rep.toml.contains("expr = \"base64_encode(payload)\""));
        assert!(rep.toml.contains("expr = \"base64_decode(encoded)\""));
        assert!(rep.toml.contains("expr = \"hex_encode(payload)\""));
        assert!(rep.toml.contains("expr = \"hex_decode(hex_in)\""));
        assert!(
            rep.toml
                .contains("expr = \"cidr_match(client_ip, \\\"10.0.0.0/8\\\")\"")
        );
        assert!(rep.toml.contains(
            "expr = \"env == \\\"prod\\\" && status != 200 ? lower(host) : slugify(host)\""
        ));
        assert!(rep.toml.contains("expr = \"lower(\\\"HELLO\\\")\""));
        assert!(rep.toml.contains("expr = \"trim((prefix + host))\""));
        assert!(
            rep.toml
                .contains("expr = \"replace(path, \\\"/v1\\\", \\\"/v2\\\")\"")
        );
        assert!(rep.toml.contains("expr = \"now_ms()\""));
        assert!(
            rep.toml
                .contains("expr = \"!(cidr_match(client_ip, \\\"192.168.0.0/16\\\"))\"")
        );
        assert!(cfg.pipelines.pipelines[0].steps.iter().any(|s| matches!(
            s,
            crate::pipeline::TransformStep::Filter { expr, drop_on_false: true }
                if expr == r#"host == "web" && path ~= "\\.log$""#
        )));

        // Unsupported calls produce warnings rather than invalid config
        assert!(rep.warnings.iter().any(|w| w.contains("bad_cidr")));
        assert!(rep.warnings.iter().any(|w| w.contains("C.UnsupportedFn")));

        // Helper edge cases
        assert!(find_js_receiver_start(".toLowerCase()", 0).is_none());
        assert!(find_js_receiver_start("unclosed).trim()", 9).is_none());
        assert!(find_js_receiver_start("unclosed\".trim()", 9).is_none());
        assert!(find_js_receiver_start("  .trim()", 2).is_none());
        assert!(cribl_js_to_hallow_ql("x.toLowerCase(1)").is_none());
        assert!(cribl_js_to_hallow_ql("x.includes()").is_none());
        assert!(cribl_js_to_hallow_ql("myC.Text.slugify(x)").is_none());
        Ok(())
    }
}
