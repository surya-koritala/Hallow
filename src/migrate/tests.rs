#![allow(clippy::unwrap_used, clippy::panic, clippy::too_many_lines)]

use super::*;
use crate::destinations::{DestinationConfig, DestinationKind};
use crate::pipeline::{PipelineEngine, PipelineVmState};
use crate::tape::{EventKind, EventTape};

/// The settings for Hallow, which it has to accept, and the warnings.
pub(super) fn migrated(source: MigrateSource, text: &str) -> (HallowConfig, Vec<String>) {
    let report = migrate_config(source, text).unwrap();
    let cfg = HallowConfig::from_toml_str(&report.toml);
    (
        cfg.unwrap_or_else(|err| panic!("{err}\n{}", report.toml)),
        report.warnings,
    )
}

pub(super) fn dest<'a>(cfg: &'a HallowConfig, name: &str) -> &'a DestinationConfig {
    let mut all = cfg.destinations.destinations.iter();
    all.find(|dest| dest.name == name)
        .unwrap_or_else(|| panic!("no destination {name}"))
}

/// Which destinations get a log, and what. Its fields come first, and the text if it is not JSON.
pub(super) fn sent(cfg: &HallowConfig, fields: &[(&str, &str)], body: &str) -> Vec<String> {
    let engine = PipelineEngine::compile(&cfg.pipelines).unwrap();
    let mut state = PipelineVmState::new(&engine, None);
    let mut tape = EventTape::default();
    let log = tape.push_event(EventKind::Log, 0, 9, b"svc", body.as_bytes());
    for (name, value) in fields {
        assert!(tape.set_str(log, name.as_bytes(), value.as_bytes()));
    }
    engine.execute_event(&mut tape, log, &mut state, None, None, 100);
    let mut sent = Vec::new();
    for idx in 0..tape.len() {
        let event = tape.event(idx).unwrap();
        if event.dropped {
            continue;
        }
        let outputs: Vec<&str> = engine.outputs_in(event.outputs).collect();
        let mut text = Vec::new();
        tape.serialize_json_into(idx, &mut text);
        text.extend_from_slice(b" ");
        text.extend_from_slice(tape.slice(event.body));
        let text = String::from_utf8(text).unwrap();
        for dest in &cfg.destinations.destinations {
            let routes = &cfg.destinations.routes;
            let gets_it = routes.iter().any(|route| {
                let output = route.match_output.as_str();
                route.targets.contains(&dest.name)
                    && matches!(route.match_signal.as_str(), "" | "logs")
                    && (output.is_empty() || outputs.contains(&output))
            });
            if gets_it || routes.is_empty() {
                sent.push(format!("{}: {text}", dest.name));
            }
        }
    }
    sent.sort();
    sent
}

/// Only the names.
pub(super) fn names(sent: &[String]) -> Vec<&str> {
    let names = sent.iter().filter_map(|line| line.split(':').next());
    names.collect()
}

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
inputs = ["sys_in", "hec_in", "kafka_in", "app_files", "otel_in.logs", "fluent_in", "nats_in"]
source = '''
. = parse_json!(.message)
del(.debug_trace)
.src_ip = del(.client_ip)
.env = "prod"
if exists(.custom) {
  .x = 1
  del(.custom)
} else if ends_with(string!(.path), ".js") {
  .x = 2
}
'''

[transforms.drop_debug]
type = "filter"
inputs = ["parse_and_clean"]
condition = '.level != "debug"'

[transforms.group_sessions]
type = "reduce"
inputs = ["drop_debug"]
group_by = ["session_id"]

[sinks.ch_out]
inputs = ["group_sessions"]
type = "clickhouse"
endpoint = "http://clickhouse:8123"
database = "observability"
table = "logs_v2"
compression = "gzip"
[sinks.ch_out.buffer]
type = "disk"
max_size = 2147483648

[sinks.es_out]
inputs = ["group_sessions"]
type = "elasticsearch"
endpoints = ["http://es-1:9200", "http://es-2:9200"]
[sinks.es_out.bulk]
index = "prod-logs"

[sinks.loki_out]
inputs = ["group_sessions"]
type = "loki"
endpoint = "http://loki:3100"

[sinks.splunk_out]
inputs = ["group_sessions"]
type = "splunk_hec_logs"
endpoint = "https://splunk:8088"
default_token = "${SPLUNK_OUT_TOKEN}"
index = "sec"

[sinks.dd_out]
inputs = ["group_sessions"]
type = "datadog_logs"
default_api_key = "${DD_API_KEY}"

[sinks.kafka_out]
inputs = ["group_sessions"]
type = "kafka"
bootstrap_servers = "kafka-out:9092"
topic = "filtered-logs"
compression = "zstd"

[sinks.prom_out]
inputs = ["statsd_in", "otel_in.metrics"]
type = "prometheus_remote_write"
endpoint = "http://mimir:9009/api/v1/push"

[sinks.nats_out]
inputs = ["group_sessions"]
type = "nats"
url = "nats://127.0.0.1:4222"
subject = "out.logs"

[sinks.cold_archive]
inputs = ["kafka_in"]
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
    assert!(!cfg.cold_tap.enabled && !cfg.hot_export.enabled);
    let archive = dest(&cfg, "cold_archive");
    assert_eq!(archive.endpoint, "s3://corp-telemetry-lake/vector/prod");
    assert_eq!(archive.region, "us-west-2");

    // Only the logs from Kafka go to the archive, as they came. All of them go through the steps.
    assert!(cfg.pipelines.enabled);
    let all = [
        "ch_out",
        "dd_out",
        "es_out",
        "kafka_out",
        "loki_out",
        "nats_out",
        "splunk_out",
    ];
    let log = r#"{"level":"info","client_ip":"10.0.0.7","custom":"yes"}"#;
    let got = sent(&cfg, &[("hallow.source", "syslog")], log);
    assert_eq!(names(&got), all);
    assert_eq!(
        got[0],
        r#"ch_out: {"hallow.source":"syslog","level":"info","src_ip":"10.0.0.7","env":"prod","x":1} "#
    );
    let got = sent(&cfg, &[("hallow.source", "kafka")], r#"{"path":"a.js"}"#);
    assert_eq!(names(&got)[1..3], ["cold_archive", "dd_out"]);
    assert!(got[0].contains(r#""x":2"#), "{got:?}");
    assert_eq!(
        got[1],
        r#"cold_archive: {"hallow.source":"kafka"} {"path":"a.js"}"#
    );
    let debug = r#"{"level":"debug"}"#;
    assert!(sent(&cfg, &[("hallow.source", "files")], debug).is_empty());

    // Verify disk buffer automatically mapped to WAL settings on ClickHouse destination.
    let ch = dest(&cfg, "ch_out");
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
    let tempo = dest(&cfg, "otlp");
    assert_eq!(tempo.kind, DestinationKind::OtlpGrpc);
    assert_eq!(tempo.endpoint, "http://tempo.monitoring.svc:4317");
    assert_eq!(tempo.extra_headers["X-Scope-OrgID"], "prod");
    assert!(cfg.sources.syslog.enabled);
    assert!(cfg.sources.files.enabled);
    assert_eq!(cfg.sources.files.paths.len(), 2);
    assert_eq!(cfg.destinations.destinations.len(), 8);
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
    assert_eq!(
        dest(&cfg, "s3_5").endpoint,
        "s3://fb-cold-archive/fluent-bit/${time:%Y}/${time:%m}/${time:%d}"
    );
    assert_eq!(cfg.destinations.destinations.len(), 7);
    let source = ("hallow.source", "fluent");
    let got = sent(
        &cfg,
        &[source, ("msg", "m"), ("host", "h"), ("debug_id", "7")],
        "an ERROR",
    );
    assert_eq!(got.len(), 7);
    assert!(
        got[0].ends_with(
            r#""host":"h","cluster":"prod-us-east","message":"m","source_host":"h"} an ERROR"#
        ),
        "{got:?}"
    );
    assert!(sent(&cfg, &[source], "an ERROR in healthcheck").is_empty());
    assert!(sent(&cfg, &[source], "all is well").is_empty());
    // (an input for HTTP takes only JSON)
    let posted = [("hallow.source", "webhook")];
    let got = sent(&cfg, &posted, r#"{"message":"an ERROR","n":1}"#).concat();
    assert!(got.contains(r#""n":1,"cluster":"prod-us-east""#), "{got}");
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
type = "exec"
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
    let folders =
        "year=${time:%Y}/month=${time:%m}/day=${time:%d}/hour=${time:%H}/minute=${time:%M}";
    assert_eq!(
        dest(&cfg, "awss3").endpoint,
        format!("s3://otel-bucket/{folders}")
    );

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
    assert_eq!(fb_rep.warnings.len(), 4);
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
    assert_eq!(
        dest(&cfg, "s3_one").endpoint,
        "s3://bucket-one/date=${time:%F}"
    );
    let second = dest(&cfg, "s3_two");
    assert_eq!(second.endpoint, "s3://bucket-two/date=${time:%F}");
    assert_eq!(second.storage_endpoint, "http://127.0.0.1:9000");
    let ch = dest(&cfg, "ch_arr_buf");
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
    let first = dest(&cfg, "otlp_primary");
    assert_eq!(first.endpoint, "https://collector.internal:4317");
    assert_eq!(first.extra_headers["x-note"], "it's ok");
    assert!(cfg.sources.kafka.enabled);
    let folder = &dest(&cfg, "awss3_valid").endpoint;
    assert!(folder.starts_with("s3://otel-lake/traces/raw/year=${time:%Y}/"));

    assert!(migrate_config(MigrateSource::Otel, "# only comment\n---\n").is_err());
    assert!(migrate_config(MigrateSource::Otel, "- item1\n- item2\n").is_err());
    assert!(migrate_config(MigrateSource::Otel, "a:\n  b: 1\n c: 2\n").is_err());
    assert!(migrate_config(MigrateSource::Otel, "not_a_kv_line\n").is_err());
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
    assert_eq!(
        dest(&cfg, "s3_1").endpoint,
        "s3://plain-bucket/fluent-bit-logs/${time:%Y}/${time:%m}/${time:%d}/${time:%H}"
    );
    assert_eq!(
        dest(&cfg, "opentelemetry_4").kind,
        DestinationKind::OtlpHttp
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
    assert!(Val::Scalar("x".to_owned()).as_map().is_none());
    assert!(Val::Scalar("x".to_owned()).as_seq().is_none());
    assert_eq!(Val::Seq(Vec::new()).as_scalar(), None);
    assert!(Val::Map(Vec::new()).get_str_list("missing").is_empty());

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
    assert_eq!(report.mapped_transforms, 18);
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

    // Only the hash needs the rules for personal data
    assert!(cfg.pii.enabled);
    assert_eq!(cfg.pii.custom_rules.len(), 1);

    // Pipelines & Routes (disabled route omitted, devnull drop & stub created)
    assert!(cfg.pipelines.enabled);
    // (the first ones are about what the inputs do)
    let routes = cfg.pipelines.routes.iter();
    let routes: Vec<_> = routes.filter(|route| route.output != "none").collect();
    assert_eq!(routes.len(), 3);
    assert_eq!(routes[0].output, "splunk_prod");
    assert!(routes[0].filter.contains("host == \"web\""));
    assert!(routes[0].filter.contains("exists(host)"));
    assert_eq!(routes[2].filter, "true");
    // Each destination gets the logs of its own routes.
    let to: Vec<(&str, &[String])> = cfg
        .destinations
        .routes
        .iter()
        .map(|r| (r.match_output.as_str(), &r.targets[..]))
        .take(2)
        .collect();
    assert_eq!(
        to,
        [
            ("ch_out", &["ch_out".to_owned()][..]),
            ("splunk_prod", &["splunk_prod".to_owned()][..]),
        ]
    );
    assert_eq!(cfg.destinations.routes.len(), 4);
    let unused = "get no logs: dd_out, es_out,";
    assert!(report.warnings.iter().any(|w| w.contains(unused)));

    let lake = dest(&cfg, "s3_lake");
    let day = "${time:%Y}/${time:%m}/${time:%d}";
    assert_eq!(
        lake.endpoint,
        format!("s3://corp-cribl-lake/cribl/prod/{day}")
    );
    let tempo = dest(&cfg, "otel_grpc");
    assert_eq!(tempo.kind, DestinationKind::OtlpGrpc);
    assert_eq!(tempo.endpoint, "http://tempo.internal:4317");
    assert_eq!(cfg.destinations.destinations.len(), 14);
    let splunk = dest(&cfg, "splunk_prod");
    assert_eq!(splunk.wal_mode, "on_backpressure");
    assert_eq!(splunk.compression, "gzip");
    assert_eq!(splunk.token_env, "SPLUNK_HEC_OUT");
    assert_eq!(dest(&cfg, "syslog_out").syslog_protocol, "udp");

    // Warnings captured for unknown plugins/functions/devnull/complex JS
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("mystery_cribl_fn"))
    );
    assert!(report.warnings.iter().any(|w| w.contains("exotic_vendor")));
    assert!(!report.warnings.iter().any(|w| w.contains("devnull")));
    assert_eq!(routes[1].output, "null");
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
    // Only what the rule is about is masked.
    assert!(!cfg.pii.enabled);
    assert!(rep.toml.contains("regex_replace(_raw, "), "{}", rep.toml);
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
    let day = "${time:%Y}/${time:%m}/${time:%d}";
    let lake = &dest(&cfg2, "s3_min").endpoint;
    assert_eq!(*lake, format!("s3://simple-cribl-bucket/{day}"));
    // (the first ones are about what the inputs do)
    let routes = cfg2.pipelines.routes.iter();
    assert_eq!(routes.filter(|route| route.output != "none").count(), 4);
    assert_eq!(cfg2.destinations.destinations.len(), 3);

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
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn vector_vrl_auto_translator_emits_validated_hallow_ql_v2() -> Result<(), String> {
    let vector_vrl = r#"
[sources.app]
type = "http_server"
[sinks.loki]
type = "loki"
inputs = ["enrich_vrl"]
[transforms.enrich_vrl]
type = "remap"
inputs = ["app"]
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
    assert!(rep.toml.contains("expr = \"format_epoch_iso(now_ms())\""));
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

    // Unsupported VRL constructs fall back cleanly to migration warning (json_esc, which may be an
    // object, bad_sha and unsupported)
    assert!(
        rep.warnings
            .iter()
            .any(|w| w.contains("3 VRL statement(s) requiring manual Hallow-QL review")),
        "warnings: {:?}",
        rep.warnings
    );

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
    assert!(
        rep.toml.contains(
            "expr = \"env == \\\"prod\\\" && status != 200 ? lower(host) : slugify(host)\""
        )
    );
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
    Ok(())
}

/// The files in `tests/migrate` are also what `scripts/migrate_e2e.py` gives to the other tools.
#[test]
fn vector_logs_go_where_they_went() {
    let text = include_str!("../../tests/migrate/vector.toml");
    let (cfg, warnings) = migrated(MigrateSource::Vector, text);
    let file = |name: &str, body: &str| {
        let path = format!("/var/log/app/{name}.log");
        sent(
            &cfg,
            &[("hallow.source", "files"), ("log.file.path", &path)],
            body,
        )
    };
    let body = r#"{"status":500,"secret":"x","msg":"bad"}"#;
    let got = file("web", body);
    assert_eq!(names(&got), ["es", "loki", "s3"]);
    for text in &got[..2] {
        assert!(
            text.contains(r#""status":500,"msg":"bad","env":"prod","level":"error"}"#),
            "{text}"
        );
    }
    assert!(
        got[2].ends_with(&format!(r#"web.log"}} {body}"#)),
        "{}",
        got[2]
    );
    assert_eq!(names(&file("web", r#"{"status":200}"#)), ["es", "s3"]);
    assert!(file("debug", body).is_empty());

    let syslog = |text: &str| sent(&cfg, &[("hallow.source", "syslog"), ("msg", text)], "");
    assert_eq!(names(&syslog("it fails")), ["loki", "s3"]);
    assert_eq!(names(&syslog("fine")), ["s3"]);

    let kafka = |topic: &str, body: &str| {
        sent(
            &cfg,
            &[("hallow.source", "kafka"), ("kafka.topic", topic)],
            body,
        )
    };
    assert_eq!(names(&kafka("payments", "")), ["es", "s3"]);
    let orders = (0..1000).map(|at| kafka("orders", &format!("order {at}")));
    let to_loki = orders.filter(|got| names(got) == ["loki", "s3"]).count();
    assert!((50..200).contains(&to_loki), "{to_loki}");

    assert_eq!(warnings.len(), 5, "{warnings:?}");
}

#[test]
fn otel_logs_go_where_they_went() {
    let text = include_str!("../../tests/migrate/otel.yaml");
    let (cfg, warnings) = migrated(MigrateSource::Otel, text);
    let otlp = |fields: &[(&str, &str)]| {
        let fields = [&[("hallow.source", "otlp")], fields].concat();
        sent(&cfg, &fields, "text")
    };
    let got = otlp(&[("password", "x"), ("user_email", "a@b.example")]);
    assert_eq!(names(&got), ["otlphttp_vendor"]);
    assert!(
        !got[0].contains("password") && !got[0].contains("a@b"),
        "{got:?}"
    );
    assert!(got[0].contains(r#""env":"prod""#), "{got:?}");
    assert!(otlp(&[("path", "/health")]).is_empty());
    let file = |namespace: &str| {
        let path = format!("/var/log/pods/{namespace}_web-1/web/0.log");
        let fields = [("hallow.source", "files"), ("log.file.path", path.as_str())];
        sent(&cfg, &fields, r#"{"path":"/buy"}"#)
    };
    assert_eq!(names(&file("shop")), ["otlphttp_vendor"]);
    assert!(file("kube-system").is_empty());
    assert_eq!(warnings.len(), 2, "{warnings:?}");
}

#[test]
fn otel_steps_with_conditions_run_only_then() {
    let text = r#"
receivers: {otlp: {protocols: {http: {}}}}
processors:
  attributes:
    actions:
      - {key: region, value: eu, action: insert}
      - {key: tier, value: gold, action: update}
  transform:
    log_statements:
      - context: log
        statements:
          - set(attributes["level"], "error") where attributes["status"] >= 500
          - delete_key(attributes, "trace") where not IsMatch(body, "^keep")
          - replace_pattern(attributes["url"], "token=[^&]+", "token=***")
          - set(attributes["x"], Hex(1))
exporters: {loki: {endpoint: "http://loki:3100"}}
service:
  pipelines:
    logs: {receivers: [otlp], processors: [attributes, transform], exporters: [loki]}
"#;
    let (cfg, warnings) = migrated(MigrateSource::Otel, text);
    let got = |fields: &[(&str, &str)], body: &str| sent(&cfg, fields, body).concat();
    assert_eq!(
        got(
            &[
                ("tier", "none"),
                ("trace", "t"),
                ("url", "/a?token=abc&b=é")
            ],
            "drop it"
        ),
        r#"loki: {"tier":"gold","url":"/a?token=***&b=é","region":"eu"} drop it"#
    );
    assert_eq!(
        got(&[("region", "us"), ("trace", "t")], "keep it"),
        r#"loki: {"region":"us","trace":"t"} keep it"#
    );
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].contains("Hex(1)"));
}

#[test]
fn fluent_bit_logs_go_where_they_went() {
    let text = include_str!("../../tests/migrate/fluent-bit.conf");
    let (cfg, warnings) = migrated(MigrateSource::FluentBit, text);
    let pod = |namespace: &str, body: &str| {
        let path = format!("/var/log/containers/web-1_{namespace}_web-0a.log");
        sent(
            &cfg,
            &[("hallow.source", "files"), ("log.file.path", &path)],
            body,
        )
    };
    let got = pod("shop", r#"{"level":"info","msg":"paid"}"#);
    assert_eq!(names(&got), ["es_0", "s3_1"]);
    assert!(
        got[0].contains(r#""msg":"paid","cluster":"prod"}"#),
        "{got:?}"
    );
    assert_eq!(
        names(&pod("shop", r#"{"level":"error"}"#)),
        ["loki_3", "s3_1"]
    );
    assert!(pod("shop", "GET /healthz").is_empty());
    assert!(pod("kube-system", r#"{"level":"info"}"#).is_empty());
    let unit = sent(&cfg, &[("hallow.source", "journald")], "started");
    assert_eq!(names(&unit), ["s3_1"]);
    assert!(unit[0].contains(r#""cluster":"prod""#), "{unit:?}");
    assert_eq!(warnings.len(), 4, "{warnings:?}");
}

#[test]
fn fluent_bit_conditions_of_modify_are_kept() {
    let text = "
[INPUT]
    Name forward
[FILTER]
    Name modify
    Match *
    Condition Key_value_equals env dev
    Condition Key_exists debug
    Remove debug
    Set noisy yes
[FILTER]
    Name modify
    Match *
    Condition A_key_matches x.*
    Set odd yes
[OUTPUT]
    Name loki
    Match *
";
    let (cfg, warnings) = migrated(MigrateSource::FluentBit, text);
    let got = |fields: &[(&str, &str)]| sent(&cfg, fields, "").concat();
    assert_eq!(cfg.pipelines.routes.len(), 1);
    assert_eq!(
        got(&[("env", "dev"), ("debug", "1")]),
        r#"loki_0: {"env":"dev","noisy":"yes","odd":"yes"} "#
    );
    assert_eq!(
        got(&[("env", "prod"), ("debug", "1")]),
        r#"loki_0: {"env":"prod","debug":"1","odd":"yes"} "#
    );
    assert!(
        warnings.iter().any(|text| text.contains("modify_1")),
        "{warnings:?}"
    );
}

#[test]
fn cribl_folder_logs_go_where_they_went() {
    let folder = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/migrate/cribl");
    let files = read_files(MigrateSource::Cribl, &[PathBuf::from(folder)]).unwrap();
    assert_eq!(files.len(), 4);
    let report = migrate_files(MigrateSource::Cribl, &files).unwrap();
    let cfg = HallowConfig::from_toml_str(&report.toml).unwrap();
    let got = |source: &str, body: &str| sent(&cfg, &[("hallow.source", source)], body);

    let told: Vec<&str> = report.warnings.iter().map(|w| &w[..20]).collect();
    assert_eq!(told, ["Cribl gives each log", "in logs from syslog,"]);
    assert!(got("syslog", "GET /health 200").is_empty());
    assert_eq!(names(&got("syslog", "hi")), ["lake", "splunk"]);
    let hec = got("splunk_hec", r#"{"status":503,"path":"/a.js","debug":1}"#);
    assert_eq!(names(&hec), ["lake", "splunk"]);
    assert!(
        hec[1].contains(r#""status":503,"path":"/a.js","level":"error","kind":"asset"}"#),
        "{hec:?}"
    );
    assert!(
        hec[0].starts_with(r#"lake: {"hallow.source":"splunk_hec"} {"#),
        "{hec:?}"
    );
    // Kafka is connected to its outputs without the routes.
    let kafka = got("kafka", r#"{"status":200,"debug":1}"#);
    assert_eq!(names(&kafka), ["lake", "splunk"]);
    assert!(kafka[1].contains(r#""status":200,"debug":1}"#), "{kafka:?}");
    assert_eq!(names(&got("kafka", r#"{"level":"debug"}"#)), ["lake"]);
}

#[test]
fn the_new_names_of_the_collector_are_known() {
    let with = |receiver: &str, attributes: &str, more: &str| {
        let text = format!(
            "receivers:\n  {receiver}/a: {{include: [/a.log], include_file_name: false}}\n  syslog: {{tcp: {{listen_address: 0.0.0.0:514}}}}\n\
             processors:\n  {attributes}: {{}}\n\
             exporters:\n  elasticsearch: {{endpoints: [http://es:9200]}}\n\
             service:\n  pipelines:\n    logs: {{receivers: [{receiver}/a{more}], processors: [{attributes}], exporters: [elasticsearch]}}\n"
        );
        migrate_config(MigrateSource::Otel, &text).unwrap()
    };
    let old = with("filelog", "k8sattributes", "");
    let index = r#"index = "logs-filelogreceiver.otel-default""#;
    assert!(old.toml.contains(index), "{}", old.toml);
    let new = with("file_log", "k8s_attributes", "");
    assert!(new.toml.contains(index), "{}", new.toml);
    assert_eq!(old.warnings.len(), new.warnings.len(), "{new:?}");
    let both = with("file_log", "k8s_attributes", ", syslog");
    let index = r#"index = "logs-generic.otel-default""#;
    assert!(both.toml.contains(index), "{}", both.toml);
}

#[test]
fn files_that_fluent_bit_names_are_read_too() {
    let folder = std::env::temp_dir().join(format!("hallow-fluent-bit-{}", std::process::id()));
    std::fs::create_dir_all(folder.join("more")).unwrap();
    let put = |name: &str, text: &str| std::fs::write(folder.join(name), text).unwrap();
    put(
        "parsers.conf",
        "[PARSER]\n  Name web\n  Format regex\n  Regex ^(?<client>[^ ]+) (?<log>.*)$\n",
    );
    put(
        "main.conf",
        "[SERVICE]\n  Parsers_File parsers.conf\n@INCLUDE more/*.conf\n@INCLUDE gone.conf\n\
         [OUTPUT]\n  Name loki\n  Match *\n",
    );
    put(
        "more/in.conf",
        "[INPUT]\n  Name tail\n  Path /a.log\n  Parser web\n@INCLUDE in.conf\n",
    );
    put(
        "main.yaml",
        "service: {parsers_file: parsers.conf}\nincludes: [more/in.yaml]\n\
         pipeline:\n  outputs: [{name: loki, match: '*'}]\n",
    );
    put(
        "more/in.yaml",
        "pipeline:\n  inputs: [{name: tail, path: /a.log, parser: web}]\n",
    );
    let made = |names: &[&str]| {
        let paths: Vec<PathBuf> = names.iter().map(|name| folder.join(name)).collect();
        let files = read_files(MigrateSource::FluentBit, &paths).unwrap();
        migrate_files(MigrateSource::FluentBit, &files).unwrap()
    };
    // (naming them again changes nothing)
    for (names, warnings) in [
        (&["main.conf"][..], 1),
        (&["more/in.conf", "main.conf", "parsers.conf"], 1),
        (&["main.yaml"], 0),
    ] {
        let report = made(names);
        assert_eq!(report.mapped_sources, 1, "{names:?}\n{}", report.toml);
        assert_eq!(report.warnings.len(), warnings, "{:?}", report.warnings);
        let step = r#"pattern = "^(?P<client>[^ ]+) (?P<log>.*)$""#;
        assert!(report.toml.contains(step), "{names:?}\n{}", report.toml);
    }
    std::fs::remove_dir_all(&folder).unwrap();
}

#[test]
fn settings_can_be_in_many_files() {
    let files = [
        ("vector/a.toml", "[sources.one]\ntype = \"syslog\""),
        (
            "vector/sinks/out.yaml",
            "type: loki\ninputs: [one, two]\nendpoint: \"${LOKI-http://loki:3100}\"",
        ),
        (
            "vector/sources/two.json",
            r#"{"type": "statsd", "address": "0.0.0.0:8125"}"#,
        ),
    ];
    let files = files.map(|(path, text)| (PathBuf::from(path), text.to_owned()));
    let report = migrate_files(MigrateSource::Vector, &files).unwrap();
    let cfg = HallowConfig::from_toml_str(&report.toml).unwrap();
    assert!(cfg.sources.syslog.enabled && cfg.sources.statsd.enabled);
    assert_eq!(dest(&cfg, "out").endpoint, "http://loki:3100");

    let broken = [(PathBuf::from("vector/b.yaml"), "a: [".to_owned())];
    let why = migrate_files(MigrateSource::Vector, &broken).unwrap_err();
    assert!(why.contains("b.yaml"), "{why}");
}

/// Settings whose logs arrive with other names, dates and labels than Hallow gives them by itself.
#[test]
fn logs_look_as_they_did() {
    let all: [(MigrateSource, &str, &[&str]); 4] = [
        (
            MigrateSource::Vector,
            include_str!("../../tests/migrate/vector-names.toml"),
            &[
                r#"index = "app-${env}-${time:%Y.%m.%d}""#,
                r#"index = "logs-kube-default""#,
                r#""k8s.pod.name" = "kubernetes.pod_name""#,
                r#"labels = { app = "${k8s.pod.name}", source = "vector" }"#,
                r#"sourcetype = "${app_name}""#,
                r#"endpoint = "s3://lake/logs/${service}/${time:%Y}/${time:%m}/${time:%d}""#,
                r#"topic = "${host.name}""#,
                r#"{ type = "parse_json", into = "app" }"#,
                r#"{ type = "parse_json", as_log = true, text = "message" }"#,
                r#"{ type = "drop_fields", fields = ["host", "host.name"] }"#,
                r#"fields = ["p.level", "p.message"]"#,
                r#"{ type = "drop_fields", fields = ["p"] }"#,
            ],
        ),
        (
            MigrateSource::FluentBit,
            include_str!("../../tests/migrate/fluent-bit-names.conf"),
            &[
                r#"index = "apps-${time:%Y.%m.%d}""#,
                r#"index = "app-${time:%Y.%m}""#,
                r#""k8s.pod.name" = "k8s_pod_name""#,
                r#""log.file.path" = "file""#,
                r#"labels = { job = "web", level = "${level}" }"#,
                r#"sourcetype = "${app_name}""#,
                r#"app_name = "ident""#,
                r#""journald.unit" = "unit""#,
                r#"endpoint = "s3://logs/raw/${time:%Y}/${time:%m}/${time:%d}/${time:%H}""#,
                r#"names = { time = "date", text = "message""#,
                r#"{ type = "auto_timestamp", field = "time" }"#,
                r#"{ type = "set", field = "dd.source", value = "nginx" }"#,
            ],
        ),
        (
            MigrateSource::Otel,
            include_str!("../../tests/migrate/otel-names.yaml"),
            &[
                r#"index = "logs-generic.otel-default""#,
                r#"index = "app-${time:%Y.%m.%d}""#,
                r#"index = "ss4o_logs-shop-prod""#,
                r#"text = "body.text""#,
                r#"table = "otel_logs""#,
                r#"attributes_field = "LogAttributes""#,
                r#"source = "otel""#,
                r#"endpoint = "s3://lake/otel/year=${time:%Y}/month=${time:%m}/"#,
                r#"{ type = "copy_field", from = "level", to = "severity" }"#,
                r#"{ type = "auto_timestamp", field = "time" }"#,
            ],
        ),
        (
            MigrateSource::Cribl,
            include_str!("../../tests/migrate/cribl-names.yml"),
            &[
                r#"index = "app-${time:%Y.%m.%d}""#,
                r#"index = "net-${app_name}""#,
                r#"names = { time = "@timestamp", text = "_raw""#,
                r#"host = "host.name""#,
                r#"labels = { job = "web", level = "${field:level}" }"#,
                r#"endpoint = "s3://lake/raw/${time:%Y}/${time:%m}/${time:%d}""#,
                r#"time_format = "seconds""#,
                r#"names = { time = "at", text = "", service = "", severity = "", host = "machine" }"#,
                r#"{ type = "keep_fields", fields = ["host", "env"] }"#,
                r#"{ type = "eval", field = "size", expr = "len(_raw)" }"#,
            ],
        ),
    ];
    for (tool, text, parts) in all {
        let report = migrate_config(tool, text).unwrap();
        HallowConfig::from_toml_str(&report.toml)
            .unwrap_or_else(|err| panic!("{err}\n{}", report.toml));
        for part in parts {
            assert!(report.toml.contains(part), "{part}\n{}", report.toml);
        }
    }
}

#[test]
fn pipelines_of_cribl_do_what_they_did() {
    let text = include_str!("../../tests/migrate/cribl-names.yml");
    let report = migrate_config(MigrateSource::Cribl, text).unwrap();
    let cfg = HallowConfig::from_toml_str(&report.toml).unwrap();
    let from = |path: &str, body: &str| {
        let came = [
            ("hallow.source", "files"),
            ("log.file.path", path),
            ("host.name", "web-1"),
        ];
        sent(&cfg, &came, body)
    };
    let of = |sent: &[String], name: &str| {
        let start = format!("{name}: ");
        let mut mine = sent.iter().filter_map(|line| line.strip_prefix(&start));
        let one = mine.next().unwrap_or_default().to_owned();
        assert_eq!(mine.next(), None, "{sent:?}");
        one
    };
    let has = |log: &str, parts: &[&str], others: &[&str]| {
        for part in parts {
            assert!(log.contains(part), "{part}\n{log}");
        }
        for other in others {
            assert!(!log.contains(other), "{other}\n{log}");
        }
    };

    let body = r#"{"level":"error","user":{"name":"ann"},"tags":["a"],"ok":true}"#;
    let app = from("/logs/app.log", body);
    assert_eq!(names(&app), ["ch", "es", "http", "lake"]);
    // It keeps `team`, and what comes after a final function does not run.
    has(
        &of(&app, "es"),
        &[
            r#""team":"core""#,
            r#""note":"error from ann""#,
            r#""page":"yes""#,
            r#""size":62"#,
        ],
        &["\"tags.0\"", "\"ok\":true,", "calm", "__at"],
    );
    has(
        &of(&app, "ch"),
        &[r#""env":"prod""#, r#""host":"web-1""#],
        &["team", "note"],
    );
    has(
        &of(&app, "lake"),
        &[r#""inside":"yes""#, "/logs/app.log"],
        &["__at", "note"],
    );
    has(
        &of(&app, "http"),
        &[r#""out":"http""#],
        &["__at", "inside", "splunk.source"],
    );
    let calm = from("/logs/app.log", r#"{"level":"info"}"#);
    has(&of(&calm, "es"), &[r#""calm":"yes""#], &["page"]);
    // (a file that no input reads)
    assert!(from("/logs/app-old.log", body).is_empty());

    let web = from("/logs/web.log", "10.0.0.1 warn GET /");
    assert_eq!(names(&web), ["dd", "http", "lake", "loki"]);
    has(
        &of(&web, "loki"),
        &[r#""level":"warn""#, " 10.0.0.1 warn GET /"],
        &["client"],
    );
    has(
        &of(&web, "http"),
        &["10.0.0.1 warn GET /"],
        &["level", r#""out""#, "dd.tags"],
    );
    has(&of(&web, "dd"), &[r#""dd.tags":"env:prod""#], &["level"]);
    let left_out = from("/logs/web.log", "10.0.0.12 warn GET /");
    assert_eq!(names(&left_out), ["http", "lake"]);

    let sys = sent(
        &cfg,
        &[("hallow.source", "syslog"), ("app_name", "sshd")],
        "hi",
    );
    assert_eq!(names(&sys), ["http", "lake", "stream"]);
    has(&of(&sys, "lake"), &[r#""message":"hi""#], &["inside"]);
}

#[test]
fn a_mac_can_leave_files_of_its_own_in_a_folder() {
    let folder = std::env::temp_dir().join(format!("hallow-mac-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join("inputs.yml"), "inputs: {a: {type: syslog}}\n").unwrap();
    std::fs::write(folder.join("._inputs.yml"), [0, 5, 22, 7, 255]).unwrap();
    let files = read_files(MigrateSource::Cribl, std::slice::from_ref(&folder));
    std::fs::remove_dir_all(&folder).unwrap();
    assert_eq!(files.unwrap().len(), 1);
}

#[test]
fn fields_that_only_cribl_has_are_told() {
    let text = "
inputs: {a: {type: http, port: 1}}
routes: {routes: [{id: r, filter: \"__channel=='x'\", pipeline: p, output: h}]}
pipelines: {p: {conf: {functions: [{id: eval, filter: \"true\", conf: {add: [{name: __n, value: a}, {name: b, value: __n}]}}]}}}
outputs: {h: {type: webhook, url: 'http://h/in', format: json_array}}
";
    let report = migrate_config(MigrateSource::Cribl, text).unwrap();
    let told = report
        .warnings
        .iter()
        .find(|w| w.contains("fields of Cribl itself"));
    let told = told.unwrap();
    assert!(told.ends_with(": __channel"), "{told}");
    let drops = r#"{ type = "drop_fields", fields = ["__*"] }"#;
    assert!(report.toml.contains(drops), "{}", report.toml);
}

#[test]
fn the_time_of_vector_goes_where_the_program_puts_it() {
    let with = |program: &str| {
        let text = format!(
            "[sources.a]\ntype = \"file\"\ninclude = [\"/a.log\"]\n\
             [transforms.b]\ntype = \"remap\"\ninputs = [\"a\"]\nsource = '''\n{program}\n'''\n\
             [sinks.c]\ntype = \"clickhouse\"\ninputs = [\"b\"]\nendpoint = \"http://ch:8123\"\ntable = \"t\"\n"
        );
        migrate_config(MigrateSource::Vector, &text).unwrap().toml
    };
    // What takes the place of the log has no time.
    let instead = with(". = parse_json!(.message)");
    assert!(instead.contains("names = { time = \"\","), "{instead}");
    let own = with(
        ". = parse_json!(.message)\n.timestamp = parse_timestamp!(del(.time), \"%+\") ?? now()",
    );
    let steps = "{ type = \"auto_timestamp\", field = \"time\" },\n  \
                 { type = \"drop_fields\", fields = [\"time\"] },";
    for part in ["names = { time = \"timestamp\",", steps] {
        assert!(own.contains(part), "{part}\n{own}");
    }
}

#[test]
fn a_filter_of_fluent_bit_gives_fields_other_names() {
    let text = "
[INPUT]
    Name tail
    Path /a.log
[FILTER]
    Name modify
    Match *
    Rename log text
    Rename level lvl
    Copy text first
    Add env prod
[FILTER]
    Name record_modifier
    Match *
    Remove_key gone
[FILTER]
    Name grep
    Match *
    Regex text paid
[OUTPUT]
    Name http
    Match *
    json_date_key false
[OUTPUT]
    Name kinesis_streams
    Match *
    stream s
    region eu-west-1
    log_key text
";
    let (cfg, _) = migrated(MigrateSource::FluentBit, text);
    let hook = dest(&cfg, "http_0");
    assert_eq!(hook.names["text"], "text");
    assert_eq!(hook.names["time"], "");
    let got = |body: &str| sent(&cfg, &[("level", "warn"), ("gone", "1")], body).concat();
    let paid = got("order 1 paid");
    assert!(
        paid.contains(r#"{"env":"prod","lvl":"warn","first":"order 1 paid"} order 1 paid"#),
        "{paid}"
    );
    assert_eq!(got("order 1 open"), "");
}
