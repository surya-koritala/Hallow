#![allow(clippy::unwrap_used, clippy::panic, clippy::too_many_lines)]

use super::tests::{dest, migrated, names, sent};
use super::{MigrateSource, migrate_config, migrate_files};
use crate::config::HallowConfig;
use crate::destinations::DestinationKind;
use std::path::PathBuf;

fn check_cribl(yaml: &str) -> (String, HallowConfig, Vec<String>) {
    let report = migrate_config(MigrateSource::Cribl, yaml).unwrap();
    let (cfg, warnings) = migrated(MigrateSource::Cribl, yaml);
    (report.toml, cfg, warnings)
}

fn assert_has(text: &str, parts: &[&str]) {
    for part in parts {
        assert!(text.contains(part), "missing {part:?} in:\n{text}");
    }
}

fn assert_warns(warnings: &[String], parts: &[&str]) {
    for part in parts {
        assert!(
            warnings.iter().any(|w| w.contains(part)),
            "missing warning {part:?} in: {warnings:?}"
        );
    }
}

#[test]
fn cribl_inputs_all_kinds_and_file_glob_options() {
    let yaml = r#"
inputs:
  splunk: {}
  snmp_in:
    type: snmp
    host: 0.0.0.0
    port: 1162
  netflow_in:
    type: netflow
  journal_in:
    type: journal_files
    pipeline: missing_pre_pipe
    metadata:
      - {name: env, value: "'prod'"}
      - {name: bad_meta, value: "C.Unknown(x)"}
  kinesis_in:
    type: kinesis
    streamName: app-events
    region: eu-west-1
  pubsub_in:
    type: google_pubsub
    subscriptionName: projects/p/subscriptions/logs
  dd_in:
    type: datadog
    port: 8089
  dd_agent_in:
    type: datadog_agent
  es_in:
    type: elastic
    pipeline: passthru
  loki_in:
    type: loki
  sqs_url:
    type: sqs
    queueUrl: "https://sqs.us-east-1.amazonaws.com/1/q2"
  sqs_in:
    type: sqs
    sqsQueueUrl: "https://sqs.us-west-2.amazonaws.com/1/q"
    awsRegion: us-west-2
  statsd_ext_in:
    type: statsd_ext
    port: 8126
  otlp_in:
    type: otlp
    port: 4317
  prom_targets:
    type: prometheus
    targets:
      - host: "node-1:9100"
  confluent_in:
    type: confluent_cloud
    brokers: [c1:9092]
    topics: [t1]
    groupId: grp1
  msk_in:
    type: msk
    brokers: [c1:9092]
    topics: [t2]
    groupId: grp2
  flat_files:
    type: file
    depth: 0
    filenames: ["/opt/abs/*.log", "a/*/b.log", "sub/*", "!sub/skip.log"]
  default_files:
    type: file
    path: /var/log/empty/
routes:
  - id: r_all
    filter: "true"
    pipeline: passthru
    output: loki_out
outputs:
  loki_out:
    type: loki
    lokiUrl: http://loki:3100/loki/api/v1/push
    labels:
      - {name: svc, value: service}
"#;

    let (toml, cfg, warnings) = check_cribl(yaml);
    assert_has(
        &toml,
        &[
            "[sources.splunk_s2s]",
            r#"addr = "0.0.0.0:9997""#,
            "[sources.snmp]",
            r#"udp_addr = "0.0.0.0:1162""#,
            "[sources.netflow]",
            r#"udp_addr = "0.0.0.0:2055""#,
            "[sources.journald]",
            "[sources.kinesis]",
            r#"stream_name = "app-events""#,
            r#"region = "eu-west-1""#,
            "[sources.pubsub]",
            r#"subscription = "projects/p/subscriptions/logs""#,
            r#"sqs_queue_url = "https://sqs.us-west-2.amazonaws.com/1/q""#,
            r#"region = "us-west-2""#,
            r#"udp_addr = "0.0.0.0:8126""#,
            r#"addr = "0.0.0.0:8089""#,
            r#"topics = ["t1"]"#,
            "[sources.more.msk_in.kafka]",
            r#"topics = ["t2"]"#,
            r#"consumer_group = "grp1""#,
            r#"start_offset = "latest""#,
            "scrape_interval_ms = 15000",
            r#"url = "http://node-1:9100""#,
            r#"job = "prom_targets""#,
            r#"paths = ["/opt/abs/*.log", "/var/log/a/**/b.log", "/var/log/sub/**/*", "/var/log/empty/**/*.log"]"#,
            r#"labels = { svc = "${service}" }"#,
            r#"{ type = "copy_field", from = "log.file.path", to = "splunk.source" }"#,
            r#"name = "files_left_out""#,
        ],
    );
    assert!(cfg.sources.http.enabled);
    assert_eq!(cfg.sources.kafka.topics, ["t1"]);
    assert_eq!(cfg.sources.more["msk_in"].kafka.consumer_group, "grp2");
    assert_eq!(cfg.sources.kafka.start_offset, "latest");
    assert!(cfg.sources.prometheus_scrape.enabled);
    assert_warns(
        &warnings,
        &[
            "the field 'bad_meta' ('C.Unknown(x)') needs a translation by hand",
            "runs the pipeline 'missing_pre_pipe', which is not there",
            "no destination takes the metrics of the Cribl input 'statsd_ext:statsd_ext_in' yet, so they go nowhere",
            "no destination takes the traces of the Cribl input 'otlp:otlp_in' yet, so they go nowhere",
        ],
    );

    let got = sent(&cfg, &[("hallow.source", "journald")], "unit started");
    assert_eq!(names(&got), ["loki_out"]);
    assert!(got[0].contains(r#""env":"prod""#), "{got:?}");
    let skipped = sent(
        &cfg,
        &[
            ("hallow.source", "files"),
            ("log.file.path", "/var/log/sub/skip.log"),
        ],
        "ignored",
    );
    assert!(skipped.is_empty(), "{skipped:?}");
}

#[test]
fn cribl_outputs_secrets_lb_clickhouse_datadog_and_loki() {
    let yaml = r##"
inputs:
  app_f:
    type: file
    path: /var/log/app
    filenames: ["*.log"]
routes:
  - {id: r_hec, filter: "true", pipeline: passthru, output: hec_lb, final: false}
  - {id: r_ch, filter: "true", pipeline: passthru, output: ch_cols, final: false}
  - {id: r_dd, filter: "true", pipeline: passthru, output: dd_us, final: false}
  - {id: r_es, filter: "true", pipeline: passthru, output: es_key, final: false}
  - {id: r_gc, filter: "true", pipeline: passthru, output: gc_loki, final: false}
  - {id: r_s2s, filter: "true", pipeline: passthru, output: s2s_lb, final: false}
  - {id: r_http, filter: "true", pipeline: passthru, output: http_ep, final: true}
outputs:
  hec_lb:
    type: splunk_hec
    loadBalanced: true
    url: https://ignored.example:8088
    urls:
      - url: https://hec-1.example:8088/services/collector
      - url: https://hec-2.example:8088/services/collector
    token: "#42:encrypted_hec"
    index: "C.vars.idx"
    pipeline: missing_out_pipe
  ch_cols:
    type: clickhouse
    endpoint: ch.example:8123
    table: custom_events
    auth:
      username: ch_user
      password: "#42:enc_ch"
    columnMappings:
      - {columnName: ts, columnValueExpression: _time}
      - {columnName: raw_body, columnValueExpression: _raw}
      - {columnName: machine, columnValueExpression: host}
      - {columnName: tag, columnValueExpression: "'v1'"}
      - {columnName: broken, columnValueExpression: "C.Unknown(x)"}
  dd_us:
    type: datadog
    auth:
      token: "${DD_AUTH_TOK}"
    service: billing
    source: cribl_file
    tags: ["a:1", "b:2"]
  dd_us3:
    type: datadog
    site: us3
  dd_us5:
    type: datadog
    site: us5
  dd_ap1:
    type: datadog
    site: ap1
  dd_fed1:
    type: datadog
    site: fed1
  dd_custom:
    type: datadog
    site: custom
    customUrl: "https://dd.custom.example/api/v2/logs"
  dd_url:
    type: datadog
    url: "https://direct.dd.example/logs"
  es_key:
    type: elasticsearch
    urls: ["es-1.example:9200", "es-2.example:9200"]
    manualAPIKey: "${ES_MANUAL_KEY}"
    index: "`idx-${C.env.CRIBL_TEST_ENV_STAGE}`"
  gc_loki:
    type: grafana_cloud
    lokiUrl: http://gc-loki.example:3100/loki/api/v1/push
    labels:
      - {name: env, value: "'prod'"}
      - {name: skipped, value: "C.Unknown(x)"}
  s2s_lb:
    type: splunk_lb
  http_ep:
    type: http
    endpoint: hooks.example:8080/ingest
    format: json_array
    pipeline: passthru
"##;

    let (toml, cfg, warnings) = check_cribl(yaml);
    assert_has(
        &toml,
        &[
            r#"endpoint = "https://hec-1.example:8088/services/collector""#,
            r#"token_env = "HEC_LB_SECRET""#,
            r#"index = "main""#,
            r#"source = "${log.file.path}""#,
            r#""log.file.path" = """#,
            r#"table = "custom_events""#,
            r#"username = "ch_user""#,
            r#"password_env = "CH_COLS_SECRET""#,
            r#"names = { time = "ts", text = "raw_body", service = "", severity = "", "host.name" = "machine" }"#,
            r#"{ type = "keep_fields", fields = ["host.name", "tag", "broken"] }"#,
            r#"token_env = "DD_AUTH_TOK""#,
            r#"{ type = "set", field = "service", value = "billing" }"#,
            r#"{ type = "when", expr = "!exists(log.file.path)", steps = [{ type = "set", field = "dd.source", value = "cribl_file" }] }"#,
            r#"{ type = "set", field = "dd.tags", value = "a:1,b:2" }"#,
            r#"token_env = "ES_MANUAL_KEY""#,
            r#"index = "idx-${CRIBL_TEST_ENV_STAGE}""#,
            r#"labels = { env = "prod" }"#,
            r#"endpoint = "127.0.0.1:9997""#,
            r#"endpoint = "http://hooks.example:8080/ingest""#,
        ],
    );
    assert_eq!(
        dest(&cfg, "dd_us").endpoint,
        "https://http-intake.logs.datadoghq.com"
    );
    assert_eq!(
        dest(&cfg, "dd_us3").endpoint,
        "https://http-intake.logs.us3.datadoghq.com"
    );
    assert_eq!(
        dest(&cfg, "dd_us5").endpoint,
        "https://http-intake.logs.us5.datadoghq.com"
    );
    assert_eq!(
        dest(&cfg, "dd_ap1").endpoint,
        "https://http-intake.logs.ap1.datadoghq.com"
    );
    assert_eq!(
        dest(&cfg, "dd_fed1").endpoint,
        "https://http-intake.logs.ddog-gov.com"
    );
    assert_eq!(
        dest(&cfg, "dd_custom").endpoint,
        "https://dd.custom.example/api/v2/logs"
    );
    assert_eq!(
        dest(&cfg, "dd_url").endpoint,
        "https://direct.dd.example/logs"
    );
    assert_eq!(dest(&cfg, "s2s_lb").kind, DestinationKind::SplunkS2s);
    assert_eq!(dest(&cfg, "gc_loki").kind, DestinationKind::Loki);
    assert!(!warnings.iter().any(|w| w.contains("sends lines of JSON")));
    assert_warns(
        &warnings,
        &[
            "Cribl output 'hec_lb' runs the pipeline 'missing_out_pipe', which is not there",
            "Cribl output 'hec_lb' has several addresses; Hallow uses the first one",
            "Cribl output 'hec_lb': the index 'C.vars.idx' needs a translation by hand, so it is 'main' now",
            "Cribl output 'hec_lb': its secret is encrypted; put it into the environment variable HEC_LB_SECRET",
            "Cribl output 'ch_cols': the column 'broken' ('C.Unknown(x)') needs a translation by hand",
            "Cribl output 'ch_cols': its secret is encrypted; put it into the environment variable CH_COLS_SECRET",
            "Cribl output 'es_key' has several addresses; Hallow uses the first one",
            "CRIBL_TEST_ENV_STAGE is only a part of a value",
            "Cribl output 'gc_loki': the label 'C.Unknown(x)' needs a translation by hand, so it is '' now",
            "no Cribl route sends to these outputs",
        ],
    );

    let without_path = sent(&cfg, &[("hallow.source", "files")], "hello");
    let dd_line = without_path
        .iter()
        .find(|line| line.starts_with("dd_us: "))
        .unwrap();
    assert!(dd_line.contains(r#""dd.source":"cribl_file""#), "{dd_line}");
    assert!(dd_line.contains(r#""dd.tags":"a:1,b:2""#), "{dd_line}");

    let with_path = sent(
        &cfg,
        &[
            ("hallow.source", "files"),
            ("log.file.path", "/var/log/app/a.log"),
        ],
        "hello",
    );
    let dd_with_path = with_path
        .iter()
        .find(|line| line.starts_with("dd_us: "))
        .unwrap();
    assert!(!dd_with_path.contains("dd.source"), "{dd_with_path}");
    assert!(
        dd_with_path.contains(r#""dd.tags":"a:1,b:2""#),
        "{dd_with_path}"
    );
}

#[test]
fn cribl_outputs_kafka_sasl_tls_s3_variants_and_default_routes() {
    let yaml = r##"
inputs:
  in_http:
    type: http
    port: 8088
routes:
  - id: r_def_null
    filter: "level == 'debug'"
    pipeline: passthru
    output: default
    final: true
  - id: r_missing_out
    filter: "true"
    pipeline: passthru
    output: ghost_output
    final: true
outputs:
  default:
    type: default
    defaultId: sink_null
  sink_null:
    type: devnull
  kafka_scram:
    type: confluent_cloud
    brokers: [pkc.example:9092]
    topic: raw-logs
    format: raw
    sasl:
      disabled: false
      mechanism: scram-sha-256
      username: kuser
      password: "#42:enc_kafka"
    tls:
      disabled: false
      caPath: /etc/ssl/ca.pem
      certPath: /etc/ssl/cert.pem
      privKeyPath: /etc/ssl/key.pem
  kafka_plain:
    type: msk
    brokers: [msk.example:9092]
    topic: json-logs
    sasl:
      disabled: false
      username: puser
      password: "${MSK_PASS}"
    tls:
      disabled: true
      caPath: /ignored.pem
  kafka_off:
    type: kafka
    brokers: [k.example:9092]
    topic: plain-topic
    sasl:
      disabled: true
      username: ignored_user
  minio_raw:
    type: minio
    bucket: "'archive-raw'"
    prefix: "logs/app"
    format: raw
    compress: zstd
    endpoint: "minio.internal:9000"
    region: us-east-1
  r2_sub:
    type: cloudflare_r2
    bucket: "'r2-lake'"
    destPath: "'bad ' + C.Unknown()"
    partitionExpr: "'sub/..'"
  otlp_url:
    type: otlp
    url: collector.example:4317
  otlp_def:
    type: otlp
  prom_def:
    type: prometheus
  hook_def:
    type: webhook
"##;

    let (toml, cfg, warnings) = check_cribl(yaml);
    assert_has(
        &toml,
        &[
            r#"output = "null""#,
            r#"name = "migrated_default""#,
            r#"username = "kuser""#,
            r#"password_env = "KAFKA_SCRAM_SECRET""#,
            r#"sasl_mechanism = "SCRAM-SHA-256""#,
            "tls_enabled = true",
            r#"tls = { ca_path = "/etc/ssl/ca.pem", cert_path = "/etc/ssl/cert.pem", key_path = "/etc/ssl/key.pem" }"#,
            r#"sasl_mechanism = "PLAIN""#,
            r#"password_env = "MSK_PASS""#,
            r#"format = "text""#,
            r#"format = "json""#,
            r#"endpoint = "s3://archive-raw/logs/app/${time:%Y}/${time:%m}/${time:%d}""#,
            r#"storage_endpoint = "https://minio.internal:9000""#,
            r#"compression = "zstd""#,
            r#"endpoint = "s3://r2-lake/sub""#,
            r#"endpoint = "http://collector.example:4317""#,
            r#"endpoint = "http://127.0.0.1:4317""#,
            r#"endpoint = "http://127.0.0.1:9090/api/v1/write""#,
            r#"endpoint = "http://127.0.0.1:8080""#,
        ],
    );
    assert!(!dest(&cfg, "kafka_plain").tls_enabled);
    assert!(dest(&cfg, "kafka_off").username.is_empty());
    assert!(dest(&cfg, "kafka_off").sasl_mechanism.is_empty());
    assert_eq!(dest(&cfg, "otlp_url").kind, DestinationKind::OtlpGrpc);
    assert_warns(
        &warnings,
        &[
            "Cribl routes send to output 'ghost_output', which has no destination in Hallow yet; those logs go nowhere",
            "Cribl output 'kafka_scram': its secret is encrypted; put it into the environment variable KAFKA_SCRAM_SECRET",
            "Cribl output 'r2_sub': the folder ''bad ' + C.Unknown()' needs a translation by hand, so it is '' now",
        ],
    );
}

#[test]
fn cribl_pipeline_functions_time_eval_final_chain_regex_sampling_suppress() {
    let yaml = r#"
inputs:
  in_http:
    type: http
    port: 8088
pipelines:
  main_fn:
    conf:
      functions:
        - id: parser
          conf:
            type: json
            dstField: parsed
        - id: serde
          conf:
            type: kv
        - id: serde
          conf:
            type: delim
            fields: [a, b]
        - id: serde
          conf:
            type: elff
        - id: serde
          conf:
            mode: serialize
            type: json
        - id: eval
        - id: eval
          conf:
            add:
              - value: "'no_name'"
              - {name: _time, value: ts}
              - {name: _time, value: "new Date(event_ts).getTime() / 1000"}
              - {name: _time, value: "Date.parse(created_at)"}
              - {name: _time, value: "C.Time.strptime(ts_text, '%Y-%m-%d')"}
              - {name: _time, value: "Number(epoch_ms)"}
              - {name: _time, value: "C.Time.now()"}
            remove: ["_raw", "tmp_*", "__internal", "cribl_pipe"]
            keep: ["tmp_keep_*"]
        - id: regex_filter
        - id: regex_filter
          conf:
            field: msg
            regex: "/skip1/"
            regexList:
              - regex: "/skip2/"
              - regex: "/[bad/"
        - id: regex_extract
        - id: regex_extract
          conf:
            srcField: payload
            regexList:
              - "/(?<k>\\w+)=(?<v>\\w+)/"
        - id: rename
        - id: rename
          conf:
            rename:
              - {from: same, to: same}
              - {from: "", to: b}
              - {from: old_f, to: new_f}
        - id: mask
        - id: mask
          conf:
            rules:
              - replaceExpr: "'x'"
              - matchRegex: "/secret=\\d+/"
                replaceExpr: "'secret=***'"
        - id: sampling
          conf:
            rules:
              - {filter: "level == 'info'", rate: 10}
              - {filter: "C.Unknown(x)", rate: 5}
              - {filter: "level == 'warn'", rate: 1}
        - id: sampling
          conf:
            sampleRate: 1
        - id: suppress
          conf:
            dropPeriodSec: 0
            maxCacheSize: 0
        - id: chain
          conf:
            processor: missing_target
        - id: chain
          conf:
            processor: loop_a
        - id: eval
          filter: "C.BadFilter(x)"
          final: true
          conf:
            add:
              - {name: after_bad_filter, value: "'yes'"}
        - id: eval
          filter: "true"
          final: true
          conf:
            add:
              - {name: stop_here, value: "'yes'"}
        - id: eval
          filter: "true"
          conf:
            add:
              - {name: unreachable_step, value: "'no'"}
  loop_a:
    conf:
      functions:
        - id: chain
          conf:
            processor: loop_a
  last_final:
    conf:
      functions:
        - id: eval
          filter: "level == 'error'"
          final: true
          conf:
            add:
              - {name: last_only, value: "'1'"}
  shared_mask:
    conf:
      functions:
        - id: mask
          conf:
            rules:
              - matchRegex: "/pin=\\d{4}/"
routes:
  - {id: r_main, filter: "true", pipeline: main_fn, output: es_out, final: false}
  - {id: r_m1, filter: "host == 'a'", pipeline: shared_mask, output: es_out, final: false}
  - {id: r_m2, filter: "host == 'b'", pipeline: shared_mask, output: es_out, final: true}
outputs:
  es_out:
    type: elastic
    url: http://es:9200
"#;

    let (toml, cfg, warnings) = check_cribl(yaml);
    assert_has(
        &toml,
        &[
            r#"{ type = "parse_json", into = "parsed" }"#,
            r#"{ type = "parse_kv" }"#,
            r#"{ type = "parse_csv", headers = ["a", "b"] }"#,
            r#"{ type = "serialize_json", nested = true }"#,
            r#"{ type = "auto_timestamp", field = "ts" }"#,
            r#"{ type = "auto_timestamp", field = "event_ts" }"#,
            r#"{ type = "auto_timestamp", field = "created_at" }"#,
            r#"{ type = "auto_timestamp", field = "ts_text" }"#,
            r#"{ type = "auto_timestamp", field = "epoch_ms" }"#,
            r#"{ type = "set", field = "body", value = "" }"#,
            r#"{ type = "drop_fields", fields = ["tmp_*"] }"#,
            r#"{ type = "filter", expr = "!(msg ~= \"skip1\" || msg ~= \"skip2\")", drop_on_false = true }"#,
            r#"{ type = "regex_extract", source = "payload", pattern = "(?P<k>\\w+)=(?P<v>\\w+)", fields = ["k", "v"] }"#,
            r#"{ type = "rename", from = "old_f", to = "new_f" }"#,
            r#"{ type = "when", expr = "level == \"info\"", steps = [{ type = "sample", rate = 10 }] }"#,
            r#"{ type = "suppress", key_field = "body", window_ms = 1000 }"#,
            r#"{ type = "set", field = "after_bad_filter", value = "yes" }"#,
            r#"{ type = "set", field = "stop_here", value = "yes" }"#,
            r#"{ type = "when", expr = "level == \"error\"", steps = [{ type = "set", field = "last_only", value = "1" }] }"#,
        ],
    );
    assert!(!toml.contains("unreachable_step"), "{toml}");
    assert!(cfg.pii.custom_rules.is_empty() && !cfg.pii.enabled);
    assert_eq!(toml.matches(r#"name = "shared_mask""#).count(), 1, "{toml}");
    assert_eq!(
        toml.matches(r#"pipeline = "shared_mask""#).count(),
        2,
        "{toml}"
    );
    assert_warns(
        &warnings,
        &[
            "Cribl parser type 'elff' in pipeline 'main_fn' mapped to parse_csv",
            "Cribl eval expression for '_time' ('C.Time.now()') in pipeline 'main_fn'",
            "Cribl eval in pipeline 'main_fn' keeps 'tmp_keep_*' while it removes tmp_*",
            "Cribl pipeline 'main_fn': the pattern '/[bad/' of regex_filter needs a translation by hand",
            "Cribl sampling in pipeline 'main_fn': the rule for 'C.Unknown(x)' needs a translation by hand",
            "Cribl pipeline 'main_fn' runs the pipeline 'missing_target', which is not there",
            "Cribl pipeline 'loop_a' runs the pipeline '', which is not there",
            "Cribl pipeline 'main_fn' function 'eval' has the filter 'C.BadFilter(x)', which needs a translation by hand",
        ],
    );
}

#[test]
fn cribl_routes_input_id_matching_quick_connect_and_inner_fields() {
    let yaml = r#"
inputs:
  in_s1:
    type: syslog
    udpPort: 5140
  other_s2:
    type: syslog
    tcpPort: 6514
  in_http:
    type: http
    port: 8088
  qc_kafka:
    type: kafka
    brokers: [k:9092]
    topics: [orders]
    sendToRoutes: false
    connections:
      - pipeline: qc_pipe
      - output: out_a
pipelines:
  qc_pipe:
    conf:
      functions:
        - id: eval
          conf:
            add:
              - {name: from_qc, value: "'yes'"}
  inner_pipe:
    conf:
      functions:
        - id: drop
          filter: "__inputId == 'syslog:in_s1:tcp'"
        - id: eval
          conf:
            add:
              - {name: is_s1, value: "__inputId == 'syslog:in_s1' ? 'y' : 'n'"}
        - id: regex_extract
          conf:
            source: __src_re
            regex: "/(?<__cap>\\w+)/"
        - id: rename
          conf:
            rename:
              - {from: __old_in, to: __new_in}
routes:
  - filter: "__inputId == 'syslog:in_s1'"
    pipeline: inner_pipe
    output: out_a
    final: false
  - id: r_not
    filter: "__inputId !== 'syslog:in_s1'"
    pipeline: passthru
    output: out_a
    final: false
  - id: r_multi
    filter: "__inputId.includes('in_') && level == 'error'"
    pipeline: passthru
    output: out_a
    final: false
  - id: r_ghost
    filter: "__inputId == 'syslog:ghost'"
    pipeline: passthru
    output: out_a
    final_route: false
  - id: r_complex_subset
    filter: "__inputId == 'http:in_http' && C.Unknown(x)"
    pipeline: passthru
    output: out_a
    final: false
  - id: r_non_lit
    filter: "Boolean(__inputId)"
    pipeline: passthru
    output: out_a
    final: false
  - {}
outputs:
  out_a:
    type: webhook
    url: http://hook.example:8080/in
    format: json_array
  default:
    type: default
    defaultId: out_a
"#;

    let (toml, cfg, warnings) = check_cribl(yaml);
    assert_has(
        &toml,
        &[
            r#"name = "cribl_route_0""#,
            r#"name = "cribl_route_6""#,
            r#"filter = "(hallow.source == \"syslog\" || hallow.source == \"webhook\") && level == \"error\"""#,
            r#"filter = "hallow.source == \"syslog:ghost\"""#,
            r#"filter = "(exists(__inputId) && __inputId != \"\" && __inputId != 0 && __inputId != false)""#,
            r#"{ type = "filter", expr = "!(hallow.source == \"syslog\")", drop_on_false = true }"#,
            r#"{ type = "eval", field = "is_s1", expr = "hallow.source == \"syslog\" ? \"y\" : \"n\"" }"#,
            r#"{ type = "drop_fields", fields = ["__*"] }"#,
        ],
    );
    assert_warns(
        &warnings,
        &[
            "Cribl asks for the input 'syslog:in_s1'; Hallow does not tell its logs from those of 'syslog:other_s2'",
            "Cribl asks for the input 'syslog:ghost', which is not there",
            "Cribl route 'r_complex_subset' filter",
            "Hallow does not have these fields of Cribl itself, so change the rules that ask for them: __inputId, __old_in, __src_re",
        ],
    );

    let kafka = sent(&cfg, &[("hallow.source", "kafka")], "order 1");
    assert_eq!(names(&kafka), ["out_a", "out_a"]);
    assert!(
        kafka.iter().any(|line| line.contains(r#""from_qc":"yes""#)),
        "{kafka:?}"
    );
}

#[test]
fn cribl_standalone_functions_only_and_entries_edge_cases() {
    let standalone = r#"
functions:
  - id: eval
    conf:
      add:
        - {name: stage, value: "'edge'"}
"#;
    let (toml, cfg, warnings) = check_cribl(standalone);
    assert_has(
        &toml,
        &[
            r#"name = "cribl_pipeline""#,
            r#"{ type = "set", field = "stage", value = "edge" }"#,
        ],
    );
    assert_eq!(cfg.pipelines.pipelines[0].name, "cribl_pipeline");
    assert!(warnings.is_empty(), "{warnings:?}");

    let seq_and_scalar = r#"
inputs:
  - name: named_sys
    type: syslog
  - type: http
    port: 8088
pipelines: "none"
outputs:
  - name: named_hook
    type: webhook
    url: http://hook-1.example:8080/in
    format: json_array
  - type: webhook
    url: http://hook-2.example:8080/in
    format: json_array
"#;
    let (toml2, cfg2, _) = check_cribl(seq_and_scalar);
    assert_has(
        &toml2,
        &[
            r#"name = "named_hook""#,
            r#"name = "output_1""#,
            r#"name = "migrated_default""#,
        ],
    );
    assert_eq!(
        dest(&cfg2, "named_hook").endpoint,
        "http://hook-1.example:8080/in"
    );
    assert_eq!(
        dest(&cfg2, "output_1").endpoint,
        "http://hook-2.example:8080/in"
    );
}

#[test]
fn cribl_multi_file_in_its_place_and_unknown_files() {
    let files = [
        (
            "cribl/inputs.yml",
            "inputs:\n  in_sys:\n    type: syslog\n    port: 5141\n",
        ),
        (
            "cribl/outputs.yml",
            "outputs:\n  out_hook:\n    type: webhook\n    url: http://hook.example:8080/in\n    format: json_array\n",
        ),
        (
            "cribl/routes.yml",
            "routes:\n  - id: r1\n    filter: \"true\"\n    pipeline: clean\n    output: out_hook\n",
        ),
        (
            "cribl/pipelines/clean/conf.yml",
            "functions:\n  - id: eval\n    conf:\n      add:\n        - {name: ok, value: \"'1'\"}\n",
        ),
        (
            "cribl/breakers.yml",
            "breakers:\n  default:\n    maxBytes: 1024\n",
        ),
    ];
    let files: Vec<(PathBuf, String)> = files
        .into_iter()
        .map(|(path, text)| (PathBuf::from(path), text.to_owned()))
        .collect();
    let report = migrate_files(MigrateSource::Cribl, &files).unwrap();
    let cfg = HallowConfig::from_toml_str(&report.toml).unwrap();
    assert_has(
        &report.toml,
        &[
            r#"udp_addr = "0.0.0.0:5141""#,
            r#"name = "clean""#,
            r#"{ type = "set", field = "ok", value = "1" }"#,
        ],
    );
    let got = sent(&cfg, &[("hallow.source", "syslog")], "hello");
    assert_eq!(names(&got), ["out_hook"]);
    assert!(got[0].contains(r#""ok":"1""#), "{got:?}");
    assert!(got[0].contains(r#""message":"hello""#), "{got:?}");
}

#[test]
fn cribl_js_expressions_templates_methods_and_edge_cases() {
    let yaml = r#"
inputs:
  in_http:
    type: http
    port: 8088
pipelines:
  js_edges:
    conf:
      functions:
        - id: eval
          conf:
            add:
              - name: empty_tpl
                value: "``"
              - name: nested_tpl
                value: "`a-${`b-${host}`}`"
              - name: braces_tpl
                value: "`a-${ {k: 1} }`"
              - name: backslash_tpl
                value: "`a\\nb`"
              - name: mask_sha
                value: "C.Mask.sha256(email)"
              - name: has_host
                value: "Boolean(host)"
              - name: trim_l
                value: "host.trimStart()"
              - name: trim_r
                value: "host.trimEnd()"
              - name: nested_recv
                value: "((a + b) + c).trim()"
              - name: quoted_paren_recv
                value: '("a)b" + host).trim()'
              - name: escaped_str_recv
                value: '"a\"b".toLowerCase()'
              - name: single_escaped
                value: "host === 'it\\'s' ? 'yes' : 'no'"
              - name: unclosed_cidr
                value: "C.Net.cidrMatch('10.0.0.0/8', ip"
              - name: unclosed_method
                value: "host.includes('a'"
              - name: bad_recv
                value: ".toLowerCase()"
        - id: filter
          conf:
            filter: "msg.includes('a'"
        - id: filter
          conf:
            filter: "Boolean(host"
        - id: filter
          conf:
            filter: "path.endsWith('.log'"
        - id: filter
          conf:
            filter: "path.endsWith(ext)"
        - id: filter
          conf:
            filter: "msg.match(/abc/"
        - id: filter
          conf:
            filter: "msg.match(/(?i)abc/i)"
        - id: filter
          conf:
            filter: "msg.match(/abc/z)"
routes:
  - {id: r_js, filter: "true", pipeline: js_edges, output: es_time}
outputs:
  es_time:
    type: elastic
    url: http://es:9200
    index: "'a-' + C.Time.strftime(_time + 1, '%Y')"
"#;

    let (toml, cfg, warnings) = check_cribl(yaml);
    assert_has(
        &toml,
        &[
            r#"{ type = "eval", field = "empty_tpl", expr = "\"\"" }"#,
            r#"{ type = "eval", field = "mask_sha", expr = "sha256(email)" }"#,
            r#"{ type = "eval", field = "has_host", expr = "!!(host)" }"#,
            r#"{ type = "eval", field = "nested_recv", expr = "trim(((a + b) + c))" }"#,
            r#"{ type = "eval", field = "quoted_paren_recv", expr = "trim((\"a)b\" + host))" }"#,
            r#"{ type = "eval", field = "escaped_str_recv", expr = "lower(\"a\\\"b\")" }"#,
            r#"{ type = "eval", field = "single_escaped", expr = "host == \"it's\" ? \"yes\" : \"no\"" }"#,
            r#"{ type = "filter", expr = "ends_with(path, ext)", drop_on_false = true }"#,
            r#"{ type = "filter", expr = "msg ~= \"(?i)abc\"", drop_on_false = true }"#,
            r#"{ type = "filter", expr = "msg ~= \"/abc/z\"", drop_on_false = true }"#,
            r#"index = "a-${time:%Y}""#,
        ],
    );
    assert_eq!(dest(&cfg, "es_time").index, "a-${time:%Y}");
    assert_warns(
        &warnings,
        &[
            "Cribl eval expression for 'braces_tpl'",
            "Cribl eval expression for 'backslash_tpl'",
            "Cribl eval expression for 'unclosed_cidr'",
            "Cribl eval expression for 'unclosed_method'",
            "Cribl eval expression for 'bad_recv'",
            "Cribl filter filter 'msg.includes('a''",
            "Cribl filter filter 'Boolean(host'",
            "Cribl filter filter 'path.endsWith('.log''",
            "Cribl filter filter 'msg.match(/abc/'",
        ],
    );
}

#[test]
fn a_mask_is_only_for_the_fields_it_names() {
    let yaml = r#"
id: one
conf:
  functions:
    - id: mask
      conf:
        fields: [_raw, card]
        rules:
          - {matchRegex: "/\\d{16}/", replaceExpr: "'****'"}
    - id: eval
      filter: "__e.msg.length > 5 && __e.host == 'a'"
      conf:
        add:
          - {name: long, value: "'yes'"}
"#;
    let (toml, cfg, _) = check_cribl(yaml);
    assert_has(
        &toml,
        &[
            r#"{ type = "eval", field = "body", expr = "regex_replace(_raw, \"\\\\d{16}\", \"****\")" }"#,
            r#"expr = "exists(card)", steps = [{ type = "eval", field = "card""#,
            r#"len(msg) > 5 && host == \"a\""#,
        ],
    );
    assert!(!cfg.pii.enabled && !toml.contains("redact_pii"), "{toml}");

    // A hash needs the rules for personal data, and a warning says what these do.
    let hash = yaml.replace("'****'", "C.Mask.sha256(g0)");
    let (_, cfg, warnings) = check_cribl(&hash);
    assert!(cfg.pii.enabled && cfg.pii.custom_rules.len() == 1);
    assert_warns(&warnings, &["is under [pii] now"]);
}

#[test]
fn a_filter_that_is_not_known_does_not_keep_logs_from_the_next_routes() {
    let (_, cfg, warnings) = check_cribl(
        r#"
inputs:
  hec: {type: splunk_hec, port: 8088, token: "${T}"}
outputs:
  one: {type: webhook, url: "http://one"}
  two: {type: webhook, url: "http://two"}
routes:
  routes:
    - {id: odd, filter: "C.Lookup('x.csv', 'a').match(host)", output: one, final: true}
    - {id: nothing, filter: "C.Lookup('x.csv', 'b').match(host)", output: devnull, final: true}
    - {id: rest, filter: "true", output: two, final: true}
"#,
    );
    let got = sent(&cfg, &[("hallow.source", "splunk_hec")], "hi");
    assert_eq!(names(&got), ["one", "two"]);
    assert_warns(&warnings, &["and the next routes get these logs too"]);
}

#[test]
fn conditions_ask_what_javascript_asks() {
    let (toml, cfg, _) = check_cribl(
        r#"
inputs:
  hec: {type: splunk_hec, port: 8088, token: "${T}"}
outputs:
  out: {type: webhook, url: "http://out"}
pipelines:
  main:
    conf:
      functions:
        - {id: drop, filter: "Boolean(debug)"}
        - {id: drop, filter: "!tenant || (trace && !keep)"}
        - {id: drop, filter: "note=='say Boolean(x) or a.includes(b)'"}
        - {id: regex_filter, filter: "kind=='web'", conf: {regex: "/^GET/", field: _raw, invert: true}}
        - {id: filter, filter: "true", conf: {filter: "level!='trivial'"}}
routes:
  routes:
    - {id: all, filter: "true", pipeline: main, output: out}
"#,
    );
    let passes = |fields: &[(&str, &str)], body: &str| {
        let all = [&[("hallow.source", "splunk_hec"), ("tenant", "t")], fields].concat();
        !sent(&cfg, &all, body).is_empty()
    };
    assert!(passes(&[], "x"), "{toml}");
    assert!(!passes(&[("debug", "yes")], "x"));
    for nothing in ["", "0", "false"] {
        assert!(passes(&[("debug", nothing)], "x"), "{nothing:?}");
    }
    assert!(!passes(&[("trace", "1")], "x"));
    assert!(passes(&[("trace", "1"), ("keep", "1")], "x"));
    assert!(!passes(&[("note", "say Boolean(x) or a.includes(b)")], "x"));
    assert!(passes(&[("kind", "web")], "GET /"));
    assert!(!passes(&[("kind", "web")], "POST /"));
    assert!(passes(&[("kind", "api")], "POST /"));
    assert!(!passes(&[("level", "trivial")], "x"));
    let without = sent(&cfg, &[("hallow.source", "splunk_hec")], "x");
    assert!(without.is_empty());
}

#[test]
fn outputs_keep_their_keys_headers_and_certificates() {
    let (toml, cfg, warnings) = check_cribl(
        r#"
inputs:
  sys: {type: syslog, udpPort: 5140, tls: {disabled: false, certPath: /c}, breakerRulesets: [Java]}
outputs:
  lb:
    type: splunk_lb
    hosts: [{host: idx1, port: 9997}, {host: idx2, port: 9998}]
    tls: {disabled: false, caPath: /ca.pem, rejectUnauthorized: false, servername: idx}
    onBackpressure: queue
    pqMaxSize: 5GB
  sys_out:
    type: syslog
    protocol: tcp
    loadBalanced: false
    host: siem
    port: 6514
    tls: {disabled: false, certPath: /c.pem, privKeyPath: /k.pem}
    onBackpressure: drop
  hook:
    type: webhook
    url: https://hook
    authType: token
    token: "${HOOK_TOKEN}"
    extraHttpHeaders: [{name: X-Team, value: web}]
    rejectUnauthorized: true
    compress: true
    customSourceExpression: "__httpOut"
  lake:
    type: s3
    bucket: "'our-logs'"
    region: eu-west-1
    awsAuthenticationMethod: manual
    awsApiKey: AKIA
    awsSecretKey: "${AWS_SECRET}"
    enableAssumeRole: true
    assumeRoleArn: arn:aws:iam::1:role/logs
    partitionExpr: ""
    streamtags: []
    maxFileSizeMB: 32
  otel:
    type: open_telemetry
    endpoint: collector:4317
    tls: {disabled: false}
    metadata: [{key: authorization, value: "'Bearer abc'"}]
routes:
  routes:
    - {id: all, filter: "true", output: lb, final: false}
"#,
    );
    let lb = dest(&cfg, "lb");
    assert_eq!(lb.endpoint, "idx1:9997");
    assert!(lb.tls_enabled);
    assert_eq!(lb.tls.ca_path, "/ca.pem");
    assert_eq!(lb.wal_mode, "on_backpressure");
    assert_eq!(lb.wal_max_bytes.as_u64(), 5 << 30);
    let syslog = dest(&cfg, "sys_out");
    assert_eq!(syslog.endpoint, "siem:6514");
    assert!(syslog.tls_enabled);
    assert_eq!(
        (&*syslog.tls.cert_path, &*syslog.tls.key_path),
        ("/c.pem", "/k.pem")
    );
    assert_eq!(syslog.on_backpressure, "drop");
    let hook = dest(&cfg, "hook");
    assert_eq!(hook.token_env, "HOOK_TOKEN");
    assert_eq!(hook.extra_headers["X-Team"], "web");
    let lake = dest(&cfg, "lake");
    assert_eq!(
        (&*lake.username, &*lake.password_env),
        ("AKIA", "AWS_SECRET")
    );
    assert_eq!(lake.aws_role_arn, "arn:aws:iam::1:role/logs");
    let otel = dest(&cfg, "otel");
    assert_eq!(
        (&*otel.endpoint, &*otel.token),
        ("https://collector:4317", "abc")
    );
    assert!(otel.settings_in_vain().is_empty(), "{toml}");
    assert_warns(
        &warnings,
        &[
            "Cribl input 'sys': not taken over: tls, breakerRulesets",
            "Cribl output 'lb' has several addresses",
            "Cribl output 'lb' does not check certificates",
            "Cribl output 'lb': not taken over: tls.servername",
            "Cribl output 'hook': not taken over: customSourceExpression",
        ],
    );
    let quiet = |id: &str| {
        !warnings
            .iter()
            .any(|w| w.contains(&format!("'{id}': not taken")))
    };
    assert!(
        quiet("lake") && quiet("sys_out") && quiet("otel"),
        "{warnings:?}"
    );
}

#[test]
fn a_group_is_moved_without_the_others_and_without_its_packs() {
    let file = |path: &str, text: &str| (PathBuf::from(path), text.to_owned());
    let routes = |output: &str| format!("routes:\n  - {{id: a, filter: 'true', output: {output}}}");
    let outputs = "outputs:\n  hook: {type: webhook, url: 'http://a'}";
    let one = [
        file("c/groups/a/default/cribl/outputs.yml", outputs),
        file(
            "c/groups/a/default/cribl/pipelines/route.yml",
            &routes("hook"),
        ),
        file(
            "c/groups/a/default/HelloPack/package.json",
            "{\"name\": \"HelloPack\"}",
        ),
        file(
            "c/groups/a/default/HelloPack/default/pipelines/route.yml",
            &routes("nowhere"),
        ),
        file(
            "c/groups/a/local/cribl/pipelines/route.yml",
            &routes("hook"),
        ),
        file("c/groups/groups.yml", "a: 1"),
    ];
    let report = migrate_files(MigrateSource::Cribl, &one).unwrap();
    assert_eq!(
        report.toml.matches("[[pipelines.routes]]").count(),
        1,
        "{}",
        report.toml
    );
    assert_warns(
        &report.warnings,
        &["the Cribl pack 'HelloPack' has routes of its own"],
    );
    assert!(!report.toml.contains("nowhere"));

    // The folder of a pack is moved by itself.
    let pack = migrate_files(MigrateSource::Cribl, &one[2..4]).unwrap();
    assert!(pack.toml.contains("nowhere"), "{}", pack.toml);

    let two = [
        file("groups/a/cribl/outputs.yml", outputs),
        file("groups/b/cribl/outputs.yml", outputs),
    ];
    let refused = migrate_files(MigrateSource::Cribl, &two).unwrap_err();
    assert!(refused.contains("the groups a, b"), "{refused}");
}

#[test]
fn a_log_is_kept_when_one_of_the_patterns_fits() {
    let (toml, cfg, _) = check_cribl(
        r#"
inputs:
  hec: {type: splunk_hec, port: 8088}
outputs:
  out: {type: webhook, url: "http://out"}
pipelines:
  main:
    conf:
      functions:
        - {id: regex_filter, filter: "true", conf: {regex: "/ERROR/", invert: true, regexList: [{regex: "/^warn/im"}]}}
routes:
  routes:
    - {id: all, filter: "true", pipeline: main, output: out}
"#,
    );
    let passes = |body: &str| {
        let fields = [("hallow.source", "splunk_hec")];
        !sent(&cfg, &fields, body).is_empty()
    };
    for (body, kept) in [
        ("an ERROR", true),
        ("Warned", true),
        ("first line\nWARN second", true),
        ("fine", false),
        ("error", false),
    ] {
        assert_eq!(passes(body), kept, "{body}\n{toml}");
    }
}

#[test]
fn two_inputs_of_one_kind_keep_their_ports_and_routes() {
    let (toml, cfg, _) = check_cribl(
        r#"
inputs:
  office: {type: syslog, udpPort: 5140}
  dmz: {type: syslog, udpPort: 5141}
routes:
  - {id: one, filter: "__inputId=='syslog:office'", pipeline: passthru, output: a}
  - {id: two, filter: "__inputId=='syslog:dmz'", pipeline: passthru, output: b}
outputs:
  a: {type: webhook, url: "http://127.0.0.1:1/a"}
  b: {type: webhook, url: "http://127.0.0.1:1/b"}
"#,
    );
    assert_eq!(cfg.sources.more["dmz"].syslog.udp_addr, "0.0.0.0:5141");
    let first = [("hallow.source", "syslog")];
    let more = [("hallow.source", "syslog"), ("hallow.source_name", "dmz")];
    assert_eq!(names(&sent(&cfg, &first, "x")), ["a"], "{toml}");
    assert_eq!(names(&sent(&cfg, &more, "x")), ["b"], "{toml}");
}
