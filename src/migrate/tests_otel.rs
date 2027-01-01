#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use super::tests::{dest, migrated, names, sent};
use super::{MigrateSource, migrate_config};
use crate::destinations::DestinationKind;

#[test]
fn receivers_and_prometheus_scrape_settings_migrate() {
    let text = r#"
receivers:
  tcp_log:
    listen_address: "0.0.0.0:54525"
  udp_log:
    listen_address: "0.0.0.0:54526"
  splunk_hec:
    endpoint: "0.0.0.0:8088"
  loki:
    endpoint: "0.0.0.0:3500"
  datadog:
    endpoint: "0.0.0.0:8088"
  filelog/multi:
    include: ["/var/log/app/*.log"]
    multiline:
      line_start_pattern: "^20"
    extra_file_opt: "yes"
  prometheus/default_interval:
    config:
      scrape_configs:
        - job_name: node
          static_configs:
            - targets: ["node:9100"]
  prometheus/scrape:
    config:
      global:
        scrape_interval: 15s
      scrape_configs:
        - job_name: app
          scheme: https
          metrics_path: /custom/metrics
          static_configs:
            - targets: ["app-1:9100", "app-2:9100"]
        - job_name: k8s
          kubernetes_sd_configs:
            - role: pod
  statsd:
    endpoint: "0.0.0.0:8126"
  fluent_forward:
    endpoint: "0.0.0.0:24225"
  journald:
    units: [sshd.service, nginx.service]
    directory: /var/log/journal
  k8s_events:
    auth_type: serviceAccount
  host_metrics:
    collection_interval: 30s
  kafka/signals:
    brokers: ["k1:9092"]
    logs:
      topic: app-logs
    metrics:
      topic: app-metrics
    traces:
      topic: app-traces
    group_id: otel-g
    initial_offset: earliest

exporters:
  loki:
    endpoint: "http://loki:3100"
  prometheus_remote_write:
    endpoint: "http://prom:9090/api/v1/write"

service:
  pipelines:
    logs:
      receivers: [tcp_log, udp_log, splunk_hec, loki, datadog, filelog/multi, fluent_forward, journald, k8s_events, kafka/signals]
      exporters: [loki]
    metrics:
      receivers: [prometheus/default_interval, prometheus/scrape, statsd, host_metrics, kafka/signals]
      exporters: [prometheus_remote_write]
"#;

    let report = migrate_config(MigrateSource::Otel, text).unwrap();
    let toml = &report.toml;
    for expected in [
        r#"tcp_addr = "0.0.0.0:54525""#,
        r#"udp_addr = "0.0.0.0:54526""#,
        r#"addr = "0.0.0.0:8088""#,
        "multiline = true",
        "start_at_beginning = false",
        "[sources.statsd]",
        r#"udp_addr = "0.0.0.0:8126""#,
        "[sources.fluent]",
        r#"addr = "0.0.0.0:24225""#,
        "[sources.journald]",
        r#"units = ["sshd.service", "nginx.service"]"#,
        r#"directory = "/var/log/journal""#,
        "[sources.k8s_events]",
        "[sources.host_metrics]",
        r#"topics = ["app-logs", "app-metrics", "app-traces"]"#,
        r#"consumer_group = "otel-g""#,
        r#"start_offset = "earliest""#,
        "[sources.prometheus_scrape]",
        "scrape_interval_ms = 15000",
        "kubernetes_sd = true",
        r#"url = "http://node:9100/metrics""#,
        r#"url = "https://app-1:9100/custom/metrics""#,
        r#"job = "app""#,
        r#"url = "https://app-2:9100/custom/metrics""#,
        r#"kind = "prom_remote_write""#,
    ] {
        assert!(toml.contains(expected), "{expected}\n{toml}");
    }

    let (cfg, warnings) = migrated(MigrateSource::Otel, text);
    assert!(cfg.sources.syslog.enabled);
    assert!(cfg.sources.http.enabled);
    assert!(cfg.sources.files.enabled && cfg.sources.files.multiline);
    assert!(cfg.sources.statsd.enabled);
    assert!(cfg.sources.fluent.enabled);
    assert!(cfg.sources.kafka.enabled);
    assert!(cfg.sources.prometheus_scrape.enabled);
    assert!(cfg.sources.prometheus_scrape.kubernetes_sd);
    assert_eq!(cfg.sources.prometheus_scrape.scrape_interval_ms, 15_000);
    assert_eq!(cfg.sources.prometheus_scrape.targets.len(), 3);
    assert_eq!(
        dest(&cfg, "prometheus_remote_write").kind,
        DestinationKind::PromRemoteWrite
    );
    assert!(warnings.iter().any(|w| w.contains(
        "OTel receiver 'loki': Hallow takes all of this on 0.0.0.0:8088, so nothing listens on 0.0.0.0:3500"
    )));
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("OTel receiver 'filelog/multi': not taken over: extra_file_opt"))
    );
}

#[test]
fn filelog_and_syslog_operators_cover_all_operator_kinds() {
    let text = r#"
receivers:
  filelog/ops:
    include: ["/var/log/ops/*.log"]
    start_at: beginning
    include_file_name: false
    operators:
      - type: recombine
        combine_field: body
      - type: noop
      - type: json_parser
        parse_to: body
      - type: json_parser
        parse_from: attributes.raw_json
      - type: key_value_parser
        parse_from: body.kv_text
      - type: syslog_parser
        parse_from: body
      - type: time_parser
        parse_from: log.attributes.ts
      - type: severity_parser
        parse_from: resource.lvl
      - type: regex_parser
        regex: '^(?P<user>\w+) (?P<code_num>\d+)$'
      - type: regex_parser
        regex: '^\w+$'
      - type: add
        field: attributes.app
        value: checkout
      - type: add
        field: attributes.calc
        value: "EXPR(attributes.a)"
      - type: copy
        from: 'resource.attributes["service.name"]'
        to: attributes.svc_name
      - type: move
        from: 'attributes["http"]["status"]'
        to: attributes.code
      - type: copy
        from: attributes.only_from
      - type: remove
        field: log.severity_number
      - type: flatten
  syslog/ops:
    udp:
      listen_address: "0.0.0.0:5514"
    protocol: rfc5424
    location: UTC
    operators:
      - type: add
        field: attributes.from_syslog
        value: "yes"

exporters:
  loki:
    endpoint: "http://loki:3100"

service:
  pipelines:
    logs:
      receivers: [filelog/ops, syslog/ops]
      exporters: [loki]
"#;

    let report = migrate_config(MigrateSource::Otel, text).unwrap();
    let toml = &report.toml;
    for expected in [
        r#"{ type = "parse_json", as_log = true, text = "message" }"#,
        r#"{ type = "parse_json", source = "raw_json" }"#,
        r#"{ type = "parse_kv", source = "kv_text" }"#,
        r#"{ type = "parse_syslog" }"#,
        r#"{ type = "auto_timestamp", field = "ts" }"#,
        r#"{ type = "copy_field", from = "lvl", to = "severity" }"#,
        r#"{ type = "regex_extract", pattern = "^(?P<user>\\w+) (?P<code_num>\\d+)$", fields = ["user", "code_num"] }"#,
        r#"{ type = "set", field = "app", value = "checkout" }"#,
        r#"{ type = "copy_field", from = "service", to = "svc_name" }"#,
        r#"{ type = "rename", from = "http.status", to = "code" }"#,
        r#"{ type = "drop_fields", fields = ["severity"] }"#,
        r#"{ type = "copy_field", from = "body", to = "message" }"#,
        r#"{ type = "rename", from = "app_name", to = "appname" }"#,
        r#"{ type = "set", field = "from_syslog", value = "yes" }"#,
    ] {
        assert!(toml.contains(expected), "{expected}\n{toml}");
    }

    let (cfg, warnings) = migrated(MigrateSource::Otel, text);
    let got = sent(
        &cfg,
        &[("hallow.source", "syslog"), ("app_name", "sshd")],
        "hello",
    );
    assert_eq!(names(&got), ["loki"]);
    assert!(
        got[0].contains(r#""appname":"sshd""#) && got[0].contains(r#""from_syslog":"yes""#),
        "{got:?}"
    );
    for expected in [
        "OTel receiver 'filelog/ops': its regex_parser needs a look",
        "OTel receiver 'filelog/ops': the value of 'calc', EXPR(attributes.a), needs a step by hand",
        "OTel receiver 'filelog/ops': the operator 'flatten' has no match in Hallow",
        "OpenTelemetry sends a log from syslog",
    ] {
        assert!(
            warnings.iter().any(|w| w.contains(expected)),
            "{expected}\n{warnings:?}"
        );
    }
}

#[test]
fn processors_attributes_actions_and_samplers_migrate() {
    let text = r#"
receivers:
  otlp:
    protocols:
      grpc: {}

processors:
  resource_detection: {}
  probabilistic_sampler/traces:
    sampling_percentage: 25
    hash_seed: 42
    mode: equalizing
  probabilistic_sampler/logs:
    sampling_percentage: 20
  probabilistic_sampler/all:
    sampling_percentage: 100
  attributes/actions:
    unused_proc_opt: true
    actions:
      - key: user_copy
        from_attribute: user_id
      - key: req_id
        from_attribute: trace_hint
        action: insert
      - key: dst
        from_attribute: src
        action: update
      - key: path
        action: extract
        pattern: '^/users/(?P<uid>[0-9]+)/orders/(?P<oid>[0-9]+)$'
      - key: bad_extract
        action: extract
        pattern: no_groups
      - key: count
        action: convert
        converted_type: int
      - action: delete
  attributes/non_logs:
    actions:
      - key: k
        value: v
        action: upsert
  memory_limiter:
    limit_mib: 100000
  tail_sampling:
    decision_wait: not-a-duration
    policies:
      - name: empty_codes
        type: status_code
        status_code:
          status_codes: []
      - name: ok_only
        type: status_code
        status_code:
          status_codes: [OK]

exporters:
  loki:
    endpoint: "http://loki:3100"
  loki/sampled:
    endpoint: "http://loki-sampled:3100"
  otlp/traces:
    endpoint: "tempo:4317"
    tls:
      insecure: true
  prometheusremotewrite:
    endpoint: "http://mimir:9009/api/v1/push"

service:
  pipelines:
    logs/a:
      receivers: [otlp]
      processors: [resource_detection, attributes/actions, batch]
      exporters: [loki]
    logs/b:
      receivers: [otlp]
      processors: [resource_detection, probabilistic_sampler/logs, probabilistic_sampler/all]
      exporters: [loki/sampled]
    metrics:
      receivers: [otlp]
      processors: [attributes/non_logs]
      exporters: [prometheusremotewrite]
    traces:
      receivers: [otlp]
      processors: [memory_limiter, tail_sampling, probabilistic_sampler/traces, attributes/non_logs]
      exporters: [otlp/traces]
"#;

    let report = migrate_config(MigrateSource::Otel, text).unwrap();
    let toml = &report.toml;
    for expected in [
        r#"max_trace_mem = "65536MiB""#,
        "keep_errors = true",
        "probabilistic_rate = 0.2500",
        r#"{ type = "sample", rate = 5 }"#,
        r#"{ type = "copy_field", from = "user_id", to = "user_copy" }"#,
        r#"{ type = "when", expr = "!exists(req_id)", steps = [{ type = "copy_field", from = "trace_hint", to = "req_id" }] }"#,
        r#"{ type = "when", expr = "exists(dst)", steps = [{ type = "copy_field", from = "src", to = "dst" }] }"#,
        r#"{ type = "regex_extract", source = "path", pattern = "^/users/(?P<uid>[0-9]+)/orders/(?P<oid>[0-9]+)$", fields = ["uid", "oid"] }"#,
    ] {
        assert!(toml.contains(expected), "{expected}\n{toml}");
    }

    let (cfg, warnings) = migrated(MigrateSource::Otel, text);
    assert_eq!(cfg.arena.max_trace_mem.as_u64(), 65_536 * 1024 * 1024);
    assert!(cfg.sampling.keep_errors);
    assert!((cfg.sampling.probabilistic_rate - 0.25).abs() < 1e-4);

    let got = sent(
        &cfg,
        &[
            ("hallow.source", "otlp"),
            ("user_id", "u7"),
            ("trace_hint", "t9"),
            ("src", "new_v"),
            ("dst", "old_v"),
            ("path", "/users/42/orders/99"),
        ],
        "hi",
    );
    let main_loki = got.iter().find(|line| line.starts_with("loki: ")).unwrap();
    for expected in [
        r#""user_copy":"u7""#,
        r#""req_id":"t9""#,
        r#""dst":"new_v""#,
        r#""uid":"42""#,
        r#""oid":"99""#,
    ] {
        assert!(main_loki.contains(expected), "{expected}\n{main_loki}");
    }

    let keep_existing = sent(
        &cfg,
        &[
            ("hallow.source", "otlp"),
            ("req_id", "keep"),
            ("trace_hint", "ignored"),
            ("src", "unused"),
        ],
        "hi",
    );
    let main_keep = keep_existing
        .iter()
        .find(|line| line.starts_with("loki: "))
        .unwrap();
    assert!(
        main_keep.contains(r#""req_id":"keep""#) && !main_keep.contains(r#""dst""#),
        "{main_keep}"
    );

    assert_eq!(
        warnings
            .iter()
            .filter(|w| w.contains("enrich_cloud_meta"))
            .count(),
        1,
        "{warnings:?}"
    );
    assert_eq!(
        warnings
            .iter()
            .filter(|w| w.contains("OTel processor 'attributes/non_logs' changes"))
            .count(),
        1,
        "{warnings:?}"
    );
    for expected in [
        "OTel processor 'attributes/actions': the action 'convert' of 'count' has no match in Hallow",
        "OTel processor 'attributes/actions': not taken over: unused_proc_opt",
        "OTel memory_limiter limit_mib=100000 clamped to valid Hallow range (65536MiB)",
    ] {
        assert!(
            warnings.iter().any(|w| w.contains(expected)),
            "{expected}\n{warnings:?}"
        );
    }
}

#[test]
fn transform_statements_and_filter_ottl_cover_all_forms() {
    let text = r#"
receivers:
  otlp:
    protocols:
      http: {}

processors:
  filter/ottl:
    logs:
      log_record:
        - 'IsMatch(body, "can''t\\s+start")'
        - 'severity_number >= SEVERITY_NUMBER_WARN2'
        - 'IsMatch(body, attributes["pat"])'
        - 'IsMatch(body, "unclosed)'
    log_conditions:
      - 'attributes["drop_me"] == "yes"'
  transform/flat:
    log_statements:
      - 'merge_maps(attributes, ParseJSON(body), "upsert")'
      - 'set(attributes["msg_copy"], body)'
      - 'set(attributes["svc_copy"], resource.attributes["service.name"])'
      - 'set(attributes["copied"], attributes["src"])'
      - 'set(attributes["flag"], "on") where resource.attributes["service.name"] == "svc" and (attributes["tmp"] != nil or log.severity_number == SEVERITY_NUMBER_UNSPECIFIED)'
      - 'replace_pattern(attributes["path"], "([0-9]+)", "$1")'
      - 'replace_pattern(attributes["path"], "[unclosed", "x")'
      - 'truncate_all(attributes, 100)'
  transform/keep:
    log_statements:
      - context: log
        statements:
          - 'merge_maps(attributes, ParseJSON(log.body), "insert")'
          - 'set(attributes["from_log_body"], log.body)'
          - 'keep_keys(attributes, ["env"])'

exporters:
  loki/flat:
    endpoint: "http://loki:3100"
  loki/keep:
    endpoint: "http://loki:3100"

service:
  pipelines:
    logs/flat:
      receivers: [otlp]
      processors: [filter/ottl, transform/flat]
      exporters: [loki/flat]
    logs/keep:
      receivers: [otlp]
      processors: [transform/keep]
      exporters: [loki/keep]
"#;

    let report = migrate_config(MigrateSource::Otel, text).unwrap();
    let toml = &report.toml;
    for expected in [
        r#"!(body ~= \"can't\\\\s+start\")"#,
        "!(severity >= 14)",
        r#"!(drop_me == \"yes\")"#,
        r#"{ type = "parse_json" }"#,
        r#"{ type = "copy_field", from = "body", to = "msg_copy" }"#,
        r#"{ type = "copy_field", from = "service", to = "svc_copy" }"#,
        r#"{ type = "copy_field", from = "src", to = "copied" }"#,
        r#"{ type = "when", expr = "service == \"svc\" && (tmp != null || severity == 0)", steps = [{ type = "set", field = "flag", value = "on" }] }"#,
        r#"{ type = "copy_field", from = "body", to = "from_log_body" }"#,
        r#"{ type = "keep_fields", fields = ["env"] }"#,
    ] {
        assert!(toml.contains(expected), "{expected}\n{toml}");
    }

    let (cfg, warnings) = migrated(MigrateSource::Otel, text);
    let kept = sent(
        &cfg,
        &[
            ("hallow.source", "otlp"),
            ("src", "s1"),
            ("tmp", "1"),
            ("env", "prod"),
            ("drop_me", "no"),
        ],
        r#"{"k":"v"}"#,
    );
    assert_eq!(names(&kept), ["loki_flat", "loki_keep"]);
    assert!(
        kept[0].contains(r#""k":"v""#)
            && kept[0].contains(r#""copied":"s1""#)
            && kept[0].contains(r#""flag":"on""#),
        "{kept:?}"
    );
    assert!(
        kept[1].starts_with(r#"loki_keep: {"env":"prod"} "#),
        "{kept:?}"
    );

    let without_tmp = sent(&cfg, &[("hallow.source", "otlp"), ("env", "prod")], "ok");
    assert_eq!(names(&without_tmp), ["loki_flat", "loki_keep"]);
    assert!(!without_tmp[0].contains(r#""flag""#), "{without_tmp:?}");

    let filtered_regex = sent(
        &cfg,
        &[("hallow.source", "otlp"), ("env", "prod")],
        "can't   start",
    );
    assert_eq!(names(&filtered_regex), ["loki_keep"]);

    let filtered_cond = sent(
        &cfg,
        &[
            ("hallow.source", "otlp"),
            ("env", "prod"),
            ("drop_me", "yes"),
        ],
        "ok",
    );
    assert_eq!(names(&filtered_cond), ["loki_keep"]);

    for expected in [
        r#"OTel filter 'filter/ottl': the condition 'IsMatch(body, attributes["pat"])' needs a rule by hand"#,
        r#"OTel filter 'filter/ottl': the condition 'IsMatch(body, "unclosed)' needs a rule by hand"#,
        r#"OTel transform 'transform/flat': the statement 'replace_pattern(attributes["path"], "([0-9]+)", "$1")' needs a step by hand"#,
        r#"OTel transform 'transform/flat': the statement 'replace_pattern(attributes["path"], "[unclosed", "x")' needs a step by hand"#,
        "OTel transform 'transform/flat': the statement 'truncate_all(attributes, 100)' needs a step by hand",
    ] {
        assert!(
            warnings.iter().any(|w| w.contains(expected)),
            "{expected}\n{warnings:?}"
        );
    }
}

#[test]
fn exporters_auth_tls_wal_and_formats_migrate() {
    let text = r#"
receivers:
  otlp:
    protocols:
      grpc: {}
  journald:
    units: [app.service]

extensions:
  basicauth/ops:
    client_auth:
      username: basic_u
      password: "${env:BASIC_PASS}"
  oauth2client/custom:
    client_id: my_app

exporters:
  otlp_grpc/secure:
    endpoint: "collector.internal:4317"
    sending_queue:
      storage: file_storage
    tls:
      ca_file: /etc/ssl/ca.pem
      cert_file: /etc/ssl/client.pem
      key_file: /etc/ssl/client.key
      insecure_skip_verify: true
    auth:
      authenticator: basicauth/ops
    unknown_exp_opt: 123
  otlp_http/logs:
    logs_endpoint: "https://otlp.example.com/v1/logs/"
    auth:
      authenticator: oauth2client/custom
  otlphttp/metrics:
    metrics_endpoint: "http://metrics.example.com:4318/v1/metrics"
    auth:
      authenticator: missing_ext
  otlphttp/traces:
    traces_endpoint: "traces.example.com:4318/v1/traces"
  otlphttp/default: {}
  clickhouse/native:
    endpoint: "http://clickhouse:9000"
    database: analytics
    traces_table_name: otel_traces
    compress: gzip
  splunk_hec/custom:
    endpoint: "https://splunk:8088/services/collector/event"
    token: "${env:HEC_TOK}"
    index: sec
    source: collector
    sourcetype: "otel:json"
    otel_to_hec_fields:
      severity_text: sev_str
      severity_number: sev_num
  kafka/raw:
    brokers: ["k1:9092"]
    logs:
      topic: app-logs
      encoding: raw
    protocol_version: "2.0.0"
    auth:
      sasl:
        mechanism: SCRAM-SHA-256
        username: kuser
        password: "${env:KPASS}"
  kafka/plain:
    brokers: ["k2:9092"]
    topic: plain-logs
    encoding: text
    auth:
      plain_text:
        username: puser
        password: "${env:PPASS}"
  elasticsearch/logstash:
    endpoint: "es.local:9200"
    index: custom
    logstash_format:
      enabled: true
      prefix_separator: "_"
      date_format: "%Y-%m-%d"
  elasticsearch/otlp_only: {}
  elasticsearch/journald_only:
    endpoints: ["http://es-j:9200"]
  opensearch/timed:
    endpoint: "https://os.local:9200"
    dataset: shop
    namespace: prod
    logs_index_time_format: yyyy.MM.dd.HH
  awss3/text:
    marshaler: body
    s3uploader:
      s3_bucket: archive-bucket
      s3_base_prefix: /base/
      s3_prefix: app
      s3_partition_format: "dt=%Y-%m-%d"
      region: eu-central-1
      endpoint: "http://minio:9000"
  syslog/out:
    endpoint: siem.internal
    port: 6514
    network: udp
  awscloudwatchlogs/raw:
    log_group_name: app-group
    log_stream_name: app-stream
    raw_log: true
    region: us-west-2
  logging: {}
  nop: {}

service:
  extensions: [basicauth/ops, oauth2client/custom]
  pipelines:
    logs/main:
      receivers: [otlp]
      exporters:
        - otlp_grpc/secure
        - otlp_http/logs
        - otlphttp/default
        - clickhouse/native
        - splunk_hec/custom
        - kafka/raw
        - kafka/plain
        - elasticsearch/logstash
        - elasticsearch/otlp_only
        - opensearch/timed
        - awss3/text
        - syslog/out
        - awscloudwatchlogs/raw
        - logging
        - nop
    logs/journald:
      receivers: [journald]
      exporters: [elasticsearch/journald_only]
    metrics:
      receivers: [otlp]
      exporters: [otlphttp/metrics]
    traces:
      receivers: [otlp]
      exporters: [otlphttp/traces]
"#;

    let report = migrate_config(MigrateSource::Otel, text).unwrap();
    let toml = &report.toml;
    for expected in [
        r#"endpoint = "https://collector.internal:4317""#,
        r#"wal_mode = "on_backpressure""#,
        r#"wal_dir = "/var/lib/hallow/wal/otlp_grpc_secure""#,
        r#"wal_max_bytes = "2GiB""#,
        r#"username = "basic_u""#,
        r#"password_env = "BASIC_PASS""#,
        r#"auth_mode = "basic""#,
        r#"tls = { ca_path = "/etc/ssl/ca.pem", cert_path = "/etc/ssl/client.pem", key_path = "/etc/ssl/client.key" }"#,
        r#"endpoint = "https://otlp.example.com""#,
        r#"endpoint = "http://metrics.example.com:4318""#,
        r#"endpoint = "http://traces.example.com:4318""#,
        r#"endpoint = "http://127.0.0.1:4318""#,
        r#"compression = "gzip""#,
        r#"endpoint = "https://splunk:8088""#,
        r#"sourcetype = "otel:json""#,
        r#"names = { service = "service.name", severity = "sev_str", severity_number = "sev_num" }"#,
        r#"sasl_mechanism = "SCRAM-SHA-256""#,
        r#"format = "text""#,
        r#"index = "custom_${time:%Y-%m-%d}""#,
        r#"index = "logs-generic.otel-default""#,
        r#"index = "logs-journaldreceiver.otel-default""#,
        r#"index = "ss4o_logs-shop-prod-${time:%Y.%m.%d.%H}""#,
        r#"endpoint = "s3://archive-bucket/base/app/dt=${time:%Y-%m-%d}""#,
        r#"storage_endpoint = "http://minio:9000""#,
        r#"kind = "syslog""#,
        r#"endpoint = "siem.internal:6514""#,
        r#"syslog_protocol = "udp""#,
        r#"kind = "cloudwatch_logs""#,
        r#"index = "app-group""#,
        r#"topic = "app-stream""#,
    ] {
        assert!(toml.contains(expected), "{expected}\n{toml}");
    }

    let (cfg, warnings) = migrated(MigrateSource::Otel, text);
    assert_eq!(dest(&cfg, "otlp_grpc_secure").auth_mode, "basic");
    assert_eq!(
        dest(&cfg, "otlp_http_logs").endpoint,
        "https://otlp.example.com"
    );
    assert_eq!(dest(&cfg, "kafka_raw").format, "text");
    assert_eq!(dest(&cfg, "kafka_raw").sasl_mechanism, "SCRAM-SHA-256");
    assert_eq!(dest(&cfg, "kafka_plain").username, "puser");
    assert_eq!(dest(&cfg, "kafka_plain").password_env, "PPASS");
    assert_eq!(dest(&cfg, "syslog_out").kind, DestinationKind::Syslog);
    assert_eq!(dest(&cfg, "syslog_out").syslog_protocol, "udp");
    assert_eq!(dest(&cfg, "awss3_text").format, "text");
    assert_eq!(
        dest(&cfg, "awss3_text").storage_endpoint,
        "http://minio:9000"
    );
    assert_eq!(dest(&cfg, "awscloudwatchlogs_raw").format, "text");
    assert!(dest(&cfg, "awscloudwatchlogs_raw").names.is_empty());

    for expected in [
        "OTel exporter 'otlp_grpc/secure' does not check certificates",
        "OTel exporter 'otlp_grpc/secure': not taken over: unknown_exp_opt",
        "OTel exporter 'otlp_http/logs' signs in with 'oauth2client/custom', which needs a look",
        "OTel exporter 'clickhouse/native' uses the native port of ClickHouse",
        "OTel 'logging' exporter omitted",
        "OTel 'nop' exporter omitted",
    ] {
        assert!(
            warnings.iter().any(|w| w.contains(expected)),
            "{expected}\n{warnings:?}"
        );
    }
    assert!(
        !warnings
            .iter()
            .any(|w| w.contains("kafka/raw") && w.contains("writes")),
        "{warnings:?}"
    );
    assert!(
        !warnings
            .iter()
            .any(|w| w.contains("awss3/text") && w.contains("OTLP")),
        "{warnings:?}"
    );
}

#[test]
fn connectors_unused_plugins_and_missing_pipeline_refs_migrate() {
    let text = r#"
receivers:
  otlp:
    protocols:
      grpc: {}
  splunk_hec:
    endpoint: "0.0.0.0:8088"
  unused_recv: {}

connectors:
  forward/logs: {}
  span_metrics: {}
  routing: {}

exporters:
  loki:
    endpoint: "http://loki:3100"
  otlp/traces:
    endpoint: "tempo:4317"
    tls:
      insecure: true
  prometheus_remote_write:
    endpoint: "http://mimir:9009/api/v1/push"
  unused_exp: {}

service:
  pipelines:
    logs/in:
      receivers: [otlp, ghost_in]
      exporters: [forward/logs]
    logs/out:
      receivers: [forward/logs]
      exporters: [loki, ghost_out]
    logs/routed_in:
      receivers: [splunk_hec]
      exporters: [routing]
    logs/routed_out:
      receivers: [routing]
      exporters: [loki]
    traces:
      receivers: [otlp]
      exporters: [span_metrics, otlp/traces]
    metrics:
      receivers: [span_metrics]
      exporters: [prometheus_remote_write]
"#;

    let report = migrate_config(MigrateSource::Otel, text).unwrap();
    let toml = &report.toml;
    for expected in [
        r#"match_signal = "logs""#,
        r#"targets = ["loki"]"#,
        r#"match_signal = "traces""#,
        r#"name = "otlp_traces""#,
        r#"name = "prometheus_remote_write""#,
    ] {
        assert!(toml.contains(expected), "{expected}\n{toml}");
    }

    let (cfg, warnings) = migrated(MigrateSource::Otel, text);
    assert_eq!(
        names(&sent(&cfg, &[("hallow.source", "otlp")], "via forward")),
        ["loki"]
    );
    assert_eq!(
        names(&sent(
            &cfg,
            &[("hallow.source", "splunk_hec")],
            "via routing"
        )),
        ["loki"]
    );
    for expected in [
        "OTel pipelines name 'ghost_in', which is not under receivers",
        "OTel pipelines name 'ghost_out', which is not under exporters",
        "OTel connector 'span_metrics': Hallow makes metrics of all spans by itself, see [red_metrics]",
        "OTel connector 'routing' has no match in Hallow; everything passes it unchanged",
    ] {
        assert!(
            warnings.iter().any(|w| w.contains(expected)),
            "{expected}\n{warnings:?}"
        );
    }
    assert!(
        !warnings.iter().any(|w| {
            w.contains("forward/logs") || w.contains("unused_recv") || w.contains("unused_exp")
        }),
        "{warnings:?}"
    );
}

#[test]
fn windows_event_log_kafka_empty_and_malformed_statements_cover_edges() {
    let text = r#"
receivers:
  otlp:
    protocols:
      http: {}
  windows_event_log:
    channel: application
  kafka/empty:
    brokers: ["k1:9092"]

processors:
  probabilistic_sampler/bad:
    sampling_percentage: not_a_number
  transform/bad:
    log_statements:
      - 'not_a_call'
      - 'set(attributes["a"], "b"'
      - 'not_a_call where body == "x"'
      - 'set(attributes["a"], "b") where UnknownFn(body)'
      - 'delete_key(body, "k")'
      - 'keep_keys(attributes, not_a_list)'

exporters:
  elasticsearch:
    endpoints: ["http://es:9200"]

service:
  pipelines:
    logs:
      receivers: [otlp, windows_event_log, kafka/empty]
      processors: [probabilistic_sampler/bad, transform/bad]
      exporters: [elasticsearch]
"#;

    let report = migrate_config(MigrateSource::Otel, text).unwrap();
    let toml = &report.toml;
    for expected in [
        "[sources.kafka]\nenabled = false",
        r#"index = "logs-generic.otel-default""#,
    ] {
        assert!(toml.contains(expected), "{expected}\n{toml}");
    }

    let (cfg, warnings) = migrated(MigrateSource::Otel, text);
    assert!(!cfg.sources.kafka.enabled);
    assert_eq!(
        dest(&cfg, "elasticsearch").index,
        "logs-generic.otel-default"
    );
    for expected in [
        "OTel receiver 'windows_event_log' (type='windowseventlog') has no automatic mapping",
        "OTel exporter 'elasticsearch': logs that went to logs-windowseventlogreceiver.otel-default go to logs-generic.otel-default with the others",
        "OTel transform 'transform/bad': the statement 'not_a_call' needs a step by hand",
        r#"OTel transform 'transform/bad': the statement 'set(attributes["a"], "b"' needs a step by hand"#,
        r#"OTel transform 'transform/bad': the statement 'not_a_call where body == "x"' needs a step by hand"#,
        r#"OTel transform 'transform/bad': the statement 'set(attributes["a"], "b") where UnknownFn(body)' needs a step by hand"#,
        r#"OTel transform 'transform/bad': the statement 'delete_key(body, "k")' needs a step by hand"#,
        "OTel transform 'transform/bad': the statement 'keep_keys(attributes, not_a_list)' needs a step by hand",
    ] {
        assert!(
            warnings.iter().any(|w| w.contains(expected)),
            "{expected}\n{warnings:?}"
        );
    }
}

#[test]
fn every_part_of_a_condition_is_moved_and_zero_percent_is_nothing() {
    let text = r#"
receivers:
  otlp: {protocols: {http: {}}}
processors:
  filter/two:
    logs:
      log_record:
        - 'IsMatch(body, "a\\d+") or IsMatch(attributes["path"], "say \"hi\"") and severity_number >= 9'
  probabilistic_sampler/none:
    sampling_percentage: 0
exporters:
  loki: {endpoint: "http://loki:3100"}
service:
  pipelines:
    logs:
      receivers: [otlp]
      processors: [filter/two, probabilistic_sampler/none]
      exporters: [loki]
"#;
    let report = migrate_config(MigrateSource::Otel, text).unwrap();
    for expected in [
        r#"body ~= \"a\\\\d+\""#,
        r#"path ~= \"say \\\"hi\\\"\""#,
        r#"{ type = "drop_event" }"#,
    ] {
        assert!(
            report.toml.contains(expected),
            "{expected}\n{}",
            report.toml
        );
    }
    crate::config::HallowConfig::from_toml_str(&report.toml).unwrap();
}
