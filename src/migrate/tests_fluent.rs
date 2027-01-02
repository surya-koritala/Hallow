#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use super::tests::{dest, migrated, names, sent};
use super::{MigrateSource, fluent_bit, migrate_config, migrate_files};
use crate::config::HallowConfig;
use crate::destinations::DestinationKind;
use std::path::PathBuf;

fn assert_has(text: &str, parts: &[&str]) {
    for part in parts {
        assert!(text.contains(part), "missing: {part}\n{text}");
    }
}

fn assert_warns(warnings: &[String], parts: &[&str]) {
    for part in parts {
        assert!(
            warnings.iter().any(|w| w.contains(part)),
            "missing warning '{part}' in {warnings:?}"
        );
    }
}

#[test]
fn inputs_metrics_and_syslog_output_cover_all_sources() {
    let text = "
# Classic config starting with @SET
@SET JOURNAL_DIR=/var/log/journal
@SET INCOMPLETE

[INPUT]
    Name           tail
    Path           /var/log/svc/*.log
    Key            line
    Read_from_Head On
    Tag            svc.logs
    Inotify_Limit  64

[INPUT]
    Name              systemd
    Path              ${JOURNAL_DIR}
    Lowercase         On
    Strip_Underscores On
    Systemd_Filter    _SYSTEMD_UNIT=nginx.service
    Systemd_Filter    PRIORITY=3
    Tag               journal.in

[INPUT]
    Name   splunk
    Listen 0.0.0.0
    Port   8089
    Tag    hec.in

[INPUT]
    Name   http
    Listen 0.0.0.0
    Port   8090
    Tag    web.in

[INPUT]
    Name prometheus_scrape

[INPUT]
    Name            prometheus_scrape
    Alias           app_prom
    Host            127.0.0.1
    Port            9100
    Metrics_Path    /prom
    Scrape_Interval 15s

[INPUT]
    Name mem
[INPUT]
    Name disk
[INPUT]
    Name netif
[INPUT]
    Name node_exporter_metrics
[INPUT]
    Name dummy

[FILTER]
    Name  multiline
    Match svc.logs

[OUTPUT]
    Name  prometheus_remote_write
    Alias prom_out
    Match *
    Host  prom.internal
    Port  9090
    URI   /api/v1/write
    TLS   On

[OUTPUT]
    Name  syslog
    Alias siem
    Match *
    Host  siem.internal
    Port  6514
    Mode  tcp

[OUTPUT]
    Name  null
    Match *
";
    let report = migrate_config(MigrateSource::FluentBit, text).unwrap();
    let (cfg, warnings) = migrated(MigrateSource::FluentBit, text);
    assert_eq!(report.mapped_sources, 10);
    assert_eq!(report.mapped_destinations, 2);

    assert_has(
        &report.toml,
        &[
            "[sources.files]",
            "multiline = true",
            "[sources.journald]",
            r#"units = ["nginx.service"]"#,
            r#"directory = "/var/log/journal""#,
            r#"addr = "0.0.0.0:8089""#,
            "[sources.prometheus_scrape]",
            "scrape_interval_ms = 15000",
            r#"url = "http://127.0.0.1:80/metrics""#,
            r#"url = "http://127.0.0.1:9100/prom""#,
            r#"job = "app_prom""#,
            "[sources.host_metrics]",
            r#"kind = "prom_remote_write""#,
            r#"endpoint = "https://prom.internal:9090/api/v1/write""#,
            r#"kind = "syslog""#,
            r#"endpoint = "siem.internal:6514""#,
            r#"syslog_protocol = "tcp""#,
        ],
    );
    assert!(
        !report.toml.contains("start_at_beginning = false"),
        "{}",
        report.toml
    );
    assert_eq!(
        dest(&cfg, "prom_out").kind,
        DestinationKind::PromRemoteWrite
    );
    assert_eq!(dest(&cfg, "siem").kind, DestinationKind::Syslog);
    assert_eq!(dest(&cfg, "siem").syslog_protocol, "tcp");

    let got = sent(&cfg, &[("hallow.source", "splunk_hec")], "hi");
    assert_eq!(names(&got), ["prom_out", "siem"]);

    assert_warns(
        &warnings,
        &[
            "not taken over: Inotify_Limit",
            "senders must use the path /ingest/NAME",
            "Name='dummy' has no automatic mapping",
            "'null' omitted",
            "the text of its logs is called line or message or log",
        ],
    );
}

#[test]
fn parsers_and_time_formats_cover_every_parser_branch() {
    let text = r"
[PARSER]
    Name     kv_in
    Format   logfmt
    Time_Key ts

[PARSER]
    Name        keep_ts
    Format      regex
    Regex       /^(?<user>\w+) (?<level>\w+) (?<message>.*)$/
    Time_Key    at
    Time_Format %Y-%m-%dT%H:%M:%S.%L%z
    Time_Keep   On

[PARSER]
    Name        bad_strftime
    Format      json
    Time_Key    at
    Time_Format %!

[PARSER]
    Name        unknown_time
    Format      json
    Time_Key    at
    Time_Format %H:%M

[INPUT]
    Name   tail
    Path   /var/log/cri/*.log
    Parser cri
    Tag    app.cri

[INPUT]
    Name   tail
    Path   /var/log/crio/*.log
    Parser cri-o, containerd
    Tag    app.crio

[INPUT]
    Name   tail
    Path   /var/log/rawsys/*.log
    Parser syslog-rfc5424
    Tag    app.sys

[INPUT]
    Name   tail
    Path   /var/log/kv/*.log
    Parser kv_in
    Tag    app.kv

[INPUT]
    Name   tail
    Path   /var/log/re/*.log
    Parser keep_ts
    Tag    app.re

[INPUT]
    Name   syslog
    Port   5141
    Parser json
    Tag    app.sysjson

[INPUT]
    Name tail
    Path /var/log/filt/*.log
    Tag  app.filt

[FILTER]
    Name         parser
    Match        app.filt
    Key_Name     log
    Parser       bad_strftime
    Parser       unknown_time
    Parser       no_such_parser
    Preserve_Key On

[FILTER]
    Name         parser
    Match        app.filt
    Key_Name     extra
    Parser       logfmt
    Parser       syslog-rfc3164
    Reserve_Data On
    Preserve_Key On

[FILTER]
    Name         parser
    Match        app.filt
    Key_Name     payload
    Parser       json
    Reserve_Data Off
    Preserve_Key Off

[OUTPUT]
    Name  http
    Alias sink
    Match *
    Host  logs.internal
    Port  8080
";
    let report = migrate_config(MigrateSource::FluentBit, text).unwrap();
    let (cfg, warnings) = migrated(MigrateSource::FluentBit, text);

    assert_has(
        &report.toml,
        &[
            r#"{ type = "parse_syslog" }"#,
            r#"{ type = "parse_kv" }"#,
            r#"{ type = "auto_timestamp", field = "ts" }"#,
            r#"{ type = "drop_fields", fields = ["ts"] }"#,
            r#"pattern = "^(?P<user>\\w+) (?P<level>\\w+) (?P<message>.*)$""#,
            r#"{ type = "rename", from = "message", to = "body" }"#,
            r#"{ type = "copy_field", from = "level", to = "severity" }"#,
            r#"{ type = "auto_timestamp", field = "at" }"#,
            r#"{ type = "parse_json", as_log = true, text = "message", keep_text = false }"#,
            r#"{ type = "parse_json" }"#,
            r#"{ type = "parse_kv", source = "extra" }"#,
            r#"{ type = "parse_syslog", source = "extra" }"#,
            r#"{ type = "parse_json", source = "payload" }"#,
            r#"{ type = "drop_fields", fields = ["payload"] }"#,
        ],
    );
    assert!(
        !report
            .toml
            .contains(r#"{ type = "drop_fields", fields = ["at"] }"#),
        "{}",
        report.toml
    );

    let got = sent(
        &cfg,
        &[
            ("hallow.source", "files"),
            ("log.file.path", "/var/log/re/a.log"),
        ],
        "alice warn disk full",
    );
    assert_eq!(names(&got), ["sink"]);
    assert!(got[0].contains(r#""user":"alice""#), "{got:?}");
    assert!(got[0].contains(r#""level":"warn""#), "{got:?}");
    assert!(got[0].ends_with(" disk full"), "{got:?}");

    assert_warns(
        &warnings,
        &[
            "Hallow does not read times like '%!'",
            "Hallow does not read times like '%H:%M'",
            "parser 'no_such_parser' needs a step by hand",
        ],
    );
}

#[test]
fn filters_cover_grep_or_modify_conditions_content_modifier_nest_and_k8s() {
    let text = "
[INPUT]
    Name tail
    Path /var/log/app/*.log
    Tag  app.*

[INPUT]
    Name forward
    Tag  cm

[INPUT]
    Name tail
    Path /var/log/narrow/*.log
    Tag  narrow

[FILTER]
    Name  grep
    Match cm
    Regex message ^ERR

[FILTER]
    Name        kubernetes
    Match       app.*
    Merge_Log   On
    Labels      Off
    Kube_URL    https://kubernetes.default.svc:443
    Annotations Off

[FILTER]
    Name          kubernetes
    Match         app.*
    Merge_Log     On
    Merge_Log_Key parsed
    Keep_Log      Off
    Labels        Off

[FILTER]
    Name       grep
    Match      app.*
    Logical_Op or
    Regex      level error
    Regex      level fatal
    Exclude    message health
    Exclude    message metrics

[FILTER]
    Name            modify
    Match           app.*
    Condition       Key_does_not_exist skip
    Condition       Key_value_does_not_equal env staging
    Condition       Key_value_matches unit ^api
    Condition       Key_value_does_not_match route ^/internal
    Hard_rename     old_id req_id
    Hard_copy       req_id trace_ref
    Rename          log orig_text
    Remove_wildcard tmp_

[FILTER]
    Name      modify
    Alias     cond_empty
    Match     app.*
    Condition Key_exists env

[FILTER]
    Name      modify
    Alias     cond_short
    Match     app.*
    Condition OnlyOneWord
    Set       fallback yes

[FILTER]
    Name    content_modifier
    Alias   cm_insert
    Match   cm
    Context attributes
    Action  insert
    Key     region
    Value   eu

[FILTER]
    Name    content_modifier
    Alias   cm_upsert
    Match   cm
    Context body
    Action  upsert
    Key     stage
    Value   prod

[FILTER]
    Name   content_modifier
    Alias  cm_rename
    Match  cm
    Action rename
    Key    src
    Value  source_name

[FILTER]
    Name   content_modifier
    Alias  cm_delete
    Match  cm
    Action delete
    Key    secret

[FILTER]
    Name    content_modifier
    Alias   cm_ctx
    Match   cm
    Context otel_resource_attributes
    Action  upsert
    Key     res_k
    Value   v

[FILTER]
    Name   content_modifier
    Alias  cm_unknown
    Match  cm
    Action hash
    Key    email

[FILTER]
    Name       nest
    Alias      nest_wrap
    Match      cm
    Operation  nest
    Nest_under wrapped

[FILTER]
    Name         nest
    Alias        nest_miss
    Match        cm
    Operation    lift
    Nested_under nonexistent

[FILTER]
    Name          record_modifier
    Match         narrow
    Record        tier gold
    Remove        log
    Allowlist_key env
    Whitelist_key service

[OUTPUT]
    Name  http
    Alias out
    Match *
    Host  collector.internal
    Port  8080
";
    let report = migrate_config(MigrateSource::FluentBit, text).unwrap();
    let (cfg, warnings) = migrated(MigrateSource::FluentBit, text);

    assert_has(
        &report.toml,
        &[
            r#"filter = "hallow.source == \"fluent\" && body ~= \"^ERR\"""#,
            r#"{ type = "parse_json" }"#,
            r#"{ type = "parse_json", into = "parsed" }"#,
            r#"{ type = "filter", expr = "(level ~= \"error\" || level ~= \"fatal\")", drop_on_false = true }"#,
            r#"{ type = "filter", expr = "!((message ~= \"health\" || message ~= \"metrics\"))", drop_on_false = true }"#,
            r#"expr = "!exists(skip) && exists(env) && env != \"staging\" && unit ~= \"^api\" && exists(route) && !(route ~= \"^/internal\")""#,
            r#"{ type = "rename", from = "old_id", to = "req_id" }"#,
            r#"{ type = "copy_field", from = "req_id", to = "trace_ref" }"#,
            r#"{ type = "copy_field", from = "body", to = "orig_text" }"#,
            r#"{ type = "drop_fields", fields = ["tmp_*"] }"#,
            r#"{ type = "when", expr = "!exists(region)", steps = [{ type = "set", field = "region", value = "eu" }] }"#,
            r#"{ type = "set", field = "stage", value = "prod" }"#,
            r#"{ type = "rename", from = "src", to = "source_name" }"#,
            r#"{ type = "drop_fields", fields = ["secret"] }"#,
            r#"{ type = "set", field = "tier", value = "gold" }"#,
            r#"{ type = "keep_fields", fields = ["env", "service"] }"#,
        ],
    );

    let app_log = sent(
        &cfg,
        &[
            ("hallow.source", "files"),
            ("log.file.path", "/var/log/app/a.log"),
            ("env", "prod"),
            ("unit", "api-1"),
            ("route", "/buy"),
            ("old_id", "42"),
            ("tmp_x", "9"),
        ],
        r#"{"level":"error","message":"boom"}"#,
    );
    assert_eq!(names(&app_log), ["out"]);
    assert_has(
        &app_log[0],
        &[
            r#""req_id":"42""#,
            r#""trace_ref":"42""#,
            r#""fallback":"yes""#,
            r#""orig_text":"#,
        ],
    );
    assert!(!app_log[0].contains("old_id"), "{app_log:?}");
    assert!(!app_log[0].contains("tmp_x"), "{app_log:?}");

    let internal_route = sent(
        &cfg,
        &[
            ("hallow.source", "files"),
            ("log.file.path", "/var/log/app/a.log"),
            ("env", "prod"),
            ("unit", "api-1"),
            ("route", "/internal/status"),
            ("old_id", "42"),
        ],
        r#"{"level":"fatal","message":"boom"}"#,
    );
    assert_eq!(names(&internal_route), ["out"]);
    assert!(
        internal_route[0].contains(r#""old_id":"42""#),
        "{internal_route:?}"
    );
    assert!(!internal_route[0].contains("req_id"), "{internal_route:?}");

    assert!(
        sent(
            &cfg,
            &[
                ("hallow.source", "files"),
                ("log.file.path", "/var/log/app/a.log"),
            ],
            r#"{"level":"error","message":"metrics"}"#,
        )
        .is_empty()
    );

    let cm_got = sent(
        &cfg,
        &[
            ("hallow.source", "fluent"),
            ("src", "web"),
            ("secret", "hidden"),
        ],
        "ERR boom",
    );
    assert_eq!(names(&cm_got), ["out"]);
    assert_has(
        &cm_got[0],
        &[
            r#""region":"eu""#,
            r#""stage":"prod""#,
            r#""source_name":"web""#,
            r#""res_k":"v""#,
        ],
    );
    assert!(!cm_got[0].contains("secret"), "{cm_got:?}");
    assert!(sent(&cfg, &[("hallow.source", "fluent")], "ok").is_empty());

    let kept = sent(
        &cfg,
        &[
            ("hallow.source", "files"),
            ("log.file.path", "/var/log/narrow/a.log"),
            ("env", "prod"),
            ("service", "pay"),
            ("extra", "drop"),
        ],
        "x",
    );
    assert_eq!(names(&kept), ["out"]);
    assert_has(&kept[0], &[r#""env":"prod""#, r#""service":"pay""#]);
    assert!(!kept[0].contains("extra"), "{kept:?}");

    assert_warns(
        &warnings,
        &[
            "modify 'cond_short' has a condition that needs a translation by hand",
            "content_modifier 'cm_ctx': 'res_k' is no field of a log there",
            "content_modifier 'cm_unknown': hash of 'email' needs a step by hand",
            "nest 'nest_wrap': the fields stay where they are",
            "nest 'nest_miss': the fields stay where they are",
        ],
    );
}

#[test]
fn tag_routing_covers_match_regex_path_wildcards_and_rewrite_tag_loops() {
    let text = r"
[INPUT]
    Name tail
    Path /var/log/app/*.log
    Tag  files.*

[INPUT]
    Name forward
    Tag  svc.api

[INPUT]
    Name syslog
    Tag  spin.a

[FILTER]
    Name  modify
    Match files.var.log.app.api.*
    Set   api_path yes

[FILTER]
    Name        modify
    Match_Regex ^svc\.(api|web)$
    Set         matched_re yes

[FILTER]
    Name        modify
    Match_Regex [invalid
    Set         never yes

[FILTER]
    Name  rewrite_tag
    Alias rt_edges
    Match svc.api
    Rule  $kind ^copy$ copied.tag true
    Rule  $a only_two
    Rule  $level ^warn$ dyn.$TAG false
    Rule  $level [unclosed bad.tag false

[FILTER]
    Name  rewrite_tag
    Match spin.a
    Rule  $loop ^1$ spin.b true

[FILTER]
    Name  rewrite_tag
    Match spin.b
    Rule  $loop ^1$ spin.a false

[OUTPUT]
    Name  http
    Alias api_out
    Match files.var.log.app.api.*, *.audit.log
    Host  api.internal

[OUTPUT]
    Name  loki
    Alias all_files
    Match files.*
    Host  loki.internal

[OUTPUT]
    Name        http
    Alias       copied_out
    Match_Regex ^copied\.
    Host        copied.internal

[OUTPUT]
    Name  http
    Alias svc_out
    Match svc.api, spin.a
    Host  svc.internal
";
    let report = migrate_config(MigrateSource::FluentBit, text).unwrap();
    let (cfg, warnings) = migrated(MigrateSource::FluentBit, text);

    assert_has(
        &report.toml,
        &[
            "var[/.]log[/.]app[/.]api[/.].*",
            ".*[/.]audit[/.]log",
            r#"{ type = "set", field = "api_path", value = "yes" }"#,
            r#"{ type = "set", field = "matched_re", value = "yes" }"#,
            r#"kind ~= \"^copy$\""#,
        ],
    );
    assert!(!report.toml.contains("never"), "{}", report.toml);

    let file = |path: &str| {
        sent(
            &cfg,
            &[("hallow.source", "files"), ("log.file.path", path)],
            "msg",
        )
    };
    let api_file = file("/var/log/app/api.1.log");
    assert_eq!(names(&api_file), ["all_files", "api_out"]);
    for line in &api_file {
        assert!(line.contains(r#""api_path":"yes""#), "{api_file:?}");
    }
    let audit_file = file("/var/log/app/x.audit.log");
    assert_eq!(names(&audit_file), ["all_files", "api_out"]);
    for line in &audit_file {
        assert!(!line.contains("api_path"), "{audit_file:?}");
    }
    let plain_file = file("/var/log/app/plain.log");
    assert_eq!(names(&plain_file), ["all_files"]);

    let copied = sent(&cfg, &[("hallow.source", "fluent"), ("kind", "copy")], "hi");
    assert_eq!(names(&copied), ["copied_out", "svc_out"]);
    for line in &copied {
        assert!(line.contains(r#""matched_re":"yes""#), "{copied:?}");
    }
    let kept_only = sent(
        &cfg,
        &[("hallow.source", "fluent"), ("kind", "other")],
        "hi",
    );
    assert_eq!(names(&kept_only), ["svc_out"]);
    assert!(
        kept_only[0].contains(r#""matched_re":"yes""#),
        "{kept_only:?}"
    );

    let looped = sent(&cfg, &[("hallow.source", "syslog"), ("loop", "0")], "hi");
    assert_eq!(names(&looped), ["svc_out"]);

    assert_warns(
        &warnings,
        &[
            "rewrite_tag 'rt_edges': the rule '$level ^warn$ dyn.$TAG false' needs a rule by hand",
            "rewrite_tag 'rt_edges': the rule '$level [unclosed bad.tag false' needs a rule by hand",
        ],
    );
}

#[test]
fn outputs_cover_aws_auth_kafka_sasl_firehose_cloudwatch_tls_headers_and_time_formats() {
    let text = "
[INPUT]
    Name tail
    Path /var/log/pods/*/*/*.log
    Tag  kube.*

[FILTER]
    Name   kubernetes
    Match  kube.*
    Labels Off

[OUTPUT]
    Name                      opensearch
    Alias                     os_sigv4
    Match                     kube.*
    Host                      os.us-west-2.es.amazonaws.com
    Port                      443
    TLS                       On
    Logstash_Format           On
    Logstash_Prefix_Key       $kubernetes['namespace_name']
    Logstash_Prefix_Separator _
    Logstash_DateFormat       %Y.%m
    Time_Key                  Off
    AWS_Auth                  On
    AWS_Region                us-west-2
    tls.ca_file               /etc/ssl/ca.pem
    tls.crt_file              /etc/ssl/client.crt
    tls.key_file              /etc/ssl/client.key

[OUTPUT]
    Name     es
    Alias    es_dollar
    Match    kube.*
    Host     es.internal
    Port     9200
    Index    logs-$-%Y.%m.%d
    Time_Key @ts

[OUTPUT]
    Name        loki
    Alias       loki_kv
    Match       kube.*
    Host        loki.internal
    Port        3100
    tenant_id   acme
    labels      app=$kubernetes['labels']['app']
    label_keys  $kubernetes['pod_name'], $app.env
    line_format key_value

[OUTPUT]
    Name             splunk
    Alias            splunk_text
    Match            kube.*
    Host             splunk.internal
    Port             8088
    TLS              On
    Splunk_Token     ${HEC_TOK}
    Event_Index      prod
    Event_Source_Key $kubernetes['container_name']
    Event_Sourcetype app_json
    Event_Key        log

[OUTPUT]
    Name       datadog
    Alias      dd_full
    Match      kube.*
    Host       http-intake.logs.datadoghq.eu
    Port       443
    TLS        On
    apikey     ${DD_KEY}
    dd_service billing
    dd_source  rust
    dd_tags    env:prod,team:core

[OUTPUT]
    Name                      kafka
    Alias                     kafka_sasl
    Match                     kube.*
    Brokers                   k1:9093,k2:9093
    Topics                    primary-logs, backup-logs
    compression               zstd
    timestamp_format          epoch_ms
    rdkafka.security.protocol SASL_SSL
    rdkafka.sasl.mechanisms   SCRAM-SHA-256
    rdkafka.sasl.username     writer
    rdkafka.sasl.password     ${KAFKA_PASS}

[OUTPUT]
    Name             http
    Alias            hook_sql
    Match            kube.*
    Host             hook.internal
    Port             8080
    URI              v1/events
    json_date_format java_sql_timestamp
    bearer_token     ${HOOK_TOKEN}
    Header           X-Tenant alpha
    Header           X-Env prod

[OUTPUT]
    Name          s3
    Alias         s3_minio
    Match         kube.*
    bucket        app-archive
    region        us-east-1
    endpoint      http://minio.internal:9000
    s3_key_format /archive/$kubernetes['namespace_name']/%Y/%m/%d/events.json.gz

[OUTPUT]
    Name            kinesis_firehose
    Alias           fh_out
    Match           kube.*
    delivery_stream logs-fh
    region          us-east-1
    endpoint        https://firehose.us-east-1.amazonaws.com
    time_key        @timestamp

[OUTPUT]
    Name                cloudwatch
    Alias               cw_out
    Match               kube.*
    region              eu-central-1
    endpoint            https://logs.eu-central-1.amazonaws.com
    log_group_template  /aws/$kubernetes['namespace_name']
    log_stream_template $kubernetes['pod_name']
    log_stream_prefix   ignored-
    auto_create_group   true
    log_format          json
";
    let report = migrate_config(MigrateSource::FluentBit, text).unwrap();
    let (cfg, warnings) = migrated(MigrateSource::FluentBit, text);
    assert_eq!(report.mapped_destinations, 10);

    assert_has(
        &report.toml,
        &[
            r#"index = "${k8s.namespace.name}_${time:%Y.%m}""#,
            r#"auth_mode = "aws_sigv4""#,
            r#"region = "us-west-2""#,
            r#"tls = { ca_path = "/etc/ssl/ca.pem", cert_path = "/etc/ssl/client.crt", key_path = "/etc/ssl/client.key" }"#,
            r#"index = "logs-$-${time:%Y.%m.%d}""#,
            r#"names = { time = "@ts","#,
            r#"extra_headers = { "X-Scope-OrgID" = "acme" }"#,
            r#"labels = { app = "${kubernetes.labels.app}", kubernetes_pod_name = "${k8s.pod.name}", app_env = "${app.env}" }"#,
            r#"index = "prod""#,
            r#"source = "${k8s.container.name}""#,
            r#"sourcetype = "app_json""#,
            r#"format = "text""#,
            r#"attributes_field = """#,
            r#"endpoint = "https://http-intake.logs.datadoghq.eu:443""#,
            r#"{ type = "set", field = "dd.tags", value = "env:prod,team:core" }"#,
            r#"topic = "primary-logs""#,
            "tls_enabled = true",
            r#"sasl_mechanism = "SCRAM-SHA-256""#,
            r#"username = "writer""#,
            r#"password_env = "KAFKA_PASS""#,
            r#"time_format = "milliseconds""#,
            r#"endpoint = "http://hook.internal:8080/v1/events""#,
            r#"token_env = "HOOK_TOKEN""#,
            r#"extra_headers = { "X-Tenant" = "alpha", "X-Env" = "prod" }"#,
            r#"endpoint = "s3://app-archive/archive/${k8s.namespace.name}/${time:%Y}/${time:%m}/${time:%d}""#,
            r#"storage_endpoint = "http://minio.internal:9000""#,
            r#"kind = "firehose""#,
            r#"topic = "logs-fh""#,
            r#"kind = "cloudwatch_logs""#,
            r#"index = "/aws/${k8s.namespace.name}""#,
            r#"topic = "${k8s.pod.name}""#,
        ],
    );

    assert_eq!(dest(&cfg, "os_sigv4").auth_mode, "aws_sigv4");
    assert_eq!(dest(&cfg, "os_sigv4").tls.ca_path, "/etc/ssl/ca.pem");
    assert_eq!(dest(&cfg, "kafka_sasl").sasl_mechanism, "SCRAM-SHA-256");
    assert_eq!(dest(&cfg, "fh_out").kind, DestinationKind::Firehose);
    assert_eq!(dest(&cfg, "cw_out").kind, DestinationKind::CloudwatchLogs);

    assert_warns(
        &warnings,
        &[
            "'loki_kv' writes lines like key=value",
            "'kafka_sasl' has 2 topics; Hallow writes to 'primary-logs'",
            "'hook_sql': 'date' is like 2026-12-01 08:00:00",
        ],
    );
    assert!(
        !warnings.iter().any(|w| w.contains("cw_out")),
        "{warnings:?}"
    );
}

#[test]
fn yaml_config_processors_parsers_mixed_files_and_errors() {
    let yaml = r#"
includes:
  - missing_extra.yaml
parsers:
  - name: yaml_re
    format: regex
    regex: '^(?<user>\w+) (?<message>.*)$'
pipeline:
  inputs:
    - name: tail
      path: /var/log/yaml/*.log
      tag: y.logs
      parser: yaml_re
      processors:
        logs:
          - name: content_modifier
            action: upsert
            key: from_in
            value: "yes"
  filters:
    - name: modify
      match: y.logs
      condition:
        - Key_exists from_in
      set:
        env: prod
  outputs:
    - name: http
      alias: yaml_out
      match: y.logs
      host: yaml.internal
      port: 8080
      processors:
        logs:
          - name: content_modifier
            action: upsert
            key: from_out
            value: "yes"
"#;
    let report = migrate_config(MigrateSource::FluentBit, yaml).unwrap();
    let (cfg, warnings) = migrated(MigrateSource::FluentBit, yaml);
    assert_has(
        &report.toml,
        &[
            r#"pattern = "^(?P<user>\\w+) (?P<message>.*)$""#,
            r#"{ type = "set", field = "from_in", value = "yes" }"#,
            r#"{ type = "when", expr = "exists(from_in)", steps = [{ type = "set", field = "env", value = "prod" }] }"#,
            r#"{ type = "set", field = "from_out", value = "yes" }"#,
        ],
    );
    assert_warns(&warnings, &["'missing_extra.yaml' was not read"]);

    let got = sent(
        &cfg,
        &[
            ("hallow.source", "files"),
            ("log.file.path", "/var/log/yaml/a.log"),
        ],
        "alice hello",
    );
    assert_eq!(names(&got), ["yaml_out"]);
    assert_has(
        &got[0],
        &[
            r#""user":"alice""#,
            r#""from_in":"yes""#,
            r#""env":"prod""#,
            r#""from_out":"yes""#,
        ],
    );
    assert!(got[0].ends_with(" hello"), "{got:?}");

    let mixed = [
        (
            PathBuf::from("main.conf"),
            "[INPUT]\n  Name tail\n  Path /var/log/mix.log\n  Parser yaml_json\n\
             [OUTPUT]\n  Name http\n  Match *\n  Host mix.internal\n"
                .to_owned(),
        ),
        (
            PathBuf::from("parsers.yaml"),
            "parsers:\n  - name: yaml_json\n    format: json\n    time_key: ts\n".to_owned(),
        ),
    ];
    let mixed_report = migrate_files(MigrateSource::FluentBit, &mixed).unwrap();
    HallowConfig::from_toml_str(&mixed_report.toml).unwrap();
    assert_has(
        &mixed_report.toml,
        &[
            r#"{ type = "parse_json", as_log = true, text = "message", keep_text = false }"#,
            r#"{ type = "auto_timestamp", field = "ts" }"#,
            r#"{ type = "drop_fields", fields = ["ts"] }"#,
        ],
    );

    let err = migrate_config(MigrateSource::FluentBit, "service:\n  flush: 1\n").unwrap_err();
    assert!(err.contains("no 'pipeline' as in its YAML"), "{err}");

    let broken = vec![(
        PathBuf::from("broken.yaml"),
        "pipeline: [unclosed".to_owned(),
    )];
    let kept = fluent_bit::with_named_files(broken);
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].1, "pipeline: [unclosed");
}

#[test]
fn output_defaults_unmatched_route_and_misc_options() {
    let text = "
[INPUT]
    Name forward
    Tag  live

[OUTPUT]
    Name            es
    Alias           es_default_ls
    Match           live
    Host            es.internal
    Logstash_Format On

[OUTPUT]
    Name          s3
    Alias         s3_root
    Match         live
    bucket        root-bucket
    s3_key_format /$TAG/$UUID.gz
    json_date_key false

[OUTPUT]
    Name             http
    Alias            hook_epoch
    Match            live
    Host             hook.internal
    json_date_format epoch

[OUTPUT]
    Name             http
    Alias            hook_iso
    Match            live
    Host             hook.internal
    json_date_format iso8601

[OUTPUT]
    Name        opentelemetry
    Alias       otel_uris
    Match       live
    Host        otel.internal
    logs_uri    /v1/logs
    metrics_uri /v1/metrics
    traces_uri  /v1/traces

[OUTPUT]
    Name  http
    Alias orphan
    Match unmatched.*
    Host  orphan.internal
";
    let report = migrate_config(MigrateSource::FluentBit, text).unwrap();
    let (cfg, warnings) = migrated(MigrateSource::FluentBit, text);

    assert_has(
        &report.toml,
        &[
            r#"index = "logstash-${time:%Y.%m.%d}""#,
            r#"endpoint = "s3://root-bucket""#,
            r#"names = { time = "","#,
            r#"time_format = "seconds""#,
        ],
    );
    assert_eq!(dest(&cfg, "s3_root").endpoint, "s3://root-bucket");
    assert_eq!(dest(&cfg, "hook_iso").time_format, "");

    assert_warns(
        &warnings,
        &[
            "'s3_root': Hallow has no tags, so the folder with $TAG is left out",
            "nothing goes to 'orphan'",
        ],
    );
    assert!(
        !warnings.iter().any(|w| w.contains("otel_uris")),
        "{warnings:?}"
    );
}

#[test]
fn a_field_that_is_there_is_only_replaced_by_the_hard_rules() {
    let text = "
[INPUT]
    Name  forward

[FILTER]
    Name        modify
    Match       *
    Rename      a b
    Hard_rename c d
    Copy        e f
    Hard_copy   g h

[OUTPUT]
    Name  http
    Match *
    Host  collector.internal
";
    let report = migrate_config(MigrateSource::FluentBit, text).unwrap();
    assert_has(
        &report.toml,
        &[
            r#"{ type = "when", expr = "!exists(b)", steps = [{ type = "rename", from = "a", to = "b" }] }"#,
            r#"{ type = "when", expr = "!exists(f)", steps = [{ type = "copy_field", from = "e", to = "f" }] }"#,
        ],
    );
    for (rule, field) in [("rename", "d"), ("copy_field", "h")] {
        assert!(
            report.toml.contains(&format!(r#"to = "{field}" }}"#)),
            "{rule}"
        );
        assert!(
            !report.toml.contains(&format!("!exists({field})")),
            "{rule}"
        );
    }
}

#[test]
fn buffers_annotations_and_other_sections_are_not_forgotten() {
    let text = "
[SERVICE]
    Flush 1
    Log_Level info
    storage.path /var/log/flb
    Custom_Thing 5

[MULTILINE_PARSER]
    Name java
    Type regex

[INPUT]
    Name tail
    Path /var/log/containers/*.log
    Tag kube.*
    storage.type filesystem
    multiline.parser java

[FILTER]
    Name kubernetes
    Match kube.*
    K8S-Logging.Exclude On
    Labels Off

[FILTER]
    Name grep
    Alias both
    Match *
    Logical_Op and
    Exclude a ^1$
    Exclude b ^2$

[FILTER]
    Name modify
    Match_Regex ^kube\\.var\\.log\\.containers\\.web-.*
    Set team web

[FILTER]
    Name modify
    Alias odd
    Match_Regex kube.(a|b)
    Set odd yes

[OUTPUT]
    Name es
    Match *
    Host search
    AWS_Auth On
    AWS_Region eu-west-1
    AWS_Role_ARN arn:aws:iam::1:role/r
    storage.total_limit_size 5G
    Replace_Dots On

[OUTPUT]
    Name http
    Match *
    Host hook
    Header Authorization Bearer abc
    Retry_Limit no_retries
";
    let (cfg, warnings) = migrated(MigrateSource::FluentBit, text);
    let es = dest(&cfg, "es_0");
    assert_eq!(es.kind, DestinationKind::Opensearch);
    assert_eq!(es.aws_role_arn, "arn:aws:iam::1:role/r");
    assert!(es.settings_in_vain().is_empty());
    assert_eq!(
        (&*es.wal_mode, es.wal_max_bytes.as_u64()),
        ("on_backpressure", 5 << 30)
    );
    assert_eq!(dest(&cfg, "http_1").token, "abc");

    let got = |path: &str, fields: &[(&str, &str)]| {
        let file = [("hallow.source", "files"), ("log.file.path", path)];
        sent(&cfg, &[&file, fields].concat(), "x")
    };
    let web = got("/var/log/containers/web-1.log", &[]);
    assert_eq!(web.len(), 2);
    assert!(
        web.iter().all(|log| log.contains(r#""team":"web""#)),
        "{web:?}"
    );
    let db = got("/var/log/containers/db-1.log", &[("a", "1")]);
    assert_eq!(db.len(), 2);
    assert!(
        !db.iter()
            .any(|log| log.contains("team") || log.contains("odd")),
        "{db:?}"
    );
    // (only what fits both is left out)
    assert!(got("/var/log/containers/db-1.log", &[("a", "1"), ("b", "2")]).is_empty());
    assert_warns(
        &warnings,
        &[
            "[SERVICE]: not taken over: Custom_Thing",
            "[MULTILINE_PARSER] 'java'",
            "does not read the annotation fluentbit.io/exclude",
            "[FILTER] 'odd': the files that Match_Regex 'kube.(a|b)' means need a rule by hand; until then it takes none of them",
            "'es_0': not taken over: Replace_Dots",
            "'http_1' sends each log once",
        ],
    );
}

#[test]
fn variables_of_yaml_are_put_in_their_places() {
    let text = "
env: {HOST_OF_ES: search, PORT_OF_ES: 9201}
service: {flush: 1}
pipeline:
  inputs: [{name: forward, tag: a}]
  outputs: [{name: es, match: '*', host: '${HOST_OF_ES}', port: '${PORT_OF_ES}', logstash_prefix: 'p-${HOST_OF_ES}', logstash_format: on}]
";
    let (cfg, _) = migrated(MigrateSource::FluentBit, text);
    let es = dest(&cfg, "es_0");
    assert_eq!(es.endpoint, "http://search:9201");
    assert!(es.index.starts_with("p-search-"), "{}", es.index);
}

#[test]
fn a_key_option_names_a_field() {
    let text = "
[INPUT]
    Name forward
    Tag  live

[OUTPUT]
    Name                es
    Match               live
    Host                es.internal
    Logstash_Format     On
    Logstash_Prefix_Key app_name

[OUTPUT]
    Name                 splunk
    Match                live
    Host                 splunk.internal
    Event_Index_Key      target-idx
    Event_Sourcetype_Key $log_type
    Event_Source         fixed
";
    let report = migrate_config(MigrateSource::FluentBit, text).unwrap();
    assert_has(
        &report.toml,
        &[
            "${app_name}-${time:%Y.%m.%d}",
            "index = \"${target-idx}\"",
            "sourcetype = \"${log_type}\"",
            "source = \"fixed\"",
        ],
    );
}
