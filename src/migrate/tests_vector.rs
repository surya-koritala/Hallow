#![allow(clippy::unwrap_used, clippy::panic, clippy::too_many_lines)]

use super::*;

/// The settings that come out, which Hallow has to accept, and the warnings as one text.
fn moved(text: &str) -> (String, String) {
    let report = migrate_config(MigrateSource::Vector, text).unwrap();
    if let Err(err) = HallowConfig::from_toml_str(&report.toml) {
        panic!("{err}\n{}", report.toml);
    }
    (report.toml, report.warnings.join("\n"))
}

fn has_all(text: &str, parts: &[&str]) {
    for part in parts {
        assert!(text.contains(part), "no {part} in\n{text}");
    }
}

const SOURCE: &str = "[sources.in]\ntype = \"syslog\"\n";

#[test]
fn every_source_has_its_place() {
    let (toml, warnings) = moved(
        r#"
[sources.udp]
type = "syslog"
[sources.udp_two]
type = "syslog"
address = "0.0.0.0:5999"
[sources.lines]
type = "socket"
mode = "tcp"
address = "0.0.0.0:6000"
[sources.local]
type = "socket"
mode = "unix_datagram"
path = "/run/logs.sock"
[sources.web]
type = "http_server"
address = "0.0.0.0:8080"
[sources.dd]
type = "datadog_agent"
address = "0.0.0.0:8081"
api_key = "${DD_KEY}"
multiple_outputs = true
[sources.dd_all]
type = "datadog_agent"
address = "0.0.0.0:8080"
[sources.prom_in]
type = "prometheus_remote_write"
address = "0.0.0.0:8080"
[sources.pods]
type = "kubernetes_logs"
exclude_paths_glob_patterns = ["**/noisy/**"]
[sources.dock]
type = "docker_logs"
[sources.jd]
type = "journald"
include_units = ["ssh"]
exclude_units = ["cron"]
[sources.st]
type = "statsd"
mode = "tcp"
address = "0.0.0.0:8126"
[sources.st_udp]
type = "statsd"
mode = "udp"
[sources.ot]
type = "opentelemetry"
grpc.address = "0.0.0.0:14317"
http.address = "0.0.0.0:14318"
[sources.fl]
type = "fluent"
[sources.ls]
type = "logstash"
[sources.s3]
type = "aws_s3"
region = "us-east-1"
sqs.queue_url = "https://sqs.us-east-1.amazonaws.com/1/q"
[sources.ps]
type = "gcp_pubsub"
project = "p"
subscription = "s"
credentials_path = "/etc/key.json"
[sources.scrape]
type = "prometheus_scrape"
endpoints = ["http://127.0.0.1:9100/metrics"]
scrape_interval_secs = 30
[sources.host]
type = "host_metrics"
[sources.own]
type = "internal_metrics"
[sources.odd]
type = "no_such_source"
[sources.files_json]
type = "file"
include = ["/var/log/a.json"]
read_from = "end"
decoding.codec = "json"
[sinks.all]
type = "http"
inputs = ["udp", "lines", "local", "web", "dd.logs", "dd_all", "pods", "dock", "jd", "ot.logs", "fl", "ls", "s3", "ps", "files_json"]
uri = "http://127.0.0.1:9999/logs"
encoding.codec = "json"
"#,
    );
    has_all(
        &toml,
        &[
            "[sources.syslog]",
            "0.0.0.0:5140",
            "0.0.0.0:6000",
            "[sources.unix_socket]",
            "path = \"/run/logs.sock\"",
            "mode = \"dgram\"",
            "0.0.0.0:8080",
            "DD_KEY",
            "/var/log/pods/*/*/*.log",
            "/var/lib/docker/containers/*/*-json.log",
            "[sources.journald]",
            "units = [\"ssh\"]",
            "exclude_units = [\"cron\"]",
            "0.0.0.0:8126",
            "0.0.0.0:8125",
            "0.0.0.0:14317",
            "0.0.0.0:14318",
            "0.0.0.0:24224",
            "[sources.beats]",
            "0.0.0.0:5044",
            "https://sqs.us-east-1.amazonaws.com/1/q",
            "[sources.pubsub]",
            "projects/p/subscriptions/s",
            "/etc/key.json",
            "http://127.0.0.1:9100/metrics",
            "[sources.host_metrics]",
        ],
    );
    has_all(
        &warnings,
        &[
            "'udp_two': Hallow listens for syslog on one UDP and one TCP address, so 0.0.0.0:5999 is missing",
            "'lines' is a socket for lines",
            "'web': senders must use the path /ingest/NAME",
            "Hallow takes all of this on 0.0.0.0:80",
            "'pods': logs have the names of their pod",
            "'dock': Hallow reads the log files of Docker",
            "'own' (type='internal_metrics') is about Vector itself",
            "'odd' (type='no_such_source') has no automatic mapping",
        ],
    );
}

#[test]
fn queues_as_sources_keep_their_sign_in() {
    let (toml, warnings) = moved(
        r#"
[sources.k]
type = "kafka"
bootstrap_servers = "k:9092"
topics = ["a"]
auto_offset_reset = "earliest"
sasl.enabled = true
sasl.mechanism = "SCRAM-SHA-256"
sasl.username = "u"
sasl.password = "${KAFKA_PASS}"
tls.enabled = true
tls.ca_file = "/etc/ca.pem"
[sources.n]
type = "nats"
url = "nats://n1:4222"
subject = "logs.*.app.>"
[sources.n_two]
type = "nats"
url = "nats://n2:4222"
subject = "x"
[sinks.out]
type = "clickhouse"
inputs = ["k", "n"]
endpoint = "http://127.0.0.1:8123"
table = "logs"
"#,
    );
    has_all(
        &toml,
        &[
            "start_offset = \"earliest\"",
            "sasl_mechanism = \"SCRAM-SHA-256\"",
            "sasl_username = \"u\"",
            "sasl_password_env = \"KAFKA_PASS\"",
            "tls_enabled = true",
            "ca_path = \"/etc/ca.pem\"",
            "logs.*.app.>",
            "n1:4222",
        ],
    );
    has_all(
        &warnings,
        &["one NATS server (n1:4222), so n2:4222 is missing"],
    );

    let (_, warnings) = moved(
        r#"
[sources.k]
type = "kafka"
sasl.username = "u"
sasl.password = "plain"
[sources.n]
type = "nats"
[sources.f]
type = "file"
[sources.hec]
type = "splunk_hec"
token = "plain"
[sinks.out]
type = "clickhouse"
inputs = ["k", "n", "f", "hec"]
"#,
    );
    has_all(
        &warnings,
        &[
            "kafka source 'k' missing bootstrap_servers or topics",
            "kafka source 'k' has a literal password",
            "nats source 'n' missing subject",
            "file source 'f' has empty include list",
            "'hec' has literal Splunk HEC token",
        ],
    );
}

#[test]
fn every_sink_has_its_place() {
    let sinks = r#"
[sinks.os]
type = "opensearch"
inputs = ["in"]
endpoints = ["https://o1:9200", "https://o2:9200"]
mode = "data_stream"
data_stream.dataset = "web"
tls.ca_file = "/etc/ca.pem"
tls.verify_certificate = false
[sinks.loki]
type = "loki"
inputs = ["in"]
endpoint = "http://l:3100"
tenant_id = "t1"
labels.app = "{{ appname }}"
labels."pod_*" = "x"
structured_metadata.a = "b"
remove_label_fields = true
encoding.codec = "text"
[sinks.hec]
type = "splunk_hec_logs"
inputs = ["in"]
endpoint = "https://s:8088"
default_token = "${HEC}"
index = "main"
encoding.codec = "text"
[sinks.dd]
type = "datadog_logs"
inputs = ["in"]
site = "datadoghq.eu"
default_api_key = "${DD}"
[sinks.kaf]
type = "kafka"
inputs = ["in"]
topic = "logs"
encoding.codec = "text"
sasl.enabled = true
sasl.mechanism = "PLAIN"
sasl.username = "u"
sasl.password = "${KP}"
tls.crt_file = "/etc/c.pem"
tls.key_file = "/etc/k.pem"
[sinks.nats]
type = "nats"
inputs = ["in"]
url = "nats://n:4222"
subject = "logs"
encoding.codec = "json"
encoding.except_fields = ["timestamp", ".host"]
[sinks.redis]
type = "redis"
inputs = ["in"]
url = "redis://r:6379"
key = "logs"
data_type = "channel"
encoding.codec = "json"
[sinks.pg]
type = "postgres"
inputs = ["in"]
endpoint = "postgres://p:5432/db"
table = "logs"
[sinks.gcs]
type = "gcp_cloud_storage"
inputs = ["in"]
bucket = "b"
key_prefix = "x/"
encoding.codec = "json"
[sinks.az]
type = "azure_blob"
inputs = ["in"]
container_name = "c"
encoding.codec = "text"
[sinks.sqs]
type = "aws_sqs"
inputs = ["in"]
region = "us-east-1"
queue_url = "https://sqs.us-east-1.amazonaws.com/1/q"
encoding.codec = "json"
[sinks.fire]
type = "aws_kinesis_firehose"
inputs = ["in"]
region = "us-east-1"
stream_name = "f"
encoding.codec = "json"
[sinks.kin]
type = "aws_kinesis_streams"
inputs = ["in"]
region = "us-east-1"
stream_name = "k"
encoding.codec = "json"
[sinks.cw]
type = "aws_cloudwatch_logs"
inputs = ["in"]
region = "us-east-1"
group_name = "g"
stream_name = "s"
encoding.codec = "json"
[sinks.ot]
type = "opentelemetry"
inputs = ["in"]
protocol.type = "http"
protocol.uri = "http://o:4318/v1/logs"
[sinks.sys]
type = "socket"
inputs = ["in"]
address = "10.0.0.1:514"
mode = "udp"
encoding.codec = "text"
[sinks.humio]
type = "humio_logs"
inputs = ["in"]
token = "${HUMIO}"
[sinks.web]
type = "http"
inputs = ["in"]
uri = "http://w/logs"
compression = "gzip"
encoding.codec = "text"
auth.strategy = "bearer"
auth.token = "${WEB}"
request.headers.X-Team = "a"
buffer.type = "disk"
buffer.max_size = 300000000
buffer.when_full = "drop_newest"
[sinks.none]
type = "blackhole"
inputs = ["in"]
[sinks.odd]
type = "no_such_sink"
inputs = ["in"]
"#;
    let (toml, warnings) = moved(&format!("{SOURCE}{sinks}"));
    has_all(
        &toml,
        &[
            "kind = \"elastic_bulk\"",
            "logs-web-default",
            "ca_path = \"/etc/ca.pem\"",
            "kind = \"loki\"",
            "X-Scope-OrgID",
            "kind = \"splunk_hec\"",
            "index = \"main\"",
            "https://http-intake.logs.datadoghq.eu",
            "kind = \"kafka\"",
            "sasl_mechanism = \"PLAIN\"",
            "cert_path = \"/etc/c.pem\"",
            "kind = \"nats\"",
            "redis_type = \"channel\"",
            "postgres://p:5432/db",
            "gs://b/x",
            "az://c/",
            "kind = \"sqs\"",
            "kind = \"firehose\"",
            "kind = \"kinesis\"",
            "kind = \"cloudwatch_logs\"",
            "http://o:4318",
            "kind = \"syslog\"",
            "kind = \"logscale\"",
            "X-Team",
            "on_backpressure = \"drop\"",
        ],
    );
    assert!(!toml.contains("/v1/logs"), "{toml}");
    has_all(
        &warnings,
        &[
            "'os' listed 2 endpoints; using first 'https://o1:9200'",
            "'os' does not check certificates",
            "'loki': the label 'pod_*' stands for many",
            "'loki': Hallow sends all fields as structured metadata",
            "'kaf' missing bootstrap_servers; defaulted to 127.0.0.1:9092",
            "'pg' has a column for each field",
            "'web' sends only the text",
            "'none' (type='blackhole') is left out",
            "'odd' (type='no_such_sink') has no automatic mapping",
        ],
    );
}

#[test]
fn every_transform_has_its_place() {
    let transforms = r#"
[transforms.once]
type = "dedupe"
inputs = ["in"]
fields.match = ["timestamp", ".message"]
[transforms.some]
type = "sample"
inputs = ["once"]
ratio = 0.25
key_field = ".host"
[transforms.join]
type = "reduce"
inputs = ["some"]
group_by = [".request_id"]
[transforms.join_all]
type = "reduce"
inputs = ["some"]
[transforms.count]
type = "log_to_metric"
inputs = ["in"]
[[transforms.count.metrics]]
type = "counter"
field = "status"
name = "requests"
namespace = "web"
tags.host = "{{ host }}"
[[transforms.count.metrics]]
type = "counter"
field = "bytes"
increment_by_value = true
[[transforms.count.metrics]]
type = "histogram"
field = "ms"
[[transforms.count.metrics]]
type = "gauge"
field = "load"
[transforms.first]
type = "exclusive_route"
inputs = ["in"]
[[transforms.first.routes]]
name = "err"
condition = '.level == "error"'
[[transforms.first.routes]]
name = "web"
condition.type = "vrl"
condition.source = '.appname == "nginx"'
[[transforms.first.routes]]
name = "odd"
condition = 'some_function!(.x) ?? unknown_thing(.y)'
[transforms.hard]
type = "filter"
inputs = ["in"]
condition.type = "is_log"
[transforms.odd]
type = "lua"
inputs = ["in"]
[sinks.out]
type = "http"
inputs = ["join", "join_all", "first.err", "first.web", "first.odd", "first._unmatched", "hard", "odd"]
uri = "http://w/logs"
[sinks.numbers]
type = "prometheus_remote_write"
inputs = ["count"]
endpoint = "http://p:9090/api/v1/write"
"#;
    let (toml, warnings) = moved(&format!("{SOURCE}{transforms}"));
    has_all(
        &toml,
        &[
            "rate = 4",
            "window_ms = 60000",
            "request_id",
            "web_requests",
            "\"histogram\"",
            "\"sum\"",
            "http://p:9090/api/v1/write",
        ],
    );
    has_all(
        &warnings,
        &[
            "'once' compares the last events",
            "'join' mapped to correlate",
            "'join_all' missing group_by",
            "a gauge of 'load' has no match",
            "'first.odd' condition",
            "'first._unmatched' also gets the logs",
            "'hard' condition 'this condition' needs manual",
            "'odd' (type='lua') has no automatic mapping",
        ],
    );
}

#[test]
fn null_and_the_severities_of_syslog_mean_the_same() {
    let rule = |condition: &str| {
        let (toml, warnings) = moved(&format!(
            "{SOURCE}[transforms.f]\ntype = \"filter\"\ninputs = [\"in\"]\ncondition = '{condition}'\n\
             [sinks.out]\ntype = \"loki\"\ninputs = [\"f\"]\nendpoint = \"http://loki:3100\"\n\
             labels.a = \"b\"\nencoding.codec = \"json\"\n"
        ));
        assert!(!warnings.contains("by hand"), "{warnings}");
        toml
    };
    for (condition, expected) in [
        ("is_null(.user)", "user == null"),
        (".user != null", "user != null"),
        (r#".severity == "crit""#, "severity == 18"),
        (r#".severity != "err""#, "severity != 17"),
        (r#".severity == "notice""#, "severity == 10"),
        (r#".severity == "warn""#, r#"severity == \"warn\""#),
    ] {
        let toml = rule(condition);
        assert!(toml.contains(expected), "{condition}: {toml}");
    }
}
