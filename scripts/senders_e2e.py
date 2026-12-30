#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Let the agents of others (in Docker) send the same log file to Hallow and look at what comes out.

    HALLOW_BIN=target/release/hallow DOCKER="sudo docker" python3 scripts/senders_e2e.py

Filebeat, Logstash, Fluent Bit, Fluentd, Vector, the OpenTelemetry Collector and Grafana Alloy send in
each of the ways that they have. No log may be missing, and its text, level, time and fields must be
those of the file.
"""
import collections
import datetime
import http.server
import json
import os
import pathlib
import re
import shlex
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

HALLOW = os.environ.get("HALLOW_BIN", "target/release/hallow")
DOCKER = shlex.split(os.environ.get("DOCKER", "docker"))
LOGS = int(os.environ.get("LOGS", "2000"))
HTTP, BEATS, FLUENT, GRPC, OTLP, ADMIN, SINK = range(24400, 24407)
START = datetime.datetime(2026, 12, 1, 8, tzinfo=datetime.timezone.utc)
work = pathlib.Path(tempfile.mkdtemp(prefix="hallow-senders-"))

HALLOW_TOML = f"""
[ingress]
grpc_addr = "127.0.0.1:{GRPC}"
http_addr = "127.0.0.1:{OTLP}"
admin_addr = "127.0.0.1:{ADMIN}"

[hot_export]
enabled = false

[sources.http]
enabled = true
addr = "127.0.0.1:{HTTP}"
splunk_hec_token = "secret"
datadog_api_key = "secret"
bearer_token = "secret"

[sources.beats]
enabled = true
addr = "127.0.0.1:{BEATS}"

[sources.fluent]
enabled = true
addr = "127.0.0.1:{FLUENT}"

[destinations]
enabled = true

# For those that send a line of JSON.
[pipelines]
enabled = true
routes = [{{ name = "json", filter = 'body starts_with "{{"', pipeline = "json" }}]
pipelines = [{{ name = "json", steps = [{{ type = "parse_json", as_log = true }}] }}]

[[destinations.destinations]]
name = "seen"
kind = "webhook"
endpoint = "http://127.0.0.1:{SINK}/"
signals = ["logs"]
attributes_field = "."
"""


def filebeat(sender, output):
    return f"""
filebeat.inputs:
  - type: filestream
    id: app
    paths: [/work/app.log]
    parsers:
      - ndjson: {{target: "", message_key: message, overwrite_keys: true}}
    fields: {{sender: {sender}}}
    fields_under_root: true
output.{output}
"""


LOGSTASH = f"""
input {{ file {{ path => "/work/app.log" start_position => "beginning" sincedb_path => "/dev/null" codec => json }} }}
filter {{
  mutate {{ add_field => {{ "sender" => "logstash" }} }}
  date {{ match => ["time", "ISO8601"] remove_field => ["time"] }}
}}
output {{ elasticsearch {{ hosts => ["http://127.0.0.1:{HTTP}"] user => "any" password => "secret" index => "shop-%{{+YYYY.MM.dd}}" }} }}
"""

BIT = {
    "forward": f"port: {FLUENT}, require_ack_response: on",
    "http": f"port: {HTTP}, uri: /ingest/shop, format: json, header: Authorization Bearer secret",
    "es": f"port: {HTTP}, index: shop, http_user: any, http_passwd: secret, suppress_type_name: on",
    "splunk": f"port: {HTTP}, splunk_token: secret",
    "loki": f"port: {HTTP}, labels: 'job=shop, sender=bit-loki', http_user: any, http_passwd: secret",
    "datadog": f"port: {HTTP}, tls: off, apikey: secret, dd_service: shop, dd_source: file, dd_message_key: message",
    "opentelemetry": f"port: {OTLP}, logs_uri: /v1/logs, logs_body_key: message, logs_body_key_attributes: on, logs_severity_text_message_key: level",
}
FLUENT_BIT = "\n".join(
    [
        "service: {flush: 1}",
        "parsers:",
        "  - {name: app, format: json, time_key: time, time_format: '%Y-%m-%dT%H:%M:%S.%L%z'}",
        "pipeline:",
        "  inputs:",
        *[
            f"    - {{name: tail, path: /work/app.log, read_from_head: on, tag: {way}, parser: app}}"
            for way in BIT
        ],
        "  filters:",
        *[
            f"    - {{name: record_modifier, match: {way}, record: sender bit-{way}}}"
            for way in BIT
        ],
        "  outputs:",
        *[f"    - {{name: {way}, match: {way}, host: 127.0.0.1, {more}}}" for way, more in BIT.items()],
    ]
)

FLUENTD = f"""
<source>
  @type tail
  path /work/app.log
  pos_file /tmp/pos
  read_from_head true
  tag shop
  <parse>
    @type json
    time_key time
    time_type string
    time_format %iso8601
  </parse>
</source>
<filter **>
  @type record_transformer
  <record>
    sender fluentd
  </record>
</filter>
<match shop>
  @type forward
  require_ack_response true
  compress gzip
  <server>
    host 127.0.0.1
    port {FLUENT}
  </server>
  <buffer>
    flush_interval 1s
  </buffer>
</match>
"""

BASIC = "auth: {strategy: basic, user: any, password: secret}"
URL = f"http://127.0.0.1:{HTTP}"
VECTOR_SINKS = {
    "es": f"type: elasticsearch, endpoints: ['{URL}'], {BASIC}, bulk: {{index: 'shop-%Y.%m.%d'}}",
    "stream": f"type: elasticsearch, endpoints: ['{URL}'], {BASIC}, mode: data_stream",
    "loki": f"type: loki, endpoint: '{URL}', {BASIC}, encoding: {{codec: json}}, labels: {{job: shop, sender: vector-loki}}",
    "splunk": f"type: splunk_hec_logs, endpoint: '{URL}', default_token: secret, encoding: {{codec: json}}",
    "datadog": f"type: datadog_logs, endpoint: '{URL}', default_api_key: secret",
    "http": f"type: http, uri: '{URL}/ingest/shop', {BASIC}, encoding: {{codec: json}}",
}
VECTOR = "\n".join(
    [
        "data_dir: /tmp",
        "sources:",
        "  app: {type: file, include: [/work/app.log], read_from: beginning}",
        "transforms:",
        "  parsed:",
        "    type: remap",
        "    inputs: [app]",
        "    source: |",
        "      . = object!(parse_json!(.message))",
        "      .timestamp = parse_timestamp!(del(.time), '%+')",
        *[
            f"  to_{way}: {{type: remap, inputs: [parsed], source: '.sender = \"vector-{way}\"'}}"
            for way in VECTOR_SINKS
        ],
        "sinks:",
        *[f"  {way}: {{inputs: [to_{way}], {more}}}" for way, more in VECTOR_SINKS.items()],
    ]
).replace("'%+'", '"%+"')

COLLECTOR_WAYS = {
    "elasticsearch": f"{{endpoints: ['{URL}'], user: any, password: secret}}",
    "splunk_hec": f"{{endpoint: '{URL}/services/collector', token: secret}}",
    "otlp": f"{{endpoint: '127.0.0.1:{GRPC}', tls: {{insecure: true}}}}",
    "otlphttp": f"{{endpoint: 'http://127.0.0.1:{OTLP}'}}",
}
COLLECTOR = "\n".join(
    [
        "receivers:",
        "  filelog:",
        "    include: [/work/app.log]",
        "    start_at: beginning",
        "    operators:",
        "      - type: json_parser",
        "        timestamp: {parse_from: attributes.time, layout: '%Y-%m-%dT%H:%M:%S.%LZ'}",
        "        severity: {parse_from: attributes.level}",
        "      - {type: move, from: attributes.message, to: body}",
        "      - {type: remove, field: attributes.time}",
        "processors:",
        "  resource: {attributes: [{key: service.name, value: shop, action: upsert}]}",
        *[
            f"  attributes/{way}: {{actions: [{{key: sender, value: otel-{way}, action: upsert}}]}}"
            for way in COLLECTOR_WAYS
        ],
        "exporters:",
        *[f"  {way}: {more}" for way, more in COLLECTOR_WAYS.items()],
        "service:",
        "  telemetry: {metrics: {level: none}}",
        "  pipelines:",
        *[
            f"    logs/{way}: {{receivers: [filelog], processors: [resource, attributes/{way}], exporters: [{way}]}}"
            for way in COLLECTOR_WAYS
        ],
    ]
)

ALLOY = f"""
local.file_match "app" {{
  path_targets = [{{"__path__" = "/work/app.log", "job" = "shop", "sender" = "alloy"}}]
}}
loki.source.file "app" {{
  targets    = local.file_match.app.targets
  forward_to = [loki.process.app.receiver]
}}
loki.process "app" {{
  stage.json {{ expressions = {{level = "level", user = "user.name", time = "time"}} }}
  stage.timestamp {{
    source = "time"
    format = "RFC3339Nano"
  }}
  stage.labels {{ values = {{level = ""}} }}
  stage.structured_metadata {{ values = {{user = ""}} }}
  forward_to = [loki.write.hallow.receiver]
}}
loki.write "hallow" {{
  endpoint {{
    url          = "{URL}/loki/api/v1/push"
    bearer_token = "secret"
  }}
}}
"""

ROOT = ["--user", "0:0"]
# The file for the settings, the settings, options for Docker, the image and what to run in it.
AGENTS = {
    "beats": ["fb1.yml", filebeat("beats", f"logstash: {{hosts: ['127.0.0.1:{BEATS}']}}"), ROOT]
    + ["docker.elastic.co/beats/filebeat-oss:9.6.0", "-e --strict.perms=false -c /work/fb1.yml"],
    "beats-es": [
        "fb2.yml",
        filebeat("beats-es", f"elasticsearch: {{hosts: ['{URL}'], username: any, password: secret}}"),
        ROOT,
        "docker.elastic.co/beats/filebeat-oss:9.6.0",
        "-e --strict.perms=false -c /work/fb2.yml",
    ],
    "logstash": ["logstash.conf", LOGSTASH, []]
    + ["docker.elastic.co/logstash/logstash-oss:9.6.0", "logstash -f /work/logstash.conf"],
    "bit": ["bit.yaml", FLUENT_BIT, ROOT, "fluent/fluent-bit:5.2.2"]
    + ["/fluent-bit/bin/fluent-bit -c /work/bit.yaml"],
    "fluentd": ["fluentd.conf", FLUENTD, ROOT, "fluent/fluentd:v1.20-debian-1"]
    + ["fluentd -c /work/fluentd.conf"],
    "vector": ["vector.yaml", VECTOR, [], "timberio/vector:0.64.0-alpine", "-c /work/vector.yaml"],
    "otel": ["otel.yaml", COLLECTOR, ROOT, "otel/opentelemetry-collector-contrib:0.167.0"]
    + ["--config /work/otel.yaml"],
    "alloy": ["app.alloy", ALLOY, ROOT, "grafana/alloy:v1.23.0", "run /work/app.alloy"],
}
SENDERS = ["beats", "beats-es", "logstash", "fluentd", "alloy"]
SENDERS += [f"bit-{way}" for way in BIT] + [f"vector-{way}" for way in VECTOR_SINKS]
SENDERS += [f"otel-{way}" for way in COLLECTOR_WAYS]

# Filebeat says when it read a log, and `time` is a field.
READ_AT = {"beats", "beats-es"}
# Its format has no lists.
NO_LISTS = {"otel-splunk_hec"}

got = collections.defaultdict(list)


class Sink(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        logs = json.loads(self.rfile.read(int(self.headers["content-length"])))
        for log in logs:
            text = str(log.get("body", ""))
            inside = json.loads(text) if text.startswith("{") else {}
            sender = log.get("sender") or log.get("fields.sender") or inside.get("sender") or "?"
            got[sender].append(log)
        self.send_response(200)
        self.send_header("content-length", "0")
        self.end_headers()

    def log_message(self, *_):
        pass


def docker(*args):
    done = subprocess.run([*DOCKER, *args], capture_output=True, text=True)
    return done.returncode, done.stdout + done.stderr


def is_up(url):
    try:
        return urllib.request.urlopen(url, timeout=5).status == 200
    except (urllib.error.URLError, OSError):
        return False


def number_of(log):
    found = re.search(r"order (\d+) paid", json.dumps(log))
    return int(found[1]) if found else None


def main():
    only = sys.argv[1:] or list(AGENTS)
    os.chmod(work, 0o755)
    with open(work / "app.log", "w") as file:
        for n in range(LOGS):
            at = (START + datetime.timedelta(seconds=n)).strftime("%Y-%m-%dT%H:%M:%S.250Z")
            log = {"time": at, "level": "warn", "message": f"order {n} paid"}
            log |= {"user": {"name": "ann"}, "ms": n, "tags": ["a", "b"]}
            file.write(json.dumps(log) + "\n")
    (work / "hallow.toml").write_text(HALLOW_TOML)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", SINK), Sink)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    out = open(work / "hallow.log", "w")
    hallow = subprocess.Popen(
        [HALLOW, "run", "--config", work / "hallow.toml"], stdout=out, stderr=out
    )
    names = [f"hallow-from-{name}" for name in AGENTS]
    docker("rm", "-f", *names)
    try:
        while not is_up(f"http://127.0.0.1:{ADMIN}/healthz"):
            assert hallow.poll() is None, (work / "hallow.log").read_text()
            time.sleep(0.2)
        for name in only:
            file, settings, options, image, command = AGENTS[name]
            (work / file).write_text(settings)
            args = ["run", "-d", "--name", f"hallow-from-{name}", "--network", "host"]
            args += ["-v", f"{work}:/work:ro", *options, image, *command.split()]
            code, said = docker(*args)
            assert code == 0, said
        wanted = [s for s in SENDERS if s in only or s.split("-")[0] in only and s not in AGENTS]
        end = time.time() + float(os.environ.get("SECONDS", "120"))
        count = lambda sender: len({number_of(log) for log in list(got[sender])} - {None})
        while time.time() < end and any(count(sender) < LOGS for sender in wanted):
            time.sleep(1)
        time.sleep(3)  # for logs that come twice
        all_good = report(wanted)
    finally:
        for name in only:
            _, said = docker("logs", f"hallow-from-{name}")
            (work / f"{name}.out").write_text(said)
        if not os.environ.get("KEEP"):
            docker("rm", "-f", *names)
        hallow.terminate()
        hallow.wait(10)
        print(work)
    sys.exit(not all_good)


def flat(value, name=""):
    """`{"user": {"name": 1}}` as `{"user.name": 1}`."""
    if not isinstance(value, dict):
        return {name: value}
    parts = (flat(inner, f"{name}.{key}" if name else key) for key, inner in value.items())
    return {name: value for part in parts for name, value in part.items()}


def wrong_in(sender, log):
    """What is not as in the file."""
    n = number_of(log)
    log = flat(log)
    at = (START + datetime.timedelta(seconds=n)).strftime("%Y-%m-%dT%H:%M:%S.250Z")
    want = {"time" if sender in READ_AT else "timestamp": at, "body": f"order {n} paid"}
    want |= {"user.name": "ann", "ms": n, "severity": "warn"}
    want["tags"] = '["a","b"]' if sender in NO_LISTS else ["a", "b"]
    log["severity"] = log["severity"].lower()
    return {name: log.get(name) for name in want if log.get(name) != want[name]}


def report(wanted):
    all_good = True
    for sender in [*wanted, *(set(got) - set(wanted))]:
        logs = got[sender]
        seen = {number_of(log) for log in logs}
        missing = LOGS - len(seen)
        wrong = [found for log in logs if (found := number_of(log) is None or wrong_in(sender, log))]
        is_good = sender in wanted and not missing and not wrong
        all_good &= is_good
        twice = len(logs) - len(seen)
        print(f"{'ok  ' if is_good else 'FAIL'} {sender}: {missing} missing, {twice} twice, {len(wrong)} wrong")
        if wrong or os.environ.get("SHOW"):
            print("    ", wrong[:1], json.dumps(logs[:1]))
    return all_good


main()
