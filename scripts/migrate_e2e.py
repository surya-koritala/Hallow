#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Send the same logs to another tool and then to Hallow with the settings that `hallow migrate` makes
from those of the tool, and compare what arrives.

    HALLOW_BIN=target/release/hallow DOCKER="sudo docker" python3 scripts/migrate_e2e.py [tool …]

Vector, Fluent Bit and the OpenTelemetry Collector run in Docker. The destinations are small servers in
this script. Each log must arrive at the same destinations, in the same index or folder, with the same
fields and values.
"""
import collections
import datetime
import gzip
import http.server
import json
import os
import pathlib
import re
import shlex
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

HALLOW = os.environ.get("HALLOW_BIN", "target/release/hallow")
DOCKER = shlex.split(os.environ.get("DOCKER", "docker"))
LOGS = int(os.environ.get("LOGS", "200"))
GRPC, OTLP, ADMIN, SYSLOG = range(24500, 24504)
# (long before the logs are read, so that nobody takes one time for the other)
START = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=250000) - datetime.timedelta(hours=1)
work = pathlib.Path(tempfile.mkdtemp(prefix="hallow-migrate-"))

SINKS = ["es", "stream", "sys", "loki", "splunk", "text", "datadog", "http", "s3", "ch"]
PORT = {name: 24510 + n for n, name in enumerate(SINKS)}
URL = {name: f"http://127.0.0.1:{port}" for name, port in PORT.items()}

VECTOR = rf"""
data_dir = "{work}/vector-data"
[sources.app]
type = "file"
include = ["{work}/logs/app*.log"]
[sources.web]
type = "file"
include = ["{work}/logs/web.log"]
[sources.sys]
type = "syslog"
address = "127.0.0.1:{SYSLOG}"
mode = "tcp"

[transforms.parsed]
type = "remap"
inputs = ["app"]
source = '''
structured, err = parse_json(.message)
if err == null {{
  . = merge(., object!(structured))
}}
.env = "prod"
if exists(.time) {{ .timestamp = parse_timestamp!(del(.time), "%+") }}
'''
[transforms.only]
type = "remap"
inputs = ["app"]
source = '''
. = parse_json!(.message)
.service = "shop"
'''
[transforms.nested]
type = "remap"
inputs = ["app"]
source = '''
.app = parse_json(.message) ?? {{}}
if .app.level == "error" {{ .important = true }}
del(.host)
'''
[transforms.access]
type = "remap"
inputs = ["web"]
source = '''
. |= parse_regex!(.message, r'^(?P<client>\S+) (?P<level>\w+) (?P<message>.*)$')
'''
[transforms.no_debug]
type = "filter"
inputs = ["sys"]
condition = '.appname != "noise"'

[sinks.es]
type = "elasticsearch"
inputs = ["parsed"]
endpoints = ["{URL['es']}"]
bulk.index = "app-{{{{ env }}}}-%Y.%m.%d"
encoding.except_fields = ["file"]
[sinks.stream]
type = "elasticsearch"
inputs = ["no_debug"]
endpoints = ["{URL['stream']}"]
mode = "data_stream"
data_stream.dataset = "net"
[sinks.loki]
type = "loki"
inputs = ["access"]
endpoint = "{URL['loki']}"
compression = "none"
encoding.codec = "json"
labels.level = "{{{{ level }}}}"
labels.job = "web"
[sinks.splunk]
type = "splunk_hec_logs"
inputs = ["no_debug"]
endpoint = "{URL['splunk']}"
default_token = "${{TOKEN}}"
encoding.codec = "json"
sourcetype = "app-{{{{ appname }}}}"
[sinks.text]
type = "splunk_hec_logs"
inputs = ["web"]
endpoint = "{URL['text']}"
default_token = "${{TOKEN}}"
encoding.codec = "text"
index = "web"
[sinks.datadog]
type = "datadog_logs"
inputs = ["only"]
endpoint = "{URL['datadog']}"
compression = "gzip"
default_api_key = "${{TOKEN}}"
[sinks.http]
type = "http"
inputs = ["nested"]
uri = "{URL['http']}/in"
encoding.codec = "json"
[sinks.s3]
type = "aws_s3"
inputs = ["web", "sys"]
bucket = "lake"
region = "us-east-1"
endpoint = "{URL['s3']}"
key_prefix = "raw/%Y/%m/%d/"
encoding.codec = "json"
batch.timeout_secs = 2
[sinks.ch]
type = "clickhouse"
inputs = ["only"]
endpoint = "{URL['ch']}"
table = "logs"
"""

PARSERS = r"""
[PARSER]
    Name app
    Format json
    Time_Key time
    Time_Format %Y-%m-%dT%H:%M:%S.%L%z
[PARSER]
    Name web
    Format regex
    Regex ^(?<client>[^ ]+) (?<level>\w+) (?<message>.*)$
"""

FLUENT_BIT = rf"""
[SERVICE]
    Flush 1
    Parsers_File parsers.conf
[INPUT]
    Name tail
    Path {work}/logs/app*.log
    Parser app
    Path_Key file
    Read_from_Head On
    Tag app
[INPUT]
    Name tail
    Path {work}/logs/web.log
    Read_from_Head On
    Tag web
[FILTER]
    Name parser
    Match web
    Key_Name log
    Parser web
[FILTER]
    Name modify
    Match web
    Rename client address
    Set env prod
[FILTER]
    Name grep
    Match app
    Exclude level ^debug$
[OUTPUT]
    Name es
    Match app
    Host 127.0.0.1
    Port {PORT['es']}
    Logstash_Format On
    Logstash_Prefix apps
    Suppress_Type_Name On
[OUTPUT]
    Name es
    Match web
    Host 127.0.0.1
    Port {PORT['stream']}
    Index web-%Y.%m
    Suppress_Type_Name On
[OUTPUT]
    Name loki
    Match web
    Host 127.0.0.1
    Port {PORT['loki']}
    Labels job=web, $level
    Remove_Keys level
[OUTPUT]
    Name splunk
    Match app
    Host 127.0.0.1
    Port {PORT['splunk']}
    Splunk_Token ${{TOKEN}}
    Event_Index main
    Event_Sourcetype app
[OUTPUT]
    Name http
    Match *
    Host 127.0.0.1
    Port {PORT['http']}
    Uri /in
    Format json
[OUTPUT]
    Name datadog
    Match web
    Host 127.0.0.1
    Port {PORT['datadog']}
    Tls Off
    Apikey ${{TOKEN}}
    Dd_Service shop
    Dd_Source nginx
    Dd_Tags env:prod
    Dd_Message_Key message
[OUTPUT]
    Name s3
    Match *
    Bucket lake
    Region us-east-1
    Endpoint {URL['s3']}
    S3_Key_Format /raw/%Y/%m/%d/$UUID
    Use_Put_Object On
    Upload_Timeout 5s
    Total_File_Size 1M
    Store_Dir /tmp/s3
"""

COLLECTOR = rf"""
receivers:
  filelog/app:
    include: [{work}/logs/app*.log]
    start_at: beginning
    include_file_name: false
    operators:
      - type: json_parser
        timestamp: {{parse_from: attributes.time, layout: '%Y-%m-%dT%H:%M:%S.%LZ'}}
        severity: {{parse_from: attributes.level}}
        on_error: send_quiet
      - {{type: move, from: attributes.message, to: body, if: 'attributes.message != nil'}}
      - {{type: remove, field: attributes.time, if: 'attributes.time != nil'}}
  syslog: {{tcp: {{listen_address: '127.0.0.1:{SYSLOG}'}}, protocol: rfc5424}}
  file_log/web:
    include: [{work}/logs/web.log]
    start_at: beginning
    include_file_path: true
    include_file_name: false
    operators:
      - type: regex_parser
        regex: '^(?P<client>\S+) (?P<level>\w+) (?P<text>.*)$'
processors:
  resource:
    attributes:
      - {{key: service.name, value: shop, action: upsert}}
      - {{key: k8s.pod.name, value: web-0, action: upsert}}
  attributes: {{actions: [{{key: env, value: prod, action: insert}}, {{key: client, action: delete}}]}}
  filter: {{logs: {{log_record: ['attributes["level"] == "debug"']}}}}
exporters:
  elasticsearch: {{endpoints: ['{URL['es']}']}}
  elasticsearch/days:
    endpoints: ['{URL['stream']}']
    logs_index: web
    logstash_format: {{enabled: true}}
  elasticsearch/sys: {{endpoints: ['{URL['sys']}']}}
  splunk_hec: {{endpoint: '{URL['splunk']}/services/collector', token: "${{env:TOKEN}}", source: files, index: main}}
service:
  telemetry: {{metrics: {{level: none}}}}
  pipelines:
    logs/app: {{receivers: [filelog/app], processors: [filter, resource], exporters: [elasticsearch, splunk_hec]}}
    logs/sys: {{receivers: [syslog], exporters: [elasticsearch/sys]}}
    logs/web: {{receivers: [file_log/web], processors: [resource, attributes], exporters: [elasticsearch/days]}}
"""

# Its settings, the image, and what to run in it.
TOOLS = {
    "vector": ["vector.toml", VECTOR, "timberio/vector:0.64.0-alpine", "-c"],
    "fluent-bit": ["bit.conf", FLUENT_BIT, "fluent/fluent-bit:5.2.2", "/fluent-bit/bin/fluent-bit -c"],
    "otel": ["otel.yaml", COLLECTOR, "otel/opentelemetry-collector-contrib:0.167.0", "--config"],
}
# Fields that are not the same, and why.
NOT_THE_SAME = {
    "vector": {
        "datadog.ddsource": "Hallow says where the log is from",
        "datadog.status": "Datadog makes it from the level otherwise",
        "datadog.timestamp": "the time of the log, and not when it came",
        "source_type": "Hallow has no such field",
        "source_ip": "Hallow does not send it",
        "hostname": "it is the same as host",
        "facility": "a number in Hallow",
        "severity": "ERROR and not err",
    },
    "fluent-bit": {
        "http.file": "Hallow says it for all files when one of the inputs does",
        "s3.file": "the same",
        "splunk.host": "Hallow says which machine a log is from",
        "datadog.hostname": "the same",
        "datadog.status": "Datadog makes it from the level otherwise",
    },
    "otel": {
        "observed_timestamp": "Hallow does not send it",
        "scope.name": "Hallow does not send it",
        "scope.version": "Hallow does not send it",
        "stream.severity_text": "INFO for a log without one",
        "stream.severity_number": "the same",
        "splunk.host": "Hallow says which machine a log is from, and not unknown",
        "sys.body.text": "the text, without what stands before it",
        "sys.severity_text": "FATAL and not emerg",
        "attributes.facility_text": "Hallow sends the number",
        "attributes.host": "it is the same as hostname",
        "attributes.syslog.severity": "it is in severity_number too",
        "sys.resource.attributes.service.name": "the program that wrote the log",
    },
}
# What only Hallow says: an id by which Splunk finds events that came twice, and where a log is from.
OURS = ("hallow_event_id", "log.file.path", "host.name")

got = collections.defaultdict(list)


def documents(name, path, body):
    """The logs of a request: where each goes, and its fields."""
    if name in ("es", "stream", "sys"):
        lines = [json.loads(line) for line in body.splitlines() if line.strip()]
        for action, doc in zip(lines[::2], lines[1::2]):
            (verb, about), = action.items()
            yield {"index": about.get("_index"), "verb": verb}, doc
    elif name == "loki":
        for stream in json.loads(body)["streams"]:
            for at, line, *more in stream["values"]:
                fields = json.loads(line) if line.startswith("{") else {"line": line}
                yield {"labels": stream["stream"]}, {"time": int(at) // 10**6, **fields}
    elif name in ("splunk", "text"):
        text, decoder = body.decode(), json.JSONDecoder()
        while text.strip():
            event, end = decoder.raw_decode(text.lstrip())
            text = text.lstrip()[end:]
            event["time"] = round(float(event["time"]) * 1000)
            yield {"token": True}, event
    elif name == "s3":
        folder = path.split("?")[0].rsplit("/", 1)[0]
        for line in body.splitlines():
            logs = json.loads(line)
            for log in logs if isinstance(logs, list) else [logs]:
                yield {"folder": folder}, log
    elif name == "ch":
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)
        table = re.search(r"INSERT INTO ([^( ]+)", query["query"][0], re.I)[1]
        for key, value in query.items():
            table = table.replace("{" + key.removeprefix("param_") + ":Identifier}", value[0])
        table = table.replace('"', "").replace("`", "").split(".")[-1]
        for line in body.splitlines():
            yield {"table": table}, json.loads(line)
    else:
        for doc in json.loads(body):
            yield {"path": path.split("?")[0]}, doc


class Sink(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def answer(self, said=b"{}", status=200):
        self.send_response(status)
        self.send_header("x-elastic-product", "Elasticsearch")
        self.send_header("content-type", "application/json")
        self.send_header("etag", '"0"')
        self.send_header("content-length", str(len(said)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(said)

    def do_GET(self):
        self.answer(b'{"version":{"number":"8.19.0","build_flavor":"default"},"tagline":"You Know, for Search"}')

    do_HEAD = do_GET

    def do_POST(self):
        name = SINKS[self.server.server_port - PORT["es"]]
        body = self.body()
        try:
            if self.headers.get("content-encoding") == "gzip" or body[:2] == b"\x1f\x8b":
                body = gzip.decompress(body)
            # (some ask first whether anybody is there)
            logs = list(documents(name, self.path, body)) if body.strip() not in (b"", b"{}", b"[]") else []
        except Exception as wrong:
            print(f"cannot read what came to {name}: {wrong!r} {self.path} {dict(self.headers)} {body[:300]!r}")
            logs = []
        got[name].extend(logs)
        items = ",".join('{"create":{"status":201}}' for _ in logs)
        said = f'{{"errors":false,"took":1,"items":[{items}],"text":"Success","code":0}}'
        self.answer(said.encode())

    do_PUT = do_POST

    def body(self):
        if self.headers.get("transfer-encoding") != "chunked":
            return self.rfile.read(int(self.headers.get("content-length") or 0))
        parts = []
        while size := int(self.rfile.readline().split(b";")[0], 16):
            parts.append(self.rfile.read(size))
            self.rfile.readline()
        self.rfile.readline()
        return b"".join(parts)

    def log_message(self, *_):
        pass


def docker(*args):
    done = subprocess.run([*DOCKER, *args], capture_output=True, text=True)
    return done.returncode, done.stdout + done.stderr


def send():
    """The same logs each time: files and syslog. Each has a number that is in no other."""
    logs = work / "logs"
    app, web, sys_logs = [], [], []
    for n in range(LOGS):
        at = START + datetime.timedelta(milliseconds=n * 10)
        text = at.strftime("%Y-%m-%dT%H:%M:%S.") + f"{at.microsecond // 1000:03}Z"
        level = ["info", "warn", "error", "debug"][n % 4]
        log = {"time": text, "level": level, "message": f"order-{n} paid"}
        log |= {"user": {"name": "ann", "id": n}, "ms": n + 0.5, "tags": ["a", "b"], "ok": n % 2 == 0}
        if n % 10 == 7:
            del log["message"]
            log["path"] = f"/order-{n}"
        app.append(json.dumps(log))
        web.append(f"10.0.0.{n % 250} {level} GET /order-{n + LOGS}")
        name = "noise" if n % 5 == 4 else "sshd"
        sys_logs.append(f"<{8 * 4 + n % 8}>1 {text} web-1 {name} {n} ID{n % 3} - order-{n + 2 * LOGS} came")
    (logs / "app.log.new").write_text("\n".join(app) + "\n")
    (logs / "app.log.new").rename(logs / "app.log")
    (logs / "web.log.new").write_text("\n".join(web) + "\n")
    (logs / "web.log.new").rename(logs / "web.log")
    return sys_logs


def send_syslog(lines):
    end = time.time() + 30
    while True:
        try:
            with socket.create_connection(("127.0.0.1", SYSLOG), 5) as line:
                line.sendall("".join(f"{text}\n" for text in lines).encode())
            return
        except OSError:
            if time.time() > end:
                raise
            time.sleep(0.5)


def number_of(log):
    found = re.search(r"order-(\d+)", json.dumps(log))
    return int(found[1]) if found else None


def wait():
    """Until nothing new came for a while."""
    before, since = -1, time.time()
    while time.time() - since < float(os.environ.get("QUIET", "12")):
        now = sum(map(len, got.values()))
        if now != before:
            before, since = now, time.time()
        time.sleep(0.5)
        assert time.time() - since < 120


def logs_through(tool, settings, run):
    """What arrives at each destination when `run` has these settings."""
    got.clear()
    for old in (work / "logs").iterdir():
        old.unlink()
    lines = send()
    stop = run()
    try:
        if f"127.0.0.1:{SYSLOG}" in settings:
            send_syslog(lines)
        wait()
    finally:
        stop()
    return {name: list(logs) for name, logs in got.items()}


def run_tool(tool):
    file, _, image, command = TOOLS[tool]
    name = f"hallow-moves-{tool}"
    docker("rm", "-f", name)
    args = ["run", "-d", "--name", name, "--network", "host", "--user", "0:0", "-v", f"{work}:{work}"]
    for key in ("TOKEN", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"):
        args += ["-e", f"{key}=test"]
    code, said = docker(*args, image, *command.split(), str(work / file))
    assert code == 0, said

    def stop():
        _, said = docker("logs", name)
        (work / f"{tool}.out").write_text(said)
        docker("rm", "-f", name)

    return stop


def run_hallow(tool):
    file = work / f"{tool}.hallow.toml"
    out = open(work / f"{tool}.hallow.out", "w")
    env = os.environ | {key: "test" for key in ("TOKEN", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY")}
    hallow = subprocess.Popen(
        [pathlib.Path(HALLOW).absolute(), "run", "--config", file], stdout=out, stderr=out, env=env, cwd=work
    )

    def stop():
        assert hallow.poll() is None, pathlib.Path(out.name).read_text()
        hallow.terminate()
        hallow.wait(20)

    return stop


def migrated(tool, file):
    made = subprocess.run(
        [HALLOW, "migrate", "--from", tool, work / file], capture_output=True, text=True, check=True
    ).stdout
    # (not the ports that somebody else may have)
    ports = f'grpc_addr = "127.0.0.1:{GRPC}"\nhttp_addr = "127.0.0.1:{OTLP}"\nadmin_addr = "127.0.0.1:{ADMIN}"\n'
    if "[ingress]\n" in made:
        made = made.replace("[ingress]\n", f"[ingress]\n{ports}")
    else:
        made = f"[ingress]\n{ports}\n{made}"
    # (the files were read by the run before)
    made = made.replace("[sources.files]\n", f'[sources.files]\ncheckpoint_path = "{work}/{tool}.json"\n', 1)
    (work / f"{tool}.hallow.toml").write_text(made)


def flat(value, name=""):
    """`{"user": {"name": 1}}` as `{"user.name": 1}`."""
    if not isinstance(value, dict):
        return {name: value}
    parts = (flat(inner, f"{name}.{key}" if name else key) for key, inner in value.items())
    return {name: value for part in parts for name, value in part.items()}


def plain(value):
    """Times as milliseconds, so that it does not matter how they are written."""
    if isinstance(value, str) and re.fullmatch(r"\d{13}(\.\d+)?", value):
        return round(float(value))
    if isinstance(value, float) and 1e9 < value < 1e10:
        return round(value * 1000)
    if isinstance(value, str) and re.match(r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d", value):
        text = re.sub(r"(\.\d{1,6})\d*", r"\1", value.replace("Z", "+00:00"))
        at = datetime.datetime.fromisoformat(text)
        at = at if at.tzinfo else at.replace(tzinfo=datetime.timezone.utc)
        return round(at.timestamp() * 1000)
    return value


def time_of(n):
    """When it happened, as the log says."""
    return round((START + datetime.timedelta(milliseconds=n % LOGS * 10)).timestamp() * 1000)


def is_same(n, name, old, new):
    old, new = plain(old), plain(new)
    if old == new or json.dumps(old).strip('"') == json.dumps(new).strip('"'):
        return True
    if isinstance(old, int) and isinstance(new, int) and name.endswith(("time", "timestamp", "date")):
        # Both are when the log was read, which was not at the same time.
        return time_of(n) not in (old, new) and abs(new - old) < 600_000
    # (a text that is JSON is not sent when all that is in it is there as fields)
    return new is None and str(old).startswith("{")


def compare(tool, theirs, ours):
    all_good = True
    for name in SINKS:
        if name not in theirs and name not in ours:
            continue
        there = {number_of(log): log for log in theirs.get(name, [])}
        here = {number_of(log): log for log in ours.get(name, [])}
        missing, more = there.keys() - here.keys(), here.keys() - there.keys()
        twice = len(ours.get(name, [])) - len(here)
        wrong = collections.defaultdict(list)
        for n in there.keys() & here.keys():
            old, new = (flat({"to": log[n][0]}) | flat(log[n][1]) for log in (there, here))
            for field in old.keys() | new.keys():
                last = field.rsplit(".", 1)[-1]
                is_known = {last, field, f"{name}.{last}", f"{name}.{field}"} & {*NOT_THE_SAME[tool], "verb"}
                is_known = is_known or (field.endswith(OURS) and field not in old)
                if not is_known and not is_same(n, field, old.get(field), new.get(field)):
                    wrong[field].append((n, old.get(field), new.get(field)))
        is_good = bool(there) and not missing and not more and not twice and not wrong
        all_good &= is_good
        print(
            f"{'ok  ' if is_good else 'FAIL'} {tool} -> {name}: {len(there)} logs, {len(missing)} missing, "
            f"{len(more)} more, {twice} twice, {len(wrong)} fields not the same"
        )
        for field, found in sorted(wrong.items()):
            n, old, new = found[0]
            print(f"       {field}: {len(found)} logs, such as order-{n}: {old!r} -> {new!r}")
        if os.environ.get("SHOW") and there:
            n = min(there)
            print("       there:", json.dumps(there[n]), "\n       here: ", json.dumps(here.get(n)))
    return all_good


def main():
    only = sys.argv[1:] or list(TOOLS)
    os.chmod(work, 0o755)
    for folder in ("logs", "vector-data"):
        (work / folder).mkdir()
    for port in PORT.values():
        server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Sink)
        threading.Thread(target=server.serve_forever, daemon=True).start()
    (work / "parsers.conf").write_text(PARSERS)
    all_good = True
    for tool in only:
        file, settings, *_ = TOOLS[tool]
        (work / file).write_text(settings)
        theirs = logs_through(tool, settings, lambda: run_tool(tool))
        migrated(tool, file)
        ours = logs_through(tool, settings, lambda: run_hallow(tool))
        all_good &= compare(tool, theirs, ours)
    print(work)
    sys.exit(not all_good)


if __name__ == "__main__":
    main()
