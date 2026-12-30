#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Send logs to real servers that people search in (in Docker), and read them there afterwards.

    HALLOW_BIN=target/release/hallow DOCKER="sudo docker" python3 scripts/search_e2e.py [output …]

Elasticsearch, OpenSearch, Loki and ClickHouse, with the usual settings and with names of your own. In the middle, all of
them are away for a while. No log may be missing or have other values, and searches must find them.
"""
import base64
import collections
import json
import os
import pathlib
import shlex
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
LOGS = int(os.environ.get("LOGS", "3000"))
SHOW = os.environ.get("SHOW")
ES, OS, LOKI, CH, INTAKE, ADMIN = 29200, 29201, 23100, 28123, 24318, 24319
SERVICES = ["shop", "pay/eu", "Shop"]
ODD = 'say "hi" \\ \n é 🦅'
START = time.time_ns() // 1_000_000 * 1_000_000
work = pathlib.Path(tempfile.mkdtemp(prefix="hallow-search-"))
RUN = {
    "hallow-es": ["-p", f"127.0.0.1:{ES}:9200", "-e", "discovery.type=single-node"]
    + ["-e", "ELASTIC_PASSWORD=es-test", "-e", "xpack.security.http.ssl.enabled=false"]
    + ["-e", "ES_JAVA_OPTS=-Xms1g -Xmx1g", "docker.elastic.co/elasticsearch/elasticsearch:9.6.0"],
    "hallow-os": ["-p", f"127.0.0.1:{OS}:9200", "-e", "discovery.type=single-node"]
    + ["-e", "DISABLE_SECURITY_PLUGIN=true", "-e", "DISABLE_INSTALL_DEMO_CONFIG=true"]
    + ["-e", "OPENSEARCH_JAVA_OPTS=-Xms1g -Xmx1g", "opensearchproject/opensearch:latest"],
    "hallow-loki": ["-p", f"127.0.0.1:{LOKI}:3100", "grafana/loki:latest"],
    "hallow-ch": ["-p", f"127.0.0.1:{CH}:8123", "-e", "CLICKHOUSE_USER=hallow"]
    + ["-e", "CLICKHOUSE_PASSWORD=ch-test", "clickhouse/clickhouse-server:latest"],
}
USUAL = "timestamp_ns UInt64, severity_num UInt8, severity String, service String, body String"
WORDS = "LowCardinality(String)"
TABLES = [
    "CREATE DATABASE otel",
    # (what the exporter of the OpenTelemetry Collector makes)
    f"""CREATE TABLE otel.otel_logs (
        Timestamp DateTime64(9), TimestampTime DateTime DEFAULT toDateTime(Timestamp),
        TraceId String, SpanId String, TraceFlags UInt8, SeverityText {WORDS}, SeverityNumber UInt8,
        ServiceName {WORDS}, Body String,
        ResourceSchemaUrl {WORDS}, ResourceAttributes Map({WORDS}, String),
        ScopeSchemaUrl {WORDS}, ScopeName String, ScopeVersion {WORDS}, ScopeAttributes Map({WORDS}, String),
        LogAttributes Map({WORDS}, String)
    ) ENGINE = MergeTree PARTITION BY toDate(TimestampTime) ORDER BY (ServiceName, TimestampTime, Timestamp)""",
    f"CREATE TABLE plain ({USUAL}) ENGINE = MergeTree ORDER BY timestamp_ns",
    *(
        f"CREATE TABLE {name} ({USUAL}, attributes Map(String, String)) ENGINE = MergeTree ORDER BY timestamp_ns"
        for name in ("with_map", "arrow_map", "binary_map")
    ),
    f"""CREATE TABLE own (at DateTime64(3), n UInt32, level {WORDS}, service String, body String, ratio Float64,
        ok Bool, tags Array(String), user Tuple(name String), "host.name" String, pod String, trace_id String)
        ENGINE = MergeTree ORDER BY at""",
]
FIELDS = ["n", "ratio", "ok", "tags", "user.name", "host.name", "k8s.pod.name"]


def es(index, more="", **names):
    """An output to Elasticsearch, and where each part of a log is in its documents."""
    settings = f"""kind = "elastic_bulk"
endpoint = "http://127.0.0.1:{ES}"
username = "elastic"
password_env = "ES_SECRET"
index = "{index}"
{more}"""
    return settings, lambda: documents(ES, index, names, "elastic:es-test")


def opensearch(index, more="", **names):
    settings = f"""kind = "opensearch"
endpoint = "http://127.0.0.1:{OS}"
index = "{index}"
{more}"""
    return settings, lambda: documents(OS, index, names, None)


def loki(labels, more=""):
    settings = f"""kind = "loki"
endpoint = "http://127.0.0.1:{LOKI}"
{more}"""
    return settings, lambda: lines(labels)


def clickhouse(table, columns, more=""):
    settings = f"""kind = "clickhouse"
endpoint = "http://127.0.0.1:{CH}"
username = "hallow"
password_env = "CH_SECRET"
{more}"""
    return settings, lambda: rows(table, columns)


# (a map has texts only, so an object is one)
IN_MAP = ", ".join(f"attributes['{name}'] AS \"{name}\"" for name in FIELDS if name != "user.name")
IN_MAP += ", JSONExtractString(attributes['user'], 'name') AS \"user.name\""
OF_USUAL = "body AS text, service, severity, intDiv(timestamp_ns, 1000000) AS time"
OUTPUTS = {
    "es-days": es("app-${time:%Y.%m.%d}"),
    "es-services": es("by-${service}-${k8s.pod.name}"),
    "es-stream": es("logs-shop-prod"),
    "es-otel": es(
        "logs-generic.otel-default",
        """resource_field = "resource.attributes"
names = { text = "body.text", service = "", severity = "severity_text" }""",
        text="body.text",
        severity="severity_text",
        **{name: f"resource.attributes.{name}" for name in ("host.name", "k8s.pod.name")},
        service="resource.attributes.service.name",
    ),
    "os-days": opensearch("app-${time:%Y.%m.%d}"),
    "os-flat": opensearch(
        "flat",
        """attributes_field = "."
time_format = "milliseconds"
names = { time = "at", text = "log", severity = "level", "k8s.pod.name" = "pod" }""",
        **{name: name for name in FIELDS} | {"k8s.pod.name": "pod"},
        time="at",
        text="log",
        severity="level",
    ),
    "loki-usual": loki('{service=~"shop|Shop|pay/eu"}'),
    "loki-own": loki(
        '{job="web"}',
        more="""labels = { job = "web", app = "${service}", pod = "${k8s.pod.name}", level = "${severity}" }
attributes_field = "structured_metadata" """,
    ),
    # (as an exporter of the OpenTelemetry Collector would say it)
    "loki-otlp": (
        f'kind = "otlp_http"\nendpoint = "http://127.0.0.1:{LOKI}/otlp"',
        lambda: lines('{service_name=~".+", service="", job=""}'),
    ),
    "ch-plain": clickhouse("plain", OF_USUAL, """table = "plain" """),
    "ch-map": clickhouse(
        "with_map", f"{OF_USUAL}, {IN_MAP}", """table = "with_map"\nattributes_field = "attributes" """
    ),
    "ch-arrow": clickhouse(
        "arrow_map",
        f"{OF_USUAL}, {IN_MAP}",
        """table = "arrow_map"\nattributes_field = "attributes"\nformat = "arrow_stream" """,
    ),
    "ch-binary": clickhouse(
        "binary_map",
        f"{OF_USUAL}, {IN_MAP}",
        """table = "binary_map"\nattributes_field = "attributes"\nformat = "row_binary" """,
    ),
    "ch-own": clickhouse(
        "own",
        "* EXCEPT (at, level, pod, body, user), toUnixTimestamp64Milli(at) AS time, level AS severity,"
        " body AS text, pod AS \"k8s.pod.name\", user.name AS \"user.name\"",
        """table = "own"\nattributes_field = "."
names = { time = "at", severity = "level", "k8s.pod.name" = "pod" }""",
    ),
    "ch-otel": clickhouse(
        "otel.otel_logs",
        "Body AS text, ServiceName AS service, SeverityText AS severity, TraceId AS trace_id,"
        " toUnixTimestamp64Milli(Timestamp) AS time, "
        + IN_MAP.replace("attributes['host", "ResourceAttributes['host")
        .replace("attributes['k8s", "ResourceAttributes['k8s")
        .replace("attributes['", "LogAttributes['")
        .replace("ResourceLog", "Resource"),
        """database = "otel"\ntable = "otel_logs"\nattributes_field = "LogAttributes"
resource_field = "ResourceAttributes"
names = { time = "Timestamp", text = "Body", service = "ServiceName", severity = "SeverityText", """
        """severity_number = "SeverityNumber", trace_id = "TraceId", span_id = "SpanId" }""",
    ),
}


shown = set()


def show(name, *what):
    if SHOW and name not in shown:
        shown.add(name)
        print(name, *what, flush=True)


def docker(*args):
    done = subprocess.run([*DOCKER, *args], capture_output=True, text=True)
    return done.returncode, done.stdout


def ask(url, body=None, headers=None, user=None):
    headers = dict(headers or {})
    if user:
        headers["authorization"] = "Basic " + base64.b64encode(user.encode()).decode()
    if isinstance(body, dict):
        body, headers["content-type"] = json.dumps(body).encode(), "application/json"
    with urllib.request.urlopen(urllib.request.Request(url, body, headers), timeout=20) as answer:
        text = answer.read().decode()
    return json.loads(text) if text[:1] in ("{", "[") and "\n{" not in text else text


def sql(text):
    return ask(f"http://127.0.0.1:{CH}/", text.encode(), user="hallow:ch-test")


def wait(what, done, seconds=120):
    end, last = time.time() + seconds, None
    while time.time() < end:
        try:
            if done():
                return
        except urllib.error.HTTPError as e:
            last = f"{e} {e.read()[:700]}"
        except Exception as e:  # not there yet
            last = e
        time.sleep(0.5)
    raise SystemExit(f"FAILED: {what} ({last})")


def at(document, path):
    """What is at a.b.c, where a.b or b.c may be one name too."""
    if path in document:
        return document[path]
    parts = path.split(".")
    for i in range(len(parts) - 1, 0, -1):
        inside = document.get(".".join(parts[:i]))
        if isinstance(inside, dict):
            found = at(inside, ".".join(parts[i:]))
            if found is not None:
                return found
    return None


def documents(port, index, names, user):
    """All documents of an index, by its own search."""
    usual = {name: f"attributes.{name}" for name in FIELDS} | {"time": "@timestamp", "service": "service"}
    usual |= {"text": "message", "severity": "log.level"} if port == ES else {"text": "body", "severity": "severity"}
    names = {**usual, "trace_id": "trace_id", **names}
    pattern = "".join("*" if part.startswith("{") else part for part in split(index)).lower()
    url = f"http://127.0.0.1:{port}/{pattern}"
    ask(f"{url}/_refresh", b"", user=user)
    hits = ask(f"{url}/_search", {"size": 10000, "query": {"match_all": {}}}, user=user)["hits"]["hits"]
    if hits:
        show(f"{port} {index}", {hit["_index"] for hit in hits}, json.dumps(hits[0]["_source"], ensure_ascii=False))
    return [{name: at(hit["_source"], path) for name, path in names.items()} for hit in hits]


def split(template):
    parts = template.split("$")
    return [parts[0], *(piece for part in parts[1:] for piece in (part[: part.index("}")], part[part.index("}") + 1 :]))]


def lines(labels):
    ask_for = urllib.parse.urlencode({"query": labels, "limit": 5000, "start": START - 10**9})
    answer = ask(f"http://127.0.0.1:{LOKI}/loki/api/v1/query_range?{ask_for}")["data"]["result"]
    if answer:
        show(labels, answer[0]["stream"], answer[0]["values"][0])
    out = []
    for stream in answer:
        for value in stream["values"]:
            about = {**stream["stream"], **(value[2] if len(value) > 2 else {})}
            line = {name: about.get(name.replace(".", "_")) for name in [*FIELDS, "trace_id"]}
            line |= {
                "service": about.get("app") or about.get("service") or about.get("service_name"),
                "severity": about.get("level") or about.get("severity_text"),
            }
            line |= {"text": value[1], "time": int(value[0]) // 1_000_000}
            if "user" in about:
                line["user.name"] = json.loads(about["user"])["name"]
            out.append(line | {"k8s.pod.name": about.get("pod") or line["k8s.pod.name"]})
    return out


def rows(table, columns):
    text = sql(f"SELECT {columns} FROM {table} FORMAT JSONEachRow")
    text = text if isinstance(text, str) else json.dumps(text)
    if text:
        show(table, text.splitlines()[0])
    return [json.loads(line) for line in text.splitlines()]


def log(n):
    """What log number n is like."""
    return {
        "n": n,
        "text": f"log {n} {ODD if n % 10 == 7 else ''}",
        "service": SERVICES[n % 3],
        "severity": "ERROR" if n % 5 == 0 else "INFO",
        "time": START // 1_000_000 + n,
        "ratio": n / 4,
        "ok": n % 2 == 0,
        "tags": ["a", f"b{n % 4}"],
        "user.name": "Zoë",
        "host.name": "node-1",
        "k8s.pod.name": "web-0",
        "trace_id": f"{n + 1:032x}",
    }


def request(first):
    value = lambda v: (
        {"boolValue": v}
        if isinstance(v, bool)
        else {"intValue": str(v)}
        if isinstance(v, int)
        else {"doubleValue": v}
        if isinstance(v, float)
        else {"arrayValue": {"values": [value(item) for item in v]}}
        if isinstance(v, list)
        else {"kvlistValue": {"values": fields(v)}}
        if isinstance(v, dict)
        else {"stringValue": v}
    )
    fields = lambda all: [{"key": name, "value": value(v)} for name, v in all.items()]
    by_service = collections.defaultdict(list)
    for want in map(log, range(first, first + 10)):
        its = {name: want[name] for name in ("n", "ratio", "ok", "tags")} | {"user": {"name": want["user.name"]}}
        by_service[want["service"]].append(
            {
                "timeUnixNano": str(want["time"] * 1_000_000),
                "severityText": want["severity"],
                "severityNumber": 17 if want["severity"] == "ERROR" else 9,
                "body": {"stringValue": want["text"]},
                "attributes": fields(its),
                "traceId": want["trace_id"],
                "spanId": want["trace_id"][-16:],
            }
        )
    about = {"host.name": "node-1", "k8s.pod.name": "web-0"}
    return {
        "resourceLogs": [
            {"resource": {"attributes": fields({"service.name": name, **about})}, "scopeLogs": [{"logRecords": logs}]}
            for name, logs in by_service.items()
        ]
    }


def same(want, got):
    """Whether a value is the same, however it is written."""
    if got is None or isinstance(want, str):
        return want == got
    if isinstance(want, list):
        return want == (json.loads(got) if isinstance(got, str) else got)
    if isinstance(want, bool):
        return str(got).lower() in (("true", "1") if want else ("false", "0"))
    if isinstance(got, str) and "T" in got:
        return got == time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(want // 1000)) + f".{want % 1000:03}Z"
    return float(got) == want


def odd_one():
    """A log with a word where all others have a number, next to three good ones that count."""
    odd = request(0)
    of_shop = odd["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
    for record in of_shop[1:]:
        record["body"]["stringValue"] = "good one"
    of_shop[0]["body"]["stringValue"] = "odd one"
    of_shop[0]["attributes"][0]["value"] = {"stringValue": "word"}
    odd["resourceLogs"] = odd["resourceLogs"][:1]
    return odd


def number_of(line):
    """(The text has the number too, for outputs that send no fields.)"""
    return int((line.get("text") or "log -1").split(" ")[1])


def searches():
    """Do people find them? A search by level, by a number, by time and by a word, in each server."""
    errors = (LOGS + 4) // 5
    day = {"range": {"@timestamp": {"gte": "now-1h", "lte": "now+1h"}}}
    count = lambda port, index, query, user=None: ask(
        f"http://127.0.0.1:{port}/{index}/_count", {"query": query}, user=user
    )["count"]
    loki_count = lambda query: sum(
        int(line["value"][1])
        for line in ask(
            f"http://127.0.0.1:{LOKI}/loki/api/v1/query?" + urllib.parse.urlencode({"query": query})
        )["data"]["result"]
    )
    auth = "elastic:es-test"
    yield "es-days", "errors", errors, count(ES, "app-*", {"match": {"log.level": "ERROR"}}, auth)
    yield "es-days", "n below 100", 100, count(ES, "app-*", {"range": {"attributes.n": {"lt": 100}}}, auth)
    yield "es-stream", "this hour", LOGS, count(ES, "logs-shop-prod", day, auth)
    yield "es-stream", "errors", errors, count(ES, "logs-shop-prod", {"term": {"log.level": "ERROR"}}, auth)
    by_service = {"term": {"resource.attributes.service.name": "pay/eu"}}
    yield "es-otel", "one service", (LOGS + 1) // 3, count(ES, "logs-generic.otel-default", by_service, auth)
    yield "es-otel", "a word", LOGS // 10, count(ES, "logs-generic.otel-default", {"match": {"body.text": "hi"}}, auth)
    yield "os-days", "this hour", LOGS, count(OS, "app-*", day)
    yield "os-flat", "n below 100", 100, count(OS, "flat", {"range": {"n": {"lt": 100}}})
    yield "loki-own", "errors", errors, loki_count('sum(count_over_time({job="web", level="ERROR"}[1h]))')
    yield "loki-own", "n below 100", 100, loki_count('sum(count_over_time({job="web"} | n < 100 | __error__="" [1h]))')
    yield "loki-usual", "a word", LOGS // 10, loki_count('sum(count_over_time({service=~".+"} |= "🦅" [1h]))')
    yield "ch-otel", "errors", errors, int(sql("SELECT count() FROM otel.otel_logs WHERE SeverityNumber >= 17"))
    yield "ch-own", "a tag", LOGS // 4, int(sql("SELECT count() FROM own WHERE has(tags, 'b3')"))


def main():
    wanted = {name: OUTPUTS[name] for name in sys.argv[1:] or OUTPUTS}
    docker("rm", "-f", *RUN)
    for name, args in RUN.items():
        assert docker("run", "-d", "--name", name, *args)[0] == 0, name
    es_is_there = lambda: ask(f"http://127.0.0.1:{ES}/_cluster/health", user="elastic:es-test")
    is_up = lambda health: health["status"] in ("green", "yellow")
    wait("Elasticsearch starts", lambda: is_up(es_is_there()))
    wait("OpenSearch starts", lambda: is_up(ask(f"http://127.0.0.1:{OS}/_cluster/health")))
    wait("Loki starts", lambda: "ready" in ask(f"http://127.0.0.1:{LOKI}/ready"))
    wait("ClickHouse starts", lambda: sql("SELECT 1").strip() == "1")
    for table in TABLES:
        sql(table)
    print("ok    all servers are there", flush=True)
    path = work / "hallow.toml"
    text = f"""
[ingress]
grpc_addr = "127.0.0.1:0"
http_addr = "127.0.0.1:{INTAKE}"
admin_addr = "127.0.0.1:{ADMIN}"

[hot_export]
enabled = false

[destinations]
enabled = true
"""
    for name, (output, _) in wanted.items():
        text += f"""
[[destinations.destinations]]
name = "{name}"
signals = ["logs"]
timeout_ms = 5000
wal_mode = "always"
wal_dir = "{work}/wal-{name}"
{output}
"""
    path.write_text(text)
    out = open(work / "hallow.log", "w")
    secrets = {"ES_SECRET": "es-test", "CH_SECRET": "ch-test"}
    hallow = subprocess.Popen(
        [HALLOW, "run", "--config", path], stdout=out, stderr=out, env={**os.environ, **secrets}
    )
    try:
        wait("Hallow starts", lambda: ask(f"http://127.0.0.1:{ADMIN}/healthz"))

        def away():
            time.sleep(4)
            docker("stop", "-t", "20", *RUN)
            print("ok    all servers are away", flush=True)
            time.sleep(8)
            docker("start", *RUN)

        outage = threading.Thread(target=away)
        if not os.environ.get("CALM"):
            outage.start()
        for first in range(0, LOGS, 10):
            ask(f"http://127.0.0.1:{INTAKE}/v1/logs", request(first))
            if first == LOGS // 100 * 10:
                ask(f"http://127.0.0.1:{INTAKE}/v1/logs", odd_one())
            time.sleep(16 / (LOGS / 10))
        if not os.environ.get("CALM"):
            outage.join()
        failed = False
        for name, (_, read) in wanted.items():
            got, extra = [], collections.Counter()

            def all_there():
                extra.clear()
                lines = [(line, (line.get("text") or "log -1").strip()) for line in read()]
                extra.update(text for _, text in lines if text in ("odd one", "good one"))
                got[:] = [line for line, text in lines if text not in extra]
                return len({number_of(line) for line in got}) == LOGS and extra["good one"] == 3

            try:
                wait(name, all_there, 90)
            except SystemExit as e:
                print(e)
            seen = collections.Counter(map(number_of, got))
            missing, twice = LOGS - len(seen), sum(seen.values()) - len(seen)
            wrong, without = collections.defaultdict(list), collections.Counter()
            for line in got:
                for part, value in log(number_of(line)).items():
                    if line.get(part) is None:
                        without[part] += 1
                    elif not same(value, line[part]):
                        wrong[part].append((value, line[part]))
            missing += 3 - min(extra["good one"], 3)
            failed |= missing > 0 or bool(wrong)
            print(
                f"{'FAILED' if missing or wrong else 'ok    '}{name}: {len(seen)} of {LOGS} logs, {missing} missing,"
                f" {twice} twice, not the same: { {part: (len(all), all[0]) for part, all in wrong.items()} or 0},"
                f" without: {dict(without) or 0}{'' if extra['odd one'] else ', the odd one was refused'}",
                flush=True,
            )
        for name, what, want, got in searches() if len(wanted) == len(OUTPUTS) else []:
            # (the odd one and the three next to it can be there too)
            is_right = want <= got <= want + 4
            failed |= not is_right
            print(f"{'ok    ' if is_right else 'FAILED'}search in {name}, {what}: {got} of {want}")
        if failed:
            raise SystemExit(f"FAILED, see {work}")
    finally:
        hallow.terminate()
        hallow.wait()
        if not os.environ.get("KEEP"):
            docker("rm", "-f", *RUN)
    print("PASSED")


if __name__ == "__main__":
    main()
