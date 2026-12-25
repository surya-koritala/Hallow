#!/usr/bin/env bash
# End-to-end LIVE wire-protocol verification against real official vendor Docker containers
# (zero mocks, zero stubs, strict dedicated ports and container namespace):
#
#   Phase 1: Elastic Filebeat 8.17.0 (Lumberjack v2 + zlib) -> Hallow (:15044) -> PII Redaction
#            -> ClickHouse 25.1 (native RowBinary + gzip)
#   Phase 2: Fluent Bit 3.2 (Forward MessagePack + Require_ack_response) -> Hallow (:15024)
#            -> OpenSearch 2.18.0 (_bulk)
#   Phase 3: OpenTelemetry Collector Contrib 0.120.0 (OTLP gRPC :14317, OTLP HTTP Protobuf :14318,
#            OTLP HTTP JSON :14318) + Prometheus v3.2.0 (Snappy Remote Write :18099/api/v1/write)
#            -> Hallow -> Jaeger 2.4.0 + Grafana Loki 3.3.2 + VictoriaMetrics v1.110.0
#   Phase 4: Redpanda v24.3.7 + Schema Registry (Confluent wire-framed binary Apache Avro)
#            -> Hallow Kafka Source -> Hallow Kafka Sink (RecordBatch v2 Zstd) -> rpk consume
#   Phase 5: NATS JetStream 2.11-alpine -> Hallow NATS Source -> Hallow NATS Sink
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
HALLOW_BIN="${ROOT_DIR}/target/release/hallow"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/hallow-src-e2e.XXXXXX")"
NET_NAME="hallow-src-e2e-net"
HALLOW_PID=""

IMG_FILEBEAT="docker.elastic.co/beats/filebeat:8.17.0"
IMG_CLICKHOUSE="clickhouse/clickhouse-server:25.1"
IMG_FLUENTBIT="fluent/fluent-bit:3.2"
IMG_OPENSEARCH="opensearchproject/opensearch:2.18.0"
IMG_OTELCOL="otel/opentelemetry-collector-contrib:0.120.0"
IMG_PROMETHEUS="prom/prometheus:v3.2.0"
IMG_JAEGER="jaegertracing/jaeger:2.4.0"
IMG_LOKI="grafana/loki:3.3.2"
IMG_VM="victoriametrics/victoria-metrics:v1.110.0"
IMG_REDPANDA="redpandadata/redpanda:v24.3.7"
IMG_NATS="nats:2.11-alpine"

ALL_CONTAINERS=(
  "hallow-src-e2e-clickhouse"
  "hallow-src-e2e-filebeat"
  "hallow-src-e2e-opensearch"
  "hallow-src-e2e-fluentbit"
  "hallow-src-e2e-jaeger"
  "hallow-src-e2e-loki"
  "hallow-src-e2e-vm"
  "hallow-src-e2e-otelcol"
  "hallow-src-e2e-prometheus"
  "hallow-src-e2e-redpanda"
  "hallow-src-e2e-nats"
)

HOST_GW_ARGS=()
if [[ "$(uname -s)" == "Linux" ]]; then
  HOST_GW_ARGS=(--add-host=host.docker.internal:host-gateway)
fi

stop_hallow() {
  if [[ -n "${HALLOW_PID}" ]] && kill -0 "${HALLOW_PID}" 2>/dev/null; then
    kill -TERM "${HALLOW_PID}" 2>/dev/null || true
    wait "${HALLOW_PID}" 2>/dev/null || true
  fi
  HALLOW_PID=""
}

remove_containers() {
  for c in "$@"; do
    docker rm -f "${c}" >/dev/null 2>&1 || true
  done
}

cleanup() {
  local rc=$?
  echo ""
  echo "==> Cleaning up Hallow processes, containers, network, and temp files..."
  stop_hallow
  remove_containers "${ALL_CONTAINERS[@]}"
  docker network rm "${NET_NAME}" >/dev/null 2>&1 || true
  rm -rf "${WORK_DIR}"
  exit "${rc}"
}
trap cleanup EXIT

if [[ ! -x "${HALLOW_BIN}" ]]; then
  echo "ERROR: Expected pre-built release binary at ${HALLOW_BIN}" >&2
  exit 1
fi

wait_http() {
  local name="$1"
  local url="$2"
  local container="${3:-}"
  local max_tries="${4:-60}"
  for _ in $(seq 1 "${max_tries}"); do
    if curl -sf "${url}" >/dev/null 2>&1; then
      echo "    ${name} ready (${url})"
      return 0
    fi
    sleep 1
  done
  echo "ERROR: ${name} failed to become ready at ${url}" >&2
  if [[ -n "${container}" ]]; then
    docker logs "${container}" 2>&1 | tail -n 50 >&2 || true
  fi
  return 1
}

start_hallow() {
  local cfg="$1"
  local log_file="$2"
  stop_hallow
  "${HALLOW_BIN}" run -c "${cfg}" >"${log_file}" 2>&1 &
  HALLOW_PID=$!
  if ! wait_http "hallow" "http://127.0.0.1:19091/readyz" "" 30; then
    echo "--- Hallow logs (${log_file}) ---" >&2
    cat "${log_file}" >&2 || true
    return 1
  fi
}

# Remove any leftover containers or network from an interrupted previous run (only our prefix)
remove_containers "${ALL_CONTAINERS[@]}"
docker network rm "${NET_NAME}" >/dev/null 2>&1 || true
docker network create "${NET_NAME}" >/dev/null

# ==============================================================================
# PHASE 1: Elastic Filebeat -> Hallow Lumberjack v2 -> PII Redaction -> ClickHouse RowBinary
# ==============================================================================
echo ""
echo "==> [PHASE 1/5] Elastic Filebeat (${IMG_FILEBEAT}) -> Hallow Lumberjack v2 (:15044) -> PII Redaction -> ClickHouse RowBinary (${IMG_CLICKHOUSE})"
mkdir -p "${WORK_DIR}/phase1"

docker run -d --name hallow-src-e2e-clickhouse --network "${NET_NAME}" \
  -p 127.0.0.1:18123:8123 \
  -e CLICKHOUSE_DB=default \
  -e CLICKHOUSE_USER=default \
  -e CLICKHOUSE_PASSWORD= \
  -e CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT=1 \
  "${IMG_CLICKHOUSE}" >/dev/null

wait_http "clickhouse" "http://127.0.0.1:18123/ping" "hallow-src-e2e-clickhouse" 60

docker exec hallow-src-e2e-clickhouse clickhouse-client --query \
  "CREATE TABLE IF NOT EXISTS default.hallow_beats_logs (timestamp_ns UInt64, severity_num UInt8, severity String, service String, body String) ENGINE = MergeTree() ORDER BY (service, timestamp_ns)"

cat > "${WORK_DIR}/phase1/hallow.toml" <<'TOML'
[ingress]
grpc_addr = "0.0.0.0:14317"
http_addr = "0.0.0.0:14318"
admin_addr = "0.0.0.0:19091"
engine_shards = 2

[hot_export]
enabled = false

[logs]
enabled = false

[pii]
enabled = true

[sources.beats]
enabled = true
addr = "0.0.0.0:15044"
default_service = "filebeat"

[destinations]
enabled = true

[[destinations.destinations]]
name = "clickhouse_rb"
kind = "clickhouse"
endpoint = "http://127.0.0.1:18123"
database = "default"
table = "hallow_beats_logs"
format = "row_binary"
compression = "gzip"
max_retries = 2
timeout_ms = 5000

[[destinations.routes]]
name = "beats_to_clickhouse"
match_signal = "logs"
match_service = "*"
targets = ["clickhouse_rb"]
pool_mode = "fanout"
final_route = true
TOML

start_hallow "${WORK_DIR}/phase1/hallow.toml" "${WORK_DIR}/phase1/hallow.log"

python3 - "${WORK_DIR}/phase1/app.log" <<'PY'
import json, sys
out_path = sys.argv[1]
with open(out_path, "w", encoding="utf-8") as f:
    for i in range(25):
        f.write(json.dumps({
            "service": {"name": "checkout"},
            "level": "info",
            "seq": i,
            "msg": f"filebeat_live_e2e seq={i} user=alice@example.com card=4111-1111-1111-1111"
        }) + "\n")
PY

cat > "${WORK_DIR}/phase1/filebeat.yml" <<'YAML'
filebeat.inputs:
  - type: filestream
    id: hallow-e2e-json
    paths:
      - /data/app.log
    parsers:
      - ndjson:
          keys_under_root: true
          add_error_key: true

output.logstash:
  hosts: ["host.docker.internal:15044"]
  compression_level: 3
  bulk_max_size: 25
YAML
chmod 644 "${WORK_DIR}/phase1/filebeat.yml" "${WORK_DIR}/phase1/app.log"

docker run -d --name hallow-src-e2e-filebeat --network "${NET_NAME}" \
  ${HOST_GW_ARGS[@]+"${HOST_GW_ARGS[@]}"} \
  -u root \
  -v "${WORK_DIR}/phase1/filebeat.yml:/usr/share/filebeat/filebeat.yml:ro" \
  -v "${WORK_DIR}/phase1/app.log:/data/app.log:ro" \
  "${IMG_FILEBEAT}" -e --strict.perms=false >/dev/null

P1_RES=""
P1_COUNT=0
P1_EMAIL_LEAKS=0
P1_CARD_LEAKS=0
for _ in $(seq 1 40); do
  P1_RES="$(docker exec hallow-src-e2e-clickhouse clickhouse-client --query \
    "SELECT count(), countIf(body LIKE '%alice@example.com%'), countIf(body LIKE '%4111-1111%') FROM default.hallow_beats_logs")"
  read -r P1_COUNT P1_EMAIL_LEAKS P1_CARD_LEAKS <<< "${P1_RES}"
  if [[ "${P1_COUNT}" -ge 25 ]]; then
    break
  fi
  sleep 1
done

P1_BEATS_METRIC="$(curl -sf http://127.0.0.1:19091/metrics | awk '/^hallow_source_events_total\{source="beats"\}/ {print $2}')"
echo "    ClickHouse RowBinary SQL (rows, email_leaks, card_leaks): ${P1_COUNT}, ${P1_EMAIL_LEAKS}, ${P1_CARD_LEAKS} (hallow beats_events=${P1_BEATS_METRIC:-0})"
if [[ "${P1_COUNT}" -lt 20 || "${P1_EMAIL_LEAKS}" -ne 0 || "${P1_CARD_LEAKS}" -ne 0 ]]; then
  echo "FAIL [Phase 1]: Expected >=20 rows and 0 PII leaks, got rows=${P1_COUNT} email_leaks=${P1_EMAIL_LEAKS} card_leaks=${P1_CARD_LEAKS}" >&2
  echo "--- Filebeat logs ---" >&2
  docker logs hallow-src-e2e-filebeat 2>&1 | tail -n 50 >&2 || true
  echo "--- Hallow logs ---" >&2
  cat "${WORK_DIR}/phase1/hallow.log" >&2 || true
  exit 1
fi
P1_SAMPLE="$(docker exec hallow-src-e2e-clickhouse clickhouse-client --query "SELECT service, body FROM default.hallow_beats_logs LIMIT 1")"
echo "    ClickHouse RowBinary sample row: ${P1_SAMPLE}"

stop_hallow
remove_containers hallow-src-e2e-filebeat hallow-src-e2e-clickhouse

# ==============================================================================
# PHASE 2: Fluent Bit -> Hallow Forward MessagePack -> OpenSearch _bulk
# ==============================================================================
echo ""
echo "==> [PHASE 2/5] Fluent Bit (${IMG_FLUENTBIT}) -> Hallow Forward MessagePack (:15024) -> OpenSearch _bulk (${IMG_OPENSEARCH})"
mkdir -p "${WORK_DIR}/phase2"

docker run -d --name hallow-src-e2e-opensearch --network "${NET_NAME}" \
  -p 127.0.0.1:19200:9200 \
  -e discovery.type=single-node \
  -e DISABLE_SECURITY_PLUGIN=true \
  -e DISABLE_INSTALL_DEMO_CONFIG=true \
  -e "OPENSEARCH_JAVA_OPTS=-Xms256m -Xmx256m" \
  "${IMG_OPENSEARCH}" >/dev/null

wait_http "opensearch" "http://127.0.0.1:19200/_cluster/health" "hallow-src-e2e-opensearch" 90

cat > "${WORK_DIR}/phase2/hallow.toml" <<'TOML'
[ingress]
grpc_addr = "0.0.0.0:14317"
http_addr = "0.0.0.0:14318"
admin_addr = "0.0.0.0:19091"
engine_shards = 2

[hot_export]
enabled = false

[logs]
enabled = false

[sources.fluent]
enabled = true
addr = "0.0.0.0:15024"
default_service = "fluent"

[destinations]
enabled = true

[[destinations.destinations]]
name = "opensearch_bulk"
kind = "elastic_bulk"
endpoint = "http://127.0.0.1:19200"
index = "hallow-logs"
compression = "none"
max_retries = 2
timeout_ms = 5000

[[destinations.routes]]
name = "fluent_to_opensearch"
match_signal = "logs"
match_service = "*"
targets = ["opensearch_bulk"]
pool_mode = "fanout"
final_route = true
TOML

start_hallow "${WORK_DIR}/phase2/hallow.toml" "${WORK_DIR}/phase2/hallow.log"

docker run -d --name hallow-src-e2e-fluentbit --network "${NET_NAME}" \
  ${HOST_GW_ARGS[@]+"${HOST_GW_ARGS[@]}"} \
  "${IMG_FLUENTBIT}" \
  -f 1 \
  -i dummy -p 'dummy={"service":"checkout","msg":"fluent_live_e2e"}' -p Rate=5 -p Samples=20 \
  -o forward -p Host=host.docker.internal -p Port=15024 -p Require_ack_response=true >/dev/null

P2_COUNT=0
for _ in $(seq 1 30); do
  curl -sf -X POST "http://127.0.0.1:19200/hallow-logs/_refresh" >/dev/null 2>&1 || true
  P2_COUNT="$(curl -sf "http://127.0.0.1:19200/hallow-logs/_count" 2>/dev/null | python3 -c 'import sys,json; print(json.load(sys.stdin).get("count",0))' 2>/dev/null || echo 0)"
  if [[ "${P2_COUNT}" -ge 20 ]]; then
    break
  fi
  sleep 1
done

P2_SEARCH_HITS="$(curl -sf "http://127.0.0.1:19200/hallow-logs/_search?q=fluent_live_e2e&size=1" | python3 -c 'import sys,json; d=json.load(sys.stdin); hits=d.get("hits",{}).get("hits",[]); print(len(hits), hits[0]["_source"].get("message","") if hits else "")')"
P2_FLUENT_METRIC="$(curl -sf http://127.0.0.1:19091/metrics | awk '/^hallow_source_events_total\{source="fluent"\}/ {print $2}')"
P2_FB_ACK_ERRS="$(docker logs hallow-src-e2e-fluentbit 2>&1 | grep -ciE 'ack.*fail|invalid ack|error.*ack|failed to flush' || true)"
echo "    OpenSearch /hallow-logs/_count=${P2_COUNT}, fluent_events=${P2_FLUENT_METRIC:-0}, fb_ack_errors=${P2_FB_ACK_ERRS}"
echo "    OpenSearch _search match: ${P2_SEARCH_HITS}"

if [[ "${P2_COUNT}" -lt 10 || "${P2_SEARCH_HITS}" != *"fluent_live_e2e"* || "${P2_FB_ACK_ERRS}" -ne 0 ]]; then
  echo "FAIL [Phase 2]: OpenSearch count=${P2_COUNT}, search='${P2_SEARCH_HITS}', fb_ack_errors=${P2_FB_ACK_ERRS}" >&2
  echo "--- Fluent Bit logs ---" >&2
  docker logs hallow-src-e2e-fluentbit 2>&1 | tail -n 50 >&2 || true
  echo "--- Hallow logs ---" >&2
  cat "${WORK_DIR}/phase2/hallow.log" >&2 || true
  exit 1
fi

stop_hallow
remove_containers hallow-src-e2e-fluentbit hallow-src-e2e-opensearch

# ==============================================================================
# PHASE 3: OTel Collector (gRPC + HTTP Proto + HTTP JSON) + Prometheus Snappy RW
#          -> Hallow -> Jaeger 2.4.0 + Grafana Loki 3.3.2 + VictoriaMetrics v1.110.0
# ==============================================================================
echo ""
echo "==> [PHASE 3/5] OTel Collector (${IMG_OTELCOL}) [gRPC + HTTP Proto + HTTP JSON] + Prometheus (${IMG_PROMETHEUS}) [Snappy RW] -> Hallow -> Jaeger (${IMG_JAEGER}) + Loki (${IMG_LOKI}) + VictoriaMetrics (${IMG_VM})"
mkdir -p "${WORK_DIR}/phase3/data"

docker run -d --name hallow-src-e2e-jaeger --network "${NET_NAME}" \
  -p 127.0.0.1:16686:16686 \
  -p 127.0.0.1:14327:4318 \
  "${IMG_JAEGER}" >/dev/null

docker run -d --name hallow-src-e2e-loki --network "${NET_NAME}" \
  -p 127.0.0.1:13100:3100 \
  "${IMG_LOKI}" -config.file=/etc/loki/local-config.yaml >/dev/null

docker run -d --name hallow-src-e2e-vm --network "${NET_NAME}" \
  -p 127.0.0.1:18428:8428 \
  "${IMG_VM}" >/dev/null

wait_http "jaeger" "http://127.0.0.1:16686/" "hallow-src-e2e-jaeger" 60
wait_http "loki" "http://127.0.0.1:13100/ready" "hallow-src-e2e-loki" 60
wait_http "victoriametrics" "http://127.0.0.1:18428/health" "hallow-src-e2e-vm" 60

cat > "${WORK_DIR}/phase3/hallow.toml" <<'TOML'
[ingress]
grpc_addr = "0.0.0.0:14317"
http_addr = "0.0.0.0:14318"
admin_addr = "0.0.0.0:19091"
engine_shards = 2

[arena]
decision_wait = "300ms"
late_span_window = "100ms"

[sampling]
probabilistic_rate = 1.0

[hot_export]
enabled = false
flush_interval = "200ms"

[logs]
enabled = false

[sources.http]
enabled = true
addr = "0.0.0.0:18099"
default_service = "prometheus"

[destinations]
enabled = true

[[destinations.destinations]]
name = "jaeger_otlp"
kind = "otlp_http"
endpoint = "http://127.0.0.1:14327"
signals = ["traces"]
compression = "none"
max_retries = 2
timeout_ms = 5000

[[destinations.destinations]]
name = "loki_sink"
kind = "loki"
endpoint = "http://127.0.0.1:13100"
signals = ["logs"]
compression = "gzip"
max_retries = 2
timeout_ms = 5000

[[destinations.destinations]]
name = "vm_promrw"
kind = "prom_remote_write"
endpoint = "http://127.0.0.1:18428"
signals = ["metrics"]
max_retries = 2
timeout_ms = 5000

[[destinations.routes]]
name = "route_traces"
match_signal = "traces"
match_service = "*"
targets = ["jaeger_otlp"]
pool_mode = "fanout"
final_route = true

[[destinations.routes]]
name = "route_logs"
match_signal = "logs"
match_service = "*"
targets = ["loki_sink"]
pool_mode = "fanout"
final_route = true

[[destinations.routes]]
name = "route_metrics"
match_signal = "metrics"
match_service = "*"
targets = ["vm_promrw"]
pool_mode = "fanout"
final_route = true
TOML

start_hallow "${WORK_DIR}/phase3/hallow.toml" "${WORK_DIR}/phase3/hallow.log"

python3 - "${WORK_DIR}/phase3/data" <<'PY'
import json, os, sys, time

out_dir = sys.argv[1]
now_ns = time.time_ns()

modes = [
    ("grpc", "otel-grpc-svc", "11111111111111111111111111111101", "1111111111111101", "otel_grpc_live_gauge", 101.0),
    ("http_proto", "otel-http-proto-svc", "22222222222222222222222222222202", "2222222222222202", "otel_http_proto_live_gauge", 202.0),
    ("http_json", "otel-http-json-svc", "33333333333333333333333333333303", "3333333333333303", "otel_http_json_live_gauge", 303.0),
]

for mode, svc, trace_id, span_id, metric_name, metric_val in modes:
    trace_doc = {
        "resourceSpans": [{
            "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": svc}}]},
            "scopeSpans": [{
                "scope": {"name": f"hallow.e2e.{mode}"},
                "spans": [{
                    "traceId": trace_id,
                    "spanId": span_id,
                    "name": f"checkout_{mode}",
                    "kind": 2,
                    "startTimeUnixNano": str(now_ns - 5_000_000),
                    "endTimeUnixNano": str(now_ns),
                    "status": {"code": 1}
                }]
            }]
        }]
    }
    log_doc = {
        "resourceLogs": [{
            "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": svc}}]},
            "scopeLogs": [{
                "scope": {"name": f"hallow.e2e.{mode}"},
                "logRecords": [
                    {
                        "timeUnixNano": str(now_ns + i * 1000),
                        "severityNumber": 9,
                        "severityText": "INFO",
                        "body": {"stringValue": f"otel_{mode}_live_log seq={i}"}
                    }
                    for i in range(5)
                ]
            }]
        }]
    }
    metric_doc = {
        "resourceMetrics": [{
            "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": svc}}]},
            "scopeMetrics": [{
                "scope": {"name": f"hallow.e2e.{mode}"},
                "metrics": [{
                    "name": metric_name,
                    "gauge": {
                        "dataPoints": [{
                            "timeUnixNano": str(now_ns),
                            "asDouble": metric_val,
                            "attributes": [{"key": "transport", "value": {"stringValue": mode}}]
                        }]
                    }
                }]
            }]
        }]
    }
    with open(os.path.join(out_dir, f"traces_{mode}.json"), "w", encoding="utf-8") as f:
        f.write(json.dumps(trace_doc) + "\n")
    with open(os.path.join(out_dir, f"logs_{mode}.json"), "w", encoding="utf-8") as f:
        f.write(json.dumps(log_doc) + "\n")
    with open(os.path.join(out_dir, f"metrics_{mode}.json"), "w", encoding="utf-8") as f:
        f.write(json.dumps(metric_doc) + "\n")
PY

cat > "${WORK_DIR}/phase3/otelcol.yaml" <<'YAML'
receivers:
  otlpjsonfile/traces_grpc:
    include: ["/etc/otelcol-data/traces_grpc.json"]
    start_at: beginning
  otlpjsonfile/traces_http_proto:
    include: ["/etc/otelcol-data/traces_http_proto.json"]
    start_at: beginning
  otlpjsonfile/traces_http_json:
    include: ["/etc/otelcol-data/traces_http_json.json"]
    start_at: beginning

  otlpjsonfile/logs_grpc:
    include: ["/etc/otelcol-data/logs_grpc.json"]
    start_at: beginning
  otlpjsonfile/logs_http_proto:
    include: ["/etc/otelcol-data/logs_http_proto.json"]
    start_at: beginning
  otlpjsonfile/logs_http_json:
    include: ["/etc/otelcol-data/logs_http_json.json"]
    start_at: beginning

  otlpjsonfile/metrics_grpc:
    include: ["/etc/otelcol-data/metrics_grpc.json"]
    start_at: beginning
  otlpjsonfile/metrics_http_proto:
    include: ["/etc/otelcol-data/metrics_http_proto.json"]
    start_at: beginning
  otlpjsonfile/metrics_http_json:
    include: ["/etc/otelcol-data/metrics_http_json.json"]
    start_at: beginning

exporters:
  otlp/grpc:
    endpoint: host.docker.internal:14317
    tls:
      insecure: true
  otlphttp/proto:
    endpoint: http://host.docker.internal:14318
    encoding: proto
  otlphttp/json:
    endpoint: http://host.docker.internal:14318
    encoding: json

service:
  telemetry:
    logs:
      level: info
  pipelines:
    traces/grpc:
      receivers: [otlpjsonfile/traces_grpc]
      exporters: [otlp/grpc]
    traces/http_proto:
      receivers: [otlpjsonfile/traces_http_proto]
      exporters: [otlphttp/proto]
    traces/http_json:
      receivers: [otlpjsonfile/traces_http_json]
      exporters: [otlphttp/json]
    logs/grpc:
      receivers: [otlpjsonfile/logs_grpc]
      exporters: [otlp/grpc]
    logs/http_proto:
      receivers: [otlpjsonfile/logs_http_proto]
      exporters: [otlphttp/proto]
    logs/http_json:
      receivers: [otlpjsonfile/logs_http_json]
      exporters: [otlphttp/json]
    metrics/grpc:
      receivers: [otlpjsonfile/metrics_grpc]
      exporters: [otlp/grpc]
    metrics/http_proto:
      receivers: [otlpjsonfile/metrics_http_proto]
      exporters: [otlphttp/proto]
    metrics/http_json:
      receivers: [otlpjsonfile/metrics_http_json]
      exporters: [otlphttp/json]
YAML

cat > "${WORK_DIR}/phase3/prometheus.yml" <<'YAML'
global:
  scrape_interval: 1s
  evaluation_interval: 1s

scrape_configs:
  - job_name: hallow_admin
    static_configs:
      - targets: ["host.docker.internal:19091"]

remote_write:
  - url: http://host.docker.internal:18099/api/v1/write
    queue_config:
      max_samples_per_send: 500
      batch_send_deadline: 1s
YAML

chmod -R a+rX "${WORK_DIR}/phase3"

docker run -d --name hallow-src-e2e-otelcol --network "${NET_NAME}" \
  ${HOST_GW_ARGS[@]+"${HOST_GW_ARGS[@]}"} \
  -v "${WORK_DIR}/phase3/otelcol.yaml:/etc/otelcol-contrib/config.yaml:ro" \
  -v "${WORK_DIR}/phase3/data:/etc/otelcol-data:ro" \
  "${IMG_OTELCOL}" --config=/etc/otelcol-contrib/config.yaml >/dev/null

docker run -d --name hallow-src-e2e-prometheus --network "${NET_NAME}" \
  ${HOST_GW_ARGS[@]+"${HOST_GW_ARGS[@]}"} \
  -v "${WORK_DIR}/phase3/prometheus.yml:/etc/prometheus/prometheus.yml:ro" \
  "${IMG_PROMETHEUS}" --config.file=/etc/prometheus/prometheus.yml >/dev/null

P3_OK=0
P3_REPORT=""
for _ in $(seq 1 40); do
  if P3_REPORT="$(python3 - <<'PY'
import json, time, urllib.parse, urllib.request

def get_json(url):
    with urllib.request.urlopen(url, timeout=5) as r:
        return json.loads(r.read().decode())

# 1. Verify Jaeger traces across all 3 OTLP transports
jaeger_counts = {}
for svc in ("otel-grpc-svc", "otel-http-proto-svc", "otel-http-json-svc"):
    q = urllib.parse.urlencode({"service": svc, "lookback": "1h"})
    d = get_json(f"http://127.0.0.1:16686/api/traces?{q}")
    jaeger_counts[svc] = len(d.get("data") or [])

# 2. Verify Loki logs across all 3 OTLP transports
end_ns = int((time.time() + 300) * 1e9)
start_ns = int((time.time() - 3600) * 1e9)
loki_counts = {}
for svc in ("otel-grpc-svc", "otel-http-proto-svc", "otel-http-json-svc"):
    q = urllib.parse.urlencode({"query": f'{{service="{svc}"}}', "start": start_ns, "end": end_ns, "limit": 100})
    d = get_json(f"http://127.0.0.1:13100/loki/api/v1/query_range?{q}")
    loki_counts[svc] = sum(len(st["values"]) for st in d.get("data", {}).get("result", []))

# 3. Verify VictoriaMetrics metrics from all 3 OTLP transports AND Prometheus Snappy Remote Write
vm_vals = {}
for m in ("otel_grpc_live_gauge", "otel_http_proto_live_gauge", "otel_http_json_live_gauge"):
    q = urllib.parse.urlencode({"query": m})
    d = get_json(f"http://127.0.0.1:18428/api/v1/query?{q}")
    res = d.get("data", {}).get("result", [])
    vm_vals[m] = float(res[0]["value"][1]) if res else None

q_prom = urllib.parse.urlencode({"query": 'up{job="hallow_admin"}'})
d_prom = get_json(f"http://127.0.0.1:18428/api/v1/query?{q_prom}")
prom_up = len(d_prom.get("data", {}).get("result", []))

q_hallow = urllib.parse.urlencode({"query": "hallow_requests_accepted_total"})
d_hallow = get_json(f"http://127.0.0.1:18428/api/v1/query?{q_hallow}")
prom_hallow = len(d_hallow.get("data", {}).get("result", []))

summary = {
    "jaeger": jaeger_counts,
    "loki": loki_counts,
    "vm_otel": vm_vals,
    "vm_prom_rw_up_series": prom_up,
    "vm_prom_rw_hallow_series": prom_hallow,
}
print(json.dumps(summary))

ok = (
    all(v >= 1 for v in jaeger_counts.values())
    and all(v >= 5 for v in loki_counts.values())
    and vm_vals["otel_grpc_live_gauge"] == 101.0
    and vm_vals["otel_http_proto_live_gauge"] == 202.0
    and vm_vals["otel_http_json_live_gauge"] == 303.0
    and prom_up >= 1
    and prom_hallow >= 1
)
raise SystemExit(0 if ok else 1)
PY
  )"; then
    P3_OK=1
    break
  fi
  sleep 1
done

P3_PROM_RW_METRIC="$(curl -sf http://127.0.0.1:19091/metrics | awk '/^hallow_source_events_total\{source="prom_rw"\}/ {print $2}')"
echo "    Phase 3 verification (prom_rw_samples=${P3_PROM_RW_METRIC:-0}): ${P3_REPORT}"
if [[ "${P3_OK}" -ne 1 ]]; then
  echo "FAIL [Phase 3]: One or more real backends missing data: ${P3_REPORT}" >&2
  echo "--- OTel Collector logs ---" >&2
  docker logs hallow-src-e2e-otelcol 2>&1 | tail -n 60 >&2 || true
  echo "--- Prometheus logs ---" >&2
  docker logs hallow-src-e2e-prometheus 2>&1 | tail -n 40 >&2 || true
  echo "--- Jaeger logs ---" >&2
  docker logs hallow-src-e2e-jaeger 2>&1 | tail -n 30 >&2 || true
  echo "--- Hallow logs ---" >&2
  cat "${WORK_DIR}/phase3/hallow.log" >&2 || true
  exit 1
fi

stop_hallow
remove_containers hallow-src-e2e-otelcol hallow-src-e2e-prometheus hallow-src-e2e-jaeger hallow-src-e2e-loki hallow-src-e2e-vm

# ==============================================================================
# PHASE 4: Redpanda + Schema Registry Binary Avro -> Hallow Kafka Source -> Kafka Sink (Zstd)
# ==============================================================================
echo ""
echo "==> [PHASE 4/5] Redpanda + Schema Registry (${IMG_REDPANDA}) Binary Apache Avro -> Hallow Kafka Source -> Kafka Sink (Zstd)"
mkdir -p "${WORK_DIR}/phase4"

docker run -d --name hallow-src-e2e-redpanda --network "${NET_NAME}" \
  -p 127.0.0.1:19092:19092 \
  -p 127.0.0.1:18081:8081 \
  "${IMG_REDPANDA}" \
  redpanda start --smp 1 --memory 512M --overprovisioned \
  --kafka-addr internal://0.0.0.0:9092,external://0.0.0.0:19092 \
  --advertise-kafka-addr internal://127.0.0.1:9092,external://127.0.0.1:19092 \
  --schema-registry-addr 0.0.0.0:8081 \
  --mode dev-container >/dev/null

for _ in $(seq 1 60); do
  if docker exec hallow-src-e2e-redpanda rpk cluster info >/dev/null 2>&1; then
    echo "    redpanda kafka ready (127.0.0.1:19092)"
    break
  fi
  sleep 1
done
wait_http "schema-registry" "http://127.0.0.1:18081/subjects" "hallow-src-e2e-redpanda" 60

docker exec hallow-src-e2e-redpanda rpk topic create avro-in avro-out -p 1 -r 1 >/dev/null

SCHEMA_ID="$(python3 - <<'PY'
import json, urllib.request
schema_str = json.dumps({
    "type": "record",
    "name": "OrderEvent",
    "fields": [
        {"name": "order_id", "type": "string"},
        {"name": "amount", "type": "long"},
    ],
})
payload = json.dumps({"schema": schema_str}).encode()
req = urllib.request.Request(
    "http://127.0.0.1:18081/subjects/avro-in-value/versions",
    data=payload,
    headers={"Content-Type": "application/vnd.schemaregistry.v1+json"},
    method="POST",
)
with urllib.request.urlopen(req, timeout=10) as resp:
    data = json.loads(resp.read().decode())
print(data["id"])
PY
)"
echo "    Registered OrderEvent Avro schema in Redpanda Schema Registry: schema_id=${SCHEMA_ID}"

python3 - "${SCHEMA_ID}" <<'PY' | docker exec -i hallow-src-e2e-redpanda rpk topic produce avro-in -f '%v{hex}\n' >/dev/null
import struct, sys

schema_id = int(sys.argv[1])

def encode_zigzag_long(n: int) -> bytes:
    zz = (n << 1) ^ (n >> 63)
    out = bytearray()
    while (zz & ~0x7F) != 0:
        out.append((zz & 0x7F) | 0x80)
        zz >>= 7
    out.append(zz & 0x7F)
    return bytes(out)

def encode_avro_str(s: str) -> bytes:
    b = s.encode("utf-8")
    return encode_zigzag_long(len(b)) + b

for i in range(10):
    body = encode_avro_str(f"ord-{i:03d}") + encode_zigzag_long(1000 + i)
    frame = b"\x00" + struct.pack(">I", schema_id) + body
    print(frame.hex())
PY
echo "    Produced 10 Confluent wire-framed binary Avro OrderEvent records to topic avro-in"

cat > "${WORK_DIR}/phase4/hallow.toml" <<'TOML'
[ingress]
grpc_addr = "0.0.0.0:14317"
http_addr = "0.0.0.0:14318"
admin_addr = "0.0.0.0:19091"
engine_shards = 2

[hot_export]
enabled = false

[logs]
enabled = false

[sources.kafka]
enabled = true
brokers = ["127.0.0.1:19092"]
topics = ["avro-in"]
consumer_group = "hallow-avro-e2e"
start_offset = "earliest"
value_format = "avro"
schema_registry_url = "http://127.0.0.1:18081"
poll_interval_ms = 100

[destinations]
enabled = true

[[destinations.destinations]]
name = "kafka_avro_out"
kind = "kafka"
brokers = ["127.0.0.1:19092"]
topic = "avro-out"
compression = "zstd"
timeout_ms = 5000

[[destinations.routes]]
name = "avro_route"
match_signal = "logs"
match_service = "*"
targets = ["kafka_avro_out"]
pool_mode = "fanout"
final_route = true
TOML

start_hallow "${WORK_DIR}/phase4/hallow.toml" "${WORK_DIR}/phase4/hallow.log"

P4_KAFKA_METRIC=0
P4_DEST_METRIC=0
for _ in $(seq 1 30); do
  P4_KAFKA_METRIC="$(curl -sf http://127.0.0.1:19091/metrics | awk '/^hallow_source_events_total\{source="kafka"\}/ {print $2}')"
  P4_DEST_METRIC="$(curl -sf http://127.0.0.1:19091/metrics | awk '/^hallow_dest_events_sent_total\{dest="kafka_avro_out",kind="kafka"\}/ {print $2}')"
  if [[ "${P4_KAFKA_METRIC:-0}" -ge 10 && "${P4_DEST_METRIC:-0}" -ge 10 ]]; then
    break
  fi
  sleep 1
done

if [[ "${P4_KAFKA_METRIC:-0}" -lt 10 || "${P4_DEST_METRIC:-0}" -lt 10 ]]; then
  echo "FAIL [Phase 4]: Expected >=10 Kafka Avro records consumed and produced, got kafka_source=${P4_KAFKA_METRIC:-0} kafka_dest=${P4_DEST_METRIC:-0}" >&2
  echo "--- Hallow Kafka metrics ---" >&2
  curl -sf http://127.0.0.1:19091/metrics | grep -E "kafka|rejected|dest_" >&2 || true
  echo "--- Hallow logs ---" >&2
  cat "${WORK_DIR}/phase4/hallow.log" >&2 || true
  exit 1
fi

P4_OUT="$(docker exec hallow-src-e2e-redpanda rpk topic consume avro-out -n 10 -f '%v\n' -o start)"
P4_VERIFY="$(python3 - "${P4_OUT}" <<'PY'
import json, sys
rows = [json.loads(line) for line in sys.argv[1].splitlines() if line.strip()]
got = {(r.get("order_id"), r.get("amount")) for r in rows}
expected = {(f"ord-{i:03d}", 1000 + i) for i in range(10)}
print(f"count={len(rows)} matched={len(got & expected)}/10 sample={rows[0] if rows else None}")
if got != expected or len(rows) != 10:
    raise SystemExit(1)
PY
)" || {
  echo "FAIL [Phase 4]: Avro decoded output mismatch!" >&2
  echo "--- avro-out raw ---" >&2
  printf '%s\n' "${P4_OUT}" >&2
  echo "--- Hallow logs ---" >&2
  cat "${WORK_DIR}/phase4/hallow.log" >&2 || true
  exit 1
}
echo "    Redpanda rpk consume avro-out (Zstd RecordBatch v2): ${P4_VERIFY}"

stop_hallow
remove_containers hallow-src-e2e-redpanda

# ==============================================================================
# PHASE 5: NATS JetStream -> Hallow NATS Source -> Hallow NATS Sink
# ==============================================================================
echo ""
echo "==> [PHASE 5/5] NATS JetStream (${IMG_NATS}) -> Hallow NATS Source (hallow.in) -> Hallow NATS Sink (hallow.out)"
mkdir -p "${WORK_DIR}/phase5"

docker run -d --name hallow-src-e2e-nats --network "${NET_NAME}" \
  -p 127.0.0.1:14222:4222 \
  "${IMG_NATS}" -js >/dev/null

python3 - <<'PY'
import socket, time
for _ in range(40):
    try:
        with socket.create_connection(("127.0.0.1", 14222), timeout=2) as s:
            banner = s.recv(512).decode("utf-8", "ignore")
            if banner.startswith("INFO "):
                print("    nats ready (127.0.0.1:14222)")
                raise SystemExit(0)
    except OSError:
        time.sleep(0.5)
raise SystemExit("ERROR: NATS failed to start on 127.0.0.1:14222")
PY

cat > "${WORK_DIR}/phase5/hallow.toml" <<'TOML'
[ingress]
grpc_addr = "0.0.0.0:14317"
http_addr = "0.0.0.0:14318"
admin_addr = "0.0.0.0:19091"
engine_shards = 2

[hot_export]
enabled = false

[logs]
enabled = false

[sources.nats]
enabled = true
addr = "127.0.0.1:14222"
subjects = ["hallow.in"]
default_service = "nats-live"

[destinations]
enabled = true

[[destinations.destinations]]
name = "nats_sink"
kind = "nats"
endpoint = "127.0.0.1:14222"
topic = "hallow.out"
timeout_ms = 5000

[[destinations.routes]]
name = "nats_route"
match_signal = "logs"
match_service = "*"
targets = ["nats_sink"]
pool_mode = "fanout"
final_route = true
TOML

start_hallow "${WORK_DIR}/phase5/hallow.toml" "${WORK_DIR}/phase5/hallow.log"
# Give Hallow's NATS source subscriber task a brief moment to complete INFO/CONNECT/SUB
sleep 1

P5_VERIFY="$(python3 - <<'PY'
import json, socket, time

class NatsClient:
    def __init__(self, host, port):
        self.sock = socket.create_connection((host, port), timeout=15)
        self.buf = bytearray()
        info = self.read_line()
        assert info.startswith("INFO "), f"unexpected NATS banner: {info!r}"
        self.send(b'CONNECT {"verbose":false,"pedantic":false,"lang":"python"}\r\nPING\r\n')
        assert self.read_line() == "PONG"

    def send(self, data: bytes):
        self.sock.sendall(data)

    def read_line(self) -> str:
        while True:
            idx = self.buf.find(b"\r\n")
            if idx != -1:
                line = bytes(self.buf[:idx]).decode("utf-8")
                del self.buf[:idx + 2]
                return line
            chunk = self.sock.recv(4096)
            if not chunk:
                raise EOFError("NATS connection closed")
            self.buf.extend(chunk)

    def read_payload(self, n: int) -> bytes:
        need = n + 2
        while len(self.buf) < need:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise EOFError("NATS connection closed mid-payload")
            self.buf.extend(chunk)
        payload = bytes(self.buf[:n])
        del self.buf[:need]
        return payload

    def close(self):
        self.sock.close()

sub = NatsClient("127.0.0.1", 14222)
sub.send(b"SUB hallow.out 1\r\nPING\r\n")
assert sub.read_line() == "PONG"

pub = NatsClient("127.0.0.1", 14222)
expected = {f"nats_live_e2e_msg_{i}" for i in range(15)}
for i in range(15):
    msg = f"nats_live_e2e_msg_{i}".encode()
    pub.send(f"PUB hallow.in {len(msg)}\r\n".encode() + msg + b"\r\n")
pub.send(b"PING\r\n")
assert pub.read_line() == "PONG"
pub.close()

received = []
deadline = time.time() + 15
while len(received) < 15 and time.time() < deadline:
    sub.sock.settimeout(max(0.5, deadline - time.time()))
    line = sub.read_line()
    if line == "PING":
        sub.send(b"PONG\r\n")
    elif line.startswith("MSG "):
        parts = line.split()
        nbytes = int(parts[-1])
        raw = sub.read_payload(nbytes)
        received.append(json.loads(raw.decode("utf-8")))
sub.close()

got_bodies = {r.get("body") for r in received}
print(f"received={len(received)} matched={len(got_bodies & expected)}/15 sample={received[0] if received else None}")
if len(received) != 15 or got_bodies != expected:
    raise SystemExit(1)
PY
)" || {
  echo "FAIL [Phase 5]: NATS roundtrip verification failed!" >&2
  echo "--- NATS logs ---" >&2
  docker logs hallow-src-e2e-nats 2>&1 | tail -n 30 >&2 || true
  echo "--- Hallow logs ---" >&2
  cat "${WORK_DIR}/phase5/hallow.log" >&2 || true
  exit 1
}

P5_NATS_IN="$(curl -sf http://127.0.0.1:19091/metrics | awk '/^hallow_source_events_total\{source="nats"\}/ {print $2}')"
P5_NATS_OUT="$(curl -sf http://127.0.0.1:19091/metrics | awk '/^hallow_dest_events_sent_total\{dest="nats_sink",kind="nats"\}/ {print $2}')"
echo "    NATS JetStream hallow.in -> Hallow -> hallow.out: ${P5_VERIFY} (hallow in=${P5_NATS_IN:-0}, out=${P5_NATS_OUT:-0})"

stop_hallow
remove_containers hallow-src-e2e-nats

echo ""
echo "==============================================================================="
echo " ALL 5 REAL-VENDOR SOURCE & WIRE PROTOCOL LIVE E2E PHASES PASSED 100%!"
echo "  - Phase 1 (${IMG_FILEBEAT} -> ${IMG_CLICKHOUSE} RowBinary): ${P1_COUNT} rows, ${P1_EMAIL_LEAKS} email leaks, ${P1_CARD_LEAKS} card leaks"
echo "  - Phase 2 (${IMG_FLUENTBIT} -> ${IMG_OPENSEARCH} _bulk): ${P2_COUNT} docs, 0 ACK errors"
echo "  - Phase 3 (${IMG_OTELCOL} [gRPC/HTTP-Proto/HTTP-JSON] + ${IMG_PROMETHEUS} [Snappy RW] -> ${IMG_JAEGER} + ${IMG_LOKI} + ${IMG_VM}): ${P3_REPORT}"
echo "  - Phase 4 (${IMG_REDPANDA} Avro Schema Registry -> Kafka Zstd): ${P4_VERIFY}"
echo "  - Phase 5 (${IMG_NATS} JetStream hallow.in -> hallow.out): ${P5_VERIFY}"
echo "==============================================================================="
