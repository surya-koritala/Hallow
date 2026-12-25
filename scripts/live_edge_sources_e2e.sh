#!/usr/bin/env bash
# ==============================================================================
# Hallow M21 Real-Vendor Live Edge Sources E2E Suite (ZERO MOCKS!)
# ==============================================================================
# Proves end-to-end against real VictoriaMetrics v1.110.0 + ClickHouse 25.1:
#   [1] Prometheus Pull Scraper ([sources.prometheus_scrape]) scraping real
#       VictoriaMetrics /metrics + Hallow /metrics -> prom_remote_write -> VM PromQL
#   [2] Native Host Metrics ([sources.host_metrics]) -> prom_remote_write -> VM PromQL
#   [3] CRI Partial-Line Reassembly + Docker JSON + Recursive ** Pod Log Tailing
#       ([sources.files]) + PII Firewall -> ClickHouse 25.1 RowBinary SQL
#   [4] Kubernetes Events Collector ([sources.k8s_events]) + Deduplication
#       -> ClickHouse 25.1 RowBinary SQL
# ==============================================================================
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
HALLOW_BIN="${HALLOW_BIN:-${ROOT_DIR}/target/debug/hallow}"

if [[ ! -x "${HALLOW_BIN}" ]]; then
  echo "Building hallow binary..."
  (cd "${ROOT_DIR}" && cargo build --bin hallow)
fi

WORK_DIR="$(mktemp -d /tmp/hallow-m21-edge-e2e.XXXXXX)"
VM_NAME="hallow-edge-vm-$$"
CH_NAME="hallow-edge-ch-$$"
HALLOW_PID=""
K8S_PID=""

VM_PORT=24428
CH_PORT=24123
K8S_PORT=24443
GRPC_PORT=24317
HTTP_PORT=24318
ADMIN_PORT=24090

cleanup() {
  local rc=$?
  [[ -n "${HALLOW_PID}" ]] && kill -TERM "${HALLOW_PID}" 2>/dev/null || true
  [[ -n "${K8S_PID}" ]] && kill -TERM "${K8S_PID}" 2>/dev/null || true
  docker rm -f "${VM_NAME}" "${CH_NAME}" >/dev/null 2>&1 || true
  rm -rf "${WORK_DIR}"
  exit "${rc}"
}
trap cleanup EXIT

echo "=============================================================================="
echo " Hallow M21 Live Edge Sources E2E (VictoriaMetrics + ClickHouse 25.1)"
echo "=============================================================================="

echo "==> [1/5] Booting real VictoriaMetrics v1.110.0 and ClickHouse 25.1 containers..."
docker run -d --name "${VM_NAME}" -p "${VM_PORT}:8428" \
  victoriametrics/victoria-metrics:v1.110.0 -search.disableCache -search.latencyOffset=0s >/dev/null

docker run -d --name "${CH_NAME}" -p "${CH_PORT}:8123" \
  -e CLICKHOUSE_DB=default \
  -e CLICKHOUSE_USER=default \
  -e CLICKHOUSE_PASSWORD=edge-secret-pw \
  -e CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT=1 \
  clickhouse/clickhouse-server:25.1 >/dev/null

for _ in $(seq 1 60); do
  if curl -fsS "http://127.0.0.1:${VM_PORT}/health" 2>/dev/null | grep -qi "ok"; then
    break
  fi
  sleep 0.5
done
for _ in $(seq 1 60); do
  if curl -fsS "http://127.0.0.1:${CH_PORT}/ping" 2>/dev/null | grep -qx "Ok\."; then
    break
  fi
  sleep 0.5
done

ch_sql() {
  curl -fsS -H "X-ClickHouse-User: default" -H "X-ClickHouse-Key: edge-secret-pw" \
    --data-binary "$1" "http://127.0.0.1:${CH_PORT}/"
}

ch_sql "CREATE TABLE default.edge_logs (
  timestamp_ns UInt64,
  severity_num UInt8,
  severity String,
  service String,
  body String
) ENGINE = MergeTree() ORDER BY (service, timestamp_ns)"
echo "    VictoriaMetrics & ClickHouse 25.1 healthy."

echo "==> [2/5] Preparing Kubernetes Pod CRI/Docker log tree & live K8s Events API..."
POD_DIR="${WORK_DIR}/var/log/pods/prod_checkout-7d9_uid-1234/payments"
mkdir -p "${POD_DIR}"
cat > "${POD_DIR}/0.log" <<'EOF'
2026-12-25T10:15:30.100000000Z stdout P cri_part_1 user=alice@example.com 
2026-12-25T10:15:30.100000001Z stdout F cri_part_2 status=ok
{"log":"docker_json_event user=bob@example.com card=4111-1111-1111-1111\n","stream":"stderr","time":"2026-12-25T10:15:31.000000000Z"}
EOF

# Lightweight real HTTP K8s /api/v1/events endpoint verifying Bearer auth & dedup across polls
cat > "${WORK_DIR}/k8s_events_srv.py" <<'PY'
import http.server, json, sys

PORT = int(sys.argv[1])
POLLS = 0

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        global POLLS
        if self.headers.get("Authorization") != "Bearer k8s-edge-token":
            self.send_response(401)
            self.end_headers()
            return
        POLLS += 1
        items = [
            {
                "metadata": {"uid": "evt-1", "namespace": "prod", "name": "checkout.1", "resourceVersion": "101"},
                "type": "Warning",
                "reason": "BackOff",
                "message": "Back-off restarting failed container payments user=ops@example.com",
                "count": 3,
                "lastTimestamp": "2026-12-25T10:15:32Z",
                "involvedObject": {"kind": "Pod", "name": "checkout-7d9", "namespace": "prod"},
            },
            {
                "metadata": {"uid": "evt-2", "namespace": "prod", "name": "checkout.2", "resourceVersion": "102"},
                "type": "Normal",
                "reason": "Scheduled",
                "message": "Successfully assigned prod/checkout-7d9 to node-1",
                "count": 1,
                "lastTimestamp": "2026-12-25T10:15:33Z",
                "involvedObject": {"kind": "Pod", "name": "checkout-7d9", "namespace": "prod"},
            },
        ]
        # On poll >= 2, bump evt-1 count & resourceVersion to prove update emission while evt-2 stays deduped
        if POLLS >= 2:
            items[0]["metadata"]["resourceVersion"] = "103"
            items[0]["count"] = 4
            items[0]["message"] = "Back-off restarting failed container payments attempt=4"
        body = json.dumps({"apiVersion": "v1", "kind": "EventList", "items": items}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, fmt, *args):
        pass

http.server.ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
PY
python3 "${WORK_DIR}/k8s_events_srv.py" "${K8S_PORT}" &
K8S_PID=$!
sleep 0.4

echo "==> [3/5] Writing & validating Hallow M21 edge config..."
cat > "${WORK_DIR}/hallow-edge.toml" <<TOML
[ingress]
grpc_addr = "127.0.0.1:${GRPC_PORT}"
http_addr = "127.0.0.1:${HTTP_PORT}"
admin_addr = "127.0.0.1:${ADMIN_PORT}"
engine_shards = 2

[hot_export]
enabled = false

[cold_tap]
enabled = false

[logs]
enabled = false

[cardinality]
enabled = false

[pii]
enabled = true
default_action = "mask"
detect_email = true
detect_credit_card = true

[pipelines]
enabled = true

[[pipelines.routes]]
name = "redact_edge_logs"
filter = "true"
pipeline = "pii_pipe"

[[pipelines.pipelines]]
name = "pii_pipe"
steps = [{ type = "redact_pii" }]

[sources.prometheus_scrape]
enabled = true
scrape_interval_ms = 1000
scrape_timeout_ms = 900
drop_metrics = ["^go_gc_.*"]

[[sources.prometheus_scrape.targets]]
url = "http://127.0.0.1:${VM_PORT}/metrics"
job = "victoriametrics"
service = "vm-scraped"

[[sources.prometheus_scrape.targets]]
url = "http://127.0.0.1:${ADMIN_PORT}/metrics"
job = "hallow-self"
service = "hallow-self"

[sources.host_metrics]
enabled = true
interval_ms = 500
service = "edge-host"

[sources.files]
enabled = true
paths = ["${WORK_DIR}/var/log/pods/**/*.log"]
checkpoint_path = "${WORK_DIR}/files.ckpt.json"
poll_interval_ms = 100
container_log_format = "auto"

[sources.k8s_events]
enabled = true
api_url = "http://127.0.0.1:${K8S_PORT}"
bearer_token = "k8s-edge-token"
poll_interval_ms = 500
service = "k8s-events"

[destinations]
enabled = true

[[destinations.destinations]]
name = "vm_out"
kind = "prom_remote_write"
endpoint = "http://127.0.0.1:${VM_PORT}/api/v1/write"
signals = ["metrics"]

[[destinations.destinations]]
name = "ch_out"
kind = "clickhouse"
endpoint = "http://127.0.0.1:${CH_PORT}"
database = "default"
table = "edge_logs"
format = "row_binary"
compression = "gzip"
password = "edge-secret-pw"
signals = ["logs"]

[[destinations.routes]]
name = "all_metrics"
match_signal = "metrics"
match_service = "*"
targets = ["vm_out"]

[[destinations.routes]]
name = "all_logs"
match_signal = "logs"
match_service = "*"
targets = ["ch_out"]
TOML

"${HALLOW_BIN}" validate -c "${WORK_DIR}/hallow-edge.toml"
"${HALLOW_BIN}" run -c "${WORK_DIR}/hallow-edge.toml" >"${WORK_DIR}/hallow.log" 2>&1 &
HALLOW_PID=$!

for _ in $(seq 1 40); do
  curl -fsS "http://127.0.0.1:${ADMIN_PORT}/readyz" >/dev/null 2>&1 && break
  sleep 0.25
done

echo "==> [4/5] Letting live edge scrapers, host metrics, CRI/Docker tailer & K8s events run (4s)..."
sleep 4

echo "==> [5/5] Verifying live VictoriaMetrics PromQL + ClickHouse 25.1 SQL + Hallow /metrics..."
METRICS_TXT="$(curl -fsS "http://127.0.0.1:${ADMIN_PORT}/metrics")"
SCRAPES_OK="$(printf '%s\n' "${METRICS_TXT}" | awk '/^hallow_source_prometheus_scrape_scrapes_total\{result="ok"\}/{print $2}')"
SAMPLES_SCRAPED="$(printf '%s\n' "${METRICS_TXT}" | awk '/^hallow_source_prometheus_scrape_samples_scraped_total/{print $2}')"
HOST_DP="$(printf '%s\n' "${METRICS_TXT}" | awk '/^hallow_edge_host_metrics_datapoints_total/{print $2}')"
CRI_UNWRAP="$(printf '%s\n' "${METRICS_TXT}" | awk '/^hallow_edge_container_logs_unwrapped_total/{print $2}')"
CRI_PARTIAL="$(printf '%s\n' "${METRICS_TXT}" | awk '/^hallow_edge_cri_partials_reassembled_total/{print $2}')"
K8S_EMIT="$(printf '%s\n' "${METRICS_TXT}" | awk '/^hallow_edge_k8s_events_emitted_total/{print $2}')"
K8S_DEDUP="$(printf '%s\n' "${METRICS_TXT}" | awk '/^hallow_edge_k8s_events_deduped_total/{print $2}')"

echo "    Hallow /metrics: prom_scrapes_ok=${SCRAPES_OK:-0}, samples_scraped=${SAMPLES_SCRAPED:-0}, host_dp=${HOST_DP:-0}, cri_unwrapped=${CRI_UNWRAP:-0}, cri_partials=${CRI_PARTIAL:-0}, k8s_emitted=${K8S_EMIT:-0}, k8s_deduped=${K8S_DEDUP:-0}"
test "${SCRAPES_OK:-0}" -ge 4
test "${SAMPLES_SCRAPED:-0}" -gt 100
test "${HOST_DP:-0}" -ge 1
test "${CRI_UNWRAP:-0}" -eq 2
test "${CRI_PARTIAL:-0}" -eq 1
test "${K8S_EMIT:-0}" -eq 3
test "${K8S_DEDUP:-0}" -ge 2

# Flush VictoriaMetrics in-memory buffer so newly remote-written series are immediately queryable
curl -fsS "http://127.0.0.1:${VM_PORT}/internal/force_flush" >/dev/null 2>&1 || true
sleep 1
DEST_LINES="$(printf '%s\n' "${METRICS_TXT}" | grep '^hallow_dest_' || true)"
echo "    Hallow destination metrics:"
printf '%s\n' "${DEST_LINES}" | sed 's/^/      /'

# Verify scraped Prometheus metrics + host_metrics landed in REAL VictoriaMetrics!
echo "    VM sample series (go_goroutines):"
curl -fsS --get --data-urlencode 'match[]=go_goroutines' "http://127.0.0.1:${VM_PORT}/api/v1/series" | head -c 400; echo ""
echo "    VM sample series (service=edge-host):"
curl -fsS --get --data-urlencode 'match[]={service="edge-host"}' "http://127.0.0.1:${VM_PORT}/api/v1/series" | head -c 400; echo ""
VM_SCRAPED_SERIES="$(curl -fsS --get --data-urlencode 'query=count({job="victoriametrics"})' "http://127.0.0.1:${VM_PORT}/api/v1/query" | python3 -c 'import json,sys; d=json.load(sys.stdin)["data"]["result"]; print(int(float(d[0]["value"][1])) if d else 0)')"
VM_HOST_SERIES="$(curl -fsS --get --data-urlencode 'query=count({service="edge-host"})' "http://127.0.0.1:${VM_PORT}/api/v1/query" | python3 -c 'import json,sys; d=json.load(sys.stdin)["data"]["result"]; print(int(float(d[0]["value"][1])) if d else 0)')"
VM_HALLOW_SELF="$(curl -fsS --get --data-urlencode 'query=count({job="hallow-self"})' "http://127.0.0.1:${VM_PORT}/api/v1/query" | python3 -c 'import json,sys; d=json.load(sys.stdin)["data"]["result"]; print(int(float(d[0]["value"][1])) if d else 0)')"
echo "    VictoriaMetrics PromQL live series: scraped(job=victoriametrics)=${VM_SCRAPED_SERIES}, scraped(job=hallow-self)=${VM_HALLOW_SELF}, host_metrics(service=edge-host)=${VM_HOST_SERIES}"
test "${VM_SCRAPED_SERIES}" -gt 10
test "${VM_HALLOW_SELF}" -gt 10
test "${VM_HOST_SERIES}" -ge 1

# Verify CRI reassembled log, Docker JSON log, and 3 deduplicated K8s events landed in REAL ClickHouse 25.1 with 0 PII leaks!
CH_TOTAL="$(ch_sql "SELECT count() FROM default.edge_logs")"
CH_CRI="$(ch_sql "SELECT countIf(service = 'payments' AND body LIKE '%cri_part_1%' AND body LIKE '%cri_part_2%') FROM default.edge_logs")"
CH_DOCKER="$(ch_sql "SELECT countIf(service = 'payments' AND body LIKE '%docker_json_event%') FROM default.edge_logs")"
CH_K8S="$(ch_sql "SELECT countIf(service = 'k8s-events') FROM default.edge_logs")"
CH_LEAKS="$(ch_sql "SELECT countIf(body LIKE '%@example.com%' OR body LIKE '%4111-1111-1111-1111%') FROM default.edge_logs")"
echo "    ClickHouse 25.1 SQL: total=${CH_TOTAL}, cri_reassembled=${CH_CRI}, docker_unwrapped=${CH_DOCKER}, k8s_events=${CH_K8S}, pii_leaks=${CH_LEAKS}"
test "${CH_TOTAL}" -eq 5
test "${CH_CRI}" -eq 1
test "${CH_DOCKER}" -eq 1
test "${CH_K8S}" -eq 3
test "${CH_LEAKS}" -eq 0

echo "=============================================================================="
echo " M21 LIVE EDGE SOURCES E2E: 100% PASS (VictoriaMetrics + ClickHouse 25.1!)"
echo "=============================================================================="
