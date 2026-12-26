#!/usr/bin/env bash
set -euo pipefail

# End-to-end live proof:
# Official Rust OpenTelemetry SDK (opentelemetry-otlp 0.33.1)
#   -> Live Hallow (--release)
#      -> Real Jaeger all-in-one:1.60 container (OTLP gRPC :4317, Query API :16686)
#      -> Zstd Parquet Cold Tap (on_backpressure=block) queried directly by real DuckDB SQL

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
WORK_DIR="$(mktemp -d /tmp/hallow-jaeger-demo.XXXXXX)"
COLD_DIR="${WORK_DIR}/cold"
mkdir -p "${COLD_DIR}"

JAEGER_NAME="hallow-demo-jaeger-$$"
JAEGER_OTLP_PORT=14317
JAEGER_UI_PORT=16686
HALLOW_GRPC_PORT=24317
HALLOW_HTTP_PORT=24318
HALLOW_ADMIN_PORT=29090
HALLOW_PID=""

cleanup() {
  if [[ -n "${HALLOW_PID}" ]] && kill -0 "${HALLOW_PID}" 2>/dev/null; then
    kill -TERM "${HALLOW_PID}" 2>/dev/null || true
    wait "${HALLOW_PID}" 2>/dev/null || true
  fi
  docker rm -f "${JAEGER_NAME}" >/dev/null 2>&1 || true
  rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

echo "==> [1/6] Building release Hallow & official OpenTelemetry SDK demo client"
cargo build --release --bin hallow --manifest-path "${ROOT_DIR}/Cargo.toml"
cargo build --release --manifest-path "${ROOT_DIR}/examples/otel-sdk-demo/Cargo.toml"

echo "==> [2/6] Launching real jaegertracing/all-in-one:1.60 container"
docker rm -f "${JAEGER_NAME}" >/dev/null 2>&1 || true
docker run -d --name "${JAEGER_NAME}" \
  -e COLLECTOR_OTLP_ENABLED=true \
  -p "127.0.0.1:${JAEGER_OTLP_PORT}:4317" \
  -p "127.0.0.1:${JAEGER_UI_PORT}:16686" \
  jaegertracing/all-in-one:1.60 >/dev/null

for _ in $(seq 1 40); do
  if curl -sf "http://127.0.0.1:${JAEGER_UI_PORT}/api/services" >/dev/null 2>&1; then
    break
  fi
  sleep 0.25
done
curl -sf "http://127.0.0.1:${JAEGER_UI_PORT}/api/services" >/dev/null

echo "==> [3/6] Starting live Hallow (--release) -> real Jaeger gRPC :${JAEGER_OTLP_PORT} + Cold Parquet"
cat > "${WORK_DIR}/hallow.toml" <<EOF
[ingress]
grpc_addr = "127.0.0.1:${HALLOW_GRPC_PORT}"
http_addr = "127.0.0.1:${HALLOW_HTTP_PORT}"
admin_addr = "127.0.0.1:${HALLOW_ADMIN_PORT}"

[arena]
max_trace_mem = "64MiB"
decision_wait = "400ms"
late_span_window = "1s"

[sampling]
keep_errors = true
keep_http_5xx = true
latency_threshold = "2s"
probabilistic_rate = 0.05

[red_metrics]
enabled = false

[hot_export]
endpoint = "http://127.0.0.1:${JAEGER_OTLP_PORT}"
protocol = "grpc"
batch_max_spans = 256
flush_interval = "200ms"
timeout = "3s"
max_retries = 3

[cold_tap]
enabled = true
destination = "file://${COLD_DIR}"
node_id = "hallow-demo-0"
zstd_level = 3
max_rows = 4096
flush_interval = "500ms"

[cardinality]
enabled = true
max_cardinality_mem = "4MiB"
default_max_label_cardinality = 50
window_interval = "5m"
action = "rewrite_overflow"
allowlist_keys = ["service.name", "route", "deployment.environment"]

[logs]
enabled = true
max_templates = 512
fold_window = "500ms"
EOF

"${ROOT_DIR}/target/release/hallow" run -c "${WORK_DIR}/hallow.toml" > "${WORK_DIR}/hallow.log" 2>&1 &
HALLOW_PID=$!

for _ in $(seq 1 40); do
  if curl -sf "http://127.0.0.1:${HALLOW_ADMIN_PORT}/readyz" >/dev/null 2>&1; then
    break
  fi
  sleep 0.1
done
curl -sf "http://127.0.0.1:${HALLOW_ADMIN_PORT}/readyz" >/dev/null

echo "==> [4/6] Running official OpenTelemetry Rust SDK demo app -> Hallow :${HALLOW_HTTP_PORT}"
SDK_OUT="$(OTEL_EXPORTER_OTLP_ENDPOINT="http://127.0.0.1:${HALLOW_HTTP_PORT}" \
  "${ROOT_DIR}/examples/otel-sdk-demo/target/release/hallow-otel-sdk-demo")"
echo "    SDK emitted: ${SDK_OUT}"

# Wait for Hallow tail-sampling decision window + gRPC flush to Jaeger + cold Parquet flush
sleep 1.6

curl -sf "http://127.0.0.1:${HALLOW_ADMIN_PORT}/metrics" > "${WORK_DIR}/metrics.prom"

# Gracefully stop Hallow so all final Parquet files & summary batches flush cleanly
kill -TERM "${HALLOW_PID}"
wait "${HALLOW_PID}"
HALLOW_PID=""

echo "==> [5/6] Verifying live traces in REAL Jaeger Query API (:16686/api/traces)"
curl -sf "http://127.0.0.1:${JAEGER_UI_PORT}/api/traces?service=checkout-demo&limit=500" > "${WORK_DIR}/jaeger_traces.json"

python3 - "${WORK_DIR}/jaeger_traces.json" "${WORK_DIR}/metrics.prom" <<'PY'
import json, sys

with open(sys.argv[1]) as f:
    data = json.load(f)["data"]

with open(sys.argv[2]) as f:
    prom = f.read()

total_traces = len(data)
total_spans = sum(len(t["spans"]) for t in data)
cats = {"error": 0, "slow": 0, "healthy": 0}
incomplete_traces = 0

for t in data:
    if len(t["spans"]) != 3:
        incomplete_traces += 1
    cat = None
    for sp in t["spans"]:
        for tag in sp.get("tags", []):
            if tag.get("key") == "demo.category":
                cat = tag.get("value")
    if cat in cats:
        cats[cat] += 1

def metric_val(name):
    for line in prom.splitlines():
        if line.startswith(name + " "):
            return int(float(line.split()[-1]))
    return 0

card_breaches = metric_val("hallow_cardinality_active_breaches")
card_quarantined = metric_val("hallow_metrics_attributes_quarantined_total")
logs_ingested = metric_val("hallow_logs_ingested_total")
logs_folded = metric_val("hallow_logs_folded_suppressed_total")

healthy_cut_pct = (1.0 - cats["healthy"] / 170.0) * 100.0
overall_cut_pct = (1.0 - total_traces / 200.0) * 100.0

print(f"    Jaeger traces stored : {total_traces}/200 ({total_spans}/600 spans, {overall_cut_pct:.1f}% hot volume cut)")
print(f"    Jaeger error recall  : {cats['error']}/20 ({cats['error']*100/20:.1f}%)")
print(f"    Jaeger slow recall   : {cats['slow']}/10 ({cats['slow']*100/10:.1f}%)")
print(f"    Jaeger healthy kept  : {cats['healthy']}/170 ({healthy_cut_pct:.1f}% healthy cut)")
print(f"    Incomplete traces    : {incomplete_traces} (all kept traces have full 3/3 spans)")
print(f"    Metrics firewall     : {card_breaches} active breach(es), {card_quarantined} user_id datapoints quarantined")
print(f"    Drain log folder     : {logs_ingested} logs ingested, {logs_folded} duplicates folded ({logs_folded*100/max(logs_ingested,1):.1f}% cut)")

assert cats["error"] == 20, f"Expected 20/20 error traces in Jaeger, got {cats['error']}"
assert cats["slow"] == 10, f"Expected 10/10 slow traces in Jaeger, got {cats['slow']}"
assert incomplete_traces == 0, f"Expected 0 incomplete traces, got {incomplete_traces}"
assert cats["healthy"] <= 30, f"Expected heavy healthy filtering, got {cats['healthy']}/170"
assert card_breaches >= 1 and card_quarantined > 0, "Expected cardinality firewall quarantine on user_id"
assert logs_ingested == 501 and logs_folded >= 490, f"Expected 501 logs ingested & >=490 folded, got {logs_ingested}/{logs_folded}"
PY

echo "==> [6/6] Verifying Cold Parquet (on_backpressure=block) directly with real DuckDB SQL"
if command -v duckdb >/dev/null 2>&1; then
  duckdb -c "
    SELECT
      count(*) AS total_spans,
      count(DISTINCT trace_id) AS distinct_traces,
      count(DISTINCT CASE WHEN status_code = 2 THEN trace_id END) AS error_traces
    FROM read_parquet('${COLD_DIR}/traces/**/*.parquet');
  "
  duckdb -c "
    SELECT
      count(*) AS total_logs,
      count(CASE WHEN severity_number >= 17 THEN 1 END) AS error_logs
    FROM read_parquet('${COLD_DIR}/logs/**/*.parquet');
  "
  SPAN_CNT="$(duckdb -noheader -list -c "SELECT count(*) FROM read_parquet('${COLD_DIR}/traces/**/*.parquet');")"
  LOG_CNT="$(duckdb -noheader -list -c "SELECT count(*) FROM read_parquet('${COLD_DIR}/logs/**/*.parquet');")"
  if [[ "${SPAN_CNT}" != "600" || "${LOG_CNT}" != "501" ]]; then
    echo "ERROR: Expected 600 spans & 501 logs in Cold Parquet, got spans=${SPAN_CNT}, logs=${LOG_CNT}" >&2
    exit 1
  fi
  echo "    DuckDB SQL verified: ${SPAN_CNT}/600 raw spans + ${LOG_CNT}/501 raw logs (100.0% lossless!)"
else
  echo "WARNING: duckdb CLI not found; install with 'brew install duckdb' for SQL verification" >&2
  exit 1
fi

echo "==> SUCCESS: Official OTel SDK -> Hallow -> Real Jaeger + DuckDB Parquet verified 100% end-to-end!"
