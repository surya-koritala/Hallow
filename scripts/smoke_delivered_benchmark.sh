#!/usr/bin/env bash
# Local end-to-end smoke test verifying Hallow's sink-delivered mixed-load benchmarks:
#   Smoke 1 (Fast Sink, JSON + JSON): 3s sustained --mode mixed-load --event-bytes 512
#   Smoke 2 (Fast Sink, RowBinary + JSON, --track-seqs): 20,000 events with 0 missing/dup/PII
#   Smoke 3 (Deliberately Slow Sink, delay_ms=45): proves delivered_eps waits for delivery
#            and drops well below ingest_eps (delivered_eps < ingest_eps * 0.5).
#
# Usage:
#   ./scripts/smoke_delivered_benchmark.sh
#   REBUILD=1 ./scripts/smoke_delivered_benchmark.sh

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

HALLOW_BIN="$ROOT_DIR/target/release/hallow"
BENCHGEN_BIN="$ROOT_DIR/target/release/hallow-benchgen"

if [ ! -x "$HALLOW_BIN" ] || [ ! -x "$BENCHGEN_BIN" ] || [ "${REBUILD:-0}" = "1" ] || [ "$ROOT_DIR/src/bench.rs" -nt "$BENCHGEN_BIN" ]; then
  echo "==> Building release binaries (hallow + hallow-benchgen)..."
  cargo build --release --bin hallow --bin hallow-benchgen
fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/hallow-smoke-delivered.XXXXXX")"
SINK_PID=""
HALLOW_PID=""

cleanup() {
  local rc=$?
  for pid in "$HALLOW_PID" "$SINK_PID"; do
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      wait "$pid" 2>/dev/null || true
    fi
  done
  rm -rf "$TMP_DIR"
  exit "$rc"
}
trap cleanup EXIT

# Allocate 6 distinct free ephemeral loopback ports.
read -r GRPC_PORT HTTP_PORT ADMIN_PORT SYSLOG_PORT HEC_PORT SINK_PORT <<EOF
$(python3 - <<'PY'
import socket
socks = []
ports = []
for _ in range(6):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    ports.append(str(s.getsockname()[1]))
    socks.append(s)
for s in socks:
    s.close()
print(" ".join(ports))
PY
)
EOF

echo "==> Allocated loopback ports: grpc=${GRPC_PORT} http=${HTTP_PORT} admin=${ADMIN_PORT} syslog=${SYSLOG_PORT} hec=${HEC_PORT} sink=${SINK_PORT}"

wait_http_ok() {
  local url="$1"
  local label="$2"
  for _ in $(seq 1 100); do
    if curl -fsS "$url" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.1
  done
  echo "ERROR: timed out waiting for ${label} at ${url}" >&2
  return 1
}

stop_hallow() {
  if [ -n "$HALLOW_PID" ] && kill -0 "$HALLOW_PID" 2>/dev/null; then
    kill "$HALLOW_PID" 2>/dev/null || true
    wait "$HALLOW_PID" 2>/dev/null || true
  fi
  HALLOW_PID=""
}

write_hallow_config() {
  local cfg_path="$1"
  local ch_format="$2"
  local dest_conc="$3"
  local syslog_batch="$4"
  cat > "$cfg_path" <<EOF
[ingress]
grpc_addr = "127.0.0.1:${GRPC_PORT}"
http_addr = "127.0.0.1:${HTTP_PORT}"
admin_addr = "127.0.0.1:${ADMIN_PORT}"
engine_shards = 4
reuse_port = false
max_ingest_queue_bytes = "64MiB"

[hot_export]
enabled = false

[logs]
enabled = false

[pii]
enabled = true
default_action = "mask"
detect_email = true
detect_credit_card = true
detect_ssn = false
detect_aws_key = false
detect_gcp_key = false
detect_github_token = false
detect_jwt = false

[sources.syslog]
enabled = true
udp_addr = ""
tcp_addr = "127.0.0.1:${SYSLOG_PORT}"
batch_max_records = ${syslog_batch}
flush_interval_ms = 20
reuse_port = false

[sources.http]
enabled = true
addr = "127.0.0.1:${HEC_PORT}"
splunk_hec_token = "bench-hec"
reuse_port = false

[destinations]
enabled = true

[[destinations.destinations]]
name = "dest_clickhouse"
kind = "clickhouse"
endpoint = "http://127.0.0.1:${SINK_PORT}"
database = "default"
table = "hallow_logs"
format = "${ch_format}"
concurrency = ${dest_conc}
queue_capacity = 4096
max_queue_bytes = 33554432
max_retries = 2

[[destinations.destinations]]
name = "dest_splunk_hec"
kind = "splunk_hec"
endpoint = "http://127.0.0.1:${SINK_PORT}/services/collector/event"
concurrency = ${dest_conc}
queue_capacity = 4096
max_queue_bytes = 33554432
max_retries = 2

[[destinations.routes]]
name = "mixed_fanout_2way"
match_signal = "logs"
match_service = "*"
targets = ["dest_clickhouse", "dest_splunk_hec"]
pool_mode = "fanout"
final_route = true
EOF
}

start_hallow() {
  local cfg_path="$1"
  local log_path="$2"
  stop_hallow
  "$HALLOW_BIN" run -c "$cfg_path" >"$log_path" 2>&1 &
  HALLOW_PID=$!
  if ! wait_http_ok "http://127.0.0.1:${ADMIN_PORT}/healthz" "hallow"; then
    cat "$log_path" >&2 || true
    exit 1
  fi
}

# Start persistent loopback GroundTruthSink.
"$BENCHGEN_BIN" --mode sink --sink-bind "127.0.0.1:${SINK_PORT}" --drain-wait-ms 300000 \
  >"$TMP_DIR/sink.log" 2>&1 &
SINK_PID=$!
wait_http_ok "http://127.0.0.1:${SINK_PORT}/_bench_stats" "ground-truth sink"

echo ""
echo "================================================================================"
echo "==> Smoke 1 (Fast Sink, JSON + JSON): 3s --mode mixed-load --event-bytes 512"
echo "================================================================================"
write_hallow_config "$TMP_DIR/hallow-smoke1.toml" "json_each_row" 8 512
start_hallow "$TMP_DIR/hallow-smoke1.toml" "$TMP_DIR/hallow-smoke1.log"

SMOKE1_JSON="$TMP_DIR/smoke1.json"
"$BENCHGEN_BIN" --mode mixed-load \
  --syslog-target "127.0.0.1:${SYSLOG_PORT}" \
  --hec-target "http://127.0.0.1:${HEC_PORT}/services/collector/event" \
  --auth-header "Splunk bench-hec" \
  --sink-url "http://127.0.0.1:${SINK_PORT}" \
  --dest-a clickhouse \
  --dest-b splunk_hec \
  --duration-secs 3 \
  --event-bytes 512 \
  --logs-per-batch 256 \
  --concurrency 4 \
  --sink-timeout-secs 60 | tee "$SMOKE1_JSON"

python3 - "$SMOKE1_JSON" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["status"] == "PASS", f"Smoke 1 status != PASS: {d}"
assert d["total_sent"] > 0, "Smoke 1 total_sent == 0"
assert d["dest_a"]["records"] == d["total_sent"], f"dest_a mismatch: {d['dest_a']['records']} vs {d['total_sent']}"
assert d["dest_b"]["records"] == d["total_sent"], f"dest_b mismatch: {d['dest_b']['records']} vs {d['total_sent']}"
assert d["raw_pii_leaks"] == 0, f"PII leak: {d['raw_pii_leaks']}"
assert d["failed_requests"] == 0, f"failed_requests: {d['failed_requests']}"
assert 486.0 <= d["avg_input_bytes"] <= 538.0, f"avg_input_bytes out of +-5% of 512: {d['avg_input_bytes']}"
print(f"[PASS] Smoke 1: total_sent={d['total_sent']} avg_bytes={d['avg_input_bytes']} "
      f"ingest_eps={d['ingest_eps']} delivered_eps={d['delivered_eps']} "
      f"dest_a={d['dest_a']['records']} dest_b={d['dest_b']['records']} pii_leaks={d['raw_pii_leaks']}")
PY

echo ""
echo "================================================================================"
echo "==> Smoke 2 (Fast Sink, RowBinary + JSON, --track-seqs): 20,000 events"
echo "================================================================================"
write_hallow_config "$TMP_DIR/hallow-smoke2.toml" "row_binary" 8 512
start_hallow "$TMP_DIR/hallow-smoke2.toml" "$TMP_DIR/hallow-smoke2.log"

SMOKE2_JSON="$TMP_DIR/smoke2.json"
"$BENCHGEN_BIN" --mode mixed-load \
  --syslog-target "127.0.0.1:${SYSLOG_PORT}" \
  --hec-target "http://127.0.0.1:${HEC_PORT}/services/collector/event" \
  --auth-header "Splunk bench-hec" \
  --sink-url "http://127.0.0.1:${SINK_PORT}" \
  --dest-a clickhouse \
  --dest-b splunk_hec \
  --log-records 20000 \
  --event-bytes 512 \
  --logs-per-batch 256 \
  --concurrency 4 \
  --track-seqs \
  --sink-timeout-secs 60 | tee "$SMOKE2_JSON"

python3 - "$SMOKE2_JSON" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["status"] == "PASS", f"Smoke 2 status != PASS: {d}"
assert d["total_sent"] == 20000, f"expected 20000 sent, got {d['total_sent']}"
for key in ("dest_a", "dest_b"):
    dest = d[key]
    assert dest["records"] == 20000, f"{key} records != 20000: {dest}"
    assert dest["unique_seqs"] == 20000, f"{key} unique_seqs != 20000: {dest}"
    assert dest["missing_seqs"] == 0, f"{key} missing_seqs != 0: {dest}"
    assert dest["duplicate_seqs"] == 0, f"{key} duplicate_seqs != 0: {dest}"
    assert dest["raw_pii_leaks"] == 0, f"{key} raw_pii_leaks != 0: {dest}"
assert d["raw_pii_leaks"] == 0, f"PII leak: {d['raw_pii_leaks']}"
assert d["failed_requests"] == 0, f"failed_requests: {d['failed_requests']}"
print(f"[PASS] Smoke 2: clickhouse RowBinary={d['dest_a']['records']}/20000 "
      f"splunk_hec JSON={d['dest_b']['records']}/20000 "
      f"missing_seqs=0 duplicate_seqs=0 pii_leaks=0 "
      f"ingest_eps={d['ingest_eps']} delivered_eps={d['delivered_eps']}")
PY

echo ""
echo "================================================================================"
echo "==> Smoke 3 (Deliberately Slow Sink, delay_ms=45): proving delivered_eps waits"
echo "================================================================================"
write_hallow_config "$TMP_DIR/hallow-smoke3.toml" "row_binary" 2 128
start_hallow "$TMP_DIR/hallow-smoke3.toml" "$TMP_DIR/hallow-smoke3.log"

SMOKE3_JSON="$TMP_DIR/smoke3.json"
"$BENCHGEN_BIN" --mode mixed-load \
  --syslog-target "127.0.0.1:${SYSLOG_PORT}" \
  --hec-target "http://127.0.0.1:${HEC_PORT}/services/collector/event" \
  --auth-header "Splunk bench-hec" \
  --sink-url "http://127.0.0.1:${SINK_PORT}" \
  --dest-a clickhouse \
  --dest-b splunk_hec \
  --log-records 10000 \
  --event-bytes 512 \
  --logs-per-batch 128 \
  --concurrency 4 \
  --track-seqs \
  --sink-delay-ms 45 \
  --sink-timeout-secs 60 | tee "$SMOKE3_JSON"

python3 - "$SMOKE3_JSON" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["status"] == "PASS", f"Smoke 3 status != PASS: {d}"
assert d["total_sent"] == 10000, f"expected 10000 sent, got {d['total_sent']}"
assert d["dest_a"]["records"] == 10000, f"dest_a mismatch: {d['dest_a']}"
assert d["dest_b"]["records"] == 10000, f"dest_b mismatch: {d['dest_b']}"
assert d["dest_a"]["missing_seqs"] == 0 and d["dest_a"]["duplicate_seqs"] == 0, f"dest_a seqs: {d['dest_a']}"
assert d["dest_b"]["missing_seqs"] == 0 and d["dest_b"]["duplicate_seqs"] == 0, f"dest_b seqs: {d['dest_b']}"
assert d["raw_pii_leaks"] == 0, f"PII leak: {d['raw_pii_leaks']}"
assert d["failed_requests"] == 0, f"failed_requests: {d['failed_requests']}"
ingest_eps = d["ingest_eps"]
delivered_eps = d["delivered_eps"]
ratio = delivered_eps / ingest_eps if ingest_eps > 0 else 1.0
assert delivered_eps < ingest_eps * 0.5, (
    f"expected delivered_eps ({delivered_eps}) < ingest_eps * 0.5 ({ingest_eps * 0.5}); "
    f"ingest_ms={d['ingest_elapsed_ms']} delivered_ms={d['delivered_elapsed_ms']}"
)
print(f"[PASS] Smoke 3 (delay_ms=45): ingest_eps={ingest_eps:.1f} delivered_eps={delivered_eps:.1f} "
      f"(ratio={ratio:.3f} < 0.500; ingest_ms={d['ingest_elapsed_ms']} delivered_ms={d['delivered_elapsed_ms']} "
      f"sink_span_ms={d['sink_receipt_span_ms']})")
PY

echo ""
echo "================================================================================"
echo "==> ALL 3 DELIVERED BENCHMARK SMOKE TESTS PASSED!"
echo "================================================================================"
