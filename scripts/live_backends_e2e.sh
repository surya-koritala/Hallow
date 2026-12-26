#!/usr/bin/env bash
# End-to-end LIVE verification against real ClickHouse, Grafana Loki, Redpanda (Kafka),
# and RustFS (S3-compatible object store) Docker containers:
#   Phase 1: Live Syslog TCP + Splunk HEC ingestion -> PII redaction -> 3-way simultaneous
#            fan-out (ClickHouse gzip JSONEachRow + Loki gzip JSON + Redpanda Zstd RecordBatch v2)
#            + lossless Zstd Parquet archival into real MinIO S3.
#   Phase 2: Real database outage chaos (`docker stop` ClickHouse mid-traffic) -> healthy Loki &
#            Redpanda keep 100% delivery with 0 drops while ClickHouse spills 100% to MinIO S3 DLQ
#            -> `docker start` ClickHouse -> `POST /-/dlq/replay` -> 100% zero-loss SQL recovery!
#   Phase 3: Live `hallow replay` CLI streaming filtered records directly from real MinIO S3
#            Parquet archive into a fresh ClickHouse table.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/hallow-live-backends.XXXXXX")"
HALLOW_PID=""

CONTAINERS=(
  "hallow-live-test-clickhouse"
  "hallow-live-test-loki"
  "hallow-live-test-redpanda"
  "hallow-live-test-s3"
)

cleanup() {
  local rc=$?
  echo ""
  echo "==> Cleaning up Hallow process and temporary live test containers..."
  if [[ -n "${HALLOW_PID}" ]] && kill -0 "${HALLOW_PID}" 2>/dev/null; then
    kill -TERM "${HALLOW_PID}" 2>/dev/null || true
    wait "${HALLOW_PID}" 2>/dev/null || true
  fi
  for c in "${CONTAINERS[@]}"; do
    docker rm -f "${c}" >/dev/null 2>&1 || true
  done
  rm -rf "${WORK_DIR}"
  exit "${rc}"
}
trap cleanup EXIT

echo "==> [0/4] Building release hallow binary..."
cargo build --release --manifest-path "${ROOT_DIR}/Cargo.toml" --bin hallow
HALLOW_BIN="${ROOT_DIR}/target/release/hallow"

# Remove any leftover containers from an interrupted previous run (ONLY our own prefix!)
for c in "${CONTAINERS[@]}"; do
  docker rm -f "${c}" >/dev/null 2>&1 || true
done

echo "==> [1/4] Starting real ClickHouse, Grafana Loki, Redpanda (Kafka), and RustFS (S3)..."
docker run -d --name hallow-live-test-clickhouse \
  -p 127.0.0.1:18123:8123 \
  -e CLICKHOUSE_DB=default \
  -e CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT=1 \
  clickhouse/clickhouse-server:24.8-alpine >/dev/null

docker run -d --name hallow-live-test-loki \
  -p 127.0.0.1:13100:3100 \
  grafana/loki:3.1.1 -config.file=/etc/loki/local-config.yaml >/dev/null

docker run -d --name hallow-live-test-redpanda \
  -p 127.0.0.1:19092:19092 \
  redpandadata/redpanda:v24.2.8 \
  redpanda start --smp 1 --memory 512M --overprovisioned \
  --kafka-addr internal://0.0.0.0:9092,external://0.0.0.0:19092 \
  --advertise-kafka-addr internal://127.0.0.1:9092,external://127.0.0.1:19092 \
  --mode dev-container >/dev/null

docker run -d --name hallow-live-test-s3 \
  -p 127.0.0.1:19000:9000 \
  -e RUSTFS_ACCESS_KEY=minioadmin \
  -e RUSTFS_SECRET_KEY=minioadmin \
  rustfs/rustfs:latest >/dev/null

wait_http() {
  local name="$1"
  local url="$2"
  for _ in $(seq 1 60); do
    if curl -sf "${url}" >/dev/null 2>&1; then
      echo "    ${name} ready (${url})"
      return 0
    fi
    sleep 1
  done
  echo "ERROR: ${name} failed to become ready at ${url}" >&2
  docker logs "hallow-live-test-${name}" | tail -n 40 >&2 || true
  return 1
}

wait_http "clickhouse" "http://127.0.0.1:18123/ping"
wait_http "loki" "http://127.0.0.1:13100/ready"

for _ in $(seq 1 60); do
  if env -u AWS_PROFILE AWS_ACCESS_KEY_ID=minioadmin AWS_SECRET_ACCESS_KEY=minioadmin AWS_DEFAULT_REGION=us-east-1 \
       aws --endpoint-url http://127.0.0.1:19000 s3 ls >/dev/null 2>&1; then
    echo "    s3 (RustFS) ready (http://127.0.0.1:19000)"
    break
  fi
  sleep 1
done

for _ in $(seq 1 60); do
  if docker exec hallow-live-test-redpanda rpk cluster info >/dev/null 2>&1; then
    echo "    redpanda ready (127.0.0.1:19092)"
    break
  fi
  sleep 1
done

echo "==> Initializing ClickHouse tables, Redpanda topic, and S3 buckets..."
curl -sf "http://127.0.0.1:18123/" --data-binary \
  "CREATE TABLE IF NOT EXISTS default.hallow_logs (timestamp_ns UInt64, severity_num UInt8, severity String, service String, body String) ENGINE = MergeTree() ORDER BY (service, timestamp_ns)"
curl -sf "http://127.0.0.1:18123/" --data-binary \
  "CREATE TABLE IF NOT EXISTS default.hallow_replay_logs (timestamp_ns UInt64, severity_num UInt8, severity String, service String, body String) ENGINE = MergeTree() ORDER BY (service, timestamp_ns)"

docker exec hallow-live-test-redpanda rpk topic create hallow-live-events -p 1 -r 1 >/dev/null

# Use AWS CLI strictly against local MinIO (unset AWS_PROFILE so no cloud account is touched)
env -u AWS_PROFILE AWS_ACCESS_KEY_ID=minioadmin AWS_SECRET_ACCESS_KEY=minioadmin AWS_DEFAULT_REGION=us-east-1 \
  aws --endpoint-url http://127.0.0.1:19000 s3 mb s3://hallow-lake >/dev/null
env -u AWS_PROFILE AWS_ACCESS_KEY_ID=minioadmin AWS_SECRET_ACCESS_KEY=minioadmin AWS_DEFAULT_REGION=us-east-1 \
  aws --endpoint-url http://127.0.0.1:19000 s3 mb s3://hallow-dlq >/dev/null

cat > "${WORK_DIR}/hallow.toml" <<'TOML'
[ingress]
grpc_addr = "127.0.0.1:14317"
http_addr = "127.0.0.1:14318"
admin_addr = "127.0.0.1:19090"
engine_shards = 2

[hot_export]
enabled = false

[logs]
enabled = false

[pii]
enabled = true

[cold_tap]
enabled = true
destination = "s3://hallow-lake/prod"
region = "us-east-1"
endpoint = "http://127.0.0.1:19000"
allow_http = true
flush_interval = "500ms"
max_rows = 100

[sources.syslog]
enabled = true
tcp_addr = "127.0.0.1:16514"
udp_addr = ""

[sources.http]
enabled = true
addr = "127.0.0.1:18088"

[destinations]
enabled = true

[[destinations.destinations]]
name = "clickhouse"
kind = "clickhouse"
endpoint = "http://127.0.0.1:18123"
database = "default"
table = "hallow_logs"
compression = "gzip"
max_retries = 0
timeout_ms = 2000
dlq_uri = "s3://hallow-dlq/ch"
dlq_region = "us-east-1"
dlq_endpoint = "http://127.0.0.1:19000"

[[destinations.destinations]]
name = "loki"
kind = "loki"
endpoint = "http://127.0.0.1:13100"
compression = "gzip"
max_retries = 1
timeout_ms = 3000
dlq_uri = "s3://hallow-dlq/loki"
dlq_region = "us-east-1"
dlq_endpoint = "http://127.0.0.1:19000"

[[destinations.destinations]]
name = "redpanda"
kind = "kafka"
brokers = ["127.0.0.1:19092"]
topic = "hallow-live-events"
compression = "zstd"
timeout_ms = 3000
dlq_uri = "s3://hallow-dlq/kafka"
dlq_region = "us-east-1"
dlq_endpoint = "http://127.0.0.1:19000"

[[destinations.routes]]
name = "fanout_all_logs"
match_signal = "logs"
match_service = "*"
targets = ["clickhouse", "loki", "redpanda"]
pool_mode = "fanout"
final_route = true
TOML

echo "==> [2/4] Starting live Hallow process..."
env -u AWS_PROFILE AWS_ACCESS_KEY_ID=minioadmin AWS_SECRET_ACCESS_KEY=minioadmin AWS_DEFAULT_REGION=us-east-1 \
  "${HALLOW_BIN}" run -c "${WORK_DIR}/hallow.toml" >"${WORK_DIR}/hallow.log" 2>&1 &
HALLOW_PID=$!
wait_http "hallow" "http://127.0.0.1:19090/readyz"

echo "==> [PHASE 1] Sending 200 live logs (100 Syslog TCP + 100 Splunk HEC HTTP) with PII..."
python3 - <<'PY'
import socket, time, urllib.request, json
from datetime import datetime, timezone

now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
now_sec = int(time.time())

# 100 RFC 5424 Syslog TCP logs with email + card PII
s = socket.create_connection(("127.0.0.1", 16514), timeout=5)
lines = []
for i in range(100):
    lines.append(f"<131>1 {now_iso} web-01 payments 42 - - phase1_syslog seq={i} user=alice{i}@example.com card=4111-1111-1111-1111\n")
s.sendall("".join(lines).encode())
s.shutdown(socket.SHUT_WR)
s.close()

# 100 Splunk HEC JSON logs with email PII
hec_lines = []
for i in range(100):
    hec_lines.append(json.dumps({
        "time": now_sec,
        "host": "api-02",
        "sourcetype": "checkout",
        "event": f"phase1_hec seq={i} customer=bob{i}@example.com ssn=123-45-6789"
    }))
req = urllib.request.Request(
    "http://127.0.0.1:18088/services/collector/event",
    data=("\n".join(hec_lines)).encode(),
    headers={"Content-Type": "application/json"},
    method="POST",
)
with urllib.request.urlopen(req, timeout=5) as resp:
    assert resp.status == 200, f"HEC status {resp.status}"
print("    Sent 100 Syslog TCP + 100 Splunk HEC HTTP logs cleanly")
PY

sleep 2

echo "==> Verifying PHASE 1 across ALL 4 real backends..."
CH_RES="$(curl -sf "http://127.0.0.1:18123/?query=SELECT+count(),countIf(body+LIKE+'%25@example.com%25'),countIf(body+LIKE+'%254111-1111%25'),countIf(body+LIKE+'%25123-45-6789%25')+FROM+default.hallow_logs")"
echo "    ClickHouse SQL (total, email_leaks, card_leaks, ssn_leaks): ${CH_RES}"
[[ "${CH_RES}" == $'200\t0\t0\t0' ]] || { echo "FAIL: ClickHouse expected 200/0/0/0, got ${CH_RES}" >&2; cat "${WORK_DIR}/hallow.log" >&2; exit 1; }

LOKI_COUNT="$(python3 - <<'PY'
import urllib.request, urllib.parse, json, time
end_ns = int((time.time() + 300) * 1e9)
start_ns = int((time.time() - 3600) * 1e9)
q = urllib.parse.urlencode({"query": '{service=~"payments|checkout"}', "start": start_ns, "end": end_ns, "limit": 1000})
with urllib.request.urlopen(f"http://127.0.0.1:13100/loki/api/v1/query_range?{q}", timeout=5) as r:
    data = json.loads(r.read().decode())
lines = [v[1] for st in data["data"]["result"] for v in st["values"]]
leaks = sum(1 for l in lines if "@example.com" in l or "4111-1111" in l or "123-45-6789" in l)
print(f"{len(lines)} {leaks}")
PY
)"
echo "    Grafana Loki query_range (total, pii_leaks): ${LOKI_COUNT}"
[[ "${LOKI_COUNT}" == "200 0" ]] || { echo "FAIL: Loki expected 200 0, got ${LOKI_COUNT}" >&2; exit 1; }

KAFKA_OUT="$(docker exec hallow-live-test-redpanda rpk topic consume hallow-live-events -n 200 -f '%v\n' -o start)"
KAFKA_CNT="$(printf '%s\n' "${KAFKA_OUT}" | grep -c 'phase1_' || true)"
KAFKA_LEAKS="$(printf '%s\n' "${KAFKA_OUT}" | grep -cE '@example\.com|4111-1111|123-45-6789' || true)"
echo "    Redpanda Kafka Zstd RecordBatch v2 consume (total, pii_leaks): ${KAFKA_CNT} ${KAFKA_LEAKS}"
[[ "${KAFKA_CNT}" == "200" && "${KAFKA_LEAKS}" == "0" ]] || { echo "FAIL: Redpanda expected 200 0, got ${KAFKA_CNT} ${KAFKA_LEAKS}" >&2; exit 1; }

PARQUET_COUNT="$(env -u AWS_PROFILE AWS_ACCESS_KEY_ID=minioadmin AWS_SECRET_ACCESS_KEY=minioadmin AWS_DEFAULT_REGION=us-east-1 \
  aws --endpoint-url http://127.0.0.1:19000 s3 ls --recursive s3://hallow-lake/prod/ | grep -c '\.parquet$' || true)"
echo "    S3 Zstd Parquet files archived: ${PARQUET_COUNT}"
[[ "${PARQUET_COUNT}" -ge 1 ]] || { echo "FAIL: Expected >= 1 Parquet file in MinIO S3" >&2; exit 1; }

echo "==> [PHASE 2] LIVE OUTAGE CHAOS: stopping real ClickHouse container mid-traffic..."
docker stop hallow-live-test-clickhouse >/dev/null

python3 - <<'PY'
import socket
from datetime import datetime, timezone
now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
s = socket.create_connection(("127.0.0.1", 16514), timeout=5)
lines = [f"<131>1 {now_iso} web-01 payments 99 - - outage_batch_marker seq={i} user=carol{i}@example.com\n" for i in range(50)]
s.sendall("".join(lines).encode())
s.shutdown(socket.SHUT_WR)
s.close()
print("    Sent 50 live logs while ClickHouse container is COMPLETELY STOPPED")
PY

sleep 2

LOKI_DURING_OUTAGE="$(python3 - <<'PY'
import urllib.request, urllib.parse, json, time
end_ns = int((time.time() + 300) * 1e9)
start_ns = int((time.time() - 3600) * 1e9)
q = urllib.parse.urlencode({"query": '{service=~"payments|checkout"}', "start": start_ns, "end": end_ns, "limit": 1000})
with urllib.request.urlopen(f"http://127.0.0.1:13100/loki/api/v1/query_range?{q}", timeout=5) as r:
    data = json.loads(r.read().decode())
print(sum(len(st["values"]) for st in data["data"]["result"]))
PY
)"
KAFKA_DURING_OUTAGE="$(docker exec hallow-live-test-redpanda rpk topic consume hallow-live-events -n 250 -f '%v\n' -o start | grep -cE 'phase1_|outage_batch_marker' || true)"
DLQ_OBJS="$(env -u AWS_PROFILE AWS_ACCESS_KEY_ID=minioadmin AWS_SECRET_ACCESS_KEY=minioadmin AWS_DEFAULT_REGION=us-east-1 \
  aws --endpoint-url http://127.0.0.1:19000 s3 ls --recursive s3://hallow-dlq/ch/ | grep -c '\.json$' || true)"
echo "    During ClickHouse outage -> Loki=${LOKI_DURING_OUTAGE}/250, Redpanda=${KAFKA_DURING_OUTAGE}/250, S3 DLQ objects=${DLQ_OBJS}"
[[ "${LOKI_DURING_OUTAGE}" == "250" ]] || { echo "FAIL: Loki dropped events during ClickHouse outage (${LOKI_DURING_OUTAGE})" >&2; exit 1; }
[[ "${KAFKA_DURING_OUTAGE}" == "250" ]] || { echo "FAIL: Redpanda dropped events during ClickHouse outage (${KAFKA_DURING_OUTAGE})" >&2; exit 1; }
[[ "${DLQ_OBJS}" -ge 1 ]] || { echo "FAIL: Expected >= 1 ClickHouse DLQ object in MinIO S3" >&2; exit 1; }

echo "==> Restarting real ClickHouse container & triggering live POST /-/dlq/replay?dest=clickhouse..."
docker start hallow-live-test-clickhouse >/dev/null
wait_http "clickhouse" "http://127.0.0.1:18123/ping"

DLQ_REPLAY_RESP="$(curl -sf -X POST "http://127.0.0.1:19090/-/dlq/replay?dest=clickhouse")"
echo "    POST /-/dlq/replay response: ${DLQ_REPLAY_RESP}"

CH_RECOVERED="$(curl -sf "http://127.0.0.1:18123/?query=SELECT+count(),countIf(body+LIKE+'%25outage_batch_marker%25'),countIf(body+LIKE+'%25@example.com%25')+FROM+default.hallow_logs")"
echo "    ClickHouse SQL after DLQ recovery (total, recovered_outage_rows, pii_leaks): ${CH_RECOVERED}"
[[ "${CH_RECOVERED}" == $'250\t50\t0' ]] || { echo "FAIL: Expected 250/50/0 after DLQ recovery, got ${CH_RECOVERED}" >&2; exit 1; }

echo "==> [PHASE 3] Running live 'hallow replay' CLI directly from real S3 Parquet -> ClickHouse hallow_replay_logs..."
sleep 1
REPLAY_CLI_OUT="$(env -u AWS_PROFILE AWS_ACCESS_KEY_ID=minioadmin AWS_SECRET_ACCESS_KEY=minioadmin AWS_DEFAULT_REGION=us-east-1 \
  "${HALLOW_BIN}" replay \
    --source "s3://hallow-lake/prod" \
    --source-region "us-east-1" \
    --source-endpoint "http://127.0.0.1:19000" \
    --signal logs \
    --service "payments" \
    --regex "outage_batch_marker" \
    --target-kind clickhouse \
    --target-endpoint "http://127.0.0.1:18123" \
    --table "hallow_replay_logs")"
echo "    hallow replay CLI output: ${REPLAY_CLI_OUT}"

CH_REPLAY_CNT="$(curl -sf "http://127.0.0.1:18123/?query=SELECT+count()+FROM+default.hallow_replay_logs")"
echo "    ClickHouse hallow_replay_logs row count: ${CH_REPLAY_CNT}"
[[ "${CH_REPLAY_CNT}" == "50" ]] || { echo "FAIL: Expected 50 replayed rows in ClickHouse, got ${CH_REPLAY_CNT}" >&2; exit 1; }

echo ""
echo "==========================================================================="
echo " ALL LIVE REAL-BACKEND TESTS PASSED 100% (0 MOCKS, 0 DATA LOSS, 0 LEAKS!)"
echo "  - ClickHouse 24.8 (gzip JSONEachRow + real docker stop outage + S3 DLQ): 250/250 rows"
echo "  - Grafana Loki 3.1.1 (gzip JSON push + live LogQL query_range):         250/250 rows"
echo "  - Redpanda v24.2.8 (native Rust Produce v3 Zstd RecordBatch v2 + rpk):    250/250 msgs"
echo "  - RustFS S3 Parquet cold-to-hot 'hallow replay' CLI -> ClickHouse:     50/50 filtered rows"
echo "==========================================================================="
