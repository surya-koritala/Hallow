#!/usr/bin/env bash
# Live real-container E2E verification suite for Hallow resilience, persistence,
# external enrichment, Active-Standby HA failover, OIDC/SAML RBAC, audit chain,
# and cold Zstd Parquet archival + replay.
#
# Uses ONLY real Docker containers (zero mocks):
#   - clickhouse/clickhouse-server:25.1 (127.0.0.1:28123)
#   - redis:7-alpine                    (127.0.0.1:26379)
#   - rustfs/rustfs:latest              (127.0.0.1:29000)
#   - ghcr.io/dexidp/dex:v2.41.1        (127.0.0.1:25556)
#
# Reuses pre-built ./target/release/hallow without invoking cargo.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
HALLOW_BIN="${ROOT_DIR}/target/release/hallow"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/hallow-res-e2e.XXXXXX")"

if [[ ! -x "${HALLOW_BIN}" ]]; then
  echo "ERROR: Expected pre-built release binary at ${HALLOW_BIN}" >&2
  exit 1
fi

# Dedicated host ports isolated from sibling test runs.
CH_PORT=28123
REDIS_PORT=26379
S3_PORT=29000
DEX_PORT=25556
HALLOW_GRPC_PORT=24317
HALLOW_HTTP_PORT=24318
HALLOW_ADMIN_PORT=29090
HALLOW_INTAKE_PORT=28088
LEADER_A_PORT=29095
LEADER_B_PORT=29096

DOCKER_NET="hallow-res-e2e-net"
CH_CONTAINER="hallow-res-e2e-clickhouse"
REDIS_CONTAINER="hallow-res-e2e-redis"
S3_CONTAINER="hallow-res-e2e-s3"
DEX_CONTAINER="hallow-res-e2e-dex"

CONTAINERS=(
  "${CH_CONTAINER}"
  "${REDIS_CONTAINER}"
  "${S3_CONTAINER}"
  "${DEX_CONTAINER}"
)

# Ephemeral runtime-only credentials (no static secrets in source).
S3_ACCESS_KEY="hallow$(openssl rand -hex 6)"
S3_SECRET_KEY="$(openssl rand -hex 16)"
DEX_CLIENT_SECRET="$(openssl rand -hex 16)"
DEX_USER_PASS="$(openssl rand -hex 12)"
SAML_SESSION_SECRET="$(openssl rand -hex 24)"
BUNDLE_SIGNING_SECRET="$(openssl rand -hex 24)"

HALLOW_PID=""
LEADER_A_PID=""
LEADER_B_PID=""

stop_pid() {
  local pid="$1"
  local sig="${2:-TERM}"
  if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
    kill "-${sig}" "${pid}" 2>/dev/null || true
    wait "${pid}" 2>/dev/null || true
  fi
}

cleanup() {
  local rc=$?
  echo ""
  echo "==> Cleaning up Hallow processes, Docker containers, network, and temp dir..."
  stop_pid "${HALLOW_PID}" KILL
  stop_pid "${LEADER_A_PID}" KILL
  stop_pid "${LEADER_B_PID}" KILL
  for c in "${CONTAINERS[@]}"; do
    docker rm -f "${c}" >/dev/null 2>&1 || true
  done
  docker network rm "${DOCKER_NET}" >/dev/null 2>&1 || true
  rm -rf "${WORK_DIR}"
  exit "${rc}"
}
trap cleanup EXIT

aws_s3() {
  env -u AWS_PROFILE \
    AWS_ACCESS_KEY_ID="${S3_ACCESS_KEY}" \
    AWS_SECRET_ACCESS_KEY="${S3_SECRET_KEY}" \
    AWS_DEFAULT_REGION="us-east-1" \
    aws --endpoint-url "http://127.0.0.1:${S3_PORT}" s3 "$@"
}

wait_http() {
  local label="$1"
  local url="$2"
  local max_tries="${3:-60}"
  for _ in $(seq 1 "${max_tries}"); do
    if curl -sf "${url}" >/dev/null 2>&1; then
      echo "    ${label} ready (${url})"
      return 0
    fi
    sleep 0.5
  done
  echo "ERROR: ${label} failed to become ready at ${url}" >&2
  return 1
}

ch_query() {
  local sql="$1"
  curl -sf "http://127.0.0.1:${CH_PORT}/" --data-binary "${sql}"
}

metric_val() {
  local url="$1"
  local pattern="$2"
  curl -sf "${url}" | awk -v pat="${pattern}" 'index($0, pat) == 1 { print $2; found=1; exit } END { if (!found) print 0 }'
}

# Clean any stale resources ONLY in our own namespace before starting.
for c in "${CONTAINERS[@]}"; do
  docker rm -f "${c}" >/dev/null 2>&1 || true
done
docker network rm "${DOCKER_NET}" >/dev/null 2>&1 || true
docker network create "${DOCKER_NET}" >/dev/null

echo "==> [0/5] Starting real Docker services (ClickHouse 25.1, Redis 7, RustFS S3, Dex OIDC)..."
docker run -d --name "${CH_CONTAINER}" --network "${DOCKER_NET}" \
  -p "127.0.0.1:${CH_PORT}:8123" \
  -e CLICKHOUSE_DB=default \
  -e CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT=1 \
  clickhouse/clickhouse-server:25.1 >/dev/null

docker run -d --name "${REDIS_CONTAINER}" --network "${DOCKER_NET}" \
  -p "127.0.0.1:${REDIS_PORT}:6379" \
  redis:7-alpine >/dev/null

docker run -d --name "${S3_CONTAINER}" --network "${DOCKER_NET}" \
  -p "127.0.0.1:${S3_PORT}:9000" \
  -e "RUSTFS_ACCESS_KEY=${S3_ACCESS_KEY}" \
  -e "RUSTFS_SECRET_KEY=${S3_SECRET_KEY}" \
  rustfs/rustfs:latest >/dev/null

DEX_BCRYPT="$(htpasswd -bnBC 10 "" "${DEX_USER_PASS}" | tr -d ':\n' | sed 's/^\$2y\$/$2a$/')"
cat > "${WORK_DIR}/dex.yaml" <<YAML
issuer: http://127.0.0.1:${DEX_PORT}/dex
storage:
  type: memory
web:
  http: 0.0.0.0:5556
oauth2:
  passwordConnector: local
staticClients:
  - id: hallow-leader
    redirectURIs:
      - http://127.0.0.1:${LEADER_A_PORT}/callback
    name: Hallow Leader
    secret: ${DEX_CLIENT_SECRET}
enablePasswordDB: true
staticPasswords:
  - email: "admin@hallow.local"
    hash: "${DEX_BCRYPT}"
    username: "admin"
    userID: "08a8684b-db88-4b73-90a9-3cd1661f5466"
YAML

docker run -d --name "${DEX_CONTAINER}" --network "${DOCKER_NET}" \
  -p "127.0.0.1:${DEX_PORT}:5556" \
  -v "${WORK_DIR}/dex.yaml:/etc/dex/config.yaml:ro" \
  ghcr.io/dexidp/dex:v2.41.1 dex serve /etc/dex/config.yaml >/dev/null

wait_http "clickhouse" "http://127.0.0.1:${CH_PORT}/ping" 90
wait_http "dex-oidc" "http://127.0.0.1:${DEX_PORT}/dex/.well-known/openid-configuration" 60

for _ in $(seq 1 60); do
  if docker exec "${REDIS_CONTAINER}" redis-cli PING 2>/dev/null | grep -qx "PONG"; then
    echo "    redis ready (127.0.0.1:${REDIS_PORT})"
    break
  fi
  sleep 0.5
done

for _ in $(seq 1 60); do
  if aws_s3 ls >/dev/null 2>&1; then
    echo "    rustfs-s3 ready (http://127.0.0.1:${S3_PORT})"
    break
  fi
  sleep 0.5
done

echo "==> Initializing ClickHouse tables and RustFS S3 bucket..."
for tbl in hallow_logs_rb hallow_logs_json hallow_logs_sigkill hallow_logs_redis hallow_logs_replay; do
  ch_query "CREATE TABLE IF NOT EXISTS default.${tbl} (timestamp_ns UInt64, severity_num UInt8, severity String, service String, body String) ENGINE = MergeTree() ORDER BY (service, timestamp_ns)"
done
aws_s3 mb s3://hallow-ha-e2e >/dev/null

# ==============================================================================
# PHASE 1: Real ClickHouse RowBinary vs JSONEachRow + PII Redaction (50,000 logs)
# ==============================================================================
echo ""
echo "==> [PHASE 1] Real ClickHouse RowBinary (25k) vs JSONEachRow (25k) + PII Redaction..."

cat > "${WORK_DIR}/hallow_p1.toml" <<TOML
[ingress]
grpc_addr = "127.0.0.1:${HALLOW_GRPC_PORT}"
http_addr = "127.0.0.1:${HALLOW_HTTP_PORT}"
admin_addr = "127.0.0.1:${HALLOW_ADMIN_PORT}"
engine_shards = 2

[hot_export]
enabled = false

[logs]
enabled = false
batch_max_records = 500

[pii]
enabled = true

[destinations]
enabled = true

[[destinations.destinations]]
name = "ch_rb"
kind = "clickhouse"
endpoint = "http://127.0.0.1:${CH_PORT}"
database = "default"
table = "hallow_logs_rb"
format = "row_binary"
compression = "gzip"
concurrency = 4
max_retries = 2
timeout_ms = 5000
on_backpressure = "block"

[[destinations.destinations]]
name = "ch_json"
kind = "clickhouse"
endpoint = "http://127.0.0.1:${CH_PORT}"
database = "default"
table = "hallow_logs_json"
format = "json_each_row"
compression = "gzip"
concurrency = 4
max_retries = 2
timeout_ms = 5000
on_backpressure = "block"

[[destinations.routes]]
name = "route_rb"
match_signal = "logs"
match_service = "svc_rb"
targets = ["ch_rb"]
pool_mode = "fanout"
final_route = true

[[destinations.routes]]
name = "route_json"
match_signal = "logs"
match_service = "svc_json"
targets = ["ch_json"]
pool_mode = "fanout"
final_route = true
TOML

"${HALLOW_BIN}" run -c "${WORK_DIR}/hallow_p1.toml" >"${WORK_DIR}/hallow_p1.log" 2>&1 &
HALLOW_PID=$!
wait_http "hallow-phase1" "http://127.0.0.1:${HALLOW_ADMIN_PORT}/readyz" 40

python3 - "${HALLOW_HTTP_PORT}" <<'PY'
import json, sys, time, urllib.error, urllib.request

port = int(sys.argv[1])
url = f"http://127.0.0.1:{port}/v1/logs"
base_ns = int(time.time() * 1_000_000_000)

def send_batch(service: str, start_idx: int, count: int):
    recs = []
    for i in range(start_idx, start_idx + count):
        recs.append({
            "timeUnixNano": str(base_ns + i * 1000),
            "severityNumber": 17,
            "severityText": "ERROR",
            "body": {"stringValue": f"phase1 {service} seq={i:06d} user=alice{i}@example.com card=4111-1111-1111-1111 ssn=123-45-6789"},
        })
    payload = json.dumps({
        "resourceLogs": [{
            "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": service}}]},
            "scopeLogs": [{"logRecords": recs}],
        }]
    }).encode()
    for attempt in range(200):
        req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                if resp.status == 200:
                    return
        except urllib.error.HTTPError as e:
            if e.code == 429:
                time.sleep(0.02)
                continue
            raise
    raise RuntimeError(f"exhausted retries sending {service} batch {start_idx}")

t0 = time.monotonic()
for svc in ("svc_rb", "svc_json"):
    for start in range(1, 25001, 500):
        send_batch(svc, start, 500)
elapsed = time.monotonic() - t0
print(f"    Streamed 25,000 RowBinary + 25,000 JSONEachRow logs in {elapsed:.2f}s")
PY

for _ in $(seq 1 60); do
  RB_CNT="$(ch_query "SELECT count() FROM default.hallow_logs_rb")"
  JS_CNT="$(ch_query "SELECT count() FROM default.hallow_logs_json")"
  if [[ "${RB_CNT}" == "25000" && "${JS_CNT}" == "25000" ]]; then
    break
  fi
  sleep 0.5
done

RB_CHECK="$(ch_query "SELECT count(), countIf(timestamp_ns > 0), countIf(severity = 'ERROR' AND severity_num = 17), countIf(body LIKE '%@example.com%' OR body LIKE '%4111-1111%' OR body LIKE '%123-45-6789%') FROM default.hallow_logs_rb")"
JS_CHECK="$(ch_query "SELECT count(), countIf(timestamp_ns > 0), countIf(severity = 'ERROR' AND severity_num = 17), countIf(body LIKE '%@example.com%' OR body LIKE '%4111-1111%' OR body LIKE '%123-45-6789%') FROM default.hallow_logs_json")"
echo "    ClickHouse RowBinary   (count, ts>0, sev=ERROR, pii_leaks): ${RB_CHECK}"
echo "    ClickHouse JSONEachRow (count, ts>0, sev=ERROR, pii_leaks): ${JS_CHECK}"
[[ "${RB_CHECK}" == $'25000\t25000\t25000\t0' ]] || { echo "FAIL Phase 1 RowBinary: ${RB_CHECK}" >&2; cat "${WORK_DIR}/hallow_p1.log" >&2; exit 1; }
[[ "${JS_CHECK}" == $'25000\t25000\t25000\t0' ]] || { echo "FAIL Phase 1 JSONEachRow: ${JS_CHECK}" >&2; cat "${WORK_DIR}/hallow_p1.log" >&2; exit 1; }

stop_pid "${HALLOW_PID}" TERM
HALLOW_PID=""

# ==============================================================================
# PHASE 2: 100,000-Event Vendor Outage + SIGKILL Zero-Loss Persistent Disk Buffer
# ==============================================================================
echo ""
echo "==> [PHASE 2] 100,000-Event Live ClickHouse Outage + SIGKILL Zero-Loss FIFO Disk WAL..."
WAL_DIR="${WORK_DIR}/wal_sigkill"
mkdir -p "${WAL_DIR}"

cat > "${WORK_DIR}/hallow_p2.toml" <<TOML
[ingress]
grpc_addr = "127.0.0.1:${HALLOW_GRPC_PORT}"
http_addr = "127.0.0.1:${HALLOW_HTTP_PORT}"
admin_addr = "127.0.0.1:${HALLOW_ADMIN_PORT}"
engine_shards = 1

[hot_export]
enabled = false

[logs]
enabled = false
batch_max_records = 500

[destinations]
enabled = true

[[destinations.destinations]]
name = "ch_sigkill"
kind = "clickhouse"
endpoint = "http://127.0.0.1:${CH_PORT}"
database = "default"
table = "hallow_logs_sigkill"
format = "row_binary"
compression = "gzip"
concurrency = 2
queue_capacity = 512
max_retries = 0
timeout_ms = 1000
on_backpressure = "block"
wal_mode = "on_backpressure"
wal_dir = "${WAL_DIR}"
wal_max_bytes = "2GiB"
wal_segment_bytes = "4MiB"
wal_sync_mode = "fsync"
circuit_breaker_failures = 2
circuit_breaker_cooldown_ms = 500

[[destinations.routes]]
name = "route_sigkill"
match_signal = "logs"
match_service = "*"
targets = ["ch_sigkill"]
pool_mode = "fanout"
final_route = true
TOML

"${HALLOW_BIN}" run -c "${WORK_DIR}/hallow_p2.toml" >"${WORK_DIR}/hallow_p2_run1.log" 2>&1 &
HALLOW_PID=$!
wait_http "hallow-phase2-run1" "http://127.0.0.1:${HALLOW_ADMIN_PORT}/readyz" 40

send_seq_range() {
  local start_seq="$1"
  local end_seq="$2"
  python3 - "${HALLOW_HTTP_PORT}" "${start_seq}" "${end_seq}" <<'PY'
import json, sys, time, urllib.error, urllib.request

port = int(sys.argv[1])
start_seq = int(sys.argv[2])
end_seq = int(sys.argv[3])
url = f"http://127.0.0.1:{port}/v1/logs"
base_ns = int(time.time() * 1_000_000_000)

batch_size = 500
for bstart in range(start_seq, end_seq + 1, batch_size):
    bend = min(bstart + batch_size - 1, end_seq)
    recs = [{
        "timeUnixNano": str(base_ns + i * 100),
        "severityNumber": 9,
        "severityText": "INFO",
        "body": {"stringValue": f"sigkill_e2e seq={i:06d} payload=durable-fifo-wal"},
    } for i in range(bstart, bend + 1)]
    payload = json.dumps({
        "resourceLogs": [{
            "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "sigkill_svc"}}]},
            "scopeLogs": [{"logRecords": recs}],
        }]
    }).encode()
    for _ in range(500):
        req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                if resp.status == 200:
                    break
        except urllib.error.HTTPError as e:
            if e.code == 429:
                time.sleep(0.02)
                continue
            raise
    else:
        raise RuntimeError(f"exhausted retries on batch {bstart}..{bend}")
PY
}

echo "    [2a] Streaming seq=000001..030000 while ClickHouse is UP..."
send_seq_range 1 30000
for _ in $(seq 1 40); do
  PRE_OUTAGE_ROWS="$(ch_query "SELECT count() FROM default.hallow_logs_sigkill")"
  if [[ "${PRE_OUTAGE_ROWS}" -gt 0 ]]; then
    break
  fi
  sleep 0.25
done
PRE_OUTAGE_ROWS="$(ch_query "SELECT count() FROM default.hallow_logs_sigkill")"
echo "    Pre-outage rows verified in ClickHouse: ${PRE_OUTAGE_ROWS}"
[[ "${PRE_OUTAGE_ROWS}" -gt 0 ]] || { echo "FAIL Phase 2: expected rows in ClickHouse before outage" >&2; exit 1; }

echo "    [2b] Stopping real ClickHouse container mid-stream..."
docker stop "${CH_CONTAINER}" >/dev/null

echo "    [2c] Streaming seq=030001..070000 while ClickHouse is DOWN..."
send_seq_range 30001 70000

# Wait until all 140 batches (70,000 / 500) have either been delivered pre-outage or fsync'd to WAL.
CB_OPEN=0
WAL_BYTES_PRE_KILL=0
SPILLED_PRE_KILL=0
SENT_BATCHES_PRE_KILL=0
for _ in $(seq 1 80); do
  CB_OPEN="$(metric_val "http://127.0.0.1:${HALLOW_ADMIN_PORT}/metrics" 'hallow_dest_circuit_open{dest="ch_sigkill",kind="clickhouse"}')"
  WAL_BYTES_PRE_KILL="$(metric_val "http://127.0.0.1:${HALLOW_ADMIN_PORT}/metrics" 'hallow_dest_disk_buffer_bytes{dest="ch_sigkill",kind="clickhouse"}')"
  SPILLED_PRE_KILL="$(metric_val "http://127.0.0.1:${HALLOW_ADMIN_PORT}/metrics" 'hallow_dest_disk_buffer_spilled_total{dest="ch_sigkill",kind="clickhouse"}')"
  SENT_BATCHES_PRE_KILL="$(metric_val "http://127.0.0.1:${HALLOW_ADMIN_PORT}/metrics" 'hallow_dest_batches_sent_total{dest="ch_sigkill",kind="clickhouse"}')"
  if [[ "${CB_OPEN}" == "1" && "${WAL_BYTES_PRE_KILL}" -gt 0 && $((SENT_BATCHES_PRE_KILL + SPILLED_PRE_KILL)) -ge 140 ]]; then
    break
  fi
  sleep 0.25
done
# Allow any in-flight delivery failure to finish fsyncing to WAL before SIGKILL.
sleep 0.5
CB_OPEN="$(metric_val "http://127.0.0.1:${HALLOW_ADMIN_PORT}/metrics" 'hallow_dest_circuit_open{dest="ch_sigkill",kind="clickhouse"}')"
WAL_BYTES_PRE_KILL="$(metric_val "http://127.0.0.1:${HALLOW_ADMIN_PORT}/metrics" 'hallow_dest_disk_buffer_bytes{dest="ch_sigkill",kind="clickhouse"}')"
SPILLED_PRE_KILL="$(metric_val "http://127.0.0.1:${HALLOW_ADMIN_PORT}/metrics" 'hallow_dest_disk_buffer_spilled_total{dest="ch_sigkill",kind="clickhouse"}')"
echo "    Pre-SIGKILL metrics: circuit_open=${CB_OPEN}, disk_buffer_bytes=${WAL_BYTES_PRE_KILL}, batches_sent=${SENT_BATCHES_PRE_KILL}, wal_spilled=${SPILLED_PRE_KILL}"
[[ "${CB_OPEN}" == "1" ]] || { echo "FAIL Phase 2: expected circuit_open=1, got ${CB_OPEN}" >&2; exit 1; }
[[ "${WAL_BYTES_PRE_KILL}" -gt 0 ]] || { echo "FAIL Phase 2: expected disk_buffer_bytes > 0" >&2; exit 1; }

echo "    [2d] Hard-crashing Hallow with kill -9 (SIGKILL) while ClickHouse is STILL DOWN..."
kill -9 "${HALLOW_PID}"
wait "${HALLOW_PID}" 2>/dev/null || true
HALLOW_PID=""

WAL_FILES_CNT="$(find "${WAL_DIR}" -maxdepth 1 -name 'seg-*.wal' | wc -l | tr -d ' ')"
echo "    WAL segment files surviving SIGKILL on disk: ${WAL_FILES_CNT}"
[[ "${WAL_FILES_CNT}" -ge 1 ]] || { echo "FAIL Phase 2: no seg-*.wal files found in ${WAL_DIR}" >&2; exit 1; }

echo "    [2e] Restarting Hallow with same wal_dir (ClickHouse still DOWN)..."
"${HALLOW_BIN}" run -c "${WORK_DIR}/hallow_p2.toml" >"${WORK_DIR}/hallow_p2_run2.log" 2>&1 &
HALLOW_PID=$!
wait_http "hallow-phase2-run2" "http://127.0.0.1:${HALLOW_ADMIN_PORT}/readyz" 40

WAL_BYTES_ON_RESTART="$(metric_val "http://127.0.0.1:${HALLOW_ADMIN_PORT}/metrics" 'hallow_dest_disk_buffer_bytes{dest="ch_sigkill",kind="clickhouse"}')"
echo "    Immediate post-restart disk_buffer_bytes: ${WAL_BYTES_ON_RESTART}"
[[ "${WAL_BYTES_ON_RESTART}" -gt 0 ]] || { echo "FAIL Phase 2: expected disk_buffer_bytes > 0 immediately on restart" >&2; exit 1; }

echo "    [2f] Streaming remaining seq=070001..100000, then restarting real ClickHouse..."
send_seq_range 70001 100000

docker start "${CH_CONTAINER}" >/dev/null
wait_http "clickhouse-recovered" "http://127.0.0.1:${CH_PORT}/ping" 90

echo "    [2g] Waiting for WAL drain to 0 bytes and circuit breaker close..."
WAL_BYTES_FINAL=1
CB_FINAL=1
for _ in $(seq 1 120); do
  WAL_BYTES_FINAL="$(metric_val "http://127.0.0.1:${HALLOW_ADMIN_PORT}/metrics" 'hallow_dest_disk_buffer_bytes{dest="ch_sigkill",kind="clickhouse"}')"
  CB_FINAL="$(metric_val "http://127.0.0.1:${HALLOW_ADMIN_PORT}/metrics" 'hallow_dest_circuit_open{dest="ch_sigkill",kind="clickhouse"}')"
  if [[ "${WAL_BYTES_FINAL}" == "0" && "${CB_FINAL}" == "0" ]]; then
    CUR_DISTINCT="$(ch_query "SELECT countDistinct(extract(body, 'seq=([0-9]+)')) FROM default.hallow_logs_sigkill")"
    if [[ "${CUR_DISTINCT}" == "100000" ]]; then
      break
    fi
  fi
  sleep 0.5
done

SIGKILL_DISTINCT="$(ch_query "SELECT countDistinct(extract(body, 'seq=([0-9]+)')) FROM default.hallow_logs_sigkill")"
SIGKILL_TOTAL="$(ch_query "SELECT count() FROM default.hallow_logs_sigkill")"
WAL_REPLAYED="$(metric_val "http://127.0.0.1:${HALLOW_ADMIN_PORT}/metrics" 'hallow_dest_disk_buffer_replayed_total{dest="ch_sigkill",kind="clickhouse"}')"
echo "    Post-recovery: distinct_seqs=${SIGKILL_DISTINCT}/100000, total_rows=${SIGKILL_TOTAL}, wal_bytes=${WAL_BYTES_FINAL}, circuit_open=${CB_FINAL}, wal_replayed_batches=${WAL_REPLAYED}"
[[ "${WAL_BYTES_FINAL}" == "0" ]] || { echo "FAIL Phase 2: WAL did not drain to 0 (${WAL_BYTES_FINAL})" >&2; exit 1; }
[[ "${CB_FINAL}" == "0" ]] || { echo "FAIL Phase 2: circuit breaker did not close (${CB_FINAL})" >&2; exit 1; }
[[ "${SIGKILL_DISTINCT}" == "100000" ]] || { echo "FAIL Phase 2: expected EXACT 100000 distinct seqs, got ${SIGKILL_DISTINCT}" >&2; exit 1; }

stop_pid "${HALLOW_PID}" TERM
HALLOW_PID=""

# ==============================================================================
# PHASE 3: Real Redis 7 enrich_redis Cache Hit + Live Outage Circuit Breaker
# ==============================================================================
echo ""
echo "==> [PHASE 3] Real Redis 7 enrich_redis Hit + Live Outage Circuit Breaker..."
docker exec "${REDIS_CONTAINER}" redis-cli SET "tier:acct-42" "enterprise" >/dev/null
REDIS_VAL="$(docker exec "${REDIS_CONTAINER}" redis-cli GET "tier:acct-42")"
echo "    Seeded Redis: tier:acct-42 -> ${REDIS_VAL}"
[[ "${REDIS_VAL}" == "enterprise" ]] || { echo "FAIL Phase 3: Redis seed failed" >&2; exit 1; }

cat > "${WORK_DIR}/hallow_p3.toml" <<TOML
[ingress]
grpc_addr = "127.0.0.1:${HALLOW_GRPC_PORT}"
http_addr = "127.0.0.1:${HALLOW_HTTP_PORT}"
admin_addr = "127.0.0.1:${HALLOW_ADMIN_PORT}"
engine_shards = 1

[hot_export]
enabled = false

[logs]
enabled = false
batch_max_records = 100

[lookups]
[[lookups.redis]]
name = "redis_tier"
addr = "127.0.0.1:${REDIS_PORT}"
mode = "get"
timeout_ms = 250
max_entries = 4096
ttl_ms = 60000
negative_ttl_ms = 5000
failure_threshold = 2
cooldown_ms = 30000

[pipelines]
enabled = true

[[pipelines.routes]]
name = "redis_enrich_route"
filter = 'service == "svc_redis"'
pipeline = "redis_enrich_pipe"
output = "default"
final_route = true

[[pipelines.pipelines]]
name = "redis_enrich_pipe"
steps = [
  { type = "parse_json" },
  { type = "eval", field = "redis_key", expr = "concat('tier:', account_id)" },
  { type = "enrich_redis", conn = "redis_tier", key_field = "redis_key", prefix = "customer." },
  { type = "rename", from = "customer.value", to = "customer.tier" },
  { type = "serialize_json" }
]

[destinations]
enabled = true

[[destinations.destinations]]
name = "ch_redis"
kind = "clickhouse"
endpoint = "http://127.0.0.1:${CH_PORT}"
database = "default"
table = "hallow_logs_redis"
format = "json_each_row"
compression = "gzip"
concurrency = 2
max_retries = 2
timeout_ms = 3000
on_backpressure = "block"

[[destinations.routes]]
name = "route_redis"
match_signal = "logs"
match_service = "svc_redis"
targets = ["ch_redis"]
pool_mode = "fanout"
final_route = true
TOML

"${HALLOW_BIN}" run -c "${WORK_DIR}/hallow_p3.toml" >"${WORK_DIR}/hallow_p3.log" 2>&1 &
HALLOW_PID=$!
wait_http "hallow-phase3" "http://127.0.0.1:${HALLOW_ADMIN_PORT}/readyz" 40

python3 - "${HALLOW_HTTP_PORT}" <<'PY'
import json, sys, time, urllib.request

port = int(sys.argv[1])
url = f"http://127.0.0.1:{port}/v1/logs"
now_ns = int(time.time() * 1_000_000_000)

def send(records):
    payload = json.dumps({
        "resourceLogs": [{
            "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "svc_redis"}}]},
            "scopeLogs": [{"logRecords": records}],
        }]
    }).encode()
    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=10) as resp:
        assert resp.status == 200

# 1 warm-up miss triggers non-blocking background Redis GET tier:acct-42 -> cache fill
send([{
    "timeUnixNano": str(now_ns),
    "severityNumber": 9,
    "severityText": "INFO",
    "body": {"stringValue": json.dumps({"account_id": "acct-42", "phase": "warmup"})},
}])
time.sleep(0.5)

# 50 cache-hit events referencing acct-42
hits = [{
    "timeUnixNano": str(now_ns + i * 1000),
    "severityNumber": 9,
    "severityText": "INFO",
    "body": {"stringValue": json.dumps({"account_id": "acct-42", "phase": "redis_hit", "seq": i})},
} for i in range(1, 51)]
send(hits)
PY

for _ in $(seq 1 40); do
  REDIS_HIT_ROWS="$(ch_query "SELECT countIf(body LIKE '%\"phase\":\"redis_hit\"%' AND body LIKE '%\"customer.tier\":\"enterprise\"%') FROM default.hallow_logs_redis")"
  if [[ "${REDIS_HIT_ROWS}" == "50" ]]; then
    break
  fi
  sleep 0.25
done
REDIS_CACHE_HITS="$(metric_val "http://127.0.0.1:${HALLOW_ADMIN_PORT}/metrics" 'hallow_async_enrich_cache_hits_total')"
echo "    Redis enriched rows with customer.tier=enterprise: ${REDIS_HIT_ROWS}/50 (cache_hits=${REDIS_CACHE_HITS})"
[[ "${REDIS_HIT_ROWS}" == "50" ]] || { echo "FAIL Phase 3: expected 50 enriched rows in ClickHouse, got ${REDIS_HIT_ROWS}" >&2; ch_query "SELECT body FROM default.hallow_logs_redis LIMIT 5" >&2; exit 1; }

echo "    Stopping real Redis container and streaming 500 more events..."
docker stop "${REDIS_CONTAINER}" >/dev/null

python3 - "${HALLOW_HTTP_PORT}" <<'PY'
import json, sys, time, urllib.request

port = int(sys.argv[1])
url = f"http://127.0.0.1:{port}/v1/logs"
now_ns = int(time.time() * 1_000_000_000)

def send(records):
    payload = json.dumps({
        "resourceLogs": [{
            "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "svc_redis"}}]},
            "scopeLogs": [{"logRecords": records}],
        }]
    }).encode()
    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=10) as resp:
        assert resp.status == 200

# Send first 10 uncached keys individually with brief pacing so background fetches hit failure_threshold=2 and open circuit
for i in range(1, 11):
    send([{
        "timeUnixNano": str(now_ns + i * 1000),
        "severityNumber": 9,
        "severityText": "INFO",
        "body": {"stringValue": json.dumps({"account_id": f"outage-{i}", "phase": "redis_outage", "seq": i})},
    }])
    if i <= 4:
        time.sleep(0.15)

# Send remaining 490 events in batches of 50 while Redis circuit breaker is OPEN
for bstart in range(11, 501, 50):
    bend = min(bstart + 49, 500)
    recs = [{
        "timeUnixNano": str(now_ns + i * 1000),
        "severityNumber": 9,
        "severityText": "INFO",
        "body": {"stringValue": json.dumps({"account_id": f"outage-{i}", "phase": "redis_outage", "seq": i})},
    } for i in range(bstart, bend + 1)]
    send(recs)
PY

for _ in $(seq 1 40); do
  REDIS_OUTAGE_ROWS="$(ch_query "SELECT countIf(body LIKE '%\"phase\":\"redis_outage\"%') FROM default.hallow_logs_redis")"
  if [[ "${REDIS_OUTAGE_ROWS}" == "500" ]]; then
    break
  fi
  sleep 0.25
done
REDIS_BACKEND_ERRS="$(metric_val "http://127.0.0.1:${HALLOW_ADMIN_PORT}/metrics" 'hallow_async_enrich_backend_errors_total')"
REDIS_CB_SKIPS="$(metric_val "http://127.0.0.1:${HALLOW_ADMIN_PORT}/metrics" 'hallow_async_enrich_circuit_open_skips_total')"
echo "    Redis outage delivery: ${REDIS_OUTAGE_ROWS}/500 rows (0 drops), backend_errors=${REDIS_BACKEND_ERRS}, circuit_open_skips=${REDIS_CB_SKIPS}"
[[ "${REDIS_OUTAGE_ROWS}" == "500" ]] || { echo "FAIL Phase 3: expected 500/500 outage rows, got ${REDIS_OUTAGE_ROWS}" >&2; exit 1; }
[[ "${REDIS_BACKEND_ERRS}" -ge 2 ]] || { echo "FAIL Phase 3: expected backend_errors >= 2, got ${REDIS_BACKEND_ERRS}" >&2; exit 1; }
[[ "${REDIS_CB_SKIPS}" -gt 0 ]] || { echo "FAIL Phase 3: expected circuit_open_skips > 0, got ${REDIS_CB_SKIPS}" >&2; exit 1; }

stop_pid "${HALLOW_PID}" TERM
HALLOW_PID=""

# ==============================================================================
# PHASE 4: 2-Node HA Leader (RustFS S3 CAS) SIGKILL Failover + Real Dex OIDC +
#          Real SAML 2.0 RSA-SHA256 Signed ACS + Hash-Chained Audit Verify
# ==============================================================================
echo ""
echo "==> [PHASE 4] 2-Node S3 HA Leader SIGKILL Failover + Real Dex OIDC + Real SAML 2.0 RSA-SHA256 + Audit..."

# Generate real RSA-2048 X.509 IdP keypair & self-signed cert via openssl for SAML 2.0 XML-DSig.
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "${WORK_DIR}/idp-key.pem" >/dev/null 2>&1
openssl req -x509 -new -key "${WORK_DIR}/idp-key.pem" -days 1 -subj "/CN=hallow-live-saml-idp" -out "${WORK_DIR}/idp-cert.pem" >/dev/null 2>&1

mkdir -p "${WORK_DIR}/leader_a_data" "${WORK_DIR}/leader_b_data"

write_leader_cfg() {
  local path="$1"
  local port="$2"
  local node_id="$3"
  local data_dir="$4"
  cat > "${path}" <<TOML
bind_addr = "127.0.0.1:${port}"
data_dir = "${data_dir}"
signing_secret = "${BUNDLE_SIGNING_SECRET}"

[ha]
enabled = true
store_uri = "s3://hallow-ha-e2e/ha"
region = "us-east-1"
endpoint = "http://127.0.0.1:${S3_PORT}"
allow_http = true
node_id = "${node_id}"
advertise_url = "http://127.0.0.1:${port}"
lease_ttl_ms = 2000
renew_interval_ms = 500

[auth.jwt]
enabled = true
jwks_url = "http://127.0.0.1:${DEX_PORT}/dex/keys"
issuer = "http://127.0.0.1:${DEX_PORT}/dex"
audience = "hallow-leader"
role_claim = "name"

[auth.saml]
enabled = true
entity_id = "urn:hallow:sp"
acs_url = "http://127.0.0.1:${port}/api/v1/auth/saml/acs"
idp_sso_url = "https://idp.hallow.local/sso/saml"
idp_cert_path = "${WORK_DIR}/idp-cert.pem"
groups_attribute = "groups"
default_role = "viewer"
session_secret = "${SAML_SESSION_SECRET}"
session_ttl_secs = 3600
allow_idp_initiated = true
require_signature = true

[auth.saml.group_role_map]
sre-admins = "admin"
platform-ops = "operator"
TOML
}

write_leader_cfg "${WORK_DIR}/leader_a.toml" "${LEADER_A_PORT}" "leader-a" "${WORK_DIR}/leader_a_data"
write_leader_cfg "${WORK_DIR}/leader_b.toml" "${LEADER_B_PORT}" "leader-b" "${WORK_DIR}/leader_b_data"

env -u AWS_PROFILE AWS_ACCESS_KEY_ID="${S3_ACCESS_KEY}" AWS_SECRET_ACCESS_KEY="${S3_SECRET_KEY}" AWS_DEFAULT_REGION="us-east-1" \
  "${HALLOW_BIN}" leader -c "${WORK_DIR}/leader_a.toml" >"${WORK_DIR}/leader_a.log" 2>&1 &
LEADER_A_PID=$!
wait_http "leader-a" "http://127.0.0.1:${LEADER_A_PORT}/readyz" 40

env -u AWS_PROFILE AWS_ACCESS_KEY_ID="${S3_ACCESS_KEY}" AWS_SECRET_ACCESS_KEY="${S3_SECRET_KEY}" AWS_DEFAULT_REGION="us-east-1" \
  "${HALLOW_BIN}" leader -c "${WORK_DIR}/leader_b.toml" >"${WORK_DIR}/leader_b.log" 2>&1 &
LEADER_B_PID=$!
wait_http "leader-b" "http://127.0.0.1:${LEADER_B_PORT}/readyz" 40

# Wait for election to stabilize to 1 active (epoch=1) and 1 standby.
STATUS_A=""
STATUS_B=""
for _ in $(seq 1 30); do
  STATUS_A="$(curl -sf "http://127.0.0.1:${LEADER_A_PORT}/api/v1/ha/status")"
  STATUS_B="$(curl -sf "http://127.0.0.1:${LEADER_B_PORT}/api/v1/ha/status")"
  ROLE_A="$(printf '%s' "${STATUS_A}" | jq -r '.role')"
  ROLE_B="$(printf '%s' "${STATUS_B}" | jq -r '.role')"
  if [[ ( "${ROLE_A}" == "active" && "${ROLE_B}" == "standby" ) || ( "${ROLE_A}" == "standby" && "${ROLE_B}" == "active" ) ]]; then
    break
  fi
  sleep 0.25
done

echo "    Leader A HA status: ${STATUS_A}"
echo "    Leader B HA status: ${STATUS_B}"

ROLE_A="$(printf '%s' "${STATUS_A}" | jq -r '.role')"
ROLE_B="$(printf '%s' "${STATUS_B}" | jq -r '.role')"
if [[ "${ROLE_A}" == "active" && "${ROLE_B}" == "standby" ]]; then
  ACTIVE_PORT="${LEADER_A_PORT}"
  ACTIVE_PID="${LEADER_A_PID}"
  STANDBY_PORT="${LEADER_B_PORT}"
  STANDBY_PID="${LEADER_B_PID}"
  ACTIVE_EPOCH="$(printf '%s' "${STATUS_A}" | jq -r '.epoch')"
elif [[ "${ROLE_A}" == "standby" && "${ROLE_B}" == "active" ]]; then
  ACTIVE_PORT="${LEADER_B_PORT}"
  ACTIVE_PID="${LEADER_B_PID}"
  STANDBY_PORT="${LEADER_A_PORT}"
  STANDBY_PID="${LEADER_A_PID}"
  ACTIVE_EPOCH="$(printf '%s' "${STATUS_B}" | jq -r '.epoch')"
else
  echo "FAIL Phase 4: expected exactly 1 active and 1 standby, got A=${ROLE_A} B=${ROLE_B}" >&2
  exit 1
fi
[[ "${ACTIVE_EPOCH}" == "1" ]] || { echo "FAIL Phase 4: expected initial epoch=1, got ${ACTIVE_EPOCH}" >&2; exit 1; }

# 4a. Real SAML 2.0 RSA-SHA256 Signed ACS flow -> mint RBAC admin session JWT
echo "    [4a] Signing real SAML 2.0 Assertion with OpenSSL RSA-SHA256 & posting to /api/v1/auth/saml/acs..."
SAML_RESP_B64="$(python3 - "${WORK_DIR}/idp-key.pem" <<'PY'
import base64, hashlib, subprocess, sys, time
from datetime import datetime, timezone

key_path = sys.argv[1]
now = int(time.time())
nb = datetime.fromtimestamp(now - 60, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
noa = datetime.fromtimestamp(now + 300, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

unsigned_assertion = (
    f'<saml:Assertion ID="_a1" Version="2.0">'
    f'<saml:Issuer>https://idp.hallow.local</saml:Issuer>'
    f'<saml:Subject><saml:NameID>sre-admin@hallow.local</saml:NameID>'
    f'<saml:SubjectConfirmation><saml:SubjectConfirmationData/></saml:SubjectConfirmation></saml:Subject>'
    f'<saml:Conditions NotBefore="{nb}" NotOnOrAfter="{noa}">'
    f'<saml:AudienceRestriction><saml:Audience>urn:hallow:sp</saml:Audience></saml:AudienceRestriction>'
    f'</saml:Conditions>'
    f'<saml:AttributeStatement><saml:Attribute Name="groups">'
    f'<saml:AttributeValue>sre-admins</saml:AttributeValue>'
    f'</saml:Attribute></saml:AttributeStatement>'
    f'</saml:Assertion>'
)
digest_b64 = base64.b64encode(hashlib.sha256(unsigned_assertion.encode("utf-8")).digest()).decode("ascii")
signed_info = (
    '<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">'
    '<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>'
    '<ds:Reference URI="#_a1">'
    '<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>'
    f'<ds:DigestValue>{digest_b64}</ds:DigestValue>'
    '</ds:Reference></ds:SignedInfo>'
)
proc = subprocess.run(
    ["openssl", "dgst", "-sha256", "-sign", key_path],
    input=signed_info.encode("utf-8"),
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    check=True,
)
sig_b64 = base64.b64encode(proc.stdout).decode("ascii")
sig_xml = (
    '<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">'
    f'{signed_info}<ds:SignatureValue>{sig_b64}</ds:SignatureValue></ds:Signature>'
)
signed_assertion = unsigned_assertion.replace("</saml:Assertion>", f"{sig_xml}</saml:Assertion>")
resp_xml = (
    '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" '
    'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">'
    f'{signed_assertion}</samlp:Response>'
)
print(base64.b64encode(resp_xml.encode("utf-8")).decode("ascii"))
PY
)"

SAML_ACS_JSON="$(curl -sf -X POST "http://127.0.0.1:${ACTIVE_PORT}/api/v1/auth/saml/acs" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  --data-urlencode "SAMLResponse=${SAML_RESP_B64}")"
SAML_ROLE="$(printf '%s' "${SAML_ACS_JSON}" | jq -r '.role')"
SAML_JWT="$(printf '%s' "${SAML_ACS_JSON}" | jq -r '.session_jwt')"
echo "    SAML 2.0 ACS verified: subject=$(printf '%s' "${SAML_ACS_JSON}" | jq -r '.subject'), role=${SAML_ROLE}, auth_method=$(printf '%s' "${SAML_ACS_JSON}" | jq -r '.auth_method')"
[[ "${SAML_ROLE}" == "admin" && -n "${SAML_JWT}" && "${SAML_JWT}" != "null" ]] || { echo "FAIL Phase 4 SAML ACS: ${SAML_ACS_JSON}" >&2; exit 1; }

# 4b. Real Dex OIDC RS256 Token Mint + Live JWKS Validation against Hallow Leader
echo "    [4b] Obtaining real RS256 OIDC ID token from Dex (:25556) & validating via Leader jwks_url..."
DEX_TOKEN_JSON="$(curl -sf -X POST "http://127.0.0.1:${DEX_PORT}/dex/token" \
  -u "hallow-leader:${DEX_CLIENT_SECRET}" \
  -d "grant_type=password&scope=openid+profile+email&username=admin@hallow.local&password=${DEX_USER_PASS}")"
DEX_ID_TOKEN="$(printf '%s' "${DEX_TOKEN_JSON}" | jq -r '.id_token')"
[[ -n "${DEX_ID_TOKEN}" && "${DEX_ID_TOKEN}" != "null" ]] || { echo "FAIL Phase 4: Dex failed to issue id_token: ${DEX_TOKEN_JSON}" >&2; exit 1; }

OIDC_HTTP_CODE="$(curl -s -o "${WORK_DIR}/oidc_whoami.json" -w '%{http_code}' \
  -H "Authorization: Bearer ${DEX_ID_TOKEN}" \
  "http://127.0.0.1:${ACTIVE_PORT}/api/v1/whoami")"
OIDC_WHOAMI="$(cat "${WORK_DIR}/oidc_whoami.json")"
echo "    Dex OIDC RS256 /api/v1/whoami HTTP ${OIDC_HTTP_CODE}: ${OIDC_WHOAMI}"
[[ "${OIDC_HTTP_CODE}" == "200" ]] || { echo "FAIL Phase 4 OIDC JWKS validation: HTTP ${OIDC_HTTP_CODE} body=${OIDC_WHOAMI}" >&2; exit 1; }
OIDC_AUTH_METHOD="$(printf '%s' "${OIDC_WHOAMI}" | jq -r '.auth_method')"
OIDC_ROLE="$(printf '%s' "${OIDC_WHOAMI}" | jq -r '.role')"
[[ "${OIDC_AUTH_METHOD}" == "jwt:RS256" && "${OIDC_ROLE}" == "admin" ]] || { echo "FAIL Phase 4 OIDC claims: ${OIDC_WHOAMI}" >&2; exit 1; }

# 4c. Standby 307 Temporary Redirect -> Active HTTP 201 Bundle v1 Upload
echo "    [4c] Posting bundle v1 to Standby (:${STANDBY_PORT}) -> asserting HTTP 307 -> Active (:${ACTIVE_PORT}) HTTP 201..."
BUNDLE_PAYLOAD='{"config_toml":"[pii]\nenabled = true\n","description":"ha-e2e-v1"}'
STANDBY_HDRS="${WORK_DIR}/standby_headers.txt"
STANDBY_CODE="$(curl -s -D "${STANDBY_HDRS}" -o "${WORK_DIR}/standby_body.txt" -w '%{http_code}' \
  -X POST "http://127.0.0.1:${STANDBY_PORT}/api/v1/groups/default/bundles" \
  -H "Authorization: Bearer ${SAML_JWT}" \
  -H "Content-Type: application/json" \
  -d "${BUNDLE_PAYLOAD}")"
REDIRECT_LOC="$(awk 'tolower($1)=="location:" { sub(/\r$/,"",$2); print $2 }' "${STANDBY_HDRS}")"
echo "    Standby POST response: HTTP ${STANDBY_CODE}, Location=${REDIRECT_LOC}"
[[ "${STANDBY_CODE}" == "307" ]] || { echo "FAIL Phase 4: expected HTTP 307 from Standby, got ${STANDBY_CODE}" >&2; cat "${WORK_DIR}/standby_body.txt" >&2; exit 1; }
[[ "${REDIRECT_LOC}" == "http://127.0.0.1:${ACTIVE_PORT}/api/v1/groups/default/bundles" ]] || { echo "FAIL Phase 4: unexpected Location '${REDIRECT_LOC}'" >&2; exit 1; }

UPLOAD_CODE="$(curl -s -o "${WORK_DIR}/bundle_v1.json" -w '%{http_code}' \
  -X POST "${REDIRECT_LOC}" \
  -H "Authorization: Bearer ${SAML_JWT}" \
  -H "Content-Type: application/json" \
  -d "${BUNDLE_PAYLOAD}")"
BUNDLE_V1_JSON="$(cat "${WORK_DIR}/bundle_v1.json")"
echo "    Followed redirect to Active: HTTP ${UPLOAD_CODE}, body=${BUNDLE_V1_JSON}"
[[ "${UPLOAD_CODE}" == "201" ]] || { echo "FAIL Phase 4: expected HTTP 201 on Active, got ${UPLOAD_CODE}" >&2; exit 1; }
[[ "$(printf '%s' "${BUNDLE_V1_JSON}" | jq -r '.version')" == "1" ]] || { echo "FAIL Phase 4: expected version=1" >&2; exit 1; }

# 4d. SIGKILL Active Leader -> Measure Exact Failover Latency (< 5000ms) + Verify Bundle v1 & Audit
echo "    [4d] Hard-killing Active Leader (PID ${ACTIVE_PID}) with kill -9 and timing Standby promotion..."
FAILOVER_MS="$(python3 - "${ACTIVE_PID}" "${STANDBY_PORT}" <<'PY'
import json, os, signal, sys, time, urllib.request

active_pid = int(sys.argv[1])
standby_port = int(sys.argv[2])
url = f"http://127.0.0.1:{standby_port}/api/v1/ha/status"

t0 = time.monotonic()
os.kill(active_pid, signal.SIGKILL)
deadline = t0 + 10.0
while time.monotonic() < deadline:
    try:
        with urllib.request.urlopen(url, timeout=1.0) as r:
            st = json.loads(r.read().decode())
            if st.get("role") == "active" and st.get("epoch") == 2:
                elapsed_ms = int((time.monotonic() - t0) * 1000)
                print(elapsed_ms)
                sys.exit(0)
    except Exception:
        pass
    time.sleep(0.05)
print("TIMEOUT", file=sys.stderr)
sys.exit(1)
PY
)"
wait "${ACTIVE_PID}" 2>/dev/null || true
if [[ "${ACTIVE_PID}" == "${LEADER_A_PID}" ]]; then
  LEADER_A_PID=""
else
  LEADER_B_PID=""
fi
PROMOTED_STATUS="$(curl -sf "http://127.0.0.1:${STANDBY_PORT}/api/v1/ha/status")"
echo "    HA SIGKILL failover completed in ${FAILOVER_MS} ms -> ${PROMOTED_STATUS}"
[[ "${FAILOVER_MS}" -lt 5000 ]] || { echo "FAIL Phase 4: failover took ${FAILOVER_MS}ms (>= 5000ms)" >&2; exit 1; }

# Verify bundle v1 survived failover 100% intact, deploy with SAML JWT, and verify hash-chained audit!
BUNDLES_AFTER="$(curl -sf -H "Authorization: Bearer ${SAML_JWT}" "http://127.0.0.1:${STANDBY_PORT}/api/v1/groups/default/bundles")"
echo "    Promoted Leader bundles: ${BUNDLES_AFTER}"
[[ "$(printf '%s' "${BUNDLES_AFTER}" | jq -r '.bundles | length')" -ge 1 && "$(printf '%s' "${BUNDLES_AFTER}" | jq -r '.bundles[0].version')" == "1" ]] || {
  echo "FAIL Phase 4: bundle v1 did not survive failover: ${BUNDLES_AFTER}" >&2
  exit 1
}

DEPLOY_JSON="$(curl -sf -X POST "http://127.0.0.1:${STANDBY_PORT}/api/v1/groups/default/deploy" \
  -H "Authorization: Bearer ${SAML_JWT}" \
  -H "Content-Type: application/json" \
  -d '{"version":1,"canary_pct":100}')"
echo "    Authenticated bundle deploy on promoted Leader: ${DEPLOY_JSON}"
[[ "$(printf '%s' "${DEPLOY_JSON}" | jq -r '.active_version')" == "1" ]] || { echo "FAIL Phase 4 deploy: ${DEPLOY_JSON}" >&2; exit 1; }

AUDIT_VERIFY="$(curl -sf -H "Authorization: Bearer ${SAML_JWT}" "http://127.0.0.1:${STANDBY_PORT}/api/v1/audit/verify")"
echo "    Hash-chained audit verify: ${AUDIT_VERIFY}"
[[ "$(printf '%s' "${AUDIT_VERIFY}" | jq -r '.valid')" == "true" ]] || { echo "FAIL Phase 4 audit verify: ${AUDIT_VERIFY}" >&2; exit 1; }
[[ "$(printf '%s' "${AUDIT_VERIFY}" | jq -r '.entries_checked')" -ge 1 ]] || { echo "FAIL Phase 4 expected >= 1 audit entry: ${AUDIT_VERIFY}" >&2; exit 1; }

stop_pid "${LEADER_A_PID}" TERM; LEADER_A_PID=""
stop_pid "${LEADER_B_PID}" TERM; LEADER_B_PID=""

# ==============================================================================
# PHASE 5: Real RustFS S3 Cold Zstd Parquet + DuckDB SQL + Live hallow replay
# ==============================================================================
echo ""
echo "==> [PHASE 5] Real RustFS S3 Cold Zstd Parquet + DuckDB SQL + Live hallow replay..."

cat > "${WORK_DIR}/hallow_p5.toml" <<TOML
[ingress]
grpc_addr = "127.0.0.1:${HALLOW_GRPC_PORT}"
http_addr = "127.0.0.1:${HALLOW_HTTP_PORT}"
admin_addr = "127.0.0.1:${HALLOW_ADMIN_PORT}"
engine_shards = 1

[hot_export]
enabled = false

[logs]
enabled = false

[cold_tap]
enabled = true
destination = "s3://hallow-ha-e2e/cold"
region = "us-east-1"
endpoint = "http://127.0.0.1:${S3_PORT}"
allow_http = true
flush_interval = "500ms"
max_rows = 100
TOML

env -u AWS_PROFILE AWS_ACCESS_KEY_ID="${S3_ACCESS_KEY}" AWS_SECRET_ACCESS_KEY="${S3_SECRET_KEY}" AWS_DEFAULT_REGION="us-east-1" \
  "${HALLOW_BIN}" run -c "${WORK_DIR}/hallow_p5.toml" >"${WORK_DIR}/hallow_p5.log" 2>&1 &
HALLOW_PID=$!
wait_http "hallow-phase5" "http://127.0.0.1:${HALLOW_ADMIN_PORT}/readyz" 40

python3 - "${HALLOW_HTTP_PORT}" <<'PY'
import json, sys, time, urllib.request

port = int(sys.argv[1])
now_ns = int(time.time() * 1_000_000_000)

def post_json(path: str, obj: dict):
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=json.dumps(obj).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        assert resp.status == 200, f"{path} returned {resp.status}"

# 500 OTLP Logs
post_json("/v1/logs", {
    "resourceLogs": [{
        "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "cold_payments"}}]},
        "scopeLogs": [{"logRecords": [{
            "timeUnixNano": str(now_ns + i * 1000),
            "severityNumber": 17,
            "severityText": "ERROR",
            "body": {"stringValue": f"cold_lake_log seq={i:04d} marker=replay_target"},
        } for i in range(1, 501)]}],
    }]
})

# 200 OTLP Traces (spans)
post_json("/v1/traces", {
    "resourceSpans": [{
        "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "cold_checkout"}}]},
        "scopeSpans": [{"spans": [{
            "traceId": f"{i:032x}",
            "spanId": f"{i:016x}",
            "name": "POST /checkout",
            "kind": 2,
            "startTimeUnixNano": str(now_ns + i * 1000),
            "endTimeUnixNano": str(now_ns + i * 1000 + 5_000_000),
            "status": {"code": 2},
        } for i in range(1, 201)]}],
    }]
})

# 100 OTLP Metrics datapoints
post_json("/v1/metrics", {
    "resourceMetrics": [{
        "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "cold_metrics_svc"}}]},
        "scopeMetrics": [{"metrics": [{
            "name": "http_requests_total",
            "sum": {
                "isMonotonic": True,
                "aggregationTemporality": 2,
                "dataPoints": [{
                    "timeUnixNano": str(now_ns + i * 1000),
                    "asDouble": float(i),
                    "attributes": [{"key": "route", "value": {"stringValue": f"/v1/item/{i % 5}"}}],
                } for i in range(1, 101)],
            },
        }]}],
    }]
})
print("    Sent 500 OTLP Logs + 200 OTLP Traces + 100 OTLP Metrics datapoints")
PY

# Wait for cold_tap Parquet flush to RustFS S3, then gracefully stop Hallow to flush any tail rows.
for _ in $(seq 1 30); do
  LOGS_PQ="$(metric_val "http://127.0.0.1:${HALLOW_ADMIN_PORT}/metrics" 'hallow_cold_tap_logs_written_total')"
  SPANS_PQ="$(metric_val "http://127.0.0.1:${HALLOW_ADMIN_PORT}/metrics" 'hallow_cold_tap_spans_written_total')"
  if [[ "${LOGS_PQ}" == "500" && "${SPANS_PQ}" == "200" ]]; then
    break
  fi
  sleep 0.25
done
stop_pid "${HALLOW_PID}" TERM
HALLOW_PID=""

mkdir -p "${WORK_DIR}/cold_local"
aws_s3 cp --recursive s3://hallow-ha-e2e/cold/ "${WORK_DIR}/cold_local/" >/dev/null
LOG_PQ_FILES="$(find "${WORK_DIR}/cold_local/logs" -name '*.parquet' 2>/dev/null | wc -l | tr -d ' ')"
TRACE_PQ_FILES="$(find "${WORK_DIR}/cold_local/traces" -name '*.parquet' 2>/dev/null | wc -l | tr -d ' ')"
echo "    RustFS S3 Zstd Parquet files: logs=${LOG_PQ_FILES}, traces=${TRACE_PQ_FILES}"
[[ "${LOG_PQ_FILES}" -ge 1 && "${TRACE_PQ_FILES}" -ge 1 ]] || { echo "FAIL Phase 5: missing cold Parquet files" >&2; exit 1; }

DUCKDB_LOGS="$(duckdb -csv -noheader -c "SELECT count(*), count(DISTINCT service_name) FROM read_parquet('${WORK_DIR}/cold_local/logs/**/*.parquet')")"
DUCKDB_TRACES="$(duckdb -csv -noheader -c "SELECT count(*), count(DISTINCT span_name) FROM read_parquet('${WORK_DIR}/cold_local/traces/**/*.parquet')")"
echo "    DuckDB SQL verification: logs(rows,services)=${DUCKDB_LOGS}, traces(rows,span_names)=${DUCKDB_TRACES}"
[[ "${DUCKDB_LOGS}" == "500,1" ]] || { echo "FAIL Phase 5 DuckDB logs expected 500,1 got ${DUCKDB_LOGS}" >&2; exit 1; }
[[ "${DUCKDB_TRACES}" == "200,1" ]] || { echo "FAIL Phase 5 DuckDB traces expected 200,1 got ${DUCKDB_TRACES}" >&2; exit 1; }

REPLAY_OUT="$(env -u AWS_PROFILE AWS_ACCESS_KEY_ID="${S3_ACCESS_KEY}" AWS_SECRET_ACCESS_KEY="${S3_SECRET_KEY}" AWS_DEFAULT_REGION="us-east-1" \
  "${HALLOW_BIN}" replay \
    --source "s3://hallow-ha-e2e/cold" \
    --source-region "us-east-1" \
    --source-endpoint "http://127.0.0.1:${S3_PORT}" \
    --signal logs \
    --service "cold_payments" \
    --regex "replay_target" \
    --target-kind clickhouse \
    --target-endpoint "http://127.0.0.1:${CH_PORT}" \
    --table "hallow_logs_replay")"
echo "    Live hallow replay output: ${REPLAY_OUT}"

REPLAY_CH_CNT="$(ch_query "SELECT count() FROM default.hallow_logs_replay")"
echo "    ClickHouse hallow_logs_replay row count: ${REPLAY_CH_CNT}"
[[ "${REPLAY_CH_CNT}" == "500" ]] || { echo "FAIL Phase 5 replay expected 500 rows in ClickHouse, got ${REPLAY_CH_CNT}" >&2; exit 1; }

echo ""
echo "=============================================================================="
echo " ALL 5 LIVE RESILIENCE, HA & AUTH E2E PHASES PASSED 100% (ZERO MOCKS!)"
echo "  Phase 1 - ClickHouse 25.1 RowBinary / JSONEachRow: 25,000 / 25,000 (0 PII leaks)"
echo "  Phase 2 - 100k Outage + SIGKILL FIFO Disk WAL:     ${SIGKILL_DISTINCT}/100000 distinct seqs (0 loss)"
echo "  Phase 3 - Redis 7 enrich_redis + Outage CB:        ${REDIS_HIT_ROWS}/50 hits, ${REDIS_OUTAGE_ROWS}/500 outage (cb_skips=${REDIS_CB_SKIPS})"
echo "  Phase 4 - 2-Node S3 HA SIGKILL + OIDC + SAML:      failover=${FAILOVER_MS}ms (<5000ms), OIDC=RS256, SAML=admin, audit=valid"
echo "  Phase 5 - RustFS S3 Zstd Parquet + DuckDB + Replay: logs=500, traces=200, replayed=${REPLAY_CH_CNT}/500"
echo "=============================================================================="
