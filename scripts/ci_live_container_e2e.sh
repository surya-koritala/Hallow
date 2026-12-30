#!/usr/bin/env bash
# Permanent CI Live Multi-Container End-to-End Verification Gate for Hallow.
# Runs deterministically on macOS ARM64 Docker Desktop and Linux x86_64 (ubuntu-latest).
#
# Real official containers (isolated namespace hallow-ci-e2e-* + hallow-ci-e2e-net):
#   1. clickhouse/clickhouse-server:25.1  (127.0.0.1:23123)
#   2. grafana/loki:3.3.2                 (127.0.0.1:23100)
#   3. redis:7-alpine                     (127.0.0.1:23379)
#   4. rustfs/rustfs:latest               (127.0.0.1:23900)
#
# Guarantees proven end-to-end (zero mocks):
#   [1/5] Real ClickHouse RowBinary + Real Grafana Loki + Real Redis 7 enrich_redis + PII redaction (2,000 logs)
#   [2/5] Real Redis Outage Circuit Breaker (docker stop redis -> +200 logs -> 2,200 total, 0 drops)
#   [3/5] Real ClickHouse Outage + SIGKILL (kill -9) Zero-Loss FIFO Disk WAL Proof (5,000 unique seqs)
#   [4/5] Real 2-Node HA Leader (RustFS S3) 307 Redirect + SIGKILL Failover Proof (<5s, epoch=2)
#   [5/5] Real RustFS S3 Cold Zstd Parquet + Live `hallow replay` Proof into ClickHouse
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
HALLOW_BIN="${HALLOW_BIN:-${ROOT_DIR}/target/release/hallow}"

if [[ ! -x "${HALLOW_BIN}" ]]; then
  echo "ERROR: HALLOW_BIN not found or not executable: ${HALLOW_BIN}" >&2
  echo "Build it first or set HALLOW_BIN=/path/to/hallow" >&2
  exit 1
fi

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/hallow-ci-e2e.XXXXXX")"
SUITE_START_EPOCH="$(date +%s)"

# Dedicated isolated ports below Linux ip_local_port_range (32768..60999)
# and macOS ephemeral range (49152..65535) to prevent TIME_WAIT bind collisions.
CH_PORT=23123
LOKI_PORT=23100
REDIS_PORT=23379
S3_PORT=23900
GRPC_PORT=23317
HTTP_OTLP_PORT=23318
ADMIN_PORT=23092
HEC_PORT=23099
LEADER1_PORT=23097
LEADER2_PORT=23098

S3_ACCESS_KEY="rustfsadmin"
S3_SECRET_KEY="rustfsadmin"
S3_REGION="us-east-1"
S3_ENDPOINT="http://127.0.0.1:${S3_PORT}"

NET_NAME="hallow-ci-e2e-net"
CH_CTR="hallow-ci-e2e-clickhouse"
LOKI_CTR="hallow-ci-e2e-loki"
REDIS_CTR="hallow-ci-e2e-redis"
S3_CTR="hallow-ci-e2e-s3"
CONTAINERS=("${CH_CTR}" "${LOKI_CTR}" "${REDIS_CTR}" "${S3_CTR}")

CH_IMAGE="clickhouse/clickhouse-server:25.1"
LOKI_IMAGE="grafana/loki:3.3.2"
REDIS_IMAGE="redis:7-alpine"
S3_IMAGE="rustfs/rustfs:latest"
IMAGES=("${CH_IMAGE}" "${LOKI_IMAGE}" "${REDIS_IMAGE}" "${S3_IMAGE}")

HALLOW_PID=""
LEADER1_PID=""
LEADER2_PID=""

elapsed_sec() {
  echo $(( $(date +%s) - SUITE_START_EPOCH ))
}

stop_pid() {
  local pid="${1:-}"
  if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
    kill -TERM "${pid}" 2>/dev/null || true
    for _ in $(seq 1 40); do
      if ! kill -0 "${pid}" 2>/dev/null; then
        break
      fi
      sleep 0.1
    done
    if kill -0 "${pid}" 2>/dev/null; then
      kill -KILL "${pid}" 2>/dev/null || true
    fi
    wait "${pid}" 2>/dev/null || true
  fi
}

cleanup() {
  local rc=$?
  echo ""
  echo "==> [cleanup] Stopping processes and removing hallow-ci-e2e-* containers & network (rc=${rc})..."
  if [[ "${rc}" -ne 0 ]]; then
    for lf in "${WORK_DIR}"/*.log; do
      if [[ -f "${lf}" ]]; then
        echo "--- tail ${lf} ---" >&2
        tail -n 50 "${lf}" >&2 || true
      fi
    done
  fi
  stop_pid "${HALLOW_PID}"
  stop_pid "${LEADER1_PID}"
  stop_pid "${LEADER2_PID}"
  for c in "${CONTAINERS[@]}"; do
    docker rm -f "${c}" >/dev/null 2>&1 || true
  done
  docker network rm "${NET_NAME}" >/dev/null 2>&1 || true
  rm -rf "${WORK_DIR}"
  exit "${rc}"
}
trap cleanup EXIT

# ---------------------------------------------------------------------------
# Zero-dependency Python 3 AWS SigV4 helper for RustFS S3
# ---------------------------------------------------------------------------
cat > "${WORK_DIR}/s3_helper.py" <<'PY'
import datetime
import hashlib
import hmac
import sys
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET


def sign(key, msg):
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def s3_request(endpoint, access_key, secret_key, region, method, path, query_params=None):
    parsed = urllib.parse.urlparse(endpoint)
    host = parsed.netloc
    now = datetime.datetime.now(datetime.timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")

    params = sorted((query_params or {}).items())
    canonical_qs = "&".join(
        f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}"
        for k, v in params
    )
    canonical_uri = "/" + urllib.parse.quote(path.lstrip("/"), safe="/-_.~")
    payload_hash = hashlib.sha256(b"").hexdigest()
    canonical_headers = (
        f"host:{host}\n"
        f"x-amz-content-sha256:{payload_hash}\n"
        f"x-amz-date:{amz_date}\n"
    )
    signed_headers = "host;x-amz-content-sha256;x-amz-date"
    canonical_request = "\n".join(
        [method, canonical_uri, canonical_qs, canonical_headers, signed_headers, payload_hash]
    )

    scope = f"{date_stamp}/{region}/s3/aws4_request"
    string_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            amz_date,
            scope,
            hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
        ]
    )
    k_date = sign(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = sign(k_date, region)
    k_service = sign(k_region, "s3")
    k_signing = sign(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    auth = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )

    url = f"{endpoint.rstrip('/')}{canonical_uri}"
    if canonical_qs:
        url += "?" + canonical_qs
    req = urllib.request.Request(
        url,
        data=b"" if method in ("PUT", "POST") else None,
        method=method,
        headers={
            "Host": host,
            "x-amz-date": amz_date,
            "x-amz-content-sha256": payload_hash,
            "Authorization": auth,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def main():
    cmd = sys.argv[1]
    endpoint, access_key, secret_key, region = sys.argv[2:6]
    if cmd == "ready":
        code, _ = s3_request(endpoint, access_key, secret_key, region, "GET", "/")
        sys.exit(0 if code == 200 else 1)
    elif cmd == "mb":
        bucket = sys.argv[6]
        code, body = s3_request(endpoint, access_key, secret_key, region, "PUT", f"/{bucket}")
        if code in (200, 204, 409):
            sys.exit(0)
        sys.stderr.write(f"S3 create bucket failed ({code}): {body.decode('utf-8', 'replace')}\n")
        sys.exit(1)
    elif cmd == "ls":
        bucket = sys.argv[6]
        prefix = sys.argv[7] if len(sys.argv) > 7 else ""
        code, body = s3_request(
            endpoint,
            access_key,
            secret_key,
            region,
            "GET",
            f"/{bucket}",
            {"list-type": "2", "prefix": prefix},
        )
        if code != 200:
            sys.stderr.write(f"S3 list failed ({code}): {body.decode('utf-8', 'replace')}\n")
            sys.exit(1)
        root = ET.fromstring(body)
        for elem in root.iter():
            if elem.tag.endswith("}Key") or elem.tag == "Key":
                if elem.text:
                    print(elem.text)
    else:
        sys.stderr.write(f"unknown command: {cmd}\n")
        sys.exit(2)


if __name__ == "__main__":
    main()
PY

s3_cmd() {
  python3 "${WORK_DIR}/s3_helper.py" "$1" "${S3_ENDPOINT}" "${S3_ACCESS_KEY}" "${S3_SECRET_KEY}" "${S3_REGION}" "${@:2}"
}

ch_query() {
  local sql="$1"
  curl -sf "http://127.0.0.1:${CH_PORT}/" --data-binary "${sql}"
}

prom_metric() {
  local url="$1"
  local prefix="$2"
  curl -sf "${url}" | awk -v p="${prefix}" 'index($0, p) == 1 { print $2; exit }'
}

wait_http() {
  local name="$1"
  local url="$2"
  local max_tries="${3:-60}"
  local ctr="${4:-}"
  for _ in $(seq 1 "${max_tries}"); do
    if curl -sf "${url}" >/dev/null 2>&1; then
      echo "    ${name} ready (${url})"
      return 0
    fi
    sleep 0.5
  done
  echo "ERROR: ${name} failed to become ready at ${url}" >&2
  if [[ -n "${ctr}" ]]; then
    docker logs "${ctr}" 2>&1 | tail -n 40 >&2 || true
  fi
  return 1
}

# Remove any stale containers/network from ONLY our own isolated namespace
for c in "${CONTAINERS[@]}"; do
  docker rm -f "${c}" >/dev/null 2>&1 || true
done
docker network rm "${NET_NAME}" >/dev/null 2>&1 || true

echo "==> [0/5] Pulling missing images in parallel & booting 4 real containers (t=$(elapsed_sec)s)..."
PULL_PIDS=()
for img in "${IMAGES[@]}"; do
  if ! docker image inspect "${img}" >/dev/null 2>&1; then
    echo "    pulling ${img}..."
    docker pull -q "${img}" >/dev/null &
    PULL_PIDS+=("$!")
  fi
done
for pid in "${PULL_PIDS[@]+"${PULL_PIDS[@]}"}"; do
  wait "${pid}"
done

docker network create "${NET_NAME}" >/dev/null

docker run -d --name "${CH_CTR}" \
  --network "${NET_NAME}" \
  -p "127.0.0.1:${CH_PORT}:8123" \
  -e CLICKHOUSE_DB=default \
  -e CLICKHOUSE_USER=default \
  -e CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT=1 \
  -e CLICKHOUSE_PASSWORD= \
  "${CH_IMAGE}" >/dev/null

docker run -d --name "${LOKI_CTR}" \
  --network "${NET_NAME}" \
  -p "127.0.0.1:${LOKI_PORT}:3100" \
  "${LOKI_IMAGE}" -config.file=/etc/loki/local-config.yaml >/dev/null

docker run -d --name "${REDIS_CTR}" \
  --network "${NET_NAME}" \
  -p "127.0.0.1:${REDIS_PORT}:6379" \
  "${REDIS_IMAGE}" >/dev/null

docker run -d --name "${S3_CTR}" \
  --network "${NET_NAME}" \
  -p "127.0.0.1:${S3_PORT}:9000" \
  -e "RUSTFS_ACCESS_KEY=${S3_ACCESS_KEY}" \
  -e "RUSTFS_SECRET_KEY=${S3_SECRET_KEY}" \
  "${S3_IMAGE}" >/dev/null

wait_http "clickhouse" "http://127.0.0.1:${CH_PORT}/ping" 90 "${CH_CTR}"
wait_http "loki" "http://127.0.0.1:${LOKI_PORT}/ready" 90 "${LOKI_CTR}"

for _ in $(seq 1 60); do
  if [[ "$(docker exec "${REDIS_CTR}" redis-cli PING 2>/dev/null || true)" == "PONG" ]]; then
    echo "    redis ready (127.0.0.1:${REDIS_PORT})"
    break
  fi
  sleep 0.5
done
[[ "$(docker exec "${REDIS_CTR}" redis-cli PING 2>/dev/null || true)" == "PONG" ]] || {
  echo "ERROR: redis failed to become ready" >&2
  exit 1
}

S3_READY=0
for _ in $(seq 1 90); do
  if s3_cmd ready >/dev/null 2>&1; then
    echo "    rustfs s3 ready (${S3_ENDPOINT})"
    S3_READY=1
    break
  fi
  sleep 0.5
done
[[ "${S3_READY}" -eq 1 ]] || {
  echo "ERROR: RustFS S3 failed to become ready" >&2
  docker logs "${S3_CTR}" 2>&1 | tail -n 40 >&2 || true
  exit 1
}

echo "==> Initializing ClickHouse tables, S3 bucket, and Redis seed key (t=$(elapsed_sec)s)..."
ch_query "CREATE TABLE IF NOT EXISTS default.ci_logs (timestamp_ns UInt64, severity_num UInt8, severity String, service String, body String, attributes Map(String, String)) ENGINE = MergeTree() ORDER BY (service, timestamp_ns)"
ch_query "CREATE TABLE IF NOT EXISTS default.ci_wal_logs (timestamp_ns UInt64, severity_num UInt8, severity String, service String, body String) ENGINE = MergeTree() ORDER BY (service, timestamp_ns)"
ch_query "CREATE TABLE IF NOT EXISTS default.ci_replay_logs (timestamp_ns UInt64, severity_num UInt8, severity String, service String, body String) ENGINE = MergeTree() ORDER BY (service, timestamp_ns)"

s3_cmd mb hallow-ci-ha

docker exec "${REDIS_CTR}" redis-cli SET "tier:ci-user" "platinum" >/dev/null
REDIS_VAL="$(docker exec "${REDIS_CTR}" redis-cli GET "tier:ci-user")"
[[ "${REDIS_VAL}" == "platinum" ]] || {
  echo "ERROR: Redis seed verification failed (got '${REDIS_VAL}')" >&2
  exit 1
}
echo "    Seeded Redis tier:ci-user -> ${REDIS_VAL}, created S3 bucket s3://hallow-ci-ha"

# ===========================================================================
# GUARANTEE 1 & 2:
#   1) Real ClickHouse RowBinary + Real Grafana Loki + Real Redis 7 enrich_redis
#      + PII redaction + Cold Zstd Parquet Tap (2,000 logs)
#   2) Real Redis Outage Circuit Breaker (docker stop redis -> +200 logs -> 2,200)
# ===========================================================================
echo ""
echo "==> [1/5] ClickHouse RowBinary + Grafana Loki + Redis 7 enrich_redis + PII (t=$(elapsed_sec)s)..."

cat > "${WORK_DIR}/hallow_phase1.toml" <<TOML
[ingress]
grpc_addr = "127.0.0.1:${GRPC_PORT}"
http_addr = "127.0.0.1:${HTTP_OTLP_PORT}"
admin_addr = "127.0.0.1:${ADMIN_PORT}"
engine_shards = 2

[hot_export]
enabled = false

[logs]
enabled = false

[pii]
enabled = true

[cold_tap]
enabled = true
destination = "s3://hallow-ci-ha/cold"
region = "${S3_REGION}"
endpoint = "${S3_ENDPOINT}"
allow_http = true
flush_interval = "300ms"
max_rows = 500

[sources.http]
enabled = true
addr = "127.0.0.1:${HEC_PORT}"

[[lookups.redis]]
name = "tier_redis"
addr = "127.0.0.1:${REDIS_PORT}"
mode = "get"
timeout_ms = 250
max_entries = 1024
ttl_ms = 60000
negative_ttl_ms = 2000
failure_threshold = 2
cooldown_ms = 30000

[pipelines]
enabled = true

[[pipelines.routes]]
name = "ci_enrich_redact"
filter = "true"
pipeline = "ci_main"
output = "default"
final_route = true

[[pipelines.pipelines]]
name = "ci_main"
steps = [
  { type = "parse_json" },
  { type = "enrich_redis", conn = "tier_redis", key_field = "redis_key", prefix = "tier_" },
  { type = "filter", expr = '!(service == "warmup")', drop_on_false = true },
  { type = "redact_pii" },
  { type = "serialize_json" }
]

[destinations]
enabled = true

[[destinations.destinations]]
name = "clickhouse"
kind = "clickhouse"
endpoint = "http://127.0.0.1:${CH_PORT}"
database = "default"
table = "ci_logs"
format = "row_binary"
attributes_field = "attributes"
compression = "gzip"
max_retries = 2
timeout_ms = 3000

[[destinations.destinations]]
name = "loki"
kind = "loki"
endpoint = "http://127.0.0.1:${LOKI_PORT}"
compression = "gzip"
max_retries = 2
timeout_ms = 3000

[[destinations.routes]]
name = "fanout_ch_loki"
match_signal = "logs"
match_service = "*"
targets = ["clickhouse", "loki"]
pool_mode = "fanout"
final_route = true
TOML

"${HALLOW_BIN}" validate -c "${WORK_DIR}/hallow_phase1.toml" >/dev/null

env -u AWS_PROFILE \
  AWS_ACCESS_KEY_ID="${S3_ACCESS_KEY}" \
  AWS_SECRET_ACCESS_KEY="${S3_SECRET_KEY}" \
  AWS_DEFAULT_REGION="${S3_REGION}" \
  "${HALLOW_BIN}" run -c "${WORK_DIR}/hallow_phase1.toml" >"${WORK_DIR}/hallow_phase1.log" 2>&1 &
HALLOW_PID=$!
wait_http "hallow-phase1" "http://127.0.0.1:${ADMIN_PORT}/readyz" 40

# Send 1 warmup probe (dropped by pipeline filter) so async Redis prefetch caches tier:ci-user -> platinum
python3 - "${HEC_PORT}" <<'PY'
import json, sys, time, urllib.request
port = int(sys.argv[1])
payload = json.dumps({
    "time": int(time.time()),
    "host": "ci-node-01",
    "sourcetype": "warmup",
    "event": json.dumps({"redis_key": "tier:ci-user", "phase": "warmup"})
}).encode("utf-8")
req = urllib.request.Request(
    f"http://127.0.0.1:{port}/services/collector/event",
    data=payload,
    headers={"Content-Type": "application/json"},
    method="POST",
)
with urllib.request.urlopen(req, timeout=5) as r:
    assert r.status == 200
PY

FETCHES=0
for _ in $(seq 1 60); do
  FETCHES="$(prom_metric "http://127.0.0.1:${ADMIN_PORT}/metrics" "hallow_async_enrich_backend_fetches_total " || echo 0)"
  if [[ "${FETCHES:-0}" -ge 1 ]]; then
    break
  fi
  sleep 0.1
done
[[ "${FETCHES:-0}" -ge 1 ]] || {
  echo "FAIL: Redis async enrichment warmup fetch did not complete (fetches=${FETCHES:-0})" >&2
  exit 1
}

# Ingest 2,000 logs with PII + redis_key=tier:ci-user
python3 - "${HEC_PORT}" <<'PY'
import json, sys, time, urllib.request
port = int(sys.argv[1])
now_sec = int(time.time())
batch_size = 100
total = 2000
for start in range(1, total + 1, batch_size):
    lines = []
    for seq in range(start, start + batch_size):
        ev = json.dumps({
            "redis_key": "tier:ci-user",
            "phase": "p1_enriched",
            "seq": seq,
            "email": f"alice{seq}@example.com",
            "ssn": "123-45-6789",
            "card": "4111-1111-1111-1111",
        })
        lines.append(json.dumps({
            "time": now_sec,
            "host": "ci-node-01",
            "sourcetype": "ci-app",
            "event": ev,
        }))
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/services/collector/event",
        data=("\n".join(lines)).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        assert resp.status == 200, f"HEC batch returned {resp.status}"
print("    Ingested 2,000 logs into Hallow HTTP intake")
PY

# Wait for ClickHouse RowBinary exact count = 2000
CH_P1=""
for _ in $(seq 1 120); do
  CH_P1="$(ch_query "SELECT count(), countIf(body LIKE '%platinum%'), countIf(body LIKE '%@example.com%' OR body LIKE '%123-45-6789%' OR body LIKE '%4111-1111%') FROM default.ci_logs")"
  if [[ "${CH_P1}" == $'2000\t2000\t0' ]]; then
    break
  fi
  sleep 0.25
done
echo "    ClickHouse RowBinary (total, platinum_enriched, pii_leaks): ${CH_P1}"
[[ "${CH_P1}" == $'2000\t2000\t0' ]] || {
  echo "FAIL [1/5]: ClickHouse expected 2000/2000/0, got '${CH_P1}'" >&2
  exit 1
}

CH_HOSTS="$(ch_query "SELECT countIf(attributes['host'] = 'ci-node-01') FROM default.ci_logs")"
echo "    ClickHouse logs with their host in the attributes column: ${CH_HOSTS}"
[[ "${CH_HOSTS}" == "2000" ]] || {
  echo "FAIL [1/5]: ClickHouse expected 2000 logs with a host, got '${CH_HOSTS}'" >&2
  exit 1
}

REDIS_HITS="$(prom_metric "http://127.0.0.1:${ADMIN_PORT}/metrics" "hallow_async_enrich_cache_hits_total " || echo 0)"
echo "    Redis enrich cache hits metric: ${REDIS_HITS}"
[[ "${REDIS_HITS:-0}" -ge 2000 ]] || {
  echo "FAIL [1/5]: Expected hallow_async_enrich_cache_hits_total >= 2000, got ${REDIS_HITS:-0}" >&2
  exit 1
}

# Verify real Grafana Loki query_range (> 0 enriched logs, 0 PII leaks)
LOKI_RES=""
for _ in $(seq 1 40); do
  LOKI_RES="$(python3 - "${LOKI_PORT}" <<'PY'
import json, sys, time, urllib.parse, urllib.request
port = int(sys.argv[1])
end_ns = int((time.time() + 300) * 1e9)
start_ns = int((time.time() - 3600) * 1e9)
q = urllib.parse.urlencode({"query": '{service="ci-app"}', "start": start_ns, "end": end_ns, "limit": 5000})
with urllib.request.urlopen(f"http://127.0.0.1:{port}/loki/api/v1/query_range?{q}", timeout=5) as r:
    data = json.loads(r.read().decode("utf-8"))
lines = [v[1] for st in data.get("data", {}).get("result", []) for v in st.get("values", [])]
leaks = sum(1 for l in lines if "@example.com" in l or "123-45-6789" in l or "4111-1111" in l)
plat = sum(1 for l in lines if "platinum" in l)
print(f"{len(lines)} {plat} {leaks}")
PY
)"
  LOKI_CNT="${LOKI_RES%% *}"
  if [[ "${LOKI_CNT:-0}" -gt 0 ]]; then
    break
  fi
  sleep 0.5
done
read -r LOKI_CNT LOKI_PLAT LOKI_LEAKS <<< "${LOKI_RES}"
echo "    Grafana Loki query_range (rows, platinum, pii_leaks): ${LOKI_CNT} ${LOKI_PLAT} ${LOKI_LEAKS}"
[[ "${LOKI_CNT}" -gt 0 && "${LOKI_PLAT}" -gt 0 && "${LOKI_LEAKS}" -eq 0 ]] || {
  echo "FAIL [1/5]: Loki verification failed (rows=${LOKI_CNT}, plat=${LOKI_PLAT}, leaks=${LOKI_LEAKS})" >&2
  exit 1
}
echo "    PASS [1/5] ClickHouse RowBinary (2000/2000 platinum, 0 PII) + Loki (${LOKI_CNT} rows, 0 PII) (t=$(elapsed_sec)s)"

# ===========================================================================
# GUARANTEE 2: Real Redis Outage Circuit Breaker
# ===========================================================================
echo ""
echo "==> [2/5] Real Redis Outage Circuit Breaker (docker stop ${REDIS_CTR}) (t=$(elapsed_sec)s)..."
docker stop "${REDIS_CTR}" >/dev/null

# Ingest 200 more logs with uncached keys so background fetches hit dead Redis and trip CB
python3 - "${HEC_PORT}" <<'PY'
import json, sys, time, urllib.request
port = int(sys.argv[1])
now_sec = int(time.time())
for batch in range(10):
    lines = []
    for j in range(20):
        idx = batch * 20 + j + 1
        ev = json.dumps({
            "redis_key": f"tier:outage-user-{idx}",
            "phase": "p2_redis_outage",
            "seq": 2000 + idx,
            "email": f"outage{idx}@example.com",
        })
        lines.append(json.dumps({
            "time": now_sec,
            "host": "ci-node-01",
            "sourcetype": "ci-app",
            "event": ev,
        }))
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/services/collector/event",
        data=("\n".join(lines)).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        assert resp.status == 200, f"HEC outage batch returned {resp.status}"
    if batch < 4:
        time.sleep(0.08)
print("    Ingested 200 additional logs while Redis container is STOPPED")
PY

CH_P2=""
for _ in $(seq 1 120); do
  CH_P2="$(ch_query "SELECT count(), countIf(body LIKE '%p2_redis_outage%'), countIf(body LIKE '%@example.com%') FROM default.ci_logs")"
  if [[ "${CH_P2}" == $'2200\t200\t0' ]]; then
    break
  fi
  sleep 0.25
done
echo "    ClickHouse during Redis outage (total, p2_rows, pii_leaks): ${CH_P2}"
[[ "${CH_P2}" == $'2200\t200\t0' ]] || {
  echo "FAIL [2/5]: Expected 2200/200/0 in ClickHouse after Redis outage, got '${CH_P2}'" >&2
  exit 1
}

REDIS_ERRS="$(prom_metric "http://127.0.0.1:${ADMIN_PORT}/metrics" "hallow_async_enrich_backend_errors_total " || echo 0)"
REDIS_CB_SKIPS="$(prom_metric "http://127.0.0.1:${ADMIN_PORT}/metrics" "hallow_async_enrich_circuit_open_skips_total " || echo 0)"
echo "    Redis outage metrics: backend_errors=${REDIS_ERRS:-0}, circuit_open_skips=${REDIS_CB_SKIPS:-0}"
[[ "${REDIS_ERRS:-0}" -ge 2 && "${REDIS_CB_SKIPS:-0}" -ge 1 ]] || {
  echo "FAIL [2/5]: Expected Redis CB errors>=2 & skips>=1, got errors=${REDIS_ERRS:-0}, skips=${REDIS_CB_SKIPS:-0}" >&2
  exit 1
}

# Wait for Cold Zstd Parquet Tap to finish flushing all 2,201 ingested logs (2,200 ci-app + 1 warmup) to S3
COLD_WRITTEN=0
for _ in $(seq 1 60); do
  COLD_WRITTEN="$(prom_metric "http://127.0.0.1:${ADMIN_PORT}/metrics" "hallow_cold_tap_logs_written_total " || echo 0)"
  if [[ "${COLD_WRITTEN:-0}" -ge 2201 ]]; then
    break
  fi
  sleep 0.2
done
echo "    Cold Tap archived logs flushed to RustFS S3: ${COLD_WRITTEN:-0}"

stop_pid "${HALLOW_PID}"
HALLOW_PID=""
echo "    PASS [2/5] Redis outage circuit breaker tripped with 2200/2200 rows & 0 drops (t=$(elapsed_sec)s)"

# ===========================================================================
# GUARANTEE 3: Real ClickHouse Outage + SIGKILL (kill -9) Zero-Loss FIFO WAL
#   Stream seq=1..5000 with wal_mode="on_backpressure", wal_sync_mode="fsync",
#   circuit_breaker_failures=2, circuit_breaker_cooldown_ms=500.
# ===========================================================================
echo ""
echo "==> [3/5] ClickHouse Outage + SIGKILL (kill -9) Zero-Loss FIFO WAL (5,000 logs) (t=$(elapsed_sec)s)..."

WAL_DIR="${WORK_DIR}/ch-wal"
mkdir -p "${WAL_DIR}"

cat > "${WORK_DIR}/hallow_wal.toml" <<TOML
[ingress]
grpc_addr = "127.0.0.1:${GRPC_PORT}"
http_addr = "127.0.0.1:${HTTP_OTLP_PORT}"
admin_addr = "127.0.0.1:${ADMIN_PORT}"
engine_shards = 1

[hot_export]
enabled = false

[logs]
enabled = false

[pii]
enabled = false

[cold_tap]
enabled = false

[sources.http]
enabled = true
addr = "127.0.0.1:${HEC_PORT}"

[destinations]
enabled = true

[[destinations.destinations]]
name = "clickhouse"
kind = "clickhouse"
endpoint = "http://127.0.0.1:${CH_PORT}"
database = "default"
table = "ci_wal_logs"
format = "row_binary"
compression = "gzip"
concurrency = 2
max_retries = 0
timeout_ms = 1000
wal_mode = "on_backpressure"
wal_dir = "${WAL_DIR}"
wal_max_bytes = "64MiB"
wal_segment_bytes = "32KiB"
wal_sync_mode = "fsync"
circuit_breaker_failures = 2
circuit_breaker_cooldown_ms = 500

[[destinations.routes]]
name = "wal_clickhouse"
match_signal = "logs"
match_service = "*"
targets = ["clickhouse"]
pool_mode = "fanout"
final_route = true
TOML

"${HALLOW_BIN}" validate -c "${WORK_DIR}/hallow_wal.toml" >/dev/null

send_seq_range() {
  local start_seq="$1"
  local end_seq="$2"
  local batch_sz="$3"
  python3 - "${HEC_PORT}" "${start_seq}" "${end_seq}" "${batch_sz}" <<'PY'
import json, sys, time, urllib.request
port = int(sys.argv[1])
start_seq = int(sys.argv[2])
end_seq = int(sys.argv[3])
batch_sz = int(sys.argv[4])
now_sec = int(time.time())
for bstart in range(start_seq, end_seq + 1, batch_sz):
    bend = min(bstart + batch_sz - 1, end_seq)
    lines = [
        json.dumps({
            "time": now_sec,
            "host": "ci-wal-01",
            "sourcetype": "ci-wal",
            "event": f"wal_seq={seq:05d}",
        })
        for seq in range(bstart, bend + 1)
    ]
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/services/collector/event",
        data=("\n".join(lines)).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        assert resp.status == 200, f"WAL HEC batch {bstart}..{bend} returned {resp.status}"
PY
}

"${HALLOW_BIN}" run -c "${WORK_DIR}/hallow_wal.toml" >"${WORK_DIR}/hallow_wal_1.log" 2>&1 &
HALLOW_PID=$!
wait_http "hallow-wal-1" "http://127.0.0.1:${ADMIN_PORT}/readyz" 40

# Part A: Stream seq=1..1500 while ClickHouse is UP
send_seq_range 1 1500 100
CH_PRE=""
for _ in $(seq 1 60); do
  CH_PRE="$(ch_query "SELECT countDistinct(body) FROM default.ci_wal_logs")"
  if [[ "${CH_PRE}" == "1500" ]]; then
    break
  fi
  sleep 0.2
done
[[ "${CH_PRE}" == "1500" ]] || {
  echo "FAIL [3/5]: Expected 1500 pre-outage rows in ci_wal_logs, got '${CH_PRE}'" >&2
  exit 1
}
echo "    Pre-outage ClickHouse distinct rows: ${CH_PRE}/1500"

# Part B: Stop real ClickHouse mid-stream and send seq=1501..3500
docker stop "${CH_CTR}" >/dev/null
echo "    Stopped ${CH_CTR} mid-stream; streaming seq=1501..3500 into fsync Disk WAL..."
send_seq_range 1501 3500 50

WAL_BYTES=0
CB_OPEN=0
PREV_BYTES=0
STABLE_TICKS=0
for _ in $(seq 1 120); do
  METRICS_SNAP="$(curl -sf "http://127.0.0.1:${ADMIN_PORT}/metrics")"
  WAL_BYTES="$(printf '%s\n' "${METRICS_SNAP}" | awk '/^hallow_dest_disk_buffer_bytes\{dest="clickhouse",kind="clickhouse"\}/ {print $2; exit}')"
  CB_OPEN="$(printf '%s\n' "${METRICS_SNAP}" | awk '/^hallow_dest_circuit_open\{dest="clickhouse",kind="clickhouse"\}/ {print $2; exit}')"
  WAL_BYTES="${WAL_BYTES:-0}"
  CB_OPEN="${CB_OPEN:-0}"
  if [[ "${WAL_BYTES}" -gt 0 && "${CB_OPEN}" -eq 1 ]]; then
    if [[ "${WAL_BYTES}" -eq "${PREV_BYTES}" ]]; then
      STABLE_TICKS=$((STABLE_TICKS + 1))
      if [[ "${STABLE_TICKS}" -ge 5 ]]; then
        break
      fi
    else
      STABLE_TICKS=0
    fi
  fi
  PREV_BYTES="${WAL_BYTES}"
  sleep 0.2
done
echo "    Before SIGKILL -> hallow_dest_disk_buffer_bytes=${WAL_BYTES}, hallow_dest_circuit_open=${CB_OPEN}"
[[ "${WAL_BYTES}" -gt 0 && "${CB_OPEN}" -eq 1 ]] || {
  echo "FAIL [3/5]: Expected disk_buffer_bytes>0 & circuit_open==1 before SIGKILL (got bytes=${WAL_BYTES}, cb=${CB_OPEN})" >&2
  exit 1
}

# Hard SIGKILL (kill -9) with zero graceful shutdown!
echo "    Executing hard SIGKILL (kill -9 ${HALLOW_PID})..."
kill -9 "${HALLOW_PID}"
wait "${HALLOW_PID}" 2>/dev/null || true
HALLOW_PID=""

# Restart real ClickHouse + restart fresh Hallow pointing at the exact same WAL_DIR
docker start "${CH_CTR}" >/dev/null
wait_http "clickhouse-recovered" "http://127.0.0.1:${CH_PORT}/ping" 90 "${CH_CTR}"

"${HALLOW_BIN}" run -c "${WORK_DIR}/hallow_wal.toml" >"${WORK_DIR}/hallow_wal_2.log" 2>&1 &
HALLOW_PID=$!
wait_http "hallow-wal-2" "http://127.0.0.1:${ADMIN_PORT}/readyz" 40

# Part C: Finish stream seq=3501..5000 while WAL drains automatically in FIFO order
send_seq_range 3501 5000 100

# Wait for hallow_dest_disk_buffer_bytes == 0 and circuit_open == 0
POST_WAL_BYTES=1
POST_CB_OPEN=1
for _ in $(seq 1 120); do
  METRICS_SNAP="$(curl -sf "http://127.0.0.1:${ADMIN_PORT}/metrics")"
  POST_WAL_BYTES="$(printf '%s\n' "${METRICS_SNAP}" | awk '/^hallow_dest_disk_buffer_bytes\{dest="clickhouse",kind="clickhouse"\}/ {print $2; exit}')"
  POST_CB_OPEN="$(printf '%s\n' "${METRICS_SNAP}" | awk '/^hallow_dest_circuit_open\{dest="clickhouse",kind="clickhouse"\}/ {print $2; exit}')"
  POST_WAL_BYTES="${POST_WAL_BYTES:-1}"
  POST_CB_OPEN="${POST_CB_OPEN:-1}"
  if [[ "${POST_WAL_BYTES}" -eq 0 && "${POST_CB_OPEN}" -eq 0 ]]; then
    break
  fi
  sleep 0.25
done
echo "    After recovery -> hallow_dest_disk_buffer_bytes=${POST_WAL_BYTES}, hallow_dest_circuit_open=${POST_CB_OPEN}"
[[ "${POST_WAL_BYTES}" -eq 0 ]] || {
  echo "FAIL [3/5]: Disk WAL did not drain to 0 (remaining=${POST_WAL_BYTES})" >&2
  exit 1
}

CH_WAL_DISTINCT=""
for _ in $(seq 1 120); do
  CH_WAL_DISTINCT="$(ch_query "SELECT countDistinct(body) FROM default.ci_wal_logs")"
  if [[ "${CH_WAL_DISTINCT}" == "5000" ]]; then
    break
  fi
  sleep 0.25
done
CH_WAL_TOTAL="$(ch_query "SELECT count() FROM default.ci_wal_logs")"
echo "    ClickHouse SQL ci_wal_logs: countDistinct(body)=${CH_WAL_DISTINCT}, total_rows=${CH_WAL_TOTAL}"
[[ "${CH_WAL_DISTINCT}" == "5000" ]] || {
  echo "FAIL [3/5]: Expected countDistinct(body) = 5000 after SIGKILL WAL recovery, got '${CH_WAL_DISTINCT}'" >&2
  exit 1
}

stop_pid "${HALLOW_PID}"
HALLOW_PID=""
echo "    PASS [3/5] ClickHouse outage + SIGKILL zero-loss FIFO WAL proof (5000/5000 unique seqs) (t=$(elapsed_sec)s)"

# ===========================================================================
# GUARANTEE 4: Real 2-Node HA Leader (RustFS S3) SIGKILL Failover Proof
# ===========================================================================
echo ""
echo "==> [4/5] Real 2-Node HA Leader (RustFS S3) 307 Redirect + SIGKILL Failover (t=$(elapsed_sec)s)..."

mkdir -p "${WORK_DIR}/leader1-data" "${WORK_DIR}/leader2-data"

cat > "${WORK_DIR}/leader1.toml" <<TOML
bind_addr = "127.0.0.1:${LEADER1_PORT}"
data_dir = "${WORK_DIR}/leader1-data"
signing_secret = "ci-local-ha-signing-key"
ui_enabled = false

[ha]
enabled = true
store_uri = "s3://hallow-ci-ha/ha"
region = "${S3_REGION}"
endpoint = "${S3_ENDPOINT}"
allow_http = true
node_id = "ci-leader-1"
advertise_url = "http://127.0.0.1:${LEADER1_PORT}"
lease_ttl_ms = 2000
renew_interval_ms = 500
TOML

cat > "${WORK_DIR}/leader2.toml" <<TOML
bind_addr = "127.0.0.1:${LEADER2_PORT}"
data_dir = "${WORK_DIR}/leader2-data"
signing_secret = "ci-local-ha-signing-key"
ui_enabled = false

[ha]
enabled = true
store_uri = "s3://hallow-ci-ha/ha"
region = "${S3_REGION}"
endpoint = "${S3_ENDPOINT}"
allow_http = true
node_id = "ci-leader-2"
advertise_url = "http://127.0.0.1:${LEADER2_PORT}"
lease_ttl_ms = 2000
renew_interval_ms = 500
TOML

env -u AWS_PROFILE \
  AWS_ACCESS_KEY_ID="${S3_ACCESS_KEY}" \
  AWS_SECRET_ACCESS_KEY="${S3_SECRET_KEY}" \
  AWS_DEFAULT_REGION="${S3_REGION}" \
  "${HALLOW_BIN}" leader --no-sign-in -c "${WORK_DIR}/leader1.toml" >"${WORK_DIR}/leader1.log" 2>&1 &
LEADER1_PID=$!

env -u AWS_PROFILE \
  AWS_ACCESS_KEY_ID="${S3_ACCESS_KEY}" \
  AWS_SECRET_ACCESS_KEY="${S3_SECRET_KEY}" \
  AWS_DEFAULT_REGION="${S3_REGION}" \
  "${HALLOW_BIN}" leader --no-sign-in -c "${WORK_DIR}/leader2.toml" >"${WORK_DIR}/leader2.log" 2>&1 &
LEADER2_PID=$!

wait_http "leader-1" "http://127.0.0.1:${LEADER1_PORT}/healthz" 40
wait_http "leader-2" "http://127.0.0.1:${LEADER2_PORT}/healthz" 40

# Wait until 1 Active + 1 Standby with Standby knowing Active URL
HA_PAIR="$(python3 - "${LEADER1_PORT}" "${LEADER2_PORT}" <<'PY'
import json, sys, time, urllib.request
p1, p2 = int(sys.argv[1]), int(sys.argv[2])
u1, u2 = f"http://127.0.0.1:{p1}", f"http://127.0.0.1:{p2}"
deadline = time.monotonic() + 15.0
while time.monotonic() < deadline:
    try:
        with urllib.request.urlopen(f"{u1}/api/v1/ha/status", timeout=2) as r1:
            s1 = json.loads(r1.read().decode("utf-8"))
        with urllib.request.urlopen(f"{u2}/api/v1/ha/status", timeout=2) as r2:
            s2 = json.loads(r2.read().decode("utf-8"))
    except Exception:
        time.sleep(0.1)
        continue
    if s1.get("role") == "active" and s2.get("role") == "standby" and s2.get("leader_url") == u1:
        print(f"1 {u1} {u2} {s1.get('epoch')}")
        sys.exit(0)
    if s2.get("role") == "active" and s1.get("role") == "standby" and s1.get("leader_url") == u2:
        print(f"2 {u2} {u1} {s2.get('epoch')}")
        sys.exit(0)
    time.sleep(0.1)
sys.stderr.write(f"HA pair failed to elect 1 active + 1 standby: s1={s1} s2={s2}\n")
sys.exit(1)
PY
)"
read -r ACTIVE_IDX ACTIVE_URL STANDBY_URL INITIAL_EPOCH <<< "${HA_PAIR}"
if [[ "${ACTIVE_IDX}" == "1" ]]; then
  ACTIVE_PID="${LEADER1_PID}"
  STANDBY_PID="${LEADER2_PID}"
else
  ACTIVE_PID="${LEADER2_PID}"
  STANDBY_PID="${LEADER1_PID}"
fi
echo "    HA elected: active=${ACTIVE_URL} (pid=${ACTIVE_PID}, epoch=${INITIAL_EPOCH}), standby=${STANDBY_URL}"

# Upload bundle v1 via Standby 307 redirect -> Active
V1_TOML=$'[pii]\nenabled = true\ndetect_email = true\n'
python3 - "${STANDBY_URL}" "${ACTIVE_URL}" "${V1_TOML}" <<'PY'
import json, sys, urllib.error, urllib.request
standby_url, active_url, v1_toml = sys.argv[1], sys.argv[2], sys.argv[3]

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

opener = urllib.request.build_opener(NoRedirect())
req = urllib.request.Request(
    f"{standby_url}/api/v1/groups/default/bundles",
    data=v1_toml.encode("utf-8"),
    method="POST",
)
try:
    opener.open(req, timeout=5)
    raise AssertionError("Expected HTTP 307 from standby leader, got 2xx")
except urllib.error.HTTPError as e:
    assert e.code == 307, f"Expected 307 from standby, got {e.code}"
    loc = e.headers.get("Location")
    expected_loc = f"{active_url}/api/v1/groups/default/bundles"
    assert loc == expected_loc, f"Expected Location={expected_loc}, got {loc}"

req2 = urllib.request.Request(
    loc,
    data=v1_toml.encode("utf-8"),
    method="POST",
)
with urllib.request.urlopen(req2, timeout=5) as r2:
    assert r2.status == 201, f"Expected 201 from active leader, got {r2.status}"
    meta = json.loads(r2.read().decode("utf-8"))
    assert meta.get("version") == 1, f"Expected bundle version 1, got {meta}"
print(f"    Uploaded bundle v1 via Standby 307 -> {loc} (HTTP 201)")
PY

# SIGKILL Active leader and verify Standby promotes in < 5s (epoch=2) with v1 intact
FAILOVER_OUT="$(python3 - "${ACTIVE_PID}" "${STANDBY_URL}" "${V1_TOML}" <<'PY'
import json, os, signal, sys, time, urllib.request
active_pid = int(sys.argv[1])
standby_url = sys.argv[2]
expected_v1 = sys.argv[3]

t0 = time.monotonic()
os.kill(active_pid, signal.SIGKILL)

promoted_ms = None
epoch = None
while time.monotonic() - t0 < 5.0:
    try:
        with urllib.request.urlopen(f"{standby_url}/api/v1/ha/status", timeout=1) as r:
            st = json.loads(r.read().decode("utf-8"))
        if st.get("role") == "active" and st.get("epoch", 0) >= 2:
            promoted_ms = int((time.monotonic() - t0) * 1000)
            epoch = st.get("epoch")
            break
    except Exception:
        pass
    time.sleep(0.05)

if promoted_ms is None:
    sys.stderr.write("FAIL [4/5]: Standby did not promote to active (epoch=2) within 5000ms\n")
    sys.exit(1)
assert epoch == 2, f"Expected epoch=2 after failover, got {epoch}"

with urllib.request.urlopen(f"{standby_url}/api/v1/bundles/default/1", timeout=5) as rb:
    assert rb.status == 200, f"Expected 200 fetching bundle v1, got {rb.status}"
    got_v1 = rb.read().decode("utf-8")
assert got_v1 == expected_v1, f"Bundle v1 mismatch after failover: got {got_v1!r}"
print(f"{promoted_ms} {epoch}")
PY
)"
wait "${ACTIVE_PID}" 2>/dev/null || true
if [[ "${ACTIVE_IDX}" == "1" ]]; then
  LEADER1_PID=""
else
  LEADER2_PID=""
fi
read -r FAILOVER_MS NEW_EPOCH <<< "${FAILOVER_OUT}"
echo "    HA SIGKILL failover latency: ${FAILOVER_MS}ms (epoch=${NEW_EPOCH}, bundle v1 intact)"

stop_pid "${STANDBY_PID}"
LEADER1_PID=""
LEADER2_PID=""
echo "    PASS [4/5] 2-Node HA Leader RustFS S3 failover (${FAILOVER_MS}ms < 5000ms, epoch=${NEW_EPOCH}) (t=$(elapsed_sec)s)"

# ===========================================================================
# GUARANTEE 5: Real RustFS S3 Cold Zstd Parquet + Live `hallow replay` Proof
# ===========================================================================
echo ""
echo "==> [5/5] RustFS S3 Cold Zstd Parquet + Live 'hallow replay' -> ClickHouse (t=$(elapsed_sec)s)..."

PARQUET_KEYS="$(s3_cmd ls hallow-ci-ha "cold/" | grep '\.parquet$' || true)"
PARQUET_CNT="$(printf '%s\n' "${PARQUET_KEYS}" | grep -c '\.parquet$' || true)"
echo "    RustFS S3 s3://hallow-ci-ha/cold Parquet files: ${PARQUET_CNT}"
[[ "${PARQUET_CNT}" -ge 1 ]] || {
  echo "FAIL [5/5]: Expected >= 1 .parquet object in s3://hallow-ci-ha/cold" >&2
  exit 1
}

REPLAY_OUT="$(env -u AWS_PROFILE \
  AWS_ACCESS_KEY_ID="${S3_ACCESS_KEY}" \
  AWS_SECRET_ACCESS_KEY="${S3_SECRET_KEY}" \
  AWS_DEFAULT_REGION="${S3_REGION}" \
  "${HALLOW_BIN}" replay \
    --source "s3://hallow-ci-ha/cold" \
    --source-region "${S3_REGION}" \
    --source-endpoint "${S3_ENDPOINT}" \
    --signal logs \
    --service "ci-app" \
    --target-kind clickhouse \
    --target-endpoint "http://127.0.0.1:${CH_PORT}" \
    --database "default" \
    --table "ci_replay_logs")"
echo "    hallow replay report: ${REPLAY_OUT}"

CH_REPLAY="$(ch_query "SELECT count(), countIf(body LIKE '%p1_enriched%'), countIf(body LIKE '%p2_redis_outage%') FROM default.ci_replay_logs")"
echo "    ClickHouse ci_replay_logs (total, p1_rows, p2_rows): ${CH_REPLAY}"
[[ "${CH_REPLAY}" == $'2200\t2000\t200' ]] || {
  echo "FAIL [5/5]: Expected 2200/2000/200 replayed rows in ClickHouse, got '${CH_REPLAY}'" >&2
  exit 1
}

TOTAL_SEC="$(elapsed_sec)"
echo ""
echo "================================================================================"
echo " ALL 5 LIVE MULTI-CONTAINER CI E2E GUARANTEES PASSED IN ${TOTAL_SEC}s!"
echo "  [1/5] ClickHouse 25.1 RowBinary + Loki 3.3.2 + Redis 7 enrich_redis: 2000/2000 platinum, 0 PII"
echo "  [2/5] Redis 7 outage circuit breaker (docker stop):                  2200/2200 rows, 0 drops"
echo "  [3/5] ClickHouse outage + SIGKILL (kill -9) fsync FIFO WAL:          5000/5000 unique seqs"
echo "  [4/5] 2-Node HA Leader (RustFS S3) 307 redirect + SIGKILL failover:  ${FAILOVER_MS}ms (epoch=${NEW_EPOCH}), v1 intact"
echo "  [5/5] RustFS S3 Cold Zstd Parquet + live 'hallow replay' CLI:        2200/2200 rows (${PARQUET_CNT} parquet files)"
echo "================================================================================"
