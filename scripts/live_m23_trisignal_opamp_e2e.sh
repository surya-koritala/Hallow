#!/usr/bin/env bash
# Real multi-container live E2E proof for Hallow v0.22.0 (M23):
#   1. Real Jaeger 2.4.0 via routable `kind = "otlp_grpc"` (HTTP/2 gRPC destination)
#   2. Real OpenSearch 2.18.0 via dedicated `kind = "opensearch"` (_bulk NDJSON + PII redaction)
#   3. Real ClickHouse 25.1 via `format = "arrow_stream"` (Apache Arrow IPC Stream SQL proof)
#   4. Real RustFS S3 Cold Metrics Zstd Parquet archival (`metrics/year=.../*.parquet`) +
#      `hallow search --signal metrics --group-by metric` & `POST /api/v1/search`
#   5. Real `hallow leader` OpenTelemetry OpAMP binary protobuf handshake (`POST /v1/opamp` +
#      `GET /api/v1/opamp/agents` + SHA-256 remote config push & idempotent APPLIED skip)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
HALLOW_BIN="${HALLOW_BIN:-$ROOT/target/debug/hallow}"
TMPDIR_E2E="$(mktemp -d /tmp/hallow-m23-e2e.XXXXXX)"
JAEGER_NAME="hallow-m23-jaeger-$$"
OS_NAME="hallow-m23-opensearch-$$"
CH_NAME="hallow-m23-clickhouse-$$"
RUSTFS_NAME="hallow-m23-rustfs-$$"
HALLOW_PID=""
LEADER_PID=""

cleanup() {
  [ -n "$HALLOW_PID" ] && kill "$HALLOW_PID" 2>/dev/null || true
  [ -n "$LEADER_PID" ] && kill "$LEADER_PID" 2>/dev/null || true
  docker rm -f "$JAEGER_NAME" "$OS_NAME" "$CH_NAME" "$RUSTFS_NAME" >/dev/null 2>&1 || true
  rm -rf "$TMPDIR_E2E"
}
trap cleanup EXIT

if [ "${SKIP_BUILD:-0}" != "1" ]; then
  echo "==> Building hallow binary..."
  cargo build --manifest-path "$ROOT/Cargo.toml" --bin hallow >/dev/null
fi

echo "==> [1/5] Starting real Jaeger 2.4, OpenSearch 2.18, ClickHouse 25.1, and RustFS S3 containers"
docker run -d --name "$JAEGER_NAME" \
  -p 14357:4317 -p 16689:16686 \
  jaegertracing/jaeger:2.4.0 >/dev/null

docker run -d --name "$OS_NAME" \
  -p 19250:9200 \
  -e discovery.type=single-node \
  -e DISABLE_SECURITY_PLUGIN=true \
  -e "OPENSEARCH_JAVA_OPTS=-Xms256m -Xmx256m" \
  opensearchproject/opensearch:2.18.0 >/dev/null

docker run -d --name "$CH_NAME" \
  -p 18129:8123 \
  -e CLICKHOUSE_DB=default \
  -e CLICKHOUSE_USER=default \
  -e CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT=1 \
  -e CLICKHOUSE_PASSWORD=hallow_arrow_pw \
  clickhouse/clickhouse-server:25.1 >/dev/null

docker run -d --name "$RUSTFS_NAME" \
  -p 19251:9000 \
  -e RUSTFS_ACCESS_KEY=hallowadmin \
  -e RUSTFS_SECRET_KEY=hallowsecret123 \
  rustfs/rustfs:latest /data >/dev/null

echo "    Waiting for all 4 real vendor containers to become healthy..."
for i in $(seq 1 90); do
  if curl -sf http://127.0.0.1:16689/ >/dev/null \
    && curl -sf http://127.0.0.1:19250/_cluster/health >/dev/null \
    && curl -sf -u default:hallow_arrow_pw "http://127.0.0.1:18129/?query=SELECT+1" >/dev/null \
    && curl -s -o /dev/null http://127.0.0.1:19251/; then
    echo "    All 4 vendor containers healthy in $((i / 2))s!"
    break
  fi
  if [ "$i" -eq 90 ]; then
    echo "ERROR: timed out waiting for containers" >&2
    docker logs "$OS_NAME" 2>&1 | tail -n 20 >&2 || true
    exit 1
  fi
  sleep 0.5
done

# Create ClickHouse table matching Hallow's canonical 5-column ArrowStream / RowBinary schema
curl -sf -u default:hallow_arrow_pw \
  --data-binary "CREATE TABLE IF NOT EXISTS default.hallow_arrow_logs (timestamp_ns UInt64, severity_num UInt8, severity String, service String, body String) ENGINE = MergeTree() ORDER BY timestamp_ns" \
  "http://127.0.0.1:18129/" >/dev/null

# Create RustFS S3 bucket using AWS SigV4
python3 - <<'PY'
import datetime, hashlib, hmac, urllib.request
access, secret, region, bucket = "hallowadmin", "hallowsecret123", "us-east-1", "hallow-m23-lake"
now = datetime.datetime.now(datetime.timezone.utc)
amz_date = now.strftime("%Y%m%dT%H%M%SZ")
date_stamp = now.strftime("%Y%m%d")
payload_hash = hashlib.sha256(b"").hexdigest()
canonical_headers = f"host:127.0.0.1:19251\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n"
signed_headers = "host;x-amz-content-sha256;x-amz-date"
canonical_req = f"PUT\n/{bucket}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
scope = f"{date_stamp}/{region}/s3/aws4_request"
str_to_sign = f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{hashlib.sha256(canonical_req.encode()).hexdigest()}"
def sign(k, m): return hmac.new(k, m.encode(), hashlib.sha256).digest()
k_sig = sign(sign(sign(sign(("AWS4"+secret).encode(), date_stamp), region), "s3"), "aws4_request")
sig = hmac.new(k_sig, str_to_sign.encode(), hashlib.sha256).hexdigest()
auth = f"AWS4-HMAC-SHA256 Credential={access}/{scope}, SignedHeaders={signed_headers}, Signature={sig}"
req = urllib.request.Request(f"http://127.0.0.1:19251/{bucket}", method="PUT", headers={
    "x-amz-date": amz_date, "x-amz-content-sha256": payload_hash, "Authorization": auth
})
try:
    with urllib.request.urlopen(req, timeout=5) as r:
        assert r.status in (200, 204), r.status
except urllib.error.HTTPError as e:
    assert e.code in (200, 409), f"bucket create failed: {e.code} {e.read()}"
print("    Created ClickHouse table default.hallow_arrow_logs + RustFS S3 bucket hallow-m23-lake")
PY

echo "==> [2/5] Starting Hallow with OTLP gRPC (Jaeger), OpenSearch, ClickHouse ArrowStream, and Cold Metrics S3 Parquet"
cat > "$TMPDIR_E2E/hallow.toml" <<'TOML'
[ingress]
grpc_addr = "127.0.0.1:14358"
http_addr = "127.0.0.1:14359"
admin_addr = "127.0.0.1:19295"
engine_shards = 2

[hot_export]
enabled = false

[arena]
decision_wait = "250ms"

[sampling]
probabilistic_rate = 1.0

[logs]
enabled = false

[pii]
enabled = true
detect_email = true
detect_credit_card = true

[cold_tap]
enabled = true
destination = "s3://hallow-m23-lake/cold"
endpoint = "http://127.0.0.1:19251"
region = "us-east-1"
allow_http = true
max_rows = 20
flush_interval = "500ms"

[destinations]
enabled = true

[[destinations.destinations]]
name = "jaeger_grpc"
kind = "otlp_grpc"
endpoint = "http://127.0.0.1:14357"
signals = ["traces"]
compression = "gzip"

[[destinations.destinations]]
name = "os_logs"
kind = "opensearch"
endpoint = "http://127.0.0.1:19250"
index = "hallow-m23-logs"
signals = ["logs"]
compression = "gzip"

[[destinations.destinations]]
name = "ch_arrow"
kind = "clickhouse"
endpoint = "http://127.0.0.1:18129"
database = "default"
table = "hallow_arrow_logs"
format = "arrow_stream"
password = "hallow_arrow_pw"
signals = ["logs"]
compression = "gzip"

[[destinations.routes]]
name = "traces_to_jaeger_grpc"
match_signal = "traces"
match_service = "*"
targets = ["jaeger_grpc"]
pool_mode = "fanout"
final_route = true

[[destinations.routes]]
name = "logs_fanout_os_and_ch_arrow"
match_signal = "logs"
match_service = "*"
targets = ["os_logs", "ch_arrow"]
pool_mode = "fanout"
final_route = true
TOML

"$HALLOW_BIN" validate -c "$TMPDIR_E2E/hallow.toml" >/dev/null
AWS_ACCESS_KEY_ID=hallowadmin AWS_SECRET_ACCESS_KEY=hallowsecret123 AWS_REGION=us-east-1 \
  "$HALLOW_BIN" run -c "$TMPDIR_E2E/hallow.toml" >"$TMPDIR_E2E/hallow.log" 2>&1 &
HALLOW_PID=$!

READY=0
for _ in $(seq 1 40); do
  if curl -sf http://127.0.0.1:19295/readyz >/dev/null; then
    READY=1
    break
  fi
  sleep 0.25
done
if [ "$READY" != "1" ]; then
  echo "Hallow failed to start:" >&2
  cat "$TMPDIR_E2E/hallow.log" >&2
  exit 1
fi

echo "==> [3/5] Ingesting live Traces, Logs (with PII), and Metrics through Hallow"
python3 - <<'PY'
import json, time, urllib.request
now_ns = time.time_ns()
def post(path, obj):
    req = urllib.request.Request(
        f"http://127.0.0.1:14359{path}",
        data=json.dumps(obj).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=10) as r:
        assert r.status == 200, r.status

# 1. Traces -> Jaeger 2.4 via kind = "otlp_grpc" (gzipped HTTP/2 gRPC)
spans = []
for i in range(12):
    spans.append({
        "traceId": f"cc00000000000000000000000000{i:04x}",
        "spanId": f"330000000000{i:04x}",
        "name": f"grpc_checkout_{i}",
        "startTimeUnixNano": str(now_ns + i * 1000),
        "endTimeUnixNano": str(now_ns + i * 1000 + 12_000_000),
        "status": {"code": 2 if i % 4 == 0 else 1},
    })
post("/v1/traces", {
    "resourceSpans": [{
        "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "m23-grpc-svc"}}]},
        "scopeSpans": [{"spans": spans}],
    }]
})

# 2. Logs (with PII) -> fanout to OpenSearch 2.18 (_bulk) AND ClickHouse 25.1 (ArrowStream)
records = []
for i in range(40):
    records.append({
        "timeUnixNano": str(now_ns + i * 1000),
        "severityNumber": 17 if i % 2 == 0 else 9,
        "severityText": "ERROR" if i % 2 == 0 else "INFO",
        "body": {"stringValue": f"order={i} user=alice{i}@secret.example card=4111-1111-1111-1111 ok"},
    })
post("/v1/logs", {
    "resourceLogs": [{
        "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "m23-billing"}}]},
        "scopeLogs": [{"logRecords": records}],
    }]
})

# 3. Metrics -> RustFS S3 Cold Metrics Zstd Parquet (`metrics/year=.../*.parquet`)
metrics_list = []
for i in range(25):
    metrics_list.append({
        "name": "http_request_latency_ms" if i < 15 else "db_pool_active_conns",
        "gauge": {"dataPoints": [{
            "timeUnixNano": str(now_ns + i * 10_000),
            "asDouble": float(10 + i),
            "attributes": [{"key": "region", "value": {"stringValue": "us-east-2"}}],
        }]},
    })
post("/v1/metrics", {
    "resourceMetrics": [{
        "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "m23-edge"}}]},
        "scopeMetrics": [{"metrics": metrics_list}],
    }]
})
print("    Ingested 12 traces, 40 PII logs, and 25 metrics into Hallow")
PY

# Wait for tail-sampling decision_wait (250ms), OpenSearch refresh, ClickHouse ArrowStream, & S3 Parquet flush
sleep 2.5
curl -sf -X POST http://127.0.0.1:19250/hallow-m23-logs/_refresh >/dev/null || true

echo "==> [4/5] Verifying live data inside Jaeger 2.4, OpenSearch 2.18, ClickHouse 25.1 ArrowStream, and RustFS S3 Cold Metrics"
# Verify Jaeger 2.4 received OTLP/gRPC traces
JAEGER_TRACES="$(curl -sf "http://127.0.0.1:16689/api/traces?service=m23-grpc-svc&limit=50")"
# Verify OpenSearch 2.18 indexed logs with 0 PII leaks
OS_SEARCH="$(curl -sf "http://127.0.0.1:19250/hallow-m23-logs/_search?size=50")"
# Verify ClickHouse 25.1 ArrowStream SQL rows + 0 PII leaks
CH_SQL="$(curl -sf -u default:hallow_arrow_pw "http://127.0.0.1:18129/?query=SELECT+count(),countIf(body+LIKE+'%25secret.example%25'+OR+body+LIKE+'%254111-1111%25'),countIf(service='m23-billing')+FROM+default.hallow_arrow_logs+FORMAT+JSONCompact")"
# Verify Cold Metrics Zstd Parquet on RustFS S3 via BOTH hallow search CLI and POST /api/v1/search
MET_CLI_JSON="$(AWS_ACCESS_KEY_ID=hallowadmin AWS_SECRET_ACCESS_KEY=hallowsecret123 AWS_REGION=us-east-1 \
  "$HALLOW_BIN" search \
    --source s3://hallow-m23-lake/cold \
    --endpoint http://127.0.0.1:19251 \
    --region us-east-1 \
    --allow-http \
    --signal metrics \
    --group-by metric \
    --json)"
MET_API_JSON="$(curl -sf -X POST http://127.0.0.1:19295/api/v1/search \
  -H 'Content-Type: application/json' \
  -d '{"source":"s3://hallow-m23-lake/cold","endpoint":"http://127.0.0.1:19251","region":"us-east-1","allow_http":true,"signal":"metrics","group_by":"metric","limit":50}')"

python3 - "$JAEGER_TRACES" "$OS_SEARCH" "$CH_SQL" "$MET_CLI_JSON" "$MET_API_JSON" <<'PY'
import json, sys
jaeger = json.loads(sys.argv[1])
os_res = json.loads(sys.argv[2])
ch = json.loads(sys.argv[3])
met_cli = json.loads(sys.argv[4])
met_api = json.loads(sys.argv[5])

# 1. Jaeger OTLP gRPC
j_traces = jaeger.get("data", [])
assert len(j_traces) == 12, f"expected 12 traces in Jaeger via otlp_grpc, got {len(j_traces)}"

# 2. OpenSearch 2.18
os_hits = os_res["hits"]["hits"]
assert len(os_hits) == 40, f"expected 40 docs in OpenSearch, got {len(os_hits)}"
os_leaks = sum(1 for h in os_hits if "secret.example" in h["_source"]["body"] or "4111-1111" in h["_source"]["body"])
assert os_leaks == 0, f"OpenSearch PII leak detected: {os_leaks}"

# 3. ClickHouse 25.1 ArrowStream
ch_total, ch_leaks, ch_svc = [int(x) for x in ch["data"][0]]
assert ch_total == 40 and ch_svc == 40 and ch_leaks == 0, f"ClickHouse ArrowStream mismatch: {ch}"

# 4. RustFS S3 Cold Metrics Zstd Parquet + Search
assert met_cli["files_scanned"] >= 1 and met_cli["rows_matched"] == 25, met_cli
buckets = {b["key"]: b["count"] for b in met_cli["buckets"]}
assert buckets == {"http_request_latency_ms": 15, "db_pool_active_conns": 10}, buckets
assert met_api["rows_matched"] == 25, met_api

print(f"    GATES 1-4 PASS: Jaeger otlp_grpc={len(j_traces)}/12 | OpenSearch={len(os_hits)}/40 (0 leaks) | ClickHouse ArrowStream={ch_total}/40 (0 leaks) | S3 Cold Metrics={met_cli['rows_matched']}/25 {buckets}")
PY

# Verify Prometheus cold metrics written counter
curl -sf http://127.0.0.1:19295/metrics | grep -q '^hallow_cold_tap_metrics_written_total 25'

echo "==> [5/5] Live hallow leader OpenTelemetry OpAMP Binary Protobuf Handshake (POST /v1/opamp)"
"$HALLOW_BIN" leader --bind 127.0.0.1:19296 --data-dir "$TMPDIR_E2E/leader-data" >"$TMPDIR_E2E/leader.log" 2>&1 &
LEADER_PID=$!

for _ in $(seq 1 40); do
  curl -sf http://127.0.0.1:19296/readyz >/dev/null && break
  sleep 0.25
done

# Upload & deploy bundle v1 to default group on leader
curl -sf -X POST http://127.0.0.1:19296/api/v1/groups/default/bundles \
  -H 'Content-Type: application/json' \
  -d '{"description":"m23 opamp bundle","config_toml":"[pii]\nenabled = true\n"}' >/dev/null
curl -sf -X POST http://127.0.0.1:19296/api/v1/groups/default/deploy \
  -H 'Content-Type: application/json' \
  -d '{"version":1,"canary_pct":100}' >/dev/null

# Perform 2-step official opamp.proto binary protobuf handshake (initial push -> APPLIED idempotent skip)
python3 - <<'PY'
import json, urllib.request

def enc_varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)

def field_varint(num, val):
    return enc_varint((num << 3) | 0) + enc_varint(val)

def field_bytes(num, b):
    return enc_varint((num << 3) | 2) + enc_varint(len(b)) + b

def kv(k, v):
    anyv = field_bytes(1, v.encode())
    return field_bytes(1, k.encode()) + field_bytes(2, anyv)

def dec_varint(buf, pos):
    val = shift = 0
    while True:
        b = buf[pos]; pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7

def parse_server_to_agent(buf):
    pos, out = 0, {"uid": b"", "remote_hash": b"", "has_remote": False, "caps": 0, "flags": 0}
    while pos < len(buf):
        tag, pos = dec_varint(buf, pos)
        fn, wt = tag >> 3, tag & 7
        if wt == 0:
            v, pos = dec_varint(buf, pos)
            if fn == 6: out["flags"] = v
            elif fn == 7: out["caps"] = v
        elif wt == 2:
            ln, pos = dec_varint(buf, pos)
            sub = buf[pos:pos+ln]; pos += ln
            if fn == 1: out["uid"] = sub
            elif fn == 3:
                out["has_remote"] = True
                sp = 0
                while sp < len(sub):
                    st, sp = dec_varint(sub, sp)
                    sfn, swt = st >> 3, st & 7
                    if swt == 2:
                        sln, sp = dec_varint(sub, sp)
                        sval = sub[sp:sp+sln]; sp += sln
                        if sfn == 2: out["remote_hash"] = sval
                    elif swt == 0:
                        _, sp = dec_varint(sub, sp)
    return out

uid = b"01JHM23OPAMP0001"
desc = field_bytes(1, kv("service.name", "otelcol-contrib")) + field_bytes(1, kv("service.version", "0.120.0"))
health = field_varint(1, 1) + field_bytes(4, b"StatusOK")
# Exchange 1: agent reports description & AcceptsRemoteConfig (0x02) -> expects RemoteConfig push
req1 = field_bytes(1, uid) + field_varint(2, 1) + field_bytes(3, desc) + field_varint(4, 0x01 | 0x02) + field_bytes(5, health)
r1 = urllib.request.urlopen(urllib.request.Request(
    "http://127.0.0.1:19296/v1/opamp", data=req1, headers={"Content-Type": "application/x-protobuf"}
), timeout=5)
assert r1.status == 200
s1 = parse_server_to_agent(r1.read())
assert s1["uid"] == uid and s1["has_remote"] and len(s1["remote_hash"]) == 32, s1

# Exchange 2: agent ACKs APPLIED with that exact 32-byte SHA-256 hash -> expects idempotent skip (has_remote=False)
rc_status = field_bytes(1, s1["remote_hash"]) + field_varint(2, 1) # APPLIED=1
req2 = field_bytes(1, uid) + field_varint(2, 2) + field_varint(4, 0x01 | 0x02) + field_bytes(7, rc_status)
r2 = urllib.request.urlopen(urllib.request.Request(
    "http://127.0.0.1:19296/v1/opamp", data=req2, headers={"Content-Type": "application/x-protobuf"}
), timeout=5)
assert r2.status == 200
s2 = parse_server_to_agent(r2.read())
assert s2["uid"] == uid and not s2["has_remote"], s2

# Verify GET /api/v1/opamp/agents & Prometheus metrics
agents = json.loads(urllib.request.urlopen("http://127.0.0.1:19296/api/v1/opamp/agents", timeout=5).read())
assert len(agents["agents"]) == 1, agents
a0 = agents["agents"][0]
assert a0["service_name"] == "otelcol-contrib" and a0["remote_config_status"] == "applied" and a0["healthy"] is True, a0

metrics_txt = urllib.request.urlopen("http://127.0.0.1:19296/metrics", timeout=5).read().decode()
assert "hallow_opamp_messages_total 2" in metrics_txt, metrics_txt
assert "hallow_opamp_agents_connected 1" in metrics_txt, metrics_txt
assert "hallow_opamp_remote_configs_pushed_total 1" in metrics_txt, metrics_txt
print(f"    GATE 5 PASS: OpAMP POST /v1/opamp handshake verified (service={a0['service_name']}, status={a0['remote_config_status']}, sha256_hash={s1['remote_hash'].hex()[:12]}..., pushed=1)")
PY

echo "==> M23_LIVE_E2E_100PCT_PASS"
