#!/usr/bin/env bash
# Real multi-container live E2E proof for Hallow v0.21.0 (M22):
#   1. Real RustFS S3 Cold Lake Zstd Parquet archival -> live `hallow search` CLI &
#      `POST /api/v1/search` HTTP API (filters, regex, offset/limit pagination, group_by)
#   2. Real `hallow migrate --from cribl` -> `hallow validate` -> `hallow test` (PASS & FAIL)
#   3. Real VictoriaMetrics v1.110.0 PromQL verification of live `[metric_transforms]`
#      (drop_metric, rename_metric, relabel_add, relabel_drop, relabel_replace, downsample avg)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
HALLOW_BIN="${HALLOW_BIN:-$ROOT/target/debug/hallow}"
TMPDIR_E2E="$(mktemp -d /tmp/hallow-m22-e2e.XXXXXX)"
RUSTFS_NAME="hallow-m22-rustfs-$$"
VM_NAME="hallow-m22-vm-$$"
H1_PID=""
H2_PID=""

cleanup() {
  [ -n "$H1_PID" ] && kill "$H1_PID" 2>/dev/null || true
  [ -n "$H2_PID" ] && kill "$H2_PID" 2>/dev/null || true
  docker rm -f "$RUSTFS_NAME" "$VM_NAME" >/dev/null 2>&1 || true
  rm -rf "$TMPDIR_E2E"
}
trap cleanup EXIT

if [ "${SKIP_BUILD:-0}" != "1" ]; then
  echo "==> Building hallow binary..."
  cargo build --manifest-path "$ROOT/Cargo.toml" --bin hallow >/dev/null
fi

echo "==> [1/3] Starting real RustFS S3 + VictoriaMetrics v1.110.0 containers"
docker run -d --name "$RUSTFS_NAME" \
  -p 19200:9000 \
  -e RUSTFS_ACCESS_KEY=hallowadmin \
  -e RUSTFS_SECRET_KEY=hallowsecret123 \
  rustfs/rustfs:latest /data >/dev/null

docker run -d --name "$VM_NAME" \
  -p 18429:8428 \
  victoriametrics/victoria-metrics:v1.110.0 \
  -search.disableCache -search.latencyOffset=0s >/dev/null

for _ in $(seq 1 40); do
  if curl -sf http://127.0.0.1:18429/health >/dev/null && curl -s -o /dev/null http://127.0.0.1:19200/; then
    break
  fi
  sleep 0.5
done

# Create S3 bucket using AWS SigV4 PUT via python3 (zero extra deps)
python3 - <<'PY'
import datetime, hashlib, hmac, urllib.request
access, secret, region, bucket = "hallowadmin", "hallowsecret123", "us-east-1", "hallow-m22-lake"
now = datetime.datetime.now(datetime.timezone.utc)
amz_date = now.strftime("%Y%m%dT%H%M%SZ")
date_stamp = now.strftime("%Y%m%d")
payload_hash = hashlib.sha256(b"").hexdigest()
canonical_headers = f"host:127.0.0.1:19200\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n"
signed_headers = "host;x-amz-content-sha256;x-amz-date"
canonical_req = f"PUT\n/{bucket}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
scope = f"{date_stamp}/{region}/s3/aws4_request"
str_to_sign = f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{hashlib.sha256(canonical_req.encode()).hexdigest()}"
def sign(k, m): return hmac.new(k, m.encode(), hashlib.sha256).digest()
k_sig = sign(sign(sign(sign(("AWS4"+secret).encode(), date_stamp), region), "s3"), "aws4_request")
sig = hmac.new(k_sig, str_to_sign.encode(), hashlib.sha256).hexdigest()
auth = f"AWS4-HMAC-SHA256 Credential={access}/{scope}, SignedHeaders={signed_headers}, Signature={sig}"
req = urllib.request.Request(f"http://127.0.0.1:19200/{bucket}", method="PUT", headers={
    "x-amz-date": amz_date, "x-amz-content-sha256": payload_hash, "Authorization": auth
})
try:
    with urllib.request.urlopen(req, timeout=5) as r:
        assert r.status in (200, 204), r.status
except urllib.error.HTTPError as e:
    assert e.code in (200, 409), f"bucket create failed: {e.code} {e.read()}"
print("    Created S3 bucket hallow-m22-lake on RustFS :19200")
PY

echo "==> [Gate 1] Real RustFS S3 Zstd Parquet archival -> hallow search CLI + POST /api/v1/search"
cat > "$TMPDIR_E2E/hallow-cold.toml" <<'TOML'
[ingress]
grpc_addr = "127.0.0.1:14317"
http_addr = "127.0.0.1:14318"
admin_addr = "127.0.0.1:19290"
engine_shards = 2

[hot_export]
endpoint = "http://127.0.0.1:18429/opentelemetry/v1/metrics"
protocol = "http"

[cold_tap]
enabled = true
destination = "s3://hallow-m22-lake/cold"
endpoint = "http://127.0.0.1:19200"
region = "us-east-1"
allow_http = true
max_rows = 100
flush_interval = "500ms"

[logs]
enabled = false
TOML

"$HALLOW_BIN" validate -c "$TMPDIR_E2E/hallow-cold.toml" >/dev/null
AWS_ACCESS_KEY_ID=hallowadmin AWS_SECRET_ACCESS_KEY=hallowsecret123 AWS_REGION=us-east-1 \
  "$HALLOW_BIN" run -c "$TMPDIR_E2E/hallow-cold.toml" >"$TMPDIR_E2E/h1.log" 2>&1 &
H1_PID=$!

READY=0
for _ in $(seq 1 40); do
  if curl -sf http://127.0.0.1:19290/readyz >/dev/null; then
    READY=1
    break
  fi
  sleep 0.25
done
if [ "$READY" != "1" ]; then
  echo "H1 failed to become ready:" >&2
  cat "$TMPDIR_E2E/h1.log" >&2
  exit 1
fi

# Send 150 OTLP HTTP JSON logs across 3 services (checkout=60 ERROR, payments=50 WARN, auth=40 INFO)
# + 30 OTLP HTTP JSON traces
python3 - <<'PY'
import json, time, urllib.request
now_ns = time.time_ns()
def post_json(path, obj):
    data = json.dumps(obj).encode()
    req = urllib.request.Request(
        f"http://127.0.0.1:14318{path}",
        data=data,
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=10) as r:
        assert r.status == 200, r.status

# Logs
for svc, sev, sev_txt, count, msg in [
    ("checkout", 17, "ERROR", 60, "db_pool_timeout order=ORD-"),
    ("payments", 13, "WARN", 50, "retry_gateway tx=TX-"),
    ("auth", 9, "INFO", 40, "token_issued uid=U-"),
]:
    records = []
    for i in range(count):
        records.append({
            "timeUnixNano": str(now_ns + i * 1000),
            "severityNumber": sev,
            "severityText": sev_txt,
            "body": {"stringValue": f"{msg}{i}"},
            "traceId": f"aa00000000000000000000000000{i:04x}",
            "spanId": f"110000000000{i:04x}",
        })
    post_json("/v1/logs", {
        "resourceLogs": [{
            "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": svc}}]},
            "scopeLogs": [{"logRecords": records}],
        }]
    })

# Traces
spans = []
for i in range(30):
    spans.append({
        "traceId": f"bb00000000000000000000000000{i:04x}",
        "spanId": f"220000000000{i:04x}",
        "name": "POST /v1/charge" if i % 2 == 0 else "GET /v1/health",
        "startTimeUnixNano": str(now_ns + i * 10_000),
        "endTimeUnixNano": str(now_ns + i * 10_000 + 25_000_000),
        "status": {"code": 2 if i % 3 == 0 else 1},
    })
post_json("/v1/traces", {
    "resourceSpans": [{
        "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "checkout"}}]},
        "scopeSpans": [{"spans": spans}],
    }]
})
print("    Ingested 150 OTLP JSON logs + 30 OTLP JSON traces into Hallow")
PY

# Wait for Zstd Parquet flush to RustFS S3
sleep 2.0

# Verify CLI `hallow search` (logs with group_by=service + pagination)
CLI_JSON="$(AWS_ACCESS_KEY_ID=hallowadmin AWS_SECRET_ACCESS_KEY=hallowsecret123 AWS_REGION=us-east-1 \
  "$HALLOW_BIN" search \
    --source s3://hallow-m22-lake/cold \
    --endpoint http://127.0.0.1:19200 \
    --region us-east-1 \
    --allow-http \
    --signal logs \
    --group-by service \
    --limit 10 \
    --offset 5 \
    --json)"

# Verify live HTTP `POST /api/v1/search` (logs ERROR + regex, AND traces)
API_LOGS_JSON="$(curl -sf -X POST http://127.0.0.1:19290/api/v1/search \
  -H 'Content-Type: application/json' \
  -d '{"source":"s3://hallow-m22-lake/cold","endpoint":"http://127.0.0.1:19200","region":"us-east-1","allow_http":true,"signal":"logs","min_severity":17,"body_regex":"db_pool_timeout","group_by":"service","limit":100}')"

API_TRACES_JSON="$(curl -sf -X POST http://127.0.0.1:19290/api/v1/search \
  -H 'Content-Type: application/json' \
  -d '{"source":"s3://hallow-m22-lake/cold","endpoint":"http://127.0.0.1:19200","region":"us-east-1","allow_http":true,"signal":"traces","body_regex":"POST /v1/charge","group_by":"status","limit":50}')"

python3 - "$CLI_JSON" "$API_LOGS_JSON" "$API_TRACES_JSON" <<'PY'
import json, sys
cli = json.loads(sys.argv[1])
api_logs = json.loads(sys.argv[2])
api_traces = json.loads(sys.argv[3])

assert cli["files_scanned"] >= 1, cli
assert cli["rows_matched"] == 150, cli
assert cli["total_hits_returned"] == 10, cli
assert cli["truncated"] is True, cli
buckets = {b["key"]: b["count"] for b in cli["buckets"]}
assert buckets == {"checkout": 60, "payments": 50, "auth": 40}, buckets

assert api_logs["rows_matched"] == 60, api_logs
assert api_logs["buckets"][0]["key"] == "checkout" and api_logs["buckets"][0]["count"] == 60, api_logs
assert all("db_pool_timeout" in h["body"] for h in api_logs["hits"]), api_logs

assert api_traces["rows_matched"] == 15, api_traces
assert all(h["span_name"] == "POST /v1/charge" for h in api_traces["hits"]), api_traces

print(f"    GATE 1 PASS: S3 Parquet CLI rows={cli['rows_matched']} buckets={buckets} | API err_logs={api_logs['rows_matched']} | API traces={api_traces['rows_matched']}")
PY

# Verify Prometheus search metrics exposed
SEARCH_METRICS="$(curl -sf http://127.0.0.1:19290/metrics | grep '^hallow_search_')"
echo "$SEARCH_METRICS" | grep -q '^hallow_search_queries_total 2'
kill "$H1_PID" 2>/dev/null || true
wait "$H1_PID" 2>/dev/null || true
H1_PID=""

echo "==> [Gate 2] Real hallow migrate --from cribl -> hallow validate -> hallow test (PASS + FAIL)"
cat > "$TMPDIR_E2E/cribl_bundle.yml" <<'YAML'
inputs:
  syslog_in:
    type: syslog
    host: 0.0.0.0
    port: 15140
pipelines:
  security_redact:
    conf:
      functions:
        - id: serde
          conf:
            mode: extract
            type: json
            srcField: _raw
        - id: mask
          conf:
            rules:
              - matchRegex: '/secret_token=[A-Za-z0-9]+/'
                replaceExpr: '"secret_token=[REDACTED]"'
        - id: rename
          conf:
            rename:
              - currentName: usr
                newName: user_name
        - id: drop
          filter: "level == 'debug'"
routes:
  - name: sec_route
    filter: "true"
    pipeline: security_redact
    output: clickhouse_sec
    final: true
outputs:
  clickhouse_sec:
    type: clickhouse
    url: http://127.0.0.1:8123
    database: default
    table: sec_logs
  lake_s3:
    type: s3
    bucket: hallow-cribl-archive
    region: us-east-1
YAML

MIG_JSON="$("$HALLOW_BIN" migrate --from cribl "$TMPDIR_E2E/cribl_bundle.yml" -o "$TMPDIR_E2E/migrated.toml" --json)"
"$HALLOW_BIN" validate -c "$TMPDIR_E2E/migrated.toml" >/dev/null

cat > "$TMPDIR_E2E/suite_pass.toml" <<'TOML'
[[tests]]
name = "extract_json_redact_pii_and_rename"
[tests.input]
service = "auth-gw"
severity = "ERROR"
body = '{"usr":"alice","email":"alice@example.com","secret_token":"secret_token=XYZ999","level":"error"}'
[tests.expect]
dropped = false
fields = { user_name = "alice" }
body_not_contains = ["alice@example.com", "XYZ999"]
pii_redactions_min = 1
route_output = "clickhouse_sec"
destinations = ["clickhouse_sec"]

[[tests]]
name = "drop_debug_noise"
[tests.input]
service = "auth-gw"
severity = "DEBUG"
body = '{"usr":"bot","level":"debug"}'
[tests.expect]
dropped = true
TOML

TEST_JSON="$("$HALLOW_BIN" test -c "$TMPDIR_E2E/migrated.toml" -t "$TMPDIR_E2E/suite_pass.toml" --json)"
python3 - "$MIG_JSON" "$TEST_JSON" <<'PY'
import json, sys
mig = json.loads(sys.argv[1])
rep = json.loads(sys.argv[2])
assert mig["mapped_sources"] >= 1 and mig["mapped_destinations"] >= 2 and mig["mapped_transforms"] >= 4, mig
assert rep["total"] == 2 and rep["passed"] == 2 and rep["failed"] == 0, rep
print(f"    GATE 2 PASS: Cribl migrated (src={mig['mapped_sources']} dst={mig['mapped_destinations']} xform={mig['mapped_transforms']}) & hallow test 2/2 PASS")
PY

cat > "$TMPDIR_E2E/suite_fail.toml" <<'TOML'
[[tests]]
name = "intentional_ci_failure"
[tests.input]
service = "auth-gw"
severity = "INFO"
body = '{"level":"info"}'
[tests.expect]
dropped = true
TOML

if "$HALLOW_BIN" test -c "$TMPDIR_E2E/migrated.toml" -t "$TMPDIR_E2E/suite_fail.toml" >/dev/null 2>&1; then
  echo "ERROR: expected failing hallow test suite to exit non-zero!" >&2
  exit 1
fi
echo "    GATE 2b PASS: failing hallow test suite exited non-zero as required for CI"

echo "==> [Gate 3] Real VictoriaMetrics v1.110.0 live [metric_transforms] PromQL proof"
cat > "$TMPDIR_E2E/hallow-metrics.toml" <<'TOML'
[ingress]
grpc_addr = "127.0.0.1:14327"
http_addr = "127.0.0.1:14328"
admin_addr = "127.0.0.1:19291"
engine_shards = 2

[hot_export]
endpoint = "http://127.0.0.1:18429/opentelemetry/v1/metrics"
protocol = "http"

[metric_transforms]
enabled = true

[[metric_transforms.rules]]
type = "drop_metric"
match_name = "^debug_noise_.*$"

[[metric_transforms.rules]]
type = "rename_metric"
match_name = "^raw_http_(.*)$"
replacement = "prod_http_$1"

[[metric_transforms.rules]]
type = "relabel_add"
match_name = "^prod_http_.*$"
key = "env"
value = "m22-live"

[[metric_transforms.rules]]
type = "relabel_drop"
match_name = "^prod_http_.*$"
keys = ["ephemeral_pod_uid"]

[[metric_transforms.rules]]
type = "relabel_replace"
match_name = "^prod_http_.*$"
source_key = "region"
target_key = "cloud_zone"
pattern = "^us-(.*)$"
replacement = "na-$1"

[[metric_transforms.rules]]
type = "downsample"
match_name = "^sensor_temp_c$"
window_ms = 500
aggregation = "avg"
max_series = 1000
TOML

"$HALLOW_BIN" validate -c "$TMPDIR_E2E/hallow-metrics.toml" >/dev/null
"$HALLOW_BIN" run -c "$TMPDIR_E2E/hallow-metrics.toml" >"$TMPDIR_E2E/h2.log" 2>&1 &
H2_PID=$!

READY2=0
for _ in $(seq 1 40); do
  if curl -sf http://127.0.0.1:19291/readyz >/dev/null; then
    READY2=1
    break
  fi
  sleep 0.25
done
if [ "$READY2" != "1" ]; then
  echo "H2 failed to become ready:" >&2
  cat "$TMPDIR_E2E/h2.log" >&2
  exit 1
fi

python3 - <<'PY'
import json, time, urllib.request
now_ns = time.time_ns()
payload = {
    "resourceMetrics": [{
        "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "edge-gw"}}]},
        "scopeMetrics": [{
            "metrics": [
                {
                    "name": "debug_noise_counter",
                    "gauge": {"dataPoints": [{"timeUnixNano": str(now_ns), "asDouble": 999.0}]},
                },
                {
                    "name": "raw_http_requests",
                    "gauge": {"dataPoints": [{
                        "timeUnixNano": str(now_ns),
                        "asDouble": 42.0,
                        "attributes": [
                            {"key": "region", "value": {"stringValue": "us-east-2"}},
                            {"key": "ephemeral_pod_uid", "value": {"stringValue": "uid-99999"}},
                        ],
                    }]},
                },
                {
                    "name": "sensor_temp_c",
                    "gauge": {"dataPoints": [
                        {"timeUnixNano": str(now_ns), "asDouble": 10.0, "attributes": [{"key": "rack", "value": {"stringValue": "r1"}}]},
                        {"timeUnixNano": str(now_ns + 10_000_000), "asDouble": 20.0, "attributes": [{"key": "rack", "value": {"stringValue": "r1"}}]},
                        {"timeUnixNano": str(now_ns + 20_000_000), "asDouble": 30.0, "attributes": [{"key": "rack", "value": {"stringValue": "r1"}}]},
                        {"timeUnixNano": str(now_ns + 30_000_000), "asDouble": 40.0, "attributes": [{"key": "rack", "value": {"stringValue": "r1"}}]},
                    ]},
                },
            ]
        }]
    }]
}
req = urllib.request.Request(
    "http://127.0.0.1:14328/v1/metrics",
    data=json.dumps(payload).encode(),
    headers={"Content-Type": "application/json"},
)
with urllib.request.urlopen(req, timeout=10) as r:
    assert r.status == 200, r.status
print("    Sent OTLP metrics (debug_noise_counter + raw_http_requests + 4x sensor_temp_c) into Hallow")
PY

# Wait for 500ms downsample window + 250ms flusher tick + force flush on VictoriaMetrics
sleep 1.6
curl -sf http://127.0.0.1:18429/internal/force_flush >/dev/null || true
sleep 0.4

python3 - <<'PY'
import json, urllib.parse, urllib.request
def vm_query(expr):
    url = "http://127.0.0.1:18429/api/v1/query?query=" + urllib.parse.quote(expr)
    with urllib.request.urlopen(url, timeout=5) as r:
        data = json.loads(r.read())
    assert data["status"] == "success", data
    return data["data"]["result"]

dropped = vm_query("debug_noise_counter")
assert len(dropped) == 0, f"expected debug_noise_counter dropped, got {dropped}"

old_name = vm_query("raw_http_requests")
assert len(old_name) == 0, f"expected raw_http_requests renamed, got {old_name}"

renamed = vm_query("prod_http_requests")
assert len(renamed) == 1, f"expected 1 prod_http_requests series, got {renamed}"
m = renamed[0]["metric"]
assert m.get("env") == "m22-live", m
assert m.get("cloud_zone") == "na-east-2", m
assert "ephemeral_pod_uid" not in m, f"high-cardinality label not dropped: {m}"
assert float(renamed[0]["value"][1]) == 42.0, renamed[0]

down = vm_query("sensor_temp_c")
assert len(down) == 1, f"expected 1 downsampled sensor_temp_c series, got {down}"
assert down[0]["metric"].get("rack") == "r1", down[0]
assert abs(float(down[0]["value"][1]) - 25.0) < 1e-6, f"expected avg=25.0, got {down[0]}"

print(f"    GATE 3 PASS: VictoriaMetrics PromQL verified dropped=0, prod_http_requests={m} val=42, sensor_temp_c avg={down[0]['value'][1]}")
PY

MT_METRICS="$(curl -sf http://127.0.0.1:19291/metrics | grep '^hallow_metric_transforms_')"
echo "$MT_METRICS" | grep -q '^hallow_metric_transforms_metrics_dropped_total 1'
echo "$MT_METRICS" | grep -q '^hallow_metric_transforms_metrics_renamed_total 1'
echo "$MT_METRICS" | grep -q '^hallow_metric_transforms_downsampled_out_total 1'

echo "==> M22_LIVE_E2E_100PCT_PASS"
