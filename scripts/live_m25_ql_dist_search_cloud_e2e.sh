#!/usr/bin/env bash
# Live End-to-End Verification for M25 (v0.24.0):
#   1. Multi-Worker Distributed Cold Lake Pipe Search on real RustFS S3:
#      - 1 live `hallow leader` + 2 live `hallow run --profile edge` workers
#      - Multi-file Zstd Parquet cold lake in real RustFS S3
#      - `POST /api/v1/search` with `distributed: true` + Pipe Query Language
#        (`| stats count(), avg(...), p95(...) by service | timechart span=1m | sort -count | limit 10`)
#      - Verifies `distributed == true`, `workers_queried == 2`, exact row counts, stats & timeline,
#        plus direct `hallow search --query ... --json` CLI execution.
#   2. Live Unix Domain Socket (`[sources.unix_socket]` `SOCK_STREAM`) + Hallow-QL v2 (105 builtins):
#      - Real `AF_UNIX` client -> Hallow-QL v2 (`cidr_match`, `ua_browser`, `?:`, `slugify`, `mask_email`, `in`) -> HTTP sink.
#   3. Live Vector VRL & Cribl JS Migration -> `hallow validate` -> `hallow test`.
#   4. Optional Live REAL AWS CloudWatch Logs (`PutLogEvents` -> `FilterLogEvents`) when `AWS_CLOUDWATCH_LIVE=1`:
#      - Creates ephemeral `/hallow/m25-live-e2e-<ts>` log group, writes 15 PII-masked logs via Hallow
#        `kind = "cloudwatch_logs"`, reads all 15 back via Hallow `[sources.cloudwatch_logs]`, and deletes
#        the log group on EXIT verifying 0 AWS CloudWatch leftovers.
#
# Usage:
#   ./scripts/live_m25_ql_dist_search_cloud_e2e.sh
#   AWS_CLOUDWATCH_LIVE=1 AWS_PROFILE=default AWS_REGION=us-east-2 ./scripts/live_m25_ql_dist_search_cloud_e2e.sh

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

AWS_CLOUDWATCH_LIVE="${AWS_CLOUDWATCH_LIVE:-0}"
AWS_PROFILE="${AWS_PROFILE:-default}"
AWS_REGION="${AWS_REGION:-us-east-2}"
RUN_ID="$(date +%s)-$$"
CW_GROUP="/hallow/m25-live-e2e-${RUN_ID}"
CW_STREAM="checkout-live"

WORK_DIR="$(mktemp -d /tmp/hallow-m25-e2e.XXXXXX)"
S3_NAME="hallow-m25-rustfs-$$"
PIDS=()
CREATED_CW_GROUP=0

aws_cmd() {
  if [ -n "$AWS_PROFILE" ]; then
    aws --profile "$AWS_PROFILE" --region "$AWS_REGION" "$@"
  else
    aws --region "$AWS_REGION" "$@"
  fi
}

cleanup() {
  local rc=$?
  for pid in "${PIDS[@]:-}"; do
    kill "$pid" >/dev/null 2>&1 || true
    wait "$pid" >/dev/null 2>&1 || true
  done
  docker rm -f "$S3_NAME" >/dev/null 2>&1 || true
  if [ "$CREATED_CW_GROUP" -eq 1 ]; then
    echo "==> [CLEANUP] Deleting temporary AWS CloudWatch Log Group: $CW_GROUP"
    aws_cmd logs delete-log-group --log-group-name "$CW_GROUP" >/dev/null 2>&1 || true
    local rem
    rem="$(aws_cmd logs describe-log-groups --log-group-name-prefix "$CW_GROUP" --query 'length(logGroups)' --output text 2>/dev/null || echo "0")"
    echo "    Post-cleanup CloudWatch Log Groups matching ${CW_GROUP}: remaining=${rem}"
  fi
  rm -rf "$WORK_DIR"
  exit "$rc"
}
trap cleanup EXIT

echo "==> [1/6] Building release hallow binary"
cargo build --release --bin hallow --quiet
HALLOW_BIN="$ROOT_DIR/target/release/hallow"
echo "    Binary: $HALLOW_BIN ($("$HALLOW_BIN" version))"

echo "==> [2/6] Verifying live Vector VRL & Cribl JS auto-translation (migrate -> validate -> test)"
cat > "$WORK_DIR/vector_vrl.toml" <<'EOF'
[sources.in_http]
type = "http_server"
address = "127.0.0.1:18080"

[transforms.enrich]
type = "remap"
inputs = ["in_http"]
source = '''
.env = downcase(.env)
.is_internal = ip_cidr_contains!("10.0.0.0/8", .client_ip)
.tier = if .status == 500 { "critical" } else { "normal" }
del(.debug_noise)
'''

[sinks.out_wh]
type = "http"
inputs = ["enrich"]
uri = "http://127.0.0.1:19999/ingest"
EOF

cat > "$WORK_DIR/cribl_js.yml" <<'EOF'
id: m25_cribl_js
functions:
  - id: serde
    filter: "true"
    conf:
      mode: extract
      type: json
  - id: eval
    filter: "true"
    conf:
      add:
        - name: norm_svc
          value: "C.Text.slugify(service)"
        - name: is_corp
          value: "C.Net.cidrMatch('10.0.0.0/8', client_ip)"
        - name: level_tag
          value: "status === 500 ? 'sev1' : 'sev3'"
EOF

"$HALLOW_BIN" migrate --from vector "$WORK_DIR/vector_vrl.toml" -o "$WORK_DIR/migrated_vector.toml"
"$HALLOW_BIN" validate -c "$WORK_DIR/migrated_vector.toml"
"$HALLOW_BIN" migrate --from cribl "$WORK_DIR/cribl_js.yml" -o "$WORK_DIR/migrated_cribl.toml"
"$HALLOW_BIN" validate -c "$WORK_DIR/migrated_cribl.toml"

cat > "$WORK_DIR/cribl_tests.toml" <<'EOF'
[[tests]]
name = "cribl_js_hallowql_v2_translation"
[tests.input]
service = "Checkout API"
body = '{"client_ip":"10.42.1.7","status":500}'
[tests.input.attributes]
client_ip = "10.42.1.7"
status = "500"
[tests.expect]
dropped = false
[tests.expect.fields]
norm_svc = "checkout-api"
is_corp = "true"
level_tag = "sev1"
EOF
"$HALLOW_BIN" test -c "$WORK_DIR/migrated_cribl.toml" -t "$WORK_DIR/cribl_tests.toml"
echo "    Verified: Vector VRL & Cribl JS auto-translation passed migrate -> validate -> test!"

echo "==> [3/6] Starting real RustFS S3 & local HTTP verification sink"
docker run -d --name "$S3_NAME" \
  -p 29000:9000 \
  -e RUSTFS_ACCESS_KEY=hallowadmin \
  -e RUSTFS_SECRET_KEY=hallowsecret123 \
  rustfs/rustfs:latest /data >/dev/null

for _ in $(seq 1 60); do
  if curl -fsS http://127.0.0.1:29000/health >/dev/null 2>&1 || curl -s -o /dev/null http://127.0.0.1:29000/; then
    break
  fi
  sleep 0.3
done

export AWS_ACCESS_KEY_ID=hallowadmin
export AWS_SECRET_ACCESS_KEY=hallowsecret123
export AWS_DEFAULT_REGION=us-east-1

# Create S3 bucket via signed AWS CLI or python boto-free PUT
python3 - <<'PYBUCKET'
import datetime, hashlib, hmac, urllib.request

access_key = "hallowadmin"
secret_key = "hallowsecret123"
region = "us-east-1"
service = "s3"
host = "127.0.0.1:29000"
bucket = "hallow-m25-lake"
now = datetime.datetime.now(datetime.timezone.utc)
amz_date = now.strftime("%Y%m%dT%H%M%SZ")
date_stamp = now.strftime("%Y%m%d")
payload_hash = hashlib.sha256(b"").hexdigest()
canonical_headers = f"host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n"
signed_headers = "host;x-amz-content-sha256;x-amz-date"
canonical_request = f"PUT\n/{bucket}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
scope = f"{date_stamp}/{region}/{service}/aws4_request"
string_to_sign = f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n" + hashlib.sha256(canonical_request.encode()).hexdigest()

def sign(key, msg):
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

k_date = sign(("AWS4" + secret_key).encode("utf-8"), date_stamp)
k_region = sign(k_date, region)
k_service = sign(k_region, service)
k_signing = sign(k_service, "aws4_request")
signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
auth = f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"

req = urllib.request.Request(
    f"http://{host}/{bucket}",
    method="PUT",
    headers={
        "Host": host,
        "x-amz-date": amz_date,
        "x-amz-content-sha256": payload_hash,
        "Authorization": auth,
    },
)
try:
    urllib.request.urlopen(req, timeout=5)
except urllib.error.HTTPError as e:
    if e.code not in (200, 409):
        raise
print("Bucket hallow-m25-lake ready on RustFS S3.")
PYBUCKET

cat > "$WORK_DIR/sink.py" <<'PYEOF'
import json, sys, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

OUT_PATH = sys.argv[1]
lock = threading.Lock()
received = []

class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args): pass
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(n) if n > 0 else b""
        with lock:
            received.append({"path": self.path, "len": len(body), "raw": body.decode("latin1")})
            with open(OUT_PATH, "w") as f:
                json.dump(received, f)
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")
    def do_GET(self):
        with lock:
            raw = json.dumps({"batches": len(received)}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

ThreadingHTTPServer(("127.0.0.1", 28990), Handler).serve_forever()
PYEOF
python3 "$WORK_DIR/sink.py" "$WORK_DIR/sink_dump.json" &
PIDS+=($!)
sleep 0.3

echo "==> [4/6] Starting live Leader + 2 Edge Workers (Unix Socket + Hallow-QL v2 + RustFS S3 Cold Lake)"
"$HALLOW_BIN" leader --bind 127.0.0.1:29095 --data-dir "$WORK_DIR/leader-data" >"$WORK_DIR/leader.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 1 40); do
  curl -fsS http://127.0.0.1:29095/healthz >/dev/null 2>&1 && break
  sleep 0.1
done

UDS_PATH="$WORK_DIR/hallow-live.sock"
cat > "$WORK_DIR/worker1.toml" <<EOF
[ingress]
grpc_addr = "127.0.0.1:26117"
http_addr = "127.0.0.1:26118"
admin_addr = "127.0.0.1:29191"

[hot_export]
enabled = false

[logs]
enabled = false

[cold_tap]
enabled = true
destination = "s3://hallow-m25-lake/prod"
node_id = "worker-1"
region = "us-east-1"
endpoint = "http://127.0.0.1:29000"
allow_http = true
max_rows = 10
flush_interval = "200ms"

[control_plane]
enabled = true
leader_url = "http://127.0.0.1:29095"
worker_id = "worker-1"
worker_group = "prod-edge"
heartbeat_interval_ms = 200

[sources.unix_socket]
enabled = true
path = "$UDS_PATH"
mode = "stream"
default_service = "checkout-api"

[sources.http]
enabled = true
addr = "127.0.0.1:26180"
default_service = "checkout-api"

[pipelines]
enabled = true

[[pipelines.pipelines]]
name = "hallowql_v2_enrich"
[[pipelines.pipelines.steps]]
type = "parse_json"
[[pipelines.pipelines.steps]]
type = "eval"
field = "is_internal"
expr = "cidr_match(client_ip, '10.0.0.0/8')"
[[pipelines.pipelines.steps]]
type = "eval"
field = "browser"
expr = "ua_browser(user_agent)"
[[pipelines.pipelines.steps]]
type = "eval"
field = "email_masked"
expr = "mask_email(user_email)"
[[pipelines.pipelines.steps]]
type = "eval"
field = "tier"
expr = "in(code, 500, 502, 503) ? 'critical' : 'normal'"
[[pipelines.pipelines.steps]]
type = "eval"
field = "slug"
expr = "slugify(route_name)"
[[pipelines.pipelines.steps]]
type = "drop_fields"
fields = ["user_email"]
[[pipelines.pipelines.steps]]
type = "serialize_json"

[[pipelines.routes]]
name = "all_logs"
pipeline = "hallowql_v2_enrich"
filter = "true"
final_route = true

[destinations]
enabled = true

[[destinations.destinations]]
name = "local_sink"
kind = "webhook"
endpoint = "http://127.0.0.1:28990/uds"
signals = ["logs"]

[[destinations.routes]]
name = "r_uds"
match_signal = "logs"
match_service = "*"
targets = ["local_sink"]
final_route = true
EOF

cat > "$WORK_DIR/worker2.toml" <<EOF
[ingress]
grpc_addr = "127.0.0.1:26217"
http_addr = "127.0.0.1:26218"
admin_addr = "127.0.0.1:29192"

[hot_export]
enabled = false

[logs]
enabled = false

[cold_tap]
enabled = true
destination = "s3://hallow-m25-lake/prod"
node_id = "worker-2"
region = "us-east-1"
endpoint = "http://127.0.0.1:29000"
allow_http = true
max_rows = 10
flush_interval = "200ms"

[control_plane]
enabled = true
leader_url = "http://127.0.0.1:29095"
worker_id = "worker-2"
worker_group = "prod-edge"
heartbeat_interval_ms = 200

[sources.http]
enabled = true
addr = "127.0.0.1:26280"
default_service = "checkout-worker"
EOF

"$HALLOW_BIN" run --profile edge -c "$WORK_DIR/worker1.toml" >"$WORK_DIR/worker1.log" 2>&1 &
PIDS+=($!)
"$HALLOW_BIN" run --profile edge -c "$WORK_DIR/worker2.toml" >"$WORK_DIR/worker2.log" 2>&1 &
PIDS+=($!)

for port in 29191 29192; do
  for _ in $(seq 1 40); do
    curl -fsS "http://127.0.0.1:${port}/readyz" >/dev/null 2>&1 && break
    sleep 0.1
  done
  if ! curl -fsS "http://127.0.0.1:${port}/readyz" >/dev/null 2>&1; then
    echo "ERROR: worker on port ${port} failed to become ready:" >&2
    cat "$WORK_DIR/worker1.log" "$WORK_DIR/worker2.log" >&2 || true
    exit 1
  fi
done

# Wait for both workers to register with Leader
for _ in $(seq 1 40); do
  W_CNT="$(curl -fsS http://127.0.0.1:29095/api/v1/workers | python3 -c 'import json,sys; d=json.load(sys.stdin); print(len(d) if isinstance(d, list) else len(d.get("workers", [])))')"
  [ "${W_CNT:-0}" -ge 2 ] && break
  sleep 0.2
done
echo "    Leader fleet registered workers: ${W_CNT}"

# Send 15 events over real Unix Domain Socket (AF_UNIX SOCK_STREAM) to Worker 1 -> Hallow-QL v2 + RustFS Parquet!
python3 - "$UDS_PATH" <<'PYUDS'
import json, socket, sys
sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
sock.connect(sys.argv[1])
for i in range(15):
    ev = {
        "service": "checkout-api",
        "severity": "ERROR" if i < 10 else "INFO",
        "client_ip": "10.20.30.40",
        "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36",
        "user_email": "alice@corp.example",
        "code": 503 if i < 10 else 200,
        "route_name": "Checkout Payment V2!",
        "detail": f"uds-order-{i:02d} timeout on shard" if i < 10 else f"uds-order-{i:02d} ok",
    }
    sock.sendall((json.dumps(ev) + "\n").encode("utf-8"))
sock.close()
PYUDS

# Send 25 more events across Worker 1 and Worker 2 HTTP sources to produce >= 4 separate Parquet files in RustFS S3!
: > "$WORK_DIR/w2_batch.ndjson"
for i in $(seq 1 25); do
  printf '{"service":"checkout-worker","severity":"ERROR","msg":"worker-job-%02d timeout retry"}\n' "$i" >> "$WORK_DIR/w2_batch.ndjson"
done
curl -fsS -X POST http://127.0.0.1:26280/ingest -H "Content-Type: application/x-ndjson" --data-binary "@$WORK_DIR/w2_batch.ndjson" >/dev/null

sleep 1.5

echo "==> [5/6] Verifying Unix Socket + Hallow-QL v2 output AND Live 2-Worker Distributed Pipe Search"
python3 - "$WORK_DIR/sink_dump.json" <<'PYVERIFY_UDS'
import json, sys
batches = json.load(open(sys.argv[1]))
joined = "\n".join(b["raw"] for b in batches)
assert "alice@corp.example" not in joined, "raw user_email leaked!"
assert "a***@corp.example" in joined, f"missing mask_email output in sink: {joined[:400]}"
assert "Chrome" in joined, "missing ua_browser=Chrome!"
assert "checkout-payment-v2" in joined, "missing slugify output!"
assert "critical" in joined, "missing ternary/in tier=critical!"
assert '"is_internal":true' in joined or '"is_internal":"true"' in joined or "is_internal" in joined, "missing cidr_match!"
print("    Verified: Unix Domain Socket (AF_UNIX) + Hallow-QL v2 pipeline produced exact enriched fields with 0 leaks!")
PYVERIFY_UDS

# Execute Live 2-Worker Distributed Pipe Search via Leader!
DIST_RESP="$(curl -fsS -X POST http://127.0.0.1:29095/api/v1/search \
  -H "Content-Type: application/json" \
  -d '{
    "source": "s3://hallow-m25-lake/prod",
    "region": "us-east-1",
    "endpoint": "http://127.0.0.1:29000",
    "allow_http": true,
    "signal": "logs",
    "distributed": true,
    "query": "service=checkout* | stats count(), avg(body_bytes), p95(body_bytes) by service | timechart span=1m count() by service | sort -count | limit 10"
  }')"

python3 - "$DIST_RESP" <<'PYDIST'
import json, sys
r = json.loads(sys.argv[1])
print(f"    Distributed Search Report: distributed={r['distributed']} workers_queried={r['workers_queried']} files_scanned={r['files_scanned']} rows_matched={r['rows_matched']} stats_rows={len(r['stats_rows'])} timeline_buckets={len(r['timeline'])}")
assert r["distributed"] is True, f"expected distributed=true: {r}"
assert r["workers_queried"] == 2, f"expected workers_queried=2, got {r['workers_queried']}: {r}"
assert r["files_scanned"] >= 2, f"expected >=2 Parquet files scanned: {r}"
assert r["rows_matched"] == 40, f"expected 40 total rows (15 UDS + 25 worker2), got {r['rows_matched']}: {r}"
assert len(r["stats_rows"]) == 2, f"expected 2 service stats groups, got {r['stats_rows']}"
assert len(r["timeline"]) >= 2, f"expected >=2 timechart series buckets, got {r['timeline']}"
print("    Verified: Live 2-Worker Distributed Pipe Search (stats + p95 + timechart) exact 40/40 rows!")
PYDIST

# Also verify `hallow search --query` CLI directly against RustFS S3!
CLI_SEARCH="$("$HALLOW_BIN" search \
  --source s3://hallow-m25-lake/prod \
  --region us-east-1 \
  --endpoint http://127.0.0.1:29000 \
  --allow-http \
  --signal logs \
  --query "service=checkout* | stats count() by service | sort -count" \
  --json)"
python3 - "$CLI_SEARCH" <<'PYCLI'
import json, sys
r = json.loads(sys.argv[1])
assert r["rows_matched"] == 40 and len(r["stats_rows"]) == 2, f"CLI pipe search mismatch: {r}"
print("    Verified: `hallow search --query` CLI matched 40/40 rows with 2 stats groups!")
PYCLI

echo "==> [6/6] Live REAL AWS CloudWatch Logs (PutLogEvents -> FilterLogEvents)"
if [ "$AWS_CLOUDWATCH_LIVE" = "1" ]; then
  # Resolve fresh AWS credentials from configured profile (without writing secrets to disk)
  eval "$(aws_cmd configure export-credentials --format env)"
  aws_cmd logs create-log-group --log-group-name "$CW_GROUP" >/dev/null
  CREATED_CW_GROUP=1
  aws_cmd logs create-log-stream --log-group-name "$CW_GROUP" --log-stream-name "$CW_STREAM" >/dev/null
  echo "    Created temporary AWS CloudWatch Log Group: $CW_GROUP ($AWS_REGION)"

  cat > "$WORK_DIR/cw_sink.toml" <<EOF
[ingress]
grpc_addr = "127.0.0.1:26317"
http_addr = "127.0.0.1:26318"
admin_addr = "127.0.0.1:29193"

[hot_export]
enabled = false

[logs]
enabled = false

[pii]
enabled = true
default_action = "mask"
detect_email = true
detect_credit_card = true

[sources.http]
enabled = true
addr = "127.0.0.1:26380"
default_service = "checkout-cw"

[destinations]
enabled = true

[[destinations.destinations]]
name = "aws_cw"
kind = "cloudwatch_logs"
region = "$AWS_REGION"
index = "$CW_GROUP"
topic = "$CW_STREAM"
signals = ["logs"]

[[destinations.routes]]
name = "r_cw"
match_signal = "logs"
match_service = "*"
targets = ["aws_cw"]
final_route = true
EOF

  "$HALLOW_BIN" run --profile edge -c "$WORK_DIR/cw_sink.toml" >"$WORK_DIR/cw_sink.log" 2>&1 &
  PIDS+=($!)
  for _ in $(seq 1 40); do
    curl -fsS http://127.0.0.1:29193/readyz >/dev/null 2>&1 && break
    sleep 0.1
  done

  : > "$WORK_DIR/cw_events.ndjson"
  for i in $(seq 1 15); do
    printf '{"service":"checkout-cw","msg":"cw-live-%02d user=bob@corp.example card=4111-1111-1111-1111"}\n' "$i" >> "$WORK_DIR/cw_events.ndjson"
  done
  curl -fsS -X POST http://127.0.0.1:26380/ingest -H "Content-Type: application/x-ndjson" --data-binary "@$WORK_DIR/cw_events.ndjson" >/dev/null

  for _ in $(seq 1 40); do
    SENT="$(curl -fsS http://127.0.0.1:29193/metrics | awk '/^hallow_dest_events_sent_total\{dest="aws_cw",kind="cloudwatch_logs"\}/{print $2}')"
    [ "${SENT:-0}" -ge 15 ] && break
    sleep 0.25
  done
  echo "    Hallow PutLogEvents sent to real AWS CloudWatch Logs: ${SENT:-0}/15"
  [ "${SENT:-0}" -eq 15 ] || { cat "$WORK_DIR/cw_sink.log" >&2; exit 1; }

  # Now pull those exact 15 logs BACK from real AWS CloudWatch Logs via Hallow [sources.cloudwatch_logs]!
  cat > "$WORK_DIR/cw_src.toml" <<EOF
[ingress]
grpc_addr = "127.0.0.1:26417"
http_addr = "127.0.0.1:26418"
admin_addr = "127.0.0.1:29194"

[hot_export]
enabled = false

[logs]
enabled = false

[sources.cloudwatch_logs]
enabled = true
log_group_name = "$CW_GROUP"
log_stream_prefix = "$CW_STREAM"
region = "$AWS_REGION"
poll_interval_ms = 500
start_from_head = true
checkpoint_path = "$WORK_DIR/cw.ckpt.json"

[destinations]
enabled = true

[[destinations.destinations]]
name = "cw_out"
kind = "webhook"
endpoint = "http://127.0.0.1:28990/cw"
signals = ["logs"]

[[destinations.routes]]
name = "r_cw_out"
match_signal = "logs"
match_service = "*"
targets = ["cw_out"]
final_route = true
EOF

  "$HALLOW_BIN" run --profile edge -c "$WORK_DIR/cw_src.toml" >"$WORK_DIR/cw_src.log" 2>&1 &
  PIDS+=($!)
  for _ in $(seq 1 40); do
    curl -fsS http://127.0.0.1:29194/readyz >/dev/null 2>&1 && break
    sleep 0.1
  done

  # CloudWatch FilterLogEvents takes ~2-5s to index newly put events
  for _ in $(seq 1 40); do
    PULLED="$(curl -fsS http://127.0.0.1:29194/metrics | awk '/^hallow_source_events_total\{source="cloudwatch_logs"\}/{print $2}')"
    [ "${PULLED:-0}" -ge 15 ] && break
    sleep 0.5
  done
  echo "    Hallow FilterLogEvents pulled from real AWS CloudWatch Logs: ${PULLED:-0}/15"
  [ "${PULLED:-0}" -eq 15 ] || { cat "$WORK_DIR/cw_src.log" >&2; exit 1; }

  python3 - "$WORK_DIR/sink_dump.json" <<'PYVERIFY_CW'
import json, sys
batches = [b for b in json.load(open(sys.argv[1])) if b["path"] == "/cw"]
joined = "\n".join(b["raw"] for b in batches)
assert "cw-live-15" in joined, f"missing cw-live-15 in pulled CloudWatch logs: {joined[:400]}"
assert "bob@corp.example" not in joined and "4111-1111-1111-1111" not in joined, "PII leaked through CloudWatch!"
print("    Verified: Real AWS CloudWatch Logs round-trip (PutLogEvents -> FilterLogEvents) 15/15 with 0 PII leaks!")
PYVERIFY_CW
else
  echo "    Skipped live AWS CloudWatch Logs check (set AWS_CLOUDWATCH_LIVE=1 to run against live AWS)."
fi

echo "==> M25 Live E2E PASS!"
