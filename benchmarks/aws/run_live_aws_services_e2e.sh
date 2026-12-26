#!/usr/bin/env bash
# Milestone M18.3: Real Live AWS Cloud Services E2E Suite for Hallow
#
# Exercises Hallow's native Rust AWS integrations directly against real AWS services:
#   Test 1: Real AWS Kinesis Data Streams (`PutRecords` Destination -> `GetRecords` Source, 500/500 logs)
#   Test 2: Real AWS S3 Native `If-Match` HA Leader `SIGKILL` Failover (< 5000 ms, epoch 1 -> 2, v1 preserved)
#           + Real AWS S3 Cold Zstd Parquet Archival + Live `hallow replay` (1,000/1,000 rows)
#   Test 3: Real AWS Secrets Manager (`aws-sm://`) + Real AWS KMS (`aws-kms://`)
#           Live Decryption, Outbound Bearer Auth Verification, and Metrics/Stderr Redaction Proof
#   Teardown: Guaranteed `trap cleanup EXIT` deletion + Live AWS CLI post-cleanup verification (0 lingering resources)
#
# Usage:
#   AWS_PROFILE=default AWS_REGION=us-east-2 ./benchmarks/aws/run_live_aws_services_e2e.sh
#
# Dedicated host ports: 34317, 34318, 39090, 34327, 34328, 39091, 39095, 39096, 38088.
# ZERO hardcoded AWS account IDs, access keys, or ARNs in this script.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT_DIR"

HALLOW_BIN="${HALLOW_BIN:-$ROOT_DIR/target/release/hallow}"
AWS_PROFILE="${AWS_PROFILE:-default}"
AWS_REGION="${AWS_REGION:-us-east-2}"

PORT_GRPC_A=34317
PORT_HTTP_A=34318
PORT_ADMIN_A=39090
PORT_GRPC_B=34327
PORT_HTTP_B=34328
PORT_ADMIN_B=39091
PORT_LEADER_A=39095
PORT_LEADER_B=39096
PORT_SINK=38088

TS="$(date +%s)"
KINESIS_STREAM="hallow-e2e-${TS}"
S3_BUCKET="hallow-aws-e2e-${TS}"
SM_SECRET_NAME="hallow-e2e-sm-${TS}"
KMS_DESC="hallow-e2e-kms-${TS}"

KINESIS_CREATED=0
S3_CREATED=0
SM_CREATED=0
KMS_KEY_ID=""

WORK_DIR="$(mktemp -d "/tmp/hallow-aws-e2e-${TS}.XXXXXX")"
chmod 700 "$WORK_DIR"

PIDS=()

aws_cmd() {
  if [ -n "$AWS_PROFILE" ]; then
    aws --profile "$AWS_PROFILE" --region "$AWS_REGION" "$@"
  else
    aws --region "$AWS_REGION" "$@"
  fi
}

stop_pid() {
  local pid="${1:-}"
  if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
    kill "$pid" 2>/dev/null || true
    for _ in $(seq 1 50); do
      kill -0 "$pid" 2>/dev/null || break
      sleep 0.1
    done
    if kill -0 "$pid" 2>/dev/null; then
      kill -9 "$pid" 2>/dev/null || true
    fi
    wait "$pid" 2>/dev/null || true
  fi
}

cleanup() {
  local rc=$?
  set +e
  echo ""
  echo "========================================================================"
  echo "==> [CLEANUP] Stopping local processes & deleting ALL AWS E2E resources (exit=${rc})..."
  echo "========================================================================"

  for pid in "${PIDS[@]:-}"; do
    stop_pid "$pid"
  done

  if [ "$KINESIS_CREATED" -eq 1 ]; then
    echo "    Deleting Kinesis stream: ${KINESIS_STREAM}"
    aws_cmd kinesis delete-stream --stream-name "$KINESIS_STREAM" --enforce-consumer-deletion >/dev/null 2>&1 || true
    for _ in $(seq 1 30); do
      if ! aws_cmd kinesis describe-stream-summary --stream-name "$KINESIS_STREAM" >/dev/null 2>&1; then
        break
      fi
      sleep 2
    done
  fi

  if [ "$S3_CREATED" -eq 1 ]; then
    echo "    Emptying & deleting S3 bucket: s3://${S3_BUCKET}"
    aws_cmd s3 rm "s3://${S3_BUCKET}" --recursive >/dev/null 2>&1 || true
    aws_cmd s3api delete-bucket --bucket "$S3_BUCKET" >/dev/null 2>&1 || true
  fi

  if [ "$SM_CREATED" -eq 1 ]; then
    echo "    Force-deleting Secrets Manager secret: ${SM_SECRET_NAME}"
    aws_cmd secretsmanager delete-secret --secret-id "$SM_SECRET_NAME" --force-delete-without-recovery >/dev/null 2>&1 || true
  fi

  if [ -n "$KMS_KEY_ID" ]; then
    echo "    Scheduling KMS key deletion (7-day minimum window, \$0 during PendingDeletion): ${KMS_KEY_ID}"
    aws_cmd kms schedule-key-deletion --key-id "$KMS_KEY_ID" --pending-window-in-days 7 >/dev/null 2>&1 || true
  fi

  rm -rf "$WORK_DIR"

  echo "==> [POST-CLEANUP VERIFICATION] Querying live AWS (${AWS_REGION})..."
  local rem_kinesis rem_s3 rem_sm kms_state rem_kms_enabled
  rem_kinesis="$(aws_cmd kinesis list-streams --query "length(StreamNames[?starts_with(@, 'hallow-e2e-')])" --output text 2>/dev/null || echo "ERR")"
  rem_s3="$(aws_cmd s3api list-buckets --query "length(Buckets[?starts_with(Name, 'hallow-aws-e2e-')])" --output text 2>/dev/null || echo "ERR")"
  rem_sm="$(aws_cmd secretsmanager list-secrets --query "length(SecretList[?starts_with(Name, 'hallow-e2e-sm-')])" --output text 2>/dev/null || echo "ERR")"
  if [ -n "$KMS_KEY_ID" ]; then
    kms_state="$(aws_cmd kms describe-key --key-id "$KMS_KEY_ID" --query 'KeyMetadata.KeyState' --output text 2>/dev/null || echo "ERR")"
  else
    kms_state="N/A"
  fi
  rem_kms_enabled="$(python3 - "$AWS_PROFILE" "$AWS_REGION" <<'PY'
import json, subprocess, sys
profile, region = sys.argv[1], sys.argv[2]
base = ["aws", "--region", region] + (["--profile", profile] if profile else [])
out = subprocess.check_output(base + ["kms", "list-keys", "--output", "json"], text=True)
keys = json.loads(out).get("Keys", [])
enabled = 0
for k in keys:
    kid = k["KeyId"]
    try:
        meta = json.loads(subprocess.check_output(base + ["kms", "describe-key", "--key-id", kid, "--output", "json"], text=True, stderr=subprocess.DEVNULL))["KeyMetadata"]
        if meta.get("Description", "").startswith("hallow-e2e-kms-") and meta.get("KeyState") == "Enabled":
            enabled += 1
    except Exception:
        pass
print(enabled)
PY
)"

  echo "    Active Hallow E2E Kinesis streams : ${rem_kinesis}"
  echo "    Active Hallow E2E S3 buckets      : ${rem_s3}"
  echo "    Active Hallow E2E SM secrets      : ${rem_sm}"
  echo "    Created KMS key state             : ${kms_state}"
  echo "    Enabled Hallow E2E KMS keys       : ${rem_kms_enabled}"

  if [ "$rem_kinesis" != "0" ] || [ "$rem_s3" != "0" ] || [ "$rem_sm" != "0" ] || [ "$rem_kms_enabled" != "0" ]; then
    echo "ERROR: Post-cleanup verification detected lingering AWS resources!" >&2
    exit 1
  fi
  echo "==> [POST-CLEANUP VERIFICATION] PASS (0 lingering active AWS resources)."
  exit "$rc"
}
trap cleanup EXIT

wait_http_ok() {
  local url="$1"
  local label="$2"
  local tries="${3:-100}"
  for _ in $(seq 1 "$tries"); do
    if curl -fsS --max-time 2 "$url" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.1
  done
  echo "ERROR: Timed out waiting for ${label} at ${url}" >&2
  return 1
}

now_ms() {
  python3 -c 'import time; print(int(time.time() * 1000))'
}

send_otlp_logs_batches() {
  local url="$1"
  local prefix="$2"
  local total="$3"
  local batch_size="$4"
  local service_name="$5"
  python3 - "$url" "$prefix" "$total" "$batch_size" "$service_name" <<'PY'
import json, sys, time, urllib.request

url, prefix, total, batch_size, svc = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), sys.argv[5]
base_ns = int(time.time() * 1_000_000_000)

sent = 0
for start in range(1, total + 1, batch_size):
    end = min(start + batch_size - 1, total)
    records = []
    for seq in range(start, end + 1):
        ts = str(base_ns + seq * 1_000)
        records.append({
            "timeUnixNano": ts,
            "observedTimeUnixNano": ts,
            "severityNumber": 9,
            "severityText": "INFO",
            "body": {"stringValue": f"{prefix}={seq} run_check=live_aws_e2e"},
        })
    payload = {
        "resourceLogs": [{
            "resource": {
                "attributes": [{"key": "service.name", "value": {"stringValue": svc}}]
            },
            "scopeLogs": [{
                "scope": {"name": "hallow-aws-e2e"},
                "logRecords": records,
            }],
        }]
    }
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=15) as resp:
        if resp.status != 200:
            raise RuntimeError(f"OTLP ingest failed HTTP {resp.status}")
    sent += len(records)
print(sent)
PY
}

# ============================================================================
# Preflight: Verify Hallow binary & export AWS credentials dynamically
# ============================================================================
echo "========================================================================"
echo "==> [PREFLIGHT] Hallow M18.3 Real Live AWS Cloud Services E2E Suite"
echo "========================================================================"
if [ ! -x "$HALLOW_BIN" ]; then
  echo "ERROR: Pre-built Hallow binary not found at $HALLOW_BIN" >&2
  exit 1
fi
echo "    Binary : $("$HALLOW_BIN" --version)"
echo "    Profile: ${AWS_PROFILE:-<env>}  Region: ${AWS_REGION}"

# Dynamically export credentials from AWS CLI profile (never hardcoded in repo)
if [ -n "$AWS_PROFILE" ]; then
  while IFS='=' read -r k v; do
    case "$k" in
      AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN)
        export "$k=$v"
        ;;
    esac
  done < <(aws configure export-credentials --profile "$AWS_PROFILE" --format env-no-export)
fi
export AWS_REGION AWS_DEFAULT_REGION="$AWS_REGION"

if [ -z "${AWS_ACCESS_KEY_ID:-}" ] || [ -z "${AWS_SECRET_ACCESS_KEY:-}" ]; then
  echo "ERROR: AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY could not be resolved from AWS_PROFILE=${AWS_PROFILE}" >&2
  exit 1
fi

CALLER_TYPE="$(aws_cmd sts get-caller-identity --query 'Arn' --output text | awk -F: '{print $NF}')"
echo "    AWS STS Identity Verified (principal=${CALLER_TYPE}, session_token=$([ -n "${AWS_SESSION_TOKEN:-}" ] && echo present || echo none))"

# ============================================================================
# Start local HTTP webhook/replay/auth receiver on 127.0.0.1:38088
# ============================================================================
cat > "$WORK_DIR/sink.py" <<'PY'
import http.server, json, re, socketserver, sys, threading

PORT = int(sys.argv[1])
LOCK = threading.Lock()
STATE = {
    "kinesis_batches": 0,
    "kinesis_events": 0,
    "kinesis_seqs": set(),
    "replay_batches": 0,
    "replay_events": 0,
    "replay_seqs": set(),
    "auth_sm_requests": 0,
    "auth_sm_headers": [],
    "auth_kms_requests": 0,
    "auth_kms_headers": [],
}

KIN_RE = re.compile(r"aws_kinesis_seq=(\d+)")
S3_RE = re.compile(r"aws_s3_cold_seq=(\d+)")

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def do_GET(self):
        if self.path == "/healthz":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok\n")
            return
        if self.path == "/stats":
            with LOCK:
                body = json.dumps({
                    "kinesis_batches": STATE["kinesis_batches"],
                    "kinesis_events": STATE["kinesis_events"],
                    "kinesis_unique": len(STATE["kinesis_seqs"]),
                    "replay_batches": STATE["replay_batches"],
                    "replay_events": STATE["replay_events"],
                    "replay_unique": len(STATE["replay_seqs"]),
                    "auth_sm_requests": STATE["auth_sm_requests"],
                    "auth_sm_headers": list(STATE["auth_sm_headers"]),
                    "auth_kms_requests": STATE["auth_kms_requests"],
                    "auth_kms_headers": list(STATE["auth_kms_headers"]),
                }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(n) if n > 0 else b""
        text = raw.decode("utf-8", errors="replace")
        auth = self.headers.get("Authorization", "")

        with LOCK:
            if self.path == "/kinesis":
                STATE["kinesis_batches"] += 1
                try:
                    items = json.loads(text)
                    if isinstance(items, list):
                        STATE["kinesis_events"] += len(items)
                    else:
                        STATE["kinesis_events"] += 1
                except Exception:
                    pass
                for m in KIN_RE.finditer(text):
                    STATE["kinesis_seqs"].add(int(m.group(1)))
            elif self.path == "/replay":
                STATE["replay_batches"] += 1
                try:
                    items = json.loads(text)
                    if isinstance(items, list):
                        STATE["replay_events"] += len(items)
                    else:
                        STATE["replay_events"] += 1
                except Exception:
                    pass
                for m in S3_RE.finditer(text):
                    STATE["replay_seqs"].add(int(m.group(1)))
            elif self.path == "/auth-sm":
                STATE["auth_sm_requests"] += 1
                STATE["auth_sm_headers"].append(auth)
            elif self.path == "/auth-kms":
                STATE["auth_kms_requests"] += 1
                STATE["auth_kms_headers"].append(auth)

        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"{\"ok\":true}")

class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

srv = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
srv.serve_forever()
PY

python3 "$WORK_DIR/sink.py" "$PORT_SINK" >"$WORK_DIR/sink.log" 2>&1 &
SINK_PID=$!
PIDS+=("$SINK_PID")
wait_http_ok "http://127.0.0.1:${PORT_SINK}/healthz" "local webhook sink"

# ============================================================================
# TEST 1: Real AWS Kinesis Data Streams (PutRecords Dest -> GetRecords Source)
# ============================================================================
echo ""
echo "========================================================================"
echo "==> [TEST 1] Real AWS Kinesis Data Streams Round-Trip (500/500 logs)"
echo "========================================================================"
echo "    Creating 1-shard Kinesis stream: ${KINESIS_STREAM} (${AWS_REGION})..."
aws_cmd kinesis create-stream --stream-name "$KINESIS_STREAM" --shard-count 1
KINESIS_CREATED=1
aws_cmd kinesis wait stream-exists --stream-name "$KINESIS_STREAM"
STREAM_STATUS="$(aws_cmd kinesis describe-stream-summary --stream-name "$KINESIS_STREAM" --query 'StreamDescriptionSummary.StreamStatus' --output text)"
echo "    Stream status: ${STREAM_STATUS}"
if [ "$STREAM_STATUS" != "ACTIVE" ]; then
  echo "ERROR: Kinesis stream did not reach ACTIVE status (got ${STREAM_STATUS})" >&2
  exit 1
fi

# Consumer Hallow (:34327/:34328/:39091) polling real AWS Kinesis -> local webhook :38088/kinesis
cat > "$WORK_DIR/kinesis_consumer.toml" <<EOF
[ingress]
grpc_addr = "127.0.0.1:${PORT_GRPC_B}"
http_addr = "127.0.0.1:${PORT_HTTP_B}"
admin_addr = "127.0.0.1:${PORT_ADMIN_B}"
engine_shards = 1
reuse_port = false
pin_shard_cores = false

[arena]
max_trace_mem = "16MiB"

[hot_export]
enabled = false

[logs]
enabled = false
batch_max_records = 100

[sources.kinesis]
enabled = true
stream_name = "${KINESIS_STREAM}"
region = "${AWS_REGION}"
shard_iterator_type = "TRIM_HORIZON"
poll_interval_ms = 250
limit = 1000
checkpoint_path = "${WORK_DIR}/kinesis-checkpoint.json"
default_service = "kinesis-consumer"

[destinations]
enabled = true

[[destinations.destinations]]
name = "local_webhook"
kind = "webhook"
endpoint = "http://127.0.0.1:${PORT_SINK}/kinesis"
timeout_ms = 5000
max_retries = 3
EOF

# Producer Hallow (:34317/:34318/:39090) writing via native Rust SigV4 PutRecords to real AWS Kinesis
# Uses AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY / AWS_SESSION_TOKEN / AWS_REGION from env (0 creds on disk)
cat > "$WORK_DIR/kinesis_producer.toml" <<EOF
[ingress]
grpc_addr = "127.0.0.1:${PORT_GRPC_A}"
http_addr = "127.0.0.1:${PORT_HTTP_A}"
admin_addr = "127.0.0.1:${PORT_ADMIN_A}"
engine_shards = 1
reuse_port = false
pin_shard_cores = false

[arena]
max_trace_mem = "16MiB"

[hot_export]
enabled = false

[logs]
enabled = false
batch_max_records = 100

[destinations]
enabled = true

[[destinations.destinations]]
name = "aws_kinesis"
kind = "kinesis"
endpoint = "https://kinesis.${AWS_REGION}.amazonaws.com"
topic = "${KINESIS_STREAM}"
auth_mode = "aws_sigv4"
timeout_ms = 10000
max_retries = 3
EOF

"$HALLOW_BIN" run -c "$WORK_DIR/kinesis_consumer.toml" >"$WORK_DIR/kinesis_consumer.out" 2>"$WORK_DIR/kinesis_consumer.err" &
KIN_CONS_PID=$!
PIDS+=("$KIN_CONS_PID")

"$HALLOW_BIN" run -c "$WORK_DIR/kinesis_producer.toml" >"$WORK_DIR/kinesis_producer.out" 2>"$WORK_DIR/kinesis_producer.err" &
KIN_PROD_PID=$!
PIDS+=("$KIN_PROD_PID")

wait_http_ok "http://127.0.0.1:${PORT_ADMIN_B}/readyz" "Kinesis Consumer Hallow"
wait_http_ok "http://127.0.0.1:${PORT_ADMIN_A}/readyz" "Kinesis Producer Hallow"

KIN_START_MS="$(now_ms)"
SENT_KIN="$(send_otlp_logs_batches "http://127.0.0.1:${PORT_HTTP_A}/v1/logs" "aws_kinesis_seq" 500 50 "aws-kinesis-e2e")"
echo "    Ingested ${SENT_KIN} logs into Hallow Producer (:34318) -> real AWS Kinesis..."

KIN_UNIQUE=0
for _ in $(seq 1 150); do
  KIN_UNIQUE="$(curl -fsS "http://127.0.0.1:${PORT_SINK}/stats" | python3 -c 'import json,sys; print(json.load(sys.stdin)["kinesis_unique"])')"
  if [ "$KIN_UNIQUE" -ge 500 ]; then
    break
  fi
  sleep 0.2
done
KIN_ELAPSED_MS=$(( $(now_ms) - KIN_START_MS ))

PROD_METRICS="$(curl -fsS "http://127.0.0.1:${PORT_ADMIN_A}/metrics" || true)"
CONS_METRICS="$(curl -fsS "http://127.0.0.1:${PORT_ADMIN_B}/metrics" || true)"
PROD_SENT="$(printf '%s\n' "$PROD_METRICS" | awk '/^hallow_dest_events_sent_total\{dest="aws_kinesis"/{print $2}' | tail -n1)"
PROD_FAIL="$(printf '%s\n' "$PROD_METRICS" | awk '/^hallow_dest_failures_total\{dest="aws_kinesis"/{print $2}' | tail -n1)"
CONS_RECS="$(printf '%s\n' "$CONS_METRICS" | awk '/^hallow_source_events_total\{source="kinesis"\}/{print $2}' | tail -n1)"
CONS_AUTH_ERR="$(printf '%s\n' "$CONS_METRICS" | awk '/^hallow_source_rejected_total\{reason="auth"\}/{print $2}' | tail -n1)"

echo "    Producer dest events_sent=${PROD_SENT:-0} failures=${PROD_FAIL:-0}"
echo "    Consumer source kinesis_records=${CONS_RECS:-0} rejected_auth=${CONS_AUTH_ERR:-0}"
echo "    Webhook sink unique events=${KIN_UNIQUE}/500 in ${KIN_ELAPSED_MS}ms"

stop_pid "$KIN_PROD_PID"
stop_pid "$KIN_CONS_PID"

if [ "$KIN_UNIQUE" -ne 500 ]; then
  echo "ERROR: Test 1 FAILED — expected 500/500 unique Kinesis round-trip logs, got ${KIN_UNIQUE}/500!" >&2
  echo "--- Producer stderr ---" >&2
  cat "$WORK_DIR/kinesis_producer.err" >&2 || true
  echo "--- Consumer stderr ---" >&2
  cat "$WORK_DIR/kinesis_consumer.err" >&2 || true
  exit 1
fi
echo "==> [TEST 1] PASS — 500/500 unique events round-tripped live through real AWS Kinesis (${KIN_ELAPSED_MS}ms)!"

# ============================================================================
# TEST 2: Real AWS S3 If-Match HA Leader SIGKILL Failover + Cold Parquet + Replay
# ============================================================================
echo ""
echo "========================================================================"
echo "==> [TEST 2] Real AWS S3 Native If-Match HA Leader + Cold Parquet + Replay"
echo "========================================================================"
echo "    Creating S3 bucket: s3://${S3_BUCKET} (${AWS_REGION})..."
if [ "$AWS_REGION" = "us-east-1" ]; then
  aws_cmd s3api create-bucket --bucket "$S3_BUCKET" >/dev/null
else
  aws_cmd s3api create-bucket --bucket "$S3_BUCKET" --create-bucket-configuration "LocationConstraint=${AWS_REGION}" >/dev/null
fi
S3_CREATED=1
aws_cmd s3api wait bucket-exists --bucket "$S3_BUCKET"

# --- Part 2A: Real AWS S3 If-Match HA Leader SIGKILL Failover ---
echo "    [2A] Booting 2 live hallow leader replicas (:39095, :39096) on s3://${S3_BUCKET}/ha..."
mkdir -p "$WORK_DIR/leader-a-data" "$WORK_DIR/leader-b-data"

cat > "$WORK_DIR/leader-a.toml" <<EOF
bind_addr = "127.0.0.1:${PORT_LEADER_A}"
data_dir = "${WORK_DIR}/leader-a-data"
signing_secret = "hallow-e2e-ha-signing-secret"
ui_enabled = false

[ha]
enabled = true
store_uri = "s3://${S3_BUCKET}/ha"
region = "${AWS_REGION}"
allow_http = false
node_id = "leader-a"
advertise_url = "http://127.0.0.1:${PORT_LEADER_A}"
lease_ttl_ms = 2000
renew_interval_ms = 400
EOF

cat > "$WORK_DIR/leader-b.toml" <<EOF
bind_addr = "127.0.0.1:${PORT_LEADER_B}"
data_dir = "${WORK_DIR}/leader-b-data"
signing_secret = "hallow-e2e-ha-signing-secret"
ui_enabled = false

[ha]
enabled = true
store_uri = "s3://${S3_BUCKET}/ha"
region = "${AWS_REGION}"
allow_http = false
node_id = "leader-b"
advertise_url = "http://127.0.0.1:${PORT_LEADER_B}"
lease_ttl_ms = 2000
renew_interval_ms = 400
EOF

"$HALLOW_BIN" leader -c "$WORK_DIR/leader-a.toml" >"$WORK_DIR/leader-a.out" 2>"$WORK_DIR/leader-a.err" &
LEADER_A_PID=$!
PIDS+=("$LEADER_A_PID")

# Slight stagger so leader-a wins epoch=1 cleanly before leader-b joins as Standby
sleep 0.4
"$HALLOW_BIN" leader -c "$WORK_DIR/leader-b.toml" >"$WORK_DIR/leader-b.out" 2>"$WORK_DIR/leader-b.err" &
LEADER_B_PID=$!
PIDS+=("$LEADER_B_PID")

wait_http_ok "http://127.0.0.1:${PORT_LEADER_A}/readyz" "HA Leader A"
wait_http_ok "http://127.0.0.1:${PORT_LEADER_B}/readyz" "HA Leader B"

ACTIVE_PORT=""
ACTIVE_PID=""
STANDBY_PORT=""
STANDBY_PID=""
for _ in $(seq 1 80); do
  ST_A="$(curl -fsS "http://127.0.0.1:${PORT_LEADER_A}/api/v1/ha/status")"
  ST_B="$(curl -fsS "http://127.0.0.1:${PORT_LEADER_B}/api/v1/ha/status")"
  ROLE_A="$(printf '%s' "$ST_A" | python3 -c 'import json,sys; print(json.load(sys.stdin)["role"])')"
  ROLE_B="$(printf '%s' "$ST_B" | python3 -c 'import json,sys; print(json.load(sys.stdin)["role"])')"
  EPOCH_A="$(printf '%s' "$ST_A" | python3 -c 'import json,sys; print(json.load(sys.stdin)["epoch"])')"
  EPOCH_B="$(printf '%s' "$ST_B" | python3 -c 'import json,sys; print(json.load(sys.stdin)["epoch"])')"
  LURL_A="$(printf '%s' "$ST_A" | python3 -c 'import json,sys; print(json.load(sys.stdin)["leader_url"])')"
  LURL_B="$(printf '%s' "$ST_B" | python3 -c 'import json,sys; print(json.load(sys.stdin)["leader_url"])')"
  if [ "$ROLE_A" = "active" ] && [ "$ROLE_B" = "standby" ] && [ "$EPOCH_A" -eq 1 ] && [ -n "$LURL_B" ]; then
    ACTIVE_PORT="$PORT_LEADER_A"; ACTIVE_PID="$LEADER_A_PID"
    STANDBY_PORT="$PORT_LEADER_B"; STANDBY_PID="$LEADER_B_PID"
    break
  elif [ "$ROLE_B" = "active" ] && [ "$ROLE_A" = "standby" ] && [ "$EPOCH_B" -eq 1 ] && [ -n "$LURL_A" ]; then
    ACTIVE_PORT="$PORT_LEADER_B"; ACTIVE_PID="$LEADER_B_PID"
    STANDBY_PORT="$PORT_LEADER_A"; STANDBY_PID="$LEADER_A_PID"
    break
  fi
  sleep 0.1
done

if [ -z "$ACTIVE_PORT" ]; then
  echo "ERROR: HA Leaders failed to converge to 1 Active (epoch=1) + 1 Standby!" >&2
  echo "Leader A: ${ST_A:-none}" >&2
  echo "Leader B: ${ST_B:-none}" >&2
  exit 1
fi
echo "    Converged: Active=:${ACTIVE_PORT} (epoch=1), Standby=:${STANDBY_PORT}"

# Upload bundle v1 via Standby and verify 307 Temporary Redirect + successful replicated upload
BUNDLE_JSON='{"description":"aws-s3-ha-v1","config_toml":"[pii]\nenabled = true\n"}'
REDIR_HDRS="$WORK_DIR/standby_307.hdr"
REDIR_CODE="$(curl -sS -D "$REDIR_HDRS" -o /dev/null -w '%{http_code}' \
  -X POST -H 'Content-Type: application/json' -d "$BUNDLE_JSON" \
  "http://127.0.0.1:${STANDBY_PORT}/api/v1/groups/default/bundles")"
REDIR_LOC="$(awk 'tolower($1)=="location:"{gsub("\r",""); print $2}' "$REDIR_HDRS")"
echo "    Standby POST /bundles -> HTTP ${REDIR_CODE}, Location: ${REDIR_LOC}"
if [ "$REDIR_CODE" != "307" ] || [ "$REDIR_LOC" != "http://127.0.0.1:${ACTIVE_PORT}/api/v1/groups/default/bundles" ]; then
  echo "ERROR: Expected Standby 307 redirect to Active leader!" >&2
  cat "$REDIR_HDRS" >&2
  exit 1
fi

UPLOAD_RESP="$WORK_DIR/bundle_v1.json"
UPLOAD_CODE="$(curl -sS -o "$UPLOAD_RESP" -w '%{http_code}' \
  -X POST -H 'Content-Type: application/json' -d "$BUNDLE_JSON" \
  "$REDIR_LOC")"
UPLOAD_VER="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "$UPLOAD_RESP")"
UPLOAD_SHA="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["sha256"])' "$UPLOAD_RESP")"
echo "    Followed 307 -> HTTP ${UPLOAD_CODE}, bundle version=v${UPLOAD_VER}, sha256=${UPLOAD_SHA:0:16}..."
if [ "$UPLOAD_CODE" != "201" ] || [ "$UPLOAD_VER" != "1" ]; then
  echo "ERROR: Expected HTTP 201 and version=1 after following 307 redirect!" >&2
  cat "$UPLOAD_RESP" >&2
  exit 1
fi

echo "    Real S3 HA state objects:"
aws_cmd s3 ls "s3://${S3_BUCKET}/ha/" --recursive | sed 's/^/      /'

# SIGKILL Active Leader and measure real AWS S3 If-Match promotion latency!
T_KILL_MS="$(now_ms)"
kill -9 "$ACTIVE_PID"
wait "$ACTIVE_PID" 2>/dev/null || true

PROMOTED=0
PROMOTE_EPOCH=0
FAILOVER_MS=0
for _ in $(seq 1 160); do
  ST_NEW="$(curl -fsS "http://127.0.0.1:${STANDBY_PORT}/api/v1/ha/status" 2>/dev/null || true)"
  NEW_ROLE="$(printf '%s' "$ST_NEW" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("role",""))' 2>/dev/null || true)"
  NEW_EPOCH="$(printf '%s' "$ST_NEW" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("epoch",0))' 2>/dev/null || echo 0)"
  if [ "$NEW_ROLE" = "active" ] && [ "$NEW_EPOCH" -eq 2 ]; then
    FAILOVER_MS=$(( $(now_ms) - T_KILL_MS ))
    PROMOTED=1
    PROMOTE_EPOCH="$NEW_EPOCH"
    break
  fi
  sleep 0.05
done

if [ "$PROMOTED" -ne 1 ]; then
  echo "ERROR: Standby did not promote to active epoch=2 after SIGKILL! Last status: ${ST_NEW:-none}" >&2
  exit 1
fi

BUNDLES_AFTER="$(curl -fsS "http://127.0.0.1:${STANDBY_PORT}/api/v1/groups/default/bundles")"
PRESERVED_SHA="$(printf '%s' "$BUNDLES_AFTER" | python3 -c 'import json,sys; bs=json.load(sys.stdin)["bundles"]; print(bs[0]["sha256"] if bs else "")')"
echo "    SIGKILL Failover: Standby promoted to Active (epoch=${PROMOTE_EPOCH}) in ${FAILOVER_MS}ms; v1 sha256=${PRESERVED_SHA:0:16}..."

stop_pid "$STANDBY_PID"

if [ "$FAILOVER_MS" -ge 5000 ]; then
  echo "ERROR: Real S3 HA failover latency ${FAILOVER_MS}ms exceeded 5000ms SLA!" >&2
  exit 1
fi
if [ "$PRESERVED_SHA" != "$UPLOAD_SHA" ]; then
  echo "ERROR: Bundle v1 was NOT preserved across S3 HA failover (expected ${UPLOAD_SHA}, got ${PRESERVED_SHA})!" >&2
  exit 1
fi
echo "==> [TEST 2A] PASS — Real AWS S3 If-Match HA SIGKILL failover in ${FAILOVER_MS}ms (< 5000ms), epoch=2, v1 preserved!"

# --- Part 2B: Real AWS S3 Cold Zstd Parquet + Live hallow replay ---
echo "    [2B] Testing Real AWS S3 Cold Zstd Parquet (1,000 logs) + Live hallow replay..."
cat > "$WORK_DIR/cold_s3.toml" <<EOF
[ingress]
grpc_addr = "127.0.0.1:${PORT_GRPC_A}"
http_addr = "127.0.0.1:${PORT_HTTP_A}"
admin_addr = "127.0.0.1:${PORT_ADMIN_A}"
engine_shards = 1
reuse_port = false
pin_shard_cores = false

[arena]
max_trace_mem = "16MiB"

[hot_export]
enabled = false

[logs]
enabled = false

[cold_tap]
enabled = true
destination = "s3://${S3_BUCKET}/cold"
region = "${AWS_REGION}"
node_id = "aws-e2e-0"
zstd_level = 3
max_rows = 1000
flush_interval = "2s"
EOF

"$HALLOW_BIN" run -c "$WORK_DIR/cold_s3.toml" >"$WORK_DIR/cold_s3.out" 2>"$WORK_DIR/cold_s3.err" &
COLD_PID=$!
PIDS+=("$COLD_PID")
wait_http_ok "http://127.0.0.1:${PORT_ADMIN_A}/readyz" "S3 Cold Tap Hallow"

SENT_COLD="$(send_otlp_logs_batches "http://127.0.0.1:${PORT_HTTP_A}/v1/logs" "aws_s3_cold_seq" 1000 100 "aws-s3-cold-e2e")"
echo "    Ingested ${SENT_COLD} logs into Hallow (:34318) -> cleanly shutting down to flush Zstd Parquet to S3..."
sleep 0.5
kill -TERM "$COLD_PID"
wait "$COLD_PID" || true

PARQUET_LIST="$(aws_cmd s3 ls "s3://${S3_BUCKET}/cold/" --recursive | grep '\.parquet$' || true)"
PARQUET_COUNT="$(printf '%s\n' "$PARQUET_LIST" | grep -c '\.parquet$' || true)"
echo "    Real S3 Parquet objects (${PARQUET_COUNT}):"
printf '%s\n' "$PARQUET_LIST" | sed 's/^/      /'

if [ "$PARQUET_COUNT" -lt 1 ]; then
  echo "ERROR: No .parquet files found in s3://${S3_BUCKET}/cold/!" >&2
  cat "$WORK_DIR/cold_s3.err" >&2 || true
  exit 1
fi

REPLAY_OUT="$("$HALLOW_BIN" replay \
  --source "s3://${S3_BUCKET}/cold" \
  --source-region "$AWS_REGION" \
  --target-kind webhook \
  --target-endpoint "http://127.0.0.1:${PORT_SINK}/replay")"
echo "    hallow replay report: ${REPLAY_OUT}"

REPLAY_ROWS="$(printf '%s' "$REPLAY_OUT" | python3 -c 'import json,sys; print(json.load(sys.stdin)["rows_replayed"])')"
REPLAY_FAILS="$(printf '%s' "$REPLAY_OUT" | python3 -c 'import json,sys; print(json.load(sys.stdin)["failures"])')"
REPLAY_UNIQUE="$(curl -fsS "http://127.0.0.1:${PORT_SINK}/stats" | python3 -c 'import json,sys; print(json.load(sys.stdin)["replay_unique"])')"
echo "    Webhook sink replayed unique rows: ${REPLAY_UNIQUE}/1000 (report rows_replayed=${REPLAY_ROWS}, failures=${REPLAY_FAILS})"

if [ "$REPLAY_ROWS" -ne 1000 ] || [ "$REPLAY_FAILS" -ne 0 ] || [ "$REPLAY_UNIQUE" -ne 1000 ]; then
  echo "ERROR: Test 2B FAILED — expected 1000/1000 replayed rows with 0 failures!" >&2
  exit 1
fi
echo "==> [TEST 2B] PASS — Real AWS S3 Zstd Parquet (${PARQUET_COUNT} file(s)) + Live hallow replay 1,000/1,000 rows!"

# ============================================================================
# TEST 3: Real AWS Secrets Manager (aws-sm://) + Real AWS KMS (aws-kms://)
# ============================================================================
echo ""
echo "========================================================================"
echo "==> [TEST 3] Real AWS Secrets Manager (aws-sm://) + AWS KMS (aws-kms://)"
echo "========================================================================"
SM_TOK="hallow-live-sm-$(python3 -c 'import secrets; print(secrets.token_hex(16))')"
KMS_TOK="hallow-live-kms-$(python3 -c 'import secrets; print(secrets.token_hex(16))')"

echo "    Creating Secrets Manager secret: ${SM_SECRET_NAME}..."
aws_cmd secretsmanager create-secret \
  --name "$SM_SECRET_NAME" \
  --description "Temporary Hallow M18.3 live E2E secret" \
  --secret-string "$SM_TOK" >/dev/null
SM_CREATED=1

echo "    Creating symmetric KMS key (${KMS_DESC})..."
KMS_KEY_ID="$(aws_cmd kms create-key \
  --description "$KMS_DESC" \
  --tags TagKey=HallowE2E,TagValue=true \
  --query 'KeyMetadata.KeyId' --output text)"
echo "    Created KMS key ID: ${KMS_KEY_ID}"

umask 077
printf '%s' "$KMS_TOK" > "$WORK_DIR/kms_plaintext.bin"
CIPHER_B64="$(aws_cmd kms encrypt \
  --key-id "$KMS_KEY_ID" \
  --plaintext "fileb://${WORK_DIR}/kms_plaintext.bin" \
  --query 'CiphertextBlob' --output text)"
rm -f "$WORK_DIR/kms_plaintext.bin"
umask 022

cat > "$WORK_DIR/secrets_e2e.toml" <<EOF
[ingress]
grpc_addr = "127.0.0.1:${PORT_GRPC_A}"
http_addr = "127.0.0.1:${PORT_HTTP_A}"
admin_addr = "127.0.0.1:${PORT_ADMIN_A}"
engine_shards = 1
reuse_port = false
pin_shard_cores = false

[arena]
max_trace_mem = "16MiB"

[hot_export]
enabled = false

[logs]
enabled = false
batch_max_records = 1

[destinations]
enabled = true

[[destinations.destinations]]
name = "webhook_aws_sm"
kind = "webhook"
endpoint = "http://127.0.0.1:${PORT_SINK}/auth-sm"
auth_mode = "bearer"
token = "aws-sm://${SM_SECRET_NAME}"
timeout_ms = 5000
max_retries = 2

[[destinations.destinations]]
name = "webhook_aws_kms"
kind = "webhook"
endpoint = "http://127.0.0.1:${PORT_SINK}/auth-kms"
auth_mode = "bearer"
token = "aws-kms://${KMS_KEY_ID}#${CIPHER_B64}"
timeout_ms = 5000
max_retries = 2
EOF

"$HALLOW_BIN" run -c "$WORK_DIR/secrets_e2e.toml" >"$WORK_DIR/secrets_e2e.out" 2>"$WORK_DIR/secrets_e2e.err" &
SEC_PID=$!
PIDS+=("$SEC_PID")
wait_http_ok "http://127.0.0.1:${PORT_ADMIN_A}/readyz" "Secrets E2E Hallow"

send_otlp_logs_batches "http://127.0.0.1:${PORT_HTTP_A}/v1/logs" "aws_secrets_seq" 5 1 "aws-secrets-e2e" >/dev/null

for _ in $(seq 1 50); do
  BOTH_OK="$(curl -fsS "http://127.0.0.1:${PORT_SINK}/stats" | python3 -c 'import json,sys; s=json.load(sys.stdin); print(1 if s["auth_sm_requests"]>=1 and s["auth_kms_requests"]>=1 else 0)')"
  if [ "$BOTH_OK" -eq 1 ]; then
    break
  fi
  sleep 0.1
done

SEC_STATS="$(curl -fsS "http://127.0.0.1:${PORT_SINK}/stats")"
SEC_METRICS="$(curl -fsS "http://127.0.0.1:${PORT_ADMIN_A}/metrics")"
stop_pid "$SEC_PID"

python3 - "$SEC_STATS" "$SM_TOK" "$KMS_TOK" "$SEC_METRICS" "$WORK_DIR/secrets_e2e.err" <<'PY'
import json, sys

stats = json.loads(sys.argv[1])
sm_tok = sys.argv[2]
kms_tok = sys.argv[3]
metrics = sys.argv[4]
stderr_text = open(sys.argv[5], "r", encoding="utf-8", errors="replace").read()

sm_hdrs = stats.get("auth_sm_headers", [])
kms_hdrs = stats.get("auth_kms_headers", [])
exp_sm = f"Bearer {sm_tok}"
exp_kms = f"Bearer {kms_tok}"

errors = []
if not sm_hdrs:
    errors.append("No /auth-sm requests received")
elif exp_sm not in sm_hdrs:
    sample = sm_hdrs[0]
    safe = sample if (sm_tok not in sample) else "<redacted>"
    errors.append(f"aws-sm:// Bearer header mismatch: received '{safe}' instead of decrypted AWS Secrets Manager token")

if not kms_hdrs:
    errors.append("No /auth-kms requests received")
elif exp_kms not in kms_hdrs:
    sample = kms_hdrs[0]
    safe = sample if (kms_tok not in sample) else "<redacted>"
    errors.append(f"aws-kms:// Bearer header mismatch: received '{safe}' instead of decrypted AWS KMS plaintext token")

if sm_tok in metrics or kms_tok in metrics:
    errors.append("SECURITY LEAK: Plaintext secret token appeared in /metrics!")
if sm_tok in stderr_text or kms_tok in stderr_text:
    errors.append("SECURITY LEAK: Plaintext secret token appeared in Hallow stderr logs!")

if errors:
    for e in errors:
        print(f"ERROR: {e}", file=sys.stderr)
    sys.exit(1)

print(f"    aws-sm://  Authorization header: EXACT MATCH ({len(sm_hdrs)} reqs)")
print(f"    aws-kms:// Authorization header: EXACT MATCH ({len(kms_hdrs)} reqs)")
print("    Redaction check (/metrics + stderr): 0 plaintext token leaks")
PY

echo "==> [TEST 3] PASS — Real AWS Secrets Manager & AWS KMS live resolution + zero-leak redaction verified!"

echo ""
echo "========================================================================"
echo "==> ALL LIVE AWS CLOUD SERVICES E2E TESTS PASSED!"
echo "    Test 1 (Kinesis PutRecords -> GetRecords): ${KIN_UNIQUE}/500 (${KIN_ELAPSED_MS}ms)"
echo "    Test 2A (S3 If-Match HA SIGKILL Failover): ${FAILOVER_MS}ms (epoch=${PROMOTE_EPOCH}, v1 preserved)"
echo "    Test 2B (S3 Cold Zstd Parquet + Replay)  : ${REPLAY_UNIQUE}/1000 (${PARQUET_COUNT} parquet file(s))"
echo "    Test 3 (AWS SM + AWS KMS Auth/Redaction) : PASS (0 leaks)"
echo "========================================================================"
