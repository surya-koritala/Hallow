#!/usr/bin/env bash
# ==============================================================================
# Hallow Task 7 — HEC-Compatible Test Server Outage & Durability Benchmark
#                 (Hallow vs. Vector vs. optional Cribl Stream)
# ==============================================================================
#
# IMPORTANT: Runs against a lightweight HTTP HEC-compatible test server
# (`hec_test_server.py`), NOT Splunk Enterprise. All generated results and
# reports are labeled: "HEC-compatible test server, not Splunk".
#
# Tests all 7 outage scenarios x REPEATS (default 3) with continuous traffic
# flowing before, during, and after every outage:
#   1. server_stopped               : stop HEC test server (ECONNREFUSED)
#   2. server_stalled               : freeze HEC test server (TCP accepts hang)
#   3. server_503                   : HEC test server returns HTTP 503 busy
#   4. server_stopped_router_kill9  : stop server + `kill -9` router mid-outage
#                                     without pausing traffic, restart router
#   5a. accept_no_index_ack_off     : server returns HTTP 200 but never indexes
#                                     (indexer ack OFF on router)
#   5b. accept_no_index_ack_on      : server returns HTTP 200 + ackId (ack=false)
#                                     but never indexes (indexer ack ON on router).
#                                     Hallow uses built-in default ack timeout (30s);
#                                     Vector runs TWICE: 5b_default (query_interval=10,
#                                     retry_limit=30 defaults) and 5b_retry255
#                                     (query_interval=10, retry_limit=255).
#   6. spool_overflow               : outage exceeding equal 260 MiB disk buffer
#                                     (272,629,760 B > Vector's 268,435,488 B
#                                     minimum) across every tool (Vector uses
#                                     buffer.when_full="block")
#
# Guarantees:
#   - Requires non-empty AWS_PROFILE (refuses to use default profile).
#   - Refuses to run on a dirty git tree or commit missing all merged code.
#   - Calculates estimated total run time up front and refuses to start if it
#     meets or exceeds AUTO_TERMINATE_MINS (run one tool or case subset per
#     invocation so instances never outlive their safety timer).
#   - Launches EC2 with `--instance-initiated-shutdown-behavior terminate` and
#     `shutdown -h +AUTO_TERMINATE_MINS` user-data safety timer.
#   - Records each instance ID immediately after its launch so partial launch
#     failures can never orphan an instance.
#   - macOS bash 3.2 compatible (no bash 4+ case conversion, no unguarded empty
#     arrays under set -u, no GNU date +%s%N).
#   - Cribl is OFF by default (`INCLUDE_CRIBL=0`).
#   - Separates config validation from daemon startup and redirects stdin,
#     stdout, and stderr on every background remote process (no SSH hangs).
#   - Tracks exact saved daemon PIDs (never `pgrep -f`) for Case 4 kill -9 proof.
#   - Polls `/services/collector/ack` for any tool whose HEC source returns an
#     `ackId` (such as Vector) and reports BOTH HTTP 2xx accepted events and
#     ack-confirmed accepted events.
#   - Proves 100% healthy baseline delivery before every case and actively
#     verifies each outage actually occurred during the outage window.
#   - Computes loss by exact set diff (`accepted_seq_ids - received_seq_ids`),
#     reports duplicates separately, and measures recovery identically on the
#     test server's clock from "server is back" to "last missing ID arrived".
#
# Usage (ONLY after explicit approval of AWS instance list & cost):
#   AWS_PROFILE=myprofile TOOLS=hallow ./benchmarks/aws/run_hec_outage_suite.sh
#   AWS_PROFILE=myprofile TOOLS=vector ./benchmarks/aws/run_hec_outage_suite.sh
#
# Optional overrides:
#   AWS_REGION=us-east-2
#   INSTANCE_TYPE=c7g.2xlarge
#   TOOLS=hallow                      # run one tool per invocation ("hallow" or "vector")
#   CASES="1 2 3 4 5a 5b 6"           # or split into e.g. "1 2 3 4" and "5a 5b 6"
#   AUTO_TERMINATE_MINS=420           # must exceed calculated estimated run time
#   OUTAGE_SECS=600
#   REPEATS=3
#   EVENTS_PER_SEC=200
#   PAYLOAD_BYTES=220
#   CASE6_SPOOL_MB=260                # 272,629,760 B (> Vector 268,435,488 B min)
#   CASE6_EVENTS_PER_SEC=500
#   CASE6_PAYLOAD_BYTES=2048          # ~1.1 MB/s => ~660 MiB in 600s (> 260 MiB cap)
#   INCLUDE_CRIBL=0                   # set 1 only after clearing Cribl license terms
#   VECTOR_VER=0.64.0
#   CRIBL_VER=4.21.2
#   CRIBL_BUILD=4.21.2-6bb7f54b
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

AWS_PROFILE="${AWS_PROFILE:-}"
AWS_REGION="${AWS_REGION:-us-east-2}"
INSTANCE_TYPE="${INSTANCE_TYPE:-c7g.2xlarge}"
AUTO_TERMINATE_MINS="${AUTO_TERMINATE_MINS:-420}"
OUTAGE_SECS="${OUTAGE_SECS:-600}"
WARMUP_SECS="${WARMUP_SECS:-20}"
POST_RECOVERY_SECS="${POST_RECOVERY_SECS:-20}"
REPEATS="${REPEATS:-3}"
EVENTS_PER_SEC="${EVENTS_PER_SEC:-200}"
PAYLOAD_BYTES="${PAYLOAD_BYTES:-220}"
NORMAL_SPOOL_MB="${NORMAL_SPOOL_MB:-512}"
CASE6_SPOOL_MB="${CASE6_SPOOL_MB:-260}"
CASE6_EVENTS_PER_SEC="${CASE6_EVENTS_PER_SEC:-600}"
CASE6_PAYLOAD_BYTES="${CASE6_PAYLOAD_BYTES:-2048}"
INCLUDE_CRIBL="${INCLUDE_CRIBL:-0}"
VECTOR_VER="${VECTOR_VER:-0.64.0}"
CRIBL_VER="${CRIBL_VER:-4.21.2}"
CRIBL_BUILD="${CRIBL_BUILD:-4.21.2-6bb7f54b}"
RUST_TOOLCHAIN="${RUST_TOOLCHAIN:-1.97.1}"
TOOLS="${TOOLS:-hallow}"
CASES="${CASES:-1 2 3 4 5a 5b 6}"
HEC_TOKEN="${HEC_TOKEN:-11111111-2222-3333-4444-555555555555}"

if [ -z "$AWS_PROFILE" ]; then
  echo "ERROR: AWS_PROFILE must be set (refusing to use the default AWS profile)." >&2
  exit 2
fi

if [ "$CASE6_SPOOL_MB" -lt 260 ]; then
  echo "ERROR: CASE6_SPOOL_MB=${CASE6_SPOOL_MB} is too small; Vector v2 disk buffer requires >= 268,435,488 B (use >= 260 MiB)." >&2
  exit 2
fi

# Validate Cribl opt-in if explicitly requested in TOOLS
for t in $TOOLS; do
  if [ "$t" = "cribl" ] && [ "$INCLUDE_CRIBL" != "1" ]; then
    echo "ERROR: 'cribl' requested in TOOLS without INCLUDE_CRIBL=1 (Cribl is off by default until license terms are cleared)." >&2
    exit 2
  fi
done
TOOLS_LIST="$TOOLS"

# Calculate estimated runtime and refuse to start if >= AUTO_TERMINATE_MINS
# Note: for Vector, case "5b" expands into two variants (5b_default + 5b_retry255).
RUN_SLOTS=0
EXTRA_5B_SECS=0
for t in $TOOLS_LIST; do
  for c in $CASES; do
    if [ "$t" = "vector" ] && [ "$c" = "5b" ]; then
      RUN_SLOTS=$((RUN_SLOTS + 2))
      EXTRA_5B_SECS=$((EXTRA_5B_SECS + 300))
    elif [ "$t" = "vector" ] && [ "$c" = "5b_default" ]; then
      RUN_SLOTS=$((RUN_SLOTS + 1))
      EXTRA_5B_SECS=$((EXTRA_5B_SECS + 300))
    elif [ "$t" != "vector" ] && [ "$c" = "5b_retry255" ]; then
      continue
    else
      RUN_SLOTS=$((RUN_SLOTS + 1))
    fi
  done
done
# Per repeat: preflight (~15s) + warmup + outage + post_recovery + drain/reconcile (~90s)
PER_REPEAT_SECS=$((WARMUP_SECS + OUTAGE_SECS + POST_RECOVERY_SECS + 105))
SETUP_AND_MARGIN_MINS=40
EST_WORK_MINS=$((((RUN_SLOTS * REPEATS * PER_REPEAT_SECS) + (EXTRA_5B_SECS * REPEATS) + 59) / 60))
EST_TOTAL_MINS=$((EST_WORK_MINS + SETUP_AND_MARGIN_MINS))
if [ "$EST_TOTAL_MINS" -ge "$AUTO_TERMINATE_MINS" ]; then
  echo "ERROR: Estimated run time (${EST_TOTAL_MINS} min = ${RUN_SLOTS} tool-case slot(s) x ${REPEATS} repeat(s) x ${PER_REPEAT_SECS}s + ${EXTRA_5B_SECS}s*${REPEATS} ack-drain + ${SETUP_AND_MARGIN_MINS}m setup/margin) meets or exceeds AUTO_TERMINATE_MINS=${AUTO_TERMINATE_MINS}." >&2
  echo "       Split into separate runs per tool (TOOLS=hallow / TOOLS=vector) or case subset (CASES='1 2 3 4'), or raise AUTO_TERMINATE_MINS." >&2
  exit 2
fi

GIT_SHA="$(git rev-parse HEAD 2>/dev/null || echo unknown)"
GIT_DIRTY="$(git status --porcelain 2>/dev/null | wc -l | tr -d ' ')"

if [ "$GIT_DIRTY" != "0" ]; then
  echo "ERROR: Refusing to run benchmark on a dirty working tree (${GIT_DIRTY} modified/untracked files). Commit/merge all code first." >&2
  exit 2
fi
if ! grep -q "splunk_hec_ack_enabled" src/destinations/mod.rs || ! grep -q "batch_max_rows" src/destinations/mod.rs || ! grep -q "mixed-load" src/bench.rs; then
  echo "ERROR: HEAD (${GIT_SHA}) does not contain all merged code (requires PRs #30, #31, #32, #33 merged). Refusing to run." >&2
  exit 2
fi

RUN_TS="$(date -u +%Y%m%dT%H%M%SZ)"
RUN_TS_LOWER="$(printf '%s' "$RUN_TS" | tr '[:upper:]' '[:lower:]')"
RUN_ID="hallow-hec-outage-${RUN_TS_LOWER}-$(openssl rand -hex 3)"
RAW_DIR="${REPO_ROOT}/benchmarks/results/raw/hec-outage-${RUN_TS}"
REPORT_MD="${REPO_ROOT}/benchmarks/results/task7-hec-outage-suite.md"
mkdir -p "${RAW_DIR}/runs" "${RAW_DIR}/configs"

KEY_NAME="${RUN_ID}-key"
KEY_FILE="${RAW_DIR}/${KEY_NAME}.pem"
USER_DATA_FILE="${RAW_DIR}/.ec2-userdata.sh"
SG_ID=""
CREATED_KEY=0
INSTANCE_IDS=()
CLEANUP_DONE=0

cat > "$USER_DATA_FILE" <<EOF
#!/bin/bash
shutdown -h +${AUTO_TERMINATE_MINS} "Hallow HEC outage suite safety auto-terminate timer"
EOF

log() { printf '[%s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }

aws_cmd() {
  aws --profile "$AWS_PROFILE" --region "$AWS_REGION" "$@"
}

record_instance() {
  local id="$1"
  if [ -n "$id" ] && [ "$id" != "None" ]; then
    INSTANCE_IDS+=("$id")
    printf '%s\n' "$id" >> "${RAW_DIR}/launched_instances.txt"
  fi
}

cleanup() {
  if [ "$CLEANUP_DONE" = "1" ]; then return; fi
  CLEANUP_DONE=1
  local rc=$?
  log "==> Cleaning up ephemeral AWS resources (${RUN_ID})..."
  if [ "${#INSTANCE_IDS[@]}" -gt 0 ]; then
    aws_cmd ec2 terminate-instances --instance-ids ${INSTANCE_IDS[@]+"${INSTANCE_IDS[@]}"} >/dev/null 2>&1 || true
    aws_cmd ec2 wait instance-terminated --instance-ids ${INSTANCE_IDS[@]+"${INSTANCE_IDS[@]}"} >/dev/null 2>&1 || true
  fi
  if [ -n "$SG_ID" ]; then
    local i=0
    while [ "$i" -lt 6 ]; do
      aws_cmd ec2 delete-security-group --group-id "$SG_ID" >/dev/null 2>&1 && break || sleep 5
      i=$((i + 1))
    done
  fi
  if [ "$CREATED_KEY" = "1" ]; then
    aws_cmd ec2 delete-key-pair --key-name "$KEY_NAME" >/dev/null 2>&1 || true
  fi
  rm -f "$KEY_FILE" "$USER_DATA_FILE"
  log "==> AWS cleanup complete (exit=${rc})."
  exit "$rc"
}
trap cleanup EXIT INT TERM

log "==> [1/7] Resolving AL2023 ARM64 AMI in ${AWS_REGION} (profile=${AWS_PROFILE}, commit=${GIT_SHA}, est=${EST_TOTAL_MINS}m < timer=${AUTO_TERMINATE_MINS}m)"
AMI_ARM="$(aws_cmd ssm get-parameter --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64 --query Parameter.Value --output text)"
VPC_ID="$(aws_cmd ec2 describe-vpcs --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text)"
SUBNET_ID="$(aws_cmd ec2 describe-subnets --filters Name=vpc-id,Values="${VPC_ID}" --query 'Subnets[0].SubnetId' --output text)"
MY_IP="$(curl -fsS https://checkip.amazonaws.com | tr -d '[:space:]')"

log "==> [2/7] Creating ephemeral SSH keypair & VPC security group"
aws_cmd ec2 create-key-pair --key-name "$KEY_NAME" --query KeyMaterial --output text > "$KEY_FILE"
CREATED_KEY=1
chmod 600 "$KEY_FILE"
SG_ID="$(aws_cmd ec2 create-security-group --group-name "${RUN_ID}-sg" --description "Ephemeral Hallow Task 7 HEC outage suite" --vpc-id "$VPC_ID" --query GroupId --output text)"
aws_cmd ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 22 --cidr "${MY_IP}/32" >/dev/null
aws_cmd ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol all --source-group "$SG_ID" >/dev/null

launch_node() {
  local role="$1" vol_gb="$2"
  aws_cmd ec2 run-instances \
    --image-id "$AMI_ARM" \
    --instance-type "$INSTANCE_TYPE" \
    --key-name "$KEY_NAME" \
    --security-group-ids "$SG_ID" \
    --subnet-id "$SUBNET_ID" \
    --instance-initiated-shutdown-behavior terminate \
    --user-data "file://${USER_DATA_FILE}" \
    --block-device-mappings "[{\"DeviceName\":\"/dev/xvda\",\"Ebs\":{\"VolumeSize\":${vol_gb},\"VolumeType\":\"gp3\",\"DeleteOnTermination\":true}}]" \
    --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=${RUN_ID}-${role}},{Key=Project,Value=Hallow}]" \
    --query 'Instances[0].InstanceId' --output text
}

log "==> [3/7] Launching 3x ${INSTANCE_TYPE} (HECSRV + SUT + LOADGEN, auto-terminate=${AUTO_TERMINATE_MINS}m)"
HECSRV_ID="$(launch_node hecsrv 30)"
record_instance "$HECSRV_ID"
log "    HECSRV launched: ${HECSRV_ID}"

SUT_ID="$(launch_node sut 30)"
record_instance "$SUT_ID"
log "    SUT launched: ${SUT_ID}"

LOADGEN_ID="$(launch_node loadgen 20)"
record_instance "$LOADGEN_ID"
log "    LOADGEN launched: ${LOADGEN_ID}"

aws_cmd ec2 wait instance-running --instance-ids ${INSTANCE_IDS[@]+"${INSTANCE_IDS[@]}"}
get_ip() { aws_cmd ec2 describe-instances --instance-ids "$1" --query "Reservations[0].Instances[0].$2" --output text; }
HECSRV_PUB="$(get_ip "$HECSRV_ID" PublicIpAddress)"
HECSRV_PRIV="$(get_ip "$HECSRV_ID" PrivateIpAddress)"
SUT_PUB="$(get_ip "$SUT_ID" PublicIpAddress)"
SUT_PRIV="$(get_ip "$SUT_ID" PrivateIpAddress)"
LOADGEN_PUB="$(get_ip "$LOADGEN_ID" PublicIpAddress)"

SSH_OPTS=(-i "$KEY_FILE" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 -o ServerAliveInterval=15)
rssh() { ssh "${SSH_OPTS[@]}" "ec2-user@$1" "$2"; }

for host in "$HECSRV_PUB" "$SUT_PUB" "$LOADGEN_PUB"; do
  i=0
  while [ "$i" -lt 60 ]; do
    if rssh "$host" "true" >/dev/null 2>&1; then break; fi
    sleep 3
    i=$((i + 1))
  done
done

log "==> [4/7] Provisioning HEC-compatible test server, Hallow + Vector v${VECTOR_VER} (Cribl=${INCLUDE_CRIBL}), and loadgen"
rssh "$HECSRV_PUB" "sudo dnf install -y -q python3 curl jq"
rssh "$LOADGEN_PUB" "sudo dnf install -y -q python3 curl jq"

# Upload lightweight HEC-compatible test server ("HEC-compatible test server, not Splunk"):
#   - POST /services/collector/event (gzip or plain, NDJSON or concatenated JSON)
#   - POST /services/collector/ack (per-channel ackId -> true|false)
#   - GET  /services/collector/health* (200 OK)
#   - POST /_ctrl (mode=ok|503|stall|accept_no_index, ack_enabled=true|false, reset=true, save=true)
#   - GET  /_stats and GET /_export (exact received seq_ids, timestamps, duplicates)
cat <<'PYEOF' | ssh "${SSH_OPTS[@]}" "ec2-user@${HECSRV_PUB}" "cat > /home/ec2-user/hec_test_server.py && chmod +x /home/ec2-user/hec_test_server.py"
#!/usr/bin/env python3
import argparse, gzip, json, os, re, signal, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SEQ_RE = re.compile(r"seq_id=(\d+)")

class State:
    def __init__(self, token, state_file=""):
        self.lock = threading.Lock()
        self.token = token
        self.state_file = state_file
        self.shutting_down = False
        self.reset(mode="ok", ack_enabled=True, clear_disk=False)
        if state_file and os.path.exists(state_file):
            self.load_from_disk()

    def reset(self, mode="ok", ack_enabled=True, clear_disk=True):
        with self.lock:
            self.mode = mode
            self.ack_enabled = bool(ack_enabled)
            self.next_ack_id = 1
            self.acks = {}                 # (channel, ack_id) -> bool
            self.received_counts = {}      # seq_id(int) -> int
            self.first_arrival_ts = {}     # seq_id(int) -> float epoch seconds
            self.last_arrival_ts = {}      # seq_id(int) -> float epoch seconds
            self.event_id_counts = {}      # hallow_event_id(str) -> int
            self.total_indexed = 0
            self.http_503_count = 0
            self.stalled_count = 0
            self.accepted_not_indexed = 0
            self.server_back_ts = 0.0
            if clear_disk and self.state_file and os.path.exists(self.state_file):
                try:
                    os.remove(self.state_file)
                except OSError:
                    pass

    def save_to_disk(self):
        if not self.state_file:
            return
        with self.lock:
            snap = {
                "mode": self.mode,
                "ack_enabled": self.ack_enabled,
                "next_ack_id": self.next_ack_id,
                "received_counts": {str(k): v for k, v in self.received_counts.items()},
                "first_arrival_ts": {str(k): v for k, v in self.first_arrival_ts.items()},
                "last_arrival_ts": {str(k): v for k, v in self.last_arrival_ts.items()},
                "event_id_counts": dict(self.event_id_counts),
                "total_indexed": self.total_indexed,
                "http_503_count": self.http_503_count,
                "stalled_count": self.stalled_count,
                "accepted_not_indexed": self.accepted_not_indexed,
                "server_back_ts": self.server_back_ts,
            }
        tmp = self.state_file + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(snap, f)
        os.replace(tmp, self.state_file)

    def load_from_disk(self):
        try:
            snap = json.load(open(self.state_file, "r", encoding="utf-8"))
        except Exception:
            return
        with self.lock:
            self.mode = snap.get("mode", "ok")
            self.ack_enabled = bool(snap.get("ack_enabled", True))
            self.next_ack_id = int(snap.get("next_ack_id", 1))
            self.received_counts = {int(k): int(v) for k, v in snap.get("received_counts", {}).items()}
            self.first_arrival_ts = {int(k): float(v) for k, v in snap.get("first_arrival_ts", {}).items()}
            self.last_arrival_ts = {int(k): float(v) for k, v in snap.get("last_arrival_ts", {}).items()}
            self.event_id_counts = dict(snap.get("event_id_counts", {}))
            self.total_indexed = int(snap.get("total_indexed", 0))
            self.http_503_count = int(snap.get("http_503_count", 0))
            self.stalled_count = int(snap.get("stalled_count", 0))
            self.accepted_not_indexed = int(snap.get("accepted_not_indexed", 0))
            self.server_back_ts = float(snap.get("server_back_ts", 0.0))

def parse_json_stream(raw_bytes):
    text = raw_bytes.decode("utf-8", errors="replace")
    dec = json.JSONDecoder()
    idx = 0
    n = len(text)
    objs = []
    while idx < n:
        while idx < n and text[idx].isspace():
            idx += 1
        if idx >= n:
            break
        try:
            obj, end = dec.raw_decode(text, idx)
            objs.append(obj)
            idx = end
        except Exception:
            nl = text.find("\n", idx)
            if nl < 0:
                break
            idx = nl + 1
    return objs

def extract_seq_and_eid(obj):
    seq = None
    eid = None
    if isinstance(obj, dict):
        fields = obj.get("fields")
        if isinstance(fields, dict):
            if "seq_id" in fields:
                try:
                    seq = int(str(fields["seq_id"]))
                except Exception:
                    pass
            if "hallow_event_id" in fields and fields["hallow_event_id"]:
                eid = str(fields["hallow_event_id"])
        ev = obj.get("event")
        if seq is None and isinstance(ev, str):
            m = SEQ_RE.search(ev)
            if m:
                seq = int(m.group(1))
        elif seq is None and isinstance(ev, dict):
            if "seq_id" in ev:
                try:
                    seq = int(str(ev["seq_id"]))
                except Exception:
                    pass
            elif "message" in ev and isinstance(ev["message"], str):
                m = SEQ_RE.search(ev["message"])
                if m:
                    seq = int(m.group(1))
    return seq, eid

def make_handler(state):
    class HecHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        def log_message(self, fmt, *args):
            pass

        def _read_body(self):
            clen = int(self.headers.get("Content-Length", "0") or "0")
            raw = self.rfile.read(clen) if clen > 0 else b""
            if (self.headers.get("Content-Encoding") or "").lower() == "gzip" and raw:
                try:
                    raw = gzip.decompress(raw)
                except Exception:
                    pass
            return raw

        def _send_json(self, code, payload):
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == "/_health" or self.path.startswith("/services/collector/health"):
                self._send_json(200, {"text": "HEC is healthy", "code": 17, "status": "ok", "server": "HEC-compatible test server, not Splunk"})
                return
            if self.path == "/_stats":
                with state.lock:
                    dups = sum(c - 1 for c in state.received_counts.values() if c > 1)
                    out = {
                        "server": "HEC-compatible test server, not Splunk",
                        "mode": state.mode,
                        "ack_enabled": state.ack_enabled,
                        "total_indexed": state.total_indexed,
                        "unique_seq_ids": len(state.received_counts),
                        "unique_event_ids": len(state.event_id_counts),
                        "duplicates": dups,
                        "http_503_count": state.http_503_count,
                        "stalled_count": state.stalled_count,
                        "accepted_not_indexed": state.accepted_not_indexed,
                        "server_back_ts": state.server_back_ts,
                    }
                self._send_json(200, out)
                return
            if self.path == "/_export":
                with state.lock:
                    out = {
                        "server": "HEC-compatible test server, not Splunk",
                        "server_back_ts": state.server_back_ts,
                        "received_counts": {str(k): v for k, v in state.received_counts.items()},
                        "first_arrival_ts": {str(k): v for k, v in state.first_arrival_ts.items()},
                        "last_arrival_ts": {str(k): v for k, v in state.last_arrival_ts.items()},
                        "unique_event_ids": len(state.event_id_counts),
                        "http_503_count": state.http_503_count,
                        "stalled_count": state.stalled_count,
                        "accepted_not_indexed": state.accepted_not_indexed,
                    }
                self._send_json(200, out)
                return
            self._send_json(404, {"error": "not found"})

        def do_POST(self):
            raw = self._read_body()
            if self.path == "/_ctrl":
                cfg = json.loads(raw.decode("utf-8") or "{}")
                if cfg.get("reset"):
                    state.reset(
                        mode=cfg.get("mode", "ok"),
                        ack_enabled=cfg.get("ack_enabled", True),
                    )
                else:
                    if cfg.get("save"):
                        state.save_to_disk()
                    with state.lock:
                        if "mode" in cfg:
                            prev = state.mode
                            state.mode = cfg["mode"]
                            if prev != "ok" and state.mode == "ok":
                                state.server_back_ts = time.time()
                        if "ack_enabled" in cfg:
                            state.ack_enabled = bool(cfg["ack_enabled"])
                        if cfg.get("mark_back"):
                            state.server_back_ts = time.time()
                self._send_json(200, {"ok": True, "mode": state.mode, "ack_enabled": state.ack_enabled, "server_back_ts": state.server_back_ts})
                return

            auth = (self.headers.get("Authorization") or "").strip()
            if state.token and auth != f"Splunk {state.token}":
                self._send_json(401, {"text": "Invalid token", "code": 4})
                return

            if self.path.startswith("/services/collector/ack"):
                with state.lock:
                    mode = state.mode
                if mode == "stall":
                    with state.lock:
                        state.stalled_count += 1
                    time.sleep(30)
                    return
                if mode == "503":
                    with state.lock:
                        state.http_503_count += 1
                    self._send_json(503, {"text": "Server is busy", "code": 9})
                    return
                chan = (self.headers.get("X-Splunk-Request-Channel") or "").strip()
                if not chan:
                    self._send_json(400, {"text": "Data channel is missing", "code": 10})
                    return
                req = json.loads(raw.decode("utf-8") or "{}")
                acks_out = {}
                with state.lock:
                    if state.shutting_down:
                        self._send_json(503, {"text": "Server stopping", "code": 9})
                        return
                    for aid in req.get("acks", []):
                        acks_out[str(aid)] = bool(state.acks.get((chan, int(aid)), False))
                self._send_json(200, {"acks": acks_out})
                return

            if self.path.startswith("/services/collector"):
                with state.lock:
                    if state.shutting_down:
                        self._send_json(503, {"text": "Server stopping", "code": 9})
                        return
                    mode = state.mode
                    ack_enabled = state.ack_enabled
                if mode == "stall":
                    with state.lock:
                        state.stalled_count += 1
                    time.sleep(30)
                    return
                if mode == "503":
                    with state.lock:
                        state.http_503_count += 1
                    self._send_json(503, {"text": "Server is busy", "code": 9})
                    return
                chan = (self.headers.get("X-Splunk-Request-Channel") or "").strip()
                if ack_enabled and not chan:
                    self._send_json(400, {"text": "Data channel is missing", "code": 10})
                    return
                objs = parse_json_stream(raw)
                now = time.time()
                with state.lock:
                    if state.shutting_down:
                        self._send_json(503, {"text": "Server stopping", "code": 9})
                        return
                    aid = state.next_ack_id
                    state.next_ack_id += 1
                    if mode == "accept_no_index":
                        # Simulates "HTTP 200 returned, but server crashed before indexing":
                        # events are NOT indexed and ackId remains false!
                        state.accepted_not_indexed += len(objs)
                        if ack_enabled:
                            state.acks[(chan, aid)] = False
                    else:
                        for o in objs:
                            seq, eid = extract_seq_and_eid(o)
                            state.total_indexed += 1
                            if seq is not None:
                                state.received_counts[seq] = state.received_counts.get(seq, 0) + 1
                                if seq not in state.first_arrival_ts:
                                    state.first_arrival_ts[seq] = now
                                state.last_arrival_ts[seq] = now
                            if eid:
                                state.event_id_counts[eid] = state.event_id_counts.get(eid, 0) + 1
                        if ack_enabled:
                            state.acks[(chan, aid)] = True
                resp = {"text": "Success", "code": 0}
                if ack_enabled:
                    resp["ackId"] = aid
                self._send_json(200, resp)
                return

            self._send_json(404, {"error": "not found"})
    return HecHandler

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--bind", default="0.0.0.0")
    p.add_argument("--port", type=int, default=8088)
    p.add_argument("--token", required=True)
    p.add_argument("--state-file", default="")
    args = p.parse_args()
    st = State(args.token, args.state_file)
    srv = ThreadingHTTPServer((args.bind, args.port), make_handler(st))
    srv.daemon_threads = True
    def _on_term(signum, frame):
        with st.lock:
            st.shutting_down = True
        st.save_to_disk()
        os._exit(0)
    signal.signal(signal.SIGTERM, _on_term)
    signal.signal(signal.SIGINT, _on_term)
    srv.serve_forever()
PYEOF

# Install systemd unit for hec-test-server so Case 1, 4 & 6 cleanly stop/start TCP listener
# while preserving pre-outage indexed seq_ids across restarts via --state-file.
rssh "$HECSRV_PUB" "sudo tee /etc/systemd/system/hec-test-server.service >/dev/null <<EOF
[Unit]
Description=Hallow HEC-compatible test server (not Splunk)
After=network.target

[Service]
Type=simple
User=ec2-user
ExecStart=/usr/bin/python3 /home/ec2-user/hec_test_server.py --bind 0.0.0.0 --port 8088 --token ${HEC_TOKEN} --state-file /home/ec2-user/hec_state.json
Restart=no
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl start hec-test-server.service
sleep 1
curl -fsS http://127.0.0.1:8088/_health
"

# Build Hallow + download Vector v0.64.0 (+ optional Cribl 4.21.2-6bb7f54b) on SUT
TARBALL="${RAW_DIR}/hallow-src.tar.gz"
git archive --format=tar.gz HEAD > "$TARBALL"
scp "${SSH_OPTS[@]}" -q "$TARBALL" "ec2-user@${SUT_PUB}:/home/ec2-user/hallow-src.tar.gz"
rm -f "$TARBALL"

rssh "$SUT_PUB" "set -euo pipefail
sudo dnf install -y -q gcc gcc-c++ make pkgconfig openssl-devel tar gzip jq python3 curl
if ! command -v cargo >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain '${RUST_TOOLCHAIN}' --profile minimal -q
fi
source \"\$HOME/.cargo/env\"
mkdir -p \"\$HOME/hallow-src\" \"\$HOME/bin\" \"\$HOME/work\"
tar -xzf \"\$HOME/hallow-src.tar.gz\" -C \"\$HOME/hallow-src\"
(cd \"\$HOME/hallow-src\" && cargo build --release --bin hallow --quiet)
cp \"\$HOME/hallow-src/target/release/hallow\" \"\$HOME/bin/hallow\"

# Vector v${VECTOR_VER} (matching PR #31)
curl -fsSL \"https://github.com/vectordotdev/vector/releases/download/v${VECTOR_VER}/vector-${VECTOR_VER}-aarch64-unknown-linux-gnu.tar.gz\" | tar -xz -C \"\$HOME/work\"
cp \"\$(find \"\$HOME/work\" -type f -name vector | head -n 1)\" \"\$HOME/bin/vector\"
chmod +x \"\$HOME/bin/hallow\" \"\$HOME/bin/vector\"

if [ '${INCLUDE_CRIBL}' = '1' ]; then
  curl -fsSL \"https://cdn.cribl.io/dl/${CRIBL_BUILD}/cribl-${CRIBL_BUILD}-linux-arm64.tgz\" | tar -xz -C \"\$HOME/work\"
fi
\"\$HOME/bin/hallow\" version
\"\$HOME/bin/vector\" --version
"

# Upload continuous HTTP HEC load generator to LOADGEN:
# - Sends X-Splunk-Request-Channel header on every POST (required when Vector source acks are on!)
# - Records BOTH:
#   * --http2xx-out : every seq_id that received HTTP 2xx from the router
#   * --acked-out   : every seq_id confirmed accepted — for any tool returning an `ackId`
#                     (like Vector), polls `/services/collector/ack` and records the seq_id
#                     ONLY when `acks[str(ackId)] == true`.
cat <<'PYEOF' | ssh "${SSH_OPTS[@]}" "ec2-user@${LOADGEN_PUB}" "cat > /home/ec2-user/outage_loadgen.py && chmod +x /home/ec2-user/outage_loadgen.py"
#!/usr/bin/env python3
import argparse, json, signal, threading, time, urllib.request, uuid

stop = False
def handle_sig(signum, frame):
    global stop
    stop = True
signal.signal(signal.SIGTERM, handle_sig)
signal.signal(signal.SIGINT, handle_sig)

def derive_ack_url(event_url):
    base = event_url.split("?")[0].rstrip("/")
    for suf in ("/services/collector/event/1.0", "/services/collector/event", "/services/collector/raw", "/services/collector"):
        if base.endswith(suf):
            return base[:-len(suf)] + "/services/collector/ack"
    return base + "/services/collector/ack"

p = argparse.ArgumentParser()
p.add_argument("--url", required=True)
p.add_argument("--ack-url", default="")
p.add_argument("--token", default="")
p.add_argument("--tool", required=True)
p.add_argument("--case", required=True)
p.add_argument("--eps", type=float, default=200.0)
p.add_argument("--batch-size", type=int, default=20)
p.add_argument("--payload-bytes", type=int, default=220)
p.add_argument("--start-seq", type=int, default=1)
p.add_argument("--max-events", type=int, default=0)
p.add_argument("--ack-drain-secs", type=float, default=30.0)
p.add_argument("--out", required=True)
p.add_argument("--http2xx-out", required=True)
p.add_argument("--acked-out", required=True)
args = p.parse_args()

ack_url = args.ack_url or derive_ack_url(args.url)
interval = args.batch_size / max(args.eps, 1.0)
seq = args.start_seq - 1
sent_events = 0
http_2xx_events = 0
ack_confirmed_events = 0
failed_batches = 0
router_returned_ack_id = False
start_ts = time.time()
channel = str(uuid.uuid4())
headers = {
    "Content-Type": "application/json",
    "X-Splunk-Request-Channel": channel,
}
if args.token:
    headers["Authorization"] = f"Splunk {args.token}"

lock = threading.Lock()
pending_acks = {}  # ack_id(int) -> list[int] seq_ids
poller_done = False

ack_f = open(args.acked_out, "w", encoding="utf-8")
h2xx_f = open(args.http2xx_out, "w", encoding="utf-8")

def poll_pending_once():
    global ack_confirmed_events
    with lock:
        ids = list(pending_acks.keys())
    if not ids:
        return False
    # Poll in chunks of 500 ackIds so request stays small
    any_confirmed = False
    for i in range(0, len(ids), 500):
        chunk = ids[i:i + 500]
        req = urllib.request.Request(
            ack_url,
            data=json.dumps({"acks": chunk}).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                data = json.loads(resp.read().decode("utf-8") or "{}")
            acks_map = data.get("acks", {})
            confirmed_seqs = []
            with lock:
                for aid in chunk:
                    if acks_map.get(str(aid)) is True:
                        seqs = pending_acks.pop(aid, None)
                        if seqs:
                            confirmed_seqs.extend(seqs)
            if confirmed_seqs:
                any_confirmed = True
                with lock:
                    ack_confirmed_events += len(confirmed_seqs)
                    for sid in confirmed_seqs:
                        ack_f.write(f"{sid}\n")
                    ack_f.flush()
        except Exception:
            pass
    return any_confirmed

def poller_loop():
    while not poller_done:
        poll_pending_once()
        time.sleep(0.4)

poller = threading.Thread(target=poller_loop, daemon=True)
poller.start()

pad = "X" * max(1, args.payload_bytes)
try:
    while not stop:
        if args.max_events > 0 and sent_events >= args.max_events:
            break
        t0 = time.monotonic()
        batch_seqs = []
        lines = []
        take = args.batch_size
        if args.max_events > 0:
            take = min(take, args.max_events - sent_events)
        for _ in range(take):
            seq += 1
            batch_seqs.append(seq)
            ev = {
                "time": round(time.time(), 3),
                "source": "outage-loadgen",
                "sourcetype": "hallow_outage_test",
                "event": f"tool={args.tool} test_case={args.case} seq_id={seq} payload={pad}",
                "fields": {
                    "tool": args.tool,
                    "test_case": args.case,
                    "seq_id": str(seq),
                },
            }
            lines.append(json.dumps(ev, separators=(",", ":")))
        body = ("\n".join(lines) + "\n").encode("utf-8")
        sent_events += len(batch_seqs)
        req = urllib.request.Request(args.url, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                resp_raw = resp.read()
                if 200 <= resp.status < 300:
                    http_2xx_events += len(batch_seqs)
                    for sid in batch_seqs:
                        h2xx_f.write(f"{sid}\n")
                    h2xx_f.flush()
                    ack_id = None
                    try:
                        parsed = json.loads(resp_raw.decode("utf-8") or "{}")
                        if isinstance(parsed, dict) and "ackId" in parsed and parsed["ackId"] is not None:
                            ack_id = int(parsed["ackId"])
                    except Exception:
                        ack_id = None
                    if ack_id is not None:
                        router_returned_ack_id = True
                        with lock:
                            pending_acks[ack_id] = batch_seqs
                    else:
                        with lock:
                            ack_confirmed_events += len(batch_seqs)
                            for sid in batch_seqs:
                                ack_f.write(f"{sid}\n")
                            ack_f.flush()
                else:
                    failed_batches += 1
        except Exception:
            failed_batches += 1
        dt = time.monotonic() - t0
        if dt < interval:
            time.sleep(interval - dt)

    # After sends stop, continue polling pending ackIds until drained or timeout
    drain_deadline = time.monotonic() + max(0.0, args.ack_drain_secs)
    while time.monotonic() < drain_deadline:
        with lock:
            rem = len(pending_acks)
        if rem == 0:
            break
        poll_pending_once()
        time.sleep(0.4)
finally:
    poller_done = True
    poller.join(timeout=2.0)
    h2xx_f.close()
    ack_f.close()

with lock:
    pending_unacked_events = sum(len(v) for v in pending_acks.values())

summary = {
    "tool": args.tool,
    "case": args.case,
    "duration_s": round(time.time() - start_ts, 2),
    "sent_events": sent_events,
    "http_2xx_events": http_2xx_events,
    "ack_confirmed_events": ack_confirmed_events,
    "pending_unacked_events": pending_unacked_events,
    "router_returned_ack_id": router_returned_ack_id,
    "failed_batches": failed_batches,
    "max_seq_id": seq,
}
with open(args.out, "w", encoding="utf-8") as f:
    json.dump(summary, f, indent=2)
print(json.dumps(summary))
PYEOF

start_sut_daemon() {
  local tool="$1"
  if [ "$tool" = "hallow" ]; then
    rssh "$SUT_PUB" "nohup /home/ec2-user/bin/hallow run -c /home/ec2-user/hallow-case.toml </dev/null >>/home/ec2-user/sut.log 2>&1 & echo \$! > /home/ec2-user/sut.pid"
  elif [ "$tool" = "vector" ]; then
    rssh "$SUT_PUB" "nohup /home/ec2-user/bin/vector -c /home/ec2-user/vector-case.toml </dev/null >>/home/ec2-user/sut.log 2>&1 & echo \$! > /home/ec2-user/sut.pid"
  elif [ "$tool" = "cribl" ]; then
    rssh "$SUT_PUB" "CRIBL_HOME=/home/ec2-user/work/cribl /home/ec2-user/work/cribl/bin/cribl start </dev/null >>/home/ec2-user/sut.log 2>&1"
    rssh "$SUT_PUB" "pgrep -x cribl | head -n 1 > /home/ec2-user/sut.pid || true"
  fi
}

write_sut_config_and_start() {
  local tool="$1" ack_enabled="$2" spool_mb="$3" ack_profile="${4:-default}"
  # Equal disk buffer size across ALL tools (Case 6 uses >= 260 MiB = 272,629,760 B > Vector's 268,435,488 B min)
  local spool_bytes=$((spool_mb * 1024 * 1024))
  rssh "$SUT_PUB" "set -euo pipefail
if [ -f /home/ec2-user/sut.pid ]; then
  old_p=\$(cat /home/ec2-user/sut.pid 2>/dev/null || true)
  if [ -n \"\$old_p\" ]; then kill -9 \"\$old_p\" >/dev/null 2>&1 || true; fi
fi
pkill -9 -x hallow >/dev/null 2>&1 || true
pkill -9 -x vector >/dev/null 2>&1 || true
if [ -x /home/ec2-user/work/cribl/bin/cribl ]; then
  CRIBL_HOME=/home/ec2-user/work/cribl /home/ec2-user/work/cribl/bin/cribl stop >/dev/null 2>&1 || true
fi
rm -rf /home/ec2-user/spool /home/ec2-user/dlq /home/ec2-user/sut.log /home/ec2-user/sut.pid
mkdir -p /home/ec2-user/spool /home/ec2-user/dlq
"
  if [ "$tool" = "hallow" ]; then
    cat <<TOML | ssh "${SSH_OPTS[@]}" "ec2-user@${SUT_PUB}" "cat > /home/ec2-user/hallow-case.toml"
[ingress]
grpc_addr = "127.0.0.1:4317"
http_addr = "127.0.0.1:4318"
admin_addr = "0.0.0.0:9090"

[logs]
enabled = false

[sources.http]
enabled = true
addr = "0.0.0.0:8088"
splunk_hec_token = "${HEC_TOKEN}"

[destinations]
enabled = true

[[destinations.destinations]]
name = "hec_test_sink"
kind = "splunk_hec"
endpoint = "http://${HECSRV_PRIV}:8088"
index = "hallow_outage"
token = "${HEC_TOKEN}"
splunk_hec_ack_enabled = ${ack_enabled}
# Uses Hallow built-in defaults: splunk_hec_ack_timeout_ms = 30000, splunk_hec_ack_poll_interval_ms = 250
max_retries = 2
timeout_ms = 5000
wal_mode = "always"
wal_dir = "/home/ec2-user/spool"
wal_max_bytes = "${spool_mb}MiB"
wal_segment_bytes = "8MiB"
wal_sync_mode = "fsync"
dlq_uri = "file:///home/ec2-user/dlq"
circuit_breaker_failures = 3
circuit_breaker_cooldown_ms = 2000
TOML
    # Run validate synchronously FIRST, then start daemon in separate command with </dev/null >/log 2>&1 &
    rssh "$SUT_PUB" "/home/ec2-user/bin/hallow validate -c /home/ec2-user/hallow-case.toml"
    start_sut_daemon "hallow"
  elif [ "$tool" = "vector" ]; then
    local vec_ack_extra=""
    if [ "$ack_profile" = "retry255" ]; then
      vec_ack_extra="acknowledgements.query_interval = 10
acknowledgements.retry_limit = 255"
    else
      vec_ack_extra="# Uses Vector built-in defaults: acknowledgements.query_interval = 10, acknowledgements.retry_limit = 30"
    fi
    cat <<TOML | ssh "${SSH_OPTS[@]}" "ec2-user@${SUT_PUB}" "cat > /home/ec2-user/vector-case.toml"
data_dir = "/home/ec2-user/spool"

[api]
enabled = true
address = "127.0.0.1:8686"

[sources.hec_in]
type = "splunk_hec"
address = "0.0.0.0:8088"
valid_tokens = ["${HEC_TOKEN}"]

[sources.hec_in.acknowledgements]
enabled = true
max_pending_acks = 10000000

[transforms.stamp_id]
type = "remap"
inputs = ["hec_in"]
source = '''
.hallow_event_id = uuid_v4()
'''

[sinks.splunk_out]
type = "splunk_hec_logs"
inputs = ["stamp_id"]
endpoint = "http://${HECSRV_PRIV}:8088"
default_token = "${HEC_TOKEN}"
index = "hallow_outage"
indexed_fields = ["hallow_event_id"]
encoding.codec = "text"
healthcheck.enabled = false
request.timeout_secs = 5
acknowledgements.enabled = true
acknowledgements.indexer_acknowledgements_enabled = ${ack_enabled}
${vec_ack_extra}
buffer.type = "disk"
buffer.max_size = ${spool_bytes}
buffer.when_full = "block"
TOML
    rssh "$SUT_PUB" "/home/ec2-user/bin/vector validate --no-environment /home/ec2-user/vector-case.toml"
    start_sut_daemon "vector"
  elif [ "$tool" = "cribl" ]; then
    rssh "$SUT_PUB" "set -euo pipefail
CRIBL_HOME=/home/ec2-user/work/cribl
mkdir -p \"\$CRIBL_HOME/local/cribl/pipelines/hec_passthru\"
cat > \"\$CRIBL_HOME/local/cribl/inputs.yml\" <<EOF
inputs:
  hec_in:
    type: splunk_hec
    host: 0.0.0.0
    port: 8088
    splunkHecAPI: /services/collector
    authTokens:
      - token: ${HEC_TOKEN}
EOF
cat > \"\$CRIBL_HOME/local/cribl/outputs.yml\" <<EOF
outputs:
  splunk_out:
    type: splunk_hec
    url: http://${HECSRV_PRIV}:8088/services/collector/event
    token: ${HEC_TOKEN}
    useACK: ${ack_enabled}
    pqEnabled: true
    pqMaxSize: ${spool_mb}MB
    pqMode: always
    pqPath: /home/ec2-user/spool
EOF
cat > \"\$CRIBL_HOME/local/cribl/pipelines/hec_passthru/conf.yml\" <<'EOF'
output: default
functions: []
EOF
cat > \"\$CRIBL_HOME/local/cribl/pipelines/route.yml\" <<'EOF'
id: default
routes:
  - id: route_to_splunk_out
    name: Route all HEC to splunk_out
    disabled: false
    final: true
    filter: \"true\"
    pipeline: hec_passthru
    output: splunk_out
    enableOutputExpression: false
EOF
"
    start_sut_daemon "cribl"
  fi
  sleep 4
}

measure_peak_spool_start() {
  rssh "$SUT_PUB" "nohup bash -lc '
max_b=0
while true; do
  b=\$(du -sb /home/ec2-user/spool 2>/dev/null | awk \"{print \\\$1}\" || echo 0)
  if [ \"\${b:-0}\" -gt \"\$max_b\" ]; then max_b=\"\$b\"; fi
  echo \"\$max_b\" > /home/ec2-user/peak_spool.txt
  sleep 1
done
' </dev/null >/dev/null 2>&1 & echo \$! > /home/ec2-user/spool_mon.pid"
}

measure_peak_spool_stop() {
  rssh "$SUT_PUB" "kill \$(cat /home/ec2-user/spool_mon.pid 2>/dev/null) >/dev/null 2>&1 || true; cat /home/ec2-user/peak_spool.txt 2>/dev/null || echo 0"
}

run_case_repeat() {
  local tool="$1" case_id="$2" rep="$3"
  local ack_enabled="true"
  local ack_profile="default"
  local ack_settings=""
  local spool_mb="$NORMAL_SPOOL_MB"
  local eps="$EVENTS_PER_SEC"
  local pay_bytes="$PAYLOAD_BYTES"
  if [ "$case_id" = "5a" ]; then ack_enabled="false"; fi
  if [ "$case_id" = "5b_retry255" ]; then ack_profile="retry255"; fi
  if [ "$ack_enabled" = "false" ]; then
    ack_settings="ack=off"
  elif [ "$tool" = "hallow" ]; then
    ack_settings="ack_timeout_ms=30000, poll_interval_ms=250 (default)"
  elif [ "$tool" = "vector" ]; then
    if [ "$ack_profile" = "retry255" ]; then
      ack_settings="query_interval=10, retry_limit=255"
    else
      ack_settings="query_interval=10, retry_limit=30 (default)"
    fi
  else
    ack_settings="useACK=true (default)"
  fi
  if [ "$case_id" = "6" ]; then
    # Equal >= 260 MiB (272,629,760 B > Vector 268,435,488 B minimum) across ALL tools
    spool_mb="$CASE6_SPOOL_MB"
    eps="$CASE6_EVENTS_PER_SEC"
    pay_bytes="$CASE6_PAYLOAD_BYTES"
  fi

  log "=== tool=${tool} case=${case_id} repeat=${rep}/${REPEATS} (ack=${ack_enabled}, settings='${ack_settings}', spool=${spool_mb}MiB, eps=${eps}, payload=${pay_bytes}B, outage=${OUTAGE_SECS}s) ==="
  rssh "$HECSRV_PUB" "sudo systemctl start hec-test-server.service; sleep 1; curl -fsS -X POST http://127.0.0.1:8088/_ctrl -d '{\"reset\":true,\"mode\":\"ok\",\"ack_enabled\":${ack_enabled}}' >/dev/null"
  write_sut_config_and_start "$tool" "$ack_enabled" "$spool_mb" "$ack_profile"

  # 1. PRE-CASE HEALTHY BASELINE PROOF: prove 100% delivery with NO outage!
  local pf_tag="${tool}_c${case_id}_r${rep}_pf"
  rssh "$LOADGEN_PUB" "python3 /home/ec2-user/outage_loadgen.py \
    --url 'http://${SUT_PRIV}:8088/services/collector/event' \
    --token '${HEC_TOKEN}' --tool '${tool}' --case 'preflight_${case_id}' \
    --eps 200 --batch-size 20 --payload-bytes 220 --start-seq 1 --max-events 400 --ack-drain-secs 15 \
    --out '/home/ec2-user/${pf_tag}.json' \
    --http2xx-out '/home/ec2-user/${pf_tag}.http2xx.txt' \
    --acked-out '/home/ec2-user/${pf_tag}.acked.txt'" >/dev/null
  sleep 4
  local pf_acked pf_export pf_ok
  pf_acked="$(rssh "$LOADGEN_PUB" "cat /home/ec2-user/${pf_tag}.acked.txt")"
  pf_export="$(rssh "$HECSRV_PUB" "curl -fsS http://127.0.0.1:8088/_export")"
  pf_ok="$(python3 - "$pf_acked" "$pf_export" <<'PYEOF'
import json, sys
acked = {int(x) for x in sys.argv[1].splitlines() if x.strip()}
exp = json.loads(sys.argv[2])
rec = {int(k) for k in exp.get("received_counts", {}).keys()}
missing = acked - rec
print("OK" if (len(acked) == 400 and len(missing) == 0) else f"FAIL(acked={len(acked)},missing={len(missing)})")
PYEOF
)"
  log "    [preflight] ${tool} case=${case_id} r=${rep}: ${pf_ok}"
  if [ "$pf_ok" != "OK" ]; then
    log "    ERROR: Pre-case healthy baseline failed (${pf_ok}); recording PREFLIGHT_FAILED."
    python3 - "${RAW_DIR}/runs/${tool}_case_${case_id}_r${rep}.json" "$tool" "$case_id" "$rep" "$pf_ok" "$GIT_SHA" "$ack_settings" <<'PYEOF'
import json, sys
p, tool, case_id, rep, pf, sha, ack_s = sys.argv[1:8]
open(p, "w").write(json.dumps({
    "server_label": "HEC-compatible test server, not Splunk",
    "git_commit": sha, "tool": tool, "case": case_id, "ack_settings": ack_s, "repeat": int(rep),
    "status": "PREFLIGHT_FAILED", "preflight": pf, "outage_verified": False,
    "http_2xx_exact_count": 0, "ack_confirmed_exact_count": 0,
    "missing_vs_http_2xx": -1, "missing_vs_ack_confirmed": -1, "duplicates": 0
}, indent=2))
PYEOF
    return 0
  fi

  # Reset HEC test server cleanly before starting actual outage run
  rssh "$HECSRV_PUB" "curl -fsS -X POST http://127.0.0.1:8088/_ctrl -d '{\"reset\":true,\"mode\":\"ok\",\"ack_enabled\":${ack_enabled}}' >/dev/null"
  measure_peak_spool_start

  local run_tag="${tool}_c${case_id}_r${rep}"
  rssh "$LOADGEN_PUB" "nohup python3 /home/ec2-user/outage_loadgen.py \
    --url 'http://${SUT_PRIV}:8088/services/collector/event' \
    --token '${HEC_TOKEN}' --tool '${tool}' --case 'case_${case_id}_r${rep}' \
    --eps '${eps}' --batch-size 20 --payload-bytes '${pay_bytes}' --start-seq 10000 --ack-drain-secs 45 \
    --out '/home/ec2-user/${run_tag}.json' \
    --http2xx-out '/home/ec2-user/${run_tag}.http2xx.txt' \
    --acked-out '/home/ec2-user/${run_tag}.acked.txt' \
    </dev/null >/home/ec2-user/loadgen.log 2>&1 & echo \$! > /home/ec2-user/loadgen.pid"

  sleep "$WARMUP_SECS"

  # 2. INJECT OUTAGE & ACTIVELY PROVE IT HAPPENED
  local outage_proof="unverified"
  local server_back_ts="0"
  local snap_before_back_cmd="cp /home/ec2-user/${run_tag}.http2xx.txt /home/ec2-user/${run_tag}.http2xx_before_back.txt 2>/dev/null || touch /home/ec2-user/${run_tag}.http2xx_before_back.txt"
  case "$case_id" in
    1)
      rssh "$HECSRV_PUB" "curl -fsS -X POST http://127.0.0.1:8088/_ctrl -d '{\"save\":true}' >/dev/null; sudo systemctl stop hec-test-server.service"
      sleep 2
      if ! rssh "$SUT_PUB" "curl -sS --max-time 2 http://${HECSRV_PRIV}:8088/_health >/dev/null 2>&1"; then
        outage_proof="verified_tcp_refused"
      fi
      sleep "$OUTAGE_SECS"
      rssh "$LOADGEN_PUB" "$snap_before_back_cmd"
      rssh "$HECSRV_PUB" "sudo systemctl start hec-test-server.service; sleep 1"
      server_back_ts="$(rssh "$HECSRV_PUB" "curl -fsS -X POST http://127.0.0.1:8088/_ctrl -d '{\"mode\":\"ok\",\"ack_enabled\":${ack_enabled},\"mark_back\":true}' | jq -r .server_back_ts")"
      ;;
    2)
      rssh "$HECSRV_PUB" "curl -fsS -X POST http://127.0.0.1:8088/_ctrl -d '{\"mode\":\"stall\"}' >/dev/null"
      sleep 3
      local stalled_n
      stalled_n="$(rssh "$HECSRV_PUB" "curl -fsS http://127.0.0.1:8088/_stats | jq -r .stalled_count")"
      if [ "${stalled_n:-0}" -gt 0 ]; then outage_proof="verified_stalled(${stalled_n})"; fi
      sleep "$OUTAGE_SECS"
      rssh "$LOADGEN_PUB" "$snap_before_back_cmd"
      server_back_ts="$(rssh "$HECSRV_PUB" "curl -fsS -X POST http://127.0.0.1:8088/_ctrl -d '{\"mode\":\"ok\",\"mark_back\":true}' | jq -r .server_back_ts")"
      ;;
    3)
      rssh "$HECSRV_PUB" "curl -fsS -X POST http://127.0.0.1:8088/_ctrl -d '{\"mode\":\"503\"}' >/dev/null"
      sleep 3
      local c503
      c503="$(rssh "$HECSRV_PUB" "curl -fsS http://127.0.0.1:8088/_stats | jq -r .http_503_count")"
      if [ "${c503:-0}" -gt 0 ]; then outage_proof="verified_http_503(${c503})"; fi
      sleep "$OUTAGE_SECS"
      rssh "$LOADGEN_PUB" "$snap_before_back_cmd"
      server_back_ts="$(rssh "$HECSRV_PUB" "curl -fsS -X POST http://127.0.0.1:8088/_ctrl -d '{\"mode\":\"ok\",\"mark_back\":true}' | jq -r .server_back_ts")"
      ;;
    4)
      rssh "$HECSRV_PUB" "curl -fsS -X POST http://127.0.0.1:8088/_ctrl -d '{\"save\":true}' >/dev/null; sudo systemctl stop hec-test-server.service"
      sleep "$((OUTAGE_SECS / 3))"
      local old_pid new_pid was_alive killed_ok new_alive
      old_pid="$(rssh "$SUT_PUB" "cat /home/ec2-user/sut.pid 2>/dev/null || pgrep -x '${tool}' | head -n 1 || echo 0")"
      was_alive="$(rssh "$SUT_PUB" "kill -0 '${old_pid}' 2>/dev/null && echo 1 || echo 0")"
      rssh "$SUT_PUB" "kill -9 '${old_pid}' >/dev/null 2>&1 || true"
      sleep 1
      killed_ok="$(rssh "$SUT_PUB" "kill -0 '${old_pid}' 2>/dev/null && echo 0 || echo 1")"
      start_sut_daemon "$tool"
      sleep 3
      new_pid="$(rssh "$SUT_PUB" "cat /home/ec2-user/sut.pid 2>/dev/null || pgrep -x '${tool}' | head -n 1 || echo 0")"
      new_alive="$(rssh "$SUT_PUB" "kill -0 '${new_pid}' 2>/dev/null && echo 1 || echo 0")"
      if [ "$was_alive" = "1" ] && [ "$killed_ok" = "1" ] && [ "$new_alive" = "1" ] && [ "$old_pid" != "$new_pid" ] && [ "$new_pid" != "0" ]; then
        outage_proof="verified_stopped_and_kill9(${old_pid}->${new_pid})"
      fi
      sleep "$((OUTAGE_SECS - OUTAGE_SECS / 3))"
      rssh "$LOADGEN_PUB" "$snap_before_back_cmd"
      rssh "$HECSRV_PUB" "sudo systemctl start hec-test-server.service; sleep 1"
      server_back_ts="$(rssh "$HECSRV_PUB" "curl -fsS -X POST http://127.0.0.1:8088/_ctrl -d '{\"mode\":\"ok\",\"ack_enabled\":${ack_enabled},\"mark_back\":true}' | jq -r .server_back_ts")"
      ;;
    5a|5b|5b_default|5b_retry255)
      rssh "$HECSRV_PUB" "curl -fsS -X POST http://127.0.0.1:8088/_ctrl -d '{\"mode\":\"accept_no_index\"}' >/dev/null"
      sleep 10
      local ani_n
      ani_n="$(rssh "$HECSRV_PUB" "curl -fsS http://127.0.0.1:8088/_stats | jq -r .accepted_not_indexed")"
      if [ "${ani_n:-0}" -gt 0 ]; then outage_proof="verified_accept_no_index(${ani_n})"; fi
      sleep "$((OUTAGE_SECS > 10 ? OUTAGE_SECS - 10 : 1))"
      rssh "$LOADGEN_PUB" "$snap_before_back_cmd"
      server_back_ts="$(rssh "$HECSRV_PUB" "curl -fsS -X POST http://127.0.0.1:8088/_ctrl -d '{\"mode\":\"ok\",\"mark_back\":true}' | jq -r .server_back_ts")"
      ;;
    6)
      rssh "$HECSRV_PUB" "curl -fsS -X POST http://127.0.0.1:8088/_ctrl -d '{\"save\":true}' >/dev/null; sudo systemctl stop hec-test-server.service"
      sleep "$OUTAGE_SECS"
      local cur_sp min_fill_bytes
      cur_sp="$(rssh "$SUT_PUB" "cat /home/ec2-user/peak_spool.txt 2>/dev/null || echo 0")"
      min_fill_bytes=$((spool_mb * 1024 * 1024 * 80 / 100))
      if [ "${cur_sp:-0}" -ge "$min_fill_bytes" ]; then
        outage_proof="verified_spool_filled(${cur_sp}B)"
      else
        outage_proof="spool_reached(${cur_sp}B)"
      fi
      rssh "$LOADGEN_PUB" "$snap_before_back_cmd"
      rssh "$HECSRV_PUB" "sudo systemctl start hec-test-server.service; sleep 1"
      server_back_ts="$(rssh "$HECSRV_PUB" "curl -fsS -X POST http://127.0.0.1:8088/_ctrl -d '{\"mode\":\"ok\",\"ack_enabled\":${ack_enabled},\"mark_back\":true}' | jq -r .server_back_ts")"
      ;;
  esac

  sleep "$POST_RECOVERY_SECS"
  rssh "$LOADGEN_PUB" "kill -TERM \$(cat /home/ec2-user/loadgen.pid) >/dev/null 2>&1 || true"
  # Wait for loadgen (including its /services/collector/ack drain poll) to exit cleanly
  rssh "$LOADGEN_PUB" "lg_p=\$(cat /home/ec2-user/loadgen.pid 2>/dev/null || true); if [ -n \"\$lg_p\" ]; then for _ in \$(seq 1 60); do kill -0 \"\$lg_p\" 2>/dev/null || break; sleep 1; done; fi"

  # Wait for HEC test server unique_seq_ids to reach expected acked count (or stabilize past ack timeout).
  local acked_expected drain_max_loops min_stable_loops
  acked_expected="$(rssh "$LOADGEN_PUB" "wc -l < /home/ec2-user/${run_tag}.acked.txt 2>/dev/null | tr -d ' ' || echo 0")"
  drain_max_loops=120
  min_stable_loops=20
  if [ "$case_id" = "5b_default" ]; then
    drain_max_loops=180
    min_stable_loops=165
  fi
  local last_u=0 stable=0 loop_i=0
  while [ "$loop_i" -lt "$drain_max_loops" ]; do
    loop_i=$((loop_i + 1))
    local cur_u
    cur_u="$(rssh "$HECSRV_PUB" "curl -fsS http://127.0.0.1:8088/_stats | jq -r .unique_seq_ids")"
    if [ "${acked_expected:-0}" -gt 0 ] && [ "${cur_u:-0}" -ge "${acked_expected}" ]; then
      break
    fi
    if [ "${cur_u:-0}" -eq "$last_u" ] && [ "${cur_u:-0}" -gt 0 ]; then
      stable=$((stable + 1))
      if [ "$stable" -ge "$min_stable_loops" ]; then break; fi
    else
      stable=0
      last_u="${cur_u:-0}"
    fi
    sleep 2
  done

  local peak_spool
  peak_spool="$(measure_peak_spool_stop)"
  scp "${SSH_OPTS[@]}" -q "ec2-user@${LOADGEN_PUB}:/home/ec2-user/${run_tag}.json" "${RAW_DIR}/runs/${run_tag}.loadgen.json"
  scp "${SSH_OPTS[@]}" -q "ec2-user@${LOADGEN_PUB}:/home/ec2-user/${run_tag}.http2xx.txt" "${RAW_DIR}/runs/${run_tag}.http2xx.txt"
  scp "${SSH_OPTS[@]}" -q "ec2-user@${LOADGEN_PUB}:/home/ec2-user/${run_tag}.acked.txt" "${RAW_DIR}/runs/${run_tag}.acked.txt"
  scp "${SSH_OPTS[@]}" -q "ec2-user@${LOADGEN_PUB}:/home/ec2-user/${run_tag}.http2xx_before_back.txt" "${RAW_DIR}/runs/${run_tag}.http2xx_before_back.txt"
  rssh "$HECSRV_PUB" "curl -fsS http://127.0.0.1:8088/_export" > "${RAW_DIR}/runs/${run_tag}.hecsrv.json"

  local hallow_metrics=""
  if [ "$tool" = "hallow" ]; then
    hallow_metrics="$(rssh "$SUT_PUB" "curl -fsS http://127.0.0.1:9090/metrics 2>/dev/null | grep -E 'hallow_(dest|wal)_' || true")"
  fi

  # 3. EXACT SET-DIFF RECONCILIATION (BOTH HTTP 2xx AND ACK-CONFIRMED) & SERVER-CLOCK RECOVERY
  if [ "$case_id" = "6" ]; then
    local min_fill_final=$((spool_mb * 1024 * 1024 * 80 / 100))
    if [ "${peak_spool:-0}" -ge "$min_fill_final" ]; then
      outage_proof="verified_spool_filled(${peak_spool}B)"
    fi
  fi
  python3 - "${RAW_DIR}/runs/${tool}_case_${case_id}_r${rep}.json" \
    "${RAW_DIR}/runs/${run_tag}.loadgen.json" \
    "${RAW_DIR}/runs/${run_tag}.http2xx.txt" \
    "${RAW_DIR}/runs/${run_tag}.acked.txt" \
    "${RAW_DIR}/runs/${run_tag}.http2xx_before_back.txt" \
    "${RAW_DIR}/runs/${run_tag}.hecsrv.json" \
    "$tool" "$case_id" "$rep" "$outage_proof" "$server_back_ts" "$peak_spool" "$hallow_metrics" "$GIT_SHA" "$ack_settings" <<'PYEOF'
import json, sys
(out_p, lg_p, h2xx_p, ack_p, before_back_p, srv_p, tool, case_id, rep, proof, back_ts_s, peak_sp, metrics_s, sha, ack_s) = sys.argv[1:16]
ld = json.load(open(lg_p))
sv = json.load(open(srv_p))
http_2xx_ids = {int(x) for x in open(h2xx_p) if x.strip()}
acked_ids = {int(x) for x in open(ack_p) if x.strip()}
before_back_ids = {int(x) for x in open(before_back_p) if x.strip()}
rec_counts = {int(k): int(v) for k, v in sv.get("received_counts", {}).items()}
first_ts = {int(k): float(v) for k, v in sv.get("first_arrival_ts", {}).items()}
received_ids = set(rec_counts.keys())

missing_vs_http_2xx = sorted(http_2xx_ids - received_ids)
missing_vs_ack_confirmed = sorted(acked_ids - received_ids)
unacked_received = sorted(received_ids - acked_ids)
duplicates = sum(c - 1 for c in rec_counts.values() if c > 1)

back_ts = float(back_ts_s or sv.get("server_back_ts") or 0.0)
# Identical recovery metric for every tool: time from server_back_ts until the LAST
# outage-buffered ID (2xx'd before server came back, first arrived at/after server_back_ts)
# was indexed on the HEC test server — unpolluted by post-recovery loadgen traffic!
outage_buffered_arrivals = [
    first_ts[sid]
    for sid in (before_back_ids & received_ids)
    if first_ts.get(sid, 0.0) >= back_ts
]
if missing_vs_ack_confirmed:
    recovery_s = None
    recovery_status = "INCOMPLETE_MISSING_IDS"
elif back_ts > 0.0 and outage_buffered_arrivals:
    recovery_s = round(max(0.0, max(outage_buffered_arrivals) - back_ts), 2)
    recovery_status = "COMPLETE"
else:
    recovery_s = 0.0
    recovery_status = "COMPLETE"

evictions = 0
for line in metrics_s.splitlines():
    if line.startswith("hallow_wal_evicted_segments_total ") or line.startswith("hallow_dest_wal_evicted_segments_total{"):
        evictions += int(float(line.split()[-1]))

outage_verified = proof.startswith("verified_")
status = "PASS" if (outage_verified and len(missing_vs_ack_confirmed) == 0) else "FAIL_OR_LOSS"
rec = {
    "server_label": "HEC-compatible test server, not Splunk",
    "git_commit": sha,
    "tool": tool,
    "case": case_id,
    "ack_settings": ack_s,
    "repeat": int(rep),
    "status": status,
    "outage_verified": outage_verified,
    "outage_proof": proof,
    "sent_events": int(ld.get("sent_events", 0)),
    "router_returned_ack_id": bool(ld.get("router_returned_ack_id", False)),
    "http_2xx_exact_count": len(http_2xx_ids),
    "ack_confirmed_exact_count": len(acked_ids),
    "pending_unacked_events": int(ld.get("pending_unacked_events", 0)),
    "received_unique_exact_count": len(received_ids),
    "missing_vs_http_2xx": len(missing_vs_http_2xx),
    "missing_vs_ack_confirmed": len(missing_vs_ack_confirmed),
    "missing_sample_ids": missing_vs_ack_confirmed[:20],
    "unacked_but_received": len(unacked_received),
    "duplicates": duplicates,
    "peak_spool_bytes": int(peak_sp),
    "server_back_ts": back_ts,
    "recovery_s": recovery_s,
    "recovery_status": recovery_status,
    "evictions": evictions,
    "http_503_count": int(sv.get("http_503_count", 0)),
    "stalled_count": int(sv.get("stalled_count", 0)),
    "accepted_not_indexed": int(sv.get("accepted_not_indexed", 0)),
}
open(out_p, "w").write(json.dumps(rec, indent=2))
print(json.dumps(rec, indent=2))
PYEOF
}

log "==> [5/7] Executing HEC-compatible test server outage matrix: tools=[${TOOLS_LIST}] cases=[${CASES}] repeats=${REPEATS} (slots=${RUN_SLOTS})"
for tool in $TOOLS_LIST; do
  for case_id in $CASES; do
    if [ "$tool" = "vector" ] && [ "$case_id" = "5b" ]; then
      variants="5b_default 5b_retry255"
    elif [ "$tool" != "vector" ] && [ "$case_id" = "5b_retry255" ]; then
      continue
    else
      variants="$case_id"
    fi
    for variant_id in $variants; do
      rep=1
      while [ "$rep" -le "$REPEATS" ]; do
        run_case_repeat "$tool" "$variant_id" "$rep" || log "WARNING: tool=${tool} case=${variant_id} r=${rep} recorded failure"
        rep=$((rep + 1))
      done
    done
  done
done

log "==> [6/7] Generating Markdown summary at ${REPORT_MD}"
python3 - "$RAW_DIR" "$REPORT_MD" "$GIT_SHA" "$INSTANCE_TYPE" "$OUTAGE_SECS" "$REPEATS" <<'PYEOF'
import glob, json, os, statistics, sys
raw_dir, report_md, sha, itype, outage_s, reps = sys.argv[1:7]
rows = [json.load(open(p)) for p in sorted(glob.glob(os.path.join(raw_dir, "runs", "*_case_*_r*.json")))]
by_key = {}
for r in rows:
    by_key.setdefault((r["tool"], r["case"]), []).append(r)

lines = [
    "# Task 7 — Outage & Durability Results (HEC-compatible test server, not Splunk)",
    "",
    "> **Server disclosure:** Measured against a local HTTP **HEC-compatible test server, not Splunk** (`hec_test_server.py`).",
    "",
    f"- **Git commit:** `{sha}`",
    f"- **Topology:** `3x {itype}` (dedicated HEC-compatible test server, SUT, LOADGEN)",
    f"- **Outage duration:** `{outage_s} s` per case · **Repeats:** `{reps}` per case",
    f"- **Raw results:** `{os.path.relpath(raw_dir)}`",
    "",
    "| Tool | Case | Ack Settings | Repeats | HTTP 2xx (med) | Ack Confirmed (med) | Missing vs 2xx (med/worst) | Missing vs Acked (med/worst) | Duplicates (med/max) | Peak Spool MiB (max) | Recovery s (med) | Outage Verified |",
    "| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |",
]
failed = []
for (tool, case_id), items in sorted(by_key.items()):
    ack_s = items[0].get("ack_settings", "")
    h2xx_med = int(statistics.median([x.get("http_2xx_exact_count", 0) for x in items]))
    acked_med = int(statistics.median([x.get("ack_confirmed_exact_count", 0) for x in items]))
    m2xx = [x.get("missing_vs_http_2xx", -1) for x in items]
    mack = [x.get("missing_vs_ack_confirmed", -1) for x in items]
    dup_vals = [x.get("duplicates", 0) for x in items]
    spool_max = max(x.get("peak_spool_bytes", 0) for x in items) / (1024.0 * 1024.0)
    recs = [x["recovery_s"] for x in items if x.get("recovery_s") is not None]
    rec_s = f"{statistics.median(recs):.1f}" if recs else "INCOMPLETE"
    ver = sum(1 for x in items if x.get("outage_verified"))
    lines.append(
        f"| `{tool}` | `{case_id}` | `{ack_s}` | {len(items)} | {h2xx_med:,} | {acked_med:,} "
        f"| {int(statistics.median(m2xx)):,} / **{max(m2xx):,}** "
        f"| {int(statistics.median(mack)):,} / **{max(mack):,}** "
        f"| {int(statistics.median(dup_vals)):,} / {max(dup_vals):,} "
        f"| {spool_max:.1f} | {rec_s} | {ver}/{len(items)} |"
    )
    for x in items:
        if x.get("status") != "PASS":
            failed.append(
                f"- `{tool}` case `{case_id}` repeat `{x.get('repeat')}`: status=`{x.get('status')}` "
                f"missing_vs_2xx=`{x.get('missing_vs_http_2xx')}` missing_vs_ack=`{x.get('missing_vs_ack_confirmed')}` "
                f"proof=`{x.get('outage_proof', x.get('preflight'))}`"
            )

lines.append("")
lines.append("## Failed / Lossy Repeats")
lines.extend(failed if failed else ["- None"])
open(report_md, "w").write("\n".join(lines) + "\n")
print(f"Wrote {report_md} ({len(rows)} individual repeats)")
PYEOF

log "==> [7/7] Done! Raw files saved in ${RAW_DIR}"
