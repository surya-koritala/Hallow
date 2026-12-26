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
# Tests all 6 outage scenarios x REPEATS (default 3) with continuous traffic
# flowing before, during, and after every outage:
#   1. server_stopped               : stop HEC test server (ECONNREFUSED)
#   2. server_stalled               : freeze HEC test server (TCP accepts hang)
#   3. server_503                   : HEC test server returns HTTP 503 busy
#   4. server_stopped_router_kill9  : stop server + `kill -9` router mid-outage
#                                     without pausing traffic, restart router
#   5a. accept_no_index_ack_off     : server returns HTTP 200 but never indexes
#                                     (indexer ack OFF on router)
#   5b. accept_no_index_ack_on      : server returns HTTP 200 + ackId (ack=false)
#                                     but never indexes (indexer ack ON on router)
#   6. spool_overflow               : outage exceeding equal 256 MiB disk buffer
#                                     (268,435,488 B — Vector disk minimum) across
#                                     every tool (Vector uses when_full="block")
#
# Guarantees:
#   - Requires non-empty AWS_PROFILE (refuses to use default profile).
#   - Refuses to run on a dirty git tree or commit missing all merged code.
#   - Launches EC2 with `--instance-initiated-shutdown-behavior terminate` and
#     an auto-terminate user-data shutdown timer (`AUTO_TERMINATE_MINS`).
#   - Records each instance ID immediately after its launch so partial launch
#     failures can never orphan an instance.
#   - macOS bash 3.2 compatible (no ${VAR,,}, no unguarded empty arrays under
#     set -u, no date +%s%N).
#   - Cribl is OFF by default (`INCLUDE_CRIBL=0`).
#   - Proves 100% healthy baseline delivery before every case and actively
#     verifies each outage actually occurred during the outage window.
#   - Computes loss by exact set diff (`acked_seq_ids - received_seq_ids`),
#     reports duplicates separately, and measures recovery identically on the
#     test server's clock from "server is back" to "last missing ID arrived".
#
# Usage (ONLY after explicit approval of AWS instance list & cost):
#   AWS_PROFILE=myprofile ./benchmarks/aws/run_hec_outage_suite.sh
#
# Optional overrides:
#   AWS_REGION=us-east-2
#   INSTANCE_TYPE=c7g.2xlarge
#   AUTO_TERMINATE_MINS=240
#   OUTAGE_SECS=600
#   REPEATS=3
#   EVENTS_PER_SEC=200
#   CASE6_EVENTS_PER_SEC=1800         # ~550 KB/s => ~330 MiB in 600s (> 256 MiB cap)
#   INCLUDE_CRIBL=0                   # set 1 only after clearing Cribl license terms
#   VECTOR_VER=0.64.0
#   CRIBL_VER=4.21.2
#   CRIBL_BUILD=4.21.2-6bb7f54b
#   CASES="1 2 3 4 5a 5b 6"
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

AWS_PROFILE="${AWS_PROFILE:-}"
AWS_REGION="${AWS_REGION:-us-east-2}"
INSTANCE_TYPE="${INSTANCE_TYPE:-c7g.2xlarge}"
AUTO_TERMINATE_MINS="${AUTO_TERMINATE_MINS:-240}"
OUTAGE_SECS="${OUTAGE_SECS:-600}"
WARMUP_SECS="${WARMUP_SECS:-20}"
POST_RECOVERY_SECS="${POST_RECOVERY_SECS:-20}"
REPEATS="${REPEATS:-3}"
EVENTS_PER_SEC="${EVENTS_PER_SEC:-200}"
CASE6_EVENTS_PER_SEC="${CASE6_EVENTS_PER_SEC:-1800}"
INCLUDE_CRIBL="${INCLUDE_CRIBL:-0}"
VECTOR_VER="${VECTOR_VER:-0.64.0}"
CRIBL_VER="${CRIBL_VER:-4.21.2}"
CRIBL_BUILD="${CRIBL_BUILD:-4.21.2-6bb7f54b}"
RUST_TOOLCHAIN="${RUST_TOOLCHAIN:-1.97.1}"
CASES="${CASES:-1 2 3 4 5a 5b 6}"
HEC_TOKEN="${HEC_TOKEN:-11111111-2222-3333-4444-555555555555}"

if [ -z "$AWS_PROFILE" ]; then
  echo "ERROR: AWS_PROFILE must be set (refusing to use the default AWS profile)." >&2
  exit 2
fi

GIT_SHA="$(git rev-parse HEAD 2>/dev/null || echo unknown)"
GIT_BRANCH="$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo unknown)"
GIT_DIRTY="$(git status --porcelain 2>/dev/null | wc -l | tr -d ' ')"

if [ "$GIT_DIRTY" != "0" ]; then
  echo "ERROR: Refusing to run benchmark on a dirty working tree (${GIT_DIRTY} modified/untracked files). Commit/merge all code first." >&2
  exit 2
fi
if ! grep -q "splunk_hec_ack_enabled" src/destinations/mod.rs || ! grep -q "batch_max_rows" src/destinations/mod.rs || ! grep -q "mixed-load" src/bench.rs; then
  echo "ERROR: HEAD (${GIT_SHA}) does not contain all merged code (requires PRs #30, #31, #32, #33 merged). Refusing to run." >&2
  exit 2
fi

if [ "$INCLUDE_CRIBL" = "1" ]; then
  TOOLS_LIST="hallow vector cribl"
else
  TOOLS_LIST="hallow vector"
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
  local rc=$?
  if [ "$CLEANUP_DONE" -eq 1 ]; then
    return "$rc"
  fi
  CLEANUP_DONE=1
  trap - EXIT INT TERM
  set +eu
  log "==> Cleaning up ephemeral AWS resources (${RUN_ID}, exit=${rc})..."
  local tagged_ids
  tagged_ids="$(aws_cmd ec2 describe-instances \
    --filters "Name=tag:RunId,Values=${RUN_ID}" "Name=instance-state-name,Values=pending,running,stopping,stopped" \
    --query 'Reservations[*].Instances[*].InstanceId' --output text 2>/dev/null || true)"
  local all_ids=()
  local id seen existing
  for id in ${INSTANCE_IDS[@]+"${INSTANCE_IDS[@]}"} $tagged_ids; do
    if [ -n "$id" ] && [ "$id" != "None" ]; then
      seen=0
      if [ "${#all_ids[@]}" -gt 0 ]; then
        for existing in "${all_ids[@]}"; do
          [ "$existing" = "$id" ] && seen=1 && break
        done
      fi
      [ "$seen" -eq 0 ] && all_ids+=("$id")
    fi
  done
  if [ "${#all_ids[@]}" -gt 0 ]; then
    aws_cmd ec2 terminate-instances --instance-ids "${all_ids[@]}" >/dev/null 2>&1 || true
    aws_cmd ec2 wait instance-terminated --instance-ids "${all_ids[@]}" >/dev/null 2>&1 || true
  fi
  if [ -n "$SG_ID" ]; then
    for _ in 1 2 3 4 5 6; do
      aws_cmd ec2 delete-security-group --group-id "$SG_ID" >/dev/null 2>&1 && break || sleep 5
    done
  fi
  if [ "$CREATED_KEY" -eq 1 ]; then
    aws_cmd ec2 delete-key-pair --key-name "$KEY_NAME" >/dev/null 2>&1 || true
  fi
  rm -f "$KEY_FILE" "$USER_DATA_FILE"
  log "==> AWS cleanup complete."
  exit "$rc"
}
trap cleanup EXIT INT TERM

log "==> [1/7] Resolving AL2023 ARM64 AMI in ${AWS_REGION} (HEC-compatible test server, not Splunk)"
aws_cmd sts get-caller-identity >/dev/null
AMI_ARM="$(aws_cmd ssm get-parameter --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64 --query Parameter.Value --output text)"
VPC_ID="$(aws_cmd ec2 describe-vpcs --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text)"
SUBNET_ID="$(aws_cmd ec2 describe-subnets --filters "Name=vpc-id,Values=${VPC_ID}" --query 'Subnets[0].SubnetId' --output text)"
MY_IP="$(curl -fsS https://checkip.amazonaws.com | tr -d '[:space:]')"

log "==> [2/7] Creating ephemeral SSH keypair & VPC security group"
aws_cmd ec2 create-key-pair --key-name "$KEY_NAME" --query KeyMaterial --output text > "$KEY_FILE"
chmod 600 "$KEY_FILE"
CREATED_KEY=1
SG_ID="$(aws_cmd ec2 create-security-group --group-name "${RUN_ID}-sg" --description "Ephemeral Hallow Task 7 HEC-compatible test server outage suite" --vpc-id "$VPC_ID" --query GroupId --output text)"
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
    --associate-public-ip-address \
    --instance-initiated-shutdown-behavior terminate \
    --user-data "file://${USER_DATA_FILE}" \
    --block-device-mappings "[{\"DeviceName\":\"/dev/xvda\",\"Ebs\":{\"VolumeSize\":${vol_gb},\"VolumeType\":\"gp3\",\"DeleteOnTermination\":true}}]" \
    --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=${RUN_ID}-${role}},{Key=Project,Value=Hallow},{Key=RunId,Value=${RUN_ID}}]" \
    --query 'Instances[0].InstanceId' --output text
}

log "==> [3/7] Launching 3x ${INSTANCE_TYPE} (HECSRV + SUT + LOADGEN, auto-terminate=${AUTO_TERMINATE_MINS}m)"
HECSRV_ID="$(launch_node hecsrv 30)"; record_instance "$HECSRV_ID"
SUT_ID="$(launch_node sut 40)"; record_instance "$SUT_ID"
LOADGEN_ID="$(launch_node loadgen 20)"; record_instance "$LOADGEN_ID"

aws_cmd ec2 wait instance-running --instance-ids "$HECSRV_ID" "$SUT_ID" "$LOADGEN_ID"
get_ip() { aws_cmd ec2 describe-instances --instance-ids "$1" --query "Reservations[0].Instances[0].$2" --output text; }
HECSRV_PUB="$(get_ip "$HECSRV_ID" PublicIpAddress)"
HECSRV_PRIV="$(get_ip "$HECSRV_ID" PrivateIpAddress)"
SUT_PUB="$(get_ip "$SUT_ID" PublicIpAddress)"
SUT_PRIV="$(get_ip "$SUT_ID" PrivateIpAddress)"
LOADGEN_PUB="$(get_ip "$LOADGEN_ID" PublicIpAddress)"

SSH_OPTS=(-i "$KEY_FILE" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 -o ServerAliveInterval=15)
rssh() { ssh "${SSH_OPTS[@]}" "ec2-user@$1" "$2"; }

for host in "$HECSRV_PUB" "$SUT_PUB" "$LOADGEN_PUB"; do
  for _ in $(seq 1 60); do
    if rssh "$host" "true" >/dev/null 2>&1; then break; fi
    sleep 3
  done
done

log "==> [4/7] Installing fake HEC-compatible test server on HECSRV, building Hallow + Vector v${VECTOR_VER} (INCLUDE_CRIBL=${INCLUDE_CRIBL}) on SUT"
rssh "$HECSRV_PUB" "sudo dnf install -y -q python3 curl jq"
rssh "$LOADGEN_PUB" "sudo dnf install -y -q python3 curl jq"

# Upload lightweight pure-Python HEC-compatible test server (NOT Splunk) to HECSRV.
# Supports:
#   - POST /services/collector/event (gzip or plain, NDJSON or concatenated JSON)
#   - POST /services/collector/ack (per-channel ackId -> true|false)
#   - POST /_ctrl (mode=ok|503|stall|accept_no_index, ack_enabled=true|false, reset=true)
#   - GET /_stats and GET /_export (exact received seq_ids, timestamps, duplicates)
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
            if self.path == "/_health":
                self._send_json(200, {"status": "ok", "server": "HEC-compatible test server, not Splunk"})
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
                    for aid in req.get("acks", []):
                        acks_out[str(aid)] = bool(state.acks.get((chan, int(aid)), False))
                self._send_json(200, {"acks": acks_out})
                return

            if self.path.startswith("/services/collector"):
                with state.lock:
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
# - Records EVERY exact seq_id acknowledged (HTTP 2xx) by the router into --acked-out!
cat <<'PYEOF' | ssh "${SSH_OPTS[@]}" "ec2-user@${LOADGEN_PUB}" "cat > /home/ec2-user/outage_loadgen.py && chmod +x /home/ec2-user/outage_loadgen.py"
#!/usr/bin/env python3
import argparse, json, signal, time, urllib.request, uuid

stop = False
def handle_sig(signum, frame):
    global stop
    stop = True
signal.signal(signal.SIGTERM, handle_sig)
signal.signal(signal.SIGINT, handle_sig)

p = argparse.ArgumentParser()
p.add_argument("--url", required=True)
p.add_argument("--token", default="")
p.add_argument("--tool", required=True)
p.add_argument("--case", required=True)
p.add_argument("--eps", type=float, default=200.0)
p.add_argument("--batch-size", type=int, default=20)
p.add_argument("--start-seq", type=int, default=1)
p.add_argument("--max-events", type=int, default=0)
p.add_argument("--out", required=True)
p.add_argument("--acked-out", required=True)
args = p.parse_args()

interval = args.batch_size / max(args.eps, 1.0)
seq = args.start_seq - 1
sent_events = 0
acked_events = 0
failed_batches = 0
start_ts = time.time()
channel = str(uuid.uuid4())
headers = {
    "Content-Type": "application/json",
    "X-Splunk-Request-Channel": channel,
}
if args.token:
    headers["Authorization"] = f"Splunk {args.token}"

with open(args.acked_out, "w") as ack_f:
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
                "event": f"tool={args.tool} test_case={args.case} seq_id={seq} payload={'X'*220}",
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
                resp.read()
                if 200 <= resp.status < 300:
                    acked_events += len(batch_seqs)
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

summary = {
    "tool": args.tool,
    "case": args.case,
    "duration_s": round(time.time() - start_ts, 2),
    "sent_events": sent_events,
    "acked_by_router_events": acked_events,
    "failed_batches": failed_batches,
    "max_seq_id": seq,
}
with open(args.out, "w") as f:
    json.dump(summary, f, indent=2)
print(json.dumps(summary))
PYEOF

write_sut_config_and_start() {
  local tool="$1" ack_enabled="$2" spool_mb="$3"
  # Equal disk buffer size across ALL tools (minimum 256 MiB = 268,435,488 B for Vector v2 disk buffer)
  local spool_bytes=$((spool_mb * 1024 * 1024))
  rssh "$SUT_PUB" "set -euo pipefail
pkill -9 -x hallow >/dev/null 2>&1 || true
pkill -9 -x vector >/dev/null 2>&1 || true
pkill -9 -f 'cribl' >/dev/null 2>&1 || true
rm -rf /home/ec2-user/spool /home/ec2-user/dlq
mkdir -p /home/ec2-user/spool /home/ec2-user/dlq
"
  if [ "$tool" = "hallow" ]; then
    cat <<TOML | ssh "${SSH_OPTS[@]}" "ec2-user@${SUT_PUB}" "cat > /home/ec2-user/hallow-case.toml"
[ingress]
grpc_addr = "127.0.0.1:4317"
http_addr = "127.0.0.1:4318"
admin_addr = "0.0.0.0:9090"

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
splunk_hec_ack_timeout_ms = 10000
splunk_hec_ack_poll_interval_ms = 250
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
    rssh "$SUT_PUB" "/home/ec2-user/bin/hallow validate -c /home/ec2-user/hallow-case.toml && nohup /home/ec2-user/bin/hallow run -c /home/ec2-user/hallow-case.toml >/home/ec2-user/sut.log 2>&1 &"
  elif [ "$tool" = "vector" ]; then
    cat <<TOML | ssh "${SSH_OPTS[@]}" "ec2-user@${SUT_PUB}" "cat > /home/ec2-user/vector-case.toml"
[api]
enabled = true
address = "127.0.0.1:8686"

[sources.hec_in]
type = "splunk_hec"
address = "0.0.0.0:8088"
valid_tokens = ["${HEC_TOKEN}"]
acknowledgements = true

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
acknowledgements.enabled = true
acknowledgements.indexer_acknowledgements_enabled = ${ack_enabled}
acknowledgements.query_interval = 1
encoding.codec = "text"
buffer.type = "disk"
buffer.max_size = ${spool_bytes}
buffer.when_full = "block"
TOML
    rssh "$SUT_PUB" "VECTOR_DATA_DIR=/home/ec2-user/spool /home/ec2-user/bin/vector validate --no-environment /home/ec2-user/vector-case.toml && VECTOR_DATA_DIR=/home/ec2-user/spool nohup /home/ec2-user/bin/vector -c /home/ec2-user/vector-case.toml >/home/ec2-user/sut.log 2>&1 &"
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
CRIBL_HOME=\"\$CRIBL_HOME\" \"\$CRIBL_HOME/bin/cribl\" restart >/home/ec2-user/sut.log 2>&1
"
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
' >/dev/null 2>&1 & echo \$! > /home/ec2-user/spool_mon.pid"
}

measure_peak_spool_stop() {
  rssh "$SUT_PUB" "kill \$(cat /home/ec2-user/spool_mon.pid 2>/dev/null) >/dev/null 2>&1 || true; cat /home/ec2-user/peak_spool.txt 2>/dev/null || echo 0"
}

run_case_repeat() {
  local tool="$1" case_id="$2" rep="$3"
  local ack_enabled="true"
  local spool_mb=512
  local eps="$EVENTS_PER_SEC"
  if [ "$case_id" = "5a" ]; then ack_enabled="false"; fi
  if [ "$case_id" = "6" ]; then
    # Equal 256 MiB (268,435,488 B) disk buffer across ALL tools (Vector disk minimum)
    spool_mb=256
    eps="$CASE6_EVENTS_PER_SEC"
  fi

  log "=== tool=${tool} case=${case_id} repeat=${rep}/${REPEATS} (ack=${ack_enabled}, spool=${spool_mb}MiB, eps=${eps}, outage=${OUTAGE_SECS}s) ==="
  rssh "$HECSRV_PUB" "sudo systemctl start hec-test-server.service; sleep 1; curl -fsS -X POST http://127.0.0.1:8088/_ctrl -d '{\"reset\":true,\"mode\":\"ok\",\"ack_enabled\":${ack_enabled}}' >/dev/null"
  write_sut_config_and_start "$tool" "$ack_enabled" "$spool_mb"

  # 1. PRE-CASE HEALTHY BASELINE PROOF: prove 100% delivery with NO outage!
  local pf_tag="${tool}_c${case_id}_r${rep}_pf"
  rssh "$LOADGEN_PUB" "python3 /home/ec2-user/outage_loadgen.py \
    --url 'http://${SUT_PRIV}:8088/services/collector/event' \
    --token '${HEC_TOKEN}' --tool '${tool}' --case 'preflight_${case_id}' \
    --eps 200 --batch-size 20 --start-seq 1 --max-events 400 \
    --out '/home/ec2-user/${pf_tag}.json' --acked-out '/home/ec2-user/${pf_tag}.acked.txt'" >/dev/null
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
    python3 - "${RAW_DIR}/runs/${tool}_case_${case_id}_r${rep}.json" "$tool" "$case_id" "$rep" "$pf_ok" "$GIT_SHA" <<'PYEOF'
import json, sys
p, tool, case_id, rep, pf, sha = sys.argv[1:7]
open(p, "w").write(json.dumps({
    "server_label": "HEC-compatible test server, not Splunk",
    "git_commit": sha, "tool": tool, "case": case_id, "repeat": int(rep),
    "status": "PREFLIGHT_FAILED", "preflight": pf, "outage_verified": False,
    "missing_vs_acked": -1, "duplicates": 0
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
    --eps '${eps}' --batch-size 20 --start-seq 10000 \
    --out '/home/ec2-user/${run_tag}.json' --acked-out '/home/ec2-user/${run_tag}.acked.txt' \
    >/home/ec2-user/loadgen.log 2>&1 & echo \$! > /home/ec2-user/loadgen.pid"

  sleep "$WARMUP_SECS"

  # 2. INJECT OUTAGE & ACTIVELY PROVE IT HAPPENED
  local outage_proof="unverified"
  local server_back_ts="0"
  case "$case_id" in
    1)
      rssh "$HECSRV_PUB" "curl -fsS -X POST http://127.0.0.1:8088/_ctrl -d '{\"save\":true}' >/dev/null; sudo systemctl stop hec-test-server.service"
      sleep 2
      if ! rssh "$SUT_PUB" "curl -sS --max-time 2 http://${HECSRV_PRIV}:8088/_health >/dev/null 2>&1"; then
        outage_proof="verified_tcp_refused"
      fi
      sleep "$OUTAGE_SECS"
      rssh "$LOADGEN_PUB" "cp /home/ec2-user/${run_tag}.acked.txt /home/ec2-user/${run_tag}.acked_before_back.txt 2>/dev/null || touch /home/ec2-user/${run_tag}.acked_before_back.txt"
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
      rssh "$LOADGEN_PUB" "cp /home/ec2-user/${run_tag}.acked.txt /home/ec2-user/${run_tag}.acked_before_back.txt 2>/dev/null || touch /home/ec2-user/${run_tag}.acked_before_back.txt"
      server_back_ts="$(rssh "$HECSRV_PUB" "curl -fsS -X POST http://127.0.0.1:8088/_ctrl -d '{\"mode\":\"ok\",\"mark_back\":true}' | jq -r .server_back_ts")"
      ;;
    3)
      rssh "$HECSRV_PUB" "curl -fsS -X POST http://127.0.0.1:8088/_ctrl -d '{\"mode\":\"503\"}' >/dev/null"
      sleep 3
      local c503
      c503="$(rssh "$HECSRV_PUB" "curl -fsS http://127.0.0.1:8088/_stats | jq -r .http_503_count")"
      if [ "${c503:-0}" -gt 0 ]; then outage_proof="verified_http_503(${c503})"; fi
      sleep "$OUTAGE_SECS"
      rssh "$LOADGEN_PUB" "cp /home/ec2-user/${run_tag}.acked.txt /home/ec2-user/${run_tag}.acked_before_back.txt 2>/dev/null || touch /home/ec2-user/${run_tag}.acked_before_back.txt"
      server_back_ts="$(rssh "$HECSRV_PUB" "curl -fsS -X POST http://127.0.0.1:8088/_ctrl -d '{\"mode\":\"ok\",\"mark_back\":true}' | jq -r .server_back_ts")"
      ;;
    4)
      rssh "$HECSRV_PUB" "curl -fsS -X POST http://127.0.0.1:8088/_ctrl -d '{\"save\":true}' >/dev/null; sudo systemctl stop hec-test-server.service"
      sleep "$((OUTAGE_SECS / 3))"
      local old_pid new_pid
      old_pid="$(rssh "$SUT_PUB" "pgrep -f '${tool}' | head -n 1 || echo 0")"
      rssh "$SUT_PUB" "pkill -9 -x hallow || pkill -9 -x vector || pkill -9 -f cribl || true"
      sleep 2
      if [ "$tool" = "hallow" ]; then
        rssh "$SUT_PUB" "nohup /home/ec2-user/bin/hallow run -c /home/ec2-user/hallow-case.toml >>/home/ec2-user/sut.log 2>&1 &"
      elif [ "$tool" = "vector" ]; then
        rssh "$SUT_PUB" "VECTOR_DATA_DIR=/home/ec2-user/spool nohup /home/ec2-user/bin/vector -c /home/ec2-user/vector-case.toml >>/home/ec2-user/sut.log 2>&1 &"
      else
        rssh "$SUT_PUB" "CRIBL_HOME=/home/ec2-user/work/cribl /home/ec2-user/work/cribl/bin/cribl start >>/home/ec2-user/sut.log 2>&1"
      fi
      sleep 2
      new_pid="$(rssh "$SUT_PUB" "pgrep -f '${tool}' | head -n 1 || echo 0")"
      if [ "$old_pid" != "$new_pid" ] && [ "$new_pid" != "0" ]; then
        outage_proof="verified_stopped_and_kill9(${old_pid}->${new_pid})"
      fi
      sleep "$((OUTAGE_SECS - OUTAGE_SECS / 3))"
      rssh "$LOADGEN_PUB" "cp /home/ec2-user/${run_tag}.acked.txt /home/ec2-user/${run_tag}.acked_before_back.txt 2>/dev/null || touch /home/ec2-user/${run_tag}.acked_before_back.txt"
      rssh "$HECSRV_PUB" "sudo systemctl start hec-test-server.service; sleep 1"
      server_back_ts="$(rssh "$HECSRV_PUB" "curl -fsS -X POST http://127.0.0.1:8088/_ctrl -d '{\"mode\":\"ok\",\"ack_enabled\":${ack_enabled},\"mark_back\":true}' | jq -r .server_back_ts")"
      ;;
    5a|5b)
      rssh "$HECSRV_PUB" "curl -fsS -X POST http://127.0.0.1:8088/_ctrl -d '{\"mode\":\"accept_no_index\"}' >/dev/null"
      sleep 10
      local ani_n
      ani_n="$(rssh "$HECSRV_PUB" "curl -fsS http://127.0.0.1:8088/_stats | jq -r .accepted_not_indexed")"
      if [ "${ani_n:-0}" -gt 0 ]; then outage_proof="verified_accept_no_index(${ani_n})"; fi
      sleep "$((OUTAGE_SECS > 10 ? OUTAGE_SECS - 10 : 1))"
      rssh "$LOADGEN_PUB" "cp /home/ec2-user/${run_tag}.acked.txt /home/ec2-user/${run_tag}.acked_before_back.txt 2>/dev/null || touch /home/ec2-user/${run_tag}.acked_before_back.txt"
      server_back_ts="$(rssh "$HECSRV_PUB" "curl -fsS -X POST http://127.0.0.1:8088/_ctrl -d '{\"mode\":\"ok\",\"mark_back\":true}' | jq -r .server_back_ts")"
      ;;
    6)
      rssh "$HECSRV_PUB" "curl -fsS -X POST http://127.0.0.1:8088/_ctrl -d '{\"save\":true}' >/dev/null; sudo systemctl stop hec-test-server.service"
      sleep "$OUTAGE_SECS"
      local cur_sp
      cur_sp="$(rssh "$SUT_PUB" "cat /home/ec2-user/peak_spool.txt 2>/dev/null || echo 0")"
      if [ "${cur_sp:-0}" -ge 200000000 ]; then
        outage_proof="verified_spool_filled(${cur_sp}B)"
      else
        outage_proof="spool_reached(${cur_sp}B)"
      fi
      rssh "$LOADGEN_PUB" "cp /home/ec2-user/${run_tag}.acked.txt /home/ec2-user/${run_tag}.acked_before_back.txt 2>/dev/null || touch /home/ec2-user/${run_tag}.acked_before_back.txt"
      rssh "$HECSRV_PUB" "sudo systemctl start hec-test-server.service; sleep 1"
      server_back_ts="$(rssh "$HECSRV_PUB" "curl -fsS -X POST http://127.0.0.1:8088/_ctrl -d '{\"mode\":\"ok\",\"ack_enabled\":${ack_enabled},\"mark_back\":true}' | jq -r .server_back_ts")"
      ;;
  esac

  sleep "$POST_RECOVERY_SECS"
  rssh "$LOADGEN_PUB" "kill -TERM \$(cat /home/ec2-user/loadgen.pid) >/dev/null 2>&1 || true; sleep 2"

  # Wait up to 240s for HEC test server unique_seq_ids to stop increasing for 6 consecutive seconds
  local last_u=0 stable=0
  for _ in $(seq 1 120); do
    local cur_u
    cur_u="$(rssh "$HECSRV_PUB" "curl -fsS http://127.0.0.1:8088/_stats | jq -r .unique_seq_ids")"
    if [ "${cur_u:-0}" -eq "$last_u" ] && [ "${cur_u:-0}" -gt 0 ]; then
      stable=$((stable + 1))
      if [ "$stable" -ge 3 ]; then break; fi
    else
      stable=0
      last_u="${cur_u:-0}"
    fi
    sleep 2
  done

  local peak_spool
  peak_spool="$(measure_peak_spool_stop)"
  scp "${SSH_OPTS[@]}" -q "ec2-user@${LOADGEN_PUB}:/home/ec2-user/${run_tag}.json" "${RAW_DIR}/runs/${run_tag}.loadgen.json"
  scp "${SSH_OPTS[@]}" -q "ec2-user@${LOADGEN_PUB}:/home/ec2-user/${run_tag}.acked.txt" "${RAW_DIR}/runs/${run_tag}.acked.txt"
  scp "${SSH_OPTS[@]}" -q "ec2-user@${LOADGEN_PUB}:/home/ec2-user/${run_tag}.acked_before_back.txt" "${RAW_DIR}/runs/${run_tag}.acked_before_back.txt"
  rssh "$HECSRV_PUB" "curl -fsS http://127.0.0.1:8088/_export" > "${RAW_DIR}/runs/${run_tag}.hecsrv.json"

  local hallow_metrics=""
  if [ "$tool" = "hallow" ]; then
    hallow_metrics="$(rssh "$SUT_PUB" "curl -fsS http://127.0.0.1:9090/metrics 2>/dev/null | grep -E 'hallow_(dest|wal)_' || true")"
  fi

  # 3. EXACT SET-DIFF RECONCILIATION & SERVER-CLOCK RECOVERY TIME
  python3 - "${RAW_DIR}/runs/${tool}_case_${case_id}_r${rep}.json" \
    "${RAW_DIR}/runs/${run_tag}.loadgen.json" \
    "${RAW_DIR}/runs/${run_tag}.acked.txt" \
    "${RAW_DIR}/runs/${run_tag}.acked_before_back.txt" \
    "${RAW_DIR}/runs/${run_tag}.hecsrv.json" \
    "$tool" "$case_id" "$rep" "$outage_proof" "$server_back_ts" "$peak_spool" "$hallow_metrics" "$GIT_SHA" <<'PYEOF'
import json, sys
(out_p, lg_p, ack_p, ack_back_p, srv_p, tool, case_id, rep, proof, back_ts_s, peak_sp, metrics_s, sha) = sys.argv[1:14]
ld = json.load(open(lg_p))
sv = json.load(open(srv_p))
acked_ids = {int(x) for x in open(ack_p) if x.strip()}
acked_before_back_ids = {int(x) for x in open(ack_back_p) if x.strip()}
rec_counts = {int(k): int(v) for k, v in sv.get("received_counts", {}).items()}
first_ts = {int(k): float(v) for k, v in sv.get("first_arrival_ts", {}).items()}
received_ids = set(rec_counts.keys())

missing_ids = sorted(acked_ids - received_ids)
unacked_received = sorted(received_ids - acked_ids)
duplicates = sum(c - 1 for c in rec_counts.values() if c > 1)

back_ts = float(back_ts_s or sv.get("server_back_ts") or 0.0)
# Identical recovery metric for every tool: time from server_back_ts until the LAST
# outage-buffered missing ID (acked before server came back, arrived after server_back_ts)
# was indexed on the HEC test server — unpolluted by post-recovery loadgen traffic!
outage_buffered_arrivals = [
    first_ts[sid]
    for sid in (acked_before_back_ids & received_ids)
    if first_ts.get(sid, 0.0) >= back_ts
]
if missing_ids:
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
    if line.startswith("hallow_wal_evicted_segments_total "):
        evictions = int(float(line.split()[-1]))

outage_verified = proof.startswith("verified_")
status = "PASS" if (outage_verified and len(missing_ids) == 0) else "FAIL_OR_LOSS"
rec = {
    "server_label": "HEC-compatible test server, not Splunk",
    "git_commit": sha,
    "tool": tool,
    "case": case_id,
    "repeat": int(rep),
    "status": status,
    "outage_verified": outage_verified,
    "outage_proof": proof,
    "sent_events": int(ld.get("sent_events", 0)),
    "acked_by_router_exact_count": len(acked_ids),
    "received_unique_exact_count": len(received_ids),
    "missing_vs_acked": len(missing_ids),
    "missing_sample_ids": missing_ids[:20],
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

log "==> [5/7] Executing HEC-compatible test server outage matrix: tools=[${TOOLS_LIST}] cases=[${CASES}] repeats=${REPEATS}"
for tool in $TOOLS_LIST; do
  for case_id in $CASES; do
    rep=1
    while [ "$rep" -le "$REPEATS" ]; do
      run_case_repeat "$tool" "$case_id" "$rep" || log "WARNING: tool=${tool} case=${case_id} r=${rep} recorded failure"
      rep=$((rep + 1))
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
    "| Tool | Case | Repeats | Acked (med) | Missing (med / worst) | Duplicates (med / max) | Peak Spool MiB (max) | Recovery s (med) | Outage Verified |",
    "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |",
]
failed = []
for (tool, case_id), items in sorted(by_key.items()):
    acked_med = int(statistics.median([x.get("acked_by_router_exact_count", 0) for x in items]))
    miss_vals = [x.get("missing_vs_acked", -1) for x in items]
    dup_vals = [x.get("duplicates", 0) for x in items]
    spool_max = max(x.get("peak_spool_bytes", 0) for x in items) / (1024.0 * 1024.0)
    recs = [x["recovery_s"] for x in items if x.get("recovery_s") is not None]
    rec_s = f"{statistics.median(recs):.1f}" if recs else "INCOMPLETE"
    ver = sum(1 for x in items if x.get("outage_verified"))
    lines.append(
        f"| `{tool}` | `{case_id}` | {len(items)} | {acked_med:,} "
        f"| {int(statistics.median(miss_vals)):,} / **{max(miss_vals):,}** "
        f"| {int(statistics.median(dup_vals)):,} / {max(dup_vals):,} "
        f"| {spool_max:.1f} | {rec_s} | {ver}/{len(items)} |"
    )
    for x in items:
        if x.get("status") != "PASS":
            failed.append(f"- `{tool}` case `{case_id}` repeat `{x.get('repeat')}`: status=`{x.get('status')}` missing=`{x.get('missing_vs_acked')}` proof=`{x.get('outage_proof', x.get('preflight'))}`")

lines.append("")
lines.append("## Failed / Lossy Repeats")
lines.extend(failed if failed else ["- None"])
open(report_md, "w").write("\n".join(lines) + "\n")
print(f"Wrote {report_md} ({len(rows)} individual repeats)")
PYEOF

log "==> [7/7] Done! Raw files saved in ${RAW_DIR}"
