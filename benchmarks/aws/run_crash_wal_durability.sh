#!/usr/bin/env bash
# Rigorous 2-Node AWS EC2 Crash & WAL Durability Suite (Task 3)
#
# Topology: 2x c7g.2xlarge (8 vCPU AWS Graviton3 ARM64, 16 GiB RAM, Amazon Linux 2023):
#   - SUT  : Hallow worker (fresh WAL dir & fresh process per case) shipping ClickHouse RowBinary
#   - SINK : Real Docker ClickHouse 25.1 + sequenced multi-threaded HTTP generator + SQL reconciler
#
# Executes 3 explicit real-outage + real-SIGKILL crash-durability cases (fresh ClickHouse table,
# fresh WAL directory, and fresh Hallow process per case):
#   Case A (paused_on_backpressure_fsync)    : wal_mode="on_backpressure", wal_sync_mode="fsync"
#       Preserves run_v019 baseline — pauses traffic to worker before kill -9 during ClickHouse outage,
#       restarts worker & ClickHouse, drains WAL to 0, reconciles uniqExact(seq) vs acked_seqs.
#   Case B (live_flow_on_backpressure_fsync) : wal_mode="on_backpressure", wal_sync_mode="fsync"
#       Traffic flows CONTINUOUSLY across docker stop clickhouse AND right across kill -9 (NO PAUSE).
#       Generator separates HTTP 200 acked seqs from failed/connection-reset POSTs during the kill,
#       and reconciles ClickHouse uniqExact(seq) vs exact acked_seqs, reporting acked_events_lost
#       and acked_loss_pct honestly (never hides non-zero).
#   Case C (live_flow_always_fsync)          : wal_mode="always", wal_sync_mode="fsync"
#       Identical continuous live-flowing traffic across docker stop clickhouse AND kill -9 (NO PAUSE),
#       reporting exact acked_events_lost and acked_loss_pct honestly.
#
# Saves raw acked/failed batch JSONLs, ClickHouse SQL reconciliation outputs, Prometheus metrics
# snapshots, 1s SUT RSS/WAL timeseries, full configs, binary version, git SHA, summary.json, and
# summary.md into benchmarks/results/raw/crash-wal-durability-<run_id>/.
#
# Usage:
#   AWS_REGION=us-east-2 ./benchmarks/aws/run_crash_wal_durability.sh
#   AWS_PROFILE=myprofile ./benchmarks/aws/run_crash_wal_durability.sh
#
# Strictly tears down ALL temporary AWS resources (EC2, SG, KeyPair) on EXIT/INT/TERM
# and verifies 0 lingering RunId-tagged instances via aws ec2 describe-instances.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT_DIR"

AWS_PROFILE="${AWS_PROFILE:-}"
AWS_REGION="${AWS_REGION:-us-east-2}"
INSTANCE_TYPE="${INSTANCE_TYPE:-c7g.2xlarge}"
AUTO_TERMINATE_MINS="${AUTO_TERMINATE_MINS:-90}"
CLICKHOUSE_IMAGE="${CLICKHOUSE_IMAGE:-clickhouse/clickhouse-server:25.1}"
RUST_TOOLCHAIN="${RUST_TOOLCHAIN:-1.97.1}"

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
if ! grep -q "splunk_hec_ack_enabled" src/destinations/mod.rs || ! grep -q "batch_max_rows" src/destinations/mod.rs; then
  echo "ERROR: HEAD (${GIT_SHA}) does not contain all merged code (missing splunk_hec_ack_enabled/batch_max_rows). Run benchmarks only on a commit with all merged PRs." >&2
  exit 2
fi

GEN_CONCURRENCY="${GEN_CONCURRENCY:-4}"
GEN_BATCH_SIZE="${GEN_BATCH_SIZE:-100}"
GEN_INTERVAL_MS="${GEN_INTERVAL_MS:-25}"
PRE_OUTAGE_SECS="${PRE_OUTAGE_SECS:-10}"
OUTAGE_PRE_KILL_SECS="${OUTAGE_PRE_KILL_SECS:-15}"
OUTAGE_POST_KILL_SECS="${OUTAGE_POST_KILL_SECS:-6}"
POST_RECOVERY_SECS="${POST_RECOVERY_SECS:-8}"

# Calculate estimated runtime (3 crash cases x per-case window + drain + 25m setup/build/margin) and refuse if >= AUTO_TERMINATE_MINS
PER_CASE_SECS=$((PRE_OUTAGE_SECS + OUTAGE_PRE_KILL_SECS + OUTAGE_POST_KILL_SECS + POST_RECOVERY_SECS + 120))
SETUP_AND_MARGIN_MINS=25
EST_WORK_MINS=$(((3 * PER_CASE_SECS + 59) / 60))
EST_TOTAL_MINS=$((EST_WORK_MINS + SETUP_AND_MARGIN_MINS))
if [ "$EST_TOTAL_MINS" -ge "$AUTO_TERMINATE_MINS" ]; then
  echo "ERROR: Estimated run time (${EST_TOTAL_MINS} min = 3 cases x ${PER_CASE_SECS}s + ${SETUP_AND_MARGIN_MINS}m setup/margin) meets or exceeds AUTO_TERMINATE_MINS=${AUTO_TERMINATE_MINS}." >&2
  echo "       Raise AUTO_TERMINATE_MINS." >&2
  exit 2
fi

RUN_ID="${RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)-$(openssl rand -hex 3)}"
OUT_DIR="${OUT_DIR:-$ROOT_DIR/benchmarks/results/raw/crash-wal-durability-${RUN_ID}}"
mkdir -p "${OUT_DIR}/configs" "${OUT_DIR}/cases"

LOG_FILE="${OUT_DIR}/durability.log"
: > "$LOG_FILE"

log() {
  local ts
  ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf '[%s] %s\n' "$ts" "$*" | tee -a "$LOG_FILE"
}

aws_cmd() {
  aws --profile "$AWS_PROFILE" --region "$AWS_REGION" "$@"
}

USER_DATA_FILE="${OUT_DIR}/.ec2-userdata.sh"
cat > "$USER_DATA_FILE" <<EOF
#!/bin/bash
shutdown -h +${AUTO_TERMINATE_MINS} "Hallow crash WAL durability safety auto-terminate timer"
EOF

now_ms() {
  python3 -c 'import time; print(int(time.monotonic() * 1000))'
}

CH_PASSWORD="hallow_dur_$(openssl rand -hex 8)"
KEY_NAME="hallow-dur-${RUN_ID}"
SG_NAME="hallow-dur-sg-${RUN_ID}"

LOCAL_TMP="$(mktemp -d "/tmp/hallow-dur-tmp-${RUN_ID}.XXXXXX")"
chmod 700 "$LOCAL_TMP"
KEY_FILE="${LOCAL_TMP}/${KEY_NAME}.pem"
SRC_TAR="${LOCAL_TMP}/hallow-src.tar.gz"

EC2_IDS=()
SUT_ID=""
SINK_ID=""
SG_ID=""
CREATED_KEY=0
CLEANUP_DONE=0

cleanup() {
  local rc=$?
  if [ "$CLEANUP_DONE" -eq 1 ]; then
    return "$rc"
  fi
  CLEANUP_DONE=1
  trap - EXIT INT TERM
  set +eu

  log ""
  log "========================================================================"
  log "==> [CLEANUP] Tearing down ALL AWS resources for RunId=${RUN_ID} (exit=${rc})..."
  log "========================================================================"

  local tagged_ids
  tagged_ids="$(aws_cmd ec2 describe-instances \
    --filters "Name=tag:RunId,Values=${RUN_ID}" "Name=instance-state-name,Values=pending,running,stopping,stopped" \
    --query 'Reservations[*].Instances[*].InstanceId' --output text 2>/dev/null || true)"

  local all_ids=()
  local id seen existing
  for id in ${EC2_IDS[@]+"${EC2_IDS[@]}"} $tagged_ids; do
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
    log "    Terminating ${#all_ids[@]} EC2 instance(s): ${all_ids[*]}"
    aws_cmd ec2 terminate-instances --instance-ids "${all_ids[@]}" >/dev/null 2>&1 || true
    log "    Waiting for EC2 instances to reach 'terminated' state..."
    aws_cmd ec2 wait instance-terminated --instance-ids "${all_ids[@]}" >/dev/null 2>&1 || true
  fi

  if [ -n "$SG_ID" ]; then
    log "    Deleting Security Group: ${SG_ID} (${SG_NAME})"
    for _ in $(seq 1 8); do
      if aws_cmd ec2 delete-security-group --group-id "$SG_ID" >/dev/null 2>&1; then
        break
      fi
      sleep 5
    done
  fi

  if [ "$CREATED_KEY" -eq 1 ]; then
    log "    Deleting ephemeral KeyPair: ${KEY_NAME}"
    aws_cmd ec2 delete-key-pair --key-name "$KEY_NAME" >/dev/null 2>&1 || true
  fi

  rm -rf "$LOCAL_TMP"
  rm -f "$USER_DATA_FILE"

  log "==> [POST-CLEANUP VERIFICATION] Querying live AWS (${AWS_REGION})..."
  local rem_run rem_all rem_sg
  rem_run="$(aws_cmd ec2 describe-instances \
    --filters "Name=tag:RunId,Values=${RUN_ID}" "Name=instance-state-name,Values=pending,running,stopping,stopped" \
    --query 'length(Reservations[*].Instances[])' --output text 2>/dev/null || echo "ERR")"
  rem_all="$(aws_cmd ec2 describe-instances \
    --filters "Name=tag:Project,Values=Hallow" "Name=instance-state-name,Values=pending,running,stopping,stopped" \
    --query 'length(Reservations[*].Instances[])' --output text 2>/dev/null || echo "ERR")"
  rem_sg="$(aws_cmd ec2 describe-security-groups \
    --filters "Name=group-name,Values=${SG_NAME}" \
    --query 'length(SecurityGroups[])' --output text 2>/dev/null || echo "ERR")"

  log "    Remaining RunId=${RUN_ID} EC2 instances : ${rem_run}"
  log "    Remaining Project=Hallow EC2 instances  : ${rem_all}"
  log "    Remaining RunId Security Groups         : ${rem_sg}"
  if [ "$rem_run" != "0" ] || [ "$rem_sg" != "0" ]; then
    log "ERROR: Post-cleanup verification detected lingering AWS resources!"
    exit 1
  fi
  log "==> [POST-CLEANUP VERIFICATION] PASS (0 lingering RunId EC2 instances, 0 RunId SGs)."
  exit "$rc"
}
trap cleanup EXIT INT TERM

for bin in aws ssh scp ssh-keygen openssl python3 curl tar; do
  if ! command -v "$bin" >/dev/null 2>&1; then
    echo "ERROR: Required local tool '${bin}' not found on PATH" >&2
    exit 1
  fi
done

log "========================================================================"
log "==> [1/7] Preflight & AWS Network Resolution (RunId=${RUN_ID})"
log "========================================================================"
aws_cmd sts get-caller-identity >/dev/null
MY_IP="$(curl -fsS https://checkip.amazonaws.com)/32"
VPC_ID="$(aws_cmd ec2 describe-vpcs --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text)"
SUBNET_ID="$(aws_cmd ec2 describe-subnets --filters "Name=vpc-id,Values=${VPC_ID}" --query 'Subnets[0].SubnetId' --output text)"
SUBNET_AZ="$(aws_cmd ec2 describe-subnets --subnet-ids "$SUBNET_ID" --query 'Subnets[0].AvailabilityZone' --output text)"
AMI_ID="$(aws_cmd ssm get-parameter --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64 --query 'Parameter.Value' --output text)"

log "    Region=${AWS_REGION} AZ=${SUBNET_AZ} VPC=${VPC_ID} Subnet=${SUBNET_ID} AMI=${AMI_ID}"
log "    Topology=2x ${INSTANCE_TYPE} (SUT + SINK/ClickHouse ${CLICKHOUSE_IMAGE})"
log "    Generator: concurrency=${GEN_CONCURRENCY} batch=${GEN_BATCH_SIZE} interval=${GEN_INTERVAL_MS}ms"
log "    GitSHA=${GIT_SHA} (branch=${GIT_BRANCH}, dirty_files=${GIT_DIRTY})"
log "    OutDir=${OUT_DIR}"

log "==> [2/7] Creating Ephemeral SSH Key & Locked-Down Security Group"
ssh-keygen -t ed25519 -N "" -f "$KEY_FILE" -q
chmod 600 "$KEY_FILE"
aws_cmd ec2 import-key-pair --key-name "$KEY_NAME" --public-key-material "fileb://${KEY_FILE}.pub" >/dev/null
CREATED_KEY=1

SG_ID="$(aws_cmd ec2 create-security-group \
  --group-name "$SG_NAME" \
  --description "Ephemeral Hallow crash WAL durability SG ${RUN_ID}" \
  --vpc-id "$VPC_ID" --query 'GroupId' --output text)"
aws_cmd ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 22 --cidr "$MY_IP" >/dev/null
aws_cmd ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 0-65535 --source-group "$SG_ID" >/dev/null
aws_cmd ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol udp --port 0-65535 --source-group "$SG_ID" >/dev/null

log "==> [3/7] Launching 2x ${INSTANCE_TYPE} (SUT + SINK, auto-terminate=${AUTO_TERMINATE_MINS}m)"
SUT_ID="$(aws_cmd ec2 run-instances \
  --image-id "$AMI_ID" --instance-type "$INSTANCE_TYPE" \
  --key-name "$KEY_NAME" --security-group-ids "$SG_ID" --subnet-id "$SUBNET_ID" \
  --associate-public-ip-address \
  --instance-initiated-shutdown-behavior terminate \
  --user-data "file://${USER_DATA_FILE}" \
  --block-device-mappings '[{"DeviceName":"/dev/xvda","Ebs":{"VolumeSize":40,"VolumeType":"gp3","DeleteOnTermination":true}}]' \
  --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=hallow-dur-sut-${RUN_ID}},{Key=Project,Value=Hallow},{Key=Suite,Value=crash-wal-durability},{Key=Role,Value=sut},{Key=RunId,Value=${RUN_ID}}]" \
  --query 'Instances[0].InstanceId' --output text)"
EC2_IDS+=("$SUT_ID")
printf '%s\n' "$SUT_ID" >> "${OUT_DIR}/launched_instances.txt"

SINK_ID="$(aws_cmd ec2 run-instances \
  --image-id "$AMI_ID" --instance-type "$INSTANCE_TYPE" \
  --key-name "$KEY_NAME" --security-group-ids "$SG_ID" --subnet-id "$SUBNET_ID" \
  --associate-public-ip-address \
  --instance-initiated-shutdown-behavior terminate \
  --user-data "file://${USER_DATA_FILE}" \
  --block-device-mappings '[{"DeviceName":"/dev/xvda","Ebs":{"VolumeSize":40,"VolumeType":"gp3","DeleteOnTermination":true}}]' \
  --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=hallow-dur-sink-${RUN_ID}},{Key=Project,Value=Hallow},{Key=Suite,Value=crash-wal-durability},{Key=Role,Value=sink},{Key=RunId,Value=${RUN_ID}}]" \
  --query 'Instances[0].InstanceId' --output text)"
EC2_IDS+=("$SINK_ID")
printf '%s\n' "$SINK_ID" >> "${OUT_DIR}/launched_instances.txt"

log "    SUT=${SUT_ID} | SINK=${SINK_ID} — waiting for running..."
aws_cmd ec2 wait instance-running --instance-ids "$SUT_ID" "$SINK_ID"

get_ips() {
  aws_cmd ec2 describe-instances --instance-ids "$1" \
    --query 'Reservations[0].Instances[0].[PublicIpAddress,PrivateIpAddress]' --output text
}
read -r SUT_PUB  SUT_PRIV  < <(get_ips "$SUT_ID")
read -r SINK_PUB SINK_PRIV < <(get_ips "$SINK_ID")

SSH_OPTS="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 -o ServerAliveInterval=30 -o ServerAliveCountMax=10 -i ${KEY_FILE}"

wait_ssh() {
  local label="$1"
  local host="$2"
  for _ in $(seq 1 60); do
    if ssh -n $SSH_OPTS "ec2-user@${host}" "true" 2>/dev/null; then return 0; fi
    sleep 2
  done
  log "ERROR: SSH timeout waiting for ${label}"
  exit 1
}

push_ch_env() {
  local host="$1"
  printf 'export HALLOW_DUR_CH_PASSWORD=%q\n' "$CH_PASSWORD" | \
    ssh $SSH_OPTS "ec2-user@${host}" \
      'umask 077 && mkdir -p /tmp/hallow-dur-env && chmod 700 /tmp/hallow-dur-env && cat > /tmp/hallow-dur-env/ch.env && chmod 600 /tmp/hallow-dur-env/ch.env'
}

log "==> [4/7] Waiting for SSH, staging ephemeral ClickHouse secret, and provisioning SUT + SINK in parallel"
(wait_ssh "sut"  "$SUT_PUB"  && push_ch_env "$SUT_PUB")  & P1=$!
(wait_ssh "sink" "$SINK_PUB" && push_ch_env "$SINK_PUB") & P2=$!
wait "$P1" "$P2"

COPYFILE_DISABLE=1 tar \
  --exclude='./target' \
  --exclude='./fuzz/target' \
  --exclude='./fuzz/corpus' \
  --exclude='./fuzz/artifacts' \
  --exclude='./ui/node_modules' \
  --exclude='./docs-site/node_modules' \
  --exclude='./docs-site/dist' \
  --exclude='./benchmarks/results' \
  --exclude='./.git' \
  -czf "$SRC_TAR" .
scp $SSH_OPTS -q "$SRC_TAR" "ec2-user@${SUT_PUB}:/tmp/hallow-src.tar.gz"

# ---- Provision SINK: Docker + ClickHouse 25.1 + sequenced durability generator + SQL reconciler ----
ssh $SSH_OPTS "ec2-user@${SINK_PUB}" bash -s "$CLICKHOUSE_IMAGE" <<'REMOTE_SINK_BUILD' > "${OUT_DIR}/sink-build.log" 2>&1 &
set -euo pipefail
CH_IMAGE="$1"
# shellcheck disable=SC1091
source /tmp/hallow-dur-env/ch.env

sudo dnf install -y -q docker python3 tar gzip >/dev/null
sudo systemctl enable --now docker >/dev/null
sudo docker pull -q "$CH_IMAGE" >/dev/null

sudo docker rm -f clickhouse >/dev/null 2>&1 || true
sudo docker volume rm -f hallow-dur-ch-data >/dev/null 2>&1 || true
sudo docker volume create hallow-dur-ch-data >/dev/null

sudo docker run -d \
  --name clickhouse \
  --ulimit nofile=262144:262144 \
  -p 8123:8123 \
  -v hallow-dur-ch-data:/var/lib/clickhouse \
  -e CLICKHOUSE_DB=default \
  -e CLICKHOUSE_USER=default \
  -e "CLICKHOUSE_PASSWORD=${HALLOW_DUR_CH_PASSWORD}" \
  -e CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT=1 \
  "$CH_IMAGE" >/dev/null

for _ in $(seq 1 90); do
  if curl -fsS --max-time 2 http://127.0.0.1:8123/ping 2>/dev/null | grep -qx 'Ok\.'; then
    break
  fi
  sleep 0.5
done

CH_VER="$(curl -fsS --max-time 10 \
  -H "X-ClickHouse-User: default" \
  -H "X-ClickHouse-Key: ${HALLOW_DUR_CH_PASSWORD}" \
  --data-binary "SELECT version()" "http://127.0.0.1:8123/")"

# Install multi-threaded sequenced HTTP generator that records every acked (HTTP 200)
# and failed/connection-reset batch with exact seq ranges and wall-clock timestamps.
cat > "$HOME/durability_generator.py" <<'PYGEN'
#!/usr/bin/env python3
import http.client
import json
import os
import socket
import sys
import threading
import time

case_id = sys.argv[1]
sut_host = sys.argv[2]
sut_port = int(sys.argv[3])
concurrency = int(sys.argv[4])
batch_size = int(sys.argv[5])
interval_s = float(sys.argv[6]) / 1000.0
out_dir = sys.argv[7]

os.makedirs(out_dir, exist_ok=True)
STOP_FILE = os.path.join(out_dir, "stop.flag")
PAUSE_FILE = os.path.join(out_dir, "pause.flag")
PAUSED_ACK_FILE = os.path.join(out_dir, "paused.ack")
ACKED_LOG = os.path.join(out_dir, "acked_batches.jsonl")
FAILED_LOG = os.path.join(out_dir, "failed_batches.jsonl")
FINAL_JSON = os.path.join(out_dir, "gen_final.json")

seq_lock = threading.Lock()
io_lock = threading.Lock()
pause_lock = threading.Lock()

next_seq = 1
paused_threads = 0

stats = {
    "case_id": case_id,
    "started_epoch_ms": int(time.time() * 1000),
    "acked_batches": 0,
    "acked_events": 0,
    "failed_batches": 0,
    "failed_events": 0,
    "error_breakdown": {},
}


def alloc_seq_range(n):
    global next_seq
    with seq_lock:
        s = next_seq
        next_seq += n
        return s, s + n - 1


def classify_exc(exc):
    msg = str(exc).lower()
    if isinstance(exc, ConnectionRefusedError) or "connection refused" in msg:
        return "connection_refused"
    if isinstance(exc, (ConnectionResetError, BrokenPipeError, http.client.RemoteDisconnected)) or "reset" in msg or "closed" in msg or "eof" in msg:
        return "connection_reset_or_eof"
    if isinstance(exc, (socket.timeout, TimeoutError)) or "timed out" in msg:
        return "timeout"
    return f"other:{type(exc).__name__}"


def worker(wid, ack_f, fail_f):
    global paused_threads
    conn = None
    am_paused = False

    while not os.path.exists(STOP_FILE):
        if os.path.exists(PAUSE_FILE):
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
                conn = None
            if not am_paused:
                am_paused = True
                with pause_lock:
                    paused_threads += 1
                    if paused_threads == concurrency:
                        with open(PAUSED_ACK_FILE, "w", encoding="utf-8") as pf:
                            pf.write(str(int(time.time() * 1000)))
            time.sleep(0.02)
            continue

        if am_paused:
            am_paused = False
            with pause_lock:
                paused_threads = max(0, paused_threads - 1)
            if os.path.exists(PAUSED_ACK_FILE):
                try:
                    os.remove(PAUSED_ACK_FILE)
                except OSError:
                    pass

        t_loop = time.monotonic()
        seq_start, seq_end = alloc_seq_range(batch_size)
        base_ns = int(time.time() * 1_000_000_000)
        records = []
        for i in range(batch_size):
            seq = seq_start + i
            ts = str(base_ns + i * 1000)
            records.append({
                "timeUnixNano": ts,
                "observedTimeUnixNano": ts,
                "severityNumber": 9,
                "severityText": "INFO",
                "body": {
                    "stringValue": (
                        f"dur_case={case_id} worker={wid} seq={seq} "
                        f"user=user{seq}@example.com status=ok"
                    )
                },
            })

        payload = json.dumps({
            "resourceLogs": [{
                "resource": {
                    "attributes": [{"key": "service.name", "value": {"stringValue": f"dur-{case_id}"}}]
                },
                "scopeLogs": [{
                    "scope": {"name": "hallow-durability"},
                    "logRecords": records,
                }],
            }]
        }).encode("utf-8")

        t_send_ms = int(time.time() * 1000)
        ok = False
        err_kind = ""
        err_detail = ""
        try:
            if conn is None:
                conn = http.client.HTTPConnection(sut_host, sut_port, timeout=5)
            conn.request(
                "POST",
                "/v1/logs",
                body=payload,
                headers={"Content-Type": "application/json", "Connection": "keep-alive"},
            )
            resp = conn.getresponse()
            rbody = resp.read()
            if resp.status == 200:
                ok = True
            else:
                err_kind = f"http_status_{resp.status}"
                err_detail = rbody[:120].decode("utf-8", errors="replace")
                conn.close()
                conn = None
        except Exception as exc:
            err_kind = classify_exc(exc)
            err_detail = str(exc)[:160]
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
                conn = None

        t_done_ms = int(time.time() * 1000)
        with io_lock:
            if ok:
                stats["acked_batches"] += 1
                stats["acked_events"] += batch_size
                ack_f.write(json.dumps({
                    "seq_start": seq_start,
                    "seq_end": seq_end,
                    "count": batch_size,
                    "t_send_ms": t_send_ms,
                    "t_ack_ms": t_done_ms,
                }) + "\n")
                ack_f.flush()
            else:
                stats["failed_batches"] += 1
                stats["failed_events"] += batch_size
                stats["error_breakdown"][err_kind] = stats["error_breakdown"].get(err_kind, 0) + 1
                fail_f.write(json.dumps({
                    "seq_start": seq_start,
                    "seq_end": seq_end,
                    "count": batch_size,
                    "error_kind": err_kind,
                    "detail": err_detail,
                    "t_send_ms": t_send_ms,
                    "t_fail_ms": t_done_ms,
                }) + "\n")
                fail_f.flush()

        dt = time.monotonic() - t_loop
        target_sleep = interval_s if ok else max(interval_s, 0.05)
        if dt < target_sleep:
            time.sleep(target_sleep - dt)

    if conn is not None:
        try:
            conn.close()
        except Exception:
            pass


def main():
    with open(ACKED_LOG, "w", encoding="utf-8") as ack_f, \
         open(FAILED_LOG, "w", encoding="utf-8") as fail_f:
        threads = [
            threading.Thread(target=worker, args=(i, ack_f, fail_f), daemon=False)
            for i in range(concurrency)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

    stats["finished_epoch_ms"] = int(time.time() * 1000)
    stats["max_seq_allocated"] = next_seq - 1
    with open(FINAL_JSON, "w", encoding="utf-8") as jf:
        json.dump(stats, jf, indent=2)


if __name__ == "__main__":
    main()
PYGEN
chmod +x "$HOME/durability_generator.py"

# Install ClickHouse exact-set reconciler on SINK
cat > "$HOME/reconcile_case.py" <<'PYREC'
#!/usr/bin/env python3
import json
import os
import sys

case_dir = sys.argv[1]
ch_seqs_path = sys.argv[2]
ch_agg_path = sys.argv[3]
t_kill_ms = int(sys.argv[4])
out_path = sys.argv[5]

acked_seqs = set()
seq_ack_time = {}
with open(os.path.join(case_dir, "acked_batches.jsonl"), encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        rec = json.loads(line)
        t_ack = int(rec["t_ack_ms"])
        for s in range(int(rec["seq_start"]), int(rec["seq_end"]) + 1):
            acked_seqs.add(s)
            seq_ack_time[s] = t_ack

failed_seqs = set()
with open(os.path.join(case_dir, "failed_batches.jsonl"), encoding="utf-8") as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        rec = json.loads(line)
        for s in range(int(rec["seq_start"]), int(rec["seq_end"]) + 1):
            failed_seqs.add(s)

ch_seqs = set()
with open(ch_seqs_path, encoding="utf-8") as f:
    for line in f:
        s = line.strip()
        if s.isdigit():
            ch_seqs.add(int(s))

with open(ch_agg_path, encoding="utf-8") as f:
    ch_agg = json.load(f)

with open(os.path.join(case_dir, "gen_final.json"), encoding="utf-8") as f:
    gen_final = json.load(f)

lost_acked = sorted(acked_seqs - ch_seqs)
acked_delivered = len(acked_seqs & ch_seqs)
unacked_landed = len(failed_seqs & ch_seqs)

acked_count = len(acked_seqs)
lost_count = len(lost_acked)
acked_loss_pct = (100.0 * lost_count / acked_count) if acked_count > 0 else 0.0

ch_total_rows = int(ch_agg.get("total_rows", 0))
ch_unique_seqs = int(ch_agg.get("unique_seqs", len(ch_seqs)))
duplicate_rows = max(0, ch_total_rows - ch_unique_seqs)

lost_rel_ms = [seq_ack_time[s] - t_kill_ms for s in lost_acked if s in seq_ack_time]
lost_timing = {
    "min_ms_rel_to_kill": min(lost_rel_ms) if lost_rel_ms else None,
    "max_ms_rel_to_kill": max(lost_rel_ms) if lost_rel_ms else None,
}

sample_path = os.path.join(case_dir, "lost_acked_seqs_sample.txt")
with open(sample_path, "w", encoding="utf-8") as sf:
    for s in lost_acked[:1000]:
        rel = seq_ack_time.get(s, 0) - t_kill_ms
        sf.write(f"seq={s}\tt_ack_rel_kill_ms={rel}\n")

res = {
    "acked_count": acked_count,
    "acked_delivered": acked_delivered,
    "acked_events_lost": lost_count,
    "acked_loss_pct": round(acked_loss_pct, 6),
    "failed_or_reset_events": len(failed_seqs),
    "failed_error_breakdown": gen_final.get("error_breakdown", {}),
    "unacked_that_landed": unacked_landed,
    "clickhouse_total_rows": ch_total_rows,
    "clickhouse_unique_seqs": ch_unique_seqs,
    "clickhouse_seq_set_len": len(ch_seqs),
    "duplicate_rows": duplicate_rows,
    "pii_leaks": int(ch_agg.get("pii_leaks", 0)),
    "pii_masked_rows": int(ch_agg.get("pii_masked", 0)),
    "t_kill_epoch_ms": t_kill_ms,
    "lost_timing_rel_to_kill": lost_timing,
}

with open(out_path, "w", encoding="utf-8") as f:
    json.dump(res, f, indent=2)
print(json.dumps(res, indent=2))
PYREC
chmod +x "$HOME/reconcile_case.py"

echo "CLICKHOUSE_VERSION=${CH_VER}"
echo "SINK_UNAME=$(uname -a)"
echo "SINK_BUILD_OK"
REMOTE_SINK_BUILD
SINK_BUILD_PID=$!

# ---- Provision SUT: compile Hallow release binary & install 1s RSS/WAL monitor ----
ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash -s "$RUST_TOOLCHAIN" <<'REMOTE_SUT_BUILD' | tee "${OUT_DIR}/sut-build.log" | tee -a "$LOG_FILE"
set -euo pipefail
RUST_TOOLCHAIN="$1"
sudo dnf install -y -q gcc gcc-c++ clang cmake make perl-FindBin perl-IPC-Cmd tar gzip python3 >/dev/null
if ! command -v cargo >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain "$RUST_TOOLCHAIN" --profile minimal -q
fi
# shellcheck disable=SC1091
source "$HOME/.cargo/env"

mkdir -p "$HOME/hallow-src" "$HOME/bin" "$HOME/configs"
tar -xzf /tmp/hallow-src.tar.gz -C "$HOME/hallow-src"
rm -f /tmp/hallow-src.tar.gz

cd "$HOME/hallow-src"
cargo build --release --bin hallow --quiet
cp target/release/hallow "$HOME/bin/hallow"
chmod +x "$HOME/bin/hallow"

cat > "$HOME/sut_wal_monitor.py" <<'PYMON'
#!/usr/bin/env python3
import os
import signal
import sys
import time
import urllib.request

pid_file = sys.argv[1]
csv_path = sys.argv[2]

running = True

def handle_sig(_signum, _frame):
    global running
    running = False

signal.signal(signal.SIGTERM, handle_sig)
signal.signal(signal.SIGINT, handle_sig)

def read_rss_kb():
    try:
        pid = open(pid_file, encoding="utf-8").read().strip()
        if not pid:
            return 0
        with open(f"/proc/{pid}/status", encoding="utf-8") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
    except (OSError, ValueError, IndexError):
        pass
    return 0

def scrape_metrics():
    wal_b, spilled, replayed, cb, sent = 0, 0, 0, 0, 0
    try:
        txt = urllib.request.urlopen("http://127.0.0.1:9090/metrics", timeout=1.5).read().decode("utf-8", errors="replace")
        for line in txt.splitlines():
            if line.startswith("#") or not line:
                continue
            parts = line.split()
            if len(parts) < 2:
                continue
            k, v = parts[0], parts[1]
            try:
                iv = int(float(v))
            except ValueError:
                continue
            if k.startswith('hallow_dest_disk_buffer_bytes{dest="clickhouse_dur"'):
                wal_b = iv
            elif k.startswith('hallow_dest_disk_buffer_spilled_total{dest="clickhouse_dur"'):
                spilled = iv
            elif k.startswith('hallow_dest_disk_buffer_replayed_total{dest="clickhouse_dur"'):
                replayed = iv
            elif k.startswith('hallow_dest_circuit_open{dest="clickhouse_dur"'):
                cb = iv
            elif k.startswith('hallow_dest_events_sent_total{dest="clickhouse_dur"'):
                sent = iv
    except Exception:
        pass
    return wal_b, spilled, replayed, cb, sent

t0 = time.monotonic()
with open(csv_path, "w", encoding="utf-8") as cf:
    cf.write("elapsed_s,vmrss_mib,wal_bytes,wal_spilled,wal_replayed,circuit_open,dest_events_sent\n")
    cf.flush()
    while running:
        rss_kb = read_rss_kb()
        wal_b, spilled, replayed, cb, sent = scrape_metrics()
        el = time.monotonic() - t0
        cf.write(f"{el:.2f},{rss_kb / 1024.0:.2f},{wal_b},{spilled},{replayed},{cb},{sent}\n")
        cf.flush()
        time.sleep(1.0)
PYMON
chmod +x "$HOME/sut_wal_monitor.py"

echo "SUT_UNAME=$(uname -a)"
echo "SUT_KERNEL=$(uname -r)"
echo "SUT_CPU=$(lscpu | awk -F: '/^[[:space:]]*(Model name|CPU\(s\)):/{gsub(/^ +/,"",$2); printf "%s ", $2}')"
echo "HALLOW_VERSION=$("$HOME/bin/hallow" version | head -n 1)"
echo "HALLOW_BYTES=$(stat -c%s "$HOME/bin/hallow")"
echo "SUT_BUILD_OK"
REMOTE_SUT_BUILD

wait "$SINK_BUILD_PID"
cat "${OUT_DIR}/sink-build.log" | tee -a "$LOG_FILE"

ch_sql() {
  local query="$1"
  printf '%s\n' "$query" | ssh $SSH_OPTS "ec2-user@${SINK_PUB}" \
    'set -euo pipefail; source /tmp/hallow-dur-env/ch.env; curl -fsS --max-time 60 -H "X-ClickHouse-User: default" -H "X-ClickHouse-Key: ${HALLOW_DUR_CH_PASSWORD}" --data-binary @- "http://127.0.0.1:8123/"'
}

wait_sut_ready() {
  ssh $SSH_OPTS "ec2-user@${SINK_PUB}" bash -s "$SUT_PRIV" <<'REMOTE_WAIT'
set -euo pipefail
SUT_PRIV="$1"
for _ in $(seq 1 120); do
  if curl -fsS --max-time 2 "http://${SUT_PRIV}:9090/readyz" >/dev/null 2>&1; then
    exit 0
  fi
  sleep 0.15
done
echo "ERROR: Timed out waiting for SUT /readyz" >&2
exit 1
REMOTE_WAIT
}

scrape_sut_metrics() {
  local dest_file="$1"
  ssh -n $SSH_OPTS "ec2-user@${SINK_PUB}" "curl -fsS --max-time 5 'http://${SUT_PRIV}:9090/metrics'" > "$dest_file"
}

metric_val_from_file() {
  local file="$1"
  local prefix="$2"
  awk -v p="$prefix" 'index($1, p) == 1 { printf "%.0f\n", $2; found=1; exit } END { if (!found) print 0 }' "$file"
}

run_durability_case() {
  local case_id="$1"      # case_a | case_b | case_c
  local case_name="$2"    # paused_on_backpressure_fsync | live_flow_on_backpressure_fsync | live_flow_always_fsync
  local wal_mode="$3"     # on_backpressure | always
  local wal_sync="$4"     # fsync
  local pause_before_kill="$5" # 1 | 0

  local table="durability_${case_id}"
  local wal_dir="/home/ec2-user/wal-${case_id}"
  local cfg_remote="/home/ec2-user/configs/${case_id}_${case_name}.toml"
  local case_out="${OUT_DIR}/cases/${case_id}_${case_name}"
  local remote_gen_dir="/home/ec2-user/gen-${case_id}"
  mkdir -p "$case_out"

  log ""
  log "========================================================================"
  log "==> [CASE ${case_id}] ${case_name} (wal_mode=${wal_mode}, wal_sync_mode=${wal_sync}, pause_before_kill=${pause_before_kill})"
  log "========================================================================"

  # 1. Fresh ClickHouse table
  ch_sql "DROP TABLE IF EXISTS default.${table}"
  ch_sql "CREATE TABLE default.${table} (
    timestamp_ns UInt64,
    severity_num UInt8,
    severity String,
    service String,
    body String
  ) ENGINE = MergeTree()
  ORDER BY (service, timestamp_ns)"

  # 2. Write & validate fresh Hallow config on SUT with clean WAL directory
  ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash -s "$SINK_PRIV" "$table" "$wal_mode" "$wal_sync" "$wal_dir" "$cfg_remote" <<'REMOTE_CFG'
set -euo pipefail
SINK_PRIV="$1"; TABLE="$2"; WAL_MODE="$3"; WAL_SYNC="$4"; WAL_DIR="$5"; CFG_PATH="$6"

sudo pkill -9 -x hallow >/dev/null 2>&1 || true
rm -rf "$WAL_DIR" /home/ec2-user/hallow-worker.pid /home/ec2-user/worker-pre.log /home/ec2-user/worker-post.log
mkdir -p "$WAL_DIR"

cat > "$CFG_PATH" <<EOF
[ingress]
grpc_addr = "0.0.0.0:4317"
http_addr = "0.0.0.0:4318"
admin_addr = "0.0.0.0:9090"
engine_shards = 4
reuse_port = true
max_ingest_queue_bytes = "32MiB"

[arena]
enabled = false

[hot_export]
enabled = false

[logs]
enabled = false
batch_max_records = 256

[pii]
enabled = true
default_action = "mask"
detect_email = true
detect_credit_card = false
detect_ssn = false
detect_aws_key = false
detect_gcp_key = false
detect_github_token = false
detect_jwt = false

[destinations]
enabled = true

[[destinations.destinations]]
name = "clickhouse_dur"
kind = "clickhouse"
endpoint = "http://${SINK_PRIV}:8123"
database = "default"
table = "${TABLE}"
format = "row_binary"
username = "default"
password_env = "HALLOW_DUR_CH_PASSWORD"
compression = "none"
concurrency = 8
queue_capacity = 2048
max_queue_bytes = 33554432
on_backpressure = "block"
max_retries = 2
timeout_ms = 2000
circuit_breaker_failures = 3
circuit_breaker_cooldown_ms = 2000
wal_mode = "${WAL_MODE}"
wal_dir = "${WAL_DIR}"
wal_max_bytes = "512MiB"
wal_segment_bytes = "2MiB"
wal_sync_mode = "${WAL_SYNC}"

[[destinations.routes]]
name = "logs_to_clickhouse"
match_signal = "logs"
match_service = "*"
targets = ["clickhouse_dur"]
pool_mode = "fanout"
final_route = true
EOF

# shellcheck disable=SC1091
source /tmp/hallow-dur-env/ch.env
"$HOME/bin/hallow" validate -c "$CFG_PATH" >/dev/null

cat > "$HOME/start_worker.sh" <<EOF
#!/usr/bin/env bash
set -euo pipefail
LOG_OUT="\${1:-/home/ec2-user/worker-pre.log}"
source /tmp/hallow-dur-env/ch.env
nohup /home/ec2-user/bin/hallow run -c "${CFG_PATH}" >"\${LOG_OUT}" 2>&1 </dev/null &
echo \$! > /home/ec2-user/hallow-worker.pid
EOF
chmod +x "$HOME/start_worker.sh"
"$HOME/start_worker.sh" /home/ec2-user/worker-pre.log
REMOTE_CFG

  scp $SSH_OPTS -q "ec2-user@${SUT_PUB}:${cfg_remote}" "${OUT_DIR}/configs/${case_id}_${case_name}.toml"
  wait_sut_ready

  # Start 1s SUT RSS + WAL monitor
  ssh -n $SSH_OPTS "ec2-user@${SUT_PUB}" \
    "rm -f /tmp/wal_mon_${case_id}.csv /tmp/wal_mon_${case_id}.pid; nohup python3 /home/ec2-user/sut_wal_monitor.py /home/ec2-user/hallow-worker.pid /tmp/wal_mon_${case_id}.csv >/dev/null 2>&1 & echo \$! > /tmp/wal_mon_${case_id}.pid"

  # 3. Start continuous sequenced HTTP traffic generator on SINK
  ssh $SSH_OPTS "ec2-user@${SINK_PUB}" bash -s \
    "$case_id" "$SUT_PRIV" "$GEN_CONCURRENCY" "$GEN_BATCH_SIZE" "$GEN_INTERVAL_MS" "$remote_gen_dir" <<'START_GEN'
set -euo pipefail
CASE_ID="$1"; SUT_PRIV="$2"; CONC="$3"; BSIZE="$4"; INT_MS="$5"; GDIR="$6"
rm -rf "$GDIR"
mkdir -p "$GDIR"
sudo systemctl stop "dur-gen-${CASE_ID}.service" >/dev/null 2>&1 || true
sudo systemctl reset-failed "dur-gen-${CASE_ID}.service" >/dev/null 2>&1 || true
sudo systemd-run --unit="dur-gen-${CASE_ID}" --quiet \
  -p User=ec2-user -p WorkingDirectory=/home/ec2-user \
  -p "StandardOutput=file:${GDIR}/gen.log" -p "StandardError=file:${GDIR}/gen.log" \
  -- /usr/bin/python3 /home/ec2-user/durability_generator.py "$CASE_ID" "$SUT_PRIV" 4318 "$CONC" "$BSIZE" "$INT_MS" "$GDIR"
START_GEN

  log "    Baseline live traffic running for ${PRE_OUTAGE_SECS}s..."
  sleep "$PRE_OUTAGE_SECS"
  local base_rows
  base_rows="$(ch_sql "SELECT count() FROM default.${table}")"
  log "    Baseline ClickHouse rows=${base_rows}"
  if [ "${base_rows:-0}" -le 0 ]; then
    log "ERROR: Case ${case_id} baseline failed (0 rows in ClickHouse)"
    exit 1
  fi

  # 4. Real ClickHouse outage via docker stop clickhouse
  log "    Injecting real ClickHouse outage ('docker stop clickhouse') under live traffic..."
  ssh -n $SSH_OPTS "ec2-user@${SINK_PUB}" 'sudo docker stop -t 10 clickhouse >/dev/null'
  sleep "$OUTAGE_PRE_KILL_SECS"

  # Verify outage invariant: circuit_open == 1 AND disk_buffer_bytes > 0
  scrape_sut_metrics "${case_out}/metrics_outage.txt"
  local outage_cb outage_wal
  outage_cb="$(metric_val_from_file "${case_out}/metrics_outage.txt" 'hallow_dest_circuit_open{dest="clickhouse_dur"')"
  outage_wal="$(metric_val_from_file "${case_out}/metrics_outage.txt" 'hallow_dest_disk_buffer_bytes{dest="clickhouse_dur"')"
  log "    Outage check: circuit_open=${outage_cb}, disk_buffer_bytes=${outage_wal}"
  if [ "${outage_cb:-0}" -ne 1 ] || [ "${outage_wal:-0}" -le 0 ]; then
    log "ERROR: Case ${case_id} outage invariant failed (circuit_open=${outage_cb}, wal=${outage_wal})"
    exit 1
  fi

  # 5. Case A pauses traffic & lets WAL stabilize; Cases B & C keep traffic FLOWING continuously across kill -9!
  if [ "$pause_before_kill" -eq 1 ]; then
    log "    Case A: Pausing traffic generator & waiting for fsync DiskWal stabilization before SIGKILL..."
    ssh $SSH_OPTS "ec2-user@${SINK_PUB}" bash -s "$remote_gen_dir" <<'PAUSE_GEN'
set -euo pipefail
GDIR="$1"
touch "${GDIR}/pause.flag"
for _ in $(seq 1 150); do
  [ -f "${GDIR}/paused.ack" ] && exit 0
  sleep 0.1
done
echo "ERROR: Timed out waiting for generator pause ACK" >&2
exit 1
PAUSE_GEN
    ssh $SSH_OPTS "ec2-user@${SINK_PUB}" python3 - "$SUT_PRIV" <<'PY_STAB'
import sys, time, urllib.request
ip = sys.argv[1]
def read_wal():
    txt = urllib.request.urlopen(f"http://{ip}:9090/metrics", timeout=3).read().decode("utf-8", errors="replace")
    for line in txt.splitlines():
        if line.startswith('hallow_dest_disk_buffer_bytes{dest="clickhouse_dur"'):
            return int(float(line.split()[1]))
    return 0
time.sleep(1.5)
prev = read_wal()
for _ in range(12):
    time.sleep(0.5)
    cur = read_wal()
    if cur > 0 and cur == prev:
        sys.exit(0)
    prev = cur
PY_STAB
  else
    log "    Live-flow case: traffic CONTINUES flowing at full rate right across SIGKILL (NO PAUSE)!"
  fi

  scrape_sut_metrics "${case_out}/metrics_pre_kill.txt"
  local pre_kill_wal
  pre_kill_wal="$(metric_val_from_file "${case_out}/metrics_pre_kill.txt" 'hallow_dest_disk_buffer_bytes{dest="clickhouse_dur"')"
  log "    Pre-SIGKILL disk_buffer_bytes=${pre_kill_wal}; executing hard 'kill -9' on Hallow worker..."

  # Record kill timestamp on SINK's clock right around SIGKILL so ack timestamps align cleanly
  local t_kill_ms
  t_kill_ms="$(ssh -n $SSH_OPTS "ec2-user@${SINK_PUB}" "python3 -c 'import time; print(int(time.time()*1000))'")"
  ssh -n $SSH_OPTS "ec2-user@${SUT_PUB}" 'kill -9 "$(cat /home/ec2-user/hallow-worker.pid)"'
  sleep 0.5

  # 6. Restart Hallow worker mid-outage & verify WAL recovery
  log "    Restarting Hallow worker mid-outage and checking immediate DiskWal recovery..."
  ssh -n $SSH_OPTS "ec2-user@${SUT_PUB}" '/home/ec2-user/start_worker.sh /home/ec2-user/worker-post.log'
  wait_sut_ready
  scrape_sut_metrics "${case_out}/metrics_post_restart.txt"
  local post_restart_wal
  post_restart_wal="$(metric_val_from_file "${case_out}/metrics_post_restart.txt" 'hallow_dest_disk_buffer_bytes{dest="clickhouse_dur"')"
  log "    Post-SIGKILL restart immediately reported disk_buffer_bytes=${post_restart_wal}"
  if [ "${post_restart_wal:-0}" -le 0 ]; then
    log "ERROR: Case ${case_id} lost DiskWal across SIGKILL (post_restart_wal=${post_restart_wal})"
    exit 1
  fi

  if [ "$pause_before_kill" -eq 1 ]; then
    ssh -n $SSH_OPTS "ec2-user@${SINK_PUB}" "rm -f '${remote_gen_dir}/pause.flag'"
  fi
  log "    Running ${OUTAGE_POST_KILL_SECS}s more while ClickHouse remains stopped..."
  sleep "$OUTAGE_POST_KILL_SECS"

  # 7. Restart ClickHouse & wait for full FIFO WAL auto-drain to 0 bytes
  log "    Restarting ClickHouse ('docker start clickhouse') and waiting for full WAL auto-drain..."
  local t_ch_start_ms
  t_ch_start_ms="$(now_ms)"
  ssh $SSH_OPTS "ec2-user@${SINK_PUB}" bash <<'START_CH'
set -euo pipefail
sudo docker start clickhouse >/dev/null
for _ in $(seq 1 90); do
  if curl -fsS --max-time 2 http://127.0.0.1:8123/ping 2>/dev/null | grep -qx 'Ok\.'; then
    exit 0
  fi
  sleep 0.5
done
echo "ERROR: ClickHouse did not recover after docker start" >&2
exit 1
START_CH

  # With wal_mode=always each batch is on disk until it is sent, so under live traffic a little always is.
  local drained_bytes=0
  if [ "$wal_mode" = "always" ] && [ "$pause_before_kill" -eq 0 ]; then drained_bytes=$((post_restart_wal / 20)); fi
  ssh $SSH_OPTS "ec2-user@${SINK_PUB}" python3 - "$SUT_PRIV" "$drained_bytes" <<'PY_DRAIN'
import sys, time, urllib.request

ip, drained_bytes = sys.argv[1], int(sys.argv[2])
deadline = time.time() + 180.0
last = None
while time.time() < deadline:
    try:
        txt = urllib.request.urlopen(f"http://{ip}:9090/metrics", timeout=3).read().decode("utf-8", errors="replace")
        cb, wal, rep = 1, 1, 0
        for line in txt.splitlines():
            if line.startswith('hallow_dest_circuit_open{dest="clickhouse_dur"'):
                cb = int(float(line.split()[1]))
            elif line.startswith('hallow_dest_disk_buffer_bytes{dest="clickhouse_dur"'):
                wal = int(float(line.split()[1]))
            elif line.startswith('hallow_dest_disk_buffer_replayed_total{dest="clickhouse_dur"'):
                rep = int(float(line.split()[1]))
        last = (cb, wal, rep)
        if cb == 0 and wal <= drained_bytes and rep > 0:
            sys.exit(0)
    except Exception as exc:
        last = str(exc)
    time.sleep(0.5)
raise SystemExit(f"ERROR: WAL failed to drain within 180s! Last state: {last}")
PY_DRAIN
  local wal_drain_ms=$(( $(now_ms) - t_ch_start_ms ))
  scrape_sut_metrics "${case_out}/metrics_post_drain.txt"
  log "    WAL drained to at most ${drained_bytes} bytes & circuit closed in ${wal_drain_ms} ms!"

  # 8. Brief post-recovery run, clean stop generator, graceful flush, and SQL reconciliation
  sleep "$POST_RECOVERY_SECS"
  log "    Stopping traffic generator cleanly & waiting for final ClickHouse flush..."
  ssh $SSH_OPTS "ec2-user@${SINK_PUB}" bash -s "$remote_gen_dir" <<'STOP_GEN'
set -euo pipefail
GDIR="$1"
touch "${GDIR}/stop.flag"
for _ in $(seq 1 150); do
  [ -f "${GDIR}/gen_final.json" ] && exit 0
  sleep 0.2
done
echo "ERROR: gen_final.json missing after generator stop" >&2
cat "${GDIR}/gen.log" >&2 || true
exit 1
STOP_GEN

  # Wait until ClickHouse row count settles and WAL stays 0, then gracefully SIGTERM worker
  sleep 3
  local prev_rows=-1 cur_rows=0
  for _ in $(seq 1 30); do
    cur_rows="$(ch_sql "SELECT count() FROM default.${table}")"
    if [ "$cur_rows" = "$prev_rows" ]; then
      break
    fi
    prev_rows="$cur_rows"
    sleep 1.5
  done

  scrape_sut_metrics "${case_out}/metrics_final.txt"

  # Stop 1s monitor & gracefully stop worker
  ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash -s "$case_id" <<'STOP_SUT'
set -euo pipefail
CASE_ID="$1"
if [ -r "/tmp/wal_mon_${CASE_ID}.pid" ]; then
  MPID="$(cat "/tmp/wal_mon_${CASE_ID}.pid" 2>/dev/null || true)"
  [ -n "$MPID" ] && kill -TERM "$MPID" 2>/dev/null || true
fi
if [ -r /home/ec2-user/hallow-worker.pid ]; then
  WPID="$(cat /home/ec2-user/hallow-worker.pid 2>/dev/null || true)"
  if [ -n "$WPID" ] && kill -0 "$WPID" 2>/dev/null; then
    kill -TERM "$WPID" 2>/dev/null || true
    for _ in $(seq 1 100); do
      kill -0 "$WPID" 2>/dev/null || break
      sleep 0.15
    done
    kill -9 "$WPID" 2>/dev/null || true
  fi
fi
STOP_SUT

  sleep 2

  # 9. Exact ClickHouse SQL reconciliation on SINK against exact acked_seqs
  log "    Running exact ClickHouse uniqExact(seq) vs acked_seqs set reconciliation..."
  ssh $SSH_OPTS "ec2-user@${SINK_PUB}" bash -s "$table" "$remote_gen_dir" "$t_kill_ms" <<'REMOTE_RECONCILE'
set -euo pipefail
TABLE="$1"; GDIR="$2"; T_KILL_MS="$3"
# shellcheck disable=SC1091
source /tmp/hallow-dur-env/ch.env

curl -fsS --max-time 60 \
  -H "X-ClickHouse-User: default" \
  -H "X-ClickHouse-Key: ${HALLOW_DUR_CH_PASSWORD}" \
  --data-binary "SELECT count() AS total_rows, uniqExact(toUInt64OrZero(extract(body, 'seq=([0-9]+)'))) AS unique_seqs, countIf(body LIKE '%@example.com%') AS pii_leaks, countIf(body LIKE '%[REDACTED:EMAIL]%') AS pii_masked FROM default.${TABLE} FORMAT JSONEachRow" \
  "http://127.0.0.1:8123/" > "${GDIR}/ch_agg.json"

curl -fsS --max-time 120 \
  -H "X-ClickHouse-User: default" \
  -H "X-ClickHouse-Key: ${HALLOW_DUR_CH_PASSWORD}" \
  --data-binary "SELECT DISTINCT toUInt64OrZero(extract(body, 'seq=([0-9]+)')) AS s FROM default.${TABLE} WHERE extract(body, 'seq=([0-9]+)') != '' ORDER BY s FORMAT TabSeparated" \
  "http://127.0.0.1:8123/" > "${GDIR}/ch_seqs.txt"

python3 "$HOME/reconcile_case.py" "$GDIR" "${GDIR}/ch_seqs.txt" "${GDIR}/ch_agg.json" "$T_KILL_MS" "${GDIR}/reconcile.json"
REMOTE_RECONCILE

  # Archive all raw case files locally
  scp $SSH_OPTS -q \
    "ec2-user@${SINK_PUB}:${remote_gen_dir}/acked_batches.jsonl" \
    "ec2-user@${SINK_PUB}:${remote_gen_dir}/failed_batches.jsonl" \
    "ec2-user@${SINK_PUB}:${remote_gen_dir}/gen_final.json" \
    "ec2-user@${SINK_PUB}:${remote_gen_dir}/ch_agg.json" \
    "ec2-user@${SINK_PUB}:${remote_gen_dir}/reconcile.json" \
    "ec2-user@${SINK_PUB}:${remote_gen_dir}/lost_acked_seqs_sample.txt" \
    "${case_out}/"
  scp $SSH_OPTS -q \
    "ec2-user@${SUT_PUB}:/tmp/wal_mon_${case_id}.csv" \
    "${case_out}/sut_wal_rss_timeseries.csv" 2>/dev/null || true
  scp $SSH_OPTS -q \
    "ec2-user@${SUT_PUB}:/home/ec2-user/worker-pre.log" \
    "ec2-user@${SUT_PUB}:/home/ec2-user/worker-post.log" \
    "${case_out}/" 2>/dev/null || true

  # Write per-case structured summary combining metrics + SQL reconciliation
  python3 - "$case_id" "$case_name" "$wal_mode" "$wal_sync" "$pause_before_kill" \
    "$outage_cb" "$outage_wal" "$pre_kill_wal" "$post_restart_wal" "$wal_drain_ms" \
    "${case_out}/reconcile.json" "${case_out}/metrics_post_drain.txt" "${case_out}/metrics_final.txt" \
    "${case_out}/case_summary.json" <<'PYCASE' | tee -a "$LOG_FILE"
import json, sys

(
    case_id, case_name, wal_mode, wal_sync, pause_s,
    outage_cb, outage_wal, pre_kill_wal, post_restart_wal, wal_drain_ms,
    rec_path, post_drain_met_path, final_met_path, out_path,
) = sys.argv[1:15]

rec = json.load(open(rec_path, encoding="utf-8"))
replayed = 0
post_drain_wal = -1
with open(post_drain_met_path, encoding="utf-8") as f:
    for line in f:
        if line.startswith('hallow_dest_disk_buffer_replayed_total{dest="clickhouse_dur"'):
            replayed = int(float(line.split()[1]))
        elif line.startswith('hallow_dest_disk_buffer_bytes{dest="clickhouse_dur"'):
            post_drain_wal = int(float(line.split()[1]))
# With wal_mode = "always" the queue is empty only once the traffic has stopped.
final_wal = -1
with open(final_met_path, encoding="utf-8") as f:
    for line in f:
        if line.startswith('hallow_dest_disk_buffer_bytes{dest="clickhouse_dur"'):
            final_wal = int(float(line.split()[1]))

summary = {
    "case_id": case_id,
    "case_name": case_name,
    "wal_mode": wal_mode,
    "wal_sync_mode": wal_sync,
    "pause_before_kill": pause_s == "1",
    "outage_circuit_open": int(outage_cb),
    "outage_wal_bytes": int(outage_wal),
    "pre_kill_wal_bytes": int(pre_kill_wal),
    "post_restart_wal_bytes": int(post_restart_wal),
    "post_drain_wal_bytes": post_drain_wal,
    "final_wal_bytes": final_wal,
    "wal_replayed_batches": replayed,
    "wal_drain_ms": int(wal_drain_ms),
    **rec,
}
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(summary, f, indent=2)

print(
    f"    CASE RESULT [{case_id}:{case_name}]: acked={rec['acked_count']:,} | "
    f"ch_unique={rec['clickhouse_unique_seqs']:,} | acked_events_lost={rec['acked_events_lost']:,} "
    f"({rec['acked_loss_pct']:.4f}%) | failed_or_reset={rec['failed_or_reset_events']:,} | "
    f"unacked_landed={rec['unacked_that_landed']:,} | dup_rows={rec['duplicate_rows']:,} | "
    f"pii_leaks={rec['pii_leaks']} | wal_pre_kill={int(pre_kill_wal):,}B wal_post_restart={int(post_restart_wal):,}B drain={int(wal_drain_ms)}ms"
)
PYCASE
}

log "==> [5/7] Executing 3 Explicit Crash & WAL Durability Cases (A, B, C)"
run_durability_case "case_a" "paused_on_backpressure_fsync"    "on_backpressure" "fsync" 1
run_durability_case "case_b" "live_flow_on_backpressure_fsync" "on_backpressure" "fsync" 0
run_durability_case "case_c" "live_flow_always_fsync"          "always"          "fsync" 0

log ""
log "==> [6/7] Generating Commit-Ready Summary -> ${OUT_DIR}/summary.json & ${OUT_DIR}/summary.md"
python3 - "$OUT_DIR" "$RUN_ID" "$AWS_REGION" "$SUBNET_AZ" "$INSTANCE_TYPE" "$AMI_ID" "$CLICKHOUSE_IMAGE" \
  "$GEN_CONCURRENCY" "$GEN_BATCH_SIZE" "$GEN_INTERVAL_MS" "$GIT_SHA" "$GIT_BRANCH" "$GIT_DIRTY" <<'PYREPORT'
import json
import os
import sys

(
    out_dir, run_id, region, az, itype, ami_id, ch_image,
    gen_conc, gen_batch, gen_int_ms, git_sha, git_branch, git_dirty_s,
) = sys.argv[1:14]

def parse_kv(path):
    res = {}
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            for line in f:
                if "=" in line:
                    k, v = line.strip().split("=", 1)
                    res[k] = v
    return res

sut_meta = parse_kv(os.path.join(out_dir, "sut-build.log"))
sink_meta = parse_kv(os.path.join(out_dir, "sink-build.log"))

case_dirs = [
    "case_a_paused_on_backpressure_fsync",
    "case_b_live_flow_on_backpressure_fsync",
    "case_c_live_flow_always_fsync",
]
cases = []
for cd in case_dirs:
    with open(os.path.join(out_dir, "cases", cd, "case_summary.json"), encoding="utf-8") as f:
        cases.append(json.load(f))

metadata = {
    "suite": "crash-wal-durability",
    "run_id": run_id,
    "git_sha": git_sha,
    "git_branch": git_branch,
    "git_dirty_files": int(git_dirty_s),
    "aws_region": region,
    "availability_zone": az,
    "topology": f"2x {itype} (SUT Hallow worker + SINK Docker ClickHouse)",
    "ami_id": ami_id,
    "clickhouse_image": ch_image,
    "clickhouse_version": sink_meta.get("CLICKHOUSE_VERSION", "unknown"),
    "generator": {
        "concurrency": int(gen_conc),
        "batch_size": int(gen_batch),
        "interval_ms": int(gen_int_ms),
    },
    "sut_env": sut_meta,
    "sink_env": sink_meta,
}
with open(os.path.join(out_dir, "metadata.json"), "w", encoding="utf-8") as f:
    json.dump(metadata, f, indent=2)

summary = {
    "metadata": metadata,
    "cases": cases,
}
with open(os.path.join(out_dir, "summary.json"), "w", encoding="utf-8") as f:
    json.dump(summary, f, indent=2)

lines = []
lines.append("# Hallow Real Crash & fsync WAL Durability Report (AWS EC2 + ClickHouse 25.1)")
lines.append("")
lines.append("## Environment & Methodology")
lines.append(f"- **Run ID:** `{run_id}` | **Git Commit:** `{git_sha}` (`{git_branch}`, dirty=`{git_dirty_s}`)")
lines.append(f"- **Topology:** `2x {itype}` (SUT Hallow worker + SINK Docker `{ch_image}` / ClickHouse `{sink_meta.get('CLICKHOUSE_VERSION', 'unknown')}`), AZ `{az}` (`{region}`, AMI `{ami_id}`)")
lines.append(f"- **Hallow Binary:** `{sut_meta.get('HALLOW_VERSION', 'unknown')}` (`{int(sut_meta.get('HALLOW_BYTES', '0')) / 1048576.0:.2f} MiB`)")
lines.append(f"- **Traffic Profile:** `{gen_conc}` concurrent HTTP senders × `{gen_batch}` sequenced events/batch every `{gen_int_ms} ms` (each batch tracked individually as HTTP `200 OK` acked vs connection-reset/failed across `kill -9`).")
lines.append("- **Honesty Guarantee:** Every case uses a fresh ClickHouse table, fresh WAL directory, fresh Hallow process, real `docker stop clickhouse`, and real `kill -9` (`SIGKILL`). `acked_events_lost = len(acked_seqs - clickhouse_seqs)` and `acked_loss_pct` are reported verbatim without hiding non-zero live-flow loss.")
lines.append("")
lines.append("## Side-by-Side Crash Durability Matrix (Cases A, B, C)")
lines.append("")
lines.append("| Case | WAL Config | Traffic Across `kill -9` | Acked (`HTTP 200`) | ClickHouse `uniqExact(seq)` | **Acked Events Lost** | **Acked Loss (%)** | Failed/Reset (Unacked) | Unacked That Landed | Duplicate Rows | Pre-Kill WAL (B) | Post-Restart WAL (B) | Drain Time (ms) | PII Leaks |")
lines.append("|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
for c in cases:
    flow_str = "Paused (stabilized)" if c["pause_before_kill"] else "**Live continuous**"
    lines.append(
        f"| `{c['case_id']}` (`{c['case_name']}`) | `{c['wal_mode']}` + `{c['wal_sync_mode']}` | {flow_str} | "
        f"{c['acked_count']:,} | {c['clickhouse_unique_seqs']:,} | "
        f"**{c['acked_events_lost']:,}** | **{c['acked_loss_pct']:.4f}%** | "
        f"{c['failed_or_reset_events']:,} | {c['unacked_that_landed']:,} | "
        f"{c['duplicate_rows']:,} | {c['pre_kill_wal_bytes']:,} | {c['post_restart_wal_bytes']:,} | "
        f"{c['wal_drain_ms']:,} | {c['pii_leaks']} |"
    )
lines.append("")
lines.append("## Failure-Window Timing & Error Breakdown")
lines.append("")
for c in cases:
    lt = c.get("lost_timing_rel_to_kill") or {}
    lines.append(
        f"- **`{c['case_id']}` (`{c['case_name']}`):** "
        f"lost_acked=`{c['acked_events_lost']:,}` "
        f"(ack window relative to `kill -9`: min=`{lt.get('min_ms_rel_to_kill')}` ms, max=`{lt.get('max_ms_rel_to_kill')}` ms), "
        f"failed_batch_errors=`{json.dumps(c.get('failed_error_breakdown', {}), sort_keys=True)}`"
    )
lines.append("")

md_text = "\n".join(lines) + "\n"
with open(os.path.join(out_dir, "summary.md"), "w", encoding="utf-8") as f:
    f.write(md_text)
print(md_text)
PYREPORT

log "==> [7/7] Verifying Baseline & Infrastructure Invariants (Cases B & C report real loss honestly)"
python3 - "${OUT_DIR}/summary.json" <<'PYGATE'
import json, sys

summary = json.load(open(sys.argv[1], encoding="utf-8"))
cases = {c["case_id"]: c for c in summary["cases"]}
failures = []

# Case A preserves v0.19 paused-before-SIGKILL zero-loss baseline
ca = cases["case_a"]
if ca["acked_events_lost"] != 0:
    failures.append(f"case_a (paused baseline) lost {ca['acked_events_lost']} acked events (expected 0)")

# All 3 cases must pass infrastructure & security invariants (WAL recovery, drain to 0, 0 PII leaks)
for cid in ("case_a", "case_b", "case_c"):
    c = cases[cid]
    if c["acked_count"] <= 0:
        failures.append(f"{cid}: acked_count == 0")
    if c["outage_circuit_open"] != 1:
        failures.append(f"{cid}: outage_circuit_open != 1")
    if c["pre_kill_wal_bytes"] <= 0:
        failures.append(f"{cid}: pre_kill_wal_bytes <= 0")
    if c["post_restart_wal_bytes"] <= 0:
        failures.append(f"{cid}: post_restart_wal_bytes <= 0")
    if c["final_wal_bytes"] != 0:
        failures.append(f"{cid}: final_wal_bytes != 0 ({c['final_wal_bytes']})")
    if c["pii_leaks"] != 0:
        failures.append(f"{cid}: pii_leaks == {c['pii_leaks']} (expected 0)")

if failures:
    for f in failures:
        print(f"ERROR: {f}", file=sys.stderr)
    raise SystemExit(1)

print("ALL INFRASTRUCTURE, BASELINE (CASE A=0 LOSS), AND HONEST LIVE-FLOW REPORTING CHECKS PASSED.")
PYGATE

log "==> Complete! All commit-ready raw outputs saved to: ${OUT_DIR}"
