#!/usr/bin/env bash
# Rigorous 3-Node AWS EC2 Mixed-Pipeline Delivered-Throughput Shootout (Task 1)
#
# Topology: 3x c7g.2xlarge (8 vCPU AWS Graviton3 ARM64, 16 GiB RAM, Amazon Linux 2023)
#           in an ephemeral Cluster Placement Group (fallback: same AZ/subnet):
#   - LOADGEN : hallow-benchgen (--mode direct-sink-check & --mode mixed-load) + 1s /proc/stat CPU monitor
#   - SUT     : fresh systemd-run process per case (MemoryMax=14G, MemorySwapMax=0, CPUAccounting=yes,
#               MemoryAccounting=yes) across 4 tool configs:
#                 1. hallow_json      (ClickHouse format="json_each_row" + Splunk HEC JSON; headline apples-to-apples)
#                 2. hallow_rowbinary (ClickHouse format="row_binary" + Splunk HEC JSON; reported separately)
#                 3. vector           (Vector v0.64.0 equally tuned, VRL email+CC mask on ALL emitted fields)
#                 4. cribl            (Cribl Stream v4.21.2 equally tuned, 6 workers, fixed mask on _raw/event/*)
#   - SINK    : dedicated 3rd node running hallow-benchgen --mode sink (:4319) + 1s /proc/stat CPU monitor
#
# Protocol:
#   1. Direct sink capacity check (verifies direct_eps >= 2 * max_router_output_eps).
#   2. Pre-flight 1,000-event check per config verifying 0 PII leaks and both destinations receive events.
#   3. Timed matrix: SIZES (default "160 512 1024") x REPEATS (default 5) x 4 configs in rotated order
#      (r % 4), fresh SUT process and /_bench_reset before every run, DURATION_SECS (default 60s).
#   4. 5M-event --track-seqs integrity run per config checking exact unique/missing/duplicate seqs
#      across both destinations (clickhouse and splunk_hec).
#   5. Saves all raw JSONs, 1s CPU/RAM timeseries, configs, versions, git SHA, summary.json, and
#      summary.md into benchmarks/results/raw/mixed-delivered-<run_id>/.
#
# Usage:
#   AWS_REGION=us-east-2 ./benchmarks/aws/run_mixed_delivered_shootout.sh
#   AWS_PROFILE=myprofile SIZES="160 512 1024" DURATION_SECS=60 REPEATS=5 ./benchmarks/aws/run_mixed_delivered_shootout.sh
#
# Strictly tears down ALL temporary AWS resources (EC2, Placement Group, SG, KeyPair) on EXIT/INT/TERM
# and verifies 0 lingering RunId-tagged instances via aws ec2 describe-instances.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT_DIR"

AWS_PROFILE="${AWS_PROFILE:-}"
AWS_REGION="${AWS_REGION:-us-east-2}"
INSTANCE_TYPE="${INSTANCE_TYPE:-c7g.2xlarge}"
AUTO_TERMINATE_MINS="${AUTO_TERMINATE_MINS:-180}"
SIZES="${SIZES:-160 512 1024}"
DURATION_SECS="${DURATION_SECS:-60}"
REPEATS="${REPEATS:-5}"
SEQ_CHECK_RECORDS="${SEQ_CHECK_RECORDS:-5000000}"
VECTOR_VER="${VECTOR_VER:-0.64.0}"
INCLUDE_CRIBL="${INCLUDE_CRIBL:-0}"
CRIBL_VER="${CRIBL_VER:-4.21.2}"
CRIBL_BUILD="${CRIBL_BUILD:-4.21.2-6bb7f54b}"
RUST_TOOLCHAIN="${RUST_TOOLCHAIN:-1.97.1}"
INSTANCE_HOURLY_USD="${INSTANCE_HOURLY_USD:-0.290}"

if [ -z "$AWS_PROFILE" ]; then
  echo "ERROR: AWS_PROFILE must be set (refusing to use the default AWS profile)." >&2
  exit 2
fi

# Calculate estimated runtime and refuse to start if >= AUTO_TERMINATE_MINS
SIZE_COUNT=0
for _ in $SIZES; do SIZE_COUNT=$((SIZE_COUNT + 1)); done
CFG_COUNT=3
if [ "$INCLUDE_CRIBL" = "1" ]; then CFG_COUNT=4; fi
PER_RUN_SECS=$((DURATION_SECS + 30))
SEQ_CHECK_SECS=$((CFG_COUNT * 90))
SETUP_AND_MARGIN_MINS=30
EST_WORK_MINS=$(((SIZE_COUNT * REPEATS * CFG_COUNT * PER_RUN_SECS + SEQ_CHECK_SECS + 59) / 60))
EST_TOTAL_MINS=$((EST_WORK_MINS + SETUP_AND_MARGIN_MINS))
if [ "$EST_TOTAL_MINS" -ge "$AUTO_TERMINATE_MINS" ]; then
  echo "ERROR: Estimated run time (${EST_TOTAL_MINS} min = ${SIZE_COUNT} size(s) x ${REPEATS} repeat(s) x ${CFG_COUNT} config(s) x ${PER_RUN_SECS}s + seq-check + ${SETUP_AND_MARGIN_MINS}m setup/margin) meets or exceeds AUTO_TERMINATE_MINS=${AUTO_TERMINATE_MINS}." >&2
  echo "       Split SIZES or raise AUTO_TERMINATE_MINS." >&2
  exit 2
fi

GIT_SHA="$(git rev-parse HEAD 2>/dev/null || echo unknown)"
GIT_BRANCH="$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo unknown)"
GIT_DIRTY="$(git status --porcelain 2>/dev/null | wc -l | tr -d ' ')"

if [ "$GIT_DIRTY" != "0" ]; then
  echo "ERROR: Refusing to run benchmark on a dirty working tree (${GIT_DIRTY} modified/untracked files). Commit/merge all code first." >&2
  exit 2
fi
for req_file in src/bench.rs src/destinations/router.rs src/wal.rs; do
  if [ ! -f "$req_file" ]; then
    echo "ERROR: Missing required source file '$req_file' on HEAD (${GIT_SHA})." >&2
    exit 2
  fi
done
if ! grep -q "splunk_hec_ack_enabled" src/destinations/mod.rs || ! grep -q "batch_max_rows" src/destinations/mod.rs; then
  echo "ERROR: HEAD (${GIT_SHA}) does not contain all merged code (missing splunk_hec_ack_enabled/batch_max_rows). Run benchmarks only on a commit with all merged PRs." >&2
  exit 2
fi

RUN_ID="${RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)-$(openssl rand -hex 3)}"
OUT_DIR="${OUT_DIR:-$ROOT_DIR/benchmarks/results/raw/mixed-delivered-${RUN_ID}}"
mkdir -p "${OUT_DIR}/configs" "${OUT_DIR}/runs" "${OUT_DIR}/preflight" "${OUT_DIR}/seq_check" "${OUT_DIR}/timeseries"

LOG_FILE="${OUT_DIR}/shootout.log"
: > "$LOG_FILE"

log() {
  printf '%s\n' "$*" | tee -a "$LOG_FILE"
}

aws_cmd() {
  aws --profile "$AWS_PROFILE" --region "$AWS_REGION" "$@"
}

USER_DATA_FILE="${OUT_DIR}/.ec2-userdata.sh"
cat > "$USER_DATA_FILE" <<EOF
#!/bin/bash
shutdown -h +${AUTO_TERMINATE_MINS} "Hallow benchmark safety auto-terminate timer"
EOF

KEY_NAME="hallow-mixed-${RUN_ID}"
SG_NAME="hallow-mixed-sg-${RUN_ID}"
PG_NAME="hallow-mixed-pg-${RUN_ID}"

LOCAL_TMP="$(mktemp -d "/tmp/hallow-mixed-tmp-${RUN_ID}.XXXXXX")"
chmod 700 "$LOCAL_TMP"
KEY_FILE="${LOCAL_TMP}/${KEY_NAME}.pem"
SRC_TAR="${LOCAL_TMP}/hallow-src.tar.gz"

EC2_IDS=()
SUT_ID=""
LG_ID=""
SINK_ID=""
SG_ID=""
CREATED_KEY=0
CREATED_PG=0
PLACEMENT_MODE="same-subnet"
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

  if [ "$CREATED_PG" -eq 1 ]; then
    log "    Deleting Placement Group: ${PG_NAME}"
    for _ in $(seq 1 6); do
      if aws_cmd ec2 delete-placement-group --group-name "$PG_NAME" >/dev/null 2>&1; then
        break
      fi
      sleep 3
    done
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
log "==> [1/9] Preflight & AWS Network Resolution (RunId=${RUN_ID})"
log "========================================================================"
aws_cmd sts get-caller-identity >/dev/null
MY_IP="$(curl -fsS https://checkip.amazonaws.com)/32"
VPC_ID="$(aws_cmd ec2 describe-vpcs --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text)"
SUBNET_ID="$(aws_cmd ec2 describe-subnets --filters "Name=vpc-id,Values=${VPC_ID}" --query 'Subnets[0].SubnetId' --output text)"
SUBNET_AZ="$(aws_cmd ec2 describe-subnets --subnet-ids "$SUBNET_ID" --query 'Subnets[0].AvailabilityZone' --output text)"
AMI_ID="$(aws_cmd ssm get-parameter --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64 --query 'Parameter.Value' --output text)"

log "    Region=${AWS_REGION} AZ=${SUBNET_AZ} VPC=${VPC_ID} Subnet=${SUBNET_ID} AMI=${AMI_ID}"
log "    InstanceType=3x ${INSTANCE_TYPE} | Sizes=[${SIZES}] | Duration=${DURATION_SECS}s | Repeats=${REPEATS} | SeqCheck=${SEQ_CHECK_RECORDS}"
log "    GitSHA=${GIT_SHA} (branch=${GIT_BRANCH}, dirty_files=${GIT_DIRTY})"
log "    OutDir=${OUT_DIR}"

log "==> [2/9] Creating Ephemeral SSH Key, Security Group, and Cluster Placement Group"
ssh-keygen -t ed25519 -N "" -f "$KEY_FILE" -q
chmod 600 "$KEY_FILE"
aws_cmd ec2 import-key-pair --key-name "$KEY_NAME" --public-key-material "fileb://${KEY_FILE}.pub" >/dev/null
CREATED_KEY=1

SG_ID="$(aws_cmd ec2 create-security-group \
  --group-name "$SG_NAME" \
  --description "Ephemeral Hallow mixed delivered shootout SG ${RUN_ID}" \
  --vpc-id "$VPC_ID" --query 'GroupId' --output text)"
aws_cmd ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 22 --cidr "$MY_IP" >/dev/null
aws_cmd ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 0-65535 --source-group "$SG_ID" >/dev/null
aws_cmd ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol udp --port 0-65535 --source-group "$SG_ID" >/dev/null

if aws_cmd ec2 create-placement-group --group-name "$PG_NAME" --strategy cluster >/dev/null 2>&1; then
  CREATED_PG=1
  PLACEMENT_MODE="cluster-placement-group:${PG_NAME}"
  log "    Created Cluster Placement Group: ${PG_NAME}"
else
  log "    Cluster Placement Group unavailable; falling back to same AZ/subnet (${SUBNET_AZ}/${SUBNET_ID})"
fi

launch_node() {
  local role="$1"
  local vol_gb="$2"
  local use_pg="$3"
  local extra_args=()
  if [ "$use_pg" -eq 1 ]; then
    extra_args+=(--placement "GroupName=${PG_NAME}")
  fi
  aws_cmd ec2 run-instances \
    --image-id "$AMI_ID" \
    --instance-type "$INSTANCE_TYPE" \
    --key-name "$KEY_NAME" \
    --security-group-ids "$SG_ID" \
    --subnet-id "$SUBNET_ID" \
    --associate-public-ip-address \
    --instance-initiated-shutdown-behavior terminate \
    --user-data "file://${USER_DATA_FILE}" \
    ${extra_args[@]+"${extra_args[@]}"} \
    --block-device-mappings "[{\"DeviceName\":\"/dev/xvda\",\"Ebs\":{\"VolumeSize\":${vol_gb},\"VolumeType\":\"gp3\",\"DeleteOnTermination\":true}}]" \
    --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=hallow-mixed-${role}-${RUN_ID}},{Key=Project,Value=Hallow},{Key=Suite,Value=mixed-delivered},{Key=Role,Value=${role}},{Key=RunId,Value=${RUN_ID}}]" \
    --query 'Instances[0].InstanceId' --output text
}

record_instance() {
  local id="$1"
  if [ -n "$id" ] && [ "$id" != "None" ]; then
    EC2_IDS+=("$id")
    printf '%s\n' "$id" >> "${OUT_DIR}/launched_instances.txt"
  fi
}

log "==> [3/9] Launching 3x ${INSTANCE_TYPE} (LOADGEN + SUT + SINK, auto-terminate=${AUTO_TERMINATE_MINS}m)"
if [ "$CREATED_PG" -eq 1 ]; then
  PG_OK=1
  if SUT_ID="$(launch_node "sut" 48 1 2>/dev/null)"; then
    record_instance "$SUT_ID"
  else
    PG_OK=0
  fi
  if [ "$PG_OK" -eq 1 ]; then
    if LG_ID="$(launch_node "loadgen" 32 1 2>/dev/null)"; then
      record_instance "$LG_ID"
    else
      PG_OK=0
    fi
  fi
  if [ "$PG_OK" -eq 1 ]; then
    if SINK_ID="$(launch_node "sink" 32 1 2>/dev/null)"; then
      record_instance "$SINK_ID"
    else
      PG_OK=0
    fi
  fi
  if [ "$PG_OK" -eq 0 ]; then
    log "    Cluster Placement Group launch failed (capacity); terminating partial instances and retrying in same subnet (${SUBNET_ID})..."
    PARTIAL_IDS=()
    [ -n "$SUT_ID" ] && PARTIAL_IDS+=("$SUT_ID")
    [ -n "$LG_ID" ] && PARTIAL_IDS+=("$LG_ID")
    [ -n "$SINK_ID" ] && PARTIAL_IDS+=("$SINK_ID")
    if [ "${#PARTIAL_IDS[@]}" -gt 0 ]; then
      aws_cmd ec2 terminate-instances --instance-ids "${PARTIAL_IDS[@]}" >/dev/null 2>&1 || true
      aws_cmd ec2 wait instance-terminated --instance-ids "${PARTIAL_IDS[@]}" >/dev/null 2>&1 || true
    fi
    SUT_ID=""; LG_ID=""; SINK_ID=""
    aws_cmd ec2 delete-placement-group --group-name "$PG_NAME" >/dev/null 2>&1 || true
    CREATED_PG=0
    PLACEMENT_MODE="same-subnet:${SUBNET_AZ}"
    SUT_ID="$(launch_node "sut" 48 0)"; record_instance "$SUT_ID"
    LG_ID="$(launch_node "loadgen" 32 0)"; record_instance "$LG_ID"
    SINK_ID="$(launch_node "sink" 32 0)"; record_instance "$SINK_ID"
  fi
else
  PLACEMENT_MODE="same-subnet:${SUBNET_AZ}"
  SUT_ID="$(launch_node "sut" 48 0)"; record_instance "$SUT_ID"
  LG_ID="$(launch_node "loadgen" 32 0)"; record_instance "$LG_ID"
  SINK_ID="$(launch_node "sink" 32 0)"; record_instance "$SINK_ID"
fi

log "    SUT=${SUT_ID} | LOADGEN=${LG_ID} | SINK=${SINK_ID} (${PLACEMENT_MODE}) — waiting for running..."
aws_cmd ec2 wait instance-running --instance-ids "$SUT_ID" "$LG_ID" "$SINK_ID"

get_ips() {
  aws_cmd ec2 describe-instances --instance-ids "$1" \
    --query 'Reservations[0].Instances[0].[PublicIpAddress,PrivateIpAddress]' --output text
}
read -r SUT_PUB  SUT_PRIV  < <(get_ips "$SUT_ID")
read -r LG_PUB   LG_PRIV   < <(get_ips "$LG_ID")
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

log "==> [4/9] Waiting for SSH, uploading source archive, and installing 1s /proc/stat CPU monitors"
wait_ssh "sut"     "$SUT_PUB"  & P1=$!
wait_ssh "loadgen" "$LG_PUB"   & P2=$!
wait_ssh "sink"    "$SINK_PUB" & P3=$!
wait "$P1" "$P2" "$P3"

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

# Install 1s /proc/stat CPU monitor script on LOADGEN and SINK in parallel
install_cpu_monitor() {
  local host="$1"
  ssh $SSH_OPTS "ec2-user@${host}" bash <<'REMOTE_CPUMON'
set -euo pipefail
sudo dnf install -y -q python3 >/dev/null 2>&1 || true
cat > "$HOME/cpu_monitor.py" <<'PY'
#!/usr/bin/env python3
import json
import os
import signal
import sys
import time

csv_path = sys.argv[1]
json_path = sys.argv[2]
interval_s = float(sys.argv[3]) if len(sys.argv) > 3 else 1.0

running = True

def handle_sig(_signum, _frame):
    global running
    running = False

signal.signal(signal.SIGTERM, handle_sig)
signal.signal(signal.SIGINT, handle_sig)

def read_cpu_ticks():
    with open("/proc/stat", "r", encoding="utf-8") as f:
        for line in f:
            if line.startswith("cpu "):
                vals = [int(x) for x in line.split()[1:]]
                idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
                total = sum(vals)
                return total, idle
    return 0, 0

samples = []
t0 = time.monotonic()
prev_total, prev_idle = read_cpu_ticks()

with open(csv_path, "w", encoding="utf-8") as cf:
    cf.write("elapsed_s,cpu_util_pct\n")
    cf.flush()
    while running:
        time.sleep(interval_s)
        cur_total, cur_idle = read_cpu_ticks()
        dt = cur_total - prev_total
        di = cur_idle - prev_idle
        prev_total, prev_idle = cur_total, cur_idle
        if dt > 0:
            util = max(0.0, min(100.0, 100.0 * (1.0 - (float(di) / float(dt)))))
            el = time.monotonic() - t0
            samples.append(util)
            cf.write(f"{el:.2f},{util:.2f}\n")
            cf.flush()

s_sorted = sorted(samples)
if s_sorted:
    avg_pct = sum(s_sorted) / len(s_sorted)
    max_pct = s_sorted[-1]
    p95_idx = min(len(s_sorted) - 1, int(round(0.95 * (len(s_sorted) - 1))))
    p95_pct = s_sorted[p95_idx]
else:
    avg_pct = 0.0
    max_pct = 0.0
    p95_pct = 0.0

summary = {
    "samples": len(s_sorted),
    "avg_pct": round(avg_pct, 2),
    "p95_pct": round(p95_pct, 2),
    "max_pct": round(max_pct, 2),
    "cpu_over_80": max_pct > 80.0,
}
with open(json_path, "w", encoding="utf-8") as jf:
    json.dump(summary, jf, indent=2)
PY
chmod +x "$HOME/cpu_monitor.py"
REMOTE_CPUMON
}

install_cpu_monitor "$LG_PUB"   & PM1=$!
install_cpu_monitor "$SINK_PUB" & PM2=$!

log "==> [5/9] Building Hallow + hallow-benchgen on SUT & downloading Vector v${VECTOR_VER} (INCLUDE_CRIBL=${INCLUDE_CRIBL})"
ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash -s "$RUST_TOOLCHAIN" "$VECTOR_VER" "$CRIBL_VER" "$CRIBL_BUILD" "$INCLUDE_CRIBL" <<'REMOTE_BUILD' | tee "${OUT_DIR}/env-meta.txt" | tee -a "$LOG_FILE"
set -euo pipefail
RUST_TOOLCHAIN="$1"
VECTOR_VER="$2"
CRIBL_VER="$3"
CRIBL_BUILD="$4"
INCLUDE_CRIBL="$5"

sudo dnf install -y -q gcc gcc-c++ clang cmake make perl-FindBin perl-IPC-Cmd tar gzip python3 >/dev/null
if ! command -v cargo >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain "$RUST_TOOLCHAIN" --profile minimal -q
fi
# shellcheck disable=SC1091
source "$HOME/.cargo/env"

mkdir -p "$HOME/hallow-src" "$HOME/bin" "$HOME/vector-pkg" "$HOME/cribl-pkg" "$HOME/configs"
tar -xzf /tmp/hallow-src.tar.gz -C "$HOME/hallow-src"
rm -f /tmp/hallow-src.tar.gz

(
  cd "$HOME/vector-pkg"
  V_URL="https://github.com/vectordotdev/vector/releases/download/v${VECTOR_VER}/vector-${VECTOR_VER}-aarch64-unknown-linux-gnu.tar.gz"
  echo "VECTOR_URL=${V_URL}" > vector.meta
  curl -fsSL -o vector.tar.gz "$V_URL"
  tar -xzf vector.tar.gz
  BIN_PATH="$(find . -type f -name vector | head -n 1)"
  cp "$BIN_PATH" "$HOME/bin/vector"
  chmod +x "$HOME/bin/vector"
) > /tmp/dl-vector.log 2>&1 &
VEC_PID=$!

CRIBL_PID=""
if [ "$INCLUDE_CRIBL" = "1" ]; then
  (
    cd "$HOME/cribl-pkg"
    PINNED_URL="https://cdn.cribl.io/dl/${CRIBL_BUILD}/cribl-${CRIBL_BUILD}-linux-arm64.tgz"
    if curl -fsSL -o cribl.tgz "$PINNED_URL" 2>/dev/null; then
      CRIBL_URL="$PINNED_URL"
    else
      CRIBL_URL="$(curl -fsSL https://cdn.cribl.io/dl/latest-arm64 | tr -d '[:space:]')"
      curl -fsSL -o cribl.tgz "$CRIBL_URL"
    fi
    echo "CRIBL_URL=${CRIBL_URL}" > cribl.meta
    tar -xzf cribl.tgz -C "$HOME"
  ) > /tmp/dl-cribl.log 2>&1 &
  CRIBL_PID=$!
else
  echo "CRIBL_URL=skipped(INCLUDE_CRIBL=0)" > "$HOME/cribl-pkg/cribl.meta"
fi

cd "$HOME/hallow-src"
cargo build --release --bins --quiet
cp "$HOME/hallow-src/target/release/hallow" "$HOME/bin/hallow"
cp "$HOME/hallow-src/target/release/hallow-benchgen" "$HOME/bin/hallow-benchgen"
chmod +x "$HOME/bin/hallow" "$HOME/bin/hallow-benchgen"

FAIL=0
wait "$VEC_PID" || { echo "=== VECTOR DOWNLOAD FAILED ===" >&2; cat /tmp/dl-vector.log >&2; FAIL=1; }
if [ -n "$CRIBL_PID" ]; then
  wait "$CRIBL_PID" || { echo "=== CRIBL DOWNLOAD FAILED ===" >&2; cat /tmp/dl-cribl.log >&2; FAIL=1; }
fi
[ "$FAIL" -eq 0 ] || exit 1

# Install 1s SUT cgroup RAM + VmRSS monitor script
cat > "$HOME/sut_mem_monitor.py" <<'PY'
#!/usr/bin/env python3
import os
import signal
import subprocess
import sys
import time

unit = sys.argv[1]
csv_path = sys.argv[2]
interval_s = float(sys.argv[3]) if len(sys.argv) > 3 else 1.0

running = True

def handle_sig(_signum, _frame):
    global running
    running = False

signal.signal(signal.SIGTERM, handle_sig)
signal.signal(signal.SIGINT, handle_sig)

def get_cg():
    p = subprocess.run(
        ["systemctl", "show", "-p", "ControlGroup", "--value", f"{unit}.service"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    return p.stdout.strip()

def read_int(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return int(f.read().strip())
    except (OSError, ValueError):
        return 0

def sum_cgroup_rss_kb(cg):
    total_kb = 0
    if not cg:
        return 0
    procs_path = f"/sys/fs/cgroup{cg}/cgroup.procs"
    try:
        with open(procs_path, "r", encoding="utf-8") as f:
            pids = [line.strip() for line in f if line.strip().isdigit()]
    except OSError:
        return 0
    for pid in pids:
        try:
            with open(f"/proc/{pid}/status", "r", encoding="utf-8") as sf:
                for line in sf:
                    if line.startswith("VmRSS:"):
                        total_kb += int(line.split()[1])
                        break
        except (OSError, ValueError, IndexError):
            pass
    return total_kb

t0 = time.monotonic()
with open(csv_path, "w", encoding="utf-8") as cf:
    cf.write("elapsed_s,cgroup_mem_current_mib,cgroup_mem_peak_mib,total_vmrss_mib\n")
    cf.flush()
    while running:
        cg = get_cg()
        cur_b = read_int(f"/sys/fs/cgroup{cg}/memory.current") if cg else 0
        peak_b = read_int(f"/sys/fs/cgroup{cg}/memory.peak") if cg else 0
        rss_kb = sum_cgroup_rss_kb(cg)
        el = time.monotonic() - t0
        cf.write(f"{el:.2f},{cur_b / 1048576.0:.2f},{peak_b / 1048576.0:.2f},{rss_kb / 1024.0:.2f}\n")
        cf.flush()
        time.sleep(interval_s)
PY
chmod +x "$HOME/sut_mem_monitor.py"

echo "UNAME=$(uname -a)"
echo "KERNEL=$(uname -r)"
echo "CPU=$(lscpu | awk -F: '/^[[:space:]]*(Model name|CPU\(s\)):/{gsub(/^ +/,"",$2); printf "%s ", $2}')"
echo "HALLOW_VERSION=$("$HOME/bin/hallow" version | head -n 1)"
echo "HALLOW_BYTES=$(stat -c%s "$HOME/bin/hallow")"
echo "BENCHGEN_BYTES=$(stat -c%s "$HOME/bin/hallow-benchgen")"
echo "VECTOR_VERSION=$("$HOME/bin/vector" --version | head -n 1)"
echo "VECTOR_BYTES=$(stat -c%s "$HOME/bin/vector")"
cat "$HOME/vector-pkg/vector.meta"
cat "$HOME/cribl-pkg/cribl.meta"
if [ "$INCLUDE_CRIBL" = "1" ] && [ -x "$HOME/cribl/bin/cribl" ]; then
  echo "CRIBL_VERSION=$("$HOME/cribl/bin/cribl" version 2>&1 | head -n 3 | tr '\n' ' ' | sed 's/[[:space:]]\+/ /g')"
else
  echo "CRIBL_VERSION=skipped(INCLUDE_CRIBL=0)"
fi
echo "BUILD_DONE"
REMOTE_BUILD

wait "$PM1" "$PM2"

# Fan out compiled hallow-benchgen from SUT -> LOADGEN and SINK over private VPC
log "==> [6/9] Fanning out hallow-benchgen over private VPC & writing/validating all 4 SUT configs"
ssh $SSH_OPTS "ec2-user@${SUT_PUB}" 'umask 077 && mkdir -p /tmp/hallow-xfer && cat > /tmp/hallow-xfer/peer.pem && chmod 600 /tmp/hallow-xfer/peer.pem' < "$KEY_FILE"
ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash -s "$LG_PRIV" "$SINK_PRIV" <<'REMOTE_FANOUT'
set -euo pipefail
trap 'rm -rf /tmp/hallow-xfer' EXIT
PEER_SSH="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 -i /tmp/hallow-xfer/peer.pem"
for peer in "$@"; do
  scp $PEER_SSH -q "$HOME/bin/hallow-benchgen" "ec2-user@${peer}:/home/ec2-user/hallow-benchgen"
  ssh -n $PEER_SSH "ec2-user@${peer}" "chmod +x /home/ec2-user/hallow-benchgen"
done
REMOTE_FANOUT

# Write and validate active tool configs on SUT
ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash -s "$SINK_PRIV" "$INCLUDE_CRIBL" <<'CONFIG_ALL' | tee "${OUT_DIR}/config-validate.log" | tee -a "$LOG_FILE"
set -euo pipefail
SINK_PRIV="$1"
INCLUDE_CRIBL="$2"
export CRIBL_HOME="$HOME/cribl"

CH_JSON_URL="http://${SINK_PRIV}:4319/dest/clickhouse?query=INSERT+INTO+default.hallow_logs+FORMAT+JSONEachRow"
CH_RB_URL="http://${SINK_PRIV}:4319/dest/clickhouse?query=INSERT+INTO+default.hallow_logs+FORMAT+RowBinary"
HEC_OUT_URL="http://${SINK_PRIV}:4319/services/collector/event"

# ---- 1. Hallow JSON (apples-to-apples JSONEachRow + Splunk HEC JSON) ----
cat > "$HOME/configs/hallow-mixed-json.toml" <<EOF
[ingress]
grpc_addr = "0.0.0.0:4317"
http_addr = "0.0.0.0:4318"
admin_addr = "0.0.0.0:9090"
engine_shards = 8
reuse_port = true
max_ingest_queue_bytes = "64MiB"

[hot_export]
enabled = false

[logs]
enabled = false

[pii]
enabled = true
default_action = "mask"
detect_email = true
detect_credit_card = true
detect_ssn = false
detect_aws_key = false
detect_gcp_key = false
detect_github_token = false
detect_jwt = false

[sources.syslog]
enabled = true
udp_addr = ""
tcp_addr = "0.0.0.0:6514"
batch_max_records = 512
flush_interval_ms = 25

[sources.http]
enabled = true
addr = "0.0.0.0:8088"
splunk_hec_token = "bench-hec"

[destinations]
enabled = true

[[destinations.destinations]]
name = "dest_clickhouse_json"
kind = "clickhouse"
endpoint = "${CH_JSON_URL}"
database = "default"
table = "hallow_logs"
format = "json_each_row"
compression = "none"
concurrency = 16
queue_capacity = 2048
max_queue_bytes = 33554432
on_backpressure = "block"
max_retries = 3

[[destinations.destinations]]
name = "dest_splunk_hec"
kind = "splunk_hec"
endpoint = "${HEC_OUT_URL}"
compression = "none"
concurrency = 16
queue_capacity = 2048
max_queue_bytes = 33554432
on_backpressure = "block"
max_retries = 3

[[destinations.routes]]
name = "mixed_fanout_2way"
match_signal = "logs"
match_service = "*"
targets = ["dest_clickhouse_json", "dest_splunk_hec"]
pool_mode = "fanout"
final_route = true
EOF

# ---- 2. Hallow RowBinary (ClickHouse native RowBinary + Splunk HEC JSON; reported separately) ----
cat > "$HOME/configs/hallow-mixed-rowbinary.toml" <<EOF
[ingress]
grpc_addr = "0.0.0.0:4317"
http_addr = "0.0.0.0:4318"
admin_addr = "0.0.0.0:9090"
engine_shards = 8
reuse_port = true
max_ingest_queue_bytes = "64MiB"

[hot_export]
enabled = false

[logs]
enabled = false

[pii]
enabled = true
default_action = "mask"
detect_email = true
detect_credit_card = true
detect_ssn = false
detect_aws_key = false
detect_gcp_key = false
detect_github_token = false
detect_jwt = false

[sources.syslog]
enabled = true
udp_addr = ""
tcp_addr = "0.0.0.0:6514"
batch_max_records = 512
flush_interval_ms = 25

[sources.http]
enabled = true
addr = "0.0.0.0:8088"
splunk_hec_token = "bench-hec"

[destinations]
enabled = true

[[destinations.destinations]]
name = "dest_clickhouse_rb"
kind = "clickhouse"
endpoint = "${CH_RB_URL}"
database = "default"
table = "hallow_logs"
format = "row_binary"
compression = "none"
concurrency = 16
queue_capacity = 2048
max_queue_bytes = 33554432
on_backpressure = "block"
max_retries = 3

[[destinations.destinations]]
name = "dest_splunk_hec"
kind = "splunk_hec"
endpoint = "${HEC_OUT_URL}"
compression = "none"
concurrency = 16
queue_capacity = 2048
max_queue_bytes = 33554432
on_backpressure = "block"
max_retries = 3

[[destinations.routes]]
name = "mixed_fanout_2way"
match_signal = "logs"
match_service = "*"
targets = ["dest_clickhouse_rb", "dest_splunk_hec"]
pool_mode = "fanout"
final_route = true
EOF

"$HOME/bin/hallow" validate -c "$HOME/configs/hallow-mixed-json.toml"
"$HOME/bin/hallow" validate -c "$HOME/configs/hallow-mixed-rowbinary.toml"

# ---- 3. Vector v0.64.0 equally tuned (VRL email + CC redaction across ALL emitted string fields) ----
write_vector_cfg() {
  local framing_block="$1"
  cat > "$HOME/configs/vector-mixed.toml" <<EOF
[sources.syslog_in]
type = "syslog"
address = "0.0.0.0:6514"
mode = "tcp"

[sources.hec_in]
type = "splunk_hec"
address = "0.0.0.0:8088"
valid_tokens = ["bench-hec"]

[transforms.mask_logs]
type = "remap"
inputs = ["syslog_in", "hec_in"]
source = '''
. = map_values(., recursive: true) -> |val| {
  if is_string(val) {
    s = replace(val, r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}', "[REDACTED:EMAIL]")
    replace(s, r'\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b', "[REDACTED:CC]")
  } else {
    val
  }
}
'''

[sinks.dest_clickhouse]
type = "http"
inputs = ["mask_logs"]
uri = "${CH_JSON_URL}"
compression = "none"
healthcheck.enabled = false
encoding.codec = "json"
${framing_block}
batch.max_bytes = 4194304
batch.timeout_secs = 0.5
request.concurrency = 16
buffer.type = "memory"
buffer.max_events = 65536
buffer.when_full = "block"

[sinks.dest_splunk]
type = "http"
inputs = ["mask_logs"]
uri = "${HEC_OUT_URL}"
compression = "none"
healthcheck.enabled = false
encoding.codec = "json"
${framing_block}
batch.max_bytes = 4194304
batch.timeout_secs = 0.5
request.concurrency = 16
buffer.type = "memory"
buffer.max_events = 65536
buffer.when_full = "block"
EOF
}

write_vector_cfg 'framing.method = "newline_delimited"'
if ! "$HOME/bin/vector" validate --no-environment "$HOME/configs/vector-mixed.toml" >/dev/null 2>&1; then
  write_vector_cfg ""
fi
"$HOME/bin/vector" validate --no-environment "$HOME/configs/vector-mixed.toml"

# ---- 4. Cribl Stream v4.21.2 equally tuned (6 workers on 8 vCPU + fixed mask pipeline on _raw, event, and *) ----
if [ "$INCLUDE_CRIBL" = "1" ]; then
mkdir -p "$CRIBL_HOME/local/cribl/pipelines/pii_mask"

cat > "$CRIBL_HOME/local/cribl/cribl.yml" <<'EOF'
workers:
  count: 6
EOF

cat > "$CRIBL_HOME/local/cribl/inputs.yml" <<'EOF'
inputs:
  syslog_tcp:
    type: syslog
    disabled: false
    host: 0.0.0.0
    tcpPort: 6514
    sendToRoutes: true
    tls:
      disabled: true
  splunk_hec_in:
    type: splunk_hec
    disabled: false
    host: 0.0.0.0
    port: 8088
    splunkHecAPI: /services/collector
    authTokens:
      - token: bench-hec
        enabled: true
    sendToRoutes: true
    tls:
      disabled: true
EOF

cat > "$CRIBL_HOME/local/cribl/outputs.yml" <<EOF
outputs:
  dest_clickhouse:
    type: webhook
    disabled: false
    url: "${CH_JSON_URL}"
    method: POST
    format: ndjson
    compress: false
    concurrency: 16
    maxPayloadSizeKB: 4096
    timeoutSec: 30
    onBackpressure: block
  dest_splunk:
    type: webhook
    disabled: false
    url: "${HEC_OUT_URL}"
    method: POST
    format: ndjson
    compress: false
    concurrency: 16
    maxPayloadSizeKB: 4096
    timeoutSec: 30
    onBackpressure: block
EOF

cat > "$CRIBL_HOME/local/cribl/pipelines/pii_mask/conf.yml" <<'EOF'
output: default
streamtags: []
groups: {}
asyncFuncTimeout: 1000
functions:
  - id: mask
    filter: "true"
    disabled: false
    conf:
      rules:
        - matchRegex: "/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}/g"
          replaceExpr: "'[REDACTED:EMAIL]'"
        - matchRegex: "/\\b\\d{4}[- ]?\\d{4}[- ]?\\d{4}[- ]?\\d{4}\\b/g"
          replaceExpr: "'[REDACTED:CC]'"
      fields:
        - _raw
        - event
        - "*"
      depth: 5
EOF

cat > "$CRIBL_HOME/local/cribl/pipelines/route.yml" <<'EOF'
id: default
groups: {}
routes:
  - id: fanout_ch
    name: Fanout ClickHouse
    disabled: false
    final: false
    filter: "true"
    pipeline: pii_mask
    output: dest_clickhouse
    enableOutputExpression: false
  - id: fanout_hec
    name: Fanout Splunk HEC
    disabled: false
    final: true
    filter: "true"
    pipeline: pii_mask
    output: dest_splunk
    enableOutputExpression: false
EOF

# Mirror Cribl configs into $HOME/configs/cribl for commit-ready archiving
mkdir -p "$HOME/configs/cribl/pipelines/pii_mask"
cp "$CRIBL_HOME/local/cribl/cribl.yml" "$HOME/configs/cribl/"
cp "$CRIBL_HOME/local/cribl/inputs.yml" "$HOME/configs/cribl/"
cp "$CRIBL_HOME/local/cribl/outputs.yml" "$HOME/configs/cribl/"
cp "$CRIBL_HOME/local/cribl/pipelines/pii_mask/conf.yml" "$HOME/configs/cribl/pipelines/pii_mask/"
cp "$CRIBL_HOME/local/cribl/pipelines/route.yml" "$HOME/configs/cribl/pipelines/"
fi

echo "CONFIG_ALL_OK"
CONFIG_ALL

# Archive all exact tool configs locally into OUT_DIR/configs/
scp $SSH_OPTS -rq "ec2-user@${SUT_PUB}:/home/ec2-user/configs/*" "${OUT_DIR}/configs/"

# Start persistent dedicated SINK on 3rd EC2 instance (:4319)
log "==> [7/9] Starting dedicated SINK (hallow-benchgen --mode sink :4319) & running direct-sink-check"
ssh $SSH_OPTS "ec2-user@${SINK_PUB}" bash <<'START_SINK'
set -euo pipefail
sudo systemctl stop hallow-bench-sink.service >/dev/null 2>&1 || true
sudo systemctl reset-failed hallow-bench-sink.service >/dev/null 2>&1 || true
sudo pkill -9 -x hallow-benchgen >/dev/null 2>&1 || true
sudo systemd-run --unit=hallow-bench-sink --quiet \
  -p LimitNOFILE=131072 -p TasksMax=8192 \
  -p WorkingDirectory=/home/ec2-user \
  -p StandardOutput=file:/tmp/sink.log \
  -p StandardError=file:/tmp/sink.log \
  -- /home/ec2-user/hallow-benchgen --mode sink --sink-bind 0.0.0.0:4319 --drain-wait-ms 86400000
for _ in $(seq 1 60); do
  if curl -sf http://127.0.0.1:4319/_bench_stats >/dev/null 2>&1; then
    echo "SINK_READY"
    exit 0
  fi
  sleep 0.2
done
echo "ERROR: SINK failed to become ready on :4319" >&2
cat /tmp/sink.log >&2 || true
exit 1
START_SINK

# Verify LOADGEN -> SINK connectivity & reset sink before direct-sink-check
ssh -n $SSH_OPTS "ec2-user@${LG_PUB}" "curl -fsS -X POST 'http://${SINK_PRIV}:4319/_bench_reset' >/dev/null"

start_cpu_mon() {
  local host="$1"
  local tag="$2"
  ssh -n $SSH_OPTS "ec2-user@${host}" \
    "rm -f /tmp/cpu_${tag}.csv /tmp/cpu_${tag}.json /tmp/cpu_${tag}.pid; nohup python3 /home/ec2-user/cpu_monitor.py /tmp/cpu_${tag}.csv /tmp/cpu_${tag}.json 1.0 >/dev/null 2>&1 & echo \$! > /tmp/cpu_${tag}.pid"
}

stop_cpu_mon() {
  local host="$1"
  local tag="$2"
  local dest_prefix="$3"
  ssh -n $SSH_OPTS "ec2-user@${host}" bash -s "$tag" <<'STOP_MON'
TAG="$1"
if [ -r "/tmp/cpu_${TAG}.pid" ]; then
  PID="$(cat "/tmp/cpu_${TAG}.pid" 2>/dev/null || true)"
  if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
    kill -TERM "$PID" 2>/dev/null || true
    for _ in $(seq 1 30); do
      kill -0 "$PID" 2>/dev/null || break
      sleep 0.1
    done
  fi
fi
STOP_MON
  scp $SSH_OPTS -q "ec2-user@${host}:/tmp/cpu_${tag}.csv"  "${dest_prefix}.csv"  2>/dev/null || true
  scp $SSH_OPTS -q "ec2-user@${host}:/tmp/cpu_${tag}.json" "${dest_prefix}.json" 2>/dev/null || true
}

start_cpu_mon "$LG_PUB"   "direct_lg"
start_cpu_mon "$SINK_PUB" "direct_sink"
DIRECT_RC=0
ssh $SSH_OPTS "ec2-user@${LG_PUB}" \
  "/home/ec2-user/hallow-benchgen --mode direct-sink-check --target 'http://${SINK_PRIV}:4319/dest/direct' --sink-url 'http://${SINK_PRIV}:4319' --duration-secs 10 --event-bytes 512 --concurrency 16" \
  > "${OUT_DIR}/direct_sink_check.json" || DIRECT_RC=$?
stop_cpu_mon "$LG_PUB"   "direct_lg"   "${OUT_DIR}/timeseries/direct_sink_check_loadgen_cpu"
stop_cpu_mon "$SINK_PUB" "direct_sink" "${OUT_DIR}/timeseries/direct_sink_check_sink_cpu"
log "    Direct sink check complete (rc=${DIRECT_RC}): $(tr '\n' ' ' < "${OUT_DIR}/direct_sink_check.json" | cut -c1-240)"
if [ "$DIRECT_RC" -ne 0 ]; then
  log "ERROR: direct-sink-check failed with rc=${DIRECT_RC}; aborting benchmark run."
  exit 1
fi
python3 - "${OUT_DIR}/direct_sink_check.json" <<'PYDIRECT'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
eps = float(d.get("direct_eps") or d.get("delivered_eps") or d.get("sink_eps") or 0.0)
if eps <= 0.0 or str(d.get("status", "PASS")).upper() == "FAILED":
    raise SystemExit(f"ERROR: direct-sink-check did not pass (status={d.get('status')}, eps={eps})")
PYDIRECT

# Helper: start/stop fresh SUT process under systemd-run (MemoryMax=14G, MemorySwapMax=0)
start_sut_tool() {
  local tool="$1"
  local unit="$2"
  ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash -s "$tool" "$unit" <<'REMOTE_START'
set -euo pipefail
TOOL="$1"
UNIT="$2"
sudo systemctl stop "${UNIT}.service" >/dev/null 2>&1 || true
sudo systemctl reset-failed "${UNIT}.service" >/dev/null 2>&1 || true
sudo pkill -9 -x hallow >/dev/null 2>&1 || true
sudo pkill -9 -x vector >/dev/null 2>&1 || true
sudo pkill -9 -f "/home/ec2-user/cribl/bin/" >/dev/null 2>&1 || true
sleep 0.8

LOG_PATH="/tmp/${UNIT}.log"
rm -f "$LOG_PATH"

case "$TOOL" in
  hallow_json)
    sudo systemd-run --unit="${UNIT}" --quiet \
      -p MemoryMax=14G -p MemorySwapMax=0 \
      -p CPUAccounting=yes -p MemoryAccounting=yes \
      -p TasksMax=4096 -p LimitNOFILE=65536 \
      -p WorkingDirectory=/home/ec2-user \
      -p "StandardOutput=file:${LOG_PATH}" -p "StandardError=file:${LOG_PATH}" \
      -- /home/ec2-user/bin/hallow run -c /home/ec2-user/configs/hallow-mixed-json.toml
    ;;
  hallow_rowbinary)
    sudo systemd-run --unit="${UNIT}" --quiet \
      -p MemoryMax=14G -p MemorySwapMax=0 \
      -p CPUAccounting=yes -p MemoryAccounting=yes \
      -p TasksMax=4096 -p LimitNOFILE=65536 \
      -p WorkingDirectory=/home/ec2-user \
      -p "StandardOutput=file:${LOG_PATH}" -p "StandardError=file:${LOG_PATH}" \
      -- /home/ec2-user/bin/hallow run -c /home/ec2-user/configs/hallow-mixed-rowbinary.toml
    ;;
  vector)
    sudo systemd-run --unit="${UNIT}" --quiet \
      -p MemoryMax=14G -p MemorySwapMax=0 \
      -p CPUAccounting=yes -p MemoryAccounting=yes \
      -p TasksMax=4096 -p LimitNOFILE=65536 \
      -p WorkingDirectory=/home/ec2-user \
      -p "StandardOutput=file:${LOG_PATH}" -p "StandardError=file:${LOG_PATH}" \
      -- /home/ec2-user/bin/vector --config /home/ec2-user/configs/vector-mixed.toml
    ;;
  cribl)
    sudo systemd-run --unit="${UNIT}" --quiet \
      -p Type=forking -p User=ec2-user \
      -p MemoryMax=14G -p MemorySwapMax=0 \
      -p CPUAccounting=yes -p MemoryAccounting=yes \
      -p TasksMax=4096 -p LimitNOFILE=65536 \
      -p "Environment=CRIBL_HOME=/home/ec2-user/cribl" \
      -p "StandardOutput=file:${LOG_PATH}" -p "StandardError=file:${LOG_PATH}" \
      -- /home/ec2-user/cribl/bin/cribl start
    ;;
  *)
    echo "ERROR: Unknown tool '${TOOL}'" >&2
    exit 2
    ;;
esac

for i in $(seq 1 240); do
  if ss -ltn | grep -q ":6514 " && ss -ltn | grep -q ":8088 "; then
    [ "$TOOL" = "cribl" ] && sleep 3
    exit 0
  fi
  sleep 0.25
done
echo "ERROR: SUT ${TOOL} (${UNIT}) failed to open :6514 and :8088" >&2
ss -ltn >&2 || true
tail -n 60 "$LOG_PATH" >&2 || true
journalctl -u "${UNIT}" --no-pager -n 40 >&2 || true
exit 1
REMOTE_START
}

stop_sut_tool_and_collect() {
  local tool="$1"
  local unit="$2"
  local cg_json_out="$3"
  local metrics_out="$4"
  ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash -s "$tool" "$unit" <<'REMOTE_STOP' > "$cg_json_out"
set -euo pipefail
TOOL="$1"
UNIT="$2"
if [ "$TOOL" = "hallow_json" ] || [ "$TOOL" = "hallow_rowbinary" ]; then
  curl -sf http://127.0.0.1:9090/metrics > "/tmp/${UNIT}.metrics.txt" 2>/dev/null || : > "/tmp/${UNIT}.metrics.txt"
else
  : > "/tmp/${UNIT}.metrics.txt"
fi

python3 - "$UNIT" <<'PYCG'
import json, subprocess, sys

unit = sys.argv[1]
def prop(name):
    p = subprocess.run(
        ["systemctl", "show", "-p", name, "--value", f"{unit}.service"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    return p.stdout.strip()

cg = prop("ControlGroup")
result = prop("Result")
cpu_ns_raw = prop("CPUUsageNSec")
try:
    cpu_ns = int(cpu_ns_raw)
except ValueError:
    cpu_ns = 0

usage_us = 0
user_us = 0
sys_us = 0
mem_peak_b = 0
oom = 0
oom_kill = 0

if cg:
    base = "/sys/fs/cgroup" + cg
    try:
        with open(base + "/cpu.stat", "r", encoding="utf-8") as f:
            for line in f:
                parts = line.split()
                if len(parts) == 2:
                    if parts[0] == "usage_usec":
                        usage_us = int(parts[1])
                    elif parts[0] == "user_usec":
                        user_us = int(parts[1])
                    elif parts[0] == "system_usec":
                        sys_us = int(parts[1])
    except OSError:
        pass
    try:
        with open(base + "/memory.peak", "r", encoding="utf-8") as f:
            mem_peak_b = int(f.read().strip())
    except (OSError, ValueError):
        pass
    try:
        with open(base + "/memory.events", "r", encoding="utf-8") as f:
            for line in f:
                parts = line.split()
                if len(parts) == 2:
                    if parts[0] == "oom":
                        oom = int(parts[1])
                    elif parts[0] == "oom_kill":
                        oom_kill = int(parts[1])
    except OSError:
        pass

cpu_s = (usage_us / 1e6) if usage_us > 0 else (cpu_ns / 1e9)
out = {
    "unit": unit,
    "result": result,
    "control_group": cg,
    "cpu_s": round(cpu_s, 4),
    "cpu_user_s": round(user_us / 1e6, 4),
    "cpu_sys_s": round(sys_us / 1e6, 4),
    "cpu_usage_nsec": cpu_ns,
    "mem_peak_bytes": mem_peak_b,
    "peak_ram_mib": round(mem_peak_b / (1024.0 * 1024.0), 2),
    "oom": oom,
    "oom_kill": oom_kill,
}
print(json.dumps(out, indent=2))
PYCG

sudo systemctl stop "${UNIT}.service" >/dev/null 2>&1 || true
sudo systemctl reset-failed "${UNIT}.service" >/dev/null 2>&1 || true
sudo pkill -9 -x hallow >/dev/null 2>&1 || true
sudo pkill -9 -x vector >/dev/null 2>&1 || true
sudo pkill -9 -f "/home/ec2-user/cribl/bin/" >/dev/null 2>&1 || true
REMOTE_STOP
  if [ -n "$metrics_out" ]; then
    scp $SSH_OPTS -q "ec2-user@${SUT_PUB}:/tmp/${unit}.metrics.txt" "$metrics_out" 2>/dev/null || true
  fi
}

# Pre-flight 1,000-event PII & 2-way routing gate across ALL 4 configs (specifically proves Cribl fixed mask == 0 leaks)
log ""
log "==> [8/9] Pre-Flight 1,000-Event 0-PII-Leak & Dual-Destination Gate (INCLUDE_CRIBL=${INCLUDE_CRIBL})"
if [ "$INCLUDE_CRIBL" = "1" ]; then
  TOOLS=(hallow_json hallow_rowbinary vector cribl)
else
  TOOLS=(hallow_json hallow_rowbinary vector)
fi
TOOL_COUNT="${#TOOLS[@]}"
TOOLS_CSV="$(IFS=,; echo "${TOOLS[*]}")"
for tool in "${TOOLS[@]}"; do
  unit="preflight-${tool}"
  pf_json="${OUT_DIR}/preflight/${tool}.bench.json"
  pf_sink="${OUT_DIR}/preflight/${tool}.sink.json"
  pf_cg="${OUT_DIR}/preflight/${tool}.cgroup.json"
  log "    Pre-flight check: ${tool} (1,000 mixed events @ 512B)..."
  start_sut_tool "$tool" "$unit"
  ssh -n $SSH_OPTS "ec2-user@${LG_PUB}" "curl -fsS -X POST 'http://${SINK_PRIV}:4319/_bench_reset' >/dev/null"
  PF_RC=0
  ssh $SSH_OPTS "ec2-user@${LG_PUB}" \
    "/home/ec2-user/hallow-benchgen --mode mixed-load \
      --syslog-target '${SUT_PRIV}:6514' \
      --hec-target 'http://${SUT_PRIV}:8088/services/collector/event' \
      --auth-header 'Splunk bench-hec' \
      --sink-url 'http://${SINK_PRIV}:4319' \
      --dest-a clickhouse --dest-b splunk_hec \
      --log-records 1000 --event-bytes 512 --logs-per-batch 250 --concurrency 4 --sink-timeout-secs 60" \
    > "$pf_json" || PF_RC=$?
  ssh -n $SSH_OPTS "ec2-user@${LG_PUB}" "curl -fsS 'http://${SINK_PRIV}:4319/_bench_stats'" > "$pf_sink"
  stop_sut_tool_and_collect "$tool" "$unit" "$pf_cg" ""

  python3 - "$tool" "$pf_json" "$pf_sink" "$PF_RC" <<'PYPF'
import json, sys

tool, bpath, spath, pf_rc = sys.argv[1:5]
b = json.load(open(bpath, encoding="utf-8"))
s = json.load(open(spath, encoding="utf-8"))

def get_path(obj, path):
    cur = obj
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur

def pick_int(objs, paths, default=0):
    for obj in objs:
        for p in paths:
            v = get_path(obj, p)
            if v is not None and not isinstance(v, (dict, list)):
                try:
                    return int(float(v))
                except (ValueError, TypeError):
                    pass
    return default

leaks = pick_int([b, s], ["raw_pii_leaks", "pii_leaks", "dest_a.raw_pii_leaks", "dest_b.raw_pii_leaks"], 0)
da = pick_int([b, s], [
    "dest_a.records", "dest_a_events", "dest_a.events",
    "destinations.clickhouse.records", "destinations.clickhouse.events",
], 0)
db = pick_int([b, s], [
    "dest_b.records", "dest_b_events", "dest_b.events",
    "destinations.splunk_hec.records", "destinations.splunk_hec.events",
], 0)
status = b.get("status", "UNKNOWN")
reason = b.get("failure_reason", "")
print(f"    PREFLIGHT [{tool}]: status={status} rc={pf_rc} dest_a(clickhouse)={da}, dest_b(splunk_hec)={db}, raw_pii_leaks={leaks} reason={reason!r}")
if leaks != 0:
    raise SystemExit(f"ERROR: Pre-flight FAILED for {tool}: detected {leaks} raw PII leak(s)!")
if da < 990 or db < 990:
    raise SystemExit(f"ERROR: Pre-flight FAILED for {tool}: expected >=990 events on both destinations (clickhouse={da}, splunk_hec={db})")
PYPF
done

# Timed Matrix: SIZES x REPEATS x rotated tools
log ""
log "==> [9/9] Executing Timed Matrix (Sizes=[${SIZES}], Duration=${DURATION_SECS}s, Repeats=${REPEATS}, Tools=[${TOOLS_CSV}], Rotated Order)"
for size in $SIZES; do
  for r in $(seq 0 $((REPEATS - 1))); do
    round_num=$((r + 1))
    order_str=""
    idx=0
    while [ "$idx" -lt "$TOOL_COUNT" ]; do
      t="${TOOLS[$(( (idx + r) % TOOL_COUNT ))]}"
      order_str="${order_str:+${order_str}, }${t}"
      idx=$((idx + 1))
    done
    log ""
    log "--- Size=${size}B | Round ${round_num}/${REPEATS} | Order: [${order_str}] ---"

    idx=0
    while [ "$idx" -lt "$TOOL_COUNT" ]; do
      tool="${TOOLS[$(( (idx + r) % TOOL_COUNT ))]}"
      idx=$((idx + 1))
      tag="s${size}_${tool}_r${round_num}"
      unit="mix-${size}-${tool//_/-}-r${round_num}"
      run_json="${OUT_DIR}/runs/${tag}.bench.json"
      sink_json="${OUT_DIR}/runs/${tag}.sink.json"
      cg_json="${OUT_DIR}/runs/${tag}.cgroup.json"
      met_txt="${OUT_DIR}/runs/${tag}.metrics.txt"

      log ">>> [${tag}] Starting fresh ${tool} (MemoryMax=14G, ${DURATION_SECS}s @ ${size}B)..."
      start_sut_tool "$tool" "$unit"
      ssh -n $SSH_OPTS "ec2-user@${LG_PUB}" "curl -fsS -X POST 'http://${SINK_PRIV}:4319/_bench_reset' >/dev/null"

      start_cpu_mon "$LG_PUB"   "${tag}_lg"
      start_cpu_mon "$SINK_PUB" "${tag}_sink"
      ssh -n $SSH_OPTS "ec2-user@${SUT_PUB}" \
        "rm -f /tmp/sut_mem_${tag}.csv /tmp/sut_mem_${tag}.pid; nohup python3 /home/ec2-user/sut_mem_monitor.py '${unit}' /tmp/sut_mem_${tag}.csv 1.0 >/dev/null 2>&1 & echo \$! > /tmp/sut_mem_${tag}.pid"

      BENCH_RC=0
      ssh $SSH_OPTS "ec2-user@${LG_PUB}" \
        "/home/ec2-user/hallow-benchgen --mode mixed-load \
          --syslog-target '${SUT_PRIV}:6514' \
          --hec-target 'http://${SUT_PRIV}:8088/services/collector/event' \
          --auth-header 'Splunk bench-hec' \
          --sink-url 'http://${SINK_PRIV}:4319' \
          --dest-a clickhouse --dest-b splunk_hec \
          --duration-secs '${DURATION_SECS}' \
          --event-bytes '${size}' \
          --logs-per-batch 250 \
          --concurrency 16 \
          --sink-timeout-secs 180" \
        > "$run_json" || BENCH_RC=$?
      printf '%s\n' "$BENCH_RC" > "${OUT_DIR}/runs/${tag}.rc"

      ssh -n $SSH_OPTS "ec2-user@${LG_PUB}" "curl -fsS 'http://${SINK_PRIV}:4319/_bench_stats'" > "$sink_json"

      ssh -n $SSH_OPTS "ec2-user@${SUT_PUB}" bash -s "$tag" <<'STOP_MEM'
TAG="$1"
if [ -r "/tmp/sut_mem_${TAG}.pid" ]; then
  PID="$(cat "/tmp/sut_mem_${TAG}.pid" 2>/dev/null || true)"
  if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
    kill -TERM "$PID" 2>/dev/null || true
    for _ in $(seq 1 20); do kill -0 "$PID" 2>/dev/null || break; sleep 0.1; done
  fi
fi
STOP_MEM
      scp $SSH_OPTS -q "ec2-user@${SUT_PUB}:/tmp/sut_mem_${tag}.csv" "${OUT_DIR}/timeseries/${tag}_sut_mem.csv" 2>/dev/null || true
      stop_cpu_mon "$LG_PUB"   "${tag}_lg"   "${OUT_DIR}/timeseries/${tag}_loadgen_cpu"
      stop_cpu_mon "$SINK_PUB" "${tag}_sink" "${OUT_DIR}/timeseries/${tag}_sink_cpu"
      stop_sut_tool_and_collect "$tool" "$unit" "$cg_json" "$met_txt"

      python3 - "$tag" "$run_json" "$sink_json" "$cg_json" \
        "${OUT_DIR}/timeseries/${tag}_loadgen_cpu.json" \
        "${OUT_DIR}/timeseries/${tag}_sink_cpu.json" "$BENCH_RC" <<'PYLINE' | tee -a "$LOG_FILE"
import json, os, sys

tag, bp, sp, cp, lgp, skp, bench_rc = sys.argv[1:8]
b = json.load(open(bp, encoding="utf-8"))
s = json.load(open(sp, encoding="utf-8"))
c = json.load(open(cp, encoding="utf-8"))
lg = json.load(open(lgp, encoding="utf-8")) if os.path.exists(lgp) else {}
sk = json.load(open(skp, encoding="utf-8")) if os.path.exists(skp) else {}

def gp(obj, path):
    cur = obj
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur

def pf(objs, paths, default=0.0):
    for obj in objs:
        for p in paths:
            v = gp(obj, p)
            if v is not None and not isinstance(v, (dict, list)):
                try:
                    return float(v)
                except (ValueError, TypeError):
                    pass
    return default

da = int(pf([b, s], ["dest_a.records", "dest_a_events", "dest_a.events", "destinations.clickhouse.records", "destinations.clickhouse.events"]))
db = int(pf([b, s], ["dest_b.records", "dest_b_events", "dest_b.events", "destinations.splunk_hec.records", "destinations.splunk_hec.events"]))
in_ev = int(pf([b], ["total_sent", "in_events", "total_events_sent", "events_sent", "total_records_sent"]))
deps = pf([b], ["delivered_eps", "delivered_events_per_sec", "sustained_delivered_eps"])
ieps = pf([b], ["ingest_eps", "ingest_events_per_sec", "send_eps"])
leaks = int(pf([b, s], ["raw_pii_leaks", "pii_leaks"]))
lg_max = float(lg.get("max_pct", 0.0))
sk_max = float(sk.get("max_pct", 0.0))
flag = "CPU_OVER_80=true" if (lg_max > 80.0 or sk_max > 80.0) else "OK"
st = b.get("status", "UNKNOWN")
print(
    f"    DONE [{tag}]: status={st}(rc={bench_rc}) delivered={deps:,.0f} ev/s | ingest={ieps:,.0f} ev/s | "
    f"in={in_ev:,} ch={da:,} hec={db:,} | cpu={c.get('cpu_s', 0):.2f}s ram={c.get('peak_ram_mib', 0):.1f}MiB | "
    f"leaks={leaks} | lg_cpu_max={lg_max:.1f}% sink_cpu_max={sk_max:.1f}% ({flag})"
)
PYLINE
    done
  done
done

# 5M-Event --track-seqs Integrity Verification for all 4 configs
log ""
log "==> [SEQ INTEGRITY] Running ${SEQ_CHECK_RECORDS}-event --track-seqs Check (512B) for all 4 configs"
for tool in "${TOOLS[@]}"; do
  unit="seq-${tool//_/-}"
  sq_json="${OUT_DIR}/seq_check/${tool}.bench.json"
  sq_sink="${OUT_DIR}/seq_check/${tool}.sink.json"
  sq_cg="${OUT_DIR}/seq_check/${tool}.cgroup.json"
  sq_met="${OUT_DIR}/seq_check/${tool}.metrics.txt"

  log ">>> [seq_check:${tool}] Running ${SEQ_CHECK_RECORDS} mixed events with --track-seqs..."
  start_sut_tool "$tool" "$unit"
  ssh -n $SSH_OPTS "ec2-user@${LG_PUB}" "curl -fsS -X POST 'http://${SINK_PRIV}:4319/_bench_reset' >/dev/null"
  start_cpu_mon "$LG_PUB"   "seq_${tool}_lg"
  start_cpu_mon "$SINK_PUB" "seq_${tool}_sink"

  SEQ_RC=0
  ssh $SSH_OPTS "ec2-user@${LG_PUB}" \
    "/home/ec2-user/hallow-benchgen --mode mixed-load \
      --syslog-target '${SUT_PRIV}:6514' \
      --hec-target 'http://${SUT_PRIV}:8088/services/collector/event' \
      --auth-header 'Splunk bench-hec' \
      --sink-url 'http://${SINK_PRIV}:4319' \
      --dest-a clickhouse --dest-b splunk_hec \
      --log-records '${SEQ_CHECK_RECORDS}' \
      --track-seqs \
      --event-bytes 512 \
      --logs-per-batch 250 \
      --concurrency 16 \
      --sink-timeout-secs 300" \
    > "$sq_json" || SEQ_RC=$?
  log "    [seq_check:${tool}] finished (rc=${SEQ_RC})"

  ssh -n $SSH_OPTS "ec2-user@${LG_PUB}" "curl -fsS 'http://${SINK_PRIV}:4319/_bench_stats'" > "$sq_sink"
  stop_cpu_mon "$LG_PUB"   "seq_${tool}_lg"   "${OUT_DIR}/timeseries/seq_${tool}_loadgen_cpu"
  stop_cpu_mon "$SINK_PUB" "seq_${tool}_sink" "${OUT_DIR}/timeseries/seq_${tool}_sink_cpu"
  stop_sut_tool_and_collect "$tool" "$unit" "$sq_cg" "$sq_met"
done

# Stop dedicated SINK cleanly
ssh -n $SSH_OPTS "ec2-user@${SINK_PUB}" "sudo systemctl stop hallow-bench-sink.service >/dev/null 2>&1 || true"

# Aggregate all runs into commit-ready metadata.json, summary.json, and summary.md
log ""
log "==> Generating Commit-Ready Aggregates -> ${OUT_DIR}/summary.json & ${OUT_DIR}/summary.md"
python3 - "$OUT_DIR" "$RUN_ID" "$AWS_REGION" "$SUBNET_AZ" "$INSTANCE_TYPE" "$AMI_ID" "$PLACEMENT_MODE" \
  "$SIZES" "$DURATION_SECS" "$REPEATS" "$SEQ_CHECK_RECORDS" "$INSTANCE_HOURLY_USD" \
  "$GIT_SHA" "$GIT_BRANCH" "$GIT_DIRTY" "$TOOLS_CSV" <<'PYAGG'
import json
import os
import statistics
import sys

(
    out_dir, run_id, region, az, itype, ami_id, placement_mode,
    sizes_s, duration_s, repeats_s, seq_records_s, hourly_usd_s,
    git_sha, git_branch, git_dirty_s, tools_csv,
) = sys.argv[1:17]

sizes = [int(x) for x in sizes_s.split()]
duration_secs = int(duration_s)
repeats = int(repeats_s)
seq_records = int(seq_records_s)
hourly_usd = float(hourly_usd_s)
tools = [t.strip() for t in tools_csv.split(",") if t.strip()]

env_meta = {}
meta_txt = os.path.join(out_dir, "env-meta.txt")
if os.path.exists(meta_txt):
    with open(meta_txt, encoding="utf-8") as f:
        for line in f:
            if "=" in line:
                k, v = line.strip().split("=", 1)
                env_meta[k] = v

def gp(obj, path):
    cur = obj
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur

def pick_num(objs, paths, default=0.0):
    for obj in objs:
        if not isinstance(obj, dict):
            continue
        for p in paths:
            v = gp(obj, p)
            if v is not None and not isinstance(v, (dict, list)):
                try:
                    return float(v)
                except (ValueError, TypeError):
                    pass
    return default

def load_json(path):
    if not os.path.exists(path):
        return {}
    with open(path, encoding="utf-8") as f:
        return json.load(f)

def stats_mmm(vals):
    if not vals:
        return {"median": 0.0, "min": 0.0, "max": 0.0}
    return {
        "median": round(float(statistics.median(vals)), 4),
        "min": round(float(min(vals)), 4),
        "max": round(float(max(vals)), 4),
    }

# 1. Parse direct-sink-check
direct_raw = load_json(os.path.join(out_dir, "direct_sink_check.json"))
direct_lg_cpu = load_json(os.path.join(out_dir, "timeseries", "direct_sink_check_loadgen_cpu.json"))
direct_sk_cpu = load_json(os.path.join(out_dir, "timeseries", "direct_sink_check_sink_cpu.json"))
direct_eps = pick_num(
    [direct_raw],
    [
        "direct_eps", "delivered_eps", "sink_eps",
        "throughput_events_per_sec", "throughput_records_per_sec",
        "events_per_sec", "records_per_sec",
    ],
    0.0,
)
if direct_eps <= 0.0:
    d_rec = pick_num([direct_raw], ["sink_received_records", "delivered_events", "records_delivered", "events_delivered"], 0.0)
    d_sec = pick_num([direct_raw], ["elapsed_s", "duration_secs"], 0.0)
    if d_sec <= 0.0:
        d_sec = pick_num([direct_raw], ["elapsed_ms", "delivered_wall_ms"], 0.0) / 1000.0
    if d_sec > 0.0:
        direct_eps = d_rec / d_sec

# 2. Parse all timed runs
raw_runs = []
grouped = {}
max_router_output_eps = 0.0

for size in sizes:
    for tool in tools:
        grouped[(size, tool)] = []
        for r in range(1, repeats + 1):
            tag = f"s{size}_{tool}_r{r}"
            b = load_json(os.path.join(out_dir, "runs", f"{tag}.bench.json"))
            s = load_json(os.path.join(out_dir, "runs", f"{tag}.sink.json"))
            c = load_json(os.path.join(out_dir, "runs", f"{tag}.cgroup.json"))
            lg = load_json(os.path.join(out_dir, "timeseries", f"{tag}_loadgen_cpu.json"))
            sk = load_json(os.path.join(out_dir, "timeseries", f"{tag}_sink_cpu.json"))

            in_events = int(pick_num([b], ["total_sent", "in_events", "total_events_sent", "events_sent", "total_records_sent", "sent_events"]))
            in_bytes = int(pick_num([b], ["total_input_bytes", "in_bytes", "total_bytes_sent", "input_bytes", "bytes_sent"]))
            dest_a_events = int(pick_num([b, s], [
                "dest_a.records", "dest_a_events", "dest_a.events",
                "destinations.clickhouse.records", "destinations.clickhouse.events",
                "sink.destinations.clickhouse.records", "sink.destinations.clickhouse.events",
            ]))
            dest_b_events = int(pick_num([b, s], [
                "dest_b.records", "dest_b_events", "dest_b.events",
                "destinations.splunk_hec.records", "destinations.splunk_hec.events",
                "sink.destinations.splunk_hec.records", "sink.destinations.splunk_hec.events",
            ]))
            delivered_wall_s = pick_num([b], ["delivered_wall_s", "delivery_elapsed_s"], 0.0)
            if delivered_wall_s <= 0.0:
                delivered_wall_s = pick_num([b], ["delivered_elapsed_ms", "delivered_wall_ms", "delivery_elapsed_ms", "elapsed_ms"], 0.0) / 1000.0
            if delivered_wall_s <= 0.0:
                delivered_wall_s = float(duration_secs)

            send_wall_s = pick_num([b], ["send_wall_s", "ingest_wall_s"], 0.0)
            if send_wall_s <= 0.0:
                send_wall_s = pick_num([b], ["ingest_elapsed_ms", "send_wall_ms", "ingest_wall_ms", "elapsed_ms"], 0.0) / 1000.0
            if send_wall_s <= 0.0:
                send_wall_s = delivered_wall_s

            delivered_eps = pick_num([b], ["delivered_eps", "delivered_events_per_sec", "sustained_delivered_eps", "effective_delivered_eps"], 0.0)
            if delivered_eps <= 0.0 and delivered_wall_s > 0.0:
                delivered_eps = min(dest_a_events, dest_b_events) / delivered_wall_s

            ingest_eps = pick_num([b], ["ingest_eps", "ingest_events_per_sec", "send_eps", "throughput_events_per_sec"], 0.0)
            if ingest_eps <= 0.0 and send_wall_s > 0.0:
                ingest_eps = in_events / send_wall_s

            avg_input_bytes = pick_num([b], ["avg_input_bytes", "mean_event_bytes", "avg_event_bytes"], 0.0)
            if avg_input_bytes <= 0.0:
                avg_input_bytes = (float(in_bytes) / float(in_events)) if in_events > 0 and in_bytes > 0 else float(size)

            missing_a = int(pick_num([b], ["missing_dest_a"], -1.0))
            missing_b = int(pick_num([b], ["missing_dest_b"], -1.0))
            if missing_a >= 0 or missing_b >= 0:
                loss_events = max(max(0, missing_a), max(0, missing_b))
            else:
                loss_events = int(pick_num([b], ["loss_events", "dropped_events", "missing_events"], -1.0))
                if loss_events < 0:
                    loss_events = max(0, in_events - min(dest_a_events, dest_b_events))

            retries = int(pick_num([b], ["retries", "backpressure_retries", "http_retries"], 0.0))
            failed_requests = int(
                pick_num([b], ["failed_requests", "failed_sends", "errors"], 0.0)
                + pick_num([b], ["failed_connections"], 0.0)
            )
            raw_pii_leaks = int(pick_num([b, s], ["raw_pii_leaks", "pii_leaks", "sink.raw_pii_leaks"], 0.0))

            cpu_s = float(c.get("cpu_s", 0.0))
            peak_ram_mib = float(c.get("peak_ram_mib", 0.0))
            oom_kill = int(c.get("oom_kill", 0))
            lg_cpu_max = float(lg.get("max_pct", 0.0))
            sk_cpu_max = float(sk.get("max_pct", 0.0))
            cpu_over_80 = (lg_cpu_max > 80.0) or (sk_cpu_max > 80.0)

            # Delivered-based $/TB on actual input bytes (1 decimal TB = 10^12 bytes)
            delivered_input_bps = delivered_eps * avg_input_bytes
            usd_per_tb = ((1e12 / delivered_input_bps) / 3600.0) * hourly_usd if delivered_input_bps > 0.0 else 0.0

            # Total combined router output EPS hitting SINK across both destinations
            router_output_eps = (dest_a_events + dest_b_events) / delivered_wall_s if delivered_wall_s > 0.0 else (2.0 * delivered_eps)
            if router_output_eps > max_router_output_eps:
                max_router_output_eps = router_output_eps

            rec = {
                "tag": tag,
                "size_bytes": size,
                "tool": tool,
                "round": r,
                "delivered_eps": round(delivered_eps, 2),
                "ingest_eps": round(ingest_eps, 2),
                "avg_input_bytes": round(avg_input_bytes, 2),
                "in_events": in_events,
                "in_bytes": in_bytes,
                "dest_a_events": dest_a_events,
                "dest_b_events": dest_b_events,
                "loss_events": loss_events,
                "retries": retries,
                "failed_requests": failed_requests,
                "raw_pii_leaks": raw_pii_leaks,
                "delivered_wall_s": round(delivered_wall_s, 4),
                "cpu_s": round(cpu_s, 4),
                "peak_ram_mib": round(peak_ram_mib, 2),
                "oom_kill": oom_kill,
                "loadgen_cpu_max_pct": round(lg_cpu_max, 2),
                "sink_cpu_max_pct": round(sk_cpu_max, 2),
                "cpu_over_80": cpu_over_80,
                "cpu_flag": "WARN_CPU_OVER_80" if cpu_over_80 else "OK",
                "usd_per_tb": round(usd_per_tb, 4),
            }
            raw_runs.append(rec)
            grouped[(size, tool)].append(rec)

# 3. Aggregate median/min/max per (size, tool)
aggregates = []
agg_lookup = {}
for size in sizes:
    for tool in tools:
        items = grouped[(size, tool)]
        any_cpu_over = any(x["cpu_over_80"] for x in items)
        any_oom = sum(x["oom_kill"] for x in items)
        total_leaks = sum(x["raw_pii_leaks"] for x in items)
        agg = {
            "size_bytes": size,
            "tool": tool,
            "repeats": len(items),
            "delivered_eps": stats_mmm([x["delivered_eps"] for x in items]),
            "ingest_eps": stats_mmm([x["ingest_eps"] for x in items]),
            "avg_input_bytes": stats_mmm([x["avg_input_bytes"] for x in items]),
            "in_events": stats_mmm([x["in_events"] for x in items]),
            "dest_a_events": stats_mmm([x["dest_a_events"] for x in items]),
            "dest_b_events": stats_mmm([x["dest_b_events"] for x in items]),
            "loss_events": stats_mmm([x["loss_events"] for x in items]),
            "retries": stats_mmm([x["retries"] for x in items]),
            "failed_requests": stats_mmm([x["failed_requests"] for x in items]),
            "raw_pii_leaks_total": total_leaks,
            "cpu_s": stats_mmm([x["cpu_s"] for x in items]),
            "peak_ram_mib": stats_mmm([x["peak_ram_mib"] for x in items]),
            "loadgen_cpu_max_pct": stats_mmm([x["loadgen_cpu_max_pct"] for x in items]),
            "sink_cpu_max_pct": stats_mmm([x["sink_cpu_max_pct"] for x in items]),
            "cpu_over_80": any_cpu_over,
            "cpu_flag": "WARN_CPU_OVER_80" if any_cpu_over else "OK",
            "oom_kills_total": any_oom,
            "usd_per_tb": stats_mmm([x["usd_per_tb"] for x in items]),
        }
        aggregates.append(agg)
        agg_lookup[(size, tool)] = agg

# 4. Parse 5M --track-seqs integrity runs
seq_results = []
for tool in tools:
    b = load_json(os.path.join(out_dir, "seq_check", f"{tool}.bench.json"))
    s = load_json(os.path.join(out_dir, "seq_check", f"{tool}.sink.json"))
    c = load_json(os.path.join(out_dir, "seq_check", f"{tool}.cgroup.json"))
    in_ev = int(pick_num([b], ["total_sent", "in_events", "total_events_sent", "events_sent", "total_records_sent"], float(seq_records)))
    leaks = int(pick_num([b, s], ["raw_pii_leaks", "pii_leaks", "sink.raw_pii_leaks"], 0.0))

    da_uniq = int(pick_num([b, s], [
        "dest_a.unique_seqs", "dest_a_unique_seqs", "destinations.clickhouse.unique_seqs",
        "seqs.clickhouse.unique_seqs", "seqs.clickhouse.unique",
    ]))
    da_miss = int(pick_num([b, s], [
        "dest_a.missing_seqs", "dest_a_missing_seqs", "destinations.clickhouse.missing_seqs",
        "seqs.clickhouse.missing_seqs", "seqs.clickhouse.missing",
    ], -1.0))
    if da_miss < 0:
        da_miss = max(0, in_ev - da_uniq)
    da_dup = int(pick_num([b, s], [
        "dest_a.duplicate_seqs", "dest_a_duplicate_seqs", "destinations.clickhouse.duplicate_seqs",
        "seqs.clickhouse.duplicate_seqs", "seqs.clickhouse.duplicates",
    ]))

    db_uniq = int(pick_num([b, s], [
        "dest_b.unique_seqs", "dest_b_unique_seqs", "destinations.splunk_hec.unique_seqs",
        "seqs.splunk_hec.unique_seqs", "seqs.splunk_hec.unique",
    ]))
    db_miss = int(pick_num([b, s], [
        "dest_b.missing_seqs", "dest_b_missing_seqs", "destinations.splunk_hec.missing_seqs",
        "seqs.splunk_hec.missing_seqs", "seqs.splunk_hec.missing",
    ], -1.0))
    if db_miss < 0:
        db_miss = max(0, in_ev - db_uniq)
    db_dup = int(pick_num([b, s], [
        "dest_b.duplicate_seqs", "dest_b_duplicate_seqs", "destinations.splunk_hec.duplicate_seqs",
        "seqs.splunk_hec.duplicate_seqs", "seqs.splunk_hec.duplicates",
    ]))

    seq_results.append({
        "tool": tool,
        "in_events": in_ev,
        "dest_a_clickhouse": {"unique_seqs": da_uniq, "missing_seqs": da_miss, "duplicate_seqs": da_dup},
        "dest_b_splunk_hec": {"unique_seqs": db_uniq, "missing_seqs": db_miss, "duplicate_seqs": db_dup},
        "raw_pii_leaks": leaks,
        "cpu_s": float(c.get("cpu_s", 0.0)),
        "peak_ram_mib": float(c.get("peak_ram_mib", 0.0)),
    })

direct_ratio = (direct_eps / max_router_output_eps) if max_router_output_eps > 0.0 else 0.0
direct_pass = direct_eps >= (2.0 * max_router_output_eps)

metadata = {
    "suite": "mixed-delivered",
    "run_id": run_id,
    "git_sha": git_sha,
    "git_branch": git_branch,
    "git_dirty_files": int(git_dirty_s),
    "aws_region": region,
    "availability_zone": az,
    "topology": f"3x {itype} (LOADGEN + SUT + SINK)",
    "placement": placement_mode,
    "ami_id": ami_id,
    "instance_hourly_usd": hourly_usd,
    "sizes_bytes": sizes,
    "duration_secs": duration_secs,
    "repeats": repeats,
    "seq_check_records": seq_records,
    "env": env_meta,
}

with open(os.path.join(out_dir, "metadata.json"), "w", encoding="utf-8") as f:
    json.dump(metadata, f, indent=2)

failed_runs = []
for r in raw_runs:
    rc_path = os.path.join(out_dir, "runs", f"{r['tag']}.rc")
    rc_val = int(open(rc_path).read().strip()) if os.path.exists(rc_path) else 0
    r["rc"] = rc_val
    reasons = []
    if rc_val != 0:
        reasons.append(f"rc={rc_val}")
    if str(r.get("status", "PASS")).upper() != "PASS":
        reasons.append(f"status={r.get('status')}")
    if r.get("loss_events", 0) > 0:
        reasons.append(f"loss={r['loss_events']:,}")
    if r.get("raw_pii_leaks", 0) > 0:
        reasons.append(f"pii_leaks={r['raw_pii_leaks']}")
    if r.get("oom_kill", 0) > 0:
        reasons.append(f"oom_kill={r['oom_kill']}")
    if r.get("cpu_over_80"):
        reasons.append(f"cpu_over_80(lg={r['loadgen_cpu_max_pct']:.1f}%,sink={r['sink_cpu_max_pct']:.1f}%)")
    if reasons:
        failed_runs.append({"tag": r["tag"], "size": r["size_bytes"], "tool": r["tool"], "reasons": reasons})

summary = {
    "metadata": metadata,
    "direct_sink_check": {
        "direct_eps": round(direct_eps, 2),
        "max_router_output_eps": round(max_router_output_eps, 2),
        "headroom_ratio": round(direct_ratio, 2),
        "pass_2x_headroom": direct_pass,
        "loadgen_cpu_max_pct": direct_lg_cpu.get("max_pct", 0.0),
        "sink_cpu_max_pct": direct_sk_cpu.get("max_pct", 0.0),
    },
    "aggregates": aggregates,
    "seq_integrity": seq_results,
    "failed_runs": failed_runs,
    "runs": raw_runs,
}

with open(os.path.join(out_dir, "summary.json"), "w", encoding="utf-8") as f:
    json.dump(summary, f, indent=2)

def fmt_mmm(d, fmt="{:,.0f}"):
    return f"{fmt.format(d['median'])} ({fmt.format(d['min'])}–{fmt.format(d['max'])})"

lines = []
lines.append("# Mixed-Pipeline Delivered-Throughput AWS EC2 Shootout")
lines.append("")
lines.append("## Environment & Methodology")
lines.append(f"- **Run ID:** `{run_id}` | **Git Commit:** `{git_sha}` (`{git_branch}`, dirty=`{git_dirty_s}`)")
lines.append(f"- **Topology:** `3x {itype}` (8 vCPU Graviton3 ARM64, 16 GiB RAM) — dedicated `LOADGEN`, `SUT`, and `SINK` (`{placement_mode}`, `{region}`, AMI `{ami_id}`)")
lines.append(f"- **Kernel / CPU:** `{env_meta.get('KERNEL', 'unknown')}` | `{env_meta.get('CPU', 'unknown').strip()}`")
lines.append(f"- **Matrix:** Sizes `{sizes}` bytes × `{repeats}` rotated rounds × `{duration_secs}s` sustained per run (fresh `systemd-run` cgroup `MemoryMax=14G`, `MemorySwapMax=0`, `/_bench_reset` per run)")
lines.append(f"- **Compute Pricing Basis:** `c7g.2xlarge` On-Demand `${hourly_usd:.3f}/hr` (`{region}`), delivered-based on actual measured input bytes (`1 TB = 10^12 bytes`)")
lines.append("- **Versions:**")
lines.append(f"  - **Hallow:** `{env_meta.get('HALLOW_VERSION', 'unknown')}` (`{int(env_meta.get('HALLOW_BYTES', '0')) / 1048576.0:.2f} MiB`)")
lines.append(f"  - **Vector:** `{env_meta.get('VECTOR_VERSION', 'unknown')}` (`{int(env_meta.get('VECTOR_BYTES', '0')) / 1048576.0:.2f} MiB`)")
lines.append(f"  - **Cribl Stream:** `{env_meta.get('CRIBL_VERSION', 'unknown')}`")
lines.append("")
lines.append("## Direct Sink Capacity Verification (SINK Not Bottleneck)")
lines.append(f"- **Direct SINK Throughput (`512B`, 10s, 16 conn):** `{direct_eps:,.0f} ev/s` (LOADGEN max CPU `{direct_lg_cpu.get('max_pct', 0.0):.1f}%`, SINK max CPU `{direct_sk_cpu.get('max_pct', 0.0):.1f}%`)")
lines.append(f"- **Max Router Combined Output EPS:** `{max_router_output_eps:,.0f} ev/s` -> **Headroom Ratio:** `{direct_ratio:.2f}x` (`>= 2.0x` gate: **{'PASS' if direct_pass else 'FAIL'}**)")
lines.append("")

for size in sizes:
    lines.append(f"## Event Size: `{size} B` — Median (Min–Max) across `{repeats}` Rotated Rounds (`{duration_secs}s` each)")
    lines.append("")
    lines.append("| Config | Delivered EPS (Headline) | Ingest EPS | Avg Input (B) | In Events (med) | Dest A ClickHouse (med) | Dest B Splunk HEC (med) | Loss (med / worst) | Retries (med) | Failed Reqs (med) | PII Leaks | CPU (s) | Peak RAM (MiB) | LG / SINK CPU Max (%) | CPU Flag | `$/TB` (Delivered) |")
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|---:|")
    for tool in tools:
        a = agg_lookup[(size, tool)]
        lines.append(
            f"| `{tool}` | **{fmt_mmm(a['delivered_eps'])}** | {fmt_mmm(a['ingest_eps'])} | "
            f"{a['avg_input_bytes']['median']:.1f} | {int(a['in_events']['median']):,} | "
            f"{int(a['dest_a_events']['median']):,} | {int(a['dest_b_events']['median']):,} | "
            f"{int(a['loss_events']['median']):,} / **{int(a['loss_events']['max']):,}** | {int(a['retries']['median']):,} | "
            f"{int(a['failed_requests']['median']):,} | {a['raw_pii_leaks_total']} | "
            f"{fmt_mmm(a['cpu_s'], '{:.2f}')} | {fmt_mmm(a['peak_ram_mib'], '{:.1f}')} | "
            f"{a['loadgen_cpu_max_pct']['max']:.1f}% / {a['sink_cpu_max_pct']['max']:.1f}% | `{a['cpu_flag']}` | "
            f"`${a['usd_per_tb']['median']:.3f}` (`${a['usd_per_tb']['min']:.3f}`–`${a['usd_per_tb']['max']:.3f}`) |"
        )
    lines.append("")

lines.append("## Failed / Flagged Runs")
lines.append("")
if not failed_runs:
    lines.append("- None (all timed runs passed with 0 loss, 0 PII leaks, 0 OOMs, and loadgen/sink CPU <= 80%).")
else:
    for fr in failed_runs:
        lines.append(f"- `{fr['tag']}` (`{fr['tool']}`, `{fr['size']}B`): {', '.join(fr['reasons'])}")
lines.append("")

lines.append("## Apples-to-Apples JSON Comparison (`hallow_json` vs `vector` & optional `cribl`)")
lines.append("")
lines.append("> All `x faster` headline ratios compare **`hallow_json`** (`ClickHouse JSONEachRow` + `Splunk HEC JSON`) against `vector` (and `cribl` when `INCLUDE_CRIBL=1`). `hallow_rowbinary` (`ClickHouse RowBinary`) is reported separately below.")
lines.append("")
lines.append("| Size | `hallow_json` Med Delivered EPS | vs `vector` (Speedup / RAM / `$/TB`) | vs `cribl` (Speedup / RAM / `$/TB`) | `hallow_rowbinary` Med Delivered EPS (Separate) |")
lines.append("|---:|---:|---|---|---:|")
for size in sizes:
    hj = agg_lookup[(size, "hallow_json")]
    hr = agg_lookup[(size, "hallow_rowbinary")]
    vc = agg_lookup[(size, "vector")]
    cr = agg_lookup.get((size, "cribl"))
    def ratio_str(a, b):
        return f"{a / b:.2f}x" if b > 0 else "n/a"
    v_sp = ratio_str(hj["delivered_eps"]["median"], vc["delivered_eps"]["median"])
    v_ram = ratio_str(vc["peak_ram_mib"]["median"], hj["peak_ram_mib"]["median"])
    v_cost = ratio_str(vc["usd_per_tb"]["median"], hj["usd_per_tb"]["median"])
    if cr is not None:
        c_sp = ratio_str(hj["delivered_eps"]["median"], cr["delivered_eps"]["median"])
        c_ram = ratio_str(cr["peak_ram_mib"]["median"], hj["peak_ram_mib"]["median"])
        c_cost = ratio_str(cr["usd_per_tb"]["median"], hj["usd_per_tb"]["median"])
        cribl_cell = f"{c_sp} faster · {c_ram} less RAM · {c_cost} cheaper"
    else:
        cribl_cell = "skipped (`INCLUDE_CRIBL=0`)"
    lines.append(
        f"| `{size} B` | **{hj['delivered_eps']['median']:,.0f}** | "
        f"{v_sp} faster · {v_ram} less RAM · {v_cost} cheaper | "
        f"{cribl_cell} | "
        f"{hr['delivered_eps']['median']:,.0f} |"
    )
lines.append("")

lines.append(f"## {seq_records:,}-Event `--track-seqs` Delivery Integrity Verification (`512 B`)")
lines.append("")
lines.append("| Config | Sent Events | ClickHouse Unique | ClickHouse Missing | ClickHouse Dupes | Splunk HEC Unique | Splunk HEC Missing | Splunk HEC Dupes | Raw PII Leaks | CPU (s) | Peak RAM (MiB) |")
lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
for sr in seq_results:
    da = sr["dest_a_clickhouse"]
    db = sr["dest_b_splunk_hec"]
    lines.append(
        f"| `{sr['tool']}` | {sr['in_events']:,} | "
        f"{da['unique_seqs']:,} | {da['missing_seqs']:,} | {da['duplicate_seqs']:,} | "
        f"{db['unique_seqs']:,} | {db['missing_seqs']:,} | {db['duplicate_seqs']:,} | "
        f"{sr['raw_pii_leaks']} | {sr['cpu_s']:.2f} | {sr['peak_ram_mib']:.1f} |"
    )
lines.append("")

md_text = "\n".join(lines) + "\n"
with open(os.path.join(out_dir, "summary.md"), "w", encoding="utf-8") as f:
    f.write(md_text)
print(md_text)
if not direct_pass:
    raise SystemExit(
        f"ERROR: Direct sink 2x headroom check FAILED (direct_eps={direct_eps:,.0f}, "
        f"max_router_output_eps={max_router_output_eps:,.0f}, ratio={direct_ratio:.2f}x < 2.0x)!"
    )
PYAGG

log "==> Complete! All commit-ready raw outputs saved to: ${OUT_DIR}"
