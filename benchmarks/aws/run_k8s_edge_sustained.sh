#!/usr/bin/env bash
# Rigorous 2-Node AWS EC2 Sustained (>=60s) Kubernetes Edge Agent Shootout (Task 2)
#
# Topology: 1x c7gd.2xlarge (SUT, 8 vCPU Graviton3 ARM64, 16 GiB RAM, 474 GB local NVMe SSD)
#         + 1x c7g.2xlarge  (SINK, 8 vCPU Graviton3 ARM64, 16 GiB RAM, compiled Rust edge_bench_sink)
#           in the same AZ & VPC subnet on Amazon Linux 2023.
#
# Agents Compared (fresh process + fresh checkpoint dir + cold NVMe page cache per run,
# rotated order across REPEATS rounds under systemd-run MemoryMax=512M, MemorySwapMax=0):
#   1. hallow_edge  (Hallow --profile edge, #![forbid(unsafe_code)] in hallow crate)
#   2. fluent_bit   (Fluent Bit 3.2 official AL2023 ARM64 package / fallback official container ELF)
#   3. vector       (Vector v0.64.0 official ARM64 release binary)
#   4. otelcol      (OpenTelemetry Collector Contrib v0.167.0 official ARM64 release binary)
#
# Key Rigor Properties:
#   - Local NVMe SSD on SUT (/mnt/nvme/var/log/pods/...) so disk read never bottlenecks 60s CRI tailing.
#   - Every agent runs >= 60s to full EOF + sink receipt (default per-agent corpus sizing:
#     Hallow 60M lines ~10.5 GB, Vector 6.5M, OTel 4.6M, Fluent Bit 4.5M; or SAME_CORPUS_ALL=1).
#   - Exact sink-receipt clock separation:
#       startup_ms           = wall time from launch until SINK receives first batch (first_log_us)
#       steady_window_s      = (last_log_us - first_log_us) / 1e6
#       steady_delivered_eps = log_events / steady_window_s
#       total_delivered_eps  = log_events / total_wall_s
#   - 1s /proc/stat CPU monitoring on SINK (flags CPU_OVER_80=true if > 80%) + 1s SUT RAM timeseries.
#   - Saves all raw JSONs, timeseries, configs, versions, git SHA, summary.json, and summary.md into
#     benchmarks/results/raw/k8s-edge-sustained-<run_id>/.
#
# Usage:
#   AWS_REGION=us-east-2 ./benchmarks/aws/run_k8s_edge_sustained.sh
#   AWS_PROFILE=myprofile REPEATS=5 MEM_MAX=512M ./benchmarks/aws/run_k8s_edge_sustained.sh
#
# Strictly tears down ALL temporary AWS resources (EC2, SG, KeyPair) on EXIT/INT/TERM
# and verifies 0 lingering RunId-tagged instances via aws ec2 describe-instances.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT_DIR"

AWS_PROFILE="${AWS_PROFILE:-}"
AWS_REGION="${AWS_REGION:-us-east-2}"
SUT_INSTANCE_TYPE="${SUT_INSTANCE_TYPE:-c7gd.2xlarge}"
SINK_INSTANCE_TYPE="${SINK_INSTANCE_TYPE:-c7g.2xlarge}"
AUTO_TERMINATE_MINS="${AUTO_TERMINATE_MINS:-240}"
VECTOR_VER="${VECTOR_VER:-0.64.0}"
OTEL_VER="${OTEL_VER:-0.167.0}"
FLUENTBIT_VER="${FLUENTBIT_VER:-3.2}"
RUST_TOOLCHAIN="${RUST_TOOLCHAIN:-1.97.1}"
ALLOW_SMALL_SMOKE="${ALLOW_SMALL_SMOKE:-0}"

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

REPEATS="${REPEATS:-5}"
MEM_MAX="${MEM_MAX:-512M}"
RUN_TIMEOUT_S="${RUN_TIMEOUT_S:-300}"
SAME_CORPUS_ALL="${SAME_CORPUS_ALL:-0}"
ALLOW_EBS_FALLBACK="${ALLOW_EBS_FALLBACK:-0}"

# Calculate estimated runtime (4 agents x REPEATS x ~95s + 30m build/corpus/margin) and refuse if >= AUTO_TERMINATE_MINS
EST_WORK_MINS=$(((4 * REPEATS * 95 + 59) / 60))
if [ "$SAME_CORPUS_ALL" = "1" ]; then
  EST_WORK_MINS=$(((4 * REPEATS * RUN_TIMEOUT_S + 59) / 60))
fi
SETUP_AND_MARGIN_MINS=30
EST_TOTAL_MINS=$((EST_WORK_MINS + SETUP_AND_MARGIN_MINS))
if [ "$EST_TOTAL_MINS" -ge "$AUTO_TERMINATE_MINS" ]; then
  echo "ERROR: Estimated run time (${EST_TOTAL_MINS} min = 4 agents x ${REPEATS} repeat(s) + ${SETUP_AND_MARGIN_MINS}m setup/corpus/margin) meets or exceeds AUTO_TERMINATE_MINS=${AUTO_TERMINATE_MINS}." >&2
  echo "       Lower REPEATS or raise AUTO_TERMINATE_MINS." >&2
  exit 2
fi

# Per-agent physical CRI line counts (each MUST be divisible by 10: 8 'F' + 1 'P' + 1 'F' = 9 logical events).
# Every agent receives >= 5,000,000 logical events (>= 5,555,560 physical lines) and sustains >= 60s on NVMe.
HALLOW_CRI_LINES="${HALLOW_CRI_LINES:-60000000}"
FLUENTBIT_CRI_LINES="${FLUENTBIT_CRI_LINES:-12000000}"
VECTOR_CRI_LINES="${VECTOR_CRI_LINES:-6500000}"
OTEL_CRI_LINES="${OTEL_CRI_LINES:-6000000}"

# Preflight runtime guard: refuse to start if estimated duration could exceed AUTO_TERMINATE_MINS.
EST_SECS=$(( 900 + (4 * REPEATS * 95) ))
EST_MINS=$(( (EST_SECS + 59) / 60 ))
if [ "$EST_MINS" -ge "$AUTO_TERMINATE_MINS" ]; then
  echo "ERROR: Estimated runtime (${EST_MINS} min for REPEATS=${REPEATS}) >= AUTO_TERMINATE_MINS (${AUTO_TERMINATE_MINS} min)." >&2
  exit 2
fi

if [ "$SAME_CORPUS_ALL" = "1" ]; then
  FLUENTBIT_CRI_LINES="$HALLOW_CRI_LINES"
  VECTOR_CRI_LINES="$HALLOW_CRI_LINES"
  OTEL_CRI_LINES="$HALLOW_CRI_LINES"
fi

for pair in \
  "HALLOW_CRI_LINES:${HALLOW_CRI_LINES}" \
  "FLUENTBIT_CRI_LINES:${FLUENTBIT_CRI_LINES}" \
  "VECTOR_CRI_LINES:${VECTOR_CRI_LINES}" \
  "OTEL_CRI_LINES:${OTEL_CRI_LINES}"; do
  k="${pair%%:*}"
  v="${pair##*:}"
  if ! [[ "$v" =~ ^[0-9]+$ ]] || [ "$v" -le 0 ] || [ $((v % 10)) -ne 0 ]; then
    echo "ERROR: ${k} (${v}) must be a positive integer divisible by 10" >&2
    exit 2
  fi
  logical_ev=$(( (v / 10) * 9 ))
  if [ "$ALLOW_SMALL_SMOKE" != "1" ] && [ "$logical_ev" -lt 5000000 ]; then
    echo "ERROR: ${k} (${v} lines = ${logical_ev} logical events) is below the 5,000,000-event minimum (set ALLOW_SMALL_SMOKE=1 only for local smoke tests)." >&2
    exit 2
  fi
done

RUN_ID="${RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)-$(openssl rand -hex 3)}"
OUT_DIR="${OUT_DIR:-$ROOT_DIR/benchmarks/results/raw/k8s-edge-sustained-${RUN_ID}}"
mkdir -p "${OUT_DIR}/configs" "${OUT_DIR}/runs" "${OUT_DIR}/timeseries"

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
shutdown -h +${AUTO_TERMINATE_MINS} "Hallow edge benchmark safety auto-terminate timer"
EOF

KEY_NAME="hallow-edge60-${RUN_ID}"
SG_NAME="hallow-edge60-sg-${RUN_ID}"

LOCAL_TMP="$(mktemp -d "/tmp/hallow-edge60-tmp-${RUN_ID}.XXXXXX")"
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
log "==> [1/7] Preflight & Selecting Mutual AZ Subnet for ${SUT_INSTANCE_TYPE} + ${SINK_INSTANCE_TYPE}"
log "========================================================================"
aws_cmd sts get-caller-identity >/dev/null
MY_IP="$(curl -fsS https://checkip.amazonaws.com)/32"
VPC_ID="$(aws_cmd ec2 describe-vpcs --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text)"
SUBNETS_JSON="$(aws_cmd ec2 describe-subnets --filters "Name=vpc-id,Values=${VPC_ID}" --output json)"
OFFERINGS_JSON="$(aws_cmd ec2 describe-instance-type-offerings \
  --location-type availability-zone \
  --filters "Name=instance-type,Values=${SUT_INSTANCE_TYPE},${SINK_INSTANCE_TYPE}" \
  --output json)"

read -r SUBNET_ID SUBNET_AZ < <(python3 - "$SUT_INSTANCE_TYPE" "$SINK_INSTANCE_TYPE" "$SUBNETS_JSON" "$OFFERINGS_JSON" <<'PYAZ'
import json, sys

sut_t, sink_t, sub_raw, off_raw = sys.argv[1:5]
subnets = json.loads(sub_raw).get("Subnets", [])
offerings = json.loads(off_raw).get("InstanceTypeOfferings", [])

sut_azs = {o["Location"] for o in offerings if o.get("InstanceType") == sut_t}
sink_azs = {o["Location"] for o in offerings if o.get("InstanceType") == sink_t}
mutual = sut_azs & sink_azs

chosen = None
for s in sorted(subnets, key=lambda x: x.get("AvailabilityZone", "")):
    if s.get("AvailabilityZone") in mutual:
        chosen = s
        break
if chosen is None and subnets:
    chosen = subnets[0]
if chosen is None:
    raise SystemExit("ERROR: No subnet found in default VPC")
print(chosen["SubnetId"], chosen["AvailabilityZone"])
PYAZ
)

AMI_ID="$(aws_cmd ssm get-parameter --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64 --query 'Parameter.Value' --output text)"
log "    Region=${AWS_REGION} AZ=${SUBNET_AZ} VPC=${VPC_ID} Subnet=${SUBNET_ID} AMI=${AMI_ID}"
log "    Topology: SUT=${SUT_INSTANCE_TYPE} (local NVMe) + SINK=${SINK_INSTANCE_TYPE} | Repeats=${REPEATS} | MemoryMax=${MEM_MAX}"
log "    Corpus lines: hallow=${HALLOW_CRI_LINES} fluent_bit=${FLUENTBIT_CRI_LINES} vector=${VECTOR_CRI_LINES} otelcol=${OTEL_CRI_LINES} (same_corpus_all=${SAME_CORPUS_ALL})"
log "    GitSHA=${GIT_SHA} (branch=${GIT_BRANCH}, dirty_files=${GIT_DIRTY})"
log "    OutDir=${OUT_DIR}"

log "==> [2/7] Creating Ephemeral SSH Key & Locked-Down Security Group"
ssh-keygen -t ed25519 -N "" -f "$KEY_FILE" -q
chmod 600 "$KEY_FILE"
aws_cmd ec2 import-key-pair --key-name "$KEY_NAME" --public-key-material "fileb://${KEY_FILE}.pub" >/dev/null
CREATED_KEY=1

SG_ID="$(aws_cmd ec2 create-security-group \
  --group-name "$SG_NAME" \
  --description "Ephemeral Hallow sustained K8s edge shootout SG ${RUN_ID}" \
  --vpc-id "$VPC_ID" --query 'GroupId' --output text)"
aws_cmd ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 22 --cidr "$MY_IP" >/dev/null
aws_cmd ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 0-65535 --source-group "$SG_ID" >/dev/null
aws_cmd ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol udp --port 0-65535 --source-group "$SG_ID" >/dev/null

log "==> [3/7] Launching 1x ${SUT_INSTANCE_TYPE} (SUT + local NVMe) & 1x ${SINK_INSTANCE_TYPE} (SINK, auto-terminate=${AUTO_TERMINATE_MINS}m)"
SUT_ID="$(aws_cmd ec2 run-instances \
  --image-id "$AMI_ID" --instance-type "$SUT_INSTANCE_TYPE" \
  --key-name "$KEY_NAME" --security-group-ids "$SG_ID" --subnet-id "$SUBNET_ID" \
  --associate-public-ip-address \
  --instance-initiated-shutdown-behavior terminate \
  --user-data "file://${USER_DATA_FILE}" \
  --block-device-mappings '[{"DeviceName":"/dev/xvda","Ebs":{"VolumeSize":32,"VolumeType":"gp3","DeleteOnTermination":true}}]' \
  --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=hallow-edge60-sut-${RUN_ID}},{Key=Project,Value=Hallow},{Key=Suite,Value=k8s-edge-sustained},{Key=Role,Value=sut},{Key=RunId,Value=${RUN_ID}}]" \
  --query 'Instances[0].InstanceId' --output text)"
EC2_IDS+=("$SUT_ID")
printf '%s\n' "$SUT_ID" >> "${OUT_DIR}/launched_instances.txt"

SINK_ID="$(aws_cmd ec2 run-instances \
  --image-id "$AMI_ID" --instance-type "$SINK_INSTANCE_TYPE" \
  --key-name "$KEY_NAME" --security-group-ids "$SG_ID" --subnet-id "$SUBNET_ID" \
  --associate-public-ip-address \
  --instance-initiated-shutdown-behavior terminate \
  --user-data "file://${USER_DATA_FILE}" \
  --block-device-mappings '[{"DeviceName":"/dev/xvda","Ebs":{"VolumeSize":24,"VolumeType":"gp3","DeleteOnTermination":true}}]' \
  --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=hallow-edge60-sink-${RUN_ID}},{Key=Project,Value=Hallow},{Key=Suite,Value=k8s-edge-sustained},{Key=Role,Value=sink},{Key=RunId,Value=${RUN_ID}}]" \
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

log "==> [4/7] Waiting for SSH, uploading repo, and provisioning SINK + SUT in parallel"
wait_ssh "sut"  "$SUT_PUB"  & P1=$!
wait_ssh "sink" "$SINK_PUB" & P2=$!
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

# ---- Provision SINK: compiled multi-threaded Rust edge_bench_sink + 1s /proc/stat CPU monitor ----
ssh $SSH_OPTS "ec2-user@${SINK_PUB}" bash -s "$RUST_TOOLCHAIN" <<'REMOTE_SINK_BUILD' > "${OUT_DIR}/sink-build.log" 2>&1 &
set -euo pipefail
RUST_TOOLCHAIN="$1"
sudo dnf install -y -q gcc make tar gzip python3 >/dev/null
if ! command -v cargo >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain "$RUST_TOOLCHAIN" --profile minimal -q
fi
# shellcheck disable=SC1091
source "$HOME/.cargo/env"

# 1s /proc/stat CPU monitor on SINK
cat > "$HOME/cpu_monitor.py" <<'PY'
#!/usr/bin/env python3
import json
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

mkdir -p "$HOME/edge_bench_sink/src"
cat > "$HOME/edge_bench_sink/Cargo.toml" <<'TOML'
[package]
name = "edge_bench_sink"
version = "0.2.0"
edition = "2021"

[dependencies]
flate2 = { version = "1", default-features = false, features = ["rust_backend"] }

[profile.release]
opt-level = 3
lto = "thin"
codegen-units = 1
TOML

cat > "$HOME/edge_bench_sink/src/main.rs" <<'RUST'
use flate2::read::{GzDecoder, ZlibDecoder};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

struct Stats {
    log_requests: AtomicU64,
    log_bytes: AtomicU64,
    log_raw_bytes: AtomicU64,
    log_events: AtomicU64,
    pii_leaks: AtomicU64,
    email_leaks: AtomicU64,
    cc_leaks: AtomicU64,
    first_log_us: AtomicU64,
    last_log_us: AtomicU64,
    epoch: Mutex<Instant>,
}

impl Stats {
    fn new() -> Self {
        Self {
            log_requests: AtomicU64::new(0),
            log_bytes: AtomicU64::new(0),
            log_raw_bytes: AtomicU64::new(0),
            log_events: AtomicU64::new(0),
            pii_leaks: AtomicU64::new(0),
            email_leaks: AtomicU64::new(0),
            cc_leaks: AtomicU64::new(0),
            first_log_us: AtomicU64::new(u64::MAX),
            last_log_us: AtomicU64::new(0),
            epoch: Mutex::new(Instant::now()),
        }
    }

    fn reset(&self) {
        if let Ok(mut e) = self.epoch.lock() {
            *e = Instant::now();
        }
        self.log_requests.store(0, Ordering::SeqCst);
        self.log_bytes.store(0, Ordering::SeqCst);
        self.log_raw_bytes.store(0, Ordering::SeqCst);
        self.log_events.store(0, Ordering::SeqCst);
        self.pii_leaks.store(0, Ordering::SeqCst);
        self.email_leaks.store(0, Ordering::SeqCst);
        self.cc_leaks.store(0, Ordering::SeqCst);
        self.first_log_us.store(u64::MAX, Ordering::SeqCst);
        self.last_log_us.store(0, Ordering::SeqCst);
    }

    fn elapsed_us(&self) -> u64 {
        match self.epoch.lock() {
            Ok(e) => e.elapsed().as_micros() as u64,
            Err(_) => 0,
        }
    }

    fn to_json(&self) -> String {
        let f_us = self.first_log_us.load(Ordering::Relaxed);
        let first = if f_us == u64::MAX { 0 } else { f_us };
        format!(
            "{{\"log_requests\":{},\"log_bytes\":{},\"log_raw_bytes\":{},\"log_events\":{},\"pii_leaks\":{},\"email_leaks\":{},\"cc_leaks\":{},\"first_log_us\":{},\"last_log_us\":{}}}",
            self.log_requests.load(Ordering::Relaxed),
            self.log_bytes.load(Ordering::Relaxed),
            self.log_raw_bytes.load(Ordering::Relaxed),
            self.log_events.load(Ordering::Relaxed),
            self.pii_leaks.load(Ordering::Relaxed),
            self.email_leaks.load(Ordering::Relaxed),
            self.cc_leaks.load(Ordering::Relaxed),
            first,
            self.last_log_us.load(Ordering::Relaxed),
        )
    }
}

fn count_subslice(haystack: &[u8], needle: &[u8]) -> u64 {
    if needle.is_empty() || haystack.len() < needle.len() {
        return 0;
    }
    let first = needle[0];
    let nlen = needle.len();
    let mut count = 0u64;
    let mut i = 0usize;
    let limit = haystack.len() - nlen;
    while i <= limit {
        if haystack[i] == first && &haystack[i..i + nlen] == needle {
            count += 1;
            i += nlen;
        } else {
            i += 1;
        }
    }
    count
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let b = *buf.get(*pos)?;
        *pos += 1;
        val |= u64::from(b & 0x7f).checked_shl(shift)?;
        if (b & 0x80) == 0 {
            return Some(val);
        }
        shift += 7;
    }
    None
}

fn skip_proto_field(buf: &[u8], pos: &mut usize, wire_type: u64) -> Option<()> {
    match wire_type {
        0 => {
            read_varint(buf, pos)?;
            Some(())
        }
        1 => {
            *pos = pos.checked_add(8)?;
            (*pos <= buf.len()).then_some(())
        }
        2 => {
            let len = read_varint(buf, pos)? as usize;
            *pos = pos.checked_add(len)?;
            (*pos <= buf.len()).then_some(())
        }
        5 => {
            *pos = pos.checked_add(4)?;
            (*pos <= buf.len()).then_some(())
        }
        _ => None,
    }
}

fn count_otlp_protobuf_logs(buf: &[u8]) -> u64 {
    let mut total = 0u64;
    let mut pos = 0usize;
    while pos < buf.len() {
        let Some(tag) = read_varint(buf, &mut pos) else { break };
        let fnum = tag >> 3;
        let wtype = tag & 7;
        if fnum == 1 && wtype == 2 {
            let Some(len) = read_varint(buf, &mut pos) else { break };
            let end = pos.saturating_add(len as usize).min(buf.len());
            let rl = &buf[pos..end];
            pos = end;
            let mut rp = 0usize;
            while rp < rl.len() {
                let Some(rtag) = read_varint(rl, &mut rp) else { break };
                let rf = rtag >> 3;
                let rw = rtag & 7;
                if rf == 2 && rw == 2 {
                    let Some(slen) = read_varint(rl, &mut rp) else { break };
                    let send = rp.saturating_add(slen as usize).min(rl.len());
                    let sl = &rl[rp..send];
                    rp = send;
                    let mut sp = 0usize;
                    while sp < sl.len() {
                        let Some(stag) = read_varint(sl, &mut sp) else { break };
                        let sf = stag >> 3;
                        let sw = stag & 7;
                        if sf == 2 && sw == 2 {
                            total += 1;
                        }
                        if skip_proto_field(sl, &mut sp, sw).is_none() {
                            break;
                        }
                    }
                } else if skip_proto_field(rl, &mut rp, rw).is_none() {
                    break;
                }
            }
        } else if skip_proto_field(buf, &mut pos, wtype).is_none() {
            break;
        }
    }
    total
}

fn count_json_array_items(slice: &[u8]) -> u64 {
    let mut in_str = false;
    let mut esc = false;
    let mut depth = 0usize;
    let mut items = 0u64;
    let mut seen_val = false;
    for &b in slice {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        if depth == 0 {
            if b == b'[' {
                depth = 1;
            } else if !b.is_ascii_whitespace() {
                break;
            }
            continue;
        }
        match b {
            b'"' => {
                if depth == 1 {
                    seen_val = true;
                }
                in_str = true;
            }
            b'{' | b'[' => {
                if depth == 1 {
                    seen_val = true;
                }
                depth += 1;
            }
            b'}' => {
                depth = depth.saturating_sub(1);
            }
            b']' => {
                if depth == 1 {
                    if seen_val {
                        items += 1;
                    }
                    break;
                }
                depth = depth.saturating_sub(1);
            }
            b',' => {
                if depth == 1 {
                    items += 1;
                }
            }
            _ => {
                if depth == 1 && !b.is_ascii_whitespace() {
                    seen_val = true;
                }
            }
        }
    }
    items
}

fn count_top_level_json_objects(slice: &[u8]) -> u64 {
    let mut in_str = false;
    let mut esc = false;
    let mut depth = 0usize;
    let mut objs = 0u64;
    for &b in slice {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' => {
                if depth == 0 {
                    objs += 1;
                }
                depth += 1;
            }
            b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    objs
}

fn count_otlp_json_logs(slice: &[u8]) -> u64 {
    let needle = b"\"logRecords\"";
    let nlen = needle.len();
    let mut total = 0u64;
    let mut i = 0usize;
    while i + nlen < slice.len() {
        if &slice[i..i + nlen] == needle {
            let mut j = i + nlen;
            while j < slice.len() && (slice[j].is_ascii_whitespace() || slice[j] == b':') {
                j += 1;
            }
            if j < slice.len() && slice[j] == b'[' {
                total += count_json_array_items(&slice[j..]);
            }
            i = j;
        } else {
            i += 1;
        }
    }
    total
}

fn count_log_events(content_type: &str, data: &[u8]) -> u64 {
    let mut start = 0usize;
    while start < data.len() && data[start].is_ascii_whitespace() {
        start += 1;
    }
    if start >= data.len() {
        return 0;
    }
    let trimmed = &data[start..];
    if content_type.contains("protobuf") || (trimmed[0] != b'{' && trimmed[0] != b'[' && trimmed[0] == 0x0a) {
        let n = count_otlp_protobuf_logs(data);
        if n > 0 {
            return n;
        }
    }
    if trimmed[0] == b'[' {
        return count_json_array_items(trimmed);
    }
    if trimmed[0] == b'{' {
        let top = count_top_level_json_objects(trimmed);
        if top == 1 && count_subslice(trimmed, b"\"resourceLogs\"") > 0 && count_subslice(trimmed, b"\"logRecords\"") > 0 {
            let n = count_otlp_json_logs(trimmed);
            if n > 0 {
                return n;
            }
        }
        if top > 0 {
            return top;
        }
    }
    trimmed
        .split(|&b| b == b'\n')
        .filter(|line| line.iter().any(|b| !b.is_ascii_whitespace()))
        .count() as u64
}

struct HttpRequest {
    method: String,
    path: String,
    content_type: String,
    content_encoding: String,
    close: bool,
    body: Vec<u8>,
}

fn read_http_request(
    reader: &mut BufReader<TcpStream>,
    writer: &mut TcpStream,
) -> std::io::Result<Option<HttpRequest>> {
    let mut req_line = String::new();
    let n = reader.read_line(&mut req_line)?;
    if n == 0 {
        return Ok(None);
    }
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("/").to_string();
    let version = parts.next().unwrap_or("HTTP/1.1");

    let mut content_len: Option<usize> = None;
    let mut chunked = false;
    let mut content_type = String::new();
    let mut content_encoding = String::new();
    let mut close = version.eq_ignore_ascii_case("HTTP/1.0");
    let mut expect_continue = false;

    loop {
        let mut hline = String::new();
        let hn = reader.read_line(&mut hline)?;
        if hn == 0 || hline == "\r\n" || hline == "\n" {
            break;
        }
        if let Some((k, v)) = hline.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vt = v.trim();
            match kl.as_str() {
                "content-length" => {
                    content_len = vt.parse::<usize>().ok();
                }
                "transfer-encoding" => {
                    if vt.to_ascii_lowercase().contains("chunked") {
                        chunked = true;
                    }
                }
                "content-type" => {
                    content_type = vt.to_ascii_lowercase();
                }
                "content-encoding" => {
                    content_encoding = vt.to_ascii_lowercase();
                }
                "connection" => {
                    let vl = vt.to_ascii_lowercase();
                    if vl.contains("close") {
                        close = true;
                    } else if vl.contains("keep-alive") {
                        close = false;
                    }
                }
                "expect" => {
                    if vt.to_ascii_lowercase().contains("100-continue") {
                        expect_continue = true;
                    }
                }
                _ => {}
            }
        }
    }

    if expect_continue {
        let _ = writer.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
        let _ = writer.flush();
    }

    let mut body = Vec::new();
    if chunked {
        loop {
            let mut sz_line = String::new();
            if reader.read_line(&mut sz_line)? == 0 {
                break;
            }
            let sz_hex = sz_line.trim().split(';').next().unwrap_or("").trim();
            let sz = usize::from_str_radix(sz_hex, 16).unwrap_or(0);
            if sz == 0 {
                loop {
                    let mut tr = String::new();
                    let tn = reader.read_line(&mut tr)?;
                    if tn == 0 || tr == "\r\n" || tr == "\n" {
                        break;
                    }
                }
                break;
            }
            let prev = body.len();
            body.resize(prev + sz, 0);
            reader.read_exact(&mut body[prev..prev + sz])?;
            let mut crlf = [0u8; 2];
            let _ = reader.read_exact(&mut crlf);
        }
    } else if let Some(len) = content_len {
        if len > 0 {
            body.resize(len, 0);
            reader.read_exact(&mut body)?;
        }
    }

    Ok(Some(HttpRequest {
        method,
        path,
        content_type,
        content_encoding,
        close,
        body,
    }))
}

fn write_http_resp(
    writer: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
    close: bool,
) -> std::io::Result<()> {
    let conn = if close { "close" } else { "keep-alive" };
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: {conn}\r\n\r\n",
        body.len()
    );
    writer.write_all(header.as_bytes())?;
    if !body.is_empty() {
        writer.write_all(body)?;
    }
    writer.flush()
}

fn handle_sink_conn(stream: TcpStream, stats: Arc<Stats>) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
    let Ok(mut writer) = stream.try_clone() else { return };
    let mut reader = BufReader::with_capacity(65536, stream);

    loop {
        let req = match read_http_request(&mut reader, &mut writer) {
            Ok(Some(r)) => r,
            _ => break,
        };

        let close = req.close;
        if req.method == "GET" && req.path.starts_with("/stats") {
            let j = stats.to_json();
            if write_http_resp(&mut writer, "200 OK", "application/json", j.as_bytes(), close).is_err() {
                break;
            }
        } else if req.method == "POST" && req.path.starts_with("/reset") {
            stats.reset();
            if write_http_resp(&mut writer, "200 OK", "application/json", b"{\"ok\":true}", close).is_err() {
                break;
            }
        } else if req.method == "HEAD" || (req.method == "GET" && req.path.starts_with("/healthz")) {
            let b = if req.method == "HEAD" { &b""[..] } else { &b"ok"[..] };
            if write_http_resp(&mut writer, "200 OK", "text/plain", b, close).is_err() {
                break;
            }
        } else if req.method == "POST" {
            let raw_len = req.body.len() as u64;
            let mut decoded_buf: Vec<u8> = Vec::new();
            let decoded: &[u8] = if req.content_encoding.contains("gzip") {
                let mut dec = GzDecoder::new(&req.body[..]);
                if dec.read_to_end(&mut decoded_buf).is_ok() {
                    &decoded_buf
                } else {
                    &req.body
                }
            } else if req.content_encoding.contains("deflate") {
                let mut dec = ZlibDecoder::new(&req.body[..]);
                if dec.read_to_end(&mut decoded_buf).is_ok() {
                    &decoded_buf
                } else {
                    &req.body
                }
            } else {
                &req.body
            };

            let now_us = stats.elapsed_us();
            let _ = stats.first_log_us.compare_exchange(
                u64::MAX,
                now_us,
                Ordering::Relaxed,
                Ordering::Relaxed,
            );
            stats.last_log_us.store(now_us, Ordering::Relaxed);

            let e_leaks = count_subslice(decoded, b"corp.example");
            let c_leaks = count_subslice(decoded, b"4111-1111-1111-1111")
                + count_subslice(decoded, b"4111111111111111");
            if e_leaks > 0 {
                stats.email_leaks.fetch_add(e_leaks, Ordering::Relaxed);
            }
            if c_leaks > 0 {
                stats.cc_leaks.fetch_add(c_leaks, Ordering::Relaxed);
            }
            if e_leaks + c_leaks > 0 {
                stats.pii_leaks.fetch_add(e_leaks + c_leaks, Ordering::Relaxed);
            }

            let events = count_log_events(&req.content_type, decoded);
            stats.log_requests.fetch_add(1, Ordering::Relaxed);
            stats.log_raw_bytes.fetch_add(raw_len, Ordering::Relaxed);
            stats.log_bytes.fetch_add(decoded.len() as u64, Ordering::Relaxed);
            stats.log_events.fetch_add(events, Ordering::Relaxed);

            let is_pb = req.content_type.contains("protobuf");
            let resp_ct = if is_pb { "application/x-protobuf" } else { "application/json" };
            let resp_body: &[u8] = if is_pb { b"" } else { b"{}" };
            if write_http_resp(&mut writer, "200 OK", resp_ct, resp_body, close).is_err() {
                break;
            }
        } else if write_http_resp(&mut writer, "200 OK", "text/plain", b"ok", close).is_err() {
            break;
        }

        if close {
            break;
        }
    }
}

fn main() {
    let stats = Arc::new(Stats::new());
    let listener = TcpListener::bind("0.0.0.0:19080").expect("bind 19080");
    eprintln!("edge_bench_sink listening on :19080");
    for stream in listener.incoming().flatten() {
        let s = Arc::clone(&stats);
        thread::spawn(move || handle_sink_conn(stream, s));
    }
}
RUST

cd "$HOME/edge_bench_sink"
cargo build --release --quiet
cp target/release/edge_bench_sink "$HOME/edge_bench_sink_bin"
chmod +x "$HOME/edge_bench_sink_bin"

sudo systemctl stop edge-bench-sink.service >/dev/null 2>&1 || true
sudo systemctl reset-failed edge-bench-sink.service >/dev/null 2>&1 || true
sudo systemd-run --unit=edge-bench-sink --quiet \
  -p LimitNOFILE=131072 -p TasksMax=8192 \
  "$HOME/edge_bench_sink_bin"

for _ in $(seq 1 40); do
  if curl -sf http://127.0.0.1:19080/healthz >/dev/null 2>&1; then break; fi
  sleep 0.1
done
curl -fsS -X POST http://127.0.0.1:19080/reset >/dev/null
echo "SINK_STATS_INIT=$(curl -fsS http://127.0.0.1:19080/stats)"
echo "SINK_UNAME=$(uname -a)"
echo "SINK_BUILD_OK"
REMOTE_SINK_BUILD
SINK_BUILD_PID=$!

# ---- Provision SUT: mount local NVMe, build Hallow + fast Rust CRI generator, install Fluent Bit/Vector/OTel ----
ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash -s \
  "$SINK_PRIV" "$RUST_TOOLCHAIN" "$VECTOR_VER" "$OTEL_VER" "$FLUENTBIT_VER" \
  "$HALLOW_CRI_LINES" "$FLUENTBIT_CRI_LINES" "$VECTOR_CRI_LINES" "$OTEL_CRI_LINES" \
  "$ALLOW_EBS_FALLBACK" <<'REMOTE_SUT_BUILD' | tee "${OUT_DIR}/sut-build.log" | tee -a "$LOG_FILE"
set -euo pipefail
SINK_PRIV="$1"
RUST_TOOLCHAIN="$2"
VECTOR_VER="$3"
OTEL_VER="$4"
FLUENTBIT_VER="$5"
HALLOW_LINES="$6"
FB_LINES="$7"
VEC_LINES="$8"
OTEL_LINES="$9"
ALLOW_EBS_FALLBACK="${10}"

sudo dnf install -y -q gcc gcc-c++ make perl-FindBin perl-IPC-Cmd tar gzip python3 xfsprogs >/dev/null 2>&1 || \
  sudo dnf install -y -q gcc gcc-c++ make perl-FindBin perl-IPC-Cmd tar gzip python3 >/dev/null

# Mount local NVMe instance-store SSD at /mnt/nvme
ROOT_SRC="$(findmnt -no SOURCE /)"
ROOT_DISK="$(lsblk -no PKNAME "$ROOT_SRC" 2>/dev/null | head -n 1 || true)"
NVME_DEV=""
for dev in $(lsblk -dn -o NAME,TYPE | awk '$2=="disk"{print $1}'); do
  if [ "$dev" = "$ROOT_DISK" ]; then
    continue
  fi
  if lsblk -n "/dev/${dev}" | wc -l | grep -qx '1'; then
    NVME_DEV="/dev/${dev}"
    break
  fi
done

if [ -n "$NVME_DEV" ]; then
  if command -v mkfs.xfs >/dev/null 2>&1; then
    sudo mkfs.xfs -f -q "$NVME_DEV"
    NVME_FS="xfs"
  else
    sudo mkfs.ext4 -F -q "$NVME_DEV"
    NVME_FS="ext4"
  fi
  sudo mkdir -p /mnt/nvme
  sudo mount -o noatime "$NVME_DEV" /mnt/nvme
  sudo chown -R ec2-user:ec2-user /mnt/nvme
  echo "NVME_MOUNTED=1"
  echo "NVME_DEVICE=${NVME_DEV}"
  echo "NVME_FS=${NVME_FS}"
  echo "NVME_SIZE_BYTES=$(lsblk -bdn -o SIZE "$NVME_DEV")"
elif [ "$ALLOW_EBS_FALLBACK" = "1" ]; then
  sudo mkdir -p /mnt/nvme
  sudo chown -R ec2-user:ec2-user /mnt/nvme
  echo "NVME_MOUNTED=0"
  echo "NVME_DEVICE=ebs_fallback"
  echo "NVME_FS=ebs"
  echo "NVME_SIZE_BYTES=0"
else
  echo "ERROR: Local NVMe instance store not found on SUT (lsblk output below):" >&2
  lsblk -o NAME,SIZE,TYPE,MOUNTPOINT >&2
  exit 1
fi

if ! command -v cargo >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain "$RUST_TOOLCHAIN" --profile minimal -q
fi
# shellcheck disable=SC1091
source "$HOME/.cargo/env"

mkdir -p "$HOME/hallow-src" "$HOME/bin" "$HOME/configs" "$HOME/downloads"
tar -xzf /tmp/hallow-src.tar.gz -C "$HOME/hallow-src"
rm -f /tmp/hallow-src.tar.gz

# 1. Build Hallow release binary in parallel
(
  cd "$HOME/hallow-src"
  cargo build --release --bin hallow --quiet
  cp target/release/hallow "$HOME/bin/hallow"
  chmod +x "$HOME/bin/hallow"
) > /tmp/build-hallow.log 2>&1 &
PID_HALLOW=$!

# 2. Download official ARM64 Vector
(
  mkdir -p "$HOME/downloads/vector"
  cd "$HOME/downloads/vector"
  if ! curl -fsSL -o vector.tar.gz "https://github.com/vectordotdev/vector/releases/download/v${VECTOR_VER}/vector-${VECTOR_VER}-aarch64-unknown-linux-gnu.tar.gz"; then
    VECTOR_VER="0.45.0"
    curl -fsSL -o vector.tar.gz "https://github.com/vectordotdev/vector/releases/download/v${VECTOR_VER}/vector-${VECTOR_VER}-aarch64-unknown-linux-gnu.tar.gz"
  fi
  tar -xzf vector.tar.gz
  VBIN="$(find . -type f -name vector | head -n 1)"
  cp "$VBIN" "$HOME/bin/vector"
  chmod +x "$HOME/bin/vector"
) > /tmp/build-vector.log 2>&1 &
PID_VECTOR=$!

# 3. Download official ARM64 OpenTelemetry Collector Contrib
(
  mkdir -p "$HOME/downloads/otelcol"
  cd "$HOME/downloads/otelcol"
  if ! curl -fsSL -o otelcol.tar.gz "https://github.com/open-telemetry/opentelemetry-collector-releases/releases/download/v${OTEL_VER}/otelcol-contrib_${OTEL_VER}_linux_arm64.tar.gz"; then
    OTEL_VER="0.120.0"
    curl -fsSL -o otelcol.tar.gz "https://github.com/open-telemetry/opentelemetry-collector-releases/releases/download/v${OTEL_VER}/otelcol-contrib_${OTEL_VER}_linux_arm64.tar.gz"
  fi
  tar -xzf otelcol.tar.gz
  OBIN="$(find . -type f -name otelcol-contrib | head -n 1)"
  cp "$OBIN" "$HOME/bin/otelcol-contrib"
  chmod +x "$HOME/bin/otelcol-contrib"
) > /tmp/build-otelcol.log 2>&1 &
PID_OTEL=$!

# 4. Install Fluent Bit 3.2 (official AL2023 ARM64 RPM, fallback container ELF)
(
  set -e
  FB_OK=0
  sudo tee /etc/yum.repos.d/fluent-bit.repo >/dev/null <<'REPO'
[fluent-bit]
name = Fluent Bit
baseurl = https://packages.fluentbit.io/amazonlinux/2023/
gpgcheck = 1
repo_gpgcheck = 0
gpgkey = https://packages.fluentbit.io/fluentbit.key
enabled = 1
REPO
  sudo rpm --import https://packages.fluentbit.io/fluentbit.key >/dev/null 2>&1 || true
  if sudo dnf install -y -q "fluent-bit-${FLUENTBIT_VER}*" >/dev/null 2>&1 || sudo dnf install -y -q fluent-bit >/dev/null 2>&1; then
    if [ -x /opt/fluent-bit/bin/fluent-bit ] && /opt/fluent-bit/bin/fluent-bit --version >/dev/null 2>&1; then
      ln -sf /opt/fluent-bit/bin/fluent-bit "$HOME/bin/fluent-bit"
      echo "/opt/fluent-bit/bin/fluent-bit" > "$HOME/downloads/fb_elf.path"
      FB_OK=1
    fi
  fi

  if [ "$FB_OK" -ne 1 ]; then
    sudo tee /etc/yum.repos.d/fluent-bit.repo >/dev/null <<'REPO2'
[fluent-bit]
name = Fluent Bit
baseurl = https://packages.fluentbit.io/amazonlinux/2023/$basearch/
gpgcheck = 0
enabled = 1
REPO2
    if sudo dnf install -y -q "fluent-bit-${FLUENTBIT_VER}*" >/dev/null 2>&1 || sudo dnf install -y -q fluent-bit >/dev/null 2>&1; then
      if [ -x /opt/fluent-bit/bin/fluent-bit ] && /opt/fluent-bit/bin/fluent-bit --version >/dev/null 2>&1; then
        ln -sf /opt/fluent-bit/bin/fluent-bit "$HOME/bin/fluent-bit"
        echo "/opt/fluent-bit/bin/fluent-bit" > "$HOME/downloads/fb_elf.path"
        FB_OK=1
      fi
    fi
  fi

  if [ "$FB_OK" -ne 1 ]; then
    sudo dnf install -y -q docker >/dev/null
    sudo systemctl start docker
    IMG="cr.fluentbit.io/fluent/fluent-bit:${FLUENTBIT_VER}"
    sudo docker pull -q "$IMG" >/dev/null || { IMG="fluent/fluent-bit:${FLUENTBIT_VER}"; sudo docker pull -q "$IMG" >/dev/null; }
    CID="$(sudo docker create "$IMG")"
    mkdir -p "$HOME/downloads/fb-rootfs"
    sudo docker export "$CID" | tar -xf - -C "$HOME/downloads/fb-rootfs"
    sudo docker rm -f "$CID" >/dev/null 2>&1 || true
    sudo chown -R ec2-user:ec2-user "$HOME/downloads/fb-rootfs"
    FB_ELF="$HOME/downloads/fb-rootfs/fluent-bit/bin/fluent-bit"
    echo "$FB_ELF" > "$HOME/downloads/fb_elf.path"
    if "$FB_ELF" --version >/dev/null 2>&1; then
      ln -sf "$FB_ELF" "$HOME/bin/fluent-bit"
    else
      LD_BIN="$(find "$HOME/downloads/fb-rootfs/lib" "$HOME/downloads/fb-rootfs/usr/lib" -name 'ld-linux-aarch64.so.1' 2>/dev/null | head -n 1)"
      cat > "$HOME/bin/fluent-bit" <<WRAP
#!/usr/bin/env bash
exec "${LD_BIN}" --library-path "$HOME/downloads/fb-rootfs/lib/aarch64-linux-gnu:$HOME/downloads/fb-rootfs/usr/lib/aarch64-linux-gnu:$HOME/downloads/fb-rootfs/fluent-bit/lib" "${FB_ELF}" "\$@"
WRAP
      chmod +x "$HOME/bin/fluent-bit"
    fi
    "$HOME/bin/fluent-bit" --version >/dev/null
    sudo systemctl stop docker >/dev/null 2>&1 || true
  fi
) > /tmp/build-fluentbit.log 2>&1 &
PID_FB=$!

# 5. Compile & run fast Rust CRI pod log generator onto local NVMe SSD
mkdir -p "$HOME/cri_gen"
cat > "$HOME/cri_gen/main.rs" <<'RUSTGEN'
use std::env;
use std::fs::{create_dir_all, File};
use std::io::{BufWriter, Write};
use std::path::Path;

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 3 {
        eprintln!("usage: cri_gen <out_path> <total_lines>");
        std::process::exit(2);
    }
    let out_path = &args[1];
    let total_lines: u64 = args[2].parse().expect("total_lines u64");
    assert_eq!(total_lines % 10, 0, "total_lines must be divisible by 10");
    if let Some(parent) = Path::new(out_path).parent() {
        create_dir_all(parent).expect("create parent dirs");
    }
    let f = File::create(out_path).expect("create cri log");
    let mut w = BufWriter::with_capacity(4 * 1024 * 1024, f);
    let groups = total_lines / 10;
    let mut seq: u64 = 0;
    for g in 0..groups {
        let total_sec = g / 1000;
        let h = (10 + (total_sec / 3600)) % 24;
        let m = (total_sec / 60) % 60;
        let s = total_sec % 60;
        let ms_base = (g % 1000) * 1_000_000;
        for j in 0..8u64 {
            seq += 1;
            let ns = ms_base + j * 1000;
            writeln!(
                w,
                "2026-12-25T{h:02}:{m:02}:{s:02}.{ns:09}Z stdout F level=info service=checkout req={seq} user=user{seq}@corp.example card=4111-1111-1111-1111 msg=\"order_processed status=ok\""
            )
            .expect("write F");
        }
        seq += 1;
        let ns_p = ms_base + 8000;
        writeln!(
            w,
            "2026-12-25T{h:02}:{m:02}:{s:02}.{ns_p:09}Z stdout P level=info service=checkout req={seq} part=1 user=user{seq}@corp.example card=4111-1111-1111-1111 "
        )
        .expect("write P");
        seq += 1;
        let ns_f = ms_base + 9000;
        writeln!(
            w,
            "2026-12-25T{h:02}:{m:02}:{s:02}.{ns_f:09}Z stdout F part=2 user=user{seq}@corp.example card=4111-1111-1111-1111 msg=\"order_continued status=ok\""
        )
        .expect("write cont F");
    }
    w.flush().expect("flush cri log");
}
RUSTGEN

rustc -O "$HOME/cri_gen/main.rs" -o "$HOME/bin/cri_gen"

HALLOW_LOG="/mnt/nvme/var/log/pods/prod_checkout-hallow_uid1/app/0.log"
FB_LOG="/mnt/nvme/var/log/pods/prod_checkout-fluentbit_uid2/app/0.log"
VEC_LOG="/mnt/nvme/var/log/pods/prod_checkout-vector_uid3/app/0.log"
OTEL_LOG="/mnt/nvme/var/log/pods/prod_checkout-otelcol_uid4/app/0.log"

"$HOME/bin/cri_gen" "$HALLOW_LOG" "$HALLOW_LINES"
"$HOME/bin/cri_gen" "$FB_LOG"     "$FB_LINES"
"$HOME/bin/cri_gen" "$VEC_LOG"    "$VEC_LINES"
"$HOME/bin/cri_gen" "$OTEL_LOG"   "$OTEL_LINES"
sync

FAIL=0
wait "$PID_HALLOW" || { echo "=== HALLOW BUILD FAILED ===" >&2; cat /tmp/build-hallow.log >&2; FAIL=1; }
wait "$PID_VECTOR" || { echo "=== VECTOR DOWNLOAD FAILED ===" >&2; cat /tmp/build-vector.log >&2; FAIL=1; }
wait "$PID_OTEL"   || { echo "=== OTELCOL DOWNLOAD FAILED ===" >&2; cat /tmp/build-otelcol.log >&2; FAIL=1; }
wait "$PID_FB"     || { echo "=== FLUENTBIT INSTALL FAILED ===" >&2; cat /tmp/build-fluentbit.log >&2; FAIL=1; }
[ "$FAIL" -eq 0 ] || exit 1

FB_ELF="$(cat "$HOME/downloads/fb_elf.path")"

# ---- Write & validate all 4 agent configs pointing to local NVMe CRI files ----

# 1. Hallow (--profile edge)
cat > "$HOME/configs/hallow-edge.toml" <<EOF
[ingress]
grpc_addr = "127.0.0.1:4317"
http_addr = "127.0.0.1:4318"
admin_addr = "127.0.0.1:9090"
engine_shards = 2
max_request_bytes = "2MiB"
max_decompressed_bytes = "8MiB"
ingest_queue_capacity = 256
max_ingest_queue_bytes = "4MiB"

[arena]
enabled = false

[hot_export]
enabled = false

[cold_tap]
enabled = false

[logs]
enabled = false
batch_max_records = 1024

[cardinality]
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

[sources.files]
enabled = true
paths = ["${HALLOW_LOG}"]
checkpoint_path = "/tmp/hallow-edge-ckpt/files.ckpt.json"
poll_interval_ms = 20
batch_max_lines = 1024
start_at_beginning = true
container_log_format = "cri"

[destinations]
enabled = true

[[destinations.destinations]]
name = "sink_logs"
kind = "clickhouse"
endpoint = "http://${SINK_PRIV}:19080"
database = "default"
table = "edge_logs"
format = "json_each_row"
signals = ["logs"]
compression = "none"
concurrency = 4
queue_capacity = 256
max_queue_bytes = 8388608
on_backpressure = "block"
max_retries = 2

[[destinations.routes]]
name = "r_logs"
match_signal = "logs"
match_service = "*"
targets = ["sink_logs"]
final_route = true
EOF
"$HOME/bin/hallow" validate -c "$HOME/configs/hallow-edge.toml" >/dev/null

# 2. Fluent Bit 3.2 (fastest native C parser+modify masking, matching HTTP JSON NDJSON output)
cat > "$HOME/configs/fluentbit-edge-parsers.conf" <<'PARSERS'
[PARSER]
    Name        cri_kv_pair
    Format      regex
    Regex       ^(?<p1>.*?)user=\S+\s+card=\S+(?<p2>.*?)user=\S+\s+card=\S+(?<p3>.*)$

[PARSER]
    Name        cri_kv_single
    Format      regex
    Regex       ^(?<p1>.*?)user=\S+\s+card=\S+(?<p2>.*)$
PARSERS

cat > "$HOME/configs/fluentbit-edge.conf" <<EOF
[SERVICE]
    Flush             0.2
    Daemon            Off
    Log_Level         error
    HTTP_Server       Off
    Parsers_File      ${HOME}/configs/fluentbit-edge-parsers.conf

[INPUT]
    Name              tail
    Tag               kube.cri
    Path              ${FB_LOG}
    Read_from_Head    True
    multiline.parser  cri
    Buffer_Chunk_Size 1M
    Buffer_Max_Size   4M
    Mem_Buf_Limit     128MB
    Skip_Long_Lines   Off

[FILTER]
    Name              parser
    Match             kube.cri
    Key_Name          log
    Parser            cri_kv_pair
    Parser            cri_kv_single
    Reserve_Data      On
    Preserve_Key      Off

[FILTER]
    Name              modify
    Match             kube.cri
    Set               user [REDACTED:EMAIL]
    Set               card [REDACTED:CC]

[OUTPUT]
    Name              http
    Match             kube.cri
    Host              ${SINK_PRIV}
    Port              19080
    URI               /v1/logs
    Format            json_lines
    Tls               Off
    Workers           4
EOF
if "$HOME/bin/fluent-bit" --help 2>&1 | grep -q -- '--dry-run'; then
  "$HOME/bin/fluent-bit" --dry-run -c "$HOME/configs/fluentbit-edge.conf" >/dev/null
fi

# 3. Vector v0.64.0
cat > "$HOME/configs/vector-edge.toml" <<EOF
data_dir = "/tmp/vector-edge-data"

[sources.cri_logs]
type = "file"
include = ["${VEC_LOG}"]
read_from = "beginning"
max_read_bytes = 4194304

[transforms.parse_cri]
type = "remap"
inputs = ["cri_logs"]
source = '''
parsed, err = parse_regex(.message, r'^(?P<ts>\S+) (?P<stream>stdout|stderr) (?P<flag>F|P) (?P<msg>.*)$')
if err == null {
  .timestamp_cri = parsed.ts
  .stream = parsed.stream
  .flag = parsed.flag
  .message = parsed.msg
} else {
  .stream = "stdout"
  .flag = "F"
}
'''

[transforms.merge_cri]
type = "reduce"
inputs = ["parse_cri"]
group_by = ["file", "stream"]
expire_after_ms = 2000

[transforms.merge_cri.merge_strategies]
message = "concat_raw"

[transforms.merge_cri.ends_when]
type = "vrl"
source = '.flag == "F"'

[transforms.redact_pii]
type = "remap"
inputs = ["merge_cri"]
source = '''
msg = string!(.message)
msg = replace(msg, r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}', "[REDACTED:EMAIL]")
msg = replace(msg, r'\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b', "[REDACTED:CC]")
.message = msg
'''

[sinks.http_out]
type = "http"
inputs = ["redact_pii"]
uri = "http://${SINK_PRIV}:19080/v1/logs"
healthcheck.enabled = false
encoding.codec = "json"
framing.method = "newline_delimited"
batch.max_bytes = 2097152
batch.timeout_secs = 0.2
request.concurrency = 8
EOF
mkdir -p /tmp/vector-edge-data
"$HOME/bin/vector" validate --no-environment "$HOME/configs/vector-edge.toml" >/dev/null

# 4. OpenTelemetry Collector Contrib (OTLP/HTTP JSON)
write_otel_cfg() {
  local exp_name="$1"
  local body_ref="$2"
  local enc_line="$3"
  cat > "$HOME/configs/otelcol-edge.yaml" <<EOF
receivers:
  filelog:
    include:
      - ${OTEL_LOG}
    start_at: beginning
    include_file_path: true
    poll_interval: 50ms
    operators:
      - id: container-parser
        type: container

processors:
  transform:
    error_mode: ignore
    log_statements:
      - context: log
        statements:
          - replace_pattern(${body_ref}, "[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\\\.[A-Za-z]{2,}", "[REDACTED:EMAIL]")
          - replace_pattern(${body_ref}, "\\\\b\\\\d{4}[- ]?\\\\d{4}[- ]?\\\\d{4}[- ]?\\\\d{4}\\\\b", "[REDACTED:CC]")
  batch:
    send_batch_size: 2048
    timeout: 200ms

exporters:
  ${exp_name}:
    endpoint: "http://${SINK_PRIV}:19080"
    compression: none
${enc_line}    sending_queue:
      enabled: true
      num_consumers: 8
      queue_size: 2048

service:
  telemetry:
    metrics:
      level: none
  pipelines:
    logs:
      receivers: [filelog]
      processors: [transform, batch]
      exporters: [${exp_name}]
EOF
}

OTEL_OK=0
for exp in otlp_http otlphttp; do
  for bref in body log.body; do
    for enc_opt in "    encoding: json
" ""; do
      write_otel_cfg "$exp" "$bref" "$enc_opt"
      if "$HOME/bin/otelcol-contrib" validate --config="$HOME/configs/otelcol-edge.yaml" >/dev/null 2>&1; then
        OTEL_OK=1
        break 3
      fi
    done
  done
done
if [ "$OTEL_OK" -ne 1 ]; then
  echo "ERROR: otelcol-edge.yaml failed validation:" >&2
  "$HOME/bin/otelcol-contrib" validate --config="$HOME/configs/otelcol-edge.yaml" >&2 || true
  exit 1
fi

# Install sustained edge runner separating startup_ms from steady_window_s and recording 1s RAM timeseries
cat > "$HOME/edge_sustained_runner.py" <<'PYRUN'
#!/usr/bin/env python3
import http.client
import json
import os
import subprocess
import sys
import time


def sh(cmd):
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    return p.returncode, p.stdout.strip(), p.stderr.strip()


def sink_req(host, port, method, path):
    conn = http.client.HTTPConnection(host, port, timeout=5.0)
    try:
        conn.request(method, path)
        resp = conn.getresponse()
        data = resp.read().decode("utf-8", errors="replace")
        return resp.status, data
    finally:
        conn.close()


def read_proc_stats(pid):
    vmhwm_kb = 0
    vmrss_kb = 0
    utime = 0
    stime = 0
    try:
        with open(f"/proc/{pid}/status", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("VmHWM:"):
                    vmhwm_kb = int(line.split()[1])
                elif line.startswith("VmRSS:"):
                    vmrss_kb = int(line.split()[1])
    except OSError:
        pass
    try:
        with open(f"/proc/{pid}/stat", "r", encoding="utf-8") as f:
            raw = f.read()
        fields = raw.rsplit(")", 1)[1].split()
        utime = int(fields[11])
        stime = int(fields[12])
    except (OSError, IndexError, ValueError):
        pass
    return vmhwm_kb, vmrss_kb, utime, stime


def read_cgroup_stats(cg):
    usage_us = 0
    user_us = 0
    sys_us = 0
    mem_cur = 0
    mem_peak = 0
    oom_kill = 0
    oom_cnt = 0
    if not cg:
        return usage_us, user_us, sys_us, mem_cur, mem_peak, oom_kill, oom_cnt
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
        with open(base + "/memory.current", "r", encoding="utf-8") as f:
            mem_cur = int(f.read().strip())
    except (OSError, ValueError):
        pass
    try:
        with open(base + "/memory.peak", "r", encoding="utf-8") as f:
            mem_peak = int(f.read().strip())
    except (OSError, ValueError):
        pass
    try:
        with open(base + "/memory.events", "r", encoding="utf-8") as f:
            for line in f:
                parts = line.split()
                if len(parts) == 2:
                    if parts[0] == "oom_kill":
                        oom_kill = int(parts[1])
                    elif parts[0] == "oom":
                        oom_cnt = int(parts[1])
    except OSError:
        pass
    return usage_us, user_us, sys_us, mem_cur, mem_peak, oom_kill, oom_cnt


def get_unit_props(unit):
    _, out, _ = sh([
        "systemctl", "show",
        "-p", "MainPID",
        "-p", "ControlGroup",
        "-p", "ActiveState",
        "-p", "Result",
        "-p", "ExecMainStatus",
        f"{unit}.service",
    ])
    props = {}
    for line in out.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            props[k] = v
    return props


def main():
    unit = sys.argv[1]
    mem_max = sys.argv[2]
    sink_host = sys.argv[3]
    sink_port = int(sys.argv[4])
    target_full = int(sys.argv[5])
    target_99 = int(sys.argv[6])
    timeout_s = float(sys.argv[7])
    ram_csv_path = sys.argv[8]
    cmd = sys.argv[9:]

    clk_tck = float(os.sysconf(os.sysconf_names["SC_CLK_TCK"]))
    log_path = f"/tmp/{unit}.log"
    sh(["sudo", "systemctl", "stop", f"{unit}.service"])
    sh(["sudo", "systemctl", "reset-failed", f"{unit}.service"])
    try:
        os.remove(log_path)
    except OSError:
        pass

    # Synchronized sink reset immediately before launch so first_log_us measures true startup_ms
    t_reset_start = time.monotonic()
    st, _ = sink_req(sink_host, sink_port, "POST", "/reset")
    t_reset_done = time.monotonic()
    if st != 200:
        raise RuntimeError(f"sink /reset returned HTTP {st}")
    t_sink_epoch = 0.5 * (t_reset_start + t_reset_done)

    t_launch = time.monotonic()
    launch_offset_us = max(0, int((t_launch - t_sink_epoch) * 1e6))

    run_cmd = [
        "sudo", "systemd-run",
        f"--unit={unit}",
        "--quiet",
        "-p", f"MemoryMax={mem_max}",
        "-p", "MemorySwapMax=0",
        "-p", "CPUAccounting=yes",
        "-p", "MemoryAccounting=yes",
        "-p", "TasksMax=4096",
        "-p", "LimitNOFILE=65536",
        "-p", "WorkingDirectory=/home/ec2-user",
        "-p", f"StandardOutput=file:{log_path}",
        "-p", f"StandardError=file:{log_path}",
        "--",
    ] + cmd
    rc, _, err = sh(run_cmd)
    if rc != 0:
        raise RuntimeError(f"systemd-run failed (rc={rc}): {err}")

    pid = 0
    cg = ""
    max_vmhwm_kb = 0
    max_vmrss_kb = 0
    last_utime = 0
    last_stime = 0
    last_cg_usage = 0
    last_cg_user = 0
    last_cg_sys = 0
    max_cg_peak = 0
    max_oom_kill = 0
    unit_result = "running"
    exec_status = 0
    status = "TIMEOUT"

    prev_events = 0
    t_last_advance = t_launch
    next_ram_sample = t_launch
    final_sink = {}

    with open(ram_csv_path, "w", encoding="utf-8") as rcf:
        rcf.write("elapsed_s,events_delivered,vmrss_mib,vmhwm_mib,cgroup_cur_mib,cgroup_peak_mib\n")
        rcf.flush()

        while True:
            now = time.monotonic()
            elapsed = now - t_launch

            props = get_unit_props(unit)
            p_pid = int(props.get("MainPID", "0") or "0")
            if p_pid > 0:
                pid = p_pid
            p_cg = props.get("ControlGroup", "")
            if p_cg:
                cg = p_cg
            active_state = props.get("ActiveState", "")
            unit_result = props.get("Result", "")
            try:
                exec_status = int(props.get("ExecMainStatus", "0") or "0")
            except ValueError:
                exec_status = 0

            cur_rss_kb = 0
            cur_hwm_kb = 0
            if pid > 0:
                cur_hwm_kb, cur_rss_kb, ut, st_t = read_proc_stats(pid)
                if cur_hwm_kb > max_vmhwm_kb:
                    max_vmhwm_kb = cur_hwm_kb
                if cur_rss_kb > max_vmrss_kb:
                    max_vmrss_kb = cur_rss_kb
                if ut >= last_utime:
                    last_utime = ut
                if st_t >= last_stime:
                    last_stime = st_t

            cu, cusr, csys, ccur, cpeak, ook, _ = read_cgroup_stats(cg)
            if cu > last_cg_usage:
                last_cg_usage = cu
            if cusr > last_cg_user:
                last_cg_user = cusr
            if csys > last_cg_sys:
                last_cg_sys = csys
            if cpeak > max_cg_peak:
                max_cg_peak = cpeak
            if ook > max_oom_kill:
                max_oom_kill = ook

            try:
                _, s_raw = sink_req(sink_host, sink_port, "GET", "/stats")
                final_sink = json.loads(s_raw)
            except Exception:
                pass

            ev = int(final_sink.get("log_events", 0))
            if ev > prev_events:
                prev_events = ev
                t_last_advance = now

            if now >= next_ram_sample:
                rcf.write(
                    f"{elapsed:.2f},{ev},{cur_rss_kb / 1024.0:.2f},{cur_hwm_kb / 1024.0:.2f},"
                    f"{ccur / 1048576.0:.2f},{cpeak / 1048576.0:.2f}\n"
                )
                rcf.flush()
                next_ram_sample = now + 1.0

            if max_oom_kill > 0 or unit_result == "oom-kill":
                status = "OOM"
                time.sleep(0.25)
                try:
                    _, s_raw = sink_req(sink_host, sink_port, "GET", "/stats")
                    final_sink = json.loads(s_raw)
                except Exception:
                    pass
                break

            if active_state in ("failed", "inactive") and elapsed > 0.5:
                status = "OOM" if (exec_status in (9, 137) and max_cg_peak >= 128 * 1024 * 1024) else "EXITED"
                time.sleep(0.25)
                try:
                    _, s_raw = sink_req(sink_host, sink_port, "GET", "/stats")
                    final_sink = json.loads(s_raw)
                except Exception:
                    pass
                break

            if ev >= target_full:
                status = "PASS"
                break
            if ev >= target_99 and (now - t_last_advance) >= 1.5:
                status = "PASS"
                break
            if elapsed >= timeout_s:
                status = "TIMEOUT"
                break

            time.sleep(0.1)

    # Final pre-stop snapshot while cgroup & process remain alive
    if pid > 0:
        hwm, rss, ut, st_t = read_proc_stats(pid)
        max_vmhwm_kb = max(max_vmhwm_kb, hwm)
        max_vmrss_kb = max(max_vmrss_kb, rss)
        last_utime = max(last_utime, ut)
        last_stime = max(last_stime, st_t)
    cu, cusr, csys, _, cpeak, ook, _ = read_cgroup_stats(cg)
    last_cg_usage = max(last_cg_usage, cu)
    last_cg_user = max(last_cg_user, cusr)
    last_cg_sys = max(last_cg_sys, csys)
    max_cg_peak = max(max_cg_peak, cpeak)
    max_oom_kill = max(max_oom_kill, ook)

    props = get_unit_props(unit)
    if props.get("Result", "") == "oom-kill":
        max_oom_kill = max(max_oom_kill, 1)

    try:
        _, s_raw = sink_req(sink_host, sink_port, "GET", "/stats")
        final_sink = json.loads(s_raw)
    except Exception:
        pass

    sh(["sudo", "systemctl", "stop", f"{unit}.service"])
    sh(["sudo", "systemctl", "reset-failed", f"{unit}.service"])

    oom_flag = 1 if (max_oom_kill > 0 or status == "OOM") else 0
    if oom_flag:
        status = "OOM"

    first_us = int(final_sink.get("first_log_us", 0))
    last_us = int(final_sink.get("last_log_us", 0))
    log_events = int(final_sink.get("log_events", 0))

    if first_us > 0:
        startup_ms = max(0.0, (first_us - launch_offset_us) / 1000.0)
    else:
        startup_ms = 0.0

    if last_us > first_us and first_us > 0:
        steady_window_s = (last_us - first_us) / 1e6
    else:
        steady_window_s = max(0.001, time.monotonic() - t_launch)

    if last_us > launch_offset_us:
        total_wall_s = (last_us - launch_offset_us) / 1e6
    elif last_us > 0:
        total_wall_s = last_us / 1e6
    else:
        total_wall_s = max(0.001, time.monotonic() - t_launch)

    steady_delivered_eps = (log_events / steady_window_s) if steady_window_s > 0 else 0.0
    total_delivered_eps = (log_events / total_wall_s) if total_wall_s > 0 else 0.0

    proc_cpu_s = (last_utime + last_stime) / clk_tck
    total_cpu_s = (last_cg_usage / 1e6) if last_cg_usage > 0 else proc_cpu_s
    user_cpu_s = (last_cg_user / 1e6) if last_cg_user > 0 else (last_utime / clk_tck)
    sys_cpu_s = (last_cg_sys / 1e6) if last_cg_sys > 0 else (last_stime / clk_tck)
    peak_rss_kb = max(max_vmhwm_kb, max_vmrss_kb)
    peak_rss_mib = (peak_rss_kb / 1024.0) if peak_rss_kb > 0 else (max_cg_peak / 1048576.0)
    cg_peak_mib = max_cg_peak / 1048576.0

    out = {
        "unit": unit,
        "mem_max": mem_max,
        "status": status,
        "oom": oom_flag,
        "oom_kills": max_oom_kill,
        "unit_result": unit_result,
        "exec_status": exec_status,
        "target_logical_events": target_full,
        "launch_offset_us": launch_offset_us,
        "first_log_us": first_us,
        "last_log_us": last_us,
        "startup_ms": round(startup_ms, 2),
        "steady_window_s": round(steady_window_s, 4),
        "total_wall_s": round(total_wall_s, 4),
        "steady_delivered_eps": round(steady_delivered_eps, 2),
        "total_delivered_eps": round(total_delivered_eps, 2),
        "duration_under_60s": steady_window_s < 60.0,
        "total_cpu_s": round(total_cpu_s, 4),
        "cpu_user_s": round(user_cpu_s, 4),
        "cpu_sys_s": round(sys_cpu_s, 4),
        "proc_cpu_s": round(proc_cpu_s, 4),
        "peak_vmrss_mib": round(peak_rss_mib, 2),
        "cg_mem_peak_mib": round(cg_peak_mib, 2),
        "sink": final_sink,
    }
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
PYRUN
chmod +x "$HOME/edge_sustained_runner.py"

echo "SUT_UNAME=$(uname -a)"
echo "SUT_KERNEL=$(uname -r)"
echo "SUT_CPU=$(lscpu | awk -F: '/^[[:space:]]*(Model name|CPU\(s\)):/{gsub(/^ +/,"",$2); printf "%s ", $2}')"
echo "HALLOW_VERSION=$("$HOME/bin/hallow" version | head -n 1)"
echo "HALLOW_BYTES=$(stat -c%s "$HOME/bin/hallow")"
echo "FLUENTBIT_VERSION=$("$HOME/bin/fluent-bit" --version | head -n 1)"
echo "FLUENTBIT_BYTES=$(stat -c%s "$FB_ELF")"
echo "VECTOR_VERSION=$("$HOME/bin/vector" --version | head -n 1)"
echo "VECTOR_BYTES=$(stat -c%s "$HOME/bin/vector")"
echo "OTEL_VERSION=$("$HOME/bin/otelcol-contrib" --version | head -n 1)"
echo "OTEL_BYTES=$(stat -c%s "$HOME/bin/otelcol-contrib")"
echo "CORPUS_HALLOW_LINES=${HALLOW_LINES}"
echo "CORPUS_HALLOW_BYTES=$(stat -c%s "$HALLOW_LOG")"
echo "CORPUS_FLUENTBIT_LINES=${FB_LINES}"
echo "CORPUS_FLUENTBIT_BYTES=$(stat -c%s "$FB_LOG")"
echo "CORPUS_VECTOR_LINES=${VEC_LINES}"
echo "CORPUS_VECTOR_BYTES=$(stat -c%s "$VEC_LOG")"
echo "CORPUS_OTEL_LINES=${OTEL_LINES}"
echo "CORPUS_OTEL_BYTES=$(stat -c%s "$OTEL_LOG")"
echo "SUT_BUILD_OK"
REMOTE_SUT_BUILD

wait "$SINK_BUILD_PID"
cat "${OUT_DIR}/sink-build.log" | tee -a "$LOG_FILE"

# Archive all validated configs locally into OUT_DIR/configs/
scp $SSH_OPTS -rq "ec2-user@${SUT_PUB}:/home/ec2-user/configs/*" "${OUT_DIR}/configs/"

# Verify SUT -> SINK private VPC connectivity
ssh -n $SSH_OPTS "ec2-user@${SUT_PUB}" "curl -fsS http://${SINK_PRIV}:19080/healthz >/dev/null"
log "    VPC SUT -> SINK verified (:19080 edge_bench_sink ready)"

start_sink_cpu_mon() {
  local tag="$1"
  ssh -n $SSH_OPTS "ec2-user@${SINK_PUB}" \
    "rm -f /tmp/cpu_${tag}.csv /tmp/cpu_${tag}.json /tmp/cpu_${tag}.pid; nohup python3 /home/ec2-user/cpu_monitor.py /tmp/cpu_${tag}.csv /tmp/cpu_${tag}.json 1.0 >/dev/null 2>&1 & echo \$! > /tmp/cpu_${tag}.pid"
}

stop_sink_cpu_mon() {
  local tag="$1"
  local dest_prefix="$2"
  ssh -n $SSH_OPTS "ec2-user@${SINK_PUB}" bash -s "$tag" <<'STOP_MON'
TAG="$1"
if [ -r "/tmp/cpu_${TAG}.pid" ]; then
  PID="$(cat "/tmp/cpu_${TAG}.pid" 2>/dev/null || true)"
  if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
    kill -TERM "$PID" 2>/dev/null || true
    for _ in $(seq 1 30); do kill -0 "$PID" 2>/dev/null || break; sleep 0.1; done
  fi
fi
STOP_MON
  scp $SSH_OPTS -q "ec2-user@${SINK_PUB}:/tmp/cpu_${tag}.csv"  "${dest_prefix}.csv"  2>/dev/null || true
  scp $SSH_OPTS -q "ec2-user@${SINK_PUB}:/tmp/cpu_${tag}.json" "${dest_prefix}.json" 2>/dev/null || true
}

agent_lines() {
  case "$1" in
    hallow_edge) echo "$HALLOW_CRI_LINES" ;;
    fluent_bit)  echo "$FLUENTBIT_CRI_LINES" ;;
    vector)      echo "$VECTOR_CRI_LINES" ;;
    otelcol)     echo "$OTEL_CRI_LINES" ;;
  esac
}

agent_cmd() {
  case "$1" in
    hallow_edge) echo "/home/ec2-user/bin/hallow run --profile edge -c /home/ec2-user/configs/hallow-edge.toml" ;;
    fluent_bit)  echo "/home/ec2-user/bin/fluent-bit -c /home/ec2-user/configs/fluentbit-edge.conf" ;;
    vector)      echo "/home/ec2-user/bin/vector --config /home/ec2-user/configs/vector-edge.toml" ;;
    otelcol)     echo "/home/ec2-user/bin/otelcol-contrib --config=/home/ec2-user/configs/otelcol-edge.yaml" ;;
  esac
}

log ""
log "==> [5/7] Executing ${REPEATS} Rotated Sustained Rounds (MemoryMax=${MEM_MAX}, MemorySwapMax=0, Cold NVMe Read)"
AGENTS=(hallow_edge fluent_bit vector otelcol)

for r in $(seq 0 $((REPEATS - 1))); do
  round_num=$((r + 1))
  order_str=""
  for idx in 0 1 2 3; do
    a="${AGENTS[$(( (idx + r) % 4 ))]}"
    order_str="${order_str:+${order_str}, }${a}"
  done
  log ""
  log "--- Round ${round_num}/${REPEATS} | Order: [${order_str}] ---"

  for idx in 0 1 2 3; do
    agent="${AGENTS[$(( (idx + r) % 4 ))]}"
    lines="$(agent_lines "$agent")"
    logical=$(( (lines / 10) * 9 ))
    target99=$(( (logical * 99) / 100 ))
    cmd_str="$(agent_cmd "$agent")"
    tag="${agent}_r${round_num}"
    unit="edge60-${agent//_/-}-r${round_num}"
    run_json="${OUT_DIR}/runs/${tag}.json"
    agent_log="${OUT_DIR}/runs/${tag}.agent.log"

    log ">>> [${tag}] Agent=${agent} | lines=${lines} (logical=${logical}) | MemoryMax=${MEM_MAX} | timeout=${RUN_TIMEOUT_S}s"
    start_sink_cpu_mon "${tag}"

    ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash -s "$unit" "$MEM_MAX" "$SINK_PRIV" "$logical" "$target99" "$RUN_TIMEOUT_S" "/tmp/ram_${tag}.csv" "$cmd_str" <<'REMOTE_CASE' > "$run_json"
set -euo pipefail
UNIT="$1"; MEM_MAX="$2"; SINK_PRIV="$3"; TARGET_FULL="$4"; TARGET_99="$5"; TIMEOUT_S="$6"; RAM_CSV="$7"
shift 7

sudo pkill -9 -x hallow >/dev/null 2>&1 || true
sudo pkill -9 -x fluent-bit >/dev/null 2>&1 || true
sudo pkill -9 -x vector >/dev/null 2>&1 || true
sudo pkill -9 -x otelcol-contrib >/dev/null 2>&1 || true
sudo rm -rf /tmp/hallow-edge-ckpt /tmp/vector-edge-data /tmp/fluentbit-edge-db /tmp/otelcol-edge-storage "$RAM_CSV"
mkdir -p /tmp/hallow-edge-ckpt /tmp/vector-edge-data /tmp/fluentbit-edge-db /tmp/otelcol-edge-storage

# Drop Linux page cache so EVERY agent reads cold from local NVMe SSD (zero RAM cache skew across corpus sizes)
sync
echo 3 | sudo tee /proc/sys/vm/drop_caches >/dev/null
sleep 0.3

python3 "$HOME/edge_sustained_runner.py" "$UNIT" "$MEM_MAX" "$SINK_PRIV" 19080 "$TARGET_FULL" "$TARGET_99" "$TIMEOUT_S" "$RAM_CSV" "$@"
REMOTE_CASE

    stop_sink_cpu_mon "${tag}" "${OUT_DIR}/timeseries/${tag}_sink_cpu"
    scp $SSH_OPTS -q "ec2-user@${SUT_PUB}:/tmp/ram_${tag}.csv" "${OUT_DIR}/timeseries/${tag}_sut_ram.csv" 2>/dev/null || true
    ssh -n $SSH_OPTS "ec2-user@${SUT_PUB}" "sudo tail -n 60 /tmp/${unit}.log 2>/dev/null || true" > "$agent_log"

    python3 - "$tag" "$run_json" "${OUT_DIR}/timeseries/${tag}_sink_cpu.json" <<'PYROW' | tee -a "$LOG_FILE"
import json, os, sys

tag, rpath, cpath = sys.argv[1:4]
d = json.load(open(rpath, encoding="utf-8"))
c = json.load(open(cpath, encoding="utf-8")) if os.path.exists(cpath) else {}
sk = d.get("sink", {})
scpu = float(c.get("max_pct", 0.0))
cflag = "CPU_OVER_80=true" if scpu > 80.0 else "OK"
u60 = "WARN_UNDER_60S" if d.get("duration_under_60s") else ">=60s"
print(
    f"    DONE [{tag}]: status={d['status']} events={int(sk.get('log_events', 0)):,} | "
    f"startup={d['startup_ms']:.1f}ms | steady={d['steady_window_s']:.2f}s ({u60}) | "
    f"steady_eps={d['steady_delivered_eps']:,.0f} total_eps={d['total_delivered_eps']:,.0f} | "
    f"cpu={d['total_cpu_s']:.2f}s vmrss={d['peak_vmrss_mib']:.1f}MiB cg_peak={d['cg_mem_peak_mib']:.1f}MiB | "
    f"leaks={int(sk.get('pii_leaks', 0))} oom={int(d['oom'])} | sink_cpu_max={scpu:.1f}% ({cflag})"
)
PYROW
  done
done

log ""
log "==> [6/7] Stopping SINK cleanly"
ssh -n $SSH_OPTS "ec2-user@${SINK_PUB}" "sudo systemctl stop edge-bench-sink.service >/dev/null 2>&1 || true"

log "==> [7/7] Aggregating Commit-Ready Report -> ${OUT_DIR}/summary.json & ${OUT_DIR}/summary.md"
python3 - "$OUT_DIR" "$RUN_ID" "$AWS_REGION" "$SUBNET_AZ" "$SUT_INSTANCE_TYPE" "$SINK_INSTANCE_TYPE" "$AMI_ID" \
  "$REPEATS" "$MEM_MAX" "$SAME_CORPUS_ALL" "$GIT_SHA" "$GIT_BRANCH" "$GIT_DIRTY" <<'PYAGG'
import json
import os
import statistics
import sys

(
    out_dir, run_id, region, az, sut_type, sink_type, ami_id,
    repeats_s, mem_max, same_corpus_s, git_sha, git_branch, git_dirty_s,
) = sys.argv[1:14]

repeats = int(repeats_s)
agents = ["hallow_edge", "fluent_bit", "vector", "otelcol"]

sut_meta = {}
with open(os.path.join(out_dir, "sut-build.log"), encoding="utf-8") as f:
    for line in f:
        if "=" in line:
            k, v = line.strip().split("=", 1)
            sut_meta[k] = v

def load_json(path):
    if not os.path.exists(path):
        return {}
    with open(path, encoding="utf-8") as f:
        return json.load(f)

def mmm(vals):
    if not vals:
        return {"median": 0.0, "min": 0.0, "max": 0.0}
    return {
        "median": round(float(statistics.median(vals)), 4),
        "min": round(float(min(vals)), 4),
        "max": round(float(max(vals)), 4),
    }

corpus_keys = {
    "hallow_edge": ("CORPUS_HALLOW_LINES", "CORPUS_HALLOW_BYTES", "HALLOW_VERSION", "HALLOW_BYTES"),
    "fluent_bit":  ("CORPUS_FLUENTBIT_LINES", "CORPUS_FLUENTBIT_BYTES", "FLUENTBIT_VERSION", "FLUENTBIT_BYTES"),
    "vector":      ("CORPUS_VECTOR_LINES", "CORPUS_VECTOR_BYTES", "VECTOR_VERSION", "VECTOR_BYTES"),
    "otelcol":     ("CORPUS_OTEL_LINES", "CORPUS_OTEL_BYTES", "OTEL_VERSION", "OTEL_BYTES"),
}

all_runs = []
aggregates = []
agg_map = {}

for agent in agents:
    lkey, bkey, vkey, szkey = corpus_keys[agent]
    phys_lines = int(sut_meta.get(lkey, "0"))
    logical_ev = (phys_lines // 10) * 9
    file_bytes = int(sut_meta.get(bkey, "0"))
    ver = sut_meta.get(vkey, "unknown")
    bin_mib = int(sut_meta.get(szkey, "0")) / 1048576.0

    items = []
    for r in range(1, repeats + 1):
        tag = f"{agent}_r{r}"
        d = load_json(os.path.join(out_dir, "runs", f"{tag}.json"))
        sc = load_json(os.path.join(out_dir, "timeseries", f"{tag}_sink_cpu.json"))
        sk = d.get("sink", {})
        sink_cpu_max = float(sc.get("max_pct", 0.0))
        rec = {
            "tag": tag,
            "agent": agent,
            "round": r,
            "status": d.get("status", "UNKNOWN"),
            "physical_lines": phys_lines,
            "expected_logical_events": logical_ev,
            "events_delivered": int(sk.get("log_events", 0)),
            "http_requests": int(sk.get("log_requests", 0)),
            "bytes_delivered": int(sk.get("log_bytes", 0)),
            "pii_leaks": int(sk.get("pii_leaks", 0)),
            "oom": int(d.get("oom", 0)),
            "startup_ms": float(d.get("startup_ms", 0.0)),
            "steady_window_s": float(d.get("steady_window_s", 0.0)),
            "total_wall_s": float(d.get("total_wall_s", 0.0)),
            "steady_delivered_eps": float(d.get("steady_delivered_eps", 0.0)),
            "total_delivered_eps": float(d.get("total_delivered_eps", 0.0)),
            "duration_under_60s": bool(d.get("duration_under_60s", False)),
            "total_cpu_s": float(d.get("total_cpu_s", 0.0)),
            "peak_vmrss_mib": float(d.get("peak_vmrss_mib", 0.0)),
            "cg_mem_peak_mib": float(d.get("cg_mem_peak_mib", 0.0)),
            "sink_cpu_max_pct": round(sink_cpu_max, 2),
            "cpu_over_80": sink_cpu_max > 80.0,
        }
        all_runs.append(rec)
        items.append(rec)

    any_cpu_over = any(x["cpu_over_80"] for x in items)
    any_under_60 = any(x["duration_under_60s"] for x in items)
    agg = {
        "agent": agent,
        "version": ver,
        "binary_mib": round(bin_mib, 2),
        "repeats": len(items),
        "physical_lines": phys_lines,
        "expected_logical_events": logical_ev,
        "file_gib": round(file_bytes / (1024.0 ** 3), 3),
        "steady_delivered_eps": mmm([x["steady_delivered_eps"] for x in items]),
        "total_delivered_eps": mmm([x["total_delivered_eps"] for x in items]),
        "startup_ms": mmm([x["startup_ms"] for x in items]),
        "steady_window_s": mmm([x["steady_window_s"] for x in items]),
        "total_wall_s": mmm([x["total_wall_s"] for x in items]),
        "events_delivered": mmm([x["events_delivered"] for x in items]),
        "total_cpu_s": mmm([x["total_cpu_s"] for x in items]),
        "peak_vmrss_mib": mmm([x["peak_vmrss_mib"] for x in items]),
        "cg_mem_peak_mib": mmm([x["cg_mem_peak_mib"] for x in items]),
        "sink_cpu_max_pct": mmm([x["sink_cpu_max_pct"] for x in items]),
        "cpu_over_80": any_cpu_over,
        "cpu_flag": "WARN_CPU_OVER_80" if any_cpu_over else "OK",
        "any_under_60s": any_under_60,
        "pii_leaks_total": sum(x["pii_leaks"] for x in items),
        "oom_total": sum(x["oom"] for x in items),
        "pass_count": sum(1 for x in items if x["status"] == "PASS"),
    }
    aggregates.append(agg)
    agg_map[agent] = agg

metadata = {
    "suite": "k8s-edge-sustained",
    "run_id": run_id,
    "git_sha": git_sha,
    "git_branch": git_branch,
    "git_dirty_files": int(git_dirty_s),
    "aws_region": region,
    "availability_zone": az,
    "sut_instance_type": sut_type,
    "sink_instance_type": sink_type,
    "ami_id": ami_id,
    "mem_max": mem_max,
    "repeats": repeats,
    "same_corpus_all": same_corpus_s == "1",
    "page_cache_dropped_each_run": True,
    "sut_env": sut_meta,
}

with open(os.path.join(out_dir, "metadata.json"), "w", encoding="utf-8") as f:
    json.dump(metadata, f, indent=2)

summary = {
    "metadata": metadata,
    "aggregates": aggregates,
    "runs": all_runs,
}
with open(os.path.join(out_dir, "summary.json"), "w", encoding="utf-8") as f:
    json.dump(summary, f, indent=2)

def fmt_mmm(d, fmt="{:,.0f}"):
    return f"{fmt.format(d['median'])} ({fmt.format(d['min'])}–{fmt.format(d['max'])})"

lines = []
lines.append("# Sustained (>=60s) Kubernetes Edge Agent Shootout (AWS EC2 Local NVMe)")
lines.append("")
lines.append("## Environment & Methodology")
lines.append(f"- **Run ID:** `{run_id}` | **Git Commit:** `{git_sha}` (`{git_branch}`, dirty=`{git_dirty_s}`)")
lines.append(f"- **Topology:** SUT `1x {sut_type}` (local NVMe SSD `{sut_meta.get('NVME_DEVICE', 'unknown')}`, `{sut_meta.get('NVME_FS', 'unknown')}`) + SINK `1x {sink_type}` (`edge_bench_sink`), same AZ `{az}` (`{region}`, AMI `{ami_id}`)")
lines.append(f"- **Kernel / CPU:** `{sut_meta.get('SUT_KERNEL', 'unknown')}` | `{sut_meta.get('SUT_CPU', 'unknown').strip()}`")
lines.append(f"- **Protocol:** `{repeats}` rotated rounds × 4 agents (`MemoryMax={mem_max}`, `MemorySwapMax=0`), fresh process + fresh checkpoint dir + `drop_caches` before every run so all agents read cold from local NVMe SSD. Every run stops strictly on SINK receipt and separates `startup_ms` (`first_log_us`) from `steady_window_s` (`last_log_us - first_log_us`).")
lines.append("")
lines.append("## Corpus Sizing & Versions")
lines.append("")
lines.append("| Agent | Version | Binary (MiB) | Physical CRI Lines | Logical Events (8F+P/F) | Corpus Size (GiB) |")
lines.append("|---|---|---:|---:|---:|---:|")
for a in aggregates:
    lines.append(
        f"| `{a['agent']}` | `{a['version']}` | {a['binary_mib']:.2f} | "
        f"{a['physical_lines']:,} | {a['expected_logical_events']:,} | {a['file_gib']:.3f} |"
    )
lines.append("")
lines.append(f"## Sustained Delivery Results — Median (Min–Max) across `{repeats}` Rotated Rounds (`MemoryMax={mem_max}`)")
lines.append("")
lines.append("| Agent | Steady Delivered EPS (Headline) | Total Delivered EPS | Startup (ms) | Steady Window (s) | >=60s Check | Total CPU (s) | Peak VmRSS (MiB) | Cgroup Peak (MiB) | SINK CPU Max (%) | CPU Flag | PII Leaks | OOM | Pass |")
lines.append("|---|---:|---:|---:|---:|---|---:|---:|---:|---:|---|---:|---:|---:|")
for a in aggregates:
    s60 = "WARN (<60s)" if a["any_under_60s"] else "PASS (>=60s)"
    lines.append(
        f"| `{a['agent']}` | **{fmt_mmm(a['steady_delivered_eps'])}** | {fmt_mmm(a['total_delivered_eps'])} | "
        f"{fmt_mmm(a['startup_ms'], '{:.1f}')} | {fmt_mmm(a['steady_window_s'], '{:.2f}')} | `{s60}` | "
        f"{fmt_mmm(a['total_cpu_s'], '{:.2f}')} | {fmt_mmm(a['peak_vmrss_mib'], '{:.1f}')} | "
        f"{fmt_mmm(a['cg_mem_peak_mib'], '{:.1f}')} | {a['sink_cpu_max_pct']['max']:.1f}% | `{a['cpu_flag']}` | "
        f"{a['pii_leaks_total']} | {a['oom_total']} | {a['pass_count']}/{a['repeats']} |"
    )
lines.append("")

he = agg_map.get("hallow_edge")
if he and he["steady_delivered_eps"]["median"] > 0:
    lines.append("## Head-to-Head Ratios (`hallow_edge` vs Competitors, Steady Delivered EPS & Memory)")
    lines.append("")
    lines.append("| Competitor | Steady Throughput (`Hallow / Other`) | Total Throughput (`Hallow / Other`) | Peak VmRSS (`Other / Hallow`) | Cgroup Peak (`Other / Hallow`) | Binary Size (`Other / Hallow`) |")
    lines.append("|---|---:|---:|---:|---:|---:|")
    def rstr(x, y):
        return f"{x / y:.2f}x" if y > 0 else "n/a"
    for comp in ("fluent_bit", "vector", "otelcol"):
        c = agg_map[comp]
        lines.append(
            f"| `{comp}` | {rstr(he['steady_delivered_eps']['median'], c['steady_delivered_eps']['median'])} | "
            f"{rstr(he['total_delivered_eps']['median'], c['total_delivered_eps']['median'])} | "
            f"{rstr(c['peak_vmrss_mib']['median'], he['peak_vmrss_mib']['median'])} | "
            f"{rstr(c['cg_mem_peak_mib']['median'], he['cg_mem_peak_mib']['median'])} | "
            f"{rstr(c['binary_mib'], he['binary_mib'])} |"
        )
    lines.append("")

md_text = "\n".join(lines) + "\n"
with open(os.path.join(out_dir, "summary.md"), "w", encoding="utf-8") as f:
    f.write(md_text)
print(md_text)
PYAGG

log "==> Complete! All commit-ready raw outputs saved to: ${OUT_DIR}"
