#!/usr/bin/env bash
# Reproducible AWS EC2 High-NIC Hardware Ceiling Benchmark (Hallow v0.19)
# Topology: 2x c7gn.4xlarge (Graviton3E ARM64, 16 vCPU, 32 GiB RAM, 50 Gbps ENA)
#           inside an AWS EC2 Cluster Placement Group (non-blocking spine fabric).
#           Supports INSTANCE_TYPE=c7gn.8xlarge (32 vCPU, 100 Gbps ENA) on 64+ vCPU quotas.
#
# Measures 4 High-Throughput Hardware-Ceiling Workloads across the 50 Gbps ENA link:
#   Ceiling A: Raw OTLP HTTP Traces (16,000,000 spans, 16 pinned shards, SO_REUSEPORT, 8 GiB arena)
#              -> sustained spans/s, exact kernel NIC wire Gbps, p50/p95/p99, 100% error recall, RSS, $/TB
#   Ceiling B: High-Bandwidth Syslog TCP (5,000,000 realistic ~512B events across 32 TCP streams)
#              -> Full EventTape parse + PII redaction + zero-drop ClickHouse RowBinary egress
#              -> sustained ev/s, raw wire Gbps, CPU%, 0 PII leaks, peak VmRSS/VmHWM, $/TB
#   Ceiling C: Simultaneous Multi-Signal Saturation (8,050,000 events across OTLP Traces + Syslog TCP
#              + Splunk HEC JSON + OTLP Metrics Bomb simultaneously with PII redaction + Drain folding
#              + Tail sampling + Cardinality firewall) -> aggregate ev/s, wire Gbps, RSS, 0 dropped errors
#   Ceiling D: Raw OTLP gRPC (HTTP/2) Traces (8,000,000 spans, 16 pinned shards, SO_REUSEPORT, 8 GiB arena)
#              -> HTTP/2 multiplexed spans/s, wire Gbps, p50/p95/p99, 100% error recall, RSS, $/TB
#
# Usage:
#   AWS_PROFILE=<profile> AWS_REGION=us-east-2 ./benchmarks/aws/run_v019_scale_ceiling.sh
#   INSTANCE_TYPE=c7gn.8xlarge ENGINE_SHARDS=32 ./benchmarks/aws/run_v019_scale_ceiling.sh
#
# Outputs: /tmp/hallow-v019-scale/ (clean local run outputs; zero untracked repo clutter).
# Strictly tears down ALL temporary AWS resources (EC2, Placement Group, SG, KeyPair) on EXIT.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT_DIR"

AWS_PROFILE="${AWS_PROFILE:-}"
AWS_REGION="${AWS_REGION:-us-east-2}"
INSTANCE_TYPE="${INSTANCE_TYPE:-c7gn.4xlarge}"
ENGINE_SHARDS="${ENGINE_SHARDS:-16}"
INSTANCE_HOURLY_USD="${INSTANCE_HOURLY_USD:-}"
OUT_DIR="${OUT_DIR:-/tmp/hallow-v019-scale}"

# Workload volume knobs (defaults match M20.2 hardware-ceiling specification)
CEILING_A_WORKERS="${CEILING_A_WORKERS:-4}"
CEILING_A_TRACES_PER_WORKER="${CEILING_A_TRACES_PER_WORKER:-1000000}"   # 4 * 1M * 4 = 16,000,000 spans
CEILING_A_SPANS_PER_TRACE="${CEILING_A_SPANS_PER_TRACE:-4}"
CEILING_A_SPANS_PER_BATCH="${CEILING_A_SPANS_PER_BATCH:-1024}"
CEILING_A_PADDING_BYTES="${CEILING_A_PADDING_BYTES:-256}"
CEILING_A_CONCURRENCY="${CEILING_A_CONCURRENCY:-16}"

CEILING_B_EVENTS="${CEILING_B_EVENTS:-5000000}"                         # 5,000,000 * 512B = 2.56 GB raw
CEILING_B_STREAMS="${CEILING_B_STREAMS:-32}"
CEILING_B_EVENT_BYTES="${CEILING_B_EVENT_BYTES:-512}"

CEILING_C_TRACES="${CEILING_C_TRACES:-500000}"                          # 500k * 4 = 2,000,000 spans
CEILING_C_SYSLOG_EVENTS="${CEILING_C_SYSLOG_EVENTS:-3000000}"           # 3,000,000 * 512B = 1.54 GB raw
CEILING_C_SYSLOG_STREAMS="${CEILING_C_SYSLOG_STREAMS:-24}"
CEILING_C_HEC_PER_WORKER="${CEILING_C_HEC_PER_WORKER:-1000000}"         # 2 * 1M = 2,000,000 HEC JSON logs
CEILING_C_METRIC_TAGS="${CEILING_C_METRIC_TAGS:-1000000}"               # 1,000,000 bomb + 50,000 healthy

CEILING_D_WORKERS="${CEILING_D_WORKERS:-4}"
CEILING_D_TRACES_PER_WORKER="${CEILING_D_TRACES_PER_WORKER:-500000}"    # 4 * 500k * 4 = 8,000,000 spans
CEILING_D_SPANS_PER_TRACE="${CEILING_D_SPANS_PER_TRACE:-4}"
CEILING_D_SPANS_PER_BATCH="${CEILING_D_SPANS_PER_BATCH:-1024}"
CEILING_D_PADDING_BYTES="${CEILING_D_PADDING_BYTES:-256}"
CEILING_D_CONCURRENCY="${CEILING_D_CONCURRENCY:-16}"

RUN_ID="$(date +%s)"
mkdir -p "$OUT_DIR"

aws_cmd() {
  if [ -n "$AWS_PROFILE" ]; then
    aws --profile "$AWS_PROFILE" --region "$AWS_REGION" "$@"
  else
    aws --region "$AWS_REGION" "$@"
  fi
}

KEY_NAME="hallow-v019-scale-${RUN_ID}"
KEY_FILE="/tmp/${KEY_NAME}.pem"
SG_NAME="hallow-v019-scale-sg-${RUN_ID}"
PG_NAME="hallow-v019-scale-pg-${RUN_ID}"
SRC_TAR="/tmp/hallow-v019-scale-src-${RUN_ID}.tar.gz"
XFER_DIR="/tmp/hallow-v019-scale-xfer-${RUN_ID}"

SUT_ID=""
LG_ID=""
SG_ID=""
CREATED_PG=0
CREATED_KEY=0

cleanup() {
  local rc=$?
  set +e
  echo ""
  echo "==> [CLEANUP] Tearing down ALL temporary AWS resources for RunId=${RUN_ID} (exit=${rc})..."

  # Collect known instance IDs plus any stray instance matching RunId tag
  local ids=()
  [ -n "$SUT_ID" ] && ids+=("$SUT_ID")
  [ -n "$LG_ID" ] && ids+=("$LG_ID")
  local tagged_ids
  tagged_ids="$(aws_cmd ec2 describe-instances \
    --filters "Name=tag:RunId,Values=${RUN_ID}" "Name=instance-state-name,Values=pending,running,stopping,stopped" \
    --query 'Reservations[*].Instances[*].InstanceId' --output text 2>/dev/null || true)"
  for tid in $tagged_ids; do
    [ -n "$tid" ] && [ "$tid" != "None" ] && ids+=("$tid")
  done

  # Deduplicate IDs
  local uniq_ids=()
  local seen=" "
  for id in "${ids[@]}"; do
    case "$seen" in
      *" ${id} "*) ;;
      *) uniq_ids+=("$id"); seen="${seen}${id} " ;;
    esac
  done

  if [ "${#uniq_ids[@]}" -gt 0 ]; then
    aws_cmd ec2 terminate-instances --instance-ids "${uniq_ids[@]}" >/dev/null 2>&1 || true
    echo "    Waiting for EC2 instances (${uniq_ids[*]}) to reach terminated state..."
    aws_cmd ec2 wait instance-terminated --instance-ids "${uniq_ids[@]}" >/dev/null 2>&1 || true
  fi

  if [ "$CREATED_PG" -eq 1 ]; then
    for _ in 1 2 3 4 5; do
      if aws_cmd ec2 delete-placement-group --group-name "$PG_NAME" >/dev/null 2>&1; then
        echo "    Deleted Cluster Placement Group: ${PG_NAME}"
        break
      fi
      sleep 2
    done
  fi

  if [ -n "$SG_ID" ]; then
    for _ in 1 2 3 4 5; do
      if aws_cmd ec2 delete-security-group --group-id "$SG_ID" >/dev/null 2>&1; then
        echo "    Deleted Security Group: ${SG_ID}"
        break
      fi
      sleep 2
    done
  fi

  if [ "$CREATED_KEY" -eq 1 ]; then
    aws_cmd ec2 delete-key-pair --key-name "$KEY_NAME" >/dev/null 2>&1 || true
    echo "    Deleted KeyPair: ${KEY_NAME}"
  fi

  rm -rf "$KEY_FILE" "${KEY_FILE}.pub" "$SRC_TAR" "$XFER_DIR"

  local remaining
  remaining="$(aws_cmd ec2 describe-instances \
    --filters "Name=tag:RunId,Values=${RUN_ID}" "Name=instance-state-name,Values=pending,running,shutting-down,stopping,stopped" \
    --query 'Reservations[*].Instances[*].InstanceId' --output text 2>/dev/null || true)"
  local remaining_count=0
  for r in $remaining; do
    [ -n "$r" ] && [ "$r" != "None" ] && remaining_count=$((remaining_count + 1))
  done
  echo "==> [CLEANUP] Verification: ${remaining_count} remaining EC2 instances for RunId=${RUN_ID} (${remaining:-none})"
  exit "$rc"
}
trap cleanup EXIT

resolve_hourly_usd() {
  if [ -n "$INSTANCE_HOURLY_USD" ]; then
    echo "$INSTANCE_HOURLY_USD"
    return
  fi
  # Try live AWS Pricing API (us-east-1 catalog) for exact region On-Demand Linux Shared price
  local loc=""
  case "$AWS_REGION" in
    us-east-1) loc="US East (N. Virginia)" ;;
    us-east-2) loc="US East (Ohio)" ;;
    us-west-2) loc="US West (Oregon)" ;;
    eu-west-1) loc="EU (Ireland)" ;;
    *) loc="" ;;
  esac
  if [ -n "$loc" ]; then
    local api_price=""
    api_price="$(
      if [ -n "$AWS_PROFILE" ]; then
        aws --profile "$AWS_PROFILE" --region us-east-1 pricing get-products \
          --service-code AmazonEC2 \
          --filters \
            "Type=TERM_MATCH,Field=instanceType,Value=${INSTANCE_TYPE}" \
            "Type=TERM_MATCH,Field=location,Value=${loc}" \
            "Type=TERM_MATCH,Field=operatingSystem,Value=Linux" \
            "Type=TERM_MATCH,Field=tenancy,Value=Shared" \
            "Type=TERM_MATCH,Field=preInstalledSw,Value=NA" \
            "Type=TERM_MATCH,Field=capacitystatus,Value=Used" \
          --max-results 1 --output json 2>/dev/null
      else
        aws --region us-east-1 pricing get-products \
          --service-code AmazonEC2 \
          --filters \
            "Type=TERM_MATCH,Field=instanceType,Value=${INSTANCE_TYPE}" \
            "Type=TERM_MATCH,Field=location,Value=${loc}" \
            "Type=TERM_MATCH,Field=operatingSystem,Value=Linux" \
            "Type=TERM_MATCH,Field=tenancy,Value=Shared" \
            "Type=TERM_MATCH,Field=preInstalledSw,Value=NA" \
            "Type=TERM_MATCH,Field=capacitystatus,Value=Used" \
          --max-results 1 --output json 2>/dev/null
      fi | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
    p = json.loads(d["PriceList"][0])
    od = next(iter(p["terms"]["OnDemand"].values()))
    dim = next(iter(od["priceDimensions"].values()))
    val = float(dim["pricePerUnit"]["USD"])
    if val > 0:
        print(f"{val:.4f}")
except Exception:
    pass
' 2>/dev/null || true)"
    if [ -n "$api_price" ]; then
      echo "$api_price"
      return
    fi
  fi
  # Verified us-east-2 On-Demand Linux fallback rates
  case "$INSTANCE_TYPE" in
    c7gn.medium)   echo "0.0624" ;;
    c7gn.large)    echo "0.1248" ;;
    c7gn.xlarge)   echo "0.2496" ;;
    c7gn.2xlarge)  echo "0.4992" ;;
    c7gn.4xlarge)  echo "0.9984" ;;
    c7gn.8xlarge)  echo "1.9968" ;;
    c7gn.12xlarge) echo "2.9952" ;;
    c7gn.16xlarge) echo "3.9936" ;;
    c7g.2xlarge)   echo "0.2900" ;;
    c7g.4xlarge)   echo "0.5800" ;;
    c7g.8xlarge)   echo "1.1600" ;;
    *)             echo "0.9984" ;;
  esac
}

echo "==> [1/9] Discovering supported AZs, instance specs, VPC, AL2023 AMI, and On-Demand pricing"
MY_IP="$(curl -fsS https://checkip.amazonaws.com)/32"
VPC_ID="$(aws_cmd ec2 describe-vpcs --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text)"
if [ -z "$VPC_ID" ] || [ "$VPC_ID" = "None" ]; then
  echo "ERROR: No default VPC found in region ${AWS_REGION}" >&2
  exit 1
fi

SPEC_LINE="$(aws_cmd ec2 describe-instance-types --instance-types "$INSTANCE_TYPE" \
  --query 'InstanceTypes[0].[ProcessorInfo.SupportedArchitectures[0],VCpuInfo.DefaultVCpus,MemoryInfo.SizeInMiB,NetworkInfo.NetworkPerformance]' \
  --output text)"
INST_ARCH="$(echo "$SPEC_LINE" | awk '{print $1}')"
INST_VCPUS="$(echo "$SPEC_LINE" | awk '{print $2}')"
INST_MEM_MIB="$(echo "$SPEC_LINE" | awk '{print $3}')"
INST_NET="$(echo "$SPEC_LINE" | cut -f4-)"

if [ "$INST_ARCH" = "arm64" ]; then
  AMI_PARAM="/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"
else
  AMI_PARAM="/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
fi
AMI_ID="$(aws_cmd ssm get-parameter --name "$AMI_PARAM" --query 'Parameter.Value' --output text)"
ROOT_DEV="$(aws_cmd ec2 describe-images --image-ids "$AMI_ID" --query 'Images[0].RootDeviceName' --output text 2>/dev/null || echo "/dev/xvda")"
[ -z "$ROOT_DEV" ] || [ "$ROOT_DEV" = "None" ] && ROOT_DEV="/dev/xvda"

SUPPORTED_AZS="$(aws_cmd ec2 describe-instance-type-offerings \
  --location-type availability-zone \
  --filters "Name=instance-type,Values=${INSTANCE_TYPE}" \
  --query 'InstanceTypeOfferings[*].Location' --output text | tr '\t' '\n' | sort)"
if [ -z "$SUPPORTED_AZS" ]; then
  echo "ERROR: Instance type ${INSTANCE_TYPE} is not offered in any AZ of ${AWS_REGION}" >&2
  exit 1
fi

HOURLY_USD="$(resolve_hourly_usd)"
echo "    Region=${AWS_REGION} Type=${INSTANCE_TYPE} Arch=${INST_ARCH} vCPU=${INST_VCPUS} MemMiB=${INST_MEM_MIB} Net='${INST_NET}'"
echo "    OnDemand=\$${HOURLY_USD}/hr AMI=${AMI_ID} RootDev=${ROOT_DEV} VPC=${VPC_ID}"
echo "    Supported AZs: $(echo "$SUPPORTED_AZS" | tr '\n' ' ')"
echo "    Output Dir: ${OUT_DIR} | RunId=${RUN_ID}"

echo "==> [2/9] Creating ephemeral SSH KeyPair, locked-down Security Group, and Cluster Placement Group"
ssh-keygen -t ed25519 -N "" -f "$KEY_FILE" -q
chmod 600 "$KEY_FILE"
aws_cmd ec2 import-key-pair --key-name "$KEY_NAME" --public-key-material "fileb://${KEY_FILE}.pub" >/dev/null
CREATED_KEY=1

SG_ID="$(aws_cmd ec2 create-security-group \
  --group-name "$SG_NAME" \
  --description "Temp Hallow v0.19 high-NIC hardware ceiling SG ${RUN_ID}" \
  --vpc-id "$VPC_ID" \
  --query 'GroupId' --output text)"
aws_cmd ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 22 --cidr "$MY_IP" >/dev/null
aws_cmd ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 0-65535 --source-group "$SG_ID" >/dev/null
aws_cmd ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol udp --port 0-65535 --source-group "$SG_ID" >/dev/null

aws_cmd ec2 create-placement-group --group-name "$PG_NAME" --strategy cluster >/dev/null
CREATED_PG=1
echo "    SG=${SG_ID} | PlacementGroup=${PG_NAME} (strategy=cluster)"

echo "==> [3/9] Launching 2x ${INSTANCE_TYPE} (SUT + LOADGEN) inside Cluster Placement Group with 48 GB gp3 root volumes"
TARGET_AZ=""
SUBNET_ID=""
LAUNCH_IDS=""
for az in $SUPPORTED_AZS; do
  cand_subnet="$(aws_cmd ec2 describe-subnets \
    --filters "Name=vpc-id,Values=${VPC_ID}" "Name=availability-zone,Values=${az}" \
    --query 'Subnets[0].SubnetId' --output text 2>/dev/null || true)"
  if [ -z "$cand_subnet" ] || [ "$cand_subnet" = "None" ]; then
    continue
  fi
  echo "    Attempting Cluster Placement Group launch in ${az} (subnet=${cand_subnet})..."
  if LAUNCH_IDS="$(aws_cmd ec2 run-instances \
    --image-id "$AMI_ID" \
    --instance-type "$INSTANCE_TYPE" \
    --count 2 \
    --key-name "$KEY_NAME" \
    --security-group-ids "$SG_ID" \
    --subnet-id "$cand_subnet" \
    --placement "GroupName=${PG_NAME}" \
    --associate-public-ip-address \
    --block-device-mappings "[{\"DeviceName\":\"${ROOT_DEV}\",\"Ebs\":{\"VolumeSize\":48,\"VolumeType\":\"gp3\",\"DeleteOnTermination\":true}}]" \
    --tag-specifications "ResourceType=instance,Tags=[{Key=Project,Value=Hallow},{Key=Benchmark,Value=v019-scale-ceiling},{Key=RunId,Value=${RUN_ID}}]" \
    --query 'Instances[*].InstanceId' --output text 2>&1)"; then
    TARGET_AZ="$az"
    SUBNET_ID="$cand_subnet"
    break
  else
    echo "    WARN: Launch in ${az} failed (${LAUNCH_IDS}); trying next supported AZ..." >&2
    LAUNCH_IDS=""
  fi
done

if [ -z "$LAUNCH_IDS" ]; then
  echo "ERROR: Could not launch 2x ${INSTANCE_TYPE} in Cluster Placement Group in any supported AZ of ${AWS_REGION}" >&2
  exit 1
fi

SUT_ID="$(echo "$LAUNCH_IDS" | awk '{print $1}')"
LG_ID="$(echo "$LAUNCH_IDS" | awk '{print $2}')"
aws_cmd ec2 create-tags --resources "$SUT_ID" --tags "Key=Name,Value=hallow-v019-sut-${RUN_ID}" "Key=Role,Value=sut" >/dev/null
aws_cmd ec2 create-tags --resources "$LG_ID"  --tags "Key=Name,Value=hallow-v019-lg-${RUN_ID}"  "Key=Role,Value=loadgen" >/dev/null

echo "    AZ=${TARGET_AZ} Subnet=${SUBNET_ID} | SUT=${SUT_ID} | LOADGEN=${LG_ID} — waiting for running..."
aws_cmd ec2 wait instance-running --instance-ids "$SUT_ID" "$LG_ID"

SUT_PUB="$(aws_cmd ec2 describe-instances --instance-ids "$SUT_ID" --query 'Reservations[0].Instances[0].PublicIpAddress' --output text)"
SUT_PRIV="$(aws_cmd ec2 describe-instances --instance-ids "$SUT_ID" --query 'Reservations[0].Instances[0].PrivateIpAddress' --output text)"
LG_PUB="$(aws_cmd ec2 describe-instances --instance-ids "$LG_ID" --query 'Reservations[0].Instances[0].PublicIpAddress' --output text)"
LG_PRIV="$(aws_cmd ec2 describe-instances --instance-ids "$LG_ID" --query 'Reservations[0].Instances[0].PrivateIpAddress' --output text)"
echo "    SUT:     pub=${SUT_PUB} priv=${SUT_PRIV}"
echo "    LOADGEN: pub=${LG_PUB} priv=${LG_PRIV}"

SSH_OPTS="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -o ServerAliveInterval=30 -o ServerAliveCountMax=10 -i $KEY_FILE"

wait_ssh() {
  local host="$1"
  for _ in $(seq 1 60); do
    if ssh -n $SSH_OPTS "ec2-user@${host}" "true" 2>/dev/null; then return 0; fi
    sleep 2
  done
  echo "ERROR: SSH timeout waiting for ${host}" >&2
  exit 1
}

echo "==> [4/9] Waiting for SSH, tuning 50 Gbps ENA TCP sysctl, and uploading Hallow working tree"
wait_ssh "$SUT_PUB"
wait_ssh "$LG_PUB"

tar \
  --exclude='./target' \
  --exclude='./fuzz/target' \
  --exclude='./fuzz/corpus' \
  --exclude='./fuzz/artifacts' \
  --exclude='./ui/node_modules' \
  --exclude='./benchmarks/results' \
  --exclude='./.git' \
  -czf "$SRC_TAR" .
scp $SSH_OPTS -q "$SRC_TAR" "ec2-user@${SUT_PUB}:/tmp/hallow-src.tar.gz"

# Prepare LOADGEN in parallel while SUT compiles Hallow + C wire tools
ssh $SSH_OPTS "ec2-user@${LG_PUB}" bash -s <<'REMOTE_LG_PREP' &
set -euo pipefail
sudo dnf install -y -q python3 iproute >/dev/null
sudo sysctl -w \
  net.core.somaxconn=65535 \
  net.core.netdev_max_backlog=250000 \
  net.core.rmem_max=16777216 \
  net.core.wmem_max=16777216 \
  net.ipv4.tcp_rmem="4096 1048576 16777216" \
  net.ipv4.tcp_wmem="4096 1048576 16777216" \
  net.ipv4.tcp_tw_reuse=1 \
  net.ipv4.ip_local_port_range="1024 65535" >/dev/null
mkdir -p "$HOME/bin"
REMOTE_LG_PREP
LG_PREP_PID=$!

echo "==> [5/9] Building release Hallow + hallow-benchgen + C wire-blaster & fast HTTP sink on SUT"
ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash -s <<'REMOTE_BUILD' | tee "${OUT_DIR}/env-meta.txt"
set -euo pipefail
sudo dnf install -y -q gcc gcc-c++ cmake make perl-FindBin perl-IPC-Cmd tar gzip python3 iproute ethtool >/dev/null
sudo sysctl -w \
  net.core.somaxconn=65535 \
  net.core.netdev_max_backlog=250000 \
  net.core.rmem_max=16777216 \
  net.core.wmem_max=16777216 \
  net.ipv4.tcp_rmem="4096 1048576 16777216" \
  net.ipv4.tcp_wmem="4096 1048576 16777216" \
  net.ipv4.tcp_tw_reuse=1 \
  net.ipv4.ip_local_port_range="1024 65535" >/dev/null

if ! command -v cargo >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain 1.97.1 -q
fi
source "$HOME/.cargo/env"

mkdir -p "$HOME/hallow-src" "$HOME/bin" "$HOME/tools"
tar -xzf /tmp/hallow-src.tar.gz -C "$HOME/hallow-src"

# 1. Multi-stream C RFC 5424 Syslog TCP wire-blaster (exact 512B frames, barrier-synced, latency stats)
cat > "$HOME/tools/syslog_blaster.c" <<'CEOF'
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

#define LINES_PER_CHUNK 512

typedef struct {
    pthread_mutex_t mu;
    pthread_cond_t cv;
    int arrived;
    int total;
} start_barrier_t;

static void barrier_init(start_barrier_t *b, int total) {
    pthread_mutex_init(&b->mu, NULL);
    pthread_cond_init(&b->cv, NULL);
    b->arrived = 0;
    b->total = total;
}

static void barrier_wait(start_barrier_t *b) {
    pthread_mutex_lock(&b->mu);
    b->arrived++;
    if (b->arrived >= b->total) {
        pthread_cond_broadcast(&b->cv);
    } else {
        while (b->arrived < b->total) {
            pthread_cond_wait(&b->cv, &b->mu);
        }
    }
    pthread_mutex_unlock(&b->mu);
}

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int send_all(int fd, const char *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        sent += (size_t)n;
    }
    return 0;
}

typedef struct {
    int tid;
    const char *host;
    int port;
    uint64_t events;
    size_t line_bytes;
    int storm_mode;
    int start_delay_ms;
    start_barrier_t *barrier;
    uint64_t bytes_sent;
    uint64_t events_sent;
    int failed;
    uint64_t *lat_us;
    size_t lat_count;
    size_t lat_cap;
    uint64_t t_start_ns;
    uint64_t t_end_ns;
} worker_t;

static size_t format_syslog_line(char *dst, size_t target_len, int tid, int idx, int storm_mode) {
    static const char *svcs[8] = {
        "checkout", "payments", "auth-gw", "inventory",
        "orders", "shipping", "search", "ledger"
    };
    static const char *msgs[8] = {
        "payment authorization succeeded for order",
        "upstream gateway latency spike detected on route",
        "jwt session refresh completed for principal",
        "warehouse stock reservation committed for sku",
        "order confirmation webhook dispatched to edge",
        "carrier tracking label manifest flushed for batch",
        "vector shard query completed with warm cache",
        "double entry ledger journal batch sealed cleanly"
    };
    const char *svc = svcs[(tid + idx) & 7];
    const char *msg = msgs[idx & 7];
    int host_id = ((tid + idx) % 16) + 1;
    int ip_oct = ((tid * 13 + idx) % 200) + 10;
    int n = 0;

    if (storm_mode) {
        n = snprintf(
            dst, target_len,
            "<134>1 2026-12-25T08:00:00Z web-%02d %s %d - - "
            "msg=\"%s\" user=alice@example.com card=4111-1111-1111-1111 "
            "ssn=123-45-6789 src_ip=198.51.100.%d status=200 seq=%d pad=",
            host_id, svc, 4200 + (tid & 15), msg, ip_oct, idx
        );
    } else {
        n = snprintf(
            dst, target_len,
            "<134>1 2026-12-25T08:00:00Z web-%02d %s %d - "
            "[meta@32473 region=\"us-east-2\" cluster=\"prod-01\" env=\"prod\"] "
            "method=POST path=/v1/payments/authorize status=200 latency_ms=%d "
            "user=alice@example.com card=4111-1111-1111-1111 ssn=123-45-6789 "
            "src_ip=198.51.100.%d seq=%d detail=",
            host_id, svc, 4200 + (tid & 15), 10 + (idx % 90), ip_oct, tid * 10000 + idx
        );
    }
    if (n < 0) n = 0;
    size_t pos = (size_t)n;
    if (pos + 1 >= target_len) {
        dst[target_len - 1] = '\n';
        return target_len;
    }
    memset(dst + pos, 'x', target_len - 1 - pos);
    dst[target_len - 1] = '\n';
    return target_len;
}

static void *worker_fn(void *arg) {
    worker_t *w = (worker_t *)arg;
    size_t chunk_bytes = w->line_bytes * LINES_PER_CHUNK;
    char *chunk = (char *)malloc(chunk_bytes);
    if (!chunk) {
        w->failed = 1;
        barrier_wait(w->barrier);
        return NULL;
    }
    for (int i = 0; i < LINES_PER_CHUNK; i++) {
        format_syslog_line(chunk + (size_t)i * w->line_bytes, w->line_bytes, w->tid, i, w->storm_mode);
    }

    size_t max_chunks = (size_t)((w->events + LINES_PER_CHUNK - 1) / LINES_PER_CHUNK) + 1;
    w->lat_cap = max_chunks;
    w->lat_us = (uint64_t *)malloc(max_chunks * sizeof(uint64_t));

    int fd = -1;
    for (int attempt = 0; attempt < 5; attempt++) {
        fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) { usleep(20000); continue; }
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        int sndbuf = 4 * 1024 * 1024;
        setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));

        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_port = htons((uint16_t)w->port);
        if (inet_pton(AF_INET, w->host, &sa.sin_addr) != 1) {
            close(fd); fd = -1; break;
        }
        if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
            break;
        }
        close(fd);
        fd = -1;
        usleep(25000);
    }

    barrier_wait(w->barrier);
    if (w->start_delay_ms > 0) {
        usleep((useconds_t)w->start_delay_ms * 1000U);
    }
    w->t_start_ns = now_ns();
    if (fd < 0) {
        w->failed = 1;
        w->t_end_ns = now_ns();
        free(chunk);
        return NULL;
    }

    uint64_t rem = w->events;
    while (rem > 0) {
        uint64_t take = rem < LINES_PER_CHUNK ? rem : LINES_PER_CHUNK;
        size_t bytes = (size_t)take * w->line_bytes;
        uint64_t c0 = now_ns();
        if (send_all(fd, chunk, bytes) != 0) {
            w->failed = 1;
            break;
        }
        uint64_t c1 = now_ns();
        if (w->lat_us && w->lat_count < w->lat_cap) {
            w->lat_us[w->lat_count++] = (c1 - c0) / 1000ULL;
        }
        w->bytes_sent += bytes;
        w->events_sent += take;
        rem -= take;
    }

    shutdown(fd, SHUT_WR);
    char drain[64];
    while (recv(fd, drain, sizeof(drain), 0) > 0) {}
    close(fd);
    w->t_end_ns = now_ns();
    free(chunk);
    return NULL;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static uint64_t pct_u64(const uint64_t *arr, size_t n, double q) {
    if (n == 0) return 0;
    size_t idx = (size_t)((double)(n - 1) * q + 0.5);
    if (idx >= n) idx = n - 1;
    return arr[idx];
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    if (argc < 6) {
        fprintf(stderr, "Usage: %s <host> <port> <total_events> <streams> <event_bytes> [pii|storm] [start_delay_ms]\n", argv[0]);
        return 2;
    }
    const char *host = argv[1];
    int port = atoi(argv[2]);
    uint64_t total_events = strtoull(argv[3], NULL, 10);
    int streams = atoi(argv[4]);
    size_t event_bytes = (size_t)strtoull(argv[5], NULL, 10);
    int storm_mode = (argc >= 7 && strcmp(argv[6], "storm") == 0) ? 1 : 0;
    int start_delay_ms = (argc >= 8) ? atoi(argv[7]) : 0;

    if (streams < 1) streams = 1;
    if (streams > 256) streams = 256;
    if (event_bytes < 256) event_bytes = 256;

    worker_t *workers = (worker_t *)calloc((size_t)streams, sizeof(worker_t));
    pthread_t *threads = (pthread_t *)calloc((size_t)streams, sizeof(pthread_t));
    start_barrier_t barrier;
    barrier_init(&barrier, streams);

    uint64_t base = total_events / (uint64_t)streams;
    uint64_t extra = total_events % (uint64_t)streams;
    for (int i = 0; i < streams; i++) {
        workers[i].tid = i;
        workers[i].host = host;
        workers[i].port = port;
        workers[i].events = base + ((uint64_t)i < extra ? 1 : 0);
        workers[i].line_bytes = event_bytes;
        workers[i].storm_mode = storm_mode;
        workers[i].start_delay_ms = start_delay_ms;
        workers[i].barrier = &barrier;
        pthread_create(&threads[i], NULL, worker_fn, &workers[i]);
    }

    uint64_t min_start = UINT64_MAX;
    uint64_t max_end = 0;
    uint64_t sum_events = 0;
    uint64_t sum_bytes = 0;
    int failed_streams = 0;
    size_t total_lats = 0;
    for (int i = 0; i < streams; i++) {
        pthread_join(threads[i], NULL);
        if (workers[i].t_start_ns < min_start) min_start = workers[i].t_start_ns;
        if (workers[i].t_end_ns > max_end) max_end = workers[i].t_end_ns;
        sum_events += workers[i].events_sent;
        sum_bytes += workers[i].bytes_sent;
        failed_streams += workers[i].failed;
        total_lats += workers[i].lat_count;
    }

    uint64_t *all_lats = (uint64_t *)malloc((total_lats ? total_lats : 1) * sizeof(uint64_t));
    size_t off = 0;
    for (int i = 0; i < streams; i++) {
        if (workers[i].lat_us && workers[i].lat_count > 0) {
            memcpy(all_lats + off, workers[i].lat_us, workers[i].lat_count * sizeof(uint64_t));
            off += workers[i].lat_count;
        }
        free(workers[i].lat_us);
    }
    qsort(all_lats, off, sizeof(uint64_t), cmp_u64);

    uint64_t elapsed_ns = (max_end > min_start) ? (max_end - min_start) : 1000000ULL;
    double elapsed_s = (double)elapsed_ns / 1e9;
    uint64_t elapsed_ms = elapsed_ns / 1000000ULL;
    if (elapsed_ms == 0) elapsed_ms = 1;
    double eps = (double)sum_events / elapsed_s;
    double gbps = ((double)sum_bytes * 8.0) / (elapsed_s * 1e9);

    printf(
        "{\n"
        "  \"mode\": \"syslog_blaster\",\n"
        "  \"profile\": \"%s\",\n"
        "  \"streams\": %d,\n"
        "  \"event_bytes\": %zu,\n"
        "  \"total_events_sent\": %llu,\n"
        "  \"total_bytes_sent\": %llu,\n"
        "  \"elapsed_ms\": %llu,\n"
        "  \"events_per_sec\": %.1f,\n"
        "  \"wire_gbps\": %.3f,\n"
        "  \"latency_p50_us\": %llu,\n"
        "  \"latency_p95_us\": %llu,\n"
        "  \"latency_p99_us\": %llu,\n"
        "  \"failed_streams\": %d\n"
        "}\n",
        storm_mode ? "storm" : "pii",
        streams,
        event_bytes,
        (unsigned long long)sum_events,
        (unsigned long long)sum_bytes,
        (unsigned long long)elapsed_ms,
        eps,
        gbps,
        (unsigned long long)pct_u64(all_lats, off, 0.50),
        (unsigned long long)pct_u64(all_lats, off, 0.95),
        (unsigned long long)pct_u64(all_lats, off, 0.99),
        failed_streams
    );

    free(all_lats);
    free(workers);
    free(threads);
    return failed_streams > 0 ? 1 : 0;
}
CEOF

# 2. High-speed multi-threaded C HTTP/1.1 keep-alive counter + overlap-safe PII leak detector sink
cat > "$HOME/tools/fast_http_sink.c" <<'CEOF'
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static uint64_t g_requests = 0;
static uint64_t g_body_bytes = 0;
static uint64_t g_raw_pii_leaks = 0;
static uint64_t g_redacted_batches = 0;

#define SCAN_OVERLAP 32
#define IO_BUF_SIZE (256 * 1024)
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

typedef struct {
    char tail[SCAN_OVERLAP];
    size_t tail_len;
    int leaked;
    int redacted;
} pii_scanner_t;

static void pii_scan_chunk(pii_scanner_t *sc, const char *data, size_t len) {
    if (len == 0) return;
    /* Check boundary across previous tail + prefix of current chunk */
    if (sc->tail_len > 0) {
        char bridge[SCAN_OVERLAP * 2];
        size_t take = len < SCAN_OVERLAP ? len : SCAN_OVERLAP;
        memcpy(bridge, sc->tail, sc->tail_len);
        memcpy(bridge + sc->tail_len, data, take);
        size_t blen = sc->tail_len + take;
        if (!sc->leaked && (
            memmem(bridge, blen, "alice@example.com", 17) ||
            memmem(bridge, blen, "alice@corp.com", 14) ||
            memmem(bridge, blen, "4111-1111-1111-1111", 19) ||
            memmem(bridge, blen, "123-45-6789", 11))) {
            sc->leaked = 1;
        }
        if (!sc->redacted && memmem(bridge, blen, "[REDACTED:", 10)) {
            sc->redacted = 1;
        }
    }
    if (!sc->leaked && (
        memmem(data, len, "alice@example.com", 17) ||
        memmem(data, len, "alice@corp.com", 14) ||
        memmem(data, len, "4111-1111-1111-1111", 19) ||
        memmem(data, len, "123-45-6789", 11))) {
        sc->leaked = 1;
    }
    if (!sc->redacted && memmem(data, len, "[REDACTED:", 10)) {
        sc->redacted = 1;
    }
    if (len >= SCAN_OVERLAP) {
        memcpy(sc->tail, data + (len - SCAN_OVERLAP), SCAN_OVERLAP);
        sc->tail_len = SCAN_OVERLAP;
    } else {
        size_t combined = sc->tail_len + len;
        if (combined <= SCAN_OVERLAP) {
            memcpy(sc->tail + sc->tail_len, data, len);
            sc->tail_len = combined;
        } else {
            size_t drop = combined - SCAN_OVERLAP;
            memmove(sc->tail, sc->tail + drop, sc->tail_len - drop);
            memcpy(sc->tail + (sc->tail_len - drop), data, len);
            sc->tail_len = SCAN_OVERLAP;
        }
    }
}

static int send_all_fd(int fd, const char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = send(fd, buf + off, len - off, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        off += (size_t)n;
    }
    return 0;
}

static int ci_starts_with(const char *s, const char *prefix) {
    while (*prefix) {
        if (tolower((unsigned char)*s) != tolower((unsigned char)*prefix)) return 0;
        s++;
        prefix++;
    }
    return 1;
}

static ssize_t read_more(int fd, char *buf, size_t *len, size_t cap) {
    if (*len >= cap) return 0;
    for (;;) {
        ssize_t n = recv(fd, buf + *len, cap - *len, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        *len += (size_t)n;
        return n;
    }
}

static void *conn_handler(void *arg) {
    int fd = *(int *)arg;
    free(arg);

    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    int rcvbuf = 4 * 1024 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));

    char *buf = (char *)malloc(IO_BUF_SIZE);
    if (!buf) { close(fd); return NULL; }
    size_t buf_len = 0;

    static const char ok_resp[] =
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n";

    for (;;) {
        char *hdr_end = NULL;
        while ((hdr_end = (char *)memmem(buf, buf_len, "\r\n\r\n", 4)) == NULL) {
            if (buf_len >= IO_BUF_SIZE) goto done;
            ssize_t n = read_more(fd, buf, &buf_len, IO_BUF_SIZE);
            if (n <= 0) goto done;
        }
        size_t hdr_bytes = (size_t)(hdr_end - buf) + 4;
        *hdr_end = '\0';

        int is_stats = (strncmp(buf, "GET /_sink_stats", 16) == 0);
        int is_reset = (strncmp(buf, "POST /_reset", 12) == 0);
        size_t content_len = 0;
        int is_chunked = 0;
        int conn_close = 0;

        char *line = strstr(buf, "\r\n");
        while (line && line < hdr_end) {
            line += 2;
            char *next = strstr(line, "\r\n");
            if (ci_starts_with(line, "content-length:")) {
                const char *v = line + 15;
                while (*v == ' ' || *v == '\t') v++;
                content_len = (size_t)strtoull(v, NULL, 10);
            } else if (ci_starts_with(line, "transfer-encoding:")) {
                if (strcasestr(line, "chunked") != NULL) is_chunked = 1;
            } else if (ci_starts_with(line, "connection:")) {
                if (strcasestr(line, "close") != NULL) conn_close = 1;
            }
            line = next;
        }

        size_t rem_in_buf = buf_len - hdr_bytes;
        memmove(buf, buf + hdr_bytes, rem_in_buf);
        buf_len = rem_in_buf;

        pii_scanner_t sc;
        memset(&sc, 0, sizeof(sc));
        uint64_t req_body_bytes = 0;

        if (is_chunked) {
            for (;;) {
                char *crlf = NULL;
                while ((crlf = (char *)memmem(buf, buf_len, "\r\n", 2)) == NULL) {
                    if (buf_len >= IO_BUF_SIZE) goto done;
                    if (read_more(fd, buf, &buf_len, IO_BUF_SIZE) <= 0) goto done;
                }
                size_t line_len = (size_t)(crlf - buf);
                char sz_str[32];
                size_t copy_len = line_len < sizeof(sz_str) - 1 ? line_len : sizeof(sz_str) - 1;
                memcpy(sz_str, buf, copy_len);
                sz_str[copy_len] = '\0';
                size_t chunk_sz = (size_t)strtoull(sz_str, NULL, 16);
                size_t consume = line_len + 2;
                memmove(buf, buf + consume, buf_len - consume);
                buf_len -= consume;

                if (chunk_sz == 0) {
                    /* Drain trailing CRLF after 0-chunk */
                    while (buf_len < 2) {
                        if (read_more(fd, buf, &buf_len, IO_BUF_SIZE) <= 0) goto done;
                    }
                    memmove(buf, buf + 2, buf_len - 2);
                    buf_len -= 2;
                    break;
                }
                size_t need = chunk_sz;
                while (need > 0) {
                    if (buf_len == 0) {
                        if (read_more(fd, buf, &buf_len, IO_BUF_SIZE) <= 0) goto done;
                    }
                    size_t take = buf_len < need ? buf_len : need;
                    pii_scan_chunk(&sc, buf, take);
                    req_body_bytes += take;
                    memmove(buf, buf + take, buf_len - take);
                    buf_len -= take;
                    need -= take;
                }
                while (buf_len < 2) {
                    if (read_more(fd, buf, &buf_len, IO_BUF_SIZE) <= 0) goto done;
                }
                memmove(buf, buf + 2, buf_len - 2);
                buf_len -= 2;
            }
        } else if (content_len > 0) {
            size_t need = content_len;
            while (need > 0) {
                if (buf_len == 0) {
                    if (read_more(fd, buf, &buf_len, IO_BUF_SIZE) <= 0) goto done;
                }
                size_t take = buf_len < need ? buf_len : need;
                pii_scan_chunk(&sc, buf, take);
                req_body_bytes += take;
                if (take < buf_len) {
                    memmove(buf, buf + take, buf_len - take);
                }
                buf_len -= take;
                need -= take;
            }
        }

        if (is_stats) {
            char body[256];
            int blen = snprintf(
                body, sizeof(body),
                "{\"requests\":%llu,\"body_bytes\":%llu,\"raw_pii_leaks\":%llu,\"redacted_batches\":%llu}\n",
                (unsigned long long)__atomic_load_n(&g_requests, __ATOMIC_RELAXED),
                (unsigned long long)__atomic_load_n(&g_body_bytes, __ATOMIC_RELAXED),
                (unsigned long long)__atomic_load_n(&g_raw_pii_leaks, __ATOMIC_RELAXED),
                (unsigned long long)__atomic_load_n(&g_redacted_batches, __ATOMIC_RELAXED)
            );
            char resp[512];
            int rlen = snprintf(
                resp, sizeof(resp),
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: keep-alive\r\n\r\n%s",
                blen, body
            );
            if (send_all_fd(fd, resp, (size_t)rlen) != 0) goto done;
        } else if (is_reset) {
            __atomic_store_n(&g_requests, 0, __ATOMIC_RELAXED);
            __atomic_store_n(&g_body_bytes, 0, __ATOMIC_RELAXED);
            __atomic_store_n(&g_raw_pii_leaks, 0, __ATOMIC_RELAXED);
            __atomic_store_n(&g_redacted_batches, 0, __ATOMIC_RELAXED);
            static const char reset_resp[] =
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: keep-alive\r\n\r\n{\"ok\":true}";
            if (send_all_fd(fd, reset_resp, sizeof(reset_resp) - 1) != 0) goto done;
        } else {
            __atomic_fetch_add(&g_requests, 1, __ATOMIC_RELAXED);
            __atomic_fetch_add(&g_body_bytes, req_body_bytes, __ATOMIC_RELAXED);
            if (sc.leaked) {
                __atomic_fetch_add(&g_raw_pii_leaks, 1, __ATOMIC_RELAXED);
            }
            if (sc.redacted) {
                __atomic_fetch_add(&g_redacted_batches, 1, __ATOMIC_RELAXED);
            }
            if (send_all_fd(fd, ok_resp, sizeof(ok_resp) - 1) != 0) goto done;
        }

        if (conn_close) break;
    }

done:
    free(buf);
    close(fd);
    return NULL;
}

int main(int argc, char **argv) {
    int port = (argc >= 2) ? atoi(argv[1]) : 4319;
    signal(SIGPIPE, SIG_IGN);

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) { perror("socket"); return 1; }
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef SO_REUSEPORT
    setsockopt(lfd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
#endif
    int rcvbuf = 4 * 1024 * 1024;
    setsockopt(lfd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = INADDR_ANY;
    sa.sin_port = htons((uint16_t)port);
    if (bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) != 0) { perror("bind"); return 1; }
    if (listen(lfd, 4096) != 0) { perror("listen"); return 1; }

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&attr, 512 * 1024);

    for (;;) {
        int cfd = accept(lfd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            usleep(1000);
            continue;
        }
        int *pfd = (int *)malloc(sizeof(int));
        if (!pfd) { close(cfd); continue; }
        *pfd = cfd;
        pthread_t th;
        if (pthread_create(&th, &attr, conn_handler, pfd) != 0) {
            free(pfd);
            close(cfd);
        }
    }
}
CEOF

gcc -O3 -pthread -D_GNU_SOURCE -Wall -Wextra "$HOME/tools/syslog_blaster.c" -o "$HOME/bin/syslog_blaster"
gcc -O3 -pthread -D_GNU_SOURCE -Wall -Wextra "$HOME/tools/fast_http_sink.c" -o "$HOME/bin/fast_http_sink"

cd "$HOME/hallow-src"
cargo build --release --bins --quiet
cp target/release/hallow "$HOME/bin/hallow"
cp target/release/hallow-benchgen "$HOME/bin/hallow-benchgen"

echo "BUILD_DONE"
echo "UNAME=$(uname -a)"
echo "CPU=$(lscpu | awk -F: '/Model name|CPU\(s\):/{gsub(/^ +/,"",$2); printf "%s ", $2}')"
echo "HALLOW_VERSION=$("$HOME/bin/hallow" version)"
echo "HALLOW_BYTES=$(stat -c%s "$HOME/bin/hallow")"
echo "BENCHGEN_BYTES=$(stat -c%s "$HOME/bin/hallow-benchgen")"
echo "SYSLOG_BLASTER_BYTES=$(stat -c%s "$HOME/bin/syslog_blaster")"
echo "FAST_HTTP_SINK_BYTES=$(stat -c%s "$HOME/bin/fast_http_sink")"
NIC_PRIMARY="$(ip -o route show default | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
echo "PRIMARY_NIC=${NIC_PRIMARY}"
ethtool -i "$NIC_PRIMARY" 2>/dev/null | grep -E '^(driver|version):' || true
REMOTE_BUILD

wait "$LG_PREP_PID"

echo "==> [6/9] Transferring compiled binaries (hallow-benchgen, syslog_blaster, fast_http_sink) to LOADGEN & validating Hallow configs"
mkdir -p "$XFER_DIR"
scp $SSH_OPTS -q \
  "ec2-user@${SUT_PUB}:/home/ec2-user/bin/hallow-benchgen" \
  "ec2-user@${SUT_PUB}:/home/ec2-user/bin/syslog_blaster" \
  "ec2-user@${SUT_PUB}:/home/ec2-user/bin/fast_http_sink" \
  "$XFER_DIR/"
scp $SSH_OPTS -q \
  "${XFER_DIR}/hallow-benchgen" \
  "${XFER_DIR}/syslog_blaster" \
  "${XFER_DIR}/fast_http_sink" \
  "ec2-user@${LG_PUB}:/home/ec2-user/bin/"
ssh -n $SSH_OPTS "ec2-user@${LG_PUB}" "chmod +x /home/ec2-user/bin/hallow-benchgen /home/ec2-user/bin/syslog_blaster /home/ec2-user/bin/fast_http_sink"
rm -rf "$XFER_DIR"

# Write & strictly validate all Hallow ceiling configs on SUT
ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash -s "$LG_PRIV" "$ENGINE_SHARDS" <<'WRITE_CONFIGS'
set -euo pipefail
LG_PRIV="$1"
SHARDS="$2"

# Ceiling A & D: High-NIC Raw OTLP HTTP/gRPC Traces (16 pinned shards, SO_REUSEPORT, 8 GiB slab arena)
cat > "$HOME/hallow-ceiling-traces.toml" <<EOF
[logging]
level = "warn"

[ingress]
grpc_addr = "0.0.0.0:4317"
http_addr = "0.0.0.0:4318"
admin_addr = "0.0.0.0:9090"
engine_shards = ${SHARDS}
pin_shard_cores = true
reuse_port = true
max_request_bytes = "32MiB"
max_decompressed_bytes = "64MiB"
ingest_queue_capacity = 65536
max_ingest_queue_bytes = "512MiB"

[arena]
max_trace_mem = "8GiB"
decision_wait = "1s"
late_span_window = "500ms"
evict_watermark = 0.85
target_watermark = 0.75

[sampling]
keep_errors = true
keep_http_5xx = true
latency_threshold = "2s"
probabilistic_rate = 0.01

[red_metrics]
enabled = true
flush_interval = "5s"
max_series = 10000

[hot_export]
enabled = true
endpoint = "http://${LG_PRIV}:4319"
protocol = "http"
batch_max_spans = 4096
flush_interval = "200ms"
timeout = "15s"
queue_capacity = 65536
max_retries = 5

[cardinality]
enabled = false

[logs]
enabled = false

[pii]
enabled = false
EOF

# Ceiling B: High-Bandwidth Syslog TCP (32 streams) + PII Redaction + Zero-Drop ClickHouse RowBinary Egress
cat > "$HOME/hallow-ceiling-syslog.toml" <<EOF
[logging]
level = "warn"

[ingress]
grpc_addr = "0.0.0.0:4317"
http_addr = "0.0.0.0:4318"
admin_addr = "0.0.0.0:9090"
engine_shards = ${SHARDS}
pin_shard_cores = true
reuse_port = true
max_request_bytes = "32MiB"
max_decompressed_bytes = "64MiB"
ingest_queue_capacity = 65536
max_ingest_queue_bytes = "512MiB"

[hot_export]
enabled = false

[cardinality]
enabled = false

[logs]
enabled = false

[pii]
enabled = true
default_action = "mask"
detect_email = true
detect_credit_card = true
detect_ssn = true
detect_aws_key = false
detect_gcp_key = false
detect_github_token = false
detect_jwt = false

[sources.syslog]
enabled = true
udp_addr = ""
tcp_addr = "0.0.0.0:6514"
batch_max_records = 2048
flush_interval_ms = 20
reuse_port = true

[destinations]
enabled = true

[[destinations.destinations]]
name = "dest_clickhouse_rb"
kind = "clickhouse"
endpoint = "http://${LG_PRIV}:4319"
database = "default"
table = "hallow_logs"
format = "row_binary"
concurrency = 32
queue_capacity = 8192
max_queue_bytes = 268435456
on_backpressure = "block"
max_retries = 2
timeout_ms = 15000

[[destinations.routes]]
name = "syslog_to_clickhouse"
match_signal = "logs"
match_service = "*"
targets = ["dest_clickhouse_rb"]
pool_mode = "fanout"
final_route = true
EOF

# Ceiling C: Simultaneous Multi-Signal Saturation (OTLP Traces + Metrics + Syslog TCP + Splunk HEC JSON
#            with PII Redaction + Drain Folding + Tail Sampling + Cardinality Firewall)
cat > "$HOME/hallow-ceiling-multisig.toml" <<EOF
[logging]
level = "warn"

[ingress]
grpc_addr = "0.0.0.0:4317"
http_addr = "0.0.0.0:4318"
admin_addr = "0.0.0.0:9090"
engine_shards = ${SHARDS}
pin_shard_cores = true
reuse_port = true
max_request_bytes = "32MiB"
max_decompressed_bytes = "64MiB"
ingest_queue_capacity = 65536
max_ingest_queue_bytes = "512MiB"

[arena]
max_trace_mem = "4GiB"
decision_wait = "1s"
late_span_window = "500ms"
evict_watermark = 0.85
target_watermark = 0.75

[sampling]
keep_errors = true
keep_http_5xx = true
latency_threshold = "2s"
probabilistic_rate = 0.02

[red_metrics]
enabled = true
flush_interval = "5s"
max_series = 10000

[hot_export]
enabled = true
endpoint = "http://${LG_PRIV}:4319"
protocol = "http"
batch_max_spans = 4096
flush_interval = "200ms"
timeout = "15s"
queue_capacity = 65536
max_retries = 5

[hot_export.traces]
endpoint = "http://${LG_PRIV}:4320"
protocol = "http"

[cardinality]
enabled = true
max_cardinality_mem = "64MiB"
default_max_label_cardinality = 500
window_interval = "10m"
action = "rewrite_overflow"
allowlist_keys = ["env", "service.name"]

[logs]
enabled = true
fold_window = "2s"
max_templates = 4096
batch_max_records = 2048

[pii]
enabled = true
default_action = "mask"
detect_email = true
detect_credit_card = true
detect_ssn = true
detect_aws_key = false
detect_gcp_key = false
detect_github_token = false
detect_jwt = false

[sources.syslog]
enabled = true
udp_addr = ""
tcp_addr = "0.0.0.0:6514"
batch_max_records = 2048
flush_interval_ms = 20
reuse_port = true

[sources.http]
enabled = true
addr = "0.0.0.0:8088"
splunk_hec_token = "bench-hec"
reuse_port = true

[destinations]
enabled = true

[[destinations.destinations]]
name = "dest_clickhouse_rb"
kind = "clickhouse"
endpoint = "http://${LG_PRIV}:4319"
database = "default"
table = "hallow_logs"
format = "row_binary"
concurrency = 32
queue_capacity = 8192
max_queue_bytes = 268435456
on_backpressure = "block"
max_retries = 2
timeout_ms = 15000

[[destinations.routes]]
name = "logs_to_clickhouse"
match_signal = "logs"
match_service = "*"
targets = ["dest_clickhouse_rb"]
pool_mode = "fanout"
final_route = true
EOF

"$HOME/bin/hallow" validate -c "$HOME/hallow-ceiling-traces.toml"
"$HOME/bin/hallow" validate -c "$HOME/hallow-ceiling-syslog.toml"
"$HOME/bin/hallow" validate -c "$HOME/hallow-ceiling-multisig.toml"
echo "ALL_CONFIGS_VALID"
WRITE_CONFIGS

# ---- SUT lifecycle + kernel NIC/RSS/CPU telemetry helpers ----
start_sut() {
  local unit="$1"
  local cfg="$2"
  local label="$3"
  local wait_ports="$4"

  ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash -s "$unit" "$cfg" "$label" "$LG_PRIV" "$wait_ports" <<'REMOTE_START_SUT'
set -euo pipefail
UNIT="$1"; CFG="$2"; LABEL="$3"; LG_PRIV="$4"; WAIT_PORTS="$5"

sudo systemctl stop "${UNIT}.service" >/dev/null 2>&1 || true
sudo systemctl reset-failed "${UNIT}.service" >/dev/null 2>&1 || true
sudo pkill -9 -x hallow >/dev/null 2>&1 || true
pkill -f "/tmp/sut-sampler.sh" >/dev/null 2>&1 || true
sleep 0.5

sudo systemd-run --unit="${UNIT}" --quiet \
  -p CPUAccounting=yes -p MemoryAccounting=yes \
  -p MemoryMax=24G -p MemorySwapMax=0 \
  -p TasksMax=8192 -p LimitNOFILE=262144 \
  -p WorkingDirectory=/home/ec2-user \
  /home/ec2-user/bin/hallow run -c "${CFG}"

for _ in $(seq 1 120); do
  if curl -sf http://127.0.0.1:9090/readyz >/dev/null 2>&1; then
    all_open=1
    for p in $WAIT_PORTS; do
      if ! ss -ltn | grep -q ":${p} "; then all_open=0; break; fi
    done
    if [ "$all_open" -eq 1 ]; then break; fi
  fi
  sleep 0.1
done
curl -sf http://127.0.0.1:9090/readyz >/dev/null

NIC="$(ip -o route get "$LG_PRIV" | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
RX0="$(cat "/sys/class/net/${NIC}/statistics/rx_bytes")"
TX0="$(cat "/sys/class/net/${NIC}/statistics/tx_bytes")"
CPU0="$(systemctl show -p CPUUsageNSec --value "${UNIT}.service" 2>/dev/null || echo 0)"
[ "$CPU0" = "[not set]" ] && CPU0=0
PID="$(pgrep -x hallow | head -n 1)"
CLK_TCK="$(getconf CLK_TCK)"
PROC_TICKS0="$(awk '{print $14 + $15}' "/proc/${PID}/stat" 2>/dev/null || echo 0)"

cat > "/tmp/${LABEL}.before" <<EOF
NIC=${NIC}
RX0=${RX0}
TX0=${TX0}
CPU0=${CPU0}
PID=${PID}
CLK_TCK=${CLK_TCK}
PROC_TICKS0=${PROC_TICKS0}
EOF

# Background 250ms kernel NIC + VmRSS/VmHWM sampler
cat > /tmp/sut-sampler.sh <<'SAMPLER'
#!/usr/bin/env bash
NIC="$1"; PID="$2"; OUT="$3"
echo "ts_ms,rx_bytes,tx_bytes,vm_rss_kb,vm_hwm_kb" > "$OUT"
while [ -r "/proc/${PID}/status" ]; do
  TS="$(date +%s%3N)"
  RX="$(cat "/sys/class/net/${NIC}/statistics/rx_bytes" 2>/dev/null || echo 0)"
  TX="$(cat "/sys/class/net/${NIC}/statistics/tx_bytes" 2>/dev/null || echo 0)"
  RSS="$(awk '/^VmRSS:/{print $2}' "/proc/${PID}/status" 2>/dev/null || echo 0)"
  HWM="$(awk '/^VmHWM:/{print $2}' "/proc/${PID}/status" 2>/dev/null || echo 0)"
  echo "${TS},${RX},${TX},${RSS:-0},${HWM:-0}" >> "$OUT"
  sleep 0.25
done
SAMPLER
chmod +x /tmp/sut-sampler.sh
nohup /tmp/sut-sampler.sh "$NIC" "$PID" "/tmp/${LABEL}.nic.csv" >/dev/null 2>&1 &
echo $! > "/tmp/${LABEL}.sampler.pid"
REMOTE_START_SUT
}

stop_sut_and_collect() {
  local unit="$1"
  local label="$2"

  ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash -s "$unit" "$label" <<'REMOTE_STOP_SUT' > "${OUT_DIR}/${label}.sut.txt"
set -euo pipefail
UNIT="$1"; LABEL="$2"
source "/tmp/${LABEL}.before"

if [ -f "/tmp/${LABEL}.sampler.pid" ]; then
  kill "$(cat "/tmp/${LABEL}.sampler.pid")" >/dev/null 2>&1 || true
  rm -f "/tmp/${LABEL}.sampler.pid"
fi

RX1="$(cat "/sys/class/net/${NIC}/statistics/rx_bytes")"
TX1="$(cat "/sys/class/net/${NIC}/statistics/tx_bytes")"
CPU1="$(systemctl show -p CPUUsageNSec --value "${UNIT}.service" 2>/dev/null || echo 0)"
[ "$CPU1" = "[not set]" ] && CPU1=0
PROC_TICKS1="$(awk '{print $14 + $15}' "/proc/${PID}/stat" 2>/dev/null || echo 0)"
VM_RSS_KB="$(awk '/^VmRSS:/{print $2}' "/proc/${PID}/status" 2>/dev/null || echo 0)"
VM_HWM_KB="$(awk '/^VmHWM:/{print $2}' "/proc/${PID}/status" 2>/dev/null || echo 0)"

CG="$(systemctl show -p ControlGroup --value "${UNIT}.service" 2>/dev/null || true)"
CGROUP_PEAK_BYTES=0
OOM_KILLS=0
if [ -n "$CG" ] && [ -d "/sys/fs/cgroup${CG}" ]; then
  CGROUP_PEAK_BYTES="$(cat "/sys/fs/cgroup${CG}/memory.peak" 2>/dev/null || echo 0)"
  OOM_KILLS="$(awk '/^oom_kill /{print $2}' "/sys/fs/cgroup${CG}/memory.events" 2>/dev/null || echo 0)"
fi

curl -sf http://127.0.0.1:9090/metrics > "/tmp/${LABEL}.metrics.txt" 2>/dev/null || true
sudo systemctl stop "${UNIT}.service" >/dev/null 2>&1 || true

DELTA_RX=$((RX1 - RX0))
DELTA_TX=$((TX1 - TX0))
DELTA_CPU_NS=$((CPU1 - CPU0))
DELTA_PROC_TICKS=$((PROC_TICKS1 - PROC_TICKS0))

cat <<EOF
NIC=${NIC}
RX0=${RX0}
RX1=${RX1}
TX0=${TX0}
TX1=${TX1}
DELTA_RX_BYTES=${DELTA_RX}
DELTA_TX_BYTES=${DELTA_TX}
DELTA_CPU_NS=${DELTA_CPU_NS}
DELTA_PROC_TICKS=${DELTA_PROC_TICKS}
CLK_TCK=${CLK_TCK}
VM_RSS_KB=${VM_RSS_KB:-0}
VM_HWM_KB=${VM_HWM_KB:-0}
CGROUP_PEAK_BYTES=${CGROUP_PEAK_BYTES:-0}
OOM_KILLS=${OOM_KILLS:-0}
EOF
REMOTE_STOP_SUT

  scp $SSH_OPTS -q "ec2-user@${SUT_PUB}:/tmp/${label}.nic.csv"     "${OUT_DIR}/${label}.nic.csv"
  scp $SSH_OPTS -q "ec2-user@${SUT_PUB}:/tmp/${label}.metrics.txt" "${OUT_DIR}/${label}.metrics.txt"
}

echo ""
echo "==> [7/9] Executing 4 Hardware-Ceiling Workloads across 50 Gbps ENA Cluster Placement Group"

# ==============================================================================
# CEILING A: Raw OTLP HTTP Traces (16,000,000 spans, 16 pinned shards, 8 GiB arena)
# ==============================================================================
TOTAL_A_SPANS=$((CEILING_A_WORKERS * CEILING_A_TRACES_PER_WORKER * CEILING_A_SPANS_PER_TRACE))
echo ""
echo ">>> CEILING A: Raw OTLP HTTP Traces (${TOTAL_A_SPANS} spans, engine_shards=${ENGINE_SHARDS}, pin_shard_cores=true, reuse_port=true, max_trace_mem=8GiB)"
start_sut "hallow-v019-ca" "/home/ec2-user/hallow-ceiling-traces.toml" "ceiling_a" "4318"

ssh $SSH_OPTS "ec2-user@${LG_PUB}" bash -s \
  "$SUT_PRIV" "$CEILING_A_WORKERS" "$CEILING_A_TRACES_PER_WORKER" "$CEILING_A_SPANS_PER_TRACE" \
  "$CEILING_A_SPANS_PER_BATCH" "$CEILING_A_PADDING_BYTES" "$CEILING_A_CONCURRENCY" <<'RUN_CEILING_A'
set -euo pipefail
SUT_PRIV="$1"; WORKERS="$2"; TRACES="$3"; SPT="$4"; BATCH="$5"; PAD="$6"; CONC="$7"
pkill -9 -x hallow-benchgen 2>/dev/null || true
pkill -9 -x fast_http_sink 2>/dev/null || true
rm -f /tmp/ca_w*.json

# Launch Worker 1 with built-in GroundTruthSink on :4319 to verify 100% trace_id error/slow recall
/home/ec2-user/bin/hallow-benchgen \
  --mode traces --target "http://${SUT_PRIV}:4318" --protocol http \
  --traces "$TRACES" --spans-per-trace "$SPT" --spans-per-batch "$BATCH" \
  --padding-bytes "$PAD" --concurrency "$CONC" \
  --error-rate 0.02 --slow-rate 0.01 --seed 101 \
  --sink-bind 0.0.0.0:4319 --drain-wait-ms 8000 \
  > /tmp/ca_w1.json &
PIDS=($!)

# Wait until GroundTruthSink :4319 is bound before spawning remaining concurrent workers
for _ in $(seq 1 60); do
  if ss -ltn | grep -q ":4319 "; then break; fi
  sleep 0.05
done

for w in $(seq 2 "$WORKERS"); do
  /home/ec2-user/bin/hallow-benchgen \
    --mode traces --target "http://${SUT_PRIV}:4318" --protocol http \
    --traces "$TRACES" --spans-per-trace "$SPT" --spans-per-batch "$BATCH" \
    --padding-bytes "$PAD" --concurrency "$CONC" \
    --error-rate 0.02 --slow-rate 0.01 --seed $((100 + w)) \
    --drain-wait-ms 0 \
    > "/tmp/ca_w${w}.json" &
  PIDS+=($!)
done

FAIL=0
for p in "${PIDS[@]}"; do wait "$p" || FAIL=1; done
exit "$FAIL"
RUN_CEILING_A

for w in $(seq 1 "$CEILING_A_WORKERS"); do
  scp $SSH_OPTS -q "ec2-user@${LG_PUB}:/tmp/ca_w${w}.json" "${OUT_DIR}/ceiling_a_w${w}.json"
done
stop_sut_and_collect "hallow-v019-ca" "ceiling_a"

# ==============================================================================
# CEILING B: High-Bandwidth Syslog TCP (5,000,000 ~512B events, 32 streams)
#            + PII Redaction + Zero-Drop ClickHouse RowBinary Egress
# ==============================================================================
echo ""
echo ">>> CEILING B: High-Bandwidth Syslog TCP (${CEILING_B_EVENTS} x ${CEILING_B_EVENT_BYTES}B across ${CEILING_B_STREAMS} streams) + PII Redaction -> ClickHouse RowBinary"

# Start fast C HTTP/1.1 keep-alive counter + overlap-safe PII leak detector sink on LOADGEN :4319
ssh -n $SSH_OPTS "ec2-user@${LG_PUB}" \
  "pkill -9 -x hallow-benchgen 2>/dev/null || true; pkill -9 -x fast_http_sink 2>/dev/null || true; nohup /home/ec2-user/bin/fast_http_sink 4319 >/tmp/fast_sink.log 2>&1 & for _ in \$(seq 1 40); do curl -sf http://127.0.0.1:4319/_sink_stats >/dev/null && exit 0; sleep 0.05; done; exit 1"

start_sut "hallow-v019-cb" "/home/ec2-user/hallow-ceiling-syslog.toml" "ceiling_b" "6514"

now_ms() {
  python3 -c 'import time; print(time.monotonic_ns() // 1_000_000)'
}

T_CB_START_MS="$(now_ms)"
ssh $SSH_OPTS "ec2-user@${LG_PUB}" \
  "/home/ec2-user/bin/syslog_blaster '${SUT_PRIV}' 6514 '${CEILING_B_EVENTS}' '${CEILING_B_STREAMS}' '${CEILING_B_EVENT_BYTES}' pii 0" \
  | tee "${OUT_DIR}/ceiling_b_blaster.json"

# Wait until Hallow has drained 100% of ingested Syslog events to ClickHouse fast_http_sink (zero-drop proof!)
DRAIN_RESULT="$(ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash -s "$CEILING_B_EVENTS" <<'WAIT_CB_DRAIN'
set -euo pipefail
TARGET="$1"
LAST_SENT=0
STABLE=0
for _ in $(seq 1 200); do
  M="$(curl -sf http://127.0.0.1:9090/metrics 2>/dev/null || true)"
  IN="$(echo "$M" | awk '$1=="hallow_source_events_total{source=\"syslog\"}"{printf "%.0f", $2}')"
  SENT="$(echo "$M" | awk '/^hallow_dest_events_sent_total/{sum+=$2} END{printf "%.0f", sum+0}')"
  IN="${IN:-0}"; SENT="${SENT:-0}"
  if [ "$SENT" -ge "$TARGET" ] && [ "$IN" -ge "$TARGET" ]; then
    echo "DRAIN_COMPLETE in=${IN} sent=${SENT}"
    exit 0
  fi
  if [ "$SENT" -eq "$LAST_SENT" ] && [ "$SENT" -gt 0 ]; then
    STABLE=$((STABLE + 1))
    if [ "$STABLE" -ge 30 ]; then
      echo "DRAIN_STABILIZED in=${IN} sent=${SENT}"
      exit 0
    fi
  else
    LAST_SENT="$SENT"
    STABLE=0
  fi
  sleep 0.1
done
echo "DRAIN_TIMEOUT in=${IN:-0} sent=${SENT:-0}"
WAIT_CB_DRAIN
)"
T_CB_END_MS="$(now_ms)"
CB_E2E_MS=$((T_CB_END_MS - T_CB_START_MS))
[ "$CB_E2E_MS" -lt 1 ] && CB_E2E_MS=1
echo "    ${DRAIN_RESULT} | e2e_drain_ms=${CB_E2E_MS}"
echo "CB_E2E_MS=${CB_E2E_MS}" > "${OUT_DIR}/ceiling_b_e2e.txt"

ssh -n $SSH_OPTS "ec2-user@${LG_PUB}" "curl -sf http://127.0.0.1:4319/_sink_stats" \
  | tee "${OUT_DIR}/ceiling_b_sink.json"
ssh -n $SSH_OPTS "ec2-user@${LG_PUB}" "pkill -9 -x fast_http_sink 2>/dev/null || true"
stop_sut_and_collect "hallow-v019-cb" "ceiling_b"

# ==============================================================================
# CEILING C: Simultaneous Multi-Signal Saturation
#   (OTLP Traces + Syslog TCP + Splunk HEC JSON + OTLP Metrics Bomb simultaneously
#    with PII Redaction + Drain Folding + Tail Sampling + Cardinality Firewall)
# ==============================================================================
echo ""
echo ">>> CEILING C: Simultaneous Multi-Signal Saturation (OTLP Traces + Syslog TCP + Splunk HEC + Metrics Bomb)"
ssh -n $SSH_OPTS "ec2-user@${LG_PUB}" \
  "pkill -9 -x hallow-benchgen 2>/dev/null || true; pkill -9 -x fast_http_sink 2>/dev/null || true; nohup /home/ec2-user/bin/fast_http_sink 4319 >/tmp/fast_sink_c.log 2>&1 & for _ in \$(seq 1 40); do curl -sf http://127.0.0.1:4319/_sink_stats >/dev/null && exit 0; sleep 0.05; done; exit 1"

start_sut "hallow-v019-cc" "/home/ec2-user/hallow-ceiling-multisig.toml" "ceiling_c" "4318 6514 8088"

ssh $SSH_OPTS "ec2-user@${LG_PUB}" bash -s \
  "$SUT_PRIV" "$CEILING_C_TRACES" "$CEILING_C_SYSLOG_EVENTS" "$CEILING_C_SYSLOG_STREAMS" \
  "$CEILING_C_HEC_PER_WORKER" "$CEILING_C_METRIC_TAGS" <<'RUN_CEILING_C'
set -euo pipefail
SUT_PRIV="$1"; TRACES="$2"; SYS_EV="$3"; SYS_STR="$4"; HEC_EV="$5"; MET_TAGS="$6"
rm -f /tmp/cc_*.json

# 1. OTLP Traces (with dedicated GroundTruthSink on :4320 verifying 100% error recall)
/home/ec2-user/bin/hallow-benchgen \
  --mode traces --target "http://${SUT_PRIV}:4318" --protocol http \
  --traces "$TRACES" --spans-per-trace 4 --spans-per-batch 1024 \
  --padding-bytes 256 --concurrency 16 \
  --error-rate 0.02 --slow-rate 0.01 --seed 301 \
  --sink-bind 0.0.0.0:4320 --drain-wait-ms 6000 \
  > /tmp/cc_traces.json &
P_TR=$!

for _ in $(seq 1 60); do
  if ss -ltn | grep -q ":4320 "; then break; fi
  sleep 0.05
done

# 2. OTLP Metrics Cardinality Bomb (1M unique user_id bomb + 50k healthy)
/home/ec2-user/bin/hallow-benchgen \
  --mode metrics-bomb --target "http://${SUT_PRIV}:4318" --protocol http \
  --unique-tags "$MET_TAGS" --bomb-metrics 5 --healthy-datapoints 50000 \
  --datapoints-per-batch 1000 --concurrency 8 --drain-wait-ms 0 \
  > /tmp/cc_metrics.json &
P_MET=$!

# 3. Splunk HEC JSON (2 parallel workers = 2M events with embedded PII + repetitive templates)
/home/ec2-user/bin/hallow-benchgen \
  --mode splunk-hec --target "http://${SUT_PRIV}:8088/services/collector/event" \
  --auth-header "Splunk bench-hec" \
  --log-records "$HEC_EV" --logs-per-batch 500 --concurrency 16 --drain-wait-ms 0 \
  > /tmp/cc_hec1.json &
P_H1=$!

/home/ec2-user/bin/hallow-benchgen \
  --mode splunk-hec --target "http://${SUT_PRIV}:8088/services/collector/event" \
  --auth-header "Splunk bench-hec" \
  --log-records "$HEC_EV" --logs-per-batch 500 --concurrency 16 --drain-wait-ms 0 \
  > /tmp/cc_hec2.json &
P_H2=$!

# 4. Syslog TCP 512B storm (400ms start delay so it overlaps squarely during active OTLP/HEC burst)
/home/ec2-user/bin/syslog_blaster "$SUT_PRIV" 6514 "$SYS_EV" "$SYS_STR" 512 storm 400 \
  > /tmp/cc_syslog.json &
P_SYS=$!

FAIL=0
wait "$P_SYS" || FAIL=1
wait "$P_H1"  || FAIL=1
wait "$P_H2"  || FAIL=1
wait "$P_MET" || FAIL=1
wait "$P_TR"  || FAIL=1
sleep 3
curl -sf http://127.0.0.1:4319/_sink_stats > /tmp/cc_sink.json || echo '{}' > /tmp/cc_sink.json
pkill -9 -x fast_http_sink 2>/dev/null || true
exit "$FAIL"
RUN_CEILING_C

for f in cc_traces.json cc_metrics.json cc_hec1.json cc_hec2.json cc_syslog.json cc_sink.json; do
  scp $SSH_OPTS -q "ec2-user@${LG_PUB}:/tmp/${f}" "${OUT_DIR}/ceiling_c_${f#cc_}"
done
stop_sut_and_collect "hallow-v019-cc" "ceiling_c"

# ==============================================================================
# CEILING D: Raw OTLP gRPC (HTTP/2) Traces (8,000,000 spans, 16 pinned shards, 8 GiB arena)
# ==============================================================================
TOTAL_D_SPANS=$((CEILING_D_WORKERS * CEILING_D_TRACES_PER_WORKER * CEILING_D_SPANS_PER_TRACE))
echo ""
echo ">>> CEILING D: Raw OTLP gRPC (HTTP/2) Traces (${TOTAL_D_SPANS} spans, engine_shards=${ENGINE_SHARDS}, pin_shard_cores=true, reuse_port=true, max_trace_mem=8GiB)"
start_sut "hallow-v019-cd" "/home/ec2-user/hallow-ceiling-traces.toml" "ceiling_d" "4317"

ssh $SSH_OPTS "ec2-user@${LG_PUB}" bash -s \
  "$SUT_PRIV" "$CEILING_D_WORKERS" "$CEILING_D_TRACES_PER_WORKER" "$CEILING_D_SPANS_PER_TRACE" \
  "$CEILING_D_SPANS_PER_BATCH" "$CEILING_D_PADDING_BYTES" "$CEILING_D_CONCURRENCY" <<'RUN_CEILING_D'
set -euo pipefail
SUT_PRIV="$1"; WORKERS="$2"; TRACES="$3"; SPT="$4"; BATCH="$5"; PAD="$6"; CONC="$7"
pkill -9 -x hallow-benchgen 2>/dev/null || true
pkill -9 -x fast_http_sink 2>/dev/null || true
rm -f /tmp/cd_w*.json

/home/ec2-user/bin/hallow-benchgen \
  --mode traces --target "http://${SUT_PRIV}:4317" --protocol grpc \
  --traces "$TRACES" --spans-per-trace "$SPT" --spans-per-batch "$BATCH" \
  --padding-bytes "$PAD" --concurrency "$CONC" \
  --error-rate 0.02 --slow-rate 0.01 --seed 201 \
  --sink-bind 0.0.0.0:4319 --drain-wait-ms 8000 \
  > /tmp/cd_w1.json &
PIDS=($!)

for _ in $(seq 1 60); do
  if ss -ltn | grep -q ":4319 "; then break; fi
  sleep 0.05
done

for w in $(seq 2 "$WORKERS"); do
  /home/ec2-user/bin/hallow-benchgen \
    --mode traces --target "http://${SUT_PRIV}:4317" --protocol grpc \
    --traces "$TRACES" --spans-per-trace "$SPT" --spans-per-batch "$BATCH" \
    --padding-bytes "$PAD" --concurrency "$CONC" \
    --error-rate 0.02 --slow-rate 0.01 --seed $((200 + w)) \
    --drain-wait-ms 0 \
    > "/tmp/cd_w${w}.json" &
  PIDS+=($!)
done

FAIL=0
for p in "${PIDS[@]}"; do wait "$p" || FAIL=1; done
exit "$FAIL"
RUN_CEILING_D

for w in $(seq 1 "$CEILING_D_WORKERS"); do
  scp $SSH_OPTS -q "ec2-user@${LG_PUB}:/tmp/cd_w${w}.json" "${OUT_DIR}/ceiling_d_w${w}.json"
done
stop_sut_and_collect "hallow-v019-cd" "ceiling_d"

echo ""
echo "==> [8/9] Aggregating exact hardware-ceiling metrics, kernel NIC wire Gbps, and AWS \$/TB"
cat > "${OUT_DIR}/run_meta.env" <<EOF
RUN_ID=${RUN_ID}
AWS_REGION=${AWS_REGION}
TARGET_AZ=${TARGET_AZ}
INSTANCE_TYPE=${INSTANCE_TYPE}
INST_ARCH=${INST_ARCH}
INST_VCPUS=${INST_VCPUS}
INST_MEM_MIB=${INST_MEM_MIB}
INST_NET=${INST_NET}
HOURLY_USD=${HOURLY_USD}
ENGINE_SHARDS=${ENGINE_SHARDS}
CEILING_A_WORKERS=${CEILING_A_WORKERS}
CEILING_D_WORKERS=${CEILING_D_WORKERS}
EOF

python3 - "$OUT_DIR" <<'PYEOF' | tee "${OUT_DIR}/summary.md"
import csv
import json
import os
import re
import sys

out_dir = sys.argv[1]

def read_kv(path):
    res = {}
    with open(path) as f:
        for line in f:
            line = line.strip()
            if "=" in line:
                k, v = line.split("=", 1)
                res[k.strip()] = v.strip()
    return res

def read_json(path):
    with open(path) as f:
        return json.load(f)

def read_metrics(path):
    exact = {}
    prefix_sums = {}
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) < 2:
                continue
            name, val_s = parts[0], parts[-1]
            try:
                val = float(val_s)
            except ValueError:
                continue
            exact[name] = exact.get(name, 0.0) + val
            base = name.split("{", 1)[0]
            prefix_sums[base] = prefix_sums.get(base, 0.0) + val
    return exact, prefix_sums

def nic_stats(csv_path, threshold_mbps=50.0):
    rows = []
    with open(csv_path) as f:
        r = csv.DictReader(f)
        for row in r:
            try:
                rows.append((
                    int(row["ts_ms"]),
                    int(row["rx_bytes"]),
                    int(row["tx_bytes"]),
                    int(row["vm_rss_kb"]),
                    int(row["vm_hwm_kb"]),
                ))
            except Exception:
                pass
    if len(rows) < 2:
        return {"peak_1s_rx_gbps": 0.0, "peak_1s_tx_gbps": 0.0, "active_span_s": 0.0, "max_rss_mib": 0.0}

    peak_1s_rx = 0.0
    peak_1s_tx = 0.0
    first_active = None
    last_active = None
    max_rss_kb = 0

    for i in range(len(rows)):
        max_rss_kb = max(max_rss_kb, rows[i][3], rows[i][4])
        if i > 0:
            dt_s = (rows[i][0] - rows[i - 1][0]) / 1000.0
            if dt_s > 0:
                rx_mbps = ((rows[i][1] - rows[i - 1][1]) * 8.0) / (dt_s * 1e6)
                if rx_mbps >= threshold_mbps:
                    if first_active is None:
                        first_active = rows[i - 1][0]
                    last_active = rows[i][0]
        # Sliding ~1s window
        for j in range(i - 1, -1, -1):
            dt_ms = rows[i][0] - rows[j][0]
            if dt_ms >= 900:
                dt_s = dt_ms / 1000.0
                rx_g = ((rows[i][1] - rows[j][1]) * 8.0) / (dt_s * 1e9)
                tx_g = ((rows[i][2] - rows[j][2]) * 8.0) / (dt_s * 1e9)
                if rx_g > peak_1s_rx:
                    peak_1s_rx = rx_g
                if tx_g > peak_1s_tx:
                    peak_1s_tx = tx_g
                break

    active_span_s = ((last_active - first_active) / 1000.0) if (first_active is not None and last_active is not None and last_active > first_active) else 0.0
    return {
        "peak_1s_rx_gbps": peak_1s_rx,
        "peak_1s_tx_gbps": peak_1s_tx,
        "active_span_s": active_span_s,
        "max_rss_mib": max_rss_kb / 1024.0,
    }

def cpu_metrics(sut_kv, active_s, vcpus):
    cpu_ns = int(sut_kv.get("DELTA_CPU_NS", "0") or 0)
    if cpu_ns > 0:
        cpu_s = cpu_ns / 1e9
    else:
        ticks = int(sut_kv.get("DELTA_PROC_TICKS", "0") or 0)
        clk = max(int(sut_kv.get("CLK_TCK", "100") or 100), 1)
        cpu_s = ticks / float(clk)
    cores = cpu_s / max(active_s, 0.001)
    pct = min((cores / max(vcpus, 1)) * 100.0, 100.0)
    return cores, pct

def usd_per_tb(hourly_usd, active_s, wire_bytes):
    if wire_bytes <= 0 or active_s <= 0:
        return 0.0
    tb = wire_bytes / 1e12
    cost = (hourly_usd / 3600.0) * active_s
    return cost / tb

def fmt_int(n):
    return f"{int(round(n)):,}"

def fmt_ms(us):
    return f"{us / 1000.0:.2f} ms"

meta = read_kv(os.path.join(out_dir, "run_meta.env"))
vcpus = int(meta["INST_VCPUS"])
hourly_usd = float(meta["HOURLY_USD"])
inst_type = meta["INSTANCE_TYPE"]
az = meta["TARGET_AZ"]
shards = int(meta["ENGINE_SHARDS"])

summary_rows = []
summary_json = {"meta": meta, "workloads": {}}

# ---- Ceiling A (OTLP HTTP Traces) & Ceiling D (OTLP gRPC Traces) ----
for key, label, proto_name, n_workers in [
    ("ceiling_a", "Ceiling A: OTLP HTTP Traces", "HTTP/1.1", int(meta["CEILING_A_WORKERS"])),
    ("ceiling_d", "Ceiling D: OTLP gRPC Traces", "HTTP/2 gRPC", int(meta["CEILING_D_WORKERS"])),
]:
    workers = [read_json(os.path.join(out_dir, f"{key}_w{w}.json")) for w in range(1, n_workers + 1)]
    sut = read_kv(os.path.join(out_dir, f"{key}.sut.txt"))
    exact_m, base_m = read_metrics(os.path.join(out_dir, f"{key}.metrics.txt"))
    nst = nic_stats(os.path.join(out_dir, f"{key}.nic.csv"))

    total_spans = sum(w["total_spans_sent"] for w in workers)
    max_elapsed_s = max(w["elapsed_ms"] for w in workers) / 1000.0
    active_s = max(max_elapsed_s, 0.001)
    sps = total_spans / active_s

    rx_bytes = int(sut["DELTA_RX_BYTES"])
    tx_bytes = int(sut["DELTA_TX_BYTES"])
    rx_gbps = (rx_bytes * 8.0) / (active_s * 1e9)
    tx_gbps = (tx_bytes * 8.0) / (active_s * 1e9)

    p50_us = sorted(w["latency_p50_us"] for w in workers)[len(workers) // 2]
    p95_us = max(w["latency_p95_us"] for w in workers)
    p99_us = max(w["latency_p99_us"] for w in workers)

    rss_mib = max(int(sut["VM_HWM_KB"]) / 1024.0, nst["max_rss_mib"])
    cg_mib = int(sut["CGROUP_PEAK_BYTES"]) / (1024.0 * 1024.0)
    cores, cpu_pct = cpu_metrics(sut, active_s, vcpus)
    cost_tb = usd_per_tb(hourly_usd, active_s, rx_bytes)

    w1 = workers[0]
    err_recall = w1["error_recall_pct"]
    slow_recall = w1["slow_recall_pct"]
    exp_err_all = sum(w["expected_error_traces"] for w in workers)
    hallow_err_decided = int(exact_m.get('hallow_traces_decided_total{reason="error"}', 0))
    hot_drops = int(exact_m.get("hallow_hot_export_dropped_total", 0))
    hot_fails = int(exact_m.get("hallow_hot_export_failed_total", 0))
    req_fails = sum(w["failed_requests"] for w in workers)
    ooms = int(sut.get("OOM_KILLS", "0"))

    integrity = (
        f"Err recall {err_recall:.2f}% (decided {fmt_int(hallow_err_decided)}/{fmt_int(exp_err_all)}), "
        f"Slow {slow_recall:.2f}%, drops={hot_drops}, fails={req_fails}, OOM={ooms}"
    )
    summary_rows.append((
        label,
        f"{fmt_int(total_spans)} spans ({proto_name})",
        f"{fmt_int(sps)} spans/s",
        f"{rx_gbps:.2f} Gbps (peak 1s: {nst['peak_1s_rx_gbps']:.2f})",
        f"{fmt_ms(p50_us)} / {fmt_ms(p95_us)} / {fmt_ms(p99_us)}",
        f"{rss_mib:.0f} MiB (cg {cg_mib:.0f} MiB)",
        f"{cpu_pct:.1f}% ({cores:.1f}/{vcpus}c)",
        f"${cost_tb:.3f}/TB",
        integrity,
    ))
    summary_json["workloads"][key] = {
        "label": label,
        "total_events": total_spans,
        "active_s": round(active_s, 3),
        "events_per_sec": round(sps, 1),
        "rx_bytes": rx_bytes,
        "tx_bytes": tx_bytes,
        "sustained_rx_gbps": round(rx_gbps, 3),
        "sustained_tx_gbps": round(tx_gbps, 3),
        "peak_1s_rx_gbps": round(nst["peak_1s_rx_gbps"], 3),
        "latency_p50_us": p50_us,
        "latency_p95_us": p95_us,
        "latency_p99_us": p99_us,
        "peak_vm_hwm_mib": round(rss_mib, 1),
        "cgroup_peak_mib": round(cg_mib, 1),
        "cpu_cores": round(cores, 2),
        "cpu_pct": round(cpu_pct, 1),
        "usd_per_tb": round(cost_tb, 4),
        "error_recall_pct": err_recall,
        "slow_recall_pct": slow_recall,
        "hallow_err_decided": hallow_err_decided,
        "expected_err_all": exp_err_all,
        "hot_drops": hot_drops,
        "hot_fails": hot_fails,
        "req_fails": req_fails,
        "oom_kills": ooms,
    }

# ---- Ceiling B (High-Bandwidth Syslog TCP + PII Redaction + ClickHouse RowBinary) ----
cb_blast = read_json(os.path.join(out_dir, "ceiling_b_blaster.json"))
cb_sink = read_json(os.path.join(out_dir, "ceiling_b_sink.json"))
cb_e2e = read_kv(os.path.join(out_dir, "ceiling_b_e2e.txt"))
cb_sut = read_kv(os.path.join(out_dir, "ceiling_b.sut.txt"))
cb_exact, cb_base = read_metrics(os.path.join(out_dir, "ceiling_b.metrics.txt"))
cb_nst = nic_stats(os.path.join(out_dir, "ceiling_b.nic.csv"))

cb_events = cb_blast["total_events_sent"]
cb_e2e_s = max(int(cb_e2e["CB_E2E_MS"]) / 1000.0, cb_blast["elapsed_ms"] / 1000.0, 0.001)
cb_blast_s = max(cb_blast["elapsed_ms"] / 1000.0, 0.001)
cb_eps_e2e = cb_events / cb_e2e_s
cb_rx_bytes = int(cb_sut["DELTA_RX_BYTES"])
cb_tx_bytes = int(cb_sut["DELTA_TX_BYTES"])
cb_rx_gbps_e2e = (cb_rx_bytes * 8.0) / (cb_e2e_s * 1e9)
cb_tx_gbps_e2e = (cb_tx_bytes * 8.0) / (cb_e2e_s * 1e9)
cb_rx_gbps_ing = (cb_rx_bytes * 8.0) / (cb_blast_s * 1e9)
cb_rss_mib = max(int(cb_sut["VM_HWM_KB"]) / 1024.0, cb_nst["max_rss_mib"])
cb_cg_mib = int(cb_sut["CGROUP_PEAK_BYTES"]) / (1024.0 * 1024.0)
cb_cores, cb_cpu_pct = cpu_metrics(cb_sut, cb_e2e_s, vcpus)
cb_cost_tb = usd_per_tb(hourly_usd, cb_e2e_s, cb_rx_bytes)

cb_sys_in = int(cb_exact.get('hallow_source_events_total{source="syslog"}', 0))
cb_dest_sent = int(cb_base.get("hallow_dest_events_sent_total", 0))
cb_dest_drops = int(cb_base.get("hallow_dest_backpressure_drops_total", 0))
cb_src_drops = int(cb_exact.get("hallow_source_backpressure_drops_total", 0))
cb_pii_red = int(cb_exact.get("hallow_pii_redactions_total", 0))
cb_leaks = int(cb_sink.get("raw_pii_leaks", -1))
cb_red_batches = int(cb_sink.get("redacted_batches", 0))
cb_ooms = int(cb_sut.get("OOM_KILLS", "0"))

cb_integrity = (
    f"Egress {fmt_int(cb_dest_sent)}/{fmt_int(cb_sys_in)}, "
    f"PII redacted={fmt_int(cb_pii_red)}, leaks={cb_leaks}, "
    f"redacted_batches={fmt_int(cb_red_batches)}, drops={cb_dest_drops + cb_src_drops}, OOM={cb_ooms}"
)
summary_rows.insert(1, (
    "Ceiling B: Syslog TCP 512B + PII -> CH",
    f"{fmt_int(cb_events)} ev ({cb_rx_bytes / 1e9:.2f} GB wire)",
    f"{fmt_int(cb_eps_e2e)} ev/s",
    f"{cb_rx_gbps_e2e:.2f} Gbps RX / {cb_tx_gbps_e2e:.2f} TX (peak 1s: {cb_nst['peak_1s_rx_gbps']:.2f}, ing: {cb_rx_gbps_ing:.2f})",
    f"{fmt_ms(cb_blast['latency_p50_us'])} / {fmt_ms(cb_blast['latency_p95_us'])} / {fmt_ms(cb_blast['latency_p99_us'])}",
    f"{cb_rss_mib:.0f} MiB (cg {cb_cg_mib:.0f} MiB)",
    f"{cb_cpu_pct:.1f}% ({cb_cores:.1f}/{vcpus}c)",
    f"${cb_cost_tb:.3f}/TB",
    cb_integrity,
))
summary_json["workloads"]["ceiling_b"] = {
    "label": "Ceiling B: Syslog TCP 512B + PII -> CH",
    "total_events": cb_events,
    "e2e_s": round(cb_e2e_s, 3),
    "ingress_s": round(cb_blast_s, 3),
    "events_per_sec_e2e": round(cb_eps_e2e, 1),
    "rx_bytes": cb_rx_bytes,
    "tx_bytes": cb_tx_bytes,
    "sustained_rx_gbps_e2e": round(cb_rx_gbps_e2e, 3),
    "sustained_tx_gbps_e2e": round(cb_tx_gbps_e2e, 3),
    "ingress_rx_gbps": round(cb_rx_gbps_ing, 3),
    "peak_1s_rx_gbps": round(cb_nst["peak_1s_rx_gbps"], 3),
    "latency_p50_us": cb_blast["latency_p50_us"],
    "latency_p95_us": cb_blast["latency_p95_us"],
    "latency_p99_us": cb_blast["latency_p99_us"],
    "peak_vm_hwm_mib": round(cb_rss_mib, 1),
    "cgroup_peak_mib": round(cb_cg_mib, 1),
    "cpu_cores": round(cb_cores, 2),
    "cpu_pct": round(cb_cpu_pct, 1),
    "usd_per_tb": round(cb_cost_tb, 4),
    "syslog_in": cb_sys_in,
    "dest_events_sent": cb_dest_sent,
    "pii_redactions": cb_pii_red,
    "raw_pii_leaks": cb_leaks,
    "redacted_batches": cb_red_batches,
    "drops": cb_dest_drops + cb_src_drops,
    "oom_kills": cb_ooms,
}

# ---- Ceiling C (Simultaneous Multi-Signal Saturation) ----
cc_tr = read_json(os.path.join(out_dir, "ceiling_c_traces.json"))
cc_met = read_json(os.path.join(out_dir, "ceiling_c_metrics.json"))
cc_h1 = read_json(os.path.join(out_dir, "ceiling_c_hec1.json"))
cc_h2 = read_json(os.path.join(out_dir, "ceiling_c_hec2.json"))
cc_sys = read_json(os.path.join(out_dir, "ceiling_c_syslog.json"))
cc_sink = read_json(os.path.join(out_dir, "ceiling_c_sink.json"))
cc_sut = read_kv(os.path.join(out_dir, "ceiling_c.sut.txt"))
cc_exact, cc_base = read_metrics(os.path.join(out_dir, "ceiling_c.metrics.txt"))
cc_nst = nic_stats(os.path.join(out_dir, "ceiling_c.nic.csv"))

cc_total_events = (
    cc_tr["total_spans_sent"]
    + cc_sys["total_events_sent"]
    + cc_h1["total_records_sent"]
    + cc_h2["total_records_sent"]
    + cc_met.get("total_datapoints_sent", cc_met.get("bomb_datapoints_sent", 0) + cc_met.get("healthy_datapoints_sent", 0))
)
cc_worker_max_s = max(
    cc_tr["elapsed_ms"],
    cc_sys["elapsed_ms"],
    cc_h1["elapsed_ms"],
    cc_h2["elapsed_ms"],
    cc_met["elapsed_ms"],
) / 1000.0
cc_active_s = max(cc_worker_max_s, cc_nst["active_span_s"], 0.001)
cc_eps = cc_total_events / cc_active_s
cc_rx_bytes = int(cc_sut["DELTA_RX_BYTES"])
cc_tx_bytes = int(cc_sut["DELTA_TX_BYTES"])
cc_rx_gbps = (cc_rx_bytes * 8.0) / (cc_active_s * 1e9)
cc_rss_mib = max(int(cc_sut["VM_HWM_KB"]) / 1024.0, cc_nst["max_rss_mib"])
cc_cg_mib = int(cc_sut["CGROUP_PEAK_BYTES"]) / (1024.0 * 1024.0)
cc_cores, cc_cpu_pct = cpu_metrics(cc_sut, cc_active_s, vcpus)
cc_cost_tb = usd_per_tb(hourly_usd, cc_active_s, cc_rx_bytes)

cc_p50_us = cc_tr["latency_p50_us"]
cc_p95_us = cc_tr["latency_p95_us"]
cc_p99_us = max(cc_tr["latency_p99_us"], cc_met["latency_p99_us"], cc_h1["p99_us"], cc_h2["p99_us"])

cc_err_recall = cc_tr["error_recall_pct"]
cc_leaks = int(cc_sink.get("raw_pii_leaks", -1))
cc_folded = int(cc_exact.get("hallow_logs_folded_suppressed_total", 0))
cc_quar = int(cc_exact.get("hallow_metrics_attributes_quarantined_total", 0))
cc_pii = int(cc_exact.get("hallow_pii_redactions_total", 0))
cc_hot_drops = int(cc_exact.get("hallow_hot_export_dropped_total", 0))
cc_src_drops = int(cc_exact.get("hallow_source_backpressure_drops_total", 0))
cc_dest_drops = int(cc_base.get("hallow_dest_backpressure_drops_total", 0))
cc_ooms = int(cc_sut.get("OOM_KILLS", "0"))

cc_integrity = (
    f"Err recall {cc_err_recall:.2f}%, PII={fmt_int(cc_pii)} (leaks={cc_leaks}), "
    f"Drain folded={fmt_int(cc_folded)}, Card quar={fmt_int(cc_quar)}, "
    f"drops={cc_hot_drops + cc_src_drops + cc_dest_drops}, OOM={cc_ooms}"
)
summary_rows.insert(2, (
    "Ceiling C: Multi-Signal Saturation",
    f"{fmt_int(cc_total_events)} ev (4 signals)",
    f"{fmt_int(cc_eps)} ev/s",
    f"{cc_rx_gbps:.2f} Gbps (peak 1s: {cc_nst['peak_1s_rx_gbps']:.2f})",
    f"{fmt_ms(cc_p50_us)} / {fmt_ms(cc_p95_us)} / {fmt_ms(cc_p99_us)}",
    f"{cc_rss_mib:.0f} MiB (cg {cc_cg_mib:.0f} MiB)",
    f"{cc_cpu_pct:.1f}% ({cc_cores:.1f}/{vcpus}c)",
    f"${cc_cost_tb:.3f}/TB",
    cc_integrity,
))
summary_json["workloads"]["ceiling_c"] = {
    "label": "Ceiling C: Multi-Signal Saturation",
    "total_events": cc_total_events,
    "active_s": round(cc_active_s, 3),
    "events_per_sec": round(cc_eps, 1),
    "rx_bytes": cc_rx_bytes,
    "tx_bytes": cc_tx_bytes,
    "sustained_rx_gbps": round(cc_rx_gbps, 3),
    "peak_1s_rx_gbps": round(cc_nst["peak_1s_rx_gbps"], 3),
    "trace_p50_us": cc_p50_us,
    "trace_p95_us": cc_p95_us,
    "max_p99_us": cc_p99_us,
    "peak_vm_hwm_mib": round(cc_rss_mib, 1),
    "cgroup_peak_mib": round(cc_cg_mib, 1),
    "cpu_cores": round(cc_cores, 2),
    "cpu_pct": round(cc_cpu_pct, 1),
    "usd_per_tb": round(cc_cost_tb, 4),
    "error_recall_pct": cc_err_recall,
    "raw_pii_leaks": cc_leaks,
    "pii_redactions": cc_pii,
    "logs_folded_suppressed": cc_folded,
    "cardinality_quarantined": cc_quar,
    "drops": cc_hot_drops + cc_src_drops + cc_dest_drops,
    "oom_kills": cc_ooms,
}

with open(os.path.join(out_dir, "summary.json"), "w") as f:
    json.dump(summary_json, f, indent=2)

print(f"## Hallow v0.19 AWS EC2 High-NIC Hardware Ceiling Benchmark (`{inst_type}`, `{az}`, Cluster Placement Group)")
print()
print(f"- **Hardware:** 2x `{inst_type}` ({vcpus} vCPU, {int(meta['INST_MEM_MIB']) // 1024} GiB RAM, `{meta['INST_NET']}` ENA, `{meta['INST_ARCH']}`), `engine_shards={shards}`, `pin_shard_cores=true`, `reuse_port=true`")
print(f"- **Cloud Pricing:** `${hourly_usd:.4f}/hr` AWS `{meta['AWS_REGION']}` On-Demand Linux (1 SUT node)")
print(f"- **Run ID:** `{meta['RUN_ID']}` | **Artifacts:** `{out_dir}`")
print()
print("| Workload | Volume | Sustained Throughput | Measured NIC Wire Gbps | Latency (p50 / p95 / p99) | Peak VmRSS (HWM / cgroup) | CPU Util | Cloud Cost ($/TB) | Integrity & Recall |")
print("| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |")
for row in summary_rows:
    print("| " + " | ".join(row) + " |")
PYEOF

echo ""
echo "==> [9/9] Hardware-ceiling benchmark complete! Full outputs saved in ${OUT_DIR}/"
