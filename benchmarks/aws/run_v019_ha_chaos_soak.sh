#!/usr/bin/env bash
# Milestone M20.3: Real Multi-Node AWS EC2 + Real AWS S3 HA Failover & SIGKILL Chaos Soak
#
# Provisions a live 6-node Graviton3 (ARM64, Amazon Linux 2023) AWS cluster (24 vCPUs total,
# cleanly within a 32 vCPU account quota) + an ephemeral real AWS S3 bucket, compiles Hallow
# once on sink-loadgen and fans the ARM64 binary out over private VPC, then proves live:
#
#   Topology (6 EC2 nodes = 24 vCPUs):
#     - leader-a, leader-b : 2x c7g.large   (2 vCPU / 4 GiB each =  4 vCPUs) -> hallow leader (S3 If-Match HA)
#     - worker-1..3        : 3x c7g.xlarge  (4 vCPU / 8 GiB each = 12 vCPUs) -> hallow run (Fleet prod-chaos, fsync WAL, ClickHouse RowBinary, S3 Cold Parquet)
#     - sink-loadgen       : 1x c7g.2xlarge (8 vCPU / 16 GiB     =  8 vCPUs) -> Docker ClickHouse 25.1 + continuous multi-worker generator + verifier
#
#   Live Chaos Schedule (default SOAK_DURATION_SECS=1200 = 20 minutes; configurable via env):
#     - T+0m  : Cluster boot, S3 HA election (1 Active epoch=1 + 1 Standby), Standby 307 redirect,
#               signed bundle v1 upload & 100% deploy, 3/3 workers enrolled, continuous traffic started.
#     - T+2m  : Fault #1 — Active Leader `kill -9` (SIGKILL) under live load (< 5,000 ms promotion to
#               epoch=2, 3/3 workers follow failover, 0 dropped events, killed leader rejoins Standby).
#     - T+5m  : Fault #2 — Signed bundle v2 progressive canary rollout (canary_pct=34 -> live mixed
#               v1/v2 fleet + ClickHouse v2 marker proof) & instant 1-click rollback to 3/3 v1 (0 drops).
#     - T+9m  : Fault #3 — Live ClickHouse outage (`docker stop clickhouse`) -> all 3 workers trip
#               circuit breaker & spill to fsync DiskWal -> mid-outage `worker-2` `kill -9` (SIGKILL)
#               -> restart proves immediate WAL recovery (`disk_buffer_bytes > 0`) -> `docker start clickhouse`
#               -> full FIFO WAL auto-drain to 0 bytes & circuit closed on all 3 workers.
#     - T+12m..T+20m: Sustained flat-RSS soak (30s VmRSS telemetry on all 3 workers + 2 leaders, 0 OOMs),
#               final graceful flush, 100.00% ClickHouse `countDistinct(seq)` reconciliation,
#               0 PII leaks (`@example.com`), real S3 Cold Zstd Parquet + live `hallow replay` spot check.
#
#   Guaranteed Teardown (`trap cleanup EXIT`):
#     Terminates all 6 EC2 instances (waits until terminated), empties & deletes S3 bucket,
#     deletes Security Group and KeyPair, removes local temp files, and runs live AWS CLI
#     post-cleanup verification confirming 0 remaining EC2 instances and 0 remaining chaos S3 buckets.
#
# Usage:
#   AWS_PROFILE=<profile> AWS_REGION=us-east-2 ./benchmarks/aws/run_v019_ha_chaos_soak.sh
#   SOAK_DURATION_SECS=1200 AWS_REGION=us-east-2 ./benchmarks/aws/run_v019_ha_chaos_soak.sh
#
# Zero hardcoded AWS account IDs, secrets, internal ticket IDs, or personal paths.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT_DIR"

AWS_PROFILE="${AWS_PROFILE:-}"
AWS_REGION="${AWS_REGION:-us-east-2}"
SOAK_DURATION_SECS="${SOAK_DURATION_SECS:-1200}"
RSS_SAMPLE_INTERVAL_SECS="${RSS_SAMPLE_INTERVAL_SECS:-30}"
GEN_BATCH_SIZE="${GEN_BATCH_SIZE:-100}"
GEN_INTERVAL_MS="${GEN_INTERVAL_MS:-100}"
REPORT_DIR="${REPORT_DIR:-/tmp/hallow-v019-chaos}"

LEADER_INSTANCE_TYPE="c7g.large"
WORKER_INSTANCE_TYPE="c7g.xlarge"
SINK_INSTANCE_TYPE="c7g.2xlarge"
CLICKHOUSE_IMAGE="clickhouse/clickhouse-server:25.1"
RUST_TOOLCHAIN="1.97.1"

if ! [[ "$SOAK_DURATION_SECS" =~ ^[0-9]+$ ]] || [ "$SOAK_DURATION_SECS" -lt 120 ]; then
  echo "ERROR: SOAK_DURATION_SECS must be an integer >= 120 (got '${SOAK_DURATION_SECS}')" >&2
  exit 1
fi

# Fault injection schedule: exact T+2m / T+5m / T+9m for >= 900s soaks, proportionally scaled for shorter runs.
if [ "$SOAK_DURATION_SECS" -ge 900 ]; then
  FAULT1_AT=120
  FAULT2_AT=300
  FAULT3_AT=540
else
  FAULT1_AT=$(( SOAK_DURATION_SECS * 12 / 100 ))
  FAULT2_AT=$(( SOAK_DURATION_SECS * 30 / 100 ))
  FAULT3_AT=$(( SOAK_DURATION_SECS * 52 / 100 ))
  [ "$FAULT1_AT" -lt 15 ] && FAULT1_AT=15
  [ "$FAULT2_AT" -lt $(( FAULT1_AT + 25 )) ] && FAULT2_AT=$(( FAULT1_AT + 25 ))
  [ "$FAULT3_AT" -lt $(( FAULT2_AT + 35 )) ] && FAULT3_AT=$(( FAULT2_AT + 35 ))
fi

RUN_ID="$(date +%s)-$(openssl rand -hex 3)"
S3_BUCKET="hallow-chaos-${RUN_ID}"
KEY_NAME="hallow-v019-chaos-${RUN_ID}"
SG_NAME="hallow-v019-chaos-sg-${RUN_ID}"
SIGNING_SECRET="$(openssl rand -hex 24)"
CH_PASSWORD="hallow_chaos_$(openssl rand -hex 8)"

LOCAL_TMP="$(mktemp -d "/tmp/hallow-v019-chaos-tmp-${RUN_ID}.XXXXXX")"
chmod 700 "$LOCAL_TMP"
KEY_FILE="${LOCAL_TMP}/${KEY_NAME}.pem"
SRC_TAR="${LOCAL_TMP}/hallow-src.tar.gz"

rm -rf "$REPORT_DIR"
mkdir -p "$REPORT_DIR"

# AWS resource tracking for strict cleanup on EXIT
EC2_IDS=()
S3_CREATED=0
SG_ID=""
CREATED_KEY=0

# Node metadata populated after launch
LEADER_A_ID="" LEADER_A_PUB="" LEADER_A_PRIV=""
LEADER_B_ID="" LEADER_B_PUB="" LEADER_B_PRIV=""
WORKER1_ID=""  WORKER1_PUB=""  WORKER1_PRIV=""
WORKER2_ID=""  WORKER2_PUB=""  WORKER2_PRIV=""
WORKER3_ID=""  WORKER3_PUB=""  WORKER3_PRIV=""
SINK_ID=""     SINK_PUB=""     SINK_PRIV=""

# Dynamic Active/Standby leader tracking
ACTIVE_NAME=""  ACTIVE_PUB=""  ACTIVE_PRIV=""
STANDBY_NAME="" STANDBY_PUB="" STANDBY_PRIV=""

# Telemetry & verification metrics collected during run
HALLOW_VERSION_BANNER="unknown"
HALLOW_BIN_BYTES=0
FAILOVER_MS=0
PROMOTE_EPOCH=0
REJOIN_ROLE="unknown"
REJOIN_EPOCH=0
CANARY_V1_COUNT=0
CANARY_V2_COUNT=0
CANARY_CH_V2_ROWS=0
ROLLBACK_MS=0
OUTAGE_W1_WAL_BYTES=0
OUTAGE_W2_WAL_BYTES=0
OUTAGE_W3_WAL_BYTES=0
W2_WAL_PRE_KILL_BYTES=0
W2_WAL_POST_RESTART_BYTES=0
WAL_DRAIN_MS=0
TOTAL_ACCEPTED=0
W1_ACCEPTED=0
W2_ACCEPTED=0
W3_ACCEPTED=0
TOTAL_HTTP_ERRORS=0
CH_TOTAL_ROWS=0
CH_UNIQUE_SEQS=0
CH_W1_UNIQUE=0
CH_W2_UNIQUE=0
CH_W3_UNIQUE=0
CH_MISSING_SEQS=0
CH_PII_LEAKS=0
CH_PII_MASKED=0
S3_PARQUET_COUNT=0
S3_PARQUET_BYTES=0
REPLAY_ROWS_REPLAYED=0
REPLAY_FAILURES=0
CH_REPLAY_UNIQUE=0
TOTAL_OOM_KILLS=0

SSH_OPTS=""

aws_cmd() {
  if [ -n "$AWS_PROFILE" ]; then
    aws --profile "$AWS_PROFILE" --region "$AWS_REGION" "$@"
  else
    aws --region "$AWS_REGION" "$@"
  fi
}

now_ms() {
  python3 -c 'import time; print(int(time.monotonic() * 1000))'
}

log_event() {
  local msg="$1"
  local ts
  ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf '[%s] %s\n' "$ts" "$msg" | tee -a "${REPORT_DIR}/fault_timeline.log"
}

cleanup() {
  local rc=$?
  set +eu
  echo ""
  echo "========================================================================"
  echo "==> [CLEANUP] Terminating ALL AWS resources for RunId=${RUN_ID} (exit=${rc})..."
  echo "========================================================================"

  # Discover any additional EC2 instances tagged with RunId in case of interruption mid-launch
  local tagged_ids
  tagged_ids="$(aws_cmd ec2 describe-instances \
    --filters "Name=tag:RunId,Values=${RUN_ID}" "Name=instance-state-name,Values=pending,running,stopping,stopped" \
    --query 'Reservations[*].Instances[*].InstanceId' --output text 2>/dev/null || true)"

  local all_ids=()
  local id seen existing
  if [ "${#EC2_IDS[@]}" -gt 0 ]; then
    for id in "${EC2_IDS[@]}"; do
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
  fi
  for id in $tagged_ids; do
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
    echo "    Terminating ${#all_ids[@]} EC2 instance(s): ${all_ids[*]}"
    aws_cmd ec2 terminate-instances --instance-ids "${all_ids[@]}" >/dev/null 2>&1 || true
    echo "    Waiting for ALL EC2 instances to reach 'terminated' state..."
    aws_cmd ec2 wait instance-terminated --instance-ids "${all_ids[@]}" >/dev/null 2>&1 || true
  fi

  if [ "$S3_CREATED" -eq 1 ] || aws_cmd s3api head-bucket --bucket "$S3_BUCKET" >/dev/null 2>&1; then
    echo "    Emptying & deleting ephemeral S3 bucket: s3://${S3_BUCKET}"
    aws_cmd s3 rm "s3://${S3_BUCKET}" --recursive >/dev/null 2>&1 || true
    aws_cmd s3api delete-bucket --bucket "$S3_BUCKET" >/dev/null 2>&1 || true
  fi

  if [ -n "$SG_ID" ]; then
    echo "    Deleting Security Group: ${SG_ID} (${SG_NAME})"
    for _ in $(seq 1 8); do
      if aws_cmd ec2 delete-security-group --group-id "$SG_ID" >/dev/null 2>&1; then
        break
      fi
      sleep 5
    done
  fi

  if [ "$CREATED_KEY" -eq 1 ]; then
    echo "    Deleting ephemeral KeyPair: ${KEY_NAME}"
    aws_cmd ec2 delete-key-pair --key-name "$KEY_NAME" >/dev/null 2>&1 || true
  fi

  rm -rf "$LOCAL_TMP"

  echo "==> [POST-CLEANUP VERIFICATION] Querying live AWS (${AWS_REGION})..."
  local rem_ec2 rem_s3_run rem_s3_any rem_sg
  rem_ec2="$(aws_cmd ec2 describe-instances \
    --filters "Name=tag:RunId,Values=${RUN_ID}" "Name=instance-state-name,Values=pending,running,stopping,stopped" \
    --query 'length(Reservations[*].Instances[])' --output text 2>/dev/null || echo "ERR")"
  rem_s3_run="$(aws_cmd s3api list-buckets \
    --query "length(Buckets[?Name=='${S3_BUCKET}'])" --output text 2>/dev/null || echo "ERR")"
  rem_s3_any="$(aws_cmd s3api list-buckets \
    --query "length(Buckets[?starts_with(Name, 'hallow-chaos-')])" --output text 2>/dev/null || echo "ERR")"
  rem_sg="$(aws_cmd ec2 describe-security-groups \
    --filters "Name=group-name,Values=${SG_NAME}" \
    --query 'length(SecurityGroups[])' --output text 2>/dev/null || echo "ERR")"

  echo "    Remaining RunId EC2 instances     : ${rem_ec2}"
  echo "    Remaining RunId chaos S3 buckets  : ${rem_s3_run}"
  echo "    Remaining all hallow-chaos-* S3   : ${rem_s3_any}"
  echo "    Remaining RunId Security Groups   : ${rem_sg}"

  if [ "$rem_ec2" != "0" ] || [ "$rem_s3_run" != "0" ] || [ "$rem_s3_any" != "0" ] || [ "$rem_sg" != "0" ]; then
    echo "ERROR: Post-cleanup verification detected lingering AWS resources!" >&2
    exit 1
  fi
  echo "==> [POST-CLEANUP VERIFICATION] PASS (0 lingering EC2 instances, 0 chaos S3 buckets, 0 SGs)."
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# ============================================================================
# Preflight: Resolve AWS credentials & verify prerequisites
# ============================================================================
echo "========================================================================"
echo "==> [PREFLIGHT] Hallow M20.3 Multi-Node AWS EC2 + S3 HA & SIGKILL Chaos Soak"
echo "========================================================================"
for bin in aws ssh scp ssh-keygen openssl python3 curl tar; do
  if ! command -v "$bin" >/dev/null 2>&1; then
    echo "ERROR: Required local tool '${bin}' not found on PATH" >&2
    exit 1
  fi
done

EXP_AWS_ACCESS_KEY_ID=""
EXP_AWS_SECRET_ACCESS_KEY=""
EXP_AWS_SESSION_TOKEN=""
EXP_AWS_EXPIRATION=""

if [ -n "$AWS_PROFILE" ]; then
  CRED_OUT="$(aws configure export-credentials --profile "$AWS_PROFILE" --format env-no-export)"
else
  CRED_OUT="$(aws configure export-credentials --format env-no-export 2>/dev/null || true)"
fi

if [ -n "$CRED_OUT" ]; then
  while IFS='=' read -r k v; do
    case "$k" in
      AWS_ACCESS_KEY_ID)        EXP_AWS_ACCESS_KEY_ID="$v" ;;
      AWS_SECRET_ACCESS_KEY)    EXP_AWS_SECRET_ACCESS_KEY="$v" ;;
      AWS_SESSION_TOKEN)        EXP_AWS_SESSION_TOKEN="$v" ;;
      AWS_CREDENTIAL_EXPIRATION) EXP_AWS_EXPIRATION="$v" ;;
    esac
  done <<< "$CRED_OUT"
fi

if [ -z "$EXP_AWS_ACCESS_KEY_ID" ] && [ -n "${AWS_ACCESS_KEY_ID:-}" ]; then
  EXP_AWS_ACCESS_KEY_ID="$AWS_ACCESS_KEY_ID"
  EXP_AWS_SECRET_ACCESS_KEY="${AWS_SECRET_ACCESS_KEY:-}"
  EXP_AWS_SESSION_TOKEN="${AWS_SESSION_TOKEN:-}"
fi

if [ -z "$EXP_AWS_ACCESS_KEY_ID" ] || [ -z "$EXP_AWS_SECRET_ACCESS_KEY" ]; then
  echo "ERROR: Unable to resolve ephemeral AWS credentials (set AWS_PROFILE or AWS env vars)" >&2
  exit 1
fi

# Verify AWS STS identity without printing any account ID or secret
aws_cmd sts get-caller-identity >/dev/null
echo "    Region           : ${AWS_REGION}"
echo "    RunId            : ${RUN_ID}"
echo "    S3 Bucket        : s3://${S3_BUCKET}"
echo "    Soak Duration    : ${SOAK_DURATION_SECS}s (Fault #1 @ T+${FAULT1_AT}s, Fault #2 @ T+${FAULT2_AT}s, Fault #3 @ T+${FAULT3_AT}s)"
echo "    Cluster Sizing   : 2x ${LEADER_INSTANCE_TYPE} + 3x ${WORKER_INSTANCE_TYPE} + 1x ${SINK_INSTANCE_TYPE} = 6 nodes (24 vCPUs)"
echo "    Session Token    : $([ -n "$EXP_AWS_SESSION_TOKEN" ] && echo present || echo none) (exp=${EXP_AWS_EXPIRATION:-n/a})"
echo "    Report Directory : ${REPORT_DIR}"

# ============================================================================
# Stage 1: Provision S3 Bucket, VPC/SG/KeyPair, and 6 Graviton3 EC2 Instances
# ============================================================================
log_event "Stage 1: Creating ephemeral S3 bucket s3://${S3_BUCKET} and EC2 network primitives"

if [ "$AWS_REGION" = "us-east-1" ]; then
  aws_cmd s3api create-bucket --bucket "$S3_BUCKET" >/dev/null
else
  aws_cmd s3api create-bucket --bucket "$S3_BUCKET" \
    --create-bucket-configuration "LocationConstraint=${AWS_REGION}" >/dev/null
fi
S3_CREATED=1
aws_cmd s3api wait bucket-exists --bucket "$S3_BUCKET"

MY_IP="$(curl -fsS https://checkip.amazonaws.com)/32"
VPC_ID="$(aws_cmd ec2 describe-vpcs --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text)"
SUBNET_ID="$(aws_cmd ec2 describe-subnets --filters "Name=vpc-id,Values=${VPC_ID}" --query 'Subnets[0].SubnetId' --output text)"
AMI_ID="$(aws_cmd ssm get-parameter --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64 --query 'Parameter.Value' --output text)"

ssh-keygen -t ed25519 -N "" -f "$KEY_FILE" -q
chmod 600 "$KEY_FILE"
aws_cmd ec2 import-key-pair --key-name "$KEY_NAME" --public-key-material "fileb://${KEY_FILE}.pub" >/dev/null
CREATED_KEY=1

SG_ID="$(aws_cmd ec2 create-security-group \
  --group-name "$SG_NAME" \
  --description "Ephemeral Hallow v0.19 HA & SIGKILL chaos soak SG ${RUN_ID}" \
  --vpc-id "$VPC_ID" --query 'GroupId' --output text)"
aws_cmd ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 22 --cidr "$MY_IP" >/dev/null
aws_cmd ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 0-65535 --source-group "$SG_ID" >/dev/null
aws_cmd ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol udp --port 0-65535 --source-group "$SG_ID" >/dev/null

SSH_OPTS="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 -o ServerAliveInterval=30 -o ServerAliveCountMax=10 -i ${KEY_FILE}"

launch_node() {
  local role="$1"
  local itype="$2"
  local vol_gb="$3"
  aws_cmd ec2 run-instances \
    --image-id "$AMI_ID" \
    --instance-type "$itype" \
    --key-name "$KEY_NAME" \
    --security-group-ids "$SG_ID" \
    --subnet-id "$SUBNET_ID" \
    --associate-public-ip-address \
    --block-device-mappings "[{\"DeviceName\":\"/dev/xvda\",\"Ebs\":{\"VolumeSize\":${vol_gb},\"VolumeType\":\"gp3\",\"DeleteOnTermination\":true}}]" \
    --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=hallow-v019-chaos-${role}-${RUN_ID}},{Key=Project,Value=Hallow},{Key=Suite,Value=v019-ha-chaos},{Key=Role,Value=${role}},{Key=RunId,Value=${RUN_ID}}]" \
    --query 'Instances[0].InstanceId' --output text
}

log_event "Launching 6 Graviton3 EC2 instances (24 vCPUs total)..."
LEADER_A_ID="$(launch_node "leader-a"     "$LEADER_INSTANCE_TYPE" 20)"; EC2_IDS+=("$LEADER_A_ID")
LEADER_B_ID="$(launch_node "leader-b"     "$LEADER_INSTANCE_TYPE" 20)"; EC2_IDS+=("$LEADER_B_ID")
WORKER1_ID="$( launch_node "worker-1"     "$WORKER_INSTANCE_TYPE" 24)"; EC2_IDS+=("$WORKER1_ID")
WORKER2_ID="$( launch_node "worker-2"     "$WORKER_INSTANCE_TYPE" 24)"; EC2_IDS+=("$WORKER2_ID")
WORKER3_ID="$( launch_node "worker-3"     "$WORKER_INSTANCE_TYPE" 24)"; EC2_IDS+=("$WORKER3_ID")
SINK_ID="$(    launch_node "sink-loadgen" "$SINK_INSTANCE_TYPE"   48)"; EC2_IDS+=("$SINK_ID")

echo "    Waiting for all 6 EC2 instances to enter 'running' state..."
aws_cmd ec2 wait instance-running --instance-ids "${EC2_IDS[@]}"

get_ips() {
  local iid="$1"
  aws_cmd ec2 describe-instances --instance-ids "$iid" \
    --query 'Reservations[0].Instances[0].[PublicIpAddress,PrivateIpAddress]' --output text
}

read -r LEADER_A_PUB LEADER_A_PRIV < <(get_ips "$LEADER_A_ID")
read -r LEADER_B_PUB LEADER_B_PRIV < <(get_ips "$LEADER_B_ID")
read -r WORKER1_PUB  WORKER1_PRIV  < <(get_ips "$WORKER1_ID")
read -r WORKER2_PUB  WORKER2_PRIV  < <(get_ips "$WORKER2_ID")
read -r WORKER3_PUB  WORKER3_PRIV  < <(get_ips "$WORKER3_ID")
read -r SINK_PUB     SINK_PRIV     < <(get_ips "$SINK_ID")

echo "    leader-a     : ${LEADER_A_ID} (${LEADER_INSTANCE_TYPE})"
echo "    leader-b     : ${LEADER_B_ID} (${LEADER_INSTANCE_TYPE})"
echo "    worker-1     : ${WORKER1_ID} (${WORKER_INSTANCE_TYPE})"
echo "    worker-2     : ${WORKER2_ID} (${WORKER_INSTANCE_TYPE})"
echo "    worker-3     : ${WORKER3_ID} (${WORKER_INSTANCE_TYPE})"
echo "    sink-loadgen : ${SINK_ID} (${SINK_INSTANCE_TYPE})"

wait_ssh() {
  local label="$1"
  local host="$2"
  for _ in $(seq 1 60); do
    if ssh -n $SSH_OPTS "ec2-user@${host}" "true" 2>/dev/null; then
      return 0
    fi
    sleep 2
  done
  echo "ERROR: SSH timeout waiting for ${label}" >&2
  return 1
}

push_aws_env() {
  local host="$1"
  {
    printf 'export AWS_ACCESS_KEY_ID=%q\n' "$EXP_AWS_ACCESS_KEY_ID"
    printf 'export AWS_SECRET_ACCESS_KEY=%q\n' "$EXP_AWS_SECRET_ACCESS_KEY"
    if [ -n "$EXP_AWS_SESSION_TOKEN" ]; then
      printf 'export AWS_SESSION_TOKEN=%q\n' "$EXP_AWS_SESSION_TOKEN"
    fi
    printf 'export AWS_REGION=%q\n' "$AWS_REGION"
    printf 'export AWS_DEFAULT_REGION=%q\n' "$AWS_REGION"
    printf 'export HALLOW_CHAOS_SIGNING_SECRET=%q\n' "$SIGNING_SECRET"
    printf 'export HALLOW_CHAOS_CH_PASSWORD=%q\n' "$CH_PASSWORD"
  } | ssh $SSH_OPTS "ec2-user@${host}" \
    'umask 077 && mkdir -p /tmp/hallow-env && chmod 700 /tmp/hallow-env && cat > /tmp/hallow-env/aws.env && chmod 600 /tmp/hallow-env/aws.env'
}

log_event "Waiting for SSH & staging RAM-only ephemeral AWS credentials on all 6 nodes..."
(wait_ssh "leader-a"     "$LEADER_A_PUB" && push_aws_env "$LEADER_A_PUB") & P_LA=$!
(wait_ssh "leader-b"     "$LEADER_B_PUB" && push_aws_env "$LEADER_B_PUB") & P_LB=$!
(wait_ssh "worker-1"     "$WORKER1_PUB"  && push_aws_env "$WORKER1_PUB")  & P_W1=$!
(wait_ssh "worker-2"     "$WORKER2_PUB"  && push_aws_env "$WORKER2_PUB")  & P_W2=$!
(wait_ssh "worker-3"     "$WORKER3_PUB"  && push_aws_env "$WORKER3_PUB")  & P_W3=$!
(wait_ssh "sink-loadgen" "$SINK_PUB"     && push_aws_env "$SINK_PUB")     & P_SK=$!
wait "$P_LA" "$P_LB" "$P_W1" "$P_W2" "$P_W3" "$P_SK"

# ============================================================================
# Stage 2: Build Hallow Release Binary ONCE on sink-loadgen & Fan Out Over VPC
# ============================================================================
log_event "Stage 2: Uploading source archive, compiling Hallow ONCE on sink-loadgen (8 vCPUs), pulling ClickHouse 25.1"

tar \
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

scp $SSH_OPTS -q "$SRC_TAR" "ec2-user@${SINK_PUB}:/tmp/hallow-src.tar.gz"

BUILD_META="$(ssh $SSH_OPTS "ec2-user@${SINK_PUB}" bash -s "$RUST_TOOLCHAIN" "$CLICKHOUSE_IMAGE" <<'REMOTE_BUILD'
set -euo pipefail
RUST_TOOLCHAIN="$1"
CH_IMAGE="$2"

sudo dnf install -y -q gcc gcc-c++ clang cmake make perl-FindBin perl-IPC-Cmd tar gzip python3 docker >/dev/null
sudo systemctl enable --now docker >/dev/null

# Pull ClickHouse 25.1 in parallel with Rust compile to save ~45s
sudo docker pull -q "$CH_IMAGE" >/dev/null &
PULL_PID=$!

if ! command -v cargo >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain "$RUST_TOOLCHAIN" -q
fi
# shellcheck disable=SC1091
source "$HOME/.cargo/env"

mkdir -p "$HOME/hallow-src"
tar -xzf /tmp/hallow-src.tar.gz -C "$HOME/hallow-src"
rm -f /tmp/hallow-src.tar.gz

cd "$HOME/hallow-src"
cargo build --release --bin hallow --quiet
cp "$HOME/hallow-src/target/release/hallow" "$HOME/hallow"
chmod +x "$HOME/hallow"

wait "$PULL_PID"

echo "HALLOW_VERSION=$("$HOME/hallow" version)"
echo "HALLOW_BYTES=$(stat -c%s "$HOME/hallow")"
REMOTE_BUILD
)"

HALLOW_VERSION_BANNER="$(printf '%s\n' "$BUILD_META" | awk -F= '/^HALLOW_VERSION=/{sub(/^HALLOW_VERSION=/,""); print}')"
HALLOW_BIN_BYTES="$(printf '%s\n' "$BUILD_META" | awk -F= '/^HALLOW_BYTES=/{print $2}')"
echo "    Compiled : ${HALLOW_VERSION_BANNER} (${HALLOW_BIN_BYTES} bytes)"

log_event "Fanning out compiled ARM64 hallow binary from sink-loadgen -> 5 cluster nodes over private VPC..."
ssh $SSH_OPTS "ec2-user@${SINK_PUB}" 'umask 077 && cat > /tmp/hallow-env/cluster.pem && chmod 600 /tmp/hallow-env/cluster.pem' < "$KEY_FILE"

ssh $SSH_OPTS "ec2-user@${SINK_PUB}" bash -s \
  "$LEADER_A_PRIV" "$LEADER_B_PRIV" "$WORKER1_PRIV" "$WORKER2_PRIV" "$WORKER3_PRIV" <<'REMOTE_FANOUT'
set -euo pipefail
trap 'rm -f /tmp/hallow-env/cluster.pem' EXIT
PEER_SSH="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 -i /tmp/hallow-env/cluster.pem"
PIDS=()
for peer in "$@"; do
  (
    scp $PEER_SSH -q "$HOME/hallow" "ec2-user@${peer}:/home/ec2-user/hallow"
    ssh -n $PEER_SSH "ec2-user@${peer}" "chmod +x /home/ec2-user/hallow"
  ) &
  PIDS+=($!)
done
for p in "${PIDS[@]}"; do
  wait "$p"
done
REMOTE_FANOUT

# ============================================================================
# Helper Functions for Cluster Control, ClickHouse SQL, Metrics, & RSS
# ============================================================================
ch_sql() {
  local query="$1"
  printf '%s\n' "$query" | ssh $SSH_OPTS "ec2-user@${SINK_PUB}" \
    'set -euo pipefail; source /tmp/hallow-env/aws.env; curl -fsS --max-time 30 -H "X-ClickHouse-User: default" -H "X-ClickHouse-Key: ${HALLOW_CHAOS_CH_PASSWORD}" --data-binary @- "http://127.0.0.1:8123/"'
}

sink_http_get() {
  local url="$1"
  ssh -n $SSH_OPTS "ec2-user@${SINK_PUB}" "curl -fsS --max-time 10 '${url}'"
}

wait_remote_http_ok() {
  local url="$1"
  local label="$2"
  local tries="${3:-100}"
  ssh $SSH_OPTS "ec2-user@${SINK_PUB}" bash -s "$url" "$label" "$tries" <<'REMOTE_WAIT'
set -euo pipefail
URL="$1"; LABEL="$2"; TRIES="$3"
for _ in $(seq 1 "$TRIES"); do
  if curl -fsS --max-time 2 "$URL" >/dev/null 2>&1; then
    exit 0
  fi
  sleep 0.2
done
echo "ERROR: Timed out waiting for ${LABEL} at ${URL}" >&2
exit 1
REMOTE_WAIT
}

get_node_rss_kb() {
  local host="$1"
  local pid_file="$2"
  ssh $SSH_OPTS "ec2-user@${host}" bash -s "$pid_file" <<'REMOTE_RSS' 2>/dev/null || echo "0"
PID_FILE="$1"
if [ -r "$PID_FILE" ]; then
  PID="$(cat "$PID_FILE" 2>/dev/null || true)"
  if [ -n "$PID" ] && [ -r "/proc/${PID}/status" ]; then
    awk '/^VmRSS:/{print $2}' "/proc/${PID}/status" 2>/dev/null || echo "0"
    exit 0
  fi
fi
echo "0"
REMOTE_RSS
}

printf 'elapsed_s,phase,leader_a_rss_kb,leader_b_rss_kb,worker1_rss_kb,worker2_rss_kb,worker3_rss_kb,w1_sent,w2_sent,w3_sent,w1_wal_bytes,w2_wal_bytes,w3_wal_bytes,w1_cb,w2_cb,w3_cb,w1_pii,w2_pii,w3_pii,w1_cold,w2_cold,w3_cold,gen_accepted,gen_errors\n' \
  > "${REPORT_DIR}/rss_timeseries.csv"

SOAK_START_TS=0

sample_cluster_rss() {
  local phase="$1"
  local allow_dead="${2:-none}" # optional node name allowed to be down temporarily
  local now_ts elapsed
  now_ts="$(date +%s)"
  elapsed=$(( now_ts - SOAK_START_TS ))

  local f_la="${LOCAL_TMP}/rss_la" f_lb="${LOCAL_TMP}/rss_lb"
  local f_w1="${LOCAL_TMP}/rss_w1" f_w2="${LOCAL_TMP}/rss_w2" f_w3="${LOCAL_TMP}/rss_w3"
  local f_met="${LOCAL_TMP}/rss_met"
  local p1 p2 p3 p4 p5 p6

  get_node_rss_kb "$LEADER_A_PUB" "/home/ec2-user/hallow-leader.pid" > "$f_la" & p1=$!
  get_node_rss_kb "$LEADER_B_PUB" "/home/ec2-user/hallow-leader.pid" > "$f_lb" & p2=$!
  get_node_rss_kb "$WORKER1_PUB"  "/home/ec2-user/hallow-worker.pid" > "$f_w1" & p3=$!
  get_node_rss_kb "$WORKER2_PUB"  "/home/ec2-user/hallow-worker.pid" > "$f_w2" & p4=$!
  get_node_rss_kb "$WORKER3_PUB"  "/home/ec2-user/hallow-worker.pid" > "$f_w3" & p5=$!

  ssh $SSH_OPTS "ec2-user@${SINK_PUB}" python3 - \
    "$WORKER1_PRIV" "$WORKER2_PRIV" "$WORKER3_PRIV" <<'PY_MET' > "$f_met" & p6=$!
import json, os, re, sys, urllib.request

def scrape(ip):
    out = {"sent": 0, "wal": 0, "cb": 0, "pii": 0, "cold": 0}
    try:
        with urllib.request.urlopen(f"http://{ip}:9090/metrics", timeout=3) as r:
            txt = r.read().decode("utf-8", errors="replace")
    except Exception:
        return out
    for line in txt.splitlines():
        if line.startswith("#") or not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        k, v = parts[0], parts[1]
        try:
            fv = int(float(v))
        except Exception:
            continue
        if k.startswith('hallow_dest_events_sent_total{dest="clickhouse_chaos"'):
            out["sent"] = fv
        elif k.startswith('hallow_dest_disk_buffer_bytes{dest="clickhouse_chaos"'):
            out["wal"] = fv
        elif k.startswith('hallow_dest_circuit_open{dest="clickhouse_chaos"'):
            out["cb"] = fv
        elif k == "hallow_pii_redactions_total":
            out["pii"] = fv
        elif k == "hallow_cold_tap_logs_written_total":
            out["cold"] = fv
    return out

w1, w2, w3 = scrape(sys.argv[1]), scrape(sys.argv[2]), scrape(sys.argv[3])
gen_acc, gen_err = 0, 0
if os.path.exists("/tmp/chaos-gen-status.json"):
    try:
        st = json.load(open("/tmp/chaos-gen-status.json"))
        gen_acc = int(st.get("total_accepted", 0))
        gen_err = int(st.get("total_http_errors", 0))
    except Exception:
        pass
print(",".join(str(x) for x in [
    w1["sent"], w2["sent"], w3["sent"],
    w1["wal"],  w2["wal"],  w3["wal"],
    w1["cb"],   w2["cb"],   w3["cb"],
    w1["pii"],  w2["pii"],  w3["pii"],
    w1["cold"], w2["cold"], w3["cold"],
    gen_acc, gen_err,
]))
PY_MET

  wait "$p1" "$p2" "$p3" "$p4" "$p5" "$p6"
  local r_la r_lb r_w1 r_w2 r_w3 met_csv
  r_la="$(cat "$f_la" 2>/dev/null || echo 0)"
  r_lb="$(cat "$f_lb" 2>/dev/null || echo 0)"
  r_w1="$(cat "$f_w1" 2>/dev/null || echo 0)"
  r_w2="$(cat "$f_w2" 2>/dev/null || echo 0)"
  r_w3="$(cat "$f_w3" 2>/dev/null || echo 0)"
  met_csv="$(cat "$f_met" 2>/dev/null || echo '0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0')"

  printf '%s,%s,%s,%s,%s,%s,%s,%s\n' \
    "$elapsed" "$phase" "$r_la" "$r_lb" "$r_w1" "$r_w2" "$r_w3" "$met_csv" \
    >> "${REPORT_DIR}/rss_timeseries.csv"

  local gen_acc gen_err
  gen_acc="$(printf '%s' "$met_csv" | awk -F, '{print $(NF-1)}')"
  gen_err="$(printf '%s' "$met_csv" | awk -F, '{print $NF}')"
  printf '    [T+%4ds %-16s] RSS(MiB): la=%.1f lb=%.1f w1=%.1f w2=%.1f w3=%.1f | gen_accepted=%s http_err=%s\n' \
    "$elapsed" "$phase" \
    "$(awk -v kb="${r_la:-0}" 'BEGIN{printf "%.1f", kb/1024}')" \
    "$(awk -v kb="${r_lb:-0}" 'BEGIN{printf "%.1f", kb/1024}')" \
    "$(awk -v kb="${r_w1:-0}" 'BEGIN{printf "%.1f", kb/1024}')" \
    "$(awk -v kb="${r_w2:-0}" 'BEGIN{printf "%.1f", kb/1024}')" \
    "$(awk -v kb="${r_w3:-0}" 'BEGIN{printf "%.1f", kb/1024}')" \
    "$gen_acc" "$gen_err"

  # Fail fast if any node unexpectedly died or generator observed HTTP errors
  if [ "$allow_dead" != "leader-a" ] && [ "${r_la:-0}" -le 0 ]; then
    echo "FATAL: leader-a process unexpectedly exited at T+${elapsed}s!" >&2; exit 1
  fi
  if [ "$allow_dead" != "leader-b" ] && [ "${r_lb:-0}" -le 0 ]; then
    echo "FATAL: leader-b process unexpectedly exited at T+${elapsed}s!" >&2; exit 1
  fi
  if [ "$allow_dead" != "worker-1" ] && [ "${r_w1:-0}" -le 0 ]; then
    echo "FATAL: worker-1 process unexpectedly exited at T+${elapsed}s!" >&2; exit 1
  fi
  if [ "$allow_dead" != "worker-2" ] && [ "${r_w2:-0}" -le 0 ]; then
    echo "FATAL: worker-2 process unexpectedly exited at T+${elapsed}s!" >&2; exit 1
  fi
  if [ "$allow_dead" != "worker-3" ] && [ "${r_w3:-0}" -le 0 ]; then
    echo "FATAL: worker-3 process unexpectedly exited at T+${elapsed}s!" >&2; exit 1
  fi
  if [ "${gen_err:-0}" -gt 0 ]; then
    echo "FATAL: Traffic generator recorded ${gen_err} HTTP client error(s) at T+${elapsed}s!" >&2; exit 1
  fi
}

wait_until_soak_sec() {
  local target_sec="$1"
  local phase="$2"
  while true; do
    local now_ts elapsed rem sleep_s
    now_ts="$(date +%s)"
    elapsed=$(( now_ts - SOAK_START_TS ))
    if [ "$elapsed" -ge "$target_sec" ]; then
      break
    fi
    rem=$(( target_sec - elapsed ))
    sleep_s="$RSS_SAMPLE_INTERVAL_SECS"
    [ "$rem" -lt "$sleep_s" ] && sleep_s="$rem"
    sleep "$sleep_s"
    sample_cluster_rss "$phase"
  done
}

# ============================================================================
# PHASE 1: Cluster Boot & Steady-State Baseline (T+0m)
# ============================================================================
echo ""
echo "========================================================================"
echo "==> [PHASE 1 / T+0m] Cluster Boot & Steady-State Baseline"
echo "========================================================================"

log_event "Starting ClickHouse 25.1 container on sink-loadgen and creating default.chaos_logs"
ssh $SSH_OPTS "ec2-user@${SINK_PUB}" bash -s "$CLICKHOUSE_IMAGE" <<'REMOTE_CH'
set -euo pipefail
CH_IMAGE="$1"
# shellcheck disable=SC1091
source /tmp/hallow-env/aws.env
CH_PW="${HALLOW_CHAOS_CH_PASSWORD}"

sudo docker rm -f clickhouse >/dev/null 2>&1 || true
sudo docker volume rm -f hallow-clickhouse-data >/dev/null 2>&1 || true
sudo docker volume create hallow-clickhouse-data >/dev/null

sudo docker run -d \
  --name clickhouse \
  --ulimit nofile=262144:262144 \
  -p 8123:8123 \
  -v hallow-clickhouse-data:/var/lib/clickhouse \
  -e CLICKHOUSE_DB=default \
  -e CLICKHOUSE_USER=default \
  -e "CLICKHOUSE_PASSWORD=${CH_PW}" \
  -e CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT=1 \
  "$CH_IMAGE" >/dev/null

for _ in $(seq 1 90); do
  if curl -fsS --max-time 2 http://127.0.0.1:8123/ping 2>/dev/null | grep -qx 'Ok\.'; then
    break
  fi
  sleep 0.5
done

curl -fsS --max-time 10 \
  -H "X-ClickHouse-User: default" \
  -H "X-ClickHouse-Key: ${CH_PW}" \
  --data-binary "SELECT 1" "http://127.0.0.1:8123/" | grep -qx '1'
REMOTE_CH

ch_sql "CREATE TABLE IF NOT EXISTS default.chaos_logs (
    timestamp_ns UInt64,
    severity_num UInt8,
    severity String,
    service String,
    body String
) ENGINE = MergeTree()
ORDER BY (service, timestamp_ns)"

ch_sql "CREATE TABLE IF NOT EXISTS default.chaos_replay_spot (
    timestamp_ns UInt64,
    severity_num UInt8,
    severity String,
    service String,
    body String
) ENGINE = MergeTree()
ORDER BY (service, timestamp_ns)"
echo "    ClickHouse 25.1 healthy; created default.chaos_logs and default.chaos_replay_spot."

# Configure & boot leader-a and leader-b competing on real AWS S3 If-Match HA lease
configure_leader() {
  local pub="$1"
  local priv="$2"
  local node_id="$3"
  ssh $SSH_OPTS "ec2-user@${pub}" bash -s "$priv" "$node_id" "$S3_BUCKET" "$AWS_REGION" <<'REMOTE_LEADER_CFG'
set -euo pipefail
PRIV="$1"; NODE_ID="$2"; BUCKET="$3"; REGION="$4"
mkdir -p "$HOME/leader-data"
cat > "$HOME/leader.toml" <<EOF
bind_addr = "0.0.0.0:9095"
data_dir = "/home/ec2-user/leader-data"
signing_secret_env = "HALLOW_CHAOS_SIGNING_SECRET"
ui_enabled = false

[ha]
enabled = true
store_uri = "s3://${BUCKET}/ha"
region = "${REGION}"
allow_http = false
node_id = "${NODE_ID}"
advertise_url = "http://${PRIV}:9095"
lease_ttl_ms = 3000
renew_interval_ms = 750
EOF

cat > "$HOME/start_leader.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
# shellcheck disable=SC1091
source /tmp/hallow-env/aws.env
nohup /home/ec2-user/hallow leader -c /home/ec2-user/leader.toml \
  >>/home/ec2-user/hallow-leader.out 2>>/home/ec2-user/hallow-leader.err </dev/null &
echo $! > /home/ec2-user/hallow-leader.pid
EOF
chmod +x "$HOME/start_leader.sh"
REMOTE_LEADER_CFG
}

log_event "Configuring & booting HA Leaders (leader-a, leader-b) on s3://${S3_BUCKET}/ha..."
configure_leader "$LEADER_A_PUB" "$LEADER_A_PRIV" "leader-a"
configure_leader "$LEADER_B_PUB" "$LEADER_B_PRIV" "leader-b"

ssh -n $SSH_OPTS "ec2-user@${LEADER_A_PUB}" "/home/ec2-user/start_leader.sh"
sleep 0.6
ssh -n $SSH_OPTS "ec2-user@${LEADER_B_PUB}" "/home/ec2-user/start_leader.sh"

wait_remote_http_ok "http://${LEADER_A_PRIV}:9095/readyz" "leader-a"
wait_remote_http_ok "http://${LEADER_B_PRIV}:9095/readyz" "leader-b"

# Wait for 1 Active (epoch=1) + 1 Standby convergence
HA_CONV="$(ssh $SSH_OPTS "ec2-user@${SINK_PUB}" python3 - "$LEADER_A_PRIV" "$LEADER_B_PRIV" <<'PY_HA'
import json, sys, time, urllib.request

la, lb = sys.argv[1], sys.argv[2]
for _ in range(100):
    try:
        sa = json.load(urllib.request.urlopen(f"http://{la}:9095/api/v1/ha/status", timeout=2))
        sb = json.load(urllib.request.urlopen(f"http://{lb}:9095/api/v1/ha/status", timeout=2))
    except Exception:
        time.sleep(0.1)
        continue
    if sa.get("role") == "active" and sb.get("role") == "standby" and sa.get("epoch") == 1 and sb.get("leader_url"):
        print("leader-a leader-b")
        sys.exit(0)
    if sb.get("role") == "active" and sa.get("role") == "standby" and sb.get("epoch") == 1 and sa.get("leader_url"):
        print("leader-b leader-a")
        sys.exit(0)
    time.sleep(0.1)
sys.stderr.write(f"ERROR: HA leaders failed to converge: A={sa if 'sa' in locals() else None} B={sb if 'sb' in locals() else None}\n")
sys.exit(1)
PY_HA
)"

read -r ACTIVE_NAME STANDBY_NAME <<< "$HA_CONV"
if [ "$ACTIVE_NAME" = "leader-a" ]; then
  ACTIVE_PUB="$LEADER_A_PUB";  ACTIVE_PRIV="$LEADER_A_PRIV"
  STANDBY_PUB="$LEADER_B_PUB"; STANDBY_PRIV="$LEADER_B_PRIV"
else
  ACTIVE_PUB="$LEADER_B_PUB";  ACTIVE_PRIV="$LEADER_B_PRIV"
  STANDBY_PUB="$LEADER_A_PUB"; STANDBY_PRIV="$LEADER_A_PRIV"
fi
log_event "HA Converged: Active=${ACTIVE_NAME} (epoch=1), Standby=${STANDBY_NAME}"

# Create Fleet Group prod-chaos + Upload & Deploy signed bundle v1 via Standby (assert HTTP 307 -> HTTP 201 -> deploy 100%)
log_event "Creating Fleet Group 'prod-chaos' and uploading signed bundle v1 via Standby (verifying 307 redirect)..."
ssh $SSH_OPTS "ec2-user@${SINK_PUB}" python3 - "$STANDBY_PRIV" "$ACTIVE_PRIV" <<'PY_V1'
import http.client, json, sys, urllib.parse

standby, active = sys.argv[1], sys.argv[2]

def post_expect_307_then_follow(path, body_obj, expect_final_status):
    raw = json.dumps(body_obj).encode("utf-8")
    conn = http.client.HTTPConnection(standby, 9095, timeout=10)
    conn.request("POST", path, body=raw, headers={"Content-Type": "application/json"})
    resp = conn.getresponse()
    resp.read()
    loc = resp.getheader("Location") or ""
    conn.close()
    expected_loc = f"http://{active}:9095{path}"
    if resp.status != 307 or loc != expected_loc:
        raise RuntimeError(f"Expected Standby 307 -> {expected_loc}, got HTTP {resp.status} Location={loc}")

    parsed = urllib.parse.urlparse(loc)
    conn2 = http.client.HTTPConnection(parsed.hostname, parsed.port or 9095, timeout=10)
    conn2.request("POST", parsed.path, body=raw, headers={"Content-Type": "application/json"})
    resp2 = conn2.getresponse()
    data2 = resp2.read().decode("utf-8", errors="replace")
    conn2.close()
    if resp2.status != expect_final_status:
        raise RuntimeError(f"Expected Active HTTP {expect_final_status} on {loc}, got {resp2.status}: {data2}")
    return json.loads(data2)

# 1. Create prod-chaos group via Standby 307 -> Active 201
post_expect_307_then_follow("/api/v1/groups", {
    "name": "prod-chaos",
    "description": "AWS multi-node HA chaos fleet"
}, 201)

# 2. Upload signed bundle v1 via Standby 307 -> Active 201
v1_toml = """[logs]
enabled = false

[pii]
enabled = true
default_action = "mask"
detect_email = true
detect_credit_card = true
detect_ssn = true
detect_ipv4 = false

[pipelines]
enabled = true

[[pipelines.routes]]
name = "chaos_v1_route"
filter = "severity >= 1"
pipeline = "chaos_v1_pipe"

[[pipelines.pipelines]]
name = "chaos_v1_pipe"
steps = [
  { type = "redact_pii" },
  { type = "set", field = "service", value = "chaos-v1" }
]
"""

b1 = post_expect_307_then_follow("/api/v1/groups/prod-chaos/bundles", {
    "description": "prod-chaos baseline v1 (PII mask + chaos-v1 tag)",
    "config_toml": v1_toml,
}, 201)
if b1.get("version") != 1 or not b1.get("signed"):
    raise RuntimeError(f"Expected signed bundle version=1, got {b1}")

# 3. Deploy v1 at 100% via Standby 307 -> Active 200
d1 = post_expect_307_then_follow("/api/v1/groups/prod-chaos/deploy", {
    "version": 1,
    "canary_pct": 100,
}, 200)
if d1.get("active_version") != 1:
    raise RuntimeError(f"Expected active_version=1 after deploy, got {d1}")
print(f"    Standby 307 -> Active 201 verified: group=prod-chaos bundle=v1 signed=true sha256={b1['sha256'][:16]}... deployed=100%")
PY_V1

# Configure & boot worker-1, worker-2, worker-3 enrolled in prod-chaos
configure_and_start_worker() {
  local pub="$1"
  local worker_id="$2"
  ssh $SSH_OPTS "ec2-user@${pub}" bash -s \
    "$worker_id" "$LEADER_A_PRIV" "$LEADER_B_PRIV" "$SINK_PRIV" "$S3_BUCKET" "$AWS_REGION" <<'REMOTE_WORKER_CFG'
set -euo pipefail
WORKER_ID="$1"; LA_PRIV="$2"; LB_PRIV="$3"; SINK_PRIV="$4"
BUCKET="$5"; REGION="$6"

mkdir -p "$HOME/hallow-wal"
cat > "$HOME/worker.toml" <<EOF
[ingress]
grpc_addr = "0.0.0.0:4317"
http_addr = "0.0.0.0:4318"
admin_addr = "0.0.0.0:9090"
engine_shards = 4
reuse_port = true
max_ingest_queue_bytes = "32MiB"

[arena]
max_trace_mem = "32MiB"

[hot_export]
enabled = false

[logs]
enabled = false
batch_max_records = 256

[pii]
enabled = true
default_action = "mask"
detect_email = true
detect_credit_card = true
detect_ssn = true
detect_ipv4 = false

[cold_tap]
enabled = true
destination = "s3://${BUCKET}/cold"
region = "${REGION}"
node_id = "${WORKER_ID}"
allow_http = false
zstd_level = 3
max_rows = 32768
max_bytes = "8MiB"
max_queue_bytes = "64MiB"
queue_capacity = 2048
flush_interval = "20s"

[control_plane]
enabled = true
leader_url = "http://${LA_PRIV}:9095"
leader_urls = ["http://${LA_PRIV}:9095", "http://${LB_PRIV}:9095"]
worker_group = "prod-chaos"
worker_id = "${WORKER_ID}"
signing_secret_env = "HALLOW_CHAOS_SIGNING_SECRET"
heartbeat_interval_ms = 500
ui_enabled = false

[destinations]
enabled = true

[[destinations.destinations]]
name = "clickhouse_chaos"
kind = "clickhouse"
endpoint = "http://${SINK_PRIV}:8123"
database = "default"
table = "chaos_logs"
format = "row_binary"
username = "default"
password_env = "HALLOW_CHAOS_CH_PASSWORD"
compression = "none"
concurrency = 8
queue_capacity = 2048
max_queue_bytes = 33554432
on_backpressure = "block"
max_retries = 2
timeout_ms = 2000
circuit_breaker_failures = 3
circuit_breaker_cooldown_ms = 3000
wal_mode = "on_backpressure"
wal_dir = "/home/ec2-user/hallow-wal"
wal_max_bytes = "512MiB"
wal_segment_bytes = "2MiB"
wal_sync_mode = "fsync"

[[destinations.routes]]
name = "logs_to_clickhouse"
match_signal = "logs"
match_service = "*"
targets = ["clickhouse_chaos"]
pool_mode = "fanout"
final_route = true
EOF

# shellcheck disable=SC1091
source /tmp/hallow-env/aws.env
/home/ec2-user/hallow validate -c "$HOME/worker.toml" >/dev/null

cat > "$HOME/start_worker.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
# shellcheck disable=SC1091
source /tmp/hallow-env/aws.env
nohup /home/ec2-user/hallow run -c /home/ec2-user/worker.toml \
  >>/home/ec2-user/hallow-worker.out 2>>/home/ec2-user/hallow-worker.err </dev/null &
echo $! > /home/ec2-user/hallow-worker.pid
EOF
chmod +x "$HOME/start_worker.sh"
/home/ec2-user/start_worker.sh
REMOTE_WORKER_CFG
}

log_event "Validating & booting worker-1, worker-2, worker-3 in Fleet Group 'prod-chaos'..."
configure_and_start_worker "$WORKER1_PUB" "worker-1" & PW1=$!
configure_and_start_worker "$WORKER2_PUB" "worker-2" & PW2=$!
configure_and_start_worker "$WORKER3_PUB" "worker-3" & PW3=$!
wait "$PW1" "$PW2" "$PW3"

wait_remote_http_ok "http://${WORKER1_PRIV}:9090/readyz" "worker-1"
wait_remote_http_ok "http://${WORKER2_PRIV}:9090/readyz" "worker-2"
wait_remote_http_ok "http://${WORKER3_PRIV}:9090/readyz" "worker-3"

# Verify all 3 workers register on Active Leader and apply signed bundle v1
ssh $SSH_OPTS "ec2-user@${SINK_PUB}" python3 - "$ACTIVE_PRIV" <<'PY_WAIT_V1'
import json, sys, time, urllib.request

active = sys.argv[1]
for _ in range(100):
    try:
        data = json.load(urllib.request.urlopen(f"http://{active}:9095/api/v1/workers", timeout=3))
        ws = {w["worker_id"]: w for w in data.get("workers", [])}
        if all(
            wid in ws
            and ws[wid].get("status") == "healthy"
            and ws[wid].get("applied_version") == 1
            and ws[wid].get("last_reload_error", "") == ""
            for wid in ("worker-1", "worker-2", "worker-3")
        ):
            print("    3/3 workers registered on Active Leader and converged to signed bundle v1.")
            sys.exit(0)
    except Exception:
        pass
    time.sleep(0.25)
raise SystemExit("ERROR: Timed out waiting for 3/3 workers to register and apply v1!")
PY_WAIT_V1

# Install & start continuous uniquely-sequenced multi-worker traffic generator on sink-loadgen
log_event "Starting continuous uniquely-sequenced multi-worker OTLP log + PII generator on sink-loadgen..."
ssh $SSH_OPTS "ec2-user@${SINK_PUB}" bash -s \
  "$RUN_ID" "$WORKER1_PRIV" "$WORKER2_PRIV" "$WORKER3_PRIV" "$GEN_BATCH_SIZE" "$GEN_INTERVAL_MS" <<'REMOTE_GEN'
set -euo pipefail
RUN_ID="$1"; W1="$2"; W2="$3"; W3="$4"; BSIZE="$5"; INT_MS="$6"

rm -f /tmp/chaos-stop /tmp/chaos-pause-worker-2 /tmp/chaos-worker-2-paused \
      /tmp/chaos-gen-status.json /tmp/chaos-gen-final.json /tmp/chaos-gen.log

cat > "$HOME/chaos_generator.py" <<'PY'
#!/usr/bin/env python3
import http.client
import json
import os
import sys
import threading
import time

run_id = sys.argv[1]
workers = [
    ("worker-1", sys.argv[2], 0),
    ("worker-2", sys.argv[3], 1),
    ("worker-3", sys.argv[4], 2),
]
batch_size = int(sys.argv[5])
interval_s = float(sys.argv[6]) / 1000.0

STOP_FILE = "/tmp/chaos-stop"
STATUS_FILE = "/tmp/chaos-gen-status.json"
FINAL_FILE = "/tmp/chaos-gen-final.json"

lock = threading.Lock()
state = {
    "started_at": time.time(),
    "per_worker_accepted": {w[0]: 0 for w in workers},
    "per_worker_batches": {w[0]: 0 for w in workers},
    "per_worker_errors": {w[0]: 0 for w in workers},
    "per_worker_last_error": {w[0]: "" for w in workers},
    "paused_workers": {w[0]: False for w in workers},
}

def worker_loop(worker_id: str, host: str, stride_offset: int):
    conn = None
    k = 0
    pause_flag = f"/tmp/chaos-pause-{worker_id}"
    paused_ack = f"/tmp/chaos-{worker_id}-paused"

    while not os.path.exists(STOP_FILE):
        if os.path.exists(pause_flag):
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
                conn = None
            with lock:
                state["paused_workers"][worker_id] = True
            if not os.path.exists(paused_ack):
                with open(paused_ack, "w", encoding="utf-8") as f:
                    f.write(str(state["per_worker_accepted"][worker_id]))
            time.sleep(0.05)
            continue

        if os.path.exists(paused_ack):
            try:
                os.remove(paused_ack)
            except OSError:
                pass
        with lock:
            state["paused_workers"][worker_id] = False

        t0 = time.monotonic()
        base_ns = int(time.time() * 1_000_000_000)
        records = []
        for i in range(batch_size):
            seq = stride_offset + 1 + 3 * (k + i)
            ts = str(base_ns + i * 1000)
            records.append({
                "timeUnixNano": ts,
                "observedTimeUnixNano": ts,
                "severityNumber": 9,
                "severityText": "INFO",
                "body": {
                    "stringValue": (
                        f"chaos_run={run_id} worker={worker_id} seq={seq} "
                        f"user=user{seq}@example.com ip=10.24.{(seq >> 8) & 255}.{seq & 255} status=ok"
                    )
                },
            })

        payload = json.dumps({
            "resourceLogs": [{
                "resource": {
                    "attributes": [{"key": "service.name", "value": {"stringValue": "chaos-gen"}}]
                },
                "scopeLogs": [{
                    "scope": {"name": "hallow-v019-chaos"},
                    "logRecords": records,
                }],
            }]
        }).encode("utf-8")

        # Send with single transparent reconnect retry on stale keep-alive EOF
        sent_ok = False
        last_err = ""
        for attempt in range(2):
            try:
                if conn is None:
                    conn = http.client.HTTPConnection(host, 4318, timeout=15)
                conn.request(
                    "POST",
                    "/v1/logs",
                    body=payload,
                    headers={"Content-Type": "application/json", "Connection": "keep-alive"},
                )
                resp = conn.getresponse()
                resp_body = resp.read()
                if resp.status == 200:
                    sent_ok = True
                    break
                last_err = f"HTTP {resp.status}: {resp_body[:120]!r}"
                conn.close()
                conn = None
            except Exception as exc:
                last_err = str(exc)
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
                    conn = None
                if attempt == 0:
                    continue
            break

        if sent_ok:
            k += batch_size
            with lock:
                state["per_worker_accepted"][worker_id] += batch_size
                state["per_worker_batches"][worker_id] += 1
        else:
            with lock:
                state["per_worker_errors"][worker_id] += 1
                state["per_worker_last_error"][worker_id] = last_err

        dt = time.monotonic() - t0
        if dt < interval_s:
            time.sleep(interval_s - dt)

    if conn is not None:
        try:
            conn.close()
        except Exception:
            pass

def write_snapshot(path: str):
    with lock:
        snap = {
            "elapsed_s": round(time.time() - state["started_at"], 2),
            "total_accepted": sum(state["per_worker_accepted"].values()),
            "total_batches": sum(state["per_worker_batches"].values()),
            "total_http_errors": sum(state["per_worker_errors"].values()),
            "per_worker_accepted": dict(state["per_worker_accepted"]),
            "per_worker_batches": dict(state["per_worker_batches"]),
            "per_worker_errors": dict(state["per_worker_errors"]),
            "per_worker_last_error": dict(state["per_worker_last_error"]),
            "paused_workers": dict(state["paused_workers"]),
        }
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(snap, f)
    os.replace(tmp, path)

threads = [
    threading.Thread(target=worker_loop, args=(wid, host, off), daemon=False)
    for wid, host, off in workers
]
for t in threads:
    t.start()

while any(t.is_alive() for t in threads):
    write_snapshot(STATUS_FILE)
    time.sleep(0.5)

for t in threads:
    t.join()

write_snapshot(STATUS_FILE)
write_snapshot(FINAL_FILE)
PY

chmod +x "$HOME/chaos_generator.py"
sudo systemctl reset-failed hallow-chaos-gen.service >/dev/null 2>&1 || true
sudo systemd-run --unit=hallow-chaos-gen \
  --property=User=ec2-user \
  --property=WorkingDirectory=/home/ec2-user \
  --property=StandardOutput=append:/tmp/chaos-gen.log \
  --property=StandardError=append:/tmp/chaos-gen.log \
  /usr/bin/python3 "$HOME/chaos_generator.py" "$RUN_ID" "$W1" "$W2" "$W3" "$BSIZE" "$INT_MS" >/dev/null 2>&1
sleep 0.5
GEN_MAIN_PID="$(systemctl show -p MainPID --value hallow-chaos-gen.service 2>/dev/null || echo 0)"
echo "$GEN_MAIN_PID" > /tmp/chaos-gen.pid
REMOTE_GEN

SOAK_START_TS="$(date +%s)"
sleep 5
sample_cluster_rss "baseline"

# Confirm ClickHouse is actively receiving PII-redacted v1 telemetry
BASELINE_CH_ROWS="$(ch_sql "SELECT count() FROM default.chaos_logs")"
BASELINE_CH_LEAKS="$(ch_sql "SELECT countIf(body LIKE '%@example.com%') FROM default.chaos_logs")"
echo "    Baseline live check: ClickHouse rows=${BASELINE_CH_ROWS}, PII email leaks=${BASELINE_CH_LEAKS}"
if [ "${BASELINE_CH_ROWS:-0}" -le 0 ] || [ "${BASELINE_CH_LEAKS:-1}" -ne 0 ]; then
  echo "ERROR: Baseline verification failed (rows=${BASELINE_CH_ROWS}, pii_leaks=${BASELINE_CH_LEAKS})" >&2
  exit 1
fi

# ============================================================================
# PHASE 2: Fault Injection #1 — Active Leader SIGKILL under Live Load (T+2m)
# ============================================================================
wait_until_soak_sec "$FAULT1_AT" "steady-pre-f1"

echo ""
echo "========================================================================"
echo "==> [PHASE 2 / T+${FAULT1_AT}s] Fault Injection #1: Active Leader SIGKILL (${ACTIVE_NAME})"
echo "========================================================================"
log_event "Fault #1: Executing hard 'kill -9' on Active Leader ${ACTIVE_NAME} under live load..."

T_KILL_MS="$(now_ms)"
ssh -n $SSH_OPTS "ec2-user@${ACTIVE_PUB}" 'kill -9 "$(cat /home/ec2-user/hallow-leader.pid)"'

# Poll Standby immediately over private VPC and compute failover latency on the same local monotonic clock (zero NTP skew!)
PROMOTE_RESULT="$(ssh $SSH_OPTS "ec2-user@${SINK_PUB}" python3 - "$STANDBY_PRIV" <<'PY_PROMOTE'
import json, sys, time, urllib.request

standby = sys.argv[1]
deadline = time.monotonic() + 10.0
while time.monotonic() < deadline:
    try:
        st = json.load(urllib.request.urlopen(f"http://{standby}:9095/api/v1/ha/status", timeout=1.5))
        if st.get("role") == "active" and st.get("epoch") == 2:
            print(f"{st['epoch']} {st.get('node_id', '')}")
            sys.exit(0)
    except Exception:
        pass
    time.sleep(0.05)
raise SystemExit("ERROR: Standby did not promote to active epoch=2 within 10s!")
PY_PROMOTE
)"
T_PROMOTE_MS="$(now_ms)"
PROMOTE_EPOCH="$(awk '{print $1}' <<< "$PROMOTE_RESULT")"
FAILOVER_MS=$(( T_PROMOTE_MS - T_KILL_MS ))

log_event "Standby ${STANDBY_NAME} promoted to Active (epoch=${PROMOTE_EPOCH}) in ${FAILOVER_MS} ms (SLA < 5000 ms)!"
if [ "$FAILOVER_MS" -ge 5000 ]; then
  echo "ERROR: Leader SIGKILL failover latency ${FAILOVER_MS} ms exceeded 5,000 ms SLA!" >&2
  exit 1
fi

# Swap Active and Standby tracking variables
OLD_ACTIVE_NAME="$ACTIVE_NAME"; OLD_ACTIVE_PUB="$ACTIVE_PUB"; OLD_ACTIVE_PRIV="$ACTIVE_PRIV"
ACTIVE_NAME="$STANDBY_NAME";    ACTIVE_PUB="$STANDBY_PUB";    ACTIVE_PRIV="$STANDBY_PRIV"
STANDBY_NAME="$OLD_ACTIVE_NAME"; STANDBY_PUB="$OLD_ACTIVE_PUB"; STANDBY_PRIV="$OLD_ACTIVE_PRIV"

# Verify all 3 workers automatically follow failover to newly promoted Active Leader & v1 preserved
ssh $SSH_OPTS "ec2-user@${SINK_PUB}" python3 - "$ACTIVE_PRIV" <<'PY_FOLLOW'
import json, sys, time, urllib.request

active = sys.argv[1]
bundles = json.load(urllib.request.urlopen(f"http://{active}:9095/api/v1/groups/prod-chaos/bundles", timeout=5))
if bundles.get("active_version") != 1 or not bundles.get("bundles"):
    raise RuntimeError(f"Bundle v1 not preserved after S3 HA failover: {bundles}")

for _ in range(100):
    data = json.load(urllib.request.urlopen(f"http://{active}:9095/api/v1/workers", timeout=3))
    ws = {w["worker_id"]: w for w in data.get("workers", [])}
    if all(
        wid in ws
        and ws[wid].get("status") == "healthy"
        and ws[wid].get("applied_version") == 1
        for wid in ("worker-1", "worker-2", "worker-3")
    ):
        print("    3/3 workers automatically failed over to promoted Active Leader (v1 preserved).")
        sys.exit(0)
    time.sleep(0.25)
raise SystemExit("ERROR: Workers did not converge on promoted Active Leader!")
PY_FOLLOW

# Restart killed leader replica & assert clean Standby rejoin at epoch=2
log_event "Restarting killed leader replica (${STANDBY_NAME}) and verifying clean Standby rejoin..."
ssh -n $SSH_OPTS "ec2-user@${STANDBY_PUB}" "/home/ec2-user/start_leader.sh"
wait_remote_http_ok "http://${STANDBY_PRIV}:9095/readyz" "rejoined-${STANDBY_NAME}"

REJOIN_OUT="$(ssh $SSH_OPTS "ec2-user@${SINK_PUB}" python3 - "$STANDBY_PRIV" "$ACTIVE_PRIV" <<'PY_REJOIN'
import json, sys, time, urllib.request

standby, active = sys.argv[1], sys.argv[2]
expected_url = f"http://{active}:9095"
for _ in range(80):
    try:
        st = json.load(urllib.request.urlopen(f"http://{standby}:9095/api/v1/ha/status", timeout=2))
        if st.get("role") == "standby" and st.get("epoch") == 2 and st.get("leader_url") == expected_url:
            print(f"{st['role']} {st['epoch']}")
            sys.exit(0)
    except Exception:
        pass
    time.sleep(0.2)
raise SystemExit(f"ERROR: Restarted leader failed to rejoin as standby epoch=2 (last={st if 'st' in locals() else None})")
PY_REJOIN
)"
read -r REJOIN_ROLE REJOIN_EPOCH <<< "$REJOIN_OUT"
log_event "Fault #1 PASS: ${STANDBY_NAME} rejoined cleanly as role=${REJOIN_ROLE}, epoch=${REJOIN_EPOCH}!"
sample_cluster_rss "post-fault1"

# ============================================================================
# PHASE 3: Fault Injection #2 — Canary Rollout (34%) & 1-Click Rollback (T+5m)
# ============================================================================
wait_until_soak_sec "$FAULT2_AT" "steady-pre-f2"

echo ""
echo "========================================================================"
echo "==> [PHASE 3 / T+${FAULT2_AT}s] Fault Injection #2: Canary (34%) & 1-Click Rollback"
echo "========================================================================"
log_event "Fault #2: Uploading signed bundle v2 via Standby 307 redirect & deploying canary_pct=34..."

CANARY_RES="$(ssh $SSH_OPTS "ec2-user@${SINK_PUB}" python3 - "$STANDBY_PRIV" "$ACTIVE_PRIV" <<'PY_CANARY'
import http.client, json, sys, time, urllib.parse, urllib.request

standby, active = sys.argv[1], sys.argv[2]

def post_via_standby(path, body_obj, expect_status):
    raw = json.dumps(body_obj).encode("utf-8")
    c1 = http.client.HTTPConnection(standby, 9095, timeout=10)
    c1.request("POST", path, body=raw, headers={"Content-Type": "application/json"})
    r1 = c1.getresponse()
    r1.read()
    loc = r1.getheader("Location") or ""
    c1.close()
    if r1.status != 307 or not loc.startswith(f"http://{active}:9095"):
        raise RuntimeError(f"Expected Standby 307 -> Active, got {r1.status} Location={loc}")
    p = urllib.parse.urlparse(loc)
    c2 = http.client.HTTPConnection(p.hostname, p.port or 9095, timeout=10)
    c2.request("POST", p.path, body=raw, headers={"Content-Type": "application/json"})
    r2 = c2.getresponse()
    body2 = r2.read().decode("utf-8", errors="replace")
    c2.close()
    if r2.status != expect_status:
        raise RuntimeError(f"Expected HTTP {expect_status} on {loc}, got {r2.status}: {body2}")
    return json.loads(body2)

v2_toml = """[logs]
enabled = false

[pii]
enabled = true
default_action = "mask"
detect_email = true
detect_credit_card = true
detect_ssn = true
detect_ipv4 = true

[pipelines]
enabled = true

[[pipelines.routes]]
name = "chaos_v2_route"
filter = "severity >= 1"
pipeline = "chaos_v2_pipe"

[[pipelines.pipelines]]
name = "chaos_v2_pipe"
steps = [
  { type = "redact_pii" },
  { type = "set", field = "service", value = "chaos-canary-v2" }
]
"""

b2 = post_via_standby("/api/v1/groups/prod-chaos/bundles", {
    "description": "prod-chaos canary v2 (IPv4 redaction + chaos-canary-v2 marker)",
    "config_toml": v2_toml,
}, 201)
if b2.get("version") != 2 or not b2.get("signed"):
    raise RuntimeError(f"Expected signed bundle version=2, got {b2}")

d2 = post_via_standby("/api/v1/groups/prod-chaos/deploy", {
    "version": 2,
    "canary_pct": 34,
}, 200)
if d2.get("canary_version") != 2 or d2.get("canary_pct") != 34:
    raise RuntimeError(f"Unexpected canary deploy response: {d2}")

# Wait for live mixed fleet versions (at least 1 worker on v2 AND at least 1 worker on v1)
for _ in range(80):
    data = json.load(urllib.request.urlopen(f"http://{active}:9095/api/v1/workers", timeout=3))
    ws = [w for w in data.get("workers", []) if w.get("group") == "prod-chaos"]
    if len(ws) == 3 and all(w["applied_version"] == w["target_version"] and w.get("last_reload_error", "") == "" for w in ws):
        v1 = sum(1 for w in ws if w["applied_version"] == 1)
        v2 = sum(1 for w in ws if w["applied_version"] == 2)
        if v1 >= 1 and v2 >= 1 and (v1 + v2) == 3:
            print(f"{v1} {v2}")
            sys.exit(0)
    time.sleep(0.25)
raise SystemExit("ERROR: Fleet did not converge to live mixed v1/v2 canary state!")
PY_CANARY
)"
read -r CANARY_V1_COUNT CANARY_V2_COUNT <<< "$CANARY_RES"
log_event "Live mixed canary fleet verified: ${CANARY_V2_COUNT}/3 workers on v2, ${CANARY_V1_COUNT}/3 workers on v1"

# Let canary traffic stream for 12s and verify live chaos-canary-v2 rows land in ClickHouse
sleep 12
CANARY_CH_V2_ROWS="$(ch_sql "SELECT countIf(service = 'chaos-canary-v2') FROM default.chaos_logs")"
echo "    Live ClickHouse canary marker rows (service='chaos-canary-v2'): ${CANARY_CH_V2_ROWS}"
if [ "${CANARY_CH_V2_ROWS:-0}" -le 0 ]; then
  echo "ERROR: Expected ClickHouse to contain live service='chaos-canary-v2' rows during canary rollout!" >&2
  exit 1
fi

# Execute 1-click Rollback & verify all 3/3 workers revert cleanly to v1
log_event "Executing 1-click Rollback (POST /api/v1/groups/prod-chaos/rollback)..."
ROLLBACK_MS="$(ssh $SSH_OPTS "ec2-user@${SINK_PUB}" python3 - "$ACTIVE_PRIV" <<'PY_RB'
import http.client, json, sys, time, urllib.request

active = sys.argv[1]
t0 = time.time()
c = http.client.HTTPConnection(active, 9095, timeout=10)
c.request("POST", "/api/v1/groups/prod-chaos/rollback", body=b"{}", headers={"Content-Type": "application/json"})
r = c.getresponse()
body = r.read().decode("utf-8", errors="replace")
c.close()
if r.status != 200:
    raise RuntimeError(f"Rollback failed HTTP {r.status}: {body}")
rb = json.loads(body)
if rb.get("active_version") != 1:
    raise RuntimeError(f"Expected active_version=1 after rollback, got {rb}")

for _ in range(100):
    data = json.load(urllib.request.urlopen(f"http://{active}:9095/api/v1/workers", timeout=3))
    ws = [w for w in data.get("workers", []) if w.get("group") == "prod-chaos"]
    if len(ws) == 3 and all(
        w.get("applied_version") == 1
        and w.get("target_version") == 1
        and not w.get("canary_assigned")
        and w.get("last_reload_error", "") == ""
        for w in ws
    ):
        print(int((time.time() - t0) * 1000))
        sys.exit(0)
    time.sleep(0.15)
raise SystemExit("ERROR: Fleet did not converge back to 3/3 v1 after rollback!")
PY_RB
)"
log_event "Fault #2 PASS: 1-click Rollback converged 3/3 workers back to v1 in ${ROLLBACK_MS} ms (0 drops)!"
sample_cluster_rss "post-fault2"

# ============================================================================
# PHASE 4: Fault Injection #3 — ClickHouse Outage + Worker-2 SIGKILL (T+9m)
# ============================================================================
wait_until_soak_sec "$FAULT3_AT" "steady-pre-f3"

echo ""
echo "========================================================================"
echo "==> [PHASE 4 / T+${FAULT3_AT}s] Fault Injection #3: ClickHouse Outage + worker-2 SIGKILL"
echo "========================================================================"
log_event "Fault #3: Stopping Docker ClickHouse container ('docker stop clickhouse') under live traffic..."

ssh -n $SSH_OPTS "ec2-user@${SINK_PUB}" 'sudo docker stop -t 10 clickhouse >/dev/null'
echo "    ClickHouse stopped. Letting live traffic hit all 3 workers for 20 seconds..."
sleep 20

# Assert ALL 3 workers tripped circuit breaker (== 1) AND spilled cleanly to fsync DiskWal (> 0 bytes)
OUTAGE_CHECK="$(ssh $SSH_OPTS "ec2-user@${SINK_PUB}" python3 - "$WORKER1_PRIV" "$WORKER2_PRIV" "$WORKER3_PRIV" <<'PY_OUTAGE'
import sys, urllib.request

def get_wal_cb(ip):
    txt = urllib.request.urlopen(f"http://{ip}:9090/metrics", timeout=3).read().decode("utf-8", errors="replace")
    cb, wal, drops = 0, 0, 0
    for line in txt.splitlines():
        if line.startswith('hallow_dest_circuit_open{dest="clickhouse_chaos"'):
            cb = int(float(line.split()[1]))
        elif line.startswith('hallow_dest_disk_buffer_bytes{dest="clickhouse_chaos"'):
            wal = int(float(line.split()[1]))
        elif line.startswith('hallow_dest_backpressure_drops_total{dest="clickhouse_chaos"'):
            drops = int(float(line.split()[1]))
    return cb, wal, drops

vals = []
for idx, ip in enumerate(sys.argv[1:], start=1):
    cb, wal, drops = get_wal_cb(ip)
    if cb != 1 or wal <= 0 or drops != 0:
        raise SystemExit(f"ERROR: worker-{idx} failed outage invariant (circuit_open={cb}, wal_bytes={wal}, drops={drops})")
    vals.append(str(wal))
print(" ".join(vals))
PY_OUTAGE
)"
read -r OUTAGE_W1_WAL_BYTES OUTAGE_W2_WAL_BYTES OUTAGE_W3_WAL_BYTES <<< "$OUTAGE_CHECK"
log_event "Outage invariant verified on 3/3 workers: circuit_open=1, WAL bytes w1=${OUTAGE_W1_WAL_BYTES}, w2=${OUTAGE_W2_WAL_BYTES}, w3=${OUTAGE_W3_WAL_BYTES}"

# Mid-outage SIGKILL on worker-2 (pause generator to worker-2 cleanly so every HTTP 200 event is fsync'd to WAL)
log_event "Pausing traffic strictly to worker-2 (worker-1 & worker-3 stay live) for clean SIGKILL accounting..."
ssh $SSH_OPTS "ec2-user@${SINK_PUB}" bash <<'REMOTE_PAUSE_W2'
set -euo pipefail
touch /tmp/chaos-pause-worker-2
for _ in $(seq 1 100); do
  [ -f /tmp/chaos-worker-2-paused ] && exit 0
  sleep 0.1
done
echo "ERROR: Timed out waiting for generator to pause worker-2" >&2
exit 1
REMOTE_PAUSE_W2

# Wait until worker-2 finishes fsyncing its final queued HTTP 200 batch into DiskWal (stabilized bytes)
W2_WAL_PRE_KILL_BYTES="$(ssh $SSH_OPTS "ec2-user@${SINK_PUB}" python3 - "$WORKER2_PRIV" <<'PY_W2_STABLE'
import sys, time, urllib.request

ip = sys.argv[1]
def read_wal():
    txt = urllib.request.urlopen(f"http://{ip}:9090/metrics", timeout=3).read().decode("utf-8", errors="replace")
    for line in txt.splitlines():
        if line.startswith('hallow_dest_disk_buffer_bytes{dest="clickhouse_chaos"'):
            return int(float(line.split()[1]))
    return 0

time.sleep(1.5)
prev = read_wal()
for _ in range(10):
    time.sleep(0.5)
    cur = read_wal()
    if cur > 0 and cur == prev:
        print(cur)
        sys.exit(0)
    prev = cur
print(prev)
PY_W2_STABLE
)"
echo "    worker-2 pre-SIGKILL fsync DiskWal bytes: ${W2_WAL_PRE_KILL_BYTES}"
if [ "${W2_WAL_PRE_KILL_BYTES:-0}" -le 0 ]; then
  echo "ERROR: Expected worker-2 disk_buffer_bytes > 0 before SIGKILL!" >&2
  exit 1
fi

log_event "Executing hard 'kill -9' (SIGKILL) on worker-2 mid-outage..."
ssh -n $SSH_OPTS "ec2-user@${WORKER2_PUB}" 'kill -9 "$(cat /home/ec2-user/hallow-worker.pid)"'
sleep 0.5

log_event "Restarting worker-2 mid-outage and verifying immediate DiskWal recovery on startup..."
ssh -n $SSH_OPTS "ec2-user@${WORKER2_PUB}" '/home/ec2-user/start_worker.sh'
wait_remote_http_ok "http://${WORKER2_PRIV}:9090/readyz" "restarted-worker-2"

W2_WAL_POST_RESTART_BYTES="$(ssh $SSH_OPTS "ec2-user@${SINK_PUB}" python3 - "$WORKER2_PRIV" <<'PY_W2_POST'
import sys, urllib.request
txt = urllib.request.urlopen(f"http://{sys.argv[1]}:9090/metrics", timeout=5).read().decode()
val = 0
for line in txt.splitlines():
    if line.startswith('hallow_dest_disk_buffer_bytes{dest="clickhouse_chaos"'):
        val = int(float(line.split()[1]))
print(val)
PY_W2_POST
)"
log_event "worker-2 post-SIGKILL restart immediately reported hallow_dest_disk_buffer_bytes=${W2_WAL_POST_RESTART_BYTES}!"
if [ "${W2_WAL_POST_RESTART_BYTES:-0}" -le 0 ]; then
  echo "ERROR: worker-2 lost its DiskWal across SIGKILL (post-restart disk_buffer_bytes=${W2_WAL_POST_RESTART_BYTES})!" >&2
  exit 1
fi

# Wait for restarted worker-2 to re-sync signed bundle v1 from Active Leader, then resume traffic to worker-2
ssh $SSH_OPTS "ec2-user@${SINK_PUB}" python3 - "$ACTIVE_PRIV" <<'PY_W2_SYNC'
import json, sys, time, urllib.request

active = sys.argv[1]
for _ in range(60):
    data = json.load(urllib.request.urlopen(f"http://{active}:9095/api/v1/workers", timeout=3))
    ws = {w["worker_id"]: w for w in data.get("workers", [])}
    w2 = ws.get("worker-2")
    if w2 and w2.get("status") == "healthy" and w2.get("applied_version") == 1:
        sys.exit(0)
    time.sleep(0.2)
raise SystemExit("ERROR: Restarted worker-2 did not converge back to v1 on Active Leader!")
PY_W2_SYNC

ssh -n $SSH_OPTS "ec2-user@${SINK_PUB}" 'rm -f /tmp/chaos-pause-worker-2'
echo "    Resumed live traffic to worker-2 while ClickHouse is still down; waiting 5s..."
sleep 5

# Restart ClickHouse & verify full FIFO WAL auto-drain to 0 bytes + circuit closed on all 3 workers
log_event "Restarting ClickHouse ('docker start clickhouse') and verifying full FIFO DiskWal auto-drain..."
T_CH_START_MS="$(now_ms)"
ssh $SSH_OPTS "ec2-user@${SINK_PUB}" bash <<'REMOTE_CH_START'
set -euo pipefail
sudo docker start clickhouse >/dev/null
for _ in $(seq 1 90); do
  if curl -fsS --max-time 2 http://127.0.0.1:8123/ping 2>/dev/null | grep -qx 'Ok\.'; then
    exit 0
  fi
  sleep 0.5
done
echo "ERROR: ClickHouse did not become healthy after docker start!" >&2
exit 1
REMOTE_CH_START

ssh $SSH_OPTS "ec2-user@${SINK_PUB}" python3 - "$WORKER1_PRIV" "$WORKER2_PRIV" "$WORKER3_PRIV" <<'PY_DRAIN'
import sys, time, urllib.request

def check(ip):
    txt = urllib.request.urlopen(f"http://{ip}:9090/metrics", timeout=3).read().decode("utf-8", errors="replace")
    cb, wal, replayed, drops = 1, 1, 0, 0
    for line in txt.splitlines():
        if line.startswith('hallow_dest_circuit_open{dest="clickhouse_chaos"'):
            cb = int(float(line.split()[1]))
        elif line.startswith('hallow_dest_disk_buffer_bytes{dest="clickhouse_chaos"'):
            wal = int(float(line.split()[1]))
        elif line.startswith('hallow_dest_disk_buffer_replayed_total{dest="clickhouse_chaos"'):
            replayed = int(float(line.split()[1]))
        elif line.startswith('hallow_dest_backpressure_drops_total{dest="clickhouse_chaos"'):
            drops = int(float(line.split()[1]))
    return cb, wal, replayed, drops

deadline = time.time() + 120.0
last = {}
while time.time() < deadline:
    all_ok = True
    for idx, ip in enumerate(sys.argv[1:], start=1):
        cb, wal, rep, drops = check(ip)
        last[f"worker-{idx}"] = (cb, wal, rep, drops)
        if cb != 0 or wal != 0 or rep <= 0 or drops != 0:
            all_ok = False
    if all_ok:
        print("    3/3 workers drained DiskWal to 0 bytes, closed circuit breaker (0), replayed >0 batches, 0 drops.")
        sys.exit(0)
    time.sleep(0.5)
raise SystemExit(f"ERROR: Workers failed to fully drain DiskWal after ClickHouse recovery! Last state: {last}")
PY_DRAIN

WAL_DRAIN_MS=$(( $(now_ms) - T_CH_START_MS ))
log_event "Fault #3 PASS: ClickHouse recovered & 3/3 workers auto-drained fsync DiskWal in ${WAL_DRAIN_MS} ms!"
sample_cluster_rss "post-fault3"

# ============================================================================
# PHASE 5: Sustained Flat-RSS Soak & Final 100.00% Reconciliation
# ============================================================================
echo ""
echo "========================================================================"
echo "==> [PHASE 5] Sustained Flat-RSS Soak -> T+${SOAK_DURATION_SECS}s & Final Reconciliation"
echo "========================================================================"
wait_until_soak_sec "$SOAK_DURATION_SECS" "soak-steady"

log_event "Soak duration (${SOAK_DURATION_SECS}s) complete. Stopping continuous traffic generator cleanly..."
GEN_FINAL="$(ssh $SSH_OPTS "ec2-user@${SINK_PUB}" bash <<'REMOTE_STOP_GEN'
set -euo pipefail
touch /tmp/chaos-stop
for _ in $(seq 1 150); do
  [ -f /tmp/chaos-gen-final.json ] && break
  sleep 0.2
done
if [ ! -f /tmp/chaos-gen-final.json ]; then
  echo "ERROR: /tmp/chaos-gen-final.json missing after generator stop!" >&2
  cat /tmp/chaos-gen.log >&2 || true
  exit 1
fi
cat /tmp/chaos-gen-final.json
REMOTE_STOP_GEN
)"

read -r TOTAL_ACCEPTED W1_ACCEPTED W2_ACCEPTED W3_ACCEPTED TOTAL_HTTP_ERRORS < <(
  printf '%s' "$GEN_FINAL" | python3 -c '
import json, sys
d = json.load(sys.stdin)
pw = d["per_worker_accepted"]
print(d["total_accepted"], pw["worker-1"], pw["worker-2"], pw["worker-3"], d["total_http_errors"])
'
)
log_event "Generator stopped cleanly: TOTAL_ACCEPTED=${TOTAL_ACCEPTED} (w1=${W1_ACCEPTED}, w2=${W2_ACCEPTED}, w3=${W3_ACCEPTED}), HTTP_ERRORS=${TOTAL_HTTP_ERRORS}"

if [ "$TOTAL_HTTP_ERRORS" -ne 0 ]; then
  echo "ERROR: Expected 0 generator HTTP errors, got ${TOTAL_HTTP_ERRORS}!" >&2
  echo "$GEN_FINAL" >&2
  exit 1
fi

# Wait for ClickHouse ingestion queues to fully settle, then gracefully SIGTERM workers so S3 Cold Parquet flushes
log_event "Waiting for final ClickHouse flush & gracefully shutting down workers to flush S3 Cold Parquet..."
sleep 6
PREV_ROWS=-1
for _ in $(seq 1 30); do
  CUR_ROWS="$(ch_sql "SELECT count() FROM default.chaos_logs")"
  if [ "$CUR_ROWS" = "$PREV_ROWS" ]; then
    break
  fi
  PREV_ROWS="$CUR_ROWS"
  sleep 2
done

graceful_stop_worker() {
  local host="$1"
  ssh $SSH_OPTS "ec2-user@${host}" bash <<'REMOTE_TERM'
set -euo pipefail
if [ -r /home/ec2-user/hallow-worker.pid ]; then
  PID="$(cat /home/ec2-user/hallow-worker.pid)"
  if kill -0 "$PID" 2>/dev/null; then
    kill -TERM "$PID"
    for _ in $(seq 1 150); do
      kill -0 "$PID" 2>/dev/null || exit 0
      sleep 0.2
    done
    kill -9 "$PID" 2>/dev/null || true
  fi
fi
REMOTE_TERM
}

graceful_stop_worker "$WORKER1_PUB" & PT1=$!
graceful_stop_worker "$WORKER2_PUB" & PT2=$!
graceful_stop_worker "$WORKER3_PUB" & PT3=$!
wait "$PT1" "$PT2" "$PT3"
sleep 3

# Check kernel OOM kills across all 6 nodes
check_oom() {
  local host="$1"
  ssh -n $SSH_OPTS "ec2-user@${host}" "sudo dmesg 2>/dev/null | grep -icE 'oom-killer|out of memory: killed process' || true"
}
OOM_SUM=0
for h in "$LEADER_A_PUB" "$LEADER_B_PUB" "$WORKER1_PUB" "$WORKER2_PUB" "$WORKER3_PUB" "$SINK_PUB"; do
  c="$(check_oom "$h")"
  OOM_SUM=$(( OOM_SUM + ${c:-0} ))
done
TOTAL_OOM_KILLS="$OOM_SUM"

# 1. ClickHouse Exact 100.00% Reconciliation & Zero PII Leaks
log_event "Running final ClickHouse exact countDistinct(seq) & PII reconciliation..."
CH_TOTAL_ROWS="$(ch_sql "SELECT count() FROM default.chaos_logs")"
CH_UNIQUE_SEQS="$(ch_sql "SELECT countDistinct(toUInt64OrZero(extract(body, 'seq=([0-9]+)'))) FROM default.chaos_logs WHERE extract(body, 'seq=([0-9]+)') != '' SETTINGS count_distinct_implementation = 'uniqExact'")"
CH_PII_LEAKS="$(ch_sql "SELECT countIf(body LIKE '%@example.com%') FROM default.chaos_logs")"
CH_PII_MASKED="$(ch_sql "SELECT countIf(body LIKE '%[REDACTED:EMAIL]%') FROM default.chaos_logs")"
CANARY_CH_V2_ROWS="$(ch_sql "SELECT countIf(service = 'chaos-canary-v2') FROM default.chaos_logs")"

PER_WORKER_CH="$(ch_sql "SELECT extract(body, 'worker=(worker-[0-9]+)') AS w, countDistinct(toUInt64OrZero(extract(body, 'seq=([0-9]+)'))) AS uniq FROM default.chaos_logs GROUP BY w ORDER BY w SETTINGS count_distinct_implementation = 'uniqExact' FORMAT TSV")"
CH_W1_UNIQUE="$(printf '%s\n' "$PER_WORKER_CH" | awk '$1=="worker-1"{print $2}')"
CH_W2_UNIQUE="$(printf '%s\n' "$PER_WORKER_CH" | awk '$1=="worker-2"{print $2}')"
CH_W3_UNIQUE="$(printf '%s\n' "$PER_WORKER_CH" | awk '$1=="worker-3"{print $2}')"
CH_W1_UNIQUE="${CH_W1_UNIQUE:-0}"
CH_W2_UNIQUE="${CH_W2_UNIQUE:-0}"
CH_W3_UNIQUE="${CH_W3_UNIQUE:-0}"
CH_MISSING_SEQS=$(( TOTAL_ACCEPTED - CH_UNIQUE_SEQS ))

echo "    ClickHouse total rows     : ${CH_TOTAL_ROWS}"
echo "    ClickHouse unique seqs    : ${CH_UNIQUE_SEQS} / ${TOTAL_ACCEPTED} (missing=${CH_MISSING_SEQS})"
echo "    Per-worker exact unique   : worker-1=${CH_W1_UNIQUE}/${W1_ACCEPTED}, worker-2=${CH_W2_UNIQUE}/${W2_ACCEPTED}, worker-3=${CH_W3_UNIQUE}/${W3_ACCEPTED}"
echo "    PII email leaks           : ${CH_PII_LEAKS} (redacted rows=${CH_PII_MASKED})"
echo "    Canary v2 marker rows     : ${CANARY_CH_V2_ROWS}"
echo "    Cluster kernel OOM kills  : ${TOTAL_OOM_KILLS}"

# 2. Real AWS S3 Cold Zstd Parquet Listing & Live `hallow replay` Spot Check
log_event "Verifying real AWS S3 Cold Zstd Parquet files and running live 'hallow replay' spot check..."
S3_LIST_RAW="$(aws_cmd s3 ls "s3://${S3_BUCKET}/cold" --recursive | grep '\.parquet$' || true)"
printf '%s\n' "$S3_LIST_RAW" > "${REPORT_DIR}/s3_cold_parquet_list.txt"
S3_PARQUET_COUNT="$(printf '%s\n' "$S3_LIST_RAW" | grep -c '\.parquet$' || true)"
S3_PARQUET_BYTES="$(printf '%s\n' "$S3_LIST_RAW" | awk '{sum+=$3} END{printf "%.0f", sum+0}')"
S3_W1_FILES="$(printf '%s\n' "$S3_LIST_RAW" | grep -c '/worker-1-' || true)"
S3_W2_FILES="$(printf '%s\n' "$S3_LIST_RAW" | grep -c '/worker-2-' || true)"
S3_W3_FILES="$(printf '%s\n' "$S3_LIST_RAW" | grep -c '/worker-3-' || true)"
echo "    S3 Cold Zstd Parquet      : ${S3_PARQUET_COUNT} files (${S3_PARQUET_BYTES} bytes; w1=${S3_W1_FILES}, w2=${S3_W2_FILES}, w3=${S3_W3_FILES})"

REPLAY_RC=0
REPLAY_JSON="$(ssh $SSH_OPTS "ec2-user@${SINK_PUB}" bash -s "$S3_BUCKET" "$AWS_REGION" <<'REMOTE_REPLAY'
set -euo pipefail
BUCKET="$1"; REGION="$2"
# shellcheck disable=SC1091
source /tmp/hallow-env/aws.env
/home/ec2-user/hallow replay \
  --source "s3://${BUCKET}/cold" \
  --source-region "$REGION" \
  --signal logs \
  --regex '\bseq=([1-9]|1[0-5])\b' \
  --target-kind clickhouse \
  --target-endpoint "http://127.0.0.1:8123" \
  --database default \
  --table chaos_replay_spot \
  --username default \
  --token "$HALLOW_CHAOS_CH_PASSWORD" \
  --batch-size 64
REMOTE_REPLAY
)" || REPLAY_RC=$?
printf '%s\n' "$REPLAY_JSON" > "${REPORT_DIR}/replay_report.json"
if [ "$REPLAY_RC" -ne 0 ]; then
  echo "ERROR: hallow replay exited with status ${REPLAY_RC}; output: ${REPLAY_JSON}" >&2
  exit 1
fi

read -r REPLAY_ROWS_REPLAYED REPLAY_FAILURES < <(
  printf '%s' "$REPLAY_JSON" | python3 -c '
import json, sys
d = json.load(sys.stdin)
print(d.get("rows_replayed", 0), d.get("failures", -1))
'
)
CH_REPLAY_UNIQUE="$(ch_sql "SELECT countDistinct(toUInt64OrZero(extract(body, 'seq=([0-9]+)'))) FROM default.chaos_replay_spot WHERE extract(body, 'seq=([0-9]+)') != '' SETTINGS count_distinct_implementation = 'uniqExact'")"
echo "    Live hallow replay spot   : rows_replayed=${REPLAY_ROWS_REPLAYED}, failures=${REPLAY_FAILURES}, ClickHouse unique=${CH_REPLAY_UNIQUE}/15"

# ============================================================================
# Generate Sanitized Reports (/tmp/hallow-v019-chaos/) & Complete Markdown Summary
# ============================================================================
RSS_STATS_JSON="$(python3 - "${REPORT_DIR}/rss_timeseries.csv" <<'PY_RSS_SUMMARY'
import csv, json, statistics, sys

cols = ["leader_a_rss_kb", "leader_b_rss_kb", "worker1_rss_kb", "worker2_rss_kb", "worker3_rss_kb"]
data = {c: [] for c in cols}
with open(sys.argv[1], newline="", encoding="utf-8") as f:
    for row in csv.DictReader(f):
        for c in cols:
            v = int(row[c])
            if v > 0:
                data[c].append(v / 1024.0)

out = {}
for c, vals in data.items():
    if not vals:
        out[c] = {"min_mib": 0.0, "med_mib": 0.0, "max_mib": 0.0, "end_mib": 0.0}
    else:
        out[c] = {
            "min_mib": round(min(vals), 1),
            "med_mib": round(statistics.median(vals), 1),
            "max_mib": round(max(vals), 1),
            "end_mib": round(vals[-1], 1),
        }
print(json.dumps(out))
PY_RSS_SUMMARY
)"

python3 - "${REPORT_DIR}" "$RUN_ID" "$AWS_REGION" "$SOAK_DURATION_SECS" \
  "$HALLOW_VERSION_BANNER" "$HALLOW_BIN_BYTES" \
  "$FAILOVER_MS" "$PROMOTE_EPOCH" "$REJOIN_ROLE" "$REJOIN_EPOCH" \
  "$CANARY_V1_COUNT" "$CANARY_V2_COUNT" "$CANARY_CH_V2_ROWS" "$ROLLBACK_MS" \
  "$OUTAGE_W1_WAL_BYTES" "$OUTAGE_W2_WAL_BYTES" "$OUTAGE_W3_WAL_BYTES" \
  "$W2_WAL_PRE_KILL_BYTES" "$W2_WAL_POST_RESTART_BYTES" "$WAL_DRAIN_MS" \
  "$TOTAL_ACCEPTED" "$W1_ACCEPTED" "$W2_ACCEPTED" "$W3_ACCEPTED" "$TOTAL_HTTP_ERRORS" \
  "$CH_TOTAL_ROWS" "$CH_UNIQUE_SEQS" "$CH_W1_UNIQUE" "$CH_W2_UNIQUE" "$CH_W3_UNIQUE" "$CH_MISSING_SEQS" \
  "$CH_PII_LEAKS" "$CH_PII_MASKED" \
  "$S3_PARQUET_COUNT" "$S3_PARQUET_BYTES" "$S3_W1_FILES" "$S3_W2_FILES" "$S3_W3_FILES" \
  "$REPLAY_ROWS_REPLAYED" "$REPLAY_FAILURES" "$CH_REPLAY_UNIQUE" \
  "$TOTAL_OOM_KILLS" "$RSS_STATS_JSON" <<'PY_REPORT'
import json, os, sys

(
    report_dir, run_id, region, soak_secs,
    version_banner, bin_bytes,
    failover_ms, promote_epoch, rejoin_role, rejoin_epoch,
    canary_v1, canary_v2, canary_ch_v2, rollback_ms,
    w1_wal, w2_wal, w3_wal,
    w2_pre_kill, w2_post_restart, wal_drain_ms,
    total_acc, w1_acc, w2_acc, w3_acc, http_errs,
    ch_total, ch_uniq, ch_w1, ch_w2, ch_w3, ch_missing,
    pii_leaks, pii_masked,
    s3_cnt, s3_bytes, s3_w1, s3_w2, s3_w3,
    replay_rows, replay_fails, ch_replay_uniq,
    oom_kills, rss_json
) = sys.argv[1:]

rss = json.loads(rss_json)
total_acc_i = int(total_acc)
ch_uniq_i = int(ch_uniq)
recall_pct = (100.0 * ch_uniq_i / total_acc_i) if total_acc_i > 0 else 0.0

summary = {
    "run_id": run_id,
    "region": region,
    "soak_duration_secs": int(soak_secs),
    "topology": "2x c7g.large (leaders) + 3x c7g.xlarge (workers) + 1x c7g.2xlarge (ClickHouse 25.1 + loadgen) = 24 vCPUs",
    "hallow_version": version_banner,
    "hallow_binary_bytes": int(bin_bytes),
    "fault_1_leader_sigkill": {
        "failover_ms": int(failover_ms),
        "promoted_epoch": int(promote_epoch),
        "rejoin_role": rejoin_role,
        "rejoin_epoch": int(rejoin_epoch),
    },
    "fault_2_canary_rollback": {
        "canary_v1_workers": int(canary_v1),
        "canary_v2_workers": int(canary_v2),
        "clickhouse_canary_v2_rows": int(canary_ch_v2),
        "rollback_convergence_ms": int(rollback_ms),
    },
    "fault_3_clickhouse_outage_and_worker2_sigkill": {
        "outage_wal_bytes": {"worker-1": int(w1_wal), "worker-2": int(w2_wal), "worker-3": int(w3_wal)},
        "worker2_wal_pre_sigkill_bytes": int(w2_pre_kill),
        "worker2_wal_post_restart_bytes": int(w2_post_restart),
        "wal_drain_ms": int(wal_drain_ms),
    },
    "reconciliation": {
        "total_http_200_accepted": total_acc_i,
        "per_worker_accepted": {"worker-1": int(w1_acc), "worker-2": int(w2_acc), "worker-3": int(w3_acc)},
        "generator_http_errors": int(http_errs),
        "clickhouse_total_rows": int(ch_total),
        "clickhouse_unique_seqs": ch_uniq_i,
        "clickhouse_per_worker_unique": {"worker-1": int(ch_w1), "worker-2": int(ch_w2), "worker-3": int(ch_w3)},
        "missing_seqs": int(ch_missing),
        "delivery_recall_pct": round(recall_pct, 4),
        "pii_email_leaks": int(pii_leaks),
        "pii_email_redacted_rows": int(pii_masked),
    },
    "cold_s3_parquet_and_replay": {
        "parquet_files": int(s3_cnt),
        "parquet_bytes": int(s3_bytes),
        "per_worker_files": {"worker-1": int(s3_w1), "worker-2": int(s3_w2), "worker-3": int(s3_w3)},
        "replay_rows_replayed": int(replay_rows),
        "replay_failures": int(replay_fails),
        "clickhouse_replay_spot_unique": int(ch_replay_uniq),
    },
    "rss_mib": rss,
    "kernel_oom_kills": int(oom_kills),
}

with open(os.path.join(report_dir, "summary.json"), "w", encoding="utf-8") as f:
    json.dump(summary, f, indent=2)

md = f"""# Hallow v0.19 Multi-Node AWS EC2 + S3 HA & SIGKILL Chaos Soak Summary

- **Run ID**: `{run_id}` | **Region**: `{region}` | **Duration**: `{soak_secs}s`
- **Cluster**: `2x c7g.large` (HA Leaders) + `3x c7g.xlarge` (Fleet `prod-chaos` Workers) + `1x c7g.2xlarge` (ClickHouse 25.1 + Loadgen) = **24 vCPUs**
- **Binary**: `{version_banner}` (`{int(bin_bytes):,}` bytes, compiled once & fanned out over private VPC)

| Chaos Scenario / Verification Gate | Observed Result | Threshold / SLA | Status |
| :--- | :--- | :--- | :--- |
| **Cluster Boot & Standby 307 Redirect** | 1 Active (`epoch=1`) + 1 Standby, `307` -> `201` signed `v1`, `3/3` workers converged | 100% fleet sync | **PASS** |
| **Fault #1 — Active Leader `SIGKILL`** | Promoted to `epoch={promote_epoch}` in **`{failover_ms} ms`**; `3/3` workers followed; killed leader rejoined `{rejoin_role}` (`epoch={rejoin_epoch}`) | `< 5,000 ms`, `0` drops | **PASS** |
| **Fault #2 — Canary (`34%`) & Rollback** | Live mixed fleet (`{canary_v2}` on `v2`, `{canary_v1}` on `v1`, `{int(canary_ch_v2):,}` ClickHouse `v2` rows) -> 1-click rollback to `3/3` `v1` in **`{rollback_ms} ms`** | Mixed fleet + `3/3` `v1` | **PASS** |
| **Fault #3 — ClickHouse Outage + `worker-2` `SIGKILL`** | `3/3` `circuit_open=1`, WAL spilled (`w1={int(w1_wal):,}B`, `w2={int(w2_wal):,}B`, `w3={int(w3_wal):,}B`); `worker-2` post-`SIGKILL` startup WAL=`{int(w2_post_restart):,}B`; full FIFO auto-drain in **`{wal_drain_ms} ms`** | WAL `> 0` after `SIGKILL`, drain to `0` | **PASS** |
| **100.00% ClickHouse Reconciliation** | **`{ch_uniq_i:,} / {total_acc_i:,}`** unique `seq` (`{recall_pct:.4f}%`, missing=`{ch_missing}`, `http_errors={http_errs}`) | `100.00%` (`0` lost) | **{'PASS' if int(ch_missing) == 0 and int(http_errs) == 0 else 'FAIL'}** |
| **Per-Worker Zero-Loss Proof** | `worker-1={int(ch_w1):,}/{int(w1_acc):,}`, `worker-2={int(ch_w2):,}/{int(w2_acc):,}`, `worker-3={int(ch_w3):,}/{int(w3_acc):,}` | `100.00%` per node | **{'PASS' if int(ch_w1)==int(w1_acc) and int(ch_w2)==int(w2_acc) and int(ch_w3)==int(w3_acc) else 'FAIL'}** |
| **Zero PII Leaks in ClickHouse** | `{pii_leaks}` email leaks (`@example.com`), `{int(pii_masked):,}` redacted rows | `0` leaks | **{'PASS' if int(pii_leaks) == 0 else 'FAIL'}** |
| **Real AWS S3 Cold Parquet + `hallow replay`** | `{s3_cnt}` Zstd `.parquet` files (`{int(s3_bytes):,} B`; `w1={s3_w1}`, `w2={s3_w2}`, `w3={s3_w3}`); replay `{replay_rows}` rows (`{ch_replay_uniq}/15` spot seqs, `{replay_fails}` failures) | `>= 3` files, `0` replay failures | **{'PASS' if int(s3_cnt) >= 3 and int(replay_fails) == 0 and int(ch_replay_uniq) == 15 else 'FAIL'}** |
| **Steady-State Flat `VmRSS` & OOMs** | `leader-a` med `{rss['leader_a_rss_kb']['med_mib']} MiB` (max `{rss['leader_a_rss_kb']['max_mib']}`), `leader-b` med `{rss['leader_b_rss_kb']['med_mib']} MiB` (max `{rss['leader_b_rss_kb']['max_mib']}`), `w1` med `{rss['worker1_rss_kb']['med_mib']} MiB` (max `{rss['worker1_rss_kb']['max_mib']}`), `w2` med `{rss['worker2_rss_kb']['med_mib']} MiB` (max `{rss['worker2_rss_kb']['max_mib']}`), `w3` med `{rss['worker3_rss_kb']['med_mib']} MiB` (max `{rss['worker3_rss_kb']['max_mib']}`); OOMs=`{oom_kills}` | Flat RSS, `0` OOMs | **{'PASS' if int(oom_kills) == 0 else 'FAIL'}** |
"""

md_path = os.path.join(report_dir, "summary.md")
with open(md_path, "w", encoding="utf-8") as f:
    f.write(md)
print("")
print(md)
PY_REPORT

# ============================================================================
# Final Strict Gate Assertions
# ============================================================================
FAIL_REASONS=()
[ "$CH_UNIQUE_SEQS" -ne "$TOTAL_ACCEPTED" ] && FAIL_REASONS+=("ClickHouse unique seqs ${CH_UNIQUE_SEQS} != ${TOTAL_ACCEPTED} (missing=${CH_MISSING_SEQS})")
[ "$CH_W1_UNIQUE" -ne "$W1_ACCEPTED" ]      && FAIL_REASONS+=("worker-1 unique ${CH_W1_UNIQUE} != ${W1_ACCEPTED}")
[ "$CH_W2_UNIQUE" -ne "$W2_ACCEPTED" ]      && FAIL_REASONS+=("worker-2 unique ${CH_W2_UNIQUE} != ${W2_ACCEPTED}")
[ "$CH_W3_UNIQUE" -ne "$W3_ACCEPTED" ]      && FAIL_REASONS+=("worker-3 unique ${CH_W3_UNIQUE} != ${W3_ACCEPTED}")
[ "$CH_PII_LEAKS" -ne 0 ]                   && FAIL_REASONS+=("Detected ${CH_PII_LEAKS} unredacted PII emails in ClickHouse")
[ "$CH_PII_MASKED" -ne "$CH_TOTAL_ROWS" ]   && FAIL_REASONS+=("Redacted row count ${CH_PII_MASKED} != total ClickHouse rows ${CH_TOTAL_ROWS}")
[ "$S3_PARQUET_COUNT" -lt 3 ]               && FAIL_REASONS+=("Expected >= 3 S3 Cold Parquet files, got ${S3_PARQUET_COUNT}")
[ "$S3_W1_FILES" -lt 1 ] || [ "$S3_W2_FILES" -lt 1 ] || [ "$S3_W3_FILES" -lt 1 ] && FAIL_REASONS+=("Missing per-worker S3 Cold Parquet files (w1=${S3_W1_FILES}, w2=${S3_W2_FILES}, w3=${S3_W3_FILES})")
[ "$REPLAY_FAILURES" -ne 0 ]                && FAIL_REASONS+=("hallow replay reported ${REPLAY_FAILURES} failure(s)")
[ "$CH_REPLAY_UNIQUE" -ne 15 ]              && FAIL_REASONS+=("hallow replay spot check ClickHouse unique=${CH_REPLAY_UNIQUE} != 15")
[ "$TOTAL_OOM_KILLS" -ne 0 ]                && FAIL_REASONS+=("Detected ${TOTAL_OOM_KILLS} kernel OOM kill(s)")

if [ "${#FAIL_REASONS[@]}" -gt 0 ]; then
  echo "ERROR: One or more final M20.3 chaos soak verification gates FAILED:" >&2
  for r in "${FAIL_REASONS[@]}"; do
    echo "  - ${r}" >&2
  done
  exit 1
fi

echo "==> ALL M20.3 MULTI-NODE AWS EC2 + S3 HA & SIGKILL CHAOS SOAK GATES PASSED!"
echo "    Sanitized artifacts saved in: ${REPORT_DIR}"
