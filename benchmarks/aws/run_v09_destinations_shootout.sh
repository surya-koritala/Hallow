#!/usr/bin/env bash
# Reproducible AWS EC2 (2x c7g.2xlarge Graviton3, Amazon Linux 2023 ARM64, 12.5 Gbps VPC)
# v0.9.0 Multi-Destination Fan-Out, Chaos Outage Isolation, and Cold-to-Hot Parquet Replay Shootout:
#   Workload A: 3-Way Simultaneous Fan-Out (500,000 Syslog TCP logs + PII Masking -> 3 live HTTP
#               destinations: Splunk HEC + Datadog Logs + ClickHouse = 1,500,000 delivered events!)
#               Comparing Hallow v0.9.0 (14G & 512M cgroup) vs Vector v0.64.0 (14G) vs Cribl Stream (14G).
#   Workload B: Live Mid-Stream Dead-Destination Isolation & Disk DLQ Proof (Hallow 512M cgroup):
#               1 of 3 destinations returns HTTP 503 while 500k logs stream -> prove 2 healthy siblings
#               deliver 1,000,000/1,000,000 events with 0 slowdown while failed dest captures 100% to DLQ!
#   Workload C: Cold-to-Hot Zstd Parquet Replay Throughput (`hallow replay` CLI):
#               Archive 500k logs to Zstd Parquet on NVMe, then stream & filter live into ClickHouse HTTP.
#
# Usage:
#   AWS_REGION=us-east-2 ./benchmarks/aws/run_v09_destinations_shootout.sh
#
# Strictly tears down ALL temporary AWS resources (EC2, SG, KeyPair) on EXIT.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT_DIR"

AWS_PROFILE="${AWS_PROFILE:-}"
AWS_REGION="${AWS_REGION:-us-east-2}"
INSTANCE_TYPE="${INSTANCE_TYPE:-c7g.2xlarge}"
VECTOR_VER="0.64.0"
RUN_ID="$(date +%s)"
OUT_DIR="$ROOT_DIR/benchmarks/results/aws-v09-${RUN_ID}"
mkdir -p "$OUT_DIR"

aws_cmd() {
  if [ -n "$AWS_PROFILE" ]; then
    aws --profile "$AWS_PROFILE" --region "$AWS_REGION" "$@"
  else
    aws --region "$AWS_REGION" "$@"
  fi
}

KEY_NAME="hallow-v09-${RUN_ID}"
KEY_FILE="/tmp/${KEY_NAME}.pem"
SG_NAME="hallow-v09-sg-${RUN_ID}"
SRC_TAR="/tmp/hallow-v09-${RUN_ID}.tar.gz"

SUT_ID=""
LG_ID=""
SG_ID=""
CREATED_KEY=0

cleanup() {
  echo ""
  echo "==> [CLEANUP] Tearing down ALL temporary AWS resources for RunId=${RUN_ID}..."
  local ids=()
  [ -n "$SUT_ID" ] && ids+=("$SUT_ID")
  [ -n "$LG_ID" ] && ids+=("$LG_ID")
  if [ "${#ids[@]}" -gt 0 ]; then
    aws_cmd ec2 terminate-instances --instance-ids "${ids[@]}" >/dev/null 2>&1 || true
    echo "    Waiting for EC2 instances (${ids[*]}) to terminate..."
    aws_cmd ec2 wait instance-terminated --instance-ids "${ids[@]}" >/dev/null 2>&1 || true
  fi
  if [ -n "$SG_ID" ]; then
    aws_cmd ec2 delete-security-group --group-id "$SG_ID" >/dev/null 2>&1 || true
  fi
  if [ "$CREATED_KEY" -eq 1 ]; then
    aws_cmd ec2 delete-key-pair --key-name "$KEY_NAME" >/dev/null 2>&1 || true
  fi
  rm -f "$KEY_FILE" "${KEY_FILE}.pub" "$SRC_TAR"
  echo "==> [CLEANUP] Complete. Verifying 0 lingering RunId=${RUN_ID} instances..."
  aws_cmd ec2 describe-instances \
    --filters "Name=tag:RunId,Values=${RUN_ID}" "Name=instance-state-name,Values=pending,running,stopping,stopped" \
    --query 'Reservations[*].Instances[*].InstanceId' --output text || true
}
trap cleanup EXIT

echo "==> [1/7] Resolving VPC, subnet, AL2023 ARM64 AMI, and caller IP"
MY_IP="$(curl -fsS https://checkip.amazonaws.com)/32"
VPC_ID="$(aws_cmd ec2 describe-vpcs --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text)"
SUBNET_ID="$(aws_cmd ec2 describe-subnets --filters "Name=vpc-id,Values=${VPC_ID}" --query 'Subnets[0].SubnetId' --output text)"
AMI_ID="$(aws_cmd ssm get-parameter --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64 --query 'Parameter.Value' --output text)"
echo "    Region=${AWS_REGION} VPC=${VPC_ID} Subnet=${SUBNET_ID} AMI=${AMI_ID} Type=${INSTANCE_TYPE}"

echo "==> [2/7] Creating ephemeral SSH key & locked-down Security Group"
ssh-keygen -t ed25519 -N "" -f "$KEY_FILE" -q
chmod 600 "$KEY_FILE"
aws_cmd ec2 import-key-pair --key-name "$KEY_NAME" --public-key-material "fileb://${KEY_FILE}.pub" >/dev/null
CREATED_KEY=1

SG_ID="$(aws_cmd ec2 create-security-group --group-name "$SG_NAME" --description "Temp Hallow v0.9 destination shootout SG ${RUN_ID}" --vpc-id "$VPC_ID" --query 'GroupId' --output text)"
aws_cmd ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 22 --cidr "$MY_IP" >/dev/null
aws_cmd ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 0-65535 --source-group "$SG_ID" >/dev/null
aws_cmd ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol udp --port 0-65535 --source-group "$SG_ID" >/dev/null

echo "==> [3/7] Launching 2x ${INSTANCE_TYPE} (hallow-sut + hallow-loadgen)"
SUT_ID="$(aws_cmd ec2 run-instances \
  --image-id "$AMI_ID" --instance-type "$INSTANCE_TYPE" \
  --key-name "$KEY_NAME" --security-group-ids "$SG_ID" --subnet-id "$SUBNET_ID" \
  --associate-public-ip-address \
  --block-device-mappings '[{"DeviceName":"/dev/xvda","Ebs":{"VolumeSize":32,"VolumeType":"gp3","DeleteOnTermination":true}}]' \
  --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=hallow-v09-sut-${RUN_ID}},{Key=Project,Value=Hallow},{Key=RunId,Value=${RUN_ID}}]" \
  --query 'Instances[0].InstanceId' --output text)"

LG_ID="$(aws_cmd ec2 run-instances \
  --image-id "$AMI_ID" --instance-type "$INSTANCE_TYPE" \
  --key-name "$KEY_NAME" --security-group-ids "$SG_ID" --subnet-id "$SUBNET_ID" \
  --associate-public-ip-address \
  --block-device-mappings '[{"DeviceName":"/dev/xvda","Ebs":{"VolumeSize":16,"VolumeType":"gp3","DeleteOnTermination":true}}]' \
  --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=hallow-v09-lg-${RUN_ID}},{Key=Project,Value=Hallow},{Key=RunId,Value=${RUN_ID}}]" \
  --query 'Instances[0].InstanceId' --output text)"

echo "    SUT=${SUT_ID} | LOADGEN=${LG_ID} — waiting for running..."
aws_cmd ec2 wait instance-running --instance-ids "$SUT_ID" "$LG_ID"

SUT_PUB="$(aws_cmd ec2 describe-instances --instance-ids "$SUT_ID" --query 'Reservations[0].Instances[0].PublicIpAddress' --output text)"
SUT_PRIV="$(aws_cmd ec2 describe-instances --instance-ids "$SUT_ID" --query 'Reservations[0].Instances[0].PrivateIpAddress' --output text)"
LG_PUB="$(aws_cmd ec2 describe-instances --instance-ids "$LG_ID" --query 'Reservations[0].Instances[0].PublicIpAddress' --output text)"
LG_PRIV="$(aws_cmd ec2 describe-instances --instance-ids "$LG_ID" --query 'Reservations[0].Instances[0].PrivateIpAddress' --output text)"

SSH_OPTS="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -i $KEY_FILE"

wait_ssh() {
  local host="$1"
  for _ in $(seq 1 60); do
    if ssh -n $SSH_OPTS "ec2-user@${host}" "true" 2>/dev/null; then return 0; fi
    sleep 2
  done
  echo "ERROR: SSH timeout waiting for ${host}" >&2
  exit 1
}

echo "==> [4/7] Waiting for SSH & uploading Hallow v0.9.0 archive"
wait_ssh "$SUT_PUB"
wait_ssh "$LG_PUB"
git archive --format=tar.gz -o "$SRC_TAR" HEAD
scp $SSH_OPTS -q "$SRC_TAR" "ec2-user@${SUT_PUB}:/tmp/hallow-v09.tar.gz"

echo "==> [5/7] Building Hallow v0.9.0 + downloading ARM64 Vector v${VECTOR_VER} & Cribl Stream"
ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash -s "$VECTOR_VER" <<'REMOTE_BUILD' | tee "${OUT_DIR}/env-meta.txt"
set -euo pipefail
VECTOR_VER="$1"
sudo dnf install -y -q gcc gcc-c++ cmake make perl-FindBin perl-IPC-Cmd tar gzip python3 >/dev/null
if ! command -v cargo >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain 1.97.1 -q
fi
source "$HOME/.cargo/env"

mkdir -p "$HOME/hallow-v09" "$HOME/vector-pkg" "$HOME/cribl-pkg"
tar -xzf /tmp/hallow-v09.tar.gz -C "$HOME/hallow-v09"

(
  cd "$HOME/vector-pkg"
  V_URL="https://github.com/vectordotdev/vector/releases/download/v${VECTOR_VER}/vector-${VECTOR_VER}-aarch64-unknown-linux-gnu.tar.gz"
  curl -fsSL -o vector.tar.gz "$V_URL"
  tar -xzf vector.tar.gz
  BIN_PATH="$(find . -type f -name vector | head -n 1)"
  cp "$BIN_PATH" "$HOME/vector-pkg/vector-bin"
  chmod +x "$HOME/vector-pkg/vector-bin"
) &
VEC_PID=$!

(
  cd "$HOME/cribl-pkg"
  CRIBL_URL="$(curl -fsSL https://cdn.cribl.io/dl/latest-arm64 | tr -d '[:space:]')"
  echo "CRIBL_URL=${CRIBL_URL}" > cribl.meta
  curl -fsSL -o cribl.tgz "$CRIBL_URL"
  tar -xzf cribl.tgz -C "$HOME"
) &
CRIBL_PID=$!

cd "$HOME/hallow-v09"
cargo build --release --quiet

wait "$VEC_PID"
wait "$CRIBL_PID"

echo "BUILD_DONE"
echo "UNAME=$(uname -a)"
echo "CPU=$(lscpu | awk -F: '/Model name|CPU\(s\):/{gsub(/^ +/,"",$2); printf "%s ", $2}')"
echo "HALLOW_V09_BYTES=$(stat -c%s "$HOME/hallow-v09/target/release/hallow")"
echo "VECTOR_BYTES=$(stat -c%s "$HOME/vector-pkg/vector-bin")"
echo "VECTOR_VER=$("$HOME/vector-pkg/vector-bin" --version)"
cat "$HOME/cribl-pkg/cribl.meta"
echo "CRIBL_VER=$("$HOME/cribl/bin/cribl" version 2>&1 | head -n 3 | tr '\n' ' ')"
REMOTE_BUILD

echo "==> [6/7] Copying hallow-benchgen to LOADGEN & writing 3-way fan-out + chaos + replay configs"
scp $SSH_OPTS -q "ec2-user@${SUT_PUB}:/home/ec2-user/hallow-v09/target/release/hallow-benchgen" "/tmp/hallow-benchgen-v09-${RUN_ID}"
scp $SSH_OPTS -q "/tmp/hallow-benchgen-v09-${RUN_ID}" "ec2-user@${LG_PUB}:/home/ec2-user/hallow-benchgen"
rm -f "/tmp/hallow-benchgen-v09-${RUN_ID}"
ssh -n $SSH_OPTS "ec2-user@${LG_PUB}" "chmod +x /home/ec2-user/hallow-benchgen"

ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash -s "$LG_PRIV" <<'CONFIG_ALL' | tee "${OUT_DIR}/setup.log"
set -euo pipefail
LG_PRIV="$1"
export CRIBL_HOME="$HOME/cribl"

# ---- 1a. Hallow v0.9.0 3-Way Fan-Out Config (Splunk HEC + Datadog Logs + ClickHouse) ----
cat > "$HOME/hallow-fanout.toml" <<EOF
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

[destinations]
enabled = true

[[destinations.destinations]]
name = "dest_splunk"
kind = "splunk_hec"
endpoint = "http://${LG_PRIV}:4319/services/collector/event"
concurrency = 16
queue_capacity = 2048
max_queue_bytes = 33554432
max_retries = 1

[[destinations.destinations]]
name = "dest_datadog"
kind = "datadog_logs"
endpoint = "http://${LG_PRIV}:4319/api/v2/logs"
concurrency = 16
queue_capacity = 2048
max_queue_bytes = 33554432
max_retries = 1

[[destinations.destinations]]
name = "dest_clickhouse"
kind = "clickhouse"
endpoint = "http://${LG_PRIV}:4319"
database = "default"
table = "hallow_logs"
concurrency = 16
queue_capacity = 2048
max_queue_bytes = 33554432
max_retries = 1

[[destinations.routes]]
name = "fanout_3way"
match_signal = "logs"
match_service = "*"
targets = ["dest_splunk", "dest_datadog", "dest_clickhouse"]
pool_mode = "fanout"
final_route = true
EOF

# ---- 1b. Hallow v0.9.0 Dead-Destination Chaos + DLQ Config (1 of 3 returns HTTP 503!) ----
cat > "$HOME/hallow-chaos.toml" <<EOF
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

[destinations]
enabled = true

[[destinations.destinations]]
name = "dest_splunk"
kind = "splunk_hec"
endpoint = "http://${LG_PRIV}:4319/services/collector/event"
concurrency = 16
queue_capacity = 2048
max_queue_bytes = 33554432
max_retries = 0

[[destinations.destinations]]
name = "dest_datadog"
kind = "datadog_logs"
endpoint = "http://${LG_PRIV}:4319/api/v2/logs"
concurrency = 16
queue_capacity = 2048
max_queue_bytes = 33554432
max_retries = 0

[[destinations.destinations]]
name = "dest_dead_ch"
kind = "clickhouse"
endpoint = "http://${LG_PRIV}:4319/fail"
concurrency = 16
queue_capacity = 2048
max_queue_bytes = 33554432
max_retries = 0
dlq_uri = "file:///tmp/hallow-aws-dlq"

[[destinations.routes]]
name = "fanout_chaos"
match_signal = "logs"
match_service = "*"
targets = ["dest_splunk", "dest_datadog", "dest_dead_ch"]
pool_mode = "fanout"
final_route = true
EOF

# ---- 1c. Hallow v0.9.0 Cold Parquet Lake Writer Config (for Workload C replay benchmark) ----
cat > "$HOME/hallow-lake.toml" <<EOF
[ingress]
grpc_addr = "0.0.0.0:4317"
http_addr = "0.0.0.0:4318"
admin_addr = "0.0.0.0:9090"
engine_shards = 8
reuse_port = true

[hot_export]
enabled = false

[logs]
enabled = false

[cold_tap]
enabled = true
destination = "file:///tmp/hallow-aws-lake"
zstd_level = 3
max_rows = 50000
max_queue_bytes = "256MiB"
queue_capacity = 8192
flush_interval = "500ms"

[sources.syslog]
enabled = true
udp_addr = ""
tcp_addr = "0.0.0.0:6514"
batch_max_records = 512
flush_interval_ms = 25
EOF

# ---- 2. Vector v0.64.0 3-Way Fan-Out Config (identical Syslog TCP + PII Mask -> 3 HTTP sinks) ----
cat > "$HOME/vector-fanout.toml" <<EOF
[sources.syslog_in]
type = "syslog"
address = "0.0.0.0:6514"
mode = "tcp"

[transforms.mask_logs]
type = "remap"
inputs = ["syslog_in"]
source = '''
if exists(.message) {
  msg = string!(.message)
  msg = replace(msg, r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}', "[REDACTED:EMAIL]")
  msg = replace(msg, r'\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b', "[REDACTED:CC]")
  .message = msg
}
'''

[sinks.dest_splunk]
type = "http"
inputs = ["mask_logs"]
uri = "http://${LG_PRIV}:4319/services/collector/event"
encoding.codec = "json"
batch.max_bytes = 2097152
batch.timeout_secs = 0.2
request.concurrency = 16

[sinks.dest_datadog]
type = "http"
inputs = ["mask_logs"]
uri = "http://${LG_PRIV}:4319/api/v2/logs"
encoding.codec = "json"
batch.max_bytes = 2097152
batch.timeout_secs = 0.2
request.concurrency = 16

[sinks.dest_clickhouse]
type = "http"
inputs = ["mask_logs"]
uri = "http://${LG_PRIV}:4319/"
encoding.codec = "json"
batch.max_bytes = 2097152
batch.timeout_secs = 0.2
request.concurrency = 16
EOF

"$HOME/vector-pkg/vector-bin" validate --no-environment "$HOME/vector-fanout.toml"

# ---- 3. Cribl Stream 3-Way Fan-Out Config (Syslog TCP + PII Mask -> 3 Webhook/HTTP outputs) ----
mkdir -p "$CRIBL_HOME/local/cribl/pipelines/pii_mask"
cat > "$CRIBL_HOME/local/cribl/inputs.yml" <<EOF
inputs:
  syslog_tcp:
    type: syslog
    disabled: false
    host: 0.0.0.0
    tcpPort: 6514
    sendToRoutes: true
    tls:
      disabled: true
EOF

cat > "$CRIBL_HOME/local/cribl/outputs.yml" <<EOF
outputs:
  dest_splunk:
    type: webhook
    disabled: false
    url: "http://${LG_PRIV}:4319/services/collector/event"
    method: POST
    format: ndjson
    compress: false
    concurrency: 16
    maxPayloadSizeKB: 4096
    timeoutSec: 15
    onBackpressure: block
  dest_datadog:
    type: webhook
    disabled: false
    url: "http://${LG_PRIV}:4319/api/v2/logs"
    method: POST
    format: ndjson
    compress: false
    concurrency: 16
    maxPayloadSizeKB: 4096
    timeoutSec: 15
    onBackpressure: block
  dest_clickhouse:
    type: webhook
    disabled: false
    url: "http://${LG_PRIV}:4319/"
    method: POST
    format: ndjson
    compress: false
    concurrency: 16
    maxPayloadSizeKB: 4096
    timeoutSec: 15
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
EOF

cat > "$CRIBL_HOME/local/cribl/pipelines/route.yml" <<'EOF'
id: default
groups: {}
routes:
  - id: fanout_1
    name: Fanout Splunk
    disabled: false
    final: false
    filter: "true"
    pipeline: pii_mask
    output: dest_splunk
    enableOutputExpression: false
  - id: fanout_2
    name: Fanout Datadog
    disabled: false
    final: false
    filter: "true"
    pipeline: pii_mask
    output: dest_datadog
    enableOutputExpression: false
  - id: fanout_3
    name: Fanout ClickHouse
    disabled: false
    final: true
    filter: "true"
    pipeline: pii_mask
    output: dest_clickhouse
    enableOutputExpression: false
EOF

echo "CONFIG_ALL_OK"
CONFIG_ALL

run_case() {
  local sut="$1"        # hallow-fanout | hallow-chaos | vector | cribl
  local label="$2"
  local mem_max="$3"
  local unit="$4"
  local bench_args="$5"
  local ready_port="$6"

  echo ""
  echo ">>> CASE: ${label} (sut=${sut}, MemoryMax=${mem_max})"

  ssh $SSH_OPTS "ec2-user@${SUT_PUB}" "bash -s '$sut' '$unit' '$mem_max' '$ready_port'" <<'REMOTE_START' | tee "${OUT_DIR}/${label}.ready.log" || { echo "WARN: ${label} failed to start on port ${ready_port}"; return 0; }
set -euo pipefail
SUT="$1"; UNIT="$2"; MEM_MAX="$3"; PORT="$4"
sudo systemctl stop "${UNIT}.service" >/dev/null 2>&1 || true
sudo systemctl reset-failed "${UNIT}.service" >/dev/null 2>&1 || true
sudo pkill -9 -x hallow >/dev/null 2>&1 || true
sudo pkill -9 -x vector-bin >/dev/null 2>&1 || true
sudo pkill -9 -f "/home/ec2-user/cribl/bin/" >/dev/null 2>&1 || true
rm -rf /tmp/hallow-aws-dlq
sleep 1

if [ "$SUT" = "hallow-fanout" ]; then
  sudo systemd-run --unit="${UNIT}" --quiet \
    -p "MemoryMax=${MEM_MAX}" -p MemorySwapMax=0 -p TasksMax=4096 -p LimitNOFILE=65536 \
    -p WorkingDirectory=/home/ec2-user \
    /home/ec2-user/hallow-v09/target/release/hallow run -c /home/ec2-user/hallow-fanout.toml
elif [ "$SUT" = "hallow-chaos" ]; then
  sudo systemd-run --unit="${UNIT}" --quiet \
    -p "MemoryMax=${MEM_MAX}" -p MemorySwapMax=0 -p TasksMax=4096 -p LimitNOFILE=65536 \
    -p WorkingDirectory=/home/ec2-user \
    /home/ec2-user/hallow-v09/target/release/hallow run -c /home/ec2-user/hallow-chaos.toml
elif [ "$SUT" = "vector" ]; then
  sudo systemd-run --unit="${UNIT}" --quiet \
    -p "MemoryMax=${MEM_MAX}" -p MemorySwapMax=0 -p TasksMax=4096 -p LimitNOFILE=65536 \
    -p WorkingDirectory=/home/ec2-user \
    /home/ec2-user/vector-pkg/vector-bin --config /home/ec2-user/vector-fanout.toml
elif [ "$SUT" = "cribl" ]; then
  sudo systemd-run --unit="${UNIT}" --quiet \
    -p Type=forking -p User=ec2-user -p LimitNOFILE=65536 \
    -p "MemoryMax=${MEM_MAX}" -p MemorySwapMax=0 \
    -p "Environment=CRIBL_HOME=/home/ec2-user/cribl" \
    /home/ec2-user/cribl/bin/cribl start
fi

for i in $(seq 1 160); do
  if ss -ltn | grep -q ":${PORT} "; then
    [ "$SUT" = "cribl" ] && sleep 2
    echo "READY_AFTER=${i}"
    exit 0
  fi
  sleep 0.25
done
echo "NOT_READY_ON_PORT_${PORT}"
ss -ltn || true
journalctl -u "${UNIT}" --no-pager -n 40 || true
exit 1
REMOTE_START

  ssh -n $SSH_OPTS "ec2-user@${LG_PUB}" \
    "/home/ec2-user/hallow-benchgen ${bench_args}" \
    | tee "${OUT_DIR}/${label}.json" || echo "WARN: ${label} benchgen failed"

  ssh $SSH_OPTS "ec2-user@${SUT_PUB}" "bash -s '$unit' '$sut'" <<'REMOTE_STOP' | tee "${OUT_DIR}/${label}.cgroup.txt"
UNIT="$1"; SUT="$2"
if [ "$SUT" = "hallow-fanout" ] || [ "$SUT" = "hallow-chaos" ]; then
  curl -sf http://127.0.0.1:9090/metrics | grep -E "^hallow_dest_|^hallow_pii_" || true
fi
if [ "$SUT" = "hallow-chaos" ]; then
  echo "DLQ_FILES=$(find /tmp/hallow-aws-dlq -type f 2>/dev/null | wc -l)"
fi
CG=$(systemctl show -p ControlGroup --value "${UNIT}" 2>/dev/null || true)
echo "UNIT=${UNIT}"
echo "RESULT=$(systemctl show -p Result --value "${UNIT}" 2>/dev/null || true)"
echo "CPU_NS=$(systemctl show -p CPUUsageNSec --value "${UNIT}" 2>/dev/null || true)"
if [ -n "$CG" ] && [ -d "/sys/fs/cgroup$CG" ]; then
  echo "MEM_PEAK_BYTES=$(cat "/sys/fs/cgroup$CG/memory.peak" 2>/dev/null || echo 0)"
  grep -E '^(oom|oom_kill) ' "/sys/fs/cgroup$CG/memory.events" 2>/dev/null || true
fi
sudo systemctl stop "${UNIT}" >/dev/null 2>&1 || true
sudo pkill -9 -f "/home/ec2-user/cribl/bin/" >/dev/null 2>&1 || true
REMOTE_STOP
}

echo "==> [7/7] Executing Workload A (3-Way Fan-Out), Workload B (Dead-Dest Chaos + DLQ), and Workload C (Parquet Replay)"

# --- Workload A: 3-Way Simultaneous Fan-Out (500k in -> 1.5M out across Splunk + Datadog + ClickHouse) ---
run_case "hallow-fanout" "hallow_fanout_500k_14g" "14G" "hallow-v09-fo14" \
  "--mode syslog-tcp --target ${SUT_PRIV}:6514 --log-records 500000 --concurrency 16 --sink-bind 0.0.0.0:4319 --drain-wait-ms 2500" 6514

run_case "hallow-fanout" "hallow_fanout_500k_512m" "512M" "hallow-v09-fo512" \
  "--mode syslog-tcp --target ${SUT_PRIV}:6514 --log-records 500000 --concurrency 16 --sink-bind 0.0.0.0:4319 --drain-wait-ms 2500" 6514

run_case "vector" "vector_fanout_500k_14g" "14G" "vector-v09-fo" \
  "--mode syslog-tcp --target ${SUT_PRIV}:6514 --log-records 500000 --concurrency 16 --sink-bind 0.0.0.0:4319 --drain-wait-ms 3500" 6514

run_case "cribl" "cribl_fanout_500k_14g" "14G" "cribl-v09-fo" \
  "--mode syslog-tcp --target ${SUT_PRIV}:6514 --log-records 500000 --concurrency 16 --sink-bind 0.0.0.0:4319 --drain-wait-ms 5000" 6514

# --- Workload B: Dead-Destination Chaos + DLQ Isolation (1 of 3 destinations HTTP 503, 512M cgroup!) ---
run_case "hallow-chaos" "hallow_chaos_500k_512m" "512M" "hallow-v09-ch512" \
  "--mode syslog-tcp --target ${SUT_PRIV}:6514 --log-records 500000 --concurrency 16 --sink-bind 0.0.0.0:4319 --drain-wait-ms 2500" 6514

# --- Workload C: Cold-to-Hot Zstd Parquet Replay Throughput (500k logs -> NVMe Parquet -> Live ClickHouse HTTP) ---
echo ""
echo ">>> WORKLOAD C: Cold Zstd Parquet Archival (500k logs) + Live 'hallow replay' CLI Throughput"
ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash <<'START_LAKE'
set -euo pipefail
sudo pkill -9 -x hallow >/dev/null 2>&1 || true
rm -rf /tmp/hallow-aws-lake
/home/ec2-user/hallow-v09/target/release/hallow run -c /home/ec2-user/hallow-lake.toml >/tmp/hallow-lake.log 2>&1 &
echo $! > /tmp/hallow-lake.pid
for i in $(seq 1 40); do
  if ss -ltn | grep -q ":6514 "; then exit 0; fi
  sleep 0.25
done
exit 1
START_LAKE

ssh -n $SSH_OPTS "ec2-user@${LG_PUB}" \
  "/home/ec2-user/hallow-benchgen --mode syslog-tcp --target ${SUT_PRIV}:6514 --log-records 500000 --concurrency 16" \
  | tee "${OUT_DIR}/workload_c_ingest.json"

ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash <<'STOP_LAKE' | tee "${OUT_DIR}/workload_c_parquet.txt"
set -euo pipefail
sleep 2
curl -sf http://127.0.0.1:9090/metrics | grep "^hallow_cold_tap_" || true
if [ -f /tmp/hallow-lake.pid ]; then
  kill -TERM "$(cat /tmp/hallow-lake.pid)" 2>/dev/null || true
  sleep 1
fi
echo "PARQUET_FILES=$(find /tmp/hallow-aws-lake -name '*.parquet' | wc -l)"
echo "PARQUET_BYTES=$(du -sb /tmp/hallow-aws-lake | awk '{print $1}')"
STOP_LAKE

# Start a fast ground-truth HTTP sink on LOADGEN :4319 for 20s and run `hallow replay` from SUT -> LOADGEN!
ssh -n $SSH_OPTS "ec2-user@${LG_PUB}" \
  "nohup /home/ec2-user/hallow-benchgen --mode syslog-tcp --target 127.0.0.1:1 --log-records 1 --concurrency 1 --sink-bind 0.0.0.0:4319 --drain-wait-ms 25000 >/tmp/lg-replay-sink.json 2>&1 &"
sleep 1

ssh $SSH_OPTS "ec2-user@${SUT_PUB}" \
  "/home/ec2-user/hallow-v09/target/release/hallow replay --source file:///tmp/hallow-aws-lake --signal logs --service checkout --target-kind clickhouse --target-endpoint http://${LG_PRIV}:4319 --batch-size 2048" \
  | tee "${OUT_DIR}/workload_c_replay.json"

echo ""
echo "==> ALL v0.9.0 AWS SHOOTOUT CASES COMPLETE! Artifacts saved in ${OUT_DIR}"
