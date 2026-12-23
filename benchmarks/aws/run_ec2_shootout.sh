#!/usr/bin/env bash
# Reproducible AWS EC2 (2x c7g.2xlarge Graviton3, Amazon Linux 2023 ARM64)
# Head-to-Head Shootout: Hallow v0.1 vs Official Go otelcol-contrib v0.167.0
# with real Linux cgroup v2 MemoryMax caps and real AWS S3 dual-path Parquet archival.
#
# Usage:
#   AWS_REGION=us-east-1 ./benchmarks/aws/run_ec2_shootout.sh
#   (optionally set AWS_PROFILE=<your-profile> if not using default credentials)
#
# Strictly tears down ALL temporary AWS resources (EC2, SG, KeyPair, S3 bucket) on EXIT.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT_DIR"

AWS_PROFILE="${AWS_PROFILE:-}"
AWS_REGION="${AWS_REGION:-us-east-1}"
INSTANCE_TYPE="${INSTANCE_TYPE:-c7g.2xlarge}"
RUN_ID="$(date +%s)"
OUT_DIR="$ROOT_DIR/benchmarks/results/aws-c7g-${RUN_ID}"
mkdir -p "$OUT_DIR"

aws_cmd() {
  if [ -n "$AWS_PROFILE" ]; then
    aws --profile "$AWS_PROFILE" --region "$AWS_REGION" "$@"
  else
    aws --region "$AWS_REGION" "$@"
  fi
}

ACCOUNT_ID="$(aws_cmd sts get-caller-identity --query Account --output text)"
KEY_NAME="hallow-bench-${RUN_ID}"
KEY_FILE="/tmp/${KEY_NAME}.pem"
SG_NAME="hallow-bench-sg-${RUN_ID}"
BUCKET="${HALLOW_BENCH_BUCKET:-hallow-ec2-bench-${ACCOUNT_ID}-${RUN_ID}}"
SRC_TAR="/tmp/hallow-src-${RUN_ID}.tar.gz"

SUT_ID=""
LG_ID=""
SG_ID=""
CREATED_KEY=0
CREATED_BUCKET=0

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
  if [ "$CREATED_BUCKET" -eq 1 ]; then
    aws_cmd s3 rb "s3://${BUCKET}" --force >/dev/null 2>&1 || true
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
SUBNET_ID="$(aws_cmd ec2 describe-subnets --filters "Name=vpc-id,Values=${VPC_ID}" "Name=availability-zone,Values=${AWS_REGION}b" --query 'Subnets[0].SubnetId' --output text)"
if [ "$SUBNET_ID" = "None" ] || [ -z "$SUBNET_ID" ]; then
  SUBNET_ID="$(aws_cmd ec2 describe-subnets --filters "Name=vpc-id,Values=${VPC_ID}" --query 'Subnets[0].SubnetId' --output text)"
fi
AMI_ID="$(aws_cmd ssm get-parameter --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64 --query 'Parameter.Value' --output text)"

echo "    VPC=${VPC_ID} Subnet=${SUBNET_ID} AMI=${AMI_ID} Type=${INSTANCE_TYPE} AllowedSSH=${MY_IP}"

echo "==> [2/7] Creating ephemeral SSH key, locked-down Security Group, and private S3 bucket"
ssh-keygen -t ed25519 -N "" -f "$KEY_FILE" -q
chmod 600 "$KEY_FILE"
aws_cmd ec2 import-key-pair --key-name "$KEY_NAME" --public-key-material "fileb://${KEY_FILE}.pub" >/dev/null
CREATED_KEY=1

SG_ID="$(aws_cmd ec2 create-security-group --group-name "$SG_NAME" --description "Temp Hallow benchmark SG ${RUN_ID}" --vpc-id "$VPC_ID" --query 'GroupId' --output text)"
aws_cmd ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 22 --cidr "$MY_IP" >/dev/null
aws_cmd ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 0-65535 --source-group "$SG_ID" >/dev/null

aws_cmd s3api create-bucket --bucket "$BUCKET" >/dev/null
aws_cmd s3api put-public-access-block --bucket "$BUCKET" \
  --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true >/dev/null
CREATED_BUCKET=1

echo "==> [3/7] Launching 2x ${INSTANCE_TYPE} (hallow-sut + hallow-loadgen) in same subnet"
SUT_ID="$(aws_cmd ec2 run-instances \
  --image-id "$AMI_ID" --instance-type "$INSTANCE_TYPE" \
  --key-name "$KEY_NAME" --security-group-ids "$SG_ID" --subnet-id "$SUBNET_ID" \
  --associate-public-ip-address \
  --block-device-mappings '[{"DeviceName":"/dev/xvda","Ebs":{"VolumeSize":24,"VolumeType":"gp3","DeleteOnTermination":true}}]' \
  --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=hallow-sut-${RUN_ID}},{Key=Project,Value=Hallow},{Key=RunId,Value=${RUN_ID}}]" \
  --query 'Instances[0].InstanceId' --output text)"

LG_ID="$(aws_cmd ec2 run-instances \
  --image-id "$AMI_ID" --instance-type "$INSTANCE_TYPE" \
  --key-name "$KEY_NAME" --security-group-ids "$SG_ID" --subnet-id "$SUBNET_ID" \
  --associate-public-ip-address \
  --block-device-mappings '[{"DeviceName":"/dev/xvda","Ebs":{"VolumeSize":16,"VolumeType":"gp3","DeleteOnTermination":true}}]' \
  --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=hallow-loadgen-${RUN_ID}},{Key=Project,Value=Hallow},{Key=RunId,Value=${RUN_ID}}]" \
  --query 'Instances[0].InstanceId' --output text)"

echo "    SUT=${SUT_ID} | LOADGEN=${LG_ID} — waiting for running..."
aws_cmd ec2 wait instance-running --instance-ids "$SUT_ID" "$LG_ID"

SUT_PUB="$(aws_cmd ec2 describe-instances --instance-ids "$SUT_ID" --query 'Reservations[0].Instances[0].PublicIpAddress' --output text)"
SUT_PRIV="$(aws_cmd ec2 describe-instances --instance-ids "$SUT_ID" --query 'Reservations[0].Instances[0].PrivateIpAddress' --output text)"
LG_PUB="$(aws_cmd ec2 describe-instances --instance-ids "$LG_ID" --query 'Reservations[0].Instances[0].PublicIpAddress' --output text)"
LG_PRIV="$(aws_cmd ec2 describe-instances --instance-ids "$LG_ID" --query 'Reservations[0].Instances[0].PrivateIpAddress' --output text)"

echo "    SUT:     pub=${SUT_PUB} priv=${SUT_PRIV}"
echo "    LOADGEN: pub=${LG_PUB} priv=${LG_PRIV}"

SSH_OPTS="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -i $KEY_FILE"

wait_ssh() {
  local host="$1"
  for _ in $(seq 1 60); do
    if ssh $SSH_OPTS "ec2-user@${host}" "true" 2>/dev/null; then return 0; fi
    sleep 2
  done
  echo "ERROR: SSH timeout waiting for ${host}" >&2
  exit 1
}

echo "==> [4/7] Waiting for SSH and uploading Hallow source archive"
wait_ssh "$SUT_PUB"
wait_ssh "$LG_PUB"
git archive --format=tar.gz -o "$SRC_TAR" HEAD
scp $SSH_OPTS -q "$SRC_TAR" "ec2-user@${SUT_PUB}:/tmp/hallow-src.tar.gz"

echo "==> [5/7] Building Hallow (--release) + verifying Linux ARM64 otelcol-contrib v0.167.0 on SUT"
ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash -s <<'REMOTE_BUILD'
set -euo pipefail
sudo dnf install -y -q gcc gcc-c++ cmake make perl-FindBin perl-IPC-Cmd tar gzip nmap-ncat >/dev/null
if ! command -v cargo >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain 1.97.1 -q
fi
source "$HOME/.cargo/env"

mkdir -p "$HOME/hallow" "$HOME/otelcol" "$HOME/results"
tar -xzf /tmp/hallow-src.tar.gz -C "$HOME/hallow"

# Download & SHA-256 verify official Linux ARM64 otelcol-contrib v0.167.0 in parallel with cargo build
(
  cd "$HOME/otelcol"
  curl -fsSL -o otelcol.tar.gz "https://github.com/open-telemetry/opentelemetry-collector-releases/releases/download/v0.167.0/otelcol-contrib_0.167.0_linux_arm64.tar.gz"
  curl -fsSL -o otelcol.tar.gz.sha256 "https://github.com/open-telemetry/opentelemetry-collector-releases/releases/download/v0.167.0/otelcol-contrib_0.167.0_linux_arm64.tar.gz.sha256"
  echo "$(cat otelcol.tar.gz.sha256)  otelcol.tar.gz" | sha256sum -c -
  tar -xzf otelcol.tar.gz
) &
DL_PID=$!

cd "$HOME/hallow"
cargo build --release --quiet
wait "$DL_PID"

echo "BUILD_DONE"
echo "UNAME=$(uname -a)"
echo "CPU=$(lscpu | awk -F: '/Model name|CPU\(s\):/{gsub(/^ +/,"",$2); printf "%s ", $2}')"
echo "HALLOW_BYTES=$(stat -c%s "$HOME/hallow/target/release/hallow")"
echo "OTEL_BYTES=$(stat -c%s "$HOME/otelcol/otelcol-contrib")"
echo "OTEL_VER=$("$HOME/otelcol/otelcol-contrib" --version)"
REMOTE_BUILD

echo "==> [6/7] Copying native ARM64 hallow-benchgen binary to LOADGEN"
scp $SSH_OPTS -q "ec2-user@${SUT_PUB}:/home/ec2-user/hallow/target/release/hallow-benchgen" "/tmp/hallow-benchgen-linux-${RUN_ID}"
scp $SSH_OPTS -q "/tmp/hallow-benchgen-linux-${RUN_ID}" "ec2-user@${LG_PUB}:/home/ec2-user/hallow-benchgen"
rm -f "/tmp/hallow-benchgen-linux-${RUN_ID}"
ssh $SSH_OPTS "ec2-user@${LG_PUB}" "chmod +x /home/ec2-user/hallow-benchgen"

# Helper: start SUT inside a strict Linux cgroup v2 systemd scope (MemorySwapMax=0)
# and run hallow-benchgen from LOADGEN over real AWS VPC networking!
run_aws_case() {
  local sut="$1"        # hallow | otelcol | hallow-s3
  local label="$2"
  local proto="$3"      # http | grpc
  local traces="$4"
  local mem_max="$5"    # e.g. 2G | 512M | 256M
  local arena_or_go="$6" # Hallow arena (e.g. 64MiB, 256MiB) OR otelcol limit_mib (e.g. 2048, 512, 256)
  local extra="${7:-none}"      # num_traces for otelcol, or "none" for hallow
  local grpc_port=4317
  local http_port=4318
  local admin_port=9090
  local sink_port=4319

  local unit="hallow-bench-${label}"
  echo ""
  echo "========================================================================"
  echo "==> AWS EC2 CASE [${sut} / ${label}] proto=${proto} traces=${traces} (${traces}x4) cgroup MemoryMax=${mem_max}"
  echo "========================================================================"

  # Prepare SUT config & launch inside systemd-run cgroup v2 scope
  local aws_env_export=""
  if [ "$sut" = "hallow-s3" ]; then
    aws_env_export="$(aws_cmd configure export-credentials --format env)"
  fi

  ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash -s "$sut" "$label" "$proto" "$mem_max" "$arena_or_go" "$extra" "$LG_PRIV" "$BUCKET" "$RUN_ID" "$AWS_REGION" <<REMOTE_START
set -euo pipefail
SUT="\$1"; LABEL="\$2"; PROTO="\$3"; MEM_MAX="\$4"; ARG6="\$5"; EXTRA="\$6"; LG_PRIV="\$7"; BUCKET="\$8"; RUN_ID="\$9"; REGION="\${10}"
UNIT="bench-\${SUT}-\${LABEL}"
sudo systemctl stop "\${UNIT}.service" 2>/dev/null || true
sudo systemctl reset-failed "\${UNIT}.service" 2>/dev/null || true
rm -f "/tmp/\${UNIT}.log"

if [ "\$SUT" = "hallow" ] || [ "\$SUT" = "hallow-s3" ]; then
  COLD_BLOCK="[cold_tap]
enabled = false"
  if [ "\$SUT" = "hallow-s3" ]; then
    COLD_BLOCK="[cold_tap]
enabled = true
destination = \"s3://\${BUCKET}/ec2-run-\${RUN_ID}\"
node_id = \"c7g-sut-0\"
region = \"\${REGION}\"
zstd_level = 3
max_rows = 65536
max_bytes = \"32MiB\"
flush_interval = \"1s\"
queue_capacity = 1024
max_queue_bytes = \"64MiB\"
max_retries = 5"
  fi
  cat > "/tmp/\${UNIT}.toml" <<EOF
[ingress]
grpc_addr = "0.0.0.0:4317"
http_addr = "0.0.0.0:4318"
admin_addr = "0.0.0.0:9090"
max_request_bytes = "8MiB"
max_decompressed_bytes = "16MiB"
ingest_queue_capacity = 2048
max_ingest_queue_bytes = "16MiB"

[arena]
max_trace_mem = "\${ARG6}"
decision_wait = "1s"
late_span_window = "2s"

[sampling]
keep_errors = true
keep_http_5xx = true
latency_threshold = "2s"
probabilistic_rate = 0.05

[red_metrics]
enabled = true
flush_interval = "1s"
max_series = 10000

[hot_export]
endpoint = "http://\${LG_PRIV}:4319"
protocol = "\${PROTO}"
batch_max_spans = 1024
flush_interval = "200ms"
timeout = "5s"
queue_capacity = 2048
max_retries = 5

\${COLD_BLOCK}
EOF
  ENV_FILE="/tmp/\${UNIT}.env"
  : > "\$ENV_FILE"
  chmod 600 "\$ENV_FILE"
  if [ "\$SUT" = "hallow-s3" ]; then
    cat > "\$ENV_FILE" <<'ENVEOF'
${aws_env_export}
ENVEOF
    sed -i 's/^export //' "\$ENV_FILE"
  fi
  sudo systemd-run --unit="\$UNIT" \
    -p "MemoryMax=\${MEM_MAX}" -p "MemorySwapMax=0" \
    -p "EnvironmentFile=-\${ENV_FILE}" \
    -p "StandardOutput=file:/tmp/\${UNIT}.log" -p "StandardError=file:/tmp/\${UNIT}.log" \
    /home/ec2-user/hallow/target/release/hallow run -c "/tmp/\${UNIT}.toml"
  for _ in \$(seq 1 100); do
    if grep -q "listening" "/tmp/\${UNIT}.log" 2>/dev/null; then break; fi
    sleep 0.05
  done
else
  SPIKE=\$((ARG6 / 4))
  if [ "\$PROTO" = "grpc" ]; then
    EXP_NAME="otlp"
    EXP_BLK="  otlp:
    endpoint: \${LG_PRIV}:4319
    compression: none
    tls:
      insecure: true"
  else
    EXP_NAME="otlphttp"
    EXP_BLK="  otlphttp:
    endpoint: http://\${LG_PRIV}:4319
    compression: none
    tls:
      insecure: true"
  fi
  cat > "/tmp/\${UNIT}.yaml" <<EOF
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
      http:
        endpoint: 0.0.0.0:4318
processors:
  memory_limiter:
    check_interval: 100ms
    limit_mib: \${ARG6}
    spike_limit_mib: \${SPIKE}
  tail_sampling:
    decision_wait: 1s
    num_traces: \${EXTRA}
    expected_new_traces_per_sec: 100000
    policies:
      - name: keep-errors
        type: status_code
        status_code: { status_codes: [ERROR] }
      - name: keep-http-5xx
        type: numeric_attribute
        numeric_attribute: { key: http.response.status_code, min_value: 500, max_value: 599 }
      - name: keep-slow-tail
        type: latency
        latency: { threshold_ms: 2000 }
      - name: probabilistic-healthy
        type: probabilistic
        probabilistic: { sampling_percentage: 5 }
  batch:
    send_batch_size: 1024
    timeout: 200ms
connectors:
  forward: {}
  spanmetrics:
    metrics_flush_interval: 1s
exporters:
\${EXP_BLK}
service:
  telemetry:
    logs: { level: warn }
    metrics: { level: none }
  pipelines:
    traces/ingress:
      receivers: [otlp]
      processors: [memory_limiter]
      exporters: [spanmetrics, forward]
    traces/tail:
      receivers: [forward]
      processors: [tail_sampling, batch]
      exporters: [\${EXP_NAME}]
    metrics/red:
      receivers: [spanmetrics]
      processors: [batch]
      exporters: [\${EXP_NAME}]
EOF
  sudo systemd-run --unit="\$UNIT" \
    -p "MemoryMax=\${MEM_MAX}" -p "MemorySwapMax=0" \
    -p "Environment=GOMEMLIMIT=\${ARG6}MiB" \
    -p "StandardOutput=file:/tmp/\${UNIT}.log" -p "StandardError=file:/tmp/\${UNIT}.log" \
    /home/ec2-user/otelcol/otelcol-contrib --config="/tmp/\${UNIT}.yaml"
  CHECK_PORT=4318
  [ "\$PROTO" = "grpc" ] && CHECK_PORT=4317
  for _ in \$(seq 1 200); do
    if nc -z 127.0.0.1 "\$CHECK_PORT" 2>/dev/null; then break; fi
    sleep 0.05
  done
fi
REMOTE_START

  # Blast traffic from LOADGEN -> SUT over real AWS VPC!
  local target_url="http://${SUT_PRIV}:4318"
  [ "$proto" = "grpc" ] && target_url="http://${SUT_PRIV}:4317"

  ssh $SSH_OPTS "ec2-user@${LG_PUB}" \
    "/home/ec2-user/hallow-benchgen --target '${target_url}' --protocol '${proto}' --sink-bind '0.0.0.0:4319' --traces '${traces}' --spans-per-trace 4 --spans-per-batch 512 --concurrency 8 --error-rate 0.02 --slow-rate 0.01 --seed 42 --padding-bytes 128 --drain-wait-ms 2500" \
    > "${OUT_DIR}/${sut}-${label}.json"

  # Read exact Linux cgroup v2 memory.peak, memory.events (oom_kill), and service result!
  ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash -s "$sut" "$label" <<'REMOTE_STOP' > "${OUT_DIR}/${sut}-${label}.cgroup.txt"
set -euo pipefail
SUT="$1"; LABEL="$2"
UNIT="bench-${SUT}-${LABEL}"
CG_REL="$(systemctl show -p ControlGroup --value "${UNIT}.service" 2>/dev/null || echo "/system.slice/${UNIT}.service")"
CG="/sys/fs/cgroup${CG_REL}"
if [ "$SUT" = "hallow" ] || [ "$SUT" = "hallow-s3" ]; then
  curl -fsS http://127.0.0.1:9090/metrics > "/tmp/${UNIT}.metrics.txt" 2>/dev/null || true
fi
MEM_PEAK="$(sudo cat "${CG}/memory.peak" 2>/dev/null || echo 0)"
MEM_CUR="$(sudo cat "${CG}/memory.current" 2>/dev/null || echo 0)"
OOM_KILLS="$(sudo awk '/^oom_kill /{print $2}' "${CG}/memory.events" 2>/dev/null || echo 0)"
OOM_EVENTS="$(sudo awk '/^oom /{print $2}' "${CG}/memory.events" 2>/dev/null || echo 0)"
RESULT="$(systemctl show -p Result --value "${UNIT}.service" 2>/dev/null || echo unknown)"
STATUS="$(systemctl show -p ExecMainStatus --value "${UNIT}.service" 2>/dev/null || echo -1)"
sudo systemctl stop "${UNIT}.service" 2>/dev/null || true
rm -f "/tmp/${UNIT}.env"
echo "unit=${UNIT}"
echo "memory_peak_bytes=${MEM_PEAK}"
echo "memory_peak_mib=$(awk -v b="${MEM_PEAK}" 'BEGIN{printf "%.1f", b/1048576}')"
echo "memory_current_bytes=${MEM_CUR}"
echo "oom_events=${OOM_EVENTS}"
echo "oom_kills=${OOM_KILLS}"
echo "service_result=${RESULT}"
echo "exec_status=${STATUS}"
if [ -f "/tmp/${UNIT}.metrics.txt" ]; then
  echo "---METRICS---"
  cat "/tmp/${UNIT}.metrics.txt"
fi
echo "---LOG_TAIL---"
tail -n 5 "/tmp/${UNIT}.log" 2>/dev/null || true
REMOTE_STOP

  cat "${OUT_DIR}/${sut}-${label}.cgroup.txt" | head -n 10
  cat "${OUT_DIR}/${sut}-${label}.json"
}

echo "==> [7/7] Executing AWS EC2 Shootout Matrices A, B, and C over 12.5 Gbps VPC"

# Matrix A: Steady-State HTTP (120k spans) + 500k-span HTTP & gRPC at generous 2G cgroup
run_aws_case hallow    "steady-http-64m"    http 30000  "2G"   "64MiB"  "none"
run_aws_case otelcol   "steady-http-2g"     http 30000  "2G"   "2048"   "200000"

run_aws_case hallow    "storm-http-256m"    http 125000 "2G"   "256MiB" "none"
run_aws_case otelcol   "storm-http-2g"      http 125000 "2G"   "2048"   "200000"

run_aws_case hallow    "storm-grpc-256m"    grpc 125000 "2G"   "256MiB" "none"
run_aws_case otelcol   "storm-grpc-2g"      grpc 125000 "2G"   "2048"   "200000"

# Matrix B: Strict Linux cgroup v2 MemoryMax OOM Proof (512M & 256M, MemorySwapMax=0)
run_aws_case hallow    "oom512-http"        http 125000 "512M" "256MiB" "none"
run_aws_case otelcol   "oom512-http"        http 125000 "512M" "448"    "100000"

run_aws_case hallow    "oom256-grpc"        grpc 125000 "256M" "128MiB" "none"
run_aws_case otelcol   "oom256-grpc"        grpc 125000 "256M" "224"    "50000"

# Matrix C: Full Dual-Path on AWS EC2 -> Real AWS S3 (us-east-1) Zstd Parquet
run_aws_case hallow-s3 "dual-s3-grpc"       grpc 125000 "1G"   "256MiB" "none"

echo ""
echo "==> Verifying real AWS S3 Parquet objects written by EC2 SUT:"
aws_cmd s3 ls "s3://${BUCKET}/ec2-run-${RUN_ID}/" --recursive --summarize | tee "${OUT_DIR}/s3-dual-summary.txt"

echo ""
echo "==> ALL AWS EC2 RESULTS SAVED TO: ${OUT_DIR}"
