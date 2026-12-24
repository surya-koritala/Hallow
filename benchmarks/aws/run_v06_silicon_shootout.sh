#!/usr/bin/env bash
# Reproducible AWS EC2 (2x c7g.2xlarge Graviton3, Amazon Linux 2023 ARM64, 12.5 Gbps VPC)
# 4-Way Silicon Shootout:
#   1. Hallow v0.6.0 (M7 shared-nothing core-pinned shards, SO_REUSEPORT, mimalloc v3, SIMD zlib-rs, reusable Zstd)
#   2. Hallow v0.5.0 (previous single-shard release tag baseline)
#   3. Official Go otelcol-contrib v0.167.0 (SHA-256 verified ARM64 binary)
#   4. Official Cribl Stream v4.21.2 (native Linux ARM64, multi-worker single-instance)
#
# Usage:
#   AWS_REGION=us-east-1 ./benchmarks/aws/run_v06_silicon_shootout.sh
#   (optionally set AWS_PROFILE=<your-profile> if not using default credentials)
#
# Strictly tears down ALL temporary AWS resources (EC2, SG, KeyPair) on EXIT.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT_DIR"

AWS_PROFILE="${AWS_PROFILE:-}"
AWS_REGION="${AWS_REGION:-us-east-1}"
INSTANCE_TYPE="${INSTANCE_TYPE:-c7g.2xlarge}"
RUN_ID="$(date +%s)"
OUT_DIR="$ROOT_DIR/benchmarks/results/aws-v06-${RUN_ID}"
mkdir -p "$OUT_DIR"

aws_cmd() {
  if [ -n "$AWS_PROFILE" ]; then
    aws --profile "$AWS_PROFILE" --region "$AWS_REGION" "$@"
  else
    aws --region "$AWS_REGION" "$@"
  fi
}

KEY_NAME="hallow-v06-${RUN_ID}"
KEY_FILE="/tmp/${KEY_NAME}.pem"
SG_NAME="hallow-v06-sg-${RUN_ID}"
SRC_V06_TAR="/tmp/hallow-v06-${RUN_ID}.tar.gz"
SRC_V05_TAR="/tmp/hallow-v05-${RUN_ID}.tar.gz"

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
  rm -f "$KEY_FILE" "${KEY_FILE}.pub" "$SRC_V06_TAR" "$SRC_V05_TAR"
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

echo "==> [2/7] Creating ephemeral SSH key & locked-down Security Group"
ssh-keygen -t ed25519 -N "" -f "$KEY_FILE" -q
chmod 600 "$KEY_FILE"
aws_cmd ec2 import-key-pair --key-name "$KEY_NAME" --public-key-material "fileb://${KEY_FILE}.pub" >/dev/null
CREATED_KEY=1

SG_ID="$(aws_cmd ec2 create-security-group --group-name "$SG_NAME" --description "Temp Hallow v0.6 benchmark SG ${RUN_ID}" --vpc-id "$VPC_ID" --query 'GroupId' --output text)"
aws_cmd ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 22 --cidr "$MY_IP" >/dev/null
aws_cmd ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 0-65535 --source-group "$SG_ID" >/dev/null

echo "==> [3/7] Launching 2x ${INSTANCE_TYPE} (hallow-sut + hallow-loadgen) in same subnet"
SUT_ID="$(aws_cmd ec2 run-instances \
  --image-id "$AMI_ID" --instance-type "$INSTANCE_TYPE" \
  --key-name "$KEY_NAME" --security-group-ids "$SG_ID" --subnet-id "$SUBNET_ID" \
  --associate-public-ip-address \
  --block-device-mappings '[{"DeviceName":"/dev/xvda","Ebs":{"VolumeSize":32,"VolumeType":"gp3","DeleteOnTermination":true}}]' \
  --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=hallow-v06-sut-${RUN_ID}},{Key=Project,Value=Hallow},{Key=RunId,Value=${RUN_ID}}]" \
  --query 'Instances[0].InstanceId' --output text)"

LG_ID="$(aws_cmd ec2 run-instances \
  --image-id "$AMI_ID" --instance-type "$INSTANCE_TYPE" \
  --key-name "$KEY_NAME" --security-group-ids "$SG_ID" --subnet-id "$SUBNET_ID" \
  --associate-public-ip-address \
  --block-device-mappings '[{"DeviceName":"/dev/xvda","Ebs":{"VolumeSize":16,"VolumeType":"gp3","DeleteOnTermination":true}}]' \
  --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=hallow-v06-lg-${RUN_ID}},{Key=Project,Value=Hallow},{Key=RunId,Value=${RUN_ID}}]" \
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

echo "==> [4/7] Waiting for SSH and uploading Hallow HEAD (v0.6.0) + v0.5.0 source archives"
wait_ssh "$SUT_PUB"
wait_ssh "$LG_PUB"
git archive --format=tar.gz -o "$SRC_V06_TAR" HEAD
git archive --format=tar.gz -o "$SRC_V05_TAR" v0.5.0
scp $SSH_OPTS -q "$SRC_V06_TAR" "ec2-user@${SUT_PUB}:/tmp/hallow-v06.tar.gz"
scp $SSH_OPTS -q "$SRC_V05_TAR" "ec2-user@${SUT_PUB}:/tmp/hallow-v05.tar.gz"

echo "==> [5/7] Building Hallow v0.6.0 & v0.5.0 + downloading ARM64 otelcol-contrib v0.167.0 & Cribl Stream"
ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash -s <<'REMOTE_BUILD' | tee "${OUT_DIR}/env-meta.txt"
set -euo pipefail
sudo dnf install -y -q gcc gcc-c++ cmake make perl-FindBin perl-IPC-Cmd tar gzip nmap-ncat python3 >/dev/null
if ! command -v cargo >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain 1.97.1 -q
fi
source "$HOME/.cargo/env"

mkdir -p "$HOME/hallow-v06" "$HOME/hallow-v05" "$HOME/otelcol" "$HOME/cribl-pkg"
tar -xzf /tmp/hallow-v06.tar.gz -C "$HOME/hallow-v06"
tar -xzf /tmp/hallow-v05.tar.gz -C "$HOME/hallow-v05"

# Download & SHA-256 verify official Linux ARM64 otelcol-contrib v0.167.0
(
  cd "$HOME/otelcol"
  curl -fsSL -o otelcol.tar.gz "https://github.com/open-telemetry/opentelemetry-collector-releases/releases/download/v0.167.0/otelcol-contrib_0.167.0_linux_arm64.tar.gz"
  curl -fsSL -o otelcol.tar.gz.sha256 "https://github.com/open-telemetry/opentelemetry-collector-releases/releases/download/v0.167.0/otelcol-contrib_0.167.0_linux_arm64.tar.gz.sha256"
  echo "$(cat otelcol.tar.gz.sha256)  otelcol.tar.gz" | sha256sum -c -
  tar -xzf otelcol.tar.gz
) &
OTEL_PID=$!

# Download official native Linux ARM64 Cribl Stream
(
  cd "$HOME/cribl-pkg"
  CRIBL_URL="$(curl -fsSL https://cdn.cribl.io/dl/latest-arm64 | tr -d '[:space:]')"
  echo "CRIBL_URL=${CRIBL_URL}" > cribl.meta
  curl -fsSL -o cribl.tgz "$CRIBL_URL"
  tar -xzf cribl.tgz -C "$HOME"
) &
CRIBL_PID=$!

# Build v0.6.0 (HEAD) + v0.5.0 release binaries cleanly
cd "$HOME/hallow-v06"
cargo build --release --quiet
cd "$HOME/hallow-v05"
cargo build --release --bin hallow --quiet

wait "$OTEL_PID"
wait "$CRIBL_PID"

echo "BUILD_DONE"
echo "UNAME=$(uname -a)"
echo "CPU=$(lscpu | awk -F: '/Model name|CPU\(s\):/{gsub(/^ +/,"",$2); printf "%s ", $2}')"
echo "HALLOW_V06_BYTES=$(stat -c%s "$HOME/hallow-v06/target/release/hallow")"
echo "HALLOW_V05_BYTES=$(stat -c%s "$HOME/hallow-v05/target/release/hallow")"
echo "OTEL_BYTES=$(stat -c%s "$HOME/otelcol/otelcol-contrib")"
echo "OTEL_VER=$("$HOME/otelcol/otelcol-contrib" --version)"
cat "$HOME/cribl-pkg/cribl.meta"
echo "CRIBL_TARBALL_BYTES=$(stat -c%s "$HOME/cribl-pkg/cribl.tgz")"
echo "CRIBL_UNPACKED_BYTES=$(du -sb "$HOME/cribl" | awk '{print $1}')"
echo "CRIBL_VER=$("$HOME/cribl/bin/cribl" version 2>&1 | head -n 3 | tr '\n' ' ')"
REMOTE_BUILD

echo "==> [6/7] Copying native ARM64 hallow-benchgen to LOADGEN & configuring Cribl Stream OTLP pipeline"
scp $SSH_OPTS -q "ec2-user@${SUT_PUB}:/home/ec2-user/hallow-v06/target/release/hallow-benchgen" "/tmp/hallow-benchgen-v06-${RUN_ID}"
scp $SSH_OPTS -q "/tmp/hallow-benchgen-v06-${RUN_ID}" "ec2-user@${LG_PUB}:/home/ec2-user/hallow-benchgen"
rm -f "/tmp/hallow-benchgen-v06-${RUN_ID}"
ssh $SSH_OPTS "ec2-user@${LG_PUB}" "chmod +x /home/ec2-user/hallow-benchgen"

# Configure Cribl Stream directly via $CRIBL_HOME/local/cribl/{inputs,outputs,routes}.yml
# and validate OTLP HTTP (:4318) & gRPC (:4317) listeners + workers before benchmarking!
ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash -s "$LG_PRIV" <<'CRIBL_SETUP' | tee "${OUT_DIR}/cribl-setup.log"
set -euo pipefail
LG_PRIV="$1"
export CRIBL_HOME="$HOME/cribl"

# Inspect Cribl's built-in defaults for workers & routes so our local overrides match 100%
echo "=== CRIBL DEFAULT WORKERS ==="
grep -A 6 "workers:" "$CRIBL_HOME/default/cribl/cribl.yml" 2>/dev/null || true
echo "=== CRIBL DEFAULT ROUTES ==="
head -n 30 "$CRIBL_HOME/default/cribl/routes.yml" 2>/dev/null || true

mkdir -p "$CRIBL_HOME/local/cribl"

cat > "$CRIBL_HOME/local/cribl/inputs.yml" <<EOF
inputs:
  otlp_in_http:
    type: open_telemetry
    disabled: false
    host: 0.0.0.0
    port: 4318
    protocol: http
    otlpVersion: "1.3.1"
    extractSpans: true
    extractMetrics: true
    extractLogs: true
    sendToRoutes: true
    tls:
      disabled: true
  otlp_in_grpc:
    type: open_telemetry
    disabled: false
    host: 0.0.0.0
    port: 4317
    protocol: grpc
    otlpVersion: "1.3.1"
    extractSpans: true
    extractMetrics: true
    extractLogs: true
    sendToRoutes: true
    tls:
      disabled: true
EOF

cat > "$CRIBL_HOME/local/cribl/outputs.yml" <<EOF
outputs:
  otlp_sink_http:
    type: open_telemetry
    disabled: false
    endpoint: "${LG_PRIV}:4319"
    protocol: grpc
    otlpVersion: "1.3.1"
    compress: none
    concurrency: 16
    maxPayloadSizeKB: 4096
    timeoutSec: 10
    onBackpressure: block
    tls:
      disabled: true
EOF

mkdir -p "$CRIBL_HOME/local/cribl/pipelines"
cat > "$CRIBL_HOME/local/cribl/pipelines/route.yml" <<EOF
id: default
groups: {}
routes:
  - id: otlp_bench_route
    name: OTLP Shootout Route
    disabled: false
    final: true
    filter: "true"
    pipeline: passthru
    output: otlp_sink_http
    enableOutputExpression: false
EOF

# Quick startup + port verification smoke test, then clean stop so systemd-run owns cgroup v2
"$CRIBL_HOME/bin/cribl" start
for _ in $(seq 1 60); do
  if nc -z 127.0.0.1 4318 2>/dev/null && nc -z 127.0.0.1 4317 2>/dev/null; then
    echo "CRIBL_PORTS_READY=4317,4318"
    break
  fi
  sleep 0.5
done
ss -tlnp 2>/dev/null | grep -E "4317|4318|9000" || true
ps -ef | grep -i cribl | grep -v grep | wc -l | awk '{print "CRIBL_PROCS="$1}'
"$CRIBL_HOME/bin/cribl" stop
sleep 2
CRIBL_SETUP

# Verify Cribl actually accepts & forwards OTLP spans end-to-end on HTTP :4318 before timed matrix!
echo "==> Verifying Cribl Stream OTLP end-to-end delivery (100-span probe)..."
ssh $SSH_OPTS "ec2-user@${SUT_PUB}" "sudo systemd-run --unit=bench-cribl-probe -p Type=forking -p User=ec2-user -p LimitNOFILE=65536 -p MemoryMax=4G -p MemorySwapMax=0 -p Environment=CRIBL_HOME=/home/ec2-user/cribl /home/ec2-user/cribl/bin/cribl start && for i in \$(seq 1 80); do nc -z 127.0.0.1 4318 2>/dev/null && sleep 1 && break; sleep 0.25; done"
ssh $SSH_OPTS "ec2-user@${LG_PUB}" "/home/ec2-user/hallow-benchgen --mode traces --target http://${SUT_PRIV}:4318 --protocol http --sink-bind 0.0.0.0:4319 --traces 25 --spans-per-trace 4 --spans-per-batch 25 --concurrency 2 --drain-wait-ms 2500" | tee "${OUT_DIR}/cribl-probe.json" || true
ssh $SSH_OPTS "ec2-user@${SUT_PUB}" "sudo systemctl stop bench-cribl-probe.service 2>/dev/null || true; tail -n 15 /home/ec2-user/cribl/log/cribl.log 2>/dev/null || true" | tee -a "${OUT_DIR}/cribl-setup.log"

run_case() {
  local sut="$1"          # hallow-v06 | hallow-v05 | otelcol | cribl
  local label="$2"
  local mode="$3"         # traces | tri-signal
  local proto="$4"        # http | grpc
  local comp="$5"         # none | gzip | zstd
  local traces="$6"
  local mem_max="$7"      # e.g. 4G | 512M
  local arg_mem="$8"      # Hallow arena (e.g. 512MiB) OR otelcol limit_mib (e.g. 3072, 448) OR cribl workers (-2)
  local extra="${9:-none}"

  echo ""
  echo "========================================================================"
  echo "==> CASE [${sut} / ${label}] mode=${mode} proto=${proto} comp=${comp} traces=${traces} mem=${mem_max}"
  echo "========================================================================"

  ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash -s "$sut" "$label" "$proto" "$mem_max" "$arg_mem" "$extra" "$LG_PRIV" <<'REMOTE_START'
set -euo pipefail
SUT="$1"; LABEL="$2"; PROTO="$3"; MEM_MAX="$4"; ARG_MEM="$5"; EXTRA="$6"; LG_PRIV="$7"
UNIT="bench-${SUT}-${LABEL}"
sudo systemctl stop "${UNIT}.service" 2>/dev/null || true
sudo systemctl reset-failed "${UNIT}.service" 2>/dev/null || true
rm -f "/tmp/${UNIT}.log"

if [ "$SUT" = "hallow-v06" ] || [ "$SUT" = "hallow-v05" ]; then
  BIN="$HOME/${SUT}/target/release/hallow"
  SHARD_LINES=""
  if [ "$SUT" = "hallow-v06" ]; then
    SHARD_LINES="engine_shards = 0
reuse_port = true
pin_shard_cores = true"
  fi
  cat > "/tmp/${UNIT}.toml" <<EOF
[ingress]
grpc_addr = "0.0.0.0:4317"
http_addr = "0.0.0.0:4318"
admin_addr = "0.0.0.0:9090"
max_request_bytes = "16MiB"
max_decompressed_bytes = "64MiB"
ingest_queue_capacity = 4096
max_ingest_queue_bytes = "64MiB"
${SHARD_LINES}

[arena]
max_trace_mem = "${ARG_MEM}"
decision_wait = "500ms"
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
endpoint = "http://${LG_PRIV}:4319"
protocol = "${PROTO}"
batch_max_spans = 2048
flush_interval = "100ms"
timeout = "5s"
queue_capacity = 4096
max_retries = 5

[logs]
enabled = true
fold_window = "500ms"

[cold_tap]
enabled = false
EOF
  sudo systemd-run --unit="$UNIT" \
    -p "MemoryMax=${MEM_MAX}" -p "MemorySwapMax=0" \
    -p "StandardOutput=file:/tmp/${UNIT}.log" -p "StandardError=file:/tmp/${UNIT}.log" \
    "$BIN" run -c "/tmp/${UNIT}.toml"
  for _ in $(seq 1 100); do
    if grep -q "listening" "/tmp/${UNIT}.log" 2>/dev/null; then break; fi
    sleep 0.05
  done
elif [ "$SUT" = "otelcol" ]; then
  SPIKE=$((ARG_MEM / 4))
  if [ "$PROTO" = "grpc" ]; then
    EXP_NAME="otlp"
    EXP_BLK="  otlp:
    endpoint: ${LG_PRIV}:4319
    compression: none
    tls:
      insecure: true"
  else
    EXP_NAME="otlphttp"
    EXP_BLK="  otlphttp:
    endpoint: http://${LG_PRIV}:4319
    compression: none
    tls:
      insecure: true"
  fi
  cat > "/tmp/${UNIT}.yaml" <<EOF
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
    limit_mib: ${ARG_MEM}
    spike_limit_mib: ${SPIKE}
  tail_sampling:
    decision_wait: 500ms
    num_traces: ${EXTRA}
    expected_new_traces_per_sec: 250000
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
    send_batch_size: 2048
    timeout: 100ms
connectors:
  forward: {}
  spanmetrics:
    metrics_flush_interval: 1s
exporters:
${EXP_BLK}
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
      exporters: [${EXP_NAME}]
    metrics/red:
      receivers: [spanmetrics]
      processors: [batch]
      exporters: [${EXP_NAME}]
EOF
  sudo systemd-run --unit="$UNIT" \
    -p "MemoryMax=${MEM_MAX}" -p "MemorySwapMax=0" \
    -p "Environment=GOMEMLIMIT=${ARG_MEM}MiB" \
    -p "StandardOutput=file:/tmp/${UNIT}.log" -p "StandardError=file:/tmp/${UNIT}.log" \
    "$HOME/otelcol/otelcol-contrib" --config="/tmp/${UNIT}.yaml"
  CHECK_PORT=4318
  [ "$PROTO" = "grpc" ] && CHECK_PORT=4317
  for _ in $(seq 1 200); do
    if nc -z 127.0.0.1 "$CHECK_PORT" 2>/dev/null; then break; fi
    sleep 0.05
  done
elif [ "$SUT" = "cribl" ]; then
  # Official Cribl systemd Type=forking inside cgroup v2 so memory.peak captures
  # the ENTIRE leader + all Node.js V8 worker processes accurately!
  sudo systemd-run --unit="$UNIT" \
    -p "Type=forking" \
    -p "User=ec2-user" \
    -p "LimitNOFILE=65536" \
    -p "MemoryMax=${MEM_MAX}" -p "MemorySwapMax=0" \
    -p "Environment=CRIBL_HOME=/home/ec2-user/cribl" \
    -p "StandardOutput=file:/tmp/${UNIT}.log" -p "StandardError=file:/tmp/${UNIT}.log" \
    /home/ec2-user/cribl/bin/cribl start || true
  CHECK_PORT=4318
  [ "$PROTO" = "grpc" ] && CHECK_PORT=4317
  for _ in $(seq 1 240); do
    if nc -z 127.0.0.1 "$CHECK_PORT" 2>/dev/null; then
      sleep 2
      break
    fi
    sleep 0.25
  done
fi
REMOTE_START

  local target_url="http://${SUT_PRIV}:4318"
  [ "$proto" = "grpc" ] && target_url="http://${SUT_PRIV}:4317"

  local bench_args="--mode ${mode} --target ${target_url} --protocol ${proto} --compression ${comp} --sink-bind 0.0.0.0:4319 --traces ${traces} --spans-per-trace 4 --spans-per-batch 512 --concurrency 16 --error-rate 0.02 --slow-rate 0.01 --seed 42 --padding-bytes 128 --drain-wait-ms 1500"
  if [ "$mode" = "tri-signal" ]; then
    bench_args="${bench_args} --unique-tags 100000 --healthy-datapoints 5000 --log-records 2000000 --log-templates 5 --logs-per-batch 500"
  fi

  ssh $SSH_OPTS "ec2-user@${LG_PUB}" "/home/ec2-user/hallow-benchgen ${bench_args}" \
    > "${OUT_DIR}/${sut}-${label}.json" || echo '{"error":"benchgen_failed"}' > "${OUT_DIR}/${sut}-${label}.json"

  ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash -s "$sut" "$label" <<'REMOTE_STOP' > "${OUT_DIR}/${sut}-${label}.cgroup.txt"
set -euo pipefail
SUT="$1"; LABEL="$2"
UNIT="bench-${SUT}-${LABEL}"
CG_REL="$(systemctl show -p ControlGroup --value "${UNIT}.service" 2>/dev/null || echo "/system.slice/${UNIT}.service")"
CG="/sys/fs/cgroup${CG_REL}"
if [ "$SUT" = "hallow-v06" ] || [ "$SUT" = "hallow-v05" ]; then
  curl -fsS http://127.0.0.1:9090/metrics > "/tmp/${UNIT}.metrics.txt" 2>/dev/null || true
fi
MEM_PEAK="$(sudo cat "${CG}/memory.peak" 2>/dev/null || echo 0)"
OOM_KILLS="$(sudo awk '/^oom_kill /{print $2}' "${CG}/memory.events" 2>/dev/null || echo 0)"
OOM_EVENTS="$(sudo awk '/^oom /{print $2}' "${CG}/memory.events" 2>/dev/null || echo 0)"
RESULT="$(systemctl show -p Result --value "${UNIT}.service" 2>/dev/null || echo unknown)"
STATUS="$(systemctl show -p ExecMainStatus --value "${UNIT}.service" 2>/dev/null || echo -1)"
PIDS_COUNT="$(sudo wc -l < "${CG}/cgroup.procs" 2>/dev/null || echo 0)"
sudo systemctl stop "${UNIT}.service" 2>/dev/null || true
echo "unit=${UNIT}"
echo "memory_peak_bytes=${MEM_PEAK}"
echo "memory_peak_mib=$(awk -v b="${MEM_PEAK}" 'BEGIN{printf "%.1f", b/1048576}')"
echo "oom_events=${OOM_EVENTS}"
echo "oom_kills=${OOM_KILLS}"
echo "service_result=${RESULT}"
echo "exec_status=${STATUS}"
echo "cgroup_procs=${PIDS_COUNT}"
if [ -f "/tmp/${UNIT}.metrics.txt" ]; then
  echo "---METRICS---"
  grep -E "hallow_(engine_shards|spans_ingested|spans_emitted|requests_rejected|logs_folded|logs_ingested)" "/tmp/${UNIT}.metrics.txt" || true
fi
echo "---LOG_TAIL---"
tail -n 6 "/tmp/${UNIT}.log" 2>/dev/null || true
REMOTE_STOP

  cat "${OUT_DIR}/${sut}-${label}.cgroup.txt" | head -n 12
  cat "${OUT_DIR}/${sut}-${label}.json"
}

echo "==> [7/7] Executing 4-Way AWS EC2 Silicon Shootout over 12.5 Gbps VPC"

# Matrix 1: Raw Uncompressed OTLP HTTP 1M-Span Burst (250k traces x 4 spans, MemoryMax=4G + 14G for Cribl)
run_case hallow-v06 "m1-http-none-1m"  traces http none 250000 "4G"   "512MiB" "none"
run_case hallow-v05 "m1-http-none-1m"  traces http none 250000 "4G"   "512MiB" "none"
run_case otelcol    "m1-http-none-1m"  traces http none 250000 "4G"   "3072"   "300000"
run_case cribl      "m1-http-none-1m"  traces http none 250000 "4G"   "-2"     "none"
run_case cribl      "m1-http-none-14g" traces http none 250000 "14G"  "-2"     "none"

# Matrix 2: Production Compressed OTLP HTTP 1M-Span Burst (gzip + zstd, MemoryMax=4G + 14G for Cribl)
run_case hallow-v06 "m2-http-gzip-1m"  traces http gzip 250000 "4G"   "512MiB" "none"
run_case hallow-v05 "m2-http-gzip-1m"  traces http gzip 250000 "4G"   "512MiB" "none"
run_case otelcol    "m2-http-gzip-1m"  traces http gzip 250000 "4G"   "3072"   "300000"
run_case cribl      "m2-http-gzip-1m"  traces http gzip 250000 "4G"   "-2"     "none"
run_case cribl      "m2-http-gzip-14g" traces http gzip 250000 "14G"  "-2"     "none"

run_case hallow-v06 "m2-http-zstd-1m"  traces http zstd 250000 "4G"   "512MiB" "none"
run_case hallow-v05 "m2-http-zstd-1m"  traces http zstd 250000 "4G"   "512MiB" "none"

# Matrix 3: OTLP HTTP/2 gRPC 1M-Span Burst (MemoryMax=4G + 14G for Cribl)
run_case hallow-v06 "m3-grpc-none-1m"  traces grpc none 250000 "4G"   "512MiB" "none"
run_case hallow-v05 "m3-grpc-none-1m"  traces grpc none 250000 "4G"   "512MiB" "none"
run_case otelcol    "m3-grpc-none-1m"  traces grpc none 250000 "4G"   "3072"   "300000"
run_case cribl      "m3-grpc-none-1m"  traces grpc none 250000 "4G"   "-2"     "none"
run_case cribl      "m3-grpc-none-14g" traces grpc none 250000 "14G"  "-2"     "none"

# Matrix 4: Strict 512 MiB Linux cgroup v2 Storm (500k spans, MemoryMax=512M, MemorySwapMax=0)
run_case hallow-v06 "m4-oom512-http"   traces http none 125000 "512M" "256MiB" "none"
run_case otelcol    "m4-oom512-http"   traces http none 125000 "512M" "448"    "100000"
run_case cribl      "m4-oom512-http"   traces http none 125000 "512M" "-2"     "none"

# Matrix 5: Full Tri-Signal 3.1M-Event Combined Burst (1M traces + 105k metrics bomb + 2M logs)
run_case hallow-v06 "m5-trisig-none"   tri-signal http none 250000 "4G" "512MiB" "none"
run_case hallow-v06 "m5-trisig-gzip"   tri-signal http gzip 250000 "4G" "512MiB" "none"
run_case hallow-v05 "m5-trisig-none"   tri-signal http none 250000 "4G" "512MiB" "none"

echo ""
echo "==> ALL AWS EC2 v0.6.0 SILICON SHOOTOUT RESULTS SAVED TO: ${OUT_DIR}"
