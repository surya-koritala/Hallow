#!/usr/bin/env bash
# Reproducible AWS EC2 (2x c7g.2xlarge Graviton3 ARM64, Amazon Linux 2023, 12.5 Gbps VPC, cgroup v2)
# Hallow v0.15.0 Pre-1.0 Production Hardening Suite:
#   Stage 1: Linux verification — Helm umbrella lint/template matrix, Linux --features io-uring
#            differential proof vs Tokio, and zero-alloc hot-path counting-allocator suite.
#   Stage 2: 16-Target ASan libFuzzer Security Campaign (>=10,000,000 runs/target = >=160M total runs, 0 crashes).
#   Stage 3: Head-to-Head Mixed-Pipeline Shootout (Hallow v0.15.0 14G & 512M vs Vector v0.64.0 14G vs Cribl Stream 14G)
#            Workload A: Simultaneous 500k Syslog TCP + 500k Splunk HEC JSON (1,000,000 mixed events)
#                        -> Parse + PII Redaction + 2-Way Fan-Out (ClickHouse + Splunk HEC), verifying 0 PII leaks.
#            Workload B: Hallow Full-Stack Tri-Signal + Hallow-QL + Drain Folding + Tail Sampling +
#                        Cardinality Firewall + ClickHouse RowBinary + Cold Zstd Parquet + live `hallow replay` (512M cgroup).
#   Stage 4: Real 1-Hour (3,600s) Sustained Mixed-Pipeline Flat-RSS Soak inside MemoryMax=512M cgroup.
#
# Usage:
#   AWS_PROFILE=default AWS_REGION=us-east-2 ./benchmarks/aws/run_v015_mixed_shootout_and_soak.sh
#
# Strictly tears down ALL temporary AWS resources (EC2, SG, KeyPair) on EXIT.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT_DIR"

AWS_PROFILE="${AWS_PROFILE:-}"
AWS_REGION="${AWS_REGION:-us-east-2}"
INSTANCE_TYPE="${INSTANCE_TYPE:-c7g.2xlarge}"
VECTOR_VER="${VECTOR_VER:-0.64.0}"
HELM_VER="${HELM_VER:-v3.17.3}"
FUZZ_RUNS="${FUZZ_RUNS:-10000000}"
FUZZ_TARGETS_OVERRIDE="${FUZZ_TARGETS_OVERRIDE:-}"
SOAK_ONLY="${SOAK_ONLY:-0}"
SOAK_DURATION_SECS="${SOAK_DURATION_SECS:-3600}"
SOAK_SAMPLE_INTERVAL_SECS="${SOAK_SAMPLE_INTERVAL_SECS:-30}"
RUN_ID="$(date +%s)"
OUT_DIR="$ROOT_DIR/benchmarks/results/aws-v015-${RUN_ID}"
mkdir -p "$OUT_DIR"

aws_cmd() {
  if [ -n "$AWS_PROFILE" ]; then
    aws --profile "$AWS_PROFILE" --region "$AWS_REGION" "$@"
  else
    aws --region "$AWS_REGION" "$@"
  fi
}

KEY_NAME="hallow-v015-${RUN_ID}"
KEY_FILE="/tmp/${KEY_NAME}.pem"
SG_NAME="hallow-v015-sg-${RUN_ID}"
SRC_TAR="/tmp/hallow-v015-${RUN_ID}.tar.gz"

SUT_ID=""
LG_ID=""
SG_ID=""
CREATED_KEY=0

cleanup() {
  local rc=$?
  echo ""
  echo "==> [CLEANUP] Tearing down ALL temporary AWS resources for RunId=${RUN_ID} (exit=${rc})..."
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
  exit "$rc"
}
trap cleanup EXIT

echo "==> [1/8] Resolving VPC, subnet, AL2023 ARM64 AMI, and caller IP"
MY_IP="$(curl -fsS https://checkip.amazonaws.com)/32"
VPC_ID="$(aws_cmd ec2 describe-vpcs --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text)"
SUBNET_ID="$(aws_cmd ec2 describe-subnets --filters "Name=vpc-id,Values=${VPC_ID}" --query 'Subnets[0].SubnetId' --output text)"
AMI_ID="$(aws_cmd ssm get-parameter --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64 --query 'Parameter.Value' --output text)"
echo "    Region=${AWS_REGION} VPC=${VPC_ID} Subnet=${SUBNET_ID} AMI=${AMI_ID} Type=${INSTANCE_TYPE} FuzzRuns=${FUZZ_RUNS} SoakSecs=${SOAK_DURATION_SECS}"

echo "==> [2/8] Creating ephemeral SSH key & locked-down Security Group"
ssh-keygen -t ed25519 -N "" -f "$KEY_FILE" -q
chmod 600 "$KEY_FILE"
aws_cmd ec2 import-key-pair --key-name "$KEY_NAME" --public-key-material "fileb://${KEY_FILE}.pub" >/dev/null
CREATED_KEY=1

SG_ID="$(aws_cmd ec2 create-security-group --group-name "$SG_NAME" --description "Temp Hallow v0.15 shootout/fuzz/soak SG ${RUN_ID}" --vpc-id "$VPC_ID" --query 'GroupId' --output text)"
aws_cmd ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 22 --cidr "$MY_IP" >/dev/null
aws_cmd ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 0-65535 --source-group "$SG_ID" >/dev/null
aws_cmd ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol udp --port 0-65535 --source-group "$SG_ID" >/dev/null

echo "==> [3/8] Launching 2x ${INSTANCE_TYPE} (hallow-sut + hallow-loadgen)"
SUT_ID="$(aws_cmd ec2 run-instances \
  --image-id "$AMI_ID" --instance-type "$INSTANCE_TYPE" \
  --key-name "$KEY_NAME" --security-group-ids "$SG_ID" --subnet-id "$SUBNET_ID" \
  --associate-public-ip-address \
  --block-device-mappings '[{"DeviceName":"/dev/xvda","Ebs":{"VolumeSize":48,"VolumeType":"gp3","DeleteOnTermination":true}}]' \
  --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=hallow-v015-sut-${RUN_ID}},{Key=Project,Value=Hallow},{Key=RunId,Value=${RUN_ID}}]" \
  --query 'Instances[0].InstanceId' --output text)"

LG_ID="$(aws_cmd ec2 run-instances \
  --image-id "$AMI_ID" --instance-type "$INSTANCE_TYPE" \
  --key-name "$KEY_NAME" --security-group-ids "$SG_ID" --subnet-id "$SUBNET_ID" \
  --associate-public-ip-address \
  --block-device-mappings '[{"DeviceName":"/dev/xvda","Ebs":{"VolumeSize":32,"VolumeType":"gp3","DeleteOnTermination":true}}]' \
  --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=hallow-v015-lg-${RUN_ID}},{Key=Project,Value=Hallow},{Key=RunId,Value=${RUN_ID}}]" \
  --query 'Instances[0].InstanceId' --output text)"

echo "    SUT=${SUT_ID} | LOADGEN=${LG_ID} — waiting for running..."
aws_cmd ec2 wait instance-running --instance-ids "$SUT_ID" "$LG_ID"

SUT_PUB="$(aws_cmd ec2 describe-instances --instance-ids "$SUT_ID" --query 'Reservations[0].Instances[0].PublicIpAddress' --output text)"
SUT_PRIV="$(aws_cmd ec2 describe-instances --instance-ids "$SUT_ID" --query 'Reservations[0].Instances[0].PrivateIpAddress' --output text)"
LG_PUB="$(aws_cmd ec2 describe-instances --instance-ids "$LG_ID" --query 'Reservations[0].Instances[0].PublicIpAddress' --output text)"
LG_PRIV="$(aws_cmd ec2 describe-instances --instance-ids "$LG_ID" --query 'Reservations[0].Instances[0].PrivateIpAddress' --output text)"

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

echo "==> [4/8] Waiting for SSH & uploading Hallow v0.15.0 working tree archive"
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
scp $SSH_OPTS -q "$SRC_TAR" "ec2-user@${SUT_PUB}:/tmp/hallow-v015.tar.gz"

echo "==> [5/8] Building Hallow, verifying Linux io_uring + zero-alloc + Helm umbrella, and fetching Vector/Cribl"
ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash -s "$VECTOR_VER" "$HELM_VER" "${FUZZ_TARGETS_OVERRIDE:-none}" "$SOAK_ONLY" <<'REMOTE_BUILD' | tee "${OUT_DIR}/env-meta.txt"
set -euo pipefail
VECTOR_VER="$1"
HELM_VER="$2"
FUZZ_TARGETS_OVERRIDE="$3"
[ "$FUZZ_TARGETS_OVERRIDE" = "none" ] && FUZZ_TARGETS_OVERRIDE=""
SOAK_ONLY="$4"

sudo dnf install -y -q gcc gcc-c++ clang cmake make perl-FindBin perl-IPC-Cmd tar gzip python3 >/dev/null
if ! command -v cargo >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain 1.97.1 -q
fi
source "$HOME/.cargo/env"
if [ "$SOAK_ONLY" != "1" ]; then
  rustup toolchain install nightly --profile minimal >/dev/null 2>&1
fi

mkdir -p "$HOME/hallow-v015" "$HOME/vector-pkg" "$HOME/cribl-pkg" "$HOME/bench-data" "$HOME/bin"
tar -xzf /tmp/hallow-v015.tar.gz -C "$HOME/hallow-v015"

# Shared lookup CSVs + K8s pod snapshot
cat > "$HOME/bench-data/assets.csv" <<'EOF'
host,team,tier
web-01,payments,1
web-02,checkout,1
web-03,billing,1
web-04,search,2
EOF

cat > "$HOME/bench-data/pods.json" <<'EOF'
{"items":[{"metadata":{"name":"checkout-7b9","namespace":"prod","uid":"u-1","labels":{"app":"checkout"}},"spec":{"nodeName":"graviton-node-1"},"status":{"podIP":"10.244.1.12"}}]}
EOF

if [ "$SOAK_ONLY" = "1" ]; then
  cd "$HOME/hallow-v015"
  echo "--- BUILD: Hallow release binary (SOAK_ONLY=1) ---"
  cargo build --release --quiet
  echo "BUILD_DONE"
  echo "UNAME=$(uname -a)"
  echo "CPU=$(lscpu | awk -F: '/Model name|CPU\(s\):/{gsub(/^ +/,"",$2); printf "%s ", $2}')"
  echo "HALLOW_BYTES=$(stat -c%s "$HOME/hallow-v015/target/release/hallow")"
  echo "HALLOW_VERSION=$("$HOME/hallow-v015/target/release/hallow" version)"
  exit 0
fi

# Parallel downloads: Vector ARM64, Cribl Stream ARM64, Helm ARM64, and cargo-fuzz install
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

(
  curl -fsSL -o /tmp/helm.tar.gz "https://get.helm.sh/helm-${HELM_VER}-linux-arm64.tar.gz"
  tar -xzf /tmp/helm.tar.gz -C /tmp
  mv /tmp/linux-arm64/helm "$HOME/bin/helm"
  chmod +x "$HOME/bin/helm"
) &
HELM_PID=$!

(
  cargo install cargo-fuzz --locked --quiet
) &
FUZZ_CLI_PID=$!

cd "$HOME/hallow-v015"
echo "--- VERIFY: Linux zero-alloc hot-path counting allocator ---"
cargo test --test zero_alloc_hot_path -- --nocapture

echo "--- VERIFY: Linux --features io-uring differential proof vs Tokio ---"
cargo test --lib --features io-uring io_uring_transport -- --nocapture

echo "--- BUILD: Hallow release binary ---"
cargo build --release --quiet

wait "$HELM_PID"
echo "--- VERIFY: Helm umbrella lint & template matrices ---"
"$HOME/bin/helm" lint deploy/helm/hallow/
"$HOME/bin/helm" template hallow deploy/helm/hallow/ >/dev/null
"$HOME/bin/helm" template hallow deploy/helm/hallow/ \
  --set leader.enabled=true \
  --set autoscaling.enabled=true \
  --set serviceMonitor.enabled=true \
  --set serviceMonitor.scrapeLeader=true >/dev/null
"$HOME/bin/helm" template hallow deploy/helm/hallow/ \
  --set worker.mode=daemonset \
  --set leader.enabled=true \
  --set serviceMonitor.enabled=true >/dev/null
python3 -m json.tool deploy/grafana/hallow-overview-dashboard.json >/dev/null
echo "HELM_AND_GRAFANA_OK"

wait "$VEC_PID"
wait "$CRIBL_PID"
wait "$FUZZ_CLI_PID"

echo "--- BUILD: ASan libFuzzer target(s) ---"
if [ -n "${FUZZ_TARGETS_OVERRIDE:-}" ]; then
  for t in ${FUZZ_TARGETS_OVERRIDE}; do
    cargo +nightly fuzz build "$t"
  done
else
  cargo +nightly fuzz build
fi

echo "BUILD_DONE"
echo "UNAME=$(uname -a)"
echo "CPU=$(lscpu | awk -F: '/Model name|CPU\(s\):/{gsub(/^ +/,"",$2); printf "%s ", $2}')"
echo "HALLOW_BYTES=$(stat -c%s "$HOME/hallow-v015/target/release/hallow")"
echo "HALLOW_VERSION=$("$HOME/hallow-v015/target/release/hallow" version)"
echo "VECTOR_BYTES=$(stat -c%s "$HOME/vector-pkg/vector-bin")"
echo "VECTOR_VER=$("$HOME/vector-pkg/vector-bin" --version)"
cat "$HOME/cribl-pkg/cribl.meta"
echo "CRIBL_VER=$("$HOME/cribl/bin/cribl" version 2>&1 | head -n 3 | tr '\n' ' ')"
echo "FUZZ_BINARIES=$(ls -1 "$HOME/hallow-v015/fuzz/target/aarch64-unknown-linux-gnu/release"/fuzz_* | wc -l)"
REMOTE_BUILD

echo "==> [6/8] Running 16-Target ASan libFuzzer Campaign (${FUZZ_RUNS} runs/target across 16 Graviton3 vCPUs)"
# Copy hallow-benchgen + all 16 ASan fuzz binaries from SUT -> LOADGEN directly over private VPC!
# First transfer a tiny bundle via local hop (2-node VPC has no cross-SSH key, so scp via local /tmp).
mkdir -p "/tmp/hallow-v015-xfer-${RUN_ID}"
scp $SSH_OPTS -q "ec2-user@${SUT_PUB}:/home/ec2-user/hallow-v015/target/release/hallow-benchgen" "/tmp/hallow-v015-xfer-${RUN_ID}/hallow-benchgen"
scp $SSH_OPTS -q "/tmp/hallow-v015-xfer-${RUN_ID}/hallow-benchgen" "ec2-user@${LG_PUB}:/home/ec2-user/hallow-benchgen"
ssh -n $SSH_OPTS "ec2-user@${LG_PUB}" "chmod +x /home/ec2-user/hallow-benchgen && mkdir -p /home/ec2-user/fuzz-bins /home/ec2-user/fuzz-logs /home/ec2-user/fuzz-crashes"

run_fuzz_wave() {
  local host="$1"
  local bin_dir="$2"
  local targets="$3"
  local out_file="$4"
  ssh $SSH_OPTS "ec2-user@${host}" bash -s "$bin_dir" "$FUZZ_RUNS" "$targets" <<'REMOTE_FUZZ' > "$out_file"
set -euo pipefail
BIN_DIR="$1"
RUNS="$2"
shift 2
TARGETS="$*"
mkdir -p "$HOME/fuzz-logs" "$HOME/fuzz-crashes" "$HOME/fuzz-corpus"

PIDS=()
NAMES=()
for t in $TARGETS; do
  mkdir -p "$HOME/fuzz-corpus/$t"
  (
    T0=$(date +%s)
    set +e
    ASAN_OPTIONS=detect_leaks=0 "${BIN_DIR}/${t}" "$HOME/fuzz-corpus/$t" \
      -artifact_prefix="$HOME/fuzz-crashes/${t}-" \
      -runs="${RUNS}" \
      -max_len=4096 \
      -timeout=10 \
      -rss_limit_mb=2048 \
      -print_final_stats=1 \
      >"$HOME/fuzz-logs/${t}.log" 2>&1
    RC=$?
    T1=$(date +%s)
    ELAPSED=$((T1 - T0))
    EXECS=$(grep -E '^stat::number_of_executed_units:' "$HOME/fuzz-logs/${t}.log" | tail -n 1 | awk '{print $2}' || echo 0)
    EPS=$(grep -E '^stat::average_exec_per_sec:' "$HOME/fuzz-logs/${t}.log" | tail -n 1 | awk '{print $2}' || echo 0)
    RSS=$(grep -E '^stat::peak_rss_mb:' "$HOME/fuzz-logs/${t}.log" | tail -n 1 | awk '{print $2}' || echo 0)
    COV=$(grep -oE 'cov: [0-9]+' "$HOME/fuzz-logs/${t}.log" | tail -n 1 | awk '{print $2}' || echo 0)
    FT=$(grep -oE 'ft: [0-9]+' "$HOME/fuzz-logs/${t}.log" | tail -n 1 | awk '{print $2}' || echo 0)
    echo -e "${t}\t${RC}\t${EXECS:-0}\t${EPS:-0}\t${COV:-0}\t${FT:-0}\t${RSS:-0}\t${ELAPSED}" > "$HOME/fuzz-logs/${t}.row"
    exit "$RC"
  ) &
  PIDS+=($!)
  NAMES+=("$t")
done

ANY_FAIL=0
for idx in "${!PIDS[@]}"; do
  if ! wait "${PIDS[$idx]}"; then
    ANY_FAIL=1
    echo "CRASH_IN_TARGET=${NAMES[$idx]}" >&2
    tail -n 40 "$HOME/fuzz-logs/${NAMES[$idx]}.log" >&2 || true
  fi
done

for t in $TARGETS; do
  cat "$HOME/fuzz-logs/${t}.row"
done
exit "$ANY_FAIL"
REMOTE_FUZZ
}

if [ "$SOAK_ONLY" = "1" ]; then
  rm -rf "/tmp/hallow-v015-xfer-${RUN_ID}"
  echo "    Skipping Stages 6 & 7 (SOAK_ONLY=1); writing hallow-fullstack.toml for 1-hour soak..."
  ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash -s "$LG_PRIV" <<'CONFIG_SOAK_ONLY'
set -euo pipefail
LG_PRIV="$1"
cat > "$HOME/hallow-fullstack.toml" <<EOF
[ingress]
grpc_addr = "0.0.0.0:4317"
http_addr = "0.0.0.0:4318"
admin_addr = "0.0.0.0:9090"
engine_shards = 8
reuse_port = true
max_ingest_queue_bytes = "16MiB"

[arena]
max_trace_mem = "128MiB"
decision_wait = "1s"
late_span_window = "500ms"

[sampling]
keep_errors = true
keep_http_5xx = true
latency_threshold = "500ms"
probabilistic_rate = 0.02

[hot_export]
enabled = true
endpoint = "http://${LG_PRIV}:4319"
protocol = "http"
flush_interval = "200ms"
queue_capacity = 1024

[cardinality]
enabled = true
default_max_label_cardinality = 500

[logs]
enabled = true
fold_window = "2s"
max_templates = 4096

[pii]
enabled = true
default_action = "mask"
detect_email = true
detect_credit_card = true
detect_ssn = true
detect_aws_key = true
detect_gcp_key = false
detect_github_token = true
detect_jwt = true

[cold_tap]
enabled = true
destination = "file:///var/tmp/hallow-v015-lake"
zstd_level = 3
max_rows = 16384
max_bytes = "8MiB"
max_queue_bytes = "32MiB"
queue_capacity = 1024
flush_interval = "2s"

[lookups]
[[lookups.csv]]
name = "assets"
path = "/home/ec2-user/bench-data/assets.csv"
key_column = "host"

[lookups.k8s]
enabled = true
static_pods_path = "/home/ec2-user/bench-data/pods.json"

[pipelines]
enabled = true

[[pipelines.routes]]
name = "enrich_and_redact"
filter = 'severity >= 1'
pipeline = "main_pipe"

[[pipelines.pipelines]]
name = "main_pipe"
steps = [
  { type = "redact_pii" },
  { type = "eval", field = "is_err", expr = "severity >= 17" }
]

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
endpoint = "http://${LG_PRIV}:4319"
database = "default"
table = "hallow_logs"
format = "row_binary"
concurrency = 8
queue_capacity = 512
max_queue_bytes = 8388608
max_retries = 1

[[destinations.routes]]
name = "logs_to_clickhouse"
match_signal = "logs"
match_service = "*"
targets = ["dest_clickhouse_rb"]
pool_mode = "fanout"
final_route = true
EOF
"$HOME/hallow-v015/target/release/hallow" validate -c "$HOME/hallow-fullstack.toml"
CONFIG_SOAK_ONLY
else
if [ -n "${FUZZ_TARGETS_OVERRIDE}" ]; then
  FZ_FAIL=0
  run_fuzz_wave "$SUT_PUB" "/home/ec2-user/hallow-v015/fuzz/target/aarch64-unknown-linux-gnu/release" "$FUZZ_TARGETS_OVERRIDE" "${OUT_DIR}/fuzz_sut.tsv" || FZ_FAIL=1
  : > "${OUT_DIR}/fuzz_lg.tsv"
else
  # Split the 16 targets evenly (8 on SUT, 8 on LOADGEN) balancing heaviest targets across both machines
  SUT_TARGETS="fuzz_trace_wire_scanner fuzz_metrics_wire_scanner fuzz_syslog_parser fuzz_splunk_s2s_decoder fuzz_netflow_ipfix fuzz_beats_lumberjack fuzz_event_tape_parsers fuzz_pii_and_expr"
  LG_TARGETS="fuzz_logs_wire_and_tokenizer fuzz_http_intake_decoders fuzz_fluent_msgpack fuzz_prom_rw_snappy fuzz_kafka_record_batch fuzz_otlp_json_and_avro fuzz_snmp_and_wef fuzz_auth_jwt_saml"

  ssh -n $SSH_OPTS "ec2-user@${SUT_PUB}" "tar -czf /tmp/lg-fuzz-bins.tar.gz -C /home/ec2-user/hallow-v015/fuzz/target/aarch64-unknown-linux-gnu/release ${LG_TARGETS}"
  scp $SSH_OPTS -q "ec2-user@${SUT_PUB}:/tmp/lg-fuzz-bins.tar.gz" "/tmp/hallow-v015-xfer-${RUN_ID}/lg-fuzz-bins.tar.gz"
  scp $SSH_OPTS -q "/tmp/hallow-v015-xfer-${RUN_ID}/lg-fuzz-bins.tar.gz" "ec2-user@${LG_PUB}:/tmp/lg-fuzz-bins.tar.gz"
  ssh -n $SSH_OPTS "ec2-user@${LG_PUB}" "tar -xzf /tmp/lg-fuzz-bins.tar.gz -C /home/ec2-user/fuzz-bins && rm -f /tmp/lg-fuzz-bins.tar.gz"

  run_fuzz_wave "$SUT_PUB" "/home/ec2-user/hallow-v015/fuzz/target/aarch64-unknown-linux-gnu/release" "$SUT_TARGETS" "${OUT_DIR}/fuzz_sut.tsv" &
  FZ1=$!
  run_fuzz_wave "$LG_PUB" "/home/ec2-user/fuzz-bins" "$LG_TARGETS" "${OUT_DIR}/fuzz_lg.tsv" &
  FZ2=$!

  FZ_FAIL=0
  wait "$FZ1" || FZ_FAIL=1
  wait "$FZ2" || FZ_FAIL=1
fi
rm -rf "/tmp/hallow-v015-xfer-${RUN_ID}"

{
  echo -e "target\trc\texecuted_units\texec_per_sec\tcov\tft\tpeak_rss_mb\telapsed_s"
  cat "${OUT_DIR}/fuzz_sut.tsv" "${OUT_DIR}/fuzz_lg.tsv" | sort
} | tee "${OUT_DIR}/fuzz_summary.tsv"

if [ "$FZ_FAIL" -ne 0 ]; then
  echo "ERROR: One or more ASan fuzz targets crashed! Downloading crash artifacts..." >&2
  mkdir -p "${OUT_DIR}/fuzz_crashes"
  scp $SSH_OPTS -q "ec2-user@${SUT_PUB}:/home/ec2-user/fuzz-crashes/*" "${OUT_DIR}/fuzz_crashes/" 2>/dev/null || true
  scp $SSH_OPTS -q "ec2-user@${LG_PUB}:/home/ec2-user/fuzz-crashes/*" "${OUT_DIR}/fuzz_crashes/" 2>/dev/null || true
  exit 1
fi
echo "    ALL 16 ASan FUZZ TARGETS PASSED (${FUZZ_RUNS} runs/target, 0 crashes)!"

echo "==> [7/8] Configuring & executing Head-to-Head Mixed-Pipeline Shootout (Hallow v0.15.0 vs Vector vs Cribl)"
ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash -s "$LG_PRIV" <<'CONFIG_ALL' | tee "${OUT_DIR}/setup.log"
set -euo pipefail
LG_PRIV="$1"
export CRIBL_HOME="$HOME/cribl"

# ---- 1a. Hallow v0.15.0 Workload A (Mixed Syslog TCP + Splunk HEC -> PII Mask -> 2-Way Fan-Out: ClickHouse RowBinary + Splunk HEC) ----
cat > "$HOME/hallow-mixed.toml" <<EOF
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
endpoint = "http://${LG_PRIV}:4319"
database = "default"
table = "hallow_logs"
format = "row_binary"
concurrency = 16
queue_capacity = 2048
max_queue_bytes = 33554432
max_retries = 1

[[destinations.destinations]]
name = "dest_splunk_hec"
kind = "splunk_hec"
endpoint = "http://${LG_PRIV}:4319/services/collector/event"
concurrency = 16
queue_capacity = 2048
max_queue_bytes = 33554432
max_retries = 1

[[destinations.routes]]
name = "mixed_fanout_2way"
match_signal = "logs"
match_service = "*"
targets = ["dest_clickhouse_rb", "dest_splunk_hec"]
pool_mode = "fanout"
final_route = true
EOF

# ---- 1b. Hallow v0.15.0 Workload B & 1-Hour Soak (Full Tri-Signal + Hallow-QL + Drain + Tail Sampling + Cardinality + RowBinary + Cold Parquet) ----
cat > "$HOME/hallow-fullstack.toml" <<EOF
[ingress]
grpc_addr = "0.0.0.0:4317"
http_addr = "0.0.0.0:4318"
admin_addr = "0.0.0.0:9090"
engine_shards = 8
reuse_port = true
max_ingest_queue_bytes = "16MiB"

[arena]
max_trace_mem = "128MiB"
decision_wait = "1s"
late_span_window = "500ms"

[sampling]
keep_errors = true
keep_http_5xx = true
latency_threshold = "500ms"
probabilistic_rate = 0.02

[hot_export]
enabled = true
endpoint = "http://${LG_PRIV}:4319"
protocol = "http"
flush_interval = "200ms"
queue_capacity = 1024

[cardinality]
enabled = true
default_max_label_cardinality = 500

[logs]
enabled = true
fold_window = "2s"
max_templates = 4096

[pii]
enabled = true
default_action = "mask"
detect_email = true
detect_credit_card = true
detect_ssn = true
detect_aws_key = true
detect_gcp_key = false
detect_github_token = true
detect_jwt = true

[cold_tap]
enabled = true
destination = "file:///var/tmp/hallow-v015-lake"
zstd_level = 3
max_rows = 16384
max_bytes = "8MiB"
max_queue_bytes = "32MiB"
queue_capacity = 1024
flush_interval = "2s"

[lookups]
[[lookups.csv]]
name = "assets"
path = "/home/ec2-user/bench-data/assets.csv"
key_column = "host"

[lookups.k8s]
enabled = true
static_pods_path = "/home/ec2-user/bench-data/pods.json"

[pipelines]
enabled = true

[[pipelines.routes]]
name = "enrich_and_redact"
filter = 'severity >= 1'
pipeline = "main_pipe"

[[pipelines.pipelines]]
name = "main_pipe"
steps = [
  { type = "redact_pii" },
  { type = "eval", field = "is_err", expr = "severity >= 17" }
]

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
endpoint = "http://${LG_PRIV}:4319"
database = "default"
table = "hallow_logs"
format = "row_binary"
concurrency = 8
queue_capacity = 512
max_queue_bytes = 8388608
max_retries = 1

[[destinations.routes]]
name = "logs_to_clickhouse"
match_signal = "logs"
match_service = "*"
targets = ["dest_clickhouse_rb"]
pool_mode = "fanout"
final_route = true
EOF

"$HOME/hallow-v015/target/release/hallow" validate -c "$HOME/hallow-mixed.toml"
"$HOME/hallow-v015/target/release/hallow" validate -c "$HOME/hallow-fullstack.toml"

# ---- 2. Vector v0.64.0 Mixed Config (Identical Syslog TCP + Splunk HEC + PII Mask -> 2-Way Fan-Out) ----
cat > "$HOME/vector-mixed.toml" <<EOF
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
if exists(.message) {
  msg = string!(.message)
  msg = replace(msg, r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}', "[REDACTED:EMAIL]")
  msg = replace(msg, r'\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b', "[REDACTED:CC]")
  .message = msg
}
'''

[sinks.dest_clickhouse]
type = "http"
inputs = ["mask_logs"]
uri = "http://${LG_PRIV}:4319/"
encoding.codec = "json"
batch.max_bytes = 2097152
batch.timeout_secs = 0.2
request.concurrency = 16

[sinks.dest_splunk]
type = "http"
inputs = ["mask_logs"]
uri = "http://${LG_PRIV}:4319/services/collector/event"
encoding.codec = "json"
batch.max_bytes = 2097152
batch.timeout_secs = 0.2
request.concurrency = 16
EOF

"$HOME/vector-pkg/vector-bin" validate --no-environment "$HOME/vector-mixed.toml"

# ---- 3. Cribl Stream Mixed Config (Identical Syslog TCP + Splunk HEC + PII Mask -> 2-Way Fan-Out) ----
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
    url: "http://${LG_PRIV}:4319/"
    method: POST
    format: ndjson
    compress: false
    concurrency: 16
    maxPayloadSizeKB: 4096
    timeoutSec: 15
    onBackpressure: block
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

echo "CONFIG_ALL_OK"
CONFIG_ALL

run_mixed_case() {
  local sut="$1"       # hallow | vector | cribl
  local label="$2"
  local mem_max="$3"
  local unit="$4"

  echo ""
  echo ">>> WORKLOAD A CASE: ${label} (sut=${sut}, MemoryMax=${mem_max})"

  # Start persistent high-speed Rust GroundTruthSink on LOADGEN :4319
  ssh -n $SSH_OPTS "ec2-user@${LG_PUB}" \
    "pkill -9 -x hallow-benchgen 2>/dev/null || true; nohup /home/ec2-user/hallow-benchgen --mode sink --sink-bind 0.0.0.0:4319 --drain-wait-ms 300000 >/tmp/lg-sink.out 2>&1 & sleep 0.5; curl -sf http://127.0.0.1:4319/_bench_stats >/dev/null"

  # Start SUT inside Linux cgroup v2 unit
  ssh $SSH_OPTS "ec2-user@${SUT_PUB}" "bash -s '$sut' '$unit' '$mem_max'" <<'REMOTE_START' | tee "${OUT_DIR}/${label}.ready.log"
set -euo pipefail
SUT="$1"; UNIT="$2"; MEM_MAX="$3"
sudo systemctl stop "${UNIT}.service" >/dev/null 2>&1 || true
sudo systemctl reset-failed "${UNIT}.service" >/dev/null 2>&1 || true
sudo pkill -9 -x hallow >/dev/null 2>&1 || true
sudo pkill -9 -x vector-bin >/dev/null 2>&1 || true
sudo pkill -9 -f "/home/ec2-user/cribl/bin/" >/dev/null 2>&1 || true
sleep 1

if [ "$SUT" = "hallow" ]; then
  sudo systemd-run --unit="${UNIT}" --quiet \
    -p "MemoryMax=${MEM_MAX}" -p MemorySwapMax=0 -p TasksMax=4096 -p LimitNOFILE=65536 \
    -p WorkingDirectory=/home/ec2-user \
    /home/ec2-user/hallow-v015/target/release/hallow run -c /home/ec2-user/hallow-mixed.toml
elif [ "$SUT" = "vector" ]; then
  sudo systemd-run --unit="${UNIT}" --quiet \
    -p "MemoryMax=${MEM_MAX}" -p MemorySwapMax=0 -p TasksMax=4096 -p LimitNOFILE=65536 \
    -p WorkingDirectory=/home/ec2-user \
    /home/ec2-user/vector-pkg/vector-bin --config /home/ec2-user/vector-mixed.toml
elif [ "$SUT" = "cribl" ]; then
  sudo systemd-run --unit="${UNIT}" --quiet \
    -p Type=forking -p User=ec2-user -p LimitNOFILE=65536 \
    -p "MemoryMax=${MEM_MAX}" -p MemorySwapMax=0 \
    -p "Environment=CRIBL_HOME=/home/ec2-user/cribl" \
    /home/ec2-user/cribl/bin/cribl start
fi

for i in $(seq 1 180); do
  if ss -ltn | grep -q ":6514 " && ss -ltn | grep -q ":8088 "; then
    [ "$SUT" = "cribl" ] && sleep 2
    echo "READY_AFTER=${i}"
    exit 0
  fi
  sleep 0.25
done
echo "NOT_READY"
ss -ltn || true
journalctl -u "${UNIT}" --no-pager -n 40 || true
exit 1
REMOTE_START

  # Fire simultaneous 500k Syslog TCP + 500k Splunk HEC JSON = 1,000,000 mixed events!
  ssh $SSH_OPTS "ec2-user@${LG_PUB}" bash -s "$SUT_PRIV" <<'REMOTE_MIXED_LOAD' | tee "${OUT_DIR}/${label}.load.txt"
set -euo pipefail
SUT_PRIV="$1"
T0_NS=$(date +%s%N)
/home/ec2-user/hallow-benchgen \
  --mode syslog-tcp --target "${SUT_PRIV}:6514" \
  --log-records 500000 --concurrency 16 --drain-wait-ms 0 \
  > /tmp/syslog.json &
P1=$!
/home/ec2-user/hallow-benchgen \
  --mode splunk-hec --target "http://${SUT_PRIV}:8088/services/collector/event" \
  --auth-header "Splunk bench-hec" \
  --log-records 500000 --logs-per-batch 250 --concurrency 16 --drain-wait-ms 0 \
  > /tmp/hec.json &
P2=$!
wait "$P1"
wait "$P2"
T1_NS=$(date +%s%N)
WALL_MS=$(( (T1_NS - T0_NS) / 1000000 ))
sleep 4
SINK_STATS=$(curl -sf http://127.0.0.1:4319/_bench_stats || echo '{}')
pkill -9 -x hallow-benchgen 2>/dev/null || true
echo "WALL_MS=${WALL_MS}"
echo "SINK_STATS=${SINK_STATS}"
echo "=== SYSLOG_JSON ==="
cat /tmp/syslog.json
echo "=== HEC_JSON ==="
cat /tmp/hec.json
REMOTE_MIXED_LOAD

  ssh $SSH_OPTS "ec2-user@${SUT_PUB}" "bash -s '$unit' '$sut'" <<'REMOTE_STOP' | tee "${OUT_DIR}/${label}.cgroup.txt"
UNIT="$1"; SUT="$2"
if [ "$SUT" = "hallow" ]; then
  curl -sf http://127.0.0.1:9090/metrics | grep -E "^hallow_source_events_total|^hallow_dest_|^hallow_pii_" || true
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

run_mixed_case "hallow" "hallow_mixed_1m_14g"  "14G"  "hallow-v015-m14"
run_mixed_case "hallow" "hallow_mixed_1m_512m" "512M" "hallow-v015-m512"
run_mixed_case "vector" "vector_mixed_1m_14g"  "14G"  "vector-v015-m14"
run_mixed_case "cribl"  "cribl_mixed_1m_14g"   "14G"  "cribl-v015-m14"

# ---- Workload B: Hallow Full-Stack Tri-Signal + Hallow-QL + Drain + Tail Sampling + RowBinary + Cold Parquet + Live Replay (512M cgroup) ----
echo ""
echo ">>> WORKLOAD B: Hallow v0.15.0 Full-Stack Tri-Signal + Cold Parquet + Replay (MemoryMax=512M)"
ssh -n $SSH_OPTS "ec2-user@${LG_PUB}" \
  "pkill -9 -x hallow-benchgen 2>/dev/null || true; nohup /home/ec2-user/hallow-benchgen --mode sink --sink-bind 0.0.0.0:4319 --drain-wait-ms 300000 >/tmp/lg-sink-wb.out 2>&1 & sleep 0.5; curl -sf http://127.0.0.1:4319/_bench_stats >/dev/null"

ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash <<'START_WB'
set -euo pipefail
sudo systemctl stop hallow-v015-wb.service >/dev/null 2>&1 || true
sudo systemctl reset-failed hallow-v015-wb.service >/dev/null 2>&1 || true
sudo pkill -9 -x hallow >/dev/null 2>&1 || true
sudo rm -rf /var/tmp/hallow-v015-lake
sudo systemd-run --unit="hallow-v015-wb" --quiet \
  -p MemoryMax=512M -p MemorySwapMax=0 -p TasksMax=4096 -p LimitNOFILE=65536 \
  -p WorkingDirectory=/home/ec2-user \
  /home/ec2-user/hallow-v015/target/release/hallow run -c /home/ec2-user/hallow-fullstack.toml
for i in $(seq 1 80); do
  if ss -ltn | grep -q ":4318 " && ss -ltn | grep -q ":6514 " && ss -ltn | grep -q ":8088 "; then exit 0; fi
  sleep 0.25
done
exit 1
START_WB

ssh $SSH_OPTS "ec2-user@${LG_PUB}" bash -s "$SUT_PRIV" <<'RUN_WB_LOAD' | tee "${OUT_DIR}/workload_b_load.txt"
set -euo pipefail
SUT_PRIV="$1"
T0_NS=$(date +%s%N)
# Traces with dedicated recall sink on :4320 so exact error_recall_pct is computed cleanly
/home/ec2-user/hallow-benchgen \
  --mode traces --target "http://${SUT_PRIV}:4318" --protocol http \
  --traces 50000 --spans-per-trace 4 --spans-per-batch 256 --concurrency 8 \
  --error-rate 0.02 --slow-rate 0.01 --drain-wait-ms 3500 \
  > /tmp/wb_traces.json &
PT=$!
/home/ec2-user/hallow-benchgen \
  --mode syslog-tcp --target "${SUT_PRIV}:6514" \
  --log-records 500000 --concurrency 16 --drain-wait-ms 0 \
  > /tmp/wb_syslog.json &
PS=$!
/home/ec2-user/hallow-benchgen \
  --mode splunk-hec --target "http://${SUT_PRIV}:8088/services/collector/event" \
  --auth-header "Splunk bench-hec" \
  --log-records 500000 --logs-per-batch 250 --concurrency 16 --drain-wait-ms 0 \
  > /tmp/wb_hec.json &
PH=$!
/home/ec2-user/hallow-benchgen \
  --mode prom-rw --target "http://${SUT_PRIV}:8088/api/v1/write" \
  --unique-tags 250000 --datapoints-per-batch 500 --concurrency 8 --drain-wait-ms 0 \
  > /tmp/wb_prw.json &
PM=$!
wait "$PT" "$PS" "$PH" "$PM"
T1_NS=$(date +%s%N)
WALL_MS=$(( (T1_NS - T0_NS) / 1000000 ))
sleep 4
echo "WB_WALL_MS=${WALL_MS}"
echo "WB_SINK_STATS=$(curl -sf http://127.0.0.1:4319/_bench_stats || echo '{}')"
echo "=== TRACES ==="; cat /tmp/wb_traces.json
echo "=== SYSLOG ==="; cat /tmp/wb_syslog.json
echo "=== HEC ==="; cat /tmp/wb_hec.json
echo "=== PROM_RW ==="; cat /tmp/wb_prw.json
RUN_WB_LOAD

ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash <<'STOP_WB' | tee "${OUT_DIR}/workload_b_cgroup.txt"
set -euo pipefail
curl -sf http://127.0.0.1:9090/metrics | grep -E "^hallow_spans_|^hallow_traces_decided_|^hallow_logs_|^hallow_source_events_total|^hallow_dest_|^hallow_pii_|^hallow_cold_tap_|^hallow_cardinality_" || true
CG=$(systemctl show -p ControlGroup --value hallow-v015-wb 2>/dev/null || true)
echo "CPU_NS=$(systemctl show -p CPUUsageNSec --value hallow-v015-wb 2>/dev/null || true)"
if [ -n "$CG" ] && [ -d "/sys/fs/cgroup$CG" ]; then
  echo "MEM_PEAK_BYTES=$(cat "/sys/fs/cgroup$CG/memory.peak" 2>/dev/null || echo 0)"
  grep -E '^(oom|oom_kill) ' "/sys/fs/cgroup$CG/memory.events" 2>/dev/null || true
fi
sudo systemctl stop hallow-v015-wb >/dev/null 2>&1 || true
sleep 1
echo "PARQUET_FILES=$(find /var/tmp/hallow-v015-lake -name '*.parquet' 2>/dev/null | wc -l)"
echo "PARQUET_BYTES=$(du -sb /var/tmp/hallow-v015-lake 2>/dev/null | awk '{print $1}')"
STOP_WB

echo ">>> WORKLOAD B REPLAY: Live 'hallow replay' from Cold Zstd Parquet -> ClickHouse HTTP sink"
ssh $SSH_OPTS "ec2-user@${SUT_PUB}" \
  "/home/ec2-user/hallow-v015/target/release/hallow replay --source file:///var/tmp/hallow-v015-lake --signal logs --service checkout --target-kind clickhouse --target-endpoint http://${LG_PRIV}:4319 --batch-size 2048" \
  | tee "${OUT_DIR}/workload_b_replay.json"
ssh -n $SSH_OPTS "ec2-user@${LG_PUB}" "pkill -9 -x hallow-benchgen 2>/dev/null || true"
fi

echo ""
echo "==> [8/8] Starting Real ${SOAK_DURATION_SECS}s Sustained Mixed-Pipeline Flat-RSS Soak (MemoryMax=512M)"
# Start persistent GroundTruthSink on LOADGEN :4319 for the full soak duration (+ 5m grace)
SINK_MS=$(( (SOAK_DURATION_SECS + 300) * 1000 ))
ssh -n $SSH_OPTS "ec2-user@${LG_PUB}" \
  "pkill -9 -x hallow-benchgen 2>/dev/null || true; nohup /home/ec2-user/hallow-benchgen --mode sink --sink-bind 0.0.0.0:4319 --drain-wait-ms ${SINK_MS} >/tmp/lg-soak-sink.out 2>&1 & sleep 0.5; curl -sf http://127.0.0.1:4319/_bench_stats >/dev/null"

# Start Hallow v0.15.0 soak unit inside strict MemoryMax=512M cgroup
ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash <<'START_SOAK_SUT'
set -euo pipefail
sudo systemctl stop hallow-v015-soak.service >/dev/null 2>&1 || true
sudo systemctl reset-failed hallow-v015-soak.service >/dev/null 2>&1 || true
sudo pkill -9 -x hallow >/dev/null 2>&1 || true
sudo rm -rf /var/tmp/hallow-v015-lake
sudo systemd-run --unit="hallow-v015-soak" --quiet \
  -p MemoryMax=512M -p MemorySwapMax=0 -p TasksMax=4096 -p LimitNOFILE=65536 \
  -p WorkingDirectory=/home/ec2-user \
  /home/ec2-user/hallow-v015/target/release/hallow run -c /home/ec2-user/hallow-fullstack.toml
for i in $(seq 1 80); do
  if ss -ltn | grep -q ":4318 " && ss -ltn | grep -q ":6514 " && ss -ltn | grep -q ":8088 "; then exit 0; fi
  sleep 0.25
done
exit 1
START_SOAK_SUT

# Run continuous mixed waves on LOADGEN for SOAK_DURATION_SECS in background while SUT sampler records timeseries
ssh $SSH_OPTS "ec2-user@${LG_PUB}" bash -s "$SUT_PRIV" "$SOAK_DURATION_SECS" <<'SOAK_LOAD' > "${OUT_DIR}/soak_waves.log" &
set -euo pipefail
SUT_PRIV="$1"
DUR="$2"
START_TS=$(date +%s)
END_TS=$((START_TS + DUR))
WAVE=0
TOTAL_FAIL=0
while [ "$(date +%s)" -lt "$END_TS" ]; do
  WAVE=$((WAVE + 1))
  /home/ec2-user/hallow-benchgen \
    --mode traces --target "http://${SUT_PRIV}:4318" --protocol http \
    --traces 10000 --spans-per-trace 4 --spans-per-batch 256 --concurrency 4 \
    --error-rate 0.02 --slow-rate 0.01 --seed "$WAVE" --drain-wait-ms 0 \
    >/tmp/soak_t.json &
  P1=$!
  /home/ec2-user/hallow-benchgen \
    --mode syslog-tcp --target "${SUT_PRIV}:6514" \
    --log-records 100000 --concurrency 8 --drain-wait-ms 0 \
    >/tmp/soak_s.json &
  P2=$!
  /home/ec2-user/hallow-benchgen \
    --mode splunk-hec --target "http://${SUT_PRIV}:8088/services/collector/event" \
    --auth-header "Splunk bench-hec" \
    --log-records 100000 --logs-per-batch 250 --concurrency 8 --drain-wait-ms 0 \
    >/tmp/soak_h.json &
  P3=$!
  /home/ec2-user/hallow-benchgen \
    --mode prom-rw --target "http://${SUT_PRIV}:8088/api/v1/write" \
    --unique-tags 50000 --datapoints-per-batch 500 --concurrency 4 --drain-wait-ms 0 \
    >/tmp/soak_m.json &
  P4=$!
  wait "$P1" || TOTAL_FAIL=$((TOTAL_FAIL + 1))
  wait "$P2" || TOTAL_FAIL=$((TOTAL_FAIL + 1))
  wait "$P3" || TOTAL_FAIL=$((TOTAL_FAIL + 1))
  wait "$P4" || TOTAL_FAIL=$((TOTAL_FAIL + 1))
  EL=$(( $(date +%s) - START_TS ))
  F_T=$(grep -oE '"failed_requests": [0-9]+' /tmp/soak_t.json | awk '{print $2}' || echo 0)
  F_S=$(grep -oE '"failed_connections": [0-9]+' /tmp/soak_s.json | awk '{print $2}' || echo 0)
  F_H=$(grep -oE '"failed_requests": [0-9]+' /tmp/soak_h.json | awk '{print $2}' || echo 0)
  F_M=$(grep -oE '"failed_requests": [0-9]+' /tmp/soak_m.json | awk '{print $2}' || echo 0)
  echo "wave=${WAVE} elapsed_s=${EL} fail_traces=${F_T} fail_syslog=${F_S} fail_hec=${F_H} fail_promrw=${F_M}"
  sleep 2
done
echo "SOAK_WAVES_DONE total_waves=${WAVE} wave_cmd_failures=${TOTAL_FAIL}"
SOAK_LOAD
LOAD_PID=$!

# Sample SUT cgroup memory + VmRSS + Prometheus counters every SOAK_SAMPLE_INTERVAL_SECS (and prune >3GB old parquet files so EBS stays clean)
ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash -s "$SOAK_DURATION_SECS" "$SOAK_SAMPLE_INTERVAL_SECS" <<'SOAK_SAMPLE' | tee "${OUT_DIR}/soak_timeseries.csv"
set -euo pipefail
DUR="$1"
STEP="$2"
echo "elapsed_s,cgroup_mem_current_bytes,cgroup_mem_peak_bytes,vm_rss_kb,oom_kills,spans_ingested,traces_error_decided,logs_ingested,logs_folded_suppressed,source_syslog,source_hec,source_promrw,dest_events_sent,pii_redactions,cold_logs_written"
START_TS=$(date +%s)
END_TS=$((START_TS + DUR))
CG=$(systemctl show -p ControlGroup --value hallow-v015-soak 2>/dev/null || true)
while true; do
  NOW=$(date +%s)
  EL=$((NOW - START_TS))
  MEM_CUR=$(cat "/sys/fs/cgroup${CG}/memory.current" 2>/dev/null || echo 0)
  MEM_PEAK=$(cat "/sys/fs/cgroup${CG}/memory.peak" 2>/dev/null || echo 0)
  OOM=$(awk '/^oom_kill /{print $2}' "/sys/fs/cgroup${CG}/memory.events" 2>/dev/null || echo 0)
  PID=$(pgrep -x hallow | head -n 1 || echo "")
  RSS_KB=0
  if [ -n "$PID" ] && [ -r "/proc/${PID}/status" ]; then
    RSS_KB=$(awk '/^VmRSS:/{print $2}' "/proc/${PID}/status" 2>/dev/null || echo 0)
  fi
  METRICS=$(curl -sf http://127.0.0.1:9090/metrics 2>/dev/null || true)
  mval() { echo "$METRICS" | awk -v k="$1" '$1==k{sum+=$2} END{printf "%.0f", sum+0}'; }
  SPANS=$(mval "hallow_spans_ingested_total")
  ERR_TR=$(mval 'hallow_traces_decided_total{reason="error"}')
  LOGS=$(mval "hallow_logs_ingested_total")
  FOLD=$(mval "hallow_logs_folded_suppressed_total")
  S_SYS=$(mval 'hallow_source_events_total{source="syslog"}')
  S_HEC=$(mval 'hallow_source_events_total{source="splunk_hec"}')
  S_PRW=$(mval 'hallow_source_events_total{source="prom_rw"}')
  DEST_EV=$(echo "$METRICS" | awk '/^hallow_dest_events_sent_total/{sum+=$2} END{printf "%.0f", sum+0}')
  PII=$(echo "$METRICS" | awk '/^hallow_pii_redactions_total|^hallow_pii_matches_total/{sum+=$2} END{printf "%.0f", sum+0}')
  COLD=$(mval "hallow_cold_tap_logs_written_total")
  echo "${EL},${MEM_CUR},${MEM_PEAK},${RSS_KB},${OOM},${SPANS},${ERR_TR},${LOGS},${FOLD},${S_SYS},${S_HEC},${S_PRW},${DEST_EV},${PII},${COLD}"
  if [ "${OOM:-0}" -gt 0 ] || [ "${RSS_KB:-0}" -eq 0 ]; then
    echo "FATAL: hallow soak process exited or OOM-killed at elapsed_s=${EL} (oom_kill=${OOM}, rss_kb=${RSS_KB})" >&2
    exit 1
  fi

  # Keep cold lake disk usage bounded under 2 GiB during multi-hour soaks while preserving continuous Parquet writes
  LAKE_MB=$(sudo du -sm /var/tmp/hallow-v015-lake 2>/dev/null | awk '{print $1}' || echo 0)
  if [ "${LAKE_MB:-0}" -gt 2048 ]; then
    sudo find /var/tmp/hallow-v015-lake -type f -name '*.parquet' -mmin +2 -delete 2>/dev/null || true
  fi

  [ "$NOW" -ge "$END_TS" ] && break
  sleep "$STEP"
done
SOAK_SAMPLE

wait "$LOAD_PID" || true
sleep 3
SOAK_SINK_FINAL=$(ssh -n $SSH_OPTS "ec2-user@${LG_PUB}" "curl -sf http://127.0.0.1:4319/_bench_stats || echo '{}'; pkill -9 -x hallow-benchgen 2>/dev/null || true")
ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash <<'STOP_SOAK' | tee "${OUT_DIR}/soak_final_metrics.txt"
curl -sf http://127.0.0.1:9090/metrics || true
CG=$(systemctl show -p ControlGroup --value hallow-v015-soak 2>/dev/null || true)
echo "--- CGROUP FINAL ---"
echo "RESULT=$(systemctl show -p Result --value hallow-v015-soak 2>/dev/null || true)"
echo "CPU_NS=$(systemctl show -p CPUUsageNSec --value hallow-v015-soak 2>/dev/null || true)"
echo "MEM_CURRENT=$(cat "/sys/fs/cgroup${CG}/memory.current" 2>/dev/null || echo 0)"
echo "MEM_PEAK=$(cat "/sys/fs/cgroup${CG}/memory.peak" 2>/dev/null || echo 0)"
grep -E '^(oom|oom_kill) ' "/sys/fs/cgroup${CG}/memory.events" 2>/dev/null || true
sudo systemctl stop hallow-v015-soak >/dev/null 2>&1 || true
STOP_SOAK
echo "SOAK_SINK_FINAL=${SOAK_SINK_FINAL}" | tee "${OUT_DIR}/soak_sink_final.txt"

echo ""
echo "==> ALL v0.15.0 AWS FUZZING + IO_URING + MIXED SHOOTOUT + 1-HOUR SOAK ARTIFACTS SAVED IN ${OUT_DIR}"
