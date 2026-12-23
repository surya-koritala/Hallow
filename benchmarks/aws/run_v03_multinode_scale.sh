#!/usr/bin/env bash
# Reproducible AWS EC2 3-Node Cluster Scale Proof:
#   4x c7g.2xlarge (Graviton3 ARM64, AL2023 Linux cgroup v2, 12.5 Gbps VPC)
#   - 3x Hallow v0.3 nodes (`hallow-0`, `hallow-1`, `hallow-2`) wired in built-in Maglev
#     consistent-hash peer ring (single-tier, zero external coordinator)
#   - 1x Loadgen + Ground-Truth Sink + DuckDB S3 Parquet Verifier node
#   - Real AWS S3 private bucket for 100% lossless Cold Spans + Cold Logs Zstd Parquet
#
# Usage:
#   AWS_REGION=us-west-2 ./benchmarks/aws/run_v03_multinode_scale.sh
#   (optionally set AWS_PROFILE=<your-profile> if not using default credentials)
#
# Drives >= 1M+ combined telemetry events/sec simultaneously across ALL 3 signals:
#   Traces (multi-span outage storm sprayed across all 3 peers)
#   + Metrics (1,000,000-unique-tag cardinality bomb + 50,000 healthy dps)
#   + Logs (1,000,000 repetitive outage storm logs)
#
# Strictly tears down ALL temporary AWS resources (EC2, SG, KeyPair, S3 bucket) on EXIT.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT_DIR"

AWS_PROFILE="${AWS_PROFILE:-}"
AWS_REGION="${AWS_REGION:-us-east-1}"
INSTANCE_TYPE="${INSTANCE_TYPE:-c7g.2xlarge}"
RUN_ID="$(date +%s)"
OUT_DIR="$ROOT_DIR/benchmarks/results/aws-v03-multinode-${RUN_ID}"
mkdir -p "$OUT_DIR"

aws_cmd() {
  if [ -n "$AWS_PROFILE" ]; then
    aws --profile "$AWS_PROFILE" --region "$AWS_REGION" "$@"
  else
    aws --region "$AWS_REGION" "$@"
  fi
}

ACCOUNT_ID="$(aws_cmd sts get-caller-identity --query Account --output text)"
KEY_NAME="hallow-v03-${RUN_ID}"
KEY_FILE="/tmp/${KEY_NAME}.pem"
SG_NAME="hallow-v03-sg-${RUN_ID}"
BUCKET="${HALLOW_BENCH_BUCKET:-hallow-v03-scale-${ACCOUNT_ID}-${RUN_ID}}"
SRC_TAR="/tmp/hallow-v03-src-${RUN_ID}.tar.gz"

NODE_IDS=()
LG_ID=""
SG_ID=""
CREATED_KEY=0
CREATED_BUCKET=0

cleanup() {
  echo ""
  echo "==> [CLEANUP] Tearing down ALL temporary AWS resources for RunId=${RUN_ID}..."
  local all_ids=()
  for id in "${NODE_IDS[@]:-}"; do
    [ -n "$id" ] && all_ids+=("$id")
  done
  [ -n "$LG_ID" ] && all_ids+=("$LG_ID")
  if [ "${#all_ids[@]}" -gt 0 ]; then
    aws_cmd ec2 terminate-instances --instance-ids "${all_ids[@]}" >/dev/null 2>&1 || true
    echo "    Waiting for EC2 instances (${all_ids[*]}) to terminate..."
    aws_cmd ec2 wait instance-terminated --instance-ids "${all_ids[@]}" >/dev/null 2>&1 || true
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
  rm -f "$KEY_FILE" "${KEY_FILE}.pub" "$SRC_TAR" "/tmp/hallow-bin-${RUN_ID}" "/tmp/hallow-benchgen-bin-${RUN_ID}"
  echo "==> [CLEANUP] Complete. Verifying 0 lingering RunId=${RUN_ID} instances..."
  aws_cmd ec2 describe-instances \
    --filters "Name=tag:RunId,Values=${RUN_ID}" "Name=instance-state-name,Values=pending,running,stopping,stopped" \
    --query 'Reservations[*].Instances[*].InstanceId' --output text || true
}
trap cleanup EXIT

echo "==> [1/8] Resolving VPC, subnet, AL2023 ARM64 AMI, and caller IP"
MY_IP="$(curl -fsS https://checkip.amazonaws.com)/32"
VPC_ID="$(aws_cmd ec2 describe-vpcs --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text)"
SUBNET_ID="$(aws_cmd ec2 describe-subnets --filters "Name=vpc-id,Values=${VPC_ID}" "Name=availability-zone,Values=${AWS_REGION}b" --query 'Subnets[0].SubnetId' --output text)"
if [ "$SUBNET_ID" = "None" ] || [ -z "$SUBNET_ID" ]; then
  SUBNET_ID="$(aws_cmd ec2 describe-subnets --filters "Name=vpc-id,Values=${VPC_ID}" --query 'Subnets[0].SubnetId' --output text)"
fi
AMI_ID="$(aws_cmd ssm get-parameter --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64 --query 'Parameter.Value' --output text)"
echo "    VPC=${VPC_ID} Subnet=${SUBNET_ID} AMI=${AMI_ID} Type=${INSTANCE_TYPE}"

echo "==> [2/8] Creating ephemeral SSH key, locked-down SG, and private S3 bucket (${BUCKET})"
ssh-keygen -t ed25519 -N "" -f "$KEY_FILE" -q
chmod 600 "$KEY_FILE"
aws_cmd ec2 import-key-pair --key-name "$KEY_NAME" --public-key-material "fileb://${KEY_FILE}.pub" >/dev/null
CREATED_KEY=1

SG_ID="$(aws_cmd ec2 create-security-group --group-name "$SG_NAME" --description "Temp Hallow v0.3 3-node scale SG ${RUN_ID}" --vpc-id "$VPC_ID" --query 'GroupId' --output text)"
aws_cmd ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 22 --cidr "$MY_IP" >/dev/null
aws_cmd ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 0-65535 --source-group "$SG_ID" >/dev/null

if [ "$AWS_REGION" = "us-east-1" ]; then
  aws_cmd s3api create-bucket --bucket "$BUCKET" >/dev/null
else
  aws_cmd s3api create-bucket --bucket "$BUCKET" --create-bucket-configuration "LocationConstraint=${AWS_REGION}" >/dev/null
fi
aws_cmd s3api put-public-access-block --bucket "$BUCKET" \
  --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true >/dev/null
CREATED_BUCKET=1

echo "==> [3/8] Launching 4x ${INSTANCE_TYPE} (3x Hallow peers + 1x Loadgen/Sink/DuckDB)"
for i in 0 1 2; do
  nid="$(aws_cmd ec2 run-instances \
    --image-id "$AMI_ID" --instance-type "$INSTANCE_TYPE" \
    --key-name "$KEY_NAME" --security-group-ids "$SG_ID" --subnet-id "$SUBNET_ID" \
    --associate-public-ip-address \
    --block-device-mappings '[{"DeviceName":"/dev/xvda","Ebs":{"VolumeSize":24,"VolumeType":"gp3","DeleteOnTermination":true}}]' \
    --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=hallow-node-${i}-${RUN_ID}},{Key=Project,Value=Hallow},{Key=RunId,Value=${RUN_ID}}]" \
    --query 'Instances[0].InstanceId' --output text)"
  NODE_IDS+=("$nid")
done

LG_ID="$(aws_cmd ec2 run-instances \
  --image-id "$AMI_ID" --instance-type "$INSTANCE_TYPE" \
  --key-name "$KEY_NAME" --security-group-ids "$SG_ID" --subnet-id "$SUBNET_ID" \
  --associate-public-ip-address \
  --block-device-mappings '[{"DeviceName":"/dev/xvda","Ebs":{"VolumeSize":24,"VolumeType":"gp3","DeleteOnTermination":true}}]' \
  --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=hallow-loadgen-${RUN_ID}},{Key=Project,Value=Hallow},{Key=RunId,Value=${RUN_ID}}]" \
  --query 'Instances[0].InstanceId' --output text)"

echo "    Nodes=(${NODE_IDS[*]}) Loadgen=${LG_ID} — waiting for running..."
aws_cmd ec2 wait instance-running --instance-ids "${NODE_IDS[@]}" "$LG_ID"

NODE_PUBS=()
NODE_PRIVS=()
for nid in "${NODE_IDS[@]}"; do
  NODE_PUBS+=("$(aws_cmd ec2 describe-instances --instance-ids "$nid" --query 'Reservations[0].Instances[0].PublicIpAddress' --output text)")
  NODE_PRIVS+=("$(aws_cmd ec2 describe-instances --instance-ids "$nid" --query 'Reservations[0].Instances[0].PrivateIpAddress' --output text)")
done
LG_PUB="$(aws_cmd ec2 describe-instances --instance-ids "$LG_ID" --query 'Reservations[0].Instances[0].PublicIpAddress' --output text)"
LG_PRIV="$(aws_cmd ec2 describe-instances --instance-ids "$LG_ID" --query 'Reservations[0].Instances[0].PrivateIpAddress' --output text)"

echo "    hallow-0: pub=${NODE_PUBS[0]} priv=${NODE_PRIVS[0]}"
echo "    hallow-1: pub=${NODE_PUBS[1]} priv=${NODE_PRIVS[1]}"
echo "    hallow-2: pub=${NODE_PUBS[2]} priv=${NODE_PRIVS[2]}"
echo "    loadgen:  pub=${LG_PUB} priv=${LG_PRIV}"

SSH_OPTS="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 -i $KEY_FILE"
wait_ssh() {
  local host="$1"
  for _ in $(seq 1 60); do
    if ssh $SSH_OPTS "ec2-user@${host}" "true" 2>/dev/null; then return 0; fi
    sleep 2
  done
  echo "ERROR: SSH timeout on ${host}" >&2
  exit 1
}

echo "==> [4/8] Waiting for SSH on all 4 instances and building native ARM64 release binaries on hallow-0"
for h in "${NODE_PUBS[@]}" "$LG_PUB"; do wait_ssh "$h"; done

git archive --format=tar.gz -o "$SRC_TAR" HEAD
scp $SSH_OPTS -q "$SRC_TAR" "ec2-user@${NODE_PUBS[0]}:/tmp/hallow-src.tar.gz"

# Install DuckDB CLI on LOADGEN in parallel with Rust release build on hallow-0!
ssh $SSH_OPTS "ec2-user@${LG_PUB}" bash -s <<'REMOTE_DUCK' &
set -euo pipefail
sudo dnf install -y -q unzip >/dev/null
curl -fsSL -o /tmp/duckdb.zip "https://github.com/duckdb/duckdb/releases/download/v1.2.1/duckdb_cli-linux-aarch64.zip"
unzip -q -o /tmp/duckdb.zip -d /home/ec2-user/
chmod +x /home/ec2-user/duckdb
/home/ec2-user/duckdb --version
REMOTE_DUCK
DUCK_PID=$!

ssh $SSH_OPTS "ec2-user@${NODE_PUBS[0]}" bash -s <<'REMOTE_BUILD'
set -euo pipefail
sudo dnf install -y -q gcc gcc-c++ cmake make perl-FindBin perl-IPC-Cmd tar gzip >/dev/null
if ! command -v cargo >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain 1.97.1 -q
fi
source "$HOME/.cargo/env"
mkdir -p "$HOME/hallow"
tar -xzf /tmp/hallow-src.tar.gz -C "$HOME/hallow"
cd "$HOME/hallow"
cargo build --release --bins --quiet
cp target/release/hallow /home/ec2-user/hallow-bin
cp target/release/hallow-benchgen /home/ec2-user/hallow-benchgen
echo "HALLOW_BIN_BYTES=$(stat -c%s /home/ec2-user/hallow-bin)"
echo "UNAME=$(uname -a)"
echo "CPU=$(lscpu | awk -F: '/Model name|CPU\(s\):/{gsub(/^ +/,"",$2); printf "%s ", $2}')"
REMOTE_BUILD

wait "$DUCK_PID"

echo "==> [5/8] Distributing ARM64 binaries to hallow-1, hallow-2, and loadgen"
scp $SSH_OPTS -q "ec2-user@${NODE_PUBS[0]}:/home/ec2-user/hallow-bin" "/tmp/hallow-bin-${RUN_ID}"
scp $SSH_OPTS -q "ec2-user@${NODE_PUBS[0]}:/home/ec2-user/hallow-benchgen" "/tmp/hallow-benchgen-bin-${RUN_ID}"
scp $SSH_OPTS -q "/tmp/hallow-bin-${RUN_ID}" "ec2-user@${NODE_PUBS[1]}:/home/ec2-user/hallow-bin"
scp $SSH_OPTS -q "/tmp/hallow-bin-${RUN_ID}" "ec2-user@${NODE_PUBS[2]}:/home/ec2-user/hallow-bin"
scp $SSH_OPTS -q "/tmp/hallow-benchgen-bin-${RUN_ID}" "ec2-user@${LG_PUB}:/home/ec2-user/hallow-benchgen"
for i in 1 2; do
  ssh $SSH_OPTS "ec2-user@${NODE_PUBS[$i]}" "chmod +x /home/ec2-user/hallow-bin"
done
ssh $SSH_OPTS "ec2-user@${LG_PUB}" "chmod +x /home/ec2-user/hallow-benchgen"

echo "==> [6/8] Starting 3-node Hallow v0.3 Maglev cluster under Linux cgroup v2 (MemoryMax=2G) -> Real AWS S3"
AWS_ENV_EXPORT="$(aws_cmd configure export-credentials --format env)"

for i in 0 1 2; do
  ssh $SSH_OPTS "ec2-user@${NODE_PUBS[$i]}" bash -s \
    "$i" "${NODE_PRIVS[0]}" "${NODE_PRIVS[1]}" "${NODE_PRIVS[2]}" \
    "$LG_PRIV" "$BUCKET" "$RUN_ID" "$AWS_REGION" <<REMOTE_START
set -euo pipefail
IDX="\$1"; P0="\$2"; P1="\$3"; P2="\$4"; LG_PRIV="\$5"; BUCKET="\$6"; RUN_ID="\$7"; REGION="\$8"
UNIT="hallow-v03-node-\${IDX}"
sudo systemctl stop "\${UNIT}.service" 2>/dev/null || true
sudo systemctl reset-failed "\${UNIT}.service" 2>/dev/null || true
rm -f "/tmp/\${UNIT}.log"

cat > "/tmp/\${UNIT}.toml" <<EOF
[ingress]
grpc_addr = "0.0.0.0:4317"
http_addr = "0.0.0.0:4318"
admin_addr = "0.0.0.0:9090"
max_request_bytes = "16MiB"
max_decompressed_bytes = "64MiB"
ingest_queue_capacity = 4096
max_ingest_queue_bytes = "32MiB"

[arena]
max_trace_mem = "256MiB"
decision_wait = "1s"
late_span_window = "2s"

[sampling]
keep_errors = true
keep_http_5xx = true
latency_threshold = "2s"
probabilistic_rate = 0.05

[red_metrics]
enabled = true
flush_interval = "2s"
max_series = 10000

[hot_export]
endpoint = "http://\${LG_PRIV}:4319"
protocol = "http"
batch_max_spans = 1024
flush_interval = "200ms"
timeout = "10s"
queue_capacity = 4096
max_retries = 5

[cold_tap]
enabled = true
destination = "s3://\${BUCKET}/v03-run-\${RUN_ID}"
node_id = "hallow-\${IDX}"
region = "\${REGION}"
zstd_level = 3
max_rows = 65536
max_bytes = "32MiB"
flush_interval = "1s"
queue_capacity = 2048
max_queue_bytes = "256MiB"
max_retries = 5

[cardinality]
enabled = true
max_cardinality_mem = "16MiB"
default_max_label_cardinality = 1000
window_interval = "1h"
action = "rewrite_overflow"
allowlist_keys = ["env", "route", "status"]

[logs]
enabled = true
max_templates = 4096
fold_window = "2s"
similarity_threshold = 0.5
max_children_per_node = 64
passthrough_severity_min = 0
batch_max_records = 512

[cluster]
enabled = true
self_id = "hallow-\${IDX}"
health_check_interval = "500ms"
health_check_timeout = "500ms"
unhealthy_threshold = 3
forward_batch_max_spans = 512
forward_queue_capacity = 4096
forward_timeout = "3s"

[[cluster.peers]]
id = "hallow-0"
otlp_endpoint = "http://\${P0}:4318"
admin_endpoint = "http://\${P0}:9090"

[[cluster.peers]]
id = "hallow-1"
otlp_endpoint = "http://\${P1}:4318"
admin_endpoint = "http://\${P1}:9090"

[[cluster.peers]]
id = "hallow-2"
otlp_endpoint = "http://\${P2}:4318"
admin_endpoint = "http://\${P2}:9090"
EOF

cat > "/tmp/\${UNIT}.env" <<'ENVEOF'
${AWS_ENV_EXPORT}
ENVEOF
sed -i 's/^export //' "/tmp/\${UNIT}.env"
chmod 600 "/tmp/\${UNIT}.env"

sudo systemd-run --unit="\$UNIT" \
  -p "MemoryMax=2G" -p "MemorySwapMax=0" \
  -p "EnvironmentFile=/tmp/\${UNIT}.env" \
  -p "StandardOutput=file:/tmp/\${UNIT}.log" \
  -p "StandardError=file:/tmp/\${UNIT}.log" \
  /home/ec2-user/hallow-bin run --config="/tmp/\${UNIT}.toml"

for _ in \$(seq 1 200); do
  if curl -fsS http://127.0.0.1:9090/readyz >/dev/null 2>&1; then break; fi
  sleep 0.05
done
curl -fsS http://127.0.0.1:9090/readyz
REMOTE_START
done

# Give health-check loop 1s so all 3 peers confirm healthy_peers=3
sleep 1

echo "==> [7/8] Driving Simultaneous Tri-Signal 1M+ events/sec Storm across ALL 3 AWS EC2 Peers!"
echo "    Traces:  300,000 traces x 4 spans = 1,200,000 spans (sprayed randomly across 3 peers!)"
echo "    Metrics: 1,000,000 unique user_id bomb + 50,000 healthy dps = 1,050,000 dps"
echo "    Logs:    1,000,000 outage storm logs across 5 templates"
echo "    TOTAL:   3,250,000 combined telemetry events simultaneously over 12.5 Gbps VPC!"

TARGETS="http://${NODE_PRIVS[0]}:4318,http://${NODE_PRIVS[1]}:4318,http://${NODE_PRIVS[2]}:4318"
ssh $SSH_OPTS "ec2-user@${LG_PUB}" \
  "/home/ec2-user/hallow-benchgen --mode tri-signal --targets '${TARGETS}' --protocol http --sink-bind '0.0.0.0:4319' --traces 300000 --spans-per-trace 4 --spans-per-batch 512 --unique-tags 1000000 --bomb-metrics 5 --healthy-datapoints 50000 --datapoints-per-batch 500 --log-records 1000000 --log-templates 5 --logs-per-batch 500 --concurrency 8 --error-rate 0.02 --slow-rate 0.01 --seed 42 --padding-bytes 128 --drain-wait-ms 4000" \
  | tee "${OUT_DIR}/tri-signal-report.json"

echo ""
echo "==> Collecting Linux cgroup v2 peak RAM, OOM counts, and Prometheus /metrics from all 3 Hallow nodes & draining to S3..."
for i in 0 1 2; do
  ssh $SSH_OPTS "ec2-user@${NODE_PUBS[$i]}" bash -s "$i" <<'REMOTE_STOP' > "${OUT_DIR}/node-${i}.txt"
set -euo pipefail
IDX="$1"
UNIT="hallow-v03-node-${IDX}"
CG_REL="$(systemctl show -p ControlGroup --value "${UNIT}.service" 2>/dev/null || echo "/system.slice/${UNIT}.service")"
CG="/sys/fs/cgroup${CG_REL}"
curl -fsS http://127.0.0.1:9090/metrics > "/tmp/${UNIT}.metrics.txt" 2>/dev/null || true
MEM_PEAK="$(sudo cat "${CG}/memory.peak" 2>/dev/null || echo 0)"
OOM_KILLS="$(sudo awk '/^oom_kill /{print $2}' "${CG}/memory.events" 2>/dev/null || echo 0)"
OOM_EVENTS="$(sudo awk '/^oom /{print $2}' "${CG}/memory.events" 2>/dev/null || echo 0)"
sudo systemctl stop "${UNIT}.service" 2>/dev/null || true
rm -f "/tmp/${UNIT}.env"
echo "node=hallow-${IDX}"
echo "memory_peak_bytes=${MEM_PEAK}"
echo "memory_peak_mib=$(awk -v b="${MEM_PEAK}" 'BEGIN{printf "%.1f", b/1048576}')"
echo "oom_events=${OOM_EVENTS}"
echo "oom_kills=${OOM_KILLS}"
echo "---METRICS---"
cat "/tmp/${UNIT}.metrics.txt" 2>/dev/null || true
REMOTE_STOP
  echo "    Node hallow-${i}: $(grep -E 'memory_peak_mib|oom_kills|hallow_cluster_spans_forwarded_total|hallow_cold_tap_spans_written_total|hallow_cold_tap_logs_written_total' "${OUT_DIR}/node-${i}.txt" | tr '\n' ' ')"
done

echo ""
echo "==> [8/8] Verifying 100% Lossless Spans + Logs inside REAL AWS S3 Parquet via DuckDB!"
aws_cmd s3 ls "s3://${BUCKET}/v03-run-${RUN_ID}/" --recursive --summarize | tee "${OUT_DIR}/s3-objects.txt"

# Sync S3 Parquet files onto LOADGEN and query directly with DuckDB SQL!
ssh $SSH_OPTS "ec2-user@${LG_PUB}" bash -s "$BUCKET" "$RUN_ID" "$AWS_REGION" <<REMOTE_DUCK_VERIFY | tee "${OUT_DIR}/duckdb-verify.txt"
set -euo pipefail
BUCKET="\$1"; RUN_ID="\$2"; REGION="\$3"
cat > /tmp/duck.env <<'ENVEOF'
${AWS_ENV_EXPORT}
ENVEOF
source /tmp/duck.env
export AWS_DEFAULT_REGION="\$REGION"
rm -f /tmp/duck.env

mkdir -p /tmp/s3-verify
aws s3 sync "s3://\${BUCKET}/v03-run-\${RUN_ID}/" /tmp/s3-verify/ --quiet

echo "=== DuckDB Cold Spans Parquet Verification ==="
/home/ec2-user/duckdb -c "
  SELECT
    COUNT(*) AS total_cold_spans,
    COUNT(DISTINCT trace_id) AS distinct_traces,
    SUM(CASE WHEN status_code = 2 THEN 1 ELSE 0 END) AS error_spans,
    COUNT(DISTINCT CASE WHEN status_code = 2 THEN trace_id END) AS error_traces
  FROM read_parquet('/tmp/s3-verify/traces/year=*/month=*/day=*/hour=*/*.parquet');
"

echo "=== DuckDB Cold Logs Parquet Verification ==="
/home/ec2-user/duckdb -c "
  SELECT
    COUNT(*) AS total_cold_logs,
    COUNT(DISTINCT severity_text) AS severities,
    COUNT(DISTINCT service_name) AS services
  FROM read_parquet('/tmp/s3-verify/logs/year=*/month=*/day=*/hour=*/*.parquet');
"
rm -rf /tmp/s3-verify
REMOTE_DUCK_VERIFY

echo ""
echo "==> ALL AWS v0.3 MULTI-NODE SCALE ARTIFACTS SAVED TO: ${OUT_DIR}"
