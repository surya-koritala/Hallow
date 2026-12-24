#!/usr/bin/env bash
# Reproducible AWS EC2 (2x c7g.2xlarge Graviton3, Amazon Linux 2023 ARM64, 12.5 Gbps VPC)
# 3-Way Transform, PII Redaction & Enrichment Shootout:
#   1. Hallow v0.7.0 (HEAD: compiled zero-alloc bytecode VM, single-pass regex-automata PII + NIST FF1,
#      flat-arena CSV/IOC lookups, OCSF preset, adaptive log-shard spillover)
#   2. Official Vector v0.64.0 (native Linux ARM64, OTLP HTTP source, VRL remap + CSV enrichment_table + HTTP sink)
#   3. Official Cribl Stream v4.21.2 (native Linux ARM64, 6 V8 workers, OTLP source + JSON/Mask/Lookup/Eval pipeline + OTLP sink)
#   + Matrix 5 Tri-Signal 3.1M-event re-verification (v0.7.0 vs v0.6.0 baseline)
#
# Usage:
#   AWS_REGION=us-east-1 ./benchmarks/aws/run_v07_transform_shootout.sh
#   (optionally set AWS_PROFILE=<your-profile> if not using default credentials)
#
# Strictly tears down ALL temporary AWS resources (EC2, SG, KeyPair) on EXIT.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT_DIR"

AWS_PROFILE="${AWS_PROFILE:-}"
AWS_REGION="${AWS_REGION:-us-east-1}"
INSTANCE_TYPE="${INSTANCE_TYPE:-c7g.2xlarge}"
VECTOR_VER="0.64.0"
RUN_ID="$(date +%s)"
OUT_DIR="$ROOT_DIR/benchmarks/results/aws-v07-${RUN_ID}"
mkdir -p "$OUT_DIR"

aws_cmd() {
  if [ -n "$AWS_PROFILE" ]; then
    aws --profile "$AWS_PROFILE" --region "$AWS_REGION" "$@"
  else
    aws --region "$AWS_REGION" "$@"
  fi
}

KEY_NAME="hallow-v07-${RUN_ID}"
KEY_FILE="/tmp/${KEY_NAME}.pem"
SG_NAME="hallow-v07-sg-${RUN_ID}"
SRC_V07_TAR="/tmp/hallow-v07-${RUN_ID}.tar.gz"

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
  rm -f "$KEY_FILE" "${KEY_FILE}.pub" "$SRC_V07_TAR"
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
echo "    VPC=${VPC_ID} Subnet=${SUBNET_ID} AMI=${AMI_ID} Type=${INSTANCE_TYPE}"

echo "==> [2/7] Creating ephemeral SSH key & locked-down Security Group"
ssh-keygen -t ed25519 -N "" -f "$KEY_FILE" -q
chmod 600 "$KEY_FILE"
aws_cmd ec2 import-key-pair --key-name "$KEY_NAME" --public-key-material "fileb://${KEY_FILE}.pub" >/dev/null
CREATED_KEY=1

SG_ID="$(aws_cmd ec2 create-security-group --group-name "$SG_NAME" --description "Temp Hallow v0.7 transform shootout SG ${RUN_ID}" --vpc-id "$VPC_ID" --query 'GroupId' --output text)"
aws_cmd ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 22 --cidr "$MY_IP" >/dev/null
aws_cmd ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 0-65535 --source-group "$SG_ID" >/dev/null

echo "==> [3/7] Launching 2x ${INSTANCE_TYPE} (hallow-sut + hallow-loadgen) in same subnet"
SUT_ID="$(aws_cmd ec2 run-instances \
  --image-id "$AMI_ID" --instance-type "$INSTANCE_TYPE" \
  --key-name "$KEY_NAME" --security-group-ids "$SG_ID" --subnet-id "$SUBNET_ID" \
  --associate-public-ip-address \
  --block-device-mappings '[{"DeviceName":"/dev/xvda","Ebs":{"VolumeSize":32,"VolumeType":"gp3","DeleteOnTermination":true}}]' \
  --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=hallow-v07-sut-${RUN_ID}},{Key=Project,Value=Hallow},{Key=RunId,Value=${RUN_ID}}]" \
  --query 'Instances[0].InstanceId' --output text)"

LG_ID="$(aws_cmd ec2 run-instances \
  --image-id "$AMI_ID" --instance-type "$INSTANCE_TYPE" \
  --key-name "$KEY_NAME" --security-group-ids "$SG_ID" --subnet-id "$SUBNET_ID" \
  --associate-public-ip-address \
  --block-device-mappings '[{"DeviceName":"/dev/xvda","Ebs":{"VolumeSize":16,"VolumeType":"gp3","DeleteOnTermination":true}}]' \
  --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=hallow-v07-lg-${RUN_ID}},{Key=Project,Value=Hallow},{Key=RunId,Value=${RUN_ID}}]" \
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

echo "==> [4/7] Waiting for SSH & uploading Hallow v0.7.0 (HEAD) archive"
wait_ssh "$SUT_PUB"
wait_ssh "$LG_PUB"
git archive --format=tar.gz -o "$SRC_V07_TAR" HEAD
scp $SSH_OPTS -q "$SRC_V07_TAR" "ec2-user@${SUT_PUB}:/tmp/hallow-v07.tar.gz"

echo "==> [5/7] Building Hallow v0.7.0 + downloading ARM64 Vector v${VECTOR_VER} & Cribl Stream"
ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash -s "$VECTOR_VER" <<'REMOTE_BUILD' | tee "${OUT_DIR}/env-meta.txt"
set -euo pipefail
VECTOR_VER="$1"
sudo dnf install -y -q gcc gcc-c++ cmake make perl-FindBin perl-IPC-Cmd tar gzip nmap-ncat python3 >/dev/null
if ! command -v cargo >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain 1.97.1 -q
fi
source "$HOME/.cargo/env"

mkdir -p "$HOME/hallow-v07" "$HOME/vector-pkg" "$HOME/cribl-pkg" "$HOME/bench-data"
tar -xzf /tmp/hallow-v07.tar.gz -C "$HOME/hallow-v07"

# Create shared identical assets.csv & ioc.csv lookup tables for all 3 engines
cat > "$HOME/bench-data/assets.csv" <<'EOF'
host,team,tier
web-01,payments,1
web-02,checkout,1
web-03,billing,1
web-04,search,2
web-05,catalog,2
web-06,cart,1
web-07,shipping,2
web-08,fraud,1
web-09,ledger,1
web-10,identity,2
EOF

cat > "$HOME/bench-data/ioc.csv" <<'EOF'
indicator,severity,category
198.51.100.0/25,critical,c2
198.51.100.128/25,high,scanner
evil.example.com,critical,phishing
EOF

# Download official native Linux ARM64 Vector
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

# Download official native Linux ARM64 Cribl Stream
(
  cd "$HOME/cribl-pkg"
  CRIBL_URL="$(curl -fsSL https://cdn.cribl.io/dl/latest-arm64 | tr -d '[:space:]')"
  echo "CRIBL_URL=${CRIBL_URL}" > cribl.meta
  curl -fsSL -o cribl.tgz "$CRIBL_URL"
  tar -xzf cribl.tgz -C "$HOME"
) &
CRIBL_PID=$!

# Build Hallow v0.7.0 release binaries
cd "$HOME/hallow-v07"
cargo build --release --quiet

wait "$VEC_PID"
wait "$CRIBL_PID"

echo "BUILD_DONE"
echo "UNAME=$(uname -a)"
echo "CPU=$(lscpu | awk -F: '/Model name|CPU\(s\):/{gsub(/^ +/,"",$2); printf "%s ", $2}')"
echo "HALLOW_V07_BYTES=$(stat -c%s "$HOME/hallow-v07/target/release/hallow")"
echo "VECTOR_BYTES=$(stat -c%s "$HOME/vector-pkg/vector-bin")"
echo "VECTOR_VER=$("$HOME/vector-pkg/vector-bin" --version)"
cat "$HOME/cribl-pkg/cribl.meta"
echo "CRIBL_TARBALL_BYTES=$(stat -c%s "$HOME/cribl-pkg/cribl.tgz")"
echo "CRIBL_UNPACKED_BYTES=$(du -sb "$HOME/cribl" | awk '{print $1}')"
echo "CRIBL_VER=$("$HOME/cribl/bin/cribl" version 2>&1 | head -n 3 | tr '\n' ' ')"
REMOTE_BUILD

echo "==> [6/7] Copying hallow-benchgen to LOADGEN & configuring identical pipelines on Hallow, Vector & Cribl"
scp $SSH_OPTS -q "ec2-user@${SUT_PUB}:/home/ec2-user/hallow-v07/target/release/hallow-benchgen" "/tmp/hallow-benchgen-v07-${RUN_ID}"
scp $SSH_OPTS -q "/tmp/hallow-benchgen-v07-${RUN_ID}" "ec2-user@${LG_PUB}:/home/ec2-user/hallow-benchgen"
rm -f "/tmp/hallow-benchgen-v07-${RUN_ID}"
ssh -n $SSH_OPTS "ec2-user@${LG_PUB}" "chmod +x /home/ec2-user/hallow-benchgen"

# Configure Cribl Stream's security transform pipeline + CSV lookup table
ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash -s "$LG_PRIV" <<'CONFIG_ALL' | tee "${OUT_DIR}/setup.log"
set -euo pipefail
LG_PRIV="$1"
export CRIBL_HOME="$HOME/cribl"

# ---- 1. Cribl Stream Config ----
mkdir -p "$CRIBL_HOME/local/cribl/pipelines/sec_ocsf" "$CRIBL_HOME/local/cribl/lookups"
cp "$HOME/bench-data/assets.csv" "$CRIBL_HOME/local/cribl/lookups/assets.csv"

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
EOF

cat > "$CRIBL_HOME/local/cribl/outputs.yml" <<EOF
outputs:
  otlp_sink_grpc:
    type: open_telemetry
    disabled: false
    endpoint: "${LG_PRIV}:4319"
    protocol: grpc
    otlpVersion: "1.3.1"
    compress: none
    concurrency: 16
    maxPayloadSizeKB: 4096
    timeoutSec: 15
    onBackpressure: block
    tls:
      disabled: true
EOF

cat > "$CRIBL_HOME/local/cribl/pipelines/sec_ocsf/conf.yml" <<'EOF'
output: default
streamtags: []
groups: {}
asyncFuncTimeout: 1000
functions:
  - id: drop
    filter: "resource && resource.attributes && resource.attributes['service.name'] === 'healthz'"
    disabled: false
    conf: {}
  - id: serde
    filter: "true"
    disabled: false
    conf:
      mode: extract
      type: json
      srcField: body
  - id: mask
    filter: "true"
    disabled: false
    conf:
      rules:
        - matchRegex: "/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}/g"
          replaceExpr: "'[REDACTED_EMAIL]'"
        - matchRegex: "/\\b\\d{4}[- ]?\\d{4}[- ]?\\d{4}[- ]?\\d{4}\\b/g"
          replaceExpr: "'[REDACTED_PAN]'"
      fields:
        - body
        - user
        - card
  - id: lookup
    filter: "true"
    disabled: false
    conf:
      file: assets.csv
      matchMode: exact
      matchType: first
      reloadPeriodSec: -1
      inFields:
        - eventField: host
          lookupField: host
      outFields:
        - lookupField: team
          eventField: asset.team
        - lookupField: tier
          eventField: asset.tier
  - id: eval
    filter: "true"
    disabled: false
    conf:
      add:
        - name: src_endpoint.ip
          value: "src_ip"
        - name: http_response.code
          value: "status"
        - name: metadata.product.name
          value: "'cribl'"
      remove:
        - debug_blob
        - src_ip
        - status
EOF

cat > "$CRIBL_HOME/local/cribl/pipelines/route.yml" <<'EOF'
id: default
groups: {}
routes:
  - id: sec_transform_route
    name: Security Transform Shootout Route
    disabled: false
    final: true
    filter: "true"
    pipeline: sec_ocsf
    output: otlp_sink_grpc
    enableOutputExpression: false
EOF

# ---- 2. Vector v0.64.0 Config (identical 6-step security pipeline!) ----
cat > "$HOME/vector-sec.toml" <<EOF
[enrichment_tables.assets]
type = "file"
[enrichment_tables.assets.file]
path = "/home/ec2-user/bench-data/assets.csv"
encoding.type = "csv"

[sources.otlp_in]
type = "opentelemetry"
grpc.address = "0.0.0.0:4317"
http.address = "0.0.0.0:4318"
use_otlp_decoding = false

[transforms.drop_healthz]
type = "filter"
inputs = ["otlp_in.logs"]
condition = '.resources."service.name" != "healthz"'

[transforms.sec_ocsf]
type = "remap"
inputs = ["drop_healthz"]
source = '''
raw_body = string(.message) ?? ""
parsed, err = parse_json(raw_body)
if err == null && is_object(parsed) {
  . = merge!(., parsed)
}
.message = replace(raw_body, r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}', "[REDACTED_EMAIL]")
.message = replace(string!(.message), r'\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b', "[REDACTED_PAN]")
if exists(.user) {
  .user = replace(string!(.user), r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}', "[REDACTED_EMAIL]")
}
if exists(.card) {
  .card = replace(string!(.card), r'\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b', "[REDACTED_PAN]")
}
if exists(.host) {
  row, lerr = get_enrichment_table_record("assets", { "host": string!(.host) })
  if lerr == null {
    .asset.team = row.team
    .asset.tier = row.tier
  }
}
if exists(.src_ip) {
  .src_endpoint.ip = del(.src_ip)
}
if exists(.status) {
  .http_response.code = del(.status)
}
del(.debug_blob)
.metadata.product.name = "vector"
'''

[sinks.bench_sink]
type = "http"
inputs = ["sec_ocsf"]
uri = "http://${LG_PRIV}:4319/v1/logs"
compression = "none"
encoding.codec = "json"
batch.max_events = 500
batch.timeout_secs = 0.1
request.concurrency = "adaptive"
EOF

# Validate Vector config up front!
"$HOME/vector-pkg/vector-bin" validate --no-environment "$HOME/vector-sec.toml"
echo "VECTOR_CONFIG_VALID=true"

# ---- 3. Hallow v0.7.0 Configs (M1/M2 parity Mask, M3 FF1+IOC+Drain, M4 Tri-Signal) ----
cat > "$HOME/hallow-sec-mask.toml" <<EOF
[ingress]
grpc_addr = "0.0.0.0:4317"
http_addr = "0.0.0.0:4318"
admin_addr = "0.0.0.0:9090"
max_request_bytes = "16MiB"
max_decompressed_bytes = "64MiB"
ingest_queue_capacity = 4096
max_ingest_queue_bytes = "64MiB"
engine_shards = 0
reuse_port = true
pin_shard_cores = true

[arena]
max_trace_mem = "64MiB"
decision_wait = "500ms"

[red_metrics]
enabled = false

[hot_export]
endpoint = "http://${LG_PRIV}:4319"
protocol = "http"
batch_max_spans = 2048
flush_interval = "50ms"
timeout = "10s"
queue_capacity = 4096
max_retries = 5

[logs]
enabled = false
batch_max_records = 500
fold_window = "500ms"

[cold_tap]
enabled = false

[pii]
enabled = true
default_action = "mask"

[lookups]
[[lookups.csv]]
name = "assets"
path = "/home/ec2-user/bench-data/assets.csv"
key_column = "host"

[pipelines]
enabled = true

[[pipelines.routes]]
name = "drop-healthz"
filter = 'service == "healthz"'
pipeline = "dropper"

[[pipelines.routes]]
name = "sec-ocsf"
filter = 'service == "edge-gw"'
pipeline = "sec-pipe"

[[pipelines.pipelines]]
name = "dropper"
steps = [{ type = "drop_event" }]

[[pipelines.pipelines]]
name = "sec-pipe"
steps = [
  { type = "parse_json" },
  { type = "redact_pii" },
  { type = "enrich_csv", table = "assets", match_field = "host", prefix = "asset." },
  { type = "drop_fields", fields = ["debug_blob"] },
  { type = "normalize_schema", schema = "ocsf" }
]
EOF

cat > "$HOME/hallow-sec-ff1-drain.toml" <<EOF
[ingress]
grpc_addr = "0.0.0.0:4317"
http_addr = "0.0.0.0:4318"
admin_addr = "0.0.0.0:9090"
max_request_bytes = "16MiB"
max_decompressed_bytes = "64MiB"
ingest_queue_capacity = 4096
max_ingest_queue_bytes = "64MiB"
engine_shards = 0
reuse_port = true
pin_shard_cores = true

[arena]
max_trace_mem = "64MiB"
decision_wait = "500ms"

[red_metrics]
enabled = false

[hot_export]
endpoint = "http://${LG_PRIV}:4319"
protocol = "http"
batch_max_spans = 2048
flush_interval = "50ms"
timeout = "10s"
queue_capacity = 4096
max_retries = 5

[logs]
enabled = true
max_templates = 4096
batch_max_records = 500
fold_window = "500ms"

[cold_tap]
enabled = false

[pii]
enabled = true
default_action = "ff1_encrypt"
ff1_key_hex = "2B7E151628AED2A6ABF7158809CF4F3C"

[lookups]
[[lookups.csv]]
name = "assets"
path = "/home/ec2-user/bench-data/assets.csv"
key_column = "host"
[[lookups.ioc]]
name = "threat"
path = "/home/ec2-user/bench-data/ioc.csv"

[pipelines]
enabled = true

[[pipelines.routes]]
name = "drop-healthz"
filter = 'service == "healthz"'
pipeline = "dropper"

[[pipelines.routes]]
name = "sec-ocsf"
filter = 'service == "edge-gw"'
pipeline = "sec-pipe"

[[pipelines.pipelines]]
name = "dropper"
steps = [{ type = "drop_event" }]

[[pipelines.pipelines]]
name = "sec-pipe"
steps = [
  { type = "parse_json" },
  { type = "redact_pii" },
  { type = "enrich_csv", table = "assets", match_field = "host", prefix = "asset." },
  { type = "enrich_ioc", table = "threat", field = "src_ip" },
  { type = "drop_fields", fields = ["debug_blob"] },
  { type = "normalize_schema", schema = "ocsf" },
  { type = "serialize_json" }
]
EOF

cat > "$HOME/hallow-trisig.toml" <<EOF
[ingress]
grpc_addr = "0.0.0.0:4317"
http_addr = "0.0.0.0:4318"
admin_addr = "0.0.0.0:9090"
max_request_bytes = "16MiB"
max_decompressed_bytes = "64MiB"
ingest_queue_capacity = 4096
max_ingest_queue_bytes = "64MiB"
engine_shards = 0
reuse_port = true
pin_shard_cores = true

[arena]
max_trace_mem = "512MiB"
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
protocol = "http"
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

"$HOME/hallow-v07/target/release/hallow" validate -c "$HOME/hallow-sec-mask.toml"
"$HOME/hallow-v07/target/release/hallow" validate -c "$HOME/hallow-sec-ff1-drain.toml"
"$HOME/hallow-v07/target/release/hallow" validate -c "$HOME/hallow-trisig.toml"
echo "HALLOW_CONFIGS_VALID=true"
CONFIG_ALL

run_transform_case() {
  local sut="$1"        # hallow-mask | hallow-ff1 | vector | cribl
  local label="$2"
  local records="$3"
  local mem_max="$4"    # 4G | 512M | 14G
  local drain_ms="${5:-3000}"

  echo ""
  echo "========================================================================"
  echo "==> CASE [${sut} / ${label}] records=${records} mem=${mem_max}"
  echo "========================================================================"

  ssh $SSH_OPTS "ec2-user@${SUT_PUB}" "bash -s '$sut' '$label' '$mem_max'" <<'REMOTE_START'
set -euo pipefail
SUT="$1"; LABEL="$2"; MEM_MAX="$3"
UNIT="bench-${SUT}-${LABEL}"
sudo systemctl stop "${UNIT}.service" 2>/dev/null || true
sudo systemctl reset-failed "${UNIT}.service" 2>/dev/null || true
rm -f "/tmp/${UNIT}.log"

if [ "$SUT" = "hallow-mask" ] || [ "$SUT" = "hallow-ff1" ]; then
  CFG="$HOME/hallow-sec-mask.toml"
  [ "$SUT" = "hallow-ff1" ] && CFG="$HOME/hallow-sec-ff1-drain.toml"
  sudo systemd-run --unit="$UNIT" \
    -p "MemoryMax=${MEM_MAX}" -p "MemorySwapMax=0" -p "LimitNOFILE=65536" \
    -p "StandardOutput=file:/tmp/${UNIT}.log" -p "StandardError=file:/tmp/${UNIT}.log" \
    "$HOME/hallow-v07/target/release/hallow" run -c "$CFG"
  for _ in $(seq 1 100); do
    if grep -q "listening" "/tmp/${UNIT}.log" 2>/dev/null; then break; fi
    sleep 0.05
  done
elif [ "$SUT" = "vector" ]; then
  sudo systemd-run --unit="$UNIT" \
    -p "MemoryMax=${MEM_MAX}" -p "MemorySwapMax=0" -p "LimitNOFILE=65536" \
    -p "StandardOutput=file:/tmp/${UNIT}.log" -p "StandardError=file:/tmp/${UNIT}.log" \
    "$HOME/vector-pkg/vector-bin" --config "$HOME/vector-sec.toml"
  for _ in $(seq 1 120); do
    if nc -z 127.0.0.1 4318 2>/dev/null; then sleep 0.2; break; fi
    sleep 0.1
  done
elif [ "$SUT" = "cribl" ]; then
  sudo pkill -9 -f "/home/ec2-user/cribl/bin/" 2>/dev/null || true
  sleep 1
  sudo systemd-run --unit="$UNIT" \
    -p "Type=forking" -p "User=ec2-user" -p "LimitNOFILE=65536" \
    -p "MemoryMax=${MEM_MAX}" -p "MemorySwapMax=0" \
    -p "Environment=CRIBL_HOME=/home/ec2-user/cribl" \
    /home/ec2-user/cribl/bin/cribl start
  for _ in $(seq 1 160); do
    if nc -z 127.0.0.1 4318 2>/dev/null; then sleep 2; break; fi
    sleep 0.25
  done
fi
REMOTE_START

  # Run transform-logs workload from LOADGEN
  ssh -n $SSH_OPTS "ec2-user@${LG_PUB}" \
    "/home/ec2-user/hallow-benchgen --mode transform-logs --target http://${SUT_PRIV}:4318 --protocol http --sink-bind 0.0.0.0:4319 --log-records ${records} --logs-per-batch 500 --concurrency 16 --drain-wait-ms ${drain_ms}" \
    > "${OUT_DIR}/${sut}-${label}.json" || echo '{"error":"benchgen_failed"}' > "${OUT_DIR}/${sut}-${label}.json"

  # Collect cgroup v2 stats & cleanly stop unit
  ssh $SSH_OPTS "ec2-user@${SUT_PUB}" "bash -s '$sut' '$label'" <<'REMOTE_STOP' > "${OUT_DIR}/${sut}-${label}.cgroup.txt"
set -euo pipefail
SUT="$1"; LABEL="$2"
UNIT="bench-${SUT}-${LABEL}"
CG="/sys/fs/cgroup/system.slice/${UNIT}.service"
echo "UNIT=${UNIT}"
echo "ACTIVE=$(systemctl is-active "${UNIT}.service" 2>/dev/null || true)"
echo "RESULT=$(systemctl show -p Result --value "${UNIT}.service" 2>/dev/null || true)"
[ -f "${CG}/memory.peak" ] && echo "MEMORY_PEAK_BYTES=$(cat "${CG}/memory.peak")" || echo "MEMORY_PEAK_BYTES=0"
[ -f "${CG}/memory.events" ] && sed 's/^/MEM_EVENT_/' "${CG}/memory.events" || true
[ -f "${CG}/cpu.stat" ] && sed 's/^/CPU_/' "${CG}/cpu.stat" || true
if [ "$SUT" = "hallow-mask" ] || [ "$SUT" = "hallow-ff1" ]; then
  curl -fsS http://127.0.0.1:9090/metrics 2>/dev/null | grep -E "^hallow_(pii|lookup|pipeline|logs)_" || true
fi
sudo systemctl stop "${UNIT}.service" 2>/dev/null || true
if [ "$SUT" = "cribl" ]; then
  sudo pkill -9 -f "/home/ec2-user/cribl/bin/" 2>/dev/null || true
fi
sleep 1
REMOTE_STOP

  cat "${OUT_DIR}/${sut}-${label}.json"
  grep -E "ACTIVE=|RESULT=|MEMORY_PEAK_BYTES=|MEM_EVENT_oom_kill|CPU_usage_usec" "${OUT_DIR}/${sut}-${label}.cgroup.txt" || true
}

echo "==> [7/7] Executing 3-way probe verification + timed shootout matrix"

# 0. Correctness probes (2,000 records each) proving 100% delivery + 0 PII leaks before timed runs!
run_transform_case hallow-mask "probe" 2000 "4G" 1500
run_transform_case vector      "probe" 2000 "4G" 1500
run_transform_case cribl       "probe" 2000 "14G" 2500

# M1: 3-Way Security Transform Shootout (500,000 JSON OTLP logs, generous RAM)
run_transform_case hallow-mask "m1-500k-4g"  500000 "4G"  5000
run_transform_case vector      "m1-500k-4g"  500000 "4G"  8000
run_transform_case cribl       "m1-500k-14g" 500000 "14G" 12000

# M1b: Sustained 1,000,000 JSON OTLP Logs Rust-vs-Rust Shootout (Hallow vs Vector)
run_transform_case hallow-mask "m1b-1m-4g"  1000000 "4G"  6000
run_transform_case vector      "m1b-1m-4g"  1000000 "4G"  10000

# M2: Strict 512 MiB Container Cgroup Limit (Hallow vs Vector — Cribl OOMs at boot under 512M)
run_transform_case hallow-mask "m2-500k-512m" 500000 "512M" 5000
run_transform_case vector      "m2-500k-512m" 500000 "512M" 8000

# M3: Hallow Unique Stack (NIST FF1 FPE + Threat-Intel IOC + OCSF + Drain Auto-Folding at 512M)
run_transform_case hallow-ff1  "m3-500k-ff1-drain-512m" 500000 "512M" 5000

# M4: Matrix 5 Tri-Signal 3.1M-Event Re-Verification (testing adaptive log-shard spillover + separate budgets!)
echo ""
echo "========================================================================"
echo "==> CASE [hallow-v07 / m4-trisig-3.1m-none] 1M spans + 2M logs + 100k metrics"
echo "========================================================================"
ssh -n $SSH_OPTS "ec2-user@${SUT_PUB}" "sudo systemctl stop bench-trisig.service 2>/dev/null || true; sudo systemd-run --unit=bench-trisig -p MemoryMax=4G -p MemorySwapMax=0 -p LimitNOFILE=65536 -p StandardOutput=file:/tmp/bench-trisig.log -p StandardError=file:/tmp/bench-trisig.log /home/ec2-user/hallow-v07/target/release/hallow run -c /home/ec2-user/hallow-trisig.toml && for i in \$(seq 1 100); do grep -q listening /tmp/bench-trisig.log 2>/dev/null && break; sleep 0.05; done"
ssh -n $SSH_OPTS "ec2-user@${LG_PUB}" \
  "/home/ec2-user/hallow-benchgen --mode tri-signal --target http://${SUT_PRIV}:4318 --protocol http --compression none --sink-bind 0.0.0.0:4319 --traces 250000 --spans-per-trace 4 --spans-per-batch 512 --unique-tags 100000 --bomb-metrics 5 --healthy-datapoints 10000 --datapoints-per-batch 500 --log-records 2000000 --log-templates 5 --logs-per-batch 500 --concurrency 8 --error-rate 0.02 --slow-rate 0.01 --seed 42 --padding-bytes 128 --drain-wait-ms 3000" \
  > "${OUT_DIR}/hallow-v07-m4-trisig-none.json"
ssh -n $SSH_OPTS "ec2-user@${SUT_PUB}" "cat /sys/fs/cgroup/system.slice/bench-trisig.service/memory.peak | awk '{print \"MEMORY_PEAK_BYTES=\"\$1}'; cat /sys/fs/cgroup/system.slice/bench-trisig.service/cpu.stat; sudo systemctl stop bench-trisig.service 2>/dev/null || true" > "${OUT_DIR}/hallow-v07-m4-trisig-none.cgroup.txt"
cat "${OUT_DIR}/hallow-v07-m4-trisig-none.json"
cat "${OUT_DIR}/hallow-v07-m4-trisig-none.cgroup.txt"

echo ""
echo "==> ALL BENCHMARK ARTIFACTS SAVED TO: ${OUT_DIR}"
