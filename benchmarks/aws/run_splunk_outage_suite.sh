#!/usr/bin/env bash
# ==============================================================================
# Hallow Task 7 — Real Splunk Enterprise 6-Case Outage & Durability Benchmark
#                 (Hallow vs. Vector vs. Cribl Stream)
# ==============================================================================
#
# Tests all 6 required failure scenarios against a REAL Splunk Enterprise
# container (`splunk/splunk:latest`, linux/amd64 on dedicated x86_64 EC2) with
# continuous traffic flowing before, during, and after every 10-minute outage:
#
#   1. splunk_stopped              : `docker stop splunk` for OUTAGE_SECS (600s)
#   2. splunk_frozen               : `docker pause splunk` (requests hang) for 600s
#   3. indexers_blocked_503        : raise Splunk `minFreeSpace` so HEC returns HTTP 503
#   4. splunk_stopped_router_kill9 : `docker stop splunk` + `kill -9` router mid-outage
#                                    with traffic still flowing continuously
#   5a. splunk_kill9_ack_off       : `docker kill -s SIGKILL splunk` right after 200s (ACK OFF)
#   5b. splunk_kill9_ack_on        : `docker kill -s SIGKILL splunk` right after 200s (ACK ON)
#   6. spool_overflow              : 600s outage exceeding an 8 MiB disk spool cap
#
# SPLUNK ENTERPRISE LICENSE & TRIAL NOTES:
#   - Official `splunk/splunk` image supports linux/amd64 (x86_64) ONLY.
#     Therefore SPLUNK runs on an x86_64 EC2 instance (default: c7i.2xlarge).
#   - Splunk Enterprise Trial has a 500 MB/day indexing limit. To avoid trial
#     license search lockouts across all 3 tools, each tool runs against a fresh
#     Splunk Enterprise container at a paced steady stream (~200 ev/s * ~250 B =
#     ~50 KB/s = ~3 MB/min => ~180 MB total across 6 cases per router < 500 MB/day).
#   - Requires explicit user opt-in: `ACCEPT_SPLUNK_EULA=yes`.
#
# Usage (ONLY after explicit approval of Splunk license + AWS instance cost):
#   ACCEPT_SPLUNK_EULA=yes ./benchmarks/aws/run_splunk_outage_suite.sh
#
# Optional overrides:
#   AWS_REGION=us-east-2
#   AWS_PROFILE=<your-profile>
#   SPLUNK_INSTANCE_TYPE=c7i.2xlarge   # MUST be x86_64 for splunk/splunk
#   SUT_INSTANCE_TYPE=c7g.2xlarge
#   LOADGEN_INSTANCE_TYPE=c7g.2xlarge
#   OUTAGE_SECS=600                    # 10 minutes per outage (default)
#   WARMUP_SECS=30
#   POST_RECOVERY_SECS=30
#   EVENTS_PER_SEC=200                 # ~50 KB/s (~180 MB per tool across 6 cases)
#   TOOLS="hallow vector cribl"
#   CASES="1 2 3 4 5a 5b 6"
#   VECTOR_VER=0.45.0
#   CRIBL_VER=4.11.1
#   SPLUNK_IMAGE=splunk/splunk:latest
# ==============================================================================
set -euo pipefail

if [[ "${ACCEPT_SPLUNK_EULA:-no}" != "yes" ]]; then
  echo "ERROR: Refusing to launch Splunk Enterprise without explicit EULA consent." >&2
  echo "Review Splunk General Terms and re-run with: ACCEPT_SPLUNK_EULA=yes $0" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
GIT_COMMIT="$(git -C "${REPO_ROOT}" rev-parse --short HEAD 2>/dev/null || echo unknown)"
RUN_TS="$(date -u +%Y%m%dT%H%M%SZ)"

AWS_REGION="${AWS_REGION:-us-east-2}"
AWS_CMD=(aws --region "${AWS_REGION}")
if [[ -n "${AWS_PROFILE:-}" ]]; then
  AWS_CMD+=(--profile "${AWS_PROFILE}")
fi

SPLUNK_INSTANCE_TYPE="${SPLUNK_INSTANCE_TYPE:-c7i.2xlarge}"
SUT_INSTANCE_TYPE="${SUT_INSTANCE_TYPE:-c7g.2xlarge}"
LOADGEN_INSTANCE_TYPE="${LOADGEN_INSTANCE_TYPE:-c7g.2xlarge}"
OUTAGE_SECS="${OUTAGE_SECS:-600}"
WARMUP_SECS="${WARMUP_SECS:-30}"
POST_RECOVERY_SECS="${POST_RECOVERY_SECS:-30}"
EVENTS_PER_SEC="${EVENTS_PER_SEC:-200}"
TOOLS="${TOOLS:-hallow vector cribl}"
CASES="${CASES:-1 2 3 4 5a 5b 6}"
VECTOR_VER="${VECTOR_VER:-0.45.0}"
CRIBL_VER="${CRIBL_VER:-4.11.1}"
SPLUNK_IMAGE="${SPLUNK_IMAGE:-splunk/splunk:latest}"
SPLUNK_PASSWORD="${SPLUNK_PASSWORD:-HallowOutage2026!}"
SPLUNK_HEC_TOKEN="${SPLUNK_HEC_TOKEN:-11111111-2222-3333-4444-555555555555}"

RAW_DIR="${REPO_ROOT}/benchmarks/results/raw/splunk-outage-${RUN_TS}"
REPORT_MD="${REPO_ROOT}/benchmarks/results/task7-splunk-outage-suite.md"
mkdir -p "${RAW_DIR}"

RUN_ID="hallow-splunk-outage-${RUN_TS,,}"
KEY_NAME="${RUN_ID}-key"
KEY_FILE="${RAW_DIR}/${KEY_NAME}.pem"
SG_ID=""
INSTANCE_IDS=()

log() { echo "[$(date -u +%H:%M:%S)] $*"; }

cleanup() {
  local rc=$?
  log "==> Cleaning up ephemeral AWS resources (${RUN_ID})..."
  if [[ ${#INSTANCE_IDS[@]} -gt 0 ]]; then
    "${AWS_CMD[@]}" ec2 terminate-instances --instance-ids "${INSTANCE_IDS[@]}" >/dev/null 2>&1 || true
    "${AWS_CMD[@]}" ec2 wait instance-terminated --instance-ids "${INSTANCE_IDS[@]}" >/dev/null 2>&1 || true
  fi
  if [[ -n "${SG_ID}" ]]; then
    for _ in 1 2 3 4 5; do
      "${AWS_CMD[@]}" ec2 delete-security-group --group-id "${SG_ID}" >/dev/null 2>&1 && break || sleep 5
    done
  fi
  "${AWS_CMD[@]}" ec2 delete-key-pair --key-name "${KEY_NAME}" >/dev/null 2>&1 || true
  rm -f "${KEY_FILE}"
  log "==> AWS cleanup complete (exit=${rc})."
  exit "${rc}"
}
trap cleanup EXIT INT TERM

log "==> [1/7] Resolving AL2023 AMIs (x86_64 for Splunk, arm64 for SUT/LOADGEN) in ${AWS_REGION}"
AMI_X86="$("${AWS_CMD[@]}" ssm get-parameter --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64 --query Parameter.Value --output text)"
AMI_ARM="$("${AWS_CMD[@]}" ssm get-parameter --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64 --query Parameter.Value --output text)"
VPC_ID="$("${AWS_CMD[@]}" ec2 describe-vpcs --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text)"
SUBNET_ID="$("${AWS_CMD[@]}" ec2 describe-subnets --filters Name=vpc-id,Values="${VPC_ID}" --query 'Subnets[0].SubnetId' --output text)"
MY_IP="$(curl -fsS https://checkip.amazonaws.com | tr -d '[:space:]')"

log "==> [2/7] Creating ephemeral SSH keypair & VPC security group"
"${AWS_CMD[@]}" ec2 create-key-pair --key-name "${KEY_NAME}" --query KeyMaterial --output text > "${KEY_FILE}"
chmod 600 "${KEY_FILE}"
SG_ID="$("${AWS_CMD[@]}" ec2 create-security-group --group-name "${RUN_ID}-sg" --description "Ephemeral Hallow Task 7 Splunk outage suite" --vpc-id "${VPC_ID}" --query GroupId --output text)"
"${AWS_CMD[@]}" ec2 authorize-security-group-ingress --group-id "${SG_ID}" --protocol tcp --port 22 --cidr "${MY_IP}/32" >/dev/null
"${AWS_CMD[@]}" ec2 authorize-security-group-ingress --group-id "${SG_ID}" --protocol all --source-group "${SG_ID}" >/dev/null

launch_node() {
  local role="$1" itype="$2" ami="$3" vol_gb="$4"
  "${AWS_CMD[@]}" ec2 run-instances \
    --image-id "${ami}" \
    --instance-type "${itype}" \
    --key-name "${KEY_NAME}" \
    --security-group-ids "${SG_ID}" \
    --subnet-id "${SUBNET_ID}" \
    --block-device-mappings "[{\"DeviceName\":\"/dev/xvda\",\"Ebs\":{\"VolumeSize\":${vol_gb},\"VolumeType\":\"gp3\",\"DeleteOnTermination\":true}}]" \
    --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=${RUN_ID}-${role}},{Key=Project,Value=Hallow}]" \
    --query 'Instances[0].InstanceId' --output text
}

log "==> [3/7] Launching 3 EC2 instances: SPLUNK (${SPLUNK_INSTANCE_TYPE} x86_64), SUT (${SUT_INSTANCE_TYPE}), LOADGEN (${LOADGEN_INSTANCE_TYPE})"
SPLUNK_ID="$(launch_node splunk "${SPLUNK_INSTANCE_TYPE}" "${AMI_X86}" 60)"
SUT_ID="$(launch_node sut "${SUT_INSTANCE_TYPE}" "${AMI_ARM}" 40)"
LOADGEN_ID="$(launch_node loadgen "${LOADGEN_INSTANCE_TYPE}" "${AMI_ARM}" 20)"
INSTANCE_IDS=("${SPLUNK_ID}" "${SUT_ID}" "${LOADGEN_ID}")

"${AWS_CMD[@]}" ec2 wait instance-running --instance-ids "${INSTANCE_IDS[@]}"
get_ip() { "${AWS_CMD[@]}" ec2 describe-instances --instance-ids "$1" --query "Reservations[0].Instances[0].$2" --output text; }
SPLUNK_PUB="$(get_ip "${SPLUNK_ID}" PublicIpAddress)"
SPLUNK_PRIV="$(get_ip "${SPLUNK_ID}" PrivateIpAddress)"
SUT_PUB="$(get_ip "${SUT_ID}" PublicIpAddress)"
SUT_PRIV="$(get_ip "${SUT_ID}" PrivateIpAddress)"
LOADGEN_PUB="$(get_ip "${LOADGEN_ID}" PublicIpAddress)"

SSH_OPTS=(-i "${KEY_FILE}" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 -o ServerAliveInterval=15)
rssh() { ssh "${SSH_OPTS[@]}" "ec2-user@$1" "$2"; }

for host in "${SPLUNK_PUB}" "${SUT_PUB}" "${LOADGEN_PUB}"; do
  for _ in $(seq 1 60); do
    if rssh "${host}" "true" >/dev/null 2>&1; then break; fi
    sleep 3
  done
done

log "==> [4/7] Bootstrapping Docker on SPLUNK (x86_64), building Hallow + installing Vector/Cribl on SUT"
rssh "${SPLUNK_PUB}" "sudo dnf install -y docker jq python3 && sudo systemctl enable --now docker && sudo usermod -aG docker ec2-user && sudo docker pull ${SPLUNK_IMAGE}"

TARBALL="${RAW_DIR}/hallow-src.tar.gz"
git -C "${REPO_ROOT}" archive --format=tar.gz HEAD > "${TARBALL}"
scp "${SSH_OPTS[@]}" -q "${TARBALL}" "ec2-user@${SUT_PUB}:/home/ec2-user/hallow-src.tar.gz"
rm -f "${TARBALL}"

rssh "${SUT_PUB}" "set -euo pipefail
sudo dnf install -y gcc make pkgconfig openssl-devel tar gzip jq python3 curl
curl -fsSL https://sh.rustup.rs | sh -s -- -y --default-toolchain stable
source \"\$HOME/.cargo/env\"
mkdir -p \"\$HOME/hallow-src\" \"\$HOME/bin\" \"\$HOME/work\"
tar -xzf \"\$HOME/hallow-src.tar.gz\" -C \"\$HOME/hallow-src\"
(cd \"\$HOME/hallow-src\" && cargo build --release --bin hallow)
cp \"\$HOME/hallow-src/target/release/hallow\" \"\$HOME/bin/hallow\"
# Install Vector (arm64)
curl -fsSL \"https://packages.timber.io/vector/${VECTOR_VER}/vector-${VECTOR_VER}-aarch64-unknown-linux-gnu.tar.gz\" | tar -xz -C \"\$HOME/work\"
cp \"\$HOME/work/vector-aarch64-unknown-linux-gnu/bin/vector\" \"\$HOME/bin/vector\"
# Install Cribl Stream (arm64)
curl -fsSL \"https://cdn.cribl.io/dl/${CRIBL_VER}/cribl-${CRIBL_VER}-linux-arm64.tgz\" | tar -xz -C \"\$HOME/work\"
\"\$HOME/bin/hallow\" version
\"\$HOME/bin/vector\" --version
"

rssh "${LOADGEN_PUB}" "sudo dnf install -y python3 curl jq"

# Upload continuous HTTP JSON load generator to LOADGEN (records exact sent seq_id range,
# acked-by-router count, and failed HTTP sends while traffic flows continuously).
cat <<'PYEOF' | ssh "${SSH_OPTS[@]}" "ec2-user@${LOADGEN_PUB}" "cat > /home/ec2-user/outage_loadgen.py && chmod +x /home/ec2-user/outage_loadgen.py"
#!/usr/bin/env python3
import argparse, json, signal, sys, time, urllib.request, urllib.error

stop = False
def handle_sig(signum, frame):
    global stop
    stop = True
signal.signal(signal.SIGTERM, handle_sig)
signal.signal(signal.SIGINT, handle_sig)

p = argparse.ArgumentParser()
p.add_argument("--url", required=True)
p.add_argument("--token", default="")
p.add_argument("--tool", required=True)
p.add_argument("--case", required=True)
p.add_argument("--eps", type=float, default=200.0)
p.add_argument("--batch-size", type=int, default=20)
p.add_argument("--out", required=True)
args = p.parse_args()

interval = args.batch_size / max(args.eps, 1.0)
seq = 0
sent_events = 0
acked_events = 0
failed_batches = 0
start_ts = time.time()
headers = {"Content-Type": "application/json"}
if args.token:
    headers["Authorization"] = f"Splunk {args.token}"

while not stop:
    t0 = time.monotonic()
    lines = []
    batch_start = seq + 1
    for _ in range(args.batch_size):
        seq += 1
        ev = {
            "time": round(time.time(), 3),
            "source": "outage-loadgen",
            "sourcetype": "hallow_outage_test",
            "event": f"tool={args.tool} test_case={args.case} seq_id={seq} payload={'X'*140}",
            "fields": {
                "tool": args.tool,
                "test_case": args.case,
                "seq_id": str(seq),
            },
        }
        lines.append(json.dumps(ev, separators=(",", ":")))
    body = ("\n".join(lines) + "\n").encode("utf-8")
    sent_events += args.batch_size
    req = urllib.request.Request(args.url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            resp.read()
            if 200 <= resp.status < 300:
                acked_events += args.batch_size
            else:
                failed_batches += 1
    except Exception:
        failed_batches += 1
    dt = time.monotonic() - t0
    if dt < interval:
        time.sleep(interval - dt)

summary = {
    "tool": args.tool,
    "case": args.case,
    "duration_s": round(time.time() - start_ts, 2),
    "sent_events": sent_events,
    "acked_by_router_events": acked_events,
    "failed_batches": failed_batches,
    "max_seq_id": seq,
}
with open(args.out, "w") as f:
    json.dump(summary, f, indent=2)
print(json.dumps(summary))
PYEOF

# Upload Splunk SPL reconciliation + outage controller helper to SPLUNK node.
cat <<'PYEOF' | ssh "${SSH_OPTS[@]}" "ec2-user@${SPLUNK_PUB}" "cat > /home/ec2-user/splunk_ctrl.py && chmod +x /home/ec2-user/splunk_ctrl.py"
#!/usr/bin/env python3
import argparse, json, ssl, subprocess, sys, time, urllib.parse, urllib.request

ctx = ssl._create_unverified_context()

def splunk_api(port, user, pwd, path, data=None):
    url = f"https://127.0.0.1:{port}{path}"
    req = urllib.request.Request(url, data=data, method="POST" if data is not None else "GET")
    import base64
    auth = base64.b64encode(f"{user}:{pwd}".encode()).decode()
    req.add_header("Authorization", f"Basic {auth}")
    with urllib.request.urlopen(req, context=ctx, timeout=30) as r:
        return json.loads(r.read().decode())

def run_spl(pwd, query):
    body = urllib.parse.urlencode({"search": query, "output_mode": "json"}).encode()
    res = splunk_api(8089, "admin", pwd, "/services/search/jobs", data=body)
    sid = res["sid"]
    for _ in range(180):
        st = splunk_api(8089, "admin", pwd, f"/services/search/jobs/{sid}?output_mode=json")
        if st["entry"][0]["content"].get("isDone"):
            break
        time.sleep(1)
    out = splunk_api(8089, "admin", pwd, f"/services/search/jobs/{sid}/results?output_mode=json")
    return out.get("results", [])

p = argparse.ArgumentParser()
p.add_argument("action", choices=["query", "wait-ready", "block-disk", "unblock-disk"])
p.add_argument("--password", required=True)
p.add_argument("--tool", default="")
p.add_argument("--case", default="")
args = p.parse_args()

if args.action == "wait-ready":
    for _ in range(180):
        try:
            r = splunk_api(8089, "admin", args.password, "/services/server/info?output_mode=json")
            if r.get("entry"):
                print("SPLUNK_READY")
                sys.exit(0)
        except Exception:
            time.sleep(2)
    sys.exit(1)
elif args.action == "block-disk":
    subprocess.check_call([
        "sudo", "docker", "exec", "splunk", "bash", "-lc",
        "/opt/splunk/bin/splunk set minfreemb 99999999 -auth admin:" + args.password
    ])
elif args.action == "unblock-disk":
    subprocess.check_call([
        "sudo", "docker", "exec", "splunk", "bash", "-lc",
        "/opt/splunk/bin/splunk set minfreemb 5000 -auth admin:" + args.password
    ])
elif args.action == "query":
    q = (
        f'search index=hallow_outage "tool={args.tool}" "test_case={args.case}" '
        f'| rex "seq_id=(?<seq_num>\\d+)" '
        f'| stats count as indexed_total, dc(seq_num) as unique_seq, dc(hallow_event_id) as unique_event_id'
    )
    rows = run_spl(args.password, q)
    print(json.dumps(rows[0] if rows else {"indexed_total": "0", "unique_seq": "0", "unique_event_id": "0"}))
PYEOF

start_fresh_splunk() {
  local use_ack="$1"
  local ack_val="1"
  [[ "${use_ack}" == "false" ]] && ack_val="0"
  log "==> Starting fresh Splunk Enterprise container (useACK=${ack_val}, SPLUNK_START_ARGS=--accept-license)"
  rssh "${SPLUNK_PUB}" "set -euo pipefail
sudo docker rm -f splunk >/dev/null 2>&1 || true
sudo docker run -d --name splunk \
  -p 8000:8000 -p 8088:8088 -p 8089:8089 \
  -e SPLUNK_START_ARGS='--accept-license' \
  -e SPLUNK_GENERAL_TERMS='--accept-sgt-current-at-splunk-com' \
  -e SPLUNK_PASSWORD='${SPLUNK_PASSWORD}' \
  -e SPLUNK_HEC_TOKEN='${SPLUNK_HEC_TOKEN}' \
  ${SPLUNK_IMAGE}
python3 /home/ec2-user/splunk_ctrl.py wait-ready --password '${SPLUNK_PASSWORD}'
sudo docker exec splunk bash -lc \"
/opt/splunk/bin/splunk add index hallow_outage -auth admin:'${SPLUNK_PASSWORD}' || true
/opt/splunk/bin/splunk http-event-collector enable -uri https://127.0.0.1:8089 -enable-ssl 0 -auth admin:'${SPLUNK_PASSWORD}'
/opt/splunk/bin/splunk http-event-collector update hallow_token -uri https://127.0.0.1:8089 -index hallow_outage -indexes hallow_outage -use-ack ${ack_val} -auth admin:'${SPLUNK_PASSWORD}' || \
/opt/splunk/bin/splunk http-event-collector create hallow_token -uri https://127.0.0.1:8089 -token '${SPLUNK_HEC_TOKEN}' -index hallow_outage -indexes hallow_outage -use-ack ${ack_val} -auth admin:'${SPLUNK_PASSWORD}'
\"
"
}

write_sut_config_and_start() {
  local tool="$1" case_id="$2" ack_enabled="$3" spool_mb="$4"
  local spool_bytes=$((spool_mb * 1024 * 1024))
  rssh "${SUT_PUB}" "set -euo pipefail
pkill -9 -x hallow >/dev/null 2>&1 || true
pkill -9 -x vector >/dev/null 2>&1 || true
pkill -9 -f 'cribl' >/dev/null 2>&1 || true
rm -rf /home/ec2-user/spool /home/ec2-user/dlq
mkdir -p /home/ec2-user/spool /home/ec2-user/dlq
"
  if [[ "${tool}" == "hallow" ]]; then
    cat <<TOML | ssh "${SSH_OPTS[@]}" "ec2-user@${SUT_PUB}" "cat > /home/ec2-user/hallow-case.toml"
[ingress]
grpc_addr = "127.0.0.1:4317"
http_addr = "127.0.0.1:4318"
admin_addr = "0.0.0.0:9090"

[sources.http]
enabled = true
addr = "0.0.0.0:8088"
splunk_hec_token = "${SPLUNK_HEC_TOKEN}"

[destinations]
enabled = true

[[destinations.destinations]]
name = "splunk_enterprise"
kind = "splunk_hec"
endpoint = "http://${SPLUNK_PRIV}:8088"
index = "hallow_outage"
token = "${SPLUNK_HEC_TOKEN}"
splunk_hec_ack_enabled = ${ack_enabled}
splunk_hec_ack_timeout_ms = 15000
splunk_hec_ack_poll_interval_ms = 250
max_retries = 2
timeout_ms = 5000
wal_mode = "always"
wal_dir = "/home/ec2-user/spool"
wal_max_bytes = "${spool_mb}MiB"
wal_segment_bytes = "2MiB"
wal_sync_mode = "fsync"
dlq_uri = "file:///home/ec2-user/dlq"
circuit_breaker_failures = 3
circuit_breaker_cooldown_ms = 2000
TOML
    rssh "${SUT_PUB}" "/home/ec2-user/bin/hallow validate -c /home/ec2-user/hallow-case.toml && nohup /home/ec2-user/bin/hallow run -c /home/ec2-user/hallow-case.toml >/home/ec2-user/sut.log 2>&1 &"
  elif [[ "${tool}" == "vector" ]]; then
    cat <<TOML | ssh "${SSH_OPTS[@]}" "ec2-user@${SUT_PUB}" "cat > /home/ec2-user/vector-case.toml"
[api]
enabled = true
address = "127.0.0.1:8686"

[sources.hec_in]
type = "splunk_hec"
address = "0.0.0.0:8088"
valid_tokens = ["${SPLUNK_HEC_TOKEN}"]
acknowledgements = true

[transforms.stamp_id]
type = "remap"
inputs = ["hec_in"]
source = '''
.hallow_event_id = uuid_v4()
'''

[sinks.splunk_out]
type = "splunk_hec_logs"
inputs = ["stamp_id"]
endpoint = "http://${SPLUNK_PRIV}:8088"
default_token = "${SPLUNK_HEC_TOKEN}"
index = "hallow_outage"
indexed_fields = ["hallow_event_id"]
acknowledgements.enabled = ${ack_enabled}
encoding.codec = "text"
buffer.type = "disk"
buffer.max_size = ${spool_bytes}
buffer.when_full = "drop_newest"
TOML
    rssh "${SUT_PUB}" "VECTOR_DATA_DIR=/home/ec2-user/spool nohup /home/ec2-user/bin/vector -c /home/ec2-user/vector-case.toml >/home/ec2-user/sut.log 2>&1 &"
  elif [[ "${tool}" == "cribl" ]]; then
    rssh "${SUT_PUB}" "set -euo pipefail
CRIBL_HOME=/home/ec2-user/work/cribl
mkdir -p \"\$CRIBL_HOME/local/cribl\"
cat > \"\$CRIBL_HOME/local/cribl/inputs.yml\" <<EOF
inputs:
  hec_in:
    type: splunk_hec
    host: 0.0.0.0
    port: 8088
    splunkHecAPI: /services/collector
    authTokens:
      - token: ${SPLUNK_HEC_TOKEN}
EOF
cat > \"\$CRIBL_HOME/local/cribl/outputs.yml\" <<EOF
outputs:
  splunk_out:
    type: splunk_hec
    url: http://${SPLUNK_PRIV}:8088/services/collector/event
    token: ${SPLUNK_HEC_TOKEN}
    useACK: ${ack_enabled}
    pqEnabled: true
    pqMaxSize: ${spool_mb}MB
    pqMode: always
    pqPath: /home/ec2-user/spool
EOF
CRIBL_HOME=\"\$CRIBL_HOME\" \"\$CRIBL_HOME/bin/cribl\" restart >/home/ec2-user/sut.log 2>&1
"
  fi
  sleep 4
}

measure_peak_spool_start() {
  rssh "${SUT_PUB}" "nohup bash -lc '
max_b=0
while true; do
  b=\$(du -sb /home/ec2-user/spool 2>/dev/null | awk \"{print \\\$1}\" || echo 0)
  if [ \"\${b:-0}\" -gt \"\$max_b\" ]; then max_b=\"\$b\"; fi
  echo \"\$max_b\" > /home/ec2-user/peak_spool.txt
  sleep 1
done
' >/dev/null 2>&1 & echo \$! > /home/ec2-user/spool_mon.pid"
}

measure_peak_spool_stop() {
  rssh "${SUT_PUB}" "kill \$(cat /home/ec2-user/spool_mon.pid 2>/dev/null) >/dev/null 2>&1 || true; cat /home/ec2-user/peak_spool.txt 2>/dev/null || echo 0"
}

run_case() {
  local tool="$1" case_id="$2"
  local ack_enabled="true"
  local spool_mb=1024
  [[ "${case_id}" == "5a" ]] && ack_enabled="false"
  [[ "${case_id}" == "6" ]] && spool_mb=8

  log "=== Running tool=${tool} case=${case_id} (ack=${ack_enabled}, spool=${spool_mb}MiB, outage=${OUTAGE_SECS}s) ==="
  start_fresh_splunk "${ack_enabled}"
  write_sut_config_and_start "${tool}" "${case_id}" "${ack_enabled}" "${spool_mb}"
  measure_peak_spool_start

  # Start continuous traffic on LOADGEN
  rssh "${LOADGEN_PUB}" "nohup python3 /home/ec2-user/outage_loadgen.py \
    --url 'http://${SUT_PRIV}:8088/services/collector/event' \
    --token '${SPLUNK_HEC_TOKEN}' \
    --tool '${tool}' --case 'case_${case_id}' \
    --eps '${EVENTS_PER_SEC}' --out '/home/ec2-user/loadgen_${tool}_${case_id}.json' \
    >/home/ec2-user/loadgen.log 2>&1 & echo \$! > /home/ec2-user/loadgen.pid"

  sleep "${WARMUP_SECS}"

  # Inject outage according to case_id
  local rec_t0=0
  case "${case_id}" in
    1)
      rssh "${SPLUNK_PUB}" "sudo docker stop splunk"
      sleep "${OUTAGE_SECS}"
      rec_t0="$(date +%s)"
      rssh "${SPLUNK_PUB}" "sudo docker start splunk && python3 /home/ec2-user/splunk_ctrl.py wait-ready --password '${SPLUNK_PASSWORD}'"
      ;;
    2)
      rssh "${SPLUNK_PUB}" "sudo docker pause splunk"
      sleep "${OUTAGE_SECS}"
      rec_t0="$(date +%s)"
      rssh "${SPLUNK_PUB}" "sudo docker unpause splunk"
      ;;
    3)
      rssh "${SPLUNK_PUB}" "python3 /home/ec2-user/splunk_ctrl.py block-disk --password '${SPLUNK_PASSWORD}'"
      sleep "${OUTAGE_SECS}"
      rec_t0="$(date +%s)"
      rssh "${SPLUNK_PUB}" "python3 /home/ec2-user/splunk_ctrl.py unblock-disk --password '${SPLUNK_PASSWORD}'"
      ;;
    4)
      rssh "${SPLUNK_PUB}" "sudo docker stop splunk"
      sleep "$((OUTAGE_SECS / 3))"
      # SIGKILL router mid-outage WITHOUT pausing traffic, then restart immediately!
      rssh "${SUT_PUB}" "pkill -9 -x hallow || pkill -9 -x vector || pkill -9 -f cribl || true"
      sleep 2
      if [[ "${tool}" == "hallow" ]]; then
        rssh "${SUT_PUB}" "nohup /home/ec2-user/bin/hallow run -c /home/ec2-user/hallow-case.toml >>/home/ec2-user/sut.log 2>&1 &"
      elif [[ "${tool}" == "vector" ]]; then
        rssh "${SUT_PUB}" "VECTOR_DATA_DIR=/home/ec2-user/spool nohup /home/ec2-user/bin/vector -c /home/ec2-user/vector-case.toml >>/home/ec2-user/sut.log 2>&1 &"
      else
        rssh "${SUT_PUB}" "CRIBL_HOME=/home/ec2-user/work/cribl /home/ec2-user/work/cribl/bin/cribl start >>/home/ec2-user/sut.log 2>&1"
      fi
      sleep "$((OUTAGE_SECS - OUTAGE_SECS / 3))"
      rec_t0="$(date +%s)"
      rssh "${SPLUNK_PUB}" "sudo docker start splunk && python3 /home/ec2-user/splunk_ctrl.py wait-ready --password '${SPLUNK_PASSWORD}'"
      ;;
    5a|5b)
      # Immediate SIGKILL right after Splunk returns HTTP 200s
      rssh "${SPLUNK_PUB}" "sudo docker kill -s SIGKILL splunk"
      sleep "${OUTAGE_SECS}"
      rec_t0="$(date +%s)"
      rssh "${SPLUNK_PUB}" "sudo docker start splunk && python3 /home/ec2-user/splunk_ctrl.py wait-ready --password '${SPLUNK_PASSWORD}'"
      ;;
    6)
      rssh "${SPLUNK_PUB}" "sudo docker stop splunk"
      sleep "${OUTAGE_SECS}"
      rec_t0="$(date +%s)"
      rssh "${SPLUNK_PUB}" "sudo docker start splunk && python3 /home/ec2-user/splunk_ctrl.py wait-ready --password '${SPLUNK_PASSWORD}'"
      ;;
  esac

  sleep "${POST_RECOVERY_SECS}"
  # Stop load generator gracefully and wait for backlog to drain
  rssh "${LOADGEN_PUB}" "kill -TERM \$(cat /home/ec2-user/loadgen.pid) && sleep 2"
  # Wait up to 180s for spool to drain to 0 (or stabilize)
  for _ in $(seq 1 90); do
    local sp_now
    sp_now="$(rssh "${SUT_PUB}" "du -sb /home/ec2-user/spool 2>/dev/null | awk '{print \$1}' || echo 0")"
    if [[ "${sp_now:-0}" -le 4096 ]]; then break; fi
    sleep 2
  done
  local rec_t1; rec_t1="$(date +%s)"
  local recovery_s=$((rec_t1 - rec_t0))
  local peak_spool; peak_spool="$(measure_peak_spool_stop)"

  # Give Splunk 15s to make final buckets searchable, then reconcile via real SPL search!
  sleep 15
  local load_json spl_json hallow_metrics
  load_json="$(rssh "${LOADGEN_PUB}" "cat /home/ec2-user/loadgen_${tool}_${case_id}.json")"
  spl_json="$(rssh "${SPLUNK_PUB}" "python3 /home/ec2-user/splunk_ctrl.py query --password '${SPLUNK_PASSWORD}' --tool '${tool}' --case 'case_${case_id}'")"
  hallow_metrics=""
  if [[ "${tool}" == "hallow" ]]; then
    hallow_metrics="$(rssh "${SUT_PUB}" "curl -fsS http://127.0.0.1:9090/metrics 2>/dev/null | grep -E 'hallow_(dest|wal)_' || true")"
  fi

  python3 - "${RAW_DIR}/${tool}_case_${case_id}.json" "${tool}" "${case_id}" "${recovery_s}" "${peak_spool}" "${load_json}" "${spl_json}" "${hallow_metrics}" "${GIT_COMMIT}" <<'PYEOF'
import json, sys
out_path, tool, case_id, rec_s, peak_spool, load_s, spl_s, metrics_s, commit = sys.argv[1:10]
ld = json.loads(load_s)
sp = json.loads(spl_s)
sent = int(ld.get("sent_events", 0))
acked = int(ld.get("acked_by_router_events", 0))
indexed = int(sp.get("indexed_total", 0))
unique_seq = int(sp.get("unique_seq", 0))
unique_eid = int(sp.get("unique_event_id", 0))
missing = max(0, acked - unique_seq)
duplicates = max(0, indexed - unique_seq)
evictions = 0
for line in metrics_s.splitlines():
    if line.startswith("hallow_wal_evicted_segments_total "):
        evictions = int(float(line.split()[-1]))
record = {
    "git_commit": commit,
    "tool": tool,
    "case": case_id,
    "sent_events": sent,
    "acked_by_router_events": acked,
    "indexed_total": indexed,
    "unique_seq_indexed": unique_seq,
    "unique_event_id_indexed": unique_eid,
    "missing_vs_acked": missing,
    "duplicates": duplicates,
    "peak_spool_bytes": int(peak_spool),
    "recovery_s": int(rec_s),
    "evictions": evictions,
    "loadgen": ld,
    "splunk_spl": sp,
}
with open(out_path, "w") as f:
    json.dump(record, f, indent=2)
print(json.dumps(record, indent=2))
PYEOF
}

log "==> [5/7] Executing Splunk Enterprise outage matrix: tools=[${TOOLS}] cases=[${CASES}]"
for tool in ${TOOLS}; do
  for case_id in ${CASES}; do
    run_case "${tool}" "${case_id}" || log "WARNING: tool=${tool} case=${case_id} recorded failure (published in raw results)"
  done
done

log "==> [6/7] Generating Markdown summary at ${REPORT_MD}"
python3 - "${RAW_DIR}" "${REPORT_MD}" "${GIT_COMMIT}" "${SPLUNK_INSTANCE_TYPE}" "${SUT_INSTANCE_TYPE}" "${OUTAGE_SECS}" <<'PYEOF'
import glob, json, os, sys
raw_dir, report_md, commit, splunk_type, sut_type, outage_s = sys.argv[1:7]
rows = []
for p in sorted(glob.glob(os.path.join(raw_dir, "*_case_*.json"))):
    with open(p) as f:
        rows.append(json.load(f))
lines = [
    "# Task 7 — Real Splunk Enterprise Outage & Durability Results",
    "",
    f"- **Git commit:** `{commit}`",
    f"- **Splunk host:** `{splunk_type}` (x86_64, real `splunk/splunk` Enterprise container)",
    f"- **Router SUT host:** `{sut_type}`",
    f"- **Outage duration:** `{outage_s} s` per case, traffic flowing continuously",
    f"- **Raw results:** `{os.path.relpath(raw_dir)}`",
    "",
    "| Tool | Case | Sent | Acked by Router | Indexed | Unique | Missing | Duplicates | Peak Spool (MiB) | Recovery (s) | Evictions |",
    "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
]
for r in rows:
    spool_mib = r["peak_spool_bytes"] / (1024 * 1024)
    lines.append(
        f"| `{r['tool']}` | `{r['case']}` | {r['sent_events']:,} | {r['acked_by_router_events']:,} "
        f"| {r['indexed_total']:,} | {r['unique_seq_indexed']:,} | {r['missing_vs_acked']:,} "
        f"| {r['duplicates']:,} | {spool_mib:.2f} | {r['recovery_s']} | {r['evictions']} |"
    )
with open(report_md, "w") as f:
    f.write("\n".join(lines) + "\n")
print(f"Wrote {report_md} ({len(rows)} rows)")
PYEOF

log "==> [7/7] Done! Raw JSON files saved in ${RAW_DIR}"
