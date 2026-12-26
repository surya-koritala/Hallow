#!/usr/bin/env bash
# ==============================================================================
# Hallow Task 6 — Real ClickHouse 25.1 Per-Destination Batching Benchmark
# ==============================================================================
#
# Benchmarks Hallow's post-routing per-destination batching against REAL
# ClickHouse 25.1 (`clickhouse/clickhouse-server:25.1`, multi-arch native ARM64)
# running on its OWN dedicated EC2 machine at three batch sizes x REPEATS (5):
#   - 500 rows/insert    (old per-internal-batch behavior baseline)
#   - 10,000 rows/insert
#   - 50,000 rows/insert (Hallow's ClickHouse MergeTree default)
#
# Architecture (3 separate Graviton3 nodes in private VPC):
#   - LOADGEN    : sustained 60s Splunk HEC JSON traffic via `hallow-benchgen
#                  --mode splunk-hec --duration-secs 60 --event-bytes 256`
#   - SUT        : Hallow routing into dedicated ClickHouse 25.1 (RowBinary + gzip)
#   - CLICKHOUSE : dedicated real ClickHouse 25.1 on NVMe/gp3, reporting:
#                  * events_sent (from `hallow-benchgen` JSON) vs delivered_rows
#                    (`SELECT count()` in ClickHouse) and exact missing_rows
#                  * delivered rows/s (confirmed at ClickHouse)
#                  * inserts/s (via `system.query_log`)
#                  * active_parts AND max_parts_per_partition (via `system.parts`)
#                  * ClickHouse host CPU % and Hallow SUT host CPU % (1s /proc/stat)
#                  * rejected inserts (HTTP 500/503 / `Too many parts` exceptions)
#                  * explicit bottleneck classification (ClickHouse-limited vs Hallow-limited)
#                  * median, min, max, worst-run loss, and list of failed repeats
#
# Safety & Portability Guarantees:
#   - Requires non-empty AWS_PROFILE (refuses to use the default AWS profile).
#   - Refuses to run on a dirty git tree or commit missing all merged code.
#   - Launches EC2 with `--instance-initiated-shutdown-behavior terminate` and
#     an auto-terminate user-data shutdown timer (`AUTO_TERMINATE_MINS`).
#   - Records each instance ID immediately right after launch so a failed 2nd
#     or 3rd launch can never leave an earlier instance orphaned.
#   - macOS bash 3.2 compatible (no bash 4+ case conversion, no unguarded empty
#     arrays under `set -u`, no GNU `date +%s%N`).
#
# Usage (ONLY after explicit user approval of AWS instance list & cost):
#   AWS_PROFILE=myprofile ./benchmarks/aws/run_clickhouse_batching_bench.sh
#
# Optional overrides:
#   AWS_REGION=us-east-2
#   INSTANCE_TYPE=c7g.2xlarge
#   CH_INSTANCE_TYPE=c7gd.2xlarge   # Graviton3 + local NVMe SSD for realistic ClickHouse I/O
#   AUTO_TERMINATE_MINS=180
#   DURATION_SECS=60
#   REPEATS=5
#   EVENT_BYTES=256
#   BATCH_SIZES="500 10000 50000"
#   CLICKHOUSE_IMAGE=clickhouse/clickhouse-server:25.1
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
cd "${REPO_ROOT}"

AWS_PROFILE="${AWS_PROFILE:-}"
AWS_REGION="${AWS_REGION:-us-east-2}"
INSTANCE_TYPE="${INSTANCE_TYPE:-c7g.2xlarge}"
CH_INSTANCE_TYPE="${CH_INSTANCE_TYPE:-c7gd.2xlarge}"
AUTO_TERMINATE_MINS="${AUTO_TERMINATE_MINS:-180}"
DURATION_SECS="${DURATION_SECS:-60}"
REPEATS="${REPEATS:-5}"
EVENT_BYTES="${EVENT_BYTES:-256}"
BATCH_SIZES="${BATCH_SIZES:-500 10000 50000}"
CLICKHOUSE_IMAGE="${CLICKHOUSE_IMAGE:-clickhouse/clickhouse-server:25.1}"
RUST_TOOLCHAIN="${RUST_TOOLCHAIN:-1.97.1}"

if [ -z "$AWS_PROFILE" ]; then
  echo "ERROR: AWS_PROFILE must be set (refusing to use the default AWS profile)." >&2
  exit 2
fi

# Calculate estimated runtime and refuse to start if >= AUTO_TERMINATE_MINS
BS_COUNT=0
for _ in ${BATCH_SIZES}; do BS_COUNT=$((BS_COUNT + 1)); done
PER_RUN_SECS=$((DURATION_SECS + 50))
SETUP_AND_MARGIN_MINS=25
EST_WORK_MINS=$(((BS_COUNT * REPEATS * PER_RUN_SECS + 59) / 60))
EST_TOTAL_MINS=$((EST_WORK_MINS + SETUP_AND_MARGIN_MINS))
if [ "${EST_TOTAL_MINS}" -ge "${AUTO_TERMINATE_MINS}" ]; then
  echo "ERROR: Estimated run time (${EST_TOTAL_MINS} min = ${BS_COUNT} batch size(s) x ${REPEATS} repeat(s) x ${PER_RUN_SECS}s + ${SETUP_AND_MARGIN_MINS}m setup/margin) meets or exceeds AUTO_TERMINATE_MINS=${AUTO_TERMINATE_MINS}." >&2
  echo "       Split BATCH_SIZES or raise AUTO_TERMINATE_MINS." >&2
  exit 2
fi

GIT_COMMIT="$(git rev-parse HEAD 2>/dev/null || echo unknown)"
GIT_SHORT="$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
GIT_DIRTY="$(git status --porcelain 2>/dev/null | wc -l | tr -d ' ')"

if [ "$GIT_DIRTY" != "0" ]; then
  echo "ERROR: Refusing to run benchmark on a dirty working tree (${GIT_DIRTY} modified/untracked files). Commit/merge all code first." >&2
  exit 2
fi
if ! grep -q "splunk_hec_ack_enabled" src/destinations/mod.rs \
  || ! grep -q "batch_max_rows" src/destinations/mod.rs \
  || ! grep -q "vendor_payload_cap" src/destinations/mod.rs \
  || ! grep -q "duration_secs" src/bench.rs \
  || ! grep -q "event_bytes" src/bench.rs; then
  echo "ERROR: HEAD (${GIT_COMMIT}) does not contain all merged code (requires PRs #30, #31, #32, #33 merged). Refusing to run." >&2
  exit 2
fi

now_ns() { python3 -c 'import time; print(time.time_ns())'; }
log() { echo "[$(date -u +%H:%M:%S)] $*"; }

RUN_TS="$(date -u +%Y%m%dT%H%M%SZ)"
RUN_TS_LOWER="$(printf '%s' "${RUN_TS}" | tr '[:upper:]' '[:lower:]')"
RUN_ID="hallow-ch-batch-${RUN_TS_LOWER}"

RAW_DIR="${REPO_ROOT}/benchmarks/results/raw/clickhouse-batching-${RUN_TS}"
REPORT_MD="${REPO_ROOT}/benchmarks/results/task6-clickhouse-batching.md"
mkdir -p "${RAW_DIR}/runs"

AWS_CMD=(aws --profile "${AWS_PROFILE}" --region "${AWS_REGION}")
KEY_NAME="${RUN_ID}-key"
KEY_FILE="${RAW_DIR}/${KEY_NAME}.pem"
USER_DATA_FILE="${RAW_DIR}/auto-terminate-userdata.sh"
INSTANCES_FILE="${RAW_DIR}/launched_instances.txt"
SG_ID=""
INSTANCE_IDS=()
: > "${INSTANCES_FILE}"

cat > "${USER_DATA_FILE}" <<EOF
#!/bin/bash
shutdown -h +${AUTO_TERMINATE_MINS} "Hallow ClickHouse batching benchmark safety auto-terminate timer"
EOF

record_instance() {
  local id="$1"
  if [ -n "$id" ] && [ "$id" != "None" ]; then
    INSTANCE_IDS+=("$id")
    printf '%s\n' "$id" >> "${INSTANCES_FILE}"
  fi
}

cleanup() {
  local rc=$?
  log "==> Cleaning up ephemeral AWS resources (${RUN_ID})..."
  if [ "${#INSTANCE_IDS[@]}" -gt 0 ]; then
    "${AWS_CMD[@]}" ec2 terminate-instances --instance-ids ${INSTANCE_IDS[@]+"${INSTANCE_IDS[@]}"} >/dev/null 2>&1 || true
    "${AWS_CMD[@]}" ec2 wait instance-terminated --instance-ids ${INSTANCE_IDS[@]+"${INSTANCE_IDS[@]}"} >/dev/null 2>&1 || true
  fi
  if [ -n "${SG_ID}" ]; then
    for _ in 1 2 3 4 5; do
      "${AWS_CMD[@]}" ec2 delete-security-group --group-id "${SG_ID}" >/dev/null 2>&1 && break || sleep 5
    done
  fi
  "${AWS_CMD[@]}" ec2 delete-key-pair --key-name "${KEY_NAME}" >/dev/null 2>&1 || true
  rm -f "${KEY_FILE}" "${USER_DATA_FILE}"
  log "==> AWS cleanup complete (exit=${rc})."
  exit "${rc}"
}
trap cleanup EXIT INT TERM

log "==> [1/6] Resolving AL2023 ARM64 AMI in ${AWS_REGION} (profile=${AWS_PROFILE}, commit=${GIT_SHORT})"
AMI_ARM="$("${AWS_CMD[@]}" ssm get-parameter --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64 --query Parameter.Value --output text)"
VPC_ID="$("${AWS_CMD[@]}" ec2 describe-vpcs --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text)"
SUBNET_ID="$("${AWS_CMD[@]}" ec2 describe-subnets --filters Name=vpc-id,Values="${VPC_ID}" --query 'Subnets[0].SubnetId' --output text)"
MY_IP="$(curl -fsS https://checkip.amazonaws.com | tr -d '[:space:]')"

log "==> [2/6] Creating ephemeral SSH keypair & VPC security group"
"${AWS_CMD[@]}" ec2 create-key-pair --key-name "${KEY_NAME}" --query KeyMaterial --output text > "${KEY_FILE}"
chmod 600 "${KEY_FILE}"
SG_ID="$("${AWS_CMD[@]}" ec2 create-security-group --group-name "${RUN_ID}-sg" --description "Ephemeral Hallow Task 6 ClickHouse 25.1 batching bench" --vpc-id "${VPC_ID}" --query GroupId --output text)"
"${AWS_CMD[@]}" ec2 authorize-security-group-ingress --group-id "${SG_ID}" --protocol tcp --port 22 --cidr "${MY_IP}/32" >/dev/null
"${AWS_CMD[@]}" ec2 authorize-security-group-ingress --group-id "${SG_ID}" --protocol all --source-group "${SG_ID}" >/dev/null

launch_node() {
  local role="$1" itype="$2" vol_gb="$3"
  "${AWS_CMD[@]}" ec2 run-instances \
    --image-id "${AMI_ARM}" \
    --instance-type "${itype}" \
    --key-name "${KEY_NAME}" \
    --security-group-ids "${SG_ID}" \
    --subnet-id "${SUBNET_ID}" \
    --instance-initiated-shutdown-behavior terminate \
    --user-data "file://${USER_DATA_FILE}" \
    --block-device-mappings "[{\"DeviceName\":\"/dev/xvda\",\"Ebs\":{\"VolumeSize\":${vol_gb},\"VolumeType\":\"gp3\",\"DeleteOnTermination\":true}}]" \
    --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=${RUN_ID}-${role}},{Key=Project,Value=Hallow}]" \
    --query 'Instances[0].InstanceId' --output text
}

log "==> [3/6] Launching 3 EC2 nodes (auto-terminate=${AUTO_TERMINATE_MINS}m): LOADGEN (${INSTANCE_TYPE}), SUT (${INSTANCE_TYPE}), CLICKHOUSE (${CH_INSTANCE_TYPE})"
LOADGEN_ID="$(launch_node loadgen "${INSTANCE_TYPE}" 20)"
record_instance "${LOADGEN_ID}"
log "    LOADGEN launched: ${LOADGEN_ID}"

SUT_ID="$(launch_node sut "${INSTANCE_TYPE}" 30)"
record_instance "${SUT_ID}"
log "    SUT launched: ${SUT_ID}"

CH_ID="$(launch_node clickhouse "${CH_INSTANCE_TYPE}" 40)"
record_instance "${CH_ID}"
log "    CLICKHOUSE launched: ${CH_ID}"

"${AWS_CMD[@]}" ec2 wait instance-running --instance-ids ${INSTANCE_IDS[@]+"${INSTANCE_IDS[@]}"}
get_ip() { "${AWS_CMD[@]}" ec2 describe-instances --instance-ids "$1" --query "Reservations[0].Instances[0].$2" --output text; }
LOADGEN_PUB="$(get_ip "${LOADGEN_ID}" PublicIpAddress)"
SUT_PUB="$(get_ip "${SUT_ID}" PublicIpAddress)"
SUT_PRIV="$(get_ip "${SUT_ID}" PrivateIpAddress)"
CH_PUB="$(get_ip "${CH_ID}" PublicIpAddress)"
CH_PRIV="$(get_ip "${CH_ID}" PrivateIpAddress)"

SSH_OPTS=(-i "${KEY_FILE}" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 -o ServerAliveInterval=15)
rssh() { ssh "${SSH_OPTS[@]}" "ec2-user@$1" "$2"; }

for host in "${LOADGEN_PUB}" "${SUT_PUB}" "${CH_PUB}"; do
  for _ in $(seq 1 60); do
    if rssh "${host}" "true" >/dev/null 2>&1; then break; fi
    sleep 3
  done
done

log "==> [4/6] Starting dedicated ClickHouse 25.1 on ${CH_INSTANCE_TYPE} & building Hallow on SUT"
rssh "${CH_PUB}" "set -euo pipefail
sudo dnf install -y -q docker curl jq python3
sudo systemctl enable --now docker
DATA_DIR=/var/lib/clickhouse-bench
sudo mkdir -p \"\$DATA_DIR\"
if lsblk -dn -o NAME,TYPE | awk '\$2==\"disk\"' | grep -q nvme1n1; then
  sudo mkfs.ext4 -F /dev/nvme1n1
  sudo mount /dev/nvme1n1 \"\$DATA_DIR\"
fi
sudo chmod 777 \"\$DATA_DIR\"
sudo docker pull -q ${CLICKHOUSE_IMAGE}
sudo docker run -d --name clickhouse --ulimit nofile=262144:262144 \
  -p 8123:8123 -p 9000:9000 \
  -e CLICKHOUSE_DB=default -e CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT=1 \
  -v \"\$DATA_DIR:/var/lib/clickhouse\" \
  ${CLICKHOUSE_IMAGE}
for _ in \$(seq 1 60); do
  if curl -fsS 'http://127.0.0.1:8123/ping' | grep -q Ok; then break; fi
  sleep 1
done
curl -fsS 'http://127.0.0.1:8123/?query=SELECT+version()'
"

TARBALL="${RAW_DIR}/hallow-src.tar.gz"
git archive --format=tar.gz HEAD > "${TARBALL}"
scp "${SSH_OPTS[@]}" -q "${TARBALL}" "ec2-user@${SUT_PUB}:/home/ec2-user/hallow-src.tar.gz"
rm -f "${TARBALL}"

rssh "${SUT_PUB}" "set -euo pipefail
sudo dnf install -y -q gcc gcc-c++ make pkgconfig openssl-devel tar gzip jq python3 curl
if ! command -v cargo >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain '${RUST_TOOLCHAIN}' --profile minimal -q
fi
source \"\$HOME/.cargo/env\"
mkdir -p \"\$HOME/hallow-src\" \"\$HOME/bin\"
tar -xzf \"\$HOME/hallow-src.tar.gz\" -C \"\$HOME/hallow-src\"
(cd \"\$HOME/hallow-src\" && cargo build --release --bin hallow --bin hallow-benchgen --quiet)
cp \"\$HOME/hallow-src/target/release/hallow\" \"\$HOME/bin/hallow\"
cp \"\$HOME/hallow-src/target/release/hallow-benchgen\" \"\$HOME/bin/hallow-benchgen\"
\"\$HOME/bin/hallow-benchgen\" --help | grep -q -- '--duration-secs'
\"\$HOME/bin/hallow-benchgen\" --help | grep -q -- '--event-bytes'
"
scp "${SSH_OPTS[@]}" -q "ec2-user@${SUT_PUB}:/home/ec2-user/bin/hallow-benchgen" "${RAW_DIR}/hallow-benchgen.bin"
scp "${SSH_OPTS[@]}" -q "${RAW_DIR}/hallow-benchgen.bin" "ec2-user@${LOADGEN_PUB}:/home/ec2-user/hallow-benchgen"
rm -f "${RAW_DIR}/hallow-benchgen.bin"
rssh "${LOADGEN_PUB}" "sudo dnf install -y -q python3 curl jq && chmod +x /home/ec2-user/hallow-benchgen"

# Install 1-second /proc/stat CPU monitor on SUT and CLICKHOUSE
cat <<'PYEOF' | tee >(ssh "${SSH_OPTS[@]}" "ec2-user@${SUT_PUB}" "cat > /home/ec2-user/cpu_mon.py") | ssh "${SSH_OPTS[@]}" "ec2-user@${CH_PUB}" "cat > /home/ec2-user/cpu_mon.py"
import json, signal, sys, time
stop = False
def _stop(signum, frame):
    global stop
    stop = True
signal.signal(signal.SIGTERM, _stop)
def read_cpu():
    parts = list(map(int, open("/proc/stat").readline().split()[1:]))
    idle = parts[3] + parts[4]
    return sum(parts), idle
t0, i0 = read_cpu()
samples = []
while not stop:
    time.sleep(1.0)
    t1, i1 = read_cpu()
    dt, di = max(1, t1 - t0), max(0, i1 - i0)
    samples.append(round(100.0 * (dt - di) / dt, 2))
    t0, i0 = t1, i1
out = {
    "samples": samples,
    "avg_cpu_pct": round(sum(samples) / max(1, len(samples)), 2),
    "peak_cpu_pct": max(samples) if samples else 0.0,
}
open(sys.argv[1], "w").write(json.dumps(out))
PYEOF

log "==> [5/6] Running ClickHouse 25.1 batching matrix: batch_sizes=[${BATCH_SIZES}], repeats=${REPEATS}, duration=${DURATION_SECS}s, event_bytes=${EVENT_BYTES}B"
for bs in ${BATCH_SIZES}; do
  rep=1
  while [ "${rep}" -le "${REPEATS}" ]; do
    log "=== Benchmarking batch_max_rows=${bs} repeat=${rep}/${REPEATS} (${DURATION_SECS}s sustained, real ClickHouse 25.1) ==="
    tbl="hallow_logs_${bs}_r${rep}"
    rssh "${CH_PUB}" "set -euo pipefail
curl -fsS -X POST 'http://127.0.0.1:8123/' --data-binary \"DROP TABLE IF EXISTS default.${tbl} SYNC\"
curl -fsS -X POST 'http://127.0.0.1:8123/' --data-binary \"CREATE TABLE default.${tbl} (timestamp_ns UInt64, severity_num UInt8, severity LowCardinality(String), service LowCardinality(String), body String) ENGINE = MergeTree ORDER BY (service, timestamp_ns)\"
curl -fsS -X POST 'http://127.0.0.1:8123/' --data-binary \"SYSTEM FLUSH LOGS\"
"

    cat <<TOML | ssh "${SSH_OPTS[@]}" "ec2-user@${SUT_PUB}" "cat > /home/ec2-user/hallow-ch-${bs}-r${rep}.toml"
[ingress]
grpc_addr = "127.0.0.1:4317"
http_addr = "0.0.0.0:4318"
admin_addr = "0.0.0.0:9090"

[logs]
enabled = false

[sources.http]
enabled = true
addr = "0.0.0.0:8088"
splunk_hec_token = "bench-tok"

[destinations]
enabled = true

[[destinations.destinations]]
name = "clickhouse_real"
kind = "clickhouse"
endpoint = "http://${CH_PRIV}:8123"
database = "default"
table = "${tbl}"
format = "row_binary"
compression = "gzip"
batch_max_rows = ${bs}
batch_max_bytes = 33554432
batch_max_wait_ms = 1000
max_queue_bytes = 67108864
concurrency = 8
max_retries = 3
timeout_ms = 30000
TOML

    # Validate synchronously FIRST, then launch background daemon with stdin/stdout/stderr redirected (no SSH hang)
    rssh "${SUT_PUB}" "pkill -9 -x hallow >/dev/null 2>&1 || true; sleep 1; /home/ec2-user/bin/hallow validate -c /home/ec2-user/hallow-ch-${bs}-r${rep}.toml"
    rssh "${SUT_PUB}" "nohup /home/ec2-user/bin/hallow run -c /home/ec2-user/hallow-ch-${bs}-r${rep}.toml </dev/null >/home/ec2-user/hallow-${bs}-r${rep}.log 2>&1 & echo \$! > /home/ec2-user/hallow.pid"
    sleep 2

    rssh "${SUT_PUB}" "nohup python3 /home/ec2-user/cpu_mon.py /home/ec2-user/cpu_${bs}_r${rep}.json </dev/null >/dev/null 2>&1 & echo \$! > /home/ec2-user/cpu_mon.pid"
    rssh "${CH_PUB}" "nohup python3 /home/ec2-user/cpu_mon.py /home/ec2-user/cpu_${bs}_r${rep}.json </dev/null >/dev/null 2>&1 & echo \$! > /home/ec2-user/cpu_mon.pid"

    t0_ns="$(now_ns)"
    load_out="$(rssh "${LOADGEN_PUB}" "/home/ec2-user/hallow-benchgen --mode splunk-hec --target 'http://${SUT_PRIV}:8088/services/collector/event' --auth-header 'Splunk bench-tok' --duration-secs ${DURATION_SECS} --event-bytes ${EVENT_BYTES} --logs-per-batch 250 --concurrency 8 --drain-wait-ms 0")"
    sent_rows="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(int(d.get("total_records_sent", 0)))' "${load_out}")"

    # Poll ClickHouse SELECT count() until delivered rows reach sent_rows (or stabilize / timeout 120s)
    last_rows=0
    stable_ticks=0
    for _ in $(seq 1 240); do
      cur_rows="$(rssh "${CH_PUB}" "curl -fsS 'http://127.0.0.1:8123/?query=SELECT+count()+FROM+default.${tbl}' | tr -d '[:space:]'")"
      if [ "${sent_rows}" -gt 0 ] && [ "${cur_rows}" -ge "${sent_rows}" ]; then
        last_rows="${cur_rows}"
        break
      fi
      if [ "${cur_rows}" -eq "${last_rows}" ] && [ "${cur_rows}" -gt 0 ]; then
        stable_ticks=$((stable_ticks + 1))
        if [ "${stable_ticks}" -ge 10 ]; then break; fi
      else
        stable_ticks=0
        last_rows="${cur_rows}"
      fi
      sleep 0.5
    done
    t1_ns="$(now_ns)"

    rssh "${SUT_PUB}" "kill -TERM \$(cat /home/ec2-user/cpu_mon.pid) >/dev/null 2>&1 || true; sleep 1"
    rssh "${CH_PUB}" "kill -TERM \$(cat /home/ec2-user/cpu_mon.pid) >/dev/null 2>&1 || true; sleep 1"

    sut_cpu="$(rssh "${SUT_PUB}" "cat /home/ec2-user/cpu_${bs}_r${rep}.json")"
    ch_cpu="$(rssh "${CH_PUB}" "cat /home/ec2-user/cpu_${bs}_r${rep}.json")"
    hallow_prom="$(rssh "${SUT_PUB}" "curl -fsS http://127.0.0.1:9090/metrics | grep -E 'hallow_dest_(events_sent|batches_sent|failures|retries|dropped_events)' || true")"
    ch_stats="$(rssh "${CH_PUB}" "set -euo pipefail
curl -fsS -X POST 'http://127.0.0.1:8123/' --data-binary 'SYSTEM FLUSH LOGS'
rows=\$(curl -fsS 'http://127.0.0.1:8123/?query=SELECT+count()+FROM+default.${tbl}' | tr -d '[:space:]')
parts=\$(curl -fsS \"http://127.0.0.1:8123/?query=SELECT+count()+FROM+system.parts+WHERE+table='${tbl}'+AND+active=1\" | tr -d '[:space:]')
max_ppp=\$(curl -fsS \"http://127.0.0.1:8123/?query=SELECT+ifNull(max(cnt),0)+FROM+(SELECT+partition,count()+AS+cnt+FROM+system.parts+WHERE+table='${tbl}'+AND+active=1+GROUP+BY+partition)\" | tr -d '[:space:]')
ok_inserts=\$(curl -fsS \"http://127.0.0.1:8123/?query=SELECT+count()+FROM+system.query_log+WHERE+query_kind='Insert'+AND+type='QueryFinish'+AND+has(tables,'default.${tbl}')\" | tr -d '[:space:]')
err_inserts=\$(curl -fsS \"http://127.0.0.1:8123/?query=SELECT+count()+FROM+system.query_log+WHERE+query_kind='Insert'+AND+type+LIKE+'Exception%'+AND+position(query,'${tbl}')>0\" | tr -d '[:space:]')
echo \"{\\\"rows\\\":\${rows},\\\"active_parts\\\":\${parts},\\\"max_parts_per_partition\\\":\${max_ppp},\\\"ok_inserts\\\":\${ok_inserts},\\\"rejected_inserts\\\":\${err_inserts}}\"
")"

    python3 - "${RAW_DIR}/runs/batch_${bs}_r${rep}.json" "${bs}" "${rep}" "${t0_ns}" "${t1_ns}" "${ch_stats}" "${sut_cpu}" "${ch_cpu}" "${hallow_prom}" "${load_out}" "${GIT_COMMIT}" <<'PYEOF'
import json, sys
out_path, bs, rep, t0, t1, ch_s, sut_c, ch_c, prom, load_s, commit = sys.argv[1:12]
ch = json.loads(ch_s)
sc = json.loads(sut_c)
cc = json.loads(ch_c)
ld = json.loads(load_s)
elapsed_s = max(0.001, (int(t1) - int(t0)) / 1e9)
sent = int(ld.get("total_records_sent", 0))
failed_reqs = int(ld.get("failed_requests", 0))
rows = int(ch["rows"])
missing_rows = max(0, sent - rows)
ok_ins = int(ch["ok_inserts"])
rej_ins = int(ch["rejected_inserts"])
delivered_rps = round(rows / elapsed_s, 1)
inserts_ps = round(ok_ins / elapsed_s, 2)
if rej_ins > 0 or cc["avg_cpu_pct"] >= 80.0:
    bottleneck = "clickhouse_limited"
elif sc["avg_cpu_pct"] >= 80.0:
    bottleneck = "hallow_limited"
else:
    bottleneck = "loadgen_or_network_or_balanced"
status = "PASS" if (sent > 0 and missing_rows == 0 and failed_reqs == 0 and rej_ins == 0) else "FAIL_OR_LOSS"
rec = {
    "git_commit": commit,
    "batch_max_rows": int(bs),
    "repeat": int(rep),
    "status": status,
    "elapsed_s": round(elapsed_s, 2),
    "events_sent": sent,
    "delivered_rows": rows,
    "missing_rows": missing_rows,
    "failed_requests": failed_reqs,
    "avg_input_bytes": float(ld.get("avg_input_bytes", 0.0)),
    "delivered_rows_per_s": delivered_rps,
    "ok_inserts": ok_ins,
    "inserts_per_s": inserts_ps,
    "active_parts": int(ch["active_parts"]),
    "max_parts_per_partition": int(ch["max_parts_per_partition"]),
    "rejected_inserts": rej_ins,
    "clickhouse_avg_cpu_pct": cc["avg_cpu_pct"],
    "clickhouse_peak_cpu_pct": cc["peak_cpu_pct"],
    "hallow_avg_cpu_pct": sc["avg_cpu_pct"],
    "hallow_peak_cpu_pct": sc["peak_cpu_pct"],
    "bottleneck": bottleneck,
    "hallow_prom": prom.splitlines(),
    "loadgen": ld,
}
open(out_path, "w").write(json.dumps(rec, indent=2))
print(json.dumps(rec, indent=2))
PYEOF
    rep=$((rep + 1))
  done
done

log "==> [6/6] Writing Markdown summary to ${REPORT_MD}"
python3 - "${RAW_DIR}" "${REPORT_MD}" "${GIT_COMMIT}" "${INSTANCE_TYPE}" "${CH_INSTANCE_TYPE}" "${CLICKHOUSE_IMAGE}" "${REPEATS}" "${DURATION_SECS}" <<'PYEOF'
import glob, json, os, statistics, sys
raw_dir, report_md, commit, sut_t, ch_t, ch_img, reps, dur_s = sys.argv[1:9]
all_runs = [json.load(open(p)) for p in sorted(glob.glob(os.path.join(raw_dir, "runs", "batch_*_r*.json")))]
by_bs = {}
for r in all_runs:
    by_bs.setdefault(int(r["batch_max_rows"]), []).append(r)

lines = [
    "# Task 6 — Real ClickHouse 25.1 Per-Destination Batching Results",
    "",
    f"- **Git commit:** `{commit}`",
    f"- **Traffic:** Splunk HEC JSON (`hallow-benchgen --mode splunk-hec --duration-secs {dur_s}`)",
    f"- **Topology:** LOADGEN `{sut_t}` · Hallow SUT `{sut_t}` · ClickHouse `{ch_t}` (`{ch_img}`)",
    f"- **Repeats:** `{reps}` per batch size · **Raw results:** `{os.path.relpath(raw_dir)}`",
    "",
    "| Batch Size (rows) | Repeats | Delivered Rows/s (med / min–max) | Inserts/s (med) | Active Parts (med) | Max Parts/Part. (max) | Missing Rows (med / worst) | Rejected Inserts (max) | ClickHouse CPU (med/peak) | Hallow CPU (med/peak) | Bottleneck |",
    "| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |",
]
failed = []
for bs in sorted(by_bs.keys()):
    items = by_bs[bs]
    rps = [x["delivered_rows_per_s"] for x in items]
    ips = [x["inserts_per_s"] for x in items]
    parts = [x["active_parts"] for x in items]
    mppp = [x["max_parts_per_partition"] for x in items]
    miss = [x["missing_rows"] for x in items]
    rej = [x["rejected_inserts"] for x in items]
    ch_avg = statistics.median([x["clickhouse_avg_cpu_pct"] for x in items])
    ch_pk = max(x["clickhouse_peak_cpu_pct"] for x in items)
    h_avg = statistics.median([x["hallow_avg_cpu_pct"] for x in items])
    h_pk = max(x["hallow_peak_cpu_pct"] for x in items)
    bn = max(set(x["bottleneck"] for x in items), key=lambda b: sum(1 for x in items if x["bottleneck"] == b))
    lines.append(
        f"| {bs:,} | {len(items)} | {statistics.median(rps):,.1f} ({min(rps):,.1f}–{max(rps):,.1f}) "
        f"| {statistics.median(ips):,.2f} | {int(statistics.median(parts)):,} | {max(mppp):,} "
        f"| {int(statistics.median(miss)):,} / **{max(miss):,}** | {max(rej):,} "
        f"| {ch_avg:.1f}% / {ch_pk:.1f}% | {h_avg:.1f}% / {h_pk:.1f}% | `{bn}` |"
    )
    for x in items:
        if x["status"] != "PASS":
            failed.append(
                f"- batch `{bs}` repeat `{x['repeat']}`: status=`{x['status']}` sent=`{x['events_sent']}` "
                f"delivered=`{x['delivered_rows']}` missing=`{x['missing_rows']}` rejected_inserts=`{x['rejected_inserts']}` "
                f"failed_requests=`{x['failed_requests']}`"
            )

lines.append("")
lines.append("## Failed / Lossy Repeats")
lines.extend(failed if failed else ["- None"])
open(report_md, "w").write("\n".join(lines) + "\n")
print(f"Wrote {report_md} ({len(all_runs)} individual repeats across {len(by_bs)} batch sizes)")
PYEOF
