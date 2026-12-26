#!/usr/bin/env bash
# ==============================================================================
# Hallow Task 6 — Real ClickHouse 25.1 Per-Destination Batching Benchmark
# ==============================================================================
#
# Benchmarks Hallow's post-routing per-destination batching against REAL
# ClickHouse 25.1 (`clickhouse/clickhouse-server:25.1`, multi-arch native ARM64)
# running on its OWN dedicated EC2 machine at three batch sizes:
#   - 500 rows/insert   (old per-internal-batch behavior baseline)
#   - 10,000 rows/insert
#   - 50,000 rows/insert (Hallow's ClickHouse MergeTree default)
#
# Architecture (3 separate c7g.2xlarge Graviton3 nodes in private VPC):
#   - LOADGEN    : sustained 60s OTLP/HEC+Syslog traffic via `hallow-benchgen`
#   - SUT        : Hallow routing into dedicated ClickHouse 25.1 (RowBinary + gzip)
#   - CLICKHOUSE : dedicated real ClickHouse 25.1 on gp3 EBS (or NVMe), reporting:
#                  * delivered rows/s (confirmed via `SELECT count()` in ClickHouse!)
#                  * inserts/s (via `system.query_log`)
#                  * active parts & max parts per partition (via `system.parts`)
#                  * ClickHouse host CPU % and Hallow SUT host CPU % (1s /proc/stat)
#                  * rejected inserts (HTTP 500/503 / `Too many parts` exceptions)
#                  * explicit bottleneck classification (ClickHouse-limited vs Hallow-limited)
#
# Usage (ONLY after explicit user approval of AWS instance list & cost):
#   ./benchmarks/aws/run_clickhouse_batching_bench.sh
#
# Optional overrides:
#   AWS_REGION=us-east-2
#   AWS_PROFILE=<your-profile>
#   INSTANCE_TYPE=c7g.2xlarge
#   CH_INSTANCE_TYPE=c7gd.2xlarge   # Graviton3 + local NVMe SSD for realistic ClickHouse I/O
#   DURATION_SECS=60
#   BATCH_SIZES="500 10000 50000"
#   CLICKHOUSE_IMAGE=clickhouse/clickhouse-server:25.1
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
GIT_COMMIT="$(git -C "${REPO_ROOT}" rev-parse --short HEAD 2>/dev/null || echo unknown)"
RUN_TS="$(date -u +%Y%m%dT%H%M%SZ)"

AWS_REGION="${AWS_REGION:-us-east-2}"
AWS_CMD=(aws --region "${AWS_REGION}")
if [[ -n "${AWS_PROFILE:-}" ]]; then
  AWS_CMD+=(--profile "${AWS_PROFILE}")
fi

INSTANCE_TYPE="${INSTANCE_TYPE:-c7g.2xlarge}"
CH_INSTANCE_TYPE="${CH_INSTANCE_TYPE:-c7gd.2xlarge}"
DURATION_SECS="${DURATION_SECS:-60}"
BATCH_SIZES="${BATCH_SIZES:-500 10000 50000}"
CLICKHOUSE_IMAGE="${CLICKHOUSE_IMAGE:-clickhouse/clickhouse-server:25.1}"

RAW_DIR="${REPO_ROOT}/benchmarks/results/raw/clickhouse-batching-${RUN_TS}"
REPORT_MD="${REPO_ROOT}/benchmarks/results/task6-clickhouse-batching.md"
mkdir -p "${RAW_DIR}"

RUN_ID="hallow-ch-batch-${RUN_TS,,}"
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

log "==> [1/6] Resolving AL2023 ARM64 AMI in ${AWS_REGION}"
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
    --block-device-mappings "[{\"DeviceName\":\"/dev/xvda\",\"Ebs\":{\"VolumeSize\":${vol_gb},\"VolumeType\":\"gp3\",\"DeleteOnTermination\":true}}]" \
    --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=${RUN_ID}-${role}},{Key=Project,Value=Hallow}]" \
    --query 'Instances[0].InstanceId' --output text
}

log "==> [3/6] Launching 3 EC2 nodes: LOADGEN (${INSTANCE_TYPE}), SUT (${INSTANCE_TYPE}), CLICKHOUSE (${CH_INSTANCE_TYPE})"
LOADGEN_ID="$(launch_node loadgen "${INSTANCE_TYPE}" 20)"
SUT_ID="$(launch_node sut "${INSTANCE_TYPE}" 30)"
CH_ID="$(launch_node clickhouse "${CH_INSTANCE_TYPE}" 40)"
INSTANCE_IDS=("${LOADGEN_ID}" "${SUT_ID}" "${CH_ID}")

"${AWS_CMD[@]}" ec2 wait instance-running --instance-ids "${INSTANCE_IDS[@]}"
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
sudo dnf install -y docker curl jq python3
sudo systemctl enable --now docker
DATA_DIR=/var/lib/clickhouse-bench
sudo mkdir -p \"\$DATA_DIR\"
if lsblk -dn -o NAME,TYPE | awk '\$2==\"disk\"' | grep -q nvme1n1; then
  sudo mkfs.ext4 -F /dev/nvme1n1
  sudo mount /dev/nvme1n1 \"\$DATA_DIR\"
fi
sudo chmod 777 \"\$DATA_DIR\"
sudo docker pull ${CLICKHOUSE_IMAGE}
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
git -C "${REPO_ROOT}" archive --format=tar.gz HEAD > "${TARBALL}"
scp "${SSH_OPTS[@]}" -q "${TARBALL}" "ec2-user@${SUT_PUB}:/home/ec2-user/hallow-src.tar.gz"
rm -f "${TARBALL}"

rssh "${SUT_PUB}" "set -euo pipefail
sudo dnf install -y gcc make pkgconfig openssl-devel tar gzip jq python3 curl
curl -fsSL https://sh.rustup.rs | sh -s -- -y --default-toolchain stable
source \"\$HOME/.cargo/env\"
mkdir -p \"\$HOME/hallow-src\" \"\$HOME/bin\"
tar -xzf \"\$HOME/hallow-src.tar.gz\" -C \"\$HOME/hallow-src\"
(cd \"\$HOME/hallow-src\" && cargo build --release --bin hallow --bin hallow-benchgen)
cp \"\$HOME/hallow-src/target/release/hallow\" \"\$HOME/bin/hallow\"
cp \"\$HOME/hallow-src/target/release/hallow-benchgen\" \"\$HOME/bin/hallow-benchgen\"
"
scp "${SSH_OPTS[@]}" -q "ec2-user@${SUT_PUB}:/home/ec2-user/bin/hallow-benchgen" "${RAW_DIR}/hallow-benchgen.bin"
scp "${SSH_OPTS[@]}" -q "${RAW_DIR}/hallow-benchgen.bin" "ec2-user@${LOADGEN_PUB}:/home/ec2-user/hallow-benchgen"
rm -f "${RAW_DIR}/hallow-benchgen.bin"
rssh "${LOADGEN_PUB}" "sudo dnf install -y python3 curl jq && chmod +x /home/ec2-user/hallow-benchgen"

# Install 1-second /proc/stat CPU monitor on SUT and CLICKHOUSE
CPU_MON_PY='
import json, signal, sys, time
stop = False
signal.signal(signal.SIGTERM, lambda *_: globals().__setitem__("stop", True))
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
out = {"samples": samples, "avg_cpu_pct": round(sum(samples)/max(1,len(samples)), 2), "peak_cpu_pct": max(samples) if samples else 0.0}
open(sys.argv[1], "w").write(json.dumps(out))
'
for host in "${SUT_PUB}" "${CH_PUB}"; do
  printf '%s\n' "${CPU_MON_PY}" | ssh "${SSH_OPTS[@]}" "ec2-user@${host}" "cat > /home/ec2-user/cpu_mon.py"
done

log "==> [5/6] Running ClickHouse 25.1 batching matrix: batch_sizes=[${BATCH_SIZES}], duration=${DURATION_SECS}s"
for bs in ${BATCH_SIZES}; do
  log "=== Benchmarking batch_max_rows=${bs} (${DURATION_SECS}s sustained, real ClickHouse 25.1) ==="
  tbl="hallow_logs_${bs}"
  rssh "${CH_PUB}" "set -euo pipefail
curl -fsS -X POST 'http://127.0.0.1:8123/' --data-binary \"DROP TABLE IF EXISTS default.${tbl} SYNC\"
curl -fsS -X POST 'http://127.0.0.1:8123/' --data-binary \"CREATE TABLE default.${tbl} (timestamp_ns UInt64, severity_num UInt8, severity LowCardinality(String), service LowCardinality(String), body String) ENGINE = MergeTree ORDER BY (service, timestamp_ns)\"
curl -fsS -X POST 'http://127.0.0.1:8123/' --data-binary \"SYSTEM FLUSH LOGS\"
"

  cat <<TOML | ssh "${SSH_OPTS[@]}" "ec2-user@${SUT_PUB}" "cat > /home/ec2-user/hallow-ch-${bs}.toml"
[ingress]
grpc_addr = "127.0.0.1:4317"
http_addr = "0.0.0.0:4318"
admin_addr = "0.0.0.0:9090"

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

  rssh "${SUT_PUB}" "pkill -9 -x hallow >/dev/null 2>&1 || true; /home/ec2-user/bin/hallow validate -c /home/ec2-user/hallow-ch-${bs}.toml && nohup /home/ec2-user/bin/hallow run -c /home/ec2-user/hallow-ch-${bs}.toml >/home/ec2-user/hallow-${bs}.log 2>&1 & sleep 2"

  # Start CPU monitors on SUT and CLICKHOUSE
  rssh "${SUT_PUB}" "nohup python3 /home/ec2-user/cpu_mon.py /home/ec2-user/cpu_${bs}.json >/dev/null 2>&1 & echo \$! > /home/ec2-user/cpu_mon.pid"
  rssh "${CH_PUB}" "nohup python3 /home/ec2-user/cpu_mon.py /home/ec2-user/cpu_${bs}.json >/dev/null 2>&1 & echo \$! > /home/ec2-user/cpu_mon.pid"

  t0_ns="$(date +%s%N)"
  # Drive sustained HEC load into Hallow for DURATION_SECS using hallow-benchgen
  load_out="$(rssh "${LOADGEN_PUB}" "/home/ec2-user/hallow-benchgen --mode splunk-hec --target 'http://${SUT_PRIV}:8088/services/collector/event' --auth-header 'Splunk bench-tok' --duration-secs ${DURATION_SECS} --event-bytes 256 --logs-per-batch 250 --concurrency 8 --drain-wait-ms 0")"

  # Poll ClickHouse SELECT count() until rows stabilize / match sent (or 120s timeout)
  last_rows=0
  stable_ticks=0
  for _ in $(seq 1 240); do
    cur_rows="$(rssh "${CH_PUB}" "curl -fsS 'http://127.0.0.1:8123/?query=SELECT+count()+FROM+default.${tbl}' | tr -d '[:space:]'")"
    if [[ "${cur_rows}" -eq "${last_rows}" && "${cur_rows}" -gt 0 ]]; then
      stable_ticks=$((stable_ticks + 1))
      if [[ "${stable_ticks}" -ge 6 ]]; then break; fi
    else
      stable_ticks=0
      last_rows="${cur_rows}"
    fi
    sleep 0.5
  done
  t1_ns="$(date +%s%N)"

  # Stop CPU monitors and collect ClickHouse system tables + Hallow Prometheus metrics
  rssh "${SUT_PUB}" "kill -TERM \$(cat /home/ec2-user/cpu_mon.pid) >/dev/null 2>&1 || true; sleep 1"
  rssh "${CH_PUB}" "kill -TERM \$(cat /home/ec2-user/cpu_mon.pid) >/dev/null 2>&1 || true; sleep 1"

  sut_cpu="$(rssh "${SUT_PUB}" "cat /home/ec2-user/cpu_${bs}.json")"
  ch_cpu="$(rssh "${CH_PUB}" "cat /home/ec2-user/cpu_${bs}.json")"
  hallow_prom="$(rssh "${SUT_PUB}" "curl -fsS http://127.0.0.1:9090/metrics | grep -E 'hallow_dest_(events_sent|batches_sent|failures|retries|dropped_events)' || true")"
  ch_stats="$(rssh "${CH_PUB}" "set -euo pipefail
curl -fsS -X POST 'http://127.0.0.1:8123/' --data-binary 'SYSTEM FLUSH LOGS'
rows=\$(curl -fsS 'http://127.0.0.1:8123/?query=SELECT+count()+FROM+default.${tbl}' | tr -d '[:space:]')
parts=\$(curl -fsS \"http://127.0.0.1:8123/?query=SELECT+count()+FROM+system.parts+WHERE+table='${tbl}'+AND+active=1\" | tr -d '[:space:]')
ok_inserts=\$(curl -fsS \"http://127.0.0.1:8123/?query=SELECT+count()+FROM+system.query_log+WHERE+query_kind='Insert'+AND+type='QueryFinish'+AND+has(tables,'default.${tbl}')\" | tr -d '[:space:]')
err_inserts=\$(curl -fsS \"http://127.0.0.1:8123/?query=SELECT+count()+FROM+system.query_log+WHERE+query_kind='Insert'+AND+type+LIKE+'Exception%'+AND+position(query,'${tbl}')>0\" | tr -d '[:space:]')
echo \"{\\\"rows\\\":\${rows},\\\"active_parts\\\":\${parts},\\\"ok_inserts\\\":\${ok_inserts},\\\"rejected_inserts\\\":\${err_inserts}}\"
")"

  python3 - "${RAW_DIR}/batch_${bs}.json" "${bs}" "${t0_ns}" "${t1_ns}" "${ch_stats}" "${sut_cpu}" "${ch_cpu}" "${hallow_prom}" "${load_out}" "${GIT_COMMIT}" <<'PYEOF'
import json, sys
out_path, bs, t0, t1, ch_s, sut_c, ch_c, prom, load_s, commit = sys.argv[1:11]
ch = json.loads(ch_s)
sc = json.loads(sut_c)
cc = json.loads(ch_c)
elapsed_s = max(0.001, (int(t1) - int(t0)) / 1e9)
rows = int(ch["rows"])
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
rec = {
    "git_commit": commit,
    "batch_max_rows": int(bs),
    "elapsed_s": round(elapsed_s, 2),
    "delivered_rows": rows,
    "delivered_rows_per_s": delivered_rps,
    "ok_inserts": ok_ins,
    "inserts_per_s": inserts_ps,
    "active_parts": int(ch["active_parts"]),
    "rejected_inserts": rej_ins,
    "clickhouse_avg_cpu_pct": cc["avg_cpu_pct"],
    "clickhouse_peak_cpu_pct": cc["peak_cpu_pct"],
    "hallow_avg_cpu_pct": sc["avg_cpu_pct"],
    "hallow_peak_cpu_pct": sc["peak_cpu_pct"],
    "bottleneck": bottleneck,
    "hallow_prom": prom.splitlines(),
    "loadgen_raw": load_s,
}
open(out_path, "w").write(json.dumps(rec, indent=2))
print(json.dumps(rec, indent=2))
PYEOF
done

log "==> [6/6] Writing Markdown summary to ${REPORT_MD}"
python3 - "${RAW_DIR}" "${REPORT_MD}" "${GIT_COMMIT}" "${INSTANCE_TYPE}" "${CH_INSTANCE_TYPE}" "${CLICKHOUSE_IMAGE}" <<'PYEOF'
import glob, json, os, sys
raw_dir, report_md, commit, sut_t, ch_t, ch_img = sys.argv[1:7]
rows = [json.load(open(p)) for p in sorted(glob.glob(os.path.join(raw_dir, "batch_*.json")), key=lambda x: int(os.path.basename(x).split("_")[1].split(".")[0]))]
lines = [
    "# Task 6 — Real ClickHouse 25.1 Per-Destination Batching Results",
    "",
    f"- **Git commit:** `{commit}`",
    f"- **Hallow SUT:** `{sut_t}` · **ClickHouse host:** `{ch_t}` (`{ch_img}`)",
    f"- **Raw results:** `{os.path.relpath(raw_dir)}`",
    "",
    "| Batch Size (rows) | Delivered Rows/s | Inserts/s | Active Parts | Rejected Inserts | ClickHouse CPU (avg/peak) | Hallow CPU (avg/peak) | Bottleneck |",
    "| ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |",
]
for r in rows:
    lines.append(
        f"| {r['batch_max_rows']:,} | {r['delivered_rows_per_s']:,.1f} | {r['inserts_per_s']:,.2f} "
        f"| {r['active_parts']:,} | {r['rejected_inserts']:,} "
        f"| {r['clickhouse_avg_cpu_pct']:.1f}% / {r['clickhouse_peak_cpu_pct']:.1f}% "
        f"| {r['hallow_avg_cpu_pct']:.1f}% / {r['hallow_peak_cpu_pct']:.1f}% "
        f"| `{r['bottleneck']}` |"
    )
open(report_md, "w").write("\n".join(lines) + "\n")
print(f"Wrote {report_md} ({len(rows)} rows)")
PYEOF
