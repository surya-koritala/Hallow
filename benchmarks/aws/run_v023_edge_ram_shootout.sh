#!/usr/bin/env bash
# Reproducible AWS EC2 Sustained (>=60s) Edge Agent Shootout
# (Hallow --profile edge vs Fluent Bit 3.2 Native C + Lua vs Vector 0.64.0 vs OTel Collector Contrib)
# Provisioning: 1x c7gd.2xlarge (SUT, local NVMe) + 1x c7g.2xlarge (LOADGEN/SINK) on Amazon Linux 2023.
#
# Methodology:
#   - Minimum 5M logical events per agent (>= 5,555,560 physical CRI lines) and >= 60s steady window.
#   - First-to-last delivered timing excluding startup: startup_ms is measured via a readiness probe
#     before the timed corpus is moved in, and headline steady throughput uses
#     events_delivered / ((last_log_us - first_log_us) / 1e6).
#   - Same output format on both sides: Hallow (clickhouse json_each_row), Fluent Bit (json_lines),
#     and Vector (json + newline_delimited) all emit uncompressed HTTP JSON NDJSON to the identical
#     sink; OTel Collector emits OTLP/HTTP JSON (encoding: json) and is labeled accordingly.
#   - Repeats: REPEATS=3 (default) with rotated agent order; median, min, and max reported.
#   - Fluent Bit masking: runs BOTH Fluent Bit's fastest native C parser+modify filter (0 Lua)
#     AND Lua inline regex fallback, publishing ALL agent configs into ${OUT_DIR}/configs/
#     (reference copies also published under benchmarks/configs/edge/).
#   - Safety: requires explicit AWS_PROFILE, auto-terminate shutdown timer in user-data,
#     --instance-initiated-shutdown-behavior terminate, preflight runtime guard, and verified teardown.
#
# Usage:
#   AWS_PROFILE=myprofile AWS_REGION=us-east-2 ./benchmarks/aws/run_v023_edge_ram_shootout.sh

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT_DIR"

AWS_PROFILE="${AWS_PROFILE:-}"
AWS_REGION="${AWS_REGION:-us-east-2}"
SUT_INSTANCE_TYPE="${SUT_INSTANCE_TYPE:-c7gd.2xlarge}"
LG_INSTANCE_TYPE="${LG_INSTANCE_TYPE:-c7g.2xlarge}"
AUTO_TERMINATE_MINS="${AUTO_TERMINATE_MINS:-300}"
VECTOR_VER="${VECTOR_VER:-0.64.0}"
OTEL_VER="${OTEL_VER:-0.167.0}"
FLUENTBIT_VER="${FLUENTBIT_VER:-3.2}"
REPEATS="${REPEATS:-3}"
SAME_CORPUS_ALL="${SAME_CORPUS_ALL:-0}"
ALLOW_EBS_FALLBACK="${ALLOW_EBS_FALLBACK:-0}"
ALLOW_SMALL_SMOKE="${ALLOW_SMALL_SMOKE:-0}"

if [ -z "$AWS_PROFILE" ]; then
  echo "ERROR: AWS_PROFILE must be set (refusing to use the default AWS profile)." >&2
  exit 2
fi

# Per-agent physical CRI line counts (divisible by 10: 8 'F' + 1 'P' + 1 'F' = 9 logical events).
# Every agent receives >= 5,000,000 logical events (>= 5,555,560 physical lines) and sustains >= 60s on NVMe.
HALLOW_CRI_LINES="${HALLOW_CRI_LINES:-60000000}"
FB_NATIVE_CRI_LINES="${FB_NATIVE_CRI_LINES:-12000000}"
FB_LUA_CRI_LINES="${FB_LUA_CRI_LINES:-6000000}"
VECTOR_CRI_LINES="${VECTOR_CRI_LINES:-6500000}"
OTEL_CRI_LINES="${OTEL_CRI_LINES:-6000000}"

if [ "$SAME_CORPUS_ALL" = "1" ]; then
  FB_NATIVE_CRI_LINES="$HALLOW_CRI_LINES"
  FB_LUA_CRI_LINES="$HALLOW_CRI_LINES"
  VECTOR_CRI_LINES="$HALLOW_CRI_LINES"
  OTEL_CRI_LINES="$HALLOW_CRI_LINES"
fi

W1_TIGHT_MEM_MAX="${W1_TIGHT_MEM_MAX:-128M}"
W1_MEM_MAX="${W1_MEM_MAX:-512M}"
W1_TIMEOUT_S="${W1_TIMEOUT_S:-300}"
W2_MEM_MAX="${W2_MEM_MAX:-128M}"
W2_DURATION_S="${W2_DURATION_S:-60}"

# Preflight estimated runtime guard (refuse to start if run could exceed AUTO_TERMINATE_MINS).
# Provisioning ~15m + (2 W1 suites * 5 agents * REPEATS * ~95s) + (1 W2 suite * 4 agents * REPEATS * (W2_DURATION_S+15s))
EST_SECS=$(( 900 + (2 * 5 * REPEATS * 95) + (4 * REPEATS * (W2_DURATION_S + 15)) ))
EST_MINS=$(( (EST_SECS + 59) / 60 ))
if [ "$EST_MINS" -ge "$AUTO_TERMINATE_MINS" ]; then
  echo "ERROR: Estimated runtime (${EST_MINS} min for REPEATS=${REPEATS}) >= AUTO_TERMINATE_MINS (${AUTO_TERMINATE_MINS} min)." >&2
  echo "       Raise AUTO_TERMINATE_MINS or reduce REPEATS." >&2
  exit 2
fi

RUN_ID="${RUN_ID:-$(date -u +%Y%m%dT%H%M%SZ)-$(openssl rand -hex 3)}"
BASE_OUT_DIR="${BASE_OUT_DIR:-$ROOT_DIR/benchmarks/results/raw/edge-ram-sustained}"
OUT_DIR="${OUT_DIR:-${BASE_OUT_DIR}/run-${RUN_ID}}"
mkdir -p "${OUT_DIR}/configs" "${OUT_DIR}/runs"

LOG_FILE="${OUT_DIR}/edge-shootout.log"
RESULTS_TSV="${OUT_DIR}/results.tsv"
SUMMARY_MD="${OUT_DIR}/summary.md"
: > "$LOG_FILE"

log() {
  printf '%s\n' "$*" | tee -a "$LOG_FILE"
}

aws_cmd() {
  aws --profile "$AWS_PROFILE" --region "$AWS_REGION" "$@"
}

KEY_NAME="hallow-edge60-${RUN_ID}"
KEY_FILE="/tmp/${KEY_NAME}.pem"
SG_NAME="hallow-edge60-sg-${RUN_ID}"
SRC_TAR="/tmp/hallow-edge60-${RUN_ID}.tar.gz"
USER_DATA_FILE="${OUT_DIR}/.ec2-userdata.sh"
cat > "$USER_DATA_FILE" <<EOF
#!/bin/bash
shutdown -h +${AUTO_TERMINATE_MINS} "Hallow edge benchmark safety auto-terminate timer"
EOF

EC2_IDS=()
SUT_ID=""
LG_ID=""
SG_ID=""
CREATED_KEY=0
CLEANUP_DONE=0

cleanup() {
  local rc=$?
  if [ "$CLEANUP_DONE" -eq 1 ]; then
    return "$rc"
  fi
  CLEANUP_DONE=1
  trap - EXIT INT TERM
  set +eu
  log ""
  log "==> [CLEANUP] Tearing down ALL temporary AWS resources for RunId=${RUN_ID} (exit=${rc})..."
  local tagged_ids
  tagged_ids="$(aws_cmd ec2 describe-instances \
    --filters "Name=tag:RunId,Values=${RUN_ID}" "Name=instance-state-name,Values=pending,running,stopping,stopped" \
    --query 'Reservations[*].Instances[*].InstanceId' --output text 2>/dev/null || true)"
  local ids=()
  local id
  for id in ${EC2_IDS[@]+"${EC2_IDS[@]}"} $tagged_ids; do
    if [ -n "$id" ] && [ "$id" != "None" ]; then
      ids+=("$id")
    fi
  done
  if [ "${#ids[@]}" -gt 0 ]; then
    aws_cmd ec2 terminate-instances --instance-ids "${ids[@]}" >/dev/null 2>&1 || true
    log "    Waiting for EC2 instances (${ids[*]}) to terminate..."
    aws_cmd ec2 wait instance-terminated --instance-ids "${ids[@]}" >/dev/null 2>&1 || true
  fi
  if [ -n "$SG_ID" ]; then
    for _ in $(seq 1 6); do
      if aws_cmd ec2 delete-security-group --group-id "$SG_ID" >/dev/null 2>&1; then
        break
      fi
      sleep 3
    done
  fi
  if [ "$CREATED_KEY" -eq 1 ]; then
    aws_cmd ec2 delete-key-pair --key-name "$KEY_NAME" >/dev/null 2>&1 || true
  fi
  rm -f "$KEY_FILE" "${KEY_FILE}.pub" "$SRC_TAR" "$USER_DATA_FILE"

  local rem_run rem_all rem_run_count rem_all_count
  rem_run="$(aws_cmd ec2 describe-instances \
    --filters "Name=tag:RunId,Values=${RUN_ID}" "Name=instance-state-name,Values=pending,running,stopping,stopped" \
    --query 'Reservations[*].Instances[*].InstanceId' --output text 2>/dev/null || true)"
  rem_all="$(aws_cmd ec2 describe-instances \
    --filters "Name=tag:Project,Values=Hallow" "Name=instance-state-name,Values=pending,running,stopping,stopped" \
    --query 'Reservations[*].Instances[*].InstanceId' --output text 2>/dev/null || true)"
  rem_run_count="$(printf '%s\n' "$rem_run" | awk 'NF{c++} END{print c+0}')"
  rem_all_count="$(printf '%s\n' "$rem_all" | awk 'NF{c++} END{print c+0}')"
  log "==> [CLEANUP] Post-cleanup describe-instances check: RunId=${RUN_ID} remaining=${rem_run_count} | Project=Hallow remaining=${rem_all_count}"
  if [ "$rem_run_count" -ne 0 ]; then
    log "WARNING: Lingering instances detected for RunId=${RUN_ID}: ${rem_run}"
  fi
  exit "$rc"
}
trap cleanup EXIT INT TERM

for pair in \
  "HALLOW_CRI_LINES:${HALLOW_CRI_LINES}" \
  "FB_NATIVE_CRI_LINES:${FB_NATIVE_CRI_LINES}" \
  "FB_LUA_CRI_LINES:${FB_LUA_CRI_LINES}" \
  "VECTOR_CRI_LINES:${VECTOR_CRI_LINES}" \
  "OTEL_CRI_LINES:${OTEL_CRI_LINES}"; do
  k="${pair%%:*}"
  v="${pair##*:}"
  if ! [[ "$v" =~ ^[0-9]+$ ]] || [ "$v" -le 0 ] || [ $((v % 10)) -ne 0 ]; then
    echo "ERROR: ${k} (${v}) must be a positive integer divisible by 10" >&2
    exit 2
  fi
  logical_ev=$(( (v / 10) * 9 ))
  if [ "$ALLOW_SMALL_SMOKE" != "1" ] && [ "$logical_ev" -lt 5000000 ]; then
    echo "ERROR: ${k} (${v} lines = ${logical_ev} logical events) is below the 5,000,000-event minimum (set ALLOW_SMALL_SMOKE=1 only for local smoke tests)." >&2
    exit 2
  fi
done

agent_cri_lines() {
  case "$1" in
    hallow) echo "$HALLOW_CRI_LINES" ;;
    fluent-bit-native) echo "$FB_NATIVE_CRI_LINES" ;;
    fluent-bit-lua) echo "$FB_LUA_CRI_LINES" ;;
    vector) echo "$VECTOR_CRI_LINES" ;;
    otelcol-contrib) echo "$OTEL_CRI_LINES" ;;
    *) echo "Unknown agent for CRI lines: $1" >&2; exit 2 ;;
  esac
}

log "==> [1/7] Resolving VPC, subnet, AL2023 ARM64 AMI, and caller IP"
MY_IP="$(curl -fsS https://checkip.amazonaws.com)/32"
VPC_ID="$(aws_cmd ec2 describe-vpcs --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text)"
SUBNET_ID="$(aws_cmd ec2 describe-subnets --filters "Name=vpc-id,Values=${VPC_ID}" --query 'Subnets[0].SubnetId' --output text)"
AMI_ID="$(aws_cmd ssm get-parameter --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64 --query 'Parameter.Value' --output text)"
log "    Profile=${AWS_PROFILE} Region=${AWS_REGION} VPC=${VPC_ID} Subnet=${SUBNET_ID} AMI=${AMI_ID}"
log "    SUT=${SUT_INSTANCE_TYPE} (NVMe) | LOADGEN=${LG_INSTANCE_TYPE} | REPEATS=${REPEATS} | Est=${EST_MINS}m / Guard=${AUTO_TERMINATE_MINS}m"
log "    CRI lines: hallow=${HALLOW_CRI_LINES} fb_native=${FB_NATIVE_CRI_LINES} fb_lua=${FB_LUA_CRI_LINES} vector=${VECTOR_CRI_LINES} otel=${OTEL_CRI_LINES} | W2=${W2_DURATION_S}s"

log "==> [2/7] Creating ephemeral SSH key & locked-down Security Group"
ssh-keygen -t ed25519 -N "" -f "$KEY_FILE" -q
chmod 600 "$KEY_FILE"
aws_cmd ec2 import-key-pair --key-name "$KEY_NAME" --public-key-material "fileb://${KEY_FILE}.pub" >/dev/null
CREATED_KEY=1

SG_ID="$(aws_cmd ec2 create-security-group \
  --group-name "$SG_NAME" \
  --description "Temp Hallow sustained edge agent shootout SG ${RUN_ID}" \
  --vpc-id "$VPC_ID" \
  --query 'GroupId' --output text)"
aws_cmd ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 22 --cidr "$MY_IP" >/dev/null
aws_cmd ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 0-65535 --source-group "$SG_ID" >/dev/null
aws_cmd ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol udp --port 0-65535 --source-group "$SG_ID" >/dev/null

log "==> [3/7] Launching ${SUT_INSTANCE_TYPE} (SUT) + ${LG_INSTANCE_TYPE} (LOADGEN) in same subnet"
SUT_ID="$(aws_cmd ec2 run-instances \
  --image-id "$AMI_ID" --instance-type "$SUT_INSTANCE_TYPE" \
  --key-name "$KEY_NAME" --security-group-ids "$SG_ID" --subnet-id "$SUBNET_ID" \
  --associate-public-ip-address \
  --instance-initiated-shutdown-behavior terminate \
  --user-data "file://${USER_DATA_FILE}" \
  --block-device-mappings '[{"DeviceName":"/dev/xvda","Ebs":{"VolumeSize":32,"VolumeType":"gp3","DeleteOnTermination":true}}]' \
  --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=hallow-edge60-sut-${RUN_ID}},{Key=Project,Value=Hallow},{Key=RunId,Value=${RUN_ID}}]" \
  --query 'Instances[0].InstanceId' --output text)"
EC2_IDS+=("$SUT_ID")

LG_ID="$(aws_cmd ec2 run-instances \
  --image-id "$AMI_ID" --instance-type "$LG_INSTANCE_TYPE" \
  --key-name "$KEY_NAME" --security-group-ids "$SG_ID" --subnet-id "$SUBNET_ID" \
  --associate-public-ip-address \
  --instance-initiated-shutdown-behavior terminate \
  --user-data "file://${USER_DATA_FILE}" \
  --block-device-mappings '[{"DeviceName":"/dev/xvda","Ebs":{"VolumeSize":20,"VolumeType":"gp3","DeleteOnTermination":true}}]' \
  --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=hallow-edge60-lg-${RUN_ID}},{Key=Project,Value=Hallow},{Key=RunId,Value=${RUN_ID}}]" \
  --query 'Instances[0].InstanceId' --output text)"
EC2_IDS+=("$LG_ID")

log "    SUT=${SUT_ID} | LOADGEN=${LG_ID} — waiting for running..."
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
  log "ERROR: SSH timeout waiting for ${host}"
  exit 1
}

log "==> [4/6] Waiting for SSH, uploading repo, and provisioning LOADGEN + SUT in parallel"
wait_ssh "$SUT_PUB"
wait_ssh "$LG_PUB"

COPYFILE_DISABLE=1 tar \
  --exclude='./target' \
  --exclude='./fuzz/target' \
  --exclude='./fuzz/corpus' \
  --exclude='./fuzz/artifacts' \
  --exclude='./ui/node_modules' \
  --exclude='./benchmarks/results' \
  --exclude='./.git' \
  -czf "$SRC_TAR" .
scp $SSH_OPTS -q "$SRC_TAR" "ec2-user@${SUT_PUB}:/tmp/hallow-src.tar.gz"

# ---- Build & launch compiled multi-threaded Rust edge_bench_sink on LOADGEN in parallel ----
ssh $SSH_OPTS "ec2-user@${LG_PUB}" bash <<'REMOTE_LG_BUILD' > "${OUT_DIR}/loadgen-build.log" 2>&1 &
set -euo pipefail
sudo dnf install -y -q gcc make tar gzip >/dev/null
if ! command -v cargo >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain 1.97.1 --profile minimal -q
fi
source "$HOME/.cargo/env"

mkdir -p "$HOME/edge_bench_sink/src"
cat > "$HOME/edge_bench_sink/Cargo.toml" <<'TOML'
[package]
name = "edge_bench_sink"
version = "0.1.0"
edition = "2021"

[dependencies]
flate2 = { version = "1", default-features = false, features = ["rust_backend"] }

[profile.release]
opt-level = 3
lto = "thin"
codegen-units = 1
TOML

cat > "$HOME/edge_bench_sink/src/main.rs" <<'RUST'
use flate2::read::{GzDecoder, ZlibDecoder};
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

struct Stats {
    log_requests: AtomicU64,
    log_bytes: AtomicU64,
    log_raw_bytes: AtomicU64,
    log_events: AtomicU64,
    metric_requests: AtomicU64,
    metric_bytes: AtomicU64,
    metric_raw_bytes: AtomicU64,
    prom_scrapes: AtomicU64,
    pii_leaks: AtomicU64,
    email_leaks: AtomicU64,
    cc_leaks: AtomicU64,
    first_log_us: AtomicU64,
    last_log_us: AtomicU64,
    epoch: Mutex<Instant>,
}

impl Stats {
    fn new() -> Self {
        Self {
            log_requests: AtomicU64::new(0),
            log_bytes: AtomicU64::new(0),
            log_raw_bytes: AtomicU64::new(0),
            log_events: AtomicU64::new(0),
            metric_requests: AtomicU64::new(0),
            metric_bytes: AtomicU64::new(0),
            metric_raw_bytes: AtomicU64::new(0),
            prom_scrapes: AtomicU64::new(0),
            pii_leaks: AtomicU64::new(0),
            email_leaks: AtomicU64::new(0),
            cc_leaks: AtomicU64::new(0),
            first_log_us: AtomicU64::new(u64::MAX),
            last_log_us: AtomicU64::new(0),
            epoch: Mutex::new(Instant::now()),
        }
    }

    fn reset(&self) {
        if let Ok(mut e) = self.epoch.lock() {
            *e = Instant::now();
        }
        self.log_requests.store(0, Ordering::SeqCst);
        self.log_bytes.store(0, Ordering::SeqCst);
        self.log_raw_bytes.store(0, Ordering::SeqCst);
        self.log_events.store(0, Ordering::SeqCst);
        self.metric_requests.store(0, Ordering::SeqCst);
        self.metric_bytes.store(0, Ordering::SeqCst);
        self.metric_raw_bytes.store(0, Ordering::SeqCst);
        self.prom_scrapes.store(0, Ordering::SeqCst);
        self.pii_leaks.store(0, Ordering::SeqCst);
        self.email_leaks.store(0, Ordering::SeqCst);
        self.cc_leaks.store(0, Ordering::SeqCst);
        self.first_log_us.store(u64::MAX, Ordering::SeqCst);
        self.last_log_us.store(0, Ordering::SeqCst);
    }

    fn elapsed_us(&self) -> u64 {
        match self.epoch.lock() {
            Ok(e) => e.elapsed().as_micros() as u64,
            Err(_) => 0,
        }
    }

    fn to_json(&self) -> String {
        let f_us = self.first_log_us.load(Ordering::Relaxed);
        let first = if f_us == u64::MAX { 0 } else { f_us };
        format!(
            "{{\"log_requests\":{},\"log_bytes\":{},\"log_raw_bytes\":{},\"log_events\":{},\"metric_requests\":{},\"metric_bytes\":{},\"metric_raw_bytes\":{},\"prom_scrapes\":{},\"pii_leaks\":{},\"email_leaks\":{},\"cc_leaks\":{},\"first_log_us\":{},\"last_log_us\":{}}}",
            self.log_requests.load(Ordering::Relaxed),
            self.log_bytes.load(Ordering::Relaxed),
            self.log_raw_bytes.load(Ordering::Relaxed),
            self.log_events.load(Ordering::Relaxed),
            self.metric_requests.load(Ordering::Relaxed),
            self.metric_bytes.load(Ordering::Relaxed),
            self.metric_raw_bytes.load(Ordering::Relaxed),
            self.prom_scrapes.load(Ordering::Relaxed),
            self.pii_leaks.load(Ordering::Relaxed),
            self.email_leaks.load(Ordering::Relaxed),
            self.cc_leaks.load(Ordering::Relaxed),
            first,
            self.last_log_us.load(Ordering::Relaxed),
        )
    }
}

fn count_subslice(haystack: &[u8], needle: &[u8]) -> u64 {
    if needle.is_empty() || haystack.len() < needle.len() {
        return 0;
    }
    let first = needle[0];
    let nlen = needle.len();
    let mut count = 0u64;
    let mut i = 0usize;
    let limit = haystack.len() - nlen;
    while i <= limit {
        if haystack[i] == first && &haystack[i..i + nlen] == needle {
            count += 1;
            i += nlen;
        } else {
            i += 1;
        }
    }
    count
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let b = *buf.get(*pos)?;
        *pos += 1;
        val |= u64::from(b & 0x7f).checked_shl(shift)?;
        if (b & 0x80) == 0 {
            return Some(val);
        }
        shift += 7;
    }
    None
}

fn skip_proto_field(buf: &[u8], pos: &mut usize, wire_type: u64) -> Option<()> {
    match wire_type {
        0 => {
            read_varint(buf, pos)?;
            Some(())
        }
        1 => {
            *pos = pos.checked_add(8)?;
            (*pos <= buf.len()).then_some(())
        }
        2 => {
            let len = read_varint(buf, pos)? as usize;
            *pos = pos.checked_add(len)?;
            (*pos <= buf.len()).then_some(())
        }
        5 => {
            *pos = pos.checked_add(4)?;
            (*pos <= buf.len()).then_some(())
        }
        _ => None,
    }
}

fn count_otlp_protobuf_logs(buf: &[u8]) -> u64 {
    let mut total = 0u64;
    let mut pos = 0usize;
    while pos < buf.len() {
        let Some(tag) = read_varint(buf, &mut pos) else { break };
        let fnum = tag >> 3;
        let wtype = tag & 7;
        if fnum == 1 && wtype == 2 {
            let Some(len) = read_varint(buf, &mut pos) else { break };
            let end = pos.saturating_add(len as usize).min(buf.len());
            let rl = &buf[pos..end];
            pos = end;
            let mut rp = 0usize;
            while rp < rl.len() {
                let Some(rtag) = read_varint(rl, &mut rp) else { break };
                let rf = rtag >> 3;
                let rw = rtag & 7;
                if rf == 2 && rw == 2 {
                    let Some(slen) = read_varint(rl, &mut rp) else { break };
                    let send = rp.saturating_add(slen as usize).min(rl.len());
                    let sl = &rl[rp..send];
                    rp = send;
                    let mut sp = 0usize;
                    while sp < sl.len() {
                        let Some(stag) = read_varint(sl, &mut sp) else { break };
                        let sf = stag >> 3;
                        let sw = stag & 7;
                        if sf == 2 && sw == 2 {
                            total += 1;
                        }
                        if skip_proto_field(sl, &mut sp, sw).is_none() {
                            break;
                        }
                    }
                } else if skip_proto_field(rl, &mut rp, rw).is_none() {
                    break;
                }
            }
        } else if skip_proto_field(buf, &mut pos, wtype).is_none() {
            break;
        }
    }
    total
}

fn count_json_array_items(slice: &[u8]) -> u64 {
    let mut in_str = false;
    let mut esc = false;
    let mut depth = 0usize;
    let mut items = 0u64;
    let mut seen_val = false;
    for &b in slice {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        if depth == 0 {
            if b == b'[' {
                depth = 1;
            } else if !b.is_ascii_whitespace() {
                break;
            }
            continue;
        }
        match b {
            b'"' => {
                if depth == 1 {
                    seen_val = true;
                }
                in_str = true;
            }
            b'{' | b'[' => {
                if depth == 1 {
                    seen_val = true;
                }
                depth += 1;
            }
            b'}' => {
                depth = depth.saturating_sub(1);
            }
            b']' => {
                if depth == 1 {
                    if seen_val {
                        items += 1;
                    }
                    break;
                }
                depth = depth.saturating_sub(1);
            }
            b',' => {
                if depth == 1 {
                    items += 1;
                }
            }
            _ => {
                if depth == 1 && !b.is_ascii_whitespace() {
                    seen_val = true;
                }
            }
        }
    }
    items
}

fn count_top_level_json_objects(slice: &[u8]) -> u64 {
    let mut in_str = false;
    let mut esc = false;
    let mut depth = 0usize;
    let mut objs = 0u64;
    for &b in slice {
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'{' => {
                if depth == 0 {
                    objs += 1;
                }
                depth += 1;
            }
            b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    objs
}

fn count_otlp_json_logs(slice: &[u8]) -> u64 {
    let needle = b"\"logRecords\"";
    let nlen = needle.len();
    let mut total = 0u64;
    let mut i = 0usize;
    while i + nlen < slice.len() {
        if &slice[i..i + nlen] == needle {
            let mut j = i + nlen;
            while j < slice.len() && (slice[j].is_ascii_whitespace() || slice[j] == b':') {
                j += 1;
            }
            if j < slice.len() && slice[j] == b'[' {
                total += count_json_array_items(&slice[j..]);
            }
            i = j;
        } else {
            i += 1;
        }
    }
    total
}

fn count_log_events(content_type: &str, data: &[u8]) -> u64 {
    let mut start = 0usize;
    while start < data.len() && data[start].is_ascii_whitespace() {
        start += 1;
    }
    if start >= data.len() {
        return 0;
    }
    let trimmed = &data[start..];
    if content_type.contains("protobuf") || (trimmed[0] != b'{' && trimmed[0] != b'[' && trimmed[0] == 0x0a) {
        let n = count_otlp_protobuf_logs(data);
        if n > 0 {
            return n;
        }
    }
    if trimmed[0] == b'[' {
        return count_json_array_items(trimmed);
    }
    if trimmed[0] == b'{' {
        let top = count_top_level_json_objects(trimmed);
        if top == 1 && count_subslice(trimmed, b"\"resourceLogs\"") > 0 && count_subslice(trimmed, b"\"logRecords\"") > 0 {
            let n = count_otlp_json_logs(trimmed);
            if n > 0 {
                return n;
            }
        }
        if top > 0 {
            return top;
        }
    }
    trimmed
        .split(|&b| b == b'\n')
        .filter(|line| line.iter().any(|b| !b.is_ascii_whitespace()))
        .count() as u64
}

fn build_prometheus_2000_series() -> Vec<u8> {
    let mut out = String::with_capacity(220_000);
    let families: [(&str, &str, &str); 4] = [
        ("edge_bench_http_requests_total", "counter", "Total synthetic edge HTTP requests"),
        ("edge_bench_cpu_usage_ratio", "gauge", "Synthetic CPU utilization ratio"),
        ("edge_bench_memory_bytes", "gauge", "Synthetic process memory usage bytes"),
        ("edge_bench_queue_depth", "gauge", "Synthetic outbound queue depth"),
    ];
    for (fidx, (name, mtype, help)) in families.iter().enumerate() {
        let _ = writeln!(out, "# HELP {name} {help}");
        let _ = writeln!(out, "# TYPE {name} {mtype}");
        for svc in 0..10 {
            for pod in 0..50 {
                let val = match fidx {
                    0 => format!("{}", 10000 + svc * 500 + pod * 7),
                    1 => format!("{:.3}", 0.10 + ((svc * 50 + pod) % 80) as f64 / 100.0),
                    2 => format!("{}", 67108864 + (svc * 50 + pod) * 16384),
                    _ => format!("{}", (svc * 13 + pod) % 256),
                };
                let _ = writeln!(
                    out,
                    "{name}{{service=\"svc-{svc:02}\",instance=\"pod-{pod:02}\",env=\"prod\"}} {val}"
                );
            }
        }
    }
    out.into_bytes()
}

struct HttpRequest {
    method: String,
    path: String,
    content_type: String,
    content_encoding: String,
    close: bool,
    body: Vec<u8>,
}

fn read_http_request(
    reader: &mut BufReader<TcpStream>,
    writer: &mut TcpStream,
) -> std::io::Result<Option<HttpRequest>> {
    let mut req_line = String::new();
    let n = reader.read_line(&mut req_line)?;
    if n == 0 {
        return Ok(None);
    }
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("/").to_string();
    let version = parts.next().unwrap_or("HTTP/1.1");

    let mut content_len: Option<usize> = None;
    let mut chunked = false;
    let mut content_type = String::new();
    let mut content_encoding = String::new();
    let mut close = version.eq_ignore_ascii_case("HTTP/1.0");
    let mut expect_continue = false;

    loop {
        let mut hline = String::new();
        let hn = reader.read_line(&mut hline)?;
        if hn == 0 || hline == "\r\n" || hline == "\n" {
            break;
        }
        if let Some((k, v)) = hline.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vt = v.trim();
            match kl.as_str() {
                "content-length" => {
                    content_len = vt.parse::<usize>().ok();
                }
                "transfer-encoding" => {
                    if vt.to_ascii_lowercase().contains("chunked") {
                        chunked = true;
                    }
                }
                "content-type" => {
                    content_type = vt.to_ascii_lowercase();
                }
                "content-encoding" => {
                    content_encoding = vt.to_ascii_lowercase();
                }
                "connection" => {
                    let vl = vt.to_ascii_lowercase();
                    if vl.contains("close") {
                        close = true;
                    } else if vl.contains("keep-alive") {
                        close = false;
                    }
                }
                "expect" => {
                    if vt.to_ascii_lowercase().contains("100-continue") {
                        expect_continue = true;
                    }
                }
                _ => {}
            }
        }
    }

    if expect_continue {
        let _ = writer.write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
        let _ = writer.flush();
    }

    let mut body = Vec::new();
    if chunked {
        loop {
            let mut sz_line = String::new();
            if reader.read_line(&mut sz_line)? == 0 {
                break;
            }
            let sz_hex = sz_line.trim().split(';').next().unwrap_or("").trim();
            let sz = usize::from_str_radix(sz_hex, 16).unwrap_or(0);
            if sz == 0 {
                loop {
                    let mut tr = String::new();
                    let tn = reader.read_line(&mut tr)?;
                    if tn == 0 || tr == "\r\n" || tr == "\n" {
                        break;
                    }
                }
                break;
            }
            let prev = body.len();
            body.resize(prev + sz, 0);
            reader.read_exact(&mut body[prev..prev + sz])?;
            let mut crlf = [0u8; 2];
            let _ = reader.read_exact(&mut crlf);
        }
    } else if let Some(len) = content_len {
        if len > 0 {
            body.resize(len, 0);
            reader.read_exact(&mut body)?;
        }
    }

    Ok(Some(HttpRequest {
        method,
        path,
        content_type,
        content_encoding,
        close,
        body,
    }))
}

fn write_http_resp(
    writer: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
    close: bool,
) -> std::io::Result<()> {
    let conn = if close { "close" } else { "keep-alive" };
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: {conn}\r\n\r\n",
        body.len()
    );
    writer.write_all(header.as_bytes())?;
    if !body.is_empty() {
        writer.write_all(body)?;
    }
    writer.flush()
}

fn handle_sink_conn(stream: TcpStream, stats: Arc<Stats>) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
    let Ok(mut writer) = stream.try_clone() else { return };
    let mut reader = BufReader::with_capacity(65536, stream);

    loop {
        let req = match read_http_request(&mut reader, &mut writer) {
            Ok(Some(r)) => r,
            _ => break,
        };

        let close = req.close;
        if req.method == "GET" && req.path.starts_with("/stats") {
            let j = stats.to_json();
            if write_http_resp(&mut writer, "200 OK", "application/json", j.as_bytes(), close).is_err() {
                break;
            }
        } else if req.method == "POST" && req.path.starts_with("/reset") {
            stats.reset();
            if write_http_resp(&mut writer, "200 OK", "application/json", b"{\"ok\":true}", close).is_err() {
                break;
            }
        } else if req.method == "HEAD" || (req.method == "GET" && req.path.starts_with("/healthz")) {
            let b = if req.method == "HEAD" { &b""[..] } else { &b"ok"[..] };
            if write_http_resp(&mut writer, "200 OK", "text/plain", b, close).is_err() {
                break;
            }
        } else if req.method == "POST" {
            let raw_len = req.body.len() as u64;
            let mut decoded_buf: Vec<u8> = Vec::new();
            let decoded: &[u8] = if req.content_encoding.contains("gzip") {
                let mut dec = GzDecoder::new(&req.body[..]);
                if dec.read_to_end(&mut decoded_buf).is_ok() {
                    &decoded_buf
                } else {
                    &req.body
                }
            } else if req.content_encoding.contains("deflate") {
                let mut dec = ZlibDecoder::new(&req.body[..]);
                if dec.read_to_end(&mut decoded_buf).is_ok() {
                    &decoded_buf
                } else {
                    &req.body
                }
            } else {
                &req.body
            };

            let path_l = req.path.to_ascii_lowercase();
            let is_metrics = path_l.contains("metric") || path_l.contains("/api/v1/write");
            if is_metrics {
                stats.metric_requests.fetch_add(1, Ordering::Relaxed);
                stats.metric_raw_bytes.fetch_add(raw_len, Ordering::Relaxed);
                stats.metric_bytes.fetch_add(decoded.len() as u64, Ordering::Relaxed);
            } else {
                let now_us = stats.elapsed_us();
                let _ = stats.first_log_us.compare_exchange(
                    u64::MAX,
                    now_us,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                );
                stats.last_log_us.store(now_us, Ordering::Relaxed);

                let e_leaks = count_subslice(decoded, b"corp.example");
                let c_leaks = count_subslice(decoded, b"4111-1111-1111-1111")
                    + count_subslice(decoded, b"4111111111111111");
                if e_leaks > 0 {
                    stats.email_leaks.fetch_add(e_leaks, Ordering::Relaxed);
                }
                if c_leaks > 0 {
                    stats.cc_leaks.fetch_add(c_leaks, Ordering::Relaxed);
                }
                if e_leaks + c_leaks > 0 {
                    stats.pii_leaks.fetch_add(e_leaks + c_leaks, Ordering::Relaxed);
                }

                let events = count_log_events(&req.content_type, decoded);
                stats.log_requests.fetch_add(1, Ordering::Relaxed);
                stats.log_raw_bytes.fetch_add(raw_len, Ordering::Relaxed);
                stats.log_bytes.fetch_add(decoded.len() as u64, Ordering::Relaxed);
                stats.log_events.fetch_add(events, Ordering::Relaxed);
            }

            let is_pb = req.content_type.contains("protobuf");
            let resp_ct = if is_pb { "application/x-protobuf" } else { "application/json" };
            let resp_body: &[u8] = if is_pb { b"" } else { b"{}" };
            if write_http_resp(&mut writer, "200 OK", resp_ct, resp_body, close).is_err() {
                break;
            }
        } else {
            if write_http_resp(&mut writer, "200 OK", "text/plain", b"ok", close).is_err() {
                break;
            }
        }

        if close {
            break;
        }
    }
}

fn handle_prom_conn(stream: TcpStream, payload: Arc<Vec<u8>>, stats: Arc<Stats>) {
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
    let Ok(mut writer) = stream.try_clone() else { return };
    let mut reader = BufReader::with_capacity(8192, stream);

    loop {
        let req = match read_http_request(&mut reader, &mut writer) {
            Ok(Some(r)) => r,
            _ => break,
        };
        let close = req.close;
        if req.path.starts_with("/metrics") {
            stats.prom_scrapes.fetch_add(1, Ordering::Relaxed);
            if write_http_resp(
                &mut writer,
                "200 OK",
                "text/plain; version=0.0.4; charset=utf-8",
                &payload,
                close,
            )
            .is_err()
            {
                break;
            }
        } else {
            if write_http_resp(&mut writer, "200 OK", "text/plain", b"ok", close).is_err() {
                break;
            }
        }
        if close {
            break;
        }
    }
}

fn main() {
    let stats = Arc::new(Stats::new());
    let prom_payload = Arc::new(build_prometheus_2000_series());

    let stats_prom = Arc::clone(&stats);
    let payload_prom = Arc::clone(&prom_payload);
    thread::spawn(move || {
        let listener = TcpListener::bind("0.0.0.0:19100").expect("bind 19100");
        for stream in listener.incoming().flatten() {
            let p = Arc::clone(&payload_prom);
            let s = Arc::clone(&stats_prom);
            thread::spawn(move || handle_prom_conn(stream, p, s));
        }
    });

    let listener = TcpListener::bind("0.0.0.0:19080").expect("bind 19080");
    eprintln!("edge_bench_sink listening on :19080 (HTTP sink) and :19100 (/metrics 2000 series)");
    for stream in listener.incoming().flatten() {
        let s = Arc::clone(&stats);
        thread::spawn(move || handle_sink_conn(stream, s));
    }
}
RUST

cd "$HOME/edge_bench_sink"
cargo build --release --quiet
cp target/release/edge_bench_sink "$HOME/edge_bench_sink_bin"
chmod +x "$HOME/edge_bench_sink_bin"

sudo systemctl stop edge-bench-sink.service >/dev/null 2>&1 || true
sudo systemctl reset-failed edge-bench-sink.service >/dev/null 2>&1 || true
sudo systemd-run --unit=edge-bench-sink --quiet \
  -p LimitNOFILE=65536 \
  -p TasksMax=8192 \
  "$HOME/edge_bench_sink_bin"

for _ in $(seq 1 40); do
  if curl -sf http://127.0.0.1:19080/healthz >/dev/null 2>&1; then break; fi
  sleep 0.1
done

SERIES_COUNT="$(curl -fsS http://127.0.0.1:19100/metrics | grep -c '^edge_bench_')"
echo "PROM_SERIES_COUNT=${SERIES_COUNT}"
test "$SERIES_COUNT" -eq 2000
curl -fsS -X POST http://127.0.0.1:19080/reset >/dev/null
echo "LG_STATS_INIT=$(curl -fsS http://127.0.0.1:19080/stats)"
echo "LG_UNAME=$(uname -a)"
echo "LOADGEN_BUILD_OK"
REMOTE_LG_BUILD
LG_BUILD_PID=$!

# ---- Provision SUT: mount NVMe, build Hallow + fast CRI generator, install competitors, validate all configs ----
ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash -s \
  "$LG_PRIV" "$VECTOR_VER" "$OTEL_VER" "$FLUENTBIT_VER" \
  "$HALLOW_CRI_LINES" "$FB_NATIVE_CRI_LINES" "$FB_LUA_CRI_LINES" "$VECTOR_CRI_LINES" "$OTEL_CRI_LINES" "$ALLOW_EBS_FALLBACK" \
  <<'REMOTE_SUT_BUILD' | tee "${OUT_DIR}/sut-build.log" | tee -a "$LOG_FILE"
set -euo pipefail
LG_PRIV="$1"
VECTOR_VER="$2"
OTEL_VER="$3"
FLUENTBIT_VER="$4"
HALLOW_CRI_LINES="$5"
FB_NATIVE_CRI_LINES="$6"
FB_LUA_CRI_LINES="$7"
VECTOR_CRI_LINES="$8"
OTEL_CRI_LINES="$9"
ALLOW_EBS_FALLBACK="${10}"

sudo dnf install -y -q gcc gcc-c++ make perl-FindBin perl-IPC-Cmd tar gzip python3 xfsprogs >/dev/null
if ! command -v cargo >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain 1.97.1 --profile minimal -q
fi
source "$HOME/.cargo/env"

# Mount local NVMe instance store onto /mnt/nvme so multi-GB sustained >=60s CRI tailing never hits EBS limits.
ROOT_DISK="$(lsblk -no pkname "$(findmnt -n -o SOURCE /)" 2>/dev/null || true)"
NVME_DEV=""
for dev in /dev/nvme*n1; do
  [ -b "$dev" ] || continue
  base="$(basename "$dev")"
  if [ "$base" != "$ROOT_DISK" ] && ! findmnt -n -o TARGET "$dev" >/dev/null 2>&1; then
    NVME_DEV="$dev"
    break
  fi
done
if [ -n "$NVME_DEV" ]; then
  sudo mkfs.xfs -f -q "$NVME_DEV"
  sudo mkdir -p /mnt/nvme
  sudo mount -o noatime "$NVME_DEV" /mnt/nvme
  sudo chown -R ec2-user:ec2-user /mnt/nvme
  echo "NVME_MOUNTED=${NVME_DEV}"
elif [ "$ALLOW_EBS_FALLBACK" = "1" ]; then
  sudo mkdir -p /mnt/nvme
  sudo chown -R ec2-user:ec2-user /mnt/nvme
  echo "NVME_MOUNTED=ebs_fallback"
else
  echo "ERROR: No local NVMe disk found on SUT (use c7gd.2xlarge or set ALLOW_EBS_FALLBACK=1)." >&2
  exit 1
fi

mkdir -p "$HOME/hallow-src" "$HOME/bin" "$HOME/configs" "$HOME/downloads" \
  /mnt/nvme/pods/prod_checkout-7f9b_uid1/app /mnt/nvme/staging
sudo mkdir -p /var/log/pods
sudo rm -rf /var/log/pods/prod_checkout-7f9b_uid1
sudo ln -s /mnt/nvme/pods/prod_checkout-7f9b_uid1 /var/log/pods/prod_checkout-7f9b_uid1
tar -xzf /tmp/hallow-src.tar.gz -C "$HOME/hallow-src"

# 1. Build Hallow (--release) in background while downloading competitors in parallel
(
  cd "$HOME/hallow-src"
  cargo build --release --bin hallow --quiet
  cp target/release/hallow "$HOME/bin/hallow"
  chmod +x "$HOME/bin/hallow"
) > /tmp/build-hallow.log 2>&1 &
PID_HALLOW=$!

# 2. Download official ARM64 Vector
(
  mkdir -p "$HOME/downloads/vector"
  cd "$HOME/downloads/vector"
  if ! curl -fsSL -o vector.tar.gz "https://github.com/vectordotdev/vector/releases/download/v${VECTOR_VER}/vector-${VECTOR_VER}-aarch64-unknown-linux-gnu.tar.gz"; then
    VECTOR_VER="0.45.0"
    curl -fsSL -o vector.tar.gz "https://github.com/vectordotdev/vector/releases/download/v${VECTOR_VER}/vector-${VECTOR_VER}-aarch64-unknown-linux-gnu.tar.gz"
  fi
  tar -xzf vector.tar.gz
  VBIN="$(find . -type f -name vector | head -n 1)"
  cp "$VBIN" "$HOME/bin/vector"
  chmod +x "$HOME/bin/vector"
) > /tmp/build-vector.log 2>&1 &
PID_VECTOR=$!

# 3. Download official ARM64 OpenTelemetry Collector Contrib
(
  mkdir -p "$HOME/downloads/otelcol"
  cd "$HOME/downloads/otelcol"
  if ! curl -fsSL -o otelcol.tar.gz "https://github.com/open-telemetry/opentelemetry-collector-releases/releases/download/v${OTEL_VER}/otelcol-contrib_${OTEL_VER}_linux_arm64.tar.gz"; then
    OTEL_VER="0.120.0"
    curl -fsSL -o otelcol.tar.gz "https://github.com/open-telemetry/opentelemetry-collector-releases/releases/download/v${OTEL_VER}/otelcol-contrib_${OTEL_VER}_linux_arm64.tar.gz"
  fi
  tar -xzf otelcol.tar.gz
  OBIN="$(find . -type f -name otelcol-contrib | head -n 1)"
  cp "$OBIN" "$HOME/bin/otelcol-contrib"
  chmod +x "$HOME/bin/otelcol-contrib"
) > /tmp/build-otelcol.log 2>&1 &
PID_OTEL=$!

# 4. Install Fluent Bit 3.2 (official AL2023 ARM64 RPM repo, with clean fallback to official container extraction)
(
  set -e
  FB_OK=0
  sudo tee /etc/yum.repos.d/fluent-bit.repo >/dev/null <<'REPO'
[fluent-bit]
name = Fluent Bit
baseurl = https://packages.fluentbit.io/amazonlinux/2023/
gpgcheck = 1
repo_gpgcheck = 0
gpgkey = https://packages.fluentbit.io/fluentbit.key
enabled = 1
REPO
  sudo rpm --import https://packages.fluentbit.io/fluentbit.key >/dev/null 2>&1 || true
  if sudo dnf install -y -q "fluent-bit-${FLUENTBIT_VER}*" >/dev/null 2>&1 || sudo dnf install -y -q fluent-bit >/dev/null 2>&1; then
    if [ -x /opt/fluent-bit/bin/fluent-bit ] && /opt/fluent-bit/bin/fluent-bit --version >/dev/null 2>&1; then
      ln -sf /opt/fluent-bit/bin/fluent-bit "$HOME/bin/fluent-bit"
      echo "/opt/fluent-bit/bin/fluent-bit" > "$HOME/downloads/fb_elf.path"
      FB_OK=1
    fi
  fi

  if [ "$FB_OK" -ne 1 ]; then
    sudo tee /etc/yum.repos.d/fluent-bit.repo >/dev/null <<'REPO2'
[fluent-bit]
name = Fluent Bit
baseurl = https://packages.fluentbit.io/amazonlinux/2023/$basearch/
gpgcheck = 0
enabled = 1
REPO2
    if sudo dnf install -y -q "fluent-bit-${FLUENTBIT_VER}*" >/dev/null 2>&1 || sudo dnf install -y -q fluent-bit >/dev/null 2>&1; then
      if [ -x /opt/fluent-bit/bin/fluent-bit ] && /opt/fluent-bit/bin/fluent-bit --version >/dev/null 2>&1; then
        ln -sf /opt/fluent-bit/bin/fluent-bit "$HOME/bin/fluent-bit"
        echo "/opt/fluent-bit/bin/fluent-bit" > "$HOME/downloads/fb_elf.path"
        FB_OK=1
      fi
    fi
  fi

  if [ "$FB_OK" -ne 1 ]; then
    echo "Falling back to extracting official Fluent Bit ${FLUENTBIT_VER} binary via docker..."
    sudo dnf install -y -q docker >/dev/null
    sudo systemctl start docker
    IMG="cr.fluentbit.io/fluent/fluent-bit:${FLUENTBIT_VER}"
    sudo docker pull -q "$IMG" >/dev/null || { IMG="fluent/fluent-bit:${FLUENTBIT_VER}"; sudo docker pull -q "$IMG" >/dev/null; }
    CID="$(sudo docker create "$IMG")"
    mkdir -p "$HOME/downloads/fb-rootfs"
    sudo docker export "$CID" | tar -xf - -C "$HOME/downloads/fb-rootfs"
    sudo docker rm -f "$CID" >/dev/null 2>&1 || true
    sudo chown -R ec2-user:ec2-user "$HOME/downloads/fb-rootfs"
    FB_ELF="$HOME/downloads/fb-rootfs/fluent-bit/bin/fluent-bit"
    echo "$FB_ELF" > "$HOME/downloads/fb_elf.path"
    if "$FB_ELF" --version >/dev/null 2>&1; then
      ln -sf "$FB_ELF" "$HOME/bin/fluent-bit"
    else
      LD_BIN="$(find "$HOME/downloads/fb-rootfs/lib" "$HOME/downloads/fb-rootfs/usr/lib" -name 'ld-linux-aarch64.so.1' 2>/dev/null | head -n 1)"
      cat > "$HOME/bin/fluent-bit" <<WRAP
#!/usr/bin/env bash
exec "${LD_BIN}" --library-path "$HOME/downloads/fb-rootfs/lib/aarch64-linux-gnu:$HOME/downloads/fb-rootfs/usr/lib/aarch64-linux-gnu:$HOME/downloads/fb-rootfs/fluent-bit/lib" "${FB_ELF}" "\$@"
WRAP
      chmod +x "$HOME/bin/fluent-bit"
    fi
    "$HOME/bin/fluent-bit" --version >/dev/null
    sudo systemctl stop docker >/dev/null 2>&1 || true
  fi
) > /tmp/build-fluentbit.log 2>&1 &
PID_FB=$!

# 5. Build fast Rust CRI generator & pre-generate per-agent sustained (>=60s) corpora on local NVMe
cat > /tmp/cri_gen.rs <<'CRIGEN'
use std::env;
use std::fs::File;
use std::io::{BufWriter, Write};

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 3 {
        eprintln!("usage: cri_gen <out_path> <physical_lines>");
        std::process::exit(2);
    }
    let out_path = &args[1];
    let total_lines: u64 = args[2].parse().expect("lines");
    assert_eq!(total_lines % 10, 0, "physical lines must be divisible by 10");
    let groups = total_lines / 10;
    let file = File::create(out_path).expect("create");
    let mut w = BufWriter::with_capacity(4 * 1024 * 1024, file);
    let mut seq: u64 = 0;
    for g in 0..groups {
        let sec = (g / 1000) % 3600;
        let m = sec / 60;
        let s = sec % 60;
        let ms_base = (g % 1000) * 1_000_000;
        for j in 0..8u64 {
            seq += 1;
            let ns = ms_base + j * 1000;
            writeln!(
                w,
                "2026-12-25T10:{m:02}:{s:02}.{ns:09}Z stdout F level=info service=checkout req={seq} user=user{seq}@corp.example card=4111-1111-1111-1111 msg=\"order_processed status=ok\""
            ).unwrap();
        }
        seq += 1;
        let ns_p = ms_base + 8000;
        writeln!(
            w,
            "2026-12-25T10:{m:02}:{s:02}.{ns_p:09}Z stdout P level=info service=checkout req={seq} part=1 user=user{seq}@corp.example card=4111-1111-1111-1111 "
        ).unwrap();
        seq += 1;
        let ns_f = ms_base + 9000;
        writeln!(
            w,
            "2026-12-25T10:{m:02}:{s:02}.{ns_f:09}Z stdout F part=2 user=user{seq}@corp.example card=4111-1111-1111-1111 msg=\"order_continued status=ok\""
        ).unwrap();
    }
    w.flush().unwrap();
}
CRIGEN
rustc -O /tmp/cri_gen.rs -o "$HOME/bin/cri_gen"
for spec in \
  "hallow:${HALLOW_CRI_LINES}" \
  "fluent-bit-native:${FB_NATIVE_CRI_LINES}" \
  "fluent-bit-lua:${FB_LUA_CRI_LINES}" \
  "vector:${VECTOR_CRI_LINES}" \
  "otelcol-contrib:${OTEL_CRI_LINES}"; do
  ag="${spec%%:*}"
  ln_cnt="${spec##*:}"
  out_f="/mnt/nvme/staging/corpus-${ag}.log"
  if [ ! -f "$out_f" ]; then
    "$HOME/bin/cri_gen" "$out_f" "$ln_cnt"
  fi
done
CRI_LOG="/mnt/nvme/staging/corpus-hallow.log"

FAIL=0
wait "$PID_HALLOW" || { echo "=== HALLOW BUILD FAILED ===" >&2; cat /tmp/build-hallow.log >&2; FAIL=1; }
wait "$PID_VECTOR" || { echo "=== VECTOR DOWNLOAD FAILED ===" >&2; cat /tmp/build-vector.log >&2; FAIL=1; }
wait "$PID_OTEL"   || { echo "=== OTELCOL DOWNLOAD FAILED ===" >&2; cat /tmp/build-otelcol.log >&2; FAIL=1; }
wait "$PID_FB"     || { echo "=== FLUENTBIT INSTALL FAILED ===" >&2; cat /tmp/build-fluentbit.log >&2; FAIL=1; }
[ "$FAIL" -eq 0 ] || exit 1

FB_ELF="$(cat "$HOME/downloads/fb_elf.path")"

# ---- Write & validate all 8 agent configs (Workload 1 + Workload 2) ----

# 1a. Hallow Workload 1 (CRI tail + PII redaction -> HTTP JSON NDJSON, matching Fluent Bit & Vector)
cat > "$HOME/configs/hallow-w1.toml" <<EOF
[ingress]
grpc_addr = "127.0.0.1:4317"
http_addr = "127.0.0.1:4318"
admin_addr = "127.0.0.1:9090"
engine_shards = 2
max_request_bytes = "2MiB"
max_decompressed_bytes = "8MiB"
ingest_queue_capacity = 256
max_ingest_queue_bytes = "4MiB"

[arena]
enabled = false

[hot_export]
enabled = false

[cold_tap]
enabled = false

[logs]
enabled = false
batch_max_records = 1024

[cardinality]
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

[sources.files]
enabled = true
paths = ["/var/log/pods/prod_checkout-7f9b_uid1/app/bench-*.log"]
checkpoint_path = "/tmp/hallow-w1-ckpt/files.ckpt.json"
poll_interval_ms = 20
batch_max_lines = 1024
start_at_beginning = true
container_log_format = "cri"

[destinations]
enabled = true

[[destinations.destinations]]
name = "sink_logs"
kind = "clickhouse"
endpoint = "http://${LG_PRIV}:19080"
database = "default"
table = "edge_logs"
format = "json_each_row"
signals = ["logs"]
compression = "none"
concurrency = 4
queue_capacity = 256
max_queue_bytes = 8388608
on_backpressure = "block"
max_retries = 2

[[destinations.routes]]
name = "r_logs"
match_signal = "logs"
match_service = "*"
targets = ["sink_logs"]
final_route = true
EOF

# 1b. Hallow Workload 2 (Prometheus 2k scrape @ 1s + /proc host_metrics -> OTLP HTTP, --profile edge)
cat > "$HOME/configs/hallow-w2.toml" <<EOF
[ingress]
grpc_addr = "127.0.0.1:4317"
http_addr = "127.0.0.1:4318"
admin_addr = "127.0.0.1:9090"
engine_shards = 1
max_request_bytes = "2MiB"
max_decompressed_bytes = "8MiB"
ingest_queue_capacity = 256
max_ingest_queue_bytes = "4MiB"

[arena]
enabled = false

[hot_export]
enabled = false

[cold_tap]
enabled = false

[logs]
enabled = false

[cardinality]
enabled = false

[sources.host_metrics]
enabled = true
interval_ms = 1000
service = "edge-host"

[sources.prometheus_scrape]
enabled = true
scrape_interval_ms = 1000
scrape_timeout_ms = 900

[[sources.prometheus_scrape.targets]]
url = "http://${LG_PRIV}:19100/metrics"
job = "edge-bench-2k"
service = "edge-bench-2k"

[destinations]
enabled = true

[[destinations.destinations]]
name = "sink_metrics"
kind = "otlp_http"
endpoint = "http://${LG_PRIV}:19080/v1/metrics"
signals = ["metrics"]
compression = "none"
concurrency = 4
queue_capacity = 1024
max_queue_bytes = 33554432
on_backpressure = "block"
max_retries = 2

[[destinations.routes]]
name = "r_metrics"
match_signal = "metrics"
match_service = "*"
targets = ["sink_metrics"]
final_route = true
EOF

"$HOME/bin/hallow" validate -c "$HOME/configs/hallow-w1.toml" >/dev/null
"$HOME/bin/hallow" validate -c "$HOME/configs/hallow-w2.toml" >/dev/null

# 2a-1. Fluent Bit Workload 1 — Fastest Supported Native C Masking (parser + modify, 0 Lua overhead)
cat > "$HOME/configs/fluentbit-w1-parsers.conf" <<'PARSERS'
[PARSER]
    Name        cri_kv_pair
    Format      regex
    Regex       ^(?<p1>.*?)user=\S+\s+card=\S+(?<p2>.*?)user=\S+\s+card=\S+(?<p3>.*)$

[PARSER]
    Name        cri_kv_single
    Format      regex
    Regex       ^(?<p1>.*?)user=\S+\s+card=\S+(?<p2>.*)$
PARSERS

cat > "$HOME/configs/fluentbit-w1-native.conf" <<EOF
[SERVICE]
    Flush             0.2
    Daemon            Off
    Log_Level         error
    HTTP_Server       Off
    Parsers_File      ${HOME}/configs/fluentbit-w1-parsers.conf

[INPUT]
    Name              tail
    Tag               kube.cri
    Path              /var/log/pods/prod_checkout-7f9b_uid1/app/bench-*.log
    Refresh_Interval  1
    Read_from_Head    True
    multiline.parser  cri
    Buffer_Chunk_Size 1M
    Buffer_Max_Size   4M
    Mem_Buf_Limit     128MB
    Skip_Long_Lines   Off

[FILTER]
    Name              parser
    Match             kube.cri
    Key_Name          log
    Parser            cri_kv_pair
    Parser            cri_kv_single
    Reserve_Data      On
    Preserve_Key      Off

[FILTER]
    Name              modify
    Match             kube.cri
    Set               user [REDACTED:EMAIL]
    Set               card [REDACTED:CC]

[OUTPUT]
    Name              http
    Match             kube.cri
    Host              ${LG_PRIV}
    Port              19080
    URI               /v1/logs
    Format            json_lines
    Tls               Off
    Workers           4
EOF

# 2a-2. Fluent Bit Workload 1 — Lua Inline Regex Fallback (for arbitrary unstructured text)
cat > "$HOME/configs/fb_redact.lua" <<'LUA'
function redact_pii(tag, timestamp, record)
    local msg = record["log"]
    if msg ~= nil then
        msg = string.gsub(msg, "[%w%._%+%-]+@[%w%.%-]+%.%a+", "[REDACTED:EMAIL]")
        msg = string.gsub(msg, "%d%d%d%d[%-%s]?%d%d%d%d[%-%s]?%d%d%d%d[%-%s]?%d%d%d%d", "[REDACTED:CC]")
        record["log"] = msg
    end
    return 2, timestamp, record
end
LUA

cat > "$HOME/configs/fluentbit-w1-lua.conf" <<EOF
[SERVICE]
    Flush             0.2
    Daemon            Off
    Log_Level         error
    HTTP_Server       Off

[INPUT]
    Name              tail
    Tag               kube.cri
    Path              /var/log/pods/prod_checkout-7f9b_uid1/app/bench-*.log
    Refresh_Interval  1
    Read_from_Head    True
    multiline.parser  cri
    Buffer_Chunk_Size 1M
    Buffer_Max_Size   4M
    Mem_Buf_Limit     128MB
    Skip_Long_Lines   Off

[FILTER]
    Name              lua
    Match             kube.cri
    Script            ${HOME}/configs/fb_redact.lua
    Call              redact_pii

[OUTPUT]
    Name              http
    Match             kube.cri
    Host              ${LG_PRIV}
    Port              19080
    URI               /v1/logs
    Format            json_lines
    Tls               Off
    Workers           4
EOF

# 2b. Fluent Bit Workload 2 (prometheus_scrape 2k @ 1s + node_exporter_metrics /proc -> opentelemetry /v1/metrics)
cat > "$HOME/configs/fluentbit-w2.conf" <<EOF
[SERVICE]
    Flush             1
    Daemon            Off
    Log_Level         error
    HTTP_Server       Off

[INPUT]
    Name              prometheus_scrape
    Tag               metrics.prom
    Host              ${LG_PRIV}
    Port              19100
    Metrics_path      /metrics
    Scrape_interval   1s

[INPUT]
    Name              node_exporter_metrics
    Tag               metrics.host
    Scrape_interval   1s

[OUTPUT]
    Name              opentelemetry
    Match             metrics.*
    Host              ${LG_PRIV}
    Port              19080
    Metrics_uri       /v1/metrics
    Tls               Off
EOF

if "$HOME/bin/fluent-bit" --help 2>&1 | grep -q -- '--dry-run'; then
  "$HOME/bin/fluent-bit" --dry-run -c "$HOME/configs/fluentbit-w1-native.conf" >/dev/null
  "$HOME/bin/fluent-bit" --dry-run -c "$HOME/configs/fluentbit-w1-lua.conf" >/dev/null
  "$HOME/bin/fluent-bit" --dry-run -c "$HOME/configs/fluentbit-w2.conf" >/dev/null
fi

# 3a. Vector Workload 1 (file tail + CRI parse + reduce P+F merge + VRL PII redaction -> HTTP JSON)
cat > "$HOME/configs/vector-w1.toml" <<EOF
data_dir = "/tmp/vector-w1-data"

[sources.cri_logs]
type = "file"
include = ["/var/log/pods/prod_checkout-7f9b_uid1/app/bench-*.log"]
read_from = "beginning"
max_read_bytes = 4194304

[transforms.parse_cri]
type = "remap"
inputs = ["cri_logs"]
source = '''
parsed, err = parse_regex(.message, r'^(?P<ts>\S+) (?P<stream>stdout|stderr) (?P<flag>F|P) (?P<msg>.*)$')
if err == null {
  .timestamp_cri = parsed.ts
  .stream = parsed.stream
  .flag = parsed.flag
  .message = parsed.msg
} else {
  .stream = "stdout"
  .flag = "F"
}
'''

[transforms.merge_cri]
type = "reduce"
inputs = ["parse_cri"]
group_by = ["file", "stream"]
expire_after_ms = 2000

[transforms.merge_cri.merge_strategies]
message = "concat_raw"

[transforms.merge_cri.ends_when]
type = "vrl"
source = '.flag == "F"'

[transforms.redact_pii]
type = "remap"
inputs = ["merge_cri"]
source = '''
msg = string!(.message)
msg = replace(msg, r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}', "[REDACTED:EMAIL]")
msg = replace(msg, r'\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b', "[REDACTED:CC]")
.message = msg
'''

[sinks.http_out]
type = "http"
inputs = ["redact_pii"]
uri = "http://${LG_PRIV}:19080/v1/logs"
healthcheck.enabled = false
encoding.codec = "json"
framing.method = "newline_delimited"
batch.max_bytes = 2097152
batch.timeout_secs = 0.2
request.concurrency = 8
EOF

# 3b. Vector Workload 2 (prometheus_scrape 2k @ 1s + host_metrics -> prometheus_remote_write /v1/metrics)
cat > "$HOME/configs/vector-w2.toml" <<EOF
data_dir = "/tmp/vector-w2-data"

[sources.prom_scrape]
type = "prometheus_scrape"
endpoints = ["http://${LG_PRIV}:19100/metrics"]
scrape_interval_secs = 1
scrape_timeout_secs = 1

[sources.host_metrics]
type = "host_metrics"
scrape_interval_secs = 1
collectors = ["cpu", "memory", "disk", "network", "load"]

[sinks.metrics_out]
type = "prometheus_remote_write"
inputs = ["prom_scrape", "host_metrics"]
endpoint = "http://${LG_PRIV}:19080/v1/metrics"
healthcheck.enabled = false
batch.max_events = 4096
batch.timeout_secs = 1
EOF

mkdir -p /tmp/vector-w1-data /tmp/vector-w2-data
"$HOME/bin/vector" validate --no-environment "$HOME/configs/vector-w1.toml" >/dev/null
if ! "$HOME/bin/vector" validate --no-environment "$HOME/configs/vector-w2.toml" >/dev/null 2>&1; then
  sed -i '/scrape_timeout_secs/d' "$HOME/configs/vector-w2.toml"
  "$HOME/bin/vector" validate --no-environment "$HOME/configs/vector-w2.toml" >/dev/null
fi

# 4a. OpenTelemetry Collector Contrib Workload 1 (filelog + container CRI + OTTL PII redact -> OTLP/HTTP JSON)
write_otel_w1() {
  local exp_name="$1"
  local body_ref="$2"
  local enc_line="$3"
  cat > "$HOME/configs/otelcol-w1.yaml" <<EOF
receivers:
  filelog:
    include:
      - /var/log/pods/prod_checkout-7f9b_uid1/app/bench-*.log
    start_at: beginning
    include_file_path: true
    poll_interval: 50ms
    operators:
      - id: container-parser
        type: container

processors:
  transform:
    error_mode: ignore
    log_statements:
      - context: log
        statements:
          - replace_pattern(${body_ref}, "[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\\\.[A-Za-z]{2,}", "[REDACTED:EMAIL]")
          - replace_pattern(${body_ref}, "\\\\b\\\\d{4}[- ]?\\\\d{4}[- ]?\\\\d{4}[- ]?\\\\d{4}\\\\b", "[REDACTED:CC]")
  batch:
    send_batch_size: 2048
    timeout: 200ms

exporters:
  ${exp_name}:
    endpoint: "http://${LG_PRIV}:19080"
    compression: none
${enc_line}    sending_queue:
      enabled: true
      num_consumers: 8
      queue_size: 2048

service:
  telemetry:
    metrics:
      level: none
  pipelines:
    logs:
      receivers: [filelog]
      processors: [transform, batch]
      exporters: [${exp_name}]
EOF
}

write_otel_w2() {
  local exp_name="$1"
  cat > "$HOME/configs/otelcol-w2.yaml" <<EOF
receivers:
  prometheus:
    config:
      scrape_configs:
        - job_name: 'edge-bench-2k'
          scrape_interval: 1s
          scrape_timeout: 900ms
          static_configs:
            - targets: ['${LG_PRIV}:19100']
  hostmetrics:
    collection_interval: 1s
    scrapers:
      cpu: {}
      memory: {}
      disk: {}
      network: {}
      load: {}

processors:
  batch:
    send_batch_size: 4096
    timeout: 1s

exporters:
  ${exp_name}:
    endpoint: "http://${LG_PRIV}:19080"
    compression: none

service:
  telemetry:
    metrics:
      level: none
  pipelines:
    metrics:
      receivers: [prometheus, hostmetrics]
      processors: [batch]
      exporters: [${exp_name}]
EOF
}

OTEL_W1_OK=0
for exp in otlp_http otlphttp; do
  for bref in body log.body; do
    for enc_opt in "    encoding: json
" ""; do
      write_otel_w1 "$exp" "$bref" "$enc_opt"
      if "$HOME/bin/otelcol-contrib" validate --config="$HOME/configs/otelcol-w1.yaml" >/dev/null 2>&1; then
        OTEL_W1_OK=1
        break 3
      fi
    done
  done
done
if [ "$OTEL_W1_OK" -ne 1 ]; then
  echo "ERROR: otelcol-w1.yaml failed validation:" >&2
  "$HOME/bin/otelcol-contrib" validate --config="$HOME/configs/otelcol-w1.yaml" >&2 || true
  exit 1
fi

OTEL_W2_OK=0
for exp in otlp_http otlphttp; do
  write_otel_w2 "$exp"
  if "$HOME/bin/otelcol-contrib" validate --config="$HOME/configs/otelcol-w2.yaml" >/dev/null 2>&1; then
    OTEL_W2_OK=1
    break
  fi
done
if [ "$OTEL_W2_OK" -ne 1 ]; then
  echo "ERROR: otelcol-w2.yaml failed validation:" >&2
  "$HOME/bin/otelcol-contrib" validate --config="$HOME/configs/otelcol-w2.yaml" >&2 || true
  exit 1
fi

# Install reusable Python3 cgroup + /proc + VPC sink harness on SUT
cat > "$HOME/edge_runner.py" <<'PYRUN'
#!/usr/bin/env python3
import http.client
import json
import os
import subprocess
import sys
import time


def sh(cmd):
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    return p.returncode, p.stdout.strip(), p.stderr.strip()


def sink_req(host, port, method, path):
    conn = http.client.HTTPConnection(host, port, timeout=3.0)
    try:
        conn.request(method, path)
        resp = conn.getresponse()
        data = resp.read().decode("utf-8", errors="replace")
        return resp.status, data
    finally:
        conn.close()


def read_proc_stats(pid):
    vmhwm_kb = 0
    vmrss_kb = 0
    utime = 0
    stime = 0
    try:
        with open(f"/proc/{pid}/status", "r") as f:
            for line in f:
                if line.startswith("VmHWM:"):
                    vmhwm_kb = int(line.split()[1])
                elif line.startswith("VmRSS:"):
                    vmrss_kb = int(line.split()[1])
    except OSError:
        pass
    try:
        with open(f"/proc/{pid}/stat", "r") as f:
            raw = f.read()
        fields = raw.rsplit(")", 1)[1].split()
        utime = int(fields[11])
        stime = int(fields[12])
    except (OSError, IndexError, ValueError):
        pass
    return vmhwm_kb, vmrss_kb, utime, stime


def read_cgroup_stats(cg):
    usage_us = 0
    user_us = 0
    sys_us = 0
    mem_peak = 0
    oom_kill = 0
    oom_cnt = 0
    if not cg:
        return usage_us, user_us, sys_us, mem_peak, oom_kill, oom_cnt
    base = "/sys/fs/cgroup" + cg
    try:
        with open(base + "/cpu.stat", "r") as f:
            for line in f:
                parts = line.split()
                if len(parts) == 2:
                    if parts[0] == "usage_usec":
                        usage_us = int(parts[1])
                    elif parts[0] == "user_usec":
                        user_us = int(parts[1])
                    elif parts[0] == "system_usec":
                        sys_us = int(parts[1])
    except OSError:
        pass
    try:
        with open(base + "/memory.peak", "r") as f:
            mem_peak = int(f.read().strip())
    except (OSError, ValueError):
        pass
    try:
        with open(base + "/memory.events", "r") as f:
            for line in f:
                parts = line.split()
                if len(parts) == 2:
                    if parts[0] == "oom_kill":
                        oom_kill = int(parts[1])
                    elif parts[0] == "oom":
                        oom_cnt = int(parts[1])
    except OSError:
        pass
    return usage_us, user_us, sys_us, mem_peak, oom_kill, oom_cnt


def get_unit_props(unit):
    _, out, _ = sh([
        "systemctl", "show",
        "-p", "MainPID",
        "-p", "ControlGroup",
        "-p", "ActiveState",
        "-p", "Result",
        "-p", "ExecMainStatus",
        f"{unit}.service",
    ])
    props = {}
    for line in out.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            props[k] = v
    return props


def main():
    mode = sys.argv[1]       # w1 | w2
    unit = sys.argv[2]
    mem_max = sys.argv[3]
    lg_host = sys.argv[4]
    lg_port = int(sys.argv[5])
    target_full = int(sys.argv[6])
    staging_path = sys.argv[7]   # NVMe staging corpus path (or "-" for w2)
    duration_s = float(sys.argv[8])
    cmd = sys.argv[9:]

    pod_dir = "/var/log/pods/prod_checkout-7f9b_uid1/app"
    ready_file = os.path.join(pod_dir, "bench-ready.log")
    corpus_file = os.path.join(pod_dir, "bench-corpus.log")

    clk_tck = float(os.sysconf(os.sysconf_names["SC_CLK_TCK"]))
    log_path = f"/tmp/{unit}.log"
    sh(["sudo", "systemctl", "stop", f"{unit}.service"])
    sh(["sudo", "systemctl", "reset-failed", f"{unit}.service"])
    for p in (log_path, ready_file, corpus_file):
        try:
            os.remove(p)
        except OSError:
            pass

    st, _ = sink_req(lg_host, lg_port, "POST", "/reset")
    if st != 200:
        raise RuntimeError(f"sink /reset returned HTTP {st}")

    # Launch agent BEFORE starting benchmark clock (t0 starts strictly AFTER readiness)
    t_launch = time.monotonic()
    run_cmd = [
        "sudo", "systemd-run",
        f"--unit={unit}",
        "--quiet",
        f"-p", f"MemoryMax={mem_max}",
        "-p", "MemorySwapMax=0",
        "-p", "CPUAccounting=yes",
        "-p", "MemoryAccounting=yes",
        "-p", "TasksMax=4096",
        "-p", "LimitNOFILE=65536",
        "-p", "WorkingDirectory=/home/ec2-user",
        "-p", f"StandardOutput=file:{log_path}",
        "-p", f"StandardError=file:{log_path}",
        "--",
    ] + cmd
    rc, _, err = sh(run_cmd)
    if rc != 0:
        raise RuntimeError(f"systemd-run failed (rc={rc}): {err}")

    pid = 0
    cg = ""
    max_vmhwm_kb = 0
    max_vmrss_kb = 0
    last_utime = 0
    last_stime = 0
    last_cg_usage = 0
    last_cg_user = 0
    last_cg_sys = 0
    max_cg_peak = 0
    max_oom_kill = 0
    unit_result = "running"
    exec_status = 0
    status = "TIMEOUT"

    # Wait for agent readiness BEFORE starting t0:
    # - w1: write 1 CRI readiness sentinel line and wait for sink log_events >= 1
    # - w2: wait for sink metric_requests >= 1
    if mode == "w1":
        with open(ready_file, "w") as rf:
            rf.write(
                "2026-12-25T10:00:00.000000000Z stdout F "
                "level=info service=readiness req=0 user=ready@corp.example "
                "card=4111-1111-1111-1111 msg=\"readiness_probe\"\n"
            )
            rf.flush()

    ready_deadline = t_launch + 30.0
    ready = False
    while time.monotonic() < ready_deadline:
        props = get_unit_props(unit)
        p_pid = int(props.get("MainPID", "0") or "0")
        if p_pid > 0:
            pid = p_pid
        p_cg = props.get("ControlGroup", "")
        if p_cg:
            cg = p_cg
        active_state = props.get("ActiveState", "")
        unit_result = props.get("Result", "")
        cu, _, _, cpeak, ook, _ = read_cgroup_stats(cg)
        max_cg_peak = max(max_cg_peak, cpeak)
        max_oom_kill = max(max_oom_kill, ook)
        if max_oom_kill > 0 or unit_result == "oom-kill":
            status = "OOM"
            break
        if active_state in ("failed", "inactive") and (time.monotonic() - t_launch) > 0.35:
            status = "EXITED"
            break
        try:
            _, s_raw = sink_req(lg_host, lg_port, "GET", "/stats")
            s_now = json.loads(s_raw)
            if mode == "w1" and int(s_now.get("log_events", 0)) >= 1:
                ready = True
                break
            if mode == "w2" and int(s_now.get("metric_requests", 0)) >= 1:
                ready = True
                break
        except Exception:
            pass
        time.sleep(0.05)

    t_ready = time.monotonic()
    startup_ms = (t_ready - t_launch) * 1000.0

    # Snapshot baseline CPU after startup so steady CPU excludes agent boot
    base_cg_usage, base_cg_user, base_cg_sys, _, _, _ = read_cgroup_stats(cg)
    base_utime, base_stime = 0, 0
    if pid > 0:
        _, _, base_utime, base_stime = read_proc_stats(pid)

    t_reset = time.monotonic()
    t0 = t_reset
    final_sink = {}
    wall_s = 0.0
    steady_wall_s = 0.0
    moved_corpus = False

    if ready:
        st, _ = sink_req(lg_host, lg_port, "POST", "/reset")
        if st != 200:
            raise RuntimeError(f"post-readiness sink /reset returned HTTP {st}")
        t_reset = time.monotonic()
        t0 = t_reset
        if mode == "w1" and staging_path != "-":
            os.rename(staging_path, corpus_file)
            moved_corpus = True

        poll_s = 0.05 if mode == "w1" else 0.25
        while True:
            now = time.monotonic()
            elapsed = now - t0

            props = get_unit_props(unit)
            p_pid = int(props.get("MainPID", "0") or "0")
            if p_pid > 0:
                pid = p_pid
            p_cg = props.get("ControlGroup", "")
            if p_cg:
                cg = p_cg
            active_state = props.get("ActiveState", "")
            unit_result = props.get("Result", "")
            try:
                exec_status = int(props.get("ExecMainStatus", "0") or "0")
            except ValueError:
                exec_status = 0

            if pid > 0:
                hwm, rss, ut, st_t = read_proc_stats(pid)
                max_vmhwm_kb = max(max_vmhwm_kb, hwm)
                max_vmrss_kb = max(max_vmrss_kb, rss)
                last_utime = max(last_utime, ut)
                last_stime = max(last_stime, st_t)

            cu, cusr, csys, cpeak, ook, _ = read_cgroup_stats(cg)
            last_cg_usage = max(last_cg_usage, cu)
            last_cg_user = max(last_cg_user, cusr)
            last_cg_sys = max(last_cg_sys, csys)
            max_cg_peak = max(max_cg_peak, cpeak)
            max_oom_kill = max(max_oom_kill, ook)

            try:
                _, s_raw = sink_req(lg_host, lg_port, "GET", "/stats")
                final_sink = json.loads(s_raw)
            except Exception:
                pass

            ev = int(final_sink.get("log_events", 0))

            if max_oom_kill > 0 or unit_result == "oom-kill":
                wall_s = max(0.001, elapsed)
                status = "OOM"
                break

            if active_state in ("failed", "inactive"):
                wall_s = max(0.001, elapsed)
                status = "OOM" if (exec_status in (9, 137) and max_cg_peak >= 120 * 1024 * 1024) else "EXITED"
                break

            if mode == "w1":
                if ev >= target_full:
                    first_us = int(final_sink.get("first_log_us", 0))
                    last_us = int(final_sink.get("last_log_us", 0))
                    wall_s = (last_us / 1e6) if last_us > 0 else max(0.001, elapsed)
                    steady_wall_s = ((last_us - first_us) / 1e6) if (last_us > first_us > 0) else wall_s
                    status = "PASS"
                    break
                if elapsed >= duration_s:
                    wall_s = elapsed
                    status = "TIMEOUT"
                    break
            else:
                if elapsed >= duration_s:
                    wall_s = elapsed
                    steady_wall_s = elapsed
                    status = "PASS"
                    break

            time.sleep(poll_s)
    elif status == "TIMEOUT":
        status = "READINESS_TIMEOUT"

    # Final pre-stop snapshot while cgroup & process are still alive
    if pid > 0:
        hwm, rss, ut, st_t = read_proc_stats(pid)
        max_vmhwm_kb = max(max_vmhwm_kb, hwm)
        max_vmrss_kb = max(max_vmrss_kb, rss)
        last_utime = max(last_utime, ut)
        last_stime = max(last_stime, st_t)
    cu, cusr, csys, cpeak, ook, _ = read_cgroup_stats(cg)
    last_cg_usage = max(last_cg_usage, cu)
    last_cg_user = max(last_cg_user, cusr)
    last_cg_sys = max(last_cg_sys, csys)
    max_cg_peak = max(max_cg_peak, cpeak)
    max_oom_kill = max(max_oom_kill, ook)

    props = get_unit_props(unit)
    if props.get("Result", "") == "oom-kill":
        max_oom_kill = max(max_oom_kill, 1)

    try:
        _, s_raw = sink_req(lg_host, lg_port, "GET", "/stats")
        final_sink = json.loads(s_raw)
    except Exception:
        pass

    sh(["sudo", "systemctl", "stop", f"{unit}.service"])
    sh(["sudo", "systemctl", "reset-failed", f"{unit}.service"])

    # Atomically move NVMe corpus back to staging so next repeat reuses it cleanly with zero disk copy
    if moved_corpus and os.path.exists(corpus_file):
        os.rename(corpus_file, staging_path)
    try:
        os.remove(ready_file)
    except OSError:
        pass

    oom_flag = 1 if (max_oom_kill > 0 or status == "OOM") else 0
    if oom_flag:
        status = "OOM"

    proc_cpu_s = max(0.0, (last_utime + last_stime - base_utime - base_stime) / clk_tck)
    total_cpu_s = (max(0, last_cg_usage - base_cg_usage) / 1e6) if last_cg_usage >= base_cg_usage and last_cg_usage > 0 else proc_cpu_s
    user_cpu_s = (max(0, last_cg_user - base_cg_user) / 1e6) if last_cg_user >= base_cg_user and last_cg_user > 0 else max(0.0, (last_utime - base_utime) / clk_tck)
    sys_cpu_s = (max(0, last_cg_sys - base_cg_sys) / 1e6) if last_cg_sys >= base_cg_sys and last_cg_sys > 0 else max(0.0, (last_stime - base_stime) / clk_tck)
    peak_rss_kb = max(max_vmhwm_kb, max_vmrss_kb)
    peak_rss_mib = (peak_rss_kb / 1024.0) if peak_rss_kb > 0 else (max_cg_peak / (1024.0 * 1024.0))
    cg_peak_mib = max_cg_peak / (1024.0 * 1024.0)
    missing = max(0, target_full - int(final_sink.get("log_events", 0))) if mode == "w1" else 0
    under_60s = (status == "PASS" and wall_s < 60.0)

    out = {
        "mode": mode,
        "unit": unit,
        "mem_max": mem_max,
        "status": status,
        "oom": oom_flag,
        "oom_kills": max_oom_kill,
        "unit_result": unit_result,
        "exec_status": exec_status,
        "startup_ms": round(startup_ms, 2),
        "wall_s": round(wall_s, 4),
        "steady_wall_s": round(steady_wall_s, 4),
        "under_60s": under_60s,
        "missing_events": missing,
        "total_cpu_s": round(total_cpu_s, 4),
        "cpu_user_s": round(user_cpu_s, 4),
        "cpu_sys_s": round(sys_cpu_s, 4),
        "proc_cpu_s": round(proc_cpu_s, 4),
        "peak_vmrss_mib": round(peak_rss_mib, 2),
        "cg_mem_peak_mib": round(cg_peak_mib, 2),
        "sink": final_sink,
    }
    print(json.dumps(out))


if __name__ == "__main__":
    main()
PYRUN
chmod +x "$HOME/edge_runner.py"

echo "SUT_UNAME=$(uname -a)"
echo "SUT_KERNEL=$(uname -r)"
echo "SUT_CPU=$(lscpu | awk -F: '/^[[:space:]]*(Model name|CPU\(s\)):/{gsub(/^ +/,"",$2); printf "%s ", $2}')"
echo "HALLOW_VERSION=$("$HOME/bin/hallow" version | head -n 1)"
echo "HALLOW_BYTES=$(stat -c%s "$HOME/bin/hallow")"
echo "FLUENTBIT_VERSION=$("$HOME/bin/fluent-bit" --version | head -n 1)"
echo "FLUENTBIT_BYTES=$(stat -c%s "$FB_ELF")"
echo "VECTOR_VERSION=$("$HOME/bin/vector" --version | head -n 1)"
echo "VECTOR_BYTES=$(stat -c%s "$HOME/bin/vector")"
echo "OTEL_VERSION=$("$HOME/bin/otelcol-contrib" --version | head -n 1)"
echo "OTEL_BYTES=$(stat -c%s "$HOME/bin/otelcol-contrib")"
echo "CRI_LOG_LINES=$(wc -l < "$CRI_LOG")"
echo "CRI_LOG_BYTES=$(stat -c%s "$CRI_LOG")"
echo "SUT_BUILD_OK"
REMOTE_SUT_BUILD

wait "$LG_BUILD_PID"
cat "${OUT_DIR}/loadgen-build.log" | tee -a "$LOG_FILE"

# Copy ALL agent configs from SUT into ${OUT_DIR}/configs/ so every benchmark config is published verbatim
scp $SSH_OPTS -q "ec2-user@${SUT_PUB}:/home/ec2-user/configs/*" "${OUT_DIR}/configs/"

# Verify SUT -> LOADGEN private VPC path before launching benchmarks
ssh -n $SSH_OPTS "ec2-user@${SUT_PUB}" \
  "curl -fsS http://${LG_PRIV}:19080/healthz >/dev/null && test \"\$(curl -fsS http://${LG_PRIV}:19100/metrics | grep -c '^edge_bench_')\" -eq 2000"
log "    VPC SUT -> LOADGEN verified (:19080 sink + :19100 2,000-series Prometheus endpoint)"

# Extract verified binary metadata
meta_val() {
  awk -F= -v k="$1" '$1==k{sub(/^[^=]*=/,""); print; exit}' "${OUT_DIR}/sut-build.log"
}
HALLOW_VER="$(meta_val HALLOW_VERSION)"
HALLOW_BYTES="$(meta_val HALLOW_BYTES)"
FLUENTBIT_VER_STR="$(meta_val FLUENTBIT_VERSION)"
FLUENTBIT_BYTES="$(meta_val FLUENTBIT_BYTES)"
VECTOR_VER_STR="$(meta_val VECTOR_VERSION)"
VECTOR_BYTES="$(meta_val VECTOR_BYTES)"
OTEL_VER_STR="$(meta_val OTEL_VERSION)"
OTEL_BYTES="$(meta_val OTEL_BYTES)"

agent_bytes() {
  case "$1" in
    hallow) echo "$HALLOW_BYTES" ;;
    fluent-bit|fluent-bit-native|fluent-bit-lua) echo "$FLUENTBIT_BYTES" ;;
    vector) echo "$VECTOR_BYTES" ;;
    otelcol-contrib) echo "$OTEL_BYTES" ;;
  esac
}

agent_ver() {
  case "$1" in
    hallow) echo "$HALLOW_VER" ;;
    fluent-bit|fluent-bit-native|fluent-bit-lua) echo "$FLUENTBIT_VER_STR" ;;
    vector) echo "$VECTOR_VER_STR" ;;
    otelcol-contrib) echo "$OTEL_VER_STR" ;;
  esac
}

printf "workload\trepeat\tagent\tversion\tbinary_mib\tmem_limit\tevents_expected\tevents_delivered\tmissing_events\thttp_requests\tbytes_delivered\tprom_scrapes\tstartup_ms\tpost_ready_wall_s\tsteady_wall_s\tpost_ready_ev_s\tsteady_ev_s\ttotal_cpu_s\tcpu_user_s\tcpu_sys_s\tproc_cpu_s\tpeak_vmrss_mib\tcg_mem_peak_mib\toom\tpii_leaks\tunder_60s\tstatus\n" > "$RESULTS_TSV"

run_edge_case() {
  local wl="$1"      # w1_cri_pii_128m | w1_cri_pii_512m | w2_prom_host_128m
  local mode="$2"    # w1 | w2
  local agent="$3"   # hallow | fluent-bit-native | fluent-bit-lua | fluent-bit | vector | otelcol-contrib
  local mem_max="$4"
  local dur_s="$5"
  local rep="$6"
  local unit="edge-${mode}-${agent}-r${rep}"
  local json_out="${OUT_DIR}/runs/${wl}_${agent}_r${rep}.json"
  local agent_log="${OUT_DIR}/runs/${wl}_${agent}_r${rep}.agent.log"

  local target_full=0
  local staging_path="-"
  if [ "$mode" = "w1" ]; then
    local phys_lines
    phys_lines="$(agent_cri_lines "$agent")"
    target_full=$(( (phys_lines / 10) * 9 ))
    staging_path="/mnt/nvme/staging/corpus-${agent}.log"
  fi

  log ""
  log ">>> [${wl} r${rep}/${REPEATS}] Agent=${agent} (MemoryMax=${mem_max}, MemorySwapMax=0, expected=${target_full}, limit=${dur_s}s)"

  local cmd_str=""
  case "${mode}:${agent}" in
    w1:hallow)            cmd_str="/home/ec2-user/bin/hallow run --profile edge -c /home/ec2-user/configs/hallow-w1.toml" ;;
    w1:fluent-bit-native) cmd_str="/home/ec2-user/bin/fluent-bit -c /home/ec2-user/configs/fluentbit-w1-native.conf" ;;
    w1:fluent-bit-lua)    cmd_str="/home/ec2-user/bin/fluent-bit -c /home/ec2-user/configs/fluentbit-w1-lua.conf" ;;
    w1:vector)            cmd_str="/home/ec2-user/bin/vector --config /home/ec2-user/configs/vector-w1.toml" ;;
    w1:otelcol-contrib)   cmd_str="/home/ec2-user/bin/otelcol-contrib --config=/home/ec2-user/configs/otelcol-w1.yaml" ;;
    w2:hallow)            cmd_str="/home/ec2-user/bin/hallow run --profile edge -c /home/ec2-user/configs/hallow-w2.toml" ;;
    w2:fluent-bit)        cmd_str="/home/ec2-user/bin/fluent-bit -c /home/ec2-user/configs/fluentbit-w2.conf" ;;
    w2:vector)            cmd_str="/home/ec2-user/bin/vector --config /home/ec2-user/configs/vector-w2.toml" ;;
    w2:otelcol-contrib)   cmd_str="/home/ec2-user/bin/otelcol-contrib --config=/home/ec2-user/configs/otelcol-w2.yaml" ;;
    *) echo "Unknown mode/agent: ${mode}:${agent}" >&2; exit 2 ;;
  esac

  ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash -s "$mode" "$unit" "$mem_max" "$LG_PRIV" "$target_full" "$staging_path" "$dur_s" "$cmd_str" <<'REMOTE_CASE' > "$json_out"
set -euo pipefail
MODE="$1"; UNIT="$2"; MEM_MAX="$3"; LG_PRIV="$4"; TARGET_FULL="$5"; STAGING_PATH="$6"; DUR_S="$7"
shift 7

sudo pkill -9 -x hallow >/dev/null 2>&1 || true
sudo pkill -9 -x fluent-bit >/dev/null 2>&1 || true
sudo pkill -9 -x vector >/dev/null 2>&1 || true
sudo pkill -9 -x otelcol-contrib >/dev/null 2>&1 || true
sudo rm -rf /tmp/hallow-w1-ckpt /tmp/vector-w1-data /tmp/vector-w2-data
mkdir -p /tmp/hallow-w1-ckpt /tmp/vector-w1-data /tmp/vector-w2-data
sleep 0.3

# Drop kernel page cache so every repeat reads identically from local NVMe
sudo sh -c 'sync && echo 3 > /proc/sys/vm/drop_caches' >/dev/null 2>&1 || true

python3 "$HOME/edge_runner.py" "$MODE" "$UNIT" "$MEM_MAX" "$LG_PRIV" 19080 "$TARGET_FULL" "$STAGING_PATH" "$DUR_S" "$@"
REMOTE_CASE

  ssh -n $SSH_OPTS "ec2-user@${SUT_PUB}" "sudo tail -n 60 /tmp/${unit}.log 2>/dev/null || true" > "$agent_log"

  local abytes aver res_summary
  abytes="$(agent_bytes "$agent")"
  aver="$(agent_ver "$agent")"

  res_summary="$(python3 - "$wl" "$rep" "$mode" "$agent" "$aver" "$abytes" "$mem_max" "$target_full" "$json_out" "$RESULTS_TSV" <<'PYROW'
import json, sys

wl, rep, mode, agent, ver, abytes_s, mem_max, expected_s, jpath, tsv_path = sys.argv[1:11]
d = json.load(open(jpath))
sink = d.get("sink", {})
expected = int(expected_s)
bin_mib = int(abytes_s) / (1024.0 * 1024.0)
startup_ms = float(d.get("startup_ms", 0.0))
wall_s = float(d["wall_s"])
steady_s = float(d.get("steady_wall_s", wall_s))
under_60s = 1 if d.get("under_60s") else 0
missing = int(d.get("missing_events", 0))
tot_cpu = float(d["total_cpu_s"])
u_cpu = float(d["cpu_user_s"])
s_cpu = float(d["cpu_sys_s"])
p_cpu = float(d["proc_cpu_s"])
rss_mib = float(d["peak_vmrss_mib"])
cg_mib = float(d["cg_mem_peak_mib"])
oom = int(d["oom"])
status = d["status"]

if mode == "w1":
    events = int(sink.get("log_events", 0))
    reqs = int(sink.get("log_requests", 0))
    nbytes = int(sink.get("log_bytes", 0))
    scrapes = 0
    leaks = int(sink.get("pii_leaks", 0))
    if leaks > 0 and status == "PASS":
        status = "PII_LEAK"
    rate = (events / wall_s) if wall_s > 0 else 0.0
    steady_rate = (events / steady_s) if steady_s > 0 else 0.0
    flag = " [UNDER_60S]" if under_60s else ""
    summary = (
        f"    RESULT [{agent} r{rep}]: status={status}{flag} startup={startup_ms:.0f}ms "
        f"events={events:,}/{expected:,} missing={missing:,} wall={wall_s:.2f}s steady={steady_s:.2f}s "
        f"rate={rate:,.0f} ev/s (steady={steady_rate:,.0f} ev/s) cpu={tot_cpu:.2f}s "
        f"peak_vmrss={rss_mib:.1f} MiB cg_peak={cg_mib:.1f} MiB oom={oom} pii_leaks={leaks}"
    )
else:
    reqs = int(sink.get("metric_requests", 0))
    events = reqs
    nbytes = int(sink.get("metric_bytes", 0))
    scrapes = int(sink.get("prom_scrapes", 0))
    leaks = 0
    rate = (reqs / wall_s) if wall_s > 0 else 0.0
    steady_rate = rate
    summary = (
        f"    RESULT [{agent} r{rep}]: status={status} startup={startup_ms:.0f}ms "
        f"prom_scrapes={scrapes} http_reqs={reqs:,} bytes={nbytes:,} wall={wall_s:.2f}s "
        f"cpu={tot_cpu:.2f}s peak_vmrss={rss_mib:.1f} MiB cg_peak={cg_mib:.1f} MiB oom={oom}"
    )

with open(tsv_path, "a") as tf:
    tf.write(
        f"{wl}\t{rep}\t{agent}\t{ver}\t{bin_mib:.2f}\t{mem_max}\t{expected}\t{events}\t{missing}\t"
        f"{reqs}\t{nbytes}\t{scrapes}\t{startup_ms:.2f}\t{wall_s:.4f}\t{steady_s:.4f}\t"
        f"{rate:.1f}\t{steady_rate:.1f}\t{tot_cpu:.4f}\t{u_cpu:.4f}\t{s_cpu:.4f}\t{p_cpu:.4f}\t"
        f"{rss_mib:.2f}\t{cg_mib:.2f}\t{oom}\t{leaks}\t{under_60s}\t{status}\n"
    )
print(summary)
PYROW
)"
  log "$res_summary"
}

W1_AGENTS=("hallow" "fluent-bit-native" "fluent-bit-lua" "vector" "otelcol-contrib")
W2_AGENTS=("hallow" "fluent-bit" "vector" "otelcol-contrib")

log ""
log "==> [5/7] Workload 1A: Tight DaemonSet CRI Log Storm + PII (MemoryMax=${W1_TIGHT_MEM_MAX}, REPEATS=${REPEATS}, rotated order)"
for rep in $(seq 1 "$REPEATS"); do
  n="${#W1_AGENTS[@]}"
  for i in $(seq 0 $((n - 1))); do
    idx=$(( (i + rep - 1) % n ))
    run_edge_case "w1_cri_pii_128m" "w1" "${W1_AGENTS[$idx]}" "$W1_TIGHT_MEM_MAX" "$W1_TIMEOUT_S" "$rep"
  done
done

log ""
log "==> [6/7] Workload 1B: Standard DaemonSet CRI Log Storm + PII (MemoryMax=${W1_MEM_MAX}, REPEATS=${REPEATS}, rotated order)"
for rep in $(seq 1 "$REPEATS"); do
  n="${#W1_AGENTS[@]}"
  for i in $(seq 0 $((n - 1))); do
    idx=$(( (i + rep - 1) % n ))
    run_edge_case "w1_cri_pii_512m" "w1" "${W1_AGENTS[$idx]}" "$W1_MEM_MAX" "$W1_TIMEOUT_S" "$rep"
  done
done

log ""
log "==> [7/7] Workload 2: Prometheus Pull Scrape (2,000 series @ 1s) + /proc Host Metrics (${W2_DURATION_S}s post-ready, MemoryMax=${W2_MEM_MAX}, REPEATS=${REPEATS})"
for rep in $(seq 1 "$REPEATS"); do
  n="${#W2_AGENTS[@]}"
  for i in $(seq 0 $((n - 1))); do
    idx=$(( (i + rep - 1) % n ))
    run_edge_case "w2_prom_host_128m" "w2" "${W2_AGENTS[$idx]}" "$W2_MEM_MAX" "$W2_DURATION_S" "$rep"
  done
done

# Stop LOADGEN sink cleanly
ssh -n $SSH_OPTS "ec2-user@${LG_PUB}" "sudo systemctl stop edge-bench-sink.service >/dev/null 2>&1 || true"

log ""
log "==> Generating Median-of-${REPEATS} Sustained Edge Agent Shootout Summary -> ${SUMMARY_MD}"
python3 - "$RESULTS_TSV" "${OUT_DIR}/sut-build.log" "$AWS_REGION" "$SUT_INSTANCE_TYPE" "$LG_INSTANCE_TYPE" "$AMI_ID" "$W1_TIGHT_MEM_MAX" "$W1_MEM_MAX" "$W2_MEM_MAX" "$W2_DURATION_S" "$REPEATS" "${OUT_DIR}/configs" > "$SUMMARY_MD" <<'PYREPORT'
import csv, os, statistics, sys

(tsv_path, build_log, region, sut_type, lg_type, ami,
 w1_tight, w1_mem, w2_mem, w2_dur, repeats, cfg_dir) = sys.argv[1:13]

meta = {}
with open(build_log) as f:
    for line in f:
        if "=" in line:
            k, v = line.strip().split("=", 1)
            meta[k] = v

rows = list(csv.DictReader(open(tsv_path), delimiter="\t"))

def mib(k):
    return int(meta.get(k, "0")) / (1024.0 * 1024.0)

def med(vals):
    return statistics.median(vals) if vals else 0.0

print(f"# Sustained (>={60}s, Median of {repeats}) Kubernetes Edge Agent Shootout (AWS EC2)")
print()
print("## Environment & Methodology")
print(f"- **Topology:** 1× `{sut_type}` (SUT, local NVMe `{meta.get('NVME_MOUNTED', 'unknown')}`) + 1× `{lg_type}` (LOADGEN/SINK), same VPC subnet, `{region}`, AMI `{ami}`")
print(f"- **Kernel:** `{meta.get('SUT_KERNEL', 'unknown')}` | **CPU:** `{meta.get('SUT_CPU', 'unknown').strip()}`")
print("- **First-to-Last Delivered Timing (Startup Excluded):** Each agent first passes a readiness probe (`startup_ms` reported separately); the timed corpus (>= 5M logical events per agent) is then moved in, and headline `Steady Delivered` uses `events_delivered / ((last_log_us - first_log_us) / 1e6)`. Page cache dropped before every repeat; agent order rotated across repeats.")
print("- **Output Format Parity:** Hallow (`clickhouse` `json_each_row`), Fluent Bit (`Format json_lines`), and Vector (`encoding.codec = \"json\"`, `framing.method = \"newline_delimited\"`) all emit uncompressed HTTP JSON NDJSON to the identical sink (`otelcol-contrib` uses `otlphttp` `encoding: json`).")
print("- **Fluent Bit Masking:** Tested BOTH `fluent-bit-native` (compiled C Onigmo `parser` + `modify`, 0 Lua overhead) AND `fluent-bit-lua` (Lua inline regex fallback).")
print("- **Published Configs (`configs/` & `benchmarks/configs/edge/`):** " + ", ".join(f"`{n}`" for n in sorted(os.listdir(cfg_dir))))
print("- **Binaries Tested:**")
print(f"  - **Hallow (`--profile edge`):** `{meta.get('HALLOW_VERSION', 'unknown')}` — **{mib('HALLOW_BYTES'):.2f} MiB**")
print(f"  - **Fluent Bit:** `{meta.get('FLUENTBIT_VERSION', 'unknown')}` — **{mib('FLUENTBIT_BYTES'):.2f} MiB**")
print(f"  - **Vector:** `{meta.get('VECTOR_VERSION', 'unknown')}` — **{mib('VECTOR_BYTES'):.2f} MiB**")
print(f"  - **OTel Collector Contrib:** `{meta.get('OTEL_VERSION', 'unknown')}` — **{mib('OTEL_BYTES'):.2f} MiB**")
print()

for title, wl_key in [
    (f"## Workload 1A: Tight DaemonSet CRI + PII (`MemoryMax={w1_tight}`, `MemorySwapMax=0`, Median of {repeats})", "w1_cri_pii_128m"),
    (f"## Workload 1B: Standard DaemonSet CRI + PII (`MemoryMax={w1_mem}`, `MemorySwapMax=0`, Median of {repeats})", "w1_cri_pii_512m"),
]:
    print(title)
    print()
    print("| Agent | Startup (ms) | Steady Window (s, first→last) | Steady Delivered (ev/s, med [min..max]) | Post-Ready Delivered (ev/s, med) | CPU (s, med) | Peak VmRSS (MiB) | Cgroup Peak (MiB) | Worst Missing | OOMs | PII Leaks | Pass / Runs |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    subset = [r for r in rows if r["workload"] == wl_key]
    for ag in ("hallow", "fluent-bit-native", "fluent-bit-lua", "vector", "otelcol-contrib"):
        ar = [r for r in subset if r["agent"] == ag]
        if not ar:
            continue
        passed = [r for r in ar if r["status"] == "PASS"]
        src = passed if passed else ar
        rates = [float(r["post_ready_ev_s"]) for r in src]
        srates = [float(r["steady_ev_s"]) for r in src]
        swalls = [float(r["steady_wall_s"]) for r in src]
        starts = [float(r["startup_ms"]) for r in ar]
        cpus = [float(r["total_cpu_s"]) for r in src]
        rsss = [float(r["peak_vmrss_mib"]) for r in ar]
        cgs = [float(r["cg_mem_peak_mib"]) for r in ar]
        worst_miss = max(int(r["missing_events"]) for r in ar)
        ooms = sum(int(r["oom"]) for r in ar)
        leaks = sum(int(r["pii_leaks"]) for r in ar)
        under = sum(int(r["under_60s"]) for r in ar)
        warn = " (UNDER 60s!)" if under else ""
        print(
            f"| `{ag}` | {med(starts):.0f} | {med(swalls):.1f}{warn} | "
            f"{med(srates):,.0f} [{min(srates):,.0f}..{max(srates):,.0f}] | {med(rates):,.0f} | "
            f"{med(cpus):.2f} | {med(rsss):.1f} | {med(cgs):.1f} | {worst_miss:,} | {ooms} | {leaks} | {len(passed)}/{len(ar)} |"
        )
    print()

print(f"## Workload 2: Prometheus Pull (2,000 series @ 1s) + `/proc` Host Metrics ({w2_dur}s post-ready, `MemoryMax={w2_mem}`, Median of {repeats})")
print()
print("| Agent | Startup (ms) | Prom Scrapes (med) | HTTP Requests (med) | Bytes Delivered (med) | CPU (s, med) | Peak VmRSS (MiB) | Cgroup Peak (MiB) | OOMs | Pass / Runs |")
print("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
w2 = [r for r in rows if r["workload"] == "w2_prom_host_128m"]
for ag in ("hallow", "fluent-bit", "vector", "otelcol-contrib"):
    ar = [r for r in w2 if r["agent"] == ag]
    if not ar:
        continue
    passed = [r for r in ar if r["status"] == "PASS"]
    src = passed if passed else ar
    print(
        f"| `{ag}` | {med([float(r['startup_ms']) for r in ar]):.0f} | "
        f"{med([int(r['prom_scrapes']) for r in src]):.0f} | "
        f"{med([int(r['http_requests']) for r in src]):.0f} | "
        f"{med([int(r['bytes_delivered']) for r in src]):,.0f} | "
        f"{med([float(r['total_cpu_s']) for r in src]):.3f} | "
        f"{med([float(r['peak_vmrss_mib']) for r in ar]):.1f} | "
        f"{med([float(r['cg_mem_peak_mib']) for r in ar]):.1f} | "
        f"{sum(int(r['oom']) for r in ar)} | {len(passed)}/{len(ar)} |"
    )
PYREPORT

cp "$SUMMARY_MD" "${BASE_OUT_DIR}/latest-summary.md"
cat "$SUMMARY_MD" | tee -a "$LOG_FILE"
log ""
log "==> Full raw artifacts & published configs saved to: ${OUT_DIR}"
log "    - Summary: ${SUMMARY_MD}"
log "    - TSV:     ${RESULTS_TSV}"
log "    - Configs: ${OUT_DIR}/configs/"
log "    - Log:     ${LOG_FILE}"
