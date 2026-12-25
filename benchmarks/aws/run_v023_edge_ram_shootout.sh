#!/usr/bin/env bash
# Reproducible AWS EC2 Head-to-Head Edge Agent Shootout (Hallow v0.23.0 --profile edge vs Fluent Bit 3.2 vs Vector vs OTel Collector Contrib)
# Provisioning: 2x c7g.2xlarge (8 vCPU Graviton3 ARM64, Amazon Linux 2023, same VPC subnet, 12.5 Gbps VPC)
#
# Agents Compared on Identical Hardware & Tight Linux cgroup v2 Limits:
#   1. Hallow v0.23.0 (--profile edge) (compiled --release on SUT from local repo, pure safe Rust, zero C deps)
#   2. Fluent Bit 3.2          (official AL2023 ARM64 package / fallback official 3.2 container binary)
#   3. Vector                  (official ARM64 release tarball, default v0.64.0)
#   4. OTel Collector Contrib  (official ARM64 release tarball, default v0.167.0)
#
# Workloads:
#   1A. CRI Kubernetes Pod Log Storm + PII Redaction (Tight DaemonSet MemoryMax=128M, MemorySwapMax=0)
#   1B. CRI Kubernetes Pod Log Storm + PII Redaction (Standard DaemonSet MemoryMax=512M, MemorySwapMax=0)
#   2.  Prometheus Pull Scrape (2,000 series @ 1s) + Linux /proc Host Metrics (MemoryMax=128M, MemorySwapMax=0)
#
# Usage:
#   AWS_PROFILE=default AWS_REGION=us-east-2 ./benchmarks/aws/run_v023_edge_ram_shootout.sh
#
# Strictly tears down ALL temporary AWS resources (EC2, SG, KeyPair) and temp files on EXIT,
# and verifies RunId=<id> remaining=0 | Project=Hallow remaining=0 via aws ec2 describe-instances.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT_DIR"

AWS_PROFILE="${AWS_PROFILE:-default}"
AWS_REGION="${AWS_REGION:-us-east-2}"
INSTANCE_TYPE="${INSTANCE_TYPE:-c7g.2xlarge}"
VECTOR_VER="${VECTOR_VER:-0.64.0}"
OTEL_VER="${OTEL_VER:-0.167.0}"
FLUENTBIT_VER="${FLUENTBIT_VER:-3.2}"

CRI_PHYSICAL_LINES="${CRI_PHYSICAL_LINES:-250000}"
W1_TIGHT_MEM_MAX="${W1_TIGHT_MEM_MAX:-128M}"
W1_MEM_MAX="${W1_MEM_MAX:-512M}"
W1_TIMEOUT_S="${W1_TIMEOUT_S:-30}"
W2_MEM_MAX="${W2_MEM_MAX:-128M}"
W2_DURATION_S="${W2_DURATION_S:-15}"

RUN_ID="$(date +%s)"
BASE_OUT_DIR="${BASE_OUT_DIR:-/tmp/hallow-v023-edge}"
OUT_DIR="${OUT_DIR:-${BASE_OUT_DIR}/run-${RUN_ID}}"
mkdir -p "$OUT_DIR"

LOG_FILE="${OUT_DIR}/edge-shootout.log"
RESULTS_TSV="${OUT_DIR}/results.tsv"
SUMMARY_MD="${OUT_DIR}/summary.md"
: > "$LOG_FILE"

log() {
  printf '%s\n' "$*" | tee -a "$LOG_FILE"
}

aws_cmd() {
  if [ -n "$AWS_PROFILE" ]; then
    aws --profile "$AWS_PROFILE" --region "$AWS_REGION" "$@"
  else
    aws --region "$AWS_REGION" "$@"
  fi
}

KEY_NAME="hallow-v023-edge-${RUN_ID}"
KEY_FILE="/tmp/${KEY_NAME}.pem"
SG_NAME="hallow-v023-edge-sg-${RUN_ID}"
SRC_TAR="/tmp/hallow-v023-edge-${RUN_ID}.tar.gz"

SUT_ID=""
LG_ID=""
SG_ID=""
CREATED_KEY=0

cleanup() {
  local rc=$?
  log ""
  log "==> [CLEANUP] Tearing down ALL temporary AWS resources for RunId=${RUN_ID} (exit=${rc})..."
  local ids=()
  [ -n "$SUT_ID" ] && ids+=("$SUT_ID")
  [ -n "$LG_ID" ] && ids+=("$LG_ID")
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
  rm -f "$KEY_FILE" "${KEY_FILE}.pub" "$SRC_TAR"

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
trap cleanup EXIT

# CRI log math: groups of 10 physical lines = 8 standalone 'F' + 1 'P' + 1 'F' = 9 reassembled events
if [ $((CRI_PHYSICAL_LINES % 10)) -ne 0 ]; then
  echo "ERROR: CRI_PHYSICAL_LINES (${CRI_PHYSICAL_LINES}) must be divisible by 10" >&2
  exit 2
fi
CRI_GROUPS=$((CRI_PHYSICAL_LINES / 10))
CRI_LOGICAL_EVENTS=$((CRI_GROUPS * 9))
CRI_TARGET_99=$(( (CRI_LOGICAL_EVENTS * 99) / 100 ))

log "==> [1/6] Resolving VPC, subnet, AL2023 ARM64 AMI, and caller IP"
MY_IP="$(curl -fsS https://checkip.amazonaws.com)/32"
VPC_ID="$(aws_cmd ec2 describe-vpcs --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text)"
SUBNET_ID="$(aws_cmd ec2 describe-subnets --filters "Name=vpc-id,Values=${VPC_ID}" --query 'Subnets[0].SubnetId' --output text)"
AMI_ID="$(aws_cmd ssm get-parameter --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64 --query 'Parameter.Value' --output text)"
log "    Profile=${AWS_PROFILE:-env} Region=${AWS_REGION} VPC=${VPC_ID} Subnet=${SUBNET_ID} AMI=${AMI_ID} Type=${INSTANCE_TYPE} OutDir=${OUT_DIR}"
log "    CRI: physical=${CRI_PHYSICAL_LINES} logical_events=${CRI_LOGICAL_EVENTS} target_99=${CRI_TARGET_99} | W1=${W1_MEM_MAX}/${W1_TIMEOUT_S}s | W2=${W2_MEM_MAX}/${W2_DURATION_S}s"

log "==> [2/6] Creating ephemeral SSH key & locked-down Security Group"
ssh-keygen -t ed25519 -N "" -f "$KEY_FILE" -q
chmod 600 "$KEY_FILE"
aws_cmd ec2 import-key-pair --key-name "$KEY_NAME" --public-key-material "fileb://${KEY_FILE}.pub" >/dev/null
CREATED_KEY=1

SG_ID="$(aws_cmd ec2 create-security-group \
  --group-name "$SG_NAME" \
  --description "Temp Hallow v0.22 edge agent shootout SG ${RUN_ID}" \
  --vpc-id "$VPC_ID" \
  --query 'GroupId' --output text)"
aws_cmd ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 22 --cidr "$MY_IP" >/dev/null
aws_cmd ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol tcp --port 0-65535 --source-group "$SG_ID" >/dev/null
aws_cmd ec2 authorize-security-group-ingress --group-id "$SG_ID" --protocol udp --port 0-65535 --source-group "$SG_ID" >/dev/null

log "==> [3/6] Launching 2x ${INSTANCE_TYPE} (SUT + LOADGEN) in same subnet"
SUT_ID="$(aws_cmd ec2 run-instances \
  --image-id "$AMI_ID" --instance-type "$INSTANCE_TYPE" \
  --key-name "$KEY_NAME" --security-group-ids "$SG_ID" --subnet-id "$SUBNET_ID" \
  --associate-public-ip-address \
  --block-device-mappings '[{"DeviceName":"/dev/xvda","Ebs":{"VolumeSize":32,"VolumeType":"gp3","DeleteOnTermination":true}}]' \
  --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=hallow-v022-edge-sut-${RUN_ID}},{Key=Project,Value=Hallow},{Key=RunId,Value=${RUN_ID}}]" \
  --query 'Instances[0].InstanceId' --output text)"

LG_ID="$(aws_cmd ec2 run-instances \
  --image-id "$AMI_ID" --instance-type "$INSTANCE_TYPE" \
  --key-name "$KEY_NAME" --security-group-ids "$SG_ID" --subnet-id "$SUBNET_ID" \
  --associate-public-ip-address \
  --block-device-mappings '[{"DeviceName":"/dev/xvda","Ebs":{"VolumeSize":20,"VolumeType":"gp3","DeleteOnTermination":true}}]' \
  --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=hallow-v022-edge-lg-${RUN_ID}},{Key=Project,Value=Hallow},{Key=RunId,Value=${RUN_ID}}]" \
  --query 'Instances[0].InstanceId' --output text)"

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

# ---- Provision SUT: build Hallow, install Fluent Bit 3.2 + Vector + OTel Collector, generate CRI log, validate all configs ----
ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash -s "$LG_PRIV" "$VECTOR_VER" "$OTEL_VER" "$FLUENTBIT_VER" "$CRI_PHYSICAL_LINES" <<'REMOTE_SUT_BUILD' | tee "${OUT_DIR}/sut-build.log" | tee -a "$LOG_FILE"
set -euo pipefail
LG_PRIV="$1"
VECTOR_VER="$2"
OTEL_VER="$3"
FLUENTBIT_VER="$4"
CRI_PHYSICAL_LINES="$5"

sudo dnf install -y -q gcc gcc-c++ make perl-FindBin perl-IPC-Cmd tar gzip python3 >/dev/null
if ! command -v cargo >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain 1.97.1 --profile minimal -q
fi
source "$HOME/.cargo/env"

mkdir -p "$HOME/hallow-src" "$HOME/bin" "$HOME/configs" "$HOME/downloads"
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

# 5. Pre-generate identical 250,000-line CRI pod log file while builds run
sudo mkdir -p /var/log/pods/prod_checkout-7f9b_uid1/app
sudo chown -R ec2-user:ec2-user /var/log/pods/prod_checkout-7f9b_uid1
CRI_LOG="/var/log/pods/prod_checkout-7f9b_uid1/app/0.log"
python3 - "$CRI_LOG" "$CRI_PHYSICAL_LINES" <<'PYGEN'
import sys
out_path = sys.argv[1]
total_lines = int(sys.argv[2])
groups = total_lines // 10
with open(out_path, "w", buffering=1024 * 1024) as f:
    seq = 0
    for g in range(groups):
        sec = g // 1000
        m = sec // 60
        s = sec % 60
        ms_base = (g % 1000) * 1000000
        # 8 standalone full 'F' lines
        for j in range(8):
            seq += 1
            ns = ms_base + j * 1000
            f.write(
                f"2026-12-25T10:{m:02d}:{s:02d}.{ns:09d}Z stdout F "
                f"level=info service=checkout req={seq} user=user{seq}@corp.example "
                f"card=4111-1111-1111-1111 msg=\"order_processed status=ok\"\n"
            )
        # 1 partial 'P' line + 1 continuation 'F' line (= 1 reassembled logical event)
        seq += 1
        ns_p = ms_base + 8000
        f.write(
            f"2026-12-25T10:{m:02d}:{s:02d}.{ns_p:09d}Z stdout P "
            f"level=info service=checkout req={seq} part=1 user=user{seq}@corp.example "
            f"card=4111-1111-1111-1111 \n"
        )
        seq += 1
        ns_f = ms_base + 9000
        f.write(
            f"2026-12-25T10:{m:02d}:{s:02d}.{ns_f:09d}Z stdout F "
            f"part=2 user=user{seq}@corp.example card=4111-1111-1111-1111 "
            f"msg=\"order_continued status=ok\"\n"
        )
PYGEN

FAIL=0
wait "$PID_HALLOW" || { echo "=== HALLOW BUILD FAILED ===" >&2; cat /tmp/build-hallow.log >&2; FAIL=1; }
wait "$PID_VECTOR" || { echo "=== VECTOR DOWNLOAD FAILED ===" >&2; cat /tmp/build-vector.log >&2; FAIL=1; }
wait "$PID_OTEL"   || { echo "=== OTELCOL DOWNLOAD FAILED ===" >&2; cat /tmp/build-otelcol.log >&2; FAIL=1; }
wait "$PID_FB"     || { echo "=== FLUENTBIT INSTALL FAILED ===" >&2; cat /tmp/build-fluentbit.log >&2; FAIL=1; }
[ "$FAIL" -eq 0 ] || exit 1

FB_ELF="$(cat "$HOME/downloads/fb_elf.path")"

# ---- Write & validate all 8 agent configs (Workload 1 + Workload 2) ----

# 1a. Hallow Workload 1 (CRI tail + PII redaction -> OTLP HTTP)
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
paths = ["/var/log/pods/prod_checkout-7f9b_uid1/app/0.log"]
checkpoint_path = "/tmp/hallow-w1-ckpt/files.ckpt.json"
poll_interval_ms = 20
batch_max_lines = 1024
start_at_beginning = true
container_log_format = "cri"

[destinations]
enabled = true

[[destinations.destinations]]
name = "sink_logs"
kind = "otlp_http"
endpoint = "http://${LG_PRIV}:19080/v1/logs"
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

# 2a. Fluent Bit Workload 1 (CRI tail + Lua PII redaction -> HTTP json_lines)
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

cat > "$HOME/configs/fluentbit-w1.conf" <<EOF
[SERVICE]
    Flush             0.2
    Daemon            Off
    Log_Level         error
    HTTP_Server       Off

[INPUT]
    Name              tail
    Tag               kube.cri
    Path              /var/log/pods/prod_checkout-7f9b_uid1/app/0.log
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
  "$HOME/bin/fluent-bit" --dry-run -c "$HOME/configs/fluentbit-w1.conf" >/dev/null
  "$HOME/bin/fluent-bit" --dry-run -c "$HOME/configs/fluentbit-w2.conf" >/dev/null
fi

# 3a. Vector Workload 1 (file tail + CRI parse + reduce P+F merge + VRL PII redaction -> HTTP JSON)
cat > "$HOME/configs/vector-w1.toml" <<EOF
data_dir = "/tmp/vector-w1-data"

[sources.cri_logs]
type = "file"
include = ["/var/log/pods/prod_checkout-7f9b_uid1/app/0.log"]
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

# 4a. OpenTelemetry Collector Contrib Workload 1 (filelog + container CRI + OTTL PII redact -> otlp_http)
write_otel_w1() {
  local exp_name="$1"
  local body_ref="$2"
  cat > "$HOME/configs/otelcol-w1.yaml" <<EOF
receivers:
  filelog:
    include:
      - /var/log/pods/prod_checkout-7f9b_uid1/app/0.log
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
    sending_queue:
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
    write_otel_w1 "$exp" "$bref"
    if "$HOME/bin/otelcol-contrib" validate --config="$HOME/configs/otelcol-w1.yaml" >/dev/null 2>&1; then
      OTEL_W1_OK=1
      break 2
    fi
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
    target_99 = int(sys.argv[7])
    duration_s = float(sys.argv[8])
    cmd = sys.argv[9:]

    clk_tck = float(os.sysconf(os.sysconf_names["SC_CLK_TCK"]))
    log_path = f"/tmp/{unit}.log"
    sh(["sudo", "systemctl", "stop", f"{unit}.service"])
    sh(["sudo", "systemctl", "reset-failed", f"{unit}.service"])
    try:
        os.remove(log_path)
    except OSError:
        pass

    # Reset LOADGEN sink right before launching SUT unit
    t_reset = time.monotonic()
    st, _ = sink_req(lg_host, lg_port, "POST", "/reset")
    if st != 200:
        raise RuntimeError(f"sink /reset returned HTTP {st}")

    t0 = time.monotonic()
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

    prev_events = 0
    t_last_advance = t0
    wall_s = duration_s
    final_sink = {}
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
            if hwm > max_vmhwm_kb:
                max_vmhwm_kb = hwm
            if rss > max_vmrss_kb:
                max_vmrss_kb = rss
            if ut >= last_utime:
                last_utime = ut
            if st_t >= last_stime:
                last_stime = st_t

        cu, cusr, csys, cpeak, ook, _ = read_cgroup_stats(cg)
        if cu > last_cg_usage:
            last_cg_usage = cu
        if cusr > last_cg_user:
            last_cg_user = cusr
        if csys > last_cg_sys:
            last_cg_sys = csys
        if cpeak > max_cg_peak:
            max_cg_peak = cpeak
        if ook > max_oom_kill:
            max_oom_kill = ook

        try:
            _, s_raw = sink_req(lg_host, lg_port, "GET", "/stats")
            final_sink = json.loads(s_raw)
        except Exception:
            pass

        ev = int(final_sink.get("log_events", 0))
        if ev > prev_events:
            prev_events = ev
            t_last_advance = now

        if max_oom_kill > 0 or unit_result == "oom-kill":
            wall_s = max(0.001, elapsed)
            status = "OOM"
            time.sleep(0.25)
            try:
                _, s_raw = sink_req(lg_host, lg_port, "GET", "/stats")
                final_sink = json.loads(s_raw)
            except Exception:
                pass
            break

        if active_state in ("failed", "inactive") and elapsed > 0.35:
            wall_s = max(0.001, elapsed)
            status = "OOM" if (exec_status in (9, 137) and max_cg_peak >= 128 * 1024 * 1024) else "EXITED"
            time.sleep(0.25)
            try:
                _, s_raw = sink_req(lg_host, lg_port, "GET", "/stats")
                final_sink = json.loads(s_raw)
            except Exception:
                pass
            break

        if mode == "w1":
            if ev >= target_full:
                last_us = int(final_sink.get("last_log_us", 0))
                if last_us > 0:
                    w = (last_us / 1e6) - (t0 - t_reset)
                    wall_s = max(0.001, min(elapsed, w if w > 0.001 else elapsed))
                else:
                    wall_s = max(0.001, elapsed)
                status = "PASS"
                break
            if ev >= target_99 and (now - t_last_advance) >= 0.6:
                last_us = int(final_sink.get("last_log_us", 0))
                if last_us > 0:
                    w = (last_us / 1e6) - (t0 - t_reset)
                    wall_s = max(0.001, min(t_last_advance - t0, w if w > 0.001 else (t_last_advance - t0)))
                else:
                    wall_s = max(0.001, t_last_advance - t0)
                status = "PASS"
                break
            if elapsed >= duration_s:
                wall_s = duration_s
                status = "TIMEOUT"
                break
        else:
            if elapsed >= duration_s:
                wall_s = elapsed
                status = "PASS"
                break

        time.sleep(poll_s)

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

    oom_flag = 1 if (max_oom_kill > 0 or status == "OOM") else 0
    if oom_flag:
        status = "OOM"

    proc_cpu_s = (last_utime + last_stime) / clk_tck
    total_cpu_s = (last_cg_usage / 1e6) if last_cg_usage > 0 else proc_cpu_s
    user_cpu_s = (last_cg_user / 1e6) if last_cg_user > 0 else (last_utime / clk_tck)
    sys_cpu_s = (last_cg_sys / 1e6) if last_cg_sys > 0 else (last_stime / clk_tck)
    peak_rss_kb = max(max_vmhwm_kb, max_vmrss_kb)
    peak_rss_mib = (peak_rss_kb / 1024.0) if peak_rss_kb > 0 else (max_cg_peak / (1024.0 * 1024.0))
    cg_peak_mib = max_cg_peak / (1024.0 * 1024.0)

    out = {
        "mode": mode,
        "unit": unit,
        "mem_max": mem_max,
        "status": status,
        "oom": oom_flag,
        "oom_kills": max_oom_kill,
        "unit_result": unit_result,
        "exec_status": exec_status,
        "wall_s": round(wall_s, 4),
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
    fluent-bit) echo "$FLUENTBIT_BYTES" ;;
    vector) echo "$VECTOR_BYTES" ;;
    otelcol-contrib) echo "$OTEL_BYTES" ;;
  esac
}

agent_ver() {
  case "$1" in
    hallow) echo "$HALLOW_VER" ;;
    fluent-bit) echo "$FLUENTBIT_VER_STR" ;;
    vector) echo "$VECTOR_VER_STR" ;;
    otelcol-contrib) echo "$OTEL_VER_STR" ;;
  esac
}

printf "workload\tagent\tversion\tbinary_mib\tmem_limit\tevents_delivered\thttp_requests\tbytes_delivered\tprom_scrapes\twall_s\tthroughput_ev_s\ttotal_cpu_s\tcpu_user_s\tcpu_sys_s\tproc_cpu_s\tpeak_vmrss_mib\tcg_mem_peak_mib\toom\tpii_leaks\tstatus\n" > "$RESULTS_TSV"

run_edge_case() {
  local wl="$1"      # w1_cri_pii | w2_prom_host
  local mode="$2"    # w1 | w2
  local agent="$3"   # hallow | fluent-bit | vector | otelcol-contrib
  local mem_max="$4"
  local dur_s="$5"
  local unit="edge-${mode}-${agent}"
  local json_out="${OUT_DIR}/${wl}_${agent}.json"
  local agent_log="${OUT_DIR}/${wl}_${agent}.agent.log"

  log ""
  log ">>> [${wl}] Agent=${agent} (MemoryMax=${mem_max}, MemorySwapMax=0, limit=${dur_s}s)"

  local cmd_str=""
  case "${mode}:${agent}" in
    w1:hallow)          cmd_str="/home/ec2-user/bin/hallow run --profile edge -c /home/ec2-user/configs/hallow-w1.toml" ;;
    w1:fluent-bit)      cmd_str="/home/ec2-user/bin/fluent-bit -c /home/ec2-user/configs/fluentbit-w1.conf" ;;
    w1:vector)          cmd_str="/home/ec2-user/bin/vector --config /home/ec2-user/configs/vector-w1.toml" ;;
    w1:otelcol-contrib) cmd_str="/home/ec2-user/bin/otelcol-contrib --config=/home/ec2-user/configs/otelcol-w1.yaml" ;;
    w2:hallow)          cmd_str="/home/ec2-user/bin/hallow run --profile edge -c /home/ec2-user/configs/hallow-w2.toml" ;;
    w2:fluent-bit)      cmd_str="/home/ec2-user/bin/fluent-bit -c /home/ec2-user/configs/fluentbit-w2.conf" ;;
    w2:vector)          cmd_str="/home/ec2-user/bin/vector --config /home/ec2-user/configs/vector-w2.toml" ;;
    w2:otelcol-contrib) cmd_str="/home/ec2-user/bin/otelcol-contrib --config=/home/ec2-user/configs/otelcol-w2.yaml" ;;
    *) echo "Unknown mode/agent: ${mode}:${agent}" >&2; exit 2 ;;
  esac

  ssh $SSH_OPTS "ec2-user@${SUT_PUB}" bash -s "$mode" "$unit" "$mem_max" "$LG_PRIV" "$CRI_LOGICAL_EVENTS" "$CRI_TARGET_99" "$dur_s" "$cmd_str" <<'REMOTE_CASE' > "$json_out"
set -euo pipefail
MODE="$1"; UNIT="$2"; MEM_MAX="$3"; LG_PRIV="$4"; TARGET_FULL="$5"; TARGET_99="$6"; DUR_S="$7"
shift 7

sudo pkill -9 -x hallow >/dev/null 2>&1 || true
sudo pkill -9 -x fluent-bit >/dev/null 2>&1 || true
sudo pkill -9 -x vector >/dev/null 2>&1 || true
sudo pkill -9 -x otelcol-contrib >/dev/null 2>&1 || true
sudo rm -rf /tmp/hallow-w1-ckpt /tmp/vector-w1-data /tmp/vector-w2-data
mkdir -p /tmp/hallow-w1-ckpt /tmp/vector-w1-data /tmp/vector-w2-data
sleep 0.3

# Ensure identical warm kernel page cache before every Workload 1 run
if [ "$MODE" = "w1" ]; then
  cat /var/log/pods/prod_checkout-7f9b_uid1/app/0.log >/dev/null
fi

python3 "$HOME/edge_runner.py" "$MODE" "$UNIT" "$MEM_MAX" "$LG_PRIV" 19080 "$TARGET_FULL" "$TARGET_99" "$DUR_S" "$@"
REMOTE_CASE

  ssh -n $SSH_OPTS "ec2-user@${SUT_PUB}" "sudo tail -n 60 /tmp/${unit}.log 2>/dev/null || true" > "$agent_log"

  local abytes aver res_summary
  abytes="$(agent_bytes "$agent")"
  aver="$(agent_ver "$agent")"

  res_summary="$(python3 - "$wl" "$mode" "$agent" "$aver" "$abytes" "$mem_max" "$json_out" "$RESULTS_TSV" <<'PYROW'
import json, sys

wl, mode, agent, ver, abytes_s, mem_max, jpath, tsv_path = sys.argv[1:9]
d = json.load(open(jpath))
sink = d.get("sink", {})
bin_mib = int(abytes_s) / (1024.0 * 1024.0)
wall_s = float(d["wall_s"])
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
    rate = (events / wall_s) if wall_s > 0 else 0.0
    summary = (
        f"    RESULT [{agent}]: status={status} events={events:,} reqs={reqs:,} "
        f"wall={wall_s:.3f}s rate={rate:,.0f} ev/s cpu={tot_cpu:.3f}s "
        f"peak_vmrss={rss_mib:.1f} MiB cg_peak={cg_mib:.1f} MiB oom={oom} pii_leaks={leaks}"
    )
else:
    reqs = int(sink.get("metric_requests", 0))
    events = reqs
    nbytes = int(sink.get("metric_bytes", 0))
    scrapes = int(sink.get("prom_scrapes", 0))
    leaks = 0
    rate = (reqs / wall_s) if wall_s > 0 else 0.0
    summary = (
        f"    RESULT [{agent}]: status={status} prom_scrapes={scrapes} http_reqs={reqs:,} "
        f"bytes={nbytes:,} wall={wall_s:.2f}s cpu={tot_cpu:.3f}s "
        f"peak_vmrss={rss_mib:.1f} MiB cg_peak={cg_mib:.1f} MiB oom={oom}"
    )

with open(tsv_path, "a") as tf:
    tf.write(
        f"{wl}\t{agent}\t{ver}\t{bin_mib:.2f}\t{mem_max}\t{events}\t{reqs}\t{nbytes}\t{scrapes}\t"
        f"{wall_s:.4f}\t{rate:.1f}\t{tot_cpu:.4f}\t{u_cpu:.4f}\t{s_cpu:.4f}\t{p_cpu:.4f}\t"
        f"{rss_mib:.2f}\t{cg_mib:.2f}\t{oom}\t{leaks}\t{status}\n"
    )
print(summary)
PYROW
)"
  log "$res_summary"
}

log ""
log "==> [5/7] Workload 1A: Tight DaemonSet CRI Pod Log Storm + PII Redaction (${CRI_PHYSICAL_LINES} lines / ${CRI_LOGICAL_EVENTS} events, MemoryMax=${W1_TIGHT_MEM_MAX})"
run_edge_case "w1_cri_pii_128m" "w1" "hallow"          "$W1_TIGHT_MEM_MAX" "$W1_TIMEOUT_S"
run_edge_case "w1_cri_pii_128m" "w1" "fluent-bit"      "$W1_TIGHT_MEM_MAX" "$W1_TIMEOUT_S"
run_edge_case "w1_cri_pii_128m" "w1" "vector"          "$W1_TIGHT_MEM_MAX" "$W1_TIMEOUT_S"
run_edge_case "w1_cri_pii_128m" "w1" "otelcol-contrib" "$W1_TIGHT_MEM_MAX" "$W1_TIMEOUT_S"

log ""
log "==> [6/7] Workload 1B: Standard DaemonSet CRI Pod Log Storm + PII Redaction (${CRI_PHYSICAL_LINES} lines / ${CRI_LOGICAL_EVENTS} events, MemoryMax=${W1_MEM_MAX})"
run_edge_case "w1_cri_pii_512m" "w1" "hallow"          "$W1_MEM_MAX" "$W1_TIMEOUT_S"
run_edge_case "w1_cri_pii_512m" "w1" "fluent-bit"      "$W1_MEM_MAX" "$W1_TIMEOUT_S"
run_edge_case "w1_cri_pii_512m" "w1" "vector"          "$W1_MEM_MAX" "$W1_TIMEOUT_S"
run_edge_case "w1_cri_pii_512m" "w1" "otelcol-contrib" "$W1_MEM_MAX" "$W1_TIMEOUT_S"

log ""
log "==> [7/7] Workload 2: Prometheus Pull Scrape (2,000 series @ 1s) + Linux /proc Host Metrics (${W2_DURATION_S}s soak, MemoryMax=${W2_MEM_MAX})"
run_edge_case "w2_prom_host_128m" "w2" "hallow"          "$W2_MEM_MAX" "$W2_DURATION_S"
run_edge_case "w2_prom_host_128m" "w2" "fluent-bit"      "$W2_MEM_MAX" "$W2_DURATION_S"
run_edge_case "w2_prom_host_128m" "w2" "vector"          "$W2_MEM_MAX" "$W2_DURATION_S"
run_edge_case "w2_prom_host_128m" "w2" "otelcol-contrib" "$W2_MEM_MAX" "$W2_DURATION_S"

# Stop LOADGEN sink cleanly
ssh -n $SSH_OPTS "ec2-user@${LG_PUB}" "sudo systemctl stop edge-bench-sink.service >/dev/null 2>&1 || true"

log ""
log "==> Generating Sanitized Markdown Edge Agent Shootout Summary -> ${SUMMARY_MD}"
python3 - "$RESULTS_TSV" "${OUT_DIR}/sut-build.log" "$AWS_REGION" "$INSTANCE_TYPE" "$AMI_ID" "$CRI_PHYSICAL_LINES" "$CRI_LOGICAL_EVENTS" "$W1_TIGHT_MEM_MAX" "$W1_MEM_MAX" "$W2_MEM_MAX" "$W2_DURATION_S" > "$SUMMARY_MD" <<'PYREPORT'
import csv, sys

(tsv_path, build_log, region, itype, ami,
 cri_lines, cri_logical, w1_tight, w1_mem, w2_mem, w2_dur) = sys.argv[1:12]

meta = {}
with open(build_log) as f:
    for line in f:
        if "=" in line:
            k, v = line.strip().split("=", 1)
            meta[k] = v

rows = list(csv.DictReader(open(tsv_path), delimiter="\t"))
w1a = [r for r in rows if r["workload"] == "w1_cri_pii_128m"]
w1b = [r for r in rows if r["workload"] == "w1_cri_pii_512m"]
w2  = [r for r in rows if r["workload"] == "w2_prom_host_128m"]

def mib(k):
    return int(meta.get(k, "0")) / (1024.0 * 1024.0)

print("# Hallow `v0.23.0` (`--profile edge`) Head-to-Head Edge Agent Shootout (AWS EC2)")
print()
print("## Environment")
print(f"- **Topology:** 2x `{itype}` (8 vCPU AWS Graviton3 ARM64, `SUT` + `LOADGEN`), same VPC subnet, `{region}`, AMI `{ami}`")
print(f"- **Kernel:** `{meta.get('SUT_KERNEL', 'unknown')}` | **CPU:** `{meta.get('SUT_CPU', 'unknown').strip()}`")
print(f"- **CRI Pod Log Corpus:** `{int(cri_lines):,}` physical CRI lines (`{int(cri_logical):,}` reassembled events: 80% standalone `F`, 20% `P`+`F` partial pairs, `{int(meta.get('CRI_LOG_BYTES', '0')) / (1024*1024):.1f} MiB`), every line containing email + credit-card PII")
print("- **Binaries Tested:**")
print(f"  - **Hallow (`--profile edge`):** `{meta.get('HALLOW_VERSION', 'unknown')}` — **{mib('HALLOW_BYTES'):.2f} MiB** (`{int(meta.get('HALLOW_BYTES', '0')):,}` B)")
print(f"  - **Fluent Bit:** `{meta.get('FLUENTBIT_VERSION', 'unknown')}` — **{mib('FLUENTBIT_BYTES'):.2f} MiB** (`{int(meta.get('FLUENTBIT_BYTES', '0')):,}` B)")
print(f"  - **Vector:** `{meta.get('VECTOR_VERSION', 'unknown')}` — **{mib('VECTOR_BYTES'):.2f} MiB** (`{int(meta.get('VECTOR_BYTES', '0')):,}` B)")
print(f"  - **OTel Collector Contrib:** `{meta.get('OTEL_VERSION', 'unknown')}` — **{mib('OTEL_BYTES'):.2f} MiB** (`{int(meta.get('OTEL_BYTES', '0')):,}` B)")
print()

for title, subset in [
    (f"## Workload 1A: Tight DaemonSet CRI Log Storm + PII (`MemoryMax={w1_tight}`, `MemorySwapMax=0`)", w1a),
    (f"## Workload 1B: Standard DaemonSet CRI Log Storm + PII (`MemoryMax={w1_mem}`, `MemorySwapMax=0`)", w1b),
]:
    print(title)
    print()
    print("| Agent | Binary Size (MiB) | Events Delivered | Wall (s) | Throughput (ev/s) | Total CPU (s) | Peak VmRSS (MiB) | Cgroup Peak (MiB) | OOM | PII Leaks | Status |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|")
    for r in subset:
        print(
            f"| `{r['agent']}` | {float(r['binary_mib']):.2f} | {int(r['events_delivered']):,} | "
            f"{float(r['wall_s']):.3f} | {float(r['throughput_ev_s']):,.0f} | "
            f"{float(r['total_cpu_s']):.3f} | {float(r['peak_vmrss_mib']):.1f} | "
            f"{float(r['cg_mem_peak_mib']):.1f} | {int(r['oom'])} | {int(r['pii_leaks'])} | `{r['status']}` |"
        )
    print()

print(f"## Workload 2: Prometheus Pull Scrape (2,000 series @ 1s) + Linux `/proc` Host Metrics ({w2_dur}s soak, `MemoryMax={w2_mem}`, `MemorySwapMax=0`)")
print()
print("| Agent | Binary Size (MiB) | Prom Scrapes | HTTP Requests | Bytes Delivered | Total CPU (s) | Peak VmRSS (MiB) | Cgroup Peak (MiB) | OOM | Status |")
print("|---|---:|---:|---:|---:|---:|---:|---:|---:|---|")
for r in w2:
    print(
        f"| `{r['agent']}` | {float(r['binary_mib']):.2f} | {int(r['prom_scrapes']):,} | "
        f"{int(r['http_requests']):,} | {int(r['bytes_delivered']):,} | "
        f"{float(r['total_cpu_s']):.3f} | {float(r['peak_vmrss_mib']):.1f} | "
        f"{float(r['cg_mem_peak_mib']):.1f} | {int(r['oom'])} | `{r['status']}` |"
    )

h1 = next((r for r in w1b if r["agent"] == "hallow"), None)
h2 = next((r for r in w2 if r["agent"] == "hallow"), None)
if h1 and h2:
    print()
    print("## Head-to-Head Comparison Ratios (Hallow `--profile edge` vs Competitors, W1B 512M + W2 128M)")
    print()
    print("| Competitor | Binary Size Ratio | W1B Throughput (`Hallow / Other`) | W1B CPU (`Other / Hallow`) | W1B Peak VmRSS (`Other / Hallow`) | W2 CPU (`Other / Hallow`) | W2 Peak VmRSS (`Other / Hallow`) |")
    print("|---|---:|---:|---:|---:|---:|---:|")
    w1_map = {r["agent"]: r for r in w1b}
    w2_map = {r["agent"]: r for r in w2}
    for comp in ("fluent-bit", "vector", "otelcol-contrib"):
        c1 = w1_map.get(comp)
        c2 = w2_map.get(comp)
        if not c1 or not c2:
            continue
        def ratio(a, b):
            return f"{(a / b):.2f}x" if b > 0 else "n/a"
        bs_r = ratio(float(c1["binary_mib"]), float(h1["binary_mib"]))
        tp_r = ratio(float(h1["throughput_ev_s"]), float(c1["throughput_ev_s"]))
        c1_r = ratio(float(c1["total_cpu_s"]), float(h1["total_cpu_s"]))
        r1_r = ratio(float(c1["peak_vmrss_mib"]), float(h1["peak_vmrss_mib"]))
        c2_r = ratio(float(c2["total_cpu_s"]), float(h2["total_cpu_s"]))
        r2_r = ratio(float(c2["peak_vmrss_mib"]), float(h2["peak_vmrss_mib"]))
        print(f"| `{comp}` | {bs_r} | {tp_r} | {c1_r} | {r1_r} | {c2_r} | {r2_r} |")
PYREPORT

cp "$SUMMARY_MD" "${BASE_OUT_DIR}/latest-summary.md"
cat "$SUMMARY_MD" | tee -a "$LOG_FILE"
log ""
log "==> Full raw artifacts saved to: ${OUT_DIR}"
log "    - Summary: ${SUMMARY_MD}"
log "    - TSV:     ${RESULTS_TSV}"
log "    - Log:     ${LOG_FILE}"
