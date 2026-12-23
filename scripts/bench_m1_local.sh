#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

RESULTS_DIR="$ROOT_DIR/benchmarks/results"
mkdir -p "$RESULTS_DIR"

echo "==> Building release binaries (lto=thin, opt-level=3, strip=symbols)"
cargo build --release --quiet

HALLOW_BIN="$ROOT_DIR/target/release/hallow"
BENCHGEN_BIN="$ROOT_DIR/target/release/hallow-benchgen"

HALLOW_BYTES=$(stat -f%z "$HALLOW_BIN" 2>/dev/null || stat -c%s "$HALLOW_BIN")
BENCHGEN_BYTES=$(stat -f%z "$BENCHGEN_BIN" 2>/dev/null || stat -c%s "$BENCHGEN_BIN")

CPU_MODEL=$(sysctl -n machdep.cpu.brand_string 2>/dev/null || lscpu | awk -F: '/Model name/{gsub(/^ +/,"",$2); print $2; exit}')
CPU_CORES=$(sysctl -n hw.ncpu 2>/dev/null || nproc)
MEM_BYTES=$(sysctl -n hw.memsize 2>/dev/null || free -b | awk '/Mem:/{print $2}')
RUSTC_VER=$(rustc --version)
GIT_SHA=$(git rev-parse --short HEAD)

echo "Host: $CPU_MODEL ($CPU_CORES cores, $((MEM_BYTES / 1024 / 1024 / 1024)) GiB RAM)"
echo "Toolchain: $RUSTC_VER | Commit: $GIT_SHA"
echo "Binary sizes: hallow=${HALLOW_BYTES}B ($((HALLOW_BYTES / 1024)) KiB), hallow-benchgen=${BENCHGEN_BYTES}B ($((BENCHGEN_BYTES / 1024)) KiB)"

run_scenario() {
  local label="$1"
  local proto="$2"
  local traces="$3"
  local grpc_port="$4"
  local http_port="$5"
  local admin_port="$6"
  local sink_port="$7"
  local out_prefix="$RESULTS_DIR/m1-local-${label}"

  local cfg_file
  cfg_file="$(mktemp /tmp/hallow-bench-XXXXXX.toml)"
  local ready_log
  ready_log="$(mktemp /tmp/hallow-ready-XXXXXX.log)"
  local rss_log
  rss_log="$(mktemp /tmp/hallow-rss-XXXXXX.log)"

  cat > "$cfg_file" <<EOF
[ingress]
grpc_addr = "127.0.0.1:${grpc_port}"
http_addr = "127.0.0.1:${http_port}"
admin_addr = "127.0.0.1:${admin_port}"
max_request_bytes = "8MiB"
max_decompressed_bytes = "16MiB"
ingest_queue_capacity = 2048
max_ingest_queue_bytes = "16MiB"

[arena]
max_trace_mem = "64MiB"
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
endpoint = "http://127.0.0.1:${sink_port}"
protocol = "${proto}"
batch_max_spans = 1024
flush_interval = "200ms"
timeout = "5s"
queue_capacity = 2048
max_retries = 5
EOF

  "$HALLOW_BIN" run -c "$cfg_file" >"$ready_log" 2>&1 &
  local hallow_pid=$!

  local ready=0
  for _ in $(seq 1 100); do
    if grep -q "listening" "$ready_log" 2>/dev/null; then
      ready=1
      break
    fi
    sleep 0.05
  done
  if [ "$ready" -ne 1 ]; then
    echo "ERROR: hallow failed to start for $label" >&2
    cat "$ready_log" >&2
    kill -9 "$hallow_pid" 2>/dev/null || true
    exit 1
  fi

  local baseline_rss_kib
  baseline_rss_kib=$(ps -o rss= -p "$hallow_pid" | tr -d ' ')

  (
    while kill -0 "$hallow_pid" 2>/dev/null; do
      ps -o rss= -p "$hallow_pid" 2>/dev/null | tr -d ' ' >> "$rss_log" || true
      sleep 0.020
    done
  ) &
  local sampler_pid=$!

  local target_url
  if [ "$proto" = "grpc" ]; then
    target_url="http://127.0.0.1:${grpc_port}"
  else
    target_url="http://127.0.0.1:${http_port}"
  fi

  local total_spans=$((traces * 4))
  echo ""
  echo "==> Scenario [${label}]: proto=${proto}, ${traces} traces x 4 spans = ${total_spans} spans (64MiB arena + 16MiB byte-bounded ingest queue)"
  "$BENCHGEN_BIN" \
    --target "$target_url" \
    --protocol "$proto" \
    --sink-bind "127.0.0.1:${sink_port}" \
    --traces "$traces" \
    --spans-per-trace 4 \
    --spans-per-batch 512 \
    --concurrency 8 \
    --error-rate 0.02 \
    --slow-rate 0.01 \
    --seed 42 \
    --padding-bytes 128 \
    --drain-wait-ms 1600 \
    > "${out_prefix}.json"

  curl -fsS "http://127.0.0.1:${admin_port}/metrics" > "${out_prefix}.metrics.txt"

  local post_rss_kib
  post_rss_kib=$(ps -o rss= -p "$hallow_pid" | tr -d ' ')

  kill -TERM "$hallow_pid"
  wait "$hallow_pid"
  local exit_code=$?

  kill "$sampler_pid" 2>/dev/null || true
  wait "$sampler_pid" 2>/dev/null || true

  local peak_rss_kib
  peak_rss_kib=$(awk 'BEGIN{m=0} /^[0-9]+$/{if($1>m)m=$1} END{print m}' "$rss_log")
  if [ -z "$peak_rss_kib" ] || [ "$peak_rss_kib" -lt "$baseline_rss_kib" ]; then
    peak_rss_kib="$baseline_rss_kib"
  fi

  echo "RSS (${label}): baseline=${baseline_rss_kib} KiB ($((baseline_rss_kib / 1024)) MiB), peak=${peak_rss_kib} KiB ($((peak_rss_kib / 1024)) MiB), post=${post_rss_kib} KiB ($((post_rss_kib / 1024)) MiB), sigterm_exit=${exit_code}"
  cat "${out_prefix}.json"

  cat > "${out_prefix}.rss.json" <<EOF
{
  "scenario": "${label}",
  "protocol": "${proto}",
  "traces": ${traces},
  "baseline_rss_kib": ${baseline_rss_kib},
  "peak_rss_kib": ${peak_rss_kib},
  "post_rss_kib": ${post_rss_kib},
  "sigterm_exit_code": ${exit_code}
}
EOF

  rm -f "$cfg_file" "$ready_log" "$rss_log"

  if [ "$exit_code" -ne 0 ]; then
    echo "ERROR: hallow exited with non-zero code $exit_code on SIGTERM" >&2
    exit 1
  fi
}

# 1. Steady-state realistic concurrency (30k concurrent multi-span traces inside 64MiB arena)
run_scenario steady-http http 30000 14317 14318 19090 14319

# 2. 2.5x Outage Storm over HTTP (125k concurrent traces = 500k spans / ~130MiB wire > 2x 64MiB arena)
run_scenario storm-http http 125000 24317 24318 29090 24319

# 3. 2.5x Outage Storm over HTTP/2 gRPC (125k concurrent traces = 500k spans / ~130MiB wire > 2x 64MiB arena)
run_scenario storm-grpc grpc 125000 34317 34318 39090 34319

echo ""
echo "==> Benchmarks saved to $RESULTS_DIR/m1-local-*"
