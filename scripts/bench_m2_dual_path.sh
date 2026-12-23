#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

RESULTS_DIR="$ROOT_DIR/benchmarks/results"
mkdir -p "$RESULTS_DIR"

echo "==> Building M2 release binaries (Arrow + Zstd Parquet + S3 object_store)"
cargo build --release --quiet

HALLOW_BIN="$ROOT_DIR/target/release/hallow"
HALLOW_BYTES=$(stat -f%z "$HALLOW_BIN" 2>/dev/null || stat -c%s "$HALLOW_BIN")
BENCHGEN_BIN="$ROOT_DIR/target/release/hallow-benchgen"

CPU_MODEL=$(sysctl -n machdep.cpu.brand_string 2>/dev/null || lscpu | awk -F: '/Model name/{gsub(/^ +/,"",$2); print $2; exit}')
CPU_CORES=$(sysctl -n hw.ncpu 2>/dev/null || nproc)
RUSTC_VER=$(rustc --version)

echo "Host: $CPU_MODEL ($CPU_CORES cores) | $RUSTC_VER"
HALLOW_MIB=$(awk -v b="$HALLOW_BYTES" 'BEGIN{printf "%.2f", b/1048576}')
echo "Binary size: hallow=${HALLOW_BYTES}B ($((HALLOW_BYTES / 1024)) KiB / ${HALLOW_MIB} MiB)"

run_dual_path() {
  local label="$1"
  local proto="$2"
  local traces="$3"
  local grpc_port="$4"
  local http_port="$5"
  local admin_port="$6"
  local sink_port="$7"
  local out_prefix="$RESULTS_DIR/m2-dual-${label}"

  local cold_dir
  cold_dir="$(mktemp -d /tmp/hallow-m2-parquet-XXXXXX)"
  local cfg_file
  cfg_file="$(mktemp /tmp/hallow-m2-cfg-XXXXXX.toml)"
  local ready_log
  ready_log="$(mktemp /tmp/hallow-m2-ready-XXXXXX.log)"
  local rss_log
  rss_log="$(mktemp /tmp/hallow-m2-rss-XXXXXX.log)"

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

[cold_tap]
enabled = true
destination = "file://${cold_dir}"
node_id = "hallow-m2-bench"
zstd_level = 3
max_rows = 65536
max_bytes = "32MiB"
flush_interval = "1s"
queue_capacity = 1024
max_queue_bytes = "48MiB"
max_retries = 3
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
    echo "ERROR: hallow failed to start" >&2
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

  echo ""
  echo "==> Dual-Path [${label}]: proto=${proto}, ${traces} traces x 4 spans = $((traces * 4)) spans (Hot OTLP + 100% RED + 100% Cold Zstd Parquet)"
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
    --drain-wait-ms 2000 \
    > "${out_prefix}.json"

  curl -fsS "http://127.0.0.1:${admin_port}/metrics" > "${out_prefix}.metrics.txt"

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

  local pq_files
  pq_files=$(find "$cold_dir" -name '*.parquet' | wc -l | tr -d ' ')
  local pq_total_bytes
  pq_total_bytes=$(find "$cold_dir" -name '*.parquet' -exec stat -f%z {} + 2>/dev/null | awk '{s+=$1} END{print s+0}')

  local raw_bytes
  raw_bytes=$(awk '/^hallow_cold_tap_raw_bytes_total /{print $2}' "${out_prefix}.metrics.txt")
  local cold_spans
  cold_spans=$(awk '/^hallow_cold_tap_spans_written_total /{print $2}' "${out_prefix}.metrics.txt")
  local cold_drops
  cold_drops=$(awk '/^hallow_cold_tap_dropped_batches_total /{print $2}' "${out_prefix}.metrics.txt")

  local comp_ratio
  comp_ratio=$(awk -v r="${raw_bytes:-0}" -v p="${pq_total_bytes:-0}" 'BEGIN{if(p>0) printf "%.2f", r/p; else print "0.00"}')

  echo "RSS (${label}): baseline=${baseline_rss_kib} KiB ($((baseline_rss_kib/1024)) MiB), peak=${peak_rss_kib} KiB ($((peak_rss_kib/1024)) MiB), sigterm_exit=${exit_code}"
  echo "Cold Parquet (${label}): files=${pq_files}, spans_written=${cold_spans}, dropped_batches=${cold_drops}, raw_bytes=${raw_bytes}, parquet_bytes=${pq_total_bytes}, compression=${comp_ratio}x"
  cat "${out_prefix}.json"

  cat > "${out_prefix}.cold.json" <<EOF
{
  "scenario": "${label}",
  "protocol": "${proto}",
  "baseline_rss_kib": ${baseline_rss_kib},
  "peak_rss_kib": ${peak_rss_kib},
  "sigterm_exit_code": ${exit_code},
  "parquet_files": ${pq_files},
  "cold_spans_written": ${cold_spans:-0},
  "cold_dropped_batches": ${cold_drops:-0},
  "cold_raw_bytes": ${raw_bytes:-0},
  "cold_parquet_bytes": ${pq_total_bytes},
  "compression_ratio_x": ${comp_ratio}
}
EOF

  rm -rf "$cold_dir" "$cfg_file" "$ready_log" "$rss_log"

  if [ "$exit_code" -ne 0 ]; then
    echo "ERROR: hallow exited with non-zero code $exit_code" >&2
    exit 1
  fi
}

run_dual_path steady-http http 30000 15317 15318 19091 15319
run_dual_path storm-grpc grpc 125000 25317 25318 29091 25319

echo ""
echo "==> M2 Dual-Path benchmark artifacts saved to $RESULTS_DIR/m2-dual-*"
