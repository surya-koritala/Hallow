#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

OTEL_BIN="$ROOT_DIR/.cache/otelcol/otelcol-contrib"
HALLOW_BIN="$ROOT_DIR/target/release/hallow"
BENCHGEN_BIN="$ROOT_DIR/target/release/hallow-benchgen"
OUT_DIR="$ROOT_DIR/benchmarks/baselines/otelcol/results"
mkdir -p "$OUT_DIR"

if [ ! -x "$OTEL_BIN" ]; then
  echo "ERROR: $OTEL_BIN not found. Download otelcol-contrib v0.167.0 first." >&2
  exit 1
fi

echo "==> Ensuring release binaries are up to date"
cargo build --release --quiet

HALLOW_BYTES=$(stat -f%z "$HALLOW_BIN")
OTEL_BYTES=$(stat -f%z "$OTEL_BIN")
HALLOW_MIB=$(awk -v b="$HALLOW_BYTES" 'BEGIN{printf "%.2f", b/1048576}')
OTEL_MIB=$(awk -v b="$OTEL_BYTES" 'BEGIN{printf "%.2f", b/1048576}')
CPU_MODEL=$(sysctl -n machdep.cpu.brand_string)
CPU_CORES=$(sysctl -n hw.ncpu)
MEM_GIB=$(awk -v b="$(sysctl -n hw.memsize)" 'BEGIN{printf "%.0f", b/1073741824}')
OTEL_VER=$("$OTEL_BIN" --version)
HALLOW_VER=$("$HALLOW_BIN" --version)

echo "========================================================================"
echo "HEAD-TO-HEAD SHOOTOUT: Hallow vs Official Go OTel Collector (Native ARM64)"
echo "Host: $CPU_MODEL ($CPU_CORES cores, ${MEM_GIB} GiB RAM, macOS)"
echo "SUT 1: $HALLOW_VER | binary=${HALLOW_MIB} MiB (${HALLOW_BYTES} B)"
echo "SUT 2: $OTEL_VER | binary=${OTEL_MIB} MiB (${OTEL_BYTES} B)"
echo "========================================================================"

run_hallow() {
  local label="$1"
  local proto="$2"
  local traces="$3"
  local arena_mem="$4"
  local grpc_port="$5"
  local http_port="$6"
  local admin_port="$7"
  local sink_port="$8"
  local out_prefix="$OUT_DIR/hallow-${label}"

  local cfg_file ready_log rss_log
  cfg_file="$(mktemp /tmp/shoot-hallow-XXXXXX.toml)"
  ready_log="$(mktemp /tmp/shoot-hallow-ready-XXXXXX.log)"
  rss_log="$(mktemp /tmp/shoot-hallow-rss-XXXXXX.log)"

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
max_trace_mem = "${arena_mem}"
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
  local pid=$!

  local ready=0
  for _ in $(seq 1 100); do
    if grep -q "listening" "$ready_log" 2>/dev/null; then ready=1; break; fi
    sleep 0.05
  done
  if [ "$ready" -ne 1 ]; then
    echo "ERROR: hallow failed to start"; cat "$ready_log"; kill -9 "$pid" 2>/dev/null || true; exit 1
  fi

  local base_rss
  base_rss=$(ps -o rss= -p "$pid" | tr -d ' ')
  (
    while kill -0 "$pid" 2>/dev/null; do
      ps -o rss= -p "$pid" 2>/dev/null | tr -d ' ' >> "$rss_log" || true
      sleep 0.020
    done
  ) &
  local spid=$!

  local target_url
  if [ "$proto" = "grpc" ]; then target_url="http://127.0.0.1:${grpc_port}"; else target_url="http://127.0.0.1:${http_port}"; fi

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
    --drain-wait-ms 2500 \
    > "${out_prefix}.json"

  local post_rss
  post_rss=$(ps -o rss= -p "$pid" 2>/dev/null | tr -d ' ' || echo 0)

  kill -TERM "$pid" 2>/dev/null || true
  wait "$pid" || true
  local ec=$?
  kill "$spid" 2>/dev/null || true
  wait "$spid" 2>/dev/null || true

  local peak_rss
  peak_rss=$(awk 'BEGIN{m=0} /^[0-9]+$/{if($1>m)m=$1} END{print m}' "$rss_log")
  if [ -z "$peak_rss" ] || [ "$peak_rss" -lt "$base_rss" ]; then peak_rss="$base_rss"; fi

  cat > "${out_prefix}.rss.json" <<EOF
{"sut":"hallow","scenario":"${label}","protocol":"${proto}","baseline_rss_kib":${base_rss},"peak_rss_kib":${peak_rss},"post_rss_kib":${post_rss},"exit_code":${ec}}
EOF
  echo ""
  echo "--- HALLOW [${label}] ---"
  echo "RSS: baseline=$((base_rss/1024)) MiB | peak=$((peak_rss/1024)) MiB | post=$((post_rss/1024)) MiB"
  cat "${out_prefix}.json"
  rm -f "$cfg_file" "$ready_log" "$rss_log"
}

run_otelcol() {
  local label="$1"
  local proto="$2"
  local traces="$3"
  local mem_mib="$4"
  local spike_mib="$5"
  local num_traces="$6"
  local gomemlimit="$7"
  local grpc_port="$8"
  local http_port="$9"
  local sink_port="${10}"
  local out_prefix="$OUT_DIR/otelcol-${label}"

  local cfg_file ready_log rss_log
  cfg_file="$(mktemp /tmp/shoot-otel-XXXXXX.yaml)"
  ready_log="$(mktemp /tmp/shoot-otel-ready-XXXXXX.log)"
  rss_log="$(mktemp /tmp/shoot-otel-rss-XXXXXX.log)"

  local exporter_name exporter_block
  if [ "$proto" = "grpc" ]; then
    exporter_name="otlp"
    exporter_block="  otlp:
    endpoint: 127.0.0.1:${sink_port}
    compression: none
    tls:
      insecure: true"
  else
    exporter_name="otlphttp"
    exporter_block="  otlphttp:
    endpoint: http://127.0.0.1:${sink_port}
    compression: none
    tls:
      insecure: true"
  fi

  cat > "$cfg_file" <<EOF
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:${grpc_port}
      http:
        endpoint: 127.0.0.1:${http_port}

processors:
  memory_limiter:
    check_interval: 100ms
    limit_mib: ${mem_mib}
    spike_limit_mib: ${spike_mib}

  tail_sampling:
    decision_wait: 1s
    num_traces: ${num_traces}
    expected_new_traces_per_sec: 100000
    policies:
      - name: keep-errors
        type: status_code
        status_code:
          status_codes: [ERROR]
      - name: keep-http-5xx
        type: numeric_attribute
        numeric_attribute:
          key: http.response.status_code
          min_value: 500
          max_value: 599
      - name: keep-slow-tail
        type: latency
        latency:
          threshold_ms: 2000
      - name: probabilistic-healthy
        type: probabilistic
        probabilistic:
          sampling_percentage: 5

  batch:
    send_batch_size: 1024
    timeout: 200ms

connectors:
  forward: {}
  spanmetrics:
    metrics_flush_interval: 1s

exporters:
${exporter_block}

service:
  telemetry:
    logs:
      level: warn
    metrics:
      level: none
  pipelines:
    traces/ingress:
      receivers: [otlp]
      processors: [memory_limiter]
      exporters: [spanmetrics, forward]
    traces/tail:
      receivers: [forward]
      processors: [tail_sampling, batch]
      exporters: [${exporter_name}]
    metrics/red:
      receivers: [spanmetrics]
      processors: [batch]
      exporters: [${exporter_name}]
EOF

  if [ -n "$gomemlimit" ]; then
    GOMEMLIMIT="$gomemlimit" "$OTEL_BIN" --config="$cfg_file" >"$ready_log" 2>&1 &
  else
    "$OTEL_BIN" --config="$cfg_file" >"$ready_log" 2>&1 &
  fi
  local pid=$!

  # Wait for TCP port to open (up to 10s)
  local check_port
  if [ "$proto" = "grpc" ]; then check_port="$grpc_port"; else check_port="$http_port"; fi
  local ready=0
  for _ in $(seq 1 200); do
    if nc -z 127.0.0.1 "$check_port" 2>/dev/null; then ready=1; break; fi
    if ! kill -0 "$pid" 2>/dev/null; then break; fi
    sleep 0.05
  done
  if [ "$ready" -ne 1 ]; then
    echo "ERROR: otelcol failed to start for $label" >&2
    cat "$ready_log" >&2
    kill -9 "$pid" 2>/dev/null || true
    exit 1
  fi

  local base_rss
  base_rss=$(ps -o rss= -p "$pid" | tr -d ' ')
  (
    while kill -0 "$pid" 2>/dev/null; do
      ps -o rss= -p "$pid" 2>/dev/null | tr -d ' ' >> "$rss_log" || true
      sleep 0.020
    done
  ) &
  local spid=$!

  local target_url
  if [ "$proto" = "grpc" ]; then target_url="http://127.0.0.1:${grpc_port}"; else target_url="http://127.0.0.1:${http_port}"; fi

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
    --drain-wait-ms 2500 \
    > "${out_prefix}.json"

  local post_rss
  post_rss=$(ps -o rss= -p "$pid" 2>/dev/null | tr -d ' ' || echo 0)

  kill -TERM "$pid" 2>/dev/null || true
  wait "$pid" || true
  local ec=$?
  kill "$spid" 2>/dev/null || true
  wait "$spid" 2>/dev/null || true

  local peak_rss
  peak_rss=$(awk 'BEGIN{m=0} /^[0-9]+$/{if($1>m)m=$1} END{print m}' "$rss_log")
  if [ -z "$peak_rss" ] || [ "$peak_rss" -lt "$base_rss" ]; then peak_rss="$base_rss"; fi

  cat > "${out_prefix}.rss.json" <<EOF
{"sut":"otelcol-contrib","scenario":"${label}","protocol":"${proto}","mem_limit_mib":${mem_mib},"num_traces":${num_traces},"baseline_rss_kib":${base_rss},"peak_rss_kib":${peak_rss},"post_rss_kib":${post_rss},"exit_code":${ec}}
EOF
  echo ""
  echo "--- OTELCOL-CONTRIB v0.167.0 [${label}] (limit=${mem_mib}MiB, num_traces=${num_traces}) ---"
  echo "RSS: baseline=$((base_rss/1024)) MiB | peak=$((peak_rss/1024)) MiB | post=$((post_rss/1024)) MiB"
  cat "${out_prefix}.json"
  if [ -s "$ready_log" ]; then
    echo "otelcol stderr/logs (tail 5):"
    tail -n 5 "$ready_log"
  fi
  rm -f "$cfg_file" "$ready_log" "$rss_log"
}

# Scenario 1: Steady-state HTTP (30,000 traces x 4 spans = 120,000 spans)
run_hallow  "steady-http-64mib"    http 30000  "64MiB"  41317 41318 41090 41319
run_otelcol "steady-http-2gib"     http 30000  2048 512 200000 ""       42317 42318 42319

# Scenario 2: 500,000-span Storm HTTP (125,000 traces x 4 spans = 500,000 spans)
run_hallow  "storm-http-64mib"     http 125000 "64MiB"  43317 43318 43090 43319
run_hallow  "storm-http-256mib"    http 125000 "256MiB" 43417 43418 43190 43419
run_otelcol "storm-http-2gib"      http 125000 2048 512 200000 ""       44317 44318 44319
run_otelcol "storm-http-256mib"    http 125000 256  64  100000 "256MiB" 45317 45318 45319

# Scenario 3: 500,000-span Storm HTTP/2 gRPC (125,000 traces x 4 spans = 500,000 spans)
run_hallow  "storm-grpc-64mib"     grpc 125000 "64MiB"  46317 46318 46090 46319
run_hallow  "storm-grpc-256mib"    grpc 125000 "256MiB" 46417 46418 46190 46419
run_otelcol "storm-grpc-2gib"      grpc 125000 2048 512 200000 ""       47317 47318 47319
run_otelcol "storm-grpc-256mib"    grpc 125000 256  64  100000 "256MiB" 48317 48318 48319

echo ""
echo "========================================================================"
echo "Shootout complete! Raw artifacts saved to $OUT_DIR"
echo "========================================================================"
