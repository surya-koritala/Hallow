#!/usr/bin/env bash
set -euo pipefail

# Live 1,000,000-tag Cardinality Bomb Proof
# Compares official Go otelcol-contrib v0.167.0 (unprotected OTLP metrics passthrough)
# against Hallow v0.2 Lock-Free Cardinality Firewall over OTLP HTTP & OTLP gRPC.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

OUT_DIR="${OUT_DIR:-$ROOT_DIR/benchmarks/results/m3-cardinality-bomb}"
mkdir -p "$OUT_DIR"

UNIQUE_TAGS="${UNIQUE_TAGS:-1000000}"
BOMB_METRICS="${BOMB_METRICS:-5}"
HEALTHY_DPS="${HEALTHY_DPS:-50000}"
BATCH_SIZE="${BATCH_SIZE:-500}"
CONCURRENCY="${CONCURRENCY:-8}"

echo "==> Building release binaries (hallow + hallow-benchgen)"
cargo build --release --bins

HALLOW_BIN="$ROOT_DIR/target/release/hallow"
BENCH_BIN="$ROOT_DIR/target/release/hallow-benchgen"
OTELCOL_BIN="$ROOT_DIR/.cache/otelcol/otelcol-contrib"

TMP_DIR="$(mktemp -d)"
cleanup() {
    if [[ -n "${SERVER_PID:-}" ]]; then
        kill "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
    fi
    if [[ -n "${RSS_PID:-}" ]]; then
        kill "$RSS_PID" 2>/dev/null || true
        wait "$RSS_PID" 2>/dev/null || true
    fi
    if [[ -n "${ALERT_PID:-}" ]]; then
        kill "$ALERT_PID" 2>/dev/null || true
        wait "$ALERT_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT

monitor_rss() {
    local pid="$1"
    local out_file="$2"
    local max_kb=0
    while kill -0 "$pid" 2>/dev/null; do
        local kb
        kb="$(ps -o rss= -p "$pid" 2>/dev/null | tr -d ' ' || echo 0)"
        if [[ -n "$kb" && "$kb" =~ ^[0-9]+$ && "$kb" -gt "$max_kb" ]]; then
            max_kb="$kb"
        fi
        sleep 0.05
    done
    echo "$max_kb" > "$out_file"
}

run_hallow_case() {
    local label="$1"
    local proto="$2"
    local port_base="$3"
    local grpc_port="$port_base"
    local http_port="$((port_base + 1))"
    local admin_port="$((port_base + 2))"
    local sink_port="$((port_base + 3))"

    local cfg_file="$TMP_DIR/hallow-${label}.toml"
    cat > "$cfg_file" <<EOF
[ingress]
grpc_addr = "127.0.0.1:${grpc_port}"
http_addr = "127.0.0.1:${http_port}"
admin_addr = "127.0.0.1:${admin_port}"
max_request_bytes = "16MiB"
max_decompressed_bytes = "64MiB"

[arena]
max_trace_mem = "16MiB"

[red_metrics]
enabled = false

[hot_export]
endpoint = "http://127.0.0.1:${sink_port}"
protocol = "${proto}"
queue_capacity = 4096
timeout = "10s"
max_retries = 3

[cardinality]
enabled = true
max_cardinality_mem = "16MiB"
default_max_label_cardinality = 1000
window_interval = "1h"
action = "rewrite_overflow"
allowlist_keys = ["env", "route", "status"]
EOF

    "$HALLOW_BIN" run --config "$cfg_file" > "$TMP_DIR/hallow-${label}.log" 2>&1 &
    SERVER_PID=$!

    for _ in $(seq 1 100); do
        if curl -sf "http://127.0.0.1:${admin_port}/readyz" >/dev/null 2>&1; then
            break
        fi
        sleep 0.05
    done

    local rss_file="$TMP_DIR/rss-${label}.kb"
    monitor_rss "$SERVER_PID" "$rss_file" &
    RSS_PID=$!

    # Watch /metrics to capture exact time-to-first-breach-alert!
    local alert_file="$TMP_DIR/alert-${label}.ms"
    local start_ms
    start_ms="$(python3 -c 'import time; print(int(time.time()*1000))')"
    (
        while true; do
            if curl -sf "http://127.0.0.1:${admin_port}/metrics" 2>/dev/null | grep -q 'hallow_cardinality_quarantined_total{'; then
                now_ms="$(python3 -c 'import time; print(int(time.time()*1000))')"
                echo $((now_ms - start_ms)) > "$alert_file"
                break
            fi
            sleep 0.05
        done
    ) &
    ALERT_PID=$!

    local target_port="$http_port"
    if [[ "$proto" == "grpc" ]]; then
        target_port="$grpc_port"
    fi

    echo "==> Running Hallow (${label}, ${proto}): ${UNIQUE_TAGS} unique tags across ${BOMB_METRICS} metrics + ${HEALTHY_DPS} healthy dps"
    "$BENCH_BIN" \
        --mode metrics-bomb \
        --target "http://127.0.0.1:${target_port}" \
        --protocol "$proto" \
        --sink-bind "127.0.0.1:${sink_port}" \
        --unique-tags "$UNIQUE_TAGS" \
        --bomb-metrics "$BOMB_METRICS" \
        --healthy-datapoints "$HEALTHY_DPS" \
        --datapoints-per-batch "$BATCH_SIZE" \
        --concurrency "$CONCURRENCY" \
        --drain-wait-ms 1500 \
        > "$OUT_DIR/hallow-${label}.json"

    curl -sf "http://127.0.0.1:${admin_port}/metrics" > "$OUT_DIR/hallow-${label}.prom" || true

    kill "$ALERT_PID" 2>/dev/null || true
    wait "$ALERT_PID" 2>/dev/null || true
    ALERT_PID=""

    kill -TERM "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
    SERVER_PID=""

    wait "$RSS_PID" 2>/dev/null || true
    RSS_PID=""

    local peak_kb
    peak_kb="$(cat "$rss_file" 2>/dev/null || echo 0)"
    local peak_mib
    peak_mib="$(awk -v k="$peak_kb" 'BEGIN{printf "%.2f", k/1024.0}')"
    local alert_ms
    alert_ms="$(cat "$alert_file" 2>/dev/null || echo -1)"
    echo "    peak_rss_mib=${peak_mib}  time_to_first_alert_ms=${alert_ms}"
    cat > "$OUT_DIR/hallow-${label}.meta" <<EOF
peak_rss_kb=${peak_kb}
peak_rss_mib=${peak_mib}
time_to_first_alert_ms=${alert_ms}
EOF
    cat "$OUT_DIR/hallow-${label}.json"
}

run_otelcol_baseline() {
    if [[ ! -x "$OTELCOL_BIN" ]]; then
        echo "==> Skipping otelcol baseline ($OTELCOL_BIN not found)"
        return 0
    fi
    local http_port=15318
    local sink_port=15319
    local cfg_file="$TMP_DIR/otelcol-metrics.yaml"
    cat > "$cfg_file" <<EOF
receivers:
  otlp:
    protocols:
      http:
        endpoint: 127.0.0.1:${http_port}

processors:
  batch:
    send_batch_size: 1024
    timeout: 100ms

exporters:
  otlphttp:
    endpoint: http://127.0.0.1:${sink_port}
    compression: none
    sending_queue:
      enabled: true
      queue_size: 4096

service:
  telemetry:
    logs:
      level: error
    metrics:
      level: none
  pipelines:
    metrics:
      receivers: [otlp]
      processors: [batch]
      exporters: [otlphttp]
EOF

    "$OTELCOL_BIN" --config "$cfg_file" > "$TMP_DIR/otelcol.log" 2>&1 &
    SERVER_PID=$!
    sleep 1.5

    local rss_file="$TMP_DIR/rss-otelcol.kb"
    monitor_rss "$SERVER_PID" "$rss_file" &
    RSS_PID=$!

    echo "==> Running Go otelcol-contrib v0.167.0 baseline (HTTP): ${UNIQUE_TAGS} unique tags + ${HEALTHY_DPS} healthy dps"
    "$BENCH_BIN" \
        --mode metrics-bomb \
        --target "http://127.0.0.1:${http_port}" \
        --protocol http \
        --sink-bind "127.0.0.1:${sink_port}" \
        --unique-tags "$UNIQUE_TAGS" \
        --bomb-metrics "$BOMB_METRICS" \
        --healthy-datapoints "$HEALTHY_DPS" \
        --datapoints-per-batch "$BATCH_SIZE" \
        --concurrency "$CONCURRENCY" \
        --drain-wait-ms 2500 \
        > "$OUT_DIR/otelcol-http.json"

    kill -TERM "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
    SERVER_PID=""

    wait "$RSS_PID" 2>/dev/null || true
    RSS_PID=""

    local peak_kb
    peak_kb="$(cat "$rss_file" 2>/dev/null || echo 0)"
    local peak_mib
    peak_mib="$(awk -v k="$peak_kb" 'BEGIN{printf "%.2f", k/1024.0}')"
    echo "    otelcol peak_rss_mib=${peak_mib}"
    cat > "$OUT_DIR/otelcol-http.meta" <<EOF
peak_rss_kb=${peak_kb}
peak_rss_mib=${peak_mib}
EOF
    cat "$OUT_DIR/otelcol-http.json"
}

run_otelcol_baseline
run_hallow_case "http" "http" 15417
run_hallow_case "grpc" "grpc" 15517

echo "==> M3 1M-tag Cardinality Bomb suite complete! Artifacts saved to $OUT_DIR"
