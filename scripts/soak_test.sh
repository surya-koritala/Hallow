#!/usr/bin/env bash
set -euo pipefail

# Sustained multi-minute tri-signal soak test proving:
#   1. Flat RSS (zero memory leaks under continuous waves + arena slab wrap-around)
#   2. 100.00% error & slow trace recall across EVERY single wave
#   3. Zero failed requests, zero OOMs, and zero-downtime mid-soak live config reload
#   4. Zstd Parquet cold archival (on_backpressure=block) verified by DuckDB SQL

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
WAVES="${SOAK_WAVES:-18}"
WAVE_SLEEP_SECS="${SOAK_WAVE_SLEEP_SECS:-4}"
OUT_DIR="${SOAK_OUT_DIR:-${ROOT_DIR}/benchmarks/results/soak-latest}"
mkdir -p "${OUT_DIR}"

WORK_DIR="$(mktemp -d /tmp/hallow-soak.XXXXXX)"
COLD_DIR="${WORK_DIR}/cold"
mkdir -p "${COLD_DIR}"

HALLOW_GRPC_PORT=34317
HALLOW_HTTP_PORT=34318
HALLOW_ADMIN_PORT=39090
SINK_PORT=34319
HALLOW_PID=""

cleanup() {
  if [[ -n "${HALLOW_PID}" ]] && kill -0 "${HALLOW_PID}" 2>/dev/null; then
    kill -TERM "${HALLOW_PID}" 2>/dev/null || true
    wait "${HALLOW_PID}" 2>/dev/null || true
  fi
  rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

echo "==> [1/4] Building --release hallow & hallow-benchgen"
cargo build --release --bins --manifest-path "${ROOT_DIR}/Cargo.toml"

write_cfg() {
  local prob_rate="$1"
  cat > "${WORK_DIR}/hallow.toml" <<EOF
[ingress]
grpc_addr = "127.0.0.1:${HALLOW_GRPC_PORT}"
http_addr = "127.0.0.1:${HALLOW_HTTP_PORT}"
admin_addr = "127.0.0.1:${HALLOW_ADMIN_PORT}"

[arena]
max_trace_mem = "128MiB"
decision_wait = "400ms"
late_span_window = "1s"

[sampling]
keep_errors = true
keep_http_5xx = true
latency_threshold = "2s"
probabilistic_rate = ${prob_rate}

[red_metrics]
enabled = true
flush_interval = "5s"
max_series = 5000

[hot_export]
endpoint = "http://127.0.0.1:${SINK_PORT}"
protocol = "http"
batch_max_spans = 512
flush_interval = "200ms"
timeout = "3s"
queue_capacity = 4096
max_retries = 3

[cold_tap]
enabled = true
destination = "file://${COLD_DIR}"
node_id = "hallow-soak-0"
zstd_level = 3
max_rows = 65536
max_bytes = "32MiB"
flush_interval = "5s"
queue_capacity = 2048
max_queue_bytes = "128MiB"

[cardinality]
enabled = true
max_cardinality_mem = "8MiB"
default_max_label_cardinality = 500
window_interval = "5m"
action = "rewrite_overflow"
allowlist_keys = ["service.name", "env", "route", "status"]

[logs]
enabled = true
max_templates = 2048
fold_window = "2s"
EOF
}

write_cfg "0.05"

echo "==> [2/4] Starting live Hallow (--release) with 128MiB arena + 8MiB cardinality + Cold Parquet"
"${ROOT_DIR}/target/release/hallow" run -c "${WORK_DIR}/hallow.toml" > "${WORK_DIR}/hallow.log" 2>&1 &
HALLOW_PID=$!

for _ in $(seq 1 50); do
  if curl -sf "http://127.0.0.1:${HALLOW_ADMIN_PORT}/readyz" >/dev/null 2>&1; then
    break
  fi
  sleep 0.1
done
curl -sf "http://127.0.0.1:${HALLOW_ADMIN_PORT}/readyz" >/dev/null

START_TS="$(date +%s)"
BASE_RSS_KB="$(ps -o rss= -p "${HALLOW_PID}" | tr -d ' ')"
echo "    Baseline startup RSS: $(python3 -c "print(f'{${BASE_RSS_KB}/1024:.2f}')") MiB"

CSV_FILE="${OUT_DIR}/soak_timeseries.csv"
echo "wave,elapsed_s,rss_mib,events_sent,throughput_eps,error_recall_pct,slow_recall_pct,failed_reqs,trace_cut_pct,metric_cut_pct,log_cut_pct,reloads" > "${CSV_FILE}"

echo "==> [3/4] Running ${WAVES} continuous tri-signal waves (traces + metrics bomb + log storm)"
MID_WAVE=$(( WAVES / 2 ))

for w in $(seq 1 "${WAVES}"); do
  # Halfway through the soak, prove live zero-downtime POST /-/reload works mid-flight!
  if [[ "${w}" -eq "${MID_WAVE}" ]]; then
    write_cfg "0.03"
    RELOAD_STATUS="$(curl -s -o /dev/null -w "%{http_code}" -X POST "http://127.0.0.1:${HALLOW_ADMIN_PORT}/-/reload")"
    if [[ "${RELOAD_STATUS}" != "200" ]]; then
      echo "ERROR: mid-soak live reload returned HTTP ${RELOAD_STATUS}" >&2
      exit 1
    fi
    echo "    [wave ${w}] Live zero-downtime POST /-/reload succeeded (probabilistic_rate 0.05 -> 0.03)"
  fi

  WAVE_JSON="${WORK_DIR}/wave_${w}.json"
  "${ROOT_DIR}/target/release/hallow-benchgen" \
    --mode tri-signal \
    --target "http://127.0.0.1:${HALLOW_HTTP_PORT}" \
    --protocol http \
    --sink-bind "127.0.0.1:${SINK_PORT}" \
    --traces 15000 \
    --spans-per-trace 4 \
    --spans-per-batch 256 \
    --unique-tags 50000 \
    --bomb-metrics 5 \
    --healthy-datapoints 5000 \
    --datapoints-per-batch 500 \
    --log-records 50000 \
    --log-templates 5 \
    --logs-per-batch 500 \
    --concurrency 4 \
    --seed $(( 1000 + w )) \
    --drain-wait-ms 1200 > "${WAVE_JSON}"

  NOW_TS="$(date +%s)"
  ELAPSED=$(( NOW_TS - START_TS ))
  RSS_KB="$(ps -o rss= -p "${HALLOW_PID}" | tr -d ' ')"
  PROM="$(curl -sf "http://127.0.0.1:${HALLOW_ADMIN_PORT}/metrics")"
  RELOADS="$(printf '%s\n' "${PROM}" | awk '/^hallow_config_reloads_total /{print $2}')"

  LINE="$(python3 - "${WAVE_JSON}" "${w}" "${ELAPSED}" "${RSS_KB}" "${RELOADS:-0}" <<'PY'
import json, sys
with open(sys.argv[1]) as f:
    r = json.load(f)
w, elapsed, rss_kb, reloads = int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])
rss_mib = rss_kb / 1024.0
row = (
    f"{w},{elapsed},{rss_mib:.2f},{r['combined_events_sent']},{r['combined_events_per_sec']:.0f},"
    f"{r['trace_error_recall_pct']:.2f},{r['trace_slow_recall_pct']:.2f},{r['total_failed_requests']},"
    f"{r['trace_hot_reduction_pct']:.2f},{r['metric_series_reduction_pct']:.2f},{r['log_hot_reduction_pct']:.2f},{reloads}"
)
print(row)
assert r["total_failed_requests"] == 0, f"Wave {w} had failed requests: {r['total_failed_requests']}"
assert r["trace_error_recall_pct"] == 100.0, f"Wave {w} error recall dropped: {r['trace_error_recall_pct']}"
assert r["trace_slow_recall_pct"] == 100.0, f"Wave {w} slow recall dropped: {r['trace_slow_recall_pct']}"
PY
)"
  echo "${LINE}" >> "${CSV_FILE}"
  echo "    wave ${w}/${WAVES} | t=${ELAPSED}s | RSS=$(echo "${LINE}" | cut -d, -f3) MiB | $(echo "${LINE}" | cut -d, -f5) ev/s | err=100% | slow=100% | fails=0"

  if [[ "${w}" -lt "${WAVES}" ]] && [[ "${WAVE_SLEEP_SECS}" -gt 0 ]]; then
    sleep "${WAVE_SLEEP_SECS}"
  fi
done

curl -sf "http://127.0.0.1:${HALLOW_ADMIN_PORT}/metrics" > "${OUT_DIR}/final_metrics.prom"

echo "==> [4/4] Graceful SIGTERM drain & DuckDB Cold Parquet verification"
kill -TERM "${HALLOW_PID}"
wait "${HALLOW_PID}"
HALLOW_PID=""

EXPECTED_SPANS=$(( WAVES * 15000 * 4 ))
EXPECTED_LOGS=$(( WAVES * 50000 ))
PARQUET_SPANS="$(duckdb -noheader -list -c "SELECT count(*) FROM read_parquet('${COLD_DIR}/traces/**/*.parquet');")"
PARQUET_LOGS="$(duckdb -noheader -list -c "SELECT count(*) FROM read_parquet('${COLD_DIR}/logs/**/*.parquet');")"
PARQUET_BYTES="$(du -sk "${COLD_DIR}" | awk '{print $1}')"

python3 - "${CSV_FILE}" "${BASE_RSS_KB}" "${EXPECTED_SPANS}" "${PARQUET_SPANS}" "${EXPECTED_LOGS}" "${PARQUET_LOGS}" "${PARQUET_BYTES}" > "${OUT_DIR}/summary.json" <<'PY'
import csv, json, sys

rows = list(csv.DictReader(open(sys.argv[1])))
base_mib = int(sys.argv[2]) / 1024.0
exp_spans, got_spans = int(sys.argv[3]), int(sys.argv[4])
exp_logs, got_logs = int(sys.argv[5]), int(sys.argv[6])
parquet_kb = int(sys.argv[7])

rss_vals = [float(r["rss_mib"]) for r in rows]
# Fixed 128MiB RingSlab + Arrow batchers finish initial OS demand-paging by wave 6;
# measure steady-state memory stability from wave 6 through final wave.
warm_idx = min(5, len(rss_vals) - 1)
warm_rss = rss_vals[warm_idx]
final_rss = rss_vals[-1]
peak_rss = max(rss_vals)
drift_pct = ((final_rss - warm_rss) / max(warm_rss, 1.0)) * 100.0
total_events = sum(int(r["events_sent"]) for r in rows)
avg_eps = sum(float(r["throughput_eps"]) for r in rows) / len(rows)
min_err = min(float(r["error_recall_pct"]) for r in rows)
min_slow = min(float(r["slow_recall_pct"]) for r in rows)
total_fails = sum(int(r["failed_reqs"]) for r in rows)
total_secs = int(rows[-1]["elapsed_s"])

summary = {
    "waves": len(rows),
    "duration_secs": total_secs,
    "total_events": total_events,
    "avg_wave_throughput_eps": round(avg_eps, 1),
    "startup_rss_mib": round(base_mib, 2),
    "warm_rss_mib": round(warm_rss, 2),
    "final_rss_mib": round(final_rss, 2),
    "peak_rss_mib": round(peak_rss, 2),
    "warm_to_final_rss_drift_pct": round(drift_pct, 2),
    "min_error_recall_pct": min_err,
    "min_slow_recall_pct": min_slow,
    "total_failed_requests": total_fails,
    "cold_parquet_spans_expected": exp_spans,
    "cold_parquet_spans_verified": got_spans,
    "cold_parquet_logs_expected": exp_logs,
    "cold_parquet_logs_verified": got_logs,
    "cold_parquet_disk_mib": round(parquet_kb / 1024.0, 2),
}
print(json.dumps(summary, indent=2))
assert total_fails == 0
assert min_err == 100.0 and min_slow == 100.0
assert got_spans == exp_spans, f"Parquet span mismatch: {got_spans} vs {exp_spans}"
assert got_logs == exp_logs, f"Parquet log mismatch: {got_logs} vs {exp_logs}"
assert drift_pct <= 5.0, f"RSS drift too high: {drift_pct:.2f}% ({warm_rss} -> {final_rss} MiB)"
PY

cat "${OUT_DIR}/summary.json"
echo "==> SOAK PASSED: Flat RSS, 100% error/slow recall across all ${WAVES} waves, Cold Parquet (on_backpressure=block)!"
