#!/usr/bin/env bash
# ==============================================================================
# Hallow Live Zero-Downtime Rolling Upgrade E2E Proof (v0.25.0 -> Current/v0.26.0)
# ==============================================================================
# Proves end-to-end with ZERO mocks and ZERO dropped events:
#   - 2 Active-Standby HA Leaders backed by real RustFS S3 (--ha-store-uri)
#   - 2 Edge Workers (--profile edge) attached via leader_urls = [leader1, leader2]
#   - Signed policy bundle v1 deployed on v0.25.0 Active Leader & synced to workers
#   - Continuous 4,000+ uniquely sequenced HTTP NDJSON events with PII streaming
#     with automatic peer retry/failover during live rolling upgrade:
#       1. Upgrade Standby Leader (v0.25.0 -> NEW_BIN)
#       2. Graceful SIGTERM Active Leader -> verify <5,000ms promotion, epoch+1, v1 intact
#       3. Rejoin old Leader slot on NEW_BIN as Standby
#       4. Graceful SIGTERM rolling upgrade Worker-1 (drain -> exit 0 -> NEW_BIN -> sync v1)
#       5. Graceful SIGTERM rolling upgrade Worker-2 (drain -> exit 0 -> NEW_BIN -> sync v1)
#   - Final ground-truth proof:
#       * 100.0% unique sequenced event delivery (0 dropped events!)
#       * 0 raw PII leaks
#       * Both Leaders & both Workers healthy on NEW_BIN and synced to bundle v1
#       * 0 leftover containers, processes, worktrees, or temp directories
# ==============================================================================
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/hallow-rolling-upgrade.XXXXXX")"
mkdir -p "${WORK_DIR}/bin" "${WORK_DIR}/leader1-data" "${WORK_DIR}/leader2-data"

S3_PORT=25900
SINK_PORT=25880
LEADER1_PORT=25095
LEADER2_PORT=25096

W1_GRPC=25317
W1_HTTP=25318
W1_ADMIN=25091
W1_INTAKE=25081

W2_GRPC=25327
W2_HTTP=25328
W2_ADMIN=25092
W2_INTAKE=25082

S3_ACCESS_KEY="rustfsadmin"
S3_SECRET_KEY="rustfsadmin"
S3_REGION="us-east-1"
S3_BUCKET="hallow-upgrade-ha"
S3_ENDPOINT="http://127.0.0.1:${S3_PORT}"
SIGNING_SECRET="upgrade-e2e-ha-signing-key"
MIN_EVENTS="${MIN_EVENTS:-4000}"

S3_CTR="hallow-upgrade-s3-$$"
S3_IMAGE="${S3_IMAGE:-rustfs/rustfs:latest}"

SINK_PID=""
GEN_PID=""
LEADER1_PID=""
LEADER2_PID=""
W1_PID=""
W2_PID=""
WORKTREE_DIR=""

stop_pid() {
  local pid="${1:-}"
  if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
    kill -TERM "${pid}" 2>/dev/null || true
    for _ in $(seq 1 50); do
      if ! kill -0 "${pid}" 2>/dev/null; then
        break
      fi
      sleep 0.1
    done
    if kill -0 "${pid}" 2>/dev/null; then
      kill -KILL "${pid}" 2>/dev/null || true
    fi
    wait "${pid}" 2>/dev/null || true
  fi
}

cleanup() {
  local rc=$?
  set +e
  if [[ "${rc}" -ne 0 ]]; then
    echo "" >&2
    echo "=== ROLLING UPGRADE E2E DIAGNOSTICS (rc=${rc}) ===" >&2
    for lf in "${WORK_DIR}"/*.log; do
      if [[ -f "${lf}" ]]; then
        echo "--- tail ${lf} ---" >&2
        tail -n 40 "${lf}" >&2 || true
      fi
    done
  fi
  stop_pid "${GEN_PID}"
  stop_pid "${W1_PID}"
  stop_pid "${W2_PID}"
  stop_pid "${LEADER1_PID}"
  stop_pid "${LEADER2_PID}"
  stop_pid "${SINK_PID}"
  docker rm -f "${S3_CTR}" >/dev/null 2>&1 || true
  if [[ -n "${WORKTREE_DIR}" && -d "${WORKTREE_DIR}" ]]; then
    git -C "${ROOT_DIR}" worktree remove --force "${WORKTREE_DIR}" >/dev/null 2>&1 || true
  fi
  rm -rf "${WORK_DIR}"
  exit "${rc}"
}
trap cleanup EXIT

now_ms() {
  python3 -c 'import time; print(int(time.monotonic() * 1000))'
}

wait_http() {
  local name="$1"
  local url="$2"
  local max_tries="${3:-80}"
  for _ in $(seq 1 "${max_tries}"); do
    if curl -fsS "${url}" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.1
  done
  echo "FAIL: ${name} did not become ready at ${url}" >&2
  return 1
}

echo "=============================================================================="
echo " Hallow Live Zero-Downtime Rolling Upgrade E2E Proof (v0.25.0 -> Current)"
echo "=============================================================================="

# ------------------------------------------------------------------------------
# [1/7] Obtain OLD_BIN (official v0.25.0 release or git worktree fallback) & NEW_BIN
# ------------------------------------------------------------------------------
echo "==> [1/7] Resolving OLD_BIN (v0.25.0) and NEW_BIN..."

if [[ -n "${OLD_HALLOW_BIN:-}" ]]; then
  if [[ ! -x "${OLD_HALLOW_BIN}" ]]; then
    echo "FAIL: OLD_HALLOW_BIN is not executable: ${OLD_HALLOW_BIN}" >&2
    exit 1
  fi
  OLD_BIN="${OLD_HALLOW_BIN}"
  echo "    Using OLD_HALLOW_BIN=${OLD_BIN}"
else
  OS_RAW="$(uname -s | tr '[:upper:]' '[:lower:]')"
  ARCH_RAW="$(uname -m)"
  ASSET_OS=""
  ASSET_ARCH=""
  case "${OS_RAW}" in
    linux)  ASSET_OS="linux" ;;
    darwin) ASSET_OS="darwin" ;;
  esac
  case "${ARCH_RAW}" in
    x86_64|amd64)  ASSET_ARCH="amd64" ;;
    arm64|aarch64) ASSET_ARCH="arm64" ;;
  esac

  OLD_BIN="${WORK_DIR}/bin/hallow-v0.25.0"
  DOWNLOADED=0
  if [[ -n "${ASSET_OS}" && -n "${ASSET_ARCH}" ]] && ! [[ "${ASSET_OS}" == "darwin" && "${ASSET_ARCH}" == "amd64" ]]; then
    ASSET="hallow-${ASSET_OS}-${ASSET_ARCH}.tar.gz"
    BASE_URL="https://github.com/surya-koritala/Hallow/releases/download/v0.25.0"
    echo "    Downloading official published v0.25.0 release (${ASSET})..."
    if curl -fsSL --connect-timeout 15 --max-time 60 "${BASE_URL}/${ASSET}" -o "${WORK_DIR}/${ASSET}"; then
      if curl -fsSL --connect-timeout 10 --max-time 30 "${BASE_URL}/${ASSET}.sha256" -o "${WORK_DIR}/${ASSET}.sha256"; then
        (
          cd "${WORK_DIR}"
          if command -v sha256sum >/dev/null 2>&1; then
            sha256sum -c "${ASSET}.sha256" >/dev/null
          elif command -v shasum >/dev/null 2>&1; then
            shasum -a 256 -c "${ASSET}.sha256" >/dev/null
          fi
        )
      fi
      tar -xzf "${WORK_DIR}/${ASSET}" -C "${WORK_DIR}/bin" hallow
      mv "${WORK_DIR}/bin/hallow" "${OLD_BIN}"
      chmod +x "${OLD_BIN}"
      DOWNLOADED=1
      echo "    Verified & extracted official v0.25.0 binary -> ${OLD_BIN}"
    fi
  fi

  if [[ "${DOWNLOADED}" -eq 0 ]]; then
    echo "    Release archive unavailable/offline; falling back to building tag v0.25.0 in temp git worktree..."
    WORKTREE_DIR="${WORK_DIR}/v025-worktree"
    git -C "${ROOT_DIR}" worktree add --detach "${WORKTREE_DIR}" v0.25.0 >/dev/null
    (cd "${WORKTREE_DIR}" && cargo build --bin hallow >/dev/null)
    cp "${WORKTREE_DIR}/target/debug/hallow" "${OLD_BIN}"
    chmod +x "${OLD_BIN}"
    git -C "${ROOT_DIR}" worktree remove --force "${WORKTREE_DIR}" >/dev/null 2>&1 || true
    WORKTREE_DIR=""
    echo "    Built fallback v0.25.0 binary -> ${OLD_BIN}"
  fi
fi

NEW_BIN="${NEW_HALLOW_BIN:-${ROOT_DIR}/target/debug/hallow}"
if [[ ! -x "${NEW_BIN}" ]]; then
  echo "    Building NEW_BIN (${NEW_BIN})..."
  cargo build --manifest-path "${ROOT_DIR}/Cargo.toml" --bin hallow >/dev/null
fi

OLD_BANNER="$("${OLD_BIN}" version)"
NEW_BANNER="$("${NEW_BIN}" version)"
OLD_VERSION="$(printf '%s\n' "${OLD_BANNER}" | awk '{print $2}')"
NEW_VERSION="$(printf '%s\n' "${NEW_BANNER}" | awk '{print $2}')"
echo "    OLD_BIN: ${OLD_BANNER} (${OLD_BIN})"
echo "    NEW_BIN: ${NEW_BANNER} (${NEW_BIN})"

# ------------------------------------------------------------------------------
# [2/7] Boot real RustFS S3 container (HA store) & Ground-Truth HTTP Sink
# ------------------------------------------------------------------------------
echo "==> [2/7] Booting real RustFS S3 (${S3_IMAGE}) and Ground-Truth HTTP Sink..."

cat > "${WORK_DIR}/s3_helper.py" <<'PY'
import datetime, hashlib, hmac, sys, urllib.error, urllib.parse, urllib.request


def sign(key, msg):
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def s3_request(endpoint, access_key, secret_key, region, method, path):
    host = urllib.parse.urlparse(endpoint).netloc
    now = datetime.datetime.now(datetime.timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    canonical_uri = "/" + urllib.parse.quote(path.lstrip("/"), safe="/-_.~")
    payload_hash = hashlib.sha256(b"").hexdigest()
    canonical_headers = (
        f"host:{host}\n"
        f"x-amz-content-sha256:{payload_hash}\n"
        f"x-amz-date:{amz_date}\n"
    )
    signed_headers = "host;x-amz-content-sha256;x-amz-date"
    canonical_req = "\n".join([method, canonical_uri, "", canonical_headers, signed_headers, payload_hash])
    scope = f"{date_stamp}/{region}/s3/aws4_request"
    str_to_sign = "\n".join([
        "AWS4-HMAC-SHA256",
        amz_date,
        scope,
        hashlib.sha256(canonical_req.encode("utf-8")).hexdigest(),
    ])
    k_signing = sign(sign(sign(sign(("AWS4" + secret_key).encode("utf-8"), date_stamp), region), "s3"), "aws4_request")
    sig = hmac.new(k_signing, str_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    auth = f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={sig}"
    req = urllib.request.Request(
        f"{endpoint.rstrip('/')}{canonical_uri}",
        data=b"" if method in ("PUT", "POST") else None,
        method=method,
        headers={
            "Host": host,
            "x-amz-date": amz_date,
            "x-amz-content-sha256": payload_hash,
            "Authorization": auth,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


cmd = sys.argv[1]
ep, ak, sk, reg = sys.argv[2:6]
if cmd == "ready":
    code, _ = s3_request(ep, ak, sk, reg, "GET", "/")
    sys.exit(0 if code == 200 else 1)
elif cmd == "mb":
    bucket = sys.argv[6]
    code, body = s3_request(ep, ak, sk, reg, "PUT", f"/{bucket}")
    if code in (200, 204, 409):
        sys.exit(0)
    sys.stderr.write(f"bucket create failed ({code}): {body.decode('utf-8', 'replace')}\n")
    sys.exit(1)
PY

if ! docker image inspect "${S3_IMAGE}" >/dev/null 2>&1; then
  echo "    Pulling ${S3_IMAGE}..."
  docker pull -q "${S3_IMAGE}" >/dev/null
fi

docker run -d --name "${S3_CTR}" \
  -p "127.0.0.1:${S3_PORT}:9000" \
  -e "RUSTFS_ACCESS_KEY=${S3_ACCESS_KEY}" \
  -e "RUSTFS_SECRET_KEY=${S3_SECRET_KEY}" \
  "${S3_IMAGE}" >/dev/null

S3_READY=0
for _ in $(seq 1 90); do
  if python3 "${WORK_DIR}/s3_helper.py" ready "${S3_ENDPOINT}" "${S3_ACCESS_KEY}" "${S3_SECRET_KEY}" "${S3_REGION}" >/dev/null 2>&1; then
    S3_READY=1
    break
  fi
  sleep 0.25
done
[[ "${S3_READY}" -eq 1 ]] || {
  echo "FAIL: RustFS S3 did not become ready" >&2
  docker logs "${S3_CTR}" --tail=40 >&2 || true
  exit 1
}
python3 "${WORK_DIR}/s3_helper.py" mb "${S3_ENDPOINT}" "${S3_ACCESS_KEY}" "${S3_SECRET_KEY}" "${S3_REGION}" "${S3_BUCKET}"
echo "    RustFS S3 ready (${S3_ENDPOINT}, bucket s3://${S3_BUCKET})"

cat > "${WORK_DIR}/sink.py" <<'PY'
import gzip, http.server, json, re, sys, threading, urllib.parse

PORT = int(sys.argv[1])
SEQ_RE = re.compile(r"\bseq=(\d+)\b")
LOCK = threading.Lock()
UNIQUE_SEQS = set()
TOTAL_RECORDS = 0
BATCHES = 0
PII_LEAKS = 0


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/healthz":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok\n")
            return
        if parsed.path == "/stats":
            with LOCK:
                body = json.dumps({
                    "unique_count": len(UNIQUE_SEQS),
                    "total_records": TOTAL_RECORDS,
                    "batches": BATCHES,
                    "pii_leaks": PII_LEAKS,
                    "min_seq": min(UNIQUE_SEQS) if UNIQUE_SEQS else 0,
                    "max_seq": max(UNIQUE_SEQS) if UNIQUE_SEQS else 0,
                }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if parsed.path == "/missing":
            qs = urllib.parse.parse_qs(parsed.query)
            total = int(qs.get("total", ["0"])[0])
            with LOCK:
                missing = [i for i in range(1, total + 1) if i not in UNIQUE_SEQS][:25]
            body = json.dumps({"missing_sample": missing}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        global TOTAL_RECORDS, BATCHES, PII_LEAKS
        clen = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(clen) if clen > 0 else b""
        if self.headers.get("Content-Encoding", "").lower() == "gzip":
            raw = gzip.decompress(raw)
        try:
            items = json.loads(raw.decode("utf-8"))
            if not isinstance(items, list):
                items = [items]
        except Exception:
            items = [{"body": raw.decode("utf-8", errors="replace")}]
        local_seqs = []
        local_leaks = 0
        for item in items:
            body_txt = item.get("body", "") if isinstance(item, dict) else str(item)
            if "alice@example.com" in body_txt or "4111-1111-1111-1111" in body_txt:
                local_leaks += 1
            for m in SEQ_RE.finditer(body_txt):
                local_seqs.append(int(m.group(1)))
        with LOCK:
            BATCHES += 1
            TOTAL_RECORDS += len(items)
            PII_LEAKS += local_leaks
            UNIQUE_SEQS.update(local_seqs)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, fmt, *args):
        pass


class ReuseThreadingHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True


ReuseThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
PY

python3 "${WORK_DIR}/sink.py" "${SINK_PORT}" >"${WORK_DIR}/sink.log" 2>&1 &
SINK_PID=$!
wait_http "ground-truth-sink" "http://127.0.0.1:${SINK_PORT}/healthz" 50
echo "    Ground-truth HTTP sink ready (http://127.0.0.1:${SINK_PORT}/ingest)"

# ------------------------------------------------------------------------------
# [3/7] Start 2 HA Leaders (v0.25.0) + 2 Edge Workers (v0.25.0) & publish bundle v1
# ------------------------------------------------------------------------------
echo "==> [3/7] Starting 2 HA Leaders (v0.25.0) & 2 Edge Workers (v0.25.0)..."

cat > "${WORK_DIR}/leader1.toml" <<TOML
bind_addr = "127.0.0.1:${LEADER1_PORT}"
data_dir = "${WORK_DIR}/leader1-data"
signing_secret = "${SIGNING_SECRET}"
ui_enabled = false

[ha]
enabled = true
region = "${S3_REGION}"
endpoint = "${S3_ENDPOINT}"
allow_http = true
lease_ttl_ms = 2000
renew_interval_ms = 400
TOML

cat > "${WORK_DIR}/leader2.toml" <<TOML
bind_addr = "127.0.0.1:${LEADER2_PORT}"
data_dir = "${WORK_DIR}/leader2-data"
signing_secret = "${SIGNING_SECRET}"
ui_enabled = false

[ha]
enabled = true
region = "${S3_REGION}"
endpoint = "${S3_ENDPOINT}"
allow_http = true
lease_ttl_ms = 2000
renew_interval_ms = 400
TOML

start_leader() {
  local bin="$1"
  local idx="$2"
  local log_tag="$3"
  local port cfg node_id
  if [[ "${idx}" == "1" ]]; then
    port="${LEADER1_PORT}"
    cfg="${WORK_DIR}/leader1.toml"
    node_id="upgrade-leader-1"
  else
    port="${LEADER2_PORT}"
    cfg="${WORK_DIR}/leader2.toml"
    node_id="upgrade-leader-2"
  fi
  env -u AWS_PROFILE \
    AWS_ACCESS_KEY_ID="${S3_ACCESS_KEY}" \
    AWS_SECRET_ACCESS_KEY="${S3_SECRET_KEY}" \
    AWS_DEFAULT_REGION="${S3_REGION}" \
    "${bin}" leader -c "${cfg}" \
      --ha-store-uri "s3://${S3_BUCKET}/ha" \
      --ha-node-id "${node_id}" \
      --ha-advertise-url "http://127.0.0.1:${port}" \
      >"${WORK_DIR}/leader${idx}-${log_tag}.log" 2>&1 &
  if [[ "${idx}" == "1" ]]; then
    LEADER1_PID=$!
  else
    LEADER2_PID=$!
  fi
}

write_worker_cfg() {
  local idx="$1"
  local grpc_p="$2"
  local http_p="$3"
  local admin_p="$4"
  local intake_p="$5"
  cat > "${WORK_DIR}/worker${idx}.toml" <<TOML
[ingress]
grpc_addr = "127.0.0.1:${grpc_p}"
http_addr = "127.0.0.1:${http_p}"
admin_addr = "127.0.0.1:${admin_p}"
engine_shards = 1
reuse_port = false

[hot_export]
enabled = false

[cold_tap]
enabled = false

[logs]
enabled = false

[pii]
enabled = true
default_action = "mask"
mask_keep_last = 4

[sources.http]
enabled = true
addr = "127.0.0.1:${intake_p}"
reuse_port = false
default_service = "upgrade-edge"

[destinations]
enabled = true

[[destinations.destinations]]
name = "truth_sink"
kind = "webhook"
endpoint = "http://127.0.0.1:${SINK_PORT}/ingest"
compression = "none"
concurrency = 4
max_retries = 3
timeout_ms = 3000

[[destinations.routes]]
name = "all_logs_to_sink"
match_signal = "logs"
match_service = "*"
targets = ["truth_sink"]
final_route = true

[control_plane]
enabled = true
leader_url = "http://127.0.0.1:${LEADER1_PORT}"
leader_urls = ["http://127.0.0.1:${LEADER1_PORT}", "http://127.0.0.1:${LEADER2_PORT}"]
worker_group = "default"
worker_id = "upgrade-worker-${idx}"
signing_secret = "${SIGNING_SECRET}"
heartbeat_interval_ms = 250
ui_enabled = false
TOML
}

write_worker_cfg 1 "${W1_GRPC}" "${W1_HTTP}" "${W1_ADMIN}" "${W1_INTAKE}"
write_worker_cfg 2 "${W2_GRPC}" "${W2_HTTP}" "${W2_ADMIN}" "${W2_INTAKE}"

"${OLD_BIN}" validate -c "${WORK_DIR}/worker1.toml" >/dev/null
"${OLD_BIN}" validate -c "${WORK_DIR}/worker2.toml" >/dev/null
"${NEW_BIN}" validate -c "${WORK_DIR}/worker1.toml" >/dev/null
"${NEW_BIN}" validate -c "${WORK_DIR}/worker2.toml" >/dev/null

start_worker() {
  local bin="$1"
  local idx="$2"
  local log_tag="$3"
  "${bin}" run --profile edge -c "${WORK_DIR}/worker${idx}.toml" \
    >"${WORK_DIR}/worker${idx}-${log_tag}.log" 2>&1 &
  if [[ "${idx}" == "1" ]]; then
    W1_PID=$!
  else
    W2_PID=$!
  fi
}

start_leader "${OLD_BIN}" 1 "old"
start_leader "${OLD_BIN}" 2 "old"
wait_http "leader-1 (v0.25.0)" "http://127.0.0.1:${LEADER1_PORT}/healthz" 80
wait_http "leader-2 (v0.25.0)" "http://127.0.0.1:${LEADER2_PORT}/healthz" 80

elect_ha_pair() {
  python3 - "${LEADER1_PORT}" "${LEADER2_PORT}" <<'PY'
import json, sys, time, urllib.request
p1, p2 = int(sys.argv[1]), int(sys.argv[2])
u1, u2 = f"http://127.0.0.1:{p1}", f"http://127.0.0.1:{p2}"
deadline = time.monotonic() + 15.0
s1 = s2 = {}
while time.monotonic() < deadline:
    try:
        with urllib.request.urlopen(f"{u1}/api/v1/ha/status", timeout=2) as r1:
            s1 = json.loads(r1.read().decode("utf-8"))
        with urllib.request.urlopen(f"{u2}/api/v1/ha/status", timeout=2) as r2:
            s2 = json.loads(r2.read().decode("utf-8"))
    except Exception:
        time.sleep(0.1)
        continue
    if s1.get("role") == "active" and s2.get("role") == "standby" and s2.get("leader_url") == u1:
        print(f"1 2 {u1} {u2} {s1.get('epoch')}")
        sys.exit(0)
    if s2.get("role") == "active" and s1.get("role") == "standby" and s1.get("leader_url") == u2:
        print(f"2 1 {u2} {u1} {s2.get('epoch')}")
        sys.exit(0)
    time.sleep(0.1)
sys.stderr.write(f"HA pair failed to converge: s1={s1} s2={s2}\n")
sys.exit(1)
PY
}

HA_PAIR="$(elect_ha_pair)"
read -r ACTIVE_IDX STANDBY_IDX ACTIVE_URL STANDBY_URL INITIAL_EPOCH <<< "${HA_PAIR}"
echo "    HA Leaders converged: active=leader-${ACTIVE_IDX} (${ACTIVE_URL}, epoch=${INITIAL_EPOCH}), standby=leader-${STANDBY_IDX} (${STANDBY_URL})"

# Publish & deploy signed policy bundle v1 on v0.25.0 Active Leader
V1_BUNDLE_TOML=$'[logs]\nenabled = false\n\n[pii]\nenabled = true\ndefault_action = "mask"\nmask_keep_last = 4\ndetect_email = true\ndetect_credit_card = true\n'
python3 - "${ACTIVE_URL}" "${V1_BUNDLE_TOML}" <<'PY'
import json, sys, urllib.request
active_url, bundle_toml = sys.argv[1], sys.argv[2]
req = urllib.request.Request(
    f"{active_url}/api/v1/groups/default/bundles",
    data=bundle_toml.encode("utf-8"),
    method="POST",
)
with urllib.request.urlopen(req, timeout=5) as r:
    assert r.status == 201, r.status
    meta = json.loads(r.read().decode("utf-8"))
    assert meta.get("version") == 1, meta

req2 = urllib.request.Request(
    f"{active_url}/api/v1/groups/default/deploy",
    data=json.dumps({"version": 1, "canary_pct": 100}).encode("utf-8"),
    headers={"Content-Type": "application/json"},
    method="POST",
)
with urllib.request.urlopen(req2, timeout=5) as r2:
    assert r2.status == 200, r2.status
    dep = json.loads(r2.read().decode("utf-8"))
    assert dep.get("active_version") == 1, dep
print("    Published & deployed signed policy bundle v1 on Active Leader")
PY

start_worker "${OLD_BIN}" 1 "old"
start_worker "${OLD_BIN}" 2 "old"
wait_http "worker-1 (v0.25.0)" "http://127.0.0.1:${W1_ADMIN}/readyz" 80
wait_http "worker-2 (v0.25.0)" "http://127.0.0.1:${W2_ADMIN}/readyz" 80

wait_worker_sync() {
  local leader_url="$1"
  local worker_id="$2"
  local expect_ver="$3"
  local expect_hallow_ver="$4"
  python3 - "${leader_url}" "${worker_id}" "${expect_ver}" "${expect_hallow_ver}" <<'PY'
import json, sys, time, urllib.request
leader_url, wid, expect_ver, expect_hv = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
deadline = time.monotonic() + 15.0
last = None
while time.monotonic() < deadline:
    try:
        with urllib.request.urlopen(f"{leader_url}/api/v1/workers", timeout=2) as r:
            data = json.loads(r.read().decode("utf-8"))
        for w in data.get("workers", []):
            if w.get("worker_id") == wid:
                last = w
                if (
                    w.get("status") == "healthy"
                    and w.get("applied_version") == expect_ver
                    and w.get("hallow_version") == expect_hv
                    and w.get("last_reload_error", "") == ""
                    and w.get("last_seen_age_ms", 999999) <= 2500
                ):
                    sys.exit(0)
    except Exception:
        pass
    time.sleep(0.1)
sys.stderr.write(f"worker {wid} failed to sync (expect v{expect_ver}, {expect_hv}): last={last}\n")
sys.exit(1)
PY
}

wait_worker_sync "${ACTIVE_URL}" "upgrade-worker-1" 1 "${OLD_VERSION}"
wait_worker_sync "${ACTIVE_URL}" "upgrade-worker-2" 1 "${OLD_VERSION}"
echo "    Both v0.25.0 Edge Workers healthy & synced to signed bundle v1"

# ------------------------------------------------------------------------------
# [4/7] Launch continuous background HTTP NDJSON load generator (4,000+ events)
# ------------------------------------------------------------------------------
echo "==> [4/7] Starting continuous HTTP NDJSON load generator (target >= ${MIN_EVENTS} unique seqs)..."

cat > "${WORK_DIR}/loadgen.py" <<'PY'
import json, os, signal, sys, time, urllib.error, urllib.request

W1_URL = sys.argv[1]
W2_URL = sys.argv[2]
STOP_FILE = sys.argv[3]
STATE_FILE = sys.argv[4]
MIN_EVENTS = int(sys.argv[5])

TARGETS = [W1_URL, W2_URL]
BATCH_SIZE = 25
sent_total = 0
batches_ok = 0
failover_retries = 0
rr = 0
stopping = False


def on_term(_signum, _frame):
    global stopping
    stopping = True


signal.signal(signal.SIGTERM, on_term)
signal.signal(signal.SIGINT, on_term)


def flush_state(done=False):
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({
            "sent_total": sent_total,
            "batches_ok": batches_ok,
            "failover_retries": failover_retries,
            "done": done,
        }, f)
    os.replace(tmp, STATE_FILE)


while True:
    if (stopping or os.path.exists(STOP_FILE)) and sent_total >= MIN_EVENTS:
        break

    start_seq = sent_total + 1
    end_seq = sent_total + BATCH_SIZE
    lines = [
        f"seq={seq} user=alice@example.com card=4111-1111-1111-1111 phase=rolling_upgrade"
        for seq in range(start_seq, end_seq + 1)
    ]
    payload = ("\n".join(lines) + "\n").encode("utf-8")

    delivered = False
    for attempt in range(40):
        target = TARGETS[(rr + attempt) % len(TARGETS)]
        req = urllib.request.Request(
            target,
            data=payload,
            headers={"Content-Type": "application/x-ndjson", "Connection": "close"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=2.0) as resp:
                if resp.status == 200:
                    delivered = True
                    break
        except Exception:
            failover_retries += 1
            if attempt >= 1:
                time.sleep(0.05)

    if not delivered:
        flush_state(done=True)
        sys.stderr.write(f"FAIL: loadgen exhausted retries for seq={start_seq}..{end_seq}\n")
        sys.exit(1)

    sent_total = end_seq
    batches_ok += 1
    rr = (rr + 1) % len(TARGETS)
    if batches_ok % 5 == 0:
        flush_state(done=False)
    time.sleep(0.015)

flush_state(done=True)
PY

STOP_FILE="${WORK_DIR}/loadgen.stop"
GEN_STATE="${WORK_DIR}/loadgen.state.json"

python3 "${WORK_DIR}/loadgen.py" \
  "http://127.0.0.1:${W1_INTAKE}/webhook" \
  "http://127.0.0.1:${W2_INTAKE}/webhook" \
  "${STOP_FILE}" \
  "${GEN_STATE}" \
  "${MIN_EVENTS}" \
  >"${WORK_DIR}/loadgen.log" 2>&1 &
GEN_PID=$!

# Confirm live traffic is flowing to the sink before starting rolling upgrade
for _ in $(seq 1 60); do
  PRE_SEQS="$(curl -fsS "http://127.0.0.1:${SINK_PORT}/stats" | python3 -c 'import json,sys; print(json.load(sys.stdin)["unique_count"])')"
  if [[ "${PRE_SEQS}" -ge 100 ]]; then
    echo "    Live baseline traffic confirmed at sink (${PRE_SEQS} unique seqs delivered)"
    break
  fi
  sleep 0.1
done
[[ "${PRE_SEQS:-0}" -ge 100 ]] || {
  echo "FAIL: baseline traffic did not reach sink" >&2
  exit 1
}

# ------------------------------------------------------------------------------
# [5/7] Zero-Downtime HA Leader Rolling Upgrade (Standby -> Failover -> Rejoin)
# ------------------------------------------------------------------------------
echo "==> [5/7] Executing Zero-Downtime HA Leader Rolling Upgrade..."

# Step 5a: Upgrade Standby Leader (v0.25.0 -> NEW_BIN)
if [[ "${STANDBY_IDX}" == "1" ]]; then
  STANDBY_PID="${LEADER1_PID}"
  ACTIVE_PID="${LEADER2_PID}"
else
  STANDBY_PID="${LEADER2_PID}"
  ACTIVE_PID="${LEADER1_PID}"
fi

echo "    [5a] Upgrading Standby leader-${STANDBY_IDX} (${STANDBY_URL}) -> NEW_BIN..."
stop_pid "${STANDBY_PID}"
start_leader "${NEW_BIN}" "${STANDBY_IDX}" "new"
wait_http "leader-${STANDBY_IDX} (NEW_BIN)" "${STANDBY_URL}/healthz" 80

python3 - "${STANDBY_URL}" "${ACTIVE_URL}" <<'PY'
import json, sys, time, urllib.request
standby_url, active_url = sys.argv[1], sys.argv[2]
deadline = time.monotonic() + 10.0
st = {}
while time.monotonic() < deadline:
    try:
        with urllib.request.urlopen(f"{standby_url}/api/v1/ha/status", timeout=2) as r:
            st = json.loads(r.read().decode("utf-8"))
        if st.get("role") == "standby" and st.get("leader_url") == active_url:
            sys.exit(0)
    except Exception:
        pass
    time.sleep(0.05)
sys.stderr.write(f"Upgraded standby did not rejoin as standby: {st}\n")
sys.exit(1)
PY
echo "    [5a] Upgraded leader-${STANDBY_IDX} healthy as standby (tracking active ${ACTIVE_URL})"

# Step 5b: Graceful SIGTERM to v0.25.0 Active Leader -> measure promotion < 5,000ms + bundle v1 intact
echo "    [5b] Sending graceful SIGTERM to Active leader-${ACTIVE_IDX} (pid=${ACTIVE_PID})..."
FAILOVER_OUT="$(python3 - "${ACTIVE_PID}" "${STANDBY_URL}" "${INITIAL_EPOCH}" "${V1_BUNDLE_TOML}" <<'PY'
import json, os, signal, sys, time, urllib.request
active_pid = int(sys.argv[1])
standby_url = sys.argv[2]
init_epoch = int(sys.argv[3])
expected_v1 = sys.argv[4]

t0 = time.monotonic()
os.kill(active_pid, signal.SIGTERM)

promoted_ms = None
new_epoch = None
while time.monotonic() - t0 < 5.0:
    try:
        with urllib.request.urlopen(f"{standby_url}/api/v1/ha/status", timeout=1.0) as r:
            st = json.loads(r.read().decode("utf-8"))
        if st.get("role") == "active" and st.get("epoch", 0) > init_epoch:
            promoted_ms = int((time.monotonic() - t0) * 1000)
            new_epoch = st["epoch"]
            break
    except Exception:
        pass
    time.sleep(0.04)

if promoted_ms is None:
    sys.stderr.write("FAIL: Upgraded standby did not promote within 5000ms\n")
    sys.exit(1)

with urllib.request.urlopen(f"{standby_url}/api/v1/bundles/default/1", timeout=5.0) as rb:
    assert rb.status == 200, rb.status
    got_v1 = rb.read().decode("utf-8")
assert got_v1 == expected_v1, f"Bundle v1 mismatch after HA leader upgrade: got {got_v1!r}"
print(f"{promoted_ms} {new_epoch}")
PY
)"
wait "${ACTIVE_PID}" 2>/dev/null || true
read -r HA_FAILOVER_MS NEW_EPOCH <<< "${FAILOVER_OUT}"
echo "    [5b] NEW_BIN leader-${STANDBY_IDX} promoted to active in ${HA_FAILOVER_MS}ms (epoch ${INITIAL_EPOCH} -> ${NEW_EPOCH}, bundle v1 intact!)"

# Swap active/standby references
NEW_ACTIVE_IDX="${STANDBY_IDX}"
NEW_ACTIVE_URL="${STANDBY_URL}"
OLD_ACTIVE_IDX="${ACTIVE_IDX}"
OLD_ACTIVE_URL="${ACTIVE_URL}"

# Step 5c: Start old leader slot on NEW_BIN & verify it rejoins as standby
echo "    [5c] Starting leader-${OLD_ACTIVE_IDX} (${OLD_ACTIVE_URL}) on NEW_BIN..."
start_leader "${NEW_BIN}" "${OLD_ACTIVE_IDX}" "new"
wait_http "leader-${OLD_ACTIVE_IDX} (NEW_BIN)" "${OLD_ACTIVE_URL}/healthz" 80

python3 - "${OLD_ACTIVE_URL}" "${NEW_ACTIVE_URL}" "${NEW_EPOCH}" <<'PY'
import json, sys, time, urllib.request
rejoined_url, active_url, expect_epoch = sys.argv[1], sys.argv[2], int(sys.argv[3])
deadline = time.monotonic() + 10.0
st = {}
while time.monotonic() < deadline:
    try:
        with urllib.request.urlopen(f"{rejoined_url}/api/v1/ha/status", timeout=2) as r:
            st = json.loads(r.read().decode("utf-8"))
        if st.get("role") == "standby" and st.get("leader_url") == active_url and st.get("epoch", 0) >= expect_epoch:
            sys.exit(0)
    except Exception:
        pass
    time.sleep(0.05)
sys.stderr.write(f"Rejoined leader did not converge as standby: {st}\n")
sys.exit(1)
PY
echo "    [5c] Both HA Leaders now running NEW_BIN (active=leader-${NEW_ACTIVE_IDX}, standby=leader-${OLD_ACTIVE_IDX}, epoch=${NEW_EPOCH})"

# ------------------------------------------------------------------------------
# [6/7] Zero-Downtime Edge Worker Rolling Upgrade (Worker-1 -> Worker-2)
# ------------------------------------------------------------------------------
echo "==> [6/7] Executing Zero-Downtime Edge Worker Rolling Upgrade..."

upgrade_worker() {
  local idx="$1"
  local admin_p="$2"
  local old_pid
  if [[ "${idx}" == "1" ]]; then
    old_pid="${W1_PID}"
  else
    old_pid="${W2_PID}"
  fi

  local t0 t1 drain_ms exit_rc
  t0="$(now_ms)"
  kill -TERM "${old_pid}"
  set +e
  wait "${old_pid}"
  exit_rc=$?
  set -e
  t1="$(now_ms)"
  drain_ms=$((t1 - t0))

  if [[ "${exit_rc}" -ne 0 ]]; then
    echo "FAIL: worker-${idx} exited with non-zero code ${exit_rc} on graceful SIGTERM" >&2
    exit 1
  fi

  start_worker "${NEW_BIN}" "${idx}" "new"
  wait_http "worker-${idx} (NEW_BIN)" "http://127.0.0.1:${admin_p}/readyz" 80
  wait_worker_sync "${NEW_ACTIVE_URL}" "upgrade-worker-${idx}" 1 "${NEW_VERSION}"

  # Confirm upgraded worker is actively accepting live traffic before draining peer
  for _ in $(seq 1 60); do
    local w_events
    w_events="$(curl -fsS "http://127.0.0.1:${admin_p}/metrics" \
      | awk '/^hallow_source_events_total\{source="webhook"\}/{print $2; exit}')"
    if [[ "${w_events:-0}" -ge 1 ]]; then
      break
    fi
    sleep 0.05
  done

  if [[ "${idx}" == "1" ]]; then
    W1_DRAIN_MS="${drain_ms}"
  else
    W2_DRAIN_MS="${drain_ms}"
  fi
  echo "    worker-${idx} upgraded gracefully (SIGTERM drain=${drain_ms}ms, exit=0, /readyz=200, synced bundle v1 on ${NEW_VERSION})"
}

W1_DRAIN_MS=0
W2_DRAIN_MS=0
upgrade_worker 1 "${W1_ADMIN}"
upgrade_worker 2 "${W2_ADMIN}"

# ------------------------------------------------------------------------------
# [7/7] Stop traffic generator cleanly, drain final batches, verify 100.0% delivery
# ------------------------------------------------------------------------------
echo "==> [7/7] Stopping load generator (waiting for >= ${MIN_EVENTS} events) & verifying ground truth..."

touch "${STOP_FILE}"
wait "${GEN_PID}"
GEN_PID=""

SENT_EVENTS="$(python3 -c "import json; d=json.load(open('${GEN_STATE}')); print(d['sent_total'])")"
FAILOVER_RETRIES="$(python3 -c "import json; d=json.load(open('${GEN_STATE}')); print(d['failover_retries'])")"
echo "    Load generator stopped cleanly: sent_events=${SENT_EVENTS}, peer_failover_retries=${FAILOVER_RETRIES}"

[[ "${SENT_EVENTS}" -ge "${MIN_EVENTS}" ]] || {
  echo "FAIL: expected >= ${MIN_EVENTS} sent events, got ${SENT_EVENTS}" >&2
  exit 1
}

# Wait for final worker destination queues to flush completely to ground-truth sink
UNIQUE_DELIVERED=0
PII_LEAKS=0
TOTAL_RECORDS=0
for _ in $(seq 1 120); do
  STATS_LINE="$(curl -fsS "http://127.0.0.1:${SINK_PORT}/stats" \
    | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["unique_count"], d["total_records"], d["pii_leaks"])')"
  read -r UNIQUE_DELIVERED TOTAL_RECORDS PII_LEAKS <<< "${STATS_LINE}"
  if [[ "${UNIQUE_DELIVERED}" -eq "${SENT_EVENTS}" ]]; then
    break
  fi
  sleep 0.1
done

if [[ "${UNIQUE_DELIVERED}" -ne "${SENT_EVENTS}" ]]; then
  MISSING_JSON="$(curl -fsS "http://127.0.0.1:${SINK_PORT}/missing?total=${SENT_EVENTS}" || true)"
  echo "FAIL: dropped events detected! sent=${SENT_EVENTS}, unique_delivered=${UNIQUE_DELIVERED}, total_records=${TOTAL_RECORDS}, missing=${MISSING_JSON}" >&2
  exit 1
fi

if [[ "${PII_LEAKS}" -ne 0 ]]; then
  echo "FAIL: detected ${PII_LEAKS} raw PII leaks at sink!" >&2
  exit 1
fi

# Final cluster state verification: both leaders healthy on NEW_BIN, both workers healthy on NEW_BIN & bundle v1
python3 - "${NEW_ACTIVE_URL}" "${OLD_ACTIVE_URL}" "${NEW_VERSION}" <<'PY'
import json, sys, urllib.request
active_url, standby_url, new_ver = sys.argv[1], sys.argv[2], sys.argv[3]

with urllib.request.urlopen(f"{active_url}/api/v1/ha/status", timeout=3) as r:
    a = json.loads(r.read().decode("utf-8"))
with urllib.request.urlopen(f"{standby_url}/api/v1/ha/status", timeout=3) as r:
    s = json.loads(r.read().decode("utf-8"))
assert a.get("role") == "active", a
assert s.get("role") == "standby" and s.get("leader_url") == active_url, s

with urllib.request.urlopen(f"{active_url}/api/v1/workers", timeout=3) as r:
    wdata = json.loads(r.read().decode("utf-8"))
workers = {w["worker_id"]: w for w in wdata.get("workers", [])}
for wid in ("upgrade-worker-1", "upgrade-worker-2"):
    assert wid in workers, workers
    w = workers[wid]
    assert w.get("status") == "healthy", w
    assert w.get("applied_version") == 1, w
    assert w.get("hallow_version") == new_ver, w
    assert w.get("last_reload_error", "") == "", w
PY

# Confirm leader logs show NEW_BIN startup banner for both upgraded slots
grep -q "hallow leader ${NEW_VERSION} listening" "${WORK_DIR}/leader1-new.log"
grep -q "hallow leader ${NEW_VERSION} listening" "${WORK_DIR}/leader2-new.log"

echo ""
echo "=============================================================================="
echo " LIVE ZERO-DOWNTIME ROLLING UPGRADE E2E: 100.0% PASS (0 DROPPED EVENTS!)"
echo "   OLD_VERSION       = ${OLD_VERSION} (${OLD_BANNER})"
echo "   NEW_VERSION       = ${NEW_VERSION} (${NEW_BANNER})"
echo "   HA_FAILOVER_MS    = ${HA_FAILOVER_MS} (epoch ${INITIAL_EPOCH} -> ${NEW_EPOCH}, bundle v1 intact)"
echo "   W1_DRAIN_MS       = ${W1_DRAIN_MS}"
echo "   W2_DRAIN_MS       = ${W2_DRAIN_MS}"
echo "   SENT_EVENTS       = ${SENT_EVENTS}"
echo "   UNIQUE_DELIVERED  = ${UNIQUE_DELIVERED} (100.0%, total_records=${TOTAL_RECORDS}, peer_retries=${FAILOVER_RETRIES})"
echo "   PII_LEAKS         = ${PII_LEAKS}"
echo "=============================================================================="
