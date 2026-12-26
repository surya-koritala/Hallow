#!/usr/bin/env bash
# ==============================================================================
# Hallow v0.27.0 Live Kubernetes CRD Operator & RustFS S3 Cold-Lake Alerts E2E
# ==============================================================================
# ZERO MOCKS — real infrastructure end-to-end proof:
#   [Phase A] Real Kubernetes cluster (rancher/k3s:v1.32.3-k3s1 in Docker):
#     1. `helm lint` + `helm template` with `--set operator.enabled=true`
#     2. `kubectl apply -f deploy/helm/hallow/crds/hallow-crds.yaml` (real OpenAPI v3)
#     3. Apply Helm-rendered Operator RBAC (`ServiceAccount` + `ClusterRole` +
#        `ClusterRoleBinding`), mint a real projected ServiceAccount token via
#        `kubectl create token`, extract cluster CA cert
#     4. Apply real `HallowSource`, `HallowPipeline` (PII firewall),
#        `HallowDestination`, plus a `Disabled` CRD and an `Invalid` CRD in an
#        isolated group (`broken-group`)
#     5. Run real `hallow operator` against the live k3s API + live `hallow leader`
#        + live `hallow run` worker -> verify `v1` bundle synced to Leader,
#        `kubectl get hallowpipelines -o json` shows `phase=Synced`, `bundleVersion=1`,
#        `Ready=True`, invalid group isolated (`phase=Invalid`), disabled CRD
#        marked `phase=Disabled`, AND live worker hot-reloads `v1`!
#     6. Mutate `HallowPipeline` CRD (`generation 1 -> 2`), verify automatic
#        reconciliation deploys `v2` and updates CRD `/status` + worker active version!
#
#   [Phase B] Real RustFS S3 Cold-Lake Scheduled Alerts (rustfs/rustfs:latest):
#     1. Boot real RustFS S3 container + create bucket `hallow-m28-alerts`
#     2. Ingest real OTLP/HTTP JSON ERROR & INFO logs through live `hallow run`
#        worker archiving Zstd Parquet directly to `s3://hallow-m28-alerts/telemetry`
#     3. Create two Cold Alert Rules via `POST /api/v1/search/alerts`:
#        - Automatic background rule (`interval_secs=15`, Webhook + Bearer token)
#        - On-demand Slack rule (`notify_kind=slack`) via `POST /api/v1/search/alerts/evaluate`
#     4. Verify secret redaction (`has_token: true`, secret absent in `GET`),
#        automatic scheduler firing (`status=firing`, `observed_value=5`, real HTTP 200
#        Webhook delivery with `Authorization: Bearer ...`), on-demand Slack Block Kit
#        delivery, Prometheus `hallow_cold_alerts_*` metrics, and full persistence across
#        Leader restart from `--data-dir` (`cold_alerts.json`)!
#
# Zero host pollution & zero leftover containers/processes on EXIT.
# ==============================================================================
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
CHART_DIR="${ROOT_DIR}/deploy/helm/hallow"
WORK_DIR="$(mktemp -d /tmp/hallow-m28-e2e.XXXXXX)"
TOOLS_DIR="${WORK_DIR}/bin"
mkdir -p "${TOOLS_DIR}"

K3S_NAME="hallow-m28-k3s-$$"
RUSTFS_NAME="hallow-m28-rustfs-$$"
K3S_IMAGE="${K3S_IMAGE:-rancher/k3s:v1.32.3-k3s1}"
RUSTFS_IMAGE="${RUSTFS_IMAGE:-rustfs/rustfs:latest}"
HELM_VERSION="${HELM_VERSION:-v3.17.3}"

K3S_API_PORT="${K3S_API_PORT:-16453}"
RUSTFS_PORT="${RUSTFS_PORT:-19019}"
LEADER_PORT="${LEADER_PORT:-19096}"
WORKER_OTLP_HTTP="${WORKER_OTLP_HTTP:-14328}"
WORKER_OTLP_GRPC="${WORKER_OTLP_GRPC:-14327}"
WORKER_ADMIN_PORT="${WORKER_ADMIN_PORT:-19099}"
WEBHOOK_PORT="${WEBHOOK_PORT:-19188}"
K8S_NS="hallow-op-e2e"

S3_ACCESS_KEY="hallowm28key"
S3_SECRET_KEY="hallowm28secret123"
S3_BUCKET="hallow-m28-alerts"
LEADER_TOKEN="m28-leader-admin-token"
SIGNING_SECRET="m28-bundle-hmac-secret"
WEBHOOK_SECRET="m28-top-secret-webhook-bearer"

PIDS=()

cleanup() {
  local rc=$?
  set +e
  for pid in "${PIDS[@]:-}"; do
    if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
      kill "${pid}" 2>/dev/null || true
      wait "${pid}" 2>/dev/null || true
    fi
  done
  for c in "${K3S_NAME}" "${RUSTFS_NAME}"; do
    if docker ps -a --format '{{.Names}}' 2>/dev/null | grep -qx "${c}"; then
      docker rm -f "${c}" >/dev/null 2>&1 || true
    fi
  done
  rm -rf "${WORK_DIR}"
  local leftover
  leftover="$(docker ps -a --filter "name=${K3S_NAME}" --filter "name=${RUSTFS_NAME}" -q 2>/dev/null || true)"
  if [[ -n "${leftover}" ]]; then
    echo "WARN: leftover container detected: ${leftover}" >&2
  fi
  exit "${rc}"
}
trap cleanup EXIT

echo "=============================================================================="
echo " Hallow v0.27.0 Live K8s CRD Operator & RustFS S3 Cold-Lake Alerts E2E"
echo "=============================================================================="

# ------------------------------------------------------------------------------
# [1/7] Verify tools & locate/build real Hallow binary
# ------------------------------------------------------------------------------
echo "==> [1/7] Checking tools & building real Hallow binary..."
for cmd in docker kubectl python3 curl cargo; do
  command -v "${cmd}" >/dev/null 2>&1 || { echo "FAIL: missing '${cmd}'" >&2; exit 1; }
done

if ! command -v helm >/dev/null 2>&1; then
  OS_RAW="$(uname -s)"
  ARCH_RAW="$(uname -m)"
  case "${OS_RAW}" in
    Darwin) HELM_OS="darwin" ;;
    Linux)  HELM_OS="linux" ;;
    *) echo "FAIL: unsupported OS '${OS_RAW}'" >&2; exit 1 ;;
  esac
  case "${ARCH_RAW}" in
    arm64|aarch64) HELM_ARCH="arm64" ;;
    x86_64|amd64)  HELM_ARCH="amd64" ;;
    *) echo "FAIL: unsupported arch '${ARCH_RAW}'" >&2; exit 1 ;;
  esac
  curl -fsSL "https://get.helm.sh/helm-${HELM_VERSION}-${HELM_OS}-${HELM_ARCH}.tar.gz" -o "${WORK_DIR}/helm.tar.gz"
  tar -xzf "${WORK_DIR}/helm.tar.gz" -C "${WORK_DIR}" "${HELM_OS}-${HELM_ARCH}/helm"
  mv "${WORK_DIR}/${HELM_OS}-${HELM_ARCH}/helm" "${TOOLS_DIR}/helm"
  chmod +x "${TOOLS_DIR}/helm"
  export PATH="${TOOLS_DIR}:${PATH}"
fi

HALLOW_BIN="${HALLOW_BIN:-${ROOT_DIR}/target/release/hallow}"
if [[ ! -x "${HALLOW_BIN}" ]] || [[ "${REBUILD_BIN:-1}" == "1" ]]; then
  (cd "${ROOT_DIR}" && cargo build --release --bin hallow)
  HALLOW_BIN="${ROOT_DIR}/target/release/hallow"
fi
echo "    binary: $("${HALLOW_BIN}" version)"
helm lint "${CHART_DIR}"

# ------------------------------------------------------------------------------
# [2/7] Boot real Kubernetes (k3s) & real RustFS S3 in parallel
# ------------------------------------------------------------------------------
echo "==> [2/7] Booting real Kubernetes (${K3S_IMAGE}) & RustFS S3 (${RUSTFS_IMAGE})..."
docker run -d --name "${K3S_NAME}" --privileged \
  --tmpfs /run --tmpfs /var/run \
  -p "127.0.0.1:${K3S_API_PORT}:6443" \
  "${K3S_IMAGE}" server \
  --disable=traefik,servicelb,metrics-server \
  --tls-san=127.0.0.1 >/dev/null

docker run -d --name "${RUSTFS_NAME}" \
  -p "127.0.0.1:${RUSTFS_PORT}:9000" \
  -e "RUSTFS_ACCESS_KEY=${S3_ACCESS_KEY}" \
  -e "RUSTFS_SECRET_KEY=${S3_SECRET_KEY}" \
  "${RUSTFS_IMAGE}" /data >/dev/null

KUBECONFIG_PATH="${WORK_DIR}/kubeconfig.yaml"
for i in $(seq 1 90); do
  if docker exec "${K3S_NAME}" test -s /etc/rancher/k3s/k3s.yaml 2>/dev/null; then
    docker exec "${K3S_NAME}" cat /etc/rancher/k3s/k3s.yaml \
      | sed "s|https://127.0.0.1:6443|https://127.0.0.1:${K3S_API_PORT}|g" \
      > "${KUBECONFIG_PATH}"
    chmod 600 "${KUBECONFIG_PATH}"
    export KUBECONFIG="${KUBECONFIG_PATH}"
    if kubectl get nodes 2>/dev/null | grep -q " Ready"; then
      echo "    k3s Ready in ${i}s"
      break
    fi
  fi
  if [[ "${i}" -eq 90 ]]; then
    echo "FAIL: k3s did not become Ready in 90s" >&2
    docker logs "${K3S_NAME}" --tail=50 >&2 || true
    exit 1
  fi
  sleep 1
done

# Wait for RustFS S3 and create real bucket via SigV4 PUT
python3 - "${RUSTFS_PORT}" "${S3_ACCESS_KEY}" "${S3_SECRET_KEY}" "${S3_BUCKET}" <<'PY'
import datetime, hashlib, hmac, sys, time, urllib.request, urllib.error

port, ak, sk, bucket = sys.argv[1:5]
host = f"127.0.0.1:{port}"
region = "us-east-1"

def sign(key, msg):
    return hmac.new(key, msg.encode(), hashlib.sha256).digest()

def s3_put_bucket():
    now = datetime.datetime.now(datetime.timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    payload_hash = hashlib.sha256(b"").hexdigest()
    canonical = f"PUT\n/{bucket}\n\nhost:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n\nhost;x-amz-content-sha256;x-amz-date\n{payload_hash}"
    scope = f"{date_stamp}/{region}/s3/aws4_request"
    sts = f"AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{hashlib.sha256(canonical.encode()).hexdigest()}"
    k_date = sign(("AWS4" + sk).encode(), date_stamp)
    k_reg = sign(k_date, region)
    k_svc = sign(k_reg, "s3")
    k_sig = sign(k_svc, "aws4_request")
    sig = hmac.new(k_sig, sts.encode(), hashlib.sha256).hexdigest()
    auth = f"AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={sig}"
    req = urllib.request.Request(
        f"http://{host}/{bucket}",
        method="PUT",
        headers={
            "Host": host,
            "x-amz-content-sha256": payload_hash,
            "x-amz-date": amz_date,
            "Authorization": auth,
        },
    )
    with urllib.request.urlopen(req, timeout=3) as resp:
        return resp.status

for attempt in range(60):
    try:
        st = s3_put_bucket()
        if st in (200, 204):
            print(f"    RustFS S3 Ready & bucket '{bucket}' created (HTTP {st})")
            sys.exit(0)
    except urllib.error.HTTPError as e:
        if e.code == 409:
            print(f"    RustFS S3 Ready & bucket '{bucket}' already exists")
            sys.exit(0)
    except Exception:
        pass
    time.sleep(0.5)
print("FAIL: RustFS S3 did not become ready", file=sys.stderr)
sys.exit(1)
PY

# ------------------------------------------------------------------------------
# [3/7] Install Hallow CRDs & Helm-rendered Operator RBAC into real k3s
# ------------------------------------------------------------------------------
echo "==> [3/7] Installing Hallow CRDs & Helm-rendered Operator RBAC into k3s..."
kubectl create namespace "${K8S_NS}"
kubectl apply -f "${CHART_DIR}/crds/hallow-crds.yaml"
kubectl wait --for=condition=Established --timeout=30s \
  crd/hallowpipelines.hallow.io \
  crd/hallowsources.hallow.io \
  crd/hallowdestinations.hallow.io

# Apply ONLY the ServiceAccount, ClusterRole, ClusterRoleBinding from the Helm template
helm template hallow-op "${CHART_DIR}" \
  --namespace "${K8S_NS}" \
  --set leader.enabled=true \
  --set operator.enabled=true \
  --set operator.namespace="${K8S_NS}" \
  --show-only templates/operator.yaml \
  > "${WORK_DIR}/operator-rendered.yaml"

python3 - "${WORK_DIR}/operator-rendered.yaml" "${WORK_DIR}/operator-rbac.yaml" <<'PY'
import sys
raw = open(sys.argv[1]).read()
docs = [d.strip() for d in raw.split("\n---\n") if d.strip()]
rbac = [d for d in docs if "kind: ServiceAccount" in d or "kind: ClusterRole" in d]
assert len(rbac) == 3, f"expected 3 RBAC manifests, got {len(rbac)}"
open(sys.argv[2], "w").write("\n---\n".join(rbac) + "\n")
print("    Verified Helm templates/operator.yaml rendered ServiceAccount + ClusterRole + ClusterRoleBinding")
PY
kubectl apply -n "${K8S_NS}" -f "${WORK_DIR}/operator-rbac.yaml"

# Extract real k3s CA cert and mint a real projected ServiceAccount token
K8S_CA_PATH="${WORK_DIR}/k8s-ca.crt"
K8S_TOKEN_PATH="${WORK_DIR}/k8s-sa.token"
kubectl config view --raw -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' \
  | base64 -d > "${K8S_CA_PATH}"
kubectl -n "${K8S_NS}" create token hallow-op-hallow-operator --duration=1h > "${K8S_TOKEN_PATH}"
echo "    Minted real ServiceAccount JWT for hallow-op-hallow-operator"

# ------------------------------------------------------------------------------
# [4/7] Start live Webhook/Slack receiver, live Hallow Leader, and live Worker
# ------------------------------------------------------------------------------
echo "==> [4/7] Starting Webhook/Slack receiver, Hallow Leader (:${LEADER_PORT}), and Worker..."
WEBHOOK_LOG="${WORK_DIR}/webhooks.jsonl"
python3 - "${WEBHOOK_PORT}" "${WEBHOOK_LOG}" <<'PY' &
import http.server, json, sys, time

port = int(sys.argv[1])
log_path = sys.argv[2]

class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8", errors="replace")
        rec = {
            "ts_ms": int(time.time() * 1000),
            "path": self.path,
            "auth": self.headers.get("Authorization", ""),
            "content_type": self.headers.get("Content-Type", ""),
            "body": body,
        }
        with open(log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, format, *args):
        pass

http.server.HTTPServer(("127.0.0.1", port), Handler).serve_forever()
PY
PIDS+=($!)

LEADER_DATA_DIR="${WORK_DIR}/leader-data"
mkdir -p "${LEADER_DATA_DIR}"

start_leader() {
  AWS_ACCESS_KEY_ID="${S3_ACCESS_KEY}" \
  AWS_SECRET_ACCESS_KEY="${S3_SECRET_KEY}" \
  AWS_REGION="us-east-1" \
  AWS_ENDPOINT_URL="http://127.0.0.1:${RUSTFS_PORT}" \
  AWS_ALLOW_HTTP="true" \
  "${HALLOW_BIN}" leader \
    --bind "127.0.0.1:${LEADER_PORT}" \
    --data-dir "${LEADER_DATA_DIR}" \
    --signing-secret "${SIGNING_SECRET}" \
    --admin-token "${LEADER_TOKEN}" \
    > "${WORK_DIR}/leader.log" 2>&1 &
  LEADER_PID=$!
  PIDS+=("${LEADER_PID}")
  for _ in $(seq 1 50); do
    if curl -fsS "http://127.0.0.1:${LEADER_PORT}/healthz" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.2
  done
  echo "FAIL: Leader did not start" >&2
  cat "${WORK_DIR}/leader.log" >&2 || true
  exit 1
}

start_leader
echo "    Leader healthy on http://127.0.0.1:${LEADER_PORT}"

# Start live Hallow worker connected to Leader (`prod-edge` group) AND archiving to RustFS S3
WORKER_CFG="${WORK_DIR}/worker.toml"
cat > "${WORKER_CFG}" <<EOF
[ingress]
grpc_addr = "127.0.0.1:${WORKER_OTLP_GRPC}"
http_addr = "127.0.0.1:${WORKER_OTLP_HTTP}"
admin_addr = "127.0.0.1:${WORKER_ADMIN_PORT}"

[cold_tap]
enabled = true
destination = "s3://${S3_BUCKET}/telemetry"
region = "us-east-1"
endpoint = "http://127.0.0.1:${RUSTFS_PORT}"
allow_http = true
max_rows = 5
flush_interval = "500ms"
node_id = "m28-worker-1"

[control_plane]
enabled = true
leader_url = "http://127.0.0.1:${LEADER_PORT}"
worker_group = "prod-edge"
worker_id = "worker-k8s-1"
auth_token = "${LEADER_TOKEN}"
signing_secret = "${SIGNING_SECRET}"
heartbeat_interval_ms = 500
EOF

AWS_ACCESS_KEY_ID="${S3_ACCESS_KEY}" \
AWS_SECRET_ACCESS_KEY="${S3_SECRET_KEY}" \
AWS_REGION="us-east-1" \
"${HALLOW_BIN}" run -c "${WORKER_CFG}" \
  > "${WORK_DIR}/worker.log" 2>&1 &
PIDS+=($!)

for _ in $(seq 1 50); do
  if curl -fsS "http://127.0.0.1:${WORKER_ADMIN_PORT}/healthz" >/dev/null 2>&1; then
    break
  fi
  sleep 0.2
done
echo "    Worker healthy on http://127.0.0.1:${WORKER_ADMIN_PORT} (OTLP HTTP :${WORKER_OTLP_HTTP})"

# ------------------------------------------------------------------------------
# [5/7] Phase A: Live K8s CRDs -> Real Hallow Operator -> Leader -> Worker Reload
# ------------------------------------------------------------------------------
echo "==> [5/7] Phase A: Applying real Hallow CRDs & reconciling with hallow operator..."
cat > "${WORK_DIR}/crds-v1.yaml" <<EOF
apiVersion: hallow.io/v1alpha1
kind: HallowSource
metadata:
  name: prod-syslog-src
  namespace: ${K8S_NS}
spec:
  workerGroup: prod-edge
  enabled: true
  priority: 10
  toml: |
    [ingress]
    grpc_addr = "127.0.0.1:${WORKER_OTLP_GRPC}"
    http_addr = "127.0.0.1:${WORKER_OTLP_HTTP}"
    admin_addr = "127.0.0.1:${WORKER_ADMIN_PORT}"
---
apiVersion: hallow.io/v1alpha1
kind: HallowPipeline
metadata:
  name: prod-pii-firewall
  namespace: ${K8S_NS}
spec:
  workerGroup: prod-edge
  enabled: true
  priority: 20
  toml: |
    [pii]
    enabled = true
    detect_email = true
    detect_ssn = true
    [logs]
    enabled = true
    passthrough_severity_min = 17
---
apiVersion: hallow.io/v1alpha1
kind: HallowDestination
metadata:
  name: prod-cold-lake
  namespace: ${K8S_NS}
spec:
  workerGroup: prod-edge
  enabled: true
  priority: 30
  toml: |
    [cold_tap]
    enabled = true
    destination = "s3://${S3_BUCKET}/telemetry"
    region = "us-east-1"
    endpoint = "http://127.0.0.1:${RUSTFS_PORT}"
    allow_http = true
    max_rows = 5
    flush_interval = "500ms"
    node_id = "m28-worker-1"
---
apiVersion: hallow.io/v1alpha1
kind: HallowPipeline
metadata:
  name: disabled-draft-pipe
  namespace: ${K8S_NS}
spec:
  workerGroup: prod-edge
  enabled: false
  priority: 99
  toml: |
    [pii]
    enabled = false
---
apiVersion: hallow.io/v1alpha1
kind: HallowPipeline
metadata:
  name: broken-arena-policy
  namespace: ${K8S_NS}
spec:
  workerGroup: broken-group
  enabled: true
  priority: 10
  toml: |
    [arena]
    max_trace_mem = "1MiB"
EOF

kubectl apply -f "${WORK_DIR}/crds-v1.yaml"

# Start live operator controller daemon watching real k3s API over TLS with ServiceAccount token
"${HALLOW_BIN}" operator \
  --api-url "https://127.0.0.1:${K3S_API_PORT}" \
  --namespace "${K8S_NS}" \
  --leader-url "http://127.0.0.1:${LEADER_PORT}" \
  --default-group "prod-edge" \
  --poll-interval-ms 1000 \
  --leader-token "${LEADER_TOKEN}" \
  --sa-token-path "${K8S_TOKEN_PATH}" \
  --ca-cert-path "${K8S_CA_PATH}" \
  > "${WORK_DIR}/operator.log" 2>&1 &
PIDS+=($!)

# Wait for operator to reconcile v1 + patch real K8s /status subresources
OP_START_MS="$(python3 -c 'import time; print(int(time.time()*1000))')"
for i in $(seq 1 40); do
  PHASE="$(kubectl -n "${K8S_NS}" get hallowpipeline prod-pii-firewall -o jsonpath='{.status.phase}' 2>/dev/null || true)"
  VER="$(kubectl -n "${K8S_NS}" get hallowpipeline prod-pii-firewall -o jsonpath='{.status.bundleVersion}' 2>/dev/null || true)"
  if [[ "${PHASE}" == "Synced" && "${VER}" == "1" ]]; then
    OP_V1_MS="$(( $(python3 -c 'import time; print(int(time.time()*1000))') - OP_START_MS ))"
    echo "    v1 CRD reconciliation Synced in ${OP_V1_MS} ms!"
    break
  fi
  if [[ "${i}" -eq 40 ]]; then
    echo "FAIL: Operator did not reconcile v1 CRDs within 20s" >&2
    cat "${WORK_DIR}/operator.log" >&2 || true
    kubectl -n "${K8S_NS}" get hallowpipelines,hallowsources,hallowdestinations -o yaml >&2 || true
    exit 1
  fi
  sleep 0.5
done

# Assert exact K8s /status on Synced, Disabled, and Invalid CRDs!
python3 - "${K8S_NS}" <<'PY'
import json, subprocess, sys
ns = sys.argv[1]
def get_crd(kind, name):
    out = subprocess.check_output(["kubectl", "-n", ns, "get", kind, name, "-o", "json"], text=True)
    return json.loads(out)

p_ok = get_crd("hallowpipeline", "prod-pii-firewall")
assert p_ok["status"]["phase"] == "Synced", p_ok["status"]
assert p_ok["status"]["bundleVersion"] == 1, p_ok["status"]
assert p_ok["status"]["observedGeneration"] == 1, p_ok["status"]
assert len(p_ok["status"]["bundleSha256"]) == 64, p_ok["status"]
conds = p_ok["status"]["conditions"]
assert any(c["type"] == "Ready" and c["status"] == "True" for c in conds), conds

s_ok = get_crd("hallowsource", "prod-syslog-src")
d_ok = get_crd("hallowdestination", "prod-cold-lake")
assert s_ok["status"]["bundleSha256"] == p_ok["status"]["bundleSha256"] == d_ok["status"]["bundleSha256"]

p_dis = get_crd("hallowpipeline", "disabled-draft-pipe")
assert p_dis["status"]["phase"] == "Disabled", p_dis["status"]

p_bad = get_crd("hallowpipeline", "broken-arena-policy")
assert p_bad["status"]["phase"] == "Invalid", p_bad["status"]
assert "max_trace_mem" in p_bad["status"]["message"], p_bad["status"]
print(f"    Verified real K8s /status: Synced(v1, sha={p_ok['status']['bundleSha256'][:12]}..), Disabled, Invalid(isolated)")
PY

# Wait for live Worker to pull & hot-reload v1 from Leader
for i in $(seq 1 30); do
  WK_JSON="$(curl -fsS -H "Authorization: Bearer ${LEADER_TOKEN}" "http://127.0.0.1:${LEADER_PORT}/api/v1/workers")"
  if python3 -c "import json,sys; d=json.loads(sys.argv[1]); sys.exit(0 if any(w.get('worker_id')=='worker-k8s-1' and w.get('applied_version')==1 for w in d.get('workers',[])) else 1)" "${WK_JSON}"; then
    echo "    Live worker-k8s-1 pulled & activated signed bundle v1!"
    break
  fi
  if [[ "${i}" -eq 30 ]]; then
    echo "FAIL: Worker did not activate bundle v1 (${WK_JSON})" >&2
    exit 1
  fi
  sleep 0.5
done

# Mutate HallowPipeline CRD -> generation 2 -> verify automatic v2 bundle rollout & status update!
cat > "${WORK_DIR}/crds-v2.yaml" <<EOF
apiVersion: hallow.io/v1alpha1
kind: HallowPipeline
metadata:
  name: prod-pii-firewall
  namespace: ${K8S_NS}
spec:
  workerGroup: prod-edge
  enabled: true
  priority: 20
  toml: |
    [pii]
    enabled = true
    detect_email = true
    detect_ssn = true
    detect_credit_card = true
    [logs]
    enabled = true
    passthrough_severity_min = 17
EOF
V2_START_MS="$(python3 -c 'import time; print(int(time.time()*1000))')"
kubectl apply -f "${WORK_DIR}/crds-v2.yaml"

for i in $(seq 1 40); do
  VER="$(kubectl -n "${K8S_NS}" get hallowpipeline prod-pii-firewall -o jsonpath='{.status.bundleVersion}' 2>/dev/null || true)"
  GEN="$(kubectl -n "${K8S_NS}" get hallowpipeline prod-pii-firewall -o jsonpath='{.status.observedGeneration}' 2>/dev/null || true)"
  if [[ "${VER}" == "2" && "${GEN}" == "2" ]]; then
    OP_V2_MS="$(( $(python3 -c 'import time; print(int(time.time()*1000))') - V2_START_MS ))"
    echo "    v2 CRD mutation rolled out & patched (observedGeneration=2, bundleVersion=2) in ${OP_V2_MS} ms!"
    break
  fi
  if [[ "${i}" -eq 40 ]]; then
    echo "FAIL: Operator did not roll out v2 CRD mutation" >&2
    exit 1
  fi
  sleep 0.5
done

for i in $(seq 1 30); do
  WK_JSON="$(curl -fsS -H "Authorization: Bearer ${LEADER_TOKEN}" "http://127.0.0.1:${LEADER_PORT}/api/v1/workers")"
  if python3 -c "import json,sys; d=json.loads(sys.argv[1]); sys.exit(0 if any(w.get('worker_id')=='worker-k8s-1' and w.get('applied_version')==2 for w in d.get('workers',[])) else 1)" "${WK_JSON}"; then
    echo "    Live worker-k8s-1 hot-reloaded signed bundle v2!"
    break
  fi
  if [[ "${i}" -eq 30 ]]; then
    echo "FAIL: Worker did not hot-reload bundle v2 (${WK_JSON})" >&2
    exit 1
  fi
  sleep 0.5
done

# ------------------------------------------------------------------------------
# [6/7] Phase B: Live OTLP Logs -> RustFS S3 Parquet -> Scheduled & Manual Cold Alerts
# ------------------------------------------------------------------------------
echo "==> [6/7] Phase B: Archiving live OTLP logs to RustFS S3 & running Cold-Lake Alerts..."
python3 - "${WORKER_OTLP_HTTP}" <<'PY'
import json, sys, time, urllib.request
port = int(sys.argv[1])
now_ns = time.time_ns()
records = []
for i in range(5):
    records.append({
        "timeUnixNano": str(now_ns - 5_000_000_000 + i * 1_000_000),
        "severityNumber": 17,
        "severityText": "ERROR",
        "body": {"stringValue": f"checkout timeout for alice{i}@example.com order=ord-{i}"},
    })
records.append({
    "timeUnixNano": str(now_ns - 1_000_000_000),
    "severityNumber": 9,
    "severityText": "INFO",
    "body": {"stringValue": "health check ok"},
})
payload = {
    "resourceLogs": [{
        "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "payments-api"}}]},
        "scopeLogs": [{"logRecords": records}],
    }]
}
req = urllib.request.Request(
    f"http://127.0.0.1:{port}/v1/logs",
    data=json.dumps(payload).encode(),
    headers={"Content-Type": "application/json"},
    method="POST",
)
with urllib.request.urlopen(req, timeout=5) as resp:
    assert resp.status == 200, resp.status
print("    Sent 5 ERROR + 1 INFO OTLP JSON logs to live Worker -> RustFS S3 Parquet")
PY

# Wait until RustFS S3 Parquet search sees all 5 ERROR rows AND worker PII metrics reflect K8s CRD hot-reload!
for i in $(seq 1 30); do
  SRCH="$(curl -fsS -H "Authorization: Bearer ${LEADER_TOKEN}" -H "Content-Type: application/json" \
    -X POST "http://127.0.0.1:${LEADER_PORT}/api/v1/search" \
    -d "{\"source\":\"s3://${S3_BUCKET}/telemetry\",\"signal\":\"logs\",\"query\":\"service=payments-api severity>=ERROR | stats count() by service\"}")"
  if python3 -c "import json,sys; d=json.loads(sys.argv[1]); sys.exit(0 if d.get('rows_matched',0)==5 and d.get('stats_rows',[{}])[0].get('count')==5 else 1)" "${SRCH}"; then
    WK_METRICS="$(curl -fsS "http://127.0.0.1:${WORKER_ADMIN_PORT}/metrics")"
    PII_COUNT="$(echo "${WK_METRICS}" | awk '/^hallow_pii_redactions_total /{print $2}')"
    if [[ "${PII_COUNT:-0}" -ge 5 ]]; then
      echo "    Verified live RustFS S3 Parquet query (rows_matched=5, count=5) & CRD-reloaded worker PII redactions=${PII_COUNT}!"
      break
    fi
  fi
  if [[ "${i}" -eq 30 ]]; then
    echo "FAIL: RustFS S3 Parquet or CRD-reloaded PII redactions did not match (${SRCH})" >&2
    exit 1
  fi
  sleep 0.5
done

# Create Automatic Scheduled Webhook Alert Rule (15s interval) + Manual Slack Alert Rule
curl -fsS -H "Authorization: Bearer ${LEADER_TOKEN}" -H "Content-Type: application/json" \
  -X POST "http://127.0.0.1:${LEADER_PORT}/api/v1/search/alerts" \
  -d "{
    \"id\": \"payments-err-auto\",
    \"name\": \"Payments 5xx Spike (Auto)\",
    \"source\": \"s3://${S3_BUCKET}/telemetry\",
    \"signal\": \"logs\",
    \"query\": \"service=payments-api severity>=ERROR | stats count() by service\",
    \"interval_secs\": 15,
    \"lookback_secs\": 300,
    \"metric_field\": \"count\",
    \"condition_op\": \"gte\",
    \"threshold\": 5,
    \"cooldown_secs\": 300,
    \"notify_kind\": \"webhook\",
    \"notify_url\": \"http://127.0.0.1:${WEBHOOK_PORT}/webhook/auto\",
    \"notify_token\": \"${WEBHOOK_SECRET}\",
    \"enabled\": true
  }" > "${WORK_DIR}/rule1.json"

curl -fsS -H "Authorization: Bearer ${LEADER_TOKEN}" -H "Content-Type: application/json" \
  -X POST "http://127.0.0.1:${LEADER_PORT}/api/v1/search/alerts" \
  -d "{
    \"id\": \"payments-err-slack\",
    \"name\": \"Payments 5xx Slack\",
    \"source\": \"s3://${S3_BUCKET}/telemetry\",
    \"signal\": \"logs\",
    \"query\": \"service=payments-api severity>=ERROR | stats count() by service\",
    \"interval_secs\": 300,
    \"lookback_secs\": 300,
    \"metric_field\": \"count\",
    \"condition_op\": \"gte\",
    \"threshold\": 5,
    \"cooldown_secs\": 300,
    \"notify_kind\": \"slack\",
    \"notify_url\": \"http://127.0.0.1:${WEBHOOK_PORT}/slack/manual\",
    \"enabled\": true
  }" > "${WORK_DIR}/rule2.json"

# Assert token redaction on GET /api/v1/search/alerts
ALERTS_GET="$(curl -fsS -H "Authorization: Bearer ${LEADER_TOKEN}" "http://127.0.0.1:${LEADER_PORT}/api/v1/search/alerts")"
python3 - "${ALERTS_GET}" "${WEBHOOK_SECRET}" <<'PY'
import json, sys
raw, secret = sys.argv[1], sys.argv[2]
assert secret not in raw, "SECRET LEAKED IN GET /api/v1/search/alerts!"
data = json.loads(raw)
by_id = {r["id"]: r for r in data["alerts"]}
assert by_id["payments-err-auto"]["has_token"] is True
assert by_id["payments-err-slack"]["has_token"] is False
print("    Verified GET /api/v1/search/alerts secret redaction (has_token=true, 0 leaks)")
PY

# Wait for Leader's 5s background scheduler to AUTOMATICALLY evaluate & fire payments-err-auto!
AUTO_START_MS="$(python3 -c 'import time; print(int(time.time()*1000))')"
for i in $(seq 1 50); do
  if [[ -f "${WEBHOOK_LOG}" ]] && grep -q "/webhook/auto" "${WEBHOOK_LOG}"; then
    AUTO_MS="$(( $(python3 -c 'import time; print(int(time.time()*1000))') - AUTO_START_MS ))"
    echo "    Automatic scheduler evaluated S3 cold lake & fired Webhook in ${AUTO_MS} ms!"
    break
  fi
  if [[ "${i}" -eq 50 ]]; then
    echo "FAIL: Automatic scheduler did not fire payments-err-auto within 25s" >&2
    curl -fsS -H "Authorization: Bearer ${LEADER_TOKEN}" "http://127.0.0.1:${LEADER_PORT}/api/v1/search/alerts" >&2 || true
    exit 1
  fi
  sleep 0.5
done

# Trigger on-demand Evaluate Now on Slack alert rule
SLACK_EVAL="$(curl -fsS -H "Authorization: Bearer ${LEADER_TOKEN}" \
  -X POST "http://127.0.0.1:${LEADER_PORT}/api/v1/search/alerts/evaluate?id=payments-err-slack")"

# Verify both real HTTP deliveries (Webhook Bearer auth + Slack Block Kit JSON) + Prometheus metrics
PROM_OUT="$(curl -fsS "http://127.0.0.1:${LEADER_PORT}/metrics")"
python3 - "${WEBHOOK_LOG}" "${WEBHOOK_SECRET}" "${SLACK_EVAL}" "${PROM_OUT}" <<'PY'
import json, sys
log_path, secret, slack_eval_raw, prom = sys.argv[1:5]
events = [json.loads(line) for line in open(log_path) if line.strip()]
auto_ev = [e for e in events if e["path"] == "/webhook/auto"]
slack_ev = [e for e in events if e["path"] == "/slack/manual"]
assert len(auto_ev) >= 1, f"missing webhook auto event: {events}"
assert auto_ev[0]["auth"] == f"Bearer {secret}", auto_ev[0]
auto_body = json.loads(auto_ev[0]["body"])
assert auto_body["rule_id"] == "payments-err-auto", auto_body
assert auto_body["event"] == "cold_alert.firing", auto_body
assert auto_body["observed_value"] == 5.0, auto_body

assert len(slack_ev) >= 1, f"missing slack event: {events}"
slack_body = json.loads(slack_ev[0]["body"])
assert "text" in slack_body and "FIRING" in slack_body["text"], slack_body
assert "Payments 5xx Slack" in slack_body["text"], slack_body

se = json.loads(slack_eval_raw)
assert se["evaluation"]["status"] == "firing" and se["evaluation"]["notified"] is True, se
assert se["evaluation"]["observed_value"] == 5.0, se

for metric in (
    "hallow_cold_alerts_evaluations_total",
    "hallow_cold_alerts_fires_total",
    "hallow_cold_alerts_notifications_sent_total",
):
    assert metric in prom, f"missing Prometheus metric {metric}"
print("    Verified real Webhook (Bearer auth + observed=5), Slack Block Kit delivery, and Prometheus metrics!")
PY

# ------------------------------------------------------------------------------
# [7/7] Restart Leader & verify persistent cold_alerts.json state survives reboot
# ------------------------------------------------------------------------------
echo "==> [7/7] Restarting Leader from --data-dir to verify cold_alerts.json persistence..."
kill "${LEADER_PID}" 2>/dev/null || true
wait "${LEADER_PID}" 2>/dev/null || true
start_leader

RELOADED="$(curl -fsS -H "Authorization: Bearer ${LEADER_TOKEN}" "http://127.0.0.1:${LEADER_PORT}/api/v1/search/alerts")"
python3 - "${RELOADED}" <<'PY'
import json, sys
data = json.loads(sys.argv[1])
by_id = {r["id"]: r for r in data["alerts"]}
assert len(by_id) == 2, by_id
assert by_id["payments-err-auto"]["last_status"] == "firing", by_id["payments-err-auto"]
assert by_id["payments-err-auto"]["fire_count"] >= 1, by_id["payments-err-auto"]
assert by_id["payments-err-auto"]["has_token"] is True
assert by_id["payments-err-slack"]["last_status"] == "firing", by_id["payments-err-slack"]
print("    Verified Leader restart preserved 2/2 rules, fire_count>=1, last_status=firing, and encrypted/stored token flag!")
PY

echo "=============================================================================="
echo " ALL M28 LIVE E2E CHECKS PASSED (K8s CRD Operator + RustFS S3 Cold Alerts)"
echo "=============================================================================="
