#!/usr/bin/env bash
# ==============================================================================
# Hallow Live Kubernetes Cluster Helm & HA Chaos E2E Suite (ZERO MOCKS!)
# ==============================================================================
# Spins up a real self-contained Kubernetes cluster (rancher/k3s in Docker),
# builds & imports the real local Hallow container image, runs `helm lint` and
# `helm install` on `deploy/helm/hallow/`, and proves end-to-end inside K8s:
#   [A] Real Kubelet CRI pod logs (/var/log/pods) + k8s.pod.name/namespace + 0 PII leaks
#   [B] Real K8s Pod Annotation Prometheus Service Discovery (prometheus.io/scrape)
#   [C] Real K8s Cluster Events via mounted ServiceAccount RBAC
#   [D] Live 2-Replica Active-Standby HA Leader SIGKILL Chaos Failover over real
#       in-cluster RustFS S3 If-Match CAS (< 10,000 ms) + 2/2 fleet workers reconnected
# Zero host pollution (temporary helm binary & kubeconfig live in $WORK_DIR) and
# zero leftover containers on exit.
# ==============================================================================
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
CHART_DIR="${ROOT_DIR}/deploy/helm/hallow"
WORK_DIR="$(mktemp -d /tmp/hallow-k8s-helm-e2e.XXXXXX)"
TOOLS_DIR="${WORK_DIR}/bin"
mkdir -p "${TOOLS_DIR}"

K3S_NAME="hallow-k3s-e2e-$$"
K3S_IMAGE="${K3S_IMAGE:-rancher/k3s:v1.32.3-k3s1}"
HALLOW_IMAGE="${HALLOW_IMAGE:-hallow:k8s-e2e}"
RUSTFS_IMAGE="${RUSTFS_IMAGE:-rustfs/rustfs:latest}"
PYTHON_IMAGE="${PYTHON_IMAGE:-python:3.12-slim}"
K8S_NS="${K8S_NS:-hallow-e2e}"
K3S_API_PORT="${K3S_API_PORT:-16443}"
HELM_VERSION="${HELM_VERSION:-v3.17.3}"

S3_ACCESS_KEY="hallowk8skey"
S3_SECRET_KEY="hallowk8ssecret123"
S3_BUCKET="hallow-k8s-ha"

cleanup() {
  local rc=$?
  set +e
  if docker ps -a --format '{{.Names}}' 2>/dev/null | grep -qx "${K3S_NAME}"; then
    docker rm -f "${K3S_NAME}" >/dev/null 2>&1 || true
  fi
  rm -rf "${WORK_DIR}"
  local leftover
  leftover="$(docker ps -a --filter "name=^/${K3S_NAME}$" -q 2>/dev/null || true)"
  if [[ -n "${leftover}" ]]; then
    echo "WARN: leftover container detected: ${leftover}" >&2
  fi
  exit "${rc}"
}
trap cleanup EXIT

dump_diagnostics() {
  echo "" >&2
  echo "=== DIAGNOSTICS (namespace=${K8S_NS}) ===" >&2
  kubectl -n "${K8S_NS}" get pods,svc,pvc,events -o wide >&2 || true
  for p in $(kubectl -n "${K8S_NS}" get pods -o jsonpath='{.items[*].metadata.name}' 2>/dev/null || true); do
    echo "--- logs: ${p} ---" >&2
    kubectl -n "${K8S_NS}" logs "${p}" --tail=60 >&2 || true
  done
}

echo "=============================================================================="
echo " Hallow Live Kubernetes Helm & HA Chaos E2E Suite (ZERO MOCKS)"
echo "=============================================================================="

# ------------------------------------------------------------------------------
# [1/7] Verify required host tools & provision self-contained Helm binary
# ------------------------------------------------------------------------------
echo "==> [1/7] Checking host tools & provisioning Helm (${HELM_VERSION}) in temp dir..."
for cmd in docker kubectl python3 curl tar; do
  command -v "${cmd}" >/dev/null 2>&1 || { echo "FAIL: required tool '${cmd}' not found on PATH" >&2; exit 1; }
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
  HELM_URL="https://get.helm.sh/helm-${HELM_VERSION}-${HELM_OS}-${HELM_ARCH}.tar.gz"
  echo "    Downloading official Helm ${HELM_VERSION} (${HELM_OS}/${HELM_ARCH}) -> ${TOOLS_DIR}/helm"
  curl -fsSL "${HELM_URL}" -o "${WORK_DIR}/helm.tar.gz"
  tar -xzf "${WORK_DIR}/helm.tar.gz" -C "${WORK_DIR}" "${HELM_OS}-${HELM_ARCH}/helm"
  mv "${WORK_DIR}/${HELM_OS}-${HELM_ARCH}/helm" "${TOOLS_DIR}/helm"
  chmod +x "${TOOLS_DIR}/helm"
  export PATH="${TOOLS_DIR}:${PATH}"
fi
echo "    helm: $(helm version --short)"
echo "    kubectl: $(kubectl version --client --output=yaml 2>/dev/null | awk '/gitVersion:/{print $2; exit}')"

# ------------------------------------------------------------------------------
# [2/7] Lint Helm chart & build real local Hallow container image
# ------------------------------------------------------------------------------
echo "==> [2/7] Running helm lint & building real local Hallow image (${HALLOW_IMAGE})..."
helm lint "${CHART_DIR}"

if [[ "${SKIP_IMAGE_BUILD:-0}" == "1" ]] && docker image inspect "${HALLOW_IMAGE}" >/dev/null 2>&1; then
  echo "    Reusing existing local image ${HALLOW_IMAGE} (SKIP_IMAGE_BUILD=1)"
else
  docker build -t "${HALLOW_IMAGE}" "${ROOT_DIR}"
fi
HALLOW_IMG_SIZE="$(docker image inspect "${HALLOW_IMAGE}" --format '{{.Size}}' | awk '{printf "%.1f MB", $1/1048576}')"
echo "    Built ${HALLOW_IMAGE} (${HALLOW_IMG_SIZE})"

# Ensure helper images exist locally so import into k3s containerd is fast & deterministic
for img in "${RUSTFS_IMAGE}" "${PYTHON_IMAGE}"; do
  if ! docker image inspect "${img}" >/dev/null 2>&1; then
    echo "    Pulling ${img}..."
    docker pull "${img}" >/dev/null
  fi
done

# ------------------------------------------------------------------------------
# [3/7] Boot real Kubernetes cluster (rancher/k3s in Docker) & import images
# ------------------------------------------------------------------------------
echo "==> [3/7] Booting real Kubernetes cluster (${K3S_IMAGE}) in Docker..."
docker run -d --name "${K3S_NAME}" --privileged \
  --tmpfs /run --tmpfs /var/run \
  -p "127.0.0.1:${K3S_API_PORT}:6443" \
  "${K3S_IMAGE}" server \
  --disable=traefik,servicelb,metrics-server \
  --tls-san=127.0.0.1 >/dev/null

KUBECONFIG_PATH="${WORK_DIR}/kubeconfig.yaml"
for i in $(seq 1 90); do
  if docker exec "${K3S_NAME}" test -s /etc/rancher/k3s/k3s.yaml 2>/dev/null; then
    docker exec "${K3S_NAME}" cat /etc/rancher/k3s/k3s.yaml \
      | sed "s|https://127.0.0.1:6443|https://127.0.0.1:${K3S_API_PORT}|g" \
      > "${KUBECONFIG_PATH}"
    chmod 600 "${KUBECONFIG_PATH}"
    export KUBECONFIG="${KUBECONFIG_PATH}"
    if kubectl get nodes 2>/dev/null | grep -q " Ready"; then
      echo "    k3s API & node Ready in ${i}s"
      break
    fi
  fi
  if [[ "${i}" -eq 90 ]]; then
    echo "FAIL: k3s cluster did not become Ready within 90s" >&2
    docker logs "${K3S_NAME}" --tail=60 >&2 || true
    exit 1
  fi
  sleep 1
done

for _ in $(seq 1 60); do
  if kubectl -n kube-system get deployment coredns >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
kubectl -n kube-system rollout status deployment/coredns --timeout=120s
kubectl get nodes -o wide

echo "    Importing local images into k3s containerd (zero external registry push)..."
for img in "${HALLOW_IMAGE}" "${PYTHON_IMAGE}" "${RUSTFS_IMAGE}"; do
  docker save "${img}" | docker exec -i "${K3S_NAME}" ctr images import - >/dev/null
done
echo "    Imported: ${HALLOW_IMAGE}, ${PYTHON_IMAGE}, ${RUSTFS_IMAGE}"

# ------------------------------------------------------------------------------
# [4/7] Deploy real in-cluster RustFS S3, OTLP Verification Sink & Demo Pod
# ------------------------------------------------------------------------------
echo "==> [4/7] Deploying RustFS S3, OTLP verification sink, and demo-checkout-pod in ns/${K8S_NS}..."
kubectl create namespace "${K8S_NS}"

cat > "${WORK_DIR}/sink.py" <<'PY'
import gzip
import http.server
import json
import struct
import threading

LOCK = threading.Lock()
STATE = {
    "log_batches": 0,
    "total_log_records": 0,
    "cri_demo_logs": 0,
    "masked_cri_demo_logs": 0,
    "raw_pii_leaks": 0,
    "k8s_event_logs": 0,
    "metric_batches": 0,
    "demo_metric_hits": 0,
    "demo_metric_value": None,
    "demo_metric_pod_names": [],
    "sample_cri_log": None,
    "sample_k8s_event": None,
}


def read_varint(buf, pos):
    val = 0
    shift = 0
    n = len(buf)
    while pos < n:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, pos
        shift += 7
    return val, pos


def iter_fields(buf):
    pos = 0
    n = len(buf)
    while pos < n:
        tag, pos = read_varint(buf, pos)
        fnum = tag >> 3
        wtype = tag & 0x07
        if wtype == 0:
            v, pos = read_varint(buf, pos)
            yield fnum, wtype, v
        elif wtype == 1:
            v = buf[pos : pos + 8]
            pos += 8
            yield fnum, wtype, v
        elif wtype == 2:
            ln, pos = read_varint(buf, pos)
            v = buf[pos : pos + ln]
            pos += ln
            yield fnum, wtype, v
        elif wtype == 5:
            v = buf[pos : pos + 4]
            pos += 4
            yield fnum, wtype, v
        else:
            break


def decode_any_value(buf):
    for fnum, wtype, val in iter_fields(buf):
        if fnum == 1 and wtype == 2:
            return val.decode("utf-8", errors="replace")
        if fnum == 2 and wtype == 0:
            return "true" if val else "false"
        if fnum == 3 and wtype == 0:
            return str(val)
        if fnum == 4 and wtype == 1 and len(val) == 8:
            return str(struct.unpack("<d", val)[0])
    return ""


def decode_kv(buf):
    k = ""
    v = ""
    for fnum, wtype, val in iter_fields(buf):
        if fnum == 1 and wtype == 2:
            k = val.decode("utf-8", errors="replace")
        elif fnum == 2 and wtype == 2:
            v = decode_any_value(val)
    return k, v


def parse_otlp_logs(raw):
    records = []
    for fnum, wtype, rl in iter_fields(raw):
        if fnum != 1 or wtype != 2:
            continue
        res_attrs = {}
        scope_logs_list = []
        for rf, rw, rv in iter_fields(rl):
            if rf == 1 and rw == 2:
                for af, aw, av in iter_fields(rv):
                    if af == 1 and aw == 2:
                        k, v = decode_kv(av)
                        if k:
                            res_attrs[k] = v
            elif rf == 2 and rw == 2:
                scope_logs_list.append(rv)
        for sl in scope_logs_list:
            for sf, sw, sv in iter_fields(sl):
                if sf != 2 or sw != 2:
                    continue
                body = ""
                rec_attrs = dict(res_attrs)
                for lf, lw, lv in iter_fields(sv):
                    if lf == 5 and lw == 2:
                        body = decode_any_value(lv)
                    elif lf == 6 and lw == 2:
                        k, v = decode_kv(lv)
                        if k:
                            rec_attrs[k] = v
                records.append((body, rec_attrs))
    return records


def parse_otlp_metrics(raw):
    points = []
    for fnum, wtype, rm in iter_fields(raw):
        if fnum != 1 or wtype != 2:
            continue
        res_attrs = {}
        scope_metrics_list = []
        for rf, rw, rv in iter_fields(rm):
            if rf == 1 and rw == 2:
                for af, aw, av in iter_fields(rv):
                    if af == 1 and aw == 2:
                        k, v = decode_kv(av)
                        if k:
                            res_attrs[k] = v
            elif rf == 2 and rw == 2:
                scope_metrics_list.append(rv)
        for sm in scope_metrics_list:
            for sf, sw, sv in iter_fields(sm):
                if sf != 2 or sw != 2:
                    continue
                mname = ""
                data_msgs = []
                for mf, mw, mv in iter_fields(sv):
                    if mf == 1 and mw == 2:
                        mname = mv.decode("utf-8", errors="replace")
                    elif mf in (5, 7) and mw == 2:
                        data_msgs.append(mv)
                for dm in data_msgs:
                    for df, dw, dv in iter_fields(dm):
                        if df != 1 or dw != 2:
                            continue
                        dp_attrs = dict(res_attrs)
                        dp_val = None
                        for pf, pw, pv in iter_fields(dv):
                            if pf == 7 and pw == 2:
                                k, v = decode_kv(pv)
                                if k:
                                    dp_attrs[k] = v
                            elif pf == 4 and pw == 1 and len(pv) == 8:
                                dp_val = struct.unpack("<d", pv)[0]
                            elif pf == 6 and pw == 1 and len(pv) == 8:
                                dp_val = float(struct.unpack("<q", pv)[0])
                        points.append((mname, dp_val, dp_attrs))
    return points


class SinkHandler(http.server.BaseHTTPRequestHandler):
    def _read_body(self):
        clen = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(clen) if clen > 0 else b""
        if self.headers.get("Content-Encoding", "").lower() == "gzip":
            raw = gzip.decompress(raw)
        return raw

    def do_GET(self):
        if self.path == "/healthz":
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok\n")
            return
        if self.path == "/stats":
            with LOCK:
                body = json.dumps(STATE).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        raw = self._read_body()
        if self.path.startswith("/v1/logs"):
            recs = parse_otlp_logs(raw)
            with LOCK:
                STATE["log_batches"] += 1
                STATE["total_log_records"] += len(recs)
                for body, attrs in recs:
                    if "alice@corp.example" in body or "4111-1111-1111-1111" in body:
                        STATE["raw_pii_leaks"] += 1
                    if (
                        attrs.get("k8s.pod.name") == "demo-checkout-pod"
                        and attrs.get("k8s.namespace.name") == "hallow-e2e"
                        and "checkout-k8s-msg" in body
                    ):
                        STATE["cri_demo_logs"] += 1
                        if "alice@corp.example" not in body and "4111-1111-1111-1111" not in body:
                            STATE["masked_cri_demo_logs"] += 1
                        if STATE["sample_cri_log"] is None:
                            STATE["sample_cri_log"] = {"body": body, "attrs": attrs}
                    if attrs.get("k8s.event.reason") or attrs.get("service.name") == "k8s-events":
                        STATE["k8s_event_logs"] += 1
                        if STATE["sample_k8s_event"] is None:
                            STATE["sample_k8s_event"] = {"body": body, "attrs": attrs}
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b"{}")
            return
        if self.path.startswith("/v1/metrics"):
            pts = parse_otlp_metrics(raw)
            with LOCK:
                STATE["metric_batches"] += 1
                for mname, val, attrs in pts:
                    if mname == "hallow_k8s_demo_requests_total":
                        STATE["demo_metric_hits"] += 1
                        STATE["demo_metric_value"] = val
                        pname = attrs.get("k8s.pod.name", "")
                        if pname and pname not in STATE["demo_metric_pod_names"]:
                            STATE["demo_metric_pod_names"].append(pname)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b"{}")
            return
        self.send_response(404)
        self.end_headers()

    def log_message(self, fmt, *args):
        pass


if __name__ == "__main__":
    srv = http.server.ThreadingHTTPServer(("0.0.0.0", 19080), SinkHandler)
    srv.serve_forever()
PY

cat > "${WORK_DIR}/demo_workload.py" <<'PY'
import http.server
import sys
import threading
import time

METRICS = (
    "# HELP hallow_k8s_demo_requests_total Total checkout requests in k8s e2e\n"
    "# TYPE hallow_k8s_demo_requests_total counter\n"
    'hallow_k8s_demo_requests_total{env="k8s"} 42\n'
).encode("utf-8")


class MetricsHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/metrics":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
            self.send_header("Content-Length", str(len(METRICS)))
            self.end_headers()
            self.wfile.write(METRICS)
            return
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok\n")

    def log_message(self, fmt, *args):
        pass


def log_loop():
    seq = 0
    while True:
        seq += 1
        print(
            f"checkout-k8s-msg pod=demo-checkout-pod seq={seq} user=alice@corp.example card=4111-1111-1111-1111",
            flush=True,
        )
        time.sleep(0.5)


if __name__ == "__main__":
    t = threading.Thread(target=log_loop, daemon=True)
    t.start()
    srv = http.server.ThreadingHTTPServer(("0.0.0.0", 9102), MetricsHandler)
    srv.serve_forever()
PY

kubectl -n "${K8S_NS}" create configmap sink-code --from-file=sink.py="${WORK_DIR}/sink.py"
kubectl -n "${K8S_NS}" create configmap demo-code --from-file=demo_workload.py="${WORK_DIR}/demo_workload.py"

kubectl -n "${K8S_NS}" apply -f - <<YAML
apiVersion: apps/v1
kind: Deployment
metadata:
  name: rustfs
spec:
  replicas: 1
  selector:
    matchLabels:
      app: rustfs
  template:
    metadata:
      labels:
        app: rustfs
    spec:
      containers:
        - name: rustfs
          image: ${RUSTFS_IMAGE}
          imagePullPolicy: IfNotPresent
          env:
            - name: RUSTFS_ACCESS_KEY
              value: "${S3_ACCESS_KEY}"
            - name: RUSTFS_SECRET_KEY
              value: "${S3_SECRET_KEY}"
          ports:
            - containerPort: 9000
          readinessProbe:
            tcpSocket:
              port: 9000
            initialDelaySeconds: 2
            periodSeconds: 2
---
apiVersion: v1
kind: Service
metadata:
  name: rustfs-svc
spec:
  selector:
    app: rustfs
  ports:
    - name: s3
      port: 9000
      targetPort: 9000
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: sink
spec:
  replicas: 1
  selector:
    matchLabels:
      app: sink
  template:
    metadata:
      labels:
        app: sink
    spec:
      containers:
        - name: sink
          image: ${PYTHON_IMAGE}
          imagePullPolicy: IfNotPresent
          command: ["python3", "-u", "/app/sink.py"]
          ports:
            - containerPort: 19080
          readinessProbe:
            httpGet:
              path: /healthz
              port: 19080
            initialDelaySeconds: 1
            periodSeconds: 2
          volumeMounts:
            - name: code
              mountPath: /app
      volumes:
        - name: code
          configMap:
            name: sink-code
---
apiVersion: v1
kind: Service
metadata:
  name: sink-svc
spec:
  selector:
    app: sink
  ports:
    - name: http
      port: 19080
      targetPort: 19080
---
apiVersion: v1
kind: Pod
metadata:
  name: demo-checkout-pod
  labels:
    app: demo-checkout
  annotations:
    prometheus.io/scrape: "true"
    prometheus.io/port: "9102"
    prometheus.io/path: "/metrics"
spec:
  containers:
    - name: app
      image: ${PYTHON_IMAGE}
      imagePullPolicy: IfNotPresent
      command: ["python3", "-u", "/app/demo_workload.py"]
      ports:
        - containerPort: 9102
      readinessProbe:
        httpGet:
          path: /metrics
          port: 9102
        initialDelaySeconds: 1
        periodSeconds: 2
      volumeMounts:
        - name: code
          mountPath: /app
  volumes:
    - name: code
      configMap:
        name: demo-code
YAML

kubectl -n "${K8S_NS}" rollout status deployment/rustfs --timeout=120s
kubectl -n "${K8S_NS}" rollout status deployment/sink --timeout=120s
kubectl -n "${K8S_NS}" wait --for=condition=Ready pod/demo-checkout-pod --timeout=120s

# Create real S3 bucket inside RustFS using AWS SigV4 from the in-cluster sink pod
echo "    Creating S3 bucket '${S3_BUCKET}' inside in-cluster RustFS (rustfs-svc:9000)..."
kubectl -n "${K8S_NS}" exec -i deploy/sink -- python3 - "${S3_ACCESS_KEY}" "${S3_SECRET_KEY}" "${S3_BUCKET}" <<'PY'
import datetime, hashlib, hmac, sys, time, urllib.error, urllib.request

ak, sk, bucket = sys.argv[1], sys.argv[2], sys.argv[3]
host = "rustfs-svc.hallow-e2e.svc.cluster.local:9000"
region = "us-east-1"
service = "s3"

def sign(key, msg):
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

def s3_put_bucket():
    now = datetime.datetime.now(datetime.timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")
    payload_hash = hashlib.sha256(b"").hexdigest()
    canonical_uri = f"/{bucket}"
    canonical_headers = (
        f"host:{host}\n"
        f"x-amz-content-sha256:{payload_hash}\n"
        f"x-amz-date:{amz_date}\n"
    )
    signed_headers = "host;x-amz-content-sha256;x-amz-date"
    canonical_req = "\n".join([
        "PUT", canonical_uri, "", canonical_headers, signed_headers, payload_hash
    ])
    cred_scope = f"{date_stamp}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join([
        "AWS4-HMAC-SHA256",
        amz_date,
        cred_scope,
        hashlib.sha256(canonical_req.encode("utf-8")).hexdigest(),
    ])
    k_date = sign(("AWS4" + sk).encode("utf-8"), date_stamp)
    k_region = sign(k_date, region)
    k_service = sign(k_region, service)
    k_signing = sign(k_service, "aws4_request")
    sig = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    auth = (
        f"AWS4-HMAC-SHA256 Credential={ak}/{cred_scope}, "
        f"SignedHeaders={signed_headers}, Signature={sig}"
    )
    req = urllib.request.Request(
        f"http://{host}{canonical_uri}",
        data=b"",
        method="PUT",
        headers={
            "Host": host,
            "x-amz-content-sha256": payload_hash,
            "x-amz-date": amz_date,
            "Authorization": auth,
        },
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return resp.status

for attempt in range(1, 31):
    try:
        st = s3_put_bucket()
        if st in (200, 204):
            print(f"    Bucket '{bucket}' created (HTTP {st})")
            sys.exit(0)
    except urllib.error.HTTPError as e:
        if e.code == 409:
            print(f"    Bucket '{bucket}' already exists (HTTP 409)")
            sys.exit(0)
        if attempt == 30:
            raise
    except Exception:
        if attempt == 30:
            raise
    time.sleep(0.5)
PY

# ------------------------------------------------------------------------------
# [5/7] Install real Helm chart (DaemonSet Worker + 2-Replica HA Leader + GW Worker)
# ------------------------------------------------------------------------------
echo "==> [5/7] Installing real Hallow Helm chart (DaemonSet + 2x HA Leader + 2nd Fleet Worker)..."

HALLOW_REPO="${HALLOW_IMAGE%:*}"
HALLOW_TAG="${HALLOW_IMAGE##*:}"

cat > "${WORK_DIR}/hallow-values.yaml" <<YAML
image:
  repository: ${HALLOW_REPO}
  tag: "${HALLOW_TAG}"
  pullPolicy: Never

worker:
  mode: "daemonset"
  controlPlane:
    workerGroup: "default"
    heartbeatIntervalMs: 500
  daemonset:
    mountHostLogs: true
    hostLogsReadAsRoot: true

resources:
  requests:
    cpu: 100m
    memory: 64Mi
  limits:
    cpu: "1"
    memory: 256Mi

leader:
  enabled: true
  replicaCount: 2
  persistence:
    enabled: false
  ha:
    enabled: true
    storeUri: "s3://${S3_BUCKET}/election"
    region: "us-east-1"
    endpoint: "http://rustfs-svc.${K8S_NS}.svc.cluster.local:9000"
    allowHttp: true
    leaseTtlMs: 2000
    renewIntervalMs: 400
  resources:
    requests:
      cpu: 100m
      memory: 64Mi
    limits:
      cpu: "1"
      memory: 256Mi
  extraEnv:
    - name: AWS_ACCESS_KEY_ID
      value: "${S3_ACCESS_KEY}"
    - name: AWS_SECRET_ACCESS_KEY
      value: "${S3_SECRET_KEY}"
    - name: AWS_DEFAULT_REGION
      value: "us-east-1"

config:
  arena:
    enabled: false
  redMetrics:
    enabled: false
  hotExport:
    enabled: false
  extraToml: |
    [logs]
    enabled = false

    [cardinality]
    enabled = false

    [pii]
    enabled = true
    default_action = "mask"
    detect_email = true
    detect_credit_card = true

    [pipelines]
    enabled = true

    [[pipelines.routes]]
    name = "redact_k8s_logs"
    filter = "true"
    pipeline = "k8s_pii_pipe"

    [[pipelines.pipelines]]
    name = "k8s_pii_pipe"
    steps = [
      { type = "parse_kv" },
      { type = "enrich_k8s", pod_field = "pod", prefix = "k8s.", include_labels = ["app"] },
      { type = "rename", from = "k8s.namespace", to = "k8s.namespace.name" },
      { type = "redact_pii" },
    ]

    [lookups.k8s]
    enabled = true
    namespace = "${K8S_NS}"
    poll_interval_ms = 1000

    [sources.files]
    enabled = true
    paths = ["/var/log/pods/**/*.log"]
    poll_interval_ms = 200
    start_at_beginning = true
    container_log_format = "cri"

    [sources.prometheus_scrape]
    enabled = true
    kubernetes_sd = true
    scrape_interval_ms = 1000
    scrape_timeout_ms = 900

    [sources.k8s_events]
    enabled = true
    namespace = "${K8S_NS}"
    poll_interval_ms = 1000
    service = "k8s-events"

    [destinations]
    enabled = true

    [[destinations.destinations]]
    name = "sink_otlp_logs"
    kind = "otlp_http"
    endpoint = "http://sink-svc.${K8S_NS}.svc.cluster.local:19080"
    compression = "none"
    signals = ["logs"]

    [[destinations.destinations]]
    name = "sink_otlp_metrics"
    kind = "otlp_http"
    endpoint = "http://sink-svc.${K8S_NS}.svc.cluster.local:19080"
    compression = "none"
    signals = ["metrics"]

    [[destinations.routes]]
    name = "all_logs"
    match_signal = "logs"
    match_service = "*"
    targets = ["sink_otlp_logs"]

    [[destinations.routes]]
    name = "all_metrics"
    match_signal = "metrics"
    match_service = "*"
    targets = ["sink_otlp_metrics"]
YAML

cat > "${WORK_DIR}/hallow-gw-values.yaml" <<YAML
image:
  repository: ${HALLOW_REPO}
  tag: "${HALLOW_TAG}"
  pullPolicy: Never

replicaCount: 1

serviceAccount:
  create: false
  name: "hallow-hallow"

rbac:
  create: false

podDisruptionBudget:
  enabled: false

worker:
  mode: "deployment"
  # The leader's release made this Secret.
  authTokenSecret: "hallow-hallow-leader"
  authTokenKey: "machine-key"
  controlPlane:
    enabled: true
    leaderUrl: "http://hallow-hallow-leader.${K8S_NS}.svc.cluster.local:9095"
    workerGroup: "default"
    heartbeatIntervalMs: 500

resources:
  requests:
    cpu: 50m
    memory: 48Mi
  limits:
    cpu: 500m
    memory: 192Mi

leader:
  enabled: false

config:
  arena:
    enabled: false
  redMetrics:
    enabled: false
  hotExport:
    enabled: false
  extraToml: |
    [logs]
    enabled = false

    [cardinality]
    enabled = false
YAML

helm install hallow "${CHART_DIR}" -n "${K8S_NS}" -f "${WORK_DIR}/hallow-values.yaml"
helm install hallow-gw "${CHART_DIR}" -n "${K8S_NS}" -f "${WORK_DIR}/hallow-gw-values.yaml"

if ! kubectl -n "${K8S_NS}" rollout status statefulset/hallow-hallow-leader --timeout=120s; then
  dump_diagnostics; exit 1
fi
if ! kubectl -n "${K8S_NS}" rollout status daemonset/hallow-hallow --timeout=120s; then
  dump_diagnostics; exit 1
fi
if ! kubectl -n "${K8S_NS}" rollout status deployment/hallow-gw-hallow --timeout=120s; then
  dump_diagnostics; exit 1
fi

kubectl -n "${K8S_NS}" get pods -o wide

# ------------------------------------------------------------------------------
# [6/7] Prove Checks A, B, C (CRI Logs + PII, K8s Prom SD, K8s Events via RBAC)
# ------------------------------------------------------------------------------
echo "==> [6/7] Verifying live CRI pod logs + PII masking, K8s Prom SD & K8s Events..."

# Emit an explicit real K8s Event in hallow-e2e alongside pod startup events
kubectl -n "${K8S_NS}" apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Event
metadata:
  name: hallow-e2e-probe-event
  namespace: ${K8S_NS}
involvedObject:
  apiVersion: v1
  kind: Pod
  name: demo-checkout-pod
  namespace: ${K8S_NS}
reason: HallowE2EProbe
message: "Live Kubernetes event verification probe"
type: Normal
count: 1
source:
  component: hallow-e2e-runner
YAML

SINK_STATS=""
WORKER_METRICS=""
for i in $(seq 1 40); do
  SINK_STATS="$(kubectl -n "${K8S_NS}" exec deploy/sink -- python3 -c 'import urllib.request; print(urllib.request.urlopen("http://127.0.0.1:19080/stats", timeout=5).read().decode())')"
  WORKER_METRICS="$(kubectl -n "${K8S_NS}" exec deploy/sink -- python3 -c "import urllib.request; print(urllib.request.urlopen('http://hallow-hallow.${K8S_NS}.svc.cluster.local:9090/metrics', timeout=5).read().decode())" 2>/dev/null || true)"
  READY_ABC="$(python3 - "${SINK_STATS}" "${WORKER_METRICS}" <<'PY'
import json, re, sys
st = json.loads(sys.argv[1])
m = sys.argv[2]
def metric_val(name):
    mm = re.search(rf"^{re.escape(name)}(?:\{{[^}}]*\}})?\s+([0-9eE.+-]+)", m, re.M)
    return float(mm.group(1)) if mm else 0.0
k8s_emit = metric_val("hallow_edge_k8s_events_emitted_total")
ok = (
    st.get("cri_demo_logs", 0) >= 3
    and st.get("demo_metric_hits", 0) >= 1
    and "demo-checkout-pod" in st.get("demo_metric_pod_names", [])
    and st.get("k8s_event_logs", 0) >= 1
    and k8s_emit >= 1
)
print("OK" if ok else "WAIT")
PY
)"
  if [[ "${READY_ABC}" == "OK" ]]; then
    break
  fi
  sleep 1
done

if ! python3 - "${SINK_STATS}" "${WORKER_METRICS}" <<'PY'
import json, re, sys

st = json.loads(sys.argv[1])
m = sys.argv[2]

def metric_val(pattern):
    mm = re.search(rf"^{pattern}\s+([0-9eE.+-]+)", m, re.M)
    return float(mm.group(1)) if mm else 0.0

cri_unwrapped = int(metric_val(r"hallow_edge_container_logs_unwrapped_total"))
prom_k8s_targets = int(metric_val(r"hallow_source_prometheus_scrape_k8s_targets_discovered"))
prom_ok = int(metric_val(r'hallow_source_prometheus_scrape_scrapes_total\{result="ok"\}'))
k8s_events_emitted = int(metric_val(r"hallow_edge_k8s_events_emitted_total"))

print(f"    [Check A] CRI pod logs: cri_demo_logs={st['cri_demo_logs']}, masked={st['masked_cri_demo_logs']}, raw_pii_leaks={st['raw_pii_leaks']}, worker_cri_unwrapped={cri_unwrapped}")
if st.get("sample_cri_log"):
    print(f"              sample_cri_body={st['sample_cri_log']['body']!r}")
    k8s_attrs = {k: v for k, v in st["sample_cri_log"]["attrs"].items() if k.startswith("k8s.")}
    print(f"              sample_cri_k8s_attrs={k8s_attrs}")
print(f"    [Check B] K8s Prom SD: demo_metric_hits={st['demo_metric_hits']}, value={st['demo_metric_value']}, pods={st['demo_metric_pod_names']}, k8s_targets={prom_k8s_targets}, scrapes_ok={prom_ok}")
print(f"    [Check C] K8s Events:  sink_k8s_events={st['k8s_event_logs']}, worker_k8s_events_emitted={k8s_events_emitted}")
if st.get("sample_k8s_event"):
    ev_svc = st["sample_k8s_event"]["attrs"].get("service.name", "k8s-events")
    print(f"              sample_event=[{ev_svc}] {st['sample_k8s_event']['body']!r}")

assert st["cri_demo_logs"] >= 3, f"expected >= 3 CRI demo logs, got {st}"
assert st["masked_cri_demo_logs"] == st["cri_demo_logs"], f"expected all CRI logs masked, got {st}"
assert st["raw_pii_leaks"] == 0, f"PII LEAK DETECTED: {st}"
assert cri_unwrapped >= 1, f"expected worker cri_unwrapped >= 1, got {cri_unwrapped}"
assert st["demo_metric_hits"] >= 1, f"expected >= 1 scraped hallow_k8s_demo_requests_total, got {st}"
assert st["demo_metric_value"] == 42.0, f"expected metric value 42.0, got {st['demo_metric_value']}"
assert "demo-checkout-pod" in st["demo_metric_pod_names"], f"missing demo-checkout-pod label: {st}"
assert prom_k8s_targets >= 1 and prom_ok >= 1, f"prom SD metrics not healthy: targets={prom_k8s_targets}, ok={prom_ok}"
assert st["k8s_event_logs"] >= 1, f"expected >= 1 K8s event delivered to sink, got {st}"
assert k8s_events_emitted >= 1, f"expected hallow_edge_k8s_events_emitted_total >= 1, got {k8s_events_emitted}"
PY
then
  dump_diagnostics
  exit 1
fi

HOT_WARN_COUNT="$(kubectl -n "${K8S_NS}" logs daemonset/hallow-hallow 2>/dev/null | grep -c "hot_export_failed" || true)"
echo "    [Helm cfg] Edge worker hot_export_failed warnings: ${HOT_WARN_COUNT} (expected 0)"
[[ "${HOT_WARN_COUNT}" -eq 0 ]] || { echo "FAIL: unexpected hot_export_failed warnings" >&2; dump_diagnostics; exit 1; }

# ------------------------------------------------------------------------------
# [7/7] Prove Check D (Live HA Leader SIGKILL Chaos Failover + 2/2 Workers Reconnect)
# ------------------------------------------------------------------------------
echo "==> [7/7] Running Live HA Leader SIGKILL Chaos Failover test..."

HEADLESS_SVC="hallow-hallow-leader-headless.${K8S_NS}.svc.cluster.local"
LEADER0_URL="http://hallow-hallow-leader-0.${HEADLESS_SVC}:9095"
LEADER1_URL="http://hallow-hallow-leader-1.${HEADLESS_SVC}:9095"
# The chart made the keys. Nobody gets in without one.
LEADER_TOKEN="$(kubectl -n "${K8S_NS}" get secret hallow-hallow-leader -o jsonpath='{.data.admin-token}' | base64 -d)"
NO_KEY="$(kubectl -n "${K8S_NS}" exec deploy/sink -- python3 -c "
import urllib.request, urllib.error
try:
    print(urllib.request.urlopen('${LEADER0_URL}/api/v1/workers', timeout=5).status)
except urllib.error.HTTPError as e:
    print(e.code)")"
[[ "${NO_KEY}" == "401" ]] || { echo "FAIL: the leader answered ${NO_KEY} to a request without a key" >&2; dump_diagnostics; exit 1; }
echo "    A request without a key is refused (401)"

# Wait for 1 Active + 1 Standby and 2/2 connected fleet workers before chaos
PRE_CHAOS_INFO="$(kubectl -n "${K8S_NS}" exec -i deploy/sink -- python3 - "${LEADER0_URL}" "${LEADER1_URL}" "${LEADER_TOKEN}" <<'PY'
import json, sys, time, urllib.request

u0, u1, token = sys.argv[1:4]

def get_json(url):
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(req, timeout=3) as r:
        return json.loads(r.read().decode("utf-8"))

last_err = ""
for _ in range(60):
    try:
        s0 = get_json(f"{u0}/api/v1/ha/status")
        s1 = get_json(f"{u1}/api/v1/ha/status")
    except Exception as e:
        last_err = f"ha/status fetch error: {e}"
        time.sleep(0.5)
        continue
    roles = {s0.get("role"), s1.get("role")}
    if roles == {"active", "standby"}:
        active_pod, active_url, active_st = (
            ("hallow-hallow-leader-0", u0, s0)
            if s0.get("role") == "active"
            else ("hallow-hallow-leader-1", u1, s1)
        )
        standby_pod, standby_url = (
            ("hallow-hallow-leader-1", u1)
            if active_pod == "hallow-hallow-leader-0"
            else ("hallow-hallow-leader-0", u0)
        )
        try:
            workers_resp = get_json(f"{active_url}/api/v1/workers")
            workers = workers_resp if isinstance(workers_resp, list) else workers_resp.get("workers", [])
            wids = sorted({w.get("worker_id", "") for w in workers if w.get("worker_id")})
        except Exception as e:
            last_err = f"workers fetch error: {e}"
            wids = []
        if len(wids) >= 2:
            print(json.dumps({
                "active_pod": active_pod,
                "active_url": active_url,
                "standby_pod": standby_pod,
                "standby_url": standby_url,
                "epoch": active_st.get("epoch", 0),
                "leader_url": active_st.get("leader_url", ""),
                "workers": wids,
            }))
            sys.exit(0)
        last_err = f"waiting for 2 workers: active={active_pod} epoch={active_st.get('epoch')} workers={wids}"
    else:
        last_err = f"waiting for active+standby: s0={s0} s1={s1}"
    time.sleep(0.5)

print(f"ERROR: HA leaders or 2/2 fleet workers did not converge before chaos ({last_err})", file=sys.stderr)
sys.exit(1)
PY
)" || { dump_diagnostics; exit 1; }

ACTIVE_POD="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["active_pod"])' "${PRE_CHAOS_INFO}")"
STANDBY_POD="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["standby_pod"])' "${PRE_CHAOS_INFO}")"
STANDBY_URL="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["standby_url"])' "${PRE_CHAOS_INFO}")"
PRE_EPOCH="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["epoch"])' "${PRE_CHAOS_INFO}")"
PRE_WORKERS="$(python3 -c 'import json,sys; print(",".join(json.loads(sys.argv[1])["workers"]))' "${PRE_CHAOS_INFO}")"

echo "    Pre-chaos HA state: active=${ACTIVE_POD} (epoch=${PRE_EPOCH}), standby=${STANDBY_POD}, workers=[${PRE_WORKERS}]"
echo "    Executing SIGKILL chaos: kubectl -n ${K8S_NS} delete pod ${ACTIVE_POD} --force --grace-period=0"

CHAOS_RESULT="$(python3 - "${K8S_NS}" "${ACTIVE_POD}" "${STANDBY_URL}" "${PRE_EPOCH}" "${LEADER_TOKEN}" <<'PY'
import json, subprocess, sys, time

ns, active_pod, standby_url, pre_epoch = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])
token = sys.argv[5]

# Start in-cluster watcher FIRST so kubectl exec startup latency is excluded,
# then fire SIGKILL delete and measure true end-to-end wall-clock ms from delete -> promotion!
poll_code = f"""
import json, sys, time, urllib.request
url = {standby_url!r}
pre_epoch = {pre_epoch}
print("WATCHER_READY", flush=True)
t_start = time.monotonic()
new_epoch = 0
while time.monotonic() - t_start < 20.0:
    try:
        with urllib.request.urlopen(url + "/api/v1/ha/status", timeout=1) as r:
            st = json.loads(r.read().decode("utf-8"))
        if st.get("role") == "active" and int(st.get("epoch", 0)) >= pre_epoch + 1:
            new_epoch = int(st["epoch"])
            print(f"PROMOTED {{new_epoch}}", flush=True)
            break
    except Exception:
        pass
    time.sleep(0.05)
else:
    print("TIMEOUT_PROMOTE", flush=True)
    sys.exit(1)

wids = []
while time.monotonic() - t_start < 25.0:
    try:
        req = urllib.request.Request(url + "/api/v1/workers", headers={{"Authorization": "Bearer {token}"}})
        with urllib.request.urlopen(req, timeout=1) as r:
            wr = json.loads(r.read().decode("utf-8"))
        ws = wr if isinstance(wr, list) else wr.get("workers", [])
        wids = sorted({{w.get("worker_id", "") for w in ws if w.get("worker_id")}})
        if len(wids) >= 2:
            print("RECONNECTED " + json.dumps(wids), flush=True)
            sys.exit(0)
    except Exception:
        pass
    time.sleep(0.1)

print("TIMEOUT_RECONNECT " + json.dumps(wids), flush=True)
sys.exit(1)
"""

watcher = subprocess.Popen(
    ["kubectl", "-n", ns, "exec", "deploy/sink", "--", "python3", "-u", "-c", poll_code],
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    text=True,
    bufsize=1,
)

ready_line = watcher.stdout.readline().strip()
if ready_line != "WATCHER_READY":
    err = watcher.stderr.read()
    print(f"watcher failed to start: {ready_line!r} stderr={err}", file=sys.stderr)
    watcher.kill()
    sys.exit(1)

t0 = time.monotonic()
subprocess.run(
    ["kubectl", "-n", ns, "delete", "pod", active_pod, "--force", "--grace-period=0"],
    check=True,
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
)

promoted_line = watcher.stdout.readline().strip()
failover_ms = round((time.monotonic() - t0) * 1000.0, 1)
if not promoted_line.startswith("PROMOTED "):
    err = watcher.stderr.read()
    print(f"standby failed to promote: {promoted_line!r} stderr={err}", file=sys.stderr)
    watcher.wait(timeout=5)
    sys.exit(1)
new_epoch = int(promoted_line.split()[1])

reconn_line = watcher.stdout.readline().strip()
reconnect_ms = round((time.monotonic() - t0) * 1000.0, 1)
watcher.wait(timeout=10)
if not reconn_line.startswith("RECONNECTED "):
    err = watcher.stderr.read()
    print(f"workers failed to reconnect: {reconn_line!r} stderr={err}", file=sys.stderr)
    sys.exit(1)
workers = json.loads(reconn_line.split(" ", 1)[1])

print(json.dumps({
    "total_failover_ms": failover_ms,
    "total_reconnect_ms": reconnect_ms,
    "new_epoch": new_epoch,
    "workers": workers,
}))
PY
)" || { dump_diagnostics; exit 1; }

if ! python3 - "${CHAOS_RESULT}" "${STANDBY_POD}" "${PRE_EPOCH}" <<'PY'
import json, sys
res = json.loads(sys.argv[1])
new_active = sys.argv[2]
pre_epoch = int(sys.argv[3])
failover_ms = res["total_failover_ms"]
reconnect_ms = res["total_reconnect_ms"]
new_epoch = res["new_epoch"]
workers = res["workers"]

print(f"    [Check D] HA Failover: promoted={new_active}, epoch={pre_epoch}->{new_epoch}, failover_ms={failover_ms} ms, workers_reconnected={len(workers)}/2 ({workers}), reconnect_ms={reconnect_ms} ms")
assert new_epoch >= pre_epoch + 1, f"expected epoch >= {pre_epoch + 1}, got {new_epoch}"
assert failover_ms < 10000.0, f"HA failover exceeded 10,000 ms budget: {failover_ms} ms"
assert len(workers) >= 2, f"expected 2/2 fleet workers reconnected, got {workers}"
PY
then
  dump_diagnostics
  exit 1
fi

# Verify StatefulSet self-heals the killed leader pod back to Ready as Standby
kubectl -n "${K8S_NS}" wait --for=condition=Ready "pod/${ACTIVE_POD}" --timeout=120s >/dev/null
HEALED_ROLE="$(kubectl -n "${K8S_NS}" exec -i deploy/sink -- python3 - "http://${ACTIVE_POD}.${HEADLESS_SVC}:9095/api/v1/ha/status" <<'PY'
import json, sys, time, urllib.request
url = sys.argv[1]
last_err = ""
for _ in range(30):
    try:
        with urllib.request.urlopen(url, timeout=2) as r:
            st = json.loads(r.read().decode("utf-8"))
        role = st.get("role", "")
        if role == "standby":
            print(role)
            sys.exit(0)
        last_err = f"role={role} epoch={st.get('epoch')}"
    except Exception as e:
        last_err = str(e)
    time.sleep(0.5)
print(f"ERROR: healed pod did not report standby ({last_err})", file=sys.stderr)
sys.exit(1)
PY
)" || { dump_diagnostics; exit 1; }
echo "    Self-healed killed pod ${ACTIVE_POD}: role=${HEALED_ROLE}"
[[ "${HEALED_ROLE}" == "standby" ]] || { echo "FAIL: healed pod ${ACTIVE_POD} expected standby, got ${HEALED_ROLE}" >&2; dump_diagnostics; exit 1; }

echo "=============================================================================="
echo " LIVE KUBERNETES HELM & HA CHAOS E2E: 100% PASS!"
echo "=============================================================================="
