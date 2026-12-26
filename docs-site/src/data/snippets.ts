export interface InstallTab {
  id: string;
  label: string;
  lang: 'sh' | 'powershell';
  filename: string;
  note: string;
  code: string;
}

export const SCHEMA_URL = 'https://surya-koritala.github.io/Hallow/schema/hallow-config.schema.json';
export const REPO_URL = 'https://github.com/surya-koritala/Hallow';
export const RELEASES_URL = 'https://github.com/surya-koritala/Hallow/releases';

export const INSTALL_TABS: InstallTab[] = [
  {
    id: 'binary',
    label: 'Binary',
    lang: 'sh',
    filename: 'Linux (amd64/arm64) · macOS (arm64)',
    note: 'Downloads the prebuilt single binary (~21 MiB), verifies its SHA-256 checksum, and installs into /usr/local/bin.',
    code: `curl -fsSL https://raw.githubusercontent.com/surya-koritala/Hallow/main/scripts/install.sh | sh

# Verify installed binary, crypto provider, and transport backend
hallow version`,
  },
  {
    id: 'deb',
    label: 'Debian / Ubuntu',
    lang: 'sh',
    filename: 'Ubuntu 22.04+ · Debian 12+ (amd64 / arm64)',
    note: 'Installs the signed .deb package with a hardened systemd unit and default /etc/hallow/hallow.toml.',
    code: `ARCH="$(dpkg --print-architecture)"
VER="0.27.0"
curl -fsSLO "https://github.com/surya-koritala/Hallow/releases/download/v\${VER}/hallow_\${VER}_\${ARCH}.deb"
sudo dpkg -i "hallow_\${VER}_\${ARCH}.deb"
hallow version`,
  },
  {
    id: 'rpm',
    label: 'RHEL / Rocky',
    lang: 'sh',
    filename: 'RHEL 9 · Rocky 9 · Amazon Linux 2023 (x86_64 / aarch64)',
    note: 'Installs the .rpm package with systemd unit (/usr/lib/systemd/system/hallow.service) and /etc/hallow/hallow.toml.',
    code: `ARCH="$(uname -m)"
VER="0.27.0"
curl -fsSLO "https://github.com/surya-koritala/Hallow/releases/download/v\${VER}/hallow-\${VER}.\${ARCH}.rpm"
sudo dnf install -y "./hallow-\${VER}.\${ARCH}.rpm"
hallow version`,
  },
  {
    id: 'homebrew',
    label: 'Homebrew',
    lang: 'sh',
    filename: 'macOS Apple Silicon · Linuxbrew',
    note: 'Every tagged release publishes a SHA-256-verified hallow.rb formula directly in GitHub Releases.',
    code: `curl -fsSLO https://github.com/surya-koritala/Hallow/releases/latest/download/hallow.rb
brew install --formula ./hallow.rb
hallow version`,
  },
  {
    id: 'docker',
    label: 'Docker',
    lang: 'sh',
    filename: 'Multi-arch ~35 MB OCI image (amd64 + arm64)',
    note: 'Zero shell, zero package manager, non-root Distroless container published to GHCR.',
    code: `docker run --rm \\
  -p 4317:4317 -p 4318:4318 -p 9090:9090 \\
  -v "$(pwd)/hallow.toml:/etc/hallow/hallow.toml:ro" \\
  ghcr.io/surya-koritala/hallow:latest \\
  run -c /etc/hallow/hallow.toml`,
  },
  {
    id: 'helm',
    label: 'Helm OCI',
    lang: 'sh',
    filename: 'Umbrella stack: Workers + HA Leader + HPA + ServiceMonitor',
    note: 'Pulls the signed OCI Helm chart from GHCR with optional Active-Standby HA Leader StatefulSet.',
    code: `helm install hallow oci://ghcr.io/surya-koritala/charts/hallow \\
  --namespace observability --create-namespace \\
  --set config.hotExport.endpoint=http://tempo:4317 \\
  --set config.coldTap.enabled=true \\
  --set config.coldTap.destination=s3://your-bucket/hallow \\
  --set leader.enabled=true \\
  --set leader.replicaCount=2 \\
  --set leader.ha.enabled=true \\
  --set leader.ha.storeUri=s3://your-bucket/hallow-ha`,
  },
  {
    id: 'windows',
    label: 'Windows',
    lang: 'powershell',
    filename: 'Windows x86_64 (includes native binary .evtx tailer)',
    note: 'Native x86_64 release archive with native Rust binary .evtx + WEF ingestion.',
    code: `Invoke-WebRequest \`
  -Uri "https://github.com/surya-koritala/Hallow/releases/latest/download/hallow-windows-amd64.zip" \`
  -OutFile "hallow-windows-amd64.zip"
Expand-Archive -Path "hallow-windows-amd64.zip" -DestinationPath "C:\\Program Files\\Hallow" -Force
& "C:\\Program Files\\Hallow\\hallow.exe" version`,
  },
];

export const REF_COLD_TAP_TOML = `[cold_tap]
enabled = true
destination = "s3://telemetry-lake/hallow"
# Masks PII by default across logs, traces, and metrics (including raw_otlp_* columns).
# Setting archive_raw = true is an explicit opt-in that stores unmasked telemetry and logs a startup warning.
archive_raw = false
# "block" (default) applies backpressure to HTTP/gRPC/TCP senders when the archive queue is full.
# Set "drop" to drop excess batches with rate-limited error logs and hallow_cold_tap_dropped_events_total.
on_backpressure = "block"
# Local disk spool for failed S3/GCS/Azure uploads (replayed automatically on tick and restart).
spool_dir = "/var/lib/hallow/cold-spool"
spool_max_bytes = "2GiB"`;

export const FIRST_THREE_COMMANDS = `# 1. Preflight check config schema, cgroup memory budget, /tmp tmpfs hazards, RLIMIT_NOFILE, and TLS
hallow doctor -c hallow.toml

# 2. Run standalone telemetry router (OTLP :4317/:4318 + embedded Web Console on :9090)
hallow run -c hallow.toml

# 3. Or run an Active-Standby HA Fleet Leader (Web Console on :9095, S3 CAS failover < 5s)
hallow leader \\
  --bind 0.0.0.0:9095 \\
  --ha-store-uri s3://your-bucket/hallow-ha \\
  --ha-advertise-url https://leader-0.internal:9095`;

export const CRIBL_BEFORE_YAML = `# Cribl Stream — pipeline.yml (Node.js V8 functions)
id: security_logs_optimize
conf:
  output: default
  functions:
    - id: serde
      filter: "true"
      conf:
        mode: extract
        type: json
        srcField: _raw
    - id: drop
      filter: 'eventName && /^(Describe|List|Get)/.test(eventName)'
      conf: {}
    - id: mask
      filter: "true"
      conf:
        fields: ["_raw", "userEmail", "cardNumber"]
        rules:
          - matchRegex: '/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}/g'
            replaceExpr: "'[REDACTED:EMAIL]'"
          - matchRegex: '/\\b\\d{4}[- ]?\\d{4}[- ]?\\d{4}[- ]?\\d{4}\\b/g'
            replaceExpr: "'[REDACTED:CC]'"
    - id: eval
      filter: "true"
      conf:
        add:
          - name: is_high_sev
            value: 'severity >= 17 || status >= 500'
          - name: src_ip
            value: 'sourceIPAddress'
        remove: ["userAgent", "requestID", "eventID"]`;

export const CRIBL_AFTER_TOML = `#:schema https://surya-koritala.github.io/Hallow/schema/hallow-config.schema.json
# Hallow — compiled zero-alloc bytecode + single-pass PII DFA + Hallow-QL

[pii]
enabled = true
default_action = "mask" # or "sha256_hash" | "ff1_encrypt" | "drop_field"
detect_email = true
detect_credit_card = true
detect_aws_key = true

[pipelines]
enabled = true

[[pipelines.routes]]
name = "security-logs-optimize"
filter = "true"
pipeline = "security_trim"
output = "siem_hot"
final_route = true

[[pipelines.pipelines]]
name = "security_trim"
steps = [
  { type = "parse_json" },
  { type = "filter", expr = '!(eventName starts_with "Describe" || eventName starts_with "List" || eventName starts_with "Get")', drop_on_false = true },
  { type = "redact_pii" },
  { type = "eval", field = "is_high_sev", expr = "severity >= 17 || status >= 500" },
  { type = "rename", from = "sourceIPAddress", to = "src_ip" },
  { type = "drop_fields", fields = ["userAgent", "requestID", "eventID"] },
  { type = "normalize_schema", schema = "ocsf" },
  { type = "serialize_json" }
]`;

export const VECTOR_MIGRATE_CMD = `# 1. Automatically convert vector.toml sources, VRL remaps, buffers, and sinks
hallow migrate --from vector vector.toml -o hallow.toml

# 2. Strictly verify generated TOML against Hallow's schema (deny_unknown_fields)
hallow validate -c hallow.toml

# 3. Verify host cgroup memory budget, WAL paths, and file descriptor limits
hallow doctor -c hallow.toml`;

export const VECTOR_BEFORE_TOML = `# Vector — vector.toml
[sources.syslog_in]
type = "syslog"
address = "0.0.0.0:6514"
mode = "tcp"

[sources.hec_in]
type = "splunk_hec"
address = "0.0.0.0:8088"
valid_tokens = ["\${HEC_TOKEN}"]

[transforms.mask_logs]
type = "remap"
inputs = ["syslog_in", "hec_in"]
source = '''
if exists(.message) {
  msg = string!(.message)
  msg = replace(msg, r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}', "[REDACTED:EMAIL]")
  msg = replace(msg, r'\\b\\d{4}[- ]?\\d{4}[- ]?\\d{4}[- ]?\\d{4}\\b', "[REDACTED:CC]")
  .message = msg
}
.is_err = to_int!(.severity_number ?? 0) >= 17
'''

[sinks.clickhouse_out]
type = "clickhouse"
inputs = ["mask_logs"]
endpoint = "http://clickhouse:8123"
database = "default"
table = "hallow_logs"
compression = "gzip"
buffer.type = "disk"
buffer.max_size = 4294967296`;

export const VECTOR_AFTER_TOML = `#:schema https://surya-koritala.github.io/Hallow/schema/hallow-config.schema.json
# Hallow — single-pass PII DFA + native ClickHouse RowBinary + SIGKILL-safe FIFO WAL

[pii]
enabled = true
default_action = "mask"
detect_email = true
detect_credit_card = true

[sources.syslog]
enabled = true
udp_addr = ""
tcp_addr = "0.0.0.0:6514"

[sources.http]
enabled = true
addr = "0.0.0.0:8088"
splunk_hec_token_env = "HEC_TOKEN"

[pipelines]
enabled = true

[[pipelines.routes]]
name = "mask_and_tag"
filter = "true"
pipeline = "main_pipe"

[[pipelines.pipelines]]
name = "main_pipe"
steps = [
  { type = "redact_pii" },
  { type = "eval", field = "is_err", expr = "severity >= 17" }
]

[destinations]
enabled = true

[[destinations.destinations]]
name = "clickhouse_out"
kind = "clickhouse"
endpoint = "http://clickhouse:8123"
database = "default"
table = "hallow_logs"
format = "row_binary" # native LEB128 — 49.4% less egress wire bytes vs JSON
compression = "gzip"
max_queue_bytes = 33554432
wal_mode = "on_backpressure"
wal_dir = "/var/lib/hallow/wal-clickhouse"
wal_max_bytes = "4GiB"
wal_sync_mode = "fsync"
circuit_breaker_failures = 5
circuit_breaker_cooldown_ms = 5000

[[destinations.routes]]
name = "all_logs"
match_signal = "logs"
match_service = "*"
targets = ["clickhouse_out"]
pool_mode = "fanout"
final_route = true`;

export const VSCODE_SCHEMA_DIRECTIVE = `#:schema https://surya-koritala.github.io/Hallow/schema/hallow-config.schema.json

[ingress]
grpc_addr = "0.0.0.0:4317"
http_addr = "0.0.0.0:4318"
admin_addr = "0.0.0.0:9090"`;

export const VSCODE_SETTINGS_JSON = `{
  "evenBetterToml.schema.associations": {
    ".*hallow.*\\\\.toml$": "https://surya-koritala.github.io/Hallow/schema/hallow-config.schema.json"
  }
}`;

export const REF_DESTINATIONS_WAL_TOML = `[destinations]
enabled = true

[[destinations.destinations]]
name = "clickhouse_primary"
kind = "clickhouse"
endpoint = "https://clickhouse.internal:8443"
database = "observability"
table = "hallow_logs"
format = "row_binary"          # "row_binary" (LEB128) or "json_each_row"
compression = "gzip"           # "none" | "gzip" | "zstd" | "snappy"
token_env = "CLICKHOUSE_TOKEN" # supports env://, file://, vault://, aws-sm://, aws-kms://, k8s-secret://
concurrency = 8
queue_capacity = 1024
max_queue_bytes = 33554432     # 32 MiB integer byte cap isolating slow sinks
on_backpressure = "block"      # "block" (push back on senders) | "drop"

# Per-destination persistent CRC-32 FIFO disk buffer (survives vendor outages & SIGKILL)
wal_mode = "on_backpressure"   # "off" | "on_backpressure" | "always"
wal_dir = "/var/lib/hallow/wal-clickhouse" # NEVER use /tmp (tmpfs) in containers
wal_max_bytes = "4GiB"         # hard disk cap (64KiB..=64GiB)
wal_segment_bytes = "16MiB"
wal_sync_mode = "fsync"        # "fsync" (sync_data per append) | "relaxed"
wal_drain_max_bps = 104857600  # 100 MiB/s paced backlog drain (0 = unlimited)

# Lock-free Closed / Open / HalfOpen circuit breaker
circuit_breaker_failures = 5
circuit_breaker_cooldown_ms = 5000
dlq_uri = "s3://your-telemetry-lake/dlq"

[[destinations.routes]]
name = "fanout_logs"
match_signal = "logs"
match_service = "*"
targets = ["clickhouse_primary"]
pool_mode = "fanout"           # "fanout" | "weighted" | "failover"
final_route = true`;

export const REF_HA_LEADER_TOML = `# leader.toml — Active-Standby HA Fleet Leader (run 2+ replicas)
bind_addr = "0.0.0.0:9095"
data_dir = "/var/lib/hallow/leader-state"
signing_secret_env = "HALLOW_BUNDLE_SIGNING_SECRET"

[ha]
enabled = true
store_uri = "s3://your-telemetry-bucket/hallow-ha" # s3:// | gs:// | az:// | file://
region = "us-east-2"
node_id = "leader-0"                              # or set HALLOW_HA_NODE_ID / POD_NAME
advertise_url = "https://leader-0.internal:9095"  # used for Standby HTTP 307 redirects
lease_ttl_ms = 4000                               # 1000..=60000 ms (failover < 5s)
renew_interval_ms = 1000                          # 200..=lease_ttl_ms/2

# ---------------------------------------------------------------------------
# Worker hallow.toml — multi-leader automatic failover list
# ---------------------------------------------------------------------------
# [control_plane]
# enabled = true
# leader_url = "https://leader-0.internal:9095"
# leader_urls = [
#   "https://leader-0.internal:9095",
#   "https://leader-1.internal:9095"
# ]
# worker_group = "prod-us-east"
# worker_id = "worker-01"
# auth_token_env = "HALLOW_LEADER_TOKEN"
# signing_secret_env = "HALLOW_BUNDLE_SIGNING_SECRET"
# heartbeat_interval_ms = 2000`;

export const REF_IO_URING_TOML = `# Optional Linux io_uring registered-buffer transport
# Requires Linux build compiled with: cargo build --release --features io-uring
# Verify active backend with: hallow version && hallow doctor -c hallow.toml

[io_uring]
enabled = true
ring_entries = 256         # power of two in 16..=32768
fixed_buffer_count = 64    # 1..=1024 kernel-registered IORING_REGISTER_BUFFERS slots
fixed_buffer_bytes = 65536 # 64 KiB per fixed buffer (4 MiB total locked RAM)
sqpoll = false             # set true only with CAP_SYS_NICE / tuned kernel polling
max_line_bytes = 65536     # max TCP framed line length (64..=16_777_216)`;
