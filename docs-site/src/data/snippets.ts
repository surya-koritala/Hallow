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
    note: 'Downloads the prebuilt single binary (a 13 MB download), verifies its SHA-256 checksum, and installs into /usr/local/bin.',
    code: `curl -fsSL https://hallow.to/install.sh | sh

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
VER="$(curl -fsSLo /dev/null -w '%{url_effective}' https://github.com/surya-koritala/Hallow/releases/latest | sed 's|.*/v||')"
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
VER="$(curl -fsSLo /dev/null -w '%{url_effective}' https://github.com/surya-koritala/Hallow/releases/latest | sed 's|.*/v||')"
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
    filename: 'OCI image for amd64 and arm64',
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
    filename: 'Windows x86_64 (live Windows Event Log & binary .evtx)',
    note: 'Native x86_64 release archive that subscribes live to Windows Event Log channels and reads .evtx files and WEF.',
    code: `Invoke-WebRequest \`
  -Uri "https://github.com/surya-koritala/Hallow/releases/latest/download/hallow-windows-amd64.zip" \`
  -OutFile "hallow-windows-amd64.zip"
Expand-Archive -Path "hallow-windows-amd64.zip" -DestinationPath "C:\\Program Files\\Hallow" -Force
& "C:\\Program Files\\Hallow\\hallow.exe" version`,
  },
];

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

export const CRIBL_MIGRATE_CMD = `# The settings of a worker group: inputs.yml, outputs.yml, pipelines/
hallow migrate --from cribl /opt/cribl/groups/default/local/cribl -o hallow.toml
hallow validate -c hallow.toml`;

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
# Hallow — single-pass PII DFA + native ClickHouse RowBinary + crash-safe disk buffer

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
token_env = "CLICKHOUSE_TOKEN" # the name of a variable; token = "aws-sm://..." reads a secret store
concurrency = 0                # requests at a time; 0 adapts to the destination, 1 keeps the order
queue_capacity = 1024
max_queue_bytes = 33554432     # 32 MiB integer byte cap isolating slow sinks
on_backpressure = "block"      # "block" (lossless) | "drop"

# Disk buffer of this destination (survives its outages and a crash of Hallow)
wal_mode = "on_backpressure"   # "off" | "on_backpressure" | "always"
wal_dir = "/var/lib/hallow/wal-clickhouse" # optional; never /tmp (tmpfs) in containers
wal_max_bytes = "4GiB"         # hard disk cap (64KiB..=64GiB)
wal_segment_bytes = "16MiB"
wal_sync_mode = "fsync"        # "fsync" (survives a crash of the machine) | "relaxed"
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

export const REF_SIGN_IN_TOML = `# leader.toml: people sign in with the company login
[auth]
public_url = "https://hallow.example.com" # the address people open

[auth.oidc]                               # Okta, Entra ID, Google, Keycloak and others
name = "Okta"                             # text on the button
issuer = "https://example.okta.com"
client_id = "hallow"
client_secret = "vault://secret/data/hallow#oidc" # or client_secret_env
scopes = ["email", "profile", "groups"]

[[auth.oidc.roles]]                       # the first rule that fits counts, nobody else gets in
claim = "groups"
value = "platform-team"
role = "admin"

[[auth.oidc.roles]]
claim = "groups"
value = "payments"
role = "editor"                           # viewer | operator | editor | admin
groups = ["payments"]                     # they see only these worker groups

# With SAML instead:
# [auth.saml]
# metadata = "https://login.example.com/app/hallow/metadata" # or a file
# [[auth.saml.roles]]
# claim = "groups"
# value = "platform-team"
# role = "admin"`;

export const REF_ROUTES_TOML = `# A rule gives errors an output of their own.
[pipelines]
enabled = true

[[pipelines.routes]]
name = "errors"
filter = "severity >= 17"
pipeline = "as_it_is"
output = "errors"
final_route = false            # the rules after this one see them too

[[pipelines.pipelines]]
name = "as_it_is"

# Splunk gets the errors, ClickHouse gets everything.
[[destinations.routes]]
name = "errors_to_splunk"
match_output = "errors"
targets = ["splunk"]

# The lawyers' archive gets all logs of the payment services.
[[destinations.routes]]
name = "payments"
match_service = "pay*"
targets = ["s3_audit"]

[[destinations.routes]]
name = "everything"
targets = ["clickhouse"]`;

export const REF_LOG_TYPES_TOML = `[log_types]
enabled = true

# Only look for these. Without it, for all.
allow = ["nginx", "postgresql", "cisco-asa"]

# Your own types, one JSON file for each
definitions_dir = "/etc/hallow/log-types"

# Also write the fields with their OCSF names, for the types that have them
ocsf = false`;

export const REF_RULES_TOML = `[pipelines]
enabled = true

# Health checks go nowhere.
[[pipelines.routes]]
name = "health"
filter = 'body contains "/healthz"'
pipeline = "as_it_is"
output = "null"

# The lake gets a copy of every log, as it came.
[[pipelines.routes]]
name = "lake"
filter = "true"
pipeline = "as_it_is"
output = "lake"
copy = true

[[pipelines.routes]]
name = "web"
filter = 'hallow.source == "syslog" && !ends_with(host, ".test")'
pipeline = "web"

[[pipelines.pipelines]]
name = "as_it_is"

[[pipelines.pipelines]]
name = "web"
steps = [
  { type = "parse_json" },
  { type = "when", expr = "status >= 500", steps = [{ type = "set", field = "level", value = "error" }], otherwise = [{ type = "drop_fields", fields = ["headers"] }] },
]`;

export const REF_ONLY_NEW_TOML = `[cold_tap]                                # the full copy, it gets every log
enabled = true
destination = "s3://my-logs/archive"
spool_dir = "/var/lib/hallow/archive"

[[destinations.routes]]
name = "what_is_new"
match_signal = "logs"
targets = ["splunk"]
only_new = true

[logs]                                    # optional, these are the defaults
always_send_severity = 13                 # warnings and errors always go
quiet_after = "10m"                       # after 10 quiet minutes, a log is new again
always_send = [                           # never hold back logs that match one of these
  'service == "payments"',
]`;

export const REF_SIDECAR_SH = `helm upgrade --install hallow oci://ghcr.io/surya-koritala/charts/hallow \\
  --namespace observability --create-namespace \\
  --set sidecar.enabled=true

# then add this label to the pods of an app
#   labels:
#     hallow.to/sidecar: "true"`;

export const REF_SIDECAR_YAML = `# values.yaml
sidecar:
  enabled: true
  secretName: hallow-sidecar              # a Secret where the app is: its entries are variables
  configToml: |
    [pii]
    enabled = true

    [hot_export]
    enabled = false

    [destinations]
    enabled = true

    [[destinations.destinations]]
    name = "splunk"
    kind = "splunk_hec"
    endpoint = "https://splunk.example.com:8088/services/collector/event"
    token_env = "SPLUNK_TOKEN"

    [[destinations.routes]]
    name = "all"
    targets = ["splunk"]`;

export const REF_WINDOWS_EVENTS_TOML = `[sources.windows_events]
enabled = true
channels = ["Security", "System", "Application"]
query = "*"                               # or an XPath filter: "*[System[Level<=3]]"
read_existing = false                     # true: also the events that are there already
include_xml = false                       # true: also the XML of each event`;

export const REF_SEARCH_FIELDS_SH = `# where do most DNS requests go?
hallow search --source s3://my-logs/archive -q 'event_type=dns | stats count() by dest_ip | sort -count'

# all failed payments in Canada
hallow search --source file:///var/lib/hallow/cold -q 'status=500 country=CA'`;

export const REF_SAFE_CHANGES_TOML = `# settings of a worker group: they add to the file on each machine
[[destinations.destinations]]
name = "clickhouse"                       # a new name: machines send here too
kind = "clickhouse"
endpoint = "https://clickhouse.example.com:8443"

[[destinations.destinations]]
name = "splunk"                           # a name from the machine's own file: this one counts
enabled = false                           # and stops it
kind = "splunk_hec"
endpoint = "https://splunk.example.com:8088"`;

export const REF_JSON_LOGS_TOML = `[pipelines]
enabled = true

[[pipelines.routes]]
name = "json"
filter = 'body starts_with "{"'
pipeline = "json"

[[pipelines.pipelines]]
name = "json"
steps = [
  { type = "parse_json", as_log = true },        # message, level, time and service are those of the log
  # as_log = true, text = "event"                 # the message has another name
  # into = "app"                                  # or put the fields under app, such as app.user
]`;

export const REF_SHAPE_TOML = `[[destinations.destinations]]
name = "elastic"
kind = "elastic_bulk"
endpoint = "https://elastic.example.com:9200"
index = "logs-\${service}-\${time:%Y.%m.%d}"        # an index for each service and day
attributes_field = "."                          # all fields next to the text
names = { "host.name" = "host", severity = "level", "log.iostream" = "" }

[[destinations.destinations]]
name = "loki"
kind = "loki"
endpoint = "http://loki:3100"
labels = { app = "\${service}", namespace = "\${k8s.namespace.name}" }
attributes_field = "structured_metadata"        # needs Loki 3

[[destinations.destinations]]
name = "splunk"
kind = "splunk_hec"
endpoint = "https://splunk.example.com:8088"
token_env = "SPLUNK_HEC_TOKEN"
index = "main"
sourcetype = "nginx:access"                     # logs from Splunk keep theirs if you leave this out
source = "\${log.file.path}"
`;

export const REF_STORES_TOML = `[[destinations.destinations]]
name = "files"
kind = "object_storage"                       # one file for each batch: .../hour=05/<id>.json.gz
endpoint = "s3://my-logs/raw/\${service}"      # or gs://, az://, file:///var/log/out
region = "us-east-1"
compression = "gzip"
# storage_endpoint = "https://minio.example.com" # for MinIO, R2 and others that speak S3

[[destinations.destinations]]
name = "postgres"
kind = "postgres"
endpoint = "postgres://hallow@db.example.com:5432/logs"
password_env = "PGPASSWORD"
tls_enabled = true
table = "hallow_logs"

[[destinations.destinations]]
name = "redis"
kind = "redis"
endpoint = "redis://redis.example.com:6379/0" # rediss:// for TLS
password_env = "REDIS_PASSWORD"
topic = "logs:\${service}"
redis_type = "list"                           # or channel, stream

[[destinations.destinations]]
name = "queue"
kind = "sqs"
endpoint = "https://sqs.us-east-1.amazonaws.com/123456789012/logs"

[[destinations.destinations]]
name = "stream"
kind = "firehose"
region = "us-east-1"
topic = "logs-to-s3"                          # name of the Firehose stream`;

export const REF_SUMO_SENTINELONE_TOML = `[[destinations.destinations]]
name = "sumo_logs"
kind = "sumo_logic"                           # alias: sumologic (logs only)
endpoint = "https://collectors.us2.sumologic.com/receiver/v1/http/YOUR_SOURCE_CODE"
compression = "gzip"                          # default is gzip; set "none" to disable
extra_headers = { "X-Sumo-Category" = "prod/app", "X-Sumo-Name" = "hallow", "X-Sumo-Host" = "web-1" }

[[destinations.destinations]]
name = "sentinelone"
kind = "splunk_hec"
# Regions: us1, ca1, eu1, ap1, aps1, apse2
endpoint = "https://ingest.us1.sentinelone.net/services/collector/event"
auth_mode = "bearer"
token_env = "SENTINELONE_API_KEY"
compression = "gzip"
# SentinelOne drops any log that has a field named "logfile"; leave it out or rename it:
names = { logfile = "" }`;

export const REF_POSTGRES_SQL = `CREATE TABLE hallow_logs (
  timestamp       timestamptz NOT NULL,
  service         text,
  severity        text,
  severity_number smallint,
  body            text,
  attributes      jsonb
);
CREATE INDEX ON hallow_logs (timestamp);`;

export const REF_DATABRICKS_TOML = `[[destinations.destinations]]
name = "databricks"
kind = "databricks"
endpoint = "https://1234567890123456.zerobus.us-east-1.cloud.databricks.com"
table = "main.telemetry.hallow"            # writes to _otel_logs, _otel_spans and _otel_metrics
oauth_token_url = "https://dbc-example.cloud.databricks.com"
oauth_client_id = "your-service-principal-client-id"
oauth_client_secret_env = "DATABRICKS_CLIENT_SECRET"
compression = "gzip"                       # none or gzip`;

export const REF_ASSISTANT_JSON = `{
  "mcpServers": {
    "hallow": {
      "type": "http",
      "url": "https://hallow.example.com/mcp",
      "headers": { "Authorization": "Bearer YOUR_KEY" }
    }
  }
}`;

export const REF_SECRETS_TOML = `# hallow.toml or leader.toml
[secrets]
vault_addr = "https://vault.example.com:8200" # or the variable VAULT_ADDR
vault_role = "hallow"                         # signs in with the Kubernetes service account
# Outside Kubernetes, an app role or a token:
# vault_role_id = "..."
# vault_secret_id_env = "HALLOW_VAULT_SECRET_ID"
# vault_token_path = "/run/vault/token"

[[destinations.destinations]]
name = "splunk"
kind = "splunk_hec"
endpoint = "https://splunk.example.com:8088"
token = "vault://secret/data/hallow#splunk"`;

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
