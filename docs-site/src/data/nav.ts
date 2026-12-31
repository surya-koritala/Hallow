export type PageId =
  | 'quickstart'
  | 'cribl-migration'
  | 'vector-migration'
  | 'sizing-calculator'
  | 'reference'
  | 'proof';

export interface TocHeading {
  id: string;
  label: string;
}

export interface NavItem {
  id: PageId;
  group: string;
  title: string;
  shortTitle: string;
  description: string;
  hash: string;
  headings: TocHeading[];
}

export interface SearchEntry {
  id: string;
  page: PageId;
  anchor?: string;
  category: string;
  title: string;
  summary: string;
  keywords: string;
}

export const NAV_ITEMS: NavItem[] = [
  {
    id: 'quickstart',
    group: 'Getting Started',
    title: 'Quickstart & Install',
    shortTitle: 'Quickstart',
    description: 'Install Hallow in seconds and launch standalone or HA fleet routing.',
    hash: '#quickstart',
    headings: [
      { id: 'overview', label: '5-Second Overview' },
      { id: 'install', label: 'Install Hallow' },
      { id: 'first-commands', label: 'First 3 Commands' },
      { id: 'capabilities', label: 'Built-In Capabilities' },
    ],
  },
  {
    id: 'cribl-migration',
    group: 'Migration Guides',
    title: 'Cribl Stream → Hallow',
    shortTitle: 'From Cribl Stream',
    description: 'Concept mapping, AWS Graviton3 comparison, and side-by-side pipeline translation.',
    hash: '#cribl-migration',
    headings: [
      { id: 'cribl-cli', label: 'Move Your Settings' },
      { id: 'cribl-mapping', label: 'Concept Mapping' },
      { id: 'cribl-benchmarks', label: 'AWS Graviton3 Comparison' },
      { id: 'cribl-config', label: 'Pipeline Before & After' },
      { id: 'cribl-rollout', label: 'Zero-Downtime Rollout' },
    ],
  },
  {
    id: 'vector-migration',
    group: 'Migration Guides',
    title: 'Vector → Hallow',
    shortTitle: 'From Vector',
    description: 'Automated vector.toml migration, VRL to Hallow-QL mapping, and Graviton3 benchmarks.',
    hash: '#vector-migration',
    headings: [
      { id: 'vector-cli', label: 'Automated Migration CLI' },
      { id: 'vector-mapping', label: 'Concept Mapping' },
      { id: 'vector-benchmarks', label: 'AWS Graviton3 Comparison' },
      { id: 'vector-config', label: 'Config Before & After' },
    ],
  },
  {
    id: 'sizing-calculator',
    group: 'Operations & Sizing',
    title: 'Sizing & Memory Calculator',
    shortTitle: 'Sizing Calculator',
    description: 'Interactive cgroup memory budget, Graviton3 vCPU sizing, and live hallow.toml generator.',
    hash: '#sizing-calculator',
    headings: [
      { id: 'calc-inputs', label: 'Workload Parameters' },
      { id: 'calc-memory', label: 'Container Memory Rule' },
      { id: 'calc-capacity', label: 'Compute & Cost Estimate' },
      { id: 'calc-toml', label: 'Generated hallow.toml' },
    ],
  },
  {
    id: 'reference',
    group: 'Operations & Sizing',
    title: 'Configuration, CLI & Schema',
    shortTitle: 'CLI & Config Reference',
    description: 'CLI commands, VS Code JSON Schema setup, disk buffer, HA Leader, io_uring, and v0.x policy.',
    hash: '#reference',
    headings: [
      { id: 'cli-commands', label: 'CLI Reference' },
      { id: 'json-schema', label: 'VS Code #:schema Setup' },
      { id: 'routes', label: 'Which Logs Go Where' },
      { id: 'agents', label: 'Agents That You Have' },
      { id: 'only-new', label: 'Send Only What Is New' },
      { id: 'sidecar', label: 'Next to Your App' },
      { id: 'rules', label: 'Rules' },
      { id: 'log-types', label: 'Log Types' },
      { id: 'windows-events', label: 'Windows Events' },
      { id: 'search-any-field', label: 'Search by Any Field' },
      { id: 'dest-wal-cb', label: 'Disk Buffer & Circuit Breaker' },
      { id: 'files-databases-queues', label: 'Files, Databases and Queues' },
      { id: 'databricks', label: 'Databricks (Zerobus Ingest)' },
      { id: 'sumo-and-sentinelone', label: 'Sumo Logic & SentinelOne' },
      { id: 'ha-leader', label: 'Active-Standby HA Leader' },
      { id: 'sign-in', label: 'Sign-In, Teams & Company Login' },
      { id: 'safe-changes', label: 'Changing Settings From the Console' },
      { id: 'ai-assistants', label: 'AI Assistants (MCP)' },
      { id: 'secrets', label: 'Secrets From Vault' },
      { id: 'io-uring', label: 'Linux io_uring Transport' },
      { id: 'compat-policy', label: 'v0.x Compatibility Policy' },
    ],
  },
  {
    id: 'proof',
    group: 'Verification',
    title: 'Verified Proof & Security Ledger',
    shortTitle: 'Verified Proof & Security',
    description: '160M ASan fuzz runs, real vendor & AWS cloud E2E tests, bugs caught, and 1-hour soak.',
    hash: '#proof',
    headings: [
      { id: 'security-fuzzing', label: 'Security & 160M Fuzz Campaign' },
      { id: 'live-ecosystem', label: 'v0.17 Live Vendor & AWS E2E' },
      { id: 'bugs-caught', label: '6 Real Bugs Caught & Fixed' },
      { id: 'aws-benchmarks', label: 'Graviton3 Benchmarks & 1-Hr Soak' },
    ],
  },
];

export const NAV_GROUPS = ['Getting Started', 'Migration Guides', 'Operations & Sizing', 'Verification'] as const;

export function getNavItem(id: PageId): NavItem {
  return NAV_ITEMS.find((item) => item.id === id) ?? NAV_ITEMS[0];
}

export function parseHashToRoute(rawHash: string): { page: PageId; anchor?: string } {
  const cleaned = rawHash.replace(/^#\/?/, '').trim();
  if (!cleaned || cleaned === 'quickstart') {
    return { page: 'quickstart' };
  }

  const [primary, sub] = cleaned.split('/');
  const direct = NAV_ITEMS.find((item) => item.id === primary);
  if (direct) {
    return { page: direct.id, anchor: sub };
  }

  for (const item of NAV_ITEMS) {
    if (item.headings.some((h) => h.id === primary)) {
      return { page: item.id, anchor: primary };
    }
  }

  return { page: 'quickstart' };
}

export const SEARCH_INDEX: SearchEntry[] = [
  {
    id: 'qs-overview',
    page: 'quickstart',
    anchor: 'overview',
    category: 'Quickstart',
    title: '5-Second Overview & Architecture',
    summary: 'Telemetry router written in Rust (#![forbid(unsafe_code)], one binary, distroless image) cutting SIEM bills up to 95%.',
    keywords: 'rust telemetry router otlp siem parquet distroless unsafe_code binary overview',
  },
  {
    id: 'qs-install',
    page: 'quickstart',
    anchor: 'install',
    category: 'Quickstart',
    title: 'Install Hallow (curl, .deb, .rpm, Homebrew, Docker, Helm, Windows)',
    summary: 'One-command install snippets for Linux, macOS, Docker Distroless, OCI Helm chart, and Windows .zip.',
    keywords: 'install curl sh deb apt ubuntu rpm dnf rhel rocky brew homebrew docker ghcr helm kubernetes oci windows zip powershell',
  },
  {
    id: 'qs-commands',
    page: 'quickstart',
    anchor: 'first-commands',
    category: 'Quickstart',
    title: 'First 3 Commands: doctor, run, leader',
    summary: 'Preflight check host limits with hallow doctor, launch standalone node (:9090), or start HA leader (:9095).',
    keywords: 'hallow doctor run leader quickstart port 9090 9095 4317 4318 web console',
  },
  {
    id: 'cribl-map',
    page: 'cribl-migration',
    anchor: 'cribl-mapping',
    category: 'Cribl Migration',
    title: 'Cribl Stream → Hallow Concept Mapping',
    summary: 'Map Sources, Pipelines/Functions to Hallow-QL, Packs, Persistent Queues, Leader/Workers, and Replay.',
    keywords: 'cribl stream migration pipelines functions packs worker groups leader replay hallow-ql ocsf',
  },
  {
    id: 'cribl-bench',
    page: 'cribl-migration',
    anchor: 'cribl-benchmarks',
    category: 'Cribl Migration',
    title: 'Cribl Stream vs Hallow AWS Graviton3 Benchmarks',
    summary: 'Short burst of 1M events of ~160 B, v0.15.0: 2.53M vs 186k ev/s ingest, 3.10s vs 74.06s CPU, $0.20/TB vs $2.67/TB ingest-based, ~334 MiB vs 3.52 GiB RAM.',
    keywords: 'cribl benchmark graviton3 c7g throughput cpu ram memory cost per tb rowbinary',
  },
  {
    id: 'cribl-cfg',
    page: 'cribl-migration',
    anchor: 'cribl-config',
    category: 'Cribl Migration',
    title: 'Cribl Pipeline YAML → Hallow-QL TOML Translation',
    summary: 'Side-by-side before/after example translating Cribl Parser, Mask, Eval, and Drop functions into compiled Hallow-QL.',
    keywords: 'cribl pipeline.yml before after config mask pii eval drop_fields ocsf hallow.toml',
  },
  {
    id: 'vec-cli',
    page: 'vector-migration',
    anchor: 'vector-cli',
    category: 'Vector Migration',
    title: 'Automated Migration: hallow migrate --from vector',
    summary: 'Convert vector.toml sources, VRL remaps, disk buffers, and sinks directly into validated hallow.toml.',
    keywords: 'vector migrate cli vector.toml hallow migrate --from vector validate doctor',
  },
  {
    id: 'vec-map',
    page: 'vector-migration',
    anchor: 'vector-mapping',
    category: 'Vector Migration',
    title: 'Vector → Hallow Concept & VRL Mapping',
    summary: 'Map VRL remap to Hallow-QL, disk buffers to crash-safe disk buffers, and sinks to RowBinary.',
    keywords: 'vector vrl remap disk buffer wal sigkill sinks clickhouse splunk loki enrichment tables',
  },
  {
    id: 'vec-bench',
    page: 'vector-migration',
    anchor: 'vector-benchmarks',
    category: 'Vector Migration',
    title: 'Vector v0.64.0 vs Hallow AWS Graviton3 Benchmarks',
    summary: '2.53M vs 784k ev/s ingest (1M-event burst, ~160 B; 3.2x faster ingest speed), 3.10s vs 9.36s CPU (3.0x less), $0.20/TB vs $0.63/TB ingest-based, 49.4% less egress.',
    keywords: 'vector benchmark graviton3 throughput cpu cost 3.2x 3.0x egress binary size',
  },
  {
    id: 'calc-main',
    page: 'sizing-calculator',
    anchor: 'calc-inputs',
    category: 'Sizing Calculator',
    title: 'Interactive Sizing & Container Memory Calculator',
    summary: 'Compute safe max_trace_mem, cold_tap queues, destination queues, Graviton3 vCPUs, and live valid hallow.toml.',
    keywords: 'calculator sizing memory cgroup 512 mib max_trace_mem cold_tap max_queue_bytes vcpu cost toml generator',
  },
  {
    id: 'calc-law',
    page: 'sizing-calculator',
    anchor: 'calc-memory',
    category: 'Sizing Calculator',
    title: 'Empirical 512 MiB Container Law & tmpfs Hazard',
    summary: 'Keep slabs + queues + 64 MiB base overhead <= 70% of cgroup memory.max and never point WAL/cold_tap at /tmp.',
    keywords: '512 mib cgroup memory.max oom oomkill tmpfs /tmp /var/lib/hallow headroom 70% 85%',
  },
  {
    id: 'ref-cli',
    page: 'reference',
    anchor: 'cli-commands',
    category: 'Reference',
    title: 'CLI Reference: run, leader, doctor, validate, replay, migrate, version',
    summary: 'Complete command flags and exit codes for every Hallow subcommand.',
    keywords: 'cli run leader doctor validate replay migrate version flags arguments json',
  },
  {
    id: 'ref-schema',
    page: 'reference',
    anchor: 'json-schema',
    category: 'Reference',
    title: 'VS Code & Even Better TOML #:schema Setup',
    summary: 'Enable live hover docs and strict schema validation via hallow-config.schema.json.',
    keywords: 'schema json schema vscode even better toml autocomplete hover validation deny_unknown_fields',
  },
  {
    id: 'ref-wal',
    page: 'reference',
    anchor: 'dest-wal-cb',
    category: 'Reference',
    title: 'Disk Buffer (WAL) & Circuit Breaker Config',
    summary: 'Configure wal_mode, wal_dir, wal_max_bytes, wal_sync_mode = "fsync", wal_drain_max_bps, and circuit breakers.',
    keywords: 'wal disk buffer fifo fsync circuit breaker dlq_uri on_backpressure destinations max_queue_bytes',
  },
  {
    id: 'ref-routes',
    page: 'reference',
    anchor: 'routes',
    category: 'Reference',
    title: 'Which Logs Go Where ([[destinations.routes]])',
    summary: 'Send only errors, one service or one signal to a destination.',
    keywords: 'route routing match_output match_service match_signal output only errors splunk filter destination targets',
  },
  {
    id: 'ref-agents',
    page: 'reference',
    anchor: 'agents',
    category: 'Reference',
    title: 'Agents That You Have',
    summary: 'Send from Filebeat, Logstash, Fluent Bit, Fluentd, Vector, OpenTelemetry and Alloy.',
    keywords: 'agent filebeat beats logstash fluent bit fluentd vector opentelemetry otel alloy promtail loki elasticsearch splunk datadog json as_log',
  },
  {
    id: 'ref-only-new',
    page: 'reference',
    anchor: 'only-new',
    category: 'Reference',
    title: 'Send only what is new (only_new)',
    summary: 'Hold repeats back from the log tool you pay for, and keep every log in your own storage.',
    keywords: 'only_new savings cost bill reduce noise repeats duplicate dedup pattern always_send always_send_severity quiet_after cold_tap',
  },
  {
    id: 'ref-sidecar',
    page: 'reference',
    anchor: 'sidecar',
    category: 'Reference',
    title: 'Next to your app (sidecar)',
    summary: 'A label puts Hallow into the pods of an app. On ECS and Cloud Run, settings come from a variable.',
    keywords: 'sidecar kubernetes pod inject injection label helm HALLOW_CONFIG ecs fargate cloud run container otel endpoint',
  },
  {
    id: 'ref-rules',
    page: 'reference',
    anchor: 'rules',
    category: 'Reference',
    title: 'Rules ([[pipelines.routes]] and steps)',
    summary: 'Drop, copy and change logs, and run steps only for some of them.',
    keywords: 'rules pipelines routes when otherwise if condition copy null drop output hallow.source filter functions steps',
  },
  {
    id: 'ref-log-types',
    page: 'reference',
    anchor: 'log-types',
    category: 'Reference',
    title: 'Log types ([log_types])',
    summary: 'Find out what each log is, such as nginx or PostgreSQL, and make fields of its text.',
    keywords: 'log types parse parser grok nginx apache postgresql cisco palo alto firewall fields ocsf detect source ddsource sourcetype',
  },
  {
    id: 'ref-windows-events',
    page: 'reference',
    anchor: 'windows-events',
    category: 'Reference',
    title: 'Windows events ([sources.windows_events])',
    summary: 'Read Security, System, Application and other channels of Windows as events arrive.',
    keywords: 'windows event log security 4624 evtx channel xpath bookmark event log readers localsystem winlogbeat nxlog wef',
  },
  {
    id: 'ref-search-any-field',
    page: 'reference',
    anchor: 'search-any-field',
    category: 'Reference',
    title: 'Search by any field',
    summary: 'Search, group and sort stored logs by any of their fields.',
    keywords: 'search stats count by group sort field json attributes archive cold tap parquet query',
  },
  {
    id: 'ref-ha',
    page: 'reference',
    anchor: 'ha-leader',
    category: 'Reference',
    title: 'Active-Standby HA Leader Config ([ha] & [control_plane])',
    summary: 'Object-store CAS leader election (S3/GCS/Azure), standby 307 redirects, and worker leader_urls failover.',
    keywords: 'ha high availability leader active standby cas s3 lease_ttl_ms renew_interval_ms leader_urls 307',
  },
  {
    id: 'ref-sign-in',
    page: 'reference',
    anchor: 'sign-in',
    category: 'Reference',
    title: 'Sign-In, Teams & Company Login ([auth])',
    summary: 'People, roles, keys for machines, OpenID Connect and SAML.',
    keywords: 'sign in login password users teams roles rbac sso oidc openid connect saml okta entra keycloak google machine key',
  },
  {
    id: 'ref-safe-changes',
    page: 'reference',
    anchor: 'safe-changes',
    category: 'Reference',
    title: 'Changing Settings From the Console',
    summary: 'See what will change, send it to some machines first, and stop or start a connection.',
    keywords: 'change settings review diff plan rollout canary trial undo packs destination stop start enabled console',
  },
  {
    id: 'ref-files-databases-queues',
    page: 'reference',
    anchor: 'files-databases-queues',
    category: 'Reference',
    title: 'Files, Databases and Queues',
    summary: 'Send logs to S3, Google Cloud Storage, Azure, MinIO, a folder, Postgres, Redis, SQS and Firehose.',
    keywords: 'object storage s3 gcs azure blob minio r2 files json postgres postgresql redis valkey sqs fifo firehose destination',
  },
  {
    id: 'ref-databricks',
    page: 'reference',
    anchor: 'databricks',
    category: 'Reference',
    title: 'Databricks (Zerobus Ingest)',
    summary: 'Send OTLP logs, traces and metrics into Unity Catalog Delta tables using Databricks Zerobus Ingest.',
    keywords: 'databricks zerobus ingest delta tables unity catalog otlp protobuf oauth service principal destination',
  },
  {
    id: 'ref-sumo-sentinelone',
    page: 'reference',
    anchor: 'sumo-and-sentinelone',
    category: 'Reference',
    title: 'Sumo Logic & SentinelOne',
    summary: 'Send logs to Sumo Logic HTTP Source (NDJSON, gzip, X-Sumo-* headers) and SentinelOne SIEM (Splunk HEC Bearer).',
    keywords: 'sumo logic sumologic sumo_logic ndjson x-sumo-category sentinelone splunk_hec bearer logfile us1 ca1 eu1 ap1 aps1 apse2',
  },
  {
    id: 'ref-ai-assistants',
    page: 'reference',
    anchor: 'ai-assistants',
    category: 'Reference',
    title: 'AI Assistants (MCP)',
    summary: 'Let an assistant search logs, find problems and plan changes, with the rights of its key.',
    keywords: 'mcp model context protocol ai assistant agent tools search logs chat key viewer',
  },
  {
    id: 'ref-secrets',
    page: 'reference',
    anchor: 'secrets',
    category: 'Reference',
    title: 'Secrets From Vault ([secrets])',
    summary: 'Vault, OpenBao, AWS Secrets Manager, KMS and Kubernetes Secrets for any setting.',
    keywords: 'vault openbao secrets token password aws secrets manager kms kubernetes approle rotation',
  },
  {
    id: 'ref-uring',
    page: 'reference',
    anchor: 'io-uring',
    category: 'Reference',
    title: 'Linux io_uring Registered-Buffer Transport ([io_uring])',
    summary: 'Opt-in --features io-uring registered fixed I/O buffers with automatic RLIMIT_MEMLOCK fallback.',
    keywords: 'io_uring linux registered buffers fixed_buffer_count ring_entries sqpoll memlock',
  },
  {
    id: 'ref-compat',
    page: 'reference',
    anchor: 'compat-policy',
    category: 'Reference',
    title: 'v0.x Compatibility & Upgrade Policy',
    summary: 'Stability guarantees for TOML config, WAL/Parquet on-disk formats, Prometheus metrics, and REST APIs.',
    keywords: 'compatibility policy v0.x semver upgrade deprecation msrv rust 1.97',
  },
  {
    id: 'proof-sec',
    page: 'proof',
    anchor: 'security-fuzzing',
    category: 'Verified Proof',
    title: 'Security Hardening & 160,000,000 ASan Fuzzing Runs',
    summary: '#![forbid(unsafe_code)], 16 parsers × 10M libFuzzer runs (0 crashes, 4 parser bugs fixed), 0 B hot-path allocs, FIPS 140-3, Cosign/SLSA/SBOM.',
    keywords: 'security fuzzing libfuzzer asan 160m unsafe_code zero alloc fips 140-3 cosign slsa sbom coverage 95%',
  },
  {
    id: 'proof-e2e',
    page: 'proof',
    anchor: 'live-ecosystem',
    category: 'Verified Proof',
    title: 'v0.17 Live Vendor Container & AWS Cloud E2E Matrix',
    summary: 'Filebeat 8.17, Fluent Bit 3.2, OTel 0.120, Prometheus 3.2, Redpanda 24.3 Avro, NATS 2.11, ClickHouse 25.1 SIGKILL WAL 100k/100k, Redis 7, Dex OIDC + SAML, AWS Kinesis/S3/SM/KMS.',
    keywords: 'e2e filebeat fluent bit otel prometheus redpanda avro nats clickhouse sigkill redis dex oidc saml aws kinesis s3 secrets manager kms',
  },
  {
    id: 'proof-bugs',
    page: 'proof',
    anchor: 'bugs-caught',
    category: 'Verified Proof',
    title: 'Six Real Production Bugs Caught & Fixed by Live Testing',
    summary: 'Transparent disclosure of all 6 wire-level bugs exposed by real vendor containers and live AWS APIs.',
    keywords: 'bugs fixed jwks clock domain kinesis sigv4 snappy saml oidc transparency',
  },
  {
    id: 'proof-soak',
    page: 'proof',
    anchor: 'aws-benchmarks',
    category: 'Verified Proof',
    title: 'AWS Graviton3 Benchmarks & 1-Hour 491M-Event Soak',
    summary: '2.53M ev/s mixed ingest (1M-event burst, ~160 B), 12.05M spans/s silicon burst, and 3,609s sustained soak in 512 MiB RAM (+0.68 MiB/hr drift, 0 OOMs).',
    keywords: 'soak 1 hour 491m events 3609s 512 mib rss drift 12.05m spans graviton3 parquet 34.55x',
  },
];
