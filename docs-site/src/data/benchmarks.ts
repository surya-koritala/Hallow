export interface ShootoutRow {
  engine: string;
  wallTime: string;
  inRate: string;
  hecP99: string;
  cpuTime: string;
  peakRam: string;
  wireEgress: string;
  piiLeaks: string;
  costPerTb: string;
  highlight?: boolean;
}

export const MIXED_SHOOTOUT_ROWS: ShootoutRow[] = [
  {
    engine: 'Hallow v0.15.0 (512 MiB cgroup)',
    wallTime: '395 ms',
    inRate: '2.53M ev/s (410.8 MB/s, ingest burst)',
    hecP99: '27.8 ms',
    cpuTime: '3.10 s',
    peakRam: '334.2 MiB (0 OOM)',
    wireEgress: '275.6 MB',
    piiLeaks: '0',
    costPerTb: '$0.20 / TB (ingest)',
    highlight: true,
  },
  {
    engine: 'Hallow v0.15.0 (14 GiB cgroup)',
    wallTime: '404 ms',
    inRate: '2.48M ev/s (401.7 MB/s, ingest burst)',
    hecP99: '21.0 ms',
    cpuTime: '3.13 s',
    peakRam: '332.0 MiB (0 OOM)',
    wireEgress: '275.6 MB',
    piiLeaks: '0',
    costPerTb: '$0.20 / TB (ingest)',
    highlight: true,
  },
  {
    engine: 'Vector v0.64.0 (14 GiB cgroup)',
    wallTime: '1,276 ms',
    inRate: '784k ev/s (127.2 MB/s, ingest burst)',
    hecP99: '18.6 ms',
    cpuTime: '9.36 s',
    peakRam: '299.0 MiB (0 OOM)',
    wireEgress: '544.6 MB',
    piiLeaks: '0',
    costPerTb: '$0.63 / TB (ingest)',
  },
  {
    engine: 'Cribl Stream v4.21.2 (14 GiB cgroup)',
    wallTime: '5,384 ms',
    inRate: '186k ev/s (30.1 MB/s, ingest burst)',
    hecP99: '135.1 ms',
    cpuTime: '74.06 s',
    peakRam: '3,603.3 MiB (3.52 GiB)',
    wireEgress: '614.3 MB',
    piiLeaks: '7,775*',
    costPerTb: '$2.67 / TB (ingest)',
  },
];

export interface LiveE2eRow {
  category: string;
  stack: string;
  protocol: string;
  measured: string;
}

export const LIVE_E2E_ROWS: LiveE2eRow[] = [
  {
    category: 'Sources',
    stack: 'Elastic Filebeat 8.17.0 → ClickHouse 25.1',
    protocol: 'Lumberjack v2 (zlib + 2A ACK) + PII Firewall → RowBinary gzip',
    measured: '25 / 25 rows landed, 0 email leaks, 0 card leaks',
  },
  {
    category: 'Sources',
    stack: 'Fluent Bit 3.2 → OpenSearch 2.18.0',
    protocol: 'Forward MessagePack (Require_ack_response) → _bulk',
    measured: '20 / 20 docs indexed & matched via _search, 0 ACK errors',
  },
  {
    category: 'Sources',
    stack: 'OTel Collector 0.120 + Prometheus 3.2 → Jaeger 2.4 / Loki 3.3 / VictoriaMetrics 1.110',
    protocol: 'OTLP gRPC, HTTP Protobuf, HTTP JSON & PromRW Snappy',
    measured: 'Jaeger 3/3 services, Loki 15/15 logs, VM exact gauges + 4,898 Snappy samples',
  },
  {
    category: 'Sources',
    stack: 'Redpanda 24.3.7 + Schema Registry → Redpanda',
    protocol: 'Confluent Binary Avro (schema_id=1) over Snappy RecordBatch v2 → Zstd',
    measured: '10 / 10 exact decoded OrderEvent records verified via rpk',
  },
  {
    category: 'Sources',
    stack: 'NATS 2.11 JetStream → NATS 2.11',
    protocol: 'NATS JetStream (hallow.in → hallow.out)',
    measured: '15 / 15 messages round-tripped, 0 failures',
  },
  {
    category: 'Resilience',
    stack: 'ClickHouse 25.1 Dual Formats + PII',
    protocol: 'RowBinary vs JSONEachRow concurrent fan-out',
    measured: '50,000 logs in 1.79 s (25k RowBinary + 25k JSONEachRow), 0 PII leaks',
  },
  {
    category: 'Resilience',
    stack: 'ClickHouse 25.1 Outage + kill -9 SIGKILL',
    protocol: 'Persistent FIFO Disk Buffer (wal_mode=on_backpressure, fsync)',
    measured: '100,000 / 100,000 distinct SQL rows recovered across 140 WAL batches (0 lost)',
  },
  {
    category: 'Resilience',
    stack: 'Redis 7 enrich_redis + Live Outage',
    protocol: 'RESP2/3 async bounded LRU cache + circuit breaker',
    measured: '50 / 50 enriched cache hits; during outage 500 / 500 delivered (0 drops, 498 skips)',
  },
  {
    category: 'Auth & HA',
    stack: '2× hallow leader + RustFS S3 + Dex OIDC 2.41 + SAML 2.0',
    protocol: 'S3 CAS election, jwks_url RS256, RSA-SHA256 XML-DSig, audit chain',
    measured: 'Dex HTTP 200, SAML role=admin, Standby 307 → kill -9 failover in 1,774 ms, audit valid: true',
  },
  {
    category: 'Cold Lake',
    stack: 'RustFS S3 Zstd Parquet + DuckDB 2.0.1 + hallow replay',
    protocol: 'Parquet cold archival + filtered cold-to-hot replay → ClickHouse',
    measured: 'DuckDB verified 500 logs + 200 spans; replay 500 / 500 in 37 ms (13.5k ev/s)',
  },
  {
    category: 'Live AWS',
    stack: 'AWS Kinesis Data Streams (us-east-2)',
    protocol: 'Native Rust SigV4 PutRecords sink → GetRecords source',
    measured: '500 / 500 unique events round-tripped in 1,020 ms, 0 failures',
  },
  {
    category: 'Live AWS',
    stack: 'AWS S3 Native If-Match HA Leader + Parquet Replay (us-east-2)',
    protocol: '2× hallow leader S3 PutMode::Create/Update + cold Parquet replay',
    measured: 'kill -9 HA promotion (epoch=2) in 3,057 ms; S3 replay 1,000 / 1,000 in 504 ms',
  },
  {
    category: 'Live AWS',
    stack: 'AWS Secrets Manager + AWS KMS (us-east-2)',
    protocol: 'aws-sm:// + aws-kms:// live SigV4 decryption + SecretRedactor',
    measured: '5 / 5 exact outbound Bearer matches each, 0 plaintext leaks in /metrics or stderr',
  },
];

export interface BugFixedRow {
  num: number;
  summary: string;
  file: string;
}

export const LIVE_BUGS_FIXED: BugFixedRow[] = [
  {
    num: 1,
    summary:
      'hallow leader never invoked AuthManager::refresh_jwks() at startup or periodically, rejecting real Dex OIDC jwks_url RS256 tokens with HTTP 401.',
    file: 'src/control/fleet.rs',
  },
  {
    num: 2,
    summary:
      'process_log_shard_batch passed process-monotonic milliseconds into enrich_redis/enrich_http, conflicting with Unix-epoch ms TTLs and circuit-breaker cooldowns.',
    file: 'src/server.rs',
  },
  {
    num: 3,
    summary:
      'AWS Kinesis source & sink sent AmazonKinesis_20131202.* instead of AWS real Kinesis_20131202.* target (HTTP 400 UnknownOperationException), and Kinesis sink ignored AWS_* env/STS credentials.',
    file: 'src/sources/cloud_streams.rs, src/destinations/http_sinks.rs',
  },
  {
    num: 4,
    summary:
      'SecretsResolver (aws-sm://, aws-kms://, vault://, k8s-secret://) was not wired into DestinationRouter, ignored AWS_REGION, and omitted x-amz-security-token from canonical AWS SigV4 headers.',
    file: 'src/destinations/router.rs, src/control/auth.rs',
  },
  {
    num: 5,
    summary:
      'Kafka RecordBatch v2 Snappy compression codec 2 (raw Snappy blocks from Redpanda rpk and Xerial \\x82SNAPPY\\x00 chunks) was silently skipped without advancing offset.',
    file: 'src/sources/streaming.rs',
  },
  {
    num: 6,
    summary:
      'AuthManager::parse_and_validate_claims applied OIDC custom role_claim/groups_claim to SAML-minted session JWTs, downgrading SAML admins to viewer when OIDC and SAML coexisted.',
    file: 'src/control/auth.rs',
  },
  {
    num: 7,
    summary:
      'ClickHouse header auth sent X-ClickHouse-Key without X-ClickHouse-User: default when username was empty (HTTP 403 on password-protected ClickHouse 25.1), and hallow replay lacked --username.',
    file: 'src/destinations/http_sinks.rs, src/lib.rs',
  },
  {
    num: 8,
    summary:
      'ReplayRequest::body_regex called .trim() before compiling the regex, stripping intentional leading/trailing whitespace anchors like " seq=([1-9]|1[0-5]) ".',
    file: 'src/replay.rs',
  },
];

export interface ScaleCeilingRow {
  workload: string;
  volume: string;
  throughput: string;
  wireGbps: string;
  p99: string;
  costPerTb: string;
  integrity: string;
}

export const SCALE_CEILING_ROWS: ScaleCeilingRow[] = [
  {
    workload: 'Ceiling A: OTLP HTTP/1.1 Traces',
    volume: '16,000,000 spans (6.26 GB)',
    throughput: '14,967,259 spans/s',
    wireGbps: '46.83 Gbps (93.7% NIC)',
    p99: '13.12 ms',
    costPerTb: '$0.047 / TB',
    integrity: '100.00% err & slow recall (80,041/80,041), 0 drops',
  },
  {
    workload: 'Ceiling D: OTLP gRPC HTTP/2 Traces',
    volume: '8,000,000 spans (3.13 GB)',
    throughput: '14,732,965 spans/s',
    wireGbps: '46.13 Gbps (92.3% NIC)',
    p99: '10.23 ms',
    costPerTb: '$0.048 / TB',
    integrity: '100.00% err & slow recall (39,803/39,803), 0 drops',
  },
  {
    workload: 'Ceiling B: Syslog TCP 512B + PII → RowBinary (fast_http_sink C server)',
    volume: '5,000,000 events (2.58 GB)',
    throughput: '4.43M in · 2.23M to fast_http_sink',
    wireGbps: '18.35 ing · 9.21 RX / 7.56 TX',
    p99: '68.24 ms',
    costPerTb: '$0.241 / TB',
    integrity: '5M/5M to fast_http_sink (not ClickHouse DB), 15M PII redactions, 0 leaks',
  },
  {
    workload: 'Ceiling C: Simultaneous 4-Signal Saturation',
    volume: '8,050,000 events (4 signals)',
    throughput: '5,012,453 ev/s',
    wireGbps: '13.91 Gbps (peak 18.57)',
    p99: '15.34 ms',
    costPerTb: '$0.159 / TB',
    integrity: '100% err recall, 13M PII (0 leaks), 5M Drain, 997k Card',
  },
];

export interface ChaosGateRow {
  scenario: string;
  observed: string;
  sla: string;
}

export const CHAOS_SOAK_ROWS: ChaosGateRow[] = [
  {
    scenario: 'Fault #1 — Active Leader SIGKILL (S3 CAS)',
    observed: 'Standby promoted to epoch=2 in 3,400 ms; 3/3 workers followed; killed leader rejoined standby',
    sla: '< 5,000 ms, 0 drops',
  },
  {
    scenario: 'Fault #2 — Canary (34%) & 1-Click Rollback',
    observed: 'Live mixed fleet (2 on v2, 1 on v1, 28,900 ClickHouse v2 rows) → 3/3 v1 rollback in 1,085 ms',
    sla: 'Mixed fleet + 3/3 v1',
  },
  {
    scenario: 'Fault #3 — ClickHouse Outage + worker-2 SIGKILL',
    observed: '3/3 circuit_open=1; worker-2 recovered exact 3,355,446 B fsync DiskWal post-SIGKILL; auto-drained in 4,171 ms',
    sla: 'WAL intact + auto-drain',
  },
  {
    scenario: '100.00% ClickHouse Exact SQL Reconciliation',
    observed: '2,695,100 / 2,695,100 uniqExact(seq) across w1 (900.6k), w2 (893.9k), w3 (900.6k); 0 PII leaks, 0 OOMs',
    sla: '100.0000% (0 lost)',
  },
  {
    scenario: 'Real AWS S3 Cold Parquet + hallow replay',
    observed: '135 Zstd .parquet files (76.5 MiB); replayed 2,691,600 rows (574.1 MiB, 42,180 batches) into ClickHouse 25.1 with 0 failures',
    sla: 'Real S3 + 0 failures',
  },
];

export interface FuzzTargetRow {
  target: string;
  coverage: string;
  execPerSec: string;
  peakRss: string;
  result: string;
}

export const FUZZ_TARGET_ROWS: FuzzTargetRow[] = [
  { target: 'fuzz_trace_wire_scanner', coverage: 'OTLP Trace Protobuf wire scanner', execPerSec: '5,938', peakRss: '567 MiB', result: '10M runs · 0 crashes' },
  { target: 'fuzz_metrics_wire_scanner', coverage: 'OTLP Metrics Protobuf scanner + HLL', execPerSec: '5,621', peakRss: '539 MiB', result: '10M runs · 0 crashes' },
  { target: 'fuzz_logs_wire_and_tokenizer', coverage: 'OTLP Logs scanner + SIMD Drain tokenizer', execPerSec: '5,494', peakRss: '574 MiB', result: '10M runs · 0 crashes' },
  { target: 'fuzz_syslog_parser', coverage: 'RFC 3164/5424 + RFC 6587 framer', execPerSec: '2,914', peakRss: '524 MiB', result: '10M runs · 0 crashes' },
  { target: 'fuzz_http_intake_decoders', coverage: 'Splunk HEC, Datadog, Elastic _bulk, Loki, Webhook, WEF', execPerSec: '5,324', peakRss: '443 MiB', result: '10M runs · 0 crashes' },
  { target: 'fuzz_splunk_s2s_decoder', coverage: 'Binary Splunk S2S v3/v4 frames', execPerSec: '5,899', peakRss: '299 MiB', result: '10M runs · 0 crashes' },
  { target: 'fuzz_fluent_msgpack', coverage: 'Fluentd MessagePack Forward / Packed / Gzip (post-fix)', execPerSec: '4,310', peakRss: '1,032 MiB', result: '10M runs · 0 crashes' },
  { target: 'fuzz_netflow_ipfix', coverage: 'NetFlow v5/v9 + IPFIX templates', execPerSec: '4,777', peakRss: '550 MiB', result: '10M runs · 0 crashes' },
  { target: 'fuzz_prom_rw_snappy', coverage: 'Snappy block decompressor + prompb.WriteRequest', execPerSec: '5,440', peakRss: '458 MiB', result: '10M runs · 0 crashes' },
  { target: 'fuzz_beats_lumberjack', coverage: 'Elastic Beats Lumberjack v2 (2W/2J/2D/2C)', execPerSec: '5,861', peakRss: '527 MiB', result: '10M runs · 0 crashes' },
  { target: 'fuzz_event_tape_parsers', coverage: 'EventTape JSON, KV, CSV, CEF, LEEF, XML, AutoTimestamp, Grok', execPerSec: '4,631', peakRss: '570 MiB', result: '10M runs · 0 crashes' },
  { target: 'fuzz_kafka_record_batch', coverage: 'Kafka Metadata/ListOffsets/Fetch + RecordBatch v2', execPerSec: '4,524', peakRss: '398 MiB', result: '10M runs · 0 crashes' },
  { target: 'fuzz_otlp_json_and_avro', coverage: 'OTLP/HTTP JSON transcoder + Avro binary + Confluent wire header', execPerSec: '6,297', peakRss: '565 MiB', result: '10M runs · 0 crashes' },
  { target: 'fuzz_snmp_and_wef', coverage: 'ASN.1 BER SNMPv1/v2c, WEF XML, GELF, Influx, Graphite, StatsD', execPerSec: '5,279', peakRss: '558 MiB', result: '10M runs · 0 crashes' },
  { target: 'fuzz_pii_and_expr', coverage: 'Single-pass PII DFA + FF1 + Hallow-QL compiler/VM', execPerSec: '2,091', peakRss: '727 MiB', result: '10M runs · 0 crashes' },
  { target: 'fuzz_auth_jwt_saml', coverage: 'JWT/JWKS/RS256 DER, X.509 mTLS DER, SAML 2.0 XML, Redis RESP2/3', execPerSec: '5,252', peakRss: '656 MiB', result: '10M runs · 0 crashes' },
];

export interface SoakCheckpointRow {
  elapsed: string;
  vmRss: string;
  cgroupCurrent: string;
  spans: string;
  logs: string;
  promRw: string;
  coldLogs: string;
}

export const SOAK_CHECKPOINTS: SoakCheckpointRow[] = [
  { elapsed: '0 s', vmRss: '282.3 MiB', cgroupCurrent: '261.2 MiB', spans: '40,000', logs: '29,634', promRw: '45,000', coldLogs: '49,378' },
  { elapsed: '300 s (5m)', vmRss: '448.6 MiB', cgroupCurrent: '503.8 MiB', spans: '5,680,000', logs: '28,400,000', promRw: '7,100,000', coldLogs: '28,390,588' },
  { elapsed: '601 s (10m)', vmRss: '449.5 MiB', cgroupCurrent: '505.8 MiB', spans: '11,320,000', logs: '56,600,000', promRw: '14,150,000', coldLogs: '56,590,250' },
  { elapsed: '1,202 s (20m)', vmRss: '449.6 MiB', cgroupCurrent: '506.3 MiB', spans: '22,640,000', logs: '113,200,000', promRw: '28,300,000', coldLogs: '113,190,500' },
  { elapsed: '1,804 s (30m)', vmRss: '461.8 MiB', cgroupCurrent: '510.2 MiB', spans: '33,960,000', logs: '169,800,000', promRw: '42,450,000', coldLogs: '169,733,414' },
  { elapsed: '2,405 s (40m)', vmRss: '451.0 MiB', cgroupCurrent: '507.2 MiB', spans: '45,280,000', logs: '226,400,000', promRw: '56,600,000', coldLogs: '226,333,164' },
  { elapsed: '3,007 s (50m)', vmRss: '464.5 MiB', cgroupCurrent: '506.9 MiB', spans: '56,600,000', logs: '283,000,000', promRw: '70,750,000', coldLogs: '282,933,664' },
  { elapsed: '3,609 s (60m)', vmRss: '457.8 MiB', cgroupCurrent: '481.6 MiB', spans: '67,720,000', logs: '338,600,000', promRw: '84,650,000', coldLogs: '338,535,164' },
];
