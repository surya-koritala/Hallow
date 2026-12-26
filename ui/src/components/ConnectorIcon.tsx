import { Match, Show, Switch } from 'solid-js';
import { OFFICIAL_BRAND_ICONS, type OfficialBrandMark } from './officialBrandIcons';

export interface ConnectorInfo {
  id: string;
  name: string;
  shortName: string;
  category: 'destination' | 'source';
  protocol: string;
  summary: string;
  defaultEndpoint: string;
  defaultCompression: string;
  defaultAuthMode: string;
  defaultTokenEnv: string;
  resourceLabel?: string;
  defaultResource?: string;
  databaseLabel?: string;
  defaultDatabase?: string;
  defaultRegion?: string;
  hasRegion?: boolean;
  isKafka?: boolean;
  isSyslog?: boolean;
  isColdLake?: boolean;
  hasWireFormat?: boolean;
  hasTlsProxy?: boolean;
  liveApplySource?: boolean;
  collectorPreset?: string;
  defaultOAuthTokenUrl?: string;
}

export const CONNECTOR_CATALOG: ConnectorInfo[] = [
  // Destinations
  {
    id: 'clickhouse',
    name: 'ClickHouse',
    shortName: 'ClickHouse',
    category: 'destination',
    protocol: 'HTTP · JSONEachRow / RowBinary / ArrowStream',
    summary: 'Columnar OLAP sink with JSONEachRow, LEB128 RowBinary, or Apache ArrowStream IPC and Zstd batches.',
    defaultEndpoint: 'http://127.0.0.1:8123',
    defaultCompression: 'zstd',
    defaultAuthMode: 'basic',
    defaultTokenEnv: 'CLICKHOUSE_PASSWORD',
    databaseLabel: 'Database',
    defaultDatabase: 'default',
    resourceLabel: 'Table',
    defaultResource: 'hallow_logs',
    hasWireFormat: true,
    hasTlsProxy: true,
  },
  {
    id: 'kafka',
    name: 'Apache Kafka',
    shortName: 'Kafka',
    category: 'destination',
    protocol: 'Produce v3 · SCRAM · OAUTHBEARER · MSK IAM',
    summary: 'Native Rust Kafka wire producer with RecordBatch v2, SASL PLAIN/SCRAM/OAUTHBEARER/AWS_MSK_IAM, and Zstd framing.',
    defaultEndpoint: '127.0.0.1:9092',
    defaultCompression: 'zstd',
    defaultAuthMode: 'none',
    defaultTokenEnv: 'KAFKA_SASL_PASSWORD',
    resourceLabel: 'Topic',
    defaultResource: 'hallow-events',
    isKafka: true,
    hasTlsProxy: true,
  },
  {
    id: 'redpanda',
    name: 'Redpanda',
    shortName: 'Redpanda',
    category: 'destination',
    protocol: 'Kafka v3 · SCRAM · OAUTHBEARER · Zero-JVM',
    summary: 'High-throughput Kafka-compatible streaming target with SCRAM/OAUTHBEARER/MSK IAM auth and native Zstd batches.',
    defaultEndpoint: '127.0.0.1:19092',
    defaultCompression: 'zstd',
    defaultAuthMode: 'none',
    defaultTokenEnv: 'REDPANDA_SASL_PASSWORD',
    resourceLabel: 'Topic',
    defaultResource: 'telemetry-raw',
    isKafka: true,
    hasTlsProxy: true,
  },
  {
    id: 'otlp_grpc',
    name: 'OpenTelemetry OTLP gRPC',
    shortName: 'OTLP gRPC',
    category: 'destination',
    protocol: 'HTTP/2 · gRPC Protobuf',
    summary: 'Zero-reallocation HTTP/2 gRPC OTLP forwarder for traces, logs, and metrics with gzip/zstd.',
    defaultEndpoint: 'http://127.0.0.1:4317',
    defaultCompression: 'gzip',
    defaultAuthMode: 'bearer',
    defaultTokenEnv: 'OTLP_AUTH_TOKEN',
    hasTlsProxy: true,
  },
  {
    id: 'otlp_http',
    name: 'OpenTelemetry OTLP HTTP',
    shortName: 'OTLP HTTP',
    category: 'destination',
    protocol: 'HTTP/2 · Protobuf',
    summary: 'Zero-reallocation OTLP HTTP wire forwarder for traces, logs, and metrics.',
    defaultEndpoint: 'http://127.0.0.1:4318',
    defaultCompression: 'gzip',
    defaultAuthMode: 'bearer',
    defaultTokenEnv: 'OTLP_AUTH_TOKEN',
    hasTlsProxy: true,
  },
  {
    id: 'opensearch',
    name: 'OpenSearch (SigV4)',
    shortName: 'OpenSearch',
    category: 'destination',
    protocol: 'HTTPS · _bulk · AWS SigV4',
    summary: 'Native OpenSearch NDJSON bulk sink with Rust AWS SigV4 request signing for AOS & Serverless.',
    defaultEndpoint: 'https://search-my-domain.us-east-1.es.amazonaws.com',
    defaultCompression: 'gzip',
    defaultAuthMode: 'aws_sigv4',
    defaultTokenEnv: 'AWS_SECRET_ACCESS_KEY',
    resourceLabel: 'Index',
    defaultResource: 'hallow-logs',
    defaultRegion: 'us-east-1',
    hasRegion: true,
    hasTlsProxy: true,
  },
  {
    id: 'cloudwatch_logs',
    name: 'AWS CloudWatch Logs',
    shortName: 'CloudWatch Logs',
    category: 'destination',
    protocol: 'HTTPS · SigV4 PutLogEvents',
    summary: 'Rust SigV4 CloudWatch PutLogEvents sink with dynamic ${service} stream routing and IAM IMDS/IRSA auth.',
    defaultEndpoint: 'https://logs.us-east-1.amazonaws.com/',
    defaultCompression: 'none',
    defaultAuthMode: 'aws_sigv4',
    defaultTokenEnv: 'AWS_SECRET_ACCESS_KEY',
    databaseLabel: 'Log Group Name',
    defaultDatabase: '/hallow/prod',
    resourceLabel: 'Log Stream Name',
    defaultResource: 'hallow-${service}',
    defaultRegion: 'us-east-1',
    hasRegion: true,
    hasTlsProxy: true,
  },
  {
    id: 'gcp_logging',
    name: 'Google Cloud Logging',
    shortName: 'GCP Logging',
    category: 'destination',
    protocol: 'HTTPS · entries:write · OAuth2',
    summary: 'Native Google Cloud Logging sink with GCE metadata / RS256 Service Account auto-auth and structured severity.',
    defaultEndpoint: 'https://logging.googleapis.com/v2/entries:write',
    defaultCompression: 'gzip',
    defaultAuthMode: 'bearer',
    defaultTokenEnv: 'GCP_ACCESS_TOKEN',
    databaseLabel: 'GCP Project ID',
    defaultDatabase: 'my-gcp-project',
    resourceLabel: 'Log ID',
    defaultResource: 'hallow-logs',
    hasTlsProxy: true,
  },
  {
    id: 'azure_monitor',
    name: 'Azure Monitor DCR',
    shortName: 'Azure Monitor',
    category: 'destination',
    protocol: 'HTTPS · Logs Ingestion API · Managed Identity',
    summary: 'Native Azure Monitor Data Collection Rule (DCR) JSON sink with IMDS / Workload Identity auto-auth.',
    defaultEndpoint: 'https://dce-prod.eastus-1.ingest.monitor.azure.com/dataCollectionRules/dcr-id/streams/Custom-Hallow_CL?api-version=2023-01-01',
    defaultCompression: 'gzip',
    defaultAuthMode: 'bearer',
    defaultTokenEnv: 'AZURE_BEARER_TOKEN',
    hasTlsProxy: true,
  },
  {
    id: 'datadog_logs',
    name: 'Datadog Logs',
    shortName: 'Datadog',
    category: 'destination',
    protocol: 'HTTPS · Intake v2',
    summary: 'Structured log intake with DD-API-KEY auth and gzip payload compression.',
    defaultEndpoint: 'https://http-intake.logs.datadoghq.com/api/v2/logs',
    defaultCompression: 'gzip',
    defaultAuthMode: 'api_key',
    defaultTokenEnv: 'DD_API_KEY',
    hasTlsProxy: true,
  },
  {
    id: 'datadog_series',
    name: 'Datadog Metrics',
    shortName: 'Datadog Metrics',
    category: 'destination',
    protocol: 'HTTPS · Series v2',
    summary: 'Low-cardinality metric series exporter after HLL firewall suppression.',
    defaultEndpoint: 'https://api.datadoghq.com/api/v2/series',
    defaultCompression: 'gzip',
    defaultAuthMode: 'api_key',
    defaultTokenEnv: 'DD_API_KEY',
    hasTlsProxy: true,
  },
  {
    id: 'splunk_hec',
    name: 'Splunk HEC',
    shortName: 'Splunk HEC',
    category: 'destination',
    protocol: 'HTTPS · Event Collector',
    summary: 'Splunk HTTP Event Collector with per-event index and sourcetype routing.',
    defaultEndpoint: 'https://splunk.internal:8088/services/collector/event',
    defaultCompression: 'gzip',
    defaultAuthMode: 'splunk',
    defaultTokenEnv: 'SPLUNK_HEC_TOKEN',
    resourceLabel: 'Index',
    defaultResource: 'main',
    hasTlsProxy: true,
  },
  {
    id: 'splunk_s2s',
    name: 'Splunk S2S',
    shortName: 'Splunk S2S',
    category: 'destination',
    protocol: 'TCP · S2S v3 Binary',
    summary: 'Native Splunk-to-Splunk TCP indexer protocol with TLS support.',
    defaultEndpoint: 'splunk-idx.internal:9997',
    defaultCompression: 'none',
    defaultAuthMode: 'none',
    defaultTokenEnv: '',
    hasTlsProxy: true,
  },
  {
    id: 'loki',
    name: 'Grafana Loki',
    shortName: 'Grafana Loki',
    category: 'destination',
    protocol: 'HTTP · Push API v1',
    summary: 'Label-indexed stream push with multi-tenant headers and gzip compression.',
    defaultEndpoint: 'http://loki.internal:3100/loki/api/v1/push',
    defaultCompression: 'gzip',
    defaultAuthMode: 'bearer',
    defaultTokenEnv: 'LOKI_TOKEN',
    hasTlsProxy: true,
  },
  {
    id: 'elastic_bulk',
    name: 'Elasticsearch',
    shortName: 'Elasticsearch',
    category: 'destination',
    protocol: 'HTTP · _bulk NDJSON',
    summary: 'High-speed NDJSON bulk indexer for Elasticsearch clusters with API Key or Basic auth.',
    defaultEndpoint: 'https://es.internal:9200/_bulk',
    defaultCompression: 'gzip',
    defaultAuthMode: 'api_key',
    defaultTokenEnv: 'ELASTIC_API_KEY',
    resourceLabel: 'Index',
    defaultResource: 'hallow-logs',
    hasTlsProxy: true,
  },
  {
    id: 'prom_remote_write',
    name: 'Prometheus Remote Write',
    shortName: 'Prometheus',
    category: 'destination',
    protocol: 'HTTP · Snappy Protobuf',
    summary: 'Snappy-framed Prometheus Remote Write for Mimir, Thanos, and VictoriaMetrics.',
    defaultEndpoint: 'http://prometheus.internal:9090/api/v1/write',
    defaultCompression: 'snappy',
    defaultAuthMode: 'bearer',
    defaultTokenEnv: 'PROM_WRITE_TOKEN',
    hasTlsProxy: true,
  },
  {
    id: 'snowflake',
    name: 'Snowflake',
    shortName: 'Snowflake',
    category: 'destination',
    protocol: 'HTTPS · Snowpipe SQL',
    summary: 'Direct analytical telemetry ingestion into Snowflake tables.',
    defaultEndpoint: 'https://org-account.snowflakecomputing.com/api/v2/statements',
    defaultCompression: 'gzip',
    defaultAuthMode: 'bearer',
    defaultTokenEnv: 'SNOWFLAKE_JWT',
    databaseLabel: 'Database',
    defaultDatabase: 'OBSERVABILITY',
    resourceLabel: 'Table',
    defaultResource: 'TELEMETRY_LOGS',
    hasTlsProxy: true,
  },
  {
    id: 'bigquery',
    name: 'Google BigQuery',
    shortName: 'BigQuery',
    category: 'destination',
    protocol: 'HTTPS · Streaming Insert',
    summary: 'Stream OCSF or structured telemetry straight into BigQuery datasets.',
    defaultEndpoint: 'https://bigquery.googleapis.com/bigquery/v2/projects/my-proj/datasets/otel/tables/logs/insertAll',
    defaultCompression: 'gzip',
    defaultAuthMode: 'bearer',
    defaultTokenEnv: 'GCP_ACCESS_TOKEN',
    resourceLabel: 'Table',
    defaultResource: 'otel.logs',
    hasTlsProxy: true,
  },
  {
    id: 's3_lake',
    name: 'AWS S3 Cold Lake',
    shortName: 'AWS S3',
    category: 'destination',
    protocol: 'Apache Parquet · Zstd',
    summary: 'Masked columnar Zstd Parquet archive to S3, GCS, or Azure Blob (on_backpressure=block backpressure on TCP/HTTP/gRPC) for DuckDB replay.',
    defaultEndpoint: 's3://telemetry-archive-bucket/hallow',
    defaultCompression: 'zstd',
    defaultAuthMode: 'auto',
    defaultTokenEnv: 'AWS_SECRET_ACCESS_KEY',
    isColdLake: true,
  },
  {
    id: 'sentinel',
    name: 'Microsoft Sentinel',
    shortName: 'Sentinel',
    category: 'destination',
    protocol: 'HTTPS · Logs Ingestion API',
    summary: 'Azure Monitor DCR-compatible SIEM delivery with OCSF normalization.',
    defaultEndpoint: 'https://dce-prod.eastus-1.ingest.monitor.azure.com/dataCollectionRules/dcr-id/streams/Custom-Hallow',
    defaultCompression: 'gzip',
    defaultAuthMode: 'bearer',
    defaultTokenEnv: 'AZURE_BEARER_TOKEN',
    hasTlsProxy: true,
  },
  {
    id: 'logscale',
    name: 'CrowdStrike LogScale',
    shortName: 'LogScale',
    category: 'destination',
    protocol: 'HTTPS · Structured Ingest',
    summary: 'High-volume security telemetry delivery into CrowdStrike Falcon LogScale.',
    defaultEndpoint: 'https://cloud.community.humio.com/api/v1/ingest/hec',
    defaultCompression: 'gzip',
    defaultAuthMode: 'bearer',
    defaultTokenEnv: 'LOGSCALE_INGEST_TOKEN',
    hasTlsProxy: true,
  },
  {
    id: 'google_secops',
    name: 'Google SecOps',
    shortName: 'Google SecOps',
    category: 'destination',
    protocol: 'HTTPS · UDM / Chronicle',
    summary: 'Structured security event forwarding for Google Security Operations SIEM.',
    defaultEndpoint: 'https://malachiteingestion-pa.googleapis.com/v2/unstructuredlogentries:batchCreate',
    defaultCompression: 'gzip',
    defaultAuthMode: 'bearer',
    defaultTokenEnv: 'SECOPS_TOKEN',
    hasTlsProxy: true,
  },
  {
    id: 'syslog',
    name: 'Syslog RFC 5424',
    shortName: 'Syslog',
    category: 'destination',
    protocol: 'TCP / UDP · RFC 6587',
    summary: 'RFC 5424 structured syslog forwarder with optional octet-counting & TLS.',
    defaultEndpoint: 'syslog.internal:6514',
    defaultCompression: 'none',
    defaultAuthMode: 'none',
    defaultTokenEnv: '',
    isSyslog: true,
    hasTlsProxy: true,
  },
  {
    id: 'slack',
    name: 'Slack',
    shortName: 'Slack',
    category: 'destination',
    protocol: 'HTTPS · Incoming Webhook',
    summary: 'Real-time alert and critical error routing to Slack channels.',
    defaultEndpoint: 'https://hooks.slack.com/services/T000/B000/XXX',
    defaultCompression: 'none',
    defaultAuthMode: 'none',
    defaultTokenEnv: '',
    hasTlsProxy: true,
  },
  {
    id: 'pagerduty',
    name: 'PagerDuty',
    shortName: 'PagerDuty',
    category: 'destination',
    protocol: 'HTTPS · Events API v2',
    summary: 'Deduplicated incident triggers for P1 telemetry anomalies and worker alerts.',
    defaultEndpoint: 'https://events.pagerduty.com/v2/enqueue',
    defaultCompression: 'none',
    defaultAuthMode: 'api_key',
    defaultTokenEnv: 'PAGERDUTY_ROUTING_KEY',
    hasTlsProxy: true,
  },
  {
    id: 'kinesis',
    name: 'AWS Kinesis Data Streams',
    shortName: 'AWS Kinesis',
    category: 'destination',
    protocol: 'HTTPS · SigV4 PutRecords',
    summary: 'Rust SigV4 Kinesis PutRecords sink with Base64 records and partition keys.',
    defaultEndpoint: 'https://kinesis.us-east-1.amazonaws.com',
    defaultCompression: 'none',
    defaultAuthMode: 'aws_sigv4',
    defaultTokenEnv: 'AWS_SECRET_ACCESS_KEY',
    resourceLabel: 'Stream Name',
    defaultResource: 'hallow-events',
    defaultRegion: 'us-east-1',
    hasRegion: true,
    hasTlsProxy: true,
  },
  {
    id: 'pubsub',
    name: 'Google Cloud Pub/Sub',
    shortName: 'GCP Pub/Sub',
    category: 'destination',
    protocol: 'HTTPS · Publish API v1',
    summary: 'Batch publish Base64-encoded telemetry messages straight to GCP Pub/Sub topics.',
    defaultEndpoint: 'https://pubsub.googleapis.com/v1/projects/my-proj/topics/hallow-logs:publish',
    defaultCompression: 'gzip',
    defaultAuthMode: 'bearer',
    defaultTokenEnv: 'GCP_ACCESS_TOKEN',
    hasTlsProxy: true,
  },
  {
    id: 'event_hubs',
    name: 'Azure Event Hubs',
    shortName: 'Event Hubs',
    category: 'destination',
    protocol: 'HTTPS · SAS Batch JSON',
    summary: 'Rust HMAC-SHA256 SAS authenticated batch sink for Azure Event Hubs.',
    defaultEndpoint: 'https://my-ns.servicebus.windows.net/hallow-events/messages',
    defaultCompression: 'gzip',
    defaultAuthMode: 'auto',
    defaultTokenEnv: 'AZURE_EVENT_HUBS_KEY',
    hasTlsProxy: true,
  },
  {
    id: 'nats',
    name: 'NATS / JetStream',
    shortName: 'NATS',
    category: 'destination',
    protocol: 'TCP / TLS · Native PUB',
    summary: 'Native Rust NATS publisher with dynamic ${service} subject routing and token auth.',
    defaultEndpoint: '127.0.0.1:4222',
    defaultCompression: 'none',
    defaultAuthMode: 'bearer',
    defaultTokenEnv: 'NATS_AUTH_TOKEN',
    resourceLabel: 'Subject',
    defaultResource: 'telemetry.${service}',
    hasTlsProxy: true,
  },
  {
    id: 'webhook',
    name: 'Custom Webhook',
    shortName: 'Webhook',
    category: 'destination',
    protocol: 'HTTPS · JSON POST',
    summary: 'Flexible authenticated JSON webhook with retries, failover, and DLQ.',
    defaultEndpoint: 'https://api.internal.example/v1/ingest',
    defaultCompression: 'gzip',
    defaultAuthMode: 'bearer',
    defaultTokenEnv: 'WEBHOOK_TOKEN',
    hasTlsProxy: true,
  },

  // Sources
  {
    id: 'src_otlp',
    name: 'OpenTelemetry OTLP',
    shortName: 'OTLP Intake',
    category: 'source',
    protocol: 'gRPC :4317 · HTTP :4318',
    summary: 'Zero-copy OTLP protobuf receiver for traces, logs, and metrics.',
    defaultEndpoint: '0.0.0.0:4317',
    defaultCompression: 'gzip',
    defaultAuthMode: 'none',
    defaultTokenEnv: '',
  },
  {
    id: 'src_prometheus_scrape',
    name: 'Prometheus Pull Scraper',
    shortName: 'Prom Scrape',
    category: 'source',
    protocol: 'HTTP/S · OpenMetrics 1.0 · K8s SD',
    summary: 'Native Rust Prometheus 0.0.4 & OpenMetrics scraper with Kubernetes pod annotation service discovery.',
    defaultEndpoint: 'http://127.0.0.1:9090/metrics',
    defaultCompression: 'gzip',
    defaultAuthMode: 'bearer',
    defaultTokenEnv: 'PROM_SCRAPE_TOKEN',
    resourceLabel: 'Job Label',
    defaultResource: 'app-metrics',
    hasTlsProxy: true,
  },
  {
    id: 'src_files',
    name: 'Log Files & Container Logs',
    shortName: 'File Tail',
    category: 'source',
    protocol: 'Disk Glob · CRI / Docker Auto-Unwrap',
    summary: 'Parallel multi-worker file tailer with crash-safe inode checkpoints and CRI/Docker envelope unwrapping.',
    defaultEndpoint: '/var/log/pods/*/*/*.log',
    defaultCompression: 'none',
    defaultAuthMode: 'none',
    defaultTokenEnv: '',
    resourceLabel: 'Checkpoint Path',
    defaultResource: '/var/lib/hallow/files.ckpt',
  },
  {
    id: 'src_host_metrics',
    name: 'OS /proc Host Metrics',
    shortName: 'Host Metrics',
    category: 'source',
    protocol: 'Linux /proc · CPU / Mem / Disk / Net',
    summary: 'Zero-dependency OS host metrics scraper with delta CPU utilization and Kubernetes /hostfs support.',
    defaultEndpoint: '/hostfs',
    defaultCompression: 'none',
    defaultAuthMode: 'none',
    defaultTokenEnv: '',
  },
  {
    id: 'src_journald',
    name: 'systemd-journald',
    shortName: 'journald',
    category: 'source',
    protocol: 'Linux · journalctl JSON Stream',
    summary: 'Streams systemd-journald entries with unit filters, priority floor, and crash-safe cursor checkpoints.',
    defaultEndpoint: '/var/log/journal',
    defaultCompression: 'none',
    defaultAuthMode: 'none',
    defaultTokenEnv: '',
    resourceLabel: 'Units (comma-separated)',
    defaultResource: 'kubelet.service, containerd.service',
  },
  {
    id: 'src_k8s_events',
    name: 'Kubernetes Events',
    shortName: 'K8s Events',
    category: 'source',
    protocol: 'HTTPS · EventList · FIFO Dedup',
    summary: 'Polls Kubernetes EventList API across cluster or namespace with bounded FIFO deduplication.',
    defaultEndpoint: 'https://kubernetes.default.svc',
    defaultCompression: 'none',
    defaultAuthMode: 'bearer',
    defaultTokenEnv: 'K8S_BEARER_TOKEN',
    resourceLabel: 'Namespace (empty = all)',
    defaultResource: '',
    hasTlsProxy: true,
  },
  {
    id: 'src_cloudwatch_logs',
    name: 'AWS CloudWatch Logs Pull',
    shortName: 'CloudWatch In',
    category: 'source',
    protocol: 'HTTPS · SigV4 FilterLogEvents',
    summary: 'Pulls AWS CloudWatch Log Groups via SigV4 FilterLogEvents with eventId dedup and atomic checkpoints.',
    defaultEndpoint: 'https://logs.us-east-1.amazonaws.com/',
    defaultCompression: 'none',
    defaultAuthMode: 'aws_sigv4',
    defaultTokenEnv: 'AWS_SECRET_ACCESS_KEY',
    resourceLabel: 'Log Group Name',
    defaultResource: '/aws/lambda/checkout',
    defaultRegion: 'us-east-1',
    hasRegion: true,
    hasTlsProxy: true,
  },
  {
    id: 'src_unix_socket',
    name: 'Unix Domain Socket',
    shortName: 'Unix Socket',
    category: 'source',
    protocol: 'UNIX · SOCK_STREAM / SOCK_DGRAM',
    summary: 'Local IPC Unix socket listener supporting newline-delimited streams and datagrams with JSON unwrap.',
    defaultEndpoint: '/var/run/hallow.sock',
    defaultCompression: 'none',
    defaultAuthMode: 'none',
    defaultTokenEnv: '',
  },
  {
    id: 'src_kafka',
    name: 'Apache Kafka Consumer',
    shortName: 'Kafka Source',
    category: 'source',
    protocol: 'Fetch v11 · SCRAM · OAUTHBEARER · MSK IAM',
    summary: 'Native Rust Kafka/Redpanda consumer with SASL PLAIN/SCRAM/OAUTHBEARER/AWS_MSK_IAM and Confluent Avro.',
    defaultEndpoint: '127.0.0.1:9092',
    defaultCompression: 'zstd',
    defaultAuthMode: 'none',
    defaultTokenEnv: 'KAFKA_SASL_PASSWORD',
    resourceLabel: 'Topic',
    defaultResource: 'raw-logs',
    isKafka: true,
    hasTlsProxy: true,
  },
  {
    id: 'src_syslog',
    name: 'Syslog Receiver',
    shortName: 'Syslog In',
    category: 'source',
    protocol: 'TCP / UDP · RFC 3164/5424',
    summary: 'Wire-speed network & firewall syslog intake with instant field extraction.',
    defaultEndpoint: '0.0.0.0:5514',
    defaultCompression: 'none',
    defaultAuthMode: 'none',
    defaultTokenEnv: '',
    isSyslog: true,
  },
  {
    id: 'src_splunk_hec',
    name: 'Splunk HEC Intake',
    shortName: 'Splunk HEC In',
    category: 'source',
    protocol: 'HTTP · /services/collector',
    summary: 'Drop-in Splunk Universal Forwarder / HEC compatible HTTP receiver.',
    defaultEndpoint: '0.0.0.0:8088',
    defaultCompression: 'gzip',
    defaultAuthMode: 'splunk',
    defaultTokenEnv: 'HEC_INTAKE_TOKEN',
  },
  {
    id: 'src_datadog',
    name: 'Datadog Agent Intake',
    shortName: 'Datadog In',
    category: 'source',
    protocol: 'HTTP · /api/v2/logs',
    summary: 'Receive logs directly from existing Datadog Agents before billing.',
    defaultEndpoint: '0.0.0.0:8090',
    defaultCompression: 'gzip',
    defaultAuthMode: 'api_key',
    defaultTokenEnv: 'DD_INTAKE_KEY',
  },
  {
    id: 'src_fluent',
    name: 'Fluent Forward',
    shortName: 'Fluent Bit',
    category: 'source',
    protocol: 'TCP · MsgPack Forward v1',
    summary: 'Native MessagePack receiver for Fluentd and Fluent Bit agents.',
    defaultEndpoint: '0.0.0.0:24224',
    defaultCompression: 'none',
    defaultAuthMode: 'none',
    defaultTokenEnv: '',
  },
  {
    id: 'src_beats',
    name: 'Elastic Beats',
    shortName: 'Elastic Beats',
    category: 'source',
    protocol: 'TCP / TLS · Lumberjack v2',
    summary: 'Native Rust Filebeat, Metricbeat & Winlogbeat receiver with zlib & mandatory ACK.',
    defaultEndpoint: '0.0.0.0:5044',
    defaultCompression: 'none',
    defaultAuthMode: 'none',
    defaultTokenEnv: '',
  },
  {
    id: 'src_kinesis',
    name: 'AWS Kinesis Consumer',
    shortName: 'Kinesis In',
    category: 'source',
    protocol: 'HTTPS · SigV4 GetRecords',
    summary: 'Shard-aware AWS Kinesis Data Streams consumer with atomic sequence checkpoints.',
    defaultEndpoint: 'https://kinesis.us-east-1.amazonaws.com',
    defaultCompression: 'none',
    defaultAuthMode: 'aws_sigv4',
    defaultTokenEnv: 'AWS_SECRET_ACCESS_KEY',
    resourceLabel: 'Stream Name',
    defaultResource: 'app-telemetry',
    defaultRegion: 'us-east-1',
    hasRegion: true,
    hasTlsProxy: true,
  },
  {
    id: 'src_pubsub',
    name: 'Google Cloud Pub/Sub Pull',
    shortName: 'Pub/Sub In',
    category: 'source',
    protocol: 'HTTPS · OAuth2 RS256 Pull',
    summary: 'Pull-and-acknowledge GCP Pub/Sub consumer with native RS256 Service Account auth.',
    defaultEndpoint: 'https://pubsub.googleapis.com',
    defaultCompression: 'none',
    defaultAuthMode: 'bearer',
    defaultTokenEnv: 'GCP_ACCESS_TOKEN',
    resourceLabel: 'Subscription',
    defaultResource: 'projects/my-proj/subscriptions/hallow-sub',
    hasTlsProxy: true,
  },
  {
    id: 'src_event_hubs',
    name: 'Azure Event Hubs Consumer',
    shortName: 'Event Hubs In',
    category: 'source',
    protocol: 'Kafka TLS · SASL/PLAIN',
    summary: 'Consume Azure Event Hubs partitions over native TLS SASL/PLAIN Kafka wire.',
    defaultEndpoint: 'my-ns.servicebus.windows.net',
    defaultCompression: 'zstd',
    defaultAuthMode: 'auto',
    defaultTokenEnv: 'AZURE_EVENT_HUBS_CONN_STR',
    resourceLabel: 'Event Hub',
    defaultResource: 'telemetry',
    hasTlsProxy: true,
  },
  {
    id: 'src_nats',
    name: 'NATS / JetStream Subscriber',
    shortName: 'NATS In',
    category: 'source',
    protocol: 'TCP / TLS · SUB / HMSG',
    summary: 'Native Rust NATS subscriber with queue groups, headers, and reconnects.',
    defaultEndpoint: '127.0.0.1:4222',
    defaultCompression: 'none',
    defaultAuthMode: 'bearer',
    defaultTokenEnv: 'NATS_AUTH_TOKEN',
    resourceLabel: 'Subject',
    defaultResource: 'app.logs.>',
    hasTlsProxy: true,
  },
  {
    id: 'src_metrics_line',
    name: 'InfluxDB / Graphite Metrics',
    shortName: 'Influx / Graphite',
    category: 'source',
    protocol: 'HTTP /write · TCP :2003',
    summary: 'Ingest InfluxDB Line Protocol (/api/v2/write) and Graphite plaintext metrics.',
    defaultEndpoint: '0.0.0.0:8086',
    defaultCompression: 'gzip',
    defaultAuthMode: 'none',
    defaultTokenEnv: '',
    resourceLabel: 'Graphite TCP Addr',
    defaultResource: '0.0.0.0:2003',
  },
  {
    id: 'src_gelf',
    name: 'GELF (Graylog)',
    shortName: 'GELF In',
    category: 'source',
    protocol: 'UDP Chunked · TCP · HTTP',
    summary: 'Graylog Extended Log Format receiver supporting gzip/zlib and chunk reassembly.',
    defaultEndpoint: '0.0.0.0:12201',
    defaultCompression: 'gzip',
    defaultAuthMode: 'none',
    defaultTokenEnv: '',
  },
  {
    id: 'src_snmp',
    name: 'SNMP Traps v1 / v2c',
    shortName: 'SNMP Traps',
    category: 'source',
    protocol: 'UDP · ASN.1 BER :1162',
    summary: 'Native Rust ASN.1 BER decoder for network router, switch, and firewall SNMP traps.',
    defaultEndpoint: '0.0.0.0:1162',
    defaultCompression: 'none',
    defaultAuthMode: 'none',
    defaultTokenEnv: '',
  },
  {
    id: 'src_wef',
    name: 'Windows Event Forwarding',
    shortName: 'WEF / EVTX',
    category: 'source',
    protocol: 'HTTP · /wef & WinRM SOAP',
    summary: 'Native Rust XML & WinRM SOAP Windows Event Log collector with entity-bomb defense.',
    defaultEndpoint: '0.0.0.0:8088',
    defaultCompression: 'gzip',
    defaultAuthMode: 'bearer',
    defaultTokenEnv: 'WEF_BEARER_TOKEN',
  },
  {
    id: 'src_col_okta',
    name: 'Okta System Log',
    shortName: 'Okta Collector',
    category: 'source',
    protocol: 'SaaS · SSWS + Link Cursor',
    summary: 'Turnkey scheduled collector for Okta System Log API with 429 Retry-After & checkpointing.',
    defaultEndpoint: 'https://your-org.okta.com/api/v1/logs',
    defaultCompression: 'none',
    defaultAuthMode: 'ssws',
    defaultTokenEnv: 'OKTA_API_TOKEN',
    collectorPreset: 'okta_system_log',
  },
  {
    id: 'src_col_crowdstrike',
    name: 'CrowdStrike Falcon',
    shortName: 'Falcon Collector',
    category: 'source',
    protocol: 'SaaS · OAuth2 + Cursor',
    summary: 'Scheduled CrowdStrike Falcon detection & audit collector with automatic OAuth2 token refresh.',
    defaultEndpoint: 'https://api.crowdstrike.com/detects/queries/detects/v1',
    defaultCompression: 'none',
    defaultAuthMode: 'oauth2_client_credentials',
    defaultTokenEnv: 'FALCON_CLIENT_SECRET',
    collectorPreset: 'crowdstrike_falcon',
    defaultOAuthTokenUrl: 'https://api.crowdstrike.com/oauth2/token',
  },
  {
    id: 'src_col_m365',
    name: 'Microsoft 365 / Entra ID',
    shortName: 'M365 Entra',
    category: 'source',
    protocol: 'SaaS · Graph OAuth2 + nextLink',
    summary: 'Scheduled Microsoft Graph Entra sign-in & audit log collector with @odata.nextLink paging.',
    defaultEndpoint: 'https://graph.microsoft.com/v1.0/auditLogs/signIns',
    defaultCompression: 'none',
    defaultAuthMode: 'oauth2_client_credentials',
    defaultTokenEnv: 'ENTRA_CLIENT_SECRET',
    collectorPreset: 'm365_entra',
    defaultOAuthTokenUrl: 'https://login.microsoftonline.com/tenant-id/oauth2/v2.0/token',
  },
  {
    id: 'src_col_github',
    name: 'GitHub Audit Log',
    shortName: 'GitHub Audit',
    category: 'source',
    protocol: 'SaaS · Bearer + Link Cursor',
    summary: 'Scheduled GitHub Enterprise & Organization audit log collector with API version headers.',
    defaultEndpoint: 'https://api.github.com/orgs/my-org/audit-log',
    defaultCompression: 'none',
    defaultAuthMode: 'bearer',
    defaultTokenEnv: 'GITHUB_AUDIT_TOKEN',
    collectorPreset: 'github_audit',
  },
  {
    id: 'src_col_wiz',
    name: 'Wiz Security',
    shortName: 'Wiz Collector',
    category: 'source',
    protocol: 'SaaS · OAuth2 + endCursor',
    summary: 'Turnkey Wiz cloud security findings & audit collector with pageInfo.endCursor pagination.',
    defaultEndpoint: 'https://api.us1.app.wiz.io/v1/audit-logs',
    defaultCompression: 'none',
    defaultAuthMode: 'oauth2_client_credentials',
    defaultTokenEnv: 'WIZ_CLIENT_SECRET',
    collectorPreset: 'wiz',
    defaultOAuthTokenUrl: 'https://auth.app.wiz.io/oauth/token',
  },
  {
    id: 'src_col_palo_alto',
    name: 'Palo Alto Cortex',
    shortName: 'Cortex XDR',
    category: 'source',
    protocol: 'SaaS · API Key + Cursor',
    summary: 'Scheduled Palo Alto Cortex XDR & firewall alert collector with crash-safe cursors.',
    defaultEndpoint: 'https://api.xdr.paloaltonetworks.com/public_api/v1/alerts/get_alerts',
    defaultCompression: 'none',
    defaultAuthMode: 'api_key',
    defaultTokenEnv: 'CORTEX_API_KEY',
    collectorPreset: 'palo_alto',
  },
  {
    id: 'src_col_salesforce',
    name: 'Salesforce Event Log',
    shortName: 'Salesforce',
    category: 'source',
    protocol: 'SaaS · OAuth2 + nextRecordsUrl',
    summary: 'Scheduled Salesforce EventLogFile & Shield audit collector with relative cursor paging.',
    defaultEndpoint: 'https://org.my.salesforce.com/services/data/v60.0/query?q=SELECT+Id+FROM+EventLogFile',
    defaultCompression: 'none',
    defaultAuthMode: 'oauth2_client_credentials',
    defaultTokenEnv: 'SALESFORCE_CLIENT_SECRET',
    collectorPreset: 'salesforce',
    defaultOAuthTokenUrl: 'https://login.salesforce.com/services/oauth2/token',
  },
  {
    id: 'src_col_workday',
    name: 'Workday Audit',
    shortName: 'Workday',
    category: 'source',
    protocol: 'SaaS · OAuth2 + Cursor',
    summary: 'Scheduled Workday user activity & HR security audit collector with OAuth2 token refresh.',
    defaultEndpoint: 'https://wd2-impl-services1.workday.com/ccx/api/v1/tenant/auditLogs',
    defaultCompression: 'none',
    defaultAuthMode: 'oauth2_client_credentials',
    defaultTokenEnv: 'WORKDAY_CLIENT_SECRET',
    collectorPreset: 'workday',
    defaultOAuthTokenUrl: 'https://wd2-impl-services1.workday.com/ccx/oauth2/tenant/token',
  },
  {
    id: 'src_col_cloudflare',
    name: 'Cloudflare Enterprise',
    shortName: 'Cloudflare',
    category: 'source',
    protocol: 'SaaS · Bearer + Cursor',
    summary: 'Scheduled Cloudflare Account Audit & Zero Trust log collector with result_info.cursor.',
    defaultEndpoint: 'https://api.cloudflare.com/client/v4/accounts/acct-id/audit_logs',
    defaultCompression: 'none',
    defaultAuthMode: 'bearer',
    defaultTokenEnv: 'CLOUDFLARE_API_TOKEN',
    collectorPreset: 'cloudflare',
  },
];

export function getConnectorInfo(kind: string): ConnectorInfo {
  const normalized = kind.toLowerCase();
  const exact = CONNECTOR_CATALOG.find((c) => c.id === normalized);
  if (exact) return exact;
  return {
    id: kind,
    name: kind.replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase()),
    shortName: kind,
    category: 'destination',
    protocol: 'HTTP / Wire',
    summary: 'External telemetry connector.',
    defaultEndpoint: 'http://127.0.0.1:8080',
    defaultCompression: 'none',
    defaultAuthMode: 'auto',
    defaultTokenEnv: '',
    hasTlsProxy: true,
  };
}

interface ConnectorIconProps {
  kind: string;
  size?: number;
}

function resolveOfficialBrandMark(kind: string): OfficialBrandMark | undefined {
  const k = kind.toLowerCase().replace(/^src_/, '');
  if (k.startsWith('datadog')) return OFFICIAL_BRAND_ICONS.datadog;
  if (k.startsWith('splunk')) return OFFICIAL_BRAND_ICONS.splunk;
  if (k === 'otlp_http' || k === 'otlp_grpc' || k === 'otlp') return OFFICIAL_BRAND_ICONS.otlp;
  if (k === 'prometheus_scrape' || k === 'prom_remote_write') {
    return OFFICIAL_BRAND_ICONS.prom_remote_write;
  }
  if (k === 's3_lake' || k === 's3') return OFFICIAL_BRAND_ICONS.s3;
  if (k === 'logscale' || k === 'col_crowdstrike') return OFFICIAL_BRAND_ICONS.crowdstrike;
  return OFFICIAL_BRAND_ICONS[k];
}

export function ConnectorIcon(props: ConnectorIconProps) {
  const s = () => props.size ?? 20;
  const k = () => props.kind.toLowerCase().replace(/^src_/, '');
  const brand = () => resolveOfficialBrandMark(props.kind);

  return (
    <Show
      when={brand()}
      fallback={
        <span
          class="conn-icon conn-icon--proto"
          style={{ 'inline-size': `${s()}px`, 'block-size': `${s()}px` }}
          aria-hidden="true"
        >
          <Switch
            fallback={
              /* Generic HTTP Webhook protocol icon */
              <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
                <path
                  d="M9.5 14.5 14.5 9.5M8.2 11.4l-1.5 1.5a3 3 0 1 0 4.2 4.2l1.5-1.5M15.8 12.6l1.5-1.5a3 3 0 1 0-4.2-4.2l-1.5 1.5"
                  stroke="currentColor"
                  stroke-width="1.8"
                  stroke-linecap="round"
                />
              </svg>
            }
          >
            {/* RFC 5424 / 3164 Syslog open-standard protocol icon */}
            <Match when={k() === 'syslog'}>
              <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
                <path
                  d="M6.5 8.5 10.5 12l-4 3.5M12 15.5h5.5"
                  stroke="currentColor"
                  stroke-width="1.9"
                  stroke-linecap="round"
                  stroke-linejoin="round"
                />
              </svg>
            </Match>

            {/* RFC SNMP Traps open-standard protocol icon */}
            <Match when={k() === 'snmp'}>
              <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
                <circle cx="12" cy="14.8" r="2.2" fill="currentColor" />
                <path
                  d="M8.5 11.4a5 5 0 0 1 7 0M6 8.8a8.5 8.5 0 0 1 12 0"
                  stroke="currentColor"
                  stroke-width="1.8"
                  stroke-linecap="round"
                />
              </svg>
            </Match>

            {/* Generic OS /proc Host Metrics technical glyph */}
            <Match when={k() === 'host_metrics'}>
              <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
                <rect
                  x="6.5"
                  y="6.5"
                  width="11"
                  height="11"
                  rx="2"
                  stroke="currentColor"
                  stroke-width="1.7"
                />
                <path
                  d="M9.5 12h1.5l1.2-2.5 1.6 5 1.2-2.5H15M9.5 3.5v3M14.5 3.5v3M9.5 17.5v3M14.5 17.5v3M3.5 9.5h3M3.5 14.5h3M17.5 9.5h3M17.5 14.5h3"
                  stroke="currentColor"
                  stroke-width="1.5"
                  stroke-linecap="round"
                  stroke-linejoin="round"
                />
              </svg>
            </Match>

            {/* Generic Linux systemd-journald technical glyph */}
            <Match when={k() === 'journald'}>
              <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
                <rect
                  x="4.5"
                  y="4.5"
                  width="15"
                  height="15"
                  rx="2.2"
                  stroke="currentColor"
                  stroke-width="1.7"
                />
                <path
                  d="M8 9h8M8 12.5h6M8 16h4"
                  stroke="currentColor"
                  stroke-width="1.7"
                  stroke-linecap="round"
                />
              </svg>
            </Match>

            {/* Generic Unix Domain Socket technical glyph */}
            <Match when={k() === 'unix_socket'}>
              <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
                <circle cx="12" cy="12" r="7.5" stroke="currentColor" stroke-width="1.7" />
                <circle cx="9.2" cy="10.5" r="1.2" fill="currentColor" />
                <circle cx="14.8" cy="10.5" r="1.2" fill="currentColor" />
                <path
                  d="M9.5 15h5"
                  stroke="currentColor"
                  stroke-width="1.8"
                  stroke-linecap="round"
                />
              </svg>
            </Match>

            {/* Generic Local Log Files / CRI Container Log Tailer glyph */}
            <Match when={k() === 'files'}>
              <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
                <path
                  d="M7 4.5h6.8L17.5 8.2V19a1.5 1.5 0 0 1-1.5 1.5H7A1.5 1.5 0 0 1 5.5 19V6A1.5 1.5 0 0 1 7 4.5Z"
                  stroke="currentColor"
                  stroke-width="1.7"
                  stroke-linejoin="round"
                />
                <path
                  d="M13.5 4.5v4h4M8.5 12h7M8.5 15.5h5"
                  stroke="currentColor"
                  stroke-width="1.6"
                  stroke-linecap="round"
                  stroke-linejoin="round"
                />
              </svg>
            </Match>
          </Switch>
        </span>
      }
    >
      {(mark) => (
        <span
          class={`conn-icon conn-icon--${mark().tone}`}
          style={{ 'inline-size': `${s()}px`, 'block-size': `${s()}px` }}
          aria-hidden="true"
        >
          <img
            class="conn-icon-img"
            src={mark().src}
            alt=""
            width={s()}
            height={s()}
            decoding="async"
            draggable={false}
          />
        </span>
      )}
    </Show>
  );
}
