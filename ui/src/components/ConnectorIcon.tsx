import { Match, Switch } from 'solid-js';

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
  isKafka?: boolean;
  isSyslog?: boolean;
  isColdLake?: boolean;
  hasWireFormat?: boolean;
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
    protocol: 'HTTP · JSONEachRow / RowBinary',
    summary: 'Columnar OLAP sink with JSONEachRow or native LEB128 RowBinary and Zstd batches.',
    defaultEndpoint: 'http://127.0.0.1:8123',
    defaultCompression: 'zstd',
    defaultAuthMode: 'basic',
    defaultTokenEnv: 'CLICKHOUSE_PASSWORD',
    databaseLabel: 'Database',
    defaultDatabase: 'default',
    resourceLabel: 'Table',
    defaultResource: 'hallow_logs',
    hasWireFormat: true,
  },
  {
    id: 'kafka',
    name: 'Apache Kafka',
    shortName: 'Kafka',
    category: 'destination',
    protocol: 'Produce v3 · Wire',
    summary: 'Pure-Rust Kafka wire producer with RecordBatch v2, SASL, and Zstd framing.',
    defaultEndpoint: '127.0.0.1:9092',
    defaultCompression: 'zstd',
    defaultAuthMode: 'none',
    defaultTokenEnv: 'KAFKA_SASL_PASSWORD',
    resourceLabel: 'Topic',
    defaultResource: 'hallow-events',
    isKafka: true,
  },
  {
    id: 'redpanda',
    name: 'Redpanda',
    shortName: 'Redpanda',
    category: 'destination',
    protocol: 'Kafka v3 · Zero-JVM',
    summary: 'High-throughput Kafka-compatible streaming target with native Zstd batches.',
    defaultEndpoint: '127.0.0.1:19092',
    defaultCompression: 'zstd',
    defaultAuthMode: 'none',
    defaultTokenEnv: 'REDPANDA_SASL_PASSWORD',
    resourceLabel: 'Topic',
    defaultResource: 'telemetry-raw',
    isKafka: true,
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
  },
  {
    id: 'elastic_bulk',
    name: 'Elasticsearch / OpenSearch',
    shortName: 'Elasticsearch',
    category: 'destination',
    protocol: 'HTTP · _bulk NDJSON',
    summary: 'High-speed NDJSON bulk indexer compatible with Elasticsearch & OpenSearch.',
    defaultEndpoint: 'https://es.internal:9200/_bulk',
    defaultCompression: 'gzip',
    defaultAuthMode: 'api_key',
    defaultTokenEnv: 'ELASTIC_API_KEY',
    resourceLabel: 'Index',
    defaultResource: 'hallow-logs',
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
  },
  {
    id: 'otlp_http',
    name: 'OpenTelemetry OTLP',
    shortName: 'OTLP',
    category: 'destination',
    protocol: 'HTTP/2 · Protobuf',
    summary: 'Zero-reallocation OTLP wire forwarder for traces, logs, and metrics.',
    defaultEndpoint: 'http://127.0.0.1:4318',
    defaultCompression: 'gzip',
    defaultAuthMode: 'bearer',
    defaultTokenEnv: 'OTLP_AUTH_TOKEN',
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
  },
  {
    id: 's3_lake',
    name: 'AWS S3 Cold Lake',
    shortName: 'AWS S3',
    category: 'destination',
    protocol: 'Apache Parquet · Zstd',
    summary: '100% lossless columnar Parquet archive to S3, GCS, or Azure Blob for DuckDB replay.',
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
  },
  {
    id: 'kinesis',
    name: 'AWS Kinesis Data Streams',
    shortName: 'AWS Kinesis',
    category: 'destination',
    protocol: 'HTTPS · SigV4 PutRecords',
    summary: 'Pure-Rust SigV4 Kinesis PutRecords sink with Base64 records and partition keys.',
    defaultEndpoint: 'https://kinesis.us-east-1.amazonaws.com',
    defaultCompression: 'none',
    defaultAuthMode: 'aws_sigv4',
    defaultTokenEnv: 'AWS_SECRET_ACCESS_KEY',
    resourceLabel: 'Stream Name',
    defaultResource: 'hallow-events',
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
  },
  {
    id: 'event_hubs',
    name: 'Azure Event Hubs',
    shortName: 'Event Hubs',
    category: 'destination',
    protocol: 'HTTPS · SAS Batch JSON',
    summary: 'Pure-Rust HMAC-SHA256 SAS authenticated batch sink for Azure Event Hubs.',
    defaultEndpoint: 'https://my-ns.servicebus.windows.net/hallow-events/messages',
    defaultCompression: 'gzip',
    defaultAuthMode: 'event_hubs_sas',
    defaultTokenEnv: 'AZURE_EVENT_HUBS_KEY',
  },
  {
    id: 'nats',
    name: 'NATS / JetStream',
    shortName: 'NATS',
    category: 'destination',
    protocol: 'TCP / TLS · Native PUB',
    summary: 'Pure-Rust NATS publisher with dynamic ${service} subject routing and token auth.',
    defaultEndpoint: '127.0.0.1:4222',
    defaultCompression: 'none',
    defaultAuthMode: 'bearer',
    defaultTokenEnv: 'NATS_AUTH_TOKEN',
    resourceLabel: 'Subject',
    defaultResource: 'telemetry.${service}',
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
    id: 'src_kafka',
    name: 'Apache Kafka Consumer',
    shortName: 'Kafka Source',
    category: 'source',
    protocol: 'Fetch v11 · Consumer Group',
    summary: 'Native pure-Rust Kafka/Redpanda consumer pulling directly into pipelines.',
    defaultEndpoint: '127.0.0.1:9092',
    defaultCompression: 'zstd',
    defaultAuthMode: 'none',
    defaultTokenEnv: 'KAFKA_SASL_PASSWORD',
    resourceLabel: 'Topic',
    defaultResource: 'raw-logs',
    isKafka: true,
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
    summary: 'Pure-Rust Filebeat, Metricbeat & Winlogbeat receiver with zlib & mandatory ACK.',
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
    defaultAuthMode: 'event_hubs_sas',
    defaultTokenEnv: 'AZURE_EVENT_HUBS_CONN_STR',
    resourceLabel: 'Event Hub',
    defaultResource: 'telemetry',
  },
  {
    id: 'src_nats',
    name: 'NATS / JetStream Subscriber',
    shortName: 'NATS In',
    category: 'source',
    protocol: 'TCP / TLS · SUB / HMSG',
    summary: 'Native pure-Rust NATS subscriber with queue groups, headers, and reconnects.',
    defaultEndpoint: '127.0.0.1:4222',
    defaultCompression: 'none',
    defaultAuthMode: 'bearer',
    defaultTokenEnv: 'NATS_AUTH_TOKEN',
    resourceLabel: 'Subject',
    defaultResource: 'app.logs.>',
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
    summary: 'Pure-Rust ASN.1 BER decoder for network router, switch, and firewall SNMP traps.',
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
    summary: 'Pure-Rust XML & WinRM SOAP Windows Event Log collector with entity-bomb defense.',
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
  };
}

interface ConnectorIconProps {
  kind: string;
  size?: number;
}

export function ConnectorIcon(props: ConnectorIconProps) {
  const s = () => props.size ?? 20;
  const k = () => props.kind.toLowerCase().replace(/^src_/, '');

  return (
    <span
      class="conn-icon"
      style={{ 'inline-size': `${s()}px`, 'block-size': `${s()}px` }}
      aria-hidden="true"
    >
      <Switch
        fallback={
          /* Generic Webhook / Link mark */
          <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
            <rect width="24" height="24" rx="5.5" fill="var(--bg-hover)" />
            <path
              d="M9.5 14.5 14.5 9.5M8.2 11.4l-1.5 1.5a3 3 0 1 0 4.2 4.2l1.5-1.5M15.8 12.6l1.5-1.5a3 3 0 1 0-4.2-4.2l-1.5 1.5"
              stroke="var(--text-primary)"
              stroke-width="1.7"
              stroke-linecap="round"
            />
          </svg>
        }
      >
        {/* ClickHouse: iconic vertical bar mark (red-tipped left bar + gold columns) */}
        <Match when={k() === 'clickhouse'}>
          <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
            <rect width="24" height="24" rx="5.5" fill="#1A1914" />
            <rect x="4" y="5" width="2.4" height="11" rx="0.6" fill="#FFCC01" />
            <rect x="4" y="16" width="2.4" height="3" rx="0.5" fill="#FF2B2B" />
            <rect x="7.8" y="5" width="2.4" height="14" rx="0.6" fill="#FFCC01" />
            <rect x="11.6" y="5" width="2.4" height="14" rx="0.6" fill="#FFCC01" />
            <rect x="15.4" y="5" width="2.4" height="14" rx="0.6" fill="#FFCC01" />
            <rect x="19.2" y="10.2" width="2.2" height="3.6" rx="0.5" fill="#FFCC01" />
          </svg>
        </Match>

        {/* Apache Kafka: connected node constellation */}
        <Match when={k() === 'kafka'}>
          <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
            <rect width="24" height="24" rx="5.5" fill="#18181B" />
            <path
              d="M9.5 6.8v10.4M11.6 10.7l4.3-2.5M11.6 13.3l4.3 2.5"
              stroke="#FFFFFF"
              stroke-width="1.5"
              stroke-linecap="round"
            />
            <circle cx="9.5" cy="5.5" r="2" fill="#18181B" stroke="#FFFFFF" stroke-width="1.6" />
            <circle cx="9.5" cy="12" r="2.3" fill="#18181B" stroke="#FFFFFF" stroke-width="1.6" />
            <circle cx="9.5" cy="18.5" r="2" fill="#18181B" stroke="#FFFFFF" stroke-width="1.6" />
            <circle cx="17.2" cy="7.5" r="1.9" fill="#18181B" stroke="#FFFFFF" stroke-width="1.6" />
            <circle cx="17.2" cy="16.5" r="1.9" fill="#18181B" stroke="#FFFFFF" stroke-width="1.6" />
          </svg>
        </Match>

        {/* Redpanda: crimson geometric emblem */}
        <Match when={k() === 'redpanda'}>
          <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
            <rect width="24" height="24" rx="5.5" fill="#E2401B" />
            <path
              d="M7 9.5 9.2 6l2.8 1.8L14.8 6 17 9.5c1 2.2.4 5.4-1.8 7.1L12 19l-3.2-2.4C6.6 14.9 6 11.7 7 9.5Z"
              fill="#FFFFFF"
            />
            <circle cx="10" cy="11.8" r="1.1" fill="#18181B" />
            <circle cx="14" cy="11.8" r="1.1" fill="#18181B" />
            <path d="M10.8 14.4h2.4l-1.2 1.3-1.2-1.3Z" fill="#E2401B" />
          </svg>
        </Match>

        {/* Datadog: official #632CA6 emblem */}
        <Match when={k().startsWith('datadog')}>
          <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
            <rect width="24" height="24" rx="5.5" fill="#632CA6" />
            <path
              d="M7.4 7.5 10 9.4h4l2.6-1.9.9 4.7-1.6 3.9-3.9 2.2-3.9-2.2-1.6-3.9.9-4.7Z"
              fill="#FFFFFF"
            />
            <circle cx="10.2" cy="12" r="1" fill="#632CA6" />
            <circle cx="13.8" cy="12" r="1" fill="#632CA6" />
            <path d="M11 14.3h2l-1 1.2-1-1.2Z" fill="#632CA6" />
          </svg>
        </Match>

        {/* Splunk: crisp signature > chevron */}
        <Match when={k().startsWith('splunk')}>
          <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
            <rect width="24" height="24" rx="5.5" fill="#131618" />
            <path
              d="M7.5 6.8 17.5 12l-10 5.2v-2.7l5-2.5-5-2.5V6.8Z"
              fill="#65A637"
            />
          </svg>
        </Match>

        {/* Grafana Loki: amber log stack */}
        <Match when={k() === 'loki'}>
          <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
            <rect width="24" height="24" rx="5.5" fill="#1F160E" />
            <rect x="5" y="15.5" width="14" height="2.6" rx="0.8" fill="#F46800" />
            <rect x="6" y="6" width="2.4" height="8" rx="0.7" fill="#F9BA15" />
            <rect x="10.2" y="8" width="2.4" height="6" rx="0.7" fill="#F4801A" />
            <rect x="14.4" y="5.5" width="2.4" height="8.5" rx="0.7" fill="#F9BA15" />
          </svg>
        </Match>

        {/* Elasticsearch / OpenSearch: tri-color stacked arcs */}
        <Match when={k() === 'elastic_bulk'}>
          <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
            <rect width="24" height="24" rx="5.5" fill="#101820" />
            <path d="M6.5 8.5a6.5 6.5 0 0 1 10.6-1.4l-2.3 2.4H6.5V8.5Z" fill="#FEC514" />
            <rect x="5.5" y="10.6" width="12.5" height="2.8" rx="1.4" fill="#00BFB3" />
            <path d="M6.5 15.5h8.3l2.3 2.4A6.5 6.5 0 0 1 6.5 15.5Z" fill="#F04E98" />
          </svg>
        </Match>

        {/* Prometheus: coral flame ring */}
        <Match when={k() === 'prom_remote_write'}>
          <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
            <rect width="24" height="24" rx="5.5" fill="#E6522C" />
            <path
              d="M12 5.2c1.2 1.8.4 3.2 1.7 4.4 1.2 1.1 1.7 2.8.8 4.4H9.5c-.9-1.6-.4-3.3.8-4.4C11.6 8.4 10.8 7 12 5.2Z"
              fill="#FFFFFF"
            />
            <rect x="7.5" y="15.5" width="9" height="1.6" rx="0.8" fill="#FFFFFF" />
            <rect x="9.5" y="18" width="5" height="1.5" rx="0.75" fill="#FFFFFF" />
          </svg>
        </Match>

        {/* OpenTelemetry OTLP: iconic dual-tone orbit emblem */}
        <Match when={k() === 'otlp_http' || k() === 'otlp'}>
          <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
            <rect width="24" height="24" rx="5.5" fill="#13192D" />
            <path d="M12.5 5.5 18.5 11.5l-2.2 2.2-6-6 2.2-2.2Z" fill="#F5A800" />
            <path d="M8.5 9.5 14.5 15.5l-1.8 1.8-6-6 1.8-1.8Z" fill="#5A7CFA" />
            <circle cx="8" cy="16.2" r="2.2" fill="#F5A800" />
          </svg>
        </Match>

        {/* Snowflake: cyan 6-point crystal */}
        <Match when={k() === 'snowflake'}>
          <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
            <rect width="24" height="24" rx="5.5" fill="#0B2230" />
            <path
              d="M12 4.5v15M5.5 8.25l13 7.5M18.5 8.25l-13 7.5M10 6.2 12 8l2-1.8M10 17.8 12 16l2 1.8"
              stroke="#29B5E8"
              stroke-width="1.6"
              stroke-linecap="round"
              stroke-linejoin="round"
            />
          </svg>
        </Match>

        {/* Google BigQuery: blue magnifying lens + bars */}
        <Match when={k() === 'bigquery'}>
          <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
            <rect width="24" height="24" rx="5.5" fill="#172A4A" />
            <circle cx="11" cy="11" r="5.5" stroke="#4285F4" stroke-width="2" />
            <path d="M15.2 15.2 19 19" stroke="#669DF6" stroke-width="2.2" stroke-linecap="round" />
            <rect x="8.6" y="10.5" width="1.4" height="3.2" rx="0.4" fill="#AECBFA" />
            <rect x="10.6" y="8.6" width="1.4" height="5.1" rx="0.4" fill="#FFFFFF" />
            <rect x="12.6" y="11.2" width="1.4" height="2.5" rx="0.4" fill="#AECBFA" />
          </svg>
        </Match>

        {/* AWS S3 Cold Lake: orange bucket/cube */}
        <Match when={k() === 's3_lake' || k() === 's3'}>
          <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
            <rect width="24" height="24" rx="5.5" fill="#23190E" />
            <path d="M6.5 7.5 12 5l5.5 2.5-5.5 2.5L6.5 7.5Z" fill="#FFB84D" />
            <path d="M6.5 7.5v8.2L12 18.5V10L6.5 7.5Z" fill="#E07B00" />
            <path d="M17.5 7.5v8.2L12 18.5V10l5.5-2.5Z" fill="#FF9900" />
          </svg>
        </Match>

        {/* Microsoft Sentinel: Azure shield */}
        <Match when={k() === 'sentinel'}>
          <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
            <rect width="24" height="24" rx="5.5" fill="#0B223C" />
            <path
              d="M12 4.8 6 7.4v4.4c0 3.7 2.5 6.4 6 7.6 3.5-1.2 6-3.9 6-7.6V7.4L12 4.8Z"
              fill="#0078D4"
            />
            <circle cx="12" cy="11.6" r="2.6" fill="#50E6FF" />
          </svg>
        </Match>

        {/* CrowdStrike LogScale: crimson wing */}
        <Match when={k() === 'logscale'}>
          <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
            <rect width="24" height="24" rx="5.5" fill="#E01F3D" />
            <path d="M5.5 9.5 18.5 6.5l-4.2 5.2 3.2 1.2-9.8 4.6 2.8-5.1-5-2.9Z" fill="#FFFFFF" />
          </svg>
        </Match>

        {/* Google SecOps: security shield */}
        <Match when={k() === 'google_secops'}>
          <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
            <rect width="24" height="24" rx="5.5" fill="#132238" />
            <path
              d="M12 4.8 6.2 7.3v4.5c0 3.6 2.4 6.3 5.8 7.4V4.8Z"
              fill="#4285F4"
            />
            <path
              d="M12 4.8 17.8 7.3v4.5c0 3.6-2.4 6.3-5.8 7.4V4.8Z"
              fill="#34A853"
            />
          </svg>
        </Match>

        {/* Syslog: terminal wire stream */}
        <Match when={k() === 'syslog'}>
          <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
            <rect width="24" height="24" rx="5.5" fill="#10241C" />
            <path
              d="M6.5 8.5 10.5 12l-4 3.5M12 15.5h5.5"
              stroke="#34D399"
              stroke-width="2"
              stroke-linecap="round"
              stroke-linejoin="round"
            />
          </svg>
        </Match>

        {/* Slack: 4-color official hash */}
        <Match when={k() === 'slack'}>
          <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
            <rect width="24" height="24" rx="5.5" fill="#1A1520" />
            <rect x="6" y="10.2" width="5" height="2.2" rx="1.1" fill="#36C5F0" />
            <rect x="10.2" y="6" width="2.2" height="5" rx="1.1" fill="#2EB67D" />
            <rect x="13" y="11.6" width="5" height="2.2" rx="1.1" fill="#ECB22E" />
            <rect x="11.6" y="13" width="2.2" height="5" rx="1.1" fill="#E01E5A" />
          </svg>
        </Match>

        {/* PagerDuty: emerald P emblem */}
        <Match when={k() === 'pagerduty'}>
          <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
            <rect width="24" height="24" rx="5.5" fill="#06AC38" />
            <path
              d="M8.5 6.5h4.2a3.3 3.3 0 0 1 0 6.6H10.7V17.5H8.5V6.5Zm2.2 2v2.6h1.9a1.3 1.3 0 0 0 0-2.6h-1.9Z"
              fill="#FFFFFF"
            />
          </svg>
        </Match>

        {/* Fluent Forward: blue feather/wave */}
        <Match when={k() === 'fluent'}>
          <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
            <rect width="24" height="24" rx="5.5" fill="#0E2439" />
            <path
              d="M6.5 16.5C8 10.5 12 7 18 6.5c-1.5 4.8-5 7.5-9.2 8.2l-2.3 1.8Z"
              fill="#4FA3E3"
            />
          </svg>
        </Match>

        {/* Elastic Beats: Lumberjack telemetry pulse */}
        <Match when={k() === 'beats'}>
          <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
            <rect width="24" height="24" rx="5.5" fill="#0D2228" />
            <path
              d="M5.5 12.2h3.1l1.8-4.7 3.1 9 1.9-4.3h3.1"
              stroke="#00BFB3"
              stroke-width="2"
              stroke-linecap="round"
              stroke-linejoin="round"
            />
            <circle cx="18.2" cy="7.2" r="2" fill="#FEC514" />
          </svg>
        </Match>

        {/* AWS Kinesis: purple-violet converging data streams */}
        <Match when={k() === 'kinesis'}>
          <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
            <rect width="24" height="24" rx="5.5" fill="#231438" />
            <path
              d="M5.5 7.2c3.8 0 5.4 3.8 13 3.8M5.5 12h13M5.5 16.8c3.8 0 5.4-3.8 13-3.8"
              stroke="#A78BFA"
              stroke-width="1.8"
              stroke-linecap="round"
            />
            <circle cx="18" cy="12" r="1.9" fill="#FF9900" />
          </svg>
        </Match>

        {/* Google Cloud Pub/Sub: blue fan-out mesh */}
        <Match when={k() === 'pubsub'}>
          <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
            <rect width="24" height="24" rx="5.5" fill="#132542" />
            <path
              d="M12 12 7.2 7.6M12 12l4.8-4.4M12 12v6M12 12l-5 3.6M12 12l5 3.6"
              stroke="#669DF6"
              stroke-width="1.5"
              stroke-linecap="round"
            />
            <circle cx="12" cy="12" r="2.6" fill="#4285F4" />
            <circle cx="7.2" cy="7.6" r="1.5" fill="#AECBFA" />
            <circle cx="16.8" cy="7.6" r="1.5" fill="#AECBFA" />
            <circle cx="7" cy="15.6" r="1.5" fill="#AECBFA" />
            <circle cx="17" cy="15.6" r="1.5" fill="#AECBFA" />
            <circle cx="12" cy="18" r="1.5" fill="#AECBFA" />
          </svg>
        </Match>

        {/* Azure Event Hubs: cyan/blue partitioned streams */}
        <Match when={k() === 'event_hubs'}>
          <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
            <rect width="24" height="24" rx="5.5" fill="#0B223C" />
            <rect x="5" y="6.5" width="4.5" height="2.4" rx="1" fill="#50E6FF" />
            <rect x="11" y="6.5" width="8" height="2.4" rx="1" fill="#0078D4" />
            <rect x="5" y="10.8" width="9" height="2.4" rx="1" fill="#0078D4" />
            <rect x="15.5" y="10.8" width="3.5" height="2.4" rx="1" fill="#50E6FF" />
            <rect x="5" y="15.1" width="6" height="2.4" rx="1" fill="#50E6FF" />
            <rect x="12.5" y="15.1" width="6.5" height="2.4" rx="1" fill="#0078D4" />
          </svg>
        </Match>

        {/* NATS / JetStream: emerald & sky geometric N mark */}
        <Match when={k() === 'nats'}>
          <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
            <rect width="24" height="24" rx="5.5" fill="#132533" />
            <path d="M5.5 6.5h6.5v11H5.5v-11Z" fill="#27AAE1" />
            <path d="M12 6.5h6.5v11H12v-11Z" fill="#34A574" />
            <path
              d="M8.5 14.5v-5l7 5v-5"
              stroke="#FFFFFF"
              stroke-width="2"
              stroke-linecap="round"
              stroke-linejoin="round"
            />
          </svg>
        </Match>

        {/* InfluxDB / Graphite: violet time-series line */}
        <Match when={k() === 'metrics_line'}>
          <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
            <rect width="24" height="24" rx="5.5" fill="#1B1234" />
            <path
              d="M5 16.5 9.5 11l3.5 3 6-7"
              stroke="#C084FC"
              stroke-width="2"
              stroke-linecap="round"
              stroke-linejoin="round"
            />
            <circle cx="9.5" cy="11" r="1.6" fill="#22D3EE" />
            <circle cx="13" cy="14" r="1.6" fill="#22D3EE" />
            <circle cx="19" cy="7" r="1.8" fill="#F472B6" />
          </svg>
        </Match>

        {/* GELF / Graylog: crisp crimson-slate log packet */}
        <Match when={k() === 'gelf'}>
          <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
            <rect width="24" height="24" rx="5.5" fill="#251319" />
            <rect x="5.5" y="6.5" width="13" height="3" rx="1.2" fill="#FF3633" />
            <rect x="5.5" y="10.8" width="9.5" height="2.6" rx="1.1" fill="#F9FAFB" />
            <rect x="5.5" y="14.7" width="11.5" height="2.6" rx="1.1" fill="#9CA3AF" />
          </svg>
        </Match>

        {/* SNMP Traps: network signal beacon */}
        <Match when={k() === 'snmp'}>
          <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
            <rect width="24" height="24" rx="5.5" fill="#0F2329" />
            <circle cx="12" cy="14.5" r="2.2" fill="#38BDF8" />
            <path
              d="M8.5 11.2a5 5 0 0 1 7 0M6 8.6a8.5 8.5 0 0 1 12 0"
              stroke="#7DD3FC"
              stroke-width="1.8"
              stroke-linecap="round"
            />
          </svg>
        </Match>

        {/* Windows Event Forwarding: clean azure 4-pane emblem */}
        <Match when={k() === 'wef'}>
          <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
            <rect width="24" height="24" rx="5.5" fill="#0C213A" />
            <rect x="5.5" y="5.5" width="5.8" height="5.8" rx="0.8" fill="#38BDF8" />
            <rect x="12.7" y="5.5" width="5.8" height="5.8" rx="0.8" fill="#0EA5E9" />
            <rect x="5.5" y="12.7" width="5.8" height="5.8" rx="0.8" fill="#0EA5E9" />
            <rect x="12.7" y="12.7" width="5.8" height="5.8" rx="0.8" fill="#38BDF8" />
          </svg>
        </Match>

        {/* Okta: iconic navy circle ring */}
        <Match when={k() === 'col_okta'}>
          <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
            <rect width="24" height="24" rx="5.5" fill="#00297A" />
            <circle cx="12" cy="12" r="5.5" stroke="#FFFFFF" stroke-width="3.2" />
          </svg>
        </Match>

        {/* CrowdStrike Falcon Collector */}
        <Match when={k() === 'col_crowdstrike'}>
          <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
            <rect width="24" height="24" rx="5.5" fill="#E01F3D" />
            <path d="M5.5 9.5 18.5 6.5l-4.2 5.2 3.2 1.2-9.8 4.6 2.8-5.1-5-2.9Z" fill="#FFFFFF" />
          </svg>
        </Match>

        {/* Microsoft 365 / Entra ID: azure identity diamond */}
        <Match when={k() === 'col_m365'}>
          <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
            <rect width="24" height="24" rx="5.5" fill="#0A1E38" />
            <path d="M12 5 5.5 13.5 12 19l6.5-5.5L12 5Z" fill="#0078D4" />
            <path d="M12 9.5 8.5 13.8 12 16.6l3.5-2.8L12 9.5Z" fill="#50E6FF" />
          </svg>
        </Match>

        {/* GitHub Audit Log: monochrome git branch mark */}
        <Match when={k() === 'col_github'}>
          <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
            <rect width="24" height="24" rx="5.5" fill="#18181B" />
            <circle cx="8.5" cy="7.5" r="2" stroke="#FFFFFF" stroke-width="1.6" />
            <circle cx="8.5" cy="16.5" r="2" stroke="#FFFFFF" stroke-width="1.6" />
            <circle cx="15.8" cy="10" r="2" stroke="#FFFFFF" stroke-width="1.6" />
            <path d="M8.5 9.5v5M15.8 12c0 2.5-2 3.2-5.3 3.8" stroke="#FFFFFF" stroke-width="1.6" stroke-linecap="round" />
          </svg>
        </Match>

        {/* Wiz Security: royal blue cloud sparkle */}
        <Match when={k() === 'col_wiz'}>
          <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
            <rect width="24" height="24" rx="5.5" fill="#0054FF" />
            <path
              d="M5.5 8.5 8 15.8l2.5-5.2 2.5 5.2 2.5-7.3M17.5 14.5l1.5 1.5"
              stroke="#FFFFFF"
              stroke-width="2"
              stroke-linecap="round"
              stroke-linejoin="round"
            />
            <circle cx="18" cy="9.2" r="1.4" fill="#93C5FD" />
          </svg>
        </Match>

        {/* Palo Alto Cortex: bright orange twin chevrons */}
        <Match when={k() === 'col_palo_alto'}>
          <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
            <rect width="24" height="24" rx="5.5" fill="#23120B" />
            <path d="M5.5 15.5 10 8.5l2.5 3.8-4.5 7-2.5-3.8Z" fill="#FA582D" />
            <path d="M11.5 11.7 16 4.8l2.5 3.7-4.5 7-2.5-3.8Z" fill="#FF8C66" />
          </svg>
        </Match>

        {/* Salesforce: iconic sky cloud */}
        <Match when={k() === 'col_salesforce'}>
          <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
            <rect width="24" height="24" rx="5.5" fill="#00A1E0" />
            <path
              d="M8.4 16.5h7.6a3.2 3.2 0 0 0 .5-6.4 4.2 4.2 0 0 0-8-1.1 3.4 3.4 0 0 0-.1 7.5Z"
              fill="#FFFFFF"
            />
          </svg>
        </Match>

        {/* Workday: royal blue arch + golden sun */}
        <Match when={k() === 'col_workday'}>
          <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
            <rect width="24" height="24" rx="5.5" fill="#0B3B8C" />
            <path
              d="M6 12.2a6 6 0 0 1 12 0"
              stroke="#F59E0B"
              stroke-width="2.2"
              stroke-linecap="round"
            />
            <path
              d="M7 13.5 9.2 18l2.8-3.8 2.8 3.8 2.2-4.5"
              stroke="#FFFFFF"
              stroke-width="1.8"
              stroke-linecap="round"
              stroke-linejoin="round"
            />
          </svg>
        </Match>

        {/* Cloudflare: warm orange edge cloud */}
        <Match when={k() === 'col_cloudflare'}>
          <svg width={s()} height={s()} viewBox="0 0 24 24" fill="none">
            <rect width="24" height="24" rx="5.5" fill="#1F140A" />
            <path
              d="M6.8 15.8h10.4a2.6 2.6 0 0 0 .4-5.2 3.8 3.8 0 0 0-7.3-.9 2.9 2.9 0 0 0-3.5 6.1Z"
              fill="#F38020"
            />
            <path d="M15.2 15.8h2.6a2 2 0 0 0 .2-4h-1.8l-1 4Z" fill="#FAAE40" />
          </svg>
        </Match>
      </Switch>
    </span>
  );
}
