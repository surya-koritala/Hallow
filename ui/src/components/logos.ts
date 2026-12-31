/** Official logos by connector id. Sources are listed in `src/logos/SOURCES.md`. */
const FILES = import.meta.glob<string>('../logos/*.svg', {
  eager: true,
  query: '?inline',
  import: 'default',
});

export interface Logo {
  light: string;
  /** The owner's version for dark backgrounds, or the same file */
  dark: string;
  /** Too dark to read on black and no dark version exists, so it gets a white tile there */
  tile: boolean;
}

const BY_ID: Record<string, string> = {
  azure_monitor: 'azure-monitor',
  beats: 'beats',
  bigquery: 'bigquery',
  clickhouse: 'clickhouse',
  cloudtrail: 'aws-cloudtrail',
  aws_vpc: 'aws-vpc',
  cloudwatch_logs: 'aws-cloudwatch',
  col_cloudflare: 'cloudflare',
  col_crowdstrike: 'crowdstrike',
  col_github: 'github',
  col_m365: 'microsoft-entra-id',
  col_palo_alto: 'palo-alto-networks',
  col_salesforce: 'salesforce',
  col_wiz: 'wiz-wordmark',
  col_workday: 'workday-wordmark',
  datadog: 'datadog',
  datadog_logs: 'datadog',
  datadog_series: 'datadog',
  elastic_bulk: 'elasticsearch',
  event_hubs: 'azure-event-hubs',
  fluent: 'fluent-bit',
  gcp_logging: 'cloud-logging',
  google_secops: 'google-secops',
  k8s_events: 'kubernetes',
  kafka: 'kafka',
  kinesis: 'aws-kinesis-data-streams',
  logscale: 'crowdstrike',
  loki: 'grafana-loki',
  metrics_line: 'influxdata',
  nats: 'nats',
  nginx: 'nginx',
  opensearch: 'opensearch',
  otlp: 'opentelemetry',
  otlp_grpc: 'opentelemetry',
  otlp_http: 'opentelemetry',
  pagerduty: 'pagerduty',
  prom_remote_write: 'prometheus',
  prometheus_scrape: 'prometheus',
  pubsub: 'pubsub',
  redpanda: 'redpanda',
  s3: 'aws-s3',
  s3_lake: 'aws-s3',
  sentinel: 'microsoft-sentinel',
  slack: 'slack',
  snowflake: 'snowflake',
  splunk_hec: 'splunk-wordmark',
  splunk_s2s: 'splunk-wordmark',
  wef: 'windows',
  windows_events: 'windows',
};

const TILE = new Set(['kafka', 'elasticsearch', 'beats']);

const src = (name: string): string | undefined => FILES[`../logos/${name}.svg`];

export function logoFor(kind: string): Logo | undefined {
  const name = BY_ID[kind.toLowerCase().replace(/^src_/, '')];
  const light = name && src(name);
  if (!light) return undefined;
  return { light, dark: src(`${name}-on-dark`) ?? light, tile: TILE.has(name) };
}
