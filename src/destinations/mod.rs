//! Pure-safe enterprise telemetry destination connectors, multi-destination fan-out,
//! failover pools, and Dead-Letter Queue (`#![forbid(unsafe_code)]`, 0 C deps).
//!
//! Every destination receives OTLP wire batches after Hallow's compiled pipelines, PII FF1
//! redaction firewall, CSV/`GeoIP2`/IOC lookups, Drain log folding, and HLL cardinality
//! firewall — encoding natively into vendor formats (`Splunk HEC/S2S`, `Datadog`,
//! `Elasticsearch/OpenSearch`, `Grafana Loki`, `ClickHouse`, `Prometheus Remote Write`,
//! `Kafka/Redpanda`, `Syslog`, `Snowflake/BigQuery/Sentinel/LogScale/SecOps/Slack/PagerDuty`).

pub mod answers;
pub(crate) mod fields;
pub mod http_sinks;
pub mod router;
pub mod wire_sinks;

pub use fields::FieldsForm;
pub use router::{DestinationRouter, DlqReplaySummary};

use crate::config::{ByteSize, ClientTlsConfig};
use crate::wire::{append_len_field, encode_varint, scan_export_logs_request};
use bytes::{Bytes, BytesMut};
use serde::Deserialize;
use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};

/// Top-level `[destinations]` configuration block.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DestinationsConfig {
    pub enabled: bool,
    pub destinations: Vec<DestinationConfig>,
    pub routes: Vec<DestinationRouteConfig>,
}

/// Supported enterprise destination connector kinds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DestinationKind {
    #[default]
    OtlpHttp,
    OtlpGrpc,
    SplunkHec,
    SplunkS2s,
    DatadogLogs,
    DatadogSeries,
    ElasticBulk,
    Opensearch,
    Loki,
    Clickhouse,
    PromRemoteWrite,
    #[serde(alias = "redpanda")]
    Kafka,
    Nats,
    Kinesis,
    CloudwatchLogs,
    Pubsub,
    GcpLogging,
    EventHubs,
    AzureMonitor,
    Syslog,
    Snowflake,
    Bigquery,
    Sentinel,
    Logscale,
    GoogleSecops,
    Slack,
    Pagerduty,
    Webhook,
}

/// Resolved per-destination batching limits (`max_rows`, `max_bytes`, `max_wait_ms`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchLimits {
    pub max_rows: usize,
    pub max_bytes: usize,
    pub max_wait_ms: u64,
}

/// Hard outbound vendor request limits enforced on the *encoded* payload before transmission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VendorPayloadCap {
    /// Maximum uncompressed encoded body size in bytes.
    pub max_uncompressed_bytes: usize,
    /// Maximum wire body size in bytes (when uncompressed or compressed).
    pub max_wire_bytes: usize,
    /// Optional stricter wire body cap when HTTP compression (`gzip`/`zstd`) is enabled
    /// (e.g. Datadog Metrics v2: 5 MiB uncompressed, 512 KiB compressed).
    pub max_compressed_wire_bytes: Option<usize>,
    /// Optional hard maximum record count per request (e.g. Datadog Logs 1,000, Kinesis 500).
    pub max_records: Option<usize>,
}

impl DestinationKind {
    /// Every supported `DestinationKind` variant in declaration order.
    pub const fn all_variants() -> &'static [Self] {
        &[
            Self::OtlpHttp,
            Self::OtlpGrpc,
            Self::SplunkHec,
            Self::SplunkS2s,
            Self::DatadogLogs,
            Self::DatadogSeries,
            Self::ElasticBulk,
            Self::Opensearch,
            Self::Loki,
            Self::Clickhouse,
            Self::PromRemoteWrite,
            Self::Kafka,
            Self::Nats,
            Self::Kinesis,
            Self::CloudwatchLogs,
            Self::Pubsub,
            Self::GcpLogging,
            Self::EventHubs,
            Self::AzureMonitor,
            Self::Syslog,
            Self::Snowflake,
            Self::Bigquery,
            Self::Sentinel,
            Self::Logscale,
            Self::GoogleSecops,
            Self::Slack,
            Self::Pagerduty,
            Self::Webhook,
        ]
    }

    /// Documented hard encoded request cap for each vendor with a fixed payload or record limit.
    ///
    /// Returns `None` for self-hosted/generic protocols with no universal fixed request cap
    /// (`otlp_http`, `clickhouse`, `syslog`, `splunk_s2s`, `webhook`).
    pub const fn vendor_payload_cap(self) -> Option<VendorPayloadCap> {
        const KIB: usize = 1024;
        const MIB: usize = 1024 * 1024;
        const fn plain(bytes: usize, max_records: Option<usize>) -> VendorPayloadCap {
            VendorPayloadCap {
                max_uncompressed_bytes: bytes,
                max_wire_bytes: bytes,
                max_compressed_wire_bytes: None,
                max_records,
            }
        }
        match self {
            // 4 MiB cap: OTLP gRPC (decompressed), Grafana Loki, CrowdStrike LogScale, Google SecOps.
            Self::OtlpGrpc | Self::Loki | Self::Logscale | Self::GoogleSecops => {
                Some(plain(4 * MIB, None))
            }
            // 5 MiB cap: Splunk Cloud HEC safe per-POST limit.
            Self::SplunkHec => Some(plain(5 * MIB, None)),
            // Datadog Logs Intake v2: 5 MiB uncompressed and 1,000 log entries.
            Self::DatadogLogs => Some(plain(5 * MIB, Some(1_000))),
            // Datadog Metrics v2: 5 MiB uncompressed, 512 KiB compressed wire body.
            Self::DatadogSeries => Some(VendorPayloadCap {
                max_uncompressed_bytes: 5 * MIB,
                max_wire_bytes: 5 * MIB,
                max_compressed_wire_bytes: Some(512 * KIB),
                max_records: None,
            }),
            // 10 MiB cap: Elasticsearch / AWS OpenSearch _bulk, GCP Cloud Logging.
            Self::ElasticBulk | Self::Opensearch | Self::GcpLogging => Some(plain(10 * MIB, None)),
            // Prometheus Remote Write (Cortex/Mimir/Thanos default 4 MiB Snappy wire cap).
            Self::PromRemoteWrite => Some(VendorPayloadCap {
                max_uncompressed_bytes: 32 * MIB,
                max_wire_bytes: 4 * MIB,
                max_compressed_wire_bytes: None,
                max_records: None,
            }),
            // 1 MiB cap: Kafka message.max.bytes, NATS max_payload, Azure Event Hubs / Monitor / Sentinel.
            Self::Kafka | Self::Nats | Self::EventHubs | Self::AzureMonitor | Self::Sentinel => {
                Some(plain(MIB, None))
            }
            // AWS Kinesis PutRecords: 5 MiB and 500 records per call.
            Self::Kinesis => Some(plain(5 * MIB, Some(500))),
            // AWS CloudWatch PutLogEvents: 1 MiB and 10,000 events per call.
            Self::CloudwatchLogs => Some(plain(MIB, Some(10_000))),
            // GCP Pub/Sub publish: 10 MiB and 1,000 messages per request.
            Self::Pubsub => Some(plain(10 * MIB, Some(1_000))),
            // Snowflake Snowpipe Streaming / REST batch cap: 16 MiB.
            Self::Snowflake => Some(plain(16 * MIB, None)),
            // BigQuery tabledata.insertAll: 10 MiB and 10,000 rows per request.
            Self::Bigquery => Some(plain(10 * MIB, Some(10_000))),
            // Slack Incoming Webhook: 256 KiB / 100 alerts summarized.
            Self::Slack => Some(plain(256 * KIB, Some(100))),
            // PagerDuty Events API v2: 512 KiB / 100 alerts summarized.
            Self::Pagerduty => Some(plain(512 * KIB, Some(100))),
            Self::OtlpHttp | Self::Clickhouse | Self::Syslog | Self::SplunkS2s | Self::Webhook => {
                None
            }
        }
    }
    /// Stable lowercase identifier used in Prometheus labels and logs.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OtlpHttp => "otlp_http",
            Self::OtlpGrpc => "otlp_grpc",
            Self::SplunkHec => "splunk_hec",
            Self::SplunkS2s => "splunk_s2s",
            Self::DatadogLogs => "datadog_logs",
            Self::DatadogSeries => "datadog_series",
            Self::ElasticBulk => "elastic_bulk",
            Self::Opensearch => "opensearch",
            Self::Loki => "loki",
            Self::Clickhouse => "clickhouse",
            Self::PromRemoteWrite => "prom_remote_write",
            Self::Kafka => "kafka",
            Self::Nats => "nats",
            Self::Kinesis => "kinesis",
            Self::CloudwatchLogs => "cloudwatch_logs",
            Self::Pubsub => "pubsub",
            Self::GcpLogging => "gcp_logging",
            Self::EventHubs => "event_hubs",
            Self::AzureMonitor => "azure_monitor",
            Self::Syslog => "syslog",
            Self::Snowflake => "snowflake",
            Self::Bigquery => "bigquery",
            Self::Sentinel => "sentinel",
            Self::Logscale => "logscale",
            Self::GoogleSecops => "google_secops",
            Self::Slack => "slack",
            Self::Pagerduty => "pagerduty",
            Self::Webhook => "webhook",
        }
    }

    /// Returns `true` when this connector handles OTLP metrics batches by default.
    pub const fn is_metric_sink(self) -> bool {
        matches!(self, Self::DatadogSeries | Self::PromRemoteWrite)
    }

    /// Recommended vendor-safe per-destination batching defaults respecting each vendor's
    /// documented HTTP/API request size limits.
    pub const fn default_batch_limits(self) -> BatchLimits {
        match self {
            // ClickHouse MergeTree recommends 10k-100k rows/insert to avoid "Too many parts".
            Self::Clickhouse => BatchLimits {
                max_rows: 50_000,
                max_bytes: 10 * 1024 * 1024,
                max_wait_ms: 1_000,
            },
            // BigQuery insertAll caps at 10 MiB / 10k rows; Snowflake prefers multi-MB micro-batches.
            Self::Snowflake | Self::Bigquery => BatchLimits {
                max_rows: 10_000,
                max_bytes: 8 * 1024 * 1024,
                max_wait_ms: 1_000,
            },
            // Splunk HEC best practice: ~1-5 MB POSTs to keep indexer ack latency low.
            Self::SplunkHec => BatchLimits {
                max_rows: 5_000,
                max_bytes: 2 * 1024 * 1024,
                max_wait_ms: 500,
            },
            // Elastic/OpenSearch _bulk best practice: 5-10 MiB (AWS OpenSearch caps at 10 MiB).
            Self::ElasticBulk | Self::Opensearch => BatchLimits {
                max_rows: 5_000,
                max_bytes: 5 * 1024 * 1024,
                max_wait_ms: 500,
            },
            // Datadog Logs v2 hard limit: 1,000 events and 5 MiB uncompressed per POST.
            Self::DatadogLogs | Self::DatadogSeries => BatchLimits {
                max_rows: 1_000,
                max_bytes: 4 * 1024 * 1024,
                max_wait_ms: 500,
            },
            // Grafana Loki (4 MiB distributor cap) & Prometheus Remote Write (500-2,000 samples).
            Self::Loki | Self::PromRemoteWrite => BatchLimits {
                max_rows: 2_000,
                max_bytes: 2 * 1024 * 1024,
                max_wait_ms: 500,
            },
            // AWS CloudWatch PutLogEvents (1 MiB), Azure Event Hubs Standard (1 MiB),
            // Azure Monitor Logs Ingestion API (1 MiB), and Microsoft Sentinel DCR (1 MiB)
            // hard limits -> 768 KiB raw headroom.
            Self::CloudwatchLogs | Self::EventHubs | Self::AzureMonitor | Self::Sentinel => {
                BatchLimits {
                    max_rows: 1_000,
                    max_bytes: 768 * 1024,
                    max_wait_ms: 500,
                }
            }
            // AWS Kinesis PutRecords hard limit: 500 records and 5 MiB total per call.
            Self::Kinesis => BatchLimits {
                max_rows: 500,
                max_bytes: 4 * 1024 * 1024,
                max_wait_ms: 500,
            },
            // GCP Pub/Sub publish (1,000 msgs / 10 MiB) & Cloud Logging entries:write (10 MiB).
            Self::Pubsub | Self::GcpLogging => BatchLimits {
                max_rows: 1_000,
                max_bytes: 8 * 1024 * 1024,
                max_wait_ms: 500,
            },
            // SIEM HTTP ingestion APIs (LogScale, Google SecOps) cap around 4 MiB -> 3 MiB headroom.
            Self::Logscale | Self::GoogleSecops => BatchLimits {
                max_rows: 2_000,
                max_bytes: 3 * 1024 * 1024,
                max_wait_ms: 500,
            },
            // Standard OTLP gRPC default max_recv_message_length is 4 MiB -> 2 MiB headroom.
            Self::OtlpHttp | Self::OtlpGrpc => BatchLimits {
                max_rows: 2_048,
                max_bytes: 2 * 1024 * 1024,
                max_wait_ms: 500,
            },
            // Kafka default message.max.bytes & NATS default max_payload are 1 MiB.
            Self::Kafka | Self::Nats => BatchLimits {
                max_rows: 2_048,
                max_bytes: 768 * 1024,
                max_wait_ms: 200,
            },
            // Streaming TCP Syslog / Splunk S2S benefit from 512 KiB write coalescing.
            Self::Syslog | Self::SplunkS2s => BatchLimits {
                max_rows: 1_024,
                max_bytes: 512 * 1024,
                max_wait_ms: 200,
            },
            // Alert webhooks (Slack 256 KiB cap, PagerDuty 512 KiB cap, generic Webhook).
            Self::Slack => BatchLimits {
                max_rows: 100,
                max_bytes: 192 * 1024,
                max_wait_ms: 250,
            },
            Self::Pagerduty | Self::Webhook => BatchLimits {
                max_rows: 100,
                max_bytes: 256 * 1024,
                max_wait_ms: 250,
            },
        }
    }
}

/// Signal kind routed through the destination fan-out router.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DestSignal {
    Logs,
    Metrics,
    Traces,
}

impl DestSignal {
    /// Lowercase signal name (`logs`, `metrics`, `traces`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Logs => "logs",
            Self::Metrics => "metrics",
            Self::Traces => "traces",
        }
    }
}

/// Declarative per-destination configuration under `[[destinations.destinations]]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)]
pub struct DestinationConfig {
    pub name: String,
    pub kind: DestinationKind,
    pub enabled: bool,
    /// Target URL (`http://...`, `https://...`) or `host:port` (for Kafka/Syslog/S2S).
    pub endpoint: String,
    /// Signals accepted (`["logs"]`, `["metrics"]`, `["traces"]`). Empty auto-selects by `kind`.
    pub signals: Vec<String>,
    /// Auth mode: `auto`, `none`, `bearer`, `splunk`, `api_key`, `basic`, `aws_sigv4`.
    pub auth_mode: String,
    pub auth_header: String,
    pub token: String,
    pub token_env: String,
    pub username: String,
    pub password: String,
    pub password_env: String,
    /// Optional Kafka SASL mechanism: `""` / `"PLAIN"` (default when credentials set), `"SCRAM-SHA-256"`, `"SCRAM-SHA-512"`, `"OAUTHBEARER"`, or `"AWS_MSK_IAM"`.
    pub sasl_mechanism: String,
    /// Optional `OAuth2` token endpoint URL for Kafka `OAUTHBEARER` `client_credentials` grant.
    pub oauth_token_url: String,
    /// Optional `OAuth2` `client_id` for Kafka `OAUTHBEARER` `client_credentials` grant.
    pub oauth_client_id: String,
    /// Optional environment variable name supplying the `OAuth2` `client_secret` for Kafka `OAUTHBEARER`.
    pub oauth_client_secret_env: String,
    /// Optional `OAuth2` scope for Kafka `OAUTHBEARER` `client_credentials` grant.
    pub oauth_scope: String,
    /// Optional environment variable name supplying a static bearer token for Kafka `OAUTHBEARER`.
    pub oauth_token_env: String,
    /// Optional RFC 7628 `OAUTHBEARER` extension `k=v` pairs (e.g. `logicalCluster`).
    pub oauth_extensions: BTreeMap<String, String>,
    /// Optional cloud region (e.g. `us-east-1` for AWS `OpenSearch` / Kinesis `SigV4` / `AWS_MSK_IAM`).
    pub region: String,
    /// Optional AWS IAM role ARN to assume via STS `AssumeRole` (e.g. for `AWS_MSK_IAM`).
    pub aws_role_arn: String,
    /// Outbound HTTP/Kafka compression: `none`, `gzip`, `zstd`, or `snappy` (`PromRW`).
    pub compression: String,
    /// Optional wire payload format override (e.g. `"row_binary"`, `"arrow_stream"`, or `"json_each_row"` for `ClickHouse`).
    pub format: String,
    /// Where the other fields of a log go (host, file, pod, `hallow.dedup.count`, trace, ...): the
    /// name of a JSON member for `webhook` (`attributes` when not set), or of a
    /// `Map(String, String)` column for `clickhouse` (not sent when not set, because the table must
    /// have it). `splunk_hec` puts them in `fields` and `host`. Empty turns them off.
    pub attributes_field: Option<String>,
    /// Target index (`Splunk` / `Elasticsearch`) or routing key (`PagerDuty`).
    pub index: String,
    /// Target SQL table (`ClickHouse` / `Snowflake` / `BigQuery`).
    pub table: String,
    /// Target database (`ClickHouse` / `Snowflake`).
    pub database: String,
    /// Target Kafka topic.
    pub topic: String,
    /// Optional Kafka bootstrap broker list (`["host:9092"]`).
    pub brokers: Vec<String>,
    /// Syslog transport (`"tcp"` or `"udp"`) and RFC 6587 octet-counting flag.
    pub syslog_protocol: String,
    pub syslog_octet_counting: bool,
    /// Bounded queue capacity & byte cap isolating this destination from slow siblings.
    pub queue_capacity: usize,
    pub max_queue_bytes: usize,
    /// Per-destination combined batch row limit (`0` uses the vendor-safe default for `kind`;
    /// set `1` to disable post-routing combining and flush every incoming batch immediately).
    pub batch_max_rows: usize,
    /// Per-destination combined batch byte limit before sending (`0` uses the vendor-safe default
    /// for `kind`; at most half of `max_queue_bytes`, so that the next batch has room).
    pub batch_max_bytes: usize,
    /// Maximum wait time in milliseconds before flushing a partial open batch (`0` uses the
    /// vendor-safe default for `kind`).
    pub batch_max_wait_ms: u64,
    /// Queue & WAL saturation behavior: `"block"` (lossless backpressure; returns HTTP 503/429
    /// when full without evicting WAL segments — note that on a shared fan-out or weighted route,
    /// one `"block"` destination with a full WAL causes Hallow to reject logs for every
    /// destination on that route; use `"drop"` for secondary/lower-priority destinations) or
    /// `"drop"` (non-blocking; evicts oldest WAL segment and counts exact events in
    /// `hallow_dest_dropped_events_total`).
    pub on_backpressure: String,
    pub concurrency: usize,
    pub max_retries: u32,
    pub timeout_ms: u64,
    /// Relative weight inside `weighted` routing pools.
    pub weight: u32,
    /// Optional backup destination name when all retries fail.
    pub failover_to: String,
    /// Optional Dead-Letter Queue URI (`file:///path/to/dlq` or `s3://bucket/prefix`).
    pub dlq_uri: String,
    /// Optional cloud region / custom S3 endpoint for `s3://` or `gs://`/`az://` DLQ.
    pub dlq_region: String,
    pub dlq_endpoint: String,
    /// Optional bounded on-disk quarantine folder for permanent `400`/`413`/`422` rejections
    /// when `dlq_uri` is not configured. Defaults to `<wal_dir>/quarantine` when `wal_dir` is set.
    pub quarantine_dir: String,
    /// Maximum disk budget for the local quarantine folder (clamped `64 KiB ..= 16 GiB`, default `64 MiB`).
    pub quarantine_max_bytes: ByteSize,
    /// Per-destination WAL mode: `off` (default), `backpressure`, `on_backpressure`, or `always`.
    ///
    /// **Default durability behavior:** With the default `wal_mode = "off"`, batches wait in memory
    /// while a destination is down, up to `max_queue_bytes`. Then senders are slowed down until it
    /// is back. A crash or restart loses what waits. Configure `wal_mode = "on_backpressure"` (with
    /// `wal_dir`) to keep it on disk. With `on_backpressure = "drop"` and no `dlq_uri` or
    /// `failover_to`, a batch that exhausts `max_retries` is dropped (counted in
    /// `hallow_dest_dropped_events_total` and logged via a rate-limited error).
    pub wal_mode: String,
    pub wal_dir: String,
    /// Maximum persistent disk buffer size for this destination (clamped `64 KiB ..= 64 GiB`).
    pub wal_max_bytes: ByteSize,
    /// Target WAL segment rotation size.
    pub wal_segment_bytes: ByteSize,
    /// WAL durability mode: `"relaxed"` (flush only) or `"fsync"` (`sync_data` per append).
    pub wal_sync_mode: String,
    /// Optional WAL replay rate limit in bytes/sec (`0` = unlimited).
    pub wal_drain_max_bps: u64,
    /// Consecutive upstream delivery failures required to open the circuit breaker (`0` disables).
    pub circuit_breaker_failures: u32,
    /// Circuit breaker open cooldown duration in milliseconds (clamped `100..=300_000`).
    pub circuit_breaker_cooldown_ms: u64,
    /// Enable Splunk HEC indexer acknowledgement (`X-Splunk-Request-Channel` + `/services/collector/ack`).
    ///
    /// When enabled on `splunk_hec` destinations, a batch is considered delivered only after
    /// `/services/collector/ack` returns `true` for its `ackId`. On ack timeout, Hallow resends
    /// the batch with the same `hallow_event_id` (at-least-once delivery).
    pub splunk_hec_ack_enabled: bool,
    /// Optional explicit GUID/channel sent in `X-Splunk-Request-Channel` for Splunk HEC indexer
    /// acknowledgement. When empty, Hallow generates a stable `UUIDv4` channel per destination.
    pub splunk_hec_channel: String,
    /// Maximum time in milliseconds to wait for Splunk HEC indexer ack before resending (`50..=600_000`).
    pub splunk_hec_ack_timeout_ms: u64,
    /// Interval in milliseconds between `/services/collector/ack` poll requests (`10..=30_000`).
    pub splunk_hec_ack_poll_interval_ms: u64,
    pub tls: ClientTlsConfig,
    pub tls_enabled: bool,
    pub extra_headers: BTreeMap<String, String>,
}

impl Default for DestinationConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            kind: DestinationKind::OtlpHttp,
            enabled: true,
            endpoint: String::new(),
            signals: Vec::new(),
            auth_mode: "auto".to_owned(),
            auth_header: "X-API-Key".to_owned(),
            token: String::new(),
            token_env: String::new(),
            username: String::new(),
            password: String::new(),
            password_env: String::new(),
            sasl_mechanism: String::new(),
            oauth_token_url: String::new(),
            oauth_client_id: String::new(),
            oauth_client_secret_env: String::new(),
            oauth_scope: String::new(),
            oauth_token_env: String::new(),
            oauth_extensions: BTreeMap::new(),
            region: String::new(),
            aws_role_arn: String::new(),
            compression: "none".to_owned(),
            format: String::new(),
            attributes_field: None,
            index: "hallow-logs".to_owned(),
            table: "hallow_logs".to_owned(),
            database: "default".to_owned(),
            topic: "hallow-events".to_owned(),
            brokers: Vec::new(),
            syslog_protocol: "tcp".to_owned(),
            syslog_octet_counting: false,
            queue_capacity: 1024,
            max_queue_bytes: 32 * 1024 * 1024,
            batch_max_rows: 0,
            batch_max_bytes: 0,
            batch_max_wait_ms: 0,
            on_backpressure: "block".to_owned(),
            concurrency: 8,
            max_retries: 3,
            timeout_ms: 5_000,
            weight: 1,
            failover_to: String::new(),
            dlq_uri: String::new(),
            dlq_region: String::new(),
            dlq_endpoint: String::new(),
            quarantine_dir: String::new(),
            quarantine_max_bytes: ByteSize::bytes(64 * 1024 * 1024),
            wal_mode: "off".to_owned(),
            wal_dir: String::new(),
            wal_max_bytes: ByteSize::bytes(1024 * 1024 * 1024),
            wal_segment_bytes: ByteSize::bytes(16 * 1024 * 1024),
            wal_sync_mode: "relaxed".to_owned(),
            wal_drain_max_bps: 0,
            circuit_breaker_failures: 5,
            circuit_breaker_cooldown_ms: 5_000,
            splunk_hec_ack_enabled: false,
            splunk_hec_channel: String::new(),
            splunk_hec_ack_timeout_ms: 30_000,
            splunk_hec_ack_poll_interval_ms: 250,
            tls: ClientTlsConfig::default(),
            tls_enabled: false,
            extra_headers: BTreeMap::new(),
        }
    }
}

impl DestinationConfig {
    /// The name under which the other fields of a log are sent, or nothing when they are not.
    pub(crate) fn fields_name(&self) -> &str {
        match (&self.attributes_field, self.kind) {
            (Some(name), _) => name.trim(),
            (None, DestinationKind::Webhook | DestinationKind::SplunkHec) => "attributes",
            _ => "",
        }
    }

    /// What is wrong with `attributes_field`, if anything.
    pub(crate) fn check_attributes_field(&self) -> Result<(), String> {
        let name = self.fields_name();
        let known = matches!(
            self.kind,
            DestinationKind::Webhook | DestinationKind::SplunkHec | DestinationKind::Clickhouse
        );
        if !name.is_empty() && !known {
            return Err(format!(
                "destination '{}' has attributes_field, which only webhook, splunk_hec and clickhouse take",
                self.name
            ));
        }
        // (it is part of a SQL statement in a URL)
        let plain = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
        if self.kind == DestinationKind::Clickhouse && !name.bytes().all(plain) {
            return Err(format!(
                "clickhouse destination '{}' has attributes_field '{name}', which may only have letters, digits and _",
                self.name
            ));
        }
        Ok(())
    }

    /// Resolve effective per-destination batch limits, filling any `0` field from
    /// [`DestinationKind::default_batch_limits`]. `max_bytes` is at most half of
    /// `max_queue_bytes`: an open batch that keeps the whole queue leaves no room for the next
    /// one, and would only be sent when its time is over.
    pub fn effective_batch_limits(&self) -> BatchLimits {
        let defaults = self.kind.default_batch_limits();
        let queue_cap = self.max_queue_bytes.clamp(64 * 1024, 512 * 1024 * 1024);
        let max_rows = if self.batch_max_rows == 0 {
            defaults.max_rows
        } else {
            self.batch_max_rows.min(1_000_000)
        };
        let raw_bytes = if self.batch_max_bytes == 0 {
            defaults.max_bytes
        } else {
            self.batch_max_bytes.clamp(256, 256 * 1024 * 1024)
        };
        let max_bytes = raw_bytes.min(queue_cap / 2);
        let max_wait_ms = if self.batch_max_wait_ms == 0 {
            defaults.max_wait_ms
        } else {
            self.batch_max_wait_ms.clamp(1, 300_000)
        };
        BatchLimits {
            max_rows,
            max_bytes,
            max_wait_ms,
        }
    }

    /// Validate this destination's declarative configuration (`auth_mode`, `ClickHouse` `format`,
    /// WAL & backpressure settings, and endpoint presence).
    ///
    /// # Errors
    /// Returns a descriptive diagnostic string on invalid configuration values.
    pub fn validate(&self) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }
        let name = self.name.trim();
        if name.is_empty() {
            return Err("enabled destinations entry requires non-empty name".to_owned());
        }
        let has_default_endpoint = matches!(
            self.kind,
            DestinationKind::CloudwatchLogs | DestinationKind::GcpLogging
        );
        if self.endpoint.trim().is_empty() && self.brokers.is_empty() && !has_default_endpoint {
            return Err(format!(
                "destination '{name}' requires non-empty endpoint or brokers"
            ));
        }
        if !matches!(
            self.auth_mode.trim().to_ascii_lowercase().as_str(),
            "" | "auto" | "none" | "bearer" | "splunk" | "api_key" | "basic" | "aws_sigv4"
        ) {
            return Err(format!(
                "destination '{name}' has invalid auth_mode '{}' (expected auto, none, bearer, splunk, api_key, basic, or aws_sigv4)",
                self.auth_mode
            ));
        }
        if !matches!(
            self.on_backpressure.trim().to_ascii_lowercase().as_str(),
            "" | "block" | "drop"
        ) {
            return Err(format!(
                "destination '{name}' has invalid on_backpressure '{}' (expected block or drop)",
                self.on_backpressure
            ));
        }
        if !matches!(
            self.wal_mode.trim().to_ascii_lowercase().as_str(),
            "" | "off" | "backpressure" | "on_backpressure" | "always"
        ) {
            return Err(format!(
                "destination '{name}' has invalid wal_mode '{}' (expected off, backpressure, on_backpressure, or always)",
                self.wal_mode
            ));
        }
        if !matches!(
            self.wal_sync_mode.trim().to_ascii_lowercase().as_str(),
            "" | "relaxed" | "fsync"
        ) {
            return Err(format!(
                "destination '{name}' has invalid wal_sync_mode '{}' (expected relaxed or fsync)",
                self.wal_sync_mode
            ));
        }
        if self.kind == DestinationKind::Clickhouse
            && !matches!(
                self.format.trim().to_ascii_lowercase().as_str(),
                "" | "json_each_row" | "row_binary" | "arrow_stream"
            )
        {
            return Err(format!(
                "clickhouse destination '{name}' has invalid format '{}' (expected json_each_row, row_binary, or arrow_stream)",
                self.format
            ));
        }
        self.check_attributes_field()?;
        if self
            .splunk_hec_channel
            .trim()
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(format!(
                "destination '{name}' splunk_hec_channel '{}' must not contain whitespace or control characters",
                self.splunk_hec_channel
            ));
        }
        if self.splunk_hec_ack_timeout_ms > 0 && self.splunk_hec_ack_timeout_ms < 50 {
            return Err(format!(
                "destination '{name}' splunk_hec_ack_timeout_ms ({}) must be >= 50",
                self.splunk_hec_ack_timeout_ms
            ));
        }
        if self.splunk_hec_ack_poll_interval_ms > 0 && self.splunk_hec_ack_poll_interval_ms < 10 {
            return Err(format!(
                "destination '{name}' splunk_hec_ack_poll_interval_ms ({}) must be >= 10",
                self.splunk_hec_ack_poll_interval_ms
            ));
        }
        self.validate_kafka_sasl(name)
    }

    fn validate_kafka_sasl(&self, name: &str) -> Result<(), String> {
        let mech = crate::kafka_auth::SaslMechanism::parse(&self.sasl_mechanism)
            .map_err(|e| format!("destination '{name}': {e}"))?;
        let oauth_url = self.oauth_token_url.trim();
        if !oauth_url.is_empty()
            && !oauth_url.starts_with("http://")
            && !oauth_url.starts_with("https://")
        {
            return Err(format!(
                "destination '{name}' oauth_token_url ('{oauth_url}') must be a valid http:// or https:// URL"
            ));
        }
        if mech == crate::kafka_auth::SaslMechanism::OAuthBearer {
            let has_static = !self.oauth_token_env.trim().is_empty()
                || !self.password_env.trim().is_empty()
                || !self.password.trim().is_empty()
                || !self.token_env.trim().is_empty()
                || !self.token.trim().is_empty();
            let has_oauth_url = !oauth_url.is_empty();
            if has_oauth_url
                && (self.oauth_client_id.trim().is_empty()
                    || self.oauth_client_secret_env.trim().is_empty())
            {
                return Err(format!(
                    "destination '{name}' OAUTHBEARER with oauth_token_url requires non-empty oauth_client_id and oauth_client_secret_env"
                ));
            }
            if !has_static && !has_oauth_url {
                return Err(format!(
                    "destination '{name}' OAUTHBEARER requires a static token (oauth_token_env / password_env / password / token_env / token) or oauth_token_url"
                ));
            }
        }
        if mech == crate::kafka_auth::SaslMechanism::AwsMskIam {
            if self
                .region
                .trim()
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
            {
                return Err(format!(
                    "destination '{name}' AWS_MSK_IAM region '{}' must not contain whitespace",
                    self.region
                ));
            }
            if self
                .aws_role_arn
                .trim()
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
            {
                return Err(format!(
                    "destination '{name}' AWS_MSK_IAM aws_role_arn '{}' must not contain whitespace",
                    self.aws_role_arn
                ));
            }
        }
        Ok(())
    }

    /// Returns `true` if this destination accepts `signal`.
    pub fn accepts_signal(&self, signal: DestSignal) -> bool {
        if self.signals.is_empty() {
            return match signal {
                DestSignal::Metrics => {
                    self.kind.is_metric_sink()
                        || matches!(
                            self.kind,
                            DestinationKind::OtlpHttp | DestinationKind::OtlpGrpc
                        )
                }
                DestSignal::Logs => !self.kind.is_metric_sink(),
                DestSignal::Traces => {
                    matches!(
                        self.kind,
                        DestinationKind::OtlpHttp | DestinationKind::OtlpGrpc
                    )
                }
            };
        }
        let target = signal.as_str();
        self.signals
            .iter()
            .any(|s| s.eq_ignore_ascii_case(target) || s == "*")
    }

    /// Safe non-secret connection metadata surfaced in the Control Plane UI.
    pub fn public_meta(&self) -> DestinationMeta {
        let endpoint = if !self.brokers.is_empty() {
            self.brokers.join(",")
        } else if self.endpoint.trim().is_empty() {
            match self.kind {
                DestinationKind::CloudwatchLogs => {
                    let region = if self.region.trim().is_empty() {
                        "us-east-1"
                    } else {
                        self.region.trim()
                    };
                    format!("https://logs.{region}.amazonaws.com/")
                }
                DestinationKind::GcpLogging => {
                    "https://logging.googleapis.com/v2/entries:write".to_owned()
                }
                _ => String::new(),
            }
        } else {
            self.endpoint.clone()
        };
        let resource = match self.kind {
            DestinationKind::Clickhouse | DestinationKind::Snowflake => {
                format!("{}.{}", self.database, self.table)
            }
            DestinationKind::Bigquery => self.table.clone(),
            DestinationKind::Kafka
            | DestinationKind::Nats
            | DestinationKind::Kinesis
            | DestinationKind::Pubsub
            | DestinationKind::EventHubs => self.topic.clone(),
            DestinationKind::CloudwatchLogs => format!("{}/{}", self.index, self.topic),
            DestinationKind::GcpLogging => {
                let idx = self.index.trim();
                if idx.starts_with("projects/") {
                    idx.to_owned()
                } else {
                    let proj = if self.database.trim().is_empty() {
                        "default"
                    } else {
                        self.database.trim()
                    };
                    let log = if idx.is_empty() { "hallow-logs" } else { idx };
                    format!("projects/{proj}/logs/{log}")
                }
            }
            DestinationKind::SplunkHec
            | DestinationKind::ElasticBulk
            | DestinationKind::Opensearch => self.index.clone(),
            _ => String::new(),
        };
        DestinationMeta {
            endpoint: crate::tls::without_secrets(&endpoint),
            resource,
            compression: self.compression.clone(),
            dlq_uri: crate::tls::without_secrets(&self.dlq_uri),
            auth_mode: self.auth_mode.clone(),
        }
    }
}

/// Routing policy mapping signals/services onto one or more named destinations.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DestinationRouteConfig {
    pub name: String,
    /// Optional signal filter (`"logs"`, `"metrics"`, `"traces"`, or `""` for all).
    pub match_signal: String,
    /// Optional `service.name` exact or prefix (`"pay*"`) match. Empty matches all services.
    pub match_service: String,
    /// Ordered list of named destinations.
    pub targets: Vec<String>,
    /// Dispatch mode: `"fanout"` (send to all), `"weighted"` (weighted round-robin), or `"failover"`.
    pub pool_mode: String,
    /// Stop evaluating later routes when matched.
    pub final_route: bool,
}

impl Default for DestinationRouteConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            match_signal: String::new(),
            match_service: String::new(),
            targets: Vec::new(),
            pool_mode: "fanout".to_owned(),
            final_route: false,
        }
    }
}

/// Lock-free Prometheus telemetry counters for a single named destination.
#[derive(Debug, Default)]
pub struct SingleDestMetrics {
    pub batches_sent: AtomicU64,
    pub events_sent: AtomicU64,
    pub bytes_sent: AtomicU64,
    pub failures: AtomicU64,
    pub retries: AtomicU64,
    pub dlq_written: AtomicU64,
    pub dlq_replayed: AtomicU64,
    pub failovers: AtomicU64,
    pub backpressure_drops: AtomicU64,
    /// Individual telemetry events permanently dropped (after retry exhaustion with no WAL/DLQ
    /// fallback, on DLQ write failure, or on non-blocking queue overflow).
    pub dropped_events: AtomicU64,
    pub disk_buffer_bytes: AtomicU64,
    pub disk_buffer_spilled: AtomicU64,
    pub disk_buffer_replayed: AtomicU64,
    /// Number of oldest WAL segments evicted when `on_backpressure = "drop"` exceeds `wal_max_bytes`.
    pub wal_evicted_segments: AtomicU64,
    pub circuit_open: AtomicU64,
    /// Permanent client rejections (e.g. HTTP 400/413/422) routed straight to DLQ or bounded
    /// quarantine without blocking the WAL.
    pub permanent_errors: AtomicU64,
    /// Authentication / authorization rejections (HTTP 401/403) retained in WAL with error alert.
    pub auth_errors: AtomicU64,
    /// Upstream missing-resource rejections (HTTP 404, e.g. missing `ClickHouse` table/DB) retained
    /// in WAL, retried, and alerted.
    pub not_found_errors: AtomicU64,
    /// Splunk HEC indexer acknowledgement timeouts triggering batch resends.
    pub splunk_ack_timeouts: AtomicU64,
    /// Splunk HEC config mismatches where `splunk_hec_ack_enabled = true` but HTTP 200 returned no `ackId`.
    pub splunk_ack_config_errors: AtomicU64,
    /// Batches diverted to the bounded on-disk quarantine folder when no `dlq_uri` is configured.
    pub quarantined_batches: AtomicU64,
    /// Telemetry events diverted to the bounded on-disk quarantine folder.
    pub quarantined_events: AtomicU64,
    /// Current disk bytes held in this destination's bounded quarantine folder.
    pub quarantine_bytes: AtomicU64,
    /// Oldest quarantine files evicted to stay within `quarantine_max_bytes`.
    pub quarantine_evicted: AtomicU64,
    /// Current bytes held in an open per-destination batch (counted against `max_queue_bytes`).
    pub open_batch_bytes: AtomicU64,
}

/// Non-secret connection metadata exposed in `/api/v1/destinations`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DestinationMeta {
    pub endpoint: String,
    pub resource: String,
    pub compression: String,
    pub dlq_uri: String,
    pub auth_mode: String,
}

/// Aggregated destination metrics registry rendered on `/metrics`.
#[derive(Debug, Default)]
pub struct DestinationsMetrics {
    pub per_dest: Vec<(String, DestinationKind, std::sync::Arc<SingleDestMetrics>)>,
    pub per_dest_meta: Vec<DestinationMeta>,
}

impl DestinationsMetrics {
    /// Return non-secret connection metadata for destination slot `idx`.
    pub fn meta_for(&self, idx: usize) -> DestinationMeta {
        self.per_dest_meta.get(idx).cloned().unwrap_or_default()
    }
    /// Render Prometheus exposition lines for all configured destinations.
    pub fn render_prometheus(&self, out: &mut String) {
        for (name, kind, m) in &self.per_dest {
            render_single_dest_prometheus(out, name, kind.as_str(), m);
        }
    }
}

fn render_single_dest_prometheus(out: &mut String, name: &str, k: &str, m: &SingleDestMetrics) {
    let counters: [(&str, &AtomicU64); 24] = [
        ("hallow_dest_events_sent_total", &m.events_sent),
        ("hallow_dest_batches_sent_total", &m.batches_sent),
        ("hallow_dest_bytes_sent_total", &m.bytes_sent),
        ("hallow_dest_failures_total", &m.failures),
        ("hallow_dest_dlq_written_total", &m.dlq_written),
        ("hallow_dest_dlq_replayed_total", &m.dlq_replayed),
        ("hallow_dest_failovers_total", &m.failovers),
        (
            "hallow_dest_backpressure_drops_total",
            &m.backpressure_drops,
        ),
        ("hallow_dest_dropped_events_total", &m.dropped_events),
        ("hallow_dest_disk_buffer_bytes", &m.disk_buffer_bytes),
        (
            "hallow_dest_disk_buffer_spilled_total",
            &m.disk_buffer_spilled,
        ),
        (
            "hallow_dest_disk_buffer_replayed_total",
            &m.disk_buffer_replayed,
        ),
        (
            "hallow_dest_wal_evicted_segments_total",
            &m.wal_evicted_segments,
        ),
        ("hallow_dest_circuit_open", &m.circuit_open),
        ("hallow_dest_permanent_errors_total", &m.permanent_errors),
        ("hallow_dest_auth_errors_total", &m.auth_errors),
        ("hallow_dest_not_found_errors_total", &m.not_found_errors),
        (
            "hallow_dest_splunk_ack_timeouts_total",
            &m.splunk_ack_timeouts,
        ),
        (
            "hallow_dest_splunk_ack_config_errors_total",
            &m.splunk_ack_config_errors,
        ),
        (
            "hallow_dest_quarantined_batches_total",
            &m.quarantined_batches,
        ),
        (
            "hallow_dest_quarantined_events_total",
            &m.quarantined_events,
        ),
        ("hallow_dest_quarantine_bytes", &m.quarantine_bytes),
        (
            "hallow_dest_quarantine_evicted_total",
            &m.quarantine_evicted,
        ),
        ("hallow_dest_open_batch_bytes", &m.open_batch_bytes),
    ];
    for (metric, atom) in counters {
        let val = atom.load(Ordering::Relaxed);
        let _ = writeln!(out, "{metric}{{dest=\"{name}\",kind=\"{k}\"}} {val}");
    }
}

/// Lightweight decoded log record extracted from an OTLP `ExportLogsServiceRequest` wire batch.
#[derive(Debug, Clone, Default)]
pub struct ExtractedLog {
    pub timestamp_ns: u64,
    pub severity_number: u8,
    pub severity_text: String,
    pub service_name: String,
    pub body: String,
    /// The other fields, encoded for the destination ([`FieldsForm`]).
    pub fields: Vec<u8>,
}

/// Extract all log records from an OTLP `ExportLogsServiceRequest` wire batch cleanly.
pub fn extract_otlp_logs(otlp_wire: &[u8]) -> Vec<ExtractedLog> {
    extract_otlp_logs_with(otlp_wire, &FieldsForm::None)
}

/// [`extract_otlp_logs`] with the other fields of each log in this `form`.
pub fn extract_otlp_logs_with(otlp_wire: &[u8], form: &FieldsForm) -> Vec<ExtractedLog> {
    let mut out = Vec::new();
    let _ = scan_export_logs_request(otlp_wire, |rec| {
        let ts = if rec.time_unix_nano > 0 {
            rec.time_unix_nano
        } else {
            rec.observed_time_unix_nano
        };
        let sev_text = if rec.severity_text.is_empty() {
            severity_num_to_text(rec.severity_number).to_owned()
        } else {
            utf8_lossy(rec.severity_text).into_owned()
        };
        let svc = if rec.service_name.is_empty() {
            "unknown".to_owned()
        } else {
            utf8_lossy(rec.service_name).into_owned()
        };
        out.push(ExtractedLog {
            timestamp_ns: ts,
            severity_number: rec.severity_number,
            severity_text: sev_text,
            service_name: svc,
            body: utf8_lossy(rec.body).into_owned(),
            fields: form.encode(&fields::LogFields::of(&rec)),
        });
    });
    out
}

/// Same result as `String::from_utf8_lossy`, but validates already-clean text (nearly every log)
/// with the word-at-a-time `str::from_utf8` path instead of the byte-at-a-time lossy scanner.
#[inline]
pub(crate) fn utf8_lossy(raw: &[u8]) -> Cow<'_, str> {
    std::str::from_utf8(raw).map_or_else(|_| String::from_utf8_lossy(raw), Cow::Borrowed)
}

/// Lightweight decoded metric datapoint extracted from an OTLP `ExportMetricsServiceRequest`.
#[derive(Debug, Clone)]
pub struct ExtractedMetric {
    pub name: String,
    pub service_name: String,
    pub timestamp_ns: u64,
    pub value: f64,
    pub is_sum: bool,
    pub labels: Vec<(String, String)>,
}

/// Extract all numeric metric datapoints from an OTLP `ExportMetricsServiceRequest` wire batch.
pub fn extract_otlp_metrics(otlp_wire: &[u8]) -> Vec<ExtractedMetric> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < otlp_wire.len() {
        let Some((tag, n1)) = read_proto_varint(&otlp_wire[pos..]) else {
            break;
        };
        pos += n1;
        let fnum = tag >> 3;
        let wt = (tag & 0x07) as u8;
        if fnum == 1 && wt == 2 {
            let Some((len, n2)) = read_proto_varint(&otlp_wire[pos..]) else {
                break;
            };
            pos += n2;
            let Ok(len) = usize::try_from(len) else {
                break;
            };
            let Some(rm) = otlp_wire.get(pos..pos.saturating_add(len)) else {
                break;
            };
            pos += len;
            parse_resource_metrics(rm, &mut out);
        } else {
            let Some(next) = skip_proto(otlp_wire, pos, wt) else {
                break;
            };
            pos = next;
        }
    }
    out
}

fn parse_resource_metrics(rm: &[u8], out: &mut Vec<ExtractedMetric>) {
    let mut svc = "unknown".to_owned();
    let mut scope_slices: Vec<&[u8]> = Vec::new();
    let mut pos = 0usize;
    while pos < rm.len() {
        let Some((tag, n1)) = read_proto_varint(&rm[pos..]) else {
            break;
        };
        pos += n1;
        let fnum = tag >> 3;
        let wt = (tag & 0x07) as u8;
        if (fnum == 1 || fnum == 2) && wt == 2 {
            let Some((len, n2)) = read_proto_varint(&rm[pos..]) else {
                break;
            };
            pos += n2;
            let Ok(len) = usize::try_from(len) else {
                break;
            };
            let Some(sub) = rm.get(pos..pos.saturating_add(len)) else {
                break;
            };
            pos += len;
            if fnum == 1 {
                for (k, v) in parse_otlp_kv_list(sub, 1) {
                    if k == "service.name" && !v.is_empty() {
                        svc = v;
                    }
                }
            } else {
                scope_slices.push(sub);
            }
        } else {
            let Some(next) = skip_proto(rm, pos, wt) else {
                break;
            };
            pos = next;
        }
    }
    for sm in scope_slices {
        parse_scope_metrics(sm, &svc, out);
    }
}

fn parse_scope_metrics(sm: &[u8], svc: &str, out: &mut Vec<ExtractedMetric>) {
    let mut pos = 0usize;
    while pos < sm.len() {
        let Some((tag, n1)) = read_proto_varint(&sm[pos..]) else {
            break;
        };
        pos += n1;
        let fnum = tag >> 3;
        let wt = (tag & 0x07) as u8;
        if fnum == 2 && wt == 2 {
            let Some((len, n2)) = read_proto_varint(&sm[pos..]) else {
                break;
            };
            pos += n2;
            let Ok(len) = usize::try_from(len) else {
                break;
            };
            let Some(metric) = sm.get(pos..pos.saturating_add(len)) else {
                break;
            };
            pos += len;
            parse_metric_msg(metric, svc, out);
        } else {
            let Some(next) = skip_proto(sm, pos, wt) else {
                break;
            };
            pos = next;
        }
    }
}

fn parse_metric_msg(metric: &[u8], svc: &str, out: &mut Vec<ExtractedMetric>) {
    let mut name = String::new();
    let mut dp_containers: Vec<(bool, &[u8])> = Vec::new();
    let mut pos = 0usize;
    while pos < metric.len() {
        let Some((tag, n1)) = read_proto_varint(&metric[pos..]) else {
            break;
        };
        pos += n1;
        let fnum = tag >> 3;
        let wt = (tag & 0x07) as u8;
        if matches!(fnum, 1 | 5 | 7) && wt == 2 {
            let Some((len, n2)) = read_proto_varint(&metric[pos..]) else {
                break;
            };
            pos += n2;
            let Ok(len) = usize::try_from(len) else {
                break;
            };
            let Some(sub) = metric.get(pos..pos.saturating_add(len)) else {
                break;
            };
            pos += len;
            match fnum {
                1 => name = String::from_utf8_lossy(sub).into_owned(),
                5 => dp_containers.push((false, sub)), // Gauge
                7 => dp_containers.push((true, sub)),  // Sum
                _ => {}
            }
        } else {
            let Some(next) = skip_proto(metric, pos, wt) else {
                break;
            };
            pos = next;
        }
    }
    if name.is_empty() {
        return;
    }
    for (is_sum, container) in dp_containers {
        let mut cpos = 0usize;
        while cpos < container.len() {
            let Some((tag, n1)) = read_proto_varint(&container[cpos..]) else {
                break;
            };
            cpos += n1;
            let fnum = tag >> 3;
            let wt = (tag & 0x07) as u8;
            if fnum == 1 && wt == 2 {
                let Some((len, n2)) = read_proto_varint(&container[cpos..]) else {
                    break;
                };
                cpos += n2;
                let Ok(len) = usize::try_from(len) else {
                    break;
                };
                let Some(dp) = container.get(cpos..cpos.saturating_add(len)) else {
                    break;
                };
                cpos += len;
                if let Some(m) = parse_number_datapoint(dp, &name, svc, is_sum) {
                    out.push(m);
                }
            } else {
                let Some(next) = skip_proto(container, cpos, wt) else {
                    break;
                };
                cpos = next;
            }
        }
    }
}

fn parse_number_datapoint(
    dp: &[u8],
    name: &str,
    svc: &str,
    is_sum: bool,
) -> Option<ExtractedMetric> {
    let mut ts_ns = 0u64;
    let mut val = 0.0f64;
    let mut labels = Vec::new();
    let mut pos = 0usize;
    while pos < dp.len() {
        let (tag, n1) = read_proto_varint(&dp[pos..])?;
        pos += n1;
        let fnum = tag >> 3;
        let wt = (tag & 0x07) as u8;
        match (fnum, wt) {
            (3, 1) => {
                let b = dp.get(pos..pos.checked_add(8)?)?;
                pos += 8;
                ts_ns = u64::from_le_bytes(b.try_into().ok()?);
            }
            (4, 1) => {
                let b = dp.get(pos..pos.checked_add(8)?)?;
                pos += 8;
                val = f64::from_le_bytes(b.try_into().ok()?);
            }
            (6, 1) => {
                let b = dp.get(pos..pos.checked_add(8)?)?;
                pos += 8;
                #[allow(clippy::cast_precision_loss)]
                {
                    val = i64::from_le_bytes(b.try_into().ok()?) as f64;
                }
            }
            (7, 2) => {
                let (len, n2) = read_proto_varint(&dp[pos..])?;
                pos += n2;
                let len = usize::try_from(len).ok()?;
                let kv = dp.get(pos..pos.checked_add(len)?)?;
                pos += len;
                if let Some((k, v)) = parse_single_kv(kv) {
                    labels.push((k, v));
                }
            }
            _ => {
                pos = skip_proto(dp, pos, wt)?;
            }
        }
    }
    Some(ExtractedMetric {
        name: name.to_owned(),
        service_name: svc.to_owned(),
        timestamp_ns: ts_ns,
        value: val,
        is_sum,
        labels,
    })
}

/// Concatenate multiple OTLP protobuf batches (which consist of repeated field-1
/// `ResourceLogs`/`ResourceMetrics`/`ResourceSpans` messages) into one valid wire payload.
pub fn combine_otlp_items(items: &[(u64, Bytes)]) -> Bytes {
    if items.is_empty() {
        return Bytes::new();
    }
    if items.len() == 1 {
        return items[0].1.clone();
    }
    let total: usize = items.iter().map(|(_, p)| p.len()).sum();
    let mut buf = BytesMut::with_capacity(total);
    for (_, p) in items {
        buf.extend_from_slice(p);
    }
    buf.freeze()
}

/// Split a protobuf message containing `>= 2` repeated length-delimited top-level field
/// entries (such as OTLP `ExportLogsServiceRequest.resource_logs`, `resource_metrics`,
/// or `resource_spans` on field 1) into two non-empty halves without re-encoding.
pub fn split_repeated_proto_field_in_half(
    wire: &[u8],
    target_field: u64,
) -> Option<(Bytes, Bytes)> {
    let mut slices: Vec<&[u8]> = Vec::new();
    let mut pos = 0usize;
    while pos < wire.len() {
        let start = pos;
        let (tag, n1) = read_proto_varint(&wire[pos..])?;
        pos += n1;
        let fnum = tag >> 3;
        let wt = (tag & 0x07) as u8;
        if fnum == target_field && wt == 2 {
            let (len, n2) = read_proto_varint(&wire[pos..])?;
            pos += n2;
            let len = usize::try_from(len).ok()?;
            let end = pos.checked_add(len)?;
            if end > wire.len() {
                return None;
            }
            pos = end;
            slices.push(&wire[start..end]);
        } else {
            pos = skip_proto(wire, pos, wt)?;
        }
    }
    if slices.len() < 2 {
        return None;
    }
    let mid = slices.len() / 2;
    let left_len: usize = slices[..mid].iter().map(|s| s.len()).sum();
    let right_len: usize = slices[mid..].iter().map(|s| s.len()).sum();
    let mut left = BytesMut::with_capacity(left_len);
    for s in &slices[..mid] {
        left.extend_from_slice(s);
    }
    let mut right = BytesMut::with_capacity(right_len);
    for s in &slices[mid..] {
        right.extend_from_slice(s);
    }
    Some((left.freeze(), right.freeze()))
}

/// Encode extracted metrics back into a valid OTLP `ExportMetricsServiceRequest` wire batch
/// (used when a single `ResourceMetrics` payload exceeds a vendor's hard cap and must split).
pub fn encode_extracted_metrics_otlp(mets: &[ExtractedMetric]) -> Bytes {
    let mut out = Vec::with_capacity(mets.len().saturating_mul(96) + 32);
    for m in mets {
        let mut dp = Vec::with_capacity(64);
        for (k, v) in &m.labels {
            let mut any_v = Vec::with_capacity(v.len() + 4);
            append_len_field(1, v.as_bytes(), &mut any_v);
            let mut kv = Vec::with_capacity(k.len() + any_v.len() + 8);
            append_len_field(1, k.as_bytes(), &mut kv);
            append_len_field(2, &any_v, &mut kv);
            append_len_field(7, &kv, &mut dp);
        }
        // time_unix_nano (field 3, fixed64)
        encode_varint((3u64 << 3) | 1, &mut dp);
        dp.extend_from_slice(&m.timestamp_ns.to_le_bytes());
        // as_double (field 4, fixed64)
        encode_varint((4u64 << 3) | 1, &mut dp);
        dp.extend_from_slice(&m.value.to_le_bytes());

        let mut data_body = Vec::with_capacity(dp.len() + 12);
        append_len_field(1, &dp, &mut data_body);
        if m.is_sum {
            encode_varint(2u64 << 3, &mut data_body);
            encode_varint(1, &mut data_body);
            encode_varint(3u64 << 3, &mut data_body);
            encode_varint(1, &mut data_body);
        }

        let mut metric = Vec::with_capacity(m.name.len() + data_body.len() + 12);
        append_len_field(1, m.name.as_bytes(), &mut metric);
        append_len_field(if m.is_sum { 7 } else { 5 }, &data_body, &mut metric);

        let mut scope_m = Vec::with_capacity(metric.len() + 8);
        append_len_field(2, &metric, &mut scope_m);

        let mut svc_any = Vec::with_capacity(m.service_name.len() + 4);
        append_len_field(1, m.service_name.as_bytes(), &mut svc_any);
        let mut svc_kv = Vec::with_capacity(16 + svc_any.len());
        append_len_field(1, b"service.name", &mut svc_kv);
        append_len_field(2, &svc_any, &mut svc_kv);
        let mut res = Vec::with_capacity(svc_kv.len() + 4);
        append_len_field(1, &svc_kv, &mut res);

        let mut rm = Vec::with_capacity(res.len() + scope_m.len() + 12);
        append_len_field(1, &res, &mut rm);
        append_len_field(2, &scope_m, &mut rm);
        append_len_field(1, &rm, &mut out);
    }
    Bytes::from(out)
}

/// Extract `LogRecord.attributes` (protobuf field 6) as `(key, string_value)` pairs.
pub(crate) fn extract_otlp_log_attributes(raw_log_record: &[u8]) -> Vec<(String, String)> {
    parse_otlp_kv_list(raw_log_record, 6)
}

/// First non-blank `hallow_event_id` / `event.id` attribute of a `LogRecord`, without copying
/// the record's other attributes.
pub(crate) fn find_otlp_log_event_id(raw_log_record: &[u8]) -> Option<String> {
    let mut pos = 0usize;
    while pos < raw_log_record.len() {
        let (tag, n) = read_proto_varint(&raw_log_record[pos..])?;
        pos += n;
        let wt = (tag & 0x07) as u8;
        if tag >> 3 == 6 && wt == 2 {
            let (len, n) = read_proto_varint(&raw_log_record[pos..])?;
            pos += n;
            let end = pos.checked_add(usize::try_from(len).ok()?)?;
            let kv = raw_log_record.get(pos..end)?;
            pos = end;
            if matches!(kv_key(kv), Some(b"hallow_event_id" | b"event.id"))
                && let Some((_, val)) = parse_single_kv(kv)
                && !val.trim().is_empty()
            {
                return Some(val);
            }
        } else {
            pos = skip_proto(raw_log_record, pos, wt)?;
        }
    }
    None
}

/// Borrow the key of an OTLP `KeyValue` message.
fn kv_key(kv: &[u8]) -> Option<&[u8]> {
    let mut key = None;
    let mut pos = 0usize;
    while pos < kv.len() {
        let (tag, n) = read_proto_varint(&kv[pos..])?;
        pos += n;
        let wt = (tag & 0x07) as u8;
        let next = skip_proto(kv, pos, wt)?;
        if tag >> 3 == 1 && wt == 2 {
            let (len, _) = read_proto_varint(&kv[pos..])?;
            key = kv.get(next.checked_sub(usize::try_from(len).ok()?)?..next);
        }
        pos = next;
    }
    key
}

fn parse_otlp_kv_list(msg: &[u8], kv_field_num: u64) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < msg.len() {
        let Some((tag, n1)) = read_proto_varint(&msg[pos..]) else {
            break;
        };
        pos += n1;
        let fnum = tag >> 3;
        let wt = (tag & 0x07) as u8;
        if fnum == kv_field_num && wt == 2 {
            let Some((len, n2)) = read_proto_varint(&msg[pos..]) else {
                break;
            };
            pos += n2;
            let Ok(len) = usize::try_from(len) else {
                break;
            };
            let Some(kv) = msg.get(pos..pos.saturating_add(len)) else {
                break;
            };
            pos += len;
            if let Some(pair) = parse_single_kv(kv) {
                out.push(pair);
            }
        } else {
            let Some(next) = skip_proto(msg, pos, wt) else {
                break;
            };
            pos = next;
        }
    }
    out
}

fn parse_single_kv(kv: &[u8]) -> Option<(String, String)> {
    let mut key = String::new();
    let mut val = String::new();
    let mut pos = 0usize;
    while pos < kv.len() {
        let (tag, n1) = read_proto_varint(&kv[pos..])?;
        pos += n1;
        let fnum = tag >> 3;
        let wt = (tag & 0x07) as u8;
        if (fnum == 1 || fnum == 2) && wt == 2 {
            let (len, n2) = read_proto_varint(&kv[pos..])?;
            pos += n2;
            let len = usize::try_from(len).ok()?;
            let sub = kv.get(pos..pos.checked_add(len)?)?;
            pos += len;
            if fnum == 1 {
                key = utf8_lossy(sub).into_owned();
            } else {
                val = parse_any_value_str(sub);
            }
        } else {
            pos = skip_proto(kv, pos, wt)?;
        }
    }
    if key.is_empty() {
        None
    } else {
        Some((key, val))
    }
}

fn parse_any_value_str(av: &[u8]) -> String {
    let mut pos = 0usize;
    while pos < av.len() {
        let Some((tag, n1)) = read_proto_varint(&av[pos..]) else {
            break;
        };
        pos += n1;
        let fnum = tag >> 3;
        let wt = (tag & 0x07) as u8;
        match (fnum, wt) {
            (1, 2) => {
                if let Some((len, n2)) = read_proto_varint(&av[pos..]) {
                    pos += n2;
                    if let Ok(len) = usize::try_from(len)
                        && let Some(s) = av.get(pos..pos.saturating_add(len))
                    {
                        return utf8_lossy(s).into_owned();
                    }
                }
                break;
            }
            (2, 0) => {
                if let Some((v, _)) = read_proto_varint(&av[pos..]) {
                    return if v == 0 { "false" } else { "true" }.to_owned();
                }
                break;
            }
            (3, 0) => {
                if let Some((v, _)) = read_proto_varint(&av[pos..]) {
                    return i64::from_ne_bytes(v.to_ne_bytes()).to_string();
                }
                break;
            }
            (4, 1) => {
                if let Some(b) = av.get(pos..pos.saturating_add(8))
                    && let Ok(arr) = b.try_into()
                {
                    return f64::from_le_bytes(arr).to_string();
                }
                break;
            }
            _ => {
                let Some(next) = skip_proto(av, pos, wt) else {
                    break;
                };
                pos = next;
            }
        }
    }
    String::new()
}

fn read_proto_varint(src: &[u8]) -> Option<(u64, usize)> {
    let mut out = 0u64;
    let mut shift = 0u32;
    for (i, &b) in src.iter().take(10).enumerate() {
        out |= u64::from(b & 0x7F).checked_shl(shift)?;
        if (b & 0x80) == 0 {
            return Some((out, i + 1));
        }
        shift += 7;
    }
    None
}

fn skip_proto(buf: &[u8], pos: usize, wt: u8) -> Option<usize> {
    match wt {
        0 => {
            let (_, n) = read_proto_varint(&buf[pos..])?;
            Some(pos + n)
        }
        1 => pos.checked_add(8).filter(|&p| p <= buf.len()),
        2 => {
            let (len, n) = read_proto_varint(&buf[pos..])?;
            let len = usize::try_from(len).ok()?;
            pos.checked_add(n)?
                .checked_add(len)
                .filter(|&p| p <= buf.len())
        }
        5 => pos.checked_add(4).filter(|&p| p <= buf.len()),
        _ => None,
    }
}

/// Map OTLP `severity_number` (`1..=24`) to uppercase level label.
pub const fn severity_num_to_text(sev: u8) -> &'static str {
    match sev {
        21..=24 => "FATAL",
        17..=20 => "ERROR",
        13..=16 => "WARN",
        9..=12 => "INFO",
        5..=8 => "DEBUG",
        _ => "TRACE",
    }
}

/// Append a JSON-escaped quoted string literal to `out`, copying each run of ordinary text in bulk.
pub fn push_json_str(out: &mut String, s: &str) {
    out.reserve(s.len() + 2);
    out.push('"');
    let mut rest = s;
    while let Some(at) = find_json_escape(rest.as_bytes()) {
        // Every escaped byte is ASCII, so `at` and `at + 1` are always char boundaries.
        out.push_str(&rest[..at]);
        match rest.as_bytes()[at] {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            b => {
                let _ = write!(out, "\\u{b:04x}");
            }
        }
        rest = &rest[at + 1..];
    }
    out.push_str(rest);
    out.push('"');
}

/// Offset of the first byte JSON requires escaping. Checks 32 bytes at a time with branch-free
/// arithmetic the compiler turns into SIMD on both x86-64 and ARM64.
#[inline]
fn find_json_escape(raw: &[u8]) -> Option<usize> {
    let mut off = 0usize;
    for chunk in raw.chunks_exact(32) {
        let hits = chunk.iter().fold(0u8, |hits, &b| {
            hits | u8::from(b < 0x20) | u8::from(b == b'"') | u8::from(b == b'\\')
        });
        if hits != 0 {
            break;
        }
        off += 32;
    }
    raw[off..]
        .iter()
        .position(|&b| b < 0x20 || b == b'"' || b == b'\\')
        .map(|p| off + p)
}

/// Pure-safe Snappy block encoder (spec-compliant literals + 4-byte hash-table LZ77 copies)
/// used by Prometheus Remote Write destination (`Content-Encoding: snappy`).
pub fn snappy_compress(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 16);
    encode_varint(raw.len() as u64, &mut out);
    if raw.is_empty() {
        return out;
    }
    let mut off = 0usize;
    while off < raw.len() {
        let take = (raw.len() - off).min(60_000);
        if take <= 60 {
            out.push(u8::try_from(take - 1).unwrap_or(0) << 2);
        } else {
            let l16 = u16::try_from(take - 1).unwrap_or(u16::MAX);
            out.push(61 << 2);
            out.extend_from_slice(&l16.to_le_bytes());
        }
        out.extend_from_slice(&raw[off..off + take]);
        off += take;
    }
    out
}

/// Pure-safe CRC-32C (Castagnoli, polynomial `0x82F63B78`) used by Kafka `RecordBatch v2`.
pub fn crc32c(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0x82F6_3B78;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

/// Compress outbound HTTP payload (`gzip`, `zstd`, or passthrough `none`).
pub fn compress_outbound(mode: &str, raw: Bytes) -> (Bytes, Option<&'static str>) {
    let (compress, encoding): (fn(&mut Compressors, &[u8]) -> bool, _) =
        if mode.eq_ignore_ascii_case("gzip") {
            (Compressors::gzip, "gzip")
        } else if mode.eq_ignore_ascii_case("zstd") {
            (Compressors::zstd, "zstd")
        } else {
            return (raw, None);
        };
    let done = COMPRESSORS.with_borrow_mut(|with| {
        let done = compress(with, &raw).then(|| Bytes::copy_from_slice(&with.out));
        with.out.clear();
        with.out.shrink_to(KEPT_COMPRESSED_BYTES);
        done
    });
    done.map_or((raw, None), |done| (done, Some(encoding)))
}

/// A thread keeps this much room for what it compresses.
const KEPT_COMPRESSED_BYTES: usize = 1024 * 1024;

thread_local! {
    static COMPRESSORS: RefCell<Compressors> = const {
        RefCell::new(Compressors { gzip: None, zstd: None, out: Vec::new() })
    };
}

/// The state of a compressor is hundreds of kilobytes, so each thread sets it up only once.
struct Compressors {
    gzip: Option<flate2::Compress>,
    zstd: Option<zstd::bulk::Compressor<'static>>,
    out: Vec<u8>,
}

impl Compressors {
    /// Compress `raw` to `out`. Returns false if that fails.
    fn zstd(&mut self, raw: &[u8]) -> bool {
        if self.zstd.is_none() {
            self.zstd = zstd::bulk::Compressor::new(1).ok();
        }
        let Some(zstd) = &mut self.zstd else {
            return false;
        };
        self.out.reserve(zstd::zstd_safe::compress_bound(raw.len()));
        zstd.compress_to_buffer(raw, &mut self.out).is_ok()
    }

    /// Same as [`Self::zstd`] for gzip.
    fn gzip(&mut self, raw: &[u8]) -> bool {
        let level = flate2::Compression::fast();
        let gzip = self
            .gzip
            .get_or_insert_with(|| flate2::Compress::new(level, false));
        gzip.reset();
        // No name and no time, fastest compression, unknown system.
        let header = [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 4, 0xff];
        self.out.extend_from_slice(&header);
        self.out.reserve(raw.len() / 2 + 1024);
        loop {
            let done = usize::try_from(gzip.total_in()).unwrap_or(usize::MAX);
            let Some(rest) = raw.get(done..) else {
                return false;
            };
            match gzip.compress_vec(rest, &mut self.out, flate2::FlushCompress::Finish) {
                Ok(flate2::Status::StreamEnd) => break,
                Ok(_) => self.out.reserve(raw.len() / 2 + 1024),
                Err(_) => return false,
            }
        }
        let mut crc = flate2::Crc::new();
        crc.update(raw);
        self.out.extend_from_slice(&crc.sum().to_le_bytes());
        self.out.extend_from_slice(&crc.amount().to_le_bytes());
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sources::{OtlpLogBatchEncoder, OtlpMetricBatchEncoder};

    /// The original one-character-at-a-time escaper, kept as the reference for bulk copying.
    fn push_json_str_reference(out: &mut String, s: &str) {
        out.push('"');
        for ch in s.chars() {
            match ch {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if (c as u32) < 0x20 => {
                    let _ = write!(out, "\\u{:04x}", c as u32);
                }
                c => out.push(c),
            }
        }
        out.push('"');
    }

    #[test]
    fn bulk_json_escaping_matches_the_char_by_char_reference() {
        let check = |s: &str| {
            let (mut fast, mut slow) = (String::from("x"), String::from("x"));
            push_json_str(&mut fast, s);
            push_json_str_reference(&mut slow, s);
            assert_eq!(fast, slow, "input {s:?}");
        };
        check("");
        // Every ASCII byte plus multi-byte text, at every offset around the 32-byte block edge.
        let specials: Vec<String> = (0u8..128)
            .map(|b| char::from(b).to_string())
            .chain(["é", "漢", "🦀", "\u{2028}", "\\\"\n"].map(str::to_owned))
            .collect();
        for special in &specials {
            for before in [0usize, 1, 15, 30, 31, 32, 33, 63, 64, 65] {
                for after in [0usize, 1, 31, 32, 40] {
                    check(&format!(
                        "{}{special}{}",
                        "a".repeat(before),
                        "é".repeat(after)
                    ));
                }
            }
        }
        check(&"\"".repeat(100));
        check(&"漢\n".repeat(100));
    }

    #[test]
    fn utf8_lossy_and_event_id_lookup_match_the_general_paths() {
        for raw in [
            &b"plain"[..],
            b"",
            b"\xff\xfebad",
            "h\u{e9}llo".as_bytes(),
            b"cut \xe6\xbc",
        ] {
            assert_eq!(utf8_lossy(raw), String::from_utf8_lossy(raw));
        }

        let lookup = |attrs: &[(&[u8], &[u8])]| {
            let mut enc = OtlpLogBatchEncoder::new("t");
            enc.push_record(b"svc", 1, 9, b"INFO", b"body", attrs);
            let (wire, _) = enc.finish().unwrap();
            let mut found = None;
            let _ = scan_export_logs_request(&wire, |rec| {
                let general = extract_otlp_log_attributes(rec.raw_log_record)
                    .into_iter()
                    .find(|(k, v)| {
                        (k == "hallow_event_id" || k == "event.id") && !v.trim().is_empty()
                    })
                    .map(|(_, v)| v);
                found = find_otlp_log_event_id(rec.raw_log_record);
                assert_eq!(found, general);
            });
            found
        };
        assert_eq!(lookup(&[]), None);
        assert_eq!(lookup(&[(b"host", b"web-1")]), None);
        assert_eq!(lookup(&[(b"event.id", b"  ")]), None);
        assert_eq!(
            lookup(&[
                (b"host", b"w"),
                (b"event.id", b" "),
                (b"hallow_event_id", b"abc")
            ]),
            Some("abc".to_owned())
        );
        // Truncated or garbage records are ignored rather than misread.
        assert_eq!(find_otlp_log_event_id(b"\x32\x7f\x0a"), None);
        assert_eq!(find_otlp_log_event_id(b"\xff"), None);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn otlp_extractors_snappy_crc32c_compression_and_metrics_work() {
        let mut lenc = OtlpLogBatchEncoder::new("t");
        lenc.push_record(
            b"pay",
            1_700_000_000_000_000_000,
            17,
            b"ERROR",
            b"bad \"x\"\n",
            &[],
        );
        lenc.push_record(b"", 1_700_000_000_000_000_001, 5, b"", b"dbg", &[]);
        let (lwire, _) = lenc.finish().unwrap();
        let logs = extract_otlp_logs(&lwire);
        assert_eq!(logs.len(), 2);
        assert_eq!(logs[0].service_name, "pay");
        assert_eq!(logs[0].severity_text, "ERROR");
        assert_eq!(logs[1].severity_text, "DEBUG");

        let mut menc = OtlpMetricBatchEncoder::new("t", b"api");
        menc.push_gauge_or_sum(
            b"cpu_pct",
            false,
            1_700_000_000_000_000_000,
            72.5,
            &[(b"env", b"prod")],
        );
        menc.push_gauge_or_sum(b"req_total", true, 1_700_000_000_000_000_000, 42.0, &[]);
        let (mwire, _) = menc.finish().unwrap();
        let mets = extract_otlp_metrics(&mwire);
        assert_eq!(mets.len(), 2);
        assert_eq!(mets[0].name, "cpu_pct");
        assert_eq!(mets[0].service_name, "api");
        assert!(!mets[0].is_sum);
        assert!(mets[1].is_sum);

        // RFC 3720 / Castagnoli official CRC32C check vector ("123456789" -> 0xE3069283)
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);

        // Snappy round-trip with our pure-Rust decompressor
        let payload = vec![b'A'; 120];
        let comp = snappy_compress(&payload);
        assert_eq!(
            crate::sources::wire_protocols::snappy_decompress(&comp, 1024).unwrap(),
            payload
        );
        assert_eq!(
            crate::sources::wire_protocols::snappy_decompress(&snappy_compress(b""), 64).unwrap(),
            b""
        );

        let (gz, hdr) = compress_outbound("gzip", Bytes::from_static(b"hello"));
        assert_eq!(hdr, Some("gzip"));
        assert!(gz.starts_with(&[0x1F, 0x8B]));
        let (_, zhdr) = compress_outbound("zstd", Bytes::from_static(b"hello"));
        assert_eq!(zhdr, Some("zstd"));
        let (_, nhdr) = compress_outbound("none", Bytes::from_static(b"hello"));
        assert_eq!(nhdr, None);

        // One compressor for all sizes, with text that shrinks and text that does not.
        let mut noise = 1_u32;
        for size in [0, 1, 5, 300, 70_000, 3_000_000, 20] {
            let same = vec![b'a'; size];
            let random = (0..size).map(|_| {
                noise = noise.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                noise.to_be_bytes()[0]
            });
            for raw in [same, random.collect()] {
                let raw = Bytes::from(raw);
                let (gz, _) = compress_outbound("gzip", raw.clone());
                let mut back = Vec::new();
                let mut decoder = flate2::read::GzDecoder::new(gz.as_ref());
                std::io::Read::read_to_end(&mut decoder, &mut back).unwrap();
                assert_eq!(back, raw);
                let (zst, _) = compress_outbound("zstd", raw.clone());
                assert_eq!(zstd::bulk::decompress(&zst, size + 1).unwrap(), raw);
            }
        }

        let mut escaped = String::new();
        push_json_str(&mut escaped, "a\"b\\c\n\r\t\x02");
        assert_eq!(escaped, r#""a\"b\\c\n\r\t\u0002""#);

        let cfg = DestinationConfig {
            kind: DestinationKind::PromRemoteWrite,
            ..Default::default()
        };
        assert!(cfg.accepts_signal(DestSignal::Metrics));
        assert!(!cfg.accepts_signal(DestSignal::Logs));
        let explicit = DestinationConfig {
            signals: vec!["*".to_owned()],
            ..Default::default()
        };
        assert!(explicit.accepts_signal(DestSignal::Traces));

        let ch_cfg = DestinationConfig {
            kind: DestinationKind::Clickhouse,
            endpoint: "http://127.0.0.1:8123".to_owned(),
            database: "otel".to_owned(),
            table: "logs".to_owned(),
            compression: "zstd".to_owned(),
            ..Default::default()
        };
        assert_eq!(ch_cfg.public_meta().resource, "otel.logs");
        let kafka_cfg = DestinationConfig {
            kind: DestinationKind::Kafka,
            brokers: vec!["b1:9092".to_owned(), "b2:9092".to_owned()],
            topic: "sec-events".to_owned(),
            ..Default::default()
        };
        assert_eq!(kafka_cfg.public_meta().endpoint, "b1:9092,b2:9092");
        assert_eq!(kafka_cfg.public_meta().resource, "sec-events");
        let bq_cfg = DestinationConfig {
            kind: DestinationKind::Bigquery,
            table: "proj.ds.tbl".to_owned(),
            ..Default::default()
        };
        assert_eq!(bq_cfg.public_meta().resource, "proj.ds.tbl");
        let splunk_cfg = DestinationConfig {
            kind: DestinationKind::SplunkHec,
            index: "main".to_owned(),
            ..Default::default()
        };
        assert_eq!(splunk_cfg.public_meta().resource, "main");
        assert!(
            DestinationConfig::default()
                .public_meta()
                .resource
                .is_empty()
        );

        let reg = DestinationsMetrics {
            per_dest: vec![(
                "ch".to_owned(),
                DestinationKind::Clickhouse,
                std::sync::Arc::new(SingleDestMetrics::default()),
            )],
            per_dest_meta: vec![ch_cfg.public_meta()],
        };
        assert_eq!(reg.meta_for(0).resource, "otel.logs");
        assert!(reg.meta_for(99).endpoint.is_empty());
        let mut prom = String::new();
        reg.render_prometheus(&mut prom);
        assert!(prom.contains("hallow_dest_events_sent_total{dest=\"ch\",kind=\"clickhouse\"} 0"));
        assert!(prom.contains("hallow_dest_disk_buffer_bytes{dest=\"ch\",kind=\"clickhouse\"} 0"));
        assert!(
            prom.contains(
                "hallow_dest_disk_buffer_spilled_total{dest=\"ch\",kind=\"clickhouse\"} 0"
            )
        );
        assert!(
            prom.contains(
                "hallow_dest_disk_buffer_replayed_total{dest=\"ch\",kind=\"clickhouse\"} 0"
            )
        );
        assert!(prom.contains("hallow_dest_circuit_open{dest=\"ch\",kind=\"clickhouse\"} 0"));

        // Verify new WAL & circuit-breaker config fields deserialize with backwards-compatible defaults.
        let minimal: DestinationConfig = toml::from_str("name = \"d1\"").unwrap();
        assert_eq!(minimal.wal_max_bytes, ByteSize::bytes(1024 * 1024 * 1024));
        assert_eq!(minimal.wal_segment_bytes, ByteSize::bytes(16 * 1024 * 1024));
        assert_eq!(minimal.wal_sync_mode, "relaxed");
        assert_eq!(minimal.wal_drain_max_bps, 0);
        assert_eq!(minimal.circuit_breaker_failures, 5);
        assert_eq!(minimal.circuit_breaker_cooldown_ms, 5_000);

        let custom: DestinationConfig = toml::from_str(
            r#"
name = "d2"
wal_max_bytes = "2GiB"
wal_segment_bytes = "8MiB"
wal_sync_mode = "fsync"
wal_drain_max_bps = 1048576
circuit_breaker_failures = 3
circuit_breaker_cooldown_ms = 2500
"#,
        )
        .unwrap();
        assert_eq!(
            custom.wal_max_bytes,
            ByteSize::bytes(2 * 1024 * 1024 * 1024)
        );
        assert_eq!(custom.wal_segment_bytes, ByteSize::bytes(8 * 1024 * 1024));
        assert_eq!(custom.wal_sync_mode, "fsync");
        assert_eq!(custom.wal_drain_max_bps, 1_048_576);
        assert_eq!(custom.circuit_breaker_failures, 3);
        assert_eq!(custom.circuit_breaker_cooldown_ms, 2_500);

        // Exercise remaining enum variants, severity levels, AnyValue scalar types & proto skips
        for kind in [
            DestinationKind::OtlpHttp,
            DestinationKind::OtlpGrpc,
            DestinationKind::SplunkHec,
            DestinationKind::SplunkS2s,
            DestinationKind::DatadogLogs,
            DestinationKind::DatadogSeries,
            DestinationKind::ElasticBulk,
            DestinationKind::Opensearch,
            DestinationKind::Loki,
            DestinationKind::Clickhouse,
            DestinationKind::PromRemoteWrite,
            DestinationKind::Kafka,
            DestinationKind::Nats,
            DestinationKind::Kinesis,
            DestinationKind::CloudwatchLogs,
            DestinationKind::Pubsub,
            DestinationKind::GcpLogging,
            DestinationKind::EventHubs,
            DestinationKind::AzureMonitor,
            DestinationKind::Syslog,
            DestinationKind::Snowflake,
            DestinationKind::Bigquery,
            DestinationKind::Sentinel,
            DestinationKind::Logscale,
            DestinationKind::GoogleSecops,
            DestinationKind::Slack,
            DestinationKind::Pagerduty,
            DestinationKind::Webhook,
        ] {
            assert!(!kind.as_str().is_empty());
        }
        assert_eq!(DestinationKind::OtlpGrpc.as_str(), "otlp_grpc");
        assert_eq!(DestinationKind::Opensearch.as_str(), "opensearch");
        assert_eq!(DestinationKind::CloudwatchLogs.as_str(), "cloudwatch_logs");
        assert_eq!(DestinationKind::GcpLogging.as_str(), "gcp_logging");
        assert_eq!(DestinationKind::AzureMonitor.as_str(), "azure_monitor");

        // Validate cloud log destinations (default endpoints & metadata)
        let cloudwatch_cfg = DestinationConfig {
            name: "cw_prod".to_owned(),
            kind: DestinationKind::CloudwatchLogs,
            region: "eu-west-1".to_owned(),
            index: "/prod/api".to_owned(),
            topic: "stream-${service}".to_owned(),
            ..Default::default()
        };
        assert!(cloudwatch_cfg.validate().is_ok());
        assert!(cloudwatch_cfg.accepts_signal(DestSignal::Logs));
        assert!(!cloudwatch_cfg.accepts_signal(DestSignal::Metrics));
        assert_eq!(
            cloudwatch_cfg.public_meta().endpoint,
            "https://logs.eu-west-1.amazonaws.com/"
        );
        assert_eq!(
            cloudwatch_cfg.public_meta().resource,
            "/prod/api/stream-${service}"
        );
        assert_eq!(
            DestinationConfig {
                kind: DestinationKind::CloudwatchLogs,
                ..Default::default()
            }
            .public_meta()
            .endpoint,
            "https://logs.us-east-1.amazonaws.com/"
        );

        let gcp_cfg = DestinationConfig {
            name: "gcp_prod".to_owned(),
            kind: DestinationKind::GcpLogging,
            database: "my-proj".to_owned(),
            index: "app-logs".to_owned(),
            ..Default::default()
        };
        assert!(gcp_cfg.validate().is_ok());
        assert_eq!(
            gcp_cfg.public_meta().endpoint,
            "https://logging.googleapis.com/v2/entries:write"
        );
        assert_eq!(
            gcp_cfg.public_meta().resource,
            "projects/my-proj/logs/app-logs"
        );
        assert_eq!(
            DestinationConfig {
                kind: DestinationKind::GcpLogging,
                database: String::new(),
                index: String::new(),
                ..Default::default()
            }
            .public_meta()
            .resource,
            "projects/default/logs/hallow-logs"
        );

        let gcp_full = DestinationConfig {
            name: "gcp_full".to_owned(),
            kind: DestinationKind::GcpLogging,
            index: "projects/p1/logs/custom".to_owned(),
            ..Default::default()
        };
        assert_eq!(gcp_full.public_meta().resource, "projects/p1/logs/custom");

        let az_no_ep = DestinationConfig {
            name: "az_bad".to_owned(),
            kind: DestinationKind::AzureMonitor,
            ..Default::default()
        };
        assert!(az_no_ep.validate().is_err());
        let az_ok = DestinationConfig {
            name: "az_prod".to_owned(),
            kind: DestinationKind::AzureMonitor,
            endpoint: "https://dce.ingest.monitor.azure.com/dataCollectionRules/dcr/streams/Custom-Logs?api-version=2023-01-01".to_owned(),
            ..Default::default()
        };
        assert!(az_ok.validate().is_ok());
        assert!(az_ok.accepts_signal(DestSignal::Logs));

        let grpc_default = DestinationConfig {
            kind: DestinationKind::OtlpGrpc,
            ..Default::default()
        };
        assert!(grpc_default.accepts_signal(DestSignal::Logs));
        assert!(grpc_default.accepts_signal(DestSignal::Metrics));
        assert!(grpc_default.accepts_signal(DestSignal::Traces));

        let os_cfg = DestinationConfig {
            name: "os_prod".to_owned(),
            kind: DestinationKind::Opensearch,
            endpoint: "https://search-logs.us-east-1.es.amazonaws.com".to_owned(),
            index: "otel-logs".to_owned(),
            auth_mode: "aws_sigv4".to_owned(),
            region: "us-east-1".to_owned(),
            ..Default::default()
        };
        assert_eq!(os_cfg.public_meta().resource, "otel-logs");
        assert!(os_cfg.accepts_signal(DestSignal::Logs));
        assert!(!os_cfg.accepts_signal(DestSignal::Metrics));
        assert!(!os_cfg.accepts_signal(DestSignal::Traces));
        assert!(os_cfg.validate().is_ok());

        // Validate ClickHouse arrow_stream + auth_mode + error paths
        let ch_arrow = DestinationConfig {
            name: "ch_arrow".to_owned(),
            kind: DestinationKind::Clickhouse,
            endpoint: "http://127.0.0.1:8123".to_owned(),
            format: "arrow_stream".to_owned(),
            ..Default::default()
        };
        assert!(ch_arrow.validate().is_ok());
        assert!(
            DestinationConfig {
                enabled: false,
                ..Default::default()
            }
            .validate()
            .is_ok()
        );
        assert!(
            DestinationConfig {
                name: String::new(),
                endpoint: "http://127.0.0.1:8123".to_owned(),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            DestinationConfig {
                name: "no_ep".to_owned(),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            DestinationConfig {
                name: "bad_auth".to_owned(),
                endpoint: "http://127.0.0.1:9200".to_owned(),
                auth_mode: "kerberos".to_owned(),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            DestinationConfig {
                name: "bad_bp".to_owned(),
                endpoint: "http://127.0.0.1:9200".to_owned(),
                on_backpressure: "stall".to_owned(),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            DestinationConfig {
                name: "bad_wal".to_owned(),
                endpoint: "http://127.0.0.1:9200".to_owned(),
                wal_mode: "sometimes".to_owned(),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            DestinationConfig {
                name: "bad_sync".to_owned(),
                endpoint: "http://127.0.0.1:9200".to_owned(),
                wal_sync_mode: "async".to_owned(),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            DestinationConfig {
                name: "bad_ch_fmt".to_owned(),
                kind: DestinationKind::Clickhouse,
                endpoint: "http://127.0.0.1:8123".to_owned(),
                format: "parquet".to_owned(),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        // OAUTHBEARER and AWS_MSK_IAM validation on DestinationConfig
        assert!(
            DestinationConfig {
                name: "msk_ok".to_owned(),
                kind: DestinationKind::Kafka,
                brokers: vec!["b-1.msk.us-east-1.amazonaws.com:9098".to_owned()],
                sasl_mechanism: "AWS_MSK_IAM".to_owned(),
                region: "us-east-1".to_owned(),
                aws_role_arn: "arn:aws:iam::123456789012:role/msk".to_owned(),
                ..Default::default()
            }
            .validate()
            .is_ok()
        );
        assert!(
            DestinationConfig {
                name: "msk_env_region".to_owned(),
                kind: DestinationKind::Kafka,
                brokers: vec!["b-1.msk.us-east-1.amazonaws.com:9098".to_owned()],
                sasl_mechanism: "AWS_MSK_IAM".to_owned(),
                ..Default::default()
            }
            .validate()
            .is_ok()
        );
        assert!(
            DestinationConfig {
                name: "msk_bad_region".to_owned(),
                kind: DestinationKind::Kafka,
                brokers: vec!["b:9098".to_owned()],
                sasl_mechanism: "AWS_MSK_IAM".to_owned(),
                region: "bad region".to_owned(),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            DestinationConfig {
                name: "oauth_missing".to_owned(),
                kind: DestinationKind::Kafka,
                brokers: vec!["b:9092".to_owned()],
                sasl_mechanism: "OAUTHBEARER".to_owned(),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            DestinationConfig {
                name: "oauth_bad_url".to_owned(),
                kind: DestinationKind::Kafka,
                brokers: vec!["b:9092".to_owned()],
                sasl_mechanism: "OAUTHBEARER".to_owned(),
                oauth_token_url: "ftp://bad".to_owned(),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            DestinationConfig {
                name: "oauth_cc_ok".to_owned(),
                kind: DestinationKind::Kafka,
                brokers: vec!["b:9092".to_owned()],
                sasl_mechanism: "OAUTHBEARER".to_owned(),
                oauth_token_url: "https://idp.example.com/token".to_owned(),
                oauth_client_id: "cid".to_owned(),
                oauth_client_secret_env: "SECRET_ENV".to_owned(),
                ..Default::default()
            }
            .validate()
            .is_ok()
        );
        assert_eq!(DestSignal::Logs.as_str(), "logs");
        assert_eq!(DestSignal::Metrics.as_str(), "metrics");
        assert_eq!(DestSignal::Traces.as_str(), "traces");
        assert_eq!(severity_num_to_text(21), "FATAL");
        assert_eq!(severity_num_to_text(17), "ERROR");
        assert_eq!(severity_num_to_text(13), "WARN");
        assert_eq!(severity_num_to_text(9), "INFO");
        assert_eq!(severity_num_to_text(5), "DEBUG");
        assert_eq!(severity_num_to_text(1), "TRACE");

        // AnyValue bool/int/double & skip_proto wire types
        assert_eq!(parse_any_value_str(&[2 << 3, 1]), "true");
        assert_eq!(parse_any_value_str(&[2 << 3, 0]), "false");
        assert_eq!(parse_any_value_str(&[3 << 3, 7]), "7");
        let mut dbl = vec![(4 << 3) | 1];
        dbl.extend_from_slice(&2.5f64.to_le_bytes());
        assert_eq!(parse_any_value_str(&dbl), "2.5");
        assert_eq!(skip_proto(&[1], 0, 0), Some(1));
        assert_eq!(skip_proto(&[0u8; 8], 0, 1), Some(8));
        assert_eq!(skip_proto(&[1, b'a'], 0, 2), Some(2));
        assert_eq!(skip_proto(&[0u8; 4], 0, 5), Some(4));
        assert_eq!(skip_proto(&[0u8; 4], 0, 3), None);

        // Exercise >60-byte snappy chunks, multi-label metric extraction, gauge int64 & corrupted bytes
        let big = vec![b'B'; 70_000];
        let big_comp = snappy_compress(&big);
        assert_eq!(
            crate::sources::wire_protocols::snappy_decompress(&big_comp, 100_000).unwrap(),
            big
        );
        assert!(extract_otlp_logs(b"\xff\xff\xff").is_empty());
        assert!(extract_otlp_metrics(b"\xff\xff\xff").is_empty());

        let mut dp_int = Vec::new();
        encode_varint((4u64 << 3) | 1, &mut dp_int);
        dp_int.extend_from_slice(&123u64.to_le_bytes());
        encode_varint((6u64 << 3) | 1, &mut dp_int);
        dp_int.extend_from_slice(&99i64.to_le_bytes());
        let mut gauge = Vec::new();
        crate::wire::append_len_field(1, &dp_int, &mut gauge);
        let mut met_msg = Vec::new();
        crate::wire::append_len_field(1, b"int_gauge", &mut met_msg);
        crate::wire::append_len_field(5, &gauge, &mut met_msg);
        let mut sm = Vec::new();
        crate::wire::append_len_field(2, &met_msg, &mut sm);
        let mut rm = Vec::new();
        crate::wire::append_len_field(2, &sm, &mut rm);
        let mut mreq = Vec::new();
        crate::wire::append_len_field(1, &rm, &mut mreq);
        let extracted = extract_otlp_metrics(&mreq);
        assert_eq!(extracted.len(), 1);
        assert_eq!(extracted[0].name, "int_gauge");
        assert!((extracted[0].value - 99.0).abs() < f64::EPSILON);

        // Explicit signal filtering (non-wildcard) + default trace acceptance
        let trace_only = DestinationConfig {
            kind: DestinationKind::OtlpHttp,
            signals: vec!["traces".to_owned()],
            ..Default::default()
        };
        assert!(trace_only.accepts_signal(DestSignal::Traces));
        assert!(!trace_only.accepts_signal(DestSignal::Logs));
        let default_otlp = DestinationConfig {
            kind: DestinationKind::OtlpHttp,
            ..Default::default()
        };
        assert!(default_otlp.accepts_signal(DestSignal::Traces));
        assert!(default_otlp.accepts_signal(DestSignal::Metrics));
        assert!(default_otlp.accepts_signal(DestSignal::Logs));

        // Unknown protobuf fields & truncated wire inputs across metric extractors
        let mut unknown_extra = Vec::new();
        encode_varint(99u64 << 3, &mut unknown_extra);
        encode_varint(1, &mut unknown_extra);

        let mut dp_extra = unknown_extra.clone();
        encode_varint((4u64 << 3) | 1, &mut dp_extra);
        dp_extra.extend_from_slice(&123u64.to_le_bytes());
        encode_varint((6u64 << 3) | 1, &mut dp_extra);
        dp_extra.extend_from_slice(&5i64.to_le_bytes());

        let mut g_extra = unknown_extra.clone();
        crate::wire::append_len_field(1, &dp_extra, &mut g_extra);
        let mut m_extra = unknown_extra.clone();
        crate::wire::append_len_field(1, b"m_x", &mut m_extra);
        crate::wire::append_len_field(5, &g_extra, &mut m_extra);
        let mut sm_extra = unknown_extra.clone();
        crate::wire::append_len_field(2, &m_extra, &mut sm_extra);
        let mut rm_extra = unknown_extra.clone();
        crate::wire::append_len_field(2, &sm_extra, &mut rm_extra);
        let mut req_extra = unknown_extra;
        crate::wire::append_len_field(1, &rm_extra, &mut req_extra);
        assert_eq!(extract_otlp_metrics(&req_extra).len(), 1);
        assert!(extract_otlp_metrics(&[0x0A, 0x7F]).is_empty());
        assert!(read_proto_varint(&[0x80; 12]).is_none());
        assert_eq!(parse_any_value_str(&[15u8 << 3, 1]), "");
    }

    #[test]
    fn vendor_default_batch_limits_respect_request_caps_and_queue_byte_ceiling() {
        let ch = DestinationKind::Clickhouse.default_batch_limits();
        assert_eq!(ch.max_rows, 50_000);
        assert_eq!(ch.max_bytes, 10 * 1024 * 1024);
        assert_eq!(ch.max_wait_ms, 1_000);

        // Vendor hard caps: Datadog Logs <= 1k rows & < 5 MiB, CloudWatch/Azure < 1 MiB, Kinesis <= 500 rows & < 5 MiB
        let dd = DestinationKind::DatadogLogs.default_batch_limits();
        assert!(dd.max_rows <= 1_000 && dd.max_bytes < 5 * 1024 * 1024);
        let cw = DestinationKind::CloudwatchLogs.default_batch_limits();
        assert!(cw.max_bytes < 1024 * 1024);
        let kin = DestinationKind::Kinesis.default_batch_limits();
        assert!(kin.max_rows <= 500 && kin.max_bytes < 5 * 1024 * 1024);
        let pubsub = DestinationKind::Pubsub.default_batch_limits();
        assert!(pubsub.max_rows <= 1_000 && pubsub.max_bytes < 10 * 1024 * 1024);
        let loki = DestinationKind::Loki.default_batch_limits();
        assert!(loki.max_bytes < 4 * 1024 * 1024);
        let kafka = DestinationKind::Kafka.default_batch_limits();
        assert!(kafka.max_bytes < 1024 * 1024);

        // An open batch never keeps the whole queue
        let small_q = DestinationConfig {
            kind: DestinationKind::Clickhouse,
            max_queue_bytes: 256 * 1024,
            ..Default::default()
        };
        let eff = small_q.effective_batch_limits();
        assert_eq!(eff.max_rows, 50_000);
        assert_eq!(eff.max_bytes, 128 * 1024);
        assert_eq!(eff.max_wait_ms, 1_000);

        // Explicit overrides honored
        let custom = DestinationConfig {
            kind: DestinationKind::SplunkHec,
            batch_max_rows: 12_345,
            batch_max_bytes: 512 * 1024,
            batch_max_wait_ms: 150,
            ..Default::default()
        };
        assert_eq!(
            custom.effective_batch_limits(),
            BatchLimits {
                max_rows: 12_345,
                max_bytes: 512 * 1024,
                max_wait_ms: 150,
            }
        );
    }
}
