//! Destinations, routes to several of them, failover pools, and the Dead-Letter Queue.
//!
//! Every destination receives OTLP wire batches after Hallow's compiled pipelines, PII FF1
//! redaction firewall, CSV/`GeoIP2`/IOC lookups, Drain log folding, and HLL cardinality
//! firewall — encoding natively into vendor formats (`Splunk HEC/S2S`, `Datadog`,
//! `Elasticsearch/OpenSearch`, `Grafana Loki`, `ClickHouse`, `Prometheus Remote Write`,
//! `Kafka/Redpanda`, `Syslog`, `Snowflake/BigQuery/Sentinel/LogScale/SecOps/Slack/PagerDuty`).

pub mod answers;
mod buffer;
pub(crate) mod databricks;
pub(crate) mod fields;
pub mod http_sinks;
mod requests;
pub mod router;
pub(crate) mod shape;
mod stores;
pub(crate) mod tryout;
pub mod wire_sinks;

pub use fields::FieldsForm;
pub use router::{DestinationRouter, DlqReplaySummary};

use crate::cold::Arrived;
use crate::config::{ByteSize, ClientTlsConfig};
use crate::control::savings::{Dollars, Price};
use crate::pipeline::PipelinesConfig;
use crate::wire::{append_len_field, encode_varint};
use bytes::{Bytes, BytesMut};
use serde::Deserialize;
use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Top-level `[destinations]` configuration block.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DestinationsConfig {
    pub enabled: bool,
    pub destinations: Vec<DestinationConfig>,
    pub routes: Vec<DestinationRouteConfig>,
}

impl DestinationsConfig {
    /// The folder of the disk buffer of `dest`. Destinations with the same `wal_dir` each get a
    /// folder in it, or they would send the logs of the others.
    pub(crate) fn buffer_dir(&self, dest: &DestinationConfig) -> std::path::PathBuf {
        let dir = dest.wal_dir.trim();
        if dir.is_empty() {
            let own = crate::config::state_dir().join("buffer");
            return buffer::folder_of(&own, &dest.name);
        }
        let dir = std::path::Path::new(dir);
        let mut others = self.destinations.iter().filter(|other| {
            let same = std::path::Path::new(other.wal_dir.trim()) == dir;
            same && other.enabled && other.keeps_on_disk() && other.name != dest.name
        });
        if others.next().is_some() {
            buffer::folder_of(dir, &dest.name)
        } else {
            dir.to_owned()
        }
    }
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
    #[serde(alias = "sumologic")]
    SumoLogic,
    /// Files in S3, Google Cloud Storage, Azure Blob Storage or a folder.
    #[serde(alias = "s3")]
    ObjectStorage,
    #[serde(alias = "postgresql")]
    Postgres,
    #[serde(alias = "valkey")]
    Redis,
    /// Amazon Data Firehose.
    Firehose,
    Sqs,
    /// Databricks Zerobus Ingest (OTLP protobuf over HTTP into Delta tables).
    Databricks,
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
            Self::SumoLogic,
            Self::ObjectStorage,
            Self::Postgres,
            Self::Redis,
            Self::Firehose,
            Self::Sqs,
            Self::Databricks,
        ]
    }

    /// Documented hard encoded request cap for each vendor with a fixed payload or record limit.
    ///
    /// Returns `None` for self-hosted/generic protocols with no universal fixed request cap
    /// (`otlp_http`, `clickhouse`, `syslog`, `splunk_s2s`, `webhook`).
    pub const fn vendor_payload_cap(self) -> Option<VendorPayloadCap> {
        const KIB: usize = 1024;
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
            // Databricks Zerobus Ingest: 10 MB uncompressed OTLP protobuf cap.
            Self::Databricks => Some(plain(databricks::DATABRICKS_MAX_UNCOMPRESSED_BYTES, None)),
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
            // Amazon Data Firehose PutRecordBatch: 4 MiB and 500 records per call.
            Self::Firehose => Some(plain(4 * MIB, Some(500))),
            // Amazon SQS SendMessageBatch: 10 messages, and 256 KiB unless the queue allows more.
            Self::Sqs => Some(plain(256 * KIB, Some(10))),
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
            // Sumo Logic HTTP Source: 1 MB (1,000,000 bytes) per request before compression.
            Self::SumoLogic => Some(plain(1_000_000, None)),
            Self::OtlpHttp
            | Self::Clickhouse
            | Self::Syslog
            | Self::SplunkS2s
            | Self::Webhook
            | Self::ObjectStorage
            | Self::Postgres
            | Self::Redis => None,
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
            Self::SumoLogic => "sumo_logic",
            Self::ObjectStorage => "object_storage",
            Self::Postgres => "postgres",
            Self::Redis => "redis",
            Self::Firehose => "firehose",
            Self::Sqs => "sqs",
            Self::Databricks => "databricks",
        }
    }

    /// Whether it is reached in another way than with HTTP requests.
    pub(crate) const fn is_wire(self) -> bool {
        matches!(
            self,
            Self::Kafka
                | Self::Nats
                | Self::Syslog
                | Self::SplunkS2s
                | Self::ObjectStorage
                | Self::Postgres
                | Self::Redis
        )
    }

    /// Whether it gets one message for each log, which can be only the text or all of the log.
    const fn takes_messages(self) -> bool {
        matches!(
            self,
            Self::Kafka
                | Self::Nats
                | Self::ObjectStorage
                | Self::Redis
                | Self::Firehose
                | Self::Sqs
        )
    }

    /// Whether `format` says if it gets the text or all of a log.
    const fn has_format(self) -> bool {
        self.takes_messages() || matches!(self, Self::SplunkHec | Self::Loki | Self::CloudwatchLogs)
    }

    /// Whether its address is known without an `endpoint`.
    pub(crate) const fn has_default_endpoint(self) -> bool {
        matches!(
            self,
            Self::CloudwatchLogs | Self::GcpLogging | Self::Firehose | Self::Kinesis
        )
    }

    /// Returns `true` when this connector handles OTLP metrics batches by default.
    pub const fn is_metric_sink(self) -> bool {
        matches!(self, Self::DatadogSeries | Self::PromRemoteWrite)
    }

    /// Whether this kind of destination has a form for the signal.
    const fn takes(self, signal: DestSignal) -> bool {
        if matches!(self, Self::OtlpHttp | Self::OtlpGrpc | Self::Databricks) {
            return true;
        }
        match signal {
            DestSignal::Logs => !self.is_metric_sink(),
            DestSignal::Metrics => self.is_metric_sink(),
            DestSignal::Traces => false,
        }
    }

    /// Recommended vendor-safe per-destination batching defaults respecting each vendor's
    /// documented HTTP/API request size limits.
    #[allow(clippy::too_many_lines)]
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
            Self::Loki | Self::PromRemoteWrite | Self::Postgres | Self::Redis => BatchLimits {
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
            // PutRecordBatch takes 4 MiB, and base64 adds a third.
            Self::Firehose => BatchLimits {
                max_rows: 500,
                max_bytes: 2 * 1024 * 1024,
                max_wait_ms: 500,
            },
            // (eight full requests)
            Self::Sqs => BatchLimits {
                max_rows: 80,
                max_bytes: 256 * 1024,
                max_wait_ms: 500,
            },
            // Few large files are cheaper to store and faster to read than many small ones.
            Self::ObjectStorage => BatchLimits {
                max_rows: 100_000,
                max_bytes: 16 * 1024 * 1024,
                max_wait_ms: 10_000,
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
            Self::OtlpHttp | Self::OtlpGrpc | Self::Databricks => BatchLimits {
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
            // Alerts (Slack takes 256 KiB, PagerDuty 512 KiB).
            Self::Slack => BatchLimits {
                max_rows: 100,
                max_bytes: 192 * 1024,
                max_wait_ms: 250,
            },
            Self::Pagerduty => BatchLimits {
                max_rows: 100,
                max_bytes: 256 * 1024,
                max_wait_ms: 250,
            },
            // Sumo Logic HTTP Source hard limit is 1 MB (1,000,000 bytes) before compression.
            Self::SumoLogic => BatchLimits {
                max_rows: 5_000,
                max_bytes: 768 * 1024,
                max_wait_ms: 250,
            },
            // nginx takes 1 MiB if nobody says otherwise. A smaller limit shows as a 413, and then
            // the batch is split.
            Self::Webhook => BatchLimits {
                max_rows: 5_000,
                max_bytes: 1_000_000,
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

/// Something that all copies of the settings of a destination learn together. It is not a setting.
#[doc(hidden)]
#[derive(Debug, Clone, Default)]
pub struct Learned(Arc<AtomicBool>);

impl Learned {
    pub(crate) fn is_so(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }

    pub(crate) fn learn(&self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

impl PartialEq for Learned {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for Learned {}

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
    /// Optional AWS role to use, which the keys of this destination or of this machine may assume. For
    /// `kinesis`, `firehose`, `sqs`, `cloudwatch_logs`, `opensearch` at AWS, `object_storage` in S3
    /// and `kafka` with `AWS_MSK_IAM`.
    pub aws_role_arn: String,
    /// Outbound HTTP/Kafka compression: `none`, `gzip`, `zstd`, or `snappy` (`PromRW`).
    pub compression: String,
    /// Optional wire payload format override (e.g. `"row_binary"`, `"arrow_stream"`, or `"json_each_row"` for `ClickHouse`).
    /// What `kafka`, `nats`, `redis`, `sqs`, `firehose` and `object_storage` get of each log:
    /// `"json"` for all of it, `"text"` for its text. `kafka` and `nats` get the text when not set.
    /// `splunk_hec`, `loki` and `cloudwatch_logs` get the text too, or with `"json"` all of the log.
    pub format: String,
    /// Where the other fields of a log go (host, file, pod, trace, ...): the name of an object
    /// (`attributes` when not set), `"."` to have them next to the text, or empty to leave them
    /// out. `clickhouse`, `bigquery`, `snowflake`, `azure_monitor` and `sentinel` need a column for
    /// them, so they get them only when this is set. `splunk_hec` puts them in `fields` and `host`,
    /// and `loki` takes `"structured_metadata"`.
    pub attributes_field: Option<String>,
    /// The name of a second object, for the fields that say where a log is from: its service,
    /// machine, container, pod, and what else the `Resource` of `OpenTelemetry` has. With the others when
    /// not set. For destinations that get JSON.
    pub resource_field: String,
    /// Other names for `time`, `service`, `severity`, `text` and for fields of a log. An empty name
    /// leaves it out.
    pub names: BTreeMap<String, String>,
    /// How `time` is written where logs are JSON: `"iso"` (default), or a number, `"seconds"` or
    /// `"milliseconds"` since 1970.
    pub time_format: String,
    /// The labels of the streams in `loki`, such as `app = "${k8s.app}"`. `service` and `level`
    /// when not set.
    pub labels: BTreeMap<String, String>,
    /// The `source` and the `sourcetype` in `splunk_hec`: the service and `hallow` when not set. An
    /// empty text leaves it to the token.
    pub source: Option<String>,
    pub sourcetype: Option<String>,
    /// Learned while sending: the index is a data stream, which only takes new documents.
    #[serde(skip)]
    #[doc(hidden)]
    pub is_data_stream: Learned,
    /// Target index (`Splunk` / `Elasticsearch`) or routing key (`PagerDuty`).
    pub index: String,
    /// Target SQL table (`ClickHouse` / `Snowflake` / `BigQuery`).
    pub table: String,
    /// Target database (`ClickHouse` / `Snowflake`).
    pub database: String,
    /// Target Kafka topic, NATS subject, Kinesis or Firehose stream, or Redis key.
    pub topic: String,
    /// What the key of a `redis` is: `"list"` (default), `"channel"` or `"stream"`.
    pub redis_type: String,
    /// Address of a storage that speaks S3, like `MinIO` or R2, for `object_storage`.
    pub storage_endpoint: String,
    /// Optional Kafka bootstrap broker list (`["host:9092"]`).
    pub brokers: Vec<String>,
    /// Syslog transport (`"tcp"` or `"udp"`) and RFC 6587 octet-counting flag.
    pub syslog_protocol: String,
    pub syslog_octet_counting: bool,
    /// Bounded queue capacity & byte cap isolating this destination from slow siblings.
    pub queue_capacity: usize,
    /// `0` picks it from the memory of the machine, see [`Self::queue_byte_cap`].
    pub max_queue_bytes: usize,
    /// How Linux spaces out what is sent, see [`crate::tls::DEFAULT_TCP_CONGESTION`].
    pub tcp_congestion: String,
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
    /// How many requests go out at a time. `0` starts with 8 and allows up to 512 while the
    /// destination answers slowly and keeps up, see [`Self::sent_byte_cap`]. `1` keeps the order.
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
    /// when `dlq_uri` is not configured. Defaults to `quarantine` in the folder of the disk buffer.
    pub quarantine_dir: String,
    /// Maximum disk budget for the local quarantine folder (clamped `64 KiB ..= 16 GiB`, default `64 MiB`).
    pub quarantine_max_bytes: ByteSize,
    /// Per-destination WAL mode: `off` (default), `backpressure`, `on_backpressure`, or `always`.
    ///
    /// **Default durability behavior:** With the default `wal_mode = "off"`, batches wait in memory
    /// while a destination is down, up to `max_queue_bytes`. Then senders are slowed down until it
    /// is back. A crash or restart loses what waits. With `wal_mode = "on_backpressure"` they go to
    /// the disk, and senders are not slowed down until it is full. With `"always"` every batch is
    /// on the disk before it is sent. With `on_backpressure = "drop"` and no `dlq_uri` or
    /// `failover_to`, a batch that exhausts `max_retries` is dropped (counted in
    /// `hallow_dest_dropped_events_total` and logged via a rate-limited error).
    pub wal_mode: String,
    /// Empty for a folder of its own in `/var/lib/hallow/buffer`.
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
    /// What you pay there in dollars, for a gigabyte and for a million logs. The console counts with
    /// it what Hallow saves.
    pub price_per_gb: Dollars,
    pub price_per_million: Dollars,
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
            compression: String::new(),
            format: String::new(),
            attributes_field: None,
            resource_field: String::new(),
            names: BTreeMap::new(),
            time_format: String::new(),
            labels: BTreeMap::new(),
            source: None,
            sourcetype: None,
            is_data_stream: Learned::default(),
            index: "hallow-logs".to_owned(),
            table: "hallow_logs".to_owned(),
            database: "default".to_owned(),
            topic: "hallow-events".to_owned(),
            redis_type: String::new(),
            storage_endpoint: String::new(),
            brokers: Vec::new(),
            syslog_protocol: "tcp".to_owned(),
            syslog_octet_counting: false,
            queue_capacity: 1024,
            max_queue_bytes: 0,
            tcp_congestion: crate::tls::DEFAULT_TCP_CONGESTION.to_owned(),
            batch_max_rows: 0,
            batch_max_bytes: 0,
            batch_max_wait_ms: 0,
            on_backpressure: "block".to_owned(),
            concurrency: 0,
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
            price_per_gb: Dollars::default(),
            price_per_million: Dollars::default(),
        }
    }
}

const MIB: usize = 1024 * 1024;

/// The bytes of memory that Hallow may use, or 0 if that is not known.
fn usable_memory() -> usize {
    static BYTES: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *BYTES.get_or_init(|| {
        let memory = crate::doctor::usable_memory_bytes().unwrap_or(0);
        usize::try_from(memory).unwrap_or(usize::MAX)
    })
}

impl DestinationConfig {
    pub(crate) const fn price(&self) -> Price {
        Price {
            per_gb: self.price_per_gb,
            per_million: self.price_per_million,
        }
    }

    /// Effective outbound compression (`"gzip"` by default for `sumo_logic`, `"none"` for other
    /// kinds when unset).
    pub fn effective_compression(&self) -> &str {
        match self.compression.trim() {
            "" if self.kind == DestinationKind::SumoLogic => "gzip",
            "" => "none",
            other => other,
        }
    }

    /// The most bytes that may wait for this destination: what is set, or 1/64 of the memory that
    /// Hallow may use, from 32 MiB to 128 MiB. A fast network needs the larger queue to stay busy
    /// while a lost packet is sent again.
    pub fn queue_byte_cap(&self) -> usize {
        if self.max_queue_bytes == 0 {
            return (usable_memory() / 64).clamp(32 * MIB, 128 * MIB);
        }
        self.max_queue_bytes.clamp(64 * 1024, 512 * MIB)
    }

    /// The most bytes that may be on their way to this destination while it answers slowly: what
    /// is set, or its part of 1/8 of the memory, up to 512 MiB.
    pub(crate) fn sent_byte_cap(&self, destinations: usize) -> usize {
        if self.max_queue_bytes > 0 {
            return self.queue_byte_cap();
        }
        (usable_memory() / 8 / destinations.max(1)).min(512 * MIB)
    }

    /// The most bytes of logs that this destination keeps in memory.
    pub(crate) fn most_bytes(&self, destinations: usize) -> usize {
        if self.max_queue_bytes > 0 {
            return self.queue_byte_cap();
        }
        self.queue_byte_cap() + self.sent_byte_cap(destinations)
    }

    /// What is wrong with `tcp_congestion`, if anything.
    pub(crate) fn check_tcp_congestion(&self) -> Result<(), String> {
        let name = self.tcp_congestion.as_bytes();
        let plain = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_';
        if (1..16).contains(&name.len()) && name.iter().all(plain) {
            return Ok(());
        }
        Err(format!(
            "destination '{}' has tcp_congestion '{}', which must be auto, system or the name of an algorithm like bbr",
            self.name, self.tcp_congestion
        ))
    }

    /// The name under which the other fields of a log are sent, or nothing when they are not.
    pub(crate) fn fields_name(&self) -> &str {
        match (&self.attributes_field, self.kind) {
            (Some(name), _) => name.trim(),
            (None, DestinationKind::DatadogLogs | DestinationKind::GcpLogging) => {
                shape::NEXT_TO_TEXT
            }
            (None, kind) if self.sends_json() && !kind.takes_messages() => shape::NEXT_TO_TEXT,
            (None, _) if self.sends_json() => "attributes",
            (
                None,
                DestinationKind::Webhook
                | DestinationKind::SumoLogic
                | DestinationKind::SplunkHec
                | DestinationKind::ElasticBulk
                | DestinationKind::Opensearch
                | DestinationKind::Logscale
                | DestinationKind::Postgres,
            ) => "attributes",
            _ => "",
        }
    }

    /// Whether each message, event or line is all of a log as JSON, and not only its text.
    pub(crate) fn sends_json(&self) -> bool {
        let is_usual = self.kind.takes_messages()
            && !matches!(self.kind, DestinationKind::Kafka | DestinationKind::Nats);
        self.kind.has_format()
            && match self.format.trim() {
                "" => is_usual,
                format => format.eq_ignore_ascii_case("json"),
            }
    }

    /// What is wrong with the settings that only stores and queues have, if anything.
    fn check_store(&self) -> Result<(), String> {
        let endpoint = self.endpoint.trim();
        let starts = |with: &[&str]| with.iter().any(|with| endpoint.starts_with(with));
        let format = self.format.trim().to_ascii_lowercase();
        let wrong = match self.kind {
            kind if kind.has_format() && !matches!(&*format, "" | "json" | "text") => {
                "has a format that is not json or text"
            }
            DestinationKind::ObjectStorage if !starts(&["s3://", "gs://", "az://", "file://"]) => {
                "needs an endpoint like s3://bucket/folder, gs://…, az://… or file://…"
            }
            DestinationKind::Postgres if !starts(&["postgres://", "postgresql://"]) => {
                "needs an endpoint like postgres://user@host:5432/database"
            }
            DestinationKind::Sqs if !starts(&["https://", "http://"]) => {
                "needs the URL of the queue as endpoint"
            }
            DestinationKind::Redis
                if !matches!(self.redis_type.trim(), "" | "list" | "channel" | "stream") =>
            {
                "has a redis_type that is not list, channel or stream"
            }
            _ => return Ok(()),
        };
        Err(format!("destination '{}' {wrong}", self.name.trim()))
    }

    /// Resolve effective per-destination batch limits, filling any `0` field from
    /// [`DestinationKind::default_batch_limits`]. `max_bytes` is at most half of
    /// `max_queue_bytes`: an open batch that keeps the whole queue leaves no room for the next
    /// one, and would only be sent when its time is over.
    pub fn effective_batch_limits(&self) -> BatchLimits {
        let defaults = self.kind.default_batch_limits();
        let queue_cap = self.queue_byte_cap();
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

    /// Whether batches that wait may go to the disk.
    pub fn keeps_on_disk(&self) -> bool {
        let mode = self.wal_mode.trim();
        !mode.is_empty() && !mode.eq_ignore_ascii_case("off")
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
        if self.endpoint.trim().is_empty()
            && self.brokers.is_empty()
            && !self.kind.has_default_endpoint()
        {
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
        self.check_store()?;
        self.check_shape()?;
        self.check_tcp_congestion()?;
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
        if self.kind == DestinationKind::Databricks {
            databricks::validate_config(self)?;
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
        self.kind.takes(signal) && (self.signals.is_empty() || self.asks_for(signal))
    }

    /// Whether `signals` has this one.
    fn asks_for(&self, signal: DestSignal) -> bool {
        let mut asked = self.signals.iter();
        asked.any(|s| s.eq_ignore_ascii_case(signal.as_str()) || s == "*")
    }

    /// What `signals` asks for, but this kind of destination cannot take.
    pub(crate) fn signals_in_vain(&self) -> Vec<&'static str> {
        let all = [DestSignal::Logs, DestSignal::Metrics, DestSignal::Traces];
        let in_vain = |signal: &DestSignal| {
            let name = signal.as_str();
            self.signals.iter().any(|s| s.eq_ignore_ascii_case(name)) && !self.kind.takes(*signal)
        };
        let in_vain = all.into_iter().filter(in_vain);
        in_vain.map(DestSignal::as_str).collect()
    }

    /// Those of its settings that change nothing, and why.
    pub(crate) fn settings_in_vain(&self) -> Vec<&'static str> {
        let tls = &self.tls;
        let is_bucket = self.kind == DestinationKind::ObjectStorage;
        let uses_role = match self.kind {
            DestinationKind::ObjectStorage => self.endpoint.trim().starts_with("s3://"),
            DestinationKind::Kafka => {
                let mechanism = crate::kafka_auth::SaslMechanism::parse(&self.sasl_mechanism);
                mechanism == Ok(crate::kafka_auth::SaslMechanism::AwsMskIam)
            }
            _ => http_sinks::signs_for_aws(self),
        };
        let is_udp = self.kind == DestinationKind::Syslog
            && self.syslog_protocol.trim().eq_ignore_ascii_case("udp");
        let proxy = tls.proxy_url.trim();
        let names_proxy = !proxy.is_empty() && !proxy.eq_ignore_ascii_case("none");
        let has_certificate = !tls.cert_path.trim().is_empty();
        let trusts_one = !tls.trusted_cert_sha256.trim().is_empty();
        let all = [
            (
                !self.aws_role_arn.trim().is_empty() && !uses_role,
                "aws_role_arn is only for requests that are signed with AWS keys",
            ),
            (names_proxy && is_udp, "tls.proxy_url is not for UDP"),
            (
                names_proxy && crate::tls::parse_proxy_url(proxy).is_none(),
                "tls.proxy_url is not the address of an HTTP proxy",
            ),
            (
                is_bucket && has_certificate,
                "tls.cert_path does not work with a bucket",
            ),
            (
                is_bucket && trusts_one,
                "tls.trusted_cert_sha256 does not work with a bucket, but tls.ca_path does",
            ),
        ];
        let in_vain = all.into_iter().filter(|(is_so, _)| *is_so);
        in_vain.map(|(_, why)| why).collect()
    }

    /// Whether this is an SQS queue that keeps the order of its messages.
    pub(crate) fn is_fifo_queue(&self) -> bool {
        self.kind == DestinationKind::Sqs && self.endpoint.trim().rsplit('.').next() == Some("fifo")
    }

    /// The `endpoint`, or the one of this AWS service in the `region`.
    pub(crate) fn aws_endpoint(&self, service: &str) -> String {
        let region = match self.region.trim() {
            "" => "us-east-1",
            region => region,
        };
        match self.endpoint.trim() {
            "" => format!("https://{service}.{region}.amazonaws.com/"),
            endpoint => endpoint.to_owned(),
        }
    }

    /// Safe non-secret connection metadata surfaced in the Control Plane UI.
    pub fn public_meta(&self) -> DestinationMeta {
        let endpoint = if !self.brokers.is_empty() {
            self.brokers.join(",")
        } else if self.endpoint.trim().is_empty() {
            match self.kind {
                DestinationKind::CloudwatchLogs => self.aws_endpoint("logs"),
                DestinationKind::Firehose => self.aws_endpoint("firehose"),
                DestinationKind::Kinesis => self.aws_endpoint("kinesis"),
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
            DestinationKind::Bigquery | DestinationKind::Postgres | DestinationKind::Databricks => {
                self.table.clone()
            }
            DestinationKind::Redis
            | DestinationKind::Firehose
            | DestinationKind::Kafka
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
            compression: self.effective_compression().to_owned(),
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
    /// Optional `service.name` match, with `*` for any text (`"pay*"`). Empty matches all services.
    pub match_service: String,
    /// Only logs that a rule sends to this `output` (of `[[pipelines.routes]]`), with `*` for any
    /// text. A log that several rules took counts for the output of each. Empty matches all, also
    /// logs that no rule took.
    pub match_output: String,
    /// Ordered list of named destinations.
    pub targets: Vec<String>,
    /// Dispatch mode: `"fanout"` (send to all), `"weighted"` (weighted round-robin), or `"failover"`.
    pub pool_mode: String,
    /// Send only logs that are new: the first of a pattern, the 10th, the 100th and so on, and all
    /// warnings and errors. The archive (`[cold_tap]`) gets every log. See `[logs]`.
    pub only_new: bool,
    /// Stop evaluating later routes when matched.
    pub final_route: bool,
    /// From this machine's own file, next to the routes of a leader. A final route only ends the
    /// list it is in.
    #[serde(skip)]
    pub own: bool,
}

impl Default for DestinationRouteConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            match_signal: String::new(),
            match_service: String::new(),
            match_output: String::new(),
            targets: Vec::new(),
            pool_mode: "fanout".to_owned(),
            only_new: false,
            final_route: false,
            own: false,
        }
    }
}

impl DestinationsConfig {
    /// Does a route take only the logs that a rule sends to some `output`?
    pub fn asks_for_outputs(&self) -> bool {
        self.enabled && self.asked_outputs().next().is_some()
    }

    /// The `match_output` of the routes that do not take all.
    pub(crate) fn asked_outputs(&self) -> impl Iterator<Item = &str> {
        let outputs = self.routes.iter().map(|r| r.match_output.trim());
        outputs.filter(|of| !takes_all(of))
    }

    /// The routes that send only new logs.
    fn routes_only_new(&self) -> impl Iterator<Item = &DestinationRouteConfig> {
        let is_for_logs = |signal: &str| {
            let signal = signal.trim();
            takes_all(signal) || signal.eq_ignore_ascii_case("logs")
        };
        let routes = self.routes.iter().filter(|_| self.enabled);
        routes.filter(move |r| r.only_new && is_for_logs(&r.match_signal))
    }

    /// Does a route send only new logs?
    pub fn sends_only_new(&self) -> bool {
        self.routes_only_new().next().is_some()
    }

    /// Where logs go with these settings.
    pub(crate) fn log_arrivals(&self) -> Arrived {
        let to = self.destinations.iter().filter(|d| {
            let is_on = self.enabled && d.enabled;
            is_on && d.accepts_signal(DestSignal::Logs)
        });
        let only_new = self.routes_only_new().flat_map(|r| &r.targets);
        Arrived {
            to: to.map(|d| d.name.trim().to_owned()).collect(),
            only_new: only_new.map(|name| name.trim().to_owned()).collect(),
        }
    }

    /// What gets no logs with these settings, in sentences.
    pub fn left_out(&self, pipelines: &PipelinesConfig) -> Vec<String> {
        if !self.enabled || self.routes.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::new();
        let is_target = |name: &str| {
            let mut targets = self.routes.iter().flat_map(|r| &r.targets);
            targets.any(|target| target.trim() == name.trim())
        };
        for d in self.destinations.iter().filter(|d| d.enabled) {
            if !is_target(&d.name) {
                out.push(format!(
                    "Nothing is sent to {}, because no route in [[destinations.routes]] leads there.",
                    d.name
                ));
            }
        }
        let is_output = |wanted: &str| {
            let mut rules = pipelines.routes.iter();
            pipelines.enabled && rules.any(|rule| name_matches(wanted, rule.output.trim()))
        };
        for route in &self.routes {
            if !takes_all(&route.match_output) && !is_output(route.match_output.trim()) {
                out.push(format!(
                    "No rule has the output \"{}\", so its logs for {} never come.",
                    route.match_output,
                    route.targets.join(", ")
                ));
            }
        }
        out
    }

    /// Can there be logs that no route takes to a destination?
    pub fn leaves_logs_out(&self) -> bool {
        let is_on = |name: &String| {
            let mut all = self.destinations.iter();
            all.any(|d| d.enabled && d.name.trim() == name.trim())
        };
        self.enabled
            && !self.routes.is_empty()
            && !self.routes.iter().any(|r| {
                matches!(r.match_signal.trim(), "" | "*" | "logs")
                    && takes_all(&r.match_service)
                    && takes_all(&r.match_output)
                    && r.targets.iter().any(is_on)
            })
    }

    /// Keep the destinations and routes of `own` next to these. Where both have a destination, the
    /// one here counts. Each list still sends what it sent on its own.
    pub fn keep_next_to(&mut self, own: Self) {
        for d in &mut self.destinations {
            d.enabled &= self.enabled;
        }
        let ours = names(&self.destinations);
        let mut theirs = own.destinations;
        theirs.retain(|d| self.destinations.iter().all(|o| o.name != d.name));
        for d in &mut theirs {
            d.enabled &= own.enabled;
        }
        // The routes here decide for the destinations that they name.
        let mut routes = own.routes;
        for route in &mut routes {
            let named = |target: &String| self.routes.iter().any(|r| r.targets.contains(target));
            route.targets.retain(|target| !named(target));
        }

        // Without routes everything goes everywhere, which has to be said next to a list of routes.
        let (some, others) = (!self.routes.is_empty(), !routes.is_empty());
        let to_all = |targets| DestinationRouteConfig {
            targets,
            ..Default::default()
        };
        if some && !others {
            routes.push(to_all(names(&theirs)));
        } else if others && !some {
            self.routes.push(to_all(ours));
        }
        self.routes.extend(routes.into_iter().map(|mut route| {
            route.own = true;
            route
        }));
        self.enabled |= own.enabled && theirs.iter().any(|d| d.enabled);
        self.destinations.extend(theirs);
    }
}

/// List the destinations that are switched off, as `{"group":…,"name":…,"kind":…,"endpoint":…}`.
pub(crate) fn push_stopped(out: &mut String, group: &str, list: &[DestinationConfig]) {
    for d in list.iter().filter(|d| !d.enabled && !d.name.is_empty()) {
        if !out.ends_with('[') {
            out.push(',');
        }
        let endpoint = crate::tls::without_secrets(&d.endpoint);
        let fields = [
            ("{\"group\":", group),
            (",\"name\":", d.name.as_str()),
            (",\"kind\":", d.kind.as_str()),
            (",\"endpoint\":", endpoint.as_str()),
        ];
        for (key, value) in fields {
            out.push_str(key);
            push_json_str(out, value);
        }
        out.push('}');
    }
}

/// The output of logs that are like others before them. No rule can have an output with this name.
pub(crate) const REPEATS: &str = "\0repeats";

/// Does a route with this `match_service` or `match_output` take everything?
pub(crate) fn takes_all(pattern: &str) -> bool {
    matches!(pattern.trim(), "" | "*")
}

/// Does `name` fit the `match_service` or `match_output` of a route? A `*` is any text.
pub fn name_matches(pattern: &str, name: &str) -> bool {
    if takes_all(pattern) {
        return true;
    }
    let Some((start, rest)) = pattern.split_once('*') else {
        return pattern == name;
    };
    let Some(mut left) = name.strip_prefix(start) else {
        return false;
    };
    let mut parts = rest.split('*').peekable();
    while let Some(part) = parts.next() {
        if parts.peek().is_none() {
            return left.ends_with(part);
        }
        let Some(at) = left.find(part) else {
            return false;
        };
        left = &left[at + part.len()..];
    }
    true
}

/// Which routes count for a batch: in each of the two lists, those up to a final one that matches.
#[derive(Debug, Default)]
pub(crate) struct RouteLists {
    ended: [bool; 2],
}

impl RouteLists {
    #[inline]
    pub(crate) fn takes(&mut self, own: bool, matches: bool, last: bool) -> bool {
        let ended = &mut self.ended[usize::from(own)];
        let takes = matches && !*ended;
        *ended |= takes && last;
        takes
    }
}

fn names(list: &[DestinationConfig]) -> Vec<String> {
    list.iter().map(|d| d.name.clone()).collect()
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
    /// Logs that were not sent, because they are like others before them (`only_new`).
    pub held_back_events: AtomicU64,
    pub disk_buffer_bytes: AtomicU64,
    pub disk_buffer_spilled: AtomicU64,
    /// Places in the files of the disk buffer that could not be read.
    pub disk_buffer_damaged: AtomicU64,
    pub disk_buffer_replayed: AtomicU64,
    /// Number of oldest WAL segments evicted when `on_backpressure = "drop"` exceeds `wal_max_bytes`.
    pub wal_evicted_segments: AtomicU64,
    pub circuit_open: AtomicU64,
    /// How many requests may go out at a time now.
    pub requests_at_once: AtomicU64,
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
    /// Logs and spans that the destination refused for good, wherever they went then.
    pub refused_events: AtomicU64,
    /// Since when nothing gets through, in ms since 1970. `0` while it works.
    failing_since_ms: AtomicU64,
    /// What went wrong last.
    last_problem: std::sync::Mutex<String>,
}

/// The most bytes of an error message to keep.
const MAX_PROBLEM_BYTES: usize = 400;

impl SingleDestMetrics {
    /// A delivery that will be tried again.
    pub(crate) fn note_failure(&self, reason: &str) {
        let now = crate::sources::unix_now_ns() / 1_000_000;
        let _ =
            self.failing_since_ms
                .compare_exchange(0, now, Ordering::Relaxed, Ordering::Relaxed);
        self.note_refusal(reason);
    }

    /// The destination answers, and does not want this.
    pub(crate) fn note_refusal(&self, reason: &str) {
        self.failures.fetch_add(1, Ordering::Relaxed);
        self.note_problem(reason);
    }

    pub(crate) fn note_problem(&self, reason: &str) {
        if let Ok(mut last) = self.last_problem.lock() {
            last.clear();
            last.push_str(&reason[..reason.floor_char_boundary(MAX_PROBLEM_BYTES)]);
        }
    }

    pub(crate) fn note_requests(&self, at_once: usize) {
        let at_once = u64::try_from(at_once).unwrap_or(u64::MAX);
        self.requests_at_once.store(at_once, Ordering::Relaxed);
    }

    pub(crate) fn note_success(&self) {
        if self.failing_since_ms.load(Ordering::Relaxed) != 0 {
            self.failing_since_ms.store(0, Ordering::Relaxed);
        }
    }

    /// How long nothing has got through, in ms. `0` while it works.
    pub fn failing_ms(&self) -> u64 {
        match self.failing_since_ms.load(Ordering::Relaxed) {
            0 => 0,
            since => (crate::sources::unix_now_ns() / 1_000_000)
                .saturating_sub(since)
                .max(1),
        }
    }

    /// What went wrong last, or nothing.
    pub fn last_problem(&self) -> String {
        self.last_problem
            .lock()
            .map(|last| last.clone())
            .unwrap_or_default()
    }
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
    /// The counters of a destination.
    pub(crate) fn of(
        &self,
        name: &str,
        kind: DestinationKind,
    ) -> Option<std::sync::Arc<SingleDestMetrics>> {
        let mut all = self.per_dest.iter();
        let (_, _, metrics) = all.find(|(n, k, _)| n == name && *k == kind)?;
        Some(std::sync::Arc::clone(metrics))
    }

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
    let counters: [(&str, &AtomicU64); 28] = [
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
        ("hallow_dest_held_back_events_total", &m.held_back_events),
        ("hallow_dest_refused_events_total", &m.refused_events),
        ("hallow_dest_disk_buffer_bytes", &m.disk_buffer_bytes),
        (
            "hallow_dest_disk_buffer_spilled_total",
            &m.disk_buffer_spilled,
        ),
        (
            "hallow_dest_disk_buffer_damaged_total",
            &m.disk_buffer_damaged,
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
        ("hallow_dest_requests_at_once", &m.requests_at_once),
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
    /// All of the log as a JSON object, if the destination wants it with names of its own.
    pub document: String,
    /// The fields that `${…}` in the settings of the destination names.
    pub named: Vec<(String, String)>,
}

impl ExtractedLog {
    /// All of the log as a JSON object.
    fn to_json(&self) -> String {
        let mut out = String::with_capacity(self.body.len() + self.fields.len() + 160);
        let _ = write!(
            out,
            "{{\"timestamp\":\"{}\",\"timestamp_ns\":{},\"service\":",
            http_sinks::format_iso8601_utc_ms(self.timestamp_ns),
            self.timestamp_ns
        );
        push_json_str(&mut out, &self.service_name);
        out.push_str(",\"severity\":");
        push_json_str(&mut out, &self.severity_text);
        let _ = write!(
            out,
            ",\"severity_number\":{},\"body\":",
            self.severity_number
        );
        push_json_str(&mut out, &self.body);
        out.push_str(&utf8_lossy(&self.fields));
        out.push('}');
        out
    }
}

/// The logs of a batch, with what `cfg` wants of each in `body`: the text, or all of it as JSON.
pub(crate) fn extract_messages(cfg: &DestinationConfig, otlp_wire: &[u8]) -> Vec<ExtractedLog> {
    let mut logs = shape::logs_for(cfg, otlp_wire);
    if cfg.sends_json() || cfg.kind == DestinationKind::Postgres {
        for log in &mut logs {
            log.body = match std::mem::take(&mut log.document) {
                text if text.is_empty() => log.to_json(),
                document => document,
            };
        }
    }
    logs
}

/// Extract all log records from an OTLP `ExportLogsServiceRequest` wire batch cleanly.
pub fn extract_otlp_logs(otlp_wire: &[u8]) -> Vec<ExtractedLog> {
    shape::Wanted::text_only().logs(otlp_wire)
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
    /// A counter with all it has counted since its start, and not only what changed.
    pub is_total: bool,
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

#[derive(Clone, Copy)]
enum ProtoValue<'a> {
    Number(u64),
    Bytes(&'a [u8]),
}

impl<'a> ProtoValue<'a> {
    const fn number(self) -> u64 {
        match self {
            Self::Number(number) => number,
            Self::Bytes(_) => 0,
        }
    }

    const fn float(self) -> f64 {
        f64::from_bits(self.number())
    }

    const fn bytes(self) -> &'a [u8] {
        match self {
            Self::Number(_) => &[],
            Self::Bytes(bytes) => bytes,
        }
    }

    /// Numbers of 8 bytes one after the other, or the one number of a field that is repeated.
    fn numbers(self) -> impl Iterator<Item = u64> + 'a {
        let one = match self {
            ProtoValue::Number(number) => Some(number),
            ProtoValue::Bytes(_) => None,
        };
        let parts = self.bytes().as_chunks::<8>().0.iter();
        one.into_iter()
            .chain(parts.map(|part| u64::from_le_bytes(*part)))
    }
}

/// The fields of a message, up to the first that is broken.
fn proto_fields(message: &[u8]) -> impl Iterator<Item = (u64, ProtoValue<'_>)> {
    let mut pos = 0usize;
    std::iter::from_fn(move || {
        let (tag, n) = read_proto_varint(message.get(pos..)?)?;
        let start = pos + n;
        let wire_type = (tag & 0x07) as u8;
        pos = skip_proto(message, start, wire_type).filter(|end| *end <= message.len())?;
        let raw = message.get(start..pos)?;
        let value = match wire_type {
            0 => ProtoValue::Number(read_proto_varint(raw)?.0),
            1 => ProtoValue::Number(u64::from_le_bytes(raw.try_into().ok()?)),
            2 => ProtoValue::Bytes(&raw[read_proto_varint(raw)?.1..]),
            _ => ProtoValue::Number(0),
        };
        Some((tag >> 3, value))
    })
}

fn parse_metric_msg(metric: &[u8], svc: &str, out: &mut Vec<ExtractedMetric>) {
    let field = |wanted: u64| proto_fields(metric).filter(move |(field, _)| *field == wanted);
    let name = field(1).map(|(_, name)| utf8_lossy(name.bytes()).into_owned());
    let name = name.last().unwrap_or_default();
    if name.is_empty() {
        return;
    }
    for (kind, container) in proto_fields(metric).filter(|(field, _)| matches!(field, 5..=11)) {
        let container = container.bytes();
        let temporality = proto_fields(container).filter(|(field, _)| *field == 2);
        // (a summary has always counted since its start)
        let is_total = kind == 11 || temporality.last().is_some_and(|(_, t)| t.number() == 2);
        for (_, point) in proto_fields(container).filter(|(field, _)| *field == 1) {
            let of = MetricPoint {
                name: &name,
                svc,
                is_total,
                point: point.bytes(),
            };
            match kind {
                5 | 7 => out.extend(of.number(kind == 7)),
                9..=11 => of.distribution(kind, out),
                _ => {}
            }
        }
    }
}

/// One point of a metric.
struct MetricPoint<'a> {
    name: &'a str,
    svc: &'a str,
    is_total: bool,
    point: &'a [u8],
}

impl MetricPoint<'_> {
    /// The metric with its time and its labels, which are in the field `attributes`.
    fn start(&self, attributes: u64) -> ExtractedMetric {
        let mut metric = ExtractedMetric {
            name: self.name.to_owned(),
            service_name: self.svc.to_owned(),
            timestamp_ns: 0,
            value: 0.0,
            is_sum: false,
            is_total: false,
            labels: Vec::new(),
        };
        for (field, value) in proto_fields(self.point) {
            if field == attributes {
                metric.labels.extend(parse_single_kv(value.bytes()));
            } else if field == 3 {
                metric.timestamp_ns = value.number();
            }
        }
        metric
    }

    /// Nothing if the point has no number, which means that there was none to measure.
    fn number(&self, is_sum: bool) -> Option<ExtractedMetric> {
        #[allow(clippy::cast_precision_loss)]
        let value = proto_fields(self.point).filter_map(|(field, value)| match field {
            4 => Some(value.float()),
            6 => Some(value.number().cast_signed() as f64),
            _ => None,
        });
        Some(ExtractedMetric {
            value: value.last()?,
            is_sum,
            is_total: is_sum && self.is_total,
            ..self.start(7)
        })
    }

    /// A histogram (9), one with exponential buckets (10) or a summary (11), as Prometheus writes them:
    /// `name_count`, `name_sum`, and `name_bucket` with `le` or `name` with `quantile`.
    #[allow(clippy::cast_precision_loss)]
    fn distribution(&self, kind: u64, out: &mut Vec<ExtractedMetric>) {
        let start = self.start(match kind {
            9 => 9,
            10 => 1,
            _ => 7,
        });
        let mut add = |end: &str, label: Option<(&str, String)>, value: f64| {
            let is_sum = kind != 11 || label.is_none();
            let mut metric = ExtractedMetric {
                name: format!("{}{end}", self.name),
                value,
                is_sum,
                is_total: is_sum && self.is_total,
                ..start.clone()
            };
            let label = label.map(|(name, value)| (name.to_owned(), value));
            metric.labels.extend(label);
            out.push(metric);
        };
        let (mut counts, mut bounds) = (Vec::new(), Vec::new());
        for (field, value) in proto_fields(self.point) {
            match (field, kind) {
                (4, _) => add("_count", None, value.number() as f64),
                (5, _) => add("_sum", None, value.float()),
                (6, 9) => counts.extend(value.numbers()),
                (7, 9) => bounds.extend(value.numbers().map(f64::from_bits)),
                (6, 11) => {
                    let part = |wanted: u64| {
                        let found = proto_fields(value.bytes()).find(|(field, _)| *field == wanted);
                        found.map_or(0.0, |(_, value)| value.float())
                    };
                    add("", Some(("quantile", part(1).to_string())), part(2));
                }
                _ => {}
            }
        }
        // (each bucket has all below it too, and the last one everything)
        let bounds = bounds.iter().map(ToString::to_string);
        let mut below = 0u64;
        for (count, le) in counts.into_iter().zip(bounds.chain(["+Inf".to_owned()])) {
            below = below.saturating_add(count);
            add("_bucket", Some(("le", le)), below as f64);
        }
    }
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
            encode_varint(1 + u64::from(m.is_total), &mut data_body);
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
#[cfg(test)]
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
        5..=8 => "DEBUG",
        1..=4 => "TRACE",
        // (or nobody said)
        _ => "INFO",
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
    #[cfg(not(all(feature = "fast-gzip", target_os = "linux", target_arch = "x86_64")))]
    gzip: Option<flate2::Compress>,
    #[cfg(all(feature = "fast-gzip", target_os = "linux", target_arch = "x86_64"))]
    gzip: Option<hgzip::Gzip>,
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
    #[cfg(all(feature = "fast-gzip", target_os = "linux", target_arch = "x86_64"))]
    fn gzip(&mut self, raw: &[u8]) -> bool {
        self.gzip.get_or_insert_default().append(raw, &mut self.out)
    }

    /// Same as [`Self::zstd`] for gzip.
    #[cfg(not(all(feature = "fast-gzip", target_os = "linux", target_arch = "x86_64")))]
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

/// Settings of a leader next to a machine's own, with what logs of `payments` and of `web` go to.
#[cfg(test)]
pub(crate) fn next_to_each_other() -> Vec<(DestinationsConfig, [&'static [&'static str]; 2])> {
    fn list(names: &[&str], routes: &[(&str, &str)]) -> String {
        use std::fmt::Write as _;
        let mut out = String::from("enabled = true\n");
        for name in names {
            let _ = write!(
                out,
                "[[destinations]]\nname = \"{name}\"\nkind = \"webhook\"\n\
                 endpoint = \"http://127.0.0.1:9/{name}\"\n"
            );
        }
        for (service, target) in routes {
            let _ = write!(
                out,
                "[[routes]]\nname = \"{target} {service}\"\nmatch_service = \"{service}\"\n\
                 targets = [\"{target}\"]\nfinal_route = true\n"
            );
        }
        out
    }
    let own = list(&["splunk", "lake"], &[("pay*", "splunk"), ("*", "lake")]);
    let plain = list(&["splunk"], &[]);
    let one = list(&["central"], &[]);
    let two = list(&["central", "audit"], &[("pay*", "audit")]);
    let takes = list(&["splunk"], &[("web", "splunk")]);
    let stops = format!("{one}[[destinations]]\nname = \"splunk\"\nenabled = false\n");
    let off = one.replacen("true", "false", 1);
    let both = |leader: &str, own: &str, expected: [&'static [&'static str]; 2]| {
        let mut all: DestinationsConfig = toml::from_str(leader).unwrap();
        all.keep_next_to(toml::from_str(own).unwrap());
        (all, expected)
    };
    vec![
        both(
            &one,
            &plain,
            [&["central", "splunk"], &["central", "splunk"]],
        ),
        both(&one, &own, [&["central", "splunk"], &["central", "lake"]]),
        both(&two, &plain, [&["audit", "splunk"], &["splunk"]]),
        both(&two, &own, [&["audit", "splunk"], &["lake"]]),
        both(&takes, &own, [&[], &["lake", "splunk"]]),
        both(&stops, &own, [&["central"], &["central", "lake"]]),
        both(&off, &own, [&["splunk"], &["lake"]]),
        both(&off, &one, [&[], &[]]),
    ]
}

/// Text that still takes `bytes` bytes when it is compressed.
#[cfg(test)]
pub(crate) fn noise(seed: usize, bytes: usize) -> String {
    let symbols = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-_";
    let mut state = seed as u64;
    let next = |_| {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        char::from(symbols[(state >> 58) as usize])
    };
    (0..bytes * 4 / 3).map(next).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sources::{OtlpLogBatchEncoder, OtlpMetricBatchEncoder};
    use crate::wire::scan_export_logs_request;

    #[test]
    fn settings_of_stores_and_queues_are_checked() {
        let of = |settings: &str| -> Result<(), String> {
            let cfg = toml::from_str::<DestinationConfig>(&format!("name = \"d\"\n{settings}"));
            cfg.map_err(|e| e.to_string())?.validate()
        };
        for good in [
            "kind = \"s3\"\nendpoint = \"s3://bucket/logs/${service}\"",
            "kind = \"object_storage\"\nendpoint = \"file:///var/log/out\"\nformat = \"text\"",
            "kind = \"postgresql\"\nendpoint = \"postgres://h/db\"\nattributes_field = \"attributes\"",
            "kind = \"valkey\"\nendpoint = \"redis://h\"\nredis_type = \"stream\"",
            "kind = \"sqs\"\nendpoint = \"https://sqs.us-east-1.amazonaws.com/1/q\"",
            "kind = \"firehose\"\ntopic = \"s\"\nattributes_field = \"fields\"",
            "kind = \"kafka\"\nendpoint = \"h:9092\"\nformat = \"json\"\nattributes_field = \"f\"",
            "kind = \"kinesis\"\nendpoint = \"https://k\"\nattributes_field = \"f\"",
        ] {
            assert_eq!(of(good), Ok(()), "{good}");
        }
        for (wrong, why) in [
            (
                "kind = \"s3\"\nendpoint = \"https://bucket\"",
                "s3://bucket/folder",
            ),
            (
                "kind = \"s3\"\nendpoint = \"s3://b\"\nformat = \"csv\"",
                "not json or text",
            ),
            ("kind = \"postgres\"\nendpoint = \"h:5432\"", "postgres://"),
            (
                "kind = \"postgres\"\nendpoint = \"postgres://h\"\nattributes_field = \"x\"",
                "does not take",
            ),
            (
                "kind = \"redis\"\nendpoint = \"h\"\nredis_type = \"set\"",
                "redis_type",
            ),
            (
                "kind = \"sqs\"\nendpoint = \"my-queue\"",
                "URL of the queue",
            ),
            (
                "kind = \"kafka\"\nendpoint = \"h:9092\"\nattributes_field = \"f\"",
                "without format",
            ),
            (
                "kind = \"loki\"\nendpoint = \"http://h\"\nattributes_field = \"f\"",
                "loki does not take",
            ),
        ] {
            let error = of(wrong).unwrap_err();
            assert!(error.contains(why), "{wrong}: {error}");
        }
    }

    #[test]
    fn a_message_is_the_text_or_all_of_a_log() {
        let mut enc = OtlpLogBatchEncoder::new("t");
        enc.push_record(
            b"shop",
            1_798_520_400_123_000_000,
            17,
            b"ERROR",
            b"a \"b\"",
            &[(b"user", b"x")],
        );
        let wire = enc.finish().unwrap().0;
        let body = |kind, format: &str| {
            let cfg = DestinationConfig {
                kind,
                format: format.to_owned(),
                ..Default::default()
            };
            extract_messages(&cfg, &wire).remove(0).body
        };
        let json = concat!(
            r#"{"timestamp":"2026-12-29T05:00:00.123Z","timestamp_ns":1798520400123000000,"#,
            r#""service":"shop","severity":"ERROR","severity_number":17,"body":"a \"b\"","#,
            r#""attributes":{"user":"x"}}"#
        );
        for kind in [DestinationKind::Kafka, DestinationKind::Nats] {
            assert_eq!(body(kind, ""), "a \"b\"");
            assert_eq!(body(kind, "json"), json);
        }
        for kind in [
            DestinationKind::Redis,
            DestinationKind::Sqs,
            DestinationKind::ObjectStorage,
        ] {
            assert_eq!(body(kind, ""), json);
            assert_eq!(body(kind, "Text"), "a \"b\"");
        }
        assert_eq!(body(DestinationKind::Postgres, "RowBinary"), json);
        assert_eq!(body(DestinationKind::Webhook, "json"), "a \"b\"");
    }

    #[test]
    fn what_gets_no_logs_is_named() {
        let pipelines = toml::from_str(
            "enabled = true\n[[routes]]\nname = \"bad\"\npipeline = \"p\"\noutput = \"errors\"\n",
        )
        .unwrap();
        let left_out = |routes: &str| {
            let mut cfg: DestinationsConfig = toml::from_str(routes).unwrap();
            cfg.enabled = true;
            for name in ["splunk", "lake"] {
                cfg.destinations.push(DestinationConfig {
                    name: name.to_owned(),
                    ..Default::default()
                });
            }
            cfg.left_out(&pipelines)
        };
        assert_eq!(left_out(""), [""; 0]);
        let errors = "[[routes]]\nmatch_output = \"err*\"\ntargets = [\"splunk\"]\n";
        let all = "[[routes]]\ntargets = [\"lake\"]\n";
        assert_eq!(left_out(&format!("{errors}{all}")), [""; 0]);
        assert_eq!(
            left_out(errors),
            ["Nothing is sent to lake, because no route in [[destinations.routes]] leads there."]
        );
        let typo = errors.replace("err*", "eror");
        assert_eq!(
            left_out(&format!("{typo}{all}")),
            ["No rule has the output \"eror\", so its logs for splunk never come."]
        );
    }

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
            DestinationKind::SumoLogic,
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
        assert_eq!(severity_num_to_text(0), "INFO");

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

    #[test]
    fn queue_cap_follows_memory_unless_it_is_set() {
        let mib = 1024 * 1024;
        let auto = DestinationConfig::default().queue_byte_cap();
        assert!((32 * mib..=128 * mib).contains(&auto), "{auto}");
        let set = |max_queue_bytes| DestinationConfig {
            max_queue_bytes,
            ..DestinationConfig::default()
        };
        assert_eq!(set(1).queue_byte_cap(), 64 * 1024);
        assert_eq!(set(48 * mib).queue_byte_cap(), 48 * mib);
        assert_eq!(set(4096 * mib).queue_byte_cap(), 512 * mib);
    }

    #[test]
    fn tcp_congestion_takes_names_only() {
        let check = |name: &str| {
            let cfg = DestinationConfig {
                tcp_congestion: name.to_owned(),
                ..DestinationConfig::default()
            };
            cfg.check_tcp_congestion()
        };
        for good in ["auto", "system", "bbr", "cubic", "dctcp_2"] {
            assert_eq!(check(good), Ok(()));
        }
        for bad in ["", "BBR", "bbr;", "a_name_that_is_too_long"] {
            assert!(check(bad).unwrap_err().contains("tcp_congestion"), "{bad}");
        }
    }

    #[test]
    fn sumo_logic_kind_defaults_signals_and_secret_hiding() {
        let ep = "https://collectors.us2.sumologic.com/receiver/v1/http/ZaVnC4_secret_code";
        let raw = format!("name = \"sumo\"\nkind = \"sumo_logic\"\nendpoint = \"{ep}\"\n");
        let cfg: DestinationConfig = toml::from_str(&raw).unwrap();
        assert_eq!(cfg.kind, DestinationKind::SumoLogic);
        assert_eq!(cfg.kind.as_str(), "sumo_logic");
        assert_eq!(cfg.validate(), Ok(()));
        assert_eq!(cfg.effective_compression(), "gzip");
        assert_eq!(cfg.fields_name(), "attributes");
        assert!(cfg.accepts_signal(DestSignal::Logs));
        assert!(!cfg.accepts_signal(DestSignal::Metrics));
        assert!(!cfg.accepts_signal(DestSignal::Traces));

        let alias_raw = format!(
            "name = \"sumo2\"\nkind = \"sumologic\"\nendpoint = \"{ep}\"\n\
             compression = \"none\"\nsignals = [\"*\"]\n"
        );
        let alias: DestinationConfig = toml::from_str(&alias_raw).unwrap();
        assert_eq!(alias.kind, DestinationKind::SumoLogic);
        assert_eq!(alias.effective_compression(), "none");
        assert!(alias.accepts_signal(DestSignal::Logs));
        assert!(!alias.accepts_signal(DestSignal::Metrics));
        assert!(!alias.accepts_signal(DestSignal::Traces));

        let cap = DestinationKind::SumoLogic.vendor_payload_cap().unwrap();
        assert_eq!(cap.max_uncompressed_bytes, 1_000_000);
        assert_eq!(cap.max_wire_bytes, 1_000_000);

        let meta = cfg.public_meta();
        assert_eq!(meta.compression, "gzip");
        assert_eq!(
            meta.endpoint,
            "https://collectors.us2.sumologic.com/receiver/v1/http/***"
        );
        assert!(!meta.endpoint.contains("ZaVnC4_secret_code"));

        let mut stopped_cfg = cfg;
        stopped_cfg.enabled = false;
        let mut stopped = String::from("[");
        push_stopped(&mut stopped, "prod", &[stopped_cfg]);
        assert!(stopped.contains("/receiver/v1/http/***"));
        assert!(!stopped.contains("ZaVnC4_secret_code"));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn validation_meta_routing_and_otlp_metric_split_roundtrip() {
        // Default batch limits for object storage, Firehose, SQS, SIEM, OTLP, and NATS.
        let obj_lim = DestinationKind::ObjectStorage.default_batch_limits();
        assert_eq!(obj_lim.max_rows, 100_000);
        assert_eq!(obj_lim.max_bytes, 16 * 1024 * 1024);
        assert_eq!(obj_lim.max_wait_ms, 10_000);
        assert_eq!(
            DestinationKind::Firehose.default_batch_limits().max_rows,
            500
        );
        assert_eq!(DestinationKind::Sqs.default_batch_limits().max_rows, 80);
        assert_eq!(
            DestinationKind::Logscale.default_batch_limits().max_bytes,
            3 * 1024 * 1024
        );
        assert_eq!(
            DestinationKind::OtlpHttp.default_batch_limits().max_bytes,
            2 * 1024 * 1024
        );

        // Clear validation errors for Splunk HEC ack/channel and Kafka OAUTHBEARER / MSK IAM.
        let invalid_cases = [
            (
                "splunk_hec_channel",
                DestinationConfig {
                    name: "sp".to_owned(),
                    kind: DestinationKind::SplunkHec,
                    endpoint: "https://splunk.example.com".to_owned(),
                    splunk_hec_channel: "bad channel".to_owned(),
                    ..Default::default()
                },
            ),
            (
                "splunk_hec_ack_timeout_ms",
                DestinationConfig {
                    name: "sp".to_owned(),
                    kind: DestinationKind::SplunkHec,
                    endpoint: "https://splunk.example.com".to_owned(),
                    splunk_hec_ack_timeout_ms: 10,
                    ..Default::default()
                },
            ),
            (
                "splunk_hec_ack_poll_interval_ms",
                DestinationConfig {
                    name: "sp".to_owned(),
                    kind: DestinationKind::SplunkHec,
                    endpoint: "https://splunk.example.com".to_owned(),
                    splunk_hec_ack_poll_interval_ms: 5,
                    ..Default::default()
                },
            ),
            (
                "oauth_client_id",
                DestinationConfig {
                    name: "kf".to_owned(),
                    kind: DestinationKind::Kafka,
                    brokers: vec!["b:9092".to_owned()],
                    sasl_mechanism: "OAUTHBEARER".to_owned(),
                    oauth_token_url: "https://idp.example.com/token".to_owned(),
                    ..Default::default()
                },
            ),
            (
                "aws_role_arn",
                DestinationConfig {
                    name: "msk".to_owned(),
                    kind: DestinationKind::Kafka,
                    brokers: vec!["b:9098".to_owned()],
                    sasl_mechanism: "AWS_MSK_IAM".to_owned(),
                    aws_role_arn: "arn:aws:iam::123:role/bad role".to_owned(),
                    ..Default::default()
                },
            ),
        ];
        for (expected, cfg) in &invalid_cases {
            let err = cfg.validate().unwrap_err();
            assert!(
                err.contains(expected),
                "expected '{expected}' in validation error: {err}"
            );
        }

        // Default AWS endpoints in public_meta for Firehose and Kinesis.
        let fh_cfg = DestinationConfig {
            kind: DestinationKind::Firehose,
            region: "eu-west-1".to_owned(),
            topic: "delivery-stream".to_owned(),
            ..Default::default()
        };
        assert_eq!(
            fh_cfg.public_meta().endpoint,
            "https://firehose.eu-west-1.amazonaws.com/"
        );
        assert_eq!(fh_cfg.public_meta().resource, "delivery-stream");
        let kin_cfg = DestinationConfig {
            kind: DestinationKind::Kinesis,
            region: "ap-south-1".to_owned(),
            topic: "log-stream".to_owned(),
            ..Default::default()
        };
        assert_eq!(
            kin_cfg.public_meta().endpoint,
            "https://kinesis.ap-south-1.amazonaws.com/"
        );
        assert_eq!(kin_cfg.public_meta().resource, "log-stream");

        // Multi-wildcard route matching and independent leader/local final-route tracking.
        assert!(name_matches("pay*api*v1", "pay-core-api-v1"));
        assert!(!name_matches("pay*api*v1", "pay-core-v1"));
        assert!(!name_matches("pay*api*v1", "auth-api-v1"));
        let mut lists = RouteLists::default();
        assert!(lists.takes(false, true, false));
        assert!(lists.takes(false, true, true));
        assert!(!lists.takes(false, true, false));
        assert!(lists.takes(true, true, false));
        assert!(lists.takes(true, true, true));
        assert!(!lists.takes(true, true, false));

        // Combine, split, re-encode, and extract OTLP metrics (gauge + sum with labels).
        let input_metrics = [
            ExtractedMetric {
                name: "http.latency".to_owned(),
                service_name: "checkout".to_owned(),
                timestamp_ns: 1_700_000_000_000_000_000,
                value: 12.5,
                is_sum: false,
                is_total: false,
                labels: vec![("env".to_owned(), "prod".to_owned())],
            },
            ExtractedMetric {
                name: "http.requests".to_owned(),
                service_name: "billing".to_owned(),
                timestamp_ns: 1_700_000_001_000_000_000,
                value: 42.0,
                is_sum: true,
                is_total: false,
                labels: vec![
                    ("method".to_owned(), "POST".to_owned()),
                    ("code".to_owned(), "201".to_owned()),
                ],
            },
        ];
        let gauge_wire = encode_extracted_metrics_otlp(&input_metrics[..1]);
        let sum_wire = encode_extracted_metrics_otlp(&input_metrics[1..]);

        assert!(combine_otlp_items(&[]).is_empty());
        assert_eq!(combine_otlp_items(&[(1, gauge_wire.clone())]), gauge_wire);
        let combined = combine_otlp_items(&[(1, gauge_wire.clone()), (1, sum_wire.clone())]);

        let roundtrip = extract_otlp_metrics(&combined);
        assert_eq!(roundtrip.len(), 2);
        assert_eq!(roundtrip[0].name, "http.latency");
        assert_eq!(roundtrip[0].service_name, "checkout");
        assert!(!roundtrip[0].is_sum);
        assert!((roundtrip[0].value - 12.5).abs() < f64::EPSILON);
        assert_eq!(roundtrip[0].labels, input_metrics[0].labels);
        assert_eq!(roundtrip[1].name, "http.requests");
        assert_eq!(roundtrip[1].service_name, "billing");
        assert!(roundtrip[1].is_sum);
        assert!((roundtrip[1].value - 42.0).abs() < f64::EPSILON);
        assert_eq!(roundtrip[1].labels, input_metrics[1].labels);

        assert!(split_repeated_proto_field_in_half(&gauge_wire, 1).is_none());
        let (left, right) = split_repeated_proto_field_in_half(&combined, 1).unwrap();
        assert_eq!(extract_otlp_metrics(&left)[0].name, "http.latency");
        assert_eq!(extract_otlp_metrics(&right)[0].name, "http.requests");

        // Unknown top-level field skipped during split; truncated wire returns None.
        let mut with_extra = Vec::new();
        encode_varint(99u64 << 3, &mut with_extra);
        encode_varint(1, &mut with_extra);
        with_extra.extend_from_slice(&combined);
        let (first_half, second_half) = split_repeated_proto_field_in_half(&with_extra, 1).unwrap();
        assert_eq!(extract_otlp_metrics(&first_half)[0].name, "http.latency");
        assert_eq!(extract_otlp_metrics(&second_half)[0].name, "http.requests");
        assert!(split_repeated_proto_field_in_half(&combined[..combined.len() - 1], 1).is_none());

        // Malformed / truncated OTLP metric wire payloads are ignored safely without dropping valid parts.
        let unnamed_metric = {
            let mut dp = Vec::new();
            encode_varint((4u64 << 3) | 1, &mut dp);
            dp.extend_from_slice(&1.0f64.to_le_bytes());
            let mut g = Vec::new();
            append_len_field(1, &dp, &mut g);
            let mut m = Vec::new();
            append_len_field(5, &g, &mut m);
            let mut scope_msg = Vec::new();
            append_len_field(2, &m, &mut scope_msg);
            let mut res_msg = Vec::new();
            append_len_field(2, &scope_msg, &mut res_msg);
            let mut req = Vec::new();
            append_len_field(1, &res_msg, &mut req);
            req
        };
        assert!(extract_otlp_metrics(&unnamed_metric).is_empty());

        // Truncated sub-messages at every nesting depth and truncated AnyValue fields.
        for bad in [
            &[0x0a, 0x02, 0x0a, 0x7f][..], // truncated Resource inside ResourceMetrics
            &[0x0a, 0x04, 0x12, 0x02, 0x12, 0x7f], // truncated Metric inside ScopeMetrics
            &[0x0a, 0x06, 0x12, 0x04, 0x12, 0x02, 0x2a, 0x7f], // truncated Gauge inside Metric
            &[0x0a, 0x02, 0x08, 0x80],     // truncated unknown varint in ResourceMetrics
            &[0x0a, 0x04, 0x12, 0x02, 0x08, 0x80], // truncated unknown varint in ScopeMetrics
            &[0x0a, 0x06, 0x12, 0x04, 0x12, 0x02, 0x08, 0x80], // truncated unknown varint in Metric
        ] {
            assert!(extract_otlp_metrics(bad).is_empty(), "{bad:x?}");
        }
        // KeyValue with unknown field and truncated AnyValue variants.
        let mut kv_unknown = Vec::new();
        encode_varint(9u64 << 3, &mut kv_unknown);
        encode_varint(1, &mut kv_unknown);
        append_len_field(1, b"k", &mut kv_unknown);
        append_len_field(2, &[0x0a, 0x7f], &mut kv_unknown); // truncated string_value
        assert_eq!(
            parse_single_kv(&kv_unknown),
            Some(("k".to_owned(), String::new()))
        );
        assert_eq!(parse_single_kv(&[0x12, 0x02, 0x0a, 0x00]), None); // empty key
        assert_eq!(parse_any_value_str(&[2 << 3, 0x80]), ""); // truncated bool varint
        assert_eq!(parse_any_value_str(&[3 << 3, 0x80]), ""); // truncated int varint
        assert_eq!(parse_any_value_str(&[(4 << 3) | 1, 0, 1, 2]), ""); // truncated double
        assert_eq!(parse_any_value_str(&[0x80]), ""); // truncated tag
    }

    /// Number, float or message fields of a message.
    fn message(fields: &[(u32, ProtoValue<'_>)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (field, value) in fields {
            match value {
                ProtoValue::Number(number) => {
                    encode_varint(u64::from((field << 3) | 1), &mut out);
                    out.extend_from_slice(&number.to_le_bytes());
                }
                ProtoValue::Bytes(bytes) => append_len_field(*field, bytes, &mut out),
            }
        }
        out
    }

    #[test]
    fn histograms_and_summaries_are_sent_as_their_series() {
        use ProtoValue::{Bytes, Number};
        let float = |value: f64| Number(value.to_bits());
        let any = message(&[(1, Bytes(b"eu"))]);
        let region = message(&[(1, Bytes(b"region")), (2, Bytes(&any))]);
        let counts = [3u64, 2, 1].map(u64::to_le_bytes).concat();
        let bounds = [0.5f64, 1.0].map(f64::to_le_bytes).concat();
        let point = message(&[
            (3, Number(7)),
            (4, Number(6)),
            (5, float(4.5)),
            (6, Bytes(&counts)),
            (7, Bytes(&bounds)),
            (9, Bytes(&region)),
        ]);
        let mut total = message(&[(1, Bytes(&point))]);
        total.extend([2 << 3, 2]);
        let took = message(&[(1, Bytes(b"took")), (9, Bytes(&total))]);

        let median = message(&[(1, float(0.5)), (2, float(0.2))]);
        let point = message(&[
            (3, Number(8)),
            (4, Number(9)),
            (5, float(1.5)),
            (6, Bytes(&median)),
            (7, Bytes(&region)),
        ]);
        let size = message(&[
            (1, Bytes(b"size")),
            (11, Bytes(&message(&[(1, Bytes(&point))]))),
        ]);
        let point = message(&[(1, Bytes(&region)), (4, Number(2)), (5, float(3.0))]);
        let wide = message(&[
            (1, Bytes(b"wide")),
            (10, Bytes(&message(&[(1, Bytes(&point))]))),
        ]);

        let scope = message(&[(2, Bytes(&took)), (2, Bytes(&size)), (2, Bytes(&wide))]);
        let batch = message(&[(1, Bytes(&message(&[(2, Bytes(&scope))])))]);
        let found = extract_otlp_metrics(&batch);
        let text = |metric: &ExtractedMetric| {
            let labels = metric
                .labels
                .iter()
                .map(|(name, value)| format!(" {name}={value}"));
            let kind = match (metric.is_sum, metric.is_total) {
                (true, true) => "total",
                (true, false) => "change",
                _ => "gauge",
            };
            let labels = labels.collect::<String>();
            format!("{}{labels} {} {kind}", metric.name, metric.value)
        };
        assert_eq!(
            found.iter().map(text).collect::<Vec<_>>(),
            [
                "took_count region=eu 6 total",
                "took_sum region=eu 4.5 total",
                "took_bucket region=eu le=0.5 3 total",
                "took_bucket region=eu le=1 5 total",
                "took_bucket region=eu le=+Inf 6 total",
                "size_count region=eu 9 total",
                "size_sum region=eu 1.5 total",
                "size region=eu quantile=0.5 0.2 gauge",
                "wide_count region=eu 2 change",
                "wide_sum region=eu 3 change",
            ]
        );
        assert_eq!(found[0].timestamp_ns, 7);
        assert_eq!(found[7].timestamp_ns, 8);

        // A batch that was too large is cut in two, and its counters stay what they are.
        let again = extract_otlp_metrics(&encode_extracted_metrics_otlp(&found));
        assert!(again.iter().map(text).eq(found.iter().map(text)));

        // Some programs send each of the numbers as a field of its own.
        let point = message(&[
            (4, Number(6)),
            (6, Number(3)),
            (6, Number(2)),
            (6, Number(1)),
            (7, float(0.5)),
            (7, float(1.0)),
        ]);
        let took = message(&[
            (1, Bytes(b"took")),
            (9, Bytes(&message(&[(1, Bytes(&point))]))),
        ]);
        let scope = message(&[(2, Bytes(&took))]);
        let batch = message(&[(1, Bytes(&message(&[(2, Bytes(&scope))])))]);
        let found = extract_otlp_metrics(&batch);
        let buckets = found.iter().filter(|m| m.name == "took_bucket");
        assert_eq!(
            buckets.map(|m| m.value).collect::<Vec<_>>(),
            [3.0, 5.0, 6.0]
        );
    }
}
