//! Sources that read from streams:
//!
//! 1. **Native Pure-Rust Kafka / Redpanda Consumer:** reads the partitions of its topics from their
//!    leaders, as a member of a consumer group ([`crate::kafka`]) + `RecordBatch v2` decoder
//!    supporting uncompressed, `gzip`, `snappy`, `lz4` and `zstd` record batches.
//! 2. **AWS S3 + SQS Puller:** Pure-Rust AWS `SigV4` (`ring` HMAC-SHA256) SQS `ReceiveMessage` /
//!    `DeleteMessage` + `object_store` (`s3://` or `file://`) fetch + bounded gzip decompression +
//!    native **`CloudTrail` JSON**, **VPC Flow Logs**, **ALB / `GuardDuty`**, and **NDJSON** decoders.

use crate::config::{ClientTlsConfig, LogLevel};
use crate::kafka::{self, Code, EARLIEST, Failure, LATEST, Link, Partition, Seat, Topic};
use crate::obslog::RateLimitedLog;
use crate::sources::{
    API_TIMEOUT, OtlpLogBatchEncoder, SourceMetrics, SourceSink, StreamStop, decompress_http_body,
    mini_json, resolve_secret, send_logs_blocking_until_shutdown, wire_protocols::lz4_decompress,
};
use crate::tls::read_body;
use bytes::Bytes;
use http::{Method, Request};
use http_body_util::Full;
use object_store::aws::AmazonS3Builder;
use object_store::local::LocalFileSystem;
use object_store::path::Path as ObjPath;
use object_store::{ObjectStore, ObjectStoreExt};
use ring::{digest, hmac};
use serde::Deserialize;
use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{Instant, MissedTickBehavior, timeout};

/// The most that one record batch may take without its compression.
const MAX_KAFKA_BATCH_BYTES: usize = 128 * 1024 * 1024;
const MAX_SQS_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const MAX_S3_OBJECT_BYTES: usize = 64 * 1024 * 1024;

// ============================================================================
// 1. Native Pure-Rust Kafka / Redpanda Consumer (Wire Protocol + RecordBatch v2)
// ============================================================================

/// Declarative `[sources.kafka]` configuration.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct KafkaSourceConfig {
    pub enabled: bool,
    /// Bootstrap broker `host:port` list (e.g. `["127.0.0.1:9092"]`).
    pub brokers: Vec<String>,
    /// Topics to consume.
    pub topics: Vec<String>,
    /// Optional consumer group ID for periodic `OffsetCommit`.
    pub consumer_group: String,
    pub client_id: String,
    /// Start offset when no committed offset exists: `"earliest"` or `"latest"`.
    pub start_offset: String,
    pub default_service: String,
    pub poll_interval_ms: u64,
    pub max_fetch_bytes: i32,
    pub sasl_username: String,
    pub sasl_password: String,
    pub sasl_password_env: String,
    /// Optional Kafka SASL mechanism: `""` / `"PLAIN"` (default when credentials set), `"SCRAM-SHA-256"`, `"SCRAM-SHA-512"`, `"OAUTHBEARER"`, or `"AWS_MSK_IAM"`.
    pub sasl_mechanism: String,
    /// Optional `OAuth2` token endpoint URL for `OAUTHBEARER` `client_credentials` grant.
    pub oauth_token_url: String,
    /// Optional `OAuth2` `client_id` for `OAUTHBEARER` `client_credentials` grant.
    pub oauth_client_id: String,
    /// Optional environment variable name supplying the `OAuth2` `client_secret`.
    pub oauth_client_secret_env: String,
    /// Optional `OAuth2` scope for `OAUTHBEARER` `client_credentials` grant.
    pub oauth_scope: String,
    /// Optional environment variable name supplying a static `OAUTHBEARER` bearer token.
    pub oauth_token_env: String,
    /// Optional RFC 7628 `OAUTHBEARER` key-value extension pairs (e.g. `logicalCluster`).
    pub oauth_extensions: BTreeMap<String, String>,
    /// Optional AWS region for `AWS_MSK_IAM` (falls back to `AWS_REGION` / `AWS_DEFAULT_REGION`).
    #[serde(alias = "region")]
    pub aws_region: String,
    /// Optional AWS IAM role ARN to assume via STS `AssumeRole` for `AWS_MSK_IAM`.
    pub aws_role_arn: String,
    /// Optional message value format: `""` / `"raw"` (default) or `"avro"` (Confluent wire framing).
    pub value_format: String,
    /// Confluent Schema Registry base URL when `value_format = "avro"`.
    pub schema_registry_url: String,
    /// Optional env var name holding the `Authorization` header value for Schema Registry.
    pub schema_registry_auth_env: String,
    pub tls: ClientTlsConfig,
    pub tls_enabled: bool,
}

impl Default for KafkaSourceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            brokers: Vec::new(),
            topics: Vec::new(),
            consumer_group: "hallow-consumer".to_owned(),
            client_id: "hallow".to_owned(),
            start_offset: "latest".to_owned(),
            default_service: "kafka".to_owned(),
            poll_interval_ms: 250,
            max_fetch_bytes: 1_048_576,
            sasl_username: String::new(),
            sasl_password: String::new(),
            sasl_password_env: String::new(),
            sasl_mechanism: String::new(),
            oauth_token_url: String::new(),
            oauth_client_id: String::new(),
            oauth_client_secret_env: String::new(),
            oauth_scope: String::new(),
            oauth_token_env: String::new(),
            oauth_extensions: BTreeMap::new(),
            aws_region: String::new(),
            aws_role_arn: String::new(),
            value_format: String::new(),
            schema_registry_url: String::new(),
            schema_registry_auth_env: String::new(),
            tls: ClientTlsConfig::default(),
            tls_enabled: false,
        }
    }
}

/// Handle to live Kafka pull worker task.
#[derive(Debug)]
pub struct KafkaSourceHandle {
    task: Option<JoinHandle<()>>,
}

impl KafkaSourceHandle {
    /// Wait for the Kafka pull worker to stop after shutdown.
    pub async fn join(self) {
        if let Some(t) = self.task {
            let _ = t.await;
        }
    }
}

fn read_be_i16(buf: &[u8], pos: &mut usize) -> Option<i16> {
    let s = buf.get(*pos..pos.checked_add(2)?)?;
    *pos += 2;
    Some(i16::from_be_bytes([s[0], s[1]]))
}

fn read_be_i32(buf: &[u8], pos: &mut usize) -> Option<i32> {
    let s = buf.get(*pos..pos.checked_add(4)?)?;
    *pos += 4;
    Some(i32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_be_i64(buf: &[u8], pos: &mut usize) -> Option<i64> {
    let s = buf.get(*pos..pos.checked_add(8)?)?;
    *pos += 8;
    Some(i64::from_be_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_zigzag_varint(buf: &[u8], pos: &mut usize) -> Option<i64> {
    let mut raw = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let b = *buf.get(*pos)?;
        *pos += 1;
        raw |= u64::from(b & 0x7F).checked_shl(shift)?;
        if (b & 0x80) == 0 {
            let signed = (raw >> 1) ^ (0u64.wrapping_sub(raw & 1));
            return Some(i64::from_ne_bytes(signed.to_ne_bytes()));
        }
        shift += 7;
    }
    None
}

struct KafkaRecord<'a> {
    offset: i64,
    ts_ns: u64,
    key: &'a [u8],
    val: &'a [u8],
}

const XERIAL_SNAPPY_MAGIC: &[u8; 8] = b"\x82SNAPPY\x00";

/// Decompress a Kafka `RecordBatch v2` Snappy payload, supporting BOTH standard Xerial
/// (`\x82SNAPPY\x00` + version/compat + `[len:u32 BE][chunk]`...) framing used by Java
/// `kafka-clients` AND raw Snappy blocks produced by `rpk` / `franz-go` / `librdkafka`.
fn decompress_kafka_snappy(raw: &[u8], max_out: usize) -> Result<Vec<u8>, &'static str> {
    if raw.len() >= 16 && &raw[..8] == XERIAL_SNAPPY_MAGIC {
        let mut out = Vec::new();
        let mut off = 16usize;
        while off < raw.len() {
            if off + 4 > raw.len() {
                return Err("truncated xerial snappy chunk header");
            }
            let chunk_len =
                u32::from_be_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]) as usize;
            off += 4;
            if chunk_len == 0 || off.saturating_add(chunk_len) > raw.len() {
                return Err("invalid xerial snappy chunk length");
            }
            let remaining = max_out.saturating_sub(out.len());
            let decoded = crate::sources::wire_protocols::snappy_decompress(
                &raw[off..off + chunk_len],
                remaining,
            )?;
            out.extend_from_slice(&decoded);
            off += chunk_len;
        }
        return Ok(out);
    }
    crate::sources::wire_protocols::snappy_decompress(raw, max_out)
}

/// A record batch without what only matters to the brokers.
struct KafkaBatch<'a> {
    base_offset: i64,
    /// The offset after the last record.
    next_offset: i64,
    codec: i16,
    /// It marks the end of a transaction and has no logs.
    is_control: bool,
    base_ts_ms: i64,
    count: i32,
    records: &'a [u8],
}

/// Take the first record batch from `batches`. (The last one of an answer may be cut off.)
/// `Err` has the offset after a batch in a format from before Kafka 0.11.
fn take_kafka_batch<'a>(batches: &mut &'a [u8]) -> Option<Result<KafkaBatch<'a>, i64>> {
    let mut p = 0;
    let base_offset = read_be_i64(batches, &mut p)?;
    let len = usize::try_from(read_be_i32(batches, &mut p)?).ok()?;
    let (whole, rest) = batches.split_at_checked(p.checked_add(len)?)?;
    let _leader_epoch = read_be_i32(whole, &mut p)?;
    let magic = *whole.get(p)?;
    *batches = rest;
    if magic != 2 {
        return Some(Err(base_offset.saturating_add(1)));
    }
    p += 1;
    let _crc = read_be_i32(whole, &mut p)?;
    let attributes = read_be_i16(whole, &mut p)?;
    let last_delta = read_be_i32(whole, &mut p)?;
    let base_ts_ms = read_be_i64(whole, &mut p)?;
    p += 8 + 8 + 2 + 4; // (last timestamp, producer id, its epoch, first sequence number)
    let count = read_be_i32(whole, &mut p)?;
    Some(Ok(KafkaBatch {
        base_offset,
        next_offset: base_offset
            .saturating_add(i64::from(last_delta))
            .saturating_add(1),
        codec: attributes & 0x07,
        is_control: attributes & 0x20 != 0,
        base_ts_ms,
        count,
        records: &whole[p..],
    }))
}

impl KafkaBatch<'_> {
    fn decompressed(&self) -> Option<Cow<'_, [u8]>> {
        let max = MAX_KAFKA_BATCH_BYTES;
        let records = match self.codec {
            0 => return Some(Cow::Borrowed(self.records)),
            1 => decompress_http_body("gzip", self.records, max).ok()?,
            2 => decompress_kafka_snappy(self.records, max).ok()?,
            3 => lz4_decompress(self.records, max).ok()?,
            4 => decompress_http_body("zstd", self.records, max).ok()?,
            _ => return None,
        };
        Some(Cow::Owned(records))
    }

    /// `None` when some of the records cannot be read.
    fn visit(&self, visit: &mut impl FnMut(&KafkaRecord<'_>)) -> Option<()> {
        let records = self.decompressed()?;
        let mut p = 0;
        for _ in 0..self.count {
            let len = usize::try_from(read_zigzag_varint(&records, &mut p)?).ok()?;
            let end = p.checked_add(len)?;
            let record = records.get(p..end)?;
            p = end;
            let mut r = 1; // (no attributes are in use)
            let ts_delta = read_zigzag_varint(record, &mut r)?;
            let offset_delta = read_zigzag_varint(record, &mut r)?;
            let mut bytes = || {
                let len = usize::try_from(read_zigzag_varint(record, &mut r)?).unwrap_or(0);
                let end = r.checked_add(len)?;
                let bytes = record.get(r..end)?;
                r = end;
                Some(bytes)
            };
            let (key, val) = (bytes()?, bytes()?);
            visit(&KafkaRecord {
                offset: self.base_offset.saturating_add(offset_delta),
                ts_ns: u64::try_from(self.base_ts_ms.saturating_add(ts_delta))
                    .unwrap_or(0)
                    .saturating_mul(1_000_000),
                key,
                val,
            });
        }
        Some(())
    }
}

/// Show each record of `batches`. Returns the offset after them, and how many batches had records
/// that cannot be read.
fn scan_kafka_records(
    mut batches: &[u8],
    mut visit: impl FnMut(&KafkaRecord<'_>),
) -> (Option<i64>, u64) {
    let mut next = None;
    let mut unreadable = 0;
    while let Some(batch) = take_kafka_batch(&mut batches) {
        let (after, read) = match batch {
            Ok(batch) if batch.is_control => (batch.next_offset, Some(())),
            Ok(batch) => (batch.next_offset, batch.visit(&mut visit)),
            Err(after) => (after, None),
        };
        unreadable += u64::from(read.is_none());
        next = next.max(Some(after));
    }
    (next, unreadable)
}

/// Where a log came from, as its attributes say it.
struct KafkaOrigin<'a> {
    service: &'a str,
    topic: &'a str,
    partition: String,
}

impl<'a> KafkaOrigin<'a> {
    fn new(topic: &'a str, partition: i32, default_service: &'a str) -> Self {
        Self {
            service: if topic.is_empty() {
                default_service
            } else {
                topic
            },
            topic,
            partition: partition.to_string(),
        }
    }

    fn push(&self, rec: &KafkaRecord<'_>, body: &[u8], enc: &mut OtlpLogBatchEncoder) {
        let offset = rec.offset.to_string();
        let attrs: [(&[u8], &[u8]); 4] = [
            (b"kafka.topic", self.topic.as_bytes()),
            (b"kafka.partition", self.partition.as_bytes()),
            (b"kafka.offset", offset.as_bytes()),
            (b"kafka.key", rec.key),
        ];
        let attrs = &attrs[..if rec.key.is_empty() { 3 } else { 4 }];
        enc.push_record(self.service.as_bytes(), rec.ts_ns, 9, b"INFO", body, attrs);
    }
}

/// Decode one or more Kafka `RecordBatch v2` frames from `records_bytes`.
/// Returns `(records_decoded, next_offset)`.
pub fn decode_kafka_record_batches(
    records_bytes: &[u8],
    topic: &str,
    partition: i32,
    default_service: &str,
    enc: &mut OtlpLogBatchEncoder,
) -> (usize, Option<i64>) {
    let origin = KafkaOrigin::new(topic, partition, default_service);
    let mut count = 0;
    let (next, _) = scan_kafka_records(records_bytes, |rec| {
        origin.push(rec, rec.val, enc);
        count += 1;
    });
    (count, next)
}

/// Resolve a Confluent Schema Registry Avro payload (`0x00` + 4-byte schema ID) into JSON.
async fn kafka_avro_json(
    val: &[u8],
    registry: &crate::avro::SchemaRegistryCache,
    metrics: &SourceMetrics,
) -> Option<String> {
    let (schema_id, avro_body) = crate::avro::parse_confluent_wire_header(val)?;
    let json = match registry.fetch_schema(schema_id).await {
        Ok(schema) => schema.decode_to_json(avro_body).ok(),
        Err(_) => None,
    };
    if json.is_none() {
        metrics.rejected_bad_payload.fetch_add(1, Ordering::Relaxed);
    }
    json
}

fn non_empty_trimmed(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn build_source_sasl_config(
    cfg: &KafkaSourceConfig,
) -> Result<Option<crate::kafka_auth::KafkaSaslConfig>, String> {
    let mech = crate::kafka_auth::SaslMechanism::parse(&cfg.sasl_mechanism)?;
    match mech {
        crate::kafka_auth::SaslMechanism::OAuthBearer => {
            let oauth_token = resolve_secret(&cfg.oauth_token_env, "")
                .or_else(|| resolve_secret(&cfg.sasl_password_env, &cfg.sasl_password));
            Ok(Some(crate::kafka_auth::KafkaSaslConfig {
                mechanism: mech,
                oauth_token,
                oauth_token_url: non_empty_trimmed(&cfg.oauth_token_url),
                oauth_client_id: non_empty_trimmed(&cfg.oauth_client_id),
                oauth_client_secret: resolve_secret(&cfg.oauth_client_secret_env, ""),
                oauth_scope: non_empty_trimmed(&cfg.oauth_scope),
                oauth_extensions: cfg.oauth_extensions.clone(),
                tls: cfg.tls.clone(),
                ..Default::default()
            }))
        }
        crate::kafka_auth::SaslMechanism::AwsMskIam => {
            Ok(Some(crate::kafka_auth::KafkaSaslConfig {
                mechanism: mech,
                aws_region: non_empty_trimmed(&cfg.aws_region),
                aws_role_arn: non_empty_trimmed(&cfg.aws_role_arn),
                tls: cfg.tls.clone(),
                ..Default::default()
            }))
        }
        crate::kafka_auth::SaslMechanism::Plain
        | crate::kafka_auth::SaslMechanism::ScramSha256
        | crate::kafka_auth::SaslMechanism::ScramSha512 => {
            let pass = resolve_secret(&cfg.sasl_password_env, &cfg.sasl_password);
            if !cfg.sasl_username.trim().is_empty()
                && let Some(pw) = pass
            {
                Ok(Some(crate::kafka_auth::KafkaSaslConfig {
                    mechanism: mech,
                    username: cfg.sasl_username.trim().to_owned(),
                    password: pw,
                    tls: cfg.tls.clone(),
                    ..Default::default()
                }))
            } else {
                Ok(None)
            }
        }
    }
}

/// Spawn the pure-Rust native Kafka / Redpanda pull consumer.
///
/// # Errors
/// Returns `std::io::Error` if enabled with empty `brokers` or `topics`, or an unknown
/// `sasl_mechanism`.
pub fn spawn_kafka_source(
    cfg: &KafkaSourceConfig,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<KafkaSourceHandle> {
    if !cfg.enabled {
        return Ok(KafkaSourceHandle { task: None });
    }
    let invalid = |e: String| std::io::Error::new(std::io::ErrorKind::InvalidInput, e);
    if cfg.brokers.is_empty() || cfg.topics.is_empty() {
        return Err(invalid(
            "sources.kafka requires at least one broker and topic".to_owned(),
        ));
    }
    let access = kafka::Access {
        brokers: cfg.brokers.clone(),
        client_id: cfg.client_id.clone(),
        tls: cfg.tls.clone(),
        tls_enabled: cfg.tls_enabled,
        sasl: build_source_sasl_config(cfg).map_err(invalid)?,
        timeout: KAFKA_TIMEOUT,
    };
    let registry = if cfg.value_format.trim().eq_ignore_ascii_case("avro")
        && !cfg.schema_registry_url.trim().is_empty()
    {
        crate::tls::build_http_client(&cfg.tls, false)
            .ok()
            .map(|client| {
                let auth = resolve_secret(&cfg.schema_registry_auth_env, "");
                crate::avro::SchemaRegistryCache::new(&cfg.schema_registry_url, client, 256, auth)
            })
    } else {
        None
    };
    let group = cfg.consumer_group.trim();
    let reader = KafkaReader {
        seat: (!group.is_empty()).then(|| Seat::new(group)),
        client: kafka::Client::new(access),
        poll: Duration::from_millis(cfg.poll_interval_ms.clamp(10, 10_000)),
        cfg: cfg.clone(),
        registry,
        sink,
        metrics,
        seen: BTreeMap::new(),
        now: BTreeMap::new(),
        parts: BTreeMap::new(),
        turn: 0,
        zstd: false,
    };
    Ok(KafkaSourceHandle {
        task: Some(tokio::spawn(reader.run(shutdown_rx))),
    })
}

/// How long a connection to a broker, or its answer, may take.
const KAFKA_TIMEOUT: Duration = Duration::from_secs(10);
/// The pause before the brokers are asked again after something went wrong.
const KAFKA_RETRY: Duration = Duration::from_millis(500);
const KAFKA_COMMIT_EVERY: Duration = Duration::from_secs(1);
/// The most that an answer has for all partitions together.
const KAFKA_ANSWER_BYTES: i32 = 4 * 1024 * 1024;
static KAFKA_LOG: RateLimitedLog = RateLimitedLog::new();
static S3_SQS_LOG: RateLimitedLog = RateLimitedLog::new();

/// Reads the topics of a `[sources.kafka]` until a shutdown.
struct KafkaReader {
    cfg: KafkaSourceConfig,
    client: kafka::Client,
    poll: Duration,
    registry: Option<crate::avro::SchemaRegistryCache>,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    /// Our place in the consumer group. Without a group we read all partitions.
    seat: Option<Seat>,
    /// The partitions that each topic had when it was seen first. Those that came later are read
    /// from their start.
    seen: BTreeMap<String, Vec<i32>>,
    /// The partitions that each topic has now.
    now: BTreeMap<String, Vec<i32>>,
    parts: BTreeMap<Partition, Reading>,
    turn: u64,
    /// The brokers give out some logs only to those who ask for zstd.
    zstd: bool,
}

/// How far a partition was read.
#[derive(Debug)]
struct Reading {
    leader: Option<String>,
    /// The offset to ask for next. [`EARLIEST`] and [`LATEST`] have to be looked up first.
    next: i64,
    /// All logs before this offset were handed over.
    done: i64,
    committed: i64,
    /// When there was something to read last. The partitions of a broker share its answers, so the
    /// one that waited longest comes first.
    turn: u64,
}

/// Logs that were read and wait for room.
struct ReadLogs {
    partition: Partition,
    logs: Option<(Bytes, usize)>,
    /// The offset after them.
    next: i64,
}

struct KafkaAnswer {
    broker: String,
    zstd: bool,
    answer: std::io::Result<(Link, Vec<u8>)>,
}

impl KafkaReader {
    async fn run(mut self, mut shutdown: watch::Receiver<bool>) {
        loop {
            let ended = tokio::select! {
                biased;
                () = stopped(&mut shutdown) => break,
                ended = self.read() => ended,
            };
            if let Err(failure) = ended {
                self.warn(&failure, &[]);
                tokio::select! {
                    biased;
                    () = stopped(&mut shutdown) => break,
                    () = tokio::time::sleep(KAFKA_RETRY) => {}
                }
            }
        }
        let leave = async {
            let _ = self.commit().await;
            if let Some(seat) = &mut self.seat {
                let _ = self.client.leave(seat).await;
            }
        };
        let _ = timeout(Duration::from_secs(2), leave).await;
    }

    fn warn(&self, failure: &Failure, more: &[(&str, &str)]) {
        if failure.is_not_allowed() {
            self.metrics.rejected_auth.fetch_add(1, Ordering::Relaxed);
        }
        let message = failure.to_string();
        let mut fields = vec![("message", message.as_str())];
        fields.extend(more);
        KAFKA_LOG.emit(LogLevel::Warn, "kafka_source_failed", &fields);
    }

    /// Read until the partitions have to be divided again.
    async fn read(&mut self) -> Result<(), Failure> {
        self.take_partitions().await?;
        let mut enc = OtlpLogBatchEncoder::new("hallow.source.kafka");
        let mut waiting = VecDeque::new();
        let mut fetches = JoinSet::new();
        let mut asked = HashSet::new();
        let mut beat = tokio::time::interval(kafka::HEARTBEAT_EVERY);
        beat.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut commit = tokio::time::interval(KAFKA_COMMIT_EVERY);
        commit.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut refresh_at = Instant::now();
        loop {
            tokio::select! {
                biased;
                _ = beat.tick(), if self.seat.is_some() => {
                    if !self.heartbeat().await? {
                        return Ok(());
                    }
                }
                _ = commit.tick(), if self.seat.is_some() => match self.commit().await {
                    Err(Failure::Code(code)) if code.must_join_again() => return Ok(()),
                    Err(failure) => self.warn(&failure, &[]),
                    Ok(()) => {}
                },
                () = tokio::time::sleep_until(refresh_at) => {
                    match self.refresh().await {
                        Ok(true) => refresh_at = Instant::now() + kafka::REFRESH_EVERY,
                        Ok(false) => {
                            // (what was read since the last commit is not for others to read again)
                            let _ = self.commit().await;
                            return Ok(());
                        }
                        Err(failure) => {
                            self.warn(&failure, &[]);
                            refresh_at = Instant::now() + KAFKA_RETRY;
                        }
                    }
                    let leaders: HashSet<_> =
                        self.parts.values().filter_map(|part| part.leader.clone()).collect();
                    for leader in leaders {
                        if !asked.contains(&leader) && self.fetch(&mut fetches, &leader, None) {
                            asked.insert(leader);
                        }
                    }
                }
                () = tokio::time::sleep(Duration::from_millis(2)), if !waiting.is_empty() => {}
                Some(answered) = fetches.join_next(), if waiting.is_empty() => {
                    let answered = answered.map_err(std::io::Error::other)?;
                    let KafkaAnswer { broker, zstd, answer } = answered;
                    asked.remove(&broker);
                    let healthy = match answer {
                        Ok((link, answer)) => {
                            let healthy = self.take_answer(&answer, zstd, &mut enc, &mut waiting).await;
                            if self.fetch(&mut fetches, &broker, Some(link)) {
                                asked.insert(broker);
                            }
                            healthy
                        }
                        Err(e) => {
                            self.warn(&e.into(), &[]);
                            for part in self.parts.values_mut() {
                                part.leader.take_if(|leader| *leader == broker);
                            }
                            false
                        }
                    };
                    if !healthy {
                        refresh_at = refresh_at.min(Instant::now() + KAFKA_RETRY);
                    }
                }
            }
            while waiting.pop_front_if(|logs| self.hand_over(logs)).is_some() {}
        }
    }

    /// Find out which partitions are ours, and where to start with each.
    async fn take_partitions(&mut self) -> Result<(), Failure> {
        let names = self.cfg.topics.iter().map(String::as_str);
        let topics = self.client.topics(names).await?;
        self.now.clear();
        self.note_topics(&topics);
        if let Some(seat) = &mut self.seat {
            match self.client.join(seat, &self.cfg.topics).await {
                // (reading worked before without a permission for the group)
                Err(failure @ Failure::Code(Code::GROUP_NOT_ALLOWED)) => {
                    self.seat = None;
                    self.warn(
                        &failure,
                        &[("result", "reading all partitions without the group")],
                    );
                }
                joined => joined?,
            }
        }
        let (ours, committed) = if let Some(seat) = &mut self.seat {
            let ours = seat.partitions.clone();
            // (another member may have read on)
            self.parts.clear();
            let committed = self.client.committed(seat, &ours).await?;
            (ours, committed)
        } else {
            let all = self.now.iter().flat_map(|(topic, ids)| {
                let topic: Arc<str> = topic.as_str().into();
                ids.iter().map(move |id| Partition(Arc::clone(&topic), *id))
            });
            (all.collect(), BTreeMap::new())
        };
        let gone = |partition: &Partition| {
            let ids = self.now.get(&*partition.0);
            ids.is_some_and(|ids| !ids.contains(&partition.1))
        };
        self.parts.retain(|partition, _| !gone(partition));
        for part in self.parts.values_mut() {
            part.next = part.done;
        }
        let start = if self.cfg.start_offset.eq_ignore_ascii_case("earliest") {
            EARLIEST
        } else {
            LATEST
        };
        for partition in ours {
            let seen = self.seen.get(&*partition.0);
            let is_new = seen.is_some_and(|ids| !ids.contains(&partition.1));
            let from = match committed.get(&partition) {
                Some(&offset) => offset,
                None if is_new => EARLIEST,
                None => start,
            };
            self.parts.entry(partition).or_insert(Reading {
                leader: None,
                next: from,
                done: from,
                committed: from,
                turn: 0,
            });
        }
        Ok(())
    }

    /// Note which partitions there are. Returns false if that changed.
    fn note_topics(&mut self, topics: &[Topic]) -> bool {
        let mut same = true;
        for topic in topics {
            let mut ids: Vec<i32> = topic.partitions.iter().map(|(id, _)| *id).collect();
            ids.sort_unstable();
            if let Err(code) = topic.check() {
                self.warn(&code.into(), &[("topic", &topic.name)]);
                if !topic.is_missing() {
                    continue;
                }
            }
            self.seen
                .entry(topic.name.clone())
                .or_insert_with(|| ids.clone());
            let before = self.now.insert(topic.name.clone(), ids);
            same &= before.as_ref() == self.now.get(&topic.name);
        }
        same
    }

    /// Look up the leaders, and the offsets that are still to be found. Returns false if there are
    /// other partitions than before.
    async fn refresh(&mut self) -> Result<bool, Failure> {
        let names = self.cfg.topics.iter().map(String::as_str);
        let topics = self.client.topics(names).await?;
        if !self.note_topics(&topics) {
            return Ok(false);
        }
        for topic in &topics {
            for (id, leader) in &topic.partitions {
                let partition = Partition(topic.name.as_str().into(), *id);
                if let Some(part) = self.parts.get_mut(&partition) {
                    part.leader.clone_from(leader);
                }
            }
        }
        let mut failed = None;
        for (partition, part) in &mut self.parts {
            let Some(leader) = &part.leader else {
                failed = Some(Code::NO_LEADER.into());
                continue;
            };
            if part.next >= 0 {
                continue;
            }
            match self.client.end_of(leader, partition, part.next).await {
                Ok(offset) => (part.next, part.done) = (offset, offset),
                Err(failure) => {
                    part.leader = None;
                    failed = Some(failure);
                }
            }
        }
        failed.map_or(Ok(true), Err)
    }

    /// Ask `broker` for what comes next in the partitions it leads. Returns false without any.
    fn fetch(
        &mut self,
        fetches: &mut JoinSet<KafkaAnswer>,
        broker: &str,
        link: Option<Link>,
    ) -> bool {
        let mut wanted: Vec<_> = self
            .parts
            .iter()
            .filter(|(_, part)| part.next >= 0 && part.leader.as_deref() == Some(broker))
            .collect();
        if wanted.is_empty() {
            return false;
        }
        wanted.sort_by_key(|(_, part)| part.turn);
        let wanted: Vec<_> = wanted.iter().map(|(at, part)| (*at, part.next)).collect();
        let max_bytes = self.cfg.max_fetch_bytes.max(4096);
        let wait = self.poll;
        let total = max_bytes.max(KAFKA_ANSWER_BYTES);
        let zstd = self.zstd;
        let (api, body) = kafka::fetch_request(&wanted, wait, total, max_bytes, zstd);
        let access = self.client.access.clone();
        let broker = broker.to_owned();
        fetches.spawn(async move {
            let ask = async {
                let mut link = match link {
                    Some(link) => link,
                    None => access.open(&broker).await?,
                };
                let began = Instant::now();
                let answer = timeout(access.timeout + wait, link.call(api, &body.0))
                    .await
                    .unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()))?;
                if !kafka::has_records(&answer, zstd) {
                    // (the broker waits itself, unless it has something to say)
                    tokio::time::sleep_until(began + wait).await;
                }
                Ok((link, answer))
            };
            let answer = ask.await;
            KafkaAnswer {
                broker,
                zstd,
                answer,
            }
        });
        true
    }

    /// Put the logs of an answer into `waiting`. Returns false if the leaders have to be looked up.
    async fn take_answer(
        &mut self,
        answer: &[u8],
        zstd: bool,
        enc: &mut OtlpLogBatchEncoder,
        waiting: &mut VecDeque<ReadLogs>,
    ) -> bool {
        let Some(answered) = kafka::parse_fetched(answer, zstd) else {
            self.warn(&kafka::unreadable().into(), &[]);
            return false;
        };
        let mut healthy = true;
        for (partition, (error, records)) in answered {
            let Some(part) = self.parts.get_mut(&partition) else {
                continue;
            };
            if Code(error) == Code::COMPRESSION && !zstd {
                self.zstd = true;
            } else if error != 0 {
                healthy &= self.answered_error(&partition, Code(error)).await;
            } else if !records.is_empty() {
                self.turn += 1;
                part.turn = self.turn;
                let from = part.next;
                let next = self.decode(&partition, records, from, enc, waiting).await;
                if let Some(part) = self.parts.get_mut(&partition) {
                    part.next = next;
                }
            }
        }
        healthy
    }

    /// Returns false if the leaders have to be looked up.
    async fn answered_error(&mut self, partition: &Partition, code: Code) -> bool {
        let Some(part) = self.parts.get_mut(partition) else {
            return true;
        };
        let id = partition.1.to_string();
        let mut about = vec![("topic", &*partition.0), ("partition", &id)];
        let leader = part.leader.take();
        if code == Code::OFFSET_OUT_OF_RANGE {
            part.leader.clone_from(&leader);
        }
        let Some(leader) = leader.filter(|_| code == Code::OFFSET_OUT_OF_RANGE) else {
            self.warn(&code.into(), &about);
            return false;
        };
        // The broker deleted what we were to read next, or lost it with a leader.
        let from = part.next;
        let found = match self.client.end_of(&leader, partition, EARLIEST).await {
            Ok(oldest) if from < oldest => Ok(oldest),
            Ok(_) => self.client.end_of(&leader, partition, LATEST).await,
            failed => failed,
        };
        match found {
            Ok(offset) => {
                let (old, new) = (from.to_string(), offset.to_string());
                about.extend([("offset", old.as_str()), ("next_offset", new.as_str())]);
                self.warn(&code.into(), &about);
                if let Some(part) = self.parts.get_mut(partition) {
                    (part.next, part.done) = (offset, offset);
                }
                true
            }
            Err(failure) => {
                self.warn(&failure, &about);
                false
            }
        }
    }

    /// Put the logs from offset `from` on into `waiting`. Returns the offset after them.
    async fn decode(
        &self,
        partition: &Partition,
        records: &[u8],
        from: i64,
        enc: &mut OtlpLogBatchEncoder,
        waiting: &mut VecDeque<ReadLogs>,
    ) -> i64 {
        let origin = KafkaOrigin::new(&partition.0, partition.1, &self.cfg.default_service);
        let mut push = |rec: &KafkaRecord<'_>, body: &[u8]| {
            origin.push(rec, body, enc);
            if enc.is_full(usize::MAX) {
                waiting.push_back(ReadLogs {
                    partition: partition.clone(),
                    logs: enc.finish(),
                    next: rec.offset.saturating_add(1),
                });
            }
        };
        // (a batch comes as a whole, also if we ask for an offset in the middle of it)
        let (next, unreadable) = if let Some(registry) = &self.registry {
            let mut owned = Vec::new();
            let scanned = scan_kafka_records(records, |rec| {
                if rec.offset >= from {
                    owned.push((rec.offset, rec.ts_ns, rec.key.to_vec(), rec.val.to_vec()));
                }
            });
            for (offset, ts_ns, key, val) in &owned {
                let json = kafka_avro_json(val, registry, &self.metrics).await;
                let rec = KafkaRecord {
                    offset: *offset,
                    ts_ns: *ts_ns,
                    key,
                    val,
                };
                push(&rec, json.as_deref().map_or(val, str::as_bytes));
            }
            scanned
        } else {
            scan_kafka_records(records, |rec| {
                if rec.offset >= from {
                    push(rec, rec.val);
                }
            })
        };
        if unreadable > 0 {
            self.metrics
                .rejected_bad_payload
                .fetch_add(unreadable, Ordering::Relaxed);
            let id = partition.1.to_string();
            let about = [("topic", &*partition.0), ("partition", id.as_str())];
            self.warn(&kafka::unreadable().into(), &about);
        }
        let next = next.map_or(from, |next| next.max(from));
        waiting.push_back(ReadLogs {
            partition: partition.clone(),
            logs: enc.finish(),
            next,
        });
        next
    }

    /// Returns false if there is no room now.
    fn hand_over(&mut self, read: &ReadLogs) -> bool {
        if let Some((logs, count)) = &read.logs {
            if !self.sink.send_logs(logs.clone()) {
                return false;
            }
            self.metrics
                .kafka_records
                .fetch_add(*count as u64, Ordering::Relaxed);
        }
        if let Some(part) = self.parts.get_mut(&read.partition) {
            part.done = read.next;
        }
        true
    }

    /// Returns false if the group is divided again.
    async fn heartbeat(&mut self) -> Result<bool, Failure> {
        let Some(seat) = &mut self.seat else {
            return Ok(true);
        };
        match self.client.heartbeat(seat).await {
            Err(Failure::Code(code)) if code.must_join_again() => {
                let _ = self.commit().await;
                Ok(false)
            }
            Err(failure) if seat.is_lost() => Err(failure),
            Err(failure) => {
                self.warn(&failure, &[]);
                Ok(true)
            }
            Ok(()) => Ok(true),
        }
    }

    /// Store for the group up to where the logs were handed over.
    async fn commit(&mut self) -> Result<(), Failure> {
        let Some(seat) = &mut self.seat else {
            return Ok(());
        };
        let changed: Vec<_> = self
            .parts
            .iter()
            .filter(|(_, part)| part.done >= 0 && part.done != part.committed)
            .map(|(partition, part)| (partition, part.done))
            .collect();
        if changed.is_empty() {
            return Ok(());
        }
        self.client.commit(seat, &changed).await?;
        for part in self.parts.values_mut() {
            part.committed = part.done;
        }
        Ok(())
    }
}

/// Wait for the shutdown signal.
async fn stopped(shutdown: &mut watch::Receiver<bool>) {
    while !*shutdown.borrow_and_update() {
        if shutdown.changed().await.is_err() {
            return;
        }
    }
}

// ============================================================================
// 2. AWS S3 + SQS Puller (SigV4 + CloudTrail / VPC Flow Logs / ALB / NDJSON)
// ============================================================================

/// Declarative `[sources.s3_sqs]` configuration.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct S3SqsSourceConfig {
    pub enabled: bool,
    /// Full SQS queue URL (e.g. `"https://sqs.us-east-1.amazonaws.com/123456789012/logs-q"`).
    pub sqs_queue_url: String,
    pub region: String,
    /// Optional local `file:///path` or S3-compatible endpoint override for reading objects.
    pub s3_endpoint_override: String,
    pub allow_http: bool,
    pub default_service: String,
    pub poll_interval_ms: u64,
    pub max_messages_per_poll: u8,
    pub max_object_bytes: usize,
    pub tls: ClientTlsConfig,
}

impl Default for S3SqsSourceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            sqs_queue_url: String::new(),
            region: "us-east-1".to_owned(),
            s3_endpoint_override: String::new(),
            allow_http: false,
            default_service: "aws-s3".to_owned(),
            poll_interval_ms: 500,
            max_messages_per_poll: 10,
            max_object_bytes: MAX_S3_OBJECT_BYTES,
            tls: ClientTlsConfig::default(),
        }
    }
}

/// Handle to live AWS S3 + SQS puller task.
#[derive(Debug)]
pub struct S3SqsSourceHandle {
    task: Option<JoinHandle<()>>,
}

impl S3SqsSourceHandle {
    /// Wait for the S3/SQS worker to stop after shutdown.
    pub async fn join(self) {
        if let Some(t) = self.task {
            let _ = t.await;
        }
    }
}

/// Pure-Rust AWS `SigV4` `Authorization` header computation (`ring` HMAC-SHA256, zero AWS SDK).
#[allow(clippy::too_many_arguments)]
pub fn aws_sigv4_authorization(
    method: &str,
    canonical_uri: &str,
    host: &str,
    amz_date: &str,
    region: &str,
    service: &str,
    payload: &[u8],
    access_key: &str,
    secret_key: &str,
) -> String {
    let date_stamp = &amz_date[..amz_date.len().min(8)];
    let payload_hash = hex_lower(digest::digest(&digest::SHA256, payload).as_ref());
    let canonical_headers = format!("host:{host}\nx-amz-date:{amz_date}\n");
    let signed_headers = "host;x-amz-date";
    let canonical_req = format!(
        "{method}\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let req_hash = hex_lower(digest::digest(&digest::SHA256, canonical_req.as_bytes()).as_ref());
    let scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{req_hash}");

    let k_secret = format!("AWS4{secret_key}");
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let sig = hex_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={sig}"
    )
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&k, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn format_amz_date_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (y, m, d) = civil_from_days(i64::try_from(days).unwrap_or(0));
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    format!("{y:04}{m:02}{d:02}T{hh:02}{mm:02}{ss:02}Z")
}

/// Howard Hinnant civil-from-days algorithm (UTC `1970-01-01` = day 0).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = u64::try_from(z - era * 146_097).unwrap_or(0);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).unwrap_or(0) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let m = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
    (y + i64::from(m <= 2), m, d)
}

/// Parse `<Message><ReceiptHandle>...</ReceiptHandle><Body>...</Body></Message>` tuples
/// from an AWS SQS `ReceiveMessageResponse` XML payload.
pub fn parse_sqs_receive_xml(xml: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(m_start) = rest.find("<Message>") {
        rest = &rest[m_start + 9..];
        let Some(m_end) = rest.find("</Message>") else {
            break;
        };
        let block = &rest[..m_end];
        rest = &rest[m_end + 10..];
        let handle = extract_xml_tag(block, "ReceiptHandle").map(xml_unescape);
        let body = extract_xml_tag(block, "Body").map(xml_unescape);
        if let (Some(h), Some(b)) = (handle, body) {
            out.push((h, b));
        }
    }
    out
}

fn extract_xml_tag<'a>(src: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = src.find(&open)? + open.len();
    let end = src[start..].find(&close)? + start;
    Some(&src[start..end])
}

fn xml_unescape(s: &str) -> String {
    s.replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

/// What a message in the queue says about objects in S3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum S3Message {
    /// Each with its bucket and its name.
    Objects(Vec<(String, String)>),
    /// The one that S3 sends when notifications are turned on.
    Test,
    Unknown,
}

/// Read a message from S3, also when it came through SNS or `EventBridge`.
pub fn parse_s3_message(body: &[u8]) -> S3Message {
    let Ok(message) = serde_json::from_slice::<serde_json::Value>(body) else {
        return S3Message::Unknown;
    };
    // (SNS puts the message as text into its own)
    if let Some(inner) = message.get("Message").and_then(serde_json::Value::as_str) {
        return parse_s3_message(inner.as_bytes());
    }
    if message
        .get("Event")
        .is_some_and(|event| event == "s3:TestEvent")
    {
        return S3Message::Test;
    }
    let object_of = |s3: &serde_json::Value, is_encoded: bool| {
        let bucket = s3.pointer("/bucket/name")?.as_str()?;
        let key = s3.pointer("/object/key")?.as_str()?;
        let key = if is_encoded {
            percent_decode_s3_key(key)
        } else {
            key.to_owned()
        };
        (!bucket.is_empty() && !key.is_empty()).then(|| (bucket.to_owned(), key))
    };
    let records = message.get("Records").and_then(serde_json::Value::as_array);
    let objects: Vec<_> = match (records, message.get("detail")) {
        (Some(records), _) => {
            let s3 = records.iter().filter_map(|record| record.get("s3"));
            s3.filter_map(|s3| object_of(s3, true)).collect()
        }
        (None, Some(detail)) => object_of(detail, false).into_iter().collect(),
        (None, None) => Vec::new(),
    };
    if objects.is_empty() {
        S3Message::Unknown
    } else {
        S3Message::Objects(objects)
    }
}

fn percent_decode_s3_key(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3])
                    && let Ok(val) = u8::from_str_radix(hex, 16)
                {
                    out.push(val);
                    i += 3;
                    continue;
                }
                out.push(b'%');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Decode an S3 log object (optionally gzipped) covering AWS `CloudTrail` (`{"Records":[...]}`),
/// AWS VPC Flow Logs (v2 space-delimited), and generic NDJSON / ALB access log lines.
/// Returns batches with the number of their logs, or nothing if it cannot be read.
#[allow(clippy::too_many_lines)]
pub fn decode_s3_object_logs(
    key: &str,
    raw_bytes: &[u8],
    default_service: &str,
    max_decompressed: usize,
) -> Option<Vec<(Bytes, usize)>> {
    const BATCH_LOGS: usize = 4096;
    let is_gz = raw_bytes.len() >= 2 && raw_bytes[0] == 0x1F && raw_bytes[1] == 0x8B;
    let decomp;
    let data = if is_gz {
        decomp = decompress_http_body("gzip", raw_bytes, max_decompressed).ok()?;
        decomp.as_slice()
    } else {
        raw_bytes
    };

    let mut enc = OtlpLogBatchEncoder::new("hallow.source.s3_sqs");
    let trimmed = trim_ascii_ws(data);
    let mut batches = Vec::new();

    // 1. AWS CloudTrail JSON (`{"Records": [ ... ]}`)
    if trimmed.starts_with(b"{") {
        let mut ct_count = 0usize;
        let _ = mini_json::for_each_object_field(trimmed, |k, v| {
            if k == "Records" {
                let _ = mini_json::for_each_array_item(v, |rec| {
                    let mut ev_name = String::new();
                    let mut ev_src = String::new();
                    let mut region = String::new();
                    let mut time_ns = 0;
                    let _ = mini_json::for_each_object_field(rec, |rk, rv| match rk {
                        "eventTime" => {
                            let time = mini_json::value_as_string(rv);
                            let time = crate::tape::parse_timestamp_ns(time.as_bytes(), 1970);
                            time_ns = time.unwrap_or(0);
                        }
                        "eventName" => ev_name = mini_json::value_as_string(rv),
                        "eventSource" => ev_src = mini_json::value_as_string(rv),
                        "awsRegion" => region = mini_json::value_as_string(rv),
                        _ => {}
                    });
                    let svc = if ev_src.is_empty() {
                        "aws-cloudtrail"
                    } else {
                        ev_src.as_str()
                    };
                    enc.push_record(
                        svc.as_bytes(),
                        time_ns,
                        9,
                        b"INFO",
                        rec,
                        &[
                            (b"aws.source", b"cloudtrail"),
                            (b"aws.event_name", ev_name.as_bytes()),
                            (b"aws.region", region.as_bytes()),
                            (b"s3.key", key.as_bytes()),
                        ],
                    );
                    ct_count += 1;
                    if enc.is_full(BATCH_LOGS) {
                        batches.extend(enc.finish());
                    }
                });
            }
        });
        if ct_count > 0 {
            batches.extend(enc.finish());
            return Some(batches);
        }
    }

    // 2. AWS VPC Flow Logs (`version account-id interface-id srcaddr dstaddr ...`)
    if trimmed.starts_with(b"version account-id interface-id ") {
        for line in trimmed.split(|&b| b == b'\n').skip(1) {
            let Ok(s) = std::str::from_utf8(line) else {
                continue;
            };
            let cols: Vec<&str> = s.split_whitespace().collect();
            if cols.len() < 14 {
                continue;
            }
            // (a `-` is there when nothing was seen, and for the ports of a ping)
            let number = |col: usize| {
                let number = cols[col].parse::<u64>();
                number.map_or_else(|_| "null".to_owned(), |number| number.to_string())
            };
            let body = format!(
                "{{\"vpc_flow_version\":\"{}\",\"account_id\":\"{}\",\"interface_id\":\"{}\",\"src_ip\":\"{}\",\"dst_ip\":\"{}\",\"src_port\":{},\"dst_port\":{},\"proto\":{},\"packets\":{},\"bytes\":{},\"action\":\"{}\",\"log_status\":\"{}\"}}",
                cols[0],
                cols[1],
                cols[2],
                cols[3],
                cols[4],
                number(5),
                number(6),
                number(7),
                number(8),
                number(9),
                cols[12],
                cols[13]
            );
            let ts_ns = cols[10]
                .parse::<u64>()
                .unwrap_or(0)
                .saturating_mul(1_000_000_000);
            let sev = if cols[12].eq_ignore_ascii_case("REJECT") {
                13
            } else {
                9
            };
            enc.push_record(
                b"aws-vpc-flow",
                ts_ns,
                sev,
                if sev == 13 { b"WARN" } else { b"INFO" },
                body.as_bytes(),
                &[(b"aws.source", b"vpc_flow"), (b"s3.key", key.as_bytes())],
            );
            if enc.is_full(BATCH_LOGS) {
                batches.extend(enc.finish());
            }
        }
        batches.extend(enc.finish());
        return Some(batches);
    }

    // 3. NDJSON / ALB / GuardDuty / generic newline-delimited logs
    for line in trimmed.split(|&b| b == b'\n') {
        let l = trim_ascii_ws(line);
        if !l.is_empty() {
            enc.push_record(
                default_service.as_bytes(),
                0,
                9,
                b"INFO",
                l,
                &[(b"s3.key", key.as_bytes())],
            );
            if enc.is_full(BATCH_LOGS) {
                batches.extend(enc.finish());
            }
        }
    }
    batches.extend(enc.finish());
    Some(batches)
}

fn trim_ascii_ws(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if b.is_ascii_whitespace() {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = s.last() {
        if b.is_ascii_whitespace() {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn build_s3_reader(cfg: &S3SqsSourceConfig, bucket: &str) -> Result<Arc<dyn ObjectStore>, String> {
    let over = cfg.s3_endpoint_override.trim();
    if let Some(dir) = over.strip_prefix("file://") {
        let fs = LocalFileSystem::new_with_prefix(Path::new(dir)).map_err(|e| e.to_string())?;
        return Ok(Arc::new(fs));
    }
    let mut builder = AmazonS3Builder::from_env().with_bucket_name(bucket);
    if !cfg.region.trim().is_empty() {
        builder = builder.with_region(cfg.region.trim());
    }
    if !over.is_empty() {
        builder = builder.with_endpoint(over);
    }
    if cfg.allow_http {
        builder = builder.with_allow_http(true);
    }
    let s3 = builder.build().map_err(|e| e.to_string())?;
    Ok(Arc::new(s3))
}

pub(super) fn percent_encode_form(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

async fn sqs_form_post(
    client: &crate::tls::HallowHttpClient,
    queue_url: &str,
    region: &str,
    form_body: &str,
) -> Option<String> {
    let creds = if let (Ok(ak), Ok(sk)) = (
        std::env::var("AWS_ACCESS_KEY_ID"),
        std::env::var("AWS_SECRET_ACCESS_KEY"),
    ) && !ak.is_empty()
        && !sk.is_empty()
    {
        let tok = std::env::var("AWS_SESSION_TOKEN")
            .ok()
            .filter(|t| !t.is_empty());
        Some((ak, sk, tok))
    } else {
        crate::cloud_auth::global_aws_provider()
            .get_credentials(client)
            .await
            .map(|c| (c.access_key_id, c.secret_access_key, c.session_token))
    };
    sqs_form_post_with_creds(client, queue_url, region, form_body, creds.as_ref()).await
}

async fn sqs_form_post_with_creds(
    client: &crate::tls::HallowHttpClient,
    queue_url: &str,
    region: &str,
    form_body: &str,
    creds: Option<&(String, String, Option<String>)>,
) -> Option<String> {
    let uri: http::Uri = queue_url.parse().ok()?;
    let host = uri.authority()?.as_str();
    let path = uri.path();
    let amz_date = format_amz_date_now();
    let mut req_b = Request::builder()
        .method(Method::POST)
        .uri(queue_url)
        .header("content-type", "application/x-www-form-urlencoded")
        .header("host", host)
        .header("x-amz-date", &amz_date);

    if let Some((ak, sk, tok)) = creds {
        let auth = aws_sigv4_authorization(
            "POST",
            path,
            host,
            &amz_date,
            region,
            "sqs",
            form_body.as_bytes(),
            ak,
            sk,
        );
        req_b = req_b.header("authorization", auth);
        if let Some(session_tok) = tok {
            req_b = req_b.header("x-amz-security-token", session_tok);
        }
    }

    let req = req_b
        .body(Full::new(Bytes::from(form_body.to_owned())))
        .ok()?;
    let resp = timeout(API_TIMEOUT, client.request(req)).await.ok()?.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let bytes = read_body(resp, MAX_SQS_RESPONSE_BYTES, API_TIMEOUT).await?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// Read one file and pass on its logs. Returns whether all of them arrived.
async fn take_s3_object(
    cfg: &S3SqsSourceConfig,
    (bucket, key): (&str, &str),
    sink: &Arc<dyn SourceSink>,
    metrics: &Arc<SourceMetrics>,
    stop: &mut StreamStop,
) -> bool {
    let max = cfg.max_object_bytes.max(4096);
    let read = async {
        let store = build_s3_reader(cfg, bucket)?;
        let path = ObjPath::parse(key).map_err(|e| e.to_string())?;
        let found = store.get(&path).await.map_err(|e| e.to_string())?;
        let size = found.meta.size;
        if size > max as u64 {
            return Err(format!(
                "it has {size} bytes, and max_object_bytes is {max}"
            ));
        }
        let raw = found.bytes().await.map_err(|e| e.to_string())?;
        let batches = decode_s3_object_logs(key, &raw, &cfg.default_service, max);
        batches
            .ok_or_else(|| "it is damaged, or unpacked it is larger than max_object_bytes".into())
    };
    let batches = match read.await {
        Ok(batches) => batches,
        Err(error) => {
            let fields = [("bucket", bucket), ("key", key), ("error", &*error)];
            S3_SQS_LOG.emit(LogLevel::Error, "s3_sqs_file_not_read", &fields);
            return false;
        }
    };
    let events = &metrics.s3_sqs_events;
    for (otlp, n) in batches {
        if !send_logs_blocking_until_shutdown(otlp, n, "s3_sqs", sink, metrics, events, stop).await
        {
            return false;
        }
    }
    true
}

/// Spawn the AWS S3 + SQS event-driven puller (`CloudTrail`, VPC Flow Logs, ALB, NDJSON).
///
/// # Errors
/// Returns `std::io::Error` on invalid queue URL or TLS config error.
pub fn spawn_s3_sqs_source(
    cfg: &S3SqsSourceConfig,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<S3SqsSourceHandle> {
    if !cfg.enabled {
        return Ok(S3SqsSourceHandle { task: None });
    }
    if cfg.sqs_queue_url.trim().is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "sources.s3_sqs.sqs_queue_url must be non-empty when enabled",
        ));
    }
    let client = crate::tls::build_http_client(&cfg.tls, false)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
    let cfg = cfg.clone();

    let task = tokio::spawn(async move {
        let poll_dur = Duration::from_millis(cfg.poll_interval_ms.clamp(20, 30_000));
        let max_msgs = cfg.max_messages_per_poll.clamp(1, 10);
        let recv_form = format!(
            "Action=ReceiveMessage&MaxNumberOfMessages={max_msgs}&WaitTimeSeconds=1&Version=2012-11-05"
        );
        let mut stop = StreamStop::new(&shutdown_rx);

        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            let msgs =
                match sqs_form_post(&client, &cfg.sqs_queue_url, &cfg.region, &recv_form).await {
                    Some(xml) => parse_sqs_receive_xml(&xml),
                    None => Vec::new(),
                };

            if msgs.is_empty() {
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    () = tokio::time::sleep(poll_dur) => continue,
                }
            }

            for (receipt_handle, body) in msgs {
                let objs = match parse_s3_message(body.as_bytes()) {
                    S3Message::Objects(objects) => objects,
                    S3Message::Test => Vec::new(),
                    S3Message::Unknown => {
                        S3_SQS_LOG.emit(LogLevel::Error, "s3_sqs_message_unknown", &[]);
                        continue;
                    }
                };
                let mut all_ok = true;
                for (bucket, key) in objs {
                    let parts = (bucket.as_str(), key.as_str());
                    all_ok &= take_s3_object(&cfg, parts, &sink, &metrics, &mut stop).await;
                }
                // (what stays in the queue comes again, and the queue can put it aside then)
                if all_ok {
                    let del_form = format!(
                        "Action=DeleteMessage&ReceiptHandle={}&Version=2012-11-05",
                        percent_encode_form(&receipt_handle)
                    );
                    let _ =
                        sqs_form_post(&client, &cfg.sqs_queue_url, &cfg.region, &del_form).await;
                }
            }
        }
    });

    Ok(S3SqsSourceHandle { task: Some(task) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use http::{Response, StatusCode};
    use http_body_util::BodyExt as _;
    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
    use std::convert::Infallible;
    use std::io::Write;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::{TcpListener, TcpStream};

    #[derive(Default)]
    struct CaptureSink {
        logs: Mutex<Vec<Bytes>>,
    }

    impl SourceSink for CaptureSink {
        fn send_logs(&self, otlp_payload: Bytes) -> bool {
            self.logs.lock().unwrap().push(otlp_payload);
            true
        }
        fn send_metrics(&self, _otlp_payload: Bytes) -> bool {
            true
        }
    }

    fn write_zigzag(val: i64, out: &mut Vec<u8>) {
        let mut zz = ((val << 1) ^ (val >> 63)).cast_unsigned();
        while zz >= 0x80 {
            out.push(u8::try_from(zz & 0x7F).unwrap() | 0x80);
            zz >>= 7;
        }
        out.push(u8::try_from(zz).unwrap());
    }

    fn build_record_batch_v2(
        base_offset: i64,
        compression: i16,
        records: &[(&[u8], &[u8])],
    ) -> Vec<u8> {
        let mut recs_raw = Vec::new();
        for (idx, &(k, v)) in records.iter().enumerate() {
            let mut rec = Vec::new();
            rec.push(0); // attributes
            write_zigzag(i64::try_from(idx).unwrap() * 10, &mut rec); // ts delta
            write_zigzag(i64::try_from(idx).unwrap(), &mut rec); // offset delta
            if k.is_empty() {
                write_zigzag(-1, &mut rec);
            } else {
                write_zigzag(i64::try_from(k.len()).unwrap(), &mut rec);
                rec.extend_from_slice(k);
            }
            write_zigzag(i64::try_from(v.len()).unwrap(), &mut rec);
            rec.extend_from_slice(v);
            write_zigzag(0, &mut rec); // 0 headers
            write_zigzag(i64::try_from(rec.len()).unwrap(), &mut recs_raw);
            recs_raw.extend_from_slice(&rec);
        }
        let body_recs = match compression {
            1 => {
                let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
                gz.write_all(&recs_raw).unwrap();
                gz.finish().unwrap()
            }
            4 => zstd::bulk::compress(&recs_raw, 1).unwrap(),
            _ => recs_raw,
        };
        let mut inner = Vec::new();
        inner.extend_from_slice(&0i32.to_be_bytes()); // partitionLeaderEpoch
        inner.push(2); // magic = 2
        inner.extend_from_slice(&0i32.to_be_bytes()); // crc
        inner.extend_from_slice(&compression.to_be_bytes());
        let last_delta = i32::try_from(records.len().saturating_sub(1)).unwrap();
        inner.extend_from_slice(&last_delta.to_be_bytes());
        inner.extend_from_slice(&1_700_000_000_000i64.to_be_bytes()); // baseTimestamp
        inner.extend_from_slice(&1_700_000_000_000i64.to_be_bytes()); // maxTimestamp
        inner.extend_from_slice(&(-1i64).to_be_bytes()); // producerId
        inner.extend_from_slice(&(-1i16).to_be_bytes()); // producerEpoch
        inner.extend_from_slice(&(-1i32).to_be_bytes()); // baseSequence
        inner.extend_from_slice(&i32::try_from(records.len()).unwrap().to_be_bytes());
        inner.extend_from_slice(&body_recs);

        let mut out = Vec::with_capacity(12 + inner.len());
        out.extend_from_slice(&base_offset.to_be_bytes());
        out.extend_from_slice(&i32::try_from(inner.len()).unwrap().to_be_bytes());
        out.extend_from_slice(&inner);
        out
    }

    #[tokio::test]
    async fn a_kafka_source_that_is_off_has_no_task_and_one_without_brokers_is_an_error() {
        let start = |enabled, sasl_mechanism: &str| {
            let cfg = KafkaSourceConfig {
                enabled,
                sasl_mechanism: sasl_mechanism.to_owned(),
                topics: vec!["t".to_owned()],
                ..Default::default()
            };
            let (_tx, rx) = watch::channel(false);
            spawn_kafka_source(&cfg, Arc::new(CaptureSink::default()), Arc::default(), rx)
        };
        assert!(start(false, "").unwrap().task.is_none());
        assert!(start(true, "").is_err());
        assert!(start(true, "GSSAPI").is_err());
    }

    #[test]
    fn kafka_record_batch_v2_decodes_all_codecs() {
        let batches = [
            build_record_batch_v2(0, 0, &[(b"k1", b"plain-msg")]),
            build_record_batch_v2(1, 1, &[(b"", b"gzip-msg")]),
            build_record_batch_v2(2, 4, &[(b"k3", b"zstd-msg")]),
        ];
        let mut enc = OtlpLogBatchEncoder::new("t");
        let decoded = decode_kafka_record_batches(&batches.concat(), "t", 0, "d", &mut enc);
        assert_eq!(decoded, (3, Some(3)));
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn live_s3_sqs_puller_decodes_cloudtrail_vpc_flow_ndjson_and_deletes_sqs_msg() {
        // Prepare local object-store directory with gzipped CloudTrail + gzipped VPC Flow + NDJSON
        let dir = std::env::temp_dir().join(format!("hallow-s3sqs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("logs")).unwrap();

        let ct_json = br#"{"Records":[{"eventName":"ConsoleLogin","eventSource":"signin.amazonaws.com","awsRegion":"us-east-1","sourceIPAddress":"198.51.100.7"}]}"#;
        let mut gz1 = GzEncoder::new(Vec::new(), Compression::fast());
        gz1.write_all(ct_json).unwrap();
        std::fs::write(dir.join("logs/ct.json.gz"), gz1.finish().unwrap()).unwrap();

        let vpc_txt = b"version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status\n2 111122223333 eni-1 10.0.0.5 198.51.100.9 54321 443 6 10 2048 1700000000 1700000060 REJECT OK\n";
        let mut gz2 = GzEncoder::new(Vec::new(), Compression::fast());
        gz2.write_all(vpc_txt).unwrap();
        std::fs::write(dir.join("logs/vpc.log.gz"), gz2.finish().unwrap()).unwrap();

        std::fs::write(dir.join("logs/app.ndjson"), b"{\"a\":1}\n{\"a\":2}\n").unwrap();
        std::fs::write(dir.join("logs/cut.gz"), b"\x1f\x8b\x08cut").unwrap();
        std::fs::write(dir.join("logs/large.log"), "a line\n".repeat(1_000)).unwrap();

        // Spawn mock SQS HTTP endpoint returning 1 S3 notification covering all 3 objects, then tracking DeleteMessage
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sqs_addr = listener.local_addr().unwrap();
        let deletes = Arc::new(AtomicUsize::new(0));
        let served = Arc::new(AtomicUsize::new(0));
        let deletes_c = Arc::clone(&deletes);
        let served_c = Arc::clone(&served);
        let sqs_srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let del = Arc::clone(&deletes_c);
                let srv = Arc::clone(&served_c);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let del = Arc::clone(&del);
                        let srv = Arc::clone(&srv);
                        async move {
                            let body_bytes = req
                                .into_body()
                                .collect()
                                .await
                                .map(http_body_util::Collected::to_bytes)
                                .unwrap_or_default();
                            let body_s = String::from_utf8_lossy(&body_bytes);
                            let resp_xml = if body_s.contains("Action=DeleteMessage") {
                                del.fetch_add(1, Ordering::Relaxed);
                                "<DeleteMessageResponse/>".to_owned()
                            } else if srv.fetch_add(1, Ordering::Relaxed) == 0 {
                                let notif = r#"{"Records":[{"s3":{"bucket":{"name":"test-bkt"},"object":{"key":"logs%2Fct.json.gz"}}},{"s3":{"bucket":{"name":"test-bkt"},"object":{"key":"logs/vpc.log.gz"}}},{"s3":{"bucket":{"name":"test-bkt"},"object":{"key":"logs/app.ndjson"}}}]}"#;
                                let escaped = notif.replace('"', "&quot;");
                                // A file that cannot be read stays in the queue.
                                let cut = r#"{"detail":{"bucket":{"name":"b"},"object":{"key":"logs/cut.gz"}}}"#;
                                // (and so does one that is too large)
                                let large =
                                    cut.replace("cut.gz", "large.log").replace('"', "&quot;");
                                let cut = cut.replace('"', "&quot;");
                                format!(
                                    "<ReceiveMessageResponse><ReceiveMessageResult><Message><ReceiptHandle>rh-cut</ReceiptHandle><Body>{cut}</Body></Message><Message><ReceiptHandle>rh-large</ReceiptHandle><Body>{large}</Body></Message><Message><ReceiptHandle>rh-123</ReceiptHandle><Body>{escaped}</Body></Message></ReceiveMessageResult></ReceiveMessageResponse>"
                                )
                            } else {
                                "<ReceiveMessageResponse><ReceiveMessageResult/></ReceiveMessageResponse>"
                                    .to_owned()
                            };
                            let mut r = Response::new(Full::new(Bytes::from(resp_xml)));
                            *r.status_mut() = StatusCode::OK;
                            Ok::<_, Infallible>(r)
                        }
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let sink = Arc::new(CaptureSink::default());
        let metrics = Arc::new(SourceMetrics::default());
        let (tx, rx) = watch::channel(false);

        assert!(
            spawn_s3_sqs_source(
                &S3SqsSourceConfig::default(),
                Arc::clone(&sink) as Arc<dyn SourceSink>,
                Arc::clone(&metrics),
                rx.clone(),
            )
            .unwrap()
            .task
            .is_none()
        );
        assert!(
            spawn_s3_sqs_source(
                &S3SqsSourceConfig {
                    enabled: true,
                    ..Default::default()
                },
                Arc::clone(&sink) as Arc<dyn SourceSink>,
                Arc::clone(&metrics),
                rx.clone(),
            )
            .is_err()
        );

        let handle = spawn_s3_sqs_source(
            &S3SqsSourceConfig {
                enabled: true,
                sqs_queue_url: format!("http://{sqs_addr}/123456789012/test-q"),
                s3_endpoint_override: format!("file://{}", dir.display()),
                max_object_bytes: 4096,
                poll_interval_ms: 25,
                ..Default::default()
            },
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx,
        )
        .unwrap();

        wait_until(
            || {
                metrics.s3_sqs_events.load(Ordering::Relaxed) >= 4
                    && deletes.load(Ordering::Relaxed) >= 1
            },
            Duration::from_secs(3),
        )
        .await;
        let _ = tx.send(true);
        handle.join().await;
        sqs_srv.abort();
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(metrics.s3_sqs_events.load(Ordering::Relaxed), 4);
        assert_eq!(deletes.load(Ordering::Relaxed), 1);

        // Verify SigV4 signing produces deterministic RFC-compliant AWS4-HMAC-SHA256 header
        let auth = aws_sigv4_authorization(
            "POST",
            "/q",
            "sqs.us-east-1.amazonaws.com",
            "20261223T000000Z",
            "us-east-1",
            "sqs",
            b"Action=ReceiveMessage",
            "TEST_ACCESS_ID",
            "TEST_SECRET_VAL",
        );
        assert!(auth.starts_with(
            "AWS4-HMAC-SHA256 Credential=TEST_ACCESS_ID/20261223/us-east-1/sqs/aws4_request"
        ));
        assert!(auth.contains("Signature="));
        assert_eq!(percent_decode_s3_key("a+b%2Fc%ZZ"), "a b/c%ZZ");
    }

    #[test]
    fn a_message_about_s3_is_read_however_it_came() {
        let from_s3 = r#"{"Records":[{"s3":{"bucket":{"name":"b"},"object":{"key":"a%2Fb+c"}}},{"s3":{"bucket":{"name":"b"},"object":{"key":"d"}}}]}"#;
        let object = |key: &str| ("b".to_owned(), key.to_owned());
        let both = S3Message::Objects(vec![object("a/b c"), object("d")]);
        assert_eq!(parse_s3_message(from_s3.as_bytes()), both);
        let from_sns = serde_json::json!({ "Type": "Notification", "Message": from_s3 });
        assert_eq!(parse_s3_message(from_sns.to_string().as_bytes()), both);
        let from_event_bridge = r#"{"detail-type":"Object Created","detail":{"bucket":{"name":"b"},"object":{"key":"a+b"}}}"#;
        let one = S3Message::Objects(vec![object("a+b")]);
        assert_eq!(parse_s3_message(from_event_bridge.as_bytes()), one);
        let test = br#"{"Service":"Amazon S3","Event":"s3:TestEvent","Bucket":"b"}"#;
        assert_eq!(parse_s3_message(test), S3Message::Test);
        for unknown in [
            "",
            "nonsense",
            "{}",
            "[]",
            r#"{"Records":[]}"#,
            r#"{"Message":"hi"}"#,
        ] {
            assert_eq!(
                parse_s3_message(unknown.as_bytes()),
                S3Message::Unknown,
                "{unknown}"
            );
        }
    }

    async fn wait_until<F: Fn() -> bool>(cond: F, timeout: Duration) {
        let deadline = tokio::time::Instant::now() + timeout;
        while !cond() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn streaming_edge_cases_non_multiline_s3_builder_sigv4_and_kafka_malformed() {
        // 1. Kafka RecordBatch v2 edge cases (magic!=2, unknown codec, bad gzip/zstd, short buf)
        let mut enc = OtlpLogBatchEncoder::new("t");
        let mut bad_magic = build_record_batch_v2(0, 0, &[(b"k", b"v")]);
        bad_magic[16] = 1; // old magic=1 skipped cleanly
        assert_eq!(
            decode_kafka_record_batches(&bad_magic, "t", 0, "d", &mut enc).0,
            0
        );
        let mut bad_codec = build_record_batch_v2(0, 0, &[(b"k", b"v")]);
        bad_codec[22] = 7; // unknown codec skipped cleanly
        assert_eq!(
            decode_kafka_record_batches(&bad_codec, "t", 0, "d", &mut enc).0,
            0
        );
        let mut bad_gz = build_record_batch_v2(0, 0, &[(b"k", b"v")]);
        bad_gz[22] = 1; // claims gzip on raw bytes -> skipped cleanly
        assert_eq!(
            decode_kafka_record_batches(&bad_gz, "t", 0, "d", &mut enc).0,
            0
        );
        let mut bad_zstd = build_record_batch_v2(0, 0, &[(b"k", b"v")]);
        bad_zstd[22] = 4; // claims zstd on raw bytes -> skipped cleanly
        assert_eq!(
            decode_kafka_record_batches(&bad_zstd, "t", 0, "d", &mut enc).0,
            0
        );
        assert_eq!(
            decode_kafka_record_batches(b"tiny", "t", 0, "d", &mut enc).0,
            0
        );
        assert!(read_zigzag_varint(&[0x80; 10], &mut 0).is_none());

        // 2. S3 reader S3-endpoint builder + SigV4 signed SQS request + VPC ACCEPT + empty object
        let s3_cfg = S3SqsSourceConfig {
            region: "us-west-2".to_owned(),
            s3_endpoint_override: "http://127.0.0.1:9000".to_owned(),
            allow_http: true,
            ..Default::default()
        };
        assert!(build_s3_reader(&s3_cfg, "demo-bucket").is_ok());
        assert_eq!(
            decode_s3_object_logs("empty.log", b"   ", "s", 1024),
            Some(vec![])
        );
        assert!(decode_s3_object_logs("cut.gz", b"\x1f\x8b\x08cut", "s", 1024).is_none());
        let lines = "a line\n".repeat(10_000);
        let batches = decode_s3_object_logs("app.log", lines.as_bytes(), "s", 1024).unwrap();
        let counts: Vec<usize> = batches.iter().map(|(_, count)| *count).collect();
        assert_eq!(counts, [4096, 4096, 1808]);
        let trail = br#"{"Records":[{"eventTime":"2026-12-25T10:15:30Z","eventName":"X"}]}"#;
        let (otlp, _) = &decode_s3_object_logs("ct.json", trail, "s", 1024).unwrap()[0];
        let log = crate::destinations::extract_otlp_logs(otlp).remove(0);
        assert_eq!(log.timestamp_ns, 1_798_193_730_000_000_000);
        let vpc_ok = b"version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status\n2 111122223333 eni-1 10.0.0.1 10.0.0.2 123 443 6 1 64 1700000000 1700000001 ACCEPT OK\nshort line\n";
        assert_eq!(
            decode_s3_object_logs("vpc.log", vpc_ok, "s", 4096).unwrap()[0].1,
            1
        );
        // A line without traffic, and one of a ping.
        let vpc_gaps = b"version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status\n2 111122223333 eni-1 - - - - - - - 1700000000 1700000060 - NODATA\n2 111122223333 eni-1 10.0.0.1 10.0.0.2 - - 1 4 336 1700000000 1700000060 ACCEPT OK\n";
        let (batch, count) = decode_s3_object_logs("vpc.log", vpc_gaps, "s", 4096)
            .unwrap()
            .remove(0);
        assert_eq!(count, 2);
        for log in crate::destinations::extract_otlp_logs(&batch) {
            let body: serde_json::Value = serde_json::from_str(&log.body).unwrap();
            assert!(body["src_port"].is_null(), "{body}");
        }
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
        assert_eq!(percent_encode_form("a+b/c=1"), "a%2Bb%2Fc%3D1");
        assert!(parse_sqs_receive_xml("<Message>unclosed").is_empty());

        // Exercise SigV4 header + session token branch over live loopback HTTP
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let saw_auth = Arc::new(AtomicUsize::new(0));
        let saw_c = Arc::clone(&saw_auth);
        let srv = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let saw = Arc::clone(&saw_c);
                    async move {
                        if req.headers().contains_key("authorization")
                            && req.headers().contains_key("x-amz-security-token")
                        {
                            saw.fetch_add(1, Ordering::Relaxed);
                        }
                        let mut r = Response::new(Full::new(Bytes::from_static(b"<ok/>")));
                        *r.status_mut() = StatusCode::OK;
                        Ok::<_, Infallible>(r)
                    }
                });
                let _ = AutoServerBuilder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            }
        });
        let cli = crate::tls::build_http_client(&ClientTlsConfig::default(), false).unwrap();
        let creds = (
            "DEMO_ID".to_owned(),
            "DEMO_SECRET".to_owned(),
            Some("DEMO_SESSION".to_owned()),
        );
        let body = sqs_form_post_with_creds(
            &cli,
            &format!("http://{addr}/q"),
            "us-east-1",
            "Action=ReceiveMessage",
            Some(&creds),
        )
        .await;
        assert_eq!(body.as_deref(), Some("<ok/>"));
        assert_eq!(saw_auth.load(Ordering::Relaxed), 1);
        srv.abort();

        // 4. Kafka RPC / SASL error & TLS error paths
        let k_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let k_addr = k_listener.local_addr().unwrap();
        let reject_srv = tokio::spawn(async move {
            if let Ok((mut s, _)) = k_listener.accept().await {
                let mut lb = [0u8; 4];
                if s.read_exact(&mut lb).await.is_ok() {
                    let n = usize::try_from(i32::from_be_bytes(lb)).unwrap_or(0);
                    let mut req = vec![0u8; n];
                    let _ = s.read_exact(&mut req).await;
                    let corr = i32::from_be_bytes([req[4], req[5], req[6], req[7]]);
                    // Reply with SaslHandshake error code 33 (unsupported mechanism)
                    let mut resp = Vec::new();
                    resp.extend_from_slice(&6i32.to_be_bytes());
                    resp.extend_from_slice(&corr.to_be_bytes());
                    resp.extend_from_slice(&33i16.to_be_bytes());
                    let _ = s.write_all(&resp).await;
                }
            }
        });
        let mut ks = TcpStream::connect(k_addr).await.unwrap();
        let mut corr = 0;
        assert!(
            crate::kafka_auth::authenticate_kafka_sasl(
                &mut ks,
                "c",
                crate::kafka_auth::SaslMechanism::Plain,
                "u",
                "p",
                &mut corr
            )
            .await
            .is_err()
        );
        reject_srv.abort();
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn kafka_confluent_avro_registry_decode_and_errors() {
        let srv_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let reg_addr = srv_listener.local_addr().unwrap();
        let reg_srv = tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((stream, _)) = srv_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let io = hyper_util::rt::TokioIo::new(stream);
                    let svc = hyper::service::service_fn(
                        |req: Request<hyper::body::Incoming>| async move {
                            if req.uri().path() == "/schemas/ids/11" {
                                let body = r#"{"schema":"{\"type\":\"record\",\"name\":\"R\",\"fields\":[{\"name\":\"msg\",\"type\":\"string\"}]}"}"#;
                                Ok::<_, std::convert::Infallible>(
                                    http::Response::builder()
                                        .status(200)
                                        .body(Full::new(Bytes::from(body)))
                                        .unwrap(),
                                )
                            } else {
                                Ok(http::Response::builder()
                                    .status(404)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap())
                            }
                        },
                    );
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, svc)
                        .await;
                });
            }
        });

        let client = crate::tls::build_http_client(&ClientTlsConfig::default(), false).unwrap();
        let cache =
            crate::avro::SchemaRegistryCache::new(&format!("http://{reg_addr}"), client, 16, None);

        // Build 3 Confluent records in one RecordBatch v2: valid id=11, bad Avro body id=11, unknown id=99
        let mut valid_val = vec![0x00, 0x00, 0x00, 0x00, 11, 0x04];
        valid_val.extend_from_slice(b"hi");
        let bad_avro_val = vec![0x00, 0x00, 0x00, 0x00, 11, 0x7E]; // length 63 truncated
        let missing_id_val = vec![0x00, 0x00, 0x00, 0x00, 99, 0x00];

        let logs = vec![crate::destinations::ExtractedLog {
            timestamp_ns: 1_700_000_000_000_000_000,
            severity_number: 9,
            severity_text: "INFO".to_owned(),
            service_name: "k1".to_owned(),
            body: String::from_utf8_lossy(&valid_val).into_owned(),
            ..Default::default()
        }];
        // Manually pack binary RecordBatch v2 with our exact raw Confluent payloads
        let mut recs = Vec::new();
        for (idx, payload) in [
            valid_val.as_slice(),
            bad_avro_val.as_slice(),
            missing_id_val.as_slice(),
        ]
        .iter()
        .enumerate()
        {
            let mut rec = vec![
                0,                              // attributes
                0,                              // ts delta = 0
                u8::try_from(idx * 2).unwrap(), // zigzag offset delta
                1,                              // key_len = -1 (zigzag 1)
                u8::try_from(payload.len() * 2).unwrap(),
            ];
            rec.extend_from_slice(payload);
            rec.push(0); // 0 headers
            recs.push(u8::try_from(rec.len() * 2).unwrap());
            recs.extend_from_slice(&rec);
        }
        let mut batch = Vec::new();
        batch.extend_from_slice(&0i64.to_be_bytes());
        let batch_len = i32::try_from(49 + recs.len()).unwrap();
        batch.extend_from_slice(&batch_len.to_be_bytes());
        batch.extend_from_slice(&0i32.to_be_bytes()); // leader epoch
        batch.push(2); // magic
        batch.extend_from_slice(&0i32.to_be_bytes()); // crc
        batch.extend_from_slice(&0i16.to_be_bytes()); // attributes (uncompressed)
        batch.extend_from_slice(&2i32.to_be_bytes()); // last_offset_delta
        batch.extend_from_slice(&1_700_000_000_000i64.to_be_bytes());
        batch.extend_from_slice(&1_700_000_000_000i64.to_be_bytes());
        batch.extend_from_slice(&(-1i64).to_be_bytes());
        batch.extend_from_slice(&(-1i16).to_be_bytes());
        batch.extend_from_slice(&(-1i32).to_be_bytes());
        batch.extend_from_slice(&3i32.to_be_bytes());
        batch.extend_from_slice(&recs);
        let _ = logs;

        let metrics = SourceMetrics::default();
        let mut vals = Vec::new();
        let scanned = scan_kafka_records(&batch, |rec| vals.push(rec.val.to_vec()));
        assert_eq!((vals.len(), scanned), (3, (Some(3), 0)));
        let json = kafka_avro_json(&vals[0], &cache, &metrics).await;
        assert_eq!(json.as_deref(), Some(r#"{"msg":"hi"}"#));
        for val in &vals[1..] {
            assert_eq!(kafka_avro_json(val, &cache, &metrics).await, None);
        }
        assert_eq!(metrics.rejected_bad_payload.load(Ordering::Relaxed), 2);
        reg_srv.abort();
    }

    #[test]
    fn the_offset_after_the_last_one_does_not_overflow() {
        let rec = [0u8, 0, 0, 1, 2, b'x', 0]; // attr=0, ts_delta=0, off_delta=0, key=-1, val="x", 0 hdrs
        let mut recs = Vec::new();
        recs.push(u8::try_from(rec.len() * 2).unwrap());
        recs.extend_from_slice(&rec);
        let mut batch = Vec::new();
        batch.extend_from_slice(&i64::MAX.to_be_bytes());
        batch.extend_from_slice(&i32::try_from(49 + recs.len()).unwrap().to_be_bytes());
        batch.extend_from_slice(&0i32.to_be_bytes()); // leader epoch
        batch.push(2); // magic
        batch.extend_from_slice(&0i32.to_be_bytes()); // crc
        batch.extend_from_slice(&0i16.to_be_bytes()); // attributes
        batch.extend_from_slice(&0i32.to_be_bytes()); // last_offset_delta
        batch.extend_from_slice(&1_700_000_000_000i64.to_be_bytes());
        batch.extend_from_slice(&1_700_000_000_000i64.to_be_bytes());
        batch.extend_from_slice(&(-1i64).to_be_bytes());
        batch.extend_from_slice(&(-1i16).to_be_bytes());
        batch.extend_from_slice(&(-1i32).to_be_bytes());
        batch.extend_from_slice(&1i32.to_be_bytes());
        batch.extend_from_slice(&recs);

        let mut enc = OtlpLogBatchEncoder::new("hallow.source.kafka");
        let (cnt, next_off) = decode_kafka_record_batches(&batch, "t", 0, "kafka", &mut enc);
        assert_eq!(cnt, 1);
        assert_eq!(next_off, Some(i64::MAX));
    }

    #[test]
    fn kafka_record_batch_v2_decodes_both_raw_snappy_and_xerial_framed_snappy() {
        // Minimal valid single-record payload inside RecordBatch v2.
        let mut recs = Vec::new();
        let mut rec = vec![0u8, 0, 0, 1, 12]; // attrs, ts_delta, off_delta, key_len=-1, val_len=6
        rec.extend_from_slice(b"snappy");
        rec.push(0); // headers = 0
        let rlen_zz = u8::try_from(rec.len() << 1).unwrap();
        recs.push(rlen_zz);
        recs.extend_from_slice(&rec);

        // Encode uncompressed literal-only raw Snappy block: varint(len) + literal tag + bytes.
        let mut raw_snappy = Vec::new();
        raw_snappy.push(u8::try_from(recs.len()).unwrap());
        raw_snappy.push(u8::try_from((recs.len() - 1) << 2).unwrap());
        raw_snappy.extend_from_slice(&recs);

        // Build Xerial-framed Snappy wrapper (`\x82SNAPPY\x00` + version 1 + compat 1 + chunk).
        let mut xerial = Vec::new();
        xerial.extend_from_slice(XERIAL_SNAPPY_MAGIC);
        xerial.extend_from_slice(&1u32.to_be_bytes());
        xerial.extend_from_slice(&1u32.to_be_bytes());
        xerial.extend_from_slice(&u32::try_from(raw_snappy.len()).unwrap().to_be_bytes());
        xerial.extend_from_slice(&raw_snappy);

        for compressed in [&raw_snappy, &xerial] {
            let mut batch = Vec::new();
            batch.extend_from_slice(&42i64.to_be_bytes()); // base_offset
            batch.extend_from_slice(&i32::try_from(49 + compressed.len()).unwrap().to_be_bytes());
            batch.extend_from_slice(&0i32.to_be_bytes()); // leader epoch
            batch.push(2); // magic
            batch.extend_from_slice(&0i32.to_be_bytes()); // crc
            batch.extend_from_slice(&2i16.to_be_bytes()); // attributes = codec 2 (Snappy)
            batch.extend_from_slice(&0i32.to_be_bytes()); // last_offset_delta
            batch.extend_from_slice(&1_700_000_000_000i64.to_be_bytes());
            batch.extend_from_slice(&1_700_000_000_000i64.to_be_bytes());
            batch.extend_from_slice(&(-1i64).to_be_bytes());
            batch.extend_from_slice(&(-1i16).to_be_bytes());
            batch.extend_from_slice(&(-1i32).to_be_bytes());
            batch.extend_from_slice(&1i32.to_be_bytes());
            batch.extend_from_slice(compressed);

            let mut parsed = Vec::new();
            let scanned = scan_kafka_records(&batch, |rec| {
                parsed.push((rec.offset, rec.val.to_vec()));
            });
            assert_eq!(parsed, [(42, b"snappy".to_vec())]);
            assert_eq!(scanned, (Some(43), 0));
        }

        // Truncated/corrupt Xerial headers error cleanly without panicking.
        let mut bad_xerial = XERIAL_SNAPPY_MAGIC.to_vec();
        bad_xerial.extend_from_slice(&[0u8; 8]);
        bad_xerial.extend_from_slice(&[0, 0]); // truncated 2-byte chunk len
        assert!(decompress_kafka_snappy(&bad_xerial, 1024).is_err());

        let mut bad_len = XERIAL_SNAPPY_MAGIC.to_vec();
        bad_len.extend_from_slice(&[0u8; 8]);
        bad_len.extend_from_slice(&999u32.to_be_bytes()); // out-of-bounds len
        assert!(decompress_kafka_snappy(&bad_len, 1024).is_err());
    }

    #[test]
    fn kafka_source_sasl_config_builds_oauthbearer_and_aws_msk_iam() {
        let oauth_cfg = KafkaSourceConfig {
            sasl_mechanism: "OAUTHBEARER".to_owned(),
            sasl_password: "static-src-token".to_owned(),
            oauth_token_url: "https://idp.example.com/oauth2/token".to_owned(),
            oauth_client_id: "src-cid".to_owned(),
            oauth_scope: "kafka:read".to_owned(),
            ..Default::default()
        };
        let built_oauth = build_source_sasl_config(&oauth_cfg).unwrap().unwrap();
        assert_eq!(
            built_oauth.mechanism,
            crate::kafka_auth::SaslMechanism::OAuthBearer
        );
        assert_eq!(built_oauth.oauth_token.as_deref(), Some("static-src-token"));
        assert_eq!(
            built_oauth.oauth_token_url.as_deref(),
            Some("https://idp.example.com/oauth2/token")
        );
        assert_eq!(built_oauth.oauth_client_id.as_deref(), Some("src-cid"));
        assert_eq!(built_oauth.oauth_scope.as_deref(), Some("kafka:read"));

        let msk_cfg = KafkaSourceConfig {
            sasl_mechanism: "AWS_MSK_IAM".to_owned(),
            aws_region: "us-west-2".to_owned(),
            aws_role_arn: "arn:aws:iam::123456789012:role/msk-reader".to_owned(),
            ..Default::default()
        };
        let built_msk = build_source_sasl_config(&msk_cfg).unwrap().unwrap();
        assert_eq!(
            built_msk.mechanism,
            crate::kafka_auth::SaslMechanism::AwsMskIam
        );
        assert_eq!(built_msk.aws_region.as_deref(), Some("us-west-2"));
        assert_eq!(
            built_msk.aws_role_arn.as_deref(),
            Some("arn:aws:iam::123456789012:role/msk-reader")
        );

        let plain_none = KafkaSourceConfig::default();
        assert!(build_source_sasl_config(&plain_none).unwrap().is_none());
    }
}
