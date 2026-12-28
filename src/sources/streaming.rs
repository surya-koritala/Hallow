//! Pure-safe streaming pull sources (`#![forbid(unsafe_code)]`, 0 C deps, 0 new crates):
//!
//! 1. **Native Pure-Rust Kafka / Redpanda Consumer:** Direct Kafka TCP/TLS binary wire client
//!    (`SaslHandshake`, `SaslAuthenticate` PLAIN, `Metadata`, `ListOffsets`, `Fetch v4`,
//!    `OffsetCommit v2`) + `RecordBatch v2` decoder supporting uncompressed, `gzip`, and `zstd`
//!    record batches with zigzag varints.
//! 2. **AWS S3 + SQS Puller:** Pure-Rust AWS `SigV4` (`ring` HMAC-SHA256) SQS `ReceiveMessage` /
//!    `DeleteMessage` + `object_store` (`s3://` or `file://`) fetch + bounded gzip decompression +
//!    native **`CloudTrail` JSON**, **VPC Flow Logs**, **ALB / `GuardDuty`**, and **NDJSON** decoders.

use crate::config::ClientTlsConfig;
use crate::sources::{
    API_TIMEOUT, OtlpLogBatchEncoder, SourceMetrics, SourceSink, decompress_http_body, mini_json,
    resolve_secret,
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
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::timeout;

const MAX_KAFKA_FRAME: usize = 32 * 1024 * 1024;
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

trait KafkaIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> KafkaIo for T {}

fn kafka_push_str(buf: &mut Vec<u8>, s: &str) {
    let len = i16::try_from(s.len()).unwrap_or(i16::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(s.as_bytes());
}

#[cfg(test)]
fn kafka_push_bytes(buf: &mut Vec<u8>, b: &[u8]) {
    let len = i32::try_from(b.len()).unwrap_or(i32::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(b);
}

fn kafka_build_request(
    api_key: i16,
    api_version: i16,
    corr_id: i32,
    client_id: &str,
    body: &[u8],
) -> Vec<u8> {
    let mut frame = Vec::with_capacity(14 + client_id.len() + body.len());
    frame.extend_from_slice(&0i32.to_be_bytes()); // placeholder length
    frame.extend_from_slice(&api_key.to_be_bytes());
    frame.extend_from_slice(&api_version.to_be_bytes());
    frame.extend_from_slice(&corr_id.to_be_bytes());
    kafka_push_str(&mut frame, client_id);
    frame.extend_from_slice(body);
    let payload_len = i32::try_from(frame.len() - 4).unwrap_or(0);
    frame[0..4].copy_from_slice(&payload_len.to_be_bytes());
    frame
}

async fn kafka_rpc<S: KafkaIo + ?Sized>(
    stream: &mut S,
    api_key: i16,
    api_version: i16,
    corr_id: i32,
    client_id: &str,
    body: &[u8],
) -> std::io::Result<Vec<u8>> {
    let req = kafka_build_request(api_key, api_version, corr_id, client_id, body);
    stream.write_all(&req).await?;
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = usize::try_from(i32::from_be_bytes(len_buf)).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "negative kafka frame len")
    })?;
    if !(4..=MAX_KAFKA_FRAME).contains(&len) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid kafka response size",
        ));
    }
    let mut resp = vec![0u8; len];
    stream.read_exact(&mut resp).await?;
    let got_corr = i32::from_be_bytes([resp[0], resp[1], resp[2], resp[3]]);
    if got_corr != corr_id {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "kafka correlation id mismatch",
        ));
    }
    Ok(resp[4..].to_vec())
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

fn read_kafka_str<'a>(buf: &'a [u8], pos: &mut usize) -> Option<&'a str> {
    let len = read_be_i16(buf, pos)?;
    if len < 0 {
        return Some("");
    }
    let n = usize::try_from(len).ok()?;
    let s = buf.get(*pos..pos.checked_add(n)?)?;
    *pos += n;
    std::str::from_utf8(s).ok()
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

struct RawKafkaRecord {
    offset: i64,
    ts_ns: u64,
    key: Vec<u8>,
    val: Vec<u8>,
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

#[allow(clippy::too_many_lines)]
fn extract_kafka_batch_records(records_bytes: &[u8]) -> (Vec<RawKafkaRecord>, Option<i64>) {
    let mut pos = 0usize;
    let mut out = Vec::new();
    let mut max_offset: Option<i64> = None;

    while pos + 61 <= records_bytes.len() {
        let mut p = pos;
        let Some(base_offset) = read_be_i64(records_bytes, &mut p) else {
            break;
        };
        let Some(batch_len) = read_be_i32(records_bytes, &mut p) else {
            break;
        };
        let Ok(batch_len_u) = usize::try_from(batch_len) else {
            break;
        };
        let batch_end = pos.saturating_add(12).saturating_add(batch_len_u);
        if batch_len_u < 49 || batch_end > records_bytes.len() {
            break;
        }
        let _leader_epoch = read_be_i32(records_bytes, &mut p);
        let magic = records_bytes[p];
        p += 1;
        if magic != 2 {
            pos = batch_end;
            continue;
        }
        let _crc = read_be_i32(records_bytes, &mut p);
        let Some(attributes) = read_be_i16(records_bytes, &mut p) else {
            break;
        };
        let Some(last_offset_delta) = read_be_i32(records_bytes, &mut p) else {
            break;
        };
        let Some(base_ts_ms) = read_be_i64(records_bytes, &mut p) else {
            break;
        };
        let _max_ts_ms = read_be_i64(records_bytes, &mut p);
        let _prod_id = read_be_i64(records_bytes, &mut p);
        let _prod_epoch = read_be_i16(records_bytes, &mut p);
        let _base_seq = read_be_i32(records_bytes, &mut p);
        let Some(rec_count) = read_be_i32(records_bytes, &mut p) else {
            break;
        };

        let raw_recs = &records_bytes[p..batch_end];
        pos = batch_end;

        let decomp_buf;
        let recs_slice = match attributes & 0x07 {
            0 => raw_recs,
            1 => match decompress_http_body("gzip", raw_recs, MAX_KAFKA_FRAME) {
                Ok(b) => {
                    decomp_buf = b;
                    decomp_buf.as_slice()
                }
                Err(_) => continue,
            },
            2 => match decompress_kafka_snappy(raw_recs, MAX_KAFKA_FRAME) {
                Ok(b) => {
                    decomp_buf = b;
                    decomp_buf.as_slice()
                }
                Err(_) => continue,
            },
            4 => match decompress_http_body("zstd", raw_recs, MAX_KAFKA_FRAME) {
                Ok(b) => {
                    decomp_buf = b;
                    decomp_buf.as_slice()
                }
                Err(_) => continue,
            },
            _ => continue,
        };

        let mut rp = 0usize;
        let expected = usize::try_from(rec_count).unwrap_or(0);
        for _ in 0..expected {
            let Some(rec_len) = read_zigzag_varint(recs_slice, &mut rp) else {
                break;
            };
            let Ok(rec_len_u) = usize::try_from(rec_len) else {
                break;
            };
            let Some(rec_end) = rp.checked_add(rec_len_u).filter(|&e| e <= recs_slice.len()) else {
                break;
            };
            let mut r = rp;
            rp = rec_end;

            if r >= rec_end {
                continue;
            }
            r += 1; // record attributes byte
            let Some(ts_delta) = read_zigzag_varint(recs_slice, &mut r) else {
                continue;
            };
            let Some(off_delta) = read_zigzag_varint(recs_slice, &mut r) else {
                continue;
            };
            let Some(key_len) = read_zigzag_varint(recs_slice, &mut r) else {
                continue;
            };
            let key_bytes: &[u8] = if key_len >= 0 {
                let kl = usize::try_from(key_len).unwrap_or(0);
                let Some(kb) = recs_slice.get(r..r.saturating_add(kl)) else {
                    continue;
                };
                r += kl;
                kb
            } else {
                b""
            };
            let Some(val_len) = read_zigzag_varint(recs_slice, &mut r) else {
                continue;
            };
            let val_bytes: &[u8] = if val_len >= 0 {
                let vl = usize::try_from(val_len).unwrap_or(0);
                let Some(vb) = recs_slice.get(r..r.saturating_add(vl)) else {
                    continue;
                };
                vb
            } else {
                b""
            };
            let offset = base_offset.saturating_add(off_delta);
            let ts_ns = u64::try_from(base_ts_ms.saturating_add(ts_delta))
                .unwrap_or(0)
                .saturating_mul(1_000_000);
            out.push(RawKafkaRecord {
                offset,
                ts_ns,
                key: key_bytes.to_vec(),
                val: val_bytes.to_vec(),
            });
            let next_off = offset.saturating_add(1);
            max_offset = Some(max_offset.map_or(next_off, |m| m.max(next_off)));
        }

        let batch_next = base_offset
            .saturating_add(i64::from(last_offset_delta))
            .saturating_add(1);
        max_offset = Some(max_offset.map_or(batch_next, |m| m.max(batch_next)));
    }

    (out, max_offset)
}

fn push_kafka_otlp_record(
    svc: &str,
    topic: &str,
    part_str: &str,
    rec: &RawKafkaRecord,
    body: &[u8],
    enc: &mut OtlpLogBatchEncoder,
) {
    let off_str = rec.offset.to_string();
    let mut attrs: [(&[u8], &[u8]); 4] = [
        (b"kafka.topic", topic.as_bytes()),
        (b"kafka.partition", part_str.as_bytes()),
        (b"kafka.offset", off_str.as_bytes()),
        (b"", b""),
    ];
    let mut alen = 3usize;
    if !rec.key.is_empty() {
        attrs[3] = (b"kafka.key", &rec.key);
        alen = 4;
    }
    enc.push_record(svc.as_bytes(), rec.ts_ns, 9, b"INFO", body, &attrs[..alen]);
}

/// Decode one or more Kafka `RecordBatch v2` frames from `records_bytes`, supporting
/// uncompressed (`0`), `gzip` (`1`), and `zstd` (`4`) record compression.
/// Returns `(records_decoded, next_offset)`.
pub fn decode_kafka_record_batches(
    records_bytes: &[u8],
    topic: &str,
    partition: i32,
    default_service: &str,
    enc: &mut OtlpLogBatchEncoder,
) -> (usize, Option<i64>) {
    let svc = if topic.is_empty() {
        default_service
    } else {
        topic
    };
    let part_str = partition.to_string();
    let (records, max_offset) = extract_kafka_batch_records(records_bytes);
    for rec in &records {
        push_kafka_otlp_record(svc, topic, &part_str, rec, &rec.val, enc);
    }
    (records.len(), max_offset)
}

/// Decode one or more Kafka `RecordBatch v2` frames, additionally resolving Confluent
/// Schema Registry Avro payloads (`0x00` + 4-byte schema ID) into JSON when `registry` is set.
pub async fn decode_kafka_record_batches_with_registry(
    records_bytes: &[u8],
    topic: &str,
    partition: i32,
    default_service: &str,
    registry: Option<&crate::avro::SchemaRegistryCache>,
    metrics: Option<&SourceMetrics>,
    enc: &mut OtlpLogBatchEncoder,
) -> (usize, Option<i64>) {
    let Some(reg) = registry else {
        return decode_kafka_record_batches(records_bytes, topic, partition, default_service, enc);
    };
    let svc = if topic.is_empty() {
        default_service
    } else {
        topic
    };
    let part_str = partition.to_string();
    let (records, max_offset) = extract_kafka_batch_records(records_bytes);
    for rec in &records {
        let decoded_json: Option<String> = if let Some((schema_id, avro_body)) =
            crate::avro::parse_confluent_wire_header(&rec.val)
        {
            if let Ok(schema) = reg.fetch_schema(schema_id).await {
                if let Ok(json) = schema.decode_to_json(avro_body) {
                    Some(json)
                } else {
                    if let Some(m) = metrics {
                        m.rejected_bad_payload.fetch_add(1, Ordering::Relaxed);
                    }
                    None
                }
            } else {
                if let Some(m) = metrics {
                    m.rejected_bad_payload.fetch_add(1, Ordering::Relaxed);
                }
                None
            }
        } else {
            None
        };
        let final_body = decoded_json
            .as_deref()
            .map_or(rec.val.as_slice(), str::as_bytes);
        push_kafka_otlp_record(svc, topic, &part_str, rec, final_body, enc);
    }
    (records.len(), max_offset)
}

fn parse_kafka_metadata_partitions(resp: &[u8], p: &mut usize, topic_err: i16) -> Option<Vec<i32>> {
    let parts_n = read_be_i32(resp, p)?;
    if parts_n < 0 {
        return None;
    }
    let mut parts = Vec::new();
    for _ in 0..parts_n {
        let perr = read_be_i16(resp, p)?;
        let pid = read_be_i32(resp, p)?;
        let _leader = read_be_i32(resp, p)?;
        let rep_n = read_be_i32(resp, p)?;
        if rep_n < 0 {
            return None;
        }
        for _ in 0..rep_n {
            let _ = read_be_i32(resp, p)?;
        }
        let isr_n = read_be_i32(resp, p)?;
        if isr_n < 0 {
            return None;
        }
        for _ in 0..isr_n {
            let _ = read_be_i32(resp, p)?;
        }
        if topic_err == 0 && perr == 0 {
            parts.push(pid);
        }
    }
    Some(parts)
}

/// Parse a Kafka Metadata v1 response body (after the 4-byte correlation ID)
/// into `(topic_name, healthy_partition_ids)` entries without unbounded loops.
pub fn parse_kafka_metadata_response(resp: &[u8]) -> Vec<(String, Vec<i32>)> {
    let mut p = 0usize;
    let Some(brokers_n) = read_be_i32(resp, &mut p) else {
        return Vec::new();
    };
    if brokers_n < 0 {
        return Vec::new();
    }
    for _ in 0..brokers_n {
        if read_be_i32(resp, &mut p).is_none()
            || read_kafka_str(resp, &mut p).is_none()
            || read_be_i32(resp, &mut p).is_none()
            || read_kafka_str(resp, &mut p).is_none()
        {
            return Vec::new();
        }
    }
    if read_be_i32(resp, &mut p).is_none() {
        return Vec::new();
    }
    let Some(topics_n) = read_be_i32(resp, &mut p) else {
        return Vec::new();
    };
    if topics_n < 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    for _ in 0..topics_n {
        let Some(err) = read_be_i16(resp, &mut p) else {
            break;
        };
        let Some(name_str) = read_kafka_str(resp, &mut p) else {
            break;
        };
        let name = name_str.to_owned();
        if resp.get(p).is_none() {
            break;
        }
        p += 1; // is_internal
        let Some(parts) = parse_kafka_metadata_partitions(resp, &mut p, err) else {
            break;
        };
        if !parts.is_empty() {
            out.push((name, parts));
        }
    }
    out
}

/// Parse a Kafka `ListOffsets` v1 response body (after the 4-byte correlation ID)
/// returning the resolved partition offset (or `0` on error/truncation).
pub fn parse_kafka_list_offset_response(resp: &[u8]) -> i64 {
    let mut p = 0usize;
    let _topics_n = read_be_i32(resp, &mut p);
    let _tname = read_kafka_str(resp, &mut p);
    let _parts_n = read_be_i32(resp, &mut p);
    let _pid = read_be_i32(resp, &mut p);
    let err = read_be_i16(resp, &mut p).unwrap_or(-1);
    let _ts = read_be_i64(resp, &mut p);
    let off = read_be_i64(resp, &mut p).unwrap_or(0);
    if err == 0 { off.max(0) } else { 0 }
}

/// Parse a Kafka Fetch v4 response body (after the 4-byte correlation ID)
/// and return the raw `RecordBatch` bytes slice when error-free and non-empty.
pub fn parse_kafka_fetch_response(resp: &[u8]) -> Option<&[u8]> {
    let mut p = 0usize;
    let _throttle = read_be_i32(resp, &mut p)?;
    let _topics_n = read_be_i32(resp, &mut p)?;
    let _tname = read_kafka_str(resp, &mut p)?;
    let _parts_n = read_be_i32(resp, &mut p)?;
    let _pid = read_be_i32(resp, &mut p)?;
    let err = read_be_i16(resp, &mut p)?;
    let _hwm = read_be_i64(resp, &mut p)?;
    let _lso = read_be_i64(resp, &mut p)?;
    let ab_n = read_be_i32(resp, &mut p)?;
    if ab_n > 0 {
        for _ in 0..ab_n {
            let _ = read_be_i64(resp, &mut p)?;
            let _ = read_be_i64(resp, &mut p)?;
        }
    }
    let rec_len = read_be_i32(resp, &mut p)?;
    if err != 0 || rec_len <= 0 {
        return None;
    }
    let rlen = usize::try_from(rec_len).ok()?;
    resp.get(p..p.checked_add(rlen)?)
}

async fn kafka_fetch_metadata<S: KafkaIo + ?Sized>(
    stream: &mut S,
    client_id: &str,
    topics: &[String],
    corr: &mut i32,
) -> std::io::Result<Vec<(String, Vec<i32>)>> {
    let mut body = Vec::new();
    body.extend_from_slice(&i32::try_from(topics.len()).unwrap_or(0).to_be_bytes());
    for t in topics {
        kafka_push_str(&mut body, t);
    }
    *corr += 1;
    let resp = kafka_rpc(stream, 3, 1, *corr, client_id, &body).await?;
    Ok(parse_kafka_metadata_response(&resp))
}

async fn kafka_list_offset<S: KafkaIo + ?Sized>(
    stream: &mut S,
    client_id: &str,
    topic: &str,
    partition: i32,
    timestamp_sentinel: i64,
    corr: &mut i32,
) -> std::io::Result<i64> {
    let mut body = Vec::new();
    body.extend_from_slice(&(-1i32).to_be_bytes()); // replica_id = -1
    body.extend_from_slice(&1i32.to_be_bytes()); // 1 topic
    kafka_push_str(&mut body, topic);
    body.extend_from_slice(&1i32.to_be_bytes()); // 1 partition
    body.extend_from_slice(&partition.to_be_bytes());
    body.extend_from_slice(&timestamp_sentinel.to_be_bytes());
    *corr += 1;
    let resp = kafka_rpc(stream, 2, 1, *corr, client_id, &body).await?;
    Ok(parse_kafka_list_offset_response(&resp))
}

#[allow(clippy::too_many_arguments)]
async fn kafka_fetch_partition<S: KafkaIo + ?Sized>(
    stream: &mut S,
    client_id: &str,
    topic: &str,
    partition: i32,
    fetch_offset: i64,
    max_bytes: i32,
    default_service: &str,
    registry: Option<&crate::avro::SchemaRegistryCache>,
    metrics: &SourceMetrics,
    corr: &mut i32,
    enc: &mut OtlpLogBatchEncoder,
) -> std::io::Result<(usize, Option<i64>)> {
    let mut body = Vec::new();
    body.extend_from_slice(&(-1i32).to_be_bytes()); // replica_id
    body.extend_from_slice(&100i32.to_be_bytes()); // max_wait_ms
    body.extend_from_slice(&1i32.to_be_bytes()); // min_bytes
    body.extend_from_slice(&max_bytes.to_be_bytes()); // max_bytes
    body.push(0); // isolation_level = READ_UNCOMMITTED
    body.extend_from_slice(&1i32.to_be_bytes()); // 1 topic
    kafka_push_str(&mut body, topic);
    body.extend_from_slice(&1i32.to_be_bytes()); // 1 partition
    body.extend_from_slice(&partition.to_be_bytes());
    body.extend_from_slice(&fetch_offset.to_be_bytes());
    body.extend_from_slice(&max_bytes.to_be_bytes());
    *corr += 1;
    let resp = kafka_rpc(stream, 1, 4, *corr, client_id, &body).await?;
    let Some(records_slice) = parse_kafka_fetch_response(&resp) else {
        return Ok((0, None));
    };
    Ok(decode_kafka_record_batches_with_registry(
        records_slice,
        topic,
        partition,
        default_service,
        registry,
        Some(metrics),
        enc,
    )
    .await)
}

async fn kafka_commit_offset<S: KafkaIo + ?Sized>(
    stream: &mut S,
    client_id: &str,
    group_id: &str,
    topic: &str,
    partition: i32,
    next_offset: i64,
    corr: &mut i32,
) -> std::io::Result<()> {
    if group_id.is_empty() {
        return Ok(());
    }
    let mut body = Vec::new();
    kafka_push_str(&mut body, group_id);
    body.extend_from_slice(&(-1i32).to_be_bytes()); // generation_id
    kafka_push_str(&mut body, ""); // member_id
    body.extend_from_slice(&(-1i64).to_be_bytes()); // retention_time_ms
    body.extend_from_slice(&1i32.to_be_bytes()); // 1 topic
    kafka_push_str(&mut body, topic);
    body.extend_from_slice(&1i32.to_be_bytes()); // 1 partition
    body.extend_from_slice(&partition.to_be_bytes());
    body.extend_from_slice(&next_offset.to_be_bytes());
    kafka_push_str(&mut body, ""); // metadata
    *corr += 1;
    let _ = kafka_rpc(stream, 8, 2, *corr, client_id, &body).await?;
    Ok(())
}

async fn connect_kafka_stream(
    cfg: &KafkaSourceConfig,
    broker: &str,
) -> std::io::Result<Box<dyn KafkaIo>> {
    let tcp = TcpStream::connect(broker).await?;
    let _ = tcp.set_nodelay(true);
    if cfg.tls_enabled {
        let tls_cfg = crate::tls::build_client_config(&cfg.tls)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
        let host = broker.split(':').next().unwrap_or("localhost").to_owned();
        let sni = rustls_pki_types::ServerName::try_from(host)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
        let conn = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg))
            .connect(sni, tcp)
            .await?;
        Ok(Box::new(conn))
    } else {
        Ok(Box::new(tcp))
    }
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
    broker: &str,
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
                broker_host: broker.to_owned(),
                tls: cfg.tls.clone(),
                ..Default::default()
            }))
        }
        crate::kafka_auth::SaslMechanism::AwsMskIam => {
            Ok(Some(crate::kafka_auth::KafkaSaslConfig {
                mechanism: mech,
                broker_host: broker.to_owned(),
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
                    broker_host: broker.to_owned(),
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
/// Returns `std::io::Error` if enabled with empty `brokers` or `topics`.
#[allow(clippy::too_many_lines)]
pub fn spawn_kafka_source(
    cfg: &KafkaSourceConfig,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<KafkaSourceHandle> {
    if !cfg.enabled {
        return Ok(KafkaSourceHandle { task: None });
    }
    if cfg.brokers.is_empty() || cfg.topics.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "sources.kafka requires at least one broker and topic",
        ));
    }
    let cfg = cfg.clone();
    let task = tokio::spawn(async move {
        let poll_dur = Duration::from_millis(cfg.poll_interval_ms.clamp(10, 10_000));
        let start_sentinel = if cfg.start_offset.eq_ignore_ascii_case("earliest") {
            -2i64
        } else {
            -1i64
        };
        let schema_registry = if cfg.value_format.trim().eq_ignore_ascii_case("avro")
            && !cfg.schema_registry_url.trim().is_empty()
        {
            crate::tls::build_http_client(&cfg.tls, false)
                .ok()
                .map(|client| {
                    let auth = resolve_secret(&cfg.schema_registry_auth_env, "");
                    crate::avro::SchemaRegistryCache::new(
                        &cfg.schema_registry_url,
                        client,
                        256,
                        auth,
                    )
                })
        } else {
            None
        };
        let mut offsets: HashMap<(String, i32), i64> = HashMap::new();
        let mut corr = 0i32;
        let mut enc = OtlpLogBatchEncoder::new("hallow.source.kafka");

        'outer: loop {
            if *shutdown_rx.borrow() {
                break;
            }
            let broker = &cfg.brokers[0];
            let Ok(mut stream) = connect_kafka_stream(&cfg, broker).await else {
                tokio::select! {
                    _ = shutdown_rx.changed() => break 'outer,
                    () = tokio::time::sleep(poll_dur) => continue,
                }
            };
            match build_source_sasl_config(&cfg, broker) {
                Ok(Some(sasl_cfg)) => {
                    if crate::kafka_auth::authenticate_kafka_sasl_with_config(
                        stream.as_mut(),
                        &cfg.client_id,
                        &sasl_cfg,
                        &mut corr,
                    )
                    .await
                    .is_err()
                    {
                        metrics.rejected_auth.fetch_add(1, Ordering::Relaxed);
                        tokio::select! {
                            _ = shutdown_rx.changed() => break 'outer,
                            () = tokio::time::sleep(poll_dur) => continue,
                        }
                    }
                }
                Ok(None) => {}
                Err(_) => {
                    metrics.rejected_auth.fetch_add(1, Ordering::Relaxed);
                    tokio::select! {
                        _ = shutdown_rx.changed() => break 'outer,
                        () = tokio::time::sleep(poll_dur) => continue,
                    }
                }
            }

            let Ok(topic_parts) =
                kafka_fetch_metadata(stream.as_mut(), &cfg.client_id, &cfg.topics, &mut corr).await
            else {
                tokio::select! {
                    _ = shutdown_rx.changed() => break 'outer,
                    () = tokio::time::sleep(poll_dur) => continue,
                }
            };

            for (t, parts) in &topic_parts {
                for &pid in parts {
                    let key = (t.clone(), pid);
                    if let std::collections::hash_map::Entry::Vacant(e) = offsets.entry(key) {
                        let off = kafka_list_offset(
                            stream.as_mut(),
                            &cfg.client_id,
                            t,
                            pid,
                            start_sentinel,
                            &mut corr,
                        )
                        .await
                        .unwrap_or(0);
                        e.insert(off);
                    }
                }
            }

            loop {
                if *shutdown_rx.borrow() {
                    break 'outer;
                }
                let mut got_any = false;
                for (t, parts) in &topic_parts {
                    for &pid in parts {
                        let cur = *offsets.get(&(t.clone(), pid)).unwrap_or(&0);
                        let res = kafka_fetch_partition(
                            stream.as_mut(),
                            &cfg.client_id,
                            t,
                            pid,
                            cur,
                            cfg.max_fetch_bytes.max(4096),
                            &cfg.default_service,
                            schema_registry.as_ref(),
                            &metrics,
                            &mut corr,
                            &mut enc,
                        )
                        .await;
                        let Ok((n, next_off)) = res else {
                            continue 'outer;
                        };
                        if n > 0
                            && let Some((wire, count)) = enc.finish()
                        {
                            if sink.send_logs(wire) {
                                metrics
                                    .kafka_records
                                    .fetch_add(count as u64, Ordering::Relaxed);
                                if let Some(no) = next_off {
                                    offsets.insert((t.clone(), pid), no);
                                    let _ = kafka_commit_offset(
                                        stream.as_mut(),
                                        &cfg.client_id,
                                        &cfg.consumer_group,
                                        t,
                                        pid,
                                        no,
                                        &mut corr,
                                    )
                                    .await;
                                }
                                got_any = true;
                            } else {
                                metrics.backpressure_drops.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                }
                if !got_any {
                    tokio::select! {
                        _ = shutdown_rx.changed() => break 'outer,
                        () = tokio::time::sleep(poll_dur) => {}
                    }
                }
            }
        }
    });

    Ok(KafkaSourceHandle { task: Some(task) })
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

/// Extract `(bucket, percent_decoded_key)` pairs from an S3 Event Notification JSON body.
pub fn parse_s3_notification_records(body: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    mini_json::for_each_object_field(body, |k, v| {
        if k == "Records" {
            let _ = mini_json::for_each_array_item(v, |rec| {
                let _ = mini_json::for_each_object_field(rec, |rk, rv| {
                    if rk == "s3" {
                        let mut bucket = String::new();
                        let mut key = String::new();
                        let _ = mini_json::for_each_object_field(rv, |sk, sv| {
                            if sk == "bucket" {
                                let _ = mini_json::for_each_object_field(sv, |bk, bv| {
                                    if bk == "name" {
                                        bucket = mini_json::value_as_string(bv);
                                    }
                                });
                            } else if sk == "object" {
                                let _ = mini_json::for_each_object_field(sv, |ok, ov| {
                                    if ok == "key" {
                                        key =
                                            percent_decode_s3_key(&mini_json::value_as_string(ov));
                                    }
                                });
                            }
                        });
                        if !bucket.is_empty() && !key.is_empty() {
                            out.push((bucket, key));
                        }
                    }
                });
            });
        }
    });
    out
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
#[allow(clippy::too_many_lines)]
pub fn decode_s3_object_logs(
    key: &str,
    raw_bytes: &[u8],
    default_service: &str,
    max_decompressed: usize,
) -> Option<(Bytes, usize)> {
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
    if trimmed.is_empty() {
        return None;
    }

    // 1. AWS CloudTrail JSON (`{"Records": [ ... ]}`)
    if trimmed.starts_with(b"{") {
        let mut ct_count = 0usize;
        let _ = mini_json::for_each_object_field(trimmed, |k, v| {
            if k == "Records" {
                let _ = mini_json::for_each_array_item(v, |rec| {
                    let mut ev_name = String::new();
                    let mut ev_src = String::new();
                    let mut region = String::new();
                    let _ = mini_json::for_each_object_field(rec, |rk, rv| match rk {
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
                        0,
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
                });
            }
        });
        if ct_count > 0 {
            return enc.finish();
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
            let body = format!(
                "{{\"vpc_flow_version\":\"{}\",\"account_id\":\"{}\",\"interface_id\":\"{}\",\"src_ip\":\"{}\",\"dst_ip\":\"{}\",\"src_port\":{},\"dst_port\":{},\"proto\":{},\"packets\":{},\"bytes\":{},\"action\":\"{}\",\"log_status\":\"{}\"}}",
                cols[0],
                cols[1],
                cols[2],
                cols[3],
                cols[4],
                cols[5],
                cols[6],
                cols[7],
                cols[8],
                cols[9],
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
        }
        return enc.finish();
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
        }
    }
    enc.finish()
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

fn percent_encode_form(s: &str) -> String {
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
        let max_obj = cfg.max_object_bytes.max(4096);
        let recv_form = format!(
            "Action=ReceiveMessage&MaxNumberOfMessages={max_msgs}&WaitTimeSeconds=1&Version=2012-11-05"
        );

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
                let objs = parse_s3_notification_records(body.as_bytes());
                let mut all_ok = !objs.is_empty();
                for (bucket, key) in objs {
                    let Ok(store) = build_s3_reader(&cfg, &bucket) else {
                        all_ok = false;
                        continue;
                    };
                    let Ok(obj_path) = ObjPath::parse(&key) else {
                        all_ok = false;
                        continue;
                    };
                    let Ok(get_res) = store.get(&obj_path).await else {
                        all_ok = false;
                        continue;
                    };
                    let Ok(raw) = get_res.bytes().await else {
                        all_ok = false;
                        continue;
                    };
                    if let Some((otlp, n)) =
                        decode_s3_object_logs(&key, &raw, &cfg.default_service, max_obj)
                    {
                        if sink.send_logs(otlp) {
                            metrics.s3_sqs_events.fetch_add(n as u64, Ordering::Relaxed);
                        } else {
                            metrics.backpressure_drops.fetch_add(1, Ordering::Relaxed);
                            all_ok = false;
                        }
                    }
                }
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
    use crate::wire::scan_export_logs_request;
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
    use tokio::net::TcpListener;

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
    #[allow(clippy::too_many_lines)]
    async fn live_mock_kafka_broker_runs_sasl_metadata_offsets_fetch_gzip_zstd_and_commit() {
        // Spawn an embedded mock Kafka wire broker speaking v1/v2/v4 framing
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let broker_addr = listener.local_addr().unwrap();
        let commits = Arc::new(AtomicUsize::new(0));
        let commits_c = Arc::clone(&commits);

        let b0 = build_record_batch_v2(0, 0, &[(b"k1", b"plain-msg")]);
        let b1 = build_record_batch_v2(1, 1, &[(b"", b"gzip-msg")]);
        let b2 = build_record_batch_v2(2, 4, &[(b"k3", b"zstd-msg")]);
        let mut all_batches = Vec::new();
        all_batches.extend_from_slice(&b0);
        all_batches.extend_from_slice(&b1);
        all_batches.extend_from_slice(&b2);

        let broker_task = tokio::spawn(async move {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            let mut served_once = false;
            loop {
                let mut len_b = [0u8; 4];
                if s.read_exact(&mut len_b).await.is_err() {
                    break;
                }
                let n = usize::try_from(i32::from_be_bytes(len_b)).unwrap_or(0);
                let mut req = vec![0u8; n];
                if s.read_exact(&mut req).await.is_err() {
                    break;
                }
                let api_key = i16::from_be_bytes([req[0], req[1]]);
                let corr_id = i32::from_be_bytes([req[4], req[5], req[6], req[7]]);
                let mut body = Vec::new();
                body.extend_from_slice(&corr_id.to_be_bytes());
                match api_key {
                    17 => {
                        // SaslHandshakeResponse: err=0, mechanisms=["PLAIN"]
                        body.extend_from_slice(&0i16.to_be_bytes());
                        body.extend_from_slice(&1i32.to_be_bytes());
                        kafka_push_str(&mut body, "PLAIN");
                    }
                    36 => {
                        // SaslAuthenticateResponse: err=0, err_msg=null, auth_bytes=empty
                        body.extend_from_slice(&0i16.to_be_bytes());
                        body.extend_from_slice(&(-1i16).to_be_bytes());
                        body.extend_from_slice(&0i32.to_be_bytes());
                    }
                    3 => {
                        // Metadata v1: 1 broker, controller=0, 1 topic "sec-logs" with partition 0
                        body.extend_from_slice(&1i32.to_be_bytes());
                        body.extend_from_slice(&0i32.to_be_bytes());
                        kafka_push_str(&mut body, "127.0.0.1");
                        body.extend_from_slice(&i32::from(broker_addr.port()).to_be_bytes());
                        body.extend_from_slice(&(-1i16).to_be_bytes()); // rack null
                        body.extend_from_slice(&0i32.to_be_bytes()); // controller
                        body.extend_from_slice(&1i32.to_be_bytes()); // 1 topic
                        body.extend_from_slice(&0i16.to_be_bytes()); // err=0
                        kafka_push_str(&mut body, "sec-logs");
                        body.push(0); // is_internal=false
                        body.extend_from_slice(&1i32.to_be_bytes()); // 1 partition
                        body.extend_from_slice(&0i16.to_be_bytes()); // perr=0
                        body.extend_from_slice(&0i32.to_be_bytes()); // pid=0
                        body.extend_from_slice(&0i32.to_be_bytes()); // leader=0
                        body.extend_from_slice(&0i32.to_be_bytes()); // replicas
                        body.extend_from_slice(&0i32.to_be_bytes()); // isr
                    }
                    2 => {
                        // ListOffsets v1: offset=0
                        body.extend_from_slice(&1i32.to_be_bytes());
                        kafka_push_str(&mut body, "sec-logs");
                        body.extend_from_slice(&1i32.to_be_bytes());
                        body.extend_from_slice(&0i32.to_be_bytes());
                        body.extend_from_slice(&0i16.to_be_bytes());
                        body.extend_from_slice(&0i64.to_be_bytes());
                        body.extend_from_slice(&0i64.to_be_bytes());
                    }
                    1 => {
                        // Fetch v4: serve 3 batches once, then empty
                        body.extend_from_slice(&0i32.to_be_bytes()); // throttle
                        body.extend_from_slice(&1i32.to_be_bytes());
                        kafka_push_str(&mut body, "sec-logs");
                        body.extend_from_slice(&1i32.to_be_bytes());
                        body.extend_from_slice(&0i32.to_be_bytes());
                        body.extend_from_slice(&0i16.to_be_bytes());
                        body.extend_from_slice(&3i64.to_be_bytes()); // hwm
                        body.extend_from_slice(&3i64.to_be_bytes()); // lso
                        body.extend_from_slice(&0i32.to_be_bytes()); // aborted txns
                        if served_once {
                            body.extend_from_slice(&0i32.to_be_bytes());
                        } else {
                            served_once = true;
                            kafka_push_bytes(&mut body, &all_batches);
                        }
                    }
                    8 => {
                        // OffsetCommit v2
                        commits_c.fetch_add(1, Ordering::Relaxed);
                        body.extend_from_slice(&1i32.to_be_bytes());
                        kafka_push_str(&mut body, "sec-logs");
                        body.extend_from_slice(&1i32.to_be_bytes());
                        body.extend_from_slice(&0i32.to_be_bytes());
                        body.extend_from_slice(&0i16.to_be_bytes());
                    }
                    _ => break,
                }
                let mut framed = Vec::with_capacity(4 + body.len());
                framed.extend_from_slice(&i32::try_from(body.len()).unwrap().to_be_bytes());
                framed.extend_from_slice(&body);
                if s.write_all(&framed).await.is_err() {
                    break;
                }
            }
        });

        let sink = Arc::new(CaptureSink::default());
        let metrics = Arc::new(SourceMetrics::default());
        let (tx, rx) = watch::channel(false);

        assert!(
            spawn_kafka_source(
                &KafkaSourceConfig::default(),
                Arc::clone(&sink) as Arc<dyn SourceSink>,
                Arc::clone(&metrics),
                rx.clone(),
            )
            .unwrap()
            .task
            .is_none()
        );
        assert!(
            spawn_kafka_source(
                &KafkaSourceConfig {
                    enabled: true,
                    ..Default::default()
                },
                Arc::clone(&sink) as Arc<dyn SourceSink>,
                Arc::clone(&metrics),
                rx.clone(),
            )
            .is_err()
        );

        let handle = spawn_kafka_source(
            &KafkaSourceConfig {
                enabled: true,
                brokers: vec![broker_addr.to_string()],
                topics: vec!["sec-logs".to_owned()],
                start_offset: "earliest".to_owned(),
                poll_interval_ms: 25,
                sasl_username: "demo-user".to_owned(),
                sasl_password: "demo-password".to_owned(),
                ..Default::default()
            },
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx,
        )
        .unwrap();

        wait_until(
            || {
                metrics.kafka_records.load(Ordering::Relaxed) >= 3
                    && commits.load(Ordering::Relaxed) >= 1
            },
            Duration::from_secs(3),
        )
        .await;
        let _ = tx.send(true);
        handle.join().await;
        broker_task.abort();

        assert_eq!(metrics.kafka_records.load(Ordering::Relaxed), 3);
        assert!(commits.load(Ordering::Relaxed) >= 1);
        let decoded: u64 = sink
            .logs
            .lock()
            .unwrap()
            .iter()
            .map(|b| scan_export_logs_request(b, |_| {}).unwrap().logs_scanned)
            .sum();
        assert_eq!(decoded, 3);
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
                                format!(
                                    "<ReceiveMessageResponse><ReceiveMessageResult><Message><ReceiptHandle>rh-123</ReceiptHandle><Body>{escaped}</Body></Message></ReceiveMessageResult></ReceiveMessageResponse>"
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
        bad_codec[22] = 3; // unsupported lz4 codec skipped cleanly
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
        assert!(decode_s3_object_logs("empty.log", b"   ", "s", 1024).is_none());
        let vpc_ok = b"version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status\n2 111122223333 eni-1 10.0.0.1 10.0.0.2 123 443 6 1 64 1700000000 1700000001 ACCEPT OK\nshort line\n";
        assert_eq!(
            decode_s3_object_logs("vpc.log", vpc_ok, "s", 4096)
                .unwrap()
                .1,
            1
        );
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

        let bad_tls_cfg = KafkaSourceConfig {
            tls_enabled: true,
            tls: ClientTlsConfig {
                ca_path: "/nonexistent/ca.pem".to_owned(),
                ..Default::default()
            },
            ..Default::default()
        };
        let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a2 = l2.local_addr().unwrap();
        assert!(
            connect_kafka_stream(&bad_tls_cfg, &a2.to_string())
                .await
                .is_err()
        );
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
        let mut enc = OtlpLogBatchEncoder::new("hallow.source.kafka");
        let (cnt, next_off) = decode_kafka_record_batches_with_registry(
            &batch,
            "avro-topic",
            0,
            "kafka",
            Some(&cache),
            Some(&metrics),
            &mut enc,
        )
        .await;
        assert_eq!(cnt, 3);
        assert_eq!(next_off, Some(3));
        assert_eq!(metrics.rejected_bad_payload.load(Ordering::Relaxed), 2);
        let (wire, _) = enc.finish().unwrap();
        let mut bodies = Vec::new();
        let _ = crate::wire::scan_export_logs_request(&wire, |r| {
            bodies.push(String::from_utf8_lossy(r.body).into_owned());
        });
        assert_eq!(bodies[0], r#"{"msg":"hi"}"#);
        reg_srv.abort();
    }

    #[test]
    fn kafka_parsers_handle_max_offset_and_hostile_wire_counts_without_overflow_or_hang() {
        // 1. RecordBatch v2 with base_offset = i64::MAX must saturate next_offset instead of overflowing.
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

        // 2. Hostile Metadata response declaring i32::MAX brokers returns immediately.
        assert!(parse_kafka_metadata_response(&i32::MAX.to_be_bytes()).is_empty());

        // 3. Hostile Fetch response declaring i32::MAX aborted transactions returns None immediately.
        let mut fetch = Vec::new();
        fetch.extend_from_slice(&0i32.to_be_bytes()); // throttle
        fetch.extend_from_slice(&1i32.to_be_bytes()); // topics_n
        fetch.extend_from_slice(&1i16.to_be_bytes()); // tname len
        fetch.push(b't');
        fetch.extend_from_slice(&1i32.to_be_bytes()); // parts_n
        fetch.extend_from_slice(&0i32.to_be_bytes()); // pid
        fetch.extend_from_slice(&0i16.to_be_bytes()); // err
        fetch.extend_from_slice(&0i64.to_be_bytes()); // hwm
        fetch.extend_from_slice(&0i64.to_be_bytes()); // lso
        fetch.extend_from_slice(&i32::MAX.to_be_bytes()); // hostile aborted_txns count
        assert!(parse_kafka_fetch_response(&fetch).is_none());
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

            let (parsed, next_off) = extract_kafka_batch_records(&batch);
            assert_eq!(parsed.len(), 1);
            assert_eq!(parsed[0].offset, 42);
            assert_eq!(parsed[0].val, b"snappy");
            assert_eq!(next_off, Some(43));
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
        let built_oauth = build_source_sasl_config(&oauth_cfg, "b-1:9093")
            .unwrap()
            .unwrap();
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
        let built_msk = build_source_sasl_config(&msk_cfg, "b-1.msk.us-west-2.amazonaws.com:9098")
            .unwrap()
            .unwrap();
        assert_eq!(
            built_msk.mechanism,
            crate::kafka_auth::SaslMechanism::AwsMskIam
        );
        assert_eq!(
            built_msk.broker_host,
            "b-1.msk.us-west-2.amazonaws.com:9098"
        );
        assert_eq!(built_msk.aws_region.as_deref(), Some("us-west-2"));
        assert_eq!(
            built_msk.aws_role_arn.as_deref(),
            Some("arn:aws:iam::123456789012:role/msk-reader")
        );

        let plain_none = KafkaSourceConfig::default();
        assert!(
            build_source_sasl_config(&plain_none, "b-1:9092")
                .unwrap()
                .is_none()
        );
    }
}
