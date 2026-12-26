//! Pure-safe streaming pull sources (`#![forbid(unsafe_code)]`, 0 C deps, 0 new crates):
//!
//! 1. **Native Pure-Rust Kafka / Redpanda Consumer:** Direct Kafka TCP/TLS binary wire client
//!    (`SaslHandshake`, `SaslAuthenticate` PLAIN, `Metadata`, `ListOffsets`, `Fetch v4`,
//!    `OffsetCommit v2`) + `RecordBatch v2` decoder supporting uncompressed, `gzip`, and `zstd`
//!    record batches with zigzag varints.
//! 2. **AWS S3 + SQS Puller:** Pure-Rust AWS `SigV4` (`ring` HMAC-SHA256) SQS `ReceiveMessage` /
//!    `DeleteMessage` + `object_store` (`s3://` or `file://`) fetch + bounded gzip decompression +
//!    native **`CloudTrail` JSON**, **VPC Flow Logs**, **ALB / `GuardDuty`**, and **NDJSON** decoders.
//! 3. **Checkpointed File & Directory Tailer:** Pure-Rust glob matcher, inode/truncation rotation
//!    detection, atomic crash-safe offset checkpoint file, and optional `MultilineAssembler`
//!    stack-trace stitching.

use crate::config::ClientTlsConfig;
use crate::sources::{
    OtlpLogBatchEncoder, SourceMetrics, SourceSink, decompress_http_body, mini_json, resolve_secret,
};
use crate::tape::MultilineAssembler;
use bytes::Bytes;
use http::{Method, Request};
use http_body_util::{BodyExt, Full};
use memchr::{memchr_iter, memrchr};
use object_store::aws::AmazonS3Builder;
use object_store::local::LocalFileSystem;
use object_store::path::Path as ObjPath;
use object_store::{ObjectStore, ObjectStoreExt};
use ring::{digest, hmac};
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fmt::Write as _;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::task::JoinHandle;

const MAX_KAFKA_FRAME: usize = 32 * 1024 * 1024;
const MAX_S3_OBJECT_BYTES: usize = 64 * 1024 * 1024;
const MAX_TAIL_LINE_BYTES: usize = 1024 * 1024;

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
    let resp = client.request(req).await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let bytes = resp.into_body().collect().await.ok()?.to_bytes();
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

// ============================================================================
// 3. Checkpointed File & Directory Tailer (Globs, Rotation, Multiline)
// ============================================================================

/// Declarative `[sources.files]` configuration.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FileTailConfig {
    pub enabled: bool,
    /// Exact paths or directory globs (e.g. `["/var/log/app/*.log"]`).
    pub paths: Vec<String>,
    /// Crash-safe JSON file storing `{path -> {inode, offset}}` checkpoints.
    pub checkpoint_path: String,
    pub default_service: String,
    pub poll_interval_ms: u64,
    pub multiline: bool,
    pub multiline_max_lines: usize,
    pub batch_max_lines: usize,
    /// Start from byte 0 on newly discovered files (`true`) or tail from EOF (`false`).
    pub start_at_beginning: bool,
    /// Container log envelope auto-unwrapping mode (`"auto"`, `"none"`, `"cri"`, `"docker"`).
    pub container_log_format: crate::sources::edge::ContainerLogFormat,
    /// Maximum buffered bytes per stream when reassembling CRI partial (`P`) lines.
    pub cri_max_partial_bytes: usize,
    /// Number of concurrent file-reader workers (`0` = auto single high-speed streaming reader, `1..=16` = parallel file readers).
    pub tail_workers: usize,
}

impl Default for FileTailConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            paths: Vec::new(),
            checkpoint_path: String::new(),
            default_service: "file-tail".to_owned(),
            poll_interval_ms: 100,
            multiline: false,
            multiline_max_lines: 64,
            batch_max_lines: 256,
            start_at_beginning: true,
            container_log_format: crate::sources::edge::ContainerLogFormat::Auto,
            cri_max_partial_bytes: 256 * 1024,
            tail_workers: 0,
        }
    }
}

/// Handle to live file tailer task.
#[derive(Debug)]
pub struct FileTailHandle {
    task: Option<JoinHandle<()>>,
}

impl FileTailHandle {
    /// Wait for the file tailer to flush checkpoints and exit after shutdown.
    pub async fn join(self) {
        if let Some(t) = self.task {
            let _ = t.await;
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct FileCursor {
    inode: u64,
    offset: u64,
}

/// Pure-Rust wildcard matcher supporting `*` and `?` against a file name.
pub fn glob_matches(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_p = Some(pi);
            pi += 1;
            star_t = ti;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn walk_recursive_glob(dir: &Path, name_pat: &str, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > 16 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let ep = entry.path();
        if ep.is_dir() {
            walk_recursive_glob(&ep, name_pat, depth + 1, out);
        } else if ep.is_file()
            && let Some(fname) = ep.file_name().and_then(|s| s.to_str())
            && glob_matches(name_pat, fname)
        {
            out.push(ep);
        }
    }
}

fn expand_watch_paths(patterns: &[String]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for raw in patterns {
        if let Some((prefix, rest)) = raw.split_once("**") {
            let root = if prefix.trim().is_empty() {
                Path::new(".")
            } else {
                Path::new(prefix.trim_end_matches('/'))
            };
            let name_pat = Path::new(rest.trim_start_matches('/'))
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("*");
            walk_recursive_glob(root, name_pat, 0, &mut out);
            continue;
        }
        let p = Path::new(raw);
        if raw.contains('*') || raw.contains('?') {
            let dir = p.parent().unwrap_or_else(|| Path::new("."));
            let name_pat = p.file_name().and_then(|s| s.to_str()).unwrap_or("*");
            if let Ok(entries) = std::fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let ep = entry.path();
                    if ep.is_file()
                        && let Some(fname) = ep.file_name().and_then(|s| s.to_str())
                        && glob_matches(name_pat, fname)
                    {
                        out.push(ep);
                    }
                }
            }
        } else if p.is_file() {
            out.push(p.to_path_buf());
        }
    }
    out.sort();
    out.dedup();
    out
}

fn file_inode(meta: &std::fs::Metadata) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.ino()
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        0
    }
}

fn load_checkpoints(path: &str) -> HashMap<String, FileCursor> {
    let mut map = HashMap::new();
    if path.trim().is_empty() {
        return map;
    }
    let Ok(raw) = std::fs::read(path) else {
        return map;
    };
    let _ = mini_json::for_each_object_field(&raw, |k, v| {
        let mut cur = FileCursor::default();
        let _ = mini_json::for_each_object_field(v, |fk, fv| {
            let s = mini_json::value_as_string(fv);
            if fk == "inode" {
                cur.inode = s.parse().unwrap_or(0);
            } else if fk == "offset" {
                cur.offset = s.parse().unwrap_or(0);
            }
        });
        map.insert(k.to_owned(), cur);
    });
    map
}

fn save_checkpoints_atomic(path: &str, map: &HashMap<String, FileCursor>) {
    if path.trim().is_empty() {
        return;
    }
    let mut out = String::from("{");
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort();
    for (i, k) in keys.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let c = map[*k];
        let esc = k.replace('\\', "\\\\").replace('"', "\\\"");
        let _ = write!(
            out,
            "\"{esc}\":{{\"inode\":{},\"offset\":{}}}",
            c.inode, c.offset
        );
    }
    out.push('}');
    let tmp = format!("{path}.tmp");
    if std::fs::write(&tmp, out.as_bytes()).is_ok() {
        let _ = std::fs::rename(&tmp, path);
    }
}

const TAIL_READ_CHUNK_BYTES: usize = 512 * 1024;
const TAIL_CHECKPOINT_INTERVAL: Duration = Duration::from_millis(250);
const TAIL_CHECKPOINT_CHUNKS: usize = 8;
const MAX_TAIL_WORKERS: usize = 16;

struct CachedFileMeta {
    pod_meta: Option<crate::sources::edge::K8sPodLogMeta>,
    service: String,
}

struct TailWorkerState {
    /// Current read position per file (advances as bytes are decoded into `enc`/`pending`).
    cursors: HashMap<String, FileCursor>,
    /// Durable checkpoint position per file; updated ONLY after every batch read up to
    /// `cursors` has been accepted by `SourceSink::send_logs`.
    committed_cursors: HashMap<String, FileCursor>,
    assemblers: HashMap<String, MultilineAssembler>,
    cri_assemblers: HashMap<String, crate::sources::edge::CriPartialAssembler>,
    meta_cache: HashMap<String, CachedFileMeta>,
    read_buf: Vec<u8>,
    enc: OtlpLogBatchEncoder,
    /// Encoded batches refused by the sink; retained and retried in FIFO order while reading pauses.
    pending: VecDeque<(Bytes, usize)>,
}

impl TailWorkerState {
    fn new() -> Self {
        Self {
            cursors: HashMap::new(),
            committed_cursors: HashMap::new(),
            assemblers: HashMap::new(),
            cri_assemblers: HashMap::new(),
            meta_cache: HashMap::new(),
            read_buf: Vec::new(),
            enc: OtlpLogBatchEncoder::new("hallow.source.files"),
            pending: VecDeque::new(),
        }
    }

    fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    fn sync_committed_if_drained(&mut self) {
        if self.pending.is_empty() && self.enc.is_empty() {
            self.committed_cursors.clone_from(&self.cursors);
        }
    }

    fn drain_pending(&mut self, sink: &Arc<dyn SourceSink>, metrics: &Arc<SourceMetrics>) -> bool {
        while let Some((payload, n)) = self.pending.front() {
            if sink.send_logs(payload.clone()) {
                let count = *n;
                self.pending.pop_front();
                metrics
                    .file_lines
                    .fetch_add(count as u64, Ordering::Relaxed);
            } else {
                return false;
            }
        }
        self.sync_committed_if_drained();
        true
    }

    fn flush_or_queue(&mut self, sink: &Arc<dyn SourceSink>, metrics: &Arc<SourceMetrics>) -> bool {
        if !self.drain_pending(sink, metrics) {
            if let Some(pair) = self.enc.finish() {
                self.pending.push_back(pair);
            }
            return false;
        }
        if let Some((payload, n)) = self.enc.finish() {
            if sink.send_logs(payload.clone()) {
                metrics.file_lines.fetch_add(n as u64, Ordering::Relaxed);
            } else {
                self.pending.push_back((payload, n));
                return false;
            }
        }
        self.sync_committed_if_drained();
        true
    }
}

struct TailEmitCtx<'a> {
    key: &'a str,
    svc_bytes: &'a [u8],
    pod_meta: Option<&'a crate::sources::edge::K8sPodLogMeta>,
    format: crate::sources::edge::ContainerLogFormat,
    batch_max: usize,
    sink: Option<&'a Arc<dyn SourceSink>>,
    metrics: &'a Arc<SourceMetrics>,
}

#[inline]
fn push_tail_record(
    enc: &mut OtlpLogBatchEncoder,
    service: &[u8],
    timestamp_ns: u64,
    body: &[u8],
    path_key: &str,
    stream: &str,
    pod_meta: Option<&crate::sources::edge::K8sPodLogMeta>,
) {
    let mut attrs: [(&[u8], &[u8]); 6] = [(&[], &[]); 6];
    let mut n = 0usize;
    attrs[n] = (b"log.file.path", path_key.as_bytes());
    n += 1;
    if !stream.is_empty() {
        attrs[n] = (b"log.iostream", stream.as_bytes());
        n += 1;
    }
    if let Some(pm) = pod_meta {
        attrs[n] = (b"k8s.namespace.name", pm.namespace.as_bytes());
        n += 1;
        attrs[n] = (b"k8s.pod.name", pm.pod.as_bytes());
        n += 1;
        attrs[n] = (b"k8s.pod.uid", pm.uid.as_bytes());
        n += 1;
        attrs[n] = (b"k8s.container.name", pm.container.as_bytes());
        n += 1;
    }
    let capped = &body[..body.len().min(MAX_TAIL_LINE_BYTES)];
    enc.push_record(service, timestamp_ns, 9, b"INFO", capped, &attrs[..n]);
}

fn ensure_file_registered(
    path: &Path,
    key: &str,
    ino: u64,
    len: u64,
    cfg: &FileTailConfig,
    state: &mut TailWorkerState,
) {
    if !state.meta_cache.contains_key(key) {
        let pod_meta = crate::sources::edge::parse_k8s_pod_log_path(key);
        let service = pod_meta.as_ref().map_or_else(
            || {
                path.file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(cfg.default_service.as_str())
                    .to_owned()
            },
            |pm| pm.container.clone(),
        );
        state
            .meta_cache
            .insert(key.to_owned(), CachedFileMeta { pod_meta, service });
    }
    if !state.cursors.contains_key(key) {
        let init = FileCursor {
            inode: ino,
            offset: if cfg.start_at_beginning { 0 } else { len },
        };
        state.cursors.insert(key.to_owned(), init);
        state
            .committed_cursors
            .entry(key.to_owned())
            .or_insert(init);
    }
    if !state.cri_assemblers.contains_key(key) {
        let cri_cap = cfg.cri_max_partial_bytes.clamp(1024, MAX_TAIL_LINE_BYTES);
        state.cri_assemblers.insert(
            key.to_owned(),
            crate::sources::edge::CriPartialAssembler::new(cri_cap),
        );
    }
    if cfg.multiline && !state.assemblers.contains_key(key) {
        state.assemblers.insert(
            key.to_owned(),
            MultilineAssembler::new(cfg.multiline_max_lines.max(2), 128 * 1024),
        );
    }
}

fn read_tail_chunk(path: &Path, offset: u64, len: u64, read_buf: &mut Vec<u8>) -> Option<usize> {
    let mut file = std::fs::File::open(path).ok()?;
    file.seek(SeekFrom::Start(offset)).ok()?;
    let avail = usize::try_from(len.saturating_sub(offset)).unwrap_or(TAIL_READ_CHUNK_BYTES);
    let to_read = avail.min(TAIL_READ_CHUNK_BYTES);
    if read_buf.len() < to_read {
        read_buf.resize(to_read, 0);
    }
    let mut n = file.read(&mut read_buf[..to_read]).ok()?;
    if n == 0 {
        return None;
    }
    // Only advance cursor through the last complete `\n` so partial writes aren't split.
    let mut last_nl = memrchr(b'\n', &read_buf[..n]);
    if last_nl.is_none() && n == TAIL_READ_CHUNK_BYTES && avail > TAIL_READ_CHUNK_BYTES {
        let extra_cap = avail.min(MAX_TAIL_LINE_BYTES + 1);
        if read_buf.len() < extra_cap {
            read_buf.resize(extra_cap, 0);
        }
        if let Ok(extra) = file.read(&mut read_buf[n..extra_cap]) {
            n += extra;
            last_nl = memrchr(b'\n', &read_buf[..n]);
        }
    }
    last_nl.map(|idx| idx + 1)
}

fn process_single_lines(
    complete: &[u8],
    ctx: &TailEmitCtx<'_>,
    cri: &mut crate::sources::edge::CriPartialAssembler,
    enc: &mut OtlpLogBatchEncoder,
    pending: &mut VecDeque<(Bytes, usize)>,
) -> (u64, u64) {
    let mut unwrapped = 0u64;
    let mut partials = 0u64;
    let mut start = 0usize;
    for nl in memchr_iter(b'\n', complete) {
        let raw_line = &complete[start..nl];
        start = nl + 1;
        let trimmed = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if trimmed.is_empty() {
            continue;
        }
        let matched = cri.push_line_ref(trimmed, ctx.format, |ts_ns, stream, msg, reassembled| {
            unwrapped += 1;
            if reassembled > 0 {
                partials += 1;
            }
            if !msg.is_empty() {
                push_tail_record(
                    enc,
                    ctx.svc_bytes,
                    ts_ns,
                    msg,
                    ctx.key,
                    stream,
                    ctx.pod_meta,
                );
                if let Some(s) = ctx.sink
                    && enc.len() >= ctx.batch_max
                {
                    flush_or_queue_tail_enc(enc, pending, s, ctx.metrics);
                }
            }
        });
        if !matched {
            push_tail_record(enc, ctx.svc_bytes, 0, trimmed, ctx.key, "", ctx.pod_meta);
            if let Some(s) = ctx.sink
                && enc.len() >= ctx.batch_max
            {
                flush_or_queue_tail_enc(enc, pending, s, ctx.metrics);
            }
        }
    }
    (unwrapped, partials)
}

fn process_multiline_lines(
    complete: &[u8],
    ctx: &TailEmitCtx<'_>,
    cri: &mut crate::sources::edge::CriPartialAssembler,
    ml: &mut MultilineAssembler,
    enc: &mut OtlpLogBatchEncoder,
    pending: &mut VecDeque<(Bytes, usize)>,
) -> (u64, u64) {
    let mut unwrapped = 0u64;
    let mut partials = 0u64;
    let mut start = 0usize;
    for nl in memchr_iter(b'\n', complete) {
        let raw_line = &complete[start..nl];
        start = nl + 1;
        let trimmed = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let matched = cri.push_line_ref(trimmed, ctx.format, |ts_ns, stream, msg, reassembled| {
            unwrapped += 1;
            if reassembled > 0 {
                partials += 1;
            }
            ml.push_line(msg, |ev_bytes| {
                if !ev_bytes.is_empty() {
                    push_tail_record(
                        enc,
                        ctx.svc_bytes,
                        ts_ns,
                        ev_bytes,
                        ctx.key,
                        stream,
                        ctx.pod_meta,
                    );
                    if let Some(s) = ctx.sink
                        && enc.len() >= ctx.batch_max
                    {
                        flush_or_queue_tail_enc(enc, pending, s, ctx.metrics);
                    }
                }
            });
        });
        if !matched {
            ml.push_line(raw_line, |ev_bytes| {
                if !ev_bytes.is_empty() {
                    push_tail_record(enc, ctx.svc_bytes, 0, ev_bytes, ctx.key, "", ctx.pod_meta);
                    if let Some(s) = ctx.sink
                        && enc.len() >= ctx.batch_max
                    {
                        flush_or_queue_tail_enc(enc, pending, s, ctx.metrics);
                    }
                }
            });
        }
    }
    (unwrapped, partials)
}

fn tail_file_once(
    path: &Path,
    cfg: &FileTailConfig,
    state: &mut TailWorkerState,
    sink: Option<&Arc<dyn SourceSink>>,
    metrics: &Arc<SourceMetrics>,
) -> bool {
    if let Some(s) = sink
        && state.has_pending()
        && !state.drain_pending(s, metrics)
    {
        return false;
    }
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    let ino = file_inode(&meta);
    let len = meta.len();
    let key_cow = path.to_string_lossy();
    let key = key_cow.as_ref();
    ensure_file_registered(path, key, ino, len, cfg, state);

    let (Some(cached), Some(entry), Some(cri)) = (
        state.meta_cache.get(key),
        state.cursors.get_mut(key),
        state.cri_assemblers.get_mut(key),
    ) else {
        return false;
    };
    let svc_bytes = cached.service.as_bytes();
    let pod_meta = cached.pod_meta.as_ref();
    let batch_max = cfg.batch_max_lines.max(1);

    // Handle log rotation (inode changed) or copytruncate (file shrunk)
    let mut rotated = false;
    if (ino != 0 && entry.inode != 0 && entry.inode != ino) || len < entry.offset {
        let mut flushed_cri = 0u64;
        cri.flush(|u| {
            if !u.message.is_empty() {
                flushed_cri += 1;
                push_tail_record(
                    &mut state.enc,
                    svc_bytes,
                    u.timestamp_ns,
                    &u.message,
                    key,
                    &u.stream,
                    pod_meta,
                );
                if let Some(s) = sink
                    && state.enc.len() >= batch_max
                {
                    flush_or_queue_tail_enc(&mut state.enc, &mut state.pending, s, metrics);
                }
            }
        });
        if flushed_cri > 0 {
            metrics
                .edge
                .container_logs_unwrapped
                .fetch_add(flushed_cri, Ordering::Relaxed);
        }
        entry.inode = ino;
        entry.offset = 0;
        rotated = true;
    }
    let cur_offset = entry.offset;
    if len == cur_offset || !state.pending.is_empty() {
        state.sync_committed_if_drained();
        return rotated;
    }

    let Some(complete_len) = read_tail_chunk(path, cur_offset, len, &mut state.read_buf) else {
        return rotated;
    };
    entry.offset = cur_offset.saturating_add(complete_len as u64);
    let complete = &state.read_buf[..complete_len];
    let ctx = TailEmitCtx {
        key,
        svc_bytes,
        pod_meta,
        format: cfg.container_log_format,
        batch_max,
        sink,
        metrics,
    };
    let (unwrapped, partials) = if cfg.multiline
        && let Some(ml) = state.assemblers.get_mut(key)
    {
        process_multiline_lines(complete, &ctx, cri, ml, &mut state.enc, &mut state.pending)
    } else {
        process_single_lines(complete, &ctx, cri, &mut state.enc, &mut state.pending)
    };
    if unwrapped > 0 {
        metrics
            .edge
            .container_logs_unwrapped
            .fetch_add(unwrapped, Ordering::Relaxed);
    }
    if partials > 0 {
        metrics
            .edge
            .cri_partials_reassembled
            .fetch_add(partials, Ordering::Relaxed);
    }
    state.sync_committed_if_drained();
    true
}

fn flush_idle_worker(
    state: &mut TailWorkerState,
    default_service: &str,
    sink: &Arc<dyn SourceSink>,
    metrics: &Arc<SourceMetrics>,
) {
    if !state.drain_pending(sink, metrics) {
        return;
    }
    for (path_key, ml) in &mut state.assemblers {
        let (svc_bytes, pod_meta) = if let Some(cached) = state.meta_cache.get(path_key) {
            (cached.service.as_bytes(), cached.pod_meta.as_ref())
        } else {
            (default_service.as_bytes(), None)
        };
        ml.flush(|ev_bytes| {
            if !ev_bytes.is_empty() {
                push_tail_record(
                    &mut state.enc,
                    svc_bytes,
                    0,
                    ev_bytes,
                    path_key,
                    "",
                    pod_meta,
                );
            }
        });
    }
    let _ = state.flush_or_queue(sink, metrics);
}

fn flush_shutdown_worker(
    state: &mut TailWorkerState,
    default_service: &str,
    sink: &Arc<dyn SourceSink>,
    metrics: &Arc<SourceMetrics>,
) {
    for (path_key, cri) in &mut state.cri_assemblers {
        let (svc_bytes, pod_meta) = if let Some(cached) = state.meta_cache.get(path_key) {
            (cached.service.as_bytes(), cached.pod_meta.as_ref())
        } else {
            (default_service.as_bytes(), None)
        };
        cri.flush(|u| {
            if !u.message.is_empty() {
                push_tail_record(
                    &mut state.enc,
                    svc_bytes,
                    u.timestamp_ns,
                    &u.message,
                    path_key,
                    &u.stream,
                    pod_meta,
                );
            }
        });
    }
    flush_idle_worker(state, default_service, sink, metrics);
}

struct TailWorkerPool {
    workers: Vec<Option<TailWorkerState>>,
    shard_map: HashMap<String, usize>,
    next_shard: usize,
    unclaimed_cursors: HashMap<String, FileCursor>,
}

impl TailWorkerPool {
    fn new(cfg: &FileTailConfig) -> Self {
        let num_workers = if cfg.tail_workers > 1 {
            cfg.tail_workers.min(MAX_TAIL_WORKERS)
        } else {
            1
        };
        let workers = (0..num_workers).map(|_| None).collect();
        Self {
            workers,
            shard_map: HashMap::new(),
            next_shard: 0,
            unclaimed_cursors: load_checkpoints(&cfg.checkpoint_path),
        }
    }

    fn assign_buckets(&mut self, files: &[PathBuf]) -> Vec<Vec<PathBuf>> {
        let num_workers = self.workers.len();
        let mut buckets = vec![Vec::new(); num_workers];
        for f in files {
            let key = f.to_string_lossy();
            let shard = if let Some(&s) = self.shard_map.get(key.as_ref()) {
                s
            } else {
                let s = self.next_shard % num_workers;
                self.next_shard += 1;
                self.shard_map.insert(key.as_ref().to_owned(), s);
                s
            };
            let w = self.workers[shard].get_or_insert_with(TailWorkerState::new);
            if let Some(saved) = self.unclaimed_cursors.remove(key.as_ref()) {
                w.cursors.insert(key.as_ref().to_owned(), saved);
                w.committed_cursors.insert(key.into_owned(), saved);
            }
            buckets[shard].push(f.clone());
        }
        buckets
    }

    fn has_pending(&self) -> bool {
        self.workers
            .iter()
            .flatten()
            .any(TailWorkerState::has_pending)
    }

    fn drain_pending(&mut self, sink: &Arc<dyn SourceSink>, metrics: &Arc<SourceMetrics>) -> bool {
        let mut all_ok = true;
        for w in self.workers.iter_mut().flatten() {
            if !w.drain_pending(sink, metrics) {
                all_ok = false;
            }
        }
        all_ok
    }

    async fn run_pass(
        &mut self,
        files: &[PathBuf],
        cfg: &Arc<FileTailConfig>,
        sink: &Arc<dyn SourceSink>,
        metrics: &Arc<SourceMetrics>,
    ) -> bool {
        if files.is_empty() {
            return false;
        }
        if self.workers.len() == 1 {
            let w0 = self.workers[0].get_or_insert_with(TailWorkerState::new);
            if !self.unclaimed_cursors.is_empty() {
                for (k, v) in self.unclaimed_cursors.drain() {
                    w0.cursors.entry(k.clone()).or_insert(v);
                    w0.committed_cursors.entry(k).or_insert(v);
                }
            }
            let mut made_progress = false;
            for f in files {
                if w0.has_pending() {
                    break;
                }
                if tail_file_once(f, cfg, w0, Some(sink), metrics) {
                    made_progress = true;
                }
            }
            return made_progress;
        }

        let buckets = self.assign_buckets(files);
        let active_count = buckets.iter().filter(|b| !b.is_empty()).count();
        if active_count <= 1 {
            let mut made_progress = false;
            for (idx, bucket) in buckets.into_iter().enumerate() {
                if !bucket.is_empty()
                    && let Some(Some(w)) = self.workers.get_mut(idx)
                {
                    for f in &bucket {
                        if tail_file_once(f, cfg, w, Some(sink), metrics) {
                            made_progress = true;
                        }
                    }
                }
            }
            return made_progress;
        }

        let mut handles = Vec::with_capacity(active_count);
        for (idx, bucket) in buckets.into_iter().enumerate() {
            if bucket.is_empty() {
                continue;
            }
            let Some(mut state) = self.workers[idx].take() else {
                continue;
            };
            let cfg_c = Arc::clone(cfg);
            let sink_c = Arc::clone(sink);
            let metrics_c = Arc::clone(metrics);
            handles.push(tokio::task::spawn_blocking(move || {
                let mut progress = false;
                for f in &bucket {
                    if tail_file_once(f, &cfg_c, &mut state, Some(&sink_c), &metrics_c) {
                        progress = true;
                    }
                }
                (idx, state, progress)
            }));
        }

        let mut made_progress = false;
        for handle in handles {
            if let Ok((idx, state, progress)) = handle.await {
                self.workers[idx] = Some(state);
                if progress {
                    made_progress = true;
                }
            }
        }
        made_progress
    }

    fn flush_encoders(&mut self, sink: &Arc<dyn SourceSink>, metrics: &Arc<SourceMetrics>) {
        for w in self.workers.iter_mut().flatten() {
            let _ = w.flush_or_queue(sink, metrics);
        }
    }

    fn flush_idle(
        &mut self,
        default_service: &str,
        sink: &Arc<dyn SourceSink>,
        metrics: &Arc<SourceMetrics>,
    ) {
        for w in self.workers.iter_mut().flatten() {
            flush_idle_worker(w, default_service, sink, metrics);
        }
    }

    fn flush_shutdown(
        &mut self,
        default_service: &str,
        sink: &Arc<dyn SourceSink>,
        metrics: &Arc<SourceMetrics>,
    ) {
        for w in self.workers.iter_mut().flatten() {
            flush_shutdown_worker(w, default_service, sink, metrics);
        }
    }

    fn record_shutdown_unflushed(&mut self, metrics: &Arc<SourceMetrics>) {
        let mut remaining = 0u64;
        for w in self.workers.iter_mut().flatten() {
            if !w.pending.is_empty() {
                remaining = remaining.saturating_add(w.pending.len() as u64);
                w.pending.clear();
            }
        }
        if remaining > 0 {
            metrics
                .backpressure_drops
                .fetch_add(remaining, Ordering::Relaxed);
        }
    }

    fn save_checkpoints(&self, checkpoint_path: &str) {
        if checkpoint_path.trim().is_empty() {
            return;
        }
        if self.workers.len() == 1
            && self.unclaimed_cursors.is_empty()
            && let Some(Some(w0)) = self.workers.first()
        {
            save_checkpoints_atomic(checkpoint_path, &w0.committed_cursors);
            return;
        }
        let mut merged = self.unclaimed_cursors.clone();
        for w in self.workers.iter().flatten() {
            for (k, &v) in &w.committed_cursors {
                merged.insert(k.clone(), v);
            }
        }
        save_checkpoints_atomic(checkpoint_path, &merged);
    }
}

/// Spawn the checkpointed file & directory tailer.
///
/// # Errors
/// Returns `std::io::Error` if enabled with empty `paths`.
pub fn spawn_file_tail_source(
    cfg: &FileTailConfig,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<FileTailHandle> {
    if !cfg.enabled {
        return Ok(FileTailHandle { task: None });
    }
    if cfg.paths.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "sources.files.paths must be non-empty when enabled",
        ));
    }
    let cfg = Arc::new(cfg.clone());

    let task = tokio::spawn(async move {
        let poll_dur = Duration::from_millis(cfg.poll_interval_ms.clamp(20, 10_000));
        let retry_dur = poll_dur.min(Duration::from_millis(25));
        let mut pool = TailWorkerPool::new(&cfg);
        let mut files = expand_watch_paths(&cfg.paths);
        let mut uncheckpointed = false;
        let mut chunks_since_ckpt = 0usize;
        let mut last_ckpt = Instant::now();

        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            if pool.has_pending() {
                if !pool.drain_pending(&sink, &metrics) {
                    tokio::select! {
                        _ = shutdown_rx.changed() => break,
                        () = tokio::time::sleep(retry_dur) => {}
                    }
                    continue;
                }
                pool.save_checkpoints(&cfg.checkpoint_path);
                uncheckpointed = false;
                chunks_since_ckpt = 0;
                last_ckpt = Instant::now();
            }
            let made_progress = pool.run_pass(&files, &cfg, &sink, &metrics).await;
            if pool.has_pending() {
                uncheckpointed = true;
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    () = tokio::time::sleep(retry_dur) => {}
                }
                continue;
            }
            if made_progress {
                uncheckpointed = true;
                chunks_since_ckpt += 1;
                if chunks_since_ckpt >= TAIL_CHECKPOINT_CHUNKS
                    || last_ckpt.elapsed() >= TAIL_CHECKPOINT_INTERVAL
                {
                    pool.flush_encoders(&sink, &metrics);
                    pool.save_checkpoints(&cfg.checkpoint_path);
                    uncheckpointed = pool.has_pending();
                    chunks_since_ckpt = 0;
                    last_ckpt = Instant::now();
                    files = expand_watch_paths(&cfg.paths);
                }
                tokio::task::yield_now().await;
                continue;
            }

            // Idle flush of buffered multiline stack traces and any trailing < batch_max records.
            pool.flush_idle(&cfg.default_service, &sink, &metrics);
            if pool.has_pending() {
                uncheckpointed = true;
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    () = tokio::time::sleep(retry_dur) => {}
                }
                continue;
            }
            if uncheckpointed {
                pool.save_checkpoints(&cfg.checkpoint_path);
                uncheckpointed = false;
                chunks_since_ckpt = 0;
                last_ckpt = Instant::now();
            }
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                () = tokio::time::sleep(poll_dur) => {}
            }
            files = expand_watch_paths(&cfg.paths);
        }

        // Bounded final flush & checkpoint commit on shutdown (committed_cursors only advances
        // for batches accepted by sink; any still-pending batch leaves checkpoint at last safe offset).
        pool.flush_shutdown(&cfg.default_service, &sink, &metrics);
        let deadline = tokio::time::Instant::now() + Duration::from_millis(250);
        while pool.has_pending() && tokio::time::Instant::now() < deadline {
            if pool.drain_pending(&sink, &metrics) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        pool.record_shutdown_unflushed(&metrics);
        pool.save_checkpoints(&cfg.checkpoint_path);
    });

    Ok(FileTailHandle { task: Some(task) })
}

fn flush_or_queue_tail_enc(
    enc: &mut OtlpLogBatchEncoder,
    pending: &mut VecDeque<(Bytes, usize)>,
    sink: &Arc<dyn SourceSink>,
    metrics: &Arc<SourceMetrics>,
) {
    if let Some((payload, n)) = enc.finish() {
        if pending.is_empty() && sink.send_logs(payload.clone()) {
            metrics.file_lines.fetch_add(n as u64, Ordering::Relaxed);
        } else {
            pending.push_back((payload, n));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::scan_export_logs_request;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use http::{Response, StatusCode};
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

    #[tokio::test]
    async fn live_file_tailer_handles_globs_multiline_rotation_and_checkpoint_restart() {
        let dir = std::env::temp_dir().join(format!("hallow-tail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log_file = dir.join("app.log");
        let ckpt_file = dir.join("ckpt.json");

        std::fs::write(
            &log_file,
            "2026-12-23 ERROR NullPointerException\n\tat com.app.Main.run(Main.java:10)\nCaused by: io.Err\n2026-12-23 INFO recovered\n",
        )
        .unwrap();

        let sink = Arc::new(CaptureSink::default());
        let metrics = Arc::new(SourceMetrics::default());
        let (tx, rx) = watch::channel(false);

        assert!(
            spawn_file_tail_source(
                &FileTailConfig::default(),
                Arc::clone(&sink) as Arc<dyn SourceSink>,
                Arc::clone(&metrics),
                rx.clone(),
            )
            .unwrap()
            .task
            .is_none()
        );
        assert!(
            spawn_file_tail_source(
                &FileTailConfig {
                    enabled: true,
                    ..Default::default()
                },
                Arc::clone(&sink) as Arc<dyn SourceSink>,
                Arc::clone(&metrics),
                rx.clone(),
            )
            .is_err()
        );

        let cfg = FileTailConfig {
            enabled: true,
            paths: vec![format!("{}/*.log", dir.display())],
            checkpoint_path: ckpt_file.to_string_lossy().into_owned(),
            poll_interval_ms: 25,
            multiline: true,
            ..Default::default()
        };
        let handle = spawn_file_tail_source(
            &cfg,
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx,
        )
        .unwrap();

        wait_until(
            || metrics.file_lines.load(Ordering::Relaxed) >= 2,
            Duration::from_secs(3),
        )
        .await;
        assert_eq!(metrics.file_lines.load(Ordering::Relaxed), 2);

        // Append + verify live follow
        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&log_file)
                .unwrap();
            writeln!(f, "2026-12-23 INFO line3").unwrap();
        }
        wait_until(
            || metrics.file_lines.load(Ordering::Relaxed) >= 3,
            Duration::from_secs(3),
        )
        .await;
        assert_eq!(metrics.file_lines.load(Ordering::Relaxed), 3);

        // Shut down & restart with SAME checkpoint -> must NOT re-emit the 3 previous events!
        let _ = tx.send(true);
        handle.join().await;
        assert!(ckpt_file.exists());

        let (tx2, rx2) = watch::channel(false);
        let handle2 = spawn_file_tail_source(
            &cfg,
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx2,
        )
        .unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(metrics.file_lines.load(Ordering::Relaxed), 3);

        // Simulate copytruncate rotation (shrink file below checkpoint offset) -> resets to 0!
        std::fs::write(&log_file, "rotated-line\n").unwrap();
        wait_until(
            || metrics.file_lines.load(Ordering::Relaxed) >= 4,
            Duration::from_secs(3),
        )
        .await;
        let _ = tx2.send(true);
        handle2.join().await;
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(metrics.file_lines.load(Ordering::Relaxed), 4);
        assert!(glob_matches("app-*.log", "app-01.log"));
        assert!(glob_matches("a?c", "abc"));
        assert!(!glob_matches("*.txt", "app.log"));
    }

    async fn wait_until<F: Fn() -> bool>(cond: F, timeout: Duration) {
        let deadline = tokio::time::Instant::now() + timeout;
        while !cond() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    struct RejectSink;
    impl SourceSink for RejectSink {
        fn send_logs(&self, _: Bytes) -> bool {
            false
        }
        fn send_metrics(&self, _: Bytes) -> bool {
            false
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

        // 3. Non-multiline explicit file path tail + backpressure drop branch
        let dir = std::env::temp_dir().join(format!("hallow-tail2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("plain.log");
        std::fs::write(&p, "one\r\ntwo\npartial-no-nl").unwrap();
        let cfg = FileTailConfig {
            enabled: true,
            paths: vec![p.to_string_lossy().into_owned()],
            multiline: false,
            start_at_beginning: true,
            ..Default::default()
        };
        let mut state = TailWorkerState::new();
        let metrics = Arc::new(SourceMetrics::default());
        assert_eq!(expand_watch_paths(&cfg.paths).len(), 1);
        assert!(tail_file_once(&p, &cfg, &mut state, None, &metrics));
        assert_eq!(state.enc.len(), 2);

        // Refused batch is retained in pending (never thrown away) and committed_cursors stays at 0
        assert!(!state.flush_or_queue(&(Arc::new(RejectSink) as Arc<dyn SourceSink>), &metrics));
        assert!(state.has_pending());
        assert_eq!(
            state.committed_cursors[&p.to_string_lossy().into_owned()].offset,
            0
        );
        // Once sink recovers, pending drains cleanly and committed_cursors advances
        let ok_sink = Arc::new(CaptureSink::default());
        assert!(state.drain_pending(&(Arc::clone(&ok_sink) as Arc<dyn SourceSink>), &metrics));
        assert!(!state.has_pending());
        assert_eq!(metrics.file_lines.load(Ordering::Relaxed), 2);
        assert!(state.committed_cursors[&p.to_string_lossy().into_owned()].offset > 0);

        // 3b. Recursive `**` globbing + CRI partial reassembly + Docker JSON + K8s pod path metadata
        let pod_dir = dir.join("var/log/pods/prod_payments-7d9_abc12345/app");
        std::fs::create_dir_all(&pod_dir).unwrap();
        let cri_log = pod_dir.join("0.log");
        std::fs::write(
            &cri_log,
            "2026-12-25T10:15:30.123456789Z stdout P hello \n2026-12-25T10:15:30.123456790Z stdout F world\n{\"log\":\"docker line\\n\",\"stream\":\"stderr\",\"time\":\"2026-12-25T10:15:31.000000000Z\"}\n",
        )
        .unwrap();
        let glob_pat = format!("{}/var/log/pods/**/*.log", dir.display());
        let found = expand_watch_paths(&[glob_pat]);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0], cri_log);
        assert!(tail_file_once(&cri_log, &cfg, &mut state, None, &metrics));
        assert_eq!(state.enc.len(), 2);
        assert_eq!(
            metrics
                .edge
                .container_logs_unwrapped
                .load(Ordering::Relaxed),
            2
        );
        assert_eq!(
            metrics
                .edge
                .cri_partials_reassembled
                .load(Ordering::Relaxed),
            1
        );
        let (wire_cri, _) = state.enc.finish().unwrap();
        let mut bodies = Vec::new();
        let mut svcs = Vec::new();
        let _ = crate::wire::scan_export_logs_request(&wire_cri, |rec| {
            bodies.push(String::from_utf8_lossy(rec.body).into_owned());
            svcs.push(String::from_utf8_lossy(rec.service_name).into_owned());
        });
        assert_eq!(bodies, vec!["hello world", "docker line"]);
        assert_eq!(svcs, vec!["app", "app"]);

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
        let _ = std::fs::remove_dir_all(&dir);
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

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn file_tailer_drains_multi_chunk_cri_log_without_poll_sleeps_and_handles_long_lines() {
        let dir = std::env::temp_dir().join(format!("hallow-tail-fast-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let pod_dir = dir.join("var/log/pods/prod_checkout-0_uid99/api");
        std::fs::create_dir_all(&pod_dir).unwrap();
        let log_file = pod_dir.join("0.log");
        let ckpt_file = dir.join("fast.ckpt.json");

        // Write > 4.2 MiB (> 8 chunks of 512 KiB) of CRI lines (with 10% P+F partials) so both
        // zero-sleep catchup AND periodic 8-chunk checkpointing are exercised.
        let mut payload = Vec::with_capacity(4_500_000);
        let mut expected_events = 0u64;
        for i in 0..45_000u32 {
            if i % 10 == 0 {
                let _ = writeln!(
                    payload,
                    "2026-12-25T10:15:30.{i:09}Z stdout P part1-event-{i:06}-padding-abcdefghijkl"
                );
                let _ = writeln!(
                    payload,
                    "2026-12-25T10:15:30.{i:09}Z stdout F -part2-tail-mnopqrstuvwxyz"
                );
            } else {
                let _ = writeln!(
                    payload,
                    "2026-12-25T10:15:30.{i:09}Z stdout F full-event-{i:06}-payload-0123456789abcdef0123456789"
                );
            }
            expected_events += 1;
        }
        assert!(payload.len() > TAIL_READ_CHUNK_BYTES * 8);
        std::fs::write(&log_file, &payload).unwrap();

        let sink = Arc::new(CaptureSink::default());
        let metrics = Arc::new(SourceMetrics::default());
        let (tx, rx) = watch::channel(false);
        let cfg = FileTailConfig {
            enabled: true,
            paths: vec![format!("{}/var/log/pods/**/*.log", dir.display())],
            checkpoint_path: ckpt_file.to_string_lossy().into_owned(),
            poll_interval_ms: 2_000, // Huge poll sleep: must NOT be hit between chunks!
            batch_max_lines: 256,
            start_at_beginning: true,
            ..Default::default()
        };

        let started = Instant::now();
        let handle = spawn_file_tail_source(
            &cfg,
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx,
        )
        .unwrap();

        wait_until(
            || metrics.file_lines.load(Ordering::Relaxed) >= expected_events,
            Duration::from_secs(5),
        )
        .await;
        let elapsed = started.elapsed();

        assert_eq!(metrics.file_lines.load(Ordering::Relaxed), expected_events);
        assert_eq!(
            metrics
                .edge
                .container_logs_unwrapped
                .load(Ordering::Relaxed),
            expected_events
        );
        assert_eq!(
            metrics
                .edge
                .cri_partials_reassembled
                .load(Ordering::Relaxed),
            4_500
        );
        // Must have streamed many per-batch_max_lines OTLP payloads rather than 1 giant blob
        let batch_count = sink.logs.lock().unwrap().len();
        assert!(
            batch_count >= 170,
            "expected streamed batches, got {batch_count}"
        );
        // Must finish in far less than 9 * 2_000ms = 18s (zero poll sleeps during catchup!)
        assert!(
            elapsed < Duration::from_millis(1_800),
            "multi-chunk drain took too long ({elapsed:?}), poll sleep likely hit"
        );

        // Append a dangling CRI partial and shut down -> shutdown flushes the partial cleanly
        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&log_file)
                .unwrap();
            writeln!(
                f,
                "2026-12-25T10:15:31.000000001Z stderr P dangling-on-shutdown"
            )
            .unwrap();
        }
        // Trigger a direct test of >512 KiB single-line extension + CRI multiline + rotation CRI flush
        let oversized_file = dir.join("long.log");
        let mut long_line = vec![b'x'; TAIL_READ_CHUNK_BYTES + 2048];
        long_line.push(b'\n');
        std::fs::write(&oversized_file, &long_line).unwrap();
        let mut st = TailWorkerState::new();
        let single_cfg = FileTailConfig {
            enabled: true,
            paths: vec![oversized_file.to_string_lossy().into_owned()],
            batch_max_lines: 1,
            ..Default::default()
        };
        let local_sink: Arc<dyn SourceSink> = Arc::new(CaptureSink::default());
        let local_metrics = Arc::new(SourceMetrics::default());
        assert!(tail_file_once(
            &oversized_file,
            &single_cfg,
            &mut st,
            Some(&local_sink),
            &local_metrics
        ));
        assert_eq!(local_metrics.file_lines.load(Ordering::Relaxed), 1);

        // Rotation with dangling CRI partial + multiline CRI batch flush
        let ml_file = dir.join("cri-ml.log");
        std::fs::write(
            &ml_file,
            "2026-12-25T10:15:30Z stdout F ERROR boom\n2026-12-25T10:15:30Z stdout F \tat frame1\n2026-12-25T10:15:30Z stdout F INFO ok\n2026-12-25T10:15:30Z stdout P hanging",
        )
        .unwrap();
        // Append trailing newline for the hanging partial so it enters the CRI partial buffer
        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&ml_file)
                .unwrap();
            writeln!(f).unwrap();
        }
        let ml_cfg = FileTailConfig {
            enabled: true,
            paths: vec![ml_file.to_string_lossy().into_owned()],
            multiline: true,
            batch_max_lines: 1,
            ..Default::default()
        };
        assert!(tail_file_once(
            &ml_file,
            &ml_cfg,
            &mut st,
            Some(&local_sink),
            &local_metrics
        ));
        // Shrink file (copytruncate) -> flushes the buffered `hanging` CRI partial!
        std::fs::write(&ml_file, "").unwrap();
        assert!(tail_file_once(
            &ml_file,
            &ml_cfg,
            &mut st,
            Some(&local_sink),
            &local_metrics
        ));
        flush_shutdown_worker(&mut st, "file-tail", &local_sink, &local_metrics);
        assert!(local_metrics.file_lines.load(Ordering::Relaxed) >= 4);

        let _ = tx.send(true);
        handle.join().await;
        assert!(ckpt_file.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn file_tailer_concurrent_tail_workers_partitions_files_rotates_and_resumes_checkpoints()
    {
        let dir = std::env::temp_dir().join(format!("hallow-tail-workers-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ckpt_file = dir.join("workers.ckpt.json");

        // Create 4 files (> 600 KiB each) so tail_workers=2 drains them concurrently across chunks.
        let mut expected_total = 0u64;
        let mut paths = Vec::new();
        for f_idx in 0..4usize {
            let fp = dir.join(format!("pod-{f_idx}.log"));
            let mut buf = Vec::with_capacity(650_000);
            for line_idx in 0..7_000u32 {
                let _ = writeln!(
                    buf,
                    "2026-12-25T10:15:30.{line_idx:09}Z stdout F worker-file-{f_idx}-line-{line_idx:05}-payload-0123456789abcdef"
                );
                expected_total += 1;
            }
            std::fs::write(&fp, &buf).unwrap();
            paths.push(fp);
        }

        let sink = Arc::new(CaptureSink::default());
        let metrics = Arc::new(SourceMetrics::default());
        let (tx, rx) = watch::channel(false);
        let cfg = FileTailConfig {
            enabled: true,
            paths: vec![format!("{}/*.log", dir.display())],
            checkpoint_path: ckpt_file.to_string_lossy().into_owned(),
            poll_interval_ms: 25,
            batch_max_lines: 256,
            tail_workers: 2,
            ..Default::default()
        };

        let handle = spawn_file_tail_source(
            &cfg,
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx,
        )
        .unwrap();

        wait_until(
            || metrics.file_lines.load(Ordering::Relaxed) >= expected_total,
            Duration::from_secs(5),
        )
        .await;
        assert_eq!(metrics.file_lines.load(Ordering::Relaxed), expected_total);

        // Shut down and restart with the same checkpoint -> must NOT re-emit any lines!
        let _ = tx.send(true);
        handle.join().await;
        assert!(ckpt_file.exists());

        let (tx2, rx2) = watch::channel(false);
        let handle2 = spawn_file_tail_source(
            &cfg,
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx2,
        )
        .unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(metrics.file_lines.load(Ordering::Relaxed), expected_total);

        // Rotate one file via copytruncate and append to another -> both workers pick up changes
        std::fs::write(
            &paths[0],
            "2026-12-25T10:15:35.000000001Z stdout F rotated-worker-0\n",
        )
        .unwrap();
        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&paths[1])
                .unwrap();
            writeln!(
                f,
                "2026-12-25T10:15:35.000000002Z stderr F appended-worker-1"
            )
            .unwrap();
        }
        wait_until(
            || metrics.file_lines.load(Ordering::Relaxed) >= expected_total + 2,
            Duration::from_secs(3),
        )
        .await;
        assert_eq!(
            metrics.file_lines.load(Ordering::Relaxed),
            expected_total + 2
        );
        let _ = tx2.send(true);
        handle2.join().await;

        // Also exercise tail_workers > 1 with a single file (inline fast path, active_count <= 1)
        let solo_dir = dir.join("solo");
        std::fs::create_dir_all(&solo_dir).unwrap();
        let solo_file = solo_dir.join("only.log");
        std::fs::write(&solo_file, "solo-1\nsolo-2\n").unwrap();
        let solo_metrics = Arc::new(SourceMetrics::default());
        let (stx, srx) = watch::channel(false);
        let solo_handle = spawn_file_tail_source(
            &FileTailConfig {
                enabled: true,
                paths: vec![solo_file.to_string_lossy().into_owned()],
                poll_interval_ms: 25,
                tail_workers: 4,
                ..Default::default()
            },
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&solo_metrics),
            srx,
        )
        .unwrap();
        wait_until(
            || solo_metrics.file_lines.load(Ordering::Relaxed) >= 2,
            Duration::from_secs(2),
        )
        .await;
        assert_eq!(solo_metrics.file_lines.load(Ordering::Relaxed), 2);
        let _ = stx.send(true);
        solo_handle.join().await;

        let _ = std::fs::remove_dir_all(&dir);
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
