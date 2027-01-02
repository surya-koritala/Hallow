#![forbid(unsafe_code)]
//! Pure-Rust cloud streaming sources and destination payload/auth helpers
//! (`#![forbid(unsafe_code)]`, 0 external crate additions):
//!
//! 1. **AWS Kinesis Data Streams (`[sources.kinesis]` + destination helpers):**
//!    Pure-Rust AWS `SigV4` JSON-RPC signing (`Kinesis_20131202.ListShards`,
//!    `GetShardIterator`, `GetRecords`, and `PutRecords` encoding/signing) with
//!    atomic `tmp + rename` shard sequence-number checkpointing.
//! 2. **Google Cloud Pub/Sub (`[sources.pubsub]` + destination helpers):**
//!    Pure-Rust `OAuth2` Service Account RS256 JWT minting + token exchange caching,
//!    static bearer token, or emulator no-auth mode; polls `:pull`, Base64-decodes
//!    `receivedMessages[].message.data`, emits OTLP logs, and calls `:acknowledge`.
//! 3. **Azure Event Hubs (`EventHubsSourceConfig` + SAS helpers):**
//!    Converts cleanly into a TLS `SASL/PLAIN` [`KafkaSourceConfig`] targeting
//!    `{namespace}.servicebus.windows.net:9093`, plus pure-Rust HMAC-SHA256
//!    `SharedAccessSignature` token generation and Event Hubs batch JSON encoding.

use crate::config::ClientTlsConfig;
use crate::destinations::{ExtractedLog, push_json_str, utf8_lossy};
use crate::sources::collectors::encode_base64;
use crate::sources::streaming::KafkaSourceConfig;
use crate::sources::{
    API_TIMEOUT, OtlpLogBatchEncoder, SourceMetrics, SourceSink, mini_json, resolve_secret,
};
use crate::tls::{HallowHttpClient, build_http_client, read_body};
use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_TYPE, HOST, USER_AGENT};
use http::{Method, Request, StatusCode, Uri};
use http_body_util::Full;
use ring::rand::SystemRandom;
use ring::signature::{self, RsaKeyPair};
use ring::{digest, hmac};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::timeout;

const MAX_CLOUD_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
const KINESIS_CONTENT_TYPE: &str = "application/x-amz-json-1.1";
const KINESIS_LIST_SHARDS_TARGET: &str = "Kinesis_20131202.ListShards";
const KINESIS_GET_ITERATOR_TARGET: &str = "Kinesis_20131202.GetShardIterator";
const KINESIS_GET_RECORDS_TARGET: &str = "Kinesis_20131202.GetRecords";
const DEFAULT_PUBSUB_ENDPOINT: &str = "https://pubsub.googleapis.com";
const DEFAULT_GCP_TOKEN_URI: &str = "https://oauth2.googleapis.com/token";
const PUBSUB_OAUTH_SCOPE: &str = "https://www.googleapis.com/auth/pubsub";
const KINESIS_MAX_PARTITION_KEY_BYTES: usize = 256;

// ============================================================================
// Shared Encoding, Crypto, Time & Checkpoint Helpers
// ============================================================================

/// Pure-Rust strict padded RFC 4648 standard Base64 decoder (ignores ASCII whitespace).
///
/// Returns `None` on invalid characters, unaligned length, or malformed padding.
pub fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let mut cleaned = Vec::with_capacity(input.len());
    for b in input.bytes() {
        if !b.is_ascii_whitespace() {
            cleaned.push(b);
        }
    }
    if cleaned.is_empty() {
        return Some(Vec::new());
    }
    if !cleaned.len().is_multiple_of(4) {
        return None;
    }

    let mut out = Vec::with_capacity((cleaned.len() / 4) * 3);
    let total_chunks = cleaned.len() / 4;
    for (idx, chunk) in cleaned.chunks_exact(4).enumerate() {
        let is_last = idx + 1 == total_chunks;
        let pad_count = match (chunk[2] == b'=', chunk[3] == b'=') {
            (false, false) => 0,
            (false, true) => 1,
            (true, true) => 2,
            (true, false) => return None,
        };
        if chunk[0] == b'=' || chunk[1] == b'=' || (pad_count > 0 && !is_last) {
            return None;
        }
        let v0 = b64_val(chunk[0])?;
        let v1 = b64_val(chunk[1])?;
        let v2 = if pad_count >= 2 {
            0
        } else {
            b64_val(chunk[2])?
        };
        let v3 = if pad_count >= 1 {
            0
        } else {
            b64_val(chunk[3])?
        };
        let triple =
            (u32::from(v0) << 18) | (u32::from(v1) << 12) | (u32::from(v2) << 6) | u32::from(v3);
        out.push(((triple >> 16) & 0xFF) as u8);
        if pad_count < 2 {
            out.push(((triple >> 8) & 0xFF) as u8);
        }
        if pad_count == 0 {
            out.push((triple & 0xFF) as u8);
        }
    }
    Some(out)
}

const fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn base64url_encode(input: &[u8]) -> String {
    let mut encoded = encode_base64(input);
    while encoded.ends_with('=') {
        encoded.pop();
    }
    encoded.replace('+', "-").replace('/', "_")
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

fn percent_encode_rfc3986(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn format_amz_date(secs: u64) -> String {
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (y, m, d) = civil_from_days(i64::try_from(days).unwrap_or(0));
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    format!("{y:04}{m:02}{d:02}T{hh:02}{mm:02}{ss:02}Z")
}

fn format_amz_date_now() -> String {
    format_amz_date(unix_now_secs())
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

fn format_log_record_json(log: &ExtractedLog) -> String {
    if !log.document.is_empty() {
        return log.document.clone();
    }
    let mut out = String::with_capacity(log.body.len() + log.service_name.len() + 96);
    let _ = write!(out, "{{\"timestamp_ns\":{},\"severity\":", log.timestamp_ns);
    push_json_str(&mut out, &log.severity_text);
    out.push_str(",\"service\":");
    push_json_str(&mut out, &log.service_name);
    out.push_str(",\"body\":");
    push_json_str(&mut out, &log.body);
    out.push_str(&utf8_lossy(&log.fields));
    out.push('}');
    out
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

pub(super) fn load_string_map_checkpoint(path: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return map;
    }
    if let Ok(raw) = std::fs::read(trimmed) {
        let _ = mini_json::for_each_object_field(&raw, |k, v| {
            let val = mini_json::value_as_string(v);
            if !val.is_empty() {
                map.insert(k.to_owned(), val);
            }
        });
    }
    map
}

static CHECKPOINT_LOG: crate::obslog::RateLimitedLog = crate::obslog::RateLimitedLog::new();

pub(super) fn save_string_map_checkpoint(path: &str, map: &HashMap<String, String>) {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return;
    }
    if let Some(parent) = Path::new(trimmed).parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = std::fs::create_dir_all(parent);
    }
    let mut out = String::from("{");
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort();
    for (i, k) in keys.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(&mut out, k);
        out.push(':');
        push_json_str(&mut out, &map[*k]);
    }
    out.push('}');
    let tmp = format!("{trimmed}.tmp");
    if let Err(e) =
        std::fs::write(&tmp, out.as_bytes()).and_then(|()| std::fs::rename(&tmp, trimmed))
    {
        CHECKPOINT_LOG.emit(
            crate::config::LogLevel::Error,
            "checkpoint_not_saved",
            &[("path", trimmed), ("error", &e.to_string())],
        );
    }
}

fn extract_host_and_path(endpoint: &str) -> (String, String) {
    if let Ok(uri) = endpoint.parse::<Uri>() {
        let host = uri
            .authority()
            .map_or_else(String::new, |a| a.as_str().to_owned());
        let path = if uri.path().is_empty() {
            "/".to_owned()
        } else {
            uri.path().to_owned()
        };
        return (host, path);
    }
    (endpoint.to_owned(), "/".to_owned())
}

// ============================================================================
// 1. AWS Kinesis Data Streams (`[sources.kinesis]` + Destination Helpers)
// ============================================================================

/// Declarative `[sources.kinesis]` configuration.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct KinesisSourceConfig {
    pub enabled: bool,
    pub stream_name: String,
    pub region: String,
    pub endpoint: String,
    pub shard_iterator_type: String,
    pub poll_interval_ms: u64,
    pub limit: u32,
    pub access_key_id: String,
    pub access_key_id_env: String,
    pub secret_access_key: String,
    pub secret_access_key_env: String,
    pub session_token: String,
    pub session_token_env: String,
    pub checkpoint_path: String,
    pub default_service: String,
    pub tls: ClientTlsConfig,
}

impl Default for KinesisSourceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            stream_name: String::new(),
            region: "us-east-1".to_owned(),
            endpoint: String::new(),
            shard_iterator_type: "LATEST".to_owned(),
            poll_interval_ms: 1_000,
            limit: 1_000,
            access_key_id: String::new(),
            access_key_id_env: String::new(),
            secret_access_key: String::new(),
            secret_access_key_env: String::new(),
            session_token: String::new(),
            session_token_env: String::new(),
            checkpoint_path: String::new(),
            default_service: "kinesis".to_owned(),
            tls: ClientTlsConfig::default(),
        }
    }
}

/// Handle to a live AWS Kinesis Data Streams pull worker task.
#[derive(Debug)]
pub struct KinesisSourceHandle {
    task: Option<JoinHandle<()>>,
}

impl KinesisSourceHandle {
    /// Wait for the Kinesis pull worker to stop after shutdown.
    pub async fn join(self) {
        if let Some(t) = self.task {
            let _ = t.await;
        }
    }
}

/// Pure-Rust AWS `SigV4` `Authorization` header signer for JSON-RPC services (e.g. Kinesis).
///
/// Signs canonical headers `content-type;host;x-amz-date;x-amz-target` (plus
/// `x-amz-security-token` in alphabetical order when `session_token` is non-empty).
#[allow(clippy::too_many_arguments)]
pub fn sign_aws_json_rpc(
    host: &str,
    canonical_uri: &str,
    region: &str,
    service: &str,
    amz_date: &str,
    amz_target: &str,
    content_type: &str,
    payload: &[u8],
    access_key: &str,
    secret_key: &str,
    session_token: Option<&str>,
) -> String {
    let date_stamp = &amz_date[..amz_date.len().min(8)];
    let uri = if canonical_uri.is_empty() {
        "/"
    } else {
        canonical_uri
    };
    let payload_hash = hex_lower(digest::digest(&digest::SHA256, payload).as_ref());
    let ct = content_type.trim();
    let h = host.trim();
    let dt = amz_date.trim();
    let tgt = amz_target.trim();
    let tok = session_token.map(str::trim).filter(|t| !t.is_empty());

    let (canonical_headers, signed_headers) = if let Some(security_tok) = tok {
        (
            format!(
                "content-type:{ct}\nhost:{h}\nx-amz-date:{dt}\nx-amz-security-token:{security_tok}\nx-amz-target:{tgt}\n"
            ),
            "content-type;host;x-amz-date;x-amz-security-token;x-amz-target",
        )
    } else {
        (
            format!("content-type:{ct}\nhost:{h}\nx-amz-date:{dt}\nx-amz-target:{tgt}\n"),
            "content-type;host;x-amz-date;x-amz-target",
        )
    };

    let canonical_req =
        format!("POST\n{uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
    let req_hash = hex_lower(digest::digest(&digest::SHA256, canonical_req.as_bytes()).as_ref());
    let scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{dt}\n{scope}\n{req_hash}");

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

/// Encode extracted OTLP logs into an AWS Kinesis `PutRecords` JSON request body.
pub fn encode_kinesis_put_records_json(stream_name: &str, logs: &[ExtractedLog]) -> String {
    let mut out = String::with_capacity(logs.len() * 192 + stream_name.len() + 32);
    out.push_str("{\"StreamName\":");
    push_json_str(&mut out, stream_name);
    out.push_str(",\"Records\":[");
    for (idx, log) in logs.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let rec_json = format_log_record_json(log);
        let data_b64 = encode_base64(rec_json.as_bytes());
        let pk_raw = if log.service_name.is_empty() {
            "hallow"
        } else {
            truncate_utf8(&log.service_name, KINESIS_MAX_PARTITION_KEY_BYTES)
        };
        out.push_str("{\"Data\":");
        push_json_str(&mut out, &data_b64);
        out.push_str(",\"PartitionKey\":");
        push_json_str(&mut out, pk_raw);
        out.push('}');
    }
    out.push_str("]}");
    out
}

#[derive(Clone)]
struct AwsCreds {
    access_key: String,
    secret_key: String,
    session_token: Option<String>,
}

fn resolve_kinesis_creds(cfg: &KinesisSourceConfig) -> Option<AwsCreds> {
    let ak = resolve_secret(&cfg.access_key_id_env, &cfg.access_key_id)
        .or_else(|| resolve_secret("AWS_ACCESS_KEY_ID", ""))?;
    let sk = resolve_secret(&cfg.secret_access_key_env, &cfg.secret_access_key)
        .or_else(|| resolve_secret("AWS_SECRET_ACCESS_KEY", ""))?;
    let tok = resolve_secret(&cfg.session_token_env, &cfg.session_token)
        .or_else(|| resolve_secret("AWS_SESSION_TOKEN", ""));
    Some(AwsCreds {
        access_key: ak,
        secret_key: sk,
        session_token: tok,
    })
}

fn resolve_kinesis_endpoint(cfg: &KinesisSourceConfig) -> String {
    let over = cfg.endpoint.trim().trim_end_matches('/');
    if !over.is_empty() {
        return over.to_owned();
    }
    format!("https://kinesis.{}.amazonaws.com", cfg.region.trim())
}

enum RpcOutcome {
    Ok(Bytes),
    AuthError,
    Error,
}

async fn kinesis_rpc_post(
    client: &HallowHttpClient,
    endpoint: &str,
    region: &str,
    target: &str,
    body: String,
    creds: Option<&AwsCreds>,
) -> RpcOutcome {
    let (host, path) = extract_host_and_path(endpoint);
    let amz_date = format_amz_date_now();
    let payload_bytes = body.into_bytes();

    let mut req_b = Request::builder()
        .method(Method::POST)
        .uri(endpoint)
        .header(CONTENT_TYPE, KINESIS_CONTENT_TYPE)
        .header(HOST, &host)
        .header("x-amz-date", &amz_date)
        .header("x-amz-target", target)
        .header(
            USER_AGENT,
            concat!("hallow-kinesis/", env!("CARGO_PKG_VERSION")),
        );

    if let Some(c) = creds {
        let auth = sign_aws_json_rpc(
            &host,
            &path,
            region,
            "kinesis",
            &amz_date,
            target,
            KINESIS_CONTENT_TYPE,
            &payload_bytes,
            &c.access_key,
            &c.secret_key,
            c.session_token.as_deref(),
        );
        req_b = req_b.header(AUTHORIZATION, auth);
        if let Some(tok) = c.session_token.as_deref().filter(|t| !t.is_empty()) {
            req_b = req_b.header("x-amz-security-token", tok);
        }
    }

    let Ok(req) = req_b.body(Full::new(Bytes::from(payload_bytes))) else {
        return RpcOutcome::Error;
    };
    let Ok(Ok(resp)) = timeout(API_TIMEOUT, client.request(req)).await else {
        return RpcOutcome::Error;
    };
    let status = resp.status();
    if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
        return RpcOutcome::AuthError;
    }
    if !status.is_success() {
        return RpcOutcome::Error;
    }
    read_body(resp, MAX_CLOUD_RESPONSE_BYTES, API_TIMEOUT)
        .await
        .map_or(RpcOutcome::Error, RpcOutcome::Ok)
}

/// The shards of the stream, and whether those are all of them.
async fn kinesis_list_shards(
    client: &HallowHttpClient,
    endpoint: &str,
    cfg: &KinesisSourceConfig,
    creds: Option<&AwsCreds>,
    metrics: &SourceMetrics,
) -> (Vec<String>, bool) {
    let mut shard_ids = Vec::new();
    let mut next_token: Option<String> = None;

    for _ in 0..64 {
        let mut req_body = String::from("{");
        if let Some(tok) = next_token.as_deref() {
            req_body.push_str("\"NextToken\":");
            push_json_str(&mut req_body, tok);
        } else {
            req_body.push_str("\"StreamName\":");
            push_json_str(&mut req_body, cfg.stream_name.trim());
        }
        req_body.push('}');

        let bytes = match kinesis_rpc_post(
            client,
            endpoint,
            &cfg.region,
            KINESIS_LIST_SHARDS_TARGET,
            req_body,
            creds,
        )
        .await
        {
            RpcOutcome::Ok(b) => b,
            RpcOutcome::AuthError => {
                metrics.rejected_auth.fetch_add(1, Ordering::Relaxed);
                return (shard_ids, false);
            }
            RpcOutcome::Error => return (shard_ids, false),
        };

        let mut page_next: Option<String> = None;
        let _ = mini_json::for_each_object_field(&bytes, |k, v| match k {
            "Shards" => {
                let _ = mini_json::for_each_array_item(v, |shard| {
                    let _ = mini_json::for_each_object_field(shard, |sk, sv| {
                        if sk == "ShardId" {
                            let id = mini_json::value_as_string(sv);
                            if !id.is_empty() {
                                shard_ids.push(id);
                            }
                        }
                    });
                });
            }
            "NextToken" if v != b"null" => {
                let s = mini_json::value_as_string(v);
                if !s.is_empty() {
                    page_next = Some(s);
                }
            }
            _ => {}
        });

        match page_next {
            Some(tok) => next_token = Some(tok),
            None => return (shard_ids, true),
        }
    }

    (shard_ids, false)
}

async fn kinesis_get_shard_iterator(
    client: &HallowHttpClient,
    endpoint: &str,
    cfg: &KinesisSourceConfig,
    shard_id: &str,
    place: &str,
    creds: Option<&AwsCreds>,
    metrics: &SourceMetrics,
) -> Option<String> {
    let mut body = String::from("{\"StreamName\":");
    push_json_str(&mut body, cfg.stream_name.trim());
    body.push_str(",\"ShardId\":");
    push_json_str(&mut body, shard_id);
    body.push_str(place);
    body.push('}');

    let bytes = match kinesis_rpc_post(
        client,
        endpoint,
        &cfg.region,
        KINESIS_GET_ITERATOR_TARGET,
        body,
        creds,
    )
    .await
    {
        RpcOutcome::Ok(b) => b,
        RpcOutcome::AuthError => {
            metrics.rejected_auth.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        RpcOutcome::Error => return None,
    };

    let mut iter = None;
    let _ = mini_json::for_each_object_field(&bytes, |k, v| {
        if k == "ShardIterator" && v != b"null" {
            let s = mini_json::value_as_string(v);
            if !s.is_empty() {
                iter = Some(s);
            }
        }
    });
    iter
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn parse_epoch_secs_to_ns(raw: &str) -> u64 {
    let Ok(secs) = raw.trim().parse::<f64>() else {
        return 0;
    };
    if !secs.is_finite() || secs <= 0.0 {
        return 0;
    }
    (secs * 1_000_000_000.0) as u64
}

fn decode_kinesis_records_response(
    bytes: &[u8],
    stream_name: &str,
    shard_id: &str,
    default_service: &str,
    metrics: &SourceMetrics,
) -> (Option<(Bytes, usize)>, Option<String>, Option<String>) {
    let mut enc = OtlpLogBatchEncoder::new("hallow.source.kinesis");
    let mut next_iter: Option<String> = None;
    let mut last_seq: Option<String> = None;
    let svc = if default_service.trim().is_empty() {
        "kinesis"
    } else {
        default_service.trim()
    };

    let _ = mini_json::for_each_object_field(bytes, |k, v| match k {
        "NextShardIterator" if v != b"null" => {
            let s = mini_json::value_as_string(v);
            if !s.is_empty() {
                next_iter = Some(s);
            }
        }
        "Records" => {
            let _ = mini_json::for_each_array_item(v, |rec| {
                let mut data_b64 = String::new();
                let mut seq = String::new();
                let mut partition_key = String::new();
                let mut ts_ns = 0u64;
                let _ = mini_json::for_each_object_field(rec, |rk, rv| match rk {
                    "Data" => data_b64 = mini_json::value_as_string(rv),
                    "SequenceNumber" => seq = mini_json::value_as_string(rv),
                    "PartitionKey" => partition_key = mini_json::value_as_string(rv),
                    "ApproximateArrivalTimestamp" => {
                        ts_ns = parse_epoch_secs_to_ns(&mini_json::value_as_string(rv));
                    }
                    _ => {}
                });
                let Some(decoded) = decode_base64(&data_b64) else {
                    metrics.rejected_bad_payload.fetch_add(1, Ordering::Relaxed);
                    return;
                };
                if !seq.is_empty() {
                    last_seq = Some(seq.clone());
                }
                enc.push_record(
                    svc.as_bytes(),
                    ts_ns,
                    9,
                    b"INFO",
                    &decoded,
                    &[
                        (b"aws.source", b"kinesis"),
                        (b"kinesis.stream", stream_name.as_bytes()),
                        (b"kinesis.shard_id", shard_id.as_bytes()),
                        (b"kinesis.partition_key", partition_key.as_bytes()),
                        (b"kinesis.sequence_number", seq.as_bytes()),
                    ],
                );
            });
        }
        _ => {}
    });

    (enc.finish(), next_iter, last_seq)
}

const LOOK_FOR_SHARDS_EVERY: Duration = Duration::from_secs(30);
/// How long a shard rests after an error, such as too many requests.
const AFTER_ERROR: Duration = Duration::from_secs(1);

struct KinesisPoller {
    client: HallowHttpClient,
    endpoint: String,
    cfg: KinesisSourceConfig,
    /// Those of the settings. Without them they come from the machine, and change now and then.
    creds: Option<AwsCreds>,
    checkpoints: HashMap<String, String>,
    shard_iterators: HashMap<String, String>,
    /// When to look for new shards, and for those that gave an error.
    next_look: Instant,
    /// Shards that were split or merged, with everything in them read.
    finished: HashSet<String>,
    /// The shards that were there at the start.
    first_shards: Option<HashSet<String>>,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
}

impl KinesisPoller {
    async fn current_creds(&self) -> Option<AwsCreds> {
        if self.creds.is_some() {
            return self.creds.clone();
        }
        let provider = crate::cloud_auth::global_aws_provider();
        let found = provider.get_credentials(&self.client).await?;
        Some(AwsCreds {
            access_key: found.access_key_id,
            secret_key: found.secret_access_key,
            session_token: found.session_token,
        })
    }

    /// Where to go on in a shard, for a request.
    fn place_in(&self, shard_id: &str) -> String {
        let mut place = String::from(",\"ShardIteratorType\":");
        if let Some(seq) = self.checkpoints.get(shard_id).filter(|seq| !seq.is_empty()) {
            place.push_str("\"AFTER_SEQUENCE_NUMBER\",\"StartingSequenceNumber\":");
            push_json_str(&mut place, seq);
            return place;
        }
        // One that comes later has nothing from before, so it is read from its start.
        let first = self.first_shards.as_ref();
        let position = match self.cfg.shard_iterator_type.trim() {
            _ if first.is_some_and(|first| !first.contains(shard_id)) => "TRIM_HORIZON",
            "" => "LATEST",
            position => position,
        };
        push_json_str(&mut place, position);
        place
    }

    async fn look_for_shards(
        &mut self,
        creds: Option<&AwsCreds>,
        shutdown_rx: &watch::Receiver<bool>,
    ) {
        self.next_look = Instant::now() + LOOK_FOR_SHARDS_EVERY;
        let (shards, is_complete) = kinesis_list_shards(
            &self.client,
            &self.endpoint,
            &self.cfg,
            creds,
            &self.metrics,
        )
        .await;
        if is_complete {
            if self.first_shards.is_none() && !shards.is_empty() {
                self.first_shards = Some(shards.iter().cloned().collect());
            }
            self.finished.retain(|shard_id| shards.contains(shard_id));
        }
        for shard_id in shards {
            if *shutdown_rx.borrow() {
                return;
            }
            if self.finished.contains(&shard_id) || self.shard_iterators.contains_key(&shard_id) {
                continue;
            }
            let iterator = kinesis_get_shard_iterator(
                &self.client,
                &self.endpoint,
                &self.cfg,
                &shard_id,
                &self.place_in(&shard_id),
                creds,
                &self.metrics,
            )
            .await;
            if let Some(iterator) = iterator {
                self.shard_iterators.insert(shard_id, iterator);
            }
        }
    }

    async fn poll_once(&mut self, shutdown_rx: &watch::Receiver<bool>) -> bool {
        let creds = self.current_creds().await;
        let creds = creds.as_ref();
        if self.shard_iterators.is_empty() || Instant::now() >= self.next_look {
            self.look_for_shards(creds, shutdown_rx).await;
        }

        let limit = self.cfg.limit.clamp(1, 10_000);
        let shard_keys: Vec<String> = self.shard_iterators.keys().cloned().collect();
        let mut got_any = false;

        for shard_id in shard_keys {
            if *shutdown_rx.borrow() {
                break;
            }
            let Some(iter) = self.shard_iterators.get(&shard_id).cloned() else {
                continue;
            };
            let mut req_body = String::from("{\"ShardIterator\":");
            push_json_str(&mut req_body, &iter);
            let _ = write!(req_body, ",\"Limit\":{limit}}}");

            let bytes = match kinesis_rpc_post(
                &self.client,
                &self.endpoint,
                &self.cfg.region,
                KINESIS_GET_RECORDS_TARGET,
                req_body,
                creds,
            )
            .await
            {
                RpcOutcome::Ok(b) => b,
                RpcOutcome::AuthError => {
                    self.metrics.rejected_auth.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                RpcOutcome::Error => {
                    // The next look at the shards goes on from the saved place.
                    self.shard_iterators.remove(&shard_id);
                    self.next_look = self.next_look.min(Instant::now() + AFTER_ERROR);
                    continue;
                }
            };

            let (batch, next_iter, last_seq) = decode_kinesis_records_response(
                &bytes,
                self.cfg.stream_name.trim(),
                &shard_id,
                &self.cfg.default_service,
                &self.metrics,
            );

            let mut advance = true;
            if let Some((otlp, n)) = batch {
                if self.sink.send_logs(otlp) {
                    self.metrics
                        .kinesis_records
                        .fetch_add(n as u64, Ordering::Relaxed);
                    got_any = true;
                    if let Some(seq) = last_seq {
                        self.checkpoints.insert(shard_id.clone(), seq);
                        save_string_map_checkpoint(&self.cfg.checkpoint_path, &self.checkpoints);
                    }
                } else {
                    self.metrics
                        .backpressure_drops
                        .fetch_add(1, Ordering::Relaxed);
                    advance = false;
                }
            }

            if advance {
                if let Some(next) = next_iter {
                    self.shard_iterators.insert(shard_id, next);
                } else {
                    self.shard_iterators.remove(&shard_id);
                    self.finished.insert(shard_id);
                    self.next_look = Instant::now();
                }
            }
        }

        got_any
    }
}

/// Spawn the AWS Kinesis Data Streams pure-Rust `SigV4` pull worker.
///
/// # Errors
/// Returns `std::io::Error` if `stream_name` is empty, `endpoint` is invalid, or TLS setup fails.
pub fn spawn_kinesis_source(
    cfg: &KinesisSourceConfig,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<KinesisSourceHandle> {
    if !cfg.enabled {
        return Ok(KinesisSourceHandle { task: None });
    }
    if cfg.stream_name.trim().is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "sources.kinesis.stream_name must be non-empty when enabled",
        ));
    }
    let endpoint = resolve_kinesis_endpoint(cfg);
    let parsed: Uri = endpoint.parse().map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "sources.kinesis.endpoint is not a valid URI",
        )
    })?;
    if parsed.authority().is_none() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "sources.kinesis.endpoint must include a host authority",
        ));
    }
    let client = build_http_client(&cfg.tls, false)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
    let creds = resolve_kinesis_creds(cfg);
    let cfg = cfg.clone();

    let task = tokio::spawn(async move {
        let poll_dur = Duration::from_millis(cfg.poll_interval_ms.clamp(20, 60_000));
        let checkpoints = load_string_map_checkpoint(&cfg.checkpoint_path);
        let mut poller = KinesisPoller {
            client,
            endpoint,
            cfg,
            creds,
            checkpoints,
            shard_iterators: HashMap::new(),
            next_look: Instant::now(),
            finished: HashSet::new(),
            first_shards: None,
            sink,
            metrics,
        };

        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            let got_any = poller.poll_once(&shutdown_rx).await;

            if !got_any {
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    () = tokio::time::sleep(poll_dur) => {}
                }
            }
        }
    });

    Ok(KinesisSourceHandle { task: Some(task) })
}

// ============================================================================
// 2. Google Cloud Pub/Sub (`[sources.pubsub]` + Destination Helpers)
// ============================================================================

/// Declarative `[sources.pubsub]` configuration.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PubSubSourceConfig {
    pub enabled: bool,
    pub subscription: String,
    pub endpoint: String,
    pub max_messages: u32,
    pub poll_interval_ms: u64,
    pub bearer_token: String,
    pub bearer_token_env: String,
    pub service_account_json_path: String,
    pub token_uri: String,
    pub default_service: String,
    pub tls: ClientTlsConfig,
}

impl Default for PubSubSourceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            subscription: String::new(),
            endpoint: DEFAULT_PUBSUB_ENDPOINT.to_owned(),
            max_messages: 500,
            poll_interval_ms: 1_000,
            bearer_token: String::new(),
            bearer_token_env: String::new(),
            service_account_json_path: String::new(),
            token_uri: DEFAULT_GCP_TOKEN_URI.to_owned(),
            default_service: "pubsub".to_owned(),
            tls: ClientTlsConfig::default(),
        }
    }
}

/// Handle to a live Google Cloud Pub/Sub pull worker task.
#[derive(Debug)]
pub struct PubSubSourceHandle {
    task: Option<JoinHandle<()>>,
}

impl PubSubSourceHandle {
    /// Wait for the Pub/Sub pull worker to stop after shutdown.
    pub async fn join(self) {
        if let Some(t) = self.task {
            let _ = t.await;
        }
    }
}

/// Encode extracted OTLP logs into a Google Cloud Pub/Sub `:publish` JSON payload.
pub fn encode_pubsub_publish_json(logs: &[ExtractedLog]) -> String {
    let mut out = String::with_capacity(logs.len() * 192 + 32);
    out.push_str("{\"messages\":[");
    for (idx, log) in logs.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let rec_json = format_log_record_json(log);
        let data_b64 = encode_base64(rec_json.as_bytes());
        out.push_str("{\"data\":");
        push_json_str(&mut out, &data_b64);
        out.push_str(",\"attributes\":{\"service\":");
        push_json_str(&mut out, &log.service_name);
        out.push_str(",\"severity\":");
        push_json_str(&mut out, &log.severity_text);
        out.push_str("}}");
    }
    out.push_str("]}");
    out
}

struct ServiceAccountSigner {
    client_email: String,
    token_uri: String,
    key_pair: RsaKeyPair,
}

struct CachedOAuthToken {
    access_token: String,
    expires_at: Instant,
}

fn decode_pem_or_b64_der(raw_key: &str) -> Result<Vec<u8>, String> {
    let mut b64 = String::with_capacity(raw_key.len());
    let mut in_block = false;
    let mut saw_begin = false;
    for line in raw_key.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("-----")
            && let Some(label) = rest.strip_suffix("-----")
        {
            if label.starts_with("BEGIN ") {
                in_block = true;
                saw_begin = true;
                continue;
            }
            if label.starts_with("END ") {
                break;
            }
        }
        if in_block {
            b64.push_str(trimmed);
        }
    }
    if !saw_begin {
        raw_key.clone_into(&mut b64);
    }
    decode_base64(&b64).ok_or_else(|| "invalid base64 in service account private_key".to_owned())
}

fn load_service_account(
    path: &str,
    config_token_uri: &str,
) -> Result<ServiceAccountSigner, String> {
    let raw = std::fs::read(path)
        .map_err(|e| format!("failed to read service account JSON '{path}': {e}"))?;
    let mut client_email = String::new();
    let mut private_key = String::new();
    let mut json_token_uri = String::new();
    let _ = mini_json::for_each_object_field(&raw, |k, v| match k {
        "client_email" => client_email = mini_json::value_as_string(v),
        "private_key" => private_key = mini_json::value_as_string(v),
        "token_uri" => json_token_uri = mini_json::value_as_string(v),
        _ => {}
    });
    if client_email.trim().is_empty() || private_key.trim().is_empty() {
        return Err("service account JSON requires client_email and private_key".to_owned());
    }
    let der = decode_pem_or_b64_der(&private_key)?;
    // Support both PKCS#8 DER (GCP / OpenSSL 4.x) and PKCS#1 DER (OpenSSL 3.x).
    let key_pair = RsaKeyPair::from_pkcs8(&der)
        .or_else(|_| RsaKeyPair::from_der(&der))
        .map_err(|_| "failed to parse RSA private key from service account JSON".to_owned())?;

    let cfg_uri = config_token_uri.trim();
    let token_uri = if !cfg_uri.is_empty() && cfg_uri != DEFAULT_GCP_TOKEN_URI {
        cfg_uri.to_owned()
    } else if !json_token_uri.trim().is_empty() {
        json_token_uri.trim().to_owned()
    } else {
        DEFAULT_GCP_TOKEN_URI.to_owned()
    };

    Ok(ServiceAccountSigner {
        client_email: client_email.trim().to_owned(),
        token_uri,
        key_pair,
    })
}

fn mint_gcp_jwt_assertion(signer: &ServiceAccountSigner, now_secs: u64) -> Result<String, String> {
    let header_b64 = base64url_encode(br#"{"alg":"RS256","typ":"JWT"}"#);
    let mut claims = String::with_capacity(256);
    claims.push_str("{\"iss\":");
    push_json_str(&mut claims, &signer.client_email);
    claims.push_str(",\"scope\":");
    push_json_str(&mut claims, PUBSUB_OAUTH_SCOPE);
    claims.push_str(",\"aud\":");
    push_json_str(&mut claims, &signer.token_uri);
    let _ = write!(
        claims,
        ",\"iat\":{now_secs},\"exp\":{}}}",
        now_secs.saturating_add(3_600)
    );
    let claims_b64 = base64url_encode(claims.as_bytes());
    let signing_input = format!("{header_b64}.{claims_b64}");

    let mut sig = vec![0u8; signer.key_pair.public().modulus_len()];
    signer
        .key_pair
        .sign(
            &signature::RSA_PKCS1_SHA256,
            &SystemRandom::new(),
            signing_input.as_bytes(),
            &mut sig,
        )
        .map_err(|_| "RS256 JWT signing failed".to_owned())?;

    Ok(format!("{signing_input}.{}", base64url_encode(&sig)))
}

async fn resolve_pubsub_bearer_token(
    client: &HallowHttpClient,
    cfg: &PubSubSourceConfig,
    signer: Option<&ServiceAccountSigner>,
    cache: &mut Option<CachedOAuthToken>,
) -> Result<Option<String>, ()> {
    let Some(sa) = signer else {
        return Ok(resolve_secret(&cfg.bearer_token_env, &cfg.bearer_token));
    };
    if let Some(c) = cache
        && Instant::now() < c.expires_at
    {
        return Ok(Some(c.access_token.clone()));
    }
    let assertion = mint_gcp_jwt_assertion(sa, unix_now_secs()).map_err(|_| ())?;
    let form = format!(
        "grant_type={}&assertion={}",
        percent_encode_rfc3986("urn:ietf:params:oauth:grant-type:jwt-bearer"),
        percent_encode_rfc3986(&assertion)
    );
    let req = Request::builder()
        .method(Method::POST)
        .uri(&sa.token_uri)
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(
            USER_AGENT,
            concat!("hallow-pubsub/", env!("CARGO_PKG_VERSION")),
        )
        .body(Full::new(Bytes::from(form)))
        .map_err(|_| ())?;
    let answer = timeout(API_TIMEOUT, client.request(req)).await;
    let resp = answer.map_err(|_| ())?.map_err(|_| ())?;
    if !resp.status().is_success() {
        return Err(());
    }
    let bytes = read_body(resp, MAX_CLOUD_RESPONSE_BYTES, API_TIMEOUT)
        .await
        .ok_or(())?;
    let mut access_token = String::new();
    let mut expires_in = 3_600u64;
    let _ = mini_json::for_each_object_field(&bytes, |k, v| match k {
        "access_token" => access_token = mini_json::value_as_string(v),
        "expires_in" => {
            expires_in = mini_json::value_as_string(v)
                .parse::<u64>()
                .unwrap_or(3_600);
        }
        _ => {}
    });
    if access_token.is_empty() {
        return Err(());
    }
    let ttl = Duration::from_secs(expires_in.saturating_sub(60).max(5));
    *cache = Some(CachedOAuthToken {
        access_token: access_token.clone(),
        expires_at: Instant::now() + ttl,
    });
    Ok(Some(access_token))
}

fn decode_pubsub_pull_response(
    bytes: &[u8],
    subscription: &str,
    default_service: &str,
    metrics: &SourceMetrics,
) -> (Option<(Bytes, usize)>, Vec<String>) {
    let mut enc = OtlpLogBatchEncoder::new("hallow.source.pubsub");
    let mut ack_ids = Vec::new();
    let svc = if default_service.trim().is_empty() {
        "pubsub"
    } else {
        default_service.trim()
    };

    let _ = mini_json::for_each_object_field(bytes, |k, v| {
        if k == "receivedMessages" {
            let _ = mini_json::for_each_array_item(v, |item| {
                let mut ack_id = String::new();
                let mut data_b64: Option<String> = None;
                let mut msg_id = String::new();
                let mut publish_time = String::new();
                let _ = mini_json::for_each_object_field(item, |ik, iv| match ik {
                    "ackId" => ack_id = mini_json::value_as_string(iv),
                    "message" => {
                        let _ = mini_json::for_each_object_field(iv, |mk, mv| match mk {
                            "data" if mv != b"null" => {
                                data_b64 = Some(mini_json::value_as_string(mv));
                            }
                            "messageId" => msg_id = mini_json::value_as_string(mv),
                            "publishTime" => publish_time = mini_json::value_as_string(mv),
                            _ => {}
                        });
                    }
                    _ => {}
                });
                let decoded = match data_b64 {
                    Some(ref s) if !s.is_empty() => {
                        let Some(d) = decode_base64(s) else {
                            metrics.rejected_bad_payload.fetch_add(1, Ordering::Relaxed);
                            return;
                        };
                        d
                    }
                    _ => Vec::new(),
                };
                if !ack_id.is_empty() {
                    ack_ids.push(ack_id);
                }
                enc.push_record(
                    svc.as_bytes(),
                    0,
                    9,
                    b"INFO",
                    &decoded,
                    &[
                        (b"gcp.source", b"pubsub"),
                        (b"pubsub.subscription", subscription.as_bytes()),
                        (b"pubsub.message_id", msg_id.as_bytes()),
                        (b"pubsub.publish_time", publish_time.as_bytes()),
                    ],
                );
            });
        }
    });

    (enc.finish(), ack_ids)
}

async fn pubsub_json_post(
    client: &HallowHttpClient,
    url: &str,
    bearer: Option<&str>,
    body: String,
) -> RpcOutcome {
    let mut req_b = Request::builder()
        .method(Method::POST)
        .uri(url)
        .header(CONTENT_TYPE, "application/json")
        .header(
            USER_AGENT,
            concat!("hallow-pubsub/", env!("CARGO_PKG_VERSION")),
        );
    if let Some(tok) = bearer.filter(|t| !t.is_empty()) {
        req_b = req_b.header(AUTHORIZATION, format!("Bearer {tok}"));
    }
    let Ok(req) = req_b.body(Full::new(Bytes::from(body))) else {
        return RpcOutcome::Error;
    };
    let Ok(Ok(resp)) = timeout(API_TIMEOUT, client.request(req)).await else {
        return RpcOutcome::Error;
    };
    let status = resp.status();
    if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
        return RpcOutcome::AuthError;
    }
    if !status.is_success() {
        return RpcOutcome::Error;
    }
    read_body(resp, MAX_CLOUD_RESPONSE_BYTES, API_TIMEOUT)
        .await
        .map_or(RpcOutcome::Error, RpcOutcome::Ok)
}

fn encode_ack_ids_json(ack_ids: &[String]) -> String {
    let mut out = String::with_capacity(ack_ids.len() * 32 + 16);
    out.push_str("{\"ackIds\":[");
    for (idx, id) in ack_ids.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_json_str(&mut out, id);
    }
    out.push_str("]}");
    out
}

struct PubSubWorker {
    client: HallowHttpClient,
    cfg: PubSubSourceConfig,
    sub: String,
    pull_url: String,
    ack_url: String,
    signer: Option<ServiceAccountSigner>,
    oauth_cache: Option<CachedOAuthToken>,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
}

impl PubSubWorker {
    async fn run(mut self, mut shutdown_rx: watch::Receiver<bool>) {
        let poll_dur = Duration::from_millis(self.cfg.poll_interval_ms.clamp(20, 60_000));
        let max_messages = self.cfg.max_messages.clamp(1, 1_000);
        let pull_body = format!("{{\"maxMessages\":{max_messages}}}");

        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            let Ok(bearer) = resolve_pubsub_bearer_token(
                &self.client,
                &self.cfg,
                self.signer.as_ref(),
                &mut self.oauth_cache,
            )
            .await
            else {
                self.metrics.rejected_auth.fetch_add(1, Ordering::Relaxed);
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    () = tokio::time::sleep(poll_dur) => continue,
                }
            };

            let bytes = match pubsub_json_post(
                &self.client,
                &self.pull_url,
                bearer.as_deref(),
                pull_body.clone(),
            )
            .await
            {
                RpcOutcome::Ok(b) => b,
                RpcOutcome::AuthError => {
                    self.oauth_cache = None;
                    self.metrics.rejected_auth.fetch_add(1, Ordering::Relaxed);
                    tokio::select! {
                        _ = shutdown_rx.changed() => break,
                        () = tokio::time::sleep(poll_dur) => continue,
                    }
                }
                RpcOutcome::Error => {
                    tokio::select! {
                        _ = shutdown_rx.changed() => break,
                        () = tokio::time::sleep(poll_dur) => continue,
                    }
                }
            };

            let (batch, ack_ids) = decode_pubsub_pull_response(
                &bytes,
                &self.sub,
                &self.cfg.default_service,
                &self.metrics,
            );

            let mut got_any = false;
            if let Some((otlp, n)) = batch {
                if self.sink.send_logs(otlp) {
                    self.metrics
                        .pubsub_messages
                        .fetch_add(n as u64, Ordering::Relaxed);
                    got_any = true;
                    if !ack_ids.is_empty() {
                        let ack_body = encode_ack_ids_json(&ack_ids);
                        let _ = pubsub_json_post(
                            &self.client,
                            &self.ack_url,
                            bearer.as_deref(),
                            ack_body,
                        )
                        .await;
                    }
                } else {
                    self.metrics
                        .backpressure_drops
                        .fetch_add(1, Ordering::Relaxed);
                }
            }

            if !got_any {
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    () = tokio::time::sleep(poll_dur) => {}
                }
            }
        }
    }
}

/// Spawn the Google Cloud Pub/Sub pure-Rust pull worker.
///
/// # Errors
/// Returns `std::io::Error` if `subscription` is empty, `endpoint` is invalid,
/// the service account JSON/key cannot be loaded, or TLS setup fails.
pub fn spawn_pubsub_source(
    cfg: &PubSubSourceConfig,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<SourceMetrics>,
    shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<PubSubSourceHandle> {
    if !cfg.enabled {
        return Ok(PubSubSourceHandle { task: None });
    }
    let sub = cfg.subscription.trim().trim_start_matches('/').to_owned();
    if sub.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "sources.pubsub.subscription must be non-empty when enabled",
        ));
    }
    let base = if cfg.endpoint.trim().is_empty() {
        DEFAULT_PUBSUB_ENDPOINT
    } else {
        cfg.endpoint.trim().trim_end_matches('/')
    };
    let pull_url = format!("{base}/v1/{sub}:pull");
    let ack_url = format!("{base}/v1/{sub}:acknowledge");
    let parsed: Uri = pull_url.parse().map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "sources.pubsub.endpoint is not a valid URI",
        )
    })?;
    if parsed.authority().is_none() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "sources.pubsub.endpoint must include a host authority",
        ));
    }

    let signer = if cfg.service_account_json_path.trim().is_empty() {
        None
    } else {
        Some(
            load_service_account(cfg.service_account_json_path.trim(), &cfg.token_uri)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?,
        )
    };
    let client = build_http_client(&cfg.tls, false)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
    let worker = PubSubWorker {
        client,
        cfg: cfg.clone(),
        sub,
        pull_url,
        ack_url,
        signer,
        oauth_cache: None,
        sink,
        metrics,
    };

    let task = tokio::spawn(worker.run(shutdown_rx));
    Ok(PubSubSourceHandle { task: Some(task) })
}

// ============================================================================
// 3. Azure Event Hubs (`EventHubsSourceConfig` + SAS Helpers)
// ============================================================================

/// Declarative Azure Event Hubs source configuration (consumes via Event Hubs' Kafka TLS endpoint).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EventHubsSourceConfig {
    pub enabled: bool,
    pub namespace: String,
    pub event_hub: String,
    pub consumer_group: String,
    pub connection_string: String,
    pub connection_string_env: String,
    pub default_service: String,
    pub tls: ClientTlsConfig,
}

impl Default for EventHubsSourceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            namespace: String::new(),
            event_hub: String::new(),
            consumer_group: "$Default".to_owned(),
            connection_string: String::new(),
            connection_string_env: String::new(),
            default_service: "event-hubs".to_owned(),
            tls: ClientTlsConfig::default(),
        }
    }
}

fn parse_event_hubs_connection_string(conn_str: &str) -> (Option<String>, Option<String>) {
    let mut namespace = None;
    let mut entity_path = None;
    for part in conn_str.split(';') {
        let trimmed = part.trim();
        if let Some(ep) = trimmed.strip_prefix("Endpoint=") {
            let host = ep
                .trim()
                .strip_prefix("sb://")
                .unwrap_or(ep.trim())
                .split('/')
                .next()
                .unwrap_or("");
            if !host.is_empty() {
                namespace = Some(host.to_owned());
            }
        } else if let Some(entity) = trimmed.strip_prefix("EntityPath=") {
            let val = entity.trim();
            if !val.is_empty() {
                entity_path = Some(val.to_owned());
            }
        }
    }
    (namespace, entity_path)
}

impl EventHubsSourceConfig {
    /// Convert this Event Hubs configuration into a TLS `SASL/PLAIN` [`KafkaSourceConfig`]
    /// connecting to `{namespace}.servicebus.windows.net:9093`.
    ///
    /// # Errors
    /// Returns an error message if `connection_string`, `namespace`, or `event_hub` is missing.
    pub fn to_kafka_source_config(&self) -> Result<KafkaSourceConfig, String> {
        let conn_str = resolve_secret(&self.connection_string_env, &self.connection_string)
            .ok_or_else(|| {
                "sources.event_hubs requires connection_string or connection_string_env".to_owned()
            })?;
        let (parsed_ns, parsed_entity) = parse_event_hubs_connection_string(&conn_str);

        let raw_ns = if self.namespace.trim().is_empty() {
            parsed_ns.unwrap_or_default()
        } else {
            self.namespace.trim().to_owned()
        };
        if raw_ns.is_empty() {
            return Err("sources.event_hubs.namespace must be non-empty".to_owned());
        }
        let fqdn = if raw_ns.contains('.') {
            raw_ns
        } else {
            format!("{raw_ns}.servicebus.windows.net")
        };

        let event_hub = if self.event_hub.trim().is_empty() {
            parsed_entity.unwrap_or_default()
        } else {
            self.event_hub.trim().to_owned()
        };
        if event_hub.is_empty() {
            return Err("sources.event_hubs.event_hub must be non-empty".to_owned());
        }

        let consumer_group = if self.consumer_group.trim().is_empty() {
            "$Default".to_owned()
        } else {
            self.consumer_group.trim().to_owned()
        };
        let default_service = if self.default_service.trim().is_empty() {
            "event-hubs".to_owned()
        } else {
            self.default_service.trim().to_owned()
        };

        Ok(KafkaSourceConfig {
            enabled: self.enabled,
            brokers: vec![format!("{fqdn}:9093")],
            topics: vec![event_hub],
            consumer_group,
            default_service,
            sasl_username: "$ConnectionString".to_owned(),
            sasl_password: conn_str,
            sasl_password_env: String::new(),
            tls: self.tls.clone(),
            tls_enabled: true,
            ..KafkaSourceConfig::default()
        })
    }
}

/// Build a pure-Rust Azure Event Hubs `SharedAccessSignature` token using HMAC-SHA256
/// and RFC 3986 percent-encoding.
pub fn build_event_hubs_sas_token(
    resource_uri: &str,
    key_name: &str,
    key: &str,
    expiry_unix: u64,
) -> String {
    let encoded_uri = percent_encode_rfc3986(resource_uri);
    let string_to_sign = format!("{encoded_uri}\n{expiry_unix}");
    let sig_raw = hmac_sha256(key.as_bytes(), string_to_sign.as_bytes());
    let sig_b64 = encode_base64(&sig_raw);
    let encoded_sig = percent_encode_rfc3986(&sig_b64);
    let encoded_key_name = percent_encode_rfc3986(key_name);
    format!(
        "SharedAccessSignature sr={encoded_uri}&sig={encoded_sig}&se={expiry_unix}&skn={encoded_key_name}"
    )
}

/// Encode extracted OTLP logs into an Azure Event Hubs REST batch JSON array
/// (`application/vnd.microsoft.servicebus.json`).
pub fn encode_event_hubs_batch_json(logs: &[ExtractedLog]) -> String {
    let mut out = String::with_capacity(logs.len() * 192 + 8);
    out.push('[');
    for (idx, log) in logs.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let body_json = format_log_record_json(log);
        out.push_str("{\"Body\":");
        push_json_str(&mut out, &body_json);
        out.push_str(",\"UserProperties\":{\"service\":");
        push_json_str(&mut out, &log.service_name);
        out.push_str(",\"severity\":");
        push_json_str(&mut out, &log.severity_text);
        let _ = write!(out, ",\"timestamp_ns\":\"{}\"}}}}", log.timestamp_ns);
    }
    out.push(']');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::scan_export_logs_request;
    use http::Response;
    use http_body_util::BodyExt as _;
    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
    use ring::signature::KeyPair;
    use std::convert::Infallible;
    use std::process::Command;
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

    fn sample_logs() -> Vec<ExtractedLog> {
        vec![
            ExtractedLog {
                timestamp_ns: 1_700_000_000_000_000_000,
                severity_number: 17,
                severity_text: "ERROR".to_owned(),
                service_name: "payments".to_owned(),
                body: "charge \"failed\"\nretry".to_owned(),
                ..Default::default()
            },
            ExtractedLog {
                timestamp_ns: 1_700_000_000_000_000_001,
                severity_number: 9,
                severity_text: "INFO".to_owned(),
                service_name: String::new(),
                body: "ok".to_owned(),
                ..Default::default()
            },
        ]
    }

    fn generate_ephemeral_rsa_der() -> Vec<u8> {
        let out = Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
                "-outform",
                "DER",
            ])
            .output()
            .unwrap();
        assert!(out.status.success(), "openssl RSA keygen failed");
        out.stdout
    }

    #[test]
    fn base64_decode_edge_cases_and_round_trip() {
        assert_eq!(decode_base64(""), Some(Vec::new()));
        assert_eq!(decode_base64("   \r\n\t "), Some(Vec::new()));
        assert_eq!(decode_base64("Zg=="), Some(b"f".to_vec()));
        assert_eq!(decode_base64("Zm8="), Some(b"fo".to_vec()));
        assert_eq!(decode_base64("Zm9v"), Some(b"foo".to_vec()));
        assert_eq!(decode_base64("Zm\r\n9v"), Some(b"foo".to_vec()));
        assert_eq!(decode_base64("a"), None);
        assert_eq!(decode_base64("Zm9"), None);
        assert_eq!(decode_base64("Zm$v"), None);
        assert_eq!(decode_base64("Z=9v"), None);
        assert_eq!(decode_base64("Zm==Zm9v"), None);
        assert_eq!(decode_base64("Zm=v"), None);
        assert_eq!(decode_base64("===="), None);

        let raw: Vec<u8> = (0..=255).collect();
        let enc = encode_base64(&raw);
        assert_eq!(decode_base64(&enc).unwrap(), raw);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn sigv4_json_rpc_and_destination_encoders_work() {
        let auth_no_tok = sign_aws_json_rpc(
            "kinesis.us-east-1.amazonaws.com",
            "/",
            "us-east-1",
            "kinesis",
            "20261224T120000Z",
            "Kinesis_20131202.PutRecords",
            KINESIS_CONTENT_TYPE,
            br#"{"StreamName":"s","Records":[]}"#,
            "test-access-key",
            "test-secret-key",
            None,
        );
        assert!(auth_no_tok.starts_with(
            "AWS4-HMAC-SHA256 Credential=test-access-key/20261224/us-east-1/kinesis/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amz-target, Signature="
        ));

        let auth_tok = sign_aws_json_rpc(
            "kinesis.us-east-1.amazonaws.com",
            "/",
            "us-east-1",
            "kinesis",
            "20261224T120000Z",
            "Kinesis_20131202.PutRecords",
            KINESIS_CONTENT_TYPE,
            br#"{"StreamName":"s","Records":[]}"#,
            "test-access-key",
            "test-secret-key",
            Some("test-session-token"),
        );
        assert!(auth_tok.contains("x-amz-security-token;x-amz-target"));
        assert_ne!(auth_no_tok, auth_tok);

        let logs = sample_logs();
        let kin_json = encode_kinesis_put_records_json("audit-stream", &logs);
        let mut kin_count = 0usize;
        mini_json::for_each_object_field(kin_json.as_bytes(), |k, v| {
            if k == "StreamName" {
                assert_eq!(mini_json::value_as_string(v), "audit-stream");
            } else if k == "Records" {
                mini_json::for_each_array_item(v, |item| {
                    let mut pk = String::new();
                    let mut data = String::new();
                    mini_json::for_each_object_field(item, |rk, rv| match rk {
                        "PartitionKey" => pk = mini_json::value_as_string(rv),
                        "Data" => data = mini_json::value_as_string(rv),
                        _ => {}
                    });
                    let decoded = String::from_utf8(decode_base64(&data).unwrap()).unwrap();
                    assert!(decoded.contains("\"timestamp_ns\":170000000000000000"));
                    if kin_count == 0 {
                        assert_eq!(pk, "payments");
                        assert!(decoded.contains("charge \\\"failed\\\"\\nretry"));
                    } else {
                        assert_eq!(pk, "hallow");
                    }
                    kin_count += 1;
                });
            }
        });
        assert_eq!(kin_count, 2);

        let ps_json = encode_pubsub_publish_json(&logs);
        let mut ps_count = 0usize;
        mini_json::for_each_object_field(ps_json.as_bytes(), |k, v| {
            if k == "messages" {
                mini_json::for_each_array_item(v, |item| {
                    mini_json::for_each_object_field(item, |mk, mv| {
                        if mk == "data" {
                            let decoded = decode_base64(&mini_json::value_as_string(mv)).unwrap();
                            assert!(decoded.starts_with(b"{"));
                        }
                    });
                    ps_count += 1;
                });
            }
        });
        assert_eq!(ps_count, 2);

        let eh_json = encode_event_hubs_batch_json(&logs);
        let mut eh_count = 0usize;
        mini_json::for_each_array_item(eh_json.as_bytes(), |item| {
            let mut has_body = false;
            let mut has_props = false;
            mini_json::for_each_object_field(item, |ek, ev| match ek {
                "Body" => {
                    let s = mini_json::value_as_string(ev);
                    has_body = s.starts_with('{') && s.ends_with('}');
                }
                "UserProperties" => {
                    has_props = ev.starts_with(b"{");
                }
                _ => {}
            });
            assert!(has_body && has_props);
            eh_count += 1;
        });
        assert_eq!(eh_count, 2);
    }

    #[test]
    fn event_hubs_config_conversion_and_sas_token_work() {
        let conn = "Endpoint=sb://demo-ns.servicebus.windows.net/;SharedAccessKeyName=listen;SharedAccessKey=test-sas-key;EntityPath=telemetry";
        let cfg = EventHubsSourceConfig {
            enabled: true,
            connection_string: conn.to_owned(),
            ..Default::default()
        };
        let kafka = cfg.to_kafka_source_config().unwrap();
        assert!(kafka.enabled);
        assert!(kafka.tls_enabled);
        assert_eq!(kafka.brokers, vec!["demo-ns.servicebus.windows.net:9093"]);
        assert_eq!(kafka.topics, vec!["telemetry"]);
        assert_eq!(kafka.consumer_group, "$Default");
        assert_eq!(kafka.sasl_username, "$ConnectionString");
        assert_eq!(kafka.sasl_password, conn);
        assert_eq!(kafka.default_service, "event-hubs");

        let explicit = EventHubsSourceConfig {
            enabled: true,
            namespace: "custom-ns".to_owned(),
            event_hub: "logs-hub".to_owned(),
            consumer_group: "hallow-cg".to_owned(),
            connection_string: "SharedAccessKeyName=k;SharedAccessKey=test-sas-key".to_owned(),
            default_service: "az-eh".to_owned(),
            ..Default::default()
        };
        let kafka2 = explicit.to_kafka_source_config().unwrap();
        assert_eq!(
            kafka2.brokers,
            vec!["custom-ns.servicebus.windows.net:9093"]
        );
        assert_eq!(kafka2.topics, vec!["logs-hub"]);
        assert_eq!(kafka2.consumer_group, "hallow-cg");
        assert_eq!(kafka2.default_service, "az-eh");

        assert!(
            EventHubsSourceConfig::default()
                .to_kafka_source_config()
                .is_err()
        );

        let token = build_event_hubs_sas_token(
            "https://demo-ns.servicebus.windows.net/telemetry",
            "RootManageSharedAccessKey",
            "test-sas-key",
            1_800_000_000,
        );
        let expected_sr =
            percent_encode_rfc3986("https://demo-ns.servicebus.windows.net/telemetry");
        let expected_sig = percent_encode_rfc3986(&encode_base64(&hmac_sha256(
            b"test-sas-key",
            format!("{expected_sr}\n1800000000").as_bytes(),
        )));
        assert_eq!(
            token,
            format!(
                "SharedAccessSignature sr={expected_sr}&sig={expected_sig}&se=1800000000&skn=RootManageSharedAccessKey"
            )
        );
    }

    #[tokio::test]
    async fn kinesis_finds_new_shards_and_goes_on_after_an_error() {
        let record = |text: &str, next: &str| {
            let data = encode_base64(text.as_bytes());
            let answer = format!(
                r#"{{"Records":[{{"Data":"{data}","PartitionKey":"k","SequenceNumber":"1"}}],"NextShardIterator":{next}}}"#
            );
            (200, answer)
        };
        let busy = r#"{"__type":"ProvisionedThroughputExceededException"}"#;
        let (endpoint, requests) = crate::test_server::start(vec![
            (200, r#"{"Shards":[{"ShardId":"old"}]}"#.to_owned()),
            (200, r#"{"ShardIterator":"old-1"}"#.to_owned()),
            // The shard was split, so there is nothing after this.
            record("one", "null"),
            (
                200,
                r#"{"Shards":[{"ShardId":"old"},{"ShardId":"new"}]}"#.to_owned(),
            ),
            (200, r#"{"ShardIterator":"new-1"}"#.to_owned()),
            record("two", "\"new-2\""),
            (400, busy.to_owned()),
            (
                200,
                r#"{"Shards":[{"ShardId":"old"},{"ShardId":"new"}]}"#.to_owned(),
            ),
            (200, r#"{"ShardIterator":"new-3"}"#.to_owned()),
            record("three", "\"new-4\""),
            // When nobody says which shards there are, the old one is still read to its end.
            (500, String::new()),
            record("four", "\"new-5\""),
            (
                200,
                r#"{"Shards":[{"ShardId":"old"},{"ShardId":"new"}]}"#.to_owned(),
            ),
            record("five", "\"new-6\""),
        ])
        .await;
        let sink = Arc::new(CaptureSink::default());
        let mut poller = KinesisPoller {
            client: build_http_client(&ClientTlsConfig::default(), false).unwrap(),
            endpoint,
            cfg: KinesisSourceConfig {
                stream_name: "s".to_owned(),
                shard_iterator_type: "LATEST".to_owned(),
                ..Default::default()
            },
            creds: Some(AwsCreds {
                access_key: "a".to_owned(),
                secret_key: "b".to_owned(),
                session_token: None,
            }),
            checkpoints: HashMap::new(),
            shard_iterators: HashMap::new(),
            next_look: Instant::now(),
            finished: HashSet::new(),
            first_shards: None,
            sink: Arc::clone(&sink) as Arc<dyn SourceSink>,
            metrics: Arc::default(),
        };
        let (_stop, stopped) = watch::channel(false);
        for _ in 0..4 {
            poller.poll_once(&stopped).await;
        }
        for _ in 0..2 {
            poller.next_look = Instant::now();
            poller.poll_once(&stopped).await;
        }
        let logs = sink.logs.lock().unwrap().concat();
        let logs = String::from_utf8_lossy(&logs).into_owned();
        for text in ["one", "two", "three", "four", "five"] {
            assert!(logs.contains(text), "{text}");
        }
        let positions: Vec<String> = requests
            .lock()
            .unwrap()
            .iter()
            .filter_map(|(_, body)| {
                let body: serde_json::Value = serde_json::from_str(body).ok()?;
                let position = body.get("ShardIteratorType")?.as_str()?;
                Some(format!("{} {position}", body["ShardId"].as_str()?))
            })
            .collect();
        assert_eq!(
            positions,
            [
                "old LATEST",
                "new TRIM_HORIZON",
                "new AFTER_SEQUENCE_NUMBER"
            ]
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn live_kinesis_source_polls_emits_and_persists_checkpoint() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let get_records_hits = Arc::new(AtomicUsize::new(0));
        let saw_auth = Arc::new(Mutex::new(Vec::<String>::new()));
        let saw_starting_seq = Arc::new(Mutex::new(Vec::<String>::new()));
        let gr_c = Arc::clone(&get_records_hits);
        let auth_c = Arc::clone(&saw_auth);
        let seq_c = Arc::clone(&saw_starting_seq);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let gr = Arc::clone(&gr_c);
                let auth_log = Arc::clone(&auth_c);
                let seq_log = Arc::clone(&seq_c);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let gr = Arc::clone(&gr);
                        let auth_log = Arc::clone(&auth_log);
                        let seq_log = Arc::clone(&seq_log);
                        async move {
                            let target = req
                                .headers()
                                .get("x-amz-target")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_owned();
                            let auth = req
                                .headers()
                                .get(AUTHORIZATION)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_owned();
                            auth_log.lock().unwrap().push(auth);
                            let body_bytes = req.into_body().collect().await.unwrap().to_bytes();

                            let resp_json = match target.as_str() {
                                KINESIS_LIST_SHARDS_TARGET => {
                                    r#"{"Shards":[{"ShardId":"shardId-000000000000"}]}"#.to_owned()
                                }
                                KINESIS_GET_ITERATOR_TARGET => {
                                    let mut start_seq = String::new();
                                    mini_json::for_each_object_field(&body_bytes, |k, v| {
                                        if k == "StartingSequenceNumber" {
                                            start_seq = mini_json::value_as_string(v);
                                        }
                                    });
                                    if !start_seq.is_empty() {
                                        seq_log.lock().unwrap().push(start_seq);
                                    }
                                    r#"{"ShardIterator":"iter-1"}"#.to_owned()
                                }
                                KINESIS_GET_RECORDS_TARGET => {
                                    let hit = gr.fetch_add(1, Ordering::Relaxed);
                                    if hit == 0 {
                                        let d1 = encode_base64(br#"{"event":"login"}"#);
                                        let d2 = encode_base64(b"plain-log");
                                        format!(
                                            r#"{{"Records":[{{"Data":"{d1}","PartitionKey":"pk1","SequenceNumber":"seq-101","ApproximateArrivalTimestamp":1700000000.5}},{{"Data":"{d2}","PartitionKey":"pk2","SequenceNumber":"seq-102","ApproximateArrivalTimestamp":1700000001.25}},{{"Data":"bad$b64","PartitionKey":"pk3","SequenceNumber":"seq-bad"}}],"NextShardIterator":"iter-2"}}"#
                                        )
                                    } else {
                                        r#"{"Records":[],"NextShardIterator":"iter-2"}"#.to_owned()
                                    }
                                }
                                _ => "{}".to_owned(),
                            };
                            Ok::<_, Infallible>(Response::new(Full::new(Bytes::from(resp_json))))
                        }
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let dir = std::env::temp_dir().join(format!("hallow-kinesis-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ckpt = dir.join("kinesis.ckpt.json").to_string_lossy().into_owned();

        let sink = Arc::new(CaptureSink::default());
        let metrics = Arc::new(SourceMetrics::default());
        let (tx, rx) = watch::channel(false);

        assert!(
            spawn_kinesis_source(
                &KinesisSourceConfig {
                    enabled: true,
                    ..Default::default()
                },
                Arc::clone(&sink) as Arc<dyn SourceSink>,
                Arc::clone(&metrics),
                rx.clone(),
            )
            .is_err()
        );

        let cfg = KinesisSourceConfig {
            enabled: true,
            stream_name: "audit".to_owned(),
            region: "us-east-1".to_owned(),
            endpoint: format!("http://{addr}"),
            shard_iterator_type: "TRIM_HORIZON".to_owned(),
            poll_interval_ms: 25,
            limit: 100,
            access_key_id: "test-access-key".to_owned(),
            secret_access_key: "test-secret-key".to_owned(),
            session_token: "test-session-token".to_owned(),
            checkpoint_path: ckpt.clone(),
            default_service: "audit-svc".to_owned(),
            tls: ClientTlsConfig::default(),
            ..Default::default()
        };

        let handle = spawn_kinesis_source(
            &cfg,
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx,
        )
        .unwrap();

        tokio::time::sleep(Duration::from_millis(200)).await;
        let _ = tx.send(true);
        handle.join().await;

        assert_eq!(metrics.kinesis_records.load(Ordering::Relaxed), 2);
        assert_eq!(metrics.rejected_bad_payload.load(Ordering::Relaxed), 1);
        let decoded: u64 = sink
            .logs
            .lock()
            .unwrap()
            .iter()
            .map(|b| scan_export_logs_request(b, |_| {}).unwrap().logs_scanned)
            .sum();
        assert_eq!(decoded, 2);

        let auths = saw_auth.lock().unwrap().clone();
        assert!(!auths.is_empty());
        assert!(
            auths
                .iter()
                .all(|a| a.starts_with("AWS4-HMAC-SHA256 Credential=test-access-key/"))
        );

        let saved = load_string_map_checkpoint(&ckpt);
        assert_eq!(
            saved.get("shardId-000000000000").map(String::as_str),
            Some("seq-102")
        );

        // Restarting from the same checkpoint must send StartingSequenceNumber = "seq-102".
        let (tx2, rx2) = watch::channel(false);
        let handle2 = spawn_kinesis_source(
            &cfg,
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx2,
        )
        .unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
        let _ = tx2.send(true);
        handle2.join().await;
        srv.abort();

        assert!(
            saw_starting_seq
                .lock()
                .unwrap()
                .iter()
                .any(|s| s == "seq-102")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn live_pubsub_source_oauth2_rs256_pull_and_acknowledge() {
        let der = generate_ephemeral_rsa_der();
        let verifier_pair = RsaKeyPair::from_pkcs8(&der)
            .or_else(|_| RsaKeyPair::from_der(&der))
            .unwrap();
        let pub_der = verifier_pair.public_key().as_ref().to_vec();
        let priv_b64 = encode_base64(&der);

        let dir = std::env::temp_dir().join(format!("hallow-pubsub-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sa_path = dir.join("sa.json");
        let sa_json = format!(
            r#"{{"client_email":"hallow@test-proj.iam.gserviceaccount.com","private_key":"{priv_b64}"}}"#
        );
        std::fs::write(&sa_path, sa_json.as_bytes()).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let token_hits = Arc::new(AtomicUsize::new(0));
        let pull_hits = Arc::new(AtomicUsize::new(0));
        let acked_ids = Arc::new(Mutex::new(Vec::<String>::new()));
        let verified_jwt = Arc::new(Mutex::new(false));
        let th_c = Arc::clone(&token_hits);
        let ph_c = Arc::clone(&pull_hits);
        let ack_c = Arc::clone(&acked_ids);
        let vj_c = Arc::clone(&verified_jwt);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let th = Arc::clone(&th_c);
                let ph = Arc::clone(&ph_c);
                let ack = Arc::clone(&ack_c);
                let vj = Arc::clone(&vj_c);
                let pub_key_bytes = pub_der.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let th = Arc::clone(&th);
                        let ph = Arc::clone(&ph);
                        let ack = Arc::clone(&ack);
                        let vj = Arc::clone(&vj);
                        let pub_key_bytes = pub_key_bytes.clone();
                        async move {
                            let path = req.uri().path().to_owned();
                            let auth = req
                                .headers()
                                .get(AUTHORIZATION)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_owned();
                            let body = req.into_body().collect().await.unwrap().to_bytes();

                            if path == "/token" {
                                th.fetch_add(1, Ordering::Relaxed);
                                let form = String::from_utf8_lossy(&body);
                                assert!(form.contains("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer"));
                                let assertion = form
                                    .split('&')
                                    .find_map(|kv| kv.strip_prefix("assertion="))
                                    .unwrap();
                                // Decode %2E / etc. (JWT only uses [A-Za-z0-9\-_.] so unchanged).
                                let parts: Vec<&str> = assertion.split('.').collect();
                                assert_eq!(parts.len(), 3);
                                let signing_in = format!("{}.{}", parts[0], parts[1]);
                                let sig_padded = {
                                    let mut s = parts[2].replace('-', "+").replace('_', "/");
                                    while !s.len().is_multiple_of(4) {
                                        s.push('=');
                                    }
                                    decode_base64(&s).unwrap()
                                };
                                let pk = signature::UnparsedPublicKey::new(
                                    &signature::RSA_PKCS1_2048_8192_SHA256,
                                    pub_key_bytes,
                                );
                                pk.verify(signing_in.as_bytes(), &sig_padded).unwrap();
                                *vj.lock().unwrap() = true;
                                return Ok::<_, Infallible>(Response::new(Full::new(
                                    Bytes::from_static(
                                        br#"{"access_token":"test-gcp-access-tok","expires_in":3600}"#,
                                    ),
                                )));
                            }

                            if path.ends_with(":pull") {
                                if auth != "Bearer test-gcp-access-tok" {
                                    let mut r = Response::new(Full::new(Bytes::new()));
                                    *r.status_mut() = StatusCode::UNAUTHORIZED;
                                    return Ok(r);
                                }
                                let hit = ph.fetch_add(1, Ordering::Relaxed);
                                let resp_json = if hit == 0 {
                                    let m1 = encode_base64(br#"{"msg":"hello-pubsub"}"#);
                                    let m2 = encode_base64(b"second-event");
                                    format!(
                                        r#"{{"receivedMessages":[{{"ackId":"ack-1","message":{{"data":"{m1}","messageId":"10","publishTime":"2026-12-24T12:00:00Z"}}}},{{"ackId":"ack-2","message":{{"data":"{m2}","messageId":"11"}}}},{{"ackId":"ack-bad","message":{{"data":"not!base64","messageId":"12"}}}}]}}"#
                                    )
                                } else {
                                    r#"{"receivedMessages":[]}"#.to_owned()
                                };
                                return Ok(Response::new(Full::new(Bytes::from(resp_json))));
                            }

                            if path.ends_with(":acknowledge") {
                                mini_json::for_each_object_field(&body, |k, v| {
                                    if k == "ackIds" {
                                        mini_json::for_each_array_item(v, |id| {
                                            ack.lock()
                                                .unwrap()
                                                .push(mini_json::value_as_string(id));
                                        });
                                    }
                                });
                                return Ok(Response::new(Full::new(Bytes::from_static(b"{}"))));
                            }

                            let mut r = Response::new(Full::new(Bytes::new()));
                            *r.status_mut() = StatusCode::NOT_FOUND;
                            Ok(r)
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
            spawn_pubsub_source(
                &PubSubSourceConfig {
                    enabled: true,
                    ..Default::default()
                },
                Arc::clone(&sink) as Arc<dyn SourceSink>,
                Arc::clone(&metrics),
                rx.clone(),
            )
            .is_err()
        );

        let handle = spawn_pubsub_source(
            &PubSubSourceConfig {
                enabled: true,
                subscription: "projects/test-proj/subscriptions/logs-sub".to_owned(),
                endpoint: format!("http://{addr}"),
                max_messages: 50,
                poll_interval_ms: 25,
                service_account_json_path: sa_path.to_string_lossy().into_owned(),
                token_uri: format!("http://{addr}/token"),
                default_service: "gcp-logs".to_owned(),
                ..Default::default()
            },
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx,
        )
        .unwrap();

        tokio::time::sleep(Duration::from_millis(200)).await;
        let _ = tx.send(true);
        handle.join().await;
        srv.abort();

        assert!(*verified_jwt.lock().unwrap());
        assert_eq!(token_hits.load(Ordering::Relaxed), 1); // Token cached across polls!
        assert_eq!(metrics.pubsub_messages.load(Ordering::Relaxed), 2);
        assert_eq!(metrics.rejected_bad_payload.load(Ordering::Relaxed), 1);
        assert_eq!(*acked_ids.lock().unwrap(), vec!["ack-1", "ack-2"]);
        let decoded: u64 = sink
            .logs
            .lock()
            .unwrap()
            .iter()
            .map(|b| scan_export_logs_request(b, |_| {}).unwrap().logs_scanned)
            .sum();
        assert_eq!(decoded, 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn cloud_streams_error_auth_backpressure_and_validation_paths() {
        struct RejectSink;
        impl SourceSink for RejectSink {
            fn send_logs(&self, _b: Bytes) -> bool {
                false
            }
            fn send_metrics(&self, _b: Bytes) -> bool {
                false
            }
        }

        // Helpers: truncate_utf8 multibyte, resolve_kinesis_endpoint default, checkpoint roundtrip
        assert_eq!(truncate_utf8("héllo", 2), "h");
        assert_eq!(
            resolve_kinesis_endpoint(&KinesisSourceConfig {
                region: "eu-central-1".to_owned(),
                ..KinesisSourceConfig::default()
            }),
            "https://kinesis.eu-central-1.amazonaws.com"
        );
        let dir = std::env::temp_dir().join(format!("hallow-cs-err-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let ckpt = dir.join("nested").join("ckpt.json");
        let mut cmap = HashMap::new();
        cmap.insert("shard-0".to_owned(), "seq-99".to_owned());
        save_string_map_checkpoint(&ckpt.to_string_lossy(), &cmap);
        assert_eq!(
            load_string_map_checkpoint(&ckpt.to_string_lossy()).get("shard-0"),
            Some(&"seq-99".to_owned())
        );

        let sink: Arc<dyn SourceSink> = Arc::new(RejectSink);
        let metrics = Arc::new(SourceMetrics::default());
        let (_tx, rx) = watch::channel(false);

        // Disabled no-ops
        spawn_kinesis_source(
            &KinesisSourceConfig::default(),
            Arc::clone(&sink),
            Arc::clone(&metrics),
            rx.clone(),
        )
        .unwrap()
        .join()
        .await;
        spawn_pubsub_source(
            &PubSubSourceConfig::default(),
            Arc::clone(&sink),
            Arc::clone(&metrics),
            rx.clone(),
        )
        .unwrap()
        .join()
        .await;

        // Config validation errors
        assert!(
            spawn_kinesis_source(
                &KinesisSourceConfig {
                    enabled: true,
                    ..Default::default()
                },
                Arc::clone(&sink),
                Arc::clone(&metrics),
                rx.clone(),
            )
            .is_err()
        );
        assert!(
            spawn_kinesis_source(
                &KinesisSourceConfig {
                    enabled: true,
                    stream_name: "s".to_owned(),
                    endpoint: "not a uri".to_owned(),
                    ..Default::default()
                },
                Arc::clone(&sink),
                Arc::clone(&metrics),
                rx.clone(),
            )
            .is_err()
        );
        assert!(
            spawn_kinesis_source(
                &KinesisSourceConfig {
                    enabled: true,
                    stream_name: "s".to_owned(),
                    endpoint: "/relative".to_owned(),
                    ..Default::default()
                },
                Arc::clone(&sink),
                Arc::clone(&metrics),
                rx.clone(),
            )
            .is_err()
        );
        assert!(
            spawn_pubsub_source(
                &PubSubSourceConfig {
                    enabled: true,
                    ..Default::default()
                },
                Arc::clone(&sink),
                Arc::clone(&metrics),
                rx.clone(),
            )
            .is_err()
        );
        assert!(
            spawn_pubsub_source(
                &PubSubSourceConfig {
                    enabled: true,
                    subscription: "sub".to_owned(),
                    endpoint: "not a uri".to_owned(),
                    ..Default::default()
                },
                Arc::clone(&sink),
                Arc::clone(&metrics),
                rx.clone(),
            )
            .is_err()
        );
        assert!(
            spawn_pubsub_source(
                &PubSubSourceConfig {
                    enabled: true,
                    subscription: "sub".to_owned(),
                    endpoint: "/rel".to_owned(),
                    ..Default::default()
                },
                Arc::clone(&sink),
                Arc::clone(&metrics),
                rx.clone(),
            )
            .is_err()
        );

        // Bad service account files
        assert!(load_service_account("/nonexistent/sa.json", "").is_err());
        let bad_sa1 = dir.join("bad1.json");
        std::fs::write(&bad_sa1, r#"{"client_email":""}"#).unwrap();
        assert!(load_service_account(&bad_sa1.to_string_lossy(), "").is_err());
        let bad_sa2 = dir.join("bad2.json");
        std::fs::write(
            &bad_sa2,
            r#"{"client_email":"a@b","private_key":"!!!bad-b64!!!"}"#,
        )
        .unwrap();
        assert!(load_service_account(&bad_sa2.to_string_lossy(), "").is_err());
        let bad_sa3 = dir.join("bad3.json");
        std::fs::write(
            &bad_sa3,
            r#"{"client_email":"a@b","private_key":"-----BEGIN KEY-----\nAAAA\n-----END KEY-----"}"#,
        )
        .unwrap();
        assert!(load_service_account(&bad_sa3.to_string_lossy(), "").is_err());

        // Live mock server testing 401 AuthError, 500 Error, and backpressure drops for both Kinesis & Pub/Sub
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mode = Arc::new(std::sync::atomic::AtomicU8::new(0));
        let mode_c = Arc::clone(&mode);
        let srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let mc = Arc::clone(&mode_c);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let m = mc.load(Ordering::Relaxed);
                        async move {
                            let target = req
                                .headers()
                                .get("x-amz-target")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_owned();
                            let path = req.uri().path().to_owned();
                            let _ = req.into_body().collect().await;
                            let (status, body): (StatusCode, &'static [u8]) = if m == 0 {
                                (StatusCode::UNAUTHORIZED, b"{}")
                            } else if m == 1 {
                                (StatusCode::INTERNAL_SERVER_ERROR, b"{}")
                            } else if target.ends_with("ListShards") {
                                (StatusCode::OK, br#"{"Shards":[{"ShardId":"s0"}]}"#)
                            } else if target.ends_with("GetShardIterator") {
                                (StatusCode::OK, br#"{"ShardIterator":"it0"}"#)
                            } else if target.ends_with("GetRecords") {
                                (
                                    StatusCode::OK,
                                    br#"{"Records":[{"Data":"aGk=","SequenceNumber":"1"}],"NextShardIterator":"it1"}"#,
                                )
                            } else if path.ends_with(":pull") {
                                (
                                    StatusCode::OK,
                                    br#"{"receivedMessages":[{"ackId":"a1","message":{"data":"aGk=","messageId":"m1"}}]}"#,
                                )
                            } else {
                                (StatusCode::OK, b"{}")
                            };
                            let mut resp = Response::new(Full::new(Bytes::from_static(body)));
                            *resp.status_mut() = status;
                            Ok::<_, Infallible>(resp)
                        }
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let (k_tx, k_rx) = watch::channel(false);
        let kh = spawn_kinesis_source(
            &KinesisSourceConfig {
                enabled: true,
                stream_name: "st".to_owned(),
                endpoint: format!("http://{addr}"),
                poll_interval_ms: 20,
                ..Default::default()
            },
            Arc::clone(&sink),
            Arc::clone(&metrics),
            k_rx,
        )
        .unwrap();
        let (p_tx, p_rx) = watch::channel(false);
        let ph = spawn_pubsub_source(
            &PubSubSourceConfig {
                enabled: true,
                subscription: "projects/p/subscriptions/s".to_owned(),
                endpoint: format!("http://{addr}"),
                bearer_token: "static-tok".to_owned(),
                poll_interval_ms: 20,
                ..Default::default()
            },
            Arc::clone(&sink),
            Arc::clone(&metrics),
            p_rx,
        )
        .unwrap();

        tokio::time::sleep(Duration::from_millis(60)).await;
        mode.store(1, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(60)).await;
        mode.store(2, Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(120)).await;

        let _ = k_tx.send(true);
        let _ = p_tx.send(true);
        kh.join().await;
        ph.join().await;
        srv.abort();

        assert!(metrics.rejected_auth.load(Ordering::Relaxed) >= 2);
        assert!(metrics.backpressure_drops.load(Ordering::Relaxed) >= 2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
