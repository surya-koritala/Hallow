//! Pure-safe streaming & binary wire destinations + multi-format lake encoders &
//! decoupled Iceberg REST catalog registration (`#![forbid(unsafe_code)]`, 0 C deps):
//!
//! 1. **Native Pure-Rust Kafka / Redpanda Producer:** batches go to the partitions of a topic in
//!    turn and wait for all in-sync replicas, over TCP/TLS + optional SASL
//!    (`PLAIN`, `SCRAM-SHA-256`, `SCRAM-SHA-512`, `OAUTHBEARER`, `AWS_MSK_IAM`) + `Produce v3`
//!    carrying spec-compliant `RecordBatch v2` with RFC 3720 CRC-32C and `none` / `gzip` /
//!    `zstd` batch compression.
//! 2. **Syslog Forwarder:** RFC 5424 (`<PRI>1 ...`) over UDP, TCP, or TLS/mTLS with optional
//!    RFC 6587 octet-counting (`<LEN> <MSG>`).
//! 3. **Splunk S2S v3 Forwarder:** 128-byte `--splunk-cooked-mode-v3--` header + binary KV
//!    event frames over TCP/TLS.
//! 4. **Multi-Format Cold Lake Encoders:** `ndjson`, `csv`, `cef`, and `leef` with optional
//!    Gzip/Zstd compression.
//! 5. **Decoupled Apache Iceberg REST Catalog Registration (per ADR-0002):** Lightweight HTTP
//!    commit payload registering written lake files without embedding `iceberg-rust`.

use crate::destinations::answers::NotTaken;
use crate::destinations::http_sinks::resolve_log_template;
use crate::destinations::shape::{SPLUNK_SOURCE, SPLUNK_SOURCETYPE, logs_for};
use crate::destinations::stores::Stores;
use crate::destinations::{
    DestinationConfig, DestinationKind, ExtractedLog, compress_outbound, crc32c, extract_messages,
    extract_otlp_logs, push_json_str,
};
use crate::kafka::{Access, Failure, Producer};
use crate::sources::extra_protocols::{NatsPublisher, NatsServer, validate_nats_token};
use crate::sources::resolve_secret;
use crate::tls::{HallowHttpClient, read_body};
use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_TYPE, USER_AGENT};
use http::{Method, Request};
use http_body_util::Full;
use std::fmt::Write as _;
use std::io::Write as _;
use std::ops::Range;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

const S2S_SIG_LEN: usize = 128;

/// Delivery result shared by wire-protocol destinations (Kafka, Syslog, Splunk S2S).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireDeliverOutcome {
    Delivered { events: usize, bytes: usize },
    Failed(String),
}

/// What became of the logs of a batch.
#[derive(Debug, Default)]
pub(crate) struct WireSent {
    pub(crate) events: usize,
    pub(crate) bytes: usize,
    pub(crate) not_taken: NotTaken,
}

// ============================================================================
// 1. Native Pure-Rust Kafka / Redpanda Producer (RecordBatch v2 + CRC-32C)
// ============================================================================

pub(super) trait WireIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> WireIo for T {}

fn write_zigzag_varint(val: i64, out: &mut Vec<u8>) {
    let mut zz = ((val << 1) ^ (val >> 63)).cast_unsigned();
    while zz >= 0x80 {
        out.push(u8::try_from(zz & 0x7F).unwrap_or(0) | 0x80);
        zz >>= 7;
    }
    out.push(u8::try_from(zz).unwrap_or(0));
}

#[cfg(test)]
fn push_kafka_str(buf: &mut Vec<u8>, s: &str) {
    let len = i16::try_from(s.len()).unwrap_or(i16::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(s.as_bytes());
}

#[cfg(test)]
fn push_kafka_bytes(buf: &mut Vec<u8>, b: &[u8]) {
    let len = i32::try_from(b.len()).unwrap_or(i32::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(b);
}

/// Encode `logs` into a spec-compliant Kafka `RecordBatch v2` frame with exact CRC-32C
/// checksum and selectable compression (`none`, `gzip`, or `zstd`).
pub fn encode_kafka_record_batch_v2(logs: &[ExtractedLog], compression: &str) -> Vec<u8> {
    let base_ts_ms = logs.first().map_or(0i64, |l| {
        i64::try_from(l.timestamp_ns / 1_000_000).unwrap_or(0)
    });
    let mut max_ts_ms = base_ts_ms;
    let mut recs_raw = Vec::with_capacity(logs.len() * 128);

    for (idx, l) in logs.iter().enumerate() {
        let ts_ms = i64::try_from(l.timestamp_ns / 1_000_000).unwrap_or(base_ts_ms);
        if ts_ms > max_ts_ms {
            max_ts_ms = ts_ms;
        }
        let mut rec = Vec::with_capacity(l.service_name.len() + l.body.len() + 24);
        rec.push(0); // record attributes
        write_zigzag_varint(ts_ms.saturating_sub(base_ts_ms), &mut rec);
        write_zigzag_varint(i64::try_from(idx).unwrap_or(0), &mut rec);
        write_zigzag_varint(i64::try_from(l.service_name.len()).unwrap_or(0), &mut rec);
        rec.extend_from_slice(l.service_name.as_bytes());
        write_zigzag_varint(i64::try_from(l.body.len()).unwrap_or(0), &mut rec);
        rec.extend_from_slice(l.body.as_bytes());
        write_zigzag_varint(0, &mut rec); // 0 headers
        write_zigzag_varint(i64::try_from(rec.len()).unwrap_or(0), &mut recs_raw);
        recs_raw.extend_from_slice(&rec);
    }

    let (codec_bits, encoded_recs) = match compress_outbound(compression, Bytes::from(recs_raw)) {
        (done, Some("gzip")) => (1i16, done),
        (done, Some(_)) => (4i16, done),
        (recs_raw, None) => (0i16, recs_raw),
    };

    // Everything from `attributes` onward is covered by CRC-32C (Kafka RecordBatch v2 spec).
    let mut crc_body = Vec::with_capacity(40 + encoded_recs.len());
    crc_body.extend_from_slice(&codec_bits.to_be_bytes());
    let last_delta = i32::try_from(logs.len().saturating_sub(1)).unwrap_or(0);
    crc_body.extend_from_slice(&last_delta.to_be_bytes());
    crc_body.extend_from_slice(&base_ts_ms.to_be_bytes());
    crc_body.extend_from_slice(&max_ts_ms.to_be_bytes());
    crc_body.extend_from_slice(&(-1i64).to_be_bytes()); // producerId
    crc_body.extend_from_slice(&(-1i16).to_be_bytes()); // producerEpoch
    crc_body.extend_from_slice(&(-1i32).to_be_bytes()); // baseSequence
    crc_body.extend_from_slice(&i32::try_from(logs.len()).unwrap_or(0).to_be_bytes());
    crc_body.extend_from_slice(&encoded_recs);

    let checksum = crc32c(&crc_body);
    let batch_len = i32::try_from(4 + 1 + 4 + crc_body.len()).unwrap_or(0);
    let mut out = Vec::with_capacity(12 + 9 + crc_body.len());
    out.extend_from_slice(&0i64.to_be_bytes()); // baseOffset (assigned by broker)
    out.extend_from_slice(&batch_len.to_be_bytes());
    out.extend_from_slice(&0i32.to_be_bytes()); // partitionLeaderEpoch
    out.push(2); // magic = 2
    out.extend_from_slice(&checksum.to_be_bytes());
    out.extend_from_slice(&crc_body);
    out
}

/// Encode `logs` into one or more Kafka `RecordBatch v2` frames, splitting in half whenever
/// an encoded batch exceeds Kafka's hard `message.max.bytes` cap (1 MiB).
pub fn encode_kafka_batches_within_cap(
    logs: &[ExtractedLog],
    compression: &str,
) -> Vec<(usize, Vec<u8>)> {
    if logs.is_empty() {
        return Vec::new();
    }
    let cap = DestinationKind::Kafka
        .vendor_payload_cap()
        .map_or(1024 * 1024, |c| c.max_wire_bytes);
    let mut out = Vec::new();
    let mut stack: Vec<&[ExtractedLog]> = vec![logs];
    while let Some(chunk) = stack.pop() {
        let encoded = encode_kafka_record_batch_v2(chunk, compression);
        if encoded.len() <= cap || chunk.len() <= 1 {
            out.push((chunk.len(), encoded));
        } else {
            let mid = chunk.len() / 2;
            stack.push(&chunk[mid..]);
            stack.push(&chunk[..mid]);
        }
    }
    out
}

/// The places of logs in their batch, and the commands that send them.
pub type PlacedChunk = (Vec<usize>, Vec<u8>);

/// The NATS `PUB <subject> <len>\r\n<json>\r\n` commands for logs, in chunks of up to 1 MiB with
/// the places of their logs, and the places of the logs larger than `max_payload`, which the server
/// would answer by closing the connection.
pub fn split_nats_logs_within_cap(
    subject: &str,
    logs: &[ExtractedLog],
    max_payload: usize,
) -> (Vec<PlacedChunk>, Vec<usize>) {
    let cap = DestinationKind::Nats
        .vendor_payload_cap()
        .map_or(1024 * 1024, |c| c.max_wire_bytes);
    let (mut chunks, mut too_large) = (Vec::new(), Vec::new());
    let (mut places, mut wire) = (Vec::new(), Vec::new());
    let (mut json, mut head) = (String::with_capacity(256), String::new());
    for (place, log) in logs.iter().enumerate() {
        json.clear();
        let _ = write!(
            json,
            "{{\"timestamp_ns\":{},\"severity_number\":{},\"severity_text\":",
            log.timestamp_ns, log.severity_number
        );
        push_json_str(&mut json, &log.severity_text);
        json.push_str(",\"service_name\":");
        push_json_str(&mut json, &log.service_name);
        json.push_str(",\"body\":");
        push_json_str(&mut json, &log.body);
        json.push('}');
        if json.len() > max_payload {
            too_large.push(place);
            continue;
        }
        head.clear();
        let _ = write!(head, "PUB {subject} {}\r\n", json.len());
        if !places.is_empty() && wire.len() + head.len() + json.len() + 2 > cap {
            chunks.push((std::mem::take(&mut places), std::mem::take(&mut wire)));
        }
        places.push(place);
        for part in [&head, &json, "\r\n"] {
            wire.extend_from_slice(part.as_bytes());
        }
    }
    if !places.is_empty() {
        chunks.push((places, wire));
    }
    (chunks, too_large)
}

pub(super) async fn connect_wire_tcp(
    cfg: &DestinationConfig,
    addr: &str,
) -> std::io::Result<Box<dyn WireIo>> {
    let tcp = TcpStream::connect(addr).await?;
    let _ = tcp.set_nodelay(true);
    crate::tls::set_tcp_congestion(&tcp, &cfg.tcp_congestion);
    if cfg.tls_enabled {
        let tls_cfg = crate::tls::build_client_config(&cfg.tls)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
        let host = addr.split(':').next().unwrap_or("localhost").to_owned();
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

fn build_dest_sasl_config(
    cfg: &DestinationConfig,
) -> Result<Option<crate::kafka_auth::KafkaSaslConfig>, String> {
    let mech = crate::kafka_auth::SaslMechanism::parse(&cfg.sasl_mechanism)?;
    match mech {
        crate::kafka_auth::SaslMechanism::OAuthBearer => {
            let oauth_token = resolve_secret(&cfg.oauth_token_env, "")
                .or_else(|| resolve_secret(&cfg.password_env, &cfg.password))
                .or_else(|| resolve_secret(&cfg.token_env, &cfg.token));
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
                aws_region: non_empty_trimmed(&cfg.region),
                aws_role_arn: non_empty_trimmed(&cfg.aws_role_arn),
                tls: cfg.tls.clone(),
                ..Default::default()
            }))
        }
        crate::kafka_auth::SaslMechanism::Plain
        | crate::kafka_auth::SaslMechanism::ScramSha256
        | crate::kafka_auth::SaslMechanism::ScramSha512 => {
            let pass = resolve_secret(&cfg.password_env, &cfg.password)
                .or_else(|| resolve_secret(&cfg.token_env, &cfg.token));
            if !cfg.username.trim().is_empty()
                && let Some(pw) = pass
            {
                Ok(Some(crate::kafka_auth::KafkaSaslConfig {
                    mechanism: mech,
                    username: cfg.username.trim().to_owned(),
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

/// The clients of a Kafka destination. Their connections stay open.
#[derive(Default)]
pub(crate) struct KafkaSender {
    idle: Mutex<Vec<Producer>>,
}

/// So many refused requests in a row mean that it is not about single logs.
const MAX_KAFKA_REFUSALS: usize = 32;
/// Which partition is the next one, so that not all clients begin with the same.
static KAFKA_TURN: AtomicUsize = AtomicUsize::new(0);

impl KafkaSender {
    fn producer(&self, cfg: &DestinationConfig) -> Result<Producer, String> {
        if let Some(producer) = self.idle.lock().ok().and_then(|mut idle| idle.pop()) {
            return Ok(producer);
        }
        let access = Access {
            brokers: addresses(cfg),
            client_id: "hallow-prod".to_owned(),
            tls: cfg.tls_enabled.then(|| cfg.tls.clone()),
            sasl: build_dest_sasl_config(cfg)?,
            timeout: Duration::from_millis(cfg.timeout_ms.clamp(200, 60_000)),
        };
        let turn = KAFKA_TURN.fetch_add(1, Ordering::Relaxed);
        Ok(Producer::new(access, turn))
    }

    /// Send the logs of a batch, which all go to one topic, via `Produce v3` (`RecordBatch v2`).
    pub(crate) async fn send(&self, cfg: &DestinationConfig, otlp_payload: &Bytes) -> WireSent {
        let logs = extract_messages(cfg, otlp_payload);
        let mut sent = WireSent::default();
        let Some(first) = logs.first() else {
            return sent;
        };
        let topic = name_for_log(&cfg.topic, "hallow-events", first);
        let mut producer = match self.producer(cfg) {
            Ok(producer) => producer,
            Err(reason) => {
                sent.not_taken = NotTaken::all(logs.len(), &reason);
                return sent;
            }
        };
        let mut left = Vec::new();
        push_kafka_batches(&mut left, &logs, 0, cfg.effective_compression());
        let mut refusals = 0;
        while let Some((at, batch)) = left.pop() {
            match producer.send(&topic, &batch).await {
                Ok(()) => {
                    sent.events += at.len();
                    sent.bytes += batch.len();
                }
                Err(Failure::Code(code)) if code.refuses_records() => {
                    refusals += 1;
                    sent.not_taken.reason = format!("kafka: {code}");
                    if at.len() == 1 || (sent.events == 0 && refusals > MAX_KAFKA_REFUSALS) {
                        sent.not_taken.refused.extend(at);
                        continue;
                    }
                    // One bad log does not keep the others from being delivered.
                    let half = at.start + at.len() / 2;
                    for part in [half..at.end, at.start..half] {
                        push_kafka_batches(
                            &mut left,
                            &logs[part.clone()],
                            part.start,
                            cfg.effective_compression(),
                        );
                    }
                }
                Err(failure) => {
                    sent.not_taken.reason = format!("kafka: {failure}");
                    let rest = left.drain(..).flat_map(|(at, _)| at);
                    sent.not_taken.again.extend(at.chain(rest));
                }
            }
        }
        if let Ok(mut idle) = self.idle.lock() {
            idle.push(producer);
        }
        sent
    }
}

/// Encode `logs`, the first of which is at `first`, and put them on `stack` with the first on top.
fn push_kafka_batches(
    stack: &mut Vec<(Range<usize>, Vec<u8>)>,
    logs: &[ExtractedLog],
    first: usize,
    compression: &str,
) {
    let mut at = first;
    let bottom = stack.len();
    for (count, batch) in encode_kafka_batches_within_cap(logs, compression) {
        stack.push((at..at + count, batch));
        at += count;
    }
    stack[bottom..].reverse();
}

/// The topic or subject of `log`.
pub(super) fn name_for_log(template: &str, default: &str, log: &ExtractedLog) -> String {
    let template = match template.trim() {
        "" => default,
        template => template,
    };
    if !crate::expr::has_template_vars(template) {
        return template.to_owned();
    }
    crate::expr::interpolate_template(template, |name| log.value_of(name), default)
}

/// The connections of a destination that is not reached with HTTP requests.
#[derive(Default)]
pub(crate) struct Wires {
    kafka: KafkaSender,
    stores: Stores,
}

impl Wires {
    /// Send the logs of a `batch`, which all go to one topic, table or folder.
    pub(crate) async fn send(
        &self,
        cfg: &DestinationConfig,
        batch: u64,
        otlp_payload: &Bytes,
    ) -> WireSent {
        let outcome = match cfg.kind {
            DestinationKind::Kafka => return self.kafka.send(cfg, otlp_payload).await,
            DestinationKind::Nats => return send_nats(cfg, otlp_payload).await,
            DestinationKind::Syslog => send_syslog_batch(cfg, otlp_payload).await,
            DestinationKind::SplunkS2s => send_splunk_s2s_batch(cfg, otlp_payload).await,
            _ => {
                let logs = extract_messages(cfg, otlp_payload);
                if logs.is_empty() {
                    return WireSent::default();
                }
                return self.stores.send(cfg, batch, &logs).await;
            }
        };
        match outcome {
            WireDeliverOutcome::Delivered { events, bytes } => WireSent {
                events,
                bytes,
                ..WireSent::default()
            },
            WireDeliverOutcome::Failed(reason) => WireSent {
                not_taken: NotTaken::all(extract_otlp_logs(otlp_payload).len(), &reason),
                ..WireSent::default()
            },
        }
    }
}

/// Deliver logs to a `NATS` / `JetStream` broker (`PUB <subject>`), with `${service}` and
/// `${severity}` in the subject.
async fn send_nats(cfg: &DestinationConfig, otlp_payload: &Bytes) -> WireSent {
    let logs = extract_messages(cfg, otlp_payload);
    let mut sent = WireSent::default();
    let Some(first) = logs.first() else {
        return sent;
    };
    let subject = name_for_log(&cfg.topic, "hallow.events", first);
    let timeout = Duration::from_millis(cfg.timeout_ms.clamp(200, 60_000));
    let mut publisher = match connect_nats_publisher(cfg, &subject).await {
        Ok(publisher) => publisher,
        Err(reason) => {
            sent.not_taken = NotTaken::all(logs.len(), &reason);
            return sent;
        }
    };
    let max = publisher.max_payload;
    let (chunks, too_large) = split_nats_logs_within_cap(&subject, &logs, max);
    if !too_large.is_empty() {
        sent.not_taken.reason = format!("larger than the {max} bytes NATS takes");
        sent.not_taken.refused = too_large;
    }
    for (places, commands) in chunks {
        if !sent.not_taken.again.is_empty() {
            sent.not_taken.again.extend(places);
        } else if let Err(reason) = publisher.publish(&commands, timeout).await {
            sent.not_taken.reason = reason;
            sent.not_taken.again.extend(places);
        } else {
            sent.events += places.len();
            sent.bytes += commands.len();
        }
    }
    sent
}

/// Connect to the first server that answers.
async fn connect_nats_publisher(
    cfg: &DestinationConfig,
    subject: &str,
) -> Result<NatsPublisher, String> {
    validate_nats_token(subject, "subject")?;
    let token = resolve_secret(&cfg.token_env, &cfg.token);
    let password = resolve_secret(&cfg.password_env, &cfg.password);
    let mut failed = "missing NATS server address".to_owned();
    for addr in addresses(cfg) {
        let server = NatsServer {
            addr: &addr,
            tls: cfg.tls_enabled.then_some(&cfg.tls),
            token: token.as_deref(),
            user: cfg.username.trim(),
            password: password.as_deref(),
        };
        match NatsPublisher::connect(server).await {
            Ok(publisher) => return Ok(publisher),
            Err(reason) => failed = reason,
        }
    }
    Err(failed)
}

/// The `brokers` of `cfg`, or its `endpoint` without any.
pub(super) fn addresses(cfg: &DestinationConfig) -> Vec<String> {
    let brokers = cfg.brokers.iter().map(String::as_str);
    let mut addresses: Vec<_> = brokers.filter_map(non_empty_trimmed).collect();
    if addresses.is_empty() {
        addresses.extend(non_empty_trimmed(&cfg.endpoint));
    }
    addresses
}

// ============================================================================
// 2. Syslog Forwarder (RFC 5424 + optional RFC 6587 octet-counting, UDP/TCP/TLS)
// ============================================================================

/// Encode logs into RFC 5424 Syslog frames (either newline-delimited or RFC 6587 octet-counted).
pub fn encode_syslog_rfc5424_frames(logs: &[ExtractedLog], octet_counting: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(logs.len() * 160);
    for l in logs {
        let sys_sev = match l.severity_number {
            21..=24 => 2u8, // crit
            17..=20 => 3u8, // err
            13..=16 => 4u8, // warn
            9..=12 => 6u8,  // info
            _ => 7u8,       // debug
        };
        let pri = (16u8 * 8) + sys_sev; // local0 facility
        let app = if l.service_name.is_empty() {
            "hallow"
        } else {
            l.service_name.as_str()
        };
        let clean_body = l.body.replace(['\r', '\n'], " ");
        let frame = format!("<{pri}>1 - hallow {app} - - - {clean_body}");
        if octet_counting {
            let _ = write!(out, "{} {frame}", frame.len());
        } else {
            out.extend_from_slice(frame.as_bytes());
            out.push(b'\n');
        }
    }
    out
}

/// Deliver an OTLP log batch to a remote Syslog server over UDP, TCP, or TLS.
pub async fn send_syslog_batch(
    cfg: &DestinationConfig,
    otlp_payload: &Bytes,
) -> WireDeliverOutcome {
    let logs = extract_otlp_logs(otlp_payload);
    if logs.is_empty() {
        return WireDeliverOutcome::Delivered {
            events: 0,
            bytes: 0,
        };
    }
    let addr = cfg.endpoint.trim();
    if addr.is_empty() {
        return WireDeliverOutcome::Failed("missing syslog endpoint".to_owned());
    }
    let timeout = Duration::from_millis(cfg.timeout_ms.clamp(200, 60_000));

    if cfg.syslog_protocol.eq_ignore_ascii_case("udp") {
        let fut = async {
            let sock = UdpSocket::bind("0.0.0.0:0")
                .await
                .map_err(|e| format!("syslog udp bind: {e}"))?;
            let mut total_bytes = 0usize;
            for l in &logs {
                let datagram = encode_syslog_rfc5424_frames(std::slice::from_ref(l), false);
                let send_slice = &datagram[..datagram.len().min(65_000)];
                sock.send_to(send_slice, addr)
                    .await
                    .map_err(|e| format!("syslog udp send: {e}"))?;
                total_bytes += send_slice.len();
            }
            Ok::<_, String>((logs.len(), total_bytes))
        };
        return match tokio::time::timeout(timeout, fut).await {
            Ok(Ok((events, bytes))) => WireDeliverOutcome::Delivered { events, bytes },
            Ok(Err(e)) => WireDeliverOutcome::Failed(e),
            Err(_) => WireDeliverOutcome::Failed("syslog udp timeout".to_owned()),
        };
    }

    let wire = encode_syslog_rfc5424_frames(&logs, cfg.syslog_octet_counting);
    let fut = async {
        let mut stream = connect_wire_tcp(cfg, addr)
            .await
            .map_err(|e| format!("syslog tcp connect: {e}"))?;
        stream
            .write_all(&wire)
            .await
            .map_err(|e| format!("syslog tcp write: {e}"))?;
        let _ = stream.shutdown().await;
        Ok::<_, String>((logs.len(), wire.len()))
    };
    match tokio::time::timeout(timeout, fut).await {
        Ok(Ok((events, bytes))) => WireDeliverOutcome::Delivered { events, bytes },
        Ok(Err(e)) => WireDeliverOutcome::Failed(e),
        Err(_) => WireDeliverOutcome::Failed("syslog tcp timeout".to_owned()),
    }
}

// ============================================================================
// 3. Splunk S2S v3 Forwarder (TCP/TLS Cooked Binary Protocol)
// ============================================================================

/// Encode logs into a Splunk S2S v3 cooked stream (128-byte signature + binary KV frames).
pub fn encode_splunk_s2s_stream(logs: &[ExtractedLog], index: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(S2S_SIG_LEN + logs.len() * 192);
    let mut sig = [0u8; S2S_SIG_LEN];
    let hdr = b"--splunk-cooked-mode-v3--";
    sig[..hdr.len()].copy_from_slice(hdr);
    out.extend_from_slice(&sig);

    let idx = if index.trim().is_empty() {
        "main"
    } else {
        index.trim()
    };
    for l in logs {
        let mut frame = Vec::with_capacity(160 + l.body.len());
        #[allow(clippy::cast_precision_loss)]
        let time_s = format!("{:.3}", (l.timestamp_ns as f64) / 1_000_000_000.0);
        let one_of = |names: &[&str]| {
            let mut values = names.iter().filter_map(|name| l.value_of(name));
            values.find(|value| !value.is_empty())
        };
        let host = one_of(&["host", "host.name"]);
        let host = format!("host::{}", host.as_deref().unwrap_or("hallow"));
        let src = one_of(&[SPLUNK_SOURCE]);
        let src = format!("source::{}", src.as_deref().unwrap_or(&l.service_name));
        let sourcetype = one_of(&[SPLUNK_SOURCETYPE]).map(|name| format!("sourcetype::{name}"));
        let idx = resolve_log_template(idx, l, "main");
        let sourcetype = sourcetype.as_deref();
        let pairs = [
            Some(("MetaData:Host", host.as_str())),
            Some(("MetaData:Source", src.as_str())),
            sourcetype.map(|name| ("MetaData:Sourcetype", name)),
            Some(("_MetaData:Index", idx.as_str())),
            Some(("_time", time_s.as_str())),
            Some(("_raw", l.body.as_str())),
        ];
        let count = 5 + u32::from(sourcetype.is_some());
        frame.extend_from_slice(&count.to_be_bytes());
        for (k, v) in pairs.into_iter().flatten() {
            push_s2s_cstr(&mut frame, k);
            push_s2s_cstr(&mut frame, v);
        }
        out.extend_from_slice(&u32::try_from(frame.len()).unwrap_or(0).to_be_bytes());
        out.extend_from_slice(&frame);
    }
    out
}

fn push_s2s_cstr(out: &mut Vec<u8>, s: &str) {
    let len = u32::try_from(s.len().saturating_add(1)).unwrap_or(1);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(s.as_bytes());
    out.push(0);
}

/// Deliver an OTLP log batch to a Splunk indexer via S2S v3 binary TCP/TLS.
pub async fn send_splunk_s2s_batch(
    cfg: &DestinationConfig,
    otlp_payload: &Bytes,
) -> WireDeliverOutcome {
    let logs = logs_for(cfg, otlp_payload);
    if logs.is_empty() {
        return WireDeliverOutcome::Delivered {
            events: 0,
            bytes: 0,
        };
    }
    let addr = cfg.endpoint.trim();
    if addr.is_empty() {
        return WireDeliverOutcome::Failed("missing splunk_s2s endpoint".to_owned());
    }
    let stream_bytes = encode_splunk_s2s_stream(&logs, &cfg.index);
    let timeout = Duration::from_millis(cfg.timeout_ms.clamp(200, 60_000));
    let fut = async {
        let mut stream = connect_wire_tcp(cfg, addr)
            .await
            .map_err(|e| format!("s2s connect: {e}"))?;
        stream
            .write_all(&stream_bytes)
            .await
            .map_err(|e| format!("s2s write: {e}"))?;
        let _ = stream.shutdown().await;
        Ok::<_, String>((logs.len(), stream_bytes.len()))
    };
    match tokio::time::timeout(timeout, fut).await {
        Ok(Ok((events, bytes))) => WireDeliverOutcome::Delivered { events, bytes },
        Ok(Err(e)) => WireDeliverOutcome::Failed(e),
        Err(_) => WireDeliverOutcome::Failed("splunk_s2s timeout".to_owned()),
    }
}

// ============================================================================
// 4. Multi-Format Cold Lake Encoders (NDJSON, CSV, CEF, LEEF)
// ============================================================================

/// Supported non-Parquet cold-lake text/security archival formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LakeExportFormat {
    Ndjson,
    Csv,
    Cef,
    Leef,
}

impl LakeExportFormat {
    /// File extension suffix (without compression suffix).
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Ndjson => "ndjson",
            Self::Csv => "csv",
            Self::Cef => "cef",
            Self::Leef => "leef",
        }
    }
}

/// Encode extracted logs into `ndjson`, `csv`, `cef`, or `leef` bytes with optional compression.
pub fn encode_lake_format(
    logs: &[ExtractedLog],
    format: LakeExportFormat,
    compression: &str,
) -> Bytes {
    let mut out = String::with_capacity(logs.len() * 140 + 64);
    match format {
        LakeExportFormat::Ndjson => {
            for l in logs {
                let _ = write!(
                    out,
                    "{{\"timestamp_ns\":{},\"severity_num\":{},\"severity\":",
                    l.timestamp_ns, l.severity_number
                );
                push_json_str(&mut out, &l.severity_text);
                out.push_str(",\"service\":");
                push_json_str(&mut out, &l.service_name);
                out.push_str(",\"body\":");
                push_json_str(&mut out, &l.body);
                out.push_str("}\n");
            }
        }
        LakeExportFormat::Csv => {
            out.push_str("timestamp_ns,severity,service,body\n");
            for l in logs {
                let _ = write!(out, "{},", l.timestamp_ns);
                push_csv_field(&mut out, &l.severity_text);
                out.push(',');
                push_csv_field(&mut out, &l.service_name);
                out.push(',');
                push_csv_field(&mut out, &l.body);
                out.push('\n');
            }
        }
        LakeExportFormat::Cef => {
            for l in logs {
                let sev = (l.severity_number / 3).clamp(1, 10);
                let msg = l.body.replace(['\r', '\n'], " ");
                let _ = writeln!(
                    out,
                    "CEF:0|Hallow|TelemetryRouter|0.9|log|{}|{sev}|rt={} msg={}",
                    l.service_name.replace('|', "\\|"),
                    l.timestamp_ns / 1_000_000,
                    msg
                );
            }
        }
        LakeExportFormat::Leef => {
            for l in logs {
                let msg = l.body.replace(['\r', '\n', '\t'], " ");
                let _ = writeln!(
                    out,
                    "LEEF:2.0|Hallow|TelemetryRouter|0.9|{}|\tsev={}\tdevTime={}\tmsg={msg}",
                    l.service_name.replace('|', "_"),
                    l.severity_text,
                    l.timestamp_ns / 1_000_000
                );
            }
        }
    }
    compress_outbound(compression, Bytes::from(out)).0
}

fn push_csv_field(out: &mut String, val: &str) {
    if val.contains([',', '"', '\n', '\r']) {
        out.push('"');
        for ch in val.chars() {
            if ch == '"' {
                out.push_str("\"\"");
            } else {
                out.push(ch);
            }
        }
        out.push('"');
    } else {
        out.push_str(val);
    }
}

// ============================================================================
// 5. Decoupled Apache Iceberg REST Catalog Registration (0 extra crates, ADR-0002)
// ============================================================================

/// Metadata descriptor for one written Parquet file registered with an Iceberg REST catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcebergDataFile {
    pub file_path: String,
    pub record_count: u64,
    pub file_size_bytes: u64,
}

/// Register one or more written Parquet files with an Apache Iceberg REST catalog
/// (`POST {catalog_url}/v1/namespaces/{namespace}/tables/{table}`) without embedding
/// the 322-crate `iceberg-rust` dependency tree.
///
/// # Errors
/// Returns an error string if the catalog returns a non-2xx status or transport fails.
pub async fn register_iceberg_files(
    client: &HallowHttpClient,
    catalog_url: &str,
    namespace: &str,
    table: &str,
    bearer_token: Option<&str>,
    files: &[IcebergDataFile],
) -> Result<(), String> {
    if files.is_empty() {
        return Ok(());
    }
    let base = catalog_url.trim().trim_end_matches('/');
    let url = format!("{base}/v1/namespaces/{namespace}/tables/{table}");
    let mut payload = String::with_capacity(files.len() * 140 + 128);
    payload.push_str("{\"requirements\":[],\"updates\":[{\"action\":\"add-snapshot\",\"snapshot\":{\"operation\":\"append\",\"summary\":{\"added-data-files\":\"");
    let _ = write!(payload, "{}\"}},\"data-files\":[", files.len());
    for (i, f) in files.iter().enumerate() {
        if i > 0 {
            payload.push(',');
        }
        payload.push_str("{\"file-format\":\"PARQUET\",\"file-path\":");
        push_json_str(&mut payload, &f.file_path);
        let _ = write!(
            payload,
            ",\"record-count\":{},\"file-size-in-bytes\":{}}}",
            f.record_count, f.file_size_bytes
        );
    }
    payload.push_str("]}}]}");

    let mut rb = Request::builder()
        .method(Method::POST)
        .uri(&url)
        .header(CONTENT_TYPE, "application/json")
        .header(USER_AGENT, "hallow-iceberg-rest/0.9");
    if let Some(tok) = bearer_token
        && !tok.is_empty()
    {
        rb = rb.header(AUTHORIZATION, format!("Bearer {tok}"));
    }
    let req = rb
        .body(Full::new(Bytes::from(payload)))
        .map_err(|e| e.to_string())?;
    let resp = client.request(req).await.map_err(|e| e.to_string())?;
    let status = resp.status();
    let _ = read_body(resp, 1024 * 1024, Duration::from_secs(10)).await;
    if status.is_success() {
        Ok(())
    } else {
        Err(format!("iceberg REST catalog returned HTTP {status}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kafka::tests::only_partition;
    use crate::sources::streaming::decode_kafka_record_batches;
    use crate::sources::{
        OtlpLogBatchEncoder, SourceMetrics, SourceSink, SplunkS2sSourceConfig, SyslogSourceConfig,
        spawn_splunk_s2s_source, spawn_syslog_source,
    };
    use http::{Response, StatusCode};
    use http_body_util::BodyExt as _;
    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
    use std::convert::Infallible;
    use std::sync::Mutex;
    use std::sync::atomic::Ordering;
    use tokio::io::AsyncReadExt as _;
    use tokio::net::TcpListener;
    use tokio::sync::watch;

    fn outcome(sent: WireSent) -> WireDeliverOutcome {
        if sent.not_taken.count() > 0 {
            return WireDeliverOutcome::Failed(sent.not_taken.reason);
        }
        WireDeliverOutcome::Delivered {
            events: sent.events,
            bytes: sent.bytes,
        }
    }

    async fn send_kafka_batch(cfg: &DestinationConfig, logs: &Bytes) -> WireDeliverOutcome {
        outcome(KafkaSender::default().send(cfg, logs).await)
    }

    async fn send_nats_batch(cfg: &DestinationConfig, logs: &Bytes) -> WireDeliverOutcome {
        outcome(send_nats(cfg, logs).await)
    }

    #[derive(Default)]
    struct CaptureSink {
        logs: Mutex<Vec<Bytes>>,
    }

    impl SourceSink for CaptureSink {
        fn send_logs(&self, b: Bytes) -> bool {
            self.logs.lock().unwrap().push(b);
            true
        }
        fn send_metrics(&self, _b: Bytes) -> bool {
            true
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn live_roundtrip_kafka_producer_syslog_s2s_lake_formats_and_iceberg_rest() {
        let mut lenc = OtlpLogBatchEncoder::new("t");
        lenc.push_record(
            b"payments",
            1_700_000_000_000_000_000,
            17,
            b"ERROR",
            b"charge \"declined\", retry",
            &[],
        );
        lenc.push_record(
            b"auth",
            1_700_000_001_000_000_000,
            9,
            b"INFO",
            b"login ok",
            &[],
        );
        let (otlp_wire, _) = lenc.finish().unwrap();

        // 1. Live Kafka Produce v3 + SASL PLAIN + RecordBatch v2 CRC-32C + gzip/zstd verified via our own decoder!
        let k_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let k_addr = k_listener.local_addr().unwrap();
        let received_batches = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let rec_c = Arc::clone(&received_batches);
        let broker = tokio::spawn(async move {
            for _ in 0..3 {
                let Ok((mut s, _)) = k_listener.accept().await else {
                    break;
                };
                let rc = Arc::clone(&rec_c);
                tokio::spawn(async move {
                    loop {
                        let mut lb = [0u8; 4];
                        if s.read_exact(&mut lb).await.is_err() {
                            break;
                        }
                        let n = usize::try_from(i32::from_be_bytes(lb)).unwrap_or(0);
                        let mut req = vec![0u8; n];
                        if s.read_exact(&mut req).await.is_err() {
                            break;
                        }
                        let api_key = i16::from_be_bytes([req[0], req[1]]);
                        let corr = i32::from_be_bytes([req[4], req[5], req[6], req[7]]);
                        let mut resp = Vec::new();
                        resp.extend_from_slice(&corr.to_be_bytes());
                        match api_key {
                            3 => {
                                let cid =
                                    usize::try_from(i16::from_be_bytes([req[8], req[9]])).unwrap();
                                resp.extend(only_partition(&req[10 + cid..]));
                            }
                            17 => {
                                resp.extend_from_slice(&0i16.to_be_bytes());
                                resp.extend_from_slice(&1i32.to_be_bytes());
                                push_kafka_str(&mut resp, "PLAIN");
                            }
                            36 => {
                                resp.extend_from_slice(&0i16.to_be_bytes());
                                resp.extend_from_slice(&(-1i16).to_be_bytes());
                                resp.extend_from_slice(&0i32.to_be_bytes());
                            }
                            0 => {
                                // Extract topic & record_batch bytes from Produce v3 body!
                                let cid_len =
                                    usize::try_from(i16::from_be_bytes([req[8], req[9]])).unwrap();
                                let mut p = 10 + cid_len;
                                p += 2 + 2 + 4 + 4; // tx_id + acks + timeout + topics_count
                                let tlen =
                                    usize::try_from(i16::from_be_bytes([req[p], req[p + 1]]))
                                        .unwrap();
                                let topic_s = std::str::from_utf8(&req[p + 2..p + 2 + tlen])
                                    .unwrap()
                                    .to_owned();
                                p += 2 + tlen + 4 + 4; // parts_n + pid
                                let blen = usize::try_from(i32::from_be_bytes([
                                    req[p],
                                    req[p + 1],
                                    req[p + 2],
                                    req[p + 3],
                                ]))
                                .unwrap();
                                let batch_bytes = req[p + 4..p + 4 + blen].to_vec();
                                rc.lock().unwrap().push(batch_bytes);

                                // Reply Produce v3 OK (error=0)
                                resp.extend_from_slice(&1i32.to_be_bytes());
                                push_kafka_str(&mut resp, &topic_s);
                                resp.extend_from_slice(&1i32.to_be_bytes());
                                resp.extend_from_slice(&0i32.to_be_bytes());
                                resp.extend_from_slice(&0i16.to_be_bytes());
                                resp.extend_from_slice(&0i64.to_be_bytes());
                                resp.extend_from_slice(&(-1i64).to_be_bytes());
                                resp.extend_from_slice(&0i32.to_be_bytes());
                            }
                            _ => break,
                        }
                        let mut framed = Vec::with_capacity(4 + resp.len());
                        framed.extend_from_slice(&i32::try_from(resp.len()).unwrap().to_be_bytes());
                        framed.extend_from_slice(&resp);
                        if s.write_all(&framed).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        for comp in ["none", "gzip", "zstd"] {
            let kcfg = DestinationConfig {
                name: "kafka".to_owned(),
                brokers: vec![k_addr.to_string()],
                topic: "sec-out".to_owned(),
                username: "u".to_owned(),
                password: "p".to_owned(),
                compression: comp.to_owned(),
                ..Default::default()
            };
            let out = send_kafka_batch(&kcfg, &otlp_wire).await;
            assert!(matches!(
                out,
                WireDeliverOutcome::Delivered { events: 2, .. }
            ));
        }
        broker.abort();

        // Decode every received Kafka RecordBatch v2 using our OWN consumer decoder + verify CRC-32C!
        {
            let batches = received_batches.lock().unwrap();
            assert_eq!(batches.len(), 3);
            for b in batches.iter() {
                let stored_crc = u32::from_be_bytes([b[17], b[18], b[19], b[20]]);
                assert_eq!(stored_crc, crc32c(&b[21..]), "CRC-32C mismatch");
                let mut dec_enc = OtlpLogBatchEncoder::new("v");
                let (cnt, _) = decode_kafka_record_batches(b, "sec-out", 0, "d", &mut dec_enc);
                assert_eq!(cnt, 2);
            }
        }

        // 2. Live round-trip Syslog UDP + TCP (newline & RFC 6587 octet-counting) into live Syslog source!
        let cap = Arc::new(CaptureSink::default());
        let src_metrics = Arc::new(SourceMetrics::default());
        let (tx, rx) = watch::channel(false);
        let sys_srv = spawn_syslog_source(
            &SyslogSourceConfig {
                enabled: true,
                udp_addr: "127.0.0.1:0".to_owned(),
                tcp_addr: "127.0.0.1:0".to_owned(),
                flush_interval_ms: 20,
                ..Default::default()
            },
            Arc::clone(&cap) as Arc<dyn SourceSink>,
            Arc::clone(&src_metrics),
            rx.clone(),
        )
        .unwrap();
        let splunk_srv = spawn_splunk_s2s_source(
            &SplunkS2sSourceConfig {
                enabled: true,
                addr: "127.0.0.1:0".to_owned(),
                ..Default::default()
            },
            Arc::clone(&cap) as Arc<dyn SourceSink>,
            Arc::clone(&src_metrics),
            rx,
        )
        .unwrap();

        let sys_udp_cfg = DestinationConfig {
            endpoint: sys_srv.udp_addr.unwrap().to_string(),
            syslog_protocol: "udp".to_owned(),
            ..Default::default()
        };
        assert!(matches!(
            send_syslog_batch(&sys_udp_cfg, &otlp_wire).await,
            WireDeliverOutcome::Delivered { events: 2, .. }
        ));
        let sys_tcp_cfg = DestinationConfig {
            endpoint: sys_srv.tcp_addr.unwrap().to_string(),
            syslog_protocol: "tcp".to_owned(),
            syslog_octet_counting: true,
            ..Default::default()
        };
        assert!(matches!(
            send_syslog_batch(&sys_tcp_cfg, &otlp_wire).await,
            WireDeliverOutcome::Delivered { events: 2, .. }
        ));

        // 3. Live round-trip Splunk S2S v3 into live Splunk S2S source!
        let s2s_cfg = DestinationConfig {
            endpoint: splunk_srv.addr.unwrap().to_string(),
            index: "sec-prod".to_owned(),
            ..Default::default()
        };
        assert!(matches!(
            send_splunk_s2s_batch(&s2s_cfg, &otlp_wire).await,
            WireDeliverOutcome::Delivered { events: 2, .. }
        ));

        tokio::time::sleep(Duration::from_millis(80)).await;
        let _ = tx.send(true);
        sys_srv.join().await;
        splunk_srv.join().await;

        assert_eq!(src_metrics.syslog_events.load(Ordering::Relaxed), 4);
        assert_eq!(src_metrics.splunk_s2s_events.load(Ordering::Relaxed), 2);

        // 4. Multi-format Cold Lake encoders (NDJSON, CSV, CEF, LEEF)
        let logs = extract_otlp_logs(&otlp_wire);
        for (fmt, ext, needle) in [
            (
                LakeExportFormat::Ndjson,
                "ndjson",
                "\"service\":\"payments\"",
            ),
            (
                LakeExportFormat::Csv,
                "csv",
                "\"charge \"\"declined\"\", retry\"",
            ),
            (
                LakeExportFormat::Cef,
                "cef",
                "CEF:0|Hallow|TelemetryRouter|0.9|log|payments|",
            ),
            (
                LakeExportFormat::Leef,
                "leef",
                "LEEF:2.0|Hallow|TelemetryRouter|0.9|payments|",
            ),
        ] {
            assert_eq!(fmt.extension(), ext);
            let encoded = encode_lake_format(&logs, fmt, "none");
            let text = String::from_utf8(encoded.to_vec()).unwrap();
            assert!(text.contains(needle), "{fmt:?}: {text}");
        }

        // 5. Live Apache Iceberg REST Catalog registration test
        let ice_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ice_addr = ice_listener.local_addr().unwrap();
        let ice_body = Arc::new(Mutex::new(String::new()));
        let ib_c = Arc::clone(&ice_body);
        let ice_srv = tokio::spawn(async move {
            if let Ok((stream, _)) = ice_listener.accept().await {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let ib = Arc::clone(&ib_c);
                    async move {
                        let b = req
                            .into_body()
                            .collect()
                            .await
                            .map(http_body_util::Collected::to_bytes)
                            .unwrap_or_default();
                        *ib.lock().unwrap() = String::from_utf8_lossy(&b).into_owned();
                        let mut r = Response::new(Full::new(Bytes::from_static(b"{}")));
                        *r.status_mut() = StatusCode::OK;
                        Ok::<_, Infallible>(r)
                    }
                });
                let _ = AutoServerBuilder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            }
        });
        let http_cli =
            crate::tls::build_http_client(&crate::config::ClientTlsConfig::default(), false)
                .unwrap();
        register_iceberg_files(
            &http_cli,
            &format!("http://{ice_addr}"),
            "telemetry",
            "logs",
            Some("ice-tok"),
            &[IcebergDataFile {
                file_path: "s3://lake/logs/2026/part-0.parquet".to_owned(),
                record_count: 5000,
                file_size_bytes: 123_456,
            }],
        )
        .await
        .unwrap();
        assert!(
            ice_body
                .lock()
                .unwrap()
                .contains("s3://lake/logs/2026/part-0.parquet")
        );
        assert!(
            register_iceberg_files(&http_cli, "http://127.0.0.1:1", "ns", "t", None, &[])
                .await
                .is_ok()
        );
        ice_srv.abort();

        // Edge cases: empty batches, missing endpoints, compressed lake formats, non-octet syslog & severities
        assert!(matches!(
            send_kafka_batch(&DestinationConfig::default(), &Bytes::new()).await,
            WireDeliverOutcome::Delivered { events: 0, .. }
        ));
        assert!(matches!(
            send_kafka_batch(&DestinationConfig::default(), &otlp_wire).await,
            WireDeliverOutcome::Failed(_)
        ));
        assert!(matches!(
            send_syslog_batch(&DestinationConfig::default(), &Bytes::new()).await,
            WireDeliverOutcome::Delivered { events: 0, .. }
        ));
        assert!(matches!(
            send_syslog_batch(&DestinationConfig::default(), &otlp_wire).await,
            WireDeliverOutcome::Failed(_)
        ));
        assert!(matches!(
            send_splunk_s2s_batch(&DestinationConfig::default(), &Bytes::new()).await,
            WireDeliverOutcome::Delivered { events: 0, .. }
        ));
        assert!(matches!(
            send_splunk_s2s_batch(&DestinationConfig::default(), &otlp_wire).await,
            WireDeliverOutcome::Failed(_)
        ));
        let sev_logs = vec![
            crate::destinations::ExtractedLog {
                timestamp_ns: 0,
                severity_number: 22,
                severity_text: "FATAL".to_owned(),
                service_name: String::new(),
                body: "a|b=c\\d\ne".to_owned(),
                ..Default::default()
            },
            crate::destinations::ExtractedLog {
                timestamp_ns: 0,
                severity_number: 13,
                severity_text: "WARN".to_owned(),
                service_name: "svc".to_owned(),
                body: "warn".to_owned(),
                ..Default::default()
            },
            crate::destinations::ExtractedLog {
                timestamp_ns: 0,
                severity_number: 5,
                severity_text: "DEBUG".to_owned(),
                service_name: "svc".to_owned(),
                body: "dbg".to_owned(),
                ..Default::default()
            },
        ];
        let plain_sys = encode_syslog_rfc5424_frames(&sev_logs, false);
        assert!(String::from_utf8_lossy(&plain_sys).contains("<130>1"));
        assert!(!encode_lake_format(&sev_logs, LakeExportFormat::Ndjson, "gzip").is_empty());
        assert!(!encode_lake_format(&sev_logs, LakeExportFormat::Cef, "zstd").is_empty());
        assert!(!encode_lake_format(&sev_logs, LakeExportFormat::Leef, "none").is_empty());
        assert!(
            register_iceberg_files(
                &http_cli,
                "http://127.0.0.1:1",
                "ns",
                "t",
                None,
                &[IcebergDataFile {
                    file_path: "s3://b/p.parquet".to_owned(),
                    record_count: 1,
                    file_size_bytes: 10,
                }]
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn nats_refuses_only_the_log_that_is_too_large() {
        let mut enc = crate::sources::OtlpLogBatchEncoder::new("t");
        let large = [b'x'; 600];
        for body in [&b"first"[..], &large, b"last"] {
            enc.push_record(b"app", 1, 9, b"INFO", body, &[]);
        }
        let (wire, _) = enc.finish().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cfg = DestinationConfig {
            kind: crate::destinations::DestinationKind::Nats,
            endpoint: listener.local_addr().unwrap().to_string(),
            timeout_ms: 2_000,
            ..Default::default()
        };
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            s.write_all(b"INFO {\"server_id\":\"t\",\"max_payload\":512}\r\n")
                .await
                .unwrap();
            let (mut buf, mut seen) = ([0u8; 2048], String::new());
            while !seen.ends_with("PING\r\n") {
                let n = s.read(&mut buf).await.unwrap();
                seen.push_str(std::str::from_utf8(&buf[..n]).unwrap());
            }
            s.write_all(b"PONG\r\n").await.unwrap();
            seen
        });
        let sent = send_nats(&cfg, &wire).await;
        assert_eq!((sent.events, sent.not_taken.refused), (2, vec![1]));
        assert!(sent.not_taken.again.is_empty());
        let seen = server.await.unwrap();
        assert!(seen.contains("first") && seen.contains("last") && !seen.contains("xxx"));
    }

    #[tokio::test]
    async fn nats_destination_live_publish_and_dynamic_subject_routing() {
        let mut enc = crate::sources::OtlpLogBatchEncoder::new("t");
        enc.push_record(
            b"checkout",
            1_700_000_000_000_000_000,
            17,
            b"ERROR",
            b"card fail",
            &[],
        );
        let (wire, _) = enc.finish().unwrap();

        assert!(matches!(
            send_nats_batch(&DestinationConfig::default(), &Bytes::new()).await,
            WireDeliverOutcome::Delivered { events: 0, .. }
        ));
        assert!(matches!(
            send_nats_batch(&DestinationConfig::default(), &wire).await,
            WireDeliverOutcome::Failed(_)
        ));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let received = Arc::new(std::sync::Mutex::new(String::new()));
        let rec_clone = Arc::clone(&received);
        let broker = tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let _ = s
                    .write_all(b"INFO {\"server_id\":\"test\",\"version\":\"2.10\"}\r\n")
                    .await;
                let mut buf = vec![0u8; 2048];
                let mut total = String::new();
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    total.push_str(&String::from_utf8_lossy(&buf[..n]));
                    if total.ends_with("PING\r\n") {
                        s.write_all(b"PONG\r\n").await.unwrap();
                        break;
                    }
                }
                *rec_clone.lock().unwrap() = total;
            }
        });

        let cfg = DestinationConfig {
            name: "nats-out".to_owned(),
            kind: crate::destinations::DestinationKind::Nats,
            endpoint: addr.to_string(),
            topic: "telemetry.${service}.${severity}".to_owned(),
            token: "nats-secret".to_owned(),
            timeout_ms: 2_000,
            ..Default::default()
        };
        let res = send_nats_batch(&cfg, &wire).await;
        assert!(matches!(
            res,
            WireDeliverOutcome::Delivered { events: 1, .. }
        ));
        broker.await.unwrap();
        {
            let seen = received.lock().unwrap();
            assert!(seen.contains("PUB telemetry.checkout.ERROR "));
            assert!(seen.contains("card fail"));
        }

        // Exercise interpolated Kafka topic + TLS connect error branch cleanly
        let bad_tls_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bad_tls_addr = bad_tls_listener.local_addr().unwrap();
        let dropper = tokio::spawn(async move {
            if let Ok((s, _)) = bad_tls_listener.accept().await {
                drop(s);
            }
        });
        let kafka_tls_cfg = DestinationConfig {
            name: "kafka-tls".to_owned(),
            kind: crate::destinations::DestinationKind::Kafka,
            endpoint: bad_tls_addr.to_string(),
            topic: "logs-${service}-${severity}-${missing}".to_owned(),
            tls_enabled: true,
            timeout_ms: 500,
            ..Default::default()
        };
        assert!(matches!(
            send_kafka_batch(&kafka_tls_cfg, &wire).await,
            WireDeliverOutcome::Failed(_)
        ));
        let _ = dropper.await;
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn kafka_producer_scram_sha256_handshake_auth_and_produce() {
        use crate::kafka_auth::{base64_decode, base64_encode};
        use crate::sources::constant_time_eq;
        use ring::{digest, hmac, pbkdf2};
        use std::num::NonZeroU32;

        let mut lenc = OtlpLogBatchEncoder::new("t");
        lenc.push_record(
            b"payments",
            1_700_000_000_000_000_000,
            17,
            b"ERROR",
            b"scram256-msg-1",
            &[],
        );
        lenc.push_record(
            b"payments",
            1_700_000_001_000_000_000,
            9,
            b"INFO",
            b"scram256-msg-2",
            &[],
        );
        let (otlp_wire, _) = lenc.finish().unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen_steps = Arc::new(Mutex::new(Vec::<(i16, i32)>::new()));
        let seen_batches = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let steps_c = Arc::clone(&seen_steps);
        let batches_c = Arc::clone(&seen_batches);

        let broker = tokio::spawn(async move {
            let salt = b"broker-scram-salt".to_vec();
            let iterations = 4_096u32;
            let expected_pw = b"s3cr3t-scram-pw";
            // Handle 2 connections: 1 valid SCRAM-SHA-256 + Produce, 1 invalid password rejection
            for _ in 0..2 {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let mut client_first_bare = String::new();
                let mut server_first = String::new();
                let mut combined_nonce = String::new();
                let mut scram_round = 0u8;

                loop {
                    let mut lb = [0u8; 4];
                    if s.read_exact(&mut lb).await.is_err() {
                        break;
                    }
                    let n = usize::try_from(i32::from_be_bytes(lb)).unwrap_or(0);
                    let mut req = vec![0u8; n];
                    if s.read_exact(&mut req).await.is_err() {
                        break;
                    }
                    let api_key = i16::from_be_bytes([req[0], req[1]]);
                    let corr = i32::from_be_bytes([req[4], req[5], req[6], req[7]]);
                    let cid_len = usize::try_from(i16::from_be_bytes([req[8], req[9]])).unwrap();
                    let body = &req[10 + cid_len..];
                    steps_c.lock().unwrap().push((api_key, corr));

                    let mut resp = Vec::new();
                    resp.extend_from_slice(&corr.to_be_bytes());
                    match api_key {
                        3 => {
                            let cid =
                                usize::try_from(i16::from_be_bytes([req[8], req[9]])).unwrap();
                            resp.extend(only_partition(&req[10 + cid..]));
                        }
                        17 => {
                            let mlen =
                                usize::try_from(i16::from_be_bytes([body[0], body[1]])).unwrap();
                            let mech = std::str::from_utf8(&body[2..2 + mlen]).unwrap();
                            assert_eq!(mech, "SCRAM-SHA-256");
                            resp.extend_from_slice(&0i16.to_be_bytes());
                            resp.extend_from_slice(&1i32.to_be_bytes());
                            push_kafka_str(&mut resp, "SCRAM-SHA-256");
                        }
                        36 if scram_round == 0 => {
                            scram_round = 1;
                            let alen = usize::try_from(i32::from_be_bytes([
                                body[0], body[1], body[2], body[3],
                            ]))
                            .unwrap();
                            let c1 = std::str::from_utf8(&body[4..4 + alen]).unwrap();
                            let bare = c1.strip_prefix("n,,").unwrap();
                            client_first_bare = bare.to_owned();
                            let c_nonce =
                                bare.split(',').find_map(|p| p.strip_prefix("r=")).unwrap();
                            combined_nonce = format!("{c_nonce}MockSrvNonce99");
                            server_first = format!(
                                "r={combined_nonce},s={},i={iterations}",
                                base64_encode(&salt)
                            );
                            resp.extend_from_slice(&0i16.to_be_bytes());
                            resp.extend_from_slice(&(-1i16).to_be_bytes());
                            push_kafka_bytes(&mut resp, server_first.as_bytes());
                        }
                        36 => {
                            let alen = usize::try_from(i32::from_be_bytes([
                                body[0], body[1], body[2], body[3],
                            ]))
                            .unwrap();
                            let c2 = std::str::from_utf8(&body[4..4 + alen]).unwrap();
                            let proof_b64 =
                                c2.split(',').find_map(|p| p.strip_prefix("p=")).unwrap();
                            let client_proof = base64_decode(proof_b64).unwrap();

                            let mut salted = vec![0u8; digest::SHA256_OUTPUT_LEN];
                            pbkdf2::derive(
                                pbkdf2::PBKDF2_HMAC_SHA256,
                                NonZeroU32::new(iterations).unwrap(),
                                &salt,
                                expected_pw,
                                &mut salted,
                            );
                            let salted_key = hmac::Key::new(hmac::HMAC_SHA256, &salted);
                            let client_key = hmac::sign(&salted_key, b"Client Key");
                            let stored_key = digest::digest(&digest::SHA256, client_key.as_ref());
                            let auth_msg = format!(
                                "{client_first_bare},{server_first},c=biws,r={combined_nonce}"
                            );
                            let stored_hmac =
                                hmac::Key::new(hmac::HMAC_SHA256, stored_key.as_ref());
                            let client_sig = hmac::sign(&stored_hmac, auth_msg.as_bytes());
                            let recovered_ck: Vec<u8> = client_proof
                                .iter()
                                .zip(client_sig.as_ref())
                                .map(|(a, b)| a ^ b)
                                .collect();
                            let recovered_stored = digest::digest(&digest::SHA256, &recovered_ck);

                            if constant_time_eq(stored_key.as_ref(), recovered_stored.as_ref()) {
                                let server_key = hmac::sign(&salted_key, b"Server Key");
                                let server_hmac =
                                    hmac::Key::new(hmac::HMAC_SHA256, server_key.as_ref());
                                let server_sig = hmac::sign(&server_hmac, auth_msg.as_bytes());
                                let s2 = format!("v={}", base64_encode(server_sig.as_ref()));
                                resp.extend_from_slice(&0i16.to_be_bytes());
                                resp.extend_from_slice(&(-1i16).to_be_bytes());
                                push_kafka_bytes(&mut resp, s2.as_bytes());
                            } else {
                                resp.extend_from_slice(&58i16.to_be_bytes());
                                push_kafka_str(&mut resp, "SCRAM proof invalid");
                                push_kafka_bytes(&mut resp, b"e=invalid-proof");
                            }
                        }
                        0 => {
                            let mut p = 2 + 2 + 4 + 4; // tx_id + acks + timeout + topics_count
                            let tlen = usize::try_from(i16::from_be_bytes([body[p], body[p + 1]]))
                                .unwrap();
                            let topic_s = std::str::from_utf8(&body[p + 2..p + 2 + tlen])
                                .unwrap()
                                .to_owned();
                            p += 2 + tlen + 4 + 4; // parts_n + pid
                            let blen = usize::try_from(i32::from_be_bytes([
                                body[p],
                                body[p + 1],
                                body[p + 2],
                                body[p + 3],
                            ]))
                            .unwrap();
                            batches_c
                                .lock()
                                .unwrap()
                                .push(body[p + 4..p + 4 + blen].to_vec());

                            resp.extend_from_slice(&1i32.to_be_bytes());
                            push_kafka_str(&mut resp, &topic_s);
                            resp.extend_from_slice(&1i32.to_be_bytes());
                            resp.extend_from_slice(&0i32.to_be_bytes());
                            resp.extend_from_slice(&0i16.to_be_bytes());
                            resp.extend_from_slice(&0i64.to_be_bytes());
                            resp.extend_from_slice(&(-1i64).to_be_bytes());
                            resp.extend_from_slice(&0i32.to_be_bytes());
                        }
                        _ => break,
                    }
                    let mut framed = Vec::with_capacity(4 + resp.len());
                    framed.extend_from_slice(&i32::try_from(resp.len()).unwrap().to_be_bytes());
                    framed.extend_from_slice(&resp);
                    if s.write_all(&framed).await.is_err() {
                        break;
                    }
                }
            }
        });

        // 1. Valid SCRAM-SHA-256 auth + Produce v3 delivery
        let ok_cfg = DestinationConfig {
            name: "kafka-scram".to_owned(),
            brokers: vec![addr.to_string()],
            topic: "scram-out".to_owned(),
            username: "hallow-svc".to_owned(),
            password: "s3cr3t-scram-pw".to_owned(),
            sasl_mechanism: "SCRAM-SHA-256".to_owned(),
            ..Default::default()
        };
        let out = send_kafka_batch(&ok_cfg, &otlp_wire).await;
        assert!(
            matches!(out, WireDeliverOutcome::Delivered { events: 2, .. }),
            "expected Delivered, got {out:?}"
        );

        // Verify exact sequence & correlation IDs: SaslHandshake -> 2 x SaslAuth -> Metadata -> Produce
        {
            let steps = seen_steps.lock().unwrap();
            assert_eq!(
                steps.as_slice(),
                &[(17, 1), (36, 2), (36, 3), (3, 4), (0, 5)]
            );
            let batches = seen_batches.lock().unwrap();
            assert_eq!(batches.len(), 1);
            let b = &batches[0];
            assert_eq!(
                u32::from_be_bytes([b[17], b[18], b[19], b[20]]),
                crc32c(&b[21..])
            );
            let mut dec = OtlpLogBatchEncoder::new("v");
            let (cnt, _) = decode_kafka_record_batches(b, "scram-out", 0, "d", &mut dec);
            assert_eq!(cnt, 2);
        }

        // 2. Wrong password fails SCRAM auth cleanly
        let bad_pw_cfg = DestinationConfig {
            password: "wrong-password".to_owned(),
            ..ok_cfg.clone()
        };
        let fail_pw = send_kafka_batch(&bad_pw_cfg, &otlp_wire).await;
        assert!(
            matches!(fail_pw, WireDeliverOutcome::Failed(ref m) if m.contains("kafka sasl auth"))
        );

        // 3. Invalid sasl_mechanism fails cleanly
        let bad_mech_cfg = DestinationConfig {
            sasl_mechanism: "GSSAPI".to_owned(),
            ..ok_cfg
        };
        let fail_mech = send_kafka_batch(&bad_mech_cfg, &otlp_wire).await;
        assert!(
            matches!(fail_mech, WireDeliverOutcome::Failed(ref m) if m.contains("unsupported Kafka SASL mechanism"))
        );

        broker.await.unwrap();
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn kafka_producer_oauthbearer_and_aws_msk_iam_wiring() {
        let mut lenc = OtlpLogBatchEncoder::new("t");
        lenc.push_record(
            b"payments",
            1_700_000_000_000_000_000,
            9,
            b"INFO",
            b"oauth-event",
            &[],
        );
        let (otlp_wire, _) = lenc.finish().unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let broker = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            loop {
                let mut lb = [0u8; 4];
                if s.read_exact(&mut lb).await.is_err() {
                    break;
                }
                let n = usize::try_from(i32::from_be_bytes(lb)).unwrap_or(0);
                let mut req = vec![0u8; n];
                if s.read_exact(&mut req).await.is_err() {
                    break;
                }
                let api_key = i16::from_be_bytes([req[0], req[1]]);
                let api_ver = i16::from_be_bytes([req[2], req[3]]);
                let corr = i32::from_be_bytes([req[4], req[5], req[6], req[7]]);
                let cid_len = usize::try_from(i16::from_be_bytes([req[8], req[9]])).unwrap();
                let body = &req[10 + cid_len..];
                let mut resp = Vec::new();
                resp.extend_from_slice(&corr.to_be_bytes());
                match api_key {
                    3 => {
                        let cid = usize::try_from(i16::from_be_bytes([req[8], req[9]])).unwrap();
                        resp.extend(only_partition(&req[10 + cid..]));
                    }
                    17 => {
                        assert_eq!(api_ver, 1);
                        let mlen = usize::try_from(i16::from_be_bytes([body[0], body[1]])).unwrap();
                        assert_eq!(&body[2..2 + mlen], b"OAUTHBEARER");
                        resp.extend_from_slice(&0i16.to_be_bytes());
                        resp.extend_from_slice(&1i32.to_be_bytes());
                        push_kafka_str(&mut resp, "OAUTHBEARER");
                    }
                    36 => {
                        assert_eq!(api_ver, 1);
                        let alen = usize::try_from(i32::from_be_bytes([
                            body[0], body[1], body[2], body[3],
                        ]))
                        .unwrap();
                        assert_eq!(
                            &body[4..4 + alen],
                            b"n,,\x01auth=Bearer prod-bearer-tok\x01\x01"
                        );
                        resp.extend_from_slice(&0i16.to_be_bytes());
                        resp.extend_from_slice(&(-1i16).to_be_bytes());
                        resp.extend_from_slice(&0i32.to_be_bytes());
                        resp.extend_from_slice(&60_000i64.to_be_bytes());
                    }
                    0 => {
                        resp.extend_from_slice(&1i32.to_be_bytes());
                        push_kafka_str(&mut resp, "oauth-out");
                        resp.extend_from_slice(&1i32.to_be_bytes());
                        resp.extend_from_slice(&0i32.to_be_bytes());
                        resp.extend_from_slice(&0i16.to_be_bytes());
                        resp.extend_from_slice(&0i64.to_be_bytes());
                        resp.extend_from_slice(&(-1i64).to_be_bytes());
                        resp.extend_from_slice(&0i32.to_be_bytes());
                    }
                    _ => break,
                }
                let mut framed = Vec::with_capacity(4 + resp.len());
                framed.extend_from_slice(&i32::try_from(resp.len()).unwrap().to_be_bytes());
                framed.extend_from_slice(&resp);
                if s.write_all(&framed).await.is_err() {
                    break;
                }
            }
        });

        let oauth_cfg = DestinationConfig {
            name: "kafka-oauth".to_owned(),
            kind: crate::destinations::DestinationKind::Kafka,
            brokers: vec![addr.to_string()],
            topic: "oauth-out".to_owned(),
            sasl_mechanism: "OAUTHBEARER".to_owned(),
            token: "prod-bearer-tok".to_owned(),
            ..Default::default()
        };
        let out = send_kafka_batch(&oauth_cfg, &otlp_wire).await;
        assert!(matches!(
            out,
            WireDeliverOutcome::Delivered { events: 1, .. }
        ));
        broker.await.unwrap();

        // Verify AWS_MSK_IAM DestinationConfig builds KafkaSaslConfig without username/password
        let msk_cfg = DestinationConfig {
            name: "kafka-msk".to_owned(),
            kind: crate::destinations::DestinationKind::Kafka,
            brokers: vec!["b-1.cluster.kafka.us-east-1.amazonaws.com:9098".to_owned()],
            sasl_mechanism: "AWS_MSK_IAM".to_owned(),
            region: "us-east-1".to_owned(),
            aws_role_arn: "arn:aws:iam::123456789012:role/msk-writer".to_owned(),
            ..Default::default()
        };
        let built = build_dest_sasl_config(&msk_cfg).unwrap().unwrap();
        assert_eq!(built.mechanism, crate::kafka_auth::SaslMechanism::AwsMskIam);
        assert_eq!(built.aws_region.as_deref(), Some("us-east-1"));
        assert_eq!(
            built.aws_role_arn.as_deref(),
            Some("arn:aws:iam::123456789012:role/msk-writer")
        );
    }
}
