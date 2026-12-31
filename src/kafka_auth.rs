//! Pure-Rust Kafka SASL authentication (`PLAIN`, `SCRAM-SHA-256`, `SCRAM-SHA-512` per RFC 5802/7677,
//! `OAUTHBEARER` per RFC 7628, and `AWS_MSK_IAM` `SigV4`) using `ring` (`#![forbid(unsafe_code)]`, 0 C deps).
//!
//! Shared by both the native Kafka producer (`destinations::wire_sinks`) and the native
//! Kafka consumer (`sources::streaming`).

use crate::cloud_auth::{
    AwsAuthEndpoints, AwsCredentialProvider, AwsCredentials, DEFAULT_REFRESH_MARGIN_SECS,
    global_aws_provider, sts_assume_role,
};
use crate::config::ClientTlsConfig;
use crate::destinations::push_json_str;
use crate::sources::{constant_time_eq, mini_json};
use crate::tls::{HallowHttpClient, build_http_client};
use bytes::Bytes;
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, USER_AGENT};
use http::{HeaderValue, Method, Request};
use http_body_util::{BodyExt as _, Full, Limited};
use ring::rand::{SecureRandom, SystemRandom};
use ring::{digest, hmac, pbkdf2};
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::io;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Mutex as AsyncMutex, RwLock};

const MIN_SCRAM_ITERATIONS: u32 = 4_096;
const MAX_SCRAM_ITERATIONS: u32 = 1_000_000;
const NONCE_RANDOM_BYTES: usize = 24;
const MAX_KAFKA_AUTH_FRAME: usize = 1024 * 1024;
const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Safety skew subtracted from `OAuth2` token expiration to trigger proactive refresh (30 seconds).
pub const OAUTH_REFRESH_SKEW_SECS: u64 = 30;
const DEFAULT_OAUTH_TTL_SECS: u64 = 3_600;
const MAX_OAUTH_CACHE_ENTRIES: usize = 1024;
pub(crate) const MAX_OAUTH_RESPONSE_BYTES: usize = 256 * 1024;
pub(crate) const OAUTH_HTTP_TIMEOUT: Duration = Duration::from_secs(10);

/// Official AWS MSK IAM SASL protocol payload version.
pub const AWS_MSK_IAM_VERSION: &str = "2020_10_22";
/// Official AWS MSK IAM action name.
pub const AWS_MSK_IAM_ACTION: &str = "kafka-cluster:Connect";
/// Official AWS MSK IAM `SigV4` signing service name.
pub const AWS_MSK_IAM_SERVICE: &str = "kafka-cluster";
/// Official AWS MSK IAM presigned expiry window in seconds (15 minutes).
pub const AWS_MSK_IAM_EXPIRES: &str = "900";
/// `SHA-256` hex digest of an empty request payload (`""`).
pub const EMPTY_PAYLOAD_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Supported Kafka SASL authentication mechanisms.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SaslMechanism {
    /// SASL `PLAIN` (`\0username\0password`, RFC 4616).
    #[default]
    Plain,
    /// SASL `SCRAM-SHA-256` (RFC 5802 / RFC 7677).
    ScramSha256,
    /// SASL `SCRAM-SHA-512` (RFC 5802 / RFC 7677).
    ScramSha512,
    /// SASL `OAUTHBEARER` (RFC 7628).
    OAuthBearer,
    /// SASL `AWS_MSK_IAM` (`SigV4` presigned `kafka-cluster:Connect`).
    AwsMskIam,
}

impl SaslMechanism {
    /// Parse a configured SASL mechanism name (case-insensitive).
    ///
    /// Accepts `""` / `"PLAIN"`, `"SCRAM-SHA-256"` / `"scram256"`,
    /// `"SCRAM-SHA-512"` / `"scram512"`, `"OAUTHBEARER"` / `"oauth2"`, and
    /// `"AWS_MSK_IAM"` / `"msk_iam"`.
    ///
    /// # Errors
    ///
    /// Returns an error string when `raw` names an unsupported mechanism.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "plain" => Ok(Self::Plain),
            "scram-sha-256" | "scram256" => Ok(Self::ScramSha256),
            "scram-sha-512" | "scram512" => Ok(Self::ScramSha512),
            "oauthbearer" | "oauth2" => Ok(Self::OAuthBearer),
            "aws_msk_iam" | "msk_iam" => Ok(Self::AwsMskIam),
            other => Err(format!(
                "unsupported Kafka SASL mechanism '{other}' (expected PLAIN, SCRAM-SHA-256, SCRAM-SHA-512, OAUTHBEARER, or AWS_MSK_IAM)"
            )),
        }
    }

    /// Return the canonical Kafka wire mechanism identifier sent in `SaslHandshake v1`.
    pub const fn as_kafka_name(self) -> &'static str {
        match self {
            Self::Plain => "PLAIN",
            Self::ScramSha256 => "SCRAM-SHA-256",
            Self::ScramSha512 => "SCRAM-SHA-512",
            Self::OAuthBearer => "OAUTHBEARER",
            Self::AwsMskIam => "AWS_MSK_IAM",
        }
    }
}

/// Unified pure-Rust Kafka SASL authentication configuration supporting `PLAIN`,
/// `SCRAM-SHA-256`, `SCRAM-SHA-512`, `OAUTHBEARER` (RFC 7628), and `AWS_MSK_IAM`.
#[derive(Clone, Default)]
pub struct KafkaSaslConfig {
    /// Selected SASL mechanism.
    pub mechanism: SaslMechanism,
    /// Username for `PLAIN` / `SCRAM-SHA-*`.
    pub username: String,
    /// Password for `PLAIN` / `SCRAM-SHA-*` (or fallback static bearer token for `OAUTHBEARER`).
    pub password: String,
    /// Optional static `OAuth2` bearer token for `OAUTHBEARER` (takes precedence over `password`).
    pub oauth_token: Option<String>,
    /// Optional `OAuth2` token endpoint URL for `client_credentials` token acquisition.
    pub oauth_token_url: Option<String>,
    /// `OAuth2` `client_id` for `client_credentials` grant.
    pub oauth_client_id: Option<String>,
    /// `OAuth2` `client_secret` for `client_credentials` grant.
    pub oauth_client_secret: Option<String>,
    /// Optional `OAuth2` `scope` for `client_credentials` grant.
    pub oauth_scope: Option<String>,
    /// Optional RFC 7628 `OAUTHBEARER` extension `k=v` pairs (e.g. `logicalCluster`).
    pub oauth_extensions: BTreeMap<String, String>,
    /// Broker address or hostname (e.g. `"b-1.cluster.kafka.us-east-1.amazonaws.com:9098"`).
    pub broker_host: String,
    /// Optional AWS region for `AWS_MSK_IAM` (falls back to `AWS_REGION` / `AWS_DEFAULT_REGION`).
    pub aws_region: Option<String>,
    /// Optional IAM role ARN to assume via AWS STS `AssumeRole` for `AWS_MSK_IAM`.
    pub aws_role_arn: Option<String>,
    /// Outbound HTTP TLS/proxy settings used for `OAuth2` token requests and AWS IMDS/ECS/STS calls.
    pub tls: ClientTlsConfig,
}

impl std::fmt::Debug for KafkaSaslConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KafkaSaslConfig")
            .field("mechanism", &self.mechanism)
            .field("username", &self.username)
            .field("has_password", &!self.password.is_empty())
            .field("has_oauth_token", &self.oauth_token.is_some())
            .field("oauth_token_url", &self.oauth_token_url)
            .field("oauth_client_id", &self.oauth_client_id)
            .field(
                "has_oauth_client_secret",
                &self.oauth_client_secret.is_some(),
            )
            .field("oauth_scope", &self.oauth_scope)
            .field("oauth_extensions", &self.oauth_extensions)
            .field("broker_host", &self.broker_host)
            .field("aws_region", &self.aws_region)
            .field("aws_role_arn", &self.aws_role_arn)
            .finish_non_exhaustive()
    }
}

/// Encode raw bytes into standard RFC 4648 padded `Base64`.
pub fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);

        out.push(char::from(BASE64_ALPHABET[usize::from(b0 >> 2)]));
        out.push(char::from(
            BASE64_ALPHABET[usize::from(((b0 & 0x03) << 4) | (b1 >> 4))],
        ));
        if chunk.len() > 1 {
            out.push(char::from(
                BASE64_ALPHABET[usize::from(((b1 & 0x0F) << 2) | (b2 >> 6))],
            ));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(BASE64_ALPHABET[usize::from(b2 & 0x3F)]));
        } else {
            out.push('=');
        }
    }
    out
}

const fn base64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Decode standard RFC 4648 padded `Base64` text into raw bytes.
///
/// # Errors
///
/// Returns an error if `input` has invalid length, non-`Base64` characters,
/// misplaced padding, or non-zero trailing padding bits.
pub fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err("invalid base64 length".to_owned());
    }
    let total_chunks = bytes.len() / 4;
    let mut out = Vec::with_capacity(total_chunks * 3);
    for (idx, chunk) in bytes.chunks_exact(4).enumerate() {
        let is_last = idx + 1 == total_chunks;
        let v0 = base64_val(chunk[0]).ok_or_else(|| "invalid base64 character".to_owned())?;
        let v1 = base64_val(chunk[1]).ok_or_else(|| "invalid base64 character".to_owned())?;
        out.push((v0 << 2) | (v1 >> 4));

        match (chunk[2], chunk[3]) {
            (b'=', b'=') => {
                if !is_last || (v1 & 0x0F) != 0 {
                    return Err("invalid base64 padding".to_owned());
                }
            }
            (c2, b'=') => {
                let v2 = base64_val(c2).ok_or_else(|| "invalid base64 character".to_owned())?;
                if !is_last || (v2 & 0x03) != 0 {
                    return Err("invalid base64 padding".to_owned());
                }
                out.push((v1 << 4) | (v2 >> 2));
            }
            (c2, c3) => {
                let v2 = base64_val(c2).ok_or_else(|| "invalid base64 character".to_owned())?;
                let v3 = base64_val(c3).ok_or_else(|| "invalid base64 character".to_owned())?;
                out.push((v1 << 4) | (v2 >> 2));
                out.push((v2 << 6) | v3);
            }
        }
    }
    Ok(out)
}

/// Escape a SCRAM username per RFC 5802 section 5.1 (`=` -> `=3D`, `,` -> `=2C`).
pub fn escape_sasl_username(username: &str) -> String {
    let mut out = String::with_capacity(username.len());
    for ch in username.chars() {
        match ch {
            '=' => out.push_str("=3D"),
            ',' => out.push_str("=2C"),
            other => out.push(other),
        }
    }
    out
}

/// Pure-Rust RFC 5802 / RFC 7677 SCRAM client state machine (`SCRAM-SHA-256` and `SCRAM-SHA-512`).
pub struct ScramClient {
    mechanism: SaslMechanism,
    username: String,
    password: String,
    client_nonce: String,
    expected_server_sig: Option<Vec<u8>>,
}

impl std::fmt::Debug for ScramClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScramClient")
            .field("mechanism", &self.mechanism)
            .field("username", &self.username)
            .field(
                "has_expected_server_sig",
                &self.expected_server_sig.is_some(),
            )
            .finish_non_exhaustive()
    }
}

impl ScramClient {
    /// Construct a new SCRAM client with a 24-byte CSPRNG nonce from `ring::rand::SystemRandom`.
    ///
    /// # Errors
    ///
    /// Returns an error if `mechanism` is not a SCRAM variant or the system CSPRNG fails.
    pub fn new(mechanism: SaslMechanism, username: &str, password: &str) -> Result<Self, String> {
        let mut raw_nonce = [0u8; NONCE_RANDOM_BYTES];
        SystemRandom::new()
            .fill(&mut raw_nonce)
            .map_err(|_| "system CSPRNG failed to generate SCRAM nonce".to_owned())?;
        let nonce = base64_encode(&raw_nonce);
        Self::with_nonce(mechanism, username, password, &nonce)
    }

    /// Construct a deterministic SCRAM client with an explicit client nonce (used for RFC 7677 test vectors).
    ///
    /// # Errors
    ///
    /// Returns an error if `mechanism` is not `ScramSha256` or `ScramSha512`, or if
    /// `client_nonce` is empty or contains non-printable / `,` characters.
    pub fn with_nonce(
        mechanism: SaslMechanism,
        username: &str,
        password: &str,
        client_nonce: &str,
    ) -> Result<Self, String> {
        if !matches!(
            mechanism,
            SaslMechanism::ScramSha256 | SaslMechanism::ScramSha512
        ) {
            return Err(format!(
                "SCRAM client requires SCRAM-SHA-256 or SCRAM-SHA-512, got {}",
                mechanism.as_kafka_name()
            ));
        }
        if client_nonce.is_empty()
            || !client_nonce
                .bytes()
                .all(|b| (0x21..=0x7E).contains(&b) && b != b',')
        {
            return Err("invalid SCRAM client nonce".to_owned());
        }
        Ok(Self {
            mechanism,
            username: username.to_owned(),
            password: password.to_owned(),
            client_nonce: client_nonce.to_owned(),
            expected_server_sig: None,
        })
    }

    fn client_first_bare(&self) -> String {
        format!(
            "n={},r={}",
            escape_sasl_username(&self.username),
            self.client_nonce
        )
    }

    /// Build the RFC 5802 `client-first-message` (`n,,n=<escaped_user>,r=<client_nonce>`).
    pub fn client_first_message(&self) -> String {
        format!("n,,{}", self.client_first_bare())
    }

    /// Process the server's `server-first-message` (`r=...,s=...,i=...`), compute the
    /// expected `ServerSignature`, and return the `client-final-message`.
    ///
    /// # Errors
    ///
    /// Returns an error if the server message is malformed, uses an unsupported mandatory
    /// extension, fails nonce-prefix verification, has an empty/invalid salt, or requests an
    /// iteration count outside `4096..=1_000_000`.
    pub fn process_server_first(&mut self, server_first: &str) -> Result<String, String> {
        let (combined_nonce, salt, iterations) = parse_server_first_attrs(server_first)?;
        if !combined_nonce.starts_with(&self.client_nonce)
            || combined_nonce.len() <= self.client_nonce.len()
        {
            return Err("SCRAM server nonce does not extend client nonce".to_owned());
        }

        let client_final_without_proof = format!("c=biws,r={combined_nonce}");
        let auth_message = format!(
            "{},{server_first},{client_final_without_proof}",
            self.client_first_bare()
        );
        let (client_proof, server_sig) = derive_scram_proof(
            self.mechanism,
            &self.password,
            &salt,
            iterations,
            auth_message.as_bytes(),
        );
        self.expected_server_sig = Some(server_sig);
        Ok(format!(
            "{client_final_without_proof},p={}",
            base64_encode(&client_proof)
        ))
    }

    /// Verify the server's `server-final-message` (`v=<base64_server_sig>` or `e=<error>`)
    /// using constant-time byte comparison.
    ///
    /// # Errors
    ///
    /// Returns an error if the server reports an `e=<error>`, omits or corrupts `v=`,
    /// `process_server_first` has not yet run, or the `ServerSignature` does not match.
    pub fn verify_server_final(&self, server_final: &str) -> Result<(), String> {
        let mut verifier_b64: Option<&str> = None;
        for part in server_final.split(',') {
            let (key, val) = part
                .split_once('=')
                .ok_or_else(|| "malformed SCRAM server-final attribute".to_owned())?;
            match key {
                "e" => return Err(format!("SCRAM server error: {val}")),
                "v" => set_once(
                    &mut verifier_b64,
                    val,
                    "duplicate SCRAM server verifier 'v'",
                )?,
                _ => {}
            }
        }
        let v_b64 =
            verifier_b64.ok_or_else(|| "SCRAM server-final missing verifier 'v'".to_owned())?;
        let received_sig = base64_decode(v_b64)?;
        let expected = self
            .expected_server_sig
            .as_deref()
            .ok_or_else(|| "SCRAM client has not processed server-first-message".to_owned())?;
        if constant_time_eq(expected, &received_sig) {
            Ok(())
        } else {
            Err("SCRAM server signature mismatch".to_owned())
        }
    }
}

fn set_once<'a>(slot: &mut Option<&'a str>, val: &'a str, err_msg: &str) -> Result<(), String> {
    if slot.replace(val).is_some() {
        return Err(err_msg.to_owned());
    }
    Ok(())
}

fn parse_server_first_attrs(server_first: &str) -> Result<(&str, Vec<u8>, NonZeroU32), String> {
    let mut nonce: Option<&str> = None;
    let mut salt_b64: Option<&str> = None;
    let mut iter_str: Option<&str> = None;

    for part in server_first.split(',') {
        let (key, val) = part
            .split_once('=')
            .ok_or_else(|| "malformed SCRAM server-first attribute".to_owned())?;
        match key {
            "m" => return Err(format!("unsupported mandatory SCRAM extension '{val}'")),
            "r" => set_once(&mut nonce, val, "duplicate SCRAM nonce attribute 'r'")?,
            "s" => set_once(&mut salt_b64, val, "duplicate SCRAM salt attribute 's'")?,
            "i" => set_once(
                &mut iter_str,
                val,
                "duplicate SCRAM iteration attribute 'i'",
            )?,
            _ => {}
        }
    }

    let combined_nonce = nonce.ok_or_else(|| "SCRAM server-first missing nonce 'r'".to_owned())?;
    let salt_raw = salt_b64.ok_or_else(|| "SCRAM server-first missing salt 's'".to_owned())?;
    let salt = base64_decode(salt_raw)?;
    if salt.is_empty() {
        return Err("SCRAM server-first salt must not be empty".to_owned());
    }
    let iter_raw =
        iter_str.ok_or_else(|| "SCRAM server-first missing iteration count 'i'".to_owned())?;
    let iterations: u32 = iter_raw
        .parse()
        .map_err(|_| format!("invalid SCRAM iteration count '{iter_raw}'"))?;
    if !(MIN_SCRAM_ITERATIONS..=MAX_SCRAM_ITERATIONS).contains(&iterations) {
        return Err(format!(
            "SCRAM iteration count {iterations} outside allowed range {MIN_SCRAM_ITERATIONS}..={MAX_SCRAM_ITERATIONS}"
        ));
    }
    let iter_nz = NonZeroU32::new(iterations)
        .ok_or_else(|| "SCRAM iteration count must be non-zero".to_owned())?;
    Ok((combined_nonce, salt, iter_nz))
}

fn derive_scram_proof(
    mechanism: SaslMechanism,
    password: &str,
    salt: &[u8],
    iterations: NonZeroU32,
    auth_message: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let (pbkdf2_alg, hmac_alg, digest_alg, digest_len) = match mechanism {
        SaslMechanism::ScramSha512 => (
            pbkdf2::PBKDF2_HMAC_SHA512,
            hmac::HMAC_SHA512,
            &digest::SHA512,
            digest::SHA512_OUTPUT_LEN,
        ),
        SaslMechanism::ScramSha256
        | SaslMechanism::Plain
        | SaslMechanism::OAuthBearer
        | SaslMechanism::AwsMskIam => (
            pbkdf2::PBKDF2_HMAC_SHA256,
            hmac::HMAC_SHA256,
            &digest::SHA256,
            digest::SHA256_OUTPUT_LEN,
        ),
    };

    let mut salted_password = vec![0u8; digest_len];
    pbkdf2::derive(
        pbkdf2_alg,
        iterations,
        salt,
        password.as_bytes(),
        &mut salted_password,
    );
    let salted_key = hmac::Key::new(hmac_alg, &salted_password);
    salted_password.fill(0);

    let client_key = hmac::sign(&salted_key, b"Client Key");
    let stored_key = digest::digest(digest_alg, client_key.as_ref());
    let stored_hmac_key = hmac::Key::new(hmac_alg, stored_key.as_ref());
    let client_sig = hmac::sign(&stored_hmac_key, auth_message);
    let client_proof: Vec<u8> = client_key
        .as_ref()
        .iter()
        .zip(client_sig.as_ref())
        .map(|(a, b)| a ^ b)
        .collect();

    let server_key = hmac::sign(&salted_key, b"Server Key");
    let server_hmac_key = hmac::Key::new(hmac_alg, server_key.as_ref());
    let server_sig = hmac::sign(&server_hmac_key, auth_message);

    (client_proof, server_sig.as_ref().to_vec())
}

fn push_kafka_str(buf: &mut Vec<u8>, s: &str) {
    let len = i16::try_from(s.len()).unwrap_or(i16::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(s.as_bytes());
}

fn push_kafka_bytes(buf: &mut Vec<u8>, b: &[u8]) {
    let len = i32::try_from(b.len()).unwrap_or(i32::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(b);
}

fn build_kafka_request(
    api_key: i16,
    api_version: i16,
    corr_id: i32,
    client_id: &str,
    body: &[u8],
) -> Vec<u8> {
    let mut frame = Vec::with_capacity(14 + client_id.len() + body.len());
    frame.extend_from_slice(&0i32.to_be_bytes());
    frame.extend_from_slice(&api_key.to_be_bytes());
    frame.extend_from_slice(&api_version.to_be_bytes());
    frame.extend_from_slice(&corr_id.to_be_bytes());
    push_kafka_str(&mut frame, client_id);
    frame.extend_from_slice(body);
    let payload_len = i32::try_from(frame.len() - 4).unwrap_or(0);
    frame[0..4].copy_from_slice(&payload_len.to_be_bytes());
    frame
}

async fn kafka_auth_rpc<S>(
    stream: &mut S,
    api_key: i16,
    api_version: i16,
    corr_id: i32,
    client_id: &str,
    body: &[u8],
) -> io::Result<Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + ?Sized,
{
    let frame = build_kafka_request(api_key, api_version, corr_id, client_id, body);
    stream.write_all(&frame).await?;
    stream.flush().await?;

    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = usize::try_from(i32::from_be_bytes(len_buf)).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "negative kafka SASL response length",
        )
    })?;
    if !(4..=MAX_KAFKA_AUTH_FRAME).contains(&len) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid kafka SASL response length {len}"),
        ));
    }
    let mut resp = vec![0u8; len];
    stream.read_exact(&mut resp).await?;
    let got_corr = i32::from_be_bytes([resp[0], resp[1], resp[2], resp[3]]);
    if got_corr != corr_id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("kafka SASL correlation id mismatch (expected {corr_id}, got {got_corr})"),
        ));
    }
    Ok(resp[4..].to_vec())
}

fn parse_sasl_authenticate_response(resp: &[u8]) -> io::Result<Vec<u8>> {
    if resp.len() < 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated kafka SaslAuthenticate response",
        ));
    }
    let error_code = i16::from_be_bytes([resp[0], resp[1]]);
    let mut pos = 2usize;

    let Some(msg_len_bytes) = resp.get(pos..pos + 2) else {
        return if error_code != 0 {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("kafka SaslAuthenticate rejected (error_code={error_code})"),
            ))
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated kafka SaslAuthenticate error_message length",
            ))
        };
    };
    pos += 2;
    let msg_len = i16::from_be_bytes([msg_len_bytes[0], msg_len_bytes[1]]);
    let err_msg = if msg_len == -1 {
        None
    } else if msg_len >= 0 {
        let n = usize::try_from(msg_len).unwrap_or(0);
        let end = pos + n;
        let slice = resp.get(pos..end).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated kafka SaslAuthenticate error_message",
            )
        })?;
        pos = end;
        Some(String::from_utf8_lossy(slice).into_owned())
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid kafka SaslAuthenticate error_message length {msg_len}"),
        ));
    };

    if error_code != 0 {
        let detail = err_msg
            .filter(|m| !m.is_empty())
            .map_or_else(String::new, |m| format!(": {m}"));
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("kafka SaslAuthenticate rejected (error_code={error_code}){detail}"),
        ));
    }

    let ab_len_bytes = resp.get(pos..pos + 4).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated kafka SaslAuthenticate auth_bytes length",
        )
    })?;
    pos += 4;
    let ab_len = i32::from_be_bytes([
        ab_len_bytes[0],
        ab_len_bytes[1],
        ab_len_bytes[2],
        ab_len_bytes[3],
    ]);
    if ab_len == -1 || ab_len == 0 {
        return Ok(Vec::new());
    }
    let n = usize::try_from(ab_len).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid kafka SaslAuthenticate auth_bytes length {ab_len}"),
        )
    })?;
    let slice = pos
        .checked_add(n)
        .and_then(|end| resp.get(pos..end))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "truncated kafka SaslAuthenticate auth_bytes",
            )
        })?;
    Ok(slice.to_vec())
}

async fn authenticate_kafka_scram<S>(
    stream: &mut S,
    client_id: &str,
    mechanism: SaslMechanism,
    username: &str,
    password: &str,
    corr_id: &mut i32,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + ?Sized,
{
    let mut scram = ScramClient::new(mechanism, username, password)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

    // Round 1: client-first-message -> server-first-message
    let client_first = scram.client_first_message();
    let mut r1_body = Vec::with_capacity(4 + client_first.len());
    push_kafka_bytes(&mut r1_body, client_first.as_bytes());
    *corr_id = corr_id.wrapping_add(1);
    let r1_resp = kafka_auth_rpc(stream, 36, 0, *corr_id, client_id, &r1_body).await?;
    let server_first_bytes = parse_sasl_authenticate_response(&r1_resp)?;
    let server_first = std::str::from_utf8(&server_first_bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "non-UTF-8 SCRAM server-first-message",
        )
    })?;

    // Round 2: client-final-message -> server-final-message
    let client_final = scram
        .process_server_first(server_first)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mut r2_body = Vec::with_capacity(4 + client_final.len());
    push_kafka_bytes(&mut r2_body, client_final.as_bytes());
    *corr_id = corr_id.wrapping_add(1);
    let r2_resp = kafka_auth_rpc(stream, 36, 0, *corr_id, client_id, &r2_body).await?;
    let server_final_bytes = parse_sasl_authenticate_response(&r2_resp)?;
    let server_final = std::str::from_utf8(&server_final_bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "non-UTF-8 SCRAM server-final-message",
        )
    })?;
    scram
        .verify_server_final(server_final)
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))
}

// ============================================================================
// RFC 7628 OAUTHBEARER (Static Bearer Token + OAuth2 client_credentials Cache)
// ============================================================================

/// Encode an RFC 7628 SASL `OAUTHBEARER` client initial response:
/// `n,,\x01auth=Bearer <token>\x01[k=v\x01...]\x01`.
///
/// # Errors
///
/// Returns an error if `token` is empty or contains non-printable/whitespace characters,
/// or if any extension key/value violates RFC 7628 framing rules.
pub fn encode_oauthbearer_initial_response(
    token: &str,
    extensions: &BTreeMap<String, String>,
) -> Result<Vec<u8>, String> {
    if token.is_empty() || !token.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(
            "OAUTHBEARER token must be non-empty printable ASCII without whitespace".to_owned(),
        );
    }
    let mut out = Vec::with_capacity(token.len() + 20);
    out.extend_from_slice(b"n,,\x01auth=Bearer ");
    out.extend_from_slice(token.as_bytes());
    out.push(0x01);
    for (k, v) in extensions {
        if k.is_empty()
            || k.eq_ignore_ascii_case("auth")
            || !k
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            return Err(format!("invalid OAUTHBEARER extension key '{k}'"));
        }
        if v.bytes().any(|b| matches!(b, 0x00 | 0x01 | b'\r' | b'\n')) {
            return Err(format!("invalid OAUTHBEARER extension value for '{k}'"));
        }
        out.extend_from_slice(k.as_bytes());
        out.push(b'=');
        out.extend_from_slice(v.as_bytes());
        out.push(0x01);
    }
    out.push(0x01);
    Ok(out)
}

/// Cached `OAuth2` bearer token with its Unix-epoch expiration timestamp.
#[derive(Clone, PartialEq, Eq)]
pub struct CachedOAuthToken {
    token: String,
    expires_at_epoch_secs: u64,
}

impl std::fmt::Debug for CachedOAuthToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CachedOAuthToken")
            .field("token", &"<redacted>")
            .field("expires_at_epoch_secs", &self.expires_at_epoch_secs)
            .finish()
    }
}

impl CachedOAuthToken {
    /// Returns `true` when the token remains outside the 30-second early refresh window.
    pub const fn is_fresh(&self, now_epoch_secs: u64) -> bool {
        self.is_fresh_with_margin(now_epoch_secs, OAUTH_REFRESH_SKEW_SECS)
    }

    /// Returns `true` when the token remains outside `margin_secs` before expiration.
    pub(crate) const fn is_fresh_with_margin(&self, now_secs: u64, margin_secs: u64) -> bool {
        now_secs.saturating_add(margin_secs) < self.expires_at_epoch_secs
    }

    /// Return the bearer token string.
    pub fn token(&self) -> &str {
        &self.token
    }

    /// Return the Unix epoch second when this token expires.
    pub const fn expires_at_epoch_secs(&self) -> u64 {
        self.expires_at_epoch_secs
    }
}

#[derive(Debug, Default)]
struct TokenSlot {
    cached: RwLock<Option<CachedOAuthToken>>,
    refresh: AsyncMutex<()>,
}

/// Bounded per-key `OAuth2` token cache with per-entry async single-flight refresh locks so
/// fetching one token never blocks callers for other keys.
#[derive(Debug)]
pub(crate) struct TokenCache {
    slots: Mutex<HashMap<String, Arc<TokenSlot>>>,
    max_entries: usize,
    refresh_margin_secs: u64,
}

impl TokenCache {
    pub(crate) fn new(refresh_margin_secs: u64) -> Self {
        Self {
            slots: Mutex::new(HashMap::new()),
            max_entries: MAX_OAUTH_CACHE_ENTRIES,
            refresh_margin_secs,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_max_entries(refresh_margin_secs: u64, max_entries: usize) -> Self {
        Self {
            slots: Mutex::new(HashMap::new()),
            max_entries: max_entries.max(1),
            refresh_margin_secs,
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.slots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    fn slot_for(&self, key: &str, now_epoch_secs: u64) -> Arc<TokenSlot> {
        let mut map = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(slot) = map.get(key) {
            return Arc::clone(slot);
        }
        if map.len() >= self.max_entries {
            map.retain(|_, slot| {
                if Arc::strong_count(slot) > 1 {
                    return true;
                }
                slot.cached.try_read().is_ok_and(|guard| {
                    guard.as_ref().is_some_and(|tok| {
                        tok.is_fresh_with_margin(now_epoch_secs, self.refresh_margin_secs)
                    })
                })
            });
            if map.len() >= self.max_entries {
                let evict = map
                    .iter()
                    .find(|(_, slot)| Arc::strong_count(slot) == 1)
                    .or_else(|| map.iter().next())
                    .map(|(k, _)| k.clone());
                if let Some(k) = evict {
                    map.remove(&k);
                }
            }
        }
        let slot = Arc::new(TokenSlot::default());
        map.insert(key.to_owned(), Arc::clone(&slot));
        slot
    }

    /// Return a cached fresh token or execute a single-flight token exchange for `key`.
    /// When `failed_token` is `Some(bad)`, forces a refresh if the cache still holds `bad`,
    /// and clears `bad` if the refresh itself fails.
    pub(crate) async fn get_or_fetch<E, F, Fut>(
        &self,
        key: &str,
        now_epoch_secs: u64,
        failed_token: Option<&str>,
        fetch: F,
    ) -> Result<String, E>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<CachedOAuthToken, E>>,
    {
        let slot = self.slot_for(key, now_epoch_secs);

        if failed_token.is_none() {
            let guard = slot.cached.read().await;
            if let Some(tok) = guard.as_ref()
                && tok.is_fresh_with_margin(now_epoch_secs, self.refresh_margin_secs)
            {
                return Ok(tok.token().to_owned());
            }
        }

        let _refresh_guard = slot.refresh.lock().await;
        {
            let guard = slot.cached.read().await;
            if let Some(tok) = guard.as_ref()
                && tok.is_fresh_with_margin(now_epoch_secs, self.refresh_margin_secs)
                && failed_token != Some(tok.token())
            {
                return Ok(tok.token().to_owned());
            }
        }

        match fetch().await {
            Ok(fresh) => {
                let token = fresh.token().to_owned();
                *slot.cached.write().await = Some(fresh);
                Ok(token)
            }
            Err(err) => {
                if let Some(bad) = failed_token {
                    let mut guard = slot.cached.write().await;
                    if guard.as_ref().is_some_and(|tok| tok.token() == bad) {
                        *guard = None;
                    }
                }
                Err(err)
            }
        }
    }

    /// Clear any cached token for `key`, or only clear it when it still matches `expected`.
    pub(crate) async fn invalidate(&self, key: &str, expected: Option<&str>) {
        let slot = {
            let mut map = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
            if expected.is_none() {
                map.remove(key)
            } else {
                map.get(key).cloned()
            }
        };
        if let Some(slot) = slot {
            let mut guard = slot.cached.write().await;
            if expected.is_none_or(|bad| guard.as_ref().is_some_and(|tok| tok.token() == bad)) {
                *guard = None;
            }
        }
    }
}

/// Thread-safe in-memory cache for `OAuth2` `client_credentials` bearer tokens with
/// automatic 30-second pre-expiry refresh and per-entry refresh locks.
#[derive(Debug)]
pub struct OAuthBearerTokenCache {
    inner: TokenCache,
}

impl Default for OAuthBearerTokenCache {
    fn default() -> Self {
        Self::new()
    }
}

impl OAuthBearerTokenCache {
    /// Construct an empty `OAuthBearerTokenCache`.
    pub fn new() -> Self {
        Self {
            inner: TokenCache::new(OAUTH_REFRESH_SKEW_SECS),
        }
    }

    /// Return a fresh cached token or execute an `OAuth2` `client_credentials` token
    /// exchange against `token_url` using `client`.
    ///
    /// # Errors
    ///
    /// Returns an error string when required credentials are missing, the HTTP request
    /// fails or returns non-2xx, or the JSON response omits `access_token`.
    pub async fn get_or_fetch_client_credentials(
        &self,
        client: &HallowHttpClient,
        token_url: &str,
        client_id: &str,
        client_secret: &str,
        scope: Option<&str>,
        now_epoch_secs: u64,
    ) -> Result<String, String> {
        let url = token_url.trim();
        let cid = client_id.trim();
        let secret = client_secret.trim();
        if url.is_empty() || cid.is_empty() || secret.is_empty() {
            return Err(
                "OAuth2 client_credentials requires non-empty oauth_token_url, oauth_client_id, and oauth_client_secret"
                    .to_owned(),
            );
        }
        let key = oauth_cache_key(url, cid, secret, scope);
        self.inner
            .get_or_fetch(&key, now_epoch_secs, None, || {
                fetch_oauth2_client_credentials_token(
                    client,
                    url,
                    cid,
                    secret,
                    scope,
                    now_epoch_secs,
                )
            })
            .await
    }

    /// Evict any cached token for the given `OAuth2` client tuple.
    pub async fn invalidate(
        &self,
        token_url: &str,
        client_id: &str,
        client_secret: &str,
        scope: Option<&str>,
    ) {
        let key = oauth_cache_key(
            token_url.trim(),
            client_id.trim(),
            client_secret.trim(),
            scope,
        );
        self.inner.invalidate(&key, None).await;
    }

    async fn invalidate_if_matches(&self, key: &str, rejected_token: &str) {
        self.inner.invalidate(key, Some(rejected_token)).await;
    }
}

/// Process-wide singleton cache for Kafka `OAUTHBEARER` `client_credentials` tokens.
pub fn global_oauth_token_cache() -> &'static OAuthBearerTokenCache {
    static CACHE: OnceLock<OAuthBearerTokenCache> = OnceLock::new();
    CACHE.get_or_init(OAuthBearerTokenCache::new)
}

fn oauth_cache_key(
    token_url: &str,
    client_id: &str,
    client_secret: &str,
    scope: Option<&str>,
) -> String {
    let secret_hash = hex_lower(digest::digest(&digest::SHA256, client_secret.as_bytes()).as_ref());
    let sc = scope.map_or("", str::trim);
    format!("{token_url}\0{client_id}\0{sc}\0{secret_hash}")
}

async fn fetch_oauth2_client_credentials_token(
    client: &HallowHttpClient,
    token_url: &str,
    client_id: &str,
    client_secret: &str,
    scope: Option<&str>,
    now_epoch_secs: u64,
) -> Result<CachedOAuthToken, String> {
    let mut form = String::from("grant_type=client_credentials");
    if let Some(sc) = scope.map(str::trim).filter(|s| !s.is_empty()) {
        form.push_str("&scope=");
        form.push_str(&percent_encode_rfc3986(sc));
    }

    let basic_raw = format!(
        "{}:{}",
        percent_encode_rfc3986(client_id),
        percent_encode_rfc3986(client_secret)
    );
    let mut auth_hdr =
        HeaderValue::from_str(&format!("Basic {}", base64_encode(basic_raw.as_bytes())))
            .map_err(|e| format!("invalid OAuth2 Authorization header: {e}"))?;
    auth_hdr.set_sensitive(true);
    let ua = HeaderValue::from_str(&format!("hallow/{}", crate::VERSION))
        .unwrap_or_else(|_| HeaderValue::from_static("hallow"));

    let req = Request::builder()
        .method(Method::POST)
        .uri(token_url)
        .header(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        )
        .header(ACCEPT, HeaderValue::from_static("application/json"))
        .header(AUTHORIZATION, auth_hdr)
        .header(USER_AGENT, ua)
        .body(Full::new(Bytes::from(form)))
        .map_err(|e| format!("failed to build OAuth2 token request: {e}"))?;

    let resp = tokio::time::timeout(OAUTH_HTTP_TIMEOUT, client.request(req))
        .await
        .map_err(|_| "OAuth2 token request timed out".to_owned())?
        .map_err(|e| format!("OAuth2 token request failed: {e}"))?;
    let status = resp.status();
    let body = Limited::new(resp.into_body(), MAX_OAUTH_RESPONSE_BYTES)
        .collect()
        .await
        .map_err(|e| format!("failed to read OAuth2 token response body: {e}"))?
        .to_bytes();

    if !status.is_success() {
        let preview = String::from_utf8_lossy(&body[..body.len().min(256)]);
        let trimmed = preview.trim();
        return if trimmed.is_empty() {
            Err(format!(
                "OAuth2 token endpoint returned HTTP {}",
                status.as_u16()
            ))
        } else {
            Err(format!(
                "OAuth2 token endpoint returned HTTP {}: {trimmed}",
                status.as_u16()
            ))
        };
    }

    parse_oauth2_token_response(&body, now_epoch_secs)
}

pub(crate) fn parse_oauth2_token_response(
    body: &[u8],
    now_epoch_secs: u64,
) -> Result<CachedOAuthToken, String> {
    let mut access_token = String::new();
    let mut expires_in: Option<u64> = None;
    let ok = mini_json::for_each_object_field(body, |k, v| match k {
        "access_token" => access_token = mini_json::value_as_string(v),
        "expires_in" => {
            expires_in = mini_json::value_as_string(v).trim().parse::<u64>().ok();
        }
        _ => {}
    });
    if !ok || access_token.is_empty() {
        return Err("OAuth2 token response missing access_token".to_owned());
    }
    let ttl = expires_in.unwrap_or(DEFAULT_OAUTH_TTL_SECS);
    Ok(CachedOAuthToken {
        token: access_token,
        expires_at_epoch_secs: now_epoch_secs.saturating_add(ttl),
    })
}

async fn resolve_oauthbearer_token(
    config: &KafkaSaslConfig,
    cache: &OAuthBearerTokenCache,
    now_epoch_secs: u64,
) -> io::Result<(String, Option<String>)> {
    if let Some(tok) = config
        .oauth_token
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        return Ok((tok.to_owned(), None));
    }
    if let Some(url) = config
        .oauth_token_url
        .as_deref()
        .map(str::trim)
        .filter(|u| !u.is_empty())
    {
        let client_id = config.oauth_client_id.as_deref().unwrap_or("");
        let client_secret = config.oauth_client_secret.as_deref().unwrap_or("");
        let http_client = build_http_client(&config.tls, false)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let token = cache
            .get_or_fetch_client_credentials(
                &http_client,
                url,
                client_id,
                client_secret,
                config.oauth_scope.as_deref(),
                now_epoch_secs,
            )
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?;
        let key = oauth_cache_key(
            url,
            client_id.trim(),
            client_secret.trim(),
            config.oauth_scope.as_deref(),
        );
        return Ok((token, Some(key)));
    }
    let pw = config.password.trim();
    if !pw.is_empty() {
        return Ok((pw.to_owned(), None));
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "OAUTHBEARER requires a static bearer token or OAuth2 client_credentials (oauth_token_url, oauth_client_id, oauth_client_secret_env)",
    ))
}

// ============================================================================
// AWS_MSK_IAM (Pure-Rust SigV4 Presigned kafka-cluster:Connect)
// ============================================================================

/// Normalize a Kafka broker address (`host:port`, `HOST:9098`, `[::1]:9098`, or bare host)
/// into the lowercase hostname expected by `AWS_MSK_IAM` `SigV4` signing.
///
/// # Errors
///
/// Returns an error if `broker` is empty, malformed, or contains whitespace/control bytes.
pub fn normalize_broker_host(broker: &str) -> Result<String, String> {
    let trimmed = broker.trim();
    if trimmed.is_empty() {
        return Err("AWS_MSK_IAM requires a non-empty broker host".to_owned());
    }
    let authority = trimmed
        .split_once("://")
        .map_or(trimmed, |(_, rest)| rest)
        .split('/')
        .next()
        .unwrap_or("");
    let host = if let Some(after_bracket) = authority.strip_prefix('[') {
        let (ipv6, _) = after_bracket
            .split_once(']')
            .ok_or_else(|| format!("malformed IPv6 broker host '{broker}'"))?;
        if ipv6.is_empty() {
            return Err(format!("empty IPv6 broker host '{broker}'"));
        }
        format!("[{}]", ipv6.to_ascii_lowercase())
    } else {
        let raw_host = match authority.rsplit_once(':') {
            Some((h, port))
                if !h.contains(':')
                    && !port.is_empty()
                    && port.bytes().all(|b| b.is_ascii_digit()) =>
            {
                h
            }
            _ => authority,
        };
        raw_host.to_ascii_lowercase()
    };
    if host.is_empty()
        || host
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err(format!("invalid broker host '{broker}'"));
    }
    Ok(host)
}

/// Build the pure-Rust `AWS_MSK_IAM` `SigV4` presigned `kafka-cluster:Connect` UTF-8 JSON
/// authentication payload (`version = "2020_10_22"`).
///
/// Uses `GET /` with URI-encoded sorted canonical query parameters, service `"kafka-cluster"`,
/// `SignedHeaders = "host"`, `X-Amz-Expires = 900`, and empty payload hash
/// `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`.
///
/// # Errors
///
/// Returns an error if `broker_host`, `region`, or AWS access/secret keys are empty or invalid.
pub fn build_aws_msk_iam_payload(
    broker_host: &str,
    region: &str,
    creds: &AwsCredentials,
    now_epoch_secs: u64,
    user_agent: &str,
) -> Result<String, String> {
    let host = normalize_broker_host(broker_host)?;
    let region = region.trim();
    if region.is_empty()
        || region
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return Err("AWS_MSK_IAM requires a valid non-empty aws_region".to_owned());
    }
    let access_key = creds.access_key_id.trim();
    let secret_key = creds.secret_access_key.trim();
    if access_key.is_empty() || secret_key.is_empty() {
        return Err("AWS_MSK_IAM requires non-empty AWS access key and secret key".to_owned());
    }

    let amz_date = format_amz_date(now_epoch_secs);
    let date_stamp = &amz_date[..8];
    let scope = format!("{date_stamp}/{region}/{AWS_MSK_IAM_SERVICE}/aws4_request");
    let credential = format!("{access_key}/{scope}");
    let session_token = creds
        .session_token
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty());

    let mut query_params: Vec<(&str, String)> = Vec::with_capacity(7);
    query_params.push(("Action", percent_encode_rfc3986(AWS_MSK_IAM_ACTION)));
    query_params.push(("X-Amz-Algorithm", "AWS4-HMAC-SHA256".to_owned()));
    query_params.push(("X-Amz-Credential", percent_encode_rfc3986(&credential)));
    query_params.push(("X-Amz-Date", amz_date.clone()));
    query_params.push(("X-Amz-Expires", AWS_MSK_IAM_EXPIRES.to_owned()));
    if let Some(tok) = session_token {
        query_params.push(("X-Amz-Security-Token", percent_encode_rfc3986(tok)));
    }
    query_params.push(("X-Amz-SignedHeaders", "host".to_owned()));
    query_params.sort_by(|a, b| a.0.cmp(b.0));

    let mut canonical_query = String::with_capacity(256);
    for (idx, (k, v)) in query_params.iter().enumerate() {
        if idx > 0 {
            canonical_query.push('&');
        }
        canonical_query.push_str(k);
        canonical_query.push('=');
        canonical_query.push_str(v);
    }

    let canonical_headers = format!("host:{host}\n");
    let signed_headers = "host";
    let canonical_request = format!(
        "GET\n/\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{EMPTY_PAYLOAD_SHA256}"
    );
    let canonical_hash =
        hex_lower(digest::digest(&digest::SHA256, canonical_request.as_bytes()).as_ref());
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{canonical_hash}");

    let k_secret = format!("AWS4{secret_key}");
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, AWS_MSK_IAM_SERVICE.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let ua = if user_agent.trim().is_empty() {
        format!("hallow/{}", crate::VERSION)
    } else {
        user_agent.trim().to_owned()
    };

    let mut json = String::with_capacity(512);
    json.push('{');
    append_json_kv(&mut json, "version", AWS_MSK_IAM_VERSION, true);
    append_json_kv(&mut json, "host", &host, false);
    append_json_kv(&mut json, "user-agent", &ua, false);
    append_json_kv(&mut json, "action", AWS_MSK_IAM_ACTION, false);
    append_json_kv(&mut json, "x-amz-algorithm", "AWS4-HMAC-SHA256", false);
    append_json_kv(&mut json, "x-amz-credential", &credential, false);
    append_json_kv(&mut json, "x-amz-date", &amz_date, false);
    append_json_kv(&mut json, "x-amz-signedheaders", signed_headers, false);
    append_json_kv(&mut json, "x-amz-expires", AWS_MSK_IAM_EXPIRES, false);
    append_json_kv(&mut json, "x-amz-signature", &signature, false);
    if let Some(tok) = session_token {
        append_json_kv(&mut json, "x-amz-security-token", tok, false);
    }
    json.push('}');
    Ok(json)
}

#[derive(Debug, Default)]
struct AwsRoleCredCache {
    entries: RwLock<HashMap<String, AwsCredentials>>,
}

fn global_aws_role_cache() -> &'static AwsRoleCredCache {
    static CACHE: OnceLock<AwsRoleCredCache> = OnceLock::new();
    CACHE.get_or_init(AwsRoleCredCache::default)
}

struct AwsMskAuthProviders<'a, F> {
    oauth_cache: &'a OAuthBearerTokenCache,
    aws_provider: &'a AwsCredentialProvider,
    aws_endpoints: &'a AwsAuthEndpoints,
    role_cache: &'a AwsRoleCredCache,
    now_epoch_secs: u64,
    env_fn: F,
}

async fn resolve_aws_msk_iam_payload<F>(
    config: &KafkaSaslConfig,
    providers: &AwsMskAuthProviders<'_, F>,
) -> io::Result<String>
where
    F: Fn(&str) -> Option<String>,
{
    let host = normalize_broker_host(&config.broker_host)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let http_client = build_http_client(&config.tls, false)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;

    let base_creds = providers
        .aws_provider
        .get_credentials_with_env(&http_client, providers.now_epoch_secs, &providers.env_fn)
        .await
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "AWS_MSK_IAM failed to resolve AWS credentials from env, IRSA, ECS, or IMDSv2",
            )
        })?;

    let region = config
        .aws_region
        .as_deref()
        .map(str::trim)
        .filter(|r| !r.is_empty())
        .map(str::to_owned)
        .or_else(|| base_creds.region.clone())
        .or_else(|| {
            (providers.env_fn)("AWS_REGION")
                .or_else(|| (providers.env_fn)("AWS_DEFAULT_REGION"))
                .map(|r| r.trim().to_owned())
                .filter(|r| !r.is_empty())
        })
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "AWS_MSK_IAM requires aws_region (or AWS_REGION / AWS_DEFAULT_REGION)",
            )
        })?;

    let effective_creds = if let Some(role_arn) = config
        .aws_role_arn
        .as_deref()
        .map(str::trim)
        .filter(|r| !r.is_empty())
    {
        let cache_key = format!("{region}\0{role_arn}\0{}", base_creds.access_key_id);
        let cached = {
            let guard = providers.role_cache.entries.read().await;
            guard
                .get(&cache_key)
                .filter(|c| c.is_fresh(providers.now_epoch_secs, DEFAULT_REFRESH_MARGIN_SECS))
                .cloned()
        };
        if let Some(creds) = cached {
            creds
        } else {
            let sts_url = providers.aws_endpoints.sts_url(&region);
            let assumed = sts_assume_role(
                &http_client,
                &sts_url,
                &base_creds,
                &region,
                role_arn,
                "hallow-kafka",
            )
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e))?;
            providers
                .role_cache
                .entries
                .write()
                .await
                .insert(cache_key, assumed.clone());
            assumed
        }
    } else {
        base_creds
    };

    let ua = format!("hallow/{}", crate::VERSION);
    build_aws_msk_iam_payload(
        &host,
        &region,
        &effective_creds,
        providers.now_epoch_secs,
        &ua,
    )
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
}

pub(crate) fn percent_encode_rfc3986(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&k, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn append_json_kv(out: &mut String, key: &str, val: &str, first: bool) {
    if !first {
        out.push(',');
    }
    push_json_str(out, key);
    out.push(':');
    push_json_str(out, val);
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = u64::try_from(z - era * 146_097).unwrap_or(0);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).unwrap_or(0) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let m = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
    (y + i64::from(m <= 2), m, d)
}

fn format_amz_date(epoch_secs: u64) -> String {
    let days = epoch_secs / 86_400;
    let rem = epoch_secs % 86_400;
    let (y, m, d) = civil_from_days(i64::try_from(days).unwrap_or(0));
    let hh = rem / 3_600;
    let mm = (rem % 3_600) / 60;
    let ss = rem % 60;
    format!("{y:04}{m:02}{d:02}T{hh:02}{mm:02}{ss:02}Z")
}

pub(crate) fn current_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

async fn send_sasl_handshake<S>(
    stream: &mut S,
    client_id: &str,
    mechanism: SaslMechanism,
    corr_id: &mut i32,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + ?Sized,
{
    let mut hs_body = Vec::with_capacity(2 + mechanism.as_kafka_name().len());
    push_kafka_str(&mut hs_body, mechanism.as_kafka_name());
    *corr_id = corr_id.wrapping_add(1);
    let hs_resp = kafka_auth_rpc(stream, 17, 1, *corr_id, client_id, &hs_body).await?;
    if hs_resp.len() < 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated kafka SaslHandshake response",
        ));
    }
    let hs_err = i16::from_be_bytes([hs_resp[0], hs_resp[1]]);
    if hs_err != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "kafka SaslHandshake rejected mechanism '{}' (error_code={hs_err})",
                mechanism.as_kafka_name()
            ),
        ));
    }
    Ok(())
}

async fn authenticate_kafka_sasl_with_providers<S, F>(
    stream: &mut S,
    client_id: &str,
    config: &KafkaSaslConfig,
    corr_id: &mut i32,
    providers: &AwsMskAuthProviders<'_, F>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + ?Sized,
    F: Fn(&str) -> Option<String>,
{
    match config.mechanism {
        SaslMechanism::Plain => {
            send_sasl_handshake(stream, client_id, SaslMechanism::Plain, corr_id).await?;
            let mut token = Vec::with_capacity(config.username.len() + config.password.len() + 2);
            token.push(0);
            token.extend_from_slice(config.username.as_bytes());
            token.push(0);
            token.extend_from_slice(config.password.as_bytes());
            let mut auth_body = Vec::with_capacity(4 + token.len());
            push_kafka_bytes(&mut auth_body, &token);
            *corr_id = corr_id.wrapping_add(1);
            let resp = kafka_auth_rpc(stream, 36, 0, *corr_id, client_id, &auth_body).await?;
            let _ = parse_sasl_authenticate_response(&resp)?;
            Ok(())
        }
        SaslMechanism::ScramSha256 | SaslMechanism::ScramSha512 => {
            send_sasl_handshake(stream, client_id, config.mechanism, corr_id).await?;
            authenticate_kafka_scram(
                stream,
                client_id,
                config.mechanism,
                &config.username,
                &config.password,
                corr_id,
            )
            .await
        }
        SaslMechanism::OAuthBearer => {
            let (token, cache_key) =
                resolve_oauthbearer_token(config, providers.oauth_cache, providers.now_epoch_secs)
                    .await?;
            let initial = encode_oauthbearer_initial_response(&token, &config.oauth_extensions)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

            send_sasl_handshake(stream, client_id, SaslMechanism::OAuthBearer, corr_id).await?;
            let mut auth_body = Vec::with_capacity(4 + initial.len());
            push_kafka_bytes(&mut auth_body, &initial);
            *corr_id = corr_id.wrapping_add(1);
            let resp = kafka_auth_rpc(stream, 36, 1, *corr_id, client_id, &auth_body).await?;
            let challenge = match parse_sasl_authenticate_response(&resp) {
                Ok(challenge) => challenge,
                Err(err) => {
                    if err.kind() == io::ErrorKind::PermissionDenied
                        && let Some(key) = cache_key.as_deref()
                    {
                        providers
                            .oauth_cache
                            .invalidate_if_matches(key, &token)
                            .await;
                    }
                    return Err(err);
                }
            };
            if !challenge.is_empty() {
                if let Some(key) = cache_key.as_deref() {
                    providers
                        .oauth_cache
                        .invalidate_if_matches(key, &token)
                        .await;
                }
                // RFC 7628 §3.2.2: acknowledge non-empty JSON error challenge with single 0x01 byte.
                let detail = String::from_utf8_lossy(&challenge).into_owned();
                let mut ack_body = Vec::with_capacity(5);
                push_kafka_bytes(&mut ack_body, &[0x01]);
                *corr_id = corr_id.wrapping_add(1);
                let _ = kafka_auth_rpc(stream, 36, 1, *corr_id, client_id, &ack_body).await;
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("kafka OAUTHBEARER error challenge: {detail}"),
                ));
            }
            Ok(())
        }
        SaslMechanism::AwsMskIam => {
            let payload_json = resolve_aws_msk_iam_payload(config, providers).await?;
            send_sasl_handshake(stream, client_id, SaslMechanism::AwsMskIam, corr_id).await?;
            let mut auth_body = Vec::with_capacity(4 + payload_json.len());
            push_kafka_bytes(&mut auth_body, payload_json.as_bytes());
            *corr_id = corr_id.wrapping_add(1);
            let resp = kafka_auth_rpc(stream, 36, 1, *corr_id, client_id, &auth_body).await?;
            let _ = parse_sasl_authenticate_response(&resp)?;
            Ok(())
        }
    }
}

/// Authenticate a Kafka TCP/TLS connection via `SaslHandshake v1` and `SaslAuthenticate`
/// (`v0` for `PLAIN`/`SCRAM`, `v1` for `OAUTHBEARER` and `AWS_MSK_IAM`) using a full
/// [`KafkaSaslConfig`].
///
/// Advances `corr_id` before each RPC sent on `stream`.
///
/// # Errors
///
/// Returns an `io::Error` if credential/token acquisition fails, the transport fails,
/// the broker rejects the mechanism or credentials, any Kafka response frame is malformed,
/// RFC 7628 returns an error challenge, or SCRAM `ServerSignature` verification fails.
pub async fn authenticate_kafka_sasl_with_config<S>(
    stream: &mut S,
    client_id: &str,
    config: &KafkaSaslConfig,
    corr_id: &mut i32,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + ?Sized,
{
    let endpoints = AwsAuthEndpoints::default();
    let providers = AwsMskAuthProviders {
        oauth_cache: global_oauth_token_cache(),
        aws_provider: global_aws_provider(),
        aws_endpoints: &endpoints,
        role_cache: global_aws_role_cache(),
        now_epoch_secs: current_epoch_secs(),
        env_fn: |k: &str| std::env::var(k).ok(),
    };
    authenticate_kafka_sasl_with_providers(stream, client_id, config, corr_id, &providers).await
}

/// Authenticate a Kafka TCP/TLS connection via `SaslHandshake v1` and `SaslAuthenticate`
/// using `PLAIN`, `SCRAM-SHA-256`, `SCRAM-SHA-512`, or static-token `OAUTHBEARER`.
///
/// Advances `corr_id` before each RPC sent on `stream` (2 increments for `PLAIN` /
/// `OAUTHBEARER`, 3 increments for SCRAM).
///
/// # Errors
///
/// Returns an `io::Error` if the transport fails, the broker rejects the mechanism or
/// credentials, any Kafka response frame is malformed, or SCRAM `ServerSignature`
/// verification fails.
pub async fn authenticate_kafka_sasl<S>(
    stream: &mut S,
    client_id: &str,
    mechanism: SaslMechanism,
    username: &str,
    password: &str,
    corr_id: &mut i32,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + ?Sized,
{
    let config = KafkaSaslConfig {
        mechanism,
        username: username.to_owned(),
        password: password.to_owned(),
        oauth_token: (mechanism == SaslMechanism::OAuthBearer && !password.trim().is_empty())
            .then(|| password.trim().to_owned()),
        ..KafkaSaslConfig::default()
    };
    authenticate_kafka_sasl_with_config(stream, client_id, &config, corr_id).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::{TcpListener, TcpStream};

    struct MockScramServer {
        mechanism: SaslMechanism,
        expected_user: String,
        password: String,
        salt: Vec<u8>,
        iterations: u32,
        server_nonce: String,
        client_first_bare: String,
        server_first: String,
        combined_nonce: String,
    }

    impl MockScramServer {
        fn new(
            mechanism: SaslMechanism,
            user: &str,
            password: &str,
            salt: Vec<u8>,
            iterations: u32,
            server_nonce: &str,
        ) -> Self {
            Self {
                mechanism,
                expected_user: escape_sasl_username(user),
                password: password.to_owned(),
                salt,
                iterations,
                server_nonce: server_nonce.to_owned(),
                client_first_bare: String::new(),
                server_first: String::new(),
                combined_nonce: String::new(),
            }
        }

        fn handle_client_first(&mut self, client_first: &str) -> Result<String, String> {
            let bare = client_first
                .strip_prefix("n,,")
                .ok_or_else(|| "missing n,, gs2 header".to_owned())?;
            let mut user = None;
            let mut c_nonce = None;
            for part in bare.split(',') {
                let (k, v) = part
                    .split_once('=')
                    .ok_or_else(|| "bad client-first attr".to_owned())?;
                match k {
                    "n" => user = Some(v),
                    "r" => c_nonce = Some(v),
                    _ => {}
                }
            }
            if user != Some(self.expected_user.as_str()) {
                return Err("unknown user".to_owned());
            }
            let c_nonce = c_nonce.ok_or_else(|| "missing client nonce".to_owned())?;
            self.client_first_bare = bare.to_owned();
            self.combined_nonce = format!("{c_nonce}{}", self.server_nonce);
            self.server_first = format!(
                "r={},s={},i={}",
                self.combined_nonce,
                base64_encode(&self.salt),
                self.iterations
            );
            Ok(self.server_first.clone())
        }

        fn handle_client_final(&self, client_final: &str) -> String {
            let mut proof_b64 = None;
            let mut nonce = None;
            for part in client_final.split(',') {
                if let Some((k, v)) = part.split_once('=') {
                    match k {
                        "r" => nonce = Some(v),
                        "p" => proof_b64 = Some(v),
                        _ => {}
                    }
                }
            }
            if nonce != Some(self.combined_nonce.as_str()) {
                return "e=invalid-nonce".to_owned();
            }
            let Ok(client_proof) = proof_b64.ok_or_else(String::new).and_then(base64_decode) else {
                return "e=invalid-proof".to_owned();
            };

            let (pbkdf2_alg, hmac_alg, digest_alg, digest_len) = match self.mechanism {
                SaslMechanism::ScramSha512 => (
                    pbkdf2::PBKDF2_HMAC_SHA512,
                    hmac::HMAC_SHA512,
                    &digest::SHA512,
                    digest::SHA512_OUTPUT_LEN,
                ),
                _ => (
                    pbkdf2::PBKDF2_HMAC_SHA256,
                    hmac::HMAC_SHA256,
                    &digest::SHA256,
                    digest::SHA256_OUTPUT_LEN,
                ),
            };
            let mut salted = vec![0u8; digest_len];
            pbkdf2::derive(
                pbkdf2_alg,
                NonZeroU32::new(self.iterations).unwrap(),
                &self.salt,
                self.password.as_bytes(),
                &mut salted,
            );
            let salted_key = hmac::Key::new(hmac_alg, &salted);
            let expected_client_key = hmac::sign(&salted_key, b"Client Key");
            let stored_key = digest::digest(digest_alg, expected_client_key.as_ref());
            let auth_msg = format!(
                "{},{},c=biws,r={}",
                self.client_first_bare, self.server_first, self.combined_nonce
            );
            let stored_hmac = hmac::Key::new(hmac_alg, stored_key.as_ref());
            let client_sig = hmac::sign(&stored_hmac, auth_msg.as_bytes());
            if client_proof.len() != client_sig.as_ref().len() {
                return "e=invalid-proof".to_owned();
            }
            let recovered_client_key: Vec<u8> = client_proof
                .iter()
                .zip(client_sig.as_ref())
                .map(|(a, b)| a ^ b)
                .collect();
            let recovered_stored = digest::digest(digest_alg, &recovered_client_key);
            if !constant_time_eq(stored_key.as_ref(), recovered_stored.as_ref()) {
                return "e=invalid-proof".to_owned();
            }
            let server_key = hmac::sign(&salted_key, b"Server Key");
            let server_hmac = hmac::Key::new(hmac_alg, server_key.as_ref());
            let server_sig = hmac::sign(&server_hmac, auth_msg.as_bytes());
            format!("v={}", base64_encode(server_sig.as_ref()))
        }
    }

    async fn read_kafka_frame(s: &mut TcpStream) -> Option<(i16, i16, i32, Vec<u8>)> {
        let mut lb = [0u8; 4];
        s.read_exact(&mut lb).await.ok()?;
        let n = usize::try_from(i32::from_be_bytes(lb)).ok()?;
        let mut req = vec![0u8; n];
        s.read_exact(&mut req).await.ok()?;
        let api_key = i16::from_be_bytes([req[0], req[1]]);
        let api_ver = i16::from_be_bytes([req[2], req[3]]);
        let corr = i32::from_be_bytes([req[4], req[5], req[6], req[7]]);
        let cid_len = usize::try_from(i16::from_be_bytes([req[8], req[9]])).ok()?;
        Some((api_key, api_ver, corr, req[10 + cid_len..].to_vec()))
    }

    async fn write_kafka_resp(s: &mut TcpStream, corr: i32, body: &[u8]) {
        let mut frame = Vec::with_capacity(8 + body.len());
        frame.extend_from_slice(&i32::try_from(4 + body.len()).unwrap().to_be_bytes());
        frame.extend_from_slice(&corr.to_be_bytes());
        frame.extend_from_slice(body);
        s.write_all(&frame).await.unwrap();
    }

    fn build_sasl_auth_resp(err: i16, err_msg: Option<&str>, auth_bytes: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&err.to_be_bytes());
        if let Some(m) = err_msg {
            push_kafka_str(&mut body, m);
        } else {
            body.extend_from_slice(&(-1i16).to_be_bytes());
        }
        push_kafka_bytes(&mut body, auth_bytes);
        body
    }

    #[test]
    fn sasl_mechanism_parsing_and_kafka_names() {
        assert_eq!(SaslMechanism::default(), SaslMechanism::Plain);
        for raw in ["", "   ", "plain", "PLAIN", "Plain"] {
            let m = SaslMechanism::parse(raw).unwrap();
            assert_eq!(m, SaslMechanism::Plain);
            assert_eq!(m.as_kafka_name(), "PLAIN");
        }
        for raw in ["scram-sha-256", "SCRAM-SHA-256", "scram256", "SCRAM256"] {
            let m = SaslMechanism::parse(raw).unwrap();
            assert_eq!(m, SaslMechanism::ScramSha256);
            assert_eq!(m.as_kafka_name(), "SCRAM-SHA-256");
        }
        for raw in ["scram-sha-512", "SCRAM-SHA-512", "scram512", "SCRAM512"] {
            let m = SaslMechanism::parse(raw).unwrap();
            assert_eq!(m, SaslMechanism::ScramSha512);
            assert_eq!(m.as_kafka_name(), "SCRAM-SHA-512");
        }
        for raw in [
            "oauthbearer",
            "OAUTHBEARER",
            "OAuthBearer",
            "oauth2",
            "OAUTH2",
        ] {
            let m = SaslMechanism::parse(raw).unwrap();
            assert_eq!(m, SaslMechanism::OAuthBearer);
            assert_eq!(m.as_kafka_name(), "OAUTHBEARER");
        }
        for raw in ["aws_msk_iam", "AWS_MSK_IAM", "msk_iam", "MSK_IAM"] {
            let m = SaslMechanism::parse(raw).unwrap();
            assert_eq!(m, SaslMechanism::AwsMskIam);
            assert_eq!(m.as_kafka_name(), "AWS_MSK_IAM");
        }
        for bad in ["GSSAPI", "SCRAM-SHA-1", "md5", "external"] {
            let err = SaslMechanism::parse(bad).unwrap_err();
            assert!(err.contains("OAUTHBEARER"));
            assert!(err.contains("AWS_MSK_IAM"));
        }
    }

    #[test]
    fn base64_rfc4648_and_username_escaping() {
        for (plain, encoded) in [
            (b"" as &[u8], ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
            (b"n,,", "biws"),
            (&[0xFB, 0xEF, 0xFF], "++//"),
        ] {
            assert_eq!(base64_encode(plain), encoded);
            assert_eq!(base64_decode(encoded).unwrap(), plain);
        }
        let all_bytes: Vec<u8> = (0u8..=255).collect();
        assert_eq!(
            base64_decode(&base64_encode(&all_bytes)).unwrap(),
            all_bytes
        );

        for bad in [
            "abc", "!AAA", "A!AA", "AA!A", "AAA!", "AA=A", "Zg==Zg==", "Zm8=Zg==", "Zh==", "Zm9=",
        ] {
            assert!(base64_decode(bad).is_err(), "expected error for '{bad}'");
        }

        assert_eq!(escape_sasl_username("alice"), "alice");
        assert_eq!(escape_sasl_username("a=b,c"), "a=3Db=2Cc");
        assert_eq!(escape_sasl_username("=,"), "=3D=2C");
    }

    #[test]
    fn rfc7677_section5_scram_sha256_official_test_vector() {
        // RFC 7677 Section 5: SCRAM-SHA-256 Example
        let mut client = ScramClient::with_nonce(
            SaslMechanism::ScramSha256,
            "user",
            "pencil",
            "rOprNGfwEbeRWgbNEkqO",
        )
        .unwrap();
        let dbg = format!("{client:?}");
        assert!(!dbg.contains("pencil"), "Debug must redact password: {dbg}");
        assert!(dbg.contains("ScramSha256"));

        assert_eq!(
            client.client_first_message(),
            "n,,n=user,r=rOprNGfwEbeRWgbNEkqO"
        );
        let server_first = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
        let client_final = client.process_server_first(server_first).unwrap();
        assert_eq!(
            client_final,
            "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
        );
        client
            .verify_server_final("v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=")
            .unwrap();
    }

    #[test]
    fn scram_sha256_and_sha512_in_memory_roundtrip() {
        for mech in [SaslMechanism::ScramSha256, SaslMechanism::ScramSha512] {
            let mut client = ScramClient::new(mech, "ops=admin,eu", "s3cr3t!pw").unwrap();
            let mut server = MockScramServer::new(
                mech,
                "ops=admin,eu",
                "s3cr3t!pw",
                b"0123456789abcdef".to_vec(),
                4096,
                "SrvNonce#99",
            );
            let c1 = client.client_first_message();
            assert!(c1.starts_with("n,,n=ops=3Dadmin=2Ceu,r="));
            let s1 = server.handle_client_first(&c1).unwrap();
            let c2 = client.process_server_first(&s1).unwrap();
            let s2 = server.handle_client_final(&c2);
            assert!(s2.starts_with("v="), "expected verifier, got {s2}");
            client.verify_server_final(&s2).unwrap();

            // Wrong password produces e=invalid-proof from server and fails verification
            let mut bad_client = ScramClient::new(mech, "ops=admin,eu", "wrong-pw").unwrap();
            let mut server2 = MockScramServer::new(
                mech,
                "ops=admin,eu",
                "s3cr3t!pw",
                b"0123456789abcdef".to_vec(),
                4096,
                "SrvNonce#99",
            );
            let bc1 = bad_client.client_first_message();
            let bs1 = server2.handle_client_first(&bc1).unwrap();
            let bc2 = bad_client.process_server_first(&bs1).unwrap();
            let bs2 = server2.handle_client_final(&bc2);
            assert_eq!(bs2, "e=invalid-proof");
            let err = bad_client.verify_server_final(&bs2).unwrap_err();
            assert!(err.contains("invalid-proof"));
        }
    }

    #[test]
    fn scram_client_negative_and_validation_cases() {
        assert!(ScramClient::new(SaslMechanism::Plain, "u", "p").is_err());
        assert!(ScramClient::with_nonce(SaslMechanism::ScramSha256, "u", "p", "").is_err());
        assert!(ScramClient::with_nonce(SaslMechanism::ScramSha256, "u", "p", "bad,n").is_err());
        assert!(ScramClient::with_nonce(SaslMechanism::ScramSha256, "u", "p", "bad n").is_err());

        let mut c =
            ScramClient::with_nonce(SaslMechanism::ScramSha256, "u", "p", "CNONCE").unwrap();
        // Calling verify_server_final before process_server_first fails
        assert!(c.verify_server_final("v=AAAA").is_err());

        for bad_s1 in [
            "malformed",
            "m=ext,r=CNONCEsrv,s=AAAA,i=4096",
            "r=CNONCEsrv,r=CNONCEsrv2,s=AAAA,i=4096",
            "r=CNONCEsrv,s=AAAA,s=BBBB,i=4096",
            "r=CNONCEsrv,s=AAAA,i=4096,i=4096",
            "s=AAAA,i=4096",
            "r=CNONCEsrv,i=4096",
            "r=CNONCEsrv,s=AAAA",
            "r=WRONGsrv,s=AAAA,i=4096",
            "r=CNONCE,s=AAAA,i=4096",
            "r=CNONCEsrv,s=!!!,i=4096",
            "r=CNONCEsrv,s=,i=4096",
            "r=CNONCEsrv,s=AAAA,i=notanumber",
            "r=CNONCEsrv,s=AAAA,i=4095",
            "r=CNONCEsrv,s=AAAA,i=1000001",
        ] {
            assert!(
                c.process_server_first(bad_s1).is_err(),
                "expected error for server-first '{bad_s1}'"
            );
        }

        // Unknown optional extension in server-first is ignored per RFC 5802
        let cf = c
            .process_server_first("r=CNONCEsrv,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096,x=opt")
            .unwrap();
        assert!(cf.contains(",p="));

        // Server-final validation failures
        assert!(c.verify_server_final("e=invalid-proof").is_err());
        assert!(c.verify_server_final("malformed").is_err());
        assert!(c.verify_server_final("x=onlyext").is_err());
        assert!(c.verify_server_final("v=AAAA,v=BBBB").is_err());
        assert!(c.verify_server_final("v=!!!").is_err());
        // Valid base64 wrong signature
        assert!(
            c.verify_server_final("v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=")
                .is_err()
        );
    }

    #[test]
    fn parse_sasl_authenticate_response_edge_cases() {
        // Truncated responses
        assert!(parse_sasl_authenticate_response(&[]).is_err());
        assert!(parse_sasl_authenticate_response(&[0]).is_err());
        assert!(parse_sasl_authenticate_response(&[0, 0]).is_err());
        // Minimal 2-byte error code (no error_message field)
        let e = parse_sasl_authenticate_response(&58i16.to_be_bytes()).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);

        // Non-null error_message with error_code=0 skips exact message bytes before auth_bytes
        let resp = build_sasl_auth_resp(0, Some("ok-msg"), b"payload");
        assert_eq!(parse_sasl_authenticate_response(&resp).unwrap(), b"payload");

        // Null auth_bytes (-1) returns empty Vec
        let mut null_ab = Vec::new();
        null_ab.extend_from_slice(&0i16.to_be_bytes());
        null_ab.extend_from_slice(&(-1i16).to_be_bytes());
        null_ab.extend_from_slice(&(-1i32).to_be_bytes());
        assert!(
            parse_sasl_authenticate_response(&null_ab)
                .unwrap()
                .is_empty()
        );

        // Non-zero error_code with descriptive error_message
        let err_resp = build_sasl_auth_resp(58, Some("bad credentials"), b"");
        let err = parse_sasl_authenticate_response(&err_resp).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("bad credentials"));

        // Invalid negative error_message len (-2)
        let mut bad_ml = Vec::new();
        bad_ml.extend_from_slice(&0i16.to_be_bytes());
        bad_ml.extend_from_slice(&(-2i16).to_be_bytes());
        assert!(parse_sasl_authenticate_response(&bad_ml).is_err());

        // Truncated error_message body
        let mut trunc_ml = Vec::new();
        trunc_ml.extend_from_slice(&0i16.to_be_bytes());
        trunc_ml.extend_from_slice(&10i16.to_be_bytes());
        trunc_ml.extend_from_slice(b"short");
        assert!(parse_sasl_authenticate_response(&trunc_ml).is_err());

        // Truncated auth_bytes length
        let mut trunc_abl = Vec::new();
        trunc_abl.extend_from_slice(&0i16.to_be_bytes());
        trunc_abl.extend_from_slice(&(-1i16).to_be_bytes());
        trunc_abl.extend_from_slice(&[0, 0]);
        assert!(parse_sasl_authenticate_response(&trunc_abl).is_err());

        // Invalid negative auth_bytes length (-2)
        let mut bad_ab = Vec::new();
        bad_ab.extend_from_slice(&0i16.to_be_bytes());
        bad_ab.extend_from_slice(&(-1i16).to_be_bytes());
        bad_ab.extend_from_slice(&(-2i32).to_be_bytes());
        assert!(parse_sasl_authenticate_response(&bad_ab).is_err());

        // Truncated auth_bytes payload
        let mut trunc_ab = Vec::new();
        trunc_ab.extend_from_slice(&0i16.to_be_bytes());
        trunc_ab.extend_from_slice(&(-1i16).to_be_bytes());
        trunc_ab.extend_from_slice(&10i32.to_be_bytes());
        trunc_ab.extend_from_slice(b"abc");
        assert!(parse_sasl_authenticate_response(&trunc_ab).is_err());
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn live_tcp_mock_broker_plain_scram256_and_scram512() {
        // Test PLAIN, SCRAM-SHA-256, and SCRAM-SHA-512 over real loopback TCP sockets
        for mech in [
            SaslMechanism::Plain,
            SaslMechanism::ScramSha256,
            SaslMechanism::ScramSha512,
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let broker = tokio::spawn(async move {
                let (mut s, _) = listener.accept().await.unwrap();
                // 1. SaslHandshake v1
                let (k, v, corr, body) = read_kafka_frame(&mut s).await.unwrap();
                assert_eq!((k, v), (17, 1));
                let mlen = usize::try_from(i16::from_be_bytes([body[0], body[1]])).unwrap();
                let got_mech = std::str::from_utf8(&body[2..2 + mlen]).unwrap();
                assert_eq!(got_mech, mech.as_kafka_name());

                let mut hs_resp = Vec::new();
                hs_resp.extend_from_slice(&0i16.to_be_bytes());
                hs_resp.extend_from_slice(&1i32.to_be_bytes());
                push_kafka_str(&mut hs_resp, mech.as_kafka_name());
                write_kafka_resp(&mut s, corr, &hs_resp).await;

                // 2. SaslAuthenticate v0
                match mech {
                    SaslMechanism::Plain => {
                        let (k, v, corr, body) = read_kafka_frame(&mut s).await.unwrap();
                        assert_eq!((k, v), (36, 0));
                        let alen = usize::try_from(i32::from_be_bytes([
                            body[0], body[1], body[2], body[3],
                        ]))
                        .unwrap();
                        assert_eq!(&body[4..4 + alen], b"\0alice\0secret123");
                        let resp = build_sasl_auth_resp(0, None, b"");
                        write_kafka_resp(&mut s, corr, &resp).await;
                    }
                    SaslMechanism::ScramSha256 | SaslMechanism::ScramSha512 => {
                        let mut scram_srv = MockScramServer::new(
                            mech,
                            "alice",
                            "secret123",
                            b"kafka-salt-bytes".to_vec(),
                            4096,
                            "BrokerSrvNonce42",
                        );
                        // Round 1
                        let (k, v, corr, body) = read_kafka_frame(&mut s).await.unwrap();
                        assert_eq!((k, v), (36, 0));
                        let alen = usize::try_from(i32::from_be_bytes([
                            body[0], body[1], body[2], body[3],
                        ]))
                        .unwrap();
                        let c1 = std::str::from_utf8(&body[4..4 + alen]).unwrap();
                        let s1 = scram_srv.handle_client_first(c1).unwrap();
                        // Include a non-null empty error_message on round 1 to test nullable string skipping
                        let r1 = build_sasl_auth_resp(0, Some(""), s1.as_bytes());
                        write_kafka_resp(&mut s, corr, &r1).await;

                        // Round 2
                        let (k, v, corr, body) = read_kafka_frame(&mut s).await.unwrap();
                        assert_eq!((k, v), (36, 0));
                        let alen = usize::try_from(i32::from_be_bytes([
                            body[0], body[1], body[2], body[3],
                        ]))
                        .unwrap();
                        let c2 = std::str::from_utf8(&body[4..4 + alen]).unwrap();
                        let s2 = scram_srv.handle_client_final(c2);
                        let r2 = build_sasl_auth_resp(0, None, s2.as_bytes());
                        write_kafka_resp(&mut s, corr, &r2).await;
                    }
                    SaslMechanism::OAuthBearer | SaslMechanism::AwsMskIam => {
                        unreachable!("tested in dedicated OAUTHBEARER and AWS_MSK_IAM tests")
                    }
                }
            });

            let mut stream = TcpStream::connect(addr).await.unwrap();
            let mut corr_id = 0i32;
            authenticate_kafka_sasl(
                &mut stream,
                "hallow-test",
                mech,
                "alice",
                "secret123",
                &mut corr_id,
            )
            .await
            .unwrap();
            let expected_corr = if mech == SaslMechanism::Plain { 2 } else { 3 };
            assert_eq!(corr_id, expected_corr);
            broker.await.unwrap();
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn live_tcp_negative_wire_cases() {
        // 1. Non-zero SaslHandshake error rejected
        let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a1 = l1.local_addr().unwrap();
        let b1 = tokio::spawn(async move {
            let (mut s, _) = l1.accept().await.unwrap();
            let (_, _, corr, _) = read_kafka_frame(&mut s).await.unwrap();
            write_kafka_resp(&mut s, corr, &33i16.to_be_bytes()).await;
        });
        let mut s1 = TcpStream::connect(a1).await.unwrap();
        let mut c1 = 0;
        let e1 =
            authenticate_kafka_sasl(&mut s1, "c", SaslMechanism::ScramSha256, "u", "p", &mut c1)
                .await
                .unwrap_err();
        assert_eq!(e1.kind(), io::ErrorKind::PermissionDenied);
        assert!(e1.to_string().contains("33"));
        b1.await.unwrap();

        // 2. Truncated SaslHandshake response rejected
        let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a2 = l2.local_addr().unwrap();
        let b2 = tokio::spawn(async move {
            let (mut s, _) = l2.accept().await.unwrap();
            let (_, _, corr, _) = read_kafka_frame(&mut s).await.unwrap();
            write_kafka_resp(&mut s, corr, &[0u8]).await;
        });
        let mut s2 = TcpStream::connect(a2).await.unwrap();
        let mut c2 = 0;
        assert!(
            authenticate_kafka_sasl(&mut s2, "c", SaslMechanism::Plain, "u", "p", &mut c2)
                .await
                .is_err()
        );
        b2.await.unwrap();

        // 3. Correlation ID mismatch, negative frame len, oversized frame len
        for mode in 0..3u8 {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let broker = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let (_, _, corr, _) = read_kafka_frame(&mut sock).await.unwrap();
                match mode {
                    0 => write_kafka_resp(&mut sock, corr + 99, &0i16.to_be_bytes()).await,
                    1 => sock.write_all(&(-5i32).to_be_bytes()).await.unwrap(),
                    _ => sock.write_all(&(2_000_000i32).to_be_bytes()).await.unwrap(),
                }
            });
            let mut stream = TcpStream::connect(addr).await.unwrap();
            let mut corr_id = 0;
            assert!(
                authenticate_kafka_sasl(
                    &mut stream,
                    "c",
                    SaslMechanism::Plain,
                    "u",
                    "p",
                    &mut corr_id
                )
                .await
                .is_err()
            );
            broker.await.unwrap();
        }

        // 4. SCRAM wire failure: tampered ServerSignature + non-UTF-8 payloads
        for case in 0..3u8 {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let broker = tokio::spawn(async move {
                let (mut sock, _) = listener.accept().await.unwrap();
                let (_, _, corr, _) = read_kafka_frame(&mut sock).await.unwrap();
                write_kafka_resp(&mut sock, corr, &0i16.to_be_bytes()).await;

                // Round 1
                let (_, _, corr, body) = read_kafka_frame(&mut sock).await.unwrap();
                if case == 0 {
                    // Non-UTF-8 server-first
                    let r1 = build_sasl_auth_resp(0, None, &[0xFF, 0xFE]);
                    write_kafka_resp(&mut sock, corr, &r1).await;
                    return;
                }
                let alen =
                    usize::try_from(i32::from_be_bytes([body[0], body[1], body[2], body[3]]))
                        .unwrap();
                let c1 = std::str::from_utf8(&body[4..4 + alen]).unwrap();
                let mut srv = MockScramServer::new(
                    SaslMechanism::ScramSha256,
                    "alice",
                    "pw",
                    b"salt1234".to_vec(),
                    4096,
                    "S1",
                );
                let s1 = srv.handle_client_first(c1).unwrap();
                let r1 = build_sasl_auth_resp(0, None, s1.as_bytes());
                write_kafka_resp(&mut sock, corr, &r1).await;

                // Round 2
                let (_, _, corr, _) = read_kafka_frame(&mut sock).await.unwrap();
                let r2 = if case == 1 {
                    // Non-UTF-8 server-final
                    build_sasl_auth_resp(0, None, &[0xFF, 0xFE])
                } else {
                    // Tampered ServerSignature
                    build_sasl_auth_resp(0, None, b"v=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
                };
                write_kafka_resp(&mut sock, corr, &r2).await;
            });
            let mut stream = TcpStream::connect(addr).await.unwrap();
            let mut corr_id = 0;
            let err = authenticate_kafka_sasl(
                &mut stream,
                "c",
                SaslMechanism::ScramSha256,
                "alice",
                "pw",
                &mut corr_id,
            )
            .await
            .unwrap_err();
            if case == 2 {
                assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
                assert!(err.to_string().contains("signature mismatch"));
            } else {
                assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            }
            broker.await.unwrap();
        }
    }

    fn build_sasl_auth_v1_resp(
        err: i16,
        err_msg: Option<&str>,
        auth_bytes: &[u8],
        session_lifetime_ms: i64,
    ) -> Vec<u8> {
        let mut body = build_sasl_auth_resp(err, err_msg, auth_bytes);
        body.extend_from_slice(&session_lifetime_ms.to_be_bytes());
        body
    }

    fn extract_kafka_auth_bytes(body: &[u8]) -> Vec<u8> {
        let len =
            usize::try_from(i32::from_be_bytes([body[0], body[1], body[2], body[3]])).unwrap();
        body[4..4 + len].to_vec()
    }

    #[test]
    fn oauthbearer_rfc7628_encoding_and_debug_redaction() {
        let cfg = KafkaSaslConfig {
            mechanism: SaslMechanism::OAuthBearer,
            username: "u".to_owned(),
            password: "super-secret-password".to_owned(),
            oauth_token: Some("super-secret-bearer-token".to_owned()),
            oauth_client_secret: Some("super-secret-client-secret".to_owned()),
            ..KafkaSaslConfig::default()
        };
        let dbg = format!("{cfg:?}");
        assert!(
            !dbg.contains("super-secret-password"),
            "leaked password: {dbg}"
        );
        assert!(
            !dbg.contains("super-secret-bearer-token"),
            "leaked token: {dbg}"
        );
        assert!(
            !dbg.contains("super-secret-client-secret"),
            "leaked secret: {dbg}"
        );
        assert!(dbg.contains("OAuthBearer"));

        let cached = CachedOAuthToken {
            token: "secret-cached-jwt".to_owned(),
            expires_at_epoch_secs: 2_000,
        };
        let cdbg = format!("{cached:?}");
        assert!(
            !cdbg.contains("secret-cached-jwt"),
            "leaked cached token: {cdbg}"
        );
        assert_eq!(cached.token(), "secret-cached-jwt");
        assert_eq!(cached.expires_at_epoch_secs(), 2_000);
        assert!(cached.is_fresh(1_969));
        assert!(!cached.is_fresh(1_970));

        // Plain RFC 7628 initial response without extensions
        let empty_ext = BTreeMap::new();
        let frame = encode_oauthbearer_initial_response("eyJ.abc.def", &empty_ext).unwrap();
        assert_eq!(frame, b"n,,\x01auth=Bearer eyJ.abc.def\x01\x01");

        // With RFC 7628 extensions (sorted deterministically by key)
        let mut exts = BTreeMap::new();
        exts.insert("logicalCluster".to_owned(), "lkc-998877".to_owned());
        exts.insert("identityPoolId".to_owned(), "pool-123".to_owned());
        let with_ext = encode_oauthbearer_initial_response("tok-1", &exts).unwrap();
        assert_eq!(
            with_ext,
            b"n,,\x01auth=Bearer tok-1\x01identityPoolId=pool-123\x01logicalCluster=lkc-998877\x01\x01"
        );

        // Negative validation cases
        for bad_tok in ["", "tok with space", "tok\x01ctrl", "tok\r\n"] {
            assert!(encode_oauthbearer_initial_response(bad_tok, &empty_ext).is_err());
        }
        for bad_key in ["", "auth", "AUTH", "bad=key", "bad key"] {
            let mut m = BTreeMap::new();
            m.insert(bad_key.to_owned(), "val".to_owned());
            assert!(encode_oauthbearer_initial_response("ok-tok", &m).is_err());
        }
        for bad_val in ["a\x01b", "a\nb", "a\rb", "a\0b"] {
            let mut m = BTreeMap::new();
            m.insert("logicalCluster".to_owned(), bad_val.to_owned());
            assert!(encode_oauthbearer_initial_response("ok-tok", &m).is_err());
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn live_oauth2_client_credentials_cache_refresh_and_broker_rfc7628_flow() {
        use hyper::server::conn::http1;
        use hyper::service::service_fn;
        use hyper_util::rt::TokioIo;
        use std::convert::Infallible;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let token_hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&token_hits);
        let oauth_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let oauth_addr = oauth_listener.local_addr().unwrap();

        let oauth_srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = oauth_listener.accept().await else {
                    break;
                };
                let hits = Arc::clone(&hits_srv);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                        let hits = Arc::clone(&hits);
                        async move {
                            let path = req.uri().path().to_owned();
                            let auth = req
                                .headers()
                                .get(AUTHORIZATION)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_owned();
                            let ctype = req
                                .headers()
                                .get(CONTENT_TYPE)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_owned();
                            let body = req
                                .into_body()
                                .collect()
                                .await
                                .map(http_body_util::Collected::to_bytes)
                                .unwrap_or_default();
                            let form = String::from_utf8_lossy(&body).into_owned();

                            let (status, resp_body) = match path.as_str() {
                                "/token" => {
                                    assert_eq!(ctype, "application/x-www-form-urlencoded");
                                    let expected_basic = format!(
                                        "Basic {}",
                                        base64_encode(b"hallow-cid:s3cr3t%2Fval")
                                    );
                                    assert_eq!(auth, expected_basic);
                                    assert!(form.contains("grant_type=client_credentials"));
                                    assert!(form.contains("scope=kafka%3Aread%20kafka%3Awrite"));
                                    let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
                                    (
                                        200u16,
                                        format!(
                                            "{{\"access_token\":\"oauth-tok-{n}\",\"token_type\":\"Bearer\",\"expires_in\":120}}"
                                        ),
                                    )
                                }
                                "/token-no-exp" => {
                                    (200u16, "{\"access_token\":\"default-ttl-tok\"}".to_owned())
                                }
                                "/token-err-body" => {
                                    (401u16, "{\"error\":\"invalid_client\"}".to_owned())
                                }
                                "/token-err-empty" => (500u16, String::new()),
                                "/token-missing" => {
                                    (200u16, "{\"token_type\":\"Bearer\"}".to_owned())
                                }
                                _ => (404u16, "not found".to_owned()),
                            };
                            Ok::<_, Infallible>(
                                http::Response::builder()
                                    .status(status)
                                    .body(Full::new(Bytes::from(resp_body)))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let http_cli = build_http_client(&ClientTlsConfig::default(), false).unwrap();
        let cache = OAuthBearerTokenCache::new();
        let url = format!("http://{oauth_addr}/token");

        // 1. Initial fetch -> hits server (count=1)
        let t1 = cache
            .get_or_fetch_client_credentials(
                &http_cli,
                &url,
                "hallow-cid",
                "s3cr3t/val",
                Some("kafka:read kafka:write"),
                1_000,
            )
            .await
            .unwrap();
        assert_eq!(t1, "oauth-tok-1");
        assert_eq!(token_hits.load(Ordering::SeqCst), 1);

        // 2. Cached hit at t=1089 (1089 + 30 = 1119 < 1120) -> does NOT hit server
        let t2 = cache
            .get_or_fetch_client_credentials(
                &http_cli,
                &url,
                "hallow-cid",
                "s3cr3t/val",
                Some("kafka:read kafka:write"),
                1_089,
            )
            .await
            .unwrap();
        assert_eq!(t2, "oauth-tok-1");
        assert_eq!(token_hits.load(Ordering::SeqCst), 1);

        // 3. Within 30s safety skew at t=1090 (1090 + 30 = 1120 >= 1120) -> refreshes!
        let t3 = cache
            .get_or_fetch_client_credentials(
                &http_cli,
                &url,
                "hallow-cid",
                "s3cr3t/val",
                Some("kafka:read kafka:write"),
                1_090,
            )
            .await
            .unwrap();
        assert_eq!(t3, "oauth-tok-2");
        assert_eq!(token_hits.load(Ordering::SeqCst), 2);

        // 4. Explicit invalidate forces fresh fetch
        cache
            .invalidate(
                &url,
                "hallow-cid",
                "s3cr3t/val",
                Some("kafka:read kafka:write"),
            )
            .await;
        let t4 = cache
            .get_or_fetch_client_credentials(
                &http_cli,
                &url,
                "hallow-cid",
                "s3cr3t/val",
                Some("kafka:read kafka:write"),
                1_091,
            )
            .await
            .unwrap();
        assert_eq!(t4, "oauth-tok-3");
        assert_eq!(token_hits.load(Ordering::SeqCst), 3);

        // 5. Missing expires_in falls back to default TTL
        let no_exp = cache
            .get_or_fetch_client_credentials(
                &http_cli,
                &format!("http://{oauth_addr}/token-no-exp"),
                "c",
                "s",
                None,
                5_000,
            )
            .await
            .unwrap();
        assert_eq!(no_exp, "default-ttl-tok");

        // 6. Error branches (empty params, HTTP 401 with body, HTTP 500 empty body, missing access_token, connect failure)
        assert!(
            cache
                .get_or_fetch_client_credentials(&http_cli, "", "c", "s", None, 0)
                .await
                .is_err()
        );
        let e401 = cache
            .get_or_fetch_client_credentials(
                &http_cli,
                &format!("http://{oauth_addr}/token-err-body"),
                "c",
                "s",
                None,
                0,
            )
            .await
            .unwrap_err();
        assert!(e401.contains("401") && e401.contains("invalid_client"));
        let e500 = cache
            .get_or_fetch_client_credentials(
                &http_cli,
                &format!("http://{oauth_addr}/token-err-empty"),
                "c",
                "s",
                None,
                0,
            )
            .await
            .unwrap_err();
        assert!(e500.contains("500"));
        assert!(
            cache
                .get_or_fetch_client_credentials(
                    &http_cli,
                    &format!("http://{oauth_addr}/token-missing"),
                    "c",
                    "s",
                    None,
                    0,
                )
                .await
                .unwrap_err()
                .contains("access_token")
        );
        assert!(
            cache
                .get_or_fetch_client_credentials(
                    &http_cli,
                    "http://127.0.0.1:1/tok",
                    "c",
                    "s",
                    None,
                    0
                )
                .await
                .is_err()
        );

        // 7. Live loopback Kafka broker validating OAUTHBEARER success + RFC 7628 error challenge + static token
        let kafka_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let kafka_addr = kafka_listener.local_addr().unwrap();
        let broker = tokio::spawn(async move {
            // Connection 1: OAuth2 client_credentials + extension -> success
            let (mut s1, _) = kafka_listener.accept().await.unwrap();
            let (k, v, corr, body) = read_kafka_frame(&mut s1).await.unwrap();
            assert_eq!((k, v), (17, 1));
            let mlen = usize::try_from(i16::from_be_bytes([body[0], body[1]])).unwrap();
            assert_eq!(&body[2..2 + mlen], b"OAUTHBEARER");
            let mut hs = Vec::new();
            hs.extend_from_slice(&0i16.to_be_bytes());
            hs.extend_from_slice(&1i32.to_be_bytes());
            push_kafka_str(&mut hs, "OAUTHBEARER");
            write_kafka_resp(&mut s1, corr, &hs).await;

            let (k, v, corr, body) = read_kafka_frame(&mut s1).await.unwrap();
            assert_eq!((k, v), (36, 1));
            assert_eq!(
                extract_kafka_auth_bytes(&body),
                b"n,,\x01auth=Bearer oauth-tok-3\x01logicalCluster=lkc-test\x01\x01"
            );
            write_kafka_resp(
                &mut s1,
                corr,
                &build_sasl_auth_v1_resp(0, None, b"", 3_600_000),
            )
            .await;

            // Connection 2: RFC 7628 §3.2.2 error challenge -> expects client 0x01 ack!
            let (mut s2, _) = kafka_listener.accept().await.unwrap();
            let (k, v, corr, _) = read_kafka_frame(&mut s2).await.unwrap();
            assert_eq!((k, v), (17, 1));
            write_kafka_resp(&mut s2, corr, &hs).await;

            let (k, v, corr, body) = read_kafka_frame(&mut s2).await.unwrap();
            assert_eq!((k, v), (36, 1));
            assert_eq!(
                extract_kafka_auth_bytes(&body),
                b"n,,\x01auth=Bearer expired-tok\x01\x01"
            );
            let err_json = br#"{"status":"invalid_token","scope":"kafka:read"}"#;
            write_kafka_resp(
                &mut s2,
                corr,
                &build_sasl_auth_v1_resp(0, None, err_json, 0),
            )
            .await;

            let (k, v, corr, ack_body) = read_kafka_frame(&mut s2).await.unwrap();
            assert_eq!((k, v), (36, 1));
            assert_eq!(extract_kafka_auth_bytes(&ack_body), b"\x01");
            write_kafka_resp(
                &mut s2,
                corr,
                &build_sasl_auth_v1_resp(58, Some("invalid_token"), b"", 0),
            )
            .await;

            // Connection 3: Backwards-compatible authenticate_kafka_sasl(..., OAuthBearer, "", "static-jwt")
            let (mut s3, _) = kafka_listener.accept().await.unwrap();
            let (_, _, corr, _) = read_kafka_frame(&mut s3).await.unwrap();
            write_kafka_resp(&mut s3, corr, &hs).await;
            let (k, v, corr, body) = read_kafka_frame(&mut s3).await.unwrap();
            assert_eq!((k, v), (36, 1));
            assert_eq!(
                extract_kafka_auth_bytes(&body),
                b"n,,\x01auth=Bearer static-jwt\x01\x01"
            );
            write_kafka_resp(&mut s3, corr, &build_sasl_auth_v1_resp(0, None, b"", 0)).await;

            // Connection 4: Password fallback when oauth_token and oauth_token_url are None
            let (mut s4, _) = kafka_listener.accept().await.unwrap();
            let (_, _, corr, _) = read_kafka_frame(&mut s4).await.unwrap();
            write_kafka_resp(&mut s4, corr, &hs).await;
            let (k, v, corr, body) = read_kafka_frame(&mut s4).await.unwrap();
            assert_eq!((k, v), (36, 1));
            assert_eq!(
                extract_kafka_auth_bytes(&body),
                b"n,,\x01auth=Bearer pw-fallback-tok\x01\x01"
            );
            write_kafka_resp(&mut s4, corr, &build_sasl_auth_v1_resp(0, None, b"", 0)).await;
        });

        let aws_provider = AwsCredentialProvider::new();
        let aws_endpoints = AwsAuthEndpoints::default();
        let role_cache = AwsRoleCredCache::default();
        let providers = AwsMskAuthProviders {
            oauth_cache: &cache,
            aws_provider: &aws_provider,
            aws_endpoints: &aws_endpoints,
            role_cache: &role_cache,
            now_epoch_secs: 1_100,
            env_fn: |_: &str| None,
        };

        // Conn 1: OAuth2 client_credentials (uses cached oauth-tok-3) + logicalCluster extension
        let mut exts = BTreeMap::new();
        exts.insert("logicalCluster".to_owned(), "lkc-test".to_owned());
        let oauth_cfg = KafkaSaslConfig {
            mechanism: SaslMechanism::OAuthBearer,
            oauth_token_url: Some(url),
            oauth_client_id: Some("hallow-cid".to_owned()),
            oauth_client_secret: Some("s3cr3t/val".to_owned()),
            oauth_scope: Some("kafka:read kafka:write".to_owned()),
            oauth_extensions: exts,
            ..KafkaSaslConfig::default()
        };
        let mut stream1 = TcpStream::connect(kafka_addr).await.unwrap();
        let mut corr1 = 0;
        authenticate_kafka_sasl_with_providers(
            &mut stream1,
            "hallow-oauth",
            &oauth_cfg,
            &mut corr1,
            &providers,
        )
        .await
        .unwrap();
        assert_eq!(corr1, 2);

        // Conn 2: RFC 7628 error challenge triggers 0x01 ack and returns PermissionDenied
        let bad_tok_cfg = KafkaSaslConfig {
            mechanism: SaslMechanism::OAuthBearer,
            oauth_token: Some("expired-tok".to_owned()),
            ..KafkaSaslConfig::default()
        };
        let mut stream2 = TcpStream::connect(kafka_addr).await.unwrap();
        let mut corr2 = 0;
        let err = authenticate_kafka_sasl_with_config(
            &mut stream2,
            "hallow-oauth",
            &bad_tok_cfg,
            &mut corr2,
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(err.to_string().contains("invalid_token"));
        assert_eq!(corr2, 3);

        // Conn 3: Backwards-compatible static OAUTHBEARER via authenticate_kafka_sasl
        let mut stream3 = TcpStream::connect(kafka_addr).await.unwrap();
        let mut corr3 = 0;
        authenticate_kafka_sasl(
            &mut stream3,
            "hallow-oauth",
            SaslMechanism::OAuthBearer,
            "",
            "static-jwt",
            &mut corr3,
        )
        .await
        .unwrap();
        assert_eq!(corr3, 2);

        // Conn 4: Password fallback
        let pw_cfg = KafkaSaslConfig {
            mechanism: SaslMechanism::OAuthBearer,
            password: "pw-fallback-tok".to_owned(),
            ..KafkaSaslConfig::default()
        };
        let mut stream4 = TcpStream::connect(kafka_addr).await.unwrap();
        let mut corr4 = 0;
        authenticate_kafka_sasl_with_config(&mut stream4, "hallow-oauth", &pw_cfg, &mut corr4)
            .await
            .unwrap();
        assert_eq!(corr4, 2);

        // Missing token & URL returns InvalidInput before touching network
        let empty_oauth = KafkaSaslConfig {
            mechanism: SaslMechanism::OAuthBearer,
            ..KafkaSaslConfig::default()
        };
        let mut dummy_corr = 0;
        let miss_err = authenticate_kafka_sasl_with_providers(
            &mut stream4,
            "c",
            &empty_oauth,
            &mut dummy_corr,
            &providers,
        )
        .await
        .unwrap_err();
        assert_eq!(miss_err.kind(), io::ErrorKind::InvalidInput);

        broker.await.unwrap();
        oauth_srv.abort();
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn aws_msk_iam_sigv4_deterministic_payload_and_validation() {
        // Host normalization & date formatting
        assert_eq!(
            normalize_broker_host("B-1.MyCluster.Kafka.US-EAST-1.amazonaws.com:9098").unwrap(),
            "b-1.mycluster.kafka.us-east-1.amazonaws.com"
        );
        assert_eq!(
            normalize_broker_host("ssl://Broker.Internal:9098/path").unwrap(),
            "broker.internal"
        );
        assert_eq!(
            normalize_broker_host("broker.internal").unwrap(),
            "broker.internal"
        );
        assert_eq!(normalize_broker_host("[::1]:9098").unwrap(), "[::1]");
        for bad_host in ["", "   ", "[::1", "[]:9098", "bad host:9098"] {
            assert!(
                normalize_broker_host(bad_host).is_err(),
                "expected err for {bad_host}"
            );
        }
        assert_eq!(format_amz_date(0), "19700101T000000Z");
        assert_eq!(format_amz_date(1_709_164_800), "20240229T000000Z");
        assert_eq!(format_amz_date(1_798_200_000), "20261225T120000Z");

        // Independent SigV4 verification without session token
        let creds_no_tok = AwsCredentials {
            access_key_id: "AKIAIOSFODNN7EXAMPLE".to_owned(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_owned(),
            session_token: None,
            region: Some("us-east-1".to_owned()),
            expires_at_epoch_secs: None,
        };
        let now = 1_798_200_000u64; // 2026-12-25T12:00:00Z
        let payload = build_aws_msk_iam_payload(
            "B-1.DemoCluster.c2.kafka.us-east-1.amazonaws.com:9098",
            "us-east-1",
            &creds_no_tok,
            now,
            "",
        )
        .unwrap();

        let mut fields = HashMap::new();
        assert!(mini_json::for_each_object_field(
            payload.as_bytes(),
            |k, v| {
                fields.insert(k.to_owned(), mini_json::value_as_string(v));
            }
        ));
        assert_eq!(
            fields.get("version").map(String::as_str),
            Some("2020_10_22")
        );
        assert_eq!(
            fields.get("host").map(String::as_str),
            Some("b-1.democluster.c2.kafka.us-east-1.amazonaws.com")
        );
        assert_eq!(
            fields.get("user-agent").map(String::as_str),
            Some(format!("hallow/{}", crate::VERSION).as_str())
        );
        assert_eq!(
            fields.get("action").map(String::as_str),
            Some("kafka-cluster:Connect")
        );
        assert_eq!(
            fields.get("x-amz-algorithm").map(String::as_str),
            Some("AWS4-HMAC-SHA256")
        );
        assert_eq!(
            fields.get("x-amz-credential").map(String::as_str),
            Some("AKIAIOSFODNN7EXAMPLE/20261225/us-east-1/kafka-cluster/aws4_request")
        );
        assert_eq!(
            fields.get("x-amz-date").map(String::as_str),
            Some("20261225T120000Z")
        );
        assert_eq!(
            fields.get("x-amz-signedheaders").map(String::as_str),
            Some("host")
        );
        assert_eq!(fields.get("x-amz-expires").map(String::as_str), Some("900"));
        assert!(!fields.contains_key("x-amz-security-token"));

        // Independently recompute canonical SigV4 signature
        let expected_canonical = concat!(
            "GET\n/\n",
            "Action=kafka-cluster%3AConnect",
            "&X-Amz-Algorithm=AWS4-HMAC-SHA256",
            "&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20261225%2Fus-east-1%2Fkafka-cluster%2Faws4_request",
            "&X-Amz-Date=20261225T120000Z",
            "&X-Amz-Expires=900",
            "&X-Amz-SignedHeaders=host\n",
            "host:b-1.democluster.c2.kafka.us-east-1.amazonaws.com\n\n",
            "host\n",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let expected_canon_hash =
            hex_lower(digest::digest(&digest::SHA256, expected_canonical.as_bytes()).as_ref());
        let expected_sts = format!(
            "AWS4-HMAC-SHA256\n20261225T120000Z\n20261225/us-east-1/kafka-cluster/aws4_request\n{expected_canon_hash}"
        );
        let k_date = hmac_sha256(b"AWS4wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", b"20261225");
        let k_reg = hmac_sha256(&k_date, b"us-east-1");
        let k_svc = hmac_sha256(&k_reg, b"kafka-cluster");
        let k_sign = hmac_sha256(&k_svc, b"aws4_request");
        let expected_sig = hex_lower(&hmac_sha256(&k_sign, expected_sts.as_bytes()));
        assert_eq!(
            fields.get("x-amz-signature").map(String::as_str),
            Some(expected_sig.as_str())
        );

        // With session token (verifies X-Amz-Security-Token sorted BEFORE X-Amz-SignedHeaders)
        let creds_with_tok = AwsCredentials {
            session_token: Some("FwoGZXIvYXdz/E+==token".to_owned()),
            ..creds_no_tok.clone()
        };
        let payload_tok = build_aws_msk_iam_payload(
            "b-1.democluster.c2.kafka.us-east-1.amazonaws.com:9098",
            "us-east-1",
            &creds_with_tok,
            now,
            "hallow/0.26.0",
        )
        .unwrap();
        let mut fields_tok = HashMap::new();
        assert!(mini_json::for_each_object_field(
            payload_tok.as_bytes(),
            |k, v| {
                fields_tok.insert(k.to_owned(), mini_json::value_as_string(v));
            }
        ));
        assert_eq!(
            fields_tok.get("x-amz-security-token").map(String::as_str),
            Some("FwoGZXIvYXdz/E+==token")
        );
        assert_eq!(
            fields_tok.get("user-agent").map(String::as_str),
            Some("hallow/0.26.0")
        );
        let expected_canonical_tok = concat!(
            "GET\n/\n",
            "Action=kafka-cluster%3AConnect",
            "&X-Amz-Algorithm=AWS4-HMAC-SHA256",
            "&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20261225%2Fus-east-1%2Fkafka-cluster%2Faws4_request",
            "&X-Amz-Date=20261225T120000Z",
            "&X-Amz-Expires=900",
            "&X-Amz-Security-Token=FwoGZXIvYXdz%2FE%2B%3D%3Dtoken",
            "&X-Amz-SignedHeaders=host\n",
            "host:b-1.democluster.c2.kafka.us-east-1.amazonaws.com\n\n",
            "host\n",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let tok_canon_hash =
            hex_lower(digest::digest(&digest::SHA256, expected_canonical_tok.as_bytes()).as_ref());
        let tok_sts = format!(
            "AWS4-HMAC-SHA256\n20261225T120000Z\n20261225/us-east-1/kafka-cluster/aws4_request\n{tok_canon_hash}"
        );
        let expected_tok_sig = hex_lower(&hmac_sha256(&k_sign, tok_sts.as_bytes()));
        assert_eq!(
            fields_tok.get("x-amz-signature").map(String::as_str),
            Some(expected_tok_sig.as_str())
        );

        // Negative validation cases
        assert!(build_aws_msk_iam_payload("", "us-east-1", &creds_no_tok, now, "ua").is_err());
        assert!(build_aws_msk_iam_payload("host:9098", "", &creds_no_tok, now, "ua").is_err());
        assert!(
            build_aws_msk_iam_payload("host:9098", "us east", &creds_no_tok, now, "ua").is_err()
        );
        let empty_creds = AwsCredentials {
            access_key_id: String::new(),
            secret_access_key: String::new(),
            session_token: None,
            region: None,
            expires_at_epoch_secs: None,
        };
        assert!(
            build_aws_msk_iam_payload("host:9098", "us-east-1", &empty_creds, now, "ua").is_err()
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn live_aws_msk_iam_broker_env_sts_assume_role_and_errors() {
        use hyper::server::conn::http1;
        use hyper::service::service_fn;
        use hyper_util::rt::TokioIo;
        use std::convert::Infallible;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        // 1. Mock AWS STS AssumeRole XML server
        let sts_hits = Arc::new(AtomicUsize::new(0));
        let sts_hits_srv = Arc::clone(&sts_hits);
        let sts_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sts_addr = sts_listener.local_addr().unwrap();
        let sts_srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = sts_listener.accept().await else {
                    break;
                };
                let hits = Arc::clone(&sts_hits_srv);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                        let hits = Arc::clone(&hits);
                        async move {
                            let body = req
                                .into_body()
                                .collect()
                                .await
                                .map(http_body_util::Collected::to_bytes)
                                .unwrap_or_default();
                            let form = String::from_utf8_lossy(&body);
                            assert!(form.contains("Action=AssumeRole"));
                            hits.fetch_add(1, Ordering::SeqCst);
                            let xml = if form.contains("fail-role") {
                                return Ok::<_, Infallible>(
                                    http::Response::builder()
                                        .status(403)
                                        .body(Full::new(Bytes::from_static(b"<Error/>")))
                                        .unwrap(),
                                );
                            } else {
                                concat!(
                                    "<AssumeRoleResponse><AssumeRoleResult><Credentials>",
                                    "<AccessKeyId>ASIAASSUMEDKEY123</AccessKeyId>",
                                    "<SecretAccessKey>assumedSecretKey456</SecretAccessKey>",
                                    "<SessionToken>assumedSessionTok789</SessionToken>",
                                    "<Expiration>2026-12-25T13:00:00Z</Expiration>",
                                    "</Credentials></AssumeRoleResult></AssumeRoleResponse>"
                                )
                            };
                            Ok::<_, Infallible>(
                                http::Response::builder()
                                    .status(200)
                                    .body(Full::new(Bytes::from_static(xml.as_bytes())))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        // 2. Mock Kafka broker validating SaslHandshake v1 ("AWS_MSK_IAM") + SaslAuthenticate v1 JSON
        let kafka_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let kafka_addr = kafka_listener.local_addr().unwrap();
        let broker =
            tokio::spawn(async move {
                let mut hs = Vec::new();
                hs.extend_from_slice(&0i16.to_be_bytes());
                hs.extend_from_slice(&1i32.to_be_bytes());
                push_kafka_str(&mut hs, "AWS_MSK_IAM");

                // Handle 3 connections: (1) env creds, (2) STS AssumeRole, (3) STS cache hit
                for conn_idx in 0..3u8 {
                    let (mut sock, _) = kafka_listener.accept().await.unwrap();
                    let (k, v, corr, body) = read_kafka_frame(&mut sock).await.unwrap();
                    assert_eq!((k, v), (17, 1));
                    let mlen = usize::try_from(i16::from_be_bytes([body[0], body[1]])).unwrap();
                    assert_eq!(&body[2..2 + mlen], b"AWS_MSK_IAM");
                    write_kafka_resp(&mut sock, corr, &hs).await;

                    let (k, v, corr, body) = read_kafka_frame(&mut sock).await.unwrap();
                    assert_eq!((k, v), (36, 1));
                    let payload = extract_kafka_auth_bytes(&body);
                    let mut fields = HashMap::new();
                    assert!(mini_json::for_each_object_field(&payload, |key, val| {
                        fields.insert(key.to_owned(), mini_json::value_as_string(val));
                    }));
                    assert_eq!(
                        fields.get("version").map(String::as_str),
                        Some("2020_10_22")
                    );
                    assert_eq!(
                        fields.get("action").map(String::as_str),
                        Some("kafka-cluster:Connect")
                    );
                    assert_eq!(
                        fields.get("x-amz-signedheaders").map(String::as_str),
                        Some("host")
                    );
                    assert_eq!(fields.get("x-amz-expires").map(String::as_str), Some("900"));
                    if conn_idx == 0 {
                        assert_eq!(
                            fields.get("host").map(String::as_str),
                            Some("b-1.msk.us-west-2.amazonaws.com")
                        );
                        assert!(fields.get("x-amz-credential").unwrap().starts_with(
                            "AKIABASEKEY/20261225/us-west-2/kafka-cluster/aws4_request"
                        ));
                        assert!(!fields.contains_key("x-amz-security-token"));
                    } else {
                        assert_eq!(
                            fields.get("x-amz-security-token").map(String::as_str),
                            Some("assumedSessionTok789")
                        );
                        assert!(fields.get("x-amz-credential").unwrap().starts_with(
                            "ASIAASSUMEDKEY123/20261225/eu-central-1/kafka-cluster/aws4_request"
                        ));
                    }
                    write_kafka_resp(
                        &mut sock,
                        corr,
                        &build_sasl_auth_v1_resp(0, None, b"", 900_000),
                    )
                    .await;
                }
            });

        let oauth_cache = OAuthBearerTokenCache::new();
        let aws_endpoints = AwsAuthEndpoints {
            sts_endpoint_template: format!("http://{sts_addr}/"),
            imds_base_url: "http://127.0.0.1:1".to_owned(),
            ecs_base_url: "http://127.0.0.1:1".to_owned(),
            request_timeout: Duration::from_secs(2),
        };
        let aws_provider = AwsCredentialProvider::with_endpoints(aws_endpoints.clone());
        let role_cache = AwsRoleCredCache::default();
        let now = 1_798_200_000u64; // 2026-12-25T12:00:00Z

        let providers = AwsMskAuthProviders {
            oauth_cache: &oauth_cache,
            aws_provider: &aws_provider,
            aws_endpoints: &aws_endpoints,
            role_cache: &role_cache,
            now_epoch_secs: now,
            env_fn: |k: &str| match k {
                "AWS_ACCESS_KEY_ID" => Some("AKIABASEKEY".to_owned()),
                "AWS_SECRET_ACCESS_KEY" => Some("baseSecretKey".to_owned()),
                "AWS_REGION" => Some("us-west-2".to_owned()),
                "AWS_EC2_METADATA_DISABLED" => Some("true".to_owned()),
                _ => None,
            },
        };

        // Conn 1: Env creds + AWS_REGION fallback (no explicit aws_region, no role)
        let cfg1 = KafkaSaslConfig {
            mechanism: SaslMechanism::AwsMskIam,
            broker_host: "B-1.MSK.US-WEST-2.amazonaws.com:9098".to_owned(),
            ..KafkaSaslConfig::default()
        };
        let mut s1 = TcpStream::connect(kafka_addr).await.unwrap();
        let mut corr1 = 0;
        authenticate_kafka_sasl_with_providers(
            &mut s1,
            "hallow-msk",
            &cfg1,
            &mut corr1,
            &providers,
        )
        .await
        .unwrap();
        assert_eq!(corr1, 2);

        // Conn 2 & 3: Explicit aws_region + aws_role_arn -> STS called once, 2nd call hits cache!
        let cfg2 = KafkaSaslConfig {
            mechanism: SaslMechanism::AwsMskIam,
            broker_host: "b-2.msk.eu-central-1.amazonaws.com:9098".to_owned(),
            aws_region: Some("eu-central-1".to_owned()),
            aws_role_arn: Some("arn:aws:iam::123456789012:role/msk-client".to_owned()),
            ..KafkaSaslConfig::default()
        };
        for _ in 0..2 {
            let mut s = TcpStream::connect(kafka_addr).await.unwrap();
            let mut corr = 0;
            authenticate_kafka_sasl_with_providers(
                &mut s,
                "hallow-msk",
                &cfg2,
                &mut corr,
                &providers,
            )
            .await
            .unwrap();
            assert_eq!(corr, 2);
        }
        assert_eq!(sts_hits.load(Ordering::SeqCst), 1);

        // Negative cases: missing AWS credentials, missing region, STS AssumeRole 403
        let no_creds_provider = AwsCredentialProvider::with_endpoints(aws_endpoints.clone());
        let no_creds_providers = AwsMskAuthProviders {
            oauth_cache: &oauth_cache,
            aws_provider: &no_creds_provider,
            aws_endpoints: &aws_endpoints,
            role_cache: &role_cache,
            now_epoch_secs: now,
            env_fn: |k: &str| {
                if k == "AWS_EC2_METADATA_DISABLED" {
                    Some("true".to_owned())
                } else {
                    None
                }
            },
        };
        let mut dummy_corr = 0;
        let err_no_creds = authenticate_kafka_sasl_with_providers(
            &mut s1,
            "c",
            &cfg1,
            &mut dummy_corr,
            &no_creds_providers,
        )
        .await
        .unwrap_err();
        assert_eq!(err_no_creds.kind(), io::ErrorKind::PermissionDenied);

        let no_reg_provider = AwsCredentialProvider::with_endpoints(aws_endpoints.clone());
        let no_reg_providers = AwsMskAuthProviders {
            oauth_cache: &oauth_cache,
            aws_provider: &no_reg_provider,
            aws_endpoints: &aws_endpoints,
            role_cache: &role_cache,
            now_epoch_secs: now,
            env_fn: |k: &str| match k {
                "AWS_ACCESS_KEY_ID" => Some("AKIAONLY".to_owned()),
                "AWS_SECRET_ACCESS_KEY" => Some("secretOnly".to_owned()),
                "AWS_EC2_METADATA_DISABLED" => Some("true".to_owned()),
                _ => None,
            },
        };
        let err_no_reg = authenticate_kafka_sasl_with_providers(
            &mut s1,
            "c",
            &cfg1,
            &mut dummy_corr,
            &no_reg_providers,
        )
        .await
        .unwrap_err();
        assert_eq!(err_no_reg.kind(), io::ErrorKind::InvalidInput);

        let fail_role_cfg = KafkaSaslConfig {
            aws_role_arn: Some("arn:aws:iam::123456789012:role/fail-role".to_owned()),
            ..cfg2
        };
        let err_sts = authenticate_kafka_sasl_with_providers(
            &mut s1,
            "c",
            &fail_role_cfg,
            &mut dummy_corr,
            &providers,
        )
        .await
        .unwrap_err();
        assert_eq!(err_sts.kind(), io::ErrorKind::PermissionDenied);

        broker.await.unwrap();
        sts_srv.abort();
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn oauth_cache_uses_per_entry_locks_without_blocking_other_clusters() {
        use hyper::server::conn::http1;
        use hyper::service::service_fn;
        use hyper_util::rt::TokioIo;
        use std::convert::Infallible;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::sync::Notify;

        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let hits_a = Arc::new(AtomicUsize::new(0));
        let hits_b = Arc::new(AtomicUsize::new(0));
        let hits_c = Arc::new(AtomicUsize::new(0));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let (ent_s, rel_s) = (Arc::clone(&entered), Arc::clone(&release));
        let (first_hits, second_hits, third_hits) = (
            Arc::clone(&hits_a),
            Arc::clone(&hits_b),
            Arc::clone(&hits_c),
        );
        let srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let (ent, rel) = (Arc::clone(&ent_s), Arc::clone(&rel_s));
                let (ha, hb, hc) = (
                    Arc::clone(&first_hits),
                    Arc::clone(&second_hits),
                    Arc::clone(&third_hits),
                );
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                        let (ent, rel) = (Arc::clone(&ent), Arc::clone(&rel));
                        let (ha, hb, hc) = (Arc::clone(&ha), Arc::clone(&hb), Arc::clone(&hc));
                        async move {
                            let path = req.uri().path().to_owned();
                            let _ = req.into_body().collect().await;
                            let body = match path.as_str() {
                                "/idp-a" => {
                                    let n = ha.fetch_add(1, Ordering::SeqCst) + 1;
                                    ent.notify_one();
                                    rel.notified().await;
                                    format!(
                                        "{{\"access_token\":\"tok-a-{n}\",\"expires_in\":3600}}"
                                    )
                                }
                                "/idp-b" => {
                                    let n = hb.fetch_add(1, Ordering::SeqCst) + 1;
                                    format!(
                                        "{{\"access_token\":\"tok-b-{n}\",\"expires_in\":3600}}"
                                    )
                                }
                                _ => {
                                    let n = hc.fetch_add(1, Ordering::SeqCst) + 1;
                                    format!(
                                        "{{\"access_token\":\"tok-c-{n}\",\"expires_in\":3600}}"
                                    )
                                }
                            };
                            Ok::<_, Infallible>(
                                http::Response::builder()
                                    .status(200)
                                    .body(Full::new(Bytes::from(body)))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let cli = build_http_client(&ClientTlsConfig::default(), false).unwrap();
        let cache = Arc::new(OAuthBearerTokenCache::new());
        let url_a = format!("http://{addr}/idp-a");
        let url_b = format!("http://{addr}/idp-b");
        let url_c = format!("http://{addr}/idp-c");

        // Pre-populate cluster B so it has a fresh cached token.
        let tok_b0 = cache
            .get_or_fetch_client_credentials(&cli, &url_b, "cid-b", "sec-b", None, 1_000)
            .await
            .unwrap();
        assert_eq!(tok_b0, "tok-b-1");

        // Start two concurrent fetches for cluster A; the first pauses inside HTTP I/O.
        let (c1, cli1, ua1) = (Arc::clone(&cache), cli.clone(), url_a.clone());
        let t1 = tokio::spawn(async move {
            c1.get_or_fetch_client_credentials(&cli1, &ua1, "cid-a", "sec-a", None, 1_000)
                .await
        });
        entered.notified().await;

        let (c2, cli2, ua2) = (Arc::clone(&cache), cli.clone(), url_a.clone());
        let t2 = tokio::spawn(async move {
            c2.get_or_fetch_client_credentials(&cli2, &ua2, "cid-a", "sec-a", None, 1_000)
                .await
        });
        tokio::task::yield_now().await;

        // While cluster A is stalled in HTTP I/O, both a cached read for cluster B and a fresh
        // fetch for cluster C must complete immediately without blocking.
        let tok_b1 = tokio::time::timeout(
            Duration::from_secs(1),
            cache.get_or_fetch_client_credentials(&cli, &url_b, "cid-b", "sec-b", None, 1_000),
        )
        .await
        .expect("cluster B cache hit blocked on cluster A token fetch")
        .unwrap();
        assert_eq!(tok_b1, "tok-b-1");

        let third_token = tokio::time::timeout(
            Duration::from_secs(1),
            cache.get_or_fetch_client_credentials(&cli, &url_c, "cid-c", "sec-c", None, 1_000),
        )
        .await
        .expect("cluster C fresh fetch blocked on cluster A token fetch")
        .unwrap();
        assert_eq!(third_token, "tok-c-1");

        release.notify_one();
        assert_eq!(t1.await.unwrap().unwrap(), "tok-a-1");
        assert_eq!(t2.await.unwrap().unwrap(), "tok-a-1");
        assert_eq!(hits_a.load(Ordering::SeqCst), 1);
        assert_eq!(hits_b.load(Ordering::SeqCst), 1);
        assert_eq!(hits_c.load(Ordering::SeqCst), 1);

        srv.abort();
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn oauthbearer_invalidates_cached_token_on_broker_rejection() {
        use hyper::server::conn::http1;
        use hyper::service::service_fn;
        use hyper_util::rt::TokioIo;
        use std::convert::Infallible;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let token_hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&token_hits);
        let oauth_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let oauth_addr = oauth_listener.local_addr().unwrap();
        let oauth_srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = oauth_listener.accept().await else {
                    break;
                };
                let hits = Arc::clone(&hits_srv);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                        let hits = Arc::clone(&hits);
                        async move {
                            let _ = req.into_body().collect().await;
                            let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
                            let body = format!(
                                "{{\"access_token\":\"revoked-flow-{n}\",\"expires_in\":3600}}"
                            );
                            Ok::<_, Infallible>(
                                http::Response::builder()
                                    .status(200)
                                    .body(Full::new(Bytes::from(body)))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let kafka_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let kafka_addr = kafka_listener.local_addr().unwrap();
        let broker = tokio::spawn(async move {
            let mut hs = Vec::new();
            hs.extend_from_slice(&0i16.to_be_bytes());
            hs.extend_from_slice(&1i32.to_be_bytes());
            push_kafka_str(&mut hs, "OAUTHBEARER");

            // Conn 1: broker rejects token 1 with non-zero error_code (58).
            let (mut s1, _) = kafka_listener.accept().await.unwrap();
            let (_, _, corr, _) = read_kafka_frame(&mut s1).await.unwrap();
            write_kafka_resp(&mut s1, corr, &hs).await;
            let (_, _, corr, body) = read_kafka_frame(&mut s1).await.unwrap();
            assert_eq!(
                extract_kafka_auth_bytes(&body),
                b"n,,\x01auth=Bearer revoked-flow-1\x01\x01"
            );
            write_kafka_resp(
                &mut s1,
                corr,
                &build_sasl_auth_v1_resp(58, Some("token revoked"), b"", 0),
            )
            .await;

            // Conn 2: client must fetch token 2; broker rejects it via RFC 7628 JSON challenge.
            let (mut s2, _) = kafka_listener.accept().await.unwrap();
            let (_, _, corr, _) = read_kafka_frame(&mut s2).await.unwrap();
            write_kafka_resp(&mut s2, corr, &hs).await;
            let (_, _, corr, body) = read_kafka_frame(&mut s2).await.unwrap();
            assert_eq!(
                extract_kafka_auth_bytes(&body),
                b"n,,\x01auth=Bearer revoked-flow-2\x01\x01"
            );
            write_kafka_resp(
                &mut s2,
                corr,
                &build_sasl_auth_v1_resp(0, None, br#"{"status":"invalid_token"}"#, 0),
            )
            .await;
            let (_, _, corr, ack) = read_kafka_frame(&mut s2).await.unwrap();
            assert_eq!(extract_kafka_auth_bytes(&ack), b"\x01");
            write_kafka_resp(
                &mut s2,
                corr,
                &build_sasl_auth_v1_resp(58, Some("invalid_token"), b"", 0),
            )
            .await;

            // Conn 3 & 4: client fetches token 3 once, broker accepts, and Conn 4 reuses token 3.
            for _ in 0..2 {
                let (mut s, _) = kafka_listener.accept().await.unwrap();
                let (_, _, corr, _) = read_kafka_frame(&mut s).await.unwrap();
                write_kafka_resp(&mut s, corr, &hs).await;
                let (_, _, corr, body) = read_kafka_frame(&mut s).await.unwrap();
                assert_eq!(
                    extract_kafka_auth_bytes(&body),
                    b"n,,\x01auth=Bearer revoked-flow-3\x01\x01"
                );
                write_kafka_resp(
                    &mut s,
                    corr,
                    &build_sasl_auth_v1_resp(0, None, b"", 3_600_000),
                )
                .await;
            }
        });

        let cache = OAuthBearerTokenCache::new();
        let aws_provider = AwsCredentialProvider::new();
        let aws_endpoints = AwsAuthEndpoints::default();
        let role_cache = AwsRoleCredCache::default();
        let providers = AwsMskAuthProviders {
            oauth_cache: &cache,
            aws_provider: &aws_provider,
            aws_endpoints: &aws_endpoints,
            role_cache: &role_cache,
            now_epoch_secs: 10_000,
            env_fn: |_: &str| None,
        };
        let cfg = KafkaSaslConfig {
            mechanism: SaslMechanism::OAuthBearer,
            oauth_token_url: Some(format!("http://{oauth_addr}/token")),
            oauth_client_id: Some("cid".to_owned()),
            oauth_client_secret: Some("sec".to_owned()),
            ..KafkaSaslConfig::default()
        };

        // 1: non-zero error_code invalidates cached token 1.
        let mut s1 = TcpStream::connect(kafka_addr).await.unwrap();
        let mut c1 = 0;
        let e1 = authenticate_kafka_sasl_with_providers(&mut s1, "cli", &cfg, &mut c1, &providers)
            .await
            .unwrap_err();
        assert_eq!(e1.kind(), io::ErrorKind::PermissionDenied);

        // 2: RFC 7628 challenge invalidates cached token 2.
        let mut s2 = TcpStream::connect(kafka_addr).await.unwrap();
        let mut c2 = 0;
        let e2 = authenticate_kafka_sasl_with_providers(&mut s2, "cli", &cfg, &mut c2, &providers)
            .await
            .unwrap_err();
        assert_eq!(e2.kind(), io::ErrorKind::PermissionDenied);
        assert!(e2.to_string().contains("invalid_token"));

        // 3 & 4: fresh token 3 succeeds and stays cached for Conn 4.
        for _ in 0..2 {
            let mut s = TcpStream::connect(kafka_addr).await.unwrap();
            let mut c = 0;
            authenticate_kafka_sasl_with_providers(&mut s, "cli", &cfg, &mut c, &providers)
                .await
                .unwrap();
        }
        assert_eq!(token_hits.load(Ordering::SeqCst), 3);

        // Stale rejection for an older token must not evict the newer cached token 3.
        let key = oauth_cache_key(&format!("http://{oauth_addr}/token"), "cid", "sec", None);
        cache.invalidate_if_matches(&key, "revoked-flow-1").await;
        let cli = build_http_client(&ClientTlsConfig::default(), false).unwrap();
        let still_tok3 = cache
            .get_or_fetch_client_credentials(
                &cli,
                &format!("http://{oauth_addr}/token"),
                "cid",
                "sec",
                None,
                10_000,
            )
            .await
            .unwrap();
        assert_eq!(still_tok3, "revoked-flow-3");
        assert_eq!(token_hits.load(Ordering::SeqCst), 3);

        broker.await.unwrap();
        oauth_srv.abort();
    }
}
