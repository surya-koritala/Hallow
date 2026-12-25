//! Pure-Rust Kafka SASL authentication (`PLAIN`, `SCRAM-SHA-256`, `SCRAM-SHA-512` per RFC 5802/7677)
//! using `ring` (`#![forbid(unsafe_code)]`, 0 C deps).
//!
//! Shared by both the native Kafka producer (`destinations::wire_sinks`) and the native
//! Kafka consumer (`sources::streaming`).

use crate::sources::constant_time_eq;
use ring::rand::{SecureRandom, SystemRandom};
use ring::{digest, hmac, pbkdf2};
use std::io;
use std::num::NonZeroU32;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const MIN_SCRAM_ITERATIONS: u32 = 4_096;
const MAX_SCRAM_ITERATIONS: u32 = 1_000_000;
const NONCE_RANDOM_BYTES: usize = 24;
const MAX_KAFKA_AUTH_FRAME: usize = 1024 * 1024;
const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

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
}

impl SaslMechanism {
    /// Parse a configured SASL mechanism name (case-insensitive).
    ///
    /// Accepts `""` / `"PLAIN"`, `"SCRAM-SHA-256"` / `"scram256"`, and
    /// `"SCRAM-SHA-512"` / `"scram512"`.
    ///
    /// # Errors
    ///
    /// Returns an error string when `raw` names an unsupported mechanism.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "plain" => Ok(Self::Plain),
            "scram-sha-256" | "scram256" => Ok(Self::ScramSha256),
            "scram-sha-512" | "scram512" => Ok(Self::ScramSha512),
            other => Err(format!(
                "unsupported Kafka SASL mechanism '{other}' (expected PLAIN, SCRAM-SHA-256, or SCRAM-SHA-512)"
            )),
        }
    }

    /// Return the canonical Kafka wire mechanism identifier sent in `SaslHandshake v1`.
    pub const fn as_kafka_name(self) -> &'static str {
        match self {
            Self::Plain => "PLAIN",
            Self::ScramSha256 => "SCRAM-SHA-256",
            Self::ScramSha512 => "SCRAM-SHA-512",
        }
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
        SaslMechanism::ScramSha256 | SaslMechanism::Plain => (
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

/// Authenticate a Kafka TCP/TLS connection via `SaslHandshake v1` and `SaslAuthenticate v0`
/// using `PLAIN`, `SCRAM-SHA-256`, or `SCRAM-SHA-512`.
///
/// Advances `corr_id` before each RPC sent on `stream` (2 increments for `PLAIN`,
/// 3 increments for SCRAM).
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
    // Step 1: SaslHandshake v1 (API key = 17, version = 1)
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

    // Step 2: SaslAuthenticate v0 (API key = 36, version = 0)
    match mechanism {
        SaslMechanism::Plain => {
            let mut token = Vec::with_capacity(username.len() + password.len() + 2);
            token.push(0);
            token.extend_from_slice(username.as_bytes());
            token.push(0);
            token.extend_from_slice(password.as_bytes());
            let mut auth_body = Vec::with_capacity(4 + token.len());
            push_kafka_bytes(&mut auth_body, &token);
            *corr_id = corr_id.wrapping_add(1);
            let resp = kafka_auth_rpc(stream, 36, 0, *corr_id, client_id, &auth_body).await?;
            let _ = parse_sasl_authenticate_response(&resp)?;
            Ok(())
        }
        SaslMechanism::ScramSha256 | SaslMechanism::ScramSha512 => {
            authenticate_kafka_scram(stream, client_id, mechanism, username, password, corr_id)
                .await
        }
    }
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
        for bad in ["GSSAPI", "OAUTHBEARER", "SCRAM-SHA-1", "md5"] {
            assert!(SaslMechanism::parse(bad).is_err());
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
}
