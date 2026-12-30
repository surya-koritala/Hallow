// SPDX-License-Identifier: LicenseRef-Hallow-Enterprise
//! Passkeys (`WebAuthn`) verified in pure Rust with `ring`.
//!
//! Only discoverable credentials (`residentKey = required`) with user verification
//! (`userVerification = required`) and `attestation = "none"` are used.

use crate::control::{base64url_decode, base64url_encode};
use crate::enterprise::accounts::sha256_hex;
use crate::enterprise::auth::encode_rsa_pkcs1_der;
use crate::sources::unix_now_ns;
use http::header::HOST;
use http::{HeaderMap, Uri};
use ring::digest;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;

/// Maximum number of passkeys stored for one person.
pub const MAX_PASSKEYS_PER_USER: usize = 10;
/// `COSE` algorithm identifier for `ES256` (ECDSA P-256 + SHA-256).
pub const ALG_ES256: i32 = -7;
/// `COSE` algorithm identifier for `EdDSA` (`Ed25519`).
pub const ALG_EDDSA: i32 = -8;
/// `COSE` algorithm identifier for `RS256` (`RSASSA-PKCS1-v1_5` + SHA-256).
pub const ALG_RS256: i32 = -257;

const CHALLENGE_TTL_MS: u64 = 5 * 60 * 1_000;
const CHALLENGE_TTL_NS: u64 = CHALLENGE_TTL_MS * 1_000_000;
const MAX_PENDING_CHALLENGES: usize = 4_096;
/// From one address, so that nobody can push out the challenges of others.
const MAX_PENDING_FROM_ONE: usize = 256;
const MAX_CLIENT_DATA_BYTES: usize = 4 * 1024;
const MAX_CBOR_BYTES: usize = 16 * 1024;
const MAX_CBOR_DEPTH: usize = 8;
const MAX_CBOR_ITEMS: usize = 256;
const MAX_CREDENTIAL_ID_BYTES: usize = 1_023;
const MAX_SIGNATURE_BYTES: usize = 1_024;
const MAX_USER_HANDLE_BYTES: usize = 64;
const MAX_PASSKEY_NAME_CHARS: usize = 64;
const MIN_RSA_MODULUS_BYTES: usize = 256;
const MAX_RSA_MODULUS_BYTES: usize = 1_024;

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_AT: u8 = 0x40;
const FLAG_ED: u8 = 0x80;

const LOCK_POISONED: &str = "passkey challenge lock poisoned";

/// One passkey stored for a person in `accounts.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Passkey {
    pub id: String,
    pub name: String,
    /// `Base64url`-encoded `WebAuthn` credential ID.
    pub credential_id: String,
    /// `COSE` algorithm (`-7` `ES256`, `-8` `EdDSA`, `-257` `RS256`).
    pub alg: i32,
    /// `Base64url`-encoded public key bytes in the form `ring` checks.
    pub public_key: String,
    /// Last accepted signature counter (`0` means the authenticator does not count).
    pub sign_count: u32,
    pub created_ns: u64,
    pub last_used_ns: u64,
}

impl Passkey {
    /// Summary for the console, without the credential ID or public key.
    pub fn json(&self) -> Value {
        json!({
            "id": self.id,
            "name": self.name,
            "created_ns": self.created_ns,
            "last_used_ns": self.last_used_ns,
        })
    }
}

/// Relying Party host and origin that passkeys are bound to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rp {
    pub id: String,
    pub origin: String,
}

impl Rp {
    /// Determine the Relying Party from `[auth] public_url`, or else the `Host` header.
    ///
    /// Only HTTPS domains and `localhost` are allowed.
    ///
    /// # Errors
    /// Returns a plain-English reason if the address cannot be used for passkeys.
    pub fn from_request(
        public_url: &str,
        headers: &HeaderMap,
        uri: &Uri,
        https: bool,
    ) -> Result<Self, String> {
        let configured = public_url.trim().trim_end_matches('/');
        if !configured.is_empty() {
            return Self::from_public_url(configured);
        }
        let mut host_values = headers.get_all(HOST).iter();
        let first = host_values.next();
        if host_values.next().is_some() {
            return Err("This request sent more than one Host header.".to_owned());
        }
        let host_hdr = first
            .and_then(|v| v.to_str().ok())
            .or_else(|| uri.authority().map(http::uri::Authority::as_str))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                "Cannot tell this server's address. Open Hallow via HTTPS or localhost, or set \
                 [auth] public_url."
                    .to_owned()
            })?;
        let scheme = if https { "https" } else { "http" };
        Self::from_parts(scheme, host_hdr)
    }

    /// Parse a Relying Party from a configured `public_url`.
    ///
    /// # Errors
    /// Returns a plain-English reason if the URL is not HTTPS or `localhost`.
    pub fn from_public_url(public_url: &str) -> Result<Self, String> {
        let trimmed = public_url.trim().trim_end_matches('/');
        let (scheme, rest) = if let Some(rest) = trimmed.strip_prefix("https://") {
            ("https", rest)
        } else if let Some(rest) = trimmed.strip_prefix("http://") {
            ("http", rest)
        } else {
            return Err("Passkeys need an https:// address or localhost.".to_owned());
        };
        if rest.contains(['/', '?', '#', '@']) {
            return Err(
                "Passkeys need a plain server address in [auth] public_url, without a path."
                    .to_owned(),
            );
        }
        Self::from_parts(scheme, rest)
    }

    fn from_parts(scheme: &str, authority: &str) -> Result<Self, String> {
        if authority.is_empty()
            || authority.contains(['/', '?', '#', '@', '\\'])
            || authority.bytes().any(|b| b <= b' ' || b >= 0x7f)
        {
            return Err("This server address is not valid for passkeys.".to_owned());
        }
        if authority.starts_with('[') {
            return Err("Passkeys need a domain name or localhost, not an IP address.".to_owned());
        }
        let (raw_host, port) = match authority.split_once(':') {
            Some((h, p)) => {
                if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                    return Err("This server address has an invalid port.".to_owned());
                }
                let parsed: u16 = p
                    .parse()
                    .map_err(|_| "This server address has an invalid port.".to_owned())?;
                if parsed == 0 {
                    return Err("This server address has an invalid port.".to_owned());
                }
                (h, Some(parsed))
            }
            None => (authority, None),
        };
        let host = raw_host.to_ascii_lowercase();
        if !is_valid_domain(&host) {
            return Err(
                "Passkeys need a domain name (over HTTPS) or localhost, not an IP address."
                    .to_owned(),
            );
        }
        let is_localhost = host == "localhost" || host.ends_with(".localhost");
        if scheme != "https" && !is_localhost {
            return Err(
                "Passkeys only work over HTTPS or localhost. Open Hallow over HTTPS, or sign in \
                 with a password."
                    .to_owned(),
            );
        }
        let default_port =
            (scheme == "https" && port == Some(443)) || (scheme == "http" && port == Some(80));
        let origin = match port {
            Some(p) if !default_port => format!("{scheme}://{host}:{p}"),
            _ => format!("{scheme}://{host}"),
        };
        Ok(Self { id: host, origin })
    }
}

fn is_valid_domain(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.parse::<IpAddr>().is_ok() {
        return false;
    }
    let mut last_label = "";
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let bytes = label.as_bytes();
        let valid_edge = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        if !valid_edge(bytes[0])
            || !valid_edge(bytes[bytes.len() - 1])
            || !bytes
                .iter()
                .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return false;
        }
        last_label = label;
    }
    last_label.bytes().any(|b| b.is_ascii_alphabetic())
}

/// Registration payload sent by the browser after `navigator.credentials.create`.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RegisterResponse {
    pub name: String,
    pub id: String,
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: String,
    #[serde(rename = "attestationObject")]
    pub attestation_object: String,
}

/// Sign-in payload sent by the browser after `navigator.credentials.get`.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LoginResponse {
    pub id: String,
    #[serde(rename = "clientDataJSON")]
    pub client_data_json: String,
    #[serde(rename = "authenticatorData")]
    pub authenticator_data: String,
    pub signature: String,
    #[serde(rename = "userHandle")]
    pub user_handle: String,
}

/// Checked credential ready to store in `accounts.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRegistration {
    pub name: String,
    pub credential_id: String,
    pub alg: i32,
    pub public_key: String,
    pub sign_count: u32,
}

/// Checked passkey sign-in result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedLogin {
    pub user: String,
    pub credential_id: String,
    pub sign_count: u32,
}

#[derive(Debug, Clone)]
enum ChallengeKind {
    Register { user: String },
    SignIn,
}

#[derive(Debug, Clone)]
struct PendingChallenge {
    kind: ChallengeKind,
    rp: Rp,
    from: IpAddr,
    until_ns: u64,
}

/// In-memory one-time `WebAuthn` challenges, bounded in size and valid for 5 minutes.
#[derive(Debug, Default)]
pub struct Challenges {
    pending: Mutex<HashMap<String, PendingChallenge>>,
}

impl Challenges {
    /// Start passkey registration for `user` and return browser creation options.
    ///
    /// # Errors
    /// Returns an error if random bytes cannot be generated or the lock is poisoned.
    pub fn start_register(
        &self,
        user: &str,
        user_handle: &[u8],
        exclude_ids: &[String],
        rp: Rp,
        from: IpAddr,
    ) -> Result<Value, String> {
        let challenge = random_challenge()?;
        let rp_id = rp.id.clone();
        self.insert(
            &challenge,
            ChallengeKind::Register {
                user: user.to_owned(),
            },
            (rp, from),
            unix_now_ns(),
        )?;
        let exclude: Vec<Value> = exclude_ids
            .iter()
            .map(|id| json!({ "type": "public-key", "id": id }))
            .collect();
        Ok(json!({
            "challenge": challenge,
            "rp": { "id": rp_id, "name": "Hallow" },
            "user": {
                "id": base64url_encode(user_handle),
                "name": user,
                "displayName": user,
            },
            "pubKeyCredParams": [
                { "type": "public-key", "alg": ALG_ES256 },
                { "type": "public-key", "alg": ALG_EDDSA },
                { "type": "public-key", "alg": ALG_RS256 },
            ],
            "timeout": CHALLENGE_TTL_MS,
            "authenticatorSelection": {
                "residentKey": "required",
                "requireResidentKey": true,
                "userVerification": "required",
            },
            "attestation": "none",
            "excludeCredentials": exclude,
        }))
    }

    /// Start discoverable passkey sign-in and return browser assertion options.
    ///
    /// # Errors
    /// Returns an error if random bytes cannot be generated or the lock is poisoned.
    pub fn start_login(&self, rp: Rp, from: IpAddr) -> Result<Value, String> {
        let challenge = random_challenge()?;
        let rp_id = rp.id.clone();
        let now = unix_now_ns();
        self.insert(&challenge, ChallengeKind::SignIn, (rp, from), now)?;
        Ok(json!({
            "challenge": challenge,
            "rpId": rp_id,
            "timeout": CHALLENGE_TTL_MS,
            "userVerification": "required",
            "allowCredentials": [],
        }))
    }

    /// Verify a registration response and consume its challenge.
    ///
    /// # Errors
    /// Returns a plain-English message explaining why registration was refused.
    pub fn finish_register(
        &self,
        user: &str,
        expected_rp: &Rp,
        sent: &RegisterResponse,
    ) -> Result<VerifiedRegistration, String> {
        self.finish_register_at(user, expected_rp, sent, unix_now_ns())
    }

    fn finish_register_at(
        &self,
        user: &str,
        expected_rp: &Rp,
        sent: &RegisterResponse,
        now_ns: u64,
    ) -> Result<VerifiedRegistration, String> {
        let name = clean_passkey_name(&sent.name)?;
        let id_bytes = decode_bounded(&sent.id, 1, MAX_CREDENTIAL_ID_BYTES, "credential ID")?;
        let client_raw = decode_bounded(
            &sent.client_data_json,
            2,
            MAX_CLIENT_DATA_BYTES,
            "clientDataJSON",
        )?;
        let attestation_raw = decode_bounded(
            &sent.attestation_object,
            2,
            MAX_CBOR_BYTES,
            "attestationObject",
        )?;
        let client = parse_client_data(&client_raw)?;
        let pending = self.take_challenge(&client.challenge, now_ns)?;
        match pending.kind {
            ChallengeKind::Register { user: owner } if owner == user => {}
            _ => return Err("This passkey request is not for your account. Try again.".to_owned()),
        }
        check_client_data(&client, "webauthn.create", &pending.rp, expected_rp)?;
        let parsed = parse_attestation_object(&attestation_raw, &pending.rp.id)?;
        if parsed.credential_id != id_bytes {
            return Err("The passkey ID does not match the signed credential data.".to_owned());
        }
        Ok(VerifiedRegistration {
            name,
            credential_id: base64url_encode(&parsed.credential_id),
            alg: parsed.alg,
            public_key: base64url_encode(&parsed.public_key),
            sign_count: parsed.sign_count,
        })
    }

    /// Verify a discoverable sign-in response and consume its challenge.
    ///
    /// `lookup` resolves a `Base64url` credential ID to `(username, user_handle_bytes, passkey)`.
    ///
    /// # Errors
    /// Returns a plain-English message explaining why sign-in was refused.
    pub fn finish_login<F>(
        &self,
        expected_rp: &Rp,
        sent: &LoginResponse,
        lookup: F,
    ) -> Result<VerifiedLogin, String>
    where
        F: FnOnce(&str) -> Option<(String, Vec<u8>, Passkey)>,
    {
        self.finish_login_at(expected_rp, sent, lookup, unix_now_ns())
    }

    fn finish_login_at<F>(
        &self,
        expected_rp: &Rp,
        sent: &LoginResponse,
        lookup: F,
        now_ns: u64,
    ) -> Result<VerifiedLogin, String>
    where
        F: FnOnce(&str) -> Option<(String, Vec<u8>, Passkey)>,
    {
        let id_bytes = decode_bounded(&sent.id, 1, MAX_CREDENTIAL_ID_BYTES, "credential ID")?;
        let client_raw = decode_bounded(
            &sent.client_data_json,
            2,
            MAX_CLIENT_DATA_BYTES,
            "clientDataJSON",
        )?;
        let auth_data = decode_bounded(
            &sent.authenticator_data,
            37,
            MAX_CBOR_BYTES,
            "authenticatorData",
        )?;
        let sig = decode_bounded(&sent.signature, 1, MAX_SIGNATURE_BYTES, "signature")?;
        let user_handle =
            decode_bounded(&sent.user_handle, 1, MAX_USER_HANDLE_BYTES, "userHandle")?;
        let client = parse_client_data(&client_raw)?;
        let pending = self.take_challenge(&client.challenge, now_ns)?;
        if !matches!(pending.kind, ChallengeKind::SignIn) {
            return Err("This passkey challenge is not for signing in. Try again.".to_owned());
        }
        check_client_data(&client, "webauthn.get", &pending.rp, expected_rp)?;
        let sign_count = parse_assertion_auth_data(&auth_data, &pending.rp.id)?;
        let credential_id = base64url_encode(&id_bytes);
        let Some((user, expected_handle, passkey)) = lookup(&credential_id) else {
            return Err(
                "This passkey is not recognized here. Try another passkey or sign in with a \
                 password."
                    .to_owned(),
            );
        };
        if expected_handle.is_empty() || expected_handle != user_handle {
            return Err(
                "This passkey does not match the account it claims to belong to.".to_owned(),
            );
        }
        let pub_key = base64url_decode(&passkey.public_key)
            .ok_or_else(|| "Stored passkey public key is damaged.".to_owned())?;
        verify_signature(passkey.alg, &pub_key, &auth_data, &client_raw, &sig)?;
        verify_counter(passkey.sign_count, sign_count)?;
        Ok(VerifiedLogin {
            user,
            credential_id,
            sign_count,
        })
    }

    fn insert(
        &self,
        challenge: &str,
        kind: ChallengeKind,
        (rp, from): (Rp, IpAddr),
        now_ns: u64,
    ) -> Result<(), String> {
        let mut map = self.pending.lock().map_err(|_| LOCK_POISONED.to_owned())?;
        map.retain(|_, item| item.until_ns > now_ns);
        let oldest = |map: &HashMap<String, PendingChallenge>, of: Option<IpAddr>| {
            let mine = map.iter().filter(|(_, p)| of.is_none_or(|of| p.from == of));
            let oldest = mine.min_by_key(|(_, p)| p.until_ns);
            oldest.map(|(key, _)| key.clone())
        };
        let gone = if map.values().filter(|p| p.from == from).count() >= MAX_PENDING_FROM_ONE {
            oldest(&map, Some(from))
        } else if map.len() >= MAX_PENDING_CHALLENGES {
            oldest(&map, None)
        } else {
            None
        };
        if let Some(gone) = gone {
            map.remove(&gone);
        }
        let key = sha256_hex(challenge);
        map.insert(
            key,
            PendingChallenge {
                kind,
                rp,
                from,
                until_ns: now_ns.saturating_add(CHALLENGE_TTL_NS),
            },
        );
        Ok(())
    }

    fn take_challenge(&self, challenge: &str, now_ns: u64) -> Result<PendingChallenge, String> {
        if challenge.is_empty() || challenge.len() > 256 {
            return Err("This passkey challenge is not valid. Please try again.".to_owned());
        }
        let key = sha256_hex(challenge);
        let mut map = self.pending.lock().map_err(|_| LOCK_POISONED.to_owned())?;
        map.retain(|_, item| item.until_ns > now_ns);
        map.remove(&key).ok_or_else(|| {
            "This passkey request expired or was already used. Try again.".to_owned()
        })
    }
}

/// Check that a passkey's signature counter has not gone backwards.
///
/// `0` for both stored and incoming means the authenticator does not count.
///
/// # Errors
/// Returns a plain-English message if the counter went backwards or stopped advancing.
pub fn verify_counter(stored: u32, current: u32) -> Result<(), String> {
    if (stored != 0 || current != 0) && current <= stored {
        return Err(
            "This passkey's counter went backwards and may be a copy. Sign in another way and \
             remove this passkey."
                .to_owned(),
        );
    }
    Ok(())
}

fn random_challenge() -> Result<String, String> {
    let mut raw = [0u8; 32];
    SystemRandom::new()
        .fill(&mut raw)
        .map_err(|_| "the system gave no random numbers".to_owned())?;
    Ok(base64url_encode(&raw))
}

fn clean_passkey_name(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok("Passkey".to_owned());
    }
    if trimmed.chars().count() > MAX_PASSKEY_NAME_CHARS || trimmed.chars().any(char::is_control) {
        return Err(format!(
            "Give the passkey a name up to {MAX_PASSKEY_NAME_CHARS} plain characters."
        ));
    }
    Ok(trimmed.to_owned())
}

fn decode_bounded(raw: &str, min: usize, max: usize, label: &str) -> Result<Vec<u8>, String> {
    if raw.len() > max.saturating_mul(2) {
        return Err(format!("Passkey {label} is too large."));
    }
    let bytes =
        base64url_decode(raw).ok_or_else(|| format!("Passkey {label} could not be decoded."))?;
    if bytes.len() < min || bytes.len() > max {
        return Err(format!("Passkey {label} has an unexpected size."));
    }
    Ok(bytes)
}

#[derive(Debug, Deserialize)]
struct ClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
    #[serde(default, rename = "crossOrigin")]
    cross_origin: bool,
}

fn parse_client_data(raw: &[u8]) -> Result<ClientData, String> {
    serde_json::from_slice(raw)
        .map_err(|_| "Passkey clientDataJSON could not be read. Try again.".to_owned())
}

fn check_client_data(
    client: &ClientData,
    expected_type: &str,
    started_rp: &Rp,
    current_rp: &Rp,
) -> Result<(), String> {
    if client.kind != expected_type {
        return Err("This passkey answer has the wrong type. Try again.".to_owned());
    }
    if client.cross_origin {
        return Err("Passkeys cannot be used from another site.".to_owned());
    }
    if started_rp != current_rp {
        return Err(
            "The server address changed during sign-in. Reload the page and try again.".to_owned(),
        );
    }
    if client.origin != started_rp.origin {
        return Err(
            "The browser origin does not match this server. Check [auth] public_url or open the \
             expected address."
                .to_owned(),
        );
    }
    Ok(())
}

fn check_rp_id_hash(rp_id_hash: &[u8], rp_id: &str) -> Result<(), String> {
    let expected = digest::digest(&digest::SHA256, rp_id.as_bytes());
    if expected.as_ref() != rp_id_hash {
        return Err("This passkey belongs to a different site.".to_owned());
    }
    Ok(())
}

struct ParsedAttestation {
    credential_id: Vec<u8>,
    alg: i32,
    public_key: Vec<u8>,
    sign_count: u32,
}

fn parse_attestation_object(raw: &[u8], rp_id: &str) -> Result<ParsedAttestation, String> {
    let root = parse_cbor(raw)?;
    let Cbor::Map(entries) = root else {
        return Err("Passkey attestationObject must be a CBOR map.".to_owned());
    };
    let fmt = cbor_map_text(&entries, "fmt")
        .ok_or_else(|| "Passkey attestationObject is missing fmt.".to_owned())?;
    if fmt.is_empty() {
        return Err("Passkey attestationObject has an empty fmt.".to_owned());
    }
    let Some(Cbor::Map(_)) = cbor_map_get(&entries, &Cbor::Text("attStmt")) else {
        return Err("Passkey attestationObject is missing attStmt.".to_owned());
    };
    let auth_data = cbor_map_bytes(&entries, "authData")
        .ok_or_else(|| "Passkey attestationObject is missing authData.".to_owned())?;
    parse_registration_auth_data(auth_data, rp_id)
}

fn parse_registration_auth_data(
    auth_data: &[u8],
    rp_id: &str,
) -> Result<ParsedAttestation, String> {
    if auth_data.len() < 55 {
        return Err("Passkey authenticatorData is too short.".to_owned());
    }
    check_rp_id_hash(&auth_data[..32], rp_id)?;
    let flags = auth_data[32];
    check_up_uv(flags)?;
    if flags & FLAG_AT == 0 {
        return Err("Passkey registration did not include a public key.".to_owned());
    }
    let d = auth_data;
    let sign_count = u32::from_be_bytes([d[33], d[34], d[35], d[36]]);
    // Bytes 37..53 are the 16-byte AAGUID.
    let cred_len = usize::from(u16::from_be_bytes([auth_data[53], auth_data[54]]));
    if cred_len == 0 || cred_len > MAX_CREDENTIAL_ID_BYTES {
        return Err("Passkey credential ID length is not valid.".to_owned());
    }
    let cred_end = 55usize
        .checked_add(cred_len)
        .ok_or_else(|| "Passkey credential ID length overflow.".to_owned())?;
    let credential_id = auth_data
        .get(55..cred_end)
        .ok_or_else(|| "Passkey authenticatorData is truncated.".to_owned())?
        .to_vec();
    let rest = auth_data
        .get(cred_end..)
        .ok_or_else(|| "Passkey authenticatorData is missing its public key.".to_owned())?;
    let (cose_val, consumed) = parse_cbor_prefix(rest)?;
    let trailing = &rest[consumed..];
    if flags & FLAG_ED != 0 {
        let ext = parse_cbor(trailing)?;
        if !matches!(ext, Cbor::Map(_)) {
            return Err("Passkey extensions must be a CBOR map.".to_owned());
        }
    } else if !trailing.is_empty() {
        return Err("Unexpected trailing bytes after passkey public key.".to_owned());
    }
    let (alg, public_key) = parse_cose_public_key(&cose_val)?;
    Ok(ParsedAttestation {
        credential_id,
        alg,
        public_key,
        sign_count,
    })
}

fn parse_assertion_auth_data(auth_data: &[u8], rp_id: &str) -> Result<u32, String> {
    if auth_data.len() < 37 {
        return Err("Passkey authenticatorData is too short.".to_owned());
    }
    check_rp_id_hash(&auth_data[..32], rp_id)?;
    let flags = auth_data[32];
    check_up_uv(flags)?;
    if flags & FLAG_AT != 0 {
        return Err("Passkey sign-in data must not contain registration data.".to_owned());
    }
    let trailing = &auth_data[37..];
    if flags & FLAG_ED != 0 {
        let ext = parse_cbor(trailing)?;
        if !matches!(ext, Cbor::Map(_)) {
            return Err("Passkey extensions must be a CBOR map.".to_owned());
        }
    } else if !trailing.is_empty() {
        return Err("Unexpected trailing bytes in passkey authenticatorData.".to_owned());
    }
    let d = auth_data;
    Ok(u32::from_be_bytes([d[33], d[34], d[35], d[36]]))
}

fn check_up_uv(flags: u8) -> Result<(), String> {
    if flags & FLAG_UP == 0 {
        return Err("Confirm the passkey prompt on your device and try again.".to_owned());
    }
    if flags & FLAG_UV == 0 {
        return Err(
            "Your device did not verify you (fingerprint, face or PIN). Try again and unlock the \
             passkey."
                .to_owned(),
        );
    }
    Ok(())
}

fn trim_zeros(mut number: &[u8]) -> &[u8] {
    while let [0, rest @ ..] = number
        && !rest.is_empty()
    {
        number = rest;
    }
    number
}

fn parse_cose_public_key(val: &Cbor<'_>) -> Result<(i32, Vec<u8>), String> {
    let Cbor::Map(entries) = val else {
        return Err("Passkey COSE key must be a CBOR map.".to_owned());
    };
    let kty = cbor_map_int(entries, 1).ok_or_else(|| "COSE key is missing kty.".to_owned())?;
    let alg = cbor_map_int(entries, 3).ok_or_else(|| "COSE key is missing alg.".to_owned())?;
    match (kty, alg) {
        (2, -7) => {
            if cbor_map_int(entries, -1) != Some(1) {
                return Err("ES256 passkey must use curve P-256.".to_owned());
            }
            let x = cbor_map_int_bytes(entries, -2)
                .filter(|b| b.len() == 32)
                .ok_or_else(|| "ES256 passkey has an invalid X coordinate.".to_owned())?;
            let y = cbor_map_int_bytes(entries, -3)
                .filter(|b| b.len() == 32)
                .ok_or_else(|| "ES256 passkey has an invalid Y coordinate.".to_owned())?;
            let mut point = Vec::with_capacity(65);
            point.push(0x04);
            point.extend_from_slice(x);
            point.extend_from_slice(y);
            Ok((ALG_ES256, point))
        }
        (1, -8) => {
            if cbor_map_int(entries, -1) != Some(6) {
                return Err("EdDSA passkey must use curve Ed25519.".to_owned());
            }
            let key = cbor_map_int_bytes(entries, -2)
                .filter(|b| b.len() == 32)
                .ok_or_else(|| "EdDSA passkey has an invalid public key.".to_owned())?;
            Ok((ALG_EDDSA, key.to_vec()))
        }
        (3, -257) => {
            let modulus = cbor_map_int_bytes(entries, -1)
                .ok_or_else(|| "RS256 passkey is missing modulus.".to_owned())?;
            let exponent = cbor_map_int_bytes(entries, -2)
                .ok_or_else(|| "RS256 passkey is missing exponent.".to_owned())?;
            let n = trim_zeros(modulus);
            let e = trim_zeros(exponent);
            if n.len() < MIN_RSA_MODULUS_BYTES || n.len() > MAX_RSA_MODULUS_BYTES {
                return Err("RS256 passkey modulus must be between 2048 and 8192 bits.".to_owned());
            }
            if e.is_empty() || e.len() > 8 || e[e.len() - 1] & 1 == 0 || (e.len() == 1 && e[0] < 3)
            {
                return Err("RS256 passkey exponent is not valid.".to_owned());
            }
            let der = encode_rsa_pkcs1_der(n, e)?;
            Ok((ALG_RS256, der))
        }
        _ => {
            Err("This passkey uses an unsupported algorithm. Use ES256, EdDSA or RS256.".to_owned())
        }
    }
}

fn verify_signature(
    alg: i32,
    public_key: &[u8],
    auth_data: &[u8],
    client_data_raw: &[u8],
    sig: &[u8],
) -> Result<(), String> {
    let client_hash = digest::digest(&digest::SHA256, client_data_raw);
    let mut signed = Vec::with_capacity(auth_data.len() + 32);
    signed.extend_from_slice(auth_data);
    signed.extend_from_slice(client_hash.as_ref());
    let ok = match alg {
        ALG_ES256 => {
            signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, public_key)
                .verify(&signed, sig)
                .is_ok()
        }
        ALG_EDDSA => signature::UnparsedPublicKey::new(&signature::ED25519, public_key)
            .verify(&signed, sig)
            .is_ok(),
        ALG_RS256 => {
            signature::UnparsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA256, public_key)
                .verify(&signed, sig)
                .is_ok()
        }
        _ => false,
    };
    if !ok {
        return Err("Passkey signature check failed. Try again.".to_owned());
    }
    Ok(())
}

// ============================================================================
// Strict CBOR reader (definite lengths, no duplicate keys, bounded size/depth)
// ============================================================================

#[derive(Debug, PartialEq, Eq)]
enum Cbor<'a> {
    Int(i128),
    Bytes(&'a [u8]),
    Text(&'a str),
    Array(Vec<Cbor<'a>>),
    Map(Vec<(Cbor<'a>, Cbor<'a>)>),
    Bool(bool),
    Null,
}

fn parse_cbor(input: &[u8]) -> Result<Cbor<'_>, String> {
    let (value, consumed) = parse_cbor_prefix(input)?;
    if consumed != input.len() {
        return Err("Unexpected trailing bytes after CBOR data.".to_owned());
    }
    Ok(value)
}

fn parse_cbor_prefix(input: &[u8]) -> Result<(Cbor<'_>, usize), String> {
    if input.is_empty() {
        return Err("CBOR data is empty.".to_owned());
    }
    if input.len() > MAX_CBOR_BYTES {
        return Err("CBOR data exceeds the size limit.".to_owned());
    }
    let mut reader = CborReader {
        buf: input,
        pos: 0,
        items_left: MAX_CBOR_ITEMS,
    };
    let val = reader.read_item(0)?;
    Ok((val, reader.pos))
}

struct CborReader<'a> {
    buf: &'a [u8],
    pos: usize,
    items_left: usize,
}

impl<'a> CborReader<'a> {
    fn read_byte(&mut self) -> Result<u8, String> {
        let b = *self
            .buf
            .get(self.pos)
            .ok_or_else(|| "CBOR data ended early.".to_owned())?;
        self.pos += 1;
        Ok(b)
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| "CBOR length overflow.".to_owned())?;
        let slice = self
            .buf
            .get(self.pos..end)
            .ok_or_else(|| "CBOR data ended early.".to_owned())?;
        self.pos = end;
        Ok(slice)
    }

    fn read_arg(&mut self, ai: u8) -> Result<u64, String> {
        match ai {
            0..=23 => Ok(u64::from(ai)),
            24 => Ok(u64::from(self.read_byte()?)),
            25 => {
                let s = self.read_slice(2)?;
                Ok(u64::from(u16::from_be_bytes([s[0], s[1]])))
            }
            26 => {
                let s = self.read_slice(4)?;
                Ok(u64::from(u32::from_be_bytes([s[0], s[1], s[2], s[3]])))
            }
            27 => {
                let s = self.read_slice(8)?;
                Ok(u64::from_be_bytes([
                    s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
                ]))
            }
            _ => Err("Indefinite or reserved CBOR lengths are not allowed.".to_owned()),
        }
    }

    fn read_item(&mut self, depth: usize) -> Result<Cbor<'a>, String> {
        if depth > MAX_CBOR_DEPTH {
            return Err("CBOR data is nested too deeply.".to_owned());
        }
        if self.items_left == 0 {
            return Err("CBOR data has too many items.".to_owned());
        }
        self.items_left -= 1;

        let initial = self.read_byte()?;
        let major = initial >> 5;
        let ai = initial & 0x1f;
        match major {
            0 => Ok(Cbor::Int(i128::from(self.read_arg(ai)?))),
            1 => Ok(Cbor::Int(-1 - i128::from(self.read_arg(ai)?))),
            2 => {
                let len = usize::try_from(self.read_arg(ai)?)
                    .map_err(|_| "CBOR byte string is too large.".to_owned())?;
                Ok(Cbor::Bytes(self.read_slice(len)?))
            }
            3 => {
                let len = usize::try_from(self.read_arg(ai)?)
                    .map_err(|_| "CBOR text string is too large.".to_owned())?;
                let raw = self.read_slice(len)?;
                let text = std::str::from_utf8(raw)
                    .map_err(|_| "CBOR text string is not valid UTF-8.".to_owned())?;
                Ok(Cbor::Text(text))
            }
            4 => {
                let count = usize::try_from(self.read_arg(ai)?)
                    .map_err(|_| "CBOR array is too large.".to_owned())?;
                if count > self.items_left || count > self.buf.len().saturating_sub(self.pos) {
                    return Err("CBOR array exceeds size limits.".to_owned());
                }
                let mut items = Vec::with_capacity(count);
                for _ in 0..count {
                    items.push(self.read_item(depth + 1)?);
                }
                Ok(Cbor::Array(items))
            }
            5 => {
                let count = usize::try_from(self.read_arg(ai)?)
                    .map_err(|_| "CBOR map is too large.".to_owned())?;
                if count > self.items_left / 2
                    || count.saturating_mul(2) > self.buf.len().saturating_sub(self.pos)
                {
                    return Err("CBOR map exceeds size limits.".to_owned());
                }
                let mut entries: Vec<(Cbor<'a>, Cbor<'a>)> = Vec::with_capacity(count);
                for _ in 0..count {
                    let key = self.read_item(depth + 1)?;
                    if entries.iter().any(|(existing, _)| existing == &key) {
                        return Err("CBOR map has a duplicate key.".to_owned());
                    }
                    let val = self.read_item(depth + 1)?;
                    entries.push((key, val));
                }
                Ok(Cbor::Map(entries))
            }
            7 => match ai {
                20 => Ok(Cbor::Bool(false)),
                21 => Ok(Cbor::Bool(true)),
                22 => Ok(Cbor::Null),
                _ => Err("Unsupported CBOR simple value or float.".to_owned()),
            },
            _ => Err("Unsupported CBOR tag.".to_owned()),
        }
    }
}

fn cbor_map_get<'a>(entries: &'a [(Cbor<'a>, Cbor<'a>)], key: &Cbor<'_>) -> Option<&'a Cbor<'a>> {
    entries.iter().find_map(|(k, v)| (k == key).then_some(v))
}

fn cbor_map_text<'a>(entries: &'a [(Cbor<'a>, Cbor<'a>)], key: &str) -> Option<&'a str> {
    match cbor_map_get(entries, &Cbor::Text(key)) {
        Some(Cbor::Text(s)) => Some(*s),
        _ => None,
    }
}

fn cbor_map_bytes<'a>(entries: &'a [(Cbor<'a>, Cbor<'a>)], key: &str) -> Option<&'a [u8]> {
    match cbor_map_get(entries, &Cbor::Text(key)) {
        Some(Cbor::Bytes(b)) => Some(*b),
        _ => None,
    }
}

fn cbor_map_int(entries: &[(Cbor<'_>, Cbor<'_>)], key: i128) -> Option<i128> {
    match cbor_map_get(entries, &Cbor::Int(key)) {
        Some(Cbor::Int(n)) => Some(*n),
        _ => None,
    }
}

fn cbor_map_int_bytes<'a>(entries: &'a [(Cbor<'a>, Cbor<'a>)], key: i128) -> Option<&'a [u8]> {
    match cbor_map_get(entries, &Cbor::Int(key)) {
        Some(Cbor::Bytes(b)) => Some(*b),
        _ => None,
    }
}

#[cfg(test)]
#[allow(
    clippy::decimal_bitwise_operands,
    clippy::expect_used,
    clippy::items_after_statements,
    clippy::similar_names,
    clippy::type_complexity,
    clippy::unwrap_used
)]
mod tests {
    use super::*;
    use http::HeaderValue;
    use ring::signature::{
        ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair, RsaKeyPair,
    };

    const HERE: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

    // Minimal CBOR encoder for building test vectors from ring key pairs.
    fn cbor_head(out: &mut Vec<u8>, major: u8, n: u64) {
        let m = major << 5;
        if n <= 23 {
            out.push(m | u8::try_from(n).unwrap());
        } else if n <= 0xff {
            out.push(m | 24);
            out.push(u8::try_from(n).unwrap());
        } else if n <= 0xffff {
            out.push(m | 25);
            out.extend_from_slice(&u16::try_from(n).unwrap().to_be_bytes());
        } else {
            out.push(m | 26);
            out.extend_from_slice(&u32::try_from(n).unwrap().to_be_bytes());
        }
    }

    fn cbor_int(out: &mut Vec<u8>, v: i64) {
        if v >= 0 {
            cbor_head(out, 0, u64::try_from(v).unwrap());
        } else {
            cbor_head(out, 1, u64::try_from(-1 - v).unwrap());
        }
    }

    fn cbor_bytes(out: &mut Vec<u8>, b: &[u8]) {
        cbor_head(out, 2, u64::try_from(b.len()).unwrap());
        out.extend_from_slice(b);
    }

    fn cbor_text(out: &mut Vec<u8>, s: &str) {
        cbor_head(out, 3, u64::try_from(s.len()).unwrap());
        out.extend_from_slice(s.as_bytes());
    }

    fn cose_es256(point: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        cbor_head(&mut out, 5, 5);
        cbor_int(&mut out, 1);
        cbor_int(&mut out, 2);
        cbor_int(&mut out, 3);
        cbor_int(&mut out, -7);
        cbor_int(&mut out, -1);
        cbor_int(&mut out, 1);
        cbor_int(&mut out, -2);
        cbor_bytes(&mut out, &point[1..33]);
        cbor_int(&mut out, -3);
        cbor_bytes(&mut out, &point[33..65]);
        out
    }

    fn cose_ed25519(pub_key: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        cbor_head(&mut out, 5, 4);
        cbor_int(&mut out, 1);
        cbor_int(&mut out, 1);
        cbor_int(&mut out, 3);
        cbor_int(&mut out, -8);
        cbor_int(&mut out, -1);
        cbor_int(&mut out, 6);
        cbor_int(&mut out, -2);
        cbor_bytes(&mut out, pub_key);
        out
    }

    fn cose_rsa(n: &[u8], e: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        cbor_head(&mut out, 5, 4);
        cbor_int(&mut out, 1);
        cbor_int(&mut out, 3);
        cbor_int(&mut out, 3);
        cbor_int(&mut out, -257);
        cbor_int(&mut out, -1);
        cbor_bytes(&mut out, n);
        cbor_int(&mut out, -2);
        cbor_bytes(&mut out, e);
        out
    }

    fn attestation_object(auth_data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        cbor_head(&mut out, 5, 3);
        cbor_text(&mut out, "fmt");
        cbor_text(&mut out, "none");
        cbor_text(&mut out, "attStmt");
        cbor_head(&mut out, 5, 0);
        cbor_text(&mut out, "authData");
        cbor_bytes(&mut out, auth_data);
        out
    }

    fn reg_auth_data(rp_id: &str, flags: u8, count: u32, cred_id: &[u8], cose: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(digest::digest(&digest::SHA256, rp_id.as_bytes()).as_ref());
        out.push(flags);
        out.extend_from_slice(&count.to_be_bytes());
        out.extend_from_slice(&[0u8; 16]); // AAGUID
        out.extend_from_slice(&u16::try_from(cred_id.len()).unwrap().to_be_bytes());
        out.extend_from_slice(cred_id);
        out.extend_from_slice(cose);
        out
    }

    fn login_auth_data(rp_id: &str, flags: u8, count: u32) -> Vec<u8> {
        let mut out = Vec::with_capacity(37);
        out.extend_from_slice(digest::digest(&digest::SHA256, rp_id.as_bytes()).as_ref());
        out.push(flags);
        out.extend_from_slice(&count.to_be_bytes());
        out
    }

    fn client_data(kind: &str, challenge: &str, origin: &str) -> Vec<u8> {
        json!({
            "type": kind,
            "challenge": challenge,
            "origin": origin,
            "crossOrigin": false,
        })
        .to_string()
        .into_bytes()
    }

    fn signing_input(auth_data: &[u8], client_raw: &[u8]) -> Vec<u8> {
        let mut data = Vec::with_capacity(auth_data.len() + 32);
        data.extend_from_slice(auth_data);
        data.extend_from_slice(digest::digest(&digest::SHA256, client_raw).as_ref());
        data
    }

    fn make_passkey(reg: VerifiedRegistration) -> Passkey {
        Passkey {
            id: "pk1".to_owned(),
            name: reg.name,
            credential_id: reg.credential_id,
            alg: reg.alg,
            public_key: reg.public_key,
            sign_count: reg.sign_count,
            created_ns: 1,
            last_used_ns: 0,
        }
    }

    fn rp_https() -> Rp {
        Rp {
            id: "hallow.example.com".to_owned(),
            origin: "https://hallow.example.com".to_owned(),
        }
    }

    fn read_der_tlv<'a>(buf: &'a [u8], pos: &mut usize) -> &'a [u8] {
        *pos += 1;
        let first = buf[*pos];
        *pos += 1;
        let len = if first & 0x80 == 0 {
            usize::from(first)
        } else {
            let nbytes = usize::from(first & 0x7f);
            let mut l = 0usize;
            for _ in 0..nbytes {
                l = (l << 8) | usize::from(buf[*pos]);
                *pos += 1;
            }
            l
        };
        let start = *pos;
        *pos += len;
        &buf[start..start + len]
    }

    #[test]
    fn rp_comes_from_public_url_or_host_and_requires_https_or_localhost() {
        let uri: Uri = "/api/v1/auth/passkeys/login/start".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(HOST, HeaderValue::from_static("ignored.example.com"));

        // public_url wins over Host header and normalizes default port.
        let h = &headers;
        let rp = Rp::from_request("https://hallow.example.com:443/", h, &uri, false).unwrap();
        assert_eq!(rp.id, "hallow.example.com");
        assert_eq!(rp.origin, "https://hallow.example.com");

        let rp = Rp::from_request("https://hallow.example.com:8443", h, &uri, false).unwrap();
        assert_eq!(rp.id, "hallow.example.com");
        assert_eq!(rp.origin, "https://hallow.example.com:8443");

        // Host header fallback: localhost over HTTP is allowed, non-localhost HTTP is refused.
        headers.insert(HOST, HeaderValue::from_static("localhost:9095"));
        let rp = Rp::from_request("", &headers, &uri, false).unwrap();
        assert_eq!(rp.id, "localhost");
        assert_eq!(rp.origin, "http://localhost:9095");

        headers.insert(HOST, HeaderValue::from_static("localhost:80"));
        let rp = Rp::from_request("", &headers, &uri, false).unwrap();
        assert_eq!(rp.origin, "http://localhost");

        headers.insert(HOST, HeaderValue::from_static("hallow.example.com"));
        assert!(Rp::from_request("", &headers, &uri, false).is_err());
        let rp = Rp::from_request("", &headers, &uri, true).unwrap();
        assert_eq!(rp.origin, "https://hallow.example.com");

        // IP addresses, paths, multiple Host headers, missing Host are refused.
        for bad in [
            "http://example.com",
            "https://127.0.0.1:9095",
            "https://[::1]:9095",
            "https://hallow.example.com/sub",
            "ftp://hallow.example.com",
            "https://hallow.example.com:0",
            "https://hallow.example.com:abc",
            "https://-bad.example.com",
        ] {
            assert!(Rp::from_public_url(bad).is_err(), "{bad}");
        }
        headers.append(HOST, HeaderValue::from_static("second.example.com"));
        assert!(Rp::from_request("", &headers, &uri, true).is_err());
        assert!(Rp::from_request("", &HeaderMap::new(), &uri, true).is_err());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn es256_eddsa_and_rs256_register_and_sign_in_vectors() {
        let rng = SystemRandom::new();
        let rp = rp_https();
        let store = Challenges::default();
        let handle = b"fixed-user-handle-0123456789abcd";

        // 1. ES256 (P-256) with counter incrementing and ED extensions on registration & assertion.
        let ec_pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let ec_pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, ec_pkcs8.as_ref(), &rng)
                .unwrap();
        let cred_id = b"es256-cred-1";
        let reg_opts = store
            .start_register("admin", handle, &[], rp.clone(), HERE)
            .unwrap();
        assert_eq!(
            reg_opts["authenticatorSelection"]["residentKey"],
            json!("required")
        );
        assert_eq!(
            reg_opts["authenticatorSelection"]["userVerification"],
            json!("required")
        );
        assert_eq!(reg_opts["attestation"], json!("none"));
        let challenge = reg_opts["challenge"].as_str().unwrap();
        let mut auth = reg_auth_data(
            &rp.id,
            FLAG_UP | FLAG_UV | FLAG_AT | FLAG_ED,
            1,
            cred_id,
            &cose_es256(ec_pair.public_key().as_ref()),
        );
        // Append an extension map {"credProtect": 1}
        cbor_head(&mut auth, 5, 1);
        cbor_text(&mut auth, "credProtect");
        cbor_int(&mut auth, 1);
        let cd = client_data("webauthn.create", challenge, &rp.origin);
        let reg_sent = RegisterResponse {
            name: "MacBook".to_owned(),
            id: base64url_encode(cred_id),
            client_data_json: base64url_encode(&cd),
            attestation_object: base64url_encode(&attestation_object(&auth)),
        };
        let verified_reg = store.finish_register("admin", &rp, &reg_sent).unwrap();
        assert_eq!(verified_reg.alg, ALG_ES256);
        assert_eq!(verified_reg.sign_count, 1);
        let mut pk = make_passkey(verified_reg);
        assert_eq!(pk.json()["name"], json!("MacBook"));

        // Sign in with counter advancing 1 -> 2 and ED extension map.
        let login_opts = store.start_login(rp.clone(), HERE).unwrap();
        assert_eq!(login_opts["allowCredentials"], json!([]));
        assert_eq!(login_opts["userVerification"], json!("required"));
        let login_ch = login_opts["challenge"].as_str().unwrap();
        let cdata = client_data("webauthn.get", login_ch, &rp.origin);
        let mut adata = login_auth_data(&rp.id, FLAG_UP | FLAG_UV | FLAG_ED, 2);
        cbor_head(&mut adata, 5, 0);
        let sig = ec_pair.sign(&rng, &signing_input(&adata, &cdata)).unwrap();
        let login_sent = LoginResponse {
            id: pk.credential_id.clone(),
            client_data_json: base64url_encode(&cdata),
            authenticator_data: base64url_encode(&adata),
            signature: base64url_encode(sig.as_ref()),
            user_handle: base64url_encode(handle),
        };
        let logged = store
            .finish_login(&rp, &login_sent, |_| {
                Some(("admin".to_owned(), handle.to_vec(), pk.clone()))
            })
            .unwrap();
        assert_eq!(logged.user, "admin");
        assert_eq!(logged.sign_count, 2);
        pk.sign_count = logged.sign_count;

        // 2. EdDSA (Ed25519) with sign_count = 0 twice (key does not count).
        let edwards_file = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let edwards_pair = Ed25519KeyPair::from_pkcs8(edwards_file.as_ref()).unwrap();
        let ed_cred = b"ed25519-cred-1";
        let reg_opts = store
            .start_register("ana", handle, &[pk.credential_id], rp.clone(), HERE)
            .unwrap();
        let ch = reg_opts["challenge"].as_str().unwrap();
        let auth = reg_auth_data(
            &rp.id,
            FLAG_UP | FLAG_UV | FLAG_AT,
            0,
            ed_cred,
            &cose_ed25519(edwards_pair.public_key().as_ref()),
        );
        let cd = client_data("webauthn.create", ch, &rp.origin);
        let reg = store
            .finish_register(
                "ana",
                &rp,
                &RegisterResponse {
                    name: String::new(),
                    id: base64url_encode(ed_cred),
                    client_data_json: base64url_encode(&cd),
                    attestation_object: base64url_encode(&attestation_object(&auth)),
                },
            )
            .unwrap();
        assert_eq!(reg.name, "Passkey");
        assert_eq!(reg.alg, ALG_EDDSA);
        let ed_pk = make_passkey(reg);

        for _ in 0..2 {
            let opts = store.start_login(rp.clone(), HERE).unwrap();
            let ch = opts["challenge"].as_str().unwrap();
            let cdata = client_data("webauthn.get", ch, &rp.origin);
            let adata = login_auth_data(&rp.id, FLAG_UP | FLAG_UV, 0);
            let sig = edwards_pair.sign(&signing_input(&adata, &cdata));
            let ok = store
                .finish_login(
                    &rp,
                    &LoginResponse {
                        id: ed_pk.credential_id.clone(),
                        client_data_json: base64url_encode(&cdata),
                        authenticator_data: base64url_encode(&adata),
                        signature: base64url_encode(sig.as_ref()),
                        user_handle: base64url_encode(handle),
                    },
                    |_| Some(("ana".to_owned(), handle.to_vec(), ed_pk.clone())),
                )
                .unwrap();
            assert_eq!((ok.user.as_str(), ok.sign_count), ("ana", 0));
        }

        // 3. RS256 (2048-bit RSA).
        let out = std::process::Command::new("openssl")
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
        let rsa_pair = RsaKeyPair::from_pkcs8(&out.stdout)
            .or_else(|_| RsaKeyPair::from_der(&out.stdout))
            .unwrap();
        let pkcs1_der = rsa_pair.public_key().as_ref();
        let mut p = 0;
        let seq = read_der_tlv(pkcs1_der, &mut p);
        let mut sp = 0;
        let n_bytes = read_der_tlv(seq, &mut sp);
        let e_bytes = read_der_tlv(seq, &mut sp);
        let rsa_cred = b"rsa-cred-1";
        let reg_opts = store
            .start_register("ops", handle, &[], rp.clone(), HERE)
            .unwrap();
        let ch = reg_opts["challenge"].as_str().unwrap();
        let auth = reg_auth_data(
            &rp.id,
            FLAG_UP | FLAG_UV | FLAG_AT,
            5,
            rsa_cred,
            &cose_rsa(n_bytes, e_bytes),
        );
        let cd = client_data("webauthn.create", ch, &rp.origin);
        let reg = store
            .finish_register(
                "ops",
                &rp,
                &RegisterResponse {
                    name: "YubiKey".to_owned(),
                    id: base64url_encode(rsa_cred),
                    client_data_json: base64url_encode(&cd),
                    attestation_object: base64url_encode(&attestation_object(&auth)),
                },
            )
            .unwrap();
        assert_eq!(reg.alg, ALG_RS256);
        let rsa_pk = make_passkey(reg);
        let opts = store.start_login(rp.clone(), HERE).unwrap();
        let ch = opts["challenge"].as_str().unwrap();
        let cdata = client_data("webauthn.get", ch, &rp.origin);
        let adata = login_auth_data(&rp.id, FLAG_UP | FLAG_UV, 6);
        let mut sig = vec![0u8; rsa_pair.public().modulus_len()];
        rsa_pair
            .sign(
                &signature::RSA_PKCS1_SHA256,
                &rng,
                &signing_input(&adata, &cdata),
                &mut sig,
            )
            .unwrap();
        let ok = store
            .finish_login(
                &rp,
                &LoginResponse {
                    id: rsa_pk.credential_id.clone(),
                    client_data_json: base64url_encode(&cdata),
                    authenticator_data: base64url_encode(&adata),
                    signature: base64url_encode(&sig),
                    user_handle: base64url_encode(handle),
                },
                |_| Some(("ops".to_owned(), handle.to_vec(), rsa_pk.clone())),
            )
            .unwrap();
        assert_eq!((ok.user.as_str(), ok.sign_count), ("ops", 6));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn passkey_security_checks_refuse_every_tampered_vector() {
        let rng = SystemRandom::new();
        let rp = rp_https();
        let store = Challenges::default();
        let handle = b"handle-alice-1234567890abcdef";
        let edwards_file = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let edwards_pair = Ed25519KeyPair::from_pkcs8(edwards_file.as_ref()).unwrap();
        let cred = b"cred-alice";
        let cose = cose_ed25519(edwards_pair.public_key().as_ref());

        // Register once cleanly to get a stored passkey with sign_count = 5.
        let ch = store
            .start_register("alice", handle, &[], rp.clone(), HERE)
            .unwrap()["challenge"]
            .as_str()
            .unwrap()
            .to_owned();
        let good_reg = RegisterResponse {
            name: "Laptop".to_owned(),
            id: base64url_encode(cred),
            client_data_json: base64url_encode(&client_data("webauthn.create", &ch, &rp.origin)),
            attestation_object: base64url_encode(&attestation_object(&reg_auth_data(
                &rp.id,
                FLAG_UP | FLAG_UV | FLAG_AT,
                5,
                cred,
                &cose,
            ))),
        };
        let pk = make_passkey(store.finish_register("alice", &rp, &good_reg).unwrap());
        // Used twice: exact same registration response fails.
        assert!(store.finish_register("alice", &rp, &good_reg).is_err());

        // Wrong user on registration challenge, wrong type, wrong origin, wrong rpId, missing UV/UP/AT,
        // mismatched credential ID, expired challenge.
        let start_reg = || {
            store
                .start_register("alice", handle, &[], rp.clone(), HERE)
                .unwrap()["challenge"]
                .as_str()
                .unwrap()
                .to_owned()
        };
        // Expired challenge (> 5 minutes later).
        let late_challenge = start_reg();
        let late_client = client_data("webauthn.create", &late_challenge, &rp.origin);
        let exp_reg = RegisterResponse {
            name: "Old".to_owned(),
            id: base64url_encode(cred),
            client_data_json: base64url_encode(&late_client),
            attestation_object: base64url_encode(&attestation_object(&reg_auth_data(
                &rp.id,
                FLAG_UP | FLAG_UV | FLAG_AT,
                0,
                cred,
                &cose,
            ))),
        };
        assert!(
            store
                .finish_register_at("alice", &rp, &exp_reg, unix_now_ns() + CHALLENGE_TTL_NS + 1)
                .is_err()
        );
        // Wrong user tries to finish Alice's challenge.
        let ch = start_reg();
        let cd = client_data("webauthn.create", &ch, &rp.origin);
        assert!(
            store
                .finish_register(
                    "bob",
                    &rp,
                    &RegisterResponse {
                        name: "X".to_owned(),
                        id: base64url_encode(cred),
                        client_data_json: base64url_encode(&cd),
                        attestation_object: base64url_encode(&attestation_object(&reg_auth_data(
                            &rp.id,
                            FLAG_UP | FLAG_UV | FLAG_AT,
                            0,
                            cred,
                            &cose,
                        ))),
                    },
                )
                .is_err()
        );

        const FULL: u8 = FLAG_UP | FLAG_UV | FLAG_AT;
        const OK_F: u8 = FLAG_UP | FLAG_UV;
        const NO_UV: u8 = FLAG_UP | FLAG_AT;
        const NO_UP: u8 = FLAG_UV | FLAG_AT;
        let (o, r, h) = (rp.origin.as_str(), rp.id.as_str(), handle.as_slice());
        let evil = "https://evil.example.com";
        let bad_rp = "evil.example.com";
        let reg_cases: Vec<(&str, &str, &str, u8, &[u8])> = vec![
            ("webauthn.get", o, r, FULL, cred),
            ("webauthn.create", evil, r, FULL, cred),
            ("webauthn.create", o, bad_rp, FULL, cred),
            ("webauthn.create", o, r, NO_UV, cred),
            ("webauthn.create", o, r, NO_UP, cred),
            ("webauthn.create", o, r, OK_F, cred),
            ("webauthn.create", o, r, FULL, b"other-id"),
        ];
        for (kind, origin, rp_id, flags, id_in_req) in reg_cases {
            let ch = start_reg();
            let resp = RegisterResponse {
                name: "Key".to_owned(),
                id: base64url_encode(id_in_req),
                client_data_json: base64url_encode(&client_data(kind, &ch, origin)),
                attestation_object: base64url_encode(&attestation_object(&reg_auth_data(
                    rp_id, flags, 0, cred, &cose,
                ))),
            };
            assert!(
                store.finish_register("alice", &rp, &resp).is_err(),
                "must reject ({kind}, {origin}, {rp_id}, {flags:#x})"
            );
        }

        // Helper for signed login vectors.
        let build_login = |ch: &str,
                           kind: &str,
                           origin: &str,
                           rp_id: &str,
                           flags: u8,
                           count: u32,
                           uh: &[u8],
                           flip_sig: bool| {
            let cdata = client_data(kind, ch, origin);
            let adata = login_auth_data(rp_id, flags, count);
            let mut sig = edwards_pair
                .sign(&signing_input(&adata, &cdata))
                .as_ref()
                .to_vec();
            if flip_sig {
                sig[0] ^= 0x01;
            }
            LoginResponse {
                id: pk.credential_id.clone(),
                client_data_json: base64url_encode(&cdata),
                authenticator_data: base64url_encode(&adata),
                signature: base64url_encode(&sig),
                user_handle: base64url_encode(uh),
            }
        };
        let lookup = |_: &str| Some(("alice".to_owned(), handle.to_vec(), pk.clone()));
        let start_login = || {
            store.start_login(rp.clone(), HERE).unwrap()["challenge"]
                .as_str()
                .unwrap()
                .to_owned()
        };

        // Good sign-in works once, replay fails on second use.
        let ch = start_login();
        let good = build_login(&ch, "webauthn.get", o, r, OK_F, 6, h, false);
        assert!(store.finish_login(&rp, &good, lookup).is_ok());
        assert!(store.finish_login(&rp, &good, lookup).is_err());

        // Wrong challenge.
        let _unused = start_login();
        let wrong_ch = build_login("wrong-ch", "webauthn.get", o, r, OK_F, 6, h, false);
        assert!(store.finish_login(&rp, &wrong_ch, lookup).is_err());

        // Cross-flow challenge (registration challenge used for login).
        let reg_ch = start_reg();
        let cross = build_login(&reg_ch, "webauthn.get", o, r, OK_F, 6, h, false);
        assert!(store.finish_login(&rp, &cross, lookup).is_err());

        // Wrong type, wrong origin, wrong rpId, missing UV, missing UP, unexpected AT,
        // changed signature, counter backwards (4, 5, 0 when stored=5), wrong user handle.
        let login_cases: Vec<(&str, &str, &str, u8, u32, &[u8], bool)> = vec![
            ("webauthn.create", o, r, OK_F, 6, h, false),
            ("webauthn.get", evil, r, OK_F, 6, h, false),
            ("webauthn.get", o, bad_rp, OK_F, 6, h, false),
            ("webauthn.get", o, r, FLAG_UP, 6, h, false),
            ("webauthn.get", o, r, FLAG_UV, 6, h, false),
            ("webauthn.get", o, r, FULL, 6, h, false),
            ("webauthn.get", o, r, OK_F, 6, h, true),
            ("webauthn.get", o, r, OK_F, 4, h, false),
            ("webauthn.get", o, r, OK_F, 5, h, false),
            ("webauthn.get", o, r, OK_F, 0, h, false),
            ("webauthn.get", o, r, OK_F, 6, b"bob-handle", false),
        ];
        for (kind, origin, rp_id, flags, count, uh, flip) in login_cases {
            let ch = start_login();
            let resp = build_login(&ch, kind, origin, rp_id, flags, count, uh, flip);
            assert!(
                store.finish_login(&rp, &resp, lookup).is_err(),
                "must reject login ({kind}, {origin}, {rp_id}, {flags:#x}, {count}, flip={flip})"
            );
        }

        // Cross-origin flag in clientDataJSON must be refused.
        let ch = start_login();
        let cross_origin_cdata = json!({
            "type": "webauthn.get",
            "challenge": ch,
            "origin": rp.origin,
            "crossOrigin": true,
        })
        .to_string()
        .into_bytes();
        let adata = login_auth_data(&rp.id, FLAG_UP | FLAG_UV, 6);
        let sig = edwards_pair.sign(&signing_input(&adata, &cross_origin_cdata));
        assert!(
            store
                .finish_login(
                    &rp,
                    &LoginResponse {
                        id: pk.credential_id.clone(),
                        client_data_json: base64url_encode(&cross_origin_cdata),
                        authenticator_data: base64url_encode(&adata),
                        signature: base64url_encode(sig.as_ref()),
                        user_handle: base64url_encode(handle),
                    },
                    lookup,
                )
                .is_err()
        );

        // Unknown credential ID refused.
        let ch = start_login();
        let resp = build_login(&ch, "webauthn.get", o, r, OK_F, 6, h, false);
        assert!(store.finish_login(&rp, &resp, |_| None).is_err());

        // Trailing bytes on assertion authData when ED is not set.
        let ch = start_login();
        let mut padded_auth = login_auth_data(&rp.id, FLAG_UP | FLAG_UV, 6);
        padded_auth.push(0x00);
        let cdata = client_data("webauthn.get", &ch, &rp.origin);
        let sig = edwards_pair.sign(&signing_input(&padded_auth, &cdata));
        assert!(
            store
                .finish_login(
                    &rp,
                    &LoginResponse {
                        id: pk.credential_id.clone(),
                        client_data_json: base64url_encode(&cdata),
                        authenticator_data: base64url_encode(&padded_auth),
                        signature: base64url_encode(sig.as_ref()),
                        user_handle: base64url_encode(handle),
                    },
                    lookup,
                )
                .is_err()
        );
    }

    #[test]
    fn strict_cbor_rejects_broken_indefinite_duplicate_deep_trailing_and_oversized() {
        assert!(parse_cbor(&[]).is_err());
        // Indefinite-length map (0xbf ... 0xff) and array (0x9f ... 0xff) and bytes (0x5f 0xff).
        assert!(parse_cbor(&[0xbf, 0xff]).is_err());
        assert!(parse_cbor(&[0x9f, 0xff]).is_err());
        assert!(parse_cbor(&[0x5f, 0xff]).is_err());
        // Truncated byte string claiming 10 bytes.
        assert!(parse_cbor(&[0x4a, 0x01, 0x02]).is_err());
        // Invalid UTF-8 in text string.
        assert!(parse_cbor(&[0x62, 0xff, 0xfe]).is_err());
        // Trailing byte after valid integer.
        assert!(parse_cbor(&[0x01, 0x02]).is_err());
        // Duplicate map keys {1: 2, 1: 3}.
        assert!(parse_cbor(&[0xa2, 0x01, 0x02, 0x01, 0x03]).is_err());
        // Unsupported CBOR tag (major 6) and float (0xf9).
        assert!(parse_cbor(&[0xc0, 0x60]).is_err());
        assert!(parse_cbor(&[0xf9, 0x00, 0x00]).is_err());
        // Oversized CBOR (> MAX_CBOR_BYTES).
        let huge = vec![0x00; MAX_CBOR_BYTES + 1];
        assert!(parse_cbor(&huge).is_err());
        // Too deep (MAX_CBOR_DEPTH + 2 nested arrays).
        let deep = vec![0x81; MAX_CBOR_DEPTH + 2];
        assert!(parse_cbor(&deep).is_err());
        // Huge array header claiming 1_000_000 items (no OOM).
        assert!(parse_cbor(&[0x9a, 0x00, 0x0f, 0x42, 0x40]).is_err());
        // Huge map header claiming 1_000_000 entries (no OOM).
        assert!(parse_cbor(&[0xba, 0x00, 0x0f, 0x42, 0x40]).is_err());
        // Too many items (array of 260 zeros).
        let mut many = Vec::new();
        cbor_head(&mut many, 4, u64::try_from(MAX_CBOR_ITEMS + 4).unwrap());
        many.resize(many.len() + MAX_CBOR_ITEMS + 4, 0x00);
        assert!(parse_cbor(&many).is_err());

        // Trailing bytes after COSE key in registration authData when ED is not set.
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let ed = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let mut auth = reg_auth_data(
            "hallow.example.com",
            FLAG_UP | FLAG_UV | FLAG_AT,
            0,
            b"id",
            &cose_ed25519(ed.public_key().as_ref()),
        );
        auth.push(0x00);
        let att = attestation_object(&auth);
        assert!(parse_attestation_object(&att, "hallow.example.com").is_err());

        // Unsupported COSE alg, weak 1024-bit RSA key, even RSA exponent, bad curve.
        let mut bad_alg = Vec::new();
        cbor_head(&mut bad_alg, 5, 2);
        cbor_int(&mut bad_alg, 1);
        cbor_int(&mut bad_alg, 2);
        cbor_int(&mut bad_alg, 3);
        cbor_int(&mut bad_alg, -35); // ES384
        assert!(parse_cose_public_key(&parse_cbor(&bad_alg).unwrap()).is_err());
        let bad_rsa = |n: &[u8], e: &[u8]| {
            parse_cose_public_key(&parse_cbor(&cose_rsa(n, e)).unwrap()).is_err()
        };
        assert!(bad_rsa(&[0x80; 128], &[1, 0, 1]));
        assert!(bad_rsa(&[0x80; 256], &[2]));

        // Valid simple values (bool, null, 8-byte int) parse cleanly.
        assert_eq!(parse_cbor(&[0xf4]).unwrap(), Cbor::Bool(false));
        assert_eq!(parse_cbor(&[0xf5]).unwrap(), Cbor::Bool(true));
        assert_eq!(parse_cbor(&[0xf6]).unwrap(), Cbor::Null);
        assert_eq!(
            parse_cbor(&[0x1b, 0, 0, 0, 1, 0, 0, 0, 0]).unwrap(),
            Cbor::Int(1i128 << 32)
        );
    }

    #[test]
    fn challenge_store_bounds_memory() {
        let store = Challenges::default();
        let rp = rp_https();
        let ip = |n: usize| IpAddr::V4(std::net::Ipv4Addr::from(u32::try_from(n).unwrap()));
        // Someone who asks for many only loses their own.
        let ours = store.start_login(rp.clone(), HERE).unwrap();
        for _ in 0..(MAX_PENDING_FROM_ONE + 10) {
            store.start_login(rp.clone(), ip(7)).unwrap();
        }
        let count = || store.pending.lock().unwrap().len();
        assert_eq!(count(), MAX_PENDING_FROM_ONE + 1);
        let ours = sha256_hex(ours["challenge"].as_str().unwrap());
        assert!(store.pending.lock().unwrap().contains_key(&ours));
        for n in 0..MAX_PENDING_CHALLENGES {
            store.start_login(rp.clone(), ip(1_000 + n)).unwrap();
        }
        assert_eq!(count(), MAX_PENDING_CHALLENGES);
        assert!(clean_passkey_name("bad\nname").is_err());
        assert!(clean_passkey_name(&"a".repeat(MAX_PASSKEY_NAME_CHARS + 1)).is_err());
    }
}
