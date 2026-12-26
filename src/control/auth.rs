//! Enterprise RBAC, Native Rust JWT/OIDC Verification (`HS256` & `RS256` via `ring`),
//! mTLS X.509 Client-Certificate RBAC (`CN` / `OU` / `SPIFFE` SAN URI),
//! Tamper-Evident SHA-256 Hash-Chained Audit Log, and External Secrets Resolver
//! (`env://`, `file://`, `HashiCorp` `vault://`, AWS Secrets Manager `aws-sm://`,
//! Kubernetes `k8s-secret://`, AWS KMS `aws-kms://`) (`#![forbid(unsafe_code)]`, 0 new crates).

use crate::config::ClientTlsConfig;
use crate::control::{hex_encode, json_error};
use crate::destinations::push_json_str;
use crate::sources::{constant_time_eq, mini_json, resolve_secret, unix_now_ns};
use crate::tls::{HallowHttpClient, build_http_client};
use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use ring::{digest, hmac, signature};
use serde::Deserialize;
use std::collections::{BTreeMap, VecDeque};
use std::fmt::{self, Write as _};
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_SECRET_FILE_BYTES: usize = 64 * 1024;
const MAX_HTTP_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const JWT_CLOCK_SKEW_SECS: i64 = 30;
const AUDIT_RING_CAPACITY: usize = 4096;
const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

// ============================================================================
// 1. Role-Based Access Control (RBAC) & Principals
// ============================================================================

/// Enterprise RBAC role hierarchy scoped per Worker Group.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    #[default]
    Viewer = 1,
    Operator = 2,
    Editor = 3,
    Admin = 4,
}

impl Role {
    /// Parse a case-insensitive role label.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "viewer" | "read" | "readonly" => Some(Self::Viewer),
            "operator" | "ops" => Some(Self::Operator),
            "editor" | "write" => Some(Self::Editor),
            "admin" | "owner" | "superadmin" => Some(Self::Admin),
            _ => None,
        }
    }

    /// Lowercase canonical string label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Operator => "operator",
            Self::Editor => "editor",
            Self::Admin => "admin",
        }
    }
}

/// Control Plane authorization action required for an API endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Read metrics, fleet status, capture snapshots, and audit entries.
    Read,
    /// Run pipeline preview simulations and live SSE capture taps.
    Preview,
    /// Operational actions: DLQ replay, cold replay, alert evaluations.
    Operate,
    /// Upload bundles, run canary rollouts, and trigger rollbacks.
    Edit,
    /// Create/delete worker groups, rotate keys, and manage governance.
    Admin,
}

impl Action {
    /// Minimum RBAC [`Role`] required to perform this action.
    pub const fn min_role(self) -> Role {
        match self {
            Self::Read | Self::Preview => Role::Viewer,
            Self::Operate => Role::Operator,
            Self::Edit => Role::Editor,
            Self::Admin => Role::Admin,
        }
    }
}

/// Authenticated caller identity resolved from an API token or verified JWT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    pub subject: String,
    pub role: Role,
    pub groups: Vec<String>,
    pub auth_method: String,
}

impl Principal {
    /// Check whether this principal holds at least `action.min_role()` AND access to `group`.
    pub fn allows(&self, action: Action, group: Option<&str>) -> bool {
        if self.role < action.min_role() {
            return false;
        }
        let Some(target_group) = group else {
            return true;
        };
        if self.role == Role::Admin {
            return true;
        }
        self.groups
            .iter()
            .any(|g| g == "*" || g.eq_ignore_ascii_case(target_group))
    }

    /// Render principal summary as compact JSON for `GET /api/v1/whoami`.
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(128);
        out.push_str("{\"subject\":");
        push_json_str(&mut out, &self.subject);
        out.push_str(",\"role\":");
        push_json_str(&mut out, self.role.as_str());
        out.push_str(",\"auth_method\":");
        push_json_str(&mut out, &self.auth_method);
        out.push_str(",\"groups\":[");
        for (i, g) in self.groups.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_json_str(&mut out, g);
        }
        out.push_str("]}");
        out
    }
}

/// Authentication / authorization failure mapped cleanly to HTTP 401 or 403.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    Unauthorized(String),
    Forbidden(String),
}

impl AuthError {
    /// HTTP status code (`401 Unauthorized` vs `403 Forbidden`).
    pub const fn status_code(&self) -> StatusCode {
        match self {
            Self::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            Self::Forbidden(_) => StatusCode::FORBIDDEN,
        }
    }

    /// JSON error body string.
    pub fn to_json(&self) -> String {
        match self {
            Self::Unauthorized(m) | Self::Forbidden(m) => json_error(m),
        }
    }
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthorized(m) => write!(f, "unauthorized: {m}"),
            Self::Forbidden(m) => write!(f, "forbidden: {m}"),
        }
    }
}

impl std::error::Error for AuthError {}

// ============================================================================
// 2. Auth Configuration, Base64url & Native Rust JWT/OIDC Verifier
// ============================================================================

/// Static API token rule bound to a subject, RBAC role, and worker-group scopes.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TokenRule {
    pub subject: String,
    pub token: String,
    pub token_env: String,
    pub role: Role,
    pub groups: Vec<String>,
}

impl Default for TokenRule {
    fn default() -> Self {
        Self {
            subject: "api-user".to_owned(),
            token: String::new(),
            token_env: String::new(),
            role: Role::Viewer,
            groups: vec!["*".to_owned()],
        }
    }
}

/// Standard RSA JWK key entry (`kty = "RSA"`, Base64url `n` & `e`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RsaJwk {
    pub kid: String,
    pub n: String,
    pub e: String,
}

/// JWT / OIDC verification configuration (`HS256` and/or `RS256` JWKS).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct JwtConfig {
    pub enabled: bool,
    pub hs256_secret: String,
    pub hs256_secret_env: String,
    pub rs256_jwks: Vec<RsaJwk>,
    pub jwks_url: String,
    pub issuer: String,
    pub audience: String,
    pub role_claim: String,
    pub groups_claim: String,
    pub tls: ClientTlsConfig,
}

impl Default for JwtConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            hs256_secret: String::new(),
            hs256_secret_env: String::new(),
            rs256_jwks: Vec::new(),
            jwks_url: String::new(),
            issuer: String::new(),
            audience: String::new(),
            role_claim: "role".to_owned(),
            groups_claim: "groups".to_owned(),
            tls: ClientTlsConfig::default(),
        }
    }
}

/// mTLS X.509 client-certificate identity rule mapping `CN`, `OU`, or `SAN URI` (`SPIFFE`)
/// to a Control Plane RBAC role and worker-group scopes.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MtlsRoleRule {
    /// Exact or wildcard (`prefix*` / `*suffix`) match against Subject Common Name (`CN`).
    pub match_cn: String,
    /// Exact or wildcard match against any Subject Organizational Unit (`OU`).
    pub match_ou: String,
    /// Exact or wildcard match against any Subject Alternative Name `URI` (e.g. `spiffe://...`).
    pub match_san_uri: String,
    pub role: Role,
    pub groups: Vec<String>,
}

impl Default for MtlsRoleRule {
    fn default() -> Self {
        Self {
            match_cn: String::new(),
            match_ou: String::new(),
            match_san_uri: String::new(),
            role: Role::Viewer,
            groups: vec!["*".to_owned()],
        }
    }
}

/// Extracted Subject and SAN attributes from a DER-encoded X.509 v3 client certificate.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct X509ClientIdentity {
    pub common_name: Option<String>,
    pub org_units: Vec<String>,
    pub san_uris: Vec<String>,
    pub san_dns: Vec<String>,
}

impl X509ClientIdentity {
    /// Choose the most specific subject identifier for RBAC & audit logging.
    pub fn primary_subject(&self) -> String {
        if let Some(uri) = self.san_uris.first() {
            return uri.clone();
        }
        if let Some(ref cn) = self.common_name {
            return cn.clone();
        }
        if let Some(dns) = self.san_dns.first() {
            return dns.clone();
        }
        "mtls-client".to_owned()
    }
}

/// Native Rust ASN.1 DER X.509 v3 parser extracting Subject `CN`, `OU`, and `subjectAltName`
/// `URI`/`DNS` entries without external crates (`#![forbid(unsafe_code)]`).
///
/// # Errors
/// Returns a diagnostic string if the DER structure is truncated or malformed.
pub fn extract_x509_client_identity(cert_der: &[u8]) -> Result<X509ClientIdentity, String> {
    let mut pos = 0;
    let (tag, cert_seq) = read_der_tlv_checked(cert_der, &mut pos)?;
    if tag != 0x30 {
        return Err("X.509 certificate root is not an ASN.1 SEQUENCE".to_owned());
    }
    let mut cpos = 0;
    let (tbs_tag, tbs) = read_der_tlv_checked(cert_seq, &mut cpos)?;
    if tbs_tag != 0x30 {
        return Err("X.509 TBSCertificate is not an ASN.1 SEQUENCE".to_owned());
    }

    let mut tpos = 0;
    // Optional [0] EXPLICIT version
    if tbs.get(tpos).copied() == Some(0xA0) {
        let _ = read_der_tlv_checked(tbs, &mut tpos)?;
    }
    // serialNumber, signature, issuer, validity
    for _ in 0..4 {
        let _ = read_der_tlv_checked(tbs, &mut tpos)?;
    }
    // subject (Name ::= SEQUENCE OF RelativeDistinguishedName)
    let (subj_tag, subj_bytes) = read_der_tlv_checked(tbs, &mut tpos)?;
    if subj_tag != 0x30 {
        return Err("X.509 subject is not an ASN.1 SEQUENCE".to_owned());
    }

    let mut id = X509ClientIdentity::default();
    parse_x509_name(subj_bytes, &mut id);

    // subjectPublicKeyInfo
    let _ = read_der_tlv_checked(tbs, &mut tpos)?;
    // Walk optional fields ([1] issuerUniqueID, [2] subjectUniqueID, [3] extensions)
    while tpos < tbs.len() {
        let (ftag, fval) = read_der_tlv_checked(tbs, &mut tpos)?;
        if ftag == 0xA3 {
            parse_x509_extensions(fval, &mut id);
        }
    }
    Ok(id)
}

fn read_der_tlv_checked<'a>(buf: &'a [u8], pos: &mut usize) -> Result<(u8, &'a [u8]), String> {
    let tag = *buf
        .get(*pos)
        .ok_or_else(|| "unexpected EOF reading DER tag".to_owned())?;
    *pos += 1;
    let first = *buf
        .get(*pos)
        .ok_or_else(|| "unexpected EOF reading DER length".to_owned())?;
    *pos += 1;
    let len = if first & 0x80 == 0 {
        usize::from(first)
    } else {
        let nbytes = usize::from(first & 0x7F);
        if nbytes == 0 || nbytes > 4 {
            return Err("unsupported ASN.1 DER length encoding".to_owned());
        }
        let mut l = 0usize;
        for _ in 0..nbytes {
            let b = *buf
                .get(*pos)
                .ok_or_else(|| "unexpected EOF reading DER multi-byte length".to_owned())?;
            *pos += 1;
            l = (l << 8) | usize::from(b);
        }
        l
    };
    let end = pos
        .checked_add(len)
        .ok_or_else(|| "ASN.1 DER length overflow".to_owned())?;
    let val = buf
        .get(*pos..end)
        .ok_or_else(|| "ASN.1 DER value truncated".to_owned())?;
    *pos = end;
    Ok((tag, val))
}

fn parse_x509_name(name_bytes: &[u8], out: &mut X509ClientIdentity) {
    // OID 2.5.4.3 (CN): 55 04 03; OID 2.5.4.11 (OU): 55 04 0B
    const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
    const OID_OU: &[u8] = &[0x55, 0x04, 0x0B];
    let mut pos = 0;
    while pos < name_bytes.len() {
        let Ok((set_tag, rdn_set)) = read_der_tlv_checked(name_bytes, &mut pos) else {
            break;
        };
        if set_tag != 0x31 {
            continue;
        }
        let mut rpos = 0;
        while rpos < rdn_set.len() {
            let Ok((atv_tag, atv)) = read_der_tlv_checked(rdn_set, &mut rpos) else {
                break;
            };
            if atv_tag != 0x30 {
                continue;
            }
            let mut apos = 0;
            let Ok((oid_tag, oid)) = read_der_tlv_checked(atv, &mut apos) else {
                continue;
            };
            let Ok((_, val)) = read_der_tlv_checked(atv, &mut apos) else {
                continue;
            };
            if oid_tag == 0x06
                && let Ok(s) = std::str::from_utf8(val)
            {
                let trimmed = s.trim();
                if oid == OID_CN && !trimmed.is_empty() && out.common_name.is_none() {
                    out.common_name = Some(trimmed.to_owned());
                } else if oid == OID_OU && !trimmed.is_empty() {
                    out.org_units.push(trimmed.to_owned());
                }
            }
        }
    }
}

fn parse_x509_extensions(ext_wrapper: &[u8], out: &mut X509ClientIdentity) {
    // OID 2.5.29.17 (subjectAltName): 55 1D 11
    const OID_SAN: &[u8] = &[0x55, 0x1D, 0x11];
    let mut wpos = 0;
    let Ok((seq_tag, exts)) = read_der_tlv_checked(ext_wrapper, &mut wpos) else {
        return;
    };
    if seq_tag != 0x30 {
        return;
    }
    let mut pos = 0;
    while pos < exts.len() {
        let Ok((etag, ext_seq)) = read_der_tlv_checked(exts, &mut pos) else {
            break;
        };
        if etag != 0x30 {
            continue;
        }
        let mut epos = 0;
        let Ok((oid_tag, oid)) = read_der_tlv_checked(ext_seq, &mut epos) else {
            continue;
        };
        if oid_tag != 0x06 || oid != OID_SAN {
            continue;
        }
        // Optional BOOLEAN critical flag before OCTET STRING extnValue
        let Ok((mut vtag, mut vbytes)) = read_der_tlv_checked(ext_seq, &mut epos) else {
            continue;
        };
        if vtag == 0x01 {
            let Ok(next) = read_der_tlv_checked(ext_seq, &mut epos) else {
                continue;
            };
            vtag = next.0;
            vbytes = next.1;
        }
        if vtag != 0x04 {
            continue;
        }
        let mut spos = 0;
        let Ok((gseq_tag, gnames)) = read_der_tlv_checked(vbytes, &mut spos) else {
            continue;
        };
        if gseq_tag != 0x30 {
            continue;
        }
        let mut gpos = 0;
        while gpos < gnames.len() {
            let Ok((gtag, gval)) = read_der_tlv_checked(gnames, &mut gpos) else {
                break;
            };
            if let Ok(s) = std::str::from_utf8(gval) {
                let t = s.trim();
                if gtag == 0x86 && !t.is_empty() {
                    // uniformResourceIdentifier [6] IA5String
                    out.san_uris.push(t.to_owned());
                } else if gtag == 0x82 && !t.is_empty() {
                    // dNSName [2] IA5String
                    out.san_dns.push(t.to_owned());
                }
            }
        }
    }
}

fn mtls_pattern_matches(pattern: &str, value: &str) -> bool {
    let p = pattern.trim();
    if p.is_empty() || p == "*" {
        return true;
    }
    if let Some(prefix) = p.strip_suffix('*') {
        value.starts_with(prefix)
    } else if let Some(suffix) = p.strip_prefix('*') {
        value.ends_with(suffix)
    } else {
        value.eq_ignore_ascii_case(p)
    }
}

fn mtls_rule_matches(rule: &MtlsRoleRule, id: &X509ClientIdentity) -> bool {
    if rule.match_cn.trim().is_empty()
        && rule.match_ou.trim().is_empty()
        && rule.match_san_uri.trim().is_empty()
    {
        return false;
    }
    if !rule.match_cn.trim().is_empty()
        && !id
            .common_name
            .as_deref()
            .is_some_and(|cn| mtls_pattern_matches(&rule.match_cn, cn))
    {
        return false;
    }
    if !rule.match_ou.trim().is_empty()
        && !id
            .org_units
            .iter()
            .any(|ou| mtls_pattern_matches(&rule.match_ou, ou))
    {
        return false;
    }
    if !rule.match_san_uri.trim().is_empty()
        && !id
            .san_uris
            .iter()
            .any(|u| mtls_pattern_matches(&rule.match_san_uri, u))
    {
        return false;
    }
    true
}

/// Combined Leader / Control Plane authentication & RBAC configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuthConfig {
    pub tokens: Vec<TokenRule>,
    pub jwt: JwtConfig,
    pub mtls_rules: Vec<MtlsRoleRule>,
    pub saml: crate::control::saml::SamlConfig,
}

/// URL-safe Base64 encoding without padding (RFC 4648 §5).
pub fn base64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if i + 1 < input.len() {
            out.push(TABLE[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
        }
        if i + 2 < input.len() {
            out.push(TABLE[(b2 & 0x3F) as usize] as char);
        }
        i += 3;
    }
    out
}

/// URL-safe (or standard) Base64 decoding supporting optional `=` padding.
pub fn base64url_decode(raw: &str) -> Option<Vec<u8>> {
    let bytes: Vec<u8> = raw
        .bytes()
        .filter(|b| !b.is_ascii_whitespace() && *b != b'=')
        .collect();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let mut i = 0;
    while i < bytes.len() {
        let v0 = b64_val(bytes[i])?;
        let v1 = b64_val(*bytes.get(i + 1)?)?;
        out.push((v0 << 2) | (v1 >> 4));
        if let Some(&b2) = bytes.get(i + 2) {
            let v2 = b64_val(b2)?;
            out.push((v1 << 4) | (v2 >> 2));
            if let Some(&b3) = bytes.get(i + 3) {
                let v3 = b64_val(b3)?;
                out.push((v2 << 6) | v3);
            }
        }
        i += 4;
    }
    Some(out)
}

#[inline]
const fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

/// Encode big-endian unsigned integer bytes `(n, e)` into ASN.1 DER PKCS#1 `RSAPublicKey`
/// directly consumable by `ring::signature::RSA_PKCS1_2048_8192_SHA256`.
///
/// # Errors
/// Returns an error string if modulus `n_be` or exponent `e_be` is empty.
pub fn encode_rsa_pkcs1_der(n_be: &[u8], e_be: &[u8]) -> Result<Vec<u8>, String> {
    if n_be.is_empty() || e_be.is_empty() {
        return Err("RSA JWK modulus or exponent is empty".to_owned());
    }
    let mut seq_body = Vec::with_capacity(n_be.len() + e_be.len() + 16);
    push_der_uint(&mut seq_body, n_be);
    push_der_uint(&mut seq_body, e_be);
    let mut out = Vec::with_capacity(seq_body.len() + 8);
    out.push(0x30); // ASN.1 SEQUENCE
    push_der_len(&mut out, seq_body.len());
    out.extend_from_slice(&seq_body);
    Ok(out)
}

fn push_der_uint(out: &mut Vec<u8>, raw_be: &[u8]) {
    let mut slice = raw_be;
    while slice.len() > 1 && slice[0] == 0 {
        slice = &slice[1..];
    }
    let needs_zero = slice[0] & 0x80 != 0;
    out.push(0x02); // ASN.1 INTEGER
    push_der_len(out, slice.len() + usize::from(needs_zero));
    if needs_zero {
        out.push(0x00);
    }
    out.extend_from_slice(slice);
}

fn push_der_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        #[allow(clippy::cast_possible_truncation)]
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        #[allow(clippy::cast_possible_truncation)]
        out.push(len as u8);
    } else {
        out.push(0x82);
        #[allow(clippy::cast_possible_truncation)]
        out.push((len >> 8) as u8);
        #[allow(clippy::cast_possible_truncation)]
        out.push((len & 0xFF) as u8);
    }
}

/// Parse an OIDC JWKS JSON payload (`{"keys":[{"kty":"RSA","kid":"...","n":"...","e":"..."}]}`).
///
/// # Errors
/// Returns a diagnostic string on invalid JSON.
pub fn parse_jwks_json(raw: &[u8]) -> Result<Vec<RsaJwk>, String> {
    let mut out = Vec::new();
    let ok = mini_json::for_each_object_field(raw, |k, v| {
        if k != "keys" {
            return;
        }
        let _ = mini_json::for_each_array_item(v, |item| {
            let mut kty = String::new();
            let mut jwk = RsaJwk::default();
            let _ = mini_json::for_each_object_field(item, |jk, jv| match jk {
                "kty" => kty = mini_json::value_as_string(jv),
                "kid" => jwk.kid = mini_json::value_as_string(jv),
                "n" => jwk.n = mini_json::value_as_string(jv),
                "e" => jwk.e = mini_json::value_as_string(jv),
                _ => {}
            });
            if kty == "RSA" && !jwk.n.is_empty() && !jwk.e.is_empty() {
                out.push(jwk);
            }
        });
    });
    if !ok {
        return Err("invalid JWKS JSON document".to_owned());
    }
    Ok(out)
}

/// Sign a compact HS256 JWT (helper for internal service tokens and deterministic tests).
pub fn sign_hs256_jwt(claims_json: &str, secret: &[u8]) -> String {
    let header_b64 = base64url_encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let payload_b64 = base64url_encode(claims_json.as_bytes());
    let signing_input = format!("{header_b64}.{payload_b64}");
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let tag = hmac::sign(&key, signing_input.as_bytes());
    let sig_b64 = base64url_encode(tag.as_ref());
    format!("{signing_input}.{sig_b64}")
}

#[derive(Debug, Clone)]
struct ResolvedToken {
    subject: String,
    token: String,
    role: Role,
    groups: Vec<String>,
}

/// Compiled thread-safe RBAC & OIDC/JWT/SAML/mTLS authentication manager.
#[derive(Debug)]
pub struct AuthManager {
    tokens: Vec<ResolvedToken>,
    mtls_rules: Vec<MtlsRoleRule>,
    saml: crate::control::saml::SamlConfig,
    saml_hs256_secret: Option<Vec<u8>>,
    jwt_enabled: bool,
    hs256_secret: Option<Vec<u8>>,
    rsa_keys: RwLock<Vec<(String, Vec<u8>)>>,
    jwks_url: String,
    issuer: String,
    audience: String,
    role_claim: String,
    groups_claim: String,
    http_client: Option<HallowHttpClient>,
}

impl AuthManager {
    /// Compile an [`AuthManager`] from declarative [`AuthConfig`].
    ///
    /// # Errors
    /// Returns a diagnostic string if static RSA JWKs or TLS config are invalid.
    pub fn from_config(cfg: &AuthConfig) -> Result<Self, String> {
        let mut tokens = Vec::with_capacity(cfg.tokens.len());
        for rule in &cfg.tokens {
            if let Some(secret) = resolve_secret(&rule.token_env, &rule.token) {
                tokens.push(ResolvedToken {
                    subject: if rule.subject.trim().is_empty() {
                        "api-user".to_owned()
                    } else {
                        rule.subject.clone()
                    },
                    token: secret,
                    role: rule.role,
                    groups: if rule.groups.is_empty() {
                        vec!["*".to_owned()]
                    } else {
                        rule.groups.clone()
                    },
                });
            }
        }

        let hs256_secret = resolve_secret(&cfg.jwt.hs256_secret_env, &cfg.jwt.hs256_secret)
            .map(String::into_bytes);

        let mut rsa_keys = Vec::with_capacity(cfg.jwt.rs256_jwks.len());
        for jwk in &cfg.jwt.rs256_jwks {
            let n = base64url_decode(&jwk.n)
                .ok_or_else(|| format!("invalid base64url n in JWK '{}'", jwk.kid))?;
            let e = base64url_decode(&jwk.e)
                .ok_or_else(|| format!("invalid base64url e in JWK '{}'", jwk.kid))?;
            let der = encode_rsa_pkcs1_der(&n, &e)?;
            rsa_keys.push((jwk.kid.clone(), der));
        }

        let http_client = if cfg.jwt.enabled && !cfg.jwt.jwks_url.trim().is_empty() {
            Some(
                build_http_client(&cfg.jwt.tls, false)
                    .map_err(|e| format!("failed to build JWKS HTTP client: {e}"))?,
            )
        } else {
            None
        };

        let mtls_rules = cfg
            .mtls_rules
            .iter()
            .map(|r| {
                let mut cloned = r.clone();
                if cloned.groups.is_empty() {
                    cloned.groups = vec!["*".to_owned()];
                }
                cloned
            })
            .collect();

        let saml_hs256_secret = if cfg.saml.enabled {
            resolve_secret(&cfg.saml.session_secret_env, &cfg.saml.session_secret)
                .map(String::into_bytes)
        } else {
            None
        };

        Ok(Self {
            tokens,
            mtls_rules,
            saml: cfg.saml.clone(),
            saml_hs256_secret,
            jwt_enabled: cfg.jwt.enabled,
            hs256_secret,
            rsa_keys: RwLock::new(rsa_keys),
            jwks_url: cfg.jwt.jwks_url.trim().to_owned(),
            issuer: cfg.jwt.issuer.trim().to_owned(),
            audience: cfg.jwt.audience.trim().to_owned(),
            role_claim: if cfg.jwt.role_claim.trim().is_empty() {
                "role".to_owned()
            } else {
                cfg.jwt.role_claim.trim().to_owned()
            },
            groups_claim: if cfg.jwt.groups_claim.trim().is_empty() {
                "groups".to_owned()
            } else {
                cfg.jwt.groups_claim.trim().to_owned()
            },
            http_client,
        })
    }

    /// Returns `true` when at least one static token, JWT, SAML, or mTLS rule is configured.
    pub fn is_enforced(&self) -> bool {
        !self.tokens.is_empty()
            || self.jwt_enabled
            || self.saml.enabled
            || !self.mtls_rules.is_empty()
    }

    /// Access active SAML 2.0 SP configuration.
    pub const fn saml_config(&self) -> &crate::control::saml::SamlConfig {
        &self.saml
    }

    /// Returns `true` when mTLS client-certificate RBAC rules are configured.
    pub fn mtls_enabled(&self) -> bool {
        !self.mtls_rules.is_empty()
    }

    /// Returns `true` when OIDC/JWT verification is enabled.
    pub const fn jwt_enabled(&self) -> bool {
        self.jwt_enabled
    }

    /// Fetch and refresh RSA public keys from the configured OIDC `jwks_url`.
    ///
    /// # Errors
    /// Returns an error string if the HTTP request fails or returns invalid JWKS JSON.
    pub async fn refresh_jwks(&self) -> Result<usize, String> {
        let Some(ref client) = self.http_client else {
            return Err("jwks_url is not configured".to_owned());
        };
        let req = Request::builder()
            .method(Method::GET)
            .uri(&self.jwks_url)
            .body(Full::new(Bytes::new()))
            .map_err(|e| format!("invalid jwks_url: {e}"))?;
        let resp = tokio::time::timeout(Duration::from_secs(10), client.request(req))
            .await
            .map_err(|_| "JWKS fetch timed out".to_owned())?
            .map_err(|e| format!("JWKS fetch failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("JWKS endpoint returned HTTP {}", resp.status()));
        }
        let body = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| format!("failed to read JWKS body: {e}"))?
            .to_bytes();
        if body.len() > MAX_HTTP_RESPONSE_BYTES {
            return Err("JWKS response exceeds size limit".to_owned());
        }
        let jwks = parse_jwks_json(&body)?;
        let mut compiled = Vec::with_capacity(jwks.len());
        for jwk in jwks {
            if let (Some(n), Some(e)) = (base64url_decode(&jwk.n), base64url_decode(&jwk.e))
                && let Ok(der) = encode_rsa_pkcs1_der(&n, &e)
            {
                compiled.push((jwk.kid, der));
            }
        }
        let count = compiled.len();
        if let Ok(mut guard) = self.rsa_keys.write() {
            *guard = compiled;
        }
        Ok(count)
    }

    /// Authenticate an HTTP request from `Authorization: Bearer ...` or `X-Hallow-Token`.
    ///
    /// # Errors
    /// Returns [`AuthError::Unauthorized`] when credentials are missing or invalid.
    pub fn authenticate(&self, headers: &HeaderMap) -> Result<Principal, AuthError> {
        self.authenticate_with_peer_cert(headers, None)
    }

    /// Authenticate an HTTP request using Bearer/Token headers OR a verified mTLS peer X.509
    /// certificate (`CN` / `OU` / `SPIFFE` SAN URI matched against `mtls_rules`).
    ///
    /// # Errors
    /// Returns [`AuthError::Unauthorized`] when neither headers nor peer cert satisfy any rule.
    pub fn authenticate_with_peer_cert(
        &self,
        headers: &HeaderMap,
        peer_cert_der: Option<&[u8]>,
    ) -> Result<Principal, AuthError> {
        if !self.is_enforced() {
            return Ok(Principal {
                subject: "local-admin".to_owned(),
                role: Role::Admin,
                groups: vec!["*".to_owned()],
                auth_method: "open".to_owned(),
            });
        }
        if let Some(token) = extract_token(headers) {
            for rule in &self.tokens {
                if constant_time_eq(token.as_bytes(), rule.token.as_bytes()) {
                    return Ok(Principal {
                        subject: rule.subject.clone(),
                        role: rule.role,
                        groups: rule.groups.clone(),
                        auth_method: "token".to_owned(),
                    });
                }
            }
            if (self.jwt_enabled || self.saml.enabled)
                && token.bytes().filter(|&b| b == b'.').count() == 2
            {
                return self.verify_jwt(token);
            }
            return Err(AuthError::Unauthorized("invalid credentials".to_owned()));
        }
        if !self.mtls_rules.is_empty()
            && let Some(cert_der) = peer_cert_der
        {
            let id = extract_x509_client_identity(cert_der).map_err(|e| {
                AuthError::Unauthorized(format!("invalid mTLS client certificate: {e}"))
            })?;
            for rule in &self.mtls_rules {
                if mtls_rule_matches(rule, &id) {
                    return Ok(Principal {
                        subject: id.primary_subject(),
                        role: rule.role,
                        groups: rule.groups.clone(),
                        auth_method: "mtls".to_owned(),
                    });
                }
            }
            return Err(AuthError::Unauthorized(format!(
                "mTLS client certificate '{}' matched no RBAC rule",
                id.primary_subject()
            )));
        }
        Err(AuthError::Unauthorized(
            "missing Bearer token, X-Hallow-Token header, or authorized mTLS client certificate"
                .to_owned(),
        ))
    }

    /// Authenticate AND enforce RBAC role & worker-group scope in one call.
    ///
    /// # Errors
    /// Returns `401 Unauthorized` on bad credentials or `403 Forbidden` on insufficient permissions.
    pub fn authorize(
        &self,
        headers: &HeaderMap,
        action: Action,
        group: Option<&str>,
    ) -> Result<Principal, AuthError> {
        self.authorize_with_peer_cert(headers, None, action, group)
    }

    /// Authenticate (with optional verified mTLS peer certificate) AND enforce RBAC role & group scope.
    ///
    /// # Errors
    /// Returns `401 Unauthorized` on bad credentials or `403 Forbidden` on insufficient permissions.
    pub fn authorize_with_peer_cert(
        &self,
        headers: &HeaderMap,
        peer_cert_der: Option<&[u8]>,
        action: Action,
        group: Option<&str>,
    ) -> Result<Principal, AuthError> {
        let principal = self.authenticate_with_peer_cert(headers, peer_cert_der)?;
        if !principal.allows(action, group) {
            return Err(AuthError::Forbidden(format!(
                "principal '{}' (role={}) is not permitted to perform {:?} on group '{}'",
                principal.subject,
                principal.role.as_str(),
                action,
                group.unwrap_or("*")
            )));
        }
        Ok(principal)
    }

    /// Verify a raw JWT string (`HS256` or `RS256`) and validate its claims against this manager.
    ///
    /// # Errors
    /// Returns [`AuthError::Unauthorized`] if the token is malformed, fails signature
    /// verification, or violates issuer/audience/expiration constraints.
    pub fn verify_jwt_token(&self, token: &str) -> Result<Principal, AuthError> {
        self.verify_jwt(token)
    }

    fn verify_jwt(&self, token: &str) -> Result<Principal, AuthError> {
        let mut parts = token.split('.');
        let (Some(h_b64), Some(p_b64), Some(s_b64), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(AuthError::Unauthorized("malformed JWT".to_owned()));
        };
        let header_bytes = base64url_decode(h_b64)
            .ok_or_else(|| AuthError::Unauthorized("invalid JWT header encoding".to_owned()))?;
        let payload_bytes = base64url_decode(p_b64)
            .ok_or_else(|| AuthError::Unauthorized("invalid JWT payload encoding".to_owned()))?;
        let sig_bytes = base64url_decode(s_b64)
            .ok_or_else(|| AuthError::Unauthorized("invalid JWT signature encoding".to_owned()))?;

        let mut alg = String::new();
        let mut kid = String::new();
        if !mini_json::for_each_object_field(&header_bytes, |k, v| match k {
            "alg" => alg = mini_json::value_as_string(v),
            "kid" => kid = mini_json::value_as_string(v),
            _ => {}
        }) {
            return Err(AuthError::Unauthorized(
                "invalid JWT header JSON".to_owned(),
            ));
        }

        let signing_input = format!("{h_b64}.{p_b64}");
        let mut verified_as_saml = false;
        match alg.as_str() {
            "HS256" => {
                let mut ok = false;
                if self.jwt_enabled
                    && let Some(ref secret) = self.hs256_secret
                {
                    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
                    if hmac::verify(&key, signing_input.as_bytes(), &sig_bytes).is_ok() {
                        ok = true;
                    }
                }
                if !ok
                    && self.saml.enabled
                    && let Some(ref ssec) = self.saml_hs256_secret
                {
                    let key = hmac::Key::new(hmac::HMAC_SHA256, ssec);
                    if hmac::verify(&key, signing_input.as_bytes(), &sig_bytes).is_ok() {
                        ok = true;
                        verified_as_saml = true;
                    }
                }
                if !ok {
                    if self.hs256_secret.is_none() && self.saml_hs256_secret.is_none() {
                        return Err(AuthError::Unauthorized(
                            "HS256 JWT verification is not configured".to_owned(),
                        ));
                    }
                    return Err(AuthError::Unauthorized(
                        "invalid HS256 JWT signature".to_owned(),
                    ));
                }
            }
            "RS256" => {
                let keys = self
                    .rsa_keys
                    .read()
                    .map_err(|_| AuthError::Unauthorized("JWKS lock poisoned".to_owned()))?;
                let mut verified = false;
                for (k_id, der) in keys.iter() {
                    if !kid.is_empty() && !k_id.is_empty() && *k_id != kid {
                        continue;
                    }
                    let pk = signature::UnparsedPublicKey::new(
                        &signature::RSA_PKCS1_2048_8192_SHA256,
                        der,
                    );
                    if pk.verify(signing_input.as_bytes(), &sig_bytes).is_ok() {
                        verified = true;
                        break;
                    }
                }
                if !verified {
                    return Err(AuthError::Unauthorized(
                        "invalid RS256 JWT signature".to_owned(),
                    ));
                }
            }
            other => {
                return Err(AuthError::Unauthorized(format!(
                    "unsupported JWT alg '{other}'"
                )));
            }
        }

        self.parse_and_validate_claims(&payload_bytes, &alg, verified_as_saml)
    }

    #[allow(clippy::too_many_lines)]
    fn parse_and_validate_claims(
        &self,
        payload_bytes: &[u8],
        alg: &str,
        verified_as_saml: bool,
    ) -> Result<Principal, AuthError> {
        let mut sub = String::new();
        let mut iss = String::new();
        let mut aud_list: Vec<String> = Vec::new();
        let mut exp: Option<i64> = None;
        let mut nbf: Option<i64> = None;
        let mut role_str = String::new();
        let mut groups: Vec<String> = Vec::new();

        let role_claim_key = if verified_as_saml {
            "role"
        } else {
            self.role_claim.as_str()
        };
        let groups_claim_key = if verified_as_saml {
            "groups"
        } else {
            self.groups_claim.as_str()
        };

        let ok = mini_json::for_each_object_field(payload_bytes, |k, v| {
            if k == "sub" {
                sub = mini_json::value_as_string(v);
            } else if k == "iss" {
                iss = mini_json::value_as_string(v);
            } else if k == "aud" {
                if v.starts_with(b"[") {
                    let _ = mini_json::for_each_array_item(v, |item| {
                        aud_list.push(mini_json::value_as_string(item));
                    });
                } else {
                    aud_list.push(mini_json::value_as_string(v));
                }
            } else if k == "exp" {
                exp = std::str::from_utf8(v)
                    .ok()
                    .and_then(|s| s.trim().parse().ok());
            } else if k == "nbf" {
                nbf = std::str::from_utf8(v)
                    .ok()
                    .and_then(|s| s.trim().parse().ok());
            } else if k == role_claim_key {
                role_str = mini_json::value_as_string(v);
            } else if k == groups_claim_key {
                if v.starts_with(b"[") {
                    let _ = mini_json::for_each_array_item(v, |item| {
                        groups.push(mini_json::value_as_string(item));
                    });
                } else {
                    for part in mini_json::value_as_string(v).split(',') {
                        let t = part.trim();
                        if !t.is_empty() {
                            groups.push(t.to_owned());
                        }
                    }
                }
            }
        });
        if !ok {
            return Err(AuthError::Unauthorized(
                "invalid JWT claims JSON".to_owned(),
            ));
        }

        let now_secs = i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
        )
        .unwrap_or(i64::MAX);

        if let Some(e) = exp
            && now_secs > e.saturating_add(JWT_CLOCK_SKEW_SECS)
        {
            return Err(AuthError::Unauthorized("JWT has expired".to_owned()));
        }
        if let Some(n) = nbf
            && now_secs.saturating_add(JWT_CLOCK_SKEW_SECS) < n
        {
            return Err(AuthError::Unauthorized("JWT is not yet valid".to_owned()));
        }
        if verified_as_saml {
            if !self.saml.entity_id.trim().is_empty()
                && !iss.is_empty()
                && iss != self.saml.entity_id.trim()
            {
                return Err(AuthError::Unauthorized(
                    "SAML session JWT issuer mismatch".to_owned(),
                ));
            }
        } else {
            if !self.issuer.is_empty() && iss != self.issuer {
                return Err(AuthError::Unauthorized("JWT issuer mismatch".to_owned()));
            }
            if !self.audience.is_empty() && !aud_list.iter().any(|a| a == &self.audience) {
                return Err(AuthError::Unauthorized("JWT audience mismatch".to_owned()));
            }
        }

        let role = Role::parse(&role_str).unwrap_or(Role::Viewer);
        if groups.is_empty() {
            groups.push("*".to_owned());
        }
        Ok(Principal {
            subject: if sub.is_empty() {
                "oidc-user".to_owned()
            } else {
                sub
            },
            role,
            groups,
            auth_method: if verified_as_saml {
                "saml".to_owned()
            } else {
                format!("jwt:{alg}")
            },
        })
    }
}

fn extract_token(headers: &HeaderMap) -> Option<&str> {
    if let Some(auth) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok())
        && let Some(tok) = auth.strip_prefix("Bearer ")
        && !tok.trim().is_empty()
    {
        return Some(tok.trim());
    }
    headers
        .get("x-hallow-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

// ============================================================================
// 3. Tamper-Evident SHA-256 Hash-Chained Audit Log
// ============================================================================

/// One immutable cryptographically chained audit event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub seq: u64,
    pub timestamp_ns: u64,
    pub actor: String,
    pub role: String,
    pub action: String,
    pub resource: String,
    pub outcome: String,
    pub details: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

impl AuditEntry {
    /// Compute canonical SHA-256 hash binding this entry to `prev_hash`.
    #[allow(clippy::too_many_arguments)]
    pub fn compute_hash(
        prev_hash: &str,
        seq: u64,
        timestamp_ns: u64,
        actor: &str,
        role: &str,
        action: &str,
        resource: &str,
        outcome: &str,
        details: &str,
    ) -> String {
        let mut ctx = digest::Context::new(&digest::SHA256);
        let canonical = format!(
            "{prev_hash}|{seq}|{timestamp_ns}|{actor}|{role}|{action}|{resource}|{outcome}|{details}"
        );
        ctx.update(canonical.as_bytes());
        hex_encode(ctx.finish().as_ref())
    }

    /// Serialize entry as single-line JSON (used in `audit.jsonl` and API responses).
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(256);
        self.write_json(&mut out);
        out
    }

    /// Append JSON representation into `out`.
    pub fn write_json(&self, out: &mut String) {
        let _ = write!(
            out,
            "{{\"seq\":{},\"timestamp_ns\":{},\"actor\":",
            self.seq, self.timestamp_ns
        );
        push_json_str(out, &self.actor);
        out.push_str(",\"role\":");
        push_json_str(out, &self.role);
        out.push_str(",\"action\":");
        push_json_str(out, &self.action);
        out.push_str(",\"resource\":");
        push_json_str(out, &self.resource);
        out.push_str(",\"outcome\":");
        push_json_str(out, &self.outcome);
        out.push_str(",\"details\":");
        push_json_str(out, &self.details);
        out.push_str(",\"prev_hash\":");
        push_json_str(out, &self.prev_hash);
        out.push_str(",\"entry_hash\":");
        push_json_str(out, &self.entry_hash);
        out.push('}');
    }

    fn from_json(line: &str) -> Result<Self, String> {
        let mut entry = Self {
            seq: 0,
            timestamp_ns: 0,
            actor: String::new(),
            role: String::new(),
            action: String::new(),
            resource: String::new(),
            outcome: String::new(),
            details: String::new(),
            prev_hash: String::new(),
            entry_hash: String::new(),
        };
        let ok = mini_json::for_each_object_field(line.as_bytes(), |k, v| match k {
            "seq" => {
                entry.seq = std::str::from_utf8(v)
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
            }
            "timestamp_ns" => {
                entry.timestamp_ns = std::str::from_utf8(v)
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
            }
            "actor" => entry.actor = mini_json::value_as_string(v),
            "role" => entry.role = mini_json::value_as_string(v),
            "action" => entry.action = mini_json::value_as_string(v),
            "resource" => entry.resource = mini_json::value_as_string(v),
            "outcome" => entry.outcome = mini_json::value_as_string(v),
            "details" => entry.details = mini_json::value_as_string(v),
            "prev_hash" => entry.prev_hash = mini_json::value_as_string(v),
            "entry_hash" => entry.entry_hash = mini_json::value_as_string(v),
            _ => {}
        });
        if !ok || entry.seq == 0 {
            return Err("malformed audit JSON line".to_owned());
        }
        Ok(entry)
    }
}

/// Cryptographic chain verification result returned by `GET /api/v1/audit/verify`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditVerifyReport {
    pub valid: bool,
    pub entries_checked: usize,
    pub head_hash: String,
    pub broken_at_seq: Option<u64>,
    pub error: Option<String>,
}

impl AuditVerifyReport {
    /// Serialize verification summary as compact JSON.
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(192);
        let _ = write!(
            out,
            "{{\"valid\":{},\"entries_checked\":{},\"head_hash\":",
            self.valid, self.entries_checked
        );
        push_json_str(&mut out, &self.head_hash);
        match self.broken_at_seq {
            Some(seq) => {
                let _ = write!(out, ",\"broken_at_seq\":{seq}");
            }
            None => out.push_str(",\"broken_at_seq\":null"),
        }
        out.push_str(",\"error\":");
        match self.error {
            Some(ref err) => push_json_str(&mut out, err),
            None => out.push_str("null"),
        }
        out.push('}');
        out
    }
}

#[derive(Debug)]
struct AuditInner {
    next_seq: u64,
    head_hash: String,
    ring: VecDeque<AuditEntry>,
}

/// Append-only SHA-256 hash-chained audit trail with optional JSONL persistence.
#[derive(Debug)]
pub struct AuditLog {
    file_path: Option<PathBuf>,
    inner: Mutex<AuditInner>,
}

impl AuditLog {
    /// Open or create an audit log (in-memory only if `file_path` is `None`).
    ///
    /// # Errors
    /// Returns an error string if the existing JSONL file cannot be read.
    pub fn open(file_path: Option<PathBuf>) -> Result<Self, String> {
        let mut inner = AuditInner {
            next_seq: 1,
            head_hash: GENESIS_HASH.to_owned(),
            ring: VecDeque::with_capacity(256),
        };
        if let Some(ref path) = file_path {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create audit dir: {e}"))?;
            }
            if path.exists() {
                let raw = fs::read_to_string(path)
                    .map_err(|e| format!("failed to read audit log '{}': {e}", path.display()))?;
                for line in raw.lines().filter(|l| !l.trim().is_empty()) {
                    if let Ok(entry) = AuditEntry::from_json(line) {
                        inner.next_seq = entry.seq.saturating_add(1);
                        inner.head_hash.clone_from(&entry.entry_hash);
                        if inner.ring.len() >= AUDIT_RING_CAPACITY {
                            inner.ring.pop_front();
                        }
                        inner.ring.push_back(entry);
                    }
                }
            }
        }
        Ok(Self {
            file_path,
            inner: Mutex::new(inner),
        })
    }

    /// Append a new hash-chained audit record and flush to JSONL if configured.
    pub fn record(
        &self,
        principal: &Principal,
        action: &str,
        resource: &str,
        outcome: &str,
        details: &str,
    ) -> AuditEntry {
        let ts = unix_now_ns();
        let Ok(mut guard) = self.inner.lock() else {
            return AuditEntry {
                seq: 0,
                timestamp_ns: ts,
                actor: principal.subject.clone(),
                role: principal.role.as_str().to_owned(),
                action: action.to_owned(),
                resource: resource.to_owned(),
                outcome: outcome.to_owned(),
                details: details.to_owned(),
                prev_hash: GENESIS_HASH.to_owned(),
                entry_hash: GENESIS_HASH.to_owned(),
            };
        };
        let seq = guard.next_seq;
        let prev_hash = guard.head_hash.clone();
        let entry_hash = AuditEntry::compute_hash(
            &prev_hash,
            seq,
            ts,
            &principal.subject,
            principal.role.as_str(),
            action,
            resource,
            outcome,
            details,
        );
        let entry = AuditEntry {
            seq,
            timestamp_ns: ts,
            actor: principal.subject.clone(),
            role: principal.role.as_str().to_owned(),
            action: action.to_owned(),
            resource: resource.to_owned(),
            outcome: outcome.to_owned(),
            details: details.to_owned(),
            prev_hash,
            entry_hash: entry_hash.clone(),
        };
        guard.next_seq = seq.saturating_add(1);
        guard.head_hash = entry_hash;
        if guard.ring.len() >= AUDIT_RING_CAPACITY {
            guard.ring.pop_front();
        }
        guard.ring.push_back(entry.clone());

        if let Some(ref path) = self.file_path
            && let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path)
        {
            let _ = writeln!(f, "{}", entry.to_json());
            let _ = f.flush();
        }
        entry
    }

    /// Query recent audit entries filtered by optional `actor` and `action`.
    pub fn query(
        &self,
        actor: Option<&str>,
        action: Option<&str>,
        limit: usize,
    ) -> Vec<AuditEntry> {
        let Ok(guard) = self.inner.lock() else {
            return Vec::new();
        };
        let max_n = limit.clamp(1, AUDIT_RING_CAPACITY);
        let mut matched: Vec<AuditEntry> = guard
            .ring
            .iter()
            .rev()
            .filter(|e| actor.is_none_or(|a| e.actor.eq_ignore_ascii_case(a)))
            .filter(|e| action.is_none_or(|a| e.action.eq_ignore_ascii_case(a)))
            .take(max_n)
            .cloned()
            .collect();
        matched.reverse();
        matched
    }

    /// Serialize filtered entries as JSON (`{"entries":[...]}`).
    pub fn query_json(&self, actor: Option<&str>, action: Option<&str>, limit: usize) -> String {
        let entries = self.query(actor, action, limit);
        let verify = self.verify_chain();
        let mut out = String::with_capacity(entries.len() * 256 + 128);
        let _ = write!(
            out,
            "{{\"valid\":{},\"entries_checked\":{},\"head_hash\":",
            verify.valid, verify.entries_checked
        );
        push_json_str(&mut out, &verify.head_hash);
        out.push_str(",\"entries\":[");
        for (i, e) in entries.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            e.write_json(&mut out);
        }
        out.push_str("]}");
        out
    }

    /// Cryptographically verify the entire hash chain (from persisted file when configured).
    pub fn verify_chain(&self) -> AuditVerifyReport {
        if let Some(ref path) = self.file_path {
            return Self::verify_file(path);
        }
        let Ok(guard) = self.inner.lock() else {
            return AuditVerifyReport {
                valid: false,
                entries_checked: 0,
                head_hash: GENESIS_HASH.to_owned(),
                broken_at_seq: None,
                error: Some("audit lock poisoned".to_owned()),
            };
        };
        verify_entries_iter(guard.ring.iter())
    }

    /// Verify a persisted `audit.jsonl` file from genesis to tip, catching any byte tampering.
    pub fn verify_file(path: &Path) -> AuditVerifyReport {
        if !path.exists() {
            return AuditVerifyReport {
                valid: true,
                entries_checked: 0,
                head_hash: GENESIS_HASH.to_owned(),
                broken_at_seq: None,
                error: None,
            };
        }
        let raw = match fs::read_to_string(path) {
            Ok(s) => s,
            Err(e) => {
                return AuditVerifyReport {
                    valid: false,
                    entries_checked: 0,
                    head_hash: GENESIS_HASH.to_owned(),
                    broken_at_seq: None,
                    error: Some(format!("failed reading audit file: {e}")),
                };
            }
        };
        let mut parsed = Vec::new();
        for (idx, line) in raw.lines().filter(|l| !l.trim().is_empty()).enumerate() {
            match AuditEntry::from_json(line) {
                Ok(entry) => parsed.push(entry),
                Err(e) => {
                    return AuditVerifyReport {
                        valid: false,
                        entries_checked: idx,
                        head_hash: parsed
                            .last()
                            .map_or_else(|| GENESIS_HASH.to_owned(), |p| p.entry_hash.clone()),
                        broken_at_seq: Some((idx + 1) as u64),
                        error: Some(format!("corrupt JSON at line {}: {e}", idx + 1)),
                    };
                }
            }
        }
        verify_entries_iter(parsed.iter())
    }
}

fn verify_entries_iter<'a, I>(entries: I) -> AuditVerifyReport
where
    I: Iterator<Item = &'a AuditEntry>,
{
    let mut expected_prev = GENESIS_HASH.to_owned();
    let mut checked = 0usize;
    for entry in entries {
        if entry.prev_hash != expected_prev {
            return AuditVerifyReport {
                valid: false,
                entries_checked: checked,
                head_hash: expected_prev.clone(),
                broken_at_seq: Some(entry.seq),
                error: Some(format!(
                    "broken prev_hash link at seq {} (expected {})",
                    entry.seq, expected_prev
                )),
            };
        }
        let recomputed = AuditEntry::compute_hash(
            &entry.prev_hash,
            entry.seq,
            entry.timestamp_ns,
            &entry.actor,
            &entry.role,
            &entry.action,
            &entry.resource,
            &entry.outcome,
            &entry.details,
        );
        if recomputed != entry.entry_hash {
            return AuditVerifyReport {
                valid: false,
                entries_checked: checked,
                head_hash: expected_prev,
                broken_at_seq: Some(entry.seq),
                error: Some(format!("tampered entry_hash mismatch at seq {}", entry.seq)),
            };
        }
        expected_prev.clone_from(&entry.entry_hash);
        checked += 1;
    }
    AuditVerifyReport {
        valid: true,
        entries_checked: checked,
        head_hash: expected_prev,
        broken_at_seq: None,
        error: None,
    }
}

// ============================================================================
// 4. Enterprise Secrets Resolver (`env://`, `file://`, `vault://`, `aws-sm://`)
// ============================================================================

/// Configuration for external secret backends (`Vault`, AWS `Secrets Manager`,
/// AWS `KMS`, and Kubernetes Secrets).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SecretsConfig {
    /// `HashiCorp` Vault address (e.g. `https://vault.internal:8200`).
    pub vault_addr: String,
    /// `HashiCorp` Vault token (prefer `vault_token_env`).
    pub vault_token: String,
    pub vault_token_env: String,
    /// AWS region for `aws-sm://` and `aws-kms://` `SigV4` signing (e.g. `us-east-1`).
    pub aws_region: String,
    /// Optional custom AWS Secrets Manager endpoint override (for local testing / VPC endpoints).
    pub aws_endpoint: String,
    /// Optional custom AWS KMS endpoint override (for local testing / VPC endpoints).
    pub aws_kms_endpoint: String,
    pub aws_access_key_id: String,
    pub aws_access_key_id_env: String,
    pub aws_secret_access_key: String,
    pub aws_secret_access_key_env: String,
    pub aws_session_token: String,
    pub aws_session_token_env: String,
    /// Kubernetes API server URL for `k8s-secret://` (default `https://kubernetes.default.svc`).
    pub k8s_api_url: String,
    /// Kubernetes `ServiceAccount` bearer token (prefer `k8s_token_env` or `k8s_token_path`).
    pub k8s_token: String,
    pub k8s_token_env: String,
    /// Path to projected `ServiceAccount` token (defaults to `/var/run/secrets/kubernetes.io/serviceaccount/token`).
    pub k8s_token_path: String,
    /// Optional local directory containing mounted Kubernetes Secrets (`<dir>/<ns>/<name>/<key>`).
    pub k8s_secret_mount_dir: String,
    pub tls: ClientTlsConfig,
}

/// Thread-safe secret scrubber ensuring resolved secrets never leak into logs or responses.
#[derive(Debug, Default)]
pub struct SecretRedactor {
    secrets: Mutex<Vec<String>>,
}

impl SecretRedactor {
    /// Register a resolved secret value for scrubbing.
    pub fn register(&self, secret: &str) {
        if secret.len() < 4 {
            return;
        }
        if let Ok(mut guard) = self.secrets.lock()
            && !guard.iter().any(|s| s == secret)
        {
            guard.push(secret.to_owned());
        }
    }

    /// Replace every registered secret substring in `input` with `[REDACTED_SECRET]`.
    pub fn scrub(&self, input: &str) -> String {
        let Ok(guard) = self.secrets.lock() else {
            return input.to_owned();
        };
        let mut out = input.to_owned();
        for s in guard.iter() {
            if out.contains(s.as_str()) {
                out = out.replace(s.as_str(), "[REDACTED_SECRET]");
            }
        }
        out
    }
}

/// Pure-safe secret resolver supporting `env://`, `file://`, `HashiCorp` `vault://`,
/// and AWS Secrets Manager `aws-sm://` (`SigV4` via `ring`).
#[derive(Debug)]
pub struct SecretsResolver {
    cfg: SecretsConfig,
    client: HallowHttpClient,
    redactor: Arc<SecretRedactor>,
}

impl SecretsResolver {
    /// Construct a new secrets resolver.
    ///
    /// # Errors
    /// Returns a diagnostic string if outbound TLS configuration is invalid.
    pub fn new(cfg: SecretsConfig) -> Result<Self, String> {
        let client = build_http_client(&cfg.tls, false)
            .map_err(|e| format!("failed building secrets HTTP client: {e}"))?;
        Ok(Self {
            cfg,
            client,
            redactor: Arc::new(SecretRedactor::default()),
        })
    }

    /// Shared secret redactor automatically populated whenever secrets are resolved.
    pub fn redactor(&self) -> Arc<SecretRedactor> {
        Arc::clone(&self.redactor)
    }

    /// Resolve a secret URI (`env://`, `file://`, `vault://`, `aws-sm://`) or plaintext value.
    ///
    /// # Errors
    /// Returns a diagnostic string (never echoing secret contents) if resolution fails.
    pub async fn resolve(&self, spec: &str) -> Result<String, String> {
        let s = spec.trim();
        let value = if let Some(var_name) = s.strip_prefix("env://") {
            let key = var_name.trim();
            if key.is_empty() {
                return Err("env:// secret reference requires a variable name".to_owned());
            }
            std::env::var(key).map_err(|_| format!("environment variable '{key}' is not set"))?
        } else if let Some(path_str) = s.strip_prefix("file://") {
            let path = Path::new(path_str);
            let bytes = fs::read(path)
                .map_err(|e| format!("failed reading secret file '{}': {e}", path.display()))?;
            if bytes.len() > MAX_SECRET_FILE_BYTES {
                return Err(format!(
                    "secret file '{}' exceeds 64KiB limit",
                    path.display()
                ));
            }
            String::from_utf8(bytes)
                .map_err(|_| format!("secret file '{}' is not valid UTF-8", path.display()))?
                .trim()
                .to_owned()
        } else if let Some(vault_spec) = s.strip_prefix("vault://") {
            self.resolve_vault(vault_spec).await?
        } else if let Some(aws_spec) = s.strip_prefix("aws-sm://") {
            self.resolve_aws_sm(aws_spec).await?
        } else if let Some(k8s_spec) = s.strip_prefix("k8s-secret://") {
            self.resolve_k8s_secret(k8s_spec).await?
        } else if let Some(kms_spec) = s.strip_prefix("aws-kms://") {
            self.resolve_aws_kms(kms_spec).await?
        } else {
            return Ok(s.to_owned());
        };
        self.redactor.register(&value);
        Ok(value)
    }

    async fn resolve_vault(&self, spec: &str) -> Result<String, String> {
        let base = self.cfg.vault_addr.trim().trim_end_matches('/');
        if base.is_empty() {
            return Err("vault_addr must be configured to resolve vault:// secrets".to_owned());
        }
        let token = resolve_secret(&self.cfg.vault_token_env, &self.cfg.vault_token)
            .ok_or_else(|| "vault_token or vault_token_env must be configured".to_owned())?;
        let (path_part, key_part) = spec
            .split_once('#')
            .ok_or_else(|| "vault:// URI must have format vault://path#key".to_owned())?;
        let url = format!("{base}/v1/{}", path_part.trim_start_matches('/'));
        let req = Request::builder()
            .method(Method::GET)
            .uri(&url)
            .header("X-Vault-Token", token)
            .body(Full::new(Bytes::new()))
            .map_err(|e| format!("invalid Vault request: {e}"))?;
        let resp = tokio::time::timeout(Duration::from_secs(10), self.client.request(req))
            .await
            .map_err(|_| "Vault request timed out".to_owned())?
            .map_err(|e| format!("Vault request failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("Vault returned HTTP {}", resp.status()));
        }
        let body = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| format!("Vault body read failed: {e}"))?
            .to_bytes();
        extract_vault_key(&body, key_part.trim())
            .ok_or_else(|| format!("key '{key_part}' not found in Vault response"))
    }

    #[allow(clippy::too_many_lines)]
    async fn resolve_aws_sm(&self, spec: &str) -> Result<String, String> {
        let region = if self.cfg.aws_region.trim().is_empty() {
            std::env::var("AWS_REGION")
                .or_else(|_| std::env::var("AWS_DEFAULT_REGION"))
                .ok()
                .filter(|v| !v.trim().is_empty())
                .unwrap_or_else(|| "us-east-1".to_owned())
        } else {
            self.cfg.aws_region.trim().to_owned()
        };
        let region = region.as_str();
        let explicit_access_key =
            resolve_secret(&self.cfg.aws_access_key_id_env, &self.cfg.aws_access_key_id)
                .or_else(|| std::env::var("AWS_ACCESS_KEY_ID").ok());
        let explicit_secret_key = resolve_secret(
            &self.cfg.aws_secret_access_key_env,
            &self.cfg.aws_secret_access_key,
        )
        .or_else(|| std::env::var("AWS_SECRET_ACCESS_KEY").ok());
        let explicit_token =
            resolve_secret(&self.cfg.aws_session_token_env, &self.cfg.aws_session_token)
                .or_else(|| std::env::var("AWS_SESSION_TOKEN").ok());
        let (access_key, secret_key, session_token) =
            if let (Some(ak), Some(sk)) = (explicit_access_key, explicit_secret_key) {
                (ak, sk, explicit_token)
            } else if let Some(c) = crate::cloud_auth::global_aws_provider()
                .get_credentials(&self.client)
                .await
            {
                (c.access_key_id, c.secret_access_key, c.session_token)
            } else {
                return Err("AWS credentials are not configured".to_owned());
            };

        let (secret_id, json_key) = match spec.split_once('#') {
            Some((id, k)) => (id.trim(), Some(k.trim())),
            None => (spec.trim(), None),
        };
        if secret_id.is_empty() {
            return Err("aws-sm:// requires a non-empty secret identifier".to_owned());
        }

        let endpoint = if self.cfg.aws_endpoint.trim().is_empty() {
            format!("https://secretsmanager.{region}.amazonaws.com/")
        } else {
            let ep = self.cfg.aws_endpoint.trim();
            if ep.ends_with('/') {
                ep.to_owned()
            } else {
                format!("{ep}/")
            }
        };
        let uri: http::Uri = endpoint
            .parse()
            .map_err(|e| format!("invalid AWS Secrets Manager endpoint: {e}"))?;
        let host = uri
            .authority()
            .map(|a| a.as_str().to_owned())
            .ok_or_else(|| "AWS endpoint missing host".to_owned())?;

        let mut payload = String::with_capacity(secret_id.len() + 24);
        payload.push_str("{\"SecretId\":");
        push_json_str(&mut payload, secret_id);
        payload.push('}');

        let (amz_date, date_stamp) = utc_sigv4_timestamps();
        let target = "secretsmanager.GetSecretValue";
        let auth_header = sign_aws_sigv4(
            "POST",
            "/",
            &host,
            region,
            "secretsmanager",
            &amz_date,
            &date_stamp,
            target,
            payload.as_bytes(),
            &access_key,
            &secret_key,
            session_token.as_deref(),
        );

        let mut builder = Request::builder()
            .method(Method::POST)
            .uri(&endpoint)
            .header(CONTENT_TYPE, "application/x-amz-json-1.1")
            .header("X-Amz-Target", target)
            .header("X-Amz-Date", &amz_date)
            .header(AUTHORIZATION, auth_header);
        if let Some(st) = session_token {
            builder = builder.header("X-Amz-Security-Token", st);
        }
        let req = builder
            .body(Full::new(Bytes::from(payload)))
            .map_err(|e| format!("failed to build AWS SM request: {e}"))?;

        let resp = tokio::time::timeout(Duration::from_secs(10), self.client.request(req))
            .await
            .map_err(|_| "AWS Secrets Manager request timed out".to_owned())?
            .map_err(|e| format!("AWS Secrets Manager request failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!(
                "AWS Secrets Manager returned HTTP {}",
                resp.status()
            ));
        }
        let body = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| format!("AWS SM body read failed: {e}"))?
            .to_bytes();

        let mut secret_string = None;
        let _ = mini_json::for_each_object_field(&body, |k, v| {
            if k == "SecretString" {
                secret_string = Some(mini_json::value_as_string(v));
            }
        });
        let raw_secret = secret_string
            .ok_or_else(|| "AWS Secrets Manager response missing SecretString".to_owned())?;
        if let Some(sub_key) = json_key {
            let mut found = None;
            let _ = mini_json::for_each_object_field(raw_secret.as_bytes(), |k, v| {
                if k == sub_key {
                    found = Some(mini_json::value_as_string(v));
                }
            });
            found.ok_or_else(|| format!("JSON key '{sub_key}' not found in AWS secret"))
        } else {
            Ok(raw_secret)
        }
    }

    async fn resolve_k8s_secret(&self, spec: &str) -> Result<String, String> {
        let mut parts = spec.trim().splitn(3, '/');
        let (Some(ns), Some(name), Some(key)) = (parts.next(), parts.next(), parts.next()) else {
            return Err(
                "k8s-secret:// URI must have format k8s-secret://namespace/name/key".to_owned(),
            );
        };
        if ns.is_empty()
            || name.is_empty()
            || key.is_empty()
            || ns.contains("..")
            || name.contains("..")
            || key.contains("..")
        {
            return Err("invalid k8s-secret:// namespace, name, or key".to_owned());
        }

        // Fast path: projected Secret volume mount (`<mount_dir>/<ns>/<name>/<key>` or `<mount_dir>/<name>/<key>`).
        let mount_dir = self.cfg.k8s_secret_mount_dir.trim();
        if !mount_dir.is_empty() {
            let candidates = [
                Path::new(mount_dir).join(ns).join(name).join(key),
                Path::new(mount_dir).join(name).join(key),
            ];
            for path in candidates {
                if path.is_file() {
                    let bytes = fs::read(&path).map_err(|e| {
                        format!(
                            "failed reading mounted K8s secret '{}': {e}",
                            path.display()
                        )
                    })?;
                    if bytes.len() > MAX_SECRET_FILE_BYTES {
                        return Err("mounted K8s secret exceeds 64KiB limit".to_owned());
                    }
                    return String::from_utf8(bytes)
                        .map(|s| s.trim().to_owned())
                        .map_err(|_| "mounted K8s secret is not valid UTF-8".to_owned());
                }
            }
        }

        // Live Kubernetes Secret API fallback (`GET /api/v1/namespaces/{ns}/secrets/{name}`).
        let base = if self.cfg.k8s_api_url.trim().is_empty() {
            "https://kubernetes.default.svc"
        } else {
            self.cfg.k8s_api_url.trim().trim_end_matches('/')
        };
        let sa_token = resolve_secret(&self.cfg.k8s_token_env, &self.cfg.k8s_token).or_else(|| {
            let path = if self.cfg.k8s_token_path.trim().is_empty() {
                "/var/run/secrets/kubernetes.io/serviceaccount/token"
            } else {
                self.cfg.k8s_token_path.trim()
            };
            fs::read_to_string(path).ok().map(|s| s.trim().to_owned())
        });
        let url = format!("{base}/api/v1/namespaces/{ns}/secrets/{name}");
        let mut req_b = Request::builder().method(Method::GET).uri(&url);
        if let Some(tok) = sa_token
            && !tok.is_empty()
        {
            req_b = req_b.header(AUTHORIZATION, format!("Bearer {tok}"));
        }
        let req = req_b
            .body(Full::new(Bytes::new()))
            .map_err(|e| format!("invalid K8s Secret request: {e}"))?;
        let resp = tokio::time::timeout(Duration::from_secs(10), self.client.request(req))
            .await
            .map_err(|_| "Kubernetes Secret API request timed out".to_owned())?
            .map_err(|e| format!("Kubernetes Secret API request failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!(
                "Kubernetes Secret API returned HTTP {}",
                resp.status()
            ));
        }
        let body = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| format!("Kubernetes Secret API body read failed: {e}"))?
            .to_bytes();
        let mut encoded_val: Option<String> = None;
        let _ = mini_json::for_each_object_field(&body, |k, v| {
            if k == "data" && v.starts_with(b"{") {
                let _ = mini_json::for_each_object_field(v, |dk, dv| {
                    if dk == key {
                        encoded_val = Some(mini_json::value_as_string(dv));
                    }
                });
            }
        });
        let b64 = encoded_val
            .ok_or_else(|| format!("key '{key}' not found in Kubernetes Secret '{ns}/{name}'"))?;
        let decoded = base64url_decode(&b64)
            .ok_or_else(|| format!("Kubernetes Secret key '{key}' is not valid Base64"))?;
        String::from_utf8(decoded)
            .map(|s| s.trim().to_owned())
            .map_err(|_| format!("Kubernetes Secret key '{key}' is not valid UTF-8"))
    }

    #[allow(clippy::too_many_lines)]
    async fn resolve_aws_kms(&self, spec: &str) -> Result<String, String> {
        let region = if self.cfg.aws_region.trim().is_empty() {
            std::env::var("AWS_REGION")
                .or_else(|_| std::env::var("AWS_DEFAULT_REGION"))
                .ok()
                .filter(|v| !v.trim().is_empty())
                .unwrap_or_else(|| "us-east-1".to_owned())
        } else {
            self.cfg.aws_region.trim().to_owned()
        };
        let region = region.as_str();
        let explicit_access_key =
            resolve_secret(&self.cfg.aws_access_key_id_env, &self.cfg.aws_access_key_id)
                .or_else(|| std::env::var("AWS_ACCESS_KEY_ID").ok());
        let explicit_secret_key = resolve_secret(
            &self.cfg.aws_secret_access_key_env,
            &self.cfg.aws_secret_access_key,
        )
        .or_else(|| std::env::var("AWS_SECRET_ACCESS_KEY").ok());
        let explicit_token =
            resolve_secret(&self.cfg.aws_session_token_env, &self.cfg.aws_session_token)
                .or_else(|| std::env::var("AWS_SESSION_TOKEN").ok());
        let (access_key, secret_key, session_token) =
            if let (Some(ak), Some(sk)) = (explicit_access_key, explicit_secret_key) {
                (ak, sk, explicit_token)
            } else if let Some(c) = crate::cloud_auth::global_aws_provider()
                .get_credentials(&self.client)
                .await
            {
                (c.access_key_id, c.secret_access_key, c.session_token)
            } else {
                return Err("AWS credentials are not configured".to_owned());
            };

        let (key_id, ciphertext_b64) = match spec.trim().split_once('#') {
            Some((k, c)) => (Some(k.trim()), c.trim()),
            None => (None, spec.trim()),
        };
        if ciphertext_b64.is_empty() {
            return Err("aws-kms:// requires a non-empty Base64 ciphertext blob".to_owned());
        }

        let endpoint = if self.cfg.aws_kms_endpoint.trim().is_empty() {
            format!("https://kms.{region}.amazonaws.com/")
        } else {
            let ep = self.cfg.aws_kms_endpoint.trim();
            if ep.ends_with('/') {
                ep.to_owned()
            } else {
                format!("{ep}/")
            }
        };
        let uri: http::Uri = endpoint
            .parse()
            .map_err(|e| format!("invalid AWS KMS endpoint: {e}"))?;
        let host = uri
            .authority()
            .map(|a| a.as_str().to_owned())
            .ok_or_else(|| "AWS KMS endpoint missing host".to_owned())?;

        let mut payload = String::with_capacity(ciphertext_b64.len() + 64);
        payload.push_str("{\"CiphertextBlob\":");
        push_json_str(&mut payload, ciphertext_b64);
        if let Some(kid) = key_id
            && !kid.is_empty()
        {
            payload.push_str(",\"KeyId\":");
            push_json_str(&mut payload, kid);
        }
        payload.push('}');

        let (amz_date, date_stamp) = utc_sigv4_timestamps();
        let target = "TrentService.Decrypt";
        let auth_header = sign_aws_sigv4(
            "POST",
            "/",
            &host,
            region,
            "kms",
            &amz_date,
            &date_stamp,
            target,
            payload.as_bytes(),
            &access_key,
            &secret_key,
            session_token.as_deref(),
        );

        let mut builder = Request::builder()
            .method(Method::POST)
            .uri(&endpoint)
            .header(CONTENT_TYPE, "application/x-amz-json-1.1")
            .header("X-Amz-Target", target)
            .header("X-Amz-Date", &amz_date)
            .header(AUTHORIZATION, auth_header);
        if let Some(st) = session_token {
            builder = builder.header("X-Amz-Security-Token", st);
        }
        let req = builder
            .body(Full::new(Bytes::from(payload)))
            .map_err(|e| format!("failed to build AWS KMS request: {e}"))?;
        let resp = tokio::time::timeout(Duration::from_secs(10), self.client.request(req))
            .await
            .map_err(|_| "AWS KMS Decrypt request timed out".to_owned())?
            .map_err(|e| format!("AWS KMS Decrypt request failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("AWS KMS returned HTTP {}", resp.status()));
        }
        let body = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| format!("AWS KMS body read failed: {e}"))?
            .to_bytes();

        let mut plaintext_b64 = None;
        let _ = mini_json::for_each_object_field(&body, |k, v| {
            if k == "Plaintext" {
                plaintext_b64 = Some(mini_json::value_as_string(v));
            }
        });
        let b64 = plaintext_b64
            .ok_or_else(|| "AWS KMS Decrypt response missing Plaintext field".to_owned())?;
        let decoded = base64url_decode(&b64)
            .ok_or_else(|| "AWS KMS Plaintext is not valid Base64".to_owned())?;
        String::from_utf8(decoded)
            .map(|s| s.trim().to_owned())
            .map_err(|_| "AWS KMS decrypted plaintext is not valid UTF-8".to_owned())
    }
}

fn extract_vault_key(body: &[u8], key: &str) -> Option<String> {
    let mut found = None;
    let _ = mini_json::for_each_object_field(body, |k, v| {
        if k != "data" {
            return;
        }
        // Support both KV v2 (`data.data.<key>`) and KV v1 (`data.<key>`)
        let _ = mini_json::for_each_object_field(v, |ik, iv| {
            if ik == "data" && iv.starts_with(b"{") {
                let _ = mini_json::for_each_object_field(iv, |kk, kv| {
                    if kk == key {
                        found = Some(mini_json::value_as_string(kv));
                    }
                });
            } else if ik == key && found.is_none() {
                found = Some(mini_json::value_as_string(iv));
            }
        });
    });
    found
}

fn hmac_sha256_bytes(key: &[u8], data: &[u8]) -> [u8; 32] {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&k, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

#[allow(clippy::too_many_arguments)]
fn sign_aws_sigv4(
    method: &str,
    canonical_uri: &str,
    host: &str,
    region: &str,
    service: &str,
    amz_date: &str,
    date_stamp: &str,
    amz_target: &str,
    payload: &[u8],
    access_key: &str,
    secret_key: &str,
    session_token: Option<&str>,
) -> String {
    let payload_hash = hex_encode(digest::digest(&digest::SHA256, payload).as_ref());
    let mut headers = BTreeMap::new();
    headers.insert("content-type", "application/x-amz-json-1.1");
    headers.insert("host", host);
    headers.insert("x-amz-date", amz_date);
    if let Some(st) = session_token
        && !st.is_empty()
    {
        headers.insert("x-amz-security-token", st);
    }
    headers.insert("x-amz-target", amz_target);

    let mut canonical_headers = String::new();
    let mut signed_headers = String::new();
    for (i, (k, v)) in headers.iter().enumerate() {
        let _ = writeln!(canonical_headers, "{k}:{v}");
        if i > 0 {
            signed_headers.push(';');
        }
        signed_headers.push_str(k);
    }
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
    let req_hash =
        hex_encode(digest::digest(&digest::SHA256, canonical_request.as_bytes()).as_ref());
    let scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{req_hash}");

    let k_date = hmac_sha256_bytes(
        format!("AWS4{secret_key}").as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256_bytes(&k_date, region.as_bytes());
    let k_service = hmac_sha256_bytes(&k_region, service.as_bytes());
    let k_signing = hmac_sha256_bytes(&k_service, b"aws4_request");
    let sig = hex_encode(&hmac_sha256_bytes(&k_signing, string_to_sign.as_bytes()));

    format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={sig}"
    )
}

/// Pure-safe UTC timestamp formatter returning `("YYYYMMDDTHHMMSSZ", "YYYYMMDD")`.
fn utc_sigv4_timestamps() -> (String, String) {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let days = (secs / 86_400).cast_signed();
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    // Howard Hinnant civil-from-days algorithm (UTC, zero external chrono crate).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097).cast_unsigned();
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe.cast_signed() + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);

    let date_stamp = format!("{year:04}{m:02}{d:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{min:02}{sec:02}Z");
    (amz_date, date_stamp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;
    use hyper::Response;
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
    use ring::rand::SystemRandom;
    use ring::signature::{KeyPair, RsaKeyPair};
    use std::convert::Infallible;
    use tokio::net::TcpListener;

    #[test]
    fn rbac_tokens_and_scope_isolation_enforced() {
        // Open mode (no tokens / no JWT) defaults to local-admin
        let open = AuthManager::from_config(&AuthConfig::default()).unwrap();
        assert!(!open.is_enforced());
        let p = open
            .authorize(&HeaderMap::new(), Action::Admin, Some("prod"))
            .unwrap();
        assert_eq!(p.role, Role::Admin);
        assert!(p.to_json().contains("\"local-admin\""));

        let cfg = AuthConfig {
            tokens: vec![
                TokenRule {
                    subject: "alice-viewer".to_owned(),
                    token: "tok-viewer-111".to_owned(),
                    role: Role::Viewer,
                    groups: vec!["prod-us".to_owned()],
                    ..Default::default()
                },
                TokenRule {
                    subject: "bob-editor".to_owned(),
                    token: "tok-editor-222".to_owned(),
                    role: Role::Editor,
                    groups: vec!["prod-us".to_owned()],
                    ..Default::default()
                },
                TokenRule {
                    subject: "root-admin".to_owned(),
                    token: "tok-admin-999".to_owned(),
                    role: Role::Admin,
                    groups: vec!["*".to_owned()],
                    ..Default::default()
                },
            ],
            jwt: JwtConfig::default(),
            ..Default::default()
        };
        let auth = AuthManager::from_config(&cfg).unwrap();
        assert!(auth.is_enforced());

        // Missing or wrong token -> 401
        let err_missing = auth
            .authorize(&HeaderMap::new(), Action::Read, None)
            .unwrap_err();
        assert_eq!(err_missing.status_code(), StatusCode::UNAUTHORIZED);
        assert!(err_missing.to_json().contains("missing"));

        let mut h_viewer = HeaderMap::new();
        h_viewer.insert(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer tok-viewer-111"),
        );
        assert!(
            auth.authorize(&h_viewer, Action::Read, Some("prod-us"))
                .is_ok()
        );
        assert!(
            auth.authorize(&h_viewer, Action::Preview, Some("prod-us"))
                .is_ok()
        );
        // Viewer cannot edit or access other group -> 403
        assert_eq!(
            auth.authorize(&h_viewer, Action::Edit, Some("prod-us"))
                .unwrap_err()
                .status_code(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            auth.authorize(&h_viewer, Action::Read, Some("eu-west"))
                .unwrap_err()
                .status_code(),
            StatusCode::FORBIDDEN
        );

        let mut h_editor = HeaderMap::new();
        h_editor.insert("x-hallow-token", HeaderValue::from_static("tok-editor-222"));
        assert!(
            auth.authorize(&h_editor, Action::Edit, Some("prod-us"))
                .is_ok()
        );
        assert_eq!(
            auth.authorize(&h_editor, Action::Admin, Some("prod-us"))
                .unwrap_err()
                .status_code(),
            StatusCode::FORBIDDEN
        );

        let mut h_admin = HeaderMap::new();
        h_admin.insert(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer tok-admin-999"),
        );
        assert!(
            auth.authorize(&h_admin, Action::Admin, Some("any-group"))
                .is_ok()
        );
        assert_eq!(Role::parse("operator"), Some(Role::Operator));
        assert_eq!(Role::parse("unknown"), None);
    }

    #[test]
    fn jwt_hs256_verification_expiry_issuer_and_audience() {
        let secret = b"super-signing-secret-hs256";
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let cfg = AuthConfig {
            tokens: vec![],
            jwt: JwtConfig {
                enabled: true,
                hs256_secret: std::str::from_utf8(secret).unwrap().to_owned(),
                issuer: "https://idp.hallow.local".to_owned(),
                audience: "hallow-control".to_owned(),
                ..Default::default()
            },
            ..Default::default()
        };
        let auth = AuthManager::from_config(&cfg).unwrap();

        let valid_claims = format!(
            "{{\"sub\":\"surya@example.com\",\"iss\":\"https://idp.hallow.local\",\"aud\":[\"hallow-control\"],\"exp\":{},\"role\":\"editor\",\"groups\":[\"prod-us\",\"staging\"]}}",
            now + 600
        );
        let jwt = sign_hs256_jwt(&valid_claims, secret);
        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {jwt}")).unwrap(),
        );
        let p = auth
            .authorize(&hdrs, Action::Edit, Some("staging"))
            .unwrap();
        assert_eq!(p.subject, "surya@example.com");
        assert_eq!(p.role, Role::Editor);
        assert_eq!(p.auth_method, "jwt:HS256");

        // Expired token rejected
        let expired_claims = format!(
            "{{\"sub\":\"x\",\"iss\":\"https://idp.hallow.local\",\"aud\":\"hallow-control\",\"exp\":{}}}",
            now.saturating_sub(600)
        );
        let expired_jwt = sign_hs256_jwt(&expired_claims, secret);
        let mut h_exp = HeaderMap::new();
        h_exp.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {expired_jwt}")).unwrap(),
        );
        assert!(auth.authenticate(&h_exp).is_err());

        // Tampered signature rejected
        let bad_jwt = format!("{jwt}tamper");
        let mut h_bad = HeaderMap::new();
        h_bad.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {bad_jwt}")).unwrap(),
        );
        assert!(auth.authenticate(&h_bad).is_err());

        // Wrong issuer rejected
        let bad_iss = format!(
            "{{\"sub\":\"x\",\"iss\":\"https://wrong\",\"aud\":\"hallow-control\",\"exp\":{}}}",
            now + 600
        );
        let mut h_iss = HeaderMap::new();
        h_iss.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {}", sign_hs256_jwt(&bad_iss, secret))).unwrap(),
        );
        assert!(auth.authenticate(&h_iss).is_err());
    }

    fn read_der_tlv<'a>(buf: &'a [u8], pos: &mut usize) -> &'a [u8] {
        *pos += 1; // skip tag
        let first = buf[*pos];
        *pos += 1;
        let len = if first & 0x80 == 0 {
            usize::from(first)
        } else {
            let nbytes = usize::from(first & 0x7F);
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

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn jwt_rs256_live_jwks_fetch_and_verification() {
        // Generate a fresh ephemeral 2048-bit RSA PKCS#8 keypair at test time (0 key material in git).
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
        let der = out.stdout;
        // OpenSSL 3.x emits PKCS#1 DER (`from_der`), whereas OpenSSL 4.x / LibreSSL emit PKCS#8 DER (`from_pkcs8`).
        let rsa_pair = RsaKeyPair::from_pkcs8(&der)
            .or_else(|_| RsaKeyPair::from_der(&der))
            .unwrap();
        // Extract (n, e) from PKCS#1 RSAPublicKey DER (`SEQUENCE { INTEGER n, INTEGER e }`)
        let pkcs1_der = rsa_pair.public_key().as_ref();
        let mut p = 0;
        let seq = read_der_tlv(pkcs1_der, &mut p);
        let mut sp = 0;
        let mut n_bytes = read_der_tlv(seq, &mut sp);
        while n_bytes.len() > 1 && n_bytes[0] == 0 {
            n_bytes = &n_bytes[1..];
        }
        let mut e_bytes = read_der_tlv(seq, &mut sp);
        while e_bytes.len() > 1 && e_bytes[0] == 0 {
            e_bytes = &e_bytes[1..];
        }
        let n_b64 = base64url_encode(n_bytes);
        let e_b64 = base64url_encode(e_bytes);

        let jwks_body = format!(
            "{{\"keys\":[{{\"kty\":\"RSA\",\"kid\":\"k1\",\"n\":\"{n_b64}\",\"e\":\"{e_b64}\"}}]}}"
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let body_clone = jwks_body.clone();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let b = body_clone.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |_req| {
                        let body = b.clone();
                        async move {
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from(body)))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let cfg = AuthConfig {
            tokens: vec![],
            jwt: JwtConfig {
                enabled: true,
                jwks_url: format!("http://{addr}/.well-known/jwks.json"),
                ..Default::default()
            },
            ..Default::default()
        };
        let auth = AuthManager::from_config(&cfg).unwrap();
        let loaded = auth.refresh_jwks().await.unwrap();
        assert_eq!(loaded, 1);

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let header_b64 = base64url_encode(br#"{"alg":"RS256","kid":"k1","typ":"JWT"}"#);
        let payload_b64 = base64url_encode(
            format!(
                "{{\"sub\":\"oidc-admin\",\"role\":\"admin\",\"groups\":\"*\",\"exp\":{}}}",
                now + 300
            )
            .as_bytes(),
        );
        let signing_input = format!("{header_b64}.{payload_b64}");
        let mut sig = vec![0u8; rsa_pair.public().modulus_len()];
        rsa_pair
            .sign(
                &signature::RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                signing_input.as_bytes(),
                &mut sig,
            )
            .unwrap();
        let jwt = format!("{signing_input}.{}", base64url_encode(&sig));

        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {jwt}")).unwrap(),
        );
        let p = auth.authorize(&hdrs, Action::Admin, Some("prod")).unwrap();
        assert_eq!(p.subject, "oidc-admin");
        assert_eq!(p.role, Role::Admin);
        assert_eq!(p.auth_method, "jwt:RS256");
        srv.abort();
    }

    #[test]
    fn audit_log_hash_chain_persists_reopens_and_detects_tampering() {
        let dir = std::env::temp_dir().join(format!("hallow-audit-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("audit.jsonl");

        let admin = Principal {
            subject: "surya".to_owned(),
            role: Role::Admin,
            groups: vec!["*".to_owned()],
            auth_method: "token".to_owned(),
        };
        {
            let log = AuditLog::open(Some(path.clone())).unwrap();
            log.record(&admin, "group.create", "prod-us", "ok", "created group");
            log.record(&admin, "bundle.deploy", "prod-us", "ok", "v1 canary=50%");
            let v = log.verify_chain();
            assert!(v.valid);
            assert_eq!(v.entries_checked, 2);
            assert!(v.to_json().contains("\"valid\":true"));
        }

        // Reopen persisted chain and append a 3rd entry
        {
            let log = AuditLog::open(Some(path.clone())).unwrap();
            log.record(&admin, "bundle.rollback", "prod-us", "ok", "reverted");
            let v = log.verify_chain();
            assert!(v.valid);
            assert_eq!(v.entries_checked, 3);
            let q = log.query(Some("surya"), Some("bundle.deploy"), 10);
            assert_eq!(q.len(), 1);
            assert!(log.query_json(None, None, 10).contains("\"entries\":["));
        }

        // Tamper 1 character in line 2 on disk -> cryptographic verification catches exact seq=2!
        let original = fs::read_to_string(&path).unwrap();
        let tampered = original.replace("v1 canary=50%", "v1 canary=99%");
        fs::write(&path, tampered).unwrap();
        let broken = AuditLog::verify_file(&path);
        assert!(!broken.valid);
        assert_eq!(broken.broken_at_seq, Some(2));
        assert!(broken.to_json().contains("\"valid\":false"));

        // In-memory audit log also verifies cleanly
        let mem = AuditLog::open(None).unwrap();
        mem.record(&admin, "preview", "inline", "ok", "10 events");
        assert!(mem.verify_chain().valid);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn secrets_resolver_handles_file_vault_aws_sm_and_redaction() {
        let dir = std::env::temp_dir().join(format!("hallow-secrets-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let secret_file = dir.join("api.secret");
        fs::write(&secret_file, "file-secret-value-777\n").unwrap();

        // Start a single local HTTP mock server acting as BOTH Vault KV v2 AND AWS Secrets Manager!
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                        if req.uri().path().starts_with("/v1/") {
                            let body = r#"{"data":{"data":{"db_pass":"vault-secret-value-888"}}}"#;
                            return Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from_static(body.as_bytes())))
                                    .unwrap(),
                            );
                        }
                        let auth_hdr = req
                            .headers()
                            .get(AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        let target = req
                            .headers()
                            .get("x-amz-target")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        assert!(auth_hdr.starts_with("AWS4-HMAC-SHA256 Credential="));
                        assert_eq!(target, "secretsmanager.GetSecretValue");
                        let body =
                            r#"{"SecretString":"{\"hec_token\":\"aws-sm-secret-value-999\"}"}"#;
                        Ok(Response::builder()
                            .status(StatusCode::OK)
                            .body(Full::new(Bytes::from_static(body.as_bytes())))
                            .unwrap())
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let resolver = SecretsResolver::new(SecretsConfig {
            vault_addr: format!("http://{addr}"),
            vault_token: "vault-test-tok".to_owned(),
            aws_region: "us-east-1".to_owned(),
            aws_endpoint: format!("http://{addr}"),
            aws_access_key_id: "test-access-id".to_owned(),
            aws_secret_access_key: "test-secret-key".to_owned(),
            ..Default::default()
        })
        .unwrap();

        // Plaintext passthrough
        assert_eq!(resolver.resolve("plain-val").await.unwrap(), "plain-val");
        // file://
        let file_val = resolver
            .resolve(&format!("file://{}", secret_file.display()))
            .await
            .unwrap();
        assert_eq!(file_val, "file-secret-value-777");
        // vault://
        let vault_val = resolver
            .resolve("vault://secret/data/hallow#db_pass")
            .await
            .unwrap();
        assert_eq!(vault_val, "vault-secret-value-888");
        // aws-sm:// with JSON key extraction + SigV4 signing
        let aws_val = resolver
            .resolve("aws-sm://prod/hallow/hec#hec_token")
            .await
            .unwrap();
        assert_eq!(aws_val, "aws-sm-secret-value-999");

        // SecretRedactor scrubs ALL resolved secrets from diagnostic output
        let redactor = resolver.redactor();
        let scrubbed = redactor.scrub(
            "failed connecting with file-secret-value-777 and vault-secret-value-888 and aws-sm-secret-value-999",
        );
        assert!(!scrubbed.contains("file-secret-value-777"));
        assert!(!scrubbed.contains("vault-secret-value-888"));
        assert!(!scrubbed.contains("aws-sm-secret-value-999"));
        assert!(scrubbed.contains("[REDACTED_SECRET]"));

        // env:// missing var fails cleanly
        assert!(
            resolver
                .resolve("env://HALLOW_DEFINITELY_UNSET_99999")
                .await
                .is_err()
        );

        server.abort();
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn auth_audit_and_secrets_error_branches_and_edge_cases() {
        // Role & AuthError Display / base64 / DER / JWKS error paths
        assert_eq!(Role::parse("readonly"), Some(Role::Viewer));
        assert_eq!(Role::parse("ops"), Some(Role::Operator));
        assert_eq!(Role::parse("write"), Some(Role::Editor));
        assert_eq!(Role::parse("owner"), Some(Role::Admin));
        assert_eq!(Role::Operator.as_str(), "operator");
        assert!(format!("{}", AuthError::Unauthorized("bad".to_owned())).contains("unauthorized"));
        assert!(format!("{}", AuthError::Forbidden("no".to_owned())).contains("forbidden"));
        assert!(base64url_decode("a").is_none()); // len % 4 == 1
        assert!(base64url_decode("!!!!").is_none());
        assert_eq!(base64url_decode(&base64url_encode(b"hi")).unwrap(), b"hi");
        assert!(encode_rsa_pkcs1_der(&[], &[1]).is_err());
        assert!(encode_rsa_pkcs1_der(&[0x80; 260], &[0x01, 0x00, 0x01]).is_ok());
        assert!(encode_rsa_pkcs1_der(&[0x00, 0x80, 0x01], &[0x03]).is_ok());
        assert!(parse_jwks_json(b"not-json").is_err());

        // Static RSA JWK config validation + JWT edge errors (nbf, aud, alg, malformed, missing hs256)
        let bad_jwk_cfg = AuthConfig {
            tokens: vec![],
            jwt: JwtConfig {
                enabled: true,
                rs256_jwks: vec![RsaJwk {
                    kid: "bad".to_owned(),
                    n: "!".to_owned(),
                    e: "AQAB".to_owned(),
                }],
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(AuthManager::from_config(&bad_jwk_cfg).is_err());

        let no_jwks = AuthManager::from_config(&AuthConfig {
            tokens: vec![],
            jwt: JwtConfig {
                enabled: true,
                audience: "expected-aud".to_owned(),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
        assert!(no_jwks.refresh_jwks().await.is_err());

        let mut hdrs = HeaderMap::new();
        hdrs.insert(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer bad.token.here"),
        );
        assert!(no_jwks.authenticate(&hdrs).is_err());
        let hs_tok = sign_hs256_jwt(r#"{"sub":"u"}"#, b"sec");
        hdrs.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {hs_tok}")).unwrap(),
        );
        assert!(no_jwks.authenticate(&hdrs).is_err()); // HS256 secret not configured

        // Unsupported alg, future nbf, wrong aud
        let hs_auth = AuthManager::from_config(&AuthConfig {
            tokens: vec![],
            jwt: JwtConfig {
                enabled: true,
                hs256_secret: "sec".to_owned(),
                audience: "expected-aud".to_owned(),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
        let none_alg = format!(
            "{}.{}.sig",
            base64url_encode(br#"{"alg":"none"}"#),
            base64url_encode(br#"{"sub":"u"}"#)
        );
        hdrs.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {none_alg}")).unwrap(),
        );
        assert!(hs_auth.authenticate(&hdrs).is_err());

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let future_nbf = sign_hs256_jwt(
            &format!(r#"{{"sub":"u","aud":"expected-aud","nbf":{}}}"#, now + 3600),
            b"sec",
        );
        hdrs.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {future_nbf}")).unwrap(),
        );
        assert!(hs_auth.authenticate(&hdrs).is_err());

        let wrong_aud = sign_hs256_jwt(r#"{"sub":"u","aud":"other"}"#, b"sec");
        hdrs.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {wrong_aud}")).unwrap(),
        );
        assert!(hs_auth.authenticate(&hdrs).is_err());

        // Audit file edge cases: missing file, corrupt JSON, broken prev_hash link
        let dir = std::env::temp_dir().join(format!("hallow-auth-edge-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert!(AuditLog::verify_file(&dir.join("missing.jsonl")).valid);
        let corrupt = dir.join("corrupt.jsonl");
        fs::write(&corrupt, "not-json\n").unwrap();
        assert!(!AuditLog::verify_file(&corrupt).valid);
        let broken_link = dir.join("broken.jsonl");
        fs::write(
            &broken_link,
            r#"{"seq":1,"timestamp_ns":1,"actor":"a","role":"admin","action":"x","resource":"r","outcome":"ok","details":"","prev_hash":"deadbeef","entry_hash":"1234"}"#,
        )
        .unwrap();
        assert!(!AuditLog::verify_file(&broken_link).valid);

        // SecretsResolver validation error branches
        let empty_resolver = SecretsResolver::new(SecretsConfig::default()).unwrap();
        assert!(empty_resolver.resolve("env://").await.is_err());
        assert!(
            empty_resolver
                .resolve("file:///nonexistent/hallow/path")
                .await
                .is_err()
        );
        let big_file = dir.join("big.bin");
        fs::write(&big_file, vec![b'a'; MAX_SECRET_FILE_BYTES + 10]).unwrap();
        assert!(
            empty_resolver
                .resolve(&format!("file://{}", big_file.display()))
                .await
                .is_err()
        );
        assert!(
            empty_resolver
                .resolve("vault://secret/data/x#k")
                .await
                .is_err()
        );
        assert!(empty_resolver.resolve("aws-sm://").await.is_err());

        let bad_vault = SecretsResolver::new(SecretsConfig {
            vault_addr: "http://127.0.0.1:1".to_owned(),
            vault_token: "tok".to_owned(),
            ..Default::default()
        })
        .unwrap();
        assert!(bad_vault.resolve("vault://no-hash-key").await.is_err());
        assert!(bad_vault.resolve("vault://secret/data/x#k").await.is_err());

        // env:// existing var (`PATH`) resolves cleanly and registers in redactor
        assert!(
            !empty_resolver
                .resolve("env://PATH")
                .await
                .unwrap()
                .is_empty()
        );

        // Mock HTTP error server for refresh_jwks 500, Vault KV v1 & 403, AWS SM plain secret & 500
        let err_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let err_addr = err_listener.local_addr().unwrap();
        let err_srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = err_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                        let p = req.uri().path();
                        if p == "/jwks-500" {
                            return Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::INTERNAL_SERVER_ERROR)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                            );
                        }
                        if p == "/v1/kv1/app" {
                            return Ok(Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from_static(
                                    br#"{"data":{"token":"kv1-secret-val"}}"#,
                                )))
                                .unwrap());
                        }
                        if p == "/v1/denied" {
                            return Ok(Response::builder()
                                .status(StatusCode::FORBIDDEN)
                                .body(Full::new(Bytes::new()))
                                .unwrap());
                        }
                        if p == "/" {
                            return Ok(Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from_static(
                                    br#"{"SecretString":"plain-aws-secret-value"}"#,
                                )))
                                .unwrap());
                        }
                        Ok(Response::builder()
                            .status(StatusCode::INTERNAL_SERVER_ERROR)
                            .body(Full::new(Bytes::new()))
                            .unwrap())
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let jwks_500 = AuthManager::from_config(&AuthConfig {
            tokens: vec![],
            jwt: JwtConfig {
                enabled: true,
                jwks_url: format!("http://{err_addr}/jwks-500"),
                rs256_jwks: vec![RsaJwk {
                    kid: "k-static".to_owned(),
                    n: base64url_encode(&[0x80; 256]),
                    e: base64url_encode(&[0x01, 0x00, 0x01]),
                }],
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
        assert!(jwks_500.refresh_jwks().await.is_err());
        // RS256 bad signature & mismatched kid rejected cleanly
        let fake_rs256 = format!(
            "{}.{}.{}",
            base64url_encode(br#"{"alg":"RS256","kid":"k-other"}"#),
            base64url_encode(br#"{"sub":"u"}"#),
            base64url_encode(&[0u8; 256])
        );
        hdrs.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {fake_rs256}")).unwrap(),
        );
        assert!(jwks_500.authenticate(&hdrs).is_err());

        // Comma-separated groups claim + valid HS256
        let comma_jwt = sign_hs256_jwt(
            &format!(
                r#"{{"sub":"","aud":"expected-aud","role":"operator","groups":"g1, g2","exp":{}}}"#,
                now + 300
            ),
            b"sec",
        );
        hdrs.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {comma_jwt}")).unwrap(),
        );
        let op = hs_auth.authenticate(&hdrs).unwrap();
        assert_eq!(op.subject, "oidc-user");
        assert_eq!(op.groups, vec!["g1".to_owned(), "g2".to_owned()]);

        let kv1_resolver = SecretsResolver::new(SecretsConfig {
            vault_addr: format!("http://{err_addr}"),
            vault_token: "tok".to_owned(),
            aws_endpoint: format!("http://{err_addr}"),
            aws_access_key_id: "id".to_owned(),
            aws_secret_access_key: "sec".to_owned(),
            aws_session_token: "sess".to_owned(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(
            kv1_resolver.resolve("vault://kv1/app#token").await.unwrap(),
            "kv1-secret-val"
        );
        assert!(kv1_resolver.resolve("vault://denied#token").await.is_err());
        assert_eq!(
            kv1_resolver.resolve("aws-sm://plain-secret").await.unwrap(),
            "plain-aws-secret-value"
        );
        // Vault missing key & AWS SM missing JSON key & HTTP 500 error branch
        assert!(
            kv1_resolver
                .resolve("vault://kv1/app#missing")
                .await
                .is_err()
        );
        assert!(
            kv1_resolver
                .resolve("aws-sm://plain-secret#missing")
                .await
                .is_err()
        );
        let aws_500 = SecretsResolver::new(SecretsConfig {
            aws_endpoint: format!("http://{err_addr}/err500"),
            aws_access_key_id: "id".to_owned(),
            aws_secret_access_key: "sec".to_owned(),
            ..Default::default()
        })
        .unwrap();
        assert!(aws_500.resolve("aws-sm://any").await.is_err());

        err_srv.abort();
        // Exercise empty token subject/groups defaults, empty claim names, bad JWT encodings, & short secret redaction
        let defaults_auth = AuthManager::from_config(&AuthConfig {
            tokens: vec![TokenRule {
                subject: String::new(),
                token: "def-tok".to_owned(),
                role: Role::Viewer,
                groups: vec![],
                ..Default::default()
            }],
            jwt: JwtConfig {
                enabled: true,
                hs256_secret: "sec".to_owned(),
                role_claim: String::new(),
                groups_claim: String::new(),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
        let mut dh = HeaderMap::new();
        dh.insert(AUTHORIZATION, HeaderValue::from_static("Bearer def-tok"));
        let dp = defaults_auth.authenticate(&dh).unwrap();
        assert_eq!(dp.subject, "api-user");
        assert_eq!(dp.groups, vec!["*".to_owned()]);
        // Malformed base64 & invalid header/claims JSON
        for bad_jwt in [
            "!.!.!",
            &format!(
                "{}.{}.!",
                base64url_encode(b"not-json"),
                base64url_encode(b"{}")
            ),
            &sign_hs256_jwt("not-json-claims", b"sec"),
        ] {
            dh.insert(
                AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {bad_jwt}")).unwrap(),
            );
            assert!(defaults_auth.authenticate(&dh).is_err());
        }
        // Directory path fails AuditLog::verify_file cleanly; short secret (<4 bytes) ignored by redactor
        assert!(!AuditLog::verify_file(&dir).valid);
        let red = SecretRedactor::default();
        red.register("abc");
        assert_eq!(red.scrub("abc"), "abc");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn mtls_x509_client_cert_rbac_extracts_cn_ou_spiffe_and_enforces_groups() {
        let mut params =
            rcgen::CertificateParams::new(vec!["worker-01.internal".to_owned()]).unwrap();
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(rcgen::DnType::CommonName, "alice-sre");
        dn.push(rcgen::DnType::OrganizationalUnitName, "platform-sec");
        params.distinguished_name = dn;
        params.subject_alt_names.push(rcgen::SanType::URI(
            "spiffe://cluster.local/ns/obs/sa/hallow-editor"
                .try_into()
                .unwrap(),
        ));
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let cert_der = cert.der().as_ref();

        let id = extract_x509_client_identity(cert_der).unwrap();
        assert_eq!(id.common_name.as_deref(), Some("alice-sre"));
        assert_eq!(id.org_units, vec!["platform-sec".to_owned()]);
        assert_eq!(
            id.san_uris,
            vec!["spiffe://cluster.local/ns/obs/sa/hallow-editor".to_owned()]
        );
        assert_eq!(id.san_dns, vec!["worker-01.internal".to_owned()]);
        assert_eq!(
            id.primary_subject(),
            "spiffe://cluster.local/ns/obs/sa/hallow-editor"
        );

        let auth = AuthManager::from_config(&AuthConfig {
            tokens: vec![],
            jwt: JwtConfig::default(),
            mtls_rules: vec![MtlsRoleRule {
                match_cn: "alice-*".to_owned(),
                match_ou: "platform-sec".to_owned(),
                match_san_uri: "spiffe://cluster.local/ns/obs/*".to_owned(),
                role: Role::Editor,
                groups: vec!["prod-us".to_owned()],
            }],
            ..Default::default()
        })
        .unwrap();
        assert!(auth.is_enforced());

        let p = auth
            .authorize_with_peer_cert(
                &HeaderMap::new(),
                Some(cert_der),
                Action::Edit,
                Some("prod-us"),
            )
            .unwrap();
        assert_eq!(p.auth_method, "mtls");
        assert_eq!(p.role, Role::Editor);

        // Editor cannot access another worker group or Admin action
        assert_eq!(
            auth.authorize_with_peer_cert(
                &HeaderMap::new(),
                Some(cert_der),
                Action::Read,
                Some("eu-west")
            )
            .unwrap_err()
            .status_code(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            auth.authorize_with_peer_cert(
                &HeaderMap::new(),
                Some(cert_der),
                Action::Admin,
                Some("prod-us")
            )
            .unwrap_err()
            .status_code(),
            StatusCode::FORBIDDEN
        );

        // Missing cert, corrupt cert, or non-matching cert -> 401
        assert_eq!(
            auth.authorize_with_peer_cert(&HeaderMap::new(), None, Action::Read, None)
                .unwrap_err()
                .status_code(),
            StatusCode::UNAUTHORIZED
        );
        assert!(
            auth.authenticate_with_peer_cert(&HeaderMap::new(), Some(b"not-der"))
                .is_err()
        );
        let other = rcgen::generate_simple_self_signed(vec!["other.local".to_owned()]).unwrap();
        assert!(
            auth.authenticate_with_peer_cert(&HeaderMap::new(), Some(other.cert.der().as_ref()))
                .is_err()
        );
        assert!(extract_x509_client_identity(b"not-a-cert").is_err());
        assert!(extract_x509_client_identity(&[0x30, 0x02, 0x05, 0x00]).is_err());
        assert!(extract_x509_client_identity(&[0x30, 0x85, 0x00]).is_err());
        assert!(mtls_pattern_matches("*.internal", "node.internal"));
        assert!(mtls_pattern_matches("*", "anything"));
        assert!(!mtls_rule_matches(&MtlsRoleRule::default(), &id));
        assert!(!mtls_rule_matches(
            &MtlsRoleRule {
                match_cn: "wrong".to_owned(),
                ..Default::default()
            },
            &id
        ));
        assert!(!mtls_rule_matches(
            &MtlsRoleRule {
                match_ou: "wrong-ou".to_owned(),
                ..Default::default()
            },
            &id
        ));
        assert!(!mtls_rule_matches(
            &MtlsRoleRule {
                match_san_uri: "spiffe://other/*".to_owned(),
                ..Default::default()
            },
            &id
        ));
        assert_eq!(
            X509ClientIdentity {
                common_name: Some("cn-only".to_owned()),
                ..Default::default()
            }
            .primary_subject(),
            "cn-only"
        );
        assert_eq!(
            X509ClientIdentity {
                san_dns: vec!["dns-only.local".to_owned()],
                ..Default::default()
            }
            .primary_subject(),
            "dns-only.local"
        );
        assert_eq!(
            X509ClientIdentity::default().primary_subject(),
            "mtls-client"
        );

        let saml_auth = AuthManager::from_config(&AuthConfig {
            mtls_rules: vec![MtlsRoleRule {
                match_cn: "alice-*".to_owned(),
                role: Role::Viewer,
                groups: vec![],
                ..Default::default()
            }],
            saml: crate::control::saml::SamlConfig {
                enabled: true,
                entity_id: "urn:hallow:sp:test".to_owned(),
                session_secret: "saml-sec".to_owned(),
                ..Default::default()
            },
            ..Default::default()
        })
        .unwrap();
        let bad_iss_saml = sign_hs256_jwt(r#"{"sub":"u","iss":"urn:wrong"}"#, b"saml-sec");
        let mut sh = HeaderMap::new();
        sh.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {bad_iss_saml}")).unwrap(),
        );
        assert!(saml_auth.authenticate(&sh).is_err());
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn secrets_resolver_handles_k8s_secret_volume_api_and_aws_kms_decrypt() {
        let dir = std::env::temp_dir().join(format!("hallow-k8s-kms-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mounted = dir.join("observability").join("hallow-creds");
        fs::create_dir_all(&mounted).unwrap();
        fs::write(mounted.join("hec_token"), "mounted-k8s-secret-555\n").unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                        let path = req.uri().path().to_owned();
                        if path == "/api/v1/namespaces/prod/secrets/splunk" {
                            let auth = req
                                .headers()
                                .get(AUTHORIZATION)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("");
                            if auth != "Bearer k8s-sa-tok" {
                                return Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::UNAUTHORIZED)
                                        .body(Full::new(Bytes::new()))
                                        .unwrap(),
                                );
                            }
                            let b64 = crate::sources::collectors::encode_base64(
                                b"live-k8s-api-secret-666",
                            );
                            let body = format!(r#"{{"data":{{"api_key":"{b64}"}}}}"#);
                            return Ok(Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from(body)))
                                .unwrap());
                        }
                        if path == "/" {
                            let target = req
                                .headers()
                                .get("x-amz-target")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("");
                            let auth = req
                                .headers()
                                .get(AUTHORIZATION)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("");
                            assert_eq!(target, "TrentService.Decrypt");
                            assert!(auth.contains("/kms/aws4_request"));
                            let pt_b64 = crate::sources::collectors::encode_base64(
                                b"kms-decrypted-secret-777",
                            );
                            let body = format!(r#"{{"Plaintext":"{pt_b64}"}}"#);
                            return Ok(Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from(body)))
                                .unwrap());
                        }
                        Ok(Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .body(Full::new(Bytes::new()))
                            .unwrap())
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let resolver = SecretsResolver::new(SecretsConfig {
            k8s_secret_mount_dir: dir.display().to_string(),
            k8s_api_url: format!("http://{addr}"),
            k8s_token: "k8s-sa-tok".to_owned(),
            aws_region: "us-west-2".to_owned(),
            aws_kms_endpoint: format!("http://{addr}"),
            aws_access_key_id: "test-ak".to_owned(),
            aws_secret_access_key: "test-sk".to_owned(),
            ..Default::default()
        })
        .unwrap();

        // 1. Mounted K8s Secret volume fast path
        assert_eq!(
            resolver
                .resolve("k8s-secret://observability/hallow-creds/hec_token")
                .await
                .unwrap(),
            "mounted-k8s-secret-555"
        );
        // 2. Live K8s Secret API + Base64 decode
        assert_eq!(
            resolver
                .resolve("k8s-secret://prod/splunk/api_key")
                .await
                .unwrap(),
            "live-k8s-api-secret-666"
        );
        // 3. AWS KMS Decrypt with KeyId + SigV4 + Base64 decode
        assert_eq!(
            resolver
                .resolve("aws-kms://alias/hallow-prod#AQICAHhDemoCiphertext==")
                .await
                .unwrap(),
            "kms-decrypted-secret-777"
        );

        // Redactor scrubs all 3 secrets
        let scrubbed = resolver
            .redactor()
            .scrub("mounted-k8s-secret-555 live-k8s-api-secret-666 kms-decrypted-secret-777");
        assert!(!scrubbed.contains("mounted-k8s-secret-555"));
        assert!(!scrubbed.contains("live-k8s-api-secret-666"));
        assert!(!scrubbed.contains("kms-decrypted-secret-777"));

        // Error branches: malformed URIs, traversal, oversized/non-UTF8 mounted secret, missing key, KMS errors
        let oversized = mounted.join("too_big");
        fs::write(&oversized, vec![b'x'; MAX_SECRET_FILE_BYTES + 8]).unwrap();
        let bad_utf8 = mounted.join("bad_utf8");
        fs::write(&bad_utf8, [0xFFu8, 0xFE, 0xFD]).unwrap();
        assert!(
            resolver
                .resolve("k8s-secret://observability/hallow-creds/too_big")
                .await
                .is_err()
        );
        assert!(
            resolver
                .resolve("k8s-secret://observability/hallow-creds/bad_utf8")
                .await
                .is_err()
        );
        assert!(
            resolver
                .resolve("k8s-secret://only-two/parts")
                .await
                .is_err()
        );
        assert!(
            resolver
                .resolve("k8s-secret://../etc/passwd")
                .await
                .is_err()
        );
        assert!(
            resolver
                .resolve("k8s-secret://prod/splunk/missing")
                .await
                .is_err()
        );
        assert!(
            resolver
                .resolve("k8s-secret://prod/missing/k")
                .await
                .is_err()
        );
        assert!(resolver.resolve("aws-kms://").await.is_err());
        assert_eq!(
            resolver
                .resolve("aws-kms://AQICAHhDemoCiphertext==")
                .await
                .unwrap(),
            "kms-decrypted-secret-777"
        );

        let sa_tok_file = dir.join("sa.token");
        fs::write(&sa_tok_file, "k8s-sa-tok\n").unwrap();
        let fallback_res = SecretsResolver::new(SecretsConfig {
            k8s_api_url: format!("http://{addr}"),
            k8s_token_path: sa_tok_file.display().to_string(),
            aws_kms_endpoint: format!("http://{addr}/not-found"),
            aws_access_key_id: "test-ak".to_owned(),
            aws_secret_access_key: "test-sk".to_owned(),
            aws_session_token: "test-st".to_owned(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(
            fallback_res
                .resolve("k8s-secret://prod/splunk/api_key")
                .await
                .unwrap(),
            "live-k8s-api-secret-666"
        );
        assert!(fallback_res.resolve("aws-kms://blob").await.is_err());

        srv.abort();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn saml_session_jwt_preserves_role_and_groups_when_oidc_uses_custom_claims_and_sigv4_signs_sts()
    {
        // Regression test for Bug #6: OIDC custom role_claim="name" must not downgrade SAML JWTs.
        let mut cfg = AuthConfig::default();
        cfg.jwt.enabled = true;
        cfg.jwt.hs256_secret = "oidc-hs-secret".to_owned();
        cfg.jwt.role_claim = "custom_oidc_role".to_owned();
        cfg.jwt.groups_claim = "custom_oidc_groups".to_owned();
        cfg.saml.enabled = true;
        cfg.saml.entity_id = "urn:hallow:sp".to_owned();
        cfg.saml.session_secret = "saml-session-secret".to_owned();
        let auth = AuthManager::from_config(&cfg).unwrap();

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let header = base64url_encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        let payload = base64url_encode(
            format!(
                r#"{{"sub":"alice@corp","role":"admin","groups":["prod"],"iss":"urn:hallow:sp","aud":"urn:hallow:sp","exp":{}}}"#,
                now + 300
            )
            .as_bytes(),
        );
        let signing_input = format!("{header}.{payload}");
        let key = hmac::Key::new(hmac::HMAC_SHA256, b"saml-session-secret");
        let sig = base64url_encode(hmac::sign(&key, signing_input.as_bytes()).as_ref());
        let token = format!("{signing_input}.{sig}");

        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
        );
        let principal = auth.authenticate(&headers).unwrap();
        assert_eq!(principal.subject, "alice@corp");
        assert_eq!(principal.role, Role::Admin);
        assert_eq!(principal.groups, vec!["prod".to_owned()]);

        // Regression test for Bug #4: STS x-amz-security-token is included in SignedHeaders.
        let sigv4 = sign_aws_sigv4(
            "POST",
            "/",
            "kms.us-east-2.amazonaws.com",
            "us-east-2",
            "kms",
            "20261225T000000Z",
            "20261225",
            "TrentService.Decrypt",
            b"{}",
            "AKTEST",
            "SKTEST",
            Some("STS_SESSION_TOKEN_XYZ"),
        );
        assert!(sigv4.contains("x-amz-security-token"));
    }
}
