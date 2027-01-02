// SPDX-License-Identifier: LicenseRef-Hallow-Enterprise
//! Roles, access tokens, JWT and client certificates, and the hash-chained audit log.

use crate::config::ClientTlsConfig;
use crate::control::{base64url_decode, base64url_encode, hex_encode, json_error};
use crate::destinations::push_json_str;
use crate::enterprise::accounts::{Accounts, Who, sha256_hex};
use crate::enterprise::oidc::OidcConfig;
use crate::enterprise::saml::SamlConfig;
use crate::sources::{mini_json, resolve_secret, unix_now_ns};
use crate::tls::{HallowHttpClient, build_http_client};
use bytes::Bytes;
use http::header::{AUTHORIZATION, COOKIE};
use http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use ring::{digest, hmac, signature};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::fmt::{self, Write as _};
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::Notify;

const MAX_HTTP_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const JWT_CLOCK_SKEW_SECS: i64 = 30;
const AUDIT_RING_CAPACITY: usize = 4096;
const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

// ============================================================================
// 1. Role-Based Access Control (RBAC) & Principals
// ============================================================================

/// Enterprise RBAC role hierarchy scoped per Worker Group.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// A machine that runs Hallow: it reports in and gets its settings, nothing else.
    Machine = 0,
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
            "machine" => Some(Self::Machine),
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
            Self::Machine => "machine",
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
    /// What a machine does: report in and get its settings.
    Work,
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
            // (and a machine. The settings that it gets have tokens and passwords in them)
            Self::Work | Self::Admin => Role::Admin,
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
        let machine_at_work = self.role == Role::Machine && action == Action::Work;
        if self.role < action.min_role() && !machine_at_work {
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

    /// Everyone, when sign-in is turned off.
    pub fn local_admin() -> Self {
        Self {
            subject: "local-admin".to_owned(),
            role: Role::Admin,
            groups: vec!["*".to_owned()],
            auth_method: "open".to_owned(),
        }
    }

    /// Whether this caller may read about `group`.
    pub fn sees(&self, group: &str) -> bool {
        self.allows(Action::Read, Some(group))
    }

    /// Whether this caller may read about every group.
    pub fn sees_all(&self) -> bool {
        self.role == Role::Admin || self.groups.iter().any(|g| g == "*")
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
// 2. Auth Configuration, Base64url & Pure-Rust JWT/OIDC Verifier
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

/// Pure-Rust ASN.1 DER X.509 v3 parser extracting Subject `CN`, `OU`, and `subjectAltName`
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
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuthConfig {
    /// No sign-in at all: everyone who can reach the leader is an admin. For tests on one computer.
    pub open: bool,
    /// The address people open in the browser. Needed for the company login.
    pub public_url: String,
    /// Hours until people have to sign in again.
    pub session_hours: u64,
    pub tokens: Vec<TokenRule>,
    pub jwt: JwtConfig,
    pub mtls_rules: Vec<MtlsRoleRule>,
    pub oidc: OidcConfig,
    pub saml: SamlConfig,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            open: false,
            public_url: String::new(),
            session_hours: 12,
            tokens: Vec::new(),
            jwt: JwtConfig::default(),
            mtls_rules: Vec::new(),
            oidc: OidcConfig::default(),
            saml: SamlConfig::default(),
        }
    }
}

impl AuthConfig {
    /// No sign-in at all.
    pub fn no_sign_in() -> Self {
        Self {
            open: true,
            ..Self::default()
        }
    }

    /// Whether the settings already let a person in, so no first admin is needed.
    pub fn lets_people_in(&self) -> bool {
        self.open
            || self.jwt.enabled
            || self.oidc.enabled()
            || self.saml.enabled()
            || self.mtls_rules.iter().any(|r| r.role != Role::Machine)
            || self.tokens.iter().any(|t| {
                t.role != Role::Machine && resolve_secret(&t.token_env, &t.token).is_some()
            })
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
    hash: String,
    role: Role,
    groups: Vec<String>,
}

impl ResolvedToken {
    fn principal(&self) -> Principal {
        Principal {
            subject: self.subject.clone(),
            role: self.role,
            groups: self.groups.clone(),
            auth_method: "token".to_owned(),
        }
    }
}

/// Checks who sends a request and what they may do.
#[derive(Debug)]
pub struct AuthManager {
    /// People, keys and sessions.
    pub accounts: Arc<Accounts>,
    open: bool,
    tokens: RwLock<Vec<ResolvedToken>>,
    mtls_rules: RwLock<Vec<MtlsRoleRule>>,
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
        Self::with_accounts(cfg, Arc::new(Accounts::open(None)?))
    }

    /// Like [`Self::from_config`], with the people and keys in `accounts`.
    ///
    /// # Errors
    /// Returns a diagnostic string if static RSA JWKs or TLS config are invalid.
    pub fn with_accounts(cfg: &AuthConfig, accounts: Arc<Accounts>) -> Result<Self, String> {
        let others = AuthConfig {
            open: false,
            ..cfg.clone()
        };
        if cfg.open && (others.lets_people_in() || !cfg.tokens.is_empty()) {
            return Err(
                "`open = true` (or --no-sign-in) makes everyone an admin, so it cannot be used \
                 together with tokens or another way to sign in. Remove one of them."
                    .to_owned(),
            );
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

        Ok(Self {
            accounts,
            open: cfg.open,
            tokens: RwLock::new(resolve_tokens(&cfg.tokens)),
            mtls_rules: RwLock::new(cfg.mtls_rules.clone()),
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

    /// Whether callers have to sign in.
    pub const fn is_enforced(&self) -> bool {
        !self.open
    }

    /// Take over changed access tokens and certificate rules without a restart.
    pub fn reload(&self, cfg: &AuthConfig) {
        if let Ok(mut tokens) = self.tokens.write() {
            *tokens = resolve_tokens(&cfg.tokens);
        }
        if let Ok(mut rules) = self.mtls_rules.write() {
            rules.clone_from(&cfg.mtls_rules);
        }
    }

    /// The caller behind an access token from the settings or a key, by its SHA-256.
    fn by_token_hash(&self, hash: &str) -> Option<Principal> {
        let configured = self.tokens.read().ok().and_then(|tokens| {
            tokens
                .iter()
                .find(|t| t.hash == hash)
                .map(ResolvedToken::principal)
        });
        configured.or_else(|| self.accounts.key_by_hash(hash))
    }

    /// The person behind a session cookie, and whether they need a new password first.
    pub fn by_session(&self, headers: &HeaderMap) -> Option<(Principal, bool)> {
        self.session_details(headers)
            .map(|(principal, must_change, _)| (principal, must_change))
    }

    /// Like [`Self::by_session`], also reporting whether the session began with a one-time link.
    pub fn session_details(&self, headers: &HeaderMap) -> Option<(Principal, bool, bool)> {
        let info = self.accounts.session_info(session_cookie(headers)?)?;
        match info.who {
            Who::User(name) => {
                let (mut principal, must_change) = self.accounts.person(&name)?;
                if !info.method.is_empty() {
                    principal.auth_method = info.method;
                }
                Some((principal, must_change, info.via_link))
            }
            Who::Token(hash) => self.by_token_hash(&hash).map(|p| (p, false, false)),
            Who::Fixed {
                subject,
                role,
                groups,
                method,
            } => Some((
                Principal {
                    subject,
                    role,
                    groups,
                    auth_method: method,
                },
                false,
                false,
            )),
        }
    }

    /// Like [`Self::session_details`], but only for a person with an account on this leader who
    /// signed in to it. An access token or a company login may carry the same name.
    pub fn own_session(&self, headers: &HeaderMap) -> Option<(Principal, bool, bool)> {
        let info = self.accounts.session_info(session_cookie(headers)?)?;
        let is_own = matches!(info.who, Who::User(name) if self.accounts.is_local_user(&name));
        is_own.then(|| self.session_details(headers)).flatten()
    }

    /// Who an access token belongs to, for a session in the browser.
    ///
    /// # Errors
    /// Returns [`AuthError`] if it is not valid or only for machines.
    pub fn token_owner(&self, token: &str) -> Result<(Principal, Who), AuthError> {
        let hash = sha256_hex(token);
        let (principal, who) = if let Some(p) = self.by_token_hash(&hash) {
            (p, Who::Token(hash))
        } else {
            let p = self.by_jwt(token)?;
            let who = Who::Fixed {
                subject: p.subject.clone(),
                role: p.role,
                groups: p.groups.clone(),
                method: p.auth_method.clone(),
            };
            (p, who)
        };
        if principal.role == Role::Machine {
            return Err(AuthError::Forbidden(
                "this key is for machines, not for the console".to_owned(),
            ));
        }
        Ok((principal, who))
    }

    fn by_jwt(&self, token: &str) -> Result<Principal, AuthError> {
        if self.jwt_enabled && token.bytes().filter(|&b| b == b'.').count() == 2 {
            return self.verify_jwt(token);
        }
        Err(AuthError::Unauthorized("invalid credentials".to_owned()))
    }

    /// Returns `true` when mTLS client-certificate RBAC rules are configured.
    pub fn mtls_enabled(&self) -> bool {
        self.mtls_rules.read().is_ok_and(|r| !r.is_empty())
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
            return Ok(Principal::local_admin());
        }
        if let Some(token) = extract_token(headers) {
            return match self.by_token_hash(&sha256_hex(token)) {
                Some(principal) => Ok(principal),
                None => self.by_jwt(token),
            };
        }
        if let Some((principal, must_change)) = self.by_session(headers) {
            if must_change {
                return Err(AuthError::Forbidden(
                    "choose your own password first".to_owned(),
                ));
            }
            return Ok(principal);
        }
        if let Some(cert_der) = peer_cert_der
            && let Ok(rules) = self.mtls_rules.read()
            && !rules.is_empty()
        {
            let id = extract_x509_client_identity(cert_der).map_err(|e| {
                AuthError::Unauthorized(format!("invalid mTLS client certificate: {e}"))
            })?;
            for rule in rules.iter() {
                if mtls_rule_matches(rule, &id) {
                    return Ok(Principal {
                        subject: id.primary_subject(),
                        role: rule.role,
                        groups: all_if_empty(&rule.groups),
                        auth_method: "mtls".to_owned(),
                    });
                }
            }
            return Err(AuthError::Unauthorized(format!(
                "mTLS client certificate '{}' matched no RBAC rule",
                id.primary_subject()
            )));
        }
        Err(AuthError::Unauthorized("sign in first".to_owned()))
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
        let principal = match self.authenticate_with_peer_cert(headers, peer_cert_der) {
            Err(AuthError::Unauthorized(_))
                if action == Action::Work && self.accounts.open_machines() =>
            {
                return Ok(Principal {
                    subject: "machine without a key".to_owned(),
                    role: Role::Machine,
                    groups: vec!["*".to_owned()],
                    auth_method: "open".to_owned(),
                });
            }
            other => other?,
        };
        if !principal.allows(action, group) {
            let role = principal.role.as_str();
            return Err(AuthError::Forbidden(match group {
                Some(group) if principal.allows(action, None) => {
                    format!("{} has no access to the group {group}", principal.subject)
                }
                _ => format!(
                    "{} has the role {role}, this needs the role {}",
                    principal.subject,
                    action.min_role().as_str()
                ),
            }));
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
        match alg.as_str() {
            "HS256" => {
                let Some(ref secret) = self.hs256_secret else {
                    return Err(AuthError::Unauthorized(
                        "HS256 JWT verification is not configured".to_owned(),
                    ));
                };
                let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
                if !self.jwt_enabled
                    || hmac::verify(&key, signing_input.as_bytes(), &sig_bytes).is_err()
                {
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

        self.parse_and_validate_claims(&payload_bytes, &alg)
    }

    #[allow(clippy::too_many_lines)]
    fn parse_and_validate_claims(
        &self,
        payload_bytes: &[u8],
        alg: &str,
    ) -> Result<Principal, AuthError> {
        let mut sub = String::new();
        let mut iss = String::new();
        let mut aud_list: Vec<String> = Vec::new();
        let mut exp: Option<i64> = None;
        let mut nbf: Option<i64> = None;
        let mut role_str = String::new();
        let mut groups: Vec<String> = Vec::new();
        let mut names_groups = false;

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
                exp = seconds_of(v);
            } else if k == "nbf" {
                nbf = seconds_of(v);
            } else if k == self.role_claim {
                role_str = mini_json::value_as_string(v);
            } else if k == self.groups_claim {
                names_groups = v != b"null";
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

        let Some(exp) = exp else {
            return Err(AuthError::Unauthorized(
                "JWT has no time when it ends (exp)".to_owned(),
            ));
        };
        if now_secs > exp.saturating_add(JWT_CLOCK_SKEW_SECS) {
            return Err(AuthError::Unauthorized("JWT has expired".to_owned()));
        }
        if let Some(n) = nbf
            && now_secs.saturating_add(JWT_CLOCK_SKEW_SECS) < n
        {
            return Err(AuthError::Unauthorized("JWT is not yet valid".to_owned()));
        }
        if !self.issuer.is_empty() && iss != self.issuer {
            return Err(AuthError::Unauthorized("JWT issuer mismatch".to_owned()));
        }
        if !self.audience.is_empty() && !aud_list.iter().any(|a| a == &self.audience) {
            return Err(AuthError::Unauthorized("JWT audience mismatch".to_owned()));
        }

        let role = match role_str.trim() {
            "" => Role::Viewer,
            name => Role::parse(name)
                .ok_or_else(|| AuthError::Forbidden(format!("JWT has an unknown role '{name}'")))?,
        };
        // (somebody in no group does not get all of them)
        if groups.is_empty() && !names_groups {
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
            auth_method: format!("jwt:{alg}"),
        })
    }
}

/// A time in a JWT, which may have a fraction.
#[allow(clippy::cast_possible_truncation)]
fn seconds_of(value: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(value).ok()?.trim();
    let seconds = text.parse::<f64>().ok()?;
    seconds.is_finite().then_some(seconds as i64)
}

fn all_if_empty(groups: &[String]) -> Vec<String> {
    if groups.is_empty() {
        vec!["*".to_owned()]
    } else {
        groups.to_vec()
    }
}

fn resolve_tokens(rules: &[TokenRule]) -> Vec<ResolvedToken> {
    rules
        .iter()
        .filter_map(|rule| {
            let token = resolve_secret(&rule.token_env, &rule.token)?;
            Some(ResolvedToken {
                subject: if rule.subject.trim().is_empty() {
                    "api-user".to_owned()
                } else {
                    rule.subject.clone()
                },
                hash: sha256_hex(&token),
                role: rule.role,
                groups: all_if_empty(&rule.groups),
            })
        })
        .collect()
}

/// Name of the cookie that holds the session.
pub const SESSION_COOKIE: &str = "hallow_session";

/// The value of one cookie.
pub fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|pair| {
            let (key, value) = pair.trim().split_once('=')?;
            (key == name && !value.is_empty()).then_some(value)
        })
}

/// Whether any cookie name starts with this.
pub fn cookie_names_start_with(headers: &HeaderMap, start: &str) -> bool {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .any(|pair| pair.trim().starts_with(start))
}

/// The session cookie, unless the request brings its own token.
pub fn session_cookie(headers: &HeaderMap) -> Option<&str> {
    if extract_token(headers).is_some() {
        return None;
    }
    cookie(headers, SESSION_COOKIE)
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
    /// The first entry that the other leaders do not have.
    not_shared_from: AtomicU64,
    changed: Notify,
}

/// How many entries are in one file of the shared storage.
const SHARED_ENTRIES: u64 = 500;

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
            not_shared_from: AtomicU64::new(1),
            changed: Notify::new(),
        })
    }

    /// Resolves when there is something for the other leaders.
    pub(super) async fn changed(&self) {
        self.changed.notified().await;
    }

    pub(super) fn note_change(&self) {
        self.changed.notify_one();
    }

    /// The files of the shared storage that miss entries, by number, and the entry after the last.
    pub(super) fn to_share(&self) -> (Vec<(u64, String)>, u64) {
        let from = self.not_shared_from.load(Ordering::Acquire);
        let Ok(guard) = self.inner.lock() else {
            return (Vec::new(), from);
        };
        let next = guard.next_seq;
        if from >= next {
            return (Vec::new(), next);
        }
        let first = (from - 1) / SHARED_ENTRIES * SHARED_ENTRIES + 1;
        let in_memory = guard.ring.front().is_some_and(|entry| entry.seq <= first);
        let entries = match &self.file_path {
            Some(path) if !in_memory => read_audit(path).unwrap_or_default(),
            _ => guard.ring.iter().cloned().collect(),
        };
        drop(guard);
        let mut files = BTreeMap::<u64, String>::new();
        for entry in entries.iter().filter(|entry| entry.seq >= first) {
            let file = files.entry((entry.seq - 1) / SHARED_ENTRIES).or_default();
            entry.write_json(file);
            file.push('\n');
        }
        (files.into_iter().collect(), next)
    }

    /// The other leaders have everything before the entry `next`.
    pub(super) fn was_shared(&self, next: u64) {
        self.not_shared_from.fetch_max(next, Ordering::AcqRel);
    }

    /// Go on with what the active leader recorded. Entries of this one that no other leader got stay
    /// in a file of their own.
    pub(super) fn take_over(&self, shared: &[String]) -> Result<(), String> {
        let lines = shared.iter().flat_map(|text| text.lines());
        let shared = lines
            .map(AuditEntry::from_json)
            .collect::<Result<Vec<_>, _>>()?;
        let (Some(first), Some(last)) = (shared.first(), shared.last()) else {
            return Ok(());
        };
        if first.seq == 1 && !verify_entries_iter(shared.iter()).valid {
            return Err("somebody changed the audit log in the shared storage".to_owned());
        }
        let has = |entries: &[AuditEntry], seq: u64, hash: &str| {
            entries.iter().any(|e| e.seq == seq && e.entry_hash == hash)
        };
        let mut guard = self.inner.lock().map_err(|_| "audit lock poisoned")?;
        let mut own = match &self.file_path {
            Some(path) => read_audit(path)?,
            None => guard.ring.iter().cloned().collect(),
        };
        let (own_last, head) = (guard.next_seq - 1, guard.head_hash.clone());
        self.not_shared_from.store(last.seq + 1, Ordering::Release);
        if has(&own, last.seq, &last.entry_hash) {
            return Ok(());
        }
        if !own.is_empty() && !has(&shared, own_last, &head) {
            if let Some(path) = &self.file_path {
                let aside = path.with_extension(format!("{}.jsonl", unix_now_ns()));
                fs::rename(path, aside).map_err(|e| format!("audit log: {e}"))?;
            }
            own.clear();
        }
        let known = own.last().map_or(0, |entry| entry.seq);
        let new = shared.into_iter().filter(|entry| entry.seq > known);
        own.extend(new);
        if let Some(path) = &self.file_path {
            let mut text = String::new();
            for entry in own.iter().filter(|entry| entry.seq > known) {
                entry.write_json(&mut text);
                text.push('\n');
            }
            let file = OpenOptions::new().create(true).append(true).open(path);
            file.and_then(|mut file| file.write_all(text.as_bytes()))
                .map_err(|e| format!("audit log: {e}"))?;
        }
        if let Some(last) = own.last() {
            guard.next_seq = last.seq + 1;
            guard.head_hash.clone_from(&last.entry_hash);
        }
        let extra = own.len().saturating_sub(AUDIT_RING_CAPACITY);
        guard.ring = own.split_off(extra).into();
        Ok(())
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
        drop(guard);
        self.note_change();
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
    pub fn query_json(
        &self,
        actor: Option<&str>,
        action: Option<&str>,
        limit: usize,
        visible: impl Fn(&AuditEntry) -> bool,
    ) -> String {
        let mut entries = self.query(actor, action, AUDIT_RING_CAPACITY);
        entries.retain(visible);
        let extra = entries.len().saturating_sub(limit.max(1));
        entries.drain(..extra);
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

fn read_audit(path: &Path) -> Result<Vec<AuditEntry>, String> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let raw = fs::read_to_string(path).map_err(|e| format!("audit log: {e}"))?;
    let lines = raw.lines().filter(|line| !line.trim().is_empty());
    Ok(lines
        .filter_map(|line| AuditEntry::from_json(line).ok())
        .collect())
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::secrets::{
        MAX_SECRET_FILE_BYTES, SecretRedactor, SecretsConfig, SecretsResolver, sign_aws_sigv4,
    };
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
        let open = AuthManager::from_config(&AuthConfig::no_sign_in()).unwrap();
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
        assert!(err_missing.to_json().contains("sign in first"));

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

        // What a machine gets has the secrets in it, so people with other roles do not.
        assert_eq!(
            auth.authorize(&h_editor, Action::Work, Some("prod-us"))
                .unwrap_err()
                .status_code(),
            StatusCode::FORBIDDEN
        );

        let mut h_admin = HeaderMap::new();
        h_admin.insert(
            AUTHORIZATION,
            HeaderValue::from_static("Bearer tok-admin-999"),
        );
        for action in [Action::Admin, Action::Work] {
            assert!(auth.authorize(&h_admin, action, Some("any-group")).is_ok());
        }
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

        let signed_in = |more: &str| {
            let claims = format!(
                "{{\"sub\":\"x\",\"iss\":\"https://idp.hallow.local\",\"aud\":\"hallow-control\"{more}}}"
            );
            auth.verify_jwt_token(&sign_hs256_jwt(&claims, secret))
        };
        // It has to end some time, also when that is written with a fraction.
        assert!(signed_in("").is_err());
        assert!(signed_in(r#","exp":"never""#).is_err());
        assert!(signed_in(&format!(r#","exp":{}.5"#, now - 600)).is_err());
        let later = format!(r#","exp":{}.5"#, now + 600);
        assert_eq!(signed_in(&later).unwrap().groups, ["*"]);
        // Somebody in no group does not see all, and a role that we do not know is none.
        for none in [r#","groups":[]"#, r#","groups":"""#] {
            let nobody = signed_in(&format!("{later}{none}")).unwrap();
            assert!(nobody.groups.is_empty(), "{none}");
            assert!(!nobody.allows(Action::Read, Some("default")), "{none}");
        }
        assert!(signed_in(&format!(r#"{later},"role":"boss""#)).is_err());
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
            assert!(
                log.query_json(None, None, 10, |_| true)
                    .contains("\"entries\":[")
            );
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
    }

    #[test]
    fn a_session_token_is_part_of_the_aws_signature() {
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

    #[test]
    fn leaders_go_on_with_one_audit_log() {
        let dir = std::env::temp_dir().join(format!("hallow-audit-shared-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let open = |name: &str| AuditLog::open(Some(dir.join(name).join("audit.jsonl"))).unwrap();
        let (first, second) = (open("first"), open("second"));
        let someone = Principal::local_admin();
        let record = |log: &AuditLog, count: u64| {
            for i in 0..count {
                log.record(&someone, "test", &i.to_string(), "ok", "");
            }
        };
        let mut shared = BTreeMap::new();
        let mut share = |log: &AuditLog| {
            let (files, next) = log.to_share();
            log.was_shared(next);
            let count = files.len();
            shared.extend(files);
            (count, shared.values().cloned().collect::<Vec<_>>())
        };
        let last = |log: &AuditLog| {
            let report = log.verify_chain();
            assert!(report.valid, "{report:?}");
            report.entries_checked
        };

        record(&first, 1_200);
        assert_eq!(share(&first).0, 3);
        record(&first, 1);
        let (count, files) = share(&first);
        assert_eq!(count, 1);
        assert_eq!(share(&first).0, 0);
        second.take_over(&files).unwrap();
        assert_eq!(last(&second), 1_201);
        // (what it has already is not added again)
        second.take_over(&files).unwrap();
        record(&second, 2);
        assert_eq!(last(&second), 1_203);

        // The first one stopped before the others had its last entry.
        record(&first, 1);
        let files = share(&second).1;
        first.take_over(&files).unwrap();
        assert_eq!(last(&first), 1_203);
        assert_eq!(share(&first).0, 0);
        let aside = fs::read_dir(dir.join("first")).unwrap().count();
        assert_eq!(aside, 2);
        // It reads the same after a restart.
        drop(first);
        let first = open("first");
        record(&first, 1);
        assert_eq!(last(&first), 1_204);

        let changed = files[0].replacen("\"ok\"", "\"no\"", 1);
        assert!(second.take_over(&[changed]).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
