//! Enterprise RBAC, Pure-Rust JWT/OIDC Verification (`HS256` & `RS256` via `ring`),
//! Tamper-Evident SHA-256 Hash-Chained Audit Log, and External Secrets Resolver
//! (`env://`, `file://`, `HashiCorp` `vault://`, AWS Secrets Manager `aws-sm://`)
//! (`#![forbid(unsafe_code)]`, 0 new crates).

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

/// Combined Leader / Control Plane authentication & RBAC configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuthConfig {
    pub tokens: Vec<TokenRule>,
    pub jwt: JwtConfig,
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

/// Compiled thread-safe RBAC & OIDC/JWT authentication manager.
#[derive(Debug)]
pub struct AuthManager {
    tokens: Vec<ResolvedToken>,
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

        Ok(Self {
            tokens,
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

    /// Returns `true` when at least one static token or JWT provider is configured.
    pub fn is_enforced(&self) -> bool {
        !self.tokens.is_empty() || self.jwt_enabled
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
        if !self.is_enforced() {
            return Ok(Principal {
                subject: "local-admin".to_owned(),
                role: Role::Admin,
                groups: vec!["*".to_owned()],
                auth_method: "open".to_owned(),
            });
        }
        let Some(token) = extract_token(headers) else {
            return Err(AuthError::Unauthorized(
                "missing Bearer token or X-Hallow-Token header".to_owned(),
            ));
        };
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
        if self.jwt_enabled && token.bytes().filter(|&b| b == b'.').count() == 2 {
            return self.verify_jwt(token);
        }
        Err(AuthError::Unauthorized("invalid credentials".to_owned()))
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
        let principal = self.authenticate(headers)?;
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
                hmac::verify(&key, signing_input.as_bytes(), &sig_bytes).map_err(|_| {
                    AuthError::Unauthorized("invalid HS256 JWT signature".to_owned())
                })?;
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
            } else if k == self.role_claim {
                role_str = mini_json::value_as_string(v);
            } else if k == self.groups_claim {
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
        if !self.issuer.is_empty() && iss != self.issuer {
            return Err(AuthError::Unauthorized("JWT issuer mismatch".to_owned()));
        }
        if !self.audience.is_empty() && !aud_list.iter().any(|a| a == &self.audience) {
            return Err(AuthError::Unauthorized("JWT audience mismatch".to_owned()));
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
            auth_method: format!("jwt:{alg}"),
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

/// Configuration for external secret backends.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SecretsConfig {
    /// `HashiCorp` Vault address (e.g. `https://vault.internal:8200`).
    pub vault_addr: String,
    /// `HashiCorp` Vault token (prefer `vault_token_env`).
    pub vault_token: String,
    pub vault_token_env: String,
    /// AWS region for `aws-sm://` `SigV4` signing (e.g. `us-east-1`).
    pub aws_region: String,
    /// Optional custom AWS Secrets Manager endpoint override (for local testing / VPC endpoints).
    pub aws_endpoint: String,
    pub aws_access_key_id: String,
    pub aws_access_key_id_env: String,
    pub aws_secret_access_key: String,
    pub aws_secret_access_key_env: String,
    pub aws_session_token: String,
    pub aws_session_token_env: String,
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
            "us-east-1"
        } else {
            self.cfg.aws_region.trim()
        };
        let access_key =
            resolve_secret(&self.cfg.aws_access_key_id_env, &self.cfg.aws_access_key_id)
                .or_else(|| std::env::var("AWS_ACCESS_KEY_ID").ok())
                .ok_or_else(|| "AWS access key ID is not configured".to_owned())?;
        let secret_key = resolve_secret(
            &self.cfg.aws_secret_access_key_env,
            &self.cfg.aws_secret_access_key,
        )
        .or_else(|| std::env::var("AWS_SECRET_ACCESS_KEY").ok())
        .ok_or_else(|| "AWS secret access key is not configured".to_owned())?;
        let session_token =
            resolve_secret(&self.cfg.aws_session_token_env, &self.cfg.aws_session_token)
                .or_else(|| std::env::var("AWS_SESSION_TOKEN").ok());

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
) -> String {
    let payload_hash = hex_encode(digest::digest(&digest::SHA256, payload).as_ref());
    let mut headers = BTreeMap::new();
    headers.insert("content-type", "application/x-amz-json-1.1");
    headers.insert("host", host);
    headers.insert("x-amz-date", amz_date);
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
        };
        assert!(AuthManager::from_config(&bad_jwk_cfg).is_err());

        let no_jwks = AuthManager::from_config(&AuthConfig {
            tokens: vec![],
            jwt: JwtConfig {
                enabled: true,
                audience: "expected-aud".to_owned(),
                ..Default::default()
            },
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
}
