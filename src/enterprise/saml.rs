// SPDX-License-Identifier: LicenseRef-Hallow-Enterprise
//! Pure-Rust SAML 2.0 Service Provider (SP) Authentication Module
//! (`#![forbid(unsafe_code)]`, 0 new crates).
//!
//! Provides:
//! - SP Metadata XML generation (`render_sp_metadata`)
//! - HTTP-Redirect `AuthnRequest` builder with raw `RFC 1951` Deflate (`build_authn_request_redirect`)
//! - Pure-Rust `X.509` `DER`/`PEM` RSA `SubjectPublicKeyInfo` extractor (`extract_x509_spki_from_pem`)
//! - Namespace-agnostic SAML 2.0 Response & Assertion verification with `SHA-256` digest check
//!   and `RSA-PKCS1-SHA256` XML signature verification via `ring` (`verify_saml_response`)
//! - `application/x-www-form-urlencoded` ACS payload field parser (`parse_form_urlencoded_field`)

#![forbid(unsafe_code)]

use crate::control::percent_decode;
use crate::destinations::push_json_str;
use crate::enterprise::auth::{Principal, Role, sign_hs256_jwt};
use crate::sources::cloud_streams::decode_base64;
use crate::sources::collectors::encode_base64;
use crate::sources::{constant_time_eq, resolve_secret};
use flate2::Compression;
use flate2::write::DeflateEncoder;
use ring::{digest, signature};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;

const DEFAULT_ENTITY_ID: &str = "urn:hallow:sp";
const DEFAULT_ACS_URL: &str = "http://127.0.0.1:9095/api/v1/auth/saml/acs";
const DEFAULT_GROUPS_ATTRIBUTE: &str = "groups";
const DEFAULT_SESSION_TTL_SECS: u64 = 3600;
const CLOCK_SKEW_SECS: i64 = 30;
const MAX_SAML_RESPONSE_BYTES: usize = 512 * 1024;
const MAX_CERT_FILE_BYTES: u64 = 64 * 1024;
const EPHEMERAL_SESSION_SECRET: &str = "hallow-saml-ephemeral";
const PEM_CERT_BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const PEM_CERT_END: &str = "-----END CERTIFICATE-----";
/// ASN.1 DER OID bytes for `rsaEncryption` (`1.2.840.113549.1.1.1`).
const RSA_ENCRYPTION_OID: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];

// ============================================================================
// 1. Configuration & Verified Assertion Types
// ============================================================================

/// Declarative SAML 2.0 Service Provider configuration.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SamlConfig {
    /// Enable SAML 2.0 SP authentication endpoints.
    pub enabled: bool,
    /// Service Provider entity ID (`Issuer` and expected `Audience`).
    pub entity_id: String,
    /// Assertion Consumer Service (`HTTP-POST` binding) callback URL.
    pub acs_url: String,
    /// Identity Provider Single Sign-On (`HTTP-Redirect` binding) URL.
    pub idp_sso_url: String,
    /// Inline `PEM`-encoded `IdP` `X.509` signing certificate.
    pub idp_cert_pem: String,
    /// Filesystem path to a `PEM`-encoded `IdP` `X.509` signing certificate.
    pub idp_cert_path: String,
    /// SAML `<Attribute Name="...">` carrying user group memberships.
    pub groups_attribute: String,
    /// Fallback RBAC [`Role`] when no mapped group matches.
    pub default_role: Role,
    /// Map from `IdP` group name to role label (`"admin"|"editor"|"operator"|"viewer"`).
    pub group_role_map: BTreeMap<String, String>,
    /// Literal HMAC-SHA256 secret used to sign minted session JWTs.
    pub session_secret: String,
    /// Environment variable name supplying the session JWT signing secret.
    pub session_secret_env: String,
    /// Minted session JWT lifetime in seconds (default `3600`).
    pub session_ttl_secs: u64,
    /// Permit unsolicited IdP-initiated SAML responses without `InResponseTo`.
    pub allow_idp_initiated: bool,
    /// Require a valid XML `SHA-256` digest and `RSA-PKCS1-SHA256` signature.
    pub require_signature: bool,
}

impl Default for SamlConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            entity_id: DEFAULT_ENTITY_ID.to_owned(),
            acs_url: DEFAULT_ACS_URL.to_owned(),
            idp_sso_url: String::new(),
            idp_cert_pem: String::new(),
            idp_cert_path: String::new(),
            groups_attribute: DEFAULT_GROUPS_ATTRIBUTE.to_owned(),
            default_role: Role::Viewer,
            group_role_map: BTreeMap::new(),
            session_secret: String::new(),
            session_secret_env: String::new(),
            session_ttl_secs: DEFAULT_SESSION_TTL_SECS,
            allow_idp_initiated: true,
            require_signature: true,
        }
    }
}

/// Verified SAML 2.0 assertion claims paired with a minted `HS256` session JWT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SamlAssertion {
    pub subject: String,
    pub issuer: String,
    pub audience: String,
    pub groups: Vec<String>,
    pub role: Role,
    pub not_before: Option<i64>,
    pub not_on_or_after: Option<i64>,
    pub session_jwt: String,
}

impl SamlAssertion {
    /// Convert this verified assertion into a Control Plane [`Principal`].
    pub fn to_principal(&self) -> Principal {
        let groups = if self.role == Role::Admin || self.groups.is_empty() {
            vec!["*".to_owned()]
        } else {
            self.groups.clone()
        };
        Principal {
            subject: self.subject.clone(),
            role: self.role,
            groups,
            auth_method: "saml".to_owned(),
        }
    }

    /// Render a compact JSON representation suitable for the ACS HTTP response body.
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(self.session_jwt.len() + 160);
        out.push_str("{\"subject\":");
        push_json_str(&mut out, &self.subject);
        out.push_str(",\"role\":");
        push_json_str(&mut out, self.role.as_str());
        out.push_str(",\"groups\":[");
        for (idx, group) in self.groups.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            push_json_str(&mut out, group);
        }
        out.push_str("],\"issuer\":");
        push_json_str(&mut out, &self.issuer);
        out.push_str(",\"session_jwt\":");
        push_json_str(&mut out, &self.session_jwt);
        out.push_str(",\"auth_method\":\"saml\"}");
        out
    }
}

// ============================================================================
// 2. SP Metadata & HTTP-Redirect AuthnRequest Generation
// ============================================================================

/// Render SAML 2.0 Service Provider metadata XML (`md:EntityDescriptor`).
pub fn render_sp_metadata(cfg: &SamlConfig) -> String {
    let entity_id = xml_escape(cfg.entity_id.trim());
    let acs_url = xml_escape(cfg.acs_url.trim());
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" entityID=\"{entity_id}\">\n\
         \x20\x20<md:SPSSODescriptor AuthnRequestsSigned=\"false\" WantAssertionsSigned=\"true\" \
         protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\">\n\
         \x20\x20\x20\x20<md:AssertionConsumerService \
         Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" \
         Location=\"{acs_url}\" index=\"0\" isDefault=\"true\"/>\n\
         \x20\x20</md:SPSSODescriptor>\n\
         </md:EntityDescriptor>\n"
    )
}

/// Build an `IdP` `HTTP-Redirect` URL carrying a raw-Deflate + Base64 `<samlp:AuthnRequest>`.
///
/// # Errors
/// Returns an error if `cfg.idp_sso_url` is empty, lacks an `http://`/`https://` scheme,
/// contains control characters, or if Deflate compression fails.
pub fn build_authn_request_redirect(
    cfg: &SamlConfig,
    relay_state: Option<&str>,
    now_unix_secs: i64,
) -> Result<String, String> {
    let sso_url = cfg.idp_sso_url.trim();
    validate_http_url(sso_url)?;

    let issue_instant = format_rfc3339_utc(now_unix_secs);
    let escaped_sso = xml_escape(sso_url);
    let escaped_acs = xml_escape(cfg.acs_url.trim());
    let escaped_entity = xml_escape(cfg.entity_id.trim());
    let authn_request = format!(
        "<samlp:AuthnRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" \
         xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" \
         ID=\"_hallow_{now_unix_secs}\" Version=\"2.0\" IssueInstant=\"{issue_instant}\" \
         Destination=\"{escaped_sso}\" AssertionConsumerServiceURL=\"{escaped_acs}\" \
         ProtocolBinding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\">\
         <saml:Issuer>{escaped_entity}</saml:Issuer></samlp:AuthnRequest>"
    );

    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(authn_request.as_bytes())
        .map_err(|e| format!("failed to deflate SAML AuthnRequest: {e}"))?;
    let deflated = encoder
        .finish()
        .map_err(|e| format!("failed to finalize deflated SAML AuthnRequest: {e}"))?;

    let encoded_req = percent_encode_rfc3986(&encode_base64(&deflated));
    let sep = if sso_url.ends_with('?') || sso_url.ends_with('&') {
        ""
    } else if sso_url.contains('?') {
        "&"
    } else {
        "?"
    };
    let mut url = format!("{sso_url}{sep}SAMLRequest={encoded_req}");
    if let Some(state) = relay_state
        && !state.is_empty()
    {
        url.push_str("&RelayState=");
        url.push_str(&percent_encode_rfc3986(state));
    }
    Ok(url)
}

fn validate_http_url(url: &str) -> Result<(), String> {
    if url.is_empty() {
        return Err("SAML idp_sso_url is empty".to_owned());
    }
    if url.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err("SAML idp_sso_url contains control characters".to_owned());
    }
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .ok_or_else(|| "SAML idp_sso_url must start with http:// or https://".to_owned())?;
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    if host.is_empty() {
        return Err("SAML idp_sso_url is missing a host".to_owned());
    }
    Ok(())
}

fn percent_encode_rfc3986(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len() + input.len() / 2);
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

// ============================================================================
// 3. Pure-Rust X.509 PEM/DER RSA Public Key Extractor
// ============================================================================

#[derive(Debug, Clone, Copy)]
struct DerTlv<'a> {
    tag: u8,
    value: &'a [u8],
}

/// Extract the PKCS#1 `RSAPublicKey` `DER` bytes from a `PEM`-encoded `X.509` certificate.
///
/// The returned bytes can be passed directly to
/// `ring::signature::UnparsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA256, &bytes)`.
///
/// # Errors
/// Returns an error if the `PEM` block is missing or malformed, if the `DER` certificate
/// cannot be parsed, or if the certificate does not contain an RSA public key.
pub fn extract_x509_spki_from_pem(pem: &str) -> Result<Vec<u8>, String> {
    let cert_der = decode_pem_certificate(pem)?;
    let (cert_seq, cert_rem) = parse_der_tlv(&cert_der)?;
    if cert_seq.tag != 0x30 {
        return Err("X.509 Certificate outer element is not a SEQUENCE".to_owned());
    }
    if !cert_rem.is_empty() {
        return Err("X.509 Certificate contains trailing bytes".to_owned());
    }

    let (tbs_seq, _) = parse_der_tlv(cert_seq.value)?;
    if tbs_seq.tag != 0x30 {
        return Err("X.509 TBSCertificate is not a SEQUENCE".to_owned());
    }

    let (mut field, mut cursor) = parse_der_tlv(tbs_seq.value)?;
    // Optional [0] EXPLICIT version field.
    if field.tag == 0xA0 {
        (field, cursor) = parse_der_tlv(cursor)?;
    }
    // Skip serialNumber (INTEGER).
    if field.tag != 0x02 {
        return Err("X.509 TBSCertificate serialNumber is not an INTEGER".to_owned());
    }
    // Skip signature AlgorithmIdentifier, issuer, validity, and subject SEQUENCEs.
    for expected_name in ["signature", "issuer", "validity", "subject"] {
        let (next, rest) = parse_der_tlv(cursor)?;
        if next.tag != 0x30 {
            return Err(format!(
                "X.509 TBSCertificate {expected_name} is not a SEQUENCE"
            ));
        }
        cursor = rest;
    }

    let (spki, _) = parse_der_tlv(cursor)?;
    if spki.tag != 0x30 {
        return Err("X.509 subjectPublicKeyInfo is not a SEQUENCE".to_owned());
    }
    let (alg_id, after_alg) = parse_der_tlv(spki.value)?;
    validate_rsa_algorithm_id(alg_id)?;

    let (bit_string, spki_rem) = parse_der_tlv(after_alg)?;
    if bit_string.tag != 0x03 || !spki_rem.is_empty() {
        return Err("X.509 subjectPublicKey is not a valid BIT STRING".to_owned());
    }
    let Some((&unused_bits, rsa_der)) = bit_string.value.split_first() else {
        return Err("X.509 subjectPublicKey BIT STRING is empty".to_owned());
    };
    if unused_bits != 0 {
        return Err("X.509 subjectPublicKey BIT STRING has non-zero unused bits".to_owned());
    }
    let (rsa_seq, rsa_rem) = parse_der_tlv(rsa_der)?;
    if rsa_seq.tag != 0x30 || !rsa_rem.is_empty() {
        return Err("X.509 RSA subjectPublicKey is not a single DER SEQUENCE".to_owned());
    }
    Ok(rsa_der.to_vec())
}

fn decode_pem_certificate(pem: &str) -> Result<Vec<u8>, String> {
    let start_idx = pem
        .find(PEM_CERT_BEGIN)
        .ok_or_else(|| "PEM certificate header not found".to_owned())?;
    let body_start = start_idx + PEM_CERT_BEGIN.len();
    let tail = pem
        .get(body_start..)
        .ok_or_else(|| "PEM certificate body truncated".to_owned())?;
    let end_rel = tail
        .find(PEM_CERT_END)
        .ok_or_else(|| "PEM certificate footer not found".to_owned())?;
    let b64_body = tail
        .get(..end_rel)
        .ok_or_else(|| "PEM certificate body slice failed".to_owned())?;
    let der = decode_base64(b64_body)
        .ok_or_else(|| "PEM certificate contains invalid Base64".to_owned())?;
    if der.is_empty() {
        return Err("PEM certificate body is empty".to_owned());
    }
    Ok(der)
}

fn validate_rsa_algorithm_id(alg_id: DerTlv<'_>) -> Result<(), String> {
    if alg_id.tag != 0x30 {
        return Err("X.509 subjectPublicKeyInfo algorithm is not a SEQUENCE".to_owned());
    }
    let (oid, _) = parse_der_tlv(alg_id.value)?;
    if oid.tag != 0x06 || oid.value != RSA_ENCRYPTION_OID {
        return Err("X.509 certificate public key is not RSA (1.2.840.113549.1.1.1)".to_owned());
    }
    Ok(())
}

fn parse_der_tlv(input: &[u8]) -> Result<(DerTlv<'_>, &[u8]), String> {
    let (&tag, rest) = input
        .split_first()
        .ok_or_else(|| "unexpected end of DER input".to_owned())?;
    let (len, after_len) = parse_der_length(rest)?;
    let value = after_len
        .get(..len)
        .ok_or_else(|| "DER element length exceeds buffer".to_owned())?;
    let rem = after_len
        .get(len..)
        .ok_or_else(|| "DER remainder out of bounds".to_owned())?;
    Ok((DerTlv { tag, value }, rem))
}

fn parse_der_length(input: &[u8]) -> Result<(usize, &[u8]), String> {
    let (&first, rest) = input
        .split_first()
        .ok_or_else(|| "unexpected end of DER length".to_owned())?;
    if first < 0x80 {
        return Ok((usize::from(first), rest));
    }
    if first == 0x80 || first == 0xFF {
        return Err("unsupported indefinite or reserved DER length".to_owned());
    }
    let num_bytes = usize::from(first & 0x7F);
    if num_bytes > 4 {
        return Err("DER length exceeds 4-byte limit".to_owned());
    }
    let len_bytes = rest
        .get(..num_bytes)
        .ok_or_else(|| "truncated DER length bytes".to_owned())?;
    let mut len = 0usize;
    for &b in len_bytes {
        len = len
            .checked_shl(8)
            .and_then(|v| v.checked_add(usize::from(b)))
            .ok_or_else(|| "DER length overflow".to_owned())?;
    }
    let rem = rest
        .get(num_bytes..)
        .ok_or_else(|| "DER length remainder out of bounds".to_owned())?;
    Ok((len, rem))
}

// ============================================================================
// 4. Namespace-Agnostic XML Helpers (Zero External Dependencies)
// ============================================================================

#[derive(Debug, Clone, Copy)]
struct XmlElement<'a> {
    full: &'a str,
    attrs: &'a str,
    inner: &'a str,
    start: usize,
    end: usize,
}

fn find_element<'a>(xml: &'a str, local_name: &str) -> Option<XmlElement<'a>> {
    find_next_element(xml, local_name, 0)
}

fn find_all_elements<'a>(xml: &'a str, local_name: &str) -> Vec<XmlElement<'a>> {
    let mut out = Vec::new();
    let mut pos = 0;
    while let Some(elem) = find_next_element(xml, local_name, pos) {
        pos = elem.end;
        out.push(elem);
    }
    out
}

fn find_next_element<'a>(xml: &'a str, local_name: &str, from: usize) -> Option<XmlElement<'a>> {
    let bytes = xml.as_bytes();
    let mut i = from;
    while i < bytes.len() {
        let rel_lt = xml.get(i..)?.find('<')?;
        let tag_start = i + rel_lt;
        let after_lt = bytes.get(tag_start + 1).copied()?;
        if after_lt == b'!' {
            if xml.get(tag_start..)?.starts_with("<!--") {
                let end_rel = xml.get(tag_start + 4..)?.find("-->")?;
                i = tag_start + 4 + end_rel + 3;
                continue;
            }
            i = tag_start + 1;
            continue;
        }
        if after_lt == b'/' || after_lt == b'?' {
            i = tag_start + 1;
            continue;
        }
        let Some((name_end, matched)) = match_open_tag_name(bytes, tag_start + 1, local_name)
        else {
            i = tag_start + 1;
            continue;
        };
        if !matched {
            i = tag_start + 1;
            continue;
        }
        let (open_end, self_closing) = parse_open_tag_end(bytes, name_end)?;
        let attrs = xml.get(name_end..open_end - usize::from(self_closing))?;
        if self_closing {
            let end = open_end + 1;
            return Some(XmlElement {
                full: xml.get(tag_start..end)?,
                attrs,
                inner: "",
                start: tag_start,
                end,
            });
        }
        let inner_start = open_end + 1;
        let (close_start, close_end) = find_matching_close(xml, local_name, inner_start)?;
        return Some(XmlElement {
            full: xml.get(tag_start..close_end)?,
            attrs,
            inner: xml.get(inner_start..close_start)?,
            start: tag_start,
            end: close_end,
        });
    }
    None
}

fn match_open_tag_name(bytes: &[u8], start: usize, local_name: &str) -> Option<(usize, bool)> {
    let mut i = start;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() || b == b'>' || b == b'/' {
            break;
        }
        i += 1;
    }
    if i == start {
        return None;
    }
    let full_name = std::str::from_utf8(bytes.get(start..i)?).ok()?;
    let local = full_name.rsplit_once(':').map_or(full_name, |(_, rhs)| rhs);
    Some((i, local == local_name))
}

fn parse_open_tag_end(bytes: &[u8], start: usize) -> Option<(usize, bool)> {
    let mut i = start;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'>' {
            let self_closing = i > start && bytes[i - 1] == b'/';
            return Some((i, self_closing));
        }
        i += 1;
    }
    None
}

fn find_matching_close(xml: &str, local_name: &str, start: usize) -> Option<(usize, usize)> {
    let bytes = xml.as_bytes();
    let mut depth = 1usize;
    let mut i = start;
    while i < bytes.len() {
        let rel_lt = xml.get(i..)?.find('<')?;
        let tag_start = i + rel_lt;
        let next = bytes.get(tag_start + 1).copied()?;
        if next == b'!' && xml.get(tag_start..)?.starts_with("<!--") {
            let end_rel = xml.get(tag_start + 4..)?.find("-->")?;
            i = tag_start + 4 + end_rel + 3;
            continue;
        }
        if next == b'/' {
            let (name_end, matched) = match_open_tag_name(bytes, tag_start + 2, local_name)?;
            let end_gt = xml.get(name_end..)?.find('>')?;
            let close_end = name_end + end_gt + 1;
            if matched {
                depth -= 1;
                if depth == 0 {
                    return Some((tag_start, close_end));
                }
            }
            i = close_end;
            continue;
        }
        if next == b'?' || next == b'!' {
            i = tag_start + 1;
            continue;
        }
        if let Some((name_end, matched)) = match_open_tag_name(bytes, tag_start + 1, local_name)
            && let Some((open_end, self_closing)) = parse_open_tag_end(bytes, name_end)
        {
            if matched && !self_closing {
                depth += 1;
            }
            i = open_end + 1;
            continue;
        }
        i = tag_start + 1;
    }
    None
}

fn extract_attr(attrs: &str, target_name: &str) -> Option<String> {
    let bytes = attrs.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let name_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' {
            i += 1;
        }
        let name = attrs.get(name_start..i)?;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if bytes.get(i).copied() != Some(b'=') {
            break;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let quote = bytes.get(i).copied()?;
        if quote != b'"' && quote != b'\'' {
            return None;
        }
        i += 1;
        let val_start = i;
        while i < bytes.len() && bytes[i] != quote {
            i += 1;
        }
        let val = attrs.get(val_start..i)?;
        i += 1;
        if name == target_name {
            return Some(xml_unescape(val));
        }
    }
    None
}

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn xml_unescape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let Some(semi) = after.find(';') else {
            out.push('&');
            rest = after;
            continue;
        };
        let entity = &after[..semi];
        match entity {
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            "amp" => out.push('&'),
            _ => {
                if let Some(ch) = decode_numeric_entity(entity) {
                    out.push(ch);
                } else {
                    out.push('&');
                    out.push_str(entity);
                    out.push(';');
                }
            }
        }
        rest = &after[semi + 1..];
    }
    out.push_str(rest);
    out
}

fn decode_numeric_entity(entity: &str) -> Option<char> {
    let body = entity.strip_prefix('#')?;
    let code = if let Some(hex) = body.strip_prefix('x').or_else(|| body.strip_prefix('X')) {
        u32::from_str_radix(hex, 16).ok()?
    } else {
        body.parse::<u32>().ok()?
    };
    char::from_u32(code)
}

fn contains_ascii_ci(haystack: &str, needle_lower: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle_lower.as_bytes();
    if n.is_empty() || h.len() < n.len() {
        return false;
    }
    h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

// ============================================================================
// 5. Pure-Rust RFC 3339 Timestamp Formatting & Parsing
// ============================================================================

fn format_rfc3339_utc(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86_400);
    let secs_of_day = unix_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let min = (secs_of_day % 3_600) / 60;
    let sec = secs_of_day % 60;

    // Howard Hinnant civil-from-days algorithm.
    let z = days.saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
}

fn parse_rfc3339_unix_secs(raw: &str) -> Result<i64, String> {
    let s = raw.trim().as_bytes();
    if s.len() < 20 {
        return Err(format!("invalid RFC 3339 timestamp: {raw}"));
    }
    if s[4] != b'-'
        || s[7] != b'-'
        || !matches!(s[10], b'T' | b't' | b' ')
        || s[13] != b':'
        || s[16] != b':'
    {
        return Err(format!("invalid RFC 3339 separators: {raw}"));
    }

    let year = parse_ascii_i64(s.get(0..4).unwrap_or(b""))?;
    let month = u32::try_from(parse_ascii_i64(s.get(5..7).unwrap_or(b""))?)
        .map_err(|_| format!("invalid RFC 3339 month: {raw}"))?;
    let day = u32::try_from(parse_ascii_i64(s.get(8..10).unwrap_or(b""))?)
        .map_err(|_| format!("invalid RFC 3339 day: {raw}"))?;
    let hour = parse_ascii_i64(s.get(11..13).unwrap_or(b""))?;
    let min = parse_ascii_i64(s.get(14..16).unwrap_or(b""))?;
    let sec = parse_ascii_i64(s.get(17..19).unwrap_or(b""))?;

    if !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return Err(format!("RFC 3339 timestamp field out of range: {raw}"));
    }

    let mut pos = 19usize;
    if s.get(pos).copied() == Some(b'.') {
        pos += 1;
        let frac_start = pos;
        while s.get(pos).is_some_and(u8::is_ascii_digit) {
            pos += 1;
        }
        if pos == frac_start {
            return Err(format!("empty fractional seconds in timestamp: {raw}"));
        }
    }

    let tz_offset = parse_tz_offset(s.get(pos..).unwrap_or(b""), raw)?;
    let days = days_from_civil(year, month, day);
    days.checked_mul(86_400)
        .and_then(|v| v.checked_add(hour * 3_600 + min * 60 + sec))
        .and_then(|v| v.checked_sub(tz_offset))
        .ok_or_else(|| format!("RFC 3339 timestamp overflow: {raw}"))
}

fn parse_tz_offset(suffix: &[u8], raw: &str) -> Result<i64, String> {
    if suffix == b"Z" || suffix == b"z" {
        return Ok(0);
    }
    let (&sign_byte, rest) = suffix
        .split_first()
        .ok_or_else(|| format!("missing timezone in RFC 3339 timestamp: {raw}"))?;
    let sign = match sign_byte {
        b'+' => 1i64,
        b'-' => -1i64,
        _ => return Err(format!("invalid timezone in RFC 3339 timestamp: {raw}")),
    };
    if rest.len() == 5 && rest[2] == b':' {
        let tz_h = parse_ascii_i64(&rest[0..2])?;
        let tz_m = parse_ascii_i64(&rest[3..5])?;
        if !(0..=23).contains(&tz_h) || !(0..=59).contains(&tz_m) {
            return Err(format!("RFC 3339 timezone offset out of range: {raw}"));
        }
        return Ok(sign * (tz_h * 3_600 + tz_m * 60));
    }
    if rest.len() == 4 {
        let tz_h = parse_ascii_i64(&rest[0..2])?;
        let tz_m = parse_ascii_i64(&rest[2..4])?;
        if !(0..=23).contains(&tz_h) || !(0..=59).contains(&tz_m) {
            return Err(format!("RFC 3339 timezone offset out of range: {raw}"));
        }
        return Ok(sign * (tz_h * 3_600 + tz_m * 60));
    }
    Err(format!(
        "malformed timezone offset in RFC 3339 timestamp: {raw}"
    ))
}

fn parse_ascii_i64(bytes: &[u8]) -> Result<i64, String> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return Err("expected ASCII digits in timestamp".to_owned());
    }
    let mut val = 0i64;
    for &b in bytes {
        val = val
            .checked_mul(10)
            .and_then(|v| v.checked_add(i64::from(b - b'0')))
            .ok_or_else(|| "numeric timestamp field overflow".to_owned())?;
    }
    Ok(val)
}

const fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

const fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

// ============================================================================
// 6. SAML 2.0 Response Verification & Form-Encoded ACS Extractor
// ============================================================================

/// Verify a Base64-encoded SAML 2.0 Response XML payload and mint an `HS256` session JWT.
///
/// # Errors
/// Returns an error if the payload is empty, oversized, invalid Base64/UTF-8, contains
/// DTD/entity declarations, fails signature/digest validation (when `cfg.require_signature`
/// is `true`), violates time bounds or audience restrictions, lacks a subject `NameID`,
/// or omits a required session secret when `cfg.enabled` is `true`.
pub fn verify_saml_response(
    cfg: &SamlConfig,
    saml_response_b64: &str,
    now_unix_secs: i64,
) -> Result<SamlAssertion, String> {
    let xml = decode_and_check_xml(saml_response_b64)?;
    let assertions = find_all_elements(&xml, "Assertion");
    let Some(assertion) = assertions.first().copied() else {
        return Err("SAMLResponse does not contain an Assertion element".to_owned());
    };
    if assertions.len() > 1 {
        return Err("SAMLResponse must not contain multiple Assertion elements".to_owned());
    }

    if !cfg.allow_idp_initiated && !has_in_response_to(&xml, assertion.inner) {
        return Err("IdP-initiated SAML responses are disabled".to_owned());
    }
    if cfg.require_signature {
        verify_xml_signature(cfg, &xml, assertion)?;
    }

    let issuer = find_element(assertion.inner, "Issuer")
        .or_else(|| find_element(&xml, "Issuer"))
        .map(|el| xml_unescape(el.inner).trim().to_owned())
        .unwrap_or_default();

    let subject_scope =
        find_element(assertion.inner, "Subject").map_or(assertion.inner, |s| s.inner);
    let subject = find_element(subject_scope, "NameID")
        .map(|el| xml_unescape(el.inner).trim().to_owned())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "SAML assertion is missing a non-empty NameID".to_owned())?;

    let (not_before, not_on_or_after, audience) =
        validate_conditions(cfg, assertion.inner, now_unix_secs)?;
    let groups_attr = if cfg.groups_attribute.trim().is_empty() {
        DEFAULT_GROUPS_ATTRIBUTE
    } else {
        cfg.groups_attribute.trim()
    };
    let groups = extract_groups(assertion.inner, groups_attr);
    let role = resolve_role(cfg, &groups);
    let session_jwt = mint_session_jwt(cfg, &subject, role, &groups, now_unix_secs)?;

    Ok(SamlAssertion {
        subject,
        issuer,
        audience,
        groups,
        role,
        not_before,
        not_on_or_after,
        session_jwt,
    })
}

fn decode_and_check_xml(saml_response_b64: &str) -> Result<String, String> {
    let trimmed = saml_response_b64.trim();
    if trimmed.is_empty() {
        return Err("SAMLResponse is empty".to_owned());
    }
    if trimmed.len() > MAX_SAML_RESPONSE_BYTES.saturating_mul(2) {
        return Err("SAMLResponse exceeds maximum allowed size".to_owned());
    }
    let decoded =
        decode_base64(trimmed).ok_or_else(|| "SAMLResponse is not valid Base64".to_owned())?;
    if decoded.is_empty() {
        return Err("decoded SAMLResponse is empty".to_owned());
    }
    if decoded.len() > MAX_SAML_RESPONSE_BYTES {
        return Err("decoded SAMLResponse exceeds maximum allowed size".to_owned());
    }
    let xml = String::from_utf8(decoded)
        .map_err(|_| "decoded SAMLResponse is not valid UTF-8".to_owned())?;
    if contains_ascii_ci(&xml, "<!doctype") || contains_ascii_ci(&xml, "<!entity") {
        return Err("SAMLResponse must not contain DTD or ENTITY declarations".to_owned());
    }
    Ok(xml)
}

fn has_in_response_to(xml: &str, assertion_inner: &str) -> bool {
    if let Some(resp) = find_element(xml, "Response")
        && extract_attr(resp.attrs, "InResponseTo").is_some_and(|v| !v.trim().is_empty())
    {
        return true;
    }
    find_all_elements(assertion_inner, "SubjectConfirmationData")
        .into_iter()
        .any(|el| extract_attr(el.attrs, "InResponseTo").is_some_and(|v| !v.trim().is_empty()))
}

fn validate_conditions(
    cfg: &SamlConfig,
    assertion_inner: &str,
    now_unix_secs: i64,
) -> Result<(Option<i64>, Option<i64>, String), String> {
    let Some(cond) = find_element(assertion_inner, "Conditions") else {
        return Ok((None, None, String::new()));
    };
    let not_before = match extract_attr(cond.attrs, "NotBefore") {
        Some(v) if !v.trim().is_empty() => Some(parse_rfc3339_unix_secs(&v)?),
        _ => None,
    };
    let not_on_or_after = match extract_attr(cond.attrs, "NotOnOrAfter") {
        Some(v) if !v.trim().is_empty() => Some(parse_rfc3339_unix_secs(&v)?),
        _ => None,
    };
    if let Some(nb) = not_before
        && now_unix_secs.saturating_add(CLOCK_SKEW_SECS) < nb
    {
        return Err("SAML assertion is not yet valid (NotBefore)".to_owned());
    }
    if let Some(noa) = not_on_or_after
        && now_unix_secs.saturating_sub(CLOCK_SKEW_SECS) >= noa
    {
        return Err("SAML assertion has expired (NotOnOrAfter)".to_owned());
    }

    let audiences: Vec<String> = find_all_elements(cond.inner, "Audience")
        .into_iter()
        .map(|el| xml_unescape(el.inner).trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    if audiences.is_empty() {
        return Ok((not_before, not_on_or_after, String::new()));
    }
    let expected_aud = cfg.entity_id.trim();
    if let Some(matched) = audiences.into_iter().find(|a| a == expected_aud) {
        return Ok((not_before, not_on_or_after, matched));
    }
    Err(format!(
        "SAML assertion Audience does not match entity_id '{expected_aud}'"
    ))
}

fn verify_xml_signature(
    cfg: &SamlConfig,
    xml: &str,
    assertion: XmlElement<'_>,
) -> Result<(), String> {
    let cert_pem = load_idp_cert_pem(cfg)?;
    let rsa_pubkey_der = extract_x509_spki_from_pem(&cert_pem)?;

    let (target_xml, sig) =
        if let Some(sig_in_assertion) = find_element(assertion.full, "Signature") {
            (assertion.full, sig_in_assertion)
        } else if let Some(sig_in_resp) = find_element(xml, "Signature") {
            (xml, sig_in_resp)
        } else {
            return Err("SAMLResponse is missing required XML Signature".to_owned());
        };
    if find_all_elements(target_xml, "Signature").len() != 1 {
        return Err("SAML XML must contain exactly one Signature element".to_owned());
    }

    let signed_info = find_element(sig.inner, "SignedInfo")
        .ok_or_else(|| "XML Signature is missing SignedInfo".to_owned())?;
    verify_algorithm_uris(signed_info.inner)?;

    let digest_vals = find_all_elements(signed_info.inner, "DigestValue");
    if digest_vals.len() != 1 {
        return Err("XML SignedInfo must contain exactly one DigestValue".to_owned());
    }
    let expected_digest = decode_base64(&xml_unescape(digest_vals[0].inner))
        .ok_or_else(|| "XML DigestValue is not valid Base64".to_owned())?;

    let stripped = strip_element_trimmed(target_xml, sig.start, sig.end);
    let actual_digest = digest::digest(&digest::SHA256, stripped.as_bytes());
    if !constant_time_eq(actual_digest.as_ref(), &expected_digest) {
        return Err("SAML XML SHA-256 DigestValue mismatch".to_owned());
    }

    let sig_val_elem = find_element(sig.inner, "SignatureValue")
        .ok_or_else(|| "XML Signature is missing SignatureValue".to_owned())?;
    let sig_bytes = decode_base64(&xml_unescape(sig_val_elem.inner))
        .ok_or_else(|| "XML SignatureValue is not valid Base64".to_owned())?;

    let public_key =
        signature::UnparsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA256, &rsa_pubkey_der);
    public_key
        .verify(signed_info.full.as_bytes(), &sig_bytes)
        .map_err(|_| "SAML XML RSA-SHA256 signature verification failed".to_owned())
}

fn verify_algorithm_uris(signed_info_inner: &str) -> Result<(), String> {
    if let Some(sig_method) = find_element(signed_info_inner, "SignatureMethod")
        && let Some(alg) = extract_attr(sig_method.attrs, "Algorithm")
        && !alg.to_ascii_lowercase().ends_with("rsa-sha256")
    {
        return Err(format!("unsupported SAML SignatureMethod algorithm: {alg}"));
    }
    if let Some(digest_method) = find_element(signed_info_inner, "DigestMethod")
        && let Some(alg) = extract_attr(digest_method.attrs, "Algorithm")
        && !alg.to_ascii_lowercase().ends_with("sha256")
    {
        return Err(format!("unsupported SAML DigestMethod algorithm: {alg}"));
    }
    Ok(())
}

fn strip_element_trimmed(doc: &str, start: usize, end: usize) -> String {
    let mut out = String::with_capacity(doc.len().saturating_sub(end.saturating_sub(start)));
    if let Some(prefix) = doc.get(..start) {
        out.push_str(prefix);
    }
    if let Some(suffix) = doc.get(end..) {
        out.push_str(suffix);
    }
    out.trim().to_owned()
}

fn load_idp_cert_pem(cfg: &SamlConfig) -> Result<String, String> {
    if !cfg.idp_cert_pem.trim().is_empty() {
        return Ok(cfg.idp_cert_pem.clone());
    }
    let path = cfg.idp_cert_path.trim();
    if path.is_empty() {
        return Err("SAML IdP certificate is not configured".to_owned());
    }
    let meta = fs::metadata(path).map_err(|e| format!("failed to stat IdP cert '{path}': {e}"))?;
    if meta.len() > MAX_CERT_FILE_BYTES {
        return Err(format!(
            "IdP cert '{path}' exceeds {MAX_CERT_FILE_BYTES} byte limit"
        ));
    }
    fs::read_to_string(path).map_err(|e| format!("failed to read IdP cert '{path}': {e}"))
}

fn extract_groups(assertion_inner: &str, groups_attr: &str) -> Vec<String> {
    let scope =
        find_element(assertion_inner, "AttributeStatement").map_or(assertion_inner, |s| s.inner);
    let mut groups = Vec::new();
    for attr in find_all_elements(scope, "Attribute") {
        let matches = extract_attr(attr.attrs, "Name").is_some_and(|n| n.trim() == groups_attr);
        if !matches {
            continue;
        }
        for val_el in find_all_elements(attr.inner, "AttributeValue") {
            let val = xml_unescape(val_el.inner).trim().to_owned();
            if !val.is_empty() && !groups.contains(&val) {
                groups.push(val);
            }
        }
    }
    groups
}

fn resolve_role(cfg: &SamlConfig, groups: &[String]) -> Role {
    let mut highest: Option<Role> = None;
    for group in groups {
        let label = cfg.group_role_map.get(group).or_else(|| {
            cfg.group_role_map
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(group))
                .map(|(_, v)| v)
        });
        if let Some(parsed) = label.and_then(|l| Role::parse(l)) {
            highest = Some(highest.map_or(parsed, |cur| cur.max(parsed)));
        }
    }
    highest.unwrap_or(cfg.default_role)
}

fn mint_session_jwt(
    cfg: &SamlConfig,
    subject: &str,
    role: Role,
    groups: &[String],
    now_unix_secs: i64,
) -> Result<String, String> {
    let secret = match resolve_secret(&cfg.session_secret_env, &cfg.session_secret) {
        Some(s) => s,
        None if cfg.enabled => {
            return Err("SAML session secret is required when SAML is enabled".to_owned());
        }
        None => EPHEMERAL_SESSION_SECRET.to_owned(),
    };
    let ttl = i64::try_from(cfg.session_ttl_secs).unwrap_or(i64::MAX);
    let exp = now_unix_secs.saturating_add(ttl);
    let mut claims = String::with_capacity(192);
    claims.push_str("{\"sub\":");
    push_json_str(&mut claims, subject);
    claims.push_str(",\"role\":");
    push_json_str(&mut claims, role.as_str());
    claims.push_str(",\"groups\":[");
    for (idx, group) in groups.iter().enumerate() {
        if idx > 0 {
            claims.push(',');
        }
        push_json_str(&mut claims, group);
    }
    claims.push_str("],\"iss\":");
    push_json_str(&mut claims, cfg.entity_id.trim());
    let _ = write!(claims, ",\"iat\":{now_unix_secs},\"exp\":{exp}}}");
    Ok(sign_hs256_jwt(&claims, secret.as_bytes()))
}

/// Extract a single decoded field from an `application/x-www-form-urlencoded` HTTP body.
pub fn parse_form_urlencoded_field(body: &[u8], key: &str) -> Option<String> {
    let text = std::str::from_utf8(body).ok()?;
    for pair in text.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
        if percent_decode(raw_k) == key {
            return Some(percent_decode(raw_v));
        }
    }
    None
}

// ============================================================================
// 7. Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::base64url_decode;
    use crate::enterprise::auth::Action;
    use flate2::read::DeflateDecoder;
    use ring::rand::SystemRandom;
    use ring::signature::{KeyPair, RsaKeyPair};
    use std::io::Read as _;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(label: &str) -> Self {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "hallow-saml-test-{label}-{}-{seq}",
                std::process::id()
            ));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct AssertionSpec<'a> {
        subject: &'a str,
        issuer: &'a str,
        audience: &'a str,
        groups_attr: &'a str,
        groups: &'a [&'a str],
        not_before: &'a str,
        not_on_or_after: &'a str,
        in_response_to: Option<&'a str>,
        sign_assertion: bool,
    }

    struct EphemeralIdp {
        rsa_pair: RsaKeyPair,
        cert_pem: String,
        cert_path: PathBuf,
        _dir: TempDirGuard,
    }

    impl EphemeralIdp {
        fn generate() -> Self {
            let dir = TempDirGuard::new("idp");
            let key_der_path = dir.0.join("idp-key.der");
            let cert_path = dir.0.join("idp-cert.pem");

            let keygen = Command::new("openssl")
                .args([
                    "genpkey",
                    "-algorithm",
                    "RSA",
                    "-pkeyopt",
                    "rsa_keygen_bits:2048",
                    "-outform",
                    "DER",
                    "-out",
                ])
                .arg(&key_der_path)
                .output()
                .unwrap();
            assert!(keygen.status.success(), "openssl genpkey failed");

            let req = Command::new("openssl")
                .args(["req", "-x509", "-new", "-key"])
                .arg(&key_der_path)
                .args([
                    "-keyform",
                    "DER",
                    "-days",
                    "1",
                    "-subj",
                    "/CN=hallow-test-idp",
                    "-out",
                ])
                .arg(&cert_path)
                .output()
                .unwrap();
            assert!(req.status.success(), "openssl req -x509 failed");

            let key_der = fs::read(&key_der_path).unwrap();
            let rsa_pair = RsaKeyPair::from_pkcs8(&key_der)
                .or_else(|_| RsaKeyPair::from_der(&key_der))
                .unwrap();
            let cert_pem = fs::read_to_string(&cert_path).unwrap();
            Self {
                rsa_pair,
                cert_pem,
                cert_path,
                _dir: dir,
            }
        }

        fn sign_xml(&self, signed_info_xml: &str) -> String {
            let rng = SystemRandom::new();
            let mut sig = vec![0u8; self.rsa_pair.public().modulus_len()];
            self.rsa_pair
                .sign(
                    &signature::RSA_PKCS1_SHA256,
                    &rng,
                    signed_info_xml.as_bytes(),
                    &mut sig,
                )
                .unwrap();
            encode_base64(&sig)
        }

        fn build_signed_response(&self, spec: &AssertionSpec<'_>) -> String {
            let mut attrs_xml = String::new();
            if !spec.groups.is_empty() {
                let _ = write!(
                    attrs_xml,
                    "<saml:AttributeStatement><saml:Attribute Name=\"{}\">",
                    xml_escape(spec.groups_attr)
                );
                for g in spec.groups {
                    let _ = write!(
                        attrs_xml,
                        "<saml:AttributeValue>{}</saml:AttributeValue>",
                        xml_escape(g)
                    );
                }
                attrs_xml.push_str("</saml:Attribute></saml:AttributeStatement>");
            }
            let irt_attr = spec
                .in_response_to
                .map(|v| format!(" InResponseTo=\"{}\"", xml_escape(v)))
                .unwrap_or_default();
            let unsigned_assertion = format!(
                "<saml:Assertion ID=\"_a1\" Version=\"2.0\">\
                 <saml:Issuer>{}</saml:Issuer>\
                 <saml:Subject><saml:NameID>{}</saml:NameID>\
                 <saml:SubjectConfirmation><saml:SubjectConfirmationData{irt_attr}/>\
                 </saml:SubjectConfirmation></saml:Subject>\
                 <saml:Conditions NotBefore=\"{}\" NotOnOrAfter=\"{}\">\
                 <saml:AudienceRestriction><saml:Audience>{}</saml:Audience>\
                 </saml:AudienceRestriction></saml:Conditions>{attrs_xml}</saml:Assertion>",
                xml_escape(spec.issuer),
                xml_escape(spec.subject),
                spec.not_before,
                spec.not_on_or_after,
                xml_escape(spec.audience),
            );
            let resp_xml = if spec.sign_assertion {
                let d = digest::digest(&digest::SHA256, unsigned_assertion.trim().as_bytes());
                let digest_b64 = encode_base64(d.as_ref());
                let signed_info = format!(
                    "<ds:SignedInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">\
                     <ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"/>\
                     <ds:Reference URI=\"#_a1\">\
                     <ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>\
                     <ds:DigestValue>{digest_b64}</ds:DigestValue>\
                     </ds:Reference></ds:SignedInfo>"
                );
                let sig_b64 = self.sign_xml(&signed_info);
                let sig_xml = format!(
                    "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">\
                     {signed_info}<ds:SignatureValue>{sig_b64}</ds:SignatureValue></ds:Signature>"
                );
                let signed_assertion = unsigned_assertion
                    .replace("</saml:Assertion>", &format!("{sig_xml}</saml:Assertion>"));
                format!(
                    "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" \
                     xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\"{irt_attr}>\
                     {signed_assertion}</samlp:Response>"
                )
            } else {
                let unsigned_resp = format!(
                    "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" \
                     xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\"{irt_attr}>\
                     {unsigned_assertion}</samlp:Response>"
                );
                let d = digest::digest(&digest::SHA256, unsigned_resp.trim().as_bytes());
                let digest_b64 = encode_base64(d.as_ref());
                let signed_info = format!(
                    "<SignedInfo><SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"/>\
                     <Reference URI=\"\"><DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>\
                     <DigestValue>{digest_b64}</DigestValue></Reference></SignedInfo>"
                );
                let sig_b64 = self.sign_xml(&signed_info);
                unsigned_resp.replace(
                    "</samlp:Response>",
                    &format!(
                        "<Signature>{signed_info}<SignatureValue>{sig_b64}</SignatureValue></Signature></samlp:Response>"
                    ),
                )
            };
            encode_base64(resp_xml.as_bytes())
        }
    }

    fn base_cfg(idp: &EphemeralIdp) -> SamlConfig {
        let mut group_role_map = BTreeMap::new();
        group_role_map.insert("sre-admins".to_owned(), "admin".to_owned());
        group_role_map.insert("platform-ops".to_owned(), "operator".to_owned());
        group_role_map.insert("dev-editors".to_owned(), "editor".to_owned());
        SamlConfig {
            enabled: true,
            idp_sso_url: "https://idp.example.com/sso/saml".to_owned(),
            idp_cert_pem: idp.cert_pem.clone(),
            group_role_map,
            session_secret: "test-saml-session-secret".to_owned(),
            ..SamlConfig::default()
        }
    }

    #[test]
    fn defaults_toml_deserialization_and_sp_metadata_escape_attributes() {
        let mut cfg: SamlConfig = toml::from_str("").unwrap();
        assert!(!cfg.enabled);
        assert_eq!(cfg.entity_id, "urn:hallow:sp");
        assert_eq!(cfg.acs_url, "http://127.0.0.1:9095/api/v1/auth/saml/acs");
        assert_eq!(cfg.groups_attribute, "groups");
        assert_eq!(cfg.default_role, Role::Viewer);
        assert_eq!(cfg.session_ttl_secs, 3600);
        assert!(cfg.allow_idp_initiated);
        assert!(cfg.require_signature);
        assert!(toml::from_str::<SamlConfig>("unknown_key = true").is_err());

        cfg.entity_id = "urn:hallow:sp&\"<>'".to_owned();
        cfg.acs_url = "https://sp.example.com/acs?a=1&b=2".to_owned();
        let meta = render_sp_metadata(&cfg);
        assert!(meta.contains("entityID=\"urn:hallow:sp&amp;&quot;&lt;&gt;&apos;\""));
        assert!(meta.contains("AuthnRequestsSigned=\"false\" WantAssertionsSigned=\"true\""));
        assert!(meta.contains("Location=\"https://sp.example.com/acs?a=1&amp;b=2\""));
        assert!(meta.contains("urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"));
    }

    #[test]
    fn authn_request_redirect_deflates_and_handles_query_separators() {
        let mut cfg = SamlConfig {
            idp_sso_url: "https://idp.example.com/sso".to_owned(),
            ..SamlConfig::default()
        };
        let url =
            build_authn_request_redirect(&cfg, Some("/dashboard?tab=1"), 1_700_000_000).unwrap();
        assert!(url.starts_with("https://idp.example.com/sso?SAMLRequest="));
        assert!(url.contains("&RelayState=%2Fdashboard%3Ftab%3D1"));

        let req_part = url
            .split("SAMLRequest=")
            .nth(1)
            .unwrap()
            .split('&')
            .next()
            .unwrap();
        let b64 = percent_decode(req_part);
        let deflated = decode_base64(&b64).unwrap();
        let mut xml = String::new();
        DeflateDecoder::new(deflated.as_slice())
            .read_to_string(&mut xml)
            .unwrap();
        assert!(xml.contains("ID=\"_hallow_1700000000\""));
        assert!(xml.contains("Version=\"2.0\""));
        assert!(xml.contains("IssueInstant=\"2023-11-14T22:13:20Z\""));
        assert!(xml.contains("<saml:Issuer>urn:hallow:sp</saml:Issuer>"));

        cfg.idp_sso_url = "https://idp.example.com/sso?tenant=acme".to_owned();
        let url2 = build_authn_request_redirect(&cfg, Some(""), 1_700_000_000).unwrap();
        assert!(url2.starts_with("https://idp.example.com/sso?tenant=acme&SAMLRequest="));
        assert!(!url2.contains("RelayState="));

        cfg.idp_sso_url = "https://idp.example.com/sso?".to_owned();
        let url3 = build_authn_request_redirect(&cfg, None, 0).unwrap();
        assert!(url3.starts_with("https://idp.example.com/sso?SAMLRequest="));

        for bad in ["", "ftp://idp.example.com/sso", "https://", "https://a\nb"] {
            cfg.idp_sso_url = bad.to_owned();
            assert!(build_authn_request_redirect(&cfg, None, 1).is_err());
        }
    }

    #[test]
    fn extract_x509_spki_from_pem_parses_rsa_and_rejects_invalid_inputs() {
        let idp = EphemeralIdp::generate();
        let spki = extract_x509_spki_from_pem(&idp.cert_pem).unwrap();
        assert_eq!(spki.as_slice(), idp.rsa_pair.public_key().as_ref());

        assert!(extract_x509_spki_from_pem("no pem header").is_err());
        assert!(extract_x509_spki_from_pem(PEM_CERT_BEGIN).is_err());
        assert!(extract_x509_spki_from_pem(&format!("{PEM_CERT_BEGIN}!!!{PEM_CERT_END}")).is_err());
        assert!(extract_x509_spki_from_pem(&format!("{PEM_CERT_BEGIN}\n{PEM_CERT_END}")).is_err());
        let bad_outer = encode_base64(&[0x02, 0x01, 0x00]);
        assert!(
            extract_x509_spki_from_pem(&format!("{PEM_CERT_BEGIN}{bad_outer}{PEM_CERT_END}"))
                .is_err()
        );
        let trailing = encode_base64(&[0x30, 0x00, 0x00]);
        assert!(
            extract_x509_spki_from_pem(&format!("{PEM_CERT_BEGIN}{trailing}{PEM_CERT_END}"))
                .is_err()
        );
        assert!(parse_der_length(&[0x80]).is_err());
        assert!(parse_der_length(&[0xFF]).is_err());
        assert!(parse_der_length(&[0x85, 1, 2, 3, 4, 5]).is_err());
        assert!(parse_der_length(&[0x82, 0x01]).is_err());
        assert!(parse_der_tlv(&[]).is_err());
        assert!(parse_der_tlv(&[0x30, 0x05, 0x01]).is_err());

        // Non-RSA (EC P-256) self-signed cert must be rejected.
        let dir = TempDirGuard::new("ec");
        let ec_cert = dir.0.join("ec.pem");
        let ec = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-keyout",
            ])
            .arg(dir.0.join("ec-key.pem"))
            .args(["-days", "1", "-subj", "/CN=ec-idp", "-out"])
            .arg(&ec_cert)
            .output()
            .unwrap();
        assert!(ec.status.success(), "openssl ec cert generation failed");
        let ec_pem = fs::read_to_string(&ec_cert).unwrap();
        assert!(extract_x509_spki_from_pem(&ec_pem).is_err());
    }

    #[test]
    fn verify_signed_assertion_and_response_signatures_and_principal_json() {
        let idp = EphemeralIdp::generate();
        let cfg = base_cfg(&idp);
        let now = 1_700_000_000;
        let nb = format_rfc3339_utc(now - 60);
        let noa = format_rfc3339_utc(now + 300);

        let b64 = idp.build_signed_response(&AssertionSpec {
            subject: "alice@example.com",
            issuer: "https://idp.example.com",
            audience: "urn:hallow:sp",
            groups_attr: "groups",
            groups: &["platform-ops", "dev-editors", "platform-ops"],
            not_before: &nb,
            not_on_or_after: &noa,
            in_response_to: Some("_req1"),
            sign_assertion: true,
        });
        let assertion = verify_saml_response(&cfg, &b64, now).unwrap();
        assert_eq!(assertion.subject, "alice@example.com");
        assert_eq!(assertion.issuer, "https://idp.example.com");
        assert_eq!(assertion.audience, "urn:hallow:sp");
        assert_eq!(assertion.groups, vec!["platform-ops", "dev-editors"]);
        assert_eq!(assertion.role, Role::Editor);
        assert_eq!(assertion.not_before, Some(now - 60));
        assert_eq!(assertion.not_on_or_after, Some(now + 300));

        let principal = assertion.to_principal();
        assert_eq!(principal.auth_method, "saml");
        assert_eq!(principal.groups, vec!["platform-ops", "dev-editors"]);
        assert!(principal.allows(Action::Edit, Some("platform-ops")));
        assert!(!principal.allows(Action::Edit, Some("other")));

        let json = assertion.to_json();
        assert!(json.contains("\"subject\":\"alice@example.com\""));
        assert!(json.contains("\"role\":\"editor\""));
        assert!(json.contains("\"groups\":[\"platform-ops\",\"dev-editors\"]"));
        assert!(json.contains("\"auth_method\":\"saml\""));

        let parts: Vec<&str> = assertion.session_jwt.split('.').collect();
        assert_eq!(parts.len(), 3);
        let payload = String::from_utf8(base64url_decode(parts[1]).unwrap()).unwrap();
        assert!(payload.contains("\"sub\":\"alice@example.com\""));
        assert!(payload.contains("\"iss\":\"urn:hallow:sp\""));
        assert!(payload.contains(&format!("\"exp\":{}", now + 3600)));

        // Response-level signature via cert_path + custom groups attribute + Admin wildcard.
        let mut path_cfg = base_cfg(&idp);
        path_cfg.idp_cert_pem.clear();
        path_cfg.idp_cert_path = idp.cert_path.to_string_lossy().into_owned();
        path_cfg.groups_attribute = "memberOf".to_owned();
        let resp_signed = idp.build_signed_response(&AssertionSpec {
            subject: "root@example.com",
            issuer: "https://idp.example.com",
            audience: "urn:hallow:sp",
            groups_attr: "memberOf",
            groups: &["SRE-ADMINS"],
            not_before: &nb,
            not_on_or_after: &noa,
            in_response_to: None,
            sign_assertion: false,
        });
        let admin = verify_saml_response(&path_cfg, &resp_signed, now).unwrap();
        assert_eq!(admin.role, Role::Admin);
        assert_eq!(admin.to_principal().groups, vec!["*"]);
    }

    #[test]
    fn verify_rejects_malformed_and_tampered_responses() {
        let idp = EphemeralIdp::generate();
        let cfg = base_cfg(&idp);
        let now = 1_700_000_000;
        let nb = format_rfc3339_utc(now - 10);
        let noa = format_rfc3339_utc(now + 10);

        for bad in [
            String::new(),
            "not!base64".to_owned(),
            encode_base64(&[0xFF, 0xFE]),
            encode_base64(b"<!DOCTYPE foo><samlp:Response/>"),
            encode_base64(b"<x><!entity a \"b\"></x>"),
            encode_base64(b"<samlp:Response></samlp:Response>"),
            encode_base64(
                b"<samlp:Response><Assertion><NameID>a</NameID></Assertion>\
                  <Assertion><NameID>b</NameID></Assertion></samlp:Response>",
            ),
        ] {
            assert!(verify_saml_response(&cfg, &bad, now).is_err());
        }

        let b64 = idp.build_signed_response(&AssertionSpec {
            subject: "bob@example.com",
            issuer: "https://idp.example.com",
            audience: "urn:hallow:sp",
            groups_attr: "groups",
            groups: &["dev-editors"],
            not_before: &nb,
            not_on_or_after: &noa,
            in_response_to: None,
            sign_assertion: true,
        });
        let raw_xml = String::from_utf8(decode_base64(&b64).unwrap()).unwrap();
        let tampered = encode_base64(raw_xml.replace("bob@", "eve@").as_bytes());
        assert!(verify_saml_response(&cfg, &tampered, now).is_err());
        let tampered_sig = encode_base64(
            raw_xml
                .replace("<ds:SignatureValue>", "<ds:SignatureValue>AAAA")
                .as_bytes(),
        );
        assert!(verify_saml_response(&cfg, &tampered_sig, now).is_err());
        let bad_alg = raw_xml.replace("rsa-sha256", "rsa-sha1");
        assert!(verify_algorithm_uris(&bad_alg).is_err());
        let bad_digest = raw_xml.replace("xmlenc#sha256", "xmlenc#sha1");
        assert!(verify_algorithm_uris(&bad_digest).is_err());

        let mut no_cert = cfg.clone();
        no_cert.idp_cert_pem.clear();
        no_cert.idp_cert_path.clear();
        assert!(verify_saml_response(&no_cert, &b64, now).is_err());
        no_cert.idp_cert_path = "/nonexistent/hallow-missing-idp.pem".to_owned();
        assert!(verify_saml_response(&no_cert, &b64, now).is_err());

        let multi_sig = encode_base64(
            b"<Response><Assertion><NameID>x</NameID><Signature/><Signature/></Assertion></Response>",
        );
        assert!(verify_saml_response(&cfg, &multi_sig, now).is_err());
        let no_si = encode_base64(
            b"<Response><Assertion><NameID>x</NameID><Signature/></Assertion></Response>",
        );
        assert!(verify_saml_response(&cfg, &no_si, now).is_err());
        let bad_dv = encode_base64(
            b"<Response><Assertion><NameID>x</NameID><Signature>\
              <SignedInfo><DigestValue>!!!</DigestValue></SignedInfo>\
              </Signature></Assertion></Response>",
        );
        assert!(verify_saml_response(&cfg, &bad_dv, now).is_err());
    }

    #[test]
    fn verify_enforces_time_audience_idp_init_and_secret() {
        let idp = EphemeralIdp::generate();
        let cfg = base_cfg(&idp);
        let now = 1_700_000_000;
        let nb = format_rfc3339_utc(now - 10);
        let noa = format_rfc3339_utc(now + 10);
        let unsigned = encode_base64(
            format!(
                "<Response><Issuer>idp</Issuer><Assertion>\
                 <Subject><NameID>carol@example.com</NameID></Subject>\
                 <Conditions NotBefore=\"{nb}\" NotOnOrAfter=\"{noa}\">\
                 <AudienceRestriction><Audience>urn:hallow:sp</Audience></AudienceRestriction>\
                 </Conditions></Assertion></Response>"
            )
            .as_bytes(),
        );
        assert!(verify_saml_response(&cfg, &unsigned, now).is_err());

        let mut relaxed = cfg;
        relaxed.require_signature = false;
        let carol = verify_saml_response(&relaxed, &unsigned, now).unwrap();
        assert_eq!(carol.role, Role::Viewer);
        assert_eq!(carol.to_principal().groups, vec!["*"]);

        assert!(verify_saml_response(&relaxed, &unsigned, now - 41).is_err());
        assert!(verify_saml_response(&relaxed, &unsigned, now + 40).is_err());
        assert!(verify_saml_response(&relaxed, &unsigned, now - 35).is_ok());

        let wrong_aud = encode_base64(
            b"<Response><Assertion><NameID>x</NameID>\
              <Conditions><AudienceRestriction><Audience>urn:other:sp</Audience>\
              </AudienceRestriction></Conditions></Assertion></Response>",
        );
        assert!(verify_saml_response(&relaxed, &wrong_aud, now).is_err());

        let mut sp_only = relaxed.clone();
        sp_only.allow_idp_initiated = false;
        assert!(verify_saml_response(&sp_only, &unsigned, now).is_err());
        let with_irt = encode_base64(
            b"<Response InResponseTo=\"_r9\"><Assertion><NameID>ok</NameID></Assertion></Response>",
        );
        assert!(verify_saml_response(&sp_only, &with_irt, now).is_ok());

        let mut no_secret = relaxed;
        no_secret.session_secret.clear();
        assert!(verify_saml_response(&no_secret, &unsigned, now).is_err());
        no_secret.enabled = false;
        assert!(verify_saml_response(&no_secret, &unsigned, now).is_ok());
    }

    #[test]
    fn xml_helpers_rfc3339_and_form_urlencoded_edge_cases() {
        let xml = "<!--<Assertion><NameID>spoof</NameID></Assertion>-->\
                   <saml2:Assertion a='1>2'><!--inner--><?pi ok?><saml2:Assertion><saml2:Empty/></saml2:Assertion>text &amp; &#65; &#x42; &unknown; &tail\
                   </saml2:Assertion>";
        let el = find_element(xml, "Assertion").unwrap();
        assert_eq!(extract_attr(el.attrs, "a").as_deref(), Some("1>2"));
        assert!(extract_attr("bare", "bare").is_none());
        assert!(extract_attr("k=unquoted", "k").is_none());
        assert!(find_element("<A>unclosed", "A").is_none());
        assert!(find_element(el.inner, "Empty").unwrap().inner.is_empty());
        assert_eq!(
            xml_unescape("text &amp; &#65; &#x42; &unknown; &tail"),
            "text & A B &unknown; &tail"
        );
        assert_eq!(xml_unescape("&lt;&gt;&quot;&apos;"), "<>\"'");

        let z = parse_rfc3339_unix_secs("2024-02-29T12:00:00.123Z").unwrap();
        let plus = parse_rfc3339_unix_secs("2024-02-29T14:00:00+02:00").unwrap();
        let minus = parse_rfc3339_unix_secs("2024-02-29T07:00:00-0500").unwrap();
        assert_eq!(z, plus);
        assert_eq!(z, minus);
        assert_eq!(format_rfc3339_utc(z), "2024-02-29T12:00:00Z");
        for bad in [
            "2023-02-29T00:00:00Z",
            "2024-02-29T25:00:00Z",
            "2024-02-29T00:00:00.Z",
            "2024-02-29T00:00:00+24:00",
            "2024/02/29T00:00:00Z",
            "2024-02-29T00:00:00+01",
            "short",
        ] {
            assert!(parse_rfc3339_unix_secs(bad).is_err(), "expected err: {bad}");
        }

        let body = b"RelayState=%2Fhome+page&SAMLResponse=PHNhbWw%2B%2F%3D%3D&empty";
        assert_eq!(
            parse_form_urlencoded_field(body, "SAMLResponse").as_deref(),
            Some("PHNhbWw+/==")
        );
        assert_eq!(
            parse_form_urlencoded_field(body, "RelayState").as_deref(),
            Some("/home page")
        );
        assert_eq!(
            parse_form_urlencoded_field(body, "empty").as_deref(),
            Some("")
        );
        assert!(parse_form_urlencoded_field(body, "missing").is_none());
        assert!(parse_form_urlencoded_field(&[0xFF, 0xFE], "a").is_none());
    }
}
