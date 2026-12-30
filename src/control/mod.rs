//! The web console of one machine, and the parts it shares with the leader: live
//! capture, previews, packs, secrets, the Kubernetes operator and the worker agent.

pub mod api;
pub mod change;
pub mod channel;
pub mod cold_alerts;
pub(crate) mod found;
pub mod handover;
pub mod live;
pub(crate) mod mcp;
pub mod operator;
pub mod packs;
pub mod preview;
pub mod savings;
pub mod secrets;
pub mod ui_assets;
pub mod upgrade;
pub mod worker;

use crate::config::ClientTlsConfig;
use crate::destinations::push_json_str;
use bytes::Bytes;
use hyper::body::{Body, Frame};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::sync::mpsc;

/// Declarative `[control_plane]` configuration section for worker fleet attachment
/// and standalone admin UI / live capture controls.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ControlPlaneConfig {
    /// Enable worker agent heartbeat + signed bundle hot-reload from a Hallow Leader.
    pub enabled: bool,
    /// Leader base URL (e.g. `http://127.0.0.1:9095` or `https://leader.internal:9095`).
    pub leader_url: String,
    /// Optional ordered list of HA Leader URLs for automatic failover (combined with `leader_url`).
    pub leader_urls: Vec<String>,
    /// Logical Worker Group name (e.g. `"prod-us-east"`, `"default"`).
    pub worker_group: String,
    /// Name of this machine at the leader. Empty = `HALLOW_WORKER_ID`, or the name of the host.
    pub worker_id: String,
    /// Bearer token for authenticating with the Leader API.
    pub auth_token: String,
    /// Environment variable name supplying the Leader Bearer token.
    pub auth_token_env: String,
    /// Shared HMAC-SHA256 secret verifying pulled configuration bundles.
    pub signing_secret: String,
    /// Environment variable name supplying the bundle HMAC-SHA256 signing secret.
    pub signing_secret_env: String,
    /// Heartbeat and bundle poll interval in milliseconds (`100..=300_000`, default `2000`).
    pub heartbeat_interval_ms: u64,
    /// Serve the embedded `SolidJS` Control Plane UI on the admin HTTP listener (default `true`).
    pub ui_enabled: bool,
    /// Bounded ring-buffer capacity for Live Data Capture (`16..=16_384`, default `512`).
    pub capture_capacity: usize,
    /// Outbound TLS / mTLS settings for talking to the Leader.
    pub tls: ClientTlsConfig,
}

impl Default for ControlPlaneConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            leader_url: String::new(),
            leader_urls: Vec::new(),
            worker_group: "default".to_owned(),
            worker_id: String::new(),
            auth_token: String::new(),
            auth_token_env: String::new(),
            signing_secret: String::new(),
            signing_secret_env: String::new(),
            heartbeat_interval_ms: 2_000,
            ui_enabled: true,
            capture_capacity: 512,
            tls: ClientTlsConfig::default(),
        }
    }
}

impl ControlPlaneConfig {
    /// The name of this machine at the leader.
    pub fn worker_name(&self) -> String {
        let name = match self.worker_id.trim() {
            "" => std::env::var("HALLOW_WORKER_ID")
                .ok()
                .filter(|name| !name.trim().is_empty())
                .unwrap_or_else(|| gethostname::gethostname().to_string_lossy().into_owned()),
            id => id.to_owned(),
        };
        let safe = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-');
        let name: String = name.trim().chars().filter(|c| safe(*c)).take(64).collect();
        if name.is_empty() {
            "worker".to_owned()
        } else {
            name
        }
    }

    /// Resolve Leader Bearer token (`auth_token_env` overrides literal `auth_token`).
    pub fn resolve_auth_token(&self) -> Option<String> {
        crate::sources::resolve_secret(&self.auth_token_env, &self.auth_token)
    }

    /// Resolve bundle HMAC-SHA256 secret (`signing_secret_env` overrides literal `signing_secret`).
    pub fn resolve_signing_secret(&self) -> Option<String> {
        crate::sources::resolve_secret(&self.signing_secret_env, &self.signing_secret)
    }

    /// Build the ordered, deduplicated list of candidate Leader base URLs (stripped of trailing `/`).
    pub fn candidate_leader_urls(&self) -> Vec<String> {
        let mut out = Vec::new();
        let primary = self.leader_url.trim().trim_end_matches('/');
        if !primary.is_empty() {
            out.push(primary.to_owned());
        }
        for raw in &self.leader_urls {
            let trimmed = raw.trim().trim_end_matches('/');
            if !trimmed.is_empty() && !out.iter().any(|existing| existing == trimmed) {
                out.push(trimmed.to_owned());
            }
        }
        out
    }
}

/// Dual-mode HTTP response body supporting both buffered payloads and live SSE streams.
#[derive(Debug)]
pub enum ControlBody {
    Full(Option<Bytes>),
    Stream(mpsc::Receiver<Bytes>),
}

impl ControlBody {
    /// Create a single-chunk response body from owned bytes.
    pub const fn full(bytes: Bytes) -> Self {
        Self::Full(Some(bytes))
    }

    /// Create a single-chunk response body from static bytes.
    pub const fn static_bytes(bytes: &'static [u8]) -> Self {
        Self::Full(Some(Bytes::from_static(bytes)))
    }

    /// Create a streaming response body backed by an async channel (used for SSE).
    pub const fn stream(rx: mpsc::Receiver<Bytes>) -> Self {
        Self::Stream(rx)
    }
}

impl Body for ControlBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.get_mut() {
            Self::Full(opt) => match opt.take() {
                Some(b) if !b.is_empty() => Poll::Ready(Some(Ok(Frame::data(b)))),
                _ => Poll::Ready(None),
            },
            Self::Stream(rx) => match Pin::new(rx).poll_recv(cx) {
                Poll::Ready(Some(chunk)) => Poll::Ready(Some(Ok(Frame::data(chunk)))),
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            },
        }
    }
}

/// Parse URL query string (`a=1&b=hello%20world`) into decoded key-value pairs.
pub fn parse_query_params(query: Option<&str>) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Some(q) = query else {
        return map;
    };
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(percent_decode(k), percent_decode(v));
    }
    map
}

/// Decode standard URL `%XX` and `+` query encoding cleanly into UTF-8.
pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(b'%');
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[inline]
const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Format a compact JSON error payload `{"error":"..."}`.
pub fn json_error(msg: &str) -> String {
    let mut out = String::with_capacity(msg.len() + 16);
    out.push_str("{\"error\":");
    push_json_str(&mut out, msg);
    out.push('}');
    out
}

/// Format a byte slice as lowercase hexadecimal.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

/// Decode a lowercase/uppercase hex string into bytes.
pub fn hex_decode(raw: &str) -> Option<Vec<u8>> {
    let s = raw.trim().as_bytes();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let mut i = 0;
    while i < s.len() {
        let hi = hex_val(s[i])?;
        let lo = hex_val(s[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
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

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    #[test]
    fn control_plane_config_defaults_and_secret_resolution() {
        let cfg = ControlPlaneConfig::default();
        assert!(!cfg.enabled);
        assert!(cfg.ui_enabled);
        assert_eq!(cfg.worker_group, "default");
        assert_eq!(cfg.capture_capacity, 512);
        assert!(cfg.resolve_auth_token().is_none());
        assert!(cfg.resolve_signing_secret().is_none());

        let with_lit = ControlPlaneConfig {
            auth_token: "tok-123".to_owned(),
            signing_secret: "sig-456".to_owned(),
            ..Default::default()
        };
        assert_eq!(with_lit.resolve_auth_token().as_deref(), Some("tok-123"));
        assert_eq!(
            with_lit.resolve_signing_secret().as_deref(),
            Some("sig-456")
        );

        let named = |id: &str| ControlPlaneConfig {
            worker_id: id.to_owned(),
            ..Default::default()
        };
        assert_eq!(named("web-1").worker_name(), "web-1");
        assert!(!named("").worker_name().is_empty(), "the name of the host");

        // Validate config validation boundaries for [control_plane]
        let ok_toml = r#"
[control_plane]
enabled = true
leader_url = "http://127.0.0.1:9095"
leader_urls = ["http://127.0.0.1:9095/", "http://127.0.0.1:9096"]
worker_group = "prod-us-east"
worker_id = "worker-01"
heartbeat_interval_ms = 1000
capture_capacity = 256
"#;
        let parsed_ok = crate::config::HallowConfig::from_toml_str(ok_toml).unwrap();
        assert_eq!(
            parsed_ok.control_plane.candidate_leader_urls(),
            vec![
                "http://127.0.0.1:9095".to_owned(),
                "http://127.0.0.1:9096".to_owned()
            ]
        );

        let bad_toml = r#"
[control_plane]
enabled = true
leader_url = "ftp://bad"
worker_group = "../escape"
worker_id = "no spaces"
heartbeat_interval_ms = 5
capture_capacity = 2
"#;
        let err = crate::config::HallowConfig::from_toml_str(bad_toml)
            .unwrap_err()
            .to_string();
        assert!(err.contains("leader_url"));
        assert!(err.contains("worker_group"));
        assert!(err.contains("worker_id"));
        assert!(err.contains("heartbeat_interval_ms"));
        assert!(err.contains("capture_capacity"));

        // Reload compatibility flags control_plane change
        let base = crate::config::HallowConfig::default();
        let next = crate::config::HallowConfig::from_toml_str(ok_toml).unwrap();
        assert!(base.check_reload_compatibility(&next).is_err());
    }

    #[test]
    fn query_and_hex_helpers_work_cleanly() {
        let q = parse_query_params(Some(
            "service=pay%20api&min_severity=17&q=a+b&bad=%ZZ&empty",
        ));
        assert_eq!(q.get("service").map(String::as_str), Some("pay api"));
        assert_eq!(q.get("min_severity").map(String::as_str), Some("17"));
        assert_eq!(q.get("q").map(String::as_str), Some("a b"));
        assert_eq!(q.get("bad").map(String::as_str), Some("%ZZ"));
        assert_eq!(q.get("empty").map(String::as_str), Some(""));
        assert!(parse_query_params(None).is_empty());

        let encoded = hex_encode(&[0x00, 0xab, 0xfe]);
        assert_eq!(encoded, "00abfe");
        assert_eq!(hex_decode("00ABfe"), Some(vec![0x00, 0xab, 0xfe]));
        assert_eq!(hex_decode("abc"), None);
        assert_eq!(hex_decode("zz"), None);
        assert!(json_error("bad \"quote\"").contains("\\\"quote\\\""));
    }

    #[tokio::test]
    async fn control_body_serves_full_and_streaming_chunks() {
        let full = ControlBody::static_bytes(b"hello");
        let bytes = full.collect().await.unwrap().to_bytes();
        assert_eq!(&bytes[..], b"hello");

        let empty = ControlBody::full(Bytes::new());
        let empty_bytes = empty.collect().await.unwrap().to_bytes();
        assert!(empty_bytes.is_empty());

        let (tx, rx) = mpsc::channel(4);
        tx.send(Bytes::from_static(b"data: 1\n\n")).await.unwrap();
        tx.send(Bytes::from_static(b"data: 2\n\n")).await.unwrap();
        drop(tx);
        let stream = ControlBody::stream(rx);
        let collected = stream.collect().await.unwrap().to_bytes();
        assert_eq!(&collected[..], b"data: 1\n\ndata: 2\n\n");
    }
}
