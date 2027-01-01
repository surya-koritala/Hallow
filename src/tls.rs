//! Pure-Rust TLS, mutual TLS (`mTLS`), and corporate HTTP/HTTPS forward proxy helpers
//! powered by `rustls` (`ring` default provider, or optional FIPS 140-3 `aws-lc-rs`
//! provider via `--features fips`) and `hyper-rustls` (`#![forbid(unsafe_code)]`,
//! zero `OpenSSL` C dependency).

use crate::config::{ClientTlsConfig, ServerTlsConfig};
use crate::sources::collectors::encode_base64;
use bytes::Bytes;
#[cfg(test)]
use http::header::HOST;
use http::header::PROXY_AUTHORIZATION;
use http::{HeaderValue, Request, Response, Uri};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper_rustls::HttpsConnector;
use hyper_util::client::legacy::{
    Client,
    connect::{Connected, Connection, HttpConnector},
};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::server::WebPkiClientVerifier;
use rustls::{
    AlertDescription, ClientConfig, DigitallySignedStruct, OtherError, RootCertStore, ServerConfig,
    SignatureScheme,
};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{
    Arc, OnceLock, RwLock,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;
use tower_service::Service;

const MAX_PROXY_HEADER_BYTES: usize = 16 * 1024;

/// Byte range of the secret code after `/receiver/v1/http/` (matched ASCII case-insensitively)
/// in a Sumo Logic HTTP Source URL or an error message that echoes it.
pub(crate) fn sumo_secret_range(text: &str) -> Option<std::ops::Range<usize>> {
    const PREFIX: &[u8] = b"/receiver/v1/http/";
    let bytes = text.as_bytes();
    let mut offset = 0;
    while let Some(rel) = bytes
        .get(offset..)?
        .windows(PREFIX.len())
        .position(|w| w.eq_ignore_ascii_case(PREFIX))
    {
        let start = offset + rel + PREFIX.len();
        let tail = &text[start..];
        let len = tail
            .find(|c: char| {
                c.is_ascii_whitespace()
                    || matches!(
                        c,
                        '/' | '?' | '#' | '"' | '\'' | ')' | ']' | '}' | '>' | ',' | ';'
                    )
            })
            .unwrap_or(tail.len());
        if len > 0 {
            return Some(start..start + len);
        }
        offset = start;
    }
    None
}

/// `url` for logs and the console: passwords, keys in the query and long tokens in the path, as
/// webhooks have them, are replaced by `***`.
pub(crate) fn without_secrets(url: &str) -> String {
    const SECRET: [&str; 7] = ["key", "token", "secret", "sig", "pass", "auth", "code"];
    let (scheme, rest) = url
        .split_once("://")
        .map_or(("", url), |(scheme, rest)| (scheme, rest));
    let mut out = String::with_capacity(url.len());
    if !scheme.is_empty() {
        out.push_str(scheme);
        out.push_str("://");
    }
    let (place, query) = rest
        .split_once('?')
        .map_or((rest, None), |(place, query)| (place, Some(query)));
    let sumo = sumo_secret_range(place);
    let mut pos = 0;
    for (i, part) in place.split('/').enumerate() {
        if i > 0 {
            out.push('/');
            pos += 1;
        }
        let end = pos + part.len();
        let has = |kind: fn(&char) -> bool| part.chars().any(|c| kind(&c));
        if i == 0 {
            if let Some((_, host)) = part.rsplit_once('@') {
                out.push_str("***@");
                out.push_str(host);
            } else {
                out.push_str(part);
            }
        } else if let Some(r) = &sumo
            && pos <= r.start
            && r.end <= end
        {
            out.push_str(&place[pos..r.start]);
            out.push_str("***");
            out.push_str(&place[r.end..end]);
        } else if part.len() >= 24
            && has(char::is_ascii_digit)
            && has(char::is_ascii_lowercase)
            && has(char::is_ascii_uppercase)
        {
            out.push_str("***");
        } else {
            out.push_str(part);
        }
        pos = end;
    }
    for (i, pair) in query.into_iter().flat_map(|q| q.split('&')).enumerate() {
        out.push(if i == 0 { '?' } else { '&' });
        match pair.split_once('=') {
            Some((name, _))
                if SECRET
                    .iter()
                    .any(|word| name.to_ascii_lowercase().contains(word)) =>
            {
                out.push_str(name);
                out.push_str("=***");
            }
            _ => out.push_str(pair),
        }
    }
    out
}

/// The body of `resp`, unless it is larger than `max` or takes longer than `wait`.
pub(crate) async fn read_body(
    resp: Response<impl Body<Data = Bytes, Error = hyper::Error>>,
    max: usize,
    wait: Duration,
) -> Option<Bytes> {
    let body = Limited::new(resp.into_body(), max).collect();
    let body = tokio::time::timeout(wait, body).await.ok()?.ok()?;
    Some(body.to_bytes())
}

/// How Linux spaces out what a connection sends: `auto` asks for BBR and keeps the system's choice
/// when it is not allowed, `system` changes nothing, any other value is an algorithm's name.
pub const DEFAULT_TCP_CONGESTION: &str = "auto";

/// Applies a `tcp_congestion` setting to an open connection. BBR keeps its speed after a lost
/// packet, where the usual CUBIC slows down or waits for a timeout.
pub(crate) fn set_tcp_congestion(tcp: &TcpStream, setting: &str) {
    #[cfg(target_os = "linux")]
    {
        static REFUSED: std::sync::Once = std::sync::Once::new();
        let name = match setting {
            "system" => return,
            "auto" => "bbr",
            name => name,
        };
        if let Err(e) = socket2::SockRef::from(tcp).set_tcp_congestion(name.as_bytes())
            && setting != "auto"
        {
            REFUSED.call_once(|| {
                eprintln!("[hallow] tcp_congestion = \"{name}\" was refused by the system: {e}");
            });
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (tcp, setting);
}

/// [`HttpConnector`] that applies `tcp_congestion` to every connection it opens.
#[derive(Clone, Debug)]
pub struct PacedConnector {
    inner: HttpConnector,
    congestion: Arc<str>,
}

impl Service<Uri> for PacedConnector {
    type Response = <HttpConnector as Service<Uri>>::Response;
    type Error = <HttpConnector as Service<Uri>>::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, dst: Uri) -> Self::Future {
        let connecting = self.inner.call(dst);
        let congestion = Arc::clone(&self.congestion);
        Box::pin(async move {
            let io = connecting.await?;
            set_tcp_congestion(io.inner(), &congestion);
            Ok(io)
        })
    }
}

/// Unified Hyper connector supporting both `http://` and `https://` (`rustls` + `HTTP/1.1` + `HTTP/2`).
pub type HttpOrHttpsConnector = HttpsConnector<PacedConnector>;

/// Errors returned when loading PEM certificates/keys, validating proxy config, or initializing `rustls`.
#[derive(Debug)]
pub enum TlsError {
    LoadCerts { path: String, message: String },
    LoadKey { path: String, message: String },
    EmptyCertChain { path: String },
    BuildConfig(String),
    InvalidProxyUrl { url: String },
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LoadCerts { path, message } => {
                write!(
                    f,
                    "failed to load PEM certificates from '{path}': {message}"
                )
            }
            Self::LoadKey { path, message } => {
                write!(f, "failed to load PEM private key from '{path}': {message}")
            }
            Self::EmptyCertChain { path } => {
                write!(f, "PEM certificate file '{path}' contained 0 certificates")
            }
            Self::BuildConfig(msg) => write!(f, "failed to build rustls config: {msg}"),
            Self::InvalidProxyUrl { url } => {
                write!(
                    f,
                    "invalid corporate proxy URL '{}' (expected http://[user:pass@]host:port or \"none\")",
                    without_secrets(url)
                )
            }
        }
    }
}

impl std::error::Error for TlsError {}

/// Errors returned by [`HallowHttpClient::request`] across direct and proxied transports.
#[derive(Debug)]
pub enum HttpClientError {
    /// Underlying direct pooled Hyper client failure.
    Direct(hyper_util::client::legacy::Error),
    /// Request URI lacked a valid host/authority or used an unsupported scheme.
    InvalidUri(String),
    /// Underlying `TCP` I/O failure connecting to or communicating with the proxy.
    ProxyConnectIo(std::io::Error),
    /// Proxy rejected `HTTP CONNECT` with `407 Proxy Authentication Required`.
    ProxyAuthRequired,
    /// Proxy rejected `HTTP CONNECT` or returned a malformed/truncated response head.
    ProxyTunnelFailed(String),
    /// End-to-end `TLS` handshake through the `HTTP CONNECT` tunnel failed.
    ProxyTls(String),
    /// `HTTP/1.1` or `HTTP/2` framing/protocol error over the proxied transport.
    ProxyHttp(hyper_util::client::legacy::Error),
}

impl fmt::Display for HttpClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Direct(err) => write!(f, "{err}"),
            Self::InvalidUri(msg) => write!(f, "invalid request URI: {msg}"),
            Self::ProxyConnectIo(err) => write!(f, "proxy TCP I/O failed: {err}"),
            Self::ProxyAuthRequired => {
                f.write_str("proxy rejected HTTP CONNECT with 407 Proxy Authentication Required")
            }
            Self::ProxyTunnelFailed(msg) => write!(f, "proxy HTTP CONNECT tunnel failed: {msg}"),
            Self::ProxyTls(msg) => write!(f, "TLS handshake over HTTP proxy tunnel failed: {msg}"),
            Self::ProxyHttp(err) => write!(f, "HTTP protocol error over proxy: {err}"),
        }
    }
}

impl std::error::Error for HttpClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Direct(err) | Self::ProxyHttp(err) => Some(err),
            Self::ProxyConnectIo(err) => Some(err),
            Self::InvalidUri(_)
            | Self::ProxyAuthRequired
            | Self::ProxyTunnelFailed(_)
            | Self::ProxyTls(_) => None,
        }
    }
}

/// Resolved corporate HTTP/HTTPS forward proxy target.
#[derive(Clone, PartialEq, Eq)]
pub struct ProxyEndpoint {
    /// Proxy hostname or IP address (without brackets for `IPv6`).
    pub host: String,
    /// Proxy `TCP` port.
    pub port: u16,
    /// Optional pre-formatted `"Basic <base64>"` value for `Proxy-Authorization`.
    pub basic_auth: Option<String>,
    /// Canonical sanitized proxy URI (`http://host:port`) without embedded credentials.
    pub uri: String,
}

impl fmt::Debug for ProxyEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let auth_state = self.basic_auth.as_ref().map(|_| "<redacted>");
        f.debug_struct("ProxyEndpoint")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("basic_auth", &auth_state)
            .field("uri", &self.uri)
            .finish()
    }
}

/// Forward proxy policy attached to a [`HallowHttpClient`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxyConfig {
    /// Explicit proxy URL override from [`ClientTlsConfig::proxy_url`].
    /// Empty honors `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY`/`NO_PROXY`; `"none"` forces direct.
    pub proxy_url: String,
}

impl ProxyConfig {
    /// Construct a [`ProxyConfig`] from [`ClientTlsConfig`].
    pub fn from_tls_config(cfg: &ClientTlsConfig) -> Self {
        Self {
            proxy_url: cfg.proxy_url.trim().to_owned(),
        }
    }

    /// Resolve the effective proxy endpoint for `target` using process environment variables.
    pub fn resolve_for_uri(&self, target: &Uri) -> Option<ProxyEndpoint> {
        resolve_proxy_with_env(&self.proxy_url, target, |key| std::env::var(key).ok())
    }
}

/// Resolve the corporate forward proxy for `target` from [`ClientTlsConfig`] and process env vars.
pub fn resolve_proxy_for_uri(cfg: &ClientTlsConfig, target: &Uri) -> Option<ProxyEndpoint> {
    resolve_proxy_with_env(&cfg.proxy_url, target, |key| std::env::var(key).ok())
}

/// Resolve the corporate forward proxy for `target` using an explicit env lookup closure
/// (avoids mutating process environment variables in tests).
///
/// Precedence:
/// 1. Explicit `proxy_url_cfg == "none"` (case-insensitive) -> direct (`None`).
/// 2. Non-empty `proxy_url_cfg` -> always routes through that explicit proxy URL.
/// 3. `NO_PROXY` / `no_proxy` matching `target` -> direct (`None`).
/// 4. Scheme-specific env vars: `HTTPS_PROXY` / `https_proxy` for `https`,
///    `HTTP_PROXY` / `http_proxy` for `http`, falling back to `ALL_PROXY` / `all_proxy`.
pub fn resolve_proxy_with_env<F>(
    proxy_url_cfg: &str,
    target: &Uri,
    env_fn: F,
) -> Option<ProxyEndpoint>
where
    F: Fn(&str) -> Option<String>,
{
    let explicit = proxy_url_cfg.trim();
    if explicit.eq_ignore_ascii_case("none") {
        return None;
    }
    if !explicit.is_empty() {
        return parse_proxy_url(explicit);
    }

    if let Some(no_proxy) =
        env_non_empty(&env_fn, "NO_PROXY").or_else(|| env_non_empty(&env_fn, "no_proxy"))
        && is_no_proxy_match(&no_proxy, target)
    {
        return None;
    }

    let scheme = target.scheme_str()?;
    let candidate = if scheme.eq_ignore_ascii_case("https") {
        env_non_empty(&env_fn, "HTTPS_PROXY")
            .or_else(|| env_non_empty(&env_fn, "https_proxy"))
            .or_else(|| env_non_empty(&env_fn, "ALL_PROXY"))
            .or_else(|| env_non_empty(&env_fn, "all_proxy"))
    } else if scheme.eq_ignore_ascii_case("http") {
        env_non_empty(&env_fn, "HTTP_PROXY")
            .or_else(|| env_non_empty(&env_fn, "http_proxy"))
            .or_else(|| env_non_empty(&env_fn, "ALL_PROXY"))
            .or_else(|| env_non_empty(&env_fn, "all_proxy"))
    } else {
        None
    };

    candidate.and_then(|raw| parse_proxy_url(&raw))
}

fn env_non_empty<F>(env_fn: &F, key: &str) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    env_fn(key).and_then(|val| {
        let trimmed = val.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    })
}

/// Parse an HTTP/HTTPS forward proxy URL (`http://[user:pass@]host:port`) into a [`ProxyEndpoint`].
pub fn parse_proxy_url(raw: &str) -> Option<ProxyEndpoint> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("none")
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return None;
    }

    let (default_port, rest) = if let Some((scheme, after)) = trimmed.split_once("://") {
        if scheme.eq_ignore_ascii_case("http") {
            (80u16, after)
        } else if scheme.eq_ignore_ascii_case("https") {
            (443u16, after)
        } else {
            return None;
        }
    } else {
        (80u16, trimmed)
    };

    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return None;
    }

    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, hp)) => (Some(u), hp),
        None => (None, authority),
    };

    let (host, port) = parse_host_and_port(hostport, default_port)?;
    let basic_auth = userinfo.and_then(encode_proxy_basic_auth);
    let uri = format!("http://{}", format_host_port(&host, port));

    Some(ProxyEndpoint {
        host,
        port,
        basic_auth,
        uri,
    })
}

fn encode_proxy_basic_auth(userinfo: &str) -> Option<String> {
    if userinfo.is_empty() {
        return None;
    }
    let decoded = match userinfo.split_once(':') {
        Some((user, pass)) => format!("{}:{}", percent_decode(user), percent_decode(pass)),
        None => percent_decode(userinfo),
    };
    Some(format!("Basic {}", encode_base64(decoded.as_bytes())))
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_host_and_port(hostport: &str, default_port: u16) -> Option<(String, u16)> {
    if let Some(after_bracket) = hostport.strip_prefix('[') {
        let (ipv6, tail) = after_bracket.split_once(']')?;
        if ipv6.is_empty() {
            return None;
        }
        let port = if tail.is_empty() {
            default_port
        } else {
            let port_str = tail.strip_prefix(':')?;
            parse_nonzero_port(port_str)?
        };
        return Some((ipv6.to_owned(), port));
    }

    if let Some((host, port_str)) = hostport.rsplit_once(':') {
        if host.is_empty() || host.contains(':') {
            return None;
        }
        let port = parse_nonzero_port(port_str)?;
        return Some((host.to_owned(), port));
    }

    if hostport.is_empty() {
        return None;
    }
    Some((hostport.to_owned(), default_port))
}

fn parse_nonzero_port(raw: &str) -> Option<u16> {
    let port = raw.parse::<u16>().ok()?;
    if port == 0 { None } else { Some(port) }
}

fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

fn format_host_port(host: &str, port: u16) -> String {
    let clean = strip_ipv6_brackets(host);
    if clean.contains(':') {
        format!("[{clean}]:{port}")
    } else {
        format!("{clean}:{port}")
    }
}

/// Evaluate whether `target` matches any entry in a comma-separated `NO_PROXY` list.
///
/// Supports `*`, exact host matches (`localhost`, `127.0.0.1`, `::1`, `api.internal`),
/// domain suffixes (`.example.com` and `example.com`), and optional `:port` qualifiers.
pub fn is_no_proxy_match(no_proxy: &str, target: &Uri) -> bool {
    let Some(raw_host) = target.host() else {
        return false;
    };
    let host = strip_ipv6_brackets(raw_host)
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host.is_empty() {
        return false;
    }
    let default_port = if target
        .scheme_str()
        .is_some_and(|s| s.eq_ignore_ascii_case("https"))
    {
        443
    } else {
        80
    };
    let target_port = target.port_u16().unwrap_or(default_port);

    for raw_entry in no_proxy.split(',') {
        let entry = raw_entry.trim();
        if entry.is_empty() {
            continue;
        }
        if entry == "*" {
            return true;
        }

        let Some((pat_host_raw, pat_port)) = split_no_proxy_entry(entry) else {
            continue;
        };
        if let Some(required_port) = pat_port
            && required_port != target_port
        {
            continue;
        }

        let pat = strip_ipv6_brackets(pat_host_raw)
            .trim_start_matches('.')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if pat.is_empty() {
            continue;
        }

        if host == pat {
            return true;
        }
        if host.len() > pat.len()
            && host.ends_with(&pat)
            && host.as_bytes()[host.len() - pat.len() - 1] == b'.'
        {
            return true;
        }
    }
    false
}

fn split_no_proxy_entry(entry: &str) -> Option<(&str, Option<u16>)> {
    if let Some(after) = entry.strip_prefix('[') {
        let (ipv6, tail) = after.split_once(']')?;
        if tail.is_empty() {
            return Some((ipv6, None));
        }
        let port = parse_nonzero_port(tail.strip_prefix(':')?)?;
        return Some((ipv6, Some(port)));
    }
    // Unbracketed IPv6 literal (contains multiple colons, e.g. `::1` or `fe80::1`).
    if entry.matches(':').count() > 1 {
        return Some((entry, None));
    }
    if let Some((h, p)) = entry.rsplit_once(':') {
        let port = parse_nonzero_port(p)?;
        return Some((h, Some(port)));
    }
    Some((entry, None))
}

/// What a request sends: one piece, or several that follow each other without being copied together.
#[derive(Debug, Clone)]
pub enum RequestBody {
    One(Full<Bytes>),
    Parts { next: VecDeque<Bytes>, left: u64 },
}

impl From<Full<Bytes>> for RequestBody {
    fn from(body: Full<Bytes>) -> Self {
        Self::One(body)
    }
}

impl From<&[Bytes]> for RequestBody {
    fn from(parts: &[Bytes]) -> Self {
        match parts {
            [one] => Self::One(Full::new(one.clone())),
            _ => Self::Parts {
                left: parts.iter().map(|part| part.len() as u64).sum(),
                next: parts.iter().cloned().collect(),
            },
        }
    }
}

impl Body for RequestBody {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        match self.get_mut() {
            Self::One(body) => Pin::new(body).poll_frame(cx),
            Self::Parts { next, left } => {
                let part = next.pop_front();
                *left -= part.as_ref().map_or(0, |part| part.len() as u64);
                Poll::Ready(part.map(|part| Ok(Frame::data(part))))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::One(body) => body.is_end_stream(),
            Self::Parts { left, .. } => *left == 0,
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::One(body) => body.size_hint(),
            Self::Parts { left, .. } => SizeHint::with_exact(*left),
        }
    }
}

/// The body of an answer: from the network of Linux, or from our own layer.
#[derive(Debug)]
pub enum AnswerBody {
    Linux(Incoming),
    Own(Full<Bytes>),
}

impl Body for AnswerBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
        match self.get_mut() {
            Self::Linux(body) => Pin::new(body).poll_frame(cx),
            Self::Own(body) => Pin::new(body)
                .poll_frame(cx)
                .map_err(|never| match never {}),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Linux(body) => body.is_end_stream(),
            Self::Own(body) => body.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Linux(body) => body.size_hint(),
            Self::Own(body) => body.size_hint(),
        }
    }
}

const MAX_H2_CLIENTS: usize = 16;
const STREAMS_PER_H2_CLIENT: usize = 8;
type BoxError = Box<dyn std::error::Error + Send + Sync>;
type PooledClient = Client<HttpsConnector<HallowConnector>, RequestBody>;

struct InFlight<'a>(&'a AtomicUsize);
impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}
fn cached_env(key: &str) -> Option<String> {
    static ENV: OnceLock<[(&'static str, Option<String>); 8]> = OnceLock::new();
    let vars = ENV.get_or_init(|| {
        [
            "NO_PROXY",
            "no_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "HTTP_PROXY",
            "http_proxy",
            "ALL_PROXY",
            "all_proxy",
        ]
        .map(|k| (k, std::env::var(k).ok()))
    });
    vars.iter()
        .find(|(k, _)| *k == key)
        .and_then(|(_, v)| v.clone())
}
fn clone_request(req: &Request<RequestBody>) -> Request<RequestBody> {
    let mut copy = Request::new(req.body().clone());
    copy.method_mut().clone_from(req.method());
    copy.uri_mut().clone_from(req.uri());
    *copy.version_mut() = req.version();
    copy.headers_mut().clone_from(req.headers());
    copy
}
fn find_error<'a, E: std::error::Error + 'static>(
    err: &'a (dyn std::error::Error + 'static),
) -> Option<&'a E> {
    let mut cur: Option<&'a (dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        if let Some(hit) = e.downcast_ref::<E>() {
            return Some(hit);
        }
        // `io::Error::source` skips its custom inner error, so step through `get_ref`.
        if let Some(io) = e.downcast_ref::<std::io::Error>()
            && let Some(inner) = io.get_ref()
        {
            cur = Some(inner);
            continue;
        }
        cur = e.source();
    }
    None
}
struct ProxiedStream {
    io: TokioIo<TcpStream>,
    proxied: bool,
}
impl Connection for ProxiedStream {
    fn connected(&self) -> Connected {
        self.io.connected().proxy(self.proxied)
    }
}
impl hyper::rt::Read for ProxiedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}
impl hyper::rt::Write for ProxiedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }
    // Without these two, hyper copies every body next to its head before it sends it.
    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<Result<usize, std::io::Error>> {
        Pin::new(&mut self.io).poll_write_vectored(cx, bufs)
    }
    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}
#[derive(Clone)]
struct HallowConnector {
    inner: PacedConnector,
    proxy_url: Arc<str>,
    http2_only: bool,
}
impl Service<Uri> for HallowConnector {
    type Response = ProxiedStream;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx).map_err(Into::into)
    }
    fn call(&mut self, dst: Uri) -> Self::Future {
        let Some(ep) = resolve_proxy_with_env(&self.proxy_url, &dst, cached_env) else {
            let fut = self.inner.call(dst);
            return Box::pin(async move {
                Ok(ProxiedStream {
                    io: fut.await?,
                    proxied: false,
                })
            });
        };
        let Ok(proxy_uri) = ep.uri.parse::<Uri>() else {
            return Box::pin(async move { Err(HttpClientError::InvalidUri(ep.uri).into()) });
        };
        let fut = self.inner.call(proxy_uri);
        let is_https = dst.scheme() == Some(&http::uri::Scheme::HTTPS);
        let tunnel = self.http2_only || is_https;
        Box::pin(async move {
            let mut io = fut
                .await
                .map_err(|e| HttpClientError::ProxyConnectIo(std::io::Error::other(e)))?;
            if tunnel {
                let host = dst
                    .host()
                    .ok_or_else(|| HttpClientError::InvalidUri("missing URI host".to_owned()))?;
                let port = dst.port_u16().unwrap_or(if is_https { 443 } else { 80 });
                http_connect_tunnel(io.inner_mut(), host, port, ep.basic_auth.as_deref()).await?;
            }
            Ok(ProxiedStream {
                io,
                proxied: !tunnel,
            })
        })
    }
}
struct ClientPool {
    primary: Option<PooledClient>,
    h2: Box<[OnceLock<PooledClient>]>,
    h1_ok: AtomicBool,
    in_flight: AtomicUsize,
    next: AtomicUsize,
    h2_conn: HttpsConnector<HallowConnector>,
    ping: (Duration, Duration),
}
impl ClientPool {
    fn h2_client(&self, slot: usize) -> &PooledClient {
        self.h2[slot].get_or_init(|| {
            build_hyper_client(self.h2_conn.clone(), true, self.ping.0, self.ping.1)
        })
    }
    async fn send(
        &self,
        req: Request<RequestBody>,
    ) -> Result<Response<Incoming>, hyper_util::client::legacy::Error> {
        if let Some(primary) = &self.primary {
            let fallback =
                !self.h2.is_empty() && req.uri().scheme() == Some(&http::uri::Scheme::HTTPS);
            if fallback && let Some(h2) = self.h2[0].get() {
                return h2.request(req).await;
            }
            let backup =
                (fallback && !self.h1_ok.load(Ordering::Acquire)).then(|| clone_request(&req));
            return match primary.request(req).await {
                Ok(resp) => {
                    if backup.is_some() {
                        self.h1_ok.store(true, Ordering::Release);
                    }
                    Ok(resp)
                }
                Err(err)
                    if fallback
                        && matches!(
                            find_error::<rustls::Error>(&err),
                            Some(rustls::Error::AlertReceived(
                                AlertDescription::NoApplicationProtocol
                            ))
                        ) =>
                {
                    let h2 = self.h2_client(0);
                    if let Some(retry) = backup {
                        h2.request(retry).await
                    } else {
                        Err(err)
                    }
                }
                Err(err) => Err(err),
            };
        }
        let active = self.in_flight.fetch_add(1, Ordering::Relaxed) + 1;
        let _guard = InFlight(&self.in_flight);
        let wanted = active
            .div_ceil(STREAMS_PER_H2_CLIENT)
            .clamp(1, self.h2.len());
        let slot = if wanted == 1 {
            0
        } else {
            self.next.fetch_add(1, Ordering::Relaxed) % wanted
        };
        self.h2_client(slot).request(req).await
    }
}

/// Unified Hyper client for outbound hot exports, peer forwarding, cloud IAM, and health probes.
///
/// Uses a zero-overhead pooled direct Hyper client for direct and `NO_PROXY`-bypassed requests,
/// and seamlessly routes proxied requests through corporate HTTP forward proxies (RFC 9110
/// absolute-URI forwarding for `http://`, and `HTTP CONNECT` + end-to-end `rustls` TLS tunneling
/// for `https://`, including `Proxy-Authorization` Basic auth and `HTTP/2` `ALPN`).
#[derive(Clone)]
pub struct HallowHttpClient {
    pool: Arc<ClientPool>,
    proxy_config: ProxyConfig,
}

impl fmt::Debug for HallowHttpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HallowHttpClient")
            .field("http2_only", &self.pool.primary.is_none())
            .field(
                "has_explicit_proxy",
                &!self.proxy_config.proxy_url.is_empty(),
            )
            .finish_non_exhaustive()
    }
}

impl HallowHttpClient {
    /// Return the configured [`ProxyConfig`] attached to this client.
    pub const fn proxy_config(&self) -> &ProxyConfig {
        &self.proxy_config
    }

    /// Execute an outbound HTTP/HTTPS request, automatically honoring corporate proxy rules.
    ///
    /// # Errors
    /// Returns [`HttpClientError`] if TCP/TLS connection, `HTTP CONNECT` tunneling,
    /// proxy authentication, or HTTP framing fails.
    pub fn request(
        &self,
        req: Request<impl Into<RequestBody>>,
    ) -> impl Future<Output = Result<Response<Incoming>, HttpClientError>> + Send {
        let req = req.map(Into::into);
        let proxy = resolve_proxy_with_env(&self.proxy_config.proxy_url, req.uri(), cached_env);
        let pool = Arc::clone(&self.pool);
        async move {
            match proxy {
                None => pool.send(req).await.map_err(HttpClientError::Direct),
                // (boxed, so that requests without a proxy do not carry its state)
                Some(endpoint) => Box::pin(send_via_proxy(&pool, &endpoint, req)).await,
            }
        }
    }

    /// Send logs: over our own network layer if it is on and can reach the address, or as
    /// [`Self::request`] does it.
    ///
    /// # Errors
    /// As [`Self::request`].
    pub async fn send_logs(
        &self,
        req: Request<RequestBody>,
    ) -> Result<Response<AnswerBody>, HttpClientError> {
        #[cfg(all(feature = "own-net", target_os = "linux"))]
        if self.pool.primary.is_some()
            && let Some(to) = crate::own_net::takes(req.uri())
            && self.proxy_config.resolve_for_uri(req.uri()).is_none()
        {
            let answer = crate::own_net::send(to, req).await?;
            return Ok(answer.map(AnswerBody::Own));
        }
        Ok(self.request(req).await?.map(AnswerBody::Linux))
    }

    /// Issue an HTTP/HTTPS `GET` request to `uri`.
    ///
    /// # Errors
    /// Returns [`HttpClientError`] if the request fails to construct or execute.
    pub fn get(
        &self,
        uri: Uri,
    ) -> impl Future<Output = Result<Response<Incoming>, HttpClientError>> + Send + use<> {
        let this = self.clone();
        async move {
            let req = Request::builder()
                .uri(uri)
                .body(Full::new(Bytes::new()))
                .map_err(|e| HttpClientError::InvalidUri(e.to_string()))?;
            this.request(req).await
        }
    }
}

async fn send_via_proxy(
    pool: &ClientPool,
    proxy: &ProxyEndpoint,
    mut req: Request<RequestBody>,
) -> Result<Response<Incoming>, HttpClientError> {
    let scheme = req
        .uri()
        .scheme_str()
        .ok_or_else(|| HttpClientError::InvalidUri("missing URI scheme".to_owned()))?;
    let is_https = if scheme.eq_ignore_ascii_case("https") {
        true
    } else if scheme.eq_ignore_ascii_case("http") {
        false
    } else {
        return Err(HttpClientError::InvalidUri(format!(
            "unsupported URI scheme '{scheme}'"
        )));
    };
    if req.uri().host().is_none() {
        return Err(HttpClientError::InvalidUri("missing URI host".to_owned()));
    }
    if !is_https
        && pool.primary.is_some()
        && let Some(ref auth) = proxy.basic_auth
        && !req.headers().contains_key(PROXY_AUTHORIZATION)
    {
        let mut val = HeaderValue::from_str(auth)
            .map_err(|e| HttpClientError::ProxyTunnelFailed(e.to_string()))?;
        val.set_sensitive(true);
        req.headers_mut().insert(PROXY_AUTHORIZATION, val);
    }
    pool.send(req)
        .await
        .map_err(|err| map_proxy_error(err, is_https))
}

fn map_proxy_error(err: hyper_util::client::legacy::Error, is_https: bool) -> HttpClientError {
    if let Some(e) = find_error::<HttpClientError>(&err) {
        match e {
            HttpClientError::InvalidUri(m) => return HttpClientError::InvalidUri(m.clone()),
            HttpClientError::ProxyAuthRequired => return HttpClientError::ProxyAuthRequired,
            HttpClientError::ProxyTunnelFailed(m) => {
                return HttpClientError::ProxyTunnelFailed(m.clone());
            }
            HttpClientError::ProxyConnectIo(io) => {
                return HttpClientError::ProxyConnectIo(std::io::Error::new(
                    io.kind(),
                    io.to_string(),
                ));
            }
            HttpClientError::ProxyTls(m) => return HttpClientError::ProxyTls(m.clone()),
            HttpClientError::Direct(_) | HttpClientError::ProxyHttp(_) => {}
        }
    }
    if err.is_connect() {
        return if is_https {
            HttpClientError::ProxyTls(full_error(&err))
        } else {
            HttpClientError::ProxyConnectIo(std::io::Error::other(full_error(&err)))
        };
    }
    HttpClientError::ProxyHttp(err)
}

/// Connect to `host:port`, through the proxy that the settings name, if they name one.
///
/// (The proxies in the environment are for HTTP, so that they do not count here.)
pub(crate) async fn connect_tcp(cfg: &ClientTlsConfig, addr: &str) -> std::io::Result<TcpStream> {
    use std::io::{Error, ErrorKind};
    let named = cfg.proxy_url.trim();
    let tcp = if named.is_empty() || named.eq_ignore_ascii_case("none") {
        TcpStream::connect(addr).await?
    } else {
        let invalid = |text: &str| Error::new(ErrorKind::InvalidInput, text);
        let proxy = parse_proxy_url(named)
            .ok_or_else(|| invalid("tls.proxy_url is not a proxy's address"))?;
        let (host, port) = parse_host_and_port(addr, 0)
            .filter(|(_, port)| *port != 0)
            .ok_or_else(|| invalid("the address has no port"))?;
        let mut tcp = TcpStream::connect((&*proxy.host, proxy.port))
            .await
            .map_err(|e| Error::new(e.kind(), format!("proxy {}: {e}", proxy.uri)))?;
        http_connect_tunnel(&mut tcp, &host, port, proxy.basic_auth.as_deref())
            .await
            .map_err(|e| Error::other(format!("proxy {}: {e}", proxy.uri)))?;
        tcp
    };
    let _ = tcp.set_nodelay(true);
    Ok(tcp)
}

async fn http_connect_tunnel(
    tcp: &mut TcpStream,
    target_host: &str,
    target_port: u16,
    basic_auth: Option<&str>,
) -> Result<(), HttpClientError> {
    let authority = format_host_port(target_host, target_port);
    if authority.bytes().any(|b| b == b'\r' || b == b'\n') {
        return Err(HttpClientError::InvalidUri(
            "target authority contains control characters".to_owned(),
        ));
    }

    let mut req_bytes = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(auth) = basic_auth {
        if auth.bytes().any(|b| b == b'\r' || b == b'\n') {
            return Err(HttpClientError::ProxyTunnelFailed(
                "Proxy-Authorization contains control characters".to_owned(),
            ));
        }
        req_bytes.push_str("Proxy-Authorization: ");
        req_bytes.push_str(auth);
        req_bytes.push_str("\r\n");
    }
    req_bytes.push_str("\r\n");

    tcp.write_all(req_bytes.as_bytes())
        .await
        .map_err(HttpClientError::ProxyConnectIo)?;

    // Read 1 byte at a time until `\r\n\r\n` so we never over-read past the proxy response
    // into the tunneled TLS/HTTP2 stream.
    let mut head = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        let n = tcp
            .read(&mut byte)
            .await
            .map_err(HttpClientError::ProxyConnectIo)?;
        if n == 0 {
            return Err(HttpClientError::ProxyTunnelFailed(
                "proxy closed connection before CONNECT response completed".to_owned(),
            ));
        }
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
        if head.len() >= MAX_PROXY_HEADER_BYTES {
            return Err(HttpClientError::ProxyTunnelFailed(
                "proxy CONNECT response headers exceeded 16 KiB limit".to_owned(),
            ));
        }
    }

    parse_connect_status(&head)
}

fn parse_connect_status(head: &[u8]) -> Result<(), HttpClientError> {
    let status_end = head
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(head.len());
    let status_line = std::str::from_utf8(&head[..status_end])
        .map_err(|_| HttpClientError::ProxyTunnelFailed("non-UTF-8 status line".to_owned()))?;
    let mut parts = status_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    let code_str = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        return Err(HttpClientError::ProxyTunnelFailed(format!(
            "malformed HTTP response line '{status_line}'"
        )));
    }
    let code = code_str.parse::<u16>().map_err(|_| {
        HttpClientError::ProxyTunnelFailed(format!("invalid status code in '{status_line}'"))
    })?;
    if (200..300).contains(&code) {
        Ok(())
    } else if code == 407 {
        Err(HttpClientError::ProxyAuthRequired)
    } else {
        Err(HttpClientError::ProxyTunnelFailed(format!(
            "proxy returned HTTP {code}: {status_line}"
        )))
    }
}

#[cfg(test)]
fn ensure_host_header(
    req: &mut Request<RequestBody>,
    target_host: &str,
    target_port: u16,
    is_https: bool,
) -> Result<(), HttpClientError> {
    if req.headers().contains_key(HOST) {
        return Ok(());
    }
    let default_port = if is_https { 443 } else { 80 };
    let host_val = if target_port == default_port {
        let clean = strip_ipv6_brackets(target_host);
        if clean.contains(':') {
            format!("[{clean}]")
        } else {
            clean.to_owned()
        }
    } else {
        format_host_port(target_host, target_port)
    };
    let hdr = HeaderValue::from_str(&host_val).map_err(|e| {
        HttpClientError::InvalidUri(format!("invalid Host header '{host_val}': {e}"))
    })?;
    req.headers_mut().insert(HOST, hdr);
    Ok(())
}

#[cfg(test)]
fn set_origin_form_uri(uri: &mut Uri) -> Result<(), HttpClientError> {
    let origin = match uri.path_and_query() {
        Some(pq) if pq.as_str() != "/" => {
            let mut parts = http::uri::Parts::default();
            parts.path_and_query = Some(pq.clone());
            Uri::from_parts(parts).map_err(|e| HttpClientError::InvalidUri(e.to_string()))?
        }
        _ => Uri::from_static("/"),
    };
    *uri = origin;
    Ok(())
}

/// Active `rustls` cryptographic provider name (`"aws-lc-rs-fips"` with `--features fips`,
/// `"ring"` by default).
pub const fn crypto_provider_name() -> &'static str {
    #[cfg(feature = "fips")]
    {
        "aws-lc-rs-fips"
    }
    #[cfg(not(feature = "fips"))]
    {
        "ring"
    }
}

/// Returns `true` when Hallow was built with `--features fips` and the active
/// `rustls` `CryptoProvider` confirms FIPS 140-3 mode.
pub fn is_fips_enabled() -> bool {
    cfg!(feature = "fips") && crypto_provider().fips()
}

#[allow(deprecated)]
fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    #[cfg(feature = "fips")]
    {
        Arc::new(rustls::crypto::aws_lc_rs::default_provider())
    }
    #[cfg(not(feature = "fips"))]
    {
        // Pure-Rust `ring` is already pulled in by `object_store`; avoids C/CMake `aws-lc-rs` bloat.
        Arc::new(rustls::crypto::ring::default_provider())
    }
}

fn load_pem_certs(path: &str) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let iter = CertificateDer::pem_file_iter(path).map_err(|e| TlsError::LoadCerts {
        path: path.to_owned(),
        message: e.to_string(),
    })?;
    let mut certs = Vec::new();
    for item in iter {
        let cert = item.map_err(|e| TlsError::LoadCerts {
            path: path.to_owned(),
            message: e.to_string(),
        })?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(TlsError::EmptyCertChain {
            path: path.to_owned(),
        });
    }
    Ok(certs)
}

fn load_pem_key(path: &str) -> Result<PrivateKeyDer<'static>, TlsError> {
    PrivateKeyDer::from_pem_file(path).map_err(|e| TlsError::LoadKey {
        path: path.to_owned(),
        message: e.to_string(),
    })
}

/// Build an inbound `tokio_rustls::TlsAcceptor` from [`ServerTlsConfig`].
///
/// Returns `Ok(None)` when `cfg.enabled == false`. Enforces strict mutual TLS (`mTLS`)
/// whenever `cfg.client_ca_path` is non-empty.
///
/// # Errors
/// Returns [`TlsError`] if certificate/key/CA files cannot be read or parsed.
pub fn build_server_acceptor(
    cfg: &ServerTlsConfig,
    alpn_protocols: &[&[u8]],
) -> Result<Option<TlsAcceptor>, TlsError> {
    if !cfg.enabled {
        return Ok(None);
    }

    let provider = crypto_provider();
    let certs = load_pem_certs(cfg.cert_path.trim())?;
    let key = load_pem_key(cfg.key_path.trim())?;

    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| TlsError::BuildConfig(e.to_string()))?;

    let mut server_cfg = if cfg.client_ca_path.trim().is_empty() {
        builder
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| TlsError::BuildConfig(e.to_string()))?
    } else {
        let mut root_store = RootCertStore::empty();
        for ca in load_pem_certs(cfg.client_ca_path.trim())? {
            root_store
                .add(ca)
                .map_err(|e| TlsError::BuildConfig(e.to_string()))?;
        }
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(root_store), provider)
            .build()
            .map_err(|e| TlsError::BuildConfig(e.to_string()))?;
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)
            .map_err(|e| TlsError::BuildConfig(e.to_string()))?
    };

    server_cfg.alpn_protocols = alpn_protocols.iter().map(|p| p.to_vec()).collect();
    Ok(Some(TlsAcceptor::from(Arc::new(server_cfg))))
}

/// Checks a certificate as usual, or takes exactly the one that someone chose to trust. The server
/// still has to prove that it has the key.
#[derive(Debug)]
struct CertificateCheck {
    usual: Arc<WebPkiServerVerifier>,
    trusted: Option<[u8; 32]>,
}

/// Why a certificate was refused, and which one it was, so that someone can choose to trust it.
#[derive(Debug)]
struct RefusedCertificate {
    why: rustls::Error,
    sha256: [u8; 32],
}

impl fmt::Display for RefusedCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (certificate SHA-256 ", self.why)?;
        for byte in self.sha256 {
            write!(f, "{byte:02x}")?;
        }
        f.write_str(")")
    }
}

impl std::error::Error for RefusedCertificate {}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    out.copy_from_slice(ring::digest::digest(&ring::digest::SHA256, data).as_ref());
    out
}

/// Reads `AB:CD:...`, as openssl shows it, or the same without colons.
fn parse_sha256(text: &str) -> Option<[u8; 32]> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|b| *b != b':')
        .map(|b| {
            char::from(b)
                .to_digit(16)
                .and_then(|d| u8::try_from(d).ok())
        })
        .collect::<Option<_>>()?;
    let bytes: Vec<u8> = digits
        .chunks(2)
        .map(|d| (d[0] << 4) | d[d.len() - 1])
        .collect();
    (digits.len() == 64).then(|| bytes.try_into().ok())?
}

impl ServerCertVerifier for CertificateCheck {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let sha256 = sha256(end_entity);
        if self.trusted == Some(sha256) {
            return Ok(ServerCertVerified::assertion());
        }
        self.usual
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
            .map_err(|why| {
                rustls::Error::Other(OtherError(Arc::new(RefusedCertificate { why, sha256 })))
            })
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.usual.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.usual.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.usual.supported_verify_schemes()
    }
}

/// Build an outbound `rustls::ClientConfig` trusting Mozilla `WebPKI` roots plus any custom CA,
/// and optionally attaching a client certificate + key for outbound mutual TLS (`mTLS`).
///
/// # Errors
/// Returns [`TlsError`] if custom CA or client cert/key files cannot be loaded.
pub fn build_client_config(cfg: &ClientTlsConfig) -> Result<ClientConfig, TlsError> {
    let provider = crypto_provider();
    let mut root_store = RootCertStore::empty();
    let _ = root_store
        .add_parsable_certificates(webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().cloned());

    if !cfg.ca_path.trim().is_empty() {
        for ca in load_pem_certs(cfg.ca_path.trim())? {
            root_store
                .add(ca)
                .map_err(|e| TlsError::BuildConfig(e.to_string()))?;
        }
    }

    let usual =
        WebPkiServerVerifier::builder_with_provider(Arc::new(root_store), Arc::clone(&provider))
            .build()
            .map_err(|e| TlsError::BuildConfig(e.to_string()))?;
    let trusted = cfg.trusted_cert_sha256.trim();
    let trusted = if trusted.is_empty() {
        None
    } else {
        Some(parse_sha256(trusted).ok_or_else(|| {
            TlsError::BuildConfig("trusted_cert_sha256 needs 64 hex digits".to_owned())
        })?)
    };
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| TlsError::BuildConfig(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(CertificateCheck { usual, trusted }));

    let client_cfg = if cfg.cert_path.trim().is_empty() {
        builder.with_no_client_auth()
    } else {
        let certs = load_pem_certs(cfg.cert_path.trim())?;
        let key = load_pem_key(cfg.key_path.trim())?;
        builder
            .with_client_auth_cert(certs, key)
            .map_err(|e| TlsError::BuildConfig(e.to_string()))?
    };

    Ok(client_cfg)
}

/// How long a connection attempt may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Unused connections are closed before load balancers, which often wait 60 seconds, drop them.
const POOL_IDLE: Duration = Duration::from_secs(50);
/// Silence on a TCP connection before the system checks that the other side is still there.
const TCP_KEEPALIVE: Duration = Duration::from_mins(1);
const TCP_KEEPALIVE_EVERY: Duration = Duration::from_secs(10);
const TCP_KEEPALIVE_TRIES: u32 = 3;
/// Silence on an HTTP/2 connection with open requests before a ping is sent.
const PING_AFTER: Duration = Duration::from_secs(20);
/// How long the answer to that ping may take before the connection is given up.
const PING_TIMEOUT: Duration = Duration::from_secs(10);

/// Build a unified Hyper `http://` + `https://` client (with `HTTP/1.1`, `HTTP/2`, `mTLS`,
/// and corporate HTTP/HTTPS forward proxy support).
///
/// # Errors
/// Returns [`TlsError`] if outbound TLS config fails to load or `cfg.proxy_url` is malformed.
pub fn build_http_client(
    cfg: &ClientTlsConfig,
    http2_only: bool,
) -> Result<HallowHttpClient, TlsError> {
    let versions = if http2_only {
        HttpVersions::Http2
    } else {
        HttpVersions::Both
    };
    http_client_with_ping(cfg, versions, "system", PING_AFTER, PING_TIMEOUT)
}

/// [`build_http_client`] with a `tcp_congestion` setting for the connections it opens.
///
/// # Errors
/// The same as [`build_http_client`].
pub fn build_paced_http_client(
    cfg: &ClientTlsConfig,
    http2_only: bool,
    tcp_congestion: &str,
) -> Result<HallowHttpClient, TlsError> {
    let versions = if http2_only {
        HttpVersions::Http2
    } else {
        HttpVersions::Http1OrH2
    };
    http_client_with_ping(cfg, versions, tcp_congestion, PING_AFTER, PING_TIMEOUT)
}

/// A client whose connections can be upgraded, which HTTP/2 has no way to do.
///
/// # Errors
/// As [`build_http_client`].
pub fn build_upgrade_client(cfg: &ClientTlsConfig) -> Result<HallowHttpClient, TlsError> {
    http_client_with_ping(cfg, HttpVersions::Http1, "system", PING_AFTER, PING_TIMEOUT)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HttpVersions {
    Http1,
    Http1OrH2,
    Http2,
    Both,
}

fn build_hyper_client(
    https: HttpsConnector<HallowConnector>,
    http2_only: bool,
    ping_after: Duration,
    ping_timeout: Duration,
) -> PooledClient {
    // Without the ping, every request keeps using an HTTP/2 connection whose other side
    // vanished, and times out, until the system gives the connection up many minutes later.
    let mut client_builder = Client::builder(TokioExecutor::new());
    client_builder
        .timer(TokioTimer::new())
        .pool_timer(TokioTimer::new())
        .pool_idle_timeout(POOL_IDLE)
        .http2_keep_alive_interval(ping_after)
        .http2_keep_alive_timeout(ping_timeout);
    if http2_only {
        client_builder.http2_only(true);
    }
    client_builder.build(https)
}

fn http_client_with_ping(
    cfg: &ClientTlsConfig,
    versions: HttpVersions,
    tcp_congestion: &str,
    ping_after: Duration,
    ping_timeout: Duration,
) -> Result<HallowHttpClient, TlsError> {
    let http2_only = versions == HttpVersions::Http2;
    let proxy_trimmed = cfg.proxy_url.trim();
    if !proxy_trimmed.is_empty()
        && !proxy_trimmed.eq_ignore_ascii_case("none")
        && parse_proxy_url(proxy_trimmed).is_none()
    {
        return Err(TlsError::InvalidProxyUrl {
            url: proxy_trimmed.to_owned(),
        });
    }

    let mut connector = HttpConnector::new();
    connector.set_nodelay(true);
    connector.enforce_http(false);
    connector.set_connect_timeout(Some(CONNECT_TIMEOUT));
    connector.set_keepalive(Some(TCP_KEEPALIVE));
    connector.set_keepalive_interval(Some(TCP_KEEPALIVE_EVERY));
    connector.set_keepalive_retries(Some(TCP_KEEPALIVE_TRIES));
    let connector = HallowConnector {
        inner: PacedConnector {
            inner: connector,
            congestion: Arc::from(tcp_congestion),
        },
        proxy_url: Arc::from(proxy_trimmed),
        http2_only,
    };
    let base_tls = build_client_config(cfg)?;
    let with_alpn = |alpn: &[&[u8]]| {
        let mut tls = base_tls.clone();
        tls.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        HttpsConnector::from((connector.clone(), Arc::new(tls)))
    };
    let alpn: &[&[u8]] = if versions == HttpVersions::Both {
        &[b"h2", b"http/1.1"]
    } else {
        &[b"http/1.1"]
    };
    let primary =
        (!http2_only).then(|| build_hyper_client(with_alpn(alpn), false, ping_after, ping_timeout));
    let slots = match versions {
        HttpVersions::Http2 => MAX_H2_CLIENTS,
        HttpVersions::Http1OrH2 => 1,
        HttpVersions::Http1 | HttpVersions::Both => 0,
    };
    let pool = ClientPool {
        primary,
        h2: (0..slots).map(|_| OnceLock::new()).collect(),
        h1_ok: AtomicBool::new(false),
        in_flight: AtomicUsize::new(0),
        next: AtomicUsize::new(1),
        h2_conn: with_alpn(&[b"h2"]),
        ping: (ping_after, ping_timeout),
    };
    Ok(HallowHttpClient {
        pool: Arc::new(pool),
        proxy_config: ProxyConfig::from_tls_config(cfg),
    })
}

/// Thread-safe, hot-swappable inbound `TlsAcceptor` enabling zero-downtime PEM cert & client-CA rotation.
#[derive(Clone)]
pub struct ReloadableServerTls {
    alpn: Vec<Vec<u8>>,
    inner: Arc<RwLock<Option<TlsAcceptor>>>,
}

impl fmt::Debug for ReloadableServerTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let enabled = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some();
        f.debug_struct("ReloadableServerTls")
            .field("enabled", &enabled)
            .finish_non_exhaustive()
    }
}

impl ReloadableServerTls {
    /// Load and validate initial inbound TLS certificates and `ALPN` protocols.
    ///
    /// # Errors
    /// Returns [`TlsError`] if PEM files cannot be read or parsed.
    pub fn new(cfg: &ServerTlsConfig, alpn_protocols: &[&[u8]]) -> Result<Self, TlsError> {
        let acceptor = build_server_acceptor(cfg, alpn_protocols)?;
        Ok(Self {
            alpn: alpn_protocols.iter().map(|p| p.to_vec()).collect(),
            inner: Arc::new(RwLock::new(acceptor)),
        })
    }

    /// Snapshot the currently active `TlsAcceptor` (called once per accepted `TCP` connection).
    #[inline]
    pub fn load(&self) -> Option<TlsAcceptor> {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Pre-build and validate a replacement `TlsAcceptor` without modifying live traffic yet.
    ///
    /// # Errors
    /// Returns [`TlsError`] on unreadable, empty, or mismatched PEM cert/key/CA files.
    pub fn prepare(&self, cfg: &ServerTlsConfig) -> Result<Option<TlsAcceptor>, TlsError> {
        let refs: Vec<&[u8]> = self.alpn.iter().map(Vec::as_slice).collect();
        build_server_acceptor(cfg, &refs)
    }

    /// Atomically commit a pre-validated `TlsAcceptor` for all subsequent TLS handshakes.
    pub fn commit(&self, next: Option<TlsAcceptor>) {
        *self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = next;
    }
}

/// Thread-safe, hot-swappable outbound [`HallowHttpClient`] for live CA & `mTLS` client-cert rotation.
#[derive(Clone)]
pub struct ReloadableHttpClient {
    http2_only: bool,
    inner: Arc<RwLock<HallowHttpClient>>,
}

impl fmt::Debug for ReloadableHttpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReloadableHttpClient")
            .field("http2_only", &self.http2_only)
            .finish_non_exhaustive()
    }
}

impl ReloadableHttpClient {
    /// Construct an initial outbound HTTP/HTTPS client from `cfg`.
    ///
    /// # Errors
    /// Returns [`TlsError`] if custom CA or client cert/key PEM files fail to load.
    pub fn new(cfg: &ClientTlsConfig, http2_only: bool) -> Result<Self, TlsError> {
        let client = build_http_client(cfg, http2_only)?;
        Ok(Self {
            http2_only,
            inner: Arc::new(RwLock::new(client)),
        })
    }

    /// Snapshot the currently active Hyper client.
    #[inline]
    pub fn load(&self) -> HallowHttpClient {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Pre-build and validate a replacement outbound client without disrupting active requests.
    ///
    /// # Errors
    /// Returns [`TlsError`] if rotated CA or client cert/key files fail validation.
    pub fn prepare(&self, cfg: &ClientTlsConfig) -> Result<HallowHttpClient, TlsError> {
        build_http_client(cfg, self.http2_only)
    }

    /// Atomically commit a pre-validated replacement client.
    pub fn commit(&self, next: HallowHttpClient) {
        *self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = next;
    }
}

/// The name that the certificate of `host:port` has to have. The host can be an IPv6 address in
/// brackets.
pub(crate) fn server_name(addr: &str) -> std::io::Result<ServerName<'static>> {
    let addr = addr.trim();
    let host = match addr.strip_prefix('[').and_then(|rest| rest.split_once(']')) {
        Some((address, _)) => address,
        None => addr.rsplit_once(':').map_or(addr, |(host, _)| host),
    };
    ServerName::try_from(host.to_owned()).map_err(|e| {
        let error = format!("no TLS for the host '{host}': {e}");
        std::io::Error::new(std::io::ErrorKind::InvalidInput, error)
    })
}

/// The whole chain of causes, each said once: "request failed: connection refused".
pub(crate) fn full_error(err: &dyn std::error::Error) -> String {
    let mut out = err.to_string();
    let mut next = err.source();
    while let Some(cause) = next {
        let text = cause.to_string();
        if !out.ends_with(&text) {
            out.push_str(": ");
            out.push_str(&text);
        }
        next = cause.source();
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn the_name_of_a_server_can_be_an_address() {
        for (addr, name) in [
            ("redis.local:6380", "redis.local"),
            ("redis.local", "redis.local"),
            (" 10.0.0.1:6514 ", "10.0.0.1"),
            ("[::1]:6379", "::1"),
            ("[2001:db8::1]", "2001:db8::1"),
        ] {
            assert_eq!(server_name(addr).unwrap().to_str(), name, "{addr}");
        }
        assert!(server_name(":6379").is_err());
    }
    use http::{Method, StatusCode};
    use hyper::service::service_fn;
    use std::collections::HashMap;
    use std::error::Error as _;
    use std::fs;
    use tokio::net::TcpListener;

    #[test]
    fn disabled_server_tls_returns_none_and_missing_files_error_cleanly() {
        assert!(
            build_server_acceptor(&ServerTlsConfig::default(), &[b"h2"])
                .unwrap()
                .is_none()
        );

        let missing = ServerTlsConfig {
            enabled: true,
            cert_path: "/tmp/hallow-missing-cert-99999.pem".to_owned(),
            key_path: "/tmp/hallow-missing-key-99999.pem".to_owned(),
            client_ca_path: String::new(),
        };
        let Err(err) = build_server_acceptor(&missing, &[b"h2"]) else {
            panic!("expected missing cert error");
        };
        assert!(err.to_string().contains("failed to load PEM certificates"));

        let empty_path =
            std::env::temp_dir().join(format!("hallow-empty-{}.pem", std::process::id()));
        fs::write(&empty_path, b"not a pem cert\n").unwrap();
        let empty_cfg = ServerTlsConfig {
            enabled: true,
            cert_path: empty_path.display().to_string(),
            key_path: empty_path.display().to_string(),
            client_ca_path: String::new(),
        };
        let Err(err2) = build_server_acceptor(&empty_cfg, &[b"h2"]) else {
            panic!("expected empty cert chain error");
        };
        assert!(err2.to_string().contains("contained 0 certificates"));

        let bad_key = load_pem_key(&empty_path.display().to_string()).unwrap_err();
        assert!(
            bad_key
                .to_string()
                .contains("failed to load PEM private key")
        );
        assert!(
            TlsError::BuildConfig("boom".to_owned())
                .to_string()
                .contains("boom")
        );
        let invalid_proxy = build_http_client(
            &ClientTlsConfig {
                proxy_url: "socks5://bad-proxy:1080".to_owned(),
                ..ClientTlsConfig::default()
            },
            false,
        )
        .unwrap_err();
        assert!(
            invalid_proxy
                .to_string()
                .contains("invalid corporate proxy URL")
        );
        let _ = fs::remove_file(&empty_path);

        let cli1 = build_http_client(&ClientTlsConfig::default(), false).unwrap();
        assert!(format!("{cli1:?}").contains("HallowHttpClient"));
        assert!(cli1.proxy_config().proxy_url.is_empty());
        let _ = build_http_client(&ClientTlsConfig::default(), true).unwrap();
        assert!(!crypto_provider_name().is_empty());
        assert_eq!(is_fips_enabled(), cfg!(feature = "fips"));

        let corrupt_path =
            std::env::temp_dir().join(format!("hallow-corrupt-{}.pem", std::process::id()));
        fs::write(
            &corrupt_path,
            b"-----BEGIN CERTIFICATE-----\n!!!not-base64!!!\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        assert!(load_pem_certs(&corrupt_path.display().to_string()).is_err());
        let _ = fs::remove_file(&corrupt_path);
    }

    #[test]
    fn server_only_tls_and_mismatched_key_errors_are_handled() {
        let dir = std::env::temp_dir().join(format!("hallow-tls-unit-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);

        let cert1 = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let cert2 = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let c1 = dir.join("c1.pem");
        let k1 = dir.join("k1.pem");
        let k2 = dir.join("k2.pem");
        fs::write(&c1, cert1.cert.pem()).unwrap();
        fs::write(&k1, cert1.signing_key.serialize_pem()).unwrap();
        fs::write(&k2, cert2.signing_key.serialize_pem()).unwrap();

        // Server-only TLS (no client_ca_path) succeeds.
        let srv_only = ServerTlsConfig {
            enabled: true,
            cert_path: c1.display().to_string(),
            key_path: k1.display().to_string(),
            client_ca_path: String::new(),
        };
        assert!(
            build_server_acceptor(&srv_only, &[b"h2", b"http/1.1"])
                .unwrap()
                .is_some()
        );

        // Mutual TLS (mTLS) server acceptor + valid client mTLS config both succeed.
        let srv_mtls = ServerTlsConfig {
            enabled: true,
            cert_path: c1.display().to_string(),
            key_path: k1.display().to_string(),
            client_ca_path: c1.display().to_string(),
        };
        assert!(
            build_server_acceptor(&srv_mtls, &[b"h2", b"http/1.1"])
                .unwrap()
                .is_some()
        );
        let ok_cli = ClientTlsConfig {
            ca_path: c1.display().to_string(),
            cert_path: c1.display().to_string(),
            key_path: k1.display().to_string(),
            ..ClientTlsConfig::default()
        };
        assert!(build_client_config(&ok_cli).is_ok());

        let mismatch = ServerTlsConfig {
            enabled: true,
            cert_path: c1.display().to_string(),
            key_path: k2.display().to_string(),
            client_ca_path: String::new(),
        };
        assert!(build_server_acceptor(&mismatch, &[b"h2"]).is_err());

        let bad_cli = ClientTlsConfig {
            ca_path: c1.display().to_string(),
            cert_path: c1.display().to_string(),
            key_path: k2.display().to_string(),
            ..ClientTlsConfig::default()
        };
        assert!(build_client_config(&bad_cli).is_err());

        let rel_srv = ReloadableServerTls::new(&srv_only, &[b"h2"]).unwrap();
        assert!(format!("{rel_srv:?}").contains("ReloadableServerTls"));
        assert!(rel_srv.load().is_some());
        let next_acc = rel_srv.prepare(&ServerTlsConfig::default()).unwrap();
        assert!(next_acc.is_none());
        rel_srv.commit(next_acc);
        assert!(rel_srv.load().is_none());

        let rel_cli = ReloadableHttpClient::new(&ClientTlsConfig::default(), false).unwrap();
        assert!(format!("{rel_cli:?}").contains("ReloadableHttpClient"));
        let _ = rel_cli.load();
        let next_cli = rel_cli.prepare(&ClientTlsConfig::default()).unwrap();
        rel_cli.commit(next_cli);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn urls_are_shown_without_their_secrets() {
        for (url, shown) in [
            ("https://logs.example.com:8088/services/collector", ""),
            ("http://ch:8123/?database=logs&query=x", ""),
            ("nats-1:4222,nats-2:4222", ""),
            (
                "https://dcr.ingest.azure.com/dataCollectionRules/dcr-00000000000000000000000000000000/streams/Custom-ApplicationLogs_CL",
                "",
            ),
            (
                "https://me:pa@ss@es:9200/_bulk",
                "https://***@es:9200/_bulk",
            ),
            ("me:pass@proxy:3128", "***@proxy:3128"),
            (
                "https://in.example.com/v1?dd-api-key=abc&host=a&X-Token=b",
                "https://in.example.com/v1?dd-api-key=***&host=a&X-Token=***",
            ),
            (
                "https://chat.example.com/services/T0/B0/aB3dE5gH7jK9mN1pQ3sT5vX7",
                "https://chat.example.com/services/T0/B0/***",
            ),
            (
                "https://collectors.us2.sumologic.com/receiver/v1/http/ZaVnC4dhaV_short",
                "https://collectors.us2.sumologic.com/receiver/v1/http/***",
            ),
            (
                "https://collectors.eu.sumologic.com/receiver/v1/http/abc?token=s1&host=web",
                "https://collectors.eu.sumologic.com/receiver/v1/http/***?token=***&host=web",
            ),
            (
                "https://collectors.us2.sumologic.com/Receiver/V1/HTTP/ZaVnC4dhaV_mixed==",
                "https://collectors.us2.sumologic.com/Receiver/V1/HTTP/***",
            ),
        ] {
            let want = if shown.is_empty() { url } else { shown };
            assert_eq!(without_secrets(url), want);
        }
        let sample = "err /receiver/v1/http/ /Receiver/v1/http/ZaVnC4_code==\"";
        let range = sumo_secret_range(sample).unwrap();
        assert_eq!(&sample[range], "ZaVnC4_code==");
        assert_eq!(
            sumo_secret_range("https://example.com/receiver/v1/http/"),
            None
        );
    }

    #[test]
    fn proxy_url_parsing_and_auth_redaction_cover_edge_cases() {
        let p = parse_proxy_url("http://alice:s%40cret%3A1@proxy.corp:8080/ignored").unwrap();
        assert_eq!(p.host, "proxy.corp");
        assert_eq!(p.port, 8080);
        assert_eq!(p.uri, "http://proxy.corp:8080");
        assert_eq!(
            p.basic_auth.as_deref(),
            Some("Basic YWxpY2U6c0BjcmV0OjE=") // alice:s@cret:1
        );
        let dbg = format!("{p:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("YWxpY2U"));

        let user_only = parse_proxy_url("http://bob@proxy.corp").unwrap();
        assert_eq!(user_only.port, 80);
        assert_eq!(user_only.basic_auth.as_deref(), Some("Basic Ym9i"));

        let https_p = parse_proxy_url("https://proxy.corp").unwrap();
        assert_eq!(https_p.port, 443);

        let schemeless = parse_proxy_url("proxy.internal:3128").unwrap();
        assert_eq!(schemeless.host, "proxy.internal");
        assert_eq!(schemeless.port, 3128);
        assert!(schemeless.basic_auth.is_none());

        let ipv6_p = parse_proxy_url("http://[::1]:8888").unwrap();
        assert_eq!(ipv6_p.host, "::1");
        assert_eq!(ipv6_p.port, 8888);
        assert_eq!(ipv6_p.uri, "http://[::1]:8888");

        let ipv6_default = parse_proxy_url("http://[::1]").unwrap();
        assert_eq!(ipv6_default.port, 80);

        // Percent decode edge cases: uppercase/lowercase hex + invalid %GG + incomplete %
        assert_eq!(percent_decode("a%2Fb%2fc%GG%Z"), "a/b/c%GG%Z");

        // Reject invalid proxy URLs
        for bad in [
            "",
            "   ",
            "none",
            "NONE",
            "ftp://proxy:21",
            "http://",
            "http://:8080",
            "http://proxy:0",
            "http://proxy:notaport",
            "http://[]",
            "http://[::1]junk",
            "http://a:b:c",
            "http://proxy:8080\r\nX: y",
            "http://proxy 8080",
        ] {
            assert!(parse_proxy_url(bad).is_none(), "expected None for {bad:?}");
        }
        assert!(encode_proxy_basic_auth("").is_none());
    }

    #[test]
    fn no_proxy_and_env_precedence_matrix() {
        let mut env = HashMap::<&str, &str>::new();
        env.insert("HTTP_PROXY", "http://http-proxy.corp:8080");
        env.insert("HTTPS_PROXY", "http://https-proxy.corp:8443");
        env.insert(
            "NO_PROXY",
            "localhost, 127.0.0.1, ::1, [::1], .internal.corp, corp.local:9000, [::1]:9443, , :bad, .",
        );
        env.insert("ALL_PROXY", "   ");
        let lookup = |k: &str| env.get(k).map(|v| (*v).to_owned());

        let tls_uri: Uri = "https://api.datadoghq.com/v2/logs".parse().unwrap();
        let plain_uri: Uri = "http://collector.external.io/v1".parse().unwrap();
        let local_ip: Uri = "http://127.0.0.1:4318/v1/traces".parse().unwrap();
        let local_name: Uri = "https://localhost:8443/health".parse().unwrap();
        let local_v6: Uri = "http://[::1]:4318/v1".parse().unwrap();
        let sub_internal: Uri = "https://db.internal.corp/query".parse().unwrap();
        let lookalike: Uri = "https://evilinternal.corp/query".parse().unwrap();
        let port_match: Uri = "http://corp.local:9000/api".parse().unwrap();
        let port_miss: Uri = "http://corp.local:9001/api".parse().unwrap();
        let v6_port_match: Uri = "https://[::1]:9443/api".parse().unwrap();

        // Scheme-specific env routing
        assert_eq!(
            resolve_proxy_with_env("", &tls_uri, lookup).unwrap().host,
            "https-proxy.corp"
        );
        assert_eq!(
            resolve_proxy_with_env("", &plain_uri, lookup).unwrap().host,
            "http-proxy.corp"
        );

        // NO_PROXY bypass rules
        assert!(resolve_proxy_with_env("", &local_ip, lookup).is_none());
        assert!(resolve_proxy_with_env("", &local_name, lookup).is_none());
        assert!(resolve_proxy_with_env("", &local_v6, lookup).is_none());
        assert!(resolve_proxy_with_env("", &sub_internal, lookup).is_none());
        assert!(resolve_proxy_with_env("", &port_match, lookup).is_none());
        assert!(resolve_proxy_with_env("", &v6_port_match, lookup).is_none());

        // Non-matching lookalike and non-matching port still use proxy
        assert_eq!(
            resolve_proxy_with_env("", &lookalike, lookup).unwrap().host,
            "https-proxy.corp"
        );
        assert_eq!(
            resolve_proxy_with_env("", &port_miss, lookup).unwrap().host,
            "http-proxy.corp"
        );

        // Explicit proxy_url = "none" always bypasses env vars
        assert!(resolve_proxy_with_env("none", &tls_uri, lookup).is_none());
        assert!(resolve_proxy_with_env("NONE", &plain_uri, lookup).is_none());

        // Explicit proxy_url always overrides env vars and NO_PROXY
        let explicit =
            resolve_proxy_with_env("http://override.corp:3128", &local_ip, lookup).unwrap();
        assert_eq!(explicit.host, "override.corp");
        assert_eq!(explicit.port, 3128);

        // Wildcard NO_PROXY=* and ALL_PROXY fallback + lowercase env vars
        let all_env = HashMap::from([("all_proxy", "http://all.corp:1080")]);
        let all_lookup = |k: &str| all_env.get(k).map(|v| (*v).to_owned());
        assert_eq!(
            resolve_proxy_with_env("", &tls_uri, all_lookup)
                .unwrap()
                .host,
            "all.corp"
        );
        assert_eq!(
            resolve_proxy_with_env("", &plain_uri, all_lookup)
                .unwrap()
                .host,
            "all.corp"
        );

        let wild_env =
            HashMap::from([("https_proxy", "http://https.corp:8443"), ("no_proxy", "*")]);
        let wild_lookup = |k: &str| wild_env.get(k).map(|v| (*v).to_owned());
        assert!(resolve_proxy_with_env("", &tls_uri, wild_lookup).is_none());

        // Unsupported scheme, whitespace-only ALL_PROXY fallback, & missing host
        let empty_env = HashMap::from([("ALL_PROXY", "   ")]);
        assert!(
            resolve_proxy_with_env("", &tls_uri, |k| empty_env.get(k).map(|v| (*v).to_owned()))
                .is_none()
        );
        let ftp_uri: Uri = "ftp://example.com/file".parse().unwrap();
        assert!(resolve_proxy_with_env("", &ftp_uri, all_lookup).is_none());
        let rel_uri: Uri = "/relative/path".parse().unwrap();
        assert!(!is_no_proxy_match("*", &rel_uri));

        // Process-env wrapper with explicit "none"
        let none_cfg = ClientTlsConfig {
            proxy_url: "none".to_owned(),
            ..ClientTlsConfig::default()
        };
        assert!(resolve_proxy_for_uri(&none_cfg, &tls_uri).is_none());
    }

    #[test]
    fn connect_status_and_error_display_paths() {
        assert!(parse_connect_status(b"HTTP/1.1 200 Connection Established\r\n\r\n").is_ok());
        assert!(parse_connect_status(b"HTTP/1.0 200 OK\r\n\r\n").is_ok());
        let e407 = parse_connect_status(b"HTTP/1.1 407 Proxy Auth Required\r\n\r\n").unwrap_err();
        assert!(matches!(e407, HttpClientError::ProxyAuthRequired));
        assert!(e407.to_string().contains("407"));
        assert!(e407.source().is_none());

        let e502 = parse_connect_status(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").unwrap_err();
        assert!(e502.to_string().contains("502"));
        assert!(parse_connect_status(b"NOTHTTP 200 OK\r\n\r\n").is_err());
        assert!(parse_connect_status(b"HTTP/1.1 abc OK\r\n\r\n").is_err());
        assert!(parse_connect_status(b"\xff\xfe\r\n\r\n").is_err());

        let e_uri = HttpClientError::InvalidUri("bad".to_owned());
        assert!(e_uri.to_string().contains("bad"));
        assert!(e_uri.source().is_none());
        let e_io = HttpClientError::ProxyConnectIo(std::io::Error::other("refused"));
        assert!(e_io.to_string().contains("refused"));
        assert!(e_io.source().is_some());
        let e_tls = HttpClientError::ProxyTls("cert".to_owned());
        assert!(e_tls.to_string().contains("cert"));
        assert!(e_tls.source().is_none());

        // Host header formatting for IPv6, standard hostname default port, and root origin-form URI
        let mut r_v6 = Request::builder()
            .uri("https://[::1]/v1")
            .body(RequestBody::from(Full::new(Bytes::new())))
            .unwrap();
        ensure_host_header(&mut r_v6, "[::1]", 443, true).unwrap();
        assert_eq!(r_v6.headers().get(HOST).unwrap(), "[::1]");
        ensure_host_header(&mut r_v6, "other", 8443, true).unwrap();
        assert_eq!(r_v6.headers().get(HOST).unwrap(), "[::1]");

        let mut r_host = Request::builder()
            .uri("http://example.com/")
            .body(RequestBody::from(Full::new(Bytes::new())))
            .unwrap();
        ensure_host_header(&mut r_host, "example.com", 80, false).unwrap();
        assert_eq!(r_host.headers().get(HOST).unwrap(), "example.com");
        set_origin_form_uri(r_host.uri_mut()).unwrap();
        assert_eq!(r_host.uri(), "/");
    }

    #[tokio::test]
    async fn live_h2c_connect_tunnel_and_proxy_http_protocol_error_paths() {
        // h2c (HTTP/2 over plaintext CONNECT tunnel when http2_only == true)
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let origin_task = tokio::spawn(async move {
            let (tcp, _) = origin_listener.accept().await.unwrap();
            let svc = service_fn(|req: Request<Incoming>| async move {
                Ok::<_, hyper::Error>(Response::new(Full::new(Bytes::from(format!(
                    "h2c:{}:{:?}",
                    req.uri().path(),
                    req.version()
                )))))
            });
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(tcp), svc)
                .await;
        });

        let (proxy_addr, proxy_task) = spawn_connect_proxy("Basic dXNlcjpwYXNz", 1).await;
        let cli_h2c = build_http_client(
            &ClientTlsConfig {
                proxy_url: format!("http://user:pass@{proxy_addr}"),
                ..ClientTlsConfig::default()
            },
            true,
        )
        .unwrap();
        let resp = cli_h2c
            .get(
                format!("http://{origin_addr}/grpc.Health/Check")
                    .parse()
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"h2c:/grpc.Health/Check:HTTP/2.0");
        drop(cli_h2c);
        proxy_task.await.unwrap();
        origin_task.await.unwrap();

        // Malformed proxy HTTP response exercises HttpClientError::ProxyHttp Display + source()
        let bad_proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bad_addr = bad_proxy.local_addr().unwrap();
        let bad_task = tokio::spawn(async move {
            let (mut s, _) = bad_proxy.accept().await.unwrap();
            let _ = read_http_head(&mut s).await;
            let _ = s.write_all(b"NOT_VALID_HTTP_GARBAGE\r\n\r\n").await;
        });
        let cli_bad = build_http_client(
            &ClientTlsConfig {
                proxy_url: format!("http://{bad_addr}"),
                ..ClientTlsConfig::default()
            },
            false,
        )
        .unwrap();
        let err = cli_bad
            .get("http://example.local/bad".parse().unwrap())
            .await
            .unwrap_err();
        assert!(matches!(err, HttpClientError::ProxyHttp(_)));
        assert!(err.to_string().contains("HTTP protocol error over proxy"));
        assert!(err.source().is_some());
        bad_task.await.unwrap();

        // CRLF injection guards in http_connect_tunnel
        let crlf_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let crlf_addr = crlf_listener.local_addr().unwrap();
        let mut tcp = TcpStream::connect(crlf_addr).await.unwrap();
        assert!(matches!(
            http_connect_tunnel(&mut tcp, "bad\r\nhost", 443, None)
                .await
                .unwrap_err(),
            HttpClientError::InvalidUri(_)
        ));
        assert!(matches!(
            http_connect_tunnel(&mut tcp, "ok.host", 443, Some("Basic abc\r\nX: y"))
                .await
                .unwrap_err(),
            HttpClientError::ProxyTunnelFailed(_)
        ));
    }

    async fn read_http_head(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> Vec<u8> {
        let mut buf = Vec::with_capacity(512);
        let mut b = [0u8; 1];
        while let Ok(n) = stream.read(&mut b).await {
            if n == 0 {
                break;
            }
            buf.push(b[0]);
            if buf.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        buf
    }

    #[tokio::test]
    async fn live_plain_http_proxy_forwarding_and_basic_auth() {
        let expected_auth = "Basic cHJveHl1c2VyOnByb3h5cGFzcw=="; // proxyuser:proxypass
        let seen_hits = Arc::new(AtomicUsize::new(0));
        let seen_clone = Arc::clone(&seen_hits);

        // Mock HTTP forward proxy accepting absolute-URI HTTP/1.1 requests + verifying Proxy-Authorization
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_task = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = proxy_listener.accept().await.unwrap();
                let head = read_http_head(&mut sock).await;
                let text = String::from_utf8_lossy(&head);
                let first_line = text.lines().next().unwrap_or("");
                let has_auth = text.lines().any(|l| {
                    l.eq_ignore_ascii_case(&format!("proxy-authorization: {expected_auth}"))
                });
                if !has_auth {
                    let _ = sock
                        .write_all(b"HTTP/1.1 407 Proxy Auth Required\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    continue;
                }
                assert!(
                    first_line
                        .starts_with("GET http://upstream.example.local:8080/v1/logs?k=1 HTTP/1.1"),
                    "unexpected proxy request line: {first_line}"
                );
                seen_clone.fetch_add(1, Ordering::SeqCst);
                let body = b"{\"proxied\":\"http-ok\"}";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
                sock.write_all(body).await.unwrap();
            }
        });

        // Client with valid Basic auth succeeds via absolute-URI forwarding
        let cli = build_http_client(
            &ClientTlsConfig {
                proxy_url: format!("http://proxyuser:proxypass@{proxy_addr}"),
                ..ClientTlsConfig::default()
            },
            false,
        )
        .unwrap();
        let resp = cli
            .get(
                "http://upstream.example.local:8080/v1/logs?k=1"
                    .parse()
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], br#"{"proxied":"http-ok"}"#);

        // Client with wrong proxy credentials receives 407 from proxy
        let bad_cli = build_http_client(
            &ClientTlsConfig {
                proxy_url: format!("http://wrong:creds@{proxy_addr}"),
                ..ClientTlsConfig::default()
            },
            false,
        )
        .unwrap();
        let resp407 = bad_cli
            .get(
                "http://upstream.example.local:8080/v1/logs?k=1"
                    .parse()
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp407.status(), StatusCode::PROXY_AUTHENTICATION_REQUIRED);
        assert_eq!(seen_hits.load(Ordering::SeqCst), 1);

        proxy_task.await.unwrap();
    }

    fn write_test_self_signed(
        tag: &str,
        sans: Vec<String>,
        alpn: &[&[u8]],
    ) -> (std::path::PathBuf, std::path::PathBuf, TlsAcceptor) {
        let dir = std::env::temp_dir().join(format!("hallow-{tag}-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let cert = rcgen::generate_simple_self_signed(sans).unwrap();
        let cert_path = dir.join("srv.pem");
        let key_path = dir.join("srv.key");
        fs::write(&cert_path, cert.cert.pem()).unwrap();
        fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();
        let acceptor = build_server_acceptor(
            &ServerTlsConfig {
                enabled: true,
                cert_path: cert_path.display().to_string(),
                key_path: key_path.display().to_string(),
                client_ca_path: String::new(),
            },
            alpn,
        )
        .unwrap()
        .unwrap();
        (dir, cert_path, acceptor)
    }

    async fn spawn_connect_proxy(
        expected_auth: &'static str,
        max_conns: usize,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            for _ in 0..max_conns {
                let (mut client_sock, _) = proxy_listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let head = read_http_head(&mut client_sock).await;
                    let text = String::from_utf8_lossy(&head);
                    let first = text.lines().next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let authority = parts.next().unwrap_or("").to_owned();
                    let auth_ok = text.lines().any(|l| {
                        l.eq_ignore_ascii_case(&format!("proxy-authorization: {expected_auth}"))
                    });
                    if method != "CONNECT" {
                        let _ = client_sock
                            .write_all(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
                            .await;
                        return;
                    }
                    if !auth_ok {
                        let _ = client_sock
                            .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                            .await;
                        return;
                    }
                    let mut upstream = TcpStream::connect(&authority).await.unwrap();
                    client_sock
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await
                        .unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut client_sock, &mut upstream).await;
                });
            }
        });
        (proxy_addr, task)
    }

    #[tokio::test]
    async fn one_certificate_can_be_trusted_and_no_other() {
        // (the name does not fit either, as with servers that make their own)
        let own_server = async |tag: &str| {
            let name = vec!["ServerDefaultCert".to_owned()];
            let (dir, _, acceptor) = write_test_self_signed(tag, name, &[b"http/1.1"]);
            let _ = fs::remove_dir_all(dir);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!(
                "https://127.0.0.1:{}/",
                listener.local_addr().unwrap().port()
            );
            tokio::spawn(async move {
                while let Ok((tcp, _)) = listener.accept().await {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        continue;
                    };
                    let _ = read_http_head(&mut tls).await;
                    let answer = b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n";
                    let _ = tls.write_all(answer).await;
                }
            });
            url.parse::<Uri>().unwrap()
        };
        let get = async |url: &Uri, trusted: &str| {
            let cfg = ClientTlsConfig {
                proxy_url: "none".to_owned(),
                trusted_cert_sha256: trusted.to_owned(),
                ..ClientTlsConfig::default()
            };
            let client = build_http_client(&cfg, false).unwrap();
            let answer = client.get(url.clone()).await;
            answer.map(|r| r.status()).map_err(|e| full_error(&e))
        };
        let (mine, other) = (own_server("pin-a").await, own_server("pin-b").await);
        let refused = get(&mine, "").await.unwrap_err();
        assert!(refused.contains("invalid peer certificate"), "{refused}");
        let sha256 = refused.split("certificate SHA-256 ").nth(1).unwrap();
        let sha256 = sha256.trim_end_matches(')');
        assert_eq!(get(&mine, sha256).await, Ok(StatusCode::OK));
        assert!(get(&other, sha256).await.is_err());

        // The way that openssl shows it
        let bytes: Vec<&str> = (0..32).map(|i| &sha256[2 * i..2 * i + 2]).collect();
        let shown = bytes.join(":").to_uppercase();
        assert_eq!(get(&mine, &shown).await, Ok(StatusCode::OK));
        for wrong in ["ab", "zz", &sha256[1..], &format!("{sha256}00")] {
            let cfg = ClientTlsConfig {
                trusted_cert_sha256: wrong.to_owned(),
                ..ClientTlsConfig::default()
            };
            assert!(build_client_config(&cfg).is_err(), "{wrong}");
        }
    }

    #[tokio::test]
    async fn live_https_connect_tunnel_with_rcgen_ca_and_basic_auth_and_h2() {
        let (dir, cert_path, acceptor) = write_test_self_signed(
            "proxy-tls",
            vec!["localhost".to_owned(), "127.0.0.1".to_owned()],
            &[b"h2", b"http/1.1"],
        );

        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let origin_task = tokio::spawn(async move {
            for _ in 0..2 {
                let (tcp, _) = origin_listener.accept().await.unwrap();
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    let tls = acc.accept(tcp).await.unwrap();
                    let svc = service_fn(|req: Request<Incoming>| async move {
                        let path = req.uri().path().to_owned();
                        let ver = format!("{:?}", req.version());
                        Ok::<_, hyper::Error>(Response::new(Full::new(Bytes::from(format!(
                            "ok:{path}:{ver}"
                        )))))
                    });
                    let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls), svc)
                        .await;
                });
            }
        });

        let (proxy_addr, proxy_task) = spawn_connect_proxy("Basic Y29ycDpzZWNyZXQ=", 3).await;

        let cli_auto = build_http_client(
            &ClientTlsConfig {
                ca_path: cert_path.display().to_string(),
                proxy_url: format!("http://corp:secret@{proxy_addr}"),
                ..ClientTlsConfig::default()
            },
            false,
        )
        .unwrap();
        let url: Uri = format!("https://localhost:{}/v1/traces", origin_addr.port())
            .parse()
            .unwrap();
        let resp = cli_auto.get(url.clone()).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert!(
            std::str::from_utf8(&body)
                .unwrap()
                .starts_with("ok:/v1/traces:")
        );

        let cli_h2 = build_http_client(
            &ClientTlsConfig {
                ca_path: cert_path.display().to_string(),
                proxy_url: format!("http://corp:secret@{proxy_addr}"),
                ..ClientTlsConfig::default()
            },
            true,
        )
        .unwrap();
        let req2 = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "https://127.0.0.1:{}/v1/metrics",
                origin_addr.port()
            ))
            .body(Full::new(Bytes::from_static(b"payload")))
            .unwrap();
        let resp2 = cli_h2.request(req2).await.unwrap();
        assert_eq!(resp2.status(), StatusCode::OK);
        let body2 = resp2.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body2[..], b"ok:/v1/metrics:HTTP/2.0");

        let cli_no_auth = build_http_client(
            &ClientTlsConfig {
                ca_path: cert_path.display().to_string(),
                proxy_url: format!("http://{proxy_addr}"),
                ..ClientTlsConfig::default()
            },
            false,
        )
        .unwrap();
        assert!(matches!(
            cli_no_auth.get(url).await.unwrap_err(),
            HttpClientError::ProxyAuthRequired
        ));

        proxy_task.await.unwrap();
        origin_task.await.unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn live_https_connect_tunnel_http1_only_origin_and_error_paths() {
        let (dir, cert_path, acceptor) =
            write_test_self_signed("proxy-h1", vec!["localhost".to_owned()], &[b"http/1.1"]);

        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();
        let origin_task = tokio::spawn(async move {
            let (tcp, _) = origin_listener.accept().await.unwrap();
            let tls = acceptor.accept(tcp).await.unwrap();
            let svc = service_fn(|req: Request<Incoming>| async move {
                Ok::<_, hyper::Error>(Response::new(Full::new(Bytes::from(format!(
                    "h1:{}:{:?}",
                    req.uri(),
                    req.version()
                )))))
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(tls), svc)
                .await;
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_task = tokio::spawn(async move {
            let (mut c1, _) = proxy_listener.accept().await.unwrap();
            tokio::spawn(async move {
                let head = read_http_head(&mut c1).await;
                let first = String::from_utf8_lossy(&head);
                let authority = first.split_whitespace().nth(1).unwrap().to_owned();
                let mut up = TcpStream::connect(&authority).await.unwrap();
                c1.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut c1, &mut up).await;
            });

            let (mut c2, _) = proxy_listener.accept().await.unwrap();
            let _ = read_http_head(&mut c2).await;
            drop(c2);

            let (mut c3, _) = proxy_listener.accept().await.unwrap();
            let _ = read_http_head(&mut c3).await;
            let _ = c3.write_all(&vec![b'A'; MAX_PROXY_HEADER_BYTES + 16]).await;
        });

        let cli = build_http_client(
            &ClientTlsConfig {
                ca_path: cert_path.display().to_string(),
                proxy_url: format!("http://{proxy_addr}"),
                ..ClientTlsConfig::default()
            },
            false,
        )
        .unwrap();
        let resp = cli
            .get(
                format!("https://localhost:{}/api?x=1", origin_addr.port())
                    .parse()
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"h1:/api?x=1:HTTP/1.1");

        let e_eof = cli
            .get("https://localhost:1/".parse().unwrap())
            .await
            .unwrap_err();
        assert!(matches!(e_eof, HttpClientError::ProxyTunnelFailed(_)));

        let e_big = cli
            .get("https://localhost:1/".parse().unwrap())
            .await
            .unwrap_err();
        assert!(matches!(e_big, HttpClientError::ProxyTunnelFailed(_)));

        let bad_req = Request::builder()
            .uri("ftp://localhost:21/file")
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert!(matches!(
            cli.request(bad_req).await.unwrap_err(),
            HttpClientError::InvalidUri(_)
        ));
        drop(cli);

        let direct_cli = build_http_client(
            &ClientTlsConfig {
                proxy_url: "none".to_owned(),
                ..ClientTlsConfig::default()
            },
            false,
        )
        .unwrap();
        let e_direct = direct_cli
            .get("http://127.0.0.1:1/unreachable".parse().unwrap())
            .await
            .unwrap_err();
        assert!(matches!(e_direct, HttpClientError::Direct(_)));
        assert!(e_direct.source().is_some());

        proxy_task.await.unwrap();
        origin_task.await.unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    /// An HTTP/2 server behind a relay whose first connection goes silent without closing, as
    /// when a load balancer or firewall forgets it.
    async fn spawn_forgetful_relay(silent: Arc<AtomicBool>, opened: Arc<AtomicUsize>) -> u16 {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = origin.accept().await {
                tokio::spawn(
                    hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(
                            TokioIo::new(tcp),
                            service_fn(|_| async {
                                Ok::<_, std::convert::Infallible>(Response::new(Full::new(
                                    Bytes::from_static(b"ok"),
                                )))
                            }),
                        ),
                );
            }
        });
        let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = relay.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut near, _)) = relay.accept().await {
                let first = opened.fetch_add(1, Ordering::SeqCst) == 0;
                let silent = Arc::clone(&silent);
                tokio::spawn(async move {
                    let mut far = TcpStream::connect(origin_addr).await.unwrap();
                    let (mut up, mut down) = ([0u8; 4096], [0u8; 4096]);
                    loop {
                        let (n, to_far) = tokio::select! {
                            n = near.read(&mut up) => (n.unwrap_or(0), true),
                            n = far.read(&mut down) => (n.unwrap_or(0), false),
                        };
                        if n == 0 {
                            return;
                        }
                        if first && silent.load(Ordering::SeqCst) {
                            continue;
                        }
                        if to_far {
                            far.write_all(&up[..n]).await.unwrap();
                        } else {
                            near.write_all(&down[..n]).await.unwrap();
                        }
                    }
                });
            }
        });
        port
    }

    #[tokio::test]
    async fn a_connection_that_went_silent_is_replaced() {
        let silent = Arc::new(AtomicBool::new(false));
        let opened = Arc::new(AtomicUsize::new(0));
        let port = spawn_forgetful_relay(Arc::clone(&silent), Arc::clone(&opened)).await;
        let uri: Uri = format!("http://127.0.0.1:{port}/").parse().unwrap();
        let client = http_client_with_ping(
            &ClientTlsConfig {
                proxy_url: "none".to_owned(),
                ..ClientTlsConfig::default()
            },
            HttpVersions::Http2,
            "system",
            Duration::from_millis(200),
            Duration::from_millis(200),
        )
        .unwrap();
        assert_eq!(
            client.get(uri.clone()).await.unwrap().status(),
            StatusCode::OK
        );
        assert_eq!(opened.load(Ordering::SeqCst), 1);

        silent.store(true, Ordering::SeqCst);
        let mut answered = false;
        for _ in 0..20 {
            let call = tokio::time::timeout(Duration::from_millis(500), client.get(uri.clone()));
            if matches!(call.await, Ok(Ok(resp)) if resp.status() == StatusCode::OK) {
                answered = true;
                break;
            }
        }
        assert!(answered, "every request stayed on the silent connection");
        assert_eq!(opened.load(Ordering::SeqCst), 2);
    }

    async fn spawn_tls_test_server(
        tag: &str,
        alpn: &[&[u8]],
        h2_only: bool,
        bar: Option<Arc<tokio::sync::Barrier>>,
    ) -> (
        std::path::PathBuf,
        std::path::PathBuf,
        u16,
        Arc<AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        let (dir, cert, acc) = write_test_self_signed(tag, vec!["localhost".to_owned()], alpn);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let conns = Arc::new(AtomicUsize::new(0));
        let c_srv = Arc::clone(&conns);
        let task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let (acc, c, b) = (acc.clone(), Arc::clone(&c_srv), bar.clone());
                tokio::spawn(async move {
                    let Ok(tls) = acc.accept(tcp).await else {
                        return;
                    };
                    c.fetch_add(1, Ordering::SeqCst);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let b = b.clone();
                        async move {
                            if let Some(b) = b {
                                b.wait().await;
                            }
                            Ok::<_, hyper::Error>(Response::new(Full::new(Bytes::from(format!(
                                "{:?}",
                                req.version()
                            )))))
                        }
                    });
                    if h2_only {
                        let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(tls), svc)
                            .await;
                    } else {
                        let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                            .serve_connection(TokioIo::new(tls), svc)
                            .await;
                    }
                });
            }
        });
        (dir, cert, port, conns, task)
    }

    #[tokio::test]
    async fn paced_https_uses_parallel_http1_and_falls_back_to_h2() {
        let (d1, cert1, p1, c1, s1) = spawn_tls_test_server(
            "paced-h1",
            &[b"h2", b"http/1.1"],
            false,
            Some(Arc::new(tokio::sync::Barrier::new(2))),
        )
        .await;
        let cli1 = build_paced_http_client(
            &ClientTlsConfig {
                ca_path: cert1.display().to_string(),
                proxy_url: "none".to_owned(),
                ..ClientTlsConfig::default()
            },
            false,
            "system",
        )
        .unwrap();
        let u1: Uri = format!("https://localhost:{p1}/").parse().unwrap();
        let (r1, r2) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(cli1.get(u1.clone()), cli1.get(u1))
        })
        .await
        .unwrap();
        for resp in [r1.unwrap(), r2.unwrap()] {
            assert_eq!(
                (
                    resp.status(),
                    &resp.into_body().collect().await.unwrap().to_bytes()[..]
                ),
                (StatusCode::OK, &b"HTTP/1.1"[..])
            );
        }
        assert_eq!(c1.load(Ordering::SeqCst), 2);
        s1.abort();
        let _ = fs::remove_dir_all(&d1);

        let (d2, cert2, p2, c2, s2) = spawn_tls_test_server("paced-h2", &[b"h2"], true, None).await;
        let cli2 = build_paced_http_client(
            &ClientTlsConfig {
                ca_path: cert2.display().to_string(),
                proxy_url: "none".to_owned(),
                ..ClientTlsConfig::default()
            },
            false,
            "system",
        )
        .unwrap();
        let u2: Uri = format!("https://localhost:{p2}/").parse().unwrap();
        for _ in 0..2 {
            let resp = cli2.get(u2.clone()).await.unwrap();
            assert_eq!(
                (
                    resp.status(),
                    &resp.into_body().collect().await.unwrap().to_bytes()[..]
                ),
                (StatusCode::OK, &b"HTTP/2.0"[..])
            );
        }
        assert_eq!(c2.load(Ordering::SeqCst), 1);
        s2.abort();
        let _ = fs::remove_dir_all(&d2);
    }

    #[tokio::test]
    async fn connect_proxy_reuses_tunnel_and_grpc_spreads_h2() {
        let (d3, cert3, p3, c3, s3) =
            spawn_tls_test_server("proxy-reuse", &[b"http/1.1"], false, None).await;
        let (proxy_addr, proxy_task) = spawn_connect_proxy("Basic Y29ycDpzZWNyZXQ=", 1).await;
        let cli3 = build_paced_http_client(
            &ClientTlsConfig {
                ca_path: cert3.display().to_string(),
                proxy_url: format!("http://corp:secret@{proxy_addr}"),
                ..ClientTlsConfig::default()
            },
            false,
            "system",
        )
        .unwrap();
        let u3: Uri = format!("https://localhost:{p3}/").parse().unwrap();
        let r1 = cli3.get(u3.clone()).await.unwrap();
        assert_eq!(
            &r1.into_body().collect().await.unwrap().to_bytes()[..],
            b"HTTP/1.1"
        );
        proxy_task.await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        let r2 = cli3.get(u3).await.unwrap();
        assert_eq!(
            (r2.status(), c3.load(Ordering::SeqCst)),
            (StatusCode::OK, 1)
        );
        s3.abort();
        let _ = fs::remove_dir_all(&d3);

        let h2_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let h2_addr = h2_srv.local_addr().unwrap();
        let (h2_conns, hb) = (
            Arc::new(AtomicUsize::new(0)),
            Arc::new(tokio::sync::Barrier::new(9)),
        );
        let hc = Arc::clone(&h2_conns);
        let h2_task = tokio::spawn(async move {
            while let Ok((tcp, _)) = h2_srv.accept().await {
                hc.fetch_add(1, Ordering::SeqCst);
                let b = Arc::clone(&hb);
                tokio::spawn(async move {
                    let svc = service_fn(move |_| {
                        let b = Arc::clone(&b);
                        async move {
                            b.wait().await;
                            Ok::<_, hyper::Error>(Response::new(Full::new(Bytes::from_static(
                                b"ok",
                            ))))
                        }
                    });
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tcp), svc)
                        .await;
                });
            }
        });
        let grpc = build_paced_http_client(
            &ClientTlsConfig {
                proxy_url: "none".to_owned(),
                ..ClientTlsConfig::default()
            },
            true,
            "system",
        )
        .unwrap();
        let grpc_url: Uri = format!("http://{h2_addr}/").parse().unwrap();
        let tasks: Vec<_> = (0..9)
            .map(|_| {
                let (c, u) = (grpc.clone(), grpc_url.clone());
                tokio::spawn(async move { c.get(u).await.unwrap().status() })
            })
            .collect();
        for t in tasks {
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(5), t)
                    .await
                    .unwrap()
                    .unwrap(),
                StatusCode::OK
            );
        }
        assert!(h2_conns.load(Ordering::SeqCst) >= 2);
        h2_task.abort();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn connections_use_the_congestion_setting() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let algorithm = |tcp: &TcpStream| {
            let raw = socket2::SockRef::from(tcp).tcp_congestion().unwrap();
            String::from_utf8(raw)
                .unwrap()
                .trim_end_matches('\0')
                .to_owned()
        };
        let connect = |setting: &str| {
            let mut connector = PacedConnector {
                inner: HttpConnector::new(),
                congestion: Arc::from(setting),
            };
            connector.call(format!("http://{addr}/").parse().unwrap())
        };
        let usual = algorithm(connect("system").await.unwrap().inner());
        // (every Linux allows Reno, also without root)
        assert_eq!(algorithm(connect("reno").await.unwrap().inner()), "reno");
        // An unknown name keeps the connection and the usual algorithm.
        assert_eq!(algorithm(connect("no_such").await.unwrap().inner()), usual);
        let auto = algorithm(connect("auto").await.unwrap().inner());
        assert!(auto == "bbr" || auto == usual, "{auto}");
    }
}
