//! Pure-Rust TLS, mutual TLS (`mTLS`), and corporate HTTP/HTTPS forward proxy helpers
//! powered by `rustls` (`ring` default provider, or optional FIPS 140-3 `aws-lc-rs`
//! provider via `--features fips`) and `hyper-rustls` (`#![forbid(unsafe_code)]`,
//! zero `OpenSSL` C dependency).

use crate::config::{ClientTlsConfig, ServerTlsConfig};
use crate::sources::collectors::encode_base64;
use bytes::Bytes;
use http::header::{HOST, PROXY_AUTHORIZATION};
use http::{HeaderValue, Request, Response, Uri};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::body::Incoming;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::{Client, connect::HttpConnector};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use std::fmt;
use std::future::Future;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};

const MAX_PROXY_HEADER_BYTES: usize = 16 * 1024;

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
    for (i, part) in place.split('/').enumerate() {
        if i > 0 {
            out.push('/');
        }
        let has = |kind: fn(&char) -> bool| part.chars().any(|c| kind(&c));
        if i == 0 {
            if let Some((_, host)) = part.rsplit_once('@') {
                out.push_str("***@");
                out.push_str(host);
            } else {
                out.push_str(part);
            }
        } else if part.len() >= 24
            && has(char::is_ascii_digit)
            && has(char::is_ascii_lowercase)
            && has(char::is_ascii_uppercase)
        {
            out.push_str("***");
        } else {
            out.push_str(part);
        }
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
    resp: Response<Incoming>,
    max: usize,
    wait: Duration,
) -> Option<Bytes> {
    let body = Limited::new(resp.into_body(), max).collect();
    let body = tokio::time::timeout(wait, body).await.ok()?.ok()?;
    Some(body.to_bytes())
}

/// Unified Hyper connector supporting both `http://` and `https://` (`rustls` + `HTTP/1.1` + `HTTP/2`).
pub type HttpOrHttpsConnector = HttpsConnector<HttpConnector>;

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
    ProxyHttp(hyper::Error),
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
            Self::Direct(err) => Some(err),
            Self::ProxyConnectIo(err) => Some(err),
            Self::ProxyHttp(err) => Some(err),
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

/// Unified Hyper client for outbound hot exports, peer forwarding, cloud IAM, and health probes.
///
/// Uses a zero-overhead pooled direct Hyper client for direct and `NO_PROXY`-bypassed requests,
/// and seamlessly routes proxied requests through corporate HTTP forward proxies (RFC 9110
/// absolute-URI forwarding for `http://`, and `HTTP CONNECT` + end-to-end `rustls` TLS tunneling
/// for `https://`, including `Proxy-Authorization` Basic auth and `HTTP/2` `ALPN`).
#[derive(Clone)]
pub struct HallowHttpClient {
    direct: Client<HttpOrHttpsConnector, Full<Bytes>>,
    tls_config: Arc<ClientConfig>,
    proxy_config: ProxyConfig,
    http2_only: bool,
}

impl fmt::Debug for HallowHttpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HallowHttpClient")
            .field("http2_only", &self.http2_only)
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
        req: Request<Full<Bytes>>,
    ) -> impl Future<Output = Result<Response<Incoming>, HttpClientError>> + Send + use<> {
        let proxy = self.proxy_config.resolve_for_uri(req.uri());
        let direct = self.direct.clone();
        let tls_config = Arc::clone(&self.tls_config);
        let http2_only = self.http2_only;
        async move {
            match proxy {
                None => direct.request(req).await.map_err(HttpClientError::Direct),
                // (boxed, so that requests without a proxy do not carry its state)
                Some(endpoint) => {
                    Box::pin(send_via_proxy(tls_config, http2_only, endpoint, req)).await
                }
            }
        }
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
    tls_config: Arc<ClientConfig>,
    http2_only: bool,
    proxy: ProxyEndpoint,
    mut req: Request<Full<Bytes>>,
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

    let target_host = req
        .uri()
        .host()
        .ok_or_else(|| HttpClientError::InvalidUri("missing URI host".to_owned()))?
        .to_owned();
    let default_port = if is_https { 443 } else { 80 };
    let target_port = req.uri().port_u16().unwrap_or(default_port);

    let mut tcp = TcpStream::connect((proxy.host.as_str(), proxy.port))
        .await
        .map_err(HttpClientError::ProxyConnectIo)?;
    let _ = tcp.set_nodelay(true);

    if is_https {
        http_connect_tunnel(
            &mut tcp,
            &target_host,
            target_port,
            proxy.basic_auth.as_deref(),
        )
        .await?;
        let sni_str = strip_ipv6_brackets(&target_host).to_owned();
        let server_name = ServerName::try_from(sni_str)
            .map_err(|e| HttpClientError::ProxyTls(format!("invalid TLS SNI host: {e}")))?;
        let tls_stream = TlsConnector::from(tls_config)
            .connect(server_name, tcp)
            .await
            .map_err(|e| HttpClientError::ProxyTls(e.to_string()))?;
        let negotiated_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2");
        if http2_only || negotiated_h2 {
            send_h2(TokioIo::new(tls_stream), req).await
        } else {
            ensure_host_header(&mut req, &target_host, target_port, true)?;
            set_origin_form_uri(req.uri_mut())?;
            send_h1(TokioIo::new(tls_stream), req).await
        }
    } else if http2_only {
        http_connect_tunnel(
            &mut tcp,
            &target_host,
            target_port,
            proxy.basic_auth.as_deref(),
        )
        .await?;
        send_h2(TokioIo::new(tcp), req).await
    } else {
        ensure_host_header(&mut req, &target_host, target_port, false)?;
        if let Some(ref auth) = proxy.basic_auth
            && !req.headers().contains_key(PROXY_AUTHORIZATION)
        {
            let mut val = HeaderValue::from_str(auth)
                .map_err(|e| HttpClientError::ProxyTunnelFailed(e.to_string()))?;
            val.set_sensitive(true);
            req.headers_mut().insert(PROXY_AUTHORIZATION, val);
        }
        send_h1(TokioIo::new(tcp), req).await
    }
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

fn ensure_host_header(
    req: &mut Request<Full<Bytes>>,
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

async fn send_h1<I>(io: I, req: Request<Full<Bytes>>) -> Result<Response<Incoming>, HttpClientError>
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(HttpClientError::ProxyHttp)?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    sender
        .send_request(req)
        .await
        .map_err(HttpClientError::ProxyHttp)
}

async fn send_h2<I>(io: I, req: Request<Full<Bytes>>) -> Result<Response<Incoming>, HttpClientError>
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), io)
        .await
        .map_err(HttpClientError::ProxyHttp)?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    sender
        .send_request(req)
        .await
        .map_err(HttpClientError::ProxyHttp)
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

    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| TlsError::BuildConfig(e.to_string()))?
        .with_root_certificates(root_store);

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
    http_client_with_ping(cfg, http2_only, PING_AFTER, PING_TIMEOUT)
}

fn http_client_with_ping(
    cfg: &ClientTlsConfig,
    http2_only: bool,
    ping_after: Duration,
    ping_timeout: Duration,
) -> Result<HallowHttpClient, TlsError> {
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

    let tls_cfg = build_client_config(cfg)?;
    let mut proxied_tls_cfg = tls_cfg.clone();
    proxied_tls_cfg.alpn_protocols = if http2_only {
        vec![b"h2".to_vec()]
    } else {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    };

    let https = if http2_only {
        HttpsConnectorBuilder::new()
            .with_tls_config(tls_cfg)
            .https_or_http()
            .enable_http2()
            .wrap_connector(connector)
    } else {
        HttpsConnectorBuilder::new()
            .with_tls_config(tls_cfg)
            .https_or_http()
            .enable_http1()
            .enable_http2()
            .wrap_connector(connector)
    };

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
    let direct = client_builder.build(https);

    Ok(HallowHttpClient {
        direct,
        tls_config: Arc::new(proxied_tls_cfg),
        proxy_config: ProxyConfig::from_tls_config(cfg),
        http2_only,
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use http::{Method, StatusCode};
    use hyper::service::service_fn;
    use std::collections::HashMap;
    use std::error::Error as _;
    use std::fs;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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
            proxy_url: String::new(),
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
            proxy_url: String::new(),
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
        ] {
            let want = if shown.is_empty() { url } else { shown };
            assert_eq!(without_secrets(url), want);
        }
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
            .body(Full::new(Bytes::new()))
            .unwrap();
        ensure_host_header(&mut r_v6, "[::1]", 443, true).unwrap();
        assert_eq!(r_v6.headers().get(HOST).unwrap(), "[::1]");
        ensure_host_header(&mut r_v6, "other", 8443, true).unwrap();
        assert_eq!(r_v6.headers().get(HOST).unwrap(), "[::1]");

        let mut r_host = Request::builder()
            .uri("http://example.com/")
            .body(Full::new(Bytes::new()))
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

    async fn read_http_head(stream: &mut TcpStream) -> Vec<u8> {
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
            .get(
                format!("https://localhost:{}/", origin_addr.port())
                    .parse()
                    .unwrap(),
            )
            .await
            .unwrap_err();
        assert!(matches!(e_eof, HttpClientError::ProxyTunnelFailed(_)));

        let e_big = cli
            .get(
                format!("https://localhost:{}/", origin_addr.port())
                    .parse()
                    .unwrap(),
            )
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
            true,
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
}
