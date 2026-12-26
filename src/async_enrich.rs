//! Async external enrichment connectors for Redis (RESP2/RESP3) and HTTP JSON APIs
//! (`#![forbid(unsafe_code)]`, zero external Redis or JSON crates).
//!
//! Provides:
//! - Declarative TOML configs ([`RedisEnrichConfig`], [`HttpEnrichConfig`]).
//! - Native Rust RESP2/RESP3 encoder/decoder and live TCP/TLS helpers
//!   ([`redis_fetch_key`], [`redis_mget`]).
//! - Bounded, percent-encoded HTTP JSON fetcher ([`http_fetch_json`]).
//! - Fixed-cap LRU [`BoundedTtlCache`] with positive/negative TTLs, per-backend
//!   circuit breaker, and atomic [`EnrichMetrics`].
//! - [`AsyncEnrichRegistry`] with strictly non-blocking hot-path cache stamping
//!   onto [`EventTape`] and bounded background Tokio prefetching on cache misses.

#![forbid(unsafe_code)]

use crate::config::ClientTlsConfig;
use crate::sources::{mini_json, resolve_secret, unix_now_ns};
use crate::tape::EventTape;
use crate::tls::{HallowHttpClient, build_client_config, build_http_client};
use http::header::ACCEPT;
use http::{HeaderName, Method, Request, StatusCode};
use http_body_util::{BodyExt, Limited};
use memchr::memchr;
use rustls_pki_types::ServerName;
use serde::Deserialize;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt::{self, Write as _};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, mpsc};
use tokio_rustls::TlsConnector;

const MAX_RESP_DEPTH: usize = 16;
const MAX_RESP_BULK_BYTES: usize = 1024 * 1024;
const MAX_RESP_COLLECTION_LEN: usize = 65_536;
const MAX_RESP_BUFFER_BYTES: usize = 4 * 1024 * 1024;
const MAX_HTTP_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_PREFETCH_QUEUE: usize = 1024;
const MAX_CONCURRENT_PREFETCHES: usize = 16;
const MIN_TIMEOUT_MS: u64 = 1;
const READ_CHUNK_BYTES: usize = 8192;

// ============================================================================
// 1. Declarative Configuration Structs
// ============================================================================

/// Declarative Redis enrichment connector configuration.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RedisEnrichConfig {
    /// Unique connection identifier referenced by enrichment rules.
    pub name: String,
    /// Redis TCP endpoint (`host:port` or `[ipv6]:port`).
    pub addr: String,
    /// Optional Redis ACL username (used with `AUTH <user> <password>`).
    pub username: String,
    /// Optional literal password (prefer `password_env` in production).
    pub password: String,
    /// Environment variable supplying the Redis password (takes precedence over `password`).
    pub password_env: String,
    /// Redis logical database index (`SELECT <db>` sent when `db > 0`).
    pub db: u8,
    /// Lookup command mode: `"get"` or `"hgetall"`.
    pub mode: String,
    /// Enable outbound TLS using `rustls` (`ring` provider).
    pub tls_enabled: bool,
    /// Optional custom CA / mTLS client credentials.
    pub tls: ClientTlsConfig,
    /// Per-fetch deadline in milliseconds.
    pub timeout_ms: u64,
    /// Maximum cached entries before LRU eviction.
    pub max_entries: usize,
    /// Positive cache entry TTL in milliseconds.
    pub ttl_ms: u64,
    /// Negative cache entry TTL (missing keys) in milliseconds.
    pub negative_ttl_ms: u64,
    /// Consecutive backend failures required to trip the circuit breaker.
    pub failure_threshold: u32,
    /// Duration the circuit breaker stays open before allowing a half-open probe.
    pub cooldown_ms: u64,
}

impl Default for RedisEnrichConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            addr: "127.0.0.1:6379".to_owned(),
            username: String::new(),
            password: String::new(),
            password_env: String::new(),
            db: 0,
            mode: "hgetall".to_owned(),
            tls_enabled: false,
            tls: ClientTlsConfig::default(),
            timeout_ms: 500,
            max_entries: 16_384,
            ttl_ms: 60_000,
            negative_ttl_ms: 10_000,
            failure_threshold: 5,
            cooldown_ms: 15_000,
        }
    }
}

/// Declarative HTTP JSON enrichment connector configuration.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HttpEnrichConfig {
    /// Unique connection identifier referenced by enrichment rules.
    pub name: String,
    /// Target URL template supporting `${key}` safe percent-encoded substitution.
    /// If `${key}` is absent, `/{encoded_key}` is appended.
    pub url_template: String,
    /// Authentication header name (default `"Authorization"`).
    /// When set to `Authorization` and the resolved secret has no whitespace,
    /// a `Bearer ` prefix is prepended automatically.
    pub auth_header: String,
    /// Optional literal token (prefer `token_env` in production).
    pub token: String,
    /// Environment variable supplying the authentication token (takes precedence).
    pub token_env: String,
    /// Optional custom CA / mTLS client credentials.
    pub tls: ClientTlsConfig,
    /// Per-fetch deadline in milliseconds.
    pub timeout_ms: u64,
    /// Maximum cached entries before LRU eviction.
    pub max_entries: usize,
    /// Positive cache entry TTL in milliseconds.
    pub ttl_ms: u64,
    /// Negative cache entry TTL (`404 Not Found`) in milliseconds.
    pub negative_ttl_ms: u64,
    /// Consecutive backend failures required to trip the circuit breaker.
    pub failure_threshold: u32,
    /// Duration the circuit breaker stays open before allowing a half-open probe.
    pub cooldown_ms: u64,
}

impl Default for HttpEnrichConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            url_template: String::new(),
            auth_header: "Authorization".to_owned(),
            token: String::new(),
            token_env: String::new(),
            tls: ClientTlsConfig::default(),
            timeout_ms: 1_000,
            max_entries: 16_384,
            ttl_ms: 60_000,
            negative_ttl_ms: 10_000,
            failure_threshold: 5,
            cooldown_ms: 15_000,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RedisMode {
    Get,
    Hgetall,
}

fn parse_redis_mode(raw: &str) -> Result<RedisMode, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "get" => Ok(RedisMode::Get),
        "hgetall" => Ok(RedisMode::Hgetall),
        other => Err(format!(
            "unsupported Redis enrichment mode '{other}' (expected 'get' or 'hgetall')"
        )),
    }
}

fn validate_redis_config(cfg: &RedisEnrichConfig) -> Result<(), String> {
    if cfg.name.trim().is_empty() {
        return Err("Redis enrichment config name cannot be empty".to_owned());
    }
    if cfg.addr.trim().is_empty() {
        return Err(format!(
            "Redis enrichment '{}' addr cannot be empty",
            cfg.name
        ));
    }
    let _ = parse_redis_mode(&cfg.mode)?;
    if cfg.tls_enabled {
        let _ = build_client_config(&cfg.tls).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn validate_http_config(cfg: &HttpEnrichConfig) -> Result<(), String> {
    if cfg.name.trim().is_empty() {
        return Err("HTTP enrichment config name cannot be empty".to_owned());
    }
    if cfg.url_template.trim().is_empty() {
        return Err(format!(
            "HTTP enrichment '{}' url_template cannot be empty",
            cfg.name
        ));
    }
    let header_name = effective_auth_header_name(&cfg.auth_header);
    HeaderName::from_bytes(header_name.as_bytes())
        .map_err(|e| format!("invalid HTTP auth_header '{header_name}': {e}"))?;
    Ok(())
}

fn effective_auth_header_name(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        "Authorization"
    } else {
        trimmed
    }
}

// ============================================================================
// 2. Native Rust RESP2 / RESP3 Wire Codec
// ============================================================================

/// Decoded RESP2 / RESP3 protocol value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RespValue {
    Simple(String),
    Bulk(Vec<u8>),
    Null,
    Integer(i64),
    Array(Vec<RespValue>),
    Map(Vec<(RespValue, RespValue)>),
    Error(String),
}

/// Encode a Redis command array as a RESP2 bulk-string array (`*N\r\n$len\r\narg\r\n...`).
pub fn encode_resp_command(args: &[&[u8]]) -> Vec<u8> {
    let est = 16 + args.iter().map(|a| a.len() + 12).sum::<usize>();
    let mut out = Vec::with_capacity(est);
    let _ = write!(&mut out_string_adapter(&mut out), "*{}\r\n", args.len());
    for arg in args {
        let _ = write!(&mut out_string_adapter(&mut out), "${}\r\n", arg.len());
        out.extend_from_slice(arg);
        out.extend_from_slice(b"\r\n");
    }
    out
}

struct VecFmt<'a>(&'a mut Vec<u8>);

impl fmt::Write for VecFmt<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.0.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

fn out_string_adapter(buf: &mut Vec<u8>) -> VecFmt<'_> {
    VecFmt(buf)
}

/// Parse one complete RESP2 or RESP3 frame from the front of `buf`.
///
/// Supports RESP2 (`+`, `-`, `:`, `$`, `*`) and RESP3 (`_`, `%`, `~`, `#`, `,`)
/// with bounded nesting depth (`<= 16`), collection count (`<= 65_536`), and
/// bulk payload size (`<= 1 MiB`). Returns `Ok(None)` when more bytes are needed.
///
/// # Errors
/// Returns a descriptive error string on malformed frames or violated safety bounds.
pub fn parse_resp_frame(buf: &[u8]) -> Result<Option<(RespValue, usize)>, String> {
    parse_resp_at(buf, 0, 0)
}

fn find_crlf(buf: &[u8], start: usize) -> Option<usize> {
    let mut cursor = start;
    while cursor < buf.len() {
        let rel = memchr(b'\r', &buf[cursor..])?;
        let cr = cursor + rel;
        if cr + 1 >= buf.len() {
            return None;
        }
        if buf[cr + 1] == b'\n' {
            return Some(cr);
        }
        cursor = cr + 1;
    }
    None
}

fn read_resp_line(buf: &[u8], pos: usize) -> Option<(&[u8], usize)> {
    let cr = find_crlf(buf, pos)?;
    Some((&buf[pos..cr], cr + 2))
}

fn parse_i64_line(line: &[u8], kind: &str) -> Result<i64, String> {
    let s = std::str::from_utf8(line).map_err(|_| format!("non-UTF-8 RESP {kind}"))?;
    s.parse::<i64>()
        .map_err(|e| format!("invalid RESP {kind} '{s}': {e}"))
}

fn parse_resp_len(line: &[u8], kind: &str, max: usize) -> Result<Option<usize>, String> {
    let n = parse_i64_line(line, kind)?;
    if n == -1 {
        return Ok(None);
    }
    if n < -1 {
        return Err(format!("invalid negative RESP {kind} length {n}"));
    }
    let len = usize::try_from(n).map_err(|_| format!("RESP {kind} length overflows usize"))?;
    if len > max {
        return Err(format!("RESP {kind} length {len} exceeds limit {max}"));
    }
    Ok(Some(len))
}

fn parse_resp_at(
    buf: &[u8],
    pos: usize,
    depth: usize,
) -> Result<Option<(RespValue, usize)>, String> {
    if depth > MAX_RESP_DEPTH {
        return Err(format!("RESP nesting depth exceeds {MAX_RESP_DEPTH}"));
    }
    let Some(&prefix) = buf.get(pos) else {
        return Ok(None);
    };
    let Some((line, next)) = read_resp_line(buf, pos + 1) else {
        return Ok(None);
    };
    match prefix {
        b'+' | b',' => Ok(Some((
            RespValue::Simple(String::from_utf8_lossy(line).into_owned()),
            next,
        ))),
        b'-' => Ok(Some((
            RespValue::Error(String::from_utf8_lossy(line).into_owned()),
            next,
        ))),
        b':' => Ok(Some((
            RespValue::Integer(parse_i64_line(line, "integer")?),
            next,
        ))),
        b'_' => parse_resp_null(line, next),
        b'#' => parse_resp_bool(line, next),
        b'$' => parse_resp_bulk(buf, line, next),
        b'*' | b'~' => parse_resp_array(buf, line, next, depth + 1),
        b'%' => parse_resp_map(buf, line, next, depth + 1),
        other => Err(format!("unknown RESP prefix byte 0x{other:02x}")),
    }
}

fn parse_resp_null(line: &[u8], next: usize) -> Result<Option<(RespValue, usize)>, String> {
    if !line.is_empty() {
        return Err("invalid RESP3 null payload".to_owned());
    }
    Ok(Some((RespValue::Null, next)))
}

fn parse_resp_bool(line: &[u8], next: usize) -> Result<Option<(RespValue, usize)>, String> {
    match line {
        b"t" => Ok(Some((RespValue::Simple("true".to_owned()), next))),
        b"f" => Ok(Some((RespValue::Simple("false".to_owned()), next))),
        _ => Err("invalid RESP3 boolean value".to_owned()),
    }
}

fn parse_resp_bulk(
    buf: &[u8],
    line: &[u8],
    next: usize,
) -> Result<Option<(RespValue, usize)>, String> {
    let Some(len) = parse_resp_len(line, "bulk", MAX_RESP_BULK_BYTES)? else {
        return Ok(Some((RespValue::Null, next)));
    };
    let Some(end) = next.checked_add(len).and_then(|e| e.checked_add(2)) else {
        return Err("RESP bulk end offset overflow".to_owned());
    };
    if buf.len() < end {
        return Ok(None);
    }
    if &buf[next + len..end] != b"\r\n" {
        return Err("RESP bulk string missing CRLF terminator".to_owned());
    }
    Ok(Some((RespValue::Bulk(buf[next..next + len].to_vec()), end)))
}

fn parse_resp_array(
    buf: &[u8],
    line: &[u8],
    mut cur: usize,
    depth: usize,
) -> Result<Option<(RespValue, usize)>, String> {
    let Some(count) = parse_resp_len(line, "array", MAX_RESP_COLLECTION_LEN)? else {
        return Ok(Some((RespValue::Null, cur)));
    };
    let mut items = Vec::with_capacity(count.min(64));
    for _ in 0..count {
        let Some((val, next)) = parse_resp_at(buf, cur, depth)? else {
            return Ok(None);
        };
        items.push(val);
        cur = next;
    }
    Ok(Some((RespValue::Array(items), cur)))
}

fn parse_resp_map(
    buf: &[u8],
    line: &[u8],
    mut cur: usize,
    depth: usize,
) -> Result<Option<(RespValue, usize)>, String> {
    let Some(pairs_len) = parse_resp_len(line, "map", MAX_RESP_COLLECTION_LEN)? else {
        return Ok(Some((RespValue::Null, cur)));
    };
    let mut pairs = Vec::with_capacity(pairs_len.min(64));
    for _ in 0..pairs_len {
        let Some((k, next_k)) = parse_resp_at(buf, cur, depth)? else {
            return Ok(None);
        };
        let Some((v, next_v)) = parse_resp_at(buf, next_k, depth)? else {
            return Ok(None);
        };
        pairs.push((k, v));
        cur = next_v;
    }
    Ok(Some((RespValue::Map(pairs), cur)))
}

// ============================================================================
// 3. Live Async TCP/TLS Redis Client
// ============================================================================

trait RedisIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> RedisIo for T {}

fn extract_host(addr: &str) -> String {
    let trimmed = addr.trim();
    let host_part = trimmed.rsplit_once(':').map_or(trimmed, |(h, _)| h);
    host_part
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned()
}

async fn connect_redis(cfg: &RedisEnrichConfig) -> Result<Box<dyn RedisIo>, String> {
    let tcp = TcpStream::connect(cfg.addr.trim())
        .await
        .map_err(|e| format!("Redis connect failed for '{}': {e}", cfg.addr))?;
    let _ = tcp.set_nodelay(true);
    if cfg.tls_enabled {
        let tls_cfg = build_client_config(&cfg.tls).map_err(|e| e.to_string())?;
        let sni = ServerName::try_from(extract_host(&cfg.addr))
            .map_err(|e| format!("invalid Redis TLS server name: {e}"))?;
        let tls_stream = TlsConnector::from(Arc::new(tls_cfg))
            .connect(sni, tcp)
            .await
            .map_err(|e| format!("Redis TLS handshake failed: {e}"))?;
        Ok(Box::new(tls_stream))
    } else {
        Ok(Box::new(tcp))
    }
}

async fn redis_exec(
    stream: &mut dyn RedisIo,
    read_buf: &mut Vec<u8>,
    args: &[&[u8]],
) -> Result<RespValue, String> {
    let encoded = encode_resp_command(args);
    stream
        .write_all(&encoded)
        .await
        .map_err(|e| format!("Redis write failed: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("Redis flush failed: {e}"))?;

    let mut chunk = [0u8; READ_CHUNK_BYTES];
    loop {
        if !read_buf.is_empty()
            && let Some((val, consumed)) = parse_resp_frame(read_buf)?
        {
            read_buf.drain(..consumed);
            return Ok(val);
        }
        if read_buf.len() >= MAX_RESP_BUFFER_BYTES {
            return Err(format!(
                "Redis response exceeded buffer cap of {MAX_RESP_BUFFER_BYTES} bytes"
            ));
        }
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| format!("Redis read failed: {e}"))?;
        if n == 0 {
            return Err("Redis connection closed before complete reply".to_owned());
        }
        read_buf.extend_from_slice(&chunk[..n]);
    }
}

async fn redis_prepare_session(
    stream: &mut dyn RedisIo,
    read_buf: &mut Vec<u8>,
    cfg: &RedisEnrichConfig,
) -> Result<(), String> {
    if let Some(pass) = resolve_secret(&cfg.password_env, &cfg.password) {
        let user = cfg.username.trim();
        let reply = if user.is_empty() {
            redis_exec(stream, read_buf, &[b"AUTH", pass.as_bytes()]).await?
        } else {
            redis_exec(
                stream,
                read_buf,
                &[b"AUTH", user.as_bytes(), pass.as_bytes()],
            )
            .await?
        };
        if let RespValue::Error(msg) = reply {
            return Err(format!("Redis AUTH failed: {msg}"));
        }
    }
    if cfg.db > 0 {
        let db_str = cfg.db.to_string();
        let reply = redis_exec(stream, read_buf, &[b"SELECT", db_str.as_bytes()]).await?;
        if let RespValue::Error(msg) = reply {
            return Err(format!("Redis SELECT {} failed: {msg}", cfg.db));
        }
    }
    Ok(())
}

fn resp_scalar_to_string(val: RespValue) -> Result<String, String> {
    match val {
        RespValue::Bulk(bytes) => Ok(String::from_utf8_lossy(&bytes).into_owned()),
        RespValue::Simple(s) => Ok(s),
        RespValue::Integer(n) => Ok(n.to_string()),
        RespValue::Null => Ok(String::new()),
        RespValue::Error(e) => Err(format!("Redis error element: {e}")),
        _ => Err("non-scalar RESP element in reply".to_owned()),
    }
}

fn decode_get_bytes(raw: &[u8]) -> Vec<(String, String)> {
    let trimmed = raw.trim_ascii();
    if trimmed.starts_with(b"{") {
        let mut fields = Vec::new();
        if mini_json::for_each_object_field(trimmed, |k, v| {
            fields.push((k.to_owned(), mini_json::value_as_string(v)));
        }) {
            return fields;
        }
    }
    vec![(
        "value".to_owned(),
        String::from_utf8_lossy(raw).into_owned(),
    )]
}

fn decode_get_value(val: RespValue) -> Result<Option<Vec<(String, String)>>, String> {
    match val {
        RespValue::Null => Ok(None),
        RespValue::Error(msg) => Err(format!("Redis GET error: {msg}")),
        RespValue::Bulk(bytes) => Ok(Some(decode_get_bytes(&bytes))),
        RespValue::Simple(s) => Ok(Some(decode_get_bytes(s.as_bytes()))),
        RespValue::Integer(n) => Ok(Some(vec![("value".to_owned(), n.to_string())])),
        _ => Err("unexpected RESP reply for GET".to_owned()),
    }
}

fn decode_hgetall_value(val: RespValue) -> Result<Option<Vec<(String, String)>>, String> {
    match val {
        RespValue::Null => Ok(None),
        RespValue::Error(msg) => Err(format!("Redis HGETALL error: {msg}")),
        RespValue::Map(pairs) => {
            if pairs.is_empty() {
                return Ok(None);
            }
            let mut out = Vec::with_capacity(pairs.len());
            for (k, v) in pairs {
                out.push((resp_scalar_to_string(k)?, resp_scalar_to_string(v)?));
            }
            Ok(Some(out))
        }
        RespValue::Array(items) => {
            if items.is_empty() {
                return Ok(None);
            }
            if !items.len().is_multiple_of(2) {
                return Err("Redis HGETALL array reply has odd length".to_owned());
            }
            let mut out = Vec::with_capacity(items.len() / 2);
            let mut iter = items.into_iter();
            while let (Some(k), Some(v)) = (iter.next(), iter.next()) {
                out.push((resp_scalar_to_string(k)?, resp_scalar_to_string(v)?));
            }
            Ok(Some(out))
        }
        _ => Err("unexpected RESP reply for HGETALL".to_owned()),
    }
}

/// Fetch one enrichment key from Redis using `GET` or `HGETALL` over TCP or TLS.
///
/// For `mode == "get"`, JSON object payloads are flattened into top-level `(key, value)`
/// pairs via `mini_json`; non-JSON values are returned as `[("value", text)]`.
/// For `mode == "hgetall"`, both RESP2 flat arrays and RESP3 `%` maps are supported.
///
/// # Errors
/// Returns a descriptive error on invalid mode, timeout, network/TLS error, or Redis `-ERR`.
pub async fn redis_fetch_key(
    cfg: &RedisEnrichConfig,
    key: &str,
) -> Result<Option<Vec<(String, String)>>, String> {
    let mode = parse_redis_mode(&cfg.mode)?;
    let timeout = Duration::from_millis(cfg.timeout_ms.max(MIN_TIMEOUT_MS));
    tokio::time::timeout(timeout, async {
        let mut stream = connect_redis(cfg).await?;
        let mut read_buf = Vec::with_capacity(1024);
        redis_prepare_session(stream.as_mut(), &mut read_buf, cfg).await?;
        match mode {
            RedisMode::Get => {
                let val =
                    redis_exec(stream.as_mut(), &mut read_buf, &[b"GET", key.as_bytes()]).await?;
                decode_get_value(val)
            }
            RedisMode::Hgetall => {
                let val = redis_exec(
                    stream.as_mut(),
                    &mut read_buf,
                    &[b"HGETALL", key.as_bytes()],
                )
                .await?;
                decode_hgetall_value(val)
            }
        }
    })
    .await
    .map_err(|_| format!("Redis fetch timed out for key '{key}' after {timeout:?}"))?
}

/// Execute a Redis `MGET` batch lookup over TCP or TLS.
///
/// # Errors
/// Returns a descriptive error on timeout, network/TLS failure, or Redis error reply.
pub async fn redis_mget(
    cfg: &RedisEnrichConfig,
    keys: &[&str],
) -> Result<Vec<Option<String>>, String> {
    if keys.is_empty() {
        return Ok(Vec::new());
    }
    let timeout = Duration::from_millis(cfg.timeout_ms.max(MIN_TIMEOUT_MS));
    tokio::time::timeout(timeout, async {
        let mut stream = connect_redis(cfg).await?;
        let mut read_buf = Vec::with_capacity(1024);
        redis_prepare_session(stream.as_mut(), &mut read_buf, cfg).await?;
        let mut args = Vec::with_capacity(keys.len() + 1);
        args.push(b"MGET".as_slice());
        for k in keys {
            args.push(k.as_bytes());
        }
        let val = redis_exec(stream.as_mut(), &mut read_buf, &args).await?;
        match val {
            RespValue::Error(msg) => Err(format!("Redis MGET error: {msg}")),
            RespValue::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    match item {
                        RespValue::Null => out.push(None),
                        other => out.push(Some(resp_scalar_to_string(other)?)),
                    }
                }
                Ok(out)
            }
            _ => Err("unexpected RESP reply for MGET".to_owned()),
        }
    })
    .await
    .map_err(|_| format!("Redis MGET timed out after {timeout:?}"))?
}

// ============================================================================
// 4. HTTP JSON Enrichment Client
// ============================================================================

/// Percent-encode `key` according to RFC 3986 unreserved characters (`A-Z a-z 0-9 - . _ ~`).
pub fn percent_encode_key(key: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(key.len());
    for &b in key.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

/// Build the target HTTP URL by substituting `${key}` (or appending `/{encoded}`).
///
/// # Errors
/// Returns an error if `url_template` is empty.
pub fn build_http_url(url_template: &str, key: &str) -> Result<String, String> {
    let tpl = url_template.trim();
    if tpl.is_empty() {
        return Err("HTTP enrichment url_template cannot be empty".to_owned());
    }
    let encoded = percent_encode_key(key);
    if tpl.contains("${key}") {
        Ok(tpl.replace("${key}", &encoded))
    } else {
        Ok(format!("{}/{encoded}", tpl.trim_end_matches('/')))
    }
}

/// Fetch one JSON object from an HTTP endpoint with safe `${key}` percent-encoding,
/// strict timeout, and a `1 MiB` response body cap.
///
/// Maps `404 Not Found` to `Ok(None)` so callers can negative-cache missing keys.
///
/// # Errors
/// Returns an error on invalid URL/header, timeout, network failure, non-2xx status
/// (other than `404`), oversized body, or invalid JSON object payload.
pub async fn http_fetch_json(
    client: &HallowHttpClient,
    cfg: &HttpEnrichConfig,
    key: &str,
) -> Result<Option<Vec<(String, String)>>, String> {
    let url = build_http_url(&cfg.url_template, key)?;
    let mut builder = Request::builder()
        .method(Method::GET)
        .uri(&url)
        .header(ACCEPT, "application/json");
    if let Some(secret) = resolve_secret(&cfg.token_env, &cfg.token) {
        let hname_str = effective_auth_header_name(&cfg.auth_header);
        let hname = HeaderName::from_bytes(hname_str.as_bytes())
            .map_err(|e| format!("invalid auth header '{hname_str}': {e}"))?;
        let hval = if hname_str.eq_ignore_ascii_case("authorization")
            && !secret.chars().any(char::is_whitespace)
        {
            format!("Bearer {secret}")
        } else {
            secret
        };
        builder = builder.header(hname, hval);
    }
    let req = builder
        .body(http_body_util::Full::default())
        .map_err(|e| format!("failed to build HTTP enrichment request: {e}"))?;

    let timeout = Duration::from_millis(cfg.timeout_ms.max(MIN_TIMEOUT_MS));
    tokio::time::timeout(timeout, async {
        let resp = client
            .request(req)
            .await
            .map_err(|e| format!("HTTP enrichment request failed: {e}"))?;
        let status = resp.status();
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(format!("HTTP enrichment returned status {status}"));
        }
        let body = Limited::new(resp.into_body(), MAX_HTTP_RESPONSE_BYTES)
            .collect()
            .await
            .map_err(|e| format!("HTTP enrichment body read failed: {e}"))?
            .to_bytes();
        let mut fields = Vec::new();
        if !mini_json::for_each_object_field(&body, |k, v| {
            fields.push((k.to_owned(), mini_json::value_as_string(v)));
        }) {
            return Err("HTTP enrichment body is not a valid JSON object".to_owned());
        }
        Ok(Some(fields))
    })
    .await
    .map_err(|_| format!("HTTP enrichment timed out for key '{key}' after {timeout:?}"))?
}

// ============================================================================
// 5. Metrics, Circuit Breaker, Bounded LRU TTL Cache & Registry
// ============================================================================

/// Lock-free runtime counters for async enrichment caches and backends.
#[derive(Debug, Default)]
pub struct EnrichMetrics {
    pub cache_hits: AtomicU64,
    pub cache_misses: AtomicU64,
    pub negative_hits: AtomicU64,
    pub backend_fetches: AtomicU64,
    pub backend_errors: AtomicU64,
    pub circuit_open_skips: AtomicU64,
}

impl EnrichMetrics {
    /// Append Prometheus exposition lines for async enrichment counters.
    pub fn render_prometheus(&self, out: &mut String) {
        let items: [(&str, &AtomicU64); 6] = [
            ("hallow_async_enrich_cache_hits_total", &self.cache_hits),
            ("hallow_async_enrich_cache_misses_total", &self.cache_misses),
            (
                "hallow_async_enrich_negative_hits_total",
                &self.negative_hits,
            ),
            (
                "hallow_async_enrich_backend_fetches_total",
                &self.backend_fetches,
            ),
            (
                "hallow_async_enrich_backend_errors_total",
                &self.backend_errors,
            ),
            (
                "hallow_async_enrich_circuit_open_skips_total",
                &self.circuit_open_skips,
            ),
        ];
        for (name, atom) in items {
            let _ = writeln!(out, "{name} {}", atom.load(Ordering::Relaxed));
        }
    }
}

/// Outcome of probing [`BoundedTtlCache`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheLookup {
    Hit(Vec<(String, String)>),
    NegativeHit,
    Miss,
}

#[derive(Debug)]
struct CircuitBreaker {
    failure_threshold: u32,
    cooldown_ms: u64,
    consecutive_failures: u32,
    open_until_ms: Option<u64>,
}

impl CircuitBreaker {
    const fn new(failure_threshold: u32, cooldown_ms: u64) -> Self {
        Self {
            failure_threshold,
            cooldown_ms,
            consecutive_failures: 0,
            open_until_ms: None,
        }
    }

    fn allow_request(&mut self, now_ms: u64) -> bool {
        if let Some(until) = self.open_until_ms {
            if now_ms < until {
                return false;
            }
            // Cooldown elapsed: allow a half-open probe while retaining failure count.
            self.open_until_ms = None;
        }
        true
    }

    fn is_open(&self, now_ms: u64) -> bool {
        self.open_until_ms.is_some_and(|until| now_ms < until)
    }

    fn record_success(&mut self) {
        self.consecutive_failures = 0;
        self.open_until_ms = None;
    }

    fn record_failure(&mut self, now_ms: u64) {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if self.failure_threshold > 0 && self.consecutive_failures >= self.failure_threshold {
            self.open_until_ms = Some(now_ms.saturating_add(self.cooldown_ms));
        }
    }
}

#[derive(Debug)]
struct CacheEntry {
    value: Option<Vec<(String, String)>>,
    expires_at_ms: u64,
    access_gen: u64,
}

#[derive(Debug)]
struct CacheInner {
    max_entries: usize,
    ttl_ms: u64,
    negative_ttl_ms: u64,
    next_gen: u64,
    entries: HashMap<String, CacheEntry>,
    lru_queue: VecDeque<(String, u64)>,
    breaker: CircuitBreaker,
}

impl CacheInner {
    fn bump_gen(&mut self) -> u64 {
        self.next_gen = self.next_gen.saturating_add(1);
        self.next_gen
    }

    fn push_lru(&mut self, key: &str, access_gen: u64) {
        self.lru_queue.push_back((key.to_owned(), access_gen));
        let compact_threshold = self.max_entries.saturating_mul(4).max(16);
        if self.lru_queue.len() > compact_threshold {
            let entries = &self.entries;
            self.lru_queue
                .retain(|(k, g)| entries.get(k).is_some_and(|e| e.access_gen == *g));
        }
    }

    fn evict_one_lru(&mut self) {
        while let Some((oldest_key, oldest_gen)) = self.lru_queue.pop_front() {
            if let Some(entry) = self.entries.get(&oldest_key)
                && entry.access_gen == oldest_gen
            {
                self.entries.remove(&oldest_key);
                return;
            }
        }
    }
}

/// Thread-safe bounded LRU TTL cache with positive/negative TTLs and a circuit breaker.
#[derive(Debug)]
pub struct BoundedTtlCache {
    inner: Mutex<CacheInner>,
}

impl BoundedTtlCache {
    /// Construct a bounded LRU TTL cache with an integrated circuit breaker.
    pub fn new(
        max_entries: usize,
        ttl_ms: u64,
        negative_ttl_ms: u64,
        failure_threshold: u32,
        cooldown_ms: u64,
    ) -> Self {
        Self {
            inner: Mutex::new(CacheInner {
                max_entries: max_entries.max(1),
                ttl_ms,
                negative_ttl_ms,
                next_gen: 0,
                entries: HashMap::new(),
                lru_queue: VecDeque::new(),
                breaker: CircuitBreaker::new(failure_threshold, cooldown_ms),
            }),
        }
    }

    /// Look up `key` at logical timestamp `now_ms`, updating LRU order and `metrics`.
    pub fn get(&self, key: &str, now_ms: u64, metrics: &EnrichMetrics) -> CacheLookup {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let expired = g
            .entries
            .get(key)
            .is_some_and(|entry| now_ms >= entry.expires_at_ms);
        if expired {
            g.entries.remove(key);
            metrics.cache_misses.fetch_add(1, Ordering::Relaxed);
            return CacheLookup::Miss;
        }
        let next_gen = g.bump_gen();
        if let Some(entry) = g.entries.get_mut(key) {
            entry.access_gen = next_gen;
            let result = if let Some(fields) = &entry.value {
                metrics.cache_hits.fetch_add(1, Ordering::Relaxed);
                CacheLookup::Hit(fields.clone())
            } else {
                metrics.negative_hits.fetch_add(1, Ordering::Relaxed);
                CacheLookup::NegativeHit
            };
            g.push_lru(key, next_gen);
            result
        } else {
            metrics.cache_misses.fetch_add(1, Ordering::Relaxed);
            CacheLookup::Miss
        }
    }

    /// Insert or refresh a positive (`Some`) or negative (`None`) cache entry.
    pub fn insert(&self, key: &str, value: Option<Vec<(String, String)>>, now_ms: u64) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let ttl = if value.is_some() {
            g.ttl_ms
        } else {
            g.negative_ttl_ms
        };
        let expires_at_ms = now_ms.saturating_add(ttl);
        if !g.entries.contains_key(key) && g.entries.len() >= g.max_entries {
            g.evict_one_lru();
        }
        let access_gen = g.bump_gen();
        g.entries.insert(
            key.to_owned(),
            CacheEntry {
                value,
                expires_at_ms,
                access_gen,
            },
        );
        g.push_lru(key, access_gen);
    }

    /// Number of entries currently stored (including not-yet-reaped expired entries).
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entries
            .len()
    }

    /// Returns `true` when the cache holds zero entries.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Check the circuit breaker before issuing a backend fetch, recording skips on open.
    pub fn allow_backend_fetch(&self, now_ms: u64, metrics: &EnrichMetrics) -> bool {
        let allowed = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .breaker
            .allow_request(now_ms);
        if !allowed {
            metrics.circuit_open_skips.fetch_add(1, Ordering::Relaxed);
        }
        allowed
    }

    /// Report a successful backend call, closing any open or half-open circuit breaker.
    pub fn record_success(&self) {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .breaker
            .record_success();
    }

    /// Report a failed backend call, tripping the circuit breaker at `failure_threshold`.
    pub fn record_failure(&self, now_ms: u64) {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .breaker
            .record_failure(now_ms);
    }

    /// Returns `true` if the circuit breaker is currently open at `now_ms`.
    pub fn is_circuit_open(&self, now_ms: u64) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .breaker
            .is_open(now_ms)
    }
}

#[derive(Debug)]
struct RedisEntry {
    cfg: RedisEnrichConfig,
    cache: BoundedTtlCache,
}

#[derive(Debug)]
struct HttpEntry {
    cfg: HttpEnrichConfig,
    client: HallowHttpClient,
    cache: BoundedTtlCache,
}

#[derive(Debug)]
struct RegistryState {
    redis: HashMap<String, RedisEntry>,
    http: HashMap<String, HttpEntry>,
    metrics: Arc<EnrichMetrics>,
    in_flight: Mutex<HashSet<String>>,
}

impl RegistryState {
    fn try_mark_in_flight(&self, tag: String) -> bool {
        self.in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(tag)
    }

    fn clear_in_flight(&self, tag: &str) {
        self.in_flight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(tag);
    }

    async fn fetch_and_cache_redis(
        &self,
        conn: &str,
        key: &str,
        now_ms: u64,
    ) -> Result<Option<Vec<(String, String)>>, String> {
        let Some(entry) = self.redis.get(conn) else {
            return Err(format!("unknown Redis enrichment connection '{conn}'"));
        };
        if !entry.cache.allow_backend_fetch(now_ms, &self.metrics) {
            return Err(format!("circuit breaker open for Redis '{conn}'"));
        }
        self.metrics.backend_fetches.fetch_add(1, Ordering::Relaxed);
        match redis_fetch_key(&entry.cfg, key).await {
            Ok(fields) => {
                entry.cache.record_success();
                entry.cache.insert(key, fields.clone(), now_ms);
                Ok(fields)
            }
            Err(err) => {
                self.metrics.backend_errors.fetch_add(1, Ordering::Relaxed);
                entry.cache.record_failure(now_ms);
                Err(err)
            }
        }
    }

    async fn fetch_and_cache_http(
        &self,
        conn: &str,
        key: &str,
        now_ms: u64,
    ) -> Result<Option<Vec<(String, String)>>, String> {
        let Some(entry) = self.http.get(conn) else {
            return Err(format!("unknown HTTP enrichment connection '{conn}'"));
        };
        if !entry.cache.allow_backend_fetch(now_ms, &self.metrics) {
            return Err(format!("circuit breaker open for HTTP '{conn}'"));
        }
        self.metrics.backend_fetches.fetch_add(1, Ordering::Relaxed);
        match http_fetch_json(&entry.client, &entry.cfg, key).await {
            Ok(fields) => {
                entry.cache.record_success();
                entry.cache.insert(key, fields.clone(), now_ms);
                Ok(fields)
            }
            Err(err) => {
                self.metrics.backend_errors.fetch_add(1, Ordering::Relaxed);
                entry.cache.record_failure(now_ms);
                Err(err)
            }
        }
    }
}

struct InFlightGuard {
    state: Arc<RegistryState>,
    tag: String,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.state.clear_in_flight(&self.tag);
    }
}

#[derive(Debug)]
enum PrefetchJob {
    Redis {
        conn: String,
        key: String,
        tag: String,
    },
    Http {
        conn: String,
        key: String,
        tag: String,
    },
}

/// Registry managing named Redis and HTTP enrichment connectors, caches, and
/// bounded non-blocking background prefetching.
#[derive(Debug)]
pub struct AsyncEnrichRegistry {
    state: Arc<RegistryState>,
    prefetch_tx: Mutex<Option<mpsc::Sender<PrefetchJob>>>,
}

impl AsyncEnrichRegistry {
    /// Build and validate a registry from declarative Redis and HTTP enrichment configs.
    ///
    /// # Errors
    /// Returns a descriptive error on empty/duplicate names, invalid modes/headers,
    /// or TLS/HTTP client initialization failures.
    pub fn new(redis: &[RedisEnrichConfig], http: &[HttpEnrichConfig]) -> Result<Self, String> {
        let mut redis_map = HashMap::with_capacity(redis.len());
        for cfg in redis {
            validate_redis_config(cfg)?;
            let name = cfg.name.trim().to_owned();
            if redis_map.contains_key(&name) {
                return Err(format!("duplicate Redis enrichment name '{name}'"));
            }
            let cache = BoundedTtlCache::new(
                cfg.max_entries,
                cfg.ttl_ms,
                cfg.negative_ttl_ms,
                cfg.failure_threshold,
                cfg.cooldown_ms,
            );
            redis_map.insert(
                name,
                RedisEntry {
                    cfg: cfg.clone(),
                    cache,
                },
            );
        }

        let mut http_map = HashMap::with_capacity(http.len());
        for cfg in http {
            validate_http_config(cfg)?;
            let name = cfg.name.trim().to_owned();
            if http_map.contains_key(&name) {
                return Err(format!("duplicate HTTP enrichment name '{name}'"));
            }
            let client = build_http_client(&cfg.tls, false).map_err(|e| e.to_string())?;
            let cache = BoundedTtlCache::new(
                cfg.max_entries,
                cfg.ttl_ms,
                cfg.negative_ttl_ms,
                cfg.failure_threshold,
                cfg.cooldown_ms,
            );
            http_map.insert(
                name,
                HttpEntry {
                    cfg: cfg.clone(),
                    client,
                    cache,
                },
            );
        }

        Ok(Self {
            state: Arc::new(RegistryState {
                redis: redis_map,
                http: http_map,
                metrics: Arc::new(EnrichMetrics::default()),
                in_flight: Mutex::new(HashSet::new()),
            }),
            prefetch_tx: Mutex::new(None),
        })
    }

    /// Returns `true` if no Redis or HTTP enrichment connections are configured.
    pub fn is_empty(&self) -> bool {
        self.state.redis.is_empty() && self.state.http.is_empty()
    }

    /// Shared lock-free enrichment metrics handle.
    pub fn metrics(&self) -> &Arc<EnrichMetrics> {
        &self.state.metrics
    }

    /// Deterministically seed (or negative-seed with `None`) a connection's cache entry.
    pub fn seed_cache(
        &self,
        conn: &str,
        key: &str,
        fields: Option<Vec<(String, String)>>,
        now_ms: u64,
    ) {
        if let Some(entry) = self.state.redis.get(conn) {
            entry.cache.insert(key, fields.clone(), now_ms);
        }
        if let Some(entry) = self.state.http.get(conn) {
            entry.cache.insert(key, fields, now_ms);
        }
    }

    /// Strictly non-blocking Redis enrichment lookup on the hot path.
    ///
    /// On cache hit, stamps each `(field, value)` under `prefix + field` onto `tape`
    /// and returns the count stamped. On cache miss, enqueues a bounded background
    /// prefetch task if a Tokio runtime handle is active and returns `0`.
    pub fn enrich_redis_cached(
        &self,
        conn: &str,
        tape: &mut EventTape,
        event_idx: usize,
        key: &str,
        prefix: &str,
        now_ms: u64,
    ) -> usize {
        let Some(entry) = self.state.redis.get(conn) else {
            return 0;
        };
        match entry.cache.get(key, now_ms, &self.state.metrics) {
            CacheLookup::Hit(fields) => stamp_fields(tape, event_idx, prefix, &fields),
            CacheLookup::NegativeHit => 0,
            CacheLookup::Miss => {
                if entry.cache.is_circuit_open(now_ms) {
                    self.state
                        .metrics
                        .circuit_open_skips
                        .fetch_add(1, Ordering::Relaxed);
                } else {
                    let tag = format!("r:{conn}\0{key}");
                    self.enqueue_prefetch(PrefetchJob::Redis {
                        conn: conn.to_owned(),
                        key: key.to_owned(),
                        tag,
                    });
                }
                0
            }
        }
    }

    /// Strictly non-blocking HTTP JSON enrichment lookup on the hot path.
    ///
    /// On cache hit, stamps each `(field, value)` under `prefix + field` onto `tape`
    /// and returns the count stamped. On cache miss, enqueues a bounded background
    /// prefetch task if a Tokio runtime handle is active and returns `0`.
    pub fn enrich_http_cached(
        &self,
        conn: &str,
        tape: &mut EventTape,
        event_idx: usize,
        key: &str,
        prefix: &str,
        now_ms: u64,
    ) -> usize {
        let Some(entry) = self.state.http.get(conn) else {
            return 0;
        };
        match entry.cache.get(key, now_ms, &self.state.metrics) {
            CacheLookup::Hit(fields) => stamp_fields(tape, event_idx, prefix, &fields),
            CacheLookup::NegativeHit => 0,
            CacheLookup::Miss => {
                if entry.cache.is_circuit_open(now_ms) {
                    self.state
                        .metrics
                        .circuit_open_skips
                        .fetch_add(1, Ordering::Relaxed);
                } else {
                    let tag = format!("h:{conn}\0{key}");
                    self.enqueue_prefetch(PrefetchJob::Http {
                        conn: conn.to_owned(),
                        key: key.to_owned(),
                        tag,
                    });
                }
                0
            }
        }
    }

    /// Fetch `key` from Redis connection `conn` and store the outcome in its bounded cache.
    ///
    /// # Errors
    /// Returns an error if `conn` is unknown, the circuit breaker is open, or Redis fails.
    pub async fn fetch_and_cache_redis(
        &self,
        conn: &str,
        key: &str,
        now_ms: u64,
    ) -> Result<Option<Vec<(String, String)>>, String> {
        self.state.fetch_and_cache_redis(conn, key, now_ms).await
    }

    /// Fetch `key` from HTTP connection `conn` and store the outcome in its bounded cache.
    ///
    /// # Errors
    /// Returns an error if `conn` is unknown, the circuit breaker is open, or HTTP fails.
    pub async fn fetch_and_cache_http(
        &self,
        conn: &str,
        key: &str,
        now_ms: u64,
    ) -> Result<Option<Vec<(String, String)>>, String> {
        self.state.fetch_and_cache_http(conn, key, now_ms).await
    }

    fn enqueue_prefetch(&self, job: PrefetchJob) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let tag = match &job {
            PrefetchJob::Redis { tag, .. } | PrefetchJob::Http { tag, .. } => tag.clone(),
        };
        if !self.state.try_mark_in_flight(tag.clone()) {
            return;
        }
        let mut slot = self
            .prefetch_tx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let need_spawn = slot.as_ref().is_none_or(mpsc::Sender::is_closed);
        if need_spawn {
            let (tx, rx) = mpsc::channel(MAX_PREFETCH_QUEUE);
            spawn_prefetch_worker(&handle, Arc::downgrade(&self.state), rx);
            *slot = Some(tx);
        }
        if let Some(tx) = slot.as_ref()
            && tx.try_send(job).is_err()
        {
            self.state.clear_in_flight(&tag);
        }
    }
}

fn spawn_prefetch_worker(
    handle: &tokio::runtime::Handle,
    weak_state: Weak<RegistryState>,
    mut rx: mpsc::Receiver<PrefetchJob>,
) {
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_PREFETCHES));
    handle.spawn(async move {
        while let Some(job) = rx.recv().await {
            let Some(state) = weak_state.upgrade() else {
                break;
            };
            let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
                break;
            };
            tokio::spawn(async move {
                let _permit = permit;
                let now_ms = unix_now_ns() / 1_000_000;
                match job {
                    PrefetchJob::Redis { conn, key, tag } => {
                        let _guard = InFlightGuard {
                            state: Arc::clone(&state),
                            tag,
                        };
                        let _ = state.fetch_and_cache_redis(&conn, &key, now_ms).await;
                    }
                    PrefetchJob::Http { conn, key, tag } => {
                        let _guard = InFlightGuard {
                            state: Arc::clone(&state),
                            tag,
                        };
                        let _ = state.fetch_and_cache_http(&conn, &key, now_ms).await;
                    }
                }
            });
        }
    });
}

fn stamp_fields(
    tape: &mut EventTape,
    event_idx: usize,
    prefix: &str,
    fields: &[(String, String)],
) -> usize {
    let mut stamped = 0usize;
    let mut key_buf = String::new();
    for (k, v) in fields {
        key_buf.clear();
        key_buf.push_str(prefix);
        key_buf.push_str(k);
        if tape.set_str(event_idx, key_buf.as_bytes(), v.as_bytes()) {
            stamped += 1;
        }
    }
    stamped
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tape::EventKind;
    use tokio::net::TcpListener;

    fn now_ms() -> u64 {
        unix_now_ns() / 1_000_000
    }

    async fn spawn_mock_redis<F>(mut handler: F) -> (String, tokio::task::JoinHandle<()>)
    where
        F: FnMut(Vec<String>) -> Vec<u8> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let handle = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = Vec::with_capacity(1024);
                let mut chunk = [0u8; 1024];
                loop {
                    while let Ok(Some((frame, consumed))) = parse_resp_frame(&buf) {
                        buf.drain(..consumed);
                        let args = match frame {
                            RespValue::Array(items) => items
                                .into_iter()
                                .map(|v| match v {
                                    RespValue::Bulk(b) => String::from_utf8_lossy(&b).into_owned(),
                                    RespValue::Simple(s) => s,
                                    _ => String::new(),
                                })
                                .collect(),
                            _ => Vec::new(),
                        };
                        let resp = handler(args);
                        if sock.write_all(&resp).await.is_err() {
                            return;
                        }
                        let _ = sock.flush().await;
                    }
                    match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
            }
        });
        (addr, handle)
    }

    async fn spawn_mock_http<F>(mut handler: F) -> (String, tokio::task::JoinHandle<()>)
    where
        F: FnMut(String, String) -> (u16, String) + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let handle = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = Vec::with_capacity(2048);
                let mut chunk = [0u8; 1024];
                loop {
                    match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                    let req = String::from_utf8_lossy(&buf).into_owned();
                    if req.contains("\r\n\r\n") {
                        let first_line = req.lines().next().unwrap_or("");
                        let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                        let (status, body) = handler(path.to_owned(), req);
                        let reason = match status {
                            200 => "OK",
                            404 => "Not Found",
                            _ => "Internal Server Error",
                        };
                        let reply = format!(
                            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = sock.write_all(reply.as_bytes()).await;
                        let _ = sock.flush().await;
                        break;
                    }
                }
            }
        });
        (addr, handle)
    }

    #[test]
    fn resp_codec_handles_resp2_resp3_partial_and_bounds() {
        let cmd = encode_resp_command(&[b"HGETALL", b"user:42"]);
        assert_eq!(cmd, b"*2\r\n$7\r\nHGETALL\r\n$7\r\nuser:42\r\n");

        assert_eq!(
            parse_resp_frame(b"+OK\r\n").unwrap(),
            Some((RespValue::Simple("OK".to_owned()), 5))
        );
        assert_eq!(
            parse_resp_frame(b"-ERR boom\r\n").unwrap(),
            Some((RespValue::Error("ERR boom".to_owned()), 11))
        );
        assert_eq!(
            parse_resp_frame(b":-7\r\n").unwrap(),
            Some((RespValue::Integer(-7), 5))
        );
        assert_eq!(
            parse_resp_frame(b"$-1\r\n").unwrap(),
            Some((RespValue::Null, 5))
        );
        assert_eq!(
            parse_resp_frame(b"_\r\n").unwrap(),
            Some((RespValue::Null, 3))
        );
        assert_eq!(
            parse_resp_frame(b"*-1\r\n").unwrap(),
            Some((RespValue::Null, 5))
        );
        assert_eq!(
            parse_resp_frame(b"%-1\r\n").unwrap(),
            Some((RespValue::Null, 5))
        );
        assert_eq!(
            parse_resp_frame(b"#t\r\n").unwrap(),
            Some((RespValue::Simple("true".to_owned()), 4))
        );
        assert_eq!(
            parse_resp_frame(b"#f\r\n").unwrap(),
            Some((RespValue::Simple("false".to_owned()), 4))
        );
        assert_eq!(
            parse_resp_frame(b",3.5\r\n").unwrap(),
            Some((RespValue::Simple("3.5".to_owned()), 6))
        );
        assert_eq!(
            parse_resp_frame(b"~2\r\n+a\r\n+b\r\n").unwrap(),
            Some((
                RespValue::Array(vec![
                    RespValue::Simple("a".to_owned()),
                    RespValue::Simple("b".to_owned()),
                ]),
                12
            ))
        );
        assert_eq!(
            parse_resp_frame(b"%1\r\n$4\r\nrole\r\n$5\r\nadmin\r\n").unwrap(),
            Some((
                RespValue::Map(vec![(
                    RespValue::Bulk(b"role".to_vec()),
                    RespValue::Bulk(b"admin".to_vec()),
                )]),
                25
            ))
        );
        // Embedded bare CR without LF before CRLF
        assert_eq!(
            parse_resp_frame(b"+a\rb\r\n").unwrap(),
            Some((RespValue::Simple("a\rb".to_owned()), 6))
        );

        // Partial frames return Ok(None)
        assert_eq!(parse_resp_frame(b"").unwrap(), None);
        assert_eq!(parse_resp_frame(b"+OK\r").unwrap(), None);
        assert_eq!(parse_resp_frame(b"$5\r\nabc").unwrap(), None);
        assert_eq!(parse_resp_frame(b"*2\r\n+a\r\n").unwrap(), None);
        assert_eq!(parse_resp_frame(b"%1\r\n+a\r\n").unwrap(), None);
        assert_eq!(parse_resp_frame(b"%1\r\n").unwrap(), None);

        // Safety bounds & malformed frames
        assert!(parse_resp_frame(b"$1048577\r\n").is_err());
        assert!(parse_resp_frame(b"$-2\r\n").is_err());
        assert!(parse_resp_frame(b"$2\r\nabXX").is_err());
        assert!(parse_resp_frame(b":abc\r\n").is_err());
        assert!(parse_resp_frame(b":\xff\r\n").is_err());
        assert!(parse_resp_frame(b"_x\r\n").is_err());
        assert!(parse_resp_frame(b"#z\r\n").is_err());
        assert!(parse_resp_frame(b"!err\r\n").is_err());
        assert!(parse_resp_frame(b"*65537\r\n").is_err());

        // Nesting depth > 16 fails cleanly
        let mut deep = Vec::new();
        for _ in 0..=MAX_RESP_DEPTH + 1 {
            deep.extend_from_slice(b"*1\r\n");
        }
        deep.extend_from_slice(b"+x\r\n");
        assert!(parse_resp_frame(&deep).is_err());

        // Config URL / percent-encoding & helpers
        assert_eq!(percent_encode_key("a/b c~1-_.z"), "a%2Fb%20c~1-_.z");
        assert_eq!(
            build_http_url("http://127.0.0.1/u/${key}/meta", "a b").unwrap(),
            "http://127.0.0.1/u/a%20b/meta"
        );
        assert_eq!(
            build_http_url("http://127.0.0.1/u/", "x/y").unwrap(),
            "http://127.0.0.1/u/x%2Fy"
        );
        assert!(build_http_url("  ", "k").is_err());
        assert_eq!(extract_host("[::1]:6379"), "::1");
        assert_eq!(extract_host("redis.local:6380"), "redis.local");
        assert_eq!(effective_auth_header_name(""), "Authorization");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn config_validation_and_cache_lru_ttl_breaker_metrics() {
        // Default structs deserialize cleanly under deny_unknown_fields
        let r: RedisEnrichConfig = toml::from_str("name = \"r1\"").unwrap();
        assert_eq!(r.addr, "127.0.0.1:6379");
        assert_eq!(r.mode, "hgetall");
        let h: HttpEnrichConfig =
            toml::from_str("name = \"h1\"\nurl_template = \"http://x/${key}\"").unwrap();
        assert_eq!(h.auth_header, "Authorization");
        assert_eq!(h.timeout_ms, 1_000);

        // Validation errors
        assert!(AsyncEnrichRegistry::new(&[RedisEnrichConfig::default()], &[]).is_err());
        assert!(
            AsyncEnrichRegistry::new(
                &[RedisEnrichConfig {
                    name: "r".to_owned(),
                    addr: String::new(),
                    ..Default::default()
                }],
                &[]
            )
            .is_err()
        );
        assert!(
            AsyncEnrichRegistry::new(
                &[RedisEnrichConfig {
                    name: "r".to_owned(),
                    mode: "scan".to_owned(),
                    ..Default::default()
                }],
                &[]
            )
            .is_err()
        );
        assert!(
            AsyncEnrichRegistry::new(
                &[
                    RedisEnrichConfig {
                        name: "r".to_owned(),
                        ..Default::default()
                    },
                    RedisEnrichConfig {
                        name: "r".to_owned(),
                        ..Default::default()
                    },
                ],
                &[]
            )
            .is_err()
        );
        assert!(
            AsyncEnrichRegistry::new(
                &[RedisEnrichConfig {
                    name: "rtls".to_owned(),
                    tls_enabled: true,
                    tls: ClientTlsConfig {
                        ca_path: "/nonexistent/ca.pem".to_owned(),
                        ..Default::default()
                    },
                    ..Default::default()
                }],
                &[]
            )
            .is_err()
        );
        assert!(AsyncEnrichRegistry::new(&[], &[HttpEnrichConfig::default()]).is_err());
        assert!(
            AsyncEnrichRegistry::new(
                &[],
                &[HttpEnrichConfig {
                    name: "h".to_owned(),
                    url_template: String::new(),
                    ..Default::default()
                }]
            )
            .is_err()
        );
        assert!(
            AsyncEnrichRegistry::new(
                &[],
                &[HttpEnrichConfig {
                    name: "h".to_owned(),
                    url_template: "http://x/${key}".to_owned(),
                    auth_header: "bad header\n".to_owned(),
                    ..Default::default()
                }]
            )
            .is_err()
        );
        assert!(
            AsyncEnrichRegistry::new(
                &[],
                &[
                    HttpEnrichConfig {
                        name: "h".to_owned(),
                        url_template: "http://x/${key}".to_owned(),
                        ..Default::default()
                    },
                    HttpEnrichConfig {
                        name: "h".to_owned(),
                        url_template: "http://x/${key}".to_owned(),
                        ..Default::default()
                    },
                ]
            )
            .is_err()
        );

        let empty = AsyncEnrichRegistry::new(&[], &[]).unwrap();
        assert!(empty.is_empty());

        // Bounded LRU eviction + TTL + negative TTL + compaction + breaker
        let metrics = EnrichMetrics::default();
        let cache = BoundedTtlCache::new(2, 1_000, 200, 2, 500);
        assert!(cache.is_empty());
        cache.insert("k1", Some(vec![("a".to_owned(), "1".to_owned())]), 100);
        cache.insert("k2", None, 100);
        assert_eq!(cache.len(), 2);

        // Touch k1 so k2 becomes least-recently-used
        assert_eq!(
            cache.get("k1", 150, &metrics),
            CacheLookup::Hit(vec![("a".to_owned(), "1".to_owned())])
        );
        cache.insert("k3", Some(vec![("c".to_owned(), "3".to_owned())]), 160);
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.get("k2", 170, &metrics), CacheLookup::Miss);
        assert_eq!(
            cache.get("k1", 170, &metrics),
            CacheLookup::Hit(vec![("a".to_owned(), "1".to_owned())])
        );
        // Compact LRU queue by issuing repeated hits
        for _ in 0..20 {
            let _ = cache.get("k1", 170, &metrics);
        }
        // Negative TTL hit then expiration
        cache.insert("neg", None, 200);
        assert_eq!(cache.get("neg", 350, &metrics), CacheLookup::NegativeHit);
        assert_eq!(cache.get("neg", 450, &metrics), CacheLookup::Miss);
        // Positive expiration
        assert_eq!(cache.get("k3", 1_200, &metrics), CacheLookup::Miss);

        // Circuit breaker open, skip, half-open recovery
        assert!(cache.allow_backend_fetch(1_000, &metrics));
        cache.record_failure(1_000);
        assert!(!cache.is_circuit_open(1_000));
        cache.record_failure(1_010);
        assert!(cache.is_circuit_open(1_100));
        assert!(!cache.allow_backend_fetch(1_200, &metrics));
        assert!(cache.allow_backend_fetch(1_510, &metrics));
        cache.record_failure(1_510);
        assert!(cache.is_circuit_open(1_600));
        assert!(cache.allow_backend_fetch(2_010, &metrics));
        cache.record_success();
        assert!(!cache.is_circuit_open(2_010));

        let mut prom = String::new();
        metrics.render_prometheus(&mut prom);
        assert!(prom.contains("hallow_async_enrich_cache_hits_total 22"));
        assert!(prom.contains("hallow_async_enrich_negative_hits_total 1"));
        assert!(prom.contains("hallow_async_enrich_circuit_open_skips_total 1"));
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn redis_live_resp2_and_resp3_auth_select_get_hgetall_mget_and_errors() {
        let (addr, server) = spawn_mock_redis(|args| match args.first().map(String::as_str) {
            Some("AUTH") => {
                let acl_ok = args.len() == 3 && args[1] == "reader" && args[2] == "demo-pass";
                let pw_ok = args.len() == 2 && args[1] == "demo-pass";
                if acl_ok || pw_ok {
                    b"+OK\r\n".to_vec()
                } else {
                    b"-ERR wrongpass\r\n".to_vec()
                }
            }
            Some("SELECT") => {
                if args.get(1).map(String::as_str) == Some("2") {
                    b"+OK\r\n".to_vec()
                } else {
                    b"-ERR bad db\r\n".to_vec()
                }
            }
            Some("GET") => match args.get(1).map(String::as_str) {
                Some("json") => {
                    let b = r#"{"tier":"gold","region":"us-west"}"#;
                    format!("${}\r\n{b}\r\n", b.len()).into_bytes()
                }
                Some("plain") => b"$5\r\nhello\r\n".to_vec(),
                Some("simple") => b"+ok-val\r\n".to_vec(),
                Some("int") => b":42\r\n".to_vec(),
                Some("miss") => b"_\r\n".to_vec(),
                Some("err") => b"-ERR boom\r\n".to_vec(),
                _ => b"$-1\r\n".to_vec(),
            },
            Some("HGETALL") => match args.get(1).map(String::as_str) {
                Some("resp2") => b"*4\r\n$4\r\nrole\r\n$3\r\nsre\r\n$3\r\nver\r\n:3\r\n".to_vec(),
                Some("resp3") => {
                    b"%2\r\n$4\r\nteam\r\n$4\r\ncore\r\n$5\r\nowner\r\n+alice\r\n".to_vec()
                }
                Some("empty") => b"*0\r\n".to_vec(),
                Some("empty_map") => b"%0\r\n".to_vec(),
                Some("null") => b"_\r\n".to_vec(),
                Some("odd") => b"*1\r\n$1\r\na\r\n".to_vec(),
                Some("err") => b"-ERR hfail\r\n".to_vec(),
                _ => b"$-1\r\n".to_vec(),
            },
            Some("MGET") => {
                if args.get(1).map(String::as_str) == Some("err") {
                    b"-ERR mfail\r\n".to_vec()
                } else {
                    b"*3\r\n$3\r\none\r\n_\r\n:2\r\n".to_vec()
                }
            }
            _ => b"-ERR unknown\r\n".to_vec(),
        })
        .await;

        let base = RedisEnrichConfig {
            name: "r".to_owned(),
            addr: addr.clone(),
            username: "reader".to_owned(),
            password: "demo-pass".to_owned(),
            db: 2,
            mode: "get".to_owned(),
            ..Default::default()
        };

        assert_eq!(
            redis_fetch_key(&base, "json").await.unwrap(),
            Some(vec![
                ("tier".to_owned(), "gold".to_owned()),
                ("region".to_owned(), "us-west".to_owned()),
            ])
        );
        assert_eq!(
            redis_fetch_key(&base, "plain").await.unwrap(),
            Some(vec![("value".to_owned(), "hello".to_owned())])
        );
        assert_eq!(
            redis_fetch_key(&base, "simple").await.unwrap(),
            Some(vec![("value".to_owned(), "ok-val".to_owned())])
        );
        assert_eq!(
            redis_fetch_key(&base, "int").await.unwrap(),
            Some(vec![("value".to_owned(), "42".to_owned())])
        );
        assert_eq!(redis_fetch_key(&base, "miss").await.unwrap(), None);
        assert!(redis_fetch_key(&base, "err").await.is_err());

        // Password-only AUTH + HGETALL RESP2 & RESP3
        let hash_cfg = RedisEnrichConfig {
            username: String::new(),
            mode: "hgetall".to_owned(),
            ..base.clone()
        };
        assert_eq!(
            redis_fetch_key(&hash_cfg, "resp2").await.unwrap(),
            Some(vec![
                ("role".to_owned(), "sre".to_owned()),
                ("ver".to_owned(), "3".to_owned()),
            ])
        );
        assert_eq!(
            redis_fetch_key(&hash_cfg, "resp3").await.unwrap(),
            Some(vec![
                ("team".to_owned(), "core".to_owned()),
                ("owner".to_owned(), "alice".to_owned()),
            ])
        );
        assert_eq!(redis_fetch_key(&hash_cfg, "empty").await.unwrap(), None);
        assert_eq!(redis_fetch_key(&hash_cfg, "empty_map").await.unwrap(), None);
        assert_eq!(redis_fetch_key(&hash_cfg, "null").await.unwrap(), None);
        assert!(redis_fetch_key(&hash_cfg, "odd").await.is_err());
        assert!(redis_fetch_key(&hash_cfg, "err").await.is_err());

        // MGET empty, success, and error
        assert_eq!(
            redis_mget(&hash_cfg, &[]).await.unwrap(),
            Vec::<Option<String>>::new()
        );
        assert_eq!(
            redis_mget(&hash_cfg, &["a", "b", "c"]).await.unwrap(),
            vec![Some("one".to_owned()), None, Some("2".to_owned())]
        );
        assert!(redis_mget(&hash_cfg, &["err"]).await.is_err());

        // Bad AUTH / SELECT replies
        let bad_auth = RedisEnrichConfig {
            password: "wrong".to_owned(),
            ..base.clone()
        };
        assert!(redis_fetch_key(&bad_auth, "plain").await.is_err());
        let bad_db = RedisEnrichConfig {
            db: 9,
            ..base.clone()
        };
        assert!(redis_fetch_key(&bad_db, "plain").await.is_err());

        // Direct decode edge branches
        assert_eq!(
            decode_get_bytes(b"{not-json"),
            vec![("value".to_owned(), "{not-json".to_owned())]
        );
        assert!(decode_get_value(RespValue::Array(vec![])).is_err());
        assert!(decode_hgetall_value(RespValue::Integer(1)).is_err());
        assert_eq!(resp_scalar_to_string(RespValue::Null).unwrap(), "");
        assert!(resp_scalar_to_string(RespValue::Error("e".to_owned())).is_err());
        assert!(resp_scalar_to_string(RespValue::Array(vec![])).is_err());

        // Unexpected non-array reply to MGET & immediate EOF before reply
        let (weird_addr, weird_server) = spawn_mock_redis(|_| b"+NOT_ARRAY\r\n".to_vec()).await;
        let weird_cfg = RedisEnrichConfig {
            name: "weird".to_owned(),
            addr: weird_addr,
            ..Default::default()
        };
        assert!(redis_mget(&weird_cfg, &["a"]).await.is_err());
        weird_server.abort();

        let eof_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let eof_addr = eof_listener.local_addr().unwrap().to_string();
        let eof_server = tokio::spawn(async move {
            if let Ok((mut sock, _)) = eof_listener.accept().await {
                let _ = sock.shutdown().await;
            }
        });
        let eof_cfg = RedisEnrichConfig {
            name: "eof".to_owned(),
            addr: eof_addr,
            mode: "get".to_owned(),
            ..Default::default()
        };
        assert!(redis_fetch_key(&eof_cfg, "k").await.is_err());
        eof_server.abort();

        // Redis circuit breaker trip, open skip, and Redis/HTTP seed_cache negative hit
        let bad_port_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = bad_port_listener.local_addr().unwrap().to_string();
        drop(bad_port_listener);
        let dead_redis = RedisEnrichConfig {
            name: "r_dead".to_owned(),
            addr: dead_addr,
            failure_threshold: 1,
            cooldown_ms: 500,
            timeout_ms: 200,
            ..Default::default()
        };
        let r_reg = AsyncEnrichRegistry::new(&[dead_redis], &[]).unwrap();
        let mut r_tape = EventTape::default();
        let r_ev = r_tape.push_event(EventKind::Log, 1, 9, b"svc", b"body");
        r_reg.seed_cache("r_dead", "neg", None, 100);
        assert_eq!(
            r_reg.enrich_redis_cached("r_dead", &mut r_tape, r_ev, "neg", "r.", 110),
            0
        );
        assert!(
            r_reg
                .fetch_and_cache_redis("r_dead", "k", 200)
                .await
                .is_err()
        );
        assert!(
            r_reg
                .fetch_and_cache_redis("r_dead", "k", 250)
                .await
                .is_err()
        );
        assert_eq!(
            r_reg.enrich_redis_cached("r_dead", &mut r_tape, r_ev, "miss", "r.", 250),
            0
        );

        server.abort();
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn http_fetch_and_registry_non_blocking_prefetch_and_circuit_breaker() {
        let (http_addr, http_server) = spawn_mock_http(|path, raw_req| {
            let has_bearer = raw_req
                .to_ascii_lowercase()
                .contains("authorization: bearer unit-bearer");
            let has_custom = raw_req.to_ascii_lowercase().contains("x-api-key: key-123");
            if path == "/users/alice%20smith" && has_bearer {
                (200, r#"{"plan":"pro","org":"acme"}"#.to_owned())
            } else if path == "/users/custom" && has_custom {
                (200, r#"{"tier":"vip"}"#.to_owned())
            } else if path == "/users/missing" {
                (404, r#"{"error":"nope"}"#.to_owned())
            } else if path == "/users/badjson" {
                (200, "not-json".to_owned())
            } else {
                (500, r#"{"error":"boom"}"#.to_owned())
            }
        })
        .await;

        let (redis_addr, redis_server) =
            spawn_mock_redis(|args| match args.first().map(String::as_str) {
                Some("HGETALL") if args.get(1).map(String::as_str) == Some("u1") => {
                    b"%1\r\n$3\r\nenv\r\n$4\r\nprod\r\n".to_vec()
                }
                _ => b"*0\r\n".to_vec(),
            })
            .await;

        let r_cfg = RedisEnrichConfig {
            name: "redis_main".to_owned(),
            addr: redis_addr,
            mode: "hgetall".to_owned(),
            ttl_ms: 60_000,
            negative_ttl_ms: 10_000,
            failure_threshold: 2,
            cooldown_ms: 500,
            ..Default::default()
        };
        let h_cfg = HttpEnrichConfig {
            name: "http_main".to_owned(),
            url_template: format!("http://{http_addr}/users/${{key}}"),
            token: "unit-bearer".to_owned(),
            ttl_ms: 60_000,
            negative_ttl_ms: 10_000,
            failure_threshold: 2,
            cooldown_ms: 500,
            ..Default::default()
        };

        // Custom auth header branch via direct http_fetch_json
        let client = build_http_client(&ClientTlsConfig::default(), false).unwrap();
        let custom_cfg = HttpEnrichConfig {
            auth_header: "X-API-Key".to_owned(),
            token: "key-123".to_owned(),
            ..h_cfg.clone()
        };
        assert_eq!(
            http_fetch_json(&client, &custom_cfg, "custom")
                .await
                .unwrap(),
            Some(vec![("tier".to_owned(), "vip".to_owned())])
        );
        assert!(http_fetch_json(&client, &h_cfg, "badjson").await.is_err());

        let reg = AsyncEnrichRegistry::new(&[r_cfg], &[h_cfg]).unwrap();
        assert!(!reg.is_empty());

        let mut tape = EventTape::default();
        let ev0 = tape.push_event(EventKind::Log, 1, 9, b"api", b"hi");

        // Unknown connections return 0 / Err cleanly
        assert_eq!(
            reg.enrich_redis_cached("nope", &mut tape, ev0, "k", "r.", 100),
            0
        );
        assert_eq!(
            reg.enrich_http_cached("nope", &mut tape, ev0, "k", "h.", 100),
            0
        );
        assert!(reg.fetch_and_cache_redis("nope", "k", 100).await.is_err());
        assert!(reg.fetch_and_cache_http("nope", "k", 100).await.is_err());

        // Seeded cache stamps immediately onto EventTape (both Redis and HTTP)
        reg.seed_cache(
            "redis_main",
            "seeded",
            Some(vec![("role".to_owned(), "eng".to_owned())]),
            100,
        );
        reg.seed_cache(
            "http_main",
            "hseeded",
            Some(vec![("dept".to_owned(), "infra".to_owned())]),
            100,
        );
        assert_eq!(
            reg.enrich_redis_cached("redis_main", &mut tape, ev0, "seeded", "user.", 110),
            1
        );
        assert_eq!(
            reg.enrich_http_cached("http_main", &mut tape, ev0, "hseeded", "http.", 110),
            1
        );
        assert_eq!(tape.get_str(ev0, b"user.role"), Some(b"eng".as_slice()));
        assert_eq!(tape.get_str(ev0, b"http.dept"), Some(b"infra".as_slice()));

        // Non-blocking miss enqueues background prefetch for Redis and HTTP
        let t = now_ms();
        assert_eq!(
            reg.enrich_redis_cached("redis_main", &mut tape, ev0, "u1", "r.", t),
            0
        );
        // Duplicate miss while in-flight is deduplicated cleanly
        assert_eq!(
            reg.enrich_redis_cached("redis_main", &mut tape, ev0, "u1", "r.", t),
            0
        );
        assert_eq!(
            reg.enrich_http_cached("http_main", &mut tape, ev0, "alice smith", "h.", t),
            0
        );

        let mut redis_ok = false;
        let mut http_ok = false;
        for _ in 0..50 {
            let check = now_ms();
            if !redis_ok
                && reg.enrich_redis_cached("redis_main", &mut tape, ev0, "u1", "r.", check) == 1
            {
                redis_ok = true;
            }
            if !http_ok
                && reg.enrich_http_cached("http_main", &mut tape, ev0, "alice smith", "h.", check)
                    == 2
            {
                http_ok = true;
            }
            if redis_ok && http_ok {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(redis_ok, "background Redis prefetch should populate cache");
        assert!(http_ok, "background HTTP prefetch should populate cache");
        assert_eq!(tape.get_str(ev0, b"r.env"), Some(b"prod".as_slice()));
        assert_eq!(tape.get_str(ev0, b"h.plan"), Some(b"pro".as_slice()));
        assert_eq!(tape.get_str(ev0, b"h.org"), Some(b"acme".as_slice()));

        // HTTP 404 negative caches cleanly
        assert_eq!(
            reg.fetch_and_cache_http("http_main", "missing", 1_000)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            reg.enrich_http_cached("http_main", &mut tape, ev0, "missing", "h.", 1_100),
            0
        );

        // HTTP 500 trips circuit breaker -> skips -> cooldown recovery
        assert!(
            reg.fetch_and_cache_http("http_main", "fail", 2_000)
                .await
                .is_err()
        );
        assert!(
            reg.fetch_and_cache_http("http_main", "fail", 2_010)
                .await
                .is_err()
        );
        assert!(
            reg.fetch_and_cache_http("http_main", "fail", 2_100)
                .await
                .is_err()
        );
        assert_eq!(
            reg.enrich_http_cached("http_main", &mut tape, ev0, "uncached", "h.", 2_100),
            0
        );
        // After cooldown, half-open fetch succeeds and closes breaker
        assert_eq!(
            reg.fetch_and_cache_http("http_main", "alice smith", 2_600)
                .await
                .unwrap(),
            Some(vec![
                ("plan".to_owned(), "pro".to_owned()),
                ("org".to_owned(), "acme".to_owned()),
            ])
        );
        assert!(reg.metrics().circuit_open_skips.load(Ordering::Relaxed) >= 2);
        assert!(reg.metrics().backend_errors.load(Ordering::Relaxed) >= 2);

        http_server.abort();
        redis_server.abort();
    }

    #[tokio::test]
    async fn redis_tls_connect_failure_and_timeout_errors() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        // Server accepts then stalls forever to exercise timeout path
        let stall = tokio::spawn(async move {
            let Ok((_sock, _)) = listener.accept().await else {
                return;
            };
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let slow_cfg = RedisEnrichConfig {
            name: "slow".to_owned(),
            addr: addr.clone(),
            timeout_ms: 40,
            mode: "get".to_owned(),
            ..Default::default()
        };
        assert!(redis_fetch_key(&slow_cfg, "k").await.is_err());

        // TLS against plaintext server sending non-TLS bytes fails handshake immediately
        let bad_tls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bad_tls_addr = bad_tls_listener.local_addr().unwrap().to_string();
        let bad_tls_srv = tokio::spawn(async move {
            if let Ok((mut sock, _)) = bad_tls_listener.accept().await {
                let _ = sock.write_all(b"NOT-TLS\r\n").await;
                let _ = sock.flush().await;
            }
        });
        let tls_cfg = RedisEnrichConfig {
            addr: bad_tls_addr,
            tls_enabled: true,
            timeout_ms: 500,
            ..slow_cfg
        };
        assert!(redis_fetch_key(&tls_cfg, "k").await.is_err());
        bad_tls_srv.abort();

        stall.abort();
    }
}
