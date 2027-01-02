//! Pure-safe scheduled `SaaS` & Cloud REST collectors (`#![forbid(unsafe_code)]`, 0 new crates).
//!
//! Supports scheduled polling with:
//! - Auth modes: `none`, `bearer`, `ssws` (`Okta`), `api_key`, `basic` (pure-Rust Base64),
//!   and `oauth2_client_credentials` (automatic token exchange + expiry-aware caching).
//! - Pagination modes: RFC 5988 `Link: <...>; rel="next"`, JSON cursor / `nextLink`
//!   (`@odata.nextLink`, `next_cursor`, `nextRecordsUrl`, nested `meta.pagination.after`),
//!   and `page_number`.
//! - Rate-limit backoff: honors HTTP `429 Too Many Requests` + `Retry-After` header.
//! - Built-in `SaaS` collector presets: `okta_system_log`, `crowdstrike_falcon`, `github_audit`,
//!   `m365_entra`, `wiz`, `palo_alto`, `salesforce`, `workday`, `cloudflare`, and `generic_rest`.
//! - Live single-page dry-run preview ([`dry_run_collector`]) for the Web Console & `POST /api/v1/collectors/test`.
//! - Atomic crash-safe cursor checkpoint file (`tmp + rename`) keyed by collector `name`.

use crate::config::{ClientTlsConfig, LogLevel};
use crate::destinations::push_json_str;
use crate::obslog::log_event;
use crate::sources::streaming::percent_encode_form;
use crate::sources::{
    API_TIMEOUT, OtlpLogBatchEncoder, SourceMetrics, SourceSink, mini_json, resolve_secret,
};
use crate::tls::read_body;
use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_TYPE, LINK, RETRY_AFTER, USER_AGENT};
use http::{HeaderName, Method, Request, StatusCode};
use http_body_util::Full;
use serde::Deserialize;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::timeout;

const MAX_COLLECTOR_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
const MAX_RETRY_AFTER_SECS: u64 = 60;

/// Declarative `[[sources.collectors]]` scheduled SaaS/REST collector configuration.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RestCollectorConfig {
    /// Unique collector name (also used as checkpoint key and fallback `service.name`).
    pub name: String,
    pub enabled: bool,
    /// Built-in `SaaS` preset: `generic_rest`, `okta_system_log`, `crowdstrike_falcon`,
    /// `github_audit`, `m365_entra`, `wiz`, `palo_alto`, `salesforce`, `workday`, or `cloudflare`.
    pub preset: String,
    /// Endpoint URL to poll.
    pub url: String,
    /// HTTP method (`GET` default, or `POST` with optional `request_body`).
    pub method: String,
    pub request_body: String,
    /// Polling interval in milliseconds (defaults to `60_000` ms = 60s).
    pub interval_ms: u64,
    /// Safety cap on pages fetched per scheduled poll cycle.
    pub max_pages_per_run: usize,
    /// Auth mode: `none`, `bearer`, `ssws`, `api_key`, `basic`, `oauth2_client_credentials`.
    pub auth_mode: String,
    /// Header name for `api_key` auth (defaults to `"X-API-Key"`).
    pub auth_header: String,
    pub token: String,
    pub token_env: String,
    pub basic_username: String,
    pub oauth_token_url: String,
    pub oauth_client_id: String,
    pub oauth_client_secret: String,
    pub oauth_client_secret_env: String,
    pub oauth_scope: String,
    /// Pagination mode: `auto`, `link_header`, `json_cursor`, `page_number`, or `none`.
    pub pagination_mode: String,
    /// Top-level JSON array field containing event records (empty = root array or preset default).
    pub items_field: String,
    /// JSON field (supports dotted path like `"meta.pagination.after"`) containing next cursor/URL.
    pub next_cursor_field: String,
    /// Query parameter name when appending a non-URL cursor token (e.g. `"after"`, `"cursor"`).
    pub cursor_query_param: String,
    /// Query parameter name for `page_number` pagination (default `"page"`).
    pub page_query_param: String,
    /// Optional crash-safe JSON checkpoint file storing saved cursors across restarts.
    pub checkpoint_path: String,
    pub default_service: String,
    pub tls: ClientTlsConfig,
}

impl Default for RestCollectorConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            enabled: false,
            preset: "generic_rest".to_owned(),
            url: String::new(),
            method: "GET".to_owned(),
            request_body: String::new(),
            interval_ms: 60_000,
            max_pages_per_run: 10,
            auth_mode: "none".to_owned(),
            auth_header: "X-API-Key".to_owned(),
            token: String::new(),
            token_env: String::new(),
            basic_username: String::new(),
            oauth_token_url: String::new(),
            oauth_client_id: String::new(),
            oauth_client_secret: String::new(),
            oauth_client_secret_env: String::new(),
            oauth_scope: String::new(),
            pagination_mode: "auto".to_owned(),
            items_field: String::new(),
            next_cursor_field: String::new(),
            cursor_query_param: "cursor".to_owned(),
            page_query_param: "page".to_owned(),
            checkpoint_path: String::new(),
            default_service: String::new(),
            tls: ClientTlsConfig::default(),
        }
    }
}

/// Handle to live scheduled REST collector tasks.
#[derive(Debug)]
pub struct CollectorsHandle {
    tasks: Vec<JoinHandle<()>>,
}

impl CollectorsHandle {
    /// Wait for all collector scheduler tasks to flush checkpoints and stop.
    pub async fn join(mut self) {
        for t in self.tasks.drain(..) {
            let _ = t.await;
        }
    }
}

#[derive(Debug, Clone)]
struct EffectivePreset {
    auth_mode: String,
    pagination_mode: String,
    items_field: String,
    next_cursor_field: String,
    cursor_query_param: String,
    extra_header: Option<(&'static str, &'static str)>,
}

#[allow(clippy::too_many_lines)]
fn resolve_preset(cfg: &RestCollectorConfig) -> EffectivePreset {
    let (def_auth, def_pag, def_items, def_next, def_cparam, extra) =
        match cfg.preset.trim().to_ascii_lowercase().as_str() {
            "okta_system_log" => ("ssws", "link_header", "", "", "after", None),
            "crowdstrike_falcon" => (
                "oauth2_client_credentials",
                "json_cursor",
                "resources",
                "meta.pagination.after",
                "after",
                None,
            ),
            "github_audit" => (
                "bearer",
                "link_header",
                "",
                "",
                "after",
                Some(("x-github-api-version", "2022-11-28")),
            ),
            "m365_entra" => (
                "oauth2_client_credentials",
                "json_cursor",
                "value",
                "@odata.nextLink",
                "skiptoken",
                None,
            ),
            "wiz" => (
                "oauth2_client_credentials",
                "json_cursor",
                "items",
                "pageInfo.endCursor",
                "after",
                None,
            ),
            "palo_alto" => (
                "api_key",
                "json_cursor",
                "result",
                "next_cursor",
                "cursor",
                None,
            ),
            "salesforce" => (
                "oauth2_client_credentials",
                "json_cursor",
                "records",
                "nextRecordsUrl",
                "cursor",
                None,
            ),
            "workday" => (
                "oauth2_client_credentials",
                "json_cursor",
                "data",
                "next",
                "cursor",
                None,
            ),
            "cloudflare" => (
                "bearer",
                "json_cursor",
                "result",
                "result_info.cursor",
                "cursor",
                None,
            ),
            _ => ("none", "auto", "", "next_cursor", "cursor", None),
        };

    let auth_mode = if cfg.auth_mode != "none" && !cfg.auth_mode.is_empty() {
        cfg.auth_mode.clone()
    } else {
        def_auth.to_owned()
    };
    let pagination_mode = if cfg.pagination_mode != "auto" && !cfg.pagination_mode.is_empty() {
        cfg.pagination_mode.clone()
    } else {
        def_pag.to_owned()
    };
    let items_field = if cfg.items_field.is_empty() {
        def_items.to_owned()
    } else {
        cfg.items_field.clone()
    };
    let next_cursor_field = if cfg.next_cursor_field.is_empty() {
        def_next.to_owned()
    } else {
        cfg.next_cursor_field.clone()
    };
    let cursor_query_param = if cfg.cursor_query_param == "cursor" && def_cparam != "cursor" {
        def_cparam.to_owned()
    } else {
        cfg.cursor_query_param.clone()
    };

    EffectivePreset {
        auth_mode,
        pagination_mode,
        items_field,
        next_cursor_field,
        cursor_query_param,
        extra_header: extra,
    }
}

/// Pure-Rust standard Base64 encoder (RFC 4648) for HTTP Basic authentication.
pub fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Extract the URL of `rel="next"` from an RFC 5988 HTTP `Link` header.
pub fn parse_link_header_next(header_val: &str) -> Option<String> {
    for part in header_val.split(',') {
        let part = part.trim();
        let has_next = part.split(';').skip(1).any(|param| {
            let p = param.trim();
            p.eq_ignore_ascii_case("rel=\"next\"") || p.eq_ignore_ascii_case("rel=next")
        });
        if has_next
            && let Some(start) = part.find('<')
            && let Some(end) = part[start + 1..].find('>')
        {
            let url = &part[start + 1..start + 1 + end];
            if !url.is_empty() {
                return Some(url.to_owned());
            }
        }
    }
    None
}

/// Resolve a dotted JSON path (e.g. `"meta.pagination.after"` or `"@odata.nextLink"`) inside a JSON object.
pub fn extract_json_string_path(json: &[u8], dotted_path: &str) -> Option<String> {
    if dotted_path.is_empty() {
        return None;
    }
    // Check direct key first (handles keys containing dots like `"@odata.nextLink"`!)
    let mut direct: Option<String> = None;
    let _ = mini_json::for_each_object_field(json, |k, v| {
        if k == dotted_path && v != b"null" {
            let s = mini_json::value_as_string(v);
            if !s.is_empty() {
                direct = Some(s);
            }
        }
    });
    if direct.is_some() {
        return direct;
    }

    // Walk nested dotted segments
    let mut cur: &[u8] = json;
    for seg in dotted_path.split('.') {
        let mut next: Option<&[u8]> = None;
        let _ = mini_json::for_each_object_field(cur, |k, v| {
            if k == seg {
                next = Some(v);
            }
        });
        cur = next?;
    }
    if cur == b"null" {
        return None;
    }
    let s = mini_json::value_as_string(cur);
    if s.is_empty() { None } else { Some(s) }
}

/// Extract individual JSON record slices from a collector response body
/// (root array, the array in `items_field`, or without that a usual one or the object itself).
fn extract_collector_items<'a>(body: &'a [u8], items_field: &str) -> Vec<&'a [u8]> {
    let mut pos = 0usize;
    mini_json::skip_ws(body, &mut pos);
    let trimmed = &body[pos..];
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut items = Vec::new();
    if trimmed.starts_with(b"[") {
        let _ = mini_json::for_each_array_item(trimmed, |item| items.push(item));
        return items;
    }
    if trimmed.starts_with(b"{") {
        let mut arr_slice: Option<&[u8]> = None;
        let _ = mini_json::for_each_object_field(trimmed, |k, v| {
            let matches = if items_field.is_empty() {
                matches!(
                    k,
                    "events" | "records" | "items" | "value" | "resources" | "data" | "result"
                )
            } else {
                k == items_field
            };
            if matches && v.starts_with(b"[") && arr_slice.is_none() {
                arr_slice = Some(v);
            }
        });
        if let Some(arr) = arr_slice {
            let _ = mini_json::for_each_array_item(arr, |item| items.push(item));
            return items;
        }
        // (an empty page can come without its list)
        if items_field.is_empty() {
            items.push(trimmed);
        }
    }
    items
}

/// Extract event JSON records from a REST collector response (root array, named array field,
/// or single JSON object fallback) into an OTLP log batch.
pub fn decode_collector_response(
    body: &[u8],
    items_field: &str,
    service: &str,
    collector_name: &str,
    preset: &str,
) -> Option<(Bytes, usize)> {
    let items = extract_collector_items(body, items_field);
    if items.is_empty() {
        return None;
    }
    let mut enc = OtlpLogBatchEncoder::new("hallow.source.collector");
    let attrs: [(&[u8], &[u8]); 2] = [
        (b"collector.name", collector_name.as_bytes()),
        (b"collector.preset", preset.as_bytes()),
    ];
    for item in items {
        enc.push_record(service.as_bytes(), 0, 9, b"INFO", item, &attrs);
    }
    enc.finish()
}

fn append_query_param(base_url: &str, key: &str, val: &str) -> String {
    let sep = if base_url.contains('?') { '&' } else { '?' };
    let mut out = String::with_capacity(base_url.len() + key.len() + val.len() + 8);
    out.push_str(base_url);
    out.push(sep);
    out.push_str(key);
    out.push('=');
    for &b in val.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// The server of an address, with the way to talk to it.
fn server_of(url: &str) -> Option<(String, String)> {
    let uri = url.parse::<http::Uri>().ok()?;
    let part = |part: &str| part.to_ascii_lowercase();
    Some((part(uri.scheme_str()?), part(uri.authority()?.as_str())))
}

fn resolve_next_url(base_url: &str, cursor_or_url: &str, query_param: &str) -> String {
    if cursor_or_url.starts_with("http://") || cursor_or_url.starts_with("https://") {
        cursor_or_url.to_owned()
    } else if cursor_or_url.starts_with('/') {
        // Relative path (e.g. Salesforce `nextRecordsUrl`)
        if let Ok(uri) = base_url.parse::<http::Uri>()
            && let (Some(scheme), Some(auth)) = (uri.scheme_str(), uri.authority())
        {
            return format!("{scheme}://{auth}{cursor_or_url}");
        }
        append_query_param(base_url, query_param, cursor_or_url)
    } else {
        append_query_param(base_url, query_param, cursor_or_url)
    }
}

fn load_collector_cursor(path: &str, name: &str) -> Option<String> {
    if path.trim().is_empty() {
        return None;
    }
    let raw = std::fs::read(path).ok()?;
    let mut found = None;
    let _ = mini_json::for_each_object_field(&raw, |k, v| {
        if k == name {
            let s = mini_json::value_as_string(v);
            if !s.is_empty() {
                found = Some(s);
            }
        }
    });
    found
}

fn save_collector_cursor(path: &str, name: &str, cursor: &str) {
    // Several collectors can have the same file.
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());
    if path.trim().is_empty() {
        return;
    }
    let _turn = ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner);
    let mut map: HashMap<String, String> = HashMap::new();
    if let Ok(raw) = std::fs::read(path) {
        let _ = mini_json::for_each_object_field(&raw, |k, v| {
            map.insert(k.to_owned(), mini_json::value_as_string(v));
        });
    }
    map.insert(name.to_owned(), cursor.to_owned());
    let mut out = String::from("{");
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort();
    for (i, k) in keys.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let ek = k.replace('\\', "\\\\").replace('"', "\\\"");
        let ev = map[*k].replace('\\', "\\\\").replace('"', "\\\"");
        let _ = write!(out, "\"{ek}\":\"{ev}\"");
    }
    out.push('}');
    let tmp = format!("{path}.tmp");
    if std::fs::write(&tmp, out.as_bytes()).is_ok() {
        let _ = std::fs::rename(&tmp, path);
    }
}

struct OAuthTokenCache {
    access_token: String,
    expires_at: Instant,
}

async fn acquire_oauth2_token(
    client: &crate::tls::HallowHttpClient,
    cfg: &RestCollectorConfig,
    cache: &mut Option<OAuthTokenCache>,
) -> Option<String> {
    if let Some(c) = cache
        && Instant::now() < c.expires_at
    {
        return Some(c.access_token.clone());
    }
    if cfg.oauth_token_url.trim().is_empty() || cfg.oauth_client_id.trim().is_empty() {
        return None;
    }
    let secret = resolve_secret(&cfg.oauth_client_secret_env, &cfg.oauth_client_secret)?;
    let mut form = format!(
        "grant_type=client_credentials&client_id={}&client_secret={}",
        percent_encode_form(cfg.oauth_client_id.trim()),
        percent_encode_form(&secret)
    );
    if !cfg.oauth_scope.trim().is_empty() {
        let scope = percent_encode_form(cfg.oauth_scope.trim());
        let _ = write!(form, "&scope={scope}");
    }
    let req = Request::builder()
        .method(Method::POST)
        .uri(cfg.oauth_token_url.trim())
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(USER_AGENT, "hallow-collector/0.8")
        .body(Full::new(Bytes::from(form)))
        .ok()?;
    let resp = timeout(API_TIMEOUT, client.request(req)).await.ok()?.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let bytes = read_body(resp, MAX_COLLECTOR_RESPONSE_BYTES, API_TIMEOUT).await?;
    let mut access_token = String::new();
    let mut expires_in = 3600u64;
    let _ = mini_json::for_each_object_field(&bytes, |k, v| match k {
        "access_token" => access_token = mini_json::value_as_string(v),
        "expires_in" => {
            expires_in = mini_json::value_as_string(v).parse::<u64>().unwrap_or(3600);
        }
        _ => {}
    });
    if access_token.is_empty() {
        return None;
    }
    let ttl = Duration::from_secs(expires_in.saturating_sub(30).max(5));
    *cache = Some(OAuthTokenCache {
        access_token: access_token.clone(),
        expires_at: Instant::now() + ttl,
    });
    Some(access_token)
}

/// Where the next page is.
struct Page {
    url: String,
    /// For the body of a `POST`, which is where most servers look for it then.
    cursor: Option<String>,
}

impl Page {
    fn first(url: String) -> Self {
        Self { url, cursor: None }
    }

    fn after(cfg: &RestCollectorConfig, preset: &EffectivePreset, cursor: &str) -> Self {
        let param = &preset.cursor_query_param;
        if cfg.method.eq_ignore_ascii_case("POST") && !cursor.contains("://") {
            return Self {
                url: append_query_param(cfg.url.trim(), param, cursor),
                cursor: Some(cursor.to_owned()),
            };
        }
        Self::first(resolve_next_url(cfg.url.trim(), cursor, param))
    }
}

/// `body` with the place of the next page: among the `variables` of a GraphQL query, or else in the
/// object itself.
fn with_cursor(body: &str, name: &str, cursor: &str) -> String {
    let parsed = serde_json::from_str(body.trim());
    let Ok(serde_json::Value::Object(mut object)) = parsed else {
        return body.to_owned();
    };
    let cursor = serde_json::Value::from(cursor);
    let is_graphql = object.contains_key("query");
    if is_graphql && !object.contains_key("variables") {
        object.insert("variables".to_owned(), serde_json::json!({}));
    }
    match object
        .get_mut("variables")
        .and_then(serde_json::Value::as_object_mut)
    {
        Some(variables) => variables.insert(name.to_owned(), cursor),
        None => object.insert(name.to_owned(), cursor),
    };
    serde_json::Value::Object(object).to_string()
}

async fn build_collector_request(
    client: &crate::tls::HallowHttpClient,
    cfg: &RestCollectorConfig,
    preset: &EffectivePreset,
    page: &Page,
    oauth_cache: &mut Option<OAuthTokenCache>,
) -> Result<Request<Full<Bytes>>, String> {
    let method = if cfg.method.eq_ignore_ascii_case("POST") {
        Method::POST
    } else {
        Method::GET
    };
    let mut req_b = Request::builder()
        .method(method.clone())
        .uri(&page.url)
        .header(
            USER_AGENT,
            concat!("hallow-collector/", env!("CARGO_PKG_VERSION")),
        );
    if let Some((hk, hv)) = preset.extra_header {
        req_b = req_b.header(hk, hv);
    }

    match preset.auth_mode.as_str() {
        "bearer" => {
            if let Some(tok) = resolve_secret(&cfg.token_env, &cfg.token) {
                req_b = req_b.header(AUTHORIZATION, format!("Bearer {tok}"));
            }
        }
        "ssws" => {
            if let Some(tok) = resolve_secret(&cfg.token_env, &cfg.token) {
                req_b = req_b.header(AUTHORIZATION, format!("SSWS {tok}"));
            }
        }
        "api_key" => {
            if let Some(tok) = resolve_secret(&cfg.token_env, &cfg.token)
                && let Ok(hname) = HeaderName::from_bytes(cfg.auth_header.trim().as_bytes())
            {
                req_b = req_b.header(hname, tok);
            }
        }
        "basic" => {
            let pass = resolve_secret(&cfg.token_env, &cfg.token).unwrap_or_default();
            let raw = format!("{}:{pass}", cfg.basic_username);
            req_b = req_b.header(
                AUTHORIZATION,
                format!("Basic {}", encode_base64(raw.as_bytes())),
            );
        }
        "oauth2_client_credentials" => {
            let Some(tok) = acquire_oauth2_token(client, cfg, oauth_cache).await else {
                return Err("oauth2_client_credentials token exchange failed".to_owned());
            };
            req_b = req_b.header(AUTHORIZATION, format!("Bearer {tok}"));
        }
        _ => {}
    }

    let body_bytes = if method == Method::POST {
        req_b = req_b.header(CONTENT_TYPE, "application/json");
        Bytes::from(match &page.cursor {
            Some(cursor) => with_cursor(&cfg.request_body, &preset.cursor_query_param, cursor),
            None => cfg.request_body.clone(),
        })
    } else {
        Bytes::new()
    };
    req_b
        .body(Full::new(body_bytes))
        .map_err(|e| format!("failed to build collector HTTP request: {e}"))
}

/// Live single-page dry-run result returned by [`dry_run_collector`] and `POST /api/v1/collectors/test`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectorDryRunReport {
    pub ok: bool,
    pub preset: String,
    pub effective_auth_mode: String,
    pub effective_pagination_mode: String,
    pub status_code: u16,
    pub latency_ms: u64,
    pub records_found: usize,
    pub samples: Vec<String>,
    pub next_cursor: Option<String>,
    pub error: Option<String>,
}

impl CollectorDryRunReport {
    /// Serialize the dry-run report as compact JSON for the Control Plane & Web Console.
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(256);
        let _ = write!(
            out,
            "{{\"ok\":{},\"status_code\":{},\"latency_ms\":{},\"records_found\":{},\"preset\":",
            self.ok, self.status_code, self.latency_ms, self.records_found
        );
        push_json_str(&mut out, &self.preset);
        out.push_str(",\"effective_auth_mode\":");
        push_json_str(&mut out, &self.effective_auth_mode);
        out.push_str(",\"effective_pagination_mode\":");
        push_json_str(&mut out, &self.effective_pagination_mode);
        out.push_str(",\"next_cursor\":");
        match self.next_cursor {
            Some(ref c) => push_json_str(&mut out, c),
            None => out.push_str("null"),
        }
        out.push_str(",\"error\":");
        match self.error {
            Some(ref e) => push_json_str(&mut out, e),
            None => out.push_str("null"),
        }
        out.push_str(",\"samples\":[");
        for (i, s) in self.samples.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            push_json_str(&mut out, s);
        }
        out.push_str("]}");
        out
    }
}

/// Parse a `POST /api/v1/collectors/test` payload (JSON object or TOML) into a
/// [`RestCollectorConfig`] and bounded `max_records` sample cap (`1..=10`).
///
/// # Errors
/// Returns a diagnostic string when `url` is missing or the payload cannot be parsed.
pub fn parse_collector_dry_run_request(
    body: &[u8],
) -> Result<(RestCollectorConfig, usize), String> {
    let mut cfg = RestCollectorConfig::default();
    let mut max_records = 5usize;
    let mut embedded_toml = String::new();
    let trimmed = body
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map_or(&body[..0], |i| &body[i..]);
    if trimmed.is_empty() {
        return Err("collector test body must not be empty".to_owned());
    }
    if trimmed.starts_with(b"{") {
        let ok = mini_json::for_each_object_field(trimmed, |k, v| match k {
            "config_toml" => embedded_toml = mini_json::value_as_string(v),
            "max_records" => {
                if let Ok(s) = std::str::from_utf8(v)
                    && let Ok(n) = s.trim().parse::<usize>()
                {
                    max_records = n.clamp(1, 10);
                }
            }
            "name" => cfg.name = mini_json::value_as_string(v),
            "preset" => cfg.preset = mini_json::value_as_string(v),
            "url" => cfg.url = mini_json::value_as_string(v),
            "method" => cfg.method = mini_json::value_as_string(v),
            "request_body" => cfg.request_body = mini_json::value_as_string(v),
            "auth_mode" => cfg.auth_mode = mini_json::value_as_string(v),
            "auth_header" => cfg.auth_header = mini_json::value_as_string(v),
            "token" => cfg.token = mini_json::value_as_string(v),
            "token_env" => cfg.token_env = mini_json::value_as_string(v),
            "basic_username" => cfg.basic_username = mini_json::value_as_string(v),
            "oauth_token_url" => cfg.oauth_token_url = mini_json::value_as_string(v),
            "oauth_client_id" => cfg.oauth_client_id = mini_json::value_as_string(v),
            "oauth_client_secret" => cfg.oauth_client_secret = mini_json::value_as_string(v),
            "oauth_client_secret_env" => {
                cfg.oauth_client_secret_env = mini_json::value_as_string(v);
            }
            "oauth_scope" => cfg.oauth_scope = mini_json::value_as_string(v),
            "pagination_mode" => cfg.pagination_mode = mini_json::value_as_string(v),
            "items_field" => cfg.items_field = mini_json::value_as_string(v),
            "next_cursor_field" => cfg.next_cursor_field = mini_json::value_as_string(v),
            "cursor_query_param" => cfg.cursor_query_param = mini_json::value_as_string(v),
            "page_query_param" => cfg.page_query_param = mini_json::value_as_string(v),
            _ => {}
        });
        if !ok {
            return Err("invalid collector test JSON payload".to_owned());
        }
        if !embedded_toml.trim().is_empty() {
            cfg = toml::from_str(&embedded_toml)
                .map_err(|e| format!("invalid collector config_toml: {e}"))?;
        }
    } else {
        let raw = std::str::from_utf8(trimmed)
            .map_err(|_| "collector test payload must be UTF-8".to_owned())?;
        cfg = toml::from_str(raw).map_err(|e| format!("invalid collector TOML: {e}"))?;
    }

    if cfg.preset.trim().is_empty() {
        "generic_rest".clone_into(&mut cfg.preset);
    }
    if cfg.name.trim().is_empty() {
        cfg.name.clone_from(&cfg.preset);
    }
    let url = cfg.url.trim();
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err("collector url must start with http:// or https://".to_owned());
    }
    Ok((cfg, max_records))
}

/// Fetch one live sample page from a `SaaS` / REST collector (bounded to 8s and `max_records <= 10`)
/// without mutating checkpoints or ingest queues.
#[allow(clippy::too_many_lines)]
pub async fn dry_run_collector(
    cfg: &RestCollectorConfig,
    max_records: usize,
) -> CollectorDryRunReport {
    let started = Instant::now();
    let preset = resolve_preset(cfg);
    let cap = max_records.clamp(1, 10);
    let mk_err = |status_code: u16, msg: String| CollectorDryRunReport {
        ok: false,
        preset: cfg.preset.clone(),
        effective_auth_mode: preset.auth_mode.clone(),
        effective_pagination_mode: preset.pagination_mode.clone(),
        status_code,
        latency_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        records_found: 0,
        samples: Vec::new(),
        next_cursor: None,
        error: Some(msg),
    };

    let client = match crate::tls::build_http_client(&cfg.tls, false) {
        Ok(c) => c,
        Err(e) => return mk_err(0, format!("invalid collector TLS config: {e}")),
    };
    let mut oauth_cache = None;
    let url = if preset.pagination_mode == "page_number" {
        append_query_param(cfg.url.trim(), &cfg.page_query_param, "1")
    } else {
        cfg.url.trim().to_owned()
    };
    let page = Page::first(url);
    let req = match build_collector_request(&client, cfg, &preset, &page, &mut oauth_cache).await {
        Ok(r) => r,
        Err(msg) => return mk_err(0, msg),
    };
    let resp = match tokio::time::timeout(Duration::from_secs(8), client.request(req)).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => return mk_err(0, format!("HTTP request failed: {e}")),
        Err(_) => return mk_err(0, "collector dry-run timed out after 8000 ms".to_owned()),
    };
    let status = resp.status();
    let status_code = status.as_u16();
    let link_next = resp
        .headers()
        .get(LINK)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_link_header_next);
    let Some(body) = read_body(resp, MAX_COLLECTOR_RESPONSE_BYTES, API_TIMEOUT).await else {
        return mk_err(
            status_code,
            "collector response is larger than 32 MiB or did not end in time".to_owned(),
        );
    };
    let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    if !status.is_success() {
        let snippet = String::from_utf8_lossy(&body[..body.len().min(200)]).into_owned();
        return CollectorDryRunReport {
            ok: false,
            preset: cfg.preset.clone(),
            effective_auth_mode: preset.auth_mode,
            effective_pagination_mode: preset.pagination_mode,
            status_code,
            latency_ms,
            records_found: 0,
            samples: Vec::new(),
            next_cursor: None,
            error: Some(if snippet.trim().is_empty() {
                format!("HTTP {status_code}")
            } else {
                format!("HTTP {status_code}: {}", snippet.trim())
            }),
        };
    }

    let items = extract_collector_items(&body, &preset.items_field);
    let records_found = items.len();
    let samples: Vec<String> = items
        .into_iter()
        .take(cap)
        .map(|slice| {
            let cut = slice.len().min(4096);
            String::from_utf8_lossy(&slice[..cut]).into_owned()
        })
        .collect();
    let next_cursor = match preset.pagination_mode.as_str() {
        "none" => None,
        "link_header" => link_next,
        "json_cursor" => extract_json_string_path(&body, &preset.next_cursor_field),
        "page_number" => (records_found > 0).then(|| "2".to_owned()),
        _ => link_next.or_else(|| extract_json_string_path(&body, &preset.next_cursor_field)),
    };

    CollectorDryRunReport {
        ok: true,
        preset: cfg.preset.clone(),
        effective_auth_mode: preset.auth_mode,
        effective_pagination_mode: preset.pagination_mode,
        status_code,
        latency_ms,
        records_found,
        samples,
        next_cursor,
        error: None,
    }
}

#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
async fn run_single_poll_cycle(
    client: &crate::tls::HallowHttpClient,
    cfg: &RestCollectorConfig,
    preset: &EffectivePreset,
    oauth_cache: &mut Option<OAuthTokenCache>,
    saved_cursor: &mut Option<String>,
    sink: &Arc<dyn SourceSink>,
    metrics: &Arc<SourceMetrics>,
    shutdown_rx: &mut watch::Receiver<bool>,
) {
    let svc = if cfg.default_service.is_empty() {
        cfg.name.as_str()
    } else {
        cfg.default_service.as_str()
    };
    let max_pages = cfg.max_pages_per_run.clamp(1, 200);
    let mut page_num = 1usize;
    let numbered = |number: usize| {
        let url = append_query_param(cfg.url.trim(), &cfg.page_query_param, &number.to_string());
        Page::first(url)
    };
    let mut next = match saved_cursor.as_deref() {
        Some(c) if preset.pagination_mode != "page_number" => Page::after(cfg, preset, c),
        Some(c) => {
            page_num = c.parse::<usize>().unwrap_or(1).max(1);
            numbered(page_num)
        }
        None if preset.pagination_mode == "page_number" => numbered(1),
        None => Page::first(cfg.url.trim().to_owned()),
    };

    for _page in 0..max_pages {
        if *shutdown_rx.borrow() {
            break;
        }
        // The token is only for the server in the settings.
        if server_of(&next.url) != server_of(cfg.url.trim()) {
            log_event(
                LogLevel::Error,
                "collector_page_on_other_server",
                &[("collector", cfg.name.as_str()), ("url", &next.url)],
            );
            break;
        }
        let Ok(req) = build_collector_request(client, cfg, preset, &next, oauth_cache).await else {
            if preset.auth_mode == "oauth2_client_credentials" {
                metrics.rejected_auth.fetch_add(1, Ordering::Relaxed);
            }
            break;
        };
        let Ok(Ok(resp)) = timeout(API_TIMEOUT, client.request(req)).await else {
            break;
        };

        // Honor 429 Too Many Requests + Retry-After header cleanly
        if resp.status() == StatusCode::TOO_MANY_REQUESTS {
            let wait_s = resp
                .headers()
                .get(RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(1)
                .min(MAX_RETRY_AFTER_SECS);
            // Allow sub-second test intervals via Retry-After: 0
            let wait_dur = if wait_s == 0 {
                Duration::from_millis(10)
            } else {
                Duration::from_secs(wait_s)
            };
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                () = tokio::time::sleep(wait_dur) => continue,
            }
        }
        if resp.status() == StatusCode::UNAUTHORIZED || resp.status() == StatusCode::FORBIDDEN {
            *oauth_cache = None;
            metrics.rejected_auth.fetch_add(1, Ordering::Relaxed);
            break;
        }
        if !resp.status().is_success() {
            break;
        }

        let link_next = resp
            .headers()
            .get(LINK)
            .and_then(|v| v.to_str().ok())
            .and_then(parse_link_header_next);

        let Some(body) = read_body(resp, MAX_COLLECTOR_RESPONSE_BYTES, API_TIMEOUT).await else {
            metrics.rejected_bad_payload.fetch_add(1, Ordering::Relaxed);
            break;
        };

        let mut emitted = 0usize;
        if let Some((otlp, n)) =
            decode_collector_response(&body, &preset.items_field, svc, &cfg.name, &cfg.preset)
        {
            if sink.send_logs(otlp) {
                metrics
                    .collector_events
                    .fetch_add(n as u64, Ordering::Relaxed);
                emitted = n;
            } else {
                metrics.backpressure_drops.fetch_add(1, Ordering::Relaxed);
                break;
            }
        }

        // Determine next page cursor / URL
        let last_cursor = saved_cursor.clone();
        match preset.pagination_mode.as_str() {
            "none" => break,
            "link_header" => {
                if let Some(url) = link_next {
                    *saved_cursor = Some(url.clone());
                    save_collector_cursor(&cfg.checkpoint_path, &cfg.name, &url);
                    next = Page::first(url);
                } else {
                    break;
                }
            }
            "json_cursor" => {
                if let Some(cur) = extract_json_string_path(&body, &preset.next_cursor_field) {
                    *saved_cursor = Some(cur.clone());
                    save_collector_cursor(&cfg.checkpoint_path, &cfg.name, &cur);
                    next = Page::after(cfg, preset, &cur);
                } else {
                    break;
                }
            }
            "page_number" => {
                if emitted == 0 {
                    break;
                }
                page_num += 1;
                let ps = page_num.to_string();
                *saved_cursor = Some(ps.clone());
                save_collector_cursor(&cfg.checkpoint_path, &cfg.name, &ps);
                next = numbered(page_num);
            }
            _ => {
                // "auto": try Link header first, then JSON cursor field
                if let Some(url) = link_next {
                    *saved_cursor = Some(url.clone());
                    save_collector_cursor(&cfg.checkpoint_path, &cfg.name, &url);
                    next = Page::first(url);
                } else if let Some(cur) = extract_json_string_path(&body, &preset.next_cursor_field)
                {
                    *saved_cursor = Some(cur.clone());
                    save_collector_cursor(&cfg.checkpoint_path, &cfg.name, &cur);
                    next = Page::after(cfg, preset, &cur);
                } else {
                    break;
                }
            }
        }
        // (some name the same place again until there is something new)
        if *saved_cursor == last_cursor {
            break;
        }
    }
}

/// Spawn all enabled scheduled `SaaS` / Cloud REST collectors.
///
/// # Errors
/// Returns `std::io::Error` if any enabled collector lacks `name` or `url` or has invalid TLS config.
pub fn spawn_rest_collectors(
    configs: &[RestCollectorConfig],
    sink: &Arc<dyn SourceSink>,
    metrics: &Arc<SourceMetrics>,
    shutdown_rx: &watch::Receiver<bool>,
) -> std::io::Result<CollectorsHandle> {
    let mut tasks = Vec::new();
    for cfg in configs {
        if !cfg.enabled {
            continue;
        }
        if cfg.name.trim().is_empty() || cfg.url.trim().is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "each enabled sources.collectors entry requires non-empty name and url",
            ));
        }
        let client = crate::tls::build_http_client(&cfg.tls, false)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
        let preset = resolve_preset(cfg);
        let cfg = cfg.clone();
        let sink_c = Arc::clone(sink);
        let metrics_c = Arc::clone(metrics);
        let mut srx = shutdown_rx.clone();

        tasks.push(tokio::spawn(async move {
            let interval = Duration::from_millis(cfg.interval_ms.clamp(25, 86_400_000));
            let mut oauth_cache: Option<OAuthTokenCache> = None;
            let mut saved_cursor = load_collector_cursor(&cfg.checkpoint_path, &cfg.name);
            loop {
                run_single_poll_cycle(
                    &client,
                    &cfg,
                    &preset,
                    &mut oauth_cache,
                    &mut saved_cursor,
                    &sink_c,
                    &metrics_c,
                    &mut srx,
                )
                .await;
                tokio::select! {
                    _ = srx.changed() => break,
                    () = tokio::time::sleep(interval) => {}
                }
            }
        }));
    }
    Ok(CollectorsHandle { tasks })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::scan_export_logs_request;
    use http::Response;
    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
    use std::convert::Infallible;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;
    use tokio::net::TcpListener;

    #[derive(Default)]
    struct CaptureSink {
        logs: Mutex<Vec<Bytes>>,
    }

    impl SourceSink for CaptureSink {
        fn send_logs(&self, otlp_payload: Bytes) -> bool {
            self.logs.lock().unwrap().push(otlp_payload);
            true
        }
        fn send_metrics(&self, _otlp_payload: Bytes) -> bool {
            true
        }
    }

    #[tokio::test]
    async fn the_same_place_again_ends_a_look() {
        let answer = r#"{"items":[],"next":"c1"}"#.to_owned();
        let (url, requests) = crate::test_server::start(vec![(200, answer)]).await;
        let cfg = RestCollectorConfig {
            url,
            items_field: "items".to_owned(),
            next_cursor_field: "next".to_owned(),
            pagination_mode: "json_cursor".to_owned(),
            ..RestCollectorConfig::default()
        };
        let tls = crate::config::ClientTlsConfig::default();
        let client = crate::tls::build_http_client(&tls, false).unwrap();
        let sink: Arc<dyn SourceSink> = Arc::new(CaptureSink::default());
        let (metrics, mut cursor) = (Arc::default(), None);
        let (_stop, mut stopped) = watch::channel(false);
        // The second request hears the same as the first, and a later look needs only one.
        for asked in [2, 3] {
            run_single_poll_cycle(
                &client,
                &cfg,
                &resolve_preset(&cfg),
                &mut None,
                &mut cursor,
                &sink,
                &metrics,
                &mut stopped,
            )
            .await;
            assert_eq!(requests.lock().unwrap().len(), asked);
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn live_rest_collectors_cover_oauth2_link_header_429_page_number_and_checkpoints() {
        // Spawn a multi-route mock SaaS server supporting:
        // - /oauth/token (OAuth2 client_credentials)
        // - /m365/audit (M365 Entra preset: @odata.nextLink pagination + value[])
        // - /okta/logs (Okta preset: SSWS auth + 429 Retry-After:0 once + Link rel="next")
        // - /falcon/events (CrowdStrike preset: nested meta.pagination.after + resources[])
        // - /pages (Basic auth + page_number pagination)
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let okta_429_hits = Arc::new(AtomicUsize::new(0));
        let token_hits = Arc::new(AtomicUsize::new(0));
        let okta_429_c = Arc::clone(&okta_429_hits);
        let token_hits_c = Arc::clone(&token_hits);

        let srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let o429 = Arc::clone(&okta_429_c);
                let thits = Arc::clone(&token_hits_c);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let o429 = Arc::clone(&o429);
                        let thits = Arc::clone(&thits);
                        async move {
                            let path = req.uri().path().to_owned();
                            let query = req.uri().query().unwrap_or("").to_owned();
                            let auth = req
                                .headers()
                                .get(AUTHORIZATION)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_owned();

                            if path == "/oauth/token" {
                                thits.fetch_add(1, Ordering::Relaxed);
                                let mut r = Response::new(Full::new(Bytes::from_static(
                                    br#"{"access_token":"demo-oauth-tok","expires_in":3600}"#,
                                )));
                                *r.status_mut() = StatusCode::OK;
                                return Ok::<_, Infallible>(r);
                            }

                            if path == "/m365/audit" {
                                if auth != "Bearer demo-oauth-tok" {
                                    let mut r = Response::new(Full::new(Bytes::new()));
                                    *r.status_mut() = StatusCode::UNAUTHORIZED;
                                    return Ok(r);
                                }
                                let body = if query.contains("p2") {
                                    r#"{"value":[{"op":"SignIn2"}]}"#.to_owned()
                                } else {
                                    format!(
                                        r#"{{"value":[{{"op":"SignIn1"}}],"@odata.nextLink":"http://{addr}/m365/audit?skiptoken=p2"}}"#
                                    )
                                };
                                return Ok(Response::new(Full::new(Bytes::from(body))));
                            }

                            if path == "/okta/logs" {
                                if auth != "SSWS okta-demo" {
                                    let mut r = Response::new(Full::new(Bytes::new()));
                                    *r.status_mut() = StatusCode::FORBIDDEN;
                                    return Ok(r);
                                }
                                if o429.fetch_add(1, Ordering::Relaxed) == 0 {
                                    let mut r = Response::new(Full::new(Bytes::new()));
                                    *r.status_mut() = StatusCode::TOO_MANY_REQUESTS;
                                    r.headers_mut()
                                        .insert(RETRY_AFTER, http::HeaderValue::from_static("0"));
                                    return Ok(r);
                                }
                                if query.contains("cursor=end") {
                                    return Ok(Response::new(Full::new(Bytes::from_static(
                                        br#"[{"actor":"bob"}]"#,
                                    ))));
                                }
                                let mut r = Response::new(Full::new(Bytes::from_static(
                                    br#"[{"actor":"alice"}]"#,
                                )));
                                r.headers_mut().insert(
                                    LINK,
                                    http::HeaderValue::from_str(&format!(
                                        "<http://{addr}/okta/logs?cursor=end>; rel=\"next\""
                                    ))
                                    .unwrap(),
                                );
                                return Ok(r);
                            }

                            if path == "/falcon/events" {
                                let body = if query.contains("after=tok2") {
                                    r#"{"resources":[{"det":2}],"meta":{"pagination":{"after":null}}}"#
                                } else {
                                    r#"{"resources":[{"det":1}],"meta":{"pagination":{"after":"tok2"}}}"#
                                };
                                return Ok(Response::new(Full::new(Bytes::from_static(
                                    body.as_bytes(),
                                ))));
                            }

                            if path == "/pages" {
                                let expected = format!("Basic {}", encode_base64(b"admin:demo-pw"));
                                if auth != expected {
                                    let mut r = Response::new(Full::new(Bytes::new()));
                                    *r.status_mut() = StatusCode::UNAUTHORIZED;
                                    return Ok(r);
                                }
                                let body = if query.contains("page=1") {
                                    r#"{"events":[{"p":1}]}"#
                                } else {
                                    r#"{"events":[]}"#
                                };
                                return Ok(Response::new(Full::new(Bytes::from_static(
                                    body.as_bytes(),
                                ))));
                            }

                            if path == "/api-post" {
                                let key_ok =
                                    req.headers().get("x-api-key").and_then(|v| v.to_str().ok())
                                        == Some("k-demo");
                                if !key_ok {
                                    let mut r = Response::new(Full::new(Bytes::new()));
                                    *r.status_mut() = StatusCode::UNAUTHORIZED;
                                    return Ok(r);
                                }
                                let body = if query.contains("cursor=c2") {
                                    r#"{"items":[{"ev":2}]}"#
                                } else {
                                    r#"{"items":[{"ev":1}],"next_cursor":"c2"}"#
                                };
                                return Ok(Response::new(Full::new(Bytes::from_static(
                                    body.as_bytes(),
                                ))));
                            }

                            if path == "/bearer-auto" {
                                if auth != "Bearer gh-demo" {
                                    let mut r = Response::new(Full::new(Bytes::new()));
                                    *r.status_mut() = StatusCode::UNAUTHORIZED;
                                    return Ok(r);
                                }
                                return Ok(Response::new(Full::new(Bytes::from_static(
                                    br#"[{"gh":1}]"#,
                                ))));
                            }

                            let mut r = Response::new(Full::new(Bytes::new()));
                            *r.status_mut() = StatusCode::NOT_FOUND;
                            Ok(r)
                        }
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let dir = std::env::temp_dir().join(format!("hallow-collectors-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let ckpt = dir.join("collectors.json").to_string_lossy().into_owned();

        let sink = Arc::new(CaptureSink::default());
        let metrics = Arc::new(SourceMetrics::default());
        let (tx, rx) = watch::channel(false);

        // Validation error check
        assert!(
            spawn_rest_collectors(
                &[RestCollectorConfig {
                    enabled: true,
                    ..Default::default()
                }],
                &(Arc::clone(&sink) as Arc<dyn SourceSink>),
                &metrics,
                &rx,
            )
            .is_err()
        );

        let configs = vec![
            RestCollectorConfig {
                name: "disabled-one".to_owned(),
                enabled: false,
                ..Default::default()
            },
            RestCollectorConfig {
                name: "entra".to_owned(),
                enabled: true,
                preset: "m365_entra".to_owned(),
                url: format!("http://{addr}/m365/audit"),
                interval_ms: 5_000,
                oauth_token_url: format!("http://{addr}/oauth/token"),
                oauth_client_id: "cid".to_owned(),
                oauth_client_secret: "csec".to_owned(),
                oauth_scope: "https://graph.microsoft.com/.default".to_owned(),
                checkpoint_path: ckpt.clone(),
                ..Default::default()
            },
            RestCollectorConfig {
                name: "okta".to_owned(),
                enabled: true,
                preset: "okta_system_log".to_owned(),
                url: format!("http://{addr}/okta/logs"),
                interval_ms: 5_000,
                token: "okta-demo".to_owned(),
                checkpoint_path: ckpt.clone(),
                ..Default::default()
            },
            RestCollectorConfig {
                name: "falcon".to_owned(),
                enabled: true,
                preset: "crowdstrike_falcon".to_owned(),
                url: format!("http://{addr}/falcon/events"),
                interval_ms: 5_000,
                oauth_token_url: format!("http://{addr}/oauth/token"),
                oauth_client_id: "cid".to_owned(),
                oauth_client_secret: "csec".to_owned(),
                ..Default::default()
            },
            RestCollectorConfig {
                name: "paged".to_owned(),
                enabled: true,
                preset: "generic_rest".to_owned(),
                url: format!("http://{addr}/pages"),
                interval_ms: 5_000,
                auth_mode: "basic".to_owned(),
                basic_username: "admin".to_owned(),
                token: "demo-pw".to_owned(),
                pagination_mode: "page_number".to_owned(),
                ..Default::default()
            },
            RestCollectorConfig {
                name: "post-api".to_owned(),
                enabled: true,
                preset: "generic_rest".to_owned(),
                url: format!("http://{addr}/api-post"),
                method: "POST".to_owned(),
                request_body: r#"{"q":"all"}"#.to_owned(),
                interval_ms: 5_000,
                auth_mode: "api_key".to_owned(),
                token: "k-demo".to_owned(),
                pagination_mode: "auto".to_owned(),
                ..Default::default()
            },
            RestCollectorConfig {
                name: "gh-audit".to_owned(),
                enabled: true,
                preset: "github_audit".to_owned(),
                url: format!("http://{addr}/bearer-auto"),
                interval_ms: 5_000,
                token: "gh-demo".to_owned(),
                pagination_mode: "none".to_owned(),
                ..Default::default()
            },
            RestCollectorConfig {
                name: "bad-auth".to_owned(),
                enabled: true,
                preset: "github_audit".to_owned(),
                url: format!("http://{addr}/bearer-auto"),
                interval_ms: 5_000,
                token: "wrong".to_owned(),
                ..Default::default()
            },
        ];

        let handle = spawn_rest_collectors(
            &configs,
            &(Arc::clone(&sink) as Arc<dyn SourceSink>),
            &metrics,
            &rx,
        )
        .unwrap();

        tokio::time::sleep(Duration::from_millis(200)).await;
        let _ = tx.send(true);
        handle.join().await;
        srv.abort();

        // Expected events: entra(2) + okta(2) + falcon(2) + paged(1) + post-api(2) + gh-audit(1) = 10!
        assert_eq!(metrics.collector_events.load(Ordering::Relaxed), 10);
        assert!(metrics.rejected_auth.load(Ordering::Relaxed) >= 1);
        assert!(okta_429_hits.load(Ordering::Relaxed) >= 1);
        assert_eq!(token_hits.load(Ordering::Relaxed), 2); // 1 per OAuth2 collector (cached across pages!)
        assert!(load_collector_cursor(&ckpt, "entra").is_some());
        let decoded: u64 = sink
            .logs
            .lock()
            .unwrap()
            .iter()
            .map(|b| scan_export_logs_request(b, |_| {}).unwrap().logs_scanned)
            .sum();
        assert_eq!(decoded, 10);

        let _ = std::fs::remove_dir_all(&dir);

        // Pure helper coverage: Base64 RFC 4648 vectors, presets, relative URL resolution, single-obj decode
        assert_eq!(encode_base64(b"f"), "Zg==");
        assert_eq!(encode_base64(b"fo"), "Zm8=");
        assert_eq!(encode_base64(b"foo"), "Zm9v");
        let own = server_of("https://api.example.com/v1?a=1");
        assert_eq!(own, server_of("HTTPS://API.example.com/other"));
        for other in [
            "http://api.example.com/v1",
            "https://api.example.com:444/v1",
            "https://api.example.com.evil/v1",
            "https://evil/https://api.example.com",
            "nonsense",
        ] {
            assert_ne!(own, server_of(other), "{other}");
        }
        let query = r#"{"query":"{ issues }","variables":{"first":2}}"#;
        for (body, with) in [
            (
                query,
                r#"{"query":"{ issues }","variables":{"after":"c/1=","first":2}}"#,
            ),
            (
                r#"{"query":"q"}"#,
                r#"{"query":"q","variables":{"after":"c/1="}}"#,
            ),
            (r#"{"limit":5}"#, r#"{"after":"c/1=","limit":5}"#),
            ("not json", "not json"),
        ] {
            assert_eq!(with_cursor(body, "after", "c/1="), with);
        }
        let mut cfg = RestCollectorConfig {
            preset: "wiz".to_owned(),
            url: "https://api.example.com/graphql".to_owned(),
            method: "POST".to_owned(),
            ..Default::default()
        };
        let preset = resolve_preset(&cfg);
        let page = Page::after(&cfg, &preset, "/c1=");
        assert_eq!(page.url, format!("{}?after=%2Fc1%3D", cfg.url));
        assert_eq!(page.cursor.as_deref(), Some("/c1="));
        cfg.method = "GET".to_owned();
        let page = Page::after(&cfg, &preset, "c1=");
        assert!(page.cursor.is_none() && page.url.ends_with("?after=c1%3D"));
        assert_eq!(
            resolve_next_url("https://sf.example.com/q", "/services/next/2", "c"),
            "https://sf.example.com/services/next/2"
        );
        assert_eq!(
            resolve_next_url("https://api.example.com/v1?a=1", "c+1", "after"),
            "https://api.example.com/v1?a=1&after=c%2B1"
        );
        for p in [
            "github_audit",
            "palo_alto",
            "salesforce",
            "wiz",
            "workday",
            "cloudflare",
            "generic_rest",
        ] {
            let eff = resolve_preset(&RestCollectorConfig {
                preset: p.to_owned(),
                ..Default::default()
            });
            assert!(!eff.auth_mode.is_empty());
        }
        assert_eq!(
            decode_collector_response(br#"{"single":true}"#, "", "s", "c", "p")
                .unwrap()
                .1,
            1
        );
        assert!(decode_collector_response(b"   ", "", "s", "c", "p").is_none());
        assert!(decode_collector_response(b"123", "", "s", "c", "p").is_none());
        for empty in [
            r#"{"result":null,"success":true}"#,
            "{}",
            r#"{"result":[]}"#,
        ] {
            assert!(decode_collector_response(empty.as_bytes(), "result", "s", "c", "p").is_none());
        }
        assert!(parse_link_header_next("<https://a>; rel=\"prev\"").is_none());
        assert!(extract_json_string_path(br#"{"a":null}"#, "a").is_none());
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn dry_run_collector_covers_wiz_workday_cloudflare_and_errors() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let svc = service_fn(|req: Request<Incoming>| async move {
                        let path = req.uri().path().to_owned();
                        let auth = req
                            .headers()
                            .get(AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        if path == "/oauth" {
                            return Ok::<_, Infallible>(Response::new(Full::new(
                                Bytes::from_static(
                                    br#"{"access_token":"wiz-tok","expires_in":600}"#,
                                ),
                            )));
                        }
                        if path == "/wiz" {
                            if auth != "Bearer wiz-tok" {
                                let mut r = Response::new(Full::new(Bytes::from_static(b"denied")));
                                *r.status_mut() = StatusCode::UNAUTHORIZED;
                                return Ok(r);
                            }
                            return Ok(Response::new(Full::new(Bytes::from_static(
                                br#"{"items":[{"id":"w1"},{"id":"w2"},{"id":"w3"}],"pageInfo":{"endCursor":"cur-wiz-2"}}"#,
                            ))));
                        }
                        if path == "/workday" {
                            return Ok(Response::new(Full::new(Bytes::from_static(
                                br#"{"data":[{"worker":"emp-1"}],"next":"wd-next-2"}"#,
                            ))));
                        }
                        if path == "/cloudflare" {
                            if auth != "Bearer cf-tok" {
                                let mut r =
                                    Response::new(Full::new(Bytes::from_static(b"bad token")));
                                *r.status_mut() = StatusCode::FORBIDDEN;
                                return Ok(r);
                            }
                            let mut r = Response::new(Full::new(Bytes::from_static(
                                br#"{"result":[{"ray":"r1"}],"result_info":{"cursor":"cf-cur-2"}}"#,
                            )));
                            r.headers_mut().insert(
                                LINK,
                                http::HeaderValue::from_static(
                                    "<https://cf.local/next>; rel=\"next\"",
                                ),
                            );
                            return Ok(r);
                        }
                        if path == "/empty-err" {
                            let mut r = Response::new(Full::new(Bytes::new()));
                            *r.status_mut() = StatusCode::BAD_GATEWAY;
                            return Ok(r);
                        }
                        let mut r = Response::new(Full::new(Bytes::new()));
                        *r.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
                        Ok(r)
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        // 1. Wiz preset via JSON dry-run request (OAuth2 + nested pageInfo.endCursor + sample cap)
        let wiz_req = format!(
            r#"{{"preset":"wiz","url":"http://{addr}/wiz","oauth_token_url":"http://{addr}/oauth","oauth_client_id":"id","oauth_client_secret":"sec","max_records":2}}"#
        );
        let (cfg, cap) = parse_collector_dry_run_request(wiz_req.as_bytes()).unwrap();
        assert_eq!(cap, 2);
        let rep = dry_run_collector(&cfg, cap).await;
        assert!(rep.ok);
        assert_eq!(rep.status_code, 200);
        assert_eq!(rep.records_found, 3);
        assert_eq!(rep.samples.len(), 2);
        assert_eq!(rep.next_cursor.as_deref(), Some("cur-wiz-2"));
        assert!(rep.to_json().contains("\"records_found\":3"));

        // 2. Workday preset via embedded config_toml inside JSON
        let wd_toml = format!(
            "preset = \"workday\"\nurl = \"http://{addr}/workday\"\noauth_token_url = \"http://{addr}/oauth\"\noauth_client_id = \"id\"\noauth_client_secret = \"sec\"\n"
        );
        let wd_json = format!("{{\"config_toml\":{},\"max_records\":5}}", {
            let mut s = String::new();
            push_json_str(&mut s, &wd_toml);
            s
        });
        let (wd_cfg, wd_cap) = parse_collector_dry_run_request(wd_json.as_bytes()).unwrap();
        let wd_rep = dry_run_collector(&wd_cfg, wd_cap).await;
        assert!(wd_rep.ok);
        assert_eq!(wd_rep.records_found, 1);
        assert_eq!(wd_rep.next_cursor.as_deref(), Some("wd-next-2"));

        // 3. Cloudflare preset via raw TOML + all pagination modes + failure on wrong token
        let cf_toml = format!(
            "preset = \"cloudflare\"\nurl = \"http://{addr}/cloudflare\"\ntoken = \"cf-tok\"\n"
        );
        let (cf_cfg, cf_cap) = parse_collector_dry_run_request(cf_toml.as_bytes()).unwrap();
        let cf_rep = dry_run_collector(&cf_cfg, cf_cap).await;
        assert!(cf_rep.ok);
        assert_eq!(cf_rep.next_cursor.as_deref(), Some("cf-cur-2"));

        for (preset_name, pag, expected_cur) in [
            ("cloudflare", "none", None),
            ("cloudflare", "link_header", Some("https://cf.local/next")),
            ("generic_rest", "auto", Some("https://cf.local/next")),
            ("cloudflare", "page_number", Some("2")),
        ] {
            let mut c = cf_cfg.clone();
            c.preset = preset_name.to_owned();
            c.auth_mode = "bearer".to_owned();
            c.pagination_mode = pag.to_owned();
            let r = dry_run_collector(&c, 5).await;
            assert!(r.ok);
            assert_eq!(r.next_cursor.as_deref(), expected_cur);
        }

        let mut cf_bad = cf_cfg.clone();
        cf_bad.token = "wrong".to_owned();
        let bad_rep = dry_run_collector(&cf_bad, 5).await;
        assert!(!bad_rep.ok);
        assert_eq!(bad_rep.status_code, 403);
        assert!(bad_rep.to_json().contains("bad token"));

        // 4. Full JSON field coverage + parser & transport error branches
        let full_json = format!(
            r#"{{"name":"n1","preset":"","url":"http://{addr}/cloudflare","method":"POST","request_body":"{{}}","auth_mode":"bearer","auth_header":"X-Key","token":"cf-tok","token_env":"NO_SUCH_ENV","basic_username":"u","oauth_token_url":"http://{addr}/oauth","oauth_client_id":"cid","oauth_client_secret":"csec","oauth_client_secret_env":"NO_SUCH_SEC","oauth_scope":"read","pagination_mode":"auto","items_field":"result","next_cursor_field":"result_info.cursor","cursor_query_param":"cur","page_query_param":"pg","max_records":99}}"#
        );
        let (full_cfg, full_cap) = parse_collector_dry_run_request(full_json.as_bytes()).unwrap();
        assert_eq!(full_cap, 10);
        assert_eq!(full_cfg.preset, "generic_rest");
        assert!(parse_collector_dry_run_request(b"   ").is_err());
        assert!(parse_collector_dry_run_request(b"{bad-json").is_err());
        assert!(parse_collector_dry_run_request(&[0xFF, 0xFE]).is_err());
        assert!(parse_collector_dry_run_request(b"not valid toml = [[[").is_err());
        assert!(parse_collector_dry_run_request(br#"{"config_toml":"bad = [[["}"#).is_err());
        assert!(parse_collector_dry_run_request(br#"{"url":"ftp://bad"}"#).is_err());

        let err502 = dry_run_collector(
            &RestCollectorConfig {
                preset: "generic_rest".to_owned(),
                url: format!("http://{addr}/empty-err"),
                ..Default::default()
            },
            5,
        )
        .await;
        assert!(!err502.ok);
        assert_eq!(err502.status_code, 502);

        let bad_tls = dry_run_collector(
            &RestCollectorConfig {
                preset: "generic_rest".to_owned(),
                url: format!("http://{addr}/cloudflare"),
                tls: ClientTlsConfig {
                    ca_path: "/nonexistent/hallow/ca.pem".to_owned(),
                    ..Default::default()
                },
                ..Default::default()
            },
            5,
        )
        .await;
        assert!(!bad_tls.ok);

        let conn_refused = dry_run_collector(
            &RestCollectorConfig {
                preset: "generic_rest".to_owned(),
                url: "http://127.0.0.1:1/unreachable".to_owned(),
                ..Default::default()
            },
            5,
        )
        .await;
        assert!(!conn_refused.ok);

        let oauth_fail = dry_run_collector(
            &RestCollectorConfig {
                preset: "wiz".to_owned(),
                url: format!("http://{addr}/wiz"),
                ..Default::default()
            },
            5,
        )
        .await;
        assert!(!oauth_fail.ok);

        srv.abort();
    }
}
