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
//!   `m365_entra`, `palo_alto`, `salesforce`, and `generic_rest`.
//! - Atomic crash-safe cursor checkpoint file (`tmp + rename`) keyed by collector `name`.

use crate::config::ClientTlsConfig;
use crate::sources::{OtlpLogBatchEncoder, SourceMetrics, SourceSink, mini_json, resolve_secret};
use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_TYPE, LINK, RETRY_AFTER, USER_AGENT};
use http::{HeaderName, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use serde::Deserialize;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tokio::task::JoinHandle;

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
    /// `github_audit`, `m365_entra`, `palo_alto`, or `salesforce`.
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

/// Extract event JSON records from a REST collector response (root array, named array field,
/// or single JSON object fallback) into an OTLP log batch.
pub fn decode_collector_response(
    body: &[u8],
    items_field: &str,
    service: &str,
    collector_name: &str,
    preset: &str,
) -> Option<(Bytes, usize)> {
    let mut pos = 0usize;
    mini_json::skip_ws(body, &mut pos);
    let trimmed = &body[pos..];
    if trimmed.is_empty() {
        return None;
    }
    let mut enc = OtlpLogBatchEncoder::new("hallow.source.collector");
    let attrs: [(&[u8], &[u8]); 2] = [
        (b"collector.name", collector_name.as_bytes()),
        (b"collector.preset", preset.as_bytes()),
    ];

    if trimmed.starts_with(b"[") {
        let _ = mini_json::for_each_array_item(trimmed, |item| {
            enc.push_record(service.as_bytes(), 0, 9, b"INFO", item, &attrs);
        });
        return enc.finish();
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
            let _ = mini_json::for_each_array_item(arr, |item| {
                enc.push_record(service.as_bytes(), 0, 9, b"INFO", item, &attrs);
            });
            return enc.finish();
        }
        // Single JSON object response
        enc.push_record(service.as_bytes(), 0, 9, b"INFO", trimmed, &attrs);
        return enc.finish();
    }
    None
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
    if path.trim().is_empty() {
        return;
    }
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
        cfg.oauth_client_id.trim(),
        secret
    );
    if !cfg.oauth_scope.trim().is_empty() {
        let _ = write!(form, "&scope={}", cfg.oauth_scope.trim());
    }
    let req = Request::builder()
        .method(Method::POST)
        .uri(cfg.oauth_token_url.trim())
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(USER_AGENT, "hallow-collector/0.8")
        .body(Full::new(Bytes::from(form)))
        .ok()?;
    let resp = client.request(req).await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let bytes = resp.into_body().collect().await.ok()?.to_bytes();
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
    let method = if cfg.method.eq_ignore_ascii_case("POST") {
        Method::POST
    } else {
        Method::GET
    };
    let max_pages = cfg.max_pages_per_run.clamp(1, 200);
    let mut page_num = 1usize;
    let mut next_url = match saved_cursor.as_deref() {
        Some(c) if preset.pagination_mode != "page_number" => {
            resolve_next_url(cfg.url.trim(), c, &preset.cursor_query_param)
        }
        Some(c) => {
            page_num = c.parse::<usize>().unwrap_or(1).max(1);
            append_query_param(cfg.url.trim(), &cfg.page_query_param, &page_num.to_string())
        }
        None if preset.pagination_mode == "page_number" => {
            append_query_param(cfg.url.trim(), &cfg.page_query_param, "1")
        }
        None => cfg.url.trim().to_owned(),
    };

    for _page in 0..max_pages {
        if *shutdown_rx.borrow() {
            break;
        }
        let mut req_b = Request::builder()
            .method(method.clone())
            .uri(&next_url)
            .header(USER_AGENT, "hallow-collector/0.8");
        if let Some((hk, hv)) = preset.extra_header {
            req_b = req_b.header(hk, hv);
        }

        // Attach configured authentication header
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
                    metrics.rejected_auth.fetch_add(1, Ordering::Relaxed);
                    break;
                };
                req_b = req_b.header(AUTHORIZATION, format!("Bearer {tok}"));
            }
            _ => {}
        }

        let body_bytes = if method == Method::POST {
            req_b = req_b.header(CONTENT_TYPE, "application/json");
            Bytes::from(cfg.request_body.clone())
        } else {
            Bytes::new()
        };
        let Ok(req) = req_b.body(Full::new(body_bytes)) else {
            break;
        };
        let Ok(resp) = client.request(req).await else {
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

        let Ok(collected) = resp.into_body().collect().await else {
            break;
        };
        let body = collected.to_bytes();
        if body.len() > MAX_COLLECTOR_RESPONSE_BYTES {
            metrics.rejected_bad_payload.fetch_add(1, Ordering::Relaxed);
            break;
        }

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
        match preset.pagination_mode.as_str() {
            "none" => break,
            "link_header" => {
                if let Some(url) = link_next {
                    *saved_cursor = Some(url.clone());
                    save_collector_cursor(&cfg.checkpoint_path, &cfg.name, &url);
                    next_url = url;
                } else {
                    break;
                }
            }
            "json_cursor" => {
                if let Some(cur) = extract_json_string_path(&body, &preset.next_cursor_field) {
                    *saved_cursor = Some(cur.clone());
                    save_collector_cursor(&cfg.checkpoint_path, &cfg.name, &cur);
                    next_url = resolve_next_url(cfg.url.trim(), &cur, &preset.cursor_query_param);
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
                next_url = append_query_param(cfg.url.trim(), &cfg.page_query_param, &ps);
            }
            _ => {
                // "auto": try Link header first, then JSON cursor field
                if let Some(url) = link_next {
                    *saved_cursor = Some(url.clone());
                    save_collector_cursor(&cfg.checkpoint_path, &cfg.name, &url);
                    next_url = url;
                } else if let Some(cur) = extract_json_string_path(&body, &preset.next_cursor_field)
                {
                    *saved_cursor = Some(cur.clone());
                    save_collector_cursor(&cfg.checkpoint_path, &cfg.name, &cur);
                    next_url = resolve_next_url(cfg.url.trim(), &cur, &preset.cursor_query_param);
                } else {
                    break;
                }
            }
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
        assert_eq!(
            resolve_next_url("https://sf.example.com/q", "/services/next/2", "c"),
            "https://sf.example.com/services/next/2"
        );
        assert_eq!(
            resolve_next_url("https://api.example.com/v1?a=1", "c+1", "after"),
            "https://api.example.com/v1?a=1&after=c%2B1"
        );
        for p in ["github_audit", "palo_alto", "salesforce", "generic_rest"] {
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
        assert!(parse_link_header_next("<https://a>; rel=\"prev\"").is_none());
        assert!(extract_json_string_path(br#"{"a":null}"#, "a").is_none());
    }
}
