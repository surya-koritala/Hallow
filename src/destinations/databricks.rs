//! Databricks Zerobus Ingest (OTLP protobuf over HTTP) table mapping, startup validation,
//! and per-table cached `OAuth2` client-credentials token exchange.

use crate::destinations::http_sinks::{HttpFailureClass, retry_after_delay};
use crate::destinations::{DestSignal, DestinationConfig, push_json_str};
use crate::kafka_auth::{
    CachedOAuthToken, MAX_OAUTH_RESPONSE_BYTES, OAUTH_HTTP_TIMEOUT, TokenCache, base64_encode,
    current_epoch_secs, hex_lower, parse_oauth2_token_response, percent_encode_rfc3986,
};
use crate::sources::resolve_secret;
use crate::tls::{HallowHttpClient, full_error};
use bytes::Bytes;
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, USER_AGENT};
use http::{HeaderValue, Method, Request, StatusCode, Uri};
use http_body_util::{BodyExt as _, Full, Limited};
use ring::digest;
use std::sync::OnceLock;
use std::time::Duration;

/// Zerobus Ingest rejects requests larger than 10 MB before compression.
pub(crate) const DATABRICKS_MAX_UNCOMPRESSED_BYTES: usize = 10 * 1_000_000;
/// HTTP header identifying the target Unity Catalog Delta table.
pub(crate) const DATABRICKS_TABLE_HEADER: &str = "x-databricks-zerobus-table-name";
/// Proactive token renewal window before expiration (5 minutes).
const DATABRICKS_REFRESH_MARGIN_SECS: u64 = 300;
const DEFAULT_DATABRICKS_SCOPE: &str = "zerobus";
const TABLE_SUFFIXES: [&str; 3] = ["_otel_logs", "_otel_spans", "_otel_metrics"];

fn has_space_or_ctl(s: &str) -> bool {
    s.bytes().any(|b| b <= b' ' || b == 0x7F)
}

/// Parsed three-part Unity Catalog table prefix (`catalog.schema.prefix`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedTable {
    pub(crate) catalog: String,
    pub(crate) schema: String,
    pub(crate) prefix: String,
}

impl ParsedTable {
    /// Parse `catalog.schema.prefix`, stripping a trailing `_otel_logs`, `_otel_spans`, or
    /// `_otel_metrics` ending if already present on the third part.
    pub(crate) fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || has_space_or_ctl(trimmed) {
            return Err(format!(
                "table ('{raw}') must have three parts: catalog.schema.prefix (for example main.telemetry.hallow)"
            ));
        }
        let mut parts = trimmed.split('.');
        let (Some(catalog), Some(schema), Some(last), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(format!(
                "table ('{raw}') must have three parts: catalog.schema.prefix (for example main.telemetry.hallow)"
            ));
        };
        if catalog.is_empty() || schema.is_empty() || last.is_empty() {
            return Err(format!(
                "table ('{raw}') must have three non-empty parts: catalog.schema.prefix (no empty segments)"
            ));
        }
        let prefix = TABLE_SUFFIXES
            .iter()
            .find_map(|suffix| last.strip_suffix(suffix))
            .unwrap_or(last);
        if prefix.is_empty() {
            return Err(format!(
                "table ('{raw}') needs a non-empty prefix before the _otel_* ending (for example main.telemetry.hallow)"
            ));
        }
        Ok(Self {
            catalog: catalog.to_owned(),
            schema: schema.to_owned(),
            prefix: prefix.to_owned(),
        })
    }

    /// Resolve the full `catalog.schema.table` name for `signal`.
    pub(crate) fn table_for_signal(&self, signal: DestSignal) -> String {
        let suffix = match signal {
            DestSignal::Logs => "_otel_logs",
            DestSignal::Traces => "_otel_spans",
            DestSignal::Metrics => "_otel_metrics",
        };
        format!("{}.{}.{}{suffix}", self.catalog, self.schema, self.prefix)
    }
}

/// Infer the OTLP signal from an encoded request URI (`/v1/traces`, `/v1/metrics`, else logs).
pub(crate) fn signal_for_uri(uri: &str) -> DestSignal {
    let parsed = uri.trim().parse::<Uri>().ok();
    let path = parsed
        .as_ref()
        .map_or(uri.trim(), Uri::path)
        .trim_end_matches('/');
    if path.ends_with("/v1/traces") {
        DestSignal::Traces
    } else if path.ends_with("/v1/metrics") {
        DestSignal::Metrics
    } else {
        DestSignal::Logs
    }
}

/// Extract `<workspace-id>` from the first host label of a Zerobus endpoint URL.
pub(crate) fn extract_workspace_id(endpoint: &str) -> Result<String, String> {
    let trimmed = endpoint.trim();
    if trimmed.is_empty() || has_space_or_ctl(trimmed) {
        return Err(
            "endpoint must be a valid http:// or https:// Databricks Zerobus URL".to_owned(),
        );
    }
    let Ok(uri) = trimmed.parse::<Uri>() else {
        return Err(format!(
            "endpoint ('{endpoint}') must be a valid http:// or https:// Databricks Zerobus URL"
        ));
    };
    if !matches!(uri.scheme_str(), Some("http" | "https")) {
        return Err(format!(
            "endpoint ('{endpoint}') must use an http:// or https:// Databricks Zerobus URL"
        ));
    }
    let Some(host) = uri.host().filter(|h| !h.is_empty()) else {
        return Err(format!(
            "endpoint ('{endpoint}') must include a host with the Databricks workspace id"
        ));
    };
    let Some(first) = host.split('.').next().filter(|part| !part.is_empty()) else {
        return Err(format!(
            "endpoint ('{endpoint}') host '{host}' does not start with a workspace id"
        ));
    };
    Ok(first.to_owned())
}

/// Normalize `oauth_token_url`, appending `/oidc/v1/token` when the workspace URL has no path.
pub(crate) fn resolve_token_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || has_space_or_ctl(trimmed) {
        return Err(
            "oauth_token_url must be a valid http:// or https:// Databricks workspace URL"
                .to_owned(),
        );
    }
    let Ok(uri) = trimmed.parse::<Uri>() else {
        return Err(format!(
            "oauth_token_url ('{raw}') must be a valid http:// or https:// workspace URL"
        ));
    };
    if !matches!(uri.scheme_str(), Some("http" | "https")) || uri.host().is_none_or(str::is_empty) {
        return Err(format!(
            "oauth_token_url ('{raw}') must be a valid http:// or https:// URL with a host"
        ));
    }
    if uri.query().is_none() && matches!(uri.path(), "" | "/") {
        Ok(format!("{}/oidc/v1/token", trimmed.trim_end_matches('/')))
    } else {
        Ok(trimmed.to_owned())
    }
}

/// Validate all Databricks-specific settings on `cfg`.
pub(crate) fn validate_config(cfg: &DestinationConfig) -> Result<(), String> {
    let mut errors = Vec::new();
    validate_config_into(cfg, true, &mut errors);
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

/// Append all Databricks-specific validation errors for `cfg` into `errors`.
pub(crate) fn validate_config_into(
    cfg: &DestinationConfig,
    check_empty_endpoint: bool,
    errors: &mut Vec<String>,
) {
    let name = cfg.name.trim();
    let endpoint = cfg.endpoint.trim();
    if endpoint.is_empty() {
        if check_empty_endpoint {
            errors.push(format!(
                "destination '{name}' requires endpoint (for example https://<workspace-id>.zerobus.<region>.cloud.databricks.com)"
            ));
        }
    } else if let Err(err) = extract_workspace_id(endpoint) {
        errors.push(format!("destination '{name}' {err}"));
    }
    if let Err(err) = ParsedTable::parse(&cfg.table) {
        errors.push(format!("destination '{name}' {err}"));
    }
    let token_url = cfg.oauth_token_url.trim();
    if token_url.is_empty() {
        errors.push(format!(
            "destination '{name}' requires oauth_token_url (workspace address, for example https://<workspace>.cloud.databricks.com)"
        ));
    } else if let Err(err) = resolve_token_url(token_url) {
        errors.push(format!("destination '{name}' {err}"));
    }
    let client_id = cfg.oauth_client_id.trim();
    if client_id.is_empty() {
        errors.push(format!(
            "destination '{name}' requires oauth_client_id (Databricks service principal client ID)"
        ));
    } else if has_space_or_ctl(client_id) || client_id.contains(':') {
        errors.push(format!(
            "destination '{name}' oauth_client_id must not contain ':', whitespace, or control characters"
        ));
    }
    let secret_env = cfg.oauth_client_secret_env.trim();
    if secret_env.is_empty() {
        errors.push(format!(
            "destination '{name}' requires oauth_client_secret_env (env var holding the client secret)"
        ));
    } else if has_space_or_ctl(secret_env) || secret_env.contains('=') {
        errors.push(format!(
            "destination '{name}' oauth_client_secret_env ('{secret_env}') must be a valid environment variable name"
        ));
    }
    let compression = cfg.compression.trim();
    if !compression.is_empty()
        && !compression.eq_ignore_ascii_case("none")
        && !compression.eq_ignore_ascii_case("gzip")
    {
        errors.push(format!(
            "destination '{name}' has unsupported compression '{compression}' for databricks (expected none or gzip)"
        ));
    }
    let format = cfg.format.trim();
    if !format.is_empty() && !format.eq_ignore_ascii_case("protobuf") {
        errors.push(format!(
            "destination '{name}' has unsupported format '{format}' for databricks (only OTLP protobuf is supported)"
        ));
    }
}

/// Build the Unity Catalog `authorization_details` JSON array for one target table.
pub(crate) fn build_authorization_details_json(table: &ParsedTable, full_table: &str) -> String {
    let schema_path = format!("{}.{}", table.catalog, table.schema);
    let cap = 256 + table.catalog.len() + schema_path.len() + full_table.len();
    let mut out = String::with_capacity(cap);
    out.push_str(
        r#"[{"type":"unity_catalog_privileges","privileges":["USE CATALOG"],"object_type":"CATALOG","object_full_path":"#,
    );
    push_json_str(&mut out, &table.catalog);
    out.push_str(
        r#"},{"type":"unity_catalog_privileges","privileges":["USE SCHEMA"],"object_type":"SCHEMA","object_full_path":"#,
    );
    push_json_str(&mut out, &schema_path);
    out.push_str(
        r#"},{"type":"unity_catalog_privileges","privileges":["SELECT","MODIFY"],"object_type":"TABLE","object_full_path":"#,
    );
    push_json_str(&mut out, full_table);
    // (who has ALL PRIVILEGES on the table needs no other grants for this)
    out.push_str(r#","operations":["zerobuswrite"]}]"#);
    out
}

/// Build the `application/x-www-form-urlencoded` body for Databricks `/oidc/v1/token`.
pub(crate) fn build_token_form_body(
    scope: &str,
    workspace_id: &str,
    authorization_details: &str,
) -> String {
    let resource = format!("api://databricks/workspaces/{workspace_id}/zerobusDirectWriteApi");
    format!(
        "grant_type=client_credentials&scope={}&resource={}&authorization_details={}",
        percent_encode_rfc3986(scope),
        percent_encode_rfc3986(&resource),
        percent_encode_rfc3986(authorization_details),
    )
}

/// Failure details from Databricks token resolution or exchange (never contains secrets/tokens).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TokenError {
    pub(crate) class: HttpFailureClass,
    pub(crate) status_code: Option<u16>,
    pub(crate) retry_after: Option<Duration>,
    pub(crate) reason: String,
}

impl TokenError {
    const fn new(
        class: HttpFailureClass,
        status_code: Option<u16>,
        retry_after: Option<Duration>,
        reason: String,
    ) -> Self {
        Self {
            class,
            status_code,
            retry_after,
            reason,
        }
    }

    const fn auth(status_code: Option<u16>, reason: String) -> Self {
        Self::new(HttpFailureClass::Auth, status_code, None, reason)
    }

    const fn retryable(
        status_code: Option<u16>,
        retry_after: Option<Duration>,
        reason: String,
    ) -> Self {
        Self::new(
            HttpFailureClass::Retryable,
            status_code,
            retry_after,
            reason,
        )
    }
}

/// Parameters for one Databricks per-table token lookup/exchange.
pub(crate) struct DatabricksTokenRequest {
    pub(crate) token_url: String,
    pub(crate) workspace_id: String,
    pub(crate) client_id: String,
    pub(crate) client_secret: String,
    pub(crate) scope: String,
    pub(crate) table: ParsedTable,
    pub(crate) full_table: String,
}

impl std::fmt::Debug for DatabricksTokenRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DatabricksTokenRequest")
            .field("token_url", &self.token_url)
            .field("workspace_id", &self.workspace_id)
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .field("scope", &self.scope)
            .field("full_table", &self.full_table)
            .finish_non_exhaustive()
    }
}

/// Bounded per-table cache for Databricks Zerobus `OAuth2` tokens.
///
/// Each table gets its own async refresh lock so waiting on one token exchange never blocks
/// requests for other tables or destinations.
#[derive(Debug)]
pub(crate) struct DatabricksTokenCache {
    inner: TokenCache,
}

impl Default for DatabricksTokenCache {
    fn default() -> Self {
        Self::new()
    }
}

impl DatabricksTokenCache {
    pub(crate) fn new() -> Self {
        Self {
            inner: TokenCache::new(DATABRICKS_REFRESH_MARGIN_SECS),
        }
    }

    #[cfg(test)]
    fn with_max_entries(max_entries: usize) -> Self {
        Self {
            inner: TokenCache::with_max_entries(DATABRICKS_REFRESH_MARGIN_SECS, max_entries),
        }
    }

    /// Return a cached fresh token or execute a single-flight `OAuth2` token request for this
    /// table. When `failed_token` is `Some(bad)`, forces a refresh if the cache still holds `bad`.
    pub(crate) async fn get_token(
        &self,
        client: &HallowHttpClient,
        req: &DatabricksTokenRequest,
        now_epoch_secs: u64,
        failed_token: Option<&str>,
    ) -> Result<String, TokenError> {
        let key = cache_key(req);
        self.inner
            .get_or_fetch(&key, now_epoch_secs, failed_token, || {
                fetch_token(client, req, now_epoch_secs)
            })
            .await
    }
}

pub(crate) fn global_token_cache() -> &'static DatabricksTokenCache {
    static CACHE: OnceLock<DatabricksTokenCache> = OnceLock::new();
    CACHE.get_or_init(DatabricksTokenCache::new)
}

fn cache_key(req: &DatabricksTokenRequest) -> String {
    let digest = digest::digest(&digest::SHA256, req.client_secret.as_bytes());
    let secret_hash = hex_lower(digest.as_ref());
    format!(
        "{}\0{}\0{}\0{}\0{}\0{secret_hash}",
        req.token_url, req.workspace_id, req.client_id, req.scope, req.full_table
    )
}

async fn fetch_token(
    client: &HallowHttpClient,
    req: &DatabricksTokenRequest,
    now_epoch_secs: u64,
) -> Result<CachedOAuthToken, TokenError> {
    let auth_details = build_authorization_details_json(&req.table, &req.full_table);
    let form = build_token_form_body(&req.scope, &req.workspace_id, &auth_details);
    let basic_raw = format!("{}:{}", req.client_id, req.client_secret);
    let basic_val = format!("Basic {}", base64_encode(basic_raw.as_bytes()));
    let mut auth_hdr = HeaderValue::from_str(&basic_val).map_err(|_| {
        TokenError::auth(
            None,
            "Databricks OAuth client credentials contain invalid header characters".to_owned(),
        )
    })?;
    auth_hdr.set_sensitive(true);
    let ua = HeaderValue::from_str(&format!("hallow/{}", crate::VERSION))
        .unwrap_or_else(|_| HeaderValue::from_static("hallow"));

    let http_req = Request::builder()
        .method(Method::POST)
        .uri(&req.token_url)
        .header(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        )
        .header(ACCEPT, HeaderValue::from_static("application/json"))
        .header(AUTHORIZATION, auth_hdr)
        .header(USER_AGENT, ua)
        .body(Full::new(Bytes::from(form)))
        .map_err(|_| {
            TokenError::new(
                HttpFailureClass::Permanent,
                None,
                None,
                "failed to build Databricks OAuth token request".to_owned(),
            )
        })?;

    let resp = tokio::time::timeout(OAUTH_HTTP_TIMEOUT, client.request(http_req))
        .await
        .map_err(|_| {
            TokenError::retryable(
                None,
                None,
                "Databricks OAuth token request timed out".to_owned(),
            )
        })?
        .map_err(|e| {
            TokenError::retryable(
                None,
                None,
                format!("Databricks OAuth token request failed: {}", full_error(&e)),
            )
        })?;
    let status = resp.status();
    let retry_after = retry_after_delay(status, resp.headers());
    let body = Limited::new(resp.into_body(), MAX_OAUTH_RESPONSE_BYTES)
        .collect()
        .await
        .map_err(|_| {
            TokenError::retryable(
                Some(status.as_u16()),
                retry_after,
                "failed to read Databricks OAuth token response".to_owned(),
            )
        })?
        .to_bytes();

    if !status.is_success() {
        let code = status.as_u16();
        let msg = format!("Databricks OAuth token endpoint returned HTTP {code}");
        return if status == StatusCode::TOO_MANY_REQUESTS
            || status == StatusCode::REQUEST_TIMEOUT
            || status.is_server_error()
        {
            Err(TokenError::retryable(Some(code), retry_after, msg))
        } else {
            Err(TokenError::auth(Some(code), msg))
        };
    }

    let parsed = parse_oauth2_token_response(&body, now_epoch_secs).map_err(|_| {
        TokenError::auth(
            Some(status.as_u16()),
            "Databricks OAuth token response missing access_token".to_owned(),
        )
    })?;
    if !parsed.token().bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(TokenError::auth(
            Some(status.as_u16()),
            "Databricks OAuth token contains invalid characters".to_owned(),
        ));
    }
    Ok(parsed)
}

/// Resolve the Unity Catalog table name and fresh bearer token for one outbound Zerobus request.
pub(crate) async fn prepare_request(
    client: &HallowHttpClient,
    cfg: &DestinationConfig,
    batch_uri: &str,
    failed_token: Option<&str>,
) -> Result<(String, String), TokenError> {
    let table = ParsedTable::parse(&cfg.table)
        .map_err(|msg| TokenError::new(HttpFailureClass::Permanent, None, None, msg))?;
    let full_table = table.table_for_signal(signal_for_uri(batch_uri));
    let endpoint = if cfg.endpoint.trim().is_empty() {
        batch_uri
    } else {
        cfg.endpoint.as_str()
    };
    let workspace_id = extract_workspace_id(endpoint)
        .map_err(|msg| TokenError::new(HttpFailureClass::Permanent, None, None, msg))?;
    let token_url = resolve_token_url(&cfg.oauth_token_url)
        .map_err(|msg| TokenError::new(HttpFailureClass::Permanent, None, None, msg))?;
    let client_id = cfg.oauth_client_id.trim();
    if client_id.is_empty() {
        return Err(TokenError::auth(
            None,
            "Databricks destination requires oauth_client_id".to_owned(),
        ));
    }
    let secret_env = cfg.oauth_client_secret_env.trim();
    let Some(client_secret) = resolve_secret(secret_env, "") else {
        return Err(TokenError::auth(
            None,
            format!("Databricks OAuth client secret env var '{secret_env}' is not set"),
        ));
    };
    let scope = match cfg.oauth_scope.trim() {
        "" => DEFAULT_DATABRICKS_SCOPE.to_owned(),
        custom => custom.to_owned(),
    };
    let req = DatabricksTokenRequest {
        token_url,
        workspace_id,
        client_id: client_id.to_owned(),
        client_secret,
        scope,
        table,
        full_table: full_table.clone(),
    };
    let token = global_token_cache()
        .get_token(client, &req, current_epoch_secs(), failed_token)
        .await?;
    Ok((full_table, token))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ClientTlsConfig, HallowConfig};
    use crate::control::secrets::SecretsConfig;
    use crate::destinations::http_sinks::{
        HttpDeliverOutcome, encode_http_destination_batch, send_http_destination_batch,
    };
    use crate::destinations::{DestinationKind, FieldsForm, tryout};
    use crate::direct_path::{DirectPathDecision, evaluate_direct_path_eligibility};
    use crate::otlp_json::{
        transcode_otlp_json_logs, transcode_otlp_json_metrics, transcode_otlp_json_traces,
    };
    use crate::tls::build_http_client;
    use flate2::read::GzDecoder;
    use http::Response;
    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
    use std::collections::{HashMap, VecDeque};
    use std::convert::Infallible;
    use std::io::Read as _;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;
    use tokio::sync::Notify;

    #[derive(Debug, Clone)]
    struct CapturedRequest {
        path: String,
        headers: HashMap<String, String>,
        body: Bytes,
    }

    fn capture_req(path: String, hdrs: &http::HeaderMap, body: Bytes) -> CapturedRequest {
        let mut headers = HashMap::new();
        for (k, v) in hdrs {
            if let Ok(val) = v.to_str() {
                headers.insert(k.as_str().to_ascii_lowercase(), val.to_owned());
            }
        }
        CapturedRequest {
            path,
            headers,
            body,
        }
    }

    fn hdr<'a>(req: &'a CapturedRequest, key: &str) -> Option<&'a str> {
        req.headers.get(key).map(String::as_str)
    }

    fn field<'a>(form: &'a HashMap<String, String>, key: &str) -> Option<&'a str> {
        form.get(key).map(String::as_str)
    }

    /// A table whose token takes long: when somebody asks for it, and when it may come.
    type Pause = (String, Arc<Notify>, Arc<Notify>);
    type Case = (&'static str, fn(&mut DestinationConfig));

    struct MockState {
        token_hits: AtomicUsize,
        token_requests: Mutex<Vec<CapturedRequest>>,
        ingest_requests: Mutex<Vec<CapturedRequest>>,
        ingest_statuses: Mutex<VecDeque<StatusCode>>,
        token_statuses: Mutex<VecDeque<(StatusCode, String)>>,
        token_ttl: u64,
        pause_table: Mutex<Option<Pause>>,
    }

    impl MockState {
        fn new(token_ttl: u64) -> Arc<Self> {
            Arc::new(Self {
                token_hits: AtomicUsize::new(0),
                token_requests: Mutex::new(Vec::new()),
                ingest_requests: Mutex::new(Vec::new()),
                ingest_statuses: Mutex::new(VecDeque::new()),
                token_statuses: Mutex::new(VecDeque::new()),
                token_ttl,
                pause_table: Mutex::new(None),
            })
        }

        fn push_ingest(&self, statuses: &[StatusCode]) {
            self.ingest_statuses
                .lock()
                .unwrap()
                .extend(statuses.iter().copied());
        }
    }

    async fn spawn_mock_databricks(state: Arc<MockState>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let st = Arc::clone(&st);
                        async move {
                            let path = req.uri().path().to_owned();
                            let hdrs = req.headers().clone();
                            let body = req
                                .into_body()
                                .collect()
                                .await
                                .map_or_else(|_| Bytes::new(), http_body_util::Collected::to_bytes);
                            let cap = capture_req(path.clone(), &hdrs, body.clone());
                            if path == "/oidc/v1/token" {
                                let hit = st.token_hits.fetch_add(1, Ordering::SeqCst) + 1;
                                st.token_requests.lock().unwrap().push(cap);
                                let pause = st.pause_table.lock().unwrap().clone();
                                if let Some((needle, entered, release)) = pause
                                    && String::from_utf8_lossy(&body).contains(&needle)
                                {
                                    entered.notify_one();
                                    release.notified().await;
                                }
                                let override_resp = st.token_statuses.lock().unwrap().pop_front();
                                let (status, resp_body) = override_resp.unwrap_or_else(|| {
                                    (
                                        StatusCode::OK,
                                        format!(
                                            "{{\"access_token\":\"dbx-tok-{hit}\",\"expires_in\":{}}}",
                                            st.token_ttl
                                        ),
                                    )
                                });
                                return Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(status)
                                        .header(CONTENT_TYPE, "application/json")
                                        .body(Full::new(Bytes::from(resp_body)))
                                        .unwrap(),
                                );
                            }
                            st.ingest_requests.lock().unwrap().push(cap);
                            let status = st
                                .ingest_statuses
                                .lock()
                                .unwrap()
                                .pop_front()
                                .unwrap_or(StatusCode::OK);
                            let mut rb = Response::builder().status(status);
                            if status == StatusCode::TOO_MANY_REQUESTS {
                                rb = rb.header("retry-after", "0");
                            }
                            Ok::<_, Infallible>(rb.body(Full::new(Bytes::new())).unwrap())
                        }
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await;
                });
            }
        });
        format!("http://{addr}")
    }

    fn decode_form_fields(body: &[u8]) -> HashMap<String, String> {
        let raw = std::str::from_utf8(body).unwrap();
        let mut out = HashMap::new();
        for pair in raw.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                out.insert(percent_decode(k), percent_decode(v));
            }
        }
        out
    }

    fn percent_decode(raw: &str) -> String {
        let bytes = raw.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' && i + 2 < bytes.len() {
                let hi = char::from(bytes[i + 1]).to_digit(16).unwrap();
                let lo = char::from(bytes[i + 2]).to_digit(16).unwrap();
                out.push(u8::try_from((hi << 4) | lo).unwrap());
                i += 3;
            } else if bytes[i] == b'+' {
                out.push(b' ');
                i += 1;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        String::from_utf8(out).unwrap()
    }

    fn existing_env_secret() -> (&'static str, String) {
        for key in ["CARGO_PKG_NAME", "PATH", "HOME", "USER"] {
            if let Ok(val) = std::env::var(key)
                && !val.trim().is_empty()
            {
                return (key, val);
            }
        }
        panic!("expected at least one standard environment variable to be set");
    }

    fn sample_cfg(base_url: &str, env_var: &str) -> DestinationConfig {
        DestinationConfig {
            name: "dbx".to_owned(),
            kind: DestinationKind::Databricks,
            endpoint: base_url.to_owned(),
            table: "main.telemetry.hallow".to_owned(),
            oauth_token_url: base_url.to_owned(),
            oauth_client_id: "sp-client-123".to_owned(),
            oauth_client_secret_env: env_var.to_owned(),
            compression: "gzip".to_owned(),
            max_retries: 2,
            ..Default::default()
        }
    }

    fn make_token_req(token_url: &str, prefix: &str) -> DatabricksTokenRequest {
        let table = ParsedTable::parse(&format!("main.telemetry.{prefix}")).unwrap();
        let full_table = table.table_for_signal(DestSignal::Logs);
        DatabricksTokenRequest {
            token_url: token_url.to_owned(),
            workspace_id: "12345".to_owned(),
            client_id: "cid".to_owned(),
            client_secret: "super-secret-value".to_owned(),
            scope: "zerobus".to_owned(),
            table,
            full_table,
        }
    }

    fn sample_logs() -> Bytes {
        transcode_otlp_json_logs(
            br#"{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"checkout"}}]},"scopeLogs":[{"logRecords":[{"timeUnixNano":"1700000000000000000","severityNumber":9,"severityText":"INFO","body":{"stringValue":"order placed"}}]}]}]}"#,
        )
        .unwrap()
    }

    fn sample_traces() -> Bytes {
        transcode_otlp_json_traces(
            br#"{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"checkout"}}]},"scopeSpans":[{"spans":[{"traceId":"0102030405060708090a0b0c0d0e0f10","spanId":"0102030405060708","name":"GET /pay","kind":2,"startTimeUnixNano":"1700000000000000000","endTimeUnixNano":"1700000000050000000"}]}]}]}"#,
        )
        .unwrap()
    }

    fn sample_metrics() -> Bytes {
        transcode_otlp_json_metrics(
            br#"{"resourceMetrics":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"checkout"}}]},"scopeMetrics":[{"metrics":[{"name":"http.requests","gauge":{"dataPoints":[{"timeUnixNano":"1700000000000000000","asDouble":42.0}]}}]}]}]}"#,
        )
        .unwrap()
    }

    #[test]
    fn table_parsing_workspace_id_and_token_url() {
        for raw in [
            "main.telemetry.hallow",
            "main.telemetry.hallow_otel_logs",
            "main.telemetry.hallow_otel_spans",
            "main.telemetry.hallow_otel_metrics",
        ] {
            let parsed = ParsedTable::parse(raw).unwrap();
            assert_eq!(parsed.catalog, "main");
            assert_eq!(parsed.schema, "telemetry");
            assert_eq!(parsed.prefix, "hallow");
            for (sig, want) in [
                (DestSignal::Logs, "main.telemetry.hallow_otel_logs"),
                (DestSignal::Traces, "main.telemetry.hallow_otel_spans"),
                (DestSignal::Metrics, "main.telemetry.hallow_otel_metrics"),
            ] {
                assert_eq!(parsed.table_for_signal(sig), want);
            }
        }

        for (uri, want) in [
            (
                "https://12345.zerobus.us-east-1.cloud.databricks.com/v1/logs",
                DestSignal::Logs,
            ),
            (
                "https://12345.zerobus.us-east-1.cloud.databricks.com/v1/traces",
                DestSignal::Traces,
            ),
            (
                "https://12345.zerobus.us-east-1.cloud.databricks.com/v1/metrics/",
                DestSignal::Metrics,
            ),
        ] {
            assert_eq!(signal_for_uri(uri), want);
        }

        for (ep, want) in [
            (
                "https://1234567890.zerobus.us-east-1.cloud.databricks.com",
                "1234567890",
            ),
            (
                "https://9876543210.zerobus.eastus.azuredatabricks.net/v1/logs",
                "9876543210",
            ),
        ] {
            assert_eq!(extract_workspace_id(ep).unwrap(), want);
        }

        for (raw, want) in [
            (
                "https://dbc-abc.cloud.databricks.com",
                "https://dbc-abc.cloud.databricks.com/oidc/v1/token",
            ),
            (
                "https://dbc-abc.cloud.databricks.com/",
                "https://dbc-abc.cloud.databricks.com/oidc/v1/token",
            ),
            (
                "https://dbc-abc.cloud.databricks.com/oidc/v1/token",
                "https://dbc-abc.cloud.databricks.com/oidc/v1/token",
            ),
            (
                "https://proxy.example.com/custom/token",
                "https://proxy.example.com/custom/token",
            ),
        ] {
            assert_eq!(resolve_token_url(raw).unwrap(), want);
        }
    }

    #[test]
    fn startup_validation_messages_for_wrong_settings() {
        let valid_toml = r#"
[destinations]
enabled = true
[[destinations.destinations]]
name = "dbx"
kind = "databricks"
endpoint = "https://1234567890.zerobus.us-east-1.cloud.databricks.com"
table = "main.telemetry.hallow"
oauth_token_url = "https://dbc-abc.cloud.databricks.com"
oauth_client_id = "sp-id"
oauth_client_secret_env = "DATABRICKS_CLIENT_SECRET"
compression = "gzip"
"#;
        let parsed = HallowConfig::from_toml_str(valid_toml).unwrap();
        assert!(parsed.destinations.destinations[0].validate().is_ok());

        let base = parsed.destinations.destinations[0].clone();
        let cases: &[Case] = &[
            ("endpoint", |c| c.endpoint.clear()),
            ("endpoint", |c| c.endpoint = "ftp://bad.host".to_owned()),
            ("endpoint", |c| c.endpoint = "https://".to_owned()),
            ("three parts", |c| c.table = "hallow_logs".to_owned()),
            ("three parts", |c| c.table = "main.telemetry".to_owned()),
            ("three parts", |c| c.table = "a.b.c.d".to_owned()),
            ("non-empty parts", |c| c.table = "main..hallow".to_owned()),
            ("prefix", |c| {
                c.table = "main.telemetry._otel_logs".to_owned();
            }),
            ("oauth_token_url", |c| c.oauth_token_url.clear()),
            ("oauth_token_url", |c| {
                c.oauth_token_url = "ftp://bad".to_owned();
            }),
            ("oauth_client_id", |c| c.oauth_client_id.clear()),
            ("oauth_client_id", |c| {
                c.oauth_client_id = "bad:id".to_owned();
            }),
            ("oauth_client_secret_env", |c| {
                c.oauth_client_secret_env.clear();
            }),
            ("oauth_client_secret_env", |c| {
                c.oauth_client_secret_env = "BAD=NAME".to_owned();
            }),
            ("compression", |c| c.compression = "zstd".to_owned()),
            ("format", |c| c.format = "json".to_owned()),
        ];

        for (expected_word, mutate) in cases {
            let mut bad = base.clone();
            mutate(&mut bad);
            let err_dest = bad.validate().unwrap_err();
            assert!(
                err_dest.contains(expected_word),
                "DestinationConfig::validate expected '{expected_word}', got: {err_dest}"
            );

            let mut full = HallowConfig::default();
            full.destinations.enabled = true;
            full.destinations.destinations.push(bad);
            let err_cfg = full.validate().unwrap_err().to_string();
            assert!(
                err_cfg.contains(expected_word),
                "HallowConfig::validate expected '{expected_word}', got: {err_cfg}"
            );
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn local_server_checks_headers_form_tables_caching_and_401_retry() {
        let state = MockState::new(3_600);
        let base_url = spawn_mock_databricks(Arc::clone(&state)).await;
        let (env_var, secret_val) = existing_env_secret();
        let client = build_http_client(&ClientTlsConfig::default(), false).unwrap();

        let cfg = sample_cfg(&base_url, env_var);
        let logs_payload = sample_logs();
        let batch = encode_http_destination_batch(&cfg, DestSignal::Logs, &logs_payload).unwrap();
        assert_eq!(batch.uri, format!("{base_url}/v1/logs"));
        assert_eq!(batch.content_type, "application/x-protobuf");
        assert_eq!(batch.content_encoding, Some("gzip"));

        // Send 6 sequential + 4 concurrent batches -> must trigger ONLY ONE token request.
        for _ in 0..6 {
            let out = send_http_destination_batch(&client, &cfg, &batch).await;
            assert!(matches!(out, HttpDeliverOutcome::Delivered { .. }));
        }
        let (r1, r2, r3, r4) = tokio::join!(
            send_http_destination_batch(&client, &cfg, &batch),
            send_http_destination_batch(&client, &cfg, &batch),
            send_http_destination_batch(&client, &cfg, &batch),
            send_http_destination_batch(&client, &cfg, &batch),
        );
        for out in [r1, r2, r3, r4] {
            assert!(matches!(out, HttpDeliverOutcome::Delivered { .. }));
        }
        assert_eq!(state.token_hits.load(Ordering::SeqCst), 1);

        // Verify token request Basic auth, content-type, and exact OAuth form fields.
        let tok_req = state.token_requests.lock().unwrap()[0].clone();
        let basic = base64_encode(format!("sp-client-123:{secret_val}").as_bytes());
        let expected_basic = format!("Basic {basic}");
        let got_basic = hdr(&tok_req, "authorization");
        assert_eq!(got_basic, Some(expected_basic.as_str()));
        let tok_ct = hdr(&tok_req, "content-type");
        assert_eq!(tok_ct, Some("application/x-www-form-urlencoded"));
        let form = decode_form_fields(&tok_req.body);
        assert_eq!(field(&form, "grant_type"), Some("client_credentials"));
        assert_eq!(field(&form, "scope"), Some("zerobus"));
        let resource = field(&form, "resource");
        assert_eq!(
            resource,
            Some("api://databricks/workspaces/127/zerobusDirectWriteApi")
        );
        let details = field(&form, "authorization_details");
        assert_eq!(
            details,
            Some(
                r#"[{"type":"unity_catalog_privileges","privileges":["USE CATALOG"],"object_type":"CATALOG","object_full_path":"main"},{"type":"unity_catalog_privileges","privileges":["USE SCHEMA"],"object_type":"SCHEMA","object_full_path":"main.telemetry"},{"type":"unity_catalog_privileges","privileges":["SELECT","MODIFY"],"object_type":"TABLE","object_full_path":"main.telemetry.hallow_otel_logs","operations":["zerobuswrite"]}]"#
            )
        );

        // Verify ingest request headers and gzipped OTLP protobuf body.
        let ingest_req = state.ingest_requests.lock().unwrap()[0].clone();
        assert_eq!(ingest_req.path, "/v1/logs");
        let ingest_ct = hdr(&ingest_req, "content-type");
        assert_eq!(ingest_ct, Some("application/x-protobuf"));
        assert_eq!(hdr(&ingest_req, "content-encoding"), Some("gzip"));
        let log_tbl = hdr(&ingest_req, DATABRICKS_TABLE_HEADER);
        assert_eq!(log_tbl, Some("main.telemetry.hallow_otel_logs"));
        assert_eq!(hdr(&ingest_req, "authorization"), Some("Bearer dbx-tok-1"));
        let mut decoded = Vec::new();
        GzDecoder::new(ingest_req.body.as_ref())
            .read_to_end(&mut decoded)
            .unwrap();
        assert_eq!(decoded.as_slice(), logs_payload.as_ref());

        // Traces and metrics with a pre-suffixed table + custom oauth_scope -> separate tokens.
        let mut custom_cfg = cfg.clone();
        custom_cfg.table = "main.telemetry.hallow_otel_logs".to_owned();
        custom_cfg.oauth_scope = "zerobus".to_owned();
        custom_cfg.compression = "none".to_owned();

        let trace_batch =
            encode_http_destination_batch(&custom_cfg, DestSignal::Traces, &sample_traces())
                .unwrap();
        assert_eq!(trace_batch.uri, format!("{base_url}/v1/traces"));
        let trace_out = send_http_destination_batch(&client, &custom_cfg, &trace_batch).await;
        assert!(matches!(trace_out, HttpDeliverOutcome::Delivered { .. }));

        let metric_batch =
            encode_http_destination_batch(&custom_cfg, DestSignal::Metrics, &sample_metrics())
                .unwrap();
        assert_eq!(metric_batch.uri, format!("{base_url}/v1/metrics"));
        let metric_out = send_http_destination_batch(&client, &custom_cfg, &metric_batch).await;
        assert!(matches!(metric_out, HttpDeliverOutcome::Delivered { .. }));

        assert_eq!(state.token_hits.load(Ordering::SeqCst), 3);
        let tok_reqs = state.token_requests.lock().unwrap().clone();
        let trace_form = decode_form_fields(&tok_reqs[1].body);
        assert_eq!(field(&trace_form, "scope"), Some("zerobus"));
        let trace_auth = field(&trace_form, "authorization_details").unwrap();
        assert!(trace_auth.contains("main.telemetry.hallow_otel_spans"));
        let metric_form = decode_form_fields(&tok_reqs[2].body);
        let metric_auth = field(&metric_form, "authorization_details").unwrap();
        assert!(metric_auth.contains("main.telemetry.hallow_otel_metrics"));

        let ingest_reqs = state.ingest_requests.lock().unwrap().clone();
        assert_eq!(ingest_reqs[10].path, "/v1/traces");
        let trace_tbl = hdr(&ingest_reqs[10], DATABRICKS_TABLE_HEADER);
        assert_eq!(trace_tbl, Some("main.telemetry.hallow_otel_spans"));
        assert_eq!(ingest_reqs[11].path, "/v1/metrics");
        let metric_tbl = hdr(&ingest_reqs[11], DATABRICKS_TABLE_HEADER);
        assert_eq!(metric_tbl, Some("main.telemetry.hallow_otel_metrics"));

        // 401 on ingest -> refreshes token once and retries once to succeed.
        state.push_ingest(&[StatusCode::UNAUTHORIZED, StatusCode::OK]);
        let out = send_http_destination_batch(&client, &cfg, &batch).await;
        assert!(matches!(out, HttpDeliverOutcome::Delivered { .. }));
        assert_eq!(state.token_hits.load(Ordering::SeqCst), 4);
        let last_ingest = state
            .ingest_requests
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .clone();
        assert_eq!(hdr(&last_ingest, "authorization"), Some("Bearer dbx-tok-4"));

        // Two consecutive 401s -> refreshes once, retries once, then fails with Auth.
        state.push_ingest(&[StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED]);
        let out = send_http_destination_batch(&client, &cfg, &batch).await;
        assert!(
            matches!(
                out,
                HttpDeliverOutcome::Failed {
                    class: HttpFailureClass::Auth,
                    status_code: Some(401),
                    ..
                }
            ),
            "{out:?}"
        );
        assert_eq!(state.token_hits.load(Ordering::SeqCst), 5);

        // 429 and 503 retry and succeed; 400/403/404/500 match otlp_http failure classes.
        state.push_ingest(&[StatusCode::TOO_MANY_REQUESTS, StatusCode::OK]);
        let out_429 = send_http_destination_batch(&client, &cfg, &batch).await;
        assert!(matches!(
            out_429,
            HttpDeliverOutcome::Delivered { retries: 1, .. }
        ));

        state.push_ingest(&[StatusCode::SERVICE_UNAVAILABLE, StatusCode::OK]);
        let out_503 = send_http_destination_batch(&client, &cfg, &batch).await;
        assert!(matches!(
            out_503,
            HttpDeliverOutcome::Delivered { retries: 1, .. }
        ));

        for (status, expected_class) in [
            (StatusCode::BAD_REQUEST, HttpFailureClass::Permanent),
            (StatusCode::FORBIDDEN, HttpFailureClass::Auth),
            (StatusCode::NOT_FOUND, HttpFailureClass::NotFound),
        ] {
            state.push_ingest(&[status]);
            let out = send_http_destination_batch(&client, &cfg, &batch).await;
            assert!(
                matches!(
                    out,
                    HttpDeliverOutcome::Failed {
                        class,
                        retries: 0,
                        ..
                    } if class == expected_class
                ),
                "status {status}: {out:?}"
            );
        }

        let mut one_try = cfg.clone();
        one_try.max_retries = 1;
        state.push_ingest(&[
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::INTERNAL_SERVER_ERROR,
        ]);
        let out_500 = send_http_destination_batch(&client, &one_try, &batch).await;
        assert!(matches!(
            out_500,
            HttpDeliverOutcome::Failed {
                class: HttpFailureClass::Retryable,
                retries: 1,
                status_code: Some(500),
                ..
            }
        ));
    }

    async fn tok_ok(
        cache: &DatabricksTokenCache,
        client: &HallowHttpClient,
        req: &DatabricksTokenRequest,
        now: u64,
    ) -> String {
        cache.get_token(client, req, now, None).await.unwrap()
    }

    async fn tok_err(
        cache: &DatabricksTokenCache,
        client: &HallowHttpClient,
        req: &DatabricksTokenRequest,
        now: u64,
        bad: Option<&str>,
    ) -> TokenError {
        cache.get_token(client, req, now, bad).await.unwrap_err()
    }

    #[tokio::test]
    async fn token_cache_renews_five_minutes_early_and_isolates_tables() {
        let state = MockState::new(3_600);
        let base_url = spawn_mock_databricks(Arc::clone(&state)).await;
        let client = build_http_client(&ClientTlsConfig::default(), false).unwrap();
        let cache = Arc::new(DatabricksTokenCache::new());
        let token_url = resolve_token_url(&base_url).unwrap();

        let req_a = make_token_req(&token_url, "table_a");
        let req_b = make_token_req(&token_url, "table_b");
        assert!(!format!("{req_a:?}").contains("super-secret-value"));
        assert!(format!("{req_a:?}").contains("<redacted>"));

        // Pause table_a token exchange and prove table_b does not block on it while concurrent
        // callers for table_a coalesce into one HTTP request.
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        *state.pause_table.lock().unwrap() = Some((
            "table_a_otel_logs".to_owned(),
            Arc::clone(&entered),
            Arc::clone(&release),
        ));

        let c1 = Arc::clone(&cache);
        let cli1 = client.clone();
        let r1 = make_token_req(&token_url, "table_a");
        let t1 = tokio::spawn(async move { c1.get_token(&cli1, &r1, 10_000, None).await });
        entered.notified().await;

        let c2 = Arc::clone(&cache);
        let cli2 = client.clone();
        let r2 = make_token_req(&token_url, "table_a");
        let t2 = tokio::spawn(async move { c2.get_token(&cli2, &r2, 10_000, None).await });
        tokio::task::yield_now().await;

        // table_b resolves immediately even while table_a is paused in flight.
        let tok_b = tokio::time::timeout(
            Duration::from_secs(2),
            cache.get_token(&client, &req_b, 10_000, None),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(tok_b.starts_with("dbx-tok-"));

        release.notify_one();
        let tok_a1 = t1.await.unwrap().unwrap();
        let tok_a2 = t2.await.unwrap().unwrap();
        assert_eq!(tok_a1, tok_a2);
        // Only 2 token requests total: 1 for table_a (shared by t1+t2) and 1 for table_b.
        assert_eq!(state.token_hits.load(Ordering::SeqCst), 2);
        *state.pause_table.lock().unwrap() = None;

        // 5-minute renewal boundary (expires_at = 13_600 -> fresh at 13_299, renews at 13_300).
        let still_fresh = tok_ok(&cache, &client, &req_a, 13_299).await;
        assert_eq!(still_fresh, tok_a1);
        assert_eq!(state.token_hits.load(Ordering::SeqCst), 2);

        let renewed = tok_ok(&cache, &client, &req_a, 13_300).await;
        assert_ne!(renewed, tok_a1);
        assert_eq!(state.token_hits.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn token_endpoint_errors_bounded_eviction_and_prepare_errors() {
        let state = MockState::new(3_600);
        let base_url = spawn_mock_databricks(Arc::clone(&state)).await;
        let client = build_http_client(&ClientTlsConfig::default(), false).unwrap();
        let token_url = resolve_token_url(&base_url).unwrap();
        let cache = DatabricksTokenCache::with_max_entries(2);

        // Prime cache and verify bounded eviction (expired cleanup + capacity cap).
        let req_a = make_token_req(&token_url, "evict_a");
        let req_b = make_token_req(&token_url, "evict_b");
        let req_c = make_token_req(&token_url, "evict_c");
        let req_d = make_token_req(&token_url, "evict_d");
        let _ = tok_ok(&cache, &client, &req_a, 1_000).await;
        let _ = tok_ok(&cache, &client, &req_b, 4_500).await;
        // At now=4_500, evict_a (expires 4_600) is inside the 5m margin so retain drops it.
        let _ = tok_ok(&cache, &client, &req_c, 4_500).await;
        assert!(cache.inner.len() <= 2);
        // Both evict_b and evict_c are fresh at 4_500, so adding evict_d triggers fallback eviction.
        let tok_d = tok_ok(&cache, &client, &req_d, 4_500).await;
        assert!(cache.inner.len() <= 2);

        // Error responses never leak body, secret, or invalid token bytes.
        state.token_statuses.lock().unwrap().extend([
            (
                StatusCode::UNAUTHORIZED,
                r#"{"error":"invalid_client","secret":"super-secret-value"}"#.to_owned(),
            ),
            (StatusCode::SERVICE_UNAVAILABLE, "overloaded".to_owned()),
            (StatusCode::OK, r#"{"expires_in":3600}"#.to_owned()),
            (
                StatusCode::OK,
                "{\"access_token\":\"bad\\ntoken\",\"expires_in\":3600}".to_owned(),
            ),
        ]);

        let err_401 = tok_err(&cache, &client, &req_d, 4_500, Some(&tok_d)).await;
        assert_eq!(err_401.class, HttpFailureClass::Auth);
        assert_eq!(err_401.status_code, Some(401));
        assert!(!err_401.reason.contains("super-secret-value"));

        let err_503 = tok_err(&cache, &client, &req_d, 4_500, None).await;
        assert_eq!(err_503.class, HttpFailureClass::Retryable);
        assert_eq!(err_503.status_code, Some(503));

        let err_missing = tok_err(&cache, &client, &req_d, 4_500, None).await;
        assert_eq!(err_missing.class, HttpFailureClass::Auth);

        let err_chars = tok_err(&cache, &client, &req_d, 4_500, None).await;
        assert_eq!(err_chars.class, HttpFailureClass::Auth);
        assert!(!err_chars.reason.contains("bad"));

        // Transport failure against an unreachable local port classifies as Retryable.
        let dead_req = make_token_req("http://127.0.0.1:1/oidc/v1/token", "dead");
        let err_net = tok_err(&cache, &client, &dead_req, 1_000, None).await;
        assert_eq!(err_net.class, HttpFailureClass::Retryable);

        // prepare_request config/secret error paths.
        let (env_var, _) = existing_env_secret();
        let logs_uri = format!("{base_url}/v1/logs");
        let mut cfg = sample_cfg(&base_url, env_var);
        cfg.endpoint.clear();
        let ok_fallback = prepare_request(&client, &cfg, &logs_uri, None).await;
        assert_eq!(ok_fallback.unwrap().0, "main.telemetry.hallow_otel_logs");

        let mut no_cid = sample_cfg(&base_url, env_var);
        no_cid.oauth_client_id.clear();
        let err_cid = prepare_request(&client, &no_cid, &logs_uri, None).await;
        assert_eq!(err_cid.unwrap_err().class, HttpFailureClass::Auth);
    }

    #[tokio::test]
    async fn direct_path_metadata_and_tryout_work_for_databricks() {
        let state = MockState::new(3_600);
        let base_url = spawn_mock_databricks(Arc::clone(&state)).await;
        let (env_var, _) = existing_env_secret();
        let cfg = sample_cfg(&base_url, env_var);

        assert_eq!(FieldsForm::of(&cfg), FieldsForm::Otlp);
        assert!(cfg.accepts_signal(DestSignal::Logs));
        assert!(cfg.accepts_signal(DestSignal::Traces));
        assert!(cfg.accepts_signal(DestSignal::Metrics));
        assert_eq!(cfg.public_meta().resource, "main.telemetry.hallow");
        let max_raw = DestinationKind::Databricks
            .vendor_payload_cap()
            .map(|c| c.max_uncompressed_bytes);
        assert_eq!(max_raw, Some(DATABRICKS_MAX_UNCOMPRESSED_BYTES));

        let mut full = HallowConfig::default();
        full.destinations.enabled = true;
        full.destinations.destinations.push(cfg.clone());
        let decision = evaluate_direct_path_eligibility(&full);
        assert_eq!(decision, DirectPathDecision::Active);

        let secrets = SecretsConfig::default();
        assert_eq!(tryout::try_out(&cfg, &secrets).await, Ok("log"));

        let mut missing_secret = cfg;
        missing_secret.oauth_client_secret_env = "HALLOW_DBX_MISSING_SECRET_TEST".to_owned();
        let res = tryout::try_out(&missing_secret, &secrets).await;
        let why = res.unwrap_err();
        assert!(why.contains("HALLOW_DBX_MISSING_SECRET_TEST"), "{why}");
        let parsed_kind = crate::replay::parse_destination_kind("databricks");
        assert_eq!(parsed_kind, Some(DestinationKind::Databricks));
    }

    #[test]
    fn databricks_protobuf_format_is_accepted_by_config_and_schema() {
        let toml = r#"
[destinations]
enabled = true
[[destinations.destinations]]
name = "dbx"
kind = "databricks"
endpoint = "https://1234567890.zerobus.us-east-1.cloud.databricks.com"
table = "main.telemetry.hallow"
oauth_token_url = "https://dbc-abc.cloud.databricks.com"
oauth_client_id = "sp-id"
oauth_client_secret_env = "DATABRICKS_CLIENT_SECRET"
format = "protobuf"
"#;
        let cfg = HallowConfig::from_toml_str(toml).unwrap();
        assert_eq!(cfg.destinations.destinations[0].validate(), Ok(()));
        assert!(cfg.validate().is_ok());

        let schema: serde_json::Value =
            serde_json::from_str(include_str!("../../docs/schema/hallow-config.schema.json"))
                .unwrap();
        let formats = schema["$defs"]["DestinationConfig"]["properties"]["format"]["enum"]
            .as_array()
            .unwrap();
        assert!(
            formats.iter().any(|v| v.as_str() == Some("protobuf")),
            "DestinationConfig.properties.format.enum must allow \"protobuf\": {formats:?}"
        );
    }

    #[tokio::test]
    async fn databricks_invalid_inputs_oversized_token_and_prepare_errors() {
        for bad_table in [
            "",
            "   ",
            "main.telemetry.bad name",
            "main.telemetry.bad\tname",
        ] {
            let err = ParsedTable::parse(bad_table).unwrap_err();
            assert!(err.contains("three parts"), "table={bad_table:?}: {err}");
        }
        for bad_ep in ["", "   ", "https://bad host/v1/logs", "https://bad\tname"] {
            let err = extract_workspace_id(bad_ep).unwrap_err();
            assert!(err.contains("endpoint"), "ep={bad_ep:?}: {err}");
        }
        let dot_err =
            extract_workspace_id("https://.zerobus.us-east-1.cloud.databricks.com").unwrap_err();
        assert!(dot_err.contains("workspace id"), "{dot_err}");
        for bad_url in [
            "",
            "   ",
            "https://bad host",
            "https://[::1",
            "https:///no-host",
        ] {
            let err = resolve_token_url(bad_url).unwrap_err();
            assert!(err.contains("oauth_token_url"), "url={bad_url:?}: {err}");
        }

        let (env_var, _) = existing_env_secret();
        let mut missing_ep = sample_cfg(
            "https://12345.zerobus.us-east-1.cloud.databricks.com",
            env_var,
        );
        missing_ep.endpoint.clear();
        let ep_err = validate_config(&missing_ep).unwrap_err();
        assert!(ep_err.contains("requires endpoint"), "{ep_err}");

        let state = MockState::new(3_600);
        let base_url = spawn_mock_databricks(Arc::clone(&state)).await;
        let client = build_http_client(&ClientTlsConfig::default(), false).unwrap();
        let token_url = resolve_token_url(&base_url).unwrap();
        let cache = DatabricksTokenCache::default();

        let good_req = make_token_req(&token_url, "default_ok");
        let first_tok = tok_ok(&cache, &client, &good_req, 1_000).await;
        assert!(first_tok.starts_with("dbx-tok-"));

        let bad_uri_req = make_token_req("http://bad host/oidc/v1/token", "bad_uri");
        let uri_err = tok_err(&cache, &client, &bad_uri_req, 1_000, None).await;
        assert_eq!(uri_err.class, HttpFailureClass::Permanent);
        assert!(
            uri_err
                .reason
                .contains("build Databricks OAuth token request")
        );

        let oversized_body = "x".repeat(MAX_OAUTH_RESPONSE_BYTES + 64);
        state
            .token_statuses
            .lock()
            .unwrap()
            .push_back((StatusCode::OK, oversized_body));
        let over_req = make_token_req(&token_url, "oversized");
        let over_err = tok_err(&cache, &client, &over_req, 1_000, None).await;
        assert_eq!(over_err.class, HttpFailureClass::Retryable);
        assert_eq!(over_err.status_code, Some(200));

        let logs_uri = format!("{base_url}/v1/logs");
        let prepare_cases: &[Case] = &[
            ("three parts", |c| c.table = "only_one_part".to_owned()),
            ("endpoint", |c| c.endpoint = "ftp://bad.host".to_owned()),
            ("oauth_token_url", |c| {
                c.oauth_token_url = "ftp://bad.host".to_owned();
            }),
        ];
        for (expected, mutate) in prepare_cases {
            let mut bad = sample_cfg(&base_url, env_var);
            mutate(&mut bad);
            let err = prepare_request(&client, &bad, &logs_uri, None)
                .await
                .unwrap_err();
            assert_eq!(err.class, HttpFailureClass::Permanent);
            assert!(
                err.reason.contains(expected),
                "expected '{expected}', got: {}",
                err.reason
            );
        }
    }
}
