//! Pure-Rust cached Cloud IAM credential provider chain:
//! `AWS` (`Env` -> `EKS` `IRSA` -> `ECS` Task Role -> `EC2` `IMDSv2` -> `STS` `AssumeRole`),
//! `GCP` (Metadata / Service Account), and `Azure` (Managed Identity `IMDS`).

use crate::sources::mini_json;
use crate::tls::HallowHttpClient;
use bytes::Bytes;
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use http::{HeaderName, HeaderValue, Method, Request, Uri};
use http_body_util::{BodyExt as _, Full, Limited};
use ring::{digest, hmac};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::RwLock;

/// Early refresh margin before token/credential expiration (60 seconds).
pub const DEFAULT_REFRESH_MARGIN_SECS: u64 = 60;

/// Default `EC2` `IMDSv2` base URL.
pub const DEFAULT_AWS_IMDS_BASE: &str = "http://169.254.169.254";

/// Default `ECS` task metadata relative-URI base URL.
pub const DEFAULT_AWS_ECS_BASE: &str = "http://169.254.170.2";

/// Default `AWS` `STS` endpoint template (`{region}` is expanded at request time).
pub const DEFAULT_AWS_STS_TEMPLATE: &str = "https://sts.{region}.amazonaws.com";

/// Default `GCP` compute metadata server base URL.
pub const DEFAULT_GCP_METADATA_BASE: &str = "http://metadata.google.internal";

/// Default `Azure` Instance Metadata Service (`IMDS`) base URL.
pub const DEFAULT_AZURE_IMDS_BASE: &str = "http://169.254.169.254";

const AWS_IMDS_TOKEN_TTL: &str = "21600";
const MAX_AUTH_RESPONSE_BYTES: usize = 256 * 1024;
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(3);
const DEFAULT_BEARER_TTL_SECS: u64 = 3600;
/// When nobody has `AWS` credentials for us, ask again after this long.
const ASK_AGAIN_SECS: u64 = 10;

/// Resolved `AWS` temporary or static credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AwsCredentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: Option<String>,
    pub region: Option<String>,
    pub expires_at_epoch_secs: Option<u64>,
}

impl AwsCredentials {
    /// Returns `true` when credentials are static (`expires_at_epoch_secs == None`)
    /// or still outside the early refresh margin before expiration.
    pub const fn is_fresh(&self, now_epoch_secs: u64, margin_secs: u64) -> bool {
        match self.expires_at_epoch_secs {
            None => true,
            Some(exp) => now_epoch_secs.saturating_add(margin_secs) < exp,
        }
    }

    /// Returns `true` when credentials have not strictly passed `expires_at_epoch_secs`.
    const fn is_unexpired(&self, now_epoch_secs: u64) -> bool {
        match self.expires_at_epoch_secs {
            None => true,
            Some(exp) => now_epoch_secs < exp,
        }
    }
}

/// Configurable endpoints for `AWS` `IMDSv2`, `ECS` Task Role, and `STS` calls
/// (overridable for deterministic loopback HTTP integration tests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AwsAuthEndpoints {
    /// `EC2` `IMDSv2` base URL (default `"http://169.254.169.254"`).
    pub imds_base_url: String,
    /// `ECS` Task Role base URL for `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` (default `"http://169.254.170.2"`).
    pub ecs_base_url: String,
    /// `STS` endpoint URL or template supporting `{region}` substitution (default `"https://sts.{region}.amazonaws.com"`).
    pub sts_endpoint_template: String,
    /// Per-HTTP-request timeout for metadata & `STS` calls.
    pub request_timeout: Duration,
}

impl Default for AwsAuthEndpoints {
    fn default() -> Self {
        Self {
            imds_base_url: DEFAULT_AWS_IMDS_BASE.to_owned(),
            ecs_base_url: DEFAULT_AWS_ECS_BASE.to_owned(),
            sts_endpoint_template: DEFAULT_AWS_STS_TEMPLATE.to_owned(),
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
        }
    }
}

impl AwsAuthEndpoints {
    /// Resolve the effective `STS` URL for `region` (defaulting empty region to `"us-east-1"`).
    pub fn sts_url(&self, region: &str) -> String {
        let effective = if region.trim().is_empty() {
            "us-east-1"
        } else {
            region.trim()
        };
        self.sts_endpoint_template.replace("{region}", effective)
    }
}

/// Thread-safe, cached `AWS` credential provider with a 60-second early refresh margin.
#[derive(Debug)]
pub struct AwsCredentialProvider {
    cache: RwLock<Option<AwsCredentials>>,
    /// When the last question gave nothing, or 0.
    asked_in_vain: AtomicU64,
    endpoints: AwsAuthEndpoints,
    refresh_margin_secs: u64,
}

impl Default for AwsCredentialProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl AwsCredentialProvider {
    /// Create a provider using default `AWS` endpoints and a 60-second refresh margin.
    pub fn new() -> Self {
        Self::with_endpoints(AwsAuthEndpoints::default())
    }

    /// Create a provider with custom `IMDS`/`ECS`/`STS` endpoints.
    pub fn with_endpoints(endpoints: AwsAuthEndpoints) -> Self {
        Self {
            cache: RwLock::new(None),
            asked_in_vain: AtomicU64::new(0),
            endpoints,
            refresh_margin_secs: DEFAULT_REFRESH_MARGIN_SECS,
        }
    }

    /// Override the early refresh margin in seconds (default `60`).
    #[must_use]
    pub const fn with_refresh_margin(mut self, margin_secs: u64) -> Self {
        self.refresh_margin_secs = margin_secs;
        self
    }

    /// Resolve or return cached `AWS` credentials using process environment variables.
    pub async fn get_credentials(&self, client: &HallowHttpClient) -> Option<AwsCredentials> {
        self.get_credentials_with_env(client, current_epoch_secs(), |k| std::env::var(k).ok())
            .await
    }

    /// Resolve or return cached `AWS` credentials using an explicit clock and env closure.
    pub async fn get_credentials_with_env<F>(
        &self,
        client: &HallowHttpClient,
        now_epoch_secs: u64,
        env_fn: F,
    ) -> Option<AwsCredentials>
    where
        F: Fn(&str) -> Option<String>,
    {
        let snapshot = AwsEnvSnapshot::capture(&env_fn);
        self.get_credentials_with_snapshot(client, now_epoch_secs, &snapshot)
            .await
    }

    async fn get_credentials_with_snapshot(
        &self,
        client: &HallowHttpClient,
        now_epoch_secs: u64,
        snapshot: &AwsEnvSnapshot,
    ) -> Option<AwsCredentials> {
        // What is known, unless it is time to ask.
        let known = |cached: &Option<AwsCredentials>| {
            let vain = self.asked_in_vain.load(Ordering::Relaxed);
            let is_too_soon = vain != 0 && now_epoch_secs.abs_diff(vain) < ASK_AGAIN_SECS;
            match cached {
                Some(creds) if creds.is_fresh(now_epoch_secs, self.refresh_margin_secs) => {
                    Some(Some(creds.clone()))
                }
                Some(creds) if is_too_soon && creds.is_unexpired(now_epoch_secs) => {
                    Some(Some(creds.clone()))
                }
                _ => is_too_soon.then_some(None),
            }
        };
        if let Some(answer) = known(&*self.cache.read().await) {
            return answer;
        }
        let mut guard = self.cache.write().await;
        if let Some(answer) = known(&guard) {
            return answer;
        }

        if let Some(fresh) =
            resolve_aws_credentials_from_snapshot(client, &self.endpoints, snapshot).await
        {
            *guard = Some(fresh.clone());
            self.asked_in_vain.store(0, Ordering::Relaxed);
            return Some(fresh);
        }
        self.asked_in_vain.store(now_epoch_secs, Ordering::Relaxed);

        // If refresh failed transiently while cached credentials are still strictly unexpired,
        // keep serving them; otherwise drop expired credentials.
        if let Some(ref existing) = *guard {
            if existing.is_unexpired(now_epoch_secs) {
                return Some(existing.clone());
            }
            *guard = None;
        }
        None
    }

    /// Evict any cached `AWS` credentials so the next lookup performs fresh resolution.
    pub async fn invalidate(&self) {
        *self.cache.write().await = None;
        self.asked_in_vain.store(0, Ordering::Relaxed);
    }
}

/// Process-wide cached `AWS` credential provider singleton.
pub fn global_aws_provider() -> &'static AwsCredentialProvider {
    static PROVIDER: OnceLock<AwsCredentialProvider> = OnceLock::new();
    PROVIDER.get_or_init(AwsCredentialProvider::new)
}

/// Resolve `AWS` credentials using default endpoints and process environment variables
/// in strict `AWS` SDK order:
/// 1. Static/env (`AWS_ACCESS_KEY_ID` + `AWS_SECRET_ACCESS_KEY` + optional `AWS_SESSION_TOKEN`).
/// 2. `EKS` `IRSA` Web Identity (`AWS_WEB_IDENTITY_TOKEN_FILE` + `AWS_ROLE_ARN`).
/// 3. `ECS` Task Role (`AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` or `AWS_CONTAINER_CREDENTIALS_FULL_URI`).
/// 4. `EC2` `IMDSv2` (`PUT /latest/api/token` + `GET /latest/meta-data/iam/security-credentials/...`).
pub async fn resolve_aws_credentials(client: &HallowHttpClient) -> Option<AwsCredentials> {
    resolve_aws_credentials_with_env(client, &AwsAuthEndpoints::default(), |k| {
        std::env::var(k).ok()
    })
    .await
}

/// Resolve `AWS` credentials in strict `AWS` SDK precedence order using explicit endpoints
/// and an env lookup closure (never mutates process env vars).
pub async fn resolve_aws_credentials_with_env<F>(
    client: &HallowHttpClient,
    endpoints: &AwsAuthEndpoints,
    env_fn: F,
) -> Option<AwsCredentials>
where
    F: Fn(&str) -> Option<String>,
{
    let snapshot = AwsEnvSnapshot::capture(&env_fn);
    resolve_aws_credentials_from_snapshot(client, endpoints, &snapshot).await
}

struct AwsEnvSnapshot {
    region: Option<String>,
    access_key_id: Option<String>,
    secret_access_key: Option<String>,
    session_token: Option<String>,
    web_identity_token_file: Option<String>,
    role_arn: Option<String>,
    role_session_name: Option<String>,
    ecs_relative_uri: Option<String>,
    ecs_full_uri: Option<String>,
    ecs_auth_token: Option<String>,
    imds_disabled: bool,
}

impl AwsEnvSnapshot {
    fn capture<F>(env_fn: &F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        Self {
            region: env_non_empty(env_fn, "AWS_REGION")
                .or_else(|| env_non_empty(env_fn, "AWS_DEFAULT_REGION")),
            access_key_id: env_non_empty(env_fn, "AWS_ACCESS_KEY_ID"),
            secret_access_key: env_non_empty(env_fn, "AWS_SECRET_ACCESS_KEY"),
            session_token: env_non_empty(env_fn, "AWS_SESSION_TOKEN"),
            web_identity_token_file: env_non_empty(env_fn, "AWS_WEB_IDENTITY_TOKEN_FILE"),
            role_arn: env_non_empty(env_fn, "AWS_ROLE_ARN"),
            role_session_name: env_non_empty(env_fn, "AWS_ROLE_SESSION_NAME"),
            ecs_relative_uri: env_non_empty(env_fn, "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI"),
            ecs_full_uri: env_non_empty(env_fn, "AWS_CONTAINER_CREDENTIALS_FULL_URI"),
            ecs_auth_token: env_non_empty(env_fn, "AWS_CONTAINER_AUTHORIZATION_TOKEN"),
            imds_disabled: env_non_empty(env_fn, "AWS_EC2_METADATA_DISABLED")
                .is_some_and(|v| v.eq_ignore_ascii_case("true")),
        }
    }
}

async fn resolve_aws_credentials_from_snapshot(
    client: &HallowHttpClient,
    endpoints: &AwsAuthEndpoints,
    env: &AwsEnvSnapshot,
) -> Option<AwsCredentials> {
    // 1. Static / environment credentials
    if let (Some(access_key_id), Some(secret_access_key)) =
        (env.access_key_id.as_ref(), env.secret_access_key.as_ref())
    {
        return Some(AwsCredentials {
            access_key_id: access_key_id.clone(),
            secret_access_key: secret_access_key.clone(),
            session_token: env.session_token.clone(),
            region: env.region.clone(),
            expires_at_epoch_secs: None,
        });
    }

    // 2. EKS IRSA Web Identity (STS AssumeRoleWithWebIdentity)
    if let (Some(token_file), Some(role_arn)) = (
        env.web_identity_token_file.as_deref(),
        env.role_arn.as_deref(),
    ) {
        let session_name = env.role_session_name.as_deref().unwrap_or("hallow");
        if let Ok(creds) = fetch_irsa_credentials(
            client,
            endpoints,
            token_file,
            role_arn,
            session_name,
            env.region.as_deref(),
        )
        .await
        {
            return Some(creds);
        }
    }

    // 3. ECS Task Role (relative or full container credentials URI)
    if let Some(rel_uri) = env.ecs_relative_uri.as_deref() {
        let base = endpoints.ecs_base_url.trim_end_matches('/');
        let url = if rel_uri.starts_with('/') {
            format!("{base}{rel_uri}")
        } else {
            format!("{base}/{rel_uri}")
        };
        if let Ok(creds) = fetch_ecs_credentials(
            client,
            &url,
            env.ecs_auth_token.as_deref(),
            env.region.as_deref(),
            endpoints.request_timeout,
        )
        .await
        {
            return Some(creds);
        }
    } else if let Some(full_uri) = env.ecs_full_uri.as_deref()
        && let Ok(creds) = fetch_ecs_credentials(
            client,
            full_uri,
            env.ecs_auth_token.as_deref(),
            env.region.as_deref(),
            endpoints.request_timeout,
        )
        .await
    {
        return Some(creds);
    }

    // 4. EC2 IMDSv2 (unless explicitly disabled via AWS_EC2_METADATA_DISABLED=true)
    if !env.imds_disabled
        && let Ok(creds) = fetch_imds_v2_credentials(
            client,
            &endpoints.imds_base_url,
            env.region.as_deref(),
            endpoints.request_timeout,
        )
        .await
    {
        return Some(creds);
    }

    None
}

async fn fetch_irsa_credentials(
    client: &HallowHttpClient,
    endpoints: &AwsAuthEndpoints,
    token_file: &str,
    role_arn: &str,
    session_name: &str,
    region: Option<&str>,
) -> Result<AwsCredentials, String> {
    let raw_jwt = std::fs::read_to_string(token_file)
        .map_err(|e| format!("failed to read IRSA web identity token '{token_file}': {e}"))?;
    let jwt = raw_jwt.trim();
    if jwt.is_empty() {
        return Err("IRSA web identity token file is empty".to_owned());
    }

    let sts_url = endpoints.sts_url(region.unwrap_or("us-east-1"));
    let body = format!(
        "Action=AssumeRoleWithWebIdentity&Version=2011-06-15&RoleArn={}&RoleSessionName={}&WebIdentityToken={}",
        percent_encode_form(role_arn),
        percent_encode_form(session_name),
        percent_encode_form(jwt),
    );

    let req = Request::builder()
        .method(Method::POST)
        .uri(&sts_url)
        .header(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        )
        .header(ACCEPT, HeaderValue::from_static("application/xml"))
        .body(Full::new(Bytes::from(body)))
        .map_err(|e| format!("failed to build STS AssumeRoleWithWebIdentity request: {e}"))?;

    let resp_bytes = send_http(client, req, endpoints.request_timeout).await?;
    let xml = std::str::from_utf8(&resp_bytes)
        .map_err(|e| format!("STS XML response is not valid UTF-8: {e}"))?;
    parse_sts_xml_credentials(xml, region.map(str::to_owned))
}

async fn fetch_ecs_credentials(
    client: &HallowHttpClient,
    url: &str,
    auth_token: Option<&str>,
    region: Option<&str>,
    timeout: Duration,
) -> Result<AwsCredentials, String> {
    let mut builder = Request::builder().method(Method::GET).uri(url);
    if let Some(tok) = auth_token {
        let mut hdr = HeaderValue::from_str(tok)
            .map_err(|e| format!("invalid ECS authorization token header: {e}"))?;
        hdr.set_sensitive(true);
        builder = builder.header(AUTHORIZATION, hdr);
    }
    let req = builder
        .body(Full::new(Bytes::new()))
        .map_err(|e| format!("failed to build ECS credentials request: {e}"))?;

    let body = send_http(client, req, timeout).await?;
    parse_aws_json_credentials(&body, region.map(str::to_owned))
}

async fn fetch_imds_v2_credentials(
    client: &HallowHttpClient,
    imds_base: &str,
    region: Option<&str>,
    timeout: Duration,
) -> Result<AwsCredentials, String> {
    let base = imds_base.trim_end_matches('/');
    let token_url = format!("{base}/latest/api/token");
    let token_req = Request::builder()
        .method(Method::PUT)
        .uri(&token_url)
        .header(
            HeaderName::from_static("x-aws-ec2-metadata-token-ttl-seconds"),
            HeaderValue::from_static(AWS_IMDS_TOKEN_TTL),
        )
        .body(Full::new(Bytes::new()))
        .map_err(|e| format!("failed to build IMDSv2 token request: {e}"))?;
    let token_bytes = send_http(client, token_req, timeout).await?;
    let token = std::str::from_utf8(&token_bytes)
        .map_err(|e| format!("IMDSv2 token is not valid UTF-8: {e}"))?
        .trim();
    if token.is_empty() {
        return Err("IMDSv2 returned an empty token".to_owned());
    }
    let token_hdr = HeaderValue::from_str(token)
        .map_err(|e| format!("IMDSv2 token has invalid header bytes: {e}"))?;

    let roles_url = format!("{base}/latest/meta-data/iam/security-credentials/");
    let roles_req = Request::builder()
        .method(Method::GET)
        .uri(&roles_url)
        .header(
            HeaderName::from_static("x-aws-ec2-metadata-token"),
            token_hdr.clone(),
        )
        .body(Full::new(Bytes::new()))
        .map_err(|e| format!("failed to build IMDSv2 role list request: {e}"))?;
    let roles_bytes = send_http(client, roles_req, timeout).await?;
    let role_name = std::str::from_utf8(&roles_bytes)
        .map_err(|e| format!("IMDSv2 role list is not valid UTF-8: {e}"))?
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .ok_or_else(|| "IMDSv2 returned no IAM role name".to_owned())?;

    let creds_url = format!(
        "{base}/latest/meta-data/iam/security-credentials/{}",
        percent_encode_form(role_name)
    );
    let creds_req = Request::builder()
        .method(Method::GET)
        .uri(&creds_url)
        .header(
            HeaderName::from_static("x-aws-ec2-metadata-token"),
            token_hdr,
        )
        .body(Full::new(Bytes::new()))
        .map_err(|e| format!("failed to build IMDSv2 role credentials request: {e}"))?;
    let creds_bytes = send_http(client, creds_req, timeout).await?;
    parse_aws_json_credentials(&creds_bytes, region.map(str::to_owned))
}

/// Assume a target `AWS` IAM role via `SigV4`-signed `STS` `Action=AssumeRole`
/// (supports role chaining when `base_creds.session_token` is present).
///
/// # Errors
/// Returns an error description if inputs are invalid, the HTTP request fails, or `STS` XML cannot be parsed.
pub async fn sts_assume_role(
    client: &HallowHttpClient,
    sts_url: &str,
    base_creds: &AwsCredentials,
    region: &str,
    role_arn: &str,
    session_name: &str,
) -> Result<AwsCredentials, String> {
    let role = role_arn.trim();
    if role.is_empty() {
        return Err("STS AssumeRole requires a non-empty role_arn".to_owned());
    }
    let effective_region = if region.trim().is_empty() {
        base_creds
            .region
            .as_deref()
            .filter(|r| !r.trim().is_empty())
            .unwrap_or("us-east-1")
    } else {
        region.trim()
    };
    let effective_session = if session_name.trim().is_empty() {
        "hallow"
    } else {
        session_name.trim()
    };

    let uri: Uri = sts_url
        .parse()
        .map_err(|e| format!("invalid STS URL '{sts_url}': {e}"))?;
    let host = uri
        .authority()
        .map(http::uri::Authority::as_str)
        .ok_or_else(|| format!("STS URL '{sts_url}' is missing host/authority"))?;
    let canonical_uri = if uri.path().is_empty() {
        "/"
    } else {
        uri.path()
    };

    let body = format!(
        "Action=AssumeRole&Version=2011-06-15&RoleArn={}&RoleSessionName={}",
        percent_encode_form(role),
        percent_encode_form(effective_session),
    );
    let amz_date = format_amz_date(current_epoch_secs());
    let content_type = "application/x-www-form-urlencoded";
    let auth_header = sign_sts_sigv4(
        canonical_uri,
        host,
        &amz_date,
        effective_region,
        content_type,
        body.as_bytes(),
        base_creds,
    );

    let mut builder = Request::builder()
        .method(Method::POST)
        .uri(sts_url)
        .header(CONTENT_TYPE, HeaderValue::from_static(content_type))
        .header(ACCEPT, HeaderValue::from_static("application/xml"))
        .header(
            HeaderName::from_static("x-amz-date"),
            HeaderValue::from_str(&amz_date)
                .map_err(|e| format!("invalid x-amz-date header: {e}"))?,
        )
        .header(
            AUTHORIZATION,
            HeaderValue::from_str(&auth_header)
                .map_err(|e| format!("invalid SigV4 Authorization header: {e}"))?,
        );

    if let Some(ref tok) = base_creds.session_token
        && !tok.trim().is_empty()
    {
        let mut hdr = HeaderValue::from_str(tok.trim())
            .map_err(|e| format!("invalid x-amz-security-token header: {e}"))?;
        hdr.set_sensitive(true);
        builder = builder.header(HeaderName::from_static("x-amz-security-token"), hdr);
    }

    let req = builder
        .body(Full::new(Bytes::from(body)))
        .map_err(|e| format!("failed to build STS AssumeRole request: {e}"))?;

    let resp_bytes = send_http(client, req, DEFAULT_REQUEST_TIMEOUT).await?;
    let xml = std::str::from_utf8(&resp_bytes)
        .map_err(|e| format!("STS AssumeRole XML response is not valid UTF-8: {e}"))?;
    parse_sts_xml_credentials(xml, Some(effective_region.to_owned()))
}

/// The credentials of roles, each used until it is time for new ones.
#[derive(Debug, Default)]
pub(crate) struct AwsRoleCache(RwLock<HashMap<String, AwsCredentials>>);

impl AwsRoleCache {
    /// The credentials of `role`, which `base` may assume, at `now`. The session gets a name, which
    /// AWS writes into its log.
    pub(crate) async fn assume(
        &self,
        client: &HallowHttpClient,
        endpoints: &AwsAuthEndpoints,
        base: &AwsCredentials,
        (region, now): (&str, u64),
        (role, session): (&str, &str),
    ) -> Result<AwsCredentials, String> {
        let sts_url = endpoints.sts_url(region);
        let key = format!(
            "{sts_url}\0{}\0{session}\0{}",
            role.trim(),
            base.access_key_id
        );
        let known = self.0.read().await.get(&key).cloned();
        if let Some(fresh) = &known
            && fresh.is_fresh(now, DEFAULT_REFRESH_MARGIN_SECS)
        {
            return Ok(fresh.clone());
        }
        match sts_assume_role(client, &sts_url, base, region, role, session).await {
            Ok(new) => {
                let mut all = self.0.write().await;
                all.retain(|_, old| old.is_unexpired(now));
                all.insert(key, new.clone());
                Ok(new)
            }
            // (the old ones still work for a moment)
            Err(reason) => known
                .filter(|old| old.is_unexpired(now))
                .ok_or_else(|| format!("the role {} could not be assumed: {reason}", role.trim())),
        }
    }
}

/// The roles that this process has assumed.
pub(crate) fn global_aws_role_cache() -> &'static AwsRoleCache {
    static CACHE: OnceLock<AwsRoleCache> = OnceLock::new();
    CACHE.get_or_init(AwsRoleCache::default)
}

/// Assume `role` with `base`, or without it with the credentials of this machine.
pub(crate) async fn assume_role(
    client: &HallowHttpClient,
    endpoints: &AwsAuthEndpoints,
    base: Option<AwsCredentials>,
    region: &str,
    role: &str,
) -> Result<AwsCredentials, String> {
    let base = match base {
        Some(base) => base,
        None => global_aws_provider()
            .get_credentials(client)
            .await
            .ok_or_else(|| format!("no AWS credentials to assume the role {} with", role.trim()))?,
    };
    let region = match region.trim() {
        "" => "us-east-1",
        region => region,
    };
    let at = (region, current_epoch_secs());
    global_aws_role_cache()
        .assume(client, endpoints, &base, at, (role, "hallow"))
        .await
}

fn sign_sts_sigv4(
    canonical_uri: &str,
    host: &str,
    amz_date: &str,
    region: &str,
    content_type: &str,
    payload: &[u8],
    creds: &AwsCredentials,
) -> String {
    let date_stamp = &amz_date[..amz_date.len().min(8)];
    let payload_hash = hex_lower(digest::digest(&digest::SHA256, payload).as_ref());
    let tok = creds
        .session_token
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty());

    let (canonical_headers, signed_headers) = if let Some(sec_tok) = tok {
        (
            format!(
                "content-type:{content_type}\nhost:{host}\nx-amz-date:{amz_date}\nx-amz-security-token:{sec_tok}\n"
            ),
            "content-type;host;x-amz-date;x-amz-security-token",
        )
    } else {
        (
            format!("content-type:{content_type}\nhost:{host}\nx-amz-date:{amz_date}\n"),
            "content-type;host;x-amz-date",
        )
    };

    let canonical_req =
        format!("POST\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
    let req_hash = hex_lower(digest::digest(&digest::SHA256, canonical_req.as_bytes()).as_ref());
    let scope = format!("{date_stamp}/{region}/sts/aws4_request");
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{req_hash}");

    let k_secret = format!("AWS4{}", creds.secret_access_key);
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"sts");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let sig = hex_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={sig}",
        creds.access_key_id
    )
}

fn parse_sts_xml_credentials(xml: &str, region: Option<String>) -> Result<AwsCredentials, String> {
    let access_key_id = extract_xml_tag(xml, "AccessKeyId")
        .ok_or_else(|| "STS XML missing <AccessKeyId>".to_owned())?;
    let secret_access_key = extract_xml_tag(xml, "SecretAccessKey")
        .ok_or_else(|| "STS XML missing <SecretAccessKey>".to_owned())?;
    let session_token = extract_xml_tag(xml, "SessionToken");
    let expires_at_epoch_secs =
        extract_xml_tag(xml, "Expiration").and_then(|exp| parse_iso8601_epoch_secs(&exp));

    Ok(AwsCredentials {
        access_key_id,
        secret_access_key,
        session_token,
        region,
        expires_at_epoch_secs,
    })
}

fn parse_aws_json_credentials(
    body: &[u8],
    region: Option<String>,
) -> Result<AwsCredentials, String> {
    let mut access_key_id = String::new();
    let mut secret_access_key = String::new();
    let mut session_token: Option<String> = None;
    let mut expiration_raw: Option<String> = None;

    let ok = mini_json::for_each_object_field(body, |k, v| match k {
        "AccessKeyId" => access_key_id = mini_json::value_as_string(v),
        "SecretAccessKey" => secret_access_key = mini_json::value_as_string(v),
        "Token" => {
            let s = mini_json::value_as_string(v);
            if !s.is_empty() && v != b"null" {
                session_token = Some(s);
            }
        }
        "Expiration" => {
            let s = mini_json::value_as_string(v);
            if !s.is_empty() && v != b"null" {
                expiration_raw = Some(s);
            }
        }
        _ => {}
    });

    if !ok || access_key_id.is_empty() || secret_access_key.is_empty() {
        return Err("AWS metadata JSON missing AccessKeyId or SecretAccessKey".to_owned());
    }

    let expires_at_epoch_secs = expiration_raw.as_deref().and_then(parse_iso8601_epoch_secs);

    Ok(AwsCredentials {
        access_key_id,
        secret_access_key,
        session_token,
        region,
        expires_at_epoch_secs,
    })
}

/// Short-lived `OAuth2` Bearer token fetched from `GCP` Metadata Server or `Azure` Managed Identity `IMDS`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudBearerToken {
    pub token: String,
    pub expires_at_epoch_secs: u64,
}

impl CloudBearerToken {
    /// Returns `true` when the token is still outside the early refresh margin before expiration.
    pub const fn is_fresh(&self, now_epoch_secs: u64, margin_secs: u64) -> bool {
        now_epoch_secs.saturating_add(margin_secs) < self.expires_at_epoch_secs
    }
}

/// Fetch an `OAuth2` Bearer token from the `GCP` Compute Metadata Server
/// (`GET {base}/computeMetadata/v1/instance/service-accounts/default/token` with `Metadata-Flavor: Google`).
///
/// # Errors
/// Returns an error description if the metadata server is unreachable, returns non-2xx, or omits `access_token`.
pub async fn fetch_gcp_metadata_token(
    client: &HallowHttpClient,
    base_url_override: Option<&str>,
) -> Result<CloudBearerToken, String> {
    let base = base_url_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_GCP_METADATA_BASE)
        .trim_end_matches('/');
    let url = format!("{base}/computeMetadata/v1/instance/service-accounts/default/token");
    let req = Request::builder()
        .method(Method::GET)
        .uri(&url)
        .header(
            HeaderName::from_static("metadata-flavor"),
            HeaderValue::from_static("Google"),
        )
        .body(Full::new(Bytes::new()))
        .map_err(|e| format!("failed to build GCP metadata token request: {e}"))?;

    let body = send_http(client, req, DEFAULT_REQUEST_TIMEOUT).await?;
    parse_gcp_token_json(&body, current_epoch_secs())
}

fn parse_gcp_token_json(body: &[u8], now_epoch_secs: u64) -> Result<CloudBearerToken, String> {
    let mut token = String::new();
    let mut expires_in: Option<u64> = None;

    let ok = mini_json::for_each_object_field(body, |k, v| match k {
        "access_token" => token = mini_json::value_as_string(v),
        "expires_in" => {
            expires_in = mini_json::value_as_string(v).trim().parse::<u64>().ok();
        }
        _ => {}
    });

    if !ok || token.is_empty() {
        return Err("GCP metadata token JSON missing access_token".to_owned());
    }
    let ttl = expires_in.unwrap_or(DEFAULT_BEARER_TTL_SECS);
    Ok(CloudBearerToken {
        token,
        expires_at_epoch_secs: now_epoch_secs.saturating_add(ttl),
    })
}

/// Fetch an `OAuth2` Bearer token from `Azure` Managed Identity `IMDS`
/// (`GET {base}/metadata/identity/oauth2/token?api-version=2018-02-01&resource=...` with `Metadata: true`).
///
/// # Errors
/// Returns an error description if `resource` is empty, `IMDS` fails, or the response omits `access_token`.
pub async fn fetch_azure_imds_token(
    client: &HallowHttpClient,
    resource: &str,
    client_id: Option<&str>,
    base_url_override: Option<&str>,
) -> Result<CloudBearerToken, String> {
    let res = resource.trim();
    if res.is_empty() {
        return Err("Azure IMDS token request requires a non-empty resource".to_owned());
    }
    let base = base_url_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_AZURE_IMDS_BASE)
        .trim_end_matches('/');

    let mut url = format!(
        "{base}/metadata/identity/oauth2/token?api-version=2018-02-01&resource={}",
        percent_encode_form(res)
    );
    if let Some(cid) = client_id.map(str::trim).filter(|c| !c.is_empty()) {
        url.push_str("&client_id=");
        url.push_str(&percent_encode_form(cid));
    }

    let req = Request::builder()
        .method(Method::GET)
        .uri(&url)
        .header(
            HeaderName::from_static("metadata"),
            HeaderValue::from_static("true"),
        )
        .body(Full::new(Bytes::new()))
        .map_err(|e| format!("failed to build Azure IMDS token request: {e}"))?;

    let body = send_http(client, req, DEFAULT_REQUEST_TIMEOUT).await?;
    parse_azure_token_json(&body, current_epoch_secs())
}

fn parse_azure_token_json(body: &[u8], now_epoch_secs: u64) -> Result<CloudBearerToken, String> {
    let mut token = String::new();
    let mut exp_epoch: Option<u64> = None;
    let mut ttl_secs: Option<u64> = None;

    let ok = mini_json::for_each_object_field(body, |k, v| match k {
        "access_token" => token = mini_json::value_as_string(v),
        "expires_on" => {
            exp_epoch = mini_json::value_as_string(v).trim().parse::<u64>().ok();
        }
        "expires_in" => {
            ttl_secs = mini_json::value_as_string(v).trim().parse::<u64>().ok();
        }
        _ => {}
    });

    if !ok || token.is_empty() {
        return Err("Azure IMDS token JSON missing access_token".to_owned());
    }
    let expires_at_epoch_secs = exp_epoch.unwrap_or_else(|| {
        now_epoch_secs.saturating_add(ttl_secs.unwrap_or(DEFAULT_BEARER_TTL_SECS))
    });
    Ok(CloudBearerToken {
        token,
        expires_at_epoch_secs,
    })
}

/// Thread-safe cache of `GCP` and `Azure` [`CloudBearerToken`]s keyed by provider/resource
/// with a 60-second early refresh margin.
#[derive(Debug)]
pub struct CloudTokenCache {
    entries: RwLock<HashMap<String, CloudBearerToken>>,
    refresh_margin_secs: u64,
}

impl Default for CloudTokenCache {
    fn default() -> Self {
        Self::new()
    }
}

impl CloudTokenCache {
    /// Create a new [`CloudTokenCache`] with the default 60-second early refresh margin.
    pub fn new() -> Self {
        Self {
            entries: RwLock::new(HashMap::new()),
            refresh_margin_secs: DEFAULT_REFRESH_MARGIN_SECS,
        }
    }

    /// Override the early refresh margin in seconds.
    #[must_use]
    pub const fn with_refresh_margin(mut self, margin_secs: u64) -> Self {
        self.refresh_margin_secs = margin_secs;
        self
    }

    /// Return a fresh cached token for `cache_key` or invoke `fetch_fn` to populate/refresh it.
    ///
    /// # Errors
    /// Propagates any error returned by `fetch_fn` when no fresh cached token is available.
    pub async fn get_or_fetch<F, Fut>(
        &self,
        cache_key: &str,
        now_epoch_secs: u64,
        fetch_fn: F,
    ) -> Result<CloudBearerToken, String>
    where
        F: FnOnce() -> Fut + Send,
        Fut: std::future::Future<Output = Result<CloudBearerToken, String>> + Send,
    {
        if let Some(tok) = self.read_fresh(cache_key, now_epoch_secs).await {
            return Ok(tok);
        }
        let mut guard = self.entries.write().await;
        if let Some(tok) = guard.get(cache_key)
            && tok.is_fresh(now_epoch_secs, self.refresh_margin_secs)
        {
            return Ok(tok.clone());
        }
        let fresh = fetch_fn().await?;
        guard.insert(cache_key.to_owned(), fresh.clone());
        Ok(fresh)
    }

    async fn read_fresh(&self, cache_key: &str, now_epoch_secs: u64) -> Option<CloudBearerToken> {
        let guard = self.entries.read().await;
        guard
            .get(cache_key)
            .filter(|tok| tok.is_fresh(now_epoch_secs, self.refresh_margin_secs))
            .cloned()
    }

    /// Return a cached or freshly fetched `GCP` Metadata Server Bearer token.
    ///
    /// # Errors
    /// Returns an error if the metadata request fails or returns an invalid payload.
    pub async fn get_gcp_token(
        &self,
        client: &HallowHttpClient,
        base_url_override: Option<&str>,
    ) -> Result<CloudBearerToken, String> {
        let base = base_url_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_GCP_METADATA_BASE);
        let key = format!("gcp:{base}");
        self.get_or_fetch(&key, current_epoch_secs(), || {
            fetch_gcp_metadata_token(client, base_url_override)
        })
        .await
    }

    /// Return a cached or freshly fetched `Azure` Managed Identity `IMDS` Bearer token.
    ///
    /// # Errors
    /// Returns an error if the `IMDS` request fails or returns an invalid payload.
    pub async fn get_azure_token(
        &self,
        client: &HallowHttpClient,
        resource: &str,
        client_id: Option<&str>,
        base_url_override: Option<&str>,
    ) -> Result<CloudBearerToken, String> {
        let cid = client_id.map_or("", str::trim);
        let base = base_url_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_AZURE_IMDS_BASE);
        let key = format!("azure:{base}:{}:{cid}", resource.trim());
        self.get_or_fetch(&key, current_epoch_secs(), || {
            fetch_azure_imds_token(client, resource, client_id, base_url_override)
        })
        .await
    }

    /// Evict a cached token entry by key.
    pub async fn invalidate(&self, cache_key: &str) {
        self.entries.write().await.remove(cache_key);
    }
}

/// Process-wide cached `GCP` / `Azure` Bearer token cache singleton.
pub fn global_cloud_token_cache() -> &'static CloudTokenCache {
    static CACHE: OnceLock<CloudTokenCache> = OnceLock::new();
    CACHE.get_or_init(CloudTokenCache::new)
}

/// Pure-Rust `ISO-8601` / `RFC3339` timestamp parser returning Unix epoch seconds (`UTC`).
///
/// Accepts `YYYY-MM-DDTHH:MM:SSZ`, fractional seconds (`.123456Z`), and explicit
/// numeric offsets (`+HH:MM` / `-HH:MM`). Returns `None` for invalid dates or pre-1970 timestamps.
pub fn parse_iso8601_epoch_secs(raw: &str) -> Option<u64> {
    let s = raw.trim();
    let b = s.as_bytes();
    if b.len() < 20 {
        return None;
    }
    if b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't' | b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }

    let year = parse_ascii_u32(&b[0..4])?;
    let month = parse_ascii_u32(&b[5..7])?;
    let day = parse_ascii_u32(&b[8..10])?;
    let hour = parse_ascii_u32(&b[11..13])?;
    let minute = parse_ascii_u32(&b[14..16])?;
    let second = parse_ascii_u32(&b[17..19])?;

    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }

    let mut pos = 19;
    if b.get(pos) == Some(&b'.') {
        pos += 1;
        let frac_start = pos;
        while pos < b.len() && b[pos].is_ascii_digit() {
            pos += 1;
        }
        if pos == frac_start {
            return None;
        }
    }

    let tz_offset_secs: i64 = match b.get(pos).copied()? {
        b'Z' | b'z' => {
            if pos + 1 != b.len() {
                return None;
            }
            0
        }
        sign @ (b'+' | b'-') => {
            let tail = b.get(pos + 1..)?;
            let (tz_h, tz_m) = if tail.len() == 5 && tail[2] == b':' {
                (parse_ascii_u32(&tail[0..2])?, parse_ascii_u32(&tail[3..5])?)
            } else if tail.len() == 4 {
                (parse_ascii_u32(&tail[0..2])?, parse_ascii_u32(&tail[2..4])?)
            } else {
                return None;
            };
            if tz_h > 23 || tz_m > 59 {
                return None;
            }
            let mag = i64::from(tz_h) * 3600 + i64::from(tz_m) * 60;
            if sign == b'+' { mag } else { -mag }
        }
        _ => return None,
    };

    let days = days_from_civil(i64::from(year), month, day);
    let secs_in_day = i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second.min(59));
    let epoch = days
        .checked_mul(86_400)?
        .checked_add(secs_in_day)?
        .checked_sub(tz_offset_secs)?;
    u64::try_from(epoch).ok()
}

fn parse_ascii_u32(bytes: &[u8]) -> Option<u32> {
    let mut val = 0u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val * 10 + u32::from(b - b'0');
    }
    Some(val)
}

const fn is_leap_year(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

const fn days_in_month(year: u32, month: u32) -> u32 {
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

/// Howard Hinnant `days_from_civil` algorithm (`1970-01-01` -> `0`).
const fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m_adj = if month > 2 {
        month as i64 - 3
    } else {
        month as i64 + 9
    };
    let doy = (153 * m_adj + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Howard Hinnant `civil_from_days` algorithm (`0` -> `1970-01-01`).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = u64::try_from(z - era * 146_097).unwrap_or(0);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).unwrap_or(0) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let m = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
    (y + i64::from(m <= 2), m, d)
}

fn format_amz_date(epoch_secs: u64) -> String {
    let days = epoch_secs / 86_400;
    let rem = epoch_secs % 86_400;
    let (y, m, d) = civil_from_days(i64::try_from(days).unwrap_or(0));
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    format!("{y:04}{m:02}{d:02}T{hh:02}{mm:02}{ss:02}Z")
}

/// Extract and `XML`-unescape the trimmed inner text of `<tag>...</tag>` (or `<tag attr="...">...</tag>`).
/// Returns `None` if the tag is missing or its inner text is empty.
pub fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    if tag.is_empty() {
        return None;
    }
    let open_prefix = format!("<{tag}");
    let close_tag = format!("</{tag}>");
    let mut search_from = 0;

    while let Some(rel) = xml[search_from..].find(&open_prefix) {
        let tag_start = search_from + rel;
        let after_name = tag_start + open_prefix.len();
        let next_byte = xml.as_bytes().get(after_name).copied()?;
        if next_byte == b'>' || next_byte.is_ascii_whitespace() {
            let gt_rel = xml[after_name..].find('>')?;
            let content_start = after_name + gt_rel + 1;
            let close_rel = xml[content_start..].find(&close_tag)?;
            let inner = xml[content_start..content_start + close_rel].trim();
            if inner.is_empty() {
                return None;
            }
            return Some(unescape_xml(inner));
        }
        search_from = after_name;
    }
    None
}

fn unescape_xml(raw: &str) -> String {
    if !raw.contains('&') {
        return raw.to_owned();
    }
    raw.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn percent_encode_form(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&k, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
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

fn current_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

async fn send_http(
    client: &HallowHttpClient,
    req: Request<Full<Bytes>>,
    timeout: Duration,
) -> Result<Bytes, String> {
    let resp = tokio::time::timeout(timeout, client.request(req))
        .await
        .map_err(|_| "cloud auth HTTP request timed out".to_owned())?
        .map_err(|e| format!("cloud auth HTTP request failed: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("cloud auth HTTP endpoint returned status {status}"));
    }
    let limited = Limited::new(resp.into_body(), MAX_AUTH_RESPONSE_BYTES);
    let collected = tokio::time::timeout(timeout, limited.collect())
        .await
        .map_err(|_| "cloud auth response body timed out".to_owned())?
        .map_err(|e| format!("failed reading cloud auth response body: {e}"))?;
    Ok(collected.to_bytes())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub(crate) mod tests {
    use super::*;
    use crate::config::ClientTlsConfig;
    use crate::tls::build_http_client;
    use http::{Response, StatusCode};
    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;
    use tokio::net::TcpListener;

    pub(crate) fn test_http_client() -> HallowHttpClient {
        build_http_client(
            &ClientTlsConfig {
                proxy_url: "none".to_owned(),
                ..ClientTlsConfig::default()
            },
            false,
        )
        .unwrap()
    }

    pub(crate) async fn spawn_mock_http<F, Fut>(handler: F) -> (String, tokio::task::JoinHandle<()>)
    where
        F: Fn(Request<Bytes>) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Response<Full<Bytes>>> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handler = Arc::new(handler);
        let handle = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let h = Arc::clone(&handler);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let h = Arc::clone(&h);
                        async move {
                            let (parts, body) = req.into_parts();
                            let bytes = body
                                .collect()
                                .await
                                .map(http_body_util::Collected::to_bytes)
                                .unwrap_or_default();
                            let full_req = Request::from_parts(parts, bytes);
                            Ok::<_, hyper::Error>(h(full_req).await)
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tcp), svc)
                        .await;
                });
            }
        });
        (format!("http://{addr}"), handle)
    }

    #[test]
    fn iso8601_and_xml_tag_parsers_handle_valid_and_invalid_inputs() {
        assert_eq!(parse_iso8601_epoch_secs("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_iso8601_epoch_secs("2026-12-25T18:30:00Z"),
            Some(1_798_223_400)
        );
        // Fractional seconds & lowercase z
        assert_eq!(
            parse_iso8601_epoch_secs("2026-12-25t18:30:00.987654z"),
            Some(1_798_223_400)
        );
        // Numeric timezone offsets (+01:00 and -05:00 and compact +0000)
        assert_eq!(
            parse_iso8601_epoch_secs("2026-12-25T19:30:00+01:00"),
            Some(1_798_223_400)
        );
        assert_eq!(
            parse_iso8601_epoch_secs("2026-12-25T13:30:00-05:00"),
            Some(1_798_223_400)
        );
        assert_eq!(
            parse_iso8601_epoch_secs("2026-12-25 18:30:00+0000"),
            Some(1_798_223_400)
        );
        // Leap day 2024-02-29 valid, 2025-02-29 invalid, 2000-02-29 valid, 2100-02-29 invalid
        assert!(parse_iso8601_epoch_secs("2024-02-29T00:00:00Z").is_some());
        assert!(parse_iso8601_epoch_secs("2000-02-29T00:00:00Z").is_some());
        assert!(parse_iso8601_epoch_secs("2025-02-29T00:00:00Z").is_none());
        assert!(parse_iso8601_epoch_secs("2100-02-29T00:00:00Z").is_none());
        // April 30 valid, April 31 invalid, invalid month -> 0 days
        assert!(parse_iso8601_epoch_secs("2026-04-30T23:59:60Z").is_some());
        assert!(parse_iso8601_epoch_secs("2026-04-31T00:00:00Z").is_none());
        assert_eq!(days_in_month(2026, 0), 0);
        assert_eq!(days_in_month(2026, 13), 0);

        for bad in [
            "",
            "2026-12-25",
            "2026/12/25T00:00:00Z",
            "1969-12-31T23:59:59Z",
            "1970-01-01T00:00:00+01:00", // before epoch after tz adjustment
            "2026-13-01T00:00:00Z",
            "2026-01-00T00:00:00Z",
            "2026-01-01T24:00:00Z",
            "2026-01-01T00:60:00Z",
            "2026-01-01T00:00:61Z",
            "2026-01-01T00:00:00.Z",
            "2026-01-01T00:00:00Zextra",
            "2026-01-01T00:00:00+25:00",
            "2026-01-01T00:00:00+01:60",
            "2026-01-01T00:00:00+1",
            "2026-01-01T00:00:00X",
            "202a-01-01T00:00:00Z",
        ] {
            assert!(
                parse_iso8601_epoch_secs(bad).is_none(),
                "expected None for {bad:?}"
            );
        }

        assert_eq!(format_amz_date(0), "19700101T000000Z");
        assert_eq!(format_amz_date(1_798_223_400), "20261225T183000Z");

        let xml = r#"<AssumeRoleResponse><AccessKeyIdPrefix>skip</AccessKeyIdPrefix><Credentials><AccessKeyId attr="1">ASIA&amp;123&lt;k&gt;&quot;x&apos;</AccessKeyId><Empty></Empty></Credentials></AssumeRoleResponse>"#;
        assert_eq!(
            extract_xml_tag(xml, "AccessKeyId").as_deref(),
            Some("ASIA&123<k>\"x'")
        );
        assert!(extract_xml_tag(xml, "Empty").is_none());
        assert!(extract_xml_tag(xml, "Missing").is_none());
        assert!(extract_xml_tag(xml, "").is_none());

        let ep = AwsAuthEndpoints::default();
        assert_eq!(
            ep.sts_url("eu-west-1"),
            "https://sts.eu-west-1.amazonaws.com"
        );
        assert_eq!(ep.sts_url(""), "https://sts.us-east-1.amazonaws.com");

        // Singleton getters & Default impls
        let _ = global_aws_provider();
        let _ = global_cloud_token_cache();
        let _ = AwsCredentialProvider::default();
        let _ = CloudTokenCache::default();
    }

    #[tokio::test]
    async fn aws_static_env_credentials_take_top_precedence() {
        let client = test_http_client();
        let env = HashMap::from([
            ("AWS_ACCESS_KEY_ID", "AKIASTATIC123"),
            ("AWS_SECRET_ACCESS_KEY", "secret-static"),
            ("AWS_SESSION_TOKEN", "tok-static"),
            ("AWS_DEFAULT_REGION", "ap-south-1"),
        ]);
        let creds = resolve_aws_credentials_with_env(&client, &AwsAuthEndpoints::default(), |k| {
            env.get(k).map(|v| (*v).to_owned())
        })
        .await
        .unwrap();

        assert_eq!(creds.access_key_id, "AKIASTATIC123");
        assert_eq!(creds.secret_access_key, "secret-static");
        assert_eq!(creds.session_token.as_deref(), Some("tok-static"));
        assert_eq!(creds.region.as_deref(), Some("ap-south-1"));
        assert_eq!(creds.expires_at_epoch_secs, None);
        assert!(creds.is_fresh(9_999_999_999, 60));
        assert!(creds.is_unexpired(9_999_999_999));

        // Whitespace-only env vars are ignored cleanly
        let blank_env = HashMap::from([
            ("AWS_ACCESS_KEY_ID", "   "),
            ("AWS_SECRET_ACCESS_KEY", "secret"),
            ("AWS_EC2_METADATA_DISABLED", "true"),
        ]);
        assert!(
            resolve_aws_credentials_with_env(&client, &AwsAuthEndpoints::default(), |k| blank_env
                .get(k)
                .map(|v| (*v).to_owned()),)
            .await
            .is_none()
        );
    }

    #[tokio::test]
    async fn aws_eks_irsa_web_identity_resolves_xml_credentials() {
        let (sts_base, srv) = spawn_mock_http(|req| async move {
            assert_eq!(req.method(), Method::POST);
            let body_str = std::str::from_utf8(req.body()).unwrap();
            assert!(body_str.contains("Action=AssumeRoleWithWebIdentity"));
            assert!(body_str.contains("Version=2011-06-15"));
            assert!(body_str.contains("RoleArn=arn%3Aaws%3Aiam%3A%3A123456789012%3Arole%2Fhallow"));
            assert!(body_str.contains("RoleSessionName=eks-session"));
            assert!(body_str.contains("WebIdentityToken=eyJ.jwt.token"));

            let xml = concat!(
                "<AssumeRoleWithWebIdentityResponse>",
                "<AssumeRoleWithWebIdentityResult><Credentials>",
                "<AccessKeyId>ASIAIRSAKEY</AccessKeyId>",
                "<SecretAccessKey>irsa-secret</SecretAccessKey>",
                "<SessionToken>irsa-tok</SessionToken>",
                "<Expiration>2026-12-25T18:30:00Z</Expiration>",
                "</Credentials></AssumeRoleWithWebIdentityResult>",
                "</AssumeRoleWithWebIdentityResponse>"
            );
            Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::from(xml)))
                .unwrap()
        })
        .await;

        let jwt_path = std::env::temp_dir().join(format!("hallow-irsa-{}.jwt", std::process::id()));
        std::fs::write(&jwt_path, "  eyJ.jwt.token\n").unwrap();
        let jwt_path_str = jwt_path.display().to_string();

        let env = HashMap::from([
            ("AWS_WEB_IDENTITY_TOKEN_FILE", jwt_path_str.as_str()),
            ("AWS_ROLE_ARN", "arn:aws:iam::123456789012:role/hallow"),
            ("AWS_ROLE_SESSION_NAME", "eks-session"),
            ("AWS_REGION", "us-west-2"),
            ("AWS_EC2_METADATA_DISABLED", "true"),
        ]);
        let endpoints = AwsAuthEndpoints {
            sts_endpoint_template: sts_base,
            ..AwsAuthEndpoints::default()
        };
        let client = test_http_client();
        let creds = resolve_aws_credentials_with_env(&client, &endpoints, |k| {
            env.get(k).map(|v| (*v).to_owned())
        })
        .await
        .unwrap();

        assert_eq!(creds.access_key_id, "ASIAIRSAKEY");
        assert_eq!(creds.secret_access_key, "irsa-secret");
        assert_eq!(creds.session_token.as_deref(), Some("irsa-tok"));
        assert_eq!(creds.region.as_deref(), Some("us-west-2"));
        assert_eq!(creds.expires_at_epoch_secs, Some(1_798_223_400));

        // Empty JWT file fails IRSA cleanly and returns None when IMDS disabled
        std::fs::write(&jwt_path, "   \n").unwrap();
        assert!(
            resolve_aws_credentials_with_env(&client, &endpoints, |k| {
                env.get(k).map(|v| (*v).to_owned())
            })
            .await
            .is_none()
        );

        let _ = std::fs::remove_file(&jwt_path);
        srv.abort();
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn aws_ecs_task_role_relative_and_full_uri_with_auth_header() {
        let (ecs_base, srv) = spawn_mock_http(|req| async move {
            let auth = req
                .headers()
                .get(AUTHORIZATION)
                .and_then(|v| v.to_str().ok());
            match (req.uri().path(), auth) {
                ("/v2/credentials/rel-uuid", None) => Response::new(Full::new(Bytes::from(
                    r#"{"AccessKeyId":"ASIAECSREL","SecretAccessKey":"ecs-rel-sec","Token":"ecs-rel-tok","Expiration":"2026-12-25T18:30:00Z"}"#,
                ))),
                ("/full-creds", Some("Bearer ecs-container-auth")) => {
                    Response::new(Full::new(Bytes::from(
                        r#"{"AccessKeyId":"ASIAECSFULL","SecretAccessKey":"ecs-full-sec","Token":"ecs-full-tok","Expiration":"2026-12-25T19:00:00Z"}"#,
                    )))
                }
                _ => Response::builder()
                    .status(StatusCode::FORBIDDEN)
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            }
        })
        .await;

        let client = test_http_client();
        let endpoints = AwsAuthEndpoints {
            ecs_base_url: ecs_base.clone(),
            ..AwsAuthEndpoints::default()
        };

        // Relative URI
        let rel_env = HashMap::from([
            (
                "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
                "/v2/credentials/rel-uuid",
            ),
            ("AWS_REGION", "us-east-2"),
            ("AWS_EC2_METADATA_DISABLED", "true"),
        ]);
        let c1 = resolve_aws_credentials_with_env(&client, &endpoints, |k| {
            rel_env.get(k).map(|v| (*v).to_owned())
        })
        .await
        .unwrap();
        assert_eq!(c1.access_key_id, "ASIAECSREL");
        assert_eq!(c1.session_token.as_deref(), Some("ecs-rel-tok"));
        assert_eq!(c1.region.as_deref(), Some("us-east-2"));

        // Relative URI without leading slash + unknown JSON metadata fields
        let rel_env_no_slash = HashMap::from([
            (
                "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
                "v2/credentials/rel-uuid",
            ),
            ("AWS_REGION", "us-east-2"),
            ("AWS_EC2_METADATA_DISABLED", "true"),
        ]);
        let c1b = resolve_aws_credentials_with_env(&client, &endpoints, |k| {
            rel_env_no_slash.get(k).map(|v| (*v).to_owned())
        })
        .await
        .unwrap();
        assert_eq!(c1b.access_key_id, "ASIAECSREL");

        // Full URI with AWS_CONTAINER_AUTHORIZATION_TOKEN
        let full_url = format!("{ecs_base}/full-creds");
        let full_env = HashMap::from([
            ("AWS_CONTAINER_CREDENTIALS_FULL_URI", full_url.as_str()),
            (
                "AWS_CONTAINER_AUTHORIZATION_TOKEN",
                "Bearer ecs-container-auth",
            ),
            ("AWS_EC2_METADATA_DISABLED", "true"),
        ]);
        let c2 = resolve_aws_credentials_with_env(&client, &endpoints, |k| {
            full_env.get(k).map(|v| (*v).to_owned())
        })
        .await
        .unwrap();
        assert_eq!(c2.access_key_id, "ASIAECSFULL");
        assert_eq!(c2.session_token.as_deref(), Some("ecs-full-tok"));

        // Non-2xx (403 Forbidden) on both relative and full URI falls through cleanly to None
        let bad_rel_env = HashMap::from([
            ("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "/forbidden"),
            ("AWS_EC2_METADATA_DISABLED", "true"),
        ]);
        assert!(
            resolve_aws_credentials_with_env(&client, &endpoints, |k| {
                bad_rel_env.get(k).map(|v| (*v).to_owned())
            })
            .await
            .is_none()
        );
        let bad_full_env = HashMap::from([
            ("AWS_CONTAINER_CREDENTIALS_FULL_URI", full_url.as_str()),
            ("AWS_CONTAINER_AUTHORIZATION_TOKEN", "Bearer wrong-token"),
            ("AWS_EC2_METADATA_DISABLED", "true"),
        ]);
        assert!(
            resolve_aws_credentials_with_env(&client, &endpoints, |k| {
                bad_full_env.get(k).map(|v| (*v).to_owned())
            })
            .await
            .is_none()
        );

        // JSON with extra IMDS/ECS fields parses cleanly; empty JSON errors
        let with_extra = parse_aws_json_credentials(
            br#"{"Code":"Success","Type":"AWS-HMAC","AccessKeyId":"AK1","SecretAccessKey":"SK1"}"#,
            None,
        )
        .unwrap();
        assert_eq!(with_extra.access_key_id, "AK1");
        assert!(parse_aws_json_credentials(b"{}", None).is_err());

        srv.abort();
    }

    #[tokio::test]
    async fn aws_ec2_imdsv2_provider_and_cache_expiration_refresh() {
        let cred_calls = Arc::new(AtomicUsize::new(0));
        let cred_calls_srv = Arc::clone(&cred_calls);

        let (imds_base, srv) = spawn_mock_http(move |req| {
            let calls = Arc::clone(&cred_calls_srv);
            async move {
                let path = req.uri().path();
                if req.method() == Method::PUT && path == "/latest/api/token" {
                    assert_eq!(
                        req.headers()
                            .get("x-aws-ec2-metadata-token-ttl-seconds")
                            .and_then(|v| v.to_str().ok()),
                        Some("21600")
                    );
                    return Response::new(Full::new(Bytes::from("imds-v2-session-token")));
                }

                assert_eq!(
                    req.headers()
                        .get("x-aws-ec2-metadata-token")
                        .and_then(|v| v.to_str().ok()),
                    Some("imds-v2-session-token")
                );
                if path == "/latest/meta-data/iam/security-credentials/" {
                    return Response::new(Full::new(Bytes::from("hallow-node-role\n")));
                }
                let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
                let body = format!(
                    r#"{{"AccessKeyId":"ASIAIMDS{n}","SecretAccessKey":"imds-sec-{n}","Token":"imds-tok-{n}","Expiration":"2026-12-25T18:30:00Z"}}"#
                );
                Response::new(Full::new(Bytes::from(body)))
            }
        })
        .await;

        let client = test_http_client();
        let endpoints = AwsAuthEndpoints {
            imds_base_url: imds_base,
            ..AwsAuthEndpoints::default()
        };
        let provider = AwsCredentialProvider::with_endpoints(endpoints).with_refresh_margin(60);
        let no_env = |_: &str| None::<String>;
        let exp = 1_798_223_400u64;

        // First call populates cache from IMDSv2
        let c1 = provider
            .get_credentials_with_env(&client, exp - 300, no_env)
            .await
            .unwrap();
        assert_eq!(c1.access_key_id, "ASIAIMDS1");
        assert_eq!(c1.session_token.as_deref(), Some("imds-tok-1"));
        assert_eq!(cred_calls.load(Ordering::SeqCst), 1);

        // Cache hit outside 60s margin does NOT call IMDS again
        let c1_cached = provider
            .get_credentials_with_env(&client, exp - 61, no_env)
            .await
            .unwrap();
        assert_eq!(c1_cached.access_key_id, "ASIAIMDS1");
        assert_eq!(cred_calls.load(Ordering::SeqCst), 1);

        // Entering 60s early refresh margin triggers fresh IMDSv2 fetch
        let c2 = provider
            .get_credentials_with_env(&client, exp - 60, no_env)
            .await
            .unwrap();
        assert_eq!(c2.access_key_id, "ASIAIMDS2");
        assert_eq!(cred_calls.load(Ordering::SeqCst), 2);

        // Transient refresh failure while strictly unexpired serves existing creds; once expired returns None
        let disabled_env = |k: &str| {
            if k == "AWS_EC2_METADATA_DISABLED" {
                Some("true".to_owned())
            } else {
                None
            }
        };
        let still_valid = provider
            .get_credentials_with_env(&client, exp - 10, disabled_env)
            .await
            .unwrap();
        assert_eq!(still_valid.access_key_id, "ASIAIMDS2");
        assert!(
            provider
                .get_credentials_with_env(&client, exp, disabled_env)
                .await
                .is_none()
        );

        // Invalidate forces re-fetch; concurrent callers coalesce via write-lock double-check
        let c3 = provider
            .get_credentials_with_env(&client, exp - 500, no_env)
            .await
            .unwrap();
        assert_eq!(c3.access_key_id, "ASIAIMDS3");
        provider.invalidate().await;
        let c4 = provider
            .get_credentials_with_env(&client, exp - 500, no_env)
            .await
            .unwrap();
        assert_eq!(c4.access_key_id, "ASIAIMDS4");

        srv.abort();
    }

    #[tokio::test]
    async fn a_machine_without_a_role_is_not_asked_for_every_request() {
        let asked = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&asked);
        let (imds_base_url, srv) = spawn_mock_http(move |req| {
            let count = Arc::clone(&count);
            async move {
                if req.method() == Method::PUT {
                    count.fetch_add(1, Ordering::SeqCst);
                    return Response::new(Full::new(Bytes::from("token")));
                }
                let mut none = Response::new(Full::new(Bytes::new()));
                *none.status_mut() = StatusCode::NOT_FOUND;
                none
            }
        })
        .await;
        let client = test_http_client();
        let provider = AwsCredentialProvider::with_endpoints(AwsAuthEndpoints {
            imds_base_url,
            ..AwsAuthEndpoints::default()
        });
        for (now, expected) in [(1_000, 1), (1_001, 1), (1_009, 1), (1_010, 2), (1_011, 2)] {
            let found = provider
                .get_credentials_with_env(&client, now, |_| None)
                .await;
            assert!(found.is_none());
            assert_eq!(asked.load(Ordering::SeqCst), expected, "{now}");
        }
        provider.invalidate().await;
        assert!(
            provider
                .get_credentials_with_env(&client, 1_012, |_| None)
                .await
                .is_none()
        );
        assert_eq!(asked.load(Ordering::SeqCst), 3);
        srv.abort();
    }

    #[tokio::test]
    async fn aws_imdsv2_empty_token_and_double_check_and_process_env_fallback() {
        let client = test_http_client();
        let fast_provider = Arc::new(AwsCredentialProvider::with_endpoints(AwsAuthEndpoints {
            imds_base_url: "http://127.0.0.1:1".to_owned(),
            ecs_base_url: "http://127.0.0.1:1".to_owned(),
            sts_endpoint_template: "http://127.0.0.1:1".to_owned(),
            request_timeout: Duration::from_millis(50),
        }));
        let _ = fast_provider.get_credentials(&client).await;

        // Deterministic write-lock double-check test
        let mut wg = fast_provider.cache.write().await;
        let p_waiter = Arc::clone(&fast_provider);
        let cli_waiter = client.clone();
        let waiter = tokio::spawn(async move {
            p_waiter
                .get_credentials_with_env(&cli_waiter, 1_000, |_| None)
                .await
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        *wg = Some(AwsCredentials {
            access_key_id: "ASIADOUBLECHECK".to_owned(),
            secret_access_key: "sec".to_owned(),
            session_token: None,
            region: None,
            expires_at_epoch_secs: Some(2_000),
        });
        drop(wg);
        assert_eq!(
            waiter.await.unwrap().unwrap().access_key_id,
            "ASIADOUBLECHECK"
        );

        let (empty_imds_base, empty_srv) =
            spawn_mock_http(|_req| async move { Response::new(Full::new(Bytes::from("   "))) })
                .await;
        assert!(
            fetch_imds_v2_credentials(&client, &empty_imds_base, None, Duration::from_secs(1))
                .await
                .is_err()
        );
        empty_srv.abort();
    }

    #[tokio::test]
    async fn aws_sts_assume_role_signs_sigv4_with_and_without_session_token() {
        let (sts_base, srv) = spawn_mock_http(|req| async move {
            assert_eq!(req.method(), Method::POST);
            let auth = req
                .headers()
                .get(AUTHORIZATION)
                .unwrap()
                .to_str()
                .unwrap();
            let amz_date = req
                .headers()
                .get("x-amz-date")
                .unwrap()
                .to_str()
                .unwrap();
            assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIABASE/"));
            assert!(auth.contains("/eu-central-1/sts/aws4_request"));
            let has_sec_tok = req.headers().contains_key("x-amz-security-token");
            if has_sec_tok {
                assert!(
                    auth.contains("SignedHeaders=content-type;host;x-amz-date;x-amz-security-token")
                );
            } else {
                assert!(auth.contains("SignedHeaders=content-type;host;x-amz-date,"));
            }
            assert_eq!(amz_date.len(), 16);

            let body = std::str::from_utf8(req.body()).unwrap();
            assert!(body.contains("Action=AssumeRole&Version=2011-06-15"));
            assert!(body.contains("RoleArn=arn%3Aaws%3Aiam%3A%3A999999999999%3Arole%2Ftarget"));

            let xml = "<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>ASIAASSUMED</AccessKeyId><SecretAccessKey>assumed-sec</SecretAccessKey><SessionToken>assumed-tok</SessionToken><Expiration>2026-12-25T20:00:00Z</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>";
            Response::new(Full::new(Bytes::from(xml)))
        })
        .await;

        let client = test_http_client();
        let base_static = AwsCredentials {
            access_key_id: "AKIABASE".to_owned(),
            secret_access_key: "base-secret".to_owned(),
            session_token: None,
            region: Some("eu-central-1".to_owned()),
            expires_at_epoch_secs: None,
        };
        let assumed1 = sts_assume_role(
            &client,
            &sts_base,
            &base_static,
            "",
            "arn:aws:iam::999999999999:role/target",
            "",
        )
        .await
        .unwrap();
        assert_eq!(assumed1.access_key_id, "ASIAASSUMED");
        assert_eq!(assumed1.region.as_deref(), Some("eu-central-1"));
        assert!(assumed1.expires_at_epoch_secs.is_some());

        // Chained AssumeRole with base session_token
        let base_chained = AwsCredentials {
            session_token: Some("chain-token".to_owned()),
            ..base_static
        };
        let assumed2 = sts_assume_role(
            &client,
            &sts_base,
            &base_chained,
            "eu-central-1",
            "arn:aws:iam::999999999999:role/target",
            "hallow-chain",
        )
        .await
        .unwrap();
        assert_eq!(assumed2.session_token.as_deref(), Some("assumed-tok"));

        // Validation errors
        assert!(
            sts_assume_role(&client, &sts_base, &base_chained, "us-east-1", "  ", "s")
                .await
                .is_err()
        );
        assert!(parse_sts_xml_credentials("<Bad/>", None).is_err());

        srv.abort();
    }

    /// The endpoints of an STS that gives `KEY-1` until 20:00 on 2026-12-25, then `KEY-2`, and so on,
    /// until it has answered `most` times.
    pub(crate) async fn fake_sts(most: usize) -> (AwsAuthEndpoints, Arc<AtomicUsize>) {
        let asked = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&asked);
        let (address, _) = spawn_mock_http(move |_| {
            let turn = count.fetch_add(1, Ordering::SeqCst) + 1;
            async move {
                let mut answer = Response::new(Full::new(Bytes::from(format!(
                    "<Credentials><AccessKeyId>KEY-{turn}</AccessKeyId><SecretAccessKey>s\
                     </SecretAccessKey><SessionToken>role-session</SessionToken>\
                     <Expiration>2026-12-25T20:00:00Z</Expiration></Credentials>"
                ))));
                if turn > most {
                    *answer.status_mut() = StatusCode::FORBIDDEN;
                }
                answer
            }
        })
        .await;
        let endpoints = AwsAuthEndpoints {
            sts_endpoint_template: address,
            ..AwsAuthEndpoints::default()
        };
        (endpoints, asked)
    }

    #[tokio::test]
    async fn a_role_is_assumed_once_until_its_keys_are_old() {
        let (endpoints, asked) = fake_sts(2).await;
        let client = test_http_client();
        let roles = AwsRoleCache::default();
        let base = AwsCredentials {
            access_key_id: "BASE".to_owned(),
            secret_access_key: "s".to_owned(),
            session_token: None,
            region: None,
            expires_at_epoch_secs: None,
        };
        let end = parse_iso8601_epoch_secs("2026-12-25T20:00:00Z").unwrap();
        let assume = |role: &'static str, now: u64| {
            roles.assume(
                &client,
                &endpoints,
                &base,
                ("eu-west-1", now),
                (role, "hallow"),
            )
        };
        assert_eq!(
            assume("a", end - 3600).await.unwrap().access_key_id,
            "KEY-1"
        );
        assert_eq!(
            assume("a", end - 1800).await.unwrap().access_key_id,
            "KEY-1"
        );
        assert_eq!(
            assume("b", end - 1800).await.unwrap().access_key_id,
            "KEY-2"
        );
        // (nobody gives new ones, so that the old ones are used to their end)
        assert_eq!(assume("a", end - 30).await.unwrap().access_key_id, "KEY-1");
        assert_eq!(asked.load(Ordering::SeqCst), 3);
        let reason = assume("a", end + 1).await.unwrap_err();
        assert!(
            reason.contains("the role a could not be assumed"),
            "{reason}"
        );
        assert!(reason.contains("403"), "{reason}");
    }

    #[tokio::test]
    async fn gcp_metadata_and_azure_imds_tokens_cache_hits() {
        let gcp_hits = Arc::new(AtomicUsize::new(0));
        let az_hits = Arc::new(AtomicUsize::new(0));
        let gcp_hits_srv = Arc::clone(&gcp_hits);
        let az_hits_srv = Arc::clone(&az_hits);

        let (base, srv) = spawn_mock_http(move |req| {
            let gh = Arc::clone(&gcp_hits_srv);
            let ah = Arc::clone(&az_hits_srv);
            async move {
                let path = req.uri().path();
                if path == "/computeMetadata/v1/instance/service-accounts/default/token" {
                    assert_eq!(
                        req.headers()
                            .get("metadata-flavor")
                            .and_then(|v| v.to_str().ok()),
                        Some("Google")
                    );
                    let n = gh.fetch_add(1, Ordering::SeqCst) + 1;
                    return Response::new(Full::new(Bytes::from(format!(
                        r#"{{"access_token":"ya29.gcp-{n}","expires_in":1800,"token_type":"Bearer"}}"#
                    ))));
                }
                let q = req.uri().query().unwrap_or("");
                assert_eq!(path, "/metadata/identity/oauth2/token");
                assert_eq!(
                    req.headers().get("metadata").and_then(|v| v.to_str().ok()),
                    Some("true")
                );
                assert!(q.contains("api-version=2018-02-01"));
                assert!(q.contains("resource=https%3A%2F%2Fstorage.azure.com%2F"));
                let n = ah.fetch_add(1, Ordering::SeqCst) + 1;
                let body = if q.contains("client_id=uami-123") {
                    format!(
                        r#"{{"access_token":"az-uami-{n}","expires_on":"1900000000","expires_in":"3599","token_type":"Bearer"}}"#
                    )
                } else {
                    format!(
                        r#"{{"access_token":"az-sys-{n}","expires_in":"900","resource":"https://storage.azure.com/"}}"#
                    )
                };
                Response::new(Full::new(Bytes::from(body)))
            }
        })
        .await;

        let client = test_http_client();
        let cache = CloudTokenCache::new().with_refresh_margin(60);

        let g1 = cache.get_gcp_token(&client, Some(&base)).await.unwrap();
        assert_eq!(g1.token, "ya29.gcp-1");
        let g2 = cache.get_gcp_token(&client, Some(&base)).await.unwrap();
        assert_eq!(g2.token, "ya29.gcp-1");
        assert_eq!(gcp_hits.load(Ordering::SeqCst), 1);

        let a_sys = cache
            .get_azure_token(&client, "https://storage.azure.com/", None, Some(&base))
            .await
            .unwrap();
        assert_eq!(a_sys.token, "az-sys-1");

        let a_uami = cache
            .get_azure_token(
                &client,
                "https://storage.azure.com/",
                Some("uami-123"),
                Some(&base),
            )
            .await
            .unwrap();
        assert_eq!(a_uami.token, "az-uami-2");
        assert_eq!(a_uami.expires_at_epoch_secs, 1_900_000_000);
        let a_uami_cached = cache
            .get_azure_token(
                &client,
                "https://storage.azure.com/",
                Some("uami-123"),
                Some(&base),
            )
            .await
            .unwrap();
        assert_eq!(a_uami_cached.token, "az-uami-2");
        assert_eq!(az_hits.load(Ordering::SeqCst), 2);

        assert!(
            fetch_azure_imds_token(&client, "   ", None, Some(&base))
                .await
                .is_err()
        );
        srv.abort();
    }

    #[tokio::test]
    async fn cloud_token_cache_early_refresh_and_error_paths() {
        let client = test_http_client();
        let cache = CloudTokenCache::new().with_refresh_margin(60);
        let custom_calls = Arc::new(AtomicUsize::new(0));

        let t1 = cache
            .get_or_fetch("k", 1000, || {
                let c = Arc::clone(&custom_calls);
                async move {
                    let n = c.fetch_add(1, Ordering::SeqCst) + 1;
                    Ok(CloudBearerToken {
                        token: format!("tok-{n}"),
                        expires_at_epoch_secs: 1300,
                    })
                }
            })
            .await
            .unwrap();
        assert_eq!(t1.token, "tok-1");

        // Cache hit at 1239 (61s remaining > 60s margin)
        let t2 = cache
            .get_or_fetch("k", 1239, || async { Err("should not refetch".to_owned()) })
            .await
            .unwrap();
        assert_eq!(t2.token, "tok-1");

        // Refresh triggered at 1240 (60s remaining == margin)
        let t3 = cache
            .get_or_fetch("k", 1240, || {
                let c = Arc::clone(&custom_calls);
                async move {
                    let n = c.fetch_add(1, Ordering::SeqCst) + 1;
                    Ok(CloudBearerToken {
                        token: format!("tok-{n}"),
                        expires_at_epoch_secs: 2000,
                    })
                }
            })
            .await
            .unwrap();
        assert_eq!(t3.token, "tok-2");
        cache.invalidate("k").await;

        // Deterministic write-lock double-check test on CloudTokenCache
        let cache_arc = Arc::new(cache);
        let mut wg = cache_arc.entries.write().await;
        let c_waiter = Arc::clone(&cache_arc);
        let waiter = tokio::spawn(async move {
            c_waiter
                .get_or_fetch("race-key", 1000, || async {
                    Ok(CloudBearerToken {
                        token: "late".to_owned(),
                        expires_at_epoch_secs: 2000,
                    })
                })
                .await
        });
        tokio::time::sleep(Duration::from_millis(15)).await;
        wg.insert(
            "race-key".to_owned(),
            CloudBearerToken {
                token: "double-checked".to_owned(),
                expires_at_epoch_secs: 2000,
            },
        );
        drop(wg);
        assert_eq!(waiter.await.unwrap().unwrap().token, "double-checked");

        assert!(parse_gcp_token_json(b"{}", 100).is_err());
        assert!(parse_azure_token_json(b"{}", 100).is_err());
        assert!(
            fetch_gcp_metadata_token(&client, Some("http://127.0.0.1:1"))
                .await
                .is_err()
        );
    }
}
