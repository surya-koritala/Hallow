//! Secrets from environment variables, files, Vault, AWS and Kubernetes.

use crate::config::ClientTlsConfig;
use crate::control::{base64url_decode, hex_encode};
use crate::destinations::push_json_str;
use crate::sources::{mini_json, resolve_secret};
use crate::tls::{HallowHttpClient, build_http_client};
use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{Method, Request};
use http_body_util::{BodyExt, Full};
use ring::{digest, hmac};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(crate) const MAX_SECRET_FILE_BYTES: usize = 64 * 1024;

/// Configuration for external secret backends (`Vault`, AWS `Secrets Manager`,
/// AWS `KMS`, and Kubernetes Secrets).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SecretsConfig {
    /// `HashiCorp` Vault address (e.g. `https://vault.internal:8200`).
    pub vault_addr: String,
    /// `HashiCorp` Vault token (prefer `vault_token_env`).
    pub vault_token: String,
    pub vault_token_env: String,
    /// AWS region for `aws-sm://` and `aws-kms://` `SigV4` signing (e.g. `us-east-1`).
    pub aws_region: String,
    /// Optional custom AWS Secrets Manager endpoint override (for local testing / VPC endpoints).
    pub aws_endpoint: String,
    /// Optional custom AWS KMS endpoint override (for local testing / VPC endpoints).
    pub aws_kms_endpoint: String,
    pub aws_access_key_id: String,
    pub aws_access_key_id_env: String,
    pub aws_secret_access_key: String,
    pub aws_secret_access_key_env: String,
    pub aws_session_token: String,
    pub aws_session_token_env: String,
    /// Kubernetes API server URL for `k8s-secret://` (default `https://kubernetes.default.svc`).
    pub k8s_api_url: String,
    /// Kubernetes `ServiceAccount` bearer token (prefer `k8s_token_env` or `k8s_token_path`).
    pub k8s_token: String,
    pub k8s_token_env: String,
    /// Path to projected `ServiceAccount` token (defaults to `/var/run/secrets/kubernetes.io/serviceaccount/token`).
    pub k8s_token_path: String,
    /// Optional local directory containing mounted Kubernetes Secrets (`<dir>/<ns>/<name>/<key>`).
    pub k8s_secret_mount_dir: String,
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
        } else if let Some(k8s_spec) = s.strip_prefix("k8s-secret://") {
            self.resolve_k8s_secret(k8s_spec).await?
        } else if let Some(kms_spec) = s.strip_prefix("aws-kms://") {
            self.resolve_aws_kms(kms_spec).await?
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
            std::env::var("AWS_REGION")
                .or_else(|_| std::env::var("AWS_DEFAULT_REGION"))
                .ok()
                .filter(|v| !v.trim().is_empty())
                .unwrap_or_else(|| "us-east-1".to_owned())
        } else {
            self.cfg.aws_region.trim().to_owned()
        };
        let region = region.as_str();
        let explicit_access_key =
            resolve_secret(&self.cfg.aws_access_key_id_env, &self.cfg.aws_access_key_id)
                .or_else(|| std::env::var("AWS_ACCESS_KEY_ID").ok());
        let explicit_secret_key = resolve_secret(
            &self.cfg.aws_secret_access_key_env,
            &self.cfg.aws_secret_access_key,
        )
        .or_else(|| std::env::var("AWS_SECRET_ACCESS_KEY").ok());
        let explicit_token =
            resolve_secret(&self.cfg.aws_session_token_env, &self.cfg.aws_session_token)
                .or_else(|| std::env::var("AWS_SESSION_TOKEN").ok());
        let (access_key, secret_key, session_token) =
            if let (Some(ak), Some(sk)) = (explicit_access_key, explicit_secret_key) {
                (ak, sk, explicit_token)
            } else if let Some(c) = crate::cloud_auth::global_aws_provider()
                .get_credentials(&self.client)
                .await
            {
                (c.access_key_id, c.secret_access_key, c.session_token)
            } else {
                return Err("AWS credentials are not configured".to_owned());
            };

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
            session_token.as_deref(),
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

    async fn resolve_k8s_secret(&self, spec: &str) -> Result<String, String> {
        let mut parts = spec.trim().splitn(3, '/');
        let (Some(ns), Some(name), Some(key)) = (parts.next(), parts.next(), parts.next()) else {
            return Err(
                "k8s-secret:// URI must have format k8s-secret://namespace/name/key".to_owned(),
            );
        };
        if ns.is_empty()
            || name.is_empty()
            || key.is_empty()
            || ns.contains("..")
            || name.contains("..")
            || key.contains("..")
        {
            return Err("invalid k8s-secret:// namespace, name, or key".to_owned());
        }

        // Fast path: projected Secret volume mount (`<mount_dir>/<ns>/<name>/<key>` or `<mount_dir>/<name>/<key>`).
        let mount_dir = self.cfg.k8s_secret_mount_dir.trim();
        if !mount_dir.is_empty() {
            let candidates = [
                Path::new(mount_dir).join(ns).join(name).join(key),
                Path::new(mount_dir).join(name).join(key),
            ];
            for path in candidates {
                if path.is_file() {
                    let bytes = fs::read(&path).map_err(|e| {
                        format!(
                            "failed reading mounted K8s secret '{}': {e}",
                            path.display()
                        )
                    })?;
                    if bytes.len() > MAX_SECRET_FILE_BYTES {
                        return Err("mounted K8s secret exceeds 64KiB limit".to_owned());
                    }
                    return String::from_utf8(bytes)
                        .map(|s| s.trim().to_owned())
                        .map_err(|_| "mounted K8s secret is not valid UTF-8".to_owned());
                }
            }
        }

        // Live Kubernetes Secret API fallback (`GET /api/v1/namespaces/{ns}/secrets/{name}`).
        let base = if self.cfg.k8s_api_url.trim().is_empty() {
            "https://kubernetes.default.svc"
        } else {
            self.cfg.k8s_api_url.trim().trim_end_matches('/')
        };
        let sa_token = resolve_secret(&self.cfg.k8s_token_env, &self.cfg.k8s_token).or_else(|| {
            let path = if self.cfg.k8s_token_path.trim().is_empty() {
                "/var/run/secrets/kubernetes.io/serviceaccount/token"
            } else {
                self.cfg.k8s_token_path.trim()
            };
            fs::read_to_string(path).ok().map(|s| s.trim().to_owned())
        });
        let url = format!("{base}/api/v1/namespaces/{ns}/secrets/{name}");
        let mut req_b = Request::builder().method(Method::GET).uri(&url);
        if let Some(tok) = sa_token
            && !tok.is_empty()
        {
            req_b = req_b.header(AUTHORIZATION, format!("Bearer {tok}"));
        }
        let req = req_b
            .body(Full::new(Bytes::new()))
            .map_err(|e| format!("invalid K8s Secret request: {e}"))?;
        let resp = tokio::time::timeout(Duration::from_secs(10), self.client.request(req))
            .await
            .map_err(|_| "Kubernetes Secret API request timed out".to_owned())?
            .map_err(|e| format!("Kubernetes Secret API request failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!(
                "Kubernetes Secret API returned HTTP {}",
                resp.status()
            ));
        }
        let body = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| format!("Kubernetes Secret API body read failed: {e}"))?
            .to_bytes();
        let mut encoded_val: Option<String> = None;
        let _ = mini_json::for_each_object_field(&body, |k, v| {
            if k == "data" && v.starts_with(b"{") {
                let _ = mini_json::for_each_object_field(v, |dk, dv| {
                    if dk == key {
                        encoded_val = Some(mini_json::value_as_string(dv));
                    }
                });
            }
        });
        let b64 = encoded_val
            .ok_or_else(|| format!("key '{key}' not found in Kubernetes Secret '{ns}/{name}'"))?;
        let decoded = base64url_decode(&b64)
            .ok_or_else(|| format!("Kubernetes Secret key '{key}' is not valid Base64"))?;
        String::from_utf8(decoded)
            .map(|s| s.trim().to_owned())
            .map_err(|_| format!("Kubernetes Secret key '{key}' is not valid UTF-8"))
    }

    #[allow(clippy::too_many_lines)]
    async fn resolve_aws_kms(&self, spec: &str) -> Result<String, String> {
        let region = if self.cfg.aws_region.trim().is_empty() {
            std::env::var("AWS_REGION")
                .or_else(|_| std::env::var("AWS_DEFAULT_REGION"))
                .ok()
                .filter(|v| !v.trim().is_empty())
                .unwrap_or_else(|| "us-east-1".to_owned())
        } else {
            self.cfg.aws_region.trim().to_owned()
        };
        let region = region.as_str();
        let explicit_access_key =
            resolve_secret(&self.cfg.aws_access_key_id_env, &self.cfg.aws_access_key_id)
                .or_else(|| std::env::var("AWS_ACCESS_KEY_ID").ok());
        let explicit_secret_key = resolve_secret(
            &self.cfg.aws_secret_access_key_env,
            &self.cfg.aws_secret_access_key,
        )
        .or_else(|| std::env::var("AWS_SECRET_ACCESS_KEY").ok());
        let explicit_token =
            resolve_secret(&self.cfg.aws_session_token_env, &self.cfg.aws_session_token)
                .or_else(|| std::env::var("AWS_SESSION_TOKEN").ok());
        let (access_key, secret_key, session_token) =
            if let (Some(ak), Some(sk)) = (explicit_access_key, explicit_secret_key) {
                (ak, sk, explicit_token)
            } else if let Some(c) = crate::cloud_auth::global_aws_provider()
                .get_credentials(&self.client)
                .await
            {
                (c.access_key_id, c.secret_access_key, c.session_token)
            } else {
                return Err("AWS credentials are not configured".to_owned());
            };

        let (key_id, ciphertext_b64) = match spec.trim().split_once('#') {
            Some((k, c)) => (Some(k.trim()), c.trim()),
            None => (None, spec.trim()),
        };
        if ciphertext_b64.is_empty() {
            return Err("aws-kms:// requires a non-empty Base64 ciphertext blob".to_owned());
        }

        let endpoint = if self.cfg.aws_kms_endpoint.trim().is_empty() {
            format!("https://kms.{region}.amazonaws.com/")
        } else {
            let ep = self.cfg.aws_kms_endpoint.trim();
            if ep.ends_with('/') {
                ep.to_owned()
            } else {
                format!("{ep}/")
            }
        };
        let uri: http::Uri = endpoint
            .parse()
            .map_err(|e| format!("invalid AWS KMS endpoint: {e}"))?;
        let host = uri
            .authority()
            .map(|a| a.as_str().to_owned())
            .ok_or_else(|| "AWS KMS endpoint missing host".to_owned())?;

        let mut payload = String::with_capacity(ciphertext_b64.len() + 64);
        payload.push_str("{\"CiphertextBlob\":");
        push_json_str(&mut payload, ciphertext_b64);
        if let Some(kid) = key_id
            && !kid.is_empty()
        {
            payload.push_str(",\"KeyId\":");
            push_json_str(&mut payload, kid);
        }
        payload.push('}');

        let (amz_date, date_stamp) = utc_sigv4_timestamps();
        let target = "TrentService.Decrypt";
        let auth_header = sign_aws_sigv4(
            "POST",
            "/",
            &host,
            region,
            "kms",
            &amz_date,
            &date_stamp,
            target,
            payload.as_bytes(),
            &access_key,
            &secret_key,
            session_token.as_deref(),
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
            .map_err(|e| format!("failed to build AWS KMS request: {e}"))?;
        let resp = tokio::time::timeout(Duration::from_secs(10), self.client.request(req))
            .await
            .map_err(|_| "AWS KMS Decrypt request timed out".to_owned())?
            .map_err(|e| format!("AWS KMS Decrypt request failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("AWS KMS returned HTTP {}", resp.status()));
        }
        let body = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| format!("AWS KMS body read failed: {e}"))?
            .to_bytes();

        let mut plaintext_b64 = None;
        let _ = mini_json::for_each_object_field(&body, |k, v| {
            if k == "Plaintext" {
                plaintext_b64 = Some(mini_json::value_as_string(v));
            }
        });
        let b64 = plaintext_b64
            .ok_or_else(|| "AWS KMS Decrypt response missing Plaintext field".to_owned())?;
        let decoded = base64url_decode(&b64)
            .ok_or_else(|| "AWS KMS Plaintext is not valid Base64".to_owned())?;
        String::from_utf8(decoded)
            .map(|s| s.trim().to_owned())
            .map_err(|_| "AWS KMS decrypted plaintext is not valid UTF-8".to_owned())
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
pub(crate) fn sign_aws_sigv4(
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
    session_token: Option<&str>,
) -> String {
    let payload_hash = hex_encode(digest::digest(&digest::SHA256, payload).as_ref());
    let mut headers = BTreeMap::new();
    headers.insert("content-type", "application/x-amz-json-1.1");
    headers.insert("host", host);
    headers.insert("x-amz-date", amz_date);
    if let Some(st) = session_token
        && !st.is_empty()
    {
        headers.insert("x-amz-security-token", st);
    }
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
    use http::{Response, StatusCode};
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
    use std::convert::Infallible;
    use tokio::net::TcpListener;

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
    async fn secrets_resolver_handles_k8s_secret_volume_api_and_aws_kms_decrypt() {
        let dir = std::env::temp_dir().join(format!("hallow-k8s-kms-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mounted = dir.join("observability").join("hallow-creds");
        fs::create_dir_all(&mounted).unwrap();
        fs::write(mounted.join("hec_token"), "mounted-k8s-secret-555\n").unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                        let path = req.uri().path().to_owned();
                        if path == "/api/v1/namespaces/prod/secrets/splunk" {
                            let auth = req
                                .headers()
                                .get(AUTHORIZATION)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("");
                            if auth != "Bearer k8s-sa-tok" {
                                return Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::UNAUTHORIZED)
                                        .body(Full::new(Bytes::new()))
                                        .unwrap(),
                                );
                            }
                            let b64 = crate::sources::collectors::encode_base64(
                                b"live-k8s-api-secret-666",
                            );
                            let body = format!(r#"{{"data":{{"api_key":"{b64}"}}}}"#);
                            return Ok(Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from(body)))
                                .unwrap());
                        }
                        if path == "/" {
                            let target = req
                                .headers()
                                .get("x-amz-target")
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("");
                            let auth = req
                                .headers()
                                .get(AUTHORIZATION)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("");
                            assert_eq!(target, "TrentService.Decrypt");
                            assert!(auth.contains("/kms/aws4_request"));
                            let pt_b64 = crate::sources::collectors::encode_base64(
                                b"kms-decrypted-secret-777",
                            );
                            let body = format!(r#"{{"Plaintext":"{pt_b64}"}}"#);
                            return Ok(Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from(body)))
                                .unwrap());
                        }
                        Ok(Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .body(Full::new(Bytes::new()))
                            .unwrap())
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let resolver = SecretsResolver::new(SecretsConfig {
            k8s_secret_mount_dir: dir.display().to_string(),
            k8s_api_url: format!("http://{addr}"),
            k8s_token: "k8s-sa-tok".to_owned(),
            aws_region: "us-west-2".to_owned(),
            aws_kms_endpoint: format!("http://{addr}"),
            aws_access_key_id: "test-ak".to_owned(),
            aws_secret_access_key: "test-sk".to_owned(),
            ..Default::default()
        })
        .unwrap();

        // 1. Mounted K8s Secret volume fast path
        assert_eq!(
            resolver
                .resolve("k8s-secret://observability/hallow-creds/hec_token")
                .await
                .unwrap(),
            "mounted-k8s-secret-555"
        );
        // 2. Live K8s Secret API + Base64 decode
        assert_eq!(
            resolver
                .resolve("k8s-secret://prod/splunk/api_key")
                .await
                .unwrap(),
            "live-k8s-api-secret-666"
        );
        // 3. AWS KMS Decrypt with KeyId + SigV4 + Base64 decode
        assert_eq!(
            resolver
                .resolve("aws-kms://alias/hallow-prod#AQICAHhDemoCiphertext==")
                .await
                .unwrap(),
            "kms-decrypted-secret-777"
        );

        // Redactor scrubs all 3 secrets
        let scrubbed = resolver
            .redactor()
            .scrub("mounted-k8s-secret-555 live-k8s-api-secret-666 kms-decrypted-secret-777");
        assert!(!scrubbed.contains("mounted-k8s-secret-555"));
        assert!(!scrubbed.contains("live-k8s-api-secret-666"));
        assert!(!scrubbed.contains("kms-decrypted-secret-777"));

        // Error branches: malformed URIs, traversal, oversized/non-UTF8 mounted secret, missing key, KMS errors
        let oversized = mounted.join("too_big");
        fs::write(&oversized, vec![b'x'; MAX_SECRET_FILE_BYTES + 8]).unwrap();
        let bad_utf8 = mounted.join("bad_utf8");
        fs::write(&bad_utf8, [0xFFu8, 0xFE, 0xFD]).unwrap();
        assert!(
            resolver
                .resolve("k8s-secret://observability/hallow-creds/too_big")
                .await
                .is_err()
        );
        assert!(
            resolver
                .resolve("k8s-secret://observability/hallow-creds/bad_utf8")
                .await
                .is_err()
        );
        assert!(
            resolver
                .resolve("k8s-secret://only-two/parts")
                .await
                .is_err()
        );
        assert!(
            resolver
                .resolve("k8s-secret://../etc/passwd")
                .await
                .is_err()
        );
        assert!(
            resolver
                .resolve("k8s-secret://prod/splunk/missing")
                .await
                .is_err()
        );
        assert!(
            resolver
                .resolve("k8s-secret://prod/missing/k")
                .await
                .is_err()
        );
        assert!(resolver.resolve("aws-kms://").await.is_err());
        assert_eq!(
            resolver
                .resolve("aws-kms://AQICAHhDemoCiphertext==")
                .await
                .unwrap(),
            "kms-decrypted-secret-777"
        );

        let sa_tok_file = dir.join("sa.token");
        fs::write(&sa_tok_file, "k8s-sa-tok\n").unwrap();
        let fallback_res = SecretsResolver::new(SecretsConfig {
            k8s_api_url: format!("http://{addr}"),
            k8s_token_path: sa_tok_file.display().to_string(),
            aws_kms_endpoint: format!("http://{addr}/not-found"),
            aws_access_key_id: "test-ak".to_owned(),
            aws_secret_access_key: "test-sk".to_owned(),
            aws_session_token: "test-st".to_owned(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(
            fallback_res
                .resolve("k8s-secret://prod/splunk/api_key")
                .await
                .unwrap(),
            "live-k8s-api-secret-666"
        );
        assert!(fallback_res.resolve("aws-kms://blob").await.is_err());

        srv.abort();
        let _ = fs::remove_dir_all(&dir);
    }
}
