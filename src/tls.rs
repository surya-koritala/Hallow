//! Pure-Rust TLS & mutual TLS (mTLS) helpers powered by `rustls` (`ring` default provider,
//! or optional FIPS 140-3 `aws-lc-rs` provider via `--features fips`) and `hyper-rustls`
//! (`#![forbid(unsafe_code)]`, zero OpenSSL C dependency).

use crate::config::{ClientTlsConfig, ServerTlsConfig};
use bytes::Bytes;
use http_body_util::Full;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::{Client, connect::HttpConnector};
use hyper_util::rt::TokioExecutor;
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use std::fmt;
use std::sync::{Arc, RwLock};
use tokio_rustls::TlsAcceptor;

/// Unified Hyper connector supporting both `http://` and `https://` (`rustls` + HTTP/1.1 + HTTP/2).
pub type HttpOrHttpsConnector = HttpsConnector<HttpConnector>;

/// Unified Hyper client for outbound hot exports, peer forwarding, and health probes.
pub type HallowHttpClient = Client<HttpOrHttpsConnector, Full<Bytes>>;

/// Errors returned when loading PEM certificates/keys or initializing `rustls`.
#[derive(Debug)]
pub enum TlsError {
    LoadCerts { path: String, message: String },
    LoadKey { path: String, message: String },
    EmptyCertChain { path: String },
    BuildConfig(String),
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
        }
    }
}

impl std::error::Error for TlsError {}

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
/// Returns `Ok(None)` when `cfg.enabled == false`. Enforces strict mutual TLS (mTLS)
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
/// and optionally attaching a client certificate + key for outbound mutual TLS (mTLS).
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

/// Build a unified Hyper `http://` + `https://` client (with HTTP/1.1 + HTTP/2 support).
///
/// # Errors
/// Returns [`TlsError`] if outbound TLS config fails to load.
pub fn build_http_client(
    cfg: &ClientTlsConfig,
    http2_only: bool,
) -> Result<HallowHttpClient, TlsError> {
    let mut connector = HttpConnector::new();
    connector.set_nodelay(true);
    connector.enforce_http(false);

    let tls_cfg = build_client_config(cfg)?;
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

    let mut client_builder = Client::builder(TokioExecutor::new());
    if http2_only {
        client_builder.http2_only(true);
    }
    Ok(client_builder.build(https))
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
    /// Load and validate initial inbound TLS certificates and ALPN protocols.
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

    /// Snapshot the currently active `TlsAcceptor` (called once per accepted TCP connection).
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

/// Thread-safe, hot-swappable outbound `HallowHttpClient` for live CA & mTLS client-cert rotation.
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
mod tests {
    use super::*;
    use std::fs;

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

        // Empty cert file -> EmptyCertChain error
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
        let _ = fs::remove_file(&empty_path);

        // Default client TLS builds cleanly for both HTTP/1+2 and HTTP/2-only modes.
        let _ = build_http_client(&ClientTlsConfig::default(), false).unwrap();
        let _ = build_http_client(&ClientTlsConfig::default(), true).unwrap();
        assert!(!crypto_provider_name().is_empty());
        assert_eq!(is_fips_enabled(), cfg!(feature = "fips"));

        // Corrupt PEM block exercises PEM parse error branch inside iterator.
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

        // Mismatched cert/key fails cleanly with BuildConfig error.
        let mismatch = ServerTlsConfig {
            enabled: true,
            cert_path: c1.display().to_string(),
            key_path: k2.display().to_string(),
            client_ca_path: String::new(),
        };
        assert!(build_server_acceptor(&mismatch, &[b"h2"]).is_err());

        // Client TLS with custom CA + mismatched client key fails cleanly.
        let bad_cli = ClientTlsConfig {
            ca_path: c1.display().to_string(),
            cert_path: c1.display().to_string(),
            key_path: k2.display().to_string(),
        };
        assert!(build_client_config(&bad_cli).is_err());

        // ReloadableServerTls & ReloadableHttpClient prepare/commit/Debug lifecycle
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
}
