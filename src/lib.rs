//! Hallow: ultra-fast router and collector for logs, metrics, traces and security. Cuts log bills by
//! up to 96.6%.

#![forbid(unsafe_code)]

mod accept;
pub mod agents;
pub mod arena;
pub mod async_enrich;
pub mod avro;
pub mod bench;
mod byte_marks;
pub mod cardinality;
pub mod cloud_auth;
pub mod cluster;
pub mod cold;
pub mod config;
pub mod control;
pub mod destinations;
pub mod direct_path;
pub mod doctor;
#[cfg(feature = "enterprise")]
pub mod enterprise;
pub mod exporter;
pub mod expr;
pub mod framer;
pub mod io_uring_transport;
pub mod k8s_enrich;
pub mod kafka;
pub mod kafka_auth;
pub mod log_types;
pub mod logs;
pub mod lookup;
pub mod metric_transforms;
pub mod migrate;
mod needless;
pub mod obslog;
pub mod otlp_json;
#[cfg(all(feature = "own-net", target_os = "linux"))]
mod own_net;
mod patterns;
pub mod pii;
pub mod pipeline;
pub mod pipeline_test;
pub mod red;
pub mod replay;
pub mod search;
pub mod search_cache;
pub mod search_index;
pub mod server;
pub mod sources;
pub mod stateful;
#[cfg(not(unix))]
pub mod stop;
pub mod tape;
#[cfg(test)]
pub(crate) mod test_server;
pub mod tls;
pub mod wal;
pub mod wire;
pub mod word_index;

use clap::{Args, Parser, Subcommand};
use config::HallowConfig;
use control::secrets::SecretsConfig;
use std::ffi::OsString;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

/// Crate semantic version from `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Returns the formatted single-line version banner including active TLS crypto provider
/// and network transport backend.
pub fn version_banner() -> String {
    format!(
        "hallow {VERSION} (crypto={}, transport={})",
        tls::crypto_provider_name(),
        io_uring_transport::transport_backend_name()
    )
}

#[derive(Debug, Parser)]
#[command(
    name = "hallow",
    version = VERSION,
    about = "Ultra-fast router and collector for logs, metrics, traces and security. Cuts log bills by up to 96.6%."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Args)]
struct ReplayCliArgs {
    /// Cold storage URI (`file:///...`, `s3://bucket/prefix`, `gs://...`, `az://...`).
    #[arg(long)]
    source: String,
    /// Destination connector kind (`otlp_http`, `splunk_hec`, `datadog_logs`, `elastic_bulk`, `loki`, `clickhouse`, `kafka`, `syslog`, `splunk_s2s`, `webhook`, ...).
    #[arg(long, default_value = "otlp_http")]
    target_kind: String,
    /// Live destination endpoint URL or `host:port`.
    #[arg(long)]
    target_endpoint: String,
    /// Optional signal type (`logs` or `traces`).
    #[arg(long, default_value = "logs")]
    signal: String,
    /// Optional cloud region for `s3://` source.
    #[arg(long, default_value = "")]
    source_region: String,
    /// Optional custom endpoint URL (e.g. `MinIO`) for `s3://` source.
    #[arg(long, default_value = "")]
    source_endpoint: String,
    /// Inclusive UTC start timestamp filter in nanoseconds.
    #[arg(long)]
    from_ns: Option<u64>,
    /// Inclusive UTC end timestamp filter in nanoseconds.
    #[arg(long)]
    to_ns: Option<u64>,
    /// Optional exact or prefix (`pay*`) `service.name` filter.
    #[arg(long, default_value = "")]
    service: String,
    /// Optional hex `trace_id` prefix filter.
    #[arg(long, default_value = "")]
    trace_id: String,
    /// Minimum OTLP log severity number (`17` = ERROR+).
    #[arg(long, default_value_t = 0)]
    min_severity: u8,
    /// Linear-time regex matched against log body or span name.
    #[arg(long, default_value = "")]
    regex: String,
    /// Optional rate limit in events/sec (`0` = unlimited).
    #[arg(long, default_value_t = 0)]
    rate_limit: u64,
    /// Records packed per replayed batch.
    #[arg(long, default_value_t = 512)]
    batch_size: usize,
    /// Optional destination auth token / API key.
    #[arg(long, default_value = "")]
    token: String,
    /// Optional destination username (e.g. `ClickHouse` / `Elastic` / `Loki` basic auth).
    #[arg(long, default_value = "")]
    username: String,
    /// Optional target index (`Splunk` / `Elastic`).
    #[arg(long, default_value = "hallow-logs")]
    index: String,
    /// Optional target table (`ClickHouse` / `Snowflake` / `BigQuery`).
    #[arg(long, default_value = "hallow_logs")]
    table: String,
    /// Optional target database (`ClickHouse` / `Snowflake`).
    #[arg(long, default_value = "default")]
    database: String,
    /// Optional target Kafka topic.
    #[arg(long, default_value = "hallow-events")]
    topic: String,
}

#[derive(Debug, Args)]
struct LeaderCliArgs {
    /// Optional Leader TOML configuration file.
    #[arg(short, long, global = true)]
    config: Option<PathBuf>,
    /// Override HTTP bind address (default `0.0.0.0:9095`).
    #[arg(long)]
    bind: Option<std::net::SocketAddr>,
    /// Persistent state directory for worker group bundles and hash-chained audit log.
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,
    /// Shared HMAC-SHA256 signing secret for cryptographic bundle verification.
    #[arg(long, env = "HALLOW_BUNDLE_SIGNING_SECRET", hide_env_values = true)]
    signing_secret: Option<String>,
    /// Access token with the role admin, for scripts. People sign in with a name and password.
    #[arg(
        long,
        global = true,
        env = "HALLOW_LEADER_ADMIN_TOKEN",
        hide_env_values = true
    )]
    admin_token: Option<String>,
    /// Key that machines use to report in and get their settings. More keys can be made in the
    /// console.
    #[arg(long, env = "HALLOW_MACHINE_KEY", hide_env_values = true)]
    machine_key: Option<String>,
    /// Give the account `admin` a new password and print it.
    #[arg(long)]
    reset_admin: bool,
    /// No sign-in: everyone who can reach the leader is an admin. For tests on one computer.
    #[arg(long)]
    no_sign_in: bool,
    /// Optional object-store URI (`s3://...`, `file://...`) enabling Active-Standby HA Leader election.
    #[arg(long, global = true)]
    ha_store_uri: Option<String>,
    /// Optional explicit HA node ID override.
    #[arg(long)]
    ha_node_id: Option<String>,
    /// Optional advertised HTTP URL used for standby `307` leader redirects.
    #[arg(long)]
    ha_advertise_url: Option<String>,
    #[command(subcommand)]
    action: Option<LeaderAction>,
}

#[derive(Debug, Subcommand)]
#[cfg_attr(not(feature = "enterprise"), allow(dead_code))]
enum LeaderAction {
    /// Make a one-time sign-in link for somebody who is locked out.
    SignInLink {
        /// Name of the person, such as `admin` or `ana@example.com`.
        #[arg(long)]
        name: String,
        /// Ask a running leader over HTTP instead of editing the stored accounts file.
        #[arg(long)]
        url: Option<String>,
    },
}

#[derive(Debug, Args)]
struct OperatorCliArgs {
    /// Kubernetes API server base URL (auto-detected from `KUBERNETES_SERVICE_HOST`/`PORT` when omitted).
    #[arg(long)]
    api_url: Option<String>,
    /// Optional Kubernetes namespace scope (empty watches cluster-wide across all namespaces).
    #[arg(long, default_value = "")]
    namespace: String,
    /// Hallow Fleet Leader base URL.
    #[arg(long, default_value = "http://127.0.0.1:9095")]
    leader_url: String,
    /// Default Fleet Worker Group when a CRD omits `spec.workerGroup`.
    #[arg(long, default_value = "default")]
    default_group: String,
    /// Reconciliation polling interval in milliseconds (`>= 100`, default `5000`).
    #[arg(long, default_value_t = 5_000)]
    poll_interval_ms: u64,
    /// Optional Bearer token for authenticating with the Hallow Fleet Leader API. Others can see the
    /// arguments of a program, so better set the variable.
    #[arg(long, env = "HALLOW_LEADER_TOKEN", hide_env_values = true)]
    leader_token: Option<String>,
    /// Optional explicit Kubernetes API Bearer token (overrides projected `ServiceAccount` token).
    #[arg(long)]
    k8s_token: Option<String>,
    /// Optional path to Kubernetes `ServiceAccount` token file.
    #[arg(long)]
    sa_token_path: Option<PathBuf>,
    /// Optional CA PEM file for verifying the Kubernetes API server TLS certificate.
    #[arg(long)]
    ca_cert_path: Option<PathBuf>,
    /// Execute one reconciliation pass, print JSON summary to stdout, and exit.
    #[arg(long)]
    once: bool,
}

#[derive(Debug, Args)]
struct SearchCliArgs {
    /// Cold storage URI (`file:///...`, `s3://bucket/prefix`, `gs://...`, `az://...`).
    #[arg(long)]
    source: String,
    /// Signal to search (`logs`, `traces`, or `all`).
    #[arg(long, default_value = "logs")]
    signal: String,
    /// Optional cloud region for `s3://` source.
    #[arg(long, default_value = "")]
    region: String,
    /// Optional custom endpoint URL (e.g. `MinIO` / `RustFS`) for `s3://` source.
    #[arg(long, default_value = "")]
    endpoint: String,
    /// Allow plaintext HTTP for custom S3 endpoints.
    #[arg(long, default_value_t = false)]
    allow_http: bool,
    /// Inclusive UTC start timestamp filter in nanoseconds.
    #[arg(long)]
    from_ns: Option<u64>,
    /// Inclusive UTC end timestamp filter in nanoseconds.
    #[arg(long)]
    to_ns: Option<u64>,
    /// Optional exact or prefix/glob (`pay*`) `service.name` filter.
    #[arg(long, default_value = "")]
    service: String,
    /// Optional hex `trace_id` prefix filter.
    #[arg(long, default_value = "")]
    trace_id: String,
    /// Minimum OTLP log severity number (`17` = ERROR+).
    #[arg(long, default_value_t = 0)]
    min_severity: u8,
    /// Optional linear-time regex matched against log `body` or trace `span_name`.
    #[arg(long, default_value = "")]
    regex: String,
    /// Optional whole word or phrase in the same text, matched without case. Fast on log archives.
    #[arg(long, default_value = "")]
    word: String,
    /// Optional streaming aggregation dimension (`service`, `severity`, `hour`, `span_name`, `status`).
    #[arg(long, default_value = "")]
    group_by: String,
    /// Optional Pipe Query Language expression (e.g. `service=pay* | stats count(), p95(duration_ms) by service | timechart span=5m`).
    #[arg(short = 'q', long, default_value = "")]
    query: String,
    /// Maximum hits returned per page (`1..=10000`).
    #[arg(long, default_value_t = 100)]
    limit: usize,
    /// Hit pagination offset (`0`-based).
    #[arg(long, default_value_t = 0)]
    offset: usize,
    /// Maximum aggregation buckets returned (`1..=1000`).
    #[arg(long, default_value_t = 20)]
    top_k: usize,
    /// Maximum concurrent storage requests (`1..=256`, default `16`).
    #[arg(long, default_value_t = 16)]
    max_concurrent_requests: usize,
    /// Fixed memory budget for concurrent file reads/scans (e.g. `128MiB`).
    #[arg(long, default_value = "128MiB")]
    memory_budget: String,
    /// Optional local disk cache directory for cached object byte ranges (off when empty).
    #[arg(long, default_value = "")]
    cache_dir: String,
    /// Maximum disk usage for `--cache-dir` (e.g. `1GiB`).
    #[arg(long, default_value = "1GiB")]
    cache_max_bytes: String,
    /// Emit machine-readable JSON instead of tabular text.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Start the Hallow OTLP firewall server.
    Run {
        /// The settings file. Without it, the one that the console saves in the folder for the state
        /// of Hallow (`/var/lib/hallow` or `~/.local/state/hallow`), or else the text in the
        /// variable `HALLOW_CONFIG`.
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Runtime resource profile (`default` or `edge` for ultra-low-RAM DaemonSet/agent mode).
        #[arg(long, default_value = "default")]
        profile: String,
    },
    /// Start the Hallow Fleet Control Plane Leader & Web Console server.
    Leader(Box<LeaderCliArgs>),
    /// Run the pure-Rust Kubernetes CRD Operator reconciling `hallow.io/v1alpha1` resources to a Leader.
    Operator(Box<OperatorCliArgs>),
    /// Parse and strictly validate a TOML configuration file, then exit.
    Validate {
        /// Path to TOML configuration file to validate.
        #[arg(short, long)]
        config: PathBuf,
    },
    /// Run declarative pipeline, PII, lookup, and destination routing unit tests against a `hallow.toml`.
    Test {
        /// Path to `hallow.toml` configuration under test.
        #[arg(short, long)]
        config: PathBuf,
        /// Path to declarative TOML test suite file (`[[tests]]`).
        #[arg(short = 't', long = "tests")]
        tests: PathBuf,
        /// Emit machine-readable JSON report instead of human-readable text.
        #[arg(long)]
        json: bool,
    },
    /// Run preflight host, cgroup memory, storage, `io_uring`, TLS, and secret diagnostics.
    Doctor {
        /// Optional TOML configuration file to inspect (uses defaults if omitted).
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Emit machine-readable JSON instead of human-readable text.
        #[arg(long)]
        json: bool,
    },
    /// Convert the settings of Vector, the `OpenTelemetry` Collector, Fluent Bit or Cribl Stream into a validated `hallow.toml`.
    Migrate {
        /// Source format (`vector`, `otel`, `fluent-bit`, or `cribl`).
        #[arg(long)]
        from: String,
        /// The settings: one file, several files, or a folder.
        #[arg(required = true)]
        input: Vec<PathBuf>,
        /// Optional output file path (writes generated TOML to stdout if omitted).
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Emit machine-readable migration summary JSON to stdout (requires `-o` or writes summary only).
        #[arg(long)]
        json: bool,
    },
    /// Search and aggregate archived Zstd Parquet/NDJSON telemetry directly in cold storage.
    Search(Box<SearchCliArgs>),
    /// Stream and filter archived Parquet/NDJSON telemetry from cold storage into a live destination.
    Replay(Box<ReplayCliArgs>),
    /// Print the licenses of the open source definitions that are in this program.
    Licenses,
    /// Print Hallow version information.
    Version,
}

fn run_replay_cli<W: Write, E: Write>(
    args: ReplayCliArgs,
    stdout: &mut W,
    stderr: &mut E,
) -> ExitCode {
    let Some(kind) = replay::parse_destination_kind(&args.target_kind) else {
        let _ = writeln!(stderr, "unsupported --target-kind '{}'", args.target_kind);
        return ExitCode::from(2);
    };
    let req = replay::ReplayRequest {
        source: args.source,
        region: args.source_region,
        endpoint: args.source_endpoint,
        allow_http: true,
        signal: args.signal,
        from_ns: args.from_ns,
        to_ns: args.to_ns,
        service: args.service,
        trace_id_hex: args.trace_id,
        min_severity: args.min_severity,
        body_regex: args.regex,
        max_events_per_sec: args.rate_limit,
        batch_size: args.batch_size,
        target: destinations::DestinationConfig {
            name: "cli_replay".to_owned(),
            kind,
            endpoint: args.target_endpoint,
            token: args.token,
            username: args.username,
            index: args.index,
            table: args.table,
            database: args.database,
            topic: args.topic,
            ..Default::default()
        },
    };
    let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    else {
        let _ = writeln!(stderr, "failed to initialize async runtime");
        return ExitCode::FAILURE;
    };
    match rt.block_on(replay::execute_replay(&req)) {
        Ok(report) => {
            if writeln!(stdout, "{}", report.to_json()).is_err() {
                return ExitCode::FAILURE;
            }
            if report.failures == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(err) => {
            let _ = writeln!(stderr, "replay error: {err}");
            ExitCode::from(2)
        }
    }
}

#[cfg(not(feature = "enterprise"))]
fn run_leader_cli<W: Write, E: Write>(
    _args: LeaderCliArgs,
    _stdout: &mut W,
    stderr: &mut E,
) -> ExitCode {
    let _ = writeln!(
        stderr,
        "this build has no leader: build Hallow with --features enterprise"
    );
    ExitCode::from(2)
}

#[cfg(feature = "enterprise")]
fn sign_in_link_via_http(
    cfg: &enterprise::fleet::LeaderConfig,
    leader_url: &str,
    token: &str,
    name: &str,
) -> Result<String, (String, ExitCode)> {
    use bytes::Bytes;
    use http::header::{AUTHORIZATION, CONTENT_TYPE};
    use http::{Method, Request};
    use http_body_util::{BodyExt, Full};

    let client = tls::build_http_client(&cfg.tls, false).map_err(|err| {
        (
            format!("cannot build HTTP client: {err}"),
            ExitCode::FAILURE,
        )
    })?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| {
            (
                "failed to initialize async runtime".to_owned(),
                ExitCode::FAILURE,
            )
        })?;
    let endpoint = format!("{}/api/v1/users/link", leader_url.trim_end_matches('/'));
    let body = serde_json::json!({ "name": name }).to_string();
    let req = Request::builder()
        .method(Method::POST)
        .uri(&endpoint)
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))
        .map_err(|err| {
            (
                format!("bad --url '{leader_url}': {err}"),
                ExitCode::from(2),
            )
        })?;
    rt.block_on(async {
        let fail = |msg| (msg, ExitCode::FAILURE);
        let resp = client
            .request(req)
            .await
            .map_err(|e| fail(format!("cannot reach leader at {leader_url}: {e}")))?;
        let status = resp.status();
        let raw = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| fail(format!("failed reading leader response: {e}")))?
            .to_bytes();
        let parsed: serde_json::Value = serde_json::from_slice(&raw).unwrap_or_default();
        if status.is_success()
            && let Some(link) = parsed["link"].as_str()
        {
            Ok(link.to_owned())
        } else {
            let msg = parsed["error"]
                .as_str()
                .map_or_else(|| format!("HTTP {}", status.as_u16()), str::to_owned);
            Err((msg, ExitCode::FAILURE))
        }
    })
}

#[cfg(feature = "enterprise")]
fn sign_in_link_from_storage(
    cfg: &enterprise::fleet::LeaderConfig,
    name: &str,
) -> Result<String, (String, ExitCode)> {
    let key = if cfg.ha.enabled {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| {
                (
                    "failed to initialize async runtime".to_owned(),
                    ExitCode::FAILURE,
                )
            })?;
        let ha =
            enterprise::ha::HaCoordinator::new(&cfg.ha).map_err(|err| (err, ExitCode::from(2)))?;
        let local_path = cfg
            .data_dir
            .as_ref()
            .map(|d| d.join(enterprise::fleet::ACCOUNTS_FILE));
        rt.block_on(async {
            let accounts = enterprise::accounts::Accounts::open(local_path)?;
            if let Some(raw) = ha.load_state(enterprise::fleet::ACCOUNTS_FILE).await? {
                accounts.replace(&raw)?;
            }
            let key = accounts.add_sign_in_link(name, 24)?;
            ha.save_state_from_outside(enterprise::fleet::ACCOUNTS_FILE, accounts.to_json()?)
                .await?;
            Ok(key)
        })
        .map_err(|err: String| (err, ExitCode::FAILURE))?
    } else {
        let Some(ref dir) = cfg.data_dir else {
            return Err((
                "pass --data-dir or --config (or --url with --admin-token)".to_owned(),
                ExitCode::from(2),
            ));
        };
        let path = dir.join(enterprise::fleet::ACCOUNTS_FILE);
        let accounts = enterprise::accounts::Accounts::open(Some(path))
            .map_err(|err| (err, ExitCode::FAILURE))?;
        accounts
            .add_sign_in_link(name, 24)
            .map_err(|err| (err, ExitCode::FAILURE))?
    };
    Ok(format!("{}/#/start/{key}", cfg.console_url()))
}

#[cfg(feature = "enterprise")]
fn run_sign_in_link_cli<W: Write, E: Write>(
    name: &str,
    url: Option<&str>,
    args: &LeaderCliArgs,
    stdout: &mut W,
    stderr: &mut E,
) -> ExitCode {
    let mut cfg = match args.config {
        Some(ref path) => match enterprise::fleet::LeaderConfig::from_file(path) {
            Ok(c) => c,
            Err(err) => {
                let _ = writeln!(stderr, "{err}");
                return ExitCode::from(2);
            }
        },
        None => enterprise::fleet::LeaderConfig::default(),
    };
    if let Some(bind) = args.bind {
        cfg.bind_addr = bind;
    }
    if let Some(ref dir) = args.data_dir {
        cfg.data_dir = Some(dir.clone());
    }
    if let Some(ref store_uri) = args.ha_store_uri {
        cfg.ha.enabled = true;
        cfg.ha.store_uri.clone_from(store_uri);
    }

    let made = if let Some(leader_url) = url {
        let Some(ref token) = args.admin_token else {
            let _ = writeln!(
                stderr,
                "pass --admin-token (or set HALLOW_LEADER_ADMIN_TOKEN) when using --url"
            );
            return ExitCode::from(2);
        };
        sign_in_link_via_http(&cfg, leader_url, token, name)
    } else {
        sign_in_link_from_storage(&cfg, name)
    };
    match made {
        Ok(link) => {
            if writeln!(stdout, "Open {link} to begin. It works once, for 24 hours.").is_err() {
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err((err, code)) => {
            let _ = writeln!(stderr, "{err}");
            code
        }
    }
}

#[cfg(feature = "enterprise")]
fn run_leader_cli<W: Write, E: Write>(
    args: LeaderCliArgs,
    stdout: &mut W,
    stderr: &mut E,
) -> ExitCode {
    if let Some(LeaderAction::SignInLink { ref name, ref url }) = args.action {
        return run_sign_in_link_cli(name, url.as_deref(), &args, stdout, stderr);
    }
    let mut cfg = match args.config {
        Some(ref path) => match enterprise::fleet::LeaderConfig::from_file(path) {
            Ok(c) => c,
            Err(err) => {
                let _ = writeln!(stderr, "{err}");
                return ExitCode::from(2);
            }
        },
        None => enterprise::fleet::LeaderConfig::default(),
    };
    if let Some(bind) = args.bind {
        cfg.bind_addr = bind;
    }
    if let Some(dir) = args.data_dir {
        cfg.data_dir = Some(dir);
    }
    if let Some(secret) = args.signing_secret {
        cfg.signing_secret = secret;
    }
    if let Some(tok) = args.admin_token {
        cfg.auth.tokens.push(enterprise::auth::TokenRule {
            subject: "bootstrap-admin".to_owned(),
            token: tok,
            role: enterprise::auth::Role::Admin,
            groups: vec!["*".to_owned()],
            ..Default::default()
        });
    }
    if let Some(key) = args.machine_key {
        cfg.auth.tokens.push(enterprise::auth::TokenRule {
            subject: "machines".to_owned(),
            token: key,
            role: enterprise::auth::Role::Machine,
            ..Default::default()
        });
    }
    cfg.reset_admin = args.reset_admin;
    cfg.auth.open |= args.no_sign_in;
    if let Some(store_uri) = args.ha_store_uri {
        cfg.ha.enabled = true;
        cfg.ha.store_uri = store_uri;
    }
    if let Some(node_id) = args.ha_node_id {
        cfg.ha.node_id = node_id;
    }
    if let Some(adv_url) = args.ha_advertise_url {
        cfg.ha.advertise_url = adv_url;
    }
    let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    else {
        let _ = writeln!(stderr, "failed to initialize async runtime");
        return ExitCode::FAILURE;
    };
    match rt.block_on(enterprise::fleet::run_leader_until_signal(
        cfg,
        args.config.as_deref(),
        stdout,
    )) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let _ = writeln!(stderr, "leader error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run_operator_cli<W: Write, E: Write>(
    args: OperatorCliArgs,
    stdout: &mut W,
    stderr: &mut E,
) -> ExitCode {
    let mut cfg = control::operator::OperatorConfig::default();
    if let Some(api_url) = args.api_url {
        cfg.api_url = api_url;
    }
    cfg.namespace = args.namespace;
    cfg.leader_url = args.leader_url;
    cfg.default_group = args.default_group;
    cfg.poll_interval = std::time::Duration::from_millis(args.poll_interval_ms);
    if let Some(tok) = args.leader_token {
        let trimmed = tok.trim();
        if !trimmed.is_empty() && trimmed != "$(HALLOW_LEADER_TOKEN)" {
            cfg.leader_token = Some(trimmed.to_owned());
        }
    }
    if let Some(tok) = args.k8s_token {
        let trimmed = tok.trim();
        if !trimmed.is_empty() {
            cfg.k8s_token = Some(trimmed.to_owned());
        }
    }
    if let Some(sa_path) = args.sa_token_path {
        cfg.sa_token_path = sa_path;
    }
    if let Some(ca_path) = args.ca_cert_path {
        cfg.ca_cert_path = Some(ca_path);
    }

    let mut operator = match control::operator::HallowOperator::new(cfg) {
        Ok(op) => op,
        Err(err) => {
            let _ = writeln!(stderr, "operator config error: {err}");
            return ExitCode::from(2);
        }
    };
    let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    else {
        let _ = writeln!(stderr, "failed to initialize async runtime");
        return ExitCode::FAILURE;
    };

    if args.once {
        return match rt.block_on(operator.reconcile_once()) {
            Ok(summary) => {
                if writeln!(stdout, "{}", summary.to_json()).is_err() {
                    return ExitCode::FAILURE;
                }
                if summary.errors == 0 {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                }
            }
            Err(err) => {
                let _ = writeln!(stderr, "operator reconcile error: {err}");
                ExitCode::FAILURE
            }
        };
    }

    let _ = writeln!(
        stdout,
        "hallow operator {} watching {} -> {} (group={})",
        VERSION,
        operator.config().api_url,
        operator.config().leader_url,
        operator.config().default_group
    );
    let _ = stdout.flush();

    rt.block_on(async move {
        let (tx, rx) = tokio::sync::watch::channel(false);
        #[cfg(unix)]
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        let op_task = tokio::spawn(async move {
            operator.run(rx).await;
        });

        #[cfg(unix)]
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            () = async {
                if let Some(ref mut s) = sigterm {
                    let _ = s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
        #[cfg(not(unix))]
        stop::told_to_stop().await;

        let _ = tx.send(true);
        let _ = op_task.await;
    });
    ExitCode::SUCCESS
}

fn run_doctor_cli<W: Write, E: Write>(
    config: Option<&PathBuf>,
    json: bool,
    stdout: &mut W,
    stderr: &mut E,
) -> ExitCode {
    let cfg = match config {
        Some(path) => match std::fs::read_to_string(path) {
            Ok(raw) => match toml::from_str::<HallowConfig>(&raw) {
                Ok(c) => c,
                Err(err) => {
                    let _ = writeln!(stderr, "invalid config TOML: {err}");
                    return ExitCode::from(2);
                }
            },
            Err(err) => {
                let _ = writeln!(stderr, "failed to read config '{}': {err}", path.display());
                return ExitCode::from(2);
            }
        },
        None => HallowConfig::default(),
    };
    let env = doctor::HostEnvironment::detect();
    let report = doctor::run_doctor_full(&cfg, Some(&cfg.io_uring), &env);
    let rendered = if json {
        report.to_json()
    } else {
        report.render_text()
    };
    if writeln!(stdout, "{rendered}").is_err() {
        return ExitCode::FAILURE;
    }
    if report.has_failures() {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn run_search_cli<W: Write, E: Write>(
    args: SearchCliArgs,
    stdout: &mut W,
    stderr: &mut E,
) -> ExitCode {
    let req = search::SearchRequest {
        source: args.source,
        region: args.region,
        endpoint: args.endpoint,
        allow_http: args.allow_http,
        signal: args.signal,
        from_ns: args.from_ns,
        to_ns: args.to_ns,
        service: args.service,
        trace_id_hex: args.trace_id,
        min_severity: args.min_severity,
        body_regex: args.regex,
        word: args.word,
        limit: args.limit,
        offset: args.offset,
        group_by: args.group_by,
        query: args.query,
        top_k: args.top_k,
        ..Default::default()
    };
    let memory_budget = match config::ByteSize::parse(&args.memory_budget) {
        Ok(b) => b,
        Err(err) => {
            let _ = writeln!(stderr, "invalid --memory-budget: {err}");
            return ExitCode::from(2);
        }
    };
    let cache_max_bytes = match config::ByteSize::parse(&args.cache_max_bytes) {
        Ok(b) => b,
        Err(err) => {
            let _ = writeln!(stderr, "invalid --cache-max-bytes: {err}");
            return ExitCode::from(2);
        }
    };
    let search_cfg = config::SearchConfig {
        max_concurrent_requests: args.max_concurrent_requests.clamp(1, 256),
        memory_budget,
        cache_dir: args.cache_dir,
        cache_max_bytes,
    };
    let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    else {
        let _ = writeln!(stderr, "failed to initialize async runtime");
        return ExitCode::FAILURE;
    };
    match rt.block_on(search::execute_search_with_config(&req, &search_cfg, None)) {
        Ok(report) => {
            let rendered = if args.json {
                report.to_json()
            } else {
                report.to_table()
            };
            if writeln!(stdout, "{rendered}").is_err() {
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            let _ = writeln!(stderr, "search error: {err}");
            ExitCode::from(2)
        }
    }
}

fn run_test_cli<W: Write, E: Write>(
    config: &std::path::Path,
    tests: &std::path::Path,
    json: bool,
    stdout: &mut W,
    stderr: &mut E,
) -> ExitCode {
    let cfg = match HallowConfig::from_file(config) {
        Ok(c) => c,
        Err(err) => {
            let _ = writeln!(stderr, "invalid config '{}': {err}", config.display());
            return ExitCode::from(2);
        }
    };
    let suite_raw = match std::fs::read_to_string(tests) {
        Ok(s) => s,
        Err(err) => {
            let _ = writeln!(stderr, "failed to read tests '{}': {err}", tests.display());
            return ExitCode::from(2);
        }
    };
    let report = match pipeline_test::run_pipeline_tests(&cfg, &suite_raw) {
        Ok(r) => r,
        Err(err) => {
            let _ = writeln!(stderr, "test suite error: {err}");
            return ExitCode::from(2);
        }
    };
    let rendered = if json {
        report.to_json()
    } else {
        report.to_text()
    };
    if writeln!(stdout, "{rendered}").is_err() {
        return ExitCode::FAILURE;
    }
    if report.all_passed() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn run_migrate_cli<W: Write, E: Write>(
    from: &str,
    input: &[PathBuf],
    output: Option<&PathBuf>,
    json: bool,
    stdout: &mut W,
    stderr: &mut E,
) -> ExitCode {
    let Some(source) = migrate::MigrateSource::parse(from) else {
        let _ = writeln!(
            stderr,
            "unsupported --from '{from}' (expected vector, otel, fluent-bit, or cribl)"
        );
        return ExitCode::from(2);
    };
    let files = match migrate::read_files(source, input) {
        Ok(files) => files,
        Err(err) => {
            let _ = writeln!(stderr, "{err}");
            return ExitCode::from(2);
        }
    };
    let report = match migrate::migrate_files(source, &files) {
        Ok(r) => r,
        Err(err) => {
            let _ = writeln!(stderr, "migration failed: {err}");
            return ExitCode::from(2);
        }
    };
    if let Some(out_path) = output {
        // (it can have a value of a variable in it, such as a token)
        if let Err(err) = control::secrets::save_private(out_path, report.toml.as_bytes()) {
            let _ = writeln!(stderr, "failed to write '{}': {err}", out_path.display());
            return ExitCode::FAILURE;
        }
        let msg = if json {
            report.to_summary_json()
        } else {
            format!(
                "migrated {} config to '{}' (sources={}, destinations={}, transforms={}, warnings={})",
                source.as_str(),
                out_path.display(),
                report.mapped_sources,
                report.mapped_destinations,
                report.mapped_transforms,
                report.warnings.len()
            )
        };
        if writeln!(stdout, "{msg}").is_err() {
            return ExitCode::FAILURE;
        }
    } else if json {
        if writeln!(stdout, "{}", report.to_summary_json()).is_err() {
            return ExitCode::FAILURE;
        }
    } else if write!(stdout, "{}", report.toml).is_err() {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

/// Minimal CLI entrypoint invoked by `main` and testable end-to-end.
#[allow(clippy::too_many_lines)]
pub fn run<I, W, E>(args: I, stdout: &mut W, stderr: &mut E) -> ExitCode
where
    I: IntoIterator<Item = OsString>,
    W: Write,
    E: Write,
{
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(err) => {
            if err.use_stderr() {
                let _ = write!(stderr, "{err}");
                return ExitCode::from(2);
            }
            if write!(stdout, "{err}").is_err() {
                return ExitCode::FAILURE;
            }
            return ExitCode::SUCCESS;
        }
    };

    match cli.command {
        Command::Version => {
            if writeln!(stdout, "{}", version_banner()).is_err() {
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Command::Licenses => {
            let notices = include_str!("../THIRD_PARTY_NOTICES.md");
            if stdout.write_all(notices.as_bytes()).is_err() {
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Command::Validate { config } => match HallowConfig::from_file(&config) {
            Ok(cfg) => {
                if writeln!(
                    stdout,
                    "config OK (grpc={}, http={}, max_trace_mem={}B)",
                    cfg.ingress.grpc_addr,
                    cfg.ingress.http_addr,
                    cfg.arena.max_trace_mem.as_u64()
                )
                .is_err()
                {
                    return ExitCode::FAILURE;
                }
                for warning in cfg.warnings() {
                    let _ = writeln!(stderr, "warning: {warning}");
                }
                ExitCode::SUCCESS
            }
            Err(err) => {
                let _ = writeln!(stderr, "{err}");
                ExitCode::from(2)
            }
        },
        Command::Test {
            config,
            tests,
            json,
        } => run_test_cli(&config, &tests, json, stdout, stderr),
        Command::Doctor { config, json } => run_doctor_cli(config.as_ref(), json, stdout, stderr),
        Command::Migrate {
            from,
            input,
            output,
            json,
        } => run_migrate_cli(&from, &input, output.as_ref(), json, stdout, stderr),
        Command::Search(args) => run_search_cli(*args, stdout, stderr),
        Command::Replay(args) => run_replay_cli(*args, stdout, stderr),
        Command::Leader(args) => run_leader_cli(*args, stdout, stderr),
        Command::Operator(args) => run_operator_cli(*args, stdout, stderr),
        Command::Run { config, profile } => match run_server(config, &profile, stdout) {
            Ok(()) => ExitCode::SUCCESS,
            Err((error, code)) => {
                let _ = writeln!(stderr, "{error}");
                control::upgrade::stopped(&error);
                code
            }
        },
    }
}

/// The settings in `HALLOW_CONFIG`, for places where a file is hard to give: next to an app in a pod, on
/// Amazon ECS or on Google Cloud Run.
fn settings_of_env() -> Result<HallowConfig, config::ConfigError> {
    match std::env::var("HALLOW_CONFIG") {
        Ok(raw) => HallowConfig::with_secrets(&raw, &SecretsConfig::default()),
        Err(_) => Ok(HallowConfig::default()),
    }
}

fn run_server<W: Write>(
    config: Option<PathBuf>,
    profile: &str,
    stdout: &mut W,
) -> Result<(), (String, ExitCode)> {
    let is_edge = match profile.trim().to_ascii_lowercase().as_str() {
        "" | "default" => false,
        "edge" => true,
        other => {
            let error = format!("unsupported --profile '{other}' (expected 'default' or 'edge')");
            return Err((error, ExitCode::from(2)));
        }
    };
    let is_own = config.is_none();
    let config = config.unwrap_or_else(config::own_settings);
    let loaded = match std::fs::read_to_string(&config) {
        // Nobody has saved settings in the console yet.
        Err(e) if is_own && e.kind() == std::io::ErrorKind::NotFound => settings_of_env(),
        text => text
            .map_err(|e| config::ConfigError::Io {
                path: config.display().to_string(),
                message: e.to_string(),
            })
            .and_then(|raw| HallowConfig::with_secrets(&raw, &SecretsConfig::default())),
    };
    let cfg = loaded
        .and_then(|mut cfg| {
            if is_edge {
                cfg.apply_edge_profile();
            }
            cfg.validate().map(|()| cfg)
        })
        .map_err(|e| (e.to_string(), ExitCode::from(2)))?;
    let mut rt_builder = tokio::runtime::Builder::new_multi_thread();
    rt_builder.enable_all();
    if is_edge {
        // Keep Tokio thread pool + mimalloc thread-local segments lean in edge mode (<35 MiB RSS).
        rt_builder.worker_threads(2);
    }
    let failed = |what: &str, e: std::io::Error| (format!("{what}: {e}"), ExitCode::FAILURE);
    let rt = rt_builder
        .build()
        .map_err(|e| failed("failed to initialize async runtime", e))?;
    rt.block_on(server::run_until_signal_with_path(
        cfg,
        Some(config),
        stdout,
    ))
    .map_err(|e| failed("server error", e))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io;

    struct FailingWriter;

    impl Write for FailingWriter {
        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn os_args(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn version_subcommand_and_flag_succeed() {
        for args in [&["hallow", "version"][..], &["hallow", "--version"]] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            assert_eq!(run(os_args(args), &mut out, &mut err), ExitCode::SUCCESS);
            assert!(String::from_utf8(out).unwrap().contains(VERSION));
            assert!(err.is_empty());
        }
    }

    #[test]
    fn help_succeeds_and_unknown_command_exits_2() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(os_args(&["hallow", "--help"]), &mut out, &mut err),
            ExitCode::SUCCESS
        );
        assert!(String::from_utf8(out).unwrap().contains("validate"));

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(os_args(&["hallow", "bogus"]), &mut out, &mut err),
            ExitCode::from(2)
        );
        assert!(out.is_empty());
        assert!(!err.is_empty());
    }

    #[test]
    fn validate_and_run_reject_invalid_configs() {
        let dir = std::env::temp_dir();
        let valid_path = dir.join(format!("hallow-valid-{}.toml", std::process::id()));
        let bad_path = dir.join(format!("hallow-bad-{}.toml", std::process::id()));
        fs::write(&valid_path, "[arena]\nmax_trace_mem = \"64MiB\"\n").unwrap();
        fs::write(&bad_path, "[arena]\nmax_trace_mem = \"1MiB\"\n").unwrap();

        let valid_str = valid_path.to_str().unwrap();
        let bad_str = bad_path.to_str().unwrap();

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                os_args(&["hallow", "validate", "-c", valid_str]),
                &mut out,
                &mut err
            ),
            ExitCode::SUCCESS
        );
        assert!(String::from_utf8(out).unwrap().contains("config OK"));

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                os_args(&["hallow", "validate", "-c", bad_str]),
                &mut out,
                &mut err
            ),
            ExitCode::from(2)
        );
        assert!(String::from_utf8(err).unwrap().contains("max_trace_mem"));

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                os_args(&["hallow", "run", "-c", bad_str]),
                &mut out,
                &mut err
            ),
            ExitCode::from(2)
        );

        let _ = fs::remove_file(&valid_path);
        let _ = fs::remove_file(&bad_path);
    }

    #[test]
    fn doctor_cli_runs_text_and_json_and_flags_invalid_configs() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(os_args(&["hallow", "doctor"]), &mut out, &mut err),
            ExitCode::SUCCESS
        );
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("config_validation"));
        assert!(text.contains("memory_sizing"));

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(os_args(&["hallow", "doctor", "--json"]), &mut out, &mut err),
            ExitCode::SUCCESS
        );
        let json = String::from_utf8(out).unwrap();
        assert!(json.contains("\"checks\":["));
        assert!(json.contains("\"fail\":0"));

        let dir = std::env::temp_dir();
        let bad_path = dir.join(format!("hallow-doc-bad-{}.toml", std::process::id()));
        fs::write(&bad_path, "[arena]\nmax_trace_mem = \"1MiB\"\n").unwrap();
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                os_args(&[
                    "hallow",
                    "doctor",
                    "-c",
                    bad_path.to_str().unwrap(),
                    "--json"
                ]),
                &mut out,
                &mut err
            ),
            ExitCode::FAILURE
        );
        assert!(
            String::from_utf8(out)
                .unwrap()
                .contains("\"status\":\"fail\"")
        );
        let _ = fs::remove_file(&bad_path);

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                os_args(&["hallow", "doctor", "-c", "/nonexistent/hallow-doctor.toml"]),
                &mut out,
                &mut err
            ),
            ExitCode::from(2)
        );
        assert!(
            String::from_utf8(err)
                .unwrap()
                .contains("failed to read config")
        );
    }

    #[test]
    fn migrate_cli_converts_vector_config_and_handles_errors() {
        let dir = std::env::temp_dir().join(format!("hallow-cli-migrate-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let in_path = dir.join("vector.toml");
        let out_path = dir.join("hallow.toml");
        fs::write(
            &in_path,
            "[sources.sys]\ntype = \"syslog\"\naddress = \"0.0.0.0:5140\"\nmode = \"tcp\"\n[sinks.ch]\ntype = \"clickhouse\"\nendpoint = \"http://127.0.0.1:8123\"\ndatabase = \"default\"\ntable = \"logs\"\n",
        )
        .unwrap();

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                os_args(&[
                    "hallow",
                    "migrate",
                    "--from",
                    "vector",
                    in_path.to_str().unwrap(),
                    "-o",
                    out_path.to_str().unwrap(),
                    "--json"
                ]),
                &mut out,
                &mut err
            ),
            ExitCode::SUCCESS
        );
        assert!(
            String::from_utf8(out)
                .unwrap()
                .contains("\"mapped_destinations\":1")
        );
        let generated = fs::read_to_string(&out_path).unwrap();
        assert!(HallowConfig::from_toml_str(&generated).is_ok());

        // Stdout mode (no -o)
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                os_args(&[
                    "hallow",
                    "migrate",
                    "--from",
                    "vector",
                    in_path.to_str().unwrap()
                ]),
                &mut out,
                &mut err
            ),
            ExitCode::SUCCESS
        );
        assert!(HallowConfig::from_toml_str(&String::from_utf8(out).unwrap()).is_ok());

        // Bad --from
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                os_args(&[
                    "hallow",
                    "migrate",
                    "--from",
                    "unknown",
                    in_path.to_str().unwrap()
                ]),
                &mut out,
                &mut err
            ),
            ExitCode::from(2)
        );
        assert!(
            String::from_utf8(err)
                .unwrap()
                .contains("unsupported --from")
        );

        // Missing input file
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                os_args(&[
                    "hallow",
                    "migrate",
                    "--from",
                    "otel",
                    "/nonexistent/otel.yaml"
                ]),
                &mut out,
                &mut err
            ),
            ExitCode::from(2)
        );
        assert!(String::from_utf8(err).unwrap().contains("failed to read"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn replay_cli_rejects_bad_kind_and_runs_empty_source() {
        let dir = std::env::temp_dir().join(format!("hallow-cli-replay-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let uri = format!("file://{}", dir.display());

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                os_args(&[
                    "hallow",
                    "replay",
                    "--source",
                    &uri,
                    "--target-kind",
                    "bogus",
                    "--target-endpoint",
                    "http://127.0.0.1:1"
                ]),
                &mut out,
                &mut err
            ),
            ExitCode::from(2)
        );
        assert!(String::from_utf8(err).unwrap().contains("unsupported"));

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                os_args(&[
                    "hallow",
                    "replay",
                    "--source",
                    &uri,
                    "--target-kind",
                    "clickhouse",
                    "--target-endpoint",
                    "http://127.0.0.1:8123",
                    "--username",
                    "default"
                ]),
                &mut out,
                &mut err
            ),
            ExitCode::SUCCESS
        );
        assert!(
            String::from_utf8(out)
                .unwrap()
                .contains("\"rows_replayed\":0")
        );

        // Unsupported source scheme -> exit code 2
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                os_args(&[
                    "hallow",
                    "replay",
                    "--source",
                    "ftp://unsupported",
                    "--target-kind",
                    "clickhouse",
                    "--target-endpoint",
                    "http://127.0.0.1:8123",
                    "--username",
                    "default"
                ]),
                &mut out,
                &mut err
            ),
            ExitCode::from(2)
        );
        assert!(String::from_utf8(err).unwrap().contains("replay error"));

        // Corrupt parquet file -> non-zero failures -> ExitCode::FAILURE
        fs::write(dir.join("broken.parquet"), b"not-parquet").unwrap();
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                os_args(&[
                    "hallow",
                    "replay",
                    "--source",
                    &uri,
                    "--target-kind",
                    "clickhouse",
                    "--target-endpoint",
                    "http://127.0.0.1:8123",
                    "--username",
                    "default"
                ]),
                &mut out,
                &mut err
            ),
            ExitCode::FAILURE
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "enterprise")]
    #[test]
    fn leader_cli_rejects_missing_or_invalid_config() {
        let dir = std::env::temp_dir().join(format!("hallow-cli-leader-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let bad_path = dir.join("bad-leader.toml");
        fs::write(&bad_path, "bind_addr = \"not-an-addr\"\n").unwrap();

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                os_args(&["hallow", "leader", "--config", bad_path.to_str().unwrap()]),
                &mut out,
                &mut err
            ),
            ExitCode::from(2)
        );
        assert!(
            String::from_utf8(err)
                .unwrap()
                .contains("invalid leader config")
        );

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                os_args(&["hallow", "leader", "--config", "/nonexistent/leader.toml"]),
                &mut out,
                &mut err
            ),
            ExitCode::from(2)
        );
        assert!(
            String::from_utf8(err)
                .unwrap()
                .contains("failed reading leader config")
        );

        // Occupied port exercises full `run_leader_cli` flag parsing (--bind, --data-dir, --signing-secret, --admin-token)
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let busy_addr = listener.local_addr().unwrap().to_string();
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                os_args(&[
                    "hallow",
                    "leader",
                    "--bind",
                    &busy_addr,
                    "--data-dir",
                    dir.to_str().unwrap(),
                    "--signing-secret",
                    "test-secret",
                    "--admin-token",
                    "test-tok"
                ]),
                &mut out,
                &mut err
            ),
            ExitCode::FAILURE
        );
        assert!(String::from_utf8(err).unwrap().contains("leader error"));
        drop(listener);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn broken_stdout_returns_failure() {
        let dir = std::env::temp_dir();
        let valid_path = dir.join(format!("hallow-pipe-{}.toml", std::process::id()));
        fs::write(&valid_path, "").unwrap();
        let valid_str = valid_path.to_str().unwrap();

        let mut writer = FailingWriter;
        writer.flush().unwrap();
        let mut err = Vec::new();
        for args in [
            &["hallow", "--help"][..],
            &["hallow", "version"],
            &["hallow", "validate", "-c", valid_str],
        ] {
            assert_eq!(run(os_args(args), &mut writer, &mut err), ExitCode::FAILURE);
        }

        let _ = fs::remove_file(&valid_path);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn search_test_and_cribl_migrate_cli_end_to_end() {
        let dir = std::env::temp_dir().join(format!("hallow-cli-m22-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("cold/logs")).unwrap();
        fs::write(
            dir.join("cold/logs/events.ndjson"),
            "{\"timestamp_ns\":1700000000000000000,\"service_name\":\"checkout\",\"severity_number\":17,\"body\":\"db timeout\"}\n",
        )
        .unwrap();
        let cold_uri = format!("file://{}", dir.join("cold").display());

        // 1. hallow search (JSON + tabular + error path)
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                os_args(&[
                    "hallow",
                    "search",
                    "--source",
                    &cold_uri,
                    "--service",
                    "check*",
                    "--min-severity",
                    "17",
                    "--group-by",
                    "service",
                    "--json"
                ]),
                &mut out,
                &mut err
            ),
            ExitCode::SUCCESS
        );
        let search_json = String::from_utf8(out).unwrap();
        assert!(search_json.contains("\"rows_matched\":1"));
        assert!(search_json.contains("\"checkout\""));

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                os_args(&["hallow", "search", "--source", &cold_uri]),
                &mut out,
                &mut err
            ),
            ExitCode::SUCCESS
        );
        assert!(String::from_utf8(out).unwrap().contains("checkout"));

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                os_args(&["hallow", "search", "--source", "bogus://bad"]),
                &mut out,
                &mut err
            ),
            ExitCode::from(2)
        );
        assert!(String::from_utf8(err).unwrap().contains("search error"));

        // 2. hallow migrate --from cribl -> hallow test (passing & failing suites)
        let cribl_path = dir.join("cribl.yml");
        fs::write(
            &cribl_path,
            "id: sec_pipe\nconf:\n  functions:\n    - id: mask\n      conf:\n        rules:\n          - matchRegex: '/secret/'\n            replaceExpr: '\"[REDACTED]\"'\n",
        )
        .unwrap();
        let cfg_path = dir.join("hallow.toml");
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                os_args(&[
                    "hallow",
                    "migrate",
                    "--from",
                    "cribl",
                    cribl_path.to_str().unwrap(),
                    "-o",
                    cfg_path.to_str().unwrap(),
                    "--json"
                ]),
                &mut out,
                &mut err
            ),
            ExitCode::SUCCESS
        );
        assert!(
            String::from_utf8(out)
                .unwrap()
                .contains("\"mapped_transforms\":")
        );

        let pass_tests = dir.join("pass.toml");
        fs::write(
            &pass_tests,
            "[[tests]]\nname = \"mask_ok\"\n[tests.input]\nservice = \"auth\"\nseverity = \"ERROR\"\nbody = \"a secret of alice@example.com\"\n[tests.expect]\ndropped = false\nbody_contains = [\"a [REDACTED] of alice@example.com\"]\n",
        )
        .unwrap();
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                os_args(&[
                    "hallow",
                    "test",
                    "-c",
                    cfg_path.to_str().unwrap(),
                    "-t",
                    pass_tests.to_str().unwrap(),
                    "--json"
                ]),
                &mut out,
                &mut err
            ),
            ExitCode::SUCCESS
        );
        assert!(String::from_utf8(out).unwrap().contains("\"passed\":1"));

        let fail_tests = dir.join("fail.toml");
        fs::write(
            &fail_tests,
            "[[tests]]\nname = \"must_fail\"\n[tests.input]\nservice = \"auth\"\nbody = \"ok\"\n[tests.expect]\ndropped = true\n",
        )
        .unwrap();
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                os_args(&[
                    "hallow",
                    "test",
                    "-c",
                    cfg_path.to_str().unwrap(),
                    "-t",
                    fail_tests.to_str().unwrap()
                ]),
                &mut out,
                &mut err
            ),
            ExitCode::FAILURE
        );
        assert!(String::from_utf8(out).unwrap().contains("FAIL"));

        // Missing test suite / bad config
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                os_args(&[
                    "hallow",
                    "test",
                    "-c",
                    "/nonexistent/hallow.toml",
                    "-t",
                    pass_tests.to_str().unwrap()
                ]),
                &mut out,
                &mut err
            ),
            ExitCode::from(2)
        );
        assert_eq!(
            run(
                os_args(&[
                    "hallow",
                    "test",
                    "-c",
                    cfg_path.to_str().unwrap(),
                    "-t",
                    "/nonexistent/tests.toml"
                ]),
                &mut out,
                &mut err
            ),
            ExitCode::from(2)
        );

        assert_eq!(
            run(
                os_args(&["hallow", "run", "--profile", "unknown-profile"]),
                &mut out,
                &mut err
            ),
            ExitCode::from(2)
        );
        assert!(
            String::from_utf8(err)
                .unwrap()
                .contains("unsupported --profile")
        );

        // Operator CLI validation & --once error paths
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                os_args(&[
                    "hallow",
                    "operator",
                    "--api-url",
                    "not-a-url",
                    "--leader-url",
                    "http://127.0.0.1:9095",
                    "--once"
                ]),
                &mut out,
                &mut err
            ),
            ExitCode::from(2)
        );
        assert!(
            String::from_utf8(err)
                .unwrap()
                .contains("operator config error")
        );

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                os_args(&[
                    "hallow",
                    "operator",
                    "--api-url",
                    "http://127.0.0.1:1",
                    "--leader-url",
                    "http://127.0.0.1:1",
                    "--default-group",
                    "prod",
                    "--poll-interval-ms",
                    "1000",
                    "--namespace",
                    "observability",
                    "--leader-token",
                    "tok-123",
                    "--k8s-token",
                    "k8s-123",
                    "--once"
                ]),
                &mut out,
                &mut err
            ),
            ExitCode::FAILURE
        );
        assert!(
            String::from_utf8(err)
                .unwrap()
                .contains("operator reconcile error")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "enterprise")]
    #[test]
    fn a_running_leader_makes_the_sign_in_link() {
        use std::io::{Read, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let answers = [
            ("200 OK", r#"{"link":"https://hallow.example/#/start/abc"}"#),
            (
                "404 Not Found",
                r#"{"error":"there is no user with this name"}"#,
            ),
            ("500 Internal Server Error", "broken"),
        ];
        let leader = std::thread::spawn(move || {
            let mut asked = Vec::new();
            for (status, body) in answers {
                let (mut stream, _) = listener.accept().unwrap();
                let (mut request, mut part) = (Vec::new(), [0; 1024]);
                while !request.ends_with(br#"{"name":"ann"}"#) {
                    let read = stream.read(&mut part).unwrap();
                    assert!(read > 0, "the request ended early");
                    request.extend_from_slice(&part[..read]);
                }
                asked.push(String::from_utf8(request).unwrap().to_ascii_lowercase());
                let length = body.len();
                let head = format!("HTTP/1.1 {status}\r\nContent-Length: {length}");
                write!(stream, "{head}\r\nConnection: close\r\n\r\n{body}").unwrap();
            }
            asked
        });
        let ask = |url: &str| {
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let mut args = vec!["hallow", "leader", "sign-in-link", "--name", "ann"];
            args.extend(["--url", url, "--admin-token", "only-a-test"]);
            let code = run(os_args(&args), &mut out, &mut err);
            let said = String::from_utf8([out, err].concat()).unwrap();
            (code, said)
        };
        let (code, said) = ask(&format!("{url}/"));
        assert_eq!(code, ExitCode::SUCCESS, "{said}");
        assert!(
            said.contains("https://hallow.example/#/start/abc"),
            "{said}"
        );
        for wanted in ["there is no user with this name", "HTTP 500"] {
            let (code, said) = ask(&url);
            assert_eq!(code, ExitCode::FAILURE);
            assert!(said.contains(wanted), "{said}");
        }
        for request in leader.join().unwrap() {
            assert!(request.starts_with("post /api/v1/users/link http/1.1"));
            assert!(request.contains("authorization: bearer only-a-test"));
        }
        let (code, said) = ask(&url);
        assert_eq!(code, ExitCode::FAILURE);
        assert!(said.contains("cannot reach leader"), "{said}");
        assert_eq!(ask("http://not a url").0, ExitCode::from(2));
    }

    #[cfg(feature = "enterprise")]
    #[test]
    fn leader_sign_in_link_cli_creates_one_time_link_and_validates_args() {
        let dir = std::env::temp_dir().join(format!("hallow-cli-link-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let accounts_path = dir.join("accounts.json");
        let accounts = enterprise::accounts::Accounts::open(Some(accounts_path.clone())).unwrap();
        accounts.set_admin(Some("correct horse battery")).unwrap();

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                os_args(&[
                    "hallow",
                    "leader",
                    "sign-in-link",
                    "--name",
                    "admin",
                    "--data-dir",
                    dir.to_str().unwrap()
                ]),
                &mut out,
                &mut err
            ),
            ExitCode::SUCCESS
        );
        let printed = String::from_utf8(out).unwrap();
        assert!(
            printed.contains("Open http://localhost:9095/#/start/"),
            "{printed}"
        );
        assert!(
            printed.contains("It works once, for 24 hours."),
            "{printed}"
        );
        let key = printed
            .split("/#/start/")
            .nth(1)
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap();
        let reopened = enterprise::accounts::Accounts::open(Some(accounts_path)).unwrap();
        let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        assert_eq!(
            reopened.use_sign_in_link(key, ip),
            Ok(("admin".to_owned(), false))
        );
        assert_eq!(
            reopened.use_sign_in_link(key, ip),
            Err(enterprise::accounts::SignInError::Wrong)
        );

        // Missing --data-dir / --config exits 2; missing user fails; --url without token exits 2.
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                os_args(&["hallow", "leader", "sign-in-link", "--name", "admin"]),
                &mut out,
                &mut err
            ),
            ExitCode::from(2)
        );
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                os_args(&[
                    "hallow",
                    "leader",
                    "sign-in-link",
                    "--name",
                    "nobody",
                    "--data-dir",
                    dir.to_str().unwrap()
                ]),
                &mut out,
                &mut err
            ),
            ExitCode::FAILURE
        );
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                os_args(&[
                    "hallow",
                    "leader",
                    "sign-in-link",
                    "--name",
                    "admin",
                    "--url",
                    "http://127.0.0.1:1"
                ]),
                &mut out,
                &mut err
            ),
            ExitCode::from(2)
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
