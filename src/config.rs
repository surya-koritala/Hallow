//! Typed TOML configuration schema and strict trust-boundary validation.

use crate::control::secrets::{SecretsConfig, fill_in};
use serde::{Deserialize, Deserializer, de};
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;
const GIB: u64 = 1024 * MIB;

const MIN_REQUEST_BYTES: u64 = 64 * KIB;
const MAX_REQUEST_BYTES: u64 = 128 * MIB;
const MAX_DECOMPRESSED_BYTES: u64 = 256 * MIB;
const MAX_INGEST_QUEUE_BYTES: u64 = 512 * MIB;

const MIN_TRACE_MEM: u64 = 16 * MIB;
const MAX_TRACE_MEM: u64 = 64 * GIB;
const MIN_SINGLE_SPAN_BYTES: u64 = 4 * KIB;
const MAX_SINGLE_SPAN_BYTES: u64 = 4 * MIB;

/// Where this machine keeps what has to survive a restart, if the settings do not name a folder.
pub(crate) fn state_dir() -> PathBuf {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    let env = |name: &str| std::env::var(name).unwrap_or_default();
    DIR.get_or_init(|| find_state_dir(env, &usual_state_dir()))
        .clone()
}

#[cfg(not(windows))]
fn usual_state_dir() -> PathBuf {
    PathBuf::from("/var/lib/hallow")
}

/// Versions before 0.31.1 had their folder in the root of the drive.
#[cfg(windows)]
fn usual_state_dir() -> PathBuf {
    let old = Path::new("/var/lib/hallow");
    if old.is_dir() {
        old.to_owned()
    } else {
        program_data()
    }
}

/// Where the Windows service keeps everything.
#[cfg(windows)]
#[must_use]
pub fn program_data() -> PathBuf {
    let root = std::env::var_os("ProgramData").unwrap_or_else(|| "C:\\ProgramData".into());
    PathBuf::from(root).join("Hallow")
}

/// The settings that the console saves when nobody names a file.
pub(crate) fn own_settings() -> PathBuf {
    state_dir().join("hallow.toml")
}

/// systemd gives a service its own folder and says where. Who may not write to the `usual` one, like
/// a user who tries Hallow, gets one at home.
fn find_state_dir(env: impl Fn(&str) -> String, usual: &Path) -> PathBuf {
    let given = env("STATE_DIRECTORY");
    if let Some(dir) = given.split(':').next().filter(|dir| !dir.is_empty()) {
        return PathBuf::from(dir);
    }
    if can_write_to(usual) {
        return usual.to_owned();
    }
    let (state, home) = (env("XDG_STATE_HOME"), env("HOME"));
    let own = if state.is_empty() {
        Path::new(&home).join(".local/state/hallow")
    } else {
        Path::new(&state).join("hallow")
    };
    if own.is_absolute() && can_write_to(&own) {
        own
    } else {
        usual.to_owned()
    }
}

/// Whether `dir` is a folder with write access, or can be made.
#[cfg(unix)]
pub(crate) fn can_write_to(dir: &Path) -> bool {
    use rustix::fs::{Access, access};
    let there = dir.ancestors().find(|dir| dir.exists());
    there.is_some_and(|dir| access(dir, Access::WRITE_OK | Access::EXEC_OK).is_ok())
}

#[cfg(not(unix))]
pub(crate) const fn can_write_to(_dir: &Path) -> bool {
    true
}

/// Structured configuration loading and validation errors.
#[derive(Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// Failed reading the TOML file from disk.
    Io { path: String, message: String },
    /// Failed parsing TOML syntax or schema (including unknown fields).
    Parse(String),
    /// A secret that the settings refer to cannot be read.
    Secret(String),
    /// One or more semantic/safety invariants failed validation.
    Validation(Vec<String>),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, message } => write!(f, "failed to read config '{path}': {message}"),
            Self::Parse(msg) => write!(f, "invalid config TOML: {msg}"),
            Self::Secret(msg) => f.write_str(msg),
            Self::Validation(errs) => {
                writeln!(
                    f,
                    "configuration validation failed ({} error(s)):",
                    errs.len()
                )?;
                for err in errs {
                    writeln!(f, "  - {err}")?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for ConfigError {}

/// The number at the start of `text`, and its unit.
fn split_number(text: &str) -> (&str, &str) {
    let is_number = |c: char| c.is_ascii_digit() || c == '.';
    text.split_at(text.find(|c| !is_number(c)).unwrap_or(text.len()))
}

/// A number such as `3` or `1.5` times the size of its unit.
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss
)]
fn times(number: &str, unit: u64) -> Option<u64> {
    if let Ok(whole) = number.parse::<u64>() {
        return whole.checked_mul(unit);
    }
    let product = (number.parse::<f64>().ok()? * unit as f64).round();
    (product < u64::MAX as f64).then_some(product as u64)
}

/// Human-friendly byte count (accepts integer bytes or strings like `"512MiB"`, `"64KiB"`, `"2GiB"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ByteSize(u64);

impl ByteSize {
    /// Construct from exact bytes.
    pub const fn bytes(n: u64) -> Self {
        Self(n)
    }

    /// Return exact byte count as `u64`.
    pub const fn as_u64(self) -> u64 {
        self.0
    }

    /// Parse human-readable byte strings such as `512MiB` or `1.5GB`, with units up to `TiB`.
    ///
    /// # Errors
    /// Returns an error string if the input is empty, has an unknown unit, or overflows `u64`.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim();
        if s.is_empty() {
            return Err("byte size cannot be empty".to_owned());
        }
        let (num_part, unit_part) = split_number(s);
        if num_part.is_empty() {
            return Err(format!("invalid byte size '{raw}': missing numeric prefix"));
        }
        let mult = match unit_part.trim() {
            "" | "B" | "b" => 1,
            "KiB" | "KB" | "kib" | "kb" | "K" | "k" => KIB,
            "MiB" | "MB" | "mib" | "mb" | "M" | "m" => MIB,
            "GiB" | "GB" | "gib" | "gb" | "G" | "g" => GIB,
            "TiB" | "TB" | "tib" | "tb" | "T" | "t" => 1024 * GIB,
            other => return Err(format!("invalid byte size unit '{other}' in '{raw}'")),
        };
        times(num_part, mult)
            .map(Self)
            .ok_or_else(|| format!("byte size '{raw}' is not a number or too large"))
    }
}

impl<'de> Deserialize<'de> for ByteSize {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ByteVisitor;
        impl de::Visitor<'_> for ByteVisitor {
            type Value = ByteSize;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a non-negative byte integer or size string like \"512MiB\"")
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(ByteSize(v))
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                u64::try_from(v)
                    .map(ByteSize)
                    .map_err(|_| E::custom("byte size must be non-negative"))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                ByteSize::parse(v).map_err(E::custom)
            }
        }
        deserializer.deserialize_any(ByteVisitor)
    }
}

/// Human-friendly duration (accepts strings like `"500ms"`, `"10s"`, `"2m"`, `"1h"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct HumanDuration(Duration);

impl HumanDuration {
    /// Construct from a `std::time::Duration`.
    pub const fn from_duration(d: Duration) -> Self {
        Self(d)
    }

    /// Return underlying `Duration`.
    pub const fn as_duration(self) -> Duration {
        self.0
    }

    /// Parse human-readable duration strings such as `500ms` or `1.5h` (`ms`, `s`, `m`, `h`, `d`).
    ///
    /// # Errors
    /// Returns an error string if the input is empty, has an unknown unit, or overflows `u64`.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim();
        if s.is_empty() {
            return Err("duration cannot be empty".to_owned());
        }
        let (num_part, unit_part) = split_number(s);
        if num_part.is_empty() {
            return Err(format!("invalid duration '{raw}': missing numeric prefix"));
        }
        let unit_ms = match unit_part.trim() {
            "ms" => 1,
            "s" => 1_000,
            "m" => 60_000,
            "h" => 3_600_000,
            "d" => 86_400_000,
            other => {
                return Err(format!(
                    "invalid duration unit '{other}' in '{raw}' (expected ms, s, m, h, or d)"
                ));
            }
        };
        times(num_part, unit_ms)
            .map(|ms| Self(Duration::from_millis(ms)))
            .ok_or_else(|| format!("duration '{raw}' is not a number or too long"))
    }
}

impl<'de> Deserialize<'de> for HumanDuration {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(de::Error::custom)
    }
}

/// Structured operational log verbosity (`[logging]`, live-reloadable).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Off = 0,
    Error = 1,
    Warn = 2,
    #[default]
    Info = 3,
    Debug = 4,
}

impl LogLevel {
    /// Lowercase JSON string label for this severity level.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
        }
    }
}

/// Structured JSON operational logging configuration (`[logging]`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LoggingConfig {
    /// Minimum severity emitted to `stderr` (`off`, `error`, `warn`, `info`, `debug`).
    pub level: LogLevel,
    /// Minimum interval between repeated hot-path failure warnings (prevents stderr floods).
    pub rate_limit_interval: HumanDuration,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: LogLevel::Info,
            rate_limit_interval: HumanDuration::from_duration(Duration::from_secs(1)),
        }
    }
}

/// Top-level Hallow configuration.
#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HallowConfig {
    pub logging: LoggingConfig,
    pub ingress: IngressConfig,
    pub arena: ArenaConfig,
    pub sampling: SamplingConfig,
    pub red_metrics: RedMetricsConfig,
    pub hot_export: HotExportConfig,
    pub cold_tap: ColdTapConfig,
    pub search: SearchConfig,
    pub cardinality: CardinalityConfig,
    pub logs: LogsConfig,
    pub log_types: crate::log_types::LogTypesConfig,
    pub cluster: ClusterConfig,
    pub pii: crate::pii::PiiConfig,
    pub agents: crate::agents::AgentsConfig,
    pub lookups: crate::lookup::LookupsConfig,
    pub pipelines: crate::pipeline::PipelinesConfig,
    pub metric_transforms: crate::metric_transforms::MetricTransformsConfig,
    pub sources: crate::sources::SourcesConfig,
    pub destinations: crate::destinations::DestinationsConfig,
    pub control_plane: crate::control::ControlPlaneConfig,
    pub io_uring: crate::io_uring_transport::IoUringConfig,
    pub secrets: SecretsConfig,
}

/// Inbound server TLS / mutual TLS (mTLS) configuration (`[ingress.tls]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerTlsConfig {
    /// Enable TLS on OTLP gRPC (`:4317`) and HTTP (`:4318`) listeners.
    pub enabled: bool,
    /// PEM-encoded X.509 server certificate chain file path.
    pub cert_path: String,
    /// PEM-encoded private key file path (PKCS#8, RSA, or EC).
    pub key_path: String,
    /// Optional PEM-encoded client CA bundle path; when set, enforces strict mutual TLS (mTLS).
    pub client_ca_path: String,
}

/// Outbound client TLS / mTLS & corporate HTTP proxy configuration (`[hot_export.tls]`, `[cluster.tls]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ClientTlsConfig {
    /// Optional custom PEM CA certificate file path (added alongside Mozilla `WebPKI` roots).
    pub ca_path: String,
    /// Optional PEM client certificate chain file path for outbound mTLS.
    pub cert_path: String,
    /// Optional PEM client private key file path for outbound mTLS.
    pub key_path: String,
    /// Optional corporate HTTP/HTTPS forward proxy URL (`http://[user:pass@]host:port`).
    /// When empty, automatically honors `HTTPS_PROXY`, `HTTP_PROXY`, and `NO_PROXY` env vars.
    /// Set to `"none"` to bypass environment proxy variables explicitly.
    pub proxy_url: String,
    /// SHA-256 of one certificate that is trusted as it is, whoever signed it and whatever name it
    /// has, for servers that made their own. All others are checked as usual.
    pub trusted_cert_sha256: String,
}

/// OTLP ingress and admin listener configuration.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IngressConfig {
    pub grpc_addr: SocketAddr,
    pub http_addr: SocketAddr,
    pub admin_addr: SocketAddr,
    pub max_request_bytes: ByteSize,
    pub max_decompressed_bytes: ByteSize,
    pub ingest_queue_capacity: usize,
    pub max_ingest_queue_bytes: ByteSize,
    /// Number of shared-nothing per-core engine shards (`0` = auto-detect available CPU cores).
    pub engine_shards: usize,
    /// Enable kernel `SO_REUSEPORT` multi-accept listeners across shards on gRPC & HTTP ports.
    pub reuse_port: bool,
    /// Pin each dedicated OS trace-shard thread to a physical CPU core for L1/L2 cache locality.
    pub pin_shard_cores: bool,
    /// Graceful HTTP/2 `GOAWAY` & HTTP/1.1 keep-alive connection drain timeout on `SIGTERM`.
    pub shutdown_grace_period: HumanDuration,
    /// Optional Bearer token required on `POST /-/reload` (empty = unauthenticated).
    pub admin_auth_token: String,
    /// Optional environment variable name supplying the Bearer token for `POST /-/reload`.
    pub admin_auth_token_env: String,
    pub tls: ServerTlsConfig,
}

impl Default for IngressConfig {
    fn default() -> Self {
        Self {
            grpc_addr: SocketAddr::from(([0, 0, 0, 0], 4317)),
            http_addr: SocketAddr::from(([0, 0, 0, 0], 4318)),
            admin_addr: SocketAddr::from(([127, 0, 0, 1], 9090)),
            max_request_bytes: ByteSize::bytes(16 * MIB),
            max_decompressed_bytes: ByteSize::bytes(64 * MIB),
            ingest_queue_capacity: 4096,
            max_ingest_queue_bytes: ByteSize::bytes(32 * MIB),
            engine_shards: 0,
            reuse_port: true,
            pin_shard_cores: true,
            shutdown_grace_period: HumanDuration::from_duration(Duration::from_secs(5)),
            admin_auth_token: String::new(),
            admin_auth_token_env: String::new(),
            tls: ServerTlsConfig::default(),
        }
    }
}

impl IngressConfig {
    /// Resolve the effective Bearer token for `POST /-/reload` (`admin_auth_token_env` takes
    /// precedence over literal `admin_auth_token` so secrets stay out of `GitOps` `ConfigMaps`).
    pub fn resolve_admin_token(&self) -> Option<String> {
        let env_name = self.admin_auth_token_env.trim();
        if !env_name.is_empty()
            && let Ok(val) = std::env::var(env_name)
            && !val.trim().is_empty()
        {
            return Some(val);
        }
        let lit = self.admin_auth_token.trim();
        if lit.is_empty() {
            None
        } else {
            Some(lit.to_owned())
        }
    }

    /// Resolve the active number of shared-nothing engine shards (`1..=64`), bounded so every
    /// trace arena shard receives at least `4 MiB` of fixed slab memory.
    ///
    /// Auto (`0`) reserves half of available cores for engine shards (floored to a power of two
    /// in `1..=16`) so ingress/TLS/decompression and sharded arenas never oversubscribe cores.
    pub fn resolved_engine_shards(&self, max_trace_mem: u64) -> usize {
        let max_by_mem = usize::try_from((max_trace_mem / (4 * MIB)).max(1)).unwrap_or(64);
        if self.engine_shards > 0 {
            self.engine_shards.min(max_by_mem).max(1)
        } else {
            let cpus = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
            let target = (cpus / 2).clamp(1, 16);
            let pow2 = 1usize << (usize::BITS - 1 - target.leading_zeros());
            pow2.min(max_by_mem).max(1)
        }
    }
}

/// Fixed-memory slab arena configuration.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ArenaConfig {
    /// Enable the fixed-memory tail-sampling trace arena and dedicated trace shard threads.
    /// Set to `false` for ultra-low-RAM edge log/metric agents (skips trace slab allocation).
    pub enabled: bool,
    pub max_trace_mem: ByteSize,
    pub decision_wait: HumanDuration,
    pub late_span_window: HumanDuration,
    pub evict_watermark: f64,
    pub target_watermark: f64,
    pub max_single_span_bytes: ByteSize,
    pub max_spans_per_trace: u32,
}

impl Default for ArenaConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_trace_mem: ByteSize::bytes(512 * MIB),
            decision_wait: HumanDuration::from_duration(Duration::from_secs(10)),
            late_span_window: HumanDuration::from_duration(Duration::from_secs(5)),
            evict_watermark: 0.85,
            target_watermark: 0.75,
            max_single_span_bytes: ByteSize::bytes(256 * KIB),
            max_spans_per_trace: 10_000,
        }
    }
}

/// Tail-sampling policy configuration.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SamplingConfig {
    pub keep_errors: bool,
    pub keep_http_5xx: bool,
    pub latency_threshold: HumanDuration,
    pub probabilistic_rate: f64,
    /// Optional per-route EMA adaptive trace budget (`0` = disabled, uses static `probabilistic_rate`).
    pub target_traces_per_sec: u32,
}

impl Default for SamplingConfig {
    fn default() -> Self {
        Self {
            keep_errors: true,
            keep_http_5xx: true,
            latency_threshold: HumanDuration::from_duration(Duration::from_secs(2)),
            probabilistic_rate: 0.05,
            target_traces_per_sec: 0,
        }
    }
}

/// Pre-sampling 100% span-to-RED-metrics configuration.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RedMetricsConfig {
    pub enabled: bool,
    pub flush_interval: HumanDuration,
    pub max_series: usize,
}

impl Default for RedMetricsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            flush_interval: HumanDuration::from_duration(Duration::from_secs(10)),
            max_series: 10_000,
        }
    }
}

/// Wire protocol for hot OTLP export.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExportProtocol {
    #[default]
    Grpc,
    Http,
}

/// Optional per-signal downstream override (`[hot_export.traces]`, `[hot_export.metrics]`,
/// `[hot_export.logs]`). Any omitted field inherits from top-level `[hot_export]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SignalExportOverride {
    pub endpoint: Option<String>,
    pub protocol: Option<ExportProtocol>,
    pub headers: Option<BTreeMap<String, String>>,
    pub timeout: Option<HumanDuration>,
    pub max_retries: Option<u32>,
    pub tls: Option<ClientTlsConfig>,
}

/// Fully resolved outbound destination for a single OTLP signal (Traces, Metrics, or Logs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSignalExport {
    pub endpoint: String,
    pub protocol: ExportProtocol,
    pub headers: BTreeMap<String, String>,
    pub timeout: HumanDuration,
    pub max_retries: u32,
    pub tls: ClientTlsConfig,
}

/// Optional bounded CRC-32 disk Write-Ahead Log (`[hot_export.wal]`) for surviving
/// multi-minute downstream vendor outages and pod restarts without losing kept error traces.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WalConfig {
    /// Enable bounded disk spill & automatic replay when downstream hot exports fail.
    pub enabled: bool,
    /// Root directory for per-signal segmented WAL files (`<dir>/traces`, `metrics`, `logs`).
    pub dir: String,
    /// Hard total disk cap across WAL segments (oldest segments evicted first; disk-full-proof).
    pub max_disk_bytes: ByteSize,
    /// Target size per rotated WAL segment file (`64KiB..=64MiB`).
    pub segment_bytes: ByteSize,
    /// Interval between background replay attempts while WAL segments are pending.
    pub replay_interval: HumanDuration,
}

impl Default for WalConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            dir: "/tmp/hallow-wal".to_owned(),
            max_disk_bytes: ByteSize::bytes(512 * MIB),
            segment_bytes: ByteSize::bytes(8 * MIB),
            replay_interval: HumanDuration::from_duration(Duration::from_secs(1)),
        }
    }
}

/// Resilient hot OTLP exporter configuration.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HotExportConfig {
    /// Enable legacy single-endpoint hot OTLP export (set `false` when routing exclusively via `[destinations]`).
    pub enabled: bool,
    pub endpoint: String,
    pub protocol: ExportProtocol,
    pub headers: BTreeMap<String, String>,
    pub batch_max_spans: usize,
    pub flush_interval: HumanDuration,
    pub timeout: HumanDuration,
    pub queue_capacity: usize,
    pub max_retries: u32,
    pub tls: ClientTlsConfig,
    /// Optional bounded disk-backed spill queue for vendor outage survival.
    pub wal: WalConfig,
    /// Optional dedicated destination override for OTLP Traces (e.g., Jaeger / Tempo).
    pub traces: Option<SignalExportOverride>,
    /// Optional dedicated destination override for OTLP Metrics (e.g., Mimir / Datadog).
    pub metrics: Option<SignalExportOverride>,
    /// Optional dedicated destination override for OTLP Logs (e.g., Loki / Elasticsearch).
    pub logs: Option<SignalExportOverride>,
}

impl Default for HotExportConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            endpoint: "http://127.0.0.1:4319".to_owned(),
            protocol: ExportProtocol::Grpc,
            headers: BTreeMap::new(),
            batch_max_spans: 2048,
            flush_interval: HumanDuration::from_duration(Duration::from_secs(1)),
            timeout: HumanDuration::from_duration(Duration::from_secs(5)),
            queue_capacity: 2048,
            max_retries: 5,
            tls: ClientTlsConfig::default(),
            wal: WalConfig::default(),
            traces: None,
            metrics: None,
            logs: None,
        }
    }
}

impl HotExportConfig {
    /// Merge an optional per-signal override onto top-level `[hot_export]` defaults.
    pub fn resolve_signal(&self, ov: Option<&SignalExportOverride>) -> ResolvedSignalExport {
        match ov {
            None => ResolvedSignalExport {
                endpoint: self.endpoint.clone(),
                protocol: self.protocol,
                headers: self.headers.clone(),
                timeout: self.timeout,
                max_retries: self.max_retries,
                tls: self.tls.clone(),
            },
            Some(o) => ResolvedSignalExport {
                endpoint: o.endpoint.clone().unwrap_or_else(|| self.endpoint.clone()),
                protocol: o.protocol.unwrap_or(self.protocol),
                headers: o.headers.clone().unwrap_or_else(|| self.headers.clone()),
                timeout: o.timeout.unwrap_or(self.timeout),
                max_retries: o.max_retries.unwrap_or(self.max_retries),
                tls: o.tls.clone().unwrap_or_else(|| self.tls.clone()),
            },
        }
    }
}

/// Cold Zstd Parquet archival tap configuration (Local Disk or S3/R2/GCS/Azure).
///
/// By default (`archive_raw = false`), archived logs, traces, and metrics are masked through
/// `[pii]` before Parquet encoding, and `on_backpressure = "block"` applies ingress backpressure when
/// the archive queue or spool is full (HTTP 429/503, gRPC `RESOURCE_EXHAUSTED`, TCP flow control;
/// UDP sources cannot push back and count drops in `hallow_source_backpressure_dropped_events_total`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ColdTapConfig {
    pub enabled: bool,
    /// Destination URI: `file:///abs/path`, `s3://bucket[/prefix]`, `gs://bucket[/prefix]`, or `az://container[/prefix]`.
    pub destination: String,
    /// What the names of its files start with. Empty is the name of this machine, and another one has
    /// to be different on each.
    pub node_id: String,
    /// Optional AWS region override for `s3://` destinations.
    pub region: String,
    /// Optional custom S3-compatible endpoint URL (e.g., Cloudflare R2, `MinIO`, `LocalStack`).
    pub endpoint: String,
    /// Allow plain HTTP for custom local S3-compatible endpoints (never enable for public AWS).
    pub allow_http: bool,
    /// Explicit opt-in to archive unmasked raw wire payloads before `[pii]` redaction (`false` by default).
    /// Enabling this emits a startup warning because unmasked PII will be stored in Parquet files.
    pub archive_raw: bool,
    /// Queue/spool saturation policy: `"block"` (default; pushes back on senders) or `"drop"`
    /// (opt-in; drops new cold batches, counts exact lost events, and emits rate-limited errors).
    ///
    /// Note: in `"block"` mode without `spool_dir` on remote S3/GCS/Azure storage, an object-store
    /// outage fills the in-memory queue and pushes back on ALL ingestion until storage recovers.
    pub on_backpressure: String,
    /// Optional local directory where failed remote object-store Parquet uploads are spooled and
    /// retried automatically across outages and restarts. Strongly recommended when using
    /// `on_backpressure = "block"` with S3/GCS/Azure so outages do not stall all ingestion.
    pub spool_dir: String,
    /// Disk cap for `spool_dir` (`64KiB..=256GiB`, default `1GiB`), and as much again for what waits
    /// there to be stored.
    pub spool_max_bytes: ByteSize,
    /// With a `spool_dir`, what comes in is written there first, so that a crash loses none of it:
    /// `"relaxed"` (default; safe if Hallow crashes) or `"fsync"` (also if the machine does).
    pub spool_sync_mode: String,
    /// Zstd compression level (`1..=22`, default `1`).
    pub zstd_level: i32,
    /// Maximum span rows buffered before flushing a Parquet file.
    pub max_rows: usize,
    /// Maximum approximate raw bytes buffered before flushing a Parquet file.
    pub max_bytes: ByteSize,
    /// Maximum elapsed interval before flushing buffered spans to Parquet.
    pub flush_interval: HumanDuration,
    /// Bounded batch queue capacity between ingress and the cold Arrow/Parquet worker.
    pub queue_capacity: usize,
    /// Hard byte budget on batches queued for cold Parquet archival.
    pub max_queue_bytes: ByteSize,
    /// Maximum upload retries per flush attempt on transient object-store errors.
    pub max_retries: u32,
}

impl Default for ColdTapConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            destination: "file:///tmp/hallow-cold".to_owned(),
            node_id: String::new(),
            region: String::new(),
            endpoint: String::new(),
            allow_http: false,
            archive_raw: false,
            on_backpressure: "block".to_owned(),
            spool_dir: String::new(),
            spool_max_bytes: ByteSize::bytes(GIB),
            spool_sync_mode: "relaxed".to_owned(),
            zstd_level: 1,
            max_rows: 65_536,
            max_bytes: ByteSize::bytes(32 * MIB),
            flush_interval: HumanDuration::from_duration(Duration::from_secs(30)),
            queue_capacity: 2048,
            max_queue_bytes: ByteSize::bytes(64 * MIB),
            max_retries: 5,
        }
    }
}

impl ColdTapConfig {
    /// Whether everything that comes in is stored, also after a crash or an outage.
    pub fn keeps_all(&self) -> bool {
        let drops = self.on_backpressure.trim().eq_ignore_ascii_case("drop");
        self.enabled && !drops && !self.spool_dir.trim().is_empty()
    }

    /// Whether the archive file `name` is from this machine.
    pub(crate) fn wrote(&self, name: &str) -> bool {
        // (<node>.<run>-<ms>-<number>.parquet, without the run before 0.29)
        let node = name.rsplitn(3, '-').nth(2).unwrap_or_default();
        node.strip_prefix(self.node_id.trim())
            .is_some_and(|run| run.is_empty() || (run.len() == 7 && run.starts_with('.')))
    }
}

impl LogsConfig {
    /// Settings that no longer do anything, in sentences.
    pub(crate) fn warnings(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.enabled {
            out.push(
                "[logs] enabled = true does nothing since 0.29: all logs are sent. Set only_new = \
                 true on a route in [[destinations.routes]] to send only new logs there."
                    .to_owned(),
            );
        }
        if self.passthrough_severity_min > 0 {
            out.push(
                "[logs] passthrough_severity_min does nothing since 0.29. Use always_send_severity."
                    .to_owned(),
            );
        }
        out
    }
}

/// Cold Lake search execution configuration (`[search]`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SearchConfig {
    /// Maximum concurrent object-store range/get requests (`1..=256`, default `128`).
    pub max_concurrent_requests: usize,
    /// Fixed memory budget shared across concurrent file reads and scan buffers (`64KiB..=16GiB`, default `128MiB`).
    pub memory_budget: ByteSize,
    /// Optional local disk directory for LRU-cached object byte ranges (empty = disabled by default).
    pub cache_dir: String,
    /// Maximum local disk usage for `cache_dir` (`64KiB..=1TiB`, default `1GiB`).
    pub cache_max_bytes: ByteSize,
}

impl Default for SearchConfig {
    fn default() -> Self {
        Self {
            max_concurrent_requests: 128,
            memory_budget: ByteSize::bytes(128 * MIB),
            cache_dir: String::new(),
            cache_max_bytes: ByteSize::bytes(GIB),
        }
    }
}

/// Enforcement action when an OTLP metric label breaches its cardinality cap.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CardinalityAction {
    /// Rewrite long-tail overflowing attribute values to `"__overflow__"`.
    #[default]
    RewriteOverflow,
    /// Remove the offending attribute key/value from the data point.
    DropTag,
    /// Emit breach alert metrics without modifying the wire payload (dry-run onboarding).
    AuditOnly,
}

/// Lock-free fixed-memory OTLP Metrics Cardinality Firewall configuration.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CardinalityConfig {
    pub enabled: bool,
    /// Fixed memory ceiling for the lock-free `AtomicHll` + heavy-hitter slot pool.
    pub max_cardinality_mem: ByteSize,
    /// Default maximum distinct values per `(metric_name, label_key)` per tumbling window.
    pub default_max_label_cardinality: u32,
    /// Tumbling window duration after which HLL registers & quarantine reset automatically.
    pub window_interval: HumanDuration,
    /// Quarantine action on breach: `rewrite_overflow`, `drop_tag`, or `audit_only`.
    pub action: CardinalityAction,
    /// Attribute keys exempt from cardinality quarantine (e.g., `service.name`, `env`).
    pub allowlist_keys: Vec<String>,
    /// Optional per-metric cardinality overrides (`metric_name -> max_label_cardinality`).
    pub metric_overrides: BTreeMap<String, u32>,
}

impl Default for CardinalityConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_cardinality_mem: ByteSize::bytes(16 * MIB),
            default_max_label_cardinality: 1_000,
            window_interval: HumanDuration::from_duration(Duration::from_mins(5)),
            action: CardinalityAction::RewriteOverflow,
            allowlist_keys: vec![
                "service.name".to_owned(),
                "deployment.environment".to_owned(),
            ],
            metric_overrides: BTreeMap::new(),
        }
    }
}

/// How logs are sent, and which of them are new for a route with `only_new = true` (`[logs]`).
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LogsConfig {
    /// Does nothing since 0.29. Set `only_new = true` on a route instead.
    pub enabled: bool,
    /// Logs with at least this OTLP severity are always new (`1..=24`, default `13`, which is
    /// warnings and errors). `0` = the level does not matter.
    pub always_send_severity: u8,
    /// Logs that one of these filters takes are always sent, also when nothing about them is new.
    pub always_send: Vec<String>,
    /// Logs are new again after none like them came for so long (`1s..=24h`, default `10m`).
    pub quiet_after: HumanDuration,
    /// So many patterns of logs are known at once. The one that did not come for the longest time
    /// makes room for the next.
    pub max_templates: usize,
    /// Does nothing since 0.29.
    pub fold_window: HumanDuration,
    /// This part of the words of two logs has to be the same before they can share a pattern
    /// (`0.1..=1.0`, default `0.5`).
    pub similarity_threshold: f64,
    /// So many patterns may start with the same words (`4..=256`).
    pub max_children_per_node: usize,
    /// Does nothing since 0.29. `always_send_severity` is for routes with `only_new = true`.
    pub passthrough_severity_min: u8,
    /// Max hot log records packed into one outbound OTLP `ExportLogsServiceRequest` batch.
    pub batch_max_records: usize,
    /// Enable the single-pass direct log path when every active feature is supported (`false`
    /// forces today's OTLP / shard / tape path).
    pub direct_path: bool,
}

impl Default for LogsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            always_send_severity: 13,
            always_send: Vec::new(),
            quiet_after: HumanDuration::from_duration(Duration::from_mins(10)),
            max_templates: 4_096,
            fold_window: HumanDuration::from_duration(Duration::from_secs(5)),
            similarity_threshold: 0.5,
            max_children_per_node: 64,
            passthrough_severity_min: 0,
            batch_max_records: 512,
            direct_path: true,
        }
    }
}

/// Single static peer definition inside `[cluster]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerConfig {
    /// Stable unique peer ID (e.g. `"hallow-0"`).
    pub id: String,
    /// Peer OTLP HTTP base URL (e.g. `"http://10.0.1.10:4318"`).
    pub otlp_endpoint: String,
    /// Peer admin HTTP base URL for `/readyz` probing (e.g. `"http://10.0.1.10:9090"`).
    pub admin_endpoint: String,
}

/// Built-in `trace_id` Maglev consistent-hash peer ring configuration (`[cluster]`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ClusterConfig {
    /// Enable built-in consistent-hash peer mesh (single-tier horizontal tail sampling).
    pub enabled: bool,
    /// This node's unique peer ID (must match its entry in `peers` or self DNS IP).
    pub self_id: String,
    /// Static cluster peers (including self).
    pub peers: Vec<PeerConfig>,
    /// Optional Kubernetes headless Service DNS name (e.g. `"hallow-headless.default.svc.cluster.local"`).
    pub dns_discovery: String,
    /// OTLP HTTP port used for DNS-discovered peers (default `4318`).
    pub dns_otlp_port: u16,
    /// Admin `/readyz` port used for DNS-discovered peers (default `9090`).
    pub dns_admin_port: u16,
    /// Interval between active `/readyz` peer health probes & DNS refreshes.
    pub health_check_interval: HumanDuration,
    /// Per-probe HTTP timeout for `/readyz`.
    pub health_check_timeout: HumanDuration,
    /// Consecutive failed `/readyz` checks before auto-excluding a peer from the Maglev ring.
    pub unhealthy_threshold: u32,
    /// Max spans batched per peer forwarding HTTP request.
    pub forward_batch_max_spans: usize,
    /// Bounded outbound queue capacity per peer.
    pub forward_queue_capacity: usize,
    /// Timeout per peer forwarding request.
    pub forward_timeout: HumanDuration,
    /// Optional outbound TLS / mTLS settings for peer forwarding & `/readyz` probes.
    pub tls: ClientTlsConfig,
}

impl Default for ClusterConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            self_id: "hallow-0".to_owned(),
            peers: Vec::new(),
            dns_discovery: String::new(),
            dns_otlp_port: 4318,
            dns_admin_port: 9090,
            health_check_interval: HumanDuration::from_duration(Duration::from_secs(2)),
            health_check_timeout: HumanDuration::from_duration(Duration::from_secs(1)),
            unhealthy_threshold: 2,
            forward_batch_max_spans: 256,
            forward_queue_capacity: 1024,
            forward_timeout: HumanDuration::from_duration(Duration::from_secs(2)),
            tls: ClientTlsConfig::default(),
        }
    }
}

impl HallowConfig {
    /// Load, parse, and validate a TOML configuration file from disk.
    ///
    /// # Errors
    /// Returns [`ConfigError`] on I/O, TOML syntax/schema, or validation failures.
    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        let raw = fs::read_to_string(path).map_err(|err| ConfigError::Io {
            path: path.display().to_string(),
            message: err.to_string(),
        })?;
        Self::from_toml_str(&raw)
    }

    /// Parse and validate configuration from a TOML string.
    ///
    /// # Errors
    /// Returns [`ConfigError`] on TOML syntax/schema or validation failures.
    pub fn from_toml_str(raw: &str) -> Result<Self, ConfigError> {
        let cfg: Self = toml::from_str(raw).map_err(|err| ConfigError::Parse(err.to_string()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Parse the settings of this machine and read the secrets they refer to. `secrets` says where,
    /// unless the settings have their own `[secrets]`. Nothing is validated yet.
    ///
    /// # Errors
    /// Returns [`ConfigError`] on TOML syntax/schema, or when a secret cannot be read.
    pub fn with_secrets(raw: &str, secrets: &SecretsConfig) -> Result<Self, ConfigError> {
        let wrong = |e: toml::de::Error| ConfigError::Parse(e.to_string());
        let mut cfg: Self = toml::from_str(raw).map_err(wrong)?;
        let mut table: toml::Table = toml::from_str(raw).map_err(wrong)?;
        let secrets = if table.contains_key("secrets") {
            cfg.secrets.clone()
        } else {
            secrets.clone()
        };
        if fill_in(&mut table, &secrets).map_err(ConfigError::Secret)? {
            cfg = table.try_into().map_err(wrong)?;
        }
        cfg.secrets = secrets;
        Ok(cfg)
    }

    /// Apply ultra-low-RAM edge agent defaults (`--profile edge`) suitable for Kubernetes
    /// `DaemonSet` and VM log/metric forwarder deployments targeting `< 35 MiB` steady RSS.
    ///
    /// Disables the fixed tail-sampling trace arena (`arena.enabled = false`), RED span metrics,
    /// and HLL cardinality slab, and clamps queue/template buffers while preserving explicit
    /// sources, pipelines, PII rules, and destinations from the user's configuration.
    pub fn apply_edge_profile(&mut self) {
        self.arena.enabled = false;
        self.red_metrics.enabled = false;
        self.cardinality.enabled = false;
        self.cardinality.max_cardinality_mem = ByteSize::bytes(MIB);
        if self.ingress.engine_shards == 0 {
            self.ingress.engine_shards = 2;
        }
        self.ingress.pin_shard_cores = false;
        self.ingress.reuse_port = false;
        self.ingress.ingest_queue_capacity = self.ingress.ingest_queue_capacity.min(256);
        self.ingress.max_request_bytes =
            self.ingress.max_request_bytes.min(ByteSize::bytes(2 * MIB));
        self.ingress.max_decompressed_bytes = self
            .ingress
            .max_decompressed_bytes
            .min(ByteSize::bytes(8 * MIB))
            .max(self.ingress.max_request_bytes);
        self.ingress.max_ingest_queue_bytes = self
            .ingress
            .max_ingest_queue_bytes
            .min(ByteSize::bytes(4 * MIB))
            .max(self.ingress.max_request_bytes);
        self.hot_export.queue_capacity = self.hot_export.queue_capacity.min(256);
        self.logs.max_templates = self.logs.max_templates.min(256);
        self.control_plane.capture_capacity = self.control_plane.capture_capacity.min(16);
    }

    /// Resolve active shared-nothing engine shard count for this configuration.
    ///
    /// When `arena.enabled == false`, shard count is not constrained by `arena.max_trace_mem`
    /// and defaults to `1..=4` lightweight log shards.
    pub fn resolved_shards(&self) -> usize {
        if self.arena.enabled {
            self.ingress
                .resolved_engine_shards(self.arena.max_trace_mem.as_u64())
        } else if self.ingress.engine_shards > 0 {
            self.ingress.engine_shards.clamp(1, 64)
        } else {
            let cpus = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
            (cpus / 2).clamp(1, 4)
        }
    }

    /// Verify that a reloaded configuration only modifies live-reloadable policy fields
    /// and does not alter startup-bound sockets, TLS acceptors, or pre-allocated fixed slabs.
    ///
    /// # Errors
    /// Returns a list of human-readable reasons for every immutable field that changed.
    pub fn check_reload_compatibility(&self, next: &Self) -> Result<(), Vec<String>> {
        let mut diffs = Vec::new();
        let ingress_immutable_changed = self.ingress.grpc_addr != next.ingress.grpc_addr
            || self.ingress.http_addr != next.ingress.http_addr
            || self.ingress.admin_addr != next.ingress.admin_addr
            || self.ingress.max_request_bytes != next.ingress.max_request_bytes
            || self.ingress.max_decompressed_bytes != next.ingress.max_decompressed_bytes
            || self.ingress.ingest_queue_capacity != next.ingress.ingest_queue_capacity
            || self.ingress.max_ingest_queue_bytes != next.ingress.max_ingest_queue_bytes
            || self.ingress.engine_shards != next.ingress.engine_shards
            || self.ingress.reuse_port != next.ingress.reuse_port
            || self.ingress.pin_shard_cores != next.ingress.pin_shard_cores
            || self.ingress.shutdown_grace_period != next.ingress.shutdown_grace_period
            || self.ingress.admin_auth_token != next.ingress.admin_auth_token
            || self.ingress.admin_auth_token_env != next.ingress.admin_auth_token_env
            || self.ingress.tls.enabled != next.ingress.tls.enabled;
        if ingress_immutable_changed {
            diffs.push(
                "ingress settings (bind addresses, limits, tls.enabled toggle) require a restart"
                    .to_owned(),
            );
        }
        if self.arena.enabled != next.arena.enabled {
            diffs.push("arena.enabled cannot be toggled without a restart".to_owned());
        }
        if self.arena.max_trace_mem != next.arena.max_trace_mem {
            diffs.push("arena.max_trace_mem cannot be resized without a restart".to_owned());
        }
        if self.arena.late_span_window != next.arena.late_span_window {
            diffs.push("arena.late_span_window requires a restart".to_owned());
        }
        if self.arena.max_single_span_bytes != next.arena.max_single_span_bytes {
            diffs.push("arena.max_single_span_bytes requires a restart".to_owned());
        }
        if self.arena.max_spans_per_trace != next.arena.max_spans_per_trace {
            diffs.push("arena.max_spans_per_trace requires a restart".to_owned());
        }
        if self.red_metrics.max_series != next.red_metrics.max_series
            || self.red_metrics.flush_interval != next.red_metrics.flush_interval
        {
            diffs.push("red_metrics.max_series and flush_interval require a restart".to_owned());
        }
        if !hot_export_non_tls_eq(&self.hot_export, &next.hot_export) {
            diffs.push("hot_export non-TLS settings require a restart".to_owned());
        }
        if self.cold_tap != next.cold_tap {
            diffs.push("cold_tap settings require a restart".to_owned());
        }
        if self.search != next.search {
            diffs.push("search settings require a restart".to_owned());
        }
        if self.cardinality.max_cardinality_mem != next.cardinality.max_cardinality_mem {
            diffs.push(
                "cardinality.max_cardinality_mem cannot be resized without a restart".to_owned(),
            );
        }
        if self.logs.max_templates != next.logs.max_templates
            || self.logs.batch_max_records != next.logs.batch_max_records
        {
            diffs.push("logs.max_templates and batch_max_records require a restart".to_owned());
        }
        if !cluster_non_tls_eq(&self.cluster, &next.cluster) {
            diffs.push("cluster mesh topology settings require a restart".to_owned());
        }
        if self.control_plane != next.control_plane {
            diffs.push("control_plane settings require a restart".to_owned());
        }
        if self.io_uring != next.io_uring {
            diffs.push("io_uring transport settings require a restart".to_owned());
        }
        if diffs.is_empty() { Ok(()) } else { Err(diffs) }
    }

    /// Enforce every trust-boundary and safety invariant before binding any socket.
    ///
    /// # Errors
    /// Returns [`ConfigError::Validation`] listing every violated invariant.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let mut errors = Vec::new();
        self.validate_logging(&mut errors);
        self.validate_ingress(&mut errors);
        self.validate_arena(&mut errors);
        self.validate_sampling(&mut errors);
        self.validate_red_metrics(&mut errors);
        self.validate_hot_export(&mut errors);
        self.validate_cold_tap(&mut errors);
        self.validate_search(&mut errors);
        self.validate_cardinality(&mut errors);
        self.validate_logs(&mut errors);
        self.validate_cluster(&mut errors);
        self.validate_transforms(&mut errors);
        self.validate_sources(&mut errors);
        self.validate_destinations(&mut errors);
        self.validate_control_plane(&mut errors);
        if self.sources.files.tail_workers > 16 {
            errors.push(format!(
                "sources.files.tail_workers ({}) must be within 0..=16",
                self.sources.files.tail_workers
            ));
        }
        if let Err(err) =
            crate::kafka_auth::SaslMechanism::parse(&self.sources.kafka.sasl_mechanism)
        {
            errors.push(format!("sources.kafka.sasl_mechanism: {err}"));
        }
        if let Err(err) = self.io_uring.validate() {
            errors.push(err);
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(ConfigError::Validation(errors))
        }
    }

    fn validate_logging(&self, errors: &mut Vec<String>) {
        let rl = self.logging.rate_limit_interval.as_duration();
        if rl > Duration::from_mins(5) {
            errors.push(format!(
                "logging.rate_limit_interval ({rl:?}) must be <= 300s"
            ));
        }
    }

    fn validate_ingress(&self, errors: &mut Vec<String>) {
        let ing = &self.ingress;
        if addrs_collide(ing.grpc_addr, ing.http_addr) {
            errors.push(format!(
                "ingress.grpc_addr ({}) collides with ingress.http_addr ({})",
                ing.grpc_addr, ing.http_addr
            ));
        }
        if addrs_collide(ing.grpc_addr, ing.admin_addr) {
            errors.push(format!(
                "ingress.grpc_addr ({}) collides with ingress.admin_addr ({})",
                ing.grpc_addr, ing.admin_addr
            ));
        }
        if addrs_collide(ing.http_addr, ing.admin_addr) {
            errors.push(format!(
                "ingress.http_addr ({}) collides with ingress.admin_addr ({})",
                ing.http_addr, ing.admin_addr
            ));
        }

        let req = ing.max_request_bytes.as_u64();
        if !(MIN_REQUEST_BYTES..=MAX_REQUEST_BYTES).contains(&req) {
            errors.push(format!(
                "ingress.max_request_bytes ({req}) must be within 64KiB..=128MiB"
            ));
        }
        let decomp = ing.max_decompressed_bytes.as_u64();
        if decomp < req || decomp > MAX_DECOMPRESSED_BYTES {
            errors.push(format!(
                "ingress.max_decompressed_bytes ({decomp}) must be >= max_request_bytes ({req}) and <= 256MiB"
            ));
        }
        if !(64..=1_048_576).contains(&ing.ingest_queue_capacity) {
            errors.push(format!(
                "ingress.ingest_queue_capacity ({}) must be within 64..=1048576",
                ing.ingest_queue_capacity
            ));
        }
        let q_bytes = ing.max_ingest_queue_bytes.as_u64();
        if q_bytes < req || q_bytes > MAX_INGEST_QUEUE_BYTES {
            errors.push(format!(
                "ingress.max_ingest_queue_bytes ({q_bytes}) must be >= max_request_bytes ({req}) and <= 512MiB"
            ));
        }
        if ing.engine_shards > 64 {
            errors.push(format!(
                "ingress.engine_shards ({}) must be within 0..=64 (0 = auto)",
                ing.engine_shards
            ));
        }
        let grace = ing.shutdown_grace_period.as_duration();
        if grace < Duration::from_millis(50) || grace > Duration::from_mins(1) {
            errors.push(format!(
                "ingress.shutdown_grace_period ({grace:?}) must be within 50ms..=60s"
            ));
        }
        if ing.tls.enabled {
            if ing.tls.cert_path.trim().is_empty() {
                errors.push(
                    "ingress.tls.cert_path must not be empty when tls.enabled = true".to_owned(),
                );
            }
            if ing.tls.key_path.trim().is_empty() {
                errors.push(
                    "ingress.tls.key_path must not be empty when tls.enabled = true".to_owned(),
                );
            }
        }
    }

    fn validate_arena(&self, errors: &mut Vec<String>) {
        let a = &self.arena;
        if !a.enabled {
            return;
        }
        let mem = a.max_trace_mem.as_u64();
        if !(MIN_TRACE_MEM..=MAX_TRACE_MEM).contains(&mem) {
            errors.push(format!(
                "arena.max_trace_mem ({mem}) must be within 16MiB..=64GiB"
            ));
        }

        let wait = a.decision_wait.as_duration();
        if wait < Duration::from_millis(100) || wait > Duration::from_mins(5) {
            errors.push(format!(
                "arena.decision_wait ({wait:?}) must be within 100ms..=300s"
            ));
        }
        let late = a.late_span_window.as_duration();
        if late > Duration::from_mins(5) {
            errors.push(format!("arena.late_span_window ({late:?}) must be <= 300s"));
        }

        if !a.evict_watermark.is_finite() || !(0.50..=0.95).contains(&a.evict_watermark) {
            errors.push(format!(
                "arena.evict_watermark ({}) must be finite and within 0.50..=0.95",
                a.evict_watermark
            ));
        }
        if !a.target_watermark.is_finite()
            || a.target_watermark < 0.30
            || a.target_watermark >= a.evict_watermark
        {
            errors.push(format!(
                "arena.target_watermark ({}) must be finite, >= 0.30, and < evict_watermark ({})",
                a.target_watermark, a.evict_watermark
            ));
        }

        let span_cap = a.max_single_span_bytes.as_u64();
        if !(MIN_SINGLE_SPAN_BYTES..=MAX_SINGLE_SPAN_BYTES).contains(&span_cap) {
            errors.push(format!(
                "arena.max_single_span_bytes ({span_cap}) must be within 4KiB..=4MiB"
            ));
        }
        if span_cap > mem / 16 {
            errors.push(format!(
                "arena.max_single_span_bytes ({span_cap}) cannot exceed max_trace_mem / 16 ({})",
                mem / 16
            ));
        }
        if !(1..=1_000_000).contains(&a.max_spans_per_trace) {
            errors.push(format!(
                "arena.max_spans_per_trace ({}) must be within 1..=1000000",
                a.max_spans_per_trace
            ));
        }
    }

    fn validate_sampling(&self, errors: &mut Vec<String>) {
        let s = &self.sampling;
        let lat = s.latency_threshold.as_duration();
        if lat < Duration::from_millis(1) || lat > Duration::from_hours(1) {
            errors.push(format!(
                "sampling.latency_threshold ({lat:?}) must be within 1ms..=3600s"
            ));
        }
        if !s.probabilistic_rate.is_finite() || !(0.0..=1.0).contains(&s.probabilistic_rate) {
            errors.push(format!(
                "sampling.probabilistic_rate ({}) must be finite and within 0.0..=1.0",
                s.probabilistic_rate
            ));
        }
        if s.target_traces_per_sec > 10_000_000 {
            errors.push(format!(
                "sampling.target_traces_per_sec ({}) must be <= 10000000",
                s.target_traces_per_sec
            ));
        }
    }

    fn validate_red_metrics(&self, errors: &mut Vec<String>) {
        let r = &self.red_metrics;
        let flush = r.flush_interval.as_duration();
        if flush < Duration::from_secs(1) || flush > Duration::from_mins(5) {
            errors.push(format!(
                "red_metrics.flush_interval ({flush:?}) must be within 1s..=300s"
            ));
        }
        if !(64..=1_000_000).contains(&r.max_series) {
            errors.push(format!(
                "red_metrics.max_series ({}) must be within 64..=1000000",
                r.max_series
            ));
        }
    }

    fn validate_hot_export(&self, errors: &mut Vec<String>) {
        let h = &self.hot_export;
        if h.enabled && !is_valid_http_endpoint(&h.endpoint) {
            errors.push(format!(
                "hot_export.endpoint ('{}') must be a valid http:// or https:// URL with a host",
                h.endpoint
            ));
        }
        for (k, v) in &h.headers {
            if k.trim().is_empty() || k.contains(['\r', '\n', ':']) || v.contains(['\r', '\n']) {
                errors.push(format!(
                    "hot_export.headers contains invalid header key or value for '{k}'"
                ));
            }
        }
        if !(1..=65_536).contains(&h.batch_max_spans) {
            errors.push(format!(
                "hot_export.batch_max_spans ({}) must be within 1..=65536",
                h.batch_max_spans
            ));
        }
        let flush = h.flush_interval.as_duration();
        if flush < Duration::from_millis(50) || flush > Duration::from_mins(1) {
            errors.push(format!(
                "hot_export.flush_interval ({flush:?}) must be within 50ms..=60s"
            ));
        }
        let timeout = h.timeout.as_duration();
        if timeout < Duration::from_millis(100) || timeout > Duration::from_mins(1) {
            errors.push(format!(
                "hot_export.timeout ({timeout:?}) must be within 100ms..=60s"
            ));
        }
        if !(16..=1_048_576).contains(&h.queue_capacity) {
            errors.push(format!(
                "hot_export.queue_capacity ({}) must be within 16..=1048576",
                h.queue_capacity
            ));
        }
        if h.max_retries > 20 {
            errors.push(format!(
                "hot_export.max_retries ({}) must be <= 20",
                h.max_retries
            ));
        }
        validate_client_tls("hot_export.tls", &h.tls, errors);
        if h.wal.enabled && h.wal.dir.trim().is_empty() {
            errors.push("hot_export.wal.dir must not be empty when wal.enabled = true".to_owned());
        }
        let wal_max = h.wal.max_disk_bytes.as_u64();
        if !(MIB..=1024 * GIB).contains(&wal_max) {
            errors.push(format!(
                "hot_export.wal.max_disk_bytes ({wal_max}) must be within 1MiB..=1024GiB"
            ));
        }
        let wal_seg = h.wal.segment_bytes.as_u64();
        if !(64 * KIB..=64 * MIB).contains(&wal_seg) || wal_seg > wal_max {
            errors.push(format!(
                "hot_export.wal.segment_bytes ({wal_seg}) must be within 64KiB..=64MiB and <= max_disk_bytes"
            ));
        }
        let wal_replay = h.wal.replay_interval.as_duration();
        if wal_replay < Duration::from_millis(50) || wal_replay > Duration::from_mins(1) {
            errors.push(format!(
                "hot_export.wal.replay_interval ({wal_replay:?}) must be within 50ms..=60s"
            ));
        }
        for (name, ov) in [
            ("hot_export.traces", h.traces.as_ref()),
            ("hot_export.metrics", h.metrics.as_ref()),
            ("hot_export.logs", h.logs.as_ref()),
        ] {
            if let Some(o) = ov {
                validate_signal_override(name, o, errors);
            }
        }
    }

    /// `[cold_tap]` with the name of this machine, if it has no other one.
    pub(crate) fn archive(&self) -> ColdTapConfig {
        let mut tap = self.cold_tap.clone();
        if tap.node_id.trim().is_empty() {
            tap.node_id = self.control_plane.worker_name();
        }
        tap
    }

    /// The severity from which logs are always new, if some destination only gets new ones.
    pub(crate) fn only_new_from(&self) -> Option<u8> {
        let asks = self.destinations.sends_only_new();
        asks.then_some(self.logs.always_send_severity)
    }

    /// Settings that are fine but do less than they say, in sentences.
    pub fn warnings(&self) -> Vec<String> {
        let mut out = self.logs.warnings();
        let ingress = &self.ingress;
        let has_token = !ingress.admin_auth_token_env.trim().is_empty()
            || !ingress.admin_auth_token.trim().is_empty();
        // (a machine with a leader only answers to the leader then)
        if !has_token && !self.control_plane.enabled && !ingress.admin_addr.ip().is_loopback() {
            out.push(format!(
                "Whoever reaches {} can read logs and change the settings. Set \
                 ingress.admin_auth_token_env, or ingress.admin_addr = \"127.0.0.1:{}\".",
                ingress.admin_addr,
                ingress.admin_addr.port()
            ));
        }
        for dest in &self.destinations.destinations {
            let in_vain = dest.signals_in_vain();
            if !in_vain.is_empty() {
                out.push(format!(
                    "Destination '{}' ({}) takes no {}, so none go there although its `signals` ask \
                     for them.",
                    dest.name.trim(),
                    dest.kind.as_str(),
                    in_vain.join(" and ")
                ));
            }
            for reason in dest.settings_in_vain() {
                out.push(format!(
                    "A setting of the destination '{}' ({}) does nothing: {reason}.",
                    dest.name.trim(),
                    dest.kind.as_str()
                ));
            }
        }
        if self.destinations.sends_only_new() && !self.cold_tap.keeps_all() {
            out.push(
                "A route has only_new = true, but all logs are sent there. Nothing is held back \
                 until [cold_tap] keeps everything: with enabled = true, on_backpressure = \
                 \"block\" and a spool_dir."
                    .to_owned(),
            );
        }
        out
    }

    fn validate_search(&self, errors: &mut Vec<String>) {
        let s = &self.search;
        if !(1..=256).contains(&s.max_concurrent_requests) {
            errors.push(format!(
                "search.max_concurrent_requests ({}) must be within 1..=256",
                s.max_concurrent_requests
            ));
        }
        let mem = s.memory_budget.as_u64();
        if !(64 * KIB..=16 * GIB).contains(&mem) {
            errors.push(format!(
                "search.memory_budget ({mem}) must be within 64KiB..=16GiB"
            ));
        }
        if !s.cache_dir.trim().is_empty() {
            if s.cache_dir.contains('\0') {
                errors.push("search.cache_dir must not contain NUL bytes".to_owned());
            }
            let cmax = s.cache_max_bytes.as_u64();
            let one_tib = 1024 * GIB;
            if !(64 * KIB..=one_tib).contains(&cmax) {
                errors.push(format!(
                    "search.cache_max_bytes ({cmax}) must be within 64KiB..=1TiB when search.cache_dir is set"
                ));
            }
        }
    }

    fn validate_cold_tap(&self, errors: &mut Vec<String>) {
        let c = &self.cold_tap;
        if !is_valid_cold_destination(&c.destination) {
            errors.push(format!(
                "cold_tap.destination ('{}') must be a valid file:///path or s3://bucket[/prefix] URI",
                c.destination
            ));
        }
        if !c.node_id.is_empty() && !is_safe_node_id(&c.node_id) {
            errors.push(format!(
                "cold_tap.node_id ('{}') must be 1..=64 safe ASCII chars [A-Za-z0-9._-] without '..'",
                c.node_id
            ));
        }
        if !c.endpoint.is_empty() && !is_valid_http_endpoint(&c.endpoint) {
            errors.push(format!(
                "cold_tap.endpoint ('{}') must be empty or a valid http:// or https:// URL",
                c.endpoint
            ));
        }
        if !(1..=22).contains(&c.zstd_level) {
            errors.push(format!(
                "cold_tap.zstd_level ({}) must be within 1..=22",
                c.zstd_level
            ));
        }
        if !(1..=1_000_000).contains(&c.max_rows) {
            errors.push(format!(
                "cold_tap.max_rows ({}) must be within 1..=1000000",
                c.max_rows
            ));
        }
        let max_b = c.max_bytes.as_u64();
        if !(64 * KIB..=512 * MIB).contains(&max_b) {
            errors.push(format!(
                "cold_tap.max_bytes ({max_b}) must be within 64KiB..=512MiB"
            ));
        }
        let flush = c.flush_interval.as_duration();
        if flush < Duration::from_millis(100) || flush > Duration::from_mins(10) {
            errors.push(format!(
                "cold_tap.flush_interval ({flush:?}) must be within 100ms..=600s"
            ));
        }
        if !(16..=65_536).contains(&c.queue_capacity) {
            errors.push(format!(
                "cold_tap.queue_capacity ({}) must be within 16..=65536",
                c.queue_capacity
            ));
        }
        let q_bytes = c.max_queue_bytes.as_u64();
        if !(64 * KIB..=512 * MIB).contains(&q_bytes) {
            errors.push(format!(
                "cold_tap.max_queue_bytes ({q_bytes}) must be within 64KiB..=512MiB"
            ));
        }
        if !matches!(
            c.on_backpressure.trim().to_ascii_lowercase().as_str(),
            "" | "block" | "drop"
        ) {
            errors.push(format!(
                "cold_tap.on_backpressure ('{}') must be 'block' or 'drop'",
                c.on_backpressure
            ));
        }
        if !matches!(
            c.spool_sync_mode.trim().to_ascii_lowercase().as_str(),
            "" | "relaxed" | "fsync"
        ) {
            errors.push(format!(
                "cold_tap.spool_sync_mode ('{}') must be 'relaxed' or 'fsync'",
                c.spool_sync_mode
            ));
        }
        let spool_b = c.spool_max_bytes.as_u64();
        if !(64 * KIB..=256 * GIB).contains(&spool_b) {
            errors.push(format!(
                "cold_tap.spool_max_bytes ({spool_b}) must be within 64KiB..=256GiB"
            ));
        }
        if c.max_retries > 20 {
            errors.push(format!(
                "cold_tap.max_retries ({}) must be <= 20",
                c.max_retries
            ));
        }
    }

    fn validate_cardinality(&self, errors: &mut Vec<String>) {
        let c = &self.cardinality;
        let mem = c.max_cardinality_mem.as_u64();
        if !(MIB..=2 * GIB).contains(&mem) {
            errors.push(format!(
                "cardinality.max_cardinality_mem ({mem}) must be within 1MiB..=2GiB"
            ));
        }
        if !(16..=10_000_000).contains(&c.default_max_label_cardinality) {
            errors.push(format!(
                "cardinality.default_max_label_cardinality ({}) must be within 16..=10000000",
                c.default_max_label_cardinality
            ));
        }
        let win = c.window_interval.as_duration();
        if win < Duration::from_secs(1) || win > Duration::from_hours(24) {
            errors.push(format!(
                "cardinality.window_interval ({win:?}) must be within 1s..=24h"
            ));
        }
        for (metric, &cap) in &c.metric_overrides {
            if metric.trim().is_empty() || !(16..=10_000_000).contains(&cap) {
                errors.push(format!(
                    "cardinality.metric_overrides['{metric}'] ({cap}) must have non-empty name and cap within 16..=10000000"
                ));
            }
        }
    }

    fn validate_logs(&self, errors: &mut Vec<String>) {
        let l = &self.logs;
        if !(64..=65_536).contains(&l.max_templates) {
            errors.push(format!(
                "logs.max_templates ({}) must be within 64..=65536",
                l.max_templates
            ));
        }
        let win = l.fold_window.as_duration();
        if win < Duration::from_millis(100) || win > Duration::from_mins(5) {
            errors.push(format!(
                "logs.fold_window ({win:?}) must be within 100ms..=300s"
            ));
        }
        if !l.similarity_threshold.is_finite() || !(0.1..=1.0).contains(&l.similarity_threshold) {
            errors.push(format!(
                "logs.similarity_threshold ({}) must be within 0.1..=1.0",
                l.similarity_threshold
            ));
        }
        if !(4..=256).contains(&l.max_children_per_node) {
            errors.push(format!(
                "logs.max_children_per_node ({}) must be within 4..=256",
                l.max_children_per_node
            ));
        }
        if l.always_send_severity > 24 {
            errors.push(format!(
                "logs.always_send_severity ({}) must be within 0..=24",
                l.always_send_severity
            ));
        }
        for filter in &l.always_send {
            if let Err(err) =
                crate::pipeline::AlwaysSendFilters::compile(std::slice::from_ref(filter))
            {
                errors.push(format!("logs.always_send: {err}"));
            }
        }
        let quiet = l.quiet_after.as_duration();
        if quiet < Duration::from_secs(1) || quiet > Duration::from_hours(24) {
            errors.push(format!(
                "logs.quiet_after ({quiet:?}) must be within 1s..=24h"
            ));
        }
        if l.passthrough_severity_min > 24 {
            errors.push(format!(
                "logs.passthrough_severity_min ({}) must be within 0..=24",
                l.passthrough_severity_min
            ));
        }
        if !(1..=16_384).contains(&l.batch_max_records) {
            errors.push(format!(
                "logs.batch_max_records ({}) must be within 1..=16384",
                l.batch_max_records
            ));
        }
    }

    fn validate_cluster(&self, errors: &mut Vec<String>) {
        let c = &self.cluster;
        if c.self_id.trim().is_empty() {
            errors.push("cluster.self_id must not be empty".to_owned());
        }
        let hci = c.health_check_interval.as_duration();
        if hci < Duration::from_millis(50) || hci > Duration::from_mins(5) {
            errors.push(format!(
                "cluster.health_check_interval ({hci:?}) must be within 50ms..=300s"
            ));
        }
        let hct = c.health_check_timeout.as_duration();
        if hct < Duration::from_millis(50) || hct > Duration::from_secs(30) {
            errors.push(format!(
                "cluster.health_check_timeout ({hct:?}) must be within 50ms..=30s"
            ));
        }
        if !(1..=20).contains(&c.unhealthy_threshold) {
            errors.push(format!(
                "cluster.unhealthy_threshold ({}) must be within 1..=20",
                c.unhealthy_threshold
            ));
        }
        if !(1..=8_192).contains(&c.forward_batch_max_spans) {
            errors.push(format!(
                "cluster.forward_batch_max_spans ({}) must be within 1..=8192",
                c.forward_batch_max_spans
            ));
        }
        if !(16..=65_536).contains(&c.forward_queue_capacity) {
            errors.push(format!(
                "cluster.forward_queue_capacity ({}) must be within 16..=65536",
                c.forward_queue_capacity
            ));
        }
        let ft = c.forward_timeout.as_duration();
        if ft < Duration::from_millis(50) || ft > Duration::from_secs(30) {
            errors.push(format!(
                "cluster.forward_timeout ({ft:?}) must be within 50ms..=30s"
            ));
        }
        for peer in &c.peers {
            if peer.id.trim().is_empty() {
                errors.push("cluster.peers[].id must not be empty".to_owned());
            }
            if !is_valid_http_endpoint(&peer.otlp_endpoint) {
                errors.push(format!(
                    "cluster.peers['{}'].otlp_endpoint ('{}') must be a valid http:// or https:// URL",
                    peer.id, peer.otlp_endpoint
                ));
            }
            if !is_valid_http_endpoint(&peer.admin_endpoint) {
                errors.push(format!(
                    "cluster.peers['{}'].admin_endpoint ('{}') must be a valid http:// or https:// URL",
                    peer.id, peer.admin_endpoint
                ));
            }
        }
        if c.enabled && c.peers.is_empty() && c.dns_discovery.trim().is_empty() {
            errors.push(
                "cluster.enabled = true requires at least one static peer or cluster.dns_discovery"
                    .to_owned(),
            );
        }
        validate_client_tls("cluster.tls", &c.tls, errors);
    }

    fn validate_transforms(&self, errors: &mut Vec<String>) {
        if self.pii.enabled
            && let Err(err) = crate::pii::PiiFirewall::compile(&self.pii)
        {
            errors.push(format!("pii: {err}"));
        }
        if let Err(err) = self.agents.check() {
            errors.push(format!("agents.{err}"));
        }
        if (self.pipelines.enabled
            || !self.pipelines.routes.is_empty()
            || !self.pipelines.pipelines.is_empty())
            && let Err(err) = crate::pipeline::PipelineEngine::compile(&self.pipelines)
        {
            errors.push(format!("pipelines: {err}"));
        }
        if let Err(err) = self.log_types.check() {
            errors.push(format!("log_types: {err}"));
        }
        if (self.metric_transforms.enabled || !self.metric_transforms.rules.is_empty())
            && let Err(err) = self.metric_transforms.validate()
        {
            errors.push(format!("metric_transforms: {err}"));
        }
        for c in &self.lookups.csv {
            if c.name.trim().is_empty()
                || c.path.trim().is_empty()
                || c.key_column.trim().is_empty()
            {
                errors.push(
                    "lookups.csv entries require non-empty name, path, and key_column".to_owned(),
                );
            }
        }
        for i in &self.lookups.ioc {
            if i.name.trim().is_empty() || i.path.trim().is_empty() {
                errors.push("lookups.ioc entries require non-empty name and path".to_owned());
            }
        }
        for r in &self.lookups.redis {
            if r.name.trim().is_empty() || r.addr.trim().is_empty() {
                errors.push("lookups.redis entries require non-empty name and addr".to_owned());
            }
            let mode = r.mode.trim().to_ascii_lowercase();
            if mode != "get" && mode != "hgetall" {
                errors.push(format!(
                    "lookups.redis '{}' mode must be 'get' or 'hgetall'",
                    r.name
                ));
            }
        }
        for h in &self.lookups.http {
            if h.name.trim().is_empty() || !is_valid_http_endpoint(&h.url_template) {
                errors.push(
                    "lookups.http entries require non-empty name and valid http:// or https:// url_template"
                        .to_owned(),
                );
            }
        }
    }

    fn validate_kafka_source(&self, errors: &mut Vec<String>) {
        let k = &self.sources.kafka;
        if k.enabled && (k.brokers.is_empty() || k.topics.is_empty()) {
            errors.push(
                "sources.kafka requires non-empty brokers and topics when enabled".to_owned(),
            );
        }
        if k.enabled
            && k.value_format.trim().eq_ignore_ascii_case("avro")
            && !is_valid_http_endpoint(&k.schema_registry_url)
        {
            errors.push(
                "sources.kafka.schema_registry_url must be a valid http:// or https:// URL when value_format = \"avro\""
                    .to_owned(),
            );
        }
        let kafka_oauth_url = k.oauth_token_url.trim();
        if !kafka_oauth_url.is_empty() && !is_valid_http_endpoint(kafka_oauth_url) {
            errors.push(format!(
                "sources.kafka.oauth_token_url ('{kafka_oauth_url}') must be a valid http:// or https:// URL"
            ));
        }
        if let Ok(mech) = crate::kafka_auth::SaslMechanism::parse(&k.sasl_mechanism) {
            if k.enabled && mech == crate::kafka_auth::SaslMechanism::OAuthBearer {
                let has_static = !k.oauth_token_env.trim().is_empty()
                    || !k.sasl_password_env.trim().is_empty()
                    || !k.sasl_password.trim().is_empty();
                let has_oauth_url = !kafka_oauth_url.is_empty();
                if has_oauth_url
                    && (k.oauth_client_id.trim().is_empty()
                        || k.oauth_client_secret_env.trim().is_empty())
                {
                    errors.push(
                        "sources.kafka OAUTHBEARER with oauth_token_url requires non-empty oauth_client_id and oauth_client_secret_env"
                            .to_owned(),
                    );
                }
                if !has_static && !has_oauth_url {
                    errors.push(
                        "sources.kafka OAUTHBEARER requires a static token (oauth_token_env / sasl_password_env / sasl_password) or oauth_token_url"
                            .to_owned(),
                    );
                }
            }
            if mech == crate::kafka_auth::SaslMechanism::AwsMskIam {
                if k.aws_region
                    .trim()
                    .bytes()
                    .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
                {
                    errors.push(format!(
                        "sources.kafka.aws_region ('{}') must not contain whitespace",
                        k.aws_region
                    ));
                }
                if k.aws_role_arn
                    .trim()
                    .bytes()
                    .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
                {
                    errors.push(format!(
                        "sources.kafka.aws_role_arn ('{}') must not contain whitespace",
                        k.aws_role_arn
                    ));
                }
            }
        }
    }

    fn validate_sources(&self, errors: &mut Vec<String>) {
        let s = &self.sources;
        self.validate_kafka_source(errors);
        if s.nats.enabled && (s.nats.addr.trim().is_empty() || s.nats.subjects.is_empty()) {
            errors
                .push("sources.nats requires non-empty addr and subjects when enabled".to_owned());
        }
        if s.metrics_line.enabled
            && s.metrics_line.http_addr.trim().is_empty()
            && s.metrics_line.graphite_tcp_addr.trim().is_empty()
        {
            errors.push(
                "sources.metrics_line requires http_addr or graphite_tcp_addr when enabled"
                    .to_owned(),
            );
        }
        if s.gelf.enabled
            && s.gelf.udp_addr.trim().is_empty()
            && s.gelf.tcp_addr.trim().is_empty()
            && s.gelf.http_addr.trim().is_empty()
        {
            errors.push(
                "sources.gelf requires udp_addr, tcp_addr, or http_addr when enabled".to_owned(),
            );
        }
        if s.snmp.enabled && s.snmp.udp_addr.trim().is_empty() {
            errors.push("sources.snmp.udp_addr must be non-empty when enabled".to_owned());
        }
        if s.s3_sqs.enabled && s.s3_sqs.sqs_queue_url.trim().is_empty() {
            errors.push("sources.s3_sqs.sqs_queue_url must be non-empty when enabled".to_owned());
        }
        if s.kinesis.enabled && s.kinesis.stream_name.trim().is_empty() {
            errors.push("sources.kinesis.stream_name must be non-empty when enabled".to_owned());
        }
        if s.pubsub.enabled && s.pubsub.subscription.trim().is_empty() {
            errors.push("sources.pubsub.subscription must be non-empty when enabled".to_owned());
        }
        if s.event_hubs.enabled
            && s.event_hubs.connection_string.trim().is_empty()
            && s.event_hubs.connection_string_env.trim().is_empty()
            && (s.event_hubs.namespace.trim().is_empty()
                || s.event_hubs.event_hub.trim().is_empty())
        {
            errors.push(
                "sources.event_hubs requires connection_string/connection_string_env or non-empty namespace and event_hub when enabled"
                    .to_owned(),
            );
        }
        if s.files.enabled && s.files.paths.is_empty() {
            errors.push("sources.files.paths must be non-empty when enabled".to_owned());
        }
        let paths = s.files.paths.iter().filter(|_| s.files.enabled);
        errors.extend(paths.filter_map(|path| crate::sources::tail::pattern_error(path)));
        if let Err(err) = s.windows_events.validate() {
            errors.push(err);
        }
        if let Err(err) = s.prometheus_scrape.validate() {
            errors.push(err);
        }
        if let Err(err) = s.host_metrics.validate() {
            errors.push(err);
        }
        if let Err(err) = s.journald.validate() {
            errors.push(err);
        }
        if let Err(err) = s.k8s_events.validate() {
            errors.push(err);
        }
        if let Err(err) = s.cloudwatch_logs.validate() {
            errors.push(err);
        }
        if let Err(err) = s.unix_socket.validate() {
            errors.push(err);
        }
        for c in &s.collectors {
            if c.enabled && (c.name.trim().is_empty() || c.url.trim().is_empty()) {
                errors.push(
                    "enabled sources.collectors entries require non-empty name and url".to_owned(),
                );
            }
        }
    }

    #[allow(clippy::too_many_lines)]
    fn validate_destinations(&self, errors: &mut Vec<String>) {
        let d = &self.destinations;
        if !d.enabled {
            return;
        }
        let mut names = std::collections::HashSet::new();
        for dest in &d.destinations {
            if !dest.enabled {
                continue;
            }
            let name = dest.name.trim();
            if name.is_empty() {
                errors.push("enabled destinations entry requires non-empty name".to_owned());
                continue;
            }
            if !names.insert(name.to_owned()) {
                errors.push(format!("duplicate destination name '{name}'"));
            }
            if !dest.kind.has_default_endpoint()
                && dest.endpoint.trim().is_empty()
                && dest.brokers.is_empty()
            {
                errors.push(format!(
                    "destination '{name}' requires non-empty endpoint or brokers"
                ));
            }
            if !matches!(
                dest.on_backpressure.trim().to_ascii_lowercase().as_str(),
                "" | "block" | "drop"
            ) {
                errors.push(format!(
                    "destination '{name}' has invalid on_backpressure '{}' (expected block or drop)",
                    dest.on_backpressure
                ));
            }
            if !matches!(
                dest.wal_mode.trim().to_ascii_lowercase().as_str(),
                "" | "off" | "backpressure" | "on_backpressure" | "always"
            ) {
                errors.push(format!(
                    "destination '{name}' has invalid wal_mode '{}' (expected off, backpressure, on_backpressure, or always)",
                    dest.wal_mode
                ));
            }
            if !matches!(
                dest.wal_sync_mode.trim().to_ascii_lowercase().as_str(),
                "" | "relaxed" | "fsync"
            ) {
                errors.push(format!(
                    "destination '{name}' has invalid wal_sync_mode '{}' (expected relaxed or fsync)",
                    dest.wal_sync_mode
                ));
            }
            for checked in [dest.check_shape(), dest.check_tcp_congestion()] {
                errors.extend(checked.err());
            }
            if dest.kind == crate::destinations::DestinationKind::Clickhouse
                && !matches!(
                    dest.format.trim().to_ascii_lowercase().as_str(),
                    "" | "json_each_row" | "row_binary" | "arrow_stream"
                )
            {
                errors.push(format!(
                    "clickhouse destination '{name}' has invalid format '{}' (expected json_each_row, row_binary, or arrow_stream)",
                    dest.format
                ));
            }
            if dest.kind == crate::destinations::DestinationKind::Databricks {
                crate::destinations::databricks::validate_config_into(
                    dest,
                    !dest.brokers.is_empty(),
                    errors,
                );
            }
            if !matches!(
                dest.auth_mode.trim().to_ascii_lowercase().as_str(),
                "" | "auto" | "none" | "bearer" | "splunk" | "api_key" | "basic" | "aws_sigv4"
            ) {
                errors.push(format!(
                    "destination '{name}' has invalid auth_mode '{}'",
                    dest.auth_mode
                ));
            }
            let dest_oauth_url = dest.oauth_token_url.trim();
            if dest.kind != crate::destinations::DestinationKind::Databricks
                && !dest_oauth_url.is_empty()
                && !is_valid_http_endpoint(dest_oauth_url)
            {
                errors.push(format!(
                    "destination '{name}' oauth_token_url ('{dest_oauth_url}') must be a valid http:// or https:// URL"
                ));
            }
            match crate::kafka_auth::SaslMechanism::parse(&dest.sasl_mechanism) {
                Err(err) => errors.push(format!(
                    "destination '{name}' has invalid sasl_mechanism: {err}"
                )),
                Ok(crate::kafka_auth::SaslMechanism::OAuthBearer) => {
                    let has_static = !dest.oauth_token_env.trim().is_empty()
                        || !dest.password_env.trim().is_empty()
                        || !dest.password.trim().is_empty()
                        || !dest.token_env.trim().is_empty()
                        || !dest.token.trim().is_empty();
                    let has_oauth_url = !dest_oauth_url.is_empty();
                    if has_oauth_url
                        && (dest.oauth_client_id.trim().is_empty()
                            || dest.oauth_client_secret_env.trim().is_empty())
                    {
                        errors.push(format!(
                            "destination '{name}' OAUTHBEARER with oauth_token_url requires non-empty oauth_client_id and oauth_client_secret_env"
                        ));
                    }
                    if !has_static && !has_oauth_url {
                        errors.push(format!(
                            "destination '{name}' OAUTHBEARER requires a static token (oauth_token_env / password_env / password / token_env / token) or oauth_token_url"
                        ));
                    }
                }
                Ok(crate::kafka_auth::SaslMechanism::AwsMskIam) => {
                    if dest
                        .region
                        .trim()
                        .bytes()
                        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
                    {
                        errors.push(format!(
                            "destination '{name}' AWS_MSK_IAM region ('{}') must not contain whitespace",
                            dest.region
                        ));
                    }
                    if dest
                        .aws_role_arn
                        .trim()
                        .bytes()
                        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
                    {
                        errors.push(format!(
                            "destination '{name}' AWS_MSK_IAM aws_role_arn ('{}') must not contain whitespace",
                            dest.aws_role_arn
                        ));
                    }
                }
                Ok(_) => {}
            }
        }
        let outputs: std::collections::HashSet<&str> = self
            .pipelines
            .routes
            .iter()
            .map(|r| r.output.trim())
            .collect();
        if d.asks_for_outputs() && outputs.len() > crate::pipeline::MAX_OUTPUTS {
            errors.push(format!(
                "destinations.routes with match_output work with up to {} different outputs of \
                 [[pipelines.routes]], but there are {}",
                crate::pipeline::MAX_OUTPUTS,
                outputs.len()
            ));
        }
        let off = d.destinations.iter().filter(|dest| !dest.enabled);
        let off: std::collections::HashSet<&str> = off.map(|dest| dest.name.trim()).collect();
        for r in &d.routes {
            if !matches!(
                r.match_signal.trim().to_ascii_lowercase().as_str(),
                "" | "*" | "logs" | "metrics" | "traces"
            ) {
                errors.push(format!(
                    "destinations.routes['{}'] has invalid match_signal '{}'",
                    r.name, r.match_signal
                ));
            }
            if !matches!(
                r.pool_mode.trim().to_ascii_lowercase().as_str(),
                "" | "fanout" | "weighted" | "failover"
            ) {
                errors.push(format!(
                    "destinations.routes['{}'] has invalid pool_mode '{}'",
                    r.name, r.pool_mode
                ));
            }
            for t in &r.targets {
                if !names.contains(t.trim()) && !off.contains(t.trim()) {
                    errors.push(format!(
                        "destinations.routes['{}'] references unknown destination '{t}'",
                        r.name
                    ));
                }
            }
        }
    }

    fn validate_control_plane(&self, errors: &mut Vec<String>) {
        let cp = &self.control_plane;
        if !(16..=16_384).contains(&cp.capture_capacity) {
            errors.push(format!(
                "control_plane.capture_capacity ({}) must be within 16..=16384",
                cp.capture_capacity
            ));
        }
        if !(100..=300_000).contains(&cp.heartbeat_interval_ms) {
            errors.push(format!(
                "control_plane.heartbeat_interval_ms ({}) must be within 100..=300000",
                cp.heartbeat_interval_ms
            ));
        }
        if cp.enabled {
            let candidates = cp.candidate_leader_urls();
            if candidates.is_empty() {
                errors.push(
                    "control_plane requires at least one valid leader_url or leader_urls entry when enabled"
                        .to_owned(),
                );
            }
            for url in &candidates {
                if !is_valid_http_endpoint(url) {
                    errors.push(format!(
                        "control_plane.leader_url ('{url}') must be a valid http:// or https:// URL when enabled"
                    ));
                }
            }
            if !is_safe_node_id(&cp.worker_group) {
                errors.push(format!(
                    "control_plane.worker_group ('{}') must be 1..=64 safe ASCII chars [A-Za-z0-9._-]",
                    cp.worker_group
                ));
            }
            if !cp.worker_id.is_empty() && !is_safe_node_id(&cp.worker_id) {
                errors.push(format!(
                    "control_plane.worker_id ('{}') must be 1..=64 safe ASCII chars [A-Za-z0-9._-]",
                    cp.worker_id
                ));
            }
        }
        validate_client_tls("control_plane.tls", &cp.tls, errors);
    }
}

fn signal_override_non_tls_eq(
    a: Option<&SignalExportOverride>,
    b: Option<&SignalExportOverride>,
) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => {
            x.endpoint == y.endpoint
                && x.protocol == y.protocol
                && x.headers == y.headers
                && x.timeout == y.timeout
                && x.max_retries == y.max_retries
        }
        _ => false,
    }
}

fn hot_export_non_tls_eq(a: &HotExportConfig, b: &HotExportConfig) -> bool {
    a.enabled == b.enabled
        && a.endpoint == b.endpoint
        && a.protocol == b.protocol
        && a.headers == b.headers
        && a.batch_max_spans == b.batch_max_spans
        && a.flush_interval == b.flush_interval
        && a.timeout == b.timeout
        && a.queue_capacity == b.queue_capacity
        && a.max_retries == b.max_retries
        && a.wal == b.wal
        && signal_override_non_tls_eq(a.traces.as_ref(), b.traces.as_ref())
        && signal_override_non_tls_eq(a.metrics.as_ref(), b.metrics.as_ref())
        && signal_override_non_tls_eq(a.logs.as_ref(), b.logs.as_ref())
}

fn cluster_non_tls_eq(a: &ClusterConfig, b: &ClusterConfig) -> bool {
    a.enabled == b.enabled
        && a.self_id == b.self_id
        && a.peers == b.peers
        && a.dns_discovery == b.dns_discovery
        && a.dns_otlp_port == b.dns_otlp_port
        && a.dns_admin_port == b.dns_admin_port
        && a.health_check_interval == b.health_check_interval
        && a.health_check_timeout == b.health_check_timeout
        && a.unhealthy_threshold == b.unhealthy_threshold
        && a.forward_batch_max_spans == b.forward_batch_max_spans
        && a.forward_queue_capacity == b.forward_queue_capacity
        && a.forward_timeout == b.forward_timeout
}

fn validate_signal_override(prefix: &str, ov: &SignalExportOverride, errors: &mut Vec<String>) {
    if let Some(ref ep) = ov.endpoint
        && !is_valid_http_endpoint(ep)
    {
        errors.push(format!(
            "{prefix}.endpoint ('{ep}') must be a valid http:// or https:// URL with a host"
        ));
    }
    if let Some(ref headers) = ov.headers {
        for (k, v) in headers {
            if k.trim().is_empty() || k.contains(['\r', '\n', ':']) || v.contains(['\r', '\n']) {
                errors.push(format!(
                    "{prefix}.headers contains invalid header key or value for '{k}'"
                ));
            }
        }
    }
    if let Some(timeout) = ov.timeout {
        let d = timeout.as_duration();
        if d < Duration::from_millis(100) || d > Duration::from_mins(1) {
            errors.push(format!(
                "{prefix}.timeout ({d:?}) must be within 100ms..=60s"
            ));
        }
    }
    if let Some(retries) = ov.max_retries
        && retries > 20
    {
        errors.push(format!("{prefix}.max_retries ({retries}) must be <= 20"));
    }
    if let Some(ref tls) = ov.tls {
        validate_client_tls(&format!("{prefix}.tls"), tls, errors);
    }
}

fn validate_client_tls(prefix: &str, tls: &ClientTlsConfig, errors: &mut Vec<String>) {
    let has_cert = !tls.cert_path.trim().is_empty();
    let has_key = !tls.key_path.trim().is_empty();
    if has_cert != has_key {
        errors.push(format!(
            "{prefix}.cert_path and {prefix}.key_path must either both be set or both be empty"
        ));
    }
}

/// The path in a `file://` address. On Windows, `file:///C:/logs` is the folder `C:/logs`.
pub fn local_path(address: &str) -> Option<&str> {
    let path = address.strip_prefix("file://")?;
    let drive = path.strip_prefix('/').filter(|rest| {
        cfg!(windows)
            && matches!(rest.as_bytes(), [letter, b':', ..] if letter.is_ascii_alphabetic())
    });
    Some(drive.unwrap_or(path))
}

fn is_valid_cold_destination(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.contains(char::is_whitespace) {
        return false;
    }
    if let Some(path) = trimmed.strip_prefix("file://") {
        return path.starts_with('/') && path.len() > 1 && !path.contains("..");
    }
    if let Some(rest) = trimmed
        .strip_prefix("s3://")
        .or_else(|| trimmed.strip_prefix("gs://"))
        .or_else(|| trimmed.strip_prefix("az://"))
    {
        let bucket = rest.split('/').next().unwrap_or("");
        return bucket.len() >= 3
            && bucket.len() <= 63
            && bucket
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
            && !rest.contains("..");
    }
    false
}

fn is_safe_node_id(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 64
        && !raw.contains("..")
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn addrs_collide(a: SocketAddr, b: SocketAddr) -> bool {
    if a.port() == 0 || b.port() == 0 || a.port() != b.port() {
        return false;
    }
    a.ip() == b.ip() || a.ip().is_unspecified() || b.ip().is_unspecified()
}

fn is_valid_http_endpoint(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.contains(char::is_whitespace) {
        return false;
    }
    let Some(rest) = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
    else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or("");
    let host = if authority.starts_with('[') {
        authority
            .split(']')
            .next()
            .unwrap_or("")
            .trim_start_matches('[')
    } else {
        authority.split(':').next().unwrap_or("")
    };
    !host.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[cfg(unix)]
    #[test]
    fn a_file_address_is_a_path() {
        assert_eq!(local_path("file:///var/logs"), Some("/var/logs"));
        assert_eq!(local_path("s3://logs"), None);
        let drive = if cfg!(windows) { "C:/logs" } else { "/C:/logs" };
        assert_eq!(local_path("file:///C:/logs"), Some(drive));
    }

    #[test]
    fn state_is_kept_where_this_user_may_write() {
        let dir = std::env::temp_dir().join(format!("hallow-state-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // Nobody, not even root, can make a folder inside a file.
        std::fs::write(dir.join("file"), "").unwrap();
        let (free, closed) = (dir.join("lib/hallow"), dir.join("file/hallow"));
        let home = dir.join("home");
        let found = |vars: &[(&str, &Path)], usual: &Path| {
            let var = |name: &str| vars.iter().find(|(key, _)| *key == name);
            let env =
                |name: &str| var(name).map_or_else(String::new, |v| v.1.display().to_string());
            find_state_dir(env, usual)
        };
        let systemd = Path::new("/run/a:/run/b");
        let at_home = home.join(".local/state/hallow");
        for (vars, usual, expected) in [
            (
                vec![("STATE_DIRECTORY", systemd)],
                &free,
                Path::new("/run/a"),
            ),
            (vec![("HOME", home.as_path())], &free, free.as_path()),
            (vec![("HOME", home.as_path())], &closed, at_home.as_path()),
            (
                vec![("XDG_STATE_HOME", home.as_path())],
                &closed,
                &home.join("hallow"),
            ),
            (vec![("HOME", closed.as_path())], &closed, closed.as_path()),
            (vec![], &closed, closed.as_path()),
        ] {
            assert_eq!(found(&vars, usual), expected, "{vars:?}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_machine_knows_its_own_archive_files() {
        let mut cfg = HallowConfig::default();
        cfg.control_plane.worker_id = "web-1".to_owned();
        let tap = cfg.archive();
        for (name, is_own) in [
            ("web-1.0a1b2c-1798516877697-000001.parquet", true),
            ("web-1-1798516877697-000001.parquet", true),
            ("web-10.0a1b2c-1798516877697-000001.parquet", false),
            ("web-1.example-1798516877697-000001.parquet", false),
            ("old-web-1.0a1b2c-1798516877697-000001.parquet", false),
            ("logs.parquet", false),
        ] {
            assert_eq!(tap.wrote(name), is_own, "{name}");
        }
        cfg.cold_tap.node_id = "edge".to_owned();
        assert!(cfg.archive().wrote("edge.0a1b2c-1-000001.parquet"));
    }

    #[test]
    fn default_config_is_valid() {
        let cfg = HallowConfig::default();
        assert!(cfg.validate().is_ok());
        assert_eq!(cfg.arena.max_trace_mem.as_u64(), 512 * MIB);
        assert_eq!(cfg.hot_export.protocol, ExportProtocol::Grpc);
    }

    #[test]
    fn byte_size_parses_all_units_and_rejects_bad_inputs() {
        assert_eq!(ByteSize::parse("1024").unwrap().as_u64(), 1024);
        assert_eq!(ByteSize::parse("64B").unwrap().as_u64(), 64);
        assert_eq!(ByteSize::parse("16KiB").unwrap().as_u64(), 16 * KIB);
        assert_eq!(ByteSize::parse("512MiB").unwrap().as_u64(), 512 * MIB);
        assert_eq!(ByteSize::parse("2GiB").unwrap().as_u64(), 2 * GIB);
        assert_eq!(ByteSize::parse("4mb").unwrap().as_u64(), 4 * MIB);

        assert!(ByteSize::parse("").is_err());
        assert!(ByteSize::parse("MiB").is_err());
        assert!(ByteSize::parse("999999999999999999999999999").is_err());
        assert_eq!(ByteSize::parse("16TiB").unwrap().as_u64(), 16_384 * GIB);
        assert_eq!(ByteSize::parse("1.5GiB").unwrap().as_u64(), 1_536 * MIB);
        for bad in ["1.2.3MiB", ".", "16XiB", "-1KiB", "20000000TiB"] {
            assert!(ByteSize::parse(bad).is_err(), "{bad}");
        }
        assert!(ByteSize::parse("18446744073709551615GiB").is_err());
    }

    #[test]
    fn byte_size_deserializes_integer_and_rejects_negative() {
        let ok = HallowConfig::from_toml_str("[arena]\nmax_trace_mem = 33554432\n").unwrap();
        assert_eq!(ok.arena.max_trace_mem.as_u64(), 32 * MIB);

        let neg = HallowConfig::from_toml_str("[arena]\nmax_trace_mem = -1\n");
        assert!(matches!(neg, Err(ConfigError::Parse(_))));

        let bad_type = HallowConfig::from_toml_str("[arena]\nmax_trace_mem = true\n");
        assert!(matches!(bad_type, Err(ConfigError::Parse(_))));
    }

    #[test]
    fn duration_parses_all_units_and_rejects_bad_inputs() {
        assert_eq!(
            HumanDuration::parse("250ms").unwrap().as_duration(),
            Duration::from_millis(250)
        );
        assert_eq!(
            HumanDuration::parse("10s").unwrap().as_duration(),
            Duration::from_secs(10)
        );
        assert_eq!(
            HumanDuration::parse("2m").unwrap().as_duration(),
            Duration::from_mins(2)
        );
        assert_eq!(
            HumanDuration::parse("1h").unwrap().as_duration(),
            Duration::from_hours(1)
        );

        assert_eq!(
            HumanDuration::parse("1.5h").unwrap().as_duration(),
            Duration::from_mins(90)
        );
        assert!(HumanDuration::parse("1.5.s").is_err());
        assert!(HumanDuration::parse("").is_err());
        assert!(HumanDuration::parse("s").is_err());
        assert_eq!(
            HumanDuration::parse("7d").unwrap().as_duration(),
            Duration::from_hours(7 * 24)
        );
        assert!(HumanDuration::parse("2w").is_err());
        assert!(HumanDuration::parse("18446744073709551615d").is_err());
        assert!(HumanDuration::parse("999999999999999999999999s").is_err());
        assert!(HumanDuration::parse("18446744073709551615m").is_err());
        assert!(HumanDuration::parse("18446744073709551615h").is_err());
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let res = HallowConfig::from_toml_str("[arena]\ntypo_field = 123\n");
        assert!(matches!(res, Err(ConfigError::Parse(_))));
        assert!(res.unwrap_err().to_string().contains("invalid config TOML"));
    }

    #[test]
    fn valid_full_toml_parses_and_validates() {
        let toml = r#"
[ingress]
grpc_addr = "127.0.0.1:4317"
http_addr = "127.0.0.1:4318"
admin_addr = "127.0.0.1:9090"
max_request_bytes = "8MiB"
max_decompressed_bytes = "32MiB"
ingest_queue_capacity = 2048
max_ingest_queue_bytes = "16MiB"

[arena]
max_trace_mem = "128MiB"
decision_wait = "15s"
late_span_window = "3s"
evict_watermark = 0.85
target_watermark = 0.70
max_single_span_bytes = "128KiB"
max_spans_per_trace = 5000

[sampling]
keep_errors = true
keep_http_5xx = true
latency_threshold = "1500ms"
probabilistic_rate = 0.10
target_traces_per_sec = 5000

[red_metrics]
enabled = true
flush_interval = "5s"
max_series = 5000

[hot_export]
endpoint = "https://[::1]:4317/v1/traces"
protocol = "http"
batch_max_spans = 1024
flush_interval = "500ms"
timeout = "3s"
queue_capacity = 512
max_retries = 3

[hot_export.headers]
dd-api-key = "test-placeholder"

[cold_tap]
enabled = true
destination = "s3://hallow-prod-lake/traces"
node_id = "hallow-us-east-1a"
region = "us-east-1"
zstd_level = 3
max_rows = 32768
max_bytes = "16MiB"
flush_interval = "15s"
queue_capacity = 128
max_queue_bytes = "16MiB"
max_retries = 4

[cardinality]
enabled = true
max_cardinality_mem = "8MiB"
default_max_label_cardinality = 500
window_interval = "60s"
action = "rewrite_overflow"
allowlist_keys = ["service.name", "env"]

[cardinality.metric_overrides]
http_requests_total = 2000

[logs]
enabled = true
max_templates = 2048
fold_window = "5s"
similarity_threshold = 0.6
max_children_per_node = 32
passthrough_severity_min = 21
batch_max_records = 256
"#;
        let cfg = HallowConfig::from_toml_str(toml).unwrap();
        assert_eq!(cfg.arena.max_trace_mem.as_u64(), 128 * MIB);
        assert_eq!(cfg.hot_export.protocol, ExportProtocol::Http);
        assert_eq!(
            cfg.hot_export.headers.get("dd-api-key").unwrap(),
            "test-placeholder"
        );
    }

    #[test]
    fn port_collisions_and_ephemeral_ports_handled_accurately() {
        // Ephemeral port 0 never collides.
        let mut cfg = HallowConfig::default();
        cfg.ingress.grpc_addr = SocketAddr::from(([127, 0, 0, 1], 0));
        cfg.ingress.http_addr = SocketAddr::from(([127, 0, 0, 1], 0));
        cfg.ingress.admin_addr = SocketAddr::from(([127, 0, 0, 1], 0));
        assert!(cfg.validate().is_ok());

        // Same port on 0.0.0.0 and 127.0.0.1 collides.
        let mut collide = HallowConfig::default();
        collide.ingress.grpc_addr = SocketAddr::from(([0, 0, 0, 0], 4317));
        collide.ingress.http_addr = SocketAddr::from(([127, 0, 0, 1], 4317));
        collide.ingress.admin_addr = SocketAddr::from(([127, 0, 0, 1], 4317));
        let err = collide.validate().unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("grpc_addr"));
        assert!(msg.contains("http_addr"));
        assert!(msg.contains("admin_addr"));
    }

    #[test]
    fn validation_catches_every_out_of_bounds_field() {
        let mut cfg = HallowConfig::default();
        cfg.ingress.max_request_bytes = ByteSize::bytes(1024);
        cfg.ingress.max_decompressed_bytes = ByteSize::bytes(512);
        cfg.ingress.ingest_queue_capacity = 4;
        cfg.ingress.max_ingest_queue_bytes = ByteSize::bytes(2 * GIB);
        cfg.logging.rate_limit_interval = HumanDuration::from_duration(Duration::from_secs(999));
        cfg.ingress.shutdown_grace_period = HumanDuration::from_millis_helper(5);
        cfg.ingress.tls.enabled = true;
        cfg.hot_export.tls.cert_path = "/tmp/only-cert.pem".to_owned();
        cfg.cluster.tls.key_path = "/tmp/only-key.pem".to_owned();
        cfg.arena.max_trace_mem = ByteSize::bytes(MIB);
        cfg.arena.decision_wait = HumanDuration::from_duration(Duration::from_millis(10));
        cfg.arena.late_span_window = HumanDuration::from_duration(Duration::from_secs(999));
        cfg.arena.evict_watermark = 0.99;
        cfg.arena.target_watermark = 0.99;
        cfg.arena.max_single_span_bytes = ByteSize::bytes(10 * MIB);
        cfg.arena.max_spans_per_trace = 0;
        cfg.sampling.latency_threshold = HumanDuration::from_duration(Duration::from_secs(0));
        cfg.sampling.probabilistic_rate = f64::NAN;
        cfg.sampling.target_traces_per_sec = 20_000_000;
        cfg.red_metrics.flush_interval = HumanDuration::from_duration(Duration::from_millis(500));
        cfg.red_metrics.max_series = 1;
        cfg.hot_export.endpoint = "ftp://invalid host".to_owned();
        cfg.hot_export
            .headers
            .insert("bad\r\nkey".to_owned(), "val".to_owned());
        cfg.hot_export.batch_max_spans = 0;
        cfg.hot_export.flush_interval = HumanDuration::from_millis_helper(10);
        cfg.hot_export.timeout = HumanDuration::from_millis_helper(10);
        cfg.hot_export.queue_capacity = 2;
        cfg.hot_export.max_retries = 50;
        cfg.hot_export.wal.enabled = true;
        cfg.hot_export.wal.dir = String::new();
        cfg.hot_export.wal.max_disk_bytes = ByteSize::bytes(1024);
        cfg.hot_export.wal.segment_bytes = ByteSize::bytes(1024);
        cfg.hot_export.wal.replay_interval = HumanDuration::from_millis_helper(5);
        cfg.hot_export.traces = Some(SignalExportOverride {
            endpoint: Some("ftp://bad".to_owned()),
            protocol: Some(ExportProtocol::Http),
            headers: Some(BTreeMap::from([("bad\r\n".to_owned(), "v".to_owned())])),
            timeout: Some(HumanDuration::from_millis_helper(5)),
            max_retries: Some(99),
            tls: Some(ClientTlsConfig {
                ca_path: String::new(),
                cert_path: "/only-cert.pem".to_owned(),
                ..ClientTlsConfig::default()
            }),
        });
        cfg.cold_tap.destination = "ftp://invalid".to_owned();
        cfg.cold_tap.node_id = "../escape".to_owned();
        cfg.cold_tap.endpoint = "bad://url".to_owned();
        cfg.cold_tap.zstd_level = 99;
        cfg.cold_tap.max_rows = 0;
        cfg.cold_tap.max_bytes = ByteSize::bytes(1024);
        cfg.cold_tap.flush_interval = HumanDuration::from_millis_helper(10);
        cfg.cold_tap.queue_capacity = 1;
        cfg.cold_tap.max_queue_bytes = ByteSize::bytes(1024);
        cfg.cold_tap.max_retries = 99;
        cfg.cardinality.max_cardinality_mem = ByteSize::bytes(1024);
        cfg.cardinality.default_max_label_cardinality = 2;
        cfg.cardinality.window_interval = HumanDuration::from_millis_helper(100);
        cfg.cardinality.metric_overrides.insert("m".to_owned(), 1);
        cfg.logs.max_templates = 8;
        cfg.logs.fold_window = HumanDuration::from_millis_helper(10);
        cfg.logs.similarity_threshold = f64::NAN;
        cfg.logs.max_children_per_node = 1;
        cfg.logs.passthrough_severity_min = 99;
        cfg.logs.batch_max_records = 0;
        cfg.cluster.enabled = true;
        cfg.cluster.self_id = String::new();
        cfg.cluster.health_check_interval = HumanDuration::from_millis_helper(5);
        cfg.cluster.health_check_timeout = HumanDuration::from_millis_helper(5);
        cfg.cluster.unhealthy_threshold = 0;
        cfg.cluster.forward_batch_max_spans = 0;
        cfg.cluster.forward_queue_capacity = 2;
        cfg.cluster.forward_timeout = HumanDuration::from_millis_helper(5);
        cfg.cluster.peers.push(PeerConfig {
            id: String::new(),
            otlp_endpoint: "bad://1".to_owned(),
            admin_endpoint: "bad://2".to_owned(),
        });

        let Err(ConfigError::Validation(errs)) = cfg.validate() else {
            panic!("expected validation errors");
        };
        assert!(errs.len() >= 48, "got only {} errors: {errs:?}", errs.len());
    }

    #[test]
    fn endpoint_validator_rejects_bad_urls() {
        assert!(is_valid_http_endpoint("http://localhost:4317"));
        assert!(is_valid_http_endpoint("https://otel.example.com/v1/traces"));
        assert!(is_valid_http_endpoint("http://[::1]:4317"));
        assert!(!is_valid_http_endpoint("grpc://localhost:4317"));
        assert!(!is_valid_http_endpoint("http://"));
        assert!(!is_valid_http_endpoint("http://:4317"));
        assert!(!is_valid_http_endpoint("http://bad host:4317"));
    }

    #[test]
    fn from_file_reads_valid_and_reports_missing_file() {
        let missing = PathBuf::from("/tmp/hallow-definitely-does-not-exist-987654.toml");
        let err = HallowConfig::from_file(&missing).unwrap_err();
        assert!(matches!(err, ConfigError::Io { .. }));
        assert!(err.to_string().contains("failed to read config"));

        let tmp = std::env::temp_dir().join(format!("hallow-cfg-test-{}.toml", std::process::id()));
        fs::write(&tmp, "[sampling]\nprobabilistic_rate = 0.25\n").unwrap();
        let cfg = HallowConfig::from_file(&tmp).unwrap();
        let _ = fs::remove_file(&tmp);
        assert!((cfg.sampling.probabilistic_rate - 0.25).abs() < f64::EPSILON);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn reload_compatibility_allows_live_policies_and_rejects_immutable_fields() {
        let base = HallowConfig::default();

        // Changing hot-reloadable policy fields across sampling, arena timing, red_metrics,
        // cardinality, and logs must be allowed cleanly.
        let mut live = base.clone();
        live.sampling.probabilistic_rate = 0.75;
        live.sampling.target_traces_per_sec = 500;
        live.sampling.keep_errors = false;
        live.arena.decision_wait = HumanDuration::from_duration(Duration::from_secs(3));
        live.red_metrics.enabled = false;
        live.cardinality.default_max_label_cardinality = 50;
        live.cardinality.action = CardinalityAction::DropTag;
        live.logs.enabled = false;
        live.logs.similarity_threshold = 0.8;
        assert!(base.check_reload_compatibility(&live).is_ok());

        // Changing every startup-bound/immutable section must be rejected with clear diagnostics.
        let mut bad = base.clone();
        bad.ingress.max_request_bytes = ByteSize::bytes(8 * MIB);
        bad.arena.max_trace_mem = ByteSize::bytes(64 * MIB);
        bad.arena.late_span_window = HumanDuration::from_duration(Duration::from_secs(10));
        bad.arena.max_single_span_bytes = ByteSize::bytes(128 * KIB);
        bad.arena.max_spans_per_trace = 500;
        bad.red_metrics.max_series = 500;
        bad.hot_export.endpoint = "http://127.0.0.1:9999".to_owned();
        bad.cold_tap.enabled = true;
        bad.cardinality.max_cardinality_mem = ByteSize::bytes(32 * MIB);
        bad.logs.max_templates = 1024;
        bad.cluster.enabled = true;

        let errs = base.check_reload_compatibility(&bad).unwrap_err();
        assert_eq!(errs.len(), 11);

        let mut shard_bad = base.clone();
        shard_bad.ingress.engine_shards = 4;
        assert!(base.check_reload_compatibility(&shard_bad).is_err());
        assert_eq!(shard_bad.ingress.resolved_engine_shards(512 * MIB), 4);
        assert_eq!(shard_bad.ingress.resolved_engine_shards(8 * MIB), 2);
        assert!(base.ingress.resolved_engine_shards(512 * MIB) >= 1);

        let mut reuse_bad = base.clone();
        reuse_bad.ingress.reuse_port = false;
        assert!(base.check_reload_compatibility(&reuse_bad).is_err());

        let mut pin_bad = base.clone();
        pin_bad.ingress.pin_shard_cores = false;
        assert!(base.check_reload_compatibility(&pin_bad).is_err());

        let mut invalid_shards = base;
        invalid_shards.ingress.engine_shards = 65;
        assert!(invalid_shards.validate().is_err());

        // Transform validation error branches (PII, pipelines, CSV/IOC lookup entries)
        let bad_transforms = HallowConfig::from_toml_str(
            r#"
[pii]
enabled = true
default_action = "ff1_encrypt"
ff1_key_hex = "bad"

[lookups]
[[lookups.csv]]
name = ""
path = ""
key_column = ""
[[lookups.ioc]]
name = ""
path = ""
[[lookups.redis]]
name = ""
addr = ""
mode = "bogus"
[[lookups.http]]
name = ""
url_template = "ftp://bad"

[pipelines]
enabled = true
[[pipelines.routes]]
name = "r"
pipeline = "missing"
"#,
        );
        let Err(ConfigError::Validation(errs)) = bad_transforms else {
            panic!("expected Validation error");
        };
        assert!(errs.len() >= 7);

        // Sources validation error branches (kafka, s3_sqs, kinesis, pubsub, event_hubs, files, collectors)
        let bad_sources = HallowConfig::from_toml_str(
            r#"
[sources.kafka]
enabled = true
value_format = "avro"
schema_registry_url = "ftp://bad"

[sources.nats]
enabled = true
addr = ""

[sources.metrics_line]
enabled = true
http_addr = ""
graphite_tcp_addr = ""

[sources.gelf]
enabled = true
udp_addr = ""
tcp_addr = ""
http_addr = ""

[sources.snmp]
enabled = true
udp_addr = ""

[sources.s3_sqs]
enabled = true

[sources.kinesis]
enabled = true

[sources.pubsub]
enabled = true

[sources.event_hubs]
enabled = true

[sources.files]
enabled = true

[[sources.collectors]]
enabled = true
name = ""
url = ""
"#,
        );
        let Err(ConfigError::Validation(src_errs)) = bad_sources else {
            panic!("expected sources Validation error");
        };
        assert_eq!(src_errs.len(), 12);

        // Destinations validation error branches + reload immutability + hot_export.enabled = false
        let bad_dests = HallowConfig::from_toml_str(
            r#"
[hot_export]
enabled = false
endpoint = "not-checked-when-disabled"

[destinations]
enabled = true

[[destinations.destinations]]
name = ""
enabled = true
endpoint = "http://127.0.0.1:8123"

[[destinations.destinations]]
name = "off_dest"
enabled = false

[[destinations.destinations]]
name = "d1"
endpoint = ""
on_backpressure = "bogus"
wal_mode = "bogus"

[[destinations.destinations]]
name = "d1"
endpoint = "http://127.0.0.1:8123"

[[destinations.destinations]]
name = "ch_bad"
kind = "clickhouse"
endpoint = "http://127.0.0.1:8123"
format = "xml"

[[destinations.routes]]
name = "bad_r"
match_signal = "bogus_sig"
pool_mode = "bogus_pool"
targets = ["missing_dest"]
"#,
        );
        let Err(ConfigError::Validation(dest_errs)) = bad_dests else {
            panic!("expected destinations Validation error");
        };
        assert!(dest_errs.len() >= 7, "errs={dest_errs:?}");

        let base_d = HallowConfig::default();
        let mut changed_d = base_d.clone();
        changed_d.destinations.enabled = true;
        assert!(base_d.check_reload_compatibility(&changed_d).is_ok());

        // Edge profile + arena.enabled = false + sasl_mechanism / tail_workers validation
        let mut edge = HallowConfig::default();
        edge.apply_edge_profile();
        assert!(!edge.arena.enabled);
        assert!(!edge.red_metrics.enabled);
        assert!(!edge.cardinality.enabled);
        assert_eq!(edge.resolved_shards(), 2);
        assert!(edge.validate().is_ok());

        let mut arena_toggled = HallowConfig::default();
        arena_toggled.arena.enabled = false;
        assert!(base_d.check_reload_compatibility(&arena_toggled).is_err());

        let mut auto_edge = HallowConfig::default();
        auto_edge.arena.enabled = false;
        auto_edge.ingress.engine_shards = 0;
        assert!((1..=4).contains(&auto_edge.resolved_shards()));

        let bad_m24 = HallowConfig::from_toml_str(
            r#"
[sources.files]
tail_workers = 99
[sources.kafka]
sasl_mechanism = "KERBEROS_FAKE"
[destinations]
enabled = true
[[destinations.destinations]]
name = "k1"
kind = "kafka"
endpoint = "127.0.0.1:9092"
sasl_mechanism = "BOGUS"
"#,
        );
        let Err(ConfigError::Validation(m24_errs)) = bad_m24 else {
            panic!("expected M24 validation errors");
        };
        assert!(m24_errs.len() >= 3, "m24_errs={m24_errs:?}");

        // M27: Kafka OAUTHBEARER and AWS_MSK_IAM config validation (positive + negative)
        let ok_m27 = HallowConfig::from_toml_str(
            r#"
[sources.kafka]
enabled = true
brokers = ["b-1.msk.us-east-1.amazonaws.com:9098"]
topics = ["events"]
sasl_mechanism = "AWS_MSK_IAM"
aws_region = "us-east-1"
aws_role_arn = "arn:aws:iam::123456789012:role/kafka-reader"

[destinations]
enabled = true
[[destinations.destinations]]
name = "msk_out"
kind = "kafka"
brokers = ["b-1.msk.us-east-1.amazonaws.com:9098"]
topic = "events-out"
sasl_mechanism = "AWS_MSK_IAM"

[[destinations.destinations]]
name = "oauth_static"
kind = "redpanda"
brokers = ["rp.internal:9092"]
topic = "events-oauth"
sasl_mechanism = "OAUTHBEARER"
oauth_token_env = "KAFKA_STATIC_TOKEN"

[[destinations.destinations]]
name = "oauth_cc"
kind = "kafka"
brokers = ["rp.internal:9092"]
topic = "events-oauth2"
sasl_mechanism = "OAUTHBEARER"
oauth_token_url = "https://idp.example.com/oauth2/token"
oauth_client_id = "cid"
oauth_client_secret_env = "OAUTH_SECRET"
oauth_scope = "kafka:write"
"#,
        );
        assert!(ok_m27.is_ok(), "unexpected error: {ok_m27:?}");

        let bad_m27 = HallowConfig::from_toml_str(
            r#"
[sources.kafka]
enabled = true
brokers = ["b:9092"]
topics = ["t"]
sasl_mechanism = "OAUTHBEARER"
oauth_token_url = "ftp://bad"

[destinations]
enabled = true
[[destinations.destinations]]
name = "d_oauth_missing"
kind = "kafka"
brokers = ["b:9092"]
sasl_mechanism = "OAUTHBEARER"

[[destinations.destinations]]
name = "d_oauth_partial"
kind = "kafka"
brokers = ["b:9092"]
sasl_mechanism = "OAUTHBEARER"
oauth_token_url = "https://idp.example.com/token"

[[destinations.destinations]]
name = "d_msk_bad"
kind = "kafka"
brokers = ["b:9092"]
sasl_mechanism = "AWS_MSK_IAM"
region = "us east 1"
aws_role_arn = "arn:aws:iam::123:role/bad role"
"#,
        );
        let Err(ConfigError::Validation(m27_errs)) = bad_m27 else {
            panic!("expected M27 validation errors");
        };
        assert!(m27_errs.len() >= 6, "m27_errs={m27_errs:?}");
    }

    #[test]
    fn search_config_defaults_parsing_and_validation() {
        let def = HallowConfig::default();
        assert_eq!(def.search.max_concurrent_requests, 128);
        assert_eq!(def.search.memory_budget.as_u64(), 128 * MIB);
        assert!(def.search.cache_dir.is_empty());
        assert_eq!(def.search.cache_max_bytes.as_u64(), GIB);
        def.validate().unwrap();

        let parsed = HallowConfig::from_toml_str(
            r#"
[search]
max_concurrent_requests = 8
memory_budget = "64MiB"
cache_dir = "/tmp/hallow-search-cache"
cache_max_bytes = "2GiB"
"#,
        )
        .unwrap();
        assert_eq!(parsed.search.max_concurrent_requests, 8);
        assert_eq!(parsed.search.memory_budget.as_u64(), 64 * MIB);
        assert_eq!(parsed.search.cache_dir, "/tmp/hallow-search-cache");
        assert_eq!(parsed.search.cache_max_bytes.as_u64(), 2 * GIB);

        let bad = HallowConfig::from_toml_str(
            r#"
[search]
max_concurrent_requests = 0
memory_budget = "1KiB"
cache_dir = "/tmp/hallow-bad-cache"
cache_max_bytes = "1KiB"
"#,
        );
        let Err(ConfigError::Validation(errs)) = bad else {
            panic!("expected search validation errors");
        };
        assert_eq!(errs.len(), 3, "errs={errs:?}");
    }

    #[test]
    fn logs_always_send_parses_and_rejects_bad_filters() {
        assert!(HallowConfig::default().logs.always_send.is_empty());

        let ok = HallowConfig::from_toml_str(
            r#"
[logs]
always_send = [
    'service == "payments"',
    'severity >= 9',
    'body ~= "order-[0-9]+"',
]
"#,
        )
        .unwrap();
        assert_eq!(ok.logs.always_send.len(), 3);

        let bad_expr = "service ==";
        let bad_re = r#"body ~= "[unclosed""#;
        let raw = format!(
            "[logs]\nalways_send = [{}, {}]\n",
            toml::Value::from(bad_expr),
            toml::Value::from(bad_re),
        );
        let Err(ConfigError::Validation(errs)) = HallowConfig::from_toml_str(&raw) else {
            panic!("expected always_send validation errors");
        };
        assert!(
            errs.iter().any(|e| e.contains(bad_expr)),
            "error must name failing filter: {errs:?}"
        );
        assert!(
            errs.iter().any(|e| e.contains(bad_re)),
            "error must name failing regex filter: {errs:?}"
        );
    }

    impl HumanDuration {
        fn from_millis_helper(ms: u64) -> Self {
            Self(Duration::from_millis(ms))
        }
    }
}
