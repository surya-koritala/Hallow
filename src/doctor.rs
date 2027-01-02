#![forbid(unsafe_code)]
//! Preflight host and configuration diagnostics (`hallow doctor`).
//!
//! Validates configuration invariants, container cgroup memory sizing against Hallow's
//! empirical `512 MiB` container rule, local storage path writability and Linux `tmpfs`
//! hazards, `io_uring` build & `RLIMIT_MEMLOCK` readiness, open file descriptor limits,
//! TLS PEM readability, and `env://` / `file://` / `*_env` secret references without
//! ever echoing secret values.

use crate::config::{ClientTlsConfig, HallowConfig, ServerTlsConfig};
use crate::control::secrets::{is_remote_reference, read_all};
use crate::destinations::push_json_str;
use crate::io_uring_transport::{IoUringConfig, is_io_uring_enabled};
use crate::tls::is_fips_enabled;
use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;
const GIB: u64 = 1024 * MIB;

/// Empirical base runtime RAM overhead reserved for Tokio worker stacks, socket buffers,
/// TLS sessions, and allocator slabs alongside configured fixed arenas and queues.
const BASE_RUNTIME_OVERHEAD_BYTES: u64 = 64 * MIB;

/// Recommended minimum soft `RLIMIT_NOFILE` for concurrent telemetry ingress & fan-out.
const MIN_RECOMMENDED_NOFILE: u64 = 8_192;

/// Maximum secret file size checked by `file://` preflight probes (matches `SecretsResolver`).
const MAX_SECRET_FILE_BYTES: usize = 64 * 1024;

/// Cgroup v1 sentinel threshold above which `memory.limit_in_bytes` represents "unlimited".
const CGROUP_V1_UNLIMITED_THRESHOLD: u64 = 1u64 << 50;

static PROBE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Outcome severity for a single preflight diagnostic check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
}

impl CheckStatus {
    /// Lowercase machine-readable status string (`"pass"`, `"warn"`, `"fail"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Warn => "warn",
            Self::Fail => "fail",
        }
    }

    /// Uppercase terminal badge (`"PASS"`, `"WARN"`, `"FAIL"`).
    pub const fn badge(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
        }
    }
}

impl fmt::Display for CheckStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Single diagnostic check result produced by `hallow doctor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoctorCheck {
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
    pub remediation: String,
}

impl DoctorCheck {
    fn pass(name: &str, detail: impl Into<String>) -> Self {
        Self {
            name: name.to_owned(),
            status: CheckStatus::Pass,
            detail: detail.into(),
            remediation: String::new(),
        }
    }

    fn warn(name: &str, detail: impl Into<String>, remediation: impl Into<String>) -> Self {
        Self {
            name: name.to_owned(),
            status: CheckStatus::Warn,
            detail: detail.into(),
            remediation: remediation.into(),
        }
    }

    fn fail(name: &str, detail: impl Into<String>, remediation: impl Into<String>) -> Self {
        Self {
            name: name.to_owned(),
            status: CheckStatus::Fail,
            detail: detail.into(),
            remediation: remediation.into(),
        }
    }
}

/// Complete preflight diagnostic report returned by [`run_doctor`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DoctorReport {
    pub checks: Vec<DoctorCheck>,
}

impl DoctorReport {
    /// Number of checks with [`CheckStatus::Pass`].
    pub fn pass_count(&self) -> usize {
        self.checks
            .iter()
            .filter(|c| c.status == CheckStatus::Pass)
            .count()
    }

    /// Number of checks with [`CheckStatus::Warn`].
    pub fn warn_count(&self) -> usize {
        self.checks
            .iter()
            .filter(|c| c.status == CheckStatus::Warn)
            .count()
    }

    /// Number of checks with [`CheckStatus::Fail`].
    pub fn fail_count(&self) -> usize {
        self.checks
            .iter()
            .filter(|c| c.status == CheckStatus::Fail)
            .count()
    }

    /// Returns `true` when at least one check ended in [`CheckStatus::Fail`].
    pub fn has_failures(&self) -> bool {
        self.fail_count() > 0
    }

    /// Render a human-readable multi-line terminal summary of all checks and remediations.
    pub fn render_text(&self) -> String {
        let mut out = String::with_capacity(self.checks.len() * 140 + 96);
        let _ = writeln!(out, "Hallow Preflight Diagnostics");
        let _ = writeln!(out, "============================");
        for chk in &self.checks {
            let _ = writeln!(out, "[{}] {}: {}", chk.status.badge(), chk.name, chk.detail);
            if !chk.remediation.is_empty() {
                let _ = writeln!(out, "       remediation: {}", chk.remediation);
            }
        }
        let _ = writeln!(
            out,
            "Summary: {} passed, {} warnings, {} failed",
            self.pass_count(),
            self.warn_count(),
            self.fail_count()
        );
        out
    }

    /// Serialize the diagnostic report as compact UTF-8 JSON for CI and automation scripts.
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(self.checks.len() * 160 + 96);
        let ok = !self.has_failures();
        let _ = write!(
            out,
            "{{\"ok\":{ok},\"pass\":{},\"warn\":{},\"fail\":{},\"checks\":[",
            self.pass_count(),
            self.warn_count(),
            self.fail_count()
        );
        for (idx, chk) in self.checks.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push_str("{\"name\":");
            push_json_str(&mut out, &chk.name);
            out.push_str(",\"status\":");
            push_json_str(&mut out, chk.status.as_str());
            out.push_str(",\"detail\":");
            push_json_str(&mut out, &chk.detail);
            out.push_str(",\"remediation\":");
            push_json_str(&mut out, &chk.remediation);
            out.push('}');
        }
        out.push_str("]}");
        out
    }
}

/// Injectable host OS, cgroup, resource-limit, and build-feature snapshot used by
/// [`run_doctor_with_env`] and [`run_doctor_full`] for deterministic testing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostEnvironment {
    /// Active Linux container cgroup memory limit in bytes (`None` when unlimited or non-Linux).
    pub cgroup_memory_max_bytes: Option<u64>,
    /// Soft `RLIMIT_MEMLOCK` in bytes (`Some(u64::MAX)` for `unlimited`, `None` if unavailable).
    pub memlock_limit_bytes: Option<u64>,
    /// Soft `RLIMIT_NOFILE` open file descriptor limit (`Some(u64::MAX)` for `unlimited`).
    pub nofile_limit: Option<u64>,
    /// `true` when running on Linux.
    pub is_linux: bool,
    /// `true` when built on Linux with `--features io-uring`.
    pub io_uring_compiled: bool,
    /// `true` when built with `--features fips` and active FIPS provider.
    pub fips_compiled: bool,
}

impl HostEnvironment {
    /// Probe the live host environment and compiled feature flags.
    pub fn detect() -> Self {
        Self::detect_from_paths(
            cfg!(target_os = "linux"),
            Path::new("/sys/fs/cgroup/memory.max"),
            Path::new("/sys/fs/cgroup/memory/memory.limit_in_bytes"),
            Path::new("/proc/self/limits"),
        )
    }

    fn detect_from_paths(
        is_linux: bool,
        cgroup_v2_path: &Path,
        cgroup_v1_path: &Path,
        proc_limits_path: &Path,
    ) -> Self {
        let (cgroup_memory_max_bytes, memlock_limit_bytes, nofile_limit) = if is_linux {
            let cgroup = fs::read_to_string(cgroup_v2_path)
                .ok()
                .and_then(|s| parse_cgroup_memory_limit(&s))
                .or_else(|| {
                    fs::read_to_string(cgroup_v1_path)
                        .ok()
                        .and_then(|s| parse_cgroup_memory_limit(&s))
                });
            let (memlock, nofile) = fs::read_to_string(proc_limits_path)
                .ok()
                .map_or((None, None), |raw| parse_proc_limits(&raw));
            (cgroup, memlock, nofile)
        } else {
            (None, None, None)
        };

        Self {
            cgroup_memory_max_bytes,
            memlock_limit_bytes,
            nofile_limit,
            is_linux,
            io_uring_compiled: is_io_uring_enabled(),
            fips_compiled: is_fips_enabled(),
        }
    }
}

/// The memory that the container or the service of this process may use, if that is limited.
pub(crate) fn memory_limit() -> Option<u64> {
    static LIMIT: OnceLock<Option<u64>> = OnceLock::new();
    *LIMIT.get_or_init(|| {
        let own = fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
        let group = own.lines().find_map(|line| line.strip_prefix("0::/"));
        // A limit of an outer group counts as well.
        let limits = Path::new("/sys/fs/cgroup")
            .join(group.unwrap_or_default())
            .ancestors()
            .take_while(|dir| dir.starts_with("/sys/fs/cgroup"))
            .filter_map(|dir| fs::read_to_string(dir.join("memory.max")).ok())
            .filter_map(|text| parse_cgroup_memory_limit(&text))
            .min();
        limits.or_else(|| HostEnvironment::detect().cgroup_memory_max_bytes)
    })
}

/// [`memory_limit`] if it is so small that buffers have to be, too.
pub fn small_memory_limit() -> Option<u64> {
    const SMALL: u64 = 2 * 1024 * 1024 * 1024;
    memory_limit().filter(|limit| *limit <= SMALL)
}

/// The memory that this process may use: its limit, or what the machine has when that is less.
/// Nothing when neither is known, as on macOS and Windows.
pub(crate) fn usable_memory_bytes() -> Option<u64> {
    let machine = fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|s| parse_mem_total(&s));
    memory_limit().into_iter().chain(machine).min()
}

/// Parse `MemTotal` of `/proc/meminfo` into bytes.
fn parse_mem_total(raw: &str) -> Option<u64> {
    let line = raw.lines().find_map(|l| l.strip_prefix("MemTotal:"))?;
    let kib = line.trim().strip_suffix("kB")?.trim().parse::<u64>().ok()?;
    kib.checked_mul(1024)
}

/// Parse Linux cgroup v2 (`memory.max`) or cgroup v1 (`memory.limit_in_bytes`) text.
fn parse_cgroup_memory_limit(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("max") {
        return None;
    }
    let val = trimmed.parse::<u64>().ok()?;
    if val == 0 || val >= CGROUP_V1_UNLIMITED_THRESHOLD {
        None
    } else {
        Some(val)
    }
}

/// Parse Linux `/proc/self/limits` returning `(memlock_soft_bytes, nofile_soft)`.
fn parse_proc_limits(raw: &str) -> (Option<u64>, Option<u64>) {
    let mut memlock = None;
    let mut nofile = None;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("Max locked memory") {
            memlock = parse_soft_limit_token(rest);
        } else if let Some(rest) = line.strip_prefix("Max open files") {
            nofile = parse_soft_limit_token(rest);
        }
    }
    (memlock, nofile)
}

fn parse_soft_limit_token(rest: &str) -> Option<u64> {
    let token = rest.split_whitespace().next()?;
    if token.eq_ignore_ascii_case("unlimited") {
        Some(u64::MAX)
    } else {
        token.parse::<u64>().ok()
    }
}

/// Run all Hallow preflight diagnostics against the live [`HostEnvironment`].
pub fn run_doctor(cfg: &HallowConfig) -> DoctorReport {
    run_doctor_with_env(cfg, &HostEnvironment::detect())
}

/// Run all Hallow preflight diagnostics using an injected [`HostEnvironment`].
pub fn run_doctor_with_env(cfg: &HallowConfig, env: &HostEnvironment) -> DoctorReport {
    run_doctor_full(cfg, None, env)
}

/// Run all Hallow preflight diagnostics with an optional [`IoUringConfig`] and injected
/// [`HostEnvironment`].
pub fn run_doctor_full(
    cfg: &HallowConfig,
    io_uring_cfg: Option<&IoUringConfig>,
    env: &HostEnvironment,
) -> DoctorReport {
    let checks = vec![
        check_config_validation(cfg),
        check_routes(cfg),
        check_settings(cfg),
        check_memory_sizing(cfg, env),
        check_storage_paths(cfg, env),
        check_io_uring_readiness(io_uring_cfg, env),
        check_file_descriptors(env),
        check_tls_certificates(cfg, env),
        check_secret_references(cfg),
    ];
    DoctorReport { checks }
}

// ============================================================================
// Check 1: Configuration Schema & Safety Invariants
// ============================================================================

fn check_config_validation(cfg: &HallowConfig) -> DoctorCheck {
    match cfg.validate() {
        Ok(()) => DoctorCheck::pass(
            "config_validation",
            "Configuration schema and safety invariants passed validation.",
        ),
        Err(err) => DoctorCheck::fail(
            "config_validation",
            err.to_string().trim().to_owned(),
            "Fix the reported configuration errors and re-run 'hallow validate' before starting Hallow.",
        ),
    }
}

fn check_routes(cfg: &HallowConfig) -> DoctorCheck {
    let left_out = cfg.destinations.left_out(&cfg.pipelines);
    if left_out.is_empty() {
        return DoctorCheck::pass("routes", "Every destination and route can get logs.");
    }
    DoctorCheck::warn(
        "routes",
        left_out.join(" "),
        "Name the destination in the targets of a route, or give a rule in [[pipelines.routes]] that output.",
    )
}

fn check_settings(cfg: &HallowConfig) -> DoctorCheck {
    let warnings = cfg.warnings();
    if warnings.is_empty() {
        return DoctorCheck::pass("settings", "Every setting does what it says.");
    }
    DoctorCheck::warn(
        "settings",
        warnings.join(" "),
        "Change these settings, or leave them out.",
    )
}

// ============================================================================
// Check 2: Container Memory Sizing vs Empirical 512 MiB Container Rule
// ============================================================================

fn check_memory_sizing(cfg: &HallowConfig, env: &HostEnvironment) -> DoctorCheck {
    let arena_bytes = cfg.arena.max_trace_mem.as_u64();
    let cold_tap_bytes = if cfg.cold_tap.enabled {
        cfg.cold_tap.max_queue_bytes.as_u64()
    } else {
        0
    };
    let dest_queue_bytes = if cfg.destinations.enabled {
        let enabled = || cfg.destinations.destinations.iter().filter(|d| d.enabled);
        let number = enabled().count();
        enabled().fold(0u64, |acc, d| {
            acc.saturating_add(u64::try_from(d.most_bytes(number)).unwrap_or(u64::MAX))
        })
    } else {
        0
    };
    let total_budget = arena_bytes
        .saturating_add(cold_tap_bytes)
        .saturating_add(dest_queue_bytes)
        .saturating_add(BASE_RUNTIME_OVERHEAD_BYTES);

    let breakdown = format!(
        "arena={}, cold_tap={}, destinations={}, base_overhead={}",
        fmt_bytes(arena_bytes),
        fmt_bytes(cold_tap_bytes),
        fmt_bytes(dest_queue_bytes),
        fmt_bytes(BASE_RUNTIME_OVERHEAD_BYTES),
    );

    let Some(limit) = env.cgroup_memory_max_bytes.filter(|&v| v > 0) else {
        return DoctorCheck::pass(
            "memory_sizing",
            format!(
                "No cgroup memory limit detected; configured RAM budget is {} ({breakdown}). Under Hallow's empirical 512 MiB container sizing rule, keep total budget <= 70% of container memory.max (e.g. <= 358 MiB in a 512 MiB container).",
                fmt_bytes(total_budget)
            ),
        );
    };

    let pct_tenths = (u128::from(total_budget).saturating_mul(1_000)) / u128::from(limit);
    let pct_whole = pct_tenths / 10;
    let pct_frac = pct_tenths % 10;

    if u128::from(total_budget).saturating_mul(100) > u128::from(limit).saturating_mul(85) {
        DoctorCheck::fail(
            "memory_sizing",
            format!(
                "Configured RAM budget {} is {pct_whole}.{pct_frac}% of cgroup limit {} (> 85% OOM risk; {breakdown}). Hallow's empirical 512 MiB container rule requires keeping slabs + queues + 64 MiB runtime overhead <= 70% of memory.max so kernel page cache, TLS buffers, and allocator slabs never trigger OOMKill.",
                fmt_bytes(total_budget),
                fmt_bytes(limit)
            ),
            "Lower arena.max_trace_mem, cold_tap.max_queue_bytes, or destination max_queue_bytes, or raise the container memory limit so total budget stays <= 70% of memory.max.",
        )
    } else if u128::from(total_budget).saturating_mul(100) > u128::from(limit).saturating_mul(70) {
        DoctorCheck::warn(
            "memory_sizing",
            format!(
                "Configured RAM budget {} is {pct_whole}.{pct_frac}% of cgroup limit {} (> 70% warning threshold; {breakdown}). Hallow's empirical 512 MiB container rule recommends <= 70% of memory.max for steady headroom under traffic spikes.",
                fmt_bytes(total_budget),
                fmt_bytes(limit)
            ),
            "Consider reducing arena.max_trace_mem or increasing container memory.max to maintain >= 30% memory headroom.",
        )
    } else {
        DoctorCheck::pass(
            "memory_sizing",
            format!(
                "Configured RAM budget {} is {pct_whole}.{pct_frac}% of cgroup limit {} (within Hallow's <= 70% empirical 512 MiB container rule; {breakdown}).",
                fmt_bytes(total_budget),
                fmt_bytes(limit)
            ),
        )
    }
}

// ============================================================================
// Check 3: Local Storage Paths (Writability + Linux tmpfs Hazard)
// ============================================================================

fn check_storage_paths(cfg: &HallowConfig, env: &HostEnvironment) -> DoctorCheck {
    let mut targets: Vec<(String, PathBuf)> = Vec::new();

    if cfg.cold_tap.enabled
        && let Some(path) = crate::config::local_path(cfg.cold_tap.destination.trim())
        && !path.is_empty()
    {
        targets.push(("cold_tap.destination".to_owned(), PathBuf::from(path)));
    }
    if cfg.hot_export.enabled
        && cfg.hot_export.wal.enabled
        && !cfg.hot_export.wal.dir.trim().is_empty()
    {
        targets.push((
            "hot_export.wal.dir".to_owned(),
            PathBuf::from(cfg.hot_export.wal.dir.trim()),
        ));
    }
    if cfg.destinations.enabled {
        for d in &cfg.destinations.destinations {
            if !d.enabled {
                continue;
            }
            if d.keeps_on_disk() {
                let what = format!("destinations.{}.wal_dir", d.name);
                targets.push((what, cfg.destinations.buffer_dir(d)));
            }
            if let Some(dlq_path) = crate::config::local_path(d.dlq_uri.trim())
                && !dlq_path.is_empty()
            {
                targets.push((
                    format!("destinations.{}.dlq_uri", d.name),
                    PathBuf::from(dlq_path),
                ));
            }
        }
    }

    if targets.is_empty() {
        return DoctorCheck::pass(
            "storage_paths",
            "No local file:// cold_tap, WAL, or DLQ directories enabled.",
        );
    }

    let mut failures = Vec::new();
    let mut warnings = Vec::new();

    for (label, path) in &targets {
        if let Err(err) = check_dir_writable_or_creatable(path) {
            failures.push(format!("{label} ('{}'): {err}", path.display()));
        } else if env.is_linux && is_tmpfs_risk_path(path) {
            warnings.push(format!(
                "{label} ('{}') is under /tmp or /dev/shm (often RAM-backed tmpfs on Linux containers, consuming container memory)",
                path.display()
            ));
        }
    }

    if !failures.is_empty() {
        return DoctorCheck::fail(
            "storage_paths",
            format!("Unwritable local storage path(s): {}", failures.join("; ")),
            "Create the target directories with write permissions for the Hallow UID or update cold_tap/WAL/DLQ paths to a writable mount.",
        );
    }
    if !warnings.is_empty() {
        return DoctorCheck::warn(
            "storage_paths",
            warnings.join("; "),
            "Move local WAL, cold_tap, and DLQ storage onto a persistent disk mount (e.g. /var/lib/hallow) instead of /tmp.",
        );
    }

    DoctorCheck::pass(
        "storage_paths",
        format!(
            "Verified {} local storage path(s) are writable or creatable.",
            targets.len()
        ),
    )
}

fn is_tmpfs_risk_path(path: &Path) -> bool {
    path.starts_with("/tmp") || path.starts_with("/dev/shm")
}

fn check_dir_writable_or_creatable(path: &Path) -> Result<(), String> {
    if path.exists() {
        if !path.is_dir() {
            return Err("path exists and is not a directory".to_owned());
        }
        return probe_dir_write(path);
    }

    let existing_ancestor = path
        .ancestors()
        .skip(1)
        .find(|anc| !anc.as_os_str().is_empty() && anc.exists())
        .ok_or_else(|| "no existing parent directory found".to_owned())?;

    if !existing_ancestor.is_dir() {
        return Err(format!(
            "ancestor '{}' is not a directory",
            existing_ancestor.display()
        ));
    }
    probe_dir_write(existing_ancestor)
}

fn probe_dir_write(dir: &Path) -> Result<(), String> {
    let seq = PROBE_SEQ.fetch_add(1, Ordering::Relaxed);
    let probe = dir.join(format!(".hallow-doctor-probe-{}-{seq}", std::process::id()));
    match OpenOptions::new().write(true).create_new(true).open(&probe) {
        Ok(file) => {
            drop(file);
            let _ = fs::remove_file(&probe);
            Ok(())
        }
        Err(err) => Err(format!(
            "directory '{}' is not writable: {err}",
            dir.display()
        )),
    }
}

// ============================================================================
// Check 4: Linux io_uring Readiness & RLIMIT_MEMLOCK
// ============================================================================

fn check_io_uring_readiness(
    io_uring_cfg: Option<&IoUringConfig>,
    env: &HostEnvironment,
) -> DoctorCheck {
    let Some(ucfg) = io_uring_cfg.filter(|u| u.enabled) else {
        let compiled = if env.io_uring_compiled {
            "compiled in"
        } else {
            "not compiled"
        };
        return DoctorCheck::pass(
            "io_uring_readiness",
            format!(
                "io_uring disabled in config (active transport=tokio; --features io-uring {compiled})."
            ),
        );
    };

    if let Err(err) = ucfg.validate() {
        return DoctorCheck::fail(
            "io_uring_readiness",
            format!("Invalid io_uring configuration: {err}"),
            "Correct the [io_uring] settings to valid power-of-two ring entries and buffer bounds.",
        );
    }

    let required_bytes = u64::try_from(ucfg.fixed_buffer_count)
        .unwrap_or(u64::MAX)
        .saturating_mul(u64::try_from(ucfg.fixed_buffer_bytes).unwrap_or(u64::MAX));

    if !env.is_linux {
        return DoctorCheck::warn(
            "io_uring_readiness",
            "io_uring.enabled = true, but host OS is not Linux; Hallow will fall back to the Tokio transport backend.",
            "Set io_uring.enabled = false on non-Linux hosts or run on Linux 5.10+ with --features io-uring.",
        );
    }

    if !env.io_uring_compiled {
        return DoctorCheck::warn(
            "io_uring_readiness",
            "io_uring.enabled = true on Linux, but this binary was compiled without '--features io-uring'; Hallow will fall back to Tokio.",
            "Rebuild on Linux with 'cargo build --release --features io-uring' or disable io_uring.enabled.",
        );
    }

    let sqpoll_note = if ucfg.sqpoll {
        " (sqpoll=true also requires CAP_SYS_NICE or privileged container)"
    } else {
        ""
    };

    match env.memlock_limit_bytes {
        Some(limit) if limit < required_bytes => DoctorCheck::warn(
            "io_uring_readiness",
            format!(
                "RLIMIT_MEMLOCK ({}) is below configured io_uring fixed buffer pool {} ({} x {}); IORING_REGISTER_BUFFERS will fall back to owned buffers{sqpoll_note}.",
                fmt_bytes(limit),
                fmt_bytes(required_bytes),
                ucfg.fixed_buffer_count,
                fmt_bytes(u64::try_from(ucfg.fixed_buffer_bytes).unwrap_or(u64::MAX)),
            ),
            format!(
                "Raise RLIMIT_MEMLOCK to at least {} (e.g. 'ulimit -l unlimited' or LimitMEMLOCK=infinity), or reduce io_uring.fixed_buffer_count / fixed_buffer_bytes.",
                fmt_bytes(required_bytes)
            ),
        ),
        Some(limit) => DoctorCheck::pass(
            "io_uring_readiness",
            format!(
                "Linux io_uring ready: fixed buffer pool {} fits within RLIMIT_MEMLOCK ({}){sqpoll_note}.",
                fmt_bytes(required_bytes),
                fmt_limit_bytes(limit),
            ),
        ),
        None => DoctorCheck::warn(
            "io_uring_readiness",
            format!(
                "Linux io_uring compiled and enabled (pool {}), but RLIMIT_MEMLOCK could not be read from /proc/self/limits{sqpoll_note}.",
                fmt_bytes(required_bytes),
            ),
            "Verify RLIMIT_MEMLOCK ('ulimit -l') is >= io_uring.fixed_buffer_count * fixed_buffer_bytes.",
        ),
    }
}

// ============================================================================
// Check 5: File Descriptors (RLIMIT_NOFILE)
// ============================================================================

fn check_file_descriptors(env: &HostEnvironment) -> DoctorCheck {
    match env.nofile_limit {
        Some(limit) if limit < MIN_RECOMMENDED_NOFILE => DoctorCheck::warn(
            "file_descriptors",
            format!(
                "Soft open-file limit RLIMIT_NOFILE={limit} is below the recommended minimum of {MIN_RECOMMENDED_NOFILE}."
            ),
            "Raise open file descriptors to at least 65536 ('ulimit -n 65536' or LimitNOFILE=65536).",
        ),
        Some(u64::MAX) => DoctorCheck::pass(
            "file_descriptors",
            format!("RLIMIT_NOFILE is unlimited (>= {MIN_RECOMMENDED_NOFILE})."),
        ),
        Some(limit) => DoctorCheck::pass(
            "file_descriptors",
            format!(
                "RLIMIT_NOFILE={limit} meets recommended minimum (>= {MIN_RECOMMENDED_NOFILE})."
            ),
        ),
        None => DoctorCheck::pass(
            "file_descriptors",
            format!(
                "RLIMIT_NOFILE probe unavailable on this platform; verify production hosts provide >= {MIN_RECOMMENDED_NOFILE} open file descriptors."
            ),
        ),
    }
}

// ============================================================================
// Check 6: TLS Certificates, Private Keys & CA Bundles
// ============================================================================

fn check_tls_certificates(cfg: &HallowConfig, env: &HostEnvironment) -> DoctorCheck {
    let mut paths: Vec<(String, &str)> = Vec::new();

    collect_server_tls("ingress.tls", &cfg.ingress.tls, &mut paths);
    collect_client_tls("hot_export.tls", &cfg.hot_export.tls, &mut paths);
    for (sig, ov) in [
        ("hot_export.traces.tls", cfg.hot_export.traces.as_ref()),
        ("hot_export.metrics.tls", cfg.hot_export.metrics.as_ref()),
        ("hot_export.logs.tls", cfg.hot_export.logs.as_ref()),
    ] {
        if let Some(o) = ov
            && let Some(ref tls) = o.tls
        {
            collect_client_tls(sig, tls, &mut paths);
        }
    }
    collect_client_tls("cluster.tls", &cfg.cluster.tls, &mut paths);
    collect_client_tls("control_plane.tls", &cfg.control_plane.tls, &mut paths);

    let named = cfg.sources.more.iter();
    let named = named.map(|(name, more)| (format!("sources.more.{name}"), more));
    for (place, sources) in std::iter::once(("sources".to_owned(), &cfg.sources)).chain(named) {
        for (name, tls) in [
            ("syslog", &sources.syslog.tls),
            ("http", &sources.http.tls),
            ("fluent", &sources.fluent.tls),
            ("splunk_s2s", &sources.splunk_s2s.tls),
            ("beats", &sources.beats.tls),
            ("gelf", &sources.gelf.tls),
            ("metrics_line", &sources.metrics_line.tls),
        ] {
            collect_server_tls(&format!("{place}.{name}.tls"), tls, &mut paths);
        }
        for (name, tls) in [("kafka", &sources.kafka.tls), ("nats", &sources.nats.tls)] {
            collect_client_tls(&format!("{place}.{name}.tls"), tls, &mut paths);
        }
    }

    if cfg.destinations.enabled {
        for d in &cfg.destinations.destinations {
            if d.enabled {
                collect_client_tls(&format!("destinations.{}.tls", d.name), &d.tls, &mut paths);
            }
        }
    }

    let fips_label = if env.fips_compiled {
        "fips=enabled"
    } else {
        "fips=standard-ring"
    };

    if paths.is_empty() {
        return DoctorCheck::pass(
            "tls_certificates",
            format!("No custom TLS certificate, key, or CA file paths configured ({fips_label})."),
        );
    }

    let mut errors = Vec::new();
    for (label, raw_path) in &paths {
        match verify_readable_file(Path::new(raw_path)) {
            Ok(()) => {}
            Err(err) => errors.push(format!("{label} ('{raw_path}'): {err}")),
        }
    }

    if !errors.is_empty() {
        return DoctorCheck::fail(
            "tls_certificates",
            format!("Unreadable TLS file(s): {}", errors.join("; ")),
            "Verify every configured cert_path, key_path, ca_path, and client_ca_path exists, is non-empty, and is readable by Hallow.",
        );
    }

    DoctorCheck::pass(
        "tls_certificates",
        format!(
            "Verified {} TLS certificate/key/CA file(s) are readable ({fips_label}).",
            paths.len()
        ),
    )
}

fn collect_server_tls<'a>(
    prefix: &str,
    tls: &'a ServerTlsConfig,
    out: &mut Vec<(String, &'a str)>,
) {
    for (field, val) in [
        ("cert_path", tls.cert_path.trim()),
        ("key_path", tls.key_path.trim()),
        ("client_ca_path", tls.client_ca_path.trim()),
    ] {
        if !val.is_empty() {
            out.push((format!("{prefix}.{field}"), val));
        }
    }
}

fn collect_client_tls<'a>(
    prefix: &str,
    tls: &'a ClientTlsConfig,
    out: &mut Vec<(String, &'a str)>,
) {
    for (field, val) in [
        ("ca_path", tls.ca_path.trim()),
        ("cert_path", tls.cert_path.trim()),
        ("key_path", tls.key_path.trim()),
    ] {
        if !val.is_empty() {
            out.push((format!("{prefix}.{field}"), val));
        }
    }
}

fn verify_readable_file(path: &Path) -> Result<(), String> {
    let file = fs::File::open(path).map_err(|e| e.to_string())?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("path is not a regular file".to_owned());
    }
    if meta.len() == 0 {
        return Err("file is empty".to_owned());
    }
    Ok(())
}

// ============================================================================
// Check 7: Secret References (`env://`, `file://`, `*_env`)
// ============================================================================

struct SecretCheckCtx {
    /// References to Vault and the like.
    remote: BTreeMap<String, String>,
    checked: usize,
    failures: Vec<String>,
    warnings: Vec<String>,
}

impl SecretCheckCtx {
    fn check_pair(&mut self, env_label: &str, env_name: &str, val_label: &str, val: &str) {
        check_env_pair(
            env_label,
            env_name,
            val,
            &mut self.checked,
            &mut self.failures,
            &mut self.warnings,
        );
        self.check_value(val_label, val);
    }

    fn check_value(&mut self, label: &str, val: &str) {
        if is_remote_reference(val) {
            self.checked += 1;
            self.remote.insert(val.to_owned(), String::new());
        } else {
            check_uri_secret(label, val, &mut self.checked, &mut self.failures);
        }
    }
}

fn check_secret_references(cfg: &HallowConfig) -> DoctorCheck {
    let mut ctx = SecretCheckCtx {
        remote: BTreeMap::new(),
        checked: 0,
        failures: Vec::new(),
        warnings: Vec::new(),
    };

    ctx.check_pair(
        "ingress.admin_auth_token_env",
        &cfg.ingress.admin_auth_token_env,
        "ingress.admin_auth_token",
        &cfg.ingress.admin_auth_token,
    );

    if cfg.control_plane.enabled {
        ctx.check_pair(
            "control_plane.auth_token_env",
            &cfg.control_plane.auth_token_env,
            "control_plane.auth_token",
            &cfg.control_plane.auth_token,
        );
        ctx.check_pair(
            "control_plane.signing_secret_env",
            &cfg.control_plane.signing_secret_env,
            "control_plane.signing_secret",
            &cfg.control_plane.signing_secret,
        );
    }

    for (hdr, val) in &cfg.hot_export.headers {
        ctx.check_value(&format!("hot_export.headers.{hdr}"), val);
    }

    if cfg.destinations.enabled {
        for d in &cfg.destinations.destinations {
            if !d.enabled {
                continue;
            }
            ctx.check_pair(
                &format!("destinations.{}.token_env", d.name),
                &d.token_env,
                &format!("destinations.{}.token", d.name),
                &d.token,
            );
            ctx.check_pair(
                &format!("destinations.{}.password_env", d.name),
                &d.password_env,
                &format!("destinations.{}.password", d.name),
                &d.password,
            );
            ctx.check_pair(
                &format!("destinations.{}.oauth_client_secret_env", d.name),
                &d.oauth_client_secret_env,
                &format!("destinations.{}.oauth_client_secret", d.name),
                "",
            );
        }
    }

    if let Err(e) = read_all(&mut ctx.remote, &cfg.secrets) {
        ctx.failures.push(e);
    }

    if !ctx.failures.is_empty() {
        return DoctorCheck::fail(
            "secret_references",
            format!(
                "Unresolved secret reference(s): {}",
                ctx.failures.join("; ")
            ),
            "Export the missing environment variables, mount the referenced file:// secret files, or correct [secrets] before starting Hallow.",
        );
    }
    if !ctx.warnings.is_empty() {
        return DoctorCheck::warn(
            "secret_references",
            ctx.warnings.join("; "),
            "Export the configured *_env variables so Hallow does not fall back to inline literal tokens.",
        );
    }
    if ctx.checked == 0 {
        return DoctorCheck::pass(
            "secret_references",
            "No external env://, file://, or *_env secret references configured.",
        );
    }

    DoctorCheck::pass(
        "secret_references",
        format!(
            "Verified {} external secret reference(s) resolve cleanly.",
            ctx.checked
        ),
    )
}

fn check_env_pair(
    label: &str,
    env_name: &str,
    fallback_literal: &str,
    checked: &mut usize,
    failures: &mut Vec<String>,
    warnings: &mut Vec<String>,
) {
    let key = env_name.trim();
    if key.is_empty() {
        return;
    }
    *checked += 1;
    let present = std::env::var(key).is_ok_and(|v| !v.trim().is_empty());
    if !present {
        if fallback_literal.trim().is_empty() {
            failures.push(format!("{label} references unset/empty env var '{key}'"));
        } else {
            warnings.push(format!(
                "{label} env var '{key}' is unset; falling back to literal value"
            ));
        }
    }
}

fn check_uri_secret(label: &str, raw: &str, checked: &mut usize, failures: &mut Vec<String>) {
    let val = raw.trim();
    if let Some(var_name) = val.strip_prefix("env://") {
        *checked += 1;
        let key = var_name.trim();
        if key.is_empty() {
            failures.push(format!("{label} has empty env:// variable name"));
        } else if !std::env::var(key).is_ok_and(|v| !v.trim().is_empty()) {
            failures.push(format!(
                "{label} references unset/empty env:// variable '{key}'"
            ));
        }
    } else if let Some(path_str) = crate::config::local_path(val) {
        *checked += 1;
        let path_str = path_str.trim();
        if path_str.is_empty() {
            failures.push(format!("{label} has empty file:// path"));
            return;
        }
        match fs::read(path_str) {
            Ok(bytes) => {
                if bytes.len() > MAX_SECRET_FILE_BYTES {
                    failures.push(format!("{label} file '{path_str}' exceeds 64KiB limit"));
                } else {
                    match std::str::from_utf8(&bytes) {
                        Ok(text) if !text.trim().is_empty() => {}
                        Ok(_) => failures.push(format!("{label} file '{path_str}' is empty")),
                        Err(_) => {
                            failures.push(format!("{label} file '{path_str}' is not valid UTF-8"));
                        }
                    }
                }
            }
            Err(err) => failures.push(format!("{label} file '{path_str}' unreadable: {err}")),
        }
    }
}

fn fmt_bytes(bytes: u64) -> String {
    if bytes >= GIB && bytes.is_multiple_of(GIB) {
        format!("{} GiB", bytes / GIB)
    } else if bytes >= MIB {
        let mib_tenths = (u128::from(bytes) * 10) / u128::from(MIB);
        if mib_tenths.is_multiple_of(10) {
            format!("{} MiB", mib_tenths / 10)
        } else {
            format!("{}.{} MiB", mib_tenths / 10, mib_tenths % 10)
        }
    } else if bytes >= KIB {
        format!("{} KiB", bytes / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn fmt_limit_bytes(limit: u64) -> String {
    if limit == u64::MAX {
        "unlimited".to_owned()
    } else {
        fmt_bytes(limit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ByteSize, SignalExportOverride};
    use crate::destinations::DestinationConfig;
    use std::collections::BTreeMap;

    fn linux_env() -> HostEnvironment {
        HostEnvironment {
            cgroup_memory_max_bytes: Some(2 * GIB),
            memlock_limit_bytes: Some(64 * MIB),
            nofile_limit: Some(65_536),
            is_linux: true,
            io_uring_compiled: true,
            fips_compiled: false,
        }
    }

    fn find_check<'a>(report: &'a DoctorReport, name: &str) -> &'a DoctorCheck {
        report
            .checks
            .iter()
            .find(|c| c.name == name)
            .unwrap_or_else(|| panic!("missing check '{name}'"))
    }

    #[test]
    fn host_env_parsers_and_detect_handle_all_cgroup_and_proc_formats() {
        assert_eq!(parse_cgroup_memory_limit("max\n"), None);
        assert_eq!(parse_cgroup_memory_limit(""), None);
        assert_eq!(parse_cgroup_memory_limit("0\n"), None);
        assert_eq!(parse_cgroup_memory_limit("9223372036854771712\n"), None);
        assert_eq!(parse_cgroup_memory_limit("not-a-number"), None);
        assert_eq!(
            parse_cgroup_memory_limit("536870912\n"),
            Some(512 * 1024 * 1024)
        );

        let limits_sample = "\
Limit                     Soft Limit           Hard Limit           Units
Max cpu time              unlimited            unlimited            seconds
Max open files            65536                1048576              files
Max locked memory         65536                65536                bytes
";
        assert_eq!(
            parse_proc_limits(limits_sample),
            (Some(65_536), Some(65_536))
        );

        let unlimited_sample = "\
Max open files            unlimited            unlimited            files
Max locked memory         unlimited            unlimited            bytes
";
        assert_eq!(
            parse_proc_limits(unlimited_sample),
            (Some(u64::MAX), Some(u64::MAX))
        );
        assert_eq!(parse_proc_limits("empty"), (None, None));

        let detected = HostEnvironment::detect();
        assert_eq!(detected.is_linux, cfg!(target_os = "linux"));
        assert_eq!(detected.io_uring_compiled, is_io_uring_enabled());
        assert_eq!(detected.fips_compiled, is_fips_enabled());

        // Exercise Linux cgroup v2 -> v1 fallback and /proc/self/limits reader deterministically
        let dir = std::env::temp_dir().join(format!("hallow-doctor-proc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let v2 = dir.join("memory.max");
        let v1 = dir.join("memory.limit_in_bytes");
        let lim = dir.join("limits");
        fs::write(&v2, "max\n").unwrap();
        fs::write(&v1, "536870912\n").unwrap();
        fs::write(&lim, limits_sample).unwrap();
        let probed = HostEnvironment::detect_from_paths(true, &v2, &v1, &lim);
        assert_eq!(probed.cgroup_memory_max_bytes, Some(512 * MIB));
        assert_eq!(probed.memlock_limit_bytes, Some(65_536));
        assert_eq!(probed.nofile_limit, Some(65_536));
        let _ = fs::remove_dir_all(&dir);

        // Also cover run_doctor + CheckStatus Display + fmt_bytes / fmt_limit_bytes / probe_dir_write error
        let report = run_doctor(&HallowConfig::default());
        assert_eq!(report.checks.len(), 9);
        assert_eq!(format!("{}", CheckStatus::Pass), "pass");
        assert_eq!(format!("{}", CheckStatus::Warn), "warn");
        assert_eq!(format!("{}", CheckStatus::Fail), "fail");
        assert_eq!(fmt_bytes(0), "0 B");
        assert_eq!(fmt_bytes(4 * KIB), "4 KiB");
        assert_eq!(fmt_bytes(1536 * KIB), "1.5 MiB");
        assert_eq!(fmt_bytes(2 * GIB), "2 GiB");
        assert_eq!(fmt_limit_bytes(u64::MAX), "unlimited");
        assert_eq!(fmt_limit_bytes(64 * MIB), "64 MiB");
        assert!(probe_dir_write(Path::new("/nonexistent/hallow-doctor-no-such-dir")).is_err());
    }

    #[test]
    fn memory_sizing_enforces_70_warn_and_85_fail_thresholds_and_no_cgroup_pass() {
        let mut cfg = HallowConfig::default();
        cfg.arena.max_trace_mem = ByteSize::bytes(256 * MIB);
        cfg.cold_tap.enabled = true;
        cfg.cold_tap.destination = "s3://bucket/prefix".to_owned();
        cfg.cold_tap.max_queue_bytes = ByteSize::bytes(64 * MIB);
        cfg.destinations.enabled = true;
        cfg.destinations.destinations.push(DestinationConfig {
            name: "s1".to_owned(),
            endpoint: "http://127.0.0.1:9999".to_owned(),
            max_queue_bytes: 32 * 1024 * 1024,
            ..Default::default()
        });
        // Total budget = 256 + 64 + 32 + 64 (base) = 416 MiB.

        // 416 / 512 = 81.2% -> Warn (> 70%, <= 85%)
        let mut env = linux_env();
        env.cgroup_memory_max_bytes = Some(512 * MIB);
        let r_warn = run_doctor_with_env(&cfg, &env);
        let c_warn = find_check(&r_warn, "memory_sizing");
        assert_eq!(c_warn.status, CheckStatus::Warn);
        assert!(c_warn.detail.contains("512 MiB"));

        // 416 / 450 = 92.4% -> Fail (> 85%)
        env.cgroup_memory_max_bytes = Some(450 * MIB);
        let r_fail = run_doctor_with_env(&cfg, &env);
        let c_fail = find_check(&r_fail, "memory_sizing");
        assert_eq!(c_fail.status, CheckStatus::Fail);
        assert!(r_fail.has_failures());

        // 416 / 1024 = 40.6% -> Pass (<= 70%)
        env.cgroup_memory_max_bytes = Some(GIB);
        let r_pass = run_doctor_with_env(&cfg, &env);
        assert_eq!(
            find_check(&r_pass, "memory_sizing").status,
            CheckStatus::Pass
        );

        // No cgroup limit detected -> Pass with budget summary
        env.cgroup_memory_max_bytes = None;
        let r_none = run_doctor_with_env(&cfg, &env);
        assert_eq!(
            find_check(&r_none, "memory_sizing").status,
            CheckStatus::Pass
        );
        assert!(
            find_check(&r_none, "memory_sizing")
                .detail
                .contains("416 MiB")
        );
    }

    #[test]
    fn config_validation_storage_paths_and_tmpfs_warnings() {
        let base_dir =
            std::env::temp_dir().join(format!("hallow-doctor-storage-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base_dir);
        fs::create_dir_all(&base_dir).unwrap();
        let regular_file = base_dir.join("not-a-dir");
        fs::write(&regular_file, b"x").unwrap();

        // 1. Invalid config fails config_validation
        let mut bad_cfg = HallowConfig::default();
        bad_cfg.arena.max_trace_mem = ByteSize::bytes(1024);
        let bad_rep = run_doctor_with_env(&bad_cfg, &linux_env());
        assert_eq!(
            find_check(&bad_rep, "config_validation").status,
            CheckStatus::Fail
        );

        // 2. Existing writable dirs + creatable nested subdir -> Pass on non-Linux
        let mut cfg = HallowConfig::default();
        cfg.cold_tap.enabled = true;
        cfg.cold_tap.destination = format!("file://{}/cold-nested", base_dir.display());
        cfg.hot_export.wal.enabled = true;
        cfg.hot_export.wal.dir = base_dir.join("wal").display().to_string();
        cfg.destinations.enabled = true;
        cfg.destinations.destinations.push(DestinationConfig {
            name: "d1".to_owned(),
            endpoint: "http://127.0.0.1:9999".to_owned(),
            wal_mode: "backpressure".to_owned(),
            wal_dir: base_dir.join("dest-wal").display().to_string(),
            dlq_uri: format!("file://{}/dlq", base_dir.display()),
            ..Default::default()
        });
        cfg.destinations.destinations.push(DestinationConfig {
            name: "disabled-dest".to_owned(),
            enabled: false,
            endpoint: "http://127.0.0.1:9998".to_owned(),
            wal_mode: "always".to_owned(),
            wal_dir: "/nonexistent/ignored".to_owned(),
            ..Default::default()
        });
        let mut mac_env = linux_env();
        mac_env.is_linux = false;
        let rep_ok = run_doctor_with_env(&cfg, &mac_env);
        assert_eq!(
            find_check(&rep_ok, "storage_paths").status,
            CheckStatus::Pass
        );

        // 3. On Linux, /tmp path triggers tmpfs warning
        let mut tmp_cfg = HallowConfig::default();
        tmp_cfg.hot_export.wal.enabled = true;
        tmp_cfg.hot_export.wal.dir = "/tmp/hallow-doctor-tmp-check".to_owned();
        let rep_tmp = run_doctor_with_env(&tmp_cfg, &linux_env());
        // If /tmp exists & is writable, Linux flags tmpfs Warn
        assert_eq!(
            find_check(&rep_tmp, "storage_paths").status,
            CheckStatus::Warn
        );
        assert!(
            find_check(&rep_tmp, "storage_paths")
                .detail
                .contains("tmpfs")
        );

        // 4. Path pointing to a regular file (or child under regular file) fails storage_paths
        let mut file_cfg = HallowConfig::default();
        file_cfg.hot_export.wal.enabled = true;
        file_cfg.hot_export.wal.dir = regular_file.display().to_string();
        let rep_file = run_doctor_with_env(&file_cfg, &mac_env);
        assert_eq!(
            find_check(&rep_file, "storage_paths").status,
            CheckStatus::Fail
        );

        let mut child_of_file = HallowConfig::default();
        child_of_file.hot_export.wal.enabled = true;
        child_of_file.hot_export.wal.dir = regular_file.join("sub").display().to_string();
        let rep_child = run_doctor_with_env(&child_of_file, &mac_env);
        assert_eq!(
            find_check(&rep_child, "storage_paths").status,
            CheckStatus::Fail
        );

        let _ = fs::remove_dir_all(&base_dir);
    }

    #[test]
    fn io_uring_readiness_and_file_descriptors_cover_all_branches() {
        let cfg = HallowConfig::default();
        let enabled_uring = IoUringConfig {
            enabled: true,
            fixed_buffer_count: 16,
            fixed_buffer_bytes: 65_536, // 1 MiB total
            sqpoll: true,
            ..Default::default()
        };

        // Disabled / None -> Pass (both compiled=true and compiled=false)
        let r_off = run_doctor_full(&cfg, Some(&IoUringConfig::default()), &linux_env());
        assert_eq!(
            find_check(&r_off, "io_uring_readiness").status,
            CheckStatus::Pass
        );
        let mut no_feat_env = linux_env();
        no_feat_env.io_uring_compiled = false;
        let r_off_no_feat = run_doctor_full(&cfg, None, &no_feat_env);
        assert_eq!(
            find_check(&r_off_no_feat, "io_uring_readiness").status,
            CheckStatus::Pass
        );

        // Invalid io_uring config -> Fail
        let bad_uring = IoUringConfig {
            enabled: true,
            ring_entries: 3,
            ..Default::default()
        };
        let r_bad = run_doctor_full(&cfg, Some(&bad_uring), &linux_env());
        assert_eq!(
            find_check(&r_bad, "io_uring_readiness").status,
            CheckStatus::Fail
        );

        // Non-Linux -> Warn
        let mut env = linux_env();
        env.is_linux = false;
        let r_non_linux = run_doctor_full(&cfg, Some(&enabled_uring), &env);
        assert_eq!(
            find_check(&r_non_linux, "io_uring_readiness").status,
            CheckStatus::Warn
        );

        // Linux without --features io-uring -> Warn
        env.is_linux = true;
        env.io_uring_compiled = false;
        let r_no_feat = run_doctor_full(&cfg, Some(&enabled_uring), &env);
        assert_eq!(
            find_check(&r_no_feat, "io_uring_readiness").status,
            CheckStatus::Warn
        );

        // Linux compiled, RLIMIT_MEMLOCK too low -> Warn
        env.io_uring_compiled = true;
        env.memlock_limit_bytes = Some(65_536);
        let r_low_memlock = run_doctor_full(&cfg, Some(&enabled_uring), &env);
        assert_eq!(
            find_check(&r_low_memlock, "io_uring_readiness").status,
            CheckStatus::Warn
        );

        // Linux compiled, RLIMIT_MEMLOCK missing -> Warn
        env.memlock_limit_bytes = None;
        let r_no_memlock = run_doctor_full(&cfg, Some(&enabled_uring), &env);
        assert_eq!(
            find_check(&r_no_memlock, "io_uring_readiness").status,
            CheckStatus::Warn
        );

        // Linux compiled, sufficient RLIMIT_MEMLOCK -> Pass (both sqpoll=true and sqpoll=false)
        env.memlock_limit_bytes = Some(u64::MAX);
        let r_ready = run_doctor_full(&cfg, Some(&enabled_uring), &env);
        assert_eq!(
            find_check(&r_ready, "io_uring_readiness").status,
            CheckStatus::Pass
        );
        let no_sqpoll = IoUringConfig {
            sqpoll: false,
            ..enabled_uring
        };
        env.memlock_limit_bytes = Some(16 * MIB);
        let r_ready2 = run_doctor_full(&cfg, Some(&no_sqpoll), &env);
        assert_eq!(
            find_check(&r_ready2, "io_uring_readiness").status,
            CheckStatus::Pass
        );

        // File descriptors: < 8192 Warn, unlimited Pass, >= 8192 Pass, None Pass
        env.nofile_limit = Some(1024);
        assert_eq!(
            find_check(&run_doctor_with_env(&cfg, &env), "file_descriptors").status,
            CheckStatus::Warn
        );
        env.nofile_limit = Some(u64::MAX);
        assert_eq!(
            find_check(&run_doctor_with_env(&cfg, &env), "file_descriptors").status,
            CheckStatus::Pass
        );
        env.nofile_limit = None;
        assert_eq!(
            find_check(&run_doctor_with_env(&cfg, &env), "file_descriptors").status,
            CheckStatus::Pass
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn tls_certificates_secret_references_and_report_rendering() {
        let dir = std::env::temp_dir().join(format!("hallow-doctor-sec-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let pem = dir.join("cert.pem");
        let empty_pem = dir.join("empty.pem");
        let sec_file = dir.join("token.txt");
        let empty_sec = dir.join("empty-sec.txt");
        let bad_utf8_sec = dir.join("bin-sec.bin");
        let huge_sec = dir.join("huge-sec.txt");
        fs::write(&pem, b"-----BEGIN CERTIFICATE-----\nfake\n").unwrap();
        fs::write(&empty_pem, b"").unwrap();
        fs::write(&sec_file, b"demo-token-value\n").unwrap();
        fs::write(&empty_sec, b"   \n").unwrap();
        fs::write(&bad_utf8_sec, [0xFF, 0xFE, 0xFD]).unwrap();
        fs::write(&huge_sec, vec![b'a'; MAX_SECRET_FILE_BYTES + 1]).unwrap();

        // 1. All TLS files + file:// + env://PATH resolve cleanly -> Pass
        let mut ok_cfg = HallowConfig::default();
        ok_cfg.ingress.tls.enabled = true;
        ok_cfg.ingress.tls.cert_path = pem.display().to_string();
        ok_cfg.ingress.tls.key_path = pem.display().to_string();
        ok_cfg.hot_export.traces = Some(SignalExportOverride {
            tls: Some(ClientTlsConfig {
                ca_path: pem.display().to_string(),
                ..Default::default()
            }),
            ..Default::default()
        });
        ok_cfg.hot_export.headers =
            BTreeMap::from([("X-Auth".to_owned(), "env://PATH".to_owned())]);
        ok_cfg.destinations.enabled = true;
        ok_cfg.destinations.destinations.push(DestinationConfig {
            name: "splunk".to_owned(),
            endpoint: "https://splunk.internal:8088".to_owned(),
            token: format!("file://{}", sec_file.display()),
            token_env: "PATH".to_owned(),
            password: "env://PATH".to_owned(),
            tls: ClientTlsConfig {
                ca_path: pem.display().to_string(),
                ..Default::default()
            },
            ..Default::default()
        });
        ok_cfg.destinations.destinations.push(DestinationConfig {
            name: "disabled-ignored".to_owned(),
            enabled: false,
            endpoint: "https://ignored.internal".to_owned(),
            token: "file:///nonexistent/ignored".to_owned(),
            ..Default::default()
        });
        let mut env = linux_env();
        env.fips_compiled = true;
        let rep_ok = run_doctor_with_env(&ok_cfg, &env);
        assert!(!rep_ok.has_failures());
        assert_eq!(rep_ok.pass_count(), 9);
        assert_eq!(rep_ok.warn_count(), 0);
        assert_eq!(rep_ok.fail_count(), 0);
        assert!(!rep_ok.render_text().contains("demo-token-value"));
        let json = rep_ok.to_json();
        assert!(json.starts_with("{\"ok\":true,\"pass\":9,\"warn\":0,\"fail\":0,\"checks\":["));
        assert!(!json.contains("demo-token-value"));

        // 2. Unreadable / empty TLS + broken secret references -> Fail + text/json rendering
        let mut fail_cfg = HallowConfig::default();
        fail_cfg.ingress.tls.enabled = true;
        fail_cfg.ingress.tls.cert_path = empty_pem.display().to_string();
        fail_cfg.ingress.tls.key_path = dir.join("missing.pem").display().to_string();
        fail_cfg.ingress.tls.client_ca_path = dir.display().to_string(); // directory, not file
        fail_cfg.control_plane.enabled = true;
        fail_cfg.control_plane.leader_url = "https://leader.internal:9095".to_owned();
        fail_cfg.control_plane.auth_token = "env://".to_owned();
        fail_cfg.control_plane.signing_secret = "file://".to_owned();
        fail_cfg.destinations.enabled = true;
        fail_cfg.destinations.destinations.push(DestinationConfig {
            name: "broken".to_owned(),
            endpoint: "https://dest.internal".to_owned(),
            token_env: "HALLOW_DOCTOR_MISSING_ENV_99999".to_owned(),
            password: format!("file://{}", dir.join("missing-secret.txt").display()),
            ..Default::default()
        });
        fail_cfg.destinations.destinations.push(DestinationConfig {
            name: "broken2".to_owned(),
            endpoint: "https://dest2.internal".to_owned(),
            token: format!("file://{}", empty_sec.display()),
            password: format!("file://{}", bad_utf8_sec.display()),
            ..Default::default()
        });
        fail_cfg.destinations.destinations.push(DestinationConfig {
            name: "broken3".to_owned(),
            endpoint: "https://dest3.internal".to_owned(),
            token: format!("file://{}", huge_sec.display()),
            password: "env://HALLOW_DOCTOR_MISSING_ENV_88888".to_owned(),
            ..Default::default()
        });
        let rep_fail = run_doctor_with_env(&fail_cfg, &env);
        assert_eq!(
            find_check(&rep_fail, "tls_certificates").status,
            CheckStatus::Fail
        );
        assert_eq!(
            find_check(&rep_fail, "secret_references").status,
            CheckStatus::Fail
        );
        let text = rep_fail.render_text();
        assert!(text.contains("[FAIL] tls_certificates"));
        assert!(text.contains("remediation:"));
        assert!(rep_fail.to_json().contains("\"ok\":false"));

        // 3. Unset *_env with non-empty literal fallback -> Warn
        let mut warn_cfg = HallowConfig::default();
        warn_cfg.ingress.admin_auth_token_env = "HALLOW_DOCTOR_MISSING_FALLBACK_77777".to_owned();
        warn_cfg.ingress.admin_auth_token = "inline-fallback".to_owned();
        let rep_warn = run_doctor_with_env(&warn_cfg, &env);
        assert_eq!(
            find_check(&rep_warn, "secret_references").status,
            CheckStatus::Warn
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mem_total_is_read_in_bytes() {
        let raw = "MemFree:  1 kB\nMemTotal:       16123456 kB\nBuffers: 2 kB\n";
        assert_eq!(parse_mem_total(raw), Some(16_123_456 * 1024));
        assert_eq!(parse_mem_total("MemFree: 1 kB\n"), None);
        assert_eq!(parse_mem_total("MemTotal: many kB\n"), None);
    }
}
