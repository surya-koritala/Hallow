#![forbid(unsafe_code)]
//! Edge-agent & Kubernetes node telemetry collectors (`#![forbid(unsafe_code)]`, zero new crates):
//!
//! 1. **OS Host Metrics Collector:** Linux `/proc/{stat,meminfo,loadavg,diskstats,net/dev,uptime}`
//!    scraper with delta CPU utilization across scrapes, `DaemonSet` `host_root` prefixing,
//!    graceful cross-platform fallback metrics, and compact OTLP `ExportMetricsServiceRequest`
//!    wire encoding.
//! 2. **Linux `systemd-journald` Collector:** Streams `journalctl --follow --output=json`
//!    (supporting both JSON string and byte-array `MESSAGE` payloads), syslog priority mapping,
//!    unit include/exclude filters, atomic write-rename cursor checkpointing, and a reusable
//!    async `ingest_journald_lines` reader.
//! 3. **Kubernetes Events Collector:** Pure-Rust JSON `EventList` poller with bounded FIFO
//!    `(uid, resourceVersion, count)` deduplication and OTLP `ExportLogsServiceRequest` encoding.
//! 4. **CRI & Docker Container Log Auto-Unwrapper:** Unwraps CRI (`F` + bounded `P` partial-line
//!    reassembly) and Docker JSON-file log envelopes plus `/var/log/pods/...` path metadata.
//! 5. **Lock-free `EdgeSourcesMetrics`:** Atomic Prometheus counters for all edge collectors.

use crate::config::ClientTlsConfig;
use crate::sources::{
    OtlpLogBatchEncoder, OtlpMetricBatchEncoder, SourceSink, mini_json, resolve_secret, unix_now_ns,
};
use crate::tls::{HallowHttpClient, build_http_client};
use bytes::Bytes;
use http::header::{AUTHORIZATION, HeaderValue};
use http::{Method, Request};
use http_body_util::{BodyExt, Full, Limited};
use serde::Deserialize;
use std::collections::{HashSet, VecDeque};
use std::fmt::Write as _;
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::watch;
use tokio::task::JoinHandle;

const DEFAULT_HOST_METRICS_INTERVAL_MS: u64 = 10_000;
const MIN_HOST_METRICS_INTERVAL_MS: u64 = 250;
const MAX_HOST_METRICS_INTERVAL_MS: u64 = 3_600_000;

const DEFAULT_JOURNALD_BATCH_SIZE: usize = 128;
const MIN_JOURNALD_BATCH_SIZE: usize = 1;
const MAX_JOURNALD_BATCH_SIZE: usize = 4_096;
const DEFAULT_JOURNALD_FLUSH_MS: u64 = 500;
const MAX_JOURNALD_LINE_BYTES: usize = 2 * 1024 * 1024;
const MAX_JOURNALD_BYTE_ARRAY_LEN: usize = 1024 * 1024;
const JOURNALD_RESTART_BACKOFF: Duration = Duration::from_millis(500);

const DEFAULT_K8S_API_URL: &str = "https://kubernetes.default.svc";
const DEFAULT_K8S_TOKEN_FILE: &str = "/var/run/secrets/kubernetes.io/serviceaccount/token";
const DEFAULT_K8S_CA_FILE: &str = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt";
const DEFAULT_K8S_POLL_INTERVAL_MS: u64 = 5_000;
const MIN_K8S_POLL_INTERVAL_MS: u64 = 500;
const MAX_K8S_POLL_INTERVAL_MS: u64 = 300_000;
const DEFAULT_K8S_MAX_DEDUP_ENTRIES: usize = 16_384;
const MIN_K8S_MAX_DEDUP_ENTRIES: usize = 64;
const MAX_K8S_MAX_DEDUP_ENTRIES: usize = 500_000;
const K8S_HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_K8S_EVENTS_RESPONSE_BYTES: usize = 32 * 1024 * 1024;

const SECTOR_BYTES: u64 = 512;
const DEFAULT_CRI_MAX_PARTIAL_BYTES: usize = 256 * 1024;

static PROCESS_START: OnceLock<Instant> = OnceLock::new();

#[inline]
fn process_uptime_secs() -> f64 {
    PROCESS_START
        .get_or_init(Instant::now)
        .elapsed()
        .as_secs_f64()
}

#[inline]
#[allow(clippy::cast_precision_loss)]
const fn u64_to_f64(v: u64) -> f64 {
    v as f64
}

#[inline]
#[allow(clippy::cast_precision_loss)]
const fn usize_to_f64(v: usize) -> f64 {
    v as f64
}

// ============================================================================
// 5. Lock-free Edge Sources Prometheus Metrics
// ============================================================================

/// Lock-free Prometheus counters shared across all edge-agent & Kubernetes node collectors.
#[derive(Debug, Default)]
pub struct EdgeSourcesMetrics {
    pub host_metrics_scrapes: AtomicU64,
    pub host_metrics_datapoints: AtomicU64,
    pub host_metrics_errors: AtomicU64,
    pub journald_records: AtomicU64,
    pub journald_filtered: AtomicU64,
    pub journald_cursor_saves: AtomicU64,
    pub journald_errors: AtomicU64,
    pub k8s_events_polls: AtomicU64,
    pub k8s_events_emitted: AtomicU64,
    pub k8s_events_deduped: AtomicU64,
    pub k8s_events_errors: AtomicU64,
    pub container_logs_unwrapped: AtomicU64,
    pub cri_partials_reassembled: AtomicU64,
    pub backpressure_drops: AtomicU64,
}

impl EdgeSourcesMetrics {
    /// Append Prometheus exposition lines for all edge-agent collectors.
    pub fn render_prometheus(&self, out: &mut String) {
        let items: [(&str, &AtomicU64); 14] = [
            (
                "hallow_edge_host_metrics_scrapes_total",
                &self.host_metrics_scrapes,
            ),
            (
                "hallow_edge_host_metrics_datapoints_total",
                &self.host_metrics_datapoints,
            ),
            (
                "hallow_edge_host_metrics_errors_total",
                &self.host_metrics_errors,
            ),
            ("hallow_edge_journald_records_total", &self.journald_records),
            (
                "hallow_edge_journald_filtered_total",
                &self.journald_filtered,
            ),
            (
                "hallow_edge_journald_cursor_saves_total",
                &self.journald_cursor_saves,
            ),
            ("hallow_edge_journald_errors_total", &self.journald_errors),
            ("hallow_edge_k8s_events_polls_total", &self.k8s_events_polls),
            (
                "hallow_edge_k8s_events_emitted_total",
                &self.k8s_events_emitted,
            ),
            (
                "hallow_edge_k8s_events_deduped_total",
                &self.k8s_events_deduped,
            ),
            (
                "hallow_edge_k8s_events_errors_total",
                &self.k8s_events_errors,
            ),
            (
                "hallow_edge_container_logs_unwrapped_total",
                &self.container_logs_unwrapped,
            ),
            (
                "hallow_edge_cri_partials_reassembled_total",
                &self.cri_partials_reassembled,
            ),
            (
                "hallow_edge_backpressure_drops_total",
                &self.backpressure_drops,
            ),
        ];
        for (name, atom) in items {
            let _ = writeln!(out, "{name} {}", atom.load(Ordering::Relaxed));
        }
    }
}

// ============================================================================
// 1. OS Host Metrics Collector (/proc/* + Cross-Platform Fallback -> OTLP)
// ============================================================================

/// Declarative `[sources.host_metrics]` configuration for OS host telemetry scraping.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)]
pub struct HostMetricsConfig {
    pub enabled: bool,
    /// Scrape cadence in milliseconds (`250..=3_600_000`, default `10_000`).
    pub interval_ms: u64,
    /// Optional root mount prefix (e.g. `"/hostfs"` in Kubernetes `DaemonSet` pods).
    pub host_root: String,
    /// `service.name` attached to emitted OTLP metrics (default `"host-metrics"`).
    pub service: String,
    /// Optional explicit hostname override; auto-detected when empty.
    pub hostname: String,
    pub collect_cpu: bool,
    pub collect_memory: bool,
    pub collect_load: bool,
    pub collect_disk: bool,
    pub collect_network: bool,
}

impl Default for HostMetricsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_ms: DEFAULT_HOST_METRICS_INTERVAL_MS,
            host_root: String::new(),
            service: "host-metrics".to_owned(),
            hostname: String::new(),
            collect_cpu: true,
            collect_memory: true,
            collect_load: true,
            collect_disk: true,
            collect_network: true,
        }
    }
}

impl HostMetricsConfig {
    /// Validate configuration invariants.
    ///
    /// # Errors
    /// Returns a diagnostic error message if `interval_ms` is out of `250..=3_600_000`.
    pub fn validate(&self) -> Result<(), String> {
        if !(MIN_HOST_METRICS_INTERVAL_MS..=MAX_HOST_METRICS_INTERVAL_MS)
            .contains(&self.interval_ms)
        {
            return Err(format!(
                "sources.host_metrics.interval_ms ({}) must be in {}..={}",
                self.interval_ms, MIN_HOST_METRICS_INTERVAL_MS, MAX_HOST_METRICS_INTERVAL_MS
            ));
        }
        Ok(())
    }
}

/// Handle to the running OS host metrics scraper background task.
#[derive(Debug)]
pub struct HostMetricsHandle {
    pub task: Option<JoinHandle<()>>,
}

impl HostMetricsHandle {
    /// Wait for the host metrics scraper task to stop after shutdown is signaled.
    pub async fn join(mut self) {
        if let Some(t) = self.task.take() {
            let _ = t.await;
        }
    }
}

/// Aggregate Linux CPU jiffies and kernel scheduling counters from `/proc/stat`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcCpuTimes {
    pub user: u64,
    pub nice: u64,
    pub system: u64,
    pub idle: u64,
    pub iowait: u64,
    pub irq: u64,
    pub softirq: u64,
    pub steal: u64,
    pub guest: u64,
    pub guest_nice: u64,
    pub cpu_cores: usize,
    pub context_switches: u64,
    pub boot_time_secs: u64,
    pub processes_forked: u64,
    pub procs_running: u64,
    pub procs_blocked: u64,
}

impl ProcCpuTimes {
    /// Total cumulative CPU jiffies across active and idle states.
    ///
    /// Linux accounts `guest` inside `user` and `guest_nice` inside `nice`, so they are not
    /// added twice to the total.
    #[inline]
    pub const fn total_jiffies(&self) -> u64 {
        self.user
            .saturating_add(self.nice)
            .saturating_add(self.system)
            .saturating_add(self.idle)
            .saturating_add(self.iowait)
            .saturating_add(self.irq)
            .saturating_add(self.softirq)
            .saturating_add(self.steal)
    }

    /// Cumulative idle jiffies (`idle + iowait`).
    #[inline]
    pub const fn idle_jiffies(&self) -> u64 {
        self.idle.saturating_add(self.iowait)
    }

    /// Compute real delta CPU utilization percentages (`0.0..=100.0`) from `prev` to `self`.
    ///
    /// Returns `None` if total jiffies did not advance.
    pub fn delta_utilization(&self, prev: &Self) -> Option<CpuUtilization> {
        let d_user = self.user.saturating_sub(prev.user);
        let d_nice = self.nice.saturating_sub(prev.nice);
        let d_system = self.system.saturating_sub(prev.system);
        let d_idle = self.idle.saturating_sub(prev.idle);
        let d_iowait = self.iowait.saturating_sub(prev.iowait);
        let d_irq = self.irq.saturating_sub(prev.irq);
        let d_softirq = self.softirq.saturating_sub(prev.softirq);
        let d_steal = self.steal.saturating_sub(prev.steal);

        let d_total = d_user
            .saturating_add(d_nice)
            .saturating_add(d_system)
            .saturating_add(d_idle)
            .saturating_add(d_iowait)
            .saturating_add(d_irq)
            .saturating_add(d_softirq)
            .saturating_add(d_steal);
        if d_total == 0 {
            return None;
        }
        let denom = u64_to_f64(d_total);
        let d_busy = d_total.saturating_sub(d_idle.saturating_add(d_iowait));
        Some(CpuUtilization {
            total_pct: ((u64_to_f64(d_busy) / denom) * 100.0).clamp(0.0, 100.0),
            user_pct: ((u64_to_f64(d_user.saturating_add(d_nice)) / denom) * 100.0)
                .clamp(0.0, 100.0),
            system_pct: ((u64_to_f64(d_system.saturating_add(d_irq).saturating_add(d_softirq))
                / denom)
                * 100.0)
                .clamp(0.0, 100.0),
            iowait_pct: ((u64_to_f64(d_iowait) / denom) * 100.0).clamp(0.0, 100.0),
            steal_pct: ((u64_to_f64(d_steal) / denom) * 100.0).clamp(0.0, 100.0),
            idle_pct: ((u64_to_f64(d_idle) / denom) * 100.0).clamp(0.0, 100.0),
        })
    }
}

/// Real delta CPU utilization breakdown in percent (`0.0..=100.0`).
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct CpuUtilization {
    pub total_pct: f64,
    pub user_pct: f64,
    pub system_pct: f64,
    pub iowait_pct: f64,
    pub steal_pct: f64,
    pub idle_pct: f64,
}

/// Linux memory counters parsed from `/proc/meminfo` (converted to bytes).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcMemInfo {
    pub mem_total_bytes: u64,
    pub mem_free_bytes: u64,
    pub mem_available_bytes: u64,
    pub buffers_bytes: u64,
    pub cached_bytes: u64,
    pub swap_total_bytes: u64,
    pub swap_free_bytes: u64,
}

impl ProcMemInfo {
    /// Non-available memory in bytes (`MemTotal - MemAvailable`).
    #[inline]
    pub const fn mem_used_bytes(&self) -> u64 {
        self.mem_total_bytes
            .saturating_sub(self.mem_available_bytes)
    }

    /// Memory utilization percentage (`0.0..=100.0`).
    #[inline]
    pub fn mem_utilization_pct(&self) -> f64 {
        if self.mem_total_bytes == 0 {
            0.0
        } else {
            ((u64_to_f64(self.mem_used_bytes()) / u64_to_f64(self.mem_total_bytes)) * 100.0)
                .clamp(0.0, 100.0)
        }
    }
}

/// System load averages parsed from `/proc/loadavg` (or macOS `vm.loadavg` fallback).
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct ProcLoadAvg {
    pub load_1m: f64,
    pub load_5m: f64,
    pub load_15m: f64,
    pub runnable_entities: u64,
    pub total_entities: u64,
}

/// Per-block-device I/O counters parsed from `/proc/diskstats`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcDiskStat {
    pub major: u32,
    pub minor: u32,
    pub device: String,
    pub reads_completed: u64,
    pub sectors_read: u64,
    pub read_bytes: u64,
    pub read_time_ms: u64,
    pub writes_completed: u64,
    pub sectors_written: u64,
    pub write_bytes: u64,
    pub write_time_ms: u64,
    pub io_in_progress: u64,
    pub io_time_ms: u64,
}

/// Per-network-interface counters parsed from `/proc/net/dev` (excluding `lo`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcNetDevStat {
    pub interface: String,
    pub rx_bytes: u64,
    pub rx_packets: u64,
    pub rx_errors: u64,
    pub rx_drops: u64,
    pub tx_bytes: u64,
    pub tx_packets: u64,
    pub tx_errors: u64,
    pub tx_drops: u64,
}

/// Complete point-in-time host metrics snapshot ready for OTLP wire encoding.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct HostMetricsSnapshot {
    pub timestamp_ns: u64,
    pub hostname: String,
    pub os_name: String,
    pub arch: String,
    pub logical_cpus: usize,
    pub process_pid: u32,
    pub process_uptime_secs: f64,
    pub host_uptime_secs: Option<f64>,
    pub cpu: Option<ProcCpuTimes>,
    pub cpu_utilization: Option<CpuUtilization>,
    pub memory: Option<ProcMemInfo>,
    pub load: Option<ProcLoadAvg>,
    pub disks: Vec<ProcDiskStat>,
    pub network: Vec<ProcNetDevStat>,
}

/// Parse Linux `/proc/stat` aggregate `cpu` jiffies, per-core count, and kernel counters.
pub fn parse_proc_stat(raw: &str) -> Option<ProcCpuTimes> {
    let mut out = ProcCpuTimes::default();
    let mut found_cpu = false;

    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        if key == "cpu" {
            let user = parts.next()?.parse::<u64>().ok()?;
            let nice = parts.next()?.parse::<u64>().ok()?;
            let system = parts.next()?.parse::<u64>().ok()?;
            let idle = parts.next()?.parse::<u64>().ok()?;
            out.user = user;
            out.nice = nice;
            out.system = system;
            out.idle = idle;
            out.iowait = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
            out.irq = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
            out.softirq = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
            out.steal = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
            out.guest = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
            out.guest_nice = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
            found_cpu = true;
        } else if let Some(rest) = key.strip_prefix("cpu")
            && !rest.is_empty()
            && rest.bytes().all(|b| b.is_ascii_digit())
        {
            out.cpu_cores += 1;
        } else if key == "ctxt" {
            out.context_switches = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        } else if key == "btime" {
            out.boot_time_secs = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        } else if key == "processes" {
            out.processes_forked = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        } else if key == "procs_running" {
            out.procs_running = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        } else if key == "procs_blocked" {
            out.procs_blocked = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        }
    }

    found_cpu.then_some(out)
}

/// Parse Linux `/proc/meminfo` (`MemTotal`, `MemFree`, `MemAvailable`, `Buffers`, `Cached`, Swap).
pub fn parse_proc_meminfo(raw: &str) -> Option<ProcMemInfo> {
    let mut out = ProcMemInfo::default();
    let mut has_total = false;
    let mut has_available = false;

    for line in raw.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let mut tokens = rest.split_whitespace();
        let Some(val_str) = tokens.next() else {
            continue;
        };
        let Ok(val) = val_str.parse::<u64>() else {
            continue;
        };
        let unit = tokens.next().unwrap_or("kB");
        let bytes = if unit.eq_ignore_ascii_case("kB") {
            val.saturating_mul(1024)
        } else if unit.eq_ignore_ascii_case("mB") {
            val.saturating_mul(1024 * 1024)
        } else {
            val
        };

        match key.trim() {
            "MemTotal" => {
                out.mem_total_bytes = bytes;
                has_total = true;
            }
            "MemFree" => out.mem_free_bytes = bytes,
            "MemAvailable" => {
                out.mem_available_bytes = bytes;
                has_available = true;
            }
            "Buffers" => out.buffers_bytes = bytes,
            "Cached" => out.cached_bytes = bytes,
            "SwapTotal" => out.swap_total_bytes = bytes,
            "SwapFree" => out.swap_free_bytes = bytes,
            _ => {}
        }
    }

    if !has_total || out.mem_total_bytes == 0 {
        return None;
    }
    if !has_available {
        out.mem_available_bytes = out
            .mem_free_bytes
            .saturating_add(out.buffers_bytes)
            .saturating_add(out.cached_bytes)
            .min(out.mem_total_bytes);
    }
    Some(out)
}

/// Parse Linux `/proc/loadavg` (`1m`, `5m`, `15m`, and optional `runnable/total` scheduling entities).
pub fn parse_proc_loadavg(raw: &str) -> Option<ProcLoadAvg> {
    let mut parts = raw.split_whitespace();
    let one_min = parts.next()?.parse::<f64>().ok()?;
    let five_min = parts.next()?.parse::<f64>().ok()?;
    let fifteen_min = parts.next()?.parse::<f64>().ok()?;
    if !one_min.is_finite() || !five_min.is_finite() || !fifteen_min.is_finite() {
        return None;
    }
    let (runnable_entities, total_entities) = parts
        .next()
        .and_then(|s| s.split_once('/'))
        .map_or((0, 0), |(r, t)| {
            (r.parse::<u64>().unwrap_or(0), t.parse::<u64>().unwrap_or(0))
        });

    Some(ProcLoadAvg {
        load_1m: one_min,
        load_5m: five_min,
        load_15m: fifteen_min,
        runnable_entities,
        total_entities,
    })
}

/// Parse Linux `/proc/diskstats` converting 512-byte sectors read/written into byte counters.
///
/// Virtual `loop*` and `ram*` devices are skipped to keep cardinality clean.
pub fn parse_proc_diskstats(raw: &str) -> Vec<ProcDiskStat> {
    let mut disks = Vec::new();
    for line in raw.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 14 {
            continue;
        }
        let device = fields[2];
        if device.starts_with("loop") || device.starts_with("ram") {
            continue;
        }
        let (
            Ok(major),
            Ok(minor),
            Ok(reads_completed),
            Ok(sectors_read),
            Ok(read_time_ms),
            Ok(writes_completed),
            Ok(sectors_written),
            Ok(write_time_ms),
            Ok(io_in_progress),
            Ok(io_time_ms),
        ) = (
            fields[0].parse::<u32>(),
            fields[1].parse::<u32>(),
            fields[3].parse::<u64>(),
            fields[5].parse::<u64>(),
            fields[6].parse::<u64>(),
            fields[7].parse::<u64>(),
            fields[9].parse::<u64>(),
            fields[10].parse::<u64>(),
            fields[11].parse::<u64>(),
            fields[12].parse::<u64>(),
        )
        else {
            continue;
        };
        disks.push(ProcDiskStat {
            major,
            minor,
            device: device.to_owned(),
            reads_completed,
            sectors_read,
            read_bytes: sectors_read.saturating_mul(SECTOR_BYTES),
            read_time_ms,
            writes_completed,
            sectors_written,
            write_bytes: sectors_written.saturating_mul(SECTOR_BYTES),
            write_time_ms,
            io_in_progress,
            io_time_ms,
        });
    }
    disks
}

/// Parse Linux `/proc/net/dev` per-interface receive/transmit counters, skipping loopback (`lo`).
pub fn parse_proc_net_dev(raw: &str) -> Vec<ProcNetDevStat> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let Some((iface_raw, rest)) = line.split_once(':') else {
            continue;
        };
        let interface = iface_raw.trim();
        if interface.is_empty() || interface == "lo" {
            continue;
        }
        let cols: Vec<&str> = rest.split_whitespace().collect();
        if cols.len() < 16 {
            continue;
        }
        let (
            Ok(rx_bytes),
            Ok(rx_packets),
            Ok(rx_errors),
            Ok(rx_drops),
            Ok(tx_bytes),
            Ok(tx_packets),
            Ok(tx_errors),
            Ok(tx_drops),
        ) = (
            cols[0].parse::<u64>(),
            cols[1].parse::<u64>(),
            cols[2].parse::<u64>(),
            cols[3].parse::<u64>(),
            cols[8].parse::<u64>(),
            cols[9].parse::<u64>(),
            cols[10].parse::<u64>(),
            cols[11].parse::<u64>(),
        )
        else {
            continue;
        };
        out.push(ProcNetDevStat {
            interface: interface.to_owned(),
            rx_bytes,
            rx_packets,
            rx_errors,
            rx_drops,
            tx_bytes,
            tx_packets,
            tx_errors,
            tx_drops,
        });
    }
    out
}

fn parse_proc_uptime(raw: &str) -> Option<f64> {
    let secs = raw.split_whitespace().next()?.parse::<f64>().ok()?;
    (secs.is_finite() && secs >= 0.0).then_some(secs)
}

#[cfg(any(target_os = "macos", test))]
fn parse_sysctl_loadavg(raw: &str) -> Option<ProcLoadAvg> {
    let cleaned = raw.trim().trim_start_matches('{').trim_end_matches('}');
    parse_proc_loadavg(cleaned)
}

#[cfg(target_os = "macos")]
fn probe_macos_loadavg() -> Option<ProcLoadAvg> {
    let out = Command::new("sysctl")
        .args(["-n", "vm.loadavg"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = std::str::from_utf8(&out.stdout).ok()?;
    parse_sysctl_loadavg(text)
}

fn host_path(host_root: &str, abs_path: &str) -> PathBuf {
    let root = host_root.trim().trim_end_matches('/');
    if root.is_empty() {
        PathBuf::from(abs_path)
    } else {
        Path::new(root).join(abs_path.trim_start_matches('/'))
    }
}

fn resolve_hostname(cfg: &HostMetricsConfig) -> String {
    let configured = cfg.hostname.trim();
    if !configured.is_empty() {
        return configured.to_owned();
    }
    for rel in ["/proc/sys/kernel/hostname", "/etc/hostname"] {
        if let Ok(raw) = fs::read_to_string(host_path(&cfg.host_root, rel)) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        }
    }
    for env_key in ["HOSTNAME", "COMPUTERNAME"] {
        if let Ok(val) = std::env::var(env_key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        }
    }
    "unknown-host".to_owned()
}

/// Collect a point-in-time [`HostMetricsSnapshot`] from `<host_root>/proc/*`, computing real
/// delta CPU utilization when `prev_cpu` is provided, and falling back cleanly on non-Linux hosts.
pub fn collect_host_metrics(
    cfg: &HostMetricsConfig,
    prev_cpu: Option<&ProcCpuTimes>,
) -> HostMetricsSnapshot {
    let hostname = resolve_hostname(cfg);
    let logical_cpus = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    let host_uptime_secs = fs::read_to_string(host_path(&cfg.host_root, "/proc/uptime"))
        .ok()
        .and_then(|s| parse_proc_uptime(&s));

    let cpu = if cfg.collect_cpu {
        fs::read_to_string(host_path(&cfg.host_root, "/proc/stat"))
            .ok()
            .and_then(|s| parse_proc_stat(&s))
    } else {
        None
    };
    let cpu_utilization = match (&cpu, prev_cpu) {
        (Some(cur), Some(prev)) => cur.delta_utilization(prev),
        _ => None,
    };
    let memory = if cfg.collect_memory {
        fs::read_to_string(host_path(&cfg.host_root, "/proc/meminfo"))
            .ok()
            .and_then(|s| parse_proc_meminfo(&s))
    } else {
        None
    };
    let load = if cfg.collect_load {
        let from_proc = fs::read_to_string(host_path(&cfg.host_root, "/proc/loadavg"))
            .ok()
            .and_then(|s| parse_proc_loadavg(&s));
        #[cfg(target_os = "macos")]
        {
            if from_proc.is_none() && cfg.host_root.trim().is_empty() {
                probe_macos_loadavg()
            } else {
                from_proc
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            from_proc
        }
    } else {
        None
    };

    let disks = if cfg.collect_disk {
        fs::read_to_string(host_path(&cfg.host_root, "/proc/diskstats"))
            .ok()
            .map_or_else(Vec::new, |s| parse_proc_diskstats(&s))
    } else {
        Vec::new()
    };
    let network = if cfg.collect_network {
        fs::read_to_string(host_path(&cfg.host_root, "/proc/net/dev"))
            .ok()
            .map_or_else(Vec::new, |s| parse_proc_net_dev(&s))
    } else {
        Vec::new()
    };

    HostMetricsSnapshot {
        timestamp_ns: unix_now_ns(),
        hostname,
        os_name: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        logical_cpus,
        process_pid: std::process::id(),
        process_uptime_secs: process_uptime_secs(),
        host_uptime_secs,
        cpu,
        cpu_utilization,
        memory,
        load,
        disks,
        network,
    }
}

/// Encode a [`HostMetricsSnapshot`] directly into a compact OTLP `ExportMetricsServiceRequest`
/// protobuf wire batch plus total datapoint count.
#[allow(clippy::too_many_lines)]
pub fn encode_host_metrics_to_otlp(
    snapshot: &HostMetricsSnapshot,
    service: &str,
) -> Option<(Bytes, usize)> {
    let svc = if service.trim().is_empty() {
        "host-metrics"
    } else {
        service.trim()
    };
    let mut enc = OtlpMetricBatchEncoder::new("hallow.source.host_metrics", svc.as_bytes());
    let ts = snapshot.timestamp_ns;
    let host = snapshot.hostname.as_bytes();
    let os = snapshot.os_name.as_bytes();
    let arch = snapshot.arch.as_bytes();
    let base_labels: [(&[u8], &[u8]); 1] = [(b"host.name", host)];

    // Cross-platform host & process metrics (always emitted on every OS).
    enc.push_gauge_or_sum(
        b"host.info",
        false,
        ts,
        1.0,
        &[(b"host.name", host), (b"os.type", os), (b"host.arch", arch)],
    );
    enc.push_gauge_or_sum(
        b"system.cpu.logical.count",
        false,
        ts,
        usize_to_f64(snapshot.logical_cpus),
        &base_labels,
    );
    enc.push_gauge_or_sum(
        b"process.uptime",
        false,
        ts,
        snapshot.process_uptime_secs,
        &base_labels,
    );
    enc.push_gauge_or_sum(
        b"process.pid",
        false,
        ts,
        f64::from(snapshot.process_pid),
        &base_labels,
    );
    if let Some(uptime) = snapshot.host_uptime_secs {
        enc.push_gauge_or_sum(b"system.uptime", false, ts, uptime, &base_labels);
    }

    if let Some(cpu) = &snapshot.cpu {
        let jiffies: [(&[u8], u64); 8] = [
            (b"user", cpu.user),
            (b"nice", cpu.nice),
            (b"system", cpu.system),
            (b"idle", cpu.idle),
            (b"iowait", cpu.iowait),
            (b"irq", cpu.irq),
            (b"softirq", cpu.softirq),
            (b"steal", cpu.steal),
        ];
        for (state, val) in jiffies {
            enc.push_gauge_or_sum(
                b"system.cpu.jiffies",
                true,
                ts,
                u64_to_f64(val),
                &[(b"host.name", host), (b"state", state)],
            );
        }
        enc.push_gauge_or_sum(
            b"system.cpu.context_switches",
            true,
            ts,
            u64_to_f64(cpu.context_switches),
            &base_labels,
        );
        enc.push_gauge_or_sum(
            b"system.processes.running",
            false,
            ts,
            u64_to_f64(cpu.procs_running),
            &base_labels,
        );
        enc.push_gauge_or_sum(
            b"system.processes.blocked",
            false,
            ts,
            u64_to_f64(cpu.procs_blocked),
            &base_labels,
        );
    }

    if let Some(util) = &snapshot.cpu_utilization {
        let pcts: [(&[u8], f64); 6] = [
            (b"total", util.total_pct),
            (b"user", util.user_pct),
            (b"system", util.system_pct),
            (b"iowait", util.iowait_pct),
            (b"steal", util.steal_pct),
            (b"idle", util.idle_pct),
        ];
        for (state, pct) in pcts {
            enc.push_gauge_or_sum(
                b"system.cpu.utilization",
                false,
                ts,
                pct,
                &[(b"host.name", host), (b"state", state)],
            );
        }
    }

    if let Some(mem) = &snapshot.memory {
        enc.push_gauge_or_sum(
            b"system.memory.limit",
            false,
            ts,
            u64_to_f64(mem.mem_total_bytes),
            &base_labels,
        );
        let states: [(&[u8], u64); 5] = [
            (b"used", mem.mem_used_bytes()),
            (b"free", mem.mem_free_bytes),
            (b"available", mem.mem_available_bytes),
            (b"buffered", mem.buffers_bytes),
            (b"cached", mem.cached_bytes),
        ];
        for (state, bytes) in states {
            enc.push_gauge_or_sum(
                b"system.memory.usage",
                false,
                ts,
                u64_to_f64(bytes),
                &[(b"host.name", host), (b"state", state)],
            );
        }
        enc.push_gauge_or_sum(
            b"system.memory.utilization",
            false,
            ts,
            mem.mem_utilization_pct(),
            &base_labels,
        );
        if mem.swap_total_bytes > 0 {
            let swap_used = mem.swap_total_bytes.saturating_sub(mem.swap_free_bytes);
            enc.push_gauge_or_sum(
                b"system.paging.usage",
                false,
                ts,
                u64_to_f64(swap_used),
                &[(b"host.name", host), (b"state", b"used")],
            );
            enc.push_gauge_or_sum(
                b"system.paging.usage",
                false,
                ts,
                u64_to_f64(mem.swap_free_bytes),
                &[(b"host.name", host), (b"state", b"free")],
            );
        }
    }

    if let Some(load) = &snapshot.load {
        enc.push_gauge_or_sum(
            b"system.cpu.load_average.1m",
            false,
            ts,
            load.load_1m,
            &base_labels,
        );
        enc.push_gauge_or_sum(
            b"system.cpu.load_average.5m",
            false,
            ts,
            load.load_5m,
            &base_labels,
        );
        enc.push_gauge_or_sum(
            b"system.cpu.load_average.15m",
            false,
            ts,
            load.load_15m,
            &base_labels,
        );
    }

    for disk in &snapshot.disks {
        let dev = disk.device.as_bytes();
        enc.push_gauge_or_sum(
            b"system.disk.io",
            true,
            ts,
            u64_to_f64(disk.read_bytes),
            &[
                (b"host.name", host),
                (b"device", dev),
                (b"direction", b"read"),
            ],
        );
        enc.push_gauge_or_sum(
            b"system.disk.io",
            true,
            ts,
            u64_to_f64(disk.write_bytes),
            &[
                (b"host.name", host),
                (b"device", dev),
                (b"direction", b"write"),
            ],
        );
        enc.push_gauge_or_sum(
            b"system.disk.operations",
            true,
            ts,
            u64_to_f64(disk.reads_completed),
            &[
                (b"host.name", host),
                (b"device", dev),
                (b"direction", b"read"),
            ],
        );
        enc.push_gauge_or_sum(
            b"system.disk.operations",
            true,
            ts,
            u64_to_f64(disk.writes_completed),
            &[
                (b"host.name", host),
                (b"device", dev),
                (b"direction", b"write"),
            ],
        );
        enc.push_gauge_or_sum(
            b"system.disk.pending_operations",
            false,
            ts,
            u64_to_f64(disk.io_in_progress),
            &[(b"host.name", host), (b"device", dev)],
        );
    }

    for net in &snapshot.network {
        let iface = net.interface.as_bytes();
        enc.push_gauge_or_sum(
            b"system.network.io",
            true,
            ts,
            u64_to_f64(net.rx_bytes),
            &[
                (b"host.name", host),
                (b"device", iface),
                (b"direction", b"receive"),
            ],
        );
        enc.push_gauge_or_sum(
            b"system.network.io",
            true,
            ts,
            u64_to_f64(net.tx_bytes),
            &[
                (b"host.name", host),
                (b"device", iface),
                (b"direction", b"transmit"),
            ],
        );
        enc.push_gauge_or_sum(
            b"system.network.packets",
            true,
            ts,
            u64_to_f64(net.rx_packets),
            &[
                (b"host.name", host),
                (b"device", iface),
                (b"direction", b"receive"),
            ],
        );
        enc.push_gauge_or_sum(
            b"system.network.packets",
            true,
            ts,
            u64_to_f64(net.tx_packets),
            &[
                (b"host.name", host),
                (b"device", iface),
                (b"direction", b"transmit"),
            ],
        );
        enc.push_gauge_or_sum(
            b"system.network.errors",
            true,
            ts,
            u64_to_f64(net.rx_errors),
            &[
                (b"host.name", host),
                (b"device", iface),
                (b"direction", b"receive"),
            ],
        );
        enc.push_gauge_or_sum(
            b"system.network.errors",
            true,
            ts,
            u64_to_f64(net.tx_errors),
            &[
                (b"host.name", host),
                (b"device", iface),
                (b"direction", b"transmit"),
            ],
        );
        enc.push_gauge_or_sum(
            b"system.network.dropped",
            true,
            ts,
            u64_to_f64(net.rx_drops),
            &[
                (b"host.name", host),
                (b"device", iface),
                (b"direction", b"receive"),
            ],
        );
        enc.push_gauge_or_sum(
            b"system.network.dropped",
            true,
            ts,
            u64_to_f64(net.tx_drops),
            &[
                (b"host.name", host),
                (b"device", iface),
                (b"direction", b"transmit"),
            ],
        );
    }

    enc.finish()
}

/// Spawn the background OS host metrics scraper task.
///
/// # Errors
/// Returns `std::io::Error` if `cfg.enabled` is `true` and validation fails.
pub fn spawn_host_metrics_source(
    cfg: &HostMetricsConfig,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<EdgeSourcesMetrics>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<HostMetricsHandle> {
    if !cfg.enabled {
        return Ok(HostMetricsHandle { task: None });
    }
    cfg.validate()
        .map_err(|e| std::io::Error::new(ErrorKind::InvalidInput, e))?;
    let cfg = cfg.clone();

    let task = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_millis(cfg.interval_ms));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut prev_cpu: Option<ProcCpuTimes> = None;

        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            tokio::select! {
                _ = ticker.tick() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    let cfg_snap = cfg.clone();
                    let prev_snap = prev_cpu.clone();
                    let Ok(snapshot) = tokio::task::spawn_blocking(move || {
                        collect_host_metrics(&cfg_snap, prev_snap.as_ref())
                    }).await else {
                        metrics.host_metrics_errors.fetch_add(1, Ordering::Relaxed);
                        continue;
                    };
                    if let Some(cpu) = &snapshot.cpu {
                        prev_cpu = Some(cpu.clone());
                    }
                    metrics.host_metrics_scrapes.fetch_add(1, Ordering::Relaxed);
                    if let Some((payload, count)) =
                        encode_host_metrics_to_otlp(&snapshot, &cfg.service)
                    {
                        if sink.send_metrics(payload) {
                            metrics
                                .host_metrics_datapoints
                                .fetch_add(count as u64, Ordering::Relaxed);
                        } else {
                            metrics.backpressure_drops.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
    });

    Ok(HostMetricsHandle { task: Some(task) })
}

// ============================================================================
// 2. Linux systemd-journald Collector (JSON String/Byte-Array + Cursor Store)
// ============================================================================

/// Declarative `[sources.journald]` configuration for `systemd-journald` streaming.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct JournaldSourceConfig {
    pub enabled: bool,
    /// Optional systemd unit include filter (empty = collect all units).
    pub units: Vec<String>,
    /// Optional systemd unit / syslog identifier exclude filter.
    pub exclude_units: Vec<String>,
    /// Optional journal directory override (e.g. `"/var/log/journal"` for `DaemonSet` pods).
    pub directory: String,
    /// Optional crash-safe atomic cursor checkpoint file path.
    pub checkpoint_path: String,
    /// Maximum syslog priority to accept (`0`=EMERG .. `7`=DEBUG, default `7`).
    pub max_priority: u8,
    /// Default `service.name` attached to OTLP logs (default `"journald"`).
    pub service: String,
    /// Maximum entries packed per OTLP wire batch (`1..=4096`, default `128`).
    pub batch_size: usize,
    /// Periodic batch flush cadence in milliseconds (default `500`).
    pub flush_interval_ms: u64,
    /// Path or binary name of `journalctl` (default `"journalctl"`).
    pub journalctl_bin: String,
}

impl Default for JournaldSourceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            units: Vec::new(),
            exclude_units: Vec::new(),
            directory: String::new(),
            checkpoint_path: String::new(),
            max_priority: 7,
            service: "journald".to_owned(),
            batch_size: DEFAULT_JOURNALD_BATCH_SIZE,
            flush_interval_ms: DEFAULT_JOURNALD_FLUSH_MS,
            journalctl_bin: "journalctl".to_owned(),
        }
    }
}

impl JournaldSourceConfig {
    /// Validate `journald` source configuration invariants.
    ///
    /// # Errors
    /// Returns an error string when `max_priority > 7`, `batch_size` is outside `1..=4096`,
    /// `flush_interval_ms == 0`, or `journalctl_bin` is empty when enabled.
    pub fn validate(&self) -> Result<(), String> {
        if self.max_priority > 7 {
            return Err(format!(
                "sources.journald.max_priority ({}) must be in 0..=7",
                self.max_priority
            ));
        }
        if !(MIN_JOURNALD_BATCH_SIZE..=MAX_JOURNALD_BATCH_SIZE).contains(&self.batch_size) {
            return Err(format!(
                "sources.journald.batch_size ({}) must be in {}..={}",
                self.batch_size, MIN_JOURNALD_BATCH_SIZE, MAX_JOURNALD_BATCH_SIZE
            ));
        }
        if self.flush_interval_ms == 0 || self.flush_interval_ms > 60_000 {
            return Err(format!(
                "sources.journald.flush_interval_ms ({}) must be in 1..=60000",
                self.flush_interval_ms
            ));
        }
        if self.enabled && self.journalctl_bin.trim().is_empty() {
            return Err(
                "sources.journald.journalctl_bin must be non-empty when enabled".to_owned(),
            );
        }
        Ok(())
    }

    /// Returns `true` when `entry` passes priority, unit include, and unit exclude filters.
    pub fn matches_entry(&self, entry: &JournaldEntry) -> bool {
        if entry.priority > self.max_priority {
            return false;
        }
        if !self.units.is_empty()
            && !self
                .units
                .iter()
                .any(|u| unit_matches(u, &entry.unit, &entry.syslog_identifier))
        {
            return false;
        }
        if self
            .exclude_units
            .iter()
            .any(|u| unit_matches(u, &entry.unit, &entry.syslog_identifier))
        {
            return false;
        }
        true
    }
}

fn unit_matches(filter: &str, systemd_unit: &str, syslog_id: &str) -> bool {
    let f = filter.trim();
    if f.is_empty() {
        return false;
    }
    systemd_unit == f || syslog_id == f
}

/// Handle to the live `systemd-journald` streaming background task.
#[derive(Debug)]
pub struct JournaldSourceHandle {
    pub task: Option<JoinHandle<()>>,
}

impl JournaldSourceHandle {
    /// Wait for the journald streaming task to stop and flush checkpoints after shutdown.
    pub async fn join(mut self) {
        if let Some(t) = self.task.take() {
            let _ = t.await;
        }
    }
}

/// Parsed `journalctl -o json` log record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournaldEntry {
    pub cursor: String,
    pub timestamp_ns: u64,
    pub unit: String,
    pub syslog_identifier: String,
    pub priority: u8,
    pub hostname: String,
    pub pid: String,
    pub message: String,
}

/// Map syslog `PRIORITY` (`0..=7`) to OTLP `(severity_number, severity_text)` (`21/17/13/9/5`).
#[inline]
pub const fn syslog_priority_to_otlp(priority: u8) -> (u8, &'static str) {
    match priority {
        0..=2 => (21, "FATAL"),
        3 => (17, "ERROR"),
        4 => (13, "WARN"),
        7 => (5, "DEBUG"),
        _ => (9, "INFO"),
    }
}

/// Parse one newline-delimited `journalctl -o json` record.
///
/// Supports both standard JSON string `MESSAGE` values and JSON byte-array `MESSAGE` values
/// (`[104, 101, 108, 108, 111]`) emitted by `journalctl` for binary/non-UTF-8 payloads.
pub fn parse_journald_json_line(line: &[u8]) -> Option<JournaldEntry> {
    let trimmed = trim_ascii_bytes(line);
    if trimmed.is_empty() || trimmed[0] != b'{' {
        return None;
    }

    let mut cursor = String::new();
    let mut timestamp_ns = 0u64;
    let mut unit = String::new();
    let mut fallback_unit = String::new();
    let mut syslog_identifier = String::new();
    let mut priority = 6u8;
    let mut hostname = String::new();
    let mut pid = String::new();
    let mut message = String::new();
    let mut saw_known_field = false;

    let ok = mini_json::for_each_object_field(trimmed, |key, val| match key {
        "__CURSOR" => {
            if val != b"null" {
                cursor = mini_json::value_as_string(val);
                saw_known_field = true;
            }
        }
        "__REALTIME_TIMESTAMP" => {
            let s = mini_json::value_as_string(val);
            if let Ok(usec) = s.trim().parse::<u64>() {
                timestamp_ns = usec.saturating_mul(1_000);
                saw_known_field = true;
            }
        }
        "_SYSTEMD_UNIT" => {
            if val != b"null" {
                unit = mini_json::value_as_string(val);
                saw_known_field = true;
            }
        }
        "UNIT" => {
            if val != b"null" {
                fallback_unit = mini_json::value_as_string(val);
            }
        }
        "SYSLOG_IDENTIFIER" => {
            if val != b"null" {
                syslog_identifier = mini_json::value_as_string(val);
                saw_known_field = true;
            }
        }
        "PRIORITY" => {
            let s = mini_json::value_as_string(val);
            if let Ok(p) = s.trim().parse::<u8>()
                && p <= 7
            {
                priority = p;
                saw_known_field = true;
            }
        }
        "_HOSTNAME" => {
            if val != b"null" {
                hostname = mini_json::value_as_string(val);
                saw_known_field = true;
            }
        }
        "_PID" => {
            if val != b"null" {
                pid = mini_json::value_as_string(val);
                saw_known_field = true;
            }
        }
        "MESSAGE" => {
            message = decode_journald_message(val);
            saw_known_field = true;
        }
        _ => {}
    });

    if !ok || !saw_known_field {
        return None;
    }
    if unit.is_empty() && !fallback_unit.is_empty() {
        unit = fallback_unit;
    }

    Some(JournaldEntry {
        cursor,
        timestamp_ns,
        unit,
        syslog_identifier,
        priority,
        hostname,
        pid,
        message,
    })
}

fn decode_journald_message(val: &[u8]) -> String {
    if val == b"null" {
        return String::new();
    }
    if val.starts_with(b"[") {
        let mut bytes = Vec::new();
        let ok = mini_json::for_each_array_item(val, |elem| {
            if bytes.len() >= MAX_JOURNALD_BYTE_ARRAY_LEN {
                return;
            }
            if let Ok(s) = std::str::from_utf8(elem)
                && let Ok(b) = s.trim().parse::<u8>()
            {
                bytes.push(b);
            }
        });
        if ok {
            return String::from_utf8_lossy(&bytes).into_owned();
        }
    }
    mini_json::value_as_string(val)
}

/// Crash-safe atomic write-rename persistence store for the last processed `journald` cursor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournaldCursorStore {
    path: Option<PathBuf>,
}

impl JournaldCursorStore {
    /// Create a cursor store backed by `checkpoint_path` (empty path disables disk persistence).
    pub fn new(checkpoint_path: &str) -> Self {
        let trimmed = checkpoint_path.trim();
        let path = (!trimmed.is_empty()).then(|| PathBuf::from(trimmed));
        Self { path }
    }

    /// Configured checkpoint path, if persistence is enabled.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Load the last saved cursor from disk, returning `None` if absent, empty, or disabled.
    pub fn load(&self) -> Option<String> {
        let path = self.path.as_deref()?;
        let raw = fs::read_to_string(path).ok()?;
        let trimmed = raw.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    }

    /// Atomically persist `cursor` using write-to-sibling-temp + `rename`.
    ///
    /// # Errors
    /// Returns `std::io::Error` if creating parent directories, writing the temporary file,
    /// or atomically renaming it into place fails.
    pub fn save(&self, cursor: &str) -> std::io::Result<()> {
        let Some(path) = self.path.as_deref() else {
            return Ok(());
        };
        let trimmed = cursor.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let mut tmp_name = path.file_name().map_or_else(
            || "journald-cursor".to_owned(),
            |n| n.to_string_lossy().into_owned(),
        );
        let _ = write!(tmp_name, ".tmp.{}", std::process::id());
        let tmp_path = path.with_file_name(tmp_name);
        fs::write(&tmp_path, trimmed.as_bytes())?;
        fs::rename(&tmp_path, path)
    }
}

/// Build the exact `journalctl` CLI argument vector for streaming JSON entries.
pub fn build_journalctl_args(cfg: &JournaldSourceConfig, cursor: Option<&str>) -> Vec<String> {
    let mut args = vec![
        "--follow".to_owned(),
        "--output=json".to_owned(),
        "--no-pager".to_owned(),
    ];
    if let Some(c) = cursor {
        let c = c.trim();
        if !c.is_empty() {
            args.push(format!("--after-cursor={c}"));
        }
    }
    let dir = cfg.directory.trim();
    if !dir.is_empty() {
        args.push("--directory".to_owned());
        args.push(dir.to_owned());
    }
    for unit in &cfg.units {
        let u = unit.trim();
        if !u.is_empty() {
            args.push("-u".to_owned());
            args.push(u.to_owned());
        }
    }
    args
}

/// Stream, filter, batch, OTLP-encode, and atomically checkpoint newline-delimited
/// `journalctl -o json` records from any async buffered reader.
///
/// Returns the last committed `journald` cursor observed on the stream (if any).
#[allow(clippy::too_many_lines)]
pub async fn ingest_journald_lines<R>(
    mut reader: R,
    cfg: &JournaldSourceConfig,
    sink: &Arc<dyn SourceSink>,
    metrics: &Arc<EdgeSourcesMetrics>,
    cursor_store: &JournaldCursorStore,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Option<String>
where
    R: AsyncBufRead + Unpin,
{
    let batch_size = cfg
        .batch_size
        .clamp(MIN_JOURNALD_BATCH_SIZE, MAX_JOURNALD_BATCH_SIZE);
    let flush_dur = Duration::from_millis(cfg.flush_interval_ms.clamp(10, 60_000));
    let mut flush_tick = tokio::time::interval(flush_dur);
    flush_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut enc = OtlpLogBatchEncoder::new("hallow.source.journald");
    let mut line_buf = Vec::with_capacity(4096);
    let mut pending_cursor: Option<String> = None;
    let mut committed_cursor: Option<String> = None;
    let mut pending_batch: Option<(Bytes, usize, Option<String>)> = None;

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            res = reader.read_until(b'\n', &mut line_buf) => {
                match res {
                    Ok(0) => break,
                    Ok(_) => {
                        if line_buf.len() > MAX_JOURNALD_LINE_BYTES {
                            metrics.journald_errors.fetch_add(1, Ordering::Relaxed);
                            line_buf.clear();
                            continue;
                        }
                        if !trim_ascii_bytes(&line_buf).is_empty() {
                            if let Some(entry) = parse_journald_json_line(&line_buf) {
                                if !entry.cursor.is_empty() {
                                    pending_cursor = Some(entry.cursor.clone());
                                }
                                if cfg.matches_entry(&entry) {
                                    encode_journald_entry(&entry, &cfg.service, &mut enc);
                                    if enc.len() >= batch_size
                                        && !flush_journald_batch_blocking(
                                            &mut enc,
                                            &mut pending_batch,
                                            sink,
                                            metrics,
                                            cursor_store,
                                            &mut pending_cursor,
                                            &mut committed_cursor,
                                            &mut shutdown_rx,
                                            false,
                                        )
                                        .await
                                    {
                                        break;
                                    }
                                } else {
                                    metrics.journald_filtered.fetch_add(1, Ordering::Relaxed);
                                }
                            } else {
                                metrics.journald_errors.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        line_buf.clear();
                    }
                    Err(_) => {
                        metrics.journald_errors.fetch_add(1, Ordering::Relaxed);
                        break;
                    }
                }
            }
            _ = flush_tick.tick() => {
                if !flush_journald_batch_blocking(
                    &mut enc,
                    &mut pending_batch,
                    sink,
                    metrics,
                    cursor_store,
                    &mut pending_cursor,
                    &mut committed_cursor,
                    &mut shutdown_rx,
                    false,
                )
                .await
                {
                    break;
                }
            }
        }
    }

    let _ = flush_journald_batch_blocking(
        &mut enc,
        &mut pending_batch,
        sink,
        metrics,
        cursor_store,
        &mut pending_cursor,
        &mut committed_cursor,
        &mut shutdown_rx,
        true,
    )
    .await;
    committed_cursor
}

fn encode_journald_entry(
    entry: &JournaldEntry,
    default_service: &str,
    enc: &mut OtlpLogBatchEncoder,
) {
    let svc = if !default_service.trim().is_empty() {
        default_service.trim()
    } else if !entry.syslog_identifier.is_empty() {
        entry.syslog_identifier.as_str()
    } else {
        "journald"
    };
    let (sev_num, sev_text) = syslog_priority_to_otlp(entry.priority);
    let prio_str = entry.priority.to_string();
    let mut attrs: [(&[u8], &[u8]); 6] = [(&[], &[]); 6];
    let mut n = 0usize;
    attrs[n] = (b"journald.priority", prio_str.as_bytes());
    n += 1;
    if !entry.unit.is_empty() {
        attrs[n] = (b"journald.unit", entry.unit.as_bytes());
        n += 1;
    }
    if !entry.syslog_identifier.is_empty() {
        attrs[n] = (b"syslog.identifier", entry.syslog_identifier.as_bytes());
        n += 1;
    }
    if !entry.hostname.is_empty() {
        attrs[n] = (b"host.name", entry.hostname.as_bytes());
        n += 1;
    }
    if !entry.pid.is_empty() {
        attrs[n] = (b"process.pid", entry.pid.as_bytes());
        n += 1;
    }
    if !entry.cursor.is_empty() {
        attrs[n] = (b"journald.cursor", entry.cursor.as_bytes());
        n += 1;
    }
    enc.push_record(
        svc.as_bytes(),
        entry.timestamp_ns,
        sev_num,
        sev_text.as_bytes(),
        entry.message.as_bytes(),
        &attrs[..n],
    );
}

fn commit_journald_cursor(
    cursor: Option<String>,
    cursor_store: &JournaldCursorStore,
    committed_cursor: &mut Option<String>,
    metrics: &Arc<EdgeSourcesMetrics>,
) {
    if let Some(cursor) = cursor {
        let changed = committed_cursor.as_deref() != Some(cursor.as_str());
        if changed {
            if cursor_store.path().is_some() {
                if cursor_store.save(&cursor).is_ok() {
                    metrics
                        .journald_cursor_saves
                        .fetch_add(1, Ordering::Relaxed);
                } else {
                    metrics.journald_errors.fetch_add(1, Ordering::Relaxed);
                }
            }
            *committed_cursor = Some(cursor);
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn flush_journald_batch_blocking(
    enc: &mut OtlpLogBatchEncoder,
    pending_batch: &mut Option<(Bytes, usize, Option<String>)>,
    sink: &Arc<dyn SourceSink>,
    metrics: &Arc<EdgeSourcesMetrics>,
    cursor_store: &JournaldCursorStore,
    pending_cursor: &mut Option<String>,
    committed_cursor: &mut Option<String>,
    shutdown_rx: &mut watch::Receiver<bool>,
    is_shutdown: bool,
) -> bool {
    if pending_batch.is_none()
        && let Some((payload, n)) = enc.finish()
    {
        *pending_batch = Some((payload, n, pending_cursor.take()));
    }

    if let Some((payload, n, batch_cursor)) = pending_batch.take() {
        let mut accepted = false;
        if !is_shutdown {
            while !*shutdown_rx.borrow() {
                if sink.send_logs(payload.clone()) {
                    accepted = true;
                    break;
                }
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    () = tokio::time::sleep(Duration::from_millis(10)) => {}
                }
            }
        }
        if !accepted {
            // Bounded drain on shutdown/EOF; never advance cursor if batch is still refused.
            let deadline = tokio::time::Instant::now() + Duration::from_millis(250);
            while tokio::time::Instant::now() < deadline {
                if sink.send_logs(payload.clone()) {
                    accepted = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
        if accepted {
            metrics
                .journald_records
                .fetch_add(n as u64, Ordering::Relaxed);
            commit_journald_cursor(batch_cursor, cursor_store, committed_cursor, metrics);
        } else {
            metrics.backpressure_drops.fetch_add(1, Ordering::Relaxed);
            return false;
        }
    }

    // Filtered-only entries with no unaccepted batch may safely advance the cursor.
    if pending_batch.is_none() {
        commit_journald_cursor(
            pending_cursor.take(),
            cursor_store,
            committed_cursor,
            metrics,
        );
    }
    true
}

/// Spawn the `systemd-journald` collector streaming JSON lines from `journalctl`.
///
/// Spawns `journalctl` with `--follow --output=json --no-pager` (plus `--after-cursor`,
/// `--directory`, and `-u` flags), pipes its stdout asynchronously into [`ingest_journald_lines`],
/// and cleanly terminates & reaps the child process on shutdown without requiring Tokio's
/// optional `process` feature flag.
///
/// # Errors
/// Returns `std::io::Error` if `cfg.enabled` is `true` and configuration validation fails.
pub fn spawn_journald_source(
    cfg: &JournaldSourceConfig,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<EdgeSourcesMetrics>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<JournaldSourceHandle> {
    if !cfg.enabled {
        return Ok(JournaldSourceHandle { task: None });
    }
    cfg.validate()
        .map_err(|e| std::io::Error::new(ErrorKind::InvalidInput, e))?;
    let cfg = cfg.clone();

    let task = tokio::spawn(async move {
        let cursor_store = JournaldCursorStore::new(&cfg.checkpoint_path);
        let mut last_cursor = cursor_store.load();

        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            let args = build_journalctl_args(&cfg, last_cursor.as_deref());
            let mut cmd = Command::new(cfg.journalctl_bin.trim());
            cmd.args(&args)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null());

            let Ok(mut child) = cmd.spawn() else {
                metrics.journald_errors.fetch_add(1, Ordering::Relaxed);
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    () = tokio::time::sleep(JOURNALD_RESTART_BACKOFF) => continue,
                }
            };
            if let Some(mut stdout) = child.stdout.take() {
                let (mut writer, reader) = tokio::io::duplex(64 * 1024);
                let rt_handle = tokio::runtime::Handle::current();
                let bridge = tokio::task::spawn_blocking(move || {
                    let mut buf = [0u8; 8192];
                    loop {
                        match stdout.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if rt_handle.block_on(writer.write_all(&buf[..n])).is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });

                let next_cursor = ingest_journald_lines(
                    BufReader::new(reader),
                    &cfg,
                    &sink,
                    &metrics,
                    &cursor_store,
                    shutdown_rx.clone(),
                )
                .await;
                if next_cursor.is_some() {
                    last_cursor = next_cursor;
                }

                let _ = tokio::task::spawn_blocking(move || {
                    let _ = child.kill();
                    let _ = child.wait();
                })
                .await;
                let _ = tokio::time::timeout(Duration::from_millis(250), bridge).await;
            }

            if *shutdown_rx.borrow() {
                break;
            }
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                () = tokio::time::sleep(JOURNALD_RESTART_BACKOFF) => {}
            }
        }
    });

    Ok(JournaldSourceHandle { task: Some(task) })
}

// ============================================================================
// 3. Kubernetes Events Collector (EventList JSON + Bounded FIFO Deduper -> OTLP)
// ============================================================================

/// Declarative `[sources.k8s_events]` configuration for Kubernetes `EventList` polling.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct K8sEventsSourceConfig {
    pub enabled: bool,
    /// Kubernetes API server base URL (default `"https://kubernetes.default.svc"`).
    pub api_url: String,
    /// Optional namespace filter; empty polls `/api/v1/events`, non-empty polls
    /// `/api/v1/namespaces/{namespace}/events`.
    pub namespace: String,
    /// Service account bearer token file path.
    pub token_file: String,
    /// Optional literal bearer token override.
    pub bearer_token: String,
    /// Optional environment variable name holding the bearer token (takes precedence over literal).
    pub bearer_token_env: String,
    /// Poll interval in milliseconds (`500..=300_000`, default `5_000`).
    pub poll_interval_ms: u64,
    /// Bounded FIFO dedup table capacity (`64..=500_000`, default `16_384`).
    pub max_dedup_entries: usize,
    /// `service.name` attached to emitted OTLP log batches (default `"k8s-events"`).
    pub service: String,
    /// Optional atomic checkpoint file persisting accepted deduplication keys across restarts.
    pub checkpoint_path: String,
    /// Outbound TLS / mTLS configuration for the Kubernetes API server.
    pub tls: ClientTlsConfig,
}

impl Default for K8sEventsSourceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            api_url: DEFAULT_K8S_API_URL.to_owned(),
            namespace: String::new(),
            token_file: DEFAULT_K8S_TOKEN_FILE.to_owned(),
            bearer_token: String::new(),
            bearer_token_env: String::new(),
            poll_interval_ms: DEFAULT_K8S_POLL_INTERVAL_MS,
            max_dedup_entries: DEFAULT_K8S_MAX_DEDUP_ENTRIES,
            service: "k8s-events".to_owned(),
            checkpoint_path: String::new(),
            tls: ClientTlsConfig::default(),
        }
    }
}

impl K8sEventsSourceConfig {
    /// Validate Kubernetes events collector configuration invariants.
    ///
    /// # Errors
    /// Returns an error string if `poll_interval_ms`, `max_dedup_entries`, or `api_url` are invalid.
    pub fn validate(&self) -> Result<(), String> {
        if !(MIN_K8S_POLL_INTERVAL_MS..=MAX_K8S_POLL_INTERVAL_MS).contains(&self.poll_interval_ms) {
            return Err(format!(
                "sources.k8s_events.poll_interval_ms ({}) must be in {}..={}",
                self.poll_interval_ms, MIN_K8S_POLL_INTERVAL_MS, MAX_K8S_POLL_INTERVAL_MS
            ));
        }
        if !(MIN_K8S_MAX_DEDUP_ENTRIES..=MAX_K8S_MAX_DEDUP_ENTRIES)
            .contains(&self.max_dedup_entries)
        {
            return Err(format!(
                "sources.k8s_events.max_dedup_entries ({}) must be in {}..={}",
                self.max_dedup_entries, MIN_K8S_MAX_DEDUP_ENTRIES, MAX_K8S_MAX_DEDUP_ENTRIES
            ));
        }
        if self.enabled && self.api_url.trim().is_empty() {
            return Err("sources.k8s_events.api_url must be non-empty when enabled".to_owned());
        }
        Ok(())
    }

    /// Construct the target Kubernetes `EventList` endpoint URL.
    pub fn events_endpoint_url(&self) -> String {
        let base = self.api_url.trim().trim_end_matches('/');
        let ns = self.namespace.trim();
        if ns.is_empty() {
            format!("{base}/api/v1/events")
        } else {
            format!("{base}/api/v1/namespaces/{ns}/events")
        }
    }
}

/// Handle to the running Kubernetes events polling background task.
#[derive(Debug)]
pub struct K8sEventsSourceHandle {
    pub task: Option<JoinHandle<()>>,
}

impl K8sEventsSourceHandle {
    /// Wait for the Kubernetes events poller task to exit after shutdown is signaled.
    pub async fn join(mut self) {
        if let Some(t) = self.task.take() {
            let _ = t.await;
        }
    }
}

/// Decoded Kubernetes `Event` record extracted from an `EventList` JSON response.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct K8sEventRecord {
    pub uid: String,
    pub namespace: String,
    pub name: String,
    pub resource_version: String,
    pub event_type: String,
    pub reason: String,
    pub message: String,
    pub count: u64,
    pub timestamp_ns: u64,
    pub involved_kind: String,
    pub involved_name: String,
    pub involved_namespace: String,
    pub source_component: String,
}

/// Parse a Kubernetes `EventList` JSON document (`{"items": [...]}`) without external JSON crates.
///
/// # Errors
/// Returns an error message if the JSON is not a valid object or `items` is not an array.
pub fn parse_k8s_events_list_json(raw: &[u8]) -> Result<Vec<K8sEventRecord>, String> {
    let mut records = Vec::new();
    let mut items_err = None;
    let ok = mini_json::for_each_object_field(raw, |key, val| {
        if key != "items" || val == b"null" {
            return;
        }
        if !mini_json::for_each_array_item(val, |item| {
            if let Some(rec) = parse_k8s_event_item(item) {
                records.push(rec);
            }
        }) {
            items_err = Some("invalid 'items' array in Kubernetes EventList JSON".to_owned());
        }
    });
    if !ok {
        return Err("invalid Kubernetes EventList JSON object".to_owned());
    }
    if let Some(err) = items_err {
        return Err(err);
    }
    Ok(records)
}

#[allow(clippy::too_many_lines)]
fn parse_k8s_event_item(item: &[u8]) -> Option<K8sEventRecord> {
    let mut rec = K8sEventRecord {
        count: 1,
        ..K8sEventRecord::default()
    };
    let mut last_ts = 0u64;
    let mut event_time = 0u64;
    let mut series_ts = 0u64;
    let mut first_ts = 0u64;
    let mut creation_ts = 0u64;
    let mut has_explicit_count = false;

    let ok = mini_json::for_each_object_field(item, |key, val| match key {
        "metadata" => {
            let _ = mini_json::for_each_object_field(val, |mk, mv| {
                if mv == b"null" {
                    return;
                }
                match mk {
                    "uid" => rec.uid = mini_json::value_as_string(mv),
                    "namespace" => rec.namespace = mini_json::value_as_string(mv),
                    "name" => rec.name = mini_json::value_as_string(mv),
                    "resourceVersion" => rec.resource_version = mini_json::value_as_string(mv),
                    "creationTimestamp" => {
                        let s = mini_json::value_as_string(mv);
                        creation_ts = parse_rfc3339_ns(&s).unwrap_or(0);
                    }
                    _ => {}
                }
            });
        }
        "type" if val != b"null" => rec.event_type = mini_json::value_as_string(val),
        "reason" if val != b"null" => rec.reason = mini_json::value_as_string(val),
        "message" if val != b"null" => rec.message = mini_json::value_as_string(val),
        "count" if val != b"null" => {
            if let Ok(c) = mini_json::value_as_string(val).trim().parse::<u64>() {
                rec.count = c.max(1);
                has_explicit_count = true;
            }
        }
        "series" if val != b"null" => {
            let _ = mini_json::for_each_object_field(val, |sk, sv| {
                if sv == b"null" {
                    return;
                }
                if sk == "count" && !has_explicit_count {
                    if let Ok(c) = mini_json::value_as_string(sv).trim().parse::<u64>() {
                        rec.count = c.max(1);
                    }
                } else if sk == "lastObservedTime" {
                    let s = mini_json::value_as_string(sv);
                    series_ts = parse_rfc3339_ns(&s).unwrap_or(0);
                }
            });
        }
        "lastTimestamp" if val != b"null" => {
            let s = mini_json::value_as_string(val);
            last_ts = parse_rfc3339_ns(&s).unwrap_or(0);
        }
        "eventTime" if val != b"null" => {
            let s = mini_json::value_as_string(val);
            event_time = parse_rfc3339_ns(&s).unwrap_or(0);
        }
        "firstTimestamp" if val != b"null" => {
            let s = mini_json::value_as_string(val);
            first_ts = parse_rfc3339_ns(&s).unwrap_or(0);
        }
        "involvedObject" if val != b"null" => {
            let _ = mini_json::for_each_object_field(val, |ik, iv| {
                if iv == b"null" {
                    return;
                }
                match ik {
                    "kind" => rec.involved_kind = mini_json::value_as_string(iv),
                    "name" => rec.involved_name = mini_json::value_as_string(iv),
                    "namespace" => rec.involved_namespace = mini_json::value_as_string(iv),
                    _ => {}
                }
            });
        }
        "source" if val != b"null" => {
            let _ = mini_json::for_each_object_field(val, |sk, sv| {
                if sk == "component" && sv != b"null" {
                    rec.source_component = mini_json::value_as_string(sv);
                }
            });
        }
        "reportingComponent" if val != b"null" && rec.source_component.is_empty() => {
            rec.source_component = mini_json::value_as_string(val);
        }
        _ => {}
    });

    if !ok
        || (rec.uid.is_empty()
            && rec.name.is_empty()
            && rec.reason.is_empty()
            && rec.message.is_empty())
    {
        return None;
    }
    if rec.namespace.is_empty() && !rec.involved_namespace.is_empty() {
        rec.namespace.clone_from(&rec.involved_namespace);
    }
    if rec.event_type.is_empty() {
        "Normal".clone_into(&mut rec.event_type);
    }
    rec.timestamp_ns = [last_ts, series_ts, event_time, first_ts, creation_ts]
        .into_iter()
        .find(|&t| t > 0)
        .unwrap_or(0);

    Some(rec)
}

/// Bounded FIFO deduplicator keyed by `(uid, resourceVersion, count)`.
///
/// Emits new events and updated event occurrences (bumped `resourceVersion` or `count`) while
/// strictly bounding memory to `max_entries`.
#[derive(Debug, Clone)]
pub struct K8sEventDeduper {
    max_entries: usize,
    seen: HashSet<(String, String, u64)>,
    order: VecDeque<(String, String, u64)>,
}

impl K8sEventDeduper {
    /// Create a bounded FIFO deduplicator retaining at most `max_entries` keys (min `1`).
    pub fn new(max_entries: usize) -> Self {
        let cap = max_entries.max(1);
        Self {
            max_entries: cap,
            seen: HashSet::with_capacity(cap.min(1024)),
            order: VecDeque::with_capacity(cap.min(1024)),
        }
    }

    fn dedup_key(event: &K8sEventRecord) -> (String, String, u64) {
        let id = if event.uid.is_empty() {
            format!("{}/{}", event.namespace, event.name)
        } else {
            event.uid.clone()
        };
        (id, event.resource_version.clone(), event.count)
    }

    /// Read-only check whether `event` has already been accepted and recorded.
    pub fn contains(&self, event: &K8sEventRecord) -> bool {
        let key = Self::dedup_key(event);
        self.seen.contains(&key)
    }

    /// Record `event` as accepted into the bounded FIFO deduplication table.
    pub fn insert(&mut self, event: &K8sEventRecord) {
        let key = Self::dedup_key(event);
        self.insert_key(key);
    }

    fn insert_key(&mut self, key: (String, String, u64)) {
        if self.seen.contains(&key) {
            return;
        }
        while self.order.len() >= self.max_entries {
            if let Some(oldest) = self.order.pop_front() {
                self.seen.remove(&oldest);
            }
        }
        self.seen.insert(key.clone());
        self.order.push_back(key);
    }

    /// Check whether `event` has not yet been seen for its `(uid, resourceVersion, count)` tuple.
    ///
    /// Returns `true` if the event is new (and records it), or `false` if it is a duplicate.
    pub fn check_and_insert(&mut self, event: &K8sEventRecord) -> bool {
        let key = Self::dedup_key(event);
        if self.seen.contains(&key) {
            return false;
        }
        self.insert_key(key);
        true
    }

    fn load_checkpoint(&mut self, path: &str) {
        if path.trim().is_empty() {
            return;
        }
        let Ok(raw) = fs::read_to_string(path) else {
            return;
        };
        for line in raw.lines() {
            let mut parts = line.splitn(3, '\t');
            let (Some(id), Some(rv), Some(cnt_s)) = (parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            if let Ok(cnt) = cnt_s.parse::<u64>() {
                self.insert_key((id.to_owned(), rv.to_owned(), cnt));
            }
        }
    }

    fn save_checkpoint_atomic(&self, path: &str) {
        if path.trim().is_empty() {
            return;
        }
        let mut out = String::with_capacity(self.order.len() * 48);
        for (id, rv, cnt) in &self.order {
            let clean_id = id.replace(['\t', '\r', '\n'], "_");
            let clean_rv = rv.replace(['\t', '\r', '\n'], "_");
            let _ = writeln!(out, "{clean_id}\t{clean_rv}\t{cnt}");
        }
        if let Some(parent) = Path::new(path).parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = fs::create_dir_all(parent);
        }
        let tmp = format!("{path}.tmp");
        if fs::write(&tmp, out.as_bytes()).is_ok() {
            let _ = fs::rename(&tmp, path);
        }
    }

    /// Current number of deduplication keys stored.
    #[inline]
    pub fn len(&self) -> usize {
        self.order.len()
    }

    /// Returns `true` when no keys are stored.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    /// Clear all stored deduplication keys.
    pub fn clear(&mut self) {
        self.seen.clear();
        self.order.clear();
    }
}

/// Encode a slice of [`K8sEventRecord`]s into a compact OTLP `ExportLogsServiceRequest` wire batch.
pub fn encode_k8s_events_to_otlp(
    events: &[K8sEventRecord],
    service: &str,
) -> Option<(Bytes, usize)> {
    if events.is_empty() {
        return None;
    }
    let svc = if service.trim().is_empty() {
        "k8s-events"
    } else {
        service.trim()
    };
    let mut enc = OtlpLogBatchEncoder::new("hallow.source.k8s_events");

    for ev in events {
        let (sev_num, sev_text) = if ev.event_type.eq_ignore_ascii_case("warning") {
            (13u8, b"WARN".as_slice())
        } else if ev.event_type.eq_ignore_ascii_case("error") {
            (17u8, b"ERROR".as_slice())
        } else {
            (9u8, b"INFO".as_slice())
        };
        let fallback_body;
        let body: &[u8] = if ev.message.is_empty() {
            fallback_body = format!("{}: {}/{}", ev.reason, ev.involved_kind, ev.involved_name);
            fallback_body.as_bytes()
        } else {
            ev.message.as_bytes()
        };
        let count_str = ev.count.to_string();
        let mut attrs: [(&[u8], &[u8]); 10] = [(&[], &[]); 10];
        let mut n = 0usize;
        attrs[n] = (b"k8s.namespace.name", ev.namespace.as_bytes());
        n += 1;
        attrs[n] = (b"k8s.event.reason", ev.reason.as_bytes());
        n += 1;
        attrs[n] = (b"k8s.event.type", ev.event_type.as_bytes());
        n += 1;
        attrs[n] = (b"k8s.involved_object.kind", ev.involved_kind.as_bytes());
        n += 1;
        attrs[n] = (b"k8s.involved_object.name", ev.involved_name.as_bytes());
        n += 1;
        attrs[n] = (b"k8s.event.count", count_str.as_bytes());
        n += 1;
        if !ev.uid.is_empty() {
            attrs[n] = (b"k8s.event.uid", ev.uid.as_bytes());
            n += 1;
        }
        if !ev.name.is_empty() {
            attrs[n] = (b"k8s.event.name", ev.name.as_bytes());
            n += 1;
        }
        if !ev.resource_version.is_empty() {
            attrs[n] = (
                b"k8s.event.resource_version",
                ev.resource_version.as_bytes(),
            );
            n += 1;
        }
        if !ev.source_component.is_empty() {
            attrs[n] = (
                b"k8s.event.source.component",
                ev.source_component.as_bytes(),
            );
            n += 1;
        }
        enc.push_record(
            svc.as_bytes(),
            ev.timestamp_ns,
            sev_num,
            sev_text,
            body,
            &attrs[..n],
        );
    }

    enc.finish()
}

fn resolve_k8s_events_token(cfg: &K8sEventsSourceConfig) -> Result<Option<String>, String> {
    if let Some(tok) = resolve_secret(&cfg.bearer_token_env, &cfg.bearer_token) {
        return Ok(Some(tok));
    }
    let path = cfg.token_file.trim();
    if path.is_empty() {
        return Ok(None);
    }
    match fs::read_to_string(path) {
        Ok(raw) => {
            let trimmed = raw.trim();
            Ok((!trimmed.is_empty()).then(|| trimmed.to_owned()))
        }
        Err(e) if e.kind() == ErrorKind::NotFound && path == DEFAULT_K8S_TOKEN_FILE => Ok(None),
        Err(e) => Err(format!("failed to read k8s token file '{path}': {e}")),
    }
}

fn effective_k8s_events_tls(cfg: &K8sEventsSourceConfig) -> ClientTlsConfig {
    let mut tls = cfg.tls.clone();
    if tls.ca_path.trim().is_empty()
        && cfg.api_url.trim().starts_with("https://")
        && Path::new(DEFAULT_K8S_CA_FILE).is_file()
    {
        DEFAULT_K8S_CA_FILE.clone_into(&mut tls.ca_path);
    }
    tls
}

/// Perform a single HTTP/HTTPS fetch and JSON decode of Kubernetes events.
///
/// # Errors
/// Returns an error message on token read failure, HTTP transport/status failure,
/// response size limit exceeded, or malformed `EventList` JSON.
pub async fn fetch_k8s_events_once(
    client: &HallowHttpClient,
    cfg: &K8sEventsSourceConfig,
) -> Result<Vec<K8sEventRecord>, String> {
    let url = cfg.events_endpoint_url();
    let token = resolve_k8s_events_token(cfg)?;

    let mut req_builder = Request::builder().method(Method::GET).uri(&url);
    if let Some(tok) = token {
        let hv = HeaderValue::from_str(&format!("Bearer {tok}"))
            .map_err(|e| format!("invalid k8s bearer token header: {e}"))?;
        req_builder = req_builder.header(AUTHORIZATION, hv);
    }
    let req = req_builder
        .body(Full::new(Bytes::new()))
        .map_err(|e| format!("failed to build k8s events request: {e}"))?;

    let resp = tokio::time::timeout(K8S_HTTP_TIMEOUT, client.request(req))
        .await
        .map_err(|_| "k8s events HTTP request timed out".to_owned())?
        .map_err(|e| format!("k8s events HTTP request failed: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("k8s events API returned HTTP status {status}"));
    }
    let limited = Limited::new(resp.into_body(), MAX_K8S_EVENTS_RESPONSE_BYTES);
    let body = tokio::time::timeout(K8S_HTTP_TIMEOUT, limited.collect())
        .await
        .map_err(|_| "k8s events response body timed out".to_owned())?
        .map_err(|e| format!("k8s events response body read failed: {e}"))?
        .to_bytes();

    parse_k8s_events_list_json(&body)
}

/// Spawn the background Kubernetes `EventList` polling collector.
///
/// # Errors
/// Returns `std::io::Error` if configuration validation or outbound TLS client initialization fails.
#[allow(clippy::too_many_lines)]
pub fn spawn_k8s_events_source(
    cfg: &K8sEventsSourceConfig,
    sink: Arc<dyn SourceSink>,
    metrics: Arc<EdgeSourcesMetrics>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<K8sEventsSourceHandle> {
    if !cfg.enabled {
        return Ok(K8sEventsSourceHandle { task: None });
    }
    cfg.validate()
        .map_err(|e| std::io::Error::new(ErrorKind::InvalidInput, e))?;
    let tls_cfg = effective_k8s_events_tls(cfg);
    let client = build_http_client(&tls_cfg, false)
        .map_err(|e| std::io::Error::new(ErrorKind::InvalidInput, e.to_string()))?;
    let cfg = cfg.clone();

    let task = tokio::spawn(async move {
        let poll_dur = Duration::from_millis(cfg.poll_interval_ms);
        let retry_dur = poll_dur.min(Duration::from_millis(25));
        let mut deduper = K8sEventDeduper::new(cfg.max_dedup_entries);
        deduper.load_checkpoint(&cfg.checkpoint_path);
        let mut pending: Option<(Bytes, usize, Vec<K8sEventRecord>)> = None;

        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            if let Some((payload, n, fresh)) = pending.take() {
                if sink.send_logs(payload.clone()) {
                    metrics
                        .k8s_events_emitted
                        .fetch_add(n as u64, Ordering::Relaxed);
                    for ev in &fresh {
                        deduper.insert(ev);
                    }
                    deduper.save_checkpoint_atomic(&cfg.checkpoint_path);
                } else {
                    pending = Some((payload, n, fresh));
                    tokio::select! {
                        changed = shutdown_rx.changed() => {
                            if changed.is_err() || *shutdown_rx.borrow() {
                                break;
                            }
                        }
                        () = tokio::time::sleep(retry_dur) => {}
                    }
                    continue;
                }
            }

            metrics.k8s_events_polls.fetch_add(1, Ordering::Relaxed);
            match fetch_k8s_events_once(&client, &cfg).await {
                Ok(events) => {
                    let mut batch_seen: HashSet<(String, String, u64)> = HashSet::new();
                    let mut fresh = Vec::new();
                    for ev in events {
                        let key = K8sEventDeduper::dedup_key(&ev);
                        if !deduper.contains(&ev) && batch_seen.insert(key) {
                            fresh.push(ev);
                        } else {
                            metrics.k8s_events_deduped.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    if let Some((payload, n)) = encode_k8s_events_to_otlp(&fresh, &cfg.service) {
                        if sink.send_logs(payload.clone()) {
                            metrics
                                .k8s_events_emitted
                                .fetch_add(n as u64, Ordering::Relaxed);
                            for ev in &fresh {
                                deduper.insert(ev);
                            }
                            deduper.save_checkpoint_atomic(&cfg.checkpoint_path);
                        } else {
                            // Keep batch and do NOT mark events seen until send_logs succeeds.
                            pending = Some((payload, n, fresh));
                            tokio::select! {
                                changed = shutdown_rx.changed() => {
                                    if changed.is_err() || *shutdown_rx.borrow() {
                                        break;
                                    }
                                }
                                () = tokio::time::sleep(retry_dur) => {}
                            }
                            continue;
                        }
                    }
                }
                Err(_) => {
                    metrics.k8s_events_errors.fetch_add(1, Ordering::Relaxed);
                }
            }

            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                () = tokio::time::sleep(poll_dur) => {}
            }
        }

        // Bounded drain on shutdown: if still refused, count drop without marking events seen.
        if let Some((payload, n, fresh)) = pending.take() {
            let deadline = tokio::time::Instant::now() + Duration::from_millis(250);
            let mut accepted = false;
            while tokio::time::Instant::now() < deadline {
                if sink.send_logs(payload.clone()) {
                    accepted = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            if accepted {
                metrics
                    .k8s_events_emitted
                    .fetch_add(n as u64, Ordering::Relaxed);
                for ev in &fresh {
                    deduper.insert(ev);
                }
                deduper.save_checkpoint_atomic(&cfg.checkpoint_path);
            } else {
                metrics.backpressure_drops.fetch_add(1, Ordering::Relaxed);
            }
        }
    });

    Ok(K8sEventsSourceHandle { task: Some(task) })
}

// ============================================================================
// 4. CRI & Docker Container Log Auto-Unwrapper + K8s Pod Log Path Parser
// ============================================================================

/// Container log line unwrapping mode for container runtime log files.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ContainerLogFormat {
    /// Automatically detect CRI or Docker JSON-file envelopes; pass plain lines through unchanged.
    #[default]
    Auto,
    /// Disable container envelope unwrapping.
    None,
    /// Unwrap Kubernetes CRI lines (`<rfc3339> <stdout|stderr> <F|P> <message>`).
    Cri,
    /// Unwrap Docker JSON-file driver lines (`{"log":"...","stream":"...","time":"..."}`).
    Docker,
}

/// Unwrapped container log payload and metadata extracted from a CRI or Docker log line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnwrappedContainerLog {
    pub message: Vec<u8>,
    pub timestamp_ns: u64,
    pub stream: String,
    pub format: ContainerLogFormat,
    /// `true` when this record came from a CRI `P` (partial) line prior to reassembly.
    pub is_partial: bool,
    /// Number of CRI `P` partial fragments reassembled into this complete record (`0` if none).
    pub reassembled_partials: usize,
}

/// Unwrap a single CRI or Docker JSON-file log line according to `format`.
///
/// Returns `None` when `format == ContainerLogFormat::None` or the line does not match the
/// requested container envelope format (zero heap allocation on plain-text pass-through).
pub fn unwrap_container_log_line(
    line: &[u8],
    format: ContainerLogFormat,
) -> Option<UnwrappedContainerLog> {
    let trimmed = strip_line_ending(line);
    if trimmed.is_empty() {
        return None;
    }
    match format {
        ContainerLogFormat::None => None,
        ContainerLogFormat::Cri => parse_cri_line(trimmed),
        ContainerLogFormat::Docker => parse_docker_json_line(trimmed, false),
        ContainerLogFormat::Auto => {
            if trimmed[0] == b'{' {
                parse_docker_json_line(trimmed, true)
            } else {
                parse_cri_line(trimmed)
            }
        }
    }
}

#[inline]
fn split_cri_line_ref(line: &[u8]) -> Option<(&[u8], &'static str, bool, &[u8])> {
    // Format: `<RFC3339Nano> <stdout|stderr> <F|P[:tags]>[ <message>]`
    // Shortest valid CRI line: `<20B rfc3339> <6B stream> <1B tag>` = 29 bytes.
    if line.len() < 29 || !line[0].is_ascii_digit() {
        return None;
    }
    let sp1 = memchr::memchr(b' ', line)?;
    let ts_bytes = &line[..sp1];

    let rest1 = &line[sp1 + 1..];
    let (stream, rest2) = if let Some(r) = rest1.strip_prefix(b"stdout ") {
        ("stdout", r)
    } else {
        let r = rest1.strip_prefix(b"stderr ")?;
        ("stderr", r)
    };

    let (is_partial, message) = if let Some(msg) = rest2.strip_prefix(b"F ") {
        (false, msg)
    } else if let Some(msg) = rest2.strip_prefix(b"P ") {
        (true, msg)
    } else if rest2 == b"F" {
        (false, b"".as_slice())
    } else if rest2 == b"P" {
        (true, b"".as_slice())
    } else {
        let (tag, msg) = match memchr::memchr(b' ', rest2) {
            Some(sp3) => (&rest2[..sp3], &rest2[sp3 + 1..]),
            None => (rest2, b"".as_slice()),
        };
        if tag.starts_with(b"F:") {
            (false, msg)
        } else if tag.starts_with(b"P:") {
            (true, msg)
        } else {
            return None;
        }
    };

    Some((ts_bytes, stream, is_partial, message))
}

fn parse_cri_line(line: &[u8]) -> Option<UnwrappedContainerLog> {
    let (ts_bytes, stream, is_partial, message) = split_cri_line_ref(line)?;
    let timestamp_ns = parse_rfc3339_ns_bytes(ts_bytes)?;

    Some(UnwrappedContainerLog {
        message: message.to_vec(),
        timestamp_ns,
        stream: stream.to_owned(),
        format: ContainerLogFormat::Cri,
        is_partial,
        reassembled_partials: 0,
    })
}

fn parse_docker_json_line(line: &[u8], strict_auto: bool) -> Option<UnwrappedContainerLog> {
    let trimmed = trim_ascii_bytes(line);
    if !trimmed.starts_with(b"{") {
        return None;
    }

    let mut log_msg: Option<String> = None;
    let mut stream = String::new();
    let mut timestamp_ns = 0u64;
    let mut has_stream = false;
    let mut has_time = false;

    let ok = mini_json::for_each_object_field(trimmed, |key, val| match key {
        "log" if val.starts_with(b"\"") => {
            log_msg = Some(mini_json::value_as_string(val));
        }
        "stream" if val.starts_with(b"\"") => {
            let s = mini_json::value_as_string(val);
            if s == "stdout" || s == "stderr" {
                stream = s;
                has_stream = true;
            }
        }
        "time" if val.starts_with(b"\"") => {
            let s = mini_json::value_as_string(val);
            if let Some(ns) = parse_rfc3339_ns(&s) {
                timestamp_ns = ns;
                has_time = true;
            }
        }
        _ => {}
    });

    if !ok {
        return None;
    }
    let raw_log = log_msg?;
    if strict_auto && !has_stream && !has_time {
        return None;
    }

    let cleaned = raw_log
        .strip_suffix("\r\n")
        .or_else(|| raw_log.strip_suffix('\n'))
        .unwrap_or(&raw_log);

    Some(UnwrappedContainerLog {
        message: cleaned.as_bytes().to_vec(),
        timestamp_ns,
        stream,
        format: ContainerLogFormat::Docker,
        is_partial: false,
        reassembled_partials: 0,
    })
}

#[derive(Debug, Default, Clone)]
struct PartialStreamBuf {
    timestamp_ns: u64,
    bytes: Vec<u8>,
    partials: usize,
}

impl PartialStreamBuf {
    fn is_empty(&self) -> bool {
        self.partials == 0 && self.bytes.is_empty()
    }

    fn take_complete(&mut self, stream: &str) -> UnwrappedContainerLog {
        let out = UnwrappedContainerLog {
            message: std::mem::take(&mut self.bytes),
            timestamp_ns: self.timestamp_ns,
            stream: stream.to_owned(),
            format: ContainerLogFormat::Cri,
            is_partial: false,
            reassembled_partials: self.partials,
        };
        self.timestamp_ns = 0;
        self.partials = 0;
        out
    }

    fn emit_and_clear<F>(&mut self, stream: &str, emit: &mut F)
    where
        F: FnMut(u64, &str, &[u8], usize),
    {
        let ts = self.timestamp_ns;
        let partials = self.partials;
        emit(ts, stream, &self.bytes, partials);
        self.bytes.clear();
        if self.bytes.capacity() > 64 * 1024 {
            self.bytes.shrink_to(16 * 1024);
        }
        self.timestamp_ns = 0;
        self.partials = 0;
    }
}

/// Stateful per-stream CRI `P` partial-line reassembler with a strict maximum byte cap.
///
/// Tracks `stdout` and `stderr` partial buffers independently so interleaved `stderr` lines
/// never corrupt an in-flight `stdout` partial reassembly.
#[derive(Debug, Clone)]
pub struct CriPartialAssembler {
    max_bytes: usize,
    stdout: PartialStreamBuf,
    stderr: PartialStreamBuf,
    cached_ts_prefix: [u8; 19],
    cached_ts_base_ns: u64,
}

impl Default for CriPartialAssembler {
    fn default() -> Self {
        Self::new(DEFAULT_CRI_MAX_PARTIAL_BYTES)
    }
}

impl CriPartialAssembler {
    /// Create a new CRI partial-line assembler capping buffered line assembly at `max_bytes`.
    pub fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes: max_bytes.max(1),
            stdout: PartialStreamBuf::default(),
            stderr: PartialStreamBuf::default(),
            cached_ts_prefix: [0u8; 19],
            cached_ts_base_ns: 0,
        }
    }

    /// Maximum buffered bytes per stream before forcing a bounded flush.
    #[inline]
    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// Total bytes currently held across in-flight `stdout` and `stderr` partial buffers.
    #[inline]
    pub fn buffered_bytes(&self) -> usize {
        self.stdout
            .bytes
            .len()
            .saturating_add(self.stderr.bytes.len())
    }

    /// Returns `true` when no partial fragments are buffered.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.stdout.is_empty() && self.stderr.is_empty()
    }

    /// Feed an already-unwrapped [`UnwrappedContainerLog`] into the assembler, invoking `emit`
    /// for each complete (or max-byte-bounded) log record produced.
    pub fn push<F>(&mut self, log: UnwrappedContainerLog, mut emit: F)
    where
        F: FnMut(UnwrappedContainerLog),
    {
        if log.format != ContainerLogFormat::Cri {
            emit(log);
            return;
        }
        let max_bytes = self.max_bytes;
        let stream_name = if log.stream == "stderr" {
            "stderr"
        } else {
            "stdout"
        };
        let slot = if stream_name == "stderr" {
            &mut self.stderr
        } else {
            &mut self.stdout
        };

        if log.is_partial {
            if slot.is_empty() {
                slot.timestamp_ns = log.timestamp_ns;
            }
            let remaining = max_bytes.saturating_sub(slot.bytes.len());
            if log.message.len() > remaining {
                slot.bytes.extend_from_slice(&log.message[..remaining]);
                slot.partials += 1;
                emit(slot.take_complete(stream_name));
                let overflow = &log.message[remaining..];
                let cap = overflow.len().min(max_bytes);
                slot.timestamp_ns = log.timestamp_ns;
                slot.bytes.extend_from_slice(&overflow[..cap]);
                slot.partials = 1;
                if slot.bytes.len() >= max_bytes {
                    emit(slot.take_complete(stream_name));
                }
            } else {
                slot.bytes.extend_from_slice(&log.message);
                slot.partials += 1;
                if slot.bytes.len() >= max_bytes {
                    emit(slot.take_complete(stream_name));
                }
            }
        } else if slot.is_empty() {
            emit(log);
        } else {
            let remaining = max_bytes.saturating_sub(slot.bytes.len());
            if log.message.len() <= remaining {
                slot.bytes.extend_from_slice(&log.message);
                emit(slot.take_complete(stream_name));
            } else {
                slot.bytes.extend_from_slice(&log.message[..remaining]);
                emit(slot.take_complete(stream_name));
                let tail = &log.message[remaining..];
                emit(UnwrappedContainerLog {
                    message: tail[..tail.len().min(max_bytes)].to_vec(),
                    timestamp_ns: log.timestamp_ns,
                    stream: stream_name.to_owned(),
                    format: ContainerLogFormat::Cri,
                    is_partial: false,
                    reassembled_partials: 0,
                });
            }
        }
    }

    /// Convenience helper combining [`unwrap_container_log_line`] and [`Self::push`].
    ///
    /// Returns `true` if `line` matched a container envelope (and was either emitted or buffered
    /// as a CRI partial), or `false` if the line should be processed verbatim as a plain log line.
    pub fn push_line<F>(&mut self, line: &[u8], format: ContainerLogFormat, emit: F) -> bool
    where
        F: FnMut(UnwrappedContainerLog),
    {
        let Some(unwrapped) = unwrap_container_log_line(line, format) else {
            return false;
        };
        self.push(unwrapped, emit);
        true
    }

    /// Zero-allocation borrowed fast path combining container envelope unwrapping and CRI `P`
    /// partial-line reassembly.
    ///
    /// Invokes `emit(timestamp_ns, stream, message_slice, reassembled_partials)` for each complete
    /// (or `max_bytes`-bounded) record produced. For complete (`F`) CRI lines with no pending
    /// partials, invokes `emit` directly on borrowed `&[u8]` slices with zero heap allocations.
    ///
    /// Returns `true` if `line` matched a container envelope (and was either emitted or buffered
    /// as a CRI partial), or `false` if the line should be processed verbatim as a plain log line.
    pub fn push_line_ref<F>(&mut self, line: &[u8], format: ContainerLogFormat, mut emit: F) -> bool
    where
        F: FnMut(u64, &str, &[u8], usize),
    {
        let trimmed = strip_line_ending(line);
        if trimmed.is_empty() {
            return false;
        }
        match format {
            ContainerLogFormat::None => false,
            ContainerLogFormat::Docker => {
                let Some(u) = parse_docker_json_line(trimmed, false) else {
                    return false;
                };
                emit(
                    u.timestamp_ns,
                    &u.stream,
                    &u.message,
                    u.reassembled_partials,
                );
                true
            }
            ContainerLogFormat::Auto if trimmed[0] == b'{' => {
                let Some(u) = parse_docker_json_line(trimmed, true) else {
                    return false;
                };
                emit(
                    u.timestamp_ns,
                    &u.stream,
                    &u.message,
                    u.reassembled_partials,
                );
                true
            }
            ContainerLogFormat::Cri | ContainerLogFormat::Auto => {
                let Some((ts_bytes, stream, is_partial, message)) = split_cri_line_ref(trimmed)
                else {
                    return false;
                };
                let Some(timestamp_ns) = self.parse_cri_timestamp_ns(ts_bytes) else {
                    return false;
                };
                self.push_cri_ref(timestamp_ns, stream, is_partial, message, &mut emit);
                true
            }
        }
    }

    #[inline]
    fn parse_cri_timestamp_ns(&mut self, ts: &[u8]) -> Option<u64> {
        if self.cached_ts_base_ns != 0 && ts.len() >= 20 && ts[..19] == self.cached_ts_prefix {
            let last = ts[ts.len() - 1];
            if last == b'Z' || last == b'z' {
                if ts.len() == 20 {
                    return Some(self.cached_ts_base_ns);
                }
                if ts[19] == b'.' {
                    let nanos = parse_rfc3339_frac_nanos(&ts[20..ts.len() - 1])?;
                    return self.cached_ts_base_ns.checked_add(nanos);
                }
            }
        }
        let ns = parse_rfc3339_ns_bytes(ts)?;
        if ts.len() >= 20 && matches!(ts[ts.len() - 1], b'Z' | b'z') {
            let base = ns - (ns % 1_000_000_000);
            if base > 0 {
                self.cached_ts_prefix.copy_from_slice(&ts[..19]);
                self.cached_ts_base_ns = base;
            }
        }
        Some(ns)
    }

    #[inline]
    fn push_cri_ref<F>(
        &mut self,
        timestamp_ns: u64,
        stream: &'static str,
        is_partial: bool,
        message: &[u8],
        emit: &mut F,
    ) where
        F: FnMut(u64, &str, &[u8], usize),
    {
        let max_bytes = self.max_bytes;
        let slot = if stream == "stderr" {
            &mut self.stderr
        } else {
            &mut self.stdout
        };

        if !is_partial && slot.is_empty() {
            emit(timestamp_ns, stream, message, 0);
            return;
        }

        if is_partial {
            if slot.is_empty() {
                slot.timestamp_ns = timestamp_ns;
            }
            let remaining = max_bytes.saturating_sub(slot.bytes.len());
            if message.len() > remaining {
                slot.bytes.extend_from_slice(&message[..remaining]);
                slot.partials += 1;
                slot.emit_and_clear(stream, emit);
                let overflow = &message[remaining..];
                let cap = overflow.len().min(max_bytes);
                slot.timestamp_ns = timestamp_ns;
                slot.bytes.extend_from_slice(&overflow[..cap]);
                slot.partials = 1;
                if slot.bytes.len() >= max_bytes {
                    slot.emit_and_clear(stream, emit);
                }
            } else {
                slot.bytes.extend_from_slice(message);
                slot.partials += 1;
                if slot.bytes.len() >= max_bytes {
                    slot.emit_and_clear(stream, emit);
                }
            }
        } else {
            let remaining = max_bytes.saturating_sub(slot.bytes.len());
            if message.len() <= remaining {
                slot.bytes.extend_from_slice(message);
                slot.emit_and_clear(stream, emit);
            } else {
                slot.bytes.extend_from_slice(&message[..remaining]);
                slot.emit_and_clear(stream, emit);
                let tail = &message[remaining..];
                emit(timestamp_ns, stream, &tail[..tail.len().min(max_bytes)], 0);
            }
        }
    }

    /// Flush any incomplete buffered CRI partial lines (e.g. on file rotation or shutdown).
    pub fn flush<F>(&mut self, mut emit: F)
    where
        F: FnMut(UnwrappedContainerLog),
    {
        if !self.stdout.is_empty() {
            emit(self.stdout.take_complete("stdout"));
        }
        if !self.stderr.is_empty() {
            emit(self.stderr.take_complete("stderr"));
        }
    }
}

/// Kubernetes pod & container metadata parsed from `/var/log/pods/<ns>_<pod>_<uid>/<container>/<n>.log`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct K8sPodLogMeta {
    pub namespace: String,
    pub pod: String,
    pub uid: String,
    pub container: String,
}

impl K8sPodLogMeta {
    /// Borrow fields as a `(namespace, pod, uid, container)` tuple.
    #[inline]
    pub fn as_tuple(&self) -> (&str, &str, &str, &str) {
        (&self.namespace, &self.pod, &self.uid, &self.container)
    }
}

/// Parse a Kubernetes pod log file path into `(namespace, pod, uid, container)` metadata.
///
/// Accepts standard `/var/log/pods/<namespace>_<pod>_<uid>/<container>/<n>.log` paths as well
/// as `DaemonSet` `hostfs`-prefixed paths (`/hostfs/var/log/pods/...`) and rotated suffixes
/// (`0.log.20261225-101530`).
pub fn parse_k8s_pod_log_path(path: &str) -> Option<K8sPodLogMeta> {
    let segs: Vec<&str> = path.split(['/', '\\']).filter(|s| !s.is_empty()).collect();
    // Locate `var/log/pods/<pod_dir>/<container>/<file>`
    let pods_idx = segs
        .windows(3)
        .position(|w| w == ["var", "log", "pods"])
        .map(|i| i + 2)?;
    if pods_idx + 3 >= segs.len() {
        return None;
    }
    let pod_dir = segs[pods_idx + 1];
    let container = segs[pods_idx + 2];
    let file_name = segs[pods_idx + 3];
    if segs.len() != pods_idx + 4 {
        return None;
    }
    let is_log_file = Path::new(file_name)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("log"))
        || file_name.contains(".log.");
    if container.is_empty() || !is_log_file {
        return None;
    }

    let (namespace, pod_and_uid) = pod_dir.split_once('_')?;
    let (pod, uid) = pod_and_uid.rsplit_once('_')?;
    if namespace.is_empty() || pod.is_empty() || uid.is_empty() {
        return None;
    }

    Some(K8sPodLogMeta {
        namespace: namespace.to_owned(),
        pod: pod.to_owned(),
        uid: uid.to_owned(),
        container: container.to_owned(),
    })
}

// ============================================================================
// Shared Pure-Rust Byte & RFC 3339 Helpers
// ============================================================================

#[inline]
fn trim_ascii_bytes(mut s: &[u8]) -> &[u8] {
    while let Some(&first) = s.first() {
        if first.is_ascii_whitespace() {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = s.last() {
        if last.is_ascii_whitespace() {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

#[inline]
fn strip_line_ending(line: &[u8]) -> &[u8] {
    let s = line.strip_suffix(b"\n").unwrap_or(line);
    s.strip_suffix(b"\r").unwrap_or(s)
}

const FRAC_SCALES: [u64; 9] = [
    100_000_000,
    10_000_000,
    1_000_000,
    100_000,
    10_000,
    1_000,
    100,
    10,
    1,
];

#[inline]
fn parse_2_digits(b: &[u8], idx: usize) -> Option<u32> {
    let d0 = b[idx].wrapping_sub(b'0');
    let d1 = b[idx + 1].wrapping_sub(b'0');
    if d0 > 9 || d1 > 9 {
        return None;
    }
    Some(u32::from(d0) * 10 + u32::from(d1))
}

#[inline]
fn parse_4_digits(b: &[u8], idx: usize) -> Option<i64> {
    let hi = parse_2_digits(b, idx)?;
    let lo = parse_2_digits(b, idx + 2)?;
    Some(i64::from(hi * 100 + lo))
}

#[inline]
fn parse_rfc3339_frac_nanos(frac: &[u8]) -> Option<u64> {
    if frac.is_empty() {
        return None;
    }
    let mut nanos = 0u64;
    for (i, &ch) in frac.iter().enumerate() {
        let d = ch.wrapping_sub(b'0');
        if d > 9 {
            return None;
        }
        if let Some(&scale) = FRAC_SCALES.get(i) {
            nanos += u64::from(d) * scale;
        }
    }
    Some(nanos)
}

#[inline]
fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

#[inline]
fn days_in_month(year: i64, month: u64) -> Option<u64> {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 => Some(if is_leap_year(year) { 29 } else { 28 }),
        _ => None,
    }
}

/// Howard Hinnant's civil-to-days algorithm returning days since `1970-01-01`.
#[inline]
fn days_from_civil(year: i64, month: u64, day: u64) -> Option<i64> {
    let max_day = days_in_month(year, month)?;
    if day == 0 || day > max_day {
        return None;
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = u64::try_from(y - era * 400).ok()?;
    let m_adj = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * m_adj + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let doe_i = i64::try_from(doe).ok()?;
    Some(era * 146_097 + doe_i - 719_468)
}

/// Parse an RFC 3339 timestamp byte slice (`YYYY-MM-DDTHH:MM:SS[.frac](Z|±HH:MM)`) into Unix nanoseconds.
#[inline]
fn parse_rfc3339_ns_bytes(b: &[u8]) -> Option<u64> {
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
    let year = parse_4_digits(b, 0)?;
    let month = u64::from(parse_2_digits(b, 5)?);
    let day = u64::from(parse_2_digits(b, 8)?);
    let hour = parse_2_digits(b, 11)?;
    let min = parse_2_digits(b, 14)?;
    let sec = parse_2_digits(b, 17)?;
    if hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let days = days_from_civil(year, month, day)?;

    let mut pos = 19usize;
    let mut nanos = 0u64;
    if pos < b.len() && b[pos] == b'.' {
        pos += 1;
        let frac_start = pos;
        while pos < b.len() && b[pos].is_ascii_digit() {
            pos += 1;
        }
        nanos = parse_rfc3339_frac_nanos(&b[frac_start..pos])?;
    }

    let tz_offset_secs: i64 = match b.get(pos).copied()? {
        b'Z' | b'z' => {
            pos += 1;
            0
        }
        b'+' | b'-' => {
            let sign = if b[pos] == b'+' { 1i64 } else { -1i64 };
            pos += 1;
            if pos + 2 > b.len() {
                return None;
            }
            let tz_h = i64::from(parse_2_digits(b, pos)?);
            pos += 2;
            if b.get(pos) == Some(&b':') {
                pos += 1;
            }
            if pos + 2 > b.len() {
                return None;
            }
            let tz_m = i64::from(parse_2_digits(b, pos)?);
            pos += 2;
            if tz_h > 23 || tz_m > 59 {
                return None;
            }
            sign * (tz_h * 3600 + tz_m * 60)
        }
        _ => return None,
    };

    if pos != b.len() {
        return None;
    }

    let day_secs = i64::from(hour * 3_600 + min * 60 + sec.min(59));
    let unix_secs_signed = days
        .checked_mul(86_400)?
        .checked_add(day_secs)?
        .checked_sub(tz_offset_secs)?;
    let unix_secs = u64::try_from(unix_secs_signed).ok()?;
    unix_secs.checked_mul(1_000_000_000)?.checked_add(nanos)
}

/// Parse an RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SS[.frac](Z|±HH:MM)`) into Unix nanoseconds.
#[inline]
fn parse_rfc3339_ns(raw: &str) -> Option<u64> {
    parse_rfc3339_ns_bytes(raw.trim().as_bytes())
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{scan_export_logs_request, scan_export_metrics_request};
    use http::{Response, StatusCode};
    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
    use std::convert::Infallible;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use tokio::net::TcpListener;

    struct FailingReader;

    impl tokio::io::AsyncRead for FailingReader {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Err(std::io::Error::other("simulated read error")))
        }
    }

    #[derive(Default)]
    struct CaptureSink {
        logs: Mutex<Vec<Bytes>>,
        metrics: Mutex<Vec<Bytes>>,
        accept: AtomicBool,
    }

    impl CaptureSink {
        fn new(accept: bool) -> Arc<Self> {
            Arc::new(Self {
                logs: Mutex::new(Vec::new()),
                metrics: Mutex::new(Vec::new()),
                accept: AtomicBool::new(accept),
            })
        }
    }

    impl SourceSink for CaptureSink {
        fn send_logs(&self, otlp_payload: Bytes) -> bool {
            if !self.accept.load(Ordering::Relaxed) {
                return false;
            }
            self.logs.lock().unwrap().push(otlp_payload);
            true
        }

        fn send_metrics(&self, otlp_payload: Bytes) -> bool {
            if !self.accept.load(Ordering::Relaxed) {
                return false;
            }
            self.metrics.lock().unwrap().push(otlp_payload);
            true
        }
    }

    async fn wait_until<F: Fn() -> bool>(cond: F, timeout: Duration) {
        let deadline = tokio::time::Instant::now() + timeout;
        while !cond() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for condition"
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    }

    fn unique_temp_dir(label: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("hallow-edge-{label}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    // ------------------------------------------------------------------------
    // 1. OS Host Metrics Tests
    // ------------------------------------------------------------------------

    #[test]
    #[allow(clippy::too_many_lines)]
    fn proc_parsers_extract_cpu_delta_mem_load_disk_and_net() {
        let stat1 = "\
\n\
cpu  1000 100 500 8000 200 50 50 100 10 5
cpu0 500 50 250 4000 100 25 25 50 5 2
cpu1 500 50 250 4000 100 25 25 50 5 3
intr 999
ctxt 42000
btime 1700000000
processes 1234
procs_running 3
procs_blocked 1
";
        let stat2 = "\
cpu  1300 150 650 8400 300 75 75 150 20 10
cpu0 650 75 325 4200 150 37 37 75 10 5
cpu1 650 75 325 4200 150 38 38 75 10 5
ctxt 43000
btime 1700000000
processes 1300
procs_running 4
procs_blocked 0
";
        let c1 = parse_proc_stat(stat1).unwrap();
        let c2 = parse_proc_stat(stat2).unwrap();
        assert_eq!(c1.cpu_cores, 2);
        assert_eq!(c1.total_jiffies(), 10_000);
        assert_eq!(c1.idle_jiffies(), 8_200);
        assert_eq!(c1.context_switches, 42_000);
        assert_eq!(c1.boot_time_secs, 1_700_000_000);
        assert_eq!(c1.processes_forked, 1234);
        assert_eq!(c1.procs_running, 3);
        assert_eq!(c1.procs_blocked, 1);

        // Delta: user+nice=350, sys+irq+softirq=200, idle=400, iowait=100, steal=50 -> total=1100
        let util = c2.delta_utilization(&c1).unwrap();
        assert!((util.total_pct - (600.0 / 1100.0 * 100.0)).abs() < 1e-6);
        assert!((util.user_pct - (350.0 / 1100.0 * 100.0)).abs() < 1e-6);
        assert!((util.system_pct - (200.0 / 1100.0 * 100.0)).abs() < 1e-6);
        assert!((util.iowait_pct - (100.0 / 1100.0 * 100.0)).abs() < 1e-6);
        assert!((util.steal_pct - (50.0 / 1100.0 * 100.0)).abs() < 1e-6);
        assert!((util.idle_pct - (400.0 / 1100.0 * 100.0)).abs() < 1e-6);
        assert!(c1.delta_utilization(&c1).is_none());
        assert!(parse_proc_stat("ctxt 10\n").is_none());
        assert!(parse_proc_stat("cpu bad\n").is_none());

        let mem_raw = "\
MemTotal:       16384000 kB
MemFree:         2048000 kB
MemAvailable:    8192000 kB
Buffers:          512000 kB
Cached:          4096000 kB
SwapTotal:       2097152 kB
SwapFree:        1048576 kB
MalformedLine
EmptyValue:
InvalidVal: abc kB
";
        let mem = parse_proc_meminfo(mem_raw).unwrap();
        assert_eq!(mem.mem_total_bytes, 16_384_000 * 1024);
        assert_eq!(mem.mem_free_bytes, 2_048_000 * 1024);
        assert_eq!(mem.mem_available_bytes, 8_192_000 * 1024);
        assert_eq!(mem.buffers_bytes, 512_000 * 1024);
        assert_eq!(mem.cached_bytes, 4_096_000 * 1024);
        assert_eq!(mem.mem_used_bytes(), 8_192_000 * 1024);
        assert!((mem.mem_utilization_pct() - 50.0).abs() < 1e-6);

        // Fallback when MemAvailable is absent (older Linux kernels) + MB/B units
        let mem_old =
            "MemTotal: 100 mB\nMemFree: 20 mB\nBuffers: 10 mB\nCached: 10 mB\nRaw: 42 B\n";
        let mem2 = parse_proc_meminfo(mem_old).unwrap();
        assert_eq!(mem2.mem_available_bytes, 40 * 1024 * 1024);
        assert!(parse_proc_meminfo("MemFree: 100 kB\n").is_none());
        assert!(ProcMemInfo::default().mem_utilization_pct().abs() < f64::EPSILON);

        let load = parse_proc_loadavg("1.25 0.75 0.50 3/420 9999\n").unwrap();
        assert!((load.load_1m - 1.25).abs() < 1e-9);
        assert!((load.load_5m - 0.75).abs() < 1e-9);
        assert!((load.load_15m - 0.50).abs() < 1e-9);
        assert_eq!(load.runnable_entities, 3);
        assert_eq!(load.total_entities, 420);
        let load_short = parse_proc_loadavg("0.10 0.20 0.30").unwrap();
        assert_eq!(load_short.runnable_entities, 0);
        assert!(parse_proc_loadavg("NaN 0.1 0.2").is_none());
        assert!(parse_proc_loadavg("bad").is_none());
        let mac_load = parse_sysctl_loadavg("{ 2.50 1.75 1.25 }\n").unwrap();
        assert!((mac_load.load_1m - 2.50).abs() < 1e-9);

        let disk_raw = "\
   7       0 loop0 10 0 20 5 0 0 0 0 0 5 5 0 0 0
   1       0 ram0 1 0 2 1 0 0 0 0 0 1 1 0 0 0
 259       0 nvme0n1 100 5 2048 150 200 10 4096 300 2 450 500 0 0 0
   8       0 sda bad 0 0 0 0 0 0 0 0 0 0 0 0 0
short line
";
        let disks = parse_proc_diskstats(disk_raw);
        assert_eq!(disks.len(), 1);
        assert_eq!(disks[0].device, "nvme0n1");
        assert_eq!(disks[0].read_bytes, 2048 * 512);
        assert_eq!(disks[0].write_bytes, 4096 * 512);
        assert_eq!(disks[0].reads_completed, 100);
        assert_eq!(disks[0].writes_completed, 200);
        assert_eq!(disks[0].io_in_progress, 2);

        let net_raw = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 100000 1000 0 0 0 0 0 0 100000 1000 0 0 0 0 0 0
  eth0: 900000 4500 1 2 0 0 0 0 800000 4000 3 4 0 0 0 0
  eth1: short 1 2
  eth2: bad 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15
";
        let nets = parse_proc_net_dev(net_raw);
        assert_eq!(nets.len(), 1);
        assert_eq!(nets[0].interface, "eth0");
        assert_eq!(nets[0].rx_bytes, 900_000);
        assert_eq!(nets[0].rx_packets, 4_500);
        assert_eq!(nets[0].rx_errors, 1);
        assert_eq!(nets[0].rx_drops, 2);
        assert_eq!(nets[0].tx_bytes, 800_000);
        assert_eq!(nets[0].tx_packets, 4_000);
        assert_eq!(nets[0].tx_errors, 3);
        assert_eq!(nets[0].tx_drops, 4);

        assert!((parse_proc_uptime("12345.67 98765.43\n").unwrap() - 12345.67).abs() < 1e-6);
        assert!(parse_proc_uptime("-1.0 0.0").is_none());
    }

    #[test]
    fn host_metrics_fixture_root_live_fallback_and_otlp_encoding() {
        let dir = unique_temp_dir("hostfs");
        fs::create_dir_all(dir.join("proc/net")).unwrap();
        fs::create_dir_all(dir.join("etc")).unwrap();
        fs::write(dir.join("etc/hostname"), "edge-node-01\n").unwrap();
        fs::write(dir.join("proc/uptime"), "86400.5 120000.0\n").unwrap();
        fs::write(
            dir.join("proc/stat"),
            "cpu  100 10 50 800 20 5 5 10 0 0\ncpu0 100 10 50 800 20 5 5 10 0 0\nctxt 500\nprocs_running 2\nprocs_blocked 0\n",
        )
        .unwrap();
        fs::write(
            dir.join("proc/meminfo"),
            "MemTotal: 8000000 kB\nMemFree: 1000000 kB\nMemAvailable: 4000000 kB\nBuffers: 256000 kB\nCached: 2000000 kB\nSwapTotal: 1000000 kB\nSwapFree: 500000 kB\n",
        )
        .unwrap();
        fs::write(dir.join("proc/loadavg"), "0.50 0.40 0.30 1/200 100\n").unwrap();
        fs::write(
            dir.join("proc/diskstats"),
            "259 0 nvme0n1 10 0 64 5 20 0 128 8 1 13 13 0 0 0\n",
        )
        .unwrap();
        fs::write(
            dir.join("proc/net/dev"),
            "Inter-|\n face |\n lo: 1 1 0 0 0 0 0 0 1 1 0 0 0 0 0 0\n eth0: 500 5 0 0 0 0 0 0 600 6 0 0 0 0 0 0\n",
        )
        .unwrap();

        let cfg = HostMetricsConfig {
            enabled: true,
            host_root: dir.to_string_lossy().into_owned(),
            ..Default::default()
        };
        let snap1 = collect_host_metrics(&cfg, None);
        assert_eq!(snap1.hostname, "edge-node-01");
        assert!(snap1.cpu_utilization.is_none());
        assert!(snap1.memory.is_some());
        assert!(snap1.load.is_some());
        assert_eq!(snap1.disks.len(), 1);
        assert_eq!(snap1.network.len(), 1);

        // Advance /proc/stat for second scrape -> real delta CPU utilization %
        fs::write(
            dir.join("proc/stat"),
            "cpu  160 20 70 850 30 10 10 10 0 0\ncpu0 160 20 70 850 30 10 10 10 0 0\nctxt 900\nprocs_running 3\nprocs_blocked 1\n",
        )
        .unwrap();
        let snap2 = collect_host_metrics(&cfg, snap1.cpu.as_ref());
        let util = snap2.cpu_utilization.unwrap();
        assert!(util.total_pct > 0.0 && util.total_pct <= 100.0);

        let (wire, count) = encode_host_metrics_to_otlp(&snap2, "").unwrap();
        assert!(count > 30);
        let mut names = HashSet::new();
        let scan = scan_export_metrics_request(&wire, |lbl| {
            names.insert(String::from_utf8_lossy(lbl.metric_name).into_owned());
        })
        .unwrap();
        assert_eq!(scan.datapoints_scanned, count as u64);
        assert!(names.contains("host.info"));
        assert!(names.contains("system.cpu.utilization"));
        assert!(names.contains("system.cpu.jiffies"));
        assert!(names.contains("system.memory.usage"));
        assert!(names.contains("system.cpu.load_average.1m"));
        assert!(names.contains("system.disk.io"));
        assert!(names.contains("system.network.io"));

        // Live host scrape (works cleanly on macOS & Linux alike) + toggle flags off
        let live_cfg = HostMetricsConfig {
            enabled: true,
            hostname: "custom-host".to_owned(),
            collect_cpu: false,
            collect_memory: false,
            collect_load: false,
            collect_disk: false,
            collect_network: false,
            ..Default::default()
        };
        let live_snap = collect_host_metrics(&live_cfg, None);
        assert_eq!(live_snap.hostname, "custom-host");
        assert!(live_snap.logical_cpus >= 1);
        let (live_wire, live_cnt) = encode_host_metrics_to_otlp(&live_snap, "live-host").unwrap();
        let expected_base = if live_snap.host_uptime_secs.is_some() {
            5
        } else {
            4
        };
        assert_eq!(live_cnt, expected_base);
        let live_scan = scan_export_metrics_request(&live_wire, |_| {}).unwrap();
        assert_eq!(live_scan.datapoints_scanned, expected_base as u64);

        // Live default host scrape (exercises OS-native paths including macOS loadavg fallback)
        let native_snap = collect_host_metrics(&HostMetricsConfig::default(), None);
        assert!(!native_snap.hostname.is_empty());
        assert!(encode_host_metrics_to_otlp(&native_snap, "host-metrics").is_some());

        // Empty host_root directory exercises hostname fallback when /etc/hostname is absent
        let empty_root = unique_temp_dir("empty-hostfs");
        let empty_snap = collect_host_metrics(
            &HostMetricsConfig {
                host_root: empty_root.to_string_lossy().into_owned(),
                ..Default::default()
            },
            None,
        );
        assert!(!empty_snap.hostname.is_empty());
        let _ = fs::remove_dir_all(&empty_root);

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn spawn_host_metrics_source_scrapes_validates_and_tracks_backpressure() {
        let dir = unique_temp_dir("host-spawn");
        fs::create_dir_all(dir.join("proc")).unwrap();
        fs::write(dir.join("proc/stat"), "cpu  100 0 50 850 0 0 0 0 0 0\n").unwrap();

        let sink = CaptureSink::new(true);
        let metrics = Arc::new(EdgeSourcesMetrics::default());
        let (tx, rx) = watch::channel(false);

        // Disabled -> no task
        let off = spawn_host_metrics_source(
            &HostMetricsConfig::default(),
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx.clone(),
        )
        .unwrap();
        assert!(off.task.is_none());
        off.join().await;

        // Invalid interval -> error
        let bad = HostMetricsConfig {
            enabled: true,
            interval_ms: 50,
            ..Default::default()
        };
        assert!(
            spawn_host_metrics_source(
                &bad,
                Arc::clone(&sink) as Arc<dyn SourceSink>,
                Arc::clone(&metrics),
                rx.clone(),
            )
            .is_err()
        );

        let cfg = HostMetricsConfig {
            enabled: true,
            interval_ms: 250,
            host_root: dir.to_string_lossy().into_owned(),
            hostname: "node-a".to_owned(),
            ..Default::default()
        };
        let handle = spawn_host_metrics_source(
            &cfg,
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx,
        )
        .unwrap();
        wait_until(
            || metrics.host_metrics_scrapes.load(Ordering::Relaxed) >= 2,
            Duration::from_secs(3),
        )
        .await;
        // Flip sink into backpressure to exercise drop counter
        sink.accept.store(false, Ordering::Relaxed);
        wait_until(
            || metrics.backpressure_drops.load(Ordering::Relaxed) >= 1,
            Duration::from_secs(2),
        )
        .await;
        let _ = tx.send(true);
        handle.join().await;

        // Pre-canceled shutdown exits immediately without scraping
        let (_done_tx, done_rx) = watch::channel(true);
        let pre_stopped = spawn_host_metrics_source(
            &cfg,
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            done_rx,
        )
        .unwrap();
        pre_stopped.join().await;

        assert!(metrics.host_metrics_datapoints.load(Ordering::Relaxed) > 0);
        let batches = sink.metrics.lock().unwrap();
        assert!(!batches.is_empty());
        for b in batches.iter() {
            assert!(
                scan_export_metrics_request(b, |_| {})
                    .unwrap()
                    .datapoints_scanned
                    > 0
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    // ------------------------------------------------------------------------
    // 2. systemd-journald Collector Tests
    // ------------------------------------------------------------------------

    #[test]
    fn journald_parser_supports_string_and_byte_array_messages_and_priorities() {
        let line_str = br#"{"__CURSOR":"s=abc;i=1","__REALTIME_TIMESTAMP":"1766657730123456","_SYSTEMD_UNIT":"sshd.service","SYSLOG_IDENTIFIER":"sshd","PRIORITY":"3","_HOSTNAME":"edge-01","_PID":"4242","MESSAGE":"Failed password for root"}"#;
        let e1 = parse_journald_json_line(line_str).unwrap();
        assert_eq!(e1.cursor, "s=abc;i=1");
        assert_eq!(e1.timestamp_ns, 1_766_657_730_123_456_000);
        assert_eq!(e1.unit, "sshd.service");
        assert_eq!(e1.syslog_identifier, "sshd");
        assert_eq!(e1.priority, 3);
        assert_eq!(e1.hostname, "edge-01");
        assert_eq!(e1.pid, "4242");
        assert_eq!(e1.message, "Failed password for root");

        // Binary/non-UTF-8 MESSAGE encoded by journalctl as JSON byte array [104, 101, 108, 108, 111]
        let line_bytes = br#"{"__CURSOR":"s=abc;i=2","__REALTIME_TIMESTAMP":1766657731000000,"UNIT":"kubelet.service","PRIORITY":4,"MESSAGE":[104,101,108,108,111,32,255]}"#;
        let e2 = parse_journald_json_line(line_bytes).unwrap();
        assert_eq!(e2.unit, "kubelet.service");
        assert_eq!(e2.priority, 4);
        assert!(e2.message.starts_with("hello "));
        assert!(e2.message.contains('\u{FFFD}'));

        // Null message, non-string message, unknown fields, and malformed lines
        let line_null = br#"{"__CURSOR":"s=abc;i=3","MESSAGE":null,"EXTRA":"ignored"}"#;
        let e3 = parse_journald_json_line(line_null).unwrap();
        assert!(e3.message.is_empty());
        assert_eq!(e3.priority, 6);
        let line_num_msg = br#"{"__CURSOR":"s=abc;i=4","MESSAGE":42}"#;
        assert_eq!(
            parse_journald_json_line(line_num_msg).unwrap().message,
            "42"
        );
        assert!(parse_journald_json_line(b"").is_none());
        assert!(parse_journald_json_line(b"not-json").is_none());
        assert!(parse_journald_json_line(b"{}").is_none());

        // Unit exclude filter when include list is empty + empty filter string
        let excl_cfg = JournaldSourceConfig {
            exclude_units: vec![String::new(), "cron.service".to_owned()],
            ..Default::default()
        };
        let cron_entry = JournaldEntry {
            cursor: "c".to_owned(),
            timestamp_ns: 1,
            unit: "cron.service".to_owned(),
            syslog_identifier: "cron".to_owned(),
            priority: 6,
            hostname: String::new(),
            pid: String::new(),
            message: "tick".to_owned(),
        };
        assert!(!excl_cfg.matches_entry(&cron_entry));

        // Priority -> OTLP severity mapping (21/17/13/9/5)
        assert_eq!(syslog_priority_to_otlp(0), (21, "FATAL"));
        assert_eq!(syslog_priority_to_otlp(2), (21, "FATAL"));
        assert_eq!(syslog_priority_to_otlp(3), (17, "ERROR"));
        assert_eq!(syslog_priority_to_otlp(4), (13, "WARN"));
        assert_eq!(syslog_priority_to_otlp(5), (9, "INFO"));
        assert_eq!(syslog_priority_to_otlp(6), (9, "INFO"));
        assert_eq!(syslog_priority_to_otlp(7), (5, "DEBUG"));

        // CLI argument construction
        let cfg = JournaldSourceConfig {
            enabled: true,
            units: vec!["sshd.service".to_owned(), "kubelet.service".to_owned()],
            directory: "/hostfs/var/log/journal".to_owned(),
            ..Default::default()
        };
        let args = build_journalctl_args(&cfg, Some("s=abc;i=2"));
        assert_eq!(
            args,
            vec![
                "--follow",
                "--output=json",
                "--no-pager",
                "--after-cursor=s=abc;i=2",
                "--directory",
                "/hostfs/var/log/journal",
                "-u",
                "sshd.service",
                "-u",
                "kubelet.service",
            ]
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn journald_streaming_reader_filters_batches_and_checkpoints_atomically() {
        let dir = unique_temp_dir("journald");
        let ckpt = dir.join("nested/cursor.txt");
        let store = JournaldCursorStore::new(&ckpt.to_string_lossy());
        assert!(store.load().is_none());
        store.save("c0").unwrap();
        assert_eq!(store.load().as_deref(), Some("c0"));
        assert!(store.save("   ").is_ok());
        assert!(JournaldCursorStore::new("").save("ignored").is_ok());

        let stream_data = concat!(
            r#"{"__CURSOR":"c1","__REALTIME_TIMESTAMP":"1766657730000000","_SYSTEMD_UNIT":"sshd.service","SYSLOG_IDENTIFIER":"sshd","PRIORITY":"3","_HOSTNAME":"n1","_PID":"10","MESSAGE":"auth fail"}"#,
            "\n",
            r#"{"__CURSOR":"c2","__REALTIME_TIMESTAMP":"1766657731000000","_SYSTEMD_UNIT":"sshd.service","PRIORITY":"7","MESSAGE":"debug skipped"}"#,
            "\n",
            r#"{"__CURSOR":"c3","__REALTIME_TIMESTAMP":"1766657732000000","_SYSTEMD_UNIT":"noisy.service","PRIORITY":"3","MESSAGE":"excluded unit"}"#,
            "\n",
            "corrupt json line\n",
            r#"{"__CURSOR":"c4","__REALTIME_TIMESTAMP":"1766657733000000","_SYSTEMD_UNIT":"kubelet.service","PRIORITY":"4","MESSAGE":[111,111,109]}"#,
            "\n",
        );

        let cfg = JournaldSourceConfig {
            enabled: true,
            units: vec!["sshd.service".to_owned(), "kubelet.service".to_owned()],
            exclude_units: vec!["noisy.service".to_owned()],
            checkpoint_path: ckpt.to_string_lossy().into_owned(),
            max_priority: 6,
            service: "node-journald".to_owned(),
            batch_size: 1,
            flush_interval_ms: 25,
            ..Default::default()
        };
        let sink = CaptureSink::new(true);
        let metrics = Arc::new(EdgeSourcesMetrics::default());
        let (_tx, rx) = watch::channel(false);

        let last = ingest_journald_lines(
            BufReader::new(std::io::Cursor::new(stream_data.as_bytes())),
            &cfg,
            &(Arc::clone(&sink) as Arc<dyn SourceSink>),
            &metrics,
            &store,
            rx,
        )
        .await;

        assert_eq!(last.as_deref(), Some("c4"));
        assert_eq!(store.load().as_deref(), Some("c4"));
        assert_eq!(metrics.journald_records.load(Ordering::Relaxed), 2);
        assert_eq!(metrics.journald_filtered.load(Ordering::Relaxed), 2);
        assert_eq!(metrics.journald_errors.load(Ordering::Relaxed), 1);
        assert!(metrics.journald_cursor_saves.load(Ordering::Relaxed) >= 2);

        let mut bodies = Vec::new();
        for batch in sink.logs.lock().unwrap().iter() {
            let stats = scan_export_logs_request(batch, |rec| {
                bodies.push((
                    rec.severity_number,
                    String::from_utf8_lossy(rec.body).into_owned(),
                ));
            })
            .unwrap();
            assert_eq!(stats.logs_scanned, 1);
        }
        assert_eq!(
            bodies,
            vec![(17, "auth fail".to_owned()), (13, "oom".to_owned())]
        );

        // Exercise fallback service names, oversize line rejection, backpressure, failing cursor save,
        // pre-canceled shutdown, and reader I/O error.
        let mut big_line = vec![b'a'; MAX_JOURNALD_LINE_BYTES + 32];
        big_line.push(b'\n');
        big_line.extend_from_slice(
            br#"{"__CURSOR":"c5","SYSLOG_IDENTIFIER":"myid","MESSAGE":"from-id"}"#,
        );
        big_line.push(b'\n');
        big_line.extend_from_slice(br#"{"__CURSOR":"c6","MESSAGE":"from-default"}"#);
        big_line.push(b'\n');

        let fallback_cfg = JournaldSourceConfig {
            enabled: true,
            service: String::new(),
            batch_size: 1,
            flush_interval_ms: 25,
            ..Default::default()
        };
        // Point cursor store at an existing directory so rename/write returns Err -> journald_errors++.
        // When sink rejects, ingest_journald_lines pauses reading (no drop while running) until shutdown,
        // then exits boundedly with backpressure_drops >= 1 and without committing the refused cursor.
        let bad_store = JournaldCursorStore::new(&dir.to_string_lossy());
        let bp_sink = CaptureSink::new(false);
        let bp_metrics = Arc::new(EdgeSourcesMetrics::default());
        let (t1, r1) = watch::channel(false);
        let stop_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            let _ = t1.send(true);
        });
        let committed_on_bp = ingest_journald_lines(
            BufReader::new(std::io::Cursor::new(big_line.as_slice())),
            &fallback_cfg,
            &(Arc::clone(&bp_sink) as Arc<dyn SourceSink>),
            &bp_metrics,
            &bad_store,
            r1,
        )
        .await;
        let _ = stop_task.await;
        assert!(committed_on_bp.is_none());
        assert!(bp_metrics.journald_errors.load(Ordering::Relaxed) >= 1);
        assert!(bp_metrics.backpressure_drops.load(Ordering::Relaxed) >= 1);

        // Accepting sink + unwritable cursor store exercises cursor save error path
        let ok_sink2 = CaptureSink::new(true);
        let err_metrics2 = Arc::new(EdgeSourcesMetrics::default());
        let (_t2, r2) = watch::channel(false);
        let _ = ingest_journald_lines(
            BufReader::new(std::io::Cursor::new(
                br#"{"__CURSOR":"c7","SYSLOG_IDENTIFIER":"myid","MESSAGE":"ok"}"#.as_slice(),
            )),
            &fallback_cfg,
            &(Arc::clone(&ok_sink2) as Arc<dyn SourceSink>),
            &err_metrics2,
            &bad_store,
            r2,
        )
        .await;
        assert_eq!(err_metrics2.journald_records.load(Ordering::Relaxed), 1);
        assert!(err_metrics2.journald_errors.load(Ordering::Relaxed) >= 1);

        // Pre-canceled watch channel + failing AsyncBufRead
        let (_t3, r3) = watch::channel(true);
        assert!(
            ingest_journald_lines(
                BufReader::new(std::io::Cursor::new(b"" as &[u8])),
                &fallback_cfg,
                &(Arc::clone(&ok_sink2) as Arc<dyn SourceSink>),
                &err_metrics2,
                &JournaldCursorStore::new(""),
                r3,
            )
            .await
            .is_none()
        );

        let err_m3 = Arc::new(EdgeSourcesMetrics::default());
        let (_t4, r4) = watch::channel(false);
        let _ = ingest_journald_lines(
            BufReader::new(FailingReader),
            &fallback_cfg,
            &(Arc::clone(&ok_sink2) as Arc<dyn SourceSink>),
            &err_m3,
            &JournaldCursorStore::new(""),
            r4,
        )
        .await;
        assert!(err_m3.journald_errors.load(Ordering::Relaxed) >= 1);

        // Config validation checks
        assert!(
            JournaldSourceConfig {
                max_priority: 8,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            JournaldSourceConfig {
                batch_size: 0,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            JournaldSourceConfig {
                flush_interval_ms: 0,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            JournaldSourceConfig {
                enabled: true,
                journalctl_bin: String::new(),
                ..Default::default()
            }
            .validate()
            .is_err()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn spawn_journald_source_streams_real_child_process_and_stops_cleanly() {
        use std::os::unix::fs::PermissionsExt;

        let dir = unique_temp_dir("journald-proc");
        let script = dir.join("fake-journalctl.sh");
        let ckpt = dir.join("cursor.txt");
        fs::write(
            &script,
            concat!(
                "#!/bin/sh\n",
                r#"printf '%s\n' '{"__CURSOR":"proc-1","__REALTIME_TIMESTAMP":"1766657730000000","_SYSTEMD_UNIT":"docker.service","PRIORITY":"6","MESSAGE":"container started"}'"#,
                "\n",
                "exec sleep 30\n",
            ),
        )
        .unwrap();
        let mut perms = fs::metadata(&script).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script, perms).unwrap();

        let sink = CaptureSink::new(true);
        let metrics = Arc::new(EdgeSourcesMetrics::default());
        let (tx, rx) = watch::channel(false);

        // Disabled -> no task
        let off = spawn_journald_source(
            &JournaldSourceConfig::default(),
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx.clone(),
        )
        .unwrap();
        assert!(off.task.is_none());
        off.join().await;

        let cfg = JournaldSourceConfig {
            enabled: true,
            checkpoint_path: ckpt.to_string_lossy().into_owned(),
            flush_interval_ms: 25,
            batch_size: 1,
            journalctl_bin: script.to_string_lossy().into_owned(),
            ..Default::default()
        };
        let handle = spawn_journald_source(
            &cfg,
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx,
        )
        .unwrap();

        wait_until(
            || metrics.journald_records.load(Ordering::Relaxed) >= 1,
            Duration::from_secs(3),
        )
        .await;
        let _ = tx.send(true);
        handle.join().await;

        assert_eq!(fs::read_to_string(&ckpt).unwrap().trim(), "proc-1");

        // Exercise invalid config, pre-canceled shutdown, missing binary backoff, and short-lived child exit
        assert!(
            spawn_journald_source(
                &JournaldSourceConfig {
                    enabled: true,
                    batch_size: 0,
                    ..Default::default()
                },
                Arc::clone(&sink) as Arc<dyn SourceSink>,
                Arc::clone(&metrics),
                watch::channel(false).1,
            )
            .is_err()
        );

        let (_done_tx, done_rx) = watch::channel(true);
        spawn_journald_source(
            &cfg,
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            done_rx,
        )
        .unwrap()
        .join()
        .await;

        let (miss_tx, miss_rx) = watch::channel(false);
        let miss_metrics = Arc::new(EdgeSourcesMetrics::default());
        let miss_handle = spawn_journald_source(
            &JournaldSourceConfig {
                enabled: true,
                journalctl_bin: "/nonexistent/hallow-missing-journalctl".to_owned(),
                ..Default::default()
            },
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&miss_metrics),
            miss_rx,
        )
        .unwrap();
        wait_until(
            || miss_metrics.journald_errors.load(Ordering::Relaxed) >= 1,
            Duration::from_secs(2),
        )
        .await;
        let _ = miss_tx.send(true);
        miss_handle.join().await;

        // Short-lived child exits cleanly -> enters restart backoff until shutdown
        let quick = dir.join("quick-journalctl.sh");
        fs::write(
            &quick,
            "#!/bin/sh\nprintf '%s\\n' '{\"__CURSOR\":\"q-1\",\"MESSAGE\":\"quick\"}'\n",
        )
        .unwrap();
        let mut qperms = fs::metadata(&quick).unwrap().permissions();
        qperms.set_mode(0o755);
        fs::set_permissions(&quick, qperms).unwrap();
        let (qtx, qrx) = watch::channel(false);
        let qmetrics = Arc::new(EdgeSourcesMetrics::default());
        let qhandle = spawn_journald_source(
            &JournaldSourceConfig {
                enabled: true,
                journalctl_bin: quick.to_string_lossy().into_owned(),
                batch_size: 1,
                flush_interval_ms: 20,
                ..Default::default()
            },
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&qmetrics),
            qrx,
        )
        .unwrap();
        wait_until(
            || qmetrics.journald_records.load(Ordering::Relaxed) >= 1,
            Duration::from_secs(2),
        )
        .await;
        let _ = qtx.send(true);
        qhandle.join().await;

        let _ = fs::remove_dir_all(&dir);
    }

    // ------------------------------------------------------------------------
    // 3. Kubernetes Events Collector Tests
    // ------------------------------------------------------------------------

    #[test]
    #[allow(clippy::too_many_lines)]
    fn k8s_events_parser_deduper_and_otlp_encoding() {
        let json = br#"{
            "kind": "EventList",
            "items": [
                {
                    "metadata": {"uid": "u-1", "namespace": "prod", "name": "api.17f", "resourceVersion": "100"},
                    "type": "Warning",
                    "reason": "BackOff",
                    "message": "Back-off restarting failed container",
                    "count": 3,
                    "lastTimestamp": "2026-12-25T10:15:30Z",
                    "involvedObject": {"kind": "Pod", "name": "api-0", "namespace": "prod"},
                    "source": {"component": "kubelet"}
                },
                {
                    "metadata": {"uid": "u-2", "name": "sched.1", "resourceVersion": "101"},
                    "type": "Normal",
                    "reason": "Scheduled",
                    "message": "",
                    "series": {"count": 2, "lastObservedTime": "2026-12-25T10:16:00.500Z"},
                    "involvedObject": {"kind": "Pod", "name": "worker-1", "namespace": "batch"},
                    "reportingComponent": "default-scheduler"
                },
                {
                    "metadata": {"namespace": "ops", "name": "err.1", "creationTimestamp": "2026-12-25T10:17:00Z", "labels": null, "extra": "x"},
                    "type": "Error",
                    "reason": "Failed",
                    "message": "fatal node error",
                    "eventTime": "2026-12-25T10:17:05Z",
                    "firstTimestamp": "2026-12-25T10:17:01Z",
                    "series": {"count": null, "lastObservedTime": null},
                    "involvedObject": {"kind": "Node", "name": "node-1", "uid": null, "other": 1},
                    "unknownTop": true
                },
                {
                    "metadata": {"name": "minimal"},
                    "reason": "Started",
                    "message": "container started"
                },
                {}
            ]
        }"#;

        let events = parse_k8s_events_list_json(json).unwrap();
        assert_eq!(events.len(), 4);
        assert_eq!(events[0].uid, "u-1");
        assert_eq!(events[0].namespace, "prod");
        assert_eq!(events[0].event_type, "Warning");
        assert_eq!(events[0].count, 3);
        assert_eq!(events[0].involved_kind, "Pod");
        assert_eq!(events[0].involved_name, "api-0");
        assert!(events[0].timestamp_ns > 0);
        assert_eq!(events[1].namespace, "batch");
        assert_eq!(events[1].count, 2);
        assert_eq!(events[1].source_component, "default-scheduler");
        assert_eq!(events[2].event_type, "Error");
        assert!(events[2].timestamp_ns > 0);
        assert_eq!(events[3].event_type, "Normal");

        assert!(
            parse_k8s_events_list_json(br#"{"items":null}"#)
                .unwrap()
                .is_empty()
        );
        assert!(parse_k8s_events_list_json(b"not-json").is_err());
        assert!(parse_k8s_events_list_json(br#"{"items":"bad"}"#).is_err());

        // Bounded FIFO deduper keyed by (uid, resourceVersion, count)
        let mut deduper = K8sEventDeduper::new(2);
        assert!(deduper.is_empty());
        assert!(deduper.check_and_insert(&events[0]));
        assert!(!deduper.check_and_insert(&events[0]));
        // Bumping resourceVersion or count emits updated event
        let mut ev0_v2 = events[0].clone();
        ev0_v2.resource_version = "102".to_owned();
        ev0_v2.count = 4;
        assert!(deduper.check_and_insert(&ev0_v2));
        assert_eq!(deduper.len(), 2);
        // Inserting 3rd unique key evicts oldest (FIFO); empty uid falls back to namespace/name
        assert!(deduper.check_and_insert(&events[1]));
        assert_eq!(deduper.len(), 2);
        assert!(deduper.check_and_insert(&events[2]));
        assert!(deduper.check_and_insert(&events[0]));
        deduper.clear();
        assert!(deduper.is_empty());

        // OTLP encoding verification
        assert!(encode_k8s_events_to_otlp(&[], "k8s-events").is_none());
        let (wire, n) = encode_k8s_events_to_otlp(&events, "").unwrap();
        assert_eq!(n, 4);
        let mut seen = Vec::new();
        let stats = scan_export_logs_request(&wire, |rec| {
            seen.push((
                rec.severity_number,
                String::from_utf8_lossy(rec.body).into_owned(),
            ));
            let raw = String::from_utf8_lossy(rec.raw_log_record);
            assert!(raw.contains("k8s.namespace.name"));
            assert!(raw.contains("k8s.event.reason"));
            assert!(raw.contains("k8s.event.type"));
            assert!(raw.contains("k8s.involved_object.kind"));
            assert!(raw.contains("k8s.involved_object.name"));
            assert!(raw.contains("k8s.event.count"));
        })
        .unwrap();
        assert_eq!(stats.logs_scanned, 4);
        assert_eq!(seen[0].0, 13);
        assert_eq!(seen[1].0, 9);
        assert_eq!(seen[2].0, 17);
        assert!(seen[1].1.contains("Scheduled: Pod/worker-1"));

        // Endpoint URL & validation
        let mut cfg = K8sEventsSourceConfig::default();
        assert_eq!(
            cfg.events_endpoint_url(),
            "https://kubernetes.default.svc/api/v1/events"
        );
        cfg.namespace = "payments".to_owned();
        assert_eq!(
            cfg.events_endpoint_url(),
            "https://kubernetes.default.svc/api/v1/namespaces/payments/events"
        );
        assert!(
            K8sEventsSourceConfig {
                poll_interval_ms: 100,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            K8sEventsSourceConfig {
                max_dedup_entries: 10,
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            K8sEventsSourceConfig {
                enabled: true,
                api_url: String::new(),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn live_k8s_events_server_deduplicates_and_emits_resource_version_updates() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let poll_count = Arc::new(AtomicUsize::new(0));
        let poll_count_c = Arc::clone(&poll_count);

        let server_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let pc = Arc::clone(&poll_count_c);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let pc = Arc::clone(&pc);
                        async move {
                            let auth = req
                                .headers()
                                .get(AUTHORIZATION)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("");
                            if auth != "Bearer k8s-test-tok" {
                                let mut r = Response::new(Full::new(Bytes::new()));
                                *r.status_mut() = StatusCode::UNAUTHORIZED;
                                return Ok::<_, Infallible>(r);
                            }
                            if req.uri().path() != "/api/v1/namespaces/prod/events" {
                                let mut r = Response::new(Full::new(Bytes::new()));
                                *r.status_mut() = StatusCode::NOT_FOUND;
                                return Ok(r);
                            }
                            let n = pc.fetch_add(1, Ordering::Relaxed);
                            let body = if n == 0 {
                                r#"{"items":[{"metadata":{"uid":"e1","namespace":"prod","name":"p1.1","resourceVersion":"10"},"type":"Warning","reason":"OOMKilling","message":"Memory cgroup out of memory","count":1,"lastTimestamp":"2026-12-25T10:15:30Z","involvedObject":{"kind":"Pod","name":"checkout-0","namespace":"prod"}}]}"#
                            } else {
                                // Same e1 at rv=10 (deduped) + updated e1 at rv=11/count=2 (emitted!)
                                r#"{"items":[{"metadata":{"uid":"e1","namespace":"prod","name":"p1.1","resourceVersion":"10"},"type":"Warning","reason":"OOMKilling","message":"Memory cgroup out of memory","count":1,"lastTimestamp":"2026-12-25T10:15:30Z","involvedObject":{"kind":"Pod","name":"checkout-0","namespace":"prod"}},{"metadata":{"uid":"e1","namespace":"prod","name":"p1.1","resourceVersion":"11"},"type":"Warning","reason":"OOMKilling","message":"Memory cgroup out of memory","count":2,"lastTimestamp":"2026-12-25T10:16:00Z","involvedObject":{"kind":"Pod","name":"checkout-0","namespace":"prod"}}]}"#
                            };
                            Ok(Response::new(Full::new(Bytes::from_static(
                                body.as_bytes(),
                            ))))
                        }
                    });
                    let _ = AutoServerBuilder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });

        let sink = CaptureSink::new(true);
        let metrics = Arc::new(EdgeSourcesMetrics::default());
        let (tx, rx) = watch::channel(false);

        // Disabled -> no task
        let off = spawn_k8s_events_source(
            &K8sEventsSourceConfig::default(),
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx.clone(),
        )
        .unwrap();
        assert!(off.task.is_none());
        off.join().await;

        let cfg = K8sEventsSourceConfig {
            enabled: true,
            api_url: format!("http://{addr}"),
            namespace: "prod".to_owned(),
            bearer_token: "k8s-test-tok".to_owned(),
            poll_interval_ms: 500,
            max_dedup_entries: 128,
            ..Default::default()
        };
        let handle = spawn_k8s_events_source(
            &cfg,
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            rx,
        )
        .unwrap();

        wait_until(
            || {
                metrics.k8s_events_emitted.load(Ordering::Relaxed) >= 2
                    && metrics.k8s_events_deduped.load(Ordering::Relaxed) >= 1
            },
            Duration::from_secs(4),
        )
        .await;

        let _ = tx.send(true);
        handle.join().await;

        assert_eq!(metrics.k8s_events_emitted.load(Ordering::Relaxed), 2);
        assert!(metrics.k8s_events_deduped.load(Ordering::Relaxed) >= 1);
        assert_eq!(metrics.k8s_events_errors.load(Ordering::Relaxed), 0);

        let total_scanned: u64 = sink
            .logs
            .lock()
            .unwrap()
            .iter()
            .map(|b| scan_export_logs_request(b, |_| {}).unwrap().logs_scanned)
            .sum();
        assert_eq!(total_scanned, 2);

        // Exercise token_file loading, HTTP 401, HTTP 404, empty token_file, error counter,
        // backpressure drops, and pre-canceled shutdown against the still-running local server.
        let tok_dir = unique_temp_dir("k8s-tok");
        let tok_file = tok_dir.join("token");
        fs::write(&tok_file, "k8s-test-tok\n").unwrap();
        let client = build_http_client(&ClientTlsConfig::default(), false).unwrap();

        let file_tok_cfg = K8sEventsSourceConfig {
            enabled: true,
            api_url: format!("http://{addr}"),
            namespace: "prod".to_owned(),
            token_file: tok_file.to_string_lossy().into_owned(),
            ..Default::default()
        };
        assert!(
            !fetch_k8s_events_once(&client, &file_tok_cfg)
                .await
                .unwrap()
                .is_empty()
        );

        // Missing auth -> HTTP 401
        let unauth_cfg = K8sEventsSourceConfig {
            enabled: true,
            api_url: format!("http://{addr}"),
            namespace: "prod".to_owned(),
            token_file: String::new(),
            ..Default::default()
        };
        assert!(fetch_k8s_events_once(&client, &unauth_cfg).await.is_err());

        // Wrong namespace -> HTTP 404
        let not_found_cfg = K8sEventsSourceConfig {
            enabled: true,
            api_url: format!("http://{addr}"),
            namespace: "other".to_owned(),
            bearer_token: "k8s-test-tok".to_owned(),
            ..Default::default()
        };
        assert!(
            fetch_k8s_events_once(&client, &not_found_cfg)
                .await
                .is_err()
        );

        // Missing custom token file -> read error
        let bad_tok_cfg = K8sEventsSourceConfig {
            enabled: true,
            api_url: format!("http://{addr}"),
            namespace: "prod".to_owned(),
            token_file: "/nonexistent/custom/token".to_owned(),
            ..Default::default()
        };
        assert!(fetch_k8s_events_once(&client, &bad_tok_cfg).await.is_err());

        // Spawn with backpressure sink -> retains batch without dropping while stalled,
        // then shuts down cleanly on cancel and counts the bounded-shutdown drop without marking seen.
        let bp_sink = CaptureSink::new(false);
        let bp_metrics = Arc::new(EdgeSourcesMetrics::default());
        let (bp_tx, bp_rx) = watch::channel(false);
        let bp_handle = spawn_k8s_events_source(
            &cfg,
            Arc::clone(&bp_sink) as Arc<dyn SourceSink>,
            Arc::clone(&bp_metrics),
            bp_rx,
        )
        .unwrap();
        wait_until(
            || bp_metrics.k8s_events_polls.load(Ordering::Relaxed) >= 1,
            Duration::from_secs(2),
        )
        .await;
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(bp_metrics.backpressure_drops.load(Ordering::Relaxed), 0);
        let _ = bp_tx.send(true);
        bp_handle.join().await;
        assert!(bp_metrics.backpressure_drops.load(Ordering::Relaxed) >= 1);

        let err_metrics = Arc::new(EdgeSourcesMetrics::default());
        let (err_tx, err_rx) = watch::channel(false);
        let err_handle = spawn_k8s_events_source(
            &unauth_cfg,
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&err_metrics),
            err_rx,
        )
        .unwrap();
        wait_until(
            || err_metrics.k8s_events_errors.load(Ordering::Relaxed) >= 1,
            Duration::from_secs(2),
        )
        .await;
        let _ = err_tx.send(true);
        err_handle.join().await;

        let (_done_tx, done_rx) = watch::channel(true);
        spawn_k8s_events_source(
            &cfg,
            Arc::clone(&sink) as Arc<dyn SourceSink>,
            Arc::clone(&metrics),
            done_rx,
        )
        .unwrap()
        .join()
        .await;

        assert!(
            spawn_k8s_events_source(
                &K8sEventsSourceConfig {
                    enabled: true,
                    poll_interval_ms: 10,
                    ..Default::default()
                },
                Arc::clone(&sink) as Arc<dyn SourceSink>,
                Arc::clone(&metrics),
                watch::channel(false).1,
            )
            .is_err()
        );

        server_task.abort();
        let _ = fs::remove_dir_all(&tok_dir);
    }

    // ------------------------------------------------------------------------
    // 4. CRI & Docker Container Log Auto-Unwrapper + Pod Log Path Tests
    // ------------------------------------------------------------------------

    #[test]
    #[allow(clippy::too_many_lines)]
    fn cri_and_docker_unwrapper_handles_partials_interleaving_bounds_and_pod_paths() {
        // CRI full line
        let cri_full = b"2026-12-25T10:15:30.123456789Z stdout F hello container world\n";
        let u1 = unwrap_container_log_line(cri_full, ContainerLogFormat::Auto).unwrap();
        assert_eq!(u1.format, ContainerLogFormat::Cri);
        assert_eq!(u1.stream, "stdout");
        assert!(!u1.is_partial);
        assert_eq!(u1.message, b"hello container world");
        assert_eq!(u1.timestamp_ns, 1_798_193_730_123_456_789);

        // CRI empty message + extended tag + timezone offset
        let cri_empty = b"2026-12-25T12:15:30.000000000+02:00 stderr F:ext";
        let u_empty = unwrap_container_log_line(cri_empty, ContainerLogFormat::Cri).unwrap();
        assert_eq!(u_empty.stream, "stderr");
        assert!(u_empty.message.is_empty());
        assert_eq!(u_empty.timestamp_ns, 1_798_193_730_000_000_000);

        // Docker JSON-file line
        let docker_line =
            br#"{"log":"boom error\n","stream":"stderr","time":"2026-12-25T10:15:30.123456789Z"}"#;
        let u2 = unwrap_container_log_line(docker_line, ContainerLogFormat::Auto).unwrap();
        assert_eq!(u2.format, ContainerLogFormat::Docker);
        assert_eq!(u2.stream, "stderr");
        assert_eq!(u2.message, b"boom error");
        assert_eq!(u2.timestamp_ns, 1_798_193_730_123_456_789);

        // Plain app JSON with only "log" is NOT misclassified in Auto mode, but works in Docker mode
        let app_json = br#"  {"log":"app-field-only","attrs":{"env":"dev"}}  "#;
        assert!(unwrap_container_log_line(app_json, ContainerLogFormat::Auto).is_none());
        let u_doc = unwrap_container_log_line(app_json, ContainerLogFormat::Docker).unwrap();
        assert_eq!(u_doc.message, b"app-field-only");
        assert!(unwrap_container_log_line(b"not-json", ContainerLogFormat::Docker).is_none());
        assert!(unwrap_container_log_line(b"{bad", ContainerLogFormat::Docker).is_none());

        // None mode & plain lines return None
        assert!(unwrap_container_log_line(cri_full, ContainerLogFormat::None).is_none());
        assert!(unwrap_container_log_line(b"plain text log", ContainerLogFormat::Auto).is_none());
        assert!(unwrap_container_log_line(b"", ContainerLogFormat::Auto).is_none());
        assert!(
            unwrap_container_log_line(b"2026-12-25T10:15:30Z weird F hi", ContainerLogFormat::Cri)
                .is_none()
        );
        assert!(
            unwrap_container_log_line(b"2026-12-25T10:15:30Z stdout X hi", ContainerLogFormat::Cri)
                .is_none()
        );

        // CRI partial-line reassembly with interleaved stderr + max_bytes bound + flush
        assert_eq!(
            CriPartialAssembler::default().max_bytes(),
            DEFAULT_CRI_MAX_PARTIAL_BYTES
        );
        let mut asm = CriPartialAssembler::new(16);
        assert_eq!(asm.max_bytes(), 16);
        assert!(asm.is_empty());
        let mut emitted = Vec::new();
        assert!(asm.push_line(
            b"2026-12-25T10:15:30.000000001Z stdout P hello ",
            ContainerLogFormat::Auto,
            |l| emitted.push(l),
        ));
        assert!(emitted.is_empty());
        assert_eq!(asm.buffered_bytes(), 6);
        // Interleaved stderr F does not corrupt stdout P buffer
        assert!(asm.push_line(
            b"2026-12-25T10:15:30.000000002Z stderr F warn!",
            ContainerLogFormat::Auto,
            |l| emitted.push(l),
        ));
        assert_eq!(emitted.len(), 1);
        assert_eq!(emitted[0].stream, "stderr");
        assert_eq!(emitted[0].message, b"warn!");

        assert!(asm.push_line(
            b"2026-12-25T10:15:30.000000003Z stdout F world",
            ContainerLogFormat::Auto,
            |l| emitted.push(l),
        ));
        assert_eq!(emitted.len(), 2);
        assert_eq!(emitted[1].stream, "stdout");
        assert_eq!(emitted[1].message, b"hello world");
        assert_eq!(emitted[1].timestamp_ns, 1_798_193_730_000_000_001);
        assert_eq!(emitted[1].reassembled_partials, 1);
        assert!(asm.is_empty());

        // Bounded partial overflow (> 16 bytes forces safe bounded emission)
        emitted.clear();
        asm.push_line(
            b"2026-12-25T10:15:31Z stdout P 0123456789",
            ContainerLogFormat::Cri,
            |l| emitted.push(l),
        );
        asm.push_line(
            b"2026-12-25T10:15:31Z stdout P abcdefghij",
            ContainerLogFormat::Cri,
            |l| emitted.push(l),
        );
        assert_eq!(emitted.len(), 1);
        assert_eq!(emitted[0].message, b"0123456789abcdef");
        assert_eq!(asm.buffered_bytes(), 4);
        asm.flush(|l| emitted.push(l));
        assert_eq!(emitted.len(), 2);
        assert_eq!(emitted[1].message, b"ghij");

        // Exact max_bytes partial, huge partial overflow >= max_bytes, oversized F tail, & stderr flush
        emitted.clear();
        asm.push_line(
            b"2026-12-25T10:15:32Z stdout P 0123456789abcdef",
            ContainerLogFormat::Cri,
            |l| emitted.push(l),
        );
        assert_eq!(emitted.len(), 1);
        assert_eq!(emitted[0].message, b"0123456789abcdef");

        emitted.clear();
        asm.push_line(
            b"2026-12-25T10:15:32Z stdout P 12345678901234567890123456789012",
            ContainerLogFormat::Cri,
            |l| emitted.push(l),
        );
        assert_eq!(emitted.len(), 2);

        emitted.clear();
        asm.push_line(
            b"2026-12-25T10:15:32Z stderr P 0123456789",
            ContainerLogFormat::Cri,
            |l| emitted.push(l),
        );
        asm.push_line(
            b"2026-12-25T10:15:32Z stderr F abcdefghijkl",
            ContainerLogFormat::Cri,
            |l| emitted.push(l),
        );
        assert_eq!(emitted.len(), 2);
        assert_eq!(emitted[0].message, b"0123456789abcdef");
        assert_eq!(emitted[1].message, b"ghijkl");

        emitted.clear();
        asm.push_line(
            b"2026-12-25T10:15:33Z stderr P dangling-err",
            ContainerLogFormat::Cri,
            |l| emitted.push(l),
        );
        asm.flush(|l| emitted.push(l));
        assert_eq!(emitted.len(), 1);
        assert_eq!(emitted[0].stream, "stderr");
        assert_eq!(emitted[0].message, b"dangling-err");

        // Plain line returns false from push_line; Docker passes straight through
        assert!(!asm.push_line(b"plain line", ContainerLogFormat::Auto, |_| {}));
        emitted.clear();
        assert!(asm.push_line(docker_line, ContainerLogFormat::Auto, |l| emitted.push(l)));
        assert_eq!(emitted.len(), 1);
        assert_eq!(emitted[0].message, b"boom error");

        // K8s pod log path parser
        let p1 = parse_k8s_pod_log_path(
            "/var/log/pods/kube-system_coredns-7db6d8ff4d-abc12_9f8e7d6c-5b4a-3210-9876-543210fedcba/coredns/0.log",
        )
        .unwrap();
        assert_eq!(
            p1.as_tuple(),
            (
                "kube-system",
                "coredns-7db6d8ff4d-abc12",
                "9f8e7d6c-5b4a-3210-9876-543210fedcba",
                "coredns",
            )
        );
        let p2 = parse_k8s_pod_log_path(
            "/hostfs/var/log/pods/prod_api-0_uid123/sidecar/12.log.20261225-101530",
        )
        .unwrap();
        assert_eq!(p2.namespace, "prod");
        assert_eq!(p2.pod, "api-0");
        assert_eq!(p2.uid, "uid123");
        assert_eq!(p2.container, "sidecar");

        assert!(parse_k8s_pod_log_path("/var/log/syslog").is_none());
        assert!(parse_k8s_pod_log_path("/var/log/pods/too_short/c").is_none());
        assert!(parse_k8s_pod_log_path("/var/log/pods/_pod_uid/c/0.log").is_none());
        assert!(parse_k8s_pod_log_path("/var/log/pods/badsegment/c/0.log").is_none());
        assert!(parse_k8s_pod_log_path("/var/log/pods/ns_pod_uid/c/0.txt").is_none());
        assert!(parse_k8s_pod_log_path("/var/log/pods/ns_pod_uid/c/0.log/extra").is_none());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn cri_partial_assembler_push_line_ref_fast_path_partials_docker_and_bounds() {
        fn push_rec(
            asm: &mut CriPartialAssembler,
            line: &[u8],
            fmt: ContainerLogFormat,
            out: &mut Vec<(u64, String, Vec<u8>, usize)>,
        ) -> bool {
            asm.push_line_ref(line, fmt, |ts, stream, msg, partials| {
                out.push((ts, stream.to_owned(), msg.to_vec(), partials));
            })
        }

        let mut asm = CriPartialAssembler::new(16);
        let mut out: Vec<(u64, String, Vec<u8>, usize)> = Vec::new();

        // 1. Complete `F` fast path: cold parse + same-second UTC prefix cache hit (nanos + whole sec) + TZ offset + extended tags
        assert!(push_rec(
            &mut asm,
            b"2026-12-25T10:15:30.123456789Z stdout F first line\r\n",
            ContainerLogFormat::Auto,
            &mut out,
        ));
        assert!(push_rec(
            &mut asm,
            b"2026-12-25T10:15:30.987654321Z stdout F second same-sec\n",
            ContainerLogFormat::Cri,
            &mut out,
        ));
        assert!(push_rec(
            &mut asm,
            b"2026-12-25T10:15:30Z stderr F whole-sec-cached",
            ContainerLogFormat::Cri,
            &mut out,
        ));
        assert!(push_rec(
            &mut asm,
            b"2026-12-25T12:15:30+02:00 stderr F:ext with ext tag",
            ContainerLogFormat::Cri,
            &mut out,
        ));
        assert!(push_rec(
            &mut asm,
            b"2026-12-25T10:15:30Z stdout F",
            ContainerLogFormat::Cri,
            &mut out,
        ));
        assert_eq!(out.len(), 5);
        assert_eq!(
            out[0],
            (
                1_798_193_730_123_456_789,
                "stdout".to_owned(),
                b"first line".to_vec(),
                0
            )
        );
        assert_eq!(out[1].0, 1_798_193_730_987_654_321);
        assert_eq!(out[1].2, b"second same-sec");
        assert_eq!(out[2].0, 1_798_193_730_000_000_000);
        assert_eq!(out[2].1, "stderr");
        assert_eq!(out[3].0, 1_798_193_730_000_000_000);
        assert_eq!(out[3].2, b"with ext tag");
        assert!(out[4].2.is_empty());

        // 2. Interleaved stdout/stderr P+F partials (including bare `P` and `P:ext`)
        out.clear();
        assert!(push_rec(
            &mut asm,
            b"2026-12-25T10:15:31.000000001Z stdout P hello ",
            ContainerLogFormat::Auto,
            &mut out,
        ));
        assert!(push_rec(
            &mut asm,
            b"2026-12-25T10:15:31.000000002Z stderr P:ext err-",
            ContainerLogFormat::Auto,
            &mut out,
        ));
        assert!(push_rec(
            &mut asm,
            b"2026-12-25T10:15:31.000000003Z stdout P",
            ContainerLogFormat::Auto,
            &mut out,
        ));
        assert!(push_rec(
            &mut asm,
            b"2026-12-25T10:15:31.000000004Z stderr F ok",
            ContainerLogFormat::Auto,
            &mut out,
        ));
        assert!(push_rec(
            &mut asm,
            b"2026-12-25T10:15:31.000000005Z stdout F world",
            ContainerLogFormat::Auto,
            &mut out,
        ));
        assert_eq!(out.len(), 2);
        assert_eq!(
            out[0],
            (
                1_798_193_731_000_000_002,
                "stderr".to_owned(),
                b"err-ok".to_vec(),
                1
            )
        );
        assert_eq!(
            out[1],
            (
                1_798_193_731_000_000_001,
                "stdout".to_owned(),
                b"hello world".to_vec(),
                2
            )
        );
        assert!(asm.is_empty());

        // 3. max_bytes truncation & overflow in push_line_ref (P overflow, exact P, oversized P, oversized F tail)
        out.clear();
        assert!(push_rec(
            &mut asm,
            b"2026-12-25T10:15:32Z stdout P 0123456789",
            ContainerLogFormat::Cri,
            &mut out,
        ));
        assert!(push_rec(
            &mut asm,
            b"2026-12-25T10:15:32Z stdout P abcdefghij",
            ContainerLogFormat::Cri,
            &mut out,
        ));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].2, b"0123456789abcdef");
        assert_eq!(out[0].3, 2);
        assert!(push_rec(
            &mut asm,
            b"2026-12-25T10:15:32Z stdout F klmnopqrstuvwxyz0123",
            ContainerLogFormat::Cri,
            &mut out,
        ));
        assert_eq!(out.len(), 3);
        assert_eq!(out[1].2, b"ghijklmnopqrstuv");
        assert_eq!(out[2].2, b"wxyz0123");

        out.clear();
        assert!(push_rec(
            &mut asm,
            b"2026-12-25T10:15:32Z stdout P 0123456789abcdef",
            ContainerLogFormat::Cri,
            &mut out,
        ));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].2, b"0123456789abcdef");

        out.clear();
        assert!(push_rec(
            &mut asm,
            b"2026-12-25T10:15:32Z stdout P 12345678901234567890123456789012",
            ContainerLogFormat::Cri,
            &mut out,
        ));
        assert_eq!(out.len(), 2);

        // Large (> 64 KiB) partial triggers shrink_to in emit_and_clear without losing data
        let mut big_asm = CriPartialAssembler::new(128 * 1024);
        let mut big_line = b"2026-12-25T10:15:33Z stdout P ".to_vec();
        big_line.extend(std::iter::repeat_n(b'a', 70 * 1024));
        let mut big_seen = 0usize;
        assert!(big_asm.push_line_ref(&big_line, ContainerLogFormat::Cri, |_, _, _, _| {}));
        assert!(big_asm.push_line_ref(
            b"2026-12-25T10:15:33Z stdout F end",
            ContainerLogFormat::Cri,
            |_, _, msg, partials| {
                big_seen = msg.len();
                assert_eq!(partials, 1);
            },
        ));
        assert_eq!(big_seen, 70 * 1024 + 3);

        // 4. Docker JSON envelope (Auto + Docker modes) & non-container fallbacks
        out.clear();
        let docker_line =
            br#"{"log":"docker msg\n","stream":"stderr","time":"2026-12-25T10:15:30.123456789Z"}"#;
        assert!(push_rec(
            &mut asm,
            docker_line,
            ContainerLogFormat::Auto,
            &mut out
        ));
        assert!(push_rec(
            &mut asm,
            docker_line,
            ContainerLogFormat::Docker,
            &mut out
        ));
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].1, "stderr");
        assert_eq!(out[0].2, b"docker msg");

        assert!(!push_rec(
            &mut asm,
            docker_line,
            ContainerLogFormat::None,
            &mut out
        ));
        assert!(!push_rec(&mut asm, b"", ContainerLogFormat::Auto, &mut out));
        assert!(!push_rec(
            &mut asm,
            b"plain text",
            ContainerLogFormat::Auto,
            &mut out
        ));
        assert!(!push_rec(
            &mut asm,
            br#"{"log":"only-app-json"}"#,
            ContainerLogFormat::Auto,
            &mut out
        ));
        assert!(!push_rec(
            &mut asm,
            b"{invalid",
            ContainerLogFormat::Docker,
            &mut out
        ));
        assert!(!push_rec(
            &mut asm,
            b"2026-12-25T10:15:30.12xZ stdout F bad-cached-frac",
            ContainerLogFormat::Cri,
            &mut out
        ));
        assert!(!push_rec(
            &mut asm,
            b"2026-12-25T10:15:30.Z stdout F empty-cached-frac",
            ContainerLogFormat::Cri,
            &mut out
        ));
        assert!(!push_rec(
            &mut asm,
            b"9999-99-99T10:15:30Z stdout F bad-date",
            ContainerLogFormat::Cri,
            &mut out
        ));
        assert!(!push_rec(
            &mut asm,
            b"2026-12-25T10:15:30Z stdout X bad-tag",
            ContainerLogFormat::Cri,
            &mut out
        ));
    }

    // ------------------------------------------------------------------------
    // 5. Config Deserialization, RFC 3339 Edge Cases & Prometheus Metrics Tests
    // ------------------------------------------------------------------------

    #[test]
    fn configs_deserialize_strictly_and_metrics_render_prometheus() {
        let hm: HostMetricsConfig = toml::from_str(
            r#"
            enabled = true
            interval_ms = 5000
            host_root = "/hostfs"
            service = "node-metrics"
            hostname = "worker-01"
            collect_disk = false
            "#,
        )
        .unwrap();
        assert!(hm.enabled);
        assert_eq!(hm.interval_ms, 5000);
        assert_eq!(hm.host_root, "/hostfs");
        assert!(!hm.collect_disk);
        assert!(toml::from_str::<HostMetricsConfig>("unknown_field = true").is_err());

        let jd: JournaldSourceConfig = toml::from_str(
            r#"
            enabled = true
            units = ["sshd.service"]
            exclude_units = ["cron.service"]
            directory = "/var/log/journal"
            checkpoint_path = "/var/lib/hallow/journald.cursor"
            max_priority = 4
            batch_size = 64
            flush_interval_ms = 250
            "#,
        )
        .unwrap();
        assert!(jd.enabled);
        assert_eq!(jd.max_priority, 4);
        assert!(toml::from_str::<JournaldSourceConfig>("bad = 1").is_err());

        let k8s: K8sEventsSourceConfig = toml::from_str(
            r#"
            enabled = true
            api_url = "https://10.96.0.1:443"
            namespace = "default"
            poll_interval_ms = 2000
            max_dedup_entries = 4096
            service = "cluster-events"
            "#,
        )
        .unwrap();
        assert!(k8s.enabled);
        assert_eq!(k8s.max_dedup_entries, 4096);
        assert!(toml::from_str::<K8sEventsSourceConfig>("nope = 1").is_err());

        // RFC 3339 edge cases (30-day month, leap year, compact TZ, invalid formats)
        assert!(parse_rfc3339_ns("2024-02-29T23:59:59.999999999Z").is_some());
        assert!(parse_rfc3339_ns("2026-04-30T12:00:00+0200").is_some());
        assert!(parse_rfc3339_ns("2025-02-29T00:00:00Z").is_none());
        assert!(parse_rfc3339_ns("2026-13-01T00:00:00Z").is_none());
        assert!(parse_rfc3339_ns("1969-12-31T23:59:59Z").is_none());
        assert!(parse_rfc3339_ns("2026-12-25").is_none());
        assert!(parse_rfc3339_ns("2026/12/25T10:15:30Z").is_none());
        assert!(parse_rfc3339_ns("2026-12-25T10:15:30.Z").is_none());
        assert!(parse_rfc3339_ns("2026-12-25T10:15:30-05:30").is_some());
        assert!(parse_rfc3339_ns("2026-12-25T10:15:30+25:00").is_none());
        assert!(parse_rfc3339_ns("2026-12-25T10:15:30+0").is_none());
        assert!(parse_rfc3339_ns("2026-12-25T10:15:30+01:").is_none());
        assert!(parse_rfc3339_ns("2026-12-25T10:15:30X").is_none());
        assert!(parse_rfc3339_ns("2026-12-25T10:15:30Zextra").is_none());

        let m = EdgeSourcesMetrics::default();
        m.host_metrics_scrapes.fetch_add(3, Ordering::Relaxed);
        m.journald_records.fetch_add(12, Ordering::Relaxed);
        m.k8s_events_emitted.fetch_add(5, Ordering::Relaxed);
        m.container_logs_unwrapped.fetch_add(40, Ordering::Relaxed);
        m.cri_partials_reassembled.fetch_add(2, Ordering::Relaxed);
        let mut prom = String::new();
        m.render_prometheus(&mut prom);
        assert!(prom.contains("hallow_edge_host_metrics_scrapes_total 3\n"));
        assert!(prom.contains("hallow_edge_journald_records_total 12\n"));
        assert!(prom.contains("hallow_edge_k8s_events_emitted_total 5\n"));
        assert!(prom.contains("hallow_edge_container_logs_unwrapped_total 40\n"));
        assert!(prom.contains("hallow_edge_cri_partials_reassembled_total 2\n"));
        assert!(prom.contains("hallow_edge_backpressure_drops_total 0\n"));
    }
}
