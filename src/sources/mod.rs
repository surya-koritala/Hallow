//! Enterprise telemetry source connectors.
//!
//! All sources normalize incoming events directly into compact OTLP wire batches
//! (`ExportLogsServiceRequest` / `ExportMetricsServiceRequest`) so every protocol
//! automatically inherits Hallow's compiled zero-alloc pipelines, single-pass PII FF1
//! firewall, CSV/`GeoIP2`/IOC lookups, Drain log folding, HLL cardinality firewall,
//! multi-destination routing, and lossless S3 Parquet cold archival.

pub mod beats;
pub mod cloud_logs;
pub mod cloud_streams;
pub mod collectors;
pub mod edge;
pub mod elastic;
pub mod evtx;
pub mod extra_protocols;
pub mod http_intake;
pub mod loki;
pub mod prometheus_scrape;
pub(crate) mod records;
pub mod streaming;
pub mod syslog;
pub mod tail;
pub mod windows_events;
pub mod wire_protocols;

use crate::control::handover;
use crate::destinations::fields::LogFields;
use crate::direct_path::DirectLogRecord;
use crate::wire::{WIRE_LEN, append_len_field, encode_varint};
use bytes::Bytes;
use flate2::read::MultiGzDecoder;
use serde::Deserialize;
use socket2::{Domain, Protocol, SockAddr, Socket, TcpKeepalive, Type};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Read;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;

pub use beats::{BeatsSourceConfig, BeatsSourceHandle, spawn_beats_source};
pub use cloud_logs::{
    CloudLogsSourceMetrics, CloudWatchLogsSourceConfig, CloudWatchLogsSourceHandle,
    UnixSocketSourceConfig, UnixSocketSourceHandle, spawn_cloudwatch_logs_source,
    spawn_unix_socket_source,
};
pub use cloud_streams::{
    EventHubsSourceConfig, KinesisSourceConfig, KinesisSourceHandle, PubSubSourceConfig,
    PubSubSourceHandle, spawn_kinesis_source, spawn_pubsub_source,
};
pub use collectors::{CollectorsHandle, RestCollectorConfig, spawn_rest_collectors};
pub use edge::{
    ContainerLogFormat, CriPartialAssembler, EdgeSourcesMetrics, HostMetricsConfig,
    HostMetricsHandle, JournaldSourceConfig, JournaldSourceHandle, K8sEventsSourceConfig,
    K8sEventsSourceHandle, K8sPodLogMeta, UnwrappedContainerLog, parse_k8s_pod_log_path,
    spawn_host_metrics_source, spawn_journald_source, spawn_k8s_events_source,
    unwrap_container_log_line,
};
pub use evtx::{EvtxSourceConfig, EvtxSourceHandle, spawn_evtx_source};
pub use extra_protocols::{
    GelfSourceConfig, GelfSourceHandle, MetricsLineSourceConfig, MetricsLineSourceHandle,
    NatsSourceConfig, NatsSourceHandle, SnmpTrapSourceConfig, SnmpTrapSourceHandle,
    spawn_gelf_source, spawn_metrics_line_source, spawn_nats_source, spawn_snmp_trap_source,
};
pub use http_intake::{
    HttpIntakeConfig, HttpIntakeHandle, spawn_http_intake_source,
    spawn_http_intake_source_with_direct,
};
pub use prometheus_scrape::{
    K8sPodSnapshotFn, PromMetricType, PrometheusScrapeConfig, PrometheusScrapeMetrics,
    PrometheusScrapeTarget, ScrapeMetricFilter, ScrapedMetricSample, discover_k8s_scrape_targets,
    encode_scraped_metrics_to_otlp, parse_prometheus_exposition, scrape_target_once,
    spawn_prometheus_scrape_source,
};
pub use streaming::{
    KafkaSourceConfig, KafkaSourceHandle, S3SqsSourceConfig, S3SqsSourceHandle, spawn_kafka_source,
    spawn_s3_sqs_source,
};
pub use syslog::{
    SyslogSourceConfig, SyslogSourceHandle, spawn_syslog_source, spawn_syslog_source_with_direct,
    spawn_syslog_source_with_transport,
};
pub use tail::{
    FileTailConfig, FileTailHandle, FileTailTurn, spawn_file_tail_source,
    spawn_file_tail_source_with_direct,
};
pub use windows_events::{
    WindowsEventsSourceConfig, WindowsEventsSourceHandle, spawn_windows_events_source,
};
pub use wire_protocols::{
    FluentSourceConfig, FluentSourceHandle, NetflowSourceConfig, NetflowSourceHandle,
    SplunkS2sSourceConfig, SplunkS2sSourceHandle, StatsdSourceConfig, StatsdSourceHandle,
    decode_prom_remote_write, spawn_fluent_source, spawn_netflow_source, spawn_splunk_s2s_source,
    spawn_statsd_source, spawn_statsd_source_with_transport,
};

const WIRE_VARINT: u8 = 0;
const WIRE_I64: u8 = 1;
const LISTEN_BACKLOG: i32 = 4096;

/// Top-level `[sources]` configuration block.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SourcesConfig {
    pub syslog: SyslogSourceConfig,
    pub http: HttpIntakeConfig,
    pub statsd: StatsdSourceConfig,
    pub fluent: FluentSourceConfig,
    pub splunk_s2s: SplunkS2sSourceConfig,
    pub netflow: NetflowSourceConfig,
    pub beats: BeatsSourceConfig,
    pub kafka: KafkaSourceConfig,
    pub kinesis: KinesisSourceConfig,
    pub pubsub: PubSubSourceConfig,
    pub event_hubs: EventHubsSourceConfig,
    pub nats: NatsSourceConfig,
    pub metrics_line: MetricsLineSourceConfig,
    pub gelf: GelfSourceConfig,
    pub snmp: SnmpTrapSourceConfig,
    pub s3_sqs: S3SqsSourceConfig,
    pub files: FileTailConfig,
    pub evtx: EvtxSourceConfig,
    pub windows_events: WindowsEventsSourceConfig,
    pub prometheus_scrape: PrometheusScrapeConfig,
    pub host_metrics: HostMetricsConfig,
    pub journald: JournaldSourceConfig,
    pub k8s_events: K8sEventsSourceConfig,
    pub cloudwatch_logs: CloudWatchLogsSourceConfig,
    pub unix_socket: UnixSocketSourceConfig,
    pub collectors: Vec<RestCollectorConfig>,
    /// More sources of a kind that is there already, each set under a name of its own, such as
    /// `[sources.more.dmz.syslog]`.
    pub more: BTreeMap<String, SourcesConfig>,
}

impl SourcesConfig {
    /// The addresses where sources that are on wait for data: the setting, whether it is UDP, and
    /// the address.
    fn listeners(&self) -> Vec<(&'static str, bool, &str)> {
        let all = [
            (
                self.syslog.enabled,
                "syslog.udp_addr",
                true,
                &self.syslog.udp_addr,
            ),
            (
                self.syslog.enabled,
                "syslog.tcp_addr",
                false,
                &self.syslog.tcp_addr,
            ),
            (self.http.enabled, "http.addr", false, &self.http.addr),
            (
                self.statsd.enabled,
                "statsd.udp_addr",
                true,
                &self.statsd.udp_addr,
            ),
            (
                self.statsd.enabled,
                "statsd.tcp_addr",
                false,
                &self.statsd.tcp_addr,
            ),
            (self.fluent.enabled, "fluent.addr", false, &self.fluent.addr),
            (
                self.splunk_s2s.enabled,
                "splunk_s2s.addr",
                false,
                &self.splunk_s2s.addr,
            ),
            (
                self.netflow.enabled,
                "netflow.udp_addr",
                true,
                &self.netflow.udp_addr,
            ),
            (self.beats.enabled, "beats.addr", false, &self.beats.addr),
            (
                self.metrics_line.enabled,
                "metrics_line.http_addr",
                false,
                &self.metrics_line.http_addr,
            ),
            (
                self.metrics_line.enabled,
                "metrics_line.graphite_tcp_addr",
                false,
                &self.metrics_line.graphite_tcp_addr,
            ),
            (
                self.gelf.enabled,
                "gelf.udp_addr",
                true,
                &self.gelf.udp_addr,
            ),
            (
                self.gelf.enabled,
                "gelf.tcp_addr",
                false,
                &self.gelf.tcp_addr,
            ),
            (
                self.gelf.enabled,
                "gelf.http_addr",
                false,
                &self.gelf.http_addr,
            ),
            (
                self.snmp.enabled,
                "snmp.udp_addr",
                true,
                &self.snmp.udp_addr,
            ),
        ];
        all.into_iter()
            .filter(|(is_on, ..)| *is_on)
            .map(|(_, field, is_udp, addr)| (field, is_udp, addr.trim()))
            .filter(|(.., addr)| !addr.is_empty())
            .collect()
    }

    /// The files of sources that are on which only one of them can have: where they remember how far
    /// they are, and sockets.
    fn own_files(&self) -> Vec<(&'static str, &str)> {
        let all = [
            (
                self.files.enabled,
                "files.checkpoint_path",
                &self.files.checkpoint_path,
            ),
            (
                self.kinesis.enabled,
                "kinesis.checkpoint_path",
                &self.kinesis.checkpoint_path,
            ),
            (
                self.windows_events.enabled,
                "windows_events.checkpoint_path",
                &self.windows_events.checkpoint_path,
            ),
            (
                self.journald.enabled,
                "journald.checkpoint_path",
                &self.journald.checkpoint_path,
            ),
            (
                self.k8s_events.enabled,
                "k8s_events.checkpoint_path",
                &self.k8s_events.checkpoint_path,
            ),
            (
                self.cloudwatch_logs.enabled,
                "cloudwatch_logs.checkpoint_path",
                &self.cloudwatch_logs.checkpoint_path,
            ),
            (
                self.unix_socket.enabled,
                "unix_socket.path",
                &self.unix_socket.path,
            ),
        ];
        all.into_iter()
            .filter(|(is_on, ..)| *is_on)
            .map(|(_, field, path)| (field, path.trim()))
            .filter(|(_, path)| !path.is_empty())
            .collect()
    }

    /// What is wrong with the names under `more`, and what two of the sources cannot share.
    pub(crate) fn clashes(&self) -> Vec<String> {
        if self.more.is_empty() {
            return Vec::new();
        }
        let mut errors = Vec::new();
        for (name, more) in &self.more {
            let fits = |c: char| c.is_ascii_alphanumeric() || "-_".contains(c);
            if name.is_empty() || name.len() > 64 || !name.chars().all(fits) {
                errors.push(format!(
                    "sources.more: the name '{name}' can only have letters, numbers, - and _"
                ));
            }
            if !more.more.is_empty() {
                errors.push(format!(
                    "sources.more.{name} cannot have a 'more' of its own"
                ));
            }
        }
        let own = (String::from("sources"), self);
        let named = self.more.iter();
        let named = named.map(|(name, more)| (format!("sources.more.{name}"), more));
        let all: Vec<_> = std::iter::once(own).chain(named).collect();
        let mut ports: Vec<(String, bool, &str)> = Vec::new();
        let mut files: Vec<(String, &str)> = Vec::new();
        for (place, sources) in &all {
            for (field, is_udp, addr) in sources.listeners() {
                let field = format!("{place}.{field}");
                let same =
                    |other: &&(String, bool, &str)| other.1 == is_udp && overlap(other.2, addr);
                if let Some((other, ..)) = ports.iter().find(same) {
                    errors.push(format!("{field} and {other} cannot both use {addr}"));
                }
                ports.push((field, is_udp, addr));
            }
            for (field, path) in sources.own_files() {
                let field = format!("{place}.{field}");
                if let Some((other, _)) = files.iter().find(|(_, known)| *known == path) {
                    errors.push(format!("{field} and {other} cannot both use {path}"));
                }
                files.push((field, path));
            }
        }
        errors
    }
}

/// Whether two listeners would get the same connections. (port 0 is any free one)
fn overlap(a: &str, b: &str) -> bool {
    let (Some((a, a_port)), Some((b, b_port))) = (a.rsplit_once(':'), b.rsplit_once(':')) else {
        return false;
    };
    let is_any = |host: &str| matches!(host, "" | "0.0.0.0" | "[::]" | "*");
    a_port == b_port && a_port != "0" && (a == b || is_any(a) || is_any(b))
}

/// Bound network addresses for every enabled push/network source listener.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SourceAddresses {
    pub syslog_udp: Option<SocketAddr>,
    pub syslog_tcp: Option<SocketAddr>,
    pub http_intake: Option<SocketAddr>,
    pub statsd_udp: Option<SocketAddr>,
    pub statsd_tcp: Option<SocketAddr>,
    pub fluent_tcp: Option<SocketAddr>,
    pub splunk_s2s_tcp: Option<SocketAddr>,
    pub netflow_udp: Option<SocketAddr>,
    pub beats_tcp: Option<SocketAddr>,
    pub metrics_line_http: Option<SocketAddr>,
    pub graphite_tcp: Option<SocketAddr>,
    pub gelf_udp: Option<SocketAddr>,
    pub gelf_tcp: Option<SocketAddr>,
    pub gelf_http: Option<SocketAddr>,
    pub snmp_udp: Option<SocketAddr>,
    /// The same for each name under `[sources.more]`.
    pub more: BTreeMap<String, SourceAddresses>,
}

struct SourceSlot<C, H> {
    cfg: C,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
    handle: Option<H>,
}

impl<C: Clone + PartialEq, H> SourceSlot<C, H> {
    fn spawn<F>(cfg: &C, spawner: F) -> std::io::Result<Self>
    where
        F: FnOnce(&C, tokio::sync::watch::Receiver<bool>) -> std::io::Result<H>,
    {
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let handle = spawner(cfg, shutdown_rx)?;
        Ok(Self {
            cfg: cfg.clone(),
            shutdown_tx,
            handle: Some(handle),
        })
    }

    fn reload<F, J, Fut>(&mut self, next: &C, spawner: F, joiner: J) -> Result<(), String>
    where
        F: FnOnce(&C, tokio::sync::watch::Receiver<bool>) -> std::io::Result<H>,
        J: FnOnce(H) -> Fut,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        if &self.cfg == next {
            return Ok(());
        }
        let (next_tx, next_rx) = tokio::sync::watch::channel(false);
        let next_handle = spawner(next, next_rx).map_err(|e| e.to_string())?;
        let _ = self.shutdown_tx.send(true);
        if let Some(old) = self.handle.replace(next_handle) {
            tokio::spawn(joiner(old));
        }
        self.cfg = next.clone();
        self.shutdown_tx = next_tx;
        Ok(())
    }

    fn take_stop(&mut self) -> Option<H> {
        let _ = self.shutdown_tx.send(true);
        self.handle.take()
    }
}

fn spawn_event_hubs_slot(
    cfg: &EventHubsSourceConfig,
    sink: std::sync::Arc<dyn SourceSink>,
    metrics: std::sync::Arc<SourceMetrics>,
    rx: tokio::sync::watch::Receiver<bool>,
) -> std::io::Result<KafkaSourceHandle> {
    if cfg.enabled {
        let eh_kafka = cfg
            .to_kafka_source_config()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        spawn_kafka_source(&eh_kafka, sink, metrics, rx)
    } else {
        spawn_kafka_source(&KafkaSourceConfig::default(), sink, metrics, rx)
    }
}

/// The direct path for the sources with this name.
fn named_context(
    direct: Option<&crate::direct_path::DirectLogContext>,
    name: &str,
) -> Option<crate::direct_path::DirectLogContext> {
    direct.map(|direct| crate::direct_path::DirectLogContext {
        scopes: Some(crate::direct_path::NamedScopes::of(name)),
        ..direct.clone()
    })
}

struct SupervisorInner {
    addrs: SourceAddresses,
    syslog: SourceSlot<SyslogSourceConfig, SyslogSourceHandle>,
    http: SourceSlot<HttpIntakeConfig, HttpIntakeHandle>,
    statsd: SourceSlot<StatsdSourceConfig, StatsdSourceHandle>,
    fluent: SourceSlot<FluentSourceConfig, FluentSourceHandle>,
    splunk_s2s: SourceSlot<SplunkS2sSourceConfig, SplunkS2sSourceHandle>,
    netflow: SourceSlot<NetflowSourceConfig, NetflowSourceHandle>,
    beats: SourceSlot<BeatsSourceConfig, BeatsSourceHandle>,
    kafka: SourceSlot<KafkaSourceConfig, KafkaSourceHandle>,
    kinesis: SourceSlot<KinesisSourceConfig, KinesisSourceHandle>,
    pubsub: SourceSlot<PubSubSourceConfig, PubSubSourceHandle>,
    event_hubs: SourceSlot<EventHubsSourceConfig, KafkaSourceHandle>,
    nats: SourceSlot<NatsSourceConfig, NatsSourceHandle>,
    metrics_line: SourceSlot<MetricsLineSourceConfig, MetricsLineSourceHandle>,
    gelf: SourceSlot<GelfSourceConfig, GelfSourceHandle>,
    snmp: SourceSlot<SnmpTrapSourceConfig, SnmpTrapSourceHandle>,
    s3_sqs: SourceSlot<S3SqsSourceConfig, S3SqsSourceHandle>,
    files: SourceSlot<FileTailConfig, FileTailHandle>,
    evtx: SourceSlot<EvtxSourceConfig, EvtxSourceHandle>,
    windows_events: SourceSlot<WindowsEventsSourceConfig, WindowsEventsSourceHandle>,
    prometheus_scrape: SourceSlot<PrometheusScrapeConfig, tokio::task::JoinHandle<()>>,
    host_metrics: SourceSlot<HostMetricsConfig, HostMetricsHandle>,
    journald: SourceSlot<JournaldSourceConfig, JournaldSourceHandle>,
    k8s_events: SourceSlot<K8sEventsSourceConfig, K8sEventsSourceHandle>,
    cloudwatch_logs: SourceSlot<CloudWatchLogsSourceConfig, CloudWatchLogsSourceHandle>,
    unix_socket: SourceSlot<UnixSocketSourceConfig, UnixSocketSourceHandle>,
    collectors: SourceSlot<Vec<RestCollectorConfig>, CollectorsHandle>,
    more: BTreeMap<String, SourceSupervisor>,
}

impl SupervisorInner {
    fn recompute_addrs(&mut self) -> SourceAddresses {
        self.addrs = SourceAddresses {
            syslog_udp: self.syslog.handle.as_ref().and_then(|h| h.udp_addr),
            syslog_tcp: self.syslog.handle.as_ref().and_then(|h| h.tcp_addr),
            http_intake: self.http.handle.as_ref().and_then(|h| h.addr),
            statsd_udp: self.statsd.handle.as_ref().and_then(|h| h.udp_addr),
            statsd_tcp: self.statsd.handle.as_ref().and_then(|h| h.tcp_addr),
            fluent_tcp: self.fluent.handle.as_ref().and_then(|h| h.addr),
            splunk_s2s_tcp: self.splunk_s2s.handle.as_ref().and_then(|h| h.addr),
            netflow_udp: self.netflow.handle.as_ref().and_then(|h| h.udp_addr),
            beats_tcp: self.beats.handle.as_ref().and_then(|h| h.addr),
            metrics_line_http: self.metrics_line.handle.as_ref().and_then(|h| h.http_addr),
            graphite_tcp: self
                .metrics_line
                .handle
                .as_ref()
                .and_then(|h| h.graphite_tcp_addr),
            gelf_udp: self.gelf.handle.as_ref().and_then(|h| h.udp_addr),
            gelf_tcp: self.gelf.handle.as_ref().and_then(|h| h.tcp_addr),
            gelf_http: self.gelf.handle.as_ref().and_then(|h| h.http_addr),
            snmp_udp: self.snmp.handle.as_ref().and_then(|h| h.udp_addr),
            more: self
                .more
                .iter()
                .map(|(name, more)| (name.clone(), more.addrs()))
                .collect(),
        };
        self.addrs.clone()
    }
}

/// Zero-downtime live source supervisor owning per-source shutdown tokens so unchanged
/// listeners keep ingesting with zero drops while added/edited/removed sources hot-swap.
pub struct SourceSupervisor {
    sink: std::sync::Arc<dyn SourceSink>,
    metrics: std::sync::Arc<SourceMetrics>,
    io_uring: Option<crate::io_uring_transport::IoUringConfig>,
    io_uring_metrics: Option<std::sync::Arc<crate::io_uring_transport::IoUringMetrics>>,
    k8s_pods: Option<K8sPodSnapshotFn>,
    direct_ctx: Option<crate::direct_path::DirectLogContext>,
    files_turn: FileTailTurn,
    inner: std::sync::Mutex<SupervisorInner>,
}

impl std::fmt::Debug for SourceSupervisor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SourceSupervisor")
            .field("addrs", &self.addrs())
            .finish_non_exhaustive()
    }
}

impl SourceSupervisor {
    /// Spawn all enabled telemetry sources configured under `[sources]`.
    ///
    /// # Errors
    /// Returns `std::io::Error` if any enabled source fails address validation, bind, or TLS setup.
    #[allow(clippy::too_many_lines)]
    pub fn spawn(
        cfg: &SourcesConfig,
        sink: std::sync::Arc<dyn SourceSink>,
        metrics: std::sync::Arc<SourceMetrics>,
    ) -> std::io::Result<Self> {
        Self::spawn_with_io_uring(cfg, sink, metrics, None, None)
    }

    /// Spawn all enabled telemetry sources configured under `[sources]`, dispatching UDP/TCP
    /// Syslog, `StatsD`, and `NetFlow` listeners through optional Linux `io_uring` transport when enabled.
    ///
    /// # Errors
    /// Returns `std::io::Error` if any enabled source fails address validation, bind, or TLS setup.
    #[allow(clippy::too_many_lines)]
    pub fn spawn_with_io_uring(
        cfg: &SourcesConfig,
        sink: std::sync::Arc<dyn SourceSink>,
        metrics: std::sync::Arc<SourceMetrics>,
        io_uring: Option<&crate::io_uring_transport::IoUringConfig>,
        io_uring_metrics: Option<std::sync::Arc<crate::io_uring_transport::IoUringMetrics>>,
    ) -> std::io::Result<Self> {
        Self::spawn_with_runtime(cfg, sink, metrics, io_uring, io_uring_metrics, None)
    }

    /// Spawn all enabled telemetry sources configured under `[sources]`, wiring optional Linux
    /// `io_uring` transport and live Kubernetes pod snapshot discovery for Prometheus scraping.
    ///
    /// # Errors
    /// Returns `std::io::Error` if any enabled source fails address validation, bind, or TLS setup.
    #[allow(clippy::too_many_lines)]
    pub fn spawn_with_runtime(
        cfg: &SourcesConfig,
        sink: std::sync::Arc<dyn SourceSink>,
        metrics: std::sync::Arc<SourceMetrics>,
        io_uring: Option<&crate::io_uring_transport::IoUringConfig>,
        io_uring_metrics: Option<std::sync::Arc<crate::io_uring_transport::IoUringMetrics>>,
        k8s_pods: Option<K8sPodSnapshotFn>,
    ) -> std::io::Result<Self> {
        Self::spawn_with_direct(
            cfg,
            sink,
            metrics,
            io_uring,
            io_uring_metrics,
            k8s_pods,
            None,
        )
    }

    /// Spawn all enabled telemetry sources configured under `[sources]`, wiring optional Linux
    /// `io_uring` transport, live Kubernetes pod discovery, and the single-pass direct log path.
    ///
    /// # Errors
    /// Returns `std::io::Error` if any enabled source fails address validation, bind, or TLS setup.
    #[allow(clippy::too_many_lines)]
    pub fn spawn_with_direct(
        cfg: &SourcesConfig,
        sink: std::sync::Arc<dyn SourceSink>,
        metrics: std::sync::Arc<SourceMetrics>,
        io_uring: Option<&crate::io_uring_transport::IoUringConfig>,
        io_uring_metrics: Option<std::sync::Arc<crate::io_uring_transport::IoUringMetrics>>,
        k8s_pods: Option<K8sPodSnapshotFn>,
        direct_ctx: Option<crate::direct_path::DirectLogContext>,
    ) -> std::io::Result<Self> {
        let s = &sink;
        let m = &metrics;
        let u_metrics = &io_uring_metrics;
        let k8s_cb = &k8s_pods;
        let d_ctx = &direct_ctx;
        let files_turn = FileTailTurn::default();
        let mut inner = SupervisorInner {
            addrs: SourceAddresses::default(),
            syslog: SourceSlot::spawn(&cfg.syslog, |c, rx| {
                spawn_syslog_source_with_direct(
                    c,
                    std::sync::Arc::clone(s),
                    std::sync::Arc::clone(m),
                    rx,
                    io_uring,
                    u_metrics.clone(),
                    d_ctx.clone(),
                )
            })?,
            http: SourceSlot::spawn(&cfg.http, |c, rx| {
                spawn_http_intake_source_with_direct(
                    c,
                    std::sync::Arc::clone(s),
                    std::sync::Arc::clone(m),
                    rx,
                    d_ctx.clone(),
                )
            })?,
            statsd: SourceSlot::spawn(&cfg.statsd, |c, rx| {
                spawn_statsd_source_with_transport(
                    c,
                    std::sync::Arc::clone(s),
                    std::sync::Arc::clone(m),
                    rx,
                    io_uring,
                    u_metrics.clone(),
                )
            })?,
            fluent: SourceSlot::spawn(&cfg.fluent, |c, rx| {
                spawn_fluent_source(c, std::sync::Arc::clone(s), std::sync::Arc::clone(m), rx)
            })?,
            splunk_s2s: SourceSlot::spawn(&cfg.splunk_s2s, |c, rx| {
                spawn_splunk_s2s_source(c, std::sync::Arc::clone(s), std::sync::Arc::clone(m), rx)
            })?,
            netflow: SourceSlot::spawn(&cfg.netflow, |c, rx| {
                spawn_netflow_source(c, std::sync::Arc::clone(s), std::sync::Arc::clone(m), rx)
            })?,
            beats: SourceSlot::spawn(&cfg.beats, |c, rx| {
                spawn_beats_source(c, std::sync::Arc::clone(s), std::sync::Arc::clone(m), rx)
            })?,
            kafka: SourceSlot::spawn(&cfg.kafka, |c, rx| {
                spawn_kafka_source(c, std::sync::Arc::clone(s), std::sync::Arc::clone(m), rx)
            })?,
            kinesis: SourceSlot::spawn(&cfg.kinesis, |c, rx| {
                spawn_kinesis_source(c, std::sync::Arc::clone(s), std::sync::Arc::clone(m), rx)
            })?,
            pubsub: SourceSlot::spawn(&cfg.pubsub, |c, rx| {
                spawn_pubsub_source(c, std::sync::Arc::clone(s), std::sync::Arc::clone(m), rx)
            })?,
            event_hubs: SourceSlot::spawn(&cfg.event_hubs, |c, rx| {
                spawn_event_hubs_slot(c, std::sync::Arc::clone(s), std::sync::Arc::clone(m), rx)
            })?,
            nats: SourceSlot::spawn(&cfg.nats, |c, rx| {
                spawn_nats_source(c, std::sync::Arc::clone(s), std::sync::Arc::clone(m), rx)
            })?,
            metrics_line: SourceSlot::spawn(&cfg.metrics_line, |c, rx| {
                spawn_metrics_line_source(c, std::sync::Arc::clone(s), std::sync::Arc::clone(m), rx)
            })?,
            gelf: SourceSlot::spawn(&cfg.gelf, |c, rx| {
                spawn_gelf_source(c, std::sync::Arc::clone(s), std::sync::Arc::clone(m), rx)
            })?,
            snmp: SourceSlot::spawn(&cfg.snmp, |c, rx| {
                spawn_snmp_trap_source(c, std::sync::Arc::clone(s), std::sync::Arc::clone(m), rx)
            })?,
            s3_sqs: SourceSlot::spawn(&cfg.s3_sqs, |c, rx| {
                spawn_s3_sqs_source(c, std::sync::Arc::clone(s), std::sync::Arc::clone(m), rx)
            })?,
            files: SourceSlot::spawn(&cfg.files, |c, rx| {
                spawn_file_tail_source_with_direct(
                    c,
                    std::sync::Arc::clone(s),
                    std::sync::Arc::clone(m),
                    rx,
                    d_ctx.clone(),
                    files_turn.clone(),
                )
            })?,
            evtx: SourceSlot::spawn(&cfg.evtx, |c, rx| {
                spawn_evtx_source(c, std::sync::Arc::clone(s), std::sync::Arc::clone(m), rx)
            })?,
            windows_events: SourceSlot::spawn(&cfg.windows_events, |c, rx| {
                spawn_windows_events_source(
                    c,
                    std::sync::Arc::clone(s),
                    std::sync::Arc::clone(m),
                    rx,
                )
            })?,
            prometheus_scrape: SourceSlot::spawn(&cfg.prometheus_scrape, |c, rx| {
                Ok(spawn_prometheus_scrape_source(
                    c.clone(),
                    std::sync::Arc::clone(s),
                    std::sync::Arc::clone(&m.prometheus_scrape),
                    Some(std::sync::Arc::clone(m)),
                    k8s_cb.clone(),
                    rx,
                ))
            })?,
            host_metrics: SourceSlot::spawn(&cfg.host_metrics, |c, rx| {
                spawn_host_metrics_source(
                    c,
                    std::sync::Arc::clone(s),
                    std::sync::Arc::clone(&m.edge),
                    rx,
                )
            })?,
            journald: SourceSlot::spawn(&cfg.journald, |c, rx| {
                spawn_journald_source(
                    c,
                    std::sync::Arc::clone(s),
                    std::sync::Arc::clone(&m.edge),
                    rx,
                )
            })?,
            k8s_events: SourceSlot::spawn(&cfg.k8s_events, |c, rx| {
                spawn_k8s_events_source(
                    c,
                    std::sync::Arc::clone(s),
                    std::sync::Arc::clone(&m.edge),
                    rx,
                )
            })?,
            cloudwatch_logs: SourceSlot::spawn(&cfg.cloudwatch_logs, |c, rx| {
                spawn_cloudwatch_logs_source(
                    c,
                    std::sync::Arc::clone(s),
                    std::sync::Arc::clone(&m.cloud_logs),
                    rx,
                )
            })?,
            unix_socket: SourceSlot::spawn(&cfg.unix_socket, |c, rx| {
                spawn_unix_socket_source(
                    c,
                    std::sync::Arc::clone(s),
                    std::sync::Arc::clone(&m.cloud_logs),
                    rx,
                )
            })?,
            collectors: SourceSlot::spawn(&cfg.collectors, |c, rx| {
                spawn_rest_collectors(c, s, m, &rx)
            })?,
            more: BTreeMap::new(),
        };
        for (name, more) in &cfg.more {
            let more = Self::spawn_with_direct(
                more,
                std::sync::Arc::new(NamedSink {
                    name: name.clone(),
                    sink: std::sync::Arc::clone(s),
                }),
                m.named(name),
                io_uring,
                u_metrics.clone(),
                k8s_cb.clone(),
                named_context(d_ctx.as_ref(), name),
            )
            .map_err(|e| std::io::Error::new(e.kind(), format!("sources.more.{name}: {e}")))?;
            inner.more.insert(name.clone(), more);
        }
        inner.recompute_addrs();
        Ok(Self {
            sink,
            metrics,
            io_uring: io_uring.cloned(),
            io_uring_metrics,
            k8s_pods,
            direct_ctx,
            files_turn,
            inner: std::sync::Mutex::new(inner),
        })
    }

    /// Snapshot of currently bound network addresses across all active push sources.
    pub fn addrs(&self) -> SourceAddresses {
        self.inner
            .lock()
            .map_or_else(|e| e.into_inner().addrs.clone(), |g| g.addrs.clone())
    }

    /// Zero-downtime differential reload of `[sources]`. Unchanged sources remain untouched;
    /// changed sources hot-swap cleanly with background drain of replaced handles.
    ///
    /// # Errors
    /// Returns a diagnostic error string if a newly added or changed source fails to bind.
    pub fn reload(&self, next: &SourcesConfig) -> Result<SourceAddresses, String> {
        handover::reusing_ports(|| self.swap(next))
    }

    #[allow(clippy::too_many_lines)]
    fn swap(&self, next: &SourcesConfig) -> Result<SourceAddresses, String> {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let s = &self.sink;
        let m = &self.metrics;
        let u_cfg = self.io_uring.as_ref();
        let u_metrics = &self.io_uring_metrics;
        let k8s_cb = &self.k8s_pods;
        let d_ctx = &self.direct_ctx;
        g.syslog.reload(
            &next.syslog,
            |c, rx| {
                spawn_syslog_source_with_direct(
                    c,
                    std::sync::Arc::clone(s),
                    std::sync::Arc::clone(m),
                    rx,
                    u_cfg,
                    u_metrics.clone(),
                    d_ctx.clone(),
                )
            },
            SyslogSourceHandle::join,
        )?;
        g.http.reload(
            &next.http,
            |c, rx| {
                spawn_http_intake_source_with_direct(
                    c,
                    std::sync::Arc::clone(s),
                    std::sync::Arc::clone(m),
                    rx,
                    d_ctx.clone(),
                )
            },
            HttpIntakeHandle::join,
        )?;
        g.statsd.reload(
            &next.statsd,
            |c, rx| {
                spawn_statsd_source_with_transport(
                    c,
                    std::sync::Arc::clone(s),
                    std::sync::Arc::clone(m),
                    rx,
                    u_cfg,
                    u_metrics.clone(),
                )
            },
            StatsdSourceHandle::join,
        )?;
        g.fluent.reload(
            &next.fluent,
            |c, rx| spawn_fluent_source(c, std::sync::Arc::clone(s), std::sync::Arc::clone(m), rx),
            FluentSourceHandle::join,
        )?;
        g.splunk_s2s.reload(
            &next.splunk_s2s,
            |c, rx| {
                spawn_splunk_s2s_source(c, std::sync::Arc::clone(s), std::sync::Arc::clone(m), rx)
            },
            SplunkS2sSourceHandle::join,
        )?;
        g.netflow.reload(
            &next.netflow,
            |c, rx| spawn_netflow_source(c, std::sync::Arc::clone(s), std::sync::Arc::clone(m), rx),
            NetflowSourceHandle::join,
        )?;
        g.beats.reload(
            &next.beats,
            |c, rx| spawn_beats_source(c, std::sync::Arc::clone(s), std::sync::Arc::clone(m), rx),
            BeatsSourceHandle::join,
        )?;
        g.kafka.reload(
            &next.kafka,
            |c, rx| spawn_kafka_source(c, std::sync::Arc::clone(s), std::sync::Arc::clone(m), rx),
            KafkaSourceHandle::join,
        )?;
        g.kinesis.reload(
            &next.kinesis,
            |c, rx| spawn_kinesis_source(c, std::sync::Arc::clone(s), std::sync::Arc::clone(m), rx),
            KinesisSourceHandle::join,
        )?;
        g.pubsub.reload(
            &next.pubsub,
            |c, rx| spawn_pubsub_source(c, std::sync::Arc::clone(s), std::sync::Arc::clone(m), rx),
            PubSubSourceHandle::join,
        )?;
        g.event_hubs.reload(
            &next.event_hubs,
            |c, rx| {
                spawn_event_hubs_slot(c, std::sync::Arc::clone(s), std::sync::Arc::clone(m), rx)
            },
            KafkaSourceHandle::join,
        )?;
        g.nats.reload(
            &next.nats,
            |c, rx| spawn_nats_source(c, std::sync::Arc::clone(s), std::sync::Arc::clone(m), rx),
            NatsSourceHandle::join,
        )?;
        g.metrics_line.reload(
            &next.metrics_line,
            |c, rx| {
                spawn_metrics_line_source(c, std::sync::Arc::clone(s), std::sync::Arc::clone(m), rx)
            },
            MetricsLineSourceHandle::join,
        )?;
        g.gelf.reload(
            &next.gelf,
            |c, rx| spawn_gelf_source(c, std::sync::Arc::clone(s), std::sync::Arc::clone(m), rx),
            GelfSourceHandle::join,
        )?;
        g.snmp.reload(
            &next.snmp,
            |c, rx| {
                spawn_snmp_trap_source(c, std::sync::Arc::clone(s), std::sync::Arc::clone(m), rx)
            },
            SnmpTrapSourceHandle::join,
        )?;
        g.s3_sqs.reload(
            &next.s3_sqs,
            |c, rx| spawn_s3_sqs_source(c, std::sync::Arc::clone(s), std::sync::Arc::clone(m), rx),
            S3SqsSourceHandle::join,
        )?;
        g.files.reload(
            &next.files,
            |c, rx| {
                spawn_file_tail_source_with_direct(
                    c,
                    std::sync::Arc::clone(s),
                    std::sync::Arc::clone(m),
                    rx,
                    d_ctx.clone(),
                    self.files_turn.clone(),
                )
            },
            FileTailHandle::join,
        )?;
        g.evtx.reload(
            &next.evtx,
            |c, rx| spawn_evtx_source(c, std::sync::Arc::clone(s), std::sync::Arc::clone(m), rx),
            EvtxSourceHandle::join,
        )?;
        g.windows_events.reload(
            &next.windows_events,
            |c, rx| {
                spawn_windows_events_source(
                    c,
                    std::sync::Arc::clone(s),
                    std::sync::Arc::clone(m),
                    rx,
                )
            },
            WindowsEventsSourceHandle::join,
        )?;
        g.prometheus_scrape.reload(
            &next.prometheus_scrape,
            |c, rx| {
                Ok(spawn_prometheus_scrape_source(
                    c.clone(),
                    std::sync::Arc::clone(s),
                    std::sync::Arc::clone(&m.prometheus_scrape),
                    Some(std::sync::Arc::clone(m)),
                    k8s_cb.clone(),
                    rx,
                ))
            },
            |h| async move {
                let _ = h.await;
            },
        )?;
        g.host_metrics.reload(
            &next.host_metrics,
            |c, rx| {
                spawn_host_metrics_source(
                    c,
                    std::sync::Arc::clone(s),
                    std::sync::Arc::clone(&m.edge),
                    rx,
                )
            },
            HostMetricsHandle::join,
        )?;
        g.journald.reload(
            &next.journald,
            |c, rx| {
                spawn_journald_source(
                    c,
                    std::sync::Arc::clone(s),
                    std::sync::Arc::clone(&m.edge),
                    rx,
                )
            },
            JournaldSourceHandle::join,
        )?;
        g.k8s_events.reload(
            &next.k8s_events,
            |c, rx| {
                spawn_k8s_events_source(
                    c,
                    std::sync::Arc::clone(s),
                    std::sync::Arc::clone(&m.edge),
                    rx,
                )
            },
            K8sEventsSourceHandle::join,
        )?;
        g.cloudwatch_logs.reload(
            &next.cloudwatch_logs,
            |c, rx| {
                spawn_cloudwatch_logs_source(
                    c,
                    std::sync::Arc::clone(s),
                    std::sync::Arc::clone(&m.cloud_logs),
                    rx,
                )
            },
            CloudWatchLogsSourceHandle::join,
        )?;
        g.unix_socket.reload(
            &next.unix_socket,
            |c, rx| {
                spawn_unix_socket_source(
                    c,
                    std::sync::Arc::clone(s),
                    std::sync::Arc::clone(&m.cloud_logs),
                    rx,
                )
            },
            UnixSocketSourceHandle::join,
        )?;
        g.collectors.reload(
            &next.collectors,
            |c, rx| spawn_rest_collectors(c, s, m, &rx),
            CollectorsHandle::join,
        )?;
        for (name, more) in &next.more {
            let failed = |e: String| format!("sources.more.{name}: {e}");
            if let Some(now) = g.more.get(name) {
                now.swap(more).map_err(failed)?;
                continue;
            }
            let more = Self::spawn_with_direct(
                more,
                std::sync::Arc::new(NamedSink {
                    name: name.clone(),
                    sink: std::sync::Arc::clone(s),
                }),
                m.named(name),
                u_cfg,
                u_metrics.clone(),
                k8s_cb.clone(),
                named_context(d_ctx.as_ref(), name),
            );
            let more = more.map_err(|e| failed(e.to_string()))?;
            g.more.insert(name.clone(), more);
        }
        let (kept, gone) = std::mem::take(&mut g.more)
            .into_iter()
            .partition(|(name, _)| next.more.contains_key(name));
        g.more = kept;
        for (_, old) in gone {
            tokio::spawn(async move { old.shutdown().await });
        }
        Ok(g.recompute_addrs())
    }

    /// Gracefully signal and await shutdown of every live source handle.
    #[allow(clippy::too_many_lines)]
    pub async fn shutdown(&self) {
        let more = {
            let mut g = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            std::mem::take(&mut g.more)
        };
        let handles = {
            let mut g = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            (
                g.syslog.take_stop(),
                g.http.take_stop(),
                g.statsd.take_stop(),
                g.fluent.take_stop(),
                g.splunk_s2s.take_stop(),
                g.netflow.take_stop(),
                g.beats.take_stop(),
                g.kafka.take_stop(),
                g.kinesis.take_stop(),
                g.pubsub.take_stop(),
                g.event_hubs.take_stop(),
                g.nats.take_stop(),
                g.metrics_line.take_stop(),
                g.gelf.take_stop(),
                g.snmp.take_stop(),
                g.s3_sqs.take_stop(),
                g.files.take_stop(),
                g.evtx.take_stop(),
                g.windows_events.take_stop(),
                g.prometheus_scrape.take_stop(),
                g.host_metrics.take_stop(),
                g.journald.take_stop(),
                g.k8s_events.take_stop(),
                g.cloudwatch_logs.take_stop(),
                g.unix_socket.take_stop(),
                g.collectors.take_stop(),
            )
        };
        if let Some(h) = handles.0 {
            h.join().await;
        }
        if let Some(h) = handles.1 {
            h.join().await;
        }
        if let Some(h) = handles.2 {
            h.join().await;
        }
        if let Some(h) = handles.3 {
            h.join().await;
        }
        if let Some(h) = handles.4 {
            h.join().await;
        }
        if let Some(h) = handles.5 {
            h.join().await;
        }
        if let Some(h) = handles.6 {
            h.join().await;
        }
        if let Some(h) = handles.7 {
            h.join().await;
        }
        if let Some(h) = handles.8 {
            h.join().await;
        }
        if let Some(h) = handles.9 {
            h.join().await;
        }
        if let Some(h) = handles.10 {
            h.join().await;
        }
        if let Some(h) = handles.11 {
            h.join().await;
        }
        if let Some(h) = handles.12 {
            h.join().await;
        }
        if let Some(h) = handles.13 {
            h.join().await;
        }
        if let Some(h) = handles.14 {
            h.join().await;
        }
        if let Some(h) = handles.15 {
            h.join().await;
        }
        if let Some(h) = handles.16 {
            h.join().await;
        }
        if let Some(h) = handles.17 {
            h.join().await;
        }
        if let Some(h) = handles.18 {
            h.join().await;
        }
        if let Some(h) = handles.19 {
            let _ = h.await;
        }
        if let Some(h) = handles.20 {
            h.join().await;
        }
        if let Some(h) = handles.21 {
            h.join().await;
        }
        if let Some(h) = handles.22 {
            h.join().await;
        }
        if let Some(h) = handles.23 {
            h.join().await;
        }
        if let Some(h) = handles.24 {
            h.join().await;
        }
        if let Some(h) = handles.25 {
            h.join().await;
        }
        for more in more.values() {
            Box::pin(more.shutdown()).await;
        }
    }
}

/// Sink abstraction connecting any source listener/puller to Hallow's live ingestion routers.
pub trait SourceSink: Send + Sync + 'static {
    /// Enqueue a pre-encoded OTLP `ExportLogsServiceRequest` wire batch (`false` on backpressure).
    fn send_logs(&self, otlp_payload: Bytes) -> bool;
    /// Enqueue a pre-encoded OTLP `ExportMetricsServiceRequest` wire batch (`false` on backpressure).
    fn send_metrics(&self, otlp_payload: Bytes) -> bool;
    /// The same from a source that cannot send it again, so everybody with room for it gets it.
    /// `false` when nobody has.
    fn send_metrics_once(&self, otlp_payload: Bytes) -> bool {
        self.send_metrics(otlp_payload)
    }
}

/// Lock-free Prometheus counters shared across all non-OTLP telemetry sources.
#[derive(Debug, Default)]
pub struct SourceMetrics {
    pub syslog_events: AtomicU64,
    pub syslog_cut: AtomicU64,
    pub splunk_hec_events: AtomicU64,
    pub datadog_logs: AtomicU64,
    pub datadog_series: AtomicU64,
    pub elastic_bulk_events: AtomicU64,
    pub loki_events: AtomicU64,
    pub webhook_events: AtomicU64,
    pub prom_rw_samples: AtomicU64,
    pub statsd_metrics: AtomicU64,
    pub fluent_events: AtomicU64,
    pub splunk_s2s_events: AtomicU64,
    pub netflow_records: AtomicU64,
    pub kafka_records: AtomicU64,
    pub beats_events: AtomicU64,
    pub kinesis_records: AtomicU64,
    pub pubsub_messages: AtomicU64,
    pub nats_messages: AtomicU64,
    pub influx_graphite_samples: AtomicU64,
    pub gelf_events: AtomicU64,
    pub snmp_traps: AtomicU64,
    pub wef_events: AtomicU64,
    pub windows_events: AtomicU64,
    pub s3_sqs_events: AtomicU64,
    pub file_lines: AtomicU64,
    pub collector_events: AtomicU64,
    pub rejected_auth: AtomicU64,
    pub rejected_bad_payload: AtomicU64,
    pub backpressure_drops: AtomicU64,
    pub backpressure_dropped_events: AtomicU64,
    pub prometheus_scrape: std::sync::Arc<PrometheusScrapeMetrics>,
    pub edge: std::sync::Arc<EdgeSourcesMetrics>,
    pub cloud_logs: std::sync::Arc<CloudLogsSourceMetrics>,
    /// The same for each name under `[sources.more]`.
    pub more: std::sync::Mutex<BTreeMap<String, std::sync::Arc<SourceMetrics>>>,
}

static SOURCE_DROP_LOG: crate::obslog::RateLimitedLog = crate::obslog::RateLimitedLog::new();
static SOURCE_CUT_LOG: crate::obslog::RateLimitedLog = crate::obslog::RateLimitedLog::new();

/// How long the batches of a stream source may still wait for room after a shutdown began.
/// How long an API may take to answer. SQS and Pub/Sub wait for new messages themselves, up to 90 s.
pub(crate) const API_TIMEOUT: Duration = Duration::from_secs(100);
pub(crate) const TCP_SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_millis(250);

/// The shutdown signal of one connection. Its batches share one [`TCP_SHUTDOWN_DRAIN_TIMEOUT`], so
/// that many waiting batches do not delay the shutdown more than one.
pub(crate) struct StreamStop {
    signal: watch::Receiver<bool>,
    deadline: Option<tokio::time::Instant>,
}

impl StreamStop {
    pub(crate) fn new(signal: &watch::Receiver<bool>) -> Self {
        Self {
            signal: signal.clone(),
            deadline: None,
        }
    }

    /// Repeat `send` until it succeeds. Returns false when the time after a shutdown is used up.
    pub(super) async fn retry(&mut self, send: impl Fn() -> bool) -> bool {
        if send() {
            return true;
        }
        while !*self.signal.borrow() {
            tokio::select! {
                biased;
                _ = self.signal.changed() => {}
                () = tokio::time::sleep(Duration::from_millis(2)) => {}
            }
            if send() {
                return true;
            }
        }
        let deadline = *self
            .deadline
            .get_or_insert_with(|| tokio::time::Instant::now() + TCP_SHUTDOWN_DRAIN_TIMEOUT);
        while !send() {
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        true
    }
}

/// Deliver an OTLP log batch from a stream/TCP source without dropping while running.
///
/// Until a shutdown begins, this pauses the caller (halting socket reads so TCP flow control pushes
/// back on the sender) until `sink.send_logs` succeeds. After that it waits as long as [`StreamStop`]
/// allows; if still undelivered, exact lost events are recorded and logged.
pub(crate) async fn send_logs_blocking_until_shutdown(
    payload: Bytes,
    count: usize,
    source: &str,
    sink: &Arc<dyn SourceSink>,
    metrics: &Arc<SourceMetrics>,
    counter: &AtomicU64,
    stop: &mut StreamStop,
) -> bool {
    let added = u64::try_from(count).unwrap_or(u64::MAX);
    let sent = stop.retry(|| sink.send_logs(payload.clone())).await;
    if sent {
        counter.fetch_add(added, Ordering::Relaxed);
    } else {
        metrics.record_backpressure_drop(source, added, "shutdown_timeout");
    }
    sent
}

/// Count the logs and hand the batches to their destinations. Those that find no room within
/// [`TCP_SHUTDOWN_DRAIN_TIMEOUT`] after a shutdown began stay in `ready`.
pub(crate) async fn hand_over_direct_batches(
    ready: &mut Vec<crate::direct_path::ReadyDirectBatch>,
    logs: crate::direct_path::LogCounts,
    state: &crate::direct_path::DirectLogState,
    metrics: &crate::server::RuntimeMetrics,
    shutdown_rx: &watch::Receiver<bool>,
) {
    metrics.count_direct_logs(logs);
    metrics
        .requests_accepted
        .fetch_add(ready.len() as u64, Ordering::Relaxed);
    let mut shutdown_rx = shutdown_rx.clone();
    let give_up = async {
        let _ = shutdown_rx.wait_for(|stopping| *stopping).await;
        tokio::time::sleep(TCP_SHUTDOWN_DRAIN_TIMEOUT).await;
    };
    tokio::pin!(give_up);
    state.sort_batches(ready);
    let mut sent = 0;
    for item in ready.iter() {
        tokio::select! {
            biased;
            _ = state.deliver(item.clone()) => sent += 1,
            () = &mut give_up => break,
        }
    }
    ready.drain(..sent);
}

/// Keep batches that were not handed over, see [`DirectLogState::persist`].
///
/// [`DirectLogState::persist`]: crate::direct_path::DirectLogState::persist
pub(crate) async fn persist_direct_batches(
    ready: &mut Vec<crate::direct_path::ReadyDirectBatch>,
    state: &crate::direct_path::DirectLogState,
) {
    for item in ready.drain(..) {
        state.persist(item).await;
    }
}

/// Deliver an OTLP metrics batch from a stream/TCP source without dropping while running.
///
/// Pauses socket reads while running until `sink.send_metrics` succeeds, and performs a
/// bounded drain on shutdown before counting and logging any lost samples.
pub(crate) async fn send_metrics_blocking_until_shutdown(
    payload: Bytes,
    count: usize,
    source: &str,
    sink: &Arc<dyn SourceSink>,
    metrics: &Arc<SourceMetrics>,
    counter: &AtomicU64,
    stop: &mut StreamStop,
) -> bool {
    let added = u64::try_from(count).unwrap_or(u64::MAX);
    let sent = stop.retry(|| sink.send_metrics(payload.clone())).await;
    if sent || sink.send_metrics_once(payload) {
        counter.fetch_add(added, Ordering::Relaxed);
    } else {
        metrics.record_backpressure_drop(source, added, "shutdown_timeout");
    }
    sent
}

impl SourceMetrics {
    /// Record a source-side drop (such as UDP datagrams that cannot apply transport backpressure,
    /// HTTP 429/503 rejections, or bounded shutdown drain timeouts) in both batch and event
    /// counters and emit a rate-limited error log.
    pub fn record_backpressure_drop(&self, source: &str, events: u64, reason: &str) {
        let ev = events.max(1);
        self.backpressure_drops.fetch_add(1, Ordering::Relaxed);
        let prev = self
            .backpressure_dropped_events
            .fetch_add(ev, Ordering::Relaxed);
        let total = prev.saturating_add(ev);
        let ev_s = ev.to_string();
        let total_s = total.to_string();
        SOURCE_DROP_LOG.emit(
            crate::config::LogLevel::Error,
            "source_events_dropped",
            &[
                ("source", source),
                ("dropped_events", &ev_s),
                ("total_dropped_events", &total_s),
                ("reason", reason),
            ],
        );
    }

    /// Count and report messages that were longer than the source allows, so that their end is lost.
    pub(crate) fn record_cut(&self, source: &str, messages: u64) {
        if messages == 0 {
            return;
        }
        let total = messages + self.syslog_cut.fetch_add(messages, Ordering::Relaxed);
        SOURCE_CUT_LOG.emit(
            crate::config::LogLevel::Warn,
            "source_messages_cut",
            &[
                ("source", source),
                ("total_messages_cut", &total.to_string()),
            ],
        );
    }

    /// Append Prometheus exposition lines for all source connectors.
    #[allow(clippy::too_many_lines)]
    pub fn render_prometheus(&self, out: &mut String) {
        let items: [(&str, &AtomicU64); 30] = [
            (
                "hallow_source_events_total{source=\"syslog\"}",
                &self.syslog_events,
            ),
            (
                "hallow_source_messages_cut_total{source=\"syslog\"}",
                &self.syslog_cut,
            ),
            (
                "hallow_source_events_total{source=\"splunk_hec\"}",
                &self.splunk_hec_events,
            ),
            (
                "hallow_source_events_total{source=\"datadog_logs\"}",
                &self.datadog_logs,
            ),
            (
                "hallow_source_events_total{source=\"datadog_series\"}",
                &self.datadog_series,
            ),
            (
                "hallow_source_events_total{source=\"elastic_bulk\"}",
                &self.elastic_bulk_events,
            ),
            (
                "hallow_source_events_total{source=\"loki\"}",
                &self.loki_events,
            ),
            (
                "hallow_source_events_total{source=\"webhook\"}",
                &self.webhook_events,
            ),
            (
                "hallow_source_events_total{source=\"prom_rw\"}",
                &self.prom_rw_samples,
            ),
            (
                "hallow_source_events_total{source=\"statsd\"}",
                &self.statsd_metrics,
            ),
            (
                "hallow_source_events_total{source=\"fluent\"}",
                &self.fluent_events,
            ),
            (
                "hallow_source_events_total{source=\"splunk_s2s\"}",
                &self.splunk_s2s_events,
            ),
            (
                "hallow_source_events_total{source=\"netflow\"}",
                &self.netflow_records,
            ),
            (
                "hallow_source_events_total{source=\"kafka\"}",
                &self.kafka_records,
            ),
            (
                "hallow_source_events_total{source=\"beats\"}",
                &self.beats_events,
            ),
            (
                "hallow_source_events_total{source=\"kinesis\"}",
                &self.kinesis_records,
            ),
            (
                "hallow_source_events_total{source=\"pubsub\"}",
                &self.pubsub_messages,
            ),
            (
                "hallow_source_events_total{source=\"nats\"}",
                &self.nats_messages,
            ),
            (
                "hallow_source_events_total{source=\"influx_graphite\"}",
                &self.influx_graphite_samples,
            ),
            (
                "hallow_source_events_total{source=\"gelf\"}",
                &self.gelf_events,
            ),
            (
                "hallow_source_events_total{source=\"snmp\"}",
                &self.snmp_traps,
            ),
            (
                "hallow_source_events_total{source=\"wef\"}",
                &self.wef_events,
            ),
            (
                "hallow_source_events_total{source=\"windows_events\"}",
                &self.windows_events,
            ),
            (
                "hallow_source_events_total{source=\"s3_sqs\"}",
                &self.s3_sqs_events,
            ),
            (
                "hallow_source_events_total{source=\"files\"}",
                &self.file_lines,
            ),
            (
                "hallow_source_events_total{source=\"collectors\"}",
                &self.collector_events,
            ),
            (
                "hallow_source_rejected_total{reason=\"auth\"}",
                &self.rejected_auth,
            ),
            (
                "hallow_source_rejected_total{reason=\"bad_payload\"}",
                &self.rejected_bad_payload,
            ),
            (
                "hallow_source_backpressure_drops_total",
                &self.backpressure_drops,
            ),
            (
                "hallow_source_backpressure_dropped_events_total",
                &self.backpressure_dropped_events,
            ),
        ];
        for (name, atom) in items {
            let _ = writeln!(out, "{name} {}", atom.load(Ordering::Relaxed));
        }
        self.prometheus_scrape.render_prometheus(out);
        self.edge.render_prometheus(out);
        self.cloud_logs.render_prometheus(out);
        let more = self.more.lock();
        let more = more.unwrap_or_else(std::sync::PoisonError::into_inner);
        for (name, metrics) in &*more {
            let mut lines = String::new();
            metrics.render_prometheus(&mut lines);
            // (those of other kinds stay at 0)
            for line in lines.lines().filter(|line| !line.starts_with('#')) {
                let Some((series, value)) = line.rsplit_once(' ').filter(|(_, v)| *v != "0") else {
                    continue;
                };
                let _ = match series.strip_suffix('}') {
                    Some(series) => writeln!(out, "{series},name=\"{name}\"}} {value}"),
                    None => writeln!(out, "{series}{{name=\"{name}\"}} {value}"),
                };
            }
        }
    }

    /// The counters of the sources with this name. They go on when it comes back.
    fn named(&self, name: &str) -> std::sync::Arc<Self> {
        let more = self.more.lock();
        let mut more = more.unwrap_or_else(std::sync::PoisonError::into_inner);
        std::sync::Arc::clone(more.entry(name.to_owned()).or_default())
    }
}

/// Adds the name of the source to what it sends.
struct NamedSink {
    name: String,
    sink: std::sync::Arc<dyn SourceSink>,
}

impl SourceSink for NamedSink {
    fn send_logs(&self, logs: Bytes) -> bool {
        self.sink.send_logs(with_source_name(&logs, &self.name))
    }

    fn send_metrics(&self, metrics: Bytes) -> bool {
        self.sink
            .send_metrics(with_source_name(&metrics, &self.name))
    }

    fn send_metrics_once(&self, metrics: Bytes) -> bool {
        self.sink
            .send_metrics_once(with_source_name(&metrics, &self.name))
    }
}

/// Put `name` after the kind in each scope of a batch: `hallow.source.syslog.dmz`. Logs and metrics
/// have their scopes in the same place. What cannot be read stays as it is.
fn with_source_name(batch: &Bytes, name: &str) -> Bytes {
    type Change<'a> = &'a mut dyn FnMut(&[u8], &mut Vec<u8>) -> Option<()>;
    fn each(raw: &[u8], wanted: u32, out: &mut Vec<u8>, change: Change<'_>) -> Option<()> {
        let mut pos = 0;
        while pos < raw.len() {
            let start = pos;
            let (field, kind) = crate::wire::read_tag(raw, &mut pos).ok()?;
            if field == wanted && kind == 2 {
                let part = crate::wire::read_len_delimited(raw, &mut pos).ok()?;
                let mut changed = Vec::with_capacity(part.len() + 80);
                change(part, &mut changed)?;
                append_len_field(field, &changed, out);
            } else {
                crate::wire::skip_field(raw, &mut pos, kind).ok()?;
                out.extend_from_slice(&raw[start..pos]);
            }
        }
        Some(())
    }
    let mut out = Vec::with_capacity(batch.len() + 128);
    let done = each(batch, 1, &mut out, &mut |resource, out| {
        each(resource, 2, out, &mut |logs, out| {
            each(logs, 1, out, &mut |scope, out| {
                each(scope, 1, out, &mut |kind, out| {
                    out.extend_from_slice(kind);
                    if kind.starts_with(b"hallow.source.") {
                        out.push(b'.');
                        out.extend_from_slice(name.as_bytes());
                    }
                    Some(())
                })
            })
        })
    });
    done.map_or_else(|| batch.clone(), |()| Bytes::from(out))
}

// ============================================================================
// Shared Compact OTLP Log & Metric Wire Encoders (Zero External Protobuf Deps)
// ============================================================================

/// A batch of logs goes on when it has this many bytes, however few logs these are.
pub(crate) const MAX_BATCH_BYTES: usize = 1024 * 1024;
/// An encoder keeps buffers up to this size for the next batch.
const KEPT_BATCH_BYTES: usize = 256 * 1024;

/// Reusable compact OTLP `ExportLogsServiceRequest` encoder grouping consecutive records
/// by `service.name` into a single `ResourceLogs -> ScopeLogs` envelope.
#[derive(Debug)]
pub struct OtlpLogBatchEncoder {
    scope_name: &'static str,
    cur_service: Vec<u8>,
    cur_records: Vec<u8>,
    has_group: bool,
    out: Vec<u8>,
    rec_buf: Vec<u8>,
    resource: Vec<u8>,
    head: Vec<u8>,
    tmp_any: Vec<u8>,
    tmp_kv: Vec<u8>,
    count: usize,
}

/// Where a log came from, by the scope that each source gives its logs: `syslog`, `files`, `kafka`.
/// It is `otlp` for one that came with the scope of an application.
pub(crate) fn source_of(raw_scope: &[u8]) -> &[u8] {
    split_source(full_source_of(raw_scope)).0
}

/// The kind of a source, and its name if it has one.
pub(crate) fn split_source(source: &[u8]) -> (&[u8], Option<&[u8]>) {
    match memchr::memchr(b'.', source) {
        Some(at) => (&source[..at], Some(&source[at + 1..])),
        None => (source, None),
    }
}

/// [`source_of`] with the name after it when it has one: `syslog.dmz`.
pub(crate) fn full_source_of(raw_scope: &[u8]) -> &[u8] {
    let name = match raw_scope {
        [0x0a, len, rest @ ..] => rest.get(..usize::from(*len)),
        _ => None,
    };
    name.and_then(|name| name.strip_prefix(b"hallow.source."))
        .unwrap_or(b"otlp")
}

impl OtlpLogBatchEncoder {
    /// Create a new reusable OTLP log batch encoder tagged with `scope_name`.
    pub fn new(scope_name: &'static str) -> Self {
        Self {
            scope_name,
            cur_service: Vec::with_capacity(64),
            cur_records: Vec::with_capacity(16 * 1024),
            has_group: false,
            out: Vec::with_capacity(16 * 1024),
            rec_buf: Vec::with_capacity(1024),
            resource: Vec::with_capacity(64),
            head: Vec::with_capacity(128),
            tmp_any: Vec::with_capacity(256),
            tmp_kv: Vec::with_capacity(256),
            count: 0,
        }
    }

    /// Number of encoded log records currently buffered.
    #[inline]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Returns `true` when no log records are buffered.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Append one log record with optional string attributes.
    pub fn push_record(
        &mut self,
        service: &[u8],
        timestamp_ns: u64,
        severity_number: u8,
        severity_text: &[u8],
        body: &[u8],
        attrs: &[(&[u8], &[u8])],
    ) {
        let rec = DirectLogRecord {
            timestamp_ns,
            severity_number,
            severity_text,
            service_name: service,
            body,
        };
        let fields = LogFields {
            list: attrs,
            ..Default::default()
        };
        self.push_direct(&rec, &fields);
    }

    /// Append a log with the `list` and the attributes in the `record` of its `fields`.
    pub(crate) fn push_direct(&mut self, rec: &DirectLogRecord<'_>, fields: &LogFields<'_>) {
        let &DirectLogRecord {
            timestamp_ns,
            severity_number,
            severity_text,
            service_name: service,
            body,
        } = rec;
        let svc = if service.is_empty() {
            b"unknown".as_slice()
        } else {
            service
        };
        if !self.has_group || self.cur_service.as_slice() != svc {
            self.flush_group();
            self.cur_service.clear();
            self.cur_service.extend_from_slice(svc);
            self.has_group = true;
        }

        let ts = if timestamp_ns == 0 {
            unix_now_ns()
        } else {
            timestamp_ns
        };
        self.rec_buf.clear();
        encode_varint((1u64 << 3) | u64::from(WIRE_I64), &mut self.rec_buf);
        self.rec_buf.extend_from_slice(&ts.to_le_bytes());
        encode_varint((2u64 << 3) | u64::from(WIRE_VARINT), &mut self.rec_buf);
        encode_varint(u64::from(severity_number), &mut self.rec_buf);
        if !severity_text.is_empty() {
            append_len_field(3, severity_text, &mut self.rec_buf);
        }
        self.tmp_any.clear();
        append_len_field(1, body, &mut self.tmp_any);
        append_len_field(5, &self.tmp_any, &mut self.rec_buf);
        for &(k, v) in fields.list {
            if !k.is_empty() {
                append_kv_str_buf(
                    6,
                    k,
                    v,
                    &mut self.tmp_any,
                    &mut self.tmp_kv,
                    &mut self.rec_buf,
                );
            }
        }
        self.rec_buf.extend_from_slice(fields.record);
        encode_varint((11u64 << 3) | u64::from(WIRE_I64), &mut self.rec_buf);
        self.rec_buf.extend_from_slice(&ts.to_le_bytes());

        append_len_field(2, &self.rec_buf, &mut self.cur_records);
        self.count += 1;
    }

    /// Whether the batch has `max_records` logs or is large enough without them.
    #[inline]
    pub(crate) fn is_full(&self, max_records: usize) -> bool {
        self.count >= max_records || self.out.len() + self.cur_records.len() >= stream_batch_bytes()
    }

    /// Append the logs of one service to `out`.
    fn flush_group(&mut self) {
        let records = std::mem::take(&mut self.cur_records);
        if self.has_group && !records.is_empty() {
            self.tmp_any.clear();
            append_len_field(1, self.scope_name.as_bytes(), &mut self.tmp_any);
            self.tmp_kv.clear();
            append_len_field(1, &self.tmp_any, &mut self.tmp_kv);
            let scope_len = self.tmp_kv.len() + records.len();

            self.resource.clear();
            append_kv_str_buf(
                1,
                b"service.name",
                &self.cur_service,
                &mut self.rec_buf,
                &mut self.head,
                &mut self.resource,
            );
            self.head.clear();
            append_len_field(1, &self.resource, &mut self.head);
            encode_varint((2u64 << 3) | u64::from(WIRE_LEN), &mut self.head);
            encode_varint(scope_len as u64, &mut self.head);

            self.out.reserve(self.head.len() + scope_len + 16);
            encode_varint((1u64 << 3) | u64::from(WIRE_LEN), &mut self.out);
            encode_varint((self.head.len() + scope_len) as u64, &mut self.out);
            self.out.extend_from_slice(&self.head);
            self.out.extend_from_slice(&self.tmp_kv);
            self.out.extend_from_slice(&records);
        }
        self.has_group = false;
        self.cur_records = records;
        self.cur_records.clear();
    }

    /// Finalize exact-sized OTLP wire `Bytes` and reset encoder buffers for reuse.
    pub fn finish(&mut self) -> Option<(Bytes, usize)> {
        if self.count == 0 {
            return None;
        }
        self.flush_group();
        let n = self.count;
        self.count = 0;
        let bytes = Bytes::copy_from_slice(&self.out);
        for buf in [&mut self.out, &mut self.cur_records, &mut self.rec_buf] {
            buf.clear();
            // Thousands of connections have an encoder each.
            if buf.capacity() > KEPT_BATCH_BYTES {
                *buf = Vec::new();
            }
        }
        Some((bytes, n))
    }
}

/// What a number of a metric is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum NumberKind {
    Gauge,
    /// How much a counter changed since the number before.
    Change {
        only_rises: bool,
    },
    /// All that a counter has counted since its start.
    Total {
        only_rises: bool,
    },
}

/// Reusable OTLP `ExportMetricsServiceRequest` encoder for Prometheus Remote Write,
/// `StatsD`, and Datadog series sources.
#[derive(Debug)]
pub struct OtlpMetricBatchEncoder {
    scope_name: &'static str,
    service: Vec<u8>,
    metrics_buf: Vec<u8>,
    tmp_dp: Vec<u8>,
    tmp_any: Vec<u8>,
    tmp_kv: Vec<u8>,
    count: usize,
}

impl OtlpMetricBatchEncoder {
    /// Create a new OTLP metrics wire encoder.
    pub fn new(scope_name: &'static str, service: &[u8]) -> Self {
        Self {
            scope_name,
            service: service.to_vec(),
            metrics_buf: Vec::with_capacity(8 * 1024),
            tmp_dp: Vec::with_capacity(256),
            tmp_any: Vec::with_capacity(128),
            tmp_kv: Vec::with_capacity(128),
            count: 0,
        }
    }

    /// Number of metric datapoints currently encoded.
    #[inline]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Returns `true` if no datapoints are buffered.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Push one double-valued Gauge or Monotonic Sum datapoint.
    pub fn push_gauge_or_sum(
        &mut self,
        name: &[u8],
        is_sum: bool,
        timestamp_ns: u64,
        value: f64,
        labels: &[(&[u8], &[u8])],
    ) {
        let kind = if is_sum {
            NumberKind::Change { only_rises: true }
        } else {
            NumberKind::Gauge
        };
        self.push_number(name, kind, [0, timestamp_ns], value, labels);
    }

    /// Add one number of a metric, from the time it starts to the time it is for. 0 is no start, or now.
    pub(crate) fn push_number(
        &mut self,
        name: &[u8],
        kind: NumberKind,
        [start_ns, timestamp_ns]: [u64; 2],
        value: f64,
        labels: &[(&[u8], &[u8])],
    ) {
        let ts = if timestamp_ns == 0 {
            unix_now_ns()
        } else {
            timestamp_ns
        };
        self.tmp_dp.clear();
        for &(k, v) in labels {
            if !k.is_empty() {
                append_kv_str_buf(
                    7,
                    k,
                    v,
                    &mut self.tmp_any,
                    &mut self.tmp_kv,
                    &mut self.tmp_dp,
                );
            }
        }
        if start_ns > 0 {
            encode_varint((2u64 << 3) | u64::from(WIRE_I64), &mut self.tmp_dp);
            self.tmp_dp.extend_from_slice(&start_ns.to_le_bytes());
        }
        encode_varint((3u64 << 3) | u64::from(WIRE_I64), &mut self.tmp_dp);
        self.tmp_dp.extend_from_slice(&ts.to_le_bytes());
        // field 4: as_double (fixed64)
        encode_varint((4u64 << 3) | u64::from(WIRE_I64), &mut self.tmp_dp);
        self.tmp_dp.extend_from_slice(&value.to_le_bytes());

        let mut metric_msg = Vec::with_capacity(name.len() + self.tmp_dp.len() + 32);
        append_len_field(1, name, &mut metric_msg);
        let counter = match kind {
            NumberKind::Gauge => None,
            NumberKind::Change { only_rises } => Some((1, only_rises)),
            NumberKind::Total { only_rises } => Some((2, only_rises)),
        };
        if let Some((temporality, only_rises)) = counter {
            let mut sum_msg = Vec::with_capacity(self.tmp_dp.len() + 16);
            append_len_field(1, &self.tmp_dp, &mut sum_msg);
            encode_varint((2u64 << 3) | u64::from(WIRE_VARINT), &mut sum_msg);
            encode_varint(temporality, &mut sum_msg);
            if only_rises {
                encode_varint((3u64 << 3) | u64::from(WIRE_VARINT), &mut sum_msg);
                encode_varint(1, &mut sum_msg);
            }
            append_len_field(7, &sum_msg, &mut metric_msg);
        } else {
            let mut gauge_msg = Vec::with_capacity(self.tmp_dp.len() + 8);
            append_len_field(1, &self.tmp_dp, &mut gauge_msg);
            append_len_field(5, &gauge_msg, &mut metric_msg);
        }
        append_len_field(2, &metric_msg, &mut self.metrics_buf);
        self.count += 1;
    }

    /// Finalize exact-sized `ExportMetricsServiceRequest` protobuf bytes.
    pub fn finish(&mut self) -> Option<(Bytes, usize)> {
        if self.count == 0 {
            return None;
        }
        let n = self.count;
        self.count = 0;

        let mut scope = Vec::with_capacity(32);
        append_len_field(1, self.scope_name.as_bytes(), &mut scope);
        let mut sm = Vec::with_capacity(self.metrics_buf.len() + scope.len() + 16);
        append_len_field(1, &scope, &mut sm);
        sm.extend_from_slice(&self.metrics_buf);
        self.metrics_buf.clear();

        let mut resource = Vec::with_capacity(64);
        append_kv_str_buf(
            1,
            b"service.name",
            &self.service,
            &mut self.tmp_any,
            &mut self.tmp_kv,
            &mut resource,
        );
        let mut rm = Vec::with_capacity(sm.len() + resource.len() + 16);
        append_len_field(1, &resource, &mut rm);
        append_len_field(2, &sm, &mut rm);

        let mut req = Vec::with_capacity(rm.len() + 8);
        append_len_field(1, &rm, &mut req);
        Some((Bytes::from(req), n))
    }
}

fn append_kv_str_buf(
    field_num: u32,
    key: &[u8],
    val: &[u8],
    tmp_any: &mut Vec<u8>,
    tmp_kv: &mut Vec<u8>,
    out: &mut Vec<u8>,
) {
    tmp_any.clear();
    append_len_field(1, val, tmp_any);
    tmp_kv.clear();
    append_len_field(1, key, tmp_kv);
    append_len_field(2, tmp_any, tmp_kv);
    append_len_field(field_num, tmp_kv, out);
}

// ============================================================================
// Shared Network, Compression, Auth & Lightweight JSON Helpers
// ============================================================================

/// Current wall-clock timestamp in Unix nanoseconds.
#[inline]
pub fn unix_now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

/// Resolve a secret string preferring environment variable `env_name` over literal fallback.
pub fn resolve_secret(env_name: &str, literal: &str) -> Option<String> {
    let env_k = env_name.trim();
    if !env_k.is_empty()
        && let Ok(val) = std::env::var(env_k)
        && !val.trim().is_empty()
    {
        return Some(val);
    }
    let lit = literal.trim();
    if lit.is_empty() {
        None
    } else {
        Some(lit.to_owned())
    }
}

/// Constant-time byte comparison for HTTP token / API-key verification.
#[inline]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Bounded HTTP request decompression (`identity`, `gzip`, `zstd`) preventing zip-bomb OOMs.
///
/// # Errors
/// Returns an error string on unknown encoding, corrupt stream, or exceeded `max_bytes`.
pub fn decompress_http_body(
    encoding: &str,
    raw: &[u8],
    max_bytes: usize,
) -> Result<Vec<u8>, &'static str> {
    if encoding.is_empty() || encoding.eq_ignore_ascii_case("identity") {
        if raw.len() > max_bytes {
            return Err("payload exceeds max size");
        }
        return Ok(raw.to_vec());
    }
    if encoding.eq_ignore_ascii_case("gzip") {
        // (a gzip body may have several parts)
        let mut dec = MultiGzDecoder::new(raw);
        let mut out = Vec::with_capacity((raw.len().saturating_mul(3)).min(max_bytes));
        let mut limited = dec.by_ref().take((max_bytes as u64).saturating_add(1));
        limited
            .read_to_end(&mut out)
            .map_err(|_| "invalid gzip payload")?;
        if out.len() > max_bytes {
            return Err("decompressed gzip payload exceeds limit");
        }
        return Ok(out);
    }
    if encoding.eq_ignore_ascii_case("zstd") {
        let mut dec = zstd::stream::read::Decoder::new(raw).map_err(|_| "invalid zstd payload")?;
        let mut out = Vec::with_capacity((raw.len().saturating_mul(3)).min(max_bytes));
        let mut limited = dec.by_ref().take((max_bytes as u64).saturating_add(1));
        limited
            .read_to_end(&mut out)
            .map_err(|_| "invalid zstd payload")?;
        if out.len() > max_bytes {
            return Err("decompressed zstd payload exceeds limit");
        }
        return Ok(out);
    }
    Err("unsupported Content-Encoding")
}

/// What the batches that connections collect may take together.
const ALL_STREAM_BATCH_BYTES: u64 = 64 * 1024 * 1024;
const MIN_STREAM_BATCH_BYTES: usize = 64 * 1024;
static OPEN_STREAMS: AtomicUsize = AtomicUsize::new(0);
static STREAM_BATCH_BYTES: AtomicUsize = AtomicUsize::new(MAX_BATCH_BYTES);

/// How large a batch one connection may collect: less when many are open.
#[inline]
pub(crate) fn stream_batch_bytes() -> usize {
    STREAM_BATCH_BYTES.load(Ordering::Relaxed)
}

/// Counts an open connection for [`stream_batch_bytes`].
pub(crate) struct OpenStream;

impl OpenStream {
    pub(crate) fn new() -> Self {
        Self::share(OPEN_STREAMS.fetch_add(1, Ordering::Relaxed) + 1);
        Self
    }

    fn share(streams: usize) {
        let bytes = Self::share_of(streams, crate::doctor::memory_limit());
        STREAM_BATCH_BYTES.store(bytes, Ordering::Relaxed);
    }

    fn share_of(streams: usize, memory_limit: Option<u64>) -> usize {
        let limit = memory_limit.map_or(u64::MAX, |limit| limit / 8);
        let all = usize::try_from(limit.min(ALL_STREAM_BATCH_BYTES)).unwrap_or(usize::MAX);
        (all / streams.max(1)).clamp(MIN_STREAM_BATCH_BYTES, MAX_BATCH_BYTES)
    }
}

impl Drop for OpenStream {
    fn drop(&mut self) {
        Self::share(OPEN_STREAMS.fetch_sub(1, Ordering::Relaxed) - 1);
    }
}

const MIN_NETWORK_BUFFER_BYTES: u64 = 64 * 1024;

/// Linux counts the network buffers as memory of the program. While a destination is down, that of
/// every connection fills up to 6 MB, and a program with a memory limit is killed for that. Give
/// the connections of such a program smaller ones.
///
/// Connections to machines that are gone without a word end after about two minutes.
pub(crate) fn prepare_listener(listener: &Socket) {
    let alive = TcpKeepalive::new().with_time(Duration::from_mins(1));
    let _ = listener.set_tcp_keepalive(&alive.with_interval(Duration::from_secs(10)));
    if let Some(limit) = crate::doctor::small_memory_limit() {
        let size = usize::try_from((limit / 4096).max(MIN_NETWORK_BUFFER_BYTES));
        let _ = listener.set_recv_buffer_size(size.unwrap_or(usize::MAX));
    }
}

/// Bind a non-blocking TCP listener with optional `SO_REUSEPORT`.
///
/// # Errors
/// Returns `std::io::Error` if socket creation, bind, or listen fails.
pub fn bind_source_tcp(addr: SocketAddr, reuse_port: bool) -> std::io::Result<TcpListener> {
    TcpListener::from_std(open_tcp_port(addr, reuse_port)?)
}

/// The same for listeners without `tokio`.
pub(crate) fn open_tcp_port(
    addr: SocketAddr,
    reuse_port: bool,
) -> std::io::Result<std::net::TcpListener> {
    if let Some(open) = handover::port(addr, Type::STREAM) {
        open.set_nonblocking(true)?;
        return Ok(open.into());
    }
    let sock = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    #[cfg(unix)]
    if reuse_port {
        sock.set_reuse_port(true)?;
    }
    #[cfg(not(unix))]
    let _ = reuse_port;
    prepare_listener(&sock);
    sock.set_nonblocking(true)?;
    sock.bind(&SockAddr::from(addr))?;
    sock.listen(LISTEN_BACKLOG)?;
    Ok(sock.into())
}

/// Bind a non-blocking UDP socket with optional `SO_REUSEPORT` and 4 MiB receive buffer hint.
///
/// # Errors
/// Returns `std::io::Error` if socket creation or bind fails.
pub fn bind_source_udp(addr: SocketAddr, reuse_port: bool) -> std::io::Result<UdpSocket> {
    if let Some(open) = handover::port(addr, Type::DGRAM) {
        open.set_nonblocking(true)?;
        return UdpSocket::from_std(open.into());
    }
    let sock = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_reuse_address(true)?;
    #[cfg(unix)]
    if reuse_port {
        sock.set_reuse_port(true)?;
    }
    #[cfg(not(unix))]
    let _ = reuse_port;
    let _ = sock.set_recv_buffer_size(4 * 1024 * 1024);
    sock.set_nonblocking(true)?;
    sock.bind(&SockAddr::from(addr))?;
    UdpSocket::from_std(sock.into())
}

/// Lightweight pure-Rust JSON value parser helpers (no `serde_json` dependency bloat).
pub(crate) mod mini_json {
    use std::borrow::Cow;

    #[inline]
    pub(crate) fn skip_ws(src: &[u8], pos: &mut usize) {
        while *pos < src.len() && src[*pos].is_ascii_whitespace() {
            *pos += 1;
        }
    }

    /// Like [`parse_string`], without a copy when the string has no escapes and is valid UTF-8.
    pub(crate) fn string_text<'a>(src: &'a [u8], pos: &mut usize) -> Option<Cow<'a, str>> {
        let start = *pos + 1;
        if src.get(*pos) == Some(&b'"')
            && let Some(len) = memchr::memchr2(b'"', b'\\', &src[start..])
            && src[start + len] == b'"'
        {
            *pos = start + len + 1;
            return Some(crate::destinations::utf8_lossy(&src[start..start + len]));
        }
        parse_string(src, pos).map(Cow::Owned)
    }

    /// Move `*pos` past a JSON string literal. Accepts what [`parse_string`] accepts.
    fn skip_string(src: &[u8], pos: &mut usize) -> Option<()> {
        if src.get(*pos) != Some(&b'"') {
            return None;
        }
        *pos += 1;
        loop {
            *pos += memchr::memchr2(b'"', b'\\', src.get(*pos..)?)? + 1;
            if src[*pos - 1] == b'"' {
                return Some(());
            }
            let hex = if *src.get(*pos)? == b'u' { 4 } else { 0 };
            *pos += 1 + hex;
            src.get(*pos - hex..*pos)?;
        }
    }

    /// The number of the four digits `at` this place of an escape.
    fn escaped_code(src: &[u8], at: usize) -> Option<u32> {
        let digits = std::str::from_utf8(src.get(at..at + 4)?).ok()?;
        u32::from_str_radix(digits, 16).ok()
    }

    /// Decode a JSON string literal starting at `src[*pos] == b'"'`, advancing `*pos` past closing quote.
    pub(crate) fn parse_string(src: &[u8], pos: &mut usize) -> Option<String> {
        if src.get(*pos) != Some(&b'"') {
            return None;
        }
        *pos += 1;
        let mut out = String::new();
        while *pos < src.len() {
            let b = src[*pos];
            *pos += 1;
            match b {
                b'"' => return Some(out),
                b'\\' => {
                    let esc = *src.get(*pos)?;
                    *pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0C'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            src.get(*pos..*pos + 4)?;
                            let mut code = escaped_code(src, *pos);
                            *pos += 4;
                            // (what is not in the first 65,536 characters, like an emoji, is written
                            // as two escapes)
                            if let Some(high @ 0xD800..=0xDBFF) = code
                                && src[*pos..].starts_with(b"\\u")
                                && let Some(low @ 0xDC00..=0xDFFF) = escaped_code(src, *pos + 2)
                            {
                                code = Some(0x1_0000 + ((high - 0xD800) << 10) + (low - 0xDC00));
                                *pos += 6;
                            }
                            let decoded = code.and_then(char::from_u32);
                            out.push(decoded.unwrap_or('\u{FFFD}'));
                        }
                        other => out.push(other as char),
                    }
                }
                _ => {
                    // Preserve raw UTF-8 slice cleanly.
                    let start = *pos - 1;
                    *pos = memchr::memchr2(b'"', b'\\', &src[start..])
                        .map_or(src.len(), |n| start + n);
                    out.push_str(&crate::destinations::utf8_lossy(&src[start..*pos]));
                }
            }
        }
        None
    }

    /// Skip any JSON value and return its exact raw byte span `(start, end)` in `src`.
    pub(crate) fn skip_value(src: &[u8], pos: &mut usize, depth: usize) -> Option<(usize, usize)> {
        if depth > 32 {
            return None;
        }
        skip_ws(src, pos);
        let start = *pos;
        let first = *src.get(*pos)?;
        match first {
            b'"' => {
                skip_string(src, pos)?;
                Some((start, *pos))
            }
            b'{' => {
                *pos += 1;
                skip_ws(src, pos);
                if src.get(*pos) == Some(&b'}') {
                    *pos += 1;
                    return Some((start, *pos));
                }
                loop {
                    skip_ws(src, pos);
                    skip_string(src, pos)?;
                    skip_ws(src, pos);
                    if src.get(*pos) != Some(&b':') {
                        return None;
                    }
                    *pos += 1;
                    let _ = skip_value(src, pos, depth + 1)?;
                    skip_ws(src, pos);
                    match src.get(*pos) {
                        Some(&b',') => *pos += 1,
                        Some(&b'}') => {
                            *pos += 1;
                            return Some((start, *pos));
                        }
                        _ => return None,
                    }
                }
            }
            b'[' => {
                *pos += 1;
                skip_ws(src, pos);
                if src.get(*pos) == Some(&b']') {
                    *pos += 1;
                    return Some((start, *pos));
                }
                loop {
                    let _ = skip_value(src, pos, depth + 1)?;
                    skip_ws(src, pos);
                    match src.get(*pos) {
                        Some(&b',') => *pos += 1,
                        Some(&b']') => {
                            *pos += 1;
                            return Some((start, *pos));
                        }
                        _ => return None,
                    }
                }
            }
            _ => {
                while *pos < src.len()
                    && !matches!(src[*pos], b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n')
                {
                    *pos += 1;
                }
                if *pos == start {
                    return None;
                }
                Some((start, *pos))
            }
        }
    }

    /// Iterate top-level `(key, raw_value_slice)` pairs of a JSON object `{...}`.
    pub(crate) fn for_each_object_field<'a, F>(obj: &'a [u8], f: F) -> bool
    where
        F: FnMut(&str, &'a [u8]),
    {
        object_fields(obj, &mut 0, 0, f).is_some()
    }

    /// [`for_each_object_field`] for the object at `*pos`, advancing `*pos` past it. `depth` is
    /// that of its values.
    pub(crate) fn object_fields<'a, F>(
        src: &'a [u8],
        pos: &mut usize,
        depth: usize,
        mut f: F,
    ) -> Option<()>
    where
        F: FnMut(&str, &'a [u8]),
    {
        skip_ws(src, pos);
        if src.get(*pos) != Some(&b'{') {
            return None;
        }
        *pos += 1;
        skip_ws(src, pos);
        if src.get(*pos) == Some(&b'}') {
            *pos += 1;
            return Some(());
        }
        loop {
            skip_ws(src, pos);
            let key = string_text(src, pos)?;
            skip_ws(src, pos);
            if src.get(*pos) != Some(&b':') {
                return None;
            }
            *pos += 1;
            let (start, end) = skip_value(src, pos, depth)?;
            f(&key, &src[start..end]);
            skip_ws(src, pos);
            match src.get(*pos) {
                Some(&b',') => *pos += 1,
                Some(&b'}') => {
                    *pos += 1;
                    return Some(());
                }
                _ => return None,
            }
        }
    }

    /// Iterate top-level raw element slices of a JSON array `[...]`.
    pub(crate) fn for_each_array_item<'a, F>(arr: &'a [u8], mut f: F) -> bool
    where
        F: FnMut(&'a [u8]),
    {
        let mut pos = 0;
        skip_ws(arr, &mut pos);
        if arr.get(pos) != Some(&b'[') {
            return false;
        }
        pos += 1;
        skip_ws(arr, &mut pos);
        if arr.get(pos) == Some(&b']') {
            return true;
        }
        loop {
            let Some((vs, ve)) = skip_value(arr, &mut pos, 0) else {
                return false;
            };
            f(&arr[vs..ve]);
            skip_ws(arr, &mut pos);
            match arr.get(pos) {
                Some(&b',') => pos += 1,
                Some(&b']') => return true,
                _ => return false,
            }
        }
    }

    /// Decode a JSON string literal slice into unescaped text, or return raw UTF-8 text.
    pub(crate) fn value_text(raw: &[u8]) -> Cow<'_, str> {
        string_text(raw, &mut 0).unwrap_or_else(|| crate::destinations::utf8_lossy(raw))
    }

    /// [`value_text`] as a `String`.
    pub(crate) fn value_as_string(raw: &[u8]) -> String {
        value_text(raw).into_owned()
    }
}

/// Map standard log level text (`error`, `warn`, `info`, `debug`, `fatal`) to OTLP `severity_number`.
pub fn severity_text_to_otlp(text: &str) -> u8 {
    severity_named(text).unwrap_or(9)
}

/// The OTLP `severity_number` for the name of a level, if it is one.
pub(crate) fn severity_named(text: &str) -> Option<u8> {
    const NAMES: [(u8, &[&str]); 6] = [
        (9, &["info", "information", "informational", "notice"]),
        (13, &["warn", "warning"]),
        (17, &["error", "err", "severe"]),
        (5, &["debug", "verbose"]),
        (1, &["trace"]),
        (
            21,
            &[
                "fatal",
                "critical",
                "crit",
                "emergency",
                "emerg",
                "alert",
                "panic",
            ],
        ),
    ];
    let text = text.trim();
    let is_it = |names: &[&str]| names.iter().any(|name| text.eq_ignore_ascii_case(name));
    let found = NAMES.iter().find(|(_, names)| is_it(names));
    found.map(|(number, _)| *number)
}

/// The OTLP `severity_number` for a level that is a number, as pino and bunyan write it.
pub(crate) const fn severity_of_level(level: i64) -> Option<u8> {
    match level {
        10 => Some(1),
        20 => Some(5),
        30 => Some(9),
        40 => Some(13),
        50 => Some(17),
        60 => Some(21),
        _ => None,
    }
}

/// The OTLP `severity_number` for a severity of syslog, as OpenTelemetry maps them.
pub(crate) const fn severity_of_syslog(severity: u8) -> u8 {
    match severity {
        0 => 21, // emergency
        1 => 19, // alert
        2 => 18, // critical
        3 => 17, // error
        4 => 13, // warning
        5 => 10, // notice
        6 => 9,  // info
        _ => 5,  // debug
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{scan_export_logs_request, scan_export_metrics_request};
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;

    #[test]
    fn many_connections_collect_smaller_batches() {
        const MB: u64 = 1024 * 1024;
        assert_eq!(OpenStream::share_of(0, None), MAX_BATCH_BYTES);
        assert_eq!(OpenStream::share_of(64, None), MAX_BATCH_BYTES);
        assert_eq!(OpenStream::share_of(256, None), 256 * 1024);
        assert_eq!(OpenStream::share_of(256, Some(256 * MB)), 128 * 1024);
        assert_eq!(OpenStream::share_of(50_000, None), MIN_STREAM_BATCH_BYTES);
    }

    #[test]
    fn otlp_log_and_metric_encoders_and_decompression_roundtrip() {
        let mut log_enc = OtlpLogBatchEncoder::new("hallow.test");
        assert!(log_enc.is_empty());
        assert!(log_enc.finish().is_none());
        log_enc.push_record(
            b"svc-a",
            1_700_000_000_000_000_000,
            17,
            b"ERROR",
            b"disk full",
            &[(b"host", b"web-01")],
        );
        log_enc.push_record(b"", 0, 9, b"INFO", b"ok", &[]);
        assert_eq!(log_enc.len(), 2);
        let (wire, cnt) = log_enc.finish().unwrap();
        assert_eq!(cnt, 2);
        let stats = scan_export_logs_request(&wire, |_| {}).unwrap();
        assert_eq!(stats.logs_scanned, 2);

        let mut met_enc = OtlpMetricBatchEncoder::new("hallow.test", b"metrics-src");
        assert!(met_enc.is_empty());
        assert!(met_enc.finish().is_none());
        met_enc.push_gauge_or_sum(b"cpu_usage", false, 0, 0.75, &[(b"host", b"n1")]);
        met_enc.push_gauge_or_sum(b"req_total", true, 123, 42.0, &[(b"env", b"prod")]);
        assert_eq!(met_enc.len(), 2);
        let (mwire, mcnt) = met_enc.finish().unwrap();
        assert_eq!(mcnt, 2);
        let mstats = scan_export_metrics_request(&mwire, |_| {}).unwrap();
        assert_eq!(mstats.datapoints_scanned, 2);

        // Compression & zip-bomb bounds
        let raw = b"hello-compression-test-payload-1234567890";
        assert_eq!(decompress_http_body("", raw, 1024).unwrap(), raw);
        assert!(decompress_http_body("identity", raw, 4).is_err());

        let mut gz = GzEncoder::new(Vec::new(), Compression::fast());
        gz.write_all(raw).unwrap();
        let gz_bytes = gz.finish().unwrap();
        assert_eq!(decompress_http_body("gzip", &gz_bytes, 1024).unwrap(), raw);
        let two_parts = [&gz_bytes[..], &gz_bytes[..]].concat();
        let both = decompress_http_body("gzip", &two_parts, 1024).unwrap();
        assert_eq!(both, [&raw[..], &raw[..]].concat());
        assert!(decompress_http_body("gzip", &gz_bytes, 8).is_err());
        assert!(decompress_http_body("gzip", b"not-gzip", 1024).is_err());

        let zstd_bytes = zstd::bulk::compress(raw, 1).unwrap();
        assert_eq!(
            decompress_http_body("zstd", &zstd_bytes, 1024).unwrap(),
            raw
        );
        assert!(decompress_http_body("zstd", &zstd_bytes, 8).is_err());
        assert!(decompress_http_body("br", raw, 1024).is_err());

        // Secrets & metrics & severity helpers
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"ab", b"abc"));
        assert_eq!(resolve_secret("", "tok"), Some("tok".to_owned()));
        assert_eq!(resolve_secret("", ""), None);
        assert_eq!(severity_text_to_otlp("fatal"), 21);
        assert_eq!(severity_text_to_otlp("error"), 17);
        assert_eq!(severity_text_to_otlp("warn"), 13);
        assert_eq!(severity_text_to_otlp("debug"), 5);
        assert_eq!(severity_text_to_otlp("trace"), 1);
        assert_eq!(severity_text_to_otlp("info"), 9);

        let sm = SourceMetrics::default();
        let mut prom = String::new();
        sm.render_prometheus(&mut prom);
        assert!(prom.contains("hallow_source_events_total{source=\"syslog\"} 0"));
        assert!(prom.contains("hallow_source_backpressure_drops_total 0"));
    }

    #[test]
    fn mini_json_handles_escapes_nested_objects_arrays_and_malformed_inputs() {
        let raw = br#"{"a":"hi\n\"\\\/\b\f\r\t\u0041","b":[1,{"c":true},null],"d":-42.5}"#;
        let mut keys = Vec::new();
        assert!(mini_json::for_each_object_field(raw, |k, v| {
            keys.push((k.to_owned(), mini_json::value_as_string(v)));
        }));
        assert_eq!(keys[0].0, "a");
        assert!(keys[0].1.ends_with('A'));
        assert_eq!(keys[2], ("d".to_owned(), "-42.5".to_owned()));

        let mut items = Vec::new();
        assert!(mini_json::for_each_array_item(b"[1,2,3]", |v| {
            items.push(mini_json::value_as_string(v));
        }));
        assert_eq!(items, vec!["1", "2", "3"]);
        assert!(mini_json::for_each_array_item(b"[]", |_| {}));
        assert!(mini_json::for_each_object_field(b"{}", |_, _| {}));
        assert!(!mini_json::for_each_object_field(b"not-obj", |_, _| {}));
        assert!(!mini_json::for_each_array_item(b"not-arr", |_| {}));
        assert!(mini_json::skip_value(b"\"unterminated", &mut 0, 0).is_none());
        assert!(mini_json::skip_value(b"{}", &mut 0, 33).is_none());

        // An emoji is two escapes. Half of one is no character.
        for (json, text) in [
            (r#""a \ud83e\udd85 b""#, "a \u{1f985} b"),
            (r#""\uD83E\uDD85""#, "\u{1f985}"),
            (r#""\ud83e""#, "\u{fffd}"),
            (r#""\ud83e\n""#, "\u{fffd}\n"),
            (r#""\ud83e\u0041""#, "\u{fffd}A"),
            (r#""\udd85\ud83e""#, "\u{fffd}\u{fffd}"),
        ] {
            assert_eq!(mini_json::value_as_string(json.as_bytes()), text, "{json}");
        }
        assert!(mini_json::parse_string(br#""\ud83e\u12"#, &mut 0).is_none());

        // Moving past a string, or borrowing it, gives what decoding it gives.
        let mut seed = 7u32;
        for _ in 0..50_000 {
            let mut text = vec![b'"'];
            for _ in 0..12 {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                if seed >> 28 == 0 {
                    text.extend_from_slice(br"\ud83e\udd85");
                }
                text.push(b"\"\\u0a9n/\xe9\xff "[(seed >> 16) as usize % 11]);
            }
            text.truncate(1 + (seed >> 8) as usize % 13);
            let (mut decoded_to, mut skipped_to, mut borrowed_to) = (0, 0, 0);
            let decoded = mini_json::parse_string(&text, &mut decoded_to);
            let skipped = mini_json::skip_value(&text, &mut skipped_to, 0);
            let borrowed = mini_json::string_text(&text, &mut borrowed_to);
            assert_eq!(skipped.is_some(), decoded.is_some(), "{text:?}");
            assert_eq!(borrowed.as_deref(), decoded.as_deref(), "{text:?}");
            if decoded.is_some() {
                assert_eq!((skipped_to, borrowed_to), (decoded_to, decoded_to));
            }
        }
    }

    #[tokio::test]
    async fn source_supervisor_reloads_all_slots_and_preserves_unchanged() {
        struct NoopSink;
        impl SourceSink for NoopSink {
            fn send_logs(&self, _: Bytes) -> bool {
                true
            }
            fn send_metrics(&self, _: Bytes) -> bool {
                true
            }
        }
        let sink: std::sync::Arc<dyn SourceSink> = std::sync::Arc::new(NoopSink);
        let metrics = std::sync::Arc::new(SourceMetrics::default());
        let sup = SourceSupervisor::spawn(&SourcesConfig::default(), sink, metrics).unwrap();
        assert!(format!("{sup:?}").contains("SourceSupervisor"));

        let mut next = SourcesConfig::default();
        next.syslog.enabled = true;
        next.syslog.udp_addr = "127.0.0.1:0".to_owned();
        next.syslog.tcp_addr.clear();
        next.http.enabled = true;
        next.http.addr = "127.0.0.1:0".to_owned();
        next.statsd.enabled = true;
        next.statsd.udp_addr = "127.0.0.1:0".to_owned();
        next.statsd.tcp_addr.clear();
        next.fluent.enabled = true;
        next.fluent.addr = "127.0.0.1:0".to_owned();
        next.splunk_s2s.enabled = true;
        next.splunk_s2s.addr = "127.0.0.1:0".to_owned();
        next.netflow.enabled = true;
        next.netflow.udp_addr = "127.0.0.1:0".to_owned();
        next.beats.enabled = true;
        next.beats.addr = "127.0.0.1:0".to_owned();
        next.metrics_line.enabled = true;
        next.metrics_line.http_addr = "127.0.0.1:0".to_owned();
        next.metrics_line.graphite_tcp_addr = "127.0.0.1:0".to_owned();
        next.gelf.enabled = true;
        next.gelf.udp_addr = "127.0.0.1:0".to_owned();
        next.snmp.enabled = true;
        next.snmp.udp_addr = "127.0.0.1:0".to_owned();
        // Also touch pull-slot config fields (while keeping disabled) so every reload closure executes
        next.kafka.default_service = "k2".to_owned();
        next.kinesis.default_service = "kin2".to_owned();
        next.pubsub.default_service = "ps2".to_owned();
        next.event_hubs.enabled = true;
        next.event_hubs.namespace = "test-ns.servicebus.windows.net".to_owned();
        next.event_hubs.event_hub = "telemetry".to_owned();
        next.event_hubs.connection_string = "Endpoint=sb://test-ns.servicebus.windows.net/;SharedAccessKeyName=Root;SharedAccessKey=dGVzdA==".to_owned();
        next.nats.default_service = "n2".to_owned();
        next.s3_sqs.default_service = "s32".to_owned();
        next.files.default_service = "f2".to_owned();
        next.evtx.default_service = "ev2".to_owned();
        next.windows_events.service_name = "we2".to_owned();
        next.collectors.push(RestCollectorConfig::default());

        let addrs = sup.reload(&next).unwrap();
        assert!(addrs.syslog_udp.is_some());
        assert!(addrs.http_intake.is_some());
        assert!(addrs.statsd_udp.is_some());
        assert!(addrs.fluent_tcp.is_some());
        assert!(addrs.splunk_s2s_tcp.is_some());
        assert!(addrs.netflow_udp.is_some());
        assert!(addrs.beats_tcp.is_some());
        assert!(addrs.metrics_line_http.is_some());
        assert!(addrs.graphite_tcp.is_some());
        assert!(addrs.gelf_udp.is_some());
        assert!(addrs.snmp_udp.is_some());

        // Reload back to defaults -> stops every enabled slot cleanly
        let cleared = sup.reload(&SourcesConfig::default()).unwrap();
        assert_eq!(cleared, SourceAddresses::default());
        sup.shutdown().await;
    }

    #[tokio::test]
    async fn sources_of_one_kind_work_next_to_each_other() {
        #[derive(Default)]
        struct Kept(std::sync::Mutex<Vec<u8>>);
        impl SourceSink for Kept {
            fn send_logs(&self, logs: Bytes) -> bool {
                self.0.lock().unwrap().extend_from_slice(&logs);
                true
            }
            fn send_metrics(&self, _: Bytes) -> bool {
                true
            }
        }
        let syslog = |service: &str| SourcesConfig {
            syslog: SyslogSourceConfig {
                enabled: true,
                udp_addr: String::new(),
                tcp_addr: "127.0.0.1:0".to_owned(),
                default_service: service.to_owned(),
                ..SyslogSourceConfig::default()
            },
            ..SourcesConfig::default()
        };
        let mut cfg = syslog("office");
        for name in ["dmz", "lab"] {
            cfg.more.insert(name.to_owned(), syslog(name));
        }
        let kept = std::sync::Arc::new(Kept::default());
        let sink: std::sync::Arc<dyn SourceSink> = kept.clone();
        let metrics = std::sync::Arc::new(SourceMetrics::default());
        let sup = SourceSupervisor::spawn(&cfg, sink, std::sync::Arc::clone(&metrics)).unwrap();
        let send = async |to: SocketAddr, text: &str| {
            use tokio::io::AsyncWriteExt;
            let mut stream = tokio::net::TcpStream::connect(to).await.unwrap();
            let line = format!("<14>1 - - - - - - {text}\n");
            stream.write_all(line.as_bytes()).await.unwrap();
            stream.shutdown().await.unwrap();
        };
        let arrived = async |text: &str| {
            for _ in 0..300 {
                if memchr::memmem::find(&kept.0.lock().unwrap(), text.as_bytes()).is_some() {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            false
        };
        let first = sup.addrs();
        let port = |all: &SourceAddresses, name: &str| all.more[name].syslog_tcp.unwrap();
        send(first.syslog_tcp.unwrap(), "from the office").await;
        send(port(&first, "dmz"), "from the dmz").await;
        send(port(&first, "lab"), "from the lab").await;
        for text in ["from the office", "from the dmz", "from the lab"] {
            assert!(arrived(text).await, "{text}");
        }
        assert!(arrived("hallow.source.syslog.dmz").await);
        let mut counts = String::new();
        metrics.render_prometheus(&mut counts);
        for (series, count) in [
            ("{source=\"syslog\"}", 1),
            ("{source=\"syslog\",name=\"dmz\"}", 1),
        ] {
            let line = format!("hallow_source_events_total{series} {count}\n");
            assert!(counts.contains(&line), "{counts}");
        }

        // One goes and one comes, and the others keep their port.
        cfg.more.remove("lab");
        cfg.more.insert("new".to_owned(), syslog("new"));
        let next = sup.reload(&cfg).unwrap();
        assert_eq!(next.more.keys().collect::<Vec<_>>(), ["dmz", "new"]);
        assert_eq!(next.syslog_tcp, first.syslog_tcp);
        assert_eq!(port(&next, "dmz"), port(&first, "dmz"));
        send(port(&next, "dmz"), "again from the dmz").await;
        send(port(&next, "new"), "from the new one").await;
        assert!(arrived("again from the dmz").await && arrived("from the new one").await);
        sup.shutdown().await;
        assert!(
            tokio::net::TcpStream::connect(port(&next, "dmz"))
                .await
                .is_err()
        );
    }

    #[test]
    fn a_batch_gets_the_name_of_its_source() {
        let mut logs = OtlpLogBatchEncoder::new("hallow.source.beats");
        for (service, body) in [(b"a", b"first"), (b"b", b"other"), (b"b", b"third")] {
            logs.push_record(service, 1, 9, b"INFO", body, &[(b"k", b"v")]);
        }
        let (logs, _) = logs.finish().unwrap();
        let read = |batch: &[u8]| {
            let mut found = Vec::new();
            crate::wire::scan_export_logs_request(batch, |log| {
                let (kind, name) = split_source(full_source_of(log.raw_scope));
                let text = |raw: &[u8]| String::from_utf8_lossy(raw).into_owned();
                found.push((
                    text(kind),
                    name.map(text),
                    text(log.body),
                    text(log.raw_log_record),
                ));
            })
            .unwrap();
            found
        };
        let (before, after) = (read(&logs), read(&with_source_name(&logs, "dmz")));
        assert_eq!((before.len(), after.len()), (3, 3));
        for (before, after) in before.iter().zip(&after) {
            assert_eq!((&*before.0, &before.1), ("beats", &None));
            assert_eq!((&*after.0, after.1.as_deref()), ("beats", Some("dmz")));
            assert_eq!((&before.2, &before.3), (&after.2, &after.3));
        }
        let broken = Bytes::from_static(b"\x0a\xffnot one");
        assert_eq!(with_source_name(&broken, "dmz"), broken);
    }

    #[test]
    fn sources_that_cannot_share_something_are_named() {
        let errors = |more: &str| {
            let text = format!(
                "[sources.syslog]\nenabled = true\n[sources.files]\nenabled = true\n\
                 paths = ['/a']\ncheckpoint_path = '/p'\n{more}"
            );
            let read = crate::config::HallowConfig::from_toml_str(&text);
            read.and_then(|cfg| cfg.validate())
                .map_or_else(|e| e.to_string(), |()| String::new())
        };
        let other = "[sources.more.dmz.syslog]\nenabled = true\n";
        let both = errors(other);
        assert!(both.contains(
            "sources.more.dmz.syslog.udp_addr and sources.syslog.udp_addr cannot both use 0.0.0.0:5140"
        ));
        assert!(
            errors(&format!(
                "{other}udp_addr = '10.0.0.1:5140'\ntcp_addr = ''\n"
            ))
            .contains("5140")
        );
        assert_eq!(
            errors(&format!("{other}udp_addr = ':5141'\ntcp_addr = ''\n")),
            ""
        );
        // (one that is off needs no port)
        assert_eq!(errors("[sources.more.dmz.syslog]\nenabled = false\n"), "");
        let files = "[sources.more.b.files]\nenabled = true\npaths = ['/b']\n";
        assert!(errors(&format!("{files}checkpoint_path = '/p'\n")).contains("cannot both use /p"));
        assert!(errors("[sources.more.'a b'.syslog]\n").contains("'a b'"));
        assert!(errors("[sources.more.a.more.b.syslog]\n").contains("of its own"));
        assert!(
            errors("[sources.more.c.kafka]\nenabled = true\n")
                .contains("sources.more.c.kafka requires non-empty brokers")
        );
    }
}
